//! Anthropic Inference Hooks compatible HTTP/1.1 screening server (`taggant serve-hook`).
//!
//! Wire Contract & Hardening:
//! - Strict HTTP/1.1 validation (`POST` only, no `Transfer-Encoding`, uncompressed `Content-Encoding`,
//!   unambiguous numeric `Content-Length`, `32 KiB` header cap, `64 MiB` body cap).
//! - Standard Webhooks HMAC-SHA256 signature verification (`webhook-id`, `webhook-timestamp`, `webhook-signature`).
//! - Optional IPv4/IPv6 CIDR source allowlist (e.g. `160.79.106.0/24` for Anthropic Inference Hooks).
//! - Bounded semaphore concurrency (`16` default) + strict deadlines (`10s`, `2s` under `cfg(test)`).
//! - Never logs raw honeytokens or transcripts to stderr or `taggant.db`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};

use crate::ops::screener::{HoneytokenScreener, ScreenerHit};
use crate::vault::{NewTripwireAlert, TaggantVault};

/// Maximum Inference Hooks request body (`64 MiB`).
pub const MAX_HOOK_BODY_BYTES: usize = 64 << 20;
/// Maximum HTTP request line + headers (`32 KiB`).
pub const MAX_HOOK_HEAD_BYTES: usize = 32 << 10;
const READ_CHUNK_BYTES: usize = 64 << 10;

fn request_timeout() -> Duration {
    Duration::from_secs(if cfg!(test) { 2 } else { 10 })
}

/// Parsed CIDR network block for source-IP allowlisting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .with_context(|| format!("invalid CIDR IP '{ip_str}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .with_context(|| format!("invalid IPv4 CIDR prefix '{p}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(anyhow!("IPv4 CIDR prefix /{prefix} exceeds 32"));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                let network = u32::from(v4) & mask;
                Ok(Self::V4 { network, mask })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .with_context(|| format!("invalid IPv6 CIDR prefix '{p}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(anyhow!("IPv6 CIDR prefix /{prefix} exceeds 128"));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                let network = u128::from(v6) & mask;
                Ok(Self::V6 { network, mask })
            }
        }
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self, addr) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    (u32::from(mapped) & *mask) == *network
                } else {
                    false
                }
            }
            (Self::V6 { .. }, IpAddr::V4(v4)) => {
                let mapped: Ipv6Addr = v4.to_ipv6_mapped();
                self.contains(IpAddr::V6(mapped))
            }
        }
    }
}

/// Configuration for [`serve_inference_hooks`].
#[derive(Debug, Clone)]
pub struct HookServerConfig {
    pub bind: SocketAddr,
    pub max_concurrency: usize,
    pub allow_cidrs: Vec<String>,
    pub require_signature: bool,
    pub log_to_stderr: bool,
}

impl Default for HookServerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8000),
            max_concurrency: 16,
            allow_cidrs: Vec::new(),
            require_signature: true,
            log_to_stderr: !cfg!(test),
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn log_connection(
    enabled: bool,
    started: Instant,
    status: Option<u16>,
    bytes: usize,
    summary: &str,
) {
    if !enabled {
        return;
    }
    let st = status.map_or_else(|| "-".to_string(), |s| s.to_string());
    eprintln!(
        "{st} {bytes}B {}us {summary}",
        started.elapsed().as_micros()
    );
}

async fn read_until_deadline(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    limit: usize,
    deadline: Instant,
) -> bool {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() || buf.len() >= limit {
        return false;
    }
    let mut chunk = vec![0u8; (limit - buf.len()).min(READ_CHUNK_BYTES)];
    match tokio::time::timeout(left, stream.read(&mut chunk)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
        _ => false,
    }
}

struct ParsedHeaders {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

fn parse_http_head(head_bytes: &[u8]) -> Result<ParsedHeaders> {
    let head_str =
        std::str::from_utf8(head_bytes).context("HTTP request headers are not valid UTF-8")?;
    if head_str.contains('\0') {
        return Err(anyhow!("NUL byte in HTTP headers"));
    }

    let trimmed = head_str
        .strip_suffix("\r\n\r\n")
        .ok_or_else(|| anyhow!("missing CRLFCRLF header terminator"))?;
    let mut lines = trimmed.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing request line"))?;
    if req_line.contains('\r') || req_line.contains('\n') {
        return Err(anyhow!("bare CR/LF in request line"));
    }

    let mut req_parts = req_line.split(' ');
    let method = req_parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing HTTP method"))?
        .to_string();
    let path = req_parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing HTTP target"))?
        .to_string();
    let version = req_parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP version"))?;
    if req_parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(anyhow!("unsupported HTTP request line"));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err(anyhow!("bare CR/LF inside HTTP header"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(anyhow!("obs-fold continuation header rejected"));
        }
        let (raw_name, raw_val) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("malformed HTTP header without colon"))?;
        if raw_name.is_empty() || raw_name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(anyhow!("invalid HTTP header name"));
        }
        headers.push((
            raw_name.to_ascii_lowercase(),
            raw_val.trim_matches(|c| c == ' ' || c == '\t').to_string(),
        ));
    }

    Ok(ParsedHeaders {
        method,
        path,
        headers,
    })
}

async fn write_http_response(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let kind = if status == 200 {
        "application/json"
    } else {
        "text/plain"
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    if status != 200 {
        let _ = stream.shutdown().await;
    }
}

async fn evaluate_connection(
    stream: &mut TcpStream,
    peer: SocketAddr,
    screener: &HoneytokenScreener,
    vault: Option<&Arc<Mutex<TaggantVault>>>,
    require_signature: bool,
    deadline: Instant,
) -> (u16, String, usize, String) {
    let refuse = |status: u16, why: &str, bytes: usize| -> (u16, String, usize, String) {
        (status, format!("{why}\n"), bytes, why.to_string())
    };

    let mut head = Vec::new();
    let head_len = loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head.len() >= MAX_HOOK_HEAD_BYTES {
            return refuse(400, "headers over 32 KiB", head.len());
        }
        if !read_until_deadline(stream, &mut head, MAX_HOOK_HEAD_BYTES, deadline).await {
            return refuse(400, "closed or stalled before headers ended", head.len());
        }
    };

    let mut body = head.split_off(head_len);
    let parsed = match parse_http_head(&head) {
        Ok(p) => p,
        Err(_) => return refuse(400, "malformed request", body.len()),
    };

    if parsed.method != "POST" {
        return refuse(405, "POST only", body.len());
    }

    let all_vals = |target: &str| -> Vec<&str> {
        parsed
            .headers
            .iter()
            .filter(|(n, _)| n == target)
            .map(|(_, v)| v.as_str())
            .collect()
    };
    let first_val = |target: &str| -> &str {
        parsed
            .headers
            .iter()
            .find(|(n, _)| n == target)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };

    if !all_vals("transfer-encoding").is_empty() {
        return refuse(
            411,
            "Transfer-Encoding is not accepted; send Content-Length",
            body.len(),
        );
    }

    if all_vals("content-encoding")
        .into_iter()
        .any(|v| !v.is_empty() && !v.eq_ignore_ascii_case("identity"))
    {
        return refuse(
            415,
            "Content-Encoding is not accepted; send the body uncompressed",
            body.len(),
        );
    }

    let cl_vals = all_vals("content-length");
    let length_str = cl_vals.first().copied().unwrap_or("");
    if length_str.is_empty()
        || !length_str.bytes().all(|b| b.is_ascii_digit())
        || cl_vals.iter().any(|&v| v != length_str)
    {
        return refuse(
            411,
            "Content-Length missing, not a number, or repeated with different values",
            body.len(),
        );
    }
    let length = length_str.parse::<usize>().unwrap_or(usize::MAX);
    if length > MAX_HOOK_BODY_BYTES {
        return refuse(413, "body over 64 MiB", body.len());
    }

    if body.len() < length {
        body.reserve(length - body.len());
        while body.len() < length {
            if !read_until_deadline(stream, &mut body, length, deadline).await {
                return refuse(
                    400,
                    "body ended or stalled before Content-Length bytes arrived",
                    body.len(),
                );
            }
        }
    }
    let body_slice = &body[..length];

    if require_signature {
        let id = first_val("webhook-id");
        let ts = first_val("webhook-timestamp");
        let sigs = first_val("webhook-signature");
        if !screener.verify_webhook_signature(id, ts, sigs, body_slice, unix_now_secs()) {
            return refuse(401, "signature or timestamp missing or wrong", length);
        }
    }

    match screener.scan(body_slice) {
        None => (
            200,
            HoneytokenScreener::allow_json().to_string(),
            length,
            r#"{"action":"allow"}"#.to_string(),
        ),
        Some(hit) => {
            if let Some(vault_arc) = vault {
                record_hook_hit_in_vault(vault_arc, peer, &parsed.path, &hit);
            }
            let safe_log = format!("deny:{}", hit.reference_id);
            (200, hit.verdict_json, length, safe_log)
        }
    }
}

fn record_hook_hit_in_vault(
    vault_arc: &Arc<Mutex<TaggantVault>>,
    peer: SocketAddr,
    request_path: &str,
    hit: &ScreenerHit,
) {
    if let Ok(mut guard) = vault_arc.lock() {
        let _ = guard.append_tripwire_alert(NewTripwireAlert {
            source_ip: peer.ip().to_string(),
            method: "POST".to_string(),
            request_path: request_path.to_string(),
            profile: "anthropic-inference-hook".to_string(),
            token_preview: hit.token_preview.clone(),
            host_label: hit.reference_id.clone(),
            target_path_label: "pre-inference-transcript".to_string(),
            branch_label: "hook-screener".to_string(),
        });
    }
}

/// Serve the Anthropic Inference Hooks endpoint until `shutdown_rx` receives `true`.
pub async fn serve_inference_hooks(
    config: HookServerConfig,
    screener: Arc<HoneytokenScreener>,
    vault: Option<Arc<Mutex<TaggantVault>>>,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let parsed_cidrs: Vec<IpCidr> = config
        .allow_cidrs
        .iter()
        .map(|s| IpCidr::parse(s))
        .collect::<Result<Vec<_>>>()?;

    let listener = TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("failed to bind Inference Hooks server on {}", config.bind))?;
    let local_addr = listener.local_addr()?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(local_addr);
    }

    let semaphore = Arc::new(Semaphore::new(config.max_concurrency.max(1)));
    let cidrs = Arc::new(parsed_cidrs);

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (mut stream, peer) = accepted?;
                let started = Instant::now();
                if !cidrs.is_empty() && !cidrs.iter().any(|c| c.contains(peer.ip())) {
                    write_http_response(&mut stream, 403, "source IP not in allowlist\n").await;
                    log_connection(config.log_to_stderr, started, Some(403), 0, "cidr-denied");
                    continue;
                }

                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    write_http_response(&mut stream, 503, "concurrency capacity reached\n").await;
                    log_connection(config.log_to_stderr, started, Some(503), 0, "busy");
                    continue;
                };

                let screener_ref = Arc::clone(&screener);
                let vault_ref = vault.clone();
                let require_sig = config.require_signature;
                let log_enabled = config.log_to_stderr;

                tokio::spawn(async move {
                    let _permit = permit;
                    let deadline = started + request_timeout();
                    let (status, reply, bytes, log_note) = evaluate_connection(
                        &mut stream,
                        peer,
                        &screener_ref,
                        vault_ref.as_ref(),
                        require_sig,
                        deadline,
                    )
                    .await;
                    write_http_response(&mut stream, status, &reply).await;
                    log_connection(log_enabled, started, Some(status), bytes, &log_note);
                });
            }
        }
    }

    Ok(())
}
