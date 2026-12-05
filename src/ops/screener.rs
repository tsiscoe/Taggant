//! Anthropic Inference Hooks compatible DFA `AhoCorasick` honeytoken screener
//! and Standard Webhooks HMAC-SHA256 verifier (`#![forbid(unsafe_code)]`).

use std::collections::BTreeSet;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::formats::{abbreviate_token, is_anthropic_hook_safe_token};
use crate::vault::enforce_owner_only_acl;

/// Default deny reason prefix matching Anthropic's `anthropics/honeytokens` reference server.
pub const DEFAULT_DENY_REASON: &str =
    "This request contains a string your organization has blocked";
/// Replay window tolerance for Standard Webhooks timestamps (`±300s`).
pub const TIMESTAMP_TOLERANCE_SECS: u64 = 300;

/// Result returned when [`HoneytokenScreener::scan`] detects a registered honeytoken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenerHit {
    /// Zero-based index inside the loaded token list.
    pub index: usize,
    /// One-based Anthropic reference identifier (`canary-1`, `canary-2`, ...).
    pub reference_id: String,
    /// Safe redacted preview of the matched token (never log raw tokens).
    pub token_preview: String,
    /// Human-readable `deny_reason` (echoes raw token when `echo_token` is enabled).
    pub deny_reason: String,
    /// Exact JSON verdict body expected by Claude Inference Hooks.
    pub verdict_json: String,
}

/// Multi-pattern DFA screener + Standard Webhooks HMAC-SHA256 verifier.
pub struct HoneytokenScreener {
    matcher: AhoCorasick,
    tokens: Vec<String>,
    signing_keys: Vec<Vec<u8>>,
    echo_token: bool,
}

impl fmt::Debug for HoneytokenScreener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HoneytokenScreener")
            .field("token_count", &self.tokens.len())
            .field("signing_key_count", &self.signing_keys.len())
            .field("echo_token", &self.echo_token)
            .finish()
    }
}

impl Drop for HoneytokenScreener {
    fn drop(&mut self) {
        for key in &mut self.signing_keys {
            key.zeroize();
        }
        for tok in &mut self.tokens {
            tok.zeroize();
        }
    }
}

impl HoneytokenScreener {
    /// Exact JSON payload returned when a request contains no honeytokens.
    pub fn allow_json() -> &'static str {
        r#"{"action":"allow"}"#
    }

    /// Build a screener from newline-separated `tokens.txt` content.
    /// Blank lines and `#` comment lines are skipped; every token must satisfy
    /// [`is_anthropic_hook_safe_token`].
    pub fn from_token_lines(lines: &str, echo_token: bool) -> Result<Self> {
        let mut tokens = Vec::new();
        for (idx, raw) in lines.lines().map(str::trim).enumerate() {
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            if !is_anthropic_hook_safe_token(raw) {
                return Err(anyhow!(
                    "tokens line {}: token must be 8..=256 printable ASCII chars with no whitespace or \" \\ / < > &",
                    idx + 1
                ));
            }
            tokens.push(raw.to_string());
        }
        if tokens.is_empty() {
            return Err(anyhow!(
                "tokens list is empty: provide at least one non-comment honeytoken"
            ));
        }

        let matcher = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::DFA))
            .prefilter(false)
            .build(&tokens)
            .context("failed to compile DFA AhoCorasick honeytoken matcher")?;

        Ok(Self {
            matcher,
            tokens,
            signing_keys: Vec::new(),
            echo_token,
        })
    }

    /// Load a screener from a private `tokens.txt` file on disk.
    pub fn from_file(path: &Path, echo_token: bool) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read honeytokens file {}", path.display()))?;
        Self::from_token_lines(&content, echo_token)
    }

    /// Attach one or more space-separated `whsec_<base64>` Standard Webhooks signing secrets
    /// (for rolling dual-secret rotation, list the new secret first and old secret second).
    pub fn with_webhook_secrets(mut self, secrets: &str) -> Result<Self> {
        let mut parsed = Vec::new();
        for part in secrets.split_whitespace() {
            let b64 = part.strip_prefix("whsec_").ok_or_else(|| {
                anyhow!("invalid webhook secret: expected 'whsec_<base64>' prefix")
            })?;
            let decoded = BASE64_STD
                .decode(b64)
                .map_err(|e| anyhow!("invalid Base64 in webhook secret: {e}"))?;
            if decoded.is_empty() {
                return Err(anyhow!("webhook secret decoded to zero bytes"));
            }
            parsed.push(decoded);
        }
        if parsed.is_empty() {
            return Err(anyhow!(
                "webhook secret is empty: set whsec_<base64> (or two space-separated secrets during rotation)"
            ));
        }
        for old in &mut self.signing_keys {
            old.zeroize();
        }
        self.signing_keys = parsed;
        Ok(self)
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    pub fn echo_token(&self) -> bool {
        self.echo_token
    }

    /// Verify Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`)
    /// over `{id}.{timestamp}.{body}` using constant-time MAC comparison.
    pub fn verify_webhook_signature(
        &self,
        id: &str,
        timestamp: &str,
        signatures: &str,
        body: &[u8],
        now_secs: u64,
    ) -> bool {
        if self.signing_keys.is_empty() || id.is_empty() {
            return false;
        }
        let Ok(signed_at) = timestamp.parse::<u64>() else {
            return false;
        };
        if now_secs.abs_diff(signed_at) > TIMESTAMP_TOLERANCE_SECS {
            return false;
        }

        let mut signed_payload =
            Vec::with_capacity(id.len() + 1 + timestamp.len() + 1 + body.len());
        signed_payload.extend_from_slice(id.as_bytes());
        signed_payload.push(b'.');
        signed_payload.extend_from_slice(timestamp.as_bytes());
        signed_payload.push(b'.');
        signed_payload.extend_from_slice(body);

        self.signing_keys.iter().any(|key| {
            let expected = hmac_sha256(key, &signed_payload);
            signatures
                .split_whitespace()
                .filter_map(|sig| sig.strip_prefix("v1,"))
                .filter_map(|b64| BASE64_STD.decode(b64).ok())
                .any(|decoded| constant_time_eq_slice(&expected, &decoded))
        })
    }

    /// Scan raw request or tool-output bytes for any registered honeytoken.
    pub fn scan(&self, body: &[u8]) -> Option<ScreenerHit> {
        let m = self.matcher.find(body)?;
        let idx = m.pattern().as_usize();
        let token = &self.tokens[idx];
        let reference_id = format!("canary-{}", idx + 1);
        let deny_reason = if self.echo_token {
            format!("{DEFAULT_DENY_REASON}: {token}")
        } else {
            format!("{DEFAULT_DENY_REASON}.")
        };
        let verdict_json = format!(
            r#"{{"action":"deny","deny_reason":"{deny_reason}","reference_id":"{reference_id}"}}"#
        );
        Some(ScreenerHit {
            index: idx,
            reference_id,
            token_preview: abbreviate_token(token),
            deny_reason,
            verdict_json,
        })
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out: [u8; 32] = outer.finalize().into();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_hash.as_mut_slice().zeroize();
    out
}

/// Constant-time slice comparison for fixed-length 32-byte MAC digests.
pub fn constant_time_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Produce a Standard Webhooks `v1,<base64>` signature header value for `{id}.{timestamp}.{body}`.
pub fn sign_standard_webhook(secret_key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> String {
    let mut signed_payload = Vec::with_capacity(id.len() + 1 + timestamp.len() + 1 + body.len());
    signed_payload.extend_from_slice(id.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(timestamp.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(body);
    let mac = hmac_sha256(secret_key, &signed_payload);
    format!("v1,{}", BASE64_STD.encode(mac))
}

/// Append newly minted JSON-safe tokens to a private `tokens.txt` registry file (deduplicated)
/// and harden owner-only OS ACLs on both parent directory and file (`Gans Shared-Memory Invariant`).
pub fn append_tokens_to_registry(path: &Path, new_tokens: &[String]) -> Result<usize> {
    for tok in new_tokens {
        if !is_anthropic_hook_safe_token(tok) {
            return Err(anyhow!(
                "refusing to register token incompatible with Anthropic Inference Hooks format"
            ));
        }
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create registry directory {}", parent.display()))?;
        enforce_owner_only_acl(parent, true)?;
    }

    let mut existing = BTreeSet::new();
    if path.exists() {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read existing registry {}", path.display()))?;
        for line in raw.lines().map(str::trim) {
            if !line.is_empty() && !line.starts_with('#') {
                existing.insert(line.to_string());
            }
        }
    }

    let mut to_append = Vec::new();
    for tok in new_tokens {
        if existing.insert(tok.clone()) {
            to_append.push(tok.as_str());
        }
    }

    let file_exists = path.exists();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open registry {}", path.display()))?;

    if !file_exists {
        writeln!(
            file,
            "# Taggant private honeytoken registry (do NOT expose to untrusted agents)"
        )?;
    }
    for tok in &to_append {
        writeln!(file, "{tok}")?;
    }
    file.flush()?;
    drop(file);

    enforce_owner_only_acl(path, false)?;
    Ok(to_append.len())
}
