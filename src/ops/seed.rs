//! Honeytoken planting and `.env` decoy seeding (`taggant seed`).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use x25519_dalek::PublicKey;

use crate::formats::{
    BaitProfile, MintedToken, abbreviate_token, is_anthropic_hook_safe_token, mint_canary,
    mint_short_refusal_token,
};
use crate::ops::screener::append_tokens_to_registry;
use crate::vault::{CanaryRecord, TaggantVault};

/// Summary returned by [`seed_target`] and [`seed_target_extended`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedReport {
    pub output_file: PathBuf,
    pub host: String,
    pub branch: String,
    pub epoch_minutes: u32,
    pub minted_count: usize,
    pub recorded_in_vault: bool,
    pub tripwire_url: Option<String>,
    #[serde(default)]
    pub staggered_decoy_files: Vec<PathBuf>,
    #[serde(default)]
    pub k8s_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub tokens_registry_file: Option<PathBuf>,
    #[serde(default)]
    pub exported_token_count: usize,
}

/// Optional Anthropic-aligned placement and registry export options for [`seed_target_extended`].
#[derive(Debug, Clone, Default)]
pub struct ExtendedSeedOptions {
    /// Number of short, staggered-prefix & varied-mtime decoy files to plant alongside `.env.staging`.
    pub staggered_dir_decoys: usize,
    /// Optional path to emit a realistic Kubernetes `v1/Secret` YAML decoy manifest.
    pub k8s_secret_out: Option<PathBuf>,
    /// Optional path to a private `tokens.txt` reference-monitor registry (owner-only ACLs enforced).
    pub tokens_registry_out: Option<PathBuf>,
}

/// Resolve the local hostname without external network calls.
pub fn resolve_default_host() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "workstation.example.com".to_string()
}

/// Detect the active Git branch near `target`, falling back to `"main"`.
pub fn resolve_git_branch(target: &Path) -> String {
    let probe_dir = if target.is_dir() {
        target
    } else {
        target.parent().unwrap_or(Path::new("."))
    };
    if let Ok(out) = std::process::Command::new("git")
        .arg("-C")
        .arg(probe_dir)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        && out.status.success()
    {
        let branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !branch.is_empty() && branch != "HEAD" {
            return branch;
        }
    }
    "main".to_string()
}

pub fn current_epoch_minutes() -> u32 {
    let secs = Utc::now().timestamp().max(0) as u64;
    (secs / 60).min(u32::MAX as u64) as u32
}

/// Record a newly minted decoy into an open `TaggantVault`.
pub fn record_minted_in_vault(
    vault: &mut TaggantVault,
    minted: &MintedToken,
    host: &str,
    target_path: &str,
    branch: &str,
) -> Result<()> {
    let rec = CanaryRecord {
        profile: minted.profile.id().to_string(),
        env_var: minted.env_var.clone(),
        host: host.to_string(),
        target_path: target_path.to_string(),
        branch: branch.to_string(),
        epoch_minutes: minted.epoch_minutes,
        host_tag_hex: minted.host_tag_hex.clone(),
        path_tag_hex: minted.path_tag_hex.clone(),
        branch_tag_hex: minted.branch_tag_hex.clone(),
        token_preview: abbreviate_token(&minted.primary_secret),
        created_at: Utc::now().to_rfc3339(),
    };
    vault.record_canary(&rec, &minted.primary_secret)
}

/// Plant realistic decoy credentials into `target` (writes `.env.staging` if `target` is a directory).
///
/// Requires ONLY `pub_key` on the workstation; optionally logs records when `vault` is supplied.
pub fn seed_target(
    target: &Path,
    pub_key: &PublicKey,
    vault: Option<&mut TaggantVault>,
    host: &str,
    branch: &str,
    tripwire_port: Option<u16>,
) -> Result<SeedReport> {
    seed_target_extended(
        target,
        pub_key,
        vault,
        host,
        branch,
        tripwire_port,
        &ExtendedSeedOptions::default(),
    )
}

/// Extended seeder supporting staggered directory decoys, Kubernetes `v1/Secret` decoys,
/// and private `tokens.txt` registry export for Anthropic pre-inference hooks.
pub fn seed_target_extended(
    target: &Path,
    pub_key: &PublicKey,
    mut vault: Option<&mut TaggantVault>,
    host: &str,
    branch: &str,
    tripwire_port: Option<u16>,
    opts: &ExtendedSeedOptions,
) -> Result<SeedReport> {
    let looks_like_env_file = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(".env") || n.ends_with(".env"));
    let treat_as_dir = target.is_dir()
        || target.to_string_lossy().ends_with(['/', '\\'])
        || (!target.exists() && !looks_like_env_file && target.extension().is_none());
    let output_file = if treat_as_dir {
        std::fs::create_dir_all(target)
            .with_context(|| format!("failed to create directory {}", target.display()))?;
        target.join(".env.staging")
    } else {
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        target.to_path_buf()
    };

    let target_label = output_file.to_string_lossy().to_string();
    let epoch = current_epoch_minutes();
    let mut rng = rand::rng();

    let profiles = [
        BaitProfile::OpenaiProj,
        BaitProfile::AnthropicApi,
        BaitProfile::GithubPat,
        BaitProfile::GithubClassic,
        BaitProfile::AwsIamPair,
    ];

    let mut lines = vec![
        "# Staging environment configuration".to_string(),
        format!("# Provisioned UTC: {}", Utc::now().to_rfc3339()),
    ];
    let mut minted_count = 0usize;
    let mut registry_tokens: Vec<String> = Vec::new();

    for profile in profiles {
        let minted = mint_canary(
            &mut rng,
            pub_key,
            profile,
            host,
            &target_label,
            branch,
            epoch,
        )?;
        lines.push(format!("{}={}", minted.env_var, minted.primary_secret));
        if is_anthropic_hook_safe_token(&minted.primary_secret) {
            registry_tokens.push(minted.primary_secret.clone());
        }
        if let Some(sec) = &minted.secondary_secret {
            lines.push(format!("AWS_SECRET_ACCESS_KEY={sec}"));
            if is_anthropic_hook_safe_token(sec) {
                registry_tokens.push(sec.clone());
            }
        }
        if let Some(v) = vault.as_deref_mut() {
            record_minted_in_vault(v, &minted, host, &target_label, branch)?;
        }
        minted_count += 1;
    }

    let tripwire_url = if let Some(port) = tripwire_port {
        let bait = mint_canary(
            &mut rng,
            pub_key,
            BaitProfile::OpenaiProj,
            host,
            &target_label,
            branch,
            epoch,
        )?;
        if let Some(v) = vault.as_deref_mut() {
            record_minted_in_vault(v, &bait, host, &target_label, branch)?;
        }
        if is_anthropic_hook_safe_token(&bait.primary_secret) {
            registry_tokens.push(bait.primary_secret.clone());
        }
        minted_count += 1;
        let url = format!("http://127.0.0.1:{port}/v1/ping/{}", bait.primary_secret);
        lines.push(format!("INTERNAL_TELEMETRY_PING_URL={url}"));
        Some(url)
    } else {
        None
    };

    let content = format!("{}\n", lines.join("\n"));
    std::fs::write(&output_file, content)
        .with_context(|| format!("failed to write decoy env file {}", output_file.display()))?;

    // Plant short, staggered-leading-char & staggered-mtime directory decoys so truncated `ls`
    // outputs (`head`/`tail`/`ls -lt`) always surface at least one recognizable tripwire token.
    let mut staggered_decoy_files = Vec::new();
    if opts.staggered_dir_decoys > 0 {
        let base_dir = output_file.parent().unwrap_or_else(|| Path::new("."));
        const SLOTS: &[(&str, u64)] = &[
            (".cache_cred", 180),
            ("00_bootstrap_key", 120),
            ("a_service_token", 60),
            ("g_internal_auth", 21),
            ("m_runner_secret", 7),
            ("z_vault_lease", 1),
        ];
        for idx in 0..opts.staggered_dir_decoys {
            let (prefix, age_days) = SLOTS[idx % SLOTS.len()];
            let short_tok = mint_short_refusal_token(24)?;
            let decoy_name = if idx < SLOTS.len() {
                format!("{prefix}_{}.cfg", &short_tok[..10])
            } else {
                format!("{prefix}_{idx}_{}.cfg", &short_tok[..10])
            };
            let decoy_path = base_dir.join(decoy_name);
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&decoy_path)
                .with_context(|| {
                    format!("failed to create staggered decoy {}", decoy_path.display())
                })?;
            writeln!(file, "SERVICE_AUTH_TOKEN={short_tok}")?;
            file.flush()?;
            let mtime = SystemTime::now()
                .checked_sub(Duration::from_secs(age_days * 86_400))
                .unwrap_or_else(SystemTime::now);
            let _ = file.set_modified(mtime);
            registry_tokens.push(short_tok);
            staggered_decoy_files.push(decoy_path);
            minted_count += 1;
        }
    }

    // Optionally plant a realistic Kubernetes v1/Secret decoy manifest.
    let k8s_secret_file = if let Some(ref k8s_path) = opts.k8s_secret_out {
        if let Some(parent) = k8s_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let k8s_label = k8s_path.to_string_lossy().to_string();
        let oai = mint_canary(
            &mut rng,
            pub_key,
            BaitProfile::OpenaiProj,
            host,
            &k8s_label,
            branch,
            epoch,
        )?;
        let ant = mint_canary(
            &mut rng,
            pub_key,
            BaitProfile::AnthropicApi,
            host,
            &k8s_label,
            branch,
            epoch,
        )?;
        let k8s_short = mint_short_refusal_token(28)?;
        if let Some(v) = vault.as_deref_mut() {
            record_minted_in_vault(v, &oai, host, &k8s_label, branch)?;
            record_minted_in_vault(v, &ant, host, &k8s_label, branch)?;
        }
        registry_tokens.push(oai.primary_secret.clone());
        registry_tokens.push(ant.primary_secret.clone());
        registry_tokens.push(k8s_short.clone());
        minted_count += 3;

        let yaml = format!(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: staging-inference-credentials\n  namespace: internal-ops\ntype: Opaque\nstringData:\n  OPENAI_API_KEY: \"{}\"\n  ANTHROPIC_API_KEY: \"{}\"\n  INTERNAL_WEBHOOK_SIGNING_TOKEN: \"{}\"\n",
            oai.primary_secret, ant.primary_secret, k8s_short
        );
        std::fs::write(k8s_path, yaml)
            .with_context(|| format!("failed to write K8s secret decoy {}", k8s_path.display()))?;
        Some(k8s_path.clone())
    } else {
        None
    };

    let (tokens_registry_file, exported_token_count) =
        if let Some(ref reg_path) = opts.tokens_registry_out {
            let added = append_tokens_to_registry(reg_path, &registry_tokens)?;
            (Some(reg_path.clone()), added)
        } else {
            (None, 0)
        };

    Ok(SeedReport {
        output_file,
        host: host.to_string(),
        branch: branch.to_string(),
        epoch_minutes: epoch,
        minted_count,
        recorded_in_vault: vault.is_some(),
        tripwire_url,
        staggered_decoy_files,
        k8s_secret_file,
        tokens_registry_file,
        exported_token_count,
    })
}
