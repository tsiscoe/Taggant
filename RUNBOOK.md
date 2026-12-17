# Operational Runbook — Taggant (`taggant`)

**Repository:** `https://github.com/tsiscoe/Taggant.git`  
**Stack:** Pure Rust 2024 (`taggant` v0.1.0, `#![forbid(unsafe_code)]`) + SQLite WAL (`rusqlite` bundled) + X25519 / Custom Elligator2 / Argon2id / XChaCha20-Poly1305 + Tokio Loopback Tripwire + Ratatui v0.30 + Windows-latest CI  
**Last Verified:** 2026-12-16  
**Owner:** tsiscoe / Security Fleet Operations  
**Estimated Total Time:** 10–15 minutes (build, init vault, seed decoys, arm tripwire, autopsy/verify-fleet)

---

## 1. Operational Mental Model

Taggant plants decoy API keys and SSH keys that look identical to real credentials, hiding an Elligator2-encoded provenance capsule inside the token bytes. Because seeding uses only a public key, even a compromised build host cannot decrypt or forge custody records; when a decoy is leaked or hits the loopback tripwire, an offline autopsy recovers the exact host, path, and branch where it was planted.

### Core Technical Components

| Component | Mechanism | Threat Closed |
| :--- | :--- | :--- |
| **Asymmetric `Elligator2` Capsule Seeder (`mint` / `seed`)** | Encodes `host`, `path`, and `branch` provenance into an ephemeral `X25519` + `Elligator2` capsule encrypted strictly under `TaggantPubKey` (`taggant-pub-v1:...`), formatted to match `openai-proj`, `anthropic-api`, `github-pat`, `openssh-key`, `github-classic`, or `aws-iam-pair` profiles. | Build-host key compromise (seeding needs zero decryption privilege), attacker detection of fake keys |
| **Offline Autopsy & Fleet Gate (`autopsy` / `verify-fleet`)** | Decrypts suspect tokens or logs offline using the custody vault or `TaggantAutopsyKey` (`taggant-sec-v1:...`), and distinguishes verified Taggant decoys from unregistered real secret leaks during repo scans. | Slow attribution after a leak, false-positive noise vs. real credential exposure |
| **Loopback Tripwire (`watch`)** | Binds a local-only Tokio HTTP listener (`127.0.0.1:19470`) to catch probes against planted `INTERNAL_TELEMETRY_PING_URL` decoys and surface alerts in the 3-pane Ratatui v0.30 dashboard. | Silent exfiltration or local agent probing of staged `.env` files |

---

## 2. Staleness Tracking

| Watched File | Check Command | Affects |
| :--- | :--- | :--- |
| `Cargo.toml` | `git log -1 --format="%h %ci" -- Cargo.toml` | Binary (`taggant`), dependencies, edition |
| `Cargo.lock` | `git log -1 --format="%h %ci" -- Cargo.lock` | Locked crate versions, `cargo audit` |
| `src/cli.rs` | `git log -1 --format="%h %ci" -- src/cli.rs` | CLI subcommands, bait profiles, bind port |
| `.github/workflows/ci.yml` | `git log -1 --format="%h %ci" -- .github/workflows/ci.yml` | CI runner, lint, test, RustSec gate |

If any watched file was modified after the **Last Verified** date, re-verify the corresponding steps below.

---

## 3. Pre-Flight Checklist

- [ ] Windows host with Rust toolchain (`rustfmt`, `clippy`, `cargo`) installed
- [ ] Custody vault location confirmed (override with `--vault` or `TAGGANT_VAULT`) and `--keyring` enabled for Windows Credential Manager
- [ ] Seeding public key (`taggant-pub-v1:...`) exported for untrusted or remote hosts
- [ ] Loopback port `19470` (or custom `--bind` loopback address) available if running the tripwire listener

### How `TAGGANT_PASSPHRASE` & Autopsy Keys Are Secured (Disk, Memory & Telemetry)

| Surface | Protection Mechanism |
| :--- | :--- |
| **On Disk (`taggant.db`)** | `TAGGANT_PASSPHRASE` is never stored on disk. `Argon2id` (64 MiB, `t=3`, `p=4`) + `HKDF-SHA256` derive the vault key, sealing the `X25519` autopsy secret key and custody records with `XChaCha20-Poly1305` (192-bit random nonce + contextual AAD). Seeding hosts only hold `TaggantPubKey` (`taggant-pub-v1:...`), which cannot decrypt capsules. |
| **OS Keyring (`--keyring`)** | When `--keyring` is set, the vault passphrase is stored in and retrieved from Windows Credential Manager (`taggant-vault` / `default-passphrase`). |
| **In Process Memory** | `MasterSeed`, `X25519` static secrets, and decrypted key material implement `Zeroize` / `ZeroizeOnDrop` and are cleared after use. |
| **Output & Telemetry** | `export-key` suppresses the raw autopsy secret unless `--autopsy-secret` is explicitly passed, `watch` binds strictly to loopback (`127.0.0.1` / `[::1]`) with zero outbound telemetry, and `--json` autopsy/fleet outputs report provenance metadata without exposing the vault passphrase. |

---

## 4. Build, Lint & Test Verification (ETA: 3–5 min)

### Step 1: Run formatting, Clippy, and test suite (ETA: 3–4 min)

```powershell
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

`VERIFY:` All three commands exit `0` with zero Clippy warnings and all unit, integration, and proptest suites passing.

### Step 2: Build the release binary (ETA: 1–2 min)

```powershell
cargo build --locked --release
.\target\release\taggant.exe --help
```

`VERIFY:` `taggant.exe --help` exits `0` and lists `init`, `mint`, `seed`, `autopsy`, `verify-fleet`, `watch`, `tui`, `export-key`.

---

## 5. Vault Init, Minting & Seeding (ETA: 3–5 min)

### Step 3: Initialize custody vault and export seeding public key (ETA: 1 min)

```powershell
.\target\release\taggant.exe init --keyring --export-pub .\taggant.pub
```

`VERIFY:` `.\taggant.pub` contains a `taggant-pub-v1:...` string and `taggant.db` is initialized.

### Step 4: Mint a single decoy or seed a target `.env.staging` file (ETA: 1 min)

Mint a single token using only the public key (no vault decryption required):

```powershell
.\target\release\taggant.exe mint --profile openai-proj --pub-key .\taggant.pub --host "node-alpha" --path ".env.staging" --branch "main"
```

Or seed a decoy file with an embedded loopback tripwire URL. Note: `--pub-key` seeding is vaultless and does **not** record custody entries or context-label mappings in `taggant.db`—under public-key-only seeding, Step 6 `autopsy` returns hashed provenance tags instead of exact labels and `verify-fleet` classifies Tier-2 Vault-Indexed decoys (GitHub-classic / AWS) as unregistered secrets. Use `--keyring` (vault-backed seeding, omitting `--pub-key`) when full autopsy labels and `verify-fleet` matching are required:

```powershell
# Vault-backed seeding (required for exact autopsy labels and verify-fleet Tier-2 matching):
.\target\release\taggant.exe seed --keyring --target C:\GitHome\scratch\bait --host "node-alpha" --branch "main" --with-tripwire-port 19470

# Or public-key-only seeding (no vault decryption; hashed autopsy tags only):
.\target\release\taggant.exe seed --target C:\GitHome\scratch\bait --pub-key .\taggant.pub --host "node-alpha" --branch "main" --with-tripwire-port 19470
```

`VERIFY:` `C:\GitHome\scratch\bait\.env.staging` is created containing realistic decoy credentials and `INTERNAL_TELEMETRY_PING_URL=http://127.0.0.1:19470/v1/ping/...`.

---

## 6. Tripwire Listener, Autopsy & Fleet Sterility (ETA: 3–5 min)

### Step 5: Start the loopback canary tripwire listener (ETA: 1 min)

```powershell
.\target\release\taggant.exe watch --bind 127.0.0.1:19470
```

`VERIFY:` Listener binds strictly to `127.0.0.1:19470` and logs an alert whenever a planted `INTERNAL_TELEMETRY_PING_URL` is touched.

### Step 6: Run offline autopsy or fleet sterility verification (ETA: 1–2 min)

Autopsy a suspect log or token string:

```powershell
.\target\release\taggant.exe --json autopsy .\suspect.log
```

`VERIFY:` Output decodes the Elligator2 capsule and prints the exact `host`, `path`, and `branch` provenance.

Scan a repository to distinguish verified Taggant decoys from real unregistered secret leaks:

```powershell
.\target\release\taggant.exe --json verify-fleet --dir C:\GitHome\target-repo
```

`VERIFY:` Exits `0` if only verified Taggant canaries are present (pass `--fail-on-any` to fail even on verified canaries); exits non-zero if unregistered secret leaks are found.

Launch the 3-pane TUI dashboard:

```powershell
.\target\release\taggant.exe tui --keyring --autopsy-file .\suspect.log
```

`VERIFY:` Ratatui 3-pane custody, autopsy, and Merkle alert dashboard opens.

---

## 7. Incident Response & Rollback

### Canary Tripwire Fired (`watch` alert or leaked decoy found)
1. Run `taggant.exe --json autopsy <token-or-log>` to identify the exact `host`, `path`, and `branch` where the decoy was planted.
2. Treat that host/workspace as having experienced unauthorized credential exfiltration; inspect process/egress logs and rotate any real credentials on the same host.

### Unintended `seed` File Creation (Cleanup)
1. Remove the seeded `.env.staging` file from the target directory:
   ```powershell
   Remove-Item -Force C:\GitHome\scratch\bait\.env.staging
   ```
   `VERIFY:` `Test-Path C:\GitHome\scratch\bait\.env.staging` returns `False`.

### Air-Gapped Autopsy Key Backup (High-Sensitivity)
1. Only when setting up an offline/zero-DB autopsy station, export the secret key to an encrypted offline store:
   ```powershell
   .\target\release\taggant.exe export-key --keyring --autopsy-secret
   ```
   `VERIFY:` Store the `taggant-sec-v1:<hex>` key offline; never commit or paste it into an LLM prompt.

---

## 8. Escalation Matrix

| Level | Condition | Action |
| :--- | :--- | :--- |
| L1 | `verify-fleet` reports verified canaries in a staging directory | Expected if intentional; add `--fail-on-any` before public release |
| L2 | `verify-fleet` detects unregistered secret leaks | Block release, scrub with Clave, rotate exposed real credentials |
| L3 | `watch` tripwire fires or `autopsy` identifies a leaked canary | Isolate source `host`/`branch`, trigger Praetor sweep, rotate host secrets |
