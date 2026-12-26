# NEXV CLI

> **Languages**: **English** | [Bahasa Indonesia](docs/i18n/README.id.md) | [简体中文](docs/i18n/README.zh-CN.md) | [Español](docs/i18n/README.es.md) | [日本語](docs/i18n/README.ja.md) | [한국어](docs/i18n/README.ko.md) | [Français](docs/i18n/README.fr.md) | [Deutsch](docs/i18n/README.de.md) | [Português (BR)](docs/i18n/README.pt-BR.md) | [हिन्दी](docs/i18n/README.hi.md) | [العربية](docs/i18n/README.ar.md)
> **Website**: [https://nexv.rfaturriza.my.id/](https://nexv.rfaturriza.my.id/) · **AI Agent Setup**: [`docs/AGENT-SETUP.md`](docs/AGENT-SETUP.md) · [`llms.txt`](https://nexv.rfaturriza.my.id/llms.txt)

Single-binary secret manager and AI-agent credential firewall written in Rust. NEXV replaces plaintext `.env` files with runtime memory injection, OS keyring custody, locked memory (`mlock` / `VirtualLock` + `zeroize`), streaming output redaction, tamper-evident local audit logging, and zero-knowledge relay synchronization.

<p align="center">
  <img src="docs/assets/nexv-demo.gif" alt="NEXV CLI demo: AI-agent firewall blocking printenv, real-time <redacted:API_KEY> stdout masking, and nexv audit verify passing BLAKE3 + Ed25519 + ML-DSA-65 checks" width="840" />
</p>

## Architecture

```mermaid
flowchart LR
    Keyring["OS Keyring / Argon2id Headless"] -->|32B Seed -> HKDF| Identity["Ed25519+X25519 & ML-DSA-65+ML-KEM-768"]
    Identity -->|v2-pq-hybrid / v1 Unwrap| DEK["256-bit Environment DEK"]
    Vault["SQLite Vault (WAL, 0600)"] -->|AES-256-GCM + AAD| DEK
    DEK -->|LockedBuffer| Runner["nexv run Supervisor"]
    Audit["BLAKE3 + Ed25519 + ML-DSA-65 Checkpoints"] -->|Must Commit First| Runner
    Runner -->|Redacted stdout/stderr| Terminal["Developer / AI Agent"]
    Identity -->|Dual-Signed Delta + OIDC JWT| Relay["nexv serve Zero-Knowledge Relay"]
```

## Security Guarantees

- **Zero plaintext `.env` files on disk**: Project repositories contain only `nexv.toml` (project identity and required variable schema). Encrypted state lives outside the repo in a `0700` data directory (`NEXV_HOME` or OS local data dir).
- **Hardened secret memory**: Secrets and keys live in page-aligned `LockedBuffer` mappings (`mlock` on Unix, `VirtualLock` on Windows) wiped with `zeroize` before unmapping. Core dumps are disabled (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` on Linux, `PT_DENY_ATTACH` on macOS release builds).
- **AI-agent firewall**: Parent process inspection and pre/post tool hooks block `nexv get`, `nexv recovery`, `nexv revoke`, `printenv`, `env`, shells, and `.env` reads when invoked by coding agents (Claude Code, Codex, Cursor, Windsurf, Antigravity, MCP runners). Only explicitly allowed commands (`nexv agent allow -- <cmd>`) execute under `nexv run`.
- **Streaming DFA redaction**: Child `stdout` and `stderr` are scanned across chunk boundaries using a literal-prefilter-disabled DFA (`aho-corasick`) with sliding holdback window. Raw, Base64 (standard & URL-safe, padded & unpadded), and percent-encoded variants (`>= 6` bytes) are replaced with `<redacted:KEY_NAME>`.
- **Post-quantum hybrid envelope & crypto-agility (`v2-pq-hybrid`)**: New environments default to hybrid `X25519 + ML-KEM-768` (NIST FIPS 203) DEK wrapping combined via `HKDF-SHA256` with full transcript AAD binding, while keeping full backward compatibility with classical `v1` (`X25519`) vaults. Upgrade legacy vaults in place without re-encrypting items using `nexv vault upgrade --pq`.
- **Tamper-evident local audit + PQ checkpoints**: Every secret read, write, sync, and execution writes a BLAKE3 hash-chained, Ed25519-signed entry to `audit-<fingerprint>.sqlite` before any decryption or child spawn proceeds. Hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204) checkpoints are anchored automatically every 100 events or manually via `nexv audit checkpoint`.
- **Zero-knowledge cloud sync & OIDC Policy Gate**: `nexv serve` stores only signed commits (`Ed25519 + ML-DSA-65` dual-signed on `v2` devices), hybrid-wrapped DEKs, and AES-256-GCM ciphertexts. Optional OIDC policies bind `iss`, `sub`, and `aud` claims (verified via JWKS `RS256`/`RS384`/`RS512`/`ES256`/`ES384`) into each machine injector's wrapped DEK context.

## Measured Release SLAs

Measured in `--release` on Apple Silicon (macOS, verified identically on `v1.1.0` & `v1.2.0`):

- **Stream redaction throughput (20 distinct 32-byte secrets, 32 MiB stream)**: `1388.82 MB/s` against `>= 500 MB/s` SLA.
- **Local `nexv run` execution overhead (20-run average)**: `5.40 ms` against `< 10 ms` SLA.

## Installation

### Homebrew (macOS & Linux)

```sh
brew install rfaturriza/tap/nexv
```

### Scoop & WinGet (Windows)

```powershell
scoop bucket add rfaturriza https://github.com/rfaturriza/scoop-bucket
scoop install nexv
# or
winget install rfaturriza.nexv
```

### Debian / Ubuntu & RHEL / Fedora

Download `.deb` or `.rpm` packages from [GitHub Releases](https://github.com/rfaturriza/nexv-cli/releases).

### Build from Source

```sh
cargo build --release --locked --bin nexv
```

## Quickstart

```sh
# 1. Initialize device identity in OS Keyring and project metadata
nexv init

# 2. Import an existing .env file and overwrite/delete the plaintext source
nexv import .env --shred

# 3. Store or update a secret interactively (defaults to --env dev; use --env prod for production)
nexv set API_KEY
nexv set --env prod API_KEY
# Or pipe silently without saving the secret in shell history (zsh/bash):
read -rs "VAL?Secret: " && echo && printf '%s\n' "$VAL" | nexv set --env prod --stdin API_KEY && unset VAL

# 4. Run a command with secrets injected in child memory and redacted output
nexv run -- cargo test

# 5. Install AI coding agent guard hooks and approve safe agent commands
nexv agent guard --install
nexv agent allow -- cargo test

# 6. Verify the local cryptographic audit journal & create a hybrid PQ checkpoint
nexv audit verify
nexv audit checkpoint
nexv audit log --format jsonl

# 7. Inspect envelope suite, upgrade v1 vault, or run full diagnostics
nexv vault status
nexv vault upgrade --pq
nexv doctor
```

## Team Sync, Pairing & CI/CD OIDC

> **Hosted Free-Tier Zero-Knowledge Relay (`https://relay.rfaturriza.my.id`)**: Local offline mode remains the default (`nexv init`, `nexv set`, `nexv run` need no network). When you want encrypted multi-device sync without running a server first, run `nexv relay set --free` (saves `sync_url` opt-in inside `nexv.toml`) or pass `--url` / `NEXV_SYNC_URL`. Guardrails: Edge WAF (`403` on non-API routes), `120 req/min/IP`, `4 MiB` max packet, `250` commits/env (squash anytime via `nexv vault compact`), `5 MiB` storage/env, `64` invites/env, and `100k req/day` platform allowance — with D1-backed Pro/Team quotas ready in [`docs/PRO-TIER-ARCHITECTURE.md`](docs/PRO-TIER-ARCHITECTURE.md).

```sh
# Opt in to the hosted Free-Tier zero-knowledge relay and verify health/quotas
nexv relay set --free
nexv relay status
nexv sync

# Or run your own self-hosted relay behind a TLS reverse proxy (Caddy/Nginx)
nexv serve --bind 127.0.0.1:7474 --workers 4 --rate-limit 120 --data /var/lib/nexv

# On a new device, publish a 10-minute pairing code
nexv --url https://relay.rfaturriza.my.id device pair

# On an admin device, grant access after verifying fingerprint out of band
nexv --env prod --url https://relay.rfaturriza.my.id grant alice --code <CODE> --fingerprint <FP> --role injector

# Revoke a member (rotates DEK locally + bumps epoch) and optionally squash relay history
nexv --env prod --url https://relay.rfaturriza.my.id revoke alice
nexv --env prod vault compact
```

### GitHub Actions & GitLab CI (Zero-Knowledge OIDC Policy Gate)

Issue a TTL-bounded machine injector pinned to a repository OIDC subject and audience:

```sh
nexv --env prod --url https://relay.rfaturriza.my.id machine issue github-prod \
  --ttl 3600 \
  --oidc-issuer https://token.actions.githubusercontent.com \
  --oidc-subject "repo:rfaturriza/nexv-cli:environment:prod" \
  --oidc-audience "https://relay.rfaturriza.my.id" > machine-seed.hex
```

Store `NEXV_MACHINE` in CI secrets, set `NEXV_SYNC_URL` and `NEXV_OIDC_AUDIENCE` (use your self-hosted URL if running your own relay), grant `id-token: write`, and run:

```yaml
- uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
- run: nexv --env prod run -- ./deploy.sh
  env:
    NEXV_MACHINE: ${{ secrets.NEXV_MACHINE }}
    NEXV_SYNC_URL: https://relay.rfaturriza.my.id
    NEXV_OIDC_AUDIENCE: https://relay.rfaturriza.my.id
```

NEXV also supports HashiCorp Vault JWT auth via `NEXV_OIDC_VAULT_URL`, `NEXV_OIDC_ROLE`, and `NEXV_OIDC_PATH`, as well as explicit `--headless` passphrase mode (`nexv unlock --ttl 300` / `nexv lock` on Linux kernel keyutils).

## Self-Hosting the Sync Relay

- **Cloudflare Workers + Durable Objects (SQLite, Free Tier compatible)**: See [`cloud/cf-relay/README.md`](cloud/cf-relay/README.md) (`npx cf deploy`).
- **VPS / Container (`nexv serve`)**: See [`Dockerfile`](Dockerfile), [`deploy/nexv-relay.service`](deploy/nexv-relay.service), and [`deploy/Caddyfile.example`](deploy/Caddyfile.example) for non-root container and systemd deployments behind TLS termination.

## Documentation & Security

- AI Agent Setup Prompt (`llms.txt` & copy widget): [`docs/AGENT-SETUP.md`](docs/AGENT-SETUP.md)
- Full CLI & Environment Reference: [`docs/CLI-REFERENCE.md`](docs/CLI-REFERENCE.md)
- Relay Deployment, Team RBAC & CI/CD OIDC Guide: [`docs/DEPLOYMENT-AND-CICD.md`](docs/DEPLOYMENT-AND-CICD.md)
- Zero-Knowledge Pro & Team Tier Architecture: [`docs/PRO-TIER-ARCHITECTURE.md`](docs/PRO-TIER-ARCHITECTURE.md)
- Launch Checklist & Community Drafts: [`docs/LAUNCH-PLAYBOOK.md`](docs/LAUNCH-PLAYBOOK.md)
- Cryptographic & Systems Whitepaper: [`docs/SECURITY-WHITEPAPER.md`](docs/SECURITY-WHITEPAPER.md)
- Vulnerability Reporting & Threat Model: [`SECURITY.md`](SECURITY.md)

## License

Dual-licensed under [`MIT`](LICENSE-MIT) or [`Apache-2.0`](LICENSE-APACHE).
