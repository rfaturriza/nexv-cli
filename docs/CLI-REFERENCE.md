# NEXV CLI Reference

> 🌐 Available languages: [English](CLI-REFERENCE.md) • [Main README](../README.md) • [Bahasa Indonesia](i18n/README.id.md) • [简体中文](i18n/README.zh-CN.md) • [Español](i18n/README.es.md) • [日本語](i18n/README.ja.md) • [한국어](i18n/README.ko.md) • [Français](i18n/README.fr.md) • [Deutsch](i18n/README.de.md) • [Português (BR)](i18n/README.pt-BR.md) • [हिन्दी](i18n/README.hi.md) • [العربية](i18n/README.ar.md)

Complete command-line, environment variable, exit code, and storage layout reference for `nexv`.

---

## Global Options

Global flags apply before or after subcommands:

| Flag | Default | Description |
| --- | --- | --- |
| `--env <ENV>` | `dev` | Target environment (`1..=64` ASCII alphanumeric, `_`, `-`). |
| `--url <URL>` | `NEXV_SYNC_URL` / `nexv.toml` | Relay HTTPS origin (e.g., hosted Free-Tier `https://relay.rfaturriza.my.id` or self-hosted / numeric loopback `http://127.0.0.1:<port>`). Overrides `sync_url` in `nexv.toml`. |
| `--headless` | `false` | Create/open a passphrase-encrypted `device.json` instead of the OS keyring. |
| `--passphrase-stdin` | `false` | Read the headless device passphrase from the first line of `stdin`. |
| `-h`, `--help` | — | Print help information. |
| `-V`, `--version` | — | Print version (`nexv 1.2.0`). |

---

## Command Surface

### Initialization & Device Identity

#### `nexv init`
Initializes a device identity (OS keyring or `--headless`) if none exists, creates `nexv.toml` (or registers a new `--env` on an existing project owned by the active device), and initializes the encrypted local environment in `vault.sqlite`.

#### `nexv doctor`
Verifies data directory permissions, active device identity & PQ readiness, the full tamper-evident audit journal + hybrid PQ checkpoints, installed AI-agent hooks, active `--env` vault suite/epoch/member status, and configured relay `/healthz` + scope quota headroom (warning automatically when `revision >= 80%` of `max_commits_per_scope`). Works cleanly both before and after `nexv init`, and is allowed in read-only AI-agent & CI sessions.

#### `nexv device show`
Prints the 64-character hex BLAKE3 device fingerprint derived from the device's hybrid identity (`Ed25519 + X25519 + ML-KEM-768 + ML-DSA-65` via `pairing_fingerprint()`, while preserving canonical classical `v1` lookup keys internally). Allowed in restricted AI-agent sessions.

#### `nexv vault status`
Displays the active environment's cryptographic suite (`v1` or `v2-pq-hybrid`), current key `epoch`, variable count, and each member's role, classical/hybrid status (`v1-classical-only` vs `v2-pq-hybrid`), and key fingerprint. Allowed in restricted AI-agent sessions.

#### `nexv vault upgrade --pq [--rotate-dek]`
Monotonically upgrades a legacy `v1` environment vault in place to `v2-pq-hybrid` (`X25519 + ML-KEM-768`):
- Automatically promotes the invoking admin device's own `v1` member record to its deterministically derived PQ public keys.
- **Fails closed** if any other team member or machine identity lacks ML-KEM-768 public keys, listing blocking member names cleanly.
- Re-wraps the existing environment DEK without re-encrypting item ciphertexts (or rotates to a new 256-bit DEK and increments `epoch` when `--rotate-dek` is passed), and idempotently migrates local SQLite schema.

#### `nexv vault compact`
Synchronizes with the configured relay and replaces all prior commits `1..N` in the remote environment scope with a single owner-signed `nexv/v2/checkpoint` commit (`revision = N + 1`, dual-signed `Ed25519 + ML-DSA-65`). Requires the project owner device and an active `Admin` role, verifies exact snapshot state equality (`epoch`, `counter`, `alg_suite`, `members`, `items`, `allowed` remain unchanged), and frees commit quota headroom on Free Tier relays.

#### `nexv device pair [<CODE> --fingerprint <FP> [--name <NAME>]]`
- Without `<CODE>`: generates and publishes a 10-minute single-use pairing code to the configured relay and prints the code plus local device fingerprint.
- With `<CODE> --fingerprint <FP>`: called by an admin device to verify and authorize a second admin device (`--name` defaults to `device-<first-12-hex>`).

---

### Secret Management

Limits enforced across `set`, `import`, and `Snapshot`:
- Variable names: `1..=128` ASCII alphanumeric or `_`, cannot start with a digit, case-insensitive unique per environment, cannot start with `NEXV_` (reserved).
- Max variables per environment: `256`.
- Max single value: `64 KiB` (`65,536` bytes), valid UTF-8 with no NUL bytes.
- Max total plaintext size per environment: `256 KiB` (`262,144` bytes).

#### `nexv set <NAME> [--stdin]`
Stores or updates `<NAME>` in the current `--env`. Prompts securely via controlling TTY by default, or reads one line (stripping trailing `\r\n` / `\n`) with `--stdin` to avoid shell history exposure. Emits a `stderr` warning if the value is shorter than `6` bytes (excluded from streaming redaction).

#### `nexv get <NAME>`
Decrypts `<NAME>` and writes its value followed by a newline to `stdout`. Requires `Admin` or `Viewer` role and is **blocked** in AI-agent sessions and for `Injector` roles.

#### `nexv list`
Prints variable names and version numbers (`<NAME>\tv<VERSION>`) without decrypting values. Allowed in AI-agent sessions.

#### `nexv rm <NAME>`
Removes `<NAME>` from the local encrypted snapshot and updates `nexv.toml`.

#### `nexv import [FILE] [--shred] [--replace]`
Imports literal UTF-8 dotenv assignments from `FILE` (defaults to `.env`) into the active `--env`.
- Supports `export KEY=VAL`, single quotes, double quotes (`\n`, `\r`, `\t`, `\"`, `\\`, `\$`), inline `#` comments, and UTF-8 BOM. Rejects shell interpolation, NUL bytes, and case-insensitive duplicates atomically before any vault change.
- `--replace`: permits overwriting existing keys.
- `--shred`: exclusively locks the source file, rejects hard links/symlinks, commits the vault + `nexv.toml` first, verifies the source BLAKE3 hash hasn't changed, overwrites with zeros + `fsync`, and unlinks `FILE`.

---

### Runtime Execution & AI-Agent Firewall

#### `nexv run -- <COMMAND...>`
1. Commits a write-ahead audit event (`actor_type = human | ai_agent | machine`) before unlocking secrets.
2. If running as an AI agent or `Injector` role, verifies the command is NOT an unsafe shell/dumper (`unsafe_command`) AND its exact `argv` BLAKE3 digest is in `Snapshot.allowed`.
3. Checks every variable listed in `nexv.toml` `[required.<env>]` exists.
4. Decrypts secrets into page-locked `LockedBuffer`s, strips private `NEXV_*` / CI tokens, injects secrets directly into the child's environment without a shell, drops parent secret buffers before `wait()`, forwards `SIGINT`/`SIGTERM`/`SIGHUP`, and redacts `stdout`/`stderr` in real time (`>= 6` byte secrets, Base64 standard/URL-safe, and percent-encoded variants).

#### `nexv agent guard --install`
Atomically merges fail-closed `PreToolUse`/`PostToolUse` hooks and deny rules into:
- `.claude/settings.json` (Claude Code)
- `.codex/hooks.json` (Codex CLI)
- `.cursor/hooks.json` (Cursor)
- `.agents/hooks.json` (Antigravity)

Refuses symlinks and malformed JSON while preserving unrelated settings.

#### `nexv agent allow -- <COMMAND...>` / `nexv agent deny -- <COMMAND...>`
Adds or removes an exact `argv` digest (`BLAKE3("nexv/v1/run", argv)`) in the environment's signed allowlist. `agent allow` rejects shells (`sh`, `bash`, `zsh`, `fish`, `dash`, `csh`, `cmd`, `pwsh`, `powershell`), dumpers (`env`, `printenv`, `set`, `export`, `echo`, `nexv`), and eval flags (`-c`, `-e`, `-p`, `--eval`, `--print`, `-Command`).

---

### Audit Journal

#### `nexv audit verify`
Validates every row in `audit-<fingerprint>.sqlite` from genesis: canonical JSON round-trip, monotonic positions, `prev_hash` / `entry_hash` (`BLAKE3`), Ed25519 row signatures, the signed high-water `checkpoint` row, and all dual-signed `Ed25519 + ML-DSA-65` `pq_checkpoints` anchors (reporting verified event count and hybrid PQ checkpoint count).

#### `nexv audit checkpoint`
Appends an explicit dual-signed (`Ed25519 + ML-DSA-65`) hybrid post-quantum checkpoint anchoring the current audit journal chain head (automatic checkpoints also anchor every `100` events).

#### `nexv audit log [FLAGS]`
Verifies the full chain first, then filters and exports events:
- `--project <ID>`, `--environment <ENV>`, `--actor <human|ai_agent|machine>`, `--variable <NAME>`
- `--since <RFC3339>`, `--until <RFC3339>` (inclusive bounds)
- `--format <text|jsonl|sarif>` (default `text`; `sarif` emits SARIF `2.1.0` JSON)

---

### Team Sync, RBAC & CI Machines

> Synchronization is strictly opt-in (local offline storage stays the default). When `--url` / `NEXV_SYNC_URL` is set to the hosted Free-Tier Cloudflare Workers + Durable Objects relay (`https://relay.rfaturriza.my.id`), limits are `120 req/min/IP`, `4 MiB` max packet, `250` commits/env, `5 MiB` storage/env, `64` active invitations/env, and `100k req/day` platform allowance. Self-hosting remains supported via [`cloud/cf-relay/`](../cloud/cf-relay/README.md) or `nexv serve`.

#### `nexv relay <status|set|clear>`
Manages the optional opt-in `sync_url` field in `nexv.toml` (`project_id` stays unchanged):
- `nexv relay status`: prints saved `nexv.toml` `sync_url`, CLI/env overrides (`--url` / `NEXV_SYNC_URL`), and probes `<origin>/healthz` for version, tier, protocol, and quotas. Allowed in restricted AI-agent sessions.
- `nexv relay set --free` / `nexv relay set <URL>`: validates HTTPS origin (or loopback HTTP), logs an audit event, and saves `sync_url` atomically in `nexv.toml` (requires Admin or project owner).
- `nexv relay clear`: removes `sync_url` from `nexv.toml` and restores local offline default mode.

#### `nexv sync [--accept-remote]`
Pulls signed commits from `--url` / `NEXV_SYNC_URL`, verifies Ed25519 + ML-DSA-65 author signatures (for `v2` devices), commit hash chain, monotonic `alg_suite`, and DEK rotation rules locally, and pushes local dirty commits when no conflict exists (`<= 4 MiB` packet limit). Use `--accept-remote` to discard unpushed local edits after inspecting remote conflicts.

#### `nexv grant <MEMBER> --code <CODE> --fingerprint <FP> [--role <admin|viewer|injector>]`
Redeems a peer's dual-signed pairing invitation on the relay, verifies `pairing_fingerprint()` match, wraps the environment DEK via hybrid `X25519 + ML-KEM-768` (`v2-pq-hybrid`) for PQ peers (or HPKE `v1` for classical `v1` vaults/peers), and publishes membership (default role: `injector`).

#### `nexv revoke <MEMBER>`
Removes `<MEMBER>`, bumps `epoch`, generates a fresh 256-bit DEK, re-wraps it only for remaining active members, re-encrypts all items locally, and pushes the rotation commit if `--url` is configured.

#### `nexv members`
Lists registered members, roles, and device fingerprints for the active `--env`.

#### `nexv machine issue <NAME> [--ttl <SECS>] [--oidc-issuer <URL> --oidc-subject <SUB> --oidc-audience <AUD>]`
Creates a short-lived `Role::Injector` seed (`ttl` `1..=86400`, default `900`), writes the 64-char hex seed to piped `stdout` (refuses interactive terminals), syncs the wrapped DEK to the relay, and optionally pins an HTTPS OIDC policy (`--oidc-issuer` without trailing `/`, `--oidc-subject`, `--oidc-audience`).

---

### Offline Recovery, Linux Headless Sessions & Relay

#### `nexv recovery generate <FILE> [--stdin]` / `nexv recovery restore <FILE> [--stdin]`
Generates or restores an offline Argon2id-encrypted recovery bundle (`>= 12`-byte passphrase). `restore` must target a directory without `nexv.toml` and generates a new `project_id`, fresh DEK, and clean ACLs.

#### `nexv serve [FLAGS]`
Runs the zero-knowledge sync relay HTTP server:
- `--bind <ADDR>` (default `127.0.0.1:7474`)
- `--data <DIR>` (required; stores `relay.sqlite` in `0700` dir)
- `--allow-non-loopback` (required if `--bind` is not `127.0.0.1` / `::1`; terminate TLS upstream)
- `--workers <N>` (default `4`, clamped `1..=64`)
- `--rate-limit <RPM>` (default `120` requests/min per client IP; `0` disables)

#### `nexv unlock [--ttl <SECS>]` / `nexv lock` *(Linux only)*
Caches an ephemeral wrapping key in the Linux kernel session keyring (`linux-keyutils`) for `1..=3600` seconds (default `300`) so headless SSH sessions don't reprompt on every command, or revokes it immediately with `nexv lock`.

---

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `NEXV_HOME` | Override private storage directory (must be absolute, enforced mode `0700` / owner ACL). |
| `NEXV_SYNC_URL` | Default relay HTTPS URL when `--url` is omitted. |
| `NEXV_MACHINE` | 64-char hex seed for ephemeral CI machine identity (stripped from child envs). |
| `NEXV_OIDC_TOKEN` | Direct OIDC JWT string for Zero-Knowledge OIDC Policy Gate. |
| `NEXV_OIDC_TOKEN_FILE` | Path to projected OIDC JWT file (e.g., Kubernetes / GitLab CI). |
| `NEXV_OIDC_AUDIENCE` | Audience requested from GitHub Actions (`ACTIONS_ID_TOKEN_REQUEST_URL`). |
| `NEXV_OIDC_VAULT_URL` | HashiCorp Vault origin when bootstrapping `nexv_machine` via `/v1/auth/jwt/login`. |
| `NEXV_OIDC_ROLE` | HashiCorp Vault JWT role name. |
| `NEXV_OIDC_PATH` | HashiCorp Vault KV v2 path (alphanumeric, `_`, `-`, `/`) holding `nexv_machine`. |
| `NEXV_AGENT` | Explicit marker forcing restricted AI-agent mode (additive with parent PID inspection). |

In addition to all `NEXV_*` variables, `nexv run` strips `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_URL`, `CI_JOB_JWT`, `CI_JOB_JWT_V2`, and `VAULT_TOKEN` before spawning child processes.

---

## Exit Codes & Disk Layout

- **Exit codes**: `0` on success, `1` on CLI/security/crypto failure, or the exact child exit code (`128 + signal` when terminated by a Unix signal) from `nexv run`.
- **Project directory**: `nexv.toml` (project ID, nonce, owner public keys, optional `sync_url`, required variable names per environment), optional `.claude/settings.json`, `.codex/hooks.json`, `.cursor/hooks.json`, `.agents/hooks.json`.
- **Private directory (`NEXV_HOME`)**: `device.json`, `vault.sqlite`, `audit-<fingerprint>.sqlite`, `operation.lock`, `device.lock`, and Linux `session.json`.
