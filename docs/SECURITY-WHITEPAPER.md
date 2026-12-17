# NEXV CLI Security Architecture & Cryptographic Whitepaper

## 1. Executive Summary

NEXV is a single-binary secret manager and AI-agent credential firewall written in Rust. It eliminates plaintext `.env` files from developer workspaces, stores long-term keys in OS-native keyrings, executes commands with locked-memory injection and cross-chunk streaming output redaction, records every secret operation in a tamper-evident local audit journal, and synchronizes encrypted state over an untrusted zero-knowledge relay.

## 2. Threat Model

NEXV defends against five primary threat vectors:

1. **Workspace Secret Exfiltration by AI Agents or Tools**: AI coding assistants read files in repositories and run shell tools. NEXV stores only non-secret schema metadata (`nexv.toml`) inside the repository; ciphertexts, audit databases, and key references live in a private `0700` directory outside the project tree (`NEXV_HOME` or OS local app data).
2. **Swap, Core Dump, and Heap Residue Leakage**: All plaintext secrets, device seeds, and DEKs are wrapped in `LockedBuffer` (`memmap2::MmapMut` + `mlock` / `VirtualLock` + `secrecy::SecretBox` + `zeroize::Zeroizing`). Workspace clippy rules forbid `String::from_utf8`, `String::from_utf8_lossy`, and `String::from_utf8_unchecked` across all crates to prevent accidental unprotected `String` allocations.
3. **Terminal & LLM Context Leakage**: If an allowed process prints a secret to `stdout` or `stderr`—whether raw, Base64-encoded, or URL-encoded—the streaming redactor replaces it with `<redacted:KEY_NAME>`, including secrets split across arbitrary 1-byte `read()` boundaries.
4. **Relay Server Compromise**: The sync relay (`nexv serve`) never receives DEKs, device private keys, or plaintext values. Compromise of the relay database reveals only public device keys, signed encrypted commits, and ciphertext blobs.
5. **Local Audit Tampering**: Modifying, deleting, reordering, or truncating rows in `audit-<fingerprint>.sqlite` breaks the BLAKE3 hash chain and Ed25519 signature verification (`nexv audit verify`).

## 3. Cryptographic Design & Domain Separation

```mermaid
flowchart TD
    Seed["32-byte Device Seed (OsRng / OS Keyring)"] -->|"HKDF-SHA256 salt='nexv/v1/device' info='ed25519'"| Ed["Ed25519 Signing Key"]
    Seed -->|"HKDF-SHA256 salt='nexv/v1/device' info='x25519'"| X25519["X25519 Wrapping Key"]
    Recovery["User Passphrase"] -->|"Argon2id (64 MiB, t=3, p=4) + 16B salt"| RecKey["32-byte Recovery Key"]
    DEK["256-bit Environment DEK"] -->|"HPKE Base (X25519 + HKDF-SHA256 + AES-256-GCM) info='nexv/v1/dek'"| Wrapped["Member.wrapped"]
    DEK -->|"AES-256-GCM + 96b CSPRNG Nonce + Item AAD"| Cipher["Item.sealed"]
    RecKey -->|"AES-256-GCM + Recovery Context AAD"| Backup["Recovery Kit"]
```

### 3.1 Device Identity & Project Identifiers

- **Device Identity (`crates/nexv-crypto/src/lib.rs`)**: Generated from a 32-byte OS CSPRNG (`OsRng`) seed. `HKDF-SHA256` with salt `b"nexv/v1/device"` derives two strictly separated 32-byte keys: `b"ed25519"` for signing and `b"x25519"` for HPKE key encapsulation.
- **Device Fingerprint**: `BLAKE3-derive_key("nexv/v1/device", signing_pub || wrapping_pub)` rendered as 64 lowercase hex characters.
- **Project Identifier (`crates/nexv-vault/src/config.rs`)**: `BLAKE3-derive_key("nexv/v1/project", owner_fingerprint || project_nonce)` where `project_nonce` is 16 random bytes (hex).

### 3.2 Three-Layer Envelope Encryption

1. **Device Custody (`crates/nexv-keyring`)**: Native OS Keychain / Credential Manager / Secret Service stores the 32-byte device seed under service `"dev.nexv.cli.v1"`. Headless servers use `--headless` to seal the seed under an Argon2id-derived key (`65,536` KiB memory, `3` iterations, `4` lanes) with AAD `b"nexv/v1/headless-device"`. On Linux, `nexv unlock --ttl <secs>` stores a per-session ephemeral wrapping key inside kernel `session` keyutils (`linux-keyutils`) with a kernel-enforced timeout up to 3600 seconds.
2. **Environment DEK Wrapping (`crates/nexv-vault/src/snapshot.rs`)**: Each `(project_id, environment)` snapshot holds a unique 256-bit symmetric DEK wrapped per authorized member via HPKE single-shot encryption (`X25519HkdfSha256`, `HkdfSha256`, `AesGcm256`, info `b"nexv/v1/dek"`). The HPKE AAD binds `"nexv/v1/member"`, `scope`, `epoch`, `name`, `device`, `role`, `expires`, and `oidc`.
3. **Item Encryption**: Each variable is encrypted with AES-256-GCM, a fresh 96-bit CSPRNG nonce, and item AAD `("nexv/v1/item", scope, epoch, name, version)`. `Snapshot::validate()` rejects duplicate nonces, case-insensitive variable collisions, version rollbacks, and epoch downgrades.

### 3.3 Key Rotation & Revocation

`nexv revoke <member>` creates a new `Snapshot` with `epoch + 1`, generates a fresh 256-bit DEK, re-wraps the new DEK only for remaining active members (preserving `expires` and `oidc` policies), and re-encrypts every active item under `epoch + 1`. `Delta::apply` on the relay rejects any membership removal, role change, expiration change, or OIDC policy change unless `epoch` strictly increases and all items + active member key envelopes rotate.

### 3.4 Offline Recovery Kit

`nexv recovery generate` derives a 256-bit key via Argon2id (`64 MiB`, `3` iterations, `4` lanes, random 16-byte salt) and seals the active DEK using AES-256-GCM bound to AAD `("nexv/v1/recovery", salt, snapshot)`. Restoring (`nexv recovery restore`) creates a fresh project ID, fresh DEK, and empty member/command ACLs so revoked members or stale approvals cannot be resurrected from backups.

## 4. Memory Hardening & Process Supervision

- **Page-Locked Allocations (`crates/nexv-crypto/src/memory.rs`)**: `LockedBuffer::new(len)` allocates private anonymous pages via `MmapMut::map_anon`, locks them with `mlock` (Unix) or `VirtualLock` (Windows), and wraps them in `SecretBox<Zeroizing<Pages>>`. Each `LockedBuffer` owns full OS pages so freeing one secret cannot affect locks on adjacent secrets. `Display` and `From<LockedBuffer> for String` fail at compile time (enforced by doctests).
- **Process Dump Hardening**: At startup (`harden_process()`), NEXV sets `RLIMIT_CORE = 0` on Unix, `PR_SET_DUMPABLE = 0` on Linux, and `PT_DENY_ATTACH` on macOS release builds (`not(debug_assertions)`).
- **Environment Isolation (`crates/nexv-runner/src/{unix.rs,windows.rs}`)**: Before spawning, `nexv run` strips `NEXV_*`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_URL`, `CI_JOB_JWT`, `CI_JOB_JWT_V2`, and `VAULT_TOKEN` from inherited variables. On Unix, the entire child environment block is staged inside a `LockedBuffer` passed to `posix_spawnp` and immediately dropped/zeroized before waiting on the child. Signals (`SIGINT`, `SIGTERM`, `SIGHUP`) are forwarded cleanly and exit codes propagate without shell invocation.

## 5. Streaming Cross-Chunk Redaction

`crates/nexv-runner/src/redactor.rs` builds a pattern set for every secret of length `>= MIN_REDACT_LEN` (`6` bytes):
- Raw bytes
- Standard Base64 (padded and unpadded)
- URL-safe Base64 (padded and unpadded)
- Percent-encoding (`RFC 3986` uppercase & lowercase hex, both `%20` and `+` form)

The matcher compiles a dense `aho_corasick::dfa::DFA` (with contiguous `NFA` fallback) with `.prefilter(false)` so `aho-corasick` never stores plaintext literals in heap prefilters, paired with SIMD `memchr`/`memchr2`/`memchr3` (1–3 start bytes) or a 256-entry boolean fast-skip mask (`>= 4` start bytes). Streaming I/O retains at most `hold = max_pattern_len - 1` trailing bytes across reads when outside the automaton start state, guaranteeing zero single-character leaks across arbitrary chunk boundaries and merging overlapping spans deterministically.

## 6. AI-Agent Firewall & Hooks

1. **Ancestor & Marker Inspection (`crates/nexv-agent-guard/src/lib.rs`)**: `Caller::inspect()` inspects environment markers (`NEXV_AGENT`, `CODEX_THREAD_ID`, `CODEX_SANDBOX`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CURSOR_AGENT`, `CURSOR_TRACE_ID`, `WINDSURF_AGENT`, `ANTIGRAVITY_AGENT`, `MCP_SESSION_ID`) and walks the OS parent PID chain up to PID 1 (`sysinfo`), defaulting to `restricted = true` if process ancestry is truncated or unrecognized (fail-closed).
2. **Restricted Execution Policy**: Restricted callers can execute only `list`, `audit`, `device show`, and `nexv run` for commands whose exact `argv` BLAKE3 digest (`("nexv/v1/run", argv)`) exists in `Snapshot.allowed` and passes `unsafe_command()` (blocking shells, `env`, `printenv`, `echo`, `nexv`, and `-c`/`-e`/`--eval` interpreter flags).
3. **Agent Hook Integration (`crates/nexv-agent-guard/src/hooks.rs`)**: `nexv agent guard --install` atomically installs pre/post hooks across `.claude/settings.json`, `.codex/hooks.json`, `.cursor/hooks.json`, and `.agents/hooks.json`, denying reads/writes of `.env*`, `nexv.toml`, `device.json`, `vault.sqlite`, hook configs, and environment dump commands.

## 7. Tamper-Evident Local Audit Journal

`crates/nexv-audit/src/lib.rs` maintains `audit-<fingerprint>.sqlite` in WAL mode (`synchronous = FULL`, `trusted_schema = OFF`, file mode `0600` / owner-only ACL) with `reject_update` and `reject_delete` SQLite triggers on `audit_events`. Each entry computes:

- `entry_hash = BLAKE3(prev_hash || JSON("nexv/v1/audit", position, event))`
- `signature = Ed25519_sign(entry_hash)`
- Signed `checkpoint` row witnessing `(position, digest)` under `"nexv/v1/checkpoint"` to detect tail truncation.

NEXV enforces a **write-ahead audit policy**: every secret-touching CLI handler commits the audit event before unlocking the DEK or spawning the child process. Any database write error or chain mismatch aborts access.

## 8. Zero-Knowledge Cloud Sync & OIDC Policy Gate

- **Authenticated Replay-Protected Transport (`crates/nexv-sync/src/protocol.rs`)**: Every relay packet contains `project`, `device`, `timestamp` (`|now - ts| <= 90s`), 16-byte random `nonce` (tracked in SQLite `seen` table with bounded capacity), `request`, optional `oidc_token`, and an Ed25519 `signature`.
- **Optimistic Concurrency & Signed History**: Each `Commit` chains via `previous` BLAKE3 commit hash, increments `revision`, and is signed by an authorized non-expired `Role::Admin` (or `project.owner` at genesis). Clients verify the entire commit chain locally before accepting remote heads.
- **Zero-Knowledge OIDC Policy Gate (`crates/nexv-sync/src/oidc.rs`)**: Machine injectors issued with `--oidc-issuer`, `--oidc-subject`, and `--oidc-audience` pin those claims into the wrapped DEK context. When syncing in CI, the workload attaches a short-lived OIDC JWT (from `NEXV_OIDC_TOKEN_FILE`, `NEXV_OIDC_TOKEN`, or GitHub Actions `ACTIONS_ID_TOKEN_REQUEST_URL`) signed inside the relay `Packet`. The relay fetches OIDC discovery/JWKS over HTTPS (`no redirects`, 256 KiB cap, 5-minute cache, 10s refresh cooldown) and verifies `RS256`/`RS384`/`RS512`/`ES256`/`ES384` signatures via `aws-lc-rs`, rejecting `"none"` / symmetric algorithms and checking `iss`, `sub`, `aud`, `exp`, `nbf`, and `iat`. Even if the masked `NEXV_MACHINE` seed leaks, an attacker without a valid workload OIDC assertion cannot pull commits from the relay.
- **Relay Operational Hardening (`crates/nexv-sync/src/relay.rs`)**: Multi-threaded worker pool with per-IP token-bucket rate limiting (`429 Retry-After: 60`), `GET /healthz`, loopback-only bind guard unless `--allow-non-loopback` is passed, and graceful `SIGINT`/`SIGTERM` shutdown.

## 9. Supply-Chain Security, Fuzzing & Verification

- **Strict Static Analysis**: Workspace enforces `unsafe_code = "deny"` (except audited syscall wrappers in `nexv-crypto/src/memory.rs`), `clippy::pedantic = "deny"`, `clippy::disallowed_methods = "deny"`, and `cargo-deny` (`deny.toml`).
- **Continuous Fuzzing (`fuzz/`)**: Four `cargo-fuzz` targets (`config`, `dotenv`, `packet`, `redactor`) run in scheduled CI to catch parser panics, chunk-boundary redaction regressions, and malformed packet handling.
- **Measured Benchmarks (`--release`, Apple Silicon)**:
  - Redactor throughput (20 × 32-byte secrets across 32 MiB): **651.43 MB/s** (workspace suite) / **825.92 MB/s** (isolated), meeting the **500 MB/s** SLA.
  - Local `nexv run` average overhead (20 iterations): **4.28 ms**, meeting the **< 10 ms** SLA.
- **Reproducible Releases**: `.github/workflows/release.yml` produces locked static Linux musl binaries (`.tar.gz`, `.deb`, `.rpm`), macOS Universal binaries, Windows MSVC binaries, `SHA256SUMS.txt`, keyless Sigstore Cosign bundles, and SLSA Level 3 provenance (`.intoto.jsonl`).
