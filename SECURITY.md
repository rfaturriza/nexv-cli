# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **rfaturriza@gmail.com** or through GitHub Private Vulnerability Reporting at `https://github.com/rfaturriza/nexv-cli/security/advisories/new`. Do not open public GitHub issues for undisclosed security bugs.

Include:
- Affected version or commit hash and operating system / architecture.
- Minimal reproduction steps or proof of concept.
- Assessment of impact (plaintext leakage, authentication bypass, audit forgery, or agent guard bypass).

We acknowledge reports within 48 hours and aim to ship coordinated fixes before public disclosure.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` / `1.0.x` / `1.1.x` / `1.2.x` | Yes |

## Threat Model & Cryptographic Controls

NEXV enforces fail-closed security boundaries across eight crates (`unsafe_code = "deny"`, `clippy::pedantic = "deny"`, and disallowed `String::from_utf8*` in workspace lints):

1. **Device Custody**: 32-byte (256-bit) device seeds are generated from `OsRng` and stored as compact 32-byte blobs in the native OS keyring (macOS Keychain, Windows Credential Manager—well under its 2,560-byte blob limit—and Linux Secret Service) or Argon2id-encrypted (`m=64 MiB, t=3, p=4`) headless key files. Inside `Identity::from_seed`, classical `Ed25519`/`X25519` keys and post-quantum `ML-KEM-768` (`64`-byte `d || z` seed) / `ML-DSA-65` (`32`-byte `xi` seed) keys are deterministically expanded via `HKDF-SHA256` from that 256-bit master seed inside `LockedBuffer`/`Zeroizing` memory and wiped immediately after use—providing at least 128-bit post-quantum security against Grover search.
2. **Crypto-Agile Hybrid Envelope Encryption (`v1` & `v2-pq-hybrid`)**: New environments default to `v2-pq-hybrid`, combining `X25519HkdfSha256` and NIST FIPS 203 `ML-KEM-768` via `HKDF-SHA256` bound to the full KEM ciphertext + public-key transcript digest, then wrapping each member's 256-bit DEK with AES-256-GCM bound to project scope, epoch, member name, public device keys, role, expiration, and OIDC policy. Legacy `v1` HPKE envelopes remain readable seamlessly and can be upgraded monotonically via `nexv vault upgrade --pq`. Individual secrets use AES-256-GCM with 96-bit random nonces and strict item AAD.
3. **Memory Hardening**: Secret buffers reside in page-aligned `LockedBuffer` mappings (`mlock` / `VirtualLock`) wiped via `zeroize` before release. Core dumps are disabled via `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` (Linux), and `PT_DENY_ATTACH` (macOS release builds).
4. **AI-Agent Firewall**: `nexv-agent-guard` inspects parent process trees and environment markers to lock restricted agent sessions to approved commands only, and installs fail-closed pre/post hooks for Claude Code, Codex, Cursor, and Antigravity that block secret access, shell dumpers, and session-detaching wrappers (`setsid`, `nohup`, `disown`, `script`, `unshare`).
5. **Audit Non-Repudiation**: `nexv-audit` commits BLAKE3 hash-chained, Ed25519-signed events to WAL SQLite with append-only triggers before secret decryption or child spawning occurs, and anchors periodic (every 100 events) or manual (`nexv audit checkpoint`) dual-signed `Ed25519 + ML-DSA-65` (NIST FIPS 204) checkpoints.

## Known Operational Caveats

- **Copy-on-Write Filesystems & SSD Wear Leveling**: `nexv import --shred` overwrites regular files with zeros and syncs before unlinking, but APFS/Btrfs/ZFS snapshots, Time Machine backups, and SSD flash translation layers may retain prior blocks. Never commit secrets to Git before shredding.
- **macOS `PT_DENY_ATTACH`**: Enforced automatically in release builds (`not(debug_assertions)`). Debug builds omit `PT_DENY_ATTACH` so local developers and tests can attach debuggers.
- **Short Secrets (`< 6` bytes)**: To avoid widespread false positives on values like `true` or port numbers, `Redactor` (`MIN_REDACT_LEN = 6`) does not redact values shorter than 6 bytes and emits a warning to `stderr` on `set`/`import`.
- **Child Process Memory & Windows `Command::env`**: `nexv run` zeroizes parent `LockedBuffer` memory immediately after `posix_spawnp` (Unix) or `Command::spawn` (Windows). On Windows (`crates/nexv-runner/src/windows.rs`), variables are validated as UTF-8 and passed through `std::process::Command::env`, which copies values into `Command`'s internal heap map without explicit zeroization on `drop` (an intentional trade-off to uphold `unsafe_code = "deny"` across the workspace). In addition, the child process itself holds its injected environment variables in its own address space and can exfiltrate secrets over networks or files if untrusted code is approved.
- **Same-UID Agent Attribution Boundary (`setsid` + `env -i`)**: `Caller::inspect()` provides conservative defense-in-depth for agent sessions sharing the operator's OS user account, not a kernel sandbox boundary. If an unhooked process or arbitrary script runs under the same OS UID, it can call `setsid` and `env -i` (for example via `setsid env -i bash -c`) to reparent to PID 1 with stripped environment markers. For adversarial or untrusted code execution, isolate agents in a separate OS user, container, or VM without admin keyring access, and provision the workspace identity with `Role::Injector` (`nexv grant <member> --role injector`), which enforces non-admin `nexv run` restrictions cryptographically and in vault policy regardless of process ancestry.
- **Relay TLS**: `nexv serve` serves plain HTTP on loopback by default (`--allow-non-loopback` is required otherwise) and must run behind a TLS-terminating reverse proxy such as Caddy or Nginx in production.

## Acknowledgements

- Thanks to Ugur Celik (`@ucsurf`) for reporting the same-UID `setsid` + `env -i` caller attribution boundary (CWE-863).
