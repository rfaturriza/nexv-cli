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
| `0.1.x` / `1.0.x` | Yes |

## Threat Model & Cryptographic Controls

NEXV enforces fail-closed security boundaries across eight crates (`unsafe_code = "deny"`, `clippy::pedantic = "deny"`, and disallowed `String::from_utf8*` in workspace lints):

1. **Device Custody**: 32-byte device seeds are generated from `OsRng` and stored in the native OS keyring (macOS Keychain, Windows Credential Manager, Linux Secret Service) or Argon2id-encrypted (`m=64 MiB, t=3, p=4`) headless key files.
2. **Envelope Encryption**: Per-environment 256-bit DEKs are wrapped with HPKE (`X25519HkdfSha256` / `HkdfSha256` / `AesGcm256`) bound to project scope, epoch, member name, public device keys, role, expiration, and OIDC policy. Individual secrets use AES-256-GCM with 96-bit random nonces and strict item AAD.
3. **Memory Hardening**: Secret buffers reside in page-aligned `LockedBuffer` mappings (`mlock` / `VirtualLock`) wiped via `zeroize` before release. Core dumps are disabled via `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0` (Linux), and `PT_DENY_ATTACH` (macOS release builds).
4. **AI-Agent Firewall**: `nexv-agent-guard` inspects parent process trees and environment markers to lock restricted agent sessions to approved commands only, and installs fail-closed pre/post hooks for Claude Code, Codex, Cursor, and Antigravity.
5. **Audit Non-Repudiation**: `nexv-audit` commits BLAKE3 hash-chained, Ed25519-signed events to WAL SQLite with append-only triggers before secret decryption or child spawning occurs.

## Known Operational Caveats

- **Copy-on-Write Filesystems & SSD Wear Leveling**: `nexv import --shred` overwrites regular files with zeros and syncs before unlinking, but APFS/Btrfs/ZFS snapshots, Time Machine backups, and SSD flash translation layers may retain prior blocks. Never commit secrets to Git before shredding.
- **macOS `PT_DENY_ATTACH`**: Enforced automatically in release builds (`not(debug_assertions)`). Debug builds omit `PT_DENY_ATTACH` so local developers and tests can attach debuggers.
- **Short Secrets (`< 6` bytes)**: To avoid widespread false positives on values like `true` or port numbers, `Redactor` (`MIN_REDACT_LEN = 6`) does not redact values shorter than 6 bytes and emits a warning to `stderr` on `set`/`import`.
- **Child Process Memory**: `nexv run` zeroizes parent buffers immediately after `posix_spawnp` / `Command::spawn`, but the child process itself necessarily holds its injected environment variables in its own address space and can still exfiltrate secrets over networks or files if untrusted code is approved.
- **Relay TLS**: `nexv serve` serves plain HTTP on loopback by default (`--allow-non-loopback` is required otherwise) and must run behind a TLS-terminating reverse proxy such as Caddy or Nginx in production.
