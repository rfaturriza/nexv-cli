# NEXV CLI Launch Playbook & `crates.io` Checklist

Ready-to-publish launch assets and release checklist for **NEXV CLI (`v1.2.0`)**.

- **Landing Page**: `https://rfaturriza.github.io/nexv-cli/`
- **Repository**: `https://github.com/rfaturriza/nexv-cli`
- **Live Free-Tier Relay**: `https://relay.rfaturriza.my.id/healthz`

---

## 1. Pre-Launch & `crates.io` Checklist

- [x] `v1.2.0` Rust workspace passes `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked`.
- [x] `cargo publish --workspace --dry-run --locked` packages and verifies all 8 workspace crates cleanly.
- [x] `cloud/cf-relay/` deployed on `https://relay.rfaturriza.my.id` with Edge WAF (`403` scanner block), D1 entitlements (`6858d2d6-7156-4a6a-a097-3dee3076fb34`), and `9/9` `workerd` tests.
- [x] GitHub Actions `CI`, `cf-relay`, `Deploy GitHub Pages`, live OIDC Policy Gate smoke test, and `Release` (`v1.2.0`) green.
- [x] Homebrew (`rfaturriza/homebrew-tap`) and Scoop (`rfaturriza/scoop-bucket`) synced to `v1.2.0`.
- [ ] Optional: Publish crates to `crates.io` in topological dependency order (requires `CARGO_REGISTRY_TOKEN` via `cargo login`):
  ```sh
  cargo publish -p nexv-crypto --locked
  cargo publish -p nexv-vault --locked
  cargo publish -p nexv-agent-guard --locked
  cargo publish -p nexv-runner --locked
  cargo publish -p nexv-audit --locked
  cargo publish -p nexv-keyring --locked
  cargo publish -p nexv-sync --locked
  cargo publish -p nexv-cli --locked
  ```

---

## 2. Show HN Draft

**Title:** `Show HN: NEXV – Single-binary Rust secret manager & AI-agent firewall with ML-KEM-768`

**Body:**
> Hey HN, I built NEXV (`https://github.com/rfaturriza/nexv-cli`), an open-source (MIT/Apache-2.0) Rust CLI designed around a specific problem: coding agents (Claude Code, Codex, Cursor, Antigravity) happily read `.env` files, run `printenv`, or accidentally print secret values into LLM context logs.
>
> Instead of storing plaintext `.env` files in the repo, NEXV keeps secrets outside your workspace in OS keyring + AES-256-GCM SQLite (`vault.sqlite`), expands keys inside page-locked `mlock`/`VirtualLock` memory (`LockedBuffer`) that wipe on drop, and wraps child execution with:
> - Fail-closed parent PID inspection + pre/post tool hooks blocking agents from calling `nexv get`, `env`, `printenv`, or reading `.env*`, restricting them to explicit argv SHA/BLAKE3 digests (`nexv agent allow -- <cmd>`).
> - Cross-chunk streaming DFA output redaction (`aho-corasick` with `.prefilter(false)`) scrubbing raw, Base64, and URL-encoded secrets from stdout/stderr (`1,091–1,388 MB/s` in release tests on Apple Silicon, `5.4–5.8 ms` local `nexv run` overhead).
> - Hybrid post-quantum envelopes (`X25519 + ML-KEM-768` FIPS 203) + dual-signed audit checkpoints (`Ed25519 + ML-DSA-65` FIPS 204), while keeping only a 32-byte seed in the OS keyring so Windows Credential Manager's 2,560-byte cap isn't exceeded.
> - Optional zero-knowledge sync (`nexv serve` self-hosted OR opt-in Free-Tier Cloudflare Workers + Durable Objects relay at `https://relay.rfaturriza.my.id`), OIDC JWKS CI/CD gating (`RS256`–`ES384`), and owner-signed checkpoint compaction (`nexv vault compact`).
>
> Website + interactive demo: `https://rfaturriza.github.io/nexv-cli/`
>
> Would love feedback on the threat model (`SECURITY.md` / `docs/SECURITY-WHITEPAPER.md`), Windows/Linux keyring edge cases, or how you sandbox secrets around coding agents!

---

## 3. Reddit Draft (`r/rust` / `r/netsec` / `r/devops`)

**Title:** `NEXV v1.2.0: Single-binary Rust secret manager, AI-agent firewall & hybrid ML-KEM-768/ML-DSA-65 sync`

**Key highlights to include:**
- Built in Rust edition 2024 (`workspace.lints` with `unsafe_code = "deny"` outside `nexv-crypto/src/memory.rs`, `clippy::pedantic = "deny"`, disallowed `String::from_utf8` to prevent accidental heap leaks, and 4 `cargo-fuzz` targets).
- Why keep a 32-byte HKDF seed in OS keyrings? Raw `ML-KEM-768` decapsulation keys (`2,400` B) sit uncomfortably close to Windows Credential Manager's `2,560`-byte `CredentialBlobSize` limit, so NEXV stores a 32-byte seed and expands `(Ed25519, X25519, ML-KEM-768 64B d||z, ML-DSA-65)` deterministically in locked RAM only during crypto ops.
- Measured `--release` numbers on Apple Silicon: `1,388.82 MB/s` peak redactor scan across chunk boundaries; `5.40 ms` average `nexv run` overhead; `3.00 ms` `ML-DSA-65` signature verify in Cloudflare Workers (`workerd`).
- Link: `https://rfaturriza.github.io/nexv-cli/` and `https://github.com/rfaturriza/nexv-cli`.

---

## 4. Dev.to Technical Deep-Dive Outline

**Title:** `Stopping Coding Agents from Leaking .env Secrets with Rust, Locked Memory, and Hybrid Post-Quantum Crypto`

1. **The AI-Agent `.env` Problem**: Why filesystem `.env` + agent bash tools leak secrets into cloud prompt logs even when developers are careful.
2. **Memory Custody & Keyring Math**: `mlock`/`VirtualLock` pages, banning `String::from_utf8` via `clippy.toml`, and fitting FIPS 203/204 keys behind a 32-byte OS keyring seed.
3. **Zero-Alloc-Leak Streaming DFA Redactor**: Splitting a 32-byte Base64 token across 1-byte pipe reads and catching it without literal prefilters in `aho-corasick`.
4. **Zero-Knowledge Sync on Cloudflare Workers Free Tier**: Running Rust `serde_json` canonical parity and `ML-DSA-65` verification in ~3 ms inside Durable Objects (SQLite), adding `nexv vault compact` to stay under Free Tier commit caps, and keyless OIDC JWKS verification for GitHub Actions CI.

---

## 5. X / Twitter Thread Draft

1/ Coding agents (Claude Code, Codex, Cursor, Antigravity) are great—until they `cat .env` or `printenv` straight into context logs. I built **NEXV** in Rust (`v1.2.0`), an open-source secret manager + AI-agent firewall. 🧵👇

2/ No plaintext `.env` sits in your repo—only `nexv.toml`. Secrets stay encrypted outside the workspace, unwrap inside `mlock`/`VirtualLock` RAM only during `nexv run`, and wipe immediately before wait(). `stdout`/`stderr` are scrubbed live (raw, Base64, URL-encoded) at `1,091–1,388 MB/s`.

3/ Parent PID inspection + fail-closed hooks block coding agents from calling `nexv get` or reading `.env*`. Agents can only run exact BLAKE3-approved argv commands (`nexv agent allow -- cargo test`).

4/ Post-quantum ready out of the box: `X25519 + ML-KEM-768` (FIPS 203) envelopes + `Ed25519 + ML-DSA-65` (FIPS 204) audit checkpoints, expanded in locked RAM from one 32-byte OS keyring seed. Verify everything locally anytime with `nexv doctor`.

5/ Local offline mode is the default (`$0`). Want multi-device team sync or GitHub OIDC CI gating without hosting a server? Opt into our Free-Tier Cloudflare Workers + Durable Objects relay (`nexv relay set --free`), squash history via `nexv vault compact`, or self-host in minutes.

Try it: `brew install rfaturriza/tap/nexv` | Docs & Demo: `https://rfaturriza.github.io/nexv-cli/`
