# NEXV CLI — AI Agent Setup Prompt

Give this prompt to your AI coding agent (Claude Code, Codex, Cursor, Windsurf, or Antigravity) to install and configure **NEXV CLI (`v1.2.0`)** safely without ever exposing `.env` files or secret values to LLM context logs.

- **Machine-readable version**: [`https://nexv.rfaturriza.my.id/llms.txt`](https://nexv.rfaturriza.my.id/llms.txt)
- **Web copy widget**: [`https://nexv.rfaturriza.my.id/#agent-setup`](https://nexv.rfaturriza.my.id/#agent-setup)
- **CLI Reference**: [`docs/CLI-REFERENCE.md`](CLI-REFERENCE.md)

---

## Copy-Paste Mega Prompt (All-in-One)

```markdown
You are helping me set up NEXV CLI v1.2.0 (https://nexv.rfaturriza.my.id/ | https://github.com/rfaturriza/nexv-cli), a single-binary Rust secret manager, AI-agent credential firewall, and hybrid post-quantum (X25519 + ML-KEM-768, Ed25519 + ML-DSA-65) zero-knowledge sync tool.

## Strict Zero-Leak Security Rules (MANDATORY)
- NEVER read, open, cat, grep, parse, or print any `.env`, `.env.*`, key, seed, or `*.nexv-recovery` file.
- NEVER run `nexv get`, `env`, `printenv`, `set`, `export`, or echo secret values.
- NEVER ask me to paste plaintext secrets, API keys, passphrases, or `NEXV_MACHINE` seeds into chat.
- NEVER run human-only custody commands (`nexv init`, `nexv import`, `nexv set`, `nexv agent allow`, `nexv agent deny`, `nexv relay set`, `nexv relay clear`, `nexv vault upgrade`, `nexv vault compact`, `nexv audit checkpoint`, `nexv device pair`, `nexv grant`, `nexv revoke`, `nexv machine issue`, `nexv recovery`, `nexv unlock`, `nexv lock`). Instead, output a clean "Run this yourself in your terminal" block with the exact copy-paste commands and wait for me to confirm.
- Safe commands you MAY run directly: OS detection, installing the `nexv` binary, `nexv --version`, `nexv doctor`, `nexv vault status`, `nexv relay status`, `nexv device show`, `nexv list`, `nexv members`, `nexv audit verify`, checking `nexv.toml` / `.gitignore` / CI YAML (non-secret files only), and running allowlisted commands via `nexv run -- <cmd>`.

## Step 1 — Detect OS & Install NEXV CLI v1.2.0
Check if `nexv` is already installed (`nexv --version`). If missing, install for this OS:
- macOS / Linux (Homebrew): `brew install rfaturriza/tap/nexv`
- Windows (Scoop): `scoop bucket add rfaturriza https://github.com/rfaturriza/scoop-bucket && scoop install nexv`
- Windows (WinGet): `winget install rfaturriza.nexv`
- Debian / Ubuntu: download `nexv_1.2.0_amd64.deb` (or `arm64`) from `https://github.com/rfaturriza/nexv-cli/releases/tag/v1.2.0` and run `sudo dpkg -i <file>`
- RHEL / Fedora: download `nexv-1.2.0-1.amd64.rpm` from `https://github.com/rfaturriza/nexv-cli/releases/tag/v1.2.0` and run `sudo rpm -Uvh <file>`
- From source (Rust >= 1.90, edition 2024): `git clone --branch v1.2.0 https://github.com/rfaturriza/nexv-cli.git && cd nexv-cli && cargo install --path crates/nexv-cli --locked --force`
Verify with `nexv --version` and `nexv doctor`.

## Step 2 — Inspect Project & Ask Which Modes I Want
Without reading any `.env*` file contents, check only filenames (e.g., whether `nexv.toml` or `.env` exists, plus `package.json`, `Cargo.toml`, `pyproject.toml`, `.github/workflows/`, `.gitlab-ci.yml`).
Then ask me briefly which optional setups I want beyond local offline setup:
1. Local offline vault + `.env` migration + AI-agent firewall (default)
2. Legacy `v1` -> Post-Quantum `v2-pq-hybrid` upgrade & audit checkpoint
3. Team sync via Free-Tier hosted relay (`https://relay.rfaturriza.my.id`)
4. Self-hosted relay (`cloud/cf-relay/` Cloudflare Workers or `nexv serve` VPS/Docker/Caddy)
5. Keyless CI/CD OIDC Policy Gate (GitHub Actions, GitLab CI, or HashiCorp Vault JWT)

## Step 3 — Local Vault, `.env` Migration & AI-Agent Firewall
Check that `.gitignore` ignores `.env`, `.env.*`, `*.sqlite*`, and `*.nexv-recovery` (keep `nexv.toml` tracked).
Update project dev/test instructions or scripts to use `nexv run -- <exact command>` where helpful.
Output this "Run this yourself in your terminal" block (tailor the `agent allow` command to this repo's real test/dev binary; do NOT allow shells like `sh`/`bash`/`zsh`/`cmd`/`pwsh` or dumpers like `env`/`printenv`/`echo`/`nexv`):

```sh
# 1. Initialize OS keyring identity and nexv.toml (default --env dev)
nexv init

# 2. Import existing .env (or skip if starting fresh) and shred plaintext source
nexv import .env --shred

# 3. Add or update secrets securely via TTY prompt (or pipe with --stdin)
nexv set API_KEY

# 4. Install fail-closed AI-agent guard hooks (10 clients: Claude, Codex, Cursor,
#    Antigravity, Copilot, Grok, Gemini CLI, Windsurf, Cline, OpenCode).
#    Pass --client <name> (repeatable) to install selectively.
nexv agent guard --install

# 5. Allowlist exact non-shell argv digests for AI agents
nexv agent allow -- <test_or_dev_command>

# 6. Verify (no secrets printed)
nexv list
nexv run -- <test_or_dev_command>
nexv doctor
```

Notes for me:
- Remind me to generate an offline Argon2id backup: `nexv recovery generate backup.nexv-recovery` (keep outside the repo; passphrase >= 12 bytes).
- On Linux headless servers without an OS keyring, mention `--headless` and `nexv unlock --ttl 300` / `nexv lock`.

## Step 4 — Post-Quantum Upgrade & Audit Checkpoints (If Needed)
Run `nexv vault status` and `nexv audit verify`.
If the vault is `v1` (classical X25519), print this "Run this yourself" block:

```sh
# In-place upgrade to v2-pq-hybrid (X25519 + ML-KEM-768) without re-encrypting items
# Add --rotate-dek only if you also want a new 256-bit DEK and epoch bump
nexv vault upgrade --pq

# Write a dual-signed Ed25519 + ML-DSA-65 audit checkpoint & verify
nexv audit checkpoint
nexv audit verify
```

(If upgrade blocks on another member lacking ML-KEM-768 keys, report the blocking member name cleanly.)

## Step 5 — Team Sync via Hosted Free-Tier Relay (If Selected)
Explain clearly: local offline mode is the default ($0). The hosted relay (`https://relay.rfaturriza.my.id`) is strictly zero-knowledge (stores only ciphertexts, wrapped DEKs, and opaque 64-hex `project_id`; Free Tier: 250 commits/env squashable via `nexv vault compact`, 5 MiB/env, 64 invites/env, 120 req/min/IP). Paid Pro ($9/mo, $90/yr) and Team ($29/mo, $290/yr) plans are optional at `https://nexv.rfaturriza.my.id/pricing/`.
Print these human-only commands:

```sh
# Enable opt-in Free-Tier relay in nexv.toml & sync
nexv relay set --free
nexv relay status
nexv sync

# Pair a second device or teammate (new device runs line 1; admin runs line 2 after out-of-band fingerprint check)
nexv --url https://relay.rfaturriza.my.id device pair
nexv --env prod --url https://relay.rfaturriza.my.id grant <member> --code <CODE> --fingerprint <FP> --role injector

# Revoke a member (rotates DEK + bumps epoch) or squash Free-Tier history
nexv --env prod --url https://relay.rfaturriza.my.id revoke <member>
nexv --env prod vault compact
```

## Step 6 — Self-Hosted Relay (If Selected)
Present the two official options:
- **Cloudflare Workers + Durable Objects (SQLite, Free Tier compatible)**: clone `nexv-cli`, follow `cloud/cf-relay/README.md`, and deploy with `npx cf deploy`.
- **VPS / Container (`nexv serve`)**: use `Dockerfile`, `deploy/nexv-relay.service`, and `deploy/Caddyfile.example` behind TLS termination (Caddy/Nginx):
  ```sh
  nexv serve --bind 127.0.0.1:7474 --workers 4 --rate-limit 120 --data /var/lib/nexv
  ```
  (Pass `--allow-non-loopback` only if binding outside `127.0.0.1` / `::1`, always behind TLS.)
Then point clients with `nexv relay set https://<your-relay-origin>` (run by human).

## Step 7 — Keyless CI/CD OIDC Policy Gate (If Selected)
Write the matching workflow/config snippet into the repo (without any secret values!), and print the `nexv machine issue` command for the human to run:

```sh
# GitHub Actions (pipe stdout into CI secret storage; never print seed into chat)
nexv --env prod --url <RELAY_URL> machine issue github-prod \
  --ttl 3600 \
  --oidc-issuer https://token.actions.githubusercontent.com \
  --oidc-subject "repo:<OWNER>/<REPO>:environment:prod" \
  --oidc-audience "<RELAY_URL>" > machine-seed.hex
```

Workflow snippet (GitHub Actions):
```yaml
permissions:
  contents: read
  id-token: write

steps:
  - uses: actions/checkout@v4
  - uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
  - run: nexv --env prod run -- ./deploy.sh
    env:
      NEXV_MACHINE: ${{ secrets.NEXV_MACHINE }}
      NEXV_SYNC_URL: https://relay.rfaturriza.my.id
      NEXV_OIDC_AUDIENCE: https://relay.rfaturriza.my.id
```

- **GitLab CI**: set `NEXV_OIDC_TOKEN_FILE` to the projected JWT file path along with `NEXV_MACHINE` and `NEXV_SYNC_URL`.
- **HashiCorp Vault JWT**: set `NEXV_OIDC_VAULT_URL`, `NEXV_OIDC_ROLE`, and `NEXV_OIDC_PATH` (KV v2 path holding `nexv_machine`).

## Final Verification Checklist
Before finishing, run only safe checks (`nexv --version`, `nexv doctor`, `nexv vault status`, `nexv audit verify`, `nexv relay status` if configured), confirm zero plaintext `.env*` files remain referenced in tracked config, and summarize:
1. What files you updated in the repo (e.g., `.gitignore`, CI workflow, scripts)
2. Which human-only commands I still need to run directly in my terminal
```

---

## Supported Agent Hook Targets (`nexv agent guard --install`)

Running `nexv agent guard --install` installs or merges fail-closed hooks into 10 client configurations (use repeatable `--client <name>` to install selectively):

| Client | Path | Format / Notes |
| --- | --- | --- |
| `claude` | `.claude/settings.json` | `PreToolUse`/`PostToolUse` + `permissions.deny` |
| `codex` | `.codex/hooks.json` | `PreToolUse`/`PostToolUse` (routes `apply_patch` in `tool_input.command`) |
| `cursor` | `.cursor/hooks.json` | `beforeShellExecution`, `beforeReadFile`, `afterShellExecution` |
| `antigravity` | `.agents/hooks.json` | `PreToolUse`/`PostToolUse` (parses nested `toolCall.args`) |
| `copilot` | `.github/hooks/nexv.json` | `preToolUse`/`postToolUse` (`bash` & `powershell`, parses JSON-string `toolArgs`) |
| `grok` | `.grok/hooks/nexv.json` | `PreToolUse`/`PostToolUse` (also reads `resolvedPath`, `target_notebook`, `glob`) |
| `gemini` | `.gemini/settings.json` | `tools.enableHooks = true`, `BeforeTool`/`AfterTool` |
| `windsurf` | `.windsurf/hooks.json` | `pre_read_code`, `pre_write_code`, `pre_run_command`, `pre_mcp_tool_use`, `post_run_command` (exits `2` + `stderr` on deny) |
| `cline` | `.clinerules/hooks/PreToolUse` | Executable `#!/bin/sh` wrapper (`0755` on Unix, returns `{"cancel":true|false}`); custom files without `nexv-managed` are preserved |
| `opencode` | `.opencode/plugins/nexv.ts` | Zero-dependency V1-compatible plugin (`tool.execute.before`); custom files without `nexv-managed` are preserved |

- **Aider**: Aider does not provide a `PreToolUse` hook API (only git hooks via `--git-commit-verify`). `Caller::inspect()` still recognizes `aider` process names for restricted `nexv run` execution.
- **OpenCode V2 plugin alternative**: If your OpenCode V2 setup imports `@opencode/plugin` in `.opencode/package.json`, replace `.opencode/plugins/nexv.ts` with:

```ts
import { Plugin } from "@opencode/plugin";
import { execFileSync } from "node:child_process";

export default Plugin.define({
  id: "nexv.guard",
  async setup(ctx) {
    await ctx.tool.hook("execute.before", (event) => {
      const stdout = execFileSync("nexv", ["agent", "hook", "--client", "opencode"], {
        input: JSON.stringify({ toolName: event.tool, toolArgs: event.input ?? {} }),
        encoding: "utf8",
      });
      const res = JSON.parse(stdout || "{}") as { decision?: string; reason?: string };
      if (res.decision === "deny") {
        throw new Error(res.reason ?? "NEXV blocked access to credentials or security settings");
      }
    });
  },
});
```
