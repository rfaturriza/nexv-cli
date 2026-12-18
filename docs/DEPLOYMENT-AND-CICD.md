# NEXV Deployment & CI/CD Guide

> 🌐 Available languages: [English](DEPLOYMENT-AND-CICD.md) • [Main README](../README.md) • [Bahasa Indonesia](i18n/README.id.md) • [简体中文](i18n/README.zh-CN.md) • [Español](i18n/README.es.md) • [日本語](i18n/README.ja.md) • [한국어](i18n/README.ko.md) • [Français](i18n/README.fr.md) • [Deutsch](i18n/README.de.md) • [Português (BR)](i18n/README.pt-BR.md) • [हिन्दी](i18n/README.hi.md) • [العربية](i18n/README.ar.md)

This guide covers using the hosted Free-Tier Cloudflare Workers relay (`https://relay.rfaturriza.my.id`), self-hosting the zero-knowledge sync relay (`cloud/cf-relay/` or `nexv serve`), pairing devices, managing team RBAC, and integrating CI/CD pipelines with the Zero-Knowledge OIDC Policy Gate or HashiCorp Vault.

---

## 1. Hosted Free-Tier & Self-Hosted Zero-Knowledge Relay

The relay stores only public keys, dual-signed (`Ed25519 + ML-DSA-65` for PQ devices) revision commits, hybrid/classical wrapped DEKs, and AES-256-GCM ciphertexts (`relay.sqlite` WAL mode in `nexv serve`, or Durable Objects SQLite in `cloud/cf-relay/`). It exposes two endpoints:
- `GET /healthz` → `200 {"status":"ok",...}`
- `POST /v1/sync` → authenticated signed packet exchange (`<= 4 MiB`)

### Hosted Free-Tier Relay (`https://relay.rfaturriza.my.id`)

Local offline mode stays the default; pass `--url` or set `NEXV_SYNC_URL` to opt in without hosting your own server:

```sh
curl -fsS https://relay.rfaturriza.my.id/healthz
export NEXV_SYNC_URL=https://relay.rfaturriza.my.id
nexv sync
```

Hosted Cloudflare Workers + Durable Objects (SQLite) guardrails:

| Limit | Configured Value | Notes |
| --- | --- | --- |
| Per-IP Rate Limit | `120 req/min/IP` | Returns `HTTP 429` + `Retry-After: 60` |
| Max Packet Size | `4 MiB` (`4,194,304` bytes) | Rejects oversized packets with `HTTP 413` |
| Max Commits per Scope | `250` commits / `(project, env)` | Isolated Durable Object per scope (`HTTP 409` on cap) |
| Max Storage per Scope | `5 MiB` (`5,242,880` bytes) | Bounded SQLite commit + index usage |
| Max Active Invitations | `64` / scope (`10,000` seen nonces) | Expired nonces/invitations cleaned automatically via DO `alarm()` |
| Cloudflare Workers Free Plan | `100k req/day` (`5 GB` DO SQLite total) | Platform-wide shared Free-Tier allowance |

### Option A: Systemd + Caddy TLS Reverse Proxy (Recommended for VPS)

1. Build or install `nexv` to `/usr/local/bin/nexv` and create a dedicated `nexv` user and `/var/lib/nexv` directory (`0700`).
2. Install [`deploy/nexv-relay.service`](../deploy/nexv-relay.service) to `/etc/systemd/system/nexv-relay.service`:
   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now nexv-relay
   ```
3. Configure Caddy TLS termination using [`deploy/Caddyfile.example`](../deploy/Caddyfile.example):
   ```caddyfile
   relay.example.com {
       reverse_proxy 127.0.0.1:7474 {
           health_uri /healthz
           health_interval 15s
       }
   }
   ```
4. Verify health:
   ```sh
   curl -fsS https://relay.example.com/healthz
   ```

### Option B: Docker Behind Ingress TLS

```sh
docker build -t nexv-relay:1.1.0 .
docker run -d --name nexv-relay \
  -p 127.0.0.1:7474:7474 \
  -v nexv-relay-data:/var/lib/nexv \
  nexv-relay:1.1.0
```

> **Note**: [`Dockerfile`](../Dockerfile) passes `--bind 0.0.0.0:7474 --allow-non-loopback`. Always terminate TLS in front of the container so relay traffic is HTTPS end-to-end; `nexv` CLI clients refuse non-loopback `http://` URLs.

### Option C: Self-Hosting on Cloudflare Workers + Durable Objects (SQLite)

Deploy your own serverless relay on Cloudflare Workers Free tier (custom domain, `120 req/min/IP`, `v2-pq-hybrid` + OIDC JWKS verification):

1. Update `accountId` and `worker.domains` in [`cloud/cf-relay/cloudflare.config.ts`](../cloud/cf-relay/cloudflare.config.ts).
2. Verify and deploy with the `cf` CLI (see [`cloud/cf-relay/README.md`](../cloud/cf-relay/README.md)):
   ```sh
   cd cloud/cf-relay
   npm install
   npm run check
   npm test
   npx cf deploy
   ```

---

## 2. Team Pairing, Roles & Key Rotation

### Roles
- `admin`: full read/write, member grants/revocations, command approvals (`nexv agent allow`), machine issuance.
- `viewer`: read values (`nexv get`), run commands (`nexv run`), list keys.
- `injector`: inject secrets into approved `nexv run` commands only; cannot run `nexv get` or inspect values.

### Device Pairing Workflow

```sh
# 1. On the new workstation or teammate's machine, verify project metadata is checked out
nexv --url https://relay.example.com device pair
# Outputs:
# Pairing code (10 minutes)  <24-char-hex-code>
# Device fingerprint         <64-char-hex-fp>

# 2. On an existing admin device, verify fingerprint out-of-band, then grant access
nexv --env prod --url https://relay.example.com grant alice \
  --code <CODE> \
  --fingerprint <FP> \
  --role injector

# 3. On Alice's machine, pull the signed history
nexv --env prod --url https://relay.example.com sync
```

### Revoking Access & Rotating DEK

```sh
nexv --env prod --url https://relay.example.com revoke alice
```

`revoke` generates a fresh 256-bit DEK (`epoch + 1`), re-wraps it only for active remaining members, re-encrypts all items locally, and pushes the rotation commit to the relay.

### Upgrading Legacy `v1` Vaults to `v2-pq-hybrid`

New environments default to `v2-pq-hybrid` (`X25519 + ML-KEM-768`). Existing `v1` teams should first have every active member update to `nexv >= 1.1.0` and run `nexv sync` (so their derived ML-KEM-768 / ML-DSA-65 public keys are published), then run:

```sh
nexv --env prod vault status
nexv --env prod vault upgrade --pq
nexv --env prod audit checkpoint
```

`vault upgrade --pq` fails closed if any remaining teammate still uses classical-only keys, re-wraps the DEK in place without re-encrypting item ciphertexts (add `--rotate-dek` to rotate the DEK simultaneously), and syncs monotonically (`v2-pq-hybrid -> v1` downgrades are rejected by `nexv sync` and `nexv serve`).

---

## 3. CI/CD Integration

### Pattern A: Zero-Knowledge OIDC Policy Gate (No Vault Required)

Pin a short-lived CI machine identity to your workload's OIDC `issuer`, `subject`, and `audience` claims. The relay fetches JWKS over HTTPS, verifies `RS256`/`RS384`/`RS512`/`ES256`/`ES384` signatures via `aws-lc-rs`, and verifies claims before returning commits.

1. Issue the OIDC-bound machine seed (piped directly, never printed on an interactive TTY):
   ```sh
   nexv --env prod --url https://relay.example.com machine issue gh-prod \
     --ttl 3600 \
     --oidc-issuer https://token.actions.githubusercontent.com \
     --oidc-subject "repo:my-org/my-app:environment:production" \
     --oidc-audience "https://relay.example.com" | gh secret set NEXV_MACHINE --env production
   ```

2. Run in GitHub Actions (with [`actions/setup-nexv`](../actions/setup-nexv/action.yml)):
   ```yaml
   jobs:
     deploy:
       runs-on: ubuntu-latest
       environment: production
       permissions:
         contents: read
         id-token: write
       steps:
         - uses: actions/checkout@v4
         - uses: rfaturriza/nexv-cli/actions/setup-nexv@v1
         - name: Run deployment with zero-residue injection
           env:
             NEXV_MACHINE: ${{ secrets.NEXV_MACHINE }}
             NEXV_SYNC_URL: https://relay.example.com
             NEXV_OIDC_AUDIENCE: https://relay.example.com
           run: nexv --env prod run -- ./deploy.sh
   ```

3. GitLab CI / Kubernetes workload token file:
   ```yaml
   deploy_prod:
     id_tokens:
       NEXV_JWT:
         aud: https://relay.example.com
     script:
       - NEXV_OIDC_TOKEN="$NEXV_JWT" nexv --env prod run -- ./deploy.sh
   ```
   Or set `NEXV_OIDC_TOKEN_FILE=/var/run/secrets/tokens/oidc-token` for projected Kubernetes service account tokens (symlinks to rotating token files are resolved safely).

### Pattern B: HashiCorp Vault JWT Exchange (Zero Static Secrets in CI)

If you operate HashiCorp Vault with a JWT auth mount:
1. Issue a machine seed and store `{"nexv_machine": "<64-char-hex-seed>"}` in Vault KV v2.
2. Configure CI with:
   - `NEXV_OIDC_VAULT_URL=https://vault.example.com`
   - `NEXV_OIDC_ROLE=nexv-prod`
   - `NEXV_OIDC_PATH=ci/prod`
   - `NEXV_OIDC_AUDIENCE=https://vault.example.com` (for GitHub Actions) or `NEXV_OIDC_TOKEN` / `NEXV_OIDC_TOKEN_FILE`
   - `NEXV_SYNC_URL=https://relay.example.com`

---

## 4. Headless Linux Servers (SSH Sessions)

When running on a Linux server without D-Bus Secret Service:

```sh
# One-time setup with explicit Argon2id-encrypted device key
nexv --headless init

# Cache decrypted seed in kernel session keyring for 15 minutes (max 3600s)
nexv unlock --ttl 900

# Run commands without passphrase prompts during the TTL window
nexv run -- ./service

# Revoke session cache immediately when finished
nexv lock
```
