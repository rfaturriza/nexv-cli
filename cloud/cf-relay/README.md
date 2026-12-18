# NEXV Cloudflare Workers Zero-Knowledge Sync Relay (`cf-relay`)

Zero-knowledge synchronization relay for **NEXV CLI (`v1.1.0+` / `v1.2.0`)** running on **Cloudflare Workers** + **Durable Objects (SQLite)** at **`https://relay.rfaturriza.my.id`**.

Like `nexv serve`, this Worker never sees plaintext secrets, passphrases, or environment DEKs. It verifies Ed25519 + NIST FIPS 204 `ML-DSA-65` commit/checkpoint/invite signatures, NIST FIPS 203 `ML-KEM-768` public key encoding, canonical Rust JSON parity, monotonic `v1` → `v2-pq-hybrid` suite transitions, epoch rotations, owner-signed checkpoint compaction (`compact`), replay nonces, and OIDC JWKS tokens (`RS256` / `RS384` / `RS512` / `ES256` / `ES384`) per isolated `(project_id, environment)` Durable Object (`RelayScope`).

## Live Free-Tier Endpoints & Guardrails

- **Health check**: `GET https://relay.rfaturriza.my.id/healthz`
- **Sync API**: `POST https://relay.rfaturriza.my.id/v1/sync`
- **Stripe Entitlement Webhook**: `POST https://relay.rfaturriza.my.id/v1/webhooks/stripe` (`503` until `STRIPE_WEBHOOK_SECRET` is configured)
- **Client usage (opt-in — local offline mode stays the default):**
  ```sh
  curl -fsS https://relay.rfaturriza.my.id/healthz
  nexv relay set --free          # saves https://relay.rfaturriza.my.id in nexv.toml
  nexv doctor                    # verifies local vault, audit & relay health
  nexv sync
  nexv vault compact             # squashes history into 1 owner-signed checkpoint
  ```

| Control                                   | Value                                                                   | Purpose                                                              |
| ----------------------------------------- | ----------------------------------------------------------------------- | -------------------------------------------------------------------- |
| Edge WAF (`http_request_firewall_custom`) | Allows only `GET /healthz`, `POST /v1/sync`, `POST /v1/webhooks/stripe` | Blocks scanners (`HTTP 403`) at the edge before Worker execution     |
| Rate Limit (`RATE_LIMITER`)               | `120` requests / `60s` per client IP                                    | Burst & flood protection (`HTTP 429` + `Retry-After`)                |
| `MAX_PACKET_BYTES`                        | `4 MiB` (`4,194,304` bytes)                                             | Wire parity with `nexv serve` (`HTTP 413`)                           |
| `MAX_COMMITS_PER_SCOPE`                   | `250` (Free) / `5,000` (Pro) / `25,000` (Team)                          | Per-scope commit cap resolved via `ENTITLEMENTS_DB` D1               |
| `MAX_STORAGE_BYTES_PER_SCOPE`             | `5 MiB` (Free) / `50 MiB` (Pro) / `250 MiB` (Team)                      | Bounds total stored commit JSON + index size                         |
| `MAX_INVITATIONS_PER_SCOPE`               | `64` (Free) / `256` (Pro) / `512` (Team)                                | Prevents pairing table exhaustion (10-min TTL cleanup via `alarm()`) |
| `MAX_SEEN_NONCES_PER_SCOPE`               | `10,000` (Free) / `50,000` (Pro) / `100,000` (Team)                     | Bounds replay-protection cache with automatic expiry pruning         |
| Platform Free Allowance                   | `100,000` req/day · `5 GB` DO SQLite                                    | Cloudflare Workers Free tier (`$0`)                                  |

See [`docs/PRO-TIER-ARCHITECTURE.md`](../../docs/PRO-TIER-ARCHITECTURE.md) for the D1 zero-knowledge entitlement schema and Stripe webhook activation steps.

## Verify & Self-Host on Your Own Cloudflare Account

Prerequisites: Node.js `>= 22.23` and an authenticated Cloudflare account via `cf` (`npx cf login`).

```sh
cd cloud/cf-relay
npm install
npm run format
npm run check   # generates Worker types and runs Vite+ checks
npm test        # runs NIST FIPS 203/204 KAT + workerd DO/D1 tests
```

To deploy to your own Cloudflare domain:

1. Create a D1 database (`npx cf d1 create --name nexv-relay-entitlements`) and apply the schema (`npx cf d1 query <DB_ID> --sql "$(cat migrations/0001_entitlements.sql)"`).
2. Update `accountId`, `worker.domains`, and `ENTITLEMENTS_DB.id` in [`cloudflare.config.ts`](cloudflare.config.ts).
3. Deploy with `cf`:
   ```sh
   npx cf deploy
   ```
