# NEXV Cloudflare Workers Zero-Knowledge Sync Relay (`cf-relay`)

Zero-knowledge synchronization relay for **NEXV CLI (`v1.1.0+`)** running on **Cloudflare Workers** + **Durable Objects (SQLite)** at **`https://relay.rfaturriza.my.id`**.

Like `nexv serve`, this Worker never sees plaintext secrets, passphrases, or environment DEKs. It verifies Ed25519 + NIST FIPS 204 `ML-DSA-65` commit/request signatures, NIST FIPS 203 `ML-KEM-768` public key encoding, canonical Rust JSON parity, monotonic `v1` → `v2-pq-hybrid` suite transitions, epoch rotations, replay nonces, and OIDC JWKS tokens (`RS256` / `RS384` / `RS512` / `ES256` / `ES384`) per isolated `(project_id, environment)` Durable Object (`RelayScope`).

## Live Free-Tier Endpoints & Guardrails

- **Health check**: `GET https://relay.rfaturriza.my.id/healthz`
- **Sync API**: `POST https://relay.rfaturriza.my.id/v1/sync`
- **Client usage (opt-in — local offline mode stays the default):**
  ```sh
  curl -fsS https://relay.rfaturriza.my.id/healthz
  export NEXV_SYNC_URL=https://relay.rfaturriza.my.id
  nexv sync
  ```

| Control                       | Value                                | Purpose                                                              |
| ----------------------------- | ------------------------------------ | -------------------------------------------------------------------- |
| Rate Limit (`RATE_LIMITER`)   | `120` requests / `60s` per client IP | Burst & flood protection (`HTTP 429` + `Retry-After`)                |
| `MAX_PACKET_BYTES`            | `4 MiB` (`4,194,304` bytes)          | Wire parity with `nexv serve` (`HTTP 413`)                           |
| `MAX_COMMITS_PER_SCOPE`       | `250` commits / `(project, env)`     | Keeps each environment within Free-Tier DO limits                    |
| `MAX_STORAGE_BYTES_PER_SCOPE` | `5 MiB` (`5,242,880` bytes)          | Bounds total stored commit JSON + index size                         |
| `MAX_INVITATIONS_PER_SCOPE`   | `64` active invitations / scope      | Prevents pairing table exhaustion (10-min TTL cleanup via `alarm()`) |
| `MAX_SEEN_NONCES_PER_SCOPE`   | `10,000` replay nonces / scope       | Bounds replay-protection cache with automatic expiry pruning         |
| Platform Free Allowance       | `100,000` req/day · `5 GB` DO SQLite | Cloudflare Workers Free tier (`$0`)                                  |

## Verify & Self-Host on Your Own Cloudflare Account

Prerequisites: Node.js `>= 22.23` and an authenticated Cloudflare account via `cf` (`npx cf login`).

```sh
cd cloud/cf-relay
npm install
npm run format
npm run check   # generates Worker types and runs Vite+ checks
npm test        # runs NIST FIPS 203/204 KAT + workerd Durable Object tests
```

To deploy to your own Cloudflare domain:

1. Update `accountId` and `worker.domains` in [`cloudflare.config.ts`](cloudflare.config.ts).
2. Deploy with `cf`:
   ```sh
   npx cf deploy
   ```
