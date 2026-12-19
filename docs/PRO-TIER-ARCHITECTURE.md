# Zero-Knowledge Pro & Team Entitlement Architecture

NEXV CLI runs 100% locally offline by default (`$0`, no account required). Teams wanting hosted encrypted multi-device synchronization can opt into **`https://relay.rfaturriza.my.id`**, backed by Cloudflare Workers, Durable Objects (SQLite), Cloudflare D1, and an optional Stripe webhook entitlement plane.

---

## 1. Zero-Knowledge Threat Guarantee Across All Tiers

Neither the Free Tier nor paid Pro / Team tiers ever receive plaintext secrets, passphrases, private keys, or environment DEKs:

- Durable Object storage (`RelayScope`) is partitioned strictly by `(project_id, environment)` and stores only public keys, hybrid-wrapped DEKs, dual-signed (`Ed25519 + ML-DSA-65`) encrypted deltas/checkpoints, and AES-256-GCM ciphertexts.
- D1 entitlement records in `nexv-relay-entitlements` (`project_entitlements` table) are keyed **only on the opaque 64-character hex `project_id`** (`BLAKE3("nexv/v1/project", owner_fp || nonce)`) — containing zero secret names, zero variable counts, zero plaintext values, and zero email/PII columns.

---

## 2. Tier Limits & Quotas

| Capability | Local Offline | Hosted Free Tier | Hosted Pro Tier | Hosted Team Tier |
| --- | --- | --- | --- | --- |
| Default price | `$0` (no cloud) | `$0` | `$9/mo` (`$90/yr`) | `$29/mo` (`$290/yr`) |
| Cryptography | `v2-pq-hybrid` (`X25519 + ML-KEM-768`) | `v2-pq-hybrid` + `Ed25519 + ML-DSA-65` | Same | Same |
| Commits / `(project, env)` | Unlimited (local SQLite) | `250` *(squashable via `nexv vault compact`)* | `5,000` | `25,000` |
| Storage / `(project, env)` | Unlimited local disk | `5 MiB` (`5,242,880` B) | `50 MiB` (`52,428,800` B) | `250 MiB` (`262,144,000` B) |
| Pending invitations / scope | N/A | `64` | `256` | `512` |
| Replay nonce window / scope | N/A | `10,000` | `50,000` | `100,000` |
| Max packet size | N/A | `4 MiB` (`4,194,304` B) | `4 MiB` (`4,194,304` B) | `4 MiB` (`4,194,304` B) |
| Rate limit (`RATE_LIMITER`) | Unlimited | `120 req / 60s` per IP | `120 req / 60s` per IP | `120 req / 60s` per IP |
| History compaction | Local snapshot only | `nexv vault compact` | `nexv vault compact` | `nexv vault compact` |
| CI/CD OIDC Policy Gate | N/A | Supported (GitHub / GitLab / K8s) | Supported | Supported |

> **Staying on Free Tier Indefinitely:** Owner admins can run `nexv vault compact` at any time (and `nexv doctor` warns automatically when a scope reaches `>= 80%` of `max_commits_per_scope`) to atomically squash remote history into 1 owner-signed `nexv/v2/checkpoint` commit without mutating secrets or epoch.
>
> **Published Pricing & Legal Policies:** Public tier pricing is published at [`nexv.rfaturriza.my.id/pricing/`](https://nexv.rfaturriza.my.id/pricing/), with RizzDev Studio terms and policies at [`/terms`](https://rfaturriza.my.id/terms), [`/privacy`](https://rfaturriza.my.id/privacy), and [`/refund`](https://rfaturriza.my.id/refund).

---

## 3. D1 Entitlement Schema & Fail-Safe Resolution

Defined in [`cloud/cf-relay/migrations/0001_entitlements.sql`](../cloud/cf-relay/migrations/0001_entitlements.sql) and [`cloud/cf-relay/src/entitlements.ts`](../cloud/cf-relay/src/entitlements.ts):

- **`project_entitlements`**: stores `(project_id, tier, status, max_commits_per_scope, max_storage_bytes_per_scope, max_invitations_per_scope, max_seen_nonces_per_scope, stripe_customer_id, stripe_subscription_id, current_period_end, updated_at)`.
- **`stripe_webhook_events`**: deduplicates webhook retries using `(event_id PRIMARY KEY, event_type, processed_at)`.
- **Fail-safe lookup**: If `ENTITLEMENTS_DB` has no row for a `project_id`, if subscription status is `canceled`, or if D1 experiences transient errors, `resolveScopeQuotas()` falls back cleanly to Free Tier limits so Free Tier sync availability is never impacted.

---

## 4. Billing Webhook Contracts (`POST /v1/webhooks/polar` & `/v1/webhooks/stripe`)

### Primary: Polar.sh (`POST /v1/webhooks/polar` — Merchant of Record)

Implemented in [`cloud/cf-relay/src/polar.ts`](../cloud/cf-relay/src/polar.ts) using pure WebCrypto **Standard Webhooks** (`HMAC-SHA256`, zero Node-only SDK bloat inside `workerd`):

1. **Graceful Unconfigured State**: When `POLAR_WEBHOOK_SECRET` is not set as a Cloudflare Worker secret, `POST /v1/webhooks/polar` returns `503 {"error":"polar billing webhooks not configured"}` and `GET /healthz` reports `"polar_webhooks_configured": false`.
2. **Signature-First Verification**: Validates `webhook-id`, `webhook-timestamp` (`300s` replay window), and `webhook-signature` (`v1,<base64>`) over `${webhook-id}.${webhook-timestamp}.${rawBody}` in constant time **before** `JSON.parse`. Supports both `whsec_<base64>` and plain secret strings.
3. **Metadata & Custom Field Contract**: Set these fields on Polar Checkout / Subscription / Product objects:
   - `metadata.nexv_project_id` or Checkout Custom Field `custom_field_data.nexv_project_id`: 64-character hex `project_id` from `nexv.toml` (trimmed and lowercased automatically)
   - `metadata.nexv_tier` (on subscription or `product.metadata`): `"pro"` or `"team"`
4. **Handled Lifecycle Events**:
   - `subscription.created`, `subscription.active`, `subscription.updated`, `subscription.uncanceled`
   - `subscription.canceled` / `subscription.revoked` (revocation downgrades immediately to `free` quotas)

#### Enabling Live Polar Webhooks

```sh
cd cloud/cf-relay
npx cf workers secret put POLAR_WEBHOOK_SECRET
# Verify readiness:
curl -fsS https://relay.rfaturriza.my.id/healthz | grep polar_webhooks_configured
```

Point a Polar webhook endpoint at `https://relay.rfaturriza.my.id/v1/webhooks/polar` subscribed to `subscription.created`, `subscription.active`, `subscription.updated`, `subscription.uncanceled`, `subscription.canceled`, and `subscription.revoked`.

### Secondary: Stripe (`POST /v1/webhooks/stripe`)

Implemented in [`cloud/cf-relay/src/stripe.ts`](../cloud/cf-relay/src/stripe.ts) using pure WebCrypto `HMAC-SHA256` (zero Node-only SDK bundle bloat inside `workerd`):

1. **Graceful Unconfigured State**: When `STRIPE_WEBHOOK_SECRET` is not set as a Cloudflare Worker secret, `POST /v1/webhooks/stripe` returns `503 {"error":"billing webhooks not configured"}` and `GET /healthz` reports `"billing_webhooks_configured": false`.
2. **Signature-First Verification**: Parses `Stripe-Signature` (`t=` + `v1=` hex), enforces a `300s` replay window, and performs constant-time HMAC-SHA256 comparison over `${t}.${rawBody}` **before** `JSON.parse`.
3. **Stripe Metadata Contract**: Set these metadata fields on Stripe Checkout Session / Subscription objects:
   - `metadata.nexv_project_id`: 64-character lowercase hex `project_id` from `nexv.toml`
   - `metadata.nexv_tier`: `"pro"` or `"team"`
4. **Handled Lifecycle Events**:
   - `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated` (`active` / `trialing` / `past_due` -> upserts expanded limits; `canceled` / `unpaid` / `paused` / `incomplete_expired` -> downgrades immediately to `free`)
   - `customer.subscription.deleted` -> downgrades to `free` quotas
   - `invoice.paid` / `invoice.payment_failed` -> transitions existing subscription status between `active` and `past_due`

### Enabling Live Billing Webhooks

```sh
cd cloud/cf-relay
npx cf workers secret put STRIPE_WEBHOOK_SECRET
# Verify readiness:
curl -fsS https://relay.rfaturriza.my.id/healthz | grep billing_webhooks_configured
```

Point a Stripe webhook endpoint at `https://relay.rfaturriza.my.id/v1/webhooks/stripe` subscribed to `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.paid`, and `invoice.payment_failed`.

---

## 5. Edge WAF Protection

Zone `rfaturriza.my.id` enforces a Cloudflare Custom Firewall rule (`http_request_firewall_custom`) blocking non-API requests (`403`) at the network edge for `relay.rfaturriza.my.id` outside:
- `GET /healthz`
- `POST /v1/sync`
- `POST /v1/webhooks/polar`
- `POST /v1/webhooks/stripe`

This prevents automated vulnerability scanners and malformed HTTP methods from consuming Workers Free Tier request allowances.
