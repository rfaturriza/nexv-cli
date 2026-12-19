import { utf8Bytes } from "./canonical.ts";
import {
	ensureEntitlementsSchema,
	updateStatusBySubscription,
	upsertProjectEntitlement,
	type EntitlementStatus,
	type RelayTier,
} from "./entitlements.ts";
import { isPlainObject } from "./types.ts";

const DEFAULT_TOLERANCE_SECONDS = 300;
const PROJECT_ID_RE = /^[0-9a-f]{64}$/;
const WHSEC_PREFIX = "whsec_";

function constantTimeEqualAscii(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	}
	return diff === 0;
}

function decodeBase64(b64: string): Uint8Array<ArrayBuffer> {
	const bin = atob(b64);
	const buf = new ArrayBuffer(bin.length);
	const out = new Uint8Array(buf);
	for (let i = 0; i < bin.length; i++) {
		out[i] = bin.charCodeAt(i);
	}
	return out;
}

function encodeBase64(bytes: Uint8Array): string {
	let bin = "";
	for (let i = 0; i < bytes.length; i++) {
		bin += String.fromCharCode(bytes[i]);
	}
	return btoa(bin);
}

function decodeWebhookSecret(secret: string): Uint8Array<ArrayBuffer> {
	if (secret.startsWith(WHSEC_PREFIX)) {
		const raw = secret.slice(WHSEC_PREFIX.length);
		try {
			return decodeBase64(raw);
		} catch {
			// Fall back to UTF-8 bytes if a non-base64 test secret uses the whsec_ prefix.
		}
	}
	const encoded = utf8Bytes(secret);
	const buf = new ArrayBuffer(encoded.byteLength);
	const out = new Uint8Array(buf);
	out.set(encoded);
	return out;
}

/**
 * Verifies a Polar.sh Standard Webhooks signature using WebCrypto HMAC-SHA256.
 * Header contract: `webhook-id`, `webhook-timestamp`, `webhook-signature` ("v1,<base64> ...").
 */
export async function verifyPolarSignature(
	rawBody: string,
	webhookId: string | null,
	webhookTimestamp: string | null,
	webhookSignature: string | null,
	secret: string,
	nowSec: number,
	toleranceSec = DEFAULT_TOLERANCE_SECONDS,
): Promise<boolean> {
	if (!webhookId || !webhookTimestamp || !webhookSignature || !secret) {
		return false;
	}
	if (!/^[0-9]+$/.test(webhookTimestamp)) {
		return false;
	}
	const timestamp = Number.parseInt(webhookTimestamp, 10);
	if (!Number.isSafeInteger(timestamp) || Math.abs(nowSec - timestamp) > toleranceSec) {
		return false;
	}

	const v1Signatures: string[] = [];
	for (const part of webhookSignature.trim().split(/\s+/)) {
		const commaIdx = part.indexOf(",");
		if (commaIdx <= 0) continue;
		const version = part.slice(0, commaIdx);
		const sig = part.slice(commaIdx + 1);
		if (version === "v1" && sig.length > 0) {
			v1Signatures.push(sig);
		}
	}
	if (v1Signatures.length === 0) {
		return false;
	}

	const keyBytes = decodeWebhookSecret(secret);
	const key = await crypto.subtle.importKey(
		"raw",
		keyBytes,
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const signedContent = `${webhookId}.${webhookTimestamp}.${rawBody}`;
	const expectedMac = new Uint8Array(
		await crypto.subtle.sign("HMAC", key, utf8Bytes(signedContent)),
	);
	const expectedB64 = encodeBase64(expectedMac);

	let matched = false;
	for (const candidate of v1Signatures) {
		if (constantTimeEqualAscii(expectedB64, candidate)) {
			matched = true;
		}
	}
	return matched;
}

function polarJson(body: unknown, status: number): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"content-type": "application/json",
			"cache-control": "no-store",
		},
	});
}

function optString(v: unknown): string | null {
	return typeof v === "string" && v.length > 0 ? v : null;
}

function parseIsoEpochSec(v: unknown): number | null {
	if (typeof v !== "string" || v.length === 0) return null;
	const ms = Date.parse(v);
	return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

function extractProjectId(data: Record<string, unknown>): string | null {
	const sources: unknown[] = [data.metadata, data.custom_field_data];
	for (const source of sources) {
		if (!isPlainObject(source)) continue;
		const raw = source.nexv_project_id;
		if (typeof raw === "string") {
			const normalized = raw.trim().toLowerCase();
			if (PROJECT_ID_RE.test(normalized)) {
				return normalized;
			}
		}
	}
	return null;
}

function extractTier(data: Record<string, unknown>): RelayTier | null {
	const candidates: unknown[] = [];
	if (isPlainObject(data.metadata)) {
		candidates.push(data.metadata.nexv_tier);
	}
	if (isPlainObject(data.product) && isPlainObject(data.product.metadata)) {
		candidates.push(data.product.metadata.nexv_tier);
	}
	for (const raw of candidates) {
		if (raw === undefined || raw === null || raw === "") continue;
		if (raw === "pro" || raw === "team" || raw === "free") return raw;
		return null;
	}
	return "pro";
}

function mapPolarStatus(raw: unknown): EntitlementStatus | null {
	switch (raw) {
		case "active":
			return "active";
		case "trialing":
			return "trialing";
		case "past_due":
			return "past_due";
		case "canceled":
		case "unpaid":
		case "incomplete_expired":
		case "revoked":
			return "canceled";
		default:
			return null;
	}
}

export async function handlePolarWebhook(
	request: Request,
	env: Env,
	rawBytes: Uint8Array,
	nowSec: number,
): Promise<Response> {
	const secret = env.POLAR_WEBHOOK_SECRET;
	if (!secret) {
		return polarJson({ error: "polar billing webhooks not configured" }, 503);
	}
	if (!env.ENTITLEMENTS_DB) {
		return polarJson({ error: "entitlements database not configured" }, 503);
	}

	let rawBody: string;
	try {
		rawBody = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
	} catch {
		return polarJson({ error: "invalid utf-8 body" }, 400);
	}

	const webhookId = request.headers.get("webhook-id");
	const webhookTimestamp = request.headers.get("webhook-timestamp");
	const webhookSignature = request.headers.get("webhook-signature");

	const validSig = await verifyPolarSignature(
		rawBody,
		webhookId,
		webhookTimestamp,
		webhookSignature,
		secret,
		nowSec,
	);
	if (!validSig || !webhookId) {
		return polarJson({ error: "invalid polar signature" }, 400);
	}

	let event: unknown;
	try {
		event = JSON.parse(rawBody);
	} catch {
		return polarJson({ error: "invalid json" }, 400);
	}

	if (!isPlainObject(event) || typeof event.type !== "string" || !isPlainObject(event.data)) {
		return polarJson({ error: "invalid polar event envelope" }, 400);
	}

	const eventId = `polar:${webhookId}`;
	const eventType = event.type;
	const data = event.data;

	await ensureEntitlementsSchema(env.ENTITLEMENTS_DB);
	const insertEvent = await env.ENTITLEMENTS_DB.prepare(
		`INSERT OR IGNORE INTO stripe_webhook_events (event_id, event_type, processed_at)
		 VALUES (?, ?, ?)`,
	)
		.bind(eventId, eventType, nowSec)
		.run();

	if ((insertEvent.meta.changes ?? 0) === 0) {
		return polarJson({ received: true, duplicate: true }, 200);
	}

	try {
		const rawSubId = optString(data.id);
		const prefixedSubId = rawSubId ? `polar:${rawSubId}` : null;
		const customerId = optString(data.customer_id);
		const periodEnd = parseIsoEpochSec(data.current_period_end);

		switch (eventType) {
			case "subscription.created":
			case "subscription.active":
			case "subscription.updated":
			case "subscription.uncanceled": {
				const status = mapPolarStatus(data.status) ?? "active";
				const projectId = extractProjectId(data);
				const tier = extractTier(data);

				if (projectId && tier !== null) {
					const effectiveTier: RelayTier = status === "canceled" ? "free" : tier;
					await upsertProjectEntitlement(env.ENTITLEMENTS_DB, {
						projectId,
						tier: effectiveTier,
						status,
						stripeCustomerId: customerId,
						stripeSubscriptionId: prefixedSubId,
						currentPeriodEnd: periodEnd,
						updatedAt: nowSec,
					});
					return polarJson({ received: true, handled: true }, 200);
				}

				if (prefixedSubId) {
					const changes = await updateStatusBySubscription(
						env.ENTITLEMENTS_DB,
						prefixedSubId,
						status,
						nowSec,
						status === "canceled",
					);
					return polarJson({ received: true, handled: changes > 0 }, 200);
				}
				return polarJson({ received: true, ignored: "missing nexv_project_id" }, 200);
			}

			case "subscription.canceled":
			case "subscription.revoked": {
				const projectId = extractProjectId(data);
				const isImmediateRevoke = eventType === "subscription.revoked";

				if (isImmediateRevoke) {
					if (projectId) {
						await upsertProjectEntitlement(env.ENTITLEMENTS_DB, {
							projectId,
							tier: "free",
							status: "canceled",
							stripeCustomerId: customerId,
							stripeSubscriptionId: prefixedSubId,
							currentPeriodEnd: periodEnd,
							updatedAt: nowSec,
						});
						return polarJson({ received: true, handled: true }, 200);
					}
					if (prefixedSubId) {
						const changes = await updateStatusBySubscription(
							env.ENTITLEMENTS_DB,
							prefixedSubId,
							"canceled",
							nowSec,
							true,
						);
						return polarJson({ received: true, handled: changes > 0 }, 200);
					}
				} else {
					// On subscription.canceled, keep access active until period ends unless status is already revoked/canceled.
					if (prefixedSubId) {
						const nextStatus = mapPolarStatus(data.status) ?? "canceled";
						const changes = await updateStatusBySubscription(
							env.ENTITLEMENTS_DB,
							prefixedSubId,
							nextStatus,
							nowSec,
							nextStatus === "canceled",
						);
						return polarJson({ received: true, handled: changes > 0 }, 200);
					}
				}
				return polarJson({ received: true, ignored: "missing subscription id" }, 200);
			}

			default:
				return polarJson({ received: true, ignored: eventType }, 200);
		}
	} catch (err) {
		await env.ENTITLEMENTS_DB.prepare(`DELETE FROM stripe_webhook_events WHERE event_id = ?`)
			.bind(eventId)
			.run();
		throw err;
	}
}
