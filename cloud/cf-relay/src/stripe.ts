// Generated with: stripe-webhooks skill
// https://github.com/hookdeck/webhook-skills
import { utf8Bytes } from "./canonical.ts";
import { toHex } from "./crypto.ts";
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

function constantTimeEqualAscii(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	}
	return diff === 0;
}

export async function verifyStripeSignature(
	rawBody: string,
	header: string | null,
	secret: string,
	nowSec: number,
	toleranceSec = DEFAULT_TOLERANCE_SECONDS,
): Promise<boolean> {
	if (!header || !secret) return false;
	let timestampStr: string | null = null;
	const v1Signatures: string[] = [];

	for (const segment of header.split(",")) {
		const idx = segment.indexOf("=");
		if (idx <= 0) continue;
		const key = segment.slice(0, idx).trim();
		const value = segment.slice(idx + 1).trim();
		if (key === "t" && timestampStr === null) {
			timestampStr = value;
		} else if (key === "v1" && /^[0-9a-fA-F]{64}$/.test(value)) {
			v1Signatures.push(value.toLowerCase());
		}
	}

	if (!timestampStr || !/^[0-9]+$/.test(timestampStr) || v1Signatures.length === 0) {
		return false;
	}
	const timestamp = Number.parseInt(timestampStr, 10);
	if (!Number.isSafeInteger(timestamp) || Math.abs(nowSec - timestamp) > toleranceSec) {
		return false;
	}

	const key = await crypto.subtle.importKey(
		"raw",
		utf8Bytes(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const expectedMac = new Uint8Array(
		await crypto.subtle.sign("HMAC", key, utf8Bytes(`${timestampStr}.${rawBody}`)),
	);
	const expectedHex = toHex(expectedMac);

	let matched = false;
	for (const candidate of v1Signatures) {
		if (constantTimeEqualAscii(expectedHex, candidate)) {
			matched = true;
		}
	}
	return matched;
}

function stripeJson(body: unknown, status: number): Response {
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

function optInt(v: unknown): number | null {
	return typeof v === "number" && Number.isSafeInteger(v) ? v : null;
}

function extractTier(metadata: unknown): RelayTier | null {
	if (!isPlainObject(metadata)) return "pro";
	const raw = metadata.nexv_tier;
	if (raw === undefined || raw === null || raw === "") return "pro";
	if (raw === "pro" || raw === "team" || raw === "free") return raw;
	return null;
}

function extractProjectId(metadata: unknown): string | null {
	if (!isPlainObject(metadata)) return null;
	const raw = metadata.nexv_project_id;
	return typeof raw === "string" && PROJECT_ID_RE.test(raw) ? raw : null;
}

function mapStripeSubStatus(raw: unknown): EntitlementStatus | null {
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
		case "paused":
			return "canceled";
		default:
			return null;
	}
}

export async function handleStripeWebhook(
	request: Request,
	env: Env,
	rawBytes: Uint8Array,
	nowSec: number,
): Promise<Response> {
	const secret = env.STRIPE_WEBHOOK_SECRET;
	if (!secret) {
		return stripeJson({ error: "billing webhooks not configured" }, 503);
	}
	const db = env.ENTITLEMENTS_DB;
	if (!db) {
		return stripeJson({ error: "entitlements database not bound" }, 503);
	}

	let rawBody: string;
	try {
		rawBody = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
	} catch {
		return stripeJson({ error: "invalid utf-8 body" }, 400);
	}

	// Verify Stripe-Signature before parsing JSON
	const sigHeader = request.headers.get("stripe-signature");
	const sigOk = await verifyStripeSignature(rawBody, sigHeader, secret, nowSec);
	if (!sigOk) {
		return stripeJson({ error: "invalid stripe signature" }, 400);
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(rawBody);
	} catch {
		return stripeJson({ error: "invalid json payload" }, 400);
	}
	if (!isPlainObject(parsed)) {
		return stripeJson({ error: "invalid stripe event" }, 400);
	}
	const eventId = optString(parsed.id);
	const eventType = optString(parsed.type);
	const data = parsed.data;
	const obj = isPlainObject(data) && isPlainObject(data.object) ? data.object : null;
	if (!eventId || !eventType || !obj) {
		return stripeJson({ error: "malformed stripe event fields" }, 400);
	}

	await ensureEntitlementsSchema(db);
	const dedupeRes = await db
		.prepare(
			`INSERT OR IGNORE INTO stripe_webhook_events (event_id, event_type, processed_at)
			 VALUES (?, ?, ?)`,
		)
		.bind(eventId, eventType, nowSec)
		.run();
	if ((dedupeRes.meta.changes ?? 0) === 0) {
		return stripeJson({ received: true, duplicate: true }, 200);
	}

	let handled = false;
	switch (eventType) {
		case "checkout.session.completed": {
			const projectId = extractProjectId(obj.metadata);
			const tier = extractTier(obj.metadata);
			if (projectId && tier) {
				await upsertProjectEntitlement(db, {
					projectId,
					tier,
					status: tier === "free" ? "canceled" : "active",
					stripeCustomerId: optString(obj.customer),
					stripeSubscriptionId: optString(obj.subscription),
					currentPeriodEnd: null,
					updatedAt: nowSec,
				});
				handled = true;
			}
			break;
		}
		case "customer.subscription.created":
		case "customer.subscription.updated": {
			const subscriptionId = optString(obj.id);
			const projectId = extractProjectId(obj.metadata);
			const tier = extractTier(obj.metadata);
			const status = mapStripeSubStatus(obj.status);
			if (subscriptionId && status) {
				if (status === "canceled") {
					const changes = await updateStatusBySubscription(
						db,
						subscriptionId,
						"canceled",
						nowSec,
						true,
					);
					if (changes === 0 && projectId) {
						await upsertProjectEntitlement(db, {
							projectId,
							tier: "free",
							status: "canceled",
							stripeCustomerId: optString(obj.customer),
							stripeSubscriptionId: subscriptionId,
							currentPeriodEnd: optInt(obj.current_period_end),
							updatedAt: nowSec,
						});
					}
					handled = true;
				} else if (projectId && tier) {
					await upsertProjectEntitlement(db, {
						projectId,
						tier,
						status,
						stripeCustomerId: optString(obj.customer),
						stripeSubscriptionId: subscriptionId,
						currentPeriodEnd: optInt(obj.current_period_end),
						updatedAt: nowSec,
					});
					handled = true;
				} else {
					const changes = await updateStatusBySubscription(
						db,
						subscriptionId,
						status,
						nowSec,
						false,
					);
					handled = changes > 0;
				}
			}
			break;
		}
		case "customer.subscription.deleted": {
			const subscriptionId = optString(obj.id);
			const projectId = extractProjectId(obj.metadata);
			if (subscriptionId) {
				const changes = await updateStatusBySubscription(
					db,
					subscriptionId,
					"canceled",
					nowSec,
					true,
				);
				if (changes === 0 && projectId) {
					await upsertProjectEntitlement(db, {
						projectId,
						tier: "free",
						status: "canceled",
						stripeCustomerId: optString(obj.customer),
						stripeSubscriptionId: subscriptionId,
						currentPeriodEnd: optInt(obj.current_period_end),
						updatedAt: nowSec,
					});
				}
				handled = true;
			}
			break;
		}
		case "invoice.paid": {
			const subscriptionId = optString(obj.subscription);
			if (subscriptionId) {
				const changes = await updateStatusBySubscription(
					db,
					subscriptionId,
					"active",
					nowSec,
					false,
				);
				handled = changes > 0;
			}
			break;
		}
		case "invoice.payment_failed": {
			const subscriptionId = optString(obj.subscription);
			if (subscriptionId) {
				const changes = await updateStatusBySubscription(
					db,
					subscriptionId,
					"past_due",
					nowSec,
					false,
				);
				handled = changes > 0;
			}
			break;
		}
		default:
			handled = false;
	}

	console.log(
		JSON.stringify({
			event: "stripe_webhook",
			stripe_event_id: eventId,
			stripe_event_type: eventType,
			handled,
		}),
	);
	return stripeJson({ received: true, handled }, 200);
}
