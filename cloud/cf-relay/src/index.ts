import { computeProjectId } from "./crypto.ts";
import { TIER_QUOTAS, readFreeQuotas, resolveScopeQuotas } from "./entitlements.ts";
import { defaultJwksProvider, verifyJwt } from "./oidc.ts";
import { handlePolarWebhook } from "./polar.ts";
import { MAX_PACKET, validateOuterPacket } from "./protocol.ts";
import { RelayScope } from "./relay-scope.ts";
import { handleStripeWebhook } from "./stripe.ts";
import { ProtocolError, parsePacket } from "./types.ts";

export { RelayScope };

function jsonResponse(
	body: unknown,
	status: number,
	extraHeaders?: Record<string, string>,
): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"content-type": "application/json",
			"cache-control": "no-store",
			...extraHeaders,
		},
	});
}

async function readBoundedBody(request: Request, maxBytes: number): Promise<Uint8Array> {
	const contentLenHeader = request.headers.get("content-length");
	if (contentLenHeader !== null) {
		const declared = Number.parseInt(contentLenHeader, 10);
		if (Number.isFinite(declared) && declared > maxBytes) {
			throw new ProtocolError(413, "payload too large", "content-length exceeds max packet size");
		}
	}
	if (!request.body) {
		throw new ProtocolError(400, "bad request", "empty request body");
	}
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > maxBytes) {
			await reader.cancel();
			throw new ProtocolError(413, "payload too large", "request body exceeds max packet size");
		}
		chunks.push(value);
	}
	const merged = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		merged.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return merged;
}

function quotaInt(raw: string | undefined, fallback: number): number {
	if (!raw) return fallback;
	const parsed = Number.parseInt(raw, 10);
	return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function clientIpKey(request: Request): string {
	return (
		request.headers.get("cf-connecting-ip") ??
		request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
		"local"
	);
}

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const startedAt = Date.now();
		const url = new URL(request.url);
		const ipKey = clientIpKey(request);

		try {
			if (env.RATE_LIMITER && typeof env.RATE_LIMITER.limit === "function") {
				const { success } = await env.RATE_LIMITER.limit({ key: ipKey });
				if (!success) {
					return jsonResponse({ error: "rate limit exceeded" }, 429, { "retry-after": "60" });
				}
			}

			if (request.method === "GET" && url.pathname === "/healthz") {
				const freeQuotas = readFreeQuotas(env);
				return jsonResponse(
					{
						status: "ok",
						service: "nexv-relay",
						version: "1.2.0",
						tier: env.RELAY_TIER ?? "free",
						protocol: "v2-pq-hybrid",
						billing_webhooks_configured: Boolean(
							env.POLAR_WEBHOOK_SECRET || env.STRIPE_WEBHOOK_SECRET,
						),
						polar_webhooks_configured: Boolean(env.POLAR_WEBHOOK_SECRET),
						stripe_webhooks_configured: Boolean(env.STRIPE_WEBHOOK_SECRET),
						quotas: {
							max_packet_bytes: quotaInt(env.MAX_PACKET_BYTES, MAX_PACKET),
							max_commits_per_scope: freeQuotas.maxCommitsPerScope,
							max_storage_bytes_per_scope: freeQuotas.maxStorageBytesPerScope,
							max_invitations_per_scope: freeQuotas.maxInvitationsPerScope,
							max_seen_nonces_per_scope: freeQuotas.maxSeenNoncesPerScope,
						},
						tiers: {
							free: {
								max_commits_per_scope: freeQuotas.maxCommitsPerScope,
								max_storage_bytes_per_scope: freeQuotas.maxStorageBytesPerScope,
								max_invitations_per_scope: freeQuotas.maxInvitationsPerScope,
								max_seen_nonces_per_scope: freeQuotas.maxSeenNoncesPerScope,
							},
							pro: {
								max_commits_per_scope: TIER_QUOTAS.pro.maxCommitsPerScope,
								max_storage_bytes_per_scope: TIER_QUOTAS.pro.maxStorageBytesPerScope,
								max_invitations_per_scope: TIER_QUOTAS.pro.maxInvitationsPerScope,
								max_seen_nonces_per_scope: TIER_QUOTAS.pro.maxSeenNoncesPerScope,
							},
							team: {
								max_commits_per_scope: TIER_QUOTAS.team.maxCommitsPerScope,
								max_storage_bytes_per_scope: TIER_QUOTAS.team.maxStorageBytesPerScope,
								max_invitations_per_scope: TIER_QUOTAS.team.maxInvitationsPerScope,
								max_seen_nonces_per_scope: TIER_QUOTAS.team.maxSeenNoncesPerScope,
							},
						},
					},
					200,
				);
			}

			if (request.method === "POST" && url.pathname === "/v1/webhooks/stripe") {
				const rawBytes = await readBoundedBody(request, 262_144);
				const nowSec = Math.floor(Date.now() / 1000);
				return handleStripeWebhook(request, env, rawBytes, nowSec);
			}

			if (request.method === "POST" && url.pathname === "/v1/webhooks/polar") {
				const rawBytes = await readBoundedBody(request, 262_144);
				const nowSec = Math.floor(Date.now() / 1000);
				return handlePolarWebhook(request, env, rawBytes, nowSec);
			}

			if (request.method !== "POST" || url.pathname !== "/v1/sync") {
				return jsonResponse({ error: "bad request" }, 400);
			}

			const maxBytes = quotaInt(env.MAX_PACKET_BYTES, MAX_PACKET);
			const rawBytes = await readBoundedBody(request, maxBytes);

			let jsonBody: unknown;
			try {
				jsonBody = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBytes));
			} catch {
				return jsonResponse({ error: "bad request" }, 400);
			}

			const packet = parsePacket(jsonBody);
			const nowSec = Math.floor(Date.now() / 1000);
			validateOuterPacket(packet, nowSec, computeProjectId);

			const { tier, quotas } = await resolveScopeQuotas(env, packet.project.scope.project_id);
			const scopeKey = `${packet.project.scope.project_id}/${packet.project.scope.environment}`;
			const stub = ctx.exports.RelayScope.getByName(scopeKey);
			const outcome = await stub.processSync(packet, nowSec, quotas);

			if (!outcome.ok) {
				console.log(
					JSON.stringify({
						event: "sync_rejected",
						op: packet.request.type,
						tier,
						scope: packet.project.scope.project_id.slice(0, 12),
						status: outcome.httpStatus,
						detail: outcome.detail,
						duration_ms: Date.now() - startedAt,
					}),
				);
				return jsonResponse({ error: outcome.publicMessage }, outcome.httpStatus);
			}

			if (outcome.requiredOidcPolicy !== undefined) {
				await verifyJwt(
					packet.oidc_token ?? "",
					outcome.requiredOidcPolicy,
					defaultJwksProvider,
					nowSec,
				);
			}

			console.log(
				JSON.stringify({
					event: "sync_ok",
					op: packet.request.type,
					tier,
					scope: packet.project.scope.project_id.slice(0, 12),
					status: 200,
					duration_ms: Date.now() - startedAt,
				}),
			);
			return jsonResponse(outcome.response, 200);
		} catch (err) {
			if (err instanceof ProtocolError) {
				console.log(
					JSON.stringify({
						event: "sync_rejected",
						status: err.httpStatus,
						detail: err.message,
						duration_ms: Date.now() - startedAt,
					}),
				);
				return jsonResponse(
					{ error: err.publicMessage },
					err.httpStatus,
					err.httpStatus === 429 ? { "retry-after": "60" } : undefined,
				);
			}
			console.error(
				JSON.stringify({
					event: "sync_internal_error",
					error: err instanceof Error ? err.message : String(err),
					duration_ms: Date.now() - startedAt,
				}),
			);
			return jsonResponse({ error: "internal error" }, 500);
		}
	},
} satisfies ExportedHandler<Env>;
