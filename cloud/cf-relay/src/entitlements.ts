import type { ScopeQuotas } from "./relay-scope.ts";

export type RelayTier = "free" | "pro" | "team";
export type EntitlementStatus = "active" | "trialing" | "past_due" | "canceled";

export interface EntitlementRecord {
	projectId: string;
	tier: RelayTier;
	status: EntitlementStatus;
	quotas: ScopeQuotas;
	stripeCustomerId: string | null;
	stripeSubscriptionId: string | null;
	currentPeriodEnd: number | null;
	updatedAt: number;
}

export const TIER_QUOTAS: Record<RelayTier, ScopeQuotas> = {
	free: {
		maxCommitsPerScope: 250,
		maxStorageBytesPerScope: 5_242_880,
		maxInvitationsPerScope: 64,
		maxSeenNoncesPerScope: 10_000,
	},
	pro: {
		maxCommitsPerScope: 5_000,
		maxStorageBytesPerScope: 52_428_800,
		maxInvitationsPerScope: 256,
		maxSeenNoncesPerScope: 50_000,
	},
	team: {
		maxCommitsPerScope: 25_000,
		maxStorageBytesPerScope: 262_144_000,
		maxInvitationsPerScope: 512,
		maxSeenNoncesPerScope: 100_000,
	},
};

function parsePositiveInt(raw: string | undefined, fallback: number): number {
	if (!raw) return fallback;
	const parsed = Number.parseInt(raw, 10);
	return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export function readFreeQuotas(env: Env): ScopeQuotas {
	return {
		maxCommitsPerScope: parsePositiveInt(
			env.MAX_COMMITS_PER_SCOPE,
			TIER_QUOTAS.free.maxCommitsPerScope,
		),
		maxStorageBytesPerScope: parsePositiveInt(
			env.MAX_STORAGE_BYTES_PER_SCOPE,
			TIER_QUOTAS.free.maxStorageBytesPerScope,
		),
		maxInvitationsPerScope: parsePositiveInt(
			env.MAX_INVITATIONS_PER_SCOPE,
			TIER_QUOTAS.free.maxInvitationsPerScope,
		),
		maxSeenNoncesPerScope: parsePositiveInt(
			env.MAX_SEEN_NONCES_PER_SCOPE,
			TIER_QUOTAS.free.maxSeenNoncesPerScope,
		),
	};
}

const initializedDbs = new WeakSet<D1Database>();

export async function ensureEntitlementsSchema(db: D1Database): Promise<void> {
	if (initializedDbs.has(db)) return;
	await db
		.prepare(
			`CREATE TABLE IF NOT EXISTS project_entitlements (
				project_id TEXT PRIMARY KEY,
				tier TEXT NOT NULL CHECK (tier IN ('free', 'pro', 'team')),
				status TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled')),
				max_commits_per_scope INTEGER NOT NULL,
				max_storage_bytes_per_scope INTEGER NOT NULL,
				max_invitations_per_scope INTEGER NOT NULL,
				max_seen_nonces_per_scope INTEGER NOT NULL,
				stripe_customer_id TEXT,
				stripe_subscription_id TEXT,
				current_period_end INTEGER,
				updated_at INTEGER NOT NULL
			) STRICT`,
		)
		.run();
	await db
		.prepare(
			`CREATE INDEX IF NOT EXISTS idx_entitlements_subscription
				ON project_entitlements (stripe_subscription_id)`,
		)
		.run();
	await db
		.prepare(
			`CREATE TABLE IF NOT EXISTS stripe_webhook_events (
				event_id TEXT PRIMARY KEY,
				event_type TEXT NOT NULL,
				processed_at INTEGER NOT NULL
			) STRICT`,
		)
		.run();
	initializedDbs.add(db);
}

interface EntitlementRow {
	tier: string;
	status: string;
	max_commits_per_scope: number;
	max_storage_bytes_per_scope: number;
	max_invitations_per_scope: number;
	max_seen_nonces_per_scope: number;
}

export async function resolveScopeQuotas(
	env: Env,
	projectId: string,
): Promise<{ tier: RelayTier; quotas: ScopeQuotas }> {
	const freeQuotas = readFreeQuotas(env);
	if (!env.ENTITLEMENTS_DB) {
		return { tier: "free", quotas: freeQuotas };
	}
	try {
		await ensureEntitlementsSchema(env.ENTITLEMENTS_DB);
		const row = await env.ENTITLEMENTS_DB.prepare(
			`SELECT tier, status, max_commits_per_scope, max_storage_bytes_per_scope,
				max_invitations_per_scope, max_seen_nonces_per_scope
			 FROM project_entitlements
			 WHERE project_id = ?
			 LIMIT 1`,
		)
			.bind(projectId)
			.first<EntitlementRow>();
		if (!row) {
			return { tier: "free", quotas: freeQuotas };
		}
		if (row.status !== "active" && row.status !== "trialing" && row.status !== "past_due") {
			return { tier: "free", quotas: freeQuotas };
		}
		const tier: RelayTier = row.tier === "team" ? "team" : row.tier === "pro" ? "pro" : "free";
		if (tier === "free") {
			return { tier: "free", quotas: freeQuotas };
		}
		return {
			tier,
			quotas: {
				maxCommitsPerScope: row.max_commits_per_scope,
				maxStorageBytesPerScope: row.max_storage_bytes_per_scope,
				maxInvitationsPerScope: row.max_invitations_per_scope,
				maxSeenNoncesPerScope: row.max_seen_nonces_per_scope,
			},
		};
	} catch (err) {
		console.error(
			JSON.stringify({
				event: "entitlement_lookup_fallback",
				scope: projectId.slice(0, 12),
				error: err instanceof Error ? err.message : String(err),
			}),
		);
		return { tier: "free", quotas: freeQuotas };
	}
}

export async function upsertProjectEntitlement(
	db: D1Database,
	input: {
		projectId: string;
		tier: RelayTier;
		status: EntitlementStatus;
		stripeCustomerId: string | null;
		stripeSubscriptionId: string | null;
		currentPeriodEnd: number | null;
		updatedAt: number;
	},
): Promise<void> {
	await ensureEntitlementsSchema(db);
	const quotas = TIER_QUOTAS[input.tier];
	await db
		.prepare(
			`INSERT INTO project_entitlements (
				project_id, tier, status,
				max_commits_per_scope, max_storage_bytes_per_scope,
				max_invitations_per_scope, max_seen_nonces_per_scope,
				stripe_customer_id, stripe_subscription_id, current_period_end, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(project_id) DO UPDATE SET
				tier = excluded.tier,
				status = excluded.status,
				max_commits_per_scope = excluded.max_commits_per_scope,
				max_storage_bytes_per_scope = excluded.max_storage_bytes_per_scope,
				max_invitations_per_scope = excluded.max_invitations_per_scope,
				max_seen_nonces_per_scope = excluded.max_seen_nonces_per_scope,
				stripe_customer_id = COALESCE(excluded.stripe_customer_id, project_entitlements.stripe_customer_id),
				stripe_subscription_id = COALESCE(excluded.stripe_subscription_id, project_entitlements.stripe_subscription_id),
				current_period_end = COALESCE(excluded.current_period_end, project_entitlements.current_period_end),
				updated_at = excluded.updated_at`,
		)
		.bind(
			input.projectId,
			input.tier,
			input.status,
			quotas.maxCommitsPerScope,
			quotas.maxStorageBytesPerScope,
			quotas.maxInvitationsPerScope,
			quotas.maxSeenNoncesPerScope,
			input.stripeCustomerId,
			input.stripeSubscriptionId,
			input.currentPeriodEnd,
			input.updatedAt,
		)
		.run();
}

export async function updateStatusBySubscription(
	db: D1Database,
	subscriptionId: string,
	status: EntitlementStatus,
	updatedAt: number,
	downgradeToFree = false,
): Promise<number> {
	await ensureEntitlementsSchema(db);
	if (downgradeToFree) {
		const free = TIER_QUOTAS.free;
		const res = await db
			.prepare(
				`UPDATE project_entitlements
				 SET tier = 'free',
				     status = ?,
				     max_commits_per_scope = ?,
				     max_storage_bytes_per_scope = ?,
				     max_invitations_per_scope = ?,
				     max_seen_nonces_per_scope = ?,
				     updated_at = ?
				 WHERE stripe_subscription_id = ?`,
			)
			.bind(
				status,
				free.maxCommitsPerScope,
				free.maxStorageBytesPerScope,
				free.maxInvitationsPerScope,
				free.maxSeenNoncesPerScope,
				updatedAt,
				subscriptionId,
			)
			.run();
		return res.meta.changes ?? 0;
	}
	const res = await db
		.prepare(
			`UPDATE project_entitlements
			 SET status = ?, updated_at = ?
			 WHERE stripe_subscription_id = ?`,
		)
		.bind(status, updatedAt, subscriptionId)
		.run();
	return res.meta.changes ?? 0;
}
