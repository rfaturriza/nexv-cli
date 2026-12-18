CREATE TABLE IF NOT EXISTS project_entitlements (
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
) STRICT;

CREATE INDEX IF NOT EXISTS idx_entitlements_subscription
	ON project_entitlements (stripe_subscription_id);

CREATE TABLE IF NOT EXISTS stripe_webhook_events (
	event_id TEXT PRIMARY KEY,
	event_type TEXT NOT NULL,
	processed_at INTEGER NOT NULL
) STRICT;
