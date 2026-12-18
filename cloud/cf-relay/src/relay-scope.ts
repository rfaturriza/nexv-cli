import { DurableObject } from "cloudflare:workers";
import { encodeCommit, encodeInvitation } from "./canonical.ts";
import { exactSameDevice, matchesIdentity, pairingFingerprint, toHex } from "./crypto.ts";
import {
	PAGE,
	SKEW,
	applyCommit,
	applyCompact,
	requireAdmin,
	snapshotMember,
	verifyInvitation,
} from "./protocol.ts";
import {
	ProtocolError,
	type Commit,
	type Head,
	type Invitation,
	type OidcPolicy,
	type Packet,
	type SyncResponse,
} from "./types.ts";

export interface ScopeQuotas {
	maxCommitsPerScope: number;
	maxStorageBytesPerScope: number;
	maxInvitationsPerScope: number;
	maxSeenNoncesPerScope: number;
}

export interface ScopeProcessSuccess {
	ok: true;
	response: SyncResponse;
	requiredOidcPolicy?: OidcPolicy;
}

export interface ScopeProcessFailure {
	ok: false;
	httpStatus: 400 | 401 | 409 | 413 | 429;
	publicMessage: string;
	detail: string;
}

export type ScopeProcessResult = ScopeProcessSuccess | ScopeProcessFailure;

function parseQuota(raw: string | undefined, fallback: number): number {
	if (!raw) return fallback;
	const parsed = Number.parseInt(raw, 10);
	return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export class RelayScope extends DurableObject<Env> {
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		ctx.blockConcurrencyWhile(async () => {
			this.ctx.storage.sql.exec(`
				CREATE TABLE IF NOT EXISTS heads (
					id INTEGER PRIMARY KEY CHECK (id = 1),
					data TEXT NOT NULL
				) STRICT;
				CREATE TABLE IF NOT EXISTS changes (
					rev INTEGER PRIMARY KEY,
					data TEXT NOT NULL
				) STRICT;
				CREATE TABLE IF NOT EXISTS invitations (
					code TEXT PRIMARY KEY,
					expires INTEGER NOT NULL,
					data TEXT NOT NULL
				) STRICT;
				CREATE TABLE IF NOT EXISTS seen (
					nonce TEXT PRIMARY KEY,
					expires INTEGER NOT NULL
				) STRICT;
			`);
		});
	}

	private readQuotas(): ScopeQuotas {
		return {
			maxCommitsPerScope: parseQuota(this.env.MAX_COMMITS_PER_SCOPE, 250),
			maxStorageBytesPerScope: parseQuota(this.env.MAX_STORAGE_BYTES_PER_SCOPE, 5_242_880),
			maxInvitationsPerScope: parseQuota(this.env.MAX_INVITATIONS_PER_SCOPE, 64),
			maxSeenNoncesPerScope: parseQuota(this.env.MAX_SEEN_NONCES_PER_SCOPE, 10_000),
		};
	}

	private loadHead(): Head | null {
		const rows = this.ctx.storage.sql
			.exec<{ data: string }>("SELECT data FROM heads WHERE id = 1")
			.toArray();
		if (rows.length === 0) return null;
		return JSON.parse(rows[0].data) as Head;
	}

	private totalStoredBytes(): number {
		const row = this.ctx.storage.sql
			.exec<{ total: number }>(
				`SELECT (
					COALESCE((SELECT SUM(LENGTH(data)) FROM heads), 0) +
					COALESCE((SELECT SUM(LENGTH(data)) FROM changes), 0) +
					COALESCE((SELECT SUM(LENGTH(data)) FROM invitations), 0)
				) AS total`,
			)
			.one();
		return row.total;
	}

	private recordNonce(
		nonceBytes: number[],
		packetTs: number,
		nowSec: number,
		maxSeen: number,
	): void {
		this.ctx.storage.sql.exec("DELETE FROM seen WHERE expires < ?", nowSec);
		const existing = this.ctx.storage.sql
			.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM seen")
			.one().cnt;
		if (existing >= maxSeen) {
			throw new ProtocolError(409, "request rejected", "nonce capacity exceeded");
		}
		const nonceHex = toHex(new Uint8Array(nonceBytes));
		const dup = this.ctx.storage.sql
			.exec<{ nonce: string }>("SELECT nonce FROM seen WHERE nonce = ?", nonceHex)
			.toArray();
		if (dup.length > 0) {
			throw new ProtocolError(409, "request rejected", "replayed packet nonce");
		}
		this.ctx.storage.sql.exec(
			"INSERT INTO seen (nonce, expires) VALUES (?, ?)",
			nonceHex,
			packetTs + SKEW,
		);
	}

	async processSync(
		packet: Packet,
		nowSec: number,
		quotasOverride?: ScopeQuotas,
	): Promise<ScopeProcessResult> {
		try {
			const result = this.ctx.storage.transactionSync<ScopeProcessSuccess>(() => {
				if (Math.abs(nowSec - packet.timestamp) > SKEW) {
					throw new ProtocolError(401, "unauthorized", "clock skew");
				}
				const quotas = quotasOverride ?? this.readQuotas();
				this.recordNonce(packet.nonce, packet.timestamp, nowSec, quotas.maxSeenNoncesPerScope);
				this.ctx.storage.sql.exec("DELETE FROM invitations WHERE expires <= ?", nowSec);

				const head = this.loadHead();
				const req = packet.request;

				switch (req.type) {
					case "pair": {
						if (!exactSameDevice(req.invite.device, packet.device)) {
							throw new ProtocolError(401, "unauthorized", "pairing identity mismatch");
						}
						verifyInvitation(packet.project, req.invite, nowSec);
						const cnt = this.ctx.storage.sql
							.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM invitations")
							.one().cnt;
						if (cnt >= quotas.maxInvitationsPerScope) {
							throw new ProtocolError(
								409,
								"request rejected",
								"too many pending pairing invitations",
							);
						}
						const dup = this.ctx.storage.sql
							.exec<{ code: string }>(
								"SELECT code FROM invitations WHERE code = ?",
								req.invite.code,
							)
							.toArray();
						if (dup.length > 0) {
							throw new ProtocolError(409, "request rejected", "duplicate pairing code");
						}
						const inviteJson = encodeInvitation(req.invite);
						if (this.totalStoredBytes() + inviteJson.length > quotas.maxStorageBytesPerScope) {
							throw new ProtocolError(
								409,
								"request rejected",
								"free-tier scope storage quota exceeded",
							);
						}
						this.ctx.storage.sql.exec(
							"INSERT INTO invitations (code, expires, data) VALUES (?, ?, ?)",
							req.invite.code,
							req.invite.expires,
							inviteJson,
						);
						return { ok: true, response: { type: "paired" } };
					}

					case "redeem": {
						requireAdmin(head, packet.project.owner, packet.device, nowSec);
						const rows = this.ctx.storage.sql
							.exec<{ data: string }>("SELECT data FROM invitations WHERE code = ?", req.code)
							.toArray();
						if (rows.length === 0) {
							throw new ProtocolError(409, "request rejected", "pairing code not found or expired");
						}
						const invite = JSON.parse(rows[0].data) as Invitation;
						verifyInvitation(packet.project, invite, nowSec);
						if (pairingFingerprint(invite.device) !== req.fingerprint) {
							throw new ProtocolError(409, "request rejected", "wrong fingerprint");
						}
						this.ctx.storage.sql.exec("DELETE FROM invitations WHERE code = ?", req.code);
						return { ok: true, response: { type: "device", invite } };
					}

					case "push": {
						if (!exactSameDevice(req.commit.author, packet.device)) {
							throw new ProtocolError(401, "unauthorized", "wrong author");
						}
						const nextHead = applyCommit(packet.project, head, req.commit);
						const commitCount = this.ctx.storage.sql
							.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM changes")
							.one().cnt;
						if (commitCount >= quotas.maxCommitsPerScope) {
							throw new ProtocolError(
								409,
								"request rejected",
								`free-tier scope commit limit reached (${quotas.maxCommitsPerScope})`,
							);
						}
						const commitJson = encodeCommit(req.commit);
						const headJson = JSON.stringify(nextHead);
						if (
							this.totalStoredBytes() + commitJson.length + headJson.length >
							quotas.maxStorageBytesPerScope
						) {
							throw new ProtocolError(
								409,
								"request rejected",
								"free-tier scope storage quota exceeded (5 MiB)",
							);
						}
						this.ctx.storage.sql.exec(
							"INSERT INTO changes (rev, data) VALUES (?, ?)",
							nextHead.revision,
							commitJson,
						);
						this.ctx.storage.sql.exec(
							"INSERT OR REPLACE INTO heads (id, data) VALUES (1, ?)",
							headJson,
						);
						return { ok: true, response: { type: "stored", hash: nextHead.hash } };
					}

					case "compact": {
						if (!exactSameDevice(req.commit.author, packet.device)) {
							throw new ProtocolError(401, "unauthorized", "wrong author");
						}
						const nextHead = applyCompact(packet.project, head, req.commit);
						const commitJson = encodeCommit(req.commit);
						const headJson = JSON.stringify(nextHead);
						if (commitJson.length + headJson.length > quotas.maxStorageBytesPerScope) {
							throw new ProtocolError(409, "request rejected", "scope storage quota exceeded");
						}
						this.ctx.storage.sql.exec("DELETE FROM changes WHERE rev <= ?", head!.revision);
						this.ctx.storage.sql.exec(
							"INSERT INTO changes (rev, data) VALUES (?, ?)",
							nextHead.revision,
							commitJson,
						);
						this.ctx.storage.sql.exec(
							"INSERT OR REPLACE INTO heads (id, data) VALUES (1, ?)",
							headJson,
						);
						return { ok: true, response: { type: "stored", hash: nextHead.hash } };
					}

					case "pull": {
						let requiredOidcPolicy: OidcPolicy | undefined;
						if (head !== null) {
							const [, member] = snapshotMember(head.state, packet.device, nowSec);
							if (member.oidc !== undefined) {
								if (!packet.oidc_token) {
									throw new ProtocolError(
										401,
										"unauthorized",
										"OIDC token required for this machine identity",
									);
								}
								requiredOidcPolicy = member.oidc;
							}
						} else {
							if (!matchesIdentity(packet.project.owner, packet.device)) {
								throw new ProtocolError(401, "unauthorized", "unknown environment");
							}
							if (req.after > 0) {
								throw new ProtocolError(409, "request rejected", "stale relay");
							}
							return { ok: true, response: { type: "history", commits: [], more: false } };
						}
						const remoteRev = head.revision;
						if (req.after > remoteRev) {
							throw new ProtocolError(409, "request rejected", "stale relay");
						}
						const rows = this.ctx.storage.sql
							.exec<{ data: string }>(
								"SELECT data FROM changes WHERE rev > ? ORDER BY rev ASC LIMIT ?",
								req.after,
								PAGE,
							)
							.toArray();
						const commits = rows.map((r) => JSON.parse(r.data) as Commit);
						const lastRev = commits.length > 0 ? commits[commits.length - 1].revision : req.after;
						if (lastRev !== remoteRev && commits.length === 0) {
							throw new ProtocolError(409, "request rejected", "relay history missing");
						}
						return {
							ok: true,
							response: { type: "history", commits, more: lastRev < remoteRev },
							requiredOidcPolicy,
						};
					}
				}
			});

			// Schedule cleanup alarm after successful request for idle seen/invitation expiry
			const nextExpiryRow = this.ctx.storage.sql
				.exec<{ next_exp: number | null }>(
					`SELECT MIN(exp) AS next_exp FROM (
						SELECT MIN(expires) AS exp FROM seen
						UNION ALL
						SELECT MIN(expires) AS exp FROM invitations
					) WHERE exp IS NOT NULL`,
				)
				.one();
			if (nextExpiryRow.next_exp !== null) {
				await this.ctx.storage.setAlarm((nextExpiryRow.next_exp + 1) * 1000);
			}
			return result;
		} catch (err) {
			if (err instanceof ProtocolError) {
				return {
					ok: false,
					httpStatus: err.httpStatus,
					publicMessage: err.publicMessage,
					detail: err.message,
				};
			}
			console.error(
				JSON.stringify({
					event: "do_error",
					error: err instanceof Error ? err.message : String(err),
				}),
			);
			return {
				ok: false,
				httpStatus: 409,
				publicMessage: "request rejected",
				detail: "storage conflict",
			};
		}
	}

	async alarm(): Promise<void> {
		const nowSec = Math.floor(Date.now() / 1000);
		this.ctx.storage.transactionSync(() => {
			this.ctx.storage.sql.exec("DELETE FROM seen WHERE expires < ?", nowSec);
			this.ctx.storage.sql.exec("DELETE FROM invitations WHERE expires <= ?", nowSec);
		});
		const nextExpiryRow = this.ctx.storage.sql
			.exec<{ next_exp: number | null }>(
				`SELECT MIN(exp) AS next_exp FROM (
					SELECT MIN(expires) AS exp FROM seen
					UNION ALL
					SELECT MIN(expires) AS exp FROM invitations
				) WHERE exp IS NOT NULL`,
			)
			.one();
		if (nextExpiryRow.next_exp !== null) {
			await this.ctx.storage.setAlarm((nextExpiryRow.next_exp + 1) * 1000);
		}
	}
}
