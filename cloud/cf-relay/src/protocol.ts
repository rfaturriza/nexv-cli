import {
	commitMessageBytes,
	encodeSnapshot,
	encodeWrappedKey,
	inviteMessageBytes,
	packetMessageBytes,
} from "./canonical.ts";
import {
	blake3Hex,
	computeProjectId,
	decodeCanonicalBase64,
	exactSameDevice,
	hasPq,
	matchesIdentity,
	validatePublicDevice,
	validateWrappedKey,
	verifyCommitSignatures,
	verifyEd25519,
	verifyInviteSignatures,
} from "./crypto.ts";
import {
	ProtocolError,
	type Commit,
	type Delta,
	type Head,
	type Invitation,
	type Member,
	type OidcPolicy,
	type Packet,
	type Project,
	type PublicDevice,
	type Role,
	type Scope,
	type Snapshot,
} from "./types.ts";

export const MAX_PACKET = 4_194_304;
export const PAGE = 4;
export const PAIR_SECONDS = 600;
export const SKEW = 90;

export const MAX_ITEMS = 256;
export const MAX_VALUE = 64 * 1024;
export const MAX_TOTAL = 256 * 1024;
export const MAX_MEMBERS = 256;

export function validateVarName(name: string): void {
	if (
		name.length === 0 ||
		name.length > 128 ||
		/^[0-9]/.test(name) ||
		!/^[A-Za-z0-9_]+$/.test(name) ||
		name.toUpperCase().startsWith("NEXV_")
	) {
		throw new ProtocolError(409, "request rejected", "invalid or reserved variable name");
	}
}

export function validateEnvOrMemberName(value: string): void {
	if (value.length < 1 || value.length > 64 || !/^[A-Za-z0-9_-]+$/.test(value)) {
		throw new ProtocolError(400, "bad request", "invalid environment or member name");
	}
}

export function validateScope(scope: Scope): void {
	if (!/^[0-9a-f]{64}$/.test(scope.project_id)) {
		throw new ProtocolError(400, "bad request", "invalid project identifier");
	}
	validateEnvOrMemberName(scope.environment);
}

export function validateOidcPolicy(policy: OidcPolicy): void {
	if (policy.issuer.length < 1 || policy.issuer.length > 256 || policy.issuer.endsWith("/")) {
		throw new ProtocolError(409, "request rejected", "invalid OIDC issuer");
	}
	let url: URL;
	try {
		url = new URL(policy.issuer);
	} catch {
		throw new ProtocolError(409, "request rejected", "invalid OIDC issuer URL");
	}
	if (
		url.protocol !== "https:" ||
		!url.hostname ||
		url.username !== "" ||
		url.password !== "" ||
		url.search !== "" ||
		url.hash !== ""
	) {
		throw new ProtocolError(
			409,
			"request rejected",
			"OIDC issuer must be HTTPS without credentials/query",
		);
	}
	if (policy.subject.length < 1 || policy.subject.length > 256 || policy.subject.includes("\0")) {
		throw new ProtocolError(409, "request rejected", "invalid OIDC subject");
	}
	if (
		policy.audience.length < 1 ||
		policy.audience.length > 256 ||
		policy.audience.includes("\0")
	) {
		throw new ProtocolError(409, "request rejected", "invalid OIDC audience");
	}
}

export function validateProject(
	project: Project,
	computeId: (owner: PublicDevice, nonce: string) => string,
): void {
	validateScope(project.scope);
	validatePublicDevice(project.owner);
	if (
		project.nonce.length !== 32 ||
		!/^[0-9a-f]{32}$/.test(project.nonce) ||
		project.scope.project_id !== computeId(project.owner, project.nonce)
	) {
		throw new ProtocolError(401, "unauthorized", "invalid project root");
	}
}

function nonceKey(nonce: number[]): string {
	return nonce.join(",");
}

export function validateSnapshot(state: Snapshot): void {
	validateScope(state.scope);
	const memberEntries = Object.entries(state.members);
	if (
		state.epoch <= 0 ||
		memberEntries.length > MAX_MEMBERS ||
		!memberEntries.some(([, m]) => m.role === "admin")
	) {
		throw new ProtocolError(409, "request rejected", "invalid member set");
	}
	const seenSigning = new Set<string>();
	for (const [name, member] of memberEntries) {
		validateEnvOrMemberName(name);
		validatePublicDevice(member.device);
		validateWrappedKey(member.wrapped);
		const memberSuite = member.wrapped.alg_suite ?? "v1";
		if (memberSuite !== state.alg_suite) {
			throw new ProtocolError(409, "request rejected", "member envelope suite mismatch");
		}
		if (state.alg_suite === "v2-pq-hybrid" && !hasPq(member.device)) {
			throw new ProtocolError(
				409,
				"request rejected",
				"post-quantum environment requires ML-KEM-768 keys for every member",
			);
		}
		const signingKey = member.device.signing.join(",");
		if (seenSigning.has(signingKey) || (member.expires !== null && member.role !== "injector")) {
			throw new ProtocolError(409, "request rejected", "invalid device assignment");
		}
		seenSigning.add(signingKey);
		if (member.oidc !== undefined) {
			if (member.role !== "injector" || member.expires === null) {
				throw new ProtocolError(
					409,
					"request rejected",
					"OIDC policy requires expiring machine injector",
				);
			}
			validateOidcPolicy(member.oidc);
		}
	}

	if (state.allowed.length > 256 || !state.allowed.every((arg) => /^[0-9a-f]{64}$/.test(arg))) {
		throw new ProtocolError(409, "request rejected", "invalid execution policy");
	}

	const itemEntries = Object.entries(state.items);
	if (itemEntries.length > MAX_ITEMS) {
		throw new ProtocolError(409, "request rejected", "too many variables");
	}

	let total = 0;
	const upperNames = new Set<string>();
	const versions = new Set<number>();
	const nonces = new Set<string>();

	for (const [name, item] of itemEntries) {
		validateVarName(name);
		const upper = name.toUpperCase();
		if (upperNames.has(upper)) {
			throw new ProtocolError(409, "request rejected", "ambiguous variable casing");
		}
		upperNames.add(upper);

		if (item.version <= 0 || item.version > state.counter || versions.has(item.version)) {
			throw new ProtocolError(409, "request rejected", "invalid item version");
		}
		versions.add(item.version);

		const nk = nonceKey(item.sealed.nonce);
		if (nonces.has(nk)) {
			throw new ProtocolError(409, "request rejected", "repeated nonce");
		}
		nonces.add(nk);

		const maxB64Len = Math.ceil(MAX_VALUE / 3) * 4;
		if (item.sealed.ciphertext.length > maxB64Len) {
			throw new ProtocolError(409, "request rejected", "oversized ciphertext");
		}
		let rawBytes: Uint8Array;
		try {
			rawBytes = decodeCanonicalBase64(item.sealed.ciphertext, undefined, "item ciphertext");
		} catch {
			throw new ProtocolError(409, "request rejected", "malformed item ciphertext base64");
		}
		total += rawBytes.length;
		if (rawBytes.length > MAX_VALUE || total > MAX_TOTAL) {
			throw new ProtocolError(409, "request rejected", "environment size limit exceeded");
		}
	}
}

export function snapshotMember(
	state: Snapshot,
	device: PublicDevice,
	nowSec: number,
): [string, Member] {
	validatePublicDevice(device);
	for (const [name, member] of Object.entries(state.members)) {
		if (matchesIdentity(member.device, device)) {
			if (member.expires !== null && nowSec >= member.expires) {
				throw new ProtocolError(401, "unauthorized", "machine identity expired");
			}
			return [name, member];
		}
	}
	throw new ProtocolError(401, "unauthorized", "device has no access to this environment");
}

function sameOidc(a: OidcPolicy | undefined, b: OidcPolicy | undefined): boolean {
	if (a === undefined && b === undefined) return true;
	if (a === undefined || b === undefined) return false;
	return a.issuer === b.issuer && a.subject === b.subject && a.audience === b.audience;
}

export function applyDelta(delta: Delta, scope: Scope, before: Snapshot | null): Snapshot {
	const algSuite = delta.alg_suite ?? before?.alg_suite ?? "v1";
	const members = delta.members ?? before?.members;
	if (!members) {
		throw new ProtocolError(409, "request rejected", "missing initial membership");
	}
	const allowed = delta.allowed ?? before?.allowed;
	if (!allowed) {
		throw new ProtocolError(409, "request rejected", "missing initial policy");
	}
	const items: Record<string, NonNullable<Delta["items"][string]>> = before
		? structuredClone(before.items)
		: {};

	const deltaEntries = Object.entries(delta.items);
	if (deltaEntries.length > 2 * MAX_ITEMS) {
		throw new ProtocolError(409, "request rejected", "oversized delta");
	}

	for (const [name, value] of deltaEntries) {
		if (value !== null) {
			if (before !== null && value.version <= before.counter) {
				throw new ProtocolError(409, "request rejected", "item version did not advance");
			}
			items[name] = structuredClone(value);
		} else {
			if (!Object.prototype.hasOwnProperty.call(items, name)) {
				throw new ProtocolError(409, "request rejected", "invalid tombstone");
			}
			delete items[name];
		}
	}

	const next: Snapshot = {
		alg_suite: algSuite,
		scope: structuredClone(scope),
		epoch: delta.epoch,
		counter: delta.counter,
		members: structuredClone(members),
		items,
		allowed: [...new Set(allowed)],
	};
	validateSnapshot(next);

	if (before !== null) {
		if (before.alg_suite === "v2-pq-hybrid" && next.alg_suite === "v1") {
			throw new ProtocolError(409, "request rejected", "algorithm suite downgrade rejected");
		}
		if (next.epoch < before.epoch || next.counter < before.counter) {
			throw new ProtocolError(409, "request rejected", "epoch or counter rollback");
		}
		const upgradingToPq = before.alg_suite === "v1" && next.alg_suite === "v2-pq-hybrid";
		const removedOrChanged = Object.entries(before.members).some(([name, oldM]) => {
			const newM = next.members[name];
			if (!newM) return true;
			const deviceUnchanged = upgradingToPq
				? matchesIdentity(oldM.device, newM.device)
				: exactSameDevice(oldM.device, newM.device);
			return (
				!deviceUnchanged ||
				newM.role !== oldM.role ||
				newM.expires !== oldM.expires ||
				!sameOidc(newM.oidc, oldM.oidc)
			);
		});
		if (removedOrChanged && next.epoch <= before.epoch) {
			throw new ProtocolError(409, "request rejected", "revocation requires key rotation");
		}
		if (next.epoch > before.epoch) {
			for (const item of Object.values(next.items)) {
				if (item.version <= before.counter) {
					throw new ProtocolError(409, "request rejected", "incomplete rotation");
				}
			}
			for (const [name, newM] of Object.entries(next.members)) {
				const oldM = before.members[name];
				if (oldM && encodeWrappedKey(newM.wrapped) === encodeWrappedKey(oldM.wrapped)) {
					throw new ProtocolError(409, "request rejected", "stale key envelope");
				}
			}
		} else if (upgradingToPq) {
			for (const [name, newM] of Object.entries(next.members)) {
				const oldM = before.members[name];
				if (oldM && encodeWrappedKey(newM.wrapped) === encodeWrappedKey(oldM.wrapped)) {
					throw new ProtocolError(409, "request rejected", "incomplete suite upgrade");
				}
			}
		}
	}

	return next;
}

export function applyCommit(project: Project, before: Head | null, commit: Commit): Head {
	if (commit.checkpoint === true) {
		throw new ProtocolError(409, "request rejected", "checkpoint commit requires compact request");
	}
	validatePublicDevice(commit.author);
	if (before !== null) {
		if (
			before.state.scope.project_id !== project.scope.project_id ||
			before.state.scope.environment !== project.scope.environment ||
			commit.revision !== before.revision + 1 ||
			commit.previous !== before.hash
		) {
			throw new ProtocolError(409, "request rejected", "conflicting revision");
		}
		const authorMember = Object.values(before.state.members).find((m) =>
			matchesIdentity(m.device, commit.author),
		);
		if (!authorMember) {
			throw new ProtocolError(409, "request rejected", "unknown commit author");
		}
		if (authorMember.role !== "admin" || authorMember.expires !== null) {
			throw new ProtocolError(409, "request rejected", "commit requires admin");
		}
	} else {
		if (
			!matchesIdentity(project.owner, commit.author) ||
			commit.revision !== 1 ||
			commit.previous !== ""
		) {
			throw new ProtocolError(409, "request rejected", "invalid genesis");
		}
	}

	const message = commitMessageBytes(project, commit);
	const state = applyDelta(commit.delta, project.scope, before ? before.state : null);
	verifyCommitSignatures(
		commit.author,
		message,
		commit.signature,
		commit.pq_signature,
		state.alg_suite,
	);
	const hash = blake3Hex(message);
	return {
		revision: commit.revision,
		hash,
		state,
	};
}

export function applyCompact(project: Project, before: Head | null, commit: Commit): Head {
	validateProject(project, computeProjectId);
	validatePublicDevice(commit.author);
	if (before === null) {
		throw new ProtocolError(409, "request rejected", "cannot compact empty environment");
	}
	if (commit.checkpoint !== true) {
		throw new ProtocolError(409, "request rejected", "compact requires checkpoint commit");
	}
	if (
		before.state.scope.project_id !== project.scope.project_id ||
		before.state.scope.environment !== project.scope.environment ||
		commit.revision !== before.revision + 1 ||
		commit.previous !== before.hash
	) {
		throw new ProtocolError(409, "request rejected", "conflicting revision");
	}
	if (!matchesIdentity(project.owner, commit.author)) {
		throw new ProtocolError(401, "unauthorized", "only project owner can compact history");
	}
	const authorMember = Object.values(before.state.members).find((m) =>
		matchesIdentity(m.device, commit.author),
	);
	if (!authorMember || authorMember.role !== "admin" || authorMember.expires !== null) {
		throw new ProtocolError(401, "unauthorized", "commit requires active owner admin");
	}
	const message = commitMessageBytes(project, commit);
	const state = applyDelta(commit.delta, project.scope, null);
	verifyCommitSignatures(
		commit.author,
		message,
		commit.signature,
		commit.pq_signature,
		state.alg_suite,
	);
	if (encodeSnapshot(state) !== encodeSnapshot(before.state)) {
		throw new ProtocolError(409, "request rejected", "compaction cannot modify environment state");
	}
	const hash = blake3Hex(message);
	return {
		revision: commit.revision,
		hash,
		state,
	};
}

export function verifyInvitation(project: Project, invite: Invitation, nowSec: number): void {
	validatePublicDevice(invite.device);
	if (invite.expires <= nowSec || invite.expires > nowSec + PAIR_SECONDS + SKEW) {
		throw new ProtocolError(401, "unauthorized", "expired pairing code");
	}
	if (invite.code.length !== 24 || !/^[0-9a-f]{24}$/.test(invite.code)) {
		throw new ProtocolError(401, "unauthorized", "invalid pairing code");
	}
	const message = inviteMessageBytes(project, invite);
	verifyInviteSignatures(invite.device, message, invite.signature, invite.pq_signature);
}

export function requireAdmin(
	head: Head | null,
	owner: PublicDevice,
	caller: PublicDevice,
	nowSec: number,
): void {
	let role: Role | null = null;
	if (head !== null) {
		const [, member] = snapshotMember(head.state, caller, nowSec);
		role = member.role;
	} else if (matchesIdentity(owner, caller)) {
		role = "admin";
	}
	if (role !== "admin") {
		throw new ProtocolError(401, "unauthorized", "admin required");
	}
}

export function validateOuterPacket(
	packet: Packet,
	nowSec: number,
	computeId: (owner: PublicDevice, nonce: string) => string,
): void {
	if (
		packet.oidc_token !== undefined &&
		(packet.oidc_token.length === 0 || packet.oidc_token.length > 16_384)
	) {
		throw new ProtocolError(400, "bad request", "invalid OIDC token");
	}
	validateProject(packet.project, computeId);
	validatePublicDevice(packet.device);
	verifyEd25519(packet.device, packetMessageBytes(packet), packet.signature);
	if (Math.abs(nowSec - packet.timestamp) > SKEW) {
		throw new ProtocolError(401, "unauthorized", "clock skew");
	}
}
