export type AlgSuite = "v1" | "v2-pq-hybrid";
export type Role = "admin" | "viewer" | "injector";

export interface Scope {
	project_id: string;
	environment: string;
}

export interface PublicDevice {
	signing: number[];
	wrapping: number[];
	pq_wrapping?: string;
	pq_signing?: string;
}

export interface WrappedKey {
	alg_suite?: AlgSuite;
	encapsulation: number[];
	pq_encapsulation?: string;
	body: number[];
	tag: number[];
}

export interface Sealed {
	nonce: number[];
	ciphertext: string;
	tag: number[];
}

export interface Item {
	version: number;
	sealed: Sealed;
}

export interface OidcPolicy {
	issuer: string;
	subject: string;
	audience: string;
}

export interface Member {
	device: PublicDevice;
	role: Role;
	expires: number | null;
	oidc?: OidcPolicy;
	wrapped: WrappedKey;
}

export interface Snapshot {
	alg_suite: AlgSuite;
	scope: Scope;
	epoch: number;
	counter: number;
	members: Record<string, Member>;
	items: Record<string, Item>;
	allowed: string[];
}

export interface Head {
	revision: number;
	hash: string;
	state: Snapshot;
}

export interface Project {
	scope: Scope;
	owner: PublicDevice;
	nonce: string;
}

export interface Delta {
	alg_suite?: AlgSuite;
	epoch: number;
	counter: number;
	members: Record<string, Member> | null;
	allowed: string[] | null;
	items: Record<string, Item | null>;
}

export interface Commit {
	revision: number;
	previous: string;
	author: PublicDevice;
	delta: Delta;
	signature: string;
	pq_signature?: string;
	checkpoint?: boolean;
}

export interface Invitation {
	device: PublicDevice;
	code: string;
	expires: number;
	signature: string;
	pq_signature?: string;
}

export type SyncRequest =
	| { type: "pull"; after: number }
	| { type: "push"; commit: Commit }
	| { type: "compact"; commit: Commit }
	| { type: "pair"; invite: Invitation }
	| { type: "redeem"; code: string; fingerprint: string };

export interface Packet {
	project: Project;
	device: PublicDevice;
	timestamp: number;
	nonce: number[];
	request: SyncRequest;
	oidc_token?: string;
	signature: string;
}

export type SyncResponse =
	| { type: "history"; commits: Commit[]; more: boolean }
	| { type: "stored"; hash: string }
	| { type: "paired" }
	| { type: "device"; invite: Invitation };

export class ProtocolError extends Error {
	readonly httpStatus: 400 | 401 | 409 | 413 | 429;
	readonly publicMessage: string;

	constructor(httpStatus: 400 | 401 | 409 | 413 | 429, publicMessage: string, detail?: string) {
		super(detail ?? publicMessage);
		this.httpStatus = httpStatus;
		this.publicMessage = publicMessage;
	}
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function assertNoUnknownKeys(
	obj: Record<string, unknown>,
	allowedKeys: readonly string[],
	label: string,
): void {
	const allowed = new Set(allowedKeys);
	for (const k of Object.keys(obj)) {
		if (!allowed.has(k)) {
			throw new ProtocolError(400, "bad request", `unknown field ${label}.${k}`);
		}
	}
}

export function assertByteArray(v: unknown, expectedLen: number, label: string): number[] {
	if (!Array.isArray(v) || v.length !== expectedLen) {
		throw new ProtocolError(400, "bad request", `invalid byte array length for ${label}`);
	}
	for (let i = 0; i < v.length; i++) {
		const n = v[i];
		if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) {
			throw new ProtocolError(400, "bad request", `invalid byte value for ${label}`);
		}
	}
	return v as number[];
}

export function assertSafeU64(v: unknown, label: string): number {
	if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
		throw new ProtocolError(400, "bad request", `invalid u64 for ${label}`);
	}
	return v;
}

export function assertSafeI64(v: unknown, label: string): number {
	if (typeof v !== "number" || !Number.isSafeInteger(v)) {
		throw new ProtocolError(400, "bad request", `invalid i64 for ${label}`);
	}
	return v;
}

export function assertString(v: unknown, label: string): string {
	if (typeof v !== "string") {
		throw new ProtocolError(400, "bad request", `invalid string for ${label}`);
	}
	return v;
}

export function assertAlgSuite(v: unknown, label: string): AlgSuite {
	if (v !== "v1" && v !== "v2-pq-hybrid") {
		throw new ProtocolError(400, "bad request", `invalid alg_suite for ${label}`);
	}
	return v;
}

export function assertRole(v: unknown, label: string): Role {
	if (v !== "admin" && v !== "viewer" && v !== "injector") {
		throw new ProtocolError(400, "bad request", `invalid role for ${label}`);
	}
	return v;
}

export function parseScope(raw: unknown): Scope {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", "invalid scope");
	assertNoUnknownKeys(raw, ["project_id", "environment"], "scope");
	return {
		project_id: assertString(raw.project_id, "scope.project_id"),
		environment: assertString(raw.environment, "scope.environment"),
	};
}

export function parsePublicDevice(raw: unknown, label = "device"): PublicDevice {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", `invalid ${label}`);
	assertNoUnknownKeys(raw, ["signing", "wrapping", "pq_wrapping", "pq_signing"], label);
	const out: PublicDevice = {
		signing: assertByteArray(raw.signing, 32, `${label}.signing`),
		wrapping: assertByteArray(raw.wrapping, 32, `${label}.wrapping`),
	};
	if (raw.pq_wrapping !== undefined && raw.pq_wrapping !== null) {
		out.pq_wrapping = assertString(raw.pq_wrapping, `${label}.pq_wrapping`);
	}
	if (raw.pq_signing !== undefined && raw.pq_signing !== null) {
		out.pq_signing = assertString(raw.pq_signing, `${label}.pq_signing`);
	}
	return out;
}

export function parseWrappedKey(raw: unknown, label = "wrapped"): WrappedKey {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", `invalid ${label}`);
	assertNoUnknownKeys(
		raw,
		["alg_suite", "encapsulation", "pq_encapsulation", "body", "tag"],
		label,
	);
	const alg_suite: AlgSuite =
		raw.alg_suite === undefined ? "v1" : assertAlgSuite(raw.alg_suite, `${label}.alg_suite`);
	const out: WrappedKey = {
		alg_suite,
		encapsulation: assertByteArray(raw.encapsulation, 32, `${label}.encapsulation`),
		body: assertByteArray(raw.body, 32, `${label}.body`),
		tag: assertByteArray(raw.tag, 16, `${label}.tag`),
	};
	if (raw.pq_encapsulation !== undefined && raw.pq_encapsulation !== null) {
		out.pq_encapsulation = assertString(raw.pq_encapsulation, `${label}.pq_encapsulation`);
	}
	return out;
}

export function parseSealed(raw: unknown, label = "sealed"): Sealed {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", `invalid ${label}`);
	assertNoUnknownKeys(raw, ["nonce", "ciphertext", "tag"], label);
	return {
		nonce: assertByteArray(raw.nonce, 12, `${label}.nonce`),
		ciphertext: assertString(raw.ciphertext, `${label}.ciphertext`),
		tag: assertByteArray(raw.tag, 16, `${label}.tag`),
	};
}

export function parseItem(raw: unknown, label = "item"): Item {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", `invalid ${label}`);
	assertNoUnknownKeys(raw, ["version", "sealed"], label);
	return {
		version: assertSafeU64(raw.version, `${label}.version`),
		sealed: parseSealed(raw.sealed, `${label}.sealed`),
	};
}

export function parseOidcPolicy(raw: unknown, label = "oidc"): OidcPolicy {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", `invalid ${label}`);
	assertNoUnknownKeys(raw, ["issuer", "subject", "audience"], label);
	return {
		issuer: assertString(raw.issuer, `${label}.issuer`),
		subject: assertString(raw.subject, `${label}.subject`),
		audience: assertString(raw.audience, `${label}.audience`),
	};
}

export function parseMember(raw: unknown, label = "member"): Member {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", `invalid ${label}`);
	assertNoUnknownKeys(raw, ["device", "role", "expires", "oidc", "wrapped"], label);
	let expires: number | null;
	if (raw.expires === null || raw.expires === undefined) {
		expires = null;
	} else {
		expires = assertSafeI64(raw.expires, `${label}.expires`);
	}
	const out: Member = {
		device: parsePublicDevice(raw.device, `${label}.device`),
		role: assertRole(raw.role, `${label}.role`),
		expires,
		wrapped: parseWrappedKey(raw.wrapped, `${label}.wrapped`),
	};
	if (raw.oidc !== undefined && raw.oidc !== null) {
		out.oidc = parseOidcPolicy(raw.oidc, `${label}.oidc`);
	}
	return out;
}

export function parseProject(raw: unknown): Project {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", "invalid project");
	assertNoUnknownKeys(raw, ["scope", "owner", "nonce"], "project");
	return {
		scope: parseScope(raw.scope),
		owner: parsePublicDevice(raw.owner, "project.owner"),
		nonce: assertString(raw.nonce, "project.nonce"),
	};
}

export function parseDelta(raw: unknown): Delta {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", "invalid delta");
	assertNoUnknownKeys(
		raw,
		["alg_suite", "epoch", "counter", "members", "allowed", "items"],
		"delta",
	);

	let alg_suite: AlgSuite | undefined;
	if (raw.alg_suite !== undefined && raw.alg_suite !== null) {
		alg_suite = assertAlgSuite(raw.alg_suite, "delta.alg_suite");
	}

	let members: Record<string, Member> | null = null;
	if (raw.members !== undefined && raw.members !== null) {
		if (!isPlainObject(raw.members)) {
			throw new ProtocolError(400, "bad request", "invalid delta.members");
		}
		members = {};
		for (const [k, v] of Object.entries(raw.members)) {
			members[k] = parseMember(v, `delta.members.${k}`);
		}
	}

	let allowed: string[] | null = null;
	if (raw.allowed !== undefined && raw.allowed !== null) {
		if (!Array.isArray(raw.allowed)) {
			throw new ProtocolError(400, "bad request", "invalid delta.allowed");
		}
		allowed = raw.allowed.map((entry, idx) => assertString(entry, `delta.allowed[${idx}]`));
	}

	if (!isPlainObject(raw.items)) {
		throw new ProtocolError(400, "bad request", "invalid delta.items");
	}
	const items: Record<string, Item | null> = {};
	for (const [k, v] of Object.entries(raw.items)) {
		items[k] = v === null ? null : parseItem(v, `delta.items.${k}`);
	}

	const out: Delta = {
		epoch: assertSafeU64(raw.epoch, "delta.epoch"),
		counter: assertSafeU64(raw.counter, "delta.counter"),
		members,
		allowed,
		items,
	};
	if (alg_suite !== undefined) {
		out.alg_suite = alg_suite;
	}
	return out;
}

export function parseCommit(raw: unknown): Commit {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", "invalid commit");
	assertNoUnknownKeys(
		raw,
		["revision", "previous", "author", "delta", "signature", "pq_signature", "checkpoint"],
		"commit",
	);
	const out: Commit = {
		revision: assertSafeU64(raw.revision, "commit.revision"),
		previous: assertString(raw.previous, "commit.previous"),
		author: parsePublicDevice(raw.author, "commit.author"),
		delta: parseDelta(raw.delta),
		signature: assertString(raw.signature, "commit.signature"),
	};
	if (raw.pq_signature !== undefined && raw.pq_signature !== null) {
		out.pq_signature = assertString(raw.pq_signature, "commit.pq_signature");
	}
	if (raw.checkpoint !== undefined && raw.checkpoint !== null) {
		if (raw.checkpoint !== true) {
			throw new ProtocolError(400, "bad request", "invalid commit.checkpoint");
		}
		out.checkpoint = true;
	}
	return out;
}

export function parseInvitation(raw: unknown): Invitation {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", "invalid invitation");
	assertNoUnknownKeys(raw, ["device", "code", "expires", "signature", "pq_signature"], "invite");
	const out: Invitation = {
		device: parsePublicDevice(raw.device, "invite.device"),
		code: assertString(raw.code, "invite.code"),
		expires: assertSafeI64(raw.expires, "invite.expires"),
		signature: assertString(raw.signature, "invite.signature"),
	};
	if (raw.pq_signature !== undefined && raw.pq_signature !== null) {
		out.pq_signature = assertString(raw.pq_signature, "invite.pq_signature");
	}
	return out;
}

export function parseRequest(raw: unknown): SyncRequest {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", "invalid request");
	const type = raw.type;
	switch (type) {
		case "pull":
			assertNoUnknownKeys(raw, ["type", "after"], "request");
			return { type: "pull", after: assertSafeU64(raw.after, "request.after") };
		case "push":
			assertNoUnknownKeys(raw, ["type", "commit"], "request");
			return { type: "push", commit: parseCommit(raw.commit) };
		case "compact":
			assertNoUnknownKeys(raw, ["type", "commit"], "request");
			return { type: "compact", commit: parseCommit(raw.commit) };
		case "pair":
			assertNoUnknownKeys(raw, ["type", "invite"], "request");
			return { type: "pair", invite: parseInvitation(raw.invite) };
		case "redeem":
			assertNoUnknownKeys(raw, ["type", "code", "fingerprint"], "request");
			return {
				type: "redeem",
				code: assertString(raw.code, "request.code"),
				fingerprint: assertString(raw.fingerprint, "request.fingerprint"),
			};
		default:
			throw new ProtocolError(400, "bad request", "unknown request type");
	}
}

export function parsePacket(raw: unknown): Packet {
	if (!isPlainObject(raw)) throw new ProtocolError(400, "bad request", "invalid packet");
	assertNoUnknownKeys(
		raw,
		["project", "device", "timestamp", "nonce", "request", "oidc_token", "signature"],
		"packet",
	);
	const out: Packet = {
		project: parseProject(raw.project),
		device: parsePublicDevice(raw.device, "packet.device"),
		timestamp: assertSafeI64(raw.timestamp, "packet.timestamp"),
		nonce: assertByteArray(raw.nonce, 16, "packet.nonce"),
		request: parseRequest(raw.request),
		signature: assertString(raw.signature, "packet.signature"),
	};
	if (raw.oidc_token !== undefined && raw.oidc_token !== null) {
		out.oidc_token = assertString(raw.oidc_token, "packet.oidc_token");
	}
	return out;
}
