import type {
	Commit,
	Delta,
	Invitation,
	Item,
	Member,
	OidcPolicy,
	Packet,
	Project,
	PublicDevice,
	Scope,
	Sealed,
	Snapshot,
	SyncRequest,
	WrappedKey,
} from "./types.ts";

const utf8Encoder = new TextEncoder();

export function utf8Bytes(s: string): Uint8Array {
	return utf8Encoder.encode(s);
}

function cmpUtf8(a: string, b: string): number {
	const ab = utf8Encoder.encode(a);
	const bb = utf8Encoder.encode(b);
	const len = Math.min(ab.length, bb.length);
	for (let i = 0; i < len; i++) {
		if (ab[i] !== bb[i]) return ab[i] < bb[i] ? -1 : 1;
	}
	return ab.length === bb.length ? 0 : ab.length < bb.length ? -1 : 1;
}

function encodeSortedRecord<T>(record: Record<string, T>, encodeVal: (value: T) => string): string {
	const keys = Object.keys(record).sort(cmpUtf8);
	const parts: string[] = [];
	for (const k of keys) {
		parts.push(`${JSON.stringify(k)}:${encodeVal(record[k])}`);
	}
	return `{${parts.join(",")}}`;
}

export function encodeScope(scope: Scope): string {
	return `{"project_id":${JSON.stringify(scope.project_id)},"environment":${JSON.stringify(scope.environment)}}`;
}

export function encodePublicDevice(device: PublicDevice): string {
	const parts = [
		`"signing":${JSON.stringify(device.signing)}`,
		`"wrapping":${JSON.stringify(device.wrapping)}`,
	];
	if (device.pq_wrapping !== undefined) {
		parts.push(`"pq_wrapping":${JSON.stringify(device.pq_wrapping)}`);
	}
	if (device.pq_signing !== undefined) {
		parts.push(`"pq_signing":${JSON.stringify(device.pq_signing)}`);
	}
	return `{${parts.join(",")}}`;
}

export function encodeProject(project: Project): string {
	return `{"scope":${encodeScope(project.scope)},"owner":${encodePublicDevice(project.owner)},"nonce":${JSON.stringify(project.nonce)}}`;
}

export function encodeSealed(sealed: Sealed): string {
	return `{"nonce":${JSON.stringify(sealed.nonce)},"ciphertext":${JSON.stringify(sealed.ciphertext)},"tag":${JSON.stringify(sealed.tag)}}`;
}

export function encodeItem(item: Item): string {
	return `{"version":${item.version},"sealed":${encodeSealed(item.sealed)}}`;
}

export function encodeOidcPolicy(oidc: OidcPolicy): string {
	return `{"issuer":${JSON.stringify(oidc.issuer)},"subject":${JSON.stringify(oidc.subject)},"audience":${JSON.stringify(oidc.audience)}}`;
}

export function encodeWrappedKey(wrapped: WrappedKey): string {
	const parts: string[] = [];
	if (wrapped.alg_suite !== undefined && wrapped.alg_suite !== "v1") {
		parts.push(`"alg_suite":${JSON.stringify(wrapped.alg_suite)}`);
	}
	parts.push(`"encapsulation":${JSON.stringify(wrapped.encapsulation)}`);
	if (wrapped.pq_encapsulation !== undefined) {
		parts.push(`"pq_encapsulation":${JSON.stringify(wrapped.pq_encapsulation)}`);
	}
	parts.push(`"body":${JSON.stringify(wrapped.body)}`);
	parts.push(`"tag":${JSON.stringify(wrapped.tag)}`);
	return `{${parts.join(",")}}`;
}

export function encodeMember(member: Member): string {
	const parts = [
		`"device":${encodePublicDevice(member.device)}`,
		`"role":${JSON.stringify(member.role)}`,
		`"expires":${member.expires === null ? "null" : String(member.expires)}`,
	];
	if (member.oidc !== undefined) {
		parts.push(`"oidc":${encodeOidcPolicy(member.oidc)}`);
	}
	parts.push(`"wrapped":${encodeWrappedKey(member.wrapped)}`);
	return `{${parts.join(",")}}`;
}

export function encodeDelta(delta: Delta): string {
	const parts: string[] = [];
	if (delta.alg_suite !== undefined) {
		parts.push(`"alg_suite":${JSON.stringify(delta.alg_suite)}`);
	}
	parts.push(`"epoch":${delta.epoch}`);
	parts.push(`"counter":${delta.counter}`);
	parts.push(
		`"members":${delta.members === null ? "null" : encodeSortedRecord(delta.members, encodeMember)}`,
	);
	if (delta.allowed === null) {
		parts.push(`"allowed":null`);
	} else {
		// Deduplicate + UTF-8 sort to match Rust BTreeSet<String> serialization
		const uniqSorted = [...new Set(delta.allowed)].sort(cmpUtf8);
		parts.push(`"allowed":${JSON.stringify(uniqSorted)}`);
	}
	parts.push(
		`"items":${encodeSortedRecord(delta.items, (v) => (v === null ? "null" : encodeItem(v)))}`,
	);
	return `{${parts.join(",")}}`;
}

export function encodeInvitation(invite: Invitation): string {
	const parts = [
		`"device":${encodePublicDevice(invite.device)}`,
		`"code":${JSON.stringify(invite.code)}`,
		`"expires":${invite.expires}`,
		`"signature":${JSON.stringify(invite.signature)}`,
	];
	if (invite.pq_signature !== undefined) {
		parts.push(`"pq_signature":${JSON.stringify(invite.pq_signature)}`);
	}
	return `{${parts.join(",")}}`;
}

export function encodeSnapshot(state: Snapshot): string {
	const parts: string[] = [];
	if (state.alg_suite !== "v1") {
		parts.push(`"alg_suite":${JSON.stringify(state.alg_suite)}`);
	}
	parts.push(`"scope":${encodeScope(state.scope)}`);
	parts.push(`"epoch":${state.epoch}`);
	parts.push(`"counter":${state.counter}`);
	parts.push(`"members":${encodeSortedRecord(state.members, encodeMember)}`);
	parts.push(`"items":${encodeSortedRecord(state.items, encodeItem)}`);
	const uniqAllowed = [...new Set(state.allowed)].sort(cmpUtf8);
	parts.push(`"allowed":${JSON.stringify(uniqAllowed)}`);
	return `{${parts.join(",")}}`;
}

export function encodeCommit(commit: Commit): string {
	const parts = [
		`"revision":${commit.revision}`,
		`"previous":${JSON.stringify(commit.previous)}`,
		`"author":${encodePublicDevice(commit.author)}`,
		`"delta":${encodeDelta(commit.delta)}`,
		`"signature":${JSON.stringify(commit.signature)}`,
	];
	if (commit.pq_signature !== undefined) {
		parts.push(`"pq_signature":${JSON.stringify(commit.pq_signature)}`);
	}
	if (commit.checkpoint === true) {
		parts.push(`"checkpoint":true`);
	}
	return `{${parts.join(",")}}`;
}

export function encodeRequest(req: SyncRequest): string {
	switch (req.type) {
		case "pull":
			return `{"type":"pull","after":${req.after}}`;
		case "push":
			return `{"type":"push","commit":${encodeCommit(req.commit)}}`;
		case "compact":
			return `{"type":"compact","commit":${encodeCommit(req.commit)}}`;
		case "pair":
			return `{"type":"pair","invite":${encodeInvitation(req.invite)}}`;
		case "redeem":
			return `{"type":"redeem","code":${JSON.stringify(req.code)},"fingerprint":${JSON.stringify(req.fingerprint)}}`;
	}
}

export function commitMessageBytes(project: Project, commit: Commit): Uint8Array {
	const domain = commit.checkpoint === true ? "nexv/v2/checkpoint" : "nexv/v1/commit";
	const json = `[${JSON.stringify(domain)},${encodeProject(project)},${commit.revision},${JSON.stringify(commit.previous)},${encodePublicDevice(commit.author)},${encodeDelta(commit.delta)}]`;
	return utf8Bytes(json);
}

export function inviteMessageBytes(project: Project, invite: Invitation): Uint8Array {
	const json = `["nexv/v1/invite",${encodeProject(project)},${encodePublicDevice(invite.device)},${JSON.stringify(invite.code)},${invite.expires}]`;
	return utf8Bytes(json);
}

export function packetMessageBytes(packet: Packet): Uint8Array {
	const core = [
		`"nexv/v1/request"`,
		encodeProject(packet.project),
		encodePublicDevice(packet.device),
		String(packet.timestamp),
		JSON.stringify(packet.nonce),
		encodeRequest(packet.request),
	];
	if (packet.oidc_token !== undefined) {
		core.push(JSON.stringify(packet.oidc_token));
	}
	return utf8Bytes(`[${core.join(",")}]`);
}
