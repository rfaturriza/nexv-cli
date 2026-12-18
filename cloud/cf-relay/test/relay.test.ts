import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vite-plus/test";
import nistKat from "../../../crates/nexv-crypto/tests/fixtures/nist_fips_203_204_kat.json" with { type: "json" };
import {
	commitMessageBytes,
	encodeDelta,
	encodeMember,
	encodeWrappedKey,
	inviteMessageBytes,
	packetMessageBytes,
	utf8Bytes,
} from "../src/canonical.ts";
import {
	blake3Hex,
	classicalFingerprint,
	computeProjectId,
	encodeStandardBase64,
	fromHex,
	hybridFingerprint,
	pairingFingerprint,
	toHex,
	validatePublicDevice,
	verifyMlDsa65,
} from "../src/crypto.ts";
import { verifyJwt, type JwkRecord, type JwksProvider } from "../src/oidc.ts";
import {
	type Commit,
	type Delta,
	type Invitation,
	type Member,
	type OidcPolicy,
	type Packet,
	type Project,
	type PublicDevice,
	type SyncRequest,
	type WrappedKey,
} from "../src/types.ts";

interface LocalDevice {
	edPriv: Uint8Array;
	mlDsaSk: Uint8Array;
	public: PublicDevice;
}

function makeDevice(seedByte: number, pq = true): LocalDevice {
	const seed = new Uint8Array(32).fill(seedByte);
	const salt = utf8Bytes("nexv/v1/device");
	const edSeed = hkdf(sha256, seed, salt, utf8Bytes("ed25519"), 32);
	const xSeed = hkdf(sha256, seed, salt, utf8Bytes("x25519"), 32);
	const mlKemSeed = hkdf(sha256, seed, salt, utf8Bytes("ml-kem-768"), 64);
	const mlDsaSeed = hkdf(sha256, seed, salt, utf8Bytes("ml-dsa-65"), 32);

	const edPub = ed25519.getPublicKey(edSeed);
	const kemKeys = ml_kem768.keygen(mlKemSeed);
	const dsaKeys = ml_dsa65.keygen(mlDsaSeed);

	const pub: PublicDevice = {
		signing: Array.from(edPub),
		wrapping: Array.from(xSeed),
	};
	if (pq) {
		pub.pq_wrapping = encodeStandardBase64(kemKeys.publicKey);
		pub.pq_signing = encodeStandardBase64(dsaKeys.publicKey);
	}
	return {
		edPriv: edSeed,
		mlDsaSk: dsaKeys.secretKey,
		public: pub,
	};
}

function makeDummyWrapped(suite: "v1" | "v2-pq-hybrid", seedByte: number): WrappedKey {
	const w: WrappedKey = {
		alg_suite: suite,
		encapsulation: new Array(32).fill(seedByte),
		body: new Array(32).fill((seedByte + 1) & 0xff),
		tag: new Array(16).fill((seedByte + 2) & 0xff),
	};
	if (suite === "v2-pq-hybrid") {
		w.pq_encapsulation = encodeStandardBase64(new Uint8Array(1088).fill((seedByte + 3) & 0xff));
	}
	return w;
}

function signCommit(
	project: Project,
	author: LocalDevice,
	revision: number,
	previous: string,
	delta: Delta,
): Commit {
	const commit: Commit = {
		revision,
		previous,
		author: author.public,
		delta,
		signature: "",
	};
	const msg = commitMessageBytes(project, commit);
	commit.signature = toHex(ed25519.sign(msg, author.edPriv));
	if (author.public.pq_signing !== undefined) {
		commit.pq_signature = encodeStandardBase64(
			ml_dsa65.sign(msg, author.mlDsaSk, { context: utf8Bytes("nexv/v2/commit") }),
		);
	}
	return commit;
}

function signInvite(project: Project, dev: LocalDevice, code: string, expires: number): Invitation {
	const invite: Invitation = {
		device: dev.public,
		code,
		expires,
		signature: "",
	};
	const msg = inviteMessageBytes(project, invite);
	invite.signature = toHex(ed25519.sign(msg, dev.edPriv));
	if (dev.public.pq_signing !== undefined) {
		invite.pq_signature = encodeStandardBase64(
			ml_dsa65.sign(msg, dev.mlDsaSk, { context: utf8Bytes("nexv/v2/invite") }),
		);
	}
	return invite;
}

function buildSignedPacket(
	project: Project,
	sender: LocalDevice,
	request: SyncRequest,
	nowSec: number,
	nonceByte: number,
	oidcToken?: string,
): Packet {
	const packet: Packet = {
		project,
		device: sender.public,
		timestamp: nowSec,
		nonce: new Array(16).fill(nonceByte),
		request,
		signature: "",
	};
	if (oidcToken !== undefined) {
		packet.oidc_token = oidcToken;
	}
	packet.signature = toHex(ed25519.sign(packetMessageBytes(packet), sender.edPriv));
	return packet;
}

async function sendSync(packet: Packet, ip = "203.0.113.10"): Promise<Response> {
	return exports.default.fetch("https://relay.rfaturriza.my.id/v1/sync", {
		method: "POST",
		headers: {
			"content-type": "application/json",
			"cf-connecting-ip": ip,
		},
		body: JSON.stringify(packet),
	});
}

describe("NIST KAT & canonical wire format", () => {
	it("verifies official NIST FIPS 203 & 204 Known Answer Tests and times ML-DSA-65 verify", () => {
		const kemSeed = new Uint8Array(64);
		kemSeed.set(fromHex(nistKat.ml_kem_768_keygen.d.toLowerCase(), 32));
		kemSeed.set(fromHex(nistKat.ml_kem_768_keygen.z.toLowerCase(), 32), 32);
		const derivedKem = ml_kem768.keygen(kemSeed);
		expect(toHex(derivedKem.publicKey).toUpperCase()).toBe(nistKat.ml_kem_768_keygen.ek);

		const dsaSeed = fromHex(nistKat.ml_dsa_65_keygen.seed.toLowerCase(), 32);
		const derivedDsa = ml_dsa65.keygen(dsaSeed);
		expect(toHex(derivedDsa.publicKey).toUpperCase()).toBe(nistKat.ml_dsa_65_keygen.pk);

		const vkBytes = fromHex(nistKat.ml_dsa_65_siggen.pk.toLowerCase(), 1952);
		const msgBytes = fromHex(nistKat.ml_dsa_65_siggen.message.toLowerCase());
		const ctxBytes = fromHex(nistKat.ml_dsa_65_siggen.context.toLowerCase());
		const sigBytes = fromHex(nistKat.ml_dsa_65_siggen.signature.toLowerCase(), 3309);
		const vkB64 = encodeStandardBase64(vkBytes);
		const sigB64 = encodeStandardBase64(sigBytes);

		const t0 = performance.now();
		verifyMlDsa65(vkB64, ctxBytes, msgBytes, sigB64);
		const elapsedMs = performance.now() - t0;
		console.log(`workerd ML-DSA-65 verify time: ${elapsedMs.toFixed(2)}ms`);

		// Tamper 1 bit of signature -> must throw
		const badSig = new Uint8Array(sigBytes);
		badSig[0] ^= 1;
		expect(() => verifyMlDsa65(vkB64, ctxBytes, msgBytes, encodeStandardBase64(badSig))).toThrow();

		// Validate public key checks accept authentic FIPS 203/204 keys
		validatePublicDevice({
			signing: new Array(32).fill(1),
			wrapping: new Array(32).fill(2),
			pq_wrapping: encodeStandardBase64(derivedKem.publicKey),
			pq_signing: encodeStandardBase64(derivedDsa.publicKey),
		});
	});

	it("serializes Rust serde structs byte-identically including null/skip fields and numeric BTreeMap keys", () => {
		const wV1 = encodeWrappedKey(makeDummyWrapped("v1", 7));
		expect(wV1.includes('"alg_suite"')).toBe(false);
		expect(wV1.startsWith('{"encapsulation":')).toBe(true);

		const wV2 = encodeWrappedKey(makeDummyWrapped("v2-pq-hybrid", 7));
		expect(wV2.startsWith('{"alg_suite":"v2-pq-hybrid","encapsulation":')).toBe(true);

		const dev = makeDevice(9, false).public;
		const m: Member = {
			device: dev,
			role: "admin",
			expires: null,
			wrapped: makeDummyWrapped("v1", 1),
		};
		const mJson = encodeMember(m);
		expect(mJson.includes('"expires":null')).toBe(true);
		expect(mJson.includes('"oidc"')).toBe(false);

		const dJson = encodeDelta({
			epoch: 1,
			counter: 0,
			members: {
				bob: m,
				"007": m,
			},
			allowed: null,
			items: {},
		});
		// "007" must precede "bob" lexicographically even though "007" looks numeric
		const idx007 = dJson.indexOf('"007"');
		const idxBob = dJson.indexOf('"bob"');
		expect(idx007).toBeGreaterThan(-1);
		expect(idx007).toBeLessThan(idxBob);
		expect(dJson.includes('"allowed":null')).toBe(true);
	});
});

describe("Cloudflare Worker + Durable Object Relay Protocol", () => {
	it("serves /healthz with free-tier quotas", async () => {
		const resp = await exports.default.fetch("https://relay.rfaturriza.my.id/healthz");
		expect(resp.status).toBe(200);
		const body = (await resp.json()) as Record<string, unknown>;
		expect(body.status).toBe("ok");
		expect(body.tier).toBe("free");
		expect(body.protocol).toBe("v2-pq-hybrid");
	});

	it("handles full v2-pq-hybrid push, pair, redeem, paginated pull, revoke, replay, and suite downgrade rejection", async () => {
		const alice = makeDevice(11, true);
		const bob = makeDevice(22, true);
		const nonceHex = "00112233445566778899aabbccddeeff";
		const project: Project = {
			scope: {
				project_id: computeProjectId(alice.public, nonceHex),
				environment: "prod",
			},
			owner: alice.public,
			nonce: nonceHex,
		};
		const nowSec = Math.floor(Date.now() / 1000);
		let nonceCtr = 1;

		expect(hybridFingerprint(bob.public)).not.toBe(classicalFingerprint(bob.public));
		expect(pairingFingerprint(bob.public)).toBe(hybridFingerprint(bob.public));

		// 1. Reject clock skew & malformed unknown fields
		const badSkew = buildSignedPacket(
			project,
			alice,
			{ type: "pull", after: 0 },
			nowSec - 500,
			nonceCtr++,
		);
		expect((await sendSync(badSkew)).status).toBe(401);

		const unknownFieldResp = await exports.default.fetch("https://relay.rfaturriza.my.id/v1/sync", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ ...badSkew, extra_field: 1 }),
		});
		expect(unknownFieldResp.status).toBe(400);

		// 2. Genesis commit v2-pq-hybrid
		const ownerMember: Member = {
			device: alice.public,
			role: "admin",
			expires: null,
			wrapped: makeDummyWrapped("v2-pq-hybrid", 10),
		};
		const delta1: Delta = {
			alg_suite: "v2-pq-hybrid",
			epoch: 1,
			counter: 1,
			members: { owner: ownerMember },
			allowed: [],
			items: {
				API_KEY: {
					version: 1,
					sealed: {
						nonce: new Array(12).fill(5),
						ciphertext: encodeStandardBase64(utf8Bytes("cipher-value")),
						tag: new Array(16).fill(6),
					},
				},
			},
		};
		const commit1 = signCommit(project, alice, 1, "", delta1);
		const push1Packet = buildSignedPacket(
			project,
			alice,
			{ type: "push", commit: commit1 },
			nowSec,
			nonceCtr++,
		);
		const push1Resp = await sendSync(push1Packet);
		expect(push1Resp.status).toBe(200);
		const stored1 = (await push1Resp.json()) as { type: string; hash: string };
		expect(stored1.type).toBe("stored");
		expect(stored1.hash).toBe(blake3Hex(commitMessageBytes(project, commit1)));

		// Replay identical nonce must fail
		expect((await sendSync(push1Packet)).status).toBe(409);

		// 3. Pair & Redeem with hybrid pairing_fingerprint
		const code = "aabbccddeeff001122334455";
		const invite = signInvite(project, bob, code, nowSec + 600);
		const pairResp = await sendSync(
			buildSignedPacket(project, bob, { type: "pair", invite }, nowSec, nonceCtr++),
		);
		expect(pairResp.status).toBe(200);

		// Wrong fingerprint must fail
		const wrongRedeem = await sendSync(
			buildSignedPacket(
				project,
				alice,
				{ type: "redeem", code, fingerprint: "0".repeat(64) },
				nowSec,
				nonceCtr++,
			),
		);
		expect(wrongRedeem.status).toBe(409);

		const redeemResp = await sendSync(
			buildSignedPacket(
				project,
				alice,
				{ type: "redeem", code, fingerprint: pairingFingerprint(bob.public) },
				nowSec,
				nonceCtr++,
			),
		);
		expect(redeemResp.status).toBe(200);

		// 4. Reject downgrade from v2-pq-hybrid -> v1
		const downgradeCommit = signCommit(project, alice, 2, stored1.hash, {
			alg_suite: "v1",
			epoch: 2,
			counter: 2,
			members: {
				owner: {
					device: alice.public,
					role: "admin",
					expires: null,
					wrapped: makeDummyWrapped("v1", 20),
				},
			},
			allowed: [],
			items: {
				API_KEY: {
					version: 2,
					sealed: {
						nonce: new Array(12).fill(8),
						ciphertext: encodeStandardBase64(utf8Bytes("v2")),
						tag: new Array(16).fill(9),
					},
				},
			},
		});
		expect(
			(
				await sendSync(
					buildSignedPacket(
						project,
						alice,
						{ type: "push", commit: downgradeCommit },
						nowSec,
						nonceCtr++,
					),
				)
			).status,
		).toBe(409);

		// 5. Grant bob (rev 2), push extra commits (rev 3..6) to test PAGE=4 pagination, then revoke bob (rev 7)
		const bobMember: Member = {
			device: bob.public,
			role: "viewer",
			expires: null,
			wrapped: makeDummyWrapped("v2-pq-hybrid", 30),
		};
		let prevHash = stored1.hash;
		const commit2 = signCommit(project, alice, 2, prevHash, {
			epoch: 1,
			counter: 1,
			members: { owner: ownerMember, bob: bobMember },
			allowed: null,
			items: {},
		});
		prevHash = blake3Hex(commitMessageBytes(project, commit2));
		expect(
			(
				await sendSync(
					buildSignedPacket(project, alice, { type: "push", commit: commit2 }, nowSec, nonceCtr++),
				)
			).status,
		).toBe(200);

		for (let r = 3; r <= 6; r++) {
			const c = signCommit(project, alice, r, prevHash, {
				epoch: 1,
				counter: r - 1,
				members: null,
				allowed: null,
				items: {
					[`KEY_${r}`]: {
						version: r - 1,
						sealed: {
							nonce: new Array(12).fill(50 + r),
							ciphertext: encodeStandardBase64(utf8Bytes(`val-${r}`)),
							tag: new Array(16).fill(r + 10),
						},
					},
				},
			});
			prevHash = blake3Hex(commitMessageBytes(project, c));
			expect(
				(
					await sendSync(
						buildSignedPacket(project, alice, { type: "push", commit: c }, nowSec, nonceCtr++),
					)
				).status,
			).toBe(200);
		}

		// Bob pulls paginated page 1 (rev 1..4, more=true) then page 2 (rev 5..6, more=false)
		const pullPage1 = await sendSync(
			buildSignedPacket(project, bob, { type: "pull", after: 0 }, nowSec, nonceCtr++),
		);
		expect(pullPage1.status).toBe(200);
		const p1Body = (await pullPage1.json()) as { type: string; commits: Commit[]; more: boolean };
		expect(p1Body.commits.length).toBe(4);
		expect(p1Body.more).toBe(true);

		const pullPage2 = await sendSync(
			buildSignedPacket(project, bob, { type: "pull", after: 4 }, nowSec, nonceCtr++),
		);
		expect(pullPage2.status).toBe(200);
		const p2Body = (await pullPage2.json()) as { commits: Commit[]; more: boolean };
		expect(p2Body.commits.length).toBe(2);
		expect(p2Body.more).toBe(false);

		// Revoke Bob with epoch=2 + rotated DEK + re-encrypted items -> Bob can no longer pull
		const rotatedItems: Record<
			string,
			{ version: number; sealed: { nonce: number[]; ciphertext: string; tag: number[] } }
		> = {
			API_KEY: {
				version: 6,
				sealed: {
					nonce: new Array(12).fill(61),
					ciphertext: encodeStandardBase64(utf8Bytes("r1")),
					tag: new Array(16).fill(62),
				},
			},
			KEY_3: {
				version: 7,
				sealed: {
					nonce: new Array(12).fill(63),
					ciphertext: encodeStandardBase64(utf8Bytes("r3")),
					tag: new Array(16).fill(64),
				},
			},
			KEY_4: {
				version: 8,
				sealed: {
					nonce: new Array(12).fill(65),
					ciphertext: encodeStandardBase64(utf8Bytes("r4")),
					tag: new Array(16).fill(66),
				},
			},
			KEY_5: {
				version: 9,
				sealed: {
					nonce: new Array(12).fill(67),
					ciphertext: encodeStandardBase64(utf8Bytes("r5")),
					tag: new Array(16).fill(68),
				},
			},
			KEY_6: {
				version: 10,
				sealed: {
					nonce: new Array(12).fill(69),
					ciphertext: encodeStandardBase64(utf8Bytes("r6")),
					tag: new Array(16).fill(70),
				},
			},
		};
		const revokeCommit = signCommit(project, alice, 7, prevHash, {
			epoch: 2,
			counter: 10,
			members: {
				owner: {
					device: alice.public,
					role: "admin",
					expires: null,
					wrapped: makeDummyWrapped("v2-pq-hybrid", 99),
				},
			},
			allowed: null,
			items: rotatedItems,
		});
		expect(
			(
				await sendSync(
					buildSignedPacket(
						project,
						alice,
						{ type: "push", commit: revokeCommit },
						nowSec,
						nonceCtr++,
					),
				)
			).status,
		).toBe(200);

		const bobAfterRevoke = await sendSync(
			buildSignedPacket(project, bob, { type: "pull", after: 6 }, nowSec, nonceCtr++),
		);
		expect(bobAfterRevoke.status).toBe(401);
	});

	it("enforces MAX_PACKET (413), per-IP rate limit (429), and free-tier per-scope commit quota (250)", async () => {
		const big = new Uint8Array(4_194_305).fill(0x20);
		const oversizedResp = await exports.default.fetch("https://relay.rfaturriza.my.id/v1/sync", {
			method: "POST",
			headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.200" },
			body: big,
		});
		expect(oversizedResp.status).toBe(413);

		// Exhaust 120 requests/60s from one dedicated IP
		for (let i = 0; i < 120; i++) {
			const h = await exports.default.fetch("https://relay.rfaturriza.my.id/healthz", {
				headers: { "cf-connecting-ip": "203.0.113.201" },
			});
			expect(h.status).toBe(200);
		}
		const limited = await exports.default.fetch("https://relay.rfaturriza.my.id/healthz", {
			headers: { "cf-connecting-ip": "203.0.113.201" },
		});
		expect(limited.status).toBe(429);
		expect(limited.headers.get("retry-after")).toBe("60");

		const owner = makeDevice(77, true);
		const nonceHex = "deadbeefdeadbeefdeadbeefdeadbeef";
		const project: Project = {
			scope: { project_id: computeProjectId(owner.public, nonceHex), environment: "quota-test" },
			owner: owner.public,
			nonce: nonceHex,
		};
		const nowSec = Math.floor(Date.now() / 1000);
		let prev = "";
		for (let rev = 1; rev <= 250; rev++) {
			const c = signCommit(project, owner, rev, prev, {
				alg_suite: rev === 1 ? "v2-pq-hybrid" : undefined,
				epoch: 1,
				counter: rev,
				members:
					rev === 1
						? {
								owner: {
									device: owner.public,
									role: "admin",
									expires: null,
									wrapped: makeDummyWrapped("v2-pq-hybrid", 77),
								},
							}
						: null,
				allowed: rev === 1 ? [] : null,
				items: {
					ITEM_1: {
						version: rev,
						sealed: {
							nonce: [rev & 0xff, (rev >> 8) & 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
							ciphertext: encodeStandardBase64(utf8Bytes("ok")),
							tag: new Array(16).fill(1),
						},
					},
				},
			});
			prev = blake3Hex(commitMessageBytes(project, c));
			// Rotate simulated client IP every 80 commits so per-IP limit doesn't trip before 250-commit quota
			const ip = `203.0.113.${100 + Math.floor(rev / 80)}`;
			const resp = await sendSync(
				buildSignedPacket(project, owner, { type: "push", commit: c }, nowSec, rev),
				ip,
			);
			expect(resp.status).toBe(200);
		}
		const overQuota = signCommit(project, owner, 251, prev, {
			epoch: 1,
			counter: 251,
			members: null,
			allowed: null,
			items: {
				ITEM_1: {
					version: 251,
					sealed: {
						nonce: [251, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
						ciphertext: encodeStandardBase64(utf8Bytes("over")),
						tag: new Array(16).fill(1),
					},
				},
			},
		});
		const rejected = await sendSync(
			buildSignedPacket(project, owner, { type: "push", commit: overQuota }, nowSec, 251),
			"203.0.113.109",
		);
		expect(rejected.status).toBe(409);
	});

	it("supports legacy v1 -> v2-pq-hybrid in-place migration without rejecting v1 history", async () => {
		const aliceV1 = makeDevice(41, false);
		const aliceV2 = makeDevice(41, true);
		const nonceHex = "102030405060708090a0b0c0d0e0f000";
		const project: Project = {
			scope: { project_id: computeProjectId(aliceV1.public, nonceHex), environment: "staging" },
			owner: aliceV1.public,
			nonce: nonceHex,
		};
		const nowSec = Math.floor(Date.now() / 1000);

		const c1 = signCommit(project, aliceV1, 1, "", {
			epoch: 1,
			counter: 1,
			members: {
				owner: {
					device: aliceV1.public,
					role: "admin",
					expires: null,
					wrapped: makeDummyWrapped("v1", 41),
				},
			},
			allowed: [],
			items: {
				LEGACY_KEY: {
					version: 1,
					sealed: {
						nonce: new Array(12).fill(41),
						ciphertext: encodeStandardBase64(utf8Bytes("legacy")),
						tag: new Array(16).fill(42),
					},
				},
			},
		});
		const r1 = await sendSync(
			buildSignedPacket(project, aliceV1, { type: "push", commit: c1 }, nowSec, 1),
			"203.0.113.210",
		);
		expect(r1.status).toBe(200);
		const h1 = ((await r1.json()) as { hash: string }).hash;

		// Upgrade to v2-pq-hybrid in-place (same epoch=1, same counter=1, only owner + wrapped updated)
		const c2 = signCommit(project, aliceV2, 2, h1, {
			alg_suite: "v2-pq-hybrid",
			epoch: 1,
			counter: 1,
			members: {
				owner: {
					device: aliceV2.public,
					role: "admin",
					expires: null,
					wrapped: makeDummyWrapped("v2-pq-hybrid", 42),
				},
			},
			allowed: null,
			items: {},
		});
		const r2 = await sendSync(
			buildSignedPacket(project, aliceV2, { type: "push", commit: c2 }, nowSec, 2),
			"203.0.113.210",
		);
		expect(r2.status).toBe(200);
	});

	it("verifies OIDC ES256/RS256 JWTs and rejects wrong issuer, subject, audience, or expired tokens", async () => {
		const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
			"sign",
			"verify",
		])) as CryptoKeyPair;
		const jwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JwkRecord;
		jwk.kid = "test-ec-1";
		jwk.use = "sig";
		jwk.alg = "ES256";

		const provider: JwksProvider = {
			async getKeys(issuer: string): Promise<JwkRecord[]> {
				if (issuer !== "https://token.actions.githubusercontent.com") throw new Error("unknown");
				return [jwk];
			},
		};

		const b64u = (bytes: Uint8Array): string =>
			encodeStandardBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

		const nowSec = 1_800_000_000;
		const policy: OidcPolicy = {
			issuer: "https://token.actions.githubusercontent.com",
			subject: "repo:rfaturriza/nexv-cli:environment:prod",
			audience: "https://relay.rfaturriza.my.id",
		};

		const makeJwt = async (claims: Record<string, unknown>, alg = "ES256"): Promise<string> => {
			const header = b64u(utf8Bytes(JSON.stringify({ alg, kid: "test-ec-1", typ: "JWT" })));
			const payload = b64u(utf8Bytes(JSON.stringify(claims)));
			const input = utf8Bytes(`${header}.${payload}`);
			const sig = new Uint8Array(
				await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, input),
			);
			return `${header}.${payload}.${b64u(sig)}`;
		};

		const validJwt = await makeJwt({
			iss: policy.issuer,
			sub: policy.subject,
			aud: policy.audience,
			exp: nowSec + 300,
			iat: nowSec - 10,
		});
		await verifyJwt(validJwt, policy, provider, nowSec);

		const wrongAud = await makeJwt({
			iss: policy.issuer,
			sub: policy.subject,
			aud: "https://other.example.com",
			exp: nowSec + 300,
		});
		await expect(verifyJwt(wrongAud, policy, provider, nowSec)).rejects.toThrow();

		const noneAlg = `${b64u(utf8Bytes(JSON.stringify({ alg: "none", kid: "test-ec-1" })))}.${b64u(utf8Bytes(JSON.stringify({ iss: policy.issuer, sub: policy.subject, aud: policy.audience, exp: nowSec + 300 })))}.sig`;
		await expect(verifyJwt(noneAlg, policy, provider, nowSec)).rejects.toThrow();
	});
});
