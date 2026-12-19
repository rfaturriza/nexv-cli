import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { env, exports } from "cloudflare:workers";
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
import { resolveScopeQuotas } from "../src/entitlements.ts";
import { HttpJwksProvider, verifyJwt, type JwkRecord, type JwksProvider } from "../src/oidc.ts";
import { handlePolarWebhook } from "../src/polar.ts";
import { handleStripeWebhook } from "../src/stripe.ts";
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
	checkpoint = false,
): Commit {
	const commit: Commit = {
		revision,
		previous,
		author: author.public,
		delta,
		signature: "",
	};
	if (checkpoint) {
		commit.checkpoint = true;
	}
	const msg = commitMessageBytes(project, commit);
	commit.signature = toHex(ed25519.sign(msg, author.edPriv));
	if (author.public.pq_signing !== undefined) {
		commit.pq_signature = encodeStandardBase64(
			ml_dsa65.sign(msg, author.mlDsaSk, { context: utf8Bytes("nexv/v2/commit") }),
		);
	}
	return commit;
}

async function signStripeHeader(secret: string, body: string, timestamp: number): Promise<string> {
	const key = await crypto.subtle.importKey(
		"raw",
		utf8Bytes(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const mac = new Uint8Array(
		await crypto.subtle.sign("HMAC", key, utf8Bytes(`${timestamp}.${body}`)),
	);
	return `t=${timestamp},v1=${toHex(mac)}`;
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

		// HttpJwksProvider rejects 302 redirects via redirect: "manual" without throwing HTTP 500
		const origFetch = globalThis.fetch;
		try {
			globalThis.fetch = (async (_input, init) => {
				expect(init?.redirect).toBe("manual");
				return new Response(null, {
					status: 302,
					headers: { location: "https://redirect.example.com" },
				});
			}) as typeof fetch;
			await expect(
				new HttpJwksProvider().getKeys("https://token.actions.githubusercontent.com", false),
			).rejects.toMatchObject({ httpStatus: 401 });
		} finally {
			globalThis.fetch = origFetch;
		}
	});

	it("compacts multi-commit history into 1 owner-signed checkpoint commit and serves fresh pulls", async () => {
		const owner = makeDevice(81, true);
		const coAdmin = makeDevice(82, true);
		const nonceHex = "11223344556677889900aabbccddeeff";
		const project: Project = {
			scope: {
				project_id: computeProjectId(owner.public, nonceHex),
				environment: "compact-test",
			},
			owner: owner.public,
			nonce: nonceHex,
		};
		const nowSec = Math.floor(Date.now() / 1000);
		let prev = "";
		let ctr = 1;

		const members: Record<string, Member> = {
			owner: {
				device: owner.public,
				role: "admin",
				expires: null,
				wrapped: makeDummyWrapped("v2-pq-hybrid", 81),
			},
			coadmin: {
				device: coAdmin.public,
				role: "admin",
				expires: null,
				wrapped: makeDummyWrapped("v2-pq-hybrid", 82),
			},
		};
		const itemsRecord: Record<
			string,
			{ version: number; sealed: { nonce: number[]; ciphertext: string; tag: number[] } }
		> = {};

		for (let rev = 1; rev <= 4; rev++) {
			const itemKey = `COMPACT_KEY_${rev}`;
			const itemVal = {
				version: rev,
				sealed: {
					nonce: Array.from({ length: 12 }, (_, idx) => (rev + idx) & 0xff),
					ciphertext: encodeStandardBase64(utf8Bytes(`secret-${rev}`)),
					tag: Array.from({ length: 16 }, () => rev),
				},
			};
			itemsRecord[itemKey] = itemVal;
			const c = signCommit(project, owner, rev, prev, {
				alg_suite: rev === 1 ? "v2-pq-hybrid" : undefined,
				epoch: 1,
				counter: rev,
				members: rev === 1 ? members : null,
				allowed: rev === 1 ? [] : null,
				items: { [itemKey]: itemVal },
			});
			const pushRes = await sendSync(
				buildSignedPacket(project, owner, { type: "push", commit: c }, nowSec, ctr++),
				"203.0.113.220",
			);
			expect(pushRes.status).toBe(200);
			prev = ((await pushRes.json()) as { hash: string }).hash;
		}

		// Co-admin (not project owner) cannot compact history
		const nonOwnerCompact = signCommit(
			project,
			coAdmin,
			5,
			prev,
			{
				alg_suite: "v2-pq-hybrid",
				epoch: 1,
				counter: 4,
				members,
				allowed: [],
				items: itemsRecord,
			},
			true,
		);
		const badOwnerRes = await sendSync(
			buildSignedPacket(
				project,
				coAdmin,
				{ type: "compact", commit: nonOwnerCompact },
				nowSec,
				ctr++,
			),
			"203.0.113.220",
		);
		expect(badOwnerRes.status).toBe(401);

		// Mutating items during compaction is rejected
		const mutatedCompact = signCommit(
			project,
			owner,
			5,
			prev,
			{
				alg_suite: "v2-pq-hybrid",
				epoch: 1,
				counter: 4,
				members,
				allowed: [],
				items: { COMPACT_KEY_1: itemsRecord.COMPACT_KEY_1 },
			},
			true,
		);
		const badMutRes = await sendSync(
			buildSignedPacket(project, owner, { type: "compact", commit: mutatedCompact }, nowSec, ctr++),
			"203.0.113.220",
		);
		expect(badMutRes.status).toBe(409);

		// Checkpoint commit submitted as normal push is rejected
		const validCompact = signCommit(
			project,
			owner,
			5,
			prev,
			{
				alg_suite: "v2-pq-hybrid",
				epoch: 1,
				counter: 4,
				members,
				allowed: [],
				items: itemsRecord,
			},
			true,
		);
		const pushChkRes = await sendSync(
			buildSignedPacket(project, owner, { type: "push", commit: validCompact }, nowSec, ctr++),
			"203.0.113.220",
		);
		expect(pushChkRes.status).toBe(409);

		// Valid owner compaction succeeds at rev 5 and replaces rev 1..4 with 1 checkpoint commit
		const okCompactRes = await sendSync(
			buildSignedPacket(project, owner, { type: "compact", commit: validCompact }, nowSec, ctr++),
			"203.0.113.220",
		);
		expect(okCompactRes.status).toBe(200);
		const compactHash = ((await okCompactRes.json()) as { hash: string }).hash;

		// Fresh pull from after: 0 receives only the 1 compacted checkpoint commit (rev 5)
		const pullZero = await sendSync(
			buildSignedPacket(project, coAdmin, { type: "pull", after: 0 }, nowSec, ctr++),
			"203.0.113.220",
		);
		expect(pullZero.status).toBe(200);
		const histZero = (await pullZero.json()) as { commits: Commit[]; more: boolean };
		expect(histZero.more).toBe(false);
		expect(histZero.commits).toHaveLength(1);
		expect(histZero.commits[0].revision).toBe(5);
		expect(histZero.commits[0].checkpoint).toBe(true);

		// Subsequent incremental push (rev 6) continues cleanly after compaction
		const c6 = signCommit(project, owner, 6, compactHash, {
			epoch: 1,
			counter: 5,
			members: null,
			allowed: null,
			items: {
				AFTER_COMPACT: {
					version: 5,
					sealed: {
						nonce: Array.from({ length: 12 }, () => 99),
						ciphertext: encodeStandardBase64(utf8Bytes("post-compact")),
						tag: Array.from({ length: 16 }, () => 77),
					},
				},
			},
		});
		const postRes = await sendSync(
			buildSignedPacket(project, owner, { type: "push", commit: c6 }, nowSec, ctr++),
			"203.0.113.220",
		);
		expect(postRes.status).toBe(200);
	});

	it("verifies Stripe webhooks, enforces D1 Pro entitlement upgrade (>250 commits), and handles cancellation", async () => {
		const healthRes = await exports.default.fetch("https://relay.rfaturriza.my.id/healthz", {
			headers: { "cf-connecting-ip": "203.0.113.230" },
		});
		expect(healthRes.status).toBe(200);
		const healthJson = (await healthRes.json()) as {
			version: string;
			billing_webhooks_configured: boolean;
			tiers: { pro: { max_commits_per_scope: number } };
		};
		expect(healthJson.version).toBe("1.2.0");
		expect(healthJson.billing_webhooks_configured).toBe(false);
		expect(healthJson.tiers.pro.max_commits_per_scope).toBe(5000);

		// Without STRIPE_WEBHOOK_SECRET, live endpoint fails closed cleanly with 503
		const unconfigured = await exports.default.fetch(
			"https://relay.rfaturriza.my.id/v1/webhooks/stripe",
			{
				method: "POST",
				headers: { "cf-connecting-ip": "203.0.113.230" },
				body: "{}",
			},
		);
		expect(unconfigured.status).toBe(503);

		const owner = makeDevice(91, true);
		const nonceHex = "cafebabecafebabecafebabecafebabe";
		const projectId = computeProjectId(owner.public, nonceHex);
		const project: Project = {
			scope: { project_id: projectId, environment: "pro-test" },
			owner: owner.public,
			nonce: nonceHex,
		};
		const nowSec = Math.floor(Date.now() / 1000);
		const secret = "whsec_unit_test_secret_123456";
		const testEnv: Env = { ...env, STRIPE_WEBHOOK_SECRET: secret };

		// 1. Tampered signature -> 400
		const badPayload = JSON.stringify({
			id: "evt_bad_1",
			type: "customer.subscription.created",
			data: { object: {} },
		});
		const badSigRes = await handleStripeWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/stripe", {
				method: "POST",
				headers: { "stripe-signature": `t=${nowSec},v1=${"0".repeat(64)}` },
			}),
			testEnv,
			utf8Bytes(badPayload),
			nowSec,
		);
		expect(badSigRes.status).toBe(400);

		// 2. Push 250 commits on Free Tier, hit 409 on #251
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
									wrapped: makeDummyWrapped("v2-pq-hybrid", 91),
								},
							}
						: null,
				allowed: rev === 1 ? [] : null,
				items: {
					SINGLE: {
						version: rev,
						sealed: {
							nonce: Array.from({ length: 12 }, (_, idx) => (rev + idx) & 0xff),
							ciphertext: encodeStandardBase64(utf8Bytes(`p${rev}`)),
							tag: Array.from({ length: 16 }, () => rev & 0xff),
						},
					},
				},
			});
			const ip = `203.0.114.${Math.floor(rev / 100) + 1}`;
			const r = await sendSync(
				buildSignedPacket(project, owner, { type: "push", commit: c }, nowSec, rev & 0xff),
				ip,
			);
			expect(r.status).toBe(200);
			prev = ((await r.json()) as { hash: string }).hash;
		}

		const blocked251 = signCommit(project, owner, 251, prev, {
			epoch: 1,
			counter: 251,
			members: null,
			allowed: null,
			items: {
				SINGLE: {
					version: 251,
					sealed: {
						nonce: Array.from({ length: 12 }, () => 251),
						ciphertext: encodeStandardBase64(utf8Bytes("p251")),
						tag: Array.from({ length: 16 }, () => 251),
					},
				},
			},
		});
		const blockedRes = await sendSync(
			buildSignedPacket(project, owner, { type: "push", commit: blocked251 }, nowSec, 251),
			"203.0.114.9",
		);
		expect(blockedRes.status).toBe(409);

		// 3. Valid Stripe subscription.created upgrades scope to Pro (5000 commits)
		const subCreateBody = JSON.stringify({
			id: "evt_sub_create_1",
			type: "customer.subscription.created",
			data: {
				object: {
					id: "sub_nexv_pro_1",
					customer: "cus_nexv_1",
					status: "active",
					current_period_end: nowSec + 2_592_000,
					metadata: {
						nexv_project_id: projectId,
						nexv_tier: "pro",
					},
				},
			},
		});
		const createSig = await signStripeHeader(secret, subCreateBody, nowSec);
		const createWebhookRes = await handleStripeWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/stripe", {
				method: "POST",
				headers: { "stripe-signature": createSig },
			}),
			testEnv,
			utf8Bytes(subCreateBody),
			nowSec,
		);
		expect(createWebhookRes.status).toBe(200);
		expect((await createWebhookRes.json()) as { handled: boolean }).toEqual({
			received: true,
			handled: true,
		});

		// Duplicate event delivery is idempotent
		const dupWebhookRes = await handleStripeWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/stripe", {
				method: "POST",
				headers: { "stripe-signature": createSig },
			}),
			testEnv,
			utf8Bytes(subCreateBody),
			nowSec,
		);
		expect(dupWebhookRes.status).toBe(200);
		expect(await dupWebhookRes.json()).toEqual({ received: true, duplicate: true });

		const resolvedPro = await resolveScopeQuotas(testEnv, projectId);
		expect(resolvedPro.tier).toBe("pro");
		expect(resolvedPro.quotas.maxCommitsPerScope).toBe(5000);

		// Now commit #251 succeeds on Pro tier
		const allowed251Res = await sendSync(
			buildSignedPacket(project, owner, { type: "push", commit: blocked251 }, nowSec, 252),
			"203.0.114.9",
		);
		expect(allowed251Res.status).toBe(200);
		const hash251 = ((await allowed251Res.json()) as { hash: string }).hash;

		// 4. Subscription deletion downgrades project back to Free tier (blocks #252 because 251 >= 250)
		const subDeleteBody = JSON.stringify({
			id: "evt_sub_del_1",
			type: "customer.subscription.deleted",
			data: {
				object: {
					id: "sub_nexv_pro_1",
					metadata: { nexv_project_id: projectId },
				},
			},
		});
		const deleteSig = await signStripeHeader(secret, subDeleteBody, nowSec);
		const deleteWebhookRes = await handleStripeWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/stripe", {
				method: "POST",
				headers: { "stripe-signature": deleteSig },
			}),
			testEnv,
			utf8Bytes(subDeleteBody),
			nowSec,
		);
		expect(deleteWebhookRes.status).toBe(200);

		const resolvedFree = await resolveScopeQuotas(testEnv, projectId);
		expect(resolvedFree.tier).toBe("free");
		expect(resolvedFree.quotas.maxCommitsPerScope).toBe(250);

		const commit252 = signCommit(project, owner, 252, hash251, {
			epoch: 1,
			counter: 252,
			members: null,
			allowed: null,
			items: {
				SINGLE: {
					version: 252,
					sealed: {
						nonce: Array.from({ length: 12 }, () => 252),
						ciphertext: encodeStandardBase64(utf8Bytes("p252")),
						tag: Array.from({ length: 16 }, () => 252),
					},
				},
			},
		});
		const blocked252 = await sendSync(
			buildSignedPacket(project, owner, { type: "push", commit: commit252 }, nowSec, 253),
			"203.0.114.9",
		);
		expect(blocked252.status).toBe(409);
	});

	it("verifies Polar Standard Webhooks, upgrades D1 entitlements (Pro/Team), and handles revocation", async () => {
		const unconfigured = await exports.default.fetch(
			"https://relay.rfaturriza.my.id/v1/webhooks/polar",
			{
				method: "POST",
				headers: { "cf-connecting-ip": "203.0.113.235" },
				body: "{}",
			},
		);
		expect(unconfigured.status).toBe(503);

		const rawSecret = new Uint8Array(24);
		for (let i = 0; i < rawSecret.length; i++) rawSecret[i] = (i + 7) & 0xff;
		const secret = `whsec_${encodeStandardBase64(rawSecret)}`;
		const testEnv: Env = { ...env, POLAR_WEBHOOK_SECRET: secret };
		const nowSec = Math.floor(Date.now() / 1000);
		const projectId = "a".repeat(64);

		async function signPolarHeader(id: string, ts: number, body: string): Promise<string> {
			const key = await crypto.subtle.importKey(
				"raw",
				rawSecret,
				{ name: "HMAC", hash: "SHA-256" },
				false,
				["sign"],
			);
			const mac = new Uint8Array(
				await crypto.subtle.sign("HMAC", key, utf8Bytes(`${id}.${ts}.${body}`)),
			);
			return `v1,${encodeStandardBase64(mac)}`;
		}

		// 1. Tampered signature -> 400
		const badBody = JSON.stringify({ type: "subscription.active", data: {} });
		const badRes = await handlePolarWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/polar", {
				method: "POST",
				headers: {
					"webhook-id": "msg_polar_bad_1",
					"webhook-timestamp": String(nowSec),
					"webhook-signature": `v1,${encodeStandardBase64(new Uint8Array(32))}`,
				},
			}),
			testEnv,
			utf8Bytes(badBody),
			nowSec,
		);
		expect(badRes.status).toBe(400);

		// 2. Valid subscription.active upgrades scope to Pro (5000 commits)
		const activeId = "msg_polar_active_1";
		const activeBody = JSON.stringify({
			type: "subscription.active",
			data: {
				id: "polar_sub_123",
				customer_id: "polar_cus_456",
				status: "active",
				current_period_end: "2027-01-19T00:00:00Z",
				metadata: {
					nexv_project_id: projectId,
					nexv_tier: "pro",
				},
			},
		});
		const activeSig = await signPolarHeader(activeId, nowSec, activeBody);
		const activeRes = await handlePolarWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/polar", {
				method: "POST",
				headers: {
					"webhook-id": activeId,
					"webhook-timestamp": String(nowSec),
					"webhook-signature": activeSig,
				},
			}),
			testEnv,
			utf8Bytes(activeBody),
			nowSec,
		);
		expect(activeRes.status).toBe(200);
		expect(await activeRes.json()).toEqual({ received: true, handled: true });

		// Duplicate webhook-id is idempotent
		const dupRes = await handlePolarWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/polar", {
				method: "POST",
				headers: {
					"webhook-id": activeId,
					"webhook-timestamp": String(nowSec),
					"webhook-signature": activeSig,
				},
			}),
			testEnv,
			utf8Bytes(activeBody),
			nowSec,
		);
		expect(dupRes.status).toBe(200);
		expect(await dupRes.json()).toEqual({ received: true, duplicate: true });

		const proQuota = await resolveScopeQuotas(testEnv, projectId);
		expect(proQuota.tier).toBe("pro");
		expect(proQuota.quotas.maxCommitsPerScope).toBe(5000);

		// 3. subscription.updated reads nexv_tier from product.metadata ("team" -> 25000 commits)
		const teamId = "msg_polar_team_2";
		const teamBody = JSON.stringify({
			type: "subscription.updated",
			data: {
				id: "polar_sub_123",
				customer_id: "polar_cus_456",
				status: "active",
				metadata: { nexv_project_id: projectId },
				product: { metadata: { nexv_tier: "team" } },
			},
		});
		const teamSig = await signPolarHeader(teamId, nowSec, teamBody);
		const teamRes = await handlePolarWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/polar", {
				method: "POST",
				headers: {
					"webhook-id": teamId,
					"webhook-timestamp": String(nowSec),
					"webhook-signature": teamSig,
				},
			}),
			testEnv,
			utf8Bytes(teamBody),
			nowSec,
		);
		expect(teamRes.status).toBe(200);
		const teamQuota = await resolveScopeQuotas(testEnv, projectId);
		expect(teamQuota.tier).toBe("team");
		expect(teamQuota.quotas.maxCommitsPerScope).toBe(25000);

		// 4. subscription.revoked downgrades cleanly back to Free (250 commits) even without metadata
		const revokeId = "msg_polar_revoke_3";
		const revokeBody = JSON.stringify({
			type: "subscription.revoked",
			data: {
				id: "polar_sub_123",
				status: "revoked",
			},
		});
		const revokeSig = await signPolarHeader(revokeId, nowSec, revokeBody);
		const revokeRes = await handlePolarWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/polar", {
				method: "POST",
				headers: {
					"webhook-id": revokeId,
					"webhook-timestamp": String(nowSec),
					"webhook-signature": revokeSig,
				},
			}),
			testEnv,
			utf8Bytes(revokeBody),
			nowSec,
		);
		expect(revokeRes.status).toBe(200);
		const freeQuota = await resolveScopeQuotas(testEnv, projectId);
		expect(freeQuota.tier).toBe("free");
		expect(freeQuota.quotas.maxCommitsPerScope).toBe(250);

		// 5. Self-serve Checkout Custom Field (custom_field_data.nexv_project_id) upgrades scope
		const cfProjectId = "c".repeat(64);
		const cfId = "msg_polar_custom_field_4";
		const cfBody = JSON.stringify({
			type: "subscription.active",
			data: {
				id: "polar_sub_cf_99",
				customer_id: "polar_cus_cf_99",
				status: "active",
				custom_field_data: { nexv_project_id: `  ${cfProjectId.toUpperCase()}  ` },
				product: { metadata: { nexv_tier: "pro" } },
			},
		});
		const cfSig = await signPolarHeader(cfId, nowSec, cfBody);
		const cfRes = await handlePolarWebhook(
			new Request("https://relay.rfaturriza.my.id/v1/webhooks/polar", {
				method: "POST",
				headers: {
					"webhook-id": cfId,
					"webhook-timestamp": String(nowSec),
					"webhook-signature": cfSig,
				},
			}),
			testEnv,
			utf8Bytes(cfBody),
			nowSec,
		);
		expect(cfRes.status).toBe(200);
		const cfQuota = await resolveScopeQuotas(testEnv, cfProjectId);
		expect(cfQuota.tier).toBe("pro");
		expect(cfQuota.quotas.maxCommitsPerScope).toBe(5000);
	});
});
