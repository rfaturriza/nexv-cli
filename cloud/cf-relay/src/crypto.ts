import { ed25519 } from "@noble/curves/ed25519.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { utf8Bytes } from "./canonical.ts";
import { ProtocolError, type PublicDevice, type WrappedKey } from "./types.ts";

export const ML_KEM_768_EK_LEN = 1184;
export const ML_KEM_768_CT_LEN = 1088;
export const ML_DSA_65_VK_LEN = 1952;
export const ML_DSA_65_SIG_LEN = 3309;

const PQ_COMMIT_CONTEXT = utf8Bytes("nexv/v2/commit");
const PQ_INVITE_CONTEXT = utf8Bytes("nexv/v2/invite");
const V1_DEVICE_CONTEXT = utf8Bytes("nexv/v1/device");
const V2_DEVICE_CONTEXT = utf8Bytes("nexv/v2/device");
const V1_PROJECT_CONTEXT = utf8Bytes("nexv/v1/project");

export function toHex(bytes: Uint8Array): string {
	let out = "";
	for (let i = 0; i < bytes.length; i++) {
		out += bytes[i].toString(16).padStart(2, "0");
	}
	return out;
}

export function fromHex(hex: string, expectedLen?: number, label = "hex"): Uint8Array {
	if (hex.length % 2 !== 0 || (expectedLen !== undefined && hex.length !== expectedLen * 2)) {
		throw new ProtocolError(400, "bad request", `invalid hex length for ${label}`);
	}
	const out = new Uint8Array(hex.length / 2);
	for (let i = 0; i < out.length; i++) {
		const byte = hex.slice(i * 2, i * 2 + 2);
		if (!/^[0-9a-f]{2}$/.test(byte)) {
			throw new ProtocolError(400, "bad request", `non-canonical hex for ${label}`);
		}
		out[i] = Number.parseInt(byte, 16);
	}
	return out;
}

export function encodeStandardBase64(bytes: Uint8Array): string {
	let bin = "";
	for (let i = 0; i < bytes.length; i++) {
		bin += String.fromCharCode(bytes[i]);
	}
	return btoa(bin);
}

export function decodeCanonicalBase64(
	encoded: string,
	expectedLen?: number,
	label = "base64",
): Uint8Array {
	let bin: string;
	try {
		bin = atob(encoded);
	} catch {
		throw new ProtocolError(401, "unauthorized", `invalid base64 for ${label}`);
	}
	const bytes = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) {
		bytes[i] = bin.charCodeAt(i);
	}
	if (
		(expectedLen !== undefined && bytes.length !== expectedLen) ||
		encodeStandardBase64(bytes) !== encoded
	) {
		throw new ProtocolError(401, "unauthorized", `malformed ${label} encoding`);
	}
	return bytes;
}

export function validateMlKem768EncapsulationKeyBytes(ek: Uint8Array): void {
	if (ek.length !== ML_KEM_768_EK_LEN) {
		throw new ProtocolError(401, "unauthorized", "invalid ML-KEM-768 encapsulation key size");
	}
	// FIPS 203 ByteDecode_12 modulus check: every 12-bit coefficient across the 3*384-byte t_hat vector must be < q (3329).
	for (let i = 0; i < 1152; i += 3) {
		const b0 = ek[i];
		const b1 = ek[i + 1];
		const b2 = ek[i + 2];
		const c0 = b0 | ((b1 & 0x0f) << 8);
		const c1 = (b1 >> 4) | (b2 << 4);
		if (c0 >= 3329 || c1 >= 3329) {
			throw new ProtocolError(
				401,
				"unauthorized",
				"invalid ML-KEM-768 encapsulation key coefficient",
			);
		}
	}
}

export function validatePublicDevice(device: PublicDevice): void {
	if (device.pq_wrapping === undefined && device.pq_signing === undefined) {
		return;
	}
	if (device.pq_wrapping === undefined || device.pq_signing === undefined) {
		throw new ProtocolError(401, "unauthorized", "incomplete post-quantum device keys");
	}
	const ek = decodeCanonicalBase64(
		device.pq_wrapping,
		ML_KEM_768_EK_LEN,
		"ML-KEM-768 encapsulation key",
	);
	validateMlKem768EncapsulationKeyBytes(ek);
	decodeCanonicalBase64(device.pq_signing, ML_DSA_65_VK_LEN, "ML-DSA-65 verifying key");
}

export function hasPq(device: PublicDevice): boolean {
	return device.pq_wrapping !== undefined && device.pq_signing !== undefined;
}

export function sameClassicalDevice(a: PublicDevice, b: PublicDevice): boolean {
	if (a.signing.length !== 32 || b.signing.length !== 32) return false;
	for (let i = 0; i < 32; i++) {
		if (a.signing[i] !== b.signing[i] || a.wrapping[i] !== b.wrapping[i]) return false;
	}
	return true;
}

export function exactSameDevice(a: PublicDevice, b: PublicDevice): boolean {
	return (
		sameClassicalDevice(a, b) && a.pq_wrapping === b.pq_wrapping && a.pq_signing === b.pq_signing
	);
}

export function matchesIdentity(stored: PublicDevice, presented: PublicDevice): boolean {
	if (!sameClassicalDevice(stored, presented)) return false;
	if ((stored.pq_wrapping !== undefined) !== (stored.pq_signing !== undefined)) return false;
	if (stored.pq_wrapping !== undefined && presented.pq_wrapping !== stored.pq_wrapping) {
		return false;
	}
	if (stored.pq_signing !== undefined && presented.pq_signing !== stored.pq_signing) {
		return false;
	}
	return true;
}

export function classicalFingerprint(device: PublicDevice): string {
	const input = new Uint8Array(64);
	input.set(device.signing, 0);
	input.set(device.wrapping, 32);
	return toHex(blake3(input, { context: V1_DEVICE_CONTEXT }));
}

export function hybridFingerprint(device: PublicDevice): string {
	validatePublicDevice(device);
	if (device.pq_wrapping === undefined || device.pq_signing === undefined) {
		throw new ProtocolError(401, "unauthorized", "device has no post-quantum keys");
	}
	const ek = decodeCanonicalBase64(
		device.pq_wrapping,
		ML_KEM_768_EK_LEN,
		"ML-KEM-768 encapsulation key",
	);
	const vk = decodeCanonicalBase64(device.pq_signing, ML_DSA_65_VK_LEN, "ML-DSA-65 verifying key");
	const input = new Uint8Array(64 + ek.length + vk.length);
	input.set(device.signing, 0);
	input.set(device.wrapping, 32);
	input.set(ek, 64);
	input.set(vk, 64 + ek.length);
	return toHex(blake3(input, { context: V2_DEVICE_CONTEXT }));
}

export function pairingFingerprint(device: PublicDevice): string {
	if (hasPq(device)) {
		return hybridFingerprint(device);
	}
	validatePublicDevice(device);
	return classicalFingerprint(device);
}

export function computeProjectId(owner: PublicDevice, nonce: string): string {
	const fpBytes = utf8Bytes(classicalFingerprint(owner));
	const nonceBytes = utf8Bytes(nonce);
	const input = new Uint8Array(fpBytes.length + nonceBytes.length);
	input.set(fpBytes, 0);
	input.set(nonceBytes, fpBytes.length);
	return toHex(blake3(input, { context: V1_PROJECT_CONTEXT }));
}

export function blake3Hex(message: Uint8Array): string {
	return toHex(blake3(message));
}

export function verifyEd25519(
	device: PublicDevice,
	message: Uint8Array,
	signatureHex: string,
): void {
	const sig = fromHex(signatureHex, 64, "Ed25519 signature");
	const pub = new Uint8Array(device.signing);
	let ok = false;
	try {
		ok = ed25519.verify(sig, message, pub, { zip215: false });
	} catch {
		ok = false;
	}
	if (!ok) {
		throw new ProtocolError(401, "unauthorized", "device signature invalid");
	}
}

export function verifyMlDsa65(
	vkB64: string,
	context: Uint8Array,
	message: Uint8Array,
	signatureB64: string,
): void {
	const vk = decodeCanonicalBase64(vkB64, ML_DSA_65_VK_LEN, "ML-DSA-65 verifying key");
	const sig = decodeCanonicalBase64(signatureB64, ML_DSA_65_SIG_LEN, "ML-DSA-65 signature");
	let ok = false;
	try {
		ok = ml_dsa65.verify(sig, message, vk, { context });
	} catch {
		ok = false;
	}
	if (!ok) {
		throw new ProtocolError(401, "unauthorized", "ML-DSA-65 signature invalid");
	}
}

export function verifyCommitSignatures(
	author: PublicDevice,
	message: Uint8Array,
	signature: string,
	pqSignature: string | undefined,
	algSuite: "v1" | "v2-pq-hybrid",
): void {
	verifyEd25519(author, message, signature);
	if (pqSignature !== undefined) {
		if (author.pq_signing === undefined) {
			throw new ProtocolError(409, "request rejected", "author has no ML-DSA-65 verifying key");
		}
		verifyMlDsa65(author.pq_signing, PQ_COMMIT_CONTEXT, message, pqSignature);
	} else if (hasPq(author) || algSuite !== "v1") {
		throw new ProtocolError(409, "request rejected", "missing ML-DSA-65 commit signature");
	}
}

export function verifyInviteSignatures(
	device: PublicDevice,
	message: Uint8Array,
	signature: string,
	pqSignature: string | undefined,
): void {
	verifyEd25519(device, message, signature);
	if (pqSignature !== undefined) {
		if (device.pq_signing === undefined) {
			throw new ProtocolError(401, "unauthorized", "device has no ML-DSA-65 verifying key");
		}
		verifyMlDsa65(device.pq_signing, PQ_INVITE_CONTEXT, message, pqSignature);
	} else if (hasPq(device)) {
		throw new ProtocolError(401, "unauthorized", "missing ML-DSA-65 pairing signature");
	}
}

export function validateWrappedKey(wrapped: WrappedKey): void {
	const suite = wrapped.alg_suite ?? "v1";
	if (suite === "v1" && wrapped.pq_encapsulation === undefined) {
		return;
	}
	if (suite === "v2-pq-hybrid" && wrapped.pq_encapsulation !== undefined) {
		decodeCanonicalBase64(wrapped.pq_encapsulation, ML_KEM_768_CT_LEN, "ML-KEM-768 ciphertext");
		return;
	}
	throw new ProtocolError(409, "request rejected", "inconsistent wrapped key envelope suite");
}
