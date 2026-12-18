import { SKEW, validateOidcPolicy } from "./protocol.ts";
import { ProtocolError, isPlainObject, type OidcPolicy } from "./types.ts";

const MAX_JWT_LEN = 16 * 1024;
const MAX_JWKS_BYTES = 256 * 1024;
const JWKS_TTL_MS = 300_000;
const REFRESH_COOLDOWN_MS = 10_000;

export interface JwkRecord {
	kty: string;
	kid?: string;
	use?: string;
	alg?: string;
	crv?: string;
	n?: string;
	e?: string;
	x?: string;
	y?: string;
	ext?: boolean;
	key_ops?: string[];
}

export interface JwksProvider {
	getKeys(issuer: string, forceRefresh: boolean): Promise<JwkRecord[]>;
}

interface CachedJwks {
	keys: JwkRecord[];
	expiresAtMs: number;
	lastRefreshMs: number;
}

function validateHttpsEndpoint(raw: string): URL {
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		throw new ProtocolError(401, "unauthorized", "invalid OIDC HTTPS URL");
	}
	if (
		url.protocol !== "https:" ||
		!url.hostname ||
		url.username !== "" ||
		url.password !== "" ||
		url.hash !== ""
	) {
		throw new ProtocolError(401, "unauthorized", "OIDC endpoint must use HTTPS");
	}
	return url;
}

function decodeBase64Url(encoded: string, label: string): Uint8Array<ArrayBuffer> {
	if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
		throw new ProtocolError(401, "unauthorized", `invalid base64url for ${label}`);
	}
	const padLen = (4 - (encoded.length % 4)) % 4;
	const std = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
	let bin: string;
	try {
		bin = atob(std);
	} catch {
		throw new ProtocolError(401, "unauthorized", `malformed base64url for ${label}`);
	}
	const out = new Uint8Array(new ArrayBuffer(bin.length));
	for (let i = 0; i < bin.length; i++) {
		out[i] = bin.charCodeAt(i);
	}
	return out;
}

async function fetchJsonCapped(url: string): Promise<unknown> {
	let resp: Response;
	try {
		resp = await fetch(url, {
			method: "GET",
			redirect: "manual",
			signal: AbortSignal.timeout(10_000),
		});
	} catch {
		throw new ProtocolError(401, "unauthorized", "OIDC metadata fetch failed");
	}
	if (resp.status !== 200 || !resp.body) {
		throw new ProtocolError(401, "unauthorized", "OIDC metadata fetch failed");
	}
	const reader = resp.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > MAX_JWKS_BYTES) {
			await reader.cancel();
			throw new ProtocolError(401, "unauthorized", "OIDC metadata exceeds 256 KiB cap");
		}
		chunks.push(value);
	}
	const merged = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		merged.set(chunk, offset);
		offset += chunk.byteLength;
	}
	try {
		return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(merged));
	} catch {
		throw new ProtocolError(401, "unauthorized", "invalid OIDC metadata JSON");
	}
}

export class HttpJwksProvider implements JwksProvider {
	private readonly cache = new Map<string, CachedJwks>();

	async getKeys(issuer: string, forceRefresh: boolean): Promise<JwkRecord[]> {
		const nowMs = Date.now();
		const entry = this.cache.get(issuer);
		if (entry) {
			const valid = nowMs < entry.expiresAtMs;
			const throttled = forceRefresh && nowMs < entry.lastRefreshMs + REFRESH_COOLDOWN_MS;
			if ((valid && !forceRefresh) || throttled) {
				return entry.keys;
			}
		}

		const base = validateHttpsEndpoint(issuer);
		if (issuer.endsWith("/") || base.search !== "") {
			throw new ProtocolError(401, "unauthorized", "invalid OIDC issuer");
		}

		const discoveryRaw = await fetchJsonCapped(`${issuer}/.well-known/openid-configuration`);
		if (!isPlainObject(discoveryRaw) || typeof discoveryRaw.jwks_uri !== "string") {
			throw new ProtocolError(401, "unauthorized", "invalid OIDC discovery payload");
		}
		const jwksUrl = validateHttpsEndpoint(discoveryRaw.jwks_uri);
		const jwksRaw = await fetchJsonCapped(jwksUrl.toString());
		if (!isPlainObject(jwksRaw) || !Array.isArray(jwksRaw.keys) || jwksRaw.keys.length === 0) {
			throw new ProtocolError(401, "unauthorized", "empty JWKS");
		}

		const keys = jwksRaw.keys.filter(isPlainObject) as unknown as JwkRecord[];
		this.cache.set(issuer, {
			keys,
			expiresAtMs: nowMs + JWKS_TTL_MS,
			lastRefreshMs: nowMs,
		});
		return keys;
	}
}

export const defaultJwksProvider = new HttpJwksProvider();

async function verifySignature(
	alg: string,
	jwk: JwkRecord,
	signingInput: Uint8Array<ArrayBuffer>,
	sigBytes: Uint8Array<ArrayBuffer>,
): Promise<void> {
	if (jwk.use !== undefined && jwk.use !== "sig") {
		throw new ProtocolError(401, "unauthorized", "JWK not intended for signatures");
	}
	if (jwk.alg !== undefined && jwk.alg !== alg) {
		throw new ProtocolError(401, "unauthorized", "JWK algorithm mismatch");
	}

	if (alg === "RS256" || alg === "RS384" || alg === "RS512") {
		if (jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string") {
			throw new ProtocolError(401, "unauthorized", "expected RSA JWK");
		}
		const hash = alg === "RS256" ? "SHA-256" : alg === "RS384" ? "SHA-384" : "SHA-512";
		const key = await crypto.subtle.importKey(
			"jwk",
			{ kty: "RSA", n: jwk.n, e: jwk.e, ext: true },
			{ name: "RSASSA-PKCS1-v1_5", hash },
			false,
			["verify"],
		);
		const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBytes, signingInput);
		if (!ok) {
			throw new ProtocolError(401, "unauthorized", "RSA OIDC signature invalid");
		}
		return;
	}

	if (alg === "ES256" || alg === "ES384") {
		if (jwk.kty !== "EC" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
			throw new ProtocolError(401, "unauthorized", "expected EC JWK");
		}
		const namedCurve = alg === "ES256" ? "P-256" : "P-384";
		const coordLen = alg === "ES256" ? 32 : 48;
		const hash = alg === "ES256" ? "SHA-256" : "SHA-384";
		if (jwk.crv !== namedCurve) {
			throw new ProtocolError(401, "unauthorized", "unexpected EC curve");
		}
		const x = decodeBase64Url(jwk.x, "EC x");
		const y = decodeBase64Url(jwk.y, "EC y");
		if (x.length !== coordLen || y.length !== coordLen) {
			throw new ProtocolError(401, "unauthorized", "invalid EC coordinate length");
		}
		const key = await crypto.subtle.importKey(
			"jwk",
			{ kty: "EC", crv: namedCurve, x: jwk.x, y: jwk.y, ext: true },
			{ name: "ECDSA", namedCurve },
			false,
			["verify"],
		);
		const ok = await crypto.subtle.verify({ name: "ECDSA", hash }, key, sigBytes, signingInput);
		if (!ok) {
			throw new ProtocolError(401, "unauthorized", "ECDSA OIDC signature invalid");
		}
		return;
	}

	throw new ProtocolError(401, "unauthorized", "unsupported JWT algorithm");
}

export async function verifyJwt(
	token: string,
	policy: OidcPolicy,
	provider: JwksProvider,
	nowSec: number,
): Promise<void> {
	validateOidcPolicy(policy);
	if (token.length === 0 || token.length > MAX_JWT_LEN) {
		throw new ProtocolError(401, "unauthorized", "invalid OIDC token length");
	}
	const parts = token.split(".");
	if (parts.length !== 3) {
		throw new ProtocolError(401, "unauthorized", "malformed JWT structure");
	}
	const [headerB64, claimsB64, sigB64] = parts;

	let headerRaw: unknown;
	try {
		headerRaw = JSON.parse(
			new TextDecoder("utf-8", { fatal: true }).decode(decodeBase64Url(headerB64, "JWT header")),
		);
	} catch (err) {
		if (err instanceof ProtocolError) throw err;
		throw new ProtocolError(401, "unauthorized", "malformed JWT header");
	}
	if (!isPlainObject(headerRaw) || typeof headerRaw.alg !== "string") {
		throw new ProtocolError(401, "unauthorized", "invalid JWT header");
	}
	const allowedAlgs = new Set(["RS256", "RS384", "RS512", "ES256", "ES384"]);
	if (!allowedAlgs.has(headerRaw.alg)) {
		throw new ProtocolError(401, "unauthorized", "disallowed JWT algorithm");
	}
	const kid = typeof headerRaw.kid === "string" && headerRaw.kid.length > 0 ? headerRaw.kid : null;
	if (!kid) {
		throw new ProtocolError(401, "unauthorized", "missing JWT key id");
	}

	let keys = await provider.getKeys(policy.issuer, false);
	let jwk = keys.find((k) => k.kid === kid);
	if (!jwk) {
		keys = await provider.getKeys(policy.issuer, true);
		jwk = keys.find((k) => k.kid === kid);
	}
	if (!jwk) {
		throw new ProtocolError(401, "unauthorized", "unknown OIDC signing key");
	}

	const signingInput = new TextEncoder().encode(
		`${headerB64}.${claimsB64}`,
	) as Uint8Array<ArrayBuffer>;
	const sigBytes = decodeBase64Url(sigB64, "JWT signature");
	await verifySignature(headerRaw.alg, jwk, signingInput, sigBytes);

	let claimsRaw: unknown;
	try {
		claimsRaw = JSON.parse(
			new TextDecoder("utf-8", { fatal: true }).decode(decodeBase64Url(claimsB64, "JWT claims")),
		);
	} catch (err) {
		if (err instanceof ProtocolError) throw err;
		throw new ProtocolError(401, "unauthorized", "malformed JWT claims");
	}
	if (!isPlainObject(claimsRaw)) {
		throw new ProtocolError(401, "unauthorized", "invalid JWT claims object");
	}
	if (claimsRaw.iss !== policy.issuer) {
		throw new ProtocolError(401, "unauthorized", "OIDC issuer mismatch");
	}
	if (claimsRaw.sub !== policy.subject) {
		throw new ProtocolError(401, "unauthorized", "OIDC subject mismatch");
	}
	const audOk =
		typeof claimsRaw.aud === "string"
			? claimsRaw.aud === policy.audience
			: Array.isArray(claimsRaw.aud) && claimsRaw.aud.includes(policy.audience);
	if (!audOk) {
		throw new ProtocolError(401, "unauthorized", "OIDC audience mismatch");
	}
	if (typeof claimsRaw.exp !== "number" || !Number.isSafeInteger(claimsRaw.exp)) {
		throw new ProtocolError(401, "unauthorized", "missing JWT exp");
	}
	if (nowSec >= claimsRaw.exp + SKEW) {
		throw new ProtocolError(401, "unauthorized", "OIDC token expired");
	}
	if (claimsRaw.nbf !== undefined) {
		if (
			typeof claimsRaw.nbf !== "number" ||
			!Number.isSafeInteger(claimsRaw.nbf) ||
			nowSec + SKEW < claimsRaw.nbf
		) {
			throw new ProtocolError(401, "unauthorized", "OIDC token not yet valid");
		}
	}
	if (claimsRaw.iat !== undefined) {
		if (
			typeof claimsRaw.iat !== "number" ||
			!Number.isSafeInteger(claimsRaw.iat) ||
			claimsRaw.iat > nowSec + SKEW
		) {
			throw new ProtocolError(401, "unauthorized", "OIDC token issued in the future");
		}
	}
}
