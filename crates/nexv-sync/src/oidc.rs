use crate::{client::transport, protocol::SKEW};
use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nexv_vault::OidcPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_JWT_LEN: usize = 16 * 1024;
const MAX_JWKS_BYTES: u64 = 256 * 1024;
const JWKS_TTL: Duration = Duration::from_secs(300);
const REFRESH_COOLDOWN: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(rename = "use", default)]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Deserialize)]
struct Discovery {
    jwks_uri: String,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(value) => value == expected,
            Self::Many(values) => values.iter().any(|value| value == expected),
        }
    }
}

#[derive(Deserialize)]
struct JwtClaims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    iat: Option<i64>,
}

pub trait JwksProvider: Send + Sync {
    /// # Errors
    /// Fails when discovery, HTTPS fetch, or JWKS parsing fails.
    fn keys(&self, issuer: &str, force_refresh: bool) -> Result<Vec<Jwk>>;
}

struct CachedJwks {
    keys: Vec<Jwk>,
    expires_at: Instant,
    last_refresh: Instant,
}

#[derive(Default)]
pub struct HttpJwksProvider {
    cache: Mutex<HashMap<String, CachedJwks>>,
}

impl HttpJwksProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

fn validate_https(raw: &str) -> Result<url::Url> {
    let url = url::Url::parse(raw)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "OIDC endpoint must use HTTPS"
    );
    Ok(url)
}

fn fetch_json<T: serde::de::DeserializeOwned>(agent: &ureq::Agent, url: &str) -> Result<T> {
    let mut response = agent.get(url).call()?;
    ensure!(response.status().is_success(), "OIDC metadata fetch failed");
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_JWKS_BYTES)
        .read_to_vec()?;
    Ok(serde_json::from_slice(&body)?)
}

impl JwksProvider for HttpJwksProvider {
    fn keys(&self, issuer: &str, force_refresh: bool) -> Result<Vec<Jwk>> {
        let now = Instant::now();
        {
            let guard = self
                .cache
                .lock()
                .map_err(|_| anyhow!("JWKS cache poisoned"))?;
            if let Some(entry) = guard.get(issuer) {
                let valid = now < entry.expires_at;
                let throttled = force_refresh && now < entry.last_refresh + REFRESH_COOLDOWN;
                if (valid && !force_refresh) || throttled {
                    return Ok(entry.keys.clone());
                }
            }
        }
        let base = validate_https(issuer)?;
        ensure!(
            !issuer.ends_with('/') && base.query().is_none(),
            "invalid OIDC issuer"
        );
        let agent = transport();
        let discovery_url = format!("{issuer}/.well-known/openid-configuration");
        let discovery: Discovery = fetch_json(&agent, &discovery_url)?;
        let jwks_url = validate_https(&discovery.jwks_uri)?;
        let jwks: JwkSet = fetch_json(&agent, jwks_url.as_str())?;
        ensure!(!jwks.keys.is_empty(), "empty JWKS");

        let mut guard = self
            .cache
            .lock()
            .map_err(|_| anyhow!("JWKS cache poisoned"))?;
        guard.insert(
            issuer.to_owned(),
            CachedJwks {
                keys: jwks.keys.clone(),
                expires_at: now + JWKS_TTL,
                last_refresh: now,
            },
        );
        Ok(jwks.keys)
    }
}

pub struct StaticJwksProvider {
    by_issuer: HashMap<String, Vec<Jwk>>,
}

impl StaticJwksProvider {
    #[must_use]
    pub fn new(by_issuer: HashMap<String, Vec<Jwk>>) -> Self {
        Self { by_issuer }
    }
}

impl JwksProvider for StaticJwksProvider {
    fn keys(&self, issuer: &str, _force_refresh: bool) -> Result<Vec<Jwk>> {
        self.by_issuer
            .get(issuer)
            .cloned()
            .context("unknown OIDC issuer")
    }
}

fn verify_signature(alg: &str, jwk: &Jwk, signing_input: &[u8], sig: &[u8]) -> Result<()> {
    ensure!(
        jwk.key_use.as_deref().is_none_or(|u| u == "sig"),
        "JWK not intended for signatures"
    );
    ensure!(
        jwk.alg.as_deref().is_none_or(|a| a == alg),
        "JWK algorithm mismatch"
    );
    match alg {
        "RS256" | "RS384" | "RS512" => {
            ensure!(jwk.kty == "RSA", "expected RSA JWK");
            let n = URL_SAFE_NO_PAD.decode(jwk.n.as_deref().context("missing RSA modulus")?)?;
            let e = URL_SAFE_NO_PAD.decode(jwk.e.as_deref().context("missing RSA exponent")?)?;
            let algorithm = match alg {
                "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &RSA_PKCS1_2048_8192_SHA512,
                _ => unreachable!(),
            };
            RsaPublicKeyComponents { n: &n, e: &e }
                .verify(algorithm, signing_input, sig)
                .map_err(|_| anyhow!("RSA OIDC signature invalid"))
        }
        "ES256" | "ES384" => {
            ensure!(jwk.kty == "EC", "expected EC JWK");
            let (expected_crv, coord_len, algorithm) = if alg == "ES256" {
                ("P-256", 32, &ECDSA_P256_SHA256_FIXED)
            } else {
                ("P-384", 48, &ECDSA_P384_SHA384_FIXED)
            };
            ensure!(
                jwk.crv.as_deref() == Some(expected_crv),
                "unexpected EC curve"
            );
            let x = URL_SAFE_NO_PAD.decode(jwk.x.as_deref().context("missing EC x")?)?;
            let y = URL_SAFE_NO_PAD.decode(jwk.y.as_deref().context("missing EC y")?)?;
            ensure!(
                x.len() == coord_len && y.len() == coord_len,
                "invalid EC coordinate length"
            );
            let mut point = Vec::with_capacity(1 + 2 * coord_len);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(algorithm, &point)
                .verify(signing_input, sig)
                .map_err(|_| anyhow!("ECDSA OIDC signature invalid"))
        }
        _ => bail!("unsupported JWT algorithm"),
    }
}

/// Verify an OIDC JWT against a pinned member policy and JWKS provider.
///
/// # Errors
/// Rejects malformed tokens, disallowed algorithms, unknown keys, invalid signatures,
/// expired or not-yet-valid tokens, and mismatched issuer, subject, or audience claims.
pub fn verify_jwt(
    token: &str,
    policy: &OidcPolicy,
    provider: &dyn JwksProvider,
    now: i64,
) -> Result<()> {
    policy.validate()?;
    ensure!(
        !token.is_empty() && token.len() <= MAX_JWT_LEN,
        "invalid OIDC token length"
    );
    let mut parts = token.split('.');
    let header_b64 = parts.next().context("missing JWT header")?;
    let claims_b64 = parts.next().context("missing JWT payload")?;
    let sig_b64 = parts.next().context("missing JWT signature")?;
    ensure!(parts.next().is_none(), "malformed JWT structure");

    let header_bytes = URL_SAFE_NO_PAD.decode(header_b64)?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)?;
    ensure!(
        matches!(
            header.alg.as_str(),
            "RS256" | "RS384" | "RS512" | "ES256" | "ES384"
        ),
        "disallowed JWT algorithm"
    );
    let kid = header
        .kid
        .as_deref()
        .filter(|k| !k.is_empty())
        .context("missing JWT key id")?;

    let keys = provider.keys(&policy.issuer, false)?;
    let jwk = if let Some(found) = keys.iter().find(|k| k.kid.as_deref() == Some(kid)) {
        found.clone()
    } else {
        provider
            .keys(&policy.issuer, true)?
            .into_iter()
            .find(|k| k.kid.as_deref() == Some(kid))
            .context("unknown OIDC signing key")?
    };

    let signing_input_len = header_b64.len() + 1 + claims_b64.len();
    let signing_input = &token.as_bytes()[..signing_input_len];
    let signature = URL_SAFE_NO_PAD.decode(sig_b64)?;
    verify_signature(&header.alg, &jwk, signing_input, &signature)?;

    let claims_bytes = URL_SAFE_NO_PAD.decode(claims_b64)?;
    let raw_claims: Value = serde_json::from_slice(&claims_bytes)?;
    ensure!(raw_claims.is_object(), "invalid JWT claims object");
    let claims: JwtClaims = serde_json::from_value(raw_claims)?;
    let skew = i64::try_from(SKEW)?;
    ensure!(claims.iss == policy.issuer, "OIDC issuer mismatch");
    ensure!(claims.sub == policy.subject, "OIDC subject mismatch");
    ensure!(
        claims.aud.contains(&policy.audience),
        "OIDC audience mismatch"
    );
    ensure!(now < claims.exp.saturating_add(skew), "OIDC token expired");
    if let Some(nbf) = claims.nbf {
        ensure!(now.saturating_add(skew) >= nbf, "OIDC token not yet valid");
    }
    if let Some(iat) = claims.iat {
        ensure!(
            iat <= now.saturating_add(skew),
            "OIDC token issued in the future"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        rand::SystemRandom,
        rsa::{KeyPair as RsaKeyPair, KeySize},
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256},
    };
    use serde_json::json;

    fn der_len(bytes: &[u8]) -> Result<(usize, &[u8])> {
        let first = *bytes.first().context("empty der len")?;
        if first & 0x80 == 0 {
            return Ok((usize::from(first), &bytes[1..]));
        }
        let octets = usize::from(first & 0x7f);
        ensure!(
            (1..=4).contains(&octets) && bytes.len() > octets,
            "bad der len"
        );
        let mut len = 0usize;
        for &b in &bytes[1..=octets] {
            len = (len << 8) | usize::from(b);
        }
        Ok((len, &bytes[1 + octets..]))
    }

    fn der_int(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
        ensure!(bytes.first() == Some(&0x02), "expected DER INTEGER");
        let (len, rest) = der_len(&bytes[1..])?;
        ensure!(rest.len() >= len, "truncated DER INTEGER");
        let (val, tail) = rest.split_at(len);
        Ok((val.strip_prefix(&[0]).unwrap_or(val), tail))
    }

    fn rsa_n_e(der: &[u8]) -> Result<(&[u8], &[u8])> {
        ensure!(der.first() == Some(&0x30), "expected DER SEQUENCE");
        let (len, body) = der_len(&der[1..])?;
        ensure!(body.len() >= len, "truncated DER SEQUENCE");
        let (n, rest) = der_int(&body[..len])?;
        let (e, tail) = der_int(rest)?;
        ensure!(tail.is_empty(), "trailing DER bytes");
        Ok((n, e))
    }

    fn sign_jwt(
        header: &Value,
        claims: &Value,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<String> {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?);
        let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let input = format!("{h}.{c}");
        let sig = URL_SAFE_NO_PAD.encode(sign(input.as_bytes())?);
        Ok(format!("{input}.{sig}"))
    }

    fn make_ec_fixture() -> Result<(EcdsaKeyPair, StaticJwksProvider, OidcPolicy)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| anyhow!("ec keygen"))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .map_err(|_| anyhow!("ec parse"))?;
        let pub_bytes = key.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        let issuer = "https://token.actions.githubusercontent.com";
        let jwk = Jwk {
            kty: "EC".into(),
            kid: Some("ec-1".into()),
            key_use: Some("sig".into()),
            alg: Some("ES256".into()),
            crv: Some("P-256".into()),
            n: None,
            e: None,
            x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
            y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
        };
        let provider = StaticJwksProvider::new(HashMap::from([(issuer.into(), vec![jwk])]));
        let policy = OidcPolicy {
            issuer: issuer.into(),
            subject: "repo:rfaturriza/nexv-cli:environment:prod".into(),
            audience: "https://nexv.example".into(),
        };
        Ok((key, provider, policy))
    }

    fn sign_ec(key: &EcdsaKeyPair, header: &Value, claims: &Value) -> Result<String> {
        let rng = SystemRandom::new();
        sign_jwt(header, claims, |msg| {
            Ok(key
                .sign(&rng, msg)
                .map_err(|_| anyhow!("ec sign"))?
                .as_ref()
                .to_vec())
        })
    }

    #[test]
    fn ecdsa_p256_jwt_verification_and_claim_enforcement() -> Result<()> {
        let (key, provider, policy) = make_ec_fixture()?;
        let now = 1_700_000_000;
        let header = json!({"alg":"ES256","typ":"JWT","kid":"ec-1"});
        let valid_claims = json!({
            "iss": policy.issuer,
            "sub": policy.subject,
            "aud": ["other", policy.audience],
            "exp": now + 300,
            "nbf": now - 10,
            "iat": now - 10
        });
        let jwt = sign_ec(&key, &header, &valid_claims)?;
        verify_jwt(&jwt, &policy, &provider, now)?;

        let expired = sign_ec(
            &key,
            &header,
            &json!({
                "iss": policy.issuer,
                "sub": policy.subject,
                "aud": policy.audience,
                "exp": now - 200
            }),
        )?;
        assert!(verify_jwt(&expired, &policy, &provider, now).is_err());

        let future_nbf = sign_ec(
            &key,
            &header,
            &json!({
                "iss": policy.issuer,
                "sub": policy.subject,
                "aud": policy.audience,
                "exp": now + 600,
                "nbf": now + 200
            }),
        )?;
        assert!(verify_jwt(&future_nbf, &policy, &provider, now).is_err());

        let alg_none = sign_jwt(&json!({"alg":"none","kid":"ec-1"}), &valid_claims, |_| {
            Ok(vec![])
        })?;
        assert!(verify_jwt(&alg_none, &policy, &provider, now).is_err());

        let wrong_sub = sign_ec(
            &key,
            &header,
            &json!({
                "iss": policy.issuer,
                "sub": "repo:evil/other:ref:refs/heads/main",
                "aud": policy.audience,
                "exp": now + 300
            }),
        )?;
        assert!(verify_jwt(&wrong_sub, &policy, &provider, now).is_err());

        let unknown_kid = sign_ec(&key, &json!({"alg":"ES256","kid":"missing"}), &valid_claims)?;
        assert!(verify_jwt(&unknown_kid, &policy, &provider, now).is_err());
        Ok(())
    }

    #[test]
    fn rsa_2048_rs256_jwt_verification() -> Result<()> {
        let rng = SystemRandom::new();
        let rsa = RsaKeyPair::generate(KeySize::Rsa2048).map_err(|_| anyhow!("rsa keygen"))?;
        let (n, e) = rsa_n_e(rsa.public_key().as_ref())?;
        let issuer = "https://gitlab.com";
        let jwk = Jwk {
            kty: "RSA".into(),
            kid: Some("rsa-1".into()),
            key_use: Some("sig".into()),
            alg: Some("RS256".into()),
            crv: None,
            n: Some(URL_SAFE_NO_PAD.encode(n)),
            e: Some(URL_SAFE_NO_PAD.encode(e)),
            x: None,
            y: None,
        };
        let provider = StaticJwksProvider::new(HashMap::from([(issuer.into(), vec![jwk])]));
        let policy = OidcPolicy {
            issuer: issuer.into(),
            subject: "project_path:rfaturriza/nexv-cli:ref_type:branch:ref:main".into(),
            audience: "nexv-relay".into(),
        };
        let now = 1_700_000_000;
        let header = json!({"alg":"RS256","typ":"JWT","kid":"rsa-1"});
        let claims = json!({
            "iss": issuer,
            "sub": policy.subject,
            "aud": policy.audience,
            "exp": now + 300
        });
        let jwt = sign_jwt(&header, &claims, |msg| {
            let mut sig = vec![0u8; rsa.public_modulus_len()];
            rsa.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                .map_err(|_| anyhow!("rsa sign"))?;
            Ok(sig)
        })?;
        verify_jwt(&jwt, &policy, &provider, now)?;

        // Tampered signature fails
        let mut tampered = jwt.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(verify_jwt(&tampered, &policy, &provider, now).is_err());
        Ok(())
    }
}
