//! Optional CI bootstrap via an operator-managed Vault JWT auth mount.
//! The sync relay never receives the OIDC token or bootstrap key.
use crate::client::{endpoint, transport};
use anyhow::{Context, Result, anyhow, ensure};
use nexv_crypto::{Identity, KEY_SIZE, LockedBuffer};
use nexv_vault::storage;
use serde::Deserialize;
use std::{env, io::Read, path::Path};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct GithubToken<'a> {
    value: &'a str,
}
#[derive(Deserialize)]
struct Login<'a> {
    #[serde(borrow)]
    auth: Auth<'a>,
}
#[derive(Deserialize)]
struct Auth<'a> {
    client_token: &'a str,
    lease_duration: u64,
}
#[derive(Deserialize)]
struct VaultResponse<'a> {
    #[serde(borrow)]
    data: Kv<'a>,
}
#[derive(Deserialize)]
struct Kv<'a> {
    #[serde(borrow)]
    data: Bootstrap<'a>,
}
#[derive(Deserialize)]
struct Bootstrap<'a> {
    nexv_machine: &'a str,
}

fn read_body(mut reader: impl Read) -> Result<LockedBuffer> {
    let mut buf = LockedBuffer::new(65_537)?;
    let mut used = 0;
    while used < buf.expose().len() {
        let n = reader.read(&mut buf.expose_mut()[used..])?;
        if n == 0 {
            break;
        }
        used += n;
    }
    ensure!(
        (1..=65_536).contains(&used),
        "invalid identity response size"
    );
    buf.truncate(used)?;
    Ok(buf)
}

fn assertion(agent: &ureq::Agent) -> Result<LockedBuffer> {
    if let Some(path) = env::var_os("NEXV_OIDC_TOKEN_FILE") {
        // Projected Kubernetes tokens are symlinks to a rotating file.
        return read_body(storage::open_regular(
            &Path::new(&path).canonicalize()?,
            false,
        )?);
    }
    if let Ok(jwt) = env::var("NEXV_OIDC_TOKEN") {
        return LockedBuffer::copy(Zeroizing::new(jwt).as_bytes());
    }
    let mut url = url::Url::parse(&env::var("ACTIONS_ID_TOKEN_REQUEST_URL")?)?;
    let host = url.host_str().context("missing OIDC provider")?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && (host == "actions.githubusercontent.com"
                || host.ends_with(".actions.githubusercontent.com")),
        "unexpected GitHub OIDC origin"
    );
    let token = Zeroizing::new(env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN")?);
    url.query_pairs_mut()
        .append_pair("audience", &env::var("NEXV_OIDC_AUDIENCE")?);
    let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let mut response = agent
        .get(url.as_str())
        .header("Authorization", bearer.as_str())
        .call()?;
    ensure!(response.status().is_success(), "GitHub OIDC failed");
    let bytes = read_body(response.body_mut().as_reader())?;
    let jwt: GithubToken = serde_json::from_slice(bytes.expose())?;
    LockedBuffer::copy(jwt.value.as_bytes())
}

fn decode(raw: &str) -> Result<Identity> {
    let mut seed = LockedBuffer::new(KEY_SIZE)?;
    hex::decode_to_slice(raw.trim(), seed.expose_mut())
        .map_err(|_| anyhow!("invalid CI bootstrap"))?;
    Identity::from_seed(&seed)
}

fn exchange(origin: &str) -> Result<Identity> {
    let url = endpoint(origin)?;
    ensure!(
        url.scheme() == "https" && url.path() == "/",
        "Vault requires an HTTPS origin"
    );
    let role = env::var("NEXV_OIDC_ROLE")?;
    let path = env::var("NEXV_OIDC_PATH")?;
    ensure!(
        path.split('/').all(|part| !part.is_empty()
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))),
        "invalid Vault KV path"
    );
    let agent = transport();
    let assertion = assertion(&agent)?;
    let token = std::str::from_utf8(assertion.expose())?.trim();
    ensure!(
        token.split('.').count() == 3
            && token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
        "invalid OIDC token"
    );
    nexv_vault::validate_env(&role)?;
    let mut body = Zeroizing::new(Vec::with_capacity(token.len() + role.len() + 64));
    serde_json::to_writer(
        &mut *body,
        &std::collections::BTreeMap::from([("role", role.as_str()), ("jwt", token)]),
    )?;
    let mut login = agent
        .post(url.join("/v1/auth/jwt/login")?.as_str())
        .header("Content-Type", "application/json")
        .send(body.as_slice())?;
    ensure!(login.status().is_success(), "Vault rejected workload");
    let response = read_body(login.body_mut().as_reader())?;
    let session: Login = serde_json::from_slice(response.expose())?;
    ensure!(
        (1..=3600).contains(&session.auth.lease_duration),
        "Vault token must expire within one hour"
    );
    let mut request = agent
        .get(url.join(&format!("/v1/secret/data/{path}"))?.as_str())
        .header("X-Vault-Token", session.auth.client_token)
        .call()?;
    ensure!(
        request.status().is_success(),
        "Vault rejected bootstrap request"
    );
    let secret = read_body(request.body_mut().as_reader())?;
    let kv: VaultResponse = serde_json::from_slice(secret.expose())?;
    decode(kv.data.data.nexv_machine)
}

/// # Errors
/// A configured CI job fails closed instead of falling back to the user's keyring.
pub fn identity() -> Result<Option<Identity>> {
    if env::var_os("NEXV_MACHINE").is_some() {
        let key =
            Zeroizing::new(env::var("NEXV_MACHINE").map_err(|_| anyhow!("invalid CI bootstrap"))?);
        return Ok(Some(decode(&key)?));
    }
    if let Ok(origin) = env::var("NEXV_OIDC_VAULT_URL") {
        return exchange(&origin).map(Some).map_err(|_| {
            anyhow!("OIDC exchange failed, check role, audience, token TTL and KV path")
        });
    }
    ensure!(
        env::var_os("NEXV_OIDC_TOKEN").is_none() && env::var_os("NEXV_OIDC_TOKEN_FILE").is_none(),
        "configure NEXV_OIDC_VAULT_URL or NEXV_MACHINE"
    );
    Ok(None)
}

fn validate_jwt_shape(raw: &[u8]) -> Result<&str> {
    let token = std::str::from_utf8(raw)?.trim();
    ensure!(
        !token.is_empty()
            && token.len() <= 16_384
            && token.split('.').count() == 3
            && token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
        "invalid OIDC token"
    );
    Ok(token)
}

/// Acquire a direct OIDC JWT for Zero-Knowledge OIDC Policy Gate authentication
/// when not bootstrapping through `HashiCorp` Vault.
///
/// # Errors
/// Fails if OIDC environment variables are configured but fetching or parsing fails.
pub fn oidc_token() -> Result<Option<String>> {
    if env::var_os("NEXV_OIDC_VAULT_URL").is_some() {
        return Ok(None);
    }
    let configured = env::var_os("NEXV_OIDC_TOKEN_FILE").is_some()
        || env::var_os("NEXV_OIDC_TOKEN").is_some()
        || env::var_os("ACTIONS_ID_TOKEN_REQUEST_URL").is_some();
    if !configured {
        return Ok(None);
    }
    let agent = transport();
    let raw = assertion(&agent)?;
    Ok(Some(validate_jwt_shape(raw.expose())?.to_owned()))
}
