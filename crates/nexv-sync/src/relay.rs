use crate::{
    now,
    oidc::{HttpJwksProvider, JwksProvider, verify_jwt},
    protocol::{Commit, Invitation, MAX_PACKET, PAGE, Packet, Project, Request, Response, SKEW},
};
use anyhow::{Context, Result, anyhow, ensure};
use nexv_crypto::PublicDevice;
use nexv_vault::{Head, Role, storage};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::{
    collections::HashMap,
    io::Read,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Response as HttpResponse, Server};

#[derive(Debug, Clone, Copy)]
pub struct RelayConfig {
    pub allow_non_loopback: bool,
    pub workers: usize,
    pub rate_limit_per_min: u32,
    pub max_seen_nonces: usize,
    pub max_invitations_per_scope: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            allow_non_loopback: false,
            workers: 4,
            rate_limit_per_min: 120,
            max_seen_nonces: 100_000,
            max_invitations_per_scope: 64,
        }
    }
}

enum HttpError {
    BadRequest,
    Unauthorized,
    Conflict,
    PayloadTooLarge,
}

impl HttpError {
    const fn status_and_body(&self) -> (u16, &'static [u8]) {
        match self {
            Self::BadRequest => (400, br#"{"error":"bad request"}"#),
            Self::Unauthorized => (401, br#"{"error":"unauthorized"}"#),
            Self::Conflict => (409, br#"{"error":"request rejected"}"#),
            Self::PayloadTooLarge => (413, br#"{"error":"payload too large"}"#),
        }
    }
}

type RelayResult<T> = std::result::Result<T, (HttpError, anyhow::Error)>;

fn conflict<E: Into<anyhow::Error>>(err: E) -> (HttpError, anyhow::Error) {
    (HttpError::Conflict, err.into())
}

fn unauthorized<E: Into<anyhow::Error>>(err: E) -> (HttpError, anyhow::Error) {
    (HttpError::Unauthorized, err.into())
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

struct RateLimiter {
    per_min: u32,
    buckets: HashMap<String, Bucket>,
}

impl RateLimiter {
    fn new(per_min: u32) -> Self {
        Self {
            per_min,
            buckets: HashMap::new(),
        }
    }

    fn allow(&mut self, key: &str, now: Instant) -> bool {
        if self.per_min == 0 {
            return true;
        }
        if self.buckets.len() >= 4096 {
            self.buckets
                .retain(|_, b| now.saturating_duration_since(b.updated) < Duration::from_secs(120));
            if self.buckets.len() >= 4096 {
                self.buckets.clear();
            }
        }
        let capacity = f64::from(self.per_min);
        let rate_per_sec = capacity / 60.0;
        let bucket = self.buckets.entry(key.to_owned()).or_insert(Bucket {
            tokens: capacity,
            updated: now,
        });
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate_per_sec).min(capacity);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct Relay {
    db: Connection,
    oidc: Arc<dyn JwksProvider>,
    config: RelayConfig,
}

impl Relay {
    /// # Errors
    /// Opens a private relay database containing only signed changes and metadata.
    pub fn open(dir: &Path) -> Result<Self> {
        Self::with_jwks_provider(dir, Arc::new(HttpJwksProvider::new()))
    }

    /// # Errors
    /// Opens a private relay database with a custom JWKS provider.
    pub fn with_jwks_provider(dir: &Path, oidc: Arc<dyn JwksProvider>) -> Result<Self> {
        storage::private_dir(dir)?;
        let db = storage::database(&dir.join("relay.sqlite"))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS heads (
                scope TEXT PRIMARY KEY, data BLOB NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS changes (
                scope TEXT NOT NULL, rev INTEGER NOT NULL, data BLOB NOT NULL,
                PRIMARY KEY(scope,rev)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS invitations (
                scope TEXT NOT NULL, code TEXT NOT NULL, expires INTEGER NOT NULL, data BLOB NOT NULL,
                PRIMARY KEY(scope,code)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS seen (
                nonce BLOB PRIMARY KEY, expires INTEGER NOT NULL
            ) STRICT;",
        )?;
        Ok(Self {
            db,
            oidc,
            config: RelayConfig::default(),
        })
    }

    pub fn set_config(&mut self, config: RelayConfig) {
        self.config = config;
    }

    fn health_check(&self) -> Result<()> {
        let ok: i64 = self.db.query_row("SELECT 1", [], |r| r.get(0))?;
        ensure!(ok == 1, "database unhealthy");
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn handle(&mut self, packet: Packet, now: i64) -> Result<Response> {
        self.handle_typed(packet, now)
            .map_err(|(_, err)| anyhow!("{err:#}"))
    }

    fn handle_typed(&mut self, packet: Packet, now: i64) -> RelayResult<Response> {
        if now.abs_diff(packet.timestamp) > SKEW {
            return Err(unauthorized(anyhow!("clock skew")));
        }
        let max_seen = i64::try_from(self.config.max_seen_nonces).map_err(conflict)?;
        let max_invites = i64::try_from(self.config.max_invitations_per_scope).map_err(conflict)?;
        let oidc = self.oidc.clone();
        let project = &packet.project;
        let scope = format!("{}/{}", project.scope.project_id, project.scope.environment);

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(conflict)?;
        record_nonce(&tx, &packet.nonce, packet.timestamp, now, max_seen)?;
        tx.execute("DELETE FROM invitations WHERE expires<=?1", [now])
            .map_err(conflict)?;
        let prior: Option<Vec<u8>> = tx
            .query_row("SELECT data FROM heads WHERE scope=?1", [&scope], |r| {
                r.get(0)
            })
            .optional()
            .map_err(conflict)?;
        let head = prior
            .as_deref()
            .map(serde_json::from_slice::<Head>)
            .transpose()
            .map_err(conflict)?;

        let response = match packet.request {
            Request::Pair { invite } => handle_pair(
                &tx,
                &scope,
                project,
                &packet.device,
                &invite,
                now,
                max_invites,
            )?,
            Request::Redeem { code, fingerprint } => handle_redeem(
                &tx,
                &scope,
                project,
                head.as_ref(),
                &packet.device,
                &code,
                &fingerprint,
                now,
            )?,
            Request::Push { commit } => {
                handle_push(&tx, &scope, project, head.as_ref(), &packet.device, &commit)?
            }
            Request::Compact { commit } => {
                handle_compact(&tx, &scope, project, head.as_ref(), &packet.device, &commit)?
            }
            Request::Pull { after } => handle_pull(
                &tx,
                &scope,
                project,
                head.as_ref(),
                &packet.device,
                packet.oidc_token.as_deref(),
                oidc.as_ref(),
                after,
                now,
            )?,
        };
        tx.commit().map_err(conflict)?;
        Ok(response)
    }

    #[cfg(test)]
    pub(crate) fn respond(&mut self, mut req: tiny_http::Request) {
        let (status, body) = match self.process_local(&mut req) {
            Ok(bytes) => (200, bytes),
            Err(err) => {
                let (code, msg) = err.status_and_body();
                (code, msg.to_vec())
            }
        };
        write_json_response(req, status, body, None);
    }

    #[cfg(test)]
    fn process_local(
        &mut self,
        req: &mut tiny_http::Request,
    ) -> std::result::Result<Vec<u8>, HttpError> {
        if req.method() == &Method::Get && req.url() == "/healthz" {
            self.health_check().map_err(|_| HttpError::Conflict)?;
            return Ok(br#"{"status":"ok"}"#.to_vec());
        }
        let packet = parse_request(req)?;
        let now_ts = now().map_err(|_| HttpError::Conflict)?;
        let response = self
            .handle_typed(packet, now_ts)
            .map_err(|(kind, _)| kind)?;
        serde_json::to_vec(&response).map_err(|_| HttpError::Conflict)
    }

    /// # Errors
    /// Serve a loopback HTTP endpoint. Expose only through a TLS reverse proxy.
    pub fn serve(&mut self, addr: SocketAddr) -> Result<()> {
        self.serve_with_config(addr, RelayConfig::default())
    }

    /// # Errors
    /// Serve the relay using a multi-threaded worker pool and rate limiting.
    pub fn serve_with_config(&mut self, addr: SocketAddr, config: RelayConfig) -> Result<()> {
        ensure!(
            addr.ip().is_loopback() || config.allow_non_loopback,
            "bind the relay to a loopback address or pass --allow-non-loopback behind TLS"
        );
        if !addr.ip().is_loopback() {
            eprintln!(
                "warning: listening on non-loopback address {addr}; terminate TLS at a reverse proxy"
            );
        }
        self.config = config;
        let server = Arc::new(Server::http(addr).map_err(|e| anyhow!("cannot bind relay: {e}"))?);
        eprintln!(
            "NEXV relay listening on {} (workers={})",
            server.server_addr(),
            config.workers.clamp(1, 64)
        );
        let stop = Arc::new(AtomicBool::new(false));
        let stop_sig = stop.clone();
        let server_sig = server.clone();
        #[cfg(unix)]
        let signal_handle = {
            let mut signals = signal_hook::iterator::Signals::new([
                signal_hook::consts::SIGINT,
                signal_hook::consts::SIGTERM,
            ])?;
            let handle = signals.handle();
            thread::spawn(move || {
                if signals.forever().next().is_some() {
                    stop_sig.store(true, Ordering::Release);
                    server_sig.unblock();
                }
            });
            Some(handle)
        };
        #[cfg(windows)]
        match ctrlc::set_handler(move || {
            stop_sig.store(true, Ordering::Release);
            server_sig.unblock();
        }) {
            Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
            Err(err) => return Err(err.into()),
        }
        self.serve_until(&server, config, &stop)?;
        #[cfg(unix)]
        if let Some(handle) = signal_handle {
            handle.close();
        }
        Ok(())
    }

    /// # Errors
    /// Runs the worker pool until `stop` becomes true.
    pub fn serve_until(
        &mut self,
        server: &Arc<Server>,
        config: RelayConfig,
        stop: &Arc<AtomicBool>,
    ) -> Result<()> {
        self.config = config;
        let workers = config.workers.clamp(1, 64);
        let limiter = Arc::new(Mutex::new(RateLimiter::new(config.rate_limit_per_min)));
        let relay = Arc::new(Mutex::new(self));
        thread::scope(|scope| {
            for _ in 0..workers {
                let server = server.clone();
                let limiter = limiter.clone();
                let relay = relay.clone();
                let stop = stop.clone();
                scope.spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        let Ok(maybe_req) = server.recv_timeout(Duration::from_millis(50)) else {
                            break;
                        };
                        let Some(req) = maybe_req else {
                            continue;
                        };
                        handle_pooled_request(req, &limiter, &relay);
                    }
                });
            }
        });
        Ok(())
    }
}

fn record_nonce(
    tx: &Transaction<'_>,
    nonce: &[u8; 16],
    timestamp: i64,
    now: i64,
    max_seen: i64,
) -> RelayResult<()> {
    tx.execute("DELETE FROM seen WHERE expires<?1", [now])
        .map_err(conflict)?;
    let seen_count: i64 = tx
        .query_row("SELECT count(*) FROM seen", [], |r| r.get(0))
        .map_err(conflict)?;
    if seen_count >= max_seen {
        return Err(conflict(anyhow!("nonce capacity exceeded")));
    }
    tx.execute(
        "INSERT INTO seen VALUES(?1,?2)",
        params![
            nonce.as_slice(),
            timestamp + i64::try_from(SKEW).map_err(conflict)?
        ],
    )
    .map_err(conflict)?;
    Ok(())
}

fn handle_pair(
    tx: &Transaction<'_>,
    scope: &str,
    project: &Project,
    device: &PublicDevice,
    invite: &Invitation,
    now: i64,
    max_invites: i64,
) -> RelayResult<Response> {
    if &invite.device != device {
        return Err(unauthorized(anyhow!("pairing identity mismatch")));
    }
    invite.verify(project, now).map_err(unauthorized)?;
    let invite_count: i64 = tx
        .query_row(
            "SELECT count(*) FROM invitations WHERE scope=?1",
            [scope],
            |r| r.get(0),
        )
        .map_err(conflict)?;
    if invite_count >= max_invites {
        return Err(conflict(anyhow!("too many pending pairing invitations")));
    }
    tx.execute(
        "INSERT INTO invitations VALUES(?1,?2,?3,?4)",
        params![
            scope,
            invite.code,
            invite.expires,
            serde_json::to_vec(invite).map_err(conflict)?
        ],
    )
    .map_err(conflict)?;
    Ok(Response::Paired)
}

#[allow(clippy::too_many_arguments)]
fn handle_redeem(
    tx: &Transaction<'_>,
    scope: &str,
    project: &Project,
    head: Option<&Head>,
    device: &PublicDevice,
    code: &str,
    fingerprint: &str,
    now: i64,
) -> RelayResult<Response> {
    require_admin(head, &project.owner, device, now).map_err(unauthorized)?;
    let data: Vec<u8> = tx
        .query_row(
            "SELECT data FROM invitations WHERE scope=?1 AND code=?2",
            params![scope, code],
            |r| r.get(0),
        )
        .map_err(conflict)?;
    let invite: Invitation = serde_json::from_slice(&data).map_err(conflict)?;
    invite.verify(project, now).map_err(conflict)?;
    if invite.device.pairing_fingerprint().map_err(conflict)? != fingerprint {
        return Err(conflict(anyhow!("wrong fingerprint")));
    }
    tx.execute(
        "DELETE FROM invitations WHERE scope=?1 AND code=?2",
        params![scope, code],
    )
    .map_err(conflict)?;
    Ok(Response::Device { invite })
}

fn handle_push(
    tx: &Transaction<'_>,
    scope: &str,
    project: &Project,
    head: Option<&Head>,
    device: &PublicDevice,
    commit: &Commit,
) -> RelayResult<Response> {
    if commit.checkpoint.is_some() {
        return Err(conflict(anyhow!(
            "checkpoint commit requires compact request"
        )));
    }
    if &commit.author != device {
        return Err(unauthorized(anyhow!("wrong author")));
    }
    let next = commit.apply(project, head).map_err(conflict)?;
    tx.execute(
        "INSERT INTO changes VALUES(?1,?2,?3)",
        params![
            scope,
            i64::try_from(next.revision).map_err(conflict)?,
            serde_json::to_vec(commit).map_err(conflict)?
        ],
    )
    .map_err(conflict)?;
    tx.execute(
        "INSERT OR REPLACE INTO heads VALUES(?1,?2)",
        params![scope, serde_json::to_vec(&next).map_err(conflict)?],
    )
    .map_err(conflict)?;
    Ok(Response::Stored { hash: next.hash })
}

fn handle_compact(
    tx: &Transaction<'_>,
    scope: &str,
    project: &Project,
    head: Option<&Head>,
    device: &PublicDevice,
    commit: &Commit,
) -> RelayResult<Response> {
    let old = head.ok_or_else(|| conflict(anyhow!("cannot compact empty environment")))?;
    if commit.checkpoint != Some(true) {
        return Err(conflict(anyhow!("compact requires checkpoint commit")));
    }
    if &commit.author != device || !project.owner.matches_identity(&commit.author) {
        return Err(unauthorized(anyhow!(
            "only project owner can compact history"
        )));
    }
    require_admin(
        Some(old),
        &project.owner,
        &commit.author,
        now().map_err(conflict)?,
    )
    .map_err(unauthorized)?;
    let next = commit.apply(project, Some(old)).map_err(conflict)?;
    tx.execute(
        "DELETE FROM changes WHERE scope=?1 AND rev<=?2",
        params![scope, i64::try_from(old.revision).map_err(conflict)?],
    )
    .map_err(conflict)?;
    tx.execute(
        "INSERT INTO changes VALUES(?1,?2,?3)",
        params![
            scope,
            i64::try_from(next.revision).map_err(conflict)?,
            serde_json::to_vec(commit).map_err(conflict)?
        ],
    )
    .map_err(conflict)?;
    tx.execute(
        "INSERT OR REPLACE INTO heads VALUES(?1,?2)",
        params![scope, serde_json::to_vec(&next).map_err(conflict)?],
    )
    .map_err(conflict)?;
    Ok(Response::Stored { hash: next.hash })
}

#[allow(clippy::too_many_arguments)]
fn handle_pull(
    tx: &Transaction<'_>,
    scope: &str,
    project: &Project,
    head: Option<&Head>,
    device: &PublicDevice,
    oidc_token: Option<&str>,
    oidc: &dyn JwksProvider,
    after: u64,
    now: i64,
) -> RelayResult<Response> {
    if let Some(head) = head {
        let (_, member) = head.state.member(device, now).map_err(unauthorized)?;
        if let Some(policy) = &member.oidc {
            let token = oidc_token
                .context("OIDC token required for this machine identity")
                .map_err(unauthorized)?;
            verify_jwt(token, policy, oidc, now).map_err(unauthorized)?;
        }
    } else if !project.owner.matches_identity(device) {
        return Err(unauthorized(anyhow!("unknown environment")));
    }
    let remote = head.map_or(0, |h| h.revision);
    history(tx, scope, after, remote).map_err(conflict)
}

fn handle_pooled_request(
    mut req: tiny_http::Request,
    limiter: &Mutex<RateLimiter>,
    relay: &Mutex<&mut Relay>,
) {
    let remote_key = req
        .remote_addr()
        .map_or_else(|| "unknown".to_owned(), |addr| addr.ip().to_string());
    let allowed = limiter
        .lock()
        .is_ok_and(|mut guard| guard.allow(&remote_key, Instant::now()));
    if !allowed {
        write_json_response(
            req,
            429,
            br#"{"error":"rate limit exceeded"}"#.to_vec(),
            Some("60"),
        );
        return;
    }
    if req.method() == &Method::Get && req.url() == "/healthz" {
        let healthy = relay.lock().is_ok_and(|guard| guard.health_check().is_ok());
        if healthy {
            write_json_response(req, 200, br#"{"status":"ok"}"#.to_vec(), None);
        } else {
            write_json_response(req, 503, br#"{"status":"unhealthy"}"#.to_vec(), None);
        }
        return;
    }
    let packet = match parse_request(&mut req) {
        Ok(packet) => packet,
        Err(err) => {
            let (status, body) = err.status_and_body();
            write_json_response(req, status, body.to_vec(), None);
            return;
        }
    };
    let Ok(now_ts) = now() else {
        write_json_response(req, 500, br#"{"error":"clock unavailable"}"#.to_vec(), None);
        return;
    };
    let outcome = {
        let Ok(mut guard) = relay.lock() else {
            write_json_response(req, 500, br#"{"error":"internal error"}"#.to_vec(), None);
            return;
        };
        guard.handle_typed(packet, now_ts)
    };
    match outcome {
        Ok(resp) => match serde_json::to_vec(&resp) {
            Ok(bytes) => write_json_response(req, 200, bytes, None),
            Err(_) => write_json_response(req, 500, br#"{"error":"encode failed"}"#.to_vec(), None),
        },
        Err((err, _)) => {
            let (status, body) = err.status_and_body();
            write_json_response(req, status, body.to_vec(), None);
        }
    }
}

fn parse_request(req: &mut tiny_http::Request) -> std::result::Result<Packet, HttpError> {
    if req.method() != &Method::Post || req.url() != "/v1/sync" {
        return Err(HttpError::BadRequest);
    }
    let mut body = Vec::new();
    req.as_reader()
        .take(MAX_PACKET as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| HttpError::BadRequest)?;
    if body.len() > MAX_PACKET {
        return Err(HttpError::PayloadTooLarge);
    }
    let value: Packet = serde_json::from_slice(&body).map_err(|_| HttpError::BadRequest)?;
    if value
        .oidc_token
        .as_deref()
        .is_some_and(|token| token.is_empty() || token.len() > 16_384)
    {
        return Err(HttpError::BadRequest);
    }
    Packet::decode(&body).map_err(|_| HttpError::Unauthorized)
}

fn write_json_response(
    req: tiny_http::Request,
    status: u16,
    body: Vec<u8>,
    retry_after: Option<&str>,
) {
    let mut response = HttpResponse::from_data(body).with_status_code(status);
    if let Ok(header) = Header::from_bytes("Content-Type", "application/json") {
        response.add_header(header);
    }
    if let Some(seconds) = retry_after
        && let Ok(header) = Header::from_bytes("Retry-After", seconds)
    {
        response.add_header(header);
    }
    let _ = req.respond(response);
}

fn require_admin(
    head: Option<&Head>,
    owner: &PublicDevice,
    caller: &PublicDevice,
    now: i64,
) -> Result<()> {
    let role = if let Some(head) = head {
        Some(head.state.member(caller, now)?.1.role)
    } else {
        owner.matches_identity(caller).then_some(Role::Admin)
    };
    ensure!(
        role.context("unknown identity")? == Role::Admin,
        "admin required"
    );
    Ok(())
}

fn history(db: &Connection, scope: &str, after: u64, remote: u64) -> Result<Response> {
    ensure!(after <= remote, "stale relay");
    let mut stmt =
        db.prepare("SELECT data FROM changes WHERE scope=?1 AND rev>?2 ORDER BY rev LIMIT ?3")?;
    let rows = stmt.query_map(
        params![scope, i64::try_from(after)?, i64::try_from(PAGE)?],
        |r| r.get::<_, Vec<u8>>(0),
    )?;
    let mut commits = Vec::new();
    for raw in rows {
        commits.push(serde_json::from_slice::<Commit>(&raw?)?);
    }
    let last = commits.last().map_or(after, |c| c.revision);
    ensure!(
        last == remote || !commits.is_empty(),
        "relay history missing"
    );
    Ok(Response::History {
        commits,
        more: last < remote,
    })
}
