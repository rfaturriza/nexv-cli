use crate::{
    now,
    oidc::{HttpJwksProvider, JwksProvider, verify_jwt},
    protocol::{Commit, Invitation, MAX_PACKET, PAGE, Packet, Request, Response, SKEW},
};
use anyhow::{Context, Result, anyhow, ensure};
use nexv_vault::{Head, Role, storage};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{io::Read, net::SocketAddr, path::Path, sync::Arc};
use tiny_http::{Header, Method, Response as HttpResponse, Server};

pub struct Relay {
    db: Connection,
    oidc: Arc<dyn JwksProvider>,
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
        db.execute_batch("CREATE TABLE IF NOT EXISTS heads (
            scope TEXT PRIMARY KEY, data BLOB NOT NULL) STRICT;
            CREATE TABLE IF NOT EXISTS changes (
            scope TEXT NOT NULL, rev INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(scope,rev)) STRICT;
            CREATE TABLE IF NOT EXISTS invitations (
            scope TEXT NOT NULL, code TEXT NOT NULL, expires INTEGER NOT NULL, data BLOB NOT NULL,
            PRIMARY KEY(scope,code)) STRICT;
            CREATE TABLE IF NOT EXISTS seen (
            nonce BLOB PRIMARY KEY, expires INTEGER NOT NULL) STRICT;")?;
        Ok(Self { db, oidc })
    }

    pub(crate) fn handle(&mut self, packet: Packet, now: i64) -> Result<Response> {
        ensure!(now.abs_diff(packet.timestamp) <= SKEW, "clock skew");
        let project = &packet.project;
        let scope = format!("{}/{}", project.scope.project_id, project.scope.environment);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM seen WHERE expires<?1", [now])?;
        tx.execute(
            "INSERT INTO seen VALUES(?1,?2)",
            params![
                packet.nonce.as_slice(),
                packet.timestamp + i64::try_from(SKEW)?
            ],
        )?;
        tx.execute("DELETE FROM invitations WHERE expires<=?1", [now])?;
        let prior: Option<Vec<u8>> = tx
            .query_row("SELECT data FROM heads WHERE scope=?1", [&scope], |r| {
                r.get(0)
            })
            .optional()?;
        let head = prior
            .as_deref()
            .map(serde_json::from_slice::<Head>)
            .transpose()?;
        let response = match packet.request {
            Request::Pair { invite } => {
                ensure!(invite.device == packet.device, "pairing identity mismatch");
                invite.verify(project, now)?;
                tx.execute(
                    "INSERT INTO invitations VALUES(?1,?2,?3,?4)",
                    params![
                        scope,
                        invite.code,
                        invite.expires,
                        serde_json::to_vec(&invite)?
                    ],
                )?;
                Response::Paired
            }
            Request::Redeem { code, fingerprint } => {
                require_admin(head.as_ref(), project.owner, packet.device, now)?;
                let data: Vec<u8> = tx.query_row(
                    "SELECT data FROM invitations WHERE scope=?1 AND code=?2",
                    params![scope, code],
                    |r| r.get(0),
                )?;
                let invite: Invitation = serde_json::from_slice(&data)?;
                invite.verify(project, now)?;
                ensure!(
                    invite.device.fingerprint() == fingerprint,
                    "wrong fingerprint"
                );
                tx.execute(
                    "DELETE FROM invitations WHERE scope=?1 AND code=?2",
                    params![scope, code],
                )?;
                Response::Device { invite }
            }
            Request::Push { commit } => {
                ensure!(commit.author == packet.device, "wrong author");
                let next = commit.apply(project, head.as_ref())?;
                tx.execute(
                    "INSERT INTO changes VALUES(?1,?2,?3)",
                    params![
                        scope,
                        i64::try_from(next.revision)?,
                        serde_json::to_vec(&commit)?
                    ],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO heads VALUES(?1,?2)",
                    params![scope, serde_json::to_vec(&next)?],
                )?;
                Response::Stored { hash: next.hash }
            }
            Request::Pull { after } => {
                if let Some(head) = &head {
                    let (_, member) = head.state.member(packet.device, now)?;
                    if let Some(policy) = &member.oidc {
                        let token = packet
                            .oidc_token
                            .as_deref()
                            .context("OIDC token required for this machine identity")?;
                        verify_jwt(token, policy, self.oidc.as_ref(), now)?;
                    }
                } else {
                    ensure!(packet.device == project.owner, "unknown environment");
                }
                let remote = head.as_ref().map_or(0, |h| h.revision);
                history(&tx, &scope, after, remote)?
            }
        };
        tx.commit()?;
        Ok(response)
    }

    fn request(&mut self, req: &mut tiny_http::Request) -> Result<Vec<u8>> {
        ensure!(
            req.method() == &Method::Post && req.url() == "/v1/sync",
            "invalid route"
        );
        let mut body = Vec::new();
        req.as_reader()
            .take(MAX_PACKET as u64 + 1)
            .read_to_end(&mut body)?;
        let packet = Packet::decode(&body)?;
        let response = self.handle(packet, now()?)?;
        Ok(serde_json::to_vec(&response)?)
    }

    /// # Errors
    /// Serve a loopback HTTP endpoint. Expose only through a TLS reverse proxy.
    pub fn serve(&mut self, addr: SocketAddr) -> Result<()> {
        ensure!(
            addr.ip().is_loopback(),
            "bind the relay to a loopback address"
        );
        let server = Server::http(addr).map_err(|e| anyhow!("cannot bind relay: {e}"))?;
        eprintln!("NEXV relay listening on {}", server.server_addr());
        for request in server.incoming_requests() {
            self.respond(request);
        }
        Ok(())
    }

    pub(crate) fn respond(&mut self, mut req: tiny_http::Request) {
        let (status, body) = match self.request(&mut req) {
            Ok(bytes) => (200, bytes),
            Err(_) => (409, b"{\"error\":\"request rejected\"}".to_vec()),
        };
        let mut response = HttpResponse::from_data(body).with_status_code(status);
        if let Ok(header) = Header::from_bytes("Content-Type", "application/json") {
            response.add_header(header);
        }
        let _ = req.respond(response);
    }
}

fn require_admin(
    head: Option<&Head>,
    owner: nexv_crypto::PublicDevice,
    caller: nexv_crypto::PublicDevice,
    now: i64,
) -> Result<()> {
    let role = if let Some(head) = head {
        Some(head.state.member(caller, now)?.1.role)
    } else {
        (caller == owner).then_some(Role::Admin)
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
