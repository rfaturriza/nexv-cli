use crate::{
    Client, Project, Relay, now,
    protocol::{Commit, Invitation, Packet, Request},
};
use anyhow::{Context, Result};
use nexv_crypto::{Identity, generate_key};
use nexv_vault::{Cache, Config, Role, Snapshot};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

fn identity() -> Result<Identity> {
    Identity::from_seed(&generate_key()?)
}

fn with_relay(test: impl FnOnce(&str) -> Result<()>) -> Result<()> {
    let root = tempfile::tempdir()?;
    let relay_dir = root.path().join("service");
    let mut relay = Relay::open(&relay_dir)?;
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr());
    let stop = Arc::new(AtomicBool::new(false));
    let running = stop.clone();
    let worker = std::thread::spawn(move || {
        while !running.load(Ordering::Acquire) {
            if let Some(request) = server.recv_timeout(Duration::from_millis(25)).unwrap() {
                relay.respond(request);
            }
        }
    });
    let result = test(&url);
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    result?;
    let disk = std::fs::read(relay_dir.join("relay.sqlite"))?;
    assert!(
        !disk
            .windows(b"sync-example".len())
            .any(|part| part == b"sync-example")
    );
    Ok(())
}

#[test]
fn pair_sync_rotate_and_reject_revoked_member() -> Result<()> {
    with_relay(|url| {
        let owner = identity()?;
        let peer = identity()?;
        let other = identity()?;
        let config = Config::new(owner.public())?;
        let project = Project::new(&config, "dev")?;
        let dir = std::path::Path::new(".");
        let mut local = Cache::new(
            Snapshot::create(project.scope.clone(), owner.public())?,
            dir,
        );
        let key = local.state.unlock(&owner, now()?)?;
        local.state.put(&key, "API", b"sync-example")?;
        let first = Client::new(url, project.clone(), &owner)?;
        let second = Client::new(url, project.clone(), &peer)?;
        let third = Client::new(url, project, &other)?;
        let initial = first.sync(Some(&local), dir, false)?;
        assert!(second.sync(None, dir, false).is_err());
        let invitation = second.pair()?;
        let fingerprint = peer.public().fingerprint();
        assert!(
            first
                .redeem(&invitation.code, &other.public().fingerprint())
                .is_err()
        );
        let public = first.redeem(&invitation.code, &fingerprint)?;
        assert!(first.redeem(&invitation.code, &fingerprint).is_err());
        let mut dirty = initial.clone();
        dirty
            .state
            .grant(&key, "dev", public, Role::Injector, None)?;
        dirty
            .state
            .grant(&key, "other", other.public(), Role::Admin, None)?;
        let mut active = first.sync(Some(&dirty), dir, false)?;
        let retry = first.sync(Some(&dirty), dir, false)?;
        assert_eq!(retry.base, active.base);
        let mut peer_state = second.sync(None, dir, false)?;
        let old_key = peer_state.state.unlock(&peer, now()?)?;
        assert_eq!(
            peer_state.state.read(&old_key, "API")?.expose(),
            b"sync-example"
        );
        peer_state.state.put(&old_key, "API", b"unauthorized")?;
        assert!(second.sync(Some(&peer_state), dir, false).is_err());
        let mut other_cache = third.sync(None, dir, false)?;
        active.state = active.state.revoke(&key, "dev")?;
        let rotated = first.sync(Some(&active), dir, false)?;
        assert!(rotated.state.read(&old_key, "API").is_err());
        assert!(rotated.state.unlock(&peer, now()?).is_err());
        assert!(second.sync(None, dir, false).is_err());
        assert_eq!(rotated.base.as_ref().context("no base")?.revision, 3);
        other_cache.state.put(&key, "LOCAL", b"unsynced")?;
        assert!(third.sync(Some(&other_cache), dir, false).is_err());
        assert!(other_cache.state.items.contains_key("LOCAL"));
        let latest = third.sync(Some(&other_cache), dir, true)?;
        assert_eq!(latest.state, rotated.state);
        let new_key = latest.state.unlock(&other, now()?)?;
        assert_eq!(
            latest.state.read(&new_key, "API")?.expose(),
            b"sync-example"
        );
        Ok(())
    })
}

#[test]
fn packet_authentication_replay_and_expiration() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut relay = Relay::open(&root.path().join("relay"))?;
    let id = identity()?;
    let project = Project::new(&Config::new(id.public())?, "dev")?;
    let time = now()?;
    let invite = Invitation::issue(&project, &id, time)?;
    assert!(invite.verify(&project, time + 601).is_err());
    let packet = Packet::sign(&project, &id, Request::Pair { invite }, time)?;
    let bytes = serde_json::to_vec(&packet)?;
    relay.handle(Packet::decode(&bytes)?, time)?;
    assert!(relay.handle(Packet::decode(&bytes)?, time).is_err());
    assert!(relay.handle(Packet::decode(&bytes)?, time + 200).is_err());
    let mut changed = serde_json::to_value(&packet)?;
    changed["timestamp"] = serde_json::json!(time + 1);
    assert!(Packet::decode(&serde_json::to_vec(&changed)?).is_err());
    let state = Snapshot::create(project.scope.clone(), id.public())?;
    let mut forged = Commit::build(&project, None, &state, &id)?;
    forged.author = identity()?.public();
    assert!(forged.apply(&project, None).is_err());
    Ok(())
}
