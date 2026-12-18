use crate::{
    Client, Project, Relay, RelayConfig, now,
    protocol::{Commit, Invitation, Packet, Request},
};
use anyhow::{Context, Result};
use nexv_crypto::{Identity, generate_key};
use nexv_vault::{AlgSuite, Cache, Config, Head, Role, Snapshot};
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
        let fingerprint = peer.public().pairing_fingerprint()?;
        assert!(
            first
                .redeem(&invitation.code, &other.public().pairing_fingerprint()?)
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

fn mint_es256_jwt(
    ec_key: &aws_lc_rs::signature::EcdsaKeyPair,
    rng: &aws_lc_rs::rand::SystemRandom,
    issuer: &str,
    sub: &str,
    aud: &str,
    exp: i64,
) -> Result<String> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(
        &serde_json::json!({"alg":"ES256","kid":"gh-1"}),
    )?);
    let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({
        "iss": issuer,
        "sub": sub,
        "aud": aud,
        "exp": exp
    }))?);
    let input = format!("{h}.{c}");
    let sig = URL_SAFE_NO_PAD.encode(
        ec_key
            .sign(rng, input.as_bytes())
            .map_err(|_| anyhow::anyhow!("sign"))?
            .as_ref(),
    );
    Ok(format!("{input}.{sig}"))
}

fn setup_oidc_ec_fixture() -> Result<(
    aws_lc_rs::signature::EcdsaKeyPair,
    aws_lc_rs::rand::SystemRandom,
    Arc<crate::oidc::StaticJwksProvider>,
)> {
    use crate::oidc::{Jwk, StaticJwksProvider};
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::collections::HashMap;

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| anyhow::anyhow!("ec keygen"))?;
    let ec_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("ec parse"))?;
    let pub_bytes = ec_key.public_key().as_ref();
    let issuer = "https://token.actions.githubusercontent.com";
    let jwk = Jwk {
        kty: "EC".into(),
        kid: Some("gh-1".into()),
        key_use: Some("sig".into()),
        alg: Some("ES256".into()),
        crv: Some("P-256".into()),
        n: None,
        e: None,
        x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
        y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
    };
    let jwks = Arc::new(StaticJwksProvider::new(HashMap::from([(
        issuer.into(),
        vec![jwk],
    )])));
    Ok((ec_key, rng, jwks))
}

fn with_oidc_relay(
    jwks: Arc<crate::oidc::StaticJwksProvider>,
    test: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let root = tempfile::tempdir()?;
    let relay_dir = root.path().join("service");
    let mut relay = Relay::with_jwks_provider(&relay_dir, jwks)?;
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
            .windows(b"oidc-protected-secret".len())
            .any(|w| w == b"oidc-protected-secret")
    );
    Ok(())
}

#[test]
fn oidc_policy_gate_enforces_jwt_claims_and_rotation_without_plaintext_exposure() -> Result<()> {
    use nexv_vault::OidcPolicy;

    let issuer = "https://token.actions.githubusercontent.com";
    let (ec_key, rng, jwks) = setup_oidc_ec_fixture()?;
    with_oidc_relay(jwks, |url| {
        let owner = identity()?;
        let machine = Identity::from_seed(&generate_key()?)?;
        let config = Config::new(owner.public())?;
        let project = Project::new(&config, "prod")?;
        let dir = std::path::Path::new(".");
        let mut local = Cache::new(
            Snapshot::create(project.scope.clone(), owner.public())?,
            dir,
        );
        let dek = local.state.unlock(&owner, now()?)?;
        local
            .state
            .put(&dek, "DEPLOY_KEY", b"oidc-protected-secret")?;
        let policy = OidcPolicy {
            issuer: issuer.into(),
            subject: "repo:rfaturriza/nexv-cli:environment:prod".into(),
            audience: "https://nexv.example".into(),
        };
        local.state.grant_with_oidc(
            &dek,
            "ci-deploy",
            machine.public(),
            Role::Injector,
            Some(now()? + 3600),
            Some(policy.clone()),
        )?;

        let synced = Client::new(url, project.clone(), &owner)?.sync(Some(&local), dir, false)?;
        assert!(
            Client::new(url, project.clone(), &machine)?
                .sync(None, dir, false)
                .is_err()
        );

        let bad_sub = mint_es256_jwt(
            &ec_key,
            &rng,
            issuer,
            "repo:evil/fork:ref:refs/heads/main",
            &policy.audience,
            now()? + 300,
        )?;
        assert!(
            Client::new(url, project.clone(), &machine)?
                .with_oidc_token(Some(bad_sub))
                .sync(None, dir, false)
                .is_err()
        );
        let expired = mint_es256_jwt(
            &ec_key,
            &rng,
            issuer,
            &policy.subject,
            &policy.audience,
            now()? - 300,
        )?;
        assert!(
            Client::new(url, project.clone(), &machine)?
                .with_oidc_token(Some(expired))
                .sync(None, dir, false)
                .is_err()
        );

        let good = mint_es256_jwt(
            &ec_key,
            &rng,
            issuer,
            &policy.subject,
            &policy.audience,
            now()? + 300,
        )?;
        let machine_cache = Client::new(url, project.clone(), &machine)?
            .with_oidc_token(Some(good))
            .sync(None, dir, false)?;
        let unlocked = machine_cache.state.unlock(&machine, now()?)?;
        assert_eq!(
            machine_cache.state.read(&unlocked, "DEPLOY_KEY")?.expose(),
            b"oidc-protected-secret"
        );

        let mut weakened = synced.clone();
        weakened.state.members.get_mut("ci-deploy").unwrap().oidc = None;
        let bad_commit = Commit::build(&project, synced.base.as_ref(), &weakened.state, &owner)?;
        assert!(bad_commit.apply(&project, synced.base.as_ref()).is_err());
        Ok(())
    })
}

#[test]
fn relay_pool_healthz_rate_limit_concurrency_and_caps() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut relay = Relay::open(&root.path().join("relay"))?;
    let non_loopback: std::net::SocketAddr = "0.0.0.0:7474".parse()?;
    assert!(relay.serve(non_loopback).is_err());

    // Enforce max_invitations_per_scope cap
    let cap_cfg = RelayConfig {
        max_invitations_per_scope: 2,
        ..RelayConfig::default()
    };
    relay.set_config(cap_cfg);
    let id = identity()?;
    let project = Project::new(&Config::new(id.public())?, "dev")?;
    let ts = now()?;
    for i in 0..3 {
        let invite = Invitation::issue(&project, &id, ts)?;
        let pkt = Packet::sign(&project, &id, Request::Pair { invite }, ts)?;
        let res = relay.handle(pkt, ts);
        if i < 2 {
            assert!(res.is_ok());
        } else {
            assert!(res.is_err());
        }
    }

    // Exercise worker pool, /healthz, concurrent syncs, and 429 rate limiting
    let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
    let addr = server.server_addr().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let pool_cfg = RelayConfig {
        workers: 4,
        rate_limit_per_min: 6,
        ..RelayConfig::default()
    };

    let listener = server.clone();
    let halt = stop.clone();
    let mut pooled = Relay::open(&root.path().join("pool"))?;
    let handle = std::thread::spawn(move || pooled.serve_until(&listener, pool_cfg, &halt));

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .proxy(None)
        .build()
        .into();

    let health = agent.get(&format!("http://{addr}/healthz")).call()?;
    assert_eq!(health.status(), 200);

    // First push + concurrent pulls consume tokens, subsequent requests hit 429
    let mut initial = Cache::new(
        Snapshot::create(project.scope.clone(), id.public())?,
        std::path::Path::new("."),
    );
    let dek = initial.state.unlock(&id, now()?)?;
    initial.state.put(&dek, "POOL_KEY", b"pooled-secret")?;
    Client::new(&format!("http://{addr}"), project.clone(), &id)?.sync(
        Some(&initial),
        std::path::Path::new("."),
        false,
    )?;

    let mut statuses = Vec::new();
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let agent = agent.clone();
                let url = format!("http://{addr}/healthz");
                s.spawn(move || agent.get(&url).call().map(|r| r.status().as_u16()))
            })
            .collect();
        for h in handles {
            statuses.push(h.join().unwrap().unwrap());
        }
    });
    assert!(statuses.contains(&200));
    assert!(statuses.contains(&429));

    stop.store(true, Ordering::Release);
    server.unblock();
    handle.join().unwrap()?;
    Ok(())
}

#[test]
fn pq_dual_signatures_upgrade_sync_and_reject_downgrade_or_key_swap() -> Result<()> {
    with_relay(|url| {
        let owner = identity()?;
        let attacker = identity()?;
        let config_v1 = Config::new(owner.public_v1())?;
        let project = Project::new(&config_v1, "prod")?;
        let dir = std::path::Path::new(".");

        // Simulate a v1 genesis head followed by an in-place v1 -> v2 PQ upgrade commit
        // without changing epoch or re-encrypting item ciphertexts.
        let mut snap_v1 = Snapshot::create_with_suite(
            project.scope.clone(),
            owner.public_v1(),
            AlgSuite::V1X25519Aes256Gcm,
        )?;
        let dek = snap_v1.unlock(&owner, now()?)?;
        snap_v1.put(&dek, "TOKEN", b"v1-to-v2-secret")?;
        let legacy_head = Head {
            revision: 1,
            hash: "0".repeat(64),
            state: snap_v1.clone(),
        };
        let snap_v2 = snap_v1.upgrade_pq(&owner, now()?, false)?;
        let upgrade_commit = Commit::build(&project, Some(&legacy_head), &snap_v2, &owner)?;
        let upgraded_head = upgrade_commit.apply(&project, Some(&legacy_head))?;
        assert_eq!(upgraded_head.state.epoch, 1);
        assert_eq!(upgraded_head.state.items, snap_v1.items);
        assert_eq!(
            upgraded_head
                .state
                .read(&upgraded_head.state.unlock(&owner, now()?)?, "TOKEN")?
                .expose(),
            b"v1-to-v2-secret"
        );

        let synced_head = {
            let commit = Commit::build(&project, None, &snap_v1, &owner)?;
            let mut val = serde_json::to_value(&commit)?;
            val.as_object_mut().unwrap().remove("pq_signature");
            val["author"] = serde_json::to_value(owner.public_v1())?;
            let raw_commit: Commit = serde_json::from_value(val)?;
            assert!(raw_commit.apply(&project, None).is_err());

            let mut cache = Cache::new(
                Snapshot::create(project.scope.clone(), owner.public())?,
                dir,
            );
            let k2 = cache.state.unlock(&owner, now()?)?;
            cache.state.put(&k2, "SYNC_V2", b"pq-protected")?;
            Client::new(url, project.clone(), &owner)?.sync(Some(&cache), dir, false)?
        };
        assert_eq!(
            synced_head.state.alg_suite,
            AlgSuite::V2X25519MlKem768Aes256Gcm
        );

        // Downgrading V2 -> V1 in Delta must fail Commit::apply().
        let p2 = project;
        let mut downgraded = synced_head.state.clone();
        downgraded.alg_suite = AlgSuite::V1X25519Aes256Gcm;
        let k_owner = synced_head.state.unlock(&owner, now()?)?;
        let v1_member_wrap = downgraded.members.get_mut("owner").unwrap();
        v1_member_wrap.device = owner.public_v1();
        v1_member_wrap.wrapped =
            owner
                .public_v1()
                .wrap_with_suite(AlgSuite::V1X25519Aes256Gcm, &k_owner, b"ctx")?;
        if let Ok(downgrade_commit) =
            Commit::build(&p2, synced_head.base.as_ref(), &downgraded, &owner)
        {
            assert!(
                downgrade_commit
                    .apply(&p2, synced_head.base.as_ref())
                    .is_err()
            );
        }

        // Stripping ML-DSA-65 signature from V2 commit or invitation fails verification.
        let mut state_next = synced_head.state.clone();
        state_next.put(&k_owner, "SECOND", b"another-secret")?;
        let v2_commit = Commit::build(&p2, synced_head.base.as_ref(), &state_next, &owner)?;
        let mut cval = serde_json::to_value(&v2_commit)?;
        cval.as_object_mut().unwrap().remove("pq_signature");
        let missing_pq_commit: Commit = serde_json::from_value(cval)?;
        assert!(
            missing_pq_commit
                .apply(&p2, synced_head.base.as_ref())
                .is_err()
        );

        // MITM substituting ML-KEM-768 key in Invitation breaks verification and pairing_fingerprint.
        let mut inv = Invitation::issue(&p2, &owner, now()?)?;
        let fp_good = inv.device.pairing_fingerprint()?;
        inv.device.pq_wrapping = attacker.public().pq_wrapping;
        assert_ne!(inv.device.pairing_fingerprint()?, fp_good);
        assert!(inv.verify(&p2, now()?).is_err());
        Ok(())
    })
}

#[test]
fn compact_squashes_history_and_enforces_owner_and_state_invariants() -> Result<()> {
    with_relay(|url| {
        let owner = identity()?;
        let co_admin = identity()?;
        let fresh_peer = identity()?;
        let config = Config::new(owner.public())?;
        let project = Project::new(&config, "dev")?;
        let dir = std::path::Path::new(".");

        let owner_client = Client::new(url, project.clone(), &owner)?;
        let coadmin_client = Client::new(url, project.clone(), &co_admin)?;
        let fresh_client = Client::new(url, project.clone(), &fresh_peer)?;

        // Push rev 1
        let mut cache = Cache::new(
            Snapshot::create(project.scope.clone(), owner.public())?,
            dir,
        );
        let key = cache.state.unlock(&owner, now()?)?;
        cache.state.put(&key, "FIRST", b"alpha-secret-val")?;
        let mut synced = owner_client.sync(Some(&cache), dir, false)?;

        // Grant co_admin at rev 2, pull on co_admin (so co_admin sits at rev 2 behind later compaction)
        let inv1 = coadmin_client.pair()?;
        let coadmin_pub =
            owner_client.redeem(&inv1.code, &co_admin.public().pairing_fingerprint()?)?;
        synced
            .state
            .grant(&key, "coadmin", coadmin_pub, Role::Admin, None)?;
        synced = owner_client.sync(Some(&synced), dir, false)?;
        let coadmin_rev2 = coadmin_client.sync(None, dir, false)?;
        assert_eq!(coadmin_rev2.base.as_ref().context("rev 2")?.revision, 2);

        // Push rev 3
        synced.state.put(&key, "SECOND", b"beta-secret-val")?;
        synced = owner_client.sync(Some(&synced), dir, false)?;
        assert_eq!(synced.base.as_ref().context("rev 3")?.revision, 3);

        // Co-admin (not project owner) cannot compact
        assert!(coadmin_client.compact(&synced, dir).is_err());

        // Owner compacts at rev 4
        let mut compacted = owner_client.compact(&synced, dir)?;
        assert_eq!(compacted.base.as_ref().context("rev 4")?.revision, 4);
        assert_eq!(compacted.base.as_ref().context("rev 4")?.hash.len(), 64);

        // Stale peer at rev 2 fast-forwards across compacted checkpoint to rev 4
        let coadmin_rev4 = coadmin_client.sync(Some(&coadmin_rev2), dir, false)?;
        assert_eq!(coadmin_rev4.base.as_ref().context("rev 4")?.revision, 4);
        let coadmin_key = coadmin_rev4.state.unlock(&co_admin, now()?)?;
        assert_eq!(
            coadmin_rev4.state.read(&coadmin_key, "SECOND")?.expose(),
            b"beta-secret-val"
        );

        // Grant fresh_peer at rev 5, fresh pull from after: 0 verifies checkpoint rev 4 + push rev 5
        let inv2 = fresh_client.pair()?;
        let fresh_pub =
            owner_client.redeem(&inv2.code, &fresh_peer.public().pairing_fingerprint()?)?;
        compacted
            .state
            .grant(&key, "fresh", fresh_pub, Role::Viewer, None)?;
        let after_grant = owner_client.sync(Some(&compacted), dir, false)?;
        assert_eq!(after_grant.base.as_ref().context("rev 5")?.revision, 5);

        let pulled_fresh = fresh_client.sync(None, dir, false)?;
        let fresh_key = pulled_fresh.state.unlock(&fresh_peer, now()?)?;
        assert_eq!(
            pulled_fresh.state.read(&fresh_key, "FIRST")?.expose(),
            b"alpha-secret-val"
        );

        // Probe health returns ok status over HTTP
        let health = crate::probe_health(url)?;
        assert_eq!(health.status, "ok");
        Ok(())
    })
}
