//! Exercise the normal argument parser and command handlers with a fresh
//! in-memory test identity. No live keychain credential is used.
use crate::{Audit, Caller, Cli, Session, recovery::Kit};
use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use nexv_crypto::{Identity, LockedBuffer, generate_key};
use nexv_vault::{Config, Repository, storage};
use std::{fs, path::PathBuf};

struct Fixture {
    _temp: tempfile::TempDir,
    project: PathBuf,
    data: PathBuf,
    seed: LockedBuffer,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let project = temp.path().join("work");
        let data = temp.path().join("private");
        fs::create_dir(&project)?;
        storage::private_dir(&data)?;
        let seed = generate_key()?;
        let id = Identity::from_seed(&seed)?;
        Audit::open(&data, &id, true)?;
        Ok(Self {
            _temp: temp,
            project,
            data,
            seed,
        })
    }

    fn run(&self, args: &[&str], restricted: bool) -> Result<i32> {
        let cli = Cli::try_parse_from(std::iter::once("nexv").chain(args.iter().copied()))?;
        let guard = storage::exclusive_lock(&self.data.join("operation.lock"))?;
        let identity = Identity::from_seed(&self.seed)?;
        let audit = Audit::open(&self.data, &identity, false)?;
        let session = Session {
            root: self.project.clone(),
            data: self.data.clone(),
            env: cli.env,
            url: cli.url,
            identity,
            machine: false,
            caller: Caller {
                parents: vec![],
                restricted,
            },
            audit,
            repo: Repository::open(&self.data)?,
        };
        session.project(cli.action, guard)
    }
}

#[test]
fn clap_contract() {
    Cli::command().debug_assert();
}

#[test]
fn import_run_audit_and_recover() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.run(&["init"], false)?;
    let source = fixture.project.join(".env");
    fs::write(
        &source,
        b"KEY='only-a-synthetic-value'\nSECOND=more-test-data\n",
    )?;
    let path = source.to_str().unwrap();
    fixture.run(&["import", path, "--shred"], false)?;
    assert!(!source.exists());
    let config = Config::read(&fixture.project)?;
    assert_eq!(config.required["dev"].len(), 2);
    let executable = if cfg!(windows) {
        "whoami.exe"
    } else {
        "/usr/bin/true"
    };
    assert!(fixture.run(&["run", "--", executable], true).is_err());
    fixture.run(&["agent", "allow", "--", executable], false)?;
    assert_eq!(fixture.run(&["run", "--", executable], true)?, 0);
    fixture.run(&["agent", "deny", "--", executable], false)?;
    assert!(fixture.run(&["run", "--", executable], true).is_err());
    assert!(
        fixture
            .run(&["agent", "allow", "--", "printenv"], false)
            .is_err()
    );
    let id = Identity::from_seed(&fixture.seed)?;
    let state = Repository::open(&fixture.data)?
        .load(&config.scope("dev")?, &id)?
        .unwrap()
        .state;
    let dek = state.unlock(&id, nexv_sync::now()?)?;
    let password = LockedBuffer::copy(b"recovery-test-phrase")?;
    let dest = fixture.data.join("backup.nexv-recovery");
    Kit::generate(&state, &dek, &password, &dest)?;
    let kit = Kit::read(&dest)?;
    let second = Identity::from_seed(&generate_key()?)?;
    assert!(
        kit.restore(&LockedBuffer::copy(b"wrong-password")?, &second)
            .is_err()
    );
    let (cfg, recovered) = kit.restore(&password, &second)?;
    assert_ne!(cfg.project_id, config.project_id);
    let new_dek = recovered.unlock(&second, nexv_sync::now()?)?;
    assert_eq!(
        recovered.read(&new_dek, "KEY")?.expose(),
        b"only-a-synthetic-value"
    );
    assert!(recovered.read(&dek, "KEY").is_err());
    fixture.run(&["rm", "KEY"], false)?;
    fixture.run(&["init", "--env", "prod"], false)?;
    let records = Audit::open(&fixture.data, &id, false)?.verify()?;
    assert!(
        records
            .iter()
            .any(|row| row.event.operation == "run" && row.event.actor_type == "ai_agent")
    );
    for entry in fs::read_dir(&fixture.data)? {
        let bytes = fs::read(entry?.path())?;
        assert!(
            !bytes
                .windows(b"only-a-synthetic-value".len())
                .any(|w| w == b"only-a-synthetic-value")
        );
    }
    Ok(())
}

#[test]
fn invalid_import_retains_source_and_state() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.run(&["init"], false)?;
    let path = fixture.project.join(".env");
    let content = b"A=preserve-this\nB=\"unterminated\n";
    fs::write(&path, content)?;
    assert!(
        fixture
            .run(&["import", path.to_str().unwrap(), "--shred"], false)
            .is_err()
    );
    assert_eq!(fs::read(&path)?, content);
    let cfg = Config::read(&fixture.project)?;
    let state = Repository::open(&fixture.data)?
        .load(&cfg.scope("dev")?, &Identity::from_seed(&fixture.seed)?)?
        .context("no environment")?;
    assert!(state.state.items.is_empty());
    Ok(())
}

#[test]
fn restricted_commands_fail_before_opening_identity() -> Result<()> {
    let fixture = Fixture::new()?;
    for args in [
        vec!["get", "KEY"],
        vec!["revoke", "dev"],
        vec!["recovery", "generate", "kit"],
        vec!["agent", "guard", "--install"],
        vec!["vault", "upgrade", "--pq"],
        vec!["audit", "checkpoint"],
        vec!["init"],
    ] {
        let cli = Cli::try_parse_from(std::iter::once("nexv").chain(args))?;
        let err = crate::execute(
            cli,
            &fixture.project,
            &fixture.data,
            Caller {
                parents: vec![],
                restricted: true,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("agent session restricted"));
    }
    Ok(())
}

#[test]
fn write_ahead_audit_aborts_before_secret_access_or_spawn() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.run(&["init"], false)?;
    let source = fixture.project.join(".env");
    fs::write(&source, b"APP_KEY=synthetic-write-ahead-secret\n")?;
    fixture.run(&["import", source.to_str().unwrap(), "--shred"], false)?;
    assert!(!source.exists());

    // Tamper with audit checkpoint so append fails write-ahead check.
    let id = Identity::from_seed(&fixture.seed)?;
    let audit_path = fixture
        .data
        .join(format!("audit-{}.sqlite", id.public().fingerprint()));
    let db = storage::database(&audit_path)?;
    db.execute("UPDATE checkpoint SET position=999 WHERE id=1", [])?;
    drop(db);

    let marker = fixture.project.join("spawned.marker");
    assert!(fixture.run(&["get", "APP_KEY"], false).is_err());
    if !cfg!(windows) {
        let cmd = format!("touch {}", marker.display());
        assert!(
            fixture
                .run(&["run", "--", "/bin/sh", "-c", &cmd], false)
                .is_err()
        );
        assert!(
            !marker.exists(),
            "child process must not spawn if audit fails"
        );
    }

    // Verify no plaintext secret bytes leaked to any project or data file.
    for root in [&fixture.project, &fixture.data] {
        for entry in fs::read_dir(root)? {
            let path = entry?.path();
            if path.is_file() {
                let bytes = fs::read(&path)?;
                assert!(
                    !bytes
                        .windows(b"synthetic-write-ahead-secret".len())
                        .any(|w| w == b"synthetic-write-ahead-secret"),
                    "plaintext secret found in {}",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

#[test]
fn local_run_startup_latency_benchmark() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.run(&["init"], false)?;
    let source = fixture.project.join(".env");
    fs::write(
        &source,
        b"TOKEN_A=synthetic-bench-alpha-123\nTOKEN_B=synthetic-bench-bravo-456\n",
    )?;
    fixture.run(&["import", source.to_str().unwrap(), "--shred"], false)?;

    let executable = if cfg!(windows) {
        "whoami.exe"
    } else {
        "/usr/bin/true"
    };
    let runs = 20u32;
    let start = std::time::Instant::now();
    for _ in 0..runs {
        assert_eq!(fixture.run(&["run", "--", executable], false)?, 0);
    }
    let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / f64::from(runs);
    eprintln!("local nexv run average overhead ({runs} runs): {avg_ms:.2} ms");
    #[cfg(not(debug_assertions))]
    assert!(
        avg_ms < 25.0,
        "average local run latency {avg_ms:.2} ms exceeded local budget"
    );
    Ok(())
}

#[test]
fn v1_to_v2_pq_upgrade_and_hybrid_audit_checkpoint() -> Result<()> {
    use nexv_vault::{AlgSuite, Cache, Snapshot};

    let fixture = Fixture::new()?;
    let id = Identity::from_seed(&fixture.seed)?;
    let cfg = Config::new(id.public_v1())?;
    cfg.save(&fixture.project, true)?;
    let scope = cfg.scope("dev")?;

    // Seed an authentic legacy v1 snapshot in Repository.
    let mut v1 =
        Snapshot::create_with_suite(scope.clone(), id.public_v1(), AlgSuite::V1X25519Aes256Gcm)?;
    let dek = v1.unlock(&id, nexv_sync::now()?)?;
    v1.put(&dek, "LEGACY_TOKEN", b"synthetic-v1-secret-value")?;
    let initial_cipher = v1.items["LEGACY_TOKEN"].clone();

    let repo = Repository::open(&fixture.data)?;
    let mut cache = Cache::new(v1, &fixture.project);
    repo.save(&mut cache, &id)?;

    // Restricted AI agent session can inspect vault status and run approved executables against v1 vault.
    assert_eq!(fixture.run(&["vault", "status"], true)?, 0);
    let executable = if cfg!(windows) {
        "whoami.exe"
    } else {
        "/usr/bin/true"
    };
    fixture.run(&["agent", "allow", "--", executable], false)?;
    assert_eq!(fixture.run(&["run", "--", executable], true)?, 0);

    // In-place upgrade to v2-pq-hybrid keeps epoch and AES-256-GCM item ciphertext untouched.
    assert_eq!(fixture.run(&["vault", "upgrade", "--pq"], false)?, 0);
    let after_inplace = repo.load(&scope, &id)?.context("upgraded v2 cache")?.state;
    assert_eq!(after_inplace.alg_suite, AlgSuite::V2X25519MlKem768Aes256Gcm);
    assert_eq!(after_inplace.epoch, 1);
    assert_eq!(after_inplace.items["LEGACY_TOKEN"], initial_cipher);
    let dec = after_inplace.unlock(&id, nexv_sync::now()?)?;
    assert_eq!(
        after_inplace.read(&dec, "LEGACY_TOKEN")?.expose(),
        b"synthetic-v1-secret-value"
    );

    // Idempotent second upgrade without --rotate-dek leaves epoch untouched.
    assert_eq!(fixture.run(&["vault", "upgrade", "--pq"], false)?, 0);
    let after_noop = repo.load(&scope, &id)?.context("idempotent v2")?.state;
    assert_eq!(after_noop.epoch, 1);

    // --rotate-dek rotates epoch + ciphertext while preserving plaintext.
    assert_eq!(
        fixture.run(&["vault", "upgrade", "--pq", "--rotate-dek"], false)?,
        0
    );
    let after_rot = repo.load(&scope, &id)?.context("rotated v2")?.state;
    assert_eq!(after_rot.epoch, 2);
    assert_ne!(after_rot.items["LEGACY_TOKEN"], initial_cipher);
    let rot_dek = after_rot.unlock(&id, nexv_sync::now()?)?;
    assert_eq!(
        after_rot.read(&rot_dek, "LEGACY_TOKEN")?.expose(),
        b"synthetic-v1-secret-value"
    );

    // Anchor a hybrid Ed25519 + ML-DSA-65 checkpoint and verify all events + checkpoints.
    let mut audit = Audit::open(&fixture.data, &id, false)?;
    let cp = audit.checkpoint_pq(&id)?;
    let (records, checkpoints) = audit.verify_with_checkpoints()?;
    assert!(records.iter().any(|r| r.event.operation == "vault upgrade"));
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(checkpoints[0].id, cp.id);
    assert!(Cli::try_parse_from(["nexv", "audit", "checkpoint"]).is_ok());
    Ok(())
}

#[test]
#[ignore = "requires NEXV_LIVE_RELAY_URL live HTTPS relay"]
fn live_relay_smoke() -> Result<()> {
    let url =
        std::env::var("NEXV_LIVE_RELAY_URL").context("set NEXV_LIVE_RELAY_URL to run test")?;

    let alice = Fixture::new()?;
    let bob = Fixture::new()?;

    alice.run(&["init"], false)?;
    let source = alice.project.join(".env");
    fs::write(&source, b"CF_LIVE_SMOKE=pq-cloud-smoke-value\n")?;
    alice.run(&["import", source.to_str().unwrap(), "--shred"], false)?;
    assert!(!source.exists());
    assert_eq!(alice.run(&["--url", &url, "sync"], false)?, 0);

    fs::copy(
        alice.project.join("nexv.toml"),
        bob.project.join("nexv.toml"),
    )?;
    let bob_cfg = Config::read(&bob.project)?;
    let bob_scope = bob_cfg.scope("dev")?;
    let bob_id = Identity::from_seed(&bob.seed)?;
    let project = nexv_sync::Project::new(&bob_cfg, "dev")?;
    let invite = nexv_sync::Client::new(&url, project, &bob_id)?.pair()?;
    let fp = invite.device.pairing_fingerprint()?;

    assert_eq!(
        alice.run(
            &[
                "--url",
                &url,
                "grant",
                "bob",
                "--code",
                &invite.code,
                "--fingerprint",
                &fp,
                "--role",
                "viewer",
            ],
            false,
        )?,
        0
    );

    assert_eq!(bob.run(&["--url", &url, "sync"], false)?, 0);
    assert_eq!(bob.run(&["get", "CF_LIVE_SMOKE"], false)?, 0);

    let bob_cache = Repository::open(&bob.data)?
        .load(&bob_scope, &bob_id)?
        .context("bob synced cache")?;
    assert_eq!(
        bob_cache.state.alg_suite,
        nexv_vault::AlgSuite::V2X25519MlKem768Aes256Gcm
    );
    assert_eq!(bob_cache.state.epoch, 1);
    let bob_dek = bob_cache.state.unlock(&bob_id, nexv_sync::now()?)?;
    assert_eq!(
        bob_cache.state.read(&bob_dek, "CF_LIVE_SMOKE")?.expose(),
        b"pq-cloud-smoke-value"
    );

    assert_eq!(alice.run(&["--url", &url, "revoke", "bob"], false)?, 0);
    assert!(bob.run(&["--url", &url, "sync"], false).is_err());

    let alice_id = Identity::from_seed(&alice.seed)?;
    let alice_scope = Config::read(&alice.project)?.scope("dev")?;
    let alice_cache = Repository::open(&alice.data)?
        .load(&alice_scope, &alice_id)?
        .context("alice rotated cache")?;
    assert_eq!(alice_cache.state.epoch, 2);
    let alice_dek = alice_cache.state.unlock(&alice_id, nexv_sync::now()?)?;
    assert_eq!(
        alice_cache
            .state
            .read(&alice_dek, "CF_LIVE_SMOKE")?
            .expose(),
        b"pq-cloud-smoke-value"
    );

    // Push rev 4 with saved relay URL in nexv.toml, then compact history and pull from a fresh third device (carol)
    verify_compacted_relay_pull(&url, &alice)
}

fn verify_compacted_relay_pull(url: &str, alice: &Fixture) -> Result<()> {
    assert_eq!(alice.run(&["relay", "set", url], false)?, 0);
    assert_eq!(alice.run(&["relay", "status"], false)?, 0);
    assert_eq!(alice.run(&["doctor"], false)?, 0);
    let extra = alice.project.join(".env.extra");
    fs::write(&extra, b"COMPACT_AFTER=survives-compaction\n")?;
    alice.run(&["import", extra.to_str().unwrap(), "--shred"], false)?;
    assert_eq!(alice.run(&["sync"], false)?, 0);
    assert_eq!(alice.run(&["vault", "compact"], false)?, 0);

    let carol = Fixture::new()?;
    fs::copy(
        alice.project.join("nexv.toml"),
        carol.project.join("nexv.toml"),
    )?;
    let carol_cfg = Config::read(&carol.project)?;
    let carol_scope = carol_cfg.scope("dev")?;
    let carol_id = Identity::from_seed(&carol.seed)?;
    let carol_proj = nexv_sync::Project::new(&carol_cfg, "dev")?;
    let carol_inv = nexv_sync::Client::new(url, carol_proj, &carol_id)?.pair()?;
    let carol_fp = carol_inv.device.pairing_fingerprint()?;
    assert_eq!(
        alice.run(
            &[
                "grant",
                "carol",
                "--code",
                &carol_inv.code,
                "--fingerprint",
                &carol_fp,
                "--role",
                "viewer",
            ],
            false,
        )?,
        0
    );
    assert_eq!(carol.run(&["sync"], false)?, 0);
    let carol_cache = Repository::open(&carol.data)?
        .load(&carol_scope, &carol_id)?
        .context("carol synced compacted cache")?;
    let carol_dek = carol_cache.state.unlock(&carol_id, nexv_sync::now()?)?;
    assert_eq!(
        carol_cache
            .state
            .read(&carol_dek, "CF_LIVE_SMOKE")?
            .expose(),
        b"pq-cloud-smoke-value"
    );
    assert_eq!(
        carol_cache
            .state
            .read(&carol_dek, "COMPACT_AFTER")?
            .expose(),
        b"survives-compaction"
    );
    Ok(())
}

#[test]
fn doctor_and_saved_relay_config_respect_rbacs_and_offline_default() -> Result<()> {
    let fixture = Fixture::new()?;
    fixture.run(&["init"], false)?;
    let cfg_initial = Config::read(&fixture.project)?;
    assert_eq!(cfg_initial.sync_url, None);

    // Restricted AI agent can inspect doctor & relay status, but cannot change relay URL
    assert_eq!(fixture.run(&["doctor"], true)?, 0);
    assert_eq!(fixture.run(&["relay", "status"], true)?, 0);

    // Admin sets --free relay URL, project_id stays invariant, then clears back to offline mode
    assert_eq!(fixture.run(&["relay", "set", "--free"], false)?, 0);
    let cfg_free = Config::read(&fixture.project)?;
    assert_eq!(cfg_free.project_id, cfg_initial.project_id);
    assert_eq!(
        cfg_free.sync_url.as_deref(),
        Some(nexv_vault::FREE_RELAY_URL)
    );
    assert_eq!(fixture.run(&["relay", "clear"], false)?, 0);
    let cfg_cleared = Config::read(&fixture.project)?;
    assert_eq!(cfg_cleared.sync_url, None);
    assert_eq!(cfg_cleared.project_id, cfg_initial.project_id);
    Ok(())
}

#[test]
#[ignore = "requires NEXV_LIVE_RELAY_URL and GitHub Actions OIDC env"]
fn live_oidc_policy_gate_smoke() -> Result<()> {
    use base64::Engine as _;

    let url =
        std::env::var("NEXV_LIVE_RELAY_URL").context("set NEXV_LIVE_RELAY_URL to run test")?;
    let audience = std::env::var("NEXV_OIDC_AUDIENCE").unwrap_or_else(|_| url.clone());
    let jwt = nexv_sync::machine::oidc_token()?
        .context("OIDC token unavailable; run inside GitHub Actions with id-token: write")?;

    let payload_b64 = jwt.split('.').nth(1).context("malformed JWT")?;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64)?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)?;
    let issuer = claims["iss"]
        .as_str()
        .context("missing iss claim")?
        .trim_end_matches('/')
        .to_owned();
    let subject = claims["sub"]
        .as_str()
        .context("missing sub claim")?
        .to_owned();

    let alice = Fixture::new()?;
    alice.run(&["init"], false)?;
    let source = alice.project.join(".env");
    fs::write(&source, b"OIDC_LIVE_SECRET=github-jwks-verified\n")?;
    alice.run(&["import", source.to_str().unwrap(), "--shred"], false)?;
    let mut synced = {
        alice.run(&["--url", &url, "sync"], false)?;
        let cfg = Config::read(&alice.project)?;
        let scope = cfg.scope("dev")?;
        let id = Identity::from_seed(&alice.seed)?;
        Repository::open(&alice.data)?
            .load(&scope, &id)?
            .context("alice synced cache")?
    };

    let cfg = Config::read(&alice.project)?;
    let project = nexv_sync::Project::new(&cfg, "dev")?;
    let alice_id = Identity::from_seed(&alice.seed)?;
    let machine_seed = generate_key()?;
    let machine_id = Identity::from_seed(&machine_seed)?;
    let dek = synced.state.unlock(&alice_id, nexv_sync::now()?)?;
    synced.state.grant_with_oidc(
        &dek,
        "gh-ci-smoke",
        machine_id.public(),
        nexv_vault::Role::Injector,
        Some(nexv_sync::now()? + 600),
        Some(nexv_vault::OidcPolicy {
            issuer,
            subject,
            audience,
        }),
    )?;
    let mut pushed = nexv_sync::Client::new(&url, project.clone(), &alice_id)?.sync(
        Some(&synced),
        &alice.project,
        false,
    )?;
    Repository::open(&alice.data)?.save(&mut pushed, &alice_id)?;

    // Pull without OIDC token fails against Cloudflare JWKS Policy Gate
    let unauth = nexv_sync::Client::new(&url, project.clone(), &machine_id)?.sync(
        None,
        &alice.project,
        false,
    );
    assert!(unauth.is_err(), "pull without OIDC token must fail");

    // Pull with real GitHub Actions OIDC JWT succeeds and decrypts via pinned DEK context
    let authed = nexv_sync::Client::new(&url, project, &machine_id)?
        .with_oidc_token(Some(jwt))
        .sync(None, &alice.project, false)?;
    let machine_dek = authed.state.unlock(&machine_id, nexv_sync::now()?)?;
    assert_eq!(
        authed
            .state
            .read(&machine_dek, "OIDC_LIVE_SECRET")?
            .expose(),
        b"github-jwks-verified"
    );

    assert_eq!(
        alice.run(&["--url", &url, "revoke", "gh-ci-smoke"], false)?,
        0
    );
    Ok(())
}
