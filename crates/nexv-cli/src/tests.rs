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
