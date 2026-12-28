use clap::{Parser, Subcommand, ValueEnum};
use nexv_vault::Role;
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(
    name = "nexv",
    version,
    about = "Encrypted project secrets and controlled process execution"
)]
pub struct Cli {
    /// Environment to operate on
    #[arg(long, global = true, default_value = "dev")]
    pub env: String,
    /// Relay HTTPS origin (or `NEXV_SYNC_URL`)
    #[arg(long, global = true)]
    pub url: Option<String>,
    /// Create an explicitly passphrase-protected device instead of an OS keyring entry
    #[arg(long, global = true)]
    pub headless: bool,
    /// Read the headless device passphrase from the first line of stdin
    #[arg(long, global = true)]
    pub passphrase_stdin: bool,
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Subcommand)]
pub enum Action {
    /// Create project metadata and an encrypted environment
    Init,
    /// Check keyring, audit chain, hooks, vault PQ readiness, and relay health
    Doctor,
    /// Inspect or configure the opt-in sync relay URL in nexv.toml
    #[command(subcommand)]
    Relay(RelayAction),
    /// Set a secret with a hidden prompt or one line of input
    Set {
        name: String,
        #[arg(long)]
        stdin: bool,
    },
    /// Write a value to stdout (human viewer or admin)
    Get { name: String },
    /// Inspect or upgrade cryptographic envelope protection for this environment
    #[command(subcommand)]
    Vault(VaultAction),
    /// List variable names and versions
    List,
    /// Delete a variable
    Rm { name: String },
    /// Import literal dotenv assignments as a batch
    Import {
        #[arg(default_value = ".env")]
        file: PathBuf,
        /// Overwrite and remove the source after saving
        #[arg(long)]
        shred: bool,
        /// Permit replacement of existing variables
        #[arg(long)]
        replace: bool,
    },
    /// Run an executable with redacted output
    Run {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Inspect or verify this device's signed journal
    #[command(subcommand)]
    Audit(AuditAction),
    /// Install project hooks or manage approved commands
    #[command(subcommand)]
    Agent(Agent),
    /// Create or restore a passphrase-encrypted offline backup
    #[command(subcommand)]
    Recovery(Recovery),
    /// Display the device fingerprint or pair with a trusted device
    #[command(subcommand)]
    Device(Device),
    /// Exchange signed changes with a relay
    Sync {
        /// Discard unsynced changes and accept the validated relay state
        #[arg(long)]
        accept_remote: bool,
    },
    /// Authorize a member using a verified pairing code
    Grant {
        member: String,
        #[arg(long)]
        code: String,
        #[arg(long)]
        fingerprint: String,
        #[arg(long, value_enum, default_value = "injector")]
        role: Access,
    },
    /// Remove a member and re-encrypt with a new data key
    Revoke { member: String },
    /// List member names, roles and fingerprints
    Members,
    /// Provision a short-lived injector for CI
    #[command(subcommand)]
    Machine(Machine),
    /// Serve the relay behind a TLS reverse proxy
    Serve {
        #[arg(long, default_value = "127.0.0.1:7474")]
        bind: SocketAddr,
        #[arg(long)]
        data: PathBuf,
        /// Permit binding to non-loopback addresses when TLS is terminated upstream
        #[arg(long)]
        allow_non_loopback: bool,
        /// Worker threads serving relay requests (1-64)
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(usize))]
        workers: usize,
        /// Maximum requests per minute per client IP (0 disables rate limiting)
        #[arg(long, default_value_t = 120)]
        rate_limit: u32,
    },
    #[cfg(target_os = "linux")]
    /// Unlock a headless device in this kernel session for up to one hour
    Unlock {
        #[arg(long, default_value_t = 300)]
        ttl: usize,
    },
    #[cfg(target_os = "linux")]
    /// Revoke a cached headless session
    Lock,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Access {
    Admin,
    Viewer,
    Injector,
}

impl From<Access> for Role {
    fn from(role: Access) -> Self {
        match role {
            Access::Admin => Self::Admin,
            Access::Viewer => Self::Viewer,
            Access::Injector => Self::Injector,
        }
    }
}

#[derive(Subcommand)]
pub enum Machine {
    /// Pipe stdout directly to a CI secret store
    Issue {
        name: String,
        #[arg(long, default_value_t = 900)]
        ttl: u32,
        /// Pin an OIDC issuer URL (requires subject and audience)
        #[arg(long, requires_all = ["oidc_subject", "oidc_audience"])]
        oidc_issuer: Option<String>,
        /// Pin the expected OIDC subject (sub) claim
        #[arg(long, requires_all = ["oidc_issuer", "oidc_audience"])]
        oidc_subject: Option<String>,
        /// Pin the expected OIDC audience (aud) claim
        #[arg(long, requires_all = ["oidc_issuer", "oidc_subject"])]
        oidc_audience: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum Device {
    /// Show the fingerprint of both public keys
    Show,
    /// Publish a ten-minute code or approve a code from another device
    Pair {
        code: Option<String>,
        #[arg(long, requires = "code")]
        fingerprint: Option<String>,
        #[arg(long, requires = "code")]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum Agent {
    /// Merge deny rules and pre/post hooks into project settings
    Guard {
        #[arg(long, required = true)]
        install: bool,
        /// Optionally install hooks for specific client(s) only
        #[arg(long = "client")]
        clients: Vec<String>,
    },
    /// Approve an exact command for restricted execution
    Allow {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Withdraw approval from an exact command
    Deny {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    #[command(hide = true)]
    Hook {
        #[arg(long)]
        client: String,
        #[arg(long)]
        post: bool,
    },
}

#[derive(Subcommand)]
pub enum Recovery {
    /// Save this environment to a new recovery file
    Generate {
        file: PathBuf,
        #[arg(long)]
        stdin: bool,
    },
    /// Recover into a new project in a directory without nexv.toml
    Restore {
        file: PathBuf,
        #[arg(long)]
        stdin: bool,
    },
}

#[derive(Subcommand)]
pub enum RelayAction {
    /// Show configured sync URL and probe relay /healthz
    Status,
    /// Save an opt-in sync relay URL into nexv.toml
    Set {
        /// HTTPS relay origin (or numeric loopback HTTP address)
        #[arg(required_unless_present = "free", conflicts_with = "free")]
        url: Option<String>,
        /// Use the hosted Free-Tier relay (<https://relay.rfaturriza.my.id>)
        #[arg(long, conflicts_with = "url")]
        free: bool,
    },
    /// Clear `sync_url` from nexv.toml and return to local offline mode
    Clear,
}

#[derive(Subcommand)]
pub enum VaultAction {
    /// Display the active algorithm suite, epoch, and member PQ readiness
    Status,
    /// Upgrade environment DEK wrapping to hybrid post-quantum X25519 + ML-KEM-768
    Upgrade {
        /// Upgrade to post-quantum hybrid X25519 + ML-KEM-768 wrapping
        #[arg(long, required = true)]
        pq: bool,
        /// Generate a fresh DEK and re-encrypt all secret items during upgrade
        #[arg(long)]
        rotate_dek: bool,
    },
    /// Squash remote relay commit history into 1 owner-signed checkpoint commit
    Compact,
}

#[derive(Subcommand)]
pub enum AuditAction {
    Verify,
    /// Write a dual-signed Ed25519 + ML-DSA-65 checkpoint for the journal head
    Checkpoint,
    Log {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        environment: Option<String>,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long)]
        variable: Option<String>,
        /// Inclusive RFC 3339 timestamp
        #[arg(long)]
        since: Option<String>,
        /// Inclusive RFC 3339 timestamp
        #[arg(long)]
        until: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        format: Output,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Output {
    Text,
    Jsonl,
    Sarif,
}
