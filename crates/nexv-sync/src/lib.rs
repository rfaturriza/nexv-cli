//! Signed, encrypted environment replication.
mod client;
pub mod machine;
pub mod oidc;
mod protocol;
mod relay;
#[cfg(test)]
mod tests;
use anyhow::Result;
pub use client::{Client, RelayHealth, RelayQuotas, probe_health};
pub use protocol::{Invitation, Packet, Project};
pub use relay::{Relay, RelayConfig};
use std::time::{SystemTime, UNIX_EPOCH};

/// # Errors
/// Requires a clock after the Unix epoch.
pub fn now() -> Result<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}
