//! Project contracts, authenticated snapshots and private local storage.
mod config;
mod repository;
mod snapshot;

pub use nexv_crypto::AlgSuite;
pub use repository::{Cache, Head, Repository};
pub use snapshot::{Item, Member, OidcPolicy, Role, Snapshot, command_digest};
mod dotenv;
pub mod storage;

pub use config::{Config, FREE_RELAY_URL, Scope, validate_env, validate_name, validate_sync_url};
pub use dotenv::{ImportFile, parse_dotenv};
pub const MAX_ITEMS: usize = 256;
pub const MAX_VALUE: usize = 64 * 1024;
pub const MAX_TOTAL: usize = 256 * 1024;
