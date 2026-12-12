//! Official Vaultic runtime SDK for Rust.
//!
//! ```no_run
//! # async fn demo() -> vaultic::Result<()> {
//! use vaultic::{Auth, Options, Vaultic, WorkloadIdentityOptions};
//!
//! let v = Vaultic::new(Options {
//!     workspace: Some("acme".into()),
//!     project: Some("api".into()),
//!     environment: Some("prod".into()),
//!     auth: Some(Auth::workload_identity(WorkloadIdentityOptions::new("acme-gha"))),
//!     ..Default::default()
//! })?;
//! let url = v.get("DATABASE_URL").await?;
//! v.on_change(&["DATABASE_URL"], |_key, next, _prev| println!("rotated: {}", next.is_some()));
//! v.close().await?;
//! # let _ = url; Ok(()) }
//! ```
//!
//! Secrets are cached in memory only and refreshed in the background via `If-None-Match`; the last
//! good values are served for `stale_if_error` when the server is unreachable. Use a service or
//! workload token, never a human login token.

mod auth;
mod client;
mod error;
mod lease;

pub use auth::{Auth, OidcTokenFn, WorkloadIdentityOptions};
pub use client::{ChangeHandler, Consumer, ErrorHandler, Options, Vaultic, DEFAULT_SERVER_URL};
pub use error::{Error, ErrorKind, Result};
pub use lease::{Lease, LeaseOptions};
