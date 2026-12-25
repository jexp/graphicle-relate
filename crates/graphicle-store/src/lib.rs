//! Backend-neutral storage domain types for Graphicle.
//!
//! Callers speak domain intent through these types; a backend
//! (`graphicle-store-sql`, a later graph backend) implements the domain
//! traits against them. This crate holds no SQL and no database driver.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

pub mod admin;
pub mod auth;
pub mod caches;
pub mod capture;
pub mod claims;
pub mod connectors;
pub mod cross_repo;
pub mod dependencies;
pub mod doc_links;
pub mod episode;
pub mod jobs;
pub mod ledger;
pub mod lifecycle;
pub mod memory;
pub mod observer;
pub mod passages;
pub mod project;
pub mod projection;
pub mod query;
pub mod secrets;
pub mod symbols;
pub mod sync;
pub mod temporal;
pub mod usage;

/// The result of a storage operation.
pub type StoreResult<T> = Result<T, StoreError>;

/// What a caller asserts about the request a storage operation serves.
/// The backend authenticates and authorizes inside the operation's own
/// transaction, so a revoked credential cannot write.
///
/// Invariant on every backend: an erase of `namespace` excludes concurrent
/// writes to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub workspace: String,
    pub credential: String,
    pub permission: String,
    pub namespace: Option<String>,
    pub repository: Option<String>,
}

/// One page of a list result: an opaque keyset cursor and a bound. Every
/// list method takes one; no method returns an unbounded set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub after: Option<String>,
    pub limit: usize,
}

/// The most work one call may do before it must truncate and say why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    pub max_rows: u32,
    pub max_bytes: u64,
}

/// What a write requires of the state it builds on; a backend that finds
/// otherwise answers [`StoreError::Conflict`] or [`StoreError::Busy`] and
/// the caller retries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Precondition {
    ExpectRevision(u64),
    ExpectSnapshot(String),
    LeaseToken(String),
    IfAbsent,
}

/// The time and branch a read observes; `None` reads the live head.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub valid_at: Option<String>,
    pub known_at: Option<String>,
    pub branch: Option<String>,
}

/// One page of a list result: the rows, the cursor of the next page and,
/// when the budget cut the page short, the reason.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub next: Option<String>,
    pub truncated: Option<String>,
}

/// Who an operation runs as: the credential's identity, role and memory
/// namespace, as [`auth::AuthStore::authenticate`] resolved them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub workspace: String,
    pub credential: String,
    pub hash: String,
    pub role: String,
    pub namespace: Option<String>,
    pub self_review: bool,
}

/// A self-healing follow-up an operation asks its caller to run after the
/// operation's transaction commits. An effect is idempotent and best-effort:
/// losing one on a crash loses a hint the next operation rebuilds, so an
/// effect never fails the call that produced it, and a backend may batch
/// the effects of one request. Anything durable — a receipt, a job
/// enqueue — is part of the operation's own transaction, never an effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// `namespace` of `workspace` served a call; `stats` reports when a
    /// namespace was last read and written. A call that only needs `read`
    /// (recall over the write path, which counts what it served) touches as
    /// [`TouchKind::Read`].
    Touch {
        workspace: String,
        namespace: String,
        kind: TouchKind,
    },
    /// `episode` of `repository` was recorded; its graph handle belongs in
    /// the resident registry again. Reopened from the persisted rows, so a
    /// lost effect is rebuilt by the next read that misses the registry.
    OpenGraphHandle { repository: String, episode: String },
    /// `repository`'s in-process feature cache may hold rows the operation
    /// removed; cleared after the commit (it rebuilds on demand).
    ClearMemoryCache { repository: String },
    /// `namespace` of `workspace` was erased; its embedding-cache key space
    /// is forgotten again after the commit (a write that raced the erase
    /// forgets its own vectors when it finds the namespace gone).
    ForgetEmbeddingCache { workspace: String, namespace: String },
}

/// Whether a call read or wrote its namespace, for [`Effect::Touch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TouchKind {
    Read,
    Write,
}

/// What an operation produced: its value, and the effects it asks the
/// caller to run after the commit (see [`Effect`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome<T> {
    pub value: T,
    pub effects: Vec<Effect>,
}

impl<T> Outcome<T> {
    /// An operation's value with its post-commit effects.
    pub fn new(value: T, effects: Vec<Effect>) -> Self {
        Self { value, effects }
    }
}

/// What a backend can push down, so callers pick server-side search or
/// load-and-rank. `batch` bounds the slice a bulk verb takes in one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub fulltext: bool,
    pub vector_search: bool,
    pub native_traversal: bool,
    pub bitemporal: bool,
    pub batch: usize,
    pub sql_extension: bool,
}

/// Binary column data, typed so a row never carries an untyped blob.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bytes(pub Vec<u8>);

impl From<Vec<u8>> for Bytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A storage operation's failure, backend-neutral. The edge adapter
/// (`graphicle_runtime::error`) maps each variant to the HTTP status the
/// API reports today.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreError {
    Invalid(String),
    Denied,
    NotFound(String),
    Conflict { kind: String },
    Exhausted(String),
    Busy { retry_after: Option<Duration> },
    TooLarge(String),
    Unsupported(String),
    Unavailable(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Invalid(message) => write!(f, "Invalid request: {message}"),
            StoreError::Denied => f.write_str("Access denied"),
            StoreError::NotFound(what) => write!(f, "Not found: {what}"),
            StoreError::Conflict { kind } => write!(f, "Conflicting write: {kind}"),
            StoreError::Exhausted(what) => write!(f, "Exhausted: {what}"),
            StoreError::Busy { retry_after } => match retry_after {
                Some(after) => write!(f, "Store busy; retry after {} s", after.as_secs()),
                None => f.write_str("Store busy"),
            },
            StoreError::TooLarge(what) => write!(f, "Too large: {what}"),
            StoreError::Unsupported(what) => write!(f, "Unsupported: {what}"),
            StoreError::Unavailable(why) => write!(f, "Store unavailable: {why}"),
        }
    }
}

impl std::error::Error for StoreError {}

#[cfg(test)]
mod tests {
    use super::{Effect, Outcome, TouchKind};

    #[test]
    fn an_outcome_and_its_effects_survive_json() {
        let outcome = Outcome::new(
            7,
            vec![Effect::Touch {
                workspace: "w".into(),
                namespace: "n".into(),
                kind: TouchKind::Read,
            }],
        );
        let json = serde_json::to_string(&outcome).unwrap();
        assert_eq!(
            serde_json::from_str::<Outcome<i64>>(&json).unwrap(),
            outcome
        );
        assert!(Outcome::new(1, vec![]).effects.is_empty());
    }
}
