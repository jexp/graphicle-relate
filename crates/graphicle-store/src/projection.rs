//! Incremental projection persistence: per-owner digests of the stored
//! graph, and the guard that brackets one projection's writes.

use crate::{Bytes, Scope, StoreResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One projection's writes. The backend skips its per-row cache
/// invalidation while the guard is open; `commit` publishes the writes and
/// restores it, and dropping an uncommitted guard rolls the writes back.
pub trait ProjectionGuard {
    fn commit(self: Box<Self>) -> StoreResult<()>;
}

/// The digest cache of a repository's projection groups (one group per owner file).
pub trait ProjectionStore {
    /// Create the cache and its invalidation, filling it from stored rows once.
    fn migrate_groups(&self) -> StoreResult<()>;
    /// Open the guard of one projection.
    fn begin_projection(&self, scope: &Scope) -> StoreResult<Box<dyn ProjectionGuard + '_>>;
    /// Every group's digest; `None` marks a group invalidated since it was published.
    fn group_digests(
        &self,
        scope: &Scope,
        repository: &str,
    ) -> StoreResult<BTreeMap<String, Option<Bytes>>>;
    /// Set the digest of each group, or remove the group for `None`.
    fn publish_group_digests(
        &self,
        scope: &Scope,
        repository: &str,
        groups: &BTreeMap<String, Option<Bytes>>,
    ) -> StoreResult<()>;
}

/// Where a queued external cleanup stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanupState {
    Pending,
    Running,
    Complete,
}

impl CleanupState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Complete => "complete",
        }
    }
}

/// A request to clear one external projection scope.
#[derive(Clone, Copy, Debug)]
pub struct CleanupRequest<'a> {
    pub id: &'a str,
    pub workspace: &'a str,
    pub scope: &'a str,
    pub kind: &'a str,
    pub config: &'a str,
    pub config_hash: &'a str,
    pub reason: &'a str,
    pub stamp: &'a str,
}

/// A cleanup a worker holds the lease of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleanup {
    pub id: String,
    pub workspace: String,
    pub scope: String,
    pub kind: String,
    pub config: String,
    pub revision: i64,
    pub attempts: i64,
    pub lease_token: String,
}

/// One cleanup as the administrator's report shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub id: String,
    pub scope: String,
    pub kind: String,
    pub state: String,
    pub attempts: i64,
    pub reason: Option<String>,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// The durable queue of external projection cleanups.
pub trait ProjectionCleanup {
    /// Queue the cleanup, or bump the revision of the one queued for the same scope, kind and address.
    fn enqueue_cleanup(&self, request: &CleanupRequest<'_>) -> StoreResult<()>;
    /// Whether a cleanup for the address has not completed.
    fn cleanup_pending(&self, scope: &str, kind: &str, config_hash: &str) -> StoreResult<bool>;
    /// The revision of the cleanup for the address; 0 when none was queued.
    fn cleanup_revision(&self, scope: &str, kind: &str, config_hash: &str) -> StoreResult<i64>;
    /// The workspace's most recently updated cleanups.
    fn cleanup_reports(&self, workspace: &str) -> StoreResult<Vec<CleanupReport>>;
    /// Whether a cleanup is due to be leased at `now`.
    fn cleanup_due(&self, now: &str) -> StoreResult<bool>;
    /// Check that cleanup `id` can be queued again.
    /// `Invalid` when unknown, `Conflict` while a worker holds it.
    fn check_requeue_cleanup(&self, workspace: &str, id: &str) -> StoreResult<()>;
    /// Queue cleanup `id` again, with `credential_ref` merged into its settings.
    /// `Invalid` when unknown, `Conflict` while a worker holds it.
    fn requeue_cleanup(
        &self,
        workspace: &str,
        id: &str,
        credential_ref: Option<&str>,
        now: &str,
    ) -> StoreResult<()>;
    /// Free expired leases, then lease the oldest cleanup that is due.
    fn lease_cleanup(
        &self,
        now: &str,
        lease_token: &str,
        lease_until: &str,
    ) -> StoreResult<Option<Cleanup>>;
    /// The cleanup as it stands now, while `lease_token` still holds it.
    fn leased_cleanup(&self, id: &str, lease_token: &str) -> StoreResult<Option<Cleanup>>;
    /// Release the lease into `state`, recording the failure and when to try again.
    fn finish_cleanup(
        &self,
        leased: &Cleanup,
        state: CleanupState,
        error: Option<&str>,
        not_before: &str,
        now: &str,
    ) -> StoreResult<()>;
}
