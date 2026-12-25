//! Lifecycle: deletion, retention and backup. Every destructive operation
//! returns a chained [`Receipt`]; each domain implements the `forget`,
//! `export`, `scrub` and `residue` hooks these operations compose.

use crate::{Outcome, Scope, StoreResult};
use std::collections::{BTreeMap, BTreeSet};

/// What `erase` removes: a whole connector, or a set of its documents.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EraseScope {
    pub connector: String,
    pub documents: Option<BTreeSet<String>>,
}

/// How many newest episodes keep their per-episode by-products.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetentionPolicy {
    pub coverage_episodes: usize,
    pub cross_edge_episodes: usize,
    pub unresolved_episodes: usize,
}

/// Which timestamp dates a connector document for a [`SourceRetentionPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceDated {
    /// The provider's own timestamp.
    SourceTimestamp,
    /// When the connector last observed the document.
    ObservedAt,
}

/// Time-based retention of connector documents: a deletion this policy
/// chose signs the policy and its digest into its receipt.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SourceRetentionPolicy {
    pub connector_ids: Vec<String>,
    pub max_age_days: u32,
    pub by: SourceDated,
    pub skip_cited_by_reviewed: bool,
}

/// A memory's outward links, for the transitive delete closure: the ids
/// its notes name and the memory its historical versions target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryLink {
    pub id: String,
    pub notes: BTreeSet<String>,
    pub historical_target: Option<String>,
}

/// What a certified erase produced: its chained receipt and the
/// derived-record count the caller reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EraseReport {
    pub receipt: Receipt,
    pub derived_records_removed: usize,
}

/// What [`Lifecycle::delete_memories`] removed: the deleted ids, the
/// per-table counts, the re-count of ids still present and the chained
/// receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteReport {
    pub deleted: BTreeSet<String>,
    pub removed: BTreeMap<String, usize>,
    pub remaining: BTreeMap<String, usize>,
    pub receipt: Receipt,
}

/// What [`Lifecycle::retention_trim`] deleted, in the store's table
/// order, and its receipt (`None` when nothing was due, which signs no
/// receipt).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrimReport {
    pub deleted: Vec<(String, usize)>,
    pub receipt: Option<Receipt>,
}

/// Everything [`Lifecycle::delete_namespace`] needs that only the caller
/// can see: the namespace's rows digested and counted, its memory ids by
/// project, every project it wrote to, and its cached model answers as
/// `(repository, request_hash)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespaceErase {
    pub records_digest: String,
    pub records_total: usize,
    pub memories: BTreeMap<String, Vec<String>>,
    pub projects: BTreeSet<String>,
    pub cached_answers: Vec<(String, String)>,
}

/// What the caller already did about a deleted namespace's embedding
/// cache, for the receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddingCacheOutcome {
    NotConfigured,
    EntriesRemoved(usize),
}

/// What [`Lifecycle::delete_namespace`] removed: the row counts per
/// table, the projects whose projections clean up, how many credentials
/// were revoked and the chained receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceReport {
    pub records_total: usize,
    pub removed: BTreeMap<String, usize>,
    pub projects: BTreeSet<String>,
    pub credentials_revoked: usize,
    pub receipt: Receipt,
}

/// A chained deletion receipt: what the operation removed, per table family,
/// and the hash chain that proves the sequence. `detail` is the backend's
/// full receipt document as canonical JSON (the certified-deletion receipt
/// the SQL backend stores), empty when the operation wrote no receipt.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Receipt {
    pub id: String,
    pub operation: String,
    pub rows: BTreeMap<String, usize>,
    pub hash: String,
    pub previous: Option<String>,
    pub created_at: String,
    pub detail: String,
}

/// What a backup wrote.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupReport {
    pub destination: String,
    pub bytes: u64,
}

/// The result of verifying a repository's receipt chain.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifyReport {
    pub receipts: usize,
    pub intact: bool,
    pub first_break: Option<String>,
}

/// Deletion, retention and backup over a repository.
pub trait Lifecycle {
    /// Forget data of a repository, optionally only what `since` bounds.
    fn forget(&self, scope: &Scope, repository: &str, since: Option<&str>) -> StoreResult<Receipt>;
    /// Certified deletion of one connector or a set of its documents
    /// (`connector.delete`, `source.forget`; `retention.forget` when a
    /// source-retention `policy` chose the documents): plan, projection
    /// cleanup queued, derived artifacts forgotten, originals erased, the
    /// event recorded, the receipt verified against the caller's serving
    /// probe (handed a source-id matcher) and chained — all in the
    /// caller's transaction. `history` is the caller's history-table list
    /// (its extensions' and edition's, then the backend's own). A
    /// policy-chosen batch whose documents are all gone answers `None`
    /// (the caller skips it). Invariant: an erase of the scope's
    /// namespace excludes concurrent writes to it. Effects: the
    /// repository's in-process feature cache clears after the commit.
    fn erase(
        &self,
        scope: &Scope,
        repository: &str,
        target: &EraseScope,
        policy: Option<&SourceRetentionPolicy>,
        history: &[&str],
        probe: &mut dyn FnMut(&dyn Fn(&str) -> bool) -> StoreResult<usize>,
    ) -> StoreResult<Outcome<Option<EraseReport>>>;
    /// Delete `memory_id` and every visible memory that depends on it
    /// (transitively), with their revisions, claims, vectors,
    /// dependency-index entries and the derived rows that name them;
    /// purge the scope's derivations, queue the projection cleanup and
    /// sign the scanned receipt. `visible` is the caller's scoped memory
    /// listing as links; `retained`/`history` are the caller's
    /// retained/history table lists. Effects: the repository's in-process
    /// feature cache clears after the commit.
    fn delete_memories(
        &self,
        scope: &Scope,
        repository: &str,
        memory_id: &str,
        visible: &[MemoryLink],
        retained: &[&str],
        history: &[&str],
    ) -> StoreResult<Outcome<DeleteReport>>;
    /// Delete everything a memory namespace holds, in every project of
    /// the workspace: its rows, what still names its memories outside
    /// them, its dependency entries and cached answers; revoke its keys
    /// (through the caller's `revoke`, which runs the edition's and
    /// extensions' hooks) and queue the projection cleanup of every
    /// project it wrote to; sign the receipt. `plan` is the caller's
    /// snapshot of the namespace's rows; `embedding_cache` records what
    /// the caller already did about the namespace's embedding cache.
    /// Invariant: the erase excludes concurrent writes to the namespace.
    /// Effects: the namespace's embedding-cache key space is forgotten
    /// again after the commit.
    fn delete_namespace(
        &self,
        scope: &Scope,
        namespace: &str,
        plan: &NamespaceErase,
        embedding_cache: EmbeddingCacheOutcome,
        retained: &[&str],
        history: &[&str],
        revoke: &mut dyn FnMut(&str) -> StoreResult<()>,
    ) -> StoreResult<Outcome<NamespaceReport>>;
    /// Bound a repository's per-episode by-products to `retention`,
    /// dropping what is past its keep counts; nodes, edges and episodes
    /// themselves stay. Signs a `retention.graph` receipt when anything
    /// went (`trigger` names what ran the trim in the receipt's policy);
    /// a trim that removes nothing signs no receipt.
    fn retention_trim(
        &self,
        scope: &Scope,
        repository: &str,
        retention: &RetentionPolicy,
        trigger: Option<&str>,
        retained: &[&str],
        history: &[&str],
    ) -> StoreResult<TrimReport>;
    /// What `retention_trim` would delete, without deleting it.
    fn retention_preview(
        &self,
        scope: &Scope,
        repository: &str,
        retention: &RetentionPolicy,
    ) -> StoreResult<Receipt>;
    /// Write a consistent backup of the store to `destination`; backends
    /// without online backup answer `Unsupported`.
    fn backup(&self, scope: &Scope, destination: &str) -> StoreResult<BackupReport>;
    /// Verify the receipt chain of a repository.
    fn verify_receipts(&self, scope: &Scope, repository: &str) -> StoreResult<VerifyReport>;
}
