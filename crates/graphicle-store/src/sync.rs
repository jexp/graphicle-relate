//! Repository sync: a protocol of `begin`, `put_objects`, batched analysis
//! and a final `commit`, chained by preconditions so a failure between steps
//! leaves the live snapshot intact and a retry converges.

use crate::{Budget, Precondition, Scope, StoreResult, jobs::JobState};

/// One manifest entry: a source path, its content hash and its size.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManifestEntry {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

/// A manifest or one part of it; `sync_id` continues an earlier part and
/// `complete` marks the last part. `metadata` is the sync's commit identity
/// as canonical JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    pub entries: Vec<ManifestEntry>,
    pub complete: bool,
    pub sync_id: Option<String>,
    pub metadata: String,
}

/// The projection job a sync queued, or found queued for the same tree.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProjectionJob {
    pub id: String,
    pub state: JobState,
    pub episode: String,
    pub replayed: bool,
}

/// What `begin` answered for a complete manifest: the snapshot it forms, the
/// objects still to upload, and whether the tree was already stored
/// (`replayed`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncPlan {
    pub sync_id: Option<String>,
    pub snapshot: String,
    pub missing: Vec<String>,
    pub replayed: bool,
    pub projection_job: Option<ProjectionJob>,
}

/// What `begin` answered: the sync still waits for more manifest parts
/// (`Partial`, with the entries held so far), or the manifest is complete.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Begun {
    Partial { sync_id: String, files: usize },
    Planned(SyncPlan),
}

/// One uploaded source object; `content` is source text (never binary).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SourceObject {
    pub path: String,
    pub sha256: String,
    pub content: String,
}

/// Which objects an upload stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PutObjects {
    pub accepted: Vec<String>,
}

/// One manifest document's commit plan: whether it still needs analysis or
/// chunking (content-keyed rows of an earlier sync carry over).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlannedDocument {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub analyze: bool,
    pub chunk: bool,
}

/// The commit plan over the whole manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CommitPlan {
    pub documents: Vec<PlannedDocument>,
}

/// One searchable chunk of a source file.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Chunk {
    pub line: u32,
    pub end_line: u32,
    pub index_text: String,
}

/// Analysis of one document, computed outside the store: the parse row at
/// `revision` (serialized analysis, opaque to the store) and its chunks.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileAnalysis {
    pub path: String,
    pub sha256: String,
    pub revision: String,
    pub parse: Option<String>,
    pub chunks: Vec<Chunk>,
}

/// A file whose analysis was cut short by a limit, with the limit and why.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LimitedFile {
    pub path: String,
    pub limit: String,
    pub reason: String,
}

/// What a commit changed: the new snapshot, the changed and removed paths,
/// and the analysis report (`limited`, `skipped`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncOutcome {
    pub snapshot: String,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    pub files: usize,
    pub projection_job: Option<ProjectionJob>,
    pub limited: Vec<LimitedFile>,
    pub skipped: Vec<SkippedFile>,
}

/// A file whose analysis failed; it stays searchable as text.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

/// What `commit` answered: this call moved the heads, or an earlier call
/// already had (the repository's current snapshot is then reported).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Committed {
    Moved(SyncOutcome),
    Replayed { snapshot: String, current_snapshot: String },
}

/// The sync protocol. One call is one atomic step; the caller drives the
/// steps and never holds a transaction.
pub trait SyncStore {
    /// Start or continue a sync from a manifest part; `precondition` is
    /// `ExpectSnapshot` of the repository the scan started from.
    fn begin(
        &self,
        scope: &Scope,
        manifest: &Manifest,
        precondition: Precondition,
    ) -> StoreResult<Begun>;
    /// Store uploaded source objects of a pending sync; each must match its manifest entry.
    fn put_objects(
        &self,
        scope: &Scope,
        sync: &str,
        objects: &[SourceObject],
    ) -> StoreResult<PutObjects>;
    /// Plan a commit: which manifest documents still need analysis or chunking.
    fn plan_commit(&self, scope: &Scope, sync: &str) -> StoreResult<CommitPlan>;
    /// Read, integrity-checked, the sources of the leading `documents` that
    /// fit `budget`; the result is that prefix's objects, in order.
    fn read_objects(
        &self,
        scope: &Scope,
        sync: &str,
        documents: &[PlannedDocument],
        budget: Budget,
    ) -> StoreResult<Vec<SourceObject>>;
    /// Store one batch of analyses computed outside the store.
    fn put_analyses(&self, scope: &Scope, sync: &str, analyses: &[FileAnalysis])
    -> StoreResult<()>;
    /// Move the heads to the sync's snapshot, provided the repository still
    /// stands at the snapshot the sync began from (else `Conflict`); also
    /// enqueues the projection job, marks dependents stale and forgets
    /// observer notes of changed paths.
    fn commit(&self, scope: &Scope, sync: &str) -> StoreResult<Committed>;
    /// Abort a sync waiting for manifest parts or uploads; whether one was waiting.
    fn abort(&self, scope: &Scope, sync: &str) -> StoreResult<bool>;
}
