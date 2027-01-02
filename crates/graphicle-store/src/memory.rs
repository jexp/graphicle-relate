//! Reviewed memory: proposals, drafts, review and search over a repository's
//! memories, scoped to the caller's namespace.

use crate::{Budget, Listing, Page, Precondition, Scope, StoreResult};

/// One stored memory; `data` is the kind's payload as canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Memory {
    pub id: String,
    pub repository: String,
    pub namespace: Option<String>,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub state: String,
    pub revision: u64,
    pub data: String,
    pub updated_at: String,
}

/// What `save` writes; `identifier` updates an existing memory, `None` creates one.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryDraft {
    pub identifier: Option<String>,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub data: String,
}

/// A reviewer's decision on a draft.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    Approve,
    Reject,
}

/// Which memories `list` returns; empty fields match everything.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryFilter {
    pub states: Vec<String>,
    pub kinds: Vec<String>,
    pub include_drafts: bool,
}

/// One search hit: the memory and its rank.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MemoryHit {
    pub memory: Memory,
    pub score: f64,
}

/// A repository's memories. A memory id of another namespace gets the same
/// answer as an unknown id.
pub trait MemoryStore {
    /// Memories visible to the scope, newest first.
    fn list(
        &self,
        scope: &Scope,
        repository: &str,
        filter: &MemoryFilter,
        page: &Page,
        budget: Budget,
    ) -> StoreResult<Listing<Memory>>;
    /// One memory by id, if the scope may see it.
    fn get(&self, scope: &Scope, repository: &str, id: &str) -> StoreResult<Option<Memory>>;
    /// Insert or update a memory; `precondition` is `ExpectRevision` of the
    /// memory being updated or `IfAbsent` for a new one.
    fn save(
        &self,
        scope: &Scope,
        repository: &str,
        draft: &MemoryDraft,
        precondition: Precondition,
    ) -> StoreResult<Memory>;
    /// Approve or reject the current draft revision; `model_review` is the
    /// model's earlier review as canonical JSON, kept with the decision.
    fn review(
        &self,
        scope: &Scope,
        repository: &str,
        memory: &str,
        decision: ReviewDecision,
        precondition: Precondition,
        model_review: Option<&str>,
    ) -> StoreResult<Memory>;
    /// Search memories visible to the scope, best first, at most `k`.
    fn search(
        &self,
        scope: &Scope,
        repository: &str,
        query: &str,
        k: usize,
        budget: Budget,
    ) -> StoreResult<Vec<MemoryHit>>;
}

/// One memory record as stored; `data` is the kind's payload as canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryRecord {
    pub id: String,
    pub repository_id: String,
    pub kind: String,
    pub revision: i64,
    pub state: String,
    pub title: String,
    pub body: String,
    pub data: String,
    pub created_at: String,
    pub updated_at: String,
}

/// One entry of a memory's revision journal; `data` is the journalled record as JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemoryRevision {
    pub memory_id: String,
    pub data: String,
    pub created_at: String,
}

/// The records of one repository and namespace (`None`: shared memory).
pub trait MemoryRecords {
    /// Every record of the namespace, most recently updated first.
    fn records(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<MemoryRecord>>;
    /// One record of the namespace by id.
    fn record(
        &self,
        repository: &str,
        namespace: Option<&str>,
        id: &str,
    ) -> StoreResult<Option<MemoryRecord>>;
    /// Upsert records and journal each; stops at the first record whose id belongs to
    /// another repository or namespace and returns how many were written.
    fn write(
        &self,
        repository: &str,
        namespace: Option<&str>,
        records: &[MemoryRecord],
    ) -> StoreResult<usize>;
    /// Replace the payload of a record and of its current journal entry.
    fn rewrite_data(
        &self,
        repository: &str,
        namespace: Option<&str>,
        id: &str,
        data: &str,
    ) -> StoreResult<()>;
    /// The journals of every record of the namespace, in memory and revision order.
    fn revisions(
        &self,
        repository: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<MemoryRevision>>;
}

/// A project file at its head, with the original a converted file came from.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProjectFile {
    pub path: String,
    pub sha256: String,
    pub content: String,
    pub original_sha: Option<String>,
    pub parser: Option<String>,
}

/// An imported connector document with its connector, config and synced permissions.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConnectorSource {
    pub connector_id: String,
    pub id: String,
    pub content: String,
    pub sha256: String,
    pub metadata: String,
    pub acl: String,
    pub generation: i64,
    pub connector_name: String,
    pub kind: String,
    pub config: String,
    pub last_sync: Option<String>,
    pub credential_env: Option<String>,
    pub synced_principals: Option<String>,
    pub permission_checked_at: Option<String>,
    pub permission_complete: Option<i64>,
    pub permission_generation: Option<i64>,
}

/// Which of the asked-for stored secrets and OAuth accounts still exist and are active.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiveCredentials {
    pub secrets: std::collections::BTreeSet<String>,
    pub accounts: std::collections::BTreeSet<String>,
}

/// The sources a repository's memories cite.
pub trait MemorySources {
    /// The project's files at their heads in path order, or the one at `only`;
    /// `content` is empty unless asked.
    fn project_files(
        &self,
        repository: &str,
        only: Option<&str>,
        content: bool,
    ) -> StoreResult<Vec<ProjectFile>>;
    /// The byte length of each present source, keyed `file:<path>` or
    /// `connector:<connector>:<document>`.
    fn source_sizes(&self, repository: &str) -> StoreResult<Vec<(String, Option<i64>)>>;
    /// Whether the repository holds a memory in `namespace`.
    fn has_memory(&self, repository: &str, namespace: Option<&str>) -> StoreResult<bool>;
    /// The text of the stored objects with these hashes, keyed by hash.
    fn file_texts(
        &self,
        repository: &str,
        sha256: &[String],
    ) -> StoreResult<std::collections::BTreeMap<String, String>>;
    /// The present documents of the project's active connectors, in connector and id order,
    /// or the one `(connector, document)`; `content` is empty unless asked.
    fn connector_sources(
        &self,
        repository: &str,
        only: Option<(&str, &str)>,
        content: bool,
    ) -> StoreResult<Vec<ConnectorSource>>;
    /// The secrets and active OAuth accounts of the workspace among those named.
    fn live_credentials(
        &self,
        workspace: &str,
        secrets: &[String],
        accounts: &[String],
    ) -> StoreResult<LiveCredentials>;
}
