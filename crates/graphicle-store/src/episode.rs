//! Graph episodes: recording one projection of a repository's graph as a
//! chunked write protocol (`record` returns an [`EpisodeWriter`], chunks
//! append, `commit` closes), and reading episodes back as of their sequence.

use crate::{Budget, Listing, Page, Precondition, Scope, StoreResult};

/// One live node of an episode chunk; `data` is the node's attributes as
/// canonical JSON, `owner` the file group it belongs to.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpisodeNode {
    pub id: String,
    pub owner: String,
    pub data: String,
}

/// One live edge of an episode chunk; identified by `(from, to, relation, key)`.
/// The source columns anchor it to the file it was derived from.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpisodeEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub key: String,
    pub owner: String,
    pub data: String,
    pub source_file: String,
    pub source_location: String,
    pub derivation: String,
}

/// One chunk of an episode: whole sets of nodes and edges, never a
/// row-at-a-time stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpisodeDelta {
    pub nodes: Vec<EpisodeNode>,
    pub edges: Vec<EpisodeEdge>,
}

/// A receiver-resolution leftover of an episode; `call` is canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnresolvedCall {
    pub caller: String,
    pub callee: String,
    pub call: String,
}

/// What recording an episode stores. Chunks carry only the owners in
/// `dirty_owners`: the commit closes every live row of those owners that no
/// chunk carried again, and leaves other owners' rows open.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NewEpisode {
    pub repository: String,
    pub episode: String,
    pub created_at: String,
    pub created_us: i64,
    pub node_count: usize,
    pub edge_count: usize,
    pub directed: bool,
    pub multigraph: bool,
    pub attributes: String,
    pub dirty_owners: Vec<String>,
    pub unresolved_calls: Vec<UnresolvedCall>,
}

/// An edge a commit closed; `data` is its attributes as canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClosedEdge {
    pub id: i64,
    pub from: String,
    pub to: String,
    pub relation: String,
    pub data: String,
}

/// What a committed episode changed against the live rows of its owners.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecordReport {
    pub inserted_nodes: Vec<String>,
    pub closed_nodes: Vec<String>,
    pub closed_edges: Vec<ClosedEdge>,
}

/// An episode's stored row.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpisodeRow {
    pub repository: String,
    pub episode: String,
    pub sequence: i64,
    pub created_at: String,
    pub node_count: u64,
    pub edge_count: u64,
    pub directed: bool,
    pub multigraph: bool,
    pub attributes: String,
    pub parent: Option<String>,
}

/// A node as an episode stored it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredNode {
    pub id: String,
    pub data: String,
}

/// An edge as an episode stored it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredEdge {
    pub from: String,
    pub to: String,
    pub key: String,
    pub data: String,
}

/// One label put on an episode (a commit sha, a release, a review).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpisodeLabel {
    pub name: String,
    pub episode: String,
    pub created_at: String,
}

/// The identity of a stored edge.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EdgeRef {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub key: String,
}

/// A cardinality-one relation whose target moved: the subject, the old and
/// the new target and the rows of the two edges.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Contradiction {
    pub relation: String,
    pub subject: String,
    pub old_target: String,
    pub new_target: String,
    pub old_edge: i64,
    pub new_edge: i64,
}

/// A contradiction as stored.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContradictionRow {
    pub id: i64,
    pub episode: String,
    pub relation: String,
    pub subject: String,
    pub old_target: String,
    pub new_target: String,
    pub old_edge: i64,
    pub new_edge: i64,
    pub recorded_at: String,
}

/// A recording in progress: `append` stores chunk by chunk, `commit` closes
/// the episode atomically, `abort` drops it. The states are encoded in the
/// type: only an open writer appends, and only by consuming itself can it
/// settle, so a settled writer cannot be written to again.
pub trait EpisodeWriter {
    /// Store one chunk of the episode.
    fn append(&mut self, delta: EpisodeDelta) -> StoreResult<()>;
    /// Close the episode: rows of the dirty owners that no chunk carried
    /// again are closed. `precondition` asserts what the episode builds on.
    fn commit(self: Box<Self>, precondition: Precondition) -> StoreResult<RecordReport>;
    /// Drop the recording, removing what `append` stored.
    fn abort(self: Box<Self>) -> StoreResult<()>;
}

/// Graph episodes of a repository.
pub trait EpisodeStore {
    /// Open a recording; the returned writer takes the chunks.
    fn record(
        &self,
        scope: &Scope,
        episode: &NewEpisode,
    ) -> StoreResult<Box<dyn EpisodeWriter + '_>>;
    /// One episode by id.
    fn episode(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
    ) -> StoreResult<Option<EpisodeRow>>;
    /// The id of the most recently recorded episode.
    fn latest(&self, scope: &Scope, repository: &str) -> StoreResult<Option<String>>;
    /// Episodes of a repository, oldest first.
    fn episodes(
        &self,
        scope: &Scope,
        repository: &str,
        page: &Page,
        budget: Budget,
    ) -> StoreResult<Listing<EpisodeRow>>;
    /// The nodes live at `episode`, a page by stored order.
    fn nodes(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
        page: &Page,
    ) -> StoreResult<Listing<StoredNode>>;
    /// The edges live at `episode`, a page by stored order.
    fn edges(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
        page: &Page,
    ) -> StoreResult<Listing<StoredEdge>>;
    /// The receiver-resolution leftovers (canonical JSON) stored for `episode`.
    fn unresolved_calls(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
    ) -> StoreResult<Vec<String>>;
    /// Put a label on an episode, moving it if it exists.
    fn label(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
        name: &str,
        created_at: &str,
    ) -> StoreResult<()>;
    /// Labels of a repository's episodes, by name.
    fn labels(&self, scope: &Scope, repository: &str) -> StoreResult<Vec<EpisodeLabel>>;
    /// The episode a label names.
    fn label_target(
        &self,
        scope: &Scope,
        repository: &str,
        name: &str,
    ) -> StoreResult<Option<String>>;
    /// The episode a verified Git commit was recorded as.
    fn commit_episode(
        &self,
        scope: &Scope,
        repository: &str,
        oid: &str,
    ) -> StoreResult<Option<String>>;
    /// The row ids of the live edges, aligned with `edges`.
    fn live_edge_ids(
        &self,
        scope: &Scope,
        repository: &str,
        edges: &[EdgeRef],
    ) -> StoreResult<Vec<Option<i64>>>;
    /// The stable id of the latest stored version of each node, aligned with `nodes`.
    fn stable_ids(
        &self,
        scope: &Scope,
        repository: &str,
        nodes: &[String],
    ) -> StoreResult<Vec<Option<String>>>;
    /// Record the contradictions an episode introduced.
    fn record_contradictions(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
        recorded_at: &str,
        contradictions: &[Contradiction],
    ) -> StoreResult<()>;
    /// Contradictions recorded for `episode`, or for every episode.
    fn contradictions(
        &self,
        scope: &Scope,
        repository: &str,
        episode: Option<&str>,
    ) -> StoreResult<Vec<ContradictionRow>>;
    /// The manifests (canonical JSON, path to entry) of the repository's retained
    /// sync snapshots, newest first.
    fn snapshot_manifests(&self, scope: &Scope, repository: &str) -> StoreResult<Vec<String>>;
}
