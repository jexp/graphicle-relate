//! The dependency graph of derived artifacts and their staleness markers.

use crate::StoreResult;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FILE: &str = "file";
pub const CHUNK: &str = "chunk";
pub const EMBEDDING: &str = "embedding";
pub const GRAPH_NODE: &str = "graph_node";
pub const GRAPH_EDGE: &str = "graph_edge";
pub const COMMUNITY: &str = "community";
pub const SUMMARY: &str = "summary";
pub const REPORT: &str = "report";
pub const DOCUMENT: &str = "document";
pub const MEMORY: &str = "memory";
pub const ANSWER: &str = "answer";
pub const PRINCIPAL: &str = "principal";
pub const SOURCE: &str = "source";
pub const ANCHOR: &str = "anchor";
/// A source whose last dependency walk stopped at the walk limit: some of its
/// dependents may be outdated without a marker of their own.
pub const INCOMPLETE: &str = "invalidation_incomplete";

/// Upper bound on the artifacts one invalidation walk marks.
pub const WALK_LIMIT: usize = 100_000;

/// An artifact as `(kind, id)`.
pub type Artifact<'a> = (&'a str, &'a str);

/// The id of an [`INCOMPLETE`] marker: a file's own id, else `<kind>:<id>`.
pub fn incomplete_id(kind: &str, id: &str) -> String {
    if kind == FILE {
        id.to_string()
    } else {
        format!("{kind}:{id}")
    }
}

/// The composite id of a repository-scoped file artifact.
pub fn file_id(repository: &str, path: &str) -> String {
    format!("{repository}:{path}")
}

/// The composite id of a repository-scoped graph node.
pub fn node_id(repository: &str, node: &str) -> String {
    format!("{repository}:{node}")
}

/// The composite id of one anchored chunk ([`ANCHOR`]).
pub fn anchor_id(repository: &str, chunk: &str) -> String {
    format!("{repository}:{chunk}")
}

/// The composite id of a repository-scoped chunk.
pub fn chunk_id(repository: &str, path: &str, line: i64) -> String {
    format!("{repository}:{path}:{line}")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Freshness {
    pub stale_count: u64,
    pub by_kind: BTreeMap<String, u64>,
    pub oldest_since: Option<String>,
}

impl Freshness {
    pub fn is_fresh(&self) -> bool {
        self.stale_count == 0
    }
}

/// The persisted node set of a freshly recorded episode, as the dependency
/// index needs it: the nodes the episode inserted as `(node_id, relpath)`,
/// the node ids it closed, and whether any live node was carried over.
#[derive(Clone, Copy, Debug)]
pub struct GraphNodeDiff<'a> {
    pub inserted: &'a [(&'a str, Option<&'a str>)],
    pub closed: &'a [&'a str],
    pub unchanged_live: bool,
}

/// Dependency edges between derived artifacts and the staleness markers an
/// invalidation walk leaves on them. Every method is scoped to one workspace.
pub trait DependencyGraph {
    /// Record that `dependent` was derived from each of `sources`; idempotent.
    fn record_dependencies(
        &self,
        workspace: &str,
        dependent: Artifact<'_>,
        sources: &[Artifact<'_>],
    ) -> StoreResult<()>;
    /// Replace every edge recorded for `dependent` with edges to `sources`.
    fn replace_dependencies(
        &self,
        workspace: &str,
        dependent: Artifact<'_>,
        sources: &[Artifact<'_>],
    ) -> StoreResult<()>;
    /// Remove every edge recorded for `dependent`.
    fn forget_dependent(&self, workspace: &str, dependent: Artifact<'_>) -> StoreResult<()>;
    /// Mark one artifact stale without walking its dependents.
    fn mark_stale(&self, workspace: &str, artifact: Artifact<'_>, reason: &str) -> StoreResult<()>;
    /// Mark everything that transitively depends on any of `sources` stale
    /// (the sources themselves are not marked); returns the artifacts marked,
    /// without duplicates.
    fn invalidate_sources(
        &self,
        workspace: &str,
        sources: &[Artifact<'_>],
        reason: &str,
    ) -> StoreResult<Vec<(String, String)>>;
    fn is_stale(&self, workspace: &str, artifact: Artifact<'_>) -> StoreResult<bool>;
    /// Clear one stale marker; whether one was there.
    fn clear_stale(&self, workspace: &str, artifact: Artifact<'_>) -> StoreResult<bool>;
    /// Clear every marker of `kind` whose id starts with `prefix`; how many.
    fn clear_stale_prefix(&self, workspace: &str, kind: &str, prefix: &str) -> StoreResult<usize>;
    /// The workspace-wide staleness summary.
    fn freshness(&self, workspace: &str) -> StoreResult<Freshness>;
    /// Staleness of one repository's artifacts plus the shared ones visible
    /// to `namespace` (its memories, memory embeddings, answers, credentials).
    fn repository_freshness(
        &self,
        workspace: &str,
        repository: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Freshness>;
    /// The workspace that owns `repository`; empty when it is unknown.
    fn workspace_of(&self, repository: &str) -> StoreResult<String>;
    /// Record `graph_node -> file` edges for every live node of a freshly
    /// persisted episode and clear their markers; how many were recorded.
    fn record_graph_episode(&self, workspace: &str, repository: &str) -> StoreResult<usize>;
    /// Incremental form of [`Self::record_graph_episode`] for an episode diff.
    fn record_graph_nodes(
        &self,
        workspace: &str,
        repository: &str,
        diff: GraphNodeDiff<'_>,
    ) -> StoreResult<usize>;
    /// Record `chunk -> file` edges for the chunks of one committed file and
    /// clear their markers; a chunk only an earlier version of the file had
    /// leaves neither behind, and a removed file (empty `sha256`) has no
    /// chunks. How many chunks.
    fn record_file_chunks(
        &self,
        workspace: &str,
        repository: &str,
        path: &str,
        sha256: &str,
    ) -> StoreResult<usize>;
    /// Batched form of [`Self::record_file_chunks`] for many committed
    /// `(path, sha256)` pairs of one repository; how many chunks.
    fn record_repository_file_chunks(
        &self,
        workspace: &str,
        repository: &str,
        files: &[(&str, &str)],
    ) -> StoreResult<usize>;
    /// Clear the markers of many artifacts of one `kind`; how many.
    fn clear_stale_many(&self, workspace: &str, kind: &str, ids: &[&str]) -> StoreResult<usize>;
    /// Remove every edge recorded for many dependents of one kind; how many.
    fn forget_dependents_many(
        &self,
        workspace: &str,
        dependent_kind: &str,
        dependent_ids: &[&str],
    ) -> StoreResult<usize>;
    /// Invalidate everything derived from many changed or removed files of one
    /// repository, walking only those with recorded dependents; the artifacts
    /// marked, without duplicates.
    fn files_changed(
        &self,
        workspace: &str,
        repository: &str,
        paths: &[&str],
        reason: &str,
    ) -> StoreResult<Vec<(String, String)>>;
    /// Whether any marker of `kind` has an id starting with `prefix`.
    fn has_stale_prefix(&self, workspace: &str, kind: &str, prefix: &str) -> StoreResult<bool>;
}
