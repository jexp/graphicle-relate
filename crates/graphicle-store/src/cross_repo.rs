//! Cross-repository import links, per-credential repository access and the
//! project and source-object reads linking needs.

use crate::{Scope, StoreResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Whether a credential may read a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessState {
    Granted,
    Revoked,
}

/// A project of a workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRef {
    pub id: String,
    pub name: String,
}

/// A stored cross-repository edge; serialized, it is the edge's API row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRow {
    pub id: i64,
    pub workspace_id: String,
    pub source_repository_id: String,
    pub source_episode: String,
    pub source_node_id: String,
    pub source_stable_id: Option<String>,
    pub target_repository_id: String,
    pub target_episode: String,
    pub target_node_id: String,
    pub target_stable_id: Option<String>,
    pub relation: String,
    pub confidence: String,
    pub derivation: String,
    pub module_path: Option<String>,
    pub symbol: Option<String>,
    pub line: Option<i64>,
    pub version_constraint: Option<String>,
    pub exporter_version: Option<String>,
    pub version_status: Option<String>,
    pub created_at: String,
    pub valid_to_episode: Option<String>,
    pub valid_to_repository_id: Option<String>,
}

/// A stored import no exporter could be found for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedRow {
    pub source_repository_id: String,
    pub source_episode: String,
    pub source_node_id: String,
    pub source_stable_id: Option<String>,
    pub relpath: Option<String>,
    pub line: Option<i64>,
    pub module_path: String,
    pub symbol: Option<String>,
    pub package: String,
    pub reason: String,
    pub candidates: Vec<String>,
    pub version_constraint: Option<String>,
    pub exporter_version: Option<String>,
}

/// An edge to record from the importer's node to an exporter's node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeWrite {
    pub source_node_id: String,
    pub source_stable_id: Option<String>,
    pub target_node_id: String,
    pub target_stable_id: Option<String>,
    pub relation: String,
    pub confidence: String,
    pub derivation: String,
    pub module_path: String,
    pub symbol: Option<String>,
    pub line: Option<i64>,
    pub version_constraint: Option<String>,
    pub exporter_version: Option<String>,
    pub version_status: String,
}

/// An unresolved import to record for the importer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedWrite {
    pub source_node_id: String,
    pub source_stable_id: Option<String>,
    pub relpath: Option<String>,
    pub line: Option<i64>,
    pub module_path: String,
    pub symbol: Option<String>,
    pub package: String,
    pub reason: String,
    pub candidates: Vec<String>,
    pub version_constraint: Option<String>,
    pub exporter_version: Option<String>,
}

/// The edges from one importer to one exporter at their episodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExporterLinks {
    pub repository: String,
    pub episode: String,
    pub edges: Vec<EdgeWrite>,
}

/// Everything one importer's link pass found, to persist as one unit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImporterLinks {
    pub repository: String,
    pub episode: String,
    pub exporters: Vec<ExporterLinks>,
    pub unresolved: Vec<UnresolvedWrite>,
    pub exporter_episodes: BTreeMap<String, Option<String>>,
    pub inputs: String,
}

/// What persisting one importer-exporter pair changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairOutcome {
    pub exporter: String,
    pub inserted: usize,
    pub closed: usize,
    pub unchanged: bool,
}

/// A package a repository declares at an episode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRecord {
    pub ecosystem: String,
    pub name: String,
    pub version: Option<String>,
}

/// The packages of one repository episode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodePackages {
    pub repository: String,
    pub episode: String,
    pub packages: Vec<PackageRecord>,
}

/// A repository episode's export index, as canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportIndexRecord {
    pub repository: String,
    pub episode: String,
    pub format: String,
    pub index: String,
}

/// A repository that no longer takes part in linking, with the episode its
/// open links close at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowedRepository {
    pub repository: String,
    pub episode: String,
}

/// The two ends a cross-repository edge query may fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeSide {
    Source,
    Target,
}

/// Links between repositories of a workspace and the reads linking needs.
pub trait CrossRepoStore {
    /// Repositories the credential may not read: those revoked to it, and
    /// each PR scratch project whose folder project is.
    fn hidden_repositories(&self, credential: &str) -> StoreResult<BTreeSet<String>>;

    fn set_repo_access(
        &self,
        scope: &Scope,
        repository: &str,
        credential: &str,
        state: AccessState,
    ) -> StoreResult<()>;

    /// The workspace's projects in creation order.
    fn workspace_projects(&self, scope: &Scope) -> StoreResult<Vec<ProjectRef>>;

    /// Ids of the workspace's PR scratch projects.
    fn pr_scratch_projects(&self, scope: &Scope) -> StoreResult<BTreeSet<String>>;

    /// Whether an earlier build's PR scratch project still lacks its role.
    fn legacy_pr_projects_pending(&self) -> StoreResult<bool>;

    /// Give earlier builds' PR scratch projects their role; the count marked.
    fn mark_legacy_pr_projects(&self) -> StoreResult<usize>;

    /// The text of each source object by content hash; absent hashes are omitted.
    fn object_texts(
        &self,
        scope: &Scope,
        repository: &str,
        shas: &[String],
    ) -> StoreResult<BTreeMap<String, String>>;

    /// The export index stored for the repository episode in `format`.
    fn stored_export_index(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
        format: &str,
    ) -> StoreResult<Option<String>>;

    fn record_packages(&self, scope: &Scope, packages: &[EpisodePackages]) -> StoreResult<()>;

    fn store_export_indexes(&self, scope: &Scope, indexes: &[ExportIndexRecord])
    -> StoreResult<()>;

    /// Close the open links of repositories that no longer take part, and
    /// forget what their last link read.
    fn close_shadowed(&self, scope: &Scope, copies: &[ShadowedRepository]) -> StoreResult<()>;

    /// Whether the repository's last link read `inputs` and its open rows
    /// are still as many as that link left.
    fn link_unchanged(&self, scope: &Scope, repository: &str, inputs: &str) -> StoreResult<bool>;

    /// The open edges and unresolved imports of the repository as importer.
    fn open_links(
        &self,
        scope: &Scope,
        repository: &str,
    ) -> StoreResult<(Vec<EdgeRow>, Vec<UnresolvedRow>)>;

    /// Persist one importer's link pass: per exporter, close the pairs that
    /// moved and record the new edges (a pair that did not change is left
    /// alone), rewrite the unresolved imports when they went stale, and
    /// store what the pass read.
    fn replace_importer_links(
        &self,
        scope: &Scope,
        links: &ImporterLinks,
    ) -> StoreResult<Vec<PairOutcome>>;

    /// Open edges of the workspace with `repository` on `side`.
    fn open_edges(
        &self,
        scope: &Scope,
        repository: &str,
        side: EdgeSide,
    ) -> StoreResult<Vec<EdgeRow>>;

    /// Edges into `repository` at exactly the `(base, head)` target
    /// episodes, or its open ones when none are given.
    fn edges_into_at(
        &self,
        scope: &Scope,
        repository: &str,
        episodes: Option<(&str, &str)>,
    ) -> StoreResult<Vec<EdgeRow>>;

    /// Unresolved imports from other repositories that may mean `repository`:
    /// open ones, or those recorded against `head_episode` as its exporter
    /// episode; the packages it declares at that episode are returned too.
    fn unresolved_toward(
        &self,
        scope: &Scope,
        repository: &str,
        head_episode: Option<&str>,
    ) -> StoreResult<(Vec<UnresolvedRow>, Vec<String>)>;
}
