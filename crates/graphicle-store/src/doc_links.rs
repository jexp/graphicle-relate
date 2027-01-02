//! Document links: the mentions of code in documents, what each document's
//! rows were computed from, the stale-mention baselines and the project
//! readings the `link` job plans against.

use crate::StoreResult;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// One stored link row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRow {
    pub repository_id: String,
    pub document_id: String,
    pub document_sha256: String,
    pub source_kind: String,
    pub byte_start: i64,
    pub byte_end: i64,
    pub mention: String,
    pub mark: String,
    pub state: String,
    pub scope: Option<String>,
    pub candidates: i64,
    pub target_repository_id: Option<String>,
    pub stable_id: Option<String>,
    pub target_relpath: Option<String>,
    pub target_sha256: Option<String>,
    pub target_start: Option<i64>,
    pub target_end: Option<i64>,
    pub target: String,
    pub rung: String,
    pub producer: String,
    pub stale: Option<String>,
    pub baseline: Option<String>,
}

/// A link row to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLink {
    pub byte_start: i64,
    pub byte_end: i64,
    pub mention: String,
    pub mark: String,
    pub state: String,
    pub scope: Option<String>,
    pub candidates: i64,
    pub target_repository_id: Option<String>,
    pub stable_id: Option<String>,
    pub target_relpath: Option<String>,
    pub target_sha256: Option<String>,
    pub target_start: Option<i64>,
    pub target_end: Option<i64>,
    pub target: String,
    pub rung: String,
    pub stale: Option<String>,
    pub baseline: Option<String>,
}

/// What a document's rows were computed from, and their counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSource {
    pub project: String,
    pub document_id: String,
    pub source_kind: String,
    pub document_sha256: String,
    pub input: String,
    pub counts: String,
    pub dependencies: String,
}

/// One stored baseline of a mention in a passage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineRow {
    pub passage: String,
    pub mention: String,
    pub target: String,
    pub recorded_at: String,
}

/// The baselines a rewrite of a document stores and drops, keyed by passage and mention.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineChanges {
    pub upserts: Vec<BaselineRow>,
    pub deletes: Vec<(String, String)>,
}

/// One document's replacement: its new rows, its baselines and the source record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentLinks {
    pub project: String,
    pub document: String,
    pub producer: String,
    pub source_kind: String,
    pub sha: String,
    pub input: String,
    pub counts: String,
    pub dependencies: String,
    pub stamp: String,
    pub links: Vec<NewLink>,
    pub baselines: BaselineChanges,
}

/// A project's sync generation and latest recorded episode sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProjectState {
    pub id: String,
    pub generation: i64,
    pub sequence: i64,
}

/// A node's label and owning file, with the episodes it was valid between.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeName {
    pub label: Option<String>,
    pub owner: String,
    pub valid_from: String,
    pub valid_to: Option<String>,
}

/// A stored node's attributes (JSON), with the episodes it was valid between.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeDefinition {
    pub attributes: String,
    pub valid_from: String,
    pub valid_to: Option<String>,
}

/// A present document of an active connector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorDocument {
    pub project: String,
    pub connector: String,
    pub id: String,
    pub sha: String,
    pub spans: Option<String>,
    pub kind: String,
    pub name: String,
}

/// A byte range `[from, to)` of the document or file named by `key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub key: String,
    pub from: i64,
    pub to: i64,
}

/// A byte range of a document at its bytes `sha`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlaggedWindow {
    pub document: String,
    pub sha: String,
    pub from: i64,
    pub to: i64,
}

/// A document whose text is wanted: `file:<path>` of its project at `sha`, or
/// `connector:<connector>:<id>`, at `sha` when there is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextRef {
    pub project: String,
    pub document: String,
    pub sha: Option<String>,
}

/// Where a document's current bytes are read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentRef {
    File { project: String, path: String },
    Connector { connector: String, id: String },
}

/// A connector's kind and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorName {
    pub kind: String,
    pub name: String,
}

/// Where a link job moves a workspace's checkpoints and rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointMove<'a> {
    pub workspace: &'a str,
    pub rules: &'a str,
    pub advance: &'a [(&'a str, Option<&'a str>)],
    pub retire: &'a [String],
    /// The names each `(project, episode)` defines, as stored.
    pub names: &'a [(String, String, Vec<u8>)],
    pub stamp: &'a str,
}

/// The stored document links.
pub trait DocLinkStore {
    /// Create the link and baseline tables.
    fn create_doc_link_tables(&self) -> StoreResult<()>;
    /// Whether a workspace's links were computed under other rules and its link job is idle.
    fn relink_pending(&self, rules: &str) -> StoreResult<bool>;
    /// Queue again the latest idle `link` job of each workspace computed under other rules.
    fn requeue_link_jobs(&self, rules: &str, stamp: &str) -> StoreResult<()>;

    /// The project's recorded episodes and their sequence numbers.
    fn episode_sequences(&self, project: &str) -> StoreResult<HashMap<String, i64>>;
    /// The project's node rows: only the live ones, or every one.
    fn node_names(&self, project: &str, live_only: bool) -> StoreResult<Vec<NodeName>>;
    /// The project's node attributes: only the live rows, or every one.
    fn node_definitions(
        &self,
        project: &str,
        live_only: bool,
    ) -> StoreResult<Vec<NodeDefinition>>;
    /// The names stored with the project's checkpoint at `episode`, when it is at that episode.
    fn checkpoint_names(&self, project: &str, episode: &str) -> StoreResult<Option<Vec<u8>>>;
    /// The node rows opened or closed by the episodes with sequence in `(after, until]`.
    fn node_names_changed(
        &self,
        project: &str,
        after: i64,
        until: i64,
    ) -> StoreResult<Vec<NodeName>>;
    /// The workspace's projects' generations and latest episodes, oldest project first.
    fn project_states(&self, workspace: &str) -> StoreResult<Vec<ProjectState>>;
    /// The workspace's project ids.
    fn workspace_projects(&self, workspace: &str) -> StoreResult<Vec<String>>;
    /// The workspace's oldest project.
    fn first_project(&self, workspace: &str) -> StoreResult<Option<String>>;
    /// Whether `project` belongs to `workspace`.
    fn project_in_workspace(&self, project: &str, workspace: &str) -> StoreResult<bool>;

    /// The episode each of the workspace's projects was last checked against.
    fn link_checkpoints(&self, workspace: &str) -> StoreResult<HashMap<String, Option<String>>>;
    /// Whether the workspace's rows were computed under `rules`.
    fn link_rules_current(&self, workspace: &str, rules: &str) -> StoreResult<bool>;
    /// What the projects' documents' rows were computed from.
    fn link_sources(&self, projects: &[String]) -> StoreResult<Vec<LinkSource>>;
    /// For each `(document, sha)`, whether its rows were computed for those bytes.
    fn link_sources_computed(
        &self,
        project: &str,
        documents: &[(String, String)],
    ) -> StoreResult<Vec<bool>>;
    /// Whether the project has a recorded source of the connector's documents.
    fn connector_source_linked(&self, project: &str, connector: &str) -> StoreResult<bool>;

    /// The present documents of the projects' active connectors except those whose
    /// provider schema is `excluded_schema`.
    fn connector_documents(
        &self,
        projects: &[String],
        excluded_schema: &str,
    ) -> StoreResult<Vec<ConnectorDocument>>;
    /// The kind and name of each of `connectors` that exists.
    fn connector_names(&self, connectors: &[String]) -> StoreResult<HashMap<String, ConnectorName>>;
    /// A connector's kind and name, when it belongs to `project`.
    fn project_connector(
        &self,
        project: &str,
        connector: &str,
    ) -> StoreResult<Option<ConnectorName>>;
    /// Whether the connector has a present document not of `excluded_schema`.
    fn connector_reads_documents(
        &self,
        connector: &str,
        excluded_schema: &str,
    ) -> StoreResult<bool>;
    /// The ids of the project's connectors of `kind` named `name`.
    fn connectors_named(
        &self,
        project: &str,
        kind: &str,
        name: &str,
    ) -> StoreResult<HashSet<String>>;
    /// The text of a project's object.
    fn object_text(&self, project: &str, sha: &str) -> StoreResult<Option<String>>;
    /// The text of documents by (project, document id); one that has none is absent.
    fn document_texts(
        &self,
        documents: &[TextRef],
    ) -> StoreResult<HashMap<(String, String), String>>;
    /// The current sha256 of each document, `None` for one that is gone.
    fn document_shas(&self, documents: &[DocumentRef]) -> StoreResult<Vec<Option<String>>>;

    /// For each window (`key` a document), the linked mentions inside it, by position.
    fn mentions_in(
        &self,
        project: &str,
        windows: &[Window],
        producers: &[String],
    ) -> StoreResult<Vec<Vec<LinkRow>>>;
    /// For each window (`key` a file path), the project's own documents' linked
    /// mentions of definitions whose window in that file overlaps it.
    fn mentions_of(
        &self,
        project: &str,
        windows: &[Window],
        producers: &[String],
    ) -> StoreResult<Vec<Vec<LinkRow>>>;
    /// For each window, the flagged mentions inside it.
    fn flagged_in(
        &self,
        project: &str,
        windows: &[FlaggedWindow],
        producer: &str,
    ) -> StoreResult<Vec<Vec<LinkRow>>>;
    /// The project's flagged mentions, by document and position.
    fn flagged_links(&self, project: &str, producer: &str) -> StoreResult<Vec<LinkRow>>;
    /// One document's rows of `producers`, by position.
    fn document_links(
        &self,
        project: &str,
        document: &str,
        producers: &[String],
    ) -> StoreResult<Vec<LinkRow>>;
    /// Linked rows of any project that name one of the definitions `stables` of `project`.
    fn links_naming(
        &self,
        project: &str,
        stables: &[String],
        producers: &[String],
    ) -> StoreResult<Vec<LinkRow>>;
    /// The project's repository files' linked rows into the project, by position.
    fn file_links_into_project(&self, project: &str, producer: &str) -> StoreResult<Vec<LinkRow>>;
    /// Every row of `producers` of the project.
    fn project_links(&self, project: &str, producers: &[String]) -> StoreResult<Vec<LinkRow>>;
    /// The baselines of each `(project, document)`.
    fn mention_baselines(
        &self,
        documents: &[(String, String)],
    ) -> StoreResult<HashMap<(String, String), Vec<BaselineRow>>>;

    /// Replace each document's rows of its producer, its baselines and its source record.
    fn replace_document_links(&self, writes: &[DocumentLinks]) -> StoreResult<()>;
    /// Make the listed documents read again by the next job.
    fn mark_documents_retry(&self, documents: &[(String, String)]) -> StoreResult<()>;
    /// Remove the listed documents' rows of `producer`, sources and baselines; answers
    /// how many source records each held, in order.
    fn remove_documents(
        &self,
        documents: &[(String, String)],
        producer: &str,
    ) -> StoreResult<Vec<usize>>;
    /// Move checkpoints and the workspace's rules.
    fn move_link_checkpoints(&self, moved: &CheckpointMove<'_>) -> StoreResult<()>;
}
