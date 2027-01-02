//! Captured agent sessions: the capture connectors, their stored turns and
//! the redaction pass that rewrites turns stored by earlier rules.

use crate::StoreResult;

/// Which store of captured turns a redaction statement reads or writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureTable {
    Documents,
    Stage,
}

/// A repository's capture connector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureConnector {
    pub id: String,
    pub state: String,
}

/// One capture connector and the repository that owns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureConnectorRef {
    pub id: String,
    pub repository: String,
}

/// A stored turn's current text and metadata (canonical JSON).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnText {
    pub content: String,
    pub metadata: String,
}

/// A turn copy staged by an import that never finished.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedTurn {
    pub scan: String,
    pub id: String,
    pub content: String,
    pub metadata: String,
}

/// One stored version of a turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnVersion {
    pub sha256: String,
    pub content: String,
    pub metadata: String,
    pub created_at: String,
}

/// Captured agent sessions and their redaction.
pub trait CaptureStore {
    /// The repository's capture connector named `name`, if any.
    fn capture_connector(
        &self,
        repository: &str,
        name: &str,
    ) -> StoreResult<Option<CaptureConnector>>;
    /// Every capture connector named `name`, by id.
    fn capture_connectors(&self, name: &str) -> StoreResult<Vec<CaptureConnectorRef>>;
    /// Take the write lock on the capture connectors named `name` before
    /// reading them, so a concurrent open waits instead of failing.
    fn lock_capture_connectors(&self, name: &str) -> StoreResult<()>;
    /// Register the repository's capture connector (a `jsonl` connector
    /// without a credential).
    fn add_capture_connector(
        &self,
        id: &str,
        repository: &str,
        name: &str,
        config: &str,
        at: &str,
    ) -> StoreResult<()>;
    /// `(id, sha256)` of the connector's documents whose id starts with
    /// `prefix`, by id.
    fn documents_under(&self, connector: &str, prefix: &str)
    -> StoreResult<Vec<(String, String)>>;

    /// Whether the connector holds a captured turn stored before
    /// `rules_pattern`'s redaction rules.
    fn has_unredacted_turn(
        &self,
        table: CaptureTable,
        connector: &str,
        rules_pattern: &str,
    ) -> StoreResult<bool>;
    /// Ids of the connector's turns stored before `rules_pattern`'s rules.
    fn unredacted_documents(
        &self,
        connector: &str,
        rules_pattern: &str,
    ) -> StoreResult<Vec<String>>;
    /// One stored turn's text and metadata.
    fn turn_text(&self, connector: &str, id: &str) -> StoreResult<Option<TurnText>>;
    /// Replace a stored turn's text and metadata under new rules.
    fn rewrite_turn(
        &self,
        connector: &str,
        id: &str,
        content: &str,
        sha256: &str,
        metadata: &str,
    ) -> StoreResult<()>;
    /// The connector's staged copies stored before `rules_pattern`'s rules.
    fn unredacted_staged(
        &self,
        connector: &str,
        rules_pattern: &str,
    ) -> StoreResult<Vec<StagedTurn>>;
    /// Replace a staged copy's text and metadata under new rules.
    fn rewrite_staged_turn(
        &self,
        connector: &str,
        scan: &str,
        id: &str,
        content: &str,
        sha256: &str,
        metadata: &str,
    ) -> StoreResult<()>;
    /// Every stored version of a turn, oldest first.
    fn turn_versions(&self, connector: &str, document: &str)
    -> StoreResult<Vec<TurnVersion>>;
    /// Whether the turn has a stored version of `sha256`.
    fn turn_version_exists(
        &self,
        connector: &str,
        document: &str,
        sha256: &str,
    ) -> StoreResult<bool>;
    /// Drop the turn's stored version of `sha256`.
    fn drop_turn_version(&self, connector: &str, document: &str, sha256: &str)
    -> StoreResult<()>;
    /// Replace one stored version's text and metadata under new rules.
    fn rewrite_turn_version(
        &self,
        connector: &str,
        document: &str,
        old_sha256: &str,
        sha256: &str,
        content: &str,
        metadata: &str,
    ) -> StoreResult<()>;
    /// Drop the repository's model cache: a rewritten turn invalidates what
    /// was derived from its old text.
    fn forget_model_cache(&self, repository: &str) -> StoreResult<()>;
}
