//! Connectors: external document sources staged per scan and swapped in
//! atomically by `activate`, one generation at a time.

use crate::{Budget, Listing, Page, Precondition, Scope, StoreResult};

/// One registered connector; `config` is the kind's configuration as
/// canonical JSON (its shape is the connector kind's, opaque to the store).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Connector {
    pub id: String,
    pub repository: String,
    pub name: String,
    pub kind: String,
    pub state: String,
    pub generation: u64,
    pub config: String,
    pub created_at: String,
}

/// What `add` registers.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NewConnector {
    pub repository: String,
    pub name: String,
    pub kind: String,
    pub config: String,
    pub credential: Option<String>,
}

/// One document staged by a scan; `metadata` and `acl` are canonical JSON
/// (the ACL lists the credentials and provider principals that may read it).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedDocument {
    pub id: String,
    pub sha256: String,
    pub title: Option<String>,
    pub text: String,
    pub metadata: String,
    pub acl: String,
}

/// What `activate` swapped in.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ActivateReport {
    pub generation: u64,
    pub changed: usize,
    pub removed: usize,
}

/// One externally provided document for `import_documents`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportedDocument {
    pub id: String,
    pub title: Option<String>,
    pub text: String,
    pub metadata: String,
    pub acl: String,
}

/// What an import stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped: usize,
}

/// One stored version of a document.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DocumentVersion {
    pub document: String,
    pub version: u64,
    pub sha256: String,
    pub title: Option<String>,
    pub content: String,
    pub created_at: String,
}

/// Who may read one document: credentials by id, provider principals by
/// external id.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SharingRule {
    pub document: String,
    pub credentials: Vec<String>,
    pub principals: Vec<String>,
}

/// A repository's connectors and their documents.
pub trait ConnectorStore {
    /// Register a connector on a repository.
    fn add(&self, scope: &Scope, connector: &NewConnector) -> StoreResult<Connector>;
    /// Connectors of a repository.
    fn list(
        &self,
        scope: &Scope,
        repository: &str,
        page: &Page,
        budget: Budget,
    ) -> StoreResult<Listing<Connector>>;
    /// One connector by id.
    fn get(&self, scope: &Scope, connector: &str) -> StoreResult<Option<Connector>>;
    /// Open a scan a sync stages documents into; returns the scan id.
    fn begin_scan(&self, scope: &Scope, connector: &str) -> StoreResult<String>;
    /// Stage one batch of scanned documents; returns how many were staged.
    fn stage(
        &self,
        scope: &Scope,
        connector: &str,
        scan: &str,
        documents: &[StagedDocument],
    ) -> StoreResult<usize>;
    /// Swap the scan's staged documents in as the connector's next
    /// generation; also marks changed documents stale and records their
    /// source permissions. `precondition` is `ExpectRevision` of the current
    /// generation, so a sync that finished first wins.
    fn activate(
        &self,
        scope: &Scope,
        connector: &str,
        scan: &str,
        full: bool,
        precondition: Precondition,
    ) -> StoreResult<ActivateReport>;
    /// Import externally provided documents in one call.
    fn import_documents(
        &self,
        scope: &Scope,
        connector: &str,
        documents: &[ImportedDocument],
    ) -> StoreResult<ImportReport>;
    /// Stored versions of one document, oldest first.
    fn versions(
        &self,
        scope: &Scope,
        connector: &str,
        document: &str,
        page: &Page,
        budget: Budget,
    ) -> StoreResult<Listing<DocumentVersion>>;
    /// Who may read the connector's documents.
    fn sharing(&self, scope: &Scope, connector: &str) -> StoreResult<Vec<SharingRule>>;
}
