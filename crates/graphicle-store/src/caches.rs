//! The passage-embedding cache: vectors keyed by key space and the SHA-256
//! of the embedded text, in a file of their own.

use crate::StoreResult;

/// The embedding cache of one store file.
pub trait EmbeddingCache {
    /// Prepare the cache for use: its table, and a store that waits for
    /// concurrent writers.
    fn open_cache(&self) -> StoreResult<()>;
    /// The cached vectors of `text_sha256` in `space`, in order; a malformed
    /// entry is a miss.
    fn vectors(&self, space: &str, text_sha256: &[String]) -> StoreResult<Vec<Option<Vec<f64>>>>;
    /// Record vectors under their text digests; an existing entry is kept,
    /// and an empty or non-finite vector is skipped.
    fn put_vectors(&self, space: &str, entries: &[(String, Vec<f64>)]) -> StoreResult<()>;
    /// Delete every entry whose key space ends in `suffix`; how many.
    fn forget_spaces_ending(&self, suffix: &str) -> StoreResult<usize>;
    /// Delete the entries of these text digests under every key space; how many.
    fn forget_texts(&self, texts: &std::collections::BTreeSet<String>) -> StoreResult<usize>;
}

/// One stored passage vector of a project.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredVector {
    pub identity: String,
    pub source_sha: String,
    pub memory_namespace: Option<String>,
    pub dimensions: u64,
    pub vector: Vec<f64>,
}

/// The memory rows a vector publication is fenced on.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PublishState {
    /// `(id, revision, state)` of every memory of the namespace.
    pub memories: Vec<(String, i64, String)>,
    /// `(id, namespace, revision)` of every reviewed private memory.
    pub private_reviewed: Vec<(String, String, i64)>,
    /// `(claim, subject, object)` of every entity link of the namespace.
    pub links: Vec<(String, String, String)>,
}

/// Stored passage vectors and external vector-backend settings of a project.
pub trait VectorIndex {
    /// The memory rows of `namespace` a publication must see unchanged.
    fn publish_state(&self, repository: &str, namespace: Option<&str>) -> StoreResult<PublishState>;
    /// The JSON settings of the project's backend of `kind`, if configured.
    fn backend_config(&self, repository: &str, kind: &str) -> StoreResult<Option<String>>;
    /// Set the project's backend settings of `kind`.
    fn set_backend_config(&self, repository: &str, kind: &str, config: &str) -> StoreResult<()>;
    /// The settings of every backend of `kind` that belongs to a workspace other
    /// than `workspace`.
    fn foreign_backend_configs(&self, workspace: &str, kind: &str) -> StoreResult<Vec<String>>;
    /// The project's vectors of `model_key`, ordered by identity, that may be
    /// published: those whose `(identity, source_sha)` is in `current`, and
    /// the vectors of reviewed namespaced memory passages.
    fn publishable_vectors(
        &self,
        repository: &str,
        model_key: &str,
        current: &[(String, String)],
    ) -> StoreResult<Vec<StoredVector>>;
    /// The `(identity, source_sha)` of every vector of `model_key` a writer of `namespace` may reuse.
    fn stored_identities(
        &self,
        repository: &str,
        model_key: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<(String, String)>>;
    /// Insert or replace passage vectors, each under its own scope; how many rows were written.
    fn put_passage_vectors(
        &self,
        repository: &str,
        model_key: &str,
        vectors: &[StoredVector],
    ) -> StoreResult<usize>;
}

/// The query-vector cache of a project: a model's embedded questions by request hash.
pub trait QueryCache {
    /// The stored results of `hashes`, in the same order; `None` for a miss.
    fn cached_queries(
        &self,
        repository: &str,
        hashes: &[String],
        namespace: Option<&str>,
    ) -> StoreResult<Vec<Option<String>>>;
    /// Record a cached (zero-token) model call of `job` for every hash of `hits`.
    fn record_query_hits(
        &self,
        job: &str,
        repository: &str,
        provider: &str,
        model: &str,
        hits: &[String],
    ) -> StoreResult<()>;
    /// Store query results under their `(hash, result)` entries, trimmed to the scope's newest 500.
    fn cache_queries(
        &self,
        repository: &str,
        entries: &[(String, String)],
        namespace: Option<&str>,
    ) -> StoreResult<()>;
}
