//! Reads that answer project questions from a stored snapshot, and the
//! writes that attach converted documents to it.

use crate::StoreResult;
use crate::caches::StoredVector;
use serde::{Deserialize, Serialize};

/// A document converted to text, with the original it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvertedHead {
    pub path: String,
    pub original_sha: String,
    pub source_sha: String,
    pub parser: String,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryHead {
    pub path: String,
    pub text_sha256: String,
    pub original_sha256: String,
    pub parser: String,
}

#[derive(Clone, Copy, Debug)]
pub struct OriginalDocument<'a> {
    pub path: &'a str,
    pub original_sha256: &'a str,
    pub parser: &'a str,
    pub text_sha256: &'a str,
    pub bytes: &'a [u8],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSnapshot {
    pub manifest: String,
    pub created_at: String,
}

pub trait ProjectSources {
    fn head_count(&self, repository: &str) -> StoreResult<u64>;
    /// The stored analysis (JSON text) of each current head, by path.
    fn head_analyses(&self, repository: &str) -> StoreResult<Vec<(String, String)>>;
    /// The heads that hold converted text, with their original and text.
    fn converted_heads(&self, repository: &str) -> StoreResult<Vec<ConvertedHead>>;
    /// The paths of the heads that hold converted text, ordered.
    fn converted_paths(&self, repository: &str) -> StoreResult<Vec<String>>;
    /// The project's vectors of `model_key` a reader of `namespace` may use:
    /// its own memory passages and every source passage.
    fn passage_vectors(
        &self,
        repository: &str,
        model_key: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<StoredVector>>;
    /// Whether an active connector observes automatically.
    fn observes(&self, repository: &str) -> StoreResult<bool>;
    fn saved_snapshot(
        &self,
        repository: &str,
        snapshot: &str,
    ) -> StoreResult<Option<SavedSnapshot>>;
    /// Replace the project's binary heads.
    fn replace_binary_heads(&self, repository: &str, heads: &[BinaryHead]) -> StoreResult<()>;
    /// Keep `documents` as originals (an existing one stays) and return the
    /// bytes the project's originals now hold.
    fn retain_originals(
        &self,
        repository: &str,
        documents: &[OriginalDocument<'_>],
        stamp: &str,
    ) -> StoreResult<u64>;
}
