//! The passage index of a project's files: segments of postings built by a
//! sync and read by a question. Posting and span blobs are opaque to the
//! backend; the runtime encodes and decodes them.

use crate::StoreResult;
use std::collections::HashMap;

/// One segment of a project's index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub segment: i64,
    pub format: i64,
    pub files: i64,
    pub passages: i64,
}

/// An indexed file's path, SHA-256 and the segment that holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedFile {
    pub path: String,
    pub sha: String,
    pub segment: i64,
}

/// An indexed file with its position in its segment and its encoded passages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRow {
    pub path: String,
    pub sha: String,
    pub segment: i64,
    pub ordinal: i64,
    pub spans: Vec<u8>,
}

/// One term's encoded postings in one segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermRow {
    pub segment: i64,
    pub term: String,
    pub postings: Vec<u8>,
}

/// A file to index: its path, SHA-256 and encoded passages; its ordinal is its
/// position in the slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewFile {
    pub path: String,
    pub sha: String,
    pub spans: Vec<u8>,
}

/// A whole segment to write: its files, its terms and how many passages it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSegment<'a> {
    pub files: &'a [NewFile],
    pub terms: &'a [(&'a str, &'a [u8])],
    pub passages: i64,
    pub created_at: &'a str,
    pub format: i64,
}

/// The passage index of a project.
pub trait PassageIndex {
    /// Create the index tables.
    fn create_passage_tables(&self) -> StoreResult<()>;
    /// Whether the store has every index table (a backup from before the index has none).
    fn has_passage_tables(&self) -> StoreResult<bool>;
    /// The project's segments, in order.
    fn passage_segments(&self, repository: &str) -> StoreResult<Vec<Segment>>;
    /// The files the index holds, without their passages.
    fn indexed_files(&self, repository: &str) -> StoreResult<Vec<IndexedFile>>;
    /// The files the index holds with their passages, in path order.
    fn passage_files(&self, repository: &str) -> StoreResult<Vec<FileRow>>;
    /// Every term's postings of every segment.
    fn passage_terms(&self, repository: &str) -> StoreResult<Vec<TermRow>>;
    /// One term's postings in each segment that holds it, as (segment, blob).
    fn passage_postings(&self, repository: &str, term: &str) -> StoreResult<Vec<(i64, Vec<u8>)>>;
    /// The postings of every one of `terms` that the index holds, in each segment.
    fn passage_postings_batch(&self, repository: &str, terms: &[&str]) -> StoreResult<Vec<TermRow>>;
    /// The stored size of the project's postings, in bytes.
    fn passage_postings_bytes(&self, repository: &str) -> StoreResult<i64>;
    /// The text of the project's objects by SHA-256; an unknown one is absent.
    fn object_texts(
        &self,
        repository: &str,
        shas: &[&str],
    ) -> StoreResult<HashMap<String, String>>;
    /// Remove the project's whole index, in each table the store has.
    fn clear_passages(&self, repository: &str) -> StoreResult<()>;
    /// Drop the entries of `paths`.
    fn drop_passage_files(&self, repository: &str, paths: &[String]) -> StoreResult<()>;
    /// Drop `segments` and their postings.
    fn drop_passage_segments(&self, repository: &str, segments: &[i64]) -> StoreResult<()>;
    /// Mark every segment of the project as built in `format`.
    fn set_passage_format(&self, repository: &str, format: i64) -> StoreResult<()>;
    /// Add a segment after the last one; answers its number.
    fn add_passage_segment(&self, repository: &str, segment: &NewSegment<'_>) -> StoreResult<i64>;
    /// Replace the whole index by one segment.
    fn replace_passages(&self, repository: &str, segment: &NewSegment<'_>) -> StoreResult<()>;
}
