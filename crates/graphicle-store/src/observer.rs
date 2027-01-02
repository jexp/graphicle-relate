//! Observer notes: model-written, dated observations of one source unit each.

use crate::StoreResult;

/// The dependency-index kind of an observer note artifact.
pub const NOTE: &str = "observer_note";

/// The notes of one source unit; `notes` is the note list as canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObserverNotes {
    pub source_id: String,
    pub source_sha256: String,
    pub source_version: String,
    pub step_key: String,
    pub source_order: String,
    pub session_date: Option<String>,
    pub notes: String,
}

/// Which source content and step a unit's notes were written for.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObservedStep {
    pub source_id: String,
    pub source_sha256: String,
    pub step_key: String,
}

/// What an observer step writes for one source unit.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NewObserverNotes {
    pub repository: String,
    pub source_id: String,
    pub source_sha256: String,
    pub source_version: String,
    pub step_key: String,
    pub model_key: String,
    pub principal_hash: String,
    pub job_id: String,
    pub source_order: String,
    pub session_date: Option<String>,
    pub notes: String,
    pub dropped: i64,
    pub created_at: String,
}

/// The observer notes and reflections of a store.
pub trait ObserverStore {
    /// Every source unit's notes of the repository, in source order.
    fn notes(&self, repository: &str) -> StoreResult<Vec<ObserverNotes>>;
    /// The source content and step key of every source unit that has notes.
    fn steps(&self, repository: &str) -> StoreResult<Vec<ObservedStep>>;
    /// Insert or replace the notes of one source unit.
    fn upsert(&self, notes: &NewObserverNotes) -> StoreResult<()>;
    /// Re-label the notes held for exactly this version of a source with a new step key and
    /// time; returns the notes changed.
    fn restep(
        &self,
        repository: &str,
        source_id: &str,
        source_sha256: &str,
        source_version: &str,
        step_key: &str,
        at: &str,
    ) -> StoreResult<usize>;
    /// Delete a source's notes and any reflection built from it; returns the notes removed.
    fn forget_source(&self, repository: &str, source: &str) -> StoreResult<usize>;
    /// Delete the notes of many sources of one repository, and the reflection when it
    /// consumed any of them; returns the notes removed.
    fn forget_sources(&self, repository: &str, sources: &[String]) -> StoreResult<usize>;
    /// Delete a document's notes in every repository and the reflections built from it;
    /// returns the repositories that held notes.
    fn forget_document(&self, document: &str) -> StoreResult<Vec<String>>;
}
