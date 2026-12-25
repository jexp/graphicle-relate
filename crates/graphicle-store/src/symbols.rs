//! The code-symbol index of a repository's head set, the moves between its
//! episodes and the quote pins that anchor memories to symbols.

use crate::StoreResult;
use std::collections::BTreeSet;

/// One live code symbol: its identity, the lines of the bytes its revision
/// hashes and the sha256 of the file in the head set the row describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolHead {
    pub stable_id: String,
    pub revision: String,
    pub relpath: String,
    pub qualified_name: String,
    pub kind: String,
    pub ordinal: usize,
    pub node_id: String,
    pub line_start: usize,
    pub line_next: Option<usize>,
    pub sha256: String,
}

/// A quote occurrence of a memory, by the file content it was quoted from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteSpan {
    pub relpath: String,
    pub sha256: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// What pinning a quote occurrence found: whether one symbol covers it, the
/// links of the symbols it touches (canonical JSON) and the episode read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinOutcome {
    pub covered: bool,
    pub symbols: String,
    pub episode: Option<String>,
}

/// A quote occurrence of a memory not yet pinned, with the outcome of the
/// same bytes pinned for another memory when there is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPin {
    pub memory: String,
    pub span: QuoteSpan,
    pub twin: Option<PinOutcome>,
}

/// The pin of one memory's quote occurrence as the staleness check reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRow {
    pub memory: String,
    pub span: QuoteSpan,
    pub pinned: bool,
    pub covered: bool,
    pub symbols: String,
}

/// A symbol link to check for a same-name symbol that shifted under it:
/// `stable_id` now names a head that is not the one with this `revision`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShiftProbe {
    pub stable_id: String,
    pub relpath: String,
    pub qualified_name: String,
    pub kind: String,
    pub revision: String,
}

/// The symbol index of a repository and the pins of its memories.
pub trait SymbolIndex {
    /// The live symbols with these `stable_id`s.
    fn heads_by_ids(
        &self,
        repository: &str,
        ids: &BTreeSet<String>,
    ) -> StoreResult<Vec<SymbolHead>>;
    /// The live symbols of these files.
    fn heads_in_files(
        &self,
        repository: &str,
        relpaths: &BTreeSet<String>,
    ) -> StoreResult<Vec<SymbolHead>>;
    /// Every live symbol of the repository.
    fn heads_of(&self, repository: &str) -> StoreResult<Vec<SymbolHead>>;
    /// `(relpath, qualified_name)` of every live symbol of the repository.
    fn symbol_names(&self, repository: &str) -> StoreResult<Vec<(String, String)>>;
    /// The head set (episode) the index describes, if any.
    fn heads_episode(&self, repository: &str) -> StoreResult<Option<String>>;
    /// Replace the symbols of `owners` (all when `None`) with `new`, record
    /// the exact moves between the old and new symbols and mark the index as
    /// describing `episode`.
    fn replace_heads(
        &self,
        repository: &str,
        episode: &str,
        new: &[SymbolHead],
        owners: Option<&BTreeSet<String>>,
    ) -> StoreResult<()>;
    /// Run `work` so that a failure leaves the symbol index as it was.
    fn in_symbol_savepoint<T, E: From<crate::StoreError>>(
        &self,
        work: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E>;
    /// The `(from, to)` exact moves out of these ids.
    fn moves_from(
        &self,
        repository: &str,
        ids: &BTreeSet<String>,
    ) -> StoreResult<Vec<(String, String)>>;
    /// The `stable_id`s of `probes` that shifted.
    fn shifted_links(
        &self,
        repository: &str,
        probes: &[ShiftProbe],
    ) -> StoreResult<BTreeSet<String>>;
    /// Queue quote occurrences of `memory` for pinning.
    fn queue_pins(&self, repository: &str, memory: &str, spans: &[QuoteSpan]) -> StoreResult<()>;
    /// The quote occurrences waiting to be pinned.
    fn pending_pins(&self, repository: &str) -> StoreResult<Vec<PendingPin>>;
    /// Pin queued occurrences; how many were pinned.
    fn pin_quotes(
        &self,
        repository: &str,
        pins: &[(String, QuoteSpan, PinOutcome)],
    ) -> StoreResult<usize>;
    /// The pins of these memories.
    fn pins_of(&self, repository: &str, memories: &BTreeSet<String>) -> StoreResult<Vec<PinRow>>;
    /// `(memory, symbols)` of the pinned quotes of these memories, in
    /// memory, file, offset order.
    fn pinned_links(
        &self,
        repository: &str,
        memories: &BTreeSet<String>,
    ) -> StoreResult<Vec<(String, String)>>;
    /// The reviewed memories of `namespace` that name any of `ids`, directly
    /// or through a pinned quote.
    fn memories_naming(
        &self,
        repository: &str,
        namespace: Option<&str>,
        ids: &BTreeSet<String>,
    ) -> StoreResult<BTreeSet<String>>;
    /// The text of the objects with these sha256s.
    fn object_contents(
        &self,
        repository: &str,
        sha256s: &BTreeSet<String>,
    ) -> StoreResult<Vec<(String, String)>>;
}

/// Facts the indexed retrieval path reads before it chooses a route.
pub trait RetrievalFacts {
    /// Whether `namespace` has any reviewed memory in the repository.
    fn has_reviewed_memory(&self, repository: &str, namespace: Option<&str>) -> StoreResult<bool>;
    /// The canonical JSON `data` of every memory of `namespace`.
    fn memory_data(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<String>>;
    /// How many files the repository's head set holds.
    fn head_file_count(&self, repository: &str) -> StoreResult<usize>;
}
