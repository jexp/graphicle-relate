//! Bitemporal graph assertions: the timeline of episodes per branch, alias
//! decisions and hyperedges, read as of a valid and a recorded time.

use crate::{Budget, Listing, Scope, StoreResult};

/// One episode asserted on a branch's timeline.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Observation {
    pub episode: String,
    pub branch: String,
    pub valid_us: i64,
    pub recorded_us: i64,
    pub origin: String,
}

/// The episode a branch showed at a valid and a recorded time.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TimelineEntry {
    pub episode: String,
    pub valid_us: i64,
    pub recorded_us: i64,
    pub origin: String,
}

/// An alias proposal turned on or off at a valid and a recorded time.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AliasEvent {
    pub proposal: String,
    pub from_node: String,
    pub to_node: String,
    pub active: bool,
    pub valid_us: i64,
    pub recorded_us: i64,
}

/// A hyperedge's latest active assertion; `members` and `attributes` are
/// canonical JSON.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HyperedgeRow {
    pub hyperedge: String,
    pub episode: String,
    pub relation: String,
    pub members: String,
    pub attributes: String,
    pub valid_us: i64,
    pub recorded_us: i64,
}

/// An episode that has no timeline assertion yet.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UntimedEpisode {
    pub repository: String,
    pub episode: String,
    pub created_at: String,
}

/// A shared alias proposal accepted before alias events were recorded.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AcceptedAlias {
    pub repository: String,
    pub proposal: String,
    pub from_node: String,
    pub to_node: String,
    pub decided_at: String,
}

/// The temporal side of a repository's graph history.
pub trait TemporalStore {
    /// Assert episodes on their branches' timelines; asserting one twice is a no-op.
    fn observe(
        &self,
        scope: &Scope,
        repository: &str,
        observations: &[Observation],
    ) -> StoreResult<()>;
    /// The latest assertion of `branch` at or before the valid and recorded time.
    fn timeline_at(
        &self,
        scope: &Scope,
        repository: &str,
        branch: &str,
        valid_us: i64,
        known_us: i64,
    ) -> StoreResult<Option<TimelineEntry>>;
    /// Record alias decisions.
    fn alias_events(
        &self,
        scope: &Scope,
        repository: &str,
        events: &[AliasEvent],
    ) -> StoreResult<()>;
    /// The `(from, to)` pairs of the aliases active at the time, by proposal id.
    fn aliases_at(
        &self,
        scope: &Scope,
        repository: &str,
        valid_us: i64,
        known_us: i64,
        budget: Budget,
    ) -> StoreResult<Listing<(String, String)>>;
    /// The hyperedges active at the time, by hyperedge id.
    fn hyperedges_at(
        &self,
        scope: &Scope,
        repository: &str,
        valid_us: i64,
        known_us: i64,
        budget: Budget,
    ) -> StoreResult<Listing<HyperedgeRow>>;
    /// Episodes recorded before timelines existed.
    fn untimed_episodes(&self) -> StoreResult<Vec<UntimedEpisode>>;
    /// Accepted shared alias proposals that have no alias event yet.
    fn unrecorded_aliases(&self) -> StoreResult<Vec<AcceptedAlias>>;
}
