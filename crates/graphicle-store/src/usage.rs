//! Usage metering: requests counted against a workspace's monthly budget,
//! counters of what Graphicle served, and the reports over both.

use crate::StoreResult;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

/// The session label of an MCP session id this server did not sign.
pub const UNVERIFIED_SESSION: &str = "mcp:unverified";
/// Most session labels one credential keeps a UTC day; further calls count
/// under [`OTHER_SESSIONS`].
pub const SESSIONS_PER_DAY: i64 = 200;
/// The label calls beyond [`SESSIONS_PER_DAY`] count under.
pub const OTHER_SESSIONS: &str = "other-sessions";
/// Days after which session labels fold into rows without a session.
pub const SESSION_DAYS: i64 = 90;
/// Days after which served counters are dropped.
pub const KEEP_DAYS: i64 = 760;

/// What one served-token counter counts: workspace, project, UTC day,
/// credential, session, channel and tool or operation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ServedKey {
    pub workspace: String,
    pub repository: String,
    pub day: String,
    pub credential: String,
    pub session: String,
    pub channel: String,
    pub kind: String,
}

/// Calls and tokens added to one counter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedCount {
    pub calls: u64,
    pub tokens: u64,
}

/// A counted request: the UTC day it was counted on and what is left of the
/// month's limit, when there is one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestAdmission {
    pub date: String,
    pub remaining: Option<u64>,
}

/// How a counted request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestOutcome {
    pub failed: bool,
    pub elapsed_ms: u64,
}

/// One UTC day of counted requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayUsage {
    pub day: String,
    pub requests: u64,
    pub errors: u64,
    pub elapsed_ms: u64,
}

/// Model calls and tokens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTotals {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// What the store holds of one workspace's month.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonthUsage {
    pub daily: Vec<DayUsage>,
    pub models: ModelTotals,
    pub unreported_reservations: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelTotals {
    pub channel: String,
    pub calls: u64,
    pub tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindTotals {
    pub channel: String,
    pub kind: String,
    pub calls: u64,
    pub tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialTotals {
    pub credential_id: String,
    pub label: Option<String>,
    pub role: Option<String>,
    pub revoked_at: Option<String>,
    pub calls: u64,
    pub tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTotals {
    pub session: String,
    pub credential_id: String,
    pub channels: String,
    pub first_day: String,
    pub last_day: String,
    pub calls: u64,
    pub tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectTotals {
    pub repository_id: String,
    pub name: String,
    pub calls: u64,
    pub tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayTotals {
    pub day: String,
    pub calls: u64,
    pub tokens: u64,
}

/// The served counters of a workspace over a span of UTC days, cut to their
/// largest entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedSummary {
    pub calls: u64,
    pub tokens: u64,
    pub by_channel: Vec<ChannelTotals>,
    pub by_kind: Vec<KindTotals>,
    pub by_credential: Vec<CredentialTotals>,
    pub by_session: Vec<SessionTotals>,
    pub by_project: Vec<ProjectTotals>,
    pub daily: Vec<DayTotals>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialModelUsage {
    pub credential_id: Option<String>,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderModelUsage {
    pub provider: String,
    pub model: String,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Uncached recorded model calls of a workspace, by credential and by model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelUsage {
    pub by_credential: Vec<CredentialModelUsage>,
    pub by_model: Vec<ProviderModelUsage>,
}

/// The usage store's reads and writes inside one transaction of the caller.
pub trait UsageReports {
    /// Set or, with `None`, remove the workspace's own monthly request budget.
    fn set_request_budget(&self, workspace: &str, budget: Option<u64>, at: &str)
    -> StoreResult<()>;
    /// The workspace's own monthly request budget, if it set one.
    fn request_budget(&self, workspace: &str) -> StoreResult<Option<u64>>;
    /// Daily request counts from `start` (`YYYY-MM-DD`), the month's model
    /// calls and the reservations whose usage no provider reported.
    fn month_usage(&self, workspace: &str, start: &str) -> StoreResult<MonthUsage>;
    /// Served counters from day `from` through day `to`.
    fn served_summary(&self, workspace: &str, from: &str, to: &str) -> StoreResult<ServedSummary>;
    /// Model calls from day `from` through day `to`.
    fn model_usage(&self, workspace: &str, from: &str, to: &str) -> StoreResult<ModelUsage>;
    /// The digest of the workspace's owner capability.
    fn owner_digest(&self, workspace: &str) -> StoreResult<Option<String>>;
    /// Add a batch of served counters; counts of a project deleted since are
    /// dropped, then the retention of the batch's workspaces applies.
    fn record_served(&self, batch: &[(ServedKey, ServedCount)]) -> StoreResult<()>;
}

/// The usage store's process-level operations: they open their own
/// transactions and hold counts while the store is busy.
pub trait UsageMeter: Sized {
    /// Count one request against the workspace's monthly budget, the lower
    /// of its own and `allowance`; [`crate::StoreError::Exhausted`] when it
    /// is used up. A busy store never delays the request: its count is held
    /// and written with a later one.
    fn admit_request(
        self: &Arc<Self>,
        workspace: &str,
        allowance: Option<u64>,
    ) -> StoreResult<RequestAdmission>;
    /// Record how a counted request ended.
    fn finish_request(
        self: &Arc<Self>,
        workspace: &str,
        date: &str,
        outcome: RequestOutcome,
    ) -> StoreResult<()>;
    /// Write the request counts this process holds, waiting at most `wait`
    /// for the store; `false` when it stayed busy.
    fn flush_requests(self: &Arc<Self>, wait: Duration) -> StoreResult<bool>;
    /// The requests this process holds for `workspace` on days from `start`.
    fn held_requests_since(self: &Arc<Self>, workspace: &str, start: &str) -> u64;
    /// [`UsageReports::record_served`] in a transaction of its own, waiting
    /// at most `wait` for the write lock.
    fn record_served_within(
        self: &Arc<Self>,
        batch: &[(ServedKey, ServedCount)],
        wait: Duration,
    ) -> StoreResult<()>;
}
