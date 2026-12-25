//! The model-call ledger: reserve budget before a call, settle it with the
//! outcome. A reservation expires, so a crashed worker cannot leave a stuck
//! budget. Every write of a leased job's calls carries the job's lease token.

use crate::{Precondition, StoreResult};

/// The lifecycle state of a reserved model call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    Started,
    Finished,
    Failed,
    UnknownUsage,
}

impl ReservationState {
    /// The stored label of the state.
    pub fn as_str(self) -> &'static str {
        match self {
            ReservationState::Started => "started",
            ReservationState::Finished => "finished",
            ReservationState::Failed => "failed",
            ReservationState::UnknownUsage => "unknown_usage",
        }
    }

    /// The state of a stored label, or `None` for a label this build does not know.
    pub fn of(label: &str) -> Option<Self> {
        match label {
            "started" => Some(ReservationState::Started),
            "finished" => Some(ReservationState::Finished),
            "failed" => Some(ReservationState::Failed),
            "unknown_usage" => Some(ReservationState::UnknownUsage),
            _ => None,
        }
    }
}

/// The budget a job was queued with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallLimits {
    pub max_calls: u64,
    pub max_input: u64,
    pub max_output: u64,
}

/// One call to reserve: its request hash, the provider and model it goes to,
/// the tokens it holds, and the input tokens its record shows until settled.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallReservation {
    pub id: String,
    pub request_hash: String,
    pub provider: String,
    pub model: String,
    pub input_reserved: u64,
    pub output_reserved: u64,
    pub recorded_input: u64,
}

/// The reply cache entry a reservation tries first: a hit records a free,
/// cached call instead of reserving.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplyKey {
    pub repository: String,
    pub source_state: String,
}

/// A batch of calls reserved as one step against a job's budget. The step
/// fits when the job's calls so far plus `calls` plus `spare_calls` stay
/// within `limits.max_calls` and its input tokens so far plus the calls'
/// within `limits.max_input`. With `output_floor`, the single call's output
/// reservation is cut to what `limits.max_output` leaves and must stay at or
/// above the floor.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReserveRequest {
    pub limits: CallLimits,
    pub spare_calls: u64,
    pub output_floor: Option<u64>,
    pub cache: Option<ReplyKey>,
    pub calls: Vec<CallReservation>,
}

/// What a reservation step came to.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Reserved {
    Cached(String),
    Granted { output_limit: u64 },
}

/// How a reserved call ended. A field left `None` keeps the call's recorded value.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Settlement {
    Finished {
        input_tokens: u64,
        output_tokens: Option<u64>,
        elapsed_ms: u64,
        model: Option<String>,
        usage_reported: bool,
    },
    Failed {
        input: u64,
        output: u64,
        error: String,
        elapsed_ms: Option<u64>,
        model: Option<String>,
    },
    UnknownUsage {
        error: String,
        elapsed_ms: Option<u64>,
        model: Option<String>,
    },
}

/// Reserved totals of one job's calls so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReservedTotals {
    pub calls: u64,
    pub input: u64,
    pub output: u64,
}

/// One recorded model call of a job.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModelCall {
    pub id: String,
    pub job_id: String,
    pub request_hash: String,
    pub state: ReservationState,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub model: Option<String>,
    pub error: Option<String>,
    pub created_at: String,
    pub finished_at: Option<String>,
}

/// Aggregate model usage over a window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsageTotals {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// The model-call ledger and reply cache.
pub trait ModelLedger {
    /// Reserve budget for a batch of calls of a leased job, extending its
    /// lease; `precondition` carries the job's lease token. Over budget
    /// answers [`crate::StoreError::Exhausted`].
    fn reserve(
        &self,
        job: &str,
        precondition: Precondition,
        request: &ReserveRequest,
    ) -> StoreResult<Reserved>;
    /// Settle reservations with their calls' outcomes, in one step.
    fn settle(&self, outcomes: &[(String, Settlement)]) -> StoreResult<()>;
    /// Reserved totals of one job's calls so far.
    fn reserved_totals(&self, job: &str) -> StoreResult<ReservedTotals>;
    /// Cache a call's reply under the leased job's namespace, keeping the
    /// newest 500 replies per repository and namespace.
    fn cache_reply(
        &self,
        job: &str,
        precondition: Precondition,
        repository: &str,
        request_hash: &str,
        source_state: &str,
        reply: &str,
    ) -> StoreResult<()>;
}

#[cfg(test)]
mod tests {
    use super::ReservationState;

    #[test]
    fn reservation_state_labels_round_trip() {
        for state in [
            ReservationState::Started,
            ReservationState::Finished,
            ReservationState::Failed,
            ReservationState::UnknownUsage,
        ] {
            assert_eq!(ReservationState::of(state.as_str()), Some(state));
        }
        assert_eq!(ReservationState::of("settled"), None);
    }
}
