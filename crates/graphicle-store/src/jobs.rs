//! The background job queue: lease with a token, heartbeat, and
//! settle as complete or failed. Every write of a leased job carries its
//! lease token as a [`Precondition::LeaseToken`].

use crate::{Precondition, StoreResult};

/// The lifecycle state of a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Complete,
    Retry,
    Failed,
    Cancelled,
}

impl JobState {
    /// The stored label of the state.
    pub fn as_str(self) -> &'static str {
        match self {
            JobState::Queued => "queued",
            JobState::Running => "running",
            JobState::Complete => "complete",
            JobState::Retry => "retry",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
        }
    }

    /// The state of a stored label, or `None` for a label this build does not know.
    pub fn of(label: &str) -> Option<Self> {
        match label {
            "queued" => Some(JobState::Queued),
            "running" => Some(JobState::Running),
            "complete" => Some(JobState::Complete),
            "retry" => Some(JobState::Retry),
            "failed" => Some(JobState::Failed),
            "cancelled" => Some(JobState::Cancelled),
            _ => None,
        }
    }
}

/// A leased job: its payload and the lease token every later write asserts.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Job {
    pub id: String,
    pub repository: String,
    pub workspace: String,
    pub principal_hash: String,
    pub lease: String,
    pub kind: String,
    pub payload: String,
    pub attempt: u64,
}

/// Restrict `lease` to one repository and kind.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OnlyJob {
    pub repository: String,
    pub kind: String,
}

/// What a leased job's reads and writes assert about the state they build
/// on: the lease token the job holds, and for source-dependent work the
/// source state (and, when pinned, the reviewed-memory state) it was queued
/// against. A backend answers [`crate::StoreError::Conflict`] when a leg no
/// longer holds; the caller abandons the job and its lease expires.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobExpect {
    pub lease: String,
    pub source_state: Option<String>,
    pub memory_state: Option<String>,
}

impl JobExpect {
    /// The expect of a source-work job: its lease only; such a job pins no
    /// source or memory state.
    pub fn source_work(lease: &str) -> Self {
        Self {
            lease: lease.to_string(),
            source_state: None,
            memory_state: None,
        }
    }
}

/// Which jobs a lease considers: every ready kind of `known_kinds` except
/// `exclude`, or exactly `only`. A kind outside `known_kinds` stays queued for
/// a program that runs it; without `provider_permission_sync`, a connector in
/// provider permission mode stays queued too.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeaseFilter {
    pub exclude: Vec<String>,
    pub only: Option<OnlyJob>,
    /// Exactly the `link` jobs of this workspace, whichever project they belong to.
    pub link_workspace: Option<String>,
    pub known_kinds: Vec<String>,
    pub provider_permission_sync: bool,
}

/// The job queue. Every operation on a leased job asserts its [`JobExpect`]:
/// the writes below take the lease-token leg as their `precondition`.
pub trait JobQueue {
    /// Lease up to `count` ready jobs matching `filter`, each with a fresh
    /// lease token; a job whose credential lost its permission is cancelled.
    fn lease(&self, filter: &LeaseFilter, count: usize) -> StoreResult<Vec<Job>>;
    /// Kind of the job `lease` would offer next past the kinds in `exclude`,
    /// without leasing it.
    fn next_ready_kind(&self, exclude: &[String]) -> StoreResult<Option<String>>;
    /// Extend a running job's lease; `precondition` carries its lease token.
    /// A job that no longer holds that lease answers [`crate::StoreError::Conflict`].
    fn heartbeat(&self, job: &str, precondition: Precondition) -> StoreResult<()>;
    /// Record a job's successful result; `precondition` carries its lease token.
    fn complete(&self, job: &str, precondition: Precondition, result: &str) -> StoreResult<()>;
    /// Record a job's failure and drop the cached replies of its model calls;
    /// retries with backoff while attempts remain and `retryable`, and answers
    /// the state the job moved to.
    fn fail(
        &self,
        job: &str,
        precondition: Precondition,
        error: &str,
        retryable: bool,
    ) -> StoreResult<JobState>;
}

#[cfg(test)]
mod tests {
    use super::{JobExpect, JobState};

    #[test]
    fn job_state_labels_round_trip() {
        for state in [
            JobState::Queued,
            JobState::Running,
            JobState::Complete,
            JobState::Retry,
            JobState::Failed,
            JobState::Cancelled,
        ] {
            assert_eq!(JobState::of(state.as_str()), Some(state));
        }
        assert_eq!(JobState::of("unknown"), None);
    }

    #[test]
    fn a_source_work_job_expects_only_its_lease() {
        assert_eq!(
            JobExpect::source_work("token"),
            JobExpect {
                lease: "token".into(),
                source_state: None,
                memory_state: None,
            }
        );
    }
}
