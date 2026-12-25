//! The SQL job queue: leases with a token, heartbeats and settles jobs.

use crate::db::{Connection, Database, Engine, Error as DbError, TransactionBehavior, params};
use graphicle_store::jobs::{Job, JobQueue, JobState, LeaseFilter};
use graphicle_store::{Precondition, StoreError, StoreResult};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const LEASE_SECONDS: i64 = 240;
const BEAT_WAIT: Duration = Duration::from_secs(5);
/// First retry delay; doubles per attempt up to [`MAX_BACKOFF_SECONDS`].
pub const BASE_BACKOFF_SECONDS: i64 = 30;
pub const MAX_BACKOFF_SECONDS: i64 = 30 * 60;

const RUNNING_CONFLICT: &str = r#"
EXISTS (
    SELECT 1 FROM am_jobs r
    WHERE r.repository_id=j.repository_id AND r.state='running'
    AND NOT coalesce(
        j.kind='observer_notes' AND r.kind='observer_notes'
        AND json_type(j.payload,'$.parallel_sources')='true'
        AND json_type(r.payload,'$.parallel_sources')='true'
        AND json_type(j.payload,'$.include')='array'
        AND json_type(r.payload,'$.include')='array'
        AND json_array_length(j.payload,'$.include')>0
        AND json_array_length(r.payload,'$.include')>0
        AND NOT EXISTS (
            SELECT 1 FROM json_each(j.payload,'$.include') a
            CROSS JOIN json_each(r.payload,'$.include') b
            WHERE starts_with(left(a.json, -1), left(b.json, -1))
               OR starts_with(left(b.json, -1), left(a.json, -1))
        ), false
    )
)"#;

const SQLITE_RUNNING_CONFLICT: &str = r#"
EXISTS (
    SELECT 1 FROM am_jobs r
    WHERE r.repository_id=j.repository_id AND r.state='running'
    AND NOT coalesce(
        j.kind='observer_notes' AND r.kind='observer_notes'
        AND json_type(j.payload,'$.parallel_sources')='true'
        AND json_type(r.payload,'$.parallel_sources')='true'
        AND json_type(j.payload,'$.include')='array'
        AND json_type(r.payload,'$.include')='array'
        AND json_array_length(j.payload,'$.include')>0
        AND json_array_length(r.payload,'$.include')>0
        AND NOT EXISTS (
            SELECT 1 FROM json_each(j.payload,'$.include') a
            CROSS JOIN json_each(r.payload,'$.include') b
            WHERE substr(CAST(a.value AS BLOB),1,length(CAST(b.value AS BLOB)))=CAST(b.value AS BLOB)
               OR substr(CAST(b.value AS BLOB),1,length(CAST(a.value AS BLOB)))=CAST(a.value AS BLOB)
        ), 0
    )
)"#;

static READY_JOB_QUERY: LazyLock<[String; 2]> = LazyLock::new(|| {
    [SQLITE_RUNNING_CONFLICT, RUNNING_CONFLICT].map(|conflict| format!(
        "SELECT kind FROM am_jobs j WHERE j.state IN ('queued','retry') AND j.not_before<=?1 AND NOT {conflict} ORDER BY j.priority DESC,j.created_at LIMIT 1"
    ))
});

static LEASE_JOB_QUERY: LazyLock<[String; 2]> = LazyLock::new(|| {
    [SQLITE_RUNNING_CONFLICT, RUNNING_CONFLICT].map(|conflict| format!(
        "SELECT j.id,j.repository_id,j.kind,j.payload,j.principal_hash,p.workspace_id FROM am_jobs j JOIN repo_projects p ON p.id=j.repository_id WHERE j.state IN ('queued','retry') AND j.not_before<=?1 AND j.kind NOT IN (SELECT value FROM json_each(?2)) AND j.kind IN (SELECT value FROM json_each(?6)) AND (?3::text IS NULL OR (j.repository_id=?3 AND j.kind=?4)) AND (?5 OR j.kind!='connector' OR NOT EXISTS (SELECT 1 FROM am_connectors c WHERE c.repository_id=j.repository_id AND c.id=json_extract(j.payload,'$.connector_id') AND json_extract(c.config,'$.permission_mode')='provider')) AND NOT {conflict} ORDER BY j.priority DESC,j.created_at LIMIT 100"
    ))
});

pub(crate) enum Failure {
    Db(DbError),
    Store(StoreError),
}

impl From<DbError> for Failure {
    fn from(error: DbError) -> Self {
        Failure::Db(error)
    }
}

impl From<StoreError> for Failure {
    fn from(error: StoreError) -> Self {
        Failure::Store(error)
    }
}

impl From<Failure> for StoreError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Db(error) => StoreError::Unavailable(error.to_string()),
            Failure::Store(error) => error,
        }
    }
}

pub(crate) fn stamp() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn stamp_in(seconds: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(seconds))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Delay before attempt `attempt + 1` may start: 30 s, 60 s, 120 s, ... capped.
pub fn backoff(attempt: u64) -> chrono::Duration {
    let exponent = attempt.saturating_sub(1).min(16) as u32;
    chrono::Duration::seconds(
        BASE_BACKOFF_SECONDS
            .saturating_mul(1i64 << exponent)
            .min(MAX_BACKOFF_SECONDS),
    )
}

fn backoff_stamp(attempt: u64) -> String {
    (chrono::Utc::now() + backoff(attempt)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

pub(crate) fn lease_token(precondition: &Precondition) -> StoreResult<&str> {
    match precondition {
        Precondition::LeaseToken(token) => Ok(token),
        _ => Err(StoreError::Invalid(
            "a job write needs a lease token".into(),
        )),
    }
}

pub(crate) fn write<T>(
    database: &Arc<Database>,
    f: impl FnOnce(&Connection) -> Result<T, Failure>,
) -> StoreResult<T> {
    let run = || -> Result<T, Failure> {
        let mut db = database.connect()?;
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = f(&transaction)?;
        transaction.commit()?;
        let _ = db.bound_wal();
        Ok(value)
    };
    Ok(run()?)
}

/// Whether `job` still runs under `token` and its lease has not run out.
pub fn require_lease(db: &Connection, job: &str, token: &str) -> StoreResult<()> {
    let row = db
        .query_row(
            "SELECT state,lease_token,lease_until FROM am_jobs WHERE id=?",
            [job],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .map(Some)
        .or_else(|error| match error {
            DbError::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })
        .map_err(|error| StoreError::Unavailable(error.to_string()))?;
    let Some((state, held, until)) = row else {
        return Err(StoreError::Conflict {
            kind: "Job was removed".into(),
        });
    };
    if state != "running"
        || held.as_deref() != Some(token)
        || until.as_deref().unwrap_or("") < stamp().as_str()
    {
        return Err(StoreError::Conflict {
            kind: "Job lease expired or was cancelled".into(),
        });
    }
    Ok(())
}

/// Extend the lease of `job` while it runs under `token`.
pub fn extend_lease(db: &Connection, job: &str, token: &str) -> Result<usize, DbError> {
    db.execute(
        "UPDATE am_jobs SET lease_until=?,updated_at=? WHERE id=? AND lease_token=? AND state='running'",
        params![stamp_in(LEASE_SECONDS), stamp(), job, token],
    )
}

/// Queue one cross-repository `link` run for the workspace after `episode`
/// of `repository` was recorded, or after a connector sync or import changed
/// its documents. Idempotent per workspace: a `link` job that is still
/// waiting (queued or retry) covers every later change too, so it is
/// replayed instead of duplicated; a job already running is *not* reused,
/// because its pass may have read the store before this change. A running
/// job with this very input (a connector sync leaves the episode as it was)
/// gets a follow-up job of its own, which waits for it.
pub fn enqueue_link(
    db: &Connection,
    repository: &str,
    workspace: &str,
    principal_hash: &str,
    episode: &str,
    runtime_revision: &str,
) -> Result<serde_json::Value, DbError> {
    use crate::connectors::one;
    use crate::lifecycle::{digest, event, id, now};
    use serde_json::json;
    fn s<'a>(row: &'a serde_json::Value, key: &str) -> &'a str {
        row[key].as_str().unwrap_or("")
    }
    if let Some(waiting) = one(
        db,
        "SELECT j.id,j.state FROM am_jobs j JOIN repo_projects r ON r.id=j.repository_id \
         WHERE r.workspace_id=? AND j.kind='link' AND j.state IN ('queued','retry') ORDER BY j.created_at LIMIT 1",
        [workspace],
    )? {
        return Ok(
            json!({"id":waiting["id"],"state":waiting["state"],"kind":"link","replayed":true}),
        );
    }
    let mut input =
        json!({"kind":"link","workspace":workspace,"trigger":repository,"episode":episode});
    let stamp = now();
    let mut follows = None;
    // At most two rounds: a job with this input, then its follow-up, which
    // cannot be running while the first is (one job runs per project).
    for _ in 0..2 {
        let input_hash = digest(&input);
        let Some(existing) = one(
            db,
            "SELECT id,state FROM am_jobs WHERE repository_id=? AND kind='link' AND input_hash=?",
            params![repository, input_hash],
        )?
        else {
            break;
        };
        if existing["state"] == "running" {
            follows = Some(s(&existing, "id").to_string());
            input["after"] = existing["id"].clone();
            continue;
        }
        db.execute(
            "UPDATE am_jobs SET state='queued',not_before=?,updated_at=?,error=NULL,attempt=0 WHERE id=?",
            params![stamp, stamp, s(&existing, "id")],
        )?;
        return Ok(json!({"id":existing["id"],"state":"queued","kind":"link","replayed":true}));
    }
    let input_hash = digest(&input);
    let job_id = id();
    let mut payload = json!({"kind":"link","workspace":workspace,"trigger":repository,"episode":episode,"runtime_revision":runtime_revision});
    if let Some(running) = &follows {
        payload["after"] = json!(running);
    }
    db.execute(
        "INSERT INTO am_jobs(id,repository_id,kind,input_hash,payload,principal_hash,state,priority,max_attempts,not_before,created_at,updated_at) VALUES(?,?,'link',?,?,?,'queued',-1,3,?,?,?)",
        params![job_id, repository, input_hash, payload.to_string(), principal_hash, stamp, stamp, stamp],
    )?;
    event(
        db,
        repository,
        "workflow_queued",
        json!({"id":job_id,"kind":"link","episode":episode}),
    )?;
    Ok(json!({"id":job_id,"state":"queued","kind":"link","replayed":false}))
}

fn expire_leases(db: &Connection, at: &str) -> Result<(), DbError> {
    db.execute(
        "UPDATE am_jobs SET state=CASE WHEN attempt<max_attempts THEN 'retry' ELSE 'failed' END,error='Worker lease expired; inference billing may be unknown',lease_token=NULL,lease_until=NULL,updated_at=? WHERE state='running' AND lease_until<?",
        params![at, at],
    )?;
    Ok(())
}

/// What the program decides about a ready job at lease time.
pub enum Verdict {
    Allow,
    Cancel,
    Skip,
}

/// Decides, inside the leasing transaction, whether the job's credential
/// still holds the permission its kind needs: `(workspace, principal hash, kind)`.
pub type Gate = dyn Fn(&Connection, &str, &str, &str) -> Verdict + Send + Sync;

/// The job queue over a SQL store.
pub struct SqlJobs {
    database: Arc<Database>,
    gate: Arc<Gate>,
}

impl SqlJobs {
    pub fn new(database: Arc<Database>, gate: Arc<Gate>) -> Self {
        Self { database, gate }
    }
}

fn state_of(row: &str) -> JobState {
    JobState::of(row).unwrap_or(JobState::Failed)
}

impl JobQueue for SqlJobs {
    fn lease(&self, filter: &LeaseFilter, count: usize) -> StoreResult<Vec<Job>> {
        write(&self.database, |db| {
            let at = stamp();
            expire_leases(db, &at)?;
            let engine = usize::from(db.engine() == Engine::Postgres);
            let candidates = {
                let mut statement = db.prepare(&LEASE_JOB_QUERY[engine])?;
                let only = filter.only.as_ref();
                let rows = statement.query_map(
                    params![
                        at,
                        serde_json::json!(filter.exclude).to_string(),
                        only.map(|only| only.repository.as_str()),
                        only.map(|only| only.kind.as_str()),
                        filter.provider_permission_sync,
                        serde_json::json!(filter.known_kinds).to_string()
                    ],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                        ))
                    },
                )?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let mut leased = Vec::new();
            for (id, repository, kind, payload, principal_hash, workspace) in candidates {
                if leased.len() >= count {
                    break;
                }
                match (self.gate)(db, &workspace, &principal_hash, &kind) {
                    Verdict::Skip => continue,
                    Verdict::Cancel => {
                        db.execute(
                            "UPDATE am_jobs SET state='cancelled',error='Credential unavailable',updated_at=? WHERE id=?",
                            params![at, id],
                        )?;
                        continue;
                    }
                    Verdict::Allow => {}
                }
                let lease = uuid::Uuid::new_v4().simple().to_string();
                db.execute(
                    "UPDATE am_jobs SET state='running',attempt=attempt+1,lease_token=?,lease_until=?,updated_at=? WHERE id=?",
                    params![lease, stamp_in(LEASE_SECONDS), at, id],
                )?;
                let attempt =
                    db.query_row("SELECT attempt FROM am_jobs WHERE id=?", [&id], |r| {
                        r.get::<_, i64>(0)
                    })?;
                leased.push(Job {
                    id,
                    repository,
                    workspace,
                    principal_hash,
                    lease,
                    kind,
                    payload,
                    attempt: u64::try_from(attempt).unwrap_or(0),
                });
            }
            Ok(leased)
        })
    }

    fn next_ready_kind(&self) -> StoreResult<Option<String>> {
        let run = || -> Result<Option<String>, Failure> {
            let db = self.database.connect()?;
            let at = stamp();
            let expired = db
                .prepare("SELECT 1 FROM am_jobs WHERE state='running' AND lease_until<? LIMIT 1")?
                .exists([&at])?;
            if expired {
                write(&self.database, |db| Ok(expire_leases(db, &at)?))?;
            }
            let engine = usize::from(db.engine() == Engine::Postgres);
            let mut statement = db.prepare(&READY_JOB_QUERY[engine])?;
            let mut kinds = statement
                .query_map([&at], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(kinds.pop())
        };
        Ok(run()?)
    }

    fn heartbeat(&self, job: &str, precondition: Precondition) -> StoreResult<()> {
        let token = lease_token(&precondition)?;
        let run = || -> Result<(), Failure> {
            let db = self.database.connect()?;
            db.busy_timeout(BEAT_WAIT)?;
            if extend_lease(&db, job, token)? == 0 {
                return Err(StoreError::Conflict {
                    kind: "Job lease expired or was cancelled".into(),
                }
                .into());
            }
            Ok(())
        };
        Ok(run()?)
    }

    fn complete(&self, job: &str, precondition: Precondition, result: &str) -> StoreResult<()> {
        settle(
            &self.database,
            job,
            lease_token(&precondition)?,
            Outcome::Complete(result),
        )
        .map(|_| ())
    }

    fn fail(
        &self,
        job: &str,
        precondition: Precondition,
        error: &str,
        retryable: bool,
    ) -> StoreResult<JobState> {
        settle(
            &self.database,
            job,
            lease_token(&precondition)?,
            Outcome::Fail { error, retryable },
        )
    }
}

enum Outcome<'a> {
    Complete(&'a str),
    Fail { error: &'a str, retryable: bool },
}

fn settle(
    database: &Arc<Database>,
    job: &str,
    token: &str,
    outcome: Outcome<'_>,
) -> StoreResult<JobState> {
    write(database, |db| {
        let current = db
            .prepare("SELECT repository_id,state,lease_token,attempt,max_attempts FROM am_jobs WHERE id=?")?
            .query_map([job], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?
            .next()
            .transpose()?;
        let Some((repository, state, held, attempt, max_attempts)) = current else {
            return Err(StoreError::Conflict {
                kind: "Job was removed".into(),
            }
            .into());
        };
        if state != "running" || held.as_deref() != Some(token) {
            return Err(StoreError::Conflict {
                kind: "Job lease expired or was cancelled".into(),
            }
            .into());
        }
        let (next, result, error) = match outcome {
            Outcome::Complete(result) => ("complete", Some(result), None),
            Outcome::Fail { error, retryable } => {
                db.execute(
                    "DELETE FROM am_model_cache WHERE repository_id=? AND request_hash IN (SELECT request_hash FROM am_model_calls WHERE job_id=?)",
                    params![repository, job],
                )?;
                let retry = retryable && attempt < max_attempts;
                (if retry { "retry" } else { "failed" }, None, Some(error))
            }
        };
        let at = stamp();
        db.execute(
            "UPDATE am_jobs SET state=?,result=?,error=?,not_before=?,lease_token=NULL,lease_until=NULL,updated_at=? WHERE id=?",
            params![next, result, error, backoff_stamp(u64::try_from(attempt).unwrap_or(1)), at, job],
        )?;
        db.execute(
            "INSERT INTO repo_events(repository_id,kind,data,created_at,memory_namespace) VALUES(?,?,?,?,(SELECT memory_namespace FROM am_jobs WHERE id=?))",
            params![
                repository,
                "workflow_finished",
                serde_json::json!({"id":job,"state":next}).to_string(),
                at,
                job
            ],
        )?;
        Ok(state_of(next))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff(0).num_seconds(), 30);
        assert_eq!(backoff(1).num_seconds(), 30);
        assert_eq!(backoff(2).num_seconds(), 60);
        assert_eq!(backoff(3).num_seconds(), 120);
        assert_eq!(backoff(40).num_seconds(), MAX_BACKOFF_SECONDS);
    }

    #[test]
    fn a_job_write_needs_a_lease_token() {
        assert!(lease_token(&Precondition::IfAbsent).is_err());
        assert_eq!(
            lease_token(&Precondition::LeaseToken("t".into())).unwrap(),
            "t"
        );
    }
}
