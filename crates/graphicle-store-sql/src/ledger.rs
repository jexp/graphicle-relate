//! The SQL model-call ledger: budget reservations, their settlement and the
//! reply cache.

use crate::db::{Connection, Database, Error as DbError, params};
use crate::jobs::{Failure, lease_token, require_lease, stamp, write};
use graphicle_store::ledger::{
    CallReservation, ModelLedger, ReplyKey, ReserveRequest, Reserved, ReservedTotals, Settlement,
};
use graphicle_store::{Precondition, StoreError, StoreResult};
use std::sync::Arc;

/// The model-call ledger over a SQL store.
pub struct SqlLedger {
    database: Arc<Database>,
}

impl SqlLedger {
    pub fn new(database: Arc<Database>) -> Self {
        Self { database }
    }
}

fn exhausted() -> Failure {
    StoreError::Exhausted("model-call budget".into()).into()
}

fn totals_of(db: &Connection, job: &str) -> Result<ReservedTotals, DbError> {
    let (calls, input, output) = db.query_row(
        "SELECT count(*),coalesce(sum(input_reserved),0),coalesce(sum(output_reserved),0) FROM am_call_reservations WHERE job_id=?",
        [job],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
    )?;
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    Ok(ReservedTotals {
        calls: count(calls),
        input: count(input),
        output: count(output),
    })
}

fn record_call(
    db: &Connection,
    job: &str,
    repository: &str,
    call: &CallReservation,
    output_tokens: u64,
    cached: bool,
) -> Result<(), DbError> {
    db.execute(
        "INSERT INTO am_model_calls(id,repository_id,job_id,provider,model,request_hash,input_tokens,output_tokens,elapsed_ms,cached,created_at,memory_namespace) VALUES(?,?,?,?,?,?,?,?,?,?,?,(SELECT memory_namespace FROM am_jobs WHERE id=?3))",
        params![
            call.id,
            repository,
            job,
            call.provider,
            call.model,
            call.request_hash,
            if cached { 0 } else { call.recorded_input },
            output_tokens,
            0,
            i64::from(cached),
            stamp()
        ],
    )?;
    Ok(())
}

fn cached_reply(
    db: &Connection,
    key: &ReplyKey,
    job: &str,
    hash: &str,
) -> Result<Option<String>, DbError> {
    let found = db.query_row(
        "SELECT result FROM am_model_cache WHERE repository_id=?1 AND request_hash=?2 AND source_state=?3 AND memory_namespace IS NOT DISTINCT FROM (SELECT memory_namespace FROM am_jobs WHERE id=?4)",
        params![key.repository, hash, key.source_state, job],
        |r| r.get::<_, String>(0),
    );
    match found {
        Ok(reply) => Ok(Some(reply)),
        Err(DbError::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error),
    }
}

fn repository_of(db: &Connection, job: &str) -> Result<String, DbError> {
    db.query_row("SELECT repository_id FROM am_jobs WHERE id=?", [job], |r| {
        r.get::<_, String>(0)
    })
}

impl ModelLedger for SqlLedger {
    fn reserve(
        &self,
        job: &str,
        precondition: Precondition,
        request: &ReserveRequest,
    ) -> StoreResult<Reserved> {
        let token = lease_token(&precondition)?;
        write(&self.database, |db| {
            require_lease(db, job, token)?;
            crate::jobs::extend_lease(db, job, token)?;
            let repository = repository_of(db, job)?;
            if let (Some(key), Some(call)) = (&request.cache, request.calls.first())
                && let Some(reply) = cached_reply(db, key, job, &call.request_hash)?
            {
                record_call(db, job, &repository, call, 0, true)?;
                return Ok(Reserved::Cached(reply));
            }
            let used = totals_of(db, job)?;
            let limits = request.limits;
            let calls = request.calls.len() as u64;
            let input: u64 = request.calls.iter().map(|call| call.input_reserved).sum();
            let mut output_limit = request.calls.first().map_or(0, |call| call.output_reserved);
            if let Some(floor) = request.output_floor {
                output_limit = output_limit.min(limits.max_output.saturating_sub(used.output));
                if output_limit < floor {
                    return Err(exhausted());
                }
            }
            if used.calls + calls + request.spare_calls > limits.max_calls
                || used.input + input > limits.max_input
            {
                return Err(exhausted());
            }
            for call in &request.calls {
                let output = if request.output_floor.is_some() {
                    output_limit
                } else {
                    call.output_reserved
                };
                db.execute(
                    "INSERT INTO am_call_reservations(id,job_id,request_hash,state,input_reserved,output_reserved,created_at,memory_namespace) VALUES(?,?,?,'started',?,?,?,(SELECT memory_namespace FROM am_jobs WHERE id=?2))",
                    params![call.id, job, call.request_hash, call.input_reserved, output, stamp()],
                )?;
                record_call(db, job, &repository, call, output, false)?;
            }
            Ok(Reserved::Granted { output_limit })
        })
    }

    fn settle(&self, outcomes: &[(String, Settlement)]) -> StoreResult<()> {
        write(&self.database, |db| {
            for (id, outcome) in outcomes {
                let at = stamp();
                let (state, input, output, reported, error, elapsed, model, row_input, row_output) =
                    match outcome {
                        Settlement::Finished {
                            input_tokens,
                            output_tokens,
                            elapsed_ms,
                            model,
                            usage_reported,
                        } => (
                            "finished",
                            Some(*input_tokens),
                            *output_tokens,
                            Some(*usage_reported),
                            None,
                            Some(*elapsed_ms),
                            model.as_deref(),
                            Some(*input_tokens),
                            *output_tokens,
                        ),
                        Settlement::Failed {
                            input,
                            output,
                            error,
                            elapsed_ms,
                            model,
                        } => (
                            "failed",
                            Some(*input),
                            Some(*output),
                            Some(true),
                            Some(error.as_str()),
                            *elapsed_ms,
                            model.as_deref(),
                            Some(*input),
                            Some(*output),
                        ),
                        Settlement::UnknownUsage {
                            error,
                            elapsed_ms,
                            model,
                        } => (
                            "unknown_usage",
                            None,
                            None,
                            None,
                            Some(error.as_str()),
                            *elapsed_ms,
                            model.as_deref(),
                            None,
                            None,
                        ),
                    };
                db.execute(
                    "UPDATE am_call_reservations SET state=?,input_reserved=coalesce(?,input_reserved),output_reserved=coalesce(?,output_reserved),usage_reported=coalesce(?,usage_reported),error=?,finished_at=? WHERE id=?",
                    params![state, input, output, reported, error, at, id],
                )?;
                db.execute(
                    "UPDATE am_model_calls SET input_tokens=coalesce(?,input_tokens),output_tokens=coalesce(?,output_tokens),elapsed_ms=coalesce(?,elapsed_ms),model=coalesce(?,model) WHERE id=?",
                    params![row_input, row_output, elapsed, model, id],
                )?;
            }
            Ok(())
        })
    }

    fn reserved_totals(&self, job: &str) -> StoreResult<ReservedTotals> {
        let run = || -> Result<ReservedTotals, Failure> {
            let db = self.database.connect()?;
            Ok(totals_of(&db, job)?)
        };
        Ok(run()?)
    }

    fn cache_reply(
        &self,
        job: &str,
        precondition: Precondition,
        repository: &str,
        request_hash: &str,
        source_state: &str,
        reply: &str,
    ) -> StoreResult<()> {
        let token = lease_token(&precondition)?;
        write(&self.database, |db| {
            require_lease(db, job, token)?;
            db.execute(
                "INSERT INTO am_model_cache(repository_id,request_hash,source_state,result,created_at,memory_namespace) VALUES(?1,?2,?3,?4,?5,(SELECT memory_namespace FROM am_jobs WHERE id=?6)) ON CONFLICT(repository_id,request_hash) DO UPDATE SET source_state=excluded.source_state,result=excluded.result,created_at=excluded.created_at WHERE am_model_cache.memory_namespace IS NOT DISTINCT FROM excluded.memory_namespace",
                params![repository, request_hash, source_state, reply, stamp(), job],
            )?;
            db.execute(
                "DELETE FROM am_model_cache WHERE repository_id=?1 AND memory_namespace IS NOT DISTINCT FROM (SELECT memory_namespace FROM am_jobs WHERE id=?2) AND request_hash IN (SELECT request_hash FROM am_model_cache WHERE repository_id=?1 AND memory_namespace IS NOT DISTINCT FROM (SELECT memory_namespace FROM am_jobs WHERE id=?2) ORDER BY created_at DESC LIMIT ALL OFFSET 500)",
                params![repository, job],
            )?;
            Ok(())
        })
    }
}

pub fn record_cached_call(
    db: &Connection,
    job: &str,
    repository: &str,
    provider: &str,
    model: &str,
    request_hash: &str,
) -> Result<(), DbError> {
    let call = CallReservation {
        id: uuid::Uuid::new_v4().simple().to_string(),
        request_hash: request_hash.to_string(),
        provider: provider.to_string(),
        model: model.to_string(),
        input_reserved: 0,
        output_reserved: 0,
        recorded_input: 0,
    };
    record_call(db, job, repository, &call, 0, true)
}
