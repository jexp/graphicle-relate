//! Job enqueue and administration, and the purge of derived caches: the SQL
//! of the project queue, as functions over a caller-held connection.

use crate::connectors::{one, rows};
use crate::db::{Connection, Result, params};
use serde_json::Value;

pub struct NewJob<'a> {
    pub id: &'a str,
    pub repository: &'a str,
    pub kind: &'a str,
    pub input_hash: &'a str,
    pub payload: &'a str,
    pub principal_hash: &'a str,
    pub max_attempts: usize,
    pub stamp: &'a str,
    pub namespace: Option<&'a str>,
}

pub fn insert_job(db: &Connection, job: &NewJob) -> Result<()> {
    db.execute(
        "INSERT INTO am_jobs(id,repository_id,kind,input_hash,payload,principal_hash,state,max_attempts,not_before,created_at,updated_at,memory_namespace) VALUES(?,?,?,?,?,?,'queued',?,?,?,?,?)",
        params![job.id, job.repository, job.kind, job.input_hash, job.payload, job.principal_hash, job.max_attempts, job.stamp, job.stamp, job.stamp, job.namespace],
    )?;
    Ok(())
}

pub fn active_jobs_of_kind(db: &Connection, repository: &str, kind: &str) -> Result<Vec<Value>> {
    rows(
        db,
        "SELECT id,state,payload FROM am_jobs WHERE repository_id=? AND kind=? AND state IN ('queued','retry','running')",
        params![repository, kind],
    )
}

pub fn active_job_count(db: &Connection, repository: &str) -> Result<i64> {
    db.query_row(
        "SELECT count(*) FROM am_jobs WHERE repository_id=? AND state IN ('queued','retry','running')",
        [repository],
        |r| r.get(0),
    )
}

pub fn job_by_input(
    db: &Connection,
    repository: &str,
    kind: &str,
    input_hash: &str,
    namespace: Option<&str>,
) -> Result<Option<Value>> {
    one(
        db,
        "SELECT id,state,result,error FROM am_jobs WHERE repository_id=? AND kind=? AND input_hash=? AND memory_namespace IS NOT DISTINCT FROM ?",
        params![repository, kind, input_hash, namespace],
    )
}

pub fn document_read_progress(
    db: &Connection,
    repository: &str,
    namespace: Option<&str>,
) -> Result<Option<Value>> {
    one(
        db,
        "SELECT count(*) AS count,max(created_at) AS latest FROM am_document_reads WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
        params![repository, namespace],
    )
}

pub fn vector_progress(
    db: &Connection,
    repository: &str,
    namespace: Option<&str>,
) -> Result<Option<Value>> {
    one(
        db,
        "SELECT count(*) AS count FROM am_vectors WHERE repository_id=? AND (memory_namespace IS NOT DISTINCT FROM ? OR identity NOT LIKE 'memory:%')",
        params![repository, namespace],
    )
}

pub fn observer_note_progress(db: &Connection, repository: &str) -> Result<Option<Value>> {
    one(
        db,
        "SELECT count(*) AS count,max(created_at) AS latest FROM am_observer_notes WHERE repository_id=?",
        [repository],
    )
}

pub fn connector_progress(
    db: &Connection,
    repository: &str,
    connector: &str,
) -> Result<Option<Value>> {
    one(
        db,
        "SELECT generation,cursor FROM am_connectors WHERE repository_id=? AND id=?",
        params![repository, connector],
    )
}

const JOB_COLUMNS: &str =
    "id,kind,state,payload,principal_hash,attempt,result,error,created_at,updated_at";

pub fn jobs_in_namespace(
    db: &Connection,
    repository: &str,
    job: Option<&str>,
    namespace: Option<&str>,
) -> Result<Vec<Value>> {
    match job {
        Some(job) => rows(
            db,
            &format!(
                "SELECT {JOB_COLUMNS} FROM am_jobs WHERE repository_id=? AND id=? AND memory_namespace IS NOT DISTINCT FROM ?"
            ),
            params![repository, job, namespace],
        ),
        None => rows(
            db,
            &format!(
                "SELECT {JOB_COLUMNS} FROM am_jobs WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? ORDER BY created_at DESC LIMIT 100"
            ),
            params![repository, namespace],
        ),
    }
}

pub fn job_calls(db: &Connection, job: &str) -> Result<Vec<Value>> {
    rows(
        db,
        "SELECT c.*,r.state AS call_state,r.usage_reported,r.error FROM am_model_calls c LEFT JOIN am_call_reservations r ON r.id=c.id WHERE c.job_id=? ORDER BY c.created_at",
        [job],
    )
}

pub fn job_of_namespace(
    db: &Connection,
    repository: &str,
    job: &str,
    namespace: Option<&str>,
) -> Result<Option<Value>> {
    one(
        db,
        "SELECT * FROM am_jobs WHERE repository_id=?1 AND id=?2 AND memory_namespace IS NOT DISTINCT FROM ?3",
        params![repository, job, namespace],
    )
}

pub fn job_visible_to(
    db: &Connection,
    repository: &str,
    job: &str,
    all_namespaces: bool,
    namespace: Option<&str>,
) -> Result<Option<Value>> {
    one(
        db,
        "SELECT * FROM am_jobs WHERE repository_id=?1 AND id=?2 AND (?3=1 OR memory_namespace IS NOT DISTINCT FROM ?4)",
        params![repository, job, i64::from(all_namespaces), namespace],
    )
}

pub fn cancel_job(db: &Connection, job: &str, stamp: &str) -> Result<()> {
    db.execute(
        "UPDATE am_jobs SET state='cancelled',updated_at=?,lease_token=NULL WHERE id=?",
        params![stamp, job],
    )?;
    Ok(())
}

pub fn purge_project_derivations(db: &Connection, repository: &str) -> Result<()> {
    db.execute(
        "UPDATE am_model_calls SET job_id=NULL WHERE repository_id=?",
        [repository],
    )?;
    for table in [
        "am_model_cache",
        "am_query_cache",
        "am_vectors",
        "am_document_reads",
        "am_preparation_steps",
        "am_reports",
        "am_communities",
    ] {
        db.execute(
            &format!("DELETE FROM {table} WHERE repository_id=?"),
            [repository],
        )?;
    }
    db.execute("DELETE FROM am_jobs WHERE repository_id=?", [repository])?;
    Ok(())
}

pub fn purge_shared_derivations(
    db: &Connection,
    repository: &str,
    namespace: Option<&str>,
) -> Result<()> {
    purge_namespace_derivations(db, repository, namespace)?;
    db.execute(
        "DELETE FROM am_vectors WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
        params![repository, namespace],
    )?;
    for table in ["am_preparation_steps", "am_reports", "am_communities"] {
        db.execute(
            &format!("DELETE FROM {table} WHERE repository_id=?"),
            [repository],
        )?;
    }
    Ok(())
}

pub fn purge_namespace_derivations(
    db: &Connection,
    repository: &str,
    namespace: Option<&str>,
) -> Result<()> {
    db.execute(
        "UPDATE am_model_calls SET job_id=NULL WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
        params![repository, namespace],
    )?;
    for table in [
        "am_model_cache",
        "am_query_cache",
        "am_document_reads",
        "am_jobs",
    ] {
        db.execute(
            &format!("DELETE FROM {table} WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ?"),
            params![repository, namespace],
        )?;
    }
    Ok(())
}

pub fn active_rounds_of_connector(
    db: &Connection,
    repository: &str,
    kind: &str,
    connector: &str,
) -> Result<i64> {
    db.query_row(
        "SELECT count(*) FROM am_jobs WHERE repository_id=? AND kind=? AND state IN ('queued','retry','running') AND json_extract(payload,'$.auto.connector_id')=?",
        params![repository, kind, connector],
        |r| r.get(0),
    )
}

pub fn rounds_of_connector(
    db: &Connection,
    repository: &str,
    kind: &str,
    connector: &str,
    generation: i64,
) -> Result<Vec<Value>> {
    rows(
        db,
        "SELECT kind,state,result FROM am_jobs WHERE repository_id=? AND kind=? AND json_extract(payload,'$.auto.connector_id')=? AND json_extract(payload,'$.auto.generation')=? ORDER BY created_at,rowid",
        params![repository, kind, connector, generation],
    )
}

/// Whether an automatic round of the connector is still open, and whether
/// one of this generation failed or was cancelled.
pub fn auto_round_state(
    db: &Connection,
    repository: &str,
    kind: &str,
    connector: &str,
    generation: i64,
) -> Result<(bool, bool)> {
    let active = one(
        db,
        "SELECT count(*) AS n FROM am_jobs WHERE repository_id=? AND kind=? AND state IN ('queued','retry','running') AND json_extract(payload,'$.auto.connector_id')=?",
        params![repository, kind, connector],
    )?
    .and_then(|row| row["n"].as_i64())
    .unwrap_or(0)
        > 0;
    let failed = rows(
        db,
        "SELECT state FROM am_jobs WHERE repository_id=? AND kind=? AND json_extract(payload,'$.auto.connector_id')=? AND json_extract(payload,'$.auto.generation')=? ORDER BY created_at,rowid",
        params![repository, kind, connector, generation],
    )?
    .iter()
    .any(|row| matches!(row["state"].as_str(), Some("failed" | "cancelled")));
    Ok((active, failed))
}

pub fn last_complete_round_of_connector(
    db: &Connection,
    repository: &str,
    kind: &str,
    connector: &str,
    namespace: Option<&str>,
) -> Result<Option<Value>> {
    one(
        db,
        "SELECT state,result,created_at FROM am_jobs WHERE repository_id=? AND kind=? AND state='complete' AND json_extract(payload,'$.auto.connector_id')=? AND memory_namespace IS NOT DISTINCT FROM ? ORDER BY created_at DESC,rowid DESC LIMIT 1",
        params![repository, kind, connector, namespace],
    )
}

pub fn document_read_exists(
    db: &Connection,
    repository: &str,
    source_id: &str,
    source_sha: &str,
    model_key: &str,
    context_hash: &str,
    namespace: Option<&str>,
) -> Result<bool> {
    Ok(one(
        db,
        "SELECT claim_ids FROM am_document_reads WHERE repository_id=? AND source_id=? AND source_sha=? AND model_key=? AND context_hash=? AND memory_namespace IS NOT DISTINCT FROM ?",
        params![repository, source_id, source_sha, model_key, context_hash, namespace],
    )?
    .is_some())
}

#[allow(clippy::too_many_arguments)]
pub fn record_document_read(
    db: &Connection,
    repository: &str,
    source_id: &str,
    source_sha: &str,
    model_key: &str,
    context_hash: &str,
    claim_ids: &str,
    stamp: &str,
    namespace: Option<&str>,
) -> Result<()> {
    db.execute(
        "INSERT INTO am_document_reads(repository_id,source_id,source_sha,model_key,context_hash,claim_ids,created_at,memory_namespace) VALUES(?,?,?,?,?,?,?,?)",
        params![repository, source_id, source_sha, model_key, context_hash, claim_ids, stamp, namespace],
    )?;
    Ok(())
}

/// Whether a namespaced job and its credential are both live (neither deleted nor revoked).
pub fn namespace_job_active(
    db: &Connection,
    job: &str,
    workspace: &str,
    principal_hash: &str,
    namespace: Option<&str>,
) -> Result<bool> {
    let job_live: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM am_jobs WHERE id=? AND memory_namespace IS NOT DISTINCT FROM ?)",
        params![job, namespace],
        |r| r.get(0),
    )?;
    if !job_live {
        return Ok(false);
    }
    let credential_live: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE workspace_id=? AND capability_hash=? AND revoked_at IS NULL AND memory_namespace IS NOT DISTINCT FROM ?)",
        params![workspace, principal_hash, namespace],
        |r| r.get(0),
    )?;
    Ok(credential_live)
}
