use crate::db::{
    self, Connection, DEFAULT_BUSY, Database, Engine, OptionalExtension, Params, Row,
    TransactionBehavior, params,
};
use graphicle_store::StoreError;
use graphicle_store::StoreResult;
use graphicle_store::usage::{
    ChannelTotals, CredentialModelUsage, CredentialTotals, DayTotals, DayUsage, KEEP_DAYS,
    KindTotals, ModelTotals, ModelUsage, MonthUsage, OTHER_SESSIONS, ProjectTotals,
    ProviderModelUsage, RequestAdmission, RequestOutcome, SESSION_DAYS, SESSIONS_PER_DAY,
    ServedCount, ServedKey, ServedSummary, SessionTotals, UNVERIFIED_SESSION, UsageMeter,
    UsageReports,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const COUNTER_WAIT: Duration = Duration::from_millis(50);
const BUDGET_REACHED: &str = "Workspace request budget reached. The owner can review Usage; export, deletion and cancellation remain available.";
const REQUEST_KEEP_DAYS: i64 = 760;

fn failed(error: db::Error) -> StoreError {
    if busy(&error) {
        StoreError::Busy { retry_after: None }
    } else {
        StoreError::Unavailable(error.to_string())
    }
}

fn busy(error: &db::Error) -> bool {
    let message = error.to_string().to_ascii_lowercase();
    [
        "database is locked",
        "database table is locked",
        "database file is locked",
        "table in the database is locked",
    ]
    .iter()
    .any(|text| message.contains(text))
}

fn clamp(n: u64) -> i64 {
    n.min(i64::MAX as u64) as i64
}

fn all<T>(
    db: &Connection,
    sql: &str,
    arguments: impl Params,
    read: impl FnMut(&Row) -> db::Result<T>,
) -> db::Result<Vec<T>> {
    db.prepare(sql)?.query_map(arguments, read)?.collect()
}

fn day_string(days_ago: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::days(days_ago))
        .format("%Y-%m-%d")
        .to_string()
}

impl UsageReports for Connection {
    fn set_request_budget(
        &self,
        workspace: &str,
        budget: Option<u64>,
        at: &str,
    ) -> StoreResult<()> {
        self.execute(
            "INSERT INTO am_product_policy(workspace_id,monthly_request_budget,updated_at) VALUES(?,?,?)
             ON CONFLICT(workspace_id) DO UPDATE SET monthly_request_budget=excluded.monthly_request_budget,updated_at=excluded.updated_at",
            params![workspace, budget, at],
        )
        .map(|_| ())
        .map_err(failed)
    }

    fn request_budget(&self, workspace: &str) -> StoreResult<Option<u64>> {
        policy_budget(self, workspace).map_err(failed)
    }

    fn month_usage(&self, workspace: &str, start: &str) -> StoreResult<MonthUsage> {
        month_usage(self, workspace, start).map_err(failed)
    }

    fn served_summary(&self, workspace: &str, from: &str, to: &str) -> StoreResult<ServedSummary> {
        served_summary(self, workspace, from, to).map_err(failed)
    }

    fn model_usage(&self, workspace: &str, from: &str, to: &str) -> StoreResult<ModelUsage> {
        model_usage(self, workspace, from, to).map_err(failed)
    }

    fn owner_digest(&self, workspace: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT capability_hash FROM workspaces WHERE id=?",
            [workspace],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn record_served(&self, batch: &[(ServedKey, ServedCount)]) -> StoreResult<()> {
        record_served(self, batch).map_err(failed)
    }
}

fn policy_budget(db: &Connection, workspace: &str) -> db::Result<Option<u64>> {
    let budget: Option<Option<u64>> = db
        .query_row(
            "SELECT monthly_request_budget FROM am_product_policy WHERE workspace_id=?",
            [workspace],
            |r| r.get(0),
        )
        .optional()?;
    Ok(budget.flatten())
}

fn month_usage(db: &Connection, workspace: &str, start: &str) -> db::Result<MonthUsage> {
    let daily = all(
        db,
        "SELECT day,requests,errors,elapsed_ms FROM am_usage WHERE workspace_id=? AND day>=? ORDER BY day",
        params![workspace, start],
        |r| {
            Ok(DayUsage {
                day: r.get(0)?,
                requests: r.get(1)?,
                errors: r.get(2)?,
                elapsed_ms: r.get(3)?,
            })
        },
    )?;
    let models = db.query_row(
        "SELECT count(*) AS calls,coalesce(sum(input_tokens),0) AS input_tokens,coalesce(sum(output_tokens),0) AS output_tokens
         FROM am_model_calls c JOIN repo_projects r ON r.id=c.repository_id
         WHERE r.workspace_id=? AND c.cached=0 AND c.created_at>=?",
        params![workspace, start],
        |r| {
            Ok(ModelTotals {
                calls: r.get(0)?,
                input_tokens: r.get(1)?,
                output_tokens: r.get(2)?,
            })
        },
    )?;
    let unreported_reservations = db.query_row(
        "SELECT count(*) AS count FROM am_call_reservations c JOIN am_jobs j ON j.id=c.job_id
         JOIN repo_projects r ON r.id=j.repository_id WHERE r.workspace_id=?
         AND c.usage_reported=0 AND c.state!='released' AND c.created_at>=?",
        params![workspace, start],
        |r| r.get(0),
    )?;
    Ok(MonthUsage {
        daily,
        models,
        unreported_reservations,
    })
}

fn served_summary(
    db: &Connection,
    workspace: &str,
    from: &str,
    to: &str,
) -> db::Result<ServedSummary> {
    let scope = params![workspace, from, to];
    let (calls, tokens) = db.query_row(
        "SELECT coalesce(sum(calls),0) AS calls,coalesce(sum(tokens),0) AS tokens FROM am_served_usage WHERE workspace_id=? AND day>=? AND day<=?",
        scope,
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let by_channel = all(
        db,
        "SELECT channel,sum(calls) AS calls,sum(tokens) AS tokens FROM am_served_usage WHERE workspace_id=? AND day>=? AND day<=? GROUP BY channel ORDER BY tokens DESC,channel",
        scope,
        |r| {
            Ok(ChannelTotals {
                channel: r.get(0)?,
                calls: r.get(1)?,
                tokens: r.get(2)?,
            })
        },
    )?;
    let by_kind = all(
        db,
        "SELECT channel,kind,sum(calls) AS calls,sum(tokens) AS tokens FROM am_served_usage WHERE workspace_id=? AND day>=? AND day<=? GROUP BY channel,kind ORDER BY tokens DESC,channel,kind LIMIT 100",
        scope,
        |r| {
            Ok(KindTotals {
                channel: r.get(0)?,
                kind: r.get(1)?,
                calls: r.get(2)?,
                tokens: r.get(3)?,
            })
        },
    )?;
    let by_credential = all(
        db,
        "SELECT u.credential_id,CASE WHEN u.credential_id='owner' THEN 'Workspace owner' ELSE c.label END AS label,
         CASE WHEN u.credential_id='owner' THEN 'owner' ELSE c.role END AS role,c.revoked_at,
         sum(u.calls) AS calls,sum(u.tokens) AS tokens
         FROM am_served_usage u LEFT JOIN credentials c ON c.id=u.credential_id AND c.workspace_id=u.workspace_id
         WHERE u.workspace_id=? AND u.day>=? AND u.day<=? GROUP BY u.credential_id,c.label,c.role,c.revoked_at ORDER BY tokens DESC,u.credential_id LIMIT 200",
        scope,
        |r| {
            Ok(CredentialTotals {
                credential_id: r.get(0)?,
                label: r.get(1)?,
                role: r.get(2)?,
                revoked_at: r.get(3)?,
                calls: r.get(4)?,
                tokens: r.get(5)?,
            })
        },
    )?;
    let channels = if db.engine() == Engine::Sqlite {
        "group_concat(DISTINCT channel)"
    } else {
        "string_agg(DISTINCT channel, ',')"
    };
    let by_session = all(
        db,
        &format!(
            "SELECT session,credential_id,{channels} AS channels,min(day) AS first_day,max(day) AS last_day,
             sum(calls) AS calls,sum(tokens) AS tokens FROM am_served_usage
             WHERE workspace_id=? AND day>=? AND day<=? AND session<>'' GROUP BY session,credential_id ORDER BY tokens DESC,session LIMIT 50"
        ),
        scope,
        |r| {
            Ok(SessionTotals {
                session: r.get(0)?,
                credential_id: r.get(1)?,
                channels: r.get(2)?,
                first_day: r.get(3)?,
                last_day: r.get(4)?,
                calls: r.get(5)?,
                tokens: r.get(6)?,
            })
        },
    )?;
    let by_project = all(
        db,
        "SELECT u.repository_id,r.name,sum(u.calls) AS calls,sum(u.tokens) AS tokens FROM am_served_usage u
         JOIN repo_projects r ON r.id=u.repository_id WHERE u.workspace_id=? AND u.day>=? AND u.day<=?
         GROUP BY u.repository_id,r.name ORDER BY tokens DESC,u.repository_id LIMIT 100",
        scope,
        |r| {
            Ok(ProjectTotals {
                repository_id: r.get(0)?,
                name: r.get(1)?,
                calls: r.get(2)?,
                tokens: r.get(3)?,
            })
        },
    )?;
    let daily = all(
        db,
        "SELECT day,sum(calls) AS calls,sum(tokens) AS tokens FROM am_served_usage WHERE workspace_id=? AND day>=? AND day<=? GROUP BY day ORDER BY day",
        scope,
        |r| {
            Ok(DayTotals {
                day: r.get(0)?,
                calls: r.get(1)?,
                tokens: r.get(2)?,
            })
        },
    )?;
    Ok(ServedSummary {
        calls,
        tokens,
        by_channel,
        by_kind,
        by_credential,
        by_session,
        by_project,
        daily,
    })
}

fn model_usage(db: &Connection, workspace: &str, from: &str, to: &str) -> db::Result<ModelUsage> {
    let end = chrono::NaiveDate::parse_from_str(to, "%Y-%m-%d")
        .ok()
        .and_then(|date| date.succ_opt())
        .map(|date| date.format("%Y-%m-%d").to_string())
        .ok_or_else(|| db::Error::Other("Expected a UTC day as YYYY-MM-DD".into()))?;
    let by_credential = all(
        db,
        "SELECT CASE WHEN j.principal_hash IS NULL THEN NULL WHEN j.principal_hash=w.capability_hash THEN 'owner' ELSE cr.id END AS credential_id,
         count(*) AS calls,coalesce(sum(c.input_tokens),0) AS input_tokens,coalesce(sum(c.output_tokens),0) AS output_tokens
         FROM am_model_calls c JOIN repo_projects r ON r.id=c.repository_id JOIN workspaces w ON w.id=r.workspace_id
         LEFT JOIN am_jobs j ON j.id=c.job_id
         LEFT JOIN credentials cr ON cr.capability_hash=j.principal_hash AND cr.workspace_id=r.workspace_id
         WHERE r.workspace_id=? AND c.cached=0 AND c.created_at>=? AND c.created_at<?
         GROUP BY 1 ORDER BY coalesce(sum(c.input_tokens),0)+coalesce(sum(c.output_tokens),0) DESC LIMIT 200",
        params![workspace, from, end],
        |r| {
            Ok(CredentialModelUsage {
                credential_id: r.get(0)?,
                calls: r.get(1)?,
                input_tokens: r.get(2)?,
                output_tokens: r.get(3)?,
            })
        },
    )?;
    let by_model = all(
        db,
        "SELECT c.provider,c.model,count(*) AS calls,coalesce(sum(c.input_tokens),0) AS input_tokens,coalesce(sum(c.output_tokens),0) AS output_tokens
         FROM am_model_calls c JOIN repo_projects r ON r.id=c.repository_id
         WHERE r.workspace_id=? AND c.cached=0 AND c.created_at>=? AND c.created_at<?
         GROUP BY c.provider,c.model ORDER BY coalesce(sum(c.input_tokens),0)+coalesce(sum(c.output_tokens),0) DESC,c.provider,c.model LIMIT 200",
        params![workspace, from, end],
        |r| {
            Ok(ProviderModelUsage {
                provider: r.get(0)?,
                model: r.get(1)?,
                calls: r.get(2)?,
                input_tokens: r.get(3)?,
                output_tokens: r.get(4)?,
            })
        },
    )?;
    Ok(ModelUsage {
        by_credential,
        by_model,
    })
}

fn record_served(db: &Connection, batch: &[(ServedKey, ServedCount)]) -> db::Result<()> {
    let mut insert = db.prepare(
        "INSERT INTO am_served_usage(repository_id,workspace_id,day,credential_id,session,channel,kind,calls,tokens)
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM repo_projects WHERE id=?1 AND workspace_id=?2)
         ON CONFLICT(repository_id,day,credential_id,session,channel,kind)
         DO UPDATE SET calls=am_served_usage.calls+excluded.calls,tokens=am_served_usage.tokens+excluded.tokens",
    )?;
    let mut workspaces = BTreeSet::new();
    for (key, count) in batch {
        let session = day_session(db, key)?;
        insert.execute(params![
            key.repository,
            key.workspace,
            key.day,
            key.credential,
            session,
            key.channel,
            key.kind,
            clamp(count.calls),
            clamp(count.tokens),
        ])?;
        workspaces.insert(key.workspace.as_str());
    }
    let fold = day_string(SESSION_DAYS);
    let cutoff = day_string(KEEP_DAYS);
    for workspace in workspaces {
        db.execute(
            "INSERT INTO am_served_usage(repository_id,workspace_id,day,credential_id,session,channel,kind,calls,tokens)
             SELECT repository_id,workspace_id,day,credential_id,'',channel,kind,sum(calls),sum(tokens)
             FROM am_served_usage WHERE workspace_id=?1 AND day<?2 AND session<>''
             GROUP BY repository_id,workspace_id,day,credential_id,channel,kind
             ON CONFLICT(repository_id,day,credential_id,session,channel,kind)
             DO UPDATE SET calls=am_served_usage.calls+excluded.calls,tokens=am_served_usage.tokens+excluded.tokens",
            params![workspace, fold],
        )?;
        db.execute(
            "DELETE FROM am_served_usage WHERE workspace_id=? AND day<? AND session<>''",
            params![workspace, fold],
        )?;
        db.execute(
            "DELETE FROM am_served_usage WHERE workspace_id=? AND day<?",
            params![workspace, cutoff],
        )?;
    }
    Ok(())
}

fn day_session<'a>(db: &Connection, key: &'a ServedKey) -> db::Result<&'a str> {
    if key.session.is_empty() || key.session == UNVERIFIED_SESSION {
        return Ok(key.session.as_str());
    }
    let (known, others): (bool, i64) = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM am_served_usage WHERE workspace_id=?1 AND credential_id=?2 AND day=?3 AND session=?4),
         (SELECT count(DISTINCT session) FROM am_served_usage WHERE workspace_id=?1 AND credential_id=?2 AND day=?3
          AND session NOT IN ('',?5,?6))",
        params![
            key.workspace,
            key.credential,
            key.day,
            key.session,
            UNVERIFIED_SESSION,
            OTHER_SESSIONS
        ],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(if known || others < SESSIONS_PER_DAY {
        key.session.as_str()
    } else {
        OTHER_SESSIONS
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    requests: u64,
    errors: u64,
    elapsed_ms: u64,
}

#[derive(Default)]
struct Held {
    counts: BTreeMap<(String, String), Tally>,
    written: BTreeMap<String, u64>,
    database: Option<Arc<Database>>,
}

impl Held {
    fn requests_since(&self, workspace: &str, start: &str) -> u64 {
        self.counts
            .iter()
            .filter(|((w, day), _)| w == workspace && day.as_str() >= start)
            .map(|(_, tally)| tally.requests)
            .fold(0, u64::saturating_add)
    }

    fn written(&self, workspace: &str) -> u64 {
        self.written.get(workspace).copied().unwrap_or(0)
    }

    fn add(&mut self, workspace: &str, day: &str, tally: Tally) {
        let held = self
            .counts
            .entry((workspace.to_owned(), day.to_owned()))
            .or_default();
        held.requests = held.requests.saturating_add(tally.requests);
        held.errors = held.errors.saturating_add(tally.errors);
        held.elapsed_ms = held.elapsed_ms.saturating_add(tally.elapsed_ms);
    }
}

static REGISTRY: Mutex<BTreeMap<PathBuf, Arc<Mutex<Held>>>> = Mutex::new(BTreeMap::new());

fn place(database: &Database) -> PathBuf {
    database
        .file
        .clone()
        .unwrap_or_else(|| PathBuf::from(&database.schema))
}

fn held(database: &Arc<Database>) -> Arc<Mutex<Held>> {
    REGISTRY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(place(database))
        .or_insert_with(|| {
            Arc::new(Mutex::new(Held {
                database: Some(database.clone()),
                ..Held::default()
            }))
        })
        .clone()
}

fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

fn write_held(db: &Connection, counts: &BTreeMap<(String, String), Tally>) -> db::Result<()> {
    if counts.is_empty() {
        return Ok(());
    }
    let mut insert = db.prepare(
        "INSERT INTO am_usage(workspace_id,day,requests,errors,elapsed_ms)
         SELECT ?1,?2,?3,?4,?5 WHERE EXISTS(SELECT 1 FROM workspaces WHERE id=?1)
         ON CONFLICT(workspace_id,day) DO UPDATE SET requests=am_usage.requests+excluded.requests,
         errors=am_usage.errors+excluded.errors,elapsed_ms=am_usage.elapsed_ms+excluded.elapsed_ms",
    )?;
    for ((workspace, day), tally) in counts {
        insert.execute(params![
            workspace,
            day,
            clamp(tally.requests),
            clamp(tally.errors),
            clamp(tally.elapsed_ms)
        ])?;
    }
    Ok(())
}

fn write_tally<T>(
    database: &Arc<Database>,
    wait: Duration,
    f: impl FnOnce(&Connection) -> db::Result<(T, Option<String>)>,
) -> db::Result<Option<T>> {
    let mut db = database.connect()?;
    db.busy_timeout(wait)?;
    let transaction = match db.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(transaction) => transaction,
        Err(error) if busy(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    transaction.busy_timeout(DEFAULT_BUSY)?;
    let held = held(database);
    let mut held = lock(&held);
    write_held(&transaction, &held.counts)?;
    let (value, counted) = f(&transaction)?;
    transaction.commit()?;
    let counts = std::mem::take(&mut held.counts);
    let written = counts
        .into_iter()
        .map(|((workspace, _), tally)| (workspace, tally.requests))
        .chain(counted.map(|workspace| (workspace, 1)));
    for (workspace, requests) in written.collect::<Vec<_>>() {
        let total = held.written.entry(workspace).or_default();
        *total = total.saturating_add(requests);
    }
    drop(held);
    let _ = db.bound_wal();
    Ok(Some(value))
}

fn count_request(
    db: &Connection,
    workspace: &str,
    allowance: Option<u64>,
) -> db::Result<RequestAdmission> {
    let date = day_string(0);
    let start = format!("{}-01", &date[..7]);
    db.execute(
        "INSERT INTO am_usage(workspace_id,day,requests) VALUES(?,?,1)
        ON CONFLICT(workspace_id,day) DO UPDATE SET requests=am_usage.requests+1",
        params![workspace, date],
    )?;
    let counted: i64 = db.query_row(
        "SELECT coalesce(sum(requests),0) FROM am_usage WHERE workspace_id=? AND day>=?",
        params![workspace, start],
        |r| r.get(0),
    )?;
    let used = counted.saturating_sub(1).max(0) as u64;
    let limit = lowest(policy_budget(db, workspace)?, allowance);
    if limit.is_some_and(|n| used >= n) {
        return Err(db::Error::Other(BUDGET_REACHED.into()));
    }
    db.execute(
        "DELETE FROM am_usage WHERE workspace_id=? AND day<?",
        params![workspace, day_string(REQUEST_KEEP_DAYS)],
    )?;
    Ok(RequestAdmission {
        date,
        remaining: limit.map(|n| n.saturating_sub(used + 1)),
    })
}

fn lowest(budget: Option<u64>, allowance: Option<u64>) -> Option<u64> {
    match (budget, allowance) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn refused(error: db::Error) -> StoreError {
    match error {
        db::Error::Other(message) if message == BUDGET_REACHED => StoreError::Exhausted(message),
        error => failed(error),
    }
}

fn hold_request(
    database: &Arc<Database>,
    workspace: &str,
    allowance: Option<u64>,
) -> StoreResult<RequestAdmission> {
    let held = held(database);
    let before = lock(&held).written(workspace);
    let date = day_string(0);
    let start = format!("{}-01", &date[..7]);
    let (stored, limit) = (|| {
        let mut db = database.connect()?;
        let transaction = db.read_transaction()?;
        let stored: i64 = transaction.query_row(
            "SELECT coalesce(sum(requests),0) FROM am_usage WHERE workspace_id=? AND day>=?",
            params![workspace, start],
            |r| r.get(0),
        )?;
        let limit = lowest(policy_budget(&transaction, workspace)?, allowance);
        transaction.commit()?;
        Ok((stored.max(0) as u64, limit))
    })()
    .map_err(failed)?;
    let mut held = lock(&held);
    let used = stored
        .saturating_add(held.written(workspace).saturating_sub(before))
        .saturating_add(held.requests_since(workspace, &start));
    if limit.is_some_and(|n| used >= n) {
        return Err(StoreError::Exhausted(BUDGET_REACHED.into()));
    }
    held.add(
        workspace,
        &date,
        Tally {
            requests: 1,
            ..Tally::default()
        },
    );
    Ok(RequestAdmission {
        date,
        remaining: limit.map(|n| n.saturating_sub(used + 1)),
    })
}

impl UsageMeter for Database {
    fn admit_request(
        self: &Arc<Self>,
        workspace: &str,
        allowance: Option<u64>,
    ) -> StoreResult<RequestAdmission> {
        if self.engine() == Engine::Postgres {
            return (|| {
                let mut db = self.connect()?;
                let transaction = db.row_lock_transaction()?;
                let admission = count_request(&transaction, workspace, allowance)?;
                transaction.commit()?;
                let _ = db.bound_wal();
                Ok(admission)
            })()
            .map_err(refused);
        }
        let written = write_tally(self, COUNTER_WAIT, |db| {
            count_request(db, workspace, allowance)
                .map(|admission| (admission, Some(workspace.to_owned())))
        })
        .map_err(refused)?;
        match written {
            Some(admission) => Ok(admission),
            None => hold_request(self, workspace, allowance),
        }
    }

    fn finish_request(
        self: &Arc<Self>,
        workspace: &str,
        date: &str,
        outcome: RequestOutcome,
    ) -> StoreResult<()> {
        let update = |db: &Connection| -> db::Result<()> {
            db.execute(
                "UPDATE am_usage SET errors=errors+?,elapsed_ms=elapsed_ms+? WHERE workspace_id=? AND day=?",
                params![i64::from(outcome.failed), clamp(outcome.elapsed_ms), workspace, date],
            )?;
            Ok(())
        };
        if self.engine() == Engine::Postgres {
            return (|| {
                let mut db = self.connect()?;
                let transaction = db.row_lock_transaction()?;
                update(&transaction)?;
                transaction.commit()?;
                let _ = db.bound_wal();
                Ok(())
            })()
            .map_err(failed);
        }
        let written = write_tally(self, COUNTER_WAIT, |db| update(db).map(|()| ((), None)))
            .map_err(failed)?;
        if written.is_none() {
            lock(&held(self)).add(
                workspace,
                date,
                Tally {
                    requests: 0,
                    errors: u64::from(outcome.failed),
                    elapsed_ms: outcome.elapsed_ms,
                },
            );
        }
        Ok(())
    }

    fn flush_requests(self: &Arc<Self>, wait: Duration) -> StoreResult<bool> {
        write_tally(self, wait, |_| Ok(((), None)))
            .map(|written| written.is_some())
            .map_err(failed)
    }

    fn held_requests_since(self: &Arc<Self>, workspace: &str, start: &str) -> u64 {
        let held = REGISTRY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&place(self))
            .cloned();
        held.map_or(0, |held| lock(&held).requests_since(workspace, start))
    }

    fn record_served_within(
        self: &Arc<Self>,
        batch: &[(ServedKey, ServedCount)],
        wait: Duration,
    ) -> StoreResult<()> {
        (|| {
            let mut db = self.connect()?;
            db.busy_timeout(wait)?;
            let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            record_served(&transaction, batch)?;
            transaction.commit()
        })()
        .map_err(failed)
    }
}

/// When the program ends: write every store's held request counts, waiting
/// at most `wait` for each store's write lock. What stays unwritten is
/// reported on standard error.
pub fn flush_all_requests(wait: Duration) {
    let stores: Vec<Arc<Database>> = REGISTRY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .filter_map(|held| {
            let held = lock(held);
            (!held.counts.is_empty())
                .then(|| held.database.clone())
                .flatten()
        })
        .collect();
    for database in stores {
        let left = |database: &Arc<Database>| {
            lock(&held(database))
                .counts
                .values()
                .map(|t| t.requests)
                .fold(0, u64::saturating_add)
        };
        match write_tally(&database, wait, |_| Ok(((), None))) {
            Ok(Some(())) => {}
            Ok(None) => eprintln!(
                "graphicle: {} request counts were not recorded: the store stayed busy",
                left(&database)
            ),
            Err(error) => eprintln!(
                "graphicle: {} request counts were not recorded: {}",
                left(&database),
                error
            ),
        }
    }
}
