use crate::db::{Batch, Connection, Engine, params, text_array};
use crate::memory::{Stored, collect};
use graphicle_store::StoreResult;
use graphicle_store::observer::{NewObserverNotes, ObservedStep, ObserverNotes, ObserverStore};

pub struct SqlObserver<'a>(pub &'a Connection);

impl SqlObserver<'_> {
    fn forget_reflection(&self, repository: &str, source: &str) -> StoreResult<()> {
        let sources: Vec<String> = collect(
            self.0,
            "SELECT sources FROM am_observer_reflections WHERE repository_id=?",
            params![repository],
            |row| row.get(0),
        )?;
        let consumed = sources
            .first()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .is_some_and(|list| {
                list.as_array()
                    .is_some_and(|v| v.iter().any(|x| x == source))
            });
        if consumed {
            self.0
                .execute(
                    "DELETE FROM am_observer_reflections WHERE repository_id=?",
                    params![repository],
                )
                .stored()?;
        }
        Ok(())
    }
}

impl ObserverStore for SqlObserver<'_> {
    fn notes(&self, repository: &str) -> StoreResult<Vec<ObserverNotes>> {
        collect(
            self.0,
            "SELECT source_id,source_sha256,source_version,step_key,source_order,session_date,notes FROM am_observer_notes WHERE repository_id=? ORDER BY source_order,source_id",
            params![repository],
            |row| {
                Ok(ObserverNotes {
                    source_id: row.get(0)?,
                    source_sha256: row.get(1)?,
                    source_version: row.get(2)?,
                    step_key: row.get(3)?,
                    source_order: row.get(4)?,
                    session_date: row.get(5)?,
                    notes: row.get(6)?,
                })
            },
        )
    }

    fn steps(&self, repository: &str) -> StoreResult<Vec<ObservedStep>> {
        collect(
            self.0,
            "SELECT source_id,source_sha256,step_key FROM am_observer_notes WHERE repository_id=?",
            params![repository],
            |row| {
                Ok(ObservedStep {
                    source_id: row.get(0)?,
                    source_sha256: row.get(1)?,
                    step_key: row.get(2)?,
                })
            },
        )
    }

    fn upsert(&self, notes: &NewObserverNotes) -> StoreResult<()> {
        self.0.execute(
            "INSERT INTO am_observer_notes(repository_id,source_id,source_sha256,source_version,step_key,model_key,principal_hash,job_id,source_order,session_date,notes,dropped,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(repository_id,source_id) DO UPDATE SET source_sha256=excluded.source_sha256,source_version=excluded.source_version,step_key=excluded.step_key,model_key=excluded.model_key,principal_hash=excluded.principal_hash,job_id=excluded.job_id,source_order=excluded.source_order,session_date=excluded.session_date,notes=excluded.notes,dropped=excluded.dropped,created_at=excluded.created_at",
            params![notes.repository, notes.source_id, notes.source_sha256, notes.source_version, notes.step_key, notes.model_key, notes.principal_hash, notes.job_id, notes.source_order, notes.session_date, notes.notes, notes.dropped, notes.created_at],
        ).stored()?;
        Ok(())
    }

    fn restep(
        &self,
        repository: &str,
        source_id: &str,
        source_sha256: &str,
        source_version: &str,
        step_key: &str,
        at: &str,
    ) -> StoreResult<usize> {
        Ok(self.0.execute(
            "UPDATE am_observer_notes SET step_key=?,created_at=? WHERE repository_id=? AND source_id=? AND source_sha256=? AND source_version=?",
            params![step_key, at, repository, source_id, source_sha256, source_version],
        ).stored()?)
    }

    fn forget_source(&self, repository: &str, source: &str) -> StoreResult<usize> {
        let removed = self
            .0
            .execute(
                "DELETE FROM am_observer_notes WHERE repository_id=? AND source_id=?",
                params![repository, source],
            )
            .stored()?;
        self.forget_reflection(repository, source)?;
        Ok(removed)
    }

    fn forget_sources(&self, repository: &str, sources: &[String]) -> StoreResult<usize> {
        if sources.is_empty() {
            return Ok(0);
        }
        let sqlite = self.0.engine() == Engine::Sqlite;
        let sql = if sqlite {
            "DELETE FROM am_observer_notes WHERE repository_id=? AND source_id IN (SELECT value FROM json_each(?))"
        } else {
            "DELETE FROM am_observer_notes WHERE repository_id=? AND source_id = ANY(CAST(?::text AS text[]))"
        };
        let mut delete = self.0.prepare_cached(sql).stored()?;
        let mut removed = 0usize;
        for chunk in sources.chunks(Batch::ROWS) {
            let list = if sqlite {
                serde_json::json!(chunk).to_string()
            } else {
                text_array(chunk)
            };
            removed += delete.execute(params![repository, list]).stored()?;
        }
        let rows: Vec<String> = collect(
            self.0,
            "SELECT sources FROM am_observer_reflections WHERE repository_id=?",
            params![repository],
            |row| row.get(0),
        )?;
        let wanted: std::collections::HashSet<&str> = sources.iter().map(String::as_str).collect();
        let consumed = rows
            .first()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .is_some_and(|list| {
                list.as_array().is_some_and(|v| {
                    v.iter()
                        .filter_map(serde_json::Value::as_str)
                        .any(|x| wanted.contains(x))
                })
            });
        if consumed {
            self.0
                .execute(
                    "DELETE FROM am_observer_reflections WHERE repository_id=?",
                    params![repository],
                )
                .stored()?;
        }
        Ok(removed)
    }

    fn forget_document(&self, document: &str) -> StoreResult<Vec<String>> {
        let repositories: Vec<String> = collect(
            self.0,
            "SELECT DISTINCT repository_id FROM am_observer_notes WHERE source_id=?",
            params![document],
            |row| row.get(0),
        )?;
        for repository in &repositories {
            self.forget_source(repository, document)?;
        }
        let reflected: Vec<String> = collect(
            self.0,
            "SELECT repository_id FROM am_observer_reflections",
            params![],
            |row| row.get(0),
        )?;
        for repository in &reflected {
            self.forget_reflection(repository, document)?;
        }
        Ok(repositories)
    }
}
