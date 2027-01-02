use crate::db::{Connection, Error, OptionalExtension, Row, ToSql, params};
use graphicle_store::StoreResult;
use graphicle_store::memory::{
    ConnectorSource, LiveCredentials, MemoryRecord, MemoryRecords, MemoryRevision, MemorySources,
    ProjectFile,
};
use serde_json::json;
use std::collections::BTreeMap;

pub struct SqlMemory<'a>(pub &'a Connection);

pub(crate) trait Stored<T> {
    fn stored(self) -> StoreResult<T>;
}

impl<T> Stored<T> for Result<T, Error> {
    fn stored(self) -> StoreResult<T> {
        self.map_err(crate::dependencies::store_error)
    }
}

pub(crate) fn collect<T>(
    db: &Connection,
    sql: &str,
    arguments: &[&dyn ToSql],
    read: impl FnMut(&Row) -> Result<T, Error>,
) -> StoreResult<Vec<T>> {
    let mut statement = db.prepare(sql).stored()?;
    let mapped = statement.query_map(arguments, read).stored()?;
    mapped.collect::<Result<Vec<_>, _>>().stored()
}

fn record(row: &Row) -> Result<MemoryRecord, Error> {
    Ok(MemoryRecord {
        id: row.get(0)?,
        repository_id: row.get(1)?,
        kind: row.get(2)?,
        revision: row.get(3)?,
        state: row.get(4)?,
        title: row.get(5)?,
        body: row.get(6)?,
        data: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

const RECORD: &str = "SELECT id,repository_id,kind,revision,state,title,body,data,created_at,updated_at,memory_namespace FROM repo_memories";

fn journal(record: &MemoryRecord) -> String {
    json!({"id":record.id,"repository_id":record.repository_id,"kind":record.kind,"revision":record.revision,"state":record.state,"title":record.title,"body":record.body,"data":record.data,"created_at":record.created_at,"updated_at":record.updated_at}).to_string()
}

impl MemoryRecords for SqlMemory<'_> {
    fn records(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<MemoryRecord>> {
        collect(
            self.0,
            &format!(
                "{RECORD} WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? ORDER BY updated_at DESC,id"
            ),
            params![repository, namespace],
            record,
        )
    }

    fn record(
        &self,
        repository: &str,
        namespace: Option<&str>,
        id: &str,
    ) -> StoreResult<Option<MemoryRecord>> {
        Ok(collect(
            self.0,
            &format!("{RECORD} WHERE repository_id=? AND id=? AND memory_namespace IS NOT DISTINCT FROM ?"),
            params![repository, id, namespace],
            record,
        )?
        .into_iter()
        .next())
    }

    fn write(
        &self,
        repository: &str,
        namespace: Option<&str>,
        records: &[MemoryRecord],
    ) -> StoreResult<usize> {
        for (written, record) in records.iter().enumerate() {
            let changed = self.0.execute(
                "INSERT INTO repo_memories(id,repository_id,kind,revision,state,title,body,data,created_at,updated_at,memory_namespace) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,revision=excluded.revision,state=excluded.state,title=excluded.title,body=excluded.body,data=excluded.data,updated_at=excluded.updated_at WHERE repo_memories.repository_id=excluded.repository_id AND repo_memories.memory_namespace IS NOT DISTINCT FROM excluded.memory_namespace",
                params![record.id, repository, record.kind, record.revision, record.state, record.title, record.body, record.data, record.created_at, record.updated_at, namespace],
            ).stored()?;
            if changed != 1 {
                return Ok(written);
            }
            self.0.execute(
                "INSERT INTO repo_memory_revisions(memory_id,revision,data,created_at,memory_namespace) VALUES(?,?,?,?,?)",
                params![record.id, record.revision, journal(record), record.updated_at, namespace],
            ).stored()?;
        }
        Ok(records.len())
    }

    fn rewrite_data(
        &self,
        repository: &str,
        namespace: Option<&str>,
        id: &str,
        data: &str,
    ) -> StoreResult<()> {
        let Some(mut current) = self.record(repository, namespace, id)? else {
            return Ok(());
        };
        current.data = data.to_string();
        self.0.execute(
            "UPDATE repo_memories SET data=? WHERE id=? AND memory_namespace IS NOT DISTINCT FROM ?",
            params![data, id, namespace],
        ).stored()?;
        self.0.execute(
            "UPDATE repo_memory_revisions SET data=? WHERE memory_id=? AND revision=? AND memory_namespace IS NOT DISTINCT FROM ?",
            params![journal(&current), id, current.revision, namespace],
        ).stored()?;
        Ok(())
    }

    fn revisions(
        &self,
        repository: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<MemoryRevision>> {
        collect(
            self.0,
            "SELECT r.memory_id,r.data,r.created_at FROM repo_memory_revisions r JOIN repo_memories m ON m.id=r.memory_id WHERE m.repository_id=? AND r.memory_namespace IS NOT DISTINCT FROM ? ORDER BY r.memory_id,r.revision",
            params![repository, namespace],
            |row| {
                Ok(MemoryRevision {
                    memory_id: row.get(0)?,
                    data: row.get(1)?,
                    created_at: row.get(2)?,
                })
            },
        )
    }
}

impl MemorySources for SqlMemory<'_> {
    fn project_files(
        &self,
        repository: &str,
        only: Option<&str>,
        content: bool,
    ) -> StoreResult<Vec<ProjectFile>> {
        let text = if content { "o.content" } else { "''" };
        let one_file = if only.is_some() { " AND h.path=?" } else { "" };
        let sql = format!(
            "SELECT h.path,h.sha256,{text} AS content,b.original_sha,b.parser FROM repo_heads h JOIN repo_objects o ON o.repository_id=h.repository_id AND o.sha256=h.sha256 LEFT JOIN am_binary_heads b ON b.repository_id=h.repository_id AND b.path=h.path AND b.source_sha=h.sha256 WHERE h.repository_id=?{one_file} ORDER BY h.path"
        );
        let read = |row: &Row| {
            Ok(ProjectFile {
                path: row.get(0)?,
                sha256: row.get(1)?,
                content: row.get(2)?,
                original_sha: row.get(3)?,
                parser: row.get(4)?,
            })
        };
        match only {
            Some(path) => collect(self.0, &sql, params![repository, path], read),
            None => collect(self.0, &sql, params![repository], read),
        }
    }

    fn source_sizes(&self, repository: &str) -> StoreResult<Vec<(String, Option<i64>)>> {
        collect(
            self.0,
            "SELECT 'file:' || h.path,octet_length(o.content) FROM repo_heads h JOIN repo_objects o ON o.repository_id=h.repository_id AND o.sha256=h.sha256 WHERE h.repository_id=?1 UNION ALL SELECT 'connector:' || d.connector_id || ':' || d.id,octet_length(d.content) FROM am_connector_docs d JOIN am_connectors c ON c.id=d.connector_id WHERE c.repository_id=?1 AND d.present=1",
            params![repository],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    fn has_memory(&self, repository: &str, namespace: Option<&str>) -> StoreResult<bool> {
        Ok(!collect(
            self.0,
            "SELECT 1 FROM repo_memories WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? LIMIT 1",
            params![repository, namespace],
            |row| row.get::<_, i64>(0),
        )?
        .is_empty())
    }

    fn file_texts(
        &self,
        repository: &str,
        sha256: &[String],
    ) -> StoreResult<BTreeMap<String, String>> {
        let mut load = self
            .0
            .prepare_cached("SELECT content FROM repo_objects WHERE repository_id=? AND sha256=?")
            .stored()?;
        let mut texts = BTreeMap::new();
        for sha in sha256 {
            let text: Option<String> = load
                .query_row(params![repository, sha], |r| r.get(0))
                .optional()
                .stored()?;
            if let Some(text) = text {
                texts.insert(sha.clone(), text);
            }
        }
        Ok(texts)
    }

    fn connector_sources(
        &self,
        repository: &str,
        only: Option<(&str, &str)>,
        content: bool,
    ) -> StoreResult<Vec<ConnectorSource>> {
        let text = if content { "d.content" } else { "''" };
        let one_document = if only.is_some() {
            " AND d.connector_id=? AND d.id=?"
        } else {
            ""
        };
        let sql = format!(
            "SELECT d.connector_id,d.id,{text},d.sha256,d.metadata,d.acl,d.generation,c.name,c.kind,c.config,c.last_sync,c.credential_env,p.principals,p.checked_at,p.complete,p.generation FROM am_connector_docs d JOIN am_connectors c ON c.id=d.connector_id LEFT JOIN am_source_permissions p ON p.connector_id=d.connector_id AND p.source_id=d.id WHERE c.repository_id=? AND c.state='active' AND d.present=1{one_document} ORDER BY d.connector_id,d.id"
        );
        let read = |row: &Row| {
            Ok(ConnectorSource {
                connector_id: row.get(0)?,
                id: row.get(1)?,
                content: row.get(2)?,
                sha256: row.get(3)?,
                metadata: row.get(4)?,
                acl: row.get(5)?,
                generation: row.get(6)?,
                connector_name: row.get(7)?,
                kind: row.get(8)?,
                config: row.get(9)?,
                last_sync: row.get(10)?,
                credential_env: row.get(11)?,
                synced_principals: row.get(12)?,
                permission_checked_at: row.get(13)?,
                permission_complete: row.get(14)?,
                permission_generation: row.get(15)?,
            })
        };
        match only {
            Some((connector, document)) => {
                collect(self.0, &sql, params![repository, connector, document], read)
            }
            None => collect(self.0, &sql, params![repository], read),
        }
    }

    fn live_credentials(
        &self,
        workspace: &str,
        secrets: &[String],
        accounts: &[String],
    ) -> StoreResult<LiveCredentials> {
        let mut live = LiveCredentials::default();
        for secret in secrets {
            let found: Option<String> = self
                .0
                .query_row(
                    "SELECT id FROM am_secrets WHERE workspace_id=? AND id=?",
                    params![workspace, secret],
                    |r| r.get(0),
                )
                .optional()
                .stored()?;
            live.secrets.extend(found);
        }
        for account in accounts {
            let found: Option<String> = self
                .0
                .query_row(
                    "SELECT id FROM am_oauth_accounts WHERE workspace_id=? AND id=? AND state='active'",
                    params![workspace, account],
                    |r| r.get(0),
                )
                .optional()
                .stored()?;
            live.accounts.extend(found);
        }
        Ok(live)
    }
}

pub fn memory_revisions(
    db: &Connection,
    memory_id: &str,
    namespace: Option<&str>,
) -> crate::db::Result<Vec<serde_json::Value>> {
    crate::connectors::rows(
        db,
        "SELECT data,created_at FROM repo_memory_revisions WHERE memory_id=? AND memory_namespace IS NOT DISTINCT FROM ? ORDER BY revision",
        params![memory_id, namespace],
    )
}

pub fn proposal_by_key(
    db: &Connection,
    repository: &str,
    namespace: Option<&str>,
    key: &str,
) -> crate::db::Result<Option<serde_json::Value>> {
    crate::connectors::one(
        db,
        "SELECT id,state,json_extract(data,'$.proposal.digest') AS digest FROM repo_memories WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? AND json_extract(data,'$.proposal.idempotency_key')=?",
        params![repository, namespace, key],
    )
}

pub fn memory_row(db: &Connection, id: &str) -> crate::db::Result<Option<serde_json::Value>> {
    crate::connectors::one(db, "SELECT * FROM repo_memories WHERE id=?", [id])
}

pub fn set_memory_data(db: &Connection, id: &str, data: &str) -> crate::db::Result<()> {
    db.execute(
        "UPDATE repo_memories SET data=? WHERE id=?",
        params![data, id],
    )?;
    Ok(())
}

pub fn set_revision_data(
    db: &Connection,
    memory_id: &str,
    revision: Option<i64>,
    journal: &str,
) -> crate::db::Result<()> {
    db.execute(
        "UPDATE repo_memory_revisions SET data=? WHERE memory_id=? AND revision=?",
        params![journal, memory_id, revision],
    )?;
    Ok(())
}
