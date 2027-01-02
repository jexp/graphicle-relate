//! Connector, document and capture rows, run on the caller's connection.

use crate::db::{self, Connection, Database, OptionalExtension, ValueRef, params};
use crate::passages::unavailable;
use graphicle_store::{
    Budget, Listing, Page, Precondition, Scope, StoreError, StoreResult,
    capture::{
        CaptureConnector, CaptureConnectorRef, CaptureStore, CaptureTable, StagedTurn, TurnText,
        TurnVersion,
    },
    connectors::{
        ActivateReport, Connector, ConnectorStore, DocumentVersion, ImportReport, ImportedDocument,
        NewConnector, SharingRule, StagedDocument,
    },
};
use serde_json::{Map, Value, json};
use std::sync::Arc;

pub fn rows(db: &Connection, sql: &str, arguments: impl db::Params) -> db::Result<Vec<Value>> {
    let mut statement = db.prepare(sql)?;
    let names: Vec<String> = statement
        .column_names()
        .iter()
        .map(|name| name.to_string())
        .collect();
    let mapped = statement.query_map(arguments, |row| {
        let mut value = Map::new();
        for (index, name) in names.iter().enumerate() {
            let field = match row.get_ref(index)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(n) => json!(n),
                ValueRef::Text(text) => json!(String::from_utf8_lossy(text)),
                ValueRef::Blob(_) => Value::Null,
            };
            value.insert(name.clone(), field);
        }
        Ok(Value::Object(value))
    })?;
    mapped.collect()
}

pub fn one(db: &Connection, sql: &str, arguments: impl db::Params) -> db::Result<Option<Value>> {
    Ok(rows(db, sql, arguments)?.into_iter().next())
}

fn capture_table_name(table: CaptureTable) -> &'static str {
    match table {
        CaptureTable::Documents => "am_connector_docs",
        CaptureTable::Stage => "am_connector_stage",
    }
}

const PENDING_TURNS: &str = "(id LIKE 'claude-code:%' OR id LIKE 'codex:%' OR id LIKE 'muse:%' OR id LIKE 'cursor:%' OR id LIKE 'opencode:%') AND metadata NOT LIKE ?";

pub fn credential_is_active(db: &Connection, workspace: &str, id: &str) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT id FROM credentials WHERE workspace_id=? AND id=? AND revoked_at IS NULL",
        params![workspace, id],
    )?
    .is_some())
}

pub fn credential_exists(db: &Connection, workspace: &str, id: &str) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT id FROM credentials WHERE id=? AND workspace_id=?",
        params![id, workspace],
    )?
    .is_some())
}

pub fn secret_exists(db: &Connection, workspace: &str, id: &str) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT id FROM am_secrets WHERE workspace_id=? AND id=?",
        params![workspace, id],
    )?
    .is_some())
}

pub fn oauth_account_is_active(
    db: &Connection,
    workspace: &str,
    id: &str,
    provider: &str,
) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT id FROM am_oauth_accounts WHERE workspace_id=? AND id=? AND provider=? AND state='active'",
        params![workspace, id, provider],
    )?
    .is_some())
}

pub fn forget_model_cache(db: &Connection, repository: &str) -> db::Result<()> {
    db.execute(
        "DELETE FROM am_model_cache WHERE repository_id=?",
        [repository],
    )?;
    Ok(())
}

pub fn remote_connector(db: &Connection, repository: &str, id: &str) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT * FROM am_connectors WHERE repository_id=? AND id=? AND kind!='jsonl'",
        params![repository, id],
    )
}

pub fn active_connector(db: &Connection, repository: &str, id: &str) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT * FROM am_connectors WHERE repository_id=? AND id=? AND state='active'",
        params![repository, id],
    )
}

pub fn jsonl_connector(db: &Connection, repository: &str, id: &str) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT * FROM am_connectors WHERE repository_id=? AND id=? AND kind='jsonl' AND state='active'",
        params![repository, id],
    )
}

pub fn any_connector(db: &Connection, repository: &str, id: &str) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT * FROM am_connectors WHERE repository_id=? AND id=?",
        params![repository, id],
    )
}

pub fn connector_state(db: &Connection, id: &str) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT generation,config,state FROM am_connectors WHERE id=?",
        [id],
    )
}

pub fn list_connectors(db: &Connection, repository: &str) -> db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT id,name,kind,state,config,cursor,generation,last_sync,error FROM am_connectors WHERE repository_id=? ORDER BY name,created_at,id",
        [repository],
    )
}

pub fn permission_summary(db: &Connection, connector: &str) -> db::Result<Value> {
    Ok(one(
        db,
        "SELECT count(*) AS sources,coalesce(sum(CASE WHEN p.complete=1 AND p.generation=d.generation THEN 1 ELSE 0 END),0) AS checked,min(p.checked_at) AS oldest_check FROM am_connector_docs d LEFT JOIN am_source_permissions p ON p.connector_id=d.connector_id AND p.source_id=d.id WHERE d.connector_id=? AND d.present=1",
        [connector],
    )?
    .unwrap_or(Value::Null))
}

pub fn add_connector(
    db: &Connection,
    id: &str,
    repository: &str,
    name: &str,
    kind: &str,
    config: &str,
    credential: Option<&str>,
    at: &str,
) -> db::Result<()> {
    db.execute(
        "INSERT INTO am_connectors(id,repository_id,name,kind,config,credential_env,state,created_at) VALUES(?,?,?,?,?,?,'active',?)",
        params![id, repository, name, kind, config, credential, at],
    )?;
    Ok(())
}

pub fn capture_connector(
    db: &Connection,
    repository: &str,
    name: &str,
) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT id,state FROM am_connectors WHERE repository_id=? AND kind='jsonl' AND name=? ORDER BY created_at,id LIMIT 1",
        params![repository, name],
    )
}

pub fn jsonl_namesakes(
    db: &Connection,
    repository: &str,
    name: &str,
    except: &str,
) -> db::Result<Vec<String>> {
    Ok(rows(
        db,
        "SELECT id FROM am_connectors WHERE repository_id=? AND kind='jsonl' AND name=? AND id!=?",
        params![repository, name, except],
    )?
    .iter()
    .filter_map(|row| row["id"].as_str().map(str::to_string))
    .collect())
}

pub fn connector_holds_document(
    db: &Connection,
    connector: &str,
    document: &str,
) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT id FROM am_connector_docs WHERE connector_id=? AND id=?",
        params![connector, document],
    )?
    .is_some())
}

pub fn present_document_sha256(
    db: &Connection,
    connector: &str,
    document: &str,
) -> db::Result<Option<String>> {
    Ok(one(
        db,
        "SELECT sha256 FROM am_connector_docs WHERE connector_id=? AND id=? AND present=1",
        params![connector, document],
    )?
    .and_then(|row| row["sha256"].as_str().map(str::to_string)))
}

pub fn capture_connectors(db: &Connection, name: &str) -> db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT id,repository_id FROM am_connectors WHERE kind='jsonl' AND name=? ORDER BY id",
        [name],
    )
}

pub fn lock_capture_connectors(db: &Connection, name: &str) -> db::Result<()> {
    db.execute(
        "UPDATE am_connectors SET state=state WHERE kind='jsonl' AND name=?",
        [name],
    )?;
    Ok(())
}

pub fn due_connectors(db: &Connection) -> db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT c.*,w.capability_hash FROM am_connectors c JOIN repo_projects p ON p.id=c.repository_id JOIN workspaces w ON w.id=p.workspace_id WHERE c.state='active' AND c.kind!='jsonl'",
        [],
    )
}

pub fn latest_connector_job(
    db: &Connection,
    repository: &str,
    connector: &str,
) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT state,updated_at,result FROM am_jobs WHERE repository_id=? AND kind='connector' AND json_extract(payload,'$.connector_id')=? ORDER BY created_at DESC LIMIT 1",
        params![repository, connector],
    )
}

pub fn unfinished_job_count(db: &Connection, repository: &str) -> db::Result<i64> {
    db.query_row(
        "SELECT count(*) FROM am_jobs WHERE repository_id=? AND state IN ('queued','retry','running')",
        [repository],
        |row| row.get(0),
    )
}

pub fn enqueue_connector_job(
    db: &Connection,
    id: &str,
    repository: &str,
    input_hash: &str,
    payload: &str,
    principal_hash: &str,
    at: &str,
) -> db::Result<usize> {
    db.execute(
        "INSERT INTO am_jobs(id,repository_id,kind,input_hash,payload,principal_hash,state,max_attempts,not_before,created_at,updated_at) VALUES(?,?,'connector',?,?,?,'queued',1,?,?,?) ON CONFLICT DO NOTHING",
        params![id, repository, input_hash, payload, principal_hash, at, at, at],
    )
}

pub fn reconfigure(
    db: &Connection,
    id: &str,
    config: &str,
    document_acl: Option<&str>,
) -> db::Result<()> {
    db.execute(
        "UPDATE am_connectors SET config=?,cursor=NULL,generation=generation+1 WHERE id=?",
        params![config, id],
    )?;
    if let Some(acl) = document_acl {
        db.execute(
            "UPDATE am_connector_docs SET acl=? WHERE connector_id=?",
            params![acl, id],
        )?;
    }
    db.execute("DELETE FROM am_connector_stage WHERE connector_id=?", [id])?;
    Ok(())
}

pub fn set_config(db: &Connection, id: &str, config: &str) -> db::Result<()> {
    db.execute(
        "UPDATE am_connectors SET config=? WHERE id=?",
        params![config, id],
    )?;
    Ok(())
}

pub fn save_cursor(db: &Connection, id: &str, cursor: &str) -> db::Result<()> {
    db.execute(
        "UPDATE am_connectors SET cursor=? WHERE id=?",
        params![cursor, id],
    )?;
    Ok(())
}

pub fn expire_sync(db: &Connection, id: &str) -> db::Result<()> {
    db.execute("UPDATE am_connectors SET last_sync=NULL WHERE id=?", [id])?;
    Ok(())
}

pub fn present_document_ids(db: &Connection, connector: &str) -> db::Result<Vec<String>> {
    Ok(rows(
        db,
        "SELECT id FROM am_connector_docs WHERE connector_id=? AND present=1",
        [connector],
    )?
    .iter()
    .filter_map(|row| row["id"].as_str().map(str::to_string))
    .collect())
}

pub fn mark_document_absent(db: &Connection, connector: &str, document: &str) -> db::Result<usize> {
    db.execute(
        "UPDATE am_connector_docs SET present=0 WHERE connector_id=? AND id=?",
        params![connector, document],
    )
}

pub fn document_versions(
    db: &Connection,
    connector: &str,
    document: &str,
) -> db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT sha256,content,metadata,created_at FROM am_connector_versions WHERE connector_id=? AND id=? ORDER BY created_at,sha256",
        params![connector, document],
    )
}

pub fn stage_document(
    db: &Connection,
    connector: &str,
    scan: &str,
    id: &str,
    content: &str,
    sha256: &str,
    metadata: &str,
    acl: &str,
) -> db::Result<()> {
    db.execute(
        "INSERT INTO am_connector_stage VALUES(?,?,?,?,?,?,?) ON CONFLICT(connector_id,scan_id,id) DO UPDATE SET content=excluded.content,sha256=excluded.sha256,metadata=excluded.metadata,acl=excluded.acl",
        params![connector, scan, id, content, sha256, metadata, acl],
    )?;
    Ok(())
}

pub fn staged_bytes(db: &Connection, connector: &str) -> db::Result<i64> {
    db.query_row(
        "SELECT coalesce(sum(octet_length(content)),0) FROM am_connector_stage WHERE connector_id=?",
        [connector],
        |row| row.get(0),
    )
}

pub fn staged_bytes_except(db: &Connection, connector: &str, scan: &str) -> db::Result<i64> {
    db.query_row(
        "SELECT coalesce(sum(octet_length(content)),0) FROM am_connector_stage WHERE connector_id=? AND scan_id!=?",
        params![connector, scan],
        |row| row.get(0),
    )
}

/// The bytes of one staged document of a scan, 0 when it is not staged.
pub fn staged_document_bytes(
    db: &Connection,
    connector: &str,
    scan: &str,
    id: &str,
) -> db::Result<i64> {
    Ok(one(
        db,
        "SELECT octet_length(content) AS bytes FROM am_connector_stage WHERE connector_id=? AND scan_id=? AND id=?",
        params![connector, scan, id],
    )?
    .and_then(|r| r["bytes"].as_i64())
    .unwrap_or(0))
}

pub fn connector_generation(db: &Connection, connector: &str) -> db::Result<i64> {
    db.query_row(
        "SELECT generation FROM am_connectors WHERE id=?",
        [connector],
        |row| row.get(0),
    )
}

pub struct StagedRow {
    pub id: String,
    pub content: String,
    pub sha256: String,
    pub metadata: String,
    pub acl: String,
    pub previous_sha256: Option<String>,
    pub previous_metadata: Option<String>,
}

pub fn staged_rows(db: &Connection, connector: &str, scan: &str) -> db::Result<Vec<StagedRow>> {
    let mut statement = db.prepare(
        "SELECT s.id,s.content,s.sha256,s.metadata,s.acl,d.sha256,d.metadata FROM am_connector_stage s LEFT JOIN am_connector_docs d ON d.connector_id=s.connector_id AND d.id=s.id AND d.present=1 WHERE s.connector_id=? AND s.scan_id=?",
    )?;
    statement
        .query_map(params![connector, scan], |row| {
            Ok(StagedRow {
                id: row.get(0)?,
                content: row.get(1)?,
                sha256: row.get(2)?,
                metadata: row.get(3)?,
                acl: row.get(4)?,
                previous_sha256: row.get(5)?,
                previous_metadata: row.get(6)?,
            })
        })?
        .collect()
}

pub fn activate_scan(
    db: &Connection,
    connector: &str,
    scan: &str,
    shelf: &str,
    generation: i64,
    at: &str,
) -> db::Result<()> {
    db.execute(
        "INSERT INTO am_connector_versions SELECT connector_id,id,sha256,content,metadata,? FROM am_connector_stage WHERE connector_id=? AND scan_id=? ON CONFLICT DO NOTHING",
        params![at, connector, scan],
    )?;
    db.execute(
        "INSERT INTO am_connector_docs SELECT connector_id,id,content,sha256,metadata,acl,1,? FROM am_connector_stage WHERE connector_id=? AND scan_id=? ON CONFLICT(connector_id,id) DO UPDATE SET content=excluded.content,sha256=excluded.sha256,metadata=excluded.metadata,acl=excluded.acl,present=1,generation=excluded.generation",
        params![generation, connector, scan],
    )?;
    db.execute(
        "UPDATE am_connectors SET cursor=NULL,last_sync=?,generation=?,error=NULL WHERE id=?",
        params![at, generation, connector],
    )?;
    db.execute(
        "DELETE FROM am_connector_stage WHERE connector_id=? AND scan_id IN (?,?)",
        params![connector, scan, shelf],
    )?;
    Ok(())
}

pub fn original_bytes(db: &Connection, repository: &str) -> db::Result<i64> {
    db.query_row(
        "SELECT coalesce(sum(length(bytes)),0) FROM am_original_documents WHERE repository_id=?",
        [repository],
        |row| row.get(0),
    )
}

pub fn original_is_kept(
    db: &Connection,
    repository: &str,
    source: &str,
    original_sha256: &str,
) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT sha256 FROM am_original_documents WHERE repository_id=? AND source_id=? AND sha256=?",
        params![repository, source, original_sha256],
    )?
    .is_some())
}

pub struct Original<'a> {
    pub repository: &'a str,
    pub connector: &'a str,
    pub source: &'a str,
    pub original_sha256: &'a str,
    pub name: &'a str,
    pub parser: &'a str,
    pub text_sha256: &'a str,
    pub bytes: &'a [u8],
    pub at: &'a str,
}

pub fn keep_original(db: &Connection, original: &Original) -> db::Result<()> {
    db.execute(
        "INSERT INTO am_original_documents VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
        params![
            original.repository,
            original.connector,
            original.source,
            original.original_sha256,
            original.name,
            original.parser,
            original.text_sha256,
            original.bytes,
            original.at
        ],
    )?;
    Ok(())
}

pub struct StoredOriginal {
    pub sha256: String,
    pub name: String,
    pub parser: String,
    pub bytes: Vec<u8>,
}

pub fn original_document(
    db: &Connection,
    repository: &str,
    source: &str,
    text_sha256: &str,
    original_sha256: &str,
) -> db::Result<Option<StoredOriginal>> {
    db.query_row(
        "SELECT sha256,name,parser,text_sha256,bytes FROM am_original_documents WHERE repository_id=? AND source_id=? AND text_sha256=? AND sha256=? LIMIT 1",
        params![repository, source, text_sha256, original_sha256],
        |row| {
            Ok(StoredOriginal {
                sha256: row.get(0)?,
                name: row.get(1)?,
                parser: row.get(2)?,
                bytes: row.get(4)?,
            })
        },
    )
    .optional()
}

pub fn documents_under(
    db: &Connection,
    connector: &str,
    prefix: &str,
) -> db::Result<Vec<(String, String)>> {
    let mut statement = db.prepare(
        "SELECT id,sha256 FROM am_connector_docs WHERE connector_id=? AND substr(id,1,length(?2))=?2 ORDER BY id",
    )?;
    statement
        .query_map(params![connector, prefix], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect()
}

pub fn versions_seen_by(
    db: &Connection,
    connector: &str,
    at: &str,
) -> db::Result<Vec<(String, String)>> {
    let mut statement = db.prepare(
        "SELECT id,sha256 FROM am_connector_versions WHERE connector_id=? AND created_at<=?",
    )?;
    statement
        .query_map(params![connector, at], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

pub fn has_unredacted_turn(
    db: &Connection,
    table: CaptureTable,
    connector: &str,
    rules_pattern: &str,
) -> db::Result<bool> {
    Ok(!rows(
        db,
        &format!(
            "SELECT 1 AS yes FROM {} WHERE connector_id=? AND {PENDING_TURNS} LIMIT 1",
            capture_table_name(table)
        ),
        params![connector, rules_pattern],
    )?
    .is_empty())
}

pub fn unredacted_documents(
    db: &Connection,
    connector: &str,
    rules_pattern: &str,
) -> db::Result<Vec<String>> {
    Ok(rows(
        db,
        &format!(
            "SELECT id FROM am_connector_docs WHERE connector_id=? AND {PENDING_TURNS} ORDER BY id"
        ),
        params![connector, rules_pattern],
    )?
    .iter()
    .filter_map(|row| row["id"].as_str().map(str::to_string))
    .collect())
}

pub fn document_text(db: &Connection, connector: &str, id: &str) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT content,metadata FROM am_connector_docs WHERE connector_id=? AND id=?",
        params![connector, id],
    )
}

pub fn rewrite_document(
    db: &Connection,
    connector: &str,
    id: &str,
    content: &str,
    sha256: &str,
    metadata: &str,
) -> db::Result<()> {
    db.execute(
        "UPDATE am_connector_docs SET content=?,sha256=?,metadata=? WHERE connector_id=? AND id=?",
        params![content, sha256, metadata, connector, id],
    )?;
    Ok(())
}

pub fn unredacted_staged(
    db: &Connection,
    connector: &str,
    rules_pattern: &str,
) -> db::Result<Vec<Value>> {
    rows(
        db,
        &format!(
            "SELECT scan_id,id,content,metadata FROM am_connector_stage WHERE connector_id=? AND {PENDING_TURNS}"
        ),
        params![connector, rules_pattern],
    )
}

pub fn rewrite_staged(
    db: &Connection,
    connector: &str,
    scan: &str,
    id: &str,
    content: &str,
    sha256: &str,
    metadata: &str,
) -> db::Result<()> {
    db.execute(
        "UPDATE am_connector_stage SET content=?,sha256=?,metadata=? WHERE connector_id=? AND scan_id=? AND id=?",
        params![content, sha256, metadata, connector, scan, id],
    )?;
    Ok(())
}

pub fn version_exists(
    db: &Connection,
    connector: &str,
    document: &str,
    sha256: &str,
) -> db::Result<bool> {
    Ok(!rows(
        db,
        "SELECT 1 AS yes FROM am_connector_versions WHERE connector_id=? AND id=? AND sha256=?",
        params![connector, document, sha256],
    )?
    .is_empty())
}

pub fn drop_version(
    db: &Connection,
    connector: &str,
    document: &str,
    sha256: &str,
) -> db::Result<()> {
    db.execute(
        "DELETE FROM am_connector_versions WHERE connector_id=? AND id=? AND sha256=?",
        params![connector, document, sha256],
    )?;
    Ok(())
}

pub fn rewrite_version(
    db: &Connection,
    connector: &str,
    document: &str,
    old_sha256: &str,
    sha256: &str,
    content: &str,
    metadata: &str,
) -> db::Result<()> {
    db.execute(
        "UPDATE am_connector_versions SET sha256=?,content=?,metadata=? WHERE connector_id=? AND id=? AND sha256=?",
        params![sha256, content, metadata, connector, document, old_sha256],
    )?;
    Ok(())
}

/// The connector store over a SQL database.
pub struct SqlConnectors {
    database: Arc<Database>,
}

impl SqlConnectors {
    pub fn new(database: Arc<Database>) -> Self {
        Self { database }
    }

    fn write<T>(&self, f: impl FnOnce(&Connection) -> db::Result<T>) -> StoreResult<T> {
        let mut db = self.database.connect().map_err(failed)?;
        let transaction = db
            .transaction_with_behavior(db::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let value = f(&transaction).map_err(failed)?;
        transaction.commit().map_err(failed)?;
        let _ = db.bound_wal();
        Ok(value)
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> db::Result<T>) -> StoreResult<T> {
        let db = self.database.connect().map_err(failed)?;
        f(&db).map_err(failed)
    }
}

fn failed(error: db::Error) -> StoreError {
    let text = error.to_string();
    if text.contains("database is locked") {
        StoreError::Busy { retry_after: None }
    } else {
        StoreError::Unavailable(text)
    }
}

fn text(row: &Value, key: &str) -> String {
    row[key].as_str().unwrap_or_default().to_string()
}

fn connector_of(row: &Value) -> Connector {
    Connector {
        id: text(row, "id"),
        repository: text(row, "repository_id"),
        name: text(row, "name"),
        kind: text(row, "kind"),
        state: text(row, "state"),
        generation: row["generation"].as_u64().unwrap_or(0),
        config: text(row, "config"),
        created_at: text(row, "created_at"),
    }
}

fn repository_of(scope: &Scope) -> StoreResult<&str> {
    scope
        .repository
        .as_deref()
        .ok_or_else(|| StoreError::Invalid("a connector call needs a repository".into()))
}

impl ConnectorStore for SqlConnectors {
    fn add(&self, _scope: &Scope, connector: &NewConnector) -> StoreResult<Connector> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        self.write(|db| {
            add_connector(
                db,
                &id,
                &connector.repository,
                &connector.name,
                &connector.kind,
                &connector.config,
                connector.credential.as_deref(),
                &chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            )?;
            Ok(any_connector(db, &connector.repository, &id)?
                .as_ref()
                .map(connector_of))
        })?
        .ok_or_else(|| StoreError::NotFound("connector".into()))
    }

    fn list(
        &self,
        _scope: &Scope,
        repository: &str,
        page: &Page,
        _budget: Budget,
    ) -> StoreResult<Listing<Connector>> {
        let mut items: Vec<Connector> = self
            .read(|db| {
                rows(
                    db,
                    "SELECT * FROM am_connectors WHERE repository_id=? ORDER BY name",
                    [repository],
                )
            })?
            .iter()
            .map(connector_of)
            .skip_while(|c| page.after.as_ref().is_some_and(|after| c.name <= *after))
            .collect();
        let more = items.len() > page.limit;
        items.truncate(page.limit);
        Ok(Listing {
            next: more.then(|| items.last().map(|c| c.name.clone())).flatten(),
            items,
            truncated: None,
        })
    }

    fn get(&self, scope: &Scope, connector: &str) -> StoreResult<Option<Connector>> {
        let repository = repository_of(scope)?;
        self.read(|db| {
            Ok(any_connector(db, repository, connector)?
                .as_ref()
                .map(connector_of))
        })
    }

    fn begin_scan(&self, _scope: &Scope, _connector: &str) -> StoreResult<String> {
        Ok(uuid::Uuid::new_v4().simple().to_string())
    }

    fn stage(
        &self,
        _scope: &Scope,
        connector: &str,
        scan: &str,
        documents: &[StagedDocument],
    ) -> StoreResult<usize> {
        self.write(|db| {
            for document in documents {
                stage_document(
                    db,
                    connector,
                    scan,
                    &document.id,
                    &document.text,
                    &document.sha256,
                    &document.metadata,
                    &document.acl,
                )?;
            }
            Ok(documents.len())
        })
    }

    fn activate(
        &self,
        _scope: &Scope,
        _connector: &str,
        _scan: &str,
        _full: bool,
        _precondition: Precondition,
    ) -> StoreResult<ActivateReport> {
        Err(StoreError::Unsupported(
            "activation swaps generations inside the runtime's sync transaction".into(),
        ))
    }

    fn import_documents(
        &self,
        _scope: &Scope,
        _connector: &str,
        _documents: &[ImportedDocument],
    ) -> StoreResult<ImportReport> {
        Err(StoreError::Unsupported(
            "imports activate inside the runtime's sync transaction".into(),
        ))
    }

    fn versions(
        &self,
        _scope: &Scope,
        connector: &str,
        document: &str,
        page: &Page,
        _budget: Budget,
    ) -> StoreResult<Listing<DocumentVersion>> {
        let mut items: Vec<DocumentVersion> = self
            .read(|db| document_versions(db, connector, document))?
            .iter()
            .enumerate()
            .map(|(index, row)| DocumentVersion {
                document: document.to_string(),
                version: index as u64 + 1,
                sha256: text(row, "sha256"),
                title: serde_json::from_str::<Value>(&text(row, "metadata"))
                    .ok()
                    .and_then(|metadata| metadata["title"].as_str().map(str::to_string)),
                content: text(row, "content"),
                created_at: text(row, "created_at"),
            })
            .filter(|v| {
                page.after
                    .as_ref()
                    .is_none_or(|after| v.version.to_string() > *after)
            })
            .collect();
        let more = items.len() > page.limit;
        items.truncate(page.limit);
        Ok(Listing {
            next: more
                .then(|| items.last().map(|v| v.version.to_string()))
                .flatten(),
            items,
            truncated: None,
        })
    }

    fn sharing(&self, _scope: &Scope, connector: &str) -> StoreResult<Vec<SharingRule>> {
        self.read(|db| {
            rows(
                db,
                "SELECT id,acl FROM am_connector_docs WHERE connector_id=? AND present=1 ORDER BY id",
                [connector],
            )
        })
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    let acl: Value = serde_json::from_str(&text(row, "acl")).unwrap_or(Value::Null);
                    let ids = |key: &str| -> Vec<String> {
                        acl[key]
                            .as_array()
                            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                            .unwrap_or_default()
                    };
                    SharingRule {
                        document: text(row, "id"),
                        credentials: ids("credentials"),
                        principals: ids("principals"),
                    }
                })
                .collect()
        })
    }
}

pub fn connectors_observing(db: &Connection, connector: Option<&str>) -> db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT c.id,c.repository_id,c.config,c.generation,p.workspace_id,w.capability_hash FROM am_connectors c JOIN repo_projects p ON p.id=c.repository_id JOIN workspaces w ON w.id=p.workspace_id WHERE c.state='active' AND json_type(c.config,'$.observe')='object' AND (?1::text IS NULL OR c.id=?1) ORDER BY c.id",
        [connector],
    )
}

impl CaptureStore for Connection {
    fn capture_connector(
        &self,
        repository: &str,
        name: &str,
    ) -> StoreResult<Option<CaptureConnector>> {
        Ok(capture_connector(self, repository, name)
            .map_err(unavailable)?
            .map(|row| CaptureConnector {
                id: text(&row, "id"),
                state: text(&row, "state"),
            }))
    }

    fn capture_connectors(&self, name: &str) -> StoreResult<Vec<CaptureConnectorRef>> {
        Ok(capture_connectors(self, name)
            .map_err(unavailable)?
            .iter()
            .map(|row| CaptureConnectorRef {
                id: text(row, "id"),
                repository: text(row, "repository_id"),
            })
            .collect())
    }

    fn lock_capture_connectors(&self, name: &str) -> StoreResult<()> {
        lock_capture_connectors(self, name).map_err(unavailable)
    }

    fn add_capture_connector(
        &self,
        id: &str,
        repository: &str,
        name: &str,
        config: &str,
        at: &str,
    ) -> StoreResult<()> {
        add_connector(self, id, repository, name, "jsonl", config, None, at).map_err(unavailable)
    }

    fn documents_under(&self, connector: &str, prefix: &str) -> StoreResult<Vec<(String, String)>> {
        documents_under(self, connector, prefix).map_err(unavailable)
    }

    fn has_unredacted_turn(
        &self,
        table: CaptureTable,
        connector: &str,
        rules_pattern: &str,
    ) -> StoreResult<bool> {
        has_unredacted_turn(self, table, connector, rules_pattern).map_err(unavailable)
    }

    fn unredacted_documents(
        &self,
        connector: &str,
        rules_pattern: &str,
    ) -> StoreResult<Vec<String>> {
        unredacted_documents(self, connector, rules_pattern).map_err(unavailable)
    }

    fn turn_text(&self, connector: &str, id: &str) -> StoreResult<Option<TurnText>> {
        Ok(document_text(self, connector, id)
            .map_err(unavailable)?
            .map(|row| TurnText {
                content: text(&row, "content"),
                metadata: text(&row, "metadata"),
            }))
    }

    fn rewrite_turn(
        &self,
        connector: &str,
        id: &str,
        content: &str,
        sha256: &str,
        metadata: &str,
    ) -> StoreResult<()> {
        rewrite_document(self, connector, id, content, sha256, metadata).map_err(unavailable)
    }

    fn unredacted_staged(
        &self,
        connector: &str,
        rules_pattern: &str,
    ) -> StoreResult<Vec<StagedTurn>> {
        Ok(unredacted_staged(self, connector, rules_pattern)
            .map_err(unavailable)?
            .iter()
            .map(|row| StagedTurn {
                scan: text(row, "scan_id"),
                id: text(row, "id"),
                content: text(row, "content"),
                metadata: text(row, "metadata"),
            })
            .collect())
    }

    fn rewrite_staged_turn(
        &self,
        connector: &str,
        scan: &str,
        id: &str,
        content: &str,
        sha256: &str,
        metadata: &str,
    ) -> StoreResult<()> {
        rewrite_staged(self, connector, scan, id, content, sha256, metadata).map_err(unavailable)
    }

    fn turn_versions(&self, connector: &str, document: &str) -> StoreResult<Vec<TurnVersion>> {
        Ok(document_versions(self, connector, document)
            .map_err(unavailable)?
            .iter()
            .map(|row| TurnVersion {
                sha256: text(row, "sha256"),
                content: text(row, "content"),
                metadata: text(row, "metadata"),
                created_at: text(row, "created_at"),
            })
            .collect())
    }

    fn turn_version_exists(
        &self,
        connector: &str,
        document: &str,
        sha256: &str,
    ) -> StoreResult<bool> {
        version_exists(self, connector, document, sha256).map_err(unavailable)
    }

    fn drop_turn_version(&self, connector: &str, document: &str, sha256: &str) -> StoreResult<()> {
        drop_version(self, connector, document, sha256).map_err(unavailable)
    }

    fn rewrite_turn_version(
        &self,
        connector: &str,
        document: &str,
        old_sha256: &str,
        sha256: &str,
        content: &str,
        metadata: &str,
    ) -> StoreResult<()> {
        rewrite_version(
            self, connector, document, old_sha256, sha256, content, metadata,
        )
        .map_err(unavailable)
    }

    fn forget_model_cache(&self, repository: &str) -> StoreResult<()> {
        forget_model_cache(self, repository).map_err(unavailable)
    }
}

pub fn present_document(db: &Connection, connector: &str, id: &str) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT id,content,metadata FROM am_connector_docs WHERE connector_id=? AND id=? AND present=1",
        params![connector, id],
    )
}

pub fn document_is_present(db: &Connection, connector: &str, id: &str) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT id FROM am_connector_docs WHERE connector_id=? AND id=? AND present=1",
        params![connector, id],
    )?
    .is_some())
}

pub fn clear_stage(db: &Connection, connector: &str) -> db::Result<()> {
    db.execute(
        "DELETE FROM am_connector_stage WHERE connector_id=?",
        [connector],
    )?;
    Ok(())
}

pub fn staged_content(
    db: &Connection,
    connector: &str,
    scan: &str,
    id: &str,
) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT content FROM am_connector_stage WHERE connector_id=? AND scan_id=? AND id=?",
        params![connector, scan, id],
    )
}

pub fn drop_staged(db: &Connection, connector: &str, scan: &str, id: &str) -> db::Result<()> {
    db.execute(
        "DELETE FROM am_connector_stage WHERE connector_id=? AND scan_id=? AND id=?",
        params![connector, scan, id],
    )?;
    Ok(())
}

pub fn put_aside_listing(
    db: &Connection,
    connector: &str,
    scan: &str,
    id: &str,
    listing: &str,
    acl: &str,
) -> db::Result<()> {
    db.execute(
        "INSERT INTO am_connector_stage VALUES(?,?,?,?,'','{}',?) ON CONFLICT(connector_id,scan_id,id) DO UPDATE SET content=excluded.content",
        params![connector, scan, id, listing, acl],
    )?;
    Ok(())
}

pub fn set_last_sync(db: &Connection, id: &str, at: &str) -> db::Result<()> {
    db.execute(
        "UPDATE am_connectors SET last_sync=? WHERE id=?",
        params![at, id],
    )?;
    Ok(())
}

pub fn connector_cursor(db: &Connection, id: &str) -> db::Result<Option<Value>> {
    one(db, "SELECT cursor FROM am_connectors WHERE id=?", [id])
}

pub struct StoredTurn {
    pub connector_id: String,
    pub repository_id: String,
    pub id: String,
    pub metadata: String,
}

pub fn turns_with_empty_prompt(
    db: &Connection,
    connector_name: &str,
    empty_prompt: &str,
    kept_marker: &str,
    limit: usize,
) -> db::Result<Vec<StoredTurn>> {
    if !crate::passages::table_exists(db, "am_connector_docs")? {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT d.connector_id,c.repository_id,d.id,d.metadata FROM am_connector_docs d JOIN am_connectors c ON c.id=d.connector_id WHERE c.kind='jsonl' AND c.name=? AND (substr(d.content,1,7)=? OR d.content=?) AND d.metadata NOT LIKE ? ORDER BY d.connector_id,d.id LIMIT {limit}"
    );
    let mut statement = db.prepare(&sql)?;
    let mapped = statement.query_map(
        params![
            connector_name,
            format!("{empty_prompt}\n"),
            empty_prompt,
            format!("%\"{kept_marker}\"%")
        ],
        |row| {
            Ok(StoredTurn {
                connector_id: row.get(0)?,
                repository_id: row.get(1)?,
                id: row.get(2)?,
                metadata: row.get(3)?,
            })
        },
    )?;
    mapped.collect()
}

pub fn decided_memory_revisions(db: &Connection, repository: &str) -> db::Result<Vec<String>> {
    let mut statement = db.prepare(
        "SELECT r.data FROM repo_memory_revisions r JOIN repo_memories m ON m.id=r.memory_id WHERE m.repository_id=? AND m.state IN ('reviewed','retired')",
    )?;
    let mapped = statement.query_map([repository], |row| row.get(0))?;
    mapped.collect()
}

pub fn set_document_metadata(
    db: &Connection,
    connector: &str,
    id: &str,
    metadata: &str,
) -> db::Result<()> {
    db.execute(
        "UPDATE am_connector_docs SET metadata=? WHERE connector_id=? AND id=?",
        params![metadata, connector, id],
    )?;
    Ok(())
}
