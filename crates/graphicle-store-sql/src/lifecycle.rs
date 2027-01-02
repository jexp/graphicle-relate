//! Lifecycle over SQL: certified deletion ("certified forgetting") of
//! connector documents, whole connectors and projects, retention of
//! per-episode graph by-products, backups and the receipt chain that proves
//! every destructive operation.
//!
//! Forgetting removes the originals and every artifact that could carry
//! their information, verifies the result in the same transaction, and
//! stores a hash-chained receipt:
//! - artifacts computed from one source only (observer notes, passage
//!   vectors, single-source extraction drafts) go with that source and stay
//!   otherwise, because their input never contained the forgotten text;
//! - artifacts whose input could have included the forgotten documents
//!   (model caches, served-evidence records, outcomes and hints, reports
//!   and communities, overlay anchors, job history, model drafts built from
//!   retrieval) are removed from the moment those documents first became
//!   visible, and are recomputed on demand without them;
//! - dependency-index entries follow the artifacts they describe.
//!
//! The work is organized as per-domain hooks: [`FORGET_ORDER`] and
//! [`ERASE_ORDER`] are the order tables, each hook one domain's `forget` or
//! `erase` step with its order dependencies declared (`after`), never
//! implied by position. Receipts are built from the hooks' results.
//! [`Lifecycle`] composes the same hooks into the backend-neutral trait
//! operations.
//!
//! The intended result equals a store that never ingested the documents.
//! [`state`] digests a store so the claim can be checked: fork a store
//! before the documents arrive, forget them in one copy, rerun the same
//! work in both, and compare. The state contract is `graphicle.state.v2`:
//! tables with no rows in the project's scope are left out; history is the
//! core's history tables plus those the caller's extensions declare, so one
//! store digests the same whichever edition reads it.
//!
//! Residue is reported, never hidden: records people wrote are not silently
//! destroyed, and the receipt is then not `verified_local`. Receipts
//! outlive projects and never store deleted identifiers, titles or text;
//! documents are named only by one-way hashes, which also stop a later
//! sync re-importing them. Backups taken earlier, provider-side retention
//! of past model requests and copies exported earlier are outside any
//! receipt.
//!
//! Runtime-only concerns stay with the caller, injected as parameters or
//! closures: the extension/compat retained and history table lists, the
//! serving probe (what the memory API still shows), the session tombstone
//! marker, and the in-process feature cache clear.

use crate::connectors::{one, rows};
use crate::db::{Connection, Engine, Value as DbValue, params, params_from_iter};
use graphicle_store::StoreResult;

/// SHA-256 and canonical JSON, byte-identical to the runtime's
/// `graphicle_memory::text` (the receipt chain's digests must recompute
/// equally for receipts written before this move; the dependency would
/// pull the whole memory engine into the SQL crate).
mod text {
    /// Stable hashes independent of a model's JSON field ordering. Array
    /// order is meaningful (procedure steps, citations) and is retained.
    pub fn canonical(value: &serde_json::Value) -> String {
        fn ordered(value: &serde_json::Value) -> serde_json::Value {
            match value {
                serde_json::Value::Object(fields) => {
                    let sorted: std::collections::BTreeMap<_, _> = fields.iter().collect();
                    let object = sorted
                        .into_iter()
                        .map(|(key, value)| (key.clone(), ordered(value)))
                        .collect();
                    serde_json::Value::Object(object)
                }
                serde_json::Value::Array(values) => {
                    serde_json::Value::Array(values.iter().map(ordered).collect())
                }
                _ => value.clone(),
            }
        }
        serde_json::to_string(&ordered(value)).expect("JSON values are serializable")
    }

    pub fn sha256(value: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(value))
    }
}
use graphicle_store::dependencies::{self, DependencyGraph};
use graphicle_store::lifecycle::{
    BackupReport, CacheReport, Covers, DeleteReport, EmbeddedSources, EmbeddingCacheOutcome,
    EmbeddingTexts, EraseReport, EraseScope, ErasedBy, Lifecycle, MemoryLink, NamespaceErase,
    NamespaceReport, Receipt, RetentionPolicy, StoredDocument, TrimReport, VerifyReport,
};
use graphicle_store::observer::ObserverStore;
use graphicle_store::{Effect, Outcome, StoreError};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const CONTRACT: &str = "graphicle.deletion.v1";
pub const STATE_CONTRACT: &str = "graphicle.state.v2";
const RECEIPTS: &str = "am_deletion_receipts";
const TOMBSTONES: &str = "am_forgotten_sources";
/// Whether a row's key or text belongs to the scope being forgotten.
type Matches = fn(&str, &Scope) -> bool;
const FINGERPRINTS: usize = 16;
const FINGERPRINT_BYTES: usize = 48;
const MIN_FINGERPRINT_BYTES: usize = 16;
const MAX_DOCUMENTS: usize = 1000;
/// Most documents one forget request (and one receipt) names.
pub const MAX_SCOPE_DOCUMENTS: usize = MAX_DOCUMENTS;
/// Other sources' originals: identical text there is an independent copy.
const INDEPENDENT: &[&str] = &[
    "repo_objects",
    "repo_chunks",
    "repo_parses",
    "repo_snapshots",
    "repo_heads",
];
/// The core's tables kept by design when a project is deleted: audit
/// trails, and the durable external-cleanup queue that must name the scope
/// until cleanup completes. The caller's installed extensions add theirs.
pub const RETAINED: &[&str] = &["am_identity_audit", "am_projection_cleanup"];
pub const NOT_COVERED: &[&str] = &[
    "backups taken before the deletion",
    "model-provider retention of requests already sent",
    "copies exported from Graphicle before the deletion",
    "wiki files written to project folders on users' computers (.graphicle/wiki/ and .graphicle/wiki/namespaces/<namespace>/)",
    "vectors in a shared embedding cache (GRAPHICLE_EMBEDDING_CACHE) that this process was not given, or of text that was no longer stored",
];
/// The core's records of work and access rather than memory. They are
/// excluded from state equality; residue scans still read them. The
/// caller's installed extensions add theirs.
pub const HISTORY: &[&str] = &[
    "am_jobs",
    "am_model_calls",
    "am_call_reservations",
    "repo_events",
    "repo_syncs",
    "repo_runs",
    "repo_tool_events",
    "am_identity_audit",
    "am_projection_cleanup",
    TOMBSTONES,
    "am_oauth_pending",
    // What Graphicle served (`metering`): counters per day and credential.
    "am_served_usage",
];
/// Columns holding digests of capabilities minted per store (the owner's
/// and granted credentials'). Like minted identifiers, they never take part
/// in state equality.
const MINTED_DIGESTS: &[&str] = &["capability_hash"];
/// Caches whose rows depend on when invalidation happened, not only on the
/// sources. Excluded from state equality; forgetting removes every entry
/// computed while the documents were visible.
/// The passage index is one too: it is derived from the project's files,
/// and its segments follow the order of its syncs.
const CACHES: &[&str] = &[
    "am_model_cache",
    "am_query_cache",
    "am_passage_segments",
    "am_passage_files",
    "am_passage_terms",
];
/// Where a project's folders are on this machine: the folder aliases a
/// local sync records, with canonical paths. Location, not content:
/// excluded from state equality, so two stores that hold the same content
/// digest equally wherever their folders are. Residue scans still read
/// them, and they go with their project.
const LOCATIONS: &[&str] = &["repo_folders"];
/// Sync counters: they count imports, not content.
const COUNTERS: &[(&str, &str)] = &[
    ("am_connectors", "generation"),
    ("am_connectors", "cursor"),
    ("am_connector_docs", "generation"),
    ("am_source_permissions", "generation"),
];
/// Artifacts whose input may include any document visible when they were
/// computed, with the column that dates them. Rows dated at or after the
/// first moment the forgotten documents were visible are removed.
const SINCE_VISIBLE: &[(&str, &str, &str)] = &[
    ("model_cache", "am_model_cache", "created_at"),
    ("preparation_steps", "am_preparation_steps", "created_at"),
    ("reports", "am_reports", "created_at"),
    ("communities", "am_communities", "created_at"),
    ("jobs", "am_jobs", "created_at"),
    ("events", "repo_events", "created_at"),
    ("alias_proposals", "am_alias_proposals", "created_at"),
    ("served", "gf_served", "created_at"),
    ("outcomes", "gf_outcomes", "created_at"),
    ("hints", "gf_hints", "updated_at"),
    ("anchors", "gf_anchor_edges", "created_at"),
    ("overlay_communities", "gf_communities", "created_at"),
    ("overlay_aliases", "gf_alias_proposals", "created_at"),
    // The export index the incremental link pass keeps; the next pass
    // rebuilds it from the graph.
    ("cross_link_state", "gf_cross_link_state", "created_at"),
];
/// Derived rows that may name a memory by id: served-evidence records,
/// outcomes, hints and caches. [`delete_memories`] removes the rows naming
/// a deleted memory; the rest of each table stays.
const NAMES_MEMORIES: &[&str] = &[
    "gf_served",
    "gf_outcomes",
    "gf_hints",
    "am_model_cache",
    "am_query_cache",
];
/// Ids per statement of a scan for memory ids; each id is one parameter.
const IDS_PER_SCAN: usize = 200;

pub(crate) fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

pub(crate) fn id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub(crate) fn digest(v: &Value) -> String {
    text::sha256(text::canonical(v).as_bytes())
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn decode(value: &mut Value, key: &str) -> crate::db::Result<()> {
    if let Some(raw) = value[key].as_str() {
        value[key] = serde_json::from_str(raw)
            .map_err(|e| crate::db::Error::Other(format!("Invalid JSON data: {e}")))?;
    }
    Ok(())
}

fn bad(message: impl Into<String>) -> crate::db::Error {
    crate::db::Error::Other(message.into())
}

fn store_err(error: graphicle_store::StoreError) -> crate::db::Error {
    bad(error.to_string())
}

/// Who a receipt names as its requester: the workspace chain it joins, the
/// credential it records, and the namespace a `memory.delete` scan binds
/// (`Some(bind)`; `None` leaves namespaced tables unrestricted).
#[derive(Clone, Copy)]
pub struct Actor<'a> {
    pub workspace: &'a str,
    pub credential: &'a str,
    pub namespace: Option<Option<&'a str>>,
}

impl Actor<'_> {
    fn from_scope(scope: &graphicle_store::Scope) -> Actor<'_> {
        Actor {
            workspace: &scope.workspace,
            credential: &scope.credential,
            namespace: Some(scope.namespace.as_deref()),
        }
    }
}

/// What one forget request covers: every document of a connector, or named
/// documents of it. Source ids are `connector:<connector>:<document>`,
/// passage identities append `:<byte offset>`, and dependency-index ids of
/// derived artifacts prefix `<repository>:`.
#[derive(Clone, Debug)]
pub struct Scope {
    connector: String,
    documents: Option<BTreeSet<String>>,
}

impl Scope {
    pub fn connector(connector: &str) -> Self {
        Self {
            connector: connector.to_string(),
            documents: None,
        }
    }
    /// Named documents of a connector chosen by the service itself (a
    /// retention plan); callers bound the set to [`MAX_DOCUMENTS`].
    pub fn document_set(connector: &str, documents: BTreeSet<String>) -> Self {
        Self {
            connector: connector.to_string(),
            documents: Some(documents),
        }
    }
    /// The scope an [`EraseScope`] names.
    pub fn erase_scope(target: &EraseScope) -> Self {
        Self {
            connector: target.connector.clone(),
            documents: target.documents.clone(),
        }
    }
    /// The backend-neutral target this scope names (`erase_scope`'s
    /// inverse).
    pub fn target(&self) -> EraseScope {
        EraseScope {
            connector: self.connector.clone(),
            documents: self.documents.clone(),
        }
    }
    /// The document ids a request listed, checked (1–1,000 ids of 1–500
    /// bytes each).
    pub fn checked_documents(connector: &str, documents: &Value) -> crate::db::Result<Self> {
        let listed = documents
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= MAX_DOCUMENTS)
            .ok_or_else(|| bad("document_ids must list 1–1,000 connector document IDs"))?;
        let mut set = BTreeSet::new();
        for value in listed {
            let document = value
                .as_str()
                .filter(|v| !v.is_empty() && v.len() <= 500)
                .ok_or_else(|| bad("Each document ID must be 1–500 bytes"))?;
            set.insert(document.to_string());
        }
        Ok(Self::document_set(connector, set))
    }
    pub fn connector_id(&self) -> &str {
        &self.connector
    }
    pub fn whole(&self) -> bool {
        self.documents.is_none()
    }
    pub fn prefix(&self) -> String {
        format!("connector:{}:", self.connector)
    }
    /// A bare connector document id.
    pub fn document(&self, id: &str) -> bool {
        self.documents.as_ref().is_none_or(|d| d.contains(id))
    }
    /// A source id `connector:<connector>:<document>`.
    pub fn source(&self, id: &str) -> bool {
        id.strip_prefix(&self.prefix())
            .is_some_and(|document| self.document(document))
    }
    /// A passage identity `<source id>:<byte offset>`.
    pub fn passage(&self, id: &str) -> bool {
        id.rsplit_once(':').is_some_and(|(head, tail)| {
            !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) && self.source(head)
        })
    }
    pub fn sources(&self) -> Vec<String> {
        self.documents
            .iter()
            .flatten()
            .map(|d| format!("{}{d}", self.prefix()))
            .collect()
    }
    pub fn hashes(&self) -> Vec<String> {
        self.documents
            .iter()
            .flatten()
            .map(|d| tombstone(&self.connector, d))
            .collect()
    }
    pub fn describe(&self) -> Value {
        json!({"kind":if self.whole() {"connector"} else {"documents"},"connector":self.connector,
            "documents":self.documents.as_ref().map(BTreeSet::len)})
    }
}

/// One-way name of a forgotten document: blocks re-import without keeping
/// its identifier.
fn tombstone(connector: &str, document: &str) -> String {
    digest(&json!({"connector":connector,"document":document}))
}

/// The one-way name receipts give a connector document.
pub fn document_hash(connector: &str, document: &str) -> String {
    tombstone(connector, document)
}

/// One-way name of a removed row key (a memory id, a pruned object).
pub fn key_hash(operation: &str, key: &str) -> String {
    digest(&json!({"operation":operation,"key":key}))
}

/// Whether an incoming connector document was forgotten earlier.
/// `session_marker` is the caller's marker of a captured agent session the
/// document belongs to, when it has one.
pub fn forgotten(
    db: &Connection,
    connector: &str,
    document: &str,
    session_marker: Option<String>,
) -> crate::db::Result<bool> {
    let session = session_marker.map(|marker| tombstone(connector, &marker));
    Ok(one(
        db,
        "SELECT 1 AS yes FROM am_forgotten_sources WHERE connector_id=? AND id_hash IN (?,?) LIMIT 1",
        params![connector, tombstone(connector, document), session],
    )?
    .is_some())
}

/// Block a connector document id before it exists (the later turns of a
/// forgotten agent session) with the same one-way tombstone a forgotten
/// document leaves, so no identifier is kept.
pub fn block(db: &Connection, connector: &str, document: &str) -> crate::db::Result<()> {
    db.execute(
        "INSERT INTO am_forgotten_sources VALUES(?,?,?) ON CONFLICT DO NOTHING",
        params![connector, tombstone(connector, document), now()],
    )?;
    Ok(())
}

struct Table {
    name: String,
    text: Vec<String>,
    columns: BTreeSet<String>,
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn count(
    db: &Connection,
    sql: &str,
    arguments: impl crate::db::Params,
) -> crate::db::Result<usize> {
    Ok(db.query_row(sql, arguments, |r| r.get::<_, i64>(0))? as usize)
}

/// Rowids of the rows a query returns (`SELECT rowid, value …`) whose value
/// satisfies `keep`.
fn select_rowids(
    db: &Connection,
    sql: &str,
    arguments: impl crate::db::Params,
    keep: impl Fn(&str) -> bool,
) -> crate::db::Result<Vec<i64>> {
    let mut statement = db.prepare(sql)?;
    let mut found = statement.query(arguments)?;
    let mut out = Vec::new();
    while let Some(row) = found.next()? {
        let value: Option<String> = row.get(1)?;
        if value.as_deref().is_some_and(&keep) {
            out.push(row.get(0)?);
        }
    }
    Ok(out)
}

fn delete_rowids(db: &Connection, table: &str, rowids: &[i64]) -> crate::db::Result<usize> {
    for rowid in rowids {
        db.execute(&format!("DELETE FROM {table} WHERE rowid=?"), [rowid])?;
    }
    Ok(rowids.len())
}

/// Each table with its definition: on SQLite its schema text, which tells
/// FTS indexes apart; on PostgreSQL, where there are none, no text.
const TABLES_SQL: [&str; 2] = [
    "SELECT name,coalesce(sql,'') AS sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    "SELECT table_name AS name,'' AS sql FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE' ORDER BY table_name",
];

/// The store's tables, by name.
pub fn table_names(db: &Connection) -> crate::db::Result<Vec<String>> {
    if db.engine() == Engine::Sqlite {
        let mut statement = db.prepare_cached(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = statement.query_map([], |r| r.get::<_, String>(0))?;
        return Ok(rows.collect::<std::result::Result<_, _>>()?);
    }
    let mut statement = db.prepare_cached(
        "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE' ORDER BY table_name",
    )?;
    let rows = statement.query_map([], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub fn column_exists(db: &Connection, table: &str, column: &str) -> crate::db::Result<bool> {
    if db.engine() == Engine::Sqlite {
        return Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)",
            params![table, column],
            |r| r.get(0),
        )?);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?)",
        params![table, column],
        |r| r.get(0),
    )?)
}

/// The columns of `table`: `(name, type, primary-key position or 0)`, in
/// order (SQLite's `pragma_table_info`). Types are PostgreSQL's names in
/// SQLite's words where the store uses them (`INTEGER`, `TEXT`, `REAL`,
/// `BLOB`).
pub fn table_columns(
    db: &Connection,
    table: &str,
) -> crate::db::Result<Vec<(String, String, i64)>> {
    if db.engine() == Engine::Sqlite {
        let mut statement = db.prepare_cached("SELECT name,type,pk FROM pragma_table_info(?)")?;
        let rows = statement.query_map([table], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        return Ok(rows.collect::<std::result::Result<_, _>>()?);
    }
    let mut statement = db.prepare_cached(
        "SELECT c.column_name, c.data_type,
                coalesce((SELECT k.ordinal_position FROM information_schema.table_constraints t
                          JOIN information_schema.key_column_usage k ON k.constraint_name=t.constraint_name AND k.table_schema=t.table_schema AND k.table_name=t.table_name
                          WHERE t.table_schema=c.table_schema AND t.table_name=c.table_name AND t.constraint_type='PRIMARY KEY' AND k.column_name=c.column_name),0)
         FROM information_schema.columns c WHERE table_schema=current_schema() AND c.table_name=? ORDER BY c.ordinal_position",
    )?;
    let rows = statement.query_map([table], |r| {
        let kind: String = r.get(1)?;
        let kind = match kind.as_str() {
            "bigint" | "integer" | "smallint" => "INTEGER",
            "double precision" | "real" => "REAL",
            "bytea" => "BLOB",
            _ => "TEXT",
        };
        Ok((
            r.get::<_, String>(0)?,
            kind.to_string(),
            r.get::<_, i64>(2)?,
        ))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// [`table_columns`] as rows `{name, type, pk}`, the shape SQLite's
/// `pragma_table_info` had. The hidden `rowid` is left out, as SQLite left
/// it out.
pub fn table_info(db: &Connection, table: &str) -> crate::db::Result<Vec<Value>> {
    Ok(table_columns(db, table)?
        .into_iter()
        .filter(|(name, _, _)| name != "rowid")
        .map(|(name, kind, pk)| json!({"name":name,"type":kind,"pk":pk}))
        .collect())
}

/// Every ordinary table with its text columns. FTS indexes (derived from
/// repository files only) and the receipts themselves are excluded.
fn tables(db: &Connection) -> crate::db::Result<Vec<Table>> {
    let all = rows(
        db,
        TABLES_SQL[usize::from(db.engine() == Engine::Postgres)],
        [],
    )?;
    let virtual_tables: Vec<&str> = all
        .iter()
        .filter(|t| {
            s(t, "sql")
                .trim_start()
                .to_ascii_uppercase()
                .starts_with("CREATE VIRTUAL TABLE")
        })
        .map(|t| s(t, "name"))
        .collect();
    let mut out = Vec::new();
    for table in &all {
        let name = s(table, "name");
        if name == RECEIPTS
            || virtual_tables
                .iter()
                .any(|v| name == *v || name.starts_with(&format!("{v}_")))
        {
            continue;
        }
        let mut entry = Table {
            name: name.to_string(),
            text: vec![],
            columns: BTreeSet::new(),
        };
        for column in table_info(db, name)? {
            let kind = s(&column, "type").to_ascii_uppercase();
            if kind.is_empty()
                || ["TEXT", "CHAR", "CLOB", "JSON"]
                    .iter()
                    .any(|k| kind.contains(k))
            {
                entry.text.push(s(&column, "name").to_string());
            }
            entry.columns.insert(s(&column, "name").to_string());
        }
        out.push(entry);
    }
    Ok(out)
}

/// The rows of `table` a scan may read: one repository, else one workspace.
fn filter<'a>(
    table: &Table,
    repository: &'a str,
    workspace: &'a str,
) -> Option<(&'static str, &'a str)> {
    if table.columns.contains("repository_id") {
        Some(("repository_id", repository))
    } else if table.columns.contains("workspace_id") {
        Some(("workspace_id", workspace))
    } else if table.columns.contains("workspace") {
        Some(("workspace", workspace))
    } else {
        None
    }
}

/// Scope filter attached to a text scan (`instr_query` / `table_has_rows`).
#[derive(Clone, Copy)]
enum ScanScope<'a> {
    None,
    Column(&'a str, &'a str),
    WorkspaceProjects(&'a str),
}

/// Join `OR` predicates as a balanced binary tree so large scans never
/// exceed SQLite's expression-depth limit (`SQLITE_MAX_EXPR_DEPTH = 1000`).
fn balanced_or(terms: &[String]) -> String {
    match terms {
        [] => "0".to_string(),
        [single] => single.clone(),
        many => {
            let mid = many.len() / 2;
            format!(
                "({} OR {})",
                balanced_or(&many[..mid]),
                balanced_or(&many[mid..])
            )
        }
    }
}

/// `SELECT … WHERE (instr(col, pattern) > 0 OR …) [AND scope] [AND
/// memory_namespace …]` for a table's text columns.
fn instr_query(
    table: &Table,
    select: &str,
    patterns: &[String],
    scope: ScanScope<'_>,
    namespace: Option<Option<&str>>,
) -> (String, Vec<DbValue>) {
    let terms: Vec<String> = table
        .text
        .iter()
        .flat_map(|c| (1..=patterns.len()).map(move |i| format!("instr({},?{i})>0", quote(c))))
        .collect();
    let mut sql = format!(
        "SELECT {select} FROM {} WHERE ({})",
        quote(&table.name),
        balanced_or(&terms)
    );
    let mut values: Vec<DbValue> = patterns.iter().cloned().map(DbValue::Text).collect();
    match scope {
        ScanScope::None => {}
        ScanScope::Column(column, value) => {
            values.push(DbValue::Text(value.to_string()));
            sql.push_str(&format!(" AND {}=?{}", quote(column), values.len()));
        }
        ScanScope::WorkspaceProjects(workspace) => {
            values.push(DbValue::Text(workspace.to_string()));
            sql.push_str(&format!(
                " AND \"repository_id\" IN (SELECT id FROM repo_projects WHERE workspace_id=?{})",
                values.len()
            ));
        }
    }
    if let Some(namespace) = namespace
        && table.columns.contains("memory_namespace")
    {
        values.push(namespace.map_or(DbValue::Null, |ns| DbValue::Text(ns.to_string())));
        sql.push_str(&format!(
            " AND \"memory_namespace\" IS NOT DISTINCT FROM ?{}",
            values.len()
        ));
    }
    (sql, values)
}

/// Whether `table` holds any row inside `scope` (so an empty table skips
/// multi-chunk substring scans).
fn table_has_rows(db: &Connection, table: &Table, scope: ScanScope<'_>) -> crate::db::Result<bool> {
    let (sql, value): (String, Option<&str>) = match scope {
        ScanScope::None => (
            format!("SELECT EXISTS(SELECT 1 FROM {})", quote(&table.name)),
            None,
        ),
        ScanScope::Column(column, value) => (
            format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE {}=?1)",
                quote(&table.name),
                quote(column)
            ),
            Some(value),
        ),
        ScanScope::WorkspaceProjects(workspace) => (
            format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE \"repository_id\" IN (SELECT id FROM repo_projects WHERE workspace_id=?1))",
                quote(&table.name)
            ),
            Some(workspace),
        ),
    };
    let present: bool = match value {
        Some(v) => db.query_row(&sql, [v], |r| r.get(0))?,
        None => db.query_row(&sql, [], |r| r.get(0))?,
    };
    Ok(present)
}

/// Rows whose text columns contain any pattern.
fn matching(
    db: &Connection,
    table: &Table,
    patterns: &[String],
    scope: ScanScope<'_>,
    namespace: Option<Option<&str>>,
) -> crate::db::Result<usize> {
    if table.text.is_empty() || patterns.is_empty() {
        return Ok(0);
    }
    let (sql, values) = instr_query(table, "count(*)", patterns, scope, namespace);
    count(db, &sql, params_from_iter(values))
}

/// Exact references to deleted ids in every table in scope. Tables holding
/// connectors' originals are checked structurally instead. When `namespace`
/// is `Some`, tables carrying a `memory_namespace` column are restricted to
/// that scope so a per-namespace receipt never reports another namespace's
/// rows.
fn references(
    db: &Connection,
    tables: &[Table],
    patterns: &[String],
    (repository, workspace): (&str, &str),
    skip: &[&str],
    skip_repository_tables: bool,
    namespace: Option<Option<&str>>,
) -> crate::db::Result<Value> {
    let mut scanned = 0;
    let mut matches = Vec::new();
    for table in tables {
        if skip.contains(&table.name.as_str())
            || table.columns.contains("connector_id")
            || (skip_repository_tables && table.columns.contains("repository_id"))
        {
            continue;
        }
        scanned += 1;
        let scope = match filter(table, repository, workspace) {
            Some((col, val)) => ScanScope::Column(col, val),
            None => ScanScope::None,
        };
        let rows = matching(db, table, patterns, scope, namespace)?;
        if rows > 0 {
            matches.push(json!({"table":table.name,"rows":rows}));
        }
    }
    Ok(json!({"tables_scanned":scanned,"matches":matches}))
}

/// References to forgotten document ids. A substring hit counts unless it
/// is the start of a longer id of a document that still exists (`a` inside
/// `a:b`).
/// Every text column of a table's row as one text.
fn joined_text(table: &Table) -> String {
    table
        .text
        .iter()
        .map(|c| format!("coalesce(CAST({} AS TEXT),'')", quote(c)))
        .collect::<Vec<_>>()
        .join("||chr(10)||")
}

fn document_references(
    db: &Connection,
    tables: &[Table],
    scope: &Scope,
    existing: &BTreeSet<String>,
    (repository, workspace): (&str, &str),
) -> crate::db::Result<Value> {
    let ids = scope.sources();
    let mut scanned = 0;
    let mut matches = Vec::new();
    for table in tables {
        if table.columns.contains("connector_id") || table.text.is_empty() {
            continue;
        }
        scanned += 1;
        let joined = joined_text(table);
        let scope = match filter(table, repository, workspace) {
            Some((col, val)) => ScanScope::Column(col, val),
            None => ScanScope::None,
        };
        let (sql, values) = instr_query(table, &joined, &ids, scope, None);
        let mut statement = db.prepare(&sql)?;
        let mut found = statement.query(params_from_iter(values))?;
        let mut rows = 0;
        while let Some(row) = found.next()? {
            let text: String = row.get(0)?;
            if names_any(&text, &ids, existing) {
                rows += 1;
            }
        }
        if rows > 0 {
            matches.push(json!({"table":table.name,"rows":rows}));
        }
    }
    Ok(json!({"tables_scanned":scanned,"matches":matches}))
}

fn names_any(text: &str, ids: &[String], existing: &BTreeSet<String>) -> bool {
    ids.iter().any(|id| {
        text.match_indices(id.as_str()).any(|(at, _)| {
            !existing
                .range(id.clone()..)
                .take_while(|e| e.starts_with(id.as_str()))
                .any(|e| e.len() > id.len() && text[at..].starts_with(e.as_str()))
        })
    })
}

/// Verbatim excerpts of deleted text in this project's derived tables.
fn verbatim(
    db: &Connection,
    tables: &[Table],
    fingerprints: &[String],
    repository: &str,
) -> crate::db::Result<Value> {
    let mut scanned = 0;
    let mut matches = Vec::new();
    for table in tables {
        if !table.columns.contains("repository_id")
            || table.columns.contains("connector_id")
            || INDEPENDENT.contains(&table.name.as_str())
        {
            continue;
        }
        scanned += 1;
        let rows = matching(
            db,
            table,
            fingerprints,
            ScanScope::Column("repository_id", repository),
            None,
        )?;
        if rows > 0 {
            matches.push(json!({"table":table.name,"rows":rows}));
        }
    }
    Ok(json!({"fingerprints":fingerprints.len(),"tables_scanned":scanned,"matches":matches}))
}

/// A middle window of the longest run of characters that no JSON encoder
/// escapes, so a copy is found inside serialized columns too.
fn excerpt(content: &str) -> Option<String> {
    let safe = |c: char| c.is_ascii() && !c.is_ascii_control() && c != '"' && c != '\\';
    let mut best = (0, 0);
    let mut start = None;
    for (i, c) in content.char_indices().chain([(content.len(), '\n')]) {
        match (safe(c), start) {
            (true, None) => start = Some(i),
            (false, Some(a)) => {
                if i - a > best.1 - best.0 {
                    best = (a, i);
                }
                start = None;
            }
            _ => {}
        }
    }
    let run = content[best.0..best.1].trim();
    let offset = run.len().saturating_sub(FINGERPRINT_BYTES) / 2;
    let window = run[offset..(offset + FINGERPRINT_BYTES).min(run.len())].trim();
    (window.len() >= MIN_FINGERPRINT_BYTES
        && window.chars().filter(char::is_ascii_alphanumeric).count() >= 8)
        .then(|| window.to_string())
}

/// Whether deleted rows are overwritten where they were stored. SQLite
/// stores run with `secure_delete`, which zeroes deleted content in the
/// database pages, and [`checkpoint`] then truncates the write-ahead log.
/// PostgreSQL keeps a deleted row's bytes in the table's free space, the
/// server's write-ahead log and any WAL archive or base backup until they
/// are reused or expire, so on PostgreSQL this is false: the receipt says
/// so rather than claim it ([`checkpoint`] vacuums the tables).
fn secure_delete(db: &Connection) -> crate::db::Result<bool> {
    if db.engine() == Engine::Postgres {
        return Ok(false);
    }
    Ok(db.query_row("PRAGMA secure_delete", [], |r| r.get::<_, i64>(0))? == 1)
}

fn external(db: &Connection, repository: &str) -> crate::db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT id,kind,revision,state FROM am_projection_cleanup WHERE scope=? ORDER BY kind,id",
        [repository],
    )
}

/// A captured external cleanup is done once its row completed at (or
/// after) the captured revision; revisions only grow.
pub fn external_now(db: &Connection, captured: &Value) -> crate::db::Result<(Vec<Value>, bool)> {
    let mut pending = false;
    let mut out = Vec::new();
    for cleanup in captured.as_array().into_iter().flatten() {
        let row = one(
            db,
            "SELECT revision,state,error FROM am_projection_cleanup WHERE id=?",
            [s(cleanup, "id")],
        )?;
        let done = row.as_ref().is_some_and(|r| {
            r["state"] == "complete" && r["revision"].as_i64() >= cleanup["revision"].as_i64()
        });
        pending |= !done;
        out.push(json!({"id":cleanup["id"],"kind":cleanup["kind"],"captured_revision":cleanup["revision"],
            "state":row.as_ref().map_or(json!("unknown"),|r|r["state"].clone()),"error":row.map_or(Value::Null,|r|r["error"].clone()),"complete":done}));
    }
    Ok((out, pending))
}

fn empty(scan: &Value) -> bool {
    scan["matches"].as_array().is_some_and(Vec::is_empty)
}

fn cites(data: &str, scope: &Scope) -> bool {
    serde_json::from_str::<Value>(data).is_ok_and(|d| {
        d["native_sources"]
            .as_object()
            .is_some_and(|m| m.keys().any(|k| scope.source(k)))
    })
}

fn lists(list: &str, scope: &Scope) -> bool {
    serde_json::from_str::<Vec<Value>>(list).is_ok_and(|v| {
        v.iter()
            .any(|x| x.as_str().is_some_and(|i| scope.source(i)))
    })
}

/// A dependency-index id `<repository>:<…>` of an artifact derived from a
/// forgotten document: its observer note or one of its passage embeddings.
fn derived(repository: &str, scope: &Scope, kind: &str, id: &str) -> bool {
    let Some(rest) = id
        .strip_prefix(repository)
        .and_then(|r| r.strip_prefix(':'))
    else {
        return false;
    };
    match kind {
        graphicle_store::observer::NOTE => scope.source(rest),
        dependencies::EMBEDDING => scope.passage(rest),
        _ => false,
    }
}

fn index_edges(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &Scope,
) -> crate::db::Result<Vec<i64>> {
    let mut out = Vec::new();
    for row in rows(
        db,
        "SELECT rowid,dependent_kind,dependent_id,source_kind,source_id FROM gf_dependencies WHERE workspace=?",
        [workspace],
    )? {
        if (row["source_kind"] == dependencies::DOCUMENT && scope.source(s(&row, "source_id")))
            || derived(
                repository,
                scope,
                s(&row, "dependent_kind"),
                s(&row, "dependent_id"),
            )
        {
            out.push(row["rowid"].as_i64().unwrap_or_default());
        }
    }
    Ok(out)
}

fn index_markers(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &Scope,
) -> crate::db::Result<Vec<i64>> {
    let mut out = Vec::new();
    for row in rows(
        db,
        "SELECT rowid,kind,id FROM gf_stale WHERE workspace=?",
        [workspace],
    )? {
        // A forgotten document's own marker of a walk that stopped at the
        // limit (`INCOMPLETE`, keyed by `incomplete_id` of the document or
        // of its permission source) goes too.
        if derived(repository, scope, s(&row, "kind"), s(&row, "id"))
            || (row["kind"] == dependencies::INCOMPLETE
                && [dependencies::DOCUMENT, dependencies::SOURCE]
                    .iter()
                    .any(|kind| {
                        s(&row, "id")
                            .strip_prefix(*kind)
                            .and_then(|rest| rest.strip_prefix(':'))
                            .is_some_and(|id| scope.source(id))
                    }))
        {
            out.push(row["rowid"].as_i64().unwrap_or_default());
        }
    }
    Ok(out)
}

/// Rows derived from or naming the forgotten documents, by kind.
fn source_rows(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &Scope,
) -> crate::db::Result<BTreeMap<&'static str, usize>> {
    let connector = scope.connector.as_str();
    let mut out = BTreeMap::new();
    if scope.whole() {
        out.insert(
            "connector",
            count(
                db,
                "SELECT count(*) FROM am_connectors WHERE id=?",
                [connector],
            )?,
        );
    }
    for (name, table, column) in [
        ("documents", "am_connector_docs", "id"),
        ("versions", "am_connector_versions", "id"),
        ("staged", "am_connector_stage", "id"),
        ("permissions", "am_source_permissions", "source_id"),
    ] {
        let found = select_rowids(
            db,
            &format!("SELECT rowid,{column} FROM {table} WHERE connector_id=?"),
            [connector],
            |v| scope.document(v),
        )?;
        out.insert(name, found.len());
    }
    let per_repository: [(&'static str, &str, Matches); 13] = [
        (
            "originals",
            "SELECT rowid,source_id FROM am_original_documents WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        (
            "memories",
            "SELECT rowid,data FROM repo_memories WHERE repository_id=?",
            cites,
        ),
        (
            "observer_notes",
            "SELECT rowid,source_id FROM am_observer_notes WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        (
            "observer_reflections",
            "SELECT rowid,sources FROM am_observer_reflections WHERE repository_id=?",
            lists,
        ),
        (
            "vectors",
            "SELECT rowid,identity FROM am_vectors WHERE repository_id=?",
            |v, sc| sc.passage(v),
        ),
        (
            "document_reads",
            "SELECT rowid,source_id FROM am_document_reads WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        (
            "anchors",
            "SELECT rowid,json_extract(attributes,'$.document_id') FROM gf_anchor_edges WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        (
            "hints",
            "SELECT rowid,target FROM gf_hints WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        // A forgotten document's mention links and what they
        // were computed from.
        (
            "doc_links",
            "SELECT rowid,document_id FROM gf_doc_links WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        (
            "doc_link_sources",
            "SELECT rowid,document_id FROM gf_doc_link_sources WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        (
            "doc_link_baselines",
            "SELECT rowid,document_id FROM gf_doc_mention_baselines WHERE repository_id=?",
            |v, sc| sc.source(v),
        ),
        (
            "served",
            "SELECT rowid,served FROM gf_served WHERE repository_id=?",
            lists,
        ),
        (
            "outcomes",
            "SELECT rowid,targets FROM gf_outcomes WHERE repository_id=?",
            lists,
        ),
    ];
    for (name, sql, keep) in per_repository {
        let found = select_rowids(db, sql, [repository], |v| keep(v, scope))?;
        out.insert(name, found.len());
    }
    out.insert(
        "dependency_edges",
        index_edges(db, workspace, repository, scope)?.len(),
    );
    out.insert(
        "stale_markers",
        index_markers(db, workspace, repository, scope)?.len(),
    );
    Ok(out)
}

/// Rows of the artifacts listed in [`SINCE_VISIBLE`] dated from `since`
/// (and before `until`, when given).
fn since_visible(
    db: &Connection,
    repository: &str,
    since: Option<&str>,
    until: Option<&str>,
) -> crate::db::Result<BTreeMap<&'static str, usize>> {
    let mut out = BTreeMap::new();
    for (name, table, column) in SINCE_VISIBLE {
        let n = match since {
            None => 0,
            Some(since) => count(
                db,
                &format!(
                    "SELECT count(*) FROM {table} WHERE repository_id=?1 AND {column}>=?2 AND (?3::text IS NULL OR {column}<?3)"
                ),
                params![repository, since, until],
            )?,
        };
        out.insert(*name, n);
    }
    Ok(out)
}

/// What a forget request must cover, captured before anything is removed.
pub struct Plan {
    scope: Scope,
    since: Option<String>,
    sources: usize,
    sources_digest: String,
    texts: usize,
    fingerprints: Vec<String>,
    rows: BTreeMap<&'static str, usize>,
    visible_since: BTreeMap<&'static str, usize>,
}

impl Plan {
    /// When the forgotten documents first became visible (their first
    /// imported version); `None` if they never were.
    pub fn since(&self) -> Option<&str> {
        self.since.as_deref()
    }
    pub fn sources(&self) -> usize {
        self.sources
    }
    /// Cover only the records that name the documents ([`forget_naming`]),
    /// not every record made while they were visible.
    pub fn by_name(&mut self) {
        self.since = None;
        for rows in self.visible_since.values_mut() {
            *rows = 0;
        }
    }
    /// Rows forgetting would remove, per table (originals and
    /// single-source artifacts).
    pub fn rows(&self) -> &BTreeMap<&'static str, usize> {
        &self.rows
    }
    /// Derived rows computed while the documents were visible, per kind.
    pub fn visible_since(&self) -> &BTreeMap<&'static str, usize> {
        &self.visible_since
    }
}

pub fn plan(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &Scope,
) -> crate::db::Result<Plan> {
    let prefix = scope.prefix();
    let mut sources = BTreeSet::new();
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    for table in [
        "am_connector_docs",
        "am_connector_versions",
        "am_connector_stage",
    ] {
        for row in rows(
            db,
            &format!("SELECT id,sha256,content FROM {table} WHERE connector_id=?"),
            [&scope.connector],
        )? {
            if !scope.document(s(&row, "id")) {
                continue;
            }
            sources.insert((
                format!("{prefix}{}", s(&row, "id")),
                s(&row, "sha256").to_string(),
            ));
            texts
                .entry(s(&row, "sha256").to_string())
                .or_insert_with(|| s(&row, "content").to_string());
        }
    }
    for row in rows(
        db,
        "SELECT source_id,sha256 FROM am_original_documents WHERE repository_id=?",
        [repository],
    )? {
        if scope.source(s(&row, "source_id")) {
            sources.insert((
                s(&row, "source_id").to_string(),
                s(&row, "sha256").to_string(),
            ));
        }
    }
    let mut since: Option<String> = None;
    for row in rows(
        db,
        "SELECT id,created_at FROM am_connector_versions WHERE connector_id=?",
        [&scope.connector],
    )? {
        let stamp = s(&row, "created_at");
        if scope.document(s(&row, "id")) && since.as_deref().is_none_or(|first| stamp < first) {
            since = Some(stamp.to_string());
        }
    }
    // Content hashes order the sample, so it is deterministic but unbiased.
    let fingerprints: Vec<String> = texts
        .values()
        .filter_map(|t| excerpt(t))
        .take(FINGERPRINTS)
        .collect();
    Ok(Plan {
        scope: scope.clone(),
        sources: sources.len(),
        sources_digest: digest(&json!(sources)),
        texts: texts.len(),
        fingerprints,
        rows: source_rows(db, workspace, repository, scope)?,
        visible_since: since_visible(db, repository, since.as_deref(), None)?,
        since,
    })
}

/// One domain of a lifecycle operation, in declared order: `after` names
/// the domains whose hooks must run first (they remove what this hook's
/// rows were derived from). The order tables [`FORGET_ORDER`] and
/// [`ERASE_ORDER`] are the declaration; [`forget`] and [`erase`] run them,
/// and the receipts are built from the hooks' results.
pub struct Hook {
    pub domain: &'static str,
    pub after: &'static [&'static str],
}

/// The forget order: single-source artifacts first (memories, whose claims
/// and pins cascade; observer notes and reflections; passage vectors), then
/// what was computed while the documents were visible, then the dependency
/// index that describes it all, and invalidation last.
pub const FORGET_ORDER: &[Hook] = &[
    Hook {
        domain: "memories",
        after: &[],
    },
    Hook {
        domain: "observer_reflections",
        after: &[],
    },
    Hook {
        domain: "observer_notes",
        after: &[],
    },
    Hook {
        domain: "vectors",
        after: &["memories"],
    },
    Hook {
        domain: "document_reads",
        after: &["memories"],
    },
    Hook {
        domain: "since_visible",
        after: &[],
    },
    Hook {
        domain: "anchors",
        after: &[],
    },
    Hook {
        domain: "hints",
        after: &[],
    },
    Hook {
        domain: "doc_links",
        after: &[],
    },
    Hook {
        domain: "served_outcomes",
        after: &[],
    },
    Hook {
        domain: "dependency_index",
        after: &[
            "observer_notes",
            "vectors",
            "document_reads",
            "since_visible",
            "anchors",
            "hints",
            "doc_links",
        ],
    },
    Hook {
        domain: "entities",
        after: &["memories"],
    },
    Hook {
        domain: "invalidate",
        after: &["dependency_index", "entities"],
    },
];

/// The erase order: the connector's own rows (or the whole connector),
/// then its originals, then the tombstones that block re-import.
pub const ERASE_ORDER: &[Hook] = &[
    Hook {
        domain: "connector_rows",
        after: &[],
    },
    Hook {
        domain: "originals",
        after: &["connector_rows"],
    },
    Hook {
        domain: "tombstones",
        after: &["originals"],
    },
];

/// A model draft written while the forgotten documents were visible,
/// whatever sources it cites. An agent's unreviewed proposal
/// (`memory.propose`) counts as a model draft: the agent may have read the
/// forgotten documents through recall. (Single-source drafts of other
/// sources that compact extraction wrote are kept; compact extraction is
/// not supported, unit `compact-extraction`.)
fn drafted_while_visible(record: &Value, since: &str) -> bool {
    s(record, "created_at") >= since
        && !["reviewed", "retired"].contains(&s(record, "state"))
        && ["unreviewed_model_interpretation", "agent_proposed_draft"]
            .contains(&s(&record["data"], "authority"))
}

/// Memories citing the documents in any revision, model drafts written
/// while they were visible, and memories that depend on either.
fn forget_memories(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &Scope,
    since: Option<&str>,
    cache: &mut dyn EmbeddingTexts,
) -> crate::db::Result<BTreeSet<String>> {
    use dependencies::{EMBEDDING, MEMORY};
    let mut records = rows(
        db,
        "SELECT * FROM repo_memories WHERE repository_id=?",
        [repository],
    )?;
    let mut removed = BTreeSet::new();
    let direct = |data: &Value| {
        data["native_sources"]
            .as_object()
            .is_some_and(|d| d.keys().any(|k| scope.source(k)))
    };
    for record in &mut records {
        decode(record, "data")?;
        let identifier = s(record, "id").to_string();
        if direct(&record["data"]) || since.is_some_and(|t| drafted_while_visible(record, t)) {
            removed.insert(identifier.clone());
        }
        for revision in rows(
            db,
            "SELECT data FROM repo_memory_revisions WHERE memory_id=?",
            [&identifier],
        )? {
            let mut prior: Value = serde_json::from_str(s(&revision, "data"))
                .map_err(|e| bad(format!("Invalid JSON data: {e}")))?;
            decode(&mut prior, "data")?;
            if direct(&prior["data"]) {
                removed.insert(identifier.clone());
            }
        }
    }
    loop {
        let before = removed.len();
        for record in &records {
            let data = &record["data"];
            if data["notes"]
                .as_object()
                .is_some_and(|d| d.keys().any(|k| removed.contains(k)))
                || removed.contains(s(&data["historical_target"], "memory_id"))
            {
                removed.insert(s(record, "id").to_string());
            }
        }
        if removed.len() == before {
            break;
        }
    }
    for identifier in &removed {
        cache
            .memory(&memory_revisions(db, identifier)?)
            .map_err(store_err)?;
        db.execute(
            "DELETE FROM repo_memories WHERE repository_id=? AND id=?",
            params![repository, identifier],
        )?;
        db.forget_dependent(workspace, (MEMORY, identifier))
            .map_err(store_err)?;
        db.clear_stale(workspace, (MEMORY, identifier))
            .map_err(store_err)?;
        let passage = format!("memory:{identifier}");
        db.execute(
            "DELETE FROM am_vectors WHERE repository_id=? AND identity=?",
            params![repository, passage],
        )?;
        let key = format!("{repository}:{passage}");
        db.forget_dependent(workspace, (EMBEDDING, &key))
            .map_err(store_err)?;
        db.clear_stale(workspace, (EMBEDDING, &key))
            .map_err(store_err)?;
    }
    Ok(removed)
}

/// Delete `memory_id` and every visible memory that depends on it — notes
/// naming it, historical versions targeting it, transitively — with their
/// revisions and claims (cascaded), vectors, dependency-index entries and
/// the derived rows ([`NAMES_MEMORIES`]) that name them. Returns the
/// removed ids and per-table counts; the caller signs [`rows_receipt`].
pub fn delete_memories(
    db: &Connection,
    workspace: &str,
    repository: &str,
    visible: &[MemoryLink],
    memory_id: &str,
    namespace: Option<Option<&str>>,
    cache: &mut dyn EmbeddingTexts,
) -> crate::db::Result<(BTreeSet<String>, BTreeMap<String, usize>)> {
    let mut removed = BTreeSet::from([memory_id.to_string()]);
    loop {
        let before = removed.len();
        for record in visible {
            if record.notes.iter().any(|k| removed.contains(k))
                || record
                    .historical_target
                    .as_ref()
                    .is_some_and(|target| removed.contains(target))
            {
                removed.insert(record.id.clone());
            }
        }
        if removed.len() == before {
            break;
        }
    }
    let keys: Vec<String> = removed.iter().cloned().collect();
    // How many entries went is not told: the cache is shared, and the number
    // would say whether somebody else has embedded the same text.
    for identifier in &keys {
        cache
            .memory(&memory_revisions(db, identifier)?)
            .map_err(store_err)?;
    }
    cache.remove().map_err(store_err)?;
    let mut counts = BTreeMap::new();
    let mut revisions = 0usize;
    let mut claims = 0usize;
    let mut vectors = 0usize;
    let mut pins = 0usize;
    for identifier in &removed {
        revisions += count(
            db,
            "SELECT count(*) FROM repo_memory_revisions WHERE memory_id=?",
            [identifier],
        )?;
        // The memory's pinned or pending quotes go with it.
        pins += count(
            db,
            "SELECT count(*) FROM gf_symbol_pins WHERE repository_id=? AND memory_id=?",
            params![repository, identifier],
        )?;
        claims += count(
            db,
            "SELECT count(*) FROM am_claims WHERE repository_id=? AND memory_id=?",
            params![repository, identifier],
        )?;
        db.execute(
            "DELETE FROM repo_memories WHERE repository_id=? AND id=?",
            params![repository, identifier],
        )?;
        let passage = format!("memory:{identifier}");
        vectors += db.execute(
            "DELETE FROM am_vectors WHERE repository_id=? AND identity=?",
            params![repository, passage],
        )?;
    }
    counts.insert("repo_memories".to_string(), removed.len());
    counts.insert("repo_memory_revisions".to_string(), revisions);
    counts.insert("am_claims".to_string(), claims);
    counts.insert("am_vectors".to_string(), vectors);
    if pins > 0 {
        counts.insert("gf_symbol_pins".to_string(), pins);
    }
    strip_memory_references(db, workspace, repository, &keys, namespace, &mut counts)?;
    Ok((removed, counts))
}

/// Remove what still names the memories `keys` of `repository` once they
/// are deleted: their dependency-index entries and their passages' (and
/// their stale marks), and the derived rows that name them
/// ([`NAMES_MEMORIES`]), counted per table into `counts`
/// ([`delete_memories`]; also every memory of a deleted namespace). When
/// `namespace` is `Some`, namespaced tables in [`NAMES_MEMORIES`]
/// (`am_model_cache`, `am_query_cache`) are restricted to that namespace
/// only.
pub fn strip_memory_references(
    db: &Connection,
    workspace: &str,
    repository: &str,
    keys: &[String],
    namespace: Option<Option<&str>>,
    counts: &mut BTreeMap<String, usize>,
) -> crate::db::Result<()> {
    use dependencies::{EMBEDDING, MEMORY};
    for identifier in keys {
        db.forget_dependent(workspace, (MEMORY, identifier))
            .map_err(store_err)?;
        db.clear_stale(workspace, (MEMORY, identifier))
            .map_err(store_err)?;
        let key = format!("{repository}:memory:{identifier}");
        db.forget_dependent(workspace, (EMBEDDING, &key))
            .map_err(store_err)?;
        db.clear_stale(workspace, (EMBEDDING, &key))
            .map_err(store_err)?;
    }
    let catalog = tables(db)?;
    for name in NAMES_MEMORIES {
        let Some(table) = catalog.iter().find(|t| t.name == *name) else {
            continue;
        };
        if table.text.is_empty() {
            continue;
        }
        let scope = match filter(table, repository, workspace) {
            Some((col, val)) => ScanScope::Column(col, val),
            None => ScanScope::None,
        };
        if !table_has_rows(db, table, scope)? {
            continue;
        }
        let mut deleted = 0;
        for chunk in keys.chunks(IDS_PER_SCAN) {
            let (sql, values) = instr_query(table, "rowid", chunk, scope, namespace);
            let rowids: Vec<i64> = {
                let mut statement = db.prepare(&sql)?;
                let found =
                    statement.query_map(params_from_iter(values), |r| r.get::<_, i64>(0))?;
                found.collect::<std::result::Result<_, _>>()?
            };
            deleted += delete_rowids(db, &quote(name), &rowids)?;
        }
        if deleted > 0 {
            *counts.entry(name.to_string()).or_default() += deleted;
        }
    }
    Ok(())
}

/// Rows still holding any of the deleted memories, per table (all zero
/// after [`delete_memories`]).
pub fn memory_rows(
    db: &Connection,
    repository: &str,
    ids: &[String],
) -> crate::db::Result<BTreeMap<String, usize>> {
    let mut out = BTreeMap::new();
    for (table, sql) in [
        (
            "repo_memories",
            "SELECT count(*) FROM repo_memories WHERE repository_id=?1 AND id=?2",
        ),
        (
            "repo_memory_revisions",
            "SELECT count(*) FROM repo_memory_revisions WHERE memory_id=?2",
        ),
        (
            "am_claims",
            "SELECT count(*) FROM am_claims WHERE repository_id=?1 AND memory_id=?2",
        ),
        (
            "am_vectors",
            "SELECT count(*) FROM am_vectors WHERE repository_id=?1 AND identity='memory:'||?2",
        ),
        (
            "gf_symbol_pins",
            "SELECT count(*) FROM gf_symbol_pins WHERE repository_id=?1 AND memory_id=?2",
        ),
    ] {
        let mut total = 0;
        for id in ids {
            total += count(db, sql, params![repository, id])?;
        }
        // Listed only when a deleted memory's pin remains.
        if table == "gf_symbol_pins" && total == 0 {
            continue;
        }
        out.insert(table.to_string(), total);
    }
    Ok(out)
}

/// An event of a repository (its memory namespace unset: lifecycle events
/// are the owner's).
pub(crate) fn event(
    db: &Connection,
    repository: &str,
    kind: &str,
    value: Value,
) -> crate::db::Result<()> {
    db.execute(
        "INSERT INTO repo_events(repository_id,kind,data,created_at,memory_namespace) VALUES(?,?,?,?,?)",
        params![repository, kind, value.to_string(), now(), DbValue::Null],
    )?;
    Ok(())
}

/// Queue the durable cleanup of a repository's published projections
/// (`neo4j`, `qdrant`), as every source-affecting change does.
pub(crate) fn enqueue_projection_cleanup(
    db: &Connection,
    repository: &str,
    reason: &str,
) -> crate::db::Result<()> {
    use graphicle_store::caches::VectorIndex;
    use graphicle_store::project::ProjectDirectory;
    use graphicle_store::projection::{CleanupRequest, ProjectionCleanup};
    let Some(workspace) = db.project_workspace(repository).map_err(store_err)? else {
        return Ok(());
    };
    for kind in ["neo4j", "qdrant"] {
        let Some(config) = db.backend_config(repository, kind).map_err(store_err)? else {
            continue;
        };
        let config: Value =
            serde_json::from_str(&config).map_err(|e| bad(format!("Invalid JSON data: {e}")))?;
        let mut address = config.clone();
        if let Some(map) = address.as_object_mut() {
            map.remove("credential_ref");
        }
        db.enqueue_cleanup(&CleanupRequest {
            id: &id(),
            workspace: &workspace,
            scope: repository,
            kind,
            config: &config.to_string(),
            config_hash: &digest(&address),
            reason,
            stamp: &now(),
        })
        .map_err(store_err)?;
    }
    Ok(())
}

/// What a source-affecting change does to derived state: queue the
/// external cleanup and drop the cached answers. The caller clears its
/// in-process feature cache itself (it is not storage).
pub fn invalidate(db: &Connection, repository: &str) -> crate::db::Result<()> {
    enqueue_projection_cleanup(db, repository, "source_or_permission_state_changed")?;
    db.execute(
        "DELETE FROM am_query_cache WHERE repository_id=?",
        [repository],
    )?;
    Ok(())
}

/// The shared state the forget hooks read and fill: the scope, and the
/// receipt's `removed.derived` document as it accumulates hook results.
struct Forget<'a> {
    workspace: &'a str,
    repository: &'a str,
    scope: &'a Scope,
    since: Option<&'a str>,
    /// The memories the `memories` hook removed (their ids feed
    /// `document_reads`: an extraction read whose drafts went runs again).
    memories: BTreeSet<String>,
    /// Claims and memories the `memories` hook lost.
    lost: Vec<String>,
    symbol_pins: usize,
    removed: Value,
    cache: &'a mut dyn EmbeddingTexts,
}

fn forget_hook_memories(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    let claims = || -> crate::db::Result<BTreeSet<String>> {
        Ok(rows(
            db,
            "SELECT id FROM am_claims WHERE repository_id=?",
            [state.repository],
        )?
        .iter()
        .map(|r| s(r, "id").to_string())
        .collect())
    };
    let pins = || {
        count(
            db,
            "SELECT count(*) FROM gf_symbol_pins WHERE repository_id=?",
            [state.repository],
        )
    };
    let claims_before = claims()?;
    let pins_before = pins()?;
    state.memories = forget_memories(
        db,
        state.workspace,
        state.repository,
        state.scope,
        state.since,
        &mut *state.cache,
    )?;
    // The forgotten memories' symbol pins went with them.
    state.symbol_pins = pins_before.saturating_sub(pins()?);
    state.lost = claims_before
        .difference(&claims()?)
        .cloned()
        .chain(state.memories.iter().cloned())
        .collect();
    state.removed["memories"] = json!(state.memories.len());
    if state.symbol_pins > 0 {
        state.removed["symbol_pins"] = json!(state.symbol_pins);
    }
    Ok(())
}

fn forget_hook_reflections(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    // A reflection consumed many sources; any forgotten one removes it.
    let found = select_rowids(
        db,
        "SELECT rowid,sources FROM am_observer_reflections WHERE repository_id=?",
        [state.repository],
        |v| lists(v, state.scope),
    )?;
    state.removed["observer_reflections"] =
        json!(delete_rowids(db, "am_observer_reflections", &found)?);
    Ok(())
}

fn forget_hook_notes(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    // Single-source artifacts of the forgotten documents.
    let mut notes = 0;
    for row in rows(
        db,
        "SELECT source_id FROM am_observer_notes WHERE repository_id=?",
        [state.repository],
    )? {
        if state.scope.source(s(&row, "source_id")) {
            let source = s(&row, "source_id");
            notes += crate::observer::SqlObserver(db)
                .forget_source(state.repository, source)
                .map_err(store_err)?;
            let artifact = format!("{}:{source}", state.repository);
            db.forget_dependent(
                state.workspace,
                (graphicle_store::observer::NOTE, &artifact),
            )
            .map_err(store_err)?;
            db.clear_stale(
                state.workspace,
                (graphicle_store::observer::NOTE, &artifact),
            )
            .map_err(store_err)?;
        }
    }
    state.removed["observer_notes"] = json!(notes);
    Ok(())
}

fn forget_hook_vectors(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    let found = select_rowids(
        db,
        "SELECT rowid,identity FROM am_vectors WHERE repository_id=?",
        [state.repository],
        |v| state.scope.passage(v),
    )?;
    state.removed["vectors"] = json!(delete_rowids(db, "am_vectors", &found)?);
    Ok(())
}

fn forget_hook_reads(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    // An extraction read whose drafts were just removed must run again.
    let found = select_rowids(
        db,
        "SELECT rowid,source_id||chr(10)||claim_ids FROM am_document_reads WHERE repository_id=?",
        [state.repository],
        |v| {
            let (source, claims) = v.split_once('\n').unwrap_or((v, ""));
            state.scope.source(source) || state.lost.iter().any(|id| claims.contains(id.as_str()))
        },
    )?;
    state.removed["document_reads"] = json!(delete_rowids(db, "am_document_reads", &found)?);
    Ok(())
}

fn forget_hook_since_visible(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    // Artifacts computed while the documents were visible.
    let mut visible_since = BTreeMap::new();
    if let Some(since) = state.since {
        // Cached answers: their index entries go with them.
        for row in rows(
            db,
            "SELECT dependent_id FROM gf_dependencies WHERE workspace=?1 AND dependent_kind=?2 AND substr(dependent_id,1,length(?3))=?3 AND recorded_at>=?4",
            params![
                state.workspace,
                dependencies::ANSWER,
                format!("{}:", state.repository),
                since
            ],
        )? {
            let key = s(&row, "dependent_id");
            db.forget_dependent(state.workspace, (dependencies::ANSWER, key))
                .map_err(store_err)?;
            db.clear_stale(state.workspace, (dependencies::ANSWER, key))
                .map_err(store_err)?;
        }
        for (kind, table) in [
            (dependencies::REPORT, "am_reports"),
            (dependencies::COMMUNITY, "am_communities"),
        ] {
            for row in rows(
                db,
                &format!("SELECT id FROM {table} WHERE repository_id=? AND created_at>=?"),
                params![state.repository, since],
            )? {
                let key = format!("{}:{}", state.repository, s(&row, "id"));
                db.forget_dependent(state.workspace, (kind, &key))
                    .map_err(store_err)?;
                db.clear_stale(state.workspace, (kind, &key))
                    .map_err(store_err)?;
            }
        }
        for row in rows(
            db,
            "SELECT chunk_id FROM gf_anchor_edges WHERE repository_id=? AND created_at>=?",
            params![state.repository, since],
        )? {
            let key = dependencies::anchor_id(state.repository, s(&row, "chunk_id"));
            db.forget_dependent(state.workspace, (dependencies::ANCHOR, &key))
                .map_err(store_err)?;
            db.clear_stale(state.workspace, (dependencies::ANCHOR, &key))
                .map_err(store_err)?;
        }
        for (name, table, column) in SINCE_VISIBLE {
            let n = db.execute(
                &format!("DELETE FROM {table} WHERE repository_id=? AND {column}>=?"),
                params![state.repository, since],
            )?;
            visible_since.insert(*name, n);
        }
    }
    state.removed["since_visible"] = json!(visible_since);
    Ok(())
}

fn forget_hook_anchors(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    // References in older rows (none unless written outside the normal
    // flow).
    let mut anchors = 0;
    for row in rows(
        db,
        "SELECT rowid,chunk_id,json_extract(attributes,'$.document_id') AS document FROM gf_anchor_edges WHERE repository_id=?",
        [state.repository],
    )? {
        if state.scope.source(s(&row, "document")) {
            let key = dependencies::anchor_id(state.repository, s(&row, "chunk_id"));
            db.forget_dependent(state.workspace, (dependencies::ANCHOR, &key))
                .map_err(store_err)?;
            db.clear_stale(state.workspace, (dependencies::ANCHOR, &key))
                .map_err(store_err)?;
            anchors += db.execute(
                "DELETE FROM gf_anchor_edges WHERE rowid=?",
                [row["rowid"].as_i64()],
            )?;
        }
    }
    state.removed["anchors"] = json!(anchors);
    Ok(())
}

fn forget_hook_hints(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    let found = select_rowids(
        db,
        "SELECT rowid,target FROM gf_hints WHERE repository_id=?",
        [state.repository],
        |v| state.scope.source(v),
    )?;
    state.removed["hints"] = json!(delete_rowids(db, "gf_hints", &found)?);
    Ok(())
}

fn forget_hook_doc_links(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    // The documents' mention links, their inputs and their passages'
    // baselines.
    let mut doc_links = 0;
    for table in [
        "gf_doc_links",
        "gf_doc_link_sources",
        "gf_doc_mention_baselines",
    ] {
        let found = select_rowids(
            db,
            &format!("SELECT rowid,document_id FROM {table} WHERE repository_id=?"),
            [state.repository],
            |v| state.scope.source(v),
        )?;
        doc_links += delete_rowids(db, table, &found)?;
    }
    state.removed["doc_links"] = json!(doc_links);
    Ok(())
}

fn forget_hook_served_outcomes(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    let mut stripped = BTreeMap::new();
    for (table, column) in [("gf_served", "served"), ("gf_outcomes", "targets")] {
        let mut changed = 0;
        for row in rows(
            db,
            &format!("SELECT rowid,{column} AS list FROM {table} WHERE repository_id=?"),
            [state.repository],
        )? {
            let list: Vec<Value> = serde_json::from_str(s(&row, "list")).unwrap_or_default();
            let kept: Vec<&Value> = list
                .iter()
                .filter(|v| !v.as_str().is_some_and(|i| state.scope.source(i)))
                .collect();
            if kept.len() == list.len() {
                continue;
            }
            changed += 1;
            if kept.is_empty() {
                db.execute(
                    &format!("DELETE FROM {table} WHERE rowid=?"),
                    [row["rowid"].as_i64()],
                )?;
            } else {
                db.execute(
                    &format!("UPDATE {table} SET {column}=? WHERE rowid=?"),
                    params![json!(kept).to_string(), row["rowid"].as_i64()],
                )?;
            }
        }
        stripped.insert(table, changed);
    }
    state.removed["served_records"] = json!(stripped["gf_served"]);
    state.removed["outcome_records"] = json!(stripped["gf_outcomes"]);
    Ok(())
}

fn forget_hook_dependency_index(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    // The dependency index follows the artifacts.
    state.removed["dependency_edges"] = json!(delete_rowids(
        db,
        "gf_dependencies",
        &index_edges(db, state.workspace, state.repository, state.scope)?,
    )?);
    state.removed["stale_markers"] = json!(delete_rowids(
        db,
        "gf_stale",
        &index_markers(db, state.workspace, state.repository, state.scope)?,
    )?);
    Ok(())
}

fn forget_hook_entities(db: &Connection, state: &mut Forget<'_>) -> crate::db::Result<()> {
    db.execute("DELETE FROM am_entities WHERE repository_id=? AND id NOT IN (SELECT subject_id FROM am_entity_links UNION SELECT object_id FROM am_entity_links)",[state.repository])?;
    Ok(())
}

/// Remove every derived artifact that could carry the documents'
/// information (see the module documentation), running the domains of
/// [`FORGET_ORDER`] in their declared order. Originals are removed by
/// [`erase`].
pub fn forget(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &Scope,
    since: Option<&str>,
    cache: &mut dyn EmbeddingTexts,
) -> crate::db::Result<Value> {
    // Before anything is deleted: the texts whose vectors a shared cache holds.
    cache
        .sources(&embedded_sources(db, repository, scope)?)
        .map_err(store_err)?;
    let mut state = Forget {
        workspace,
        repository,
        scope,
        since,
        memories: BTreeSet::new(),
        lost: Vec::new(),
        symbol_pins: 0,
        removed: json!({}),
        cache,
    };
    for hook in FORGET_ORDER {
        match hook.domain {
            "memories" => forget_hook_memories(db, &mut state)?,
            "observer_reflections" => forget_hook_reflections(db, &mut state)?,
            "observer_notes" => forget_hook_notes(db, &mut state)?,
            "vectors" => forget_hook_vectors(db, &mut state)?,
            "document_reads" => forget_hook_reads(db, &mut state)?,
            "since_visible" => forget_hook_since_visible(db, &mut state)?,
            "anchors" => forget_hook_anchors(db, &mut state)?,
            "hints" => forget_hook_hints(db, &mut state)?,
            "doc_links" => forget_hook_doc_links(db, &mut state)?,
            "served_outcomes" => forget_hook_served_outcomes(db, &mut state)?,
            "dependency_index" => forget_hook_dependency_index(db, &mut state)?,
            "entities" => forget_hook_entities(db, &mut state)?,
            "invalidate" => invalidate(db, repository)?,
            domain => return Err(bad(format!("Unknown forget hook: {domain}"))),
        }
    }
    let r = &state.removed;
    let mut removed = json!({"memories":r["memories"],"observer_notes":r["observer_notes"],"observer_reflections":r["observer_reflections"],"vectors":r["vectors"],"document_reads":r["document_reads"],
        "since_visible":r["since_visible"],"anchors":r["anchors"],"hints":r["hints"],"doc_links":r["doc_links"],"served_records":r["served_records"],
        "outcome_records":r["outcome_records"],"dependency_edges":r["dependency_edges"],"stale_markers":r["stale_markers"]});
    removed["embedding_cache"] = match state.cache.remove().map_err(store_err)? {
        CacheReport::NotConfigured => json!("not_configured"),
        CacheReport::Cleaned { texts } => json!({"texts":texts,"cleaned":true}),
    };
    if state.symbol_pins > 0 {
        removed["symbol_pins"] = json!(state.symbol_pins);
    }
    Ok(removed)
}

/// The scope's rows of the tables that hold a connector document's text and
/// what a sync recorded of it, each with the column that names the document.
const DOCUMENT_ROWS: [(&str, &str, &str); 4] = [
    ("documents", "am_connector_docs", "id"),
    ("versions", "am_connector_versions", "id"),
    ("staged", "am_connector_stage", "id"),
    ("permissions", "am_source_permissions", "source_id"),
];

fn erase_hook_connector_rows(
    db: &Connection,
    scope: &Scope,
    out: &mut BTreeMap<&'static str, usize>,
) -> crate::db::Result<()> {
    for (name, table, column) in DOCUMENT_ROWS {
        let found = select_rowids(
            db,
            &format!("SELECT rowid,{column} FROM {table} WHERE connector_id=?"),
            [&scope.connector],
            |v| scope.document(v),
        )?;
        out.insert(name, delete_rowids(db, table, &found)?);
    }
    Ok(())
}

fn erase_hook_originals(
    db: &Connection,
    repository: &str,
    scope: &Scope,
    out: &mut BTreeMap<&'static str, usize>,
) -> crate::db::Result<()> {
    let found = select_rowids(
        db,
        "SELECT rowid,source_id FROM am_original_documents WHERE repository_id=?",
        [repository],
        |v| scope.source(v),
    )?;
    out.insert(
        "originals",
        delete_rowids(db, "am_original_documents", &found)?,
    );
    Ok(())
}

/// Remove the documents in `scope` themselves: every version of their text,
/// staged copies and original files.
pub fn erase_rows(
    db: &Connection,
    repository: &str,
    scope: &Scope,
) -> crate::db::Result<BTreeMap<&'static str, usize>> {
    let mut out = BTreeMap::new();
    erase_hook_connector_rows(db, scope, &mut out)?;
    erase_hook_originals(db, repository, scope, &mut out)?;
    Ok(out)
}

/// Remove the originals in scope, running the domains of [`ERASE_ORDER`].
/// Forgotten documents keep a one-way tombstone so a later sync or import
/// skips them.
pub fn erase(db: &Connection, repository: &str, scope: &Scope) -> crate::db::Result<Value> {
    let connector = scope.connector.as_str();
    if scope.whole() {
        let n = db.execute("DELETE FROM am_connectors WHERE id=?", [connector])?;
        return Ok(json!({"connector":n}));
    }
    let mut out = BTreeMap::new();
    for hook in ERASE_ORDER {
        match hook.domain {
            "connector_rows" => erase_hook_connector_rows(db, scope, &mut out)?,
            "originals" => erase_hook_originals(db, repository, scope, &mut out)?,
            "tombstones" => {
                let stamp = now();
                for hash in scope.hashes() {
                    db.execute(
                        "INSERT INTO am_forgotten_sources VALUES(?,?,?) ON CONFLICT DO NOTHING",
                        params![connector, hash, stamp],
                    )?;
                }
            }
            domain => return Err(bad(format!("Unknown erase hook: {domain}"))),
        }
    }
    Ok(json!(out))
}

/// The stored texts in `scope` that a shared embedding cache may hold vectors
/// of: the stored passage identities, every stored version of each document
/// and the observer notes about it.
pub fn embedded_sources(
    db: &Connection,
    repository: &str,
    scope: &Scope,
) -> crate::db::Result<EmbeddedSources> {
    let mut out = EmbeddedSources::default();
    for row in rows(
        db,
        "SELECT identity FROM am_vectors WHERE repository_id=? AND identity NOT LIKE 'memory:%'",
        [repository],
    )? {
        let identity = s(&row, "identity");
        if scope.passage(identity) {
            out.vectors.push(identity.to_string());
        }
    }
    for table in [
        "am_connector_docs",
        "am_connector_versions",
        "am_connector_stage",
    ] {
        for row in rows(
            db,
            &format!("SELECT id,content,metadata FROM {table} WHERE connector_id=?"),
            [&scope.connector],
        )? {
            let id = s(&row, "id");
            if scope.document(id) {
                out.documents.push(StoredDocument {
                    source: format!("{}{id}", scope.prefix()),
                    content: s(&row, "content").to_string(),
                    metadata: s(&row, "metadata").to_string(),
                });
            }
        }
    }
    for row in rows(
        db,
        "SELECT source_id,notes FROM am_observer_notes WHERE repository_id=?",
        [repository],
    )? {
        if scope.source(s(&row, "source_id")) {
            out.notes.push(s(&row, "notes").to_string());
        }
    }
    Ok(out)
}

/// Every revision of one memory, as stored JSON.
pub fn memory_revisions(db: &Connection, memory: &str) -> crate::db::Result<Vec<String>> {
    Ok(rows(
        db,
        "SELECT data FROM repo_memory_revisions WHERE memory_id=?",
        [memory],
    )?
    .iter()
    .map(|row| s(row, "data").to_string())
    .collect())
}

/// The ids of a project's memories.
pub fn memory_ids(db: &Connection, repository: &str) -> crate::db::Result<Vec<String>> {
    Ok(rows(
        db,
        "SELECT id FROM repo_memories WHERE repository_id=?",
        [repository],
    )?
    .iter()
    .map(|row| s(row, "id").to_string())
    .collect())
}

/// Delete the records of [`SINCE_VISIBLE`] whose text names a document in
/// `scope`, whenever they were made: the answers, jobs and reports that cite
/// it. Counted per kind.
pub fn forget_naming(db: &Connection, repository: &str, scope: &Scope) -> crate::db::Result<Value> {
    let ids = scope.sources();
    let existing: BTreeSet<String> = rows(
        db,
        "SELECT id FROM am_connector_docs WHERE connector_id=?",
        [&scope.connector],
    )?
    .iter()
    .map(|r| format!("{}{}", scope.prefix(), s(r, "id")))
    .collect();
    let catalog = tables(db)?;
    let mut out = BTreeMap::new();
    for (name, table, _) in SINCE_VISIBLE {
        if *name == "model_cache" {
            // Replies are cached without naming their sources, and are only a
            // cache: all of the project's go.
            let all = db.execute(
                "DELETE FROM am_model_cache WHERE repository_id=?",
                [repository],
            )?;
            out.insert(*name, all);
            continue;
        }
        let Some(table) = catalog.iter().find(|t| t.name == *table) else {
            continue;
        };
        let joined = joined_text(table);
        let mut found = Vec::new();
        for chunk in ids.chunks(IDS_PER_SCAN) {
            let (sql, values) = instr_query(
                table,
                &format!("rowid,{joined}"),
                chunk,
                ScanScope::Column("repository_id", repository),
                None,
            );
            found.extend(select_rowids(db, &sql, params_from_iter(values), |text| {
                names_any(text, chunk, &existing)
            })?);
        }
        found.sort_unstable();
        found.dedup();
        out.insert(*name, delete_rowids(db, &quote(&table.name), &found)?);
    }
    Ok(json!(out))
}

/// The documents of a project's connectors that their provider no longer
/// lists, by connector.
pub fn absent_documents(
    db: &Connection,
    repository: &str,
) -> crate::db::Result<BTreeMap<String, BTreeSet<String>>> {
    let mut absent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in rows(
        db,
        "SELECT d.connector_id,d.id FROM am_connector_docs d JOIN am_connectors c ON c.id=d.connector_id WHERE c.repository_id=? AND d.present=0",
        [repository],
    )? {
        absent
            .entry(s(&row, "connector_id").to_string())
            .or_default()
            .insert(s(&row, "id").to_string());
    }
    Ok(absent)
}

/// Delete the vectors, extraction reads and mention links computed from the
/// documents in `scope`, with the vectors' dependency-index entries.
pub fn forget_passages(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &Scope,
) -> crate::db::Result<()> {
    use dependencies::EMBEDDING;
    for row in rows(
        db,
        "SELECT DISTINCT identity FROM am_vectors WHERE repository_id=? AND identity NOT LIKE 'memory:%'",
        [repository],
    )? {
        let identity = s(&row, "identity");
        if !scope.passage(identity) {
            continue;
        }
        db.execute(
            "DELETE FROM am_vectors WHERE repository_id=? AND identity=?",
            params![repository, identity],
        )?;
        let key = format!("{repository}:{identity}");
        db.forget_dependent(workspace, (EMBEDDING, &key))
            .map_err(store_err)?;
        db.clear_stale(workspace, (EMBEDDING, &key))
            .map_err(store_err)?;
    }
    for (table, column) in [
        ("am_document_reads", "source_id"),
        ("gf_doc_links", "document_id"),
        ("gf_doc_link_sources", "document_id"),
        ("gf_doc_mention_baselines", "document_id"),
    ] {
        let found = select_rowids(
            db,
            &format!("SELECT rowid,{column} FROM {table} WHERE repository_id=?"),
            [repository],
            |v| scope.source(v),
        )?;
        delete_rowids(db, table, &found)?;
    }
    Ok(())
}

/// The stored files whose document the store does not hold, in projects where
/// something was forgotten. Few or none: a file is stored with its document.
pub fn originals_without_document(db: &Connection) -> crate::db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT o.repository_id,o.connector_id,o.source_id,o.sha256,c.kind,c.name FROM am_original_documents o JOIN am_connectors c ON c.id=o.connector_id \
         WHERE o.repository_id IN (SELECT t.repository_id FROM am_forgotten_sources f JOIN am_connectors t ON t.id=f.connector_id) \
         AND NOT EXISTS (SELECT 1 FROM am_connector_docs d WHERE d.connector_id=o.connector_id AND d.id=substr(o.source_id,length('connector:'||o.connector_id||':')+1)) \
         ORDER BY o.repository_id,o.source_id,o.sha256",
        [],
    )
}

/// Delete one stored original file.
pub fn delete_original(
    db: &Connection,
    repository: &str,
    source: &str,
    sha256: &str,
) -> crate::db::Result<()> {
    db.execute(
        "DELETE FROM am_original_documents WHERE repository_id=? AND source_id=? AND sha256=?",
        params![repository, source, sha256],
    )?;
    Ok(())
}

/// When the first version of each of a connector's documents was stored.
pub fn first_stored(db: &Connection, connector: &str) -> crate::db::Result<Vec<(String, String)>> {
    Ok(rows(
        db,
        "SELECT id,min(created_at) AS first FROM am_connector_versions WHERE connector_id=? GROUP BY id",
        [connector],
    )?
    .iter()
    .map(|row| (s(row, "id").to_string(), s(row, "first").to_string()))
    .collect())
}

/// A connector's current documents whose id starts with `prefix`, in id
/// order: id, hash, byte length, first 400 characters and metadata.
pub fn documents_with_prefix(
    db: &Connection,
    connector: &str,
    prefix: &str,
) -> crate::db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT id,sha256,octet_length(content) AS bytes,substr(content,1,400) AS head,metadata FROM am_connector_docs WHERE connector_id=?1 AND substr(id,1,length(?2))=?2 ORDER BY id",
        params![connector, prefix],
    )
}

/// The distinct ids of every stored version and staged copy of a connector's
/// documents that start with `prefix`.
pub fn stored_ids_with_prefix(
    db: &Connection,
    connector: &str,
    prefix: &str,
) -> crate::db::Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for sql in [
        "SELECT DISTINCT id FROM am_connector_versions WHERE connector_id=?1 AND substr(id,1,length(?2))=?2",
        "SELECT DISTINCT id FROM am_connector_stage WHERE connector_id=?1 AND substr(id,1,length(?2))=?2",
    ] {
        for row in rows(db, sql, params![connector, prefix])? {
            ids.insert(s(&row, "id").to_string());
        }
    }
    Ok(ids)
}

/// Verify a forget request inside its transaction and store the receipt.
/// `started` is when the request began; artifacts dated after it are new
/// work. `history` is the caller's history-table list (its extensions' and
/// edition's, then [`HISTORY`]); `visible` is the serving probe: how many
/// of the plan's scope's documents the caller's serving API still shows.
#[allow(clippy::too_many_arguments)]
pub fn receipt(
    db: &Connection,
    actor: &Actor<'_>,
    repository: &Value,
    operation: &str,
    plan: Plan,
    started: &str,
    forgotten: Value,
    erased: Value,
    history: &[&str],
    visible: &mut dyn FnMut(&Connection, &Scope) -> crate::db::Result<usize>,
) -> crate::db::Result<Value> {
    policy_receipt(
        db, actor, repository, operation, plan, started, forgotten, erased, None, history, visible,
    )
}

/// [`receipt`] for a deletion a retention policy chose: the receipt also
/// carries the policy and its digest.
#[allow(clippy::too_many_arguments)]
pub fn policy_receipt(
    db: &Connection,
    actor: &Actor<'_>,
    repository: &Value,
    operation: &str,
    plan: Plan,
    started: &str,
    forgotten: Value,
    erased: Value,
    policy: Option<&Value>,
    history: &[&str],
    visible: &mut dyn FnMut(&Connection, &Scope) -> crate::db::Result<usize>,
) -> crate::db::Result<Value> {
    let identifier = s(repository, "id");
    let scope = &plan.scope;
    let remaining = source_rows(db, actor.workspace, identifier, scope)?;
    let tainted = since_visible(db, identifier, plan.since(), Some(started))?;
    let catalog = tables(db)?;
    let ids = if scope.whole() {
        references(
            db,
            &catalog,
            &[scope.prefix()],
            (identifier, actor.workspace),
            &[],
            false,
            None,
        )?
    } else {
        let existing: BTreeSet<String> = rows(
            db,
            "SELECT id FROM am_connector_docs WHERE connector_id=?",
            [&scope.connector],
        )?
        .iter()
        .map(|r| format!("{}{}", scope.prefix(), s(r, "id")))
        .collect();
        document_references(
            db,
            &catalog,
            scope,
            &existing,
            (identifier, actor.workspace),
        )?
    };
    let text = verbatim(db, &catalog, &plan.fingerprints, identifier)?;
    let visible = visible(db, scope)?;
    let snapshot = state(db, actor.workspace, identifier, history)?;
    let cleanups = external(db, identifier)?;
    let clean = remaining.values().chain(tainted.values()).all(|n| *n == 0)
        && empty(&ids)
        && empty(&text)
        && visible == 0;
    let pending = cleanups.iter().any(|c| c["state"] != "complete");
    let recompute: Vec<&str> = plan
        .visible_since
        .iter()
        .filter(|(_, n)| **n > 0)
        .map(|(k, _)| *k)
        .collect();
    let mut receipt = json!({
        "contract":CONTRACT,"operation":operation,"workspace_id":actor.workspace,
        "repository_id":identifier,"target":scope.connector,"scope":scope.describe(),
        "requested_by":actor.credential,"deleted_at":now(),
        "sources":{"count":plan.sources,"digest":plan.sources_digest,"identifiers_retained":false,
            "document_hashes":scope.hashes()},
        "removed":{"rows":plan.rows,"since_visible":plan.visible_since,"derived":forgotten,"originals":erased},
        "remaining":{"rows":remaining,"since_visible":tainted},
        "recomputed_on_demand":recompute,
        "residue":{"source_ids":ids,"verbatim_text":json!({"texts":plan.texts,"sampled":text["fingerprints"],
            "tables_scanned":text["tables_scanned"],"matches":text["matches"]})},
        "serving_probe":{"visible_documents":visible},
        "state":{"contract":STATE_CONTRACT,"digest":snapshot["digest"],
            "tables":snapshot["tables"].as_object().map_or(0, |t| t.len())},
        "reimport_blocked":!scope.whole(),
        "external_cleanup":cleanups,
        "verified_local":clean,"external_pending":pending,"complete":clean && !pending,
        "not_covered":NOT_COVERED,"storage":{"secure_delete":secure_delete(db)?}
    });
    if let Some(policy) = policy {
        receipt["policy"] = policy.clone();
        receipt["policy_digest"] = json!(digest(policy));
    }
    append(
        db,
        actor.workspace,
        identifier,
        operation,
        &scope.connector,
        receipt,
    )
}

/// Receipt for a deletion of named rows rather than a source scope — a
/// memory (`memory.delete`), graph by-products past their retention
/// (`retention.graph`) or unreferenced storage (`storage.prune`). Removed
/// rows are counted per table; their keys are kept only as one-way hashes
/// (`removed.keys`). `remaining` is the caller's re-count of removed keys
/// still present, per table. With `scan`, every table is searched for the
/// keys themselves: matches in work history are reported as such, any other
/// match is residue and the receipt is not `verified_local`. `retained` and
/// `history` are the caller's retained/history table lists (extensions' and
/// edition's, then [`RETAINED`]/[`HISTORY`]).
#[allow(clippy::too_many_arguments)]
pub fn rows_receipt(
    db: &Connection,
    actor: &Actor<'_>,
    repository: &str,
    operation: &str,
    target: &str,
    policy: Value,
    removed: Value,
    keys: &[String],
    remaining: Value,
    scan: bool,
    retained: &[&str],
    history: &[&str],
) -> crate::db::Result<Value> {
    let mut hashes: Vec<String> = keys.iter().map(|k| key_hash(operation, k)).collect();
    hashes.sort();
    hashes.dedup();
    // Large prunes keep one digest over the hashes instead of the list.
    const LISTED_HASHES: usize = 1000;
    let hashes_digest = digest(&json!(hashes));
    let listed = if hashes.len() <= LISTED_HASHES {
        json!(hashes)
    } else {
        json!([])
    };
    let (residue, history_hits) = if scan && !keys.is_empty() {
        let catalog = tables(db)?;
        let patterns: Vec<String> = keys.to_vec();
        let found = references(
            db,
            &catalog,
            &patterns,
            (repository, actor.workspace),
            retained,
            false,
            (operation == "memory.delete").then_some(actor.namespace.flatten()),
        )?;
        let (history, other): (Vec<Value>, Vec<Value>) = found["matches"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .partition(|m| history.contains(&s(m, "table")));
        (
            json!({"tables_scanned":found["tables_scanned"],"matches":other}),
            json!(history),
        )
    } else {
        (json!({"tables_scanned":0,"matches":[]}), json!([]))
    };
    let clean = remaining
        .as_object()
        .is_none_or(|counts| counts.values().all(|n| n.as_u64() == Some(0)))
        && residue["matches"].as_array().is_none_or(Vec::is_empty);
    let cleanups = if operation == "memory.delete" {
        external(db, repository)?
    } else {
        Vec::new()
    };
    let pending = cleanups.iter().any(|c| c["state"] != "complete");
    let receipt = json!({
        "contract":CONTRACT,"operation":operation,"workspace_id":actor.workspace,
        "repository_id":repository,"target":target,"requested_by":actor.credential,"deleted_at":now(),
        "policy":policy,"policy_digest":digest(&policy),
        "removed":{"rows":removed,"keys":{"count":hashes.len(),"hashes":listed,"hashes_digest":hashes_digest,
            "hashes_listed":hashes.len() <= LISTED_HASHES,"identifiers_retained":false}},
        "remaining":remaining,
        "residue":{"references":residue,"history_references":history_hits},
        "external_cleanup":cleanups,
        "verified_local":clean,"external_pending":pending,"complete":clean && !pending,
        "not_covered":NOT_COVERED,"storage":{"secure_delete":secure_delete(db)?}
    });
    append(db, actor.workspace, repository, operation, target, receipt)
}

/// The receipt of a deleted memory namespace, which spans the workspace's
/// projects. `keys` are the deleted memory ids by project. Every table is
/// scanned for them (except the retained audit tables and connectors'
/// originals): each project's tables in each project, the workspace's
/// tables once. `projects` are the projects whose vector backends were
/// told to clear what they hold; the receipt is complete once those
/// cleanups are.
#[allow(clippy::too_many_arguments)]
pub fn namespace_receipt(
    db: &Connection,
    actor: &Actor<'_>,
    namespace: &str,
    policy: Value,
    removed: Value,
    keys: &BTreeMap<String, Vec<String>>,
    remaining: Value,
    projects: &BTreeSet<String>,
    extra: Value,
    retained: &[&str],
    history: &[&str],
) -> crate::db::Result<Value> {
    const OPERATION: &str = "memory.namespace.delete";
    let all: Vec<String> = keys.values().flatten().cloned().collect();
    let mut hashes: Vec<String> = all.iter().map(|k| key_hash(OPERATION, k)).collect();
    hashes.sort();
    hashes.dedup();
    let catalog = tables(db)?;
    let mut scanned = 0;
    let mut matches = Vec::new();
    let mut history_hits = Vec::new();
    if !all.is_empty() {
        for table in &catalog {
            if retained.contains(&table.name.as_str()) || table.columns.contains("connector_id") {
                continue;
            }
            scanned += 1;
            if table.text.is_empty() {
                continue;
            }
            let scope = if table.columns.contains("repository_id") {
                ScanScope::WorkspaceProjects(actor.workspace)
            } else {
                match filter(table, "", actor.workspace) {
                    Some((col, val)) => ScanScope::Column(col, val),
                    None => ScanScope::None,
                }
            };
            if !table_has_rows(db, table, scope)? {
                continue;
            }
            let mut found = 0;
            for chunk in all.chunks(IDS_PER_SCAN) {
                found += matching(db, table, chunk, scope, None)?;
            }
            if found > 0 {
                let entry = json!({"table":table.name,"rows":found});
                if history.contains(&table.name.as_str()) {
                    history_hits.push(entry);
                } else {
                    matches.push(entry);
                }
            }
        }
    }
    let mut cleanups = Vec::new();
    for repository in projects {
        cleanups.extend(external(db, repository)?);
    }
    let pending = cleanups.iter().any(|c| c["state"] != "complete");
    let clean = remaining
        .as_object()
        .is_none_or(|counts| counts.values().all(|n| n.as_u64() == Some(0)))
        && matches.is_empty();
    let receipt = json!({
        "contract":CONTRACT,"operation":OPERATION,"workspace_id":actor.workspace,
        "repository_id":"namespace","target":namespace,"requested_by":actor.credential,"deleted_at":now(),
        "policy":policy,"policy_digest":digest(&policy),
        "removed":{"rows":removed,"keys":{"count":hashes.len(),"hashes":hashes,"hashes_digest":digest(&json!(hashes)),
            "hashes_listed":true,"identifiers_retained":false},"projects":keys.len()},
        "remaining":remaining,
        "residue":{"references":{"tables_scanned":scanned,"matches":matches},"history_references":history_hits},
        "namespace":extra,
        "external_cleanup":cleanups,
        "verified_local":clean,"external_pending":pending,"complete":clean && !pending,
        "not_covered":NOT_COVERED,"storage":{"secure_delete":secure_delete(db)?}
    });
    append(
        db,
        actor.workspace,
        "namespace",
        OPERATION,
        namespace,
        receipt,
    )
}

/// Replace identifiers minted per store and clock readings, so two stores
/// that hold the same content digest equally.
fn mask(value: &str) -> String {
    use std::sync::OnceLock;
    static IDS: OnceLock<regex::Regex> = OnceLock::new();
    static CLOCK: OnceLock<regex::Regex> = OnceLock::new();
    let ids = IDS.get_or_init(|| regex::Regex::new(r"\b[0-9a-f]{32}\b").unwrap());
    let clock = CLOCK.get_or_init(|| {
        regex::Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})")
            .unwrap()
    });
    clock
        .replace_all(&ids.replace_all(value, "<id>"), "<time>")
        .into_owned()
}

/// Canonical digest of everything a store holds for one project:
/// originals, derived memory and indexes (`graphicle.state.v2`). History,
/// invalidation-timed caches and folder locations are excluded, and so are
/// tables with no rows in the project's scope; identifiers and capability
/// digests minted per store, clock readings and sync counters are masked.
/// Two stores digest equally when they hold the same content, whichever
/// edition created them. `history` is the caller's history-table list.
pub fn state(
    db: &Connection,
    workspace: &str,
    repository: &str,
    history: &[&str],
) -> crate::db::Result<Value> {
    use crate::db::types::ValueRef;
    let mut tables_out = BTreeMap::new();
    let all = rows(
        db,
        TABLES_SQL[usize::from(db.engine() == Engine::Postgres)],
        [],
    )?;
    let virtual_tables: Vec<String> = all
        .iter()
        .filter(|t| {
            s(t, "sql")
                .trim_start()
                .to_ascii_uppercase()
                .starts_with("CREATE VIRTUAL TABLE")
        })
        .map(|t| s(t, "name").to_string())
        .collect();
    for table in &all {
        let name = s(table, "name");
        if name == RECEIPTS
            || history.contains(&name)
            || CACHES.contains(&name)
            || LOCATIONS.contains(&name)
            || virtual_tables
                .iter()
                .any(|v| name == *v || name.starts_with(&format!("{v}_")))
        {
            continue;
        }
        let columns = table_info(db, name)?;
        let has = |c: &str| columns.iter().any(|col| s(col, "name") == c);
        let cross: Vec<&str> = ["source_repository_id", "target_repository_id"]
            .into_iter()
            .filter(|c| has(c))
            .collect();
        let cross_scope = format!("?1 IN ({})", cross.join(","));
        let (scope, value) = if name == "repo_projects" {
            ("id=?", repository)
        } else if name == "workspaces" {
            ("id=?", workspace)
        } else if has("repository_id") {
            ("repository_id=?", repository)
        } else if !cross.is_empty() {
            (cross_scope.as_str(), repository)
        } else if has("connector_id") {
            (
                "connector_id IN (SELECT id FROM am_connectors WHERE repository_id=?)",
                repository,
            )
        } else if has("memory_id") {
            (
                "memory_id IN (SELECT id FROM repo_memories WHERE repository_id=?)",
                repository,
            )
        } else if has("workspace_id") {
            ("workspace_id=?", workspace)
        } else if has("workspace") {
            ("workspace=?", workspace)
        } else {
            continue;
        };
        let selected: Vec<String> = columns
            .iter()
            .filter(|c| {
                let rowid_alias = c["pk"] == 1 && s(c, "type").eq_ignore_ascii_case("INTEGER");
                // Request keys digest the whole snapshot, including
                // per-store memory ids; the rows' content is compared
                // instead.
                !rowid_alias
                    && s(c, "name") != "request_hash"
                    && !MINTED_DIGESTS.contains(&s(c, "name"))
                    && !COUNTERS.contains(&(name, s(c, "name")))
            })
            .map(|c| s(c, "name").to_string())
            .collect();
        if selected.is_empty() {
            continue;
        }
        // The model cache's dependency-index entries belong to the cache.
        let cache_index = match name {
            "gf_dependencies" => selected.iter().position(|c| c == "dependent_kind"),
            "gf_stale" => selected.iter().position(|c| c == "kind"),
            _ => None,
        };
        let quoted: Vec<String> = selected.iter().map(|c| quote(c)).collect();
        let sql = format!(
            "SELECT {} FROM {} WHERE {scope}",
            quoted.join(","),
            quote(name)
        );
        let mut statement = db.prepare(&sql)?;
        let mut found = statement.query([value])?;
        let mut canonical = Vec::new();
        while let Some(row) = found.next()? {
            let mut values = Vec::with_capacity(selected.len());
            for i in 0..selected.len() {
                values.push(match row.get_ref(i)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(n) => json!(n),
                    ValueRef::Text(t) => json!(mask(&String::from_utf8_lossy(t))),
                    ValueRef::Blob(b) => {
                        json!(format!("blob:{}", text::sha256(b)))
                    }
                });
            }
            if cache_index.is_some_and(|i| values[i] == dependencies::ANSWER) {
                continue;
            }
            canonical.push(Value::Array(values).to_string());
        }
        // An empty table says nothing about content (v2): whether a store
        // has an edition's tables at all must not change its digest.
        if canonical.is_empty() {
            continue;
        }
        canonical.sort();
        tables_out.insert(
            name.to_string(),
            json!({"rows":canonical.len(),"digest":text::sha256(canonical.join("\n").as_bytes())}),
        );
    }
    Ok(
        json!({"contract":STATE_CONTRACT,"digest":digest(&json!(tables_out)),"tables":tables_out,
        "excluded":{"history":history,"caches":CACHES,"locations":LOCATIONS,"empty_tables":true},
        "masked":["identifiers minted per store","capability digests minted per store","clock readings","sync counters"]}),
    )
}

/// Dependency-index entries and episode labels of a deleted project. They
/// are keyed by workspace, so the project's foreign-key cascade does not
/// reach them.
pub fn forget_project_references(
    db: &Connection,
    workspace: &str,
    repository: &str,
    connectors: &[String],
) -> crate::db::Result<Value> {
    // One pass over each table, however many connectors the project had: an
    // id's owner is its text up to the first colon, or the second after
    // `connector:` (project and connector ids hold none).
    let owner = |column: &str| {
        format!(
            "CASE WHEN substr({column},1,10)='connector:' \
             THEN substr({column},1,10+CAST(instr(substr({column},11),':') AS INTEGER)) \
             ELSE substr({column},1,CAST(instr({column},':') AS INTEGER)) END IN (SELECT value FROM json_each(?2))"
        )
    };
    let owners = json!(project_patterns(repository, connectors)).to_string();
    let edges = db.execute(
        &format!(
            "DELETE FROM gf_dependencies WHERE workspace=?1 AND ({} OR {})",
            owner("source_id"),
            owner("dependent_id")
        ),
        params![workspace, owners],
    )?;
    let stale = db.execute(
        &format!(
            "DELETE FROM gf_stale WHERE workspace=?1 AND {}",
            owner("id")
        ),
        params![workspace, owners],
    )?;
    // The names (commit, snapshot) of its recorded episodes (every
    // projected project has them, and they named its id).
    let labels = db.execute(
        "DELETE FROM gf_episode_labels WHERE workspace=?1 AND repo=?2",
        params![workspace, repository],
    )?;
    Ok(json!({"dependency_edges":edges,"stale_markers":stale,"episode_labels":labels}))
}

fn project_patterns(repository: &str, connectors: &[String]) -> Vec<String> {
    std::iter::once(format!("{repository}:"))
        .chain(connectors.iter().map(|c| format!("connector:{c}:")))
        .collect()
}

/// Rows still keyed to a deleted project or to one of its connectors.
fn project_rows(
    db: &Connection,
    catalog: &[Table],
    repository: &str,
    connectors: &[String],
    retained: &[&str],
) -> crate::db::Result<Value> {
    let mut checked = 0;
    let mut matches = Vec::new();
    for table in catalog
        .iter()
        .filter(|t| !retained.contains(&t.name.as_str()))
    {
        for column in [
            "repository_id",
            "source_repository_id",
            "target_repository_id",
        ] {
            if table.columns.contains(column) {
                checked += 1;
                let n = count(
                    db,
                    &format!(
                        "SELECT count(*) FROM {} WHERE {}=?",
                        quote(&table.name),
                        quote(column)
                    ),
                    [repository],
                )?;
                if n > 0 {
                    matches.push(json!({"table":table.name,"column":column,"rows":n}));
                }
            }
        }
        if table.columns.contains("connector_id") {
            for connector in connectors {
                checked += 1;
                let n = count(
                    db,
                    &format!(
                        "SELECT count(*) FROM {} WHERE connector_id=?",
                        quote(&table.name)
                    ),
                    [connector],
                )?;
                if n > 0 {
                    matches.push(json!({"table":table.name,"column":"connector_id","rows":n}));
                }
            }
        }
    }
    Ok(json!({"columns_checked":checked,"matches":matches}))
}

/// The receipt of `project.delete` for `repository`. `removed` holds what
/// the deletion removed besides the project's own rows: `references`
/// (dependency-index entries) and, when the project had any,
/// `pr_scratch_projects` (the PR scratch projects deleted with it, each
/// with its own receipt).
pub fn project_receipt(
    db: &Connection,
    actor: &Actor<'_>,
    repository: &str,
    connectors: &[String],
    removed: Value,
    retained: &[&str],
) -> crate::db::Result<Value> {
    let catalog = tables(db)?;
    let remaining = project_rows(db, &catalog, repository, connectors, retained)?;
    let patterns = std::iter::once(repository.to_string())
        .chain(connectors.iter().map(|c| format!("connector:{c}:")))
        .collect::<Vec<_>>();
    let ids = references(
        db,
        &catalog,
        &patterns,
        (repository, actor.workspace),
        retained,
        true,
        None,
    )?;
    let cleanups = external(db, repository)?;
    let clean = empty(&remaining) && empty(&ids);
    let pending = cleanups.iter().any(|c| c["state"] != "complete");
    let receipt = json!({
        "contract":CONTRACT,"operation":"project.delete","workspace_id":actor.workspace,
        "repository_id":repository,"target":repository,"connectors":connectors,"requested_by":actor.credential,"deleted_at":now(),
        "removed":removed,
        "remaining":{"project_rows":remaining},
        "residue":{"source_ids":ids,"retained_by_design":retained},
        "external_cleanup":cleanups,
        "verified_local":clean,"external_pending":pending,"complete":clean && !pending,
        "not_covered":NOT_COVERED,"storage":{"secure_delete":secure_delete(db)?}
    });
    append(
        db,
        actor.workspace,
        repository,
        "project.delete",
        repository,
        receipt,
    )
}

/// Link a receipt into the workspace chain and store it.
fn append(
    db: &Connection,
    workspace: &str,
    repository: &str,
    operation: &str,
    target: &str,
    mut receipt: Value,
) -> crate::db::Result<Value> {
    let last = one(
        db,
        "SELECT sequence,digest FROM am_deletion_receipts WHERE workspace_id=? ORDER BY sequence DESC LIMIT 1",
        [workspace],
    )?;
    let sequence = last
        .as_ref()
        .and_then(|r| r["sequence"].as_i64())
        .unwrap_or(0)
        + 1;
    receipt["id"] = json!(id());
    receipt["sequence"] = json!(sequence);
    receipt["previous"] = last.map_or(Value::Null, |r| r["digest"].clone());
    let hash = digest(&receipt);
    db.execute(
        "INSERT INTO am_deletion_receipts(id,workspace_id,sequence,repository_id,operation,target,body,digest,previous,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![s(&receipt, "id"), workspace, sequence, repository, operation, target,
            text::canonical(&receipt), hash, receipt["previous"].as_str(), now()],
    )?;
    receipt["digest"] = json!(hash);
    Ok(receipt)
}

/// Recompute every digest and link of the workspace's receipt chain.
pub fn chain(db: &Connection, workspace: &str) -> crate::db::Result<Value> {
    let mut previous = Value::Null;
    let mut intact = true;
    let mut length = 0i64;
    for row in rows(
        db,
        "SELECT sequence,body,digest FROM am_deletion_receipts WHERE workspace_id=? ORDER BY sequence",
        [workspace],
    )? {
        length += 1;
        let body: Value = serde_json::from_str(s(&row, "body"))
            .map_err(|e| bad(format!("Invalid JSON data: {e}")))?;
        intact &= row["sequence"] == json!(length)
            && body["sequence"] == row["sequence"]
            && body["previous"] == previous
            && digest(&body) == s(&row, "digest");
        previous = row["digest"].clone();
    }
    Ok(json!({"length":length,"intact":intact,"head":previous}))
}

/// A stored receipt's body and digest.
pub fn receipt_body(
    db: &Connection,
    workspace: &str,
    receipt_id: &str,
) -> crate::db::Result<Option<Value>> {
    let Some(row) = one(
        db,
        "SELECT body,digest FROM am_deletion_receipts WHERE workspace_id=? AND id=?",
        params![workspace, receipt_id],
    )?
    else {
        return Ok(None);
    };
    let mut receipt: Value = serde_json::from_str(s(&row, "body"))
        .map_err(|e| bad(format!("Invalid JSON data: {e}")))?;
    receipt["digest"] = row["digest"].clone();
    Ok(Some(receipt))
}

/// Re-check a stored receipt against the current database: source rows, id
/// references, serving and external cleanup are re-checked; verbatim text
/// is checked only at deletion time, since the receipt keeps no excerpt of
/// what it deleted. A document receipt keeps only one-way hashes, so
/// originals and historical copies are re-checked by their id hashes. A
/// failed deletion-time text scan stays failed: its discarded excerpts
/// cannot establish that later edits removed the known residue. `retained`
/// is the caller's retained-table list; `visible` is the serving probe for
/// a connector receipt (`None` when the project is gone).
pub fn verify_receipt(
    db: &Connection,
    workspace: &str,
    receipt: &Value,
    retained: &[&str],
    visible: &mut dyn FnMut(&Connection, &Scope) -> crate::db::Result<Option<usize>>,
) -> crate::db::Result<Value> {
    let repository = s(receipt, "repository_id").to_string();
    let catalog = tables(db)?;
    match s(receipt, "operation") {
        "connector.delete" => {
            let scope = Scope::connector(s(receipt, "target"));
            let remaining = source_rows(db, workspace, &repository, &scope)?;
            let ids = references(
                db,
                &catalog,
                &[scope.prefix()],
                (&repository, workspace),
                &[],
                false,
                None,
            )?;
            // Caches refill with unrelated work, so only the deleted
            // sources' own rows and references are re-checked.
            let visible = visible(db, &scope)?;
            let text_clean = empty(&receipt["residue"]["verbatim_text"]);
            let clean = remaining.values().all(|n| *n == 0)
                && empty(&ids)
                && visible.unwrap_or(0) == 0
                && text_clean;
            Ok(
                json!({"verified_local":clean,"rows":remaining,"source_ids":ids,
                "verbatim_text":{"recheck":"at_deletion_time","clean":text_clean},
                "serving_probe":visible.map_or(json!("project_deleted"),|n|json!({"visible_documents":n}))}),
            )
        }
        "source.forget" | "retention.forget" => {
            let connector = s(receipt, "target");
            let hashes: BTreeSet<&str> = receipt["sources"]["document_hashes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let mut reappeared = BTreeMap::new();
            for (name, table, column) in [
                ("documents", "am_connector_docs", "id"),
                ("versions", "am_connector_versions", "id"),
                ("staged", "am_connector_stage", "id"),
                ("permissions", "am_source_permissions", "source_id"),
            ] {
                let count = rows(
                    db,
                    &format!("SELECT {column} AS id FROM {table} WHERE connector_id=?"),
                    [connector],
                )?
                .iter()
                .filter(|d| hashes.contains(tombstone(connector, s(d, "id")).as_str()))
                .count();
                reappeared.insert(name, count);
            }
            let prefix = format!("connector:{connector}:");
            let originals = rows(
                db,
                "SELECT source_id FROM am_original_documents WHERE repository_id=?",
                [&repository],
            )?
            .iter()
            .filter(|d| {
                s(d, "source_id")
                    .strip_prefix(&prefix)
                    .is_some_and(|id| hashes.contains(tombstone(connector, id).as_str()))
            })
            .count();
            reappeared.insert("originals", originals);
            let tombstones = rows(
                db,
                "SELECT id_hash FROM am_forgotten_sources WHERE connector_id=?",
                [connector],
            )?
            .iter()
            .filter(|r| hashes.contains(s(r, "id_hash")))
            .count();
            let connector_present =
                one(db, "SELECT id FROM am_connectors WHERE id=?", [connector])?.is_some();
            let clean = receipt["verified_local"] == true
                && reappeared.values().all(|n| *n == 0)
                && (!connector_present || tombstones == hashes.len());
            Ok(
                json!({"verified_local":clean,"reappeared_documents":reappeared["documents"],"reappeared_rows":reappeared,
                "deletion_time_checks_passed":receipt["verified_local"],
                "tombstones":tombstones,"connector_present":connector_present}),
            )
        }
        "project.delete" => {
            let connectors: Vec<String> = receipt["connectors"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c.as_str().map(str::to_string))
                .collect();
            let remaining = project_rows(db, &catalog, &repository, &connectors, retained)?;
            let mut patterns = vec![repository.clone()];
            patterns.extend(connectors.iter().map(|c| format!("connector:{c}:")));
            let ids = references(
                db,
                &catalog,
                &patterns,
                (&repository, workspace),
                retained,
                true,
                None,
            )?;
            Ok(
                json!({"verified_local":empty(&remaining) && empty(&ids),"project_rows":remaining,"source_ids":ids}),
            )
        }
        "memory.delete" => {
            // Only one-way hashes of the ids are kept: confirm no current
            // memory carries a deleted id.
            let hashes: BTreeSet<&str> = receipt["removed"]["keys"]["hashes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let reappeared = rows(
                db,
                "SELECT id FROM repo_memories WHERE repository_id=?",
                [&repository],
            )?
            .iter()
            .filter(|m| hashes.contains(key_hash("memory.delete", s(m, "id")).as_str()))
            .count();
            Ok(
                json!({"verified_local":reappeared == 0 && receipt["verified_local"] == true,
                "reappeared_memories":reappeared}),
            )
        }
        "memory.namespace.delete" => {
            // Only one-way hashes of the ids are kept: confirm no memory
            // of the workspace carries a deleted id (an import of the
            // namespace's archive since brings them back, and shows here).
            let hashes: BTreeSet<&str> = receipt["removed"]["keys"]["hashes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let reappeared = rows(db, "SELECT m.id FROM repo_memories m JOIN repo_projects p ON p.id=m.repository_id WHERE p.workspace_id=?", [workspace])?
                .iter()
                .filter(|m| hashes.contains(key_hash("memory.namespace.delete", s(m, "id")).as_str()))
                .count();
            Ok(
                json!({"verified_local":reappeared == 0 && receipt["verified_local"] == true,
                "reappeared_memories":reappeared}),
            )
        }
        "storage.prune" | "retention.graph" | "repository.forget" => {
            // Pruned keys are kept only as hashes; the removal was
            // re-counted when the receipt was signed.
            Ok(
                json!({"verified_local":receipt["verified_local"] == true,"recheck":"at_deletion_time"}),
            )
        }
        _ => Err(bad("Unknown deletion receipt")),
    }
}

/// Receipts of this workspace, newest first, with the chain status.
pub fn receipt_list(db: &Connection, workspace: &str) -> crate::db::Result<Value> {
    // SQLite's json_extract reads a JSON true as 1; the PostgreSQL store's
    // as the text '1'.
    let receipts: Vec<Value> = rows(
        db,
        if db.engine() == Engine::Sqlite {
            "SELECT id,sequence,repository_id,operation,target,digest,previous,created_at,json_extract(body,'$.verified_local') AS verified_local,json_extract(body,'$.external_pending') AS external_pending FROM am_deletion_receipts WHERE workspace_id=? ORDER BY sequence DESC LIMIT 200"
        } else {
            "SELECT id,sequence,repository_id,operation,target,digest,previous,created_at,CASE WHEN json_extract(body,'$.verified_local')='1' THEN 1 ELSE 0 END AS verified_local,CASE WHEN json_extract(body,'$.external_pending')='1' THEN 1 ELSE 0 END AS external_pending FROM am_deletion_receipts WHERE workspace_id=? ORDER BY sequence DESC LIMIT 200"
        },
        [workspace],
    )?
    .into_iter()
    .map(|mut r| {
        for key in ["verified_local", "external_pending"] {
            r[key] = json!(r[key] == 1);
        }
        r
    })
    .collect();
    Ok(json!({"receipts":receipts,"chain":chain(db, workspace)?}))
}

/// After a deletion commits: on SQLite, flush deleted pages out of the
/// write-ahead log (`secure_delete` has already zeroed them in the
/// database pages). On PostgreSQL, vacuum the store's tables, so that the
/// rows deleted are removed from them and their space is reused; the
/// server manages its own write-ahead log, and the deleted bytes stay in
/// its segments until it recycles them, and in any archive of them.
pub fn checkpoint(db: &Connection) -> crate::db::Result<Value> {
    if db.engine() == Engine::Sqlite {
        let (busy, log, done) = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        return Ok(
            json!({"wal_checkpoint":if busy == 0 {"truncated"} else {"busy"},"log_frames":log,"checkpointed_frames":done}),
        );
    }
    let tables = table_names(db)?;
    for table in &tables {
        db.execute_batch(&format!(
            "VACUUM (SKIP_LOCKED) \"{}\"",
            table.replace('"', "\"\"")
        ))?;
    }
    Ok(
        json!({"wal_checkpoint":"server-managed","vacuumed_tables":tables.len(),"engine":"postgresql"}),
    )
}

// ------------------------------------------------------------ retention

/// Episodes that fall outside the newest `keep` for `repository`, as an
/// SQL fragment usable in `episode IN (...)`.
const OLDER_THAN: &str = "SELECT episode FROM gf_episodes WHERE repository_id=?1 \
     AND sequence <= (SELECT coalesce(max(sequence),0) FROM gf_episodes WHERE repository_id=?1) - ?2";

/// Apply `retention` to one repository: bound the per-episode by-products
/// (execution coverage, closed cross-repository edges, receiver-resolution
/// leftovers) to the newest episodes of the repository; nodes, edges and
/// episodes themselves are never removed here. Returns per-table deleted
/// row counts.
pub fn retention_apply(
    db: &Connection,
    repository: &str,
    retention: &RetentionPolicy,
) -> crate::db::Result<Value> {
    let coverage = db.execute(
        &format!(
            "DELETE FROM gf_test_coverage WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"
        ),
        params![repository, retention.coverage_episodes as i64],
    )?;
    let uploads = db.execute(
        &format!(
            "DELETE FROM gf_coverage_uploads WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"
        ),
        params![repository, retention.coverage_episodes as i64],
    )?;
    let inventories = db.execute(
        &format!(
            "DELETE FROM gf_coverage_inventory WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"
        ),
        params![repository, retention.coverage_episodes as i64],
    )?;
    // Closed cross edges are history: drop those whose *own* side of the
    // edge points at an episode this repository no longer keeps. Open
    // edges describe the current link state and always stay.
    let cross_edges = db.execute(
        &format!(
            "DELETE FROM gf_cross_edges WHERE valid_to_episode IS NOT NULL AND (\
               (source_repository_id=?1 AND source_episode IN ({OLDER_THAN})) OR \
               (target_repository_id=?1 AND target_episode IN ({OLDER_THAN})))"
        ),
        params![repository, retention.cross_edge_episodes as i64],
    )?;
    let cross_unresolved = db.execute(
        &format!(
            "DELETE FROM gf_cross_unresolved WHERE valid_to_episode IS NOT NULL \
             AND source_repository_id=?1 AND source_episode IN ({OLDER_THAN})"
        ),
        params![repository, retention.cross_edge_episodes as i64],
    )?;
    let unresolved = db.execute(
        &format!(
            "DELETE FROM gf_unresolved_calls WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"
        ),
        params![repository, retention.unresolved_episodes as i64],
    )?;
    Ok(json!({
        "coverage": coverage,
        "coverage_uploads": uploads,
        "coverage_inventory": inventories,
        "cross_edges": cross_edges,
        "cross_unresolved": cross_unresolved,
        "unresolved_calls": unresolved,
    }))
}

/// Rows [`retention_apply`] would delete now, per table (all zero right
/// after it ran).
pub fn retention_remaining(
    db: &Connection,
    repository: &str,
    retention: &RetentionPolicy,
) -> crate::db::Result<Value> {
    let count = |sql: &str, keep: usize| -> crate::db::Result<i64> {
        Ok(db.query_row(sql, params![repository, keep as i64], |r| r.get(0))?)
    };
    Ok(json!({
        "coverage": count(&format!("SELECT count(*) FROM gf_test_coverage WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"), retention.coverage_episodes)?,
        "coverage_uploads": count(&format!("SELECT count(*) FROM gf_coverage_uploads WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"), retention.coverage_episodes)?,
        "coverage_inventory": count(&format!("SELECT count(*) FROM gf_coverage_inventory WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"), retention.coverage_episodes)?,
        "cross_edges": count(&format!(
            "SELECT count(*) FROM gf_cross_edges WHERE valid_to_episode IS NOT NULL AND (\
               (source_repository_id=?1 AND source_episode IN ({OLDER_THAN})) OR \
               (target_repository_id=?1 AND target_episode IN ({OLDER_THAN})))"), retention.cross_edge_episodes)?,
        "cross_unresolved": count(&format!(
            "SELECT count(*) FROM gf_cross_unresolved WHERE valid_to_episode IS NOT NULL \
             AND source_repository_id=?1 AND source_episode IN ({OLDER_THAN})"), retention.cross_edge_episodes)?,
        "unresolved_calls": count(&format!("SELECT count(*) FROM gf_unresolved_calls WHERE repository_id=?1 AND episode IN ({OLDER_THAN})"), retention.unresolved_episodes)?,
    }))
}

/// The sources the project's reviewed memories cite, in shared memory and
/// in every memory namespace. Retention forgets documents for the whole
/// project (forgetting one removes the memories of every namespace that
/// cite it), so a source-retention policy keeps a document a namespace's
/// reviewed memory cites as it keeps one shared memory cites, whoever runs
/// the policy. Only admins plan retention, so the plan never tells another
/// key what a namespace cites.
pub fn cited_by_reviewed(db: &Connection, repository: &str) -> crate::db::Result<BTreeSet<String>> {
    let mut cited = BTreeSet::new();
    for memory in rows(
        db,
        "SELECT data FROM repo_memories WHERE repository_id=? AND state='reviewed'",
        [repository],
    )? {
        let data: Value = serde_json::from_str(s(&memory, "data")).unwrap_or(Value::Null);
        for field in ["native_sources", "evidence_links"] {
            if let Some(sources) = data[field].as_object() {
                cited.extend(sources.keys().cloned());
            }
        }
    }
    Ok(cited)
}

/// Whether the repository holds the connector.
pub fn connector_exists(
    db: &Connection,
    repository: &str,
    connector: &str,
) -> crate::db::Result<bool> {
    Ok(one(
        db,
        "SELECT id FROM am_connectors WHERE repository_id=? AND id=?",
        params![repository, connector],
    )?
    .is_some())
}

/// A connector's documents as `(id, metadata)` pairs, in id order.
pub fn connector_documents(
    db: &Connection,
    connector: &str,
) -> crate::db::Result<Vec<(String, String)>> {
    Ok(rows(
        db,
        "SELECT id,metadata FROM am_connector_docs WHERE connector_id=? ORDER BY id",
        [connector],
    )?
    .iter()
    .map(|d| (s(d, "id").to_string(), s(d, "metadata").to_string()))
    .collect())
}

/// Tables reported by [`stats`]: name → (SQL filter, text columns whose
/// lengths approximate the row's content bytes).
const STAT_TABLES: &[(&str, &str, &str, &[&str])] = &[
    (
        "nodes",
        "gf_nodes",
        "repository_id=?1",
        &[
            "node_id",
            "attributes",
            "valid_from_episode",
            "valid_to_episode",
        ],
    ),
    (
        "edges",
        "gf_edges",
        "repository_id=?1",
        &[
            "source",
            "target",
            "relation",
            "key",
            "attributes",
            "valid_from_episode",
            "valid_to_episode",
        ],
    ),
    (
        "edge_sources",
        "gf_edge_sources",
        "repository_id=?1",
        &["relpath", "source_location", "derivation"],
    ),
    (
        "coverage",
        "gf_test_coverage",
        "repository_id=?1",
        &["episode", "test_id", "test_node_id", "relpath"],
    ),
    (
        "coverage_inventory",
        "gf_coverage_inventory",
        "repository_id=?1",
        &["episode", "inventory"],
    ),
    (
        "cross_edges",
        "gf_cross_edges",
        "source_repository_id=?1 OR target_repository_id=?1",
        &[
            "source_episode",
            "source_node_id",
            "source_stable_id",
            "target_episode",
            "target_node_id",
            "target_stable_id",
            "relation",
            "module_path",
            "symbol",
        ],
    ),
    (
        "unresolved_calls",
        "gf_unresolved_calls",
        "repository_id=?1",
        &["episode", "caller", "callee", "call"],
    ),
];

/// The cross-project edges of `repository` grouped by the project at their
/// other end: that project's id, the edge count and the content bytes, as
/// [`stats`] counts them.
pub fn cross_edge_ends(
    db: &Connection,
    repository: &str,
) -> crate::db::Result<Vec<(String, i64, i64)>> {
    let (_, _, _, columns) = STAT_TABLES
        .iter()
        .find(|(name, ..)| *name == "cross_edges")
        .expect("the table is listed");
    let lengths = columns
        .iter()
        .map(|c| format!("coalesce(length({c}),0)"))
        .collect::<Vec<_>>()
        .join("+");
    Ok(rows(
        db,
        &format!(
            "SELECT CASE WHEN source_repository_id=?1 THEN target_repository_id ELSE source_repository_id END AS other, \
             count(*) AS n,sum({lengths})+count(*)*16 AS bytes FROM gf_cross_edges \
             WHERE source_repository_id=?1 OR target_repository_id=?1 GROUP BY 1"
        ),
        [repository],
    )?
    .iter()
    .map(|row| {
        (
            s(row, "other").to_string(),
            row["n"].as_i64().unwrap_or(0),
            row["bytes"].as_i64().unwrap_or(0),
        )
    })
    .collect())
}

/// Per-repository size report: row counts and *content bytes* per table
/// (the sum of the listed text columns' lengths plus a fixed 16 bytes per
/// row — an approximation of what the rows carry, not SQLite page usage,
/// which includes indexes and free space and is only available per
/// database), episode count, and the latest `impact.report` wall-clock
/// time.
pub fn stats(db: &Connection, repository: &str) -> crate::db::Result<Value> {
    stats_excluding(db, repository, &[])
}

/// [`stats`] without the cross-project edges that end at the `unreadable`
/// projects.
pub fn stats_excluding(
    db: &Connection,
    repository: &str,
    unreadable: &[String],
) -> crate::db::Result<Value> {
    let mut tables = serde_json::Map::new();
    let mut total_bytes = 0i64;
    for (name, table, filter, columns) in STAT_TABLES {
        let lengths = columns
            .iter()
            .map(|c| format!("coalesce(length({c}),0)"))
            .collect::<Vec<_>>()
            .join("+");
        let row = if *table == "gf_cross_edges" && !unreadable.is_empty() {
            let (blocked, listed) = if db.engine() == Engine::Sqlite {
                (
                    serde_json::json!(unreadable).to_string(),
                    "(SELECT value FROM json_each(?2))",
                )
            } else {
                (
                    crate::db::text_array(unreadable),
                    "(SELECT unnest(CAST(?2::text AS text[])))",
                )
            };
            one(
                db,
                &format!("SELECT count(*) AS rows_, coalesce(sum({lengths}),0)+count(*)*16 AS bytes FROM {table} WHERE ({filter}) AND source_repository_id NOT IN {listed} AND target_repository_id NOT IN {listed}"),
                crate::db::params![repository, blocked],
            )?
        } else {
            one(
                db,
                &format!("SELECT count(*) AS rows_, coalesce(sum({lengths}),0)+count(*)*16 AS bytes FROM {table} WHERE {filter}"),
                [repository],
            )?
        }
        .unwrap_or_else(|| json!({"rows_": 0, "bytes": 0}));
        let bytes = row["bytes"].as_i64().unwrap_or(0);
        total_bytes += bytes;
        tables.insert(
            name.to_string(),
            json!({"rows": row["rows_"].as_i64().unwrap_or(0), "content_bytes": bytes}),
        );
    }
    let episodes = one(
        db,
        "SELECT count(*) AS n, coalesce(sum(length(attributes)),0) AS attribute_bytes FROM gf_episodes WHERE repository_id=?",
        [repository],
    )?
    .unwrap_or_else(|| json!({"n": 0, "attribute_bytes": 0}));
    let uploads = rows(
        db,
        "SELECT episode, source, granularity, tests, files, ranges, created_at FROM gf_coverage_uploads WHERE repository_id=? ORDER BY id DESC LIMIT 20",
        [repository],
    )?;
    let last_report = one(
        db,
        "SELECT elapsed_ms, changed_files, base_episode, head_episode, created_at FROM gf_report_timings WHERE repository_id=? ORDER BY id DESC LIMIT 1",
        [repository],
    )?;
    let report_count: i64 = db.query_row(
        "SELECT count(*) FROM gf_report_timings WHERE repository_id=?",
        [repository],
        |r| r.get(0),
    )?;
    let database_bytes: i64 = db.query_row(
        if db.engine() == Engine::Sqlite {
            "SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size()"
        } else {
            "SELECT coalesce(sum(pg_total_relation_size(format('%I.%I', table_schema, table_name)::regclass)),0)::bigint FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'"
        },
        [],
        |r| r.get(0),
    )?;
    Ok(json!({
        "repository_id": repository,
        "episodes": episodes["n"],
        "episode_attribute_bytes": episodes["attribute_bytes"],
        "tables": tables,
        "content_bytes": total_bytes,
        "database_bytes_all_repositories": database_bytes,
        "coverage_uploads": uploads,
        "impact_reports": report_count,
        "last_impact_report": last_report.map(|r| json!({
            "elapsed_ms": r["elapsed_ms"],
            "changed_files": r["changed_files"],
            "base_episode": r["base_episode"],
            "head_episode": r["head_episode"],
            "created_at": r["created_at"],
        })),
        "bytes_note": "content_bytes sums the text columns of the rows (+16 bytes/row); database_bytes_all_repositories is the SQLite file size, shared by every repository; only the workspace's owner is told.",
    }))
}

// ------------------------------------------------------------ storage prune

/// What [`prune_storage`] removed from a repository.
#[derive(Clone, Debug, Default)]
pub struct PruneOutcome {
    pub freed: u64,
    pub originals_freed: u64,
    pub kept_snapshots: usize,
    pub snapshots_removed: Vec<String>,
    pub objects_removed: Vec<String>,
    pub originals_removed: Vec<(String, String)>,
    pub syncs_removed: usize,
}

/// `storage.prune`: drop snapshots past `keep` (newest, plus the current
/// and run-referenced ones), the objects and originals nothing retained
/// references any more, and finished syncs. `current_snapshot` is the
/// repository's head snapshot. Memory revisions' referenced objects stay.
pub fn prune_storage(
    db: &Connection,
    repository: &str,
    keep: usize,
    current_snapshot: &str,
) -> crate::db::Result<PruneOutcome> {
    let mut outcome = PruneOutcome::default();
    let snapshots = rows(
        db,
        "SELECT sha256,manifest FROM repo_snapshots WHERE repository_id=? ORDER BY created_at DESC,sha256",
        [repository],
    )?;
    let mut keep_snapshots: BTreeSet<String> = snapshots
        .iter()
        .take(keep)
        .map(|r| s(r, "sha256").to_string())
        .collect();
    keep_snapshots.insert(current_snapshot.to_string());
    for run in rows(
        db,
        "SELECT start_snapshot,end_snapshot FROM repo_runs WHERE repository_id=?",
        [repository],
    )? {
        for key in ["start_snapshot", "end_snapshot"] {
            if let Some(v) = run[key].as_str() {
                keep_snapshots.insert(v.to_string());
            }
        }
    }
    let mut objects: BTreeSet<String> = crate::sync::heads(db, repository)?
        .into_iter()
        .map(|head| head.sha256)
        .collect();
    for snapshot in &snapshots {
        if keep_snapshots.contains(s(snapshot, "sha256")) {
            let manifest: Value = serde_json::from_str(s(snapshot, "manifest"))
                .map_err(|e| bad(format!("Invalid JSON data: {e}")))?;
            for value in manifest.as_object().into_iter().flat_map(|o| o.values()) {
                if let Some(sha) = value["sha256"].as_str() {
                    objects.insert(sha.to_string());
                }
            }
        } else {
            outcome
                .snapshots_removed
                .push(s(snapshot, "sha256").to_string());
        }
    }
    delete_single_chunked(
        db,
        "repo_snapshots",
        "sha256",
        repository,
        &outcome.snapshots_removed,
    )?;
    for revision in rows(
        db,
        "SELECT r.data FROM repo_memory_revisions r JOIN repo_memories m ON m.id=r.memory_id WHERE m.repository_id=?",
        [repository],
    )? {
        let mut memory: Value = serde_json::from_str(s(&revision, "data"))
            .map_err(|e| bad(format!("Invalid JSON data: {e}")))?;
        decode(&mut memory, "data")?;
        for sha in memory["data"]["dependencies"]
            .as_object()
            .into_iter()
            .flat_map(|o| o.values())
            .filter_map(Value::as_str)
        {
            objects.insert(sha.to_string());
        }
    }
    for pending in rows(
        db,
        "SELECT manifest FROM repo_syncs WHERE repository_id=? AND state IN ('pending','preparing')",
        [repository],
    )? {
        if let Ok(manifest) = serde_json::from_str::<Value>(s(&pending, "manifest")) {
            for value in manifest.as_object().into_iter().flat_map(|o| o.values()) {
                if let Some(sha) = value["sha256"].as_str() {
                    objects.insert(sha.to_string());
                }
            }
        }
    }
    for object in rows(
        db,
        "SELECT sha256,bytes FROM repo_objects WHERE repository_id=?",
        [repository],
    )? {
        if !objects.contains(s(&object, "sha256")) {
            outcome.freed += object["bytes"].as_u64().unwrap_or(0);
            outcome
                .objects_removed
                .push(s(&object, "sha256").to_string());
        }
    }
    delete_single_chunked(
        db,
        "repo_objects",
        "sha256",
        repository,
        &outcome.objects_removed,
    )?;
    outcome.syncs_removed = db.execute(
        "DELETE FROM repo_syncs WHERE repository_id=? AND state NOT IN ('pending','preparing')",
        [repository],
    )?;
    for original in rows(
        db,
        "SELECT source_id,sha256,text_sha256,length(bytes) AS bytes FROM am_original_documents WHERE repository_id=?",
        [repository],
    )? {
        // Keep originals referenced by any retained source object,
        // including snapshots.
        let current = one(
            db,
            "SELECT 1 AS yes FROM am_connector_docs WHERE connector_id IN (SELECT id FROM am_connectors WHERE repository_id=?) AND 'connector:'||connector_id||':'||id=? AND present=1 AND json_extract(metadata,'$.provider_metadata.original_sha256')=?",
            params![repository, s(&original, "source_id"), s(&original, "sha256")],
        )?
        .is_some();
        if !current && !objects.contains(s(&original, "text_sha256")) {
            outcome.originals_freed += original["bytes"].as_u64().unwrap_or(0);
            outcome.originals_removed.push((
                s(&original, "source_id").to_string(),
                s(&original, "sha256").to_string(),
            ));
        }
    }
    delete_originals_chunked(db, repository, &outcome.originals_removed)?;
    outcome.kept_snapshots = keep_snapshots.len();
    Ok(outcome)
}

fn set_arguments<S: AsRef<str>>(db: &Connection, chunk: &[S]) -> String {
    if db.engine() == Engine::Sqlite {
        json!(chunk.iter().map(AsRef::as_ref).collect::<Vec<_>>()).to_string()
    } else {
        crate::db::text_array(chunk)
    }
}

fn in_set(db: &Connection, column: &str) -> String {
    if db.engine() == Engine::Sqlite {
        format!("{column} IN (SELECT value FROM json_each(?))")
    } else {
        format!("{column} = ANY(CAST(?::text AS text[]))")
    }
}

/// Rows still present for single-column keys of `table`, summed in bounded
/// chunks.
fn still_present_single(
    db: &Connection,
    table: &str,
    column: &str,
    repository: &str,
    keys: &[String],
) -> crate::db::Result<i64> {
    if keys.is_empty() {
        return Ok(0);
    }
    let sql = format!(
        "SELECT count(*) FROM {table} WHERE repository_id=? AND {}",
        in_set(db, column)
    );
    let mut stmt = db.prepare_cached(&sql)?;
    let mut total = 0i64;
    for chunk in keys.chunks(crate::db::Batch::ROWS) {
        total += stmt.query_row(params![repository, set_arguments(db, chunk)], |r| {
            r.get::<_, i64>(0)
        })?;
    }
    Ok(total)
}

fn delete_single_chunked(
    db: &Connection,
    table: &str,
    column: &str,
    repository: &str,
    keys: &[String],
) -> crate::db::Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "DELETE FROM {table} WHERE repository_id=? AND {}",
        in_set(db, column)
    );
    let mut stmt = db.prepare_cached(&sql)?;
    for chunk in keys.chunks(crate::db::Batch::ROWS) {
        stmt.execute(params![repository, set_arguments(db, chunk)])?;
    }
    Ok(())
}

const ORIGINALS_SQLITE: &str = "(source_id, sha256) IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?2))";
const ORIGINALS_POSTGRES: &str = "(source_id, sha256) IN (SELECT u.source_id, u.sha256 FROM unnest(CAST(?2::text AS text[]), CAST(?3::text AS text[])) AS u(source_id, sha256))";

fn still_present_originals(
    db: &Connection,
    repository: &str,
    keys: &[(String, String)],
) -> crate::db::Result<i64> {
    let mut total = 0i64;
    for chunk in keys.chunks(crate::db::Batch::ROWS) {
        let count = "SELECT count(*) FROM am_original_documents WHERE repository_id=?1 AND ";
        total += if db.engine() == Engine::Sqlite {
            db.query_row(
                &format!("{count}{ORIGINALS_SQLITE}"),
                params![repository, json!(chunk).to_string()],
                |r| r.get::<_, i64>(0),
            )?
        } else {
            let sources: Vec<&str> = chunk.iter().map(|(s, _)| s.as_str()).collect();
            let shas: Vec<&str> = chunk.iter().map(|(_, h)| h.as_str()).collect();
            db.query_row(
                &format!("{count}{ORIGINALS_POSTGRES}"),
                params![
                    repository,
                    crate::db::text_array(&sources),
                    crate::db::text_array(&shas)
                ],
                |r| r.get::<_, i64>(0),
            )?
        };
    }
    Ok(total)
}

fn delete_originals_chunked(
    db: &Connection,
    repository: &str,
    keys: &[(String, String)],
) -> crate::db::Result<()> {
    for chunk in keys.chunks(crate::db::Batch::ROWS) {
        let delete = "DELETE FROM am_original_documents WHERE repository_id=?1 AND ";
        if db.engine() == Engine::Sqlite {
            db.execute(
                &format!("{delete}{ORIGINALS_SQLITE}"),
                params![repository, json!(chunk).to_string()],
            )?;
        } else {
            let sources: Vec<&str> = chunk.iter().map(|(s, _)| s.as_str()).collect();
            let shas: Vec<&str> = chunk.iter().map(|(_, h)| h.as_str()).collect();
            db.execute(
                &format!("{delete}{ORIGINALS_POSTGRES}"),
                params![
                    repository,
                    crate::db::text_array(&sources),
                    crate::db::text_array(&shas)
                ],
            )?;
        }
    }
    Ok(())
}

fn still_present_connector_rows(
    db: &Connection,
    table: &str,
    repository: &str,
    sources: &[String],
) -> crate::db::Result<i64> {
    let key = "('connector:'||x.connector_id||':'||x.id)";
    let sql = format!(
        "SELECT count(*) FROM {table} x JOIN am_connectors c ON c.id=x.connector_id WHERE c.repository_id=?1 AND {}",
        if db.engine() == Engine::Sqlite {
            format!("{key} IN (SELECT value FROM json_each(?2))")
        } else {
            format!("{key} = ANY(CAST(?2::text AS text[]))")
        }
    );
    let mut total = 0i64;
    for chunk in sources.chunks(crate::db::Batch::ROWS) {
        total += db.query_row(&sql, params![repository, set_arguments(db, chunk)], |r| {
            r.get::<_, i64>(0)
        })?;
    }
    Ok(total)
}

/// Re-count what [`prune_storage`] removed, and the documents the caller
/// erased because their provider deleted them (`absent`, as source ids; run
/// after the caller's index merges): no silent deletion.
pub fn prune_remaining(
    db: &Connection,
    repository: &str,
    outcome: &PruneOutcome,
    absent: &BTreeSet<String>,
) -> crate::db::Result<Value> {
    let absent: Vec<String> = absent.iter().cloned().collect();
    Ok(json!({
        "repo_snapshots":still_present_single(db,"repo_snapshots","sha256",repository,&outcome.snapshots_removed)?,
        "repo_objects":still_present_single(db,"repo_objects","sha256",repository,&outcome.objects_removed)?,
        "am_original_documents":still_present_originals(db,repository,&outcome.originals_removed)?,
        "am_connector_docs":still_present_connector_rows(db,"am_connector_docs",repository,&absent)?,
        "am_connector_versions":still_present_connector_rows(db,"am_connector_versions",repository,&absent)?,
    }))
}

// ------------------------------------------------------------ connectors

/// `connector.state`: activate or pause a connector (its staged rows and
/// the project's model cache go; derived state is invalidated). The caller
/// clears its in-process feature cache itself.
pub fn set_connector_state(
    db: &Connection,
    repository: &str,
    connector: &str,
    state: &str,
) -> crate::db::Result<()> {
    db.execute(
        "UPDATE am_connectors SET state=?,generation=generation+1,cursor=NULL,last_sync=NULL WHERE id=?",
        params![state, connector],
    )?;
    db.execute(
        "DELETE FROM am_connector_stage WHERE connector_id=?",
        [connector],
    )?;
    db.execute(
        "DELETE FROM am_model_cache WHERE repository_id=?",
        [repository],
    )?;
    invalidate(db, repository)?;
    Ok(())
}

/// A connector's ids, in order (a project deletion names them in its
/// receipt).
pub fn connector_ids(db: &Connection, repository: &str) -> crate::db::Result<Vec<String>> {
    Ok(rows(
        db,
        "SELECT id FROM am_connectors WHERE repository_id=? ORDER BY id",
        [repository],
    )?
    .iter()
    .map(|c| s(c, "id").to_string())
    .collect())
}

/// A project's row.
pub fn project_row(db: &Connection, repository: &str) -> crate::db::Result<Option<Value>> {
    one(db, "SELECT * FROM repo_projects WHERE id=?", [repository])
}

/// Delete a project's own row; its tables cascade.
pub fn delete_project_row(db: &Connection, repository: &str) -> crate::db::Result<()> {
    db.execute("DELETE FROM repo_projects WHERE id=?", [repository])?;
    Ok(())
}

// ------------------------------------------------------------ backup

/// The scrub every portable backup gets, engine variants: unusable
/// encrypted credentials are paused, pending external cleanup is paused,
/// queued work is cancelled, secrets are removed. The caller's extensions
/// scrub their own tables after this.
pub const SCRUB_BACKUP_SQLITE: &str = "PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; BEGIN IMMEDIATE; UPDATE am_connectors SET state='paused',last_sync=NULL,cursor=NULL,generation=generation+1 WHERE credential_env LIKE 'secret:%' OR credential_env LIKE 'oauth:%'; UPDATE am_projection_cleanup SET state='paused',lease_token=NULL,lease_until=NULL WHERE state!='complete'; UPDATE am_jobs SET state='cancelled' WHERE state IN ('queued','retry','running'); DELETE FROM am_secrets; COMMIT;";
pub const SCRUB_BACKUP_POSTGRES: &str = "BEGIN; UPDATE am_connectors SET state='paused',last_sync=NULL,cursor=NULL,generation=generation+1 WHERE credential_env LIKE 'secret:%' OR credential_env LIKE 'oauth:%'; UPDATE am_projection_cleanup SET state='paused',lease_token=NULL,lease_until=NULL WHERE state!='complete'; UPDATE am_jobs SET state='cancelled' WHERE state IN ('queued','retry','running'); DELETE FROM am_secrets; COMMIT;";

/// Write a backup of a SQLite store to `path` (created, never replaced,
/// mode 0600): SQLite's online backup, then the scrub, the caller's own
/// `scrub` (its extensions' tables), a compaction and an integrity check.
/// On any failure the file is removed.
pub fn backup_sqlite(
    source: &Connection,
    path: &Path,
    scrub: &dyn Fn(&Connection) -> crate::db::Result<()>,
) -> crate::db::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path)?;
    drop(file);
    let result = (|| {
        source
            .sqlite_connection()
            .ok_or_else(|| bad("Not a SQLite store"))?
            .backup(
                rusqlite::MAIN_DB,
                path,
                None::<fn(rusqlite::backup::Progress)>,
            )
            .map_err(crate::db::Error::from)?;
        // Opened as every SQLite release opened it: the data folder may be
        // reached through a link.
        let backup = Connection::from_sqlite(
            rusqlite::Connection::open(path).map_err(crate::db::Error::from)?,
            path,
        );
        // A portable source backup must not silently contain unusable
        // encrypted credentials or require copying the device's master key
        // beside it.
        backup.execute_batch(SCRUB_BACKUP_SQLITE)?;
        scrub(&backup)?;
        backup.execute_batch("VACUUM;")?;
        let check: String = backup.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(bad("Backup integrity verification failed"));
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

/// A SQLite backup opened for offboarding's edit in place: read-write,
/// `secure_delete` on, a short busy timeout.
pub fn open_sqlite_backup(path: &Path) -> crate::db::Result<Connection> {
    let lite = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(crate::db::Error::from)?;
    let db = Connection::from_sqlite(lite, path);
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.pragma_update(None, "secure_delete", true)?;
    Ok(db)
}

/// A SQLite backup opened immutable, so that reading it changes nothing;
/// `None` when it does not open.
pub fn open_sqlite_immutable(path: &Path) -> Option<Connection> {
    let mut uri = String::from("file:");
    for c in path.to_str()?.chars() {
        match c {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3f"),
            '#' => uri.push_str("%23"),
            c => uri.push(c),
        }
    }
    uri.push_str("?immutable=1");
    let lite = rusqlite::Connection::open_with_flags(
        &uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .ok()?;
    Some(Connection::from_sqlite(lite, path))
}

/// After a SQLite backup was edited in place: compact it, truncate its
/// write-ahead log and answer its integrity check.
pub fn compact_sqlite_backup(db: &Connection) -> crate::db::Result<String> {
    db.execute_batch("VACUUM;")?;
    db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    Ok(db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?)
}

// ------------------------------------------------------------ offboarding reads

/// Rows the store holds for `scope`, by table: every table with a
/// `repository_id` column.
pub fn repository_counts(
    db: &Connection,
    scope: &[String],
) -> crate::db::Result<BTreeMap<String, i64>> {
    let mut counts = BTreeMap::new();
    for table in table_names(db)? {
        let table = table.as_str();
        if !column_exists(db, table, "repository_id")? {
            continue;
        }
        let sql = format!(
            "SELECT count(*) FROM \"{}\" WHERE repository_id=?",
            table.replace('"', "\"\"")
        );
        let mut n = 0i64;
        for repository in scope {
            n += db.query_row(&sql, [repository], |r| r.get::<_, i64>(0))?;
        }
        if n > 0 {
            counts.insert(table.to_string(), n);
        }
    }
    Ok(counts)
}

/// The projects of `scope` (and the PR scratch copies of `project` only a
/// backup still records) that a store holds, how many other projects it
/// holds, and whether any of them belongs to another workspace.
pub struct Held {
    pub ids: Vec<String>,
    pub others: i64,
    pub foreign: bool,
}

pub fn held_in(
    db: &Connection,
    project: &str,
    scope: &[String],
    workspace: &str,
) -> crate::db::Result<Held> {
    let mut ids = scope.to_vec();
    if crate::projection::table_exists(db, "repo_pr_scratch")? {
        for row in rows(
            db,
            "SELECT repository_id FROM repo_pr_scratch WHERE project_id=? ORDER BY repository_id",
            [project],
        )? {
            let copy = s(&row, "repository_id").to_string();
            if !ids.contains(&copy) {
                ids.push(copy);
            }
        }
    }
    let (mut present, mut foreign) = (Vec::new(), false);
    for id in ids {
        if let Some(row) = one(
            db,
            "SELECT workspace_id FROM repo_projects WHERE id=?",
            [&id],
        )? {
            foreign |= s(&row, "workspace_id") != workspace;
            present.push(id);
        }
    }
    let total: i64 = db.query_row("SELECT count(*) FROM repo_projects", [], |r| r.get(0))?;
    Ok(Held {
        others: total - present.len() as i64,
        ids: present,
        foreign,
    })
}

/// Pause a store's pending external cleanup, as `graphicle backup` and
/// offboarding's backup scrub do.
pub fn pause_projection_cleanup(db: &Connection) -> crate::db::Result<usize> {
    Ok(db.execute(
        "UPDATE am_projection_cleanup SET state='paused',lease_token=NULL,lease_until=NULL WHERE state!='complete'",
        [],
    )?)
}

/// Index the foreign keys of a SQLite backup that no index of theirs starts
/// with, and name the indexes made. A backup keeps the tables of the release
/// that wrote it, and earlier ones lacked indexes that the cascade of a
/// removed project needs: each removed edge read the whole of
/// `gf_edge_sources`. Nothing here removes a workspace, so the keys that name
/// one are left out.
pub fn index_references(db: &Connection) -> crate::db::Result<Vec<String>> {
    let quote = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
    let mut keys: BTreeMap<(String, i64), Vec<String>> = Default::default();
    for row in rows(
        db,
        "SELECT m.name AS child,k.id,k.\"from\" AS name FROM sqlite_master m,pragma_foreign_key_list(m.name) k \
         WHERE m.type='table' AND k.\"table\"<>'workspaces' ORDER BY m.name,k.id,k.seq",
        [],
    )? {
        keys.entry((
            s(&row, "child").to_string(),
            row["id"].as_i64().unwrap_or(0),
        ))
        .or_default()
        .push(s(&row, "name").to_string());
    }
    let mut leading: BTreeMap<(String, String), Vec<String>> = Default::default();
    for row in rows(
        db,
        "SELECT m.name AS child,i.name AS indexed,p.name FROM sqlite_master m,pragma_index_list(m.name) i,pragma_index_info(i.name) p \
         WHERE m.type='table' AND i.partial=0 ORDER BY m.name,i.name,p.seqno",
        [],
    )? {
        leading
            .entry((s(&row, "child").to_string(), s(&row, "indexed").to_string()))
            .or_default()
            .push(s(&row, "name").to_string());
    }
    let mut made = Vec::new();
    for ((child, _), columns) in &keys {
        let found = leading.iter().any(|((table, _), indexed)| {
            table == child
                && indexed
                    .get(..columns.len())
                    .is_some_and(|first| columns.iter().all(|c| first.contains(c)))
        });
        if found {
            continue;
        }
        let name = format!("offboard_reference_{}", made.len());
        let columns: Vec<String> = columns.iter().map(|c| quote(c)).collect();
        db.execute_batch(&format!(
            "CREATE INDEX {name} ON {}({})",
            quote(child),
            columns.join(",")
        ))?;
        made.push(name);
    }
    Ok(made)
}

/// Drop the named indexes ([`index_references`]).
pub fn drop_indexes(db: &Connection, names: &[String]) -> crate::db::Result<()> {
    for name in names {
        db.execute_batch(&format!("DROP INDEX {name}"))?;
    }
    Ok(())
}

/// The first line of the engine's plan for a statement (SQLite), to check
/// which index it reads.
pub fn plan_detail(db: &Connection, statement: &str) -> crate::db::Result<String> {
    let plan = rows(db, &format!("EXPLAIN QUERY PLAN {statement}"), [])?;
    Ok(plan
        .first()
        .map(|row| s(row, "detail").to_string())
        .unwrap_or_default())
}

/// A project's synced folders (the offboarding plan lists them).
pub fn project_folders(db: &Connection, repository: &str) -> crate::db::Result<Vec<String>> {
    Ok(rows(
        db,
        "SELECT path FROM repo_folders WHERE repository_id=? AND path IS NOT NULL ORDER BY path",
        [repository],
    )?
    .iter()
    .map(|r| s(r, "path").to_string())
    .collect())
}

// ------------------------------------------------------------ the trait

/// The domain rows a chained receipt removed: its own rows, the derived
/// artifacts and the originals, per table family.
fn receipt_rows(receipt: &Value) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for section in ["rows", "derived", "originals"] {
        if let Some(map) = receipt["removed"][section].as_object() {
            for (table, n) in map {
                if let Some(n) = n.as_u64() {
                    *out.entry(table.clone()).or_default() += n as usize;
                }
            }
        }
    }
    out
}

/// The backend-neutral view of a stored receipt document.
fn receipt_of(receipt: &Value) -> Receipt {
    Receipt {
        id: s(receipt, "id").to_string(),
        operation: s(receipt, "operation").to_string(),
        rows: receipt_rows(receipt),
        hash: s(receipt, "digest").to_string(),
        previous: receipt["previous"].as_str().map(str::to_string),
        created_at: s(receipt, "deleted_at").to_string(),
        detail: receipt.to_string(),
    }
}

fn store_error(error: crate::db::Error) -> graphicle_store::StoreError {
    crate::dependencies::store_error(error)
}

/// A store-sql error as the trait's error, as the runtime edge reports
/// it: a message the operation chose stays as it was written.
fn edge_error(error: crate::db::Error) -> StoreError {
    match error {
        crate::db::Error::Other(message) => StoreError::Invalid(message),
        error => store_error(error),
    }
}

/// The per-episode by-product tables a retention trim counts, in the
/// order the store reports them.
const TRIM_TABLES: [&str; 6] = [
    "coverage",
    "coverage_uploads",
    "coverage_inventory",
    "cross_edges",
    "cross_unresolved",
    "unresolved_calls",
];

/// The statement that locks a namespace row for an erase on PostgreSQL
/// (`FOR UPDATE` waits for every holder of the writers' `FOR KEY SHARE`
/// lock and blocks new holders until the erase commits). SQLite already
/// serializes writers through `BEGIN IMMEDIATE`.
const NAMESPACE_ERASE_LOCK: &str =
    "SELECT 1 FROM am_memory_namespaces WHERE workspace_id=? AND name=? FOR UPDATE";

/// Acquire an exclusive row lock (`FOR UPDATE`) on `am_memory_namespaces`
/// on PostgreSQL for destructive or whole-namespace operations (`erase`,
/// `restore`), waiting for in-flight writes in `namespace` (which hold
/// `FOR KEY SHARE`) to finish and blocking new ones until this
/// transaction commits. A no-op on SQLite.
pub fn lock_namespace_for_erase(
    db: &Connection,
    workspace: &str,
    namespace: &str,
) -> crate::db::Result<()> {
    use crate::db::OptionalExtension;
    if db.engine() == Engine::Postgres {
        let _ = db
            .query_row(NAMESPACE_ERASE_LOCK, params![workspace, namespace], |r| {
                r.get::<_, i64>(0)
            })
            .optional()?;
    }
    Ok(())
}

/// The statement that locks a namespace row for an intra-namespace serialized
/// write on PostgreSQL (`FOR NO KEY UPDATE` serializes writers of one
/// namespace against each other and against the erase's `FOR UPDATE`,
/// without blocking other namespaces).
const NAMESPACE_SERIALIZED_WRITE_LOCK: &str =
    "SELECT 1 FROM am_memory_namespaces WHERE workspace_id=? AND name=? FOR NO KEY UPDATE";

/// Acquire `FOR NO KEY UPDATE` on `am_memory_namespaces` on PostgreSQL to
/// serialize writers within the same namespace. A no-op on SQLite.
pub fn lock_namespace_for_serialized_write(
    db: &Connection,
    workspace: &str,
    namespace: &str,
) -> crate::db::Result<()> {
    use crate::db::OptionalExtension;
    if db.engine() == Engine::Postgres {
        let _ = db
            .query_row(
                NAMESPACE_SERIALIZED_WRITE_LOCK,
                params![workspace, namespace],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;
    }
    Ok(())
}

impl Lifecycle for Connection {
    /// Forget a repository's derived artifacts, optionally only what
    /// `since` bounds: everything whose input may include anything the
    /// repository held at or after `since` (all of it when `since` is
    /// `None`), its cached answers, and the dependency-index entries that
    /// describe them. Originals stay; `erase` removes those. Signed as
    /// `repository.forget`.
    fn forget(
        &self,
        scope: &graphicle_store::Scope,
        repository: &str,
        since: Option<&str>,
    ) -> StoreResult<Receipt> {
        self.forget_derived(scope, repository, since)
            .map_err(store_error)
    }

    fn erase(
        &self,
        scope: &graphicle_store::Scope,
        repository: &str,
        target: &EraseScope,
        by: ErasedBy<'_>,
        covers: Covers,
        history: &[&str],
        cache: &mut dyn EmbeddingTexts,
        probe: &mut dyn FnMut(&dyn Fn(&str) -> bool) -> StoreResult<usize>,
    ) -> StoreResult<Outcome<Option<EraseReport>>> {
        let fscope = Scope::erase_scope(target);
        let operation = if matches!(by, ErasedBy::Retention(_)) {
            "retention.forget"
        } else if fscope.whole() {
            "connector.delete"
        } else {
            "source.forget"
        };
        let actor = Actor::from_scope(scope);
        // Capture coverage first; forget, erase, verify and sign in one
        // transaction.
        let started = now();
        let mut forget_plan =
            plan(self, &scope.workspace, repository, &fscope).map_err(edge_error)?;
        if covers == Covers::Named {
            forget_plan.by_name();
        }
        if forget_plan.sources() == 0 && !fscope.whole() {
            if !matches!(by, ErasedBy::Caller) {
                return Ok(Outcome::new(None, vec![]));
            }
            return Err(StoreError::Invalid(
                "None of these documents exist in this connector".to_string(),
            ));
        }
        enqueue_projection_cleanup(
            self,
            repository,
            if fscope.whole() {
                "connector_deleted"
            } else {
                "source_forgotten"
            },
        )
        .map_err(edge_error)?;
        let since = forget_plan.since().map(str::to_string);
        let mut forgotten = forget(
            self,
            &scope.workspace,
            repository,
            &fscope,
            since.as_deref(),
            cache,
        )
        .map_err(edge_error)?;
        if covers == Covers::Named {
            forgotten["naming_records"] =
                forget_naming(self, repository, &fscope).map_err(edge_error)?;
        }
        let erased = erase(self, repository, &fscope).map_err(edge_error)?;
        let derived_records_removed = forgotten["memories"].as_u64().unwrap_or(0) as usize;
        let mut happened = json!({"derived_records_removed":forgotten["memories"]});
        if matches!(by, ErasedBy::Retention(_)) {
            happened["retention"] = json!(true);
        }
        event(self, repository, "source_forgotten", happened).map_err(edge_error)?;
        let policy_value = match by {
            ErasedBy::Caller => None,
            ErasedBy::Retention(policy) | ErasedBy::Rule(policy) => Some(
                serde_json::from_str(policy)
                    .map_err(|e| StoreError::Invalid(format!("Invalid policy: {e}")))?,
            ),
        };
        let mut probe_error = None;
        let mut visible = |_: &Connection, scope: &Scope| -> crate::db::Result<usize> {
            let matcher = |id: &str| scope.source(id);
            match probe(&matcher) {
                Ok(visible) => Ok(visible),
                Err(error) => {
                    probe_error = Some(error);
                    Err(bad("serving probe failed"))
                }
            }
        };
        let receipt = match policy_receipt(
            self,
            &actor,
            &json!({"id":repository}),
            operation,
            forget_plan,
            &started,
            forgotten,
            erased,
            policy_value.as_ref(),
            history,
            &mut visible,
        ) {
            Ok(receipt) => receipt,
            Err(error) => return Err(probe_error.unwrap_or_else(|| edge_error(error))),
        };
        Ok(Outcome::new(
            Some(EraseReport {
                receipt: receipt_of(&receipt),
                derived_records_removed,
            }),
            vec![Effect::ClearMemoryCache {
                repository: repository.to_string(),
            }],
        ))
    }

    fn delete_memories(
        &self,
        scope: &graphicle_store::Scope,
        repository: &str,
        memory_id: &str,
        visible: &[MemoryLink],
        retained: &[&str],
        history: &[&str],
        cache: &mut dyn EmbeddingTexts,
    ) -> StoreResult<Outcome<DeleteReport>> {
        let actor = Actor::from_scope(scope);
        let namespace = scope.namespace.as_deref();
        let (deleted, removed) = delete_memories(
            self,
            &scope.workspace,
            repository,
            visible,
            memory_id,
            Some(namespace),
            cache,
        )
        .map_err(edge_error)?;
        // Shared memory never feeds a private namespace, and a
        // namespace's memory feeds only its own answers: purge only the
        // caller's scope so deleting shared or private memory never wipes
        // another namespace's jobs, vectors or caches.
        match namespace {
            None => crate::job_admin::purge_shared_derivations(self, repository, None),
            Some(namespace) => {
                crate::job_admin::purge_namespace_derivations(self, repository, Some(namespace))
            }
        }
        .map_err(edge_error)?;
        enqueue_projection_cleanup(self, repository, "source_or_permission_state_changed")
            .map_err(edge_error)?;
        let keys: Vec<String> = deleted.iter().cloned().collect();
        let remaining = memory_rows(self, repository, &keys).map_err(edge_error)?;
        let receipt = rows_receipt(
            self,
            &actor,
            repository,
            "memory.delete",
            "memories",
            json!({"rule":"memory_with_dependent_notes_and_historical_versions"}),
            json!(removed),
            &keys,
            json!(remaining),
            true,
            retained,
            history,
        )
        .map_err(edge_error)?;
        Ok(Outcome::new(
            DeleteReport {
                deleted,
                removed,
                remaining,
                receipt: receipt_of(&receipt),
            },
            vec![Effect::ClearMemoryCache {
                repository: repository.to_string(),
            }],
        ))
    }

    fn delete_namespace(
        &self,
        scope: &graphicle_store::Scope,
        namespace: &str,
        plan: &NamespaceErase,
        embedding_cache: EmbeddingCacheOutcome,
        retained: &[&str],
        history: &[&str],
        revoke: &mut dyn FnMut(&str) -> StoreResult<()>,
    ) -> StoreResult<Outcome<NamespaceReport>> {
        let actor = Actor::from_scope(scope);
        // On PostgreSQL, serialize against any in-flight write in
        // `namespace` so no READ COMMITTED transaction that authorized
        // earlier can commit a row after the erase deletes the namespace
        // and revokes its keys.
        lock_namespace_for_erase(self, &scope.workspace, namespace).map_err(edge_error)?;
        let mut removed: BTreeMap<String, usize> = BTreeMap::new();
        for (repository, ids) in &plan.memories {
            strip_memory_references(
                self,
                &scope.workspace,
                repository,
                ids,
                Some(Some(namespace)),
                &mut removed,
            )
            .map_err(edge_error)?;
        }
        // Dependency-index entries and stale markers for the namespace's
        // cached model answers and its wiki articles across the workspace.
        for (repository, request_hash) in &plan.cached_answers {
            let key = format!("{repository}:{request_hash}");
            self.forget_dependent(&scope.workspace, (dependencies::ANSWER, &key))?;
            self.clear_stale(&scope.workspace, (dependencies::ANSWER, &key))?;
        }
        for project in rows(
            self,
            "SELECT id FROM repo_projects WHERE workspace_id=? ORDER BY id",
            [&scope.workspace],
        )
        .map_err(edge_error)?
        {
            let wiki_prefix = format!("wiki:{}:namespace:{namespace}:", s(&project, "id"));
            self.execute(
                "DELETE FROM gf_dependencies WHERE workspace=?1 AND dependent_kind=?2 AND substr(dependent_id,1,length(?3))=?3",
                params![&scope.workspace, dependencies::SUMMARY, &wiki_prefix],
            )
            .map_err(edge_error)?;
            self.clear_stale_prefix(&scope.workspace, dependencies::SUMMARY, &wiki_prefix)?;
        }
        let catalog = table_names(self).map_err(edge_error)?;
        for &(table, column) in crate::namespaced::TABLES.iter().rev() {
            if !catalog.iter().any(|name| name == table) {
                continue;
            }
            let count = self
                .execute(
                    &format!(
                        "DELETE FROM {table} WHERE {}",
                        crate::namespaced::predicate(table, column)
                    ),
                    params![namespace, &scope.workspace],
                )
                .map_err(edge_error)?;
            if count > 0 {
                *removed.entry(table.to_string()).or_default() += count;
            }
        }
        let mut remaining = 0usize;
        for &(table, column) in crate::namespaced::TABLES {
            if !catalog.iter().any(|name| name == table) {
                continue;
            }
            remaining += count(
                self,
                &format!(
                    "SELECT count(*) FROM {table} WHERE {}",
                    crate::namespaced::predicate(table, column)
                ),
                params![namespace, &scope.workspace],
            )
            .map_err(edge_error)?;
        }
        if remaining != 0 {
            return Err(StoreError::Conflict {
                kind: "Namespace deletion left database residue".to_string(),
            });
        }
        // The namespace's keys go with its memory: a key left valid would
        // write into the emptied namespace, or read an import of it.
        let credentials = rows(
            self,
            "SELECT id FROM credentials WHERE workspace_id=? AND memory_namespace=? AND revoked_at IS NULL ORDER BY id",
            params![&scope.workspace, namespace],
        )
        .map_err(edge_error)?;
        for credential in &credentials {
            revoke(s(credential, "id"))?;
        }
        for repository in &plan.projects {
            enqueue_projection_cleanup(self, repository, "memory_namespace_deleted")
                .map_err(edge_error)?;
        }
        let cache = match embedding_cache {
            EmbeddingCacheOutcome::NotConfigured => json!("not_configured"),
            EmbeddingCacheOutcome::EntriesRemoved(entries) => json!({"entries_removed":entries}),
        };
        let receipt = namespace_receipt(
            self,
            &actor,
            namespace,
            json!({"rule":"owner_namespace_cascade","sha256":plan.records_digest}),
            json!(removed),
            &plan.memories,
            json!({"namespace_rows":remaining}),
            &plan.projects,
            json!({"credentials_revoked":credentials.len(),"embedding_cache":cache}),
            retained,
            history,
        )
        .map_err(edge_error)?;
        self.execute(
            "UPDATE am_memory_namespaces SET last_write_at=? WHERE workspace_id=? AND name=?",
            params![now(), &scope.workspace, namespace],
        )
        .map_err(edge_error)?;
        Ok(Outcome::new(
            NamespaceReport {
                records_total: plan.records_total,
                removed,
                projects: plan.projects.clone(),
                credentials_revoked: credentials.len(),
                receipt: receipt_of(&receipt),
            },
            vec![Effect::ForgetEmbeddingCache {
                workspace: scope.workspace.clone(),
                namespace: namespace.to_string(),
            }],
        ))
    }

    fn retention_trim(
        &self,
        scope: &graphicle_store::Scope,
        repository: &str,
        retention: &RetentionPolicy,
        trigger: Option<&str>,
        retained: &[&str],
        history: &[&str],
    ) -> StoreResult<TrimReport> {
        let deleted = retention_apply(self, repository, retention).map_err(edge_error)?;
        let counts: Vec<(String, usize)> = TRIM_TABLES
            .iter()
            .map(|name| {
                (
                    name.to_string(),
                    deleted[name].as_u64().unwrap_or(0) as usize,
                )
            })
            .collect();
        if !counts.iter().any(|(_, n)| *n > 0) {
            return Ok(TrimReport {
                deleted: counts,
                receipt: None,
            });
        }
        let remaining = retention_remaining(self, repository, retention).map_err(edge_error)?;
        let policy = match trigger {
            Some(trigger) => json!({"retention": retention, "trigger": trigger}),
            None => json!(retention),
        };
        let receipt = rows_receipt(
            self,
            &Actor::from_scope(scope),
            repository,
            "retention.graph",
            "graph_by_products",
            policy,
            deleted,
            &[],
            remaining,
            false,
            retained,
            history,
        )
        .map_err(edge_error)?;
        Ok(TrimReport {
            deleted: counts,
            receipt: Some(receipt_of(&receipt)),
        })
    }

    /// What `retention_trim` would delete, without deleting it: the rows
    /// past their keep counts, unsigned.
    fn retention_preview(
        &self,
        _scope: &graphicle_store::Scope,
        repository: &str,
        retention: &RetentionPolicy,
    ) -> StoreResult<Receipt> {
        let remaining = retention_remaining(self, repository, retention).map_err(store_error)?;
        Ok(Receipt {
            id: String::new(),
            operation: "retention.graph".to_string(),
            rows: remaining
                .as_object()
                .map(|map| {
                    map.iter()
                        .filter_map(|(k, n)| n.as_u64().map(|n| (k.clone(), n as usize)))
                        .collect()
                })
                .unwrap_or_default(),
            hash: String::new(),
            previous: None,
            created_at: now(),
            detail: String::new(),
        })
    }

    /// Write a consistent backup of a SQLite store to `destination`,
    /// scrubbed of what must not leave this device (the core's scrub; the
    /// runtime's backup adds its extensions' scrub, so callers with
    /// extensions installed use it). A PostgreSQL store's backup is an
    /// archive written by the runtime (it holds the migrations a scratch
    /// schema needs), so this backend answers `Unsupported` for it here.
    fn backup(
        &self,
        _scope: &graphicle_store::Scope,
        destination: &str,
    ) -> StoreResult<BackupReport> {
        if self.engine() != Engine::Sqlite {
            return Err(graphicle_store::StoreError::Unsupported(
                "A PostgreSQL store's backup is an archive the runtime writes".to_string(),
            ));
        }
        let path = Path::new(destination);
        backup_sqlite(self, path, &|_| Ok(())).map_err(store_error)?;
        let bytes = std::fs::metadata(path)
            .map_err(|e| store_error(crate::db::Error::from(e)))?
            .len();
        Ok(BackupReport {
            destination: destination.to_string(),
            bytes,
        })
    }

    /// Verify the workspace's receipt chain.
    fn verify_receipts(
        &self,
        scope: &graphicle_store::Scope,
        _repository: &str,
    ) -> StoreResult<VerifyReport> {
        let chain = chain(self, &scope.workspace).map_err(store_error)?;
        Ok(VerifyReport {
            receipts: chain["length"].as_u64().unwrap_or(0) as usize,
            intact: chain["intact"] == true,
            first_break: None,
        })
    }
}

impl Connection {
    fn forget_derived(
        &self,
        scope: &graphicle_store::Scope,
        repository: &str,
        since: Option<&str>,
    ) -> crate::db::Result<Receipt> {
        let actor = Actor::from_scope(scope);
        for (kind, table) in [
            (dependencies::ANSWER, "am_model_cache"),
            (dependencies::REPORT, "am_reports"),
            (dependencies::COMMUNITY, "am_communities"),
        ] {
            let mut arguments = vec![DbValue::Text(repository.to_string())];
            let mut sql = format!("SELECT id FROM {table} WHERE repository_id=?1");
            if let Some(since) = since {
                sql.push_str(" AND created_at>=?2");
                arguments.push(DbValue::Text(since.to_string()));
            }
            for row in rows(self, &sql, params_from_iter(arguments))? {
                let key = format!("{}:{}", repository, s(&row, "id"));
                self.forget_dependent(&scope.workspace, (kind, &key))
                    .map_err(store_err)?;
                self.clear_stale(&scope.workspace, (kind, &key))
                    .map_err(store_err)?;
            }
        }
        let mut arguments = vec![DbValue::Text(repository.to_string())];
        let mut sql = "SELECT chunk_id FROM gf_anchor_edges WHERE repository_id=?1".to_string();
        if let Some(since) = since {
            sql.push_str(" AND created_at>=?2");
            arguments.push(DbValue::Text(since.to_string()));
        }
        for row in rows(self, &sql, params_from_iter(arguments))? {
            let key = dependencies::anchor_id(repository, s(&row, "chunk_id"));
            self.forget_dependent(&scope.workspace, (dependencies::ANCHOR, &key))
                .map_err(store_err)?;
            self.clear_stale(&scope.workspace, (dependencies::ANCHOR, &key))
                .map_err(store_err)?;
        }
        let mut removed = BTreeMap::new();
        for (name, table, column) in SINCE_VISIBLE {
            let n = match since {
                None => self.execute(
                    &format!("DELETE FROM {table} WHERE repository_id=?"),
                    [repository],
                )?,
                Some(since) => self.execute(
                    &format!("DELETE FROM {table} WHERE repository_id=? AND {column}>=?"),
                    params![repository, since],
                )?,
            };
            removed.insert(name.to_string(), n);
        }
        invalidate(self, repository)?;
        let receipt = rows_receipt(
            self,
            &actor,
            repository,
            "repository.forget",
            repository,
            json!({"since": since}),
            json!(removed),
            &[],
            json!({}),
            false,
            RETAINED,
            HISTORY,
        )?;
        Ok(receipt_of(&receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_avoid_json_escaped_characters_and_short_texts() {
        assert_eq!(excerpt("Too short."), None);
        let text = "Line one \"quoted\"\nThe quarterly migration window opens on the third Friday at 09:00 UTC for all regions.\n";
        let window = excerpt(text).unwrap();
        assert!(text.contains(&window));
        assert!(window.len() >= MIN_FINGERPRINT_BYTES && window.len() <= FINGERPRINT_BYTES);
        assert!(!window.contains(['"', '\\', '\n']));
        assert!(
            json!({ "body": text }).to_string().contains(&window),
            "found inside serialized JSON"
        );
    }

    #[test]
    fn document_scopes_do_not_capture_documents_with_longer_ids() {
        let scope = Scope::checked_documents("c1", &json!(["a", "issue"])).unwrap();
        assert!(scope.source("connector:c1:a"));
        assert!(!scope.source("connector:c1:a:b"));
        assert!(!scope.source("connector:c1:ab"));
        assert!(!scope.source("connector:c2:a"));
        assert!(scope.passage("connector:c1:a:120"));
        assert!(
            !scope.passage("connector:c1:a:b:0"),
            "passage of document a:b"
        );
        assert!(scope.passage("connector:c1:issue:0"));
        let whole = Scope::connector("c1");
        assert!(whole.source("connector:c1:anything:at:all"));
        assert!(whole.passage("connector:c1:x:7"));
        assert!(!whole.source("connector:c10:x"));
        let existing = BTreeSet::from(["connector:c1:a:b".to_string()]);
        let ids = scope.sources();
        assert!(
            !names_any(r#"["connector:c1:a:b"]"#, &ids, &existing),
            "another document"
        );
        assert!(names_any(r#"["connector:c1:a"]"#, &ids, &existing));
        assert!(
            names_any("connector:c1:a:17", &ids, &existing),
            "a passage of a"
        );
    }

    #[test]
    fn state_masking_ignores_minted_ids_and_clocks_only() {
        let masked = mask(
            "job 3f2b9c0e8a7d4c1b9e6f5a4b3c2d1e0f at 2026-09-29T13:41:31.207743Z sha 3f2b9c0e8a7d4c1b9e6f5a4b3c2d1e0f3f2b9c0e8a7d4c1b9e6f5a4b3c2d1e0f",
        );
        assert_eq!(
            masked,
            "job <id> at <time> sha 3f2b9c0e8a7d4c1b9e6f5a4b3c2d1e0f3f2b9c0e8a7d4c1b9e6f5a4b3c2d1e0f"
        );
    }

    #[test]
    fn the_namespace_serialized_write_lock_does_not_exclude_other_namespaces() {
        assert!(
            NAMESPACE_SERIALIZED_WRITE_LOCK.ends_with(" FOR NO KEY UPDATE"),
            "{NAMESPACE_SERIALIZED_WRITE_LOCK}"
        );
    }

    #[test]
    fn the_namespace_erase_lock_is_exclusive() {
        assert!(
            NAMESPACE_ERASE_LOCK.ends_with(" FOR UPDATE"),
            "{NAMESPACE_ERASE_LOCK}"
        );
        assert!(
            !NAMESPACE_ERASE_LOCK.contains("NO KEY"),
            "{NAMESPACE_ERASE_LOCK}"
        );
    }

    #[test]
    fn order_tables_declare_a_valid_topological_order() {
        for order in [FORGET_ORDER, ERASE_ORDER] {
            let names: BTreeSet<&str> = order.iter().map(|h| h.domain).collect();
            assert_eq!(names.len(), order.len(), "duplicate domains");
            let mut done = BTreeSet::new();
            for hook in order {
                for after in hook.after {
                    assert!(
                        names.contains(after),
                        "{} depends on unknown domain {after}",
                        hook.domain
                    );
                    assert!(
                        done.contains(after),
                        "{} runs before its dependency {after}",
                        hook.domain
                    );
                }
                done.insert(hook.domain);
            }
        }
    }
}
