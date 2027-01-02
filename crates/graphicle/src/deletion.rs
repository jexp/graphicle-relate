//! Verified deletion ("certified forgetting") of connector documents, whole
//! connectors and projects.
//!
//! Forgetting removes the originals and every artifact that could carry their
//! information, verifies the result in the same transaction, and stores a
//! hash-chained receipt:
//! - artifacts computed from one source only (observer notes, passage
//!   vectors, single-source extraction drafts) go with that source and stay
//!   otherwise, because their input never contained the forgotten text;
//! - artifacts whose input could have included the forgotten documents (model
//!   caches, served-evidence records, outcomes and hints, reports and
//!   communities, overlay anchors, job history, model drafts built from
//!   retrieval) are removed from the moment those documents first became
//!   visible, and are recomputed on demand without them;
//! - dependency-index entries follow the artifacts they describe.
//!
//! The intended result equals a store that never ingested the documents.
//! [`state`] digests a store so the claim can be checked: fork a store before
//! the documents arrive, forget them in one copy, rerun the same work in both,
//! and compare (tests/it/forgetting.rs, tools/certify_forgetting.py). The state
//! contract is `graphicle.state.v2`: tables with no rows in the project's
//! scope are left out, so a store that has an edition's tables and one that
//! never had them digest equally when their content is equal; history is the
//! core's history tables plus those the installed extensions declare and, on
//! a store that has them, the commercial edition's team history tables ([`crate::store_compat`]),
//! so one store digests the same whichever edition reads it.
//!
//! Residue is reported, never hidden: records people wrote are not silently
//! destroyed, and the receipt is then not `verified_local`. Receipts outlive
//! projects and never store deleted identifiers, titles or text; documents are
//! named only by one-way hashes, which also stop a later sync re-importing
//! them. Backups taken earlier, provider-side retention of past model requests
//! and copies exported earlier are outside any receipt.
//!
//! The SQL of every operation lives in `graphicle-store-sql`'s lifecycle
//! module, which runs the per-domain hooks of its order tables; this module
//! is the runtime edge: it validates requests, injects what only the runtime
//! knows (the extensions' retained and history tables, the memory API's
//! serving probe, the agent-session tombstone marker) and clears the
//! in-process feature cache.
use crate::db::Connection;
use crate::store::{Principal, Store, repo, s};
use crate::{Error, Result, now, string};
use serde_json::Value;
use std::collections::BTreeSet;

mod by_name;
mod originals;
pub(crate) use by_name::erase_absent;
pub(crate) use originals::remove_left as remove_left_originals;

use graphicle_store_sql::lifecycle as sql;
pub use graphicle_store_sql::lifecycle::{
    CONTRACT, MAX_SCOPE_DOCUMENTS, NOT_COVERED, Plan, STATE_CONTRACT, document_hash, key_hash,
};

/// A store-sql error as this program's error: a message the operation
/// chose stays as it was written.
pub(crate) fn failed(error: crate::db::Error) -> Error {
    match error {
        crate::db::Error::Other(message) => Error::bad(message),
        error => error.into(),
    }
}

/// The tables kept by design: the installed extensions' (for example a team
/// audit trail) and the commercial edition's team audit trail when this store has it and no
/// extension named it ([`crate::store_compat`]), then the core's. One store
/// therefore lists the same tables in every edition.
pub(crate) fn retained(db: &Connection) -> Result<Vec<&'static str>> {
    let mut tables = crate::extension::installed().retained_tables();
    crate::store_compat::add_present(db, &mut tables, crate::store_compat::RETAINED_TABLES)?;
    tables.extend_from_slice(sql::RETAINED);
    Ok(tables)
}
/// The history tables: the installed extensions' (for example sign-in
/// attempts and browser sessions) and the commercial edition's team history tables that this
/// store has and no extension named ([`crate::store_compat`]), then the
/// core's.
pub(crate) fn history(db: &Connection) -> Result<Vec<&'static str>> {
    let mut tables = crate::extension::installed().history_tables();
    crate::store_compat::add_present(db, &mut tables, crate::store_compat::HISTORY_TABLES)?;
    tables.extend_from_slice(sql::HISTORY);
    Ok(tables)
}

fn actor(p: &Principal) -> sql::Actor<'_> {
    sql::Actor {
        workspace: &p.workspace,
        credential: &p.credential,
        namespace: Some(p.memory_scope().bind()),
    }
}

/// The trait scope a principal asserts for a lifecycle call on
/// `repository` (`None` for a workspace-wide operation).
pub(crate) fn gscope(p: &Principal, repository: Option<&str>) -> graphicle_store::Scope {
    graphicle_store::Scope {
        workspace: p.workspace.clone(),
        credential: p.credential.clone(),
        permission: String::new(),
        namespace: p.memory_scope().bind().map(str::to_string),
        repository: repository.map(str::to_string),
    }
}

/// What one forget request covers: every document of a connector, or named
/// documents of it. Source ids are `connector:<connector>:<document>`,
/// passage identities append `:<byte offset>`, and dependency-index ids of
/// derived artifacts prefix `<repository>:`.
#[derive(Clone, Debug)]
pub struct Scope(sql::Scope);

impl Scope {
    pub fn connector(connector: &str) -> Self {
        Self(sql::Scope::connector(connector))
    }
    pub fn documents(connector: &str, documents: &Value) -> Result<Self> {
        sql::Scope::checked_documents(connector, documents)
            .map(Self)
            .map_err(failed)
    }
    /// Named documents of a connector chosen by the service itself (a
    /// retention plan); callers bound the set to [`MAX_SCOPE_DOCUMENTS`].
    pub fn document_set(connector: &str, documents: BTreeSet<String>) -> Self {
        Self(sql::Scope::document_set(connector, documents))
    }
    /// A source id `connector:<connector>:<document>`.
    pub fn source(&self, id: &str) -> bool {
        self.0.source(id)
    }
    /// The backend-neutral erase target this scope names.
    pub fn target(&self) -> graphicle_store::lifecycle::EraseScope {
        self.0.target()
    }
    pub(crate) fn inner(&self) -> &sql::Scope {
        &self.0
    }
}

/// Whether an incoming connector document was forgotten earlier.
pub(crate) fn forgotten(db: &Connection, connector: &str, document: &str) -> Result<bool> {
    let marker = crate::capture::document_session_marker(document);
    sql::forgotten(db, connector, document, marker).map_err(failed)
}

/// Whether an incoming connector document must not be stored: it was
/// forgotten itself, or it is a turn a forgotten session wrote.
pub(crate) fn forgotten_document(
    db: &Connection,
    connector: &str,
    document: &Value,
) -> Result<bool> {
    Ok(forgotten(db, connector, s(document, "id"))?
        || crate::session_forget::blocked(db, connector, document)?)
}

/// Block a connector document id before it exists (the later turns of a
/// forgotten agent session) with the same one-way tombstone a forgotten
/// document leaves, so no identifier is kept.
pub(crate) fn block(db: &Connection, connector: &str, document: &str) -> Result<()> {
    sql::block(db, connector, document).map_err(failed)
}

/// What a forget request must cover, captured before anything is removed.
pub fn plan(db: &Connection, workspace: &str, repository: &str, scope: &Scope) -> Result<Plan> {
    sql::plan(db, workspace, repository, scope.inner()).map_err(failed)
}

/// How many of the forgotten scope's documents the memory API still shows
/// (the serving probe of `Lifecycle::erase`); the backend hands the
/// source-id matcher.
pub(crate) fn serving_probe<'a>(
    db: &'a Connection,
    repository: &'a Value,
    p: &'a Principal,
) -> impl FnMut(&dyn Fn(&str) -> bool) -> graphicle_store::StoreResult<usize> + 'a {
    move |matcher| {
        crate::memory::listing(db, repository, p)
            .map(|documents| documents.iter().filter(|d| matcher(s(d, "id"))).count())
            .map_err(|e| graphicle_store::StoreError::Invalid(e.message))
    }
}

/// Receipt for a deletion of named rows rather than a source scope — a
/// memory (`memory.delete`), graph by-products past their retention
/// (`retention.graph`) or unreferenced storage (`storage.prune`). Removed
/// rows are counted per table; their keys are kept only as one-way hashes
/// (`removed.keys`). `remaining` is the caller's re-count of removed keys
/// still present, per table. With `scan`, every table is searched for the
/// keys themselves: matches in work history are reported as such, any other
/// match is residue and the receipt is not `verified_local`.
#[allow(clippy::too_many_arguments)]
pub fn rows_receipt(
    db: &Connection,
    p: &Principal,
    repository: &str,
    operation: &str,
    target: &str,
    policy: Value,
    removed: Value,
    keys: &[String],
    remaining: Value,
    scan: bool,
) -> Result<Value> {
    sql::rows_receipt(
        db,
        &actor(p),
        repository,
        operation,
        target,
        policy,
        removed,
        keys,
        remaining,
        scan,
        &retained(db)?,
        &history(db)?,
    )
    .map_err(failed)
}

/// Dependency-index entries and episode labels of a deleted project. They
/// are keyed by workspace, so the project's foreign-key cascade does not
/// reach them.
pub fn forget_project_references(
    db: &Connection,
    workspace: &str,
    repository: &str,
    connectors: &[String],
) -> Result<Value> {
    sql::forget_project_references(db, workspace, repository, connectors).map_err(failed)
}

/// The receipt of `project.delete` for `repository`. `removed` holds what
/// the deletion removed besides the project's own rows: `references`
/// (dependency-index entries) and, when the project had any,
/// `pr_scratch_projects` (the PR scratch projects deleted with it, each
/// with its own receipt).
pub fn project_receipt(
    db: &Connection,
    p: &Principal,
    repository: &str,
    connectors: &[String],
    removed: Value,
) -> Result<Value> {
    sql::project_receipt(
        db,
        &actor(p),
        repository,
        connectors,
        removed,
        &retained(db)?,
    )
    .map_err(failed)
}

/// Canonical digest of everything a store holds for one project: originals,
/// derived memory and indexes (`graphicle.state.v2`).
pub fn state(db: &Connection, workspace: &str, repository: &str) -> Result<Value> {
    sql::state(db, workspace, repository, &history(db)?).map_err(failed)
}

/// `deletion.state`: the canonical digest of one project, for comparing a
/// store after forgetting with one rebuilt without the documents.
pub fn state_api(store: &Store, workspace: &str, token: &str, args: &Value) -> Result<Value> {
    store.read_as(
        &crate::store::read_scope(workspace, token, "admin"),
        |db, p| {
            let project = repo(db, p, string(args, "repository_id", 100)?)?;
            state(db, &p.workspace, s(&project, "id"))
        },
    )
}

/// After a deletion commits: on SQLite, flush deleted pages out of the
/// write-ahead log (`secure_delete` has already zeroed them in the database
/// pages). On PostgreSQL, vacuum the store's tables, so that the rows
/// deleted are removed from them and their space is reused; the server
/// manages its own write-ahead log (`wal_checkpoint` says so), and the
/// deleted bytes stay in its segments until it recycles them, and in any
/// archive of them.
pub fn checkpoint(store: &Store) -> Result<Value> {
    sql::checkpoint(&store.connect()?).map_err(failed)
}

/// Re-check a stored receipt against the current database and its chain.
/// Source rows, id references, serving and external cleanup are re-checked;
/// verbatim text is checked only at deletion time, since the receipt keeps
/// no excerpt of what it deleted. A document receipt keeps only one-way
/// hashes, so originals and historical copies are re-checked by their id
/// hashes. A failed deletion-time text scan stays failed: its discarded
/// excerpts cannot establish that later edits removed the known residue.
pub fn verify(store: &Store, workspace: &str, token: &str, args: &Value) -> Result<Value> {
    store.read_as(&crate::store::read_scope(workspace, token, "admin"), |db, p| {
        let receipt = sql::receipt_body(db, workspace, string(args, "receipt_id", 100)?)
            .map_err(failed)?
            .ok_or_else(|| Error::bad("Deletion receipt unavailable"))?;
        let repository = s(&receipt, "repository_id").to_string();
        let retained = retained(db)?;
        let mut visible = move |db: &Connection,
                                scope: &sql::Scope|
              -> std::result::Result<Option<usize>, crate::db::Error> {
            match repo(db, p, &repository).ok() {
                Some(project) => Ok(Some(
                    crate::memory::listing(db, &project, p)
                        .map_err(|e| crate::db::Error::Other(e.message))?
                        .iter()
                        .filter(|d| scope.source(s(d, "id")))
                        .count(),
                )),
                None => Ok(None),
            }
        };
        let current =
            sql::verify_receipt(db, workspace, &receipt, &retained, &mut visible).map_err(failed)?;
        let (cleanups, pending) =
            sql::external_now(db, &receipt["external_cleanup"]).map_err(failed)?;
        let chain = sql::chain(db, workspace).map_err(failed)?;
        let verified = current["verified_local"] == true;
        Ok(serde_json::json!({"receipt":receipt,"chain":chain,"current":current,"external_cleanup":cleanups,
            "verified_local":verified,"external_pending":pending,
            "complete":verified && !pending && chain["intact"] == true,"checked_at":now()}))
    })
}

/// Receipts of this workspace, newest first, with the chain status.
pub fn list(store: &Store, workspace: &str, token: &str) -> Result<Value> {
    store.read_as(
        &crate::store::read_scope(workspace, token, "admin"),
        |db, _| sql::receipt_list(db, workspace).map_err(failed),
    )
}
