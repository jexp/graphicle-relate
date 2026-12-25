//! Source removal and local backups share the same persistence boundary.
//! Forgetting (connector.delete, source.forget) is implemented and verified in
//! [`crate::deletion`]; its SQL, and the SQL of every operation here, lives
//! in `graphicle-store-sql`'s lifecycle module, which runs the per-domain
//! hooks of its order tables. This module is the orchestration edge: it
//! validates, orders the hooks' composition with what only the runtime holds
//! (the in-process feature cache, the graph cache folders, the extensions'
//! backup scrub) and shapes the API's answers.
use crate::deletion::{self, Scope};
use crate::store::{self, Store, repo, s};
use crate::{Error, Result, integer, now, string};
use graphicle_store::Effect;
use graphicle_store::lifecycle::Lifecycle;
use graphicle_store_sql::lifecycle as sql;
use serde_json::{Value, json};
use std::path::Path;

/// Delete one project: queue the cleanup of its published projections,
/// forget its dependency-index entries, purge its graph cache (with
/// `graph_cache`), delete its rows (they cascade) and sign its receipt,
/// with `removed` added to the receipt's `removed`. Offboarding runs it on
/// its backups too ([`crate::offboard`]), without `graph_cache`: a backup
/// has no graph cache, and the `gf-cache` folder beside it, which may be a
/// link out of the data folder, is never followed.
pub(crate) fn delete_project(
    db: &crate::db::Connection,
    p: &store::Principal,
    identifier: &str,
    mut removed: Value,
    graph_cache: bool,
) -> Result<Value> {
    let connectors = sql::connector_ids(db, identifier).map_err(deletion::failed)?;
    crate::projection::enqueue(db, identifier, "project_deleted")?;
    removed["references"] =
        deletion::forget_project_references(db, &p.workspace, identifier, &connectors)?;
    if graph_cache && let Some(cache) = crate::graph_projection::cache_root(db, identifier) {
        crate::graph_materialize::purge(&cache)?;
    }
    crate::passage_index::clear(db, identifier)?;
    sql::delete_project_row(db, identifier).map_err(deletion::failed)?;
    graphicle_memory::cache::clear(identifier).map_err(Error::bad)?;
    deletion::project_receipt(db, p, identifier, &connectors, removed)
}

/// `project.delete` of a project whose snapshot was checked: the PR scratch
/// projects `graphicle pr` keeps for it hold copies of its code, so they go
/// first, each with its own receipt, and the project's receipt names them;
/// `removed` joins the project's receipt's `removed`.
fn delete_with_copies(
    db: &crate::db::Connection,
    p: &store::Principal,
    identifier: &str,
    mut removed: Value,
) -> Result<Value> {
    let copies = crate::folders::scratch_projects(db, identifier)?;
    let mut scratch = Vec::with_capacity(copies.len());
    for copy in &copies {
        scratch.push(delete_project(db, p, copy, json!({}), true)?);
    }
    if !copies.is_empty() {
        removed["pr_scratch_projects"] = json!(copies);
    }
    let receipt = delete_project(db, p, identifier, removed, true)?;
    let mut result = json!({"deleted":true,"local_backups_are_separate":true,"receipt":receipt});
    if !scratch.is_empty() {
        result["pr_scratch_projects"] = json!(scratch);
    }
    Ok(result)
}

/// `retention.apply` with `sources`: forget the documents the policy selects
/// through certified deletion (plan, forget, erase, verify), one receipt per
/// batch of up to 1,000 documents, each carrying the policy. The caller must
/// echo the `plan_hash` of `retention.preview`, so exactly the previewed
/// documents are forgotten.
fn apply_source_retention(
    db: &crate::db::Connection,
    p: &store::Principal,
    repository: &Value,
    args: &Value,
    effects: &mut Vec<Effect>,
) -> Result<Value> {
    let identifier = s(repository, "id");
    let policy = crate::retention::SourcePolicy::from_args(args)?;
    let plan = crate::retention::source_plan(db, repository, &policy, chrono::Utc::now())?;
    if args["plan_hash"].as_str() != Some(plan.plan_hash.as_str()) {
        return Err(Error::conflict(
            "The retention plan changed or was not previewed; run retention.preview and pass its plan_hash",
        ));
    }
    let policy = graphicle_store::lifecycle::SourceRetentionPolicy::from(&policy);
    let mut receipts = Vec::new();
    let mut forgotten_documents = 0usize;
    for (connector, documents) in &plan.documents {
        let listed: Vec<&String> = documents.iter().collect();
        for batch in listed.chunks(deletion::MAX_SCOPE_DOCUMENTS) {
            let scope =
                Scope::document_set(connector, batch.iter().map(|d| (*d).clone()).collect());
            let history = deletion::history(db)?;
            let mut probe = deletion::serving_probe(db, repository, p);
            let outcome = db
                .erase(
                    &deletion::gscope(p, Some(identifier)),
                    identifier,
                    &scope.target(),
                    Some(&policy),
                    &history,
                    &mut probe,
                )
                .map_err(Error::from)?;
            effects.extend(outcome.effects);
            let Some(report) = outcome.value else {
                continue;
            };
            forgotten_documents += batch.len();
            receipts.push(serde_json::from_str(&report.receipt.detail).map_err(Error::bad)?);
        }
    }
    Ok(json!({
        "forgotten_documents": forgotten_documents,
        "plan_hash": plan.plan_hash,
        "cutoff": plan.cutoff,
        "receipts": receipts,
        "receipt": receipts.last().cloned().unwrap_or(Value::Null),
        "local_backups_are_separate": true,
    }))
}

impl Store {
    pub fn maintain(
        &self,
        workspace: &str,
        token: &str,
        operation: &str,
        args: &Value,
    ) -> Result<Value> {
        let (mut result, effects) = self.authorized(workspace,token,"admin",|db,p| {
            let mut effects = Vec::new();
            let repository=repo(db,p,string(args,"repository_id",100)?)?;
            let identifier=s(&repository,"id");
            let result = match operation {
                "connector.state" | "connector.delete" | "source.forget"=>{
                    let connector=string(args,"connector_id",100)?;
                    if !sql::connector_exists(db,identifier,connector).map_err(deletion::failed)? {return Err(Error::bad("Connector unavailable"));}
                    if operation!="connector.state" {
                        let scope=if operation=="connector.delete" {Scope::connector(connector)} else {Scope::documents(connector,&args["document_ids"])?};
                        let history=deletion::history(db)?;
                        let mut probe=deletion::serving_probe(db,&repository,p);
                        let outcome=db.erase(&deletion::gscope(p,Some(identifier)),identifier,&scope.target(),None,&history,&mut probe).map_err(Error::from)?;
                        effects.extend(outcome.effects);
                        let report=outcome.value.expect("a caller-chosen erase always reports");
                        let derived=report.derived_records_removed;
                        let receipt:Value=serde_json::from_str(&report.receipt.detail).map_err(Error::bad)?;
                        return Ok((json!({"deleted":true,"derived_records_removed":derived,"local_backups_are_separate":true,"receipt":receipt}),effects));
                    }
                    let state=string(args,"state",20)?;
                    if !["active","paused"].contains(&state){return Err(Error::bad("Activate or pause this connector"));}
                    sql::set_connector_state(db,identifier,connector,state).map_err(deletion::failed)?;
                    graphicle_memory::cache::clear(identifier).map_err(Error::bad)?;
                    Ok(json!({"state":state,"remote_sources_withheld_until_sync":state=="active"}))
                },
                "project.delete"=>{
                    if args["expected_snapshot"]!=repository["snapshot"] {return Err(Error::conflict("Project snapshot changed; inspect it before deleting"));}
                    delete_with_copies(db,p,identifier,json!({}))
                },
                "storage.prune"=>{
                    let keep=integer(args,"keep_snapshots",20,1000)?.max(1);
                    let outcome=sql::prune_storage(db,identifier,keep,s(&repository,"snapshot")).map_err(deletion::failed)?;
                    // The passage index keeps the terms of files that changed or went
                    // away until it is merged: merged here, so they go too.
                    crate::passage_index::merge_on(db,identifier)?;
                    let mut result=json!({"bytes_reclaimed":outcome.freed+outcome.originals_freed,"original_bytes_reclaimed":outcome.originals_freed,"kept_snapshots":outcome.kept_snapshots,"memory_revisions_preserved":true});
                    if !(outcome.snapshots_removed.is_empty() && outcome.objects_removed.is_empty() && outcome.originals_removed.is_empty()) {
                        // Re-count what was pruned, then sign: no silent deletion.
                        let remaining=sql::prune_remaining(db,identifier,&outcome).map_err(deletion::failed)?;
                        let mut pruned:Vec<String>=Vec::new();
                        pruned.extend(outcome.snapshots_removed.iter().map(|k|format!("snapshot:{k}")));
                        pruned.extend(outcome.objects_removed.iter().map(|k|format!("object:{k}")));
                        pruned.extend(outcome.originals_removed.iter().map(|(a,b)|format!("original:{a}@{b}")));
                        let removed=json!({"repo_snapshots":outcome.snapshots_removed.len(),"repo_objects":outcome.objects_removed.len(),"repo_syncs":outcome.syncs_removed,"am_original_documents":outcome.originals_removed.len(),"bytes":outcome.freed+outcome.originals_freed});
                        result["receipt"]=deletion::rows_receipt(db,p,identifier,"storage.prune","storage",json!({"keep_snapshots":keep}),removed,&pruned,remaining,false)?;
                    }
                    Ok(result)
                },
                "retention.apply"=>{
                    if args.get("sources").is_some_and(|v|!v.is_null()) {
                        return apply_source_retention(db,p,&repository,args,&mut effects).map(|r|(r,effects));
                    }
                    let retention=crate::retention::Retention::from_args(args)?;
                    let retained=deletion::retained(db)?;
                    let history=deletion::history(db)?;
                    let trim=db.retention_trim(&deletion::gscope(p,Some(identifier)),identifier,&graphicle_store::lifecycle::RetentionPolicy::from(&retention),None,&retained,&history).map_err(Error::from)?;
                    let deleted:serde_json::Map<String,Value>=trim.deleted.iter().map(|(k,n)|(k.clone(),json!(n))).collect();
                    let mut result=json!({"retention":retention,"deleted":deleted});
                    if let Some(receipt)=&trim.receipt {
                        result["receipt"]=serde_json::from_str(&receipt.detail).map_err(Error::bad)?;
                    }
                    Ok(result)
                },
                _=>Err(Error::bad("Unknown maintenance operation"))
            }?;
            Ok((result, effects))
        })?;
        crate::effects::run(self, graphicle_store::Outcome::new((), effects));
        if result.get("receipt").is_some() {
            // After commit, flush the deleted pages' old images out of the WAL.
            result["storage"] = deletion::checkpoint(self)?;
        }
        Ok(result)
    }
    /// Offboarding's deletion of a project ([`crate::offboard`]): what
    /// `project.delete` does, with `offboarding` (the files it removed and
    /// what it could not reach) in the project's receipt. Only the owner.
    pub fn offboard_project(
        &self,
        workspace: &str,
        token: &str,
        identifier: &str,
        expected_snapshot: &str,
        offboarding: Value,
    ) -> Result<Value> {
        let mut result = self.authorized(workspace, token, "admin", |db, p| {
            let repository = repo(db, p, identifier)?;
            if s(&repository, "snapshot") != expected_snapshot {
                return Err(Error::conflict(
                    "Project snapshot changed since the offboarding plan was shown; run graphicle offboard again",
                ));
            }
            delete_with_copies(db, p, identifier, json!({"offboarding": offboarding}))
        })?;
        result["storage"] = deletion::checkpoint(self)?;
        Ok(result)
    }
    /// Write a portable backup of the store to `path`, scrubbed of what must
    /// not leave this device, then checked: for a SQLite store a SQLite
    /// file (SQLite's online backup), for a PostgreSQL store an archive
    /// ([`crate::archive`]) of one snapshot of every table, taken while
    /// writers go on.
    pub fn backup(&self, path: &Path) -> Result<Value> {
        if self.engine() == crate::db::Engine::Sqlite {
            return self.backup_sqlite(path);
        }
        if path.exists() || path.is_symlink() {
            return Err(Error::bad(format!(
                "{} already exists; name a new backup file",
                path.display()
            )));
        }
        let scratch = crate::archive::Scratch::new()?;
        crate::archive::snapshot_into(&mut self.connect()?, &scratch)?;
        let backup = scratch.connect()?;
        // A portable source backup must not silently contain unusable encrypted
        // credentials or require copying the device's master key beside it.
        backup.execute_batch(sql::SCRUB_BACKUP_POSTGRES)?;
        // Sessions, provisioning tokens and paid entitlements are scrubbed
        // on any store that has the team and commerce tables, whichever
        // edition takes the backup; then installed extensions scrub their
        // own tables.
        crate::store_compat::scrub_backup(&backup)?;
        crate::extension::installed().scrub_backup(&backup)?;
        let written = crate::archive::write(&backup, path)?;
        // Read back the whole file: what restores is what was checked.
        crate::archive::read(path, |_, _| Ok(())).map_err(|_| {
            let _ = std::fs::remove_file(path);
            Error::bad("Backup integrity verification failed")
        })?;
        Ok(
            json!({"path":path,"created_at":now(),"integrity":"ok","format":crate::archive::FORMAT,"tables":written["tables"],"rows":written["rows"],"sha256":written["sha256"],"contains_private_sources":true,"provider_credentials_included":false,"reconnect_accounts_after_restore":true}),
        )
    }

    /// [`Store::backup`] of a SQLite store, as every SQLite release wrote it.
    fn backup_sqlite(&self, path: &Path) -> Result<Value> {
        let source = self.connect()?;
        sql::backup_sqlite(&source, path, &|backup| {
            // Sessions, provisioning tokens and paid entitlements are
            // scrubbed on any store that has the team and commerce tables,
            // whichever edition takes the backup; then installed extensions
            // scrub their own tables, before the copy is compacted.
            crate::store_compat::scrub_backup(backup)
                .and_then(|_| crate::extension::installed().scrub_backup(backup))
                .map_err(|e| crate::db::Error::Other(e.message))
        })
        .map_err(deletion::failed)?;
        Ok(
            json!({"path":path,"created_at":now(),"integrity":"ok","contains_private_sources":true,"provider_credentials_included":false,"reconnect_accounts_after_restore":true}),
        )
    }
}
