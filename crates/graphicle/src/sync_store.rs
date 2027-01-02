use crate::db::Transaction;
use crate::store::{Principal, Store, event, invalidate, path, repo, s};
use crate::{Error, Result, digest, id, integer, native, now, string};
use graphicle_store::jobs::JobState;
use graphicle_store::passages::PassageIndex;
use graphicle_store::sync::{
    Begun, Chunk, CommitPlan, Committed, FileAnalysis, LimitedFile, Manifest, ManifestEntry,
    PlannedDocument, ProjectionJob, PutObjects, SkippedFile, SourceObject, SyncOutcome, SyncPlan,
    SyncStore,
};
use graphicle_store::{Budget, Precondition, Scope, StoreError, StoreResult};
use graphicle_store_sql::sync as sql;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const COMMIT_BATCH_FILES: usize = 512;

fn scope(workspace: &str, token: &str, args: &Value) -> Result<Scope> {
    Ok(Scope {
        workspace: workspace.to_string(),
        credential: token.to_string(),
        permission: "collect".to_string(),
        namespace: None,
        repository: Some(string(args, "repository_id", 100)?.to_string()),
    })
}

fn chunk_rows(path: &str, content: &str) -> Vec<Chunk> {
    let path_words = graphicle_memory::text::words(path).join(" ");
    content
        .split_inclusive('\n')
        .collect::<Vec<_>>()
        .chunks(40)
        .enumerate()
        .map(|(number, chunk)| {
            let line = number * 40 + 1;
            let text = chunk.join("");
            Chunk {
                line: line as u32,
                end_line: (line + chunk.len() - 1) as u32,
                index_text: format!(
                    "{path_words}\n{text}\n{}",
                    graphicle_memory::text::words(&text).join(" ")
                ),
            }
        })
        .collect()
}

pub(crate) fn analysis_row(
    path: &str,
    content: &str,
    limits: &Value,
    revisions: [&str; 2],
) -> Result<(String, String)> {
    let analysis = match native(
        "analyze",
        json!({"path":path,"content":content,"limits":limits}),
    ) {
        Ok(analysis) => analysis,
        Err(error) if parser_unavailable(&error.message) => {
            return Err(Error::bad(format!(
                "Could not analyse {path}: {}. Reinstall Graphicle",
                error.message
            )));
        }
        Err(error) => {
            let revision = if transient_failure(&error.message) {
                format!("{}+retry", revisions[1])
            } else {
                revisions[1].to_string()
            };
            let skipped = graphicle_memory::structure::skipped(&error.message);
            return Ok((revision, skipped.to_string()));
        }
    };
    let revision = if analysis.get("limited").is_some() || analysis.get("skipped").is_some() {
        revisions[1]
    } else {
        revisions[0]
    };
    Ok((revision.to_string(), analysis.to_string()))
}

fn parser_unavailable(message: &str) -> bool {
    message.starts_with("Bundled parser unavailable")
        || message.starts_with("Parser grammar is incompatible")
}

fn transient_failure(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    message.starts_with("Source parsing did not complete")
        || message.starts_with("Native operation failed")
        || lower.contains("timeout")
        || lower.contains("timed out")
}

/// The files of `repository`'s current heads whose structure analysis was
/// limited or skipped, in path order.
pub fn analysis_report(
    db: &Transaction<'_>,
    repository: &str,
) -> Result<(Vec<LimitedFile>, Vec<SkippedFile>)> {
    let (mut limited, mut skipped) = (Vec::new(), Vec::new());
    for (path, data) in
        sql::unclean_analyses(db, repository, graphicle_memory::structure::REVISION)?
    {
        let analysis: Value = serde_json::from_str(&data)?;
        if analysis.get("skipped").is_some() {
            skipped.push(SkippedFile {
                path,
                reason: analysis["issues"][0]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            });
        } else if let Some(limit) = analysis["limited"].as_str() {
            limited.push(LimitedFile {
                path,
                limit: limit.to_string(),
                reason: graphicle_memory::structure::limit_issues(&analysis).join("; "),
            });
        }
    }
    Ok((limited, skipped))
}

fn projection_job(job: &Value) -> Result<ProjectionJob> {
    Ok(ProjectionJob {
        id: s(job, "id").to_string(),
        state: JobState::of(s(job, "state")).ok_or_else(|| Error::bad("Unknown job state"))?,
        episode: s(job, "episode").to_string(),
        replayed: job["replayed"].as_bool().unwrap_or(false),
    })
}

fn projection_json(job: &ProjectionJob) -> Value {
    json!({"id":job.id,"state":job.state.as_str(),"kind":"project","episode":job.episode,"replayed":job.replayed})
}

impl Store {
    #[track_caller]
    fn collect<T>(
        &self,
        scope: &Scope,
        f: impl FnOnce(&Transaction<'_>, &Principal, &str) -> Result<T>,
    ) -> StoreResult<T> {
        let repository = scope
            .repository
            .as_deref()
            .ok_or_else(|| StoreError::Invalid("Expected repository_id".into()))?;
        Ok(self.authorized(
            &scope.workspace,
            &scope.credential,
            &scope.permission,
            |db, p| {
                let row = repo(db, p, repository)?;
                f(db, p, s(&row, "id"))
            },
        )?)
    }

    #[track_caller]
    fn collect_read<T>(
        &self,
        scope: &Scope,
        f: impl FnOnce(&Transaction<'_>, &Principal, &str) -> Result<T>,
    ) -> StoreResult<T> {
        let repository = scope
            .repository
            .as_deref()
            .ok_or_else(|| StoreError::Invalid("Expected repository_id".into()))?;
        Ok(self.authorized_read(
            &scope.workspace,
            &scope.credential,
            &scope.permission,
            |db, p| {
                let row = repo(db, p, repository)?;
                f(db, p, s(&row, "id"))
            },
        )?)
    }

    pub fn sync_prepare(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        let limits = self.limits()?;
        let manifest = args["manifest"]
            .as_array()
            .ok_or_else(|| Error::bad("Expected manifest"))?;
        if manifest.len() > crate::limits::REQUEST_FILES {
            return Err(Error::bad(
                "At most 5,000 manifest entries per request; send a larger manifest in parts with manifest_complete: false",
            ));
        }
        let complete = match args.get("manifest_complete") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(complete)) => *complete,
            Some(_) => return Err(Error::bad("Expected manifest_complete: true or false")),
        };
        let mut seen = BTreeSet::new();
        let mut entries = Vec::with_capacity(manifest.len());
        for item in manifest {
            let name = path(string(item, "path", 1000)?)?;
            let sha = crate::store::hash(string(item, "sha256", 64)?)?;
            let size = integer(item, "bytes", 0, limits.file_bytes)?;
            if !seen.insert(name.to_string()) {
                return Err(Error::bad("Duplicate source path"));
            }
            entries.push(ManifestEntry {
                path: name.to_string(),
                sha256: sha.to_string(),
                bytes: size as u64,
            });
        }
        let sync_id = match args.get("sync_id") {
            None | Some(Value::Null) => None,
            Some(_) => Some(string(args, "sync_id", 100)?.to_string()),
        };
        let metadata = args.get("metadata").cloned().unwrap_or(json!({}));
        if !metadata.is_object() || metadata.to_string().len() > 65536 {
            return Err(Error::bad("Invalid bounded metadata"));
        }
        let precondition = match (&sync_id, args["expected_snapshot"].as_str()) {
            (Some(_), _) => Precondition::ExpectSnapshot(String::new()),
            (None, Some(expected)) => Precondition::ExpectSnapshot(expected.to_string()),
            (None, None) => return Err(Error::conflict("Repository changed during scanning")),
        };
        let scope = scope(workspace, token, args)?;
        let manifest = Manifest {
            entries,
            complete,
            sync_id,
            metadata: metadata.to_string(),
        };
        Ok(match self.begin(&scope, &manifest, precondition)? {
            Begun::Partial { sync_id, files } => {
                json!({"sync_id":sync_id,"manifest_complete":false,"files":files})
            }
            Begun::Planned(plan) if plan.replayed => {
                json!({"snapshot":plan.snapshot,"sync_id":null,"missing":[],"replayed":true,"projection_job":plan.projection_job.as_ref().map(projection_json)})
            }
            Begun::Planned(plan) => {
                json!({"snapshot":plan.snapshot,"sync_id":plan.sync_id,"missing":plan.missing,"replayed":false})
            }
        })
    }

    pub fn sync_upload(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        let limits = self.limits()?;
        let sync = string(args, "sync_id", 100)?;
        let files = args["files"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= crate::limits::UPLOAD_FILES)
            .ok_or_else(|| Error::bad("Upload 1–1,000 files"))?;
        let mut sent = 0usize;
        let mut objects = Vec::with_capacity(files.len());
        for file in files {
            let name = path(string(file, "path", 1000)?)?;
            let content = file["content"]
                .as_str()
                .filter(|v| v.len() <= limits.file_bytes && !v.contains('\0'))
                .ok_or_else(|| Error::bad("Invalid source text"))?;
            sent += content.len();
            if files.len() > 1 && sent > crate::limits::REQUEST_BYTES {
                return Err(Error::bad(
                    "Upload at most 64 MiB of text per request, or a single file",
                ));
            }
            objects.push(SourceObject {
                path: name.to_string(),
                sha256: graphicle_memory::text::sha256(content.as_bytes()),
                content: content.to_string(),
            });
        }
        let put = self.put_objects(&scope(workspace, token, args)?, sync, &objects)?;
        Ok(json!({"accepted":put.accepted,"snapshot_activated":false}))
    }

    pub fn sync_commit(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        if crate::db::read_only() {
            return Err(crate::db::Error::Other(crate::db::READ_ONLY_REFUSAL.into()).into());
        }
        let limits = self.limits()?;
        let analysis_limits = limits.analysis_request();
        let limited = graphicle_memory::structure::limited_revision(&limits.analysis());
        let current = [graphicle_memory::structure::REVISION, limited.as_str()];
        let sync = string(args, "sync_id", 100)?;
        let scope = scope(workspace, token, args)?;
        let work: Vec<PlannedDocument> = self
            .plan_commit(&scope, sync)?
            .documents
            .into_iter()
            .filter(|d| d.analyze || d.chunk)
            .collect();
        let budget = Budget {
            max_rows: COMMIT_BATCH_FILES as u32,
            max_bytes: crate::limits::REQUEST_BYTES as u64,
        };
        let mut start = 0;
        while start < work.len() {
            let objects = self.read_objects(&scope, sync, &work[start..], budget)?;
            let batch = &work[start..start + objects.len()];
            let analyses: Vec<FileAnalysis> = batch
                .iter()
                .zip(&objects)
                .map(|(document, object)| -> Result<_> {
                    let (revision, parse) = if document.analyze {
                        let (revision, data) = analysis_row(
                            &document.path,
                            &object.content,
                            &analysis_limits,
                            current,
                        )?;
                        (revision, Some(data))
                    } else {
                        (String::new(), None)
                    };
                    Ok(FileAnalysis {
                        path: document.path.clone(),
                        sha256: document.sha256.clone(),
                        revision,
                        parse,
                        chunks: if document.chunk {
                            crate::jobs::contained("Cutting a file", || {
                                Ok(chunk_rows(&document.path, &object.content))
                            })
                            .unwrap_or_default()
                        } else {
                            Vec::new()
                        },
                    })
                })
                .collect::<Result<_>>()?;
            start += objects.len();
            drop(objects);
            self.put_analyses(&scope, sync, &analyses)?;
        }
        Ok(match self.commit(&scope, sync)? {
            Committed::Replayed {
                snapshot,
                current_snapshot,
            } => json!({"snapshot":snapshot,"current_snapshot":current_snapshot,"replayed":true}),
            Committed::Moved(outcome) => {
                let mut result = json!({"snapshot":outcome.snapshot,"changed":outcome.changed,"removed":outcome.removed,"files":outcome.files,"replayed":false,"projection_job":outcome.projection_job.as_ref().map(projection_json)});
                if !outcome.limited.is_empty() {
                    result["limited"] = json!(outcome.limited);
                }
                if !outcome.skipped.is_empty() {
                    result["skipped"] = json!(outcome.skipped);
                }
                result
            }
        })
    }
}

fn stored_manifest(sync: &sql::SyncRow) -> Result<BTreeMap<String, String>> {
    let manifest: Value = serde_json::from_str(&sync.manifest)?;
    manifest
        .as_object()
        .ok_or_else(|| Error::bad("Invalid stored manifest"))?
        .iter()
        .map(|(path, item)| Ok((path.clone(), s(item, "sha256").to_string())))
        .collect()
}

fn stored_sizes(sync: &sql::SyncRow) -> Result<BTreeMap<String, (String, u64)>> {
    let manifest: Value = serde_json::from_str(&sync.manifest)?;
    manifest
        .as_object()
        .ok_or_else(|| Error::bad("Invalid stored manifest"))?
        .iter()
        .map(|(path, item)| {
            Ok((
                path.clone(),
                (
                    s(item, "sha256").to_string(),
                    item["bytes"].as_u64().unwrap_or(0),
                ),
            ))
        })
        .collect()
}

fn find(db: &Transaction<'_>, repository: &str, sync: &str) -> Result<sql::SyncRow> {
    sql::find(db, repository, sync)?.ok_or_else(|| Error::bad("Sync not found"))
}

impl SyncStore for Store {
    fn begin(
        &self,
        scope: &Scope,
        manifest: &Manifest,
        precondition: Precondition,
    ) -> StoreResult<Begun> {
        let limits = self.limits()?;
        let limited = graphicle_memory::structure::limited_revision(&limits.analysis());
        let mut part = BTreeMap::new();
        for entry in &manifest.entries {
            part.insert(
                entry.path.clone(),
                json!({"sha256":entry.sha256,"bytes":entry.bytes}),
            );
        }
        let continued = manifest.sync_id.as_deref();
        let complete = manifest.complete;
        self.collect(scope, |db, p, identifier| {
            let repository = repo(db, p, identifier)?;
            let (mut files, expected, metadata) = match continued {
                Some(sync_id) => {
                    let sync = find(db, identifier, sync_id)?;
                    if sync.state != "preparing" {
                        return Err(Error::conflict(
                            "Sync is not waiting for more of its manifest",
                        ));
                    }
                    (
                        serde_json::from_str::<BTreeMap<String, Value>>(&sync.manifest)?,
                        sync.expected_snapshot,
                        sync.metadata,
                    )
                }
                None => {
                    if precondition
                        != Precondition::ExpectSnapshot(s(&repository, "snapshot").to_string())
                    {
                        return Err(Error::conflict("Repository changed during scanning"));
                    }
                    (
                        BTreeMap::new(),
                        s(&repository, "snapshot").to_string(),
                        manifest.metadata.clone(),
                    )
                }
            };
            for (name, item) in part {
                if files.insert(name, item).is_some() {
                    return Err(Error::bad("Duplicate source path"));
                }
            }
            let bytes: usize = files
                .values()
                .map(|item| item["bytes"].as_u64().unwrap_or(0) as usize)
                .sum();
            if files.len() > limits.project_files || bytes > limits.project_bytes {
                return Err(crate::limits::project_refusal(
                    files.len(),
                    bytes,
                    false,
                    &limits,
                ));
            }
            let unfinished = |db: &Transaction<'_>| -> Result<()> {
                if sql::unfinished(db, identifier)? >= 20 {
                    return Err(Error::conflict(
                        "Abort an unfinished sync before adding another",
                    ));
                }
                Ok(())
            };
            let row = |snapshot: &str, manifest: &str, state: &str| sql::SyncRow {
                state: state.to_string(),
                manifest: manifest.to_string(),
                expected_snapshot: expected.clone(),
                snapshot: snapshot.to_string(),
                metadata: metadata.clone(),
            };
            if !complete {
                let canonical = graphicle_memory::text::canonical(&json!(files));
                let sync_id = match continued {
                    Some(sync_id) => {
                        sql::set_preparing_manifest(db, sync_id, &canonical)?;
                        sync_id.to_string()
                    }
                    None => {
                        unfinished(db)?;
                        let sync_id = id();
                        sql::insert(
                            db,
                            &sync_id,
                            identifier,
                            &row("", &canonical, "preparing"),
                            &now(),
                        )?;
                        sync_id
                    }
                };
                return Ok(Begun::Partial {
                    sync_id,
                    files: files.len(),
                });
            }
            if s(&repository, "snapshot") != expected {
                return Err(Error::conflict("Repository changed during scanning"));
            }
            let files = json!(files);
            let snapshot = digest(&files);
            let outdated = sql::outdated_heads(
                db,
                identifier,
                [graphicle_memory::structure::REVISION, &limited],
            )?;
            if s(&repository, "snapshot") == snapshot && outdated == 0 {
                if let Some(sync_id) = continued {
                    sql::delete(db, sync_id)?;
                }
                let metadata: Value = serde_json::from_str(&metadata)?;
                let projection =
                    crate::jobs::enqueue_projection(db, identifier, p, &snapshot, &metadata)?;
                return Ok(Begun::Planned(SyncPlan {
                    sync_id: None,
                    snapshot,
                    missing: Vec::new(),
                    replayed: true,
                    projection_job: Some(projection_job(&projection)?),
                }));
            }
            let entries: BTreeMap<String, (String, u64)> = files
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, item)| {
                    (
                        name.clone(),
                        (
                            s(item, "sha256").to_string(),
                            item["bytes"].as_u64().unwrap_or(0),
                        ),
                    )
                })
                .collect();
            let missing = sql::missing_objects(db, identifier, &entries)?;
            let canonical = graphicle_memory::text::canonical(&files);
            let sync_id = match continued {
                Some(sync_id) => {
                    sql::set_pending(db, sync_id, &snapshot, &canonical)?;
                    sync_id.to_string()
                }
                None => {
                    unfinished(db)?;
                    let sync_id = id();
                    sql::insert(
                        db,
                        &sync_id,
                        identifier,
                        &row(&snapshot, &canonical, "pending"),
                        &now(),
                    )?;
                    sync_id
                }
            };
            Ok(Begun::Planned(SyncPlan {
                sync_id: Some(sync_id),
                snapshot,
                missing,
                replayed: false,
                projection_job: None,
            }))
        })
    }

    fn put_objects(
        &self,
        scope: &Scope,
        sync: &str,
        objects: &[SourceObject],
    ) -> StoreResult<PutObjects> {
        let limits = self.limits()?;
        self.collect(scope, |db, p, identifier| {
            repo(db, p, identifier)?;
            let row = find(db, identifier, sync)?;
            if row.state != "pending" {
                return Err(Error::conflict("Sync is not pending"));
            }
            let manifest: Value = serde_json::from_str(&row.manifest)?;
            let mut accepted = Vec::with_capacity(objects.len());
            for object in objects {
                let sha = graphicle_memory::text::sha256(object.content.as_bytes());
                if sha != object.sha256
                    || s(&manifest[&object.path], "sha256") != sha
                    || manifest[&object.path]["bytes"].as_u64() != Some(object.content.len() as u64)
                {
                    return Err(Error::conflict("Source does not match its manifest"));
                }
                accepted.push(object.path.clone());
            }
            sql::put_objects(db, identifier, &objects.iter().collect::<Vec<_>>())?;
            let bytes = sql::retained_bytes(db, identifier)?;
            let retained = limits.retained_bytes();
            if usize::try_from(bytes).unwrap_or(usize::MAX) > retained {
                return Err(Error::bad(format!(
                    "Retained sources exceed {}, earlier versions included; prune earlier versions with storage.prune, or raise limits.project_bytes",
                    crate::limits::size(retained)
                )));
            }
            Ok(PutObjects { accepted })
        })
    }

    fn plan_commit(&self, scope: &Scope, sync: &str) -> StoreResult<CommitPlan> {
        let limits = self.limits()?;
        let limited = graphicle_memory::structure::limited_revision(&limits.analysis());
        self.collect_read(scope, |db, p, identifier| {
            repo(db, p, identifier)?;
            let row = find(db, identifier, sync)?;
            match row.state.as_str() {
                "aborted" => return Err(Error::conflict("Sync was aborted")),
                "preparing" => {
                    return Err(Error::conflict(
                        "Send the rest of the manifest before committing",
                    ));
                }
                _ => {}
            }
            let documents = sql::plan(
                db,
                identifier,
                &stored_sizes(&row)?,
                [graphicle_memory::structure::REVISION, &limited],
            )?
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| Error::conflict("Upload missing sources before committing"))?;
            Ok(CommitPlan { documents })
        })
    }

    fn read_objects(
        &self,
        scope: &Scope,
        _sync: &str,
        documents: &[PlannedDocument],
        budget: Budget,
    ) -> StoreResult<Vec<SourceObject>> {
        let repository = scope
            .repository
            .as_deref()
            .ok_or_else(|| StoreError::Invalid("Expected repository_id".into()))?;
        Ok(self.authorized_read(
            &scope.workspace,
            &scope.credential,
            &scope.permission,
            |db, p| {
                let row = repo(db, p, repository)?;
                let mut end = 0;
                let mut planned = 0u64;
                while end < documents.len()
                    && (end as u64) < u64::from(budget.max_rows)
                    && (end == 0 || planned < budget.max_bytes)
                {
                    planned += documents[end].bytes;
                    end += 1;
                }
                let batch = &documents[..end];
                let shas: Vec<&str> = batch.iter().map(|d| d.sha256.as_str()).collect();
                let loaded = db.object_texts(s(&row, "id"), &shas)?;
                let mut objects = Vec::with_capacity(batch.len());
                for document in batch {
                    let content = loaded.get(&document.sha256).cloned().ok_or_else(|| {
                        Error::conflict("Upload missing sources before committing")
                    })?;
                    if graphicle_memory::text::sha256(content.as_bytes()) != document.sha256 {
                        return Err(Error::bad("Source integrity check failed"));
                    }
                    objects.push(SourceObject {
                        path: document.path.clone(),
                        sha256: document.sha256.clone(),
                        content,
                    });
                }
                Ok(objects)
            },
        )?)
    }

    fn put_analyses(
        &self,
        scope: &Scope,
        sync: &str,
        analyses: &[FileAnalysis],
    ) -> StoreResult<()> {
        self.collect(scope, |db, p, identifier| {
            repo(db, p, identifier)?;
            if sql::state(db, identifier, sync)? == "aborted" {
                return Err(Error::conflict("Sync was aborted"));
            }
            sql::put_analyses(db, identifier, analyses)?;
            Ok(())
        })
    }

    fn commit(&self, scope: &Scope, sync: &str) -> StoreResult<Committed> {
        self.collect(scope, |db, p, identifier| {
            let repository = repo(db, p, identifier)?;
            let row = find(db, identifier, sync)?;
            if row.state == "complete" {
                return Ok(Committed::Replayed {
                    snapshot: row.snapshot,
                    current_snapshot: s(&repository, "snapshot").to_string(),
                });
            }
            if row.state != "pending" || s(&repository, "snapshot") != row.expected_snapshot {
                return Err(Error::conflict("A newer sync finished first"));
            }
            let documents = stored_manifest(&row)?;
            let before: BTreeMap<String, String> = sql::heads(db, identifier)?
                .into_iter()
                .map(|head| (head.path, head.sha256))
                .collect();
            let changed: Vec<String> = documents
                .iter()
                .filter(|(path, sha)| before.get(*path) != Some(*sha))
                .map(|(path, _)| path.clone())
                .collect();
            let removed: Vec<String> = before
                .keys()
                .filter(|path| !documents.contains_key(*path))
                .cloned()
                .collect();
            let heads: Vec<(&str, &str)> = documents
                .iter()
                .map(|(path, sha)| (path.as_str(), sha.as_str()))
                .collect();
            sql::move_heads(db, identifier, (sync, &row), &heads, &now())?;
            invalidate(db, identifier)?;
            let affected: Vec<String> = changed.iter().chain(&removed).cloned().collect();
            crate::invalidation::files_changed(
                db,
                &p.workspace,
                identifier,
                &affected,
                "repository_commit",
            )?;
            let observer_sources: Vec<String> =
                affected.iter().map(|path| format!("file:{path}")).collect();
            crate::observer::forget_sources(db, &p.workspace, identifier, &observer_sources)?;
            let changed_paths: BTreeSet<&str> = changed.iter().map(String::as_str).collect();
            let changed_docs: Vec<(&str, &str)> = documents
                .iter()
                .filter(|(path, _)| changed_paths.contains(path.as_str()))
                .map(|(path, sha)| (path.as_str(), sha.as_str()))
                .collect();
            crate::invalidation::record_repository_file_chunks(
                db,
                &p.workspace,
                identifier,
                &changed_docs,
            )?;
            for path in &removed {
                crate::invalidation::record_file_chunks(db, &p.workspace, identifier, path, "")?;
            }
            crate::invalidation::clear_stale_prefix(
                db,
                &p.workspace,
                crate::invalidation::CHUNK,
                &format!("{identifier}:"),
            )?;
            event(
                db,
                identifier,
                "synced",
                json!({"snapshot":row.snapshot,"changed":changed,"removed":removed}),
            )?;
            let metadata: Value = serde_json::from_str(&row.metadata).unwrap_or(Value::Null);
            let projection =
                crate::jobs::enqueue_projection(db, identifier, p, &row.snapshot, &metadata)?;
            crate::graph_projection::clear_stale_when_current(db, identifier)?;
            let (limited, skipped) = analysis_report(db, identifier)?;
            Ok(Committed::Moved(SyncOutcome {
                snapshot: row.snapshot,
                changed,
                removed,
                files: documents.len(),
                projection_job: Some(projection_job(&projection)?),
                limited,
                skipped,
            }))
        })
    }

    fn abort(&self, scope: &Scope, sync: &str) -> StoreResult<bool> {
        self.collect(scope, |db, p, identifier| {
            repo(db, p, identifier)?;
            Ok(sql::abort(db, identifier, sync)? > 0)
        })
    }
}
#[cfg(test)]
mod analysis_row_tests {
    use super::analysis_row;
    use serde_json::{Value, json};

    const REVISIONS: [&str; 2] = ["complete-revision", "limited-revision"];

    #[test]
    fn a_complete_analysis_keeps_the_structure_revision() {
        let limits = crate::limits::Limits::default().analysis_request();
        let (revision, data) =
            analysis_row("main.py", "def main():\n    work()\n", &limits, REVISIONS).unwrap();
        let analysis: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(revision, REVISIONS[0]);
        assert_eq!(analysis["complete"], true, "{analysis}");
        assert!(analysis.get("limited").is_none());
    }

    #[test]
    fn a_limited_analysis_is_kept_under_the_limited_revision() {
        let (revision, data) = analysis_row(
            "main.py",
            "def main():\n    one()\n    two()\n",
            &json!({"calls":1}),
            REVISIONS,
        )
        .unwrap();
        let analysis: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(revision, REVISIONS[1]);
        assert_eq!(analysis["limited"], "calls");
        assert_eq!(analysis["calls"].as_array().unwrap().len(), 1);
    }

    /// Any other failure of a file's analysis records the file as skipped,
    /// with the reason, instead of failing the sync (here the analysis
    /// refuses its request).
    #[test]
    fn a_failed_analysis_is_recorded_as_skipped_with_its_reason() {
        let (revision, data) = analysis_row(
            "main.py",
            "def main():\n    work()\n",
            &json!({"calls":0}),
            REVISIONS,
        )
        .unwrap();
        let analysis: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(revision, REVISIONS[1]);
        assert_eq!(
            analysis["skipped"],
            "Analysis limit calls must be a positive integer"
        );
        assert_eq!(analysis["complete"], false);
        assert_eq!(analysis["symbols"], json!([]));
        assert_eq!(
            analysis["issues"][0],
            "Not analysed: Analysis limit calls must be a positive integer; searchable as text only"
        );
    }

    /// A failure that is not about the file is not cached as the file's.
    #[test]
    fn installation_failures_fail_and_transient_ones_are_retried() {
        assert!(super::parser_unavailable(
            "Bundled parser unavailable: rust"
        ));
        assert!(super::parser_unavailable("Parser grammar is incompatible"));
        assert!(!super::parser_unavailable("Source contains syntax errors"));
        assert!(super::transient_failure("Source parsing did not complete"));
        assert!(super::transient_failure(
            "Native operation failed; no result accepted"
        ));
        assert!(super::transient_failure(
            "Source analysis failed: parse timeout exceeded"
        ));
        assert!(!super::transient_failure(
            "Analysis limit calls must be a positive integer"
        ));
    }
}
