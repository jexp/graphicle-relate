//! Original files of forgotten documents that earlier releases stored again.
//! When a forgotten document was synced or imported once more, they left its
//! text out as they should and kept its file. No later release stores such a
//! file; this pass removes those already stored when the store is opened,
//! with one receipt per project, `requested_by` `upgrade`. No backup is taken
//! before it: the file was to be gone.
use crate::connectors::{forgotten_here, namesakes};
use crate::db::Connection;
use crate::store::{Principal, Store, s};
use crate::{Result, deletion};
use graphicle_store_sql::lifecycle as sql;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The files to remove.
fn left(db: &Connection) -> Result<Vec<Value>> {
    let mut found = Vec::new();
    for row in sql::originals_without_document(db).map_err(deletion::failed)? {
        let prefix = format!("connector:{}:", s(&row, "connector_id"));
        let Some(document) = s(&row, "source_id").strip_prefix(&prefix) else {
            continue;
        };
        let connector = json!({"id":row["connector_id"],"repository_id":row["repository_id"],"name":row["name"]});
        // Only file imports look at the sources of the same name.
        let others = match s(&row, "kind") {
            "jsonl" => namesakes(db, &connector)?,
            _ => Vec::new(),
        };
        if forgotten_here(db, &connector, &others, &json!({"id":document}))? {
            found.push(row);
        }
    }
    Ok(found)
}

/// See the module documentation. Returns how many files were removed.
pub(crate) fn remove_left(store: &Store) -> Result<usize> {
    if store.read(|db| left(db))?.is_empty() {
        return Ok(0);
    }
    let removed = store.transaction(|db| {
        let mut projects: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in left(db)? {
            sql::delete_original(
                db,
                s(&row, "repository_id"),
                s(&row, "source_id"),
                s(&row, "sha256"),
            )
            .map_err(deletion::failed)?;
            projects
                .entry(s(&row, "repository_id").to_string())
                .or_default()
                .push(format!(
                    "original:{}@{}",
                    s(&row, "source_id"),
                    s(&row, "sha256")
                ));
        }
        let remaining = left(db)?;
        for (project, files) in &projects {
            let workspace = crate::invalidation::workspace_of(db, project)?;
            deletion::rows_receipt(
                db,
                &Principal::shared(&workspace, "upgrade", "", "owner"),
                project,
                "storage.prune",
                "storage",
                json!({"rule":"original_of_a_forgotten_document"}),
                json!({"am_original_documents":files.len()}),
                files,
                json!({"am_original_documents":remaining.iter().filter(|row| s(row, "repository_id") == project).count()}),
                false,
            )?;
        }
        Ok(projects.values().map(Vec::len).sum::<usize>())
    })?;
    deletion::checkpoint(store)?;
    Ok(removed)
}
