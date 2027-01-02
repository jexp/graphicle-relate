//! Rows the capture upgrade reads and moves: stored turns, the values that
//! cite them and everything keyed by a turn's source id.

use crate::connectors::{one, rows};
use crate::db::{self, Connection, params};
use serde_json::Value;
use std::collections::BTreeSet;

/// The JSON columns that can name a turn, and whether what they hold must
/// survive the turn.
pub const CITING: [(&str, &str, bool); 13] = [
    ("repo_memories", "data", true),
    ("repo_memory_revisions", "data", true),
    ("am_claims", "data", true),
    ("am_claim_events", "data", true),
    ("am_entities", "data", false),
    ("am_alias_proposals", "data", false),
    ("am_preparation_steps", "data", false),
    ("am_reports", "data", false),
    ("am_communities", "data", false),
    ("am_work_state", "fields", false),
    ("gf_served", "served", false),
    ("gf_outcomes", "targets", false),
    ("am_jobs", "payload", false),
];

/// A stored value that may name captured turns.
pub struct CitingRow {
    pub table: &'static str,
    pub column: &'static str,
    pub rowid: i64,
    pub value: String,
    pub guarded: bool,
}

/// `id`, `sha256` and `metadata` of the connector's documents whose id starts
/// with `prefix`, by id.
pub fn documents_with_metadata(
    db: &Connection,
    connector: &str,
    prefix: &str,
) -> db::Result<Vec<Value>> {
    rows(
        db,
        "SELECT id,sha256,metadata FROM am_connector_docs WHERE connector_id=? AND substr(id,1,length(?2))=?2 ORDER BY id",
        params![connector, prefix],
    )
}

/// The one-way names of the connector's forgotten sources.
pub fn forgotten_hashes(db: &Connection, connector: &str) -> db::Result<BTreeSet<String>> {
    Ok(rows(
        db,
        "SELECT id_hash FROM am_forgotten_sources WHERE connector_id=?",
        [connector],
    )?
    .iter()
    .filter_map(|row| row["id_hash"].as_str().map(str::to_string))
    .collect())
}

/// A document's text and its digest.
pub fn document_content(
    db: &Connection,
    connector: &str,
    id: &str,
) -> db::Result<Option<(String, String)>> {
    Ok(one(
        db,
        "SELECT content,sha256 FROM am_connector_docs WHERE connector_id=? AND id=?",
        params![connector, id],
    )?
    .map(|row| {
        (
            row["content"].as_str().unwrap_or_default().to_string(),
            row["sha256"].as_str().unwrap_or_default().to_string(),
        )
    }))
}

/// A document's `sha256` and `metadata`.
pub fn document_digest_and_metadata(
    db: &Connection,
    connector: &str,
    id: &str,
) -> db::Result<Option<Value>> {
    one(
        db,
        "SELECT sha256,metadata FROM am_connector_docs WHERE connector_id=? AND id=?",
        params![connector, id],
    )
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

/// Every stored value of the repository that mentions `prefix`.
pub fn citing_rows(db: &Connection, repository: &str, prefix: &str) -> db::Result<Vec<CitingRow>> {
    let mut found = Vec::new();
    for (table, column, guarded) in CITING {
        if !crate::passages::table_exists(db, table)? {
            continue;
        }
        let scope = match table {
            "repo_memory_revisions" => {
                "memory_id IN (SELECT id FROM repo_memories WHERE repository_id=?1)"
            }
            "am_jobs" => "repository_id=?1 AND state IN ('queued','retry','running')",
            _ => "repository_id=?1",
        };
        for row in rows(
            db,
            &format!(
                "SELECT rowid AS at,{column} AS value FROM {table} WHERE {scope} AND instr({column},?2)>0"
            ),
            params![repository, prefix],
        )? {
            found.push(CitingRow {
                table,
                column,
                rowid: row["at"].as_i64().unwrap_or_default(),
                value: row["value"].as_str().unwrap_or_default().to_string(),
                guarded,
            });
        }
    }
    Ok(found)
}

/// Write back values of [`CITING`] columns: `(table, column, rowid, text)`.
pub fn write_citations(db: &Connection, values: &[(&str, &str, i64, String)]) -> db::Result<()> {
    for (table, column, rowid, text) in values {
        if !CITING.iter().any(|(t, c, _)| t == table && c == column) {
            return Err(db::Error::Other(format!(
                "{table}.{column} is not a citing column"
            )));
        }
        db.execute(
            &format!("UPDATE {table} SET {column}=? WHERE rowid=?"),
            params![text, rowid],
        )?;
    }
    Ok(())
}

/// Move the vectors of the passages of source `old` to source `new`, or drop
/// them: `(old identity, identity under new)` of each passage that had one.
/// With `same`, a vector moves unless `new` has one of its model already.
pub fn rekey_vectors(
    db: &Connection,
    repository: &str,
    old: &str,
    new: &str,
    same: bool,
    is_passage: impl Fn(&str) -> bool,
) -> db::Result<Vec<(String, String)>> {
    let held = rows(
        db,
        "SELECT rowid AS at,identity,model_key FROM am_vectors WHERE repository_id=? AND substr(identity,1,length(?2))=?2",
        params![repository, format!("{old}:")],
    )?;
    let taken: BTreeSet<(String, String)> = match same {
        true => rows(
            db,
            "SELECT identity,model_key FROM am_vectors WHERE repository_id=? AND substr(identity,1,length(?2))=?2",
            params![repository, format!("{new}:")],
        )?
        .iter()
        .map(|row| {
            (
                row["identity"].as_str().unwrap_or_default().to_string(),
                row["model_key"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect(),
        false => BTreeSet::new(),
    };
    let mut moved = Vec::new();
    for row in &held {
        let identity = row["identity"].as_str().unwrap_or_default();
        if !is_passage(&identity[old.len() + 1..]) {
            continue;
        }
        let target = format!("{new}{}", &identity[old.len()..]);
        let model = row["model_key"].as_str().unwrap_or_default().to_string();
        let at = row["at"].as_i64();
        if same && !taken.contains(&(target.clone(), model)) {
            db.execute(
                "UPDATE am_vectors SET identity=? WHERE rowid=?",
                params![target, at],
            )?;
        } else {
            db.execute("DELETE FROM am_vectors WHERE rowid=?", params![at])?;
        }
        moved.push((identity.to_string(), target));
    }
    Ok(moved)
}

pub fn observer_note_exists(db: &Connection, repository: &str, source: &str) -> db::Result<bool> {
    Ok(one(
        db,
        "SELECT 1 AS yes FROM am_observer_notes WHERE repository_id=? AND source_id=?",
        params![repository, source],
    )?
    .is_some())
}

pub fn rename_observer_note(
    db: &Connection,
    repository: &str,
    old: &str,
    new: &str,
    version: &str,
) -> db::Result<()> {
    db.execute(
        "UPDATE am_observer_notes SET source_id=?,source_version=? WHERE repository_id=? AND source_id=?",
        params![new, version, repository, old],
    )?;
    Ok(())
}

/// Reads, hints and dependencies keyed by source `old`: they follow to `new`
/// unless it already has the row (reads only with `same`, hints and
/// dependencies unless `new` is empty), and what is left under `old` goes.
pub fn move_source_rows(
    db: &Connection,
    workspace: &str,
    repository: &str,
    old: &str,
    new: &str,
    same: bool,
) -> db::Result<()> {
    if same {
        db.execute(
            "UPDATE am_document_reads SET source_id=?1 WHERE repository_id=?2 AND source_id=?3 AND NOT EXISTS (SELECT 1 FROM am_document_reads r WHERE r.repository_id=?2 AND r.source_id=?1 AND r.source_sha=am_document_reads.source_sha AND r.model_key=am_document_reads.model_key AND r.context_hash=am_document_reads.context_hash)",
            params![new, repository, old],
        )?;
    }
    db.execute(
        "DELETE FROM am_document_reads WHERE repository_id=? AND source_id=?",
        params![repository, old],
    )?;
    if !new.is_empty() {
        db.execute(
            "UPDATE gf_hints SET target=?1 WHERE repository_id=?2 AND target=?3 AND NOT EXISTS (SELECT 1 FROM gf_hints h WHERE h.repository_id=?2 AND h.target=?1 AND h.scope=gf_hints.scope)",
            params![new, repository, old],
        )?;
        db.execute(
            "UPDATE gf_dependencies SET source_id=?1 WHERE workspace=?2 AND source_id=?3 AND source_kind IN ('document','source') AND NOT EXISTS (SELECT 1 FROM gf_dependencies d WHERE d.workspace=?2 AND d.source_id=?1 AND d.source_kind=gf_dependencies.source_kind AND d.dependent_kind=gf_dependencies.dependent_kind AND d.dependent_id=gf_dependencies.dependent_id)",
            params![new, workspace, old],
        )?;
    }
    db.execute(
        "DELETE FROM gf_hints WHERE repository_id=? AND target=?",
        params![repository, old],
    )?;
    db.execute(
        "DELETE FROM gf_dependencies WHERE workspace=? AND source_id=? AND source_kind IN ('document','source')",
        params![workspace, old],
    )?;
    Ok(())
}

/// Rename the dependents `(kind, old)` to `(kind, new)` where `new` has no
/// edge or stale marker yet, for every pair.
pub fn rekey_artifacts(
    db: &Connection,
    workspace: &str,
    kind: &str,
    renamed: &[(String, String)],
) -> db::Result<()> {
    for (old, new) in renamed {
        db.execute(
            "UPDATE gf_dependencies SET dependent_id=?1 WHERE workspace=?2 AND dependent_kind=?3 AND dependent_id=?4 AND NOT EXISTS (SELECT 1 FROM gf_dependencies d WHERE d.workspace=?2 AND d.dependent_kind=?3 AND d.dependent_id=?1)",
            params![new, workspace, kind, old],
        )?;
        db.execute(
            "UPDATE gf_stale SET id=?1 WHERE workspace=?2 AND kind=?3 AND id=?4 AND NOT EXISTS (SELECT 1 FROM gf_stale g WHERE g.workspace=?2 AND g.kind=?3 AND g.id=?1)",
            params![new, workspace, kind, old],
        )?;
    }
    Ok(())
}

/// Give document `to` the earlier texts of `from`, with the times they were
/// first stored; a text both have keeps the earlier time.
pub fn move_versions(db: &Connection, connector: &str, from: &str, to: &str) -> db::Result<()> {
    db.execute(
        "UPDATE am_connector_versions SET created_at=(SELECT v.created_at FROM am_connector_versions v WHERE v.connector_id=?1 AND v.id=?2 AND v.sha256=am_connector_versions.sha256) WHERE connector_id=?1 AND id=?3 AND EXISTS (SELECT 1 FROM am_connector_versions v WHERE v.connector_id=?1 AND v.id=?2 AND v.sha256=am_connector_versions.sha256 AND v.created_at<am_connector_versions.created_at)",
        params![connector, from, to],
    )?;
    db.execute(
        "UPDATE am_connector_versions SET id=?1 WHERE connector_id=?2 AND id=?3 AND NOT EXISTS (SELECT 1 FROM am_connector_versions v WHERE v.connector_id=?2 AND v.id=?1 AND v.sha256=am_connector_versions.sha256)",
        params![to, connector, from],
    )?;
    Ok(())
}

/// Delete a stored turn with its versions, staged copy and permissions.
pub fn erase_document(db: &Connection, connector: &str, id: &str) -> db::Result<()> {
    for table in [
        "am_connector_docs",
        "am_connector_versions",
        "am_connector_stage",
    ] {
        db.execute(
            &format!("DELETE FROM {table} WHERE connector_id=? AND id=?"),
            params![connector, id],
        )?;
    }
    db.execute(
        "DELETE FROM am_source_permissions WHERE connector_id=? AND source_id=?",
        params![connector, id],
    )?;
    Ok(())
}
