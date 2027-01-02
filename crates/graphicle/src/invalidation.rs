//! Dependency index and staleness markers for derived artifacts.
//!
//! Producers of derived data (chunks, embeddings, graph nodes, summaries, cached
//! answers) record what they were derived from with [`record_dependency`].  When a
//! source changes, [`invalidate_source`] walks the dependency graph transitively and
//! marks every dependent stale.  Readers report the workspace-wide
//! [`Freshness`] so callers can see when an answer may rest on outdated artifacts.
use crate::Result;
use crate::db::Connection;
pub use graphicle_store::dependencies::{
    ANCHOR, ANSWER, CHUNK, COMMUNITY, DOCUMENT, EMBEDDING, FILE, Freshness, GRAPH_EDGE, GRAPH_NODE,
    INCOMPLETE, MEMORY, PRINCIPAL, REPORT, SOURCE, SUMMARY, anchor_id, chunk_id, file_id,
    incomplete_id, node_id,
};
use graphicle_store::dependencies::{Artifact, DependencyGraph, GraphNodeDiff};

/// Record that `dependent` was derived from `source`.  Idempotent.
pub fn record_dependency(
    db: &Connection,
    workspace: &str,
    dependent: (&str, &str),
    source: (&str, &str),
) -> Result<()> {
    Ok(db.record_dependencies(workspace, dependent, &[source])?)
}

/// Remove every dependency edge recorded for `dependent` (before re-recording).
pub fn forget_dependent(db: &Connection, workspace: &str, dependent: (&str, &str)) -> Result<()> {
    Ok(db.forget_dependent(workspace, dependent)?)
}

/// Mark a single artifact stale without walking dependents.
pub fn mark_stale(
    db: &Connection,
    workspace: &str,
    kind: &str,
    id: &str,
    reason: &str,
) -> Result<()> {
    Ok(db.mark_stale(workspace, (kind, id), reason)?)
}

/// Mark every artifact that (transitively) depends on `source` as stale.
///
/// The source itself is not marked; returns the `(kind, id)` pairs marked, in
/// breadth-first order, without duplicates.
pub fn invalidate_source(
    db: &Connection,
    workspace: &str,
    source: (&str, &str),
    reason: &str,
) -> Result<Vec<(String, String)>> {
    Ok(db.invalidate_sources(workspace, &[source], reason)?)
}

pub fn is_stale(db: &Connection, workspace: &str, kind: &str, id: &str) -> Result<bool> {
    Ok(db.is_stale(workspace, (kind, id))?)
}

/// Clear the stale marker for an artifact once it has been recomputed.
pub fn clear_stale(db: &Connection, workspace: &str, kind: &str, id: &str) -> Result<bool> {
    Ok(db.clear_stale(workspace, (kind, id))?)
}

/// Clear stale markers for many artifacts of one `kind` in batched statements.
pub fn clear_stale_many<S: AsRef<str>>(
    db: &Connection,
    workspace: &str,
    kind: &str,
    ids: &[S],
) -> Result<usize> {
    let ids: Vec<&str> = ids.iter().map(AsRef::as_ref).collect();
    Ok(db.clear_stale_many(workspace, kind, &ids)?)
}

/// Remove every dependency edge recorded for many dependents of one `kind` in
/// batched statements.
pub fn forget_dependents_many<S: AsRef<str>>(
    db: &Connection,
    workspace: &str,
    dependent_kind: &str,
    dependent_ids: &[S],
) -> Result<usize> {
    let ids: Vec<&str> = dependent_ids.iter().map(AsRef::as_ref).collect();
    Ok(db.forget_dependents_many(workspace, dependent_kind, &ids)?)
}

/// Clear every stale marker of one kind whose id starts with `prefix`
/// (e.g. every graph node of a repository after a fresh projection).
pub fn clear_stale_prefix(
    db: &Connection,
    workspace: &str,
    kind: &str,
    prefix: &str,
) -> Result<usize> {
    Ok(db.clear_stale_prefix(workspace, kind, prefix)?)
}

/// Whether any marker of `kind` has an id starting with `prefix`.
pub fn has_stale_prefix(
    db: &Connection,
    workspace: &str,
    kind: &str,
    prefix: &str,
) -> Result<bool> {
    Ok(db.has_stale_prefix(workspace, kind, prefix)?)
}

/// Workspace-wide staleness summary.
pub fn freshness(db: &Connection, workspace: &str) -> Result<Freshness> {
    Ok(db.freshness(workspace)?)
}

/// Freshness restricted to artifacts belonging to one repository (ids prefixed
/// with `repository:`), plus shared workspace-level artifacts (answers,
/// memories). Callers acting for a request's principal must use
/// [`repository_freshness_scoped`] so a namespace never sees another
/// namespace's or shared memory's stale counts.
pub fn repository_freshness(
    db: &Connection,
    workspace: &str,
    repository: &str,
) -> Result<Freshness> {
    Ok(db.repository_freshness(workspace, repository, None)?)
}

/// [`repository_freshness`] scoped to `scope`'s memory namespace: shared
/// source and graph artifacts plus only the memories, memory embeddings,
/// cached answers and credentials of `scope`.
pub fn repository_freshness_scoped(
    db: &Connection,
    workspace: &str,
    repository: &str,
    scope: &crate::memory_scope::MemoryScope,
) -> Result<Freshness> {
    Ok(db.repository_freshness(workspace, repository, scope.bind())?)
}

/// Map an evidence document id (`file:<path>`, `connector:<id>:<doc>`, or a
/// workspace-source link id) to the `(kind, id)` source it derives from.
pub fn origin_source(repository: &str, origin: &str) -> (&'static str, String) {
    match origin.strip_prefix("file:") {
        Some(path) => (FILE, file_id(repository, path)),
        None => (DOCUMENT, origin.to_string()),
    }
}

/// Workspace that owns a repository; empty when the repository is unknown.
pub fn workspace_of(db: &Connection, repository: &str) -> Result<String> {
    Ok(db.workspace_of(repository)?)
}

/// Connector document identifier as it appears in evidence documents.
pub fn connector_document_id(connector: &str, document: &str) -> String {
    format!("connector:{connector}:{document}")
}

/// Record a memory's dependencies from its saved `data` (repository file
/// paths under `dependencies`, workspace links under `evidence_links`,
/// connector documents under `native_sources`) and clear its stale marker.
pub fn record_memory(
    db: &Connection,
    workspace: &str,
    repository: &str,
    memory: &str,
    data: &serde_json::Value,
) -> Result<()> {
    let files: Vec<String> = data["dependencies"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(path, _)| file_id(repository, path))
        .collect();
    let mut sources: Vec<Artifact<'_>> = files.iter().map(|id| (FILE, id.as_str())).collect();
    let origins: Vec<(&str, String)> = ["evidence_links", "native_sources"]
        .into_iter()
        .flat_map(|key| data[key].as_object().into_iter().flatten().map(|(k, _)| k))
        .map(|origin| origin_source(repository, origin))
        .collect();
    sources.extend(origins.iter().map(|(kind, id)| (*kind, id.as_str())));
    db.replace_dependencies(workspace, (MEMORY, memory), &sources)?;
    db.clear_stale(workspace, (MEMORY, memory))?;
    Ok(())
}

/// Record that a derived artifact depends on each evidence document it used
/// (by document id as produced by `memory::documents`).
pub fn record_document_dependencies<'a>(
    db: &Connection,
    workspace: &str,
    repository: &str,
    dependent: (&str, &str),
    origins: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let origins: Vec<(&str, String)> = origins
        .into_iter()
        .map(|origin| origin_source(repository, origin))
        .collect();
    let sources: Vec<Artifact<'_>> = origins
        .iter()
        .map(|(kind, id)| (*kind, id.as_str()))
        .collect();
    Ok(db.record_dependencies(workspace, dependent, &sources)?)
}

/// Record `graph_node → file` dependencies for every live node of a freshly
/// persisted episode and clear their stale markers: the projection is the
/// recomputation. Nodes whose `relpath` attribute is empty are skipped.
pub fn record_graph_episode(db: &Connection, workspace: &str, repository: &str) -> Result<usize> {
    Ok(db.record_graph_episode(workspace, repository)?)
}

/// Incremental form of [`record_graph_episode`] for a persisted episode diff:
/// `inserted` are the `(node_id, relpath)` pairs of the nodes the episode
/// inserted, `closed` the node ids it closed, `unchanged_live` whether any
/// live node was carried over. Unchanged live nodes keep the dependency rows
/// recorded when they were inserted, so the cost follows the diff rather than
/// the repository. Stores whose live nodes predate the dependency index are
/// backfilled once through the full pass.
pub fn record_graph_nodes<'a>(
    db: &Connection,
    workspace: &str,
    repository: &str,
    inserted: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
    closed: impl IntoIterator<Item = &'a str>,
    unchanged_live: bool,
) -> Result<usize> {
    let inserted: Vec<_> = inserted.into_iter().collect();
    let closed: Vec<_> = closed.into_iter().collect();
    let diff = GraphNodeDiff {
        inserted: &inserted,
        closed: &closed,
        unchanged_live,
    };
    Ok(db.record_graph_nodes(workspace, repository, diff)?)
}

/// Record `chunk → file` dependencies for the chunks of one committed file and
/// clear their stale markers (the chunks were just rebuilt). A chunk only an
/// earlier version of the file had leaves neither behind. A removed file has
/// no chunks: its `sha256` is empty.
pub fn record_file_chunks(
    db: &Connection,
    workspace: &str,
    repository: &str,
    path: &str,
    sha256: &str,
) -> Result<usize> {
    Ok(db.record_file_chunks(workspace, repository, path, sha256)?)
}

/// Batched form of [`record_file_chunks`] for many committed `(path, sha256)`
/// pairs of one repository.
pub fn record_repository_file_chunks(
    db: &Connection,
    workspace: &str,
    repository: &str,
    files: &[(&str, &str)],
) -> Result<usize> {
    Ok(db.record_repository_file_chunks(workspace, repository, files)?)
}

/// Invalidate everything derived from a repository file that changed or was
/// removed through the sync/commit path.  Records nothing; the producers of the
/// derived artifacts own their dependency edges.
pub fn file_changed(
    db: &Connection,
    workspace: &str,
    repository: &str,
    path: &str,
    reason: &str,
) -> Result<Vec<(String, String)>> {
    let id = file_id(repository, path);
    invalidate_source(db, workspace, (FILE, &id), reason)
}

/// Batched form of [`file_changed`] for many changed or removed files of one
/// repository.
pub fn files_changed(
    db: &Connection,
    workspace: &str,
    repository: &str,
    paths: &[String],
    reason: &str,
) -> Result<Vec<(String, String)>> {
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    Ok(db.files_changed(workspace, repository, &paths, reason)?)
}

/// Invalidate everything derived from a connector document.
pub fn document_changed(
    db: &Connection,
    workspace: &str,
    document: &str,
    reason: &str,
) -> Result<Vec<(String, String)>> {
    invalidate_source(db, workspace, (DOCUMENT, document), reason)
}

/// A principal's permissions changed: invalidate cached answers/context recorded
/// against that principal and mark every artifact scoped to the revoked
/// sources stale.
pub fn permissions_changed(
    db: &Connection,
    workspace: &str,
    principal: Option<&str>,
    revoked_sources: &[String],
    reason: &str,
) -> Result<Vec<(String, String)>> {
    let sources: Vec<Artifact<'_>> = principal
        .map(|principal| (PRINCIPAL, principal))
        .into_iter()
        .chain(
            revoked_sources
                .iter()
                .map(|source| (SOURCE, source.as_str())),
        )
        .collect();
    let mut marked = db.invalidate_sources(workspace, &sources, reason)?;
    marked.sort();
    marked.dedup();
    Ok(marked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use graphicle_store::dependencies::WALK_LIMIT;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(graphicle_store_sql::schema::SCHEMA)
            .unwrap();
        db
    }

    #[test]
    fn transitive_invalidation_marks_every_dependent_once() {
        let db = db();
        record_dependency(&db, "w", (CHUNK, "c1"), (FILE, "f")).unwrap();
        record_dependency(&db, "w", (EMBEDDING, "e1"), (CHUNK, "c1")).unwrap();
        record_dependency(&db, "w", (GRAPH_NODE, "n1"), (FILE, "f")).unwrap();
        record_dependency(&db, "w", (SUMMARY, "s1"), (GRAPH_NODE, "n1")).unwrap();
        record_dependency(&db, "w", (SUMMARY, "s1"), (EMBEDDING, "e1")).unwrap();
        // A cycle must terminate.
        record_dependency(&db, "w", (FILE, "f"), (SUMMARY, "s1")).unwrap();
        let marked = invalidate_source(&db, "w", (FILE, "f"), "edited").unwrap();
        assert_eq!(marked.len(), 4);
        assert!(is_stale(&db, "w", SUMMARY, "s1").unwrap());
        assert!(!is_stale(&db, "w", FILE, "f").unwrap());
        assert!(!is_stale(&db, "other", SUMMARY, "s1").unwrap());
        let f = freshness(&db, "w").unwrap();
        assert_eq!(f.stale_count, 4);
        assert_eq!(f.by_kind[SUMMARY], 1);
        assert!(f.oldest_since.is_some());
        assert!(clear_stale(&db, "w", SUMMARY, "s1").unwrap());
        assert_eq!(freshness(&db, "w").unwrap().stale_count, 3);
        assert!(freshness(&db, "other").unwrap().is_fresh());
    }

    #[test]
    fn over_limit_invalidation_is_not_reported_as_complete() {
        let db = db();
        // 100,001 dependents of one file, in multi-row inserts both SQLite
        // and PostgreSQL run (no `printf`, which PostgreSQL lacks).
        let row =
            |n: u32| format!("('w','chunk','chunk-{n:06}','file','f','2026-11-12T00:00:00Z')");
        for start in (1..=100_001).step_by(1000) {
            let rows = (start..(start + 1000).min(100_002))
                .map(row)
                .collect::<Vec<_>>()
                .join(",");
            db.execute_batch(&format!(
                "INSERT INTO gf_dependencies(workspace,dependent_kind,dependent_id,source_kind,source_id,recorded_at) VALUES {rows}"
            ))
            .unwrap();
        }

        // The change goes on: the walk stops at the limit and the source is
        // marked, so freshness does not report the store as fresh.
        let marked = invalidate_source(&db, "w", (FILE, "f"), "edited").unwrap();
        assert_eq!(marked.len(), WALK_LIMIT);
        assert!(is_stale(&db, "w", INCOMPLETE, "f").unwrap());
        let fresh = freshness(&db, "w").unwrap();
        assert!(!fresh.is_fresh());
        assert_eq!(fresh.by_kind.get(INCOMPLETE), Some(&1));

        // A later walk from the same source that finishes clears the marker.
        db.execute(
            "DELETE FROM gf_dependencies WHERE workspace='w' AND dependent_id>'chunk-050000'",
            [],
        )
        .unwrap();
        let marked = invalidate_source(&db, "w", (FILE, "f"), "edited again").unwrap();
        assert_eq!(marked.len(), 50_000);
        assert!(!is_stale(&db, "w", INCOMPLETE, "f").unwrap());
    }

    #[test]
    fn incomplete_markers_are_kept_per_kind_of_source() {
        let db = db();
        let document = connector_document_id("c", "d");
        let marker = incomplete_id(DOCUMENT, &document);
        // A document walk that stopped at the limit.
        mark_stale(&db, "w", INCOMPLETE, &marker, "edited").unwrap();
        // Every repository's freshness counts it.
        let repo = repository_freshness(&db, "w", "r1").unwrap();
        assert_eq!(repo.by_kind.get(INCOMPLETE), Some(&1));
        // A finished walk from the permission source with the same id leaves
        // the document's marker alone.
        invalidate_source(&db, "w", (SOURCE, &document), "acl").unwrap();
        assert!(is_stale(&db, "w", INCOMPLETE, &marker).unwrap());
        // A finished walk from the document clears it.
        invalidate_source(&db, "w", (DOCUMENT, &document), "edited again").unwrap();
        assert!(!is_stale(&db, "w", INCOMPLETE, &marker).unwrap());
        assert_eq!(incomplete_id(FILE, "r1:a.rs"), "r1:a.rs");
    }

    #[test]
    fn prefix_clearing_is_repository_scoped() {
        let db = db();
        mark_stale(&db, "w", GRAPH_NODE, "r1:a", "x").unwrap();
        mark_stale(&db, "w", GRAPH_NODE, "r1:b", "x").unwrap();
        mark_stale(&db, "w", GRAPH_NODE, "r2:a", "x").unwrap();
        assert_eq!(clear_stale_prefix(&db, "w", GRAPH_NODE, "r1:").unwrap(), 2);
        assert_eq!(freshness(&db, "w").unwrap().stale_count, 1);
        assert_eq!(repository_freshness(&db, "w", "r2").unwrap().stale_count, 1);
        assert_eq!(repository_freshness(&db, "w", "r1").unwrap().stale_count, 0);
    }
}
