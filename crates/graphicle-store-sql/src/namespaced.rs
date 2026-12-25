//! The tables holding something an agent wrote, a model derived from what an
//! agent wrote, or a cache of either, each with the column that ties a row to
//! its project (directly, or through its parent). Each has a nullable
//! `memory_namespace` column (NULL: shared). Owner operations on a namespace
//! (the runtime's `namespace_owner`) walk this list in order, parents first.
//!
//! Not here: what is derived from the project's sources alone (the code
//! graph, the passage index, observer notes and reflections). Every
//! credential reads the sources, so their derivations are shared like them,
//! and each is served only while its source is in the reader's own view.
//!
//! The runtime re-exports this as `memory_scope::TABLES`; the guard test
//! (`tests/namespaced_sql.rs`) fails on any statement naming one of these
//! tables without the namespace predicate.

pub const TABLES: &[(&str, &str)] = &[
    ("repo_memories", "repository_id"),
    ("repo_runs", "repository_id"),
    ("repo_events", "repository_id"),
    ("am_jobs", "repository_id"),
    ("am_call_reservations", "job_id"),
    ("am_model_cache", "repository_id"),
    ("am_model_calls", "repository_id"),
    ("am_document_reads", "repository_id"),
    ("am_work_state", "repository_id"),
    ("am_entities", "repository_id"),
    ("am_claims", "repository_id"),
    ("am_entity_links", "repository_id"),
    ("am_alias_proposals", "repository_id"),
    ("am_claim_events", "repository_id"),
    ("repo_memory_revisions", "memory_id"),
    ("repo_tool_events", "run_id"),
    ("gf_observations", "repository_id"),
    ("gf_mental_models", "repository_id"),
    ("gf_alias_proposals", "repository_id"),
    ("am_query_cache", "repository_id"),
    ("am_vectors", "repository_id"),
];

/// The `table`-qualified predicate selecting one namespace's rows of a
/// [`TABLES`] table in one workspace: the namespace's own rows whose
/// parent (the project directly, or the memory/run/job joined to it)
/// belongs to the workspace. Binds `(namespace, workspace)`.
pub fn predicate(table: &str, column: &str) -> String {
    let inner = match column {
        "memory_id" => {
            "SELECT m.id FROM repo_memories m JOIN repo_projects p ON p.id=m.repository_id WHERE p.workspace_id=?"
        }
        "run_id" => {
            "SELECT r.id FROM repo_runs r JOIN repo_projects p ON p.id=r.repository_id WHERE p.workspace_id=?"
        }
        "job_id" => {
            "SELECT j.id FROM am_jobs j JOIN repo_projects p ON p.id=j.repository_id WHERE p.workspace_id=?"
        }
        _ => "SELECT id FROM repo_projects WHERE workspace_id=?",
    };
    format!("{table}.memory_namespace=? AND {table}.{column} IN ({inner})")
}
