//! The schema files compiled into the program, in the order a store
//! applies them. They live here, with the engine that runs them; the
//! runtime's migrations and manifest read these constants.

pub const SCHEMA: &str = include_str!("../sql/schema.sql");
pub const WORKFLOW: &str = include_str!("../sql/workflow_schema.sql");
pub const EXPANSION: &str = include_str!("../sql/expansion_schema.sql");
pub const PROJECTION: &str = include_str!("../sql/projection_schema.sql");
pub const TEMPORAL: &str = include_str!("../sql/temporal_schema.sql");
pub const PRODUCT: &str = include_str!("../sql/product_schema.sql");
pub const FUNCTIONS: &str = include_str!("../sql/functions.sql");

/// The six store schemas in application order (the manifest's record of the
/// schema compiled in).
pub const FILES: [&str; 6] = [SCHEMA, WORKFLOW, EXPANSION, PROJECTION, TEMPORAL, PRODUCT];

/// The parent's index of the namespaced tables that have no other: removing
/// a project or a job looks its rows up by it. On SQLite their
/// `_namespace_lookup` index starts with the same column.
pub const POSTGRES_PARENTS: &str = "
    CREATE INDEX IF NOT EXISTS repo_events_project ON repo_events(repository_id);
    CREATE INDEX IF NOT EXISTS am_model_calls_project ON am_model_calls(repository_id);
    CREATE INDEX IF NOT EXISTS am_call_reservations_job ON am_call_reservations(job_id);
    CREATE INDEX IF NOT EXISTS am_claim_events_project ON am_claim_events(repository_id);
    CREATE INDEX IF NOT EXISTS am_entities_project ON am_entities(repository_id);";

/// The PostgreSQL indexes of the work-state and staleness tables.
pub const POSTGRES_INDEXES: &str = "
    CREATE INDEX IF NOT EXISTS am_work_state_shared ON am_work_state(repository_id,id) WHERE memory_namespace IS NULL;
    CREATE INDEX IF NOT EXISTS am_work_state_ns ON am_work_state(repository_id,memory_namespace,id) WHERE memory_namespace IS NOT NULL;
    CREATE INDEX IF NOT EXISTS gf_stale_id_c ON gf_stale(workspace,id COLLATE \"C\");
    CREATE INDEX IF NOT EXISTS gf_stale_kind_id_c ON gf_stale(workspace,kind,id COLLATE \"C\");
    CREATE INDEX IF NOT EXISTS gf_dependencies_dep_c ON gf_dependencies(workspace,dependent_kind,dependent_id COLLATE \"C\");";

/// Merge SQLite's full-text index of `repo_chunks`, which drops the words of
/// removed rows from the file. A no-op elsewhere.
pub fn merge_search(db: &crate::db::Connection) -> crate::db::Result<()> {
    if db.engine() == crate::db::Engine::Sqlite && crate::passages::table_exists(db, "repo_search")?
    {
        db.execute(
            "INSERT INTO repo_search(repo_search) VALUES('optimize')",
            [],
        )?;
    }
    Ok(())
}
