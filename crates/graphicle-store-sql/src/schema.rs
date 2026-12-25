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
