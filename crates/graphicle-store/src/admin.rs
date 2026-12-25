//! Store administration: capabilities, schema migration, health and the
//! per-workspace model profiles.

use crate::{Capabilities, Scope, StoreResult};

/// What a migration applied: the revision span and each step's name.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MigrationReport {
    pub from: u64,
    pub to: u64,
    pub applied: Vec<String>,
}

/// Liveness of the store and the engine serving it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Health {
    pub ok: bool,
    pub engine: String,
    pub detail: Option<String>,
}

/// One configured model profile of a workspace; `profile` is the model
/// configuration serialized as canonical JSON (its shape is the runtime's).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModelProfile {
    pub name: String,
    pub profile: String,
    pub is_default: bool,
    pub is_embedding: bool,
}

/// Store-level administration, not bound to one repository.
pub trait StoreAdmin {
    /// What this backend can push down.
    fn capabilities(&self) -> Capabilities;
    /// Bring the store's schema to this build's revision.
    fn migrate(&self) -> StoreResult<MigrationReport>;
    /// Liveness and engine of the store.
    fn health(&self) -> StoreResult<Health>;
    /// Model profiles configured for the scope's workspace.
    fn model_profiles(&self, scope: &Scope) -> StoreResult<Vec<ModelProfile>>;
    /// Insert or replace one model profile, honouring its default/embedding flags.
    fn configure_model(&self, scope: &Scope, profile: &ModelProfile) -> StoreResult<()>;
}
