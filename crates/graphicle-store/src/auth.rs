//! Authentication and authorization, resolved inside the store's own
//! transaction so a revoked credential cannot write.

use crate::{Principal, Scope, StoreResult};

/// A role granted to a credential, optionally bound to one memory namespace.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Grant {
    pub credential: String,
    pub role: String,
    pub namespace: Option<String>,
}

/// Credential authentication and the authorization every coarse operation
/// performs against its [`Scope`].
pub trait AuthStore {
    /// Resolve `credential` of `workspace` to its principal, or `Denied`.
    fn authenticate(&self, workspace: &str, credential: &str) -> StoreResult<Principal>;
    /// Assert the scope's credential holds its permission; `Denied` otherwise.
    fn authorize(&self, scope: &Scope) -> StoreResult<()>;
    /// Grant `grant.role` to a credential, optionally bound to one namespace.
    fn grant(&self, scope: &Scope, grant: &Grant) -> StoreResult<()>;
    /// Revoke a credential; its later calls answer `Denied`.
    fn revoke(&self, scope: &Scope, credential: &str) -> StoreResult<()>;
}
