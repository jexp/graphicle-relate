//! Sealed provider secrets and the OAuth accounts, pending connection
//! requests and verified provider identities that point at them. The store
//! holds only ciphertext; sealing and opening is the caller's.

use crate::{Bytes, StoreResult};

/// One secret as stored: sealed by the caller, bound to its workspace by
/// the caller's associated data.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedSecret {
    pub id: String,
    pub name: String,
    pub ciphertext: Bytes,
    pub nonce: Bytes,
}

/// A secret's listing row; never its ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecretSummary {
    pub id: String,
    pub name: String,
    pub updated_at: String,
}

/// What removing a secret paused: the repositories whose connectors used it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecretRemoval {
    pub removed: bool,
    pub repositories: Vec<String>,
}

/// The credential an operation acts as: its hash and the permission the
/// operation needs. The backend checks both inside the operation's own
/// transaction, so a revoked credential changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    pub principal_hash: String,
    pub permission: String,
}

/// The vault's rows.
pub trait SecretStore {
    /// Store one sealed secret of a workspace.
    fn put(&self, workspace: &str, secret: &SealedSecret, at: &str) -> StoreResult<()>;
    /// One sealed secret of a workspace.
    fn get(&self, workspace: &str, id: &str) -> StoreResult<Option<SealedSecret>>;
    /// Store one sealed secret unless the workspace already holds `limit`
    /// others, not counting the OAuth verifier and configuration entries;
    /// `false` when it does.
    fn put_within(
        &self,
        workspace: &str,
        secret: &SealedSecret,
        at: &str,
        limit: usize,
    ) -> StoreResult<bool>;
    /// A workspace's secrets by name, without the OAuth verifier bindings and
    /// configuration entries.
    fn list(&self, workspace: &str) -> StoreResult<Vec<SecretSummary>>;
    /// A workspace's sealed secrets whose name starts with `prefix`, by name.
    fn named(&self, workspace: &str, prefix: &str) -> StoreResult<Vec<SealedSecret>>;
    /// Store a sealed secret in place of the one of the same name, as `by`.
    fn replace_named(
        &self,
        by: &Authority,
        workspace: &str,
        secret: &SealedSecret,
        at: &str,
    ) -> StoreResult<()>;
    /// Delete secrets by id, whatever references them.
    fn delete(&self, ids: &[&str]) -> StoreResult<usize>;
    /// Delete one secret and pause every connector that used it, directly or
    /// through an OAuth account holding it; drops their model caches.
    fn remove(&self, by: &Authority, workspace: &str, id: &str) -> StoreResult<SecretRemoval>;
}

/// A connected provider account.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OAuthAccount {
    pub id: String,
    pub provider: String,
    pub external_id: String,
    pub email: Option<String>,
    pub display_name: String,
    pub token_secret: String,
    pub refresh_secret: Option<String>,
    pub expires_at: Option<String>,
    pub scopes: String,
    pub state: String,
}

/// A connection request waiting for its provider redirect.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingConnection {
    pub state_hash: String,
    pub workspace: String,
    pub principal_hash: String,
    pub provider: String,
    pub redirect_uri: String,
    pub verifier_secret: String,
    pub expires_at: String,
}

/// An account to record once its provider confirmed it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NewAccount {
    pub id: String,
    pub provider: String,
    pub external_id: String,
    pub email: Option<String>,
    pub display_name: String,
    pub token_secret: String,
    pub refresh_secret: Option<String>,
    pub expires_at: Option<String>,
    pub scopes: String,
}

/// Fresh tokens for an account, replacing the ones it holds.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RotatedTokens {
    pub token_secret: String,
    pub refresh_secret: Option<String>,
    pub expires_at: Option<String>,
}

/// The provider identities a read-time permission check matches a
/// document's principals against.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProviderDirectory {
    pub identities: Vec<String>,
    pub accounts: Vec<(String, Option<String>)>,
}

/// Connected accounts and the connection requests that create them.
pub trait OAuthStore {
    /// A workspace's accounts by display name.
    fn accounts(&self, workspace: &str) -> StoreResult<Vec<OAuthAccount>>;
    /// One account, active or, with `active_only` false, any state.
    fn account(
        &self,
        workspace: &str,
        id: &str,
        active_only: bool,
    ) -> StoreResult<Option<OAuthAccount>>;
    /// One active account, read as `by`.
    fn account_as(
        &self,
        by: &Authority,
        workspace: &str,
        id: &str,
    ) -> StoreResult<Option<OAuthAccount>>;
    /// Record a connection request after purging the expired or used ones;
    /// `false` when `limit` are already pending.
    fn begin(
        &self,
        by: &Authority,
        pending: &PendingConnection,
        now: &str,
        limit: usize,
    ) -> StoreResult<bool>;
    /// The unexpired unused request of `state_hash` for `provider`, once its
    /// requesting credential still holds `permission`; `None` when there is
    /// no such request. Marks nothing.
    fn preview_pending(
        &self,
        permission: &str,
        state_hash: &str,
        provider: &str,
        now: &str,
    ) -> StoreResult<Option<PendingConnection>>;
    /// Take the unexpired unused request of `state_hash` for `provider`,
    /// marking it used once its requesting credential still holds
    /// `permission`; `None` when there is no such request or another caller
    /// took it first.
    fn take_pending(
        &self,
        permission: &str,
        state_hash: &str,
        provider: &str,
        now: &str,
    ) -> StoreResult<Option<PendingConnection>>;
    /// Record the account, the credential `by` that connected it, and retire
    /// the request with its verifier secret, in one step.
    fn connect(
        &self,
        by: &Authority,
        workspace: &str,
        account: &NewAccount,
        pending: &PendingConnection,
        at: &str,
    ) -> StoreResult<()>;
    /// Swap an account's tokens when it still holds `expected_token`,
    /// deleting the replaced secrets; `false` when it changed meanwhile.
    fn rotate(
        &self,
        by: &Authority,
        workspace: &str,
        id: &str,
        expected_token: &str,
        tokens: &RotatedTokens,
        at: &str,
    ) -> StoreResult<bool>;
    /// Delete an account and its secrets, pausing its connectors; `None`
    /// when the account does not exist.
    fn disconnect(
        &self,
        by: &Authority,
        workspace: &str,
        id: &str,
    ) -> StoreResult<Option<Vec<String>>>;
    /// Verified identities of a credential and every account of a provider.
    fn directory(
        &self,
        workspace: &str,
        provider: &str,
        credential: &str,
    ) -> StoreResult<ProviderDirectory>;
}
