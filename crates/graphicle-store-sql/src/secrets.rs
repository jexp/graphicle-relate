//! The vault's and the OAuth accounts' rows over SQLite and PostgreSQL.

use crate::{
    connectors::forget_model_cache,
    db::{self, Connection, Database, OptionalExtension, TransactionBehavior, params},
};
use graphicle_store::{
    Bytes, StoreError, StoreResult,
    secrets::{
        Authority, NewAccount, OAuthAccount, OAuthStore, PendingConnection, ProviderDirectory,
        RotatedTokens, SealedSecret, SecretRemoval, SecretStore, SecretSummary,
    },
};
use std::sync::Arc;

const ACCOUNT: &str = "id,provider,external_id,email,display_name,token_secret,refresh_secret,expires_at,scopes,state";

/// Authorizes `(workspace, principal hash, permission)` inside the
/// operation's transaction and returns the credential id, or `Denied`.
pub type AuthGate = dyn Fn(&Connection, &str, &str, &str) -> StoreResult<String> + Send + Sync;

/// Runs inside the operation's transaction for each repository whose
/// connectors an operation paused, so derived state is invalidated atomically.
pub type PausedHook = dyn Fn(&Connection, &str) -> StoreResult<()> + Send + Sync;

/// The vault and OAuth stores of one database.
#[derive(Clone)]
pub struct SqlVault {
    pool: Arc<Database>,
    gate: Arc<AuthGate>,
    paused: Arc<PausedHook>,
}

fn failed(error: db::Error) -> StoreError {
    let text = error.to_string();
    if text.contains("database is locked") {
        StoreError::Busy { retry_after: None }
    } else {
        StoreError::Unavailable(text)
    }
}

fn account(row: &db::Row) -> db::Result<OAuthAccount> {
    Ok(OAuthAccount {
        id: row.get(0)?,
        provider: row.get(1)?,
        external_id: row.get(2)?,
        email: row.get(3)?,
        display_name: row.get(4)?,
        token_secret: row.get(5)?,
        refresh_secret: row.get(6)?,
        expires_at: row.get(7)?,
        scopes: row.get(8)?,
        state: row.get(9)?,
    })
}

fn pending(row: &db::Row) -> db::Result<PendingConnection> {
    Ok(PendingConnection {
        state_hash: row.get(0)?,
        workspace: row.get(1)?,
        principal_hash: row.get(2)?,
        provider: row.get(3)?,
        redirect_uri: row.get(4)?,
        verifier_secret: row.get(5)?,
        expires_at: row.get(6)?,
    })
}

fn strings(db: &Connection, sql: &str, arguments: &[&dyn db::ToSql]) -> db::Result<Vec<String>> {
    let mut statement = db.prepare(sql)?;
    statement
        .query_map(arguments, |row| row.get(0))?
        .collect::<db::Result<Vec<String>>>()
}

/// A provider's identities on the caller's connection.
pub fn provider_directory(
    db: &Connection,
    workspace: &str,
    provider: &str,
    credential: &str,
) -> db::Result<ProviderDirectory> {
    let identities = strings(
        db,
        "SELECT external_id FROM am_provider_identities WHERE workspace_id=? AND provider=? AND credential_id=?",
        params![workspace, provider, credential],
    )?;
    let mut accounts = Vec::new();
    for sql in [
        "SELECT external_id,email FROM am_oauth_accounts WHERE workspace_id=? AND provider=? AND state='active'",
        "SELECT external_id,email FROM am_provider_emails WHERE workspace_id=? AND provider=?",
    ] {
        let mut statement = db.prepare(sql)?;
        for row in statement.query_map(params![workspace, provider], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })? {
            accounts.push(row?);
        }
    }
    Ok(ProviderDirectory {
        identities,
        accounts,
    })
}

/// Every provider's identities of one credential in a workspace, with the
/// provider's accounts, on the caller's connection.
pub fn workspace_directories(
    db: &Connection,
    workspace: &str,
    credential: &str,
) -> db::Result<std::collections::BTreeMap<String, ProviderDirectory>> {
    let mut directories = std::collections::BTreeMap::<String, ProviderDirectory>::new();
    let mut statement = db.prepare(
        "SELECT provider,external_id FROM am_provider_identities WHERE workspace_id=? AND credential_id=?",
    )?;
    for row in statement.query_map(params![workspace, credential], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })? {
        let (provider, external_id) = row?;
        directories
            .entry(provider)
            .or_default()
            .identities
            .push(external_id);
    }
    if directories.is_empty() {
        return Ok(directories);
    }
    for sql in [
        "SELECT provider,external_id,email FROM am_oauth_accounts WHERE workspace_id=? AND state='active'",
        "SELECT provider,external_id,email FROM am_provider_emails WHERE workspace_id=?",
    ] {
        let mut statement = db.prepare(sql)?;
        for row in statement.query_map([workspace], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })? {
            let (provider, external_id, email) = row?;
            if let Some(directory) = directories.get_mut(&provider) {
                directory.accounts.push((external_id, email));
            }
        }
    }
    Ok(directories)
}

impl SqlVault {
    pub fn new(pool: Arc<Database>, gate: Arc<AuthGate>, paused: Arc<PausedHook>) -> Self {
        Self { pool, gate, paused }
    }

    fn pause_hook(&self, db: &Connection, repositories: &[String]) -> StoreResult<()> {
        repositories
            .iter()
            .try_for_each(|repository| (self.paused)(db, repository))
    }

    fn transact<T>(&self, f: impl FnOnce(&Connection) -> StoreResult<T>) -> StoreResult<T> {
        let mut db = self.pool.connect().map_err(failed)?;
        let transaction = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        let value = f(&transaction)?;
        transaction.commit().map_err(failed)?;
        let _ = db.bound_wal();
        Ok(value)
    }

    fn write<T>(&self, f: impl FnOnce(&Connection) -> db::Result<T>) -> StoreResult<T> {
        self.transact(|db| f(db).map_err(failed))
    }

    fn write_as<T>(
        &self,
        by: &Authority,
        workspace: &str,
        f: impl FnOnce(&Connection, &str) -> db::Result<T>,
    ) -> StoreResult<T> {
        self.transact(|db| {
            let credential = (self.gate)(db, workspace, &by.principal_hash, &by.permission)?;
            f(db, &credential).map_err(failed)
        })
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> db::Result<T>) -> StoreResult<T> {
        let db = self.pool.connect().map_err(failed)?;
        f(&db).map_err(failed)
    }
}

const PAUSE_BY_REFERENCE: &str = "UPDATE am_connectors SET state='paused',last_sync=NULL,generation=generation+1 WHERE repository_id IN (SELECT id FROM repo_projects WHERE workspace_id=?) AND credential_env=?";

/// One account by id.
fn account_in(
    db: &Connection,
    workspace: &str,
    id: &str,
    active_only: bool,
) -> db::Result<Option<OAuthAccount>> {
    let state = if active_only {
        " AND state='active'"
    } else {
        ""
    };
    db.query_row(
        &format!("SELECT {ACCOUNT} FROM am_oauth_accounts WHERE workspace_id=? AND id=?{state}"),
        params![workspace, id],
        account,
    )
    .optional()
}

/// Delete a secret and pause the connectors that used it.
fn remove_in(db: &Connection, workspace: &str, id: &str) -> db::Result<SecretRemoval> {
    let reference = format!("secret:{id}");
    let repositories = strings(
        db,
        "SELECT DISTINCT repository_id FROM am_connectors WHERE repository_id IN (SELECT id FROM repo_projects WHERE workspace_id=?) AND (credential_env=? OR credential_env IN (SELECT 'oauth:'||id FROM am_oauth_accounts WHERE workspace_id=? AND token_secret=?))",
        params![workspace, reference, workspace, id],
    )?;
    db.execute("UPDATE am_connectors SET state='paused',last_sync=NULL,generation=generation+1 WHERE repository_id IN (SELECT id FROM repo_projects WHERE workspace_id=?) AND credential_env IN (SELECT 'oauth:'||id FROM am_oauth_accounts WHERE workspace_id=? AND token_secret=?)", params![workspace, workspace, id])?;
    let removed = db.execute(
        "DELETE FROM am_secrets WHERE workspace_id=? AND id=?",
        params![workspace, id],
    )? > 0;
    db.execute(PAUSE_BY_REFERENCE, params![workspace, reference])?;
    for repository in &repositories {
        forget_model_cache(db, repository)?;
    }
    Ok(SecretRemoval {
        removed,
        repositories,
    })
}

/// Record a connection request; `false` when `limit` are pending.
fn begin_in(
    db: &Connection,
    request: &PendingConnection,
    now: &str,
    limit: usize,
) -> db::Result<bool> {
    db.execute(
        "DELETE FROM am_secrets WHERE id IN (SELECT verifier_secret FROM am_oauth_pending WHERE workspace_id=? AND (expires_at<? OR used=1))",
        params![request.workspace, now],
    )?;
    db.execute(
        "DELETE FROM am_oauth_pending WHERE workspace_id=? AND (expires_at<? OR used=1)",
        params![request.workspace, now],
    )?;
    let count: i64 = db.query_row(
        "SELECT count(*) FROM am_oauth_pending WHERE workspace_id=?",
        [&request.workspace],
        |row| row.get(0),
    )?;
    if count >= limit as i64 {
        return Ok(false);
    }
    db.execute(
        "INSERT INTO am_oauth_pending VALUES(?,?,?,?,?,?,?,0)",
        params![
            request.state_hash,
            request.workspace,
            request.principal_hash,
            request.provider,
            request.redirect_uri,
            request.verifier_secret,
            request.expires_at
        ],
    )?;
    Ok(true)
}

/// Take the pending request, marking it used.
fn take_pending_in(
    db: &Connection,
    state_hash: &str,
    provider: &str,
    now: &str,
) -> db::Result<Option<PendingConnection>> {
    let found = db
        .query_row(
            "SELECT state_hash,workspace_id,principal_hash,provider,redirect_uri,verifier_secret,expires_at FROM am_oauth_pending WHERE state_hash=? AND provider=? AND used=0 AND expires_at>?",
            params![state_hash, provider, now],
            pending,
        )
        .optional()?;
    if found.is_some() {
        let changed = db.execute(
            "UPDATE am_oauth_pending SET used=1 WHERE state_hash=? AND used=0",
            [state_hash],
        )?;
        if changed != 1 {
            return Ok(None);
        }
    }
    Ok(found)
}

/// The pending request, left unused.
fn preview_pending_in(
    db: &Connection,
    state_hash: &str,
    provider: &str,
    now: &str,
) -> db::Result<Option<PendingConnection>> {
    db.query_row(
        "SELECT state_hash,workspace_id,principal_hash,provider,redirect_uri,verifier_secret,expires_at FROM am_oauth_pending WHERE state_hash=? AND provider=? AND used=0 AND expires_at>?",
        params![state_hash, provider, now],
        pending,
    )
    .optional()
}

/// Record the account and retire its request.
fn connect_in(
    db: &Connection,
    workspace: &str,
    new: &NewAccount,
    credential: &str,
    request: &PendingConnection,
    at: &str,
) -> db::Result<()> {
    db.execute(
        "INSERT INTO am_oauth_accounts VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            new.id,
            workspace,
            new.provider,
            new.external_id,
            new.email,
            new.display_name,
            new.token_secret,
            new.refresh_secret,
            new.expires_at,
            new.scopes,
            "active",
            at
        ],
    )?;
    db.execute(
        "INSERT INTO am_provider_identities VALUES(?,?,?,?,?) ON CONFLICT(workspace_id,provider,external_id,credential_id) DO UPDATE SET verified_at=excluded.verified_at",
        params![workspace, new.provider, new.external_id, credential, at],
    )?;
    db.execute(
        "DELETE FROM am_oauth_pending WHERE state_hash=?",
        [&request.state_hash],
    )?;
    db.execute(
        "DELETE FROM am_secrets WHERE id=?",
        [&request.verifier_secret],
    )?;
    Ok(())
}

/// Swap tokens if the account still holds `expected_token`.
fn rotate_in(
    db: &Connection,
    workspace: &str,
    id: &str,
    expected_token: &str,
    tokens: &RotatedTokens,
    at: &str,
) -> db::Result<bool> {
    let held = db
        .query_row(
            "SELECT refresh_secret FROM am_oauth_accounts WHERE workspace_id=? AND id=? AND state='active' AND token_secret=?",
            params![workspace, id, expected_token],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?;
    let Some(old_refresh) = held else {
        return Ok(false);
    };
    db.execute(
        "UPDATE am_oauth_accounts SET token_secret=?,refresh_secret=coalesce(?,refresh_secret),expires_at=?,updated_at=? WHERE workspace_id=? AND id=? AND state='active' AND token_secret=?",
        params![tokens.token_secret, tokens.refresh_secret, tokens.expires_at, at, workspace, id, expected_token],
    )?;
    db.execute("DELETE FROM am_secrets WHERE id=?", [expected_token])?;
    if tokens.refresh_secret.is_some() {
        db.execute("DELETE FROM am_secrets WHERE id=?", [&old_refresh])?;
    }
    Ok(true)
}

/// Delete an account and pause its connectors; `None` if absent.
fn disconnect_in(db: &Connection, workspace: &str, id: &str) -> db::Result<Option<Vec<String>>> {
    let reference = format!("oauth:{id}");
    let held = db
        .query_row(
            "SELECT token_secret,refresh_secret FROM am_oauth_accounts WHERE workspace_id=? AND id=?",
            params![workspace, id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()?;
    let Some((token, refresh)) = held else {
        return Ok(None);
    };
    let repositories = strings(
        db,
        "SELECT repository_id FROM am_connectors WHERE credential_env=? AND repository_id IN (SELECT id FROM repo_projects WHERE workspace_id=?)",
        params![reference, workspace],
    )?;
    db.execute("UPDATE am_connectors SET state='paused',last_sync=NULL,generation=generation+1 WHERE credential_env=? AND repository_id IN (SELECT id FROM repo_projects WHERE workspace_id=?)", params![reference, workspace])?;
    db.execute("DELETE FROM am_oauth_accounts WHERE id=?", [id])?;
    db.execute(
        "DELETE FROM am_secrets WHERE id IN (?,?)",
        params![token, refresh],
    )?;
    for repository in &repositories {
        forget_model_cache(db, repository)?;
    }
    Ok(Some(repositories))
}

impl SecretStore for SqlVault {
    fn put(&self, workspace: &str, secret: &SealedSecret, at: &str) -> StoreResult<()> {
        self.write(|db| {
            db.execute(
                "INSERT INTO am_secrets VALUES(?,?,?,?,?,?)",
                params![
                    secret.id,
                    workspace,
                    secret.name,
                    secret.ciphertext.0,
                    secret.nonce.0,
                    at
                ],
            )?;
            Ok(())
        })
    }

    fn put_within(
        &self,
        workspace: &str,
        secret: &SealedSecret,
        at: &str,
        limit: usize,
    ) -> StoreResult<bool> {
        self.write(|db| {
            let count: i64 = db.query_row(
                "SELECT COUNT(*) FROM am_secrets WHERE workspace_id=? AND name NOT LIKE 'oauth-verifier:%' AND name NOT LIKE 'oauth-config:%'",
                [workspace],
                |row| row.get(0),
            )?;
            if count >= limit as i64 {
                return Ok(false);
            }
            db.execute(
                "INSERT INTO am_secrets VALUES(?,?,?,?,?,?)",
                params![
                    secret.id,
                    workspace,
                    secret.name,
                    secret.ciphertext.0,
                    secret.nonce.0,
                    at
                ],
            )?;
            Ok(true)
        })
    }

    fn named(&self, workspace: &str, prefix: &str) -> StoreResult<Vec<SealedSecret>> {
        self.read(|db| {
            let mut statement = db.prepare(
                "SELECT id,name,ciphertext,nonce FROM am_secrets WHERE workspace_id=? AND name LIKE ? ORDER BY name",
            )?;
            statement
                .query_map(params![workspace, format!("{prefix}%")], |row| {
                    Ok(SealedSecret {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        ciphertext: Bytes(row.get(2)?),
                        nonce: Bytes(row.get(3)?),
                    })
                })?
                .collect()
        })
    }

    fn replace_named(
        &self,
        by: &Authority,
        workspace: &str,
        secret: &SealedSecret,
        at: &str,
    ) -> StoreResult<()> {
        self.write_as(by, workspace, |db, _| {
            db.execute(
                "DELETE FROM am_secrets WHERE workspace_id=? AND name=?",
                params![workspace, secret.name],
            )?;
            db.execute(
                "INSERT INTO am_secrets VALUES(?,?,?,?,?,?)",
                params![
                    secret.id,
                    workspace,
                    secret.name,
                    secret.ciphertext.0,
                    secret.nonce.0,
                    at
                ],
            )?;
            Ok(())
        })
    }

    fn get(&self, workspace: &str, id: &str) -> StoreResult<Option<SealedSecret>> {
        self.read(|db| {
            db.query_row(
                "SELECT name,ciphertext,nonce FROM am_secrets WHERE workspace_id=? AND id=?",
                params![workspace, id],
                |row| {
                    Ok(SealedSecret {
                        id: id.to_string(),
                        name: row.get(0)?,
                        ciphertext: Bytes(row.get(1)?),
                        nonce: Bytes(row.get(2)?),
                    })
                },
            )
            .optional()
        })
    }

    fn list(&self, workspace: &str) -> StoreResult<Vec<SecretSummary>> {
        self.read(|db| {
            let mut statement = db.prepare(
                "SELECT id,name,updated_at FROM am_secrets WHERE workspace_id=? AND name NOT LIKE 'oauth-verifier:%' AND name NOT LIKE 'oauth-config:%' ORDER BY name",
            )?;
            statement
                .query_map([workspace], |row| {
                    Ok(SecretSummary {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        updated_at: row.get(2)?,
                    })
                })?
                .collect()
        })
    }

    fn delete(&self, ids: &[&str]) -> StoreResult<usize> {
        self.write(|db| {
            let mut deleted = 0;
            for id in ids {
                deleted += db.execute("DELETE FROM am_secrets WHERE id=?", [id])?;
            }
            Ok(deleted)
        })
    }

    fn remove(&self, by: &Authority, workspace: &str, id: &str) -> StoreResult<SecretRemoval> {
        self.transact(|db| {
            (self.gate)(db, workspace, &by.principal_hash, &by.permission)?;
            let removal = remove_in(db, workspace, id).map_err(failed)?;
            self.pause_hook(db, &removal.repositories)?;
            Ok(removal)
        })
    }
}

impl OAuthStore for SqlVault {
    fn accounts(&self, workspace: &str) -> StoreResult<Vec<OAuthAccount>> {
        self.read(|db| {
            let mut statement = db.prepare(&format!(
                "SELECT {ACCOUNT} FROM am_oauth_accounts WHERE workspace_id=? ORDER BY display_name"
            ))?;
            statement.query_map([workspace], account)?.collect()
        })
    }

    fn account(
        &self,
        workspace: &str,
        id: &str,
        active_only: bool,
    ) -> StoreResult<Option<OAuthAccount>> {
        self.read(|db| account_in(db, workspace, id, active_only))
    }

    fn account_as(
        &self,
        by: &Authority,
        workspace: &str,
        id: &str,
    ) -> StoreResult<Option<OAuthAccount>> {
        self.write_as(by, workspace, |db, _| account_in(db, workspace, id, true))
    }

    fn begin(
        &self,
        by: &Authority,
        request: &PendingConnection,
        now: &str,
        limit: usize,
    ) -> StoreResult<bool> {
        self.write_as(by, &request.workspace, |db, _| {
            begin_in(db, request, now, limit)
        })
    }

    fn preview_pending(
        &self,
        permission: &str,
        state_hash: &str,
        provider: &str,
        now: &str,
    ) -> StoreResult<Option<PendingConnection>> {
        let db = self.pool.connect().map_err(failed)?;
        let found = preview_pending_in(&db, state_hash, provider, now).map_err(failed)?;
        if let Some(request) = &found {
            (self.gate)(&db, &request.workspace, &request.principal_hash, permission)?;
        }
        Ok(found)
    }

    fn take_pending(
        &self,
        permission: &str,
        state_hash: &str,
        provider: &str,
        now: &str,
    ) -> StoreResult<Option<PendingConnection>> {
        self.transact(|db| {
            let found = take_pending_in(db, state_hash, provider, now).map_err(failed)?;
            if let Some(request) = &found {
                (self.gate)(db, &request.workspace, &request.principal_hash, permission)?;
            }
            Ok(found)
        })
    }

    fn connect(
        &self,
        by: &Authority,
        workspace: &str,
        new: &NewAccount,
        request: &PendingConnection,
        at: &str,
    ) -> StoreResult<()> {
        self.write_as(by, workspace, |db, credential| {
            connect_in(db, workspace, new, credential, request, at)
        })
    }

    fn rotate(
        &self,
        by: &Authority,
        workspace: &str,
        id: &str,
        expected_token: &str,
        tokens: &RotatedTokens,
        at: &str,
    ) -> StoreResult<bool> {
        self.write_as(by, workspace, |db, _| {
            rotate_in(db, workspace, id, expected_token, tokens, at)
        })
    }

    fn disconnect(
        &self,
        by: &Authority,
        workspace: &str,
        id: &str,
    ) -> StoreResult<Option<Vec<String>>> {
        self.transact(|db| {
            (self.gate)(db, workspace, &by.principal_hash, &by.permission)?;
            let repositories = disconnect_in(db, workspace, id).map_err(failed)?;
            if let Some(repositories) = &repositories {
                self.pause_hook(db, repositories)?;
            }
            Ok(repositories)
        })
    }

    fn directory(
        &self,
        workspace: &str,
        provider: &str,
        credential: &str,
    ) -> StoreResult<ProviderDirectory> {
        self.read(|db| provider_directory(db, workspace, provider, credential))
    }
}
