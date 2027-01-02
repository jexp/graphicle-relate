//! Credential and owner-key rows of the workspace.

use crate::connectors::{one, rows};
use crate::db::{Connection, Result, params};
use serde_json::Value;

/// Make `hash` the workspace's owner key, settle the jobs the key `old` queued
/// and hand what it owns to the new key. Returns how many jobs were cancelled.
pub fn replace_owner_key(
    db: &Connection,
    workspace: &str,
    old: &str,
    hash: &str,
    stamp: &str,
) -> Result<usize> {
    db.execute(
        "UPDATE workspaces SET capability_hash=? WHERE id=?",
        params![hash, workspace],
    )?;
    let cancelled = db.execute(
        "UPDATE am_jobs SET state='cancelled',updated_at=? WHERE principal_hash=? AND kind NOT IN ('project','link') AND state IN ('queued','retry','running')",
        params![stamp, old],
    )?;
    db.execute(
        "UPDATE am_jobs SET state='queued',lease_token=NULL,lease_until=NULL,updated_at=? WHERE principal_hash=? AND state='running'",
        params![stamp, old],
    )?;
    for table in ["am_jobs", "am_observer_notes", "am_observer_reflections"] {
        db.execute(
            &format!("UPDATE {table} SET principal_hash=? WHERE principal_hash=?"),
            params![hash, old],
        )?;
    }
    db.execute(
        "DELETE FROM am_secrets WHERE id IN (SELECT verifier_secret FROM am_oauth_pending WHERE principal_hash=?)",
        params![old],
    )?;
    Ok(cancelled)
}

/// The workspace's credentials that are still usable.
pub fn live_credentials(db: &Connection, workspace: &str) -> Result<Vec<Value>> {
    rows(
        db,
        "SELECT id,label,role,memory_namespace,created_at,expires_at FROM credentials WHERE workspace_id=? AND revoked_at IS NULL ORDER BY created_at DESC,id",
        [workspace],
    )
}

/// Move the workspace's `link` jobs queued under `credential` to the owner's key.
pub fn link_jobs_to_owner(
    db: &Connection,
    workspace: &str,
    credential: &str,
    stamp: &str,
) -> Result<()> {
    db.execute(
        "UPDATE am_jobs SET principal_hash=(SELECT capability_hash FROM workspaces WHERE id=?1),state='queued',lease_token=NULL,lease_until=NULL,updated_at=?2 \
         WHERE kind='link' AND memory_namespace IS NULL AND state IN ('queued','retry','running') \
         AND principal_hash IN (SELECT capability_hash FROM credentials WHERE id=?3)",
        params![workspace, stamp, credential],
    )?;
    Ok(())
}

/// The memory namespace of credential `id` and that namespace's `self_review`.
pub fn credential_namespace(db: &Connection, workspace: &str, id: &str) -> Result<Option<Value>> {
    one(
        db,
        "SELECT c.memory_namespace, n.self_review FROM credentials c
         LEFT JOIN am_memory_namespaces n
                ON n.workspace_id=c.workspace_id AND n.name=c.memory_namespace
         WHERE c.workspace_id=? AND c.id=?",
        params![workspace, id],
    )
}

/// Whether `hash` is the capability of a workspace owner.
pub fn is_owner_hash(db: &Connection, hash: &str) -> Result<bool> {
    Ok(one(
        db,
        "SELECT 1 AS ok FROM workspaces WHERE capability_hash=? LIMIT 1",
        [hash],
    )?
    .is_some())
}

/// The `revoked_at` and `expires_at` of the credential `hash`, when there is one.
pub fn credential_validity(
    db: &Connection,
    hash: &str,
) -> Result<Option<(Option<String>, Option<String>)>> {
    Ok(one(
        db,
        "SELECT revoked_at,expires_at FROM credentials WHERE capability_hash=? LIMIT 1",
        [hash],
    )?
    .map(|row| {
        (
            row["revoked_at"].as_str().map(str::to_owned),
            row["expires_at"].as_str().map(str::to_owned),
        )
    }))
}
