//! Durable removal of only this application's external graph/vector scopes.
//! Requests survive project removal, process failure and credential outages.
use crate::db::Connection;
use crate::{Error, Result, digest, id, now, store::Store};
use graphicle_store::{
    caches::VectorIndex,
    project::ProjectDirectory,
    projection::{CleanupRequest, CleanupState, ProjectionCleanup},
};
use serde_json::{Value, json};

const KINDS: [&str; 2] = ["neo4j", "qdrant"];

fn address_hash(config: &Value) -> String {
    let mut address = config.clone();
    if let Some(map) = address.as_object_mut() {
        map.remove("credential_ref");
    }
    digest(&address)
}

fn after(seconds: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(seconds))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

pub fn enqueue(db: &Connection, repository: &str, reason: &str) -> Result<()> {
    let Some(workspace) = db.project_workspace(repository)? else {
        return Ok(());
    };
    for kind in KINDS {
        if let Some(config) = db.backend_config(repository, kind)? {
            enqueue_config(
                db,
                &workspace,
                repository,
                kind,
                &serde_json::from_str(&config)?,
                reason,
            )?;
        }
    }
    Ok(())
}
pub fn enqueue_config(
    db: &Connection,
    workspace: &str,
    scope: &str,
    kind: &str,
    config: &Value,
    reason: &str,
) -> Result<()> {
    if !KINDS.contains(&kind) {
        return Err(Error::bad("Unsupported projection cleanup"));
    }
    db.enqueue_cleanup(&CleanupRequest {
        id: &id(),
        workspace,
        scope,
        kind,
        config: &config.to_string(),
        config_hash: &address_hash(config),
        reason,
        stamp: &now(),
    })?;
    Ok(())
}
pub fn ready(db: &Connection, repository: &str, kind: &str, config: &Value) -> Result<()> {
    if db.cleanup_pending(repository, kind, &address_hash(config))? {
        return Err(Error::conflict(
            "External cleanup is pending. Run the worker or retry cleanup before publishing this projection",
        ));
    }
    Ok(())
}
/// Changes even when cleanup finishes during an in-flight publication.
pub fn marker(db: &Connection, scope: &str, kind: &str, config: &Value) -> Result<i64> {
    Ok(db.cleanup_revision(scope, kind, &address_hash(config))?)
}
pub fn status(store: &Store, workspace: &str, token: &str) -> Result<Value> {
    store.authorized_read(workspace, token, "admin", |db, _| {
        Ok(json!({"cleanups":db.cleanup_reports(workspace)?}))
    })
}
pub fn retry(store: &Store, workspace: &str, token: &str, args: &Value) -> Result<Value> {
    let identifier = crate::string(args, "cleanup_id", 100)?.to_string();
    store.authorized_read(workspace, token, "admin", |db, _| {
        if let Some(reference) = args["credential_ref"].as_str()
            && !crate::vault::saved(reference)
        {
            return Err(Error::bad(crate::vault::NOT_SAVED));
        }
        Ok(db.check_requeue_cleanup(workspace, &identifier)?)
    })?;
    if let Some(reference) = args["credential_ref"].as_str() {
        store.resolve_credential(workspace, reference)?;
    }
    store.authorized(workspace, token, "admin", |db, _| {
        db.requeue_cleanup(
            workspace,
            &identifier,
            args["credential_ref"].as_str(),
            &now(),
        )?;
        Ok(json!({"queued":true,"id":identifier}))
    })
}
pub async fn once(store: &Store, client: &reqwest::Client) -> Result<bool> {
    let stamp = now();
    if !store.read(|db| Ok(db.cleanup_due(&stamp)?))? {
        return Ok(false);
    }
    let leased = store.transaction(|db| Ok(db.lease_cleanup(&now(), &id(), &after(300))?))?;
    let Some(row) = leased else { return Ok(false) };
    let config: Value = serde_json::from_str(&row.config)?;
    let result = match row.kind.as_str() {
        "neo4j" => {
            crate::graph::clear_projection(store, client, &row.workspace, &config, &row.scope).await
        }
        "qdrant" => {
            crate::vector::clear_projection(store, client, &row.workspace, &config, &row.scope)
                .await
        }
        _ => Err(Error::bad("Unknown external projection")),
    };
    store.transaction(|db| {
        let current = db
            .leased_cleanup(&row.id, &row.lease_token)?
            .ok_or_else(|| Error::conflict("Cleanup lease changed"))?;
        let again = current.revision != row.revision;
        let state = if result.is_ok() && !again {
            CleanupState::Complete
        } else {
            CleanupState::Pending
        };
        let delay = if result.is_ok() {
            0
        } else {
            30i64
                .saturating_mul(1i64 << current.attempts.clamp(1, 7))
                .min(3600)
        };
        db.finish_cleanup(
            &current,
            state,
            result.as_ref().err().map(|e| e.message.as_str()),
            &after(delay),
            &now(),
        )?;
        Ok(())
    })?;
    Ok(true)
}
