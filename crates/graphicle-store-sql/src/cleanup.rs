use crate::db::{Connection, OptionalExtension, params};
use crate::dependencies::store_error as failed;
use graphicle_store::projection::{
    Cleanup, CleanupReport, CleanupRequest, CleanupState, ProjectionCleanup,
};
use graphicle_store::{StoreError, StoreResult};

const LEASED: &str = "SELECT id,workspace_id,scope,kind,config,revision,attempts,lease_token FROM am_projection_cleanup";

fn leased(r: &crate::db::Row) -> crate::db::Result<Cleanup> {
    Ok(Cleanup {
        id: r.get(0)?,
        workspace: r.get(1)?,
        scope: r.get(2)?,
        kind: r.get(3)?,
        config: r.get(4)?,
        revision: r.get(5)?,
        attempts: r.get(6)?,
        lease_token: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
    })
}

impl ProjectionCleanup for Connection {
    fn enqueue_cleanup(&self, request: &CleanupRequest<'_>) -> StoreResult<()> {
        self.execute(
            "INSERT INTO am_projection_cleanup(id,workspace_id,scope,kind,config,config_hash,revision,state,not_before,reason,created_at,updated_at) VALUES(?,?,?,?,?,?,1,'pending',?,?,?,?) ON CONFLICT(scope,kind,config_hash) DO UPDATE SET config=excluded.config,revision=am_projection_cleanup.revision+1,state=CASE WHEN am_projection_cleanup.state='running' THEN 'running' ELSE 'pending' END,not_before=excluded.not_before,reason=excluded.reason,updated_at=excluded.updated_at",
            params![
                request.id,
                request.workspace,
                request.scope,
                request.kind,
                request.config,
                request.config_hash,
                request.stamp,
                request.reason,
                request.stamp,
                request.stamp
            ],
        )
        .map(|_| ())
        .map_err(failed)
    }

    fn cleanup_pending(&self, scope: &str, kind: &str, config_hash: &str) -> StoreResult<bool> {
        let found: Option<String> = self
            .query_row(
                "SELECT id FROM am_projection_cleanup WHERE scope=? AND kind=? AND config_hash=? AND state!='complete'",
                params![scope, kind, config_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(failed)?;
        Ok(found.is_some())
    }

    fn cleanup_revision(&self, scope: &str, kind: &str, config_hash: &str) -> StoreResult<i64> {
        let revision: Option<i64> = self
            .query_row(
                "SELECT revision FROM am_projection_cleanup WHERE scope=? AND kind=? AND config_hash=?",
                params![scope, kind, config_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(failed)?;
        Ok(revision.unwrap_or(0))
    }

    fn cleanup_reports(&self, workspace: &str) -> StoreResult<Vec<CleanupReport>> {
        let mut statement = self
            .prepare(
                "SELECT id,scope,kind,state,attempts,reason,error,created_at,updated_at FROM am_projection_cleanup WHERE workspace_id=? ORDER BY updated_at DESC LIMIT 200",
            )
            .map_err(failed)?;
        statement
            .query_map([workspace], |r| {
                Ok(CleanupReport {
                    id: r.get(0)?,
                    scope: r.get(1)?,
                    kind: r.get(2)?,
                    state: r.get(3)?,
                    attempts: r.get(4)?,
                    reason: r.get(5)?,
                    error: r.get(6)?,
                    created_at: r.get(7)?,
                    updated_at: r.get(8)?,
                })
            })
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)
    }

    fn cleanup_due(&self, now: &str) -> StoreResult<bool> {
        self.query_row(
            "SELECT EXISTS(SELECT 1 FROM am_projection_cleanup WHERE (state='pending' AND not_before<=?) OR (state='running' AND lease_until<?))",
            params![now, now],
            |r| r.get(0),
        )
        .map_err(failed)
    }

    fn check_requeue_cleanup(&self, workspace: &str, id: &str) -> StoreResult<()> {
        let state: String = self
            .query_row(
                "SELECT state FROM am_projection_cleanup WHERE workspace_id=? AND id=?",
                params![workspace, id],
                |r| r.get(0),
            )
            .optional()
            .map_err(failed)?
            .ok_or_else(|| StoreError::Invalid("Cleanup unavailable".into()))?;
        if state == CleanupState::Running.as_str() {
            return Err(StoreError::Conflict {
                kind: "Cleanup is already running".into(),
            });
        }
        Ok(())
    }

    fn requeue_cleanup(
        &self,
        workspace: &str,
        id: &str,
        credential_ref: Option<&str>,
        now: &str,
    ) -> StoreResult<()> {
        let (state, config): (String, String) = self
            .query_row(
                "SELECT state,config FROM am_projection_cleanup WHERE workspace_id=? AND id=?",
                params![workspace, id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(failed)?
            .ok_or_else(|| StoreError::Invalid("Cleanup unavailable".into()))?;
        if state == CleanupState::Running.as_str() {
            return Err(StoreError::Conflict {
                kind: "Cleanup is already running".into(),
            });
        }
        let mut config: serde_json::Value = serde_json::from_str(&config)
            .map_err(|_| StoreError::Invalid("Invalid JSON data".into()))?;
        if let Some(reference) = credential_ref {
            config["credential_ref"] = serde_json::json!(reference);
        }
        self.execute(
            "UPDATE am_projection_cleanup SET config=?,state='pending',error=NULL,not_before=?,updated_at=? WHERE id=?",
            params![config.to_string(), now, now, id],
        )
        .map(|_| ())
        .map_err(failed)
    }

    fn lease_cleanup(
        &self,
        now: &str,
        lease_token: &str,
        lease_until: &str,
    ) -> StoreResult<Option<Cleanup>> {
        self.execute(
            "UPDATE am_projection_cleanup SET state='pending',lease_token=NULL WHERE state='running' AND lease_until<?",
            [now],
        )
        .map_err(failed)?;
        let Some(mut due) = self
            .query_row(
                &format!(
                    "{LEASED} WHERE state='pending' AND not_before<=? ORDER BY updated_at LIMIT 1"
                ),
                [now],
                leased,
            )
            .optional()
            .map_err(failed)?
        else {
            return Ok(None);
        };
        self.execute(
            "UPDATE am_projection_cleanup SET state='running',attempts=attempts+1,lease_token=?,lease_until=?,updated_at=? WHERE id=?",
            params![lease_token, lease_until, now, due.id],
        )
        .map_err(failed)?;
        due.lease_token = lease_token.to_string();
        Ok(Some(due))
    }

    fn leased_cleanup(&self, id: &str, lease_token: &str) -> StoreResult<Option<Cleanup>> {
        self.query_row(
            &format!("{LEASED} WHERE id=? AND lease_token=?"),
            params![id, lease_token],
            leased,
        )
        .optional()
        .map_err(failed)
    }

    fn finish_cleanup(
        &self,
        leased: &Cleanup,
        state: CleanupState,
        error: Option<&str>,
        not_before: &str,
        now: &str,
    ) -> StoreResult<()> {
        self.execute(
            "UPDATE am_projection_cleanup SET state=?,lease_token=NULL,lease_until=NULL,error=?,not_before=?,updated_at=? WHERE id=? AND lease_token=?",
            params![
                state.as_str(),
                error,
                not_before,
                now,
                leased.id,
                leased.lease_token
            ],
        )
        .map(|_| ())
        .map_err(failed)
    }
}
