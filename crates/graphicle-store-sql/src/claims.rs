use crate::db::{Connection, Error, Row, params};
use crate::memory::{Stored, collect};
use graphicle_store::StoreResult;
use graphicle_store::claims::{
    Approval, ClaimDraft, ClaimEvent, ClaimRef, ClaimRow, ClaimStore, Entity, EntityLink,
    ReviewedLink,
};

pub struct SqlClaims<'a>(pub &'a Connection);

pub fn retired_with_approval(
    db: &Connection,
    repository: &str,
    namespace: Option<&str>,
) -> Result<Vec<serde_json::Value>, Error> {
    crate::connectors::rows(
        db,
        "SELECT c.id,c.memory_id,c.data,e.data AS approved FROM am_claims c JOIN am_claim_events e ON e.claim_id=c.id AND e.repository_id=c.repository_id AND e.memory_namespace IS NOT DISTINCT FROM c.memory_namespace WHERE c.repository_id=? AND c.memory_namespace IS NOT DISTINCT FROM ? AND c.state='retired' AND e.action<>'RETIRE' ORDER BY c.created_at,c.id",
        params![repository, namespace],
    )
}

const CLAIM: &str = "SELECT id,repository_id,memory_id,state,data,source_state,created_at,updated_at,memory_namespace FROM am_claims";

fn claim(row: &Row) -> Result<ClaimRow, Error> {
    Ok(ClaimRow {
        id: row.get(0)?,
        repository_id: row.get(1)?,
        memory_id: row.get(2)?,
        state: row.get(3)?,
        data: row.get(4)?,
        source_state: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn entity(row: &Row) -> Result<Entity, Error> {
    Ok(Entity {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: row.get(2)?,
        data: row.get(3)?,
    })
}

fn event_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

impl SqlClaims<'_> {
    fn event(
        &self,
        repository: &str,
        namespace: Option<&str>,
        claim_id: &str,
        action: &str,
        data: &str,
        stamp: &str,
    ) -> StoreResult<()> {
        self.0.execute(
            "INSERT INTO am_claim_events(id,repository_id,claim_id,action,data,created_at,memory_namespace) VALUES(?,?,?,?,?,?,?)",
            params![event_id(), repository, claim_id, action, data, stamp, namespace],
        ).stored()?;
        Ok(())
    }

    fn one(
        &self,
        suffix: &str,
        arguments: &[&dyn crate::db::ToSql],
    ) -> StoreResult<Option<ClaimRow>> {
        Ok(
            collect(self.0, &format!("{CLAIM} {suffix}"), arguments, claim)?
                .into_iter()
                .next(),
        )
    }
}

impl ClaimStore for SqlClaims<'_> {
    fn active(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<ClaimRow>> {
        collect(
            self.0,
            &format!(
                "{CLAIM} WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? AND state='active' ORDER BY id"
            ),
            params![repository, namespace],
            claim,
        )
    }

    fn all(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<ClaimRow>> {
        collect(
            self.0,
            &format!(
                "{CLAIM} WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? ORDER BY created_at,id"
            ),
            params![repository, namespace],
            claim,
        )
    }

    fn events(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<ClaimEvent>> {
        collect(
            self.0,
            "SELECT claim_id,action,data,created_at FROM am_claim_events WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? ORDER BY created_at,rowid",
            params![repository, namespace],
            |row| {
                Ok(ClaimEvent {
                    claim_id: row.get(0)?,
                    action: row.get(1)?,
                    data: row.get(2)?,
                    created_at: row.get(3)?,
                })
            },
        )
    }

    fn existing(
        &self,
        repository: &str,
        namespace: Option<&str>,
        ids: &[String],
    ) -> StoreResult<Vec<ClaimRef>> {
        let mut found = Vec::new();
        let mut statement = self.0.prepare_cached("SELECT id,memory_id,state FROM am_claims WHERE repository_id=? AND id=? AND memory_namespace IS NOT DISTINCT FROM ?").stored()?;
        for id in ids {
            let rows = statement
                .query_map(params![repository, id, namespace], |row| {
                    Ok(ClaimRef {
                        id: row.get(0)?,
                        memory_id: row.get(1)?,
                        state: row.get(2)?,
                    })
                })
                .stored()?;
            for row in rows {
                found.push(row.stored()?);
            }
        }
        Ok(found)
    }

    fn by_memory(
        &self,
        repository: &str,
        namespace: Option<&str>,
        memory_id: &str,
    ) -> StoreResult<Option<ClaimRow>> {
        self.one(
            "WHERE repository_id=? AND memory_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
            params![repository, memory_id, namespace],
        )
    }

    fn active_by_id(
        &self,
        repository: &str,
        namespace: Option<&str>,
        id: &str,
    ) -> StoreResult<Option<ClaimRow>> {
        self.one(
            "WHERE repository_id=? AND id=? AND memory_namespace IS NOT DISTINCT FROM ? AND state='active'",
            params![repository, id, namespace],
        )
    }

    fn insert_drafts(
        &self,
        repository: &str,
        namespace: Option<&str>,
        drafts: &[ClaimDraft],
    ) -> StoreResult<()> {
        for draft in drafts {
            self.0.execute(
                "INSERT INTO am_claims(id,repository_id,memory_id,state,data,source_state,created_at,updated_at,memory_namespace) VALUES(?,?,?,?,?,?,?,?,?)",
                params![draft.id, repository, draft.memory_id, "draft", draft.data, draft.source_state, draft.stamp, draft.stamp, namespace],
            ).stored()?;
        }
        Ok(())
    }

    fn reject(&self, claim_id: &str, stamp: &str) -> StoreResult<()> {
        self.0
            .execute(
                "UPDATE am_claims SET state='rejected',updated_at=? WHERE id=?",
                params![stamp, claim_id],
            )
            .stored()?;
        Ok(())
    }

    fn retire(
        &self,
        repository: &str,
        namespace: Option<&str>,
        claim_id: &str,
        data: &str,
        stamp: &str,
    ) -> StoreResult<()> {
        self.0
            .execute(
                "UPDATE am_claims SET state='retired',data=?,updated_at=? WHERE id=?",
                params![data, stamp, claim_id],
            )
            .stored()?;
        self.event(repository, namespace, claim_id, "RETIRE", data, stamp)
    }

    fn approve(
        &self,
        repository: &str,
        namespace: Option<&str>,
        approval: &Approval,
    ) -> StoreResult<()> {
        self.0
            .execute(
                "UPDATE am_claims SET memory_id=?,state=?,data=?,updated_at=? WHERE id=?",
                params![
                    approval.memory_id,
                    approval.state,
                    approval.data,
                    approval.stamp,
                    approval.claim_id
                ],
            )
            .stored()?;
        self.event(
            repository,
            namespace,
            &approval.claim_id,
            &approval.action,
            &approval.data,
            &approval.stamp,
        )?;
        let Some(entities) = &approval.entities else {
            return Ok(());
        };
        for entity in [&entities.subject, &entities.object] {
            self.0.execute(
                "INSERT INTO am_entities(id,repository_id,name,kind,data,created_at,memory_namespace) VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                params![entity.id, repository, entity.name, entity.kind, entity.data, approval.stamp, namespace],
            ).stored()?;
        }
        self.0.execute(
            "INSERT INTO am_entity_links(repository_id,claim_id,subject_id,object_id,memory_namespace) VALUES(?,?,?,?,?) ON CONFLICT(repository_id,claim_id) DO UPDATE SET subject_id=excluded.subject_id,object_id=excluded.object_id WHERE am_entity_links.memory_namespace IS NOT DISTINCT FROM excluded.memory_namespace",
            params![repository, approval.claim_id, entities.subject.id, entities.object.id, namespace],
        ).stored()?;
        Ok(())
    }

    fn entity_links(
        &self,
        repository: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<EntityLink>> {
        collect(
            self.0,
            "SELECT claim_id,subject_id,object_id FROM am_entity_links WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
            params![repository, namespace],
            |row| {
                Ok(EntityLink {
                    claim_id: row.get(0)?,
                    subject_id: row.get(1)?,
                    object_id: row.get(2)?,
                })
            },
        )
    }

    fn reviewed_links(&self, repository: &str) -> StoreResult<Vec<ReviewedLink>> {
        collect(
            self.0,
            "SELECT l.claim_id,l.subject_id,l.object_id,c.memory_id FROM am_entity_links l JOIN am_claims c ON c.id=l.claim_id AND c.repository_id=l.repository_id WHERE l.repository_id=? ORDER BY l.claim_id,l.subject_id,l.object_id",
            params![repository],
            |row| {
                Ok(ReviewedLink {
                    claim_id: row.get(0)?,
                    subject_id: row.get(1)?,
                    object_id: row.get(2)?,
                    memory_id: row.get(3)?,
                })
            },
        )
    }

    fn entities(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<Entity>> {
        collect(
            self.0,
            "SELECT id,name,kind,data FROM am_entities WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
            params![repository, namespace],
            entity,
        )
    }

    fn entities_by_ids(
        &self,
        repository: &str,
        namespace: Option<&str>,
        ids: &[&str],
    ) -> StoreResult<Vec<Entity>> {
        let sqlite = self.0.engine() == crate::db::Engine::Sqlite;
        let sql = if sqlite {
            "SELECT id,name,kind,data FROM am_entities WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? AND id IN (SELECT value FROM json_each(?))"
        } else {
            "SELECT id,name,kind,data FROM am_entities WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? AND id = ANY(CAST(?::text AS text[]))"
        };
        let mut found = Vec::new();
        for chunk in ids.chunks(256) {
            let arg = if sqlite {
                serde_json::json!(chunk).to_string()
            } else {
                crate::db::text_array(chunk)
            };
            found.extend(collect(
                self.0,
                sql,
                params![repository, namespace, arg],
                entity,
            )?);
        }
        Ok(found)
    }
}

pub fn retire_memory_claims(
    db: &Connection,
    repository: &str,
    memory_id: &str,
    namespace: Option<&str>,
    stamp: &str,
) -> crate::db::Result<()> {
    db.execute(
        "UPDATE am_claims SET state='retired',updated_at=? WHERE repository_id=? AND memory_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
        params![stamp, repository, memory_id, namespace],
    )?;
    Ok(())
}

pub fn purge_retired_memory_derivations(
    db: &Connection,
    repository: &str,
    namespace: Option<&str>,
    shared: bool,
) -> crate::db::Result<()> {
    if shared {
        crate::job_admin::purge_shared_derivations(db, repository, namespace)?;
    } else {
        crate::job_admin::purge_namespace_derivations(db, repository, namespace)?;
    }
    crate::lifecycle::enqueue_projection_cleanup(
        db,
        repository,
        "source_or_permission_state_changed",
    )
}
