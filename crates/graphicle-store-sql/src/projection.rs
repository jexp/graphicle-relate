use crate::db::{Connection, Engine, params};
use graphicle_store::projection::{ProjectionGuard, ProjectionStore};
use graphicle_store::{Bytes, Scope, StoreError, StoreResult};
use std::collections::BTreeMap;

pub(crate) fn fail(error: crate::db::Error) -> StoreError {
    StoreError::Invalid(format!("Storage operation failed: {error}"))
}

pub(crate) fn table_exists(db: &Connection, name: &str) -> crate::db::Result<bool> {
    if db.engine() == Engine::Sqlite {
        return db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name=?)",
            [name],
            |r| r.get(0),
        );
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?)",
        [name],
        |r| r.get(0),
    )
}

pub(crate) fn column_exists(db: &Connection, table: &str, column: &str) -> crate::db::Result<bool> {
    if db.engine() == Engine::Sqlite {
        return db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)",
            params![table, column],
            |r| r.get(0),
        );
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?)",
        params![table, column],
        |r| r.get(0),
    )
}

fn ensure_owner_column(db: &Connection, table: &str) -> crate::db::Result<()> {
    if column_exists(db, table, "owner")? {
        return Ok(());
    }
    let guard = if db.engine() == Engine::Sqlite {
        ""
    } else {
        "IF NOT EXISTS "
    };
    db.execute_batch(&format!(
        "ALTER TABLE {table} ADD COLUMN {guard}owner TEXT NOT NULL DEFAULT ''"
    ))
}

fn install_sqlite_triggers(db: &Connection) -> crate::db::Result<()> {
    for table in ["gf_nodes", "gf_edges"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS {table}_group_insert AFTER INSERT ON {table} BEGIN
                 INSERT INTO gf_projection_groups(repository_id,owner,digest) VALUES(NEW.repository_id,NEW.owner,NULL)
                   ON CONFLICT(repository_id,owner) DO UPDATE SET digest=NULL WHERE digest IS NOT NULL;
             END;
             CREATE TRIGGER IF NOT EXISTS {table}_group_update AFTER UPDATE ON {table} BEGIN
                 UPDATE gf_projection_groups SET digest=NULL WHERE repository_id=OLD.repository_id AND owner=OLD.owner AND digest IS NOT NULL;
                 INSERT INTO gf_projection_groups(repository_id,owner,digest) VALUES(NEW.repository_id,NEW.owner,NULL)
                   ON CONFLICT(repository_id,owner) DO UPDATE SET digest=NULL WHERE digest IS NOT NULL;
             END;
             CREATE TRIGGER IF NOT EXISTS {table}_group_delete AFTER DELETE ON {table} BEGIN
                 UPDATE gf_projection_groups SET digest=NULL WHERE repository_id=OLD.repository_id AND owner=OLD.owner AND digest IS NOT NULL;
             END;"))?;
    }
    Ok(())
}

fn install_triggers(db: &Connection) -> crate::db::Result<()> {
    if db.engine() == Engine::Sqlite {
        return install_sqlite_triggers(db);
    }
    db.execute_batch(
        "CREATE OR REPLACE FUNCTION graphicle_group_dirty() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF coalesce(current_setting('graphicle.projecting', true), '') = 'on' THEN
             RETURN NULL;
           END IF;
           IF TG_OP IN ('UPDATE', 'DELETE') THEN
             UPDATE gf_projection_groups SET digest = NULL
              WHERE repository_id = OLD.repository_id AND owner = OLD.owner AND digest IS NOT NULL;
           END IF;
           IF TG_OP IN ('INSERT', 'UPDATE') THEN
             INSERT INTO gf_projection_groups(repository_id, owner, digest) VALUES (NEW.repository_id, NEW.owner, NULL)
               ON CONFLICT (repository_id, owner) DO UPDATE SET digest = NULL
               WHERE gf_projection_groups.digest IS NOT NULL;
           END IF;
           RETURN NULL;
         END $$",
    )?;
    for table in ["gf_nodes", "gf_edges"] {
        db.execute_batch(&format!(
            "CREATE OR REPLACE TRIGGER {table}_group AFTER INSERT OR UPDATE OR DELETE ON {table}
               FOR EACH ROW EXECUTE FUNCTION graphicle_group_dirty()"
        ))?;
    }
    Ok(())
}

fn migrate_groups(db: &Connection) -> crate::db::Result<()> {
    let transaction = db.unchecked_transaction()?;
    let db = &*transaction;
    let existed = table_exists(db, "gf_projection_groups")?;
    for table in ["gf_nodes", "gf_edges"] {
        ensure_owner_column(db, table)?;
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS gf_projection_groups (
            repository_id TEXT NOT NULL REFERENCES repo_projects(id) ON DELETE CASCADE,
            owner TEXT NOT NULL, digest BLOB,
            PRIMARY KEY(repository_id,owner));
         CREATE INDEX IF NOT EXISTS gf_nodes_owner ON gf_nodes(repository_id,owner) WHERE valid_to_episode IS NULL;
         CREATE INDEX IF NOT EXISTS gf_edges_owner ON gf_edges(repository_id,owner) WHERE valid_to_episode IS NULL;"
    )?;
    if !existed {
        for table in ["gf_nodes", "gf_edges"] {
            db.execute_batch(&format!(
                "UPDATE {table} SET owner=CASE
                   WHEN json_type(attributes,'$.relpath')='text' THEN json_extract(attributes,'$.relpath')
                   WHEN json_type(attributes,'$.source_file')='text' THEN json_extract(attributes,'$.source_file')
                   ELSE '' END;
                 INSERT INTO gf_projection_groups(repository_id,owner)
                   SELECT DISTINCT repository_id,owner FROM {table} WHERE valid_to_episode IS NULL ON CONFLICT DO NOTHING;"))?;
        }
    }
    install_triggers(db)?;
    transaction.commit()
}

struct Guard<'a> {
    db: &'a Connection,
    committed: bool,
}

impl<'a> Guard<'a> {
    fn begin(db: &'a Connection) -> crate::db::Result<Self> {
        db.execute_batch("SAVEPOINT graphicle_graph_projection")?;
        let guard = Self {
            db,
            committed: false,
        };
        if db.engine() == Engine::Sqlite {
            for table in ["gf_nodes", "gf_edges"] {
                for action in ["insert", "update", "delete"] {
                    db.execute_batch(&format!("DROP TRIGGER IF EXISTS {table}_group_{action}"))?;
                }
            }
        } else {
            db.execute_batch("SET LOCAL graphicle.projecting = 'on'")?;
        }
        Ok(guard)
    }
}

impl ProjectionGuard for Guard<'_> {
    fn commit(mut self: Box<Self>) -> StoreResult<()> {
        if self.db.engine() == Engine::Sqlite {
            install_sqlite_triggers(self.db).map_err(fail)?;
            self.db
                .execute_batch("RELEASE graphicle_graph_projection")
                .map_err(fail)?;
        } else {
            self.db
                .execute_batch(
                    "SET LOCAL graphicle.projecting = 'off'; RELEASE graphicle_graph_projection",
                )
                .map_err(fail)?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if !self.committed && !self.db.is_autocommit() {
            let _ = self.db.execute_batch(
                "ROLLBACK TO graphicle_graph_projection; RELEASE graphicle_graph_projection",
            );
        }
    }
}

impl ProjectionStore for Connection {
    fn migrate_groups(&self) -> StoreResult<()> {
        migrate_groups(self).map_err(fail)
    }

    fn begin_projection(&self, _scope: &Scope) -> StoreResult<Box<dyn ProjectionGuard + '_>> {
        Ok(Box::new(Guard::begin(self).map_err(fail)?))
    }

    fn group_digests(
        &self,
        _scope: &Scope,
        repository: &str,
    ) -> StoreResult<BTreeMap<String, Option<Bytes>>> {
        let mut query = self
            .prepare_cached("SELECT owner,digest FROM gf_projection_groups WHERE repository_id=?")
            .map_err(fail)?;
        query
            .query_map([repository], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?.map(Bytes),
                ))
            })
            .map_err(fail)?
            .collect::<Result<_, _>>()
            .map_err(fail)
    }

    fn publish_group_digests(
        &self,
        _scope: &Scope,
        repository: &str,
        groups: &BTreeMap<String, Option<Bytes>>,
    ) -> StoreResult<()> {
        let mut update = self
            .prepare_cached(
                "INSERT INTO gf_projection_groups(repository_id,owner,digest) VALUES(?,?,?)
                ON CONFLICT(repository_id,owner) DO UPDATE SET digest=excluded.digest",
            )
            .map_err(fail)?;
        let mut delete = self
            .prepare_cached("DELETE FROM gf_projection_groups WHERE repository_id=? AND owner=?")
            .map_err(fail)?;
        for (owner, digest) in groups {
            match digest {
                Some(digest) => update
                    .execute(params![repository, owner, digest.0.as_slice()])
                    .map_err(fail)?,
                None => delete.execute(params![repository, owner]).map_err(fail)?,
            };
        }
        Ok(())
    }
}
