use crate::db::{Connection, OptionalExtension, params};
use crate::dependencies::store_error as failed;
use graphicle_store::StoreResult;
use graphicle_store::project::{
    FolderMatch, FolderRecord, FolderVia, ProjectDirectory, ProjectName,
};
use serde_json::Value;
use std::collections::BTreeMap;

pub fn projects_by_update(db: &Connection, workspace: &str) -> crate::db::Result<Vec<Value>> {
    crate::connectors::rows(
        db,
        "SELECT id,project_key,name,snapshot,generation,created_at,updated_at FROM repo_projects WHERE workspace_id=? ORDER BY updated_at DESC",
        [workspace],
    )
}

pub fn projects_by_creation(db: &Connection, workspace: &str) -> crate::db::Result<Vec<Value>> {
    crate::connectors::rows(
        db,
        "SELECT id,name,snapshot,created_at,updated_at FROM repo_projects WHERE workspace_id=? ORDER BY created_at,id",
        [workspace],
    )
}

pub fn backup_holds_projects(backup: &rusqlite::Connection) -> crate::db::Result<bool> {
    Ok(backup.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='repo_projects')",
        [],
        |r| r.get(0),
    )?)
}

impl ProjectDirectory for Connection {
    fn project_at_folder(
        &self,
        workspace: &str,
        folder_key: &str,
        synced: bool,
    ) -> StoreResult<Option<FolderMatch>> {
        let filter = if synced { " AND r.snapshot<>''" } else { "" };
        for (sql, via) in [
            (
                format!(
                    "SELECT r.id FROM repo_folders f JOIN repo_projects r ON r.id=f.repository_id \
                     WHERE f.workspace_id=?1 AND f.folder_key=?2{filter}"
                ),
                FolderVia::Alias,
            ),
            (
                format!(
                    "SELECT r.id FROM repo_projects r WHERE r.workspace_id=?1 AND r.project_key=?2{filter}"
                ),
                FolderVia::Key,
            ),
        ] {
            let found: Option<String> = self
                .query_row(&sql, params![workspace, folder_key], |r| r.get(0))
                .optional()
                .map_err(failed)?;
            if let Some(project) = found {
                return Ok(Some(FolderMatch { project, via }));
            }
        }
        Ok(None)
    }

    fn project_named(&self, workspace: &str, value: &str) -> StoreResult<Option<String>> {
        for sql in [
            "SELECT id FROM repo_projects WHERE workspace_id=? AND id=?",
            "SELECT id FROM repo_projects WHERE workspace_id=? AND project_key=?",
            "SELECT repository_id FROM repo_folders WHERE workspace_id=? AND folder_key=?",
        ] {
            let found: Option<String> = self
                .query_row(sql, params![workspace, value], |r| r.get(0))
                .optional()
                .map_err(failed)?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    fn project_by_key(&self, workspace: &str, key: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT id FROM repo_projects WHERE workspace_id=? AND project_key=?",
            params![workspace, key],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn folder_project(&self, workspace: &str, folder_key: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT repository_id FROM repo_folders WHERE workspace_id=? AND folder_key=?",
            params![workspace, folder_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn projects(&self, workspace: &str) -> StoreResult<Vec<ProjectName>> {
        let mut statement = self
            .prepare("SELECT id,name FROM repo_projects WHERE workspace_id=? ORDER BY name,id")
            .map_err(failed)?;
        statement
            .query_map([workspace], |r| {
                Ok(ProjectName {
                    id: r.get(0)?,
                    name: r.get(1)?,
                })
            })
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)
    }

    fn project_ids(&self, workspace: &str) -> StoreResult<Vec<String>> {
        let mut statement = self
            .prepare("SELECT id FROM repo_projects WHERE workspace_id=? ORDER BY created_at,id")
            .map_err(failed)?;
        statement
            .query_map([workspace], |r| r.get(0))
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)
    }

    fn project_name(&self, project: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT name FROM repo_projects WHERE id=?",
            [project],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn project_workspace(&self, project: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT workspace_id FROM repo_projects WHERE id=?",
            [project],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn project_snapshot(&self, project: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT snapshot FROM repo_projects WHERE id=?",
            [project],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn create_project(
        &self,
        id: &str,
        workspace: &str,
        key: &str,
        name: &str,
        stamp: &str,
    ) -> StoreResult<()> {
        self.execute(
            "INSERT INTO repo_projects(id,workspace_id,project_key,name,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            params![id, workspace, key, name, stamp, stamp],
        )
        .map(|_| ())
        .map_err(failed)
    }

    fn record_folder(
        &self,
        workspace: &str,
        repository: &str,
        folder_key: &str,
        path: &str,
        stamp: &str,
    ) -> StoreResult<()> {
        self.execute(
            "INSERT INTO repo_folders(workspace_id,folder_key,repository_id,path,created_at,updated_at) VALUES(?,?,?,?,?,?) \
             ON CONFLICT(workspace_id,folder_key) DO UPDATE SET repository_id=excluded.repository_id,path=excluded.path,updated_at=excluded.updated_at",
            params![workspace, folder_key, repository, path, stamp, stamp],
        )
        .map(|_| ())
        .map_err(failed)
    }

    fn folder_baseline(
        &self,
        workspace: &str,
        repository: &str,
        folder_key: Option<&str>,
    ) -> StoreResult<Option<FolderRecord>> {
        let read = |r: &crate::db::Row| {
            Ok(FolderRecord {
                path: r.get(0)?,
                updated_at: r.get(1)?,
                freshness: r.get(2)?,
            })
        };
        match folder_key {
            Some(key) => self.query_row(
                "SELECT path,updated_at,freshness FROM repo_folders WHERE workspace_id=? AND folder_key=? AND repository_id=? AND path IS NOT NULL",
                params![workspace, key, repository],
                read,
            ),
            None => self.query_row(
                "SELECT path,updated_at,freshness FROM repo_folders WHERE repository_id=? AND path IS NOT NULL ORDER BY updated_at DESC,path LIMIT 1",
                [repository],
                read,
            ),
        }
        .optional()
        .map_err(failed)
    }

    fn current_folders(&self, repositories: &[String]) -> StoreResult<BTreeMap<String, String>> {
        let mut statement = self
            .prepare_cached(
                "SELECT path FROM repo_folders WHERE repository_id=? AND path IS NOT NULL ORDER BY updated_at DESC,path LIMIT 1",
            )
            .map_err(failed)?;
        let mut found = BTreeMap::new();
        for repository in repositories {
            let path: Option<String> = statement
                .query_row([repository.as_str()], |r| r.get(0))
                .optional()
                .map_err(failed)?;
            if let Some(path) = path {
                found.insert(repository.clone(), path);
            }
        }
        Ok(found)
    }

    fn folder_freshness(&self, workspace: &str, folder_key: &str) -> StoreResult<Option<String>> {
        let record: Option<Option<String>> = self
            .query_row(
                "SELECT freshness FROM repo_folders WHERE workspace_id=? AND folder_key=?",
                params![workspace, folder_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(failed)?;
        Ok(record.flatten())
    }

    fn set_folder_freshness(
        &self,
        workspace: &str,
        folder_key: &str,
        record: &str,
    ) -> StoreResult<()> {
        self.execute(
            "UPDATE repo_folders SET freshness=? WHERE workspace_id=? AND folder_key=?",
            params![record, workspace, folder_key],
        )
        .map(|_| ())
        .map_err(failed)
    }

    fn has_role(&self, repository: &str, role: &str) -> StoreResult<bool> {
        let found: Option<i64> = self
            .query_row(
                "SELECT 1 FROM repo_project_roles WHERE repository_id=? AND role=?",
                params![repository, role],
                |r| r.get(0),
            )
            .optional()
            .map_err(failed)?;
        Ok(found.is_some())
    }

    fn scratch_of(&self, repository: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT project_id FROM repo_pr_scratch WHERE repository_id=?",
            [repository],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn scratch_projects(&self, project: &str) -> StoreResult<Vec<String>> {
        let mut statement = self
            .prepare(
                "SELECT repository_id FROM repo_pr_scratch WHERE project_id=? ORDER BY repository_id",
            )
            .map_err(failed)?;
        statement
            .query_map([project], |r| r.get(0))
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)
    }

    fn link_scratch(
        &self,
        repository: &str,
        project: &str,
        role: &str,
        stamp: &str,
    ) -> StoreResult<()> {
        self.execute(
            "INSERT INTO repo_project_roles(repository_id,role,created_at) VALUES(?,?,?) ON CONFLICT DO NOTHING",
            params![repository, role, stamp],
        )
        .map_err(failed)?;
        self.execute(
            "INSERT INTO repo_pr_scratch(repository_id,project_id,created_at) VALUES(?,?,?) ON CONFLICT DO NOTHING",
            params![repository, project, stamp],
        )
        .map(|_| ())
        .map_err(failed)
    }
}
