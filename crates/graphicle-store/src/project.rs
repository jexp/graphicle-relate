//! Projects, the folders registered as their aliases, and the PR scratch
//! links between projects.

use crate::StoreResult;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How a folder reached its project.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FolderVia {
    Alias,
    Key,
}

/// The project registered for a folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderMatch {
    pub project: String,
    pub via: FolderVia,
}

/// What a project's last recorded folder holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRecord {
    pub path: String,
    pub updated_at: String,
    pub freshness: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectName {
    pub id: String,
    pub name: String,
}

pub trait ProjectDirectory {
    /// The project registered for exactly `folder_key`: its recorded alias
    /// first, then a project keyed by the folder; with `synced`, only a
    /// project that holds a snapshot.
    fn project_at_folder(
        &self,
        workspace: &str,
        folder_key: &str,
        synced: bool,
    ) -> StoreResult<Option<FolderMatch>>;
    /// The project a project id, a project key or a recorded folder key names, in that order.
    fn project_named(&self, workspace: &str, value: &str) -> StoreResult<Option<String>>;
    fn project_by_key(&self, workspace: &str, key: &str) -> StoreResult<Option<String>>;
    /// The project a folder key is recorded for.
    fn folder_project(&self, workspace: &str, folder_key: &str) -> StoreResult<Option<String>>;
    /// The workspace's projects, ordered by name.
    fn projects(&self, workspace: &str) -> StoreResult<Vec<ProjectName>>;
    /// The workspace's project ids, oldest first.
    fn project_ids(&self, workspace: &str) -> StoreResult<Vec<String>>;
    fn project_name(&self, project: &str) -> StoreResult<Option<String>>;
    fn project_workspace(&self, project: &str) -> StoreResult<Option<String>>;
    fn project_snapshot(&self, project: &str) -> StoreResult<Option<String>>;
    fn create_project(
        &self,
        id: &str,
        workspace: &str,
        key: &str,
        name: &str,
        stamp: &str,
    ) -> StoreResult<()>;
    /// Record `path` as the folder `folder_key` of `repository`, moving an alias held by another project.
    fn record_folder(
        &self,
        workspace: &str,
        repository: &str,
        folder_key: &str,
        path: &str,
        stamp: &str,
    ) -> StoreResult<()>;
    /// The folder of `repository` named by `folder_key`, else its most recently recorded one.
    fn folder_baseline(
        &self,
        workspace: &str,
        repository: &str,
        folder_key: Option<&str>,
    ) -> StoreResult<Option<FolderRecord>>;
    /// The path each project was last synced from; a project without one is absent.
    fn current_folders(&self, repositories: &[String]) -> StoreResult<BTreeMap<String, String>>;
    fn folder_freshness(&self, workspace: &str, folder_key: &str) -> StoreResult<Option<String>>;
    fn set_folder_freshness(
        &self,
        workspace: &str,
        folder_key: &str,
        record: &str,
    ) -> StoreResult<()>;
    fn has_role(&self, repository: &str, role: &str) -> StoreResult<bool>;
    /// The folder project a PR scratch project is linked to.
    fn scratch_of(&self, repository: &str) -> StoreResult<Option<String>>;
    fn scratch_projects(&self, project: &str) -> StoreResult<Vec<String>>;
    /// Mark `repository` with `role` and link it to `project`; both idempotent.
    fn link_scratch(
        &self,
        repository: &str,
        project: &str,
        role: &str,
        stamp: &str,
    ) -> StoreResult<()>;
}
