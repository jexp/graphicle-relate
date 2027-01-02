//! The statements of the cross-project import link pass: the stored export
//! indexes and surfaces, the live edges and unresolved imports, and the
//! workspace's projects as the pass reads them.

use crate::connectors::{one, rows};
use crate::cross_repo::{edge_row, unresolved_row};
use crate::db::{Connection, Result, params};
use crate::dependencies::now;
use graphicle_store::cross_repo::{
    EdgeRow, EdgeWrite, EpisodePackages, UnresolvedRow, UnresolvedWrite,
};
use serde_json::Value;

fn string(row: &Value, key: &str) -> String {
    row[key].as_str().unwrap_or_default().to_string()
}

/// What a project's stored link state says it last read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkState {
    pub mentions: String,
    pub inputs: Option<String>,
    pub edges: Option<u64>,
    pub unresolved: Option<u64>,
}

/// The live unresolved imports of one project that agree in what they were
/// written for and in what they name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedGroup {
    pub source_episode: String,
    pub exporter_episodes: String,
    pub package: String,
    pub candidates: String,
    pub imports: u64,
}

/// `(id, name)` of the workspace's projects, in creation order.
pub fn project_names(db: &Connection, workspace: &str) -> Result<Vec<(String, String)>> {
    Ok(rows(
        db,
        "SELECT id,name FROM repo_projects WHERE workspace_id=? ORDER BY created_at,id",
        [workspace],
    )?
    .iter()
    .map(|row| (string(row, "id"), string(row, "name")))
    .collect())
}

/// The id of the workspace's first project in creation order.
pub fn first_project(db: &Connection, workspace: &str) -> Result<Option<String>> {
    Ok(one(
        db,
        "SELECT id FROM repo_projects WHERE workspace_id=? ORDER BY created_at,id LIMIT 1",
        [workspace],
    )?
    .map(|row| string(&row, "id")))
}

pub fn project_name(db: &Connection, repository: &str) -> Result<Option<String>> {
    Ok(one(
        db,
        "SELECT name FROM repo_projects WHERE id=?",
        [repository],
    )?
    .map(|row| string(&row, "name")))
}

/// Per project of the workspace: `(id, sync generation, latest recorded
/// episode sequence, when its folder was last recorded)`.
pub fn project_marks(db: &Connection, workspace: &str) -> Result<Vec<(String, i64, i64, String)>> {
    Ok(rows(
        db,
        "SELECT r.id,r.generation,(SELECT coalesce(max(e.sequence),0) FROM gf_episodes e WHERE e.repository_id=r.id) AS sequence,\
         (SELECT max(f.updated_at) FROM repo_folders f WHERE f.repository_id=r.id) AS folder \
         FROM repo_projects r WHERE r.workspace_id=?",
        [workspace],
    )?
    .iter()
    .map(|row| {
        (
            string(row, "id"),
            row["generation"].as_i64().unwrap_or(0),
            row["sequence"].as_i64().unwrap_or(0),
            string(row, "folder"),
        )
    })
    .collect())
}

pub fn has_files(db: &Connection, repository: &str) -> Result<bool> {
    Ok(one(
        db,
        "SELECT 1 AS yes FROM repo_heads WHERE repository_id=? LIMIT 1",
        [repository],
    )?
    .is_some())
}

pub fn stored_index_text(
    db: &Connection,
    repository: &str,
    episode: &str,
    format: &str,
) -> Result<Option<String>> {
    Ok(one(
        db,
        "SELECT export_index FROM gf_cross_link_state WHERE repository_id=? AND episode=? AND format=?",
        params![repository, episode, format],
    )?
    .map(|row| string(&row, "export_index")))
}

pub fn stored_surface_text(
    db: &Connection,
    repository: &str,
    episode: &str,
    format: &str,
) -> Result<Option<String>> {
    Ok(one(
        db,
        "SELECT surface FROM gf_cross_link_state WHERE repository_id=? AND episode=? AND format=?",
        params![repository, episode, format],
    )?
    .map(|row| string(&row, "surface")))
}

/// Store a project's export index and surface; what its own imports were
/// last linked against is dropped with the old episode's row.
pub fn store_index(
    db: &Connection,
    workspace: &str,
    repository: &str,
    episode: &str,
    format: &str,
    index: &str,
    surface: &str,
) -> Result<()> {
    db.execute(
        "INSERT INTO gf_cross_link_state(repository_id,workspace_id,episode,format,export_index,surface,created_at) \
         VALUES(?,?,?,?,?,?,?) ON CONFLICT(repository_id) DO UPDATE SET workspace_id=excluded.workspace_id,\
         episode=excluded.episode,format=excluded.format,export_index=excluded.export_index,\
         surface=excluded.surface,mentions=NULL,created_at=excluded.created_at",
        params![repository, workspace, episode, format, index, surface, now()],
    )?;
    Ok(())
}

pub fn set_surface(
    db: &Connection,
    repository: &str,
    episode: &str,
    format: &str,
    surface: &str,
) -> Result<()> {
    db.execute(
        "UPDATE gf_cross_link_state SET surface=? WHERE repository_id=? AND episode=? AND format=?",
        params![surface, repository, episode, format],
    )?;
    Ok(())
}

pub fn stored_state(
    db: &Connection,
    repository: &str,
    episode: &str,
    format: &str,
) -> Result<Option<LinkState>> {
    Ok(one(
        db,
        "SELECT mentions,inputs,edges,unresolved FROM gf_cross_link_state WHERE repository_id=? AND episode=? AND format=?",
        params![repository, episode, format],
    )?
    .map(|row| LinkState {
        mentions: string(&row, "mentions"),
        inputs: row["inputs"].as_str().map(str::to_string),
        edges: row["edges"].as_u64(),
        unresolved: row["unresolved"].as_u64(),
    }))
}

/// How many projects of the workspace have a stored link state.
pub fn stored_states(db: &Connection, workspace: &str) -> Result<u64> {
    Ok(one(
        db,
        "SELECT count(*) AS stored FROM gf_cross_link_state WHERE workspace_id=?",
        [workspace],
    )?
    .and_then(|row| row["stored"].as_u64())
    .unwrap_or(0))
}

/// The open edges and unresolved imports of `repository` as importer.
pub fn open_links(db: &Connection, repository: &str) -> Result<(Vec<EdgeRow>, Vec<UnresolvedRow>)> {
    let edges = rows(
        db,
        "SELECT * FROM gf_cross_edges WHERE source_repository_id=? AND valid_to_episode IS NULL ORDER BY id",
        [repository],
    )?
    .iter()
    .map(edge_row)
    .collect();
    let unresolved = rows(
        db,
        "SELECT * FROM gf_cross_unresolved WHERE source_repository_id=? AND valid_to_episode IS NULL ORDER BY id",
        [repository],
    )?
    .iter()
    .map(unresolved_row)
    .collect();
    Ok((edges, unresolved))
}

/// The live edges of `source` grouped by `(target, source episode, target
/// episode)`, each with its number of edges.
pub fn live_edge_groups(
    db: &Connection,
    source: &str,
) -> Result<Vec<(String, String, String, u64)>> {
    Ok(rows(
        db,
        "SELECT target_repository_id,source_episode,target_episode,count(*) AS edges FROM gf_cross_edges \
         WHERE source_repository_id=? AND valid_to_episode IS NULL \
         GROUP BY target_repository_id,source_episode,target_episode \
         ORDER BY target_repository_id,source_episode,target_episode",
        [source],
    )?
    .iter()
    .map(|row| {
        (
            string(row, "target_repository_id"),
            string(row, "source_episode"),
            string(row, "target_episode"),
            row["edges"].as_u64().unwrap_or(0),
        )
    })
    .collect())
}

/// The compared columns of the live edges from `source` into `target`.
pub fn live_edge_rows(db: &Connection, source: &str, target: &str) -> Result<Vec<Value>> {
    rows(
        db,
        "SELECT source_node_id,source_stable_id,target_node_id,target_stable_id,relation,confidence,derivation,\
         module_path,symbol,line,version_constraint,exporter_version,version_status FROM gf_cross_edges \
         WHERE source_repository_id=? AND target_repository_id=? AND valid_to_episode IS NULL",
        params![source, target],
    )
}

/// The compared columns of the live unresolved imports of `source`.
pub fn live_unresolved_rows(db: &Connection, source: &str) -> Result<Vec<Value>> {
    rows(
        db,
        "SELECT source_node_id,source_stable_id,relpath,line,module_path,symbol,package,reason,candidates,\
         version_constraint,exporter_version FROM gf_cross_unresolved \
         WHERE source_repository_id=? AND valid_to_episode IS NULL",
        [source],
    )
}

pub fn live_unresolved_groups(db: &Connection, source: &str) -> Result<Vec<UnresolvedGroup>> {
    Ok(rows(
        db,
        "SELECT source_episode,exporter_episodes,package,candidates,count(*) AS imports FROM gf_cross_unresolved \
         WHERE source_repository_id=? AND valid_to_episode IS NULL \
         GROUP BY source_episode,exporter_episodes,package,candidates",
        [source],
    )?
    .iter()
    .map(|row| UnresolvedGroup {
        source_episode: string(row, "source_episode"),
        exporter_episodes: string(row, "exporter_episodes"),
        package: string(row, "package"),
        candidates: string(row, "candidates"),
        imports: row["imports"].as_u64().unwrap_or(0),
    })
    .collect())
}

/// The distinct `(source episode, exporter episodes)` the live unresolved
/// imports of `source` were written for.
pub fn unresolved_stamps(db: &Connection, source: &str) -> Result<Vec<(String, String)>> {
    Ok(rows(
        db,
        "SELECT DISTINCT source_episode,exporter_episodes FROM gf_cross_unresolved WHERE source_repository_id=? AND valid_to_episode IS NULL",
        [source],
    )?
    .iter()
    .map(|row| (string(row, "source_episode"), string(row, "exporter_episodes")))
    .collect())
}

pub fn record_packages(db: &Connection, workspace: &str, set: &EpisodePackages) -> Result<()> {
    for package in &set.packages {
        db.execute(
            "INSERT INTO gf_cross_packages(workspace_id,repository_id,episode,ecosystem,name,version,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(repository_id,episode,ecosystem,name) DO UPDATE SET workspace_id=excluded.workspace_id,version=excluded.version,created_at=excluded.created_at",
            params![
                workspace,
                set.repository,
                set.episode,
                package.ecosystem,
                package.name,
                package.version,
                now()
            ],
        )?;
    }
    Ok(())
}

/// Close the live edges from `importer` into `exporter` written for
/// `source_episode`, at `to_episode` of `to_repository`; the number closed.
pub fn close_pair_edges(
    db: &Connection,
    importer: &str,
    exporter: &str,
    source_episode: &str,
    to_repository: &str,
    to_episode: &str,
) -> Result<usize> {
    db.execute(
        "UPDATE gf_cross_edges SET valid_to_episode=?,valid_to_repository_id=? \
         WHERE source_repository_id=? AND target_repository_id=? AND source_episode=? AND valid_to_episode IS NULL",
        params![to_episode, to_repository, importer, exporter, source_episode],
    )
}

/// Insert the edges from `importer` at `importer_episode` into `exporter` at
/// `exporter_episode`, in multi-row statements.
#[allow(clippy::too_many_arguments)]
pub fn insert_edges(
    db: &Connection,
    workspace: &str,
    importer: &str,
    importer_episode: &str,
    exporter: &str,
    exporter_episode: &str,
    edges: &[EdgeWrite],
    stamp: &str,
) -> Result<()> {
    let mut insert = db.batch(
        "INSERT INTO gf_cross_edges(workspace_id,source_repository_id,source_episode,source_node_id,source_stable_id,\
         target_repository_id,target_episode,target_node_id,target_stable_id,relation,confidence,derivation,\
         module_path,symbol,line,version_constraint,exporter_version,version_status,created_at) VALUES",
        19,
        "",
    );
    for edge in edges {
        insert.push(params![
            workspace,
            importer,
            importer_episode,
            edge.source_node_id,
            edge.source_stable_id,
            exporter,
            exporter_episode,
            edge.target_node_id,
            edge.target_stable_id,
            edge.relation,
            edge.confidence,
            edge.derivation,
            edge.module_path,
            edge.symbol,
            edge.line,
            edge.version_constraint,
            edge.exporter_version,
            edge.version_status,
            stamp
        ])?;
    }
    insert.flush()
}

/// Close the live unresolved imports of `source` at `episode` and write
/// `unresolved` in their place, in multi-row statements.
pub fn replace_unresolved_rows(
    db: &Connection,
    workspace: &str,
    source: &str,
    episode: &str,
    unresolved: &[UnresolvedWrite],
    exporter_episodes: &str,
    stamp: &str,
) -> Result<()> {
    db.execute(
        "UPDATE gf_cross_unresolved SET valid_to_episode=?,valid_to_repository_id=? \
         WHERE source_repository_id=? AND valid_to_episode IS NULL",
        params![episode, source, source],
    )?;
    let mut insert = db.batch(
        "INSERT INTO gf_cross_unresolved(workspace_id,source_repository_id,source_episode,source_node_id,source_stable_id,\
         relpath,line,module_path,symbol,package,reason,candidates,exporter_episodes,version_constraint,exporter_version,created_at) VALUES",
        16,
        "",
    );
    for import in unresolved {
        insert.push(params![
            workspace,
            source,
            episode,
            import.source_node_id,
            import.source_stable_id,
            import.relpath,
            import.line,
            import.module_path,
            import.symbol,
            import.package,
            import.reason,
            serde_json::to_string(&import.candidates).unwrap_or_default(),
            exporter_episodes,
            import.version_constraint,
            import.exporter_version,
            stamp
        ])?;
    }
    insert.flush()
}

/// What a link of `repository` at `episode` read and wrote, for the next
/// pass to compare. It updates a stored row only.
pub fn record_inputs(
    db: &Connection,
    repository: &str,
    episode: &str,
    format: &str,
    inputs: &str,
    mentions: &str,
) -> Result<()> {
    db.execute(
        "UPDATE gf_cross_link_state SET inputs=?1,mentions=?2,\
         edges=(SELECT count(*) FROM gf_cross_edges WHERE source_repository_id=?3 AND valid_to_episode IS NULL),\
         unresolved=(SELECT count(*) FROM gf_cross_unresolved WHERE source_repository_id=?3 AND valid_to_episode IS NULL) \
         WHERE repository_id=?3 AND episode=?4 AND format=?5",
        params![inputs, mentions, repository, episode, format],
    )?;
    Ok(())
}

/// Close the live rows of a skipped copy at its episode and forget what its
/// last link read.
pub fn close_copy_links(db: &Connection, repository: &str, episode: &str) -> Result<()> {
    db.execute(
        "UPDATE gf_cross_edges SET valid_to_episode=?1,valid_to_repository_id=?2 \
         WHERE (source_repository_id=?2 OR target_repository_id=?2) AND valid_to_episode IS NULL",
        params![episode, repository],
    )?;
    db.execute(
        "UPDATE gf_cross_unresolved SET valid_to_episode=?1,valid_to_repository_id=?2 \
         WHERE source_repository_id=?2 AND valid_to_episode IS NULL",
        params![episode, repository],
    )?;
    db.execute(
        "UPDATE gf_cross_link_state SET inputs=NULL WHERE repository_id=?",
        [repository],
    )?;
    Ok(())
}

/// The distinct `(importer, exporter)` pairs with a live edge.
pub fn live_link_pairs(db: &Connection) -> Result<Vec<(String, String)>> {
    Ok(rows(
        db,
        "SELECT DISTINCT source_repository_id AS a,target_repository_id AS b FROM gf_cross_edges WHERE valid_to_episode IS NULL",
        [],
    )?
    .iter()
    .map(|row| (string(row, "a"), string(row, "b")))
    .collect())
}

/// Whether `repository` has a live link edge in either direction or live
/// unresolved imports.
pub fn has_live_links(db: &Connection, repository: &str) -> Result<bool> {
    Ok(one(
        db,
        "SELECT 1 AS yes FROM gf_cross_edges WHERE (source_repository_id=?1 OR target_repository_id=?1) AND valid_to_episode IS NULL \
         UNION ALL SELECT 1 AS yes FROM gf_cross_unresolved WHERE source_repository_id=?1 AND valid_to_episode IS NULL LIMIT 1",
        [repository],
    )?
    .is_some())
}

/// The `(workspace, ecosystem, name, version)` packages recorded for one
/// repository episode.
pub fn recorded_packages(
    db: &Connection,
    repository: &str,
    episode: &str,
) -> Result<Vec<(String, String, String, Option<String>)>> {
    Ok(rows(
        db,
        "SELECT workspace_id,ecosystem,name,version FROM gf_cross_packages WHERE repository_id=? AND episode=?",
        params![repository, episode],
    )?
    .iter()
    .map(|row| {
        (
            string(row, "workspace_id"),
            string(row, "ecosystem"),
            string(row, "name"),
            row["version"].as_str().map(str::to_string),
        )
    })
    .collect())
}
