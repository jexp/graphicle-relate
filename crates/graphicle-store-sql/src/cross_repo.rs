use crate::connectors::{one, rows};
use crate::db::{Connection, Engine, params};
use crate::dependencies::now;
use crate::projection::fail;
use graphicle_store::cross_repo::{
    AccessState, CrossRepoStore, EdgeRow, EdgeSide, EdgeWrite, EpisodePackages, ExportIndexRecord,
    ExporterLinks, ImporterLinks, PairOutcome, ProjectRef, ShadowedRepository, UnresolvedRow,
};
use graphicle_store::{Scope, StoreResult};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const PR_SCRATCH: &str = "pr_scratch";

fn text(row: &Value, key: &str) -> Option<String> {
    row[key].as_str().map(str::to_string)
}

fn string(row: &Value, key: &str) -> String {
    text(row, key).unwrap_or_default()
}

pub(crate) fn edge_row(row: &Value) -> EdgeRow {
    EdgeRow {
        id: row["id"].as_i64().unwrap_or_default(),
        workspace_id: string(row, "workspace_id"),
        source_repository_id: string(row, "source_repository_id"),
        source_episode: string(row, "source_episode"),
        source_node_id: string(row, "source_node_id"),
        source_stable_id: text(row, "source_stable_id"),
        target_repository_id: string(row, "target_repository_id"),
        target_episode: string(row, "target_episode"),
        target_node_id: string(row, "target_node_id"),
        target_stable_id: text(row, "target_stable_id"),
        relation: string(row, "relation"),
        confidence: string(row, "confidence"),
        derivation: string(row, "derivation"),
        module_path: text(row, "module_path"),
        symbol: text(row, "symbol"),
        line: row["line"].as_i64(),
        version_constraint: text(row, "version_constraint"),
        exporter_version: text(row, "exporter_version"),
        version_status: text(row, "version_status"),
        created_at: string(row, "created_at"),
        valid_to_episode: text(row, "valid_to_episode"),
        valid_to_repository_id: text(row, "valid_to_repository_id"),
    }
}

pub(crate) fn unresolved_row(row: &Value) -> UnresolvedRow {
    UnresolvedRow {
        source_repository_id: string(row, "source_repository_id"),
        source_episode: string(row, "source_episode"),
        source_node_id: string(row, "source_node_id"),
        source_stable_id: text(row, "source_stable_id"),
        relpath: text(row, "relpath"),
        line: row["line"].as_i64(),
        module_path: string(row, "module_path"),
        symbol: text(row, "symbol"),
        package: string(row, "package"),
        reason: string(row, "reason"),
        candidates: serde_json::from_str(&string(row, "candidates")).unwrap_or_default(),
        version_constraint: text(row, "version_constraint"),
        exporter_version: text(row, "exporter_version"),
    }
}

fn legacy_pattern(db: &Connection) -> (&'static str, String) {
    if db.engine() == Engine::Sqlite {
        ("GLOB", format!("git:{}", "[0-9a-f]".repeat(64)))
    } else {
        ("~", "^git:[0-9a-f]{64}$".to_string())
    }
}

fn same_edges(
    db: &Connection,
    source: &str,
    target: &str,
    edges: &[EdgeWrite],
) -> crate::db::Result<bool> {
    let key = |e: &EdgeWrite| {
        serde_json::json!([
            e.source_node_id,
            e.source_stable_id,
            e.target_node_id,
            e.target_stable_id,
            e.relation,
            e.confidence,
            e.derivation,
            e.module_path,
            e.symbol,
            e.line,
            e.version_constraint,
            e.exporter_version,
            e.version_status,
        ])
        .to_string()
    };
    let mut previous: Vec<String> = rows(
        db,
        "SELECT source_node_id,source_stable_id,target_node_id,target_stable_id,relation,confidence,derivation,\
         module_path,symbol,line,version_constraint,exporter_version,version_status FROM gf_cross_edges \
         WHERE source_repository_id=? AND target_repository_id=? AND valid_to_episode IS NULL",
        params![source, target],
    )?
    .iter()
    .map(|row| {
        serde_json::json!([
            row["source_node_id"],
            row["source_stable_id"],
            row["target_node_id"],
            row["target_stable_id"],
            row["relation"],
            row["confidence"],
            row["derivation"],
            row["module_path"],
            row["symbol"],
            row["line"],
            row["version_constraint"],
            row["exporter_version"],
            row["version_status"],
        ])
        .to_string()
    })
    .collect();
    let mut next: Vec<String> = edges.iter().map(key).collect();
    previous.sort_unstable();
    next.sort_unstable();
    Ok(previous == next)
}

fn replace_pair(
    db: &Connection,
    workspace: &str,
    importer: &ImporterLinks,
    exporter: &ExporterLinks,
    stamp: &str,
) -> crate::db::Result<PairOutcome> {
    let live: Vec<(String, String)> = rows(
        db,
        "SELECT DISTINCT source_episode,target_episode FROM gf_cross_edges \
         WHERE source_repository_id=? AND target_repository_id=? AND valid_to_episode IS NULL",
        params![importer.repository, exporter.repository],
    )?
    .iter()
    .map(|r| (string(r, "source_episode"), string(r, "target_episode")))
    .collect();
    let current = (importer.episode.clone(), exporter.episode.clone());
    let unchanged = live.len() == 1
        && live[0] == current
        && same_edges(
            db,
            &importer.repository,
            &exporter.repository,
            &exporter.edges,
        )?;
    if unchanged || (live.is_empty() && exporter.edges.is_empty()) {
        return Ok(PairOutcome {
            exporter: exporter.repository.clone(),
            inserted: 0,
            closed: 0,
            unchanged: true,
        });
    }
    let mut closed = 0usize;
    for (source_episode, _) in &live {
        let (to_repo, to_episode) = if source_episode != &importer.episode {
            (&importer.repository, &importer.episode)
        } else {
            (&exporter.repository, &exporter.episode)
        };
        closed += db.execute(
            "UPDATE gf_cross_edges SET valid_to_episode=?,valid_to_repository_id=? \
             WHERE source_repository_id=? AND target_repository_id=? AND source_episode=? AND valid_to_episode IS NULL",
            params![to_episode, to_repo, importer.repository, exporter.repository, source_episode],
        )?;
    }
    let mut insert = db.batch(
        "INSERT INTO gf_cross_edges(workspace_id,source_repository_id,source_episode,source_node_id,source_stable_id,\
         target_repository_id,target_episode,target_node_id,target_stable_id,relation,confidence,derivation,\
         module_path,symbol,line,version_constraint,exporter_version,version_status,created_at) VALUES",
        19,
        "",
    );
    for edge in &exporter.edges {
        insert.push(params![
            workspace,
            importer.repository,
            importer.episode,
            edge.source_node_id,
            edge.source_stable_id,
            exporter.repository,
            exporter.episode,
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
    insert.flush()?;
    Ok(PairOutcome {
        exporter: exporter.repository.clone(),
        inserted: exporter.edges.len(),
        closed,
        unchanged: false,
    })
}

fn replace_unresolved(
    db: &Connection,
    workspace: &str,
    links: &ImporterLinks,
    exporter_episodes: &str,
    rewritten_any: bool,
    stamp: &str,
) -> crate::db::Result<()> {
    let live = rows(
        db,
        "SELECT DISTINCT source_episode,exporter_episodes FROM gf_cross_unresolved WHERE source_repository_id=? AND valid_to_episode IS NULL",
        [&links.repository],
    )?;
    let stale = live.iter().any(|r| {
        string(r, "source_episode") != links.episode
            || string(r, "exporter_episodes") != exporter_episodes
    });
    if !(rewritten_any || stale || (live.is_empty() && !links.unresolved.is_empty())) {
        return Ok(());
    }
    db.execute(
        "UPDATE gf_cross_unresolved SET valid_to_episode=?,valid_to_repository_id=? \
         WHERE source_repository_id=? AND valid_to_episode IS NULL",
        params![links.episode, links.repository, links.repository],
    )?;
    let mut insert = db.batch(
        "INSERT INTO gf_cross_unresolved(workspace_id,source_repository_id,source_episode,source_node_id,source_stable_id,\
         relpath,line,module_path,symbol,package,reason,candidates,exporter_episodes,version_constraint,exporter_version,created_at) VALUES",
        16,
        "",
    );
    for u in &links.unresolved {
        insert.push(params![
            workspace,
            links.repository,
            links.episode,
            u.source_node_id,
            u.source_stable_id,
            u.relpath,
            u.line,
            u.module_path,
            u.symbol,
            u.package,
            u.reason,
            serde_json::to_string(&u.candidates).unwrap_or_default(),
            exporter_episodes,
            u.version_constraint,
            u.exporter_version,
            stamp
        ])?;
    }
    insert.flush()
}

impl CrossRepoStore for Connection {
    fn hidden_repositories(&self, credential: &str) -> StoreResult<BTreeSet<String>> {
        let revoked = |sql: &str| -> StoreResult<Vec<String>> {
            Ok(rows(self, sql, [credential])
                .map_err(fail)?
                .iter()
                .map(|r| string(r, "repository_id"))
                .collect())
        };
        let mut hidden: BTreeSet<String> = revoked(
            "SELECT repository_id FROM gf_repo_access WHERE credential_id=? AND state='revoked'",
        )?
        .into_iter()
        .collect();
        if !hidden.is_empty() {
            hidden.extend(revoked(
                "SELECT s.repository_id FROM repo_pr_scratch s JOIN gf_repo_access a ON a.repository_id=s.project_id \
                 WHERE a.credential_id=? AND a.state='revoked'",
            )?);
        }
        Ok(hidden)
    }

    fn set_repo_access(
        &self,
        scope: &Scope,
        repository: &str,
        credential: &str,
        state: AccessState,
    ) -> StoreResult<()> {
        let state = match state {
            AccessState::Granted => "granted",
            AccessState::Revoked => "revoked",
        };
        self.execute(
            "INSERT INTO gf_repo_access(workspace_id,repository_id,credential_id,state,created_at) \
             VALUES(?,?,?,?,?) ON CONFLICT(repository_id,credential_id) DO UPDATE SET state=excluded.state,created_at=excluded.created_at",
            params![scope.workspace, repository, credential, state, now()],
        )
        .map_err(fail)?;
        if state == "revoked" {
            self.execute(
                "UPDATE am_jobs SET state='cancelled',error='Repository access revoked',updated_at=?1 \
                 WHERE EXISTS (SELECT 1 FROM credentials c WHERE c.id=?2 AND c.workspace_id=?3 AND c.capability_hash=am_jobs.principal_hash AND am_jobs.memory_namespace IS NOT DISTINCT FROM c.memory_namespace) \
                 AND state IN ('queued','retry') \
                 AND (repository_id=?4 OR repository_id IN (SELECT repository_id FROM repo_pr_scratch WHERE project_id=?4))",
                params![now(), credential, scope.workspace, repository],
            )
            .map_err(fail)?;
        }
        Ok(())
    }

    fn workspace_projects(&self, scope: &Scope) -> StoreResult<Vec<ProjectRef>> {
        Ok(rows(
            self,
            "SELECT id,name FROM repo_projects WHERE workspace_id=? ORDER BY created_at,id",
            [&scope.workspace],
        )
        .map_err(fail)?
        .iter()
        .map(|r| ProjectRef {
            id: string(r, "id"),
            name: string(r, "name"),
        })
        .collect())
    }

    fn pr_scratch_projects(&self, scope: &Scope) -> StoreResult<BTreeSet<String>> {
        Ok(rows(
            self,
            "SELECT r.repository_id FROM repo_project_roles r JOIN repo_projects p ON p.id=r.repository_id \
             WHERE p.workspace_id=? AND r.role=?",
            params![scope.workspace, PR_SCRATCH],
        )
        .map_err(fail)?
        .iter()
        .map(|r| string(r, "repository_id"))
        .collect())
    }

    fn legacy_pr_projects_pending(&self) -> StoreResult<bool> {
        let (operator, pattern) = legacy_pattern(self);
        self.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM repo_projects p WHERE p.project_key {operator} ? \
                 AND NOT EXISTS(SELECT 1 FROM repo_project_roles r WHERE r.repository_id=p.id))"
            ),
            [pattern],
            |r| r.get(0),
        )
        .map_err(fail)
    }

    fn mark_legacy_pr_projects(&self) -> StoreResult<usize> {
        let (operator, pattern) = legacy_pattern(self);
        self.execute(
            &format!(
                "INSERT INTO repo_project_roles(repository_id,role,created_at) \
                 SELECT id,?1,?2 FROM repo_projects WHERE project_key {operator} ?3 ON CONFLICT DO NOTHING"
            ),
            params![PR_SCRATCH, now(), pattern],
        )
        .map_err(fail)
    }

    fn object_texts(
        &self,
        _scope: &Scope,
        repository: &str,
        shas: &[String],
    ) -> StoreResult<BTreeMap<String, String>> {
        let mut texts = BTreeMap::new();
        for sha in shas {
            if let Some(row) = one(
                self,
                "SELECT content FROM repo_objects WHERE repository_id=? AND sha256=?",
                params![repository, sha],
            )
            .map_err(fail)?
            {
                texts.insert(sha.clone(), string(&row, "content"));
            }
        }
        Ok(texts)
    }

    fn stored_export_index(
        &self,
        _scope: &Scope,
        repository: &str,
        episode: &str,
        format: &str,
    ) -> StoreResult<Option<String>> {
        Ok(one(
            self,
            "SELECT export_index FROM gf_cross_link_state WHERE repository_id=? AND episode=? AND format=?",
            params![repository, episode, format],
        )
        .map_err(fail)?
        .map(|row| string(&row, "export_index")))
    }

    fn record_packages(&self, scope: &Scope, packages: &[EpisodePackages]) -> StoreResult<()> {
        for set in packages {
            for package in &set.packages {
                self.execute(
                    "INSERT INTO gf_cross_packages(workspace_id,repository_id,episode,ecosystem,name,version,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(repository_id,episode,ecosystem,name) DO UPDATE SET workspace_id=excluded.workspace_id,version=excluded.version,created_at=excluded.created_at",
                    params![
                        scope.workspace,
                        set.repository,
                        set.episode,
                        package.ecosystem,
                        package.name,
                        package.version,
                        now()
                    ],
                )
                .map_err(fail)?;
            }
        }
        Ok(())
    }

    fn store_export_indexes(
        &self,
        scope: &Scope,
        indexes: &[ExportIndexRecord],
    ) -> StoreResult<()> {
        for record in indexes {
            self.execute(
                "INSERT INTO gf_cross_link_state(repository_id,workspace_id,episode,format,export_index,created_at) \
                 VALUES(?,?,?,?,?,?) ON CONFLICT(repository_id) DO UPDATE SET workspace_id=excluded.workspace_id,\
                 episode=excluded.episode,format=excluded.format,export_index=excluded.export_index,\
                 created_at=excluded.created_at",
                params![
                    record.repository,
                    scope.workspace,
                    record.episode,
                    record.format,
                    record.index,
                    now()
                ],
            )
            .map_err(fail)?;
        }
        Ok(())
    }

    fn close_shadowed(&self, _scope: &Scope, copies: &[ShadowedRepository]) -> StoreResult<()> {
        for copy in copies {
            self.execute(
                "UPDATE gf_cross_edges SET valid_to_episode=?1,valid_to_repository_id=?2 \
                 WHERE (source_repository_id=?2 OR target_repository_id=?2) AND valid_to_episode IS NULL",
                params![copy.episode, copy.repository],
            )
            .map_err(fail)?;
            self.execute(
                "UPDATE gf_cross_unresolved SET valid_to_episode=?1,valid_to_repository_id=?2 \
                 WHERE source_repository_id=?2 AND valid_to_episode IS NULL",
                params![copy.episode, copy.repository],
            )
            .map_err(fail)?;
            self.execute(
                "UPDATE gf_cross_link_state SET inputs=NULL WHERE repository_id=?",
                [&copy.repository],
            )
            .map_err(fail)?;
        }
        Ok(())
    }

    fn link_unchanged(&self, _scope: &Scope, repository: &str, inputs: &str) -> StoreResult<bool> {
        Ok(one(
            self,
            "SELECT 1 AS same FROM gf_cross_link_state WHERE repository_id=?1 AND inputs=?2 \
             AND edges=(SELECT count(*) FROM gf_cross_edges WHERE source_repository_id=?1 AND valid_to_episode IS NULL) \
             AND unresolved=(SELECT count(*) FROM gf_cross_unresolved WHERE source_repository_id=?1 AND valid_to_episode IS NULL)",
            params![repository, inputs],
        )
        .map_err(fail)?
        .is_some())
    }

    fn open_links(
        &self,
        _scope: &Scope,
        repository: &str,
    ) -> StoreResult<(Vec<EdgeRow>, Vec<UnresolvedRow>)> {
        let edges = rows(
            self,
            "SELECT * FROM gf_cross_edges WHERE source_repository_id=? AND valid_to_episode IS NULL ORDER BY id",
            [repository],
        )
        .map_err(fail)?
        .iter()
        .map(edge_row)
        .collect();
        let unresolved = rows(
            self,
            "SELECT * FROM gf_cross_unresolved WHERE source_repository_id=? AND valid_to_episode IS NULL ORDER BY id",
            [repository],
        )
        .map_err(fail)?
        .iter()
        .map(unresolved_row)
        .collect();
        Ok((edges, unresolved))
    }

    fn replace_importer_links(
        &self,
        scope: &Scope,
        links: &ImporterLinks,
    ) -> StoreResult<Vec<PairOutcome>> {
        let stamp = now();
        let mut outcomes = Vec::with_capacity(links.exporters.len());
        for exporter in &links.exporters {
            outcomes
                .push(replace_pair(self, &scope.workspace, links, exporter, &stamp).map_err(fail)?);
        }
        let exporter_episodes = serde_json::to_string(&links.exporter_episodes).unwrap_or_default();
        let rewritten_any = outcomes.iter().any(|outcome| !outcome.unchanged);
        replace_unresolved(
            self,
            &scope.workspace,
            links,
            &exporter_episodes,
            rewritten_any,
            &stamp,
        )
        .map_err(fail)?;
        self.execute(
            "UPDATE gf_cross_link_state SET inputs=?1,\
             edges=(SELECT count(*) FROM gf_cross_edges WHERE source_repository_id=?2 AND valid_to_episode IS NULL),\
             unresolved=(SELECT count(*) FROM gf_cross_unresolved WHERE source_repository_id=?2 AND valid_to_episode IS NULL) \
             WHERE repository_id=?2",
            params![links.inputs, links.repository],
        )
        .map_err(fail)?;
        Ok(outcomes)
    }

    fn open_edges(
        &self,
        scope: &Scope,
        repository: &str,
        side: EdgeSide,
    ) -> StoreResult<Vec<EdgeRow>> {
        let own = match side {
            EdgeSide::Source => "source_repository_id",
            EdgeSide::Target => "target_repository_id",
        };
        Ok(rows(
            self,
            &format!(
                "SELECT * FROM gf_cross_edges WHERE workspace_id=?1 AND {own}=?2 AND valid_to_episode IS NULL ORDER BY id"
            ),
            params![scope.workspace, repository],
        )
        .map_err(fail)?
        .iter()
        .map(edge_row)
        .collect())
    }

    fn edges_into_at(
        &self,
        scope: &Scope,
        repository: &str,
        episodes: Option<(&str, &str)>,
    ) -> StoreResult<Vec<EdgeRow>> {
        let (base, head) = episodes.unwrap_or(("", ""));
        Ok(rows(
            self,
            "SELECT * FROM gf_cross_edges WHERE workspace_id=?1 AND target_repository_id=?2 \
             AND ((?3='' AND valid_to_episode IS NULL) OR (?3<>'' AND target_episode IN (?3,?4))) ORDER BY id",
            params![scope.workspace, repository, base, head],
        )
        .map_err(fail)?
        .iter()
        .map(edge_row)
        .collect())
    }

    fn unresolved_toward(
        &self,
        scope: &Scope,
        repository: &str,
        head_episode: Option<&str>,
    ) -> StoreResult<(Vec<UnresolvedRow>, Vec<String>)> {
        let packages = rows(
            self,
            "SELECT DISTINCT name FROM gf_cross_packages WHERE repository_id=?1 AND (?2::text IS NULL OR episode=?2)",
            params![repository, head_episode],
        )
        .map_err(fail)?
        .iter()
        .map(|r| string(r, "name"))
        .collect();
        let unresolved = rows(
            self,
            "SELECT source_repository_id,source_episode,source_node_id,source_stable_id,relpath,line,module_path,symbol,\
             package,reason,candidates,version_constraint,exporter_version \
             FROM gf_cross_unresolved u WHERE workspace_id=?1 AND source_repository_id<>?2 \
             AND ((?3::text IS NULL AND valid_to_episode IS NULL) OR \
                  (?3::text IS NOT NULL AND EXISTS (SELECT 1 FROM json_each(u.exporter_episodes) e WHERE e.key=?2 AND e.value=?3))) ORDER BY id",
            params![scope.workspace, repository, head_episode],
        )
        .map_err(fail)?
        .iter()
        .map(unresolved_row)
        .collect();
        Ok((unresolved, packages))
    }
}
