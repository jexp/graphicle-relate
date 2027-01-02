//! The SQL of the document links (`gf_doc_*`).

use crate::db::{Connection, Row, ValueRef, params};
use crate::passages::unavailable;
use graphicle_store::StoreResult;
use graphicle_store::doc_links::{
    BaselineRow, CheckpointMove, ConnectorDocument, ConnectorName, DocLinkStore, DocumentLinks,
    DocumentRef, FlaggedWindow, LinkRow, LinkSource, NodeDefinition, NodeName, ProjectState,
    TextRef, Window,
};
use std::collections::{HashMap, HashSet};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS gf_doc_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id TEXT NOT NULL REFERENCES repo_projects(id) ON DELETE CASCADE,
    document_id TEXT NOT NULL, document_sha256 TEXT NOT NULL, source_kind TEXT NOT NULL,
    byte_start INTEGER NOT NULL, byte_end INTEGER NOT NULL,
    mention TEXT NOT NULL, mark TEXT NOT NULL,
    state TEXT NOT NULL, scope TEXT, candidates INTEGER NOT NULL,
    target_repository_id TEXT REFERENCES repo_projects(id) ON DELETE CASCADE,
    stable_id TEXT, target_relpath TEXT, target_sha256 TEXT,
    target_start INTEGER, target_end INTEGER, target TEXT NOT NULL DEFAULT '{}',
    rung TEXT NOT NULL, producer TEXT NOT NULL, created_at TEXT NOT NULL,
    stale TEXT, baseline TEXT);
CREATE INDEX IF NOT EXISTS gf_doc_links_document ON gf_doc_links(repository_id,document_id);
DROP INDEX IF EXISTS gf_doc_links_file;
CREATE INDEX IF NOT EXISTS gf_doc_links_target ON gf_doc_links(target_repository_id,target_relpath);
CREATE INDEX IF NOT EXISTS gf_doc_links_symbol ON gf_doc_links(target_repository_id,stable_id)
    WHERE state='linked';
CREATE TABLE IF NOT EXISTS gf_doc_link_sources (
    repository_id TEXT NOT NULL REFERENCES repo_projects(id) ON DELETE CASCADE,
    document_id TEXT NOT NULL, source_kind TEXT NOT NULL, document_sha256 TEXT NOT NULL,
    input TEXT NOT NULL, counts TEXT NOT NULL, updated_at TEXT NOT NULL,
    dependencies TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(repository_id,document_id));
CREATE TABLE IF NOT EXISTS gf_doc_link_checkpoints (
    repository_id TEXT PRIMARY KEY REFERENCES repo_projects(id) ON DELETE CASCADE,
    episode TEXT, updated_at TEXT NOT NULL, names BLOB);
CREATE TABLE IF NOT EXISTS gf_doc_link_state (
    workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
    rules TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gf_doc_mention_baselines (
    repository_id TEXT NOT NULL REFERENCES repo_projects(id) ON DELETE CASCADE,
    document_id TEXT NOT NULL, passage TEXT NOT NULL, mention TEXT NOT NULL,
    target TEXT NOT NULL, recorded_at TEXT NOT NULL,
    PRIMARY KEY(repository_id,document_id,passage,mention));
";

const LINK_COLUMNS: &str = "repository_id,document_id,document_sha256,source_kind,byte_start,\
    byte_end,mention,mark,state,scope,candidates,target_repository_id,stable_id,target_relpath,\
    target_sha256,target_start,target_end,target,rung,producer,stale,baseline";

fn link_of(row: &Row) -> crate::db::Result<LinkRow> {
    Ok(LinkRow {
        repository_id: row.get(0)?,
        document_id: row.get(1)?,
        document_sha256: row.get(2)?,
        source_kind: row.get(3)?,
        byte_start: row.get(4)?,
        byte_end: row.get(5)?,
        mention: row.get(6)?,
        mark: row.get(7)?,
        state: row.get(8)?,
        scope: row.get(9)?,
        candidates: row.get(10)?,
        target_repository_id: row.get(11)?,
        stable_id: row.get(12)?,
        target_relpath: row.get(13)?,
        target_sha256: row.get(14)?,
        target_start: row.get(15)?,
        target_end: row.get(16)?,
        target: row.get(17)?,
        rung: row.get(18)?,
        producer: row.get(19)?,
        stale: row.get(20)?,
        baseline: row.get(21)?,
    })
}

fn links(
    db: &Connection,
    sql: &str,
    arguments: impl crate::db::Params,
) -> StoreResult<Vec<LinkRow>> {
    let mut statement = db.prepare_cached(sql).map_err(unavailable)?;
    statement
        .query_map(arguments, link_of)
        .map_err(unavailable)?
        .collect::<crate::db::Result<Vec<_>>>()
        .map_err(unavailable)
}

fn producers_json(producers: &[String]) -> String {
    serde_json::json!(producers).to_string()
}

fn text_of(value: ValueRef<'_>) -> Option<String> {
    match value {
        ValueRef::Text(text) => Some(String::from_utf8_lossy(text).into_owned()),
        _ => None,
    }
}

fn node_of(row: &Row) -> crate::db::Result<NodeName> {
    Ok(NodeName {
        label: text_of(row.get_ref(0)?),
        owner: row.get(1)?,
        valid_from: row.get(2)?,
        valid_to: row.get(3)?,
    })
}

fn first<T>(
    db: &Connection,
    sql: &str,
    arguments: impl crate::db::Params,
    read: impl FnOnce(&Row) -> crate::db::Result<T>,
) -> StoreResult<Option<T>> {
    let mut statement = db.prepare_cached(sql).map_err(unavailable)?;
    let mut rows = statement.query(arguments).map_err(unavailable)?;
    match rows.next().map_err(unavailable)? {
        Some(row) => Ok(Some(read(row).map_err(unavailable)?)),
        None => Ok(None),
    }
}

fn exists(db: &Connection, sql: &str, arguments: impl crate::db::Params) -> StoreResult<bool> {
    Ok(first(db, sql, arguments, |_| Ok(()))?.is_some())
}

fn replace_one(db: &Connection, write: &DocumentLinks) -> crate::db::Result<()> {
    db.execute(
        "DELETE FROM gf_doc_links WHERE repository_id=? AND document_id=? AND producer=?",
        params![write.project, write.document, write.producer],
    )?;
    let mut insert = db.prepare_cached(
            "INSERT INTO gf_doc_links(repository_id,document_id,document_sha256,source_kind,byte_start,byte_end,\
             mention,mark,state,scope,candidates,target_repository_id,stable_id,target_relpath,target_sha256,\
             target_start,target_end,target,rung,producer,created_at,stale,baseline) \
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?;
    for link in &write.links {
        insert.execute(params![
            write.project,
            write.document,
            write.sha,
            write.source_kind,
            link.byte_start,
            link.byte_end,
            link.mention,
            link.mark,
            link.state,
            link.scope,
            link.candidates,
            link.target_repository_id,
            link.stable_id,
            link.target_relpath,
            link.target_sha256,
            link.target_start,
            link.target_end,
            link.target,
            link.rung,
            write.producer,
            write.stamp,
            link.stale,
            link.baseline
        ])?;
    }
    let mut upsert = db.prepare_cached(
            "INSERT INTO gf_doc_mention_baselines(repository_id,document_id,passage,mention,target,recorded_at) \
             VALUES(?,?,?,?,?,?) ON CONFLICT(repository_id,document_id,passage,mention) \
             DO UPDATE SET target=excluded.target,recorded_at=excluded.recorded_at",
        )?;
    for baseline in &write.baselines.upserts {
        upsert.execute(params![
            write.project,
            write.document,
            baseline.passage,
            baseline.mention,
            baseline.target,
            baseline.recorded_at
        ])?;
    }
    let mut delete = db.prepare_cached(
        "DELETE FROM gf_doc_mention_baselines WHERE repository_id=? AND document_id=? \
             AND passage=? AND mention=?",
    )?;
    for (passage, mention) in &write.baselines.deletes {
        delete.execute(params![write.project, write.document, passage, mention])?;
    }
    db.execute(
            "INSERT INTO gf_doc_link_sources(repository_id,document_id,source_kind,document_sha256,input,counts,updated_at,dependencies) \
             VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(repository_id,document_id) DO UPDATE SET source_kind=excluded.source_kind,\
             document_sha256=excluded.document_sha256,input=excluded.input,counts=excluded.counts,updated_at=excluded.updated_at,\
             dependencies=excluded.dependencies",
            params![
                write.project,
                write.document,
                write.source_kind,
                write.sha,
                write.input,
                write.counts,
                write.stamp,
                write.dependencies
            ],
        )?;
    Ok(())
}

impl DocLinkStore for Connection {
    fn create_doc_link_tables(&self) -> StoreResult<()> {
        self.execute_batch(SCHEMA).map_err(unavailable)
    }

    fn relink_pending(&self, rules: &str) -> StoreResult<bool> {
        self.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces w WHERE NOT EXISTS \
               (SELECT 1 FROM gf_doc_link_state s WHERE s.workspace_id=w.id AND s.rules=?) \
             AND EXISTS(SELECT 1 FROM am_jobs j JOIN repo_projects r ON r.id=j.repository_id WHERE r.workspace_id=w.id AND j.kind='link') \
             AND NOT EXISTS(SELECT 1 FROM am_jobs j JOIN repo_projects r ON r.id=j.repository_id WHERE r.workspace_id=w.id AND j.kind='link' AND j.state IN ('queued','retry','running')))",
            [rules],
            |r| r.get(0),
        )
        .map_err(unavailable)
    }

    fn requeue_link_jobs(&self, rules: &str, stamp: &str) -> StoreResult<()> {
        let mut statement = self
            .prepare_cached(
                "SELECT w.id FROM workspaces w WHERE NOT EXISTS \
                 (SELECT 1 FROM gf_doc_link_state s WHERE s.workspace_id=w.id AND s.rules=?)",
            )
            .map_err(unavailable)?;
        let workspaces = statement
            .query_map([rules], |r| r.get::<_, String>(0))
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)?;
        for workspace in workspaces {
            let jobs = "FROM am_jobs j JOIN repo_projects r ON r.id=j.repository_id \
                        WHERE r.workspace_id=? AND j.kind='link'";
            if exists(
                self,
                &format!(
                    "SELECT 1 AS yes {jobs} AND j.state IN ('queued','retry','running') LIMIT 1"
                ),
                [&workspace],
            )? {
                continue;
            }
            if let Some(latest) = first(
                self,
                &format!("SELECT j.id {jobs} ORDER BY j.updated_at DESC,j.id LIMIT 1"),
                [&workspace],
                |r| r.get::<_, String>(0),
            )? {
                self.execute(
                    "UPDATE am_jobs SET state='queued',attempt=0,not_before=?,updated_at=?,error=NULL,\
                     lease_token=NULL,lease_until=NULL WHERE id=?",
                    params![stamp, stamp, latest],
                )
                .map_err(unavailable)?;
            }
        }
        Ok(())
    }

    fn episode_sequences(&self, project: &str) -> StoreResult<HashMap<String, i64>> {
        let mut statement = self
            .prepare_cached("SELECT episode,sequence FROM gf_episodes WHERE repository_id=?")
            .map_err(unavailable)?;
        statement
            .query_map([project], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<HashMap<_, _>>>()
            .map_err(unavailable)
    }

    fn node_names(&self, project: &str, live_only: bool) -> StoreResult<Vec<NodeName>> {
        let sql = if live_only {
            "SELECT json_extract(attributes,'$.label'),owner,valid_from_episode,valid_to_episode \
             FROM gf_nodes WHERE repository_id=? AND valid_to_episode IS NULL"
        } else {
            "SELECT json_extract(attributes,'$.label'),owner,valid_from_episode,valid_to_episode \
             FROM gf_nodes WHERE repository_id=?"
        };
        let mut statement = self.prepare_cached(sql).map_err(unavailable)?;
        statement
            .query_map([project], node_of)
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn node_definitions(&self, project: &str, live_only: bool) -> StoreResult<Vec<NodeDefinition>> {
        let sql = if live_only {
            "SELECT attributes,valid_from_episode,valid_to_episode \
             FROM gf_nodes WHERE repository_id=? AND valid_to_episode IS NULL"
        } else {
            "SELECT attributes,valid_from_episode,valid_to_episode \
             FROM gf_nodes WHERE repository_id=?"
        };
        let mut statement = self.prepare_cached(sql).map_err(unavailable)?;
        statement
            .query_map([project], |r| {
                Ok(NodeDefinition {
                    attributes: r.get(0)?,
                    valid_from: r.get(1)?,
                    valid_to: r.get(2)?,
                })
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn node_names_changed(
        &self,
        project: &str,
        after: i64,
        until: i64,
    ) -> StoreResult<Vec<NodeName>> {
        let mut statement = self
            .prepare_cached(
                "SELECT json_extract(attributes,'$.label'),owner,valid_from_episode,valid_to_episode FROM gf_nodes WHERE repository_id=?1 AND (\
                 valid_from_episode IN (SELECT episode FROM gf_episodes WHERE repository_id=?1 AND sequence>?2 AND sequence<=?3) \
                 OR valid_to_episode IN (SELECT episode FROM gf_episodes WHERE repository_id=?1 AND sequence>?2 AND sequence<=?3))",
            )
            .map_err(unavailable)?;
        statement
            .query_map(params![project, after, until], node_of)
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn project_states(&self, workspace: &str) -> StoreResult<Vec<ProjectState>> {
        let mut statement = self
            .prepare_cached(
                "SELECT r.id,r.generation,(SELECT coalesce(max(e.sequence),0) FROM gf_episodes e WHERE e.repository_id=r.id) AS sequence \
                 FROM repo_projects r WHERE r.workspace_id=? ORDER BY r.created_at,r.id",
            )
            .map_err(unavailable)?;
        statement
            .query_map([workspace], |r| {
                Ok(ProjectState {
                    id: r.get(0)?,
                    generation: r.get(1)?,
                    sequence: r.get(2)?,
                })
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn workspace_projects(&self, workspace: &str) -> StoreResult<Vec<String>> {
        let mut statement = self
            .prepare_cached(
                "SELECT id FROM repo_projects WHERE workspace_id=? ORDER BY created_at,id",
            )
            .map_err(unavailable)?;
        statement
            .query_map([workspace], |r| r.get::<_, String>(0))
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn first_project(&self, workspace: &str) -> StoreResult<Option<String>> {
        first(
            self,
            "SELECT id FROM repo_projects WHERE workspace_id=? ORDER BY created_at,id LIMIT 1",
            [workspace],
            |r| r.get(0),
        )
    }

    fn project_in_workspace(&self, project: &str, workspace: &str) -> StoreResult<bool> {
        exists(
            self,
            "SELECT 1 AS yes FROM repo_projects WHERE id=? AND workspace_id=?",
            params![project, workspace],
        )
    }

    fn link_checkpoints(&self, workspace: &str) -> StoreResult<HashMap<String, Option<String>>> {
        let mut statement = self
            .prepare_cached(
                "SELECT c.repository_id,c.episode FROM gf_doc_link_checkpoints c \
                 JOIN repo_projects r ON r.id=c.repository_id WHERE r.workspace_id=?",
            )
            .map_err(unavailable)?;
        statement
            .query_map([workspace], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<HashMap<_, _>>>()
            .map_err(unavailable)
    }

    fn checkpoint_names(&self, project: &str, episode: &str) -> StoreResult<Option<Vec<u8>>> {
        first(
            self,
            "SELECT names FROM gf_doc_link_checkpoints WHERE repository_id=? AND episode=? AND names IS NOT NULL",
            params![project, episode],
            |r| r.get::<_, Vec<u8>>(0),
        )
    }

    fn link_rules_current(&self, workspace: &str, rules: &str) -> StoreResult<bool> {
        exists(
            self,
            "SELECT 1 AS yes FROM gf_doc_link_state WHERE workspace_id=? AND rules=?",
            params![workspace, rules],
        )
    }

    fn link_sources(&self, projects: &[String]) -> StoreResult<Vec<LinkSource>> {
        let mut statement = self
            .prepare_cached(
                "SELECT repository_id,document_id,source_kind,document_sha256,input,counts,dependencies FROM gf_doc_link_sources WHERE repository_id=?",
            )
            .map_err(unavailable)?;
        let mut found = Vec::new();
        for project in projects {
            let rows = statement
                .query_map([project], |r| {
                    Ok(LinkSource {
                        project: r.get(0)?,
                        document_id: r.get(1)?,
                        source_kind: r.get(2)?,
                        document_sha256: r.get(3)?,
                        input: r.get(4)?,
                        counts: r.get(5)?,
                        dependencies: r.get(6)?,
                    })
                })
                .map_err(unavailable)?
                .collect::<crate::db::Result<Vec<_>>>()
                .map_err(unavailable)?;
            found.extend(rows);
        }
        Ok(found)
    }

    fn link_sources_computed(
        &self,
        project: &str,
        documents: &[(String, String)],
    ) -> StoreResult<Vec<bool>> {
        documents
            .iter()
            .map(|(document, sha)| {
                exists(
                    self,
                    "SELECT 1 AS yes FROM gf_doc_link_sources WHERE repository_id=? AND document_id=? AND document_sha256=?",
                    params![project, document, sha],
                )
            })
            .collect()
    }

    fn connector_source_linked(&self, project: &str, connector: &str) -> StoreResult<bool> {
        let prefix = format!("connector:{connector}:");
        exists(
            self,
            "SELECT 1 AS yes FROM gf_doc_link_sources WHERE repository_id=? AND substr(document_id,1,length(?2))=?2 LIMIT 1",
            params![project, prefix],
        )
    }

    fn connector_documents(
        &self,
        projects: &[String],
        excluded_schema: &str,
    ) -> StoreResult<Vec<ConnectorDocument>> {
        let mut statement = self
            .prepare_cached(
                "SELECT c.repository_id,d.connector_id,d.id,d.sha256,json_extract(d.metadata,'$.code_spans') AS spans,c.kind,c.name \
                 FROM am_connector_docs d JOIN am_connectors c ON c.id=d.connector_id \
                 WHERE c.repository_id=? AND c.state='active' AND d.present=1 \
                 AND coalesce(json_extract(d.metadata,'$.provider_metadata.schema'),'')<>? ORDER BY d.connector_id,d.id",
            )
            .map_err(unavailable)?;
        let mut found = Vec::new();
        for project in projects {
            let rows = statement
                .query_map(params![project, excluded_schema], |r| {
                    Ok(ConnectorDocument {
                        project: r.get(0)?,
                        connector: r.get(1)?,
                        id: r.get(2)?,
                        sha: r.get(3)?,
                        spans: text_of(r.get_ref(4)?),
                        kind: r.get(5)?,
                        name: r.get(6)?,
                    })
                })
                .map_err(unavailable)?
                .collect::<crate::db::Result<Vec<_>>>()
                .map_err(unavailable)?;
            found.extend(rows);
        }
        Ok(found)
    }

    fn connector_names(
        &self,
        connectors: &[String],
    ) -> StoreResult<HashMap<String, ConnectorName>> {
        let mut found = HashMap::new();
        for connector in connectors {
            let name = first(
                self,
                "SELECT kind,name FROM am_connectors WHERE id=?",
                [connector],
                |r| {
                    Ok(ConnectorName {
                        kind: r.get(0)?,
                        name: r.get(1)?,
                    })
                },
            )?;
            if let Some(name) = name {
                found.insert(connector.clone(), name);
            }
        }
        Ok(found)
    }

    fn project_connector(
        &self,
        project: &str,
        connector: &str,
    ) -> StoreResult<Option<ConnectorName>> {
        first(
            self,
            "SELECT kind,name FROM am_connectors WHERE id=? AND repository_id=?",
            params![connector, project],
            |r| {
                Ok(ConnectorName {
                    kind: r.get(0)?,
                    name: r.get(1)?,
                })
            },
        )
    }

    fn connector_reads_documents(
        &self,
        connector: &str,
        excluded_schema: &str,
    ) -> StoreResult<bool> {
        exists(
            self,
            "SELECT 1 AS yes FROM am_connector_docs WHERE connector_id=? AND present=1 \
             AND coalesce(json_extract(metadata,'$.provider_metadata.schema'),'')<>? LIMIT 1",
            params![connector, excluded_schema],
        )
    }

    fn connectors_named(
        &self,
        project: &str,
        kind: &str,
        name: &str,
    ) -> StoreResult<HashSet<String>> {
        let mut statement = self
            .prepare_cached(
                "SELECT id FROM am_connectors WHERE repository_id=? AND kind=? AND name=?",
            )
            .map_err(unavailable)?;
        statement
            .query_map(params![project, kind, name], |r| r.get::<_, String>(0))
            .map_err(unavailable)?
            .collect::<crate::db::Result<HashSet<_>>>()
            .map_err(unavailable)
    }

    fn object_text(&self, project: &str, sha: &str) -> StoreResult<Option<String>> {
        first(
            self,
            "SELECT content FROM repo_objects WHERE repository_id=? AND sha256=?",
            params![project, sha],
            |r| r.get(0),
        )
    }

    fn document_texts(
        &self,
        documents: &[TextRef],
    ) -> StoreResult<HashMap<(String, String), String>> {
        let mut found = HashMap::new();
        for TextRef {
            project,
            document,
            sha,
        } in documents
        {
            let text = match document.strip_prefix("file:") {
                Some(_) => match sha {
                    Some(sha) => self.object_text(project, sha)?,
                    None => None,
                },
                None => {
                    let mut parts = document.splitn(3, ':');
                    let (_, connector, id) = (parts.next(), parts.next(), parts.next());
                    match (connector, id, sha) {
                        (Some(connector), Some(id), Some(sha)) => first(
                            self,
                            "SELECT content FROM am_connector_docs WHERE connector_id=? AND id=? AND sha256=?",
                            params![connector, id, sha],
                            |r| r.get(0),
                        )?,
                        (Some(connector), Some(id), None) => first(
                            self,
                            "SELECT content FROM am_connector_docs WHERE connector_id=? AND id=?",
                            params![connector, id],
                            |r| r.get(0),
                        )?,
                        _ => None,
                    }
                }
            };
            if let Some(text) = text {
                found.insert((project.clone(), document.clone()), text);
            }
        }
        Ok(found)
    }

    fn document_shas(&self, documents: &[DocumentRef]) -> StoreResult<Vec<Option<String>>> {
        documents
            .iter()
            .map(|document| match document {
                DocumentRef::File { project, path } => first(
                    self,
                    "SELECT sha256 FROM repo_heads WHERE repository_id=? AND path=?",
                    params![project, path],
                    |r| r.get(0),
                ),
                DocumentRef::Connector { connector, id } => first(
                    self,
                    "SELECT d.sha256 FROM am_connector_docs d JOIN am_connectors c ON c.id=d.connector_id \
                     WHERE d.connector_id=? AND d.id=? AND d.present=1 AND c.state='active'",
                    params![connector, id],
                    |r| r.get(0),
                ),
            })
            .collect()
    }

    fn mentions_in(
        &self,
        project: &str,
        windows: &[Window],
        producers: &[String],
    ) -> StoreResult<Vec<Vec<LinkRow>>> {
        let producers = producers_json(producers);
        windows
            .iter()
            .map(|window| {
                links(
                    self,
                    &format!(
                        "SELECT {LINK_COLUMNS} FROM gf_doc_links WHERE repository_id=?1 AND document_id=?2 AND state='linked' \
                         AND byte_start>=?3 AND byte_end<=?4 AND producer IN (SELECT value FROM json_each(?5)) \
                         ORDER BY byte_start,id"
                    ),
                    params![project, window.key, window.from, window.to, producers],
                )
            })
            .collect()
    }

    fn mentions_of(
        &self,
        project: &str,
        windows: &[Window],
        producers: &[String],
    ) -> StoreResult<Vec<Vec<LinkRow>>> {
        let producers = producers_json(producers);
        windows
            .iter()
            .map(|window| {
                links(
                    self,
                    &format!(
                        "SELECT {LINK_COLUMNS} FROM gf_doc_links WHERE target_repository_id=?1 AND target_relpath=?2 AND state='linked' \
                         AND repository_id=?1 AND target_start<?4 AND target_end>?3 \
                         AND producer IN (SELECT value FROM json_each(?5)) ORDER BY document_id,byte_start,id"
                    ),
                    params![project, window.key, window.from, window.to, producers],
                )
            })
            .collect()
    }

    fn flagged_in(
        &self,
        project: &str,
        windows: &[FlaggedWindow],
        producer: &str,
    ) -> StoreResult<Vec<Vec<LinkRow>>> {
        windows
            .iter()
            .map(|window| {
                links(
                    self,
                    &format!(
                        "SELECT {LINK_COLUMNS} FROM gf_doc_links \
                         WHERE repository_id=?1 AND document_id=?2 AND document_sha256=?3 AND stale IS NOT NULL \
                         AND producer=?4 AND byte_start>=?5 AND byte_end<=?6 ORDER BY byte_start,id"
                    ),
                    params![
                        project,
                        window.document,
                        window.sha,
                        producer,
                        window.from,
                        window.to
                    ],
                )
            })
            .collect()
    }

    fn flagged_links(&self, project: &str, producer: &str) -> StoreResult<Vec<LinkRow>> {
        links(
            self,
            &format!(
                "SELECT {LINK_COLUMNS} FROM gf_doc_links WHERE repository_id=? AND stale IS NOT NULL AND producer=? \
                 ORDER BY document_id,byte_start,id"
            ),
            params![project, producer],
        )
    }

    fn document_links(
        &self,
        project: &str,
        document: &str,
        producers: &[String],
    ) -> StoreResult<Vec<LinkRow>> {
        links(
            self,
            &format!(
                "SELECT {LINK_COLUMNS} FROM gf_doc_links WHERE repository_id=? AND document_id=? \
                 AND producer IN (SELECT value FROM json_each(?)) ORDER BY byte_start,id"
            ),
            params![project, document, producers_json(producers)],
        )
    }

    fn links_naming(
        &self,
        project: &str,
        stables: &[String],
        producers: &[String],
    ) -> StoreResult<Vec<LinkRow>> {
        links(
            self,
            &format!(
                "SELECT {LINK_COLUMNS} FROM gf_doc_links WHERE target_repository_id=?1 \
                 AND stable_id IN (SELECT value FROM json_each(?2)) AND state='linked' \
                 AND producer IN (SELECT value FROM json_each(?3)) ORDER BY repository_id,document_id,byte_start,id"
            ),
            params![project, producers_json(stables), producers_json(producers)],
        )
    }

    fn file_links_into_project(&self, project: &str, producer: &str) -> StoreResult<Vec<LinkRow>> {
        links(
            self,
            &format!(
                "SELECT {LINK_COLUMNS} FROM gf_doc_links \
                 WHERE repository_id=?1 AND state='linked' AND producer=?2 AND target_repository_id=?1 \
                 AND document_id LIKE 'file:%' ORDER BY document_id,byte_start,id"
            ),
            params![project, producer],
        )
    }

    fn project_links(&self, project: &str, producers: &[String]) -> StoreResult<Vec<LinkRow>> {
        links(
            self,
            &format!(
                "SELECT {LINK_COLUMNS} FROM gf_doc_links \
                 WHERE repository_id=? AND producer IN (SELECT value FROM json_each(?))"
            ),
            params![project, producers_json(producers)],
        )
    }

    fn mention_baselines(
        &self,
        documents: &[(String, String)],
    ) -> StoreResult<HashMap<(String, String), Vec<BaselineRow>>> {
        let mut statement = self
            .prepare_cached(
                "SELECT passage,mention,target,recorded_at FROM gf_doc_mention_baselines \
                 WHERE repository_id=? AND document_id=?",
            )
            .map_err(unavailable)?;
        let mut found = HashMap::new();
        for (project, document) in documents {
            let rows = statement
                .query_map(params![project, document], |r| {
                    Ok(BaselineRow {
                        passage: r.get(0)?,
                        mention: r.get(1)?,
                        target: r.get(2)?,
                        recorded_at: r.get(3)?,
                    })
                })
                .map_err(unavailable)?
                .collect::<crate::db::Result<Vec<_>>>()
                .map_err(unavailable)?;
            found.insert((project.clone(), document.clone()), rows);
        }
        Ok(found)
    }

    fn replace_document_links(&self, writes: &[DocumentLinks]) -> StoreResult<()> {
        for write in writes {
            replace_one(self, write).map_err(unavailable)?;
        }
        Ok(())
    }

    fn mark_documents_retry(&self, documents: &[(String, String)]) -> StoreResult<()> {
        for (project, document) in documents {
            self.execute(
                "UPDATE gf_doc_link_sources SET input='retry' WHERE repository_id=? AND document_id=?",
                params![project, document],
            )
            .map_err(unavailable)?;
        }
        Ok(())
    }

    fn remove_documents(
        &self,
        documents: &[(String, String)],
        producer: &str,
    ) -> StoreResult<Vec<usize>> {
        let mut dropped = Vec::with_capacity(documents.len());
        for (project, document) in documents {
            (|| {
                self.execute(
                    "DELETE FROM gf_doc_links WHERE repository_id=? AND document_id=? AND producer=?",
                    params![project, document, producer],
                )?;
                dropped.push(self.execute(
                    "DELETE FROM gf_doc_link_sources WHERE repository_id=? AND document_id=?",
                    params![project, document],
                )?);
                self.execute(
                    "DELETE FROM gf_doc_mention_baselines WHERE repository_id=? AND document_id=?",
                    params![project, document],
                )?;
                Ok(())
            })()
            .map_err(unavailable)?;
        }
        Ok(dropped)
    }

    fn move_link_checkpoints(&self, moved: &CheckpointMove<'_>) -> StoreResult<()> {
        (|| {
            for (project, episode) in moved.advance {
                self.execute(
                    "INSERT INTO gf_doc_link_checkpoints(repository_id,episode,updated_at) VALUES(?,?,?) \
                     ON CONFLICT(repository_id) DO UPDATE SET episode=excluded.episode,updated_at=excluded.updated_at,names=NULL",
                    params![*project, *episode, moved.stamp],
                )?;
            }
            for (project, episode, names) in moved.names {
                self.execute(
                    "UPDATE gf_doc_link_checkpoints SET names=? WHERE repository_id=? AND episode=?",
                    params![names, project, episode],
                )?;
            }
            for project in moved.retire {
                self.execute(
                    "DELETE FROM gf_doc_link_checkpoints WHERE repository_id=?",
                    [project],
                )?;
            }
            self.execute(
                "INSERT INTO gf_doc_link_state(workspace_id,rules,updated_at) VALUES(?,?,?) \
                 ON CONFLICT(workspace_id) DO UPDATE SET rules=excluded.rules,updated_at=excluded.updated_at",
                params![moved.workspace, moved.rules, moved.stamp],
            )?;
            Ok(())
        })()
        .map_err(unavailable)
    }
}
