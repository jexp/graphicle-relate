use crate::db::{Batch, Connection, Engine, Row, params};
use crate::projection::fail;
use graphicle_store::episode::{
    ClosedEdge, Contradiction, ContradictionRow, EdgeRef, EpisodeDelta, EpisodeLabel, EpisodeRow,
    EpisodeStore, EpisodeWriter, NewEpisode, RecordReport, StoredEdge, StoredNode,
};
use graphicle_store::temporal::{Observation, TemporalStore};
use graphicle_store::{Budget, Listing, Page, Precondition, Scope, StoreError, StoreResult};
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, VecDeque};

type Digest = [u8; 16];

fn digest_of(bytes: &[u8]) -> Digest {
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(bytes)[..16]);
    out
}

fn edge_identity(out: &mut Vec<u8>, from: &str, to: &str, relation: &str, key: &str) {
    out.clear();
    for part in [from, to, relation, key] {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(part.as_bytes());
    }
}

fn close_rows(
    db: &Connection,
    table: &str,
    episode: &str,
    stamp: &str,
    ids: &[i64],
) -> crate::db::Result<()> {
    for chunk in ids.chunks(Batch::ROWS) {
        if db.engine() == Engine::Sqlite {
            db.execute(
                &format!("UPDATE {table} SET valid_to_episode=?,expired_at=? WHERE id IN (SELECT value FROM json_each(?))"),
                params![episode, stamp, serde_json::json!(chunk).to_string()],
            )?;
        } else {
            let list = format!(
                "{{{}}}",
                chunk
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
            db.execute(
                &format!("UPDATE {table} SET valid_to_episode=?,expired_at=? WHERE id = ANY(CAST(?::text AS bigint[]))"),
                params![episode, stamp, list],
            )?;
        }
    }
    Ok(())
}

fn closed_edges(db: &Connection, ids: &[i64]) -> crate::db::Result<Vec<ClosedEdge>> {
    let mut out = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(Batch::ROWS) {
        let mut select = if db.engine() == Engine::Sqlite {
            db.prepare("SELECT id,source,target,relation,attributes FROM gf_edges WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id")?
        } else {
            db.prepare("SELECT id,source,target,relation,attributes FROM gf_edges WHERE id = ANY(CAST(?::text AS bigint[])) ORDER BY id")?
        };
        let list = if db.engine() == Engine::Sqlite {
            serde_json::json!(chunk).to_string()
        } else {
            format!(
                "{{{}}}",
                chunk
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        for edge in select.query_map([list], |row| {
            Ok(ClosedEdge {
                id: row.get(0)?,
                from: row.get(1)?,
                to: row.get(2)?,
                relation: row.get(3)?,
                data: row.get(4)?,
            })
        })? {
            out.push(edge?);
        }
    }
    Ok(out)
}

fn column_str(row: &Row, index: usize) -> crate::db::Result<&str> {
    row.get_ref(index)?.as_str().map_err(crate::db::Error::from)
}

struct Writer<'a> {
    db: &'a Connection,
    episode: String,
    created_at: String,
    live_nodes: HashMap<String, (i64, Digest)>,
    live_edges: HashMap<Vec<u8>, (i64, Digest)>,
    closed_node_ids: Vec<i64>,
    closed_edge_ids: Vec<i64>,
    inserted_nodes: Vec<String>,
    insert_node: Batch<'a>,
    insert_edge: Batch<'a>,
    insert_source: Batch<'a>,
    fresh_ids: VecDeque<i64>,
    identity: Vec<u8>,
}

impl<'a> Writer<'a> {
    fn open(db: &'a Connection, episode: &NewEpisode) -> crate::db::Result<Self> {
        let dirty = serde_json::to_string(&episode.dirty_owners).unwrap_or_default();
        let mut live_nodes = HashMap::new();
        let mut select = db.prepare_cached(
            "SELECT id,node_id,attributes FROM gf_nodes WHERE repository_id=? AND valid_to_episode IS NULL AND owner IN (SELECT value FROM json_each(?))",
        )?;
        let mut live = select.query(params![episode.repository, dirty])?;
        while let Some(row) = live.next()? {
            let node_id: String = row.get(1)?;
            live_nodes.insert(
                node_id,
                (row.get(0)?, digest_of(column_str(row, 2)?.as_bytes())),
            );
        }
        let mut live_edges = HashMap::new();
        let mut select = db.prepare_cached(
            "SELECT id,source,target,relation,key,attributes FROM gf_edges WHERE repository_id=? AND valid_to_episode IS NULL AND owner IN (SELECT value FROM json_each(?))",
        )?;
        let mut live = select.query(params![episode.repository, dirty])?;
        let mut identity = Vec::new();
        while let Some(row) = live.next()? {
            edge_identity(
                &mut identity,
                column_str(row, 1)?,
                column_str(row, 2)?,
                column_str(row, 3)?,
                column_str(row, 4)?,
            );
            live_edges.insert(
                identity.clone(),
                (row.get(0)?, digest_of(column_str(row, 5)?.as_bytes())),
            );
        }
        Ok(Self {
            db,
            episode: episode.episode.clone(),
            created_at: episode.created_at.clone(),
            live_nodes,
            live_edges,
            closed_node_ids: Vec::new(),
            closed_edge_ids: Vec::new(),
            inserted_nodes: Vec::new(),
            insert_node: db.batch(
                "INSERT INTO gf_nodes(repository_id,node_id,attributes,valid_from_episode,created_at,owner) VALUES",
                6,
                "",
            ),
            insert_edge: db.batch(
                "INSERT INTO gf_edges(id,repository_id,source,target,relation,key,attributes,valid_from_episode,created_at,owner) VALUES",
                10,
                "",
            ),
            insert_source: db.batch(
                "INSERT INTO gf_edge_sources(repository_id,edge_row_id,relpath,source_location,derivation) VALUES",
                5,
                "",
            ),
            fresh_ids: VecDeque::new(),
            identity,
        })
    }

    fn append(&mut self, repository: &str, delta: EpisodeDelta) -> crate::db::Result<()> {
        for node in delta.nodes {
            match self.live_nodes.remove(&node.id) {
                Some((_, existing)) if existing == digest_of(node.data.as_bytes()) => {}
                other => {
                    if let Some((id, _)) = other {
                        self.closed_node_ids.push(id);
                    }
                    self.insert_node.push(params![
                        repository,
                        node.id,
                        node.data,
                        self.episode,
                        self.created_at,
                        node.owner
                    ])?;
                    self.inserted_nodes.push(node.id);
                }
            }
        }
        for edge in delta.edges {
            edge_identity(
                &mut self.identity,
                &edge.from,
                &edge.to,
                &edge.relation,
                &edge.key,
            );
            match self.live_edges.remove(&self.identity) {
                Some((_, existing)) if existing == digest_of(edge.data.as_bytes()) => {}
                other => {
                    if let Some((id, _)) = other {
                        self.closed_edge_ids.push(id);
                    }
                    if self.fresh_ids.is_empty() {
                        self.fresh_ids
                            .extend(self.db.next_ids("gf_edges", "id", Batch::ROWS)?);
                    }
                    let id = self.fresh_ids.pop_front().ok_or_else(|| {
                        crate::db::Error::Other("No edge id was allocated".into())
                    })?;
                    self.insert_edge.push(params![
                        id,
                        repository,
                        edge.from,
                        edge.to,
                        edge.relation,
                        edge.key,
                        edge.data,
                        self.episode,
                        self.created_at,
                        edge.owner
                    ])?;
                    if self.insert_source.full_after_one() {
                        self.insert_edge.flush()?;
                    }
                    self.insert_source.push(params![
                        repository,
                        id,
                        edge.source_file,
                        edge.source_location,
                        edge.derivation
                    ])?;
                }
            }
        }
        Ok(())
    }

    fn commit(mut self, stamp: &str) -> crate::db::Result<RecordReport> {
        self.closed_node_ids
            .extend(self.live_nodes.values().map(|(id, _)| *id));
        self.insert_node.flush()?;
        close_rows(
            self.db,
            "gf_nodes",
            &self.episode,
            stamp,
            &self.closed_node_ids,
        )?;
        self.insert_edge.flush()?;
        self.insert_source.flush()?;
        close_rows(
            self.db,
            "gf_edges",
            &self.episode,
            stamp,
            &self.closed_edge_ids,
        )?;
        let mut leftovers: Vec<i64> = self.live_edges.values().map(|(id, _)| *id).collect();
        leftovers.sort_unstable();
        close_rows(self.db, "gf_edges", &self.episode, stamp, &leftovers)?;
        Ok(RecordReport {
            inserted_nodes: self.inserted_nodes,
            closed_nodes: self.live_nodes.into_keys().collect(),
            closed_edges: closed_edges(self.db, &leftovers)?,
        })
    }
}

struct Recording<'a> {
    writer: Writer<'a>,
    repository: String,
}

impl EpisodeWriter for Recording<'_> {
    fn append(&mut self, delta: EpisodeDelta) -> StoreResult<()> {
        self.writer.append(&self.repository, delta).map_err(fail)
    }

    fn commit(self: Box<Self>, precondition: Precondition) -> StoreResult<RecordReport> {
        if precondition != Precondition::IfAbsent {
            return Err(StoreError::Unsupported(
                "An episode commits only if it is absent".into(),
            ));
        }
        let stamp = self.writer.created_at.clone();
        self.writer.commit(&stamp).map_err(fail)
    }

    fn abort(self: Box<Self>) -> StoreResult<()> {
        let Recording { writer, repository } = *self;
        let db = writer.db;
        let episode = writer.episode.as_str();
        drop(writer.insert_node);
        drop(writer.insert_edge);
        drop(writer.insert_source);
        for sql in [
            "DELETE FROM gf_edge_sources WHERE repository_id=?1 AND edge_row_id IN (SELECT id FROM gf_edges WHERE repository_id=?1 AND valid_from_episode=?2)",
            "DELETE FROM gf_edges WHERE repository_id=?1 AND valid_from_episode=?2",
            "DELETE FROM gf_nodes WHERE repository_id=?1 AND valid_from_episode=?2",
            "DELETE FROM gf_unresolved_calls WHERE repository_id=?1 AND episode=?2",
            "DELETE FROM gf_timeline WHERE repository_id=?1 AND episode=?2",
            "DELETE FROM gf_episodes WHERE repository_id=?1 AND episode=?2",
        ] {
            db.execute(sql, params![repository, episode])
                .map_err(fail)?;
        }
        Ok(())
    }
}

fn episode_row(row: &Row) -> crate::db::Result<EpisodeRow> {
    Ok(EpisodeRow {
        repository: row.get(0)?,
        episode: row.get(1)?,
        sequence: row.get(2)?,
        created_at: row.get(3)?,
        node_count: row.get(4)?,
        edge_count: row.get(5)?,
        directed: row.get(6)?,
        multigraph: row.get(7)?,
        attributes: row.get(8)?,
        parent: row.get(9)?,
    })
}

const EPISODE_COLUMNS: &str = "repository_id,episode,sequence,created_at,node_count,edge_count,directed,multigraph,attributes,parent_episode";

fn sequences(db: &Connection, repository: &str) -> crate::db::Result<HashMap<String, i64>> {
    let mut select =
        db.prepare_cached("SELECT episode,sequence FROM gf_episodes WHERE repository_id=?")?;
    select
        .query_map([repository], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

fn as_of(sequences: &HashMap<String, i64>, sequence: i64, from: &str, to: Option<&str>) -> bool {
    sequences.get(from).is_some_and(|&f| f <= sequence)
        && to.is_none_or(|to| sequences.get(to).is_some_and(|&t| t > sequence))
}

fn sequence_of(db: &Connection, repository: &str, episode: &str) -> StoreResult<i64> {
    let mut select = db
        .prepare_cached("SELECT sequence FROM gf_episodes WHERE repository_id=? AND episode=?")
        .map_err(fail)?;
    let mut rows = select.query(params![repository, episode]).map_err(fail)?;
    match rows.next().map_err(fail)? {
        Some(row) => row.get(0).map_err(fail),
        None => Err(StoreError::NotFound(format!("episode {episode}"))),
    }
}

fn cursor(page: &Page) -> StoreResult<i64> {
    page.after.as_deref().map_or(Ok(0), |after| {
        after
            .parse()
            .map_err(|_| StoreError::Invalid("Invalid page cursor".into()))
    })
}

const CHUNK: usize = 250;

fn placeholders(rows: usize, width: usize) -> String {
    let row = format!("({})", vec!["?"; width].join(","));
    vec![row; rows].join(",")
}

impl EpisodeStore for Connection {
    fn record(
        &self,
        scope: &Scope,
        episode: &NewEpisode,
    ) -> StoreResult<Box<dyn EpisodeWriter + '_>> {
        let sequence: i64 = self
            .query_row(
                "SELECT coalesce(max(sequence),0)+1 FROM gf_episodes WHERE repository_id=?",
                [&episode.repository],
                |r| r.get(0),
            )
            .map_err(fail)?;
        let parent = self.latest(scope, &episode.repository)?;
        self.execute(
            "INSERT INTO gf_episodes(repository_id,episode,sequence,created_at,node_count,edge_count,directed,multigraph,attributes,parent_episode) VALUES(?,?,?,?,?,?,?,?,?,?)",
            params![
                episode.repository,
                episode.episode,
                sequence,
                episode.created_at,
                episode.node_count as i64,
                episode.edge_count as i64,
                episode.directed,
                episode.multigraph,
                episode.attributes,
                parent
            ],
        )
        .map_err(fail)?;
        self.observe(
            scope,
            &episode.repository,
            &[Observation {
                episode: episode.episode.clone(),
                branch: "default".into(),
                valid_us: episode.created_us,
                recorded_us: episode.created_us,
                origin: "projection".into(),
            }],
        )?;
        self.execute(
            "UPDATE gf_unresolved_calls SET valid_to_episode=?2 WHERE repository_id=?1 AND valid_to_episode IS NULL AND episode<>?2",
            params![episode.repository, episode.episode],
        )
        .map_err(fail)?;
        let mut insert = self.batch(
            "INSERT INTO gf_unresolved_calls(repository_id,episode,caller,callee,call,created_at) VALUES",
            6,
            "",
        );
        for call in &episode.unresolved_calls {
            insert
                .push(params![
                    episode.repository,
                    episode.episode,
                    call.caller,
                    call.callee,
                    call.call,
                    episode.created_at
                ])
                .map_err(fail)?;
        }
        insert.flush().map_err(fail)?;
        self.pragma_update(None, "cache_size", -262_144)
            .map_err(fail)?;
        Ok(Box::new(Recording {
            writer: Writer::open(self, episode).map_err(fail)?,
            repository: episode.repository.clone(),
        }))
    }

    fn episode(
        &self,
        _scope: &Scope,
        repository: &str,
        episode: &str,
    ) -> StoreResult<Option<EpisodeRow>> {
        let mut select = self
            .prepare_cached(&format!(
                "SELECT {EPISODE_COLUMNS} FROM gf_episodes WHERE repository_id=? AND episode=?"
            ))
            .map_err(fail)?;
        let mut rows = select.query(params![repository, episode]).map_err(fail)?;
        rows.next()
            .map_err(fail)?
            .map(episode_row)
            .transpose()
            .map_err(fail)
    }

    fn latest(&self, _scope: &Scope, repository: &str) -> StoreResult<Option<String>> {
        let mut select = self
            .prepare_cached("SELECT episode FROM gf_episodes WHERE repository_id=? ORDER BY sequence DESC LIMIT 1")
            .map_err(fail)?;
        let mut rows = select.query([repository]).map_err(fail)?;
        rows.next()
            .map_err(fail)?
            .map(|row| row.get(0))
            .transpose()
            .map_err(fail)
    }

    fn episodes(
        &self,
        _scope: &Scope,
        repository: &str,
        page: &Page,
        budget: Budget,
    ) -> StoreResult<Listing<EpisodeRow>> {
        let limit = page.limit.min(budget.max_rows as usize);
        let mut select = self
            .prepare(&format!(
                "SELECT {EPISODE_COLUMNS} FROM gf_episodes WHERE repository_id=? AND sequence>? ORDER BY sequence LIMIT ?"
            ))
            .map_err(fail)?;
        let mut items = select
            .query_map(
                params![repository, cursor(page)?, limit as i64 + 1],
                episode_row,
            )
            .map_err(fail)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        let more = items.len() > limit;
        items.truncate(limit);
        let next = more
            .then(|| items.last().map(|row| row.sequence.to_string()))
            .flatten();
        Ok(Listing {
            items,
            next,
            truncated: None,
        })
    }

    fn nodes(
        &self,
        _scope: &Scope,
        repository: &str,
        episode: &str,
        page: &Page,
    ) -> StoreResult<Listing<StoredNode>> {
        let sequence = sequence_of(self, repository, episode)?;
        let sequences = sequences(self, repository).map_err(fail)?;
        let latest = sequences.values().copied().max() == Some(sequence);
        let mut select = self
            .prepare_cached(if latest {
                "SELECT id,node_id,attributes,valid_from_episode,valid_to_episode FROM gf_nodes WHERE repository_id=? AND valid_to_episode IS NULL AND id>? ORDER BY id LIMIT ?"
            } else {
                "SELECT id,node_id,attributes,valid_from_episode,valid_to_episode FROM gf_nodes WHERE repository_id=? AND id>? ORDER BY id LIMIT ?"
            })
            .map_err(fail)?;
        let mut rows = select
            .query(params![repository, cursor(page)?, page.limit as i64])
            .map_err(fail)?;
        let mut items = Vec::new();
        let (mut last, mut scanned) = (0i64, 0usize);
        while let Some(row) = rows.next().map_err(fail)? {
            scanned += 1;
            last = row.get(0).map_err(fail)?;
            let to: Option<String> = row.get(4).map_err(fail)?;
            if latest
                || as_of(
                    &sequences,
                    sequence,
                    column_str(row, 3).map_err(fail)?,
                    to.as_deref(),
                )
            {
                items.push(StoredNode {
                    id: row.get(1).map_err(fail)?,
                    data: row.get(2).map_err(fail)?,
                });
            }
        }
        Ok(Listing {
            items,
            next: (scanned == page.limit).then(|| last.to_string()),
            truncated: None,
        })
    }

    fn edges(
        &self,
        _scope: &Scope,
        repository: &str,
        episode: &str,
        page: &Page,
    ) -> StoreResult<Listing<StoredEdge>> {
        let sequence = sequence_of(self, repository, episode)?;
        let sequences = sequences(self, repository).map_err(fail)?;
        let latest = sequences.values().copied().max() == Some(sequence);
        let mut select = self
            .prepare_cached(if latest {
                "SELECT id,source,target,key,attributes,valid_from_episode,valid_to_episode FROM gf_edges WHERE repository_id=? AND valid_to_episode IS NULL AND id>? ORDER BY id LIMIT ?"
            } else {
                "SELECT id,source,target,key,attributes,valid_from_episode,valid_to_episode FROM gf_edges WHERE repository_id=? AND id>? ORDER BY id LIMIT ?"
            })
            .map_err(fail)?;
        let mut rows = select
            .query(params![repository, cursor(page)?, page.limit as i64])
            .map_err(fail)?;
        let mut items = Vec::new();
        let (mut last, mut scanned) = (0i64, 0usize);
        while let Some(row) = rows.next().map_err(fail)? {
            scanned += 1;
            last = row.get(0).map_err(fail)?;
            let to: Option<String> = row.get(6).map_err(fail)?;
            if latest
                || as_of(
                    &sequences,
                    sequence,
                    column_str(row, 5).map_err(fail)?,
                    to.as_deref(),
                )
            {
                items.push(StoredEdge {
                    from: row.get(1).map_err(fail)?,
                    to: row.get(2).map_err(fail)?,
                    key: row.get(3).map_err(fail)?,
                    data: row.get(4).map_err(fail)?,
                });
            }
        }
        Ok(Listing {
            items,
            next: (scanned == page.limit).then(|| last.to_string()),
            truncated: None,
        })
    }

    fn unresolved_calls(
        &self,
        _scope: &Scope,
        repository: &str,
        episode: &str,
    ) -> StoreResult<Vec<String>> {
        let mut select = self
            .prepare("SELECT call FROM gf_unresolved_calls WHERE repository_id=? AND episode=? ORDER BY id")
            .map_err(fail)?;
        select
            .query_map(params![repository, episode], |row| row.get(0))
            .map_err(fail)?
            .collect::<Result<_, _>>()
            .map_err(fail)
    }

    fn label(
        &self,
        scope: &Scope,
        repository: &str,
        episode: &str,
        name: &str,
        created_at: &str,
    ) -> StoreResult<()> {
        self.execute(
            "INSERT INTO gf_episode_labels(workspace,repo,label,episode_id,created_at) VALUES(?,?,?,?,?) \
             ON CONFLICT(workspace,repo,label) DO UPDATE SET episode_id=excluded.episode_id,created_at=excluded.created_at",
            params![scope.workspace, repository, name, episode, created_at],
        )
        .map_err(fail)?;
        Ok(())
    }

    fn labels(&self, scope: &Scope, repository: &str) -> StoreResult<Vec<EpisodeLabel>> {
        let mut select = self
            .prepare("SELECT label,episode_id,created_at FROM gf_episode_labels WHERE workspace=? AND repo=? ORDER BY label")
            .map_err(fail)?;
        select
            .query_map(params![scope.workspace, repository], |row| {
                Ok(EpisodeLabel {
                    name: row.get(0)?,
                    episode: row.get(1)?,
                    created_at: row.get(2)?,
                })
            })
            .map_err(fail)?
            .collect::<Result<_, _>>()
            .map_err(fail)
    }

    fn label_target(
        &self,
        scope: &Scope,
        repository: &str,
        name: &str,
    ) -> StoreResult<Option<String>> {
        let mut select = self
            .prepare(
                "SELECT episode_id FROM gf_episode_labels WHERE workspace=? AND repo=? AND label=?",
            )
            .map_err(fail)?;
        let mut rows = select
            .query(params![scope.workspace, repository, name])
            .map_err(fail)?;
        rows.next()
            .map_err(fail)?
            .map(|row| row.get(0))
            .transpose()
            .map_err(fail)
    }

    fn commit_episode(
        &self,
        _scope: &Scope,
        repository: &str,
        oid: &str,
    ) -> StoreResult<Option<String>> {
        let mut select = self
            .prepare("SELECT episode FROM gf_commits WHERE repository_id=? AND oid=?")
            .map_err(fail)?;
        let mut rows = select.query(params![repository, oid]).map_err(fail)?;
        rows.next()
            .map_err(fail)?
            .map(|row| row.get(0))
            .transpose()
            .map_err(fail)
    }

    fn live_edge_ids(
        &self,
        _scope: &Scope,
        repository: &str,
        edges: &[EdgeRef],
    ) -> StoreResult<Vec<Option<i64>>> {
        let mut ids: HashMap<(&str, &str, &str, &str), i64> = HashMap::new();
        let mut found = Vec::new();
        for chunk in edges.chunks(CHUNK) {
            let mut select = self
                .prepare(&format!(
                    "SELECT source,target,relation,key,id FROM gf_edges WHERE repository_id=? AND valid_to_episode IS NULL AND (source,target,relation,key) IN (VALUES {})",
                    placeholders(chunk.len(), 4)
                ))
                .map_err(fail)?;
            let mut values = vec![crate::db::ToSql::to_sql(repository).map_err(fail)?];
            for edge in chunk {
                for part in [&edge.from, &edge.to, &edge.relation, &edge.key] {
                    values.push(crate::db::ToSql::to_sql(part).map_err(fail)?);
                }
            }
            found.extend(
                select
                    .query_map(values, |row| {
                        Ok((
                            (
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, String>(3)?,
                            ),
                            row.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(fail)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(fail)?,
            );
        }
        for ((from, to, relation, key), id) in &found {
            ids.insert((from, to, relation, key), *id);
        }
        Ok(edges
            .iter()
            .map(|e| ids.get(&(&*e.from, &*e.to, &*e.relation, &*e.key)).copied())
            .collect())
    }

    fn stable_ids(
        &self,
        _scope: &Scope,
        repository: &str,
        nodes: &[String],
    ) -> StoreResult<Vec<Option<String>>> {
        let mut stable: HashMap<String, Option<String>> = HashMap::new();
        for chunk in nodes.chunks(CHUNK) {
            let mut select = self
                .prepare(&format!(
                    "SELECT node_id,stable_id FROM (SELECT node_id,json_extract(attributes,'$.stable_id') AS stable_id,row_number() OVER (PARTITION BY node_id ORDER BY id DESC) AS ordinal FROM gf_nodes WHERE repository_id=? AND node_id IN ({})) AS latest WHERE ordinal=1",
                    placeholders(chunk.len(), 1)
                ))
                .map_err(fail)?;
            let mut values = vec![crate::db::ToSql::to_sql(repository).map_err(fail)?];
            for node in chunk {
                values.push(crate::db::ToSql::to_sql(node).map_err(fail)?);
            }
            for row in select
                .query_map(values, |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })
                .map_err(fail)?
            {
                let (node, id) = row.map_err(fail)?;
                stable.insert(node, id);
            }
        }
        Ok(nodes
            .iter()
            .map(|n| stable.get(n).cloned().flatten())
            .collect())
    }

    fn record_contradictions(
        &self,
        _scope: &Scope,
        repository: &str,
        episode: &str,
        recorded_at: &str,
        contradictions: &[Contradiction],
    ) -> StoreResult<()> {
        let mut batch = self.batch(
            "INSERT INTO gf_contradictions(repository_id,episode,relation,subject,old_target,new_target,old_edge_row_id,new_edge_row_id,recorded_at) VALUES",
            9,
            "",
        );
        for c in contradictions {
            batch
                .push(params![
                    repository,
                    episode,
                    c.relation,
                    c.subject,
                    c.old_target,
                    c.new_target,
                    c.old_edge,
                    c.new_edge,
                    recorded_at
                ])
                .map_err(fail)?;
        }
        batch.flush().map_err(fail)
    }

    fn contradictions(
        &self,
        _scope: &Scope,
        repository: &str,
        episode: Option<&str>,
    ) -> StoreResult<Vec<ContradictionRow>> {
        let filter = if episode.is_some() {
            " AND episode=?"
        } else {
            ""
        };
        let mut select = self
            .prepare(&format!(
                "SELECT id,episode,relation,subject,old_target,new_target,old_edge_row_id,new_edge_row_id,recorded_at FROM gf_contradictions WHERE repository_id=?{filter} ORDER BY id"
            ))
            .map_err(fail)?;
        let mut arguments = vec![crate::db::ToSql::to_sql(repository).map_err(fail)?];
        if let Some(episode) = episode {
            arguments.push(crate::db::ToSql::to_sql(episode).map_err(fail)?);
        }
        select
            .query_map(arguments, |row| {
                Ok(ContradictionRow {
                    id: row.get(0)?,
                    episode: row.get(1)?,
                    relation: row.get(2)?,
                    subject: row.get(3)?,
                    old_target: row.get(4)?,
                    new_target: row.get(5)?,
                    old_edge: row.get(6)?,
                    new_edge: row.get(7)?,
                    recorded_at: row.get(8)?,
                })
            })
            .map_err(fail)?
            .collect::<Result<_, _>>()
            .map_err(fail)
    }

    fn snapshot_manifests(&self, _scope: &Scope, repository: &str) -> StoreResult<Vec<String>> {
        let mut select = self
            .prepare("SELECT manifest FROM repo_snapshots WHERE repository_id=? ORDER BY created_at DESC")
            .map_err(fail)?;
        select
            .query_map([repository], |row| row.get(0))
            .map_err(fail)?
            .collect::<Result<_, _>>()
            .map_err(fail)
    }
}

#[cfg(test)]
mod tests {
    use super::edge_identity;

    #[test]
    fn edge_identity_keeps_column_boundaries() {
        let mut first = Vec::new();
        let mut second = Vec::new();
        edge_identity(&mut first, "a\0b", "c", "calls", "");
        edge_identity(&mut second, "a", "b\0c", "calls", "");
        assert_ne!(first, second);
        edge_identity(&mut first, "a", "b", "calls\0", "");
        edge_identity(&mut second, "a", "b", "calls", "\0");
        assert_ne!(first, second);
    }
}
