use crate::db::{Batch, Connection, Engine, OptionalExtension, Result, params, text_array};
use graphicle_store::StoreError;
use graphicle_store::StoreResult;
use graphicle_store::dependencies::WALK_LIMIT;
use graphicle_store::dependencies::{
    Artifact, CHUNK, DependencyGraph, FILE, Freshness, GRAPH_NODE, GraphNodeDiff, INCOMPLETE,
    chunk_id, file_id, incomplete_id, node_id,
};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub(crate) fn store_error(error: crate::db::Error) -> StoreError {
    StoreError::Invalid(format!("Storage operation failed: {error}"))
}

pub(crate) fn now() -> String {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    timestamp(elapsed.as_secs() as i64, elapsed.subsec_micros())
}

fn timestamp(seconds: i64, micros: u32) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn escaped(text: &str) -> String {
    text.replace('%', "\\%").replace('_', "\\_")
}

fn record(
    db: &Connection,
    workspace: &str,
    dependent: Artifact<'_>,
    sources: &[Artifact<'_>],
) -> Result<()> {
    let stamp = now();
    for source in sources.iter().filter(|source| **source != dependent) {
        db.execute(
            "INSERT INTO gf_dependencies(workspace,dependent_kind,dependent_id,source_kind,source_id,recorded_at) VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING",
            params![workspace, dependent.0, dependent.1, source.0, source.1, stamp],
        )?;
    }
    Ok(())
}

fn forget(db: &Connection, workspace: &str, dependent: Artifact<'_>) -> Result<()> {
    db.execute(
        "DELETE FROM gf_dependencies WHERE workspace=? AND dependent_kind=? AND dependent_id=?",
        params![workspace, dependent.0, dependent.1],
    )?;
    Ok(())
}

fn mark(db: &Connection, workspace: &str, kind: &str, id: &str, reason: &str) -> Result<()> {
    db.prepare_cached(
        "INSERT INTO gf_stale(workspace,kind,id,reason,since) VALUES(?,?,?,?,?) ON CONFLICT(workspace,kind,id) DO UPDATE SET reason=excluded.reason",
    )?
    .execute(params![workspace, kind, id, reason, now()])?;
    Ok(())
}

fn clear(db: &Connection, workspace: &str, kind: &str, id: &str) -> Result<bool> {
    Ok(db.execute(
        "DELETE FROM gf_stale WHERE workspace=? AND kind=? AND id=?",
        params![workspace, kind, id],
    )? > 0)
}

fn clear_prefix(db: &Connection, workspace: &str, kind: &str, prefix: &str) -> Result<usize> {
    Ok(db.execute(
        "DELETE FROM gf_stale WHERE workspace=? AND kind=? AND id LIKE ? ESCAPE '\\'",
        params![workspace, kind, format!("{}%", escaped(prefix))],
    )?)
}

fn invalidate(
    db: &Connection,
    workspace: &str,
    source: Artifact<'_>,
    reason: &str,
) -> Result<Vec<(String, String)>> {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    seen.insert((source.0.to_string(), source.1.to_string()));
    let mut queue: VecDeque<(String, String)> = VecDeque::new();
    queue.push_back((source.0.to_string(), source.1.to_string()));
    let mut marked = Vec::new();
    let mut statement = db.prepare_cached(
        "SELECT dependent_kind,dependent_id FROM gf_dependencies WHERE workspace=? AND source_kind=? AND source_id=?",
    )?;
    while let Some((kind, id)) = queue.pop_front() {
        let dependents = statement
            .query_map(params![workspace, kind, id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>>>()?;
        for dependent in dependents {
            if !seen.insert(dependent.clone()) {
                continue;
            }
            if marked.len() >= WALK_LIMIT {
                mark(
                    db,
                    workspace,
                    INCOMPLETE,
                    &incomplete_id(source.0, source.1),
                    &format!(
                        "{reason}: the dependency walk from {} stopped at the {WALK_LIMIT}-artifact limit",
                        source.0
                    ),
                )?;
                return Ok(marked);
            }
            mark(db, workspace, &dependent.0, &dependent.1, reason)?;
            marked.push(dependent.clone());
            queue.push_back(dependent);
        }
    }
    clear(
        db,
        workspace,
        INCOMPLETE,
        &incomplete_id(source.0, source.1),
    )?;
    Ok(marked)
}

fn visible(
    db: &Connection,
    workspace: &str,
    repository: &str,
    namespace: Option<&str>,
    kind: &str,
    id: &str,
) -> Result<bool> {
    use graphicle_store::dependencies::{ANSWER, EMBEDDING, MEMORY, PRINCIPAL};
    let repo_prefix = format!("{repository}:");
    let memory_prefix = format!("{repository}:memory:");
    match kind {
        MEMORY => Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM repo_memories WHERE id=?1 AND repository_id=?2 AND memory_namespace IS NOT DISTINCT FROM ?3)",
            params![id, repository, namespace],
            |r| r.get(0),
        )?),
        EMBEDDING => match id.strip_prefix(&memory_prefix) {
            Some(memory_id) => Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM repo_memories WHERE id=?1 AND repository_id=?2 AND memory_namespace IS NOT DISTINCT FROM ?3)",
                params![memory_id, repository, namespace],
                |r| r.get(0),
            )?),
            None => Ok(true),
        },
        ANSWER => {
            if let Some(request_hash) = id.strip_prefix(&repo_prefix) {
                if db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM am_model_cache WHERE repository_id=?1 AND request_hash=?2 AND memory_namespace IS NOT DISTINCT FROM ?3)",
                    params![repository, request_hash, namespace],
                    |r| r.get(0),
                )? {
                    return Ok(true);
                }
            } else if id.contains(':') {
                return Ok(false);
            }
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM gf_dependencies d JOIN credentials cr ON cr.capability_hash=d.source_id AND cr.workspace_id=d.workspace WHERE d.workspace=?1 AND d.dependent_kind='answer' AND d.dependent_id=?2 AND d.source_kind='principal' AND cr.memory_namespace IS NOT DISTINCT FROM ?3)",
                params![workspace, id, namespace],
                |r| r.get(0),
            )? {
                return Ok(true);
            }
            if namespace.is_none() {
                return Ok(db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM gf_dependencies d JOIN workspaces w ON w.capability_hash=d.source_id AND w.id=d.workspace WHERE d.workspace=?1 AND d.dependent_kind='answer' AND d.dependent_id=?2 AND d.source_kind='principal')",
                    params![workspace, id],
                    |r| r.get(0),
                )?);
            }
            Ok(false)
        }
        PRINCIPAL => {
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE workspace_id=?1 AND capability_hash=?2 AND memory_namespace IS NOT DISTINCT FROM ?3)",
                params![workspace, id, namespace],
                |r| r.get(0),
            )? {
                return Ok(true);
            }
            if namespace.is_none() {
                return Ok(db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id=?1 AND capability_hash=?2)",
                    params![workspace, id],
                    |r| r.get(0),
                )?);
            }
            Ok(false)
        }
        _ => Ok(true),
    }
}

fn add(freshness: &mut Freshness, kind: String, count: u64, since: String) {
    freshness.stale_count += count;
    *freshness.by_kind.entry(kind).or_default() += count;
    match &freshness.oldest_since {
        Some(oldest) if *oldest <= since => {}
        _ => freshness.oldest_since = Some(since),
    }
}

fn repository_freshness(
    db: &Connection,
    workspace: &str,
    repository: &str,
    namespace: Option<&str>,
) -> Result<Freshness> {
    let pattern = format!("{}:%", escaped(repository));
    let candidates: Vec<(String, String, String)> = {
        let mut statement = db.prepare(
            "SELECT kind,id,since FROM gf_stale WHERE workspace=? AND (id LIKE ? ESCAPE '\\' OR kind IN ('answer','memory','principal','invalidation_incomplete'))",
        )?;
        let mapped = statement.query_map(params![workspace, pattern], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        mapped.collect::<Result<_>>()?
    };
    let mut freshness = Freshness::default();
    for (kind, id, since) in candidates {
        if visible(db, workspace, repository, namespace, &kind, &id)? {
            add(&mut freshness, kind, 1, since);
        }
    }
    Ok(freshness)
}

fn record_episode(db: &Connection, workspace: &str, repository: &str) -> Result<usize> {
    let mut statement = db.prepare(
        "SELECT node_id,attributes FROM gf_nodes WHERE repository_id=? AND valid_to_episode IS NULL",
    )?;
    let nodes = statement
        .query_map([repository], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>>>()?;
    clear_prefix(db, workspace, GRAPH_NODE, &format!("{repository}:"))?;
    let mut recorded = 0;
    for (node, attributes) in nodes {
        let attributes: serde_json::Value = serde_json::from_str(&attributes).unwrap_or_default();
        let Some(relpath) = attributes["relpath"].as_str().filter(|p| !p.is_empty()) else {
            continue;
        };
        let dependent = node_id(repository, &node);
        forget(db, workspace, (GRAPH_NODE, &dependent))?;
        record(
            db,
            workspace,
            (GRAPH_NODE, &dependent),
            &[(FILE, &file_id(repository, relpath))],
        )?;
        recorded += 1;
    }
    Ok(recorded)
}

fn record_nodes(
    db: &Connection,
    workspace: &str,
    repository: &str,
    diff: GraphNodeDiff<'_>,
) -> Result<usize> {
    let prefix = format!("{repository}:");
    if diff.unchanged_live {
        let mut upper = prefix.clone();
        upper.pop();
        upper.push(';');
        let indexed: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM gf_dependencies WHERE workspace=? AND dependent_kind=? AND dependent_id>=? AND dependent_id<?)",
            params![workspace, GRAPH_NODE, prefix, upper],
            |r| r.get(0),
        )?;
        if !indexed {
            return record_episode(db, workspace, repository);
        }
    }
    clear_prefix(db, workspace, GRAPH_NODE, &prefix)?;
    let stamp = now();
    let mut forgotten: Vec<String> = diff
        .closed
        .iter()
        .map(|node| node_id(repository, node))
        .collect();
    let mut sources: Vec<(String, Option<&str>)> = Vec::new();
    let mut place = HashMap::<String, usize>::new();
    for (node, relpath) in diff.inserted {
        let dependent = node_id(repository, node);
        forgotten.push(dependent.clone());
        match place.get(&dependent) {
            Some(&at) => sources[at].1 = *relpath,
            None => {
                place.insert(dependent.clone(), sources.len());
                sources.push((dependent, *relpath));
            }
        }
    }
    if db.engine() == Engine::Sqlite {
        let mut forget = db.prepare_cached(
            "DELETE FROM gf_dependencies WHERE workspace=? AND dependent_kind=? AND dependent_id=?",
        )?;
        for dependent in &forgotten {
            forget.execute(params![workspace, GRAPH_NODE, dependent])?;
        }
    }
    for chunk in forgotten
        .chunks(Batch::ROWS)
        .filter(|_| db.engine() == Engine::Postgres)
    {
        db.query_row(
            "SELECT graphicle_forget_dependents(?, ?, CAST(?::text AS text[]))",
            params![workspace, GRAPH_NODE, text_array(chunk)],
            |r| r.get::<_, i64>(0),
        )?;
    }
    let mut insert = db.batch(
        "INSERT INTO gf_dependencies(workspace,dependent_kind,dependent_id,source_kind,source_id,recorded_at) VALUES",
        6,
        " ON CONFLICT DO NOTHING",
    );
    let mut recorded = 0;
    for (dependent, relpath) in &sources {
        let Some(relpath) = relpath else {
            continue;
        };
        insert.push(params![
            workspace,
            GRAPH_NODE,
            dependent,
            FILE,
            file_id(repository, relpath),
            stamp
        ])?;
        recorded += 1;
    }
    insert.flush()?;
    Ok(recorded)
}

fn record_chunks(
    db: &Connection,
    workspace: &str,
    repository: &str,
    path: &str,
    sha256: &str,
) -> Result<usize> {
    let mut statement =
        db.prepare("SELECT line FROM repo_chunks WHERE repository_id=? AND path=? AND sha256=?")?;
    let lines = statement
        .query_map(params![repository, path, sha256], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>>>()?;
    let file = file_id(repository, path);
    for line in &lines {
        let chunk = chunk_id(repository, path, *line);
        record(db, workspace, (CHUNK, &chunk), &[(FILE, &file)])?;
        clear(db, workspace, CHUNK, &chunk)?;
    }
    Ok(lines.len())
}

impl DependencyGraph for Connection {
    fn record_dependencies(
        &self,
        workspace: &str,
        dependent: Artifact<'_>,
        sources: &[Artifact<'_>],
    ) -> StoreResult<()> {
        record(self, workspace, dependent, sources).map_err(store_error)
    }

    fn replace_dependencies(
        &self,
        workspace: &str,
        dependent: Artifact<'_>,
        sources: &[Artifact<'_>],
    ) -> StoreResult<()> {
        forget(self, workspace, dependent)
            .and_then(|()| record(self, workspace, dependent, sources))
            .map_err(store_error)
    }

    fn forget_dependent(&self, workspace: &str, dependent: Artifact<'_>) -> StoreResult<()> {
        forget(self, workspace, dependent).map_err(store_error)
    }

    fn mark_stale(&self, workspace: &str, artifact: Artifact<'_>, reason: &str) -> StoreResult<()> {
        mark(self, workspace, artifact.0, artifact.1, reason).map_err(store_error)
    }

    fn invalidate_sources(
        &self,
        workspace: &str,
        sources: &[Artifact<'_>],
        reason: &str,
    ) -> StoreResult<Vec<(String, String)>> {
        let mut marked = Vec::new();
        for source in sources {
            marked.extend(invalidate(self, workspace, *source, reason).map_err(store_error)?);
        }
        Ok(marked)
    }

    fn is_stale(&self, workspace: &str, artifact: Artifact<'_>) -> StoreResult<bool> {
        self.query_row(
            "SELECT 1 FROM gf_stale WHERE workspace=? AND kind=? AND id=?",
            params![workspace, artifact.0, artifact.1],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
        .map_err(store_error)
    }

    fn clear_stale(&self, workspace: &str, artifact: Artifact<'_>) -> StoreResult<bool> {
        clear(self, workspace, artifact.0, artifact.1).map_err(store_error)
    }

    fn clear_stale_prefix(&self, workspace: &str, kind: &str, prefix: &str) -> StoreResult<usize> {
        clear_prefix(self, workspace, kind, prefix).map_err(store_error)
    }

    fn freshness(&self, workspace: &str) -> StoreResult<Freshness> {
        let summarize = || -> Result<Freshness> {
            let mut statement = self.prepare(
                "SELECT kind,count(*),min(since) FROM gf_stale WHERE workspace=? GROUP BY kind",
            )?;
            let mut freshness = Freshness::default();
            for row in statement.query_map([workspace], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })? {
                let (kind, count, since) = row?;
                add(
                    &mut freshness,
                    kind,
                    u64::try_from(count).unwrap_or(0),
                    since,
                );
            }
            Ok(freshness)
        };
        summarize().map_err(store_error)
    }

    fn repository_freshness(
        &self,
        workspace: &str,
        repository: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Freshness> {
        repository_freshness(self, workspace, repository, namespace).map_err(store_error)
    }

    fn workspace_of(&self, repository: &str) -> StoreResult<String> {
        self.query_row(
            "SELECT workspace_id FROM repo_projects WHERE id=?",
            [repository],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map(Option::unwrap_or_default)
        .map_err(store_error)
    }

    fn record_graph_episode(&self, workspace: &str, repository: &str) -> StoreResult<usize> {
        record_episode(self, workspace, repository).map_err(store_error)
    }

    fn record_graph_nodes(
        &self,
        workspace: &str,
        repository: &str,
        diff: GraphNodeDiff<'_>,
    ) -> StoreResult<usize> {
        record_nodes(self, workspace, repository, diff).map_err(store_error)
    }

    fn record_file_chunks(
        &self,
        workspace: &str,
        repository: &str,
        path: &str,
        sha256: &str,
    ) -> StoreResult<usize> {
        record_chunks(self, workspace, repository, path, sha256).map_err(store_error)
    }
}

#[cfg(test)]
mod tests {
    use super::timestamp;

    #[test]
    fn timestamps_are_rfc3339_microseconds() {
        assert_eq!(timestamp(0, 0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(timestamp(1_782_000_123, 42), "2026-06-21T00:02:03.000042Z");
        assert_eq!(timestamp(951_782_400, 5), "2000-02-29T00:00:00.000005Z");
    }
}
