use crate::db::{Batch, Connection, Engine, OptionalExtension, Result, params, text_array};
use graphicle_store::StoreError;
use graphicle_store::StoreResult;
use graphicle_store::dependencies::WALK_LIMIT;
use graphicle_store::dependencies::{
    Artifact, CHUNK, DependencyGraph, FILE, Freshness, GRAPH_NODE, GraphNodeDiff, INCOMPLETE,
    chunk_id, file_id, incomplete_id, node_id,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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

fn next_prefix(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let mut code = last as u32;
        loop {
            code += 1;
            if code > 0x10FFFF {
                break;
            }
            if let Some(next) = char::from_u32(code) {
                let mut out: String = chars.into_iter().collect();
                out.push(next);
                return Some(out);
            }
        }
    }
    None
}

fn id_list(db: &Connection, chunk: &[impl AsRef<str> + serde::Serialize]) -> String {
    if db.engine() == Engine::Sqlite {
        serde_json::json!(chunk).to_string()
    } else {
        text_array(chunk)
    }
}

fn clear_prefix(db: &Connection, workspace: &str, kind: &str, prefix: &str) -> Result<usize> {
    if let Some(upper) = next_prefix(prefix) {
        let sql = if db.engine() == Engine::Postgres {
            "DELETE FROM gf_stale WHERE workspace=? AND kind=? AND id COLLATE \"C\" >= ? AND id COLLATE \"C\" < ?"
        } else {
            "DELETE FROM gf_stale WHERE workspace=? AND kind=? AND id >= ? AND id < ?"
        };
        return Ok(db.execute(sql, params![workspace, kind, prefix, upper])?);
    }
    Ok(db.execute(
        "DELETE FROM gf_stale WHERE workspace=? AND kind=? AND id LIKE ? ESCAPE '\\'",
        params![workspace, kind, format!("{}%", escaped(prefix))],
    )?)
}

fn clear_many(db: &Connection, workspace: &str, kind: &str, ids: &[&str]) -> Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let sql = if db.engine() == Engine::Sqlite {
        "DELETE FROM gf_stale WHERE workspace=? AND kind=? AND id IN (SELECT value FROM json_each(?))"
    } else {
        "DELETE FROM gf_stale WHERE workspace=? AND kind=? AND id = ANY(CAST(?::text AS text[]))"
    };
    let mut statement = db.prepare_cached(sql)?;
    let mut removed = 0usize;
    for chunk in ids.chunks(Batch::ROWS) {
        removed += statement.execute(params![workspace, kind, id_list(db, chunk)])?;
    }
    Ok(removed)
}

fn forget_many(db: &Connection, workspace: &str, kind: &str, ids: &[&str]) -> Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let sql = if db.engine() == Engine::Sqlite {
        "DELETE FROM gf_dependencies WHERE workspace=? AND dependent_kind=? AND dependent_id IN (SELECT value FROM json_each(?))"
    } else {
        "DELETE FROM gf_dependencies WHERE workspace=? AND dependent_kind=? AND dependent_id = ANY(CAST(?::text AS text[]))"
    };
    let mut statement = db.prepare_cached(sql)?;
    let mut removed = 0usize;
    for chunk in ids.chunks(Batch::ROWS) {
        removed += statement.execute(params![workspace, kind, id_list(db, chunk)])?;
    }
    Ok(removed)
}

fn invalidate(
    db: &Connection,
    workspace: &str,
    source: Artifact<'_>,
    reason: &str,
) -> Result<Vec<(String, String)>> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    seen.insert((source.0.to_string(), source.1.to_string()));
    let mut frontier: Vec<(String, String)> = vec![(source.0.to_string(), source.1.to_string())];
    let mut marked: Vec<(String, String)> = Vec::new();
    let mut overflow = false;

    let query = if db.engine() == Engine::Sqlite {
        "SELECT dependent_kind,dependent_id FROM gf_dependencies WHERE workspace=? AND source_kind=? AND source_id IN (SELECT value FROM json_each(?))"
    } else {
        "SELECT dependent_kind,dependent_id FROM gf_dependencies WHERE workspace=? AND source_kind=? AND source_id = ANY(CAST(?::text AS text[]))"
    };
    {
        let mut statement = db.prepare_cached(query)?;
        while !frontier.is_empty() && !overflow {
            let mut by_kind: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (kind, id) in frontier {
                by_kind.entry(kind).or_default().push(id);
            }
            let mut next_frontier: Vec<(String, String)> = Vec::new();
            'walk: for (kind, ids) in &by_kind {
                for chunk in ids.chunks(Batch::ROWS) {
                    let mut rows = statement.query(params![workspace, kind, id_list(db, chunk)])?;
                    while let Some(row) = rows.next()? {
                        let dep = (row.get::<_, String>(0)?, row.get::<_, String>(1)?);
                        if !seen.insert(dep.clone()) {
                            continue;
                        }
                        if marked.len() >= WALK_LIMIT {
                            overflow = true;
                            break 'walk;
                        }
                        marked.push(dep.clone());
                        next_frontier.push(dep);
                    }
                }
            }
            frontier = next_frontier;
        }
    }

    if !marked.is_empty() {
        let stamp = now();
        let mut batch = db.batch(
            "INSERT INTO gf_stale(workspace,kind,id,reason,since) VALUES",
            5,
            " ON CONFLICT(workspace,kind,id) DO UPDATE SET reason=excluded.reason",
        );
        for (kind, id) in &marked {
            batch.push(params![workspace, kind, id, reason, stamp])?;
        }
        batch.flush()?;
    }
    if overflow {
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
    } else {
        clear(
            db,
            workspace,
            INCOMPLETE,
            &incomplete_id(source.0, source.1),
        )?;
    }
    Ok(marked)
}

fn files_changed(
    db: &Connection,
    workspace: &str,
    repository: &str,
    paths: &[&str],
    reason: &str,
) -> Result<Vec<(String, String)>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> = paths.iter().map(|p| file_id(repository, p)).collect();
    let query = if db.engine() == Engine::Sqlite {
        "SELECT DISTINCT source_id FROM gf_dependencies WHERE workspace=? AND source_kind=? AND source_id IN (SELECT value FROM json_each(?))"
    } else {
        "SELECT DISTINCT source_id FROM gf_dependencies WHERE workspace=? AND source_kind=? AND source_id = ANY(CAST(?::text AS text[]))"
    };
    let mut with_dependents: BTreeSet<String> = BTreeSet::new();
    {
        let mut statement = db.prepare_cached(query)?;
        for chunk in ids.chunks(Batch::ROWS) {
            let mut rows = statement.query(params![workspace, FILE, id_list(db, chunk)])?;
            while let Some(row) = rows.next()? {
                with_dependents.insert(row.get::<_, String>(0)?);
            }
        }
    }
    let mut marked = Vec::new();
    let mut without_dependents: Vec<&str> = Vec::new();
    for id in &ids {
        if with_dependents.contains(id) {
            marked.extend(invalidate(db, workspace, (FILE, id), reason)?);
        } else {
            without_dependents.push(id.as_str());
        }
    }
    clear_many(db, workspace, INCOMPLETE, &without_dependents)?;
    marked.sort();
    marked.dedup();
    Ok(marked)
}

fn collect_matching_ids_2(
    db: &Connection,
    sqlite_sql: &str,
    pg_sql: &str,
    p1: &str,
    p2: Option<&str>,
    items: &[&str],
) -> Result<HashSet<String>> {
    let mut found = HashSet::new();
    if items.is_empty() {
        return Ok(found);
    }
    let mut unique: Vec<&str> = items.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut statement = db.prepare_cached(if db.engine() == Engine::Sqlite {
        sqlite_sql
    } else {
        pg_sql
    })?;
    for chunk in unique.chunks(Batch::ROWS) {
        let mut rows = statement.query(params![p1, p2, id_list(db, chunk)])?;
        while let Some(row) = rows.next()? {
            found.insert(row.get::<_, String>(0)?);
        }
    }
    Ok(found)
}

fn collect_matching_ids_1(
    db: &Connection,
    sqlite_sql: &str,
    pg_sql: &str,
    p1: &str,
    items: &[&str],
) -> Result<HashSet<String>> {
    let mut found = HashSet::new();
    if items.is_empty() {
        return Ok(found);
    }
    let mut unique: Vec<&str> = items.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut statement = db.prepare_cached(if db.engine() == Engine::Sqlite {
        sqlite_sql
    } else {
        pg_sql
    })?;
    for chunk in unique.chunks(Batch::ROWS) {
        let mut rows = statement.query(params![p1, id_list(db, chunk)])?;
        while let Some(row) = rows.next()? {
            found.insert(row.get::<_, String>(0)?);
        }
    }
    Ok(found)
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
    use graphicle_store::dependencies::{ANSWER, EMBEDDING, MEMORY, PRINCIPAL};
    let prefix = format!("{repository}:");
    let candidates: Vec<(String, String, String)> = if let Some(upper) = next_prefix(&prefix) {
        let sql = if db.engine() == Engine::Postgres {
            "SELECT kind,id,since FROM gf_stale WHERE workspace=?1 AND ((id COLLATE \"C\" >= ?2 AND id COLLATE \"C\" < ?3) OR kind IN ('answer','memory','principal','invalidation_incomplete'))"
        } else {
            "SELECT kind,id,since FROM gf_stale WHERE workspace=?1 AND ((id >= ?2 AND id < ?3) OR kind IN ('answer','memory','principal','invalidation_incomplete'))"
        };
        let mut statement = db.prepare_cached(sql)?;
        let mapped = statement.query_map(params![workspace, prefix, upper], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        mapped.collect::<Result<_>>()?
    } else {
        let pattern = format!("{}:%", escaped(repository));
        let mut statement = db.prepare_cached(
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

    let repo_prefix = format!("{repository}:");
    let memory_prefix = format!("{repository}:memory:");
    let mut memory_ids: Vec<&str> = Vec::new();
    let mut answer_hashes: Vec<&str> = Vec::new();
    let mut answer_dep_ids: Vec<&str> = Vec::new();
    let mut principal_ids: Vec<&str> = Vec::new();
    for (kind, id, _) in &candidates {
        match kind.as_str() {
            MEMORY => memory_ids.push(id.as_str()),
            EMBEDDING => {
                if let Some(memory_id) = id.strip_prefix(&memory_prefix) {
                    memory_ids.push(memory_id);
                }
            }
            ANSWER => {
                if let Some(request_hash) = id.strip_prefix(&repo_prefix) {
                    answer_hashes.push(request_hash);
                    answer_dep_ids.push(id.as_str());
                } else if !id.contains(':') {
                    answer_dep_ids.push(id.as_str());
                }
            }
            PRINCIPAL => principal_ids.push(id.as_str()),
            _ => {}
        }
    }

    let visible_memories = collect_matching_ids_2(
        db,
        "SELECT id FROM repo_memories WHERE repository_id=?1 AND memory_namespace IS NOT DISTINCT FROM ?2 AND id IN (SELECT value FROM json_each(?3))",
        "SELECT id FROM repo_memories WHERE repository_id=?1 AND memory_namespace IS NOT DISTINCT FROM ?2 AND id = ANY(CAST(?3::text AS text[]))",
        repository,
        namespace,
        &memory_ids,
    )?;
    let visible_answer_hashes = collect_matching_ids_2(
        db,
        "SELECT request_hash FROM am_model_cache WHERE repository_id=?1 AND memory_namespace IS NOT DISTINCT FROM ?2 AND request_hash IN (SELECT value FROM json_each(?3))",
        "SELECT request_hash FROM am_model_cache WHERE repository_id=?1 AND memory_namespace IS NOT DISTINCT FROM ?2 AND request_hash = ANY(CAST(?3::text AS text[]))",
        repository,
        namespace,
        &answer_hashes,
    )?;
    let remaining_answer_deps: Vec<&str> = answer_dep_ids
        .into_iter()
        .filter(|id| {
            !id.strip_prefix(&repo_prefix)
                .is_some_and(|h| visible_answer_hashes.contains(h))
        })
        .collect();
    let mut visible_answer_deps = collect_matching_ids_2(
        db,
        "SELECT d.dependent_id FROM gf_dependencies d JOIN credentials cr ON cr.capability_hash=d.source_id AND cr.workspace_id=d.workspace WHERE d.workspace=?1 AND d.dependent_kind='answer' AND d.source_kind='principal' AND cr.memory_namespace IS NOT DISTINCT FROM ?2 AND d.dependent_id IN (SELECT value FROM json_each(?3))",
        "SELECT d.dependent_id FROM gf_dependencies d JOIN credentials cr ON cr.capability_hash=d.source_id AND cr.workspace_id=d.workspace WHERE d.workspace=?1 AND d.dependent_kind='answer' AND d.source_kind='principal' AND cr.memory_namespace IS NOT DISTINCT FROM ?2 AND d.dependent_id = ANY(CAST(?3::text AS text[]))",
        workspace,
        namespace,
        &remaining_answer_deps,
    )?;
    if namespace.is_none() {
        let remaining_ws_answers: Vec<&str> = remaining_answer_deps
            .into_iter()
            .filter(|id| !visible_answer_deps.contains(*id))
            .collect();
        visible_answer_deps.extend(collect_matching_ids_1(
            db,
            "SELECT d.dependent_id FROM gf_dependencies d JOIN workspaces w ON w.capability_hash=d.source_id AND w.id=d.workspace WHERE d.workspace=?1 AND d.dependent_kind='answer' AND d.source_kind='principal' AND d.dependent_id IN (SELECT value FROM json_each(?2))",
            "SELECT d.dependent_id FROM gf_dependencies d JOIN workspaces w ON w.capability_hash=d.source_id AND w.id=d.workspace WHERE d.workspace=?1 AND d.dependent_kind='answer' AND d.source_kind='principal' AND d.dependent_id = ANY(CAST(?2::text AS text[]))",
            workspace,
            &remaining_ws_answers,
        )?);
    }
    let mut visible_principals = collect_matching_ids_2(
        db,
        "SELECT capability_hash FROM credentials WHERE workspace_id=?1 AND memory_namespace IS NOT DISTINCT FROM ?2 AND capability_hash IN (SELECT value FROM json_each(?3))",
        "SELECT capability_hash FROM credentials WHERE workspace_id=?1 AND memory_namespace IS NOT DISTINCT FROM ?2 AND capability_hash = ANY(CAST(?3::text AS text[]))",
        workspace,
        namespace,
        &principal_ids,
    )?;
    if namespace.is_none() {
        let remaining_ws_principals: Vec<&str> = principal_ids
            .into_iter()
            .filter(|id| !visible_principals.contains(*id))
            .collect();
        visible_principals.extend(collect_matching_ids_1(
            db,
            "SELECT capability_hash FROM workspaces WHERE id=?1 AND capability_hash IN (SELECT value FROM json_each(?2))",
            "SELECT capability_hash FROM workspaces WHERE id=?1 AND capability_hash = ANY(CAST(?2::text AS text[]))",
            workspace,
            &remaining_ws_principals,
        )?);
    }

    let mut freshness = Freshness::default();
    for (kind, id, since) in candidates {
        let visible = match kind.as_str() {
            MEMORY => visible_memories.contains(&id),
            EMBEDDING => match id.strip_prefix(&memory_prefix) {
                Some(memory_id) => visible_memories.contains(memory_id),
                None => true,
            },
            ANSWER => {
                if let Some(request_hash) = id.strip_prefix(&repo_prefix) {
                    visible_answer_hashes.contains(request_hash)
                        || visible_answer_deps.contains(&id)
                } else if id.contains(':') {
                    false
                } else {
                    visible_answer_deps.contains(&id)
                }
            }
            PRINCIPAL => visible_principals.contains(&id),
            _ => true,
        };
        if visible {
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
    let mut entries: Vec<(String, String)> = Vec::new();
    for (node, attributes) in nodes {
        let attributes: serde_json::Value = serde_json::from_str(&attributes).unwrap_or_default();
        let Some(relpath) = attributes["relpath"].as_str().filter(|p| !p.is_empty()) else {
            continue;
        };
        entries.push((node_id(repository, &node), file_id(repository, relpath)));
    }
    if entries.is_empty() {
        return Ok(0);
    }
    let dependents: Vec<&str> = entries.iter().map(|(d, _)| d.as_str()).collect();
    forget_many(db, workspace, GRAPH_NODE, &dependents)?;
    let stamp = now();
    let mut insert = db.batch(
        "INSERT INTO gf_dependencies(workspace,dependent_kind,dependent_id,source_kind,source_id,recorded_at) VALUES",
        6,
        " ON CONFLICT DO NOTHING",
    );
    for (dependent, file) in &entries {
        insert.push(params![workspace, GRAPH_NODE, dependent, FILE, file, stamp])?;
    }
    insert.flush()?;
    Ok(entries.len())
}

fn record_nodes(
    db: &Connection,
    workspace: &str,
    repository: &str,
    diff: GraphNodeDiff<'_>,
) -> Result<usize> {
    let prefix = format!("{repository}:");
    if diff.unchanged_live {
        let indexed: bool = match (db.engine(), next_prefix(&prefix)) {
            (Engine::Sqlite, Some(upper)) => db.query_row(
                "SELECT EXISTS(SELECT 1 FROM gf_dependencies WHERE workspace=? AND dependent_kind=? AND dependent_id>=? AND dependent_id<?)",
                params![workspace, GRAPH_NODE, prefix, upper],
                |r| r.get(0),
            )?,
            (Engine::Postgres, Some(upper)) => db.query_row(
                "SELECT EXISTS(SELECT 1 FROM gf_dependencies WHERE workspace=?1 AND dependent_kind=?2 AND dependent_id COLLATE \"C\" >= ?3 AND dependent_id COLLATE \"C\" < ?4)",
                params![workspace, GRAPH_NODE, prefix, upper],
                |r| r.get(0),
            )?,
            (Engine::Sqlite, None) => db.query_row(
                "SELECT EXISTS(SELECT 1 FROM gf_dependencies WHERE workspace=? AND dependent_kind=? AND dependent_id>=?)",
                params![workspace, GRAPH_NODE, prefix],
                |r| r.get(0),
            )?,
            (Engine::Postgres, None) => db.query_row(
                "SELECT EXISTS(SELECT 1 FROM gf_dependencies WHERE workspace=?1 AND dependent_kind=?2 AND dependent_id COLLATE \"C\" >= ?3)",
                params![workspace, GRAPH_NODE, prefix],
                |r| r.get(0),
            )?,
        };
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
    record_repository_chunks(db, workspace, repository, &[(path, sha256)])
}

fn record_repository_chunks(
    db: &Connection,
    workspace: &str,
    repository: &str,
    files: &[(&str, &str)],
) -> Result<usize> {
    if files.is_empty() {
        return Ok(0);
    }
    let wanted: BTreeMap<&str, &str> = files.iter().copied().collect();
    let paths: Vec<&str> = wanted.keys().copied().collect();
    let mut entries: Vec<(String, String)> = Vec::new();
    let query = if db.engine() == Engine::Sqlite {
        "SELECT path,sha256,line FROM repo_chunks WHERE repository_id=? AND path IN (SELECT value FROM json_each(?))"
    } else {
        "SELECT path,sha256,line FROM repo_chunks WHERE repository_id=? AND path = ANY(CAST(?::text AS text[]))"
    };
    {
        let mut statement = db.prepare_cached(query)?;
        for chunk in paths.chunks(Batch::ROWS) {
            let mut rows = statement.query(params![repository, id_list(db, chunk)])?;
            while let Some(row) = rows.next()? {
                let path: String = row.get(0)?;
                let sha: String = row.get(1)?;
                let line: i64 = row.get(2)?;
                if wanted.get(path.as_str()).copied() == Some(sha.as_str()) {
                    entries.push((
                        chunk_id(repository, &path, line),
                        file_id(repository, &path),
                    ));
                }
            }
        }
    }
    let file_ids: Vec<String> = paths.iter().map(|p| file_id(repository, p)).collect();
    let existing_query = if db.engine() == Engine::Sqlite {
        "SELECT dependent_id FROM gf_dependencies WHERE workspace=? AND source_kind=? AND dependent_kind=? AND source_id IN (SELECT value FROM json_each(?))"
    } else {
        "SELECT dependent_id FROM gf_dependencies WHERE workspace=? AND source_kind=? AND dependent_kind=? AND source_id = ANY(CAST(?::text AS text[]))"
    };
    let mut gone: BTreeSet<String> = BTreeSet::new();
    {
        let mut statement = db.prepare_cached(existing_query)?;
        for chunk in file_ids.chunks(Batch::ROWS) {
            let mut rows = statement.query(params![workspace, FILE, CHUNK, id_list(db, chunk)])?;
            while let Some(row) = rows.next()? {
                gone.insert(row.get::<_, String>(0)?);
            }
        }
    }
    for (chunk, _) in &entries {
        gone.remove(chunk);
    }
    if !entries.is_empty() {
        let stamp = now();
        let mut insert = db.batch(
            "INSERT INTO gf_dependencies(workspace,dependent_kind,dependent_id,source_kind,source_id,recorded_at) VALUES",
            6,
            " ON CONFLICT DO NOTHING",
        );
        let mut chunk_ids: Vec<&str> = Vec::with_capacity(entries.len());
        for (chunk, file) in &entries {
            insert.push(params![workspace, CHUNK, chunk, FILE, file, stamp])?;
            chunk_ids.push(chunk.as_str());
        }
        insert.flush()?;
        clear_many(db, workspace, CHUNK, &chunk_ids)?;
    }
    if !gone.is_empty() {
        let gone_ids: Vec<&str> = gone.iter().map(String::as_str).collect();
        forget_many(db, workspace, CHUNK, &gone_ids)?;
        clear_many(db, workspace, CHUNK, &gone_ids)?;
    }
    Ok(entries.len())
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

    fn record_repository_file_chunks(
        &self,
        workspace: &str,
        repository: &str,
        files: &[(&str, &str)],
    ) -> StoreResult<usize> {
        record_repository_chunks(self, workspace, repository, files).map_err(store_error)
    }

    fn clear_stale_many(&self, workspace: &str, kind: &str, ids: &[&str]) -> StoreResult<usize> {
        clear_many(self, workspace, kind, ids).map_err(store_error)
    }

    fn forget_dependents_many(
        &self,
        workspace: &str,
        dependent_kind: &str,
        dependent_ids: &[&str],
    ) -> StoreResult<usize> {
        forget_many(self, workspace, dependent_kind, dependent_ids).map_err(store_error)
    }

    fn has_stale_prefix(&self, workspace: &str, kind: &str, prefix: &str) -> StoreResult<bool> {
        self.query_row(
            "SELECT EXISTS(SELECT 1 FROM gf_stale WHERE workspace=? AND kind=? AND substr(id,1,length(?))=?)",
            params![workspace, kind, prefix, prefix],
            |r| r.get(0),
        )
        .map_err(store_error)
    }

    fn files_changed(
        &self,
        workspace: &str,
        repository: &str,
        paths: &[&str],
        reason: &str,
    ) -> StoreResult<Vec<(String, String)>> {
        files_changed(self, workspace, repository, paths, reason).map_err(store_error)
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
