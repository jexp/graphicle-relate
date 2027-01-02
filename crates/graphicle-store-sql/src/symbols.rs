use crate::db::{Connection, Params, Result, params};
use crate::dependencies::{now, store_error};
use graphicle_store::StoreResult;
use graphicle_store::symbols::{
    PendingPin, PinOutcome, PinRow, QuoteSpan, RetrievalFacts, ShiftProbe, SymbolHead, SymbolIndex,
};
use std::collections::{BTreeSet, HashMap, HashSet};

const COLUMNS: &str =
    "stable_id,revision,relpath,qualified_name,kind,ordinal,node_id,line_start,line_next,sha256";

fn json_list(values: &BTreeSet<String>) -> String {
    serde_json::json!(values).to_string()
}

fn select(db: &Connection, filter: &str, arguments: impl Params) -> Result<Vec<SymbolHead>> {
    let mut statement = db.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM gf_symbol_heads WHERE {filter}"
    ))?;
    let found = statement.query_map(arguments, |row| {
        Ok(SymbolHead {
            stable_id: row.get(0)?,
            revision: row.get(1)?,
            relpath: row.get(2)?,
            qualified_name: row.get(3)?,
            kind: row.get(4)?,
            ordinal: row.get::<_, i64>(5)?.max(0) as usize,
            node_id: row.get(6)?,
            line_start: row.get::<_, i64>(7)?.max(1) as usize,
            line_next: row.get::<_, Option<i64>>(8)?.map(|n| n.max(1) as usize),
            sha256: row.get(9)?,
        })
    })?;
    found.collect()
}

fn tail(qualified: &str) -> &str {
    qualified.rsplit('.').next().unwrap_or(qualified)
}

fn replace(
    db: &Connection,
    repository: &str,
    episode: &str,
    new: &[SymbolHead],
    owners: Option<&BTreeSet<String>>,
) -> Result<()> {
    let old = match owners {
        Some(owners) => {
            let owners = json_list(owners);
            let old = select(
                db,
                "repository_id=?1 AND relpath IN (SELECT value FROM json_each(?2))",
                params![repository, owners],
            )?;
            db.execute(
                "DELETE FROM gf_symbol_heads WHERE repository_id=?1 AND relpath IN (SELECT value FROM json_each(?2))",
                params![repository, owners],
            )?;
            old
        }
        None => {
            let old = select(db, "repository_id=?1", params![repository])?;
            db.execute(
                "DELETE FROM gf_symbol_heads WHERE repository_id=?",
                [repository],
            )?;
            old
        }
    };
    let mut last: HashMap<&str, usize> = HashMap::new();
    for (at, row) in new.iter().enumerate() {
        last.insert(row.stable_id.as_str(), at);
    }
    let mut insert = db.batch(
        "INSERT INTO gf_symbol_heads(repository_id,stable_id,revision,relpath,qualified_name,kind,ordinal,node_id,line_start,line_next,sha256) VALUES",
        11,
        " ON CONFLICT(repository_id,stable_id) DO UPDATE SET revision=excluded.revision,relpath=excluded.relpath,qualified_name=excluded.qualified_name,kind=excluded.kind,ordinal=excluded.ordinal,node_id=excluded.node_id,line_start=excluded.line_start,line_next=excluded.line_next,sha256=excluded.sha256",
    );
    let mut written: HashSet<&str> = HashSet::new();
    for row in new {
        if !written.insert(row.stable_id.as_str()) {
            continue;
        }
        let row = &new[last[row.stable_id.as_str()]];
        insert.push(params![
            repository,
            row.stable_id,
            row.revision,
            row.relpath,
            row.qualified_name,
            row.kind,
            row.ordinal as i64,
            row.node_id,
            row.line_start as i64,
            row.line_next.map(|n| n as i64),
            row.sha256
        ])?;
    }
    insert.flush()?;
    record_moves(db, repository, episode, &old, new)?;
    db.execute(
        "INSERT INTO gf_symbol_state(repository_id,episode,updated_at) VALUES(?,?,?) ON CONFLICT(repository_id) DO UPDATE SET episode=excluded.episode,updated_at=excluded.updated_at",
        params![repository, episode, now()],
    )?;
    Ok(())
}

type MoveKey<'a> = (&'a str, &'a str, &'a str);

fn move_key(row: &SymbolHead) -> MoveKey<'_> {
    (&row.revision, &row.kind, tail(&row.qualified_name))
}

fn record_moves(
    db: &Connection,
    repository: &str,
    episode: &str,
    old: &[SymbolHead],
    new: &[SymbolHead],
) -> Result<()> {
    let old_ids: HashSet<&str> = old.iter().map(|r| r.stable_id.as_str()).collect();
    let new_ids: HashSet<&str> = new.iter().map(|r| r.stable_id.as_str()).collect();
    let mut left: HashMap<MoveKey<'_>, Vec<&SymbolHead>> = HashMap::new();
    for row in old
        .iter()
        .filter(|r| !new_ids.contains(r.stable_id.as_str()))
    {
        left.entry(move_key(row)).or_default().push(row);
    }
    let mut arrived: HashMap<MoveKey<'_>, Vec<&SymbolHead>> = HashMap::new();
    for row in new
        .iter()
        .filter(|r| !old_ids.contains(r.stable_id.as_str()))
    {
        arrived.entry(move_key(row)).or_default().push(row);
    }
    let stamp = now();
    let mut insert = db.prepare_cached(
        "INSERT INTO gf_symbol_moves(repository_id,from_stable_id,to_stable_id,revision,episode,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(repository_id,from_stable_id) DO UPDATE SET to_stable_id=excluded.to_stable_id,revision=excluded.revision,episode=excluded.episode,created_at=excluded.created_at",
    )?;
    for (key, from) in &left {
        if let (1, Some(to)) = (from.len(), arrived.get(key).filter(|to| to.len() == 1)) {
            insert.execute(params![
                repository,
                from[0].stable_id,
                to[0].stable_id,
                from[0].revision,
                episode,
                stamp
            ])?;
        }
    }
    db.execute(
        "DELETE FROM gf_symbol_moves WHERE repository_id=?1 AND from_stable_id IN (SELECT stable_id FROM gf_symbol_heads WHERE repository_id=?1)",
        [repository],
    )?;
    Ok(())
}

const UPDATE_PIN: &str = "UPDATE gf_symbol_pins SET state='pinned',covered=?7,symbols=?8,episode=?9,pinned_at=?10 WHERE repository_id=?1 AND memory_id=?2 AND relpath=?3 AND sha256=?4 AND byte_start=?5 AND byte_end=?6 AND state='pending'";

fn pending(db: &Connection, repository: &str) -> Result<Vec<PendingPin>> {
    let mut statement = db.prepare(
        "SELECT memory_id,relpath,sha256,byte_start,byte_end FROM gf_symbol_pins WHERE repository_id=? AND state='pending'",
    )?;
    let waiting = statement
        .query_map([repository], |r| {
            Ok((
                r.get::<_, String>(0)?,
                QuoteSpan {
                    relpath: r.get(1)?,
                    sha256: r.get(2)?,
                    byte_start: r.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as usize,
                    byte_end: r.get::<_, Option<i64>>(4)?.unwrap_or(0).max(0) as usize,
                },
            ))
        })?
        .collect::<Result<Vec<_>>>()?;
    let mut out = Vec::with_capacity(waiting.len());
    for (memory, span) in waiting {
        let twin = db
            .prepare_cached(
                "SELECT covered,symbols,episode FROM gf_symbol_pins WHERE repository_id=? AND relpath=? AND sha256=? AND byte_start=? AND byte_end=? AND state='pinned' LIMIT 1",
            )?
            .query_map(
                params![
                    repository,
                    span.relpath,
                    span.sha256,
                    span.byte_start as i64,
                    span.byte_end as i64
                ],
                |r| {
                    Ok(PinOutcome {
                        covered: r.get::<_, Option<i64>>(0)? == Some(1),
                        symbols: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        episode: r.get(2)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>>>()?
            .pop();
        out.push(PendingPin { memory, span, twin });
    }
    Ok(out)
}

fn pin(
    db: &Connection,
    repository: &str,
    pins: &[(String, QuoteSpan, PinOutcome)],
) -> Result<usize> {
    let stamp = now();
    let mut pinned = 0;
    for (memory, span, outcome) in pins {
        pinned += db.execute(
            UPDATE_PIN,
            params![
                repository,
                memory,
                span.relpath,
                span.sha256,
                span.byte_start as i64,
                span.byte_end as i64,
                i64::from(outcome.covered),
                outcome.symbols,
                outcome.episode,
                stamp
            ],
        )?;
    }
    Ok(pinned)
}

impl SymbolIndex for Connection {
    fn heads_by_ids(
        &self,
        repository: &str,
        ids: &BTreeSet<String>,
    ) -> StoreResult<Vec<SymbolHead>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        select(
            self,
            "repository_id=?1 AND stable_id IN (SELECT value FROM json_each(?2))",
            params![repository, json_list(ids)],
        )
        .map_err(store_error)
    }

    fn heads_in_files(
        &self,
        repository: &str,
        relpaths: &BTreeSet<String>,
    ) -> StoreResult<Vec<SymbolHead>> {
        if relpaths.is_empty() {
            return Ok(Vec::new());
        }
        select(
            self,
            "repository_id=?1 AND relpath IN (SELECT value FROM json_each(?2))",
            params![repository, json_list(relpaths)],
        )
        .map_err(store_error)
    }

    fn heads_of(&self, repository: &str) -> StoreResult<Vec<SymbolHead>> {
        select(self, "repository_id=?1", params![repository]).map_err(store_error)
    }

    fn symbol_names(&self, repository: &str) -> StoreResult<Vec<(String, String)>> {
        let read = || -> Result<Vec<(String, String)>> {
            self.prepare(
                "SELECT relpath,qualified_name FROM gf_symbol_heads WHERE repository_id=?",
            )?
            .query_map([repository], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
        };
        read().map_err(store_error)
    }

    fn heads_episode(&self, repository: &str) -> StoreResult<Option<String>> {
        let read = || -> Result<Option<String>> {
            Ok(self
                .prepare("SELECT episode FROM gf_symbol_state WHERE repository_id=?")?
                .query_map([repository], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .next())
        };
        read().map_err(store_error)
    }

    fn replace_heads(
        &self,
        repository: &str,
        episode: &str,
        new: &[SymbolHead],
        owners: Option<&BTreeSet<String>>,
    ) -> StoreResult<()> {
        replace(self, repository, episode, new, owners).map_err(store_error)
    }

    fn in_symbol_savepoint<T, E: From<graphicle_store::StoreError>>(
        &self,
        work: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        self.execute_batch("SAVEPOINT graphicle_symbols")
            .map_err(store_error)?;
        match work() {
            Ok(value) => {
                self.execute_batch("RELEASE graphicle_symbols")
                    .map_err(store_error)?;
                Ok(value)
            }
            Err(error) => {
                let _ =
                    self.execute_batch("ROLLBACK TO graphicle_symbols; RELEASE graphicle_symbols");
                Err(error)
            }
        }
    }

    fn moves_from(
        &self,
        repository: &str,
        ids: &BTreeSet<String>,
    ) -> StoreResult<Vec<(String, String)>> {
        let read = || -> Result<Vec<(String, String)>> {
            self.prepare(
                "SELECT from_stable_id,to_stable_id FROM gf_symbol_moves WHERE repository_id=?1 AND from_stable_id IN (SELECT value FROM json_each(?2))",
            )?
            .query_map(params![repository, json_list(ids)], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect()
        };
        read().map_err(store_error)
    }

    fn shifted_links(
        &self,
        repository: &str,
        probes: &[ShiftProbe],
    ) -> StoreResult<BTreeSet<String>> {
        let probe = || -> Result<BTreeSet<String>> {
            let mut shifted = self.prepare_cached(
                "SELECT 1 FROM gf_symbol_heads WHERE repository_id=?1 AND relpath=?2 AND qualified_name=?3 AND kind=?4 AND revision=?5 AND stable_id<>?6 LIMIT 1",
            )?;
            let mut found = BTreeSet::new();
            for probe in probes {
                if shifted.exists(params![
                    repository,
                    probe.relpath,
                    probe.qualified_name,
                    probe.kind,
                    probe.revision,
                    probe.stable_id
                ])? {
                    found.insert(probe.stable_id.clone());
                }
            }
            Ok(found)
        };
        probe().map_err(store_error)
    }

    fn queue_pins(&self, repository: &str, memory: &str, spans: &[QuoteSpan]) -> StoreResult<()> {
        let stamp = now();
        for span in spans {
            self.execute(
                "INSERT INTO gf_symbol_pins(repository_id,memory_id,relpath,sha256,byte_start,byte_end,state,created_at) VALUES(?,?,?,?,?,?,'pending',?) ON CONFLICT DO NOTHING",
                params![
                    repository,
                    memory,
                    span.relpath,
                    span.sha256,
                    span.byte_start as i64,
                    span.byte_end as i64,
                    stamp
                ],
            )
            .map_err(store_error)?;
        }
        Ok(())
    }

    fn pending_pins(&self, repository: &str) -> StoreResult<Vec<PendingPin>> {
        pending(self, repository).map_err(store_error)
    }

    fn pin_quotes(
        &self,
        repository: &str,
        pins: &[(String, QuoteSpan, PinOutcome)],
    ) -> StoreResult<usize> {
        pin(self, repository, pins).map_err(store_error)
    }

    fn pins_of(&self, repository: &str, memories: &BTreeSet<String>) -> StoreResult<Vec<PinRow>> {
        let read = || -> Result<Vec<PinRow>> {
            self.prepare(
                "SELECT memory_id,relpath,sha256,byte_start,byte_end,state,covered,symbols FROM gf_symbol_pins WHERE repository_id=?1 AND memory_id IN (SELECT value FROM json_each(?2))",
            )?
            .query_map(params![repository, json_list(memories)], |r| {
                Ok(PinRow {
                    memory: r.get(0)?,
                    span: QuoteSpan {
                        relpath: r.get(1)?,
                        sha256: r.get(2)?,
                        byte_start: r.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as usize,
                        byte_end: r.get::<_, Option<i64>>(4)?.unwrap_or(0).max(0) as usize,
                    },
                    pinned: r.get::<_, String>(5)? == "pinned",
                    covered: r.get::<_, Option<i64>>(6)? == Some(1),
                    symbols: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                })
            })?
            .collect()
        };
        read().map_err(store_error)
    }

    fn pinned_links(
        &self,
        repository: &str,
        memories: &BTreeSet<String>,
    ) -> StoreResult<Vec<(String, String)>> {
        let read = || -> Result<Vec<(String, String)>> {
            self.prepare(
                "SELECT memory_id,symbols FROM gf_symbol_pins WHERE repository_id=?1 AND state='pinned' \
                 AND memory_id IN (SELECT value FROM json_each(?2)) ORDER BY memory_id,relpath,byte_start",
            )?
            .query_map(params![repository, json_list(memories)], |r| {
                Ok((r.get(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default()))
            })?
            .collect()
        };
        read().map_err(store_error)
    }

    fn memories_naming(
        &self,
        repository: &str,
        namespace: Option<&str>,
        ids: &BTreeSet<String>,
    ) -> StoreResult<BTreeSet<String>> {
        let read = || -> Result<BTreeSet<String>> {
            self.prepare(
                "SELECT m.id AS id FROM repo_memories m, json_each(m.data,'$.symbols') j \
                 WHERE m.repository_id=?1 AND m.memory_namespace IS NOT DISTINCT FROM ?3 AND m.state='reviewed' \
                 AND json_extract(j.value,'$.stable_id') IN (SELECT value FROM json_each(?2)) \
                 UNION SELECT g.memory_id AS id FROM gf_symbol_pins g \
                 JOIN repo_memories m ON m.id=g.memory_id AND m.repository_id=g.repository_id, json_each(g.symbols) j \
                 WHERE g.repository_id=?1 AND g.state='pinned' \
                 AND m.memory_namespace IS NOT DISTINCT FROM ?3 AND m.state='reviewed' \
                 AND json_extract(j.value,'$.stable_id') IN (SELECT value FROM json_each(?2))",
            )?
            .query_map(params![repository, json_list(ids), namespace], |r| {
                r.get::<_, String>(0)
            })?
            .collect()
        };
        read().map_err(store_error)
    }

    fn object_contents(
        &self,
        repository: &str,
        sha256s: &BTreeSet<String>,
    ) -> StoreResult<Vec<(String, String)>> {
        let read = || -> Result<Vec<(String, String)>> {
            let sqlite = self.engine() == crate::db::Engine::Sqlite;
            let mut statement = self.prepare_cached(if sqlite {
                "SELECT sha256,content FROM repo_objects WHERE repository_id=?1 AND sha256 IN (SELECT value FROM json_each(?2))"
            } else {
                "SELECT sha256,content FROM repo_objects WHERE repository_id=?1 AND sha256 = ANY(CAST(?2::text AS text[]))"
            })?;
            let shas: Vec<&String> = sha256s.iter().collect();
            let mut found = Vec::new();
            for chunk in shas.chunks(256) {
                let list = if sqlite {
                    serde_json::json!(chunk).to_string()
                } else {
                    crate::db::text_array(chunk)
                };
                let mut rows = statement.query(params![repository, list])?;
                while let Some(row) = rows.next()? {
                    found.push((
                        row.get(0)?,
                        row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    ));
                }
            }
            Ok(found)
        };
        read().map_err(store_error)
    }
}

impl RetrievalFacts for Connection {
    fn has_reviewed_memory(&self, repository: &str, namespace: Option<&str>) -> StoreResult<bool> {
        self.query_row(
            "SELECT EXISTS(SELECT 1 FROM repo_memories WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? AND state='reviewed')",
            params![repository, namespace],
            |r| r.get(0),
        )
        .map_err(store_error)
    }

    fn memory_data(&self, repository: &str, namespace: Option<&str>) -> StoreResult<Vec<String>> {
        let read = || -> Result<Vec<String>> {
            self.prepare(
                "SELECT data FROM repo_memories WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ?",
            )?
            .query_map(params![repository, namespace], |r| r.get::<_, String>(0))?
            .collect()
        };
        read().map_err(store_error)
    }

    fn head_file_count(&self, repository: &str) -> StoreResult<usize> {
        self.query_row(
            "SELECT count(*) FROM repo_heads WHERE repository_id=?",
            [repository],
            |r| r.get::<_, i64>(0),
        )
        .map(|count| count.max(0) as usize)
        .map_err(store_error)
    }
}
