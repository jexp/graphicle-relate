use crate::db::{Connection, OptionalExtension, Result, params};
use graphicle_store::sync::{FileAnalysis, PlannedDocument, SourceObject};
use std::collections::{BTreeMap, HashMap, HashSet};

const BATCH_BYTES: usize = 4 * 1024 * 1024;

pub struct SyncRow {
    pub state: String,
    pub manifest: String,
    pub expected_snapshot: String,
    pub snapshot: String,
    pub metadata: String,
}

pub struct Head {
    pub path: String,
    pub sha256: String,
}

pub fn find(db: &Connection, repository: &str, sync: &str) -> Result<Option<SyncRow>> {
    db.query_row(
        "SELECT state,manifest,expected_snapshot,snapshot,metadata FROM repo_syncs WHERE repository_id=? AND id=?",
        params![repository, sync],
        |r| {
            Ok(SyncRow {
                state: r.get(0)?,
                manifest: r.get(1)?,
                expected_snapshot: r.get(2)?,
                snapshot: r.get(3)?,
                metadata: r.get(4)?,
            })
        },
    )
    .optional()
}

pub fn state(db: &Connection, repository: &str, sync: &str) -> Result<String> {
    db.query_row(
        "SELECT state FROM repo_syncs WHERE id=? AND repository_id=?",
        params![sync, repository],
        |r| r.get(0),
    )
}

pub fn unfinished(db: &Connection, repository: &str) -> Result<i64> {
    db.query_row(
        "SELECT count(*) FROM repo_syncs WHERE repository_id=? AND state IN ('pending','preparing')",
        [repository],
        |r| r.get(0),
    )
}

pub fn insert(db: &Connection, id: &str, repository: &str, row: &SyncRow, at: &str) -> Result<()> {
    db.execute(
        "INSERT INTO repo_syncs VALUES(?,?,?,?,?,?,?,?)",
        params![
            id,
            repository,
            row.expected_snapshot,
            row.snapshot,
            row.manifest,
            row.metadata,
            row.state,
            at
        ],
    )?;
    Ok(())
}

pub fn set_preparing_manifest(db: &Connection, id: &str, manifest: &str) -> Result<()> {
    db.execute(
        "UPDATE repo_syncs SET manifest=? WHERE id=?",
        params![manifest, id],
    )?;
    Ok(())
}

pub fn set_pending(db: &Connection, id: &str, snapshot: &str, manifest: &str) -> Result<()> {
    db.execute(
        "UPDATE repo_syncs SET snapshot=?,manifest=?,state='pending' WHERE id=?",
        params![snapshot, manifest, id],
    )?;
    Ok(())
}

pub fn delete(db: &Connection, id: &str) -> Result<()> {
    db.execute("DELETE FROM repo_syncs WHERE id=?", [id])?;
    Ok(())
}

pub fn abort(db: &Connection, repository: &str, sync: &str) -> Result<usize> {
    db.execute(
        "UPDATE repo_syncs SET state='aborted' WHERE repository_id=? AND id=? AND state IN ('pending','preparing')",
        params![repository, sync],
    )
}

pub fn outdated_heads(db: &Connection, repository: &str, revisions: [&str; 2]) -> Result<i64> {
    db.query_row(
        "SELECT count(*) FROM repo_heads h LEFT JOIN repo_parses p ON p.repository_id=h.repository_id AND p.path=h.path AND p.sha256=h.sha256 WHERE h.repository_id=? AND (p.revision IS NULL OR p.revision NOT IN (?,?))",
        params![repository, revisions[0], revisions[1]],
        |r| r.get(0),
    )
}

pub fn missing_objects(
    db: &Connection,
    repository: &str,
    files: &BTreeMap<String, (String, u64)>,
) -> Result<Vec<String>> {
    let mut existing = HashMap::<String, i64>::new();
    let mut statement =
        db.prepare_cached("SELECT sha256,bytes FROM repo_objects WHERE repository_id=?")?;
    let mut rows = statement.query([repository])?;
    while let Some(row) = rows.next()? {
        existing.insert(row.get::<_, String>(0)?, row.get::<_, i64>(1)?);
    }
    Ok(files
        .iter()
        .filter(|(_, (sha, bytes))| existing.get(sha).copied() != Some(*bytes as i64))
        .map(|(path, _)| path.clone())
        .collect())
}

pub fn put_objects(db: &Connection, repository: &str, objects: &[&SourceObject]) -> Result<()> {
    let mut seen = HashSet::<&str>::new();
    let mut batch = db.batch(
        "INSERT INTO repo_objects VALUES",
        4,
        " ON CONFLICT DO NOTHING",
    );
    let mut buffered = 0usize;
    for object in objects {
        if !seen.insert(object.sha256.as_str()) {
            continue;
        }
        if buffered > 0 && buffered + object.content.len() > BATCH_BYTES {
            batch.flush()?;
            buffered = 0;
        }
        buffered += object.content.len();
        batch.push(params![
            repository,
            object.sha256,
            object.content,
            object.content.len()
        ])?;
        if buffered >= BATCH_BYTES {
            batch.flush()?;
            buffered = 0;
        }
    }
    batch.flush()
}

pub fn retained_bytes(db: &Connection, repository: &str) -> Result<i64> {
    db.query_row(
        "SELECT coalesce(sum(bytes),0) FROM repo_objects WHERE repository_id=?",
        [repository],
        |r| r.get(0),
    )
}

pub fn plan(
    db: &Connection,
    repository: &str,
    manifest: &BTreeMap<String, (String, u64)>,
    current: [&str; 2],
) -> Result<Vec<Option<PlannedDocument>>> {
    let mut objects = HashSet::<String>::new();
    let mut statement =
        db.prepare_cached("SELECT sha256 FROM repo_objects WHERE repository_id=?")?;
    let mut rows = statement.query([repository])?;
    while let Some(row) = rows.next()? {
        objects.insert(row.get::<_, String>(0)?);
    }
    let mut parsed = HashSet::<(String, String)>::new();
    let mut statement = db.prepare_cached(
        "SELECT path,sha256 FROM repo_parses WHERE repository_id=? AND revision IN (?,?)",
    )?;
    let mut rows = statement.query(params![repository, current[0], current[1]])?;
    while let Some(row) = rows.next()? {
        parsed.insert((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
    }
    let mut chunked = HashSet::<(String, String)>::new();
    let mut statement =
        db.prepare_cached("SELECT DISTINCT path,sha256 FROM repo_chunks WHERE repository_id=?")?;
    let mut rows = statement.query([repository])?;
    while let Some(row) = rows.next()? {
        chunked.insert((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
    }
    let mut documents = Vec::with_capacity(manifest.len());
    for (path, (sha, bytes)) in manifest {
        if !objects.contains(sha) {
            documents.push(None);
            continue;
        }
        let key = (path.clone(), sha.clone());
        documents.push(Some(PlannedDocument {
            path: path.clone(),
            sha256: sha.clone(),
            bytes: *bytes,
            analyze: !parsed.contains(&key),
            chunk: !chunked.contains(&key),
        }));
    }
    Ok(documents)
}

pub fn put_analyses(db: &Connection, repository: &str, analyses: &[FileAnalysis]) -> Result<()> {
    let mut parse = db.batch(
        "INSERT INTO repo_parses VALUES",
        5,
        " ON CONFLICT(repository_id,path,sha256) DO UPDATE SET revision=excluded.revision,data=excluded.data",
    );
    let mut buffered = 0usize;
    for analysis in analyses {
        let Some(data) = &analysis.parse else {
            continue;
        };
        if buffered > 0 && buffered + data.len() > BATCH_BYTES {
            parse.flush()?;
            buffered = 0;
        }
        buffered += data.len();
        parse.push(params![
            repository,
            analysis.path,
            analysis.sha256,
            analysis.revision,
            data
        ])?;
        if buffered >= BATCH_BYTES {
            parse.flush()?;
            buffered = 0;
        }
    }
    parse.flush()?;
    let mut chunk = db.batch(
        "INSERT INTO repo_chunks(repository_id,path,sha256,line,end_line,index_text) VALUES",
        6,
        " ON CONFLICT DO NOTHING",
    );
    let mut buffered = 0usize;
    for analysis in analyses {
        for one in &analysis.chunks {
            if buffered > 0 && buffered + one.index_text.len() > BATCH_BYTES {
                chunk.flush()?;
                buffered = 0;
            }
            buffered += one.index_text.len();
            chunk.push(params![
                repository,
                analysis.path,
                analysis.sha256,
                one.line,
                one.end_line,
                one.index_text
            ])?;
            if buffered >= BATCH_BYTES {
                chunk.flush()?;
                buffered = 0;
            }
        }
    }
    chunk.flush()
}

pub fn heads(db: &Connection, repository: &str) -> Result<Vec<Head>> {
    let mut statement =
        db.prepare_cached("SELECT path,sha256 FROM repo_heads WHERE repository_id=?")?;
    statement
        .query_map([repository], |r| {
            Ok(Head {
                path: r.get(0)?,
                sha256: r.get(1)?,
            })
        })?
        .collect()
}

pub fn move_heads(
    db: &Connection,
    repository: &str,
    sync: (&str, &SyncRow),
    heads: &[(&str, &str)],
    at: &str,
) -> Result<()> {
    let (id, row) = sync;
    db.execute("DELETE FROM repo_heads WHERE repository_id=?", [repository])?;
    let mut insert = db.batch("INSERT INTO repo_heads VALUES", 3, "");
    for (path, sha) in heads {
        insert.push(params![repository, path, sha])?;
    }
    insert.flush()?;
    db.execute(
        "INSERT INTO repo_snapshots VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING",
        params![repository, row.snapshot, row.manifest, row.metadata, at],
    )?;
    db.execute(
        "UPDATE repo_projects SET snapshot=?,generation=generation+1,metadata=?,updated_at=? WHERE id=?",
        params![row.snapshot, row.metadata, at, repository],
    )?;
    db.execute("UPDATE repo_syncs SET state='complete' WHERE id=?", [id])?;
    Ok(())
}

pub fn unclean_analyses(
    db: &Connection,
    repository: &str,
    complete_revision: &str,
) -> Result<Vec<(String, String)>> {
    let mut statement = db.prepare_cached(
        "SELECT h.path,p.data FROM repo_heads h JOIN repo_parses p ON p.repository_id=h.repository_id AND p.path=h.path AND p.sha256=h.sha256 WHERE h.repository_id=? AND p.revision!=? ORDER BY h.path",
    )?;
    statement
        .query_map(params![repository, complete_revision], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect()
}

pub fn snapshot_history(db: &Connection, repository: &str) -> Result<Vec<serde_json::Value>> {
    crate::connectors::rows(
        db,
        "SELECT sha256,metadata,created_at FROM repo_snapshots WHERE repository_id=? ORDER BY created_at DESC LIMIT 100",
        [repository],
    )
}
