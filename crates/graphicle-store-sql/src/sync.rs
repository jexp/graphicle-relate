use crate::db::{Connection, OptionalExtension, Result, params};
use graphicle_store::sync::{PlannedDocument, SourceObject};
use std::collections::BTreeMap;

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

pub fn insert(
    db: &Connection,
    id: &str,
    repository: &str,
    row: &SyncRow,
    at: &str,
) -> Result<()> {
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
    db.execute("UPDATE repo_syncs SET manifest=? WHERE id=?", params![manifest, id])?;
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
    let mut exists = db.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM repo_objects WHERE repository_id=? AND sha256=? AND bytes=?)",
    )?;
    let mut missing = Vec::new();
    for (path, (sha, bytes)) in files {
        if !exists.query_row(params![repository, sha, *bytes as i64], |r| r.get::<_, bool>(0))? {
            missing.push(path.clone());
        }
    }
    Ok(missing)
}

pub fn put_object(db: &Connection, repository: &str, object: &SourceObject) -> Result<()> {
    db.execute(
        "INSERT INTO repo_objects VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
        params![repository, object.sha256, object.content, object.content.len()],
    )?;
    Ok(())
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
    manifest: &BTreeMap<String, String>,
    current: [&str; 2],
) -> Result<Vec<Option<PlannedDocument>>> {
    let mut parsed = db.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM repo_parses WHERE repository_id=? AND path=? AND sha256=? AND revision IN (?,?))",
    )?;
    let mut chunked = db.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM repo_chunks WHERE repository_id=? AND path=? AND sha256=?)",
    )?;
    let mut exists = db.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM repo_objects WHERE repository_id=? AND sha256=?)",
    )?;
    let mut documents = Vec::with_capacity(manifest.len());
    for (path, sha) in manifest {
        if !exists.query_row(params![repository, sha], |r| r.get::<_, bool>(0))? {
            documents.push(None);
            continue;
        }
        let analyzed: bool = parsed.query_row(
            params![repository, path, sha, current[0], current[1]],
            |r| r.get(0),
        )?;
        let has_chunks: bool = chunked.query_row(params![repository, path, sha], |r| r.get(0))?;
        documents.push(Some(PlannedDocument {
            path: path.clone(),
            sha256: sha.clone(),
            analyze: !analyzed,
            chunk: !has_chunks,
        }));
    }
    Ok(documents)
}

pub fn object_content(db: &Connection, repository: &str, sha: &str) -> Result<Option<String>> {
    db.prepare_cached("SELECT content FROM repo_objects WHERE repository_id=? AND sha256=?")?
        .query_row(params![repository, sha], |r| r.get(0))
        .optional()
}

pub fn put_parse(
    db: &Connection,
    repository: &str,
    path: &str,
    sha: &str,
    revision: &str,
    data: &str,
) -> Result<()> {
    db.prepare_cached("INSERT INTO repo_parses VALUES(?,?,?,?,?) ON CONFLICT(repository_id,path,sha256) DO UPDATE SET revision=excluded.revision,data=excluded.data")?
        .execute(params![repository, path, sha, revision, data])?;
    Ok(())
}

pub fn put_chunk(
    db: &Connection,
    repository: &str,
    path: &str,
    sha: &str,
    line: u32,
    end_line: u32,
    text: &str,
) -> Result<()> {
    db.prepare_cached("INSERT INTO repo_chunks(repository_id,path,sha256,line,end_line,index_text) VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING")?
        .execute(params![repository, path, sha, line, end_line, text])?;
    Ok(())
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
    let mut insert = db.prepare_cached("INSERT INTO repo_heads VALUES(?,?,?)")?;
    for (path, sha) in heads {
        insert.execute(params![repository, path, sha])?;
    }
    drop(insert);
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

pub fn snapshot_history(
    db: &Connection,
    repository: &str,
) -> Result<Vec<serde_json::Value>> {
    crate::connectors::rows(
        db,
        "SELECT sha256,metadata,created_at FROM repo_snapshots WHERE repository_id=? ORDER BY created_at DESC LIMIT 100",
        [repository],
    )
}
