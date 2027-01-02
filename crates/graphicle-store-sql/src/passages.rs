//! The SQL of the passage index (`am_passage_*`).

use crate::db::{Connection, Engine, OptionalExtension, params};
use graphicle_store::passages::{
    FileRow, IndexedFile, NewFile, NewSegment, PassageIndex, Segment, TermRow,
};
use graphicle_store::{StoreError, StoreResult};
use std::collections::{BTreeSet, HashMap};

const TERM_BATCH: usize = 256;
const OBJECT_BATCH: usize = 256;
const PATH_BATCH: usize = 500;

const TABLES: [&str; 3] = [
    "am_passage_terms",
    "am_passage_files",
    "am_passage_segments",
];

pub(crate) fn unavailable(error: crate::db::Error) -> StoreError {
    StoreError::Unavailable(error.to_string())
}

pub(crate) fn table_exists(db: &Connection, name: &str) -> crate::db::Result<bool> {
    if db.engine() == Engine::Sqlite {
        return db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name=?)",
            [name],
            |r| r.get(0),
        );
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?)",
        [name],
        |r| r.get(0),
    )
}

fn insert_segment(
    db: &Connection,
    repository: &str,
    segment: i64,
    new: &NewSegment<'_>,
) -> crate::db::Result<()> {
    db.execute(
        "INSERT INTO am_passage_segments(repository_id,segment,format,files,passages,created_at) VALUES(?,?,?,?,?,?)",
        params![
            repository,
            segment,
            new.format,
            new.files.len() as i64,
            new.passages,
            new.created_at
        ],
    )?;
    Ok(())
}

fn insert_files(
    db: &Connection,
    repository: &str,
    segment: i64,
    files: &[NewFile],
    replacing: bool,
) -> crate::db::Result<()> {
    let mut file = db.batch(
        "INSERT INTO am_passage_files(repository_id,path,sha256,segment,ordinal,spans) VALUES",
        6,
        if replacing {
            "ON CONFLICT(repository_id,path) DO UPDATE SET sha256=excluded.sha256,segment=excluded.segment,ordinal=excluded.ordinal,spans=excluded.spans"
        } else {
            ""
        },
    );
    for (ordinal, one) in files.iter().enumerate() {
        file.push(params![
            repository,
            one.path,
            one.sha,
            segment,
            ordinal as i64,
            one.spans
        ])?;
    }
    file.flush()
}

fn insert_terms(
    db: &Connection,
    repository: &str,
    segment: i64,
    terms: &[(&str, &[u8])],
) -> crate::db::Result<()> {
    let mut term = db.batch(
        "INSERT INTO am_passage_terms(repository_id,segment,term,postings) VALUES",
        4,
        "",
    );
    for (word, postings) in terms {
        term.push(params![repository, segment, *word, *postings])?;
    }
    term.flush()
}

fn clear(db: &Connection, repository: &str) -> crate::db::Result<()> {
    for table in TABLES {
        if table_exists(db, table)? {
            db.execute(
                &format!("DELETE FROM {table} WHERE repository_id=?"),
                [repository],
            )?;
        }
    }
    Ok(())
}

impl PassageIndex for Connection {
    fn create_passage_tables(&self) -> StoreResult<()> {
        self.execute_batch(
            "CREATE TABLE IF NOT EXISTS am_passage_segments (
            repository_id TEXT NOT NULL REFERENCES repo_projects(id) ON DELETE CASCADE,
            segment INTEGER NOT NULL, format INTEGER NOT NULL,
            files INTEGER NOT NULL, passages INTEGER NOT NULL, created_at TEXT NOT NULL,
            PRIMARY KEY(repository_id,segment));
         CREATE TABLE IF NOT EXISTS am_passage_files (
            repository_id TEXT NOT NULL REFERENCES repo_projects(id) ON DELETE CASCADE,
            path TEXT NOT NULL, sha256 TEXT NOT NULL,
            segment INTEGER NOT NULL, ordinal INTEGER NOT NULL, spans BLOB NOT NULL,
            PRIMARY KEY(repository_id,path));
         CREATE TABLE IF NOT EXISTS am_passage_terms (
            repository_id TEXT NOT NULL REFERENCES repo_projects(id) ON DELETE CASCADE,
            segment INTEGER NOT NULL, term TEXT NOT NULL,
            postings BLOB NOT NULL, PRIMARY KEY(repository_id,segment,term)) WITHOUT ROWID;",
        )
        .map_err(unavailable)
    }

    fn has_passage_tables(&self) -> StoreResult<bool> {
        for table in TABLES {
            if !table_exists(self, table).map_err(unavailable)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn passage_segments(&self, repository: &str) -> StoreResult<Vec<Segment>> {
        let mut statement = self
            .prepare_cached(
                "SELECT segment,format,files,passages FROM am_passage_segments WHERE repository_id=? ORDER BY segment",
            )
            .map_err(unavailable)?;
        statement
            .query_map([repository], |r| {
                Ok(Segment {
                    segment: r.get(0)?,
                    format: r.get(1)?,
                    files: r.get(2)?,
                    passages: r.get(3)?,
                })
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn indexed_files(&self, repository: &str) -> StoreResult<Vec<IndexedFile>> {
        let mut statement = self
            .prepare_cached(
                "SELECT path,sha256,segment FROM am_passage_files WHERE repository_id=?",
            )
            .map_err(unavailable)?;
        statement
            .query_map([repository], |r| {
                Ok(IndexedFile {
                    path: r.get(0)?,
                    sha: r.get(1)?,
                    segment: r.get(2)?,
                })
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn passage_files(&self, repository: &str) -> StoreResult<Vec<FileRow>> {
        let mut statement = self
            .prepare_cached(
                "SELECT path,sha256,segment,ordinal,spans FROM am_passage_files WHERE repository_id=?",
            )
            .map_err(unavailable)?;
        let mut files = statement
            .query_map([repository], |r| {
                Ok(FileRow {
                    path: r.get(0)?,
                    sha: r.get(1)?,
                    segment: r.get(2)?,
                    ordinal: r.get(3)?,
                    spans: r.get(4)?,
                })
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)?;
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(files)
    }

    fn passage_terms(&self, repository: &str) -> StoreResult<Vec<TermRow>> {
        let mut statement = self
            .prepare_cached(
                "SELECT segment,term,postings FROM am_passage_terms WHERE repository_id=?",
            )
            .map_err(unavailable)?;
        statement
            .query_map([repository], |r| {
                Ok(TermRow {
                    segment: r.get(0)?,
                    term: r.get(1)?,
                    postings: r.get(2)?,
                })
            })
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn passage_postings(&self, repository: &str, term: &str) -> StoreResult<Vec<(i64, Vec<u8>)>> {
        let mut statement = self
            .prepare_cached(
                "SELECT segment,postings FROM am_passage_terms WHERE repository_id=? AND term=?",
            )
            .map_err(unavailable)?;
        statement
            .query_map(params![repository, term], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(unavailable)?
            .collect::<crate::db::Result<Vec<_>>>()
            .map_err(unavailable)
    }

    fn passage_postings_batch(
        &self,
        repository: &str,
        terms: &[&str],
    ) -> StoreResult<Vec<TermRow>> {
        let mut found = Vec::new();
        if terms.is_empty() {
            return Ok(found);
        }
        let sqlite = self.engine() == Engine::Sqlite;
        let sql = if sqlite {
            "SELECT term,segment,postings FROM am_passage_terms WHERE repository_id=? AND term IN (SELECT value FROM json_each(?))"
        } else {
            "SELECT term,segment,postings FROM am_passage_terms WHERE repository_id=? AND term = ANY(CAST(?::text AS text[]))"
        };
        let mut statement = self.prepare_cached(sql).map_err(unavailable)?;
        for chunk in terms.chunks(TERM_BATCH) {
            let arg = if sqlite {
                serde_json::json!(chunk).to_string()
            } else {
                crate::db::text_array(chunk)
            };
            let rows = statement
                .query_map(params![repository, arg], |r| {
                    Ok(TermRow {
                        term: r.get(0)?,
                        segment: r.get(1)?,
                        postings: r.get(2)?,
                    })
                })
                .map_err(unavailable)?
                .collect::<crate::db::Result<Vec<_>>>()
                .map_err(unavailable)?;
            found.extend(rows);
        }
        Ok(found)
    }

    fn passage_postings_bytes(&self, repository: &str) -> StoreResult<i64> {
        self.query_row(
            "SELECT coalesce(sum(length(postings)),0) FROM am_passage_terms WHERE repository_id=?",
            [repository],
            |r| r.get(0),
        )
        .map_err(unavailable)
    }

    fn object_texts(
        &self,
        repository: &str,
        shas: &[&str],
    ) -> StoreResult<HashMap<String, String>> {
        let mut found = HashMap::new();
        if shas.is_empty() {
            return Ok(found);
        }
        let unique: BTreeSet<&str> = shas.iter().copied().collect();
        let unique: Vec<&str> = unique.into_iter().collect();
        let sqlite = self.engine() == Engine::Sqlite;
        let sql = if sqlite {
            "SELECT sha256,content FROM repo_objects WHERE repository_id=? AND sha256 IN (SELECT value FROM json_each(?))"
        } else {
            "SELECT sha256,content FROM repo_objects WHERE repository_id=? AND sha256 = ANY(CAST(?::text AS text[]))"
        };
        let mut statement = self.prepare_cached(sql).map_err(unavailable)?;
        for chunk in unique.chunks(OBJECT_BATCH) {
            let arg = if sqlite {
                serde_json::json!(chunk).to_string()
            } else {
                crate::db::text_array(chunk)
            };
            let rows = statement
                .query_map(params![repository, arg], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(unavailable)?
                .collect::<crate::db::Result<Vec<_>>>()
                .map_err(unavailable)?;
            found.extend(rows);
        }
        Ok(found)
    }

    fn clear_passages(&self, repository: &str) -> StoreResult<()> {
        clear(self, repository).map_err(unavailable)
    }

    fn drop_passage_files(&self, repository: &str, paths: &[String]) -> StoreResult<()> {
        let sqlite = self.engine() == Engine::Sqlite;
        let sql = if sqlite {
            "DELETE FROM am_passage_files WHERE repository_id=? AND path IN (SELECT value FROM json_each(?))"
        } else {
            "DELETE FROM am_passage_files WHERE repository_id=? AND path = ANY(CAST(?::text AS text[]))"
        };
        let mut delete = self.prepare_cached(sql).map_err(unavailable)?;
        for chunk in paths.chunks(PATH_BATCH) {
            let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
            let arg = if sqlite {
                serde_json::json!(refs).to_string()
            } else {
                crate::db::text_array(&refs)
            };
            delete
                .execute(params![repository, arg])
                .map_err(unavailable)?;
        }
        Ok(())
    }

    fn drop_passage_segments(&self, repository: &str, segments: &[i64]) -> StoreResult<()> {
        let sqlite = self.engine() == Engine::Sqlite;
        for table in ["am_passage_terms", "am_passage_segments"] {
            let sql = if sqlite {
                format!(
                    "DELETE FROM {table} WHERE repository_id=? AND segment IN (SELECT value FROM json_each(?))"
                )
            } else {
                format!(
                    "DELETE FROM {table} WHERE repository_id=? AND segment = ANY(CAST(?::text AS bigint[]))"
                )
            };
            let mut delete = self.prepare_cached(&sql).map_err(unavailable)?;
            for chunk in segments.chunks(PATH_BATCH) {
                let arg = if sqlite {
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
                delete
                    .execute(params![repository, arg])
                    .map_err(unavailable)?;
            }
        }
        Ok(())
    }

    fn set_passage_format(&self, repository: &str, format: i64) -> StoreResult<()> {
        self.execute(
            "UPDATE am_passage_segments SET format=? WHERE repository_id=?",
            params![format, repository],
        )
        .map_err(unavailable)?;
        Ok(())
    }

    fn add_passage_segment(&self, repository: &str, segment: &NewSegment<'_>) -> StoreResult<i64> {
        let number: i64 = self
            .query_row(
                "SELECT coalesce(max(segment),0)+1 FROM am_passage_segments WHERE repository_id=?",
                [repository],
                |r| r.get(0),
            )
            .map_err(unavailable)?;
        insert_segment(self, repository, number, segment).map_err(unavailable)?;
        insert_files(self, repository, number, segment.files, true).map_err(unavailable)?;
        insert_terms(self, repository, number, segment.terms).map_err(unavailable)?;
        Ok(number)
    }

    fn replace_passages(&self, repository: &str, segment: &NewSegment<'_>) -> StoreResult<()> {
        clear(self, repository).map_err(unavailable)?;
        insert_segment(self, repository, 1, segment).map_err(unavailable)?;
        insert_files(self, repository, 1, segment.files, false).map_err(unavailable)?;
        insert_terms(self, repository, 1, segment.terms).map_err(unavailable)
    }
}
