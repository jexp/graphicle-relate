use crate::db::{Connection, OptionalExtension, params};
use crate::dependencies::store_error as failed;
use graphicle_store::caches::StoredVector;
use graphicle_store::query::{
    BinaryHead, ConvertedHead, OriginalDocument, ProjectSources, SavedSnapshot,
};
use graphicle_store::{StoreError, StoreResult};

impl ProjectSources for Connection {
    fn head_count(&self, repository: &str) -> StoreResult<u64> {
        self.query_row(
            "SELECT count(*) FROM repo_heads WHERE repository_id=?",
            [repository],
            |r| r.get::<_, i64>(0),
        )
        .map(|count| count.max(0) as u64)
        .map_err(failed)
    }

    fn head_analyses(&self, repository: &str) -> StoreResult<Vec<(String, String)>> {
        let mut statement = self
            .prepare(
                "SELECT p.path,p.data FROM repo_parses p JOIN repo_heads h ON h.repository_id=p.repository_id AND h.path=p.path AND h.sha256=p.sha256 WHERE p.repository_id=? ORDER BY p.path",
            )
            .map_err(failed)?;
        statement
            .query_map([repository], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)
    }

    fn converted_heads(&self, repository: &str) -> StoreResult<Vec<ConvertedHead>> {
        let mut statement = self
            .prepare(
                "SELECT b.path,b.original_sha,b.source_sha,b.parser,o.content FROM am_binary_heads b \
                 JOIN repo_heads h ON h.repository_id=b.repository_id AND h.path=b.path AND h.sha256=b.source_sha \
                 JOIN repo_objects o ON o.repository_id=b.repository_id AND o.sha256=b.source_sha \
                 WHERE b.repository_id=?",
            )
            .map_err(failed)?;
        statement
            .query_map([repository], |r| {
                Ok(ConvertedHead {
                    path: r.get(0)?,
                    original_sha: r.get(1)?,
                    source_sha: r.get(2)?,
                    parser: r.get(3)?,
                    content: r.get(4)?,
                })
            })
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)
    }

    fn converted_paths(&self, repository: &str) -> StoreResult<Vec<String>> {
        let mut statement = self
            .prepare(
                "SELECT b.path FROM am_binary_heads b JOIN repo_heads h ON h.repository_id=b.repository_id AND h.path=b.path AND h.sha256=b.source_sha WHERE b.repository_id=? ORDER BY b.path",
            )
            .map_err(failed)?;
        statement
            .query_map([repository], |r| r.get(0))
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)
    }

    fn passage_vectors(
        &self,
        repository: &str,
        model_key: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<StoredVector>> {
        let mut statement = self
            .prepare(
                "SELECT identity,source_sha,memory_namespace,dimensions,vector FROM am_vectors WHERE repository_id=? AND model_key=? AND (memory_namespace IS NOT DISTINCT FROM ? OR identity NOT LIKE 'memory:%')",
            )
            .map_err(failed)?;
        let stored = statement
            .query_map(params![repository, model_key, namespace], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(failed)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(failed)?;
        stored
            .into_iter()
            .map(
                |(identity, source_sha, memory_namespace, dimensions, vector)| {
                    Ok(StoredVector {
                        identity,
                        source_sha,
                        memory_namespace,
                        dimensions,
                        vector: serde_json::from_str(&vector)
                            .map_err(|_| StoreError::Invalid("Invalid JSON data".into()))?,
                    })
                },
            )
            .collect()
    }

    fn observes(&self, repository: &str) -> StoreResult<bool> {
        self.query_row(
            "SELECT EXISTS(SELECT 1 FROM am_connectors WHERE repository_id=? AND state='active' AND json_type(config,'$.observe')='object')",
            [repository],
            |r| r.get(0),
        )
        .map_err(failed)
    }

    fn saved_snapshot(
        &self,
        repository: &str,
        snapshot: &str,
    ) -> StoreResult<Option<SavedSnapshot>> {
        self.query_row(
            "SELECT manifest,created_at FROM repo_snapshots WHERE repository_id=? AND sha256=?",
            params![repository, snapshot],
            |r| {
                Ok(SavedSnapshot {
                    manifest: r.get(0)?,
                    created_at: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(failed)
    }

    fn replace_binary_heads(&self, repository: &str, heads: &[BinaryHead]) -> StoreResult<()> {
        self.execute(
            "DELETE FROM am_binary_heads WHERE repository_id=?",
            [repository],
        )
        .map_err(failed)?;
        for head in heads {
            self.execute(
                "INSERT INTO am_binary_heads VALUES(?,?,?,?,?)",
                params![
                    repository,
                    head.path,
                    head.text_sha256,
                    head.original_sha256,
                    head.parser
                ],
            )
            .map_err(failed)?;
        }
        Ok(())
    }

    fn retain_originals(
        &self,
        repository: &str,
        documents: &[OriginalDocument<'_>],
        stamp: &str,
    ) -> StoreResult<u64> {
        for document in documents {
            self.execute(
                "INSERT INTO am_original_documents VALUES(?,NULL,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                params![
                    repository,
                    format!("file:{}", document.path),
                    document.original_sha256,
                    document.path,
                    document.parser,
                    document.text_sha256,
                    document.bytes,
                    stamp
                ],
            )
            .map_err(failed)?;
        }
        self.query_row(
            "SELECT coalesce(sum(length(bytes)),0) FROM am_original_documents WHERE repository_id=?",
            [repository],
            |r| r.get::<_, i64>(0),
        )
        .map(|size| size.max(0) as u64)
        .map_err(failed)
    }
}
