use crate::db::{self, Connection, Engine, OptionalExtension, params, types::ValueRef};
use graphicle_store::caches::{EmbeddingCache, QueryCache, StoredVector, VectorIndex};
use graphicle_store::{StoreError, StoreResult};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

fn failed(error: db::Error) -> StoreError {
    StoreError::Unavailable(error.to_string())
}

fn encode(vector: &[f64]) -> Vec<u8> {
    vector.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn decode(blob: &[u8]) -> Option<Vec<f64>> {
    if blob.is_empty() || !blob.len().is_multiple_of(8) {
        return None;
    }
    let vector: Vec<f64> = blob
        .as_chunks::<8>()
        .0
        .iter()
        .map(|bytes| f64::from_le_bytes(*bytes))
        .collect();
    vector.iter().all(|x| x.is_finite()).then_some(vector)
}

impl EmbeddingCache for Connection {
    fn open_cache(&self) -> StoreResult<()> {
        (|| {
            self.busy_timeout(Duration::from_secs(60))?;
            if self.engine() == Engine::Sqlite {
                self.pragma_update(None, "journal_mode", "WAL")?;
                self.pragma_update(None, "secure_delete", true)?;
            }
            self.execute_batch(
                "CREATE TABLE IF NOT EXISTS am_embedding_cache(
                    model_key TEXT NOT NULL,
                    text_sha256 TEXT NOT NULL,
                    vector BLOB NOT NULL,
                    PRIMARY KEY(model_key, text_sha256)
                ) WITHOUT ROWID",
            )
        })()
        .map_err(failed)
    }

    fn vectors(&self, space: &str, text_sha256: &[String]) -> StoreResult<Vec<Option<Vec<f64>>>> {
        let mut select = self
            .prepare_cached(
                "SELECT vector FROM am_embedding_cache WHERE model_key=? AND text_sha256=?",
            )
            .map_err(failed)?;
        text_sha256
            .iter()
            .map(|sha| {
                let vector = select
                    .query_row(params![space, sha], |row| {
                        Ok(match row.get_ref(0)? {
                            ValueRef::Blob(blob) => decode(blob),
                            _ => None,
                        })
                    })
                    .optional()
                    .map_err(failed)?;
                Ok(vector.flatten())
            })
            .collect()
    }

    fn put_vectors(&self, space: &str, entries: &[(String, Vec<f64>)]) -> StoreResult<()> {
        (|| {
            let tx = self.unchecked_transaction()?;
            {
                let mut insert = tx.prepare_cached(
                    "INSERT INTO am_embedding_cache VALUES(?,?,?) ON CONFLICT DO NOTHING",
                )?;
                for (sha, vector) in entries {
                    if vector.is_empty() || !vector.iter().all(|x| x.is_finite()) {
                        continue;
                    }
                    insert.execute(params![space, sha, encode(vector)])?;
                }
            }
            tx.commit()
        })()
        .map_err(failed)
    }

    fn forget_spaces_ending(&self, suffix: &str) -> StoreResult<usize> {
        let removed = self
            .execute(
                "DELETE FROM am_embedding_cache WHERE substr(model_key,1,8)='passage:' AND length(model_key)>length(CAST(?1 AS TEXT)) AND substr(model_key,length(model_key)-length(CAST(?1 AS TEXT))+1)=CAST(?1 AS TEXT)",
                params![suffix],
            )
            .map_err(failed)?;
        if removed > 0 && self.engine() == Engine::Sqlite {
            let _ = self.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        }
        Ok(removed)
    }
}

impl VectorIndex for Connection {
    fn backend_config(&self, repository: &str, kind: &str) -> StoreResult<Option<String>> {
        self.query_row(
            "SELECT config FROM am_backends WHERE repository_id=? AND kind=?",
            params![repository, kind],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)
    }

    fn set_backend_config(&self, repository: &str, kind: &str, config: &str) -> StoreResult<()> {
        self.execute(
            "INSERT INTO am_backends VALUES(?,?,?) ON CONFLICT(repository_id,kind) DO UPDATE SET config=excluded.config",
            params![repository, kind, config],
        )
        .map(|_| ())
        .map_err(failed)
    }

    fn publishable_vectors(
        &self,
        repository: &str,
        model_key: &str,
        current: &[(String, String)],
    ) -> StoreResult<Vec<StoredVector>> {
        let current: BTreeMap<&str, &str> = current
            .iter()
            .map(|(identity, sha)| (identity.as_str(), sha.as_str()))
            .collect();
        let mut statement = self
            .prepare(
                "SELECT identity,source_sha,memory_namespace,dimensions,vector FROM am_vectors WHERE repository_id=? AND model_key=? ORDER BY identity",
            )
            .map_err(failed)?;
        let stored = statement
            .query_map(params![repository, model_key], |r| {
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
        let reviewed_private: BTreeSet<(String, String)> = self
            .prepare(
                "SELECT id, memory_namespace FROM repo_memories WHERE repository_id=? AND state='reviewed' AND memory_namespace IS NOT NULL",
            )
            .map_err(failed)?
            .query_map(params![repository], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)?;
        stored
            .into_iter()
            .filter(|(identity, sha, namespace, _, _)| {
                current.get(identity.as_str()) == Some(&sha.as_str())
                    || identity
                        .strip_prefix("memory:")
                        .zip(namespace.as_deref())
                        .is_some_and(|(id, ns)| {
                            reviewed_private.contains(&(id.to_owned(), ns.to_owned()))
                        })
            })
            .map(
                |(identity, source_sha, memory_namespace, dimensions, vector)| {
                    let vector = serde_json::from_str(&vector)
                        .map_err(|_| StoreError::Invalid("Invalid JSON data".into()))?;
                    Ok(StoredVector {
                        identity,
                        source_sha,
                        memory_namespace,
                        dimensions,
                        vector,
                    })
                },
            )
            .collect()
    }

    fn stored_identities(
        &self,
        repository: &str,
        model_key: &str,
        namespace: Option<&str>,
    ) -> StoreResult<Vec<(String, String)>> {
        vector_identities(self, repository, model_key, namespace).map_err(failed)
    }

    fn put_passage_vectors(
        &self,
        repository: &str,
        model_key: &str,
        vectors: &[StoredVector],
    ) -> StoreResult<usize> {
        let mut written = 0;
        for vector in vectors {
            written += put_vector(
                self,
                repository,
                &vector.identity,
                &vector.source_sha,
                model_key,
                &vector.vector,
                vector.memory_namespace.as_deref(),
            )
            .map_err(failed)?;
        }
        Ok(written)
    }
}

impl QueryCache for Connection {
    fn cached_queries(
        &self,
        repository: &str,
        hashes: &[String],
        namespace: Option<&str>,
    ) -> StoreResult<Vec<Option<String>>> {
        hashes
            .iter()
            .map(|hash| {
                cached_query(self, repository, hash, namespace)
                    .map(|row| row.and_then(|value| value["result"].as_str().map(str::to_owned)))
                    .map_err(failed)
            })
            .collect()
    }

    fn record_query_hits(
        &self,
        job: &str,
        repository: &str,
        provider: &str,
        model: &str,
        hits: &[String],
    ) -> StoreResult<()> {
        for hash in hits {
            crate::ledger::record_cached_call(self, job, repository, provider, model, hash)
                .map_err(failed)?;
        }
        Ok(())
    }

    fn cache_queries(
        &self,
        repository: &str,
        entries: &[(String, String)],
        namespace: Option<&str>,
    ) -> StoreResult<()> {
        for (hash, result) in entries {
            cache_query(self, repository, hash, result, namespace).map_err(failed)?;
        }
        trim_query_cache(self, repository, namespace).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    #[test]
    fn vectors_round_trip_and_malformed_blobs_are_misses() {
        let vector = vec![0.1, -2.5e-300, 1.0 / 3.0];
        assert_eq!(decode(&encode(&vector)), Some(vector));
        assert_eq!(decode(&[0u8; 7]), None);
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&f64::INFINITY.to_le_bytes()), None);
    }
}

pub fn cached_query(
    db: &Connection,
    repository: &str,
    request_hash: &str,
    namespace: Option<&str>,
) -> db::Result<Option<serde_json::Value>> {
    crate::connectors::one(
        db,
        "SELECT result FROM am_query_cache WHERE repository_id=? AND request_hash=? AND memory_namespace IS NOT DISTINCT FROM ?",
        params![repository, request_hash, namespace],
    )
}

pub fn cache_query(
    db: &Connection,
    repository: &str,
    request_hash: &str,
    result: &str,
    namespace: Option<&str>,
) -> db::Result<()> {
    db.execute(
        "INSERT INTO am_query_cache(repository_id,request_hash,result,memory_namespace) VALUES(?,?,?,?) ON CONFLICT(repository_id,request_hash) DO UPDATE SET result=excluded.result WHERE am_query_cache.memory_namespace IS NOT DISTINCT FROM excluded.memory_namespace",
        params![repository, request_hash, result, namespace],
    )?;
    Ok(())
}

pub fn trim_query_cache(db: &Connection, repository: &str, namespace: Option<&str>) -> db::Result<()> {
    db.execute(
        "DELETE FROM am_query_cache WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? AND rowid IN (SELECT rowid FROM am_query_cache WHERE repository_id=? AND memory_namespace IS NOT DISTINCT FROM ? ORDER BY rowid DESC LIMIT ALL OFFSET 500)",
        params![repository, namespace, repository, namespace],
    )?;
    Ok(())
}

pub fn put_vector(
    db: &Connection,
    repository: &str,
    identity: &str,
    source_sha: &str,
    model_key: &str,
    vector: &[f64],
    namespace: Option<&str>,
) -> db::Result<usize> {
    db.execute(
        "INSERT INTO am_vectors(repository_id,identity,source_sha,model_key,dimensions,vector,memory_namespace) VALUES(?,?,?,?,?,?,?) ON CONFLICT(repository_id,identity,model_key) DO UPDATE SET source_sha=excluded.source_sha,dimensions=excluded.dimensions,vector=excluded.vector WHERE am_vectors.memory_namespace IS NOT DISTINCT FROM excluded.memory_namespace",
        params![
            repository,
            identity,
            source_sha,
            model_key,
            vector.len(),
            serde_json::to_string(vector).map_err(|e| db::Error::Other(e.to_string()))?,
            namespace
        ],
    )
}

pub fn vector_identities(
    db: &Connection,
    repository: &str,
    model_key: &str,
    namespace: Option<&str>,
) -> db::Result<Vec<(String, String)>> {
    let mut statement = db.prepare(
        "SELECT identity,source_sha FROM am_vectors WHERE repository_id=? AND model_key=? AND (memory_namespace IS NOT DISTINCT FROM ? OR identity NOT LIKE 'memory:%')",
    )?;
    statement
        .query_map(params![repository, model_key, namespace], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect()
}
