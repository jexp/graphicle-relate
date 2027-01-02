//! Post-commit effects: the self-healing follow-ups an operation reports
//! (`graphicle_store::Effect`), run after its transaction commits.
use crate::db::params;
use crate::store::Store;
use crate::{Result, now};
use graphicle_store::{Effect, Outcome, TouchKind};

/// Run `outcome`'s effects after its commit and hand back its value. The
/// effects are best-effort, as the code they replace was: a lost effect is
/// a hint the next call rebuilds, never a failed request.
pub fn run<T>(store: &Store, outcome: Outcome<T>) -> T {
    if !outcome.effects.is_empty() {
        let _ = apply(store, &outcome.effects);
    }
    outcome.value
}

fn apply(store: &Store, effects: &[Effect]) -> Result<()> {
    for effect in effects {
        match effect {
            Effect::ClearMemoryCache { repository } => {
                let _ = graphicle_memory::cache::clear(repository);
            }
            Effect::ForgetEmbeddingCache {
                workspace,
                namespace,
            } => {
                let _ = crate::embedding_cache::forget_namespace(workspace, namespace);
            }
            _ => {}
        }
    }
    store.counter(|db| {
        for effect in effects {
            let Effect::Touch {
                workspace,
                namespace,
                kind,
            } = effect
            else {
                continue;
            };
            if crate::db::read_only() {
                continue;
            }
            if *kind == TouchKind::Read && !store.should_flush_last_read(workspace, namespace) {
                continue;
            }
            let sql = match kind {
                TouchKind::Read => "UPDATE am_memory_namespaces SET last_read_at=? WHERE workspace_id=? AND name=?",
                TouchKind::Write => "UPDATE am_memory_namespaces SET last_write_at=? WHERE workspace_id=? AND name=?",
            };
            db.execute(sql, params![now(), workspace, namespace])?;
        }
        Ok(())
    })?;
    store.read(|db| {
        for effect in effects {
            let Effect::OpenGraphHandle {
                repository,
                episode,
            } = effect
            else {
                continue;
            };
            let _ = crate::graph_projection::resident(db, repository, episode);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::{Effect, Outcome, TouchKind, run};
    use crate::store::{Store, s};

    #[test]
    fn a_touch_marks_the_namespace_after_the_commit() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let created = store.create_workspace("Effects").unwrap();
        let workspace = s(&created, "id");
        store
            .connect()
            .unwrap()
            .execute(
                "INSERT INTO am_memory_namespaces(workspace_id,name,self_review,created_at) VALUES(?,?,0,?)",
                crate::db::params![workspace, "team", crate::now()],
            )
            .unwrap();
        let touch = |kind| {
            Outcome::new(
                "served",
                vec![Effect::Touch {
                    workspace: workspace.to_string(),
                    namespace: "team".to_string(),
                    kind,
                }],
            )
        };
        assert_eq!(run(&store, touch(TouchKind::Read)), "served");
        assert_eq!(run(&store, touch(TouchKind::Write)), "served");
        let row = store
            .connect()
            .unwrap()
            .query_row(
                "SELECT last_read_at,last_write_at FROM am_memory_namespaces WHERE workspace_id=? AND name=?",
                crate::db::params![workspace, "team"],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                    ))
                },
            )
            .unwrap();
        assert!(row.0.is_some() && row.1.is_some());
        assert_eq!(run(&store, Outcome::new("quiet", vec![])), "quiet");
    }
}
