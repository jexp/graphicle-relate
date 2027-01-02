# Storage abstraction: findings

Sources: six read-only research passes over 0.1.27, plus the old CypherLite/Relate migration notes (`cypherlite-migration.md`, `findings.md`, `agent-orchestration-retrospective.md`) and the `feat/relate-rename`, `feat/upstream-sync` and gbuild node branches.

## Learnings

1. The old migration never built a domain trait. It built a concrete `GraphStore` plus free functions taking `&GraphStore`. SQL stayed for auth and about 10 small tables, so the result was dual-store.
2. Each gbuild node branch forked from the same facade commit and carried its own copy of `store_graph.rs`, `docs/store-api.md` and `tests/store_graph.rs`. That is why they conflicted.
3. Upstream 0.1.27 is not the 0.1.4 we migrated. It has a dual-engine `db.rs` shim (SQLite and PostgreSQL), about 80 files on it, `graphicle wiki`, OpenCode support and more. The shim does not abstract SQL away from callers.
4. Cross-domain writes are real. `persist()`, `sync_commit`, `forget` and `erase` each cross several domains in one transaction. Domain traits must share one unit of work.
5. Deletion knows every domain's tables through hard-coded lists plus a catalog scan. Most parity bugs in the old migration came from deletion not knowing what another domain wrote.
6. Engine facts that dictate API shape (from the Relate spike, to remember for the later backend): no map or bytes property values, 64 MiB WAL frame per transaction, plain `UNWIND` batches beat `CALL IN TRANSACTIONS` by about 300x, a connection per request is catastrophic.

## Process lessons

- One sequential seam agent first, then fan-out by disjoint file clusters. Seven agents rewriting the same shared files collided and reinvented engine-lifetime handling three times.
- A reviewer on each commit caught real defects (an uncompilable branch, duplicated helpers, tautological tests).
- Do not share `CARGO_TARGET_DIR` across parallel agents. It caused lock contention and corrupted artifacts, and one agent looped about 7 hours until the disk filled.
- Run heavy suites in release from `crates/graphicle`. The `it` suite takes 15 to 50 minutes and is load-sensitive; at high load, 12 of 18 failures passed alone.
- Query graphicle's own code graph for module coupling before cutting clusters.

## Good, bad, ugly

**Good**
- Every domain function already takes one connection or transaction handle, so a shared `Unit` is a natural fit.
- The closure-over-transaction pattern (`transaction`, `read`, `authorized`) is already uniform, so the entry points can stay.
- `db::Batch` and `next_ids` already exist for multi-row writes. The two-phase `prebuild`/`record` projection already separates read from write.
- Ownership by table family (`am_*`, `gf_*`, `repo_*`) is clean enough to cut domains.

**Bad**
- About 900 SQL literals and about 50 `Engine::` branches in callers. Dialect text rewriting (`translate`, `sqlite_sql`, `sqlite_ddl`) keeps all SQL in the common subset.
- Row-at-a-time loops everywhere. N+1 reads in `claim_history`, `graph::build`, `structured_memory`, `connector_documents`, `permissions::allows`.
- `Error` is HTTP-shaped, so callers match message text (`jobs::busy` matches "database is locked").
- Process-global registries keyed by store path in `metering` and `request_tally`.
- `store::rows` turns blobs into null. A new backend must match that or the callers must change.

**Ugly**
- Auth is welded into every call: 167 `authorized*` sites, with the namespace row lock and a post-commit write even for reads.
- The `Extension` trait hands raw `&Connection` to outside crates.
- Deletion's residue scan reads the whole catalog and text-scans every column. A graph backend has no equivalent.
- Savepoint names and trigger drop/recreate in `graph_delta` are SQL literals that the transaction scope depends on.
- Tests call `BEGIN IMMEDIATE` and `connect()` directly. The guard test `every_sql_statement_on_namespaced_tables_is_scoped` greps all SQL in the crate.
- `Store::guarded` (41 callers) validates then runs a closure, so job steps cannot be split without a design for it.

## Skills and techniques to re-apply on every upstream delta

Upstream keeps changing SQL in files we will have moved. Re-apply these on each sync.

1. Fast-forward `main` to `origin/main`. Never merge or rebase the feature branch.
2. Three-way classify each upstream-changed file against the merge-base: untouched by us, take wholesale; touched by us, `git merge-file` per file; storage hunks resolved to our side.
3. For each upstream SQL change in a file whose SQL we moved: translate it into the matching trait method body in the sqlite crate, and add or extend the trait method if the call is new. Do this as its own commit, "rework upstream X into the store traits".
4. New upstream code that calls `crate::db` directly is a leak. Convert it to a trait call in the same commit.
5. Gate on `cargo check --all-targets`, the guard test, and the `it` suite in release. Compare to the baseline and to pure upstream main.
6. Write the recipe up as a repo skill (`docs/design/storage-abstraction/delta-skill.md`, promoted to a real skill later) so a delta can be applied by a cheap agent.

## Risks to watch

- Phase 1 sets the trait names and unit shape for all eight workers. A wrong guess there costs the most.
- Benchmarks: a trait boundary should not add per-row calls. Batch verbs must keep one statement per chunk.
- The `it` suite is slow and noisy. Use the baseline, not a green run, as the bar.
