# Storage abstraction: plan (draft 1)

Base: upstream main 0.1.27 (`5214e3d3`). Branch `feat/storage-abstraction`. Earlier CypherLite/Relate work stays on `feat/*` branches as history and for reuse.

## 1. Goal

Callers speak domain intent, never SQL. The SQLite implementation of every storage call moves into its own crate. A later Relate (graph) backend implements the same traits without parsing SQL.

Non-goals for this pass: a Relate backend, new features, changing behaviour. The existing `it` suite is the parity net.

## 2. What exists (0.1.27)

- `db.rs` (4,266 lines) is a rusqlite-shaped shim over SQLite and PostgreSQL. It is a SQL-dialect layer, not a domain API.
- About 80 files use it. About 900 SQL literals are written inline in 70+ files, in the SQLite/Postgres common subset. About 50 `Engine::` branches sit outside `db.rs`.
- Entry points: `Store::{connect, transaction, counter, read, authorized, authorized_read}`. The last two have about 167 call sites. The caller owns the transaction. Domain functions are free functions taking `&Connection` or `&Transaction`.
- Only the `graphicle` crate touches the store. `graphicle-graph` and `graphicle-memory` have no store SQL.

So the shim is the SQL seam. It cannot be implemented by a graph backend. The domain seam has to be built above it.

## 3. Design decisions

**D1. Intent-level domain traits.** A method names what the client wants (`lease`, `remember`, `record_episode`), not a statement. A method hides every statement, join and batch needed for it.

**D2. Every operation is one transaction, owned by the trait method.** Callers never open, hold or compose transactions. A trait method is a coarse domain operation: one call is one transaction (or one read snapshot) and is all-or-nothing. There is no caller-visible `Unit` or `&Transaction`. This removes the `graph_for(db)` global that caused the old zombie-lease bug, and a graph backend implements one atomic call per operation, not caller-composed transactions.

- **Aggregate root.** Each compound operation belongs to the trait of the domain that is its aggregate root: `sync_commit` to `SyncStore`, `record_episode` to `EpisodeStore`, `forget` and `erase` to `Lifecycle`, `lease` to `JobQueue`.
- **Cross-domain effects are contract, not API.** The trait documents them ("commit also enqueues the projection job, marks dependents stale and forgets observer notes for changed paths"). The sqlite crate implements them by calling its other domain modules through `pub(crate)` functions on the same connection. Table families stay owned by one module, and the trait surface exposes no cross-domain primitives. Only genuinely shared primitives (`DependencyGraph`) are traits other operations may name in their contract.
- **Cutting a closure.** Today's `authorized(|tx| ...)` closures mix reads, computation, HTTP, crypto and writes. Each is cut into: (1) a read-plan call, (2) computation outside any transaction, (3) one coarse write call with a `Precondition`. Closures that cannot be cut this way (`note`, `capture_session`, `Worker::infer_capped` reserve/settle, `activate`) are listed per worker and cut by hand.
- **Read-modify-write** uses preconditions (`expect_revision`, `expect_snapshot`, `lease_token`, `if_absent`) and returns `Conflict` or `Busy`. The caller retries, with an idempotency key where the write is not naturally idempotent.
- **Migration transitional hatch.** Until each domain is converted, the sqlite crate keeps today's `&Transaction` closures running behind a crate-private `legacy_unit`. The hatch is removed domain by domain and must not be reachable from the trait crate. Phase 4 verifies it is gone, except for the extension case in D9.

**D3. Auth is inside the operation.** Each coarse call takes a `Scope{workspace, credential, required permission, namespace?, repository?}`. The backend authenticates and authorizes inside the same transaction, as `authorized` does today, so a revoked credential cannot write. `AuthStore` still provides `authenticate` for callers that need a `Principal`, which keeps its private fields. The post-commit namespace touch becomes an explicit `Touch` effect the backend may batch.

**D4. Two crates.**
- `graphicle-store`: traits, typed domain rows, `Scope`, `Page`, `Budget`, `Precondition`, `Capabilities`, `StoreError`, a typed `Bytes`. No SQL, no rusqlite.
- `graphicle-store-sql`: `db.rs`, the `*.sql` schemas, migrations, every SQL body, the engine tooling, with `sqlite` and `postgres` as engine modules. Named for what it is: the review pointed out that "sqlite" would hide the PostgreSQL engine and the dialect-rewriting layer that stay in it. This deviates from your "sqlite crate" wording; say so if you want the name `graphicle-store-sqlite`. Extending PostgreSQL is out of scope. (O1.)
- No `Engine::` branch survives in callers. About 50 exist outside `db.rs`; each is removed (moved into the backend), not carried over.

**D5. Request and response shapes.**
- One `Scope` definition: `Scope{workspace, credential, permission, namespace?, repository?}`. It carries what the caller asserts. Locking (the Postgres `FOR KEY SHARE` namespace lock) is a backend-private mechanism. The invariant stated in the `Scope` docs is: an erase of a namespace excludes concurrent writes to it, on every backend.
- Reads: optional `Window{valid_at, known_at, branch}`. `Page{after, limit}` (opaque keyset cursor) and `Budget` are mandatory on every list method; no method returns an unbounded set.
- Responses: typed rows (no `serde_json::Value` row maps, no map-valued fields, typed `Bytes`), `next` cursor, `truncated` reason, `freshness` as an opaque snapshot token.
- Writes: `Precondition{expect_revision | expect_snapshot | lease_token | if_absent}` and an optional `idempotency_key`.
- Errors: `StoreError::{Invalid, Denied, NotFound, Conflict{kind}, Exhausted, Busy{retry_after}, TooLarge, Unsupported, Unavailable}`. An adapter at the edge maps to the existing HTTP-shaped `Error`. `jobs::busy` stops matching the text "database is locked".

**D6. Set-based by rule: no N+1 across the trait boundary.** A caller never loops over a trait method to fetch or write many items. Any read or write over a set is one trait method that takes the whole set (ids, keys, rows, a filter) and returns the whole result. The backend then shapes it: a SQL backend as one statement or one batched insert, a graph backend as one traversal or one `UNWIND`. This also lets a backend join across what are separate calls today (for example `claim_history` plus per-claim reads becomes one `claim_history(subject)` returning claims with events). Review check for every worker commit: a trait method called inside a caller's `for` loop is a defect. Where the old code loops because each iteration depends on the previous (`invalidate_source` BFS, `pin_pending`), the loop moves inside the trait as one operation (`invalidate_from(source, limit)`, `pin_all(pending)`).

Bulk verbs take slices: `put_objects`, `record_episode(delta)`, `observe(turns[])`, `freshness(ids[])`, `lease(n)`, `by_ids(ids[])`. Chunking is the backend's job and is bounded by `Capabilities::batch`. Known row-at-a-time hotspots become batch verbs: `Plan::finish`, `record_pins`/`pin_pending`, `record_graph_episode`, doc-link inserts, `sync_prepare` EXISTS per file, `sync_commit` per file, `activate`, `permissions::allows`, `claim_history`, `graph::build`.

**D7. Compound operations are first-class and named.** `sync_commit`, `record_episode`, `forget`, `erase` and the like are single trait methods, implemented in the backend by composing its domain modules in one transaction (see D2). Inside the sqlite crate each domain module owns `forget`, `export`, `scrub` and `residue` hooks that `Lifecycle` calls, so deletion stops reading hard-coded table lists. Order dependencies between hooks are declared, not implied. Open question O6 covers which compound operations are too large for one method.

**D7a. Shared primitives.** `DependencyGraph` (`gf_dependencies`, `gf_stale`) is a shared trait that several domains call. It is owned by none of them.

**D8. Concrete and out of scope for the traits.**
- SQLite-only tooling stays in the sqlite crate behind `Engine::Sqlite`: online backup, `scrub_sqlite`, `restore_sqlite`, `import_sqlite`, the catalog scan, `PRAGMA`s.
- `spend.rs` (JSONL file log), `query_file.rs` (mmap graph cache), `vault.key`, and the pure parts of `documents.rs` and `capture.rs` are not SQL storage. `query_file` gets one hook: "episode id to path" and its invalidation.
- `embedding_cache` uses a separate database file. It gets its own small `EmbeddingCache` trait.

**D9. Extensions.** The `Extension` trait is public ABI and 20+ of its methods take `&Connection` (`migrate`, `credential_allowed`, `grant_role`, `usage_details`, `scrub_backup`). It is not transitional. Decision: the SQL-shaped extension methods stay behind a versioned `sql-extension` feature in the sql crate, and `Capabilities::sql_extension` is `false` on any backend that cannot run them. Domain hooks (`grant_role`, `usage`, `migrate`) replace them in a later pass. No `Unit` type exists in the trait crate; the hatch is a sql-crate type only.

**D2a. Long operations are protocols, not one giant transaction.** One call is one atomic step. An operation too large for one step is a typed protocol of steps chained by a precondition, and a failure between steps leaves the live state intact and a retry converges. Examples: `sync_commit` stays `begin`, `put_objects`, `commit(expect_snapshot)`, carrying the planned object set and parse results as typed values; `record_episode` is an `EpisodeWriter` with chunked `append(delta)` (inserts first, closes after, as the old migration did) and a final `commit`; job steps carry a `lease_token` precondition on every write; model calls use `reserve` with an expiry, then `settle_*`, so a crash cannot leave a stuck budget. This supersedes the earlier "one transaction per call" wording where the two conflict.

**D10. Capabilities.** `Capabilities{fulltext, vector_search, native_traversal, bitemporal, batch}` lets `recall` and `walk` pick server-side search or load-and-rank. SQLite reports the load-and-rank values.

## 4. Domain traits (first cut, from the six research reports)

| Trait | Replaces | Key methods |
|---|---|---|
| `AuthStore` | `authenticate_hash`, `authorize_hash`, grants, namespace locks | `authenticate`, `authorize`, `grant`, `revoke`, `lock_namespace` |
| `ProjectStore` | `repo_projects`, folders, scratch, workspace | `resolve_project`, `register`, `folder_project`, `list(page)` |
| `SyncStore` | `repo_syncs/objects/parses/chunks/heads/snapshots/events` | `begin`, `missing_objects(manifest[])`, `put_objects[]`, `commit(expect_snapshot)`, `abort` |
| `QueryStore` | read side of repo and memory | `repo_snapshot(scope)`, `search(index, text\|vector, k)` |
| `JobQueue` | `am_jobs` | `enqueue(idem)`, `lease(kinds, n)`, `heartbeat`, `complete`, `fail`, `status`, `cancel` |
| `ModelLedger` | `am_model_calls`, reservations, `am_model_cache` | `reserve`, `settle_ok/failed/unknown`, `cached`, `totals` |
| `UsageMeter` | `am_usage`, `am_served_usage` | `count_request`, `record_served[]`, `summary` |
| `DerivedCaches` | query cache, document reads, vectors, backends | `query_vectors`, `document_reads`, `vectors_*` |
| `EpisodeStore` | `gf_episodes/nodes/edges/sources/…` | `record_episode(delta)`, `episode`, `scan_live(owner)`, `load(stream)` |
| `ProjectionGroups` | `gf_projection_groups` | `digests`, `upsert`, `suspend_dirty_tracking(scope)` |
| `CrossRepoLinks` | `gf_cross_*` | `replace_report`, `edges_into`, `unresolved_toward` |
| `SymbolIndex` | `gf_symbol_*` | `by_ids[]`, `in_file`, `replace_heads`, `pins`, `moves` |
| `DocLinkStore` | `gf_doc_link*` | `replace_links(doc)`, `mentions_in`, `stale_in`, `checkpoints` |
| `DependencyGraph` | `gf_dependencies`, `gf_stale` | `record[]`, `neighbours`, `mark_stale`, `freshness[]` |
| `TemporalIndex` | `gf_timeline`, aliases, hyperedges | `observe`, `select`, `aliases_at` |
| `MemoryStore` | `repo_memories`, revisions | `list`, `save(expect_revision)`, `review`, `search` |
| `ClaimStore` | claims, entities, links | `current`, `propose`, `history[]` |
| `ObserverStore` | observer notes, reflections | `notes_for`, `upsert_note`, `forget_source` |
| `ConnectorStore` | `am_connectors`, docs, versions, stage | `import_documents[]`, `stage`, `activate`, `list` |
| `SecretStore` / `OAuthStore` | `am_secrets`, `am_oauth_*` | `save`, `resolve`, `start`, `callback`, `refresh` |
| `PassageIndex` | `am_passage_*` | `update`, `postings[]`, `coverage` |
| `ReceiptStore` | deletion receipts | `append`, `chain`, `verify`, `list` |
| `Lifecycle` | deletion, retention, backup | `forget`, `erase`, `retention_apply`, `backup` |

All names are first-cut. Phase 1 fixes them.

## 5. Work breakdown

Learned from the earlier effort: seven parallel agents rewriting the same shared seams collided and reinvented things. So the shared seam is built first, by one agent.

**Phase 0: baseline (1 agent, sonnet).**
- Run `cargo check --all-targets` and the `it` suite in release from `crates/graphicle`. Record failures as the baseline. Re-run unfamiliar failures solo (load flakes).
- Add a small storage benchmark: `core_limits::twelve_thousand_small_files_sync`, a lease/finish loop, a `persist` of N nodes, and a `context` call. Record SQLite numbers.
- Output: `baseline.md`.

**Phase 1 is split in two, both done by one agent each, in order. The review found one phase too large and the stubs likely to be wrong.**

**Phase 1a: crate split (compile-only, strongest available agent).**
- Create `graphicle-store` and `graphicle-store-sql`, wire the workspace `Cargo.toml`, and own `lib.rs`'s module list, `error.rs` and the `StoreError` to `Error` adapter (with a mapping table to today's HTTP statuses), `api.rs` glue, and the `tests/` helpers that call `connect()` or `BEGIN IMMEDIATE` (171 sites in `tests/it`).
- Move `db.rs`, the `*.sql` schemas, migrations and the `store.rs` core. Keep `Store::{transaction, read, counter, authorized, authorized_read}` working through the `legacy_unit` hatch.
- Move the guard test `memory_namespace::every_sql_statement_on_namespaced_tables_is_scoped` into the sql crate and re-key its `ALLOW` table per target module file. Add a before/after SQL statement count check so SQL cannot be dropped or duplicated while it moves. Add a second assertion that the trait crate and the callers contain no SQL.
- Define `Scope`, `StoreError`, `Page`, `Budget`, `Precondition`, `Capabilities`, `Bytes` only.
- Gate: workspace builds, unit tests pass, `it` suite equals baseline, SQL count unchanged.

**Phase 1b: signatures (strongest available agent).** Trait signatures only, for the domains that hold the hard closures: `SyncStore`, `JobQueue`, `ModelLedger`, `EpisodeStore`, `MemoryStore`, `ConnectorStore`, `Lifecycle`, `AuthStore`, `StoreAdmin` (connect, migrate, health, settings). Each worker defines the signatures for its own remaining traits. Worker modules are pre-created as empty files so no worker edits a shared `mod` list.

**Phase 1 (old text, now 1a and 1b above):**
- Create both crates and wire the workspace.
- Define `Store`, `Scope`, `Page`, `Precondition`, `StoreError`, `Capabilities`, and the crate-private `legacy_unit` hatch in the sqlite crate. No `Unit` in the trait crate.
- Define every trait with empty or `todo!()` stubs, coarse operations first and the sqlite crate's matching module files, so that Phase 2 agents each own distinct files and add no lines to shared ones.
- Move `db.rs`, the `*.sql` schemas, migrations and `store.rs` core (open, migrate, transaction wrappers, `authorized*`) into the right crates. Compile-only, behaviour unchanged.
- Gate: workspace builds, unit tests pass, `it` suite equals baseline.

**Phase 2: fan-out (up to 8 sonnet agents, one worktree and one `CARGO_TARGET_DIR` each, reviewer on every commit).** Each agent converts its callers to trait calls and moves each SQL body into its sqlite-crate module, one trait method at a time.

| W | Cluster | Main files |
|---|---|---|
| 1 | Jobs, model ledger, caches | jobs, operations (purge), workflows, workflow_retrieval, ingestion |
| 2 | Usage and metering | metering, request_tally, product, embedding_cache, vector |
| 3 | Episode projection, temporal | graph_projection, graph_delta, temporal_graph, graph_materialize |
| 4 | Dependency graph, symbols | invalidation, symbols, symbol_links, indexed_query |
| 5 | Doc links, passage index | doc_links, doc_stale, passage_index |
| 6 | Memory, claims, observer | memory, claims, structured_memory, observer, auto_observe, namespace_owner, graph |
| 7 | Sync, project, query | store.rs sync_*, query, query_file, folders, workspace, fresh, projection |
| 8 | Connectors, OAuth, vault, capture | connectors, oauth, vault, permissions, documents, capture |

Ownership rules, from the review:
- Each cluster owns its files. In another cluster's files a worker changes only call sites, through the signature Phase 1b fixed, and never edits that file's SQL.
- Shared files (`lib.rs`, `error.rs`, `api.rs`, `extension.rs`, both `Cargo.toml`s) are Phase 1's. A worker needing a change there asks the coordinator.
- `AuthStore` and the `authorized*` wrappers: Phase 1a keeps them working; each cluster converts the closures in its own files.
- `store.rs`: its core is Phase 1a, its `sync_*` is W7. `deletion.rs` and `retention.rs` are Phase 3's; before Phase 3, each worker records the table names and `forget` hook it owns in a per-worker note that Phase 3 reads.
- Merge order: W3 (episode) and W4 (dependency graph, symbols) first, since many others call them; then W1, W2, W5, W6, W7; W8 last. The `it` suite runs after every merge.
- Each worker uses its own worktree and its own `CARGO_TARGET_DIR`, never `git add -A`, and a CI file-ownership check rejects commits outside the worker's files.

**Phase 3: lifecycle (1 agent).** Rework deletion, retention, backup, offboard and archive onto the per-domain `forget`/`export`/`scrub`/`residue` hooks. It depends on all of Phase 2.

**Phase 4: audit.** Check that no `rusqlite`, `crate::db` or SQL string remains outside the sqlite crate, apart from the documented escape hatch. Keep `memory_namespace::every_sql_statement_on_namespaced_tables_is_scoped` passing, pointed at the new location. Run the `it` suite and the benchmark against the baseline.

## 6. Acceptance

- Outside `graphicle-store-sql` (including `tests/` and the binary), a grep for `rusqlite`, `crate::db`, `db::` and SQL keywords in string literals finds nothing, except the `sql-extension` feature.
- `it` suite failures equal the baseline. The benchmark median of 5 quiet-machine runs is within 10% of baseline. PostgreSQL is not exercised in CI here (no server), so the PostgreSQL engine is only compile-checked and the unit tests in `db.rs` run; say so in the final report.
- N+1 is checked by measurement: a counting fake backend asserts the number of trait calls per client operation (for example one `put_objects` per sync batch, one `claim_history` per request), in addition to the benchmark.
- Every trait method has a doc line and a conformance test in a shared harness. The harness runs against the SQL backend and against a small in-memory fake, so "backend-neutral" is tested.
- No new behaviour, no schema change.

## 7. Open questions

- O1. PostgreSQL moves with `db.rs` into `graphicle-store-sql` (engine modules `sqlite` and `postgres`). Confirm the crate name over `graphicle-store-sqlite`.
- O2. Resolved in D9: versioned `sql-extension` feature plus `Capabilities::sql_extension`; domain hooks later.
- O3. Resolved in D3: auth is inside each coarse call; `authorized*` stays as a legacy wrapper until each cluster converts its closures.
- O4. Do `spend.rs` and `query_file.rs` get their own traits now, or stay as they are?
- O5. `Lifecycle` in Phase 3 versus per-domain hooks in Phase 2: hooks are declared in Phase 1 and implemented per domain in Phase 2.
- O6. Resolved in D2a: protocols of steps chained by preconditions. Still open: the receipt contents and hook order for `forget` and `erase`. A graph backend has no residue scan, so each domain's `residue` hook is mandatory and the receipt is built from hook results; Phase 3 defines the order table.
- O7. Ranking and packet assembly stay outside storage. `QueryStore` offers `repo_snapshot(scope, page, budget)`, `search(index, text|vector, k)` and `neighbourhood(seed, hops, budget)` as push-downs; a backend without them reports so in `Capabilities` and the caller falls back to load-and-rank.
- O8. Trait list additions from the review: `StoreAdmin` (connect, migrate, health, settings), `EmbeddingCache`, a retention trait, and a typed `Bytes`. `suspend_dirty_tracking` is hidden inside `record_episode`, not exposed. `spend.rs` and `query_file.rs` stay outside the traits (O4) with the one "episode id to path" hook.
