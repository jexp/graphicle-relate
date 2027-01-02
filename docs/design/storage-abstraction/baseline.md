# Storage abstraction: Phase 0 baseline

Base: `feat/storage-abstraction` at `e93238ab` (upstream main 0.1.27). Machine: macOS, aarch64, Apple silicon. Toolchain: rustc 1.95.0 (`cargo +1.95.0`; the default 1.88 is below the crate's 1.94.1 minimum). Commands run from `crates/graphicle`.

## Build

`cargo check --all-targets`: passes.

## `it` suite

`cargo test --release --test it`: 613 passed, 0 failed, 3 ignored, 107 s.

Baseline failures: none. Parity bar for later phases: 613 passed, 0 failed, 3 ignored.

## Benchmark (SQLite)

`cargo bench --bench storage` (`crates/graphicle/benches/storage.rs`, harness off) prints one JSON line. Each metric uses a fresh temporary store.

| Metric | What it measures | Run 1 |
|---|---|---|
| `sync_12k_files_ms` | `local::sync` of 12,000 small Python files (same fixture as `core_limits::twelve_thousand_small_files_sync`) | 1414 |
| `context_median_ms` | median of 9 `project_context` calls on that 12k-file project | 85.5 |
| `lease_finish_300_jobs_ms` | `lease_job` plus `finish_job` over 300 queued jobs, enqueued in 3 rounds of 100 (the per-project queue cap); enqueue time excluded | 977 |
| `persist_5k_nodes_ms` | one transaction: `current_episode` plus `graph_projection::persist` of a 5,000-node, 4,999-edge chain graph | 40 |

Phase 4 bar: the median of 5 quiet-machine runs within 10% of these. Only one run was taken here, so re-take the median of 5 on a quiet machine before relying on the numbers.
