//! The SQL guard of the namespaced-memory invariant: every SQL statement
//! of the program that names a table holding namespaced memory must carry
//! the namespace predicate, or be listed here with the number of such
//! statements in that module file and why each is safe. A new unscoped
//! statement fails the test until someone reviews it.
//!
//! The guard lives in the SQL crate so that every statement it reads sits
//! in a crate it can see: the engine's own `src/` and, until each domain's
//! statements move here (Phase 2), the runtime's `src/`. Allowlist keys are
//! the module file as `<crate>/<path under src>`, so a file that moves
//! between the two crates re-keys its entries and nothing else.

use std::collections::BTreeMap;

/// Every SQL statement of the program that names a table holding namespaced
/// memory must carry the namespace predicate, or be listed here with the
/// number of such statements in that file and why each is safe. A new
/// unscoped statement fails this test until someone reviews it.
#[test]
fn every_sql_statement_on_namespaced_tables_is_scoped() {
    // (file, table, statements, why they need no namespace predicate)
    const JOB_QUEUE: &str = "worker internals: lease, heartbeat, finish, backoff and budget accounting of a job by its id, which only the worker holds; no caller-supplied id reaches them";
    const OWNER_ONLY: &str = "owner/admin operations over every namespace (maintenance, usage, metering, revocation, connectors, vault); a namespaced credential cannot call them";
    const WHOLE_PROJECT: &str = "removes a project's caches or jobs wholesale on a source, permission or project change: every namespace's rows go, which is what a shared change requires";
    const FORGET_SOURCE: &str = "certified forgetting of a source: every namespace's memory and derivations citing the forgotten documents go, and the receipt counts them all";
    const SCOPED_PARENT: &str =
        "updates a row by the id a namespace-scoped query of the same transaction just returned";
    // In deletion.rs "memory.delete" statements count, delete and check for
    // residue by the ids the caller's scoped memory listing returned in the
    // same transaction.
    const ALLOW: &[(&str, &str, usize, &str)] = &[
        ("graphicle/api.rs", "credentials", 1, OWNER_ONLY),
        (
            "graphicle-store-sql/connectors.rs",
            "<dynamic>",
            1,
            "redaction_pending checks only shared connector tables (`am_connector_docs`, `am_connector_stage`)",
        ),
        (
            "graphicle-store-sql/claims.rs",
            "am_claims",
            4,
            "updates by the id a scoped query of the same transaction returned (3), and the reviewed-state digest's links joined to claims, kept only for memory ids the scoped listing returned (1)",
        ),
        (
            "graphicle-store-sql/connectors.rs",
            "am_jobs",
            3,
            OWNER_ONLY,
        ),
        (
            "graphicle-store-sql/connectors.rs",
            "am_model_cache",
            1,
            WHOLE_PROJECT,
        ),
        (
            "graphicle-store-sql/connectors.rs",
            "credentials",
            2,
            OWNER_ONLY,
        ),
        (
            "graphicle-store-sql/db.rs",
            "<dynamic>",
            1,
            "SQLite autoincrement sequence helper (restore/migration internals)",
        ),
        (
            "graphicle-store-sql/usage.rs",
            "am_call_reservations",
            1,
            OWNER_ONLY,
        ),
        ("graphicle-store-sql/usage.rs", "am_jobs", 2, OWNER_ONLY),
        (
            "graphicle-store-sql/usage.rs",
            "am_model_calls",
            3,
            OWNER_ONLY,
        ),
        (
            "graphicle-store-sql/usage.rs",
            "credentials",
            2,
            "admin usage reports joining credential labels",
        ),
        (
            "graphicle-store-sql/doc_links.rs",
            "am_jobs",
            2,
            "migration: the link job of a workspace whose links were computed under other rules is queued again, in every namespace",
        ),
        ("graphicle/doc_links.rs", "am_jobs", 2, JOB_QUEUE),
        (
            "graphicle-store-sql/lifecycle.rs",
            "<dynamic>",
            31,
            "certified deletion, residue scans, receipt verification and repository.forget (19): memory.delete binds memory_namespace via instr_query; connector/project/namespace deletion is owner/source-wide; plus the owner-only offboard row counts (1), repository.forget's dynamic deletes (3) and the namespace erase's delete and re-count over TABLES (2, owner only, namespace predicate via namespaced::predicate)",
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "am_claims",
            3,
            "memory.delete by scoped ids (2), and certified forgetting of a source (1)",
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "am_document_reads",
            2,
            FORGET_SOURCE,
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "am_entities",
            1,
            "certified forgetting of a source: entities no claim links any more, in every namespace",
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "am_entity_links",
            1,
            "certified forgetting of a source: entities no claim links any more, in every namespace",
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "am_vectors",
            8,
            "memory.delete by scoped ids (2), certified forgetting of a source (3), and the embedding-cache cleaner's identity reads and deletes (3, owner only)",
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "repo_memories",
            11,
            "memory.delete by scoped ids (2), certified forgetting of a source (3), the owner's deletion.state digest and deletion.verify (3, one of them a deleted namespace's receipt, over every project of the workspace), source retention's cited-by-reviewed read (1, admin only) and storage.prune's revision dependencies read (1, owner only)",
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "repo_memory_revisions",
            5,
            "memory.delete by scoped ids (2), certified forgetting of a source (1), and storage.prune's revision dependencies read (1, owner only)",
        ),
        ("graphicle-store-sql/lifecycle.rs", "am_jobs", 2, OWNER_ONLY),
        (
            "graphicle-store-sql/lifecycle.rs",
            "am_model_cache",
            2,
            OWNER_ONLY,
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "am_query_cache",
            1,
            WHOLE_PROJECT,
        ),
        (
            "graphicle-store-sql/lifecycle.rs",
            "repo_runs",
            1,
            OWNER_ONLY,
        ),
        (
            "graphicle-store-sql/archive.rs",
            "<dynamic>",
            4,
            "whole-store backup/restore copy and PostgreSQL identity-sequence reset (owner/CLI only)",
        ),
        (
            "graphicle-store-sql/episode.rs",
            "<dynamic>",
            2,
            "code graph node/edge expiration on shared gf_nodes/gf_edges (not namespaced)",
        ),
        (
            "graphicle-store-sql/projection.rs",
            "<dynamic>",
            1,
            "code graph owner-column migration on shared gf_nodes/gf_edges (not namespaced)",
        ),
        (
            "graphicle/ingestion.rs",
            "am_jobs",
            1,
            "the per-project queue byte bound, a total over every namespace that returns no row",
        ),
        ("graphicle-store-sql/auth.rs", "<dynamic>", 1, OWNER_ONLY),
        (
            "graphicle-store-sql/auth.rs",
            "credentials",
            1,
            "the validity of a credential by its own capability hash, which only its holder presents",
        ),
        (
            "graphicle-store-sql/opencode.rs",
            "<dynamic>",
            2,
            "reads OpenCode's own database, a source outside the store, which has no namespaces",
        ),
        (
            "graphicle-store-sql/connectors.rs",
            "repo_memories",
            1,
            "the private-turn upgrade pass reads the reviewed and retired memories of one repository in every namespace, so a person's decision keeps the turns it cites (owner only, once at open)",
        ),
        (
            "graphicle-store-sql/connectors.rs",
            "repo_memory_revisions",
            1,
            "the private-turn upgrade pass reads the reviewed and retired memories of one repository in every namespace, so a person's decision keeps the turns it cites (owner only, once at open)",
        ),
        ("graphicle-store-sql/auth.rs", "am_jobs", 2, OWNER_ONLY),
        (
            "graphicle-store-sql/upgrade.rs",
            "<dynamic>",
            3,
            "the one-time upgrade of captured turns: owner-only, rewrites the rows of a connector or repository the upgrade itself selected, over every namespace",
        ),
        (
            "graphicle-store-sql/upgrade.rs",
            "am_document_reads",
            2,
            OWNER_ONLY,
        ),
        (
            "graphicle-store-sql/upgrade.rs",
            "am_vectors",
            4,
            OWNER_ONLY,
        ),
        (
            "graphicle-store-sql/upgrade.rs",
            "repo_memories",
            1,
            OWNER_ONLY,
        ),
        ("graphicle-store-sql/jobs.rs", "am_jobs", 22, JOB_QUEUE),
        (
            "graphicle-store-sql/jobs.rs",
            "am_call_reservations",
            1,
            JOB_QUEUE,
        ),
        (
            "graphicle-store-sql/jobs.rs",
            "am_model_cache",
            1,
            JOB_QUEUE,
        ),
        (
            "graphicle-store-sql/jobs.rs",
            "am_model_calls",
            1,
            JOB_QUEUE,
        ),
        (
            "graphicle-store-sql/ledger.rs",
            "am_call_reservations",
            2,
            JOB_QUEUE,
        ),
        ("graphicle-store-sql/ledger.rs", "am_jobs", 1, JOB_QUEUE),
        (
            "graphicle-store-sql/ledger.rs",
            "am_model_calls",
            1,
            JOB_QUEUE,
        ),
        ("graphicle/jobs.rs", "am_jobs", 8, JOB_QUEUE),
        (
            "graphicle-store-sql/claims.rs",
            "am_entity_links",
            1,
            "reviewed-state digest: entity links joined to claims, kept only for memory ids the scoped listing returned",
        ),
        (
            "graphicle/metering.rs",
            "credentials",
            1,
            "a unit-test helper",
        ),
        (
            "graphicle/namespace_owner.rs",
            "<dynamic>",
            2,
            "owner namespace export and restore over TABLES (each gated by owner authorize() and memory_namespace=?)",
        ),
        (
            "graphicle-store-sql/namespaced.rs",
            "am_jobs",
            1,
            "owner namespace operations: the parent subquery of a predicate whose outer table is filtered by namespace",
        ),
        (
            "graphicle-store-sql/namespaced.rs",
            "repo_memories",
            1,
            "owner namespace operations: the parent subquery of a predicate whose outer table is filtered by namespace",
        ),
        (
            "graphicle-store-sql/namespaced.rs",
            "repo_runs",
            1,
            "owner namespace operations: the parent subquery of a predicate whose outer table is filtered by namespace",
        ),
        (
            "graphicle-store-sql/job_admin.rs",
            "<dynamic>",
            2,
            WHOLE_PROJECT,
        ),
        (
            "graphicle-store-sql/job_admin.rs",
            "am_call_reservations",
            1,
            "reads the model calls of a job the caller's scoped job lookup just returned",
        ),
        (
            "graphicle-store-sql/job_admin.rs",
            "am_jobs",
            8,
            "project-wide queue admission checks (active jobs of a kind, active count), cancellation by the id a scoped lookup returned, the whole-project purge, and the owner-credential auto-observe round listings of a connector (4)",
        ),
        (
            "graphicle-store-sql/job_admin.rs",
            "am_model_calls",
            2,
            "reads calls of a scoped job; detaches metering records from jobs before a whole-project purge",
        ),
        (
            "graphicle-store-sql/passages.rs",
            "<dynamic>",
            3,
            "shared source passage-index table cleanup (not namespaced)",
        ),
        ("graphicle/product.rs", "am_jobs", 1, OWNER_ONLY),
        ("graphicle/search.rs", "am_call_reservations", 1, JOB_QUEUE),
        ("graphicle/store.rs", "am_jobs", 1, OWNER_ONLY),
        ("graphicle/store.rs", "am_query_cache", 1, WHOLE_PROJECT),
        (
            "graphicle/store.rs",
            "credentials",
            3,
            "credential revocation (2, admin/owner only) and one JSON path `'$.credentials'` in connector ACL lookup (1)",
        ),
        (
            "graphicle-store-sql/temporal.rs",
            "gf_alias_proposals",
            1,
            "a migration's backfill of accepted alias proposals: shared ones only (`memory_namespace IS NULL`, added to the statement once the column exists)",
        ),
        (
            "graphicle/work_state.rs",
            "am_work_state",
            1,
            "the table's CREATE statement",
        ),
        (
            "graphicle-store-sql/memory.rs",
            "repo_memories",
            2,
            "inherit_visibility: the drafts this job's scoped claims::propose just wrote, read and updated by their id",
        ),
        (
            "graphicle-store-sql/memory.rs",
            "repo_memory_revisions",
            1,
            "inherit_visibility: the draft revision this job's scoped claims::propose just wrote, updated by memory id and revision",
        ),
    ];
    let mut tables: Vec<&str> = graphicle_store_sql::namespaced::TABLES
        .iter()
        .map(|(t, _)| *t)
        .collect();
    tables.push("credentials");
    let found = unscoped_statements(&tables);
    let mut counts: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (file, table, excerpt) in found {
        counts.entry((file, table)).or_default().push(excerpt);
    }
    let mut problems = Vec::new();
    for ((file, table), excerpts) in &counts {
        match ALLOW.iter().find(|(f, t, _, _)| f == file && t == table) {
            Some((_, _, allowed, _)) if *allowed == excerpts.len() => {}
            Some((_, _, allowed, _)) => problems.push(format!(
                "{file}: {} unscoped statements on {table}, {allowed} allowed (update the count and its reason only after review):\n  {}",
                excerpts.len(),
                excerpts.join("\n  ")
            )),
            None => problems.push(format!(
                "{file}: SQL on {table} without `memory_namespace`:\n  {}",
                excerpts.join("\n  ")
            )),
        }
    }
    for (file, table, _, _) in ALLOW {
        if !counts.contains_key(&(file.to_string(), table.to_string())) {
            problems.push(format!(
                "{file}: allowlist entry for {table} matches nothing; remove it"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The `<crate>`-keyed `src/` roots the guard reads: this crate's own and,
/// until each domain's statements move here, the runtime's.
fn scanned_sources() -> [(&'static str, std::path::PathBuf); 2] {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    [
        ("graphicle-store-sql", here.join("src")),
        ("graphicle", here.join("../graphicle/src")),
    ]
}

/// (file, table, excerpt) for every string literal in the scanned crates'
/// `src/` trees that reads like SQL, names one of `tables` as a word, and
/// does not mention `memory_namespace`.
fn unscoped_statements(tables: &[&str]) -> Vec<(String, String, String)> {
    let verb = regex::Regex::new(r"\b(SELECT|INSERT|UPDATE|DELETE)\b").unwrap();
    let dynamic_table = regex::Regex::new(r#"\b(?:FROM|INTO|UPDATE|JOIN)\s+"?\{[^}]*\}"#).unwrap();
    let words: Vec<(&str, regex::Regex)> = tables
        .iter()
        .map(|table| (*table, regex::Regex::new(&format!(r"\b{table}\b")).unwrap()))
        .collect();
    let mut files = Vec::new();
    for (krate, src) in scanned_sources() {
        let mut dirs = vec![src.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files.push((krate, src.clone(), path));
                }
            }
        }
    }
    files.sort_by(|a, b| a.2.cmp(&b.2));
    let mut out = Vec::new();
    for (krate, src, path) in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let name = format!(
            "{krate}/{}",
            path.strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        );
        for (line, body) in string_literals(&text) {
            if !verb.is_match(&body) || body.contains("memory_namespace") {
                continue;
            }
            let excerpt: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
            let formatted = format!(
                "{name}:{line}: {}",
                excerpt.chars().take(140).collect::<String>()
            );
            for (table, word) in &words {
                if word.is_match(&body) {
                    out.push((name.clone(), table.to_string(), formatted.clone()));
                }
            }
            if dynamic_table.is_match(&body) {
                out.push((name.clone(), "<dynamic>".to_string(), formatted));
            }
        }
    }
    out
}

/// The string literals of a Rust source file with their first line. A small
/// lexer, not a pattern: comments, char and byte literals (`'"'`) and
/// lifetimes are skipped, and a raw string ends only at a quote followed by
/// its own number of `#`, so no quote in code can pair two literals and hide
/// the SQL between them.
fn string_literals(text: &str) -> Vec<(usize, String)> {
    let b = text.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let line = |at: usize| text[..at].matches('\n').count() + 1;
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 0;
                while i < b.len() {
                    if b[i..].starts_with(b"/*") {
                        depth += 1;
                        i += 2;
                    } else if b[i..].starts_with(b"*/") {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'r' if (i == 0
                || !ident(b[i - 1])
                || (b[i - 1] == b'b' && (i < 2 || !ident(b[i - 2]))))
                && {
                    let hashes = b[i + 1..].iter().take_while(|c| **c == b'#').count();
                    b.get(i + 1 + hashes) == Some(&b'"')
                } =>
            {
                let hashes = b[i + 1..].iter().take_while(|c| **c == b'#').count();
                let start = i + 2 + hashes;
                let close: Vec<u8> = std::iter::once(b'"')
                    .chain(std::iter::repeat_n(b'#', hashes))
                    .collect();
                let end = (start..b.len())
                    .find(|j| b[*j..].starts_with(&close))
                    .expect("unterminated raw string");
                out.push((line(i), text[start..end].to_string()));
                i = end + close.len();
            }
            b'"' => {
                let start = i + 1;
                let mut j = start;
                while b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                out.push((line(i), text[start..j].to_string()));
                i = j + 1;
            }
            b'\'' => {
                // A char literal ('x', '\'', '\u{..}', a multi-byte char) or a
                // lifetime ('a), which has no closing quote.
                if b.get(i + 1) == Some(&b'\\') {
                    let mut j = i + 3;
                    while b[j] != b'\'' {
                        j += 1;
                    }
                    i = j + 1;
                } else {
                    let width = text[i + 1..].chars().next().map_or(1, char::len_utf8);
                    i += if b.get(i + 1 + width) == Some(&b'\'') {
                        width + 2
                    } else {
                        1
                    };
                }
            }
            _ => i += 1,
        }
    }
    out
}

/// The lexer the SQL check stands on: quotes inside char literals, comments
/// and raw strings never pair two literals.
#[test]
fn the_sql_check_reads_every_literal() {
    let source = r##"
        let quote = |c: char| c != '"' && c != '\\' && c != '\'';
        // a comment's "quote
        /* a block's " quote /* nested " */ */
        fn f<'a>(x: &'a str) {}
        let a = "SELECT 1 FROM am_vectors";
        let b = r#"SELECT "x" FROM am_jobs"#;
        let c = b'"';
        let d = "esc \" still";
        let e = br"raw bytes";
    "##;
    let found: Vec<String> = string_literals(source)
        .into_iter()
        .map(|(_, s)| s)
        .collect();
    assert_eq!(
        found,
        [
            "SELECT 1 FROM am_vectors",
            "SELECT \"x\" FROM am_jobs",
            "esc \\\" still",
            "raw bytes",
        ]
    );
}

/// The total number of string literals that read like SQL across the
/// scanned crates. The Phase 1a crate split moves statements verbatim, so
/// the count must not change while code moves; a dropped or duplicated
/// statement fails here before the `it` suite would notice. Update the
/// constant only with a reviewed statement change.
#[test]
fn sql_statement_count_is_unchanged() {
    const COUNT: usize = 1103;
    let verb = regex::Regex::new(r"\b(SELECT|INSERT|UPDATE|DELETE)\b").unwrap();
    let mut found = 0;
    for (_, src) in scanned_sources() {
        let mut dirs = vec![src];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    found += string_literals(&text)
                        .into_iter()
                        .filter(|(_, body)| verb.is_match(body))
                        .count();
                }
            }
        }
    }
    assert_eq!(found, COUNT, "SQL statement literals across the crates");
}

/// The trait crate holds the backend-neutral domain types only: no SQL
/// string, no database driver.
#[test]
fn the_trait_crate_holds_no_sql() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let store = here.join("../graphicle-store");
    let verb = regex::Regex::new(r"\b(SELECT|INSERT|UPDATE|DELETE)\b").unwrap();
    let mut problems = Vec::new();
    for entry in std::fs::read_dir(store.join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            for (line, body) in string_literals(&text) {
                if verb.is_match(&body) {
                    problems.push(format!("{}:{line}: {body}", path.display()));
                }
            }
        }
    }
    let manifest = std::fs::read_to_string(store.join("Cargo.toml")).unwrap();
    for driver in ["rusqlite", "postgres", "r2d2"] {
        assert!(
            !manifest.contains(driver),
            "graphicle-store must not depend on {driver}"
        );
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
