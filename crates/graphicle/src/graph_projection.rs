//! Projection of a repository head set into the typed code graph and its
//! bi-temporal `gf_*` tables. One resident graph per `(repository_id, episode)`.
use crate::db::Connection;
use crate::platform::CanonicalExt;
use crate::{
    Error, Result, digest, now,
    store::{Principal, Store, repo, s},
    string,
};
use graphicle::{
    build::{BuildOptions, Diagnostics, build_owned},
    extract::ExtractOptions,
    graph::Graph,
    session::{GraphHandle, registry},
};
use graphicle_memory::graph::identity::{self, IdentityOptions};
use graphicle_store::{
    Budget, Effect, Outcome, Page, Precondition, Scope,
    cross_repo::{
        AccessState, CrossRepoStore, EdgeRow, EdgeSide, EdgeWrite, EpisodePackages,
        ExportIndexRecord, ExporterLinks, ImporterLinks, PackageRecord, ShadowedRepository,
        UnresolvedRow, UnresolvedWrite,
    },
    episode::{
        ClosedEdge, Contradiction, EdgeRef, EpisodeDelta, EpisodeEdge, EpisodeNode, EpisodeStore,
        NewEpisode, UnresolvedCall,
    },
    projection::ProjectionStore,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, PoisonError},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProjectionInfo {
    pub episode: String,
    pub nodes: usize,
    pub edges: usize,
    pub graph_ref: String,
    pub replayed: bool,
}

pub fn graph_ref(repository: &str, episode: &str) -> String {
    format!("{repository}:{episode}")
}

/// Whether the code graph holds the keys the engine extracts from YAML
/// (Graphify 0.9.95, #2214). Off: the projection leaves out the files the
/// engine reads with its YAML key extractor, so answers do not use those keys
/// yet (on a configuration-heavy project such as kubernetes they made answers
/// slower and no better); `graphicle graph` and its graph.json still have
/// them. Part of [`graph_format`], so a store follows a change of this choice
/// at its next sync.
const YAML_IN_CODE_GRAPH: bool = false;

/// Whether the projection reads `path` (see [`YAML_IN_CODE_GRAPH`]): not a
/// file the engine reads with its YAML key extractor. The package manifests
/// `apm.yml` and `apm.yaml` have an extractor of their own (a package node
/// and its dependencies), as in 0.1.6, and stay. Only a `.yaml` or `.yml`
/// name is looked up, so no other file is read for its extractor (a header's
/// is decided by its content).
fn projected(path: &Path) -> bool {
    if YAML_IN_CODE_GRAPH {
        return true;
    }
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    !((name.ends_with(".yaml") || name.ends_with(".yml"))
        && graphicle::extract::get_extractor(path).as_deref() == Some("yaml"))
}

/// The graph format of the linked engine: the Graphify release its extraction
/// follows and its AST cache schema, which changes whenever per-file
/// extraction output does, and the projection's own choice of files
/// ([`YAML_IN_CODE_GRAPH`]). Part of every episode id ([`episode_of`]).
pub fn graph_format() -> String {
    format!(
        "graphify-{}/ast-{}{}",
        graphicle::UPSTREAM_VERSION,
        graphicle::cache::AST_CACHE_SCHEMA,
        if YAML_IN_CODE_GRAPH { "" } else { "/no-yaml" }
    )
}

/// Deterministic digest of the repository head set (`path → sha256`) and the
/// engine's [`graph_format`]. An episode is the graph one engine format built
/// from one head set, so after an engine upgrade that changes extraction the
/// current head set is a new episode: the first sync projects it again, and
/// the graph, symbol and cross-repository rows follow the new node ids,
/// instead of the sync finding the head set recorded and keeping the older
/// engine's graph (Graphify 0.9.95 made each C# overload a node of its own).
/// Episodes recorded by an older engine stay in the history; they keep their
/// head sets in their attributes ([`stored_episode_heads`]).
pub fn episode_of(heads: &BTreeMap<String, String>) -> String {
    digest(&json!({"graph": graph_format(), "heads": heads}))
}

pub fn current_episode(db: &Connection, repository: &str) -> Result<String> {
    Ok(episode_of(&crate::store::heads(db, repository)?))
}

/// Durable per-repository extraction cache next to the SQLite file. Entries
/// are keyed by content and repository-relative path, so they hit across the
/// fresh materialization directory of every build. In-memory databases have
/// no directory and build without a cache.
pub fn cache_root(db: &Connection, repository: &str) -> Option<PathBuf> {
    let database = db.path().filter(|p| !p.is_empty())?;
    let directory = std::path::Path::new(database).parent()?;
    if !repository
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(directory.join("gf-cache").join(repository))
}

/// A resolver cache must never survive a change of engine implementation.
/// The executable's size, modification time and its first and last 4 MiB
/// identify the build: the Mach-O UUID or ELF build ID sits in the headers and
/// changes with any code change. Hashing a whole debug build (hundreds of
/// megabytes) took longer than the store's busy timeout.
fn engine_fingerprint() -> Option<&'static str> {
    static FINGERPRINT: OnceLock<Option<String>> = OnceLock::new();
    FINGERPRINT
        .get_or_init(|| {
            use sha2::{Digest, Sha256};
            use std::io::{Read, Seek, SeekFrom};
            const SPAN: u64 = 4 << 20;
            let path = std::env::current_exe().ok()?;
            let mut file = std::fs::File::open(&path).ok()?;
            let meta = file.metadata().ok()?;
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            let mut sha = Sha256::new();
            sha.update(meta.len().to_le_bytes());
            sha.update(modified.to_le_bytes());
            let mut buffer = vec![0u8; SPAN as usize];
            for start in [0, meta.len().saturating_sub(SPAN)] {
                file.seek(SeekFrom::Start(start)).ok()?;
                let mut read = 0;
                while read < buffer.len() {
                    let n = file.read(&mut buffer[read..]).ok()?;
                    if n == 0 {
                        break;
                    }
                    read += n;
                }
                sha.update(&buffer[..read]);
            }
            Some(format!("{:x}", sha.finalize()))
        })
        .as_deref()
}

/// Extract and build the typed graph for the current head set.
pub fn build_graph(db: &Connection, repository: &str) -> Result<(String, Graph)> {
    let (episode, graph, _) = build_graph_with_report(db, repository)?;
    Ok((episode, graph))
}

/// `build_graph` plus the extraction cache report of this run
/// (`{cached, changed, unchanged, unsupported}`). The report describes the
/// run, not the graph, so it is stored with the episode rather than inside
/// the graph attributes.
pub fn build_graph_with_report(
    db: &Connection,
    repository: &str,
) -> Result<(String, Graph, Value)> {
    let heads = crate::store::heads(db, repository)?;
    let episode = episode_of(&heads);
    // Keep the materialization root stable so the file-description and
    // root-sensitive resolver caches can actually be reused. Serialize before
    // preparing it: another build must not mutate files during extraction.
    static EXTRACTION: Mutex<()> = Mutex::new(());
    let _serial = EXTRACTION.lock().unwrap_or_else(PoisonError::into_inner);
    let cache = cache_root(db, repository);
    let dir = crate::phase::phase("graph_materialize", || {
        crate::graph_materialize::prepare(db, repository, &heads, cache.as_deref())
    })?;
    // Canonical root: node identities derive from paths relative to it, and a
    // root that crosses a symlink would make cached and fresh records diverge.
    let root = dir.path().canonical()?;
    // The project's extension declarations (`.graphiclerc`), which the
    // extraction below activates as well, decide a file's extractor.
    graphicle::rcfile::activate_language_overrides(&root);
    let files: Vec<PathBuf> = heads
        .keys()
        .map(|p| root.join(p))
        .filter(|p| projected(p))
        .collect();
    // A contended cross-process cache gets an isolated uncached tree.
    let cache = cache.filter(|_| dir.report.cached);
    if let Some(cache) = &cache {
        std::fs::create_dir_all(cache)?;
    }
    let (extraction, report) = crate::phase::phase("graph_extract", || {
        graphicle::incremental::extract(
            &files,
            &ExtractOptions {
                root: Some(root.clone()),
                use_cache: cache.is_some(),
                cache_root: cache.clone(),
                // Receiver-aware method resolution: additive `calls`
                // edges labelled `derivation: inferred` + `receiver_evidence`;
                // ambiguous receivers land in `attributes.unresolved_calls`.
                receiver_resolution: true,
                test_identities: true,
                ..Default::default()
            },
            cache
                .as_ref()
                .filter(|_| engine_fingerprint().is_some())
                .map(|p| p.join("resolution"))
                .as_deref(),
            engine_fingerprint().unwrap_or("uncached"),
        )
    })?;
    let extraction_summary = json!({
        "cached": cache.is_some(),
        "materialization": dir.report,
        "changed": report.parsing.changed.len(),
        "unchanged": report.parsing.unchanged + report.skipped_parsing,
        "unsupported": report.parsing.unsupported,
        "resolution": {"dirty_files":report.dirty_files,"resolved_files":report.resolved_files,
            "context_files":report.context_files,"reused_files":report.reused_files,
            "skipped_parsing":report.skipped_parsing,
            "components":report.components,"largest_component":report.largest_component,
            "fallback":report.fallback},
    });
    drop(report);
    drop(files);
    // Multigraph keyed by relation: the extractors emit parallel edges with
    // distinct relations between one pair (`calls`+`contains` for a nested
    // function, `inherits`+`uses`, `imports`+`imports_from`); the parity
    // non-multigraph build folds them into one edge with mixed attributes.
    // `build_owned` consumes the extraction so the records are moved into the
    // graph instead of being copied (the borrowing `build` holds both).
    let mut graph = crate::phase::phase("graph_assemble", || {
        build_owned(
            vec![extraction],
            &BuildOptions {
                directed: true,
                root: Some(root.clone()),
                multigraph: true,
                ..Default::default()
            },
            &mut Diagnostics::default(),
            None,
        )
    })?;
    // Durable identity: every persisted node carries a content-independent
    // `stable_id` and a content `revision`; every edge its `derivation`.
    // A PR scratch project's ids are scoped by its folder project, so a symbol has one `stable_id` in both; its nodes still name the
    // scratch project as their `repo`, where their episode is recorded.
    let scope = identity_scope(db, repository)?;
    crate::phase::phase("graph_identity", || {
        identity::annotate(
            &mut graph,
            &IdentityOptions {
                repo: scope.clone(),
                root: Some(root.clone()),
                strip_prefix: Some(root.to_string_lossy().into_owned()),
                sources: BTreeMap::new(),
            },
        )
    })?;
    if scope != repository {
        for node in graph.nodes_mut() {
            node.attributes.insert("repo".into(), json!(repository));
        }
    }
    Ok((episode, graph, extraction_summary))
}

/// The identity scope of `repository`'s `stable_id`s: its own
/// id, or for a PR scratch project linked to a folder project
/// ([`crate::folders::scratch_of`]) that project's id.
pub fn identity_scope(db: &Connection, repository: &str) -> Result<String> {
    Ok(crate::folders::scratch_of(db, repository)?.unwrap_or_else(|| repository.to_string()))
}

fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn edge_key_value(text: &str) -> Value {
    if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(text).unwrap_or_else(|_| json!(text))
    }
}

pub(crate) fn scope(workspace: &str, repository: &str) -> Scope {
    Scope {
        workspace: workspace.into(),
        credential: String::new(),
        permission: String::new(),
        namespace: None,
        repository: Some(repository.into()),
    }
}

pub fn episode_row(db: &Connection, repository: &str, episode: &str) -> Result<Option<Value>> {
    Ok(db
        .episode(&scope("", repository), repository, episode)?
        .map(|row| {
            json!({
                "episode": row.episode,
                "sequence": row.sequence,
                "created_at": row.created_at,
                "node_count": row.node_count,
                "edge_count": row.edge_count,
                "directed": i64::from(row.directed),
                "multigraph": i64::from(row.multigraph),
                "attributes": row.attributes,
                "parent_episode": row.parent,
            })
        }))
}

/// Whether `episode` has been recorded for this repository (G04 arm gate).
pub fn is_recorded(db: &Connection, repository: &str, episode: &str) -> Result<bool> {
    Ok(episode_row(db, repository, episode)?.is_some())
}

/// Persist `graph` as `episode`: close live rows that disappeared or changed,
/// insert new ones, never delete. Idempotent for an already recorded episode.
pub fn persist(db: &Connection, repository: &str, episode: &str, graph: &Graph) -> Result<bool> {
    persist_with_report(db, repository, episode, graph, None)
}

/// Episode attribute key holding the extraction run report; stripped on `load`.
pub const EXTRACTION_RUN: &str = "extraction_run";
/// Complete source manifest of the episode, including documents and files
/// the AST extractor does not understand. This is storage metadata, not a
/// graph attribute returned by `load`.
const SOURCE_HEADS: &str = "source_heads";

/// The source manifest stored with a recorded episode, or `None` for an
/// episode recorded without one (older stores, or a graph persisted for a
/// head set other than the current one). One row read: unlike
/// [`episode_heads`], it never searches the retained sync manifests, so a
/// query path can afford it.
pub fn stored_episode_heads(
    db: &Connection,
    repository: &str,
    episode: &str,
) -> Result<Option<BTreeMap<String, String>>> {
    let row = episode_row(db, repository, episode)?
        .ok_or_else(|| Error::bad("Unknown graph episode for this repository"))?;
    let attributes: Value = serde_json::from_str(s(&row, "attributes"))?;
    Ok(match attributes.get(SOURCE_HEADS) {
        Some(value) => Some(serde_json::from_value(value.clone())?),
        None => None,
    })
}

/// Exact source revisions for a recorded episode. Older stores can recover
/// them from retained sync manifests; no current file is substituted for a
/// historical file merely because the paths match.
pub fn episode_heads(
    db: &Connection,
    repository: &str,
    episode: &str,
) -> Result<Option<BTreeMap<String, String>>> {
    if let Some(heads) = stored_episode_heads(db, repository, episode)? {
        return Ok(Some(heads));
    }
    let current = crate::store::heads(db, repository)?;
    if episode_of(&current) == episode {
        return Ok(Some(current));
    }
    for snapshot in db.snapshot_manifests(&scope("", repository), repository)? {
        let manifest: BTreeMap<String, Value> = serde_json::from_str(&snapshot)?;
        let heads: BTreeMap<String, String> = manifest
            .into_iter()
            .map(|(path, entry)| (path, s(&entry, "sha256").to_string()))
            .collect();
        if episode_of(&heads) == episode {
            return Ok(Some(heads));
        }
    }
    Ok(None)
}

const CHUNK: usize = 1000;

pub fn persist_with_report(
    db: &Connection,
    repository: &str,
    episode: &str,
    graph: &Graph,
    extraction: Option<&Value>,
) -> Result<bool> {
    let scope = scope("", repository);
    if db.episode(&scope, repository, episode)?.is_some() {
        return Ok(false);
    }
    let write = db.begin_projection(&scope)?;
    let stamp = now();
    let heads = crate::store::heads(db, repository)?;
    let delta = crate::graph_delta::Plan::new(db, repository, graph)?;
    let mut attributes = episode_attributes(graph, extraction);
    if let Some(report) = attributes
        .get_mut(EXTRACTION_RUN)
        .and_then(Value::as_object_mut)
    {
        report.insert("persistence".into(), serde_json::to_value(&delta.stats)?);
    }
    let head_set = episode_of(&heads) == episode;
    if head_set {
        attributes[SOURCE_HEADS] = json!(heads);
    }
    let parent = db.latest(&scope, repository)?;
    let unresolved_calls = graph.attributes()[UNRESOLVED_CALLS]
        .as_array()
        .into_iter()
        .flatten()
        .map(|call| UnresolvedCall {
            caller: call["caller"].as_str().unwrap_or("").into(),
            callee: call["callee"].as_str().unwrap_or("").into(),
            call: graphicle_memory::text::canonical(call),
        })
        .collect();
    let mut writer = db.record(
        &scope,
        &NewEpisode {
            repository: repository.into(),
            episode: episode.into(),
            created_at: stamp.clone(),
            created_us: crate::temporal_graph::instant(&stamp)?,
            node_count: graph.node_count(),
            edge_count: graph.edge_count(),
            directed: graph.is_directed(),
            multigraph: graph.is_multigraph(),
            attributes: graphicle_memory::text::canonical(&attributes),
            dirty_owners: delta.dirty().iter().cloned().collect(),
            unresolved_calls,
        },
    )?;
    let nodes = graph.nodes();
    let node_ids: Vec<String> = nodes.iter().map(|node| text(&node.id)).collect();
    let mut chunk = EpisodeDelta::default();
    let mut buffer = String::new();
    for (index, node) in nodes.iter().enumerate() {
        if !delta.changed(&node.attributes) {
            continue;
        }
        canonical_into(&mut buffer, &node.attributes);
        chunk.nodes.push(EpisodeNode {
            id: node_ids[index].clone(),
            owner: crate::graph_delta::owner(&node.attributes).into(),
            data: std::mem::take(&mut buffer),
        });
        if chunk.nodes.len() >= CHUNK {
            writer.append(std::mem::take(&mut chunk))?;
        }
    }
    for (source, target, edge) in graph.iter_edges() {
        if !delta.changed(&edge.attributes) {
            continue;
        }
        let field = |key: &str| {
            edge.attributes
                .get(key)
                .filter(|v| !v.is_null())
                .map(text)
                .unwrap_or_default()
        };
        canonical_into(&mut buffer, &edge.attributes);
        chunk.edges.push(EpisodeEdge {
            from: node_ids[source].clone(),
            to: node_ids[target].clone(),
            relation: edge
                .attributes
                .get("relation")
                .map(text)
                .unwrap_or_default(),
            key: edge_key_text(&edge.key),
            owner: crate::graph_delta::owner(&edge.attributes).into(),
            data: std::mem::take(&mut buffer),
            source_file: field("source_file"),
            source_location: field("source_location"),
            derivation: field("derivation"),
        });
        if chunk.edges.len() >= CHUNK {
            writer.append(std::mem::take(&mut chunk))?;
        }
    }
    writer.append(chunk)?;
    let report = writer.commit(Precondition::IfAbsent)?;
    if !report.closed_edges.is_empty() {
        let contradictions = contradictions_of(
            db,
            &scope,
            repository,
            graph,
            &node_ids,
            &report.closed_edges,
        )?;
        db.record_contradictions(&scope, repository, episode, &stamp, &contradictions)?;
    }
    let position: HashMap<&str, usize> = node_ids
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect();
    let workspace = crate::invalidation::workspace_of(db, repository)?;
    crate::invalidation::record_graph_nodes(
        db,
        &workspace,
        repository,
        report.inserted_nodes.iter().map(|id| {
            (
                id.as_str(),
                nodes[position[id.as_str()]]
                    .attributes
                    .get("relpath")
                    .and_then(Value::as_str)
                    .filter(|p| !p.is_empty()),
            )
        }),
        report.closed_nodes.iter().map(String::as_str),
        report.inserted_nodes.len() < nodes.len(),
    )?;
    delta.finish(db, repository)?;
    if head_set {
        crate::symbols::record(
            db,
            repository,
            episode,
            graph,
            &heads,
            parent.as_deref(),
            delta.dirty(),
        )?;
    }
    write.commit()?;
    Ok(true)
}

fn edge_key_text(key: &Value) -> String {
    if key.is_null() {
        String::new()
    } else {
        key.to_string()
    }
}

/// The closed edges of a cardinality-one relation whose subject now points
/// at exactly one different target: contradictions, not disappearances.
fn contradictions_of(
    db: &Connection,
    scope: &Scope,
    repository: &str,
    graph: &Graph,
    node_ids: &[String],
    closed: &[ClosedEdge],
) -> Result<Vec<Contradiction>> {
    let mut refs = Vec::new();
    let mut subjects = Vec::new();
    for (source, target, edge) in graph.iter_edges() {
        let relation = edge
            .attributes
            .get("relation")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(pair) = single_valued(
            relation,
            &node_ids[source],
            &node_ids[target],
            &edge.attributes,
        ) {
            refs.push(EdgeRef {
                from: node_ids[source].clone(),
                to: node_ids[target].clone(),
                relation: relation.to_string(),
                key: edge_key_text(&edge.key),
            });
            subjects.push(pair);
        }
    }
    let mut single_now: HashMap<(String, String), Vec<(String, i64)>> = HashMap::new();
    for (((subject, other), edge), id) in subjects
        .into_iter()
        .zip(&refs)
        .zip(db.live_edge_ids(scope, repository, &refs)?)
    {
        if let Some(id) = id {
            single_now
                .entry((edge.relation.clone(), subject))
                .or_default()
                .push((other, id));
        }
    }
    let mut candidates = Vec::new();
    for old in closed {
        let attributes: Map<String, Value> = serde_json::from_str(&old.data).unwrap_or_default();
        let Some((subject, old_other)) =
            single_valued(&old.relation, &old.from, &old.to, &attributes)
        else {
            continue;
        };
        let Some(current) = single_now.get(&(old.relation.clone(), subject.clone())) else {
            continue;
        };
        let [(new_other, new_row_id)] = current.as_slice() else {
            continue;
        };
        if *new_other == old_other || interface_like(graph, &subject) {
            continue;
        }
        candidates.push(Contradiction {
            relation: old.relation.clone(),
            subject,
            old_target: old_other,
            new_target: new_other.clone(),
            old_edge: old.id,
            new_edge: *new_row_id,
        });
    }
    let old_targets: Vec<String> = candidates.iter().map(|c| c.old_target.clone()).collect();
    let old_stable = db.stable_ids(scope, repository, &old_targets)?;
    Ok(candidates
        .into_iter()
        .zip(old_stable)
        .filter(|(candidate, old_stable)| {
            let new_stable = graph
                .node_index(&json!(candidate.new_target))
                .and_then(|index| graph.nodes()[index].attributes.get("stable_id"))
                .and_then(Value::as_str);
            !matches!((new_stable, old_stable.as_deref()), (Some(new), Some(old)) if new == old)
        })
        .map(|(candidate, _)| candidate)
        .collect())
}

/// `serde_json::Value` serialized with object keys in byte order: the same
/// bytes as `graphicle_memory::text::canonical`, without cloning the tree.
struct Canonical<'a>(&'a Value);

impl Serialize for Canonical<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(fields) => CanonicalMap(fields).serialize(serializer),
            Value::Array(items) => serializer.collect_seq(items.iter().map(Canonical)),
            other => other.serialize(serializer),
        }
    }
}

struct CanonicalMap<'a>(&'a Map<String, Value>);

impl Serialize for CanonicalMap<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut sorted: Vec<(&String, &Value)> = self.0.iter().collect();
        sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let mut map = serializer.serialize_map(Some(sorted.len()))?;
        for (key, value) in sorted {
            map.serialize_entry(key, &Canonical(value))?;
        }
        map.end()
    }
}

pub(crate) struct CanonicalRecord<'a>(pub(crate) &'a graphicle::record::Attributes);
impl Serialize for CanonicalRecord<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut sorted = self.0.iter().collect::<Vec<_>>();
        sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let mut map = serializer.serialize_map(Some(sorted.len()))?;
        for (key, value) in sorted {
            map.serialize_entry(key, &Canonical(value))?;
        }
        map.end()
    }
}

/// Canonical JSON of `fields` written into `out` (cleared first).
fn canonical_into(out: &mut String, fields: &graphicle::record::Attributes) {
    out.clear();
    // serde_json only emits valid UTF-8.
    let mut bytes = std::mem::take(out).into_bytes();
    serde_json::to_writer(&mut bytes, &CanonicalRecord(fields))
        .expect("JSON values are serializable");
    *out = String::from_utf8(bytes).expect("serde_json emits UTF-8");
}

/// File extensions of languages whose classes extend at most one class.
/// Python, C++, Perl, Scala (`with`) and Lisp allow several and stay out.
const SINGLE_INHERITANCE: &[&str] = &[
    "java", "kt", "kts", "cs", "swift", "dart", "ts", "tsx", "js", "jsx", "mjs", "cjs", "php",
    "rb", "m", "mm", "cls", "trigger", "groovy", "vb",
];

/// The (subject, other) pair of an edge whose relation has declared
/// cardinality one on the subject side; `None` for multi-valued relations
/// (`calls`, `imports`, `references`, ...) which never auto-close except by
/// disappearance. `contains` is one-valued on the child, so the subject is
/// the target; `inherits`/`extends` only count in single-inheritance languages.
fn single_valued(
    relation: &str,
    source: &str,
    target: &str,
    attributes: &impl graphicle::record::Properties,
) -> Option<(String, String)> {
    match relation {
        "defined_in" => Some((source.to_string(), target.to_string())),
        "contains" => Some((target.to_string(), source.to_string())),
        "inherits" | "extends" => {
            let file = attributes.get("source_file").and_then(Value::as_str)?;
            let extension = std::path::Path::new(file)
                .extension()
                .and_then(|e| e.to_str())?
                .to_ascii_lowercase();
            SINGLE_INHERITANCE
                .contains(&extension.as_str())
                .then(|| (source.to_string(), target.to_string()))
        }
        _ => None,
    }
}

/// Interface-like declarations may extend several parents even in
/// single-inheritance languages; their `inherits` edges are not one-valued.
fn interface_like(graph: &Graph, node_id: &str) -> bool {
    graph
        .node_index(&json!(node_id))
        .and_then(|index| graph.nodes()[index].attributes.get("label"))
        .and_then(Value::as_str)
        .is_some_and(|label| {
            let label = label.to_ascii_lowercase();
            ["interface", "protocol", "trait", "mixin"]
                .iter()
                .any(|kind| label.contains(kind))
        })
}

/// Contradiction markers recorded for `episode` (or every episode when `None`).
pub fn contradictions(
    db: &Connection,
    repository: &str,
    episode: Option<&str>,
) -> Result<Vec<Value>> {
    Ok(db
        .contradictions(&scope("", repository), repository, episode)?
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id,
                "episode": row.episode,
                "relation": row.relation,
                "subject": row.subject,
                "old_target": row.old_target,
                "new_target": row.new_target,
                "old_edge_row_id": row.old_edge,
                "new_edge_row_id": row.new_edge,
                "recorded_at": row.recorded_at,
            })
        })
        .collect())
}

/// Reconstruct the graph exactly as it was at `episode`.
pub fn load(db: &Connection, repository: &str, episode: &str) -> Result<Graph> {
    let scope = scope("", repository);
    let row = db
        .episode(&scope, repository, episode)?
        .ok_or_else(|| Error::bad("Unknown graph episode for this repository"))?;
    let mut attributes: Value = serde_json::from_str(&row.attributes)?;
    if let Value::Object(fields) = &mut attributes {
        fields.remove(EXTRACTION_RUN);
        fields.remove(SOURCE_HEADS);
        if fields.remove("unresolved_calls_count").is_some() {
            fields.insert(
                UNRESOLVED_CALLS.into(),
                Value::Array(unresolved_calls(db, repository, episode)?),
            );
        }
    }
    let mut graph = Graph::with_capacity(
        row.directed,
        row.multigraph,
        row.node_count as usize,
        row.edge_count as usize,
    );
    *graph.attributes_mut() = if attributes.is_object() {
        attributes
    } else {
        json!({})
    };
    let mut page = Page {
        after: None,
        limit: CHUNK * 5,
    };
    loop {
        let nodes = db.nodes(&scope, repository, episode, &page)?;
        for node in nodes.items {
            let mut fields: Map<String, Value> = serde_json::from_str(&node.data)?;
            fields.shift_remove("id");
            graph.add_node(json!(node.id), fields)?;
        }
        match nodes.next {
            Some(next) => page.after = Some(next),
            None => break,
        }
    }
    page.after = None;
    loop {
        let edges = db.edges(&scope, repository, episode, &page)?;
        for edge in edges.items {
            let mut fields: Map<String, Value> = serde_json::from_str(&edge.data)?;
            fields.shift_remove("source");
            fields.shift_remove("target");
            let key = if row.multigraph {
                fields.shift_remove("key");
                Some(edge_key_value(&edge.key))
            } else {
                None
            };
            graph.add_edge(json!(edge.from), json!(edge.to), key, fields)?;
        }
        match edges.next {
            Some(next) => page.after = Some(next),
            None => break,
        }
    }
    Ok(graph)
}

/// The resident handle for a recorded episode, reopened from the tables when
/// the registry evicted it.
pub fn resident(db: &Connection, repository: &str, episode: &str) -> Result<GraphHandle> {
    let reference = graph_ref(repository, episode);
    if let Ok(handle) = registry().get(&reference) {
        return Ok(handle);
    }
    // The episode's saved graph and index (crate::query_graph), else the
    // graph read from the store's rows.
    if let Some((graph, index)) = crate::phase::phase("graph_saved_read", || {
        crate::query_graph::read(db, repository, episode)
    }) {
        let handle = GraphHandle::new(graph);
        registry().open(handle.clone(), Some(&reference));
        graphicle_memory::graph::retrieval::install_index(&reference, &handle, index);
        return Ok(handle);
    }
    let handle = GraphHandle::new(load(db, repository, episode)?);
    registry().open(handle.clone(), Some(&reference));
    Ok(handle)
}

pub fn episodes(db: &Connection, repository: &str) -> Result<Vec<Value>> {
    let rows = db.episodes(
        &scope("", repository),
        repository,
        &Page {
            after: None,
            limit: usize::MAX / 2,
        },
        Budget {
            max_rows: u32::MAX - 1,
            max_bytes: u64::MAX,
        },
    )?;
    rows.items
        .into_iter()
        .map(|row| {
            let attributes: Value = serde_json::from_str(&row.attributes).unwrap_or(Value::Null);
            Ok(json!({
                "episode": row.episode,
                "sequence": row.sequence,
                "created_at": row.created_at,
                "node_count": row.node_count,
                "edge_count": row.edge_count,
                "parent_episode": row.parent,
                "extraction": attributes.get(EXTRACTION_RUN).cloned().unwrap_or(Value::Null),
            }))
        })
        .collect()
}

/// Graph attribute holding the receiver-resolution leftovers; stored in
/// `gf_unresolved_calls` (one row per call, closed when the next episode is
/// recorded) instead of the episode's attribute blob so retention can drop it.
pub const UNRESOLVED_CALLS: &str = "unresolved_calls";

fn episode_attributes(graph: &Graph, extraction: Option<&Value>) -> Value {
    let mut attributes = graph.attributes().clone();
    if let Value::Object(fields) = &mut attributes {
        if let Some(calls) = fields.remove(UNRESOLVED_CALLS) {
            let count = calls.as_array().map_or(0, Vec::len);
            fields.insert("unresolved_calls_count".into(), json!(count));
        }
        if let Some(extraction) = extraction {
            fields.insert(EXTRACTION_RUN.into(), extraction.clone());
        }
    }
    attributes
}

/// The episode's `unresolved_calls` as stored in `gf_unresolved_calls`
/// (empty once retention has dropped them).
pub fn unresolved_calls(db: &Connection, repository: &str, episode: &str) -> Result<Vec<Value>> {
    db.unresolved_calls(&scope("", repository), repository, episode)?
        .iter()
        .map(|call| Ok(serde_json::from_str(call)?))
        .collect()
}

/// Attach `label` (a commit sha, "main", "base", ...) to a recorded episode.
/// Re-labelling moves the label; labelling the same episode again is a no-op.
pub fn label_episode(
    db: &Connection,
    workspace: &str,
    repository: &str,
    label: &str,
    episode: &str,
) -> Result<()> {
    if label.is_empty() || label.len() > 128 || label == "latest" || label == "working" {
        return Err(Error::bad("Invalid episode label"));
    }
    let scope = scope(workspace, repository);
    if db.episode(&scope, repository, episode)?.is_none() {
        return Err(Error::bad("Unknown graph episode for this repository"));
    }
    if let Some(verified) = db.commit_episode(&scope, repository, label)?
        && verified != episode
    {
        return Err(Error::conflict(
            "A verified Git commit cannot be relabelled to a different episode",
        ));
    }
    db.label(&scope, repository, episode, label, &now())?;
    Ok(())
}

pub fn labels(db: &Connection, workspace: &str, repository: &str) -> Result<Vec<Value>> {
    Ok(db
        .labels(&scope(workspace, repository), repository)?
        .into_iter()
        .map(|label| {
            json!({"label": label.name, "episode_id": label.episode, "created_at": label.created_at})
        })
        .collect())
}

/// Resolve an episode selector: a recorded episode id, a label, or
/// `latest` (most recently recorded) / `working` (the current head set,
/// which must already be recorded).
pub fn resolve_episode(
    db: &Connection,
    workspace: &str,
    repository: &str,
    selector: &str,
) -> Result<String> {
    if selector.is_empty() || selector.len() > 128 {
        return Err(Error::bad("Invalid episode selector"));
    }
    match selector {
        "working" => {
            let current = current_episode(db, repository)?;
            if episode_row(db, repository, &current)?.is_none() {
                return Err(Error::bad(
                    "The working head set has not been projected yet",
                ));
            }
            return Ok(current);
        }
        "latest" => {
            return db
                .latest(&scope(workspace, repository), repository)?
                .ok_or_else(|| Error::bad("No graph episode recorded for this repository"));
        }
        _ => {}
    }
    if episode_row(db, repository, selector)?.is_some() {
        return Ok(selector.to_string());
    }
    db.label_target(&scope(workspace, repository), repository, selector)?
        .ok_or_else(|| Error::bad("Unknown episode or label for this repository"))
}

fn info(
    db: &Connection,
    repository: &str,
    episode: &str,
    replayed: bool,
) -> Result<ProjectionInfo> {
    let row = episode_row(db, repository, episode)?
        .ok_or_else(|| Error::bad("Unknown graph episode for this repository"))?;
    Ok(ProjectionInfo {
        episode: episode.to_string(),
        nodes: row["node_count"].as_u64().unwrap_or(0) as usize,
        edges: row["edge_count"].as_u64().unwrap_or(0) as usize,
        graph_ref: graph_ref(repository, episode),
        replayed,
    })
}

/// Whether the current head set's episode is recorded; if so, its graph is a
/// projection of exactly the files in the store, so no graph node is stale:
/// clear the repository's `graph_node` markers. A sync leaves markers that no
/// new projection would clear when its head set was already projected (a
/// file edited and then restored) or when a projection job replays a
/// recorded episode. Returns how many markers were cleared.
pub fn clear_stale_when_current(db: &Connection, repository: &str) -> Result<usize> {
    let episode = current_episode(db, repository)?;
    if episode_row(db, repository, &episode)?.is_none() {
        return Ok(0);
    }
    let workspace = crate::invalidation::workspace_of(db, repository)?;
    crate::invalidation::clear_stale_prefix(
        db,
        &workspace,
        crate::invalidation::GRAPH_NODE,
        &format!("{repository}:"),
    )
}

/// The post-commit effect that reopens a recorded episode's graph handle.
fn open_handle(repository: &str, episode: &str) -> Effect {
    Effect::OpenGraphHandle {
        repository: repository.to_string(),
        episode: episode.to_string(),
    }
}

/// Build and persist the current head set inside one authorized transaction;
/// the registry open is an [`Effect::OpenGraphHandle`] the caller runs after
/// the commit.
pub fn project(
    db: &Connection,
    repository: &str,
    _principal: &Principal,
) -> Result<Outcome<ProjectionInfo>> {
    let episode = current_episode(db, repository)?;
    if episode_row(db, repository, &episode)?.is_some() {
        // A replayed head set's symbols become the live ones.
        crate::symbols::ensure(db, repository, &episode)?;
        clear_stale_when_current(db, repository)?;
        return Ok(Outcome::new(
            info(db, repository, &episode, true)?,
            vec![open_handle(repository, &episode)],
        ));
    }
    let (episode, graph, extraction) =
        crate::phase::phase("graph_build", || build_graph_with_report(db, repository))?;
    crate::phase::phase("graph_persist", || {
        persist_with_report(db, repository, &episode, &graph, Some(&extraction))
    })?;
    Ok(Outcome::new(
        info(db, repository, &episode, false)?,
        vec![open_handle(repository, &episode)],
    ))
}

/// A graph built outside any write transaction: `(episode, graph, report)`.
pub type Built = (String, Graph, Value);

/// Phase one of a projection, for a read-only snapshot: `None` when the
/// current head set is already recorded (and now resident), else the built
/// graph. Extraction reads blobs and a file cache only, never SQLite writes,
/// so it must not run while holding the write lock: a large repository takes
/// longer than the store's busy timeout.
pub fn prebuild(db: &Connection, repository: &str) -> Result<Option<Built>> {
    let episode = current_episode(db, repository)?;
    if episode_row(db, repository, &episode)?.is_some() {
        resident(db, repository, &episode)?;
        return Ok(None);
    }
    Ok(Some(crate::phase::phase("graph_build", || {
        build_graph_with_report(db, repository)
    })?))
}

/// Phase two, inside the write transaction: record a graph from `prebuild`
/// when it still matches the current head set and nobody recorded it first.
/// If the head set moved in between, build here rather than record a stale
/// graph (the rare race keeps the old single-phase behaviour).
pub fn project_prebuilt(
    db: &Connection,
    repository: &str,
    principal: &Principal,
    built: Option<Built>,
) -> Result<Outcome<ProjectionInfo>> {
    let episode = current_episode(db, repository)?;
    if episode_row(db, repository, &episode)?.is_some() {
        crate::symbols::ensure(db, repository, &episode)?;
        clear_stale_when_current(db, repository)?;
        return Ok(Outcome::new(
            info(db, repository, &episode, true)?,
            vec![open_handle(repository, &episode)],
        ));
    }
    match built {
        Some((built_episode, graph, extraction)) if built_episode == episode => {
            crate::phase::phase("graph_persist", || {
                persist_with_report(db, repository, &episode, &graph, Some(&extraction))
            })?;
            Ok(Outcome::new(
                info(db, repository, &episode, false)?,
                vec![open_handle(repository, &episode)],
            ))
        }
        _ => project(db, repository, principal),
    }
}

/// Read the head set under the caller's authority, build outside SQLite, then
/// persist if the head set is still the same and nobody recorded it first.
pub fn project_store(
    store: &Store,
    workspace: &str,
    token: &str,
    repository: &str,
) -> Result<ProjectionInfo> {
    let (identifier, built) = store.authorized_read(workspace, token, "read", |db, p| {
        let repository = repo(db, p, repository)?;
        let identifier = s(&repository, "id").to_string();
        let episode = current_episode(db, &identifier)?;
        if episode_row(db, &identifier, &episode)?.is_some() {
            resident(db, &identifier, &episode)?;
            return Ok((identifier, None));
        }
        let built =
            crate::phase::phase("graph_build", || build_graph_with_report(db, &identifier))?;
        Ok((identifier, Some(built)))
    })?;
    store.write_as(&crate::store::read_scope(workspace, token, "read"), |db, p| {
        let repository = repo(db, p, &identifier)?;
        let identifier = s(&repository, "id");
        let current = current_episode(db, identifier)?;
        match built {
            Some((episode, graph, extraction)) if episode == current => {
                let recorded = crate::phase::phase("graph_persist", || {
                    persist_with_report(db, identifier, &episode, &graph, Some(&extraction))
                })?;
                if !recorded {
                    clear_stale_when_current(db, identifier)?;
                }
                Ok(Outcome::new(
                    info(db, identifier, &episode, !recorded)?,
                    vec![open_handle(identifier, &episode)],
                ))
            }
            Some(_) => Err(Error::conflict("Repository changed while projecting")),
            None => {
                crate::symbols::ensure(db, identifier, &current)?;
                clear_stale_when_current(db, identifier)?;
                Ok(Outcome::new(info(db, identifier, &current, true)?, vec![]))
            }
        }
    })
    .map(|outcome| crate::effects::run(store, outcome))
}

impl Store {
    /// Episodes and labels of a repository, for the `graph_episodes` MCP tool.
    pub fn episode_listing(&self, workspace: &str, token: &str, repository: &str) -> Result<Value> {
        let mut listing = self.graph_episodes(workspace, token, repository)?;
        self.authorized_read(workspace, token, "read", |db, p| {
            let repository = repo(db, p, repository)?;
            listing["repo"] = json!(s(&repository, "name"));
            listing["count"] = json!(episodes(db, s(&repository, "id"))?.len());
            Ok(())
        })?;
        Ok(listing)
    }

    pub fn graph_project(&self, workspace: &str, token: &str, repository: &str) -> Result<Value> {
        Ok(json!(project_store(self, workspace, token, repository)?))
    }
    pub fn graph_episodes(&self, workspace: &str, token: &str, repository: &str) -> Result<Value> {
        self.authorized_read(workspace, token, "read", |db, p| {
            let repository = repo(db, p, repository)?;
            let identifier = s(&repository, "id");
            let mut listed = episodes(db, identifier)?;
            let labels = labels(db, workspace, identifier)?;
            for episode in &mut listed {
                let mine: Vec<Value> = labels
                    .iter()
                    .filter(|l| l["episode_id"] == episode["episode"])
                    .map(|l| l["label"].clone())
                    .collect();
                episode["labels"] = json!(mine);
            }
            Ok(json!({
                "current_episode": current_episode(db, identifier)?,
                "episodes": listed,
                "labels": labels,
            }))
        })
    }
    /// Label a recorded episode (`episode` may itself be a selector).
    pub fn graph_label(
        &self,
        workspace: &str,
        token: &str,
        repository: &str,
        label: &str,
        episode: &str,
    ) -> Result<Value> {
        self.write_as(&crate::store::read_scope(workspace, token, "collect"), |db, p| {
            let repository = repo(db, p, repository)?;
            let identifier = s(&repository, "id");
            let resolved = resolve_episode(db, workspace, identifier, episode)?;
            label_episode(db, workspace, identifier, label, &resolved)?;
            Ok(json!({"label": label, "episode": resolved}))
        })
    }
    /// The typed graph as it stood at an episode selector (`as_of`: episode
    /// id, commit-sha label, `latest`, `working`), reconstructed from the
    /// bi-temporal tables without re-extraction. Optional `node` (exact id),
    /// `query` (substring of node id) and `relations` narrow the view;
    /// `limit` bounds nodes. Edges are those between returned nodes.
    pub fn graph_as_of(
        &self,
        workspace: &str,
        token: &str,
        repository: &str,
        args: &Value,
    ) -> Result<Value> {
        if !args.is_object() {
            return Err(Error::bad("as_of arguments must be an object"));
        }
        let selector = match args.get("as_of") {
            None | Some(Value::Null) => "latest".to_string(),
            Some(_) => string(args, "as_of", 128)?.to_string(),
        };
        let limit = crate::integer(args, "limit", 200, 2000)?.max(1);
        let edge_limit = crate::integer(args, "edge_limit", 10000, 100000)?.max(1);
        let query = args["query"].as_str().unwrap_or("").to_lowercase();
        let node = args["node"].as_str().filter(|n| !n.is_empty());
        let relations: Option<Vec<String>> = match args.get("relations").filter(|v| !v.is_null()) {
            None => None,
            Some(list) => Some(
                list.as_array()
                    .filter(|l| l.len() <= 64)
                    .ok_or_else(|| Error::bad("Expected relations array"))?
                    .iter()
                    .map(|v| v.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| Error::bad("Expected relation names"))?,
            ),
        };
        self.authorized_read(workspace, token, "read", |db, p| {
            let repository = repo(db, p, repository)?;
            let identifier = s(&repository, "id");
            let view = crate::temporal_graph::select(db, workspace, identifier, args)?;
            let episode = view.episode;
            let row = episode_row(db, identifier, &episode)?
                .ok_or_else(|| Error::bad("Unknown graph episode for this repository"))?;
            let mut graph = resident(db, identifier, &episode)?;
            if args["canonical"] == true {
                let aliases = crate::temporal_graph::aliases_at(db, identifier, view.valid, view.known)?;
                let mut owned = graph.into_graph();
                graphicle_memory::graph::canonical::apply(&mut owned, &aliases)?;
                graph = GraphHandle::new(owned);
            }
            let nodes = graph.nodes();
            let text_of = |value: &Value| text(value);
            let keep_edge = |relation: &str| {
                relations
                    .as_ref()
                    .is_none_or(|list| list.iter().any(|r| r == relation))
            };
            let mut selected: Vec<usize> = Vec::new();
            if let Some(node) = node {
                let index = graph
                    .node_index(&json!(node))
                    .ok_or_else(|| Error::bad("Node unavailable at this episode"))?;
                selected.push(index);
                for (source, target, edge) in graph.iter_edges() {
                    let relation = edge.attributes.get("relation").map(text).unwrap_or_default();
                    if (source == index || target == index) && keep_edge(&relation) {
                        selected.push(if source == index { target } else { source });
                    }
                }
                selected.sort_unstable();
                selected.dedup();
                // Keep the requested anchor even when its neighbor list is truncated.
                selected.retain(|candidate| *candidate != index);
                selected.insert(0, index);
            } else {
                selected = (0..nodes.len())
                    .filter(|&i| query.is_empty() || text_of(&nodes[i].id).to_lowercase().contains(&query))
                    .collect();
            }
            let truncated = selected.len() > limit;
            selected.truncate(limit);
            let chosen: std::collections::HashSet<usize> = selected.iter().copied().collect();
            let listed: Vec<Value> = selected
                .iter()
                .map(|&i| {
                    let mut fields = nodes[i].attributes.clone();
                    fields.insert("id".into(), nodes[i].id.clone());
                    Value::Object(fields.into())
                })
                .collect();
            let mut edges = Vec::new();
            let mut edges_truncated = false;
            for (source, target, edge) in graph.iter_edges() {
                if !chosen.contains(&source) || !chosen.contains(&target) {
                    continue;
                }
                let relation = edge.attributes.get("relation").map(text).unwrap_or_default();
                if !keep_edge(&relation) {
                    continue;
                }
                if edges.len() >= edge_limit {
                    edges_truncated = true;
                    continue;
                }
                let mut fields = edge.attributes.clone();
                fields.insert("source".into(), nodes[source].id.clone());
                fields.insert("target".into(), nodes[target].id.clone());
                fields.insert("key".into(), edge.key.to_value());
                edges.push(Value::Object(fields.into()));
            }
            let labels: Vec<Value> = labels(db, workspace, identifier)?
                .into_iter()
                .filter(|l| l["episode_id"] == json!(episode))
                .map(|l| l["label"].clone())
                .collect();
            let (hyperedges,hyperedges_truncated)=crate::temporal_graph::hyperedges_at(db, identifier, view.valid, view.known, &graph)?;
            Ok(json!({
                "as_of": if view.metadata["selection"]=="episode" {json!(selector)} else {Value::Null},
                "temporal": view.metadata,
                "episode": episode,
                "sequence": row["sequence"],
                "parent_episode": row["parent_episode"],
                "created_at": row["created_at"],
                "labels": labels,
                "node_count": graph.node_count(),
                "edge_count": graph.edge_count(),
                "canonical": args["canonical"] == true,
                "multigraph": row["multigraph"] != 0,
                "nodes": listed,
                "edges": edges,
                "edges_truncated": edges_truncated,
                "truncated": truncated,
                "contradictions": contradictions(db, identifier, Some(&episode))?,
                "hyperedges": hyperedges,"hyperedges_truncated":hyperedges_truncated,
                "freshness": crate::invalidation::repository_freshness_scoped(db, &p.workspace, identifier, p.memory_scope())?,
            }))
        })
    }
}

// ---------------------------------------------------------------------------
// Cross-repository import linkage. Every repository of the
// workspace is indexed on its own; `link_workspace` resolves imports between
// the resident graphs by package identity and persists the result with both
// episodes in `gf_cross_edges` / `gf_cross_unresolved`.
// ---------------------------------------------------------------------------

use graphicle_memory::graph::cross_repo_imports::{self as xrepo, ExportIndex, PackageManifest};

/// `via` marker on cross-repository report items.
pub const VIA_CROSS_REPO_IMPORT: &str = "cross_repo_import";
const MANIFEST_FILES: &[&str] = &["pyproject.toml", "setup.cfg", "package.json", "go.mod"];
const MANIFEST_SKIP_DIRS: &[&str] = &["node_modules/", "vendor/", ".venv/", "dist/", "build/"];

/// Repository-level read access. Workspace membership grants access to every
/// repository unless an explicit `revoked` row in `gf_repo_access` names the
/// principal's credential; the workspace owner always reads everything. A
/// PR scratch project linked to a folder project is readable only while the
/// folder project is. An installed extension may narrow the repositories of
/// a credential (`extension::Access::Repository`).
pub fn repo_readable(db: &Connection, p: &Principal, repository: &str) -> Result<bool> {
    Ok(readable_among(db, p, [repository])?.contains(repository))
}

/// The repositories of `candidates` the principal may read, by one read of
/// the credential's revocations.
fn readable_among<'a>(
    db: &Connection,
    p: &Principal,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeSet<String>> {
    let candidates = candidates.into_iter();
    if p.role == "owner" {
        return Ok(candidates.map(str::to_string).collect());
    }
    let hidden = db.hidden_repositories(&p.credential)?;
    let extensions = crate::extension::installed();
    let mut readable = BTreeSet::new();
    for repository in candidates.filter(|repository| !hidden.contains(*repository)) {
        if extensions.is_empty() {
            readable.insert(repository.to_string());
            continue;
        }
        let scope = crate::folders::scratch_of(db, repository)?;
        if extensions
            .authorize(
                db,
                p,
                &mut crate::extension::AccessRequest::new(crate::extension::Access::Repository(
                    scope.as_deref().unwrap_or(repository),
                )),
            )
            .is_ok()
        {
            readable.insert(repository.to_string());
        }
    }
    Ok(readable)
}

/// Record `granted` / `revoked` repository access for a credential.
pub fn set_repo_access(
    db: &Connection,
    workspace: &str,
    repository: &str,
    credential: &str,
    state: &str,
) -> Result<()> {
    let state = match state {
        "granted" => AccessState::Granted,
        "revoked" => AccessState::Revoked,
        _ => return Err(Error::bad("Expected state granted or revoked")),
    };
    db.set_repo_access(&scope(workspace, repository), repository, credential, state)?;
    Ok(())
}

fn blobs(db: &Connection, repository: &str, shas: &[String]) -> Result<BTreeMap<String, String>> {
    Ok(db.object_texts(&scope("", repository), repository, shas)?)
}

fn is_manifest(relpath: &str) -> bool {
    let name = relpath.rsplit('/').next().unwrap_or(relpath);
    MANIFEST_FILES.contains(&name)
        && !MANIFEST_SKIP_DIRS
            .iter()
            .any(|dir| relpath.starts_with(dir) || relpath.contains(&format!("/{dir}")))
}

/// Package manifests of the repository's current head set.
pub fn manifests(
    db: &Connection,
    repository: &str,
    heads: &BTreeMap<String, String>,
) -> Result<Vec<PackageManifest>> {
    let wanted: Vec<(&String, &String)> = heads
        .iter()
        .filter(|(relpath, _)| is_manifest(relpath))
        .collect();
    let shas: Vec<String> = wanted.iter().map(|(_, sha)| (*sha).clone()).collect();
    let texts = blobs(db, repository, &shas)?;
    Ok(wanted
        .into_iter()
        .filter_map(|(relpath, sha)| {
            texts
                .get(sha)
                .map(|text| PackageManifest::new(relpath.clone(), text.clone()))
        })
        .collect())
}

/// The episode a repository takes part in linking with: the current head
/// set when it is recorded, else the latest recorded episode. `None` when
/// the repository has never been projected.
fn linkable_episode(db: &Connection, repository: &str) -> Result<Option<(String, bool)>> {
    let current = current_episode(db, repository)?;
    if episode_row(db, repository, &current)?.is_some() {
        return Ok(Some((current, true)));
    }
    Ok(db
        .latest(&scope("", repository), repository)?
        .map(|episode| (episode, false)))
}

struct Linkable {
    id: String,
    name: String,
    episode: String,
    /// Whether `episode` is the current head set (sources then match the graph).
    current: bool,
    /// The resident graph, once this pass needed it: to build the export
    /// index, or to link the project's own imports.
    graph: Option<GraphHandle>,
    heads: BTreeMap<String, String>,
    manifests: Vec<PackageManifest>,
    index: ExportIndex,
    /// The export index as built from the graph, before the nested-project
    /// filter, when this pass built it (it is then stored for later passes).
    built: Option<String>,
}

/// Version of the stored link state (`gf_cross_link_state`). Another value,
/// as after an upgrade, rebuilds every export index and relinks every
/// project once.
pub const LINK_STATE_FORMAT: &str = concat!("xrepo-link-1/", env!("CARGO_PKG_VERSION"));

/// The export index stored for `repository` at `episode`, if any.
fn stored_export_index(
    db: &Connection,
    repository: &str,
    episode: &str,
) -> Result<Option<ExportIndex>> {
    let stored = db.stored_export_index(
        &scope("", repository),
        repository,
        episode,
        LINK_STATE_FORMAT,
    )?;
    Ok(stored.and_then(|text| serde_json::from_str(&text).ok()))
}

/// What other projects can import from `index`: its digest without the
/// episode, so a new episode that exports the same modules and symbols
/// (same node ids) has the same surface.
fn export_surface(index: &ExportIndex) -> String {
    let mut value = json!(index);
    if let Some(map) = value.as_object_mut() {
        map.remove("episode");
    }
    digest(&value)
}

/// The live link rows of `repository` as its import report: what its last
/// link wrote. Only the persisted fields are filled; the persistence of
/// [`link_workspace`] reads nothing else.
fn previous_report(db: &Connection, repository: &str, episode: &str) -> Result<xrepo::LinkReport> {
    let line = |line: Option<i64>| line.map(|line| line as usize);
    let (edges, unresolved) = db.open_links(&scope("", repository), repository)?;
    let edges = edges
        .into_iter()
        .map(|row| xrepo::CrossEdge {
            source: xrepo::EdgeEnd {
                repo: repository.to_string(),
                node_id: row.source_node_id,
                stable_id: row.source_stable_id,
                ..Default::default()
            },
            target: xrepo::EdgeEnd {
                repo: row.target_repository_id,
                node_id: row.target_node_id,
                stable_id: row.target_stable_id,
                ..Default::default()
            },
            relation: row.relation,
            confidence: row.confidence,
            derivation: row.derivation,
            module_path: row.module_path.unwrap_or_default(),
            symbol: row.symbol,
            version_constraint: row.version_constraint,
            exporter_version: row.exporter_version,
            version_status: row.version_status.unwrap_or_default(),
            line: line(row.line),
        })
        .collect();
    let unresolved = unresolved
        .into_iter()
        .map(|row| xrepo::UnresolvedImport {
            repo: repository.to_string(),
            node_id: row.source_node_id,
            stable_id: row.source_stable_id,
            ecosystem: row
                .relpath
                .as_deref()
                .and_then(xrepo::Ecosystem::of_file)
                .unwrap_or(xrepo::Ecosystem::Python),
            relpath: row.relpath,
            module_path: row.module_path,
            symbol: row.symbol,
            package: row.package,
            reason: row.reason,
            candidates: row.candidates,
            version_constraint: row.version_constraint,
            exporter_version: row.exporter_version,
            line: line(row.line),
        })
        .collect();
    Ok(xrepo::LinkReport {
        repo: repository.to_string(),
        episode: Some(episode.to_string()),
        edges,
        unresolved,
        ..Default::default()
    })
}

/// Export indexes by `(repository, episode)`: an episode's graph never
/// changes, so its index is computed once per process and reused by every
/// later link run (a small bounded map; the newest entries win).
fn export_index(
    graph: &Graph,
    repository: &str,
    episode: &str,
    manifests: &[PackageManifest],
) -> ExportIndex {
    static INDEXES: Mutex<Option<HashMap<(String, String), ExportIndex>>> = Mutex::new(None);
    const CAPACITY: usize = 64;
    let key = (repository.to_string(), episode.to_string());
    if let Some(index) = INDEXES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .and_then(|cache| cache.get(&key))
    {
        return index.clone();
    }
    let index = xrepo::exports(graph, repository, Some(episode), manifests);
    let mut guard = INDEXES.lock().unwrap_or_else(PoisonError::into_inner);
    let cache = guard.get_or_insert_with(HashMap::new);
    if cache.len() >= CAPACITY {
        cache.clear();
    }
    cache.insert(key, index.clone());
    index
}

/// Link the readable, projected repositories of the principal's workspace
/// against each other and persist the result. A `pr_scratch` project (a PR
/// copy of a checkout, [`PR_SCRATCH`]) takes part only while no other
/// linkable project, and no newer `pr_scratch` project, exports one of its
/// import roots; when one does, the copy is skipped, its live cross rows are
/// closed, and the summary lists it under `pr_scratch_skipped`. A project
/// synced from a folder inside another project's folder owns the packages
/// under it. Idempotent for unchanged episode pairs; when either
/// side moved to a new episode the stale rows are closed with
/// `valid_to_episode` (the new episode of the side that changed) and the pair
/// is re-linked.
///
/// The pass is incremental. A project's own imports are linked again only
/// when its episode, the export surface of another taking part (what it
/// exports, without the episode) or the set of projects taking part changed
/// since its last link, or when it no longer has as many live rows as that
/// link left (rows are only ever closed or deleted, never edited in place);
/// otherwise its live rows stand for the link and go through
/// the same persistence, so the rows are those of a full pass
/// ([`link_workspace_full`]). Export indexes are stored per project
/// (`gf_cross_link_state`), so an unchanged project's graph is not loaded.
/// The summary lists the projects linked again (`relinked`) and those whose
/// links were reused (`reused`).
pub fn link_workspace(db: &Connection, p: &Principal) -> Result<Value> {
    link_workspace_with(db, p, true)
}

/// [`link_workspace`] that rebuilds every export index from the graphs and
/// links every project's imports again, whatever changed.
pub fn link_workspace_full(db: &Connection, p: &Principal) -> Result<Value> {
    link_workspace_with(db, p, false)
}

fn link_workspace_with(db: &Connection, p: &Principal, incremental: bool) -> Result<Value> {
    let workspace = p.workspace.as_str();
    let workspace_scope = scope(workspace, "");
    let mut hidden = 0usize;
    let mut unprojected = Vec::new();
    let mut candidates: Vec<(String, String, String, bool)> = Vec::new();
    let projects = db.workspace_projects(&workspace_scope)?;
    let readable = readable_among(db, p, projects.iter().map(|project| project.id.as_str()))?;
    for project in projects {
        if !readable.contains(&project.id) {
            hidden += 1;
            continue;
        }
        let Some((episode, current)) = linkable_episode(db, &project.id)? else {
            unprojected.push(project.id);
            continue;
        };
        candidates.push((project.id, project.name, episode, current));
    }
    // Cross-repository linkage needs two sides: with fewer than two linkable
    // repositories there is no pair to link and nothing is recorded.
    if candidates.len() < 2 {
        return Ok(json!({
            "repositories": candidates.iter().map(|(id, name, episode, current)| json!({
                "id": id, "name": name, "episode": episode, "current": current,
                "packages": [], "exported_modules": 0,
            })).collect::<Vec<_>>(),
            "pairs": [],
            "edges": 0,
            "unresolved": 0,
            "hidden_repositories": hidden,
            "persisted": hidden == 0,
            "unprojected_repositories": unprojected,
            "skipped": "fewer_than_two_repositories",
        }));
    }
    let mut repos: Vec<Linkable> = Vec::new();
    for (id, name, episode, current) in candidates {
        let heads = episode_heads(db, &id, &episode)?.unwrap_or_default();
        let manifests = manifests(db, &id, &heads)?;
        let stored = if incremental {
            stored_export_index(db, &id, &episode)?
        } else {
            None
        };
        let (graph, index, built) = match stored {
            Some(index) => (None, index, None),
            None => {
                let graph = resident(db, &id, &episode)?;
                let index = export_index(&graph, &id, &episode, &manifests);
                let built = json!(index).to_string();
                (Some(graph), index, Some(built))
            }
        };
        repos.push(Linkable {
            id,
            name,
            episode,
            current,
            graph,
            heads,
            manifests,
            index,
            built,
        });
    }
    // Nested projects: a project synced from a folder inside
    // another linkable project's folder owns the packages and modules under
    // it, so the outer project stops exporting them and the two never export
    // the same import root (which made every import of it ambiguous).
    let nested = nested_prefixes(db, &repos)?;
    for repo in &mut repos {
        if let Some(prefixes) = nested.get(&repo.id) {
            let mut index = repo.index.clone();
            index
                .packages
                .retain(|package| !prefixes.iter().any(|prefix| below(&package.root, prefix)));
            index
                .modules
                .retain(|_, module| !prefixes.iter().any(|prefix| below(&module.relpath, prefix)));
            repo.index = index;
        }
    }
    // PR scratch copies: a `pr_scratch` project takes part only
    // while no other linkable project exports one of its import roots. A
    // second exporter of the same package would make every import of it from
    // a third project unresolved as `ambiguous_exporters`. A skipped scratch
    // project's live cross rows are closed at its episode (never deleted).
    let scratch = db.pr_scratch_projects(&workspace_scope)?;
    let roots = |repo: &Linkable| -> Vec<(xrepo::Ecosystem, String)> {
        repo.index
            .packages
            .iter()
            .flat_map(|package| {
                package
                    .import_roots
                    .iter()
                    .map(|root| (package.ecosystem, root.clone()))
            })
            .collect()
    };
    let mut claimed: BTreeSet<(xrepo::Ecosystem, String)> = repos
        .iter()
        .filter(|repo| !scratch.contains(&repo.id))
        .flat_map(roots)
        .collect();
    // Among PR scratch copies of one package, the newest one exports it
    //: `graphicle pr` keeps a scratch project per folder
    // project now, beside any `git:` copy an earlier run registered.
    // `repos` is in creation order. As with the PR scratch rule, the skip is per
    // project: an older copy that shares any import root with a newer one
    // is skipped whole, its other roots included.
    let mut skipped: BTreeSet<String> = BTreeSet::new();
    for repo in repos.iter().rev().filter(|repo| scratch.contains(&repo.id)) {
        let own = roots(repo);
        if own.iter().any(|root| claimed.contains(root)) {
            skipped.insert(repo.id.clone());
        } else {
            claimed.extend(own);
        }
    }
    let (shadowed, repos): (Vec<Linkable>, Vec<Linkable>) = repos
        .into_iter()
        .partition(|repo| skipped.contains(&repo.id));
    if hidden == 0 {
        let copies: Vec<ShadowedRepository> = shadowed
            .iter()
            .map(|copy| ShadowedRepository {
                repository: copy.id.clone(),
                episode: copy.episode.clone(),
            })
            .collect();
        db.close_shadowed(&workspace_scope, &copies)?;
    }
    let skipped_scratch: Vec<&str> = shadowed.iter().map(|copy| copy.id.as_str()).collect();
    if repos.len() < 2 {
        let mut summary = json!({
            "repositories": repos.iter().map(|r| json!({
                "id": r.id, "name": r.name, "episode": r.episode, "current": r.current,
                "packages": [], "exported_modules": 0,
            })).collect::<Vec<_>>(),
            "pairs": [],
            "edges": 0,
            "unresolved": 0,
            "hidden_repositories": hidden,
            "persisted": hidden == 0,
            "unprojected_repositories": unprojected,
            "skipped": "fewer_than_two_repositories",
        });
        summary["pr_scratch_skipped"] = json!(skipped_scratch);
        return Ok(summary);
    }
    if hidden == 0 {
        let packages: Vec<EpisodePackages> = repos
            .iter()
            .map(|repo| EpisodePackages {
                repository: repo.id.clone(),
                episode: repo.episode.clone(),
                packages: repo
                    .index
                    .packages
                    .iter()
                    .map(|package| PackageRecord {
                        ecosystem: package.ecosystem.as_str().to_string(),
                        name: package.name.clone(),
                        version: package.version.clone(),
                    })
                    .collect(),
            })
            .collect();
        db.record_packages(&workspace_scope, &packages)?;
    }
    // Link state is stored only from a complete view of a workspace with
    // something to link: a workspace whose projects export nothing (one of
    // conversations only, for example) gains no rows.
    let keep_state = hidden == 0
        && repos
            .iter()
            .any(|repo| !repo.index.packages.is_empty() || !repo.index.modules.is_empty());
    if keep_state {
        let indexes: Vec<ExportIndexRecord> = repos
            .iter()
            .filter_map(|repo| {
                repo.built.as_ref().map(|built| ExportIndexRecord {
                    repository: repo.id.clone(),
                    episode: repo.episode.clone(),
                    format: LINK_STATE_FORMAT.to_string(),
                    index: built.clone(),
                })
            })
            .collect();
        db.store_export_indexes(&workspace_scope, &indexes)?;
    }
    let surfaces: Vec<String> = repos
        .iter()
        .map(|repo| export_surface(&repo.index))
        .collect();
    let mut pairs = Vec::new();
    let mut edges_total = 0usize;
    let mut unresolved_total = 0usize;
    let mut relinked = Vec::new();
    let mut reused = Vec::new();
    for (i, importer) in repos.iter().enumerate() {
        let inputs = digest(&json!([
            LINK_STATE_FORMAT,
            importer.id,
            importer.episode,
            repos
                .iter()
                .zip(&surfaces)
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, (repo, surface))| json!([repo.id, surface]))
                .collect::<Vec<_>>(),
        ]));
        let reuse = incremental
            && keep_state
            && db.link_unchanged(&scope(workspace, &importer.id), &importer.id, &inputs)?;
        let report = if reuse {
            reused.push(importer.id.as_str());
            previous_report(db, &importer.id, &importer.episode)?
        } else {
            relinked.push(importer.id.as_str());
            let others: Vec<ExportIndex> = repos
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, r)| r.index.clone())
                .collect();
            let graph = match &importer.graph {
                Some(graph) => graph.clone(),
                None => resident(db, &importer.id, &importer.episode)?,
            };
            let loader = |relpath: &str| -> Option<String> {
                let sha = importer.heads.get(relpath)?;
                blobs(db, &importer.id, std::slice::from_ref(sha))
                    .ok()?
                    .remove(sha)
            };
            xrepo::link(
                &graph,
                &importer.id,
                Some(&importer.episode),
                &importer.manifests,
                &others,
                &loader,
            )
        };
        if hidden > 0 {
            edges_total += report.edges.len();
            unresolved_total += report.unresolved.len();
            continue;
        }
        let links = ImporterLinks {
            repository: importer.id.clone(),
            episode: importer.episode.clone(),
            exporters: repos
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, exporter)| ExporterLinks {
                    repository: exporter.id.clone(),
                    episode: exporter.episode.clone(),
                    edges: report
                        .edges
                        .iter()
                        .filter(|e| e.target.repo == exporter.id)
                        .map(edge_write)
                        .collect(),
                })
                .collect(),
            unresolved: report.unresolved.iter().map(unresolved_write).collect(),
            exporter_episodes: repos
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, other)| (other.index.repo.clone(), other.index.episode.clone()))
                .collect(),
            inputs,
        };
        let outcomes = db.replace_importer_links(&scope(workspace, &importer.id), &links)?;
        for (exporter, outcome) in links.exporters.iter().zip(&outcomes) {
            edges_total += exporter.edges.len();
            pairs.push(json!({
                "source": importer.id, "target": exporter.repository,
                "source_episode": importer.episode, "target_episode": exporter.episode,
                "edges": exporter.edges.len(), "inserted": outcome.inserted,
                "closed": outcome.closed, "unchanged": outcome.unchanged,
            }));
        }
        unresolved_total += report.unresolved.len();
    }
    let mut summary = json!({
        "repositories": repos.iter().map(|r| json!({
            "id": r.id, "name": r.name, "episode": r.episode, "current": r.current,
            "packages": r.index.packages.iter().map(|p| json!({
                "ecosystem": p.ecosystem.as_str(), "name": p.name, "version": p.version,
            })).collect::<Vec<_>>(),
            "exported_modules": r.index.modules.len(),
        })).collect::<Vec<_>>(),
        "pairs": pairs,
        "edges": edges_total,
        "unresolved": unresolved_total,
        "hidden_repositories": hidden,
        "persisted": hidden == 0,
        "unprojected_repositories": unprojected,
        "incremental": incremental,
        "relinked": relinked,
        "reused": reused,
    });
    if !skipped_scratch.is_empty() {
        summary["pr_scratch_skipped"] = json!(skipped_scratch);
    }
    Ok(summary)
}

fn edge_write(edge: &xrepo::CrossEdge) -> EdgeWrite {
    EdgeWrite {
        source_node_id: edge.source.node_id.clone(),
        source_stable_id: edge.source.stable_id.clone(),
        target_node_id: edge.target.node_id.clone(),
        target_stable_id: edge.target.stable_id.clone(),
        relation: edge.relation.clone(),
        confidence: edge.confidence.clone(),
        derivation: edge.derivation.clone(),
        module_path: edge.module_path.clone(),
        symbol: edge.symbol.clone(),
        line: edge.line.map(|line| line as i64),
        version_constraint: edge.version_constraint.clone(),
        exporter_version: edge.exporter_version.clone(),
        version_status: edge.version_status.clone(),
    }
}

fn unresolved_write(unresolved: &xrepo::UnresolvedImport) -> UnresolvedWrite {
    UnresolvedWrite {
        source_node_id: unresolved.node_id.clone(),
        source_stable_id: unresolved.stable_id.clone(),
        relpath: unresolved.relpath.clone(),
        line: unresolved.line.map(|line| line as i64),
        module_path: unresolved.module_path.clone(),
        symbol: unresolved.symbol.clone(),
        package: unresolved.package.clone(),
        reason: unresolved.reason.clone(),
        candidates: unresolved.candidates.clone(),
        version_constraint: unresolved.version_constraint.clone(),
        exporter_version: unresolved.exporter_version.clone(),
    }
}

/// Whether the repository-relative `path` is `prefix` or lies under it.
fn below(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// For each linkable project, the current folders of the other linkable
/// projects that lie inside its own current folder, relative to it
/// (`sub/dir`): the nested-project rule. A project's current
/// folder is the one it was last synced from
/// ([`crate::folders::current_folder`]); its older aliases (a moved
/// folder's old path, or a folder whose content a later `--project` sync of
/// another folder replaced) do not describe its files and take no part,
/// nor do projects without recorded folders (synced by an earlier build,
/// or over HTTP).
fn nested_prefixes(db: &Connection, repos: &[Linkable]) -> Result<HashMap<String, Vec<String>>> {
    let mut folders: Vec<(&str, PathBuf)> = Vec::with_capacity(repos.len());
    for repo in repos {
        if let Some(folder) = crate::folders::current_folder(db, &repo.id)? {
            folders.push((repo.id.as_str(), folder));
        }
    }
    let mut nested: HashMap<String, Vec<String>> = HashMap::new();
    for (outer, outer_folder) in &folders {
        for (inner, inner_folder) in &folders {
            if outer == inner {
                continue;
            }
            if let Ok(relative) = inner_folder.strip_prefix(outer_folder)
                && !relative.as_os_str().is_empty()
            {
                nested
                    .entry(outer.to_string())
                    .or_default()
                    .push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(nested)
}

/// Project role that marks a PR scratch project: the projects
/// `graphicle pr` registered under a `git:` key for a commit range. Linking
/// skips one while another project exports its packages; workspace recall
/// and `list_projects` skip them (`crate::workspace`).
pub const PR_SCRATCH: &str = "pr_scratch";

/// Ids of the workspace's `pr_scratch` projects.
pub fn pr_scratch_projects(db: &Connection, workspace: &str) -> Result<BTreeSet<String>> {
    Ok(db.pr_scratch_projects(&scope(workspace, ""))?)
}

/// Whether [`mark_legacy_pr_projects`] has a project to mark.
pub fn legacy_pr_projects_pending(db: &Connection) -> Result<bool> {
    Ok(db.legacy_pr_projects_pending()?)
}

/// Mark the projects earlier `graphicle pr` runs registered as `pr_scratch`:
/// their key is `git:` and the sha256 of the checkout path. Idempotent; no
/// other data changes.
pub fn mark_legacy_pr_projects(db: &Connection) -> Result<usize> {
    Ok(db.mark_legacy_pr_projects()?)
}

/// Cross-repository edges targeting the requested base/head revisions, or
/// live edges when no pair is supplied. Later exporter revisions never
/// substitute for an older report's evidence.
pub fn cross_edges_into(
    db: &Connection,
    p: &Principal,
    repository: &str,
    episodes: Option<(&str, &str)>,
) -> Result<Vec<Value>> {
    let edges = db.edges_into_at(&scope(&p.workspace, repository), repository, episodes)?;
    let readable = readable_among(
        db,
        p,
        edges.iter().map(|edge| edge.source_repository_id.as_str()),
    )?;
    Ok(edges
        .into_iter()
        .filter(|edge| readable.contains(&edge.source_repository_id))
        .map(|edge| {
            json!({
                "source_repository_id": edge.source_repository_id,
                "source_episode": edge.source_episode,
                "source_node_id": edge.source_node_id,
                "source_stable_id": edge.source_stable_id,
                "target_episode": edge.target_episode,
                "target_node_id": edge.target_node_id,
                "relation": edge.relation,
                "confidence": edge.confidence,
                "derivation": edge.derivation,
                "module_path": edge.module_path,
                "symbol": edge.symbol,
                "line": edge.line,
                "version_constraint": edge.version_constraint,
                "exporter_version": edge.exporter_version,
                "version_status": edge.version_status,
                "valid_to_episode": edge.valid_to_episode,
            })
        })
        .collect())
}

/// Which side of a cross-repository edge a repository is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrossDirection {
    /// The repository imports from another one (it is the edge's source).
    Outgoing,
    /// Another repository imports from it (it is the edge's target).
    Incoming,
}

/// The live cross-repository edges (`valid_to_episode IS NULL`) touching
/// `repository` in one direction, every column, in row order, kept only when
/// the principal may read the repository on the other side (the one
/// permission-filtered reader of both directions that `graph.cross_edges`
/// and workspace recall's cross-repository step share).
/// The caller has authorized `repository` itself.
pub fn live_cross_edges(
    db: &Connection,
    p: &Principal,
    repository: &str,
    direction: CrossDirection,
) -> Result<Vec<Value>> {
    let (side, other): (_, fn(&EdgeRow) -> &str) = match direction {
        CrossDirection::Outgoing => (EdgeSide::Source, |edge| &edge.target_repository_id),
        CrossDirection::Incoming => (EdgeSide::Target, |edge| &edge.source_repository_id),
    };
    let edges = db.open_edges(&scope(&p.workspace, repository), repository, side)?;
    let readable = readable_among(db, p, edges.iter().map(other))?;
    edges
        .iter()
        .filter(|edge| readable.contains(other(edge)))
        .map(|edge| Ok(serde_json::to_value(edge)?))
        .collect()
}

/// Live unresolved cross-repository imports that name `repository` as a
/// candidate exporter or one of its declared packages, from importing
/// repositories the principal may read.
pub fn cross_unresolved_toward(
    db: &Connection,
    p: &Principal,
    repository: &str,
    head_episode: Option<&str>,
) -> Result<Vec<Value>> {
    let (unresolved, packages) =
        db.unresolved_toward(&scope(&p.workspace, repository), repository, head_episode)?;
    let names_it = |row: &UnresolvedRow| {
        row.candidates.iter().any(|c| c == repository)
            || packages.iter().any(|name| {
                name == &row.package
                    || name.starts_with(&format!("{}/", row.package))
                    || row.package.starts_with(&format!("{name}/"))
            })
    };
    let unresolved: Vec<UnresolvedRow> = unresolved.into_iter().filter(names_it).collect();
    let readable = readable_among(
        db,
        p,
        unresolved.iter().flat_map(|row| {
            std::iter::once(row.source_repository_id.as_str())
                .chain(row.candidates.iter().map(String::as_str))
        }),
    )?;
    Ok(unresolved
        .into_iter()
        .filter(|row| readable.contains(&row.source_repository_id))
        .map(|row| {
            let visible: Vec<&String> = row
                .candidates
                .iter()
                .filter(|candidate| readable.contains(*candidate))
                .collect();
            json!({
                "source_repository_id": row.source_repository_id,
                "source_episode": row.source_episode,
                "source_node_id": row.source_node_id,
                "source_stable_id": row.source_stable_id,
                "relpath": row.relpath,
                "line": row.line,
                "module_path": row.module_path,
                "symbol": row.symbol,
                "package": row.package,
                "reason": row.reason,
                "candidates": json!(visible).to_string(),
                "version_constraint": row.version_constraint,
                "exporter_version": row.exporter_version,
            })
        })
        .collect())
}

impl Store {
    /// Link imports across all repositories of the workspace (`graph.link`),
    /// then run the `link` job's document step now
    /// ([`crate::doc_links::relink`]): its summary, or its error, is the
    /// result's `documents`.
    pub fn graph_link(&self, workspace: &str, token: &str) -> Result<Value> {
        self.graph_link_with(workspace, token, link_workspace)
    }
    /// [`Store::graph_link`] with a full pass ([`link_workspace_full`]):
    /// every project's imports are linked again, whatever changed.
    pub fn graph_link_full(&self, workspace: &str, token: &str) -> Result<Value> {
        self.graph_link_with(workspace, token, link_workspace_full)
    }
    fn graph_link_with(
        &self,
        workspace: &str,
        token: &str,
        pass: fn(&Connection, &Principal) -> Result<Value>,
    ) -> Result<Value> {
        let (mut result, principal) = self.write_as(&crate::store::read_scope(workspace, token, "read"), |db, p| {
            Ok((pass(db, p)?, p.hash.clone()))
        })?;
        result["documents"] =
            match crate::doc_links::relink(self, workspace, &principal, |_| Ok(())) {
                Ok(summary) => summary,
                Err(error) => json!({"error": error.message}),
            };
        Ok(result)
    }
    /// Grant or revoke a credential's read access to one repository
    /// (`graph.access`; admin only).
    pub fn graph_access(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        self.write_as(&crate::store::read_scope(workspace, token, "admin"), |db, p| {
            let repository = repo(db, p, string(args, "repository_id", 100)?)?;
            let identifier = s(&repository, "id");
            let credential = string(args, "credential_id", 100)?;
            if !graphicle_store_sql::connectors::credential_exists(db, workspace, credential)? {
                return Err(Error::bad("Unknown credential in this workspace"));
            }
            let state = string(args, "state", 20)?;
            set_repo_access(db, workspace, identifier, credential, state)?;
            Ok(json!({"repository_id": identifier, "credential_id": credential, "state": state}))
        })
    }
    /// Live cross-repository edges and unresolved imports touching a repository.
    pub fn graph_cross_edges(
        &self,
        workspace: &str,
        token: &str,
        repository: &str,
    ) -> Result<Value> {
        self.authorized_read(workspace, token, "read", |db, p| {
            let repository = repo(db, p, repository)?;
            let identifier = s(&repository, "id");
            Ok(json!({
                "incoming": cross_edges_into(db, p, identifier, None)?,
                "outgoing": live_cross_edges(db, p, identifier, CrossDirection::Outgoing)?,
                "unresolved": cross_unresolved_toward(db, p, identifier, None)?,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_serializer_matches_text_canonical() {
        let value = json!({
            "z": {"b": [3, {"y": null, "a": "é\"\\\n"}], "a": 1.5},
            "m": [],
            "a": {},
            "k": "text",
            "n": -7,
            "big": 18446744073709551615u64,
        });
        let Value::Object(fields) = &value else {
            unreachable!()
        };
        let mut out = String::new();
        canonical_into(&mut out, &fields.clone().into());
        assert_eq!(out, graphicle_memory::text::canonical(&value));
        canonical_into(&mut out, &graphicle::record::Attributes::new());
        assert_eq!(out, "{}");
    }
}
