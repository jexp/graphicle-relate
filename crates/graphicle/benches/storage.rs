use graphicle::graph::Graph;
use graphicle_runtime::limits::Limits;
use graphicle_runtime::store::{Store, s};
use graphicle_runtime::{graph_projection, local, model};
use serde_json::{Value, json};
use std::time::Instant;
use tempfile::TempDir;

const FILES: usize = 12_000;
const JOBS: usize = 300;
const NODES: usize = 5_000;
const CONTEXT_RUNS: usize = 9;

fn millis(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn sync_and_context() -> (f64, f64) {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path().join("store"))
        .unwrap()
        .with_limits(Limits::default());
    let mut session = local::session(&store, true).unwrap();
    let root = dir.path().canonicalize().unwrap().join("project");
    for i in 0..FILES {
        let path = root.join(format!("src/pkg{}/mod{i}.py", i / 500));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("def f{i}(x):\n    return g{i}(x) + {i}\n")).unwrap();
    }
    let started = Instant::now();
    let synced = local::sync(&store, &mut session, &root, None).unwrap();
    let sync = millis(started);
    assert_eq!(synced["files"], FILES);
    let repository = s(&synced, "repository_id").to_string();
    let args = json!({"repository_id":repository,"question":"What does f11999 return?"});
    let context = median(
        (0..CONTEXT_RUNS)
            .map(|_| {
                let started = Instant::now();
                store
                    .project_context(&session.workspace, &session.capability, &args)
                    .unwrap();
                millis(started)
            })
            .collect(),
    );
    (sync, context)
}

fn lease_finish() -> f64 {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let ws = store.create_workspace("Bench").unwrap();
    let (workspace, key) = (s(&ws, "id").to_string(), s(&ws, "capability").to_string());
    let repository = s(
        &store
            .register(
                &workspace,
                &key,
                &json!({"project_key":"bench","name":"bench"}),
            )
            .unwrap(),
        "id",
    )
    .to_string();
    let profile: model::Profile = serde_json::from_value(json!({"protocol":"chat","base_url":"http://127.0.0.1:1","model":"fixture","input_limit":4000,"output_limit":1000,"temperature":0})).unwrap();
    let config = model::Config {
        default_model: Some("fixture".into()),
        models: [("fixture".into(), profile)].into(),
        ..Default::default()
    };
    let mut elapsed = 0.0;
    let mut done = 0;
    for round in 0..JOBS / 100 {
        for i in 0..100 {
            store
                .enqueue(
                    &workspace,
                    &key,
                    &json!({"repository_id":repository,"kind":"basic","semantic_retrieval":false,"question":format!("question {round} {i}"),"max_calls":1}),
                    &config,
                )
                .unwrap();
        }
        let started = Instant::now();
        while let Some(job) = store.lease_job().unwrap() {
            store.finish_job(&job, Ok(json!({}))).unwrap();
            done += 1;
        }
        elapsed += millis(started);
    }
    assert_eq!(done, JOBS);
    elapsed
}

fn persist() -> f64 {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let ws = store.create_workspace("Bench").unwrap();
    let (workspace, key) = (s(&ws, "id").to_string(), s(&ws, "capability").to_string());
    let repository = s(
        &store
            .register(
                &workspace,
                &key,
                &json!({"project_key":"bench","name":"bench"}),
            )
            .unwrap(),
        "id",
    )
    .to_string();
    let nodes: Vec<Value> = (0..NODES)
        .map(|i| json!({"id":format!("n{i}"),"label":format!("n{i}"),"stable_id":format!("n{i}")}))
        .collect();
    let links: Vec<Value> = (1..NODES)
        .map(|i| json!({"source":format!("n{}",i - 1),"target":format!("n{i}"),"key":"calls","relation":"calls"}))
        .collect();
    let graph = Graph::from_node_link(
        &json!({"directed":true,"multigraph":true,"nodes":nodes,"links":links}),
        "links",
    )
    .unwrap();
    let started = Instant::now();
    store
        .transaction(|db| {
            let episode = graph_projection::current_episode(db, &repository)?;
            graph_projection::persist(db, &repository, &episode, &graph)
        })
        .unwrap();
    millis(started)
}

fn main() {
    let (sync, context) = sync_and_context();
    let report = json!({
        "sync_12k_files_ms": sync.round(),
        "context_median_ms": (context * 10.0).round() / 10.0,
        "lease_finish_300_jobs_ms": lease_finish().round(),
        "persist_5k_nodes_ms": persist().round(),
    });
    println!("{report}");
}
