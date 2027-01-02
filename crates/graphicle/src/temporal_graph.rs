//! Repository-scoped, append-only valid/recorded-time graph assertions.
use crate::db::Connection;
use crate::{
    Error, Result,
    graph_projection::{self, scope},
    store::s,
};
use chrono::{DateTime, SecondsFormat, Utc};
use graphicle::graph::Graph;
use graphicle_memory::graph::canonical::AliasSet;
use graphicle_store::{
    Budget,
    episode::EpisodeStore,
    temporal::{AliasEvent, Observation, TemporalStore},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub fn instant(value: &str) -> Result<i64> {
    DateTime::parse_from_rfc3339(value)
        .map(|t| t.timestamp_micros())
        .map_err(|_| Error::bad("Use an RFC3339 timestamp with an explicit time zone"))
}
pub fn formatted(value: i64) -> String {
    DateTime::<Utc>::from_timestamp_micros(value)
        .map(|t| t.to_rfc3339_opts(SecondsFormat::Micros, true))
        .unwrap_or_default()
}
pub fn clock() -> i64 {
    Utc::now().timestamp_micros()
}

pub fn migrate(db: &Connection) -> Result<()> {
    let mut observations: BTreeMap<String, Vec<Observation>> = BTreeMap::new();
    for episode in db.untimed_episodes()? {
        let at = instant(&episode.created_at)?;
        observations
            .entry(episode.repository)
            .or_default()
            .push(Observation {
                episode: episode.episode,
                branch: "default".into(),
                valid_us: at,
                recorded_us: at,
                origin: "recording_time_baseline".into(),
            });
    }
    for (repository, observations) in observations {
        db.observe(&scope("", &repository), &repository, &observations)?;
    }
    let mut events: BTreeMap<String, Vec<AliasEvent>> = BTreeMap::new();
    for alias in db.unrecorded_aliases()? {
        let at = instant(&alias.decided_at)?;
        events
            .entry(alias.repository)
            .or_default()
            .push(AliasEvent {
                proposal: alias.proposal,
                from_node: alias.from_node,
                to_node: alias.to_node,
                active: true,
                valid_us: at,
                recorded_us: at,
            });
    }
    for (repository, events) in events {
        db.alias_events(&scope("", &repository), &repository, &events)?;
    }
    Ok(())
}

pub fn observe(
    db: &Connection,
    repository: &str,
    episode: &str,
    branch: &str,
    valid: i64,
    recorded: i64,
    origin: &str,
) -> Result<()> {
    if branch.is_empty() || branch.len() > 256 || branch.chars().any(char::is_control) {
        return Err(Error::bad("Invalid timeline branch"));
    }
    db.observe(
        &scope("", repository),
        repository,
        &[Observation {
            episode: episode.into(),
            branch: branch.into(),
            valid_us: valid,
            recorded_us: recorded,
            origin: origin.into(),
        }],
    )?;
    Ok(())
}

pub struct View {
    pub episode: String,
    pub valid: i64,
    pub known: i64,
    pub metadata: Value,
}

fn optional_timestamp(args: &Value, key: &str) -> Result<Option<i64>> {
    args.get(key)
        .map(|v| {
            v.as_str()
                .ok_or_else(|| Error::bad(format!("{key} must be an RFC3339 timestamp")))
                .and_then(instant)
        })
        .transpose()
}
fn branch(args: &Value) -> Result<&str> {
    let branch = match args.get("branch") {
        None => "default",
        Some(v) => v
            .as_str()
            .ok_or_else(|| Error::bad("branch must be a string"))?,
    };
    if branch.is_empty() || branch.len() > 256 || branch.chars().any(char::is_control) {
        return Err(Error::bad("Invalid timeline branch"));
    }
    Ok(branch)
}

pub fn select(db: &Connection, workspace: &str, repository: &str, args: &Value) -> Result<View> {
    let known = optional_timestamp(args, "known_at")?.unwrap_or_else(clock);
    let branch = branch(args)?;
    if args
        .get("as_of")
        .is_some_and(|v| !v.is_string() && !v.is_null())
    {
        return Err(Error::bad("as_of must be a string"));
    }
    if args.get("canonical").is_some_and(|v| !v.is_boolean()) {
        return Err(Error::bad("canonical must be boolean"));
    }
    let temporal = args.get("valid_at").is_some()
        || args.get("known_at").is_some()
        || args.get("branch").is_some();
    if temporal && args.get("as_of").is_some_and(|v| !v.is_null()) {
        return Err(Error::bad(
            "Choose an episode selector or valid_at/known_at/branch",
        ));
    }
    if temporal {
        let valid = optional_timestamp(args, "valid_at")?.unwrap_or_else(clock);
        let entry = db
            .timeline_at(
                &scope(workspace, repository),
                repository,
                branch,
                valid,
                known,
            )?
            .ok_or_else(|| Error::bad("No graph known at the requested valid/recorded time"))?;
        Ok(View {
            episode: entry.episode,
            valid,
            known,
            metadata: json!({"valid_at":formatted(valid),"known_at":formatted(known),"branch":branch,"assertion_valid_from":formatted(entry.valid_us),"recorded_at":formatted(entry.recorded_us),"origin":entry.origin}),
        })
    } else {
        let selector = args["as_of"].as_str().unwrap_or("latest");
        let episode = graph_projection::resolve_episode(db, workspace, repository, selector)?;
        let row = db
            .episode(&scope(workspace, repository), repository, &episode)?
            .ok_or_else(|| Error::bad("Unknown graph episode"))?;
        let valid = if matches!(selector, "latest" | "working") {
            clock()
        } else {
            instant(&row.created_at)?
        };
        Ok(View {
            episode,
            valid,
            known,
            metadata: json!({"valid_at":formatted(valid),"known_at":formatted(known),"selection":"episode"}),
        })
    }
}

pub fn alias_event(
    db: &Connection,
    repository: &str,
    proposal: &Value,
    active: bool,
    valid: i64,
    recorded: i64,
) -> Result<()> {
    db.alias_events(
        &scope("", repository),
        repository,
        &[AliasEvent {
            proposal: s(proposal, "id").into(),
            from_node: s(proposal, "from_node").into(),
            to_node: s(proposal, "to_node").into(),
            active,
            valid_us: valid,
            recorded_us: recorded,
        }],
    )?;
    Ok(())
}

pub fn aliases_at(db: &Connection, repository: &str, valid: i64, known: i64) -> Result<AliasSet> {
    let active = db.aliases_at(
        &scope("", repository),
        repository,
        valid,
        known,
        Budget {
            max_rows: 10_000,
            max_bytes: u64::MAX,
        },
    )?;
    if active.truncated.is_some() {
        return Err(Error::bad("Historical alias view exceeds 10000 aliases"));
    }
    let mut set = AliasSet::new();
    for (from, to) in &active.items {
        set.union(from, to);
    }
    Ok(set)
}

pub fn hyperedges_at(
    db: &Connection,
    repository: &str,
    valid: i64,
    known: i64,
    graph: &Graph,
) -> Result<(Vec<Value>, bool)> {
    let latest = db.hyperedges_at(
        &scope("", repository),
        repository,
        valid,
        known,
        Budget {
            max_rows: 1000,
            max_bytes: u64::MAX,
        },
    )?;
    let known_nodes = graph
        .nodes()
        .iter()
        .filter_map(|n| n.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut out = Vec::with_capacity(latest.items.len());
    for row in latest.items {
        let members: Value = serde_json::from_str(&row.members)?;
        let unresolved: Vec<Value> = members
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| !v.as_str().is_some_and(|id| known_nodes.contains(id)))
            .cloned()
            .collect();
        out.push(json!({
            "hyperedge_id": row.hyperedge,
            "episode": row.episode,
            "relation": row.relation,
            "members": members,
            "attributes": serde_json::from_str::<Value>(&row.attributes)?,
            "active": 1,
            "valid_us": row.valid_us,
            "recorded_us": row.recorded_us,
            "unresolved_members": unresolved,
            "valid_from": formatted(row.valid_us),
            "recorded_at": formatted(row.recorded_us),
        }));
    }
    Ok((out, latest.truncated.is_some()))
}
