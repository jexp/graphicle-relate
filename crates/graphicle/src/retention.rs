//! Retention of per-episode graph by-products and the `graph.stats` size
//! report.
//!
//! Every projected episode leaves behind rows that are only useful for a
//! while: execution coverage (`gf_test_coverage`, `gf_coverage_uploads`,
//! `gf_coverage_inventory`),
//! closed cross-repository edges (`gf_cross_edges`, `gf_cross_unresolved`)
//! and receiver-resolution leftovers (`gf_unresolved_calls`). [`Retention`]
//! bounds each of them to the last *N* episodes of a repository (by
//! `gf_episodes.sequence`); nodes, edges and episodes themselves are never
//! removed here. Defaults: coverage 20 episodes, cross edges 20 episodes,
//! unresolved calls 2 (current + previous). Override per call with
//! `retention` arguments or process-wide with `GRAPHICLE_RETENTION_COVERAGE`,
//! `GRAPHICLE_RETENTION_CROSS_EDGES`, `GRAPHICLE_RETENTION_UNRESOLVED`.
//!
//! The SQL lives in `graphicle-store-sql`'s lifecycle module; this module
//! holds the policies, the source-plan date logic and the API edge.
use crate::db::Connection;
use crate::{
    Error, Result,
    store::{Store, repo, s},
};
use graphicle_store::lifecycle::RetentionPolicy;
use graphicle_store_sql::lifecycle as sql;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_COVERAGE_EPISODES: usize = 20;
pub const DEFAULT_CROSS_EDGE_EPISODES: usize = 20;
pub const DEFAULT_UNRESOLVED_EPISODES: usize = 2;
const MAX_EPISODES: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// Episodes (newest first) whose coverage rows and upload records stay.
    pub coverage_episodes: usize,
    /// Episodes whose *closed* cross-repository edge rows stay; open rows
    /// (`valid_to_episode IS NULL`) always stay.
    pub cross_edge_episodes: usize,
    /// Episodes whose `unresolved_calls` rows stay (2 = current + previous).
    pub unresolved_episodes: usize,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            coverage_episodes: DEFAULT_COVERAGE_EPISODES,
            cross_edge_episodes: DEFAULT_CROSS_EDGE_EPISODES,
            unresolved_episodes: DEFAULT_UNRESOLVED_EPISODES,
        }
    }
}

impl From<&Retention> for RetentionPolicy {
    fn from(retention: &Retention) -> Self {
        Self {
            coverage_episodes: retention.coverage_episodes,
            cross_edge_episodes: retention.cross_edge_episodes,
            unresolved_episodes: retention.unresolved_episodes,
        }
    }
}

impl Retention {
    /// Defaults overridden by the `GRAPHICLE_RETENTION_*` environment.
    pub fn from_env() -> Self {
        let read = |key: &str, default: usize| {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|v| (1..=MAX_EPISODES).contains(v))
                .unwrap_or(default)
        };
        Self {
            coverage_episodes: read("GRAPHICLE_RETENTION_COVERAGE", DEFAULT_COVERAGE_EPISODES),
            cross_edge_episodes: read(
                "GRAPHICLE_RETENTION_CROSS_EDGES",
                DEFAULT_CROSS_EDGE_EPISODES,
            ),
            unresolved_episodes: read(
                "GRAPHICLE_RETENTION_UNRESOLVED",
                DEFAULT_UNRESOLVED_EPISODES,
            ),
        }
    }

    /// Environment defaults overridden by an optional `retention` object in
    /// the request (`coverage_episodes`, `cross_edge_episodes`,
    /// `unresolved_episodes`; each 1..=100000).
    pub fn from_args(args: &Value) -> Result<Self> {
        let mut retention = Self::from_env();
        let Some(overrides) = args.get("retention") else {
            return Ok(retention);
        };
        if !overrides.is_object() {
            return Err(Error::bad("Expected a retention object"));
        }
        for (key, slot) in [
            ("coverage_episodes", &mut retention.coverage_episodes),
            ("cross_edge_episodes", &mut retention.cross_edge_episodes),
            ("unresolved_episodes", &mut retention.unresolved_episodes),
        ] {
            match overrides.get(key) {
                None | Some(Value::Null) => {}
                Some(value) => {
                    *slot = value
                        .as_u64()
                        .and_then(|v| usize::try_from(v).ok())
                        .filter(|v| (1..=MAX_EPISODES).contains(v))
                        .ok_or_else(|| {
                            Error::bad(format!("Expected retention.{key} between 1 and 100000"))
                        })?;
                }
            }
        }
        Ok(retention)
    }
}

// ------------------------------------------------------------ source retention

/// Which timestamp dates a connector document for [`SourcePolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dated {
    /// The provider's own timestamp (`source_timestamp`, else the provider
    /// metadata's `updated_at` / `created_at`).
    SourceTimestamp,
    /// When the connector last observed the document.
    ObservedAt,
}

/// Time-based retention of connector documents: documents older than
/// `max_age_days` are forgotten through certified deletion, one receipt per
/// batch. Nothing runs on a schedule; `retention.preview` shows the plan and
/// `retention.apply` must echo its `plan_hash`. Documents with no usable
/// date are never selected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePolicy {
    pub connector_ids: Vec<String>,
    pub max_age_days: u32,
    pub by: Dated,
    /// Keep documents a reviewed memory cites (default true).
    pub skip_cited_by_reviewed: bool,
}

impl From<&SourcePolicy> for graphicle_store::lifecycle::SourceRetentionPolicy {
    fn from(policy: &SourcePolicy) -> Self {
        Self {
            connector_ids: policy.connector_ids.clone(),
            max_age_days: policy.max_age_days,
            by: match policy.by {
                Dated::SourceTimestamp => graphicle_store::lifecycle::SourceDated::SourceTimestamp,
                Dated::ObservedAt => graphicle_store::lifecycle::SourceDated::ObservedAt,
            },
            skip_cited_by_reviewed: policy.skip_cited_by_reviewed,
        }
    }
}

impl SourcePolicy {
    /// `sources: {connector_ids, max_age_days, by?, skip_cited_by_reviewed?}`.
    pub fn from_args(args: &Value) -> Result<Self> {
        let sources = args
            .get("sources")
            .filter(|v| v.is_object())
            .ok_or_else(|| Error::bad("Expected a sources object"))?;
        let mut connector_ids: Vec<String> = sources["connector_ids"]
            .as_array()
            .filter(|ids| !ids.is_empty() && ids.len() <= 100)
            .ok_or_else(|| Error::bad("sources.connector_ids must list 1–100 connectors"))?
            .iter()
            .map(|id| {
                id.as_str()
                    .filter(|id| !id.is_empty() && id.len() <= 100)
                    .map(str::to_string)
                    .ok_or_else(|| Error::bad("Invalid connector id"))
            })
            .collect::<Result<_>>()?;
        connector_ids.sort();
        connector_ids.dedup();
        let max_age_days = sources["max_age_days"]
            .as_u64()
            .filter(|d| (1..=36_500).contains(d))
            .ok_or_else(|| Error::bad("sources.max_age_days must be between 1 and 36500"))?
            as u32;
        let by = match sources.get("by").and_then(Value::as_str) {
            None | Some("source_timestamp") => Dated::SourceTimestamp,
            Some("observed_at") => Dated::ObservedAt,
            Some(_) => {
                return Err(Error::bad(
                    "sources.by must be source_timestamp or observed_at",
                ));
            }
        };
        let skip_cited_by_reviewed = match sources.get("skip_cited_by_reviewed") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(on)) => *on,
            Some(_) => {
                return Err(Error::bad(
                    "sources.skip_cited_by_reviewed must be true or false",
                ));
            }
        };
        Ok(Self {
            connector_ids,
            max_age_days,
            by,
            skip_cited_by_reviewed,
        })
    }
}

/// What a [`SourcePolicy`] selects now.
#[derive(Clone, Debug, Default)]
pub struct SourcePlan {
    pub cutoff: String,
    /// Connector → selected document ids.
    pub documents: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    pub oldest: Option<String>,
    pub newest: Option<String>,
    pub skipped_cited: usize,
    pub skipped_undated: usize,
    /// Digest of the policy and the selected documents' one-way names.
    pub plan_hash: String,
}

fn document_date(metadata: &Value, by: Dated) -> Option<chrono::DateTime<chrono::Utc>> {
    let candidates: Vec<&Value> = match by {
        Dated::ObservedAt => vec![&metadata["observed_at"]],
        Dated::SourceTimestamp => vec![
            &metadata["source_timestamp"],
            &metadata["provider_metadata"]["updated_at"],
            &metadata["provider_metadata"]["created_at"],
        ],
    };
    candidates.into_iter().find_map(|value| {
        chrono::DateTime::parse_from_rfc3339(value.as_str()?)
            .ok()
            .map(|t| t.with_timezone(&chrono::Utc))
    })
}

/// Select the documents `policy` would forget at `now`.
pub fn source_plan(
    db: &Connection,
    repository: &Value,
    policy: &SourcePolicy,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<SourcePlan> {
    let identifier = s(repository, "id");
    let cutoff = now - chrono::Duration::days(i64::from(policy.max_age_days));
    let cited = if policy.skip_cited_by_reviewed {
        sql::cited_by_reviewed(db, identifier).map_err(crate::deletion::failed)?
    } else {
        Default::default()
    };
    let mut plan = SourcePlan {
        cutoff: cutoff.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ..SourcePlan::default()
    };
    let mut hashes: std::collections::BTreeMap<&str, Vec<String>> = Default::default();
    for connector in &policy.connector_ids {
        if !sql::connector_exists(db, identifier, connector).map_err(crate::deletion::failed)? {
            return Err(Error::bad(format!("Connector unavailable: {connector}")));
        }
        for (id, metadata) in
            sql::connector_documents(db, connector).map_err(crate::deletion::failed)?
        {
            let metadata: Value = serde_json::from_str(&metadata).unwrap_or(Value::Null);
            let Some(date) = document_date(&metadata, policy.by) else {
                plan.skipped_undated += 1;
                continue;
            };
            if date >= cutoff {
                continue;
            }
            if cited.contains(&format!("connector:{connector}:{id}")) {
                plan.skipped_cited += 1;
                continue;
            }
            let stamp = date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            if plan.oldest.as_ref().is_none_or(|o| stamp < *o) {
                plan.oldest = Some(stamp.clone());
            }
            if plan.newest.as_ref().is_none_or(|n| stamp > *n) {
                plan.newest = Some(stamp);
            }
            hashes
                .entry(connector.as_str())
                .or_default()
                .push(crate::deletion::document_hash(connector, &id));
            plan.documents
                .entry(connector.clone())
                .or_default()
                .insert(id);
        }
    }
    for list in hashes.values_mut() {
        list.sort();
    }
    plan.plan_hash = crate::digest(&json!({"policy": policy, "documents": hashes}));
    Ok(plan)
}

impl Store {
    /// `retention.preview` (admin, as `retention.apply`): what a
    /// [`SourcePolicy`] would forget now, per connector with the rows
    /// certified deletion would remove, and the `plan_hash`
    /// `retention.apply` must echo. Deletes nothing. The plan counts the
    /// memory of every namespace (what apply removes, and what
    /// `skip_cited_by_reviewed` keeps), so it is the owner's view, never a
    /// reader's.
    pub fn retention_preview(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        let policy = SourcePolicy::from_args(args)?;
        self.authorized(workspace, token, "admin", |db, p| {
            let repository = repo(db, p, crate::string(args, "repository_id", 100)?)?;
            let identifier = s(&repository, "id");
            let plan = source_plan(db, &repository, &policy, chrono::Utc::now())?;
            let mut connectors = serde_json::Map::new();
            for (connector, documents) in &plan.documents {
                let mut removes: std::collections::BTreeMap<&str, usize> = Default::default();
                let mut derived: std::collections::BTreeMap<&str, usize> = Default::default();
                let listed: Vec<&String> = documents.iter().collect();
                for batch in listed.chunks(crate::deletion::MAX_SCOPE_DOCUMENTS) {
                    let scope = crate::deletion::Scope::document_set(
                        connector,
                        batch.iter().map(|d| (*d).clone()).collect(),
                    );
                    let forget = crate::deletion::plan(db, &p.workspace, identifier, &scope)?;
                    for (table, n) in forget.rows() {
                        *removes.entry(table).or_default() += n;
                    }
                    for (kind, n) in forget.visible_since() {
                        *derived.entry(kind).or_default() += n;
                    }
                }
                connectors.insert(
                    connector.clone(),
                    json!({"documents": documents.len(), "removes": removes, "derived_since_visible": derived}),
                );
            }
            Ok(json!({
                "policy": policy,
                "cutoff": plan.cutoff,
                "documents": plan.documents.values().map(|d| d.len()).sum::<usize>(),
                "date_range": {"oldest": plan.oldest, "newest": plan.newest},
                "connectors": connectors,
                "skipped": {"cited_by_reviewed": plan.skipped_cited, "undated": plan.skipped_undated},
                "plan_hash": plan.plan_hash,
                "apply": "retention.apply with the same sources and this plan_hash; each batch of up to 1,000 documents is forgotten with its own receipt",
                "scheduled": false,
            }))
        })
    }
}

/// Per-repository size report: row counts and *content bytes* per table
/// (the sum of the listed text columns' lengths plus a fixed 16 bytes per row —
/// an approximation of what the rows carry, not SQLite page usage, which
/// includes indexes and free space and is only available per database),
/// episode count, and the latest `impact.report` wall-clock time.
pub fn stats(db: &Connection, repository: &str) -> Result<Value> {
    stats_for(db, None, repository)
}

fn stats_for(
    db: &Connection,
    p: Option<&crate::store::Principal>,
    repository: &str,
) -> Result<Value> {
    let mut unreadable = Vec::new();
    if let Some(p) = p
        && p.role != "owner"
    {
        for (peer, ..) in sql::cross_edge_ends(db, repository).map_err(crate::deletion::failed)? {
            if peer != repository && !crate::graph_projection::repo_readable(db, p, &peer)? {
                unreadable.push(peer);
            }
        }
    }
    let report =
        sql::stats_excluding(db, repository, &unreadable).map_err(crate::deletion::failed)?;
    let mut out = json!({});
    for (key, value) in report.as_object().into_iter().flatten() {
        if key == "bytes_note" {
            out["retention_defaults"] = json!(Retention::from_env());
        }
        out[key] = value.clone();
    }
    Ok(out)
}

impl Store {
    /// `graph.stats` (read): size and timing summary for one repository. The
    /// links to projects the caller may not read are not counted, and the
    /// size of the whole database is told to the owner only.
    pub fn graph_stats(&self, workspace: &str, token: &str, repository: &str) -> Result<Value> {
        self.authorized_read(workspace, token, "read", |db, p| {
            let repository = repo(db, p, repository)?;
            let repository = s(&repository, "id");
            let mut stats = stats_for(db, Some(p), repository)?;
            if p.role != "owner" {
                stats["database_bytes_all_repositories"] = Value::Null;
            }
            Ok(stats)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides() {
        let base = Retention::default();
        assert_eq!(base.coverage_episodes, 20);
        assert_eq!(base.cross_edge_episodes, 20);
        assert_eq!(base.unresolved_episodes, 2);
        let over = Retention::from_args(&json!({"retention": {"coverage_episodes": 3}})).unwrap();
        assert_eq!(over.coverage_episodes, 3);
        assert_eq!(over.unresolved_episodes, base.unresolved_episodes);
        assert!(Retention::from_args(&json!({"retention": {"coverage_episodes": 0}})).is_err());
        assert!(Retention::from_args(&json!({"retention": 5})).is_err());
    }
}
