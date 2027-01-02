use crate::db::{Connection, Row, params};
use crate::projection::{column_exists, fail};
use graphicle_store::temporal::{
    AcceptedAlias, AliasEvent, HyperedgeRow, Observation, TemporalStore, TimelineEntry,
    UntimedEpisode,
};
use graphicle_store::{Budget, Listing, Scope, StoreResult};

fn listing<T>(mut items: Vec<T>, budget: Budget, what: &str) -> Listing<T> {
    let over = items.len() > budget.max_rows as usize;
    items.truncate(budget.max_rows as usize);
    Listing {
        items,
        next: None,
        truncated: over.then(|| format!("more than {} {what}", budget.max_rows)),
    }
}

fn hyperedge(row: &Row) -> crate::db::Result<HyperedgeRow> {
    Ok(HyperedgeRow {
        hyperedge: row.get(0)?,
        episode: row.get(1)?,
        relation: row.get(2)?,
        members: row.get(3)?,
        attributes: row.get(4)?,
        valid_us: row.get(6)?,
        recorded_us: row.get(7)?,
    })
}

impl TemporalStore for Connection {
    fn observe(
        &self,
        _scope: &Scope,
        repository: &str,
        observations: &[Observation],
    ) -> StoreResult<()> {
        let mut batch = self.batch(
            "INSERT INTO gf_timeline(repository_id,branch,episode,valid_us,recorded_us,origin) VALUES",
            6,
            "ON CONFLICT DO NOTHING",
        );
        for o in observations {
            batch
                .push(params![
                    repository,
                    o.branch,
                    o.episode,
                    o.valid_us,
                    o.recorded_us,
                    o.origin
                ])
                .map_err(fail)?;
        }
        batch.flush().map_err(fail)
    }

    fn timeline_at(
        &self,
        _scope: &Scope,
        repository: &str,
        branch: &str,
        valid_us: i64,
        known_us: i64,
    ) -> StoreResult<Option<TimelineEntry>> {
        let mut select = self
            .prepare("SELECT episode,valid_us,recorded_us,origin FROM gf_timeline WHERE repository_id=? AND branch=? AND valid_us<=? AND recorded_us<=? ORDER BY valid_us DESC,recorded_us DESC,id DESC LIMIT 1")
            .map_err(fail)?;
        let mut rows = select
            .query(params![repository, branch, valid_us, known_us])
            .map_err(fail)?;
        let Some(row) = rows.next().map_err(fail)? else {
            return Ok(None);
        };
        Ok(Some(TimelineEntry {
            episode: row.get(0).map_err(fail)?,
            valid_us: row.get(1).map_err(fail)?,
            recorded_us: row.get(2).map_err(fail)?,
            origin: row.get(3).map_err(fail)?,
        }))
    }

    fn alias_events(
        &self,
        _scope: &Scope,
        repository: &str,
        events: &[AliasEvent],
    ) -> StoreResult<()> {
        let mut batch = self.batch(
            "INSERT INTO gf_aliases(repository_id,proposal_id,from_node,to_node,active,valid_us,recorded_us) VALUES",
            7,
            "",
        );
        for e in events {
            batch
                .push(params![
                    repository,
                    e.proposal,
                    e.from_node,
                    e.to_node,
                    e.active,
                    e.valid_us,
                    e.recorded_us
                ])
                .map_err(fail)?;
        }
        batch.flush().map_err(fail)
    }

    fn aliases_at(
        &self,
        _scope: &Scope,
        repository: &str,
        valid_us: i64,
        known_us: i64,
        budget: Budget,
    ) -> StoreResult<Listing<(String, String)>> {
        let mut select = self
            .prepare("SELECT from_node,to_node FROM (SELECT *,row_number() OVER (PARTITION BY proposal_id ORDER BY valid_us DESC,recorded_us DESC,id DESC) AS ordinal FROM gf_aliases WHERE repository_id=? AND valid_us<=? AND recorded_us<=?) AS ranked WHERE ordinal=1 AND active=1 ORDER BY proposal_id LIMIT ?")
            .map_err(fail)?;
        let pairs = select
            .query_map(
                params![
                    repository,
                    valid_us,
                    known_us,
                    i64::from(budget.max_rows) + 1
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(fail)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        Ok(listing(pairs, budget, "aliases"))
    }

    fn hyperedges_at(
        &self,
        _scope: &Scope,
        repository: &str,
        valid_us: i64,
        known_us: i64,
        budget: Budget,
    ) -> StoreResult<Listing<HyperedgeRow>> {
        let mut select = self
            .prepare("SELECT hyperedge_id,episode,relation,members,attributes,active,valid_us,recorded_us FROM (SELECT *,row_number() OVER (PARTITION BY hyperedge_id ORDER BY valid_us DESC,recorded_us DESC,id DESC) AS ordinal FROM gf_hyperedges WHERE repository_id=? AND valid_us<=? AND recorded_us<=?) AS ranked WHERE ordinal=1 AND active=1 ORDER BY hyperedge_id LIMIT ?")
            .map_err(fail)?;
        let rows = select
            .query_map(
                params![
                    repository,
                    valid_us,
                    known_us,
                    i64::from(budget.max_rows) + 1
                ],
                hyperedge,
            )
            .map_err(fail)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        Ok(listing(rows, budget, "hyperedges"))
    }

    fn untimed_episodes(&self) -> StoreResult<Vec<UntimedEpisode>> {
        let mut select = self
            .prepare("SELECT repository_id,episode,created_at FROM gf_episodes e WHERE NOT EXISTS(SELECT 1 FROM gf_timeline t WHERE t.repository_id=e.repository_id AND t.episode=e.episode)")
            .map_err(fail)?;
        select
            .query_map(params![], |row| {
                Ok(UntimedEpisode {
                    repository: row.get(0)?,
                    episode: row.get(1)?,
                    created_at: row.get(2)?,
                })
            })
            .map_err(fail)?
            .collect::<Result<_, _>>()
            .map_err(fail)
    }

    fn unrecorded_aliases(&self) -> StoreResult<Vec<AcceptedAlias>> {
        let shared =
            if column_exists(self, "gf_alias_proposals", "memory_namespace").map_err(fail)? {
                " AND p.memory_namespace IS NULL"
            } else {
                ""
            };
        let mut select = self
            .prepare(&format!(
                "SELECT repository_id,id,from_node,to_node,decided_at FROM gf_alias_proposals p WHERE state='accepted'{shared} AND NOT EXISTS(SELECT 1 FROM gf_aliases a WHERE a.repository_id=p.repository_id AND a.proposal_id=p.id)"
            ))
            .map_err(fail)?;
        select
            .query_map(params![], |row| {
                Ok(AcceptedAlias {
                    repository: row.get(0)?,
                    proposal: row.get(1)?,
                    from_node: row.get(2)?,
                    to_node: row.get(3)?,
                    decided_at: row.get(4)?,
                })
            })
            .map_err(fail)?
            .collect::<Result<_, _>>()
            .map_err(fail)
    }
}
