//! Exact file-group fingerprints for incremental projection persistence.
//!
//! The complete assembled graph is still the authority. Hash every final
//! record, including global normalization effects, then load/compare SQLite
//! records only for groups that differ. SQL triggers invalidate fingerprints
//! on every row mutation, so this is a cache rather than a second authority.
use crate::db::Connection;
use crate::{
    Result,
    graph_projection::{CanonicalRecord, scope},
};
use graphicle::{graph::Graph, record::Attributes};
use graphicle_store::{Bytes, projection::ProjectionStore};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
};

pub fn owner(attributes: &Attributes) -> &str {
    attributes
        .get("relpath")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            attributes
                .get("source_file")
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or("")
}

pub fn migrate(db: &Connection) -> Result<()> {
    Ok(db.migrate_groups()?)
}

struct HashWriter<'a>(&'a mut Sha256);
impl io::Write for HashWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub groups: usize,
    pub dirty_groups: usize,
    pub nodes_compared: usize,
    pub edges_compared: usize,
    pub total_nodes: usize,
    pub total_edges: usize,
}

pub struct Plan {
    pub stats: Stats,
    dirty: BTreeSet<String>,
    next: BTreeMap<String, [u8; 32]>,
}

impl Plan {
    pub fn new(db: &Connection, repository: &str, graph: &Graph) -> Result<Self> {
        let mut groups: HashMap<&str, (Sha256, usize, usize)> = HashMap::new();
        for node in graph.nodes() {
            let group = groups.entry(owner(&node.attributes)).or_default();
            serde_json::to_writer(
                HashWriter(&mut group.0),
                &(0, &node.id, CanonicalRecord(&node.attributes)),
            )?;
            group.1 += 1;
        }
        for (source, target, edge) in graph.iter_edges() {
            let group = groups.entry(owner(&edge.attributes)).or_default();
            serde_json::to_writer(
                HashWriter(&mut group.0),
                &(
                    1,
                    &graph.nodes()[source].id,
                    &graph.nodes()[target].id,
                    &edge.key,
                    CanonicalRecord(&edge.attributes),
                ),
            )?;
            group.2 += 1;
        }
        let mut previous = db.group_digests(&scope("", repository), repository)?;
        let mut next = BTreeMap::new();
        let mut dirty = BTreeSet::new();
        let mut stats = Stats {
            groups: groups.len(),
            dirty_groups: 0,
            nodes_compared: 0,
            edges_compared: 0,
            total_nodes: graph.node_count(),
            total_edges: graph.edge_count(),
        };
        for (owner, (hash, nodes, edges)) in groups {
            let digest: [u8; 32] = hash.finalize().into();
            if previous
                .remove(owner)
                .flatten()
                .as_ref()
                .map(|b| b.0.as_slice())
                != Some(digest.as_slice())
            {
                dirty.insert(owner.to_owned());
                stats.nodes_compared += nodes;
                stats.edges_compared += edges;
            }
            next.insert(owner.to_owned(), digest);
        }
        dirty.extend(previous.into_keys());
        stats.dirty_groups = dirty.len();
        Ok(Self { stats, dirty, next })
    }

    pub fn changed(&self, attributes: &Attributes) -> bool {
        self.dirty.contains(owner(attributes))
    }

    /// The owner groups (files) this projection rewrites, removed ones
    /// included.
    pub fn dirty(&self) -> &BTreeSet<String> {
        &self.dirty
    }

    pub fn finish(&self, db: &Connection, repository: &str) -> Result<()> {
        let groups: BTreeMap<String, Option<Bytes>> = self
            .dirty
            .iter()
            .map(|owner| {
                (
                    owner.clone(),
                    self.next.get(owner).map(|digest| Bytes(digest.to_vec())),
                )
            })
            .collect();
        db.publish_group_digests(&scope("", repository), repository, &groups)?;
        Ok(())
    }
}
