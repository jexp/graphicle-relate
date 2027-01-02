//! The SQL storage engine of Graphicle: the connection and dialect layer
//! over SQLite and PostgreSQL ([`db`]), its TLS ([`db_tls`]), the compiled
//! schemas ([`schema`]) and the namespaced-table list the guard test
//! enforces ([`namespaced`]). Every SQL statement of the program lives in
//! this crate or, until its domain moves, in the runtime's callers; none
//! ever lives in `graphicle-store`.

pub mod db;
pub mod db_tls;
pub mod namespaced;
pub mod paths;
pub mod schema;

pub(crate) mod admin;
pub mod archive;
pub mod auth;
pub mod caches;
pub mod claims;
pub(crate) mod cleanup;
pub mod connectors;
pub(crate) mod cross_repo;
pub(crate) mod dependencies;
pub(crate) mod doc_links;
pub(crate) mod episode;
pub mod import_links;
pub mod job_admin;
pub mod jobs;
pub mod ledger;
pub mod lifecycle;
pub mod memory;
pub mod observer;
pub(crate) mod passages;
pub mod project;
pub(crate) mod projection;
pub(crate) mod query;
pub mod secrets;
pub(crate) mod symbols;
pub mod sync;
pub(crate) mod temporal;
pub(crate) mod usage;
pub use usage::flush_all_requests;
pub mod opencode;
pub mod upgrade;
