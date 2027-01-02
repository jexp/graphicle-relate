//! Store archives: the file `graphicle backup` writes and `graphicle
//! restore` reads, and the scratch schemas that backups, restores,
//! offboarding and `graphicle import-sqlite` work in.
//!
//! The archive format and its SQL live in `graphicle-store-sql`'s archive
//! module; this edge hands it the runtime's schema migration
//! ([`crate::store::migrate_pool`]), which a fresh scratch schema needs.
use crate::db::{Connection, Database};
use crate::{Error, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use graphicle_store_sql::archive as sql;
pub use graphicle_store_sql::archive::{FORMAT, Scratch, Section, TableColumns};

fn migrate(pool: &Arc<Database>) -> std::result::Result<(), crate::db::Error> {
    crate::store::migrate_pool(pool).map_err(|e| crate::db::Error::Other(e.message))
}

fn failed(error: crate::db::Error) -> Error {
    crate::deletion::failed(error)
}

/// Copy every row of `from`'s schema into the empty schema of `to`, which
/// gets the same tables (without foreign keys) first. Runs in one snapshot
/// of `from`.
pub fn snapshot_into(from: &mut Connection, to: &Scratch) -> Result<()> {
    sql::snapshot_into(from, to, &migrate).map_err(failed)
}

/// Make `to` (a store at this program's schema, such as one
/// [`crate::store::Store::open`] just created) an exact copy of `from` as
/// it is now: one snapshot of every table of `from`, ids included. What
/// `to` held is replaced.
pub fn copy_store(from: &crate::store::Store, to: &crate::store::Store) -> Result<()> {
    sql::copy_store(&mut from.connect()?, &to.connect()?).map_err(failed)
}

/// Write every table of `db`'s schema to a new archive at `path` (created,
/// never replaced, mode 0600). Returns the table and row counts.
pub fn write(db: &Connection, path: &Path) -> Result<Value> {
    sql::write(db, path).map_err(failed)
}

/// [`write`] over a file that replaces `path` once it is complete (the
/// rewrite of a backup after offboarding).
pub fn replace(db: &Connection, path: &Path, only: Option<&BTreeSet<String>>) -> Result<Value> {
    sql::replace(db, path, only).map_err(failed)
}

pub(crate) use graphicle_store_sql::archive::VerifiedArchive;

/// Check the whole archive at `path` before anything is created from it:
/// its digest, and that every table has plain names and allowed column
/// types.
pub fn verify(path: &Path) -> Result<Value> {
    sql::verify(path).map_err(failed)
}

/// Read an archive front to back, handing each table's rows to `table` as
/// a reader of COPY text; verifies the trailer's digest at the end. With a
/// no-op `table`, this is the integrity check.
pub fn read(
    path: &Path,
    mut table: impl FnMut(&Section, &mut (dyn Read + Send)) -> Result<()>,
) -> Result<Value> {
    sql::read(path, |section, rows| {
        table(section, rows).map_err(|e| crate::db::Error::Other(e.message))
    })
    .map_err(failed)
}

/// Load an archive into `db`'s schema, whose tables already exist (a store
/// [`crate::store::Store::open`] just created, or a scratch schema of
/// [`open_scratch`]). Tables are emptied first; a table the archive has
/// and the schema lacks is refused.
pub fn load(db: &mut Connection, path: &Path) -> Result<Value> {
    sql::load(db, path).map_err(failed)
}

/// Move every identity sequence of the schema past its column's largest
/// value, after rows were loaded with their ids.
pub fn reset_identities(db: &Connection) -> Result<()> {
    sql::reset_identities(db).map_err(failed)
}

/// The tables of the connection's schema, parents first, each with the
/// columns an archive carries and their types (`bigint`, `text`, `bytea`…).
pub fn table_order(db: &Connection) -> Result<Vec<TableColumns>> {
    sql::table_order(db).map_err(failed)
}

/// The tables a backup holds: a SQLite backup's, or an archive's.
pub fn backup_tables(path: &Path) -> Result<BTreeSet<String>> {
    sql::backup_tables(path).map_err(failed)
}

/// Load an archive into a new scratch schema with this program's tables:
/// the copy that offboarding reads and edits.
pub fn open_scratch(path: &Path) -> Result<Scratch> {
    sql::open_scratch(path, &migrate).map_err(failed)
}

pub(crate) fn open_scratch_verified(verified: VerifiedArchive) -> Result<Scratch> {
    sql::open_scratch_verified(verified, &migrate).map_err(failed)
}

/// Rewrite the archive at `path` with only the tables `keep` accepts (an
/// archive of an older store, which had fewer tables, in tests).
pub fn retain_tables(path: &Path, keep: impl Fn(&str) -> bool) -> Result<()> {
    sql::retain_tables(path, keep, &migrate).map_err(failed)
}
