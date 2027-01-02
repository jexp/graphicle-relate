//! Deletions that take only what names a document, for clean-ups that nobody
//! asked for one document at a time: the text of documents their provider
//! deleted ([`erase_absent`]) and stored turns of private prompts
//! ([`forget_naming`]).
use super::{Scope, failed};
use crate::Result;
use crate::db::Connection;
use graphicle_store_sql::lifecycle as sql;
use std::collections::BTreeSet;

/// Erase the stored text of documents their provider deleted, or an import
/// listed in `deleted_ids`: such a document is hidden at once, but its text
/// and versions stay stored until this runs (`storage.prune`) or
/// `source.forget` names it. What was computed from it alone goes with it;
/// memories citing it stay, withheld as before, because people wrote or
/// approved them. No tombstone: a document the provider brings back is
/// imported again. Returns the erased documents as `connector:<id>:<document>`.
pub(crate) fn erase_absent(
    db: &Connection,
    workspace: &str,
    repository: &str,
) -> Result<BTreeSet<String>> {
    let mut erased = BTreeSet::new();
    for (connector, documents) in sql::absent_documents(db, repository).map_err(failed)? {
        let scope = Scope::document_set(&connector, documents);
        if let Some(mut cached) = crate::cached_texts::Texts::when_cached() {
            cached.sources(db, repository, &scope)?;
            cached.remove()?;
        }
        sql::forget_passages(db, workspace, repository, scope.inner()).map_err(failed)?;
        for source in scope.inner().sources() {
            crate::observer::forget_source(db, workspace, repository, &source)?;
            erased.insert(source);
        }
        sql::erase_rows(db, repository, scope.inner()).map_err(failed)?;
    }
    Ok(erased)
}
