//! What a capture stores, given what the store already holds, and the turns
//! earlier releases stored.
//!
//! **Forks.** A fork's transcript begins with a copy of its parent's turns.
//! A turn has the same key in both ([`super::turn_key`]), so a turn copied in
//! full is stored once: under the session it was typed in when that one is
//! captured, whichever of the two comes first. A turn the fork went on inside
//! is the fork's own and names its parent (`inherited_from`).
//!
//! **Turns stored by number.** Releases up to 0.1.28 named a turn by its
//! place among the session's turns, stored rows that no person typed, and
//! stored a fork's copies again. When such a session's transcript is read
//! again, [`settle`] gives its turns their lasting ids, in one transaction
//! and after a backup of the store ([`Store::backup_before_upgrade`]):
//! * a stored turn is told by its time and its prompt ([`matched`]); one that
//!   matches nothing in the transcript is kept as it is;
//! * everything that names a turn follows it to its new id;
//! * a row of a kind that is no turn, and a fork's copy, goes, once what it
//!   held is stored in the turn it belongs to;
//! * a memory or claim that quotes a turn follows only when each quote is in
//!   the new text word for word; else the old row is kept, whole.
//!
//! A kept row is marked (`turn_ids`), so that running it again changes
//! nothing. Sessions whose transcript is gone are never touched.
use super::{Applied, released::ReleasedTurn, turn_id};
use super::{Client, Kind, Session, Turn, clean, is_number, session_marker, turn_of};
use crate::db::Connection;
use crate::store::{Store, s};
use crate::{Error, Result, digest};
use graphicle_store::capture::CaptureStore;
use graphicle_store_sql::upgrade as sql;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// `turn_ids` of a stored turn the upgrade looked at and left as it was.
const KEPT: &str = "kept";
/// How a turn cut at the size limit ends ([`super::finish`]).
pub(super) const TRUNCATED: &str = "\n[turn truncated at ";

/// What to do with each turn of a transcript.
#[derive(Default)]
pub(super) struct Plan {
    /// Per document: whether to import it.
    pub store: Vec<bool>,
    pub unchanged: usize,
    /// Copies of turns stored under another session.
    pub inherited: usize,
    /// Turns forgotten under the id an earlier release gave them, and copies
    /// of a forgotten session's.
    pub forgotten: usize,
    /// The whole session was forgotten.
    pub blocked: bool,
    /// The session has turns stored by number that wait for [`settle`].
    pub pending: bool,
    /// Copies of the session's turns may have to be settled.
    pub copies: bool,
}

/// A stored copy of a turn in another session.
struct Held {
    id: String,
    sha: String,
    inherited_from: Option<String>,
    part: bool,
}

impl Held {
    fn whole_copy(&self) -> bool {
        self.inherited_from.is_some() && !self.part
    }

    /// Whether this can be where `turn`, which `session` copied in full,
    /// belongs: its own session's, or a copy stored before, unless that one
    /// was made from `session`'s. A fork's own continuation only when `turn`
    /// was copied from it.
    fn is_home_for(&self, session: &str, turn: &Turn) -> bool {
        let from = turn.inherited.as_ref().map(|i| i.session.as_str());
        match self.part {
            true => turn_of(&self.id).map(|(_, session, _)| session) == from,
            false => self.inherited_from.as_deref() != Some(session),
        }
    }
}

fn whole_copy(turn: &Turn) -> bool {
    turn.inherited.as_ref().is_some_and(|i| i.whole)
}

fn provider(metadata: &str) -> Value {
    serde_json::from_str::<Value>(metadata)
        .ok()
        .and_then(|mut metadata| Some(metadata.get_mut("provider_metadata")?.take()))
        .unwrap_or_default()
}

/// The turns of other sessions that have a key of `session`'s, by key.
fn elsewhere(
    db: &Connection,
    connector: &str,
    client: Client,
    session: &Session,
) -> Result<BTreeMap<String, Vec<Held>>> {
    let keys: BTreeSet<&str> = session
        .turns
        .iter()
        .filter_map(|turn| turn.key.as_deref())
        .collect();
    let mut found: BTreeMap<String, Vec<Held>> = BTreeMap::new();
    if keys.is_empty() {
        return Ok(found);
    }
    for held in sql::documents_with_metadata(db, connector, &format!("{}:", client.as_str()))? {
        let id = s(&held, "id");
        let Some((_, other, key)) = turn_of(id) else {
            continue;
        };
        if other == session.session_id || !keys.contains(key) {
            continue;
        }
        let metadata = provider(s(&held, "metadata"));
        found.entry(key.to_string()).or_default().push(Held {
            id: id.to_string(),
            sha: s(&held, "sha256").to_string(),
            inherited_from: metadata["inherited_from"].as_str().map(str::to_string),
            part: metadata["inherited_part"] == true,
        });
    }
    Ok(found)
}

/// A turn stored by number.
struct Numbered {
    id: String,
    number: usize,
    time: Option<String>,
    kept: bool,
}

fn numbered(
    db: &Connection,
    connector: &str,
    client: Client,
    session: &str,
) -> Result<Vec<Numbered>> {
    let mut found = Vec::new();
    for row in
        sql::documents_with_metadata(db, connector, &format!("{}:{session}:", client.as_str()))?
    {
        let Some((_, _, turn)) = turn_of(s(&row, "id")).filter(|(_, _, turn)| is_number(turn))
        else {
            continue;
        };
        let metadata: Value = serde_json::from_str(s(&row, "metadata")).unwrap_or_default();
        found.push(Numbered {
            id: s(&row, "id").to_string(),
            number: turn.parse().unwrap_or(0),
            time: metadata["source_timestamp"].as_str().map(str::to_string),
            kept: metadata["provider_metadata"]["turn_ids"] == KEPT,
        });
    }
    Ok(found)
}

fn content(db: &Connection, connector: &str, id: &str) -> Result<Option<(String, String)>> {
    Ok(sql::document_content(db, connector, id)?)
}

/// Whether a stored turn's text is this (cleaned) prompt and what answered
/// it. A prompt that only begins like the stored one is another prompt.
fn begins_with(text: &str, prompt: &str) -> bool {
    text.strip_prefix("user: ")
        .and_then(|rest| rest.strip_prefix(prompt.trim()))
        .is_some_and(|rest| {
            rest.is_empty()
                || ["\nassistant: ", "\ntool ", TRUNCATED]
                    .iter()
                    .any(|next| rest.starts_with(next))
        })
}

/// Whether the stored turn `id` holds all of `text`: the same turn, or the
/// same with what came after a fork was made.
fn holds(db: &Connection, connector: &str, id: &str, text: &str) -> Result<bool> {
    Ok(content(db, connector, id)?.is_some_and(|(stored, _)| {
        stored
            .strip_prefix(text)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\n'))
    }))
}

/// Where a turn copied in full is stored already, if anywhere.
fn home_of_copy(
    db: &Connection,
    connector: &str,
    client: Client,
    session: &str,
    turn: &Turn,
    others: &[Held],
    parents: &mut BTreeMap<String, Vec<Numbered>>,
) -> Result<Option<String>> {
    let mut homes: Vec<&Held> = others
        .iter()
        .filter(|other| other.is_home_for(session, turn))
        .collect();
    homes.sort_by_key(|home| home.inherited_from.is_some());
    for home in homes {
        if holds(db, connector, &home.id, &turn.text)? {
            return Ok(Some(home.id.clone()));
        }
    }
    numbered_home(db, connector, client, turn, parents)
}

/// The turn as the session it was copied from still holds it by number: a
/// session whose transcript was not read since the upgrade, or is gone.
fn numbered_home(
    db: &Connection,
    connector: &str,
    client: Client,
    turn: &Turn,
    parents: &mut BTreeMap<String, Vec<Numbered>>,
) -> Result<Option<String>> {
    let Some(inherited) = turn.inherited.as_ref().filter(|i| i.whole) else {
        return Ok(None);
    };
    if !parents.contains_key(&inherited.session) {
        let held = numbered(db, connector, client, &inherited.session)?;
        parents.insert(inherited.session.clone(), held);
    }
    for held in &parents[&inherited.session] {
        if held.time.is_some()
            && held.time == turn.started_at
            && holds(db, connector, &held.id, &turn.text)?
        {
            return Ok(Some(held.id.clone()));
        }
    }
    Ok(None)
}

/// Decide what to store of `session`; `documents` are its turns', in order.
pub(super) fn plan(
    db: &Connection,
    connector: &str,
    client: Client,
    session: &Session,
    documents: &[Value],
) -> Result<Plan> {
    let mut plan = Plan {
        blocked: crate::deletion::forgotten(
            db,
            connector,
            &session_marker(client, &session.session_id),
        )?,
        ..Plan::default()
    };
    let stored: BTreeMap<String, String> = db
        .documents_under(
            connector,
            &format!("{}:{}:", client.as_str(), session.session_id),
        )?
        .into_iter()
        .collect();
    let forgotten = sql::forgotten_hashes(db, connector)?;
    let gone = |id: &str| forgotten.contains(&crate::deletion::document_hash(connector, id));
    let held = elsewhere(db, connector, client, session)?;
    let mut parents = BTreeMap::new();
    for (turn, document) in session.turns.iter().zip(documents) {
        let id = s(document, "id");
        let sha = graphicle_memory::text::sha256(s(document, "content").as_bytes());
        let others = turn.key.as_ref().and_then(|key| held.get(key));
        let others = others.map_or(&[][..], Vec::as_slice);
        plan.copies |= turn.inherited.is_some() || others.iter().any(Held::whole_copy);
        // A turn forgotten under its old number stays forgotten; a fork's
        // copies have their parent's numbers.
        let old = turn.key.as_ref().and(turn.released).is_some_and(|number| {
            gone(&turn_id(client, &session.session_id, number))
                || turn
                    .inherited
                    .as_ref()
                    .is_some_and(|i| gone(&turn_id(client, &i.session, number)))
        });
        let parent = turn
            .inherited
            .as_ref()
            .is_some_and(|i| gone(&session_marker(client, &i.session)));
        let store = if old || parent {
            plan.forgotten += 1;
            false
        } else if stored.get(id) == Some(&sha) {
            plan.unchanged += 1;
            false
        } else if (whole_copy(turn)
            && home_of_copy(
                db,
                connector,
                client,
                &session.session_id,
                turn,
                others,
                &mut parents,
            )?
            .is_some())
            || (!stored.contains_key(id) && others.iter().any(|o| o.sha == sha && !o.whole_copy()))
        {
            plan.inherited += 1;
            false
        } else {
            true
        };
        plan.store.push(store);
    }
    // Ids by number that this program still gives (a turn without a key) do
    // not wait for anything.
    let current: BTreeSet<&str> = documents.iter().map(|d| s(d, "id")).collect();
    plan.pending = !plan.blocked
        && !session.released.is_empty()
        && stored.keys().any(|id| {
            turn_of(id).is_some_and(|t| is_number(t.2)) && !current.contains(id.as_str())
        })
        && numbered(db, connector, client, &session.session_id)?
            .iter()
            .any(|held| !held.kept && !current.contains(held.id.as_str()));
    Ok(plan)
}

/// The turn of the transcript that an earlier release stored as `held`: the
/// one with its time whose prompt the stored text begins with. When several
/// are, the one with its number. A row without a time is told by its number
/// and prompt, unless every candidate is of one kind that is no turn.
fn matched<'a>(
    released: &'a [ReleasedTurn],
    prompts: &mut BTreeMap<usize, String>,
    held: &Numbered,
    text: &str,
) -> Option<(usize, &'a ReleasedTurn)> {
    let time = |t: &ReleasedTurn| {
        t.started_at
            .clone()
            .filter(|t| graphicle_memory::temporal::instant(t).is_ok())
    };
    let mut found: Vec<(usize, &ReleasedTurn)> = Vec::new();
    for (position, turn) in released.iter().enumerate() {
        if time(turn) != held.time {
            continue;
        }
        let prompt = prompts
            .entry(position)
            .or_insert_with(|| clean(&turn.prompt, &mut Applied::default()));
        if begins_with(text, prompt) {
            found.push((position + 1, turn));
        }
    }
    // A prompt can hold another one and what looks like its answer.
    let longest = found.iter().map(|(_, turn)| turn.prompt.len()).max();
    found.retain(|(_, turn)| Some(turn.prompt.len()) == longest);
    let by_number = found.iter().find(|(number, _)| *number == held.number);
    if let Some(found) = by_number {
        return Some(*found);
    }
    let (_, first) = *found.first()?;
    let alone = found.len() == 1 && held.time.is_some();
    let no_turn = !matches!(first.kind, Kind::Person | Kind::Other)
        && found.iter().all(|(_, turn)| turn.kind == first.kind);
    (alone || no_turn).then(|| found[0])
}

/// Settle the copies of a session's turns and its turns stored by number,
/// after its turns were imported. Returns what happened to the latter.
pub(super) fn settle(
    db: &Connection,
    workspace: &str,
    repository: &str,
    connector: &str,
    client: Client,
    session: &Session,
) -> Result<Value> {
    let mut mover = Mover {
        db,
        workspace,
        repository,
        connector,
        citations: None,
        changed: false,
    };
    let held = elsewhere(db, connector, client, session)?;
    let mut parents = BTreeMap::new();
    // Where each turn is stored.
    let mut homes: Vec<Option<String>> = Vec::new();
    for turn in &session.turns {
        let own = super::document_id(client, &session.session_id, turn);
        let stored = content(db, connector, &own)?.is_some();
        let others = turn.key.as_ref().and_then(|key| held.get(key));
        let others = others.map_or(&[][..], Vec::as_slice);
        if whole_copy(turn) {
            let home = home_of_copy(
                db,
                connector,
                client,
                &session.session_id,
                turn,
                others,
                &mut parents,
            )?;
            if let Some(home) = home {
                let left = stored && !mover.move_turn(&own, &home, true)?;
                homes.push(Some(if left { own } else { home }));
                continue;
            }
        }
        if stored {
            for copy in others.iter().filter(|o| o.whole_copy()) {
                if let Some((text, _)) = content(db, connector, &copy.id)?
                    && holds(db, connector, &own, &text)?
                {
                    mover.move_turn(&copy.id, &own, true)?;
                }
            }
            homes.push(Some(own));
        } else {
            homes.push(
                others
                    .iter()
                    .find(|o| o.sha == graphicle_memory::text::sha256(turn.text.as_bytes()))
                    .map(|o| o.id.clone()),
            );
        }
    }
    let (mut moved, mut removed, mut kept, mut waiting) = (0, 0, 0, 0);
    let owner: BTreeMap<usize, usize> = session
        .turns
        .iter()
        .enumerate()
        .flat_map(|(turn, t)| t.rows.iter().map(move |line| (*line, turn)))
        .collect();
    let current: BTreeSet<String> = session
        .turns
        .iter()
        .map(|turn| super::document_id(client, &session.session_id, turn))
        .collect();
    let mut prompts = BTreeMap::new();
    let mut waits = Vec::new();
    for old in numbered(db, connector, client, &session.session_id)? {
        if old.kept || current.contains(&old.id) {
            continue;
        }
        let Some((text, _)) = content(db, connector, &old.id)? else {
            continue;
        };
        let found = matched(&session.released, &mut prompts, &old, &text);
        waits.push((old, found));
    }
    // A turn takes the place of one row: the one with its number, when an
    // older numbering left it under two.
    waits.sort_by_key(|(old, found)| {
        (
            !found.is_some_and(|(number, _)| number == old.number),
            old.number,
        )
    });
    let mut taken = BTreeSet::new();
    for (old, found) in waits {
        let found = found.map(|(_, turn)| turn);
        let turn = found
            .and_then(|found| owner.get(&found.line).map(|turn| (found, *turn)))
            .filter(|(found, turn)| session.turns[*turn].line == found.line);
        match (found, turn) {
            // The same turn.
            (Some(found), Some((_, turn))) => {
                if taken.insert(found.line)
                    && let Some(home) = &homes[turn]
                    && mover.move_turn(&old.id, home, true)?
                {
                    moved += 1;
                    continue;
                }
            }
            (Some(found), None) if session.open.contains(&found.line) => {
                waiting += 1;
                continue;
            }
            // Not a turn: what followed it belongs to the turn it broke.
            (Some(found), None) if !matches!(found.kind, Kind::Person | Kind::Other) => {
                if found.rows.iter().any(|line| session.open.contains(line)) {
                    waiting += 1;
                    continue;
                }
                let stored_whole = |line: &usize| match owner.get(line) {
                    Some(turn) => homes[*turn].is_some(),
                    None => session.dropped.contains(line),
                };
                let holders: BTreeSet<&String> = found
                    .rows
                    .iter()
                    .filter_map(|line| homes[*owner.get(line)?].as_ref())
                    .collect();
                let mut cut = false;
                for home in &holders {
                    cut |= content(db, connector, home)?
                        .is_none_or(|(text, _)| text.contains(TRUNCATED));
                }
                // A citation goes to the turn that what follows it begins in.
                let home = found
                    .rows
                    .iter()
                    .find_map(|line| owner.get(line).and_then(|turn| homes[*turn].clone()));
                if !cut && found.rows.iter().all(stored_whole) {
                    let gone = if !mover.cited(&old.id)? {
                        mover.remove(&old.id, home.as_deref())?;
                        true
                    } else {
                        match &home {
                            Some(home) => mover.move_turn(&old.id, home, false)?,
                            None => false,
                        }
                    };
                    if gone {
                        removed += 1;
                        continue;
                    }
                }
            }
            _ => {}
        }
        let inherited = turn.and_then(|(_, turn)| session.turns[turn].inherited.as_ref());
        mover.keep(&old.id, inherited)?;
        kept += 1;
    }
    mover.finish()?;
    Ok(json!({"moved":moved,"removed":removed,"kept":kept,"waiting":waiting}))
}

/// Moves what names a turn to another id, and deletes stored turns.
struct Mover<'a> {
    db: &'a Connection,
    workspace: &'a str,
    repository: &'a str,
    connector: &'a str,
    citations: Option<Vec<Citation>>,
    changed: bool,
}

/// A stored value that names captured turns.
struct Citation {
    table: &'static str,
    column: &'static str,
    rowid: i64,
    value: Value,
    /// A memory or a claim: what a person reviewed, or may review.
    guarded: bool,
    changed: bool,
}

/// Where `id` stands in `text` as a whole id: `…:0001`, not `…:00012`.
fn mentions<'t>(text: &'t str, id: &'t str) -> impl Iterator<Item = usize> + 't {
    text.match_indices(id).map(|(at, _)| at).filter(move |at| {
        !text[at + id.len()..]
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
    })
}

/// Visit `value` and the JSON inside its strings.
fn nested(text: &str) -> Option<Value> {
    text.starts_with(['{', '['])
        .then(|| serde_json::from_str(text).ok())
        .flatten()
}

/// The quotes `value` takes from `id`, and whether it names `id` at all.
fn quotes(value: &Value, id: &str, out: &mut Vec<String>) -> bool {
    match value {
        Value::Object(map) => {
            let is = |key: &str| map.get(key).and_then(Value::as_str) == Some(id);
            let mut named = is("id") || is("source_id");
            if named && let Some(quote) = map.get("quote").and_then(Value::as_str) {
                out.push(quote.to_string());
            }
            for (key, value) in map {
                named |= key == id;
                named |= quotes(value, id, out);
            }
            named
        }
        Value::Array(items) => {
            let mut named = false;
            for value in items {
                named |= quotes(value, id, out);
            }
            named
        }
        Value::String(text) => match nested(text) {
            Some(inner) => quotes(&inner, id, out),
            None => mentions(text, id).next().is_some(),
        },
        _ => false,
    }
}

/// A turn's source id and the digest of its text.
#[derive(Clone, Copy)]
struct Named<'a> {
    id: &'a str,
    sha: &'a str,
}

/// Name `to` where `value` names `from`; without `to`, only take `from` out
/// of lists. A recorded digest of `from`'s current text becomes `to`'s, so
/// that what was current stays current; an older digest stays as it is.
fn rename(value: &mut Value, from: Named<'_>, to: Option<Named<'_>>) -> bool {
    match value {
        Value::Object(map) => {
            let mut changed = false;
            for (_, v) in map.iter_mut() {
                changed |= rename(v, from, to);
            }
            if let Some(to) = to
                && let Some(mut recorded) = map.remove(from.id)
            {
                if recorded == from.sha {
                    recorded = json!(to.sha);
                }
                // Both were read: what is no longer current stays so.
                if map.get(to.id).is_none_or(|other| other == to.sha) {
                    map.insert(to.id.to_string(), recorded);
                }
                changed = true;
            }
            changed
        }
        Value::Array(items) => {
            let before = items.len();
            if to.is_none() {
                items.retain(|item| item.as_str() != Some(from.id));
            }
            let mut changed = items.len() != before;
            for item in items {
                changed |= rename(item, from, to);
            }
            changed
        }
        Value::String(text) => {
            if let Some(mut inner) = nested(text) {
                let changed = rename(&mut inner, from, to);
                if changed {
                    *text = inner.to_string();
                }
                return changed;
            }
            let Some(to) = to else {
                return false;
            };
            let at: Vec<usize> = mentions(text, from.id).collect();
            for at in at.iter().rev() {
                text.replace_range(*at..*at + from.id.len(), to.id);
            }
            !at.is_empty()
        }
        _ => false,
    }
}

impl Mover<'_> {
    fn source(&self, id: &str) -> String {
        crate::invalidation::connector_document_id(self.connector, id)
    }

    /// The values that name any captured turn of the connector, read once.
    fn citations(&mut self) -> Result<&mut Vec<Citation>> {
        if self.citations.is_none() {
            let found = sql::citing_rows(self.db, self.repository, &self.source(""))?
                .into_iter()
                .map(|row| Citation {
                    table: row.table,
                    column: row.column,
                    rowid: row.rowid,
                    value: serde_json::from_str(&row.value).unwrap_or_else(|_| json!(row.value)),
                    guarded: row.guarded,
                    changed: false,
                })
                .collect();
            self.citations = Some(found);
        }
        Ok(self.citations.get_or_insert_default())
    }

    /// Whether a memory or claim names the turn.
    fn cited(&mut self, id: &str) -> Result<bool> {
        let source = self.source(id);
        Ok(self
            .citations()?
            .iter()
            .any(|c| c.guarded && quotes(&c.value, &source, &mut Vec::new())))
    }

    /// Store turn `from` as `to`, which is stored already: everything that
    /// names it follows, its earlier texts too when it is the same turn
    /// (`history`). False, and nothing changes, when a memory or claim quotes
    /// something from it that `to` does not hold.
    fn move_turn(&mut self, from: &str, to: &str, history: bool) -> Result<bool> {
        if from == to {
            return Ok(true);
        }
        let (Some((_, from_sha)), Some((to_text, to_sha))) = (
            content(self.db, self.connector, from)?,
            content(self.db, self.connector, to)?,
        ) else {
            return Ok(false);
        };
        let (old, new) = (self.source(from), self.source(to));
        let mut taken = Vec::new();
        for citation in self.citations()?.iter().filter(|c| c.guarded) {
            quotes(&citation.value, &old, &mut taken);
        }
        if !taken.iter().all(|quote| to_text.contains(quote.as_str())) {
            return Ok(false);
        }
        self.rename(
            Named {
                id: &old,
                sha: &from_sha,
            },
            Some(Named {
                id: &new,
                sha: &to_sha,
            }),
        )?;
        self.rekey(&old, &new, (from_sha == to_sha).then_some(to))?;
        if history {
            self.move_versions(from, to)?;
        }
        self.erase(from)?;
        Ok(true)
    }

    /// Delete a turn no memory or claim names; `home` holds what it held.
    fn remove(&mut self, id: &str, home: Option<&str>) -> Result<()> {
        let old = self.source(id);
        let home = home.map(|home| self.source(home));
        self.rename(
            Named { id: &old, sha: "" },
            home.as_deref().map(|id| Named { id, sha: "" }),
        )?;
        // Nothing derived from its text is true of another turn's.
        self.rekey(&old, home.as_deref().unwrap_or(""), None)?;
        self.erase(id)
    }

    fn rename(&mut self, from: Named<'_>, to: Option<Named<'_>>) -> Result<()> {
        for citation in self.citations()? {
            citation.changed |= rename(&mut citation.value, from, to);
        }
        Ok(())
    }

    /// The tables that name a source in a column of their own. What was
    /// computed from the turn's text alone (notes, vectors, extraction reads)
    /// follows only when the text is the same (`same`: the new document's
    /// id); else it goes and is computed again on demand. Nothing replaces a
    /// row the new id has already.
    fn rekey(&mut self, old: &str, new: &str, same: Option<&str>) -> Result<()> {
        let db = self.db;
        let embedding = |identity: &str| format!("{}:{identity}", self.repository);
        // One passage can have a vector of each of several models.
        let vectors: BTreeMap<String, String> =
            sql::rekey_vectors(db, self.repository, old, new, same.is_some(), is_number)?
                .into_iter()
                .map(|(identity, moved)| (embedding(&identity), embedding(&moved)))
                .collect();
        match same {
            Some(_) => self.rekey_artifacts(crate::invalidation::EMBEDDING, vectors.into_iter())?,
            None => {
                for identity in vectors.keys() {
                    self.drop_artifact(crate::invalidation::EMBEDDING, identity)?;
                }
            }
        }
        if let Some(document) = same
            && sql::observer_note_exists(db, self.repository, old)?
            && !sql::observer_note_exists(db, self.repository, new)?
        {
            sql::rename_observer_note(db, self.repository, old, new, &self.version(document)?)?;
            let artifact = |source: &str| format!("{}:{source}", self.repository);
            self.rekey_artifacts(
                crate::observer::NOTE,
                [(artifact(old), artifact(new))].into_iter(),
            )?;
        }
        crate::observer::forget_source(db, self.workspace, self.repository, old)?;
        sql::move_source_rows(
            db,
            self.workspace,
            self.repository,
            old,
            new,
            same.is_some(),
        )?;
        for kind in [crate::invalidation::DOCUMENT, crate::invalidation::SOURCE] {
            let marker = |source: &str| crate::invalidation::incomplete_id(kind, source);
            let incomplete = crate::invalidation::INCOMPLETE;
            if new.is_empty() {
                self.drop_artifact(incomplete, &marker(old))?;
            } else {
                self.rekey_artifacts(incomplete, [(marker(old), marker(new))].into_iter())?;
            }
        }
        Ok(())
    }

    /// The version a listing gives the document (`memory::documents`).
    fn version(&self, document: &str) -> Result<String> {
        let row = sql::document_digest_and_metadata(self.db, self.connector, document)?
            .ok_or_else(|| Error::bad("Source unavailable"))?;
        let metadata: Value = serde_json::from_str(s(&row, "metadata")).unwrap_or_default();
        Ok(digest(
            &json!({"sha256":row["sha256"],"title":metadata["title"],"source_timestamp":metadata["source_timestamp"],"permissions":metadata["provider_permissions"]["principals"]}),
        ))
    }

    fn rekey_artifacts(
        &self,
        kind: &str,
        renamed: impl Iterator<Item = (String, String)>,
    ) -> Result<()> {
        let renamed: Vec<(String, String)> = renamed.collect();
        sql::rekey_artifacts(self.db, self.workspace, kind, &renamed)?;
        for (old, _) in &renamed {
            self.drop_artifact(kind, old)?;
        }
        Ok(())
    }

    fn drop_artifact(&self, kind: &str, id: &str) -> Result<()> {
        crate::invalidation::forget_dependent(self.db, self.workspace, (kind, id))?;
        crate::invalidation::clear_stale(self.db, self.workspace, kind, id)?;
        Ok(())
    }

    /// Give `to` the earlier texts of `from`, with the times they were first
    /// stored: a deletion reaches what was derived since then.
    fn move_versions(&self, from: &str, to: &str) -> Result<()> {
        Ok(sql::move_versions(self.db, self.connector, from, to)?)
    }

    fn erase(&mut self, id: &str) -> Result<()> {
        sql::erase_document(self.db, self.connector, id)?;
        self.changed = true;
        Ok(())
    }

    /// Mark a stored turn as looked at, with the session it was copied from
    /// when the transcript shows one.
    fn keep(&self, id: &str, inherited: Option<&super::Inherited>) -> Result<()> {
        let Some(row) = sql::document_digest_and_metadata(self.db, self.connector, id)? else {
            return Ok(());
        };
        let mut metadata: Value = serde_json::from_str(s(&row, "metadata")).unwrap_or_default();
        if !metadata.is_object() {
            metadata = json!({});
        }
        if !metadata["provider_metadata"].is_object() {
            metadata["provider_metadata"] = json!({});
        }
        metadata["provider_metadata"]["turn_ids"] = json!(KEPT);
        if let Some(inherited) = inherited {
            metadata["provider_metadata"]["inherited_from"] = json!(inherited.session);
            if !inherited.whole {
                metadata["provider_metadata"]["inherited_part"] = json!(true);
            }
        }
        sql::set_document_metadata(self.db, self.connector, id, &metadata.to_string())?;
        Ok(())
    }

    /// Write the renamed values and drop what was computed over the sources
    /// as they were.
    fn finish(self) -> Result<()> {
        let written: Vec<(&str, &str, i64, String)> = self
            .citations
            .iter()
            .flatten()
            .filter(|c| c.changed)
            .map(|citation| {
                let text = match &citation.value {
                    Value::String(text) => text.clone(),
                    value => value.to_string(),
                };
                (citation.table, citation.column, citation.rowid, text)
            })
            .collect();
        sql::write_citations(self.db, &written)?;
        if self.changed {
            self.db.forget_model_cache(self.repository)?;
            crate::store::invalidate(self.db, self.repository)?;
        }
        Ok(())
    }
}

impl Store {
    /// The sessions of `client` in the project that hold turns stored by
    /// number which no transcript was read for yet, once: the first caller
    /// takes the work, and it is offered again a day later unless
    /// [`Store::turn_upgrade_done`] was called.
    pub(crate) fn take_turn_upgrade(
        &self,
        workspace: &str,
        token: &str,
        repository: &str,
        client: Client,
    ) -> Result<BTreeSet<String>> {
        let state = |config: &Value| config["turn_upgrade"][client.as_str()].clone();
        let read = |db: &Connection, p: &crate::store::Principal| -> Result<Option<Value>> {
            let repository = crate::store::repo(db, p, repository)?;
            let Some(connector) = super::find_connector(db, s(&repository, "id"))? else {
                return Ok(None);
            };
            let Some(mut row) =
                graphicle_store_sql::connectors::connector_state(db, &connector.id)?
            else {
                return Ok(None);
            };
            crate::store::decode(&mut row, "config")?;
            row["id"] = json!(connector.id);
            Ok(Some(row).filter(|row| {
                let since = state(&row["config"]);
                since != "done"
                    && since
                        .as_str()
                        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                        .is_none_or(|t| {
                            chrono::Utc::now().signed_duration_since(t) > chrono::TimeDelta::days(1)
                        })
            }))
        };
        // Most calls end here, without the write lock.
        if self
            .authorized_read(workspace, token, "collect", |db, p| read(db, p))?
            .is_none()
        {
            return Ok(BTreeSet::new());
        }
        self.authorized(workspace, token, "collect", |db, p| {
            let Some(mut row) = read(db, p)? else {
                return Ok(BTreeSet::new());
            };
            let connector = s(&row, "id").to_string();
            let mut sessions = BTreeSet::new();
            for (id, _) in db.documents_under(&connector, &format!("{}:", client.as_str()))? {
                if let Some((_, session, turn)) = turn_of(&id)
                    && is_number(turn)
                {
                    sessions.insert(session.to_string());
                }
            }
            row["config"]["turn_upgrade"][client.as_str()] = match sessions.is_empty() {
                true => json!("done"),
                false => json!(crate::now()),
            };
            graphicle_store_sql::connectors::set_config(
                db,
                &connector,
                &row["config"].to_string(),
            )?;
            Ok(sessions)
        })
    }

    /// Every transcript there is was read for the sessions
    /// [`Store::take_turn_upgrade`] gave.
    pub(crate) fn turn_upgrade_done(
        &self,
        workspace: &str,
        token: &str,
        repository: &str,
        client: Client,
    ) -> Result<()> {
        self.authorized(workspace, token, "collect", |db, p| {
            let repository = crate::store::repo(db, p, repository)?;
            if let Some(connector) = super::find_connector(db, s(&repository, "id"))?
                && let Some(mut row) =
                    graphicle_store_sql::connectors::connector_state(db, &connector.id)?
            {
                crate::store::decode(&mut row, "config")?;
                row["config"]["turn_upgrade"][client.as_str()] = json!("done");
                graphicle_store_sql::connectors::set_config(
                    db,
                    &connector.id,
                    &row["config"].to_string(),
                )?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_never_found_inside_a_longer_one() {
        let id = "connector:c:codex:s:1000";
        assert_eq!(mentions("connector:c:codex:s:10000", id).count(), 0);
        assert_eq!(
            mentions("connector:c:codex:s:1000:42, connector:c:codex:s:1000", id).count(),
            2
        );
    }

    #[test]
    fn names_inside_nested_json_are_renamed_and_current_digests_follow() {
        let inner = json!({"native_sources":{"a:0001":"old","a:0002":"past"},
            "evidence":[{"id":"a:0001","quote":"q"}]})
        .to_string();
        let mut value = json!({"data":inner,"list":["a:0001","b"]});
        let mut found = Vec::new();
        assert!(quotes(&value, "a:0001", &mut found));
        assert_eq!(found, ["q"]);
        let (one, two) = (
            Named {
                id: "a:0001",
                sha: "old",
            },
            Named {
                id: "a:rx",
                sha: "new",
            },
        );
        assert!(rename(&mut value, one, Some(two)));
        let data: Value = serde_json::from_str(s(&value, "data")).unwrap();
        assert_eq!(
            data["native_sources"],
            json!({"a:0002":"past","a:rx":"new"})
        );
        assert_eq!(data["evidence"][0]["id"], "a:rx");
        assert_eq!(value["list"], json!(["a:rx", "b"]));
        // Merged with a digest that is no longer current: it stays stale.
        let from = Named {
            id: "a:0002",
            sha: "x",
        };
        assert!(rename(&mut value, from, Some(two)));
        let data: Value = serde_json::from_str(s(&value, "data")).unwrap();
        assert_eq!(data["native_sources"], json!({"a:rx":"past"}));
        let mut list = json!(["a:1", "b"]);
        assert!(rename(&mut list, Named { id: "a:1", sha: "" }, None));
        assert_eq!(list, json!(["b"]));
    }

    #[test]
    fn keys_and_numbers_are_told_apart() {
        use super::super::is_key;
        assert!(is_key("r0123456789abcdef0123") && !is_key("0001") && !is_key("r012"));
        assert!(is_number("0001") && !is_number("") && !is_number("r1"));
    }
}
