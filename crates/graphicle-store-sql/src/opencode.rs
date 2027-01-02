//! OpenCode's own database (`~/.local/share/opencode/opencode.db`, SQLite,
//! opened read-only): the session, message and part tables of its two layouts.

use graphicle_store::{StoreError, StoreResult};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, ToSql};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_FORKS: usize = 64;

fn failed(error: rusqlite::Error) -> StoreError {
    StoreError::Invalid(format!("OpenCode's database cannot be read: {error}"))
}

pub struct Database {
    db: Connection,
    first: bool,
    second: bool,
    parts: bool,
    forks: bool,
}

pub struct Message {
    pub id: String,
    pub role: String,
    pub created: i64,
    pub data: Value,
    pub parts: Vec<Value>,
}

fn json(row: &Row<'_>, at: usize) -> rusqlite::Result<Value> {
    let text: Option<String> = row.get(at)?;
    Ok(text
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default())
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

impl Database {
    pub fn open(path: &Path) -> StoreResult<Self> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(failed)?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(failed)?;
        let mut layout = Self {
            db,
            first: false,
            second: false,
            parts: false,
            forks: false,
        };
        let columns = |table: &str| {
            layout.all("SELECT name FROM pragma_table_info(?)", &[&table], |row| {
                row.get::<_, String>(0)
            })
        };
        let has = |table: &str| Ok::<_, StoreError>(!columns(table)?.is_empty());
        let first = has("session")? && has("message")? && has("part")?;
        let second = has("session_v2")? && has("session_message")?;
        let parts = has("session_part")?;
        let forks = columns("session_v2")?
            .iter()
            .any(|c| c == "fork_session_id");
        if !first && !second {
            return Err(StoreError::Invalid("Not an OpenCode database".into()));
        }
        (layout.first, layout.second, layout.parts, layout.forks) = (first, second, parts, forks);
        Ok(layout)
    }

    fn all<T>(
        &self,
        sql: &str,
        values: &[&dyn ToSql],
        read: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> StoreResult<Vec<T>> {
        let mut statement = self.db.prepare(sql).map_err(failed)?;
        let found = statement.query_map(values, read).map_err(failed)?;
        found.collect::<rusqlite::Result<_>>().map_err(failed)
    }

    fn tables(&self) -> impl Iterator<Item = &'static str> {
        [(self.first, "session"), (self.second, "session_v2")]
            .into_iter()
            .filter_map(|(has, table)| has.then_some(table))
    }

    /// Top-level sessions with when each last changed, over both layouts.
    pub fn changed_sessions(&self) -> StoreResult<BTreeMap<String, i64>> {
        let mut changed: BTreeMap<String, i64> = BTreeMap::new();
        for table in self.tables() {
            let updated = self
                .all(
                    "SELECT name FROM pragma_table_info(?) WHERE name='time_updated'",
                    &[&table],
                    |row| row.get::<_, String>(0),
                )?
                .pop()
                .unwrap_or_else(|| "time_created".into());
            for (id, at) in self.all(
                &format!("SELECT id,{updated} FROM {table} WHERE parent_id IS NULL"),
                &[],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )? {
                let known = changed.entry(id).or_insert(at);
                *known = at.max(*known);
            }
        }
        Ok(changed)
    }

    /// The non-empty working folders recorded for a session, older table first.
    pub fn folders(&self, session: &str) -> StoreResult<Vec<String>> {
        let mut found = Vec::new();
        for table in self.tables() {
            let folder: Option<Option<String>> = self
                .db
                .query_row(
                    &format!("SELECT directory FROM {table} WHERE id=?"),
                    [session],
                    |row| row.get(0),
                )
                .optional()
                .map_err(failed)?;
            found.extend(folder.flatten().filter(|folder| !folder.is_empty()));
        }
        Ok(found)
    }

    /// The session `session` was forked from, and when.
    pub fn fork(&self, session: &str) -> StoreResult<Option<(String, i64)>> {
        if !self.forks {
            return Ok(None);
        }
        Ok(self
            .db
            .query_row(
                "SELECT fork_session_id,time_created FROM session_v2 WHERE id=?",
                [session],
                |row| Ok((row.get::<_, Option<String>>(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(failed)?
            .and_then(|(from, at)| from.map(|from| (from, at))))
    }

    /// The id a copied message had where it was typed, through any chain of forks.
    pub fn typed_as(&self, session: &str, message: &Message) -> StoreResult<String> {
        let (mut session, mut id) = (session.to_string(), message.id.clone());
        for _ in 0..MAX_FORKS {
            let Some((parent, _)) = self
                .fork(&session)?
                .filter(|(_, forked)| message.created < *forked)
            else {
                break;
            };
            let same = self
                .all(
                    "SELECT id,data FROM session_message WHERE session_id=? AND time_created=? AND type='user' ORDER BY id",
                    &[&parent, &message.created],
                    |row| Ok((row.get::<_, String>(0)?, json(row, 1)?)),
                )?
                .into_iter()
                .find(|(_, data)| data["text"] == message.data["text"]);
            let Some((parents, _)) = same else {
                break;
            };
            (session, id) = (parent, parents);
        }
        Ok(id)
    }

    pub fn messages(&self, session: &str) -> StoreResult<Vec<Message>> {
        let mut messages = Vec::new();
        let mut current: BTreeSet<String> = BTreeSet::new();
        if self.second {
            messages = self.all(
                "SELECT id,type,time_created,data FROM session_message WHERE session_id=?",
                &[&session],
                |row| {
                    Ok(Message {
                        id: row.get(0)?,
                        role: row.get(1)?,
                        created: row.get(2)?,
                        data: json(row, 3)?,
                        parts: Vec::new(),
                    })
                },
            )?;
            let mut split: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            if self.parts {
                for (message, data) in self.all(
                    "SELECT p.message_id,p.data FROM session_part p JOIN session_message m ON m.id=p.message_id WHERE m.session_id=? ORDER BY p.message_id,p.ordinal",
                    &[&session],
                    |row| Ok((row.get::<_, String>(0)?, json(row, 1)?)),
                )? {
                    split.entry(message).or_default().push(data);
                }
            }
            for message in &mut messages {
                message.parts = split.remove(&message.id).unwrap_or_default();
                if let Some(inline) = message.data["content"].as_array() {
                    message.parts.extend(inline.iter().cloned());
                }
                current.insert(message.id.clone());
            }
        }
        if self.first {
            let mut parts: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            for (message, data) in self.all(
                "SELECT message_id,data FROM part WHERE session_id=? ORDER BY message_id,id",
                &[&session],
                |row| Ok((row.get::<_, String>(0)?, json(row, 1)?)),
            )? {
                parts.entry(message).or_default().push(data);
            }
            for (id, created, data) in self.all(
                "SELECT id,time_created,data FROM message WHERE session_id=?",
                &[&session],
                |row| Ok((row.get::<_, String>(0)?, row.get(1)?, json(row, 2)?)),
            )? {
                if !current.contains(&id) {
                    messages.push(Message {
                        role: text(&data, "role").to_string(),
                        parts: parts.remove(&id).unwrap_or_default(),
                        id,
                        created,
                        data,
                    });
                }
            }
        }
        messages.sort_by(|a, b| a.created.cmp(&b.created).then(a.id.cmp(&b.id)));
        Ok(messages)
    }
}
