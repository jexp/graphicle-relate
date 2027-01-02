//! OpenCode's sessions, from its database
//! (`~/.local/share/opencode/opencode.db`, SQLite, opened read-only).
//!
//! OpenCode 1 keeps a message's role in `message` and its text and tool calls
//! in `part`; OpenCode 2 keeps the text of a user's message in
//! `session_message`, and an assistant's content there or in `session_part`.
//! An upgraded database holds both, with the same message ids. Sessions with
//! a parent are sub-agents'. A forked OpenCode 2 session holds copies of its
//! parent's messages under new ids with their times. The layout follows
//! claude-mem's `src/services/prompt-import/readers.ts` (Apache-2.0).
use super::{Client, Prompt, Session, Turns, protocol_payload, valid_session_id};
use super::{block_text, without_reminders};
use crate::store::s;
use crate::{Error, Result};
use graphicle_store_sql::opencode::Database;
use serde_json::Value;
use std::path::Path;

/// The people's sessions of a database, the latest changed first.
pub fn sessions(path: &Path, since: Option<i64>, limit: usize) -> Result<Vec<String>> {
    let changed = Database::open(path)?.changed_sessions()?;
    let mut found: Vec<(i64, String)> = changed
        .into_iter()
        .filter(|(id, at)| valid_session_id(id) && since.is_none_or(|since| *at >= since))
        .map(|(id, at)| (at, id))
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    found.truncate(limit);
    Ok(found.into_iter().map(|(_, id)| id).collect())
}

/// Read one session.
pub fn read(path: &Path, session_id: &str) -> Result<Session> {
    if !valid_session_id(session_id) {
        return Err(Error::bad("Invalid session id"));
    }
    let layout = Database::open(path)?;
    let mut session = Session {
        session_id: session_id.to_string(),
        ..Session::default()
    };
    if let Some(folder) = layout.folders(session_id)?.pop() {
        session.cwd = Some(folder);
    }
    let fork = layout.fork(session_id)?;
    let mut turns = Turns::new(Client::OpenCode);
    for (line, message) in layout.messages(session_id)?.iter().enumerate() {
        let origin = fork
            .as_ref()
            .filter(|(parent, at)| message.created < *at && valid_session_id(parent))
            .map(|(parent, _)| parent.clone());
        match message.role.as_str() {
            "user" => {
                let text = match message.data["text"].as_str() {
                    Some(text) => text.to_string(),
                    None => message
                        .parts
                        .iter()
                        .filter(|part| {
                            part["type"] == "text"
                                && part["synthetic"] != true
                                && part["ignored"] != true
                        })
                        .map(|part| s(part, "text"))
                        .collect::<Vec<_>>()
                        .join("\n"),
                };
                let shown = without_reminders(&text);
                if shown.trim().is_empty() || protocol_payload(&shown) {
                    continue;
                }
                let key = match origin.is_some() {
                    true => layout.typed_as(session_id, message)?,
                    false => message.id.clone(),
                };
                turns.prompt(Prompt {
                    line,
                    started_at: chrono::DateTime::from_timestamp_millis(message.created)
                        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
                    key: Some(&key),
                    raw: &text,
                    text: &text,
                    origin,
                    command: false,
                    queued: false,
                });
            }
            // The summary after a compaction is the client's.
            "assistant" if message.data["summary"] != true => {
                turns.row(line, origin.is_some());
                for part in &message.parts {
                    match part["type"].as_str() {
                        Some("text") => turns.answer(s(part, "text")),
                        Some("tool") => tool(&mut turns, part),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    turns.finish(&mut session);
    Ok(session)
}

/// A tool call with, once it ended, its reply.
fn tool(turns: &mut Turns, part: &Value) {
    let id = part["callID"]
        .as_str()
        .or(part["id"].as_str())
        .unwrap_or("");
    let name = part["tool"].as_str().or(part["name"].as_str());
    let state = &part["state"];
    turns.call(id, "", name.unwrap_or("tool"), &state["input"]);
    let (marker, reply) = match state["status"].as_str() {
        Some("completed") => {
            let output = ["output", "content"]
                .iter()
                .map(|key| &state[*key])
                .find(|value| !value.is_null());
            ("", output)
        }
        Some("error") => (" (error)", Some(&state["error"])),
        _ => return,
    };
    let exit = state["metadata"]["exit"].as_i64();
    turns.result(id, marker, &block_text(reply.unwrap_or(&Value::Null)), exit);
}
