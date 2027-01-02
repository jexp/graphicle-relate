//! Grounded interpretation drafts and explicitly reviewed temporal revisions.
use crate::db::Connection;
use crate::{Error, Result, digest, native, now, string};
use crate::{
    memory,
    store::{Principal, Store, decode, repo, s},
};
use graphicle_store::claims::{Approval, ClaimDraft, ClaimEntities, ClaimRow, ClaimStore, Entity};
use graphicle_store::memory::MemoryRecords;
use graphicle_store_sql::{claims::SqlClaims, memory::SqlMemory};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn claim_value(row: ClaimRow) -> Value {
    json!({"id":row.id,"repository_id":row.repository_id,"memory_id":row.memory_id,"state":row.state,
        "data":row.data,"source_state":row.source_state,"created_at":row.created_at,"updated_at":row.updated_at})
}

pub fn current(db: &Connection, repository: &Value, p: &Principal) -> Result<Vec<Value>> {
    let memories = memory::list(db, repository, p, true)?;
    let allowed: BTreeMap<&str, &Value> = memories
        .iter()
        .filter(|m| m["state"] == "reviewed" && m["stale"] != true)
        .map(|m| (s(m, "id"), m))
        .collect();
    let mut output = Vec::new();
    for row in SqlClaims(db).active(s(repository, "id"), p.memory_scope().bind())? {
        let mut row = claim_value(row);
        if let Some(memory) = allowed.get(s(&row, "memory_id")) {
            decode(&mut row, "data")?;
            row["memory_revision"] = memory["revision"].clone();
            output.push(row);
        }
    }
    Ok(output)
}
pub fn propose(
    db: &Connection,
    repository: &Value,
    p: &Principal,
    claims: &Value,
    sources: &[Value],
    targets: &[Value],
    provider: &Value,
) -> Result<Value> {
    let identifier = s(repository, "id");
    let checked = native(
        "interpretation.validate",
        json!({"scope":identifier,"claims":claims,"sources":sources,"target_ids":targets.iter().map(|t|t["id"].clone()).collect::<Vec<_>>()}),
    )?;
    let docs = memory::documents(db, repository, p)?;
    // Stamp the view of the sources the claims were read from, not of every
    // document: a claim then carries no trace of unrelated sources, which
    // forgetting one of them requires.
    let read: Vec<Value> = docs
        .iter()
        .filter(|d| sources.iter().any(|x| x["id"] == d["id"]))
        .cloned()
        .collect();
    let source_state = memory::state(&read);
    let claims_checked = checked["claims"].as_array().unwrap();
    let namespace = p.memory_scope().bind();
    let claim_ids: Vec<String> = claims_checked
        .iter()
        .map(|claim| {
            namespace
                .map(|namespace| {
                    digest(
                        &json!({"namespace":namespace,"repository":identifier,"claim":claim["id"]}),
                    )
                })
                .unwrap_or_else(|| s(claim, "id").to_string())
        })
        .collect();
    let prior: BTreeMap<String, (Option<String>, String)> = SqlClaims(db)
        .existing(identifier, namespace, &claim_ids)?
        .into_iter()
        .map(|c| (c.id, (c.memory_id, c.state)))
        .collect();
    let mut output = Vec::new();
    let mut items = Vec::new();
    let mut pending = Vec::new();
    for (claim, claim_id) in claims_checked.iter().zip(&claim_ids) {
        if let Some((memory_id, state)) = prior.get(claim_id) {
            output.push(
                json!({"claim_id":claim_id,"memory_id":memory_id,"state":state,"replayed":true}),
            );
            continue;
        }
        let mut data =
            memory::dependencies(db, identifier, claim["evidence"].as_array().unwrap(), &docs)?;
        for source in sources {
            if let Some(doc) = docs
                .iter()
                .find(|d| d["id"] == source["id"] && d["source_kind"] == "connector_source")
            {
                data["native_sources"][s(doc, "id")] = doc["sha256"].clone();
            }
        }
        data["claim"] = claim.clone();
        data["provider"] = provider.clone();
        data["notes"] = json!({});
        data["authority"] = json!("unreviewed_model_interpretation");
        if let Some(target) = claim["target_id"].as_str() {
            let target = targets
                .iter()
                .find(|t| s(t, "id") == target)
                .ok_or_else(|| Error::bad("Revision target disappeared"))?;
            data["target_revision"] = json!({"claim_id":target["id"],"memory_id":target["memory_id"],"revision":target["memory_revision"]});
            data["notes"][s(target, "memory_id")] = target["memory_revision"].clone();
            // Said on the draft, so that the reviewer reads it before the
            // approval below refuses it.
            if claim["action"] == "SUPERSEDE"
                && let Err(error) = superseded_end(&target["data"], claim)
            {
                data["warnings"] = json!([error.message]);
            }
        }
        let title = format!("{} · {}", s(claim, "subject"), s(claim, "relation"));
        let mut body = format!(
            "{}\n\nAttribution: {}. Kind: {}.",
            s(claim, "statement"),
            s(claim, "speaker"),
            s(claim, "modality")
        );
        for condition in claim["conditions"].as_array().unwrap() {
            body.push_str(&format!("\nCondition: {}", condition.as_str().unwrap()));
        }
        if !claim["valid_at"].is_null() {
            body.push_str(&format!("\nValid from: {}", s(claim, "valid_at")));
        }
        if !claim["invalid_at"].is_null() {
            body.push_str(&format!("\nValid until: {}", s(claim, "invalid_at")));
        }
        let title = graphicle_memory::text::prefix(&title, 120, 500);
        items.push((title, body, data.clone()));
        let mut persisted = claim.clone();
        persisted["knowledge_at"] = json!(now());
        persisted["target_revision"] = data["target_revision"].clone();
        pending.push((output.len(), claim, claim_id.clone(), persisted));
        output.push(Value::Null);
    }
    let drafts = memory::save_drafts_scoped(db, identifier, p.memory_scope(), &items)?;
    let stamp = now();
    let mut rows = Vec::new();
    for ((at, claim, claim_id, persisted), draft) in pending.into_iter().zip(&drafts) {
        rows.push(ClaimDraft {
            id: claim_id.clone(),
            memory_id: s(draft, "id").to_string(),
            data: persisted.to_string(),
            source_state: source_state.clone(),
            stamp: stamp.clone(),
        });
        output[at] = json!({"claim_id":claim_id,"memory_id":draft["id"],"revision":draft["revision"],"state":"draft","action":claim["action"]});
    }
    SqlClaims(db).insert_drafts(identifier, namespace, &rows)?;
    Ok(
        json!({"drafts":output,"quotes_validated":true,"semantic_entailment_verified":false,"approval_required":true}),
    )
}
/// The end a claim's validity gets when `new` supersedes it, or `None` when
/// it keeps the one it has: `new` gives no start, or the claim had already
/// ended by then. A start at or before the claim's own would end the claim
/// before it began and leave the older statement as the current one, so it is
/// refused, as `structured_memory::replacement` refuses it for notes.
fn superseded_end(old: &Value, new: &Value) -> Result<Option<Value>> {
    let instant = |value: &Value| {
        value
            .as_str()
            .map(graphicle_memory::temporal::instant)
            .transpose()
            .map_err(Error::bad)
    };
    let Some(at) = instant(&new["valid_at"])? else {
        return Ok(None);
    };
    if instant(&old["valid_at"])?.is_some_and(|start| start >= at) {
        return Err(Error::conflict(format!(
            "This claim is valid from {}, not after the claim it supersedes (valid from {}). Reject it, or propose it with CORRECT if the earlier claim was wrong",
            s(new, "valid_at"),
            s(old, "valid_at")
        )));
    }
    if instant(&old["invalid_at"])?.is_some_and(|end| end <= at) {
        return Ok(None);
    }
    Ok(Some(new["valid_at"].clone()))
}

/// Superseded claims whose stored end is not the one the rule above gives:
/// earlier builds copied the new claim's start without comparing dates. The
/// approval event still holds the end the claim was approved with. They are
/// reported with both ends and never changed here: whether the interval, the
/// newer claim or both are wrong is a reviewer's decision.
fn interval_problems(
    db: &Connection,
    repository: &str,
    scope: &crate::memory_scope::MemoryScope,
    memories: &[Value],
) -> Result<Vec<Value>> {
    let mut found = Vec::new();
    for mut row in graphicle_store_sql::claims::retired_with_approval(db, repository, scope.bind())?
    {
        let Some(memory) = memories.iter().find(|m| m["id"] == row["memory_id"]) else {
            continue;
        };
        decode(&mut row, "data")?;
        decode(&mut row, "approved")?;
        let (data, approved) = (&row["data"], &row["approved"]);
        if data["retirement_action"] != "SUPERSEDE" || data["invalid_at"] == approved["invalid_at"]
        {
            continue;
        }
        let instant = |value: &Value| {
            value
                .as_str()
                .and_then(|v| graphicle_memory::temporal::instant(v).ok())
        };
        let end = instant(&data["invalid_at"]);
        let problem = if end
            .zip(instant(&data["valid_at"]))
            .is_some_and(|(end, start)| end <= start)
        {
            "ends_before_it_starts"
        } else if end
            .zip(instant(&approved["invalid_at"]))
            .is_some_and(|(end, before)| end > before)
        {
            "end_moved_later"
        } else {
            continue;
        };
        found.push(
            json!({"claim_id":row["id"],"memory_id":row["memory_id"],"problem":problem,
            "valid_at":data["valid_at"],"invalid_at":data["invalid_at"],
            "approved_invalid_at":approved["invalid_at"],
            "superseded_by":memory["data"]["retirement"]["by_claim"]}),
        );
    }
    Ok(found)
}

pub fn apply_memory_review(
    db: &Connection,
    repository: &str,
    scope: &crate::memory_scope::MemoryScope,
    draft_id: &str,
    result_id: &str,
    decision: &str,
) -> Result<()> {
    let namespace = scope.bind();
    let claims = SqlClaims(db);
    let Some(claim) = claims.by_memory(repository, namespace, draft_id)? else {
        return Ok(());
    };
    let mut data: Value = serde_json::from_str(&claim.data)?;
    if decision != "approve" {
        claims.reject(&claim.id, &now())?;
        return Ok(());
    }
    let action = s(&data, "action").to_string();
    let stamp = now();
    if let Some(target) = data["target_id"].as_str() {
        let old = claims
            .active_by_id(repository, namespace, target)?
            .ok_or_else(|| Error::conflict("Claim target is no longer current"))?;
        let mut old_data: Value = serde_json::from_str(&old.data)?;
        let old_memory = old.memory_id.clone().unwrap_or_default();
        let memories = SqlMemory(db);
        let mut memory = memory::record_value(
            memories
                .record(repository, namespace, &old_memory)?
                .ok_or_else(|| Error::conflict("Target memory disappeared"))?,
        );
        decode(&mut memory, "data")?;
        if memory["revision"] != data["target_revision"]["revision"] {
            return Err(Error::conflict("Target revision changed before approval"));
        }
        if ["SUPERSEDE", "CORRECT", "RETRACT"].contains(&action.as_str()) {
            let mut retired = memory["data"].clone();
            retired["retirement"] = json!({"action":action,"by_claim":claim.id,"knowledge_at":stamp,"valid_at":data["valid_at"]});
            memory::save_scoped(
                db,
                repository,
                scope,
                Some(s(&memory, "id")),
                memory["revision"].as_i64(),
                s(&memory, "kind"),
                s(&memory, "title"),
                s(&memory, "body"),
                "retired",
                &retired,
            )?;
            old_data["retired_at"] = json!(stamp);
            old_data["retirement_action"] = json!(action);
            if action == "SUPERSEDE"
                && let Some(end) = superseded_end(&old_data, &data)?
            {
                old_data["invalid_at"] = end;
            }
            claims.retire(
                repository,
                namespace,
                &old.id,
                &old_data.to_string(),
                &stamp,
            )?;
        }
        if let Some(result) = memories.record(repository, namespace, result_id)? {
            let mut result = memory::record_value(result);
            decode(&mut result, "data")?;
            if let Some(notes) = result["data"]["notes"].as_object_mut() {
                notes.remove(&old_memory);
            }
            result["data"]["historical_target"] = data["target_revision"].clone();
            memories.rewrite_data(
                repository,
                namespace,
                result_id,
                &result["data"].to_string(),
            )?;
        }
    }
    data["approved_at"] = json!(stamp);
    let state = if ["KEEP", "CONFIRM", "RETRACT"].contains(&action.as_str()) {
        "event"
    } else {
        "active"
    };
    let entities = if state == "active" {
        let provenance = data["evidence"]
            .as_array()
            .unwrap()
            .first()
            .map(|v| v["id"].clone());
        let entity = |facet: &str| {
            let name = s(&data, facet);
            let identity = if namespace.is_some() {
                json!({"repository":repository,"memory_namespace":namespace,"name":name,"speaker":data["speaker"],"source":provenance})
            } else {
                json!({"repository":repository,"name":name,"speaker":data["speaker"],"source":provenance})
            };
            Entity {
                id: digest(&identity),
                name: name.to_string(),
                kind: "source_scoped".into(),
                data: json!({"speaker":data["speaker"],"source":provenance}).to_string(),
            }
        };
        Some(ClaimEntities {
            subject: entity("subject"),
            object: entity("object"),
        })
    } else {
        None
    };
    claims.approve(
        repository,
        namespace,
        &Approval {
            claim_id: claim.id.clone(),
            memory_id: result_id.to_string(),
            state: state.into(),
            action,
            data: data.to_string(),
            stamp,
            entities,
        },
    )?;
    Ok(())
}
pub fn prepare(db: &Connection, repository: &Value, p: &Principal, args: &Value) -> Result<Value> {
    let docs = memory::documents(db, repository, p)?;
    let limit = crate::integer(args, "limit", 4, 12)?.max(1);
    // Any byte of a document: an indexed file or a converted or connector
    // document (earlier builds: 512 KiB).
    let limits = crate::limits::current();
    let start = crate::integer(
        args,
        "start_byte",
        0,
        limits.file_bytes.max(limits.document_text_bytes),
    )?;
    let mut sources = Vec::new();
    for doc in docs
        .iter()
        .filter(|d| args["source_id"].as_str().is_none_or(|id| s(d, "id") == id))
        .take(limit)
    {
        let read = memory::read_source(doc, &json!({"start_byte":start,"line_count":100}))?;
        let text = graphicle_memory::text::prefix(s(&read, "quote"), 1500, 8000);
        sources.push(json!({"id":doc["id"],"text":text,"sha256":doc["sha256"],"recorded_at":doc["recorded_at"],"scope":repository["id"],"start_byte":read["byte_start"],"next_byte":read["byte_start"].as_u64().unwrap_or(0)+text.len() as u64}));
    }
    if sources.is_empty() {
        return Err(Error::bad("No authorized sources to interpret"));
    }
    let targets = crate::claim_targets::offered(current(db, repository, p)?, &sources);
    let context = json!({"sources":sources,"source_state":memory::state(&docs),"targets":targets,"scope":repository["id"]});
    let mut contract = native("interpretation.contract", json!({}))?;
    contract["instructions"] = json!(crate::prompt_rules::claims(
        args,
        s(&contract, "instructions")
    )?);
    Ok(json!({"context":context,"sha256":digest(&context),"contract":contract,"model_calls":0}))
}
impl Store {
    pub fn interpretation(
        &self,
        workspace: &str,
        token: &str,
        args: &Value,
        propose_draft: bool,
    ) -> Result<Value> {
        if !propose_draft {
            return self.read_as(
                &crate::store::read_scope(workspace, token, "read"),
                |db, p| {
                    let repository = repo(db, p, string(args, "repository_id", 100)?)?;
                    prepare(db, &repository, p, args)
                },
            );
        }
        self.authorized(workspace, token, "propose", |db, p| {
            let repository = repo(db, p, string(args, "repository_id", 100)?)?;
            let prepared = prepare(db, &repository, p, args)?;
            if args["context_sha256"] != prepared["sha256"] {
                return Err(Error::conflict(
                    "Interpretation context changed; prepare it again",
                ));
            }
            propose(
                db,
                &repository,
                p,
                &args["claims"],
                prepared["context"]["sources"].as_array().unwrap(),
                prepared["context"]["targets"].as_array().unwrap(),
                &json!({"kind":"caller_supplied","model_calls":0}),
            )
        })
    }

    pub fn claim_history(&self, workspace: &str, token: &str, args: &Value) -> Result<Value> {
        self.read_as(&crate::store::read_scope(workspace, token, "read"), |db, p| {
            let repository = repo(db, p, string(args, "repository_id", 100)?)?;
            let memories = memory::list(db, &repository, p, true)?;
            let mut claims = Vec::new();
            let as_of = args["as_of"]
                .as_str()
                .map(graphicle_memory::temporal::instant)
                .transpose()
                .map_err(Error::bad)?;
            let known_at = args["known_at"]
                .as_str()
                .map(graphicle_memory::temporal::instant)
                .transpose()
                .map_err(Error::bad)?;
            let store = SqlClaims(db);
            let namespace = p.memory_scope().bind();
            let mut events: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            if known_at.is_some() {
                for event in store.events(s(&repository, "id"), namespace)? {
                    events.entry(event.claim_id.clone()).or_default().push(
                        json!({"action":event.action,"data":event.data,"created_at":event.created_at}),
                    );
                }
            }
            for row in store.all(s(&repository, "id"), namespace)? {
                let mut row = claim_value(row);
                if !memories.iter().any(|m| m["id"] == row["memory_id"]) {
                    continue;
                }
                decode(&mut row, "data")?;
                // Reconstruct the knowledge view from immutable events. The
                // current row may contain an invalidation learned much later.
                if let Some(at) = known_at {
                    let mut selected=None;
                    for mut event in events.remove(s(&row, "id")).unwrap_or_default() {
                        if graphicle_memory::temporal::instant(s(&event,"created_at")).map_err(Error::bad)?<=at {
                            decode(&mut event,"data")?;selected=Some(event);
                        }
                    }
                    let Some(event)=selected else {continue;};
                    row["data"]=event["data"].clone();
                    row["state"]=json!(if event["action"]=="RETIRE" {"retired"} else if ["KEEP","CONFIRM","RETRACT"].contains(&s(&event,"action")) {"event"} else {"active"});
                    row["updated_at"]=event["created_at"].clone();
                }
                let data=&row["data"];
                if (known_at.is_some() || as_of.is_some()) && data["approved_at"].is_null() {continue;}
                if (known_at.is_some() || as_of.is_some()) && row["state"]=="retired" && data["retirement_action"]!="SUPERSEDE" {continue;}
                if let Some(at)=as_of {
                    let lower=data["valid_at"].as_str().map(graphicle_memory::temporal::instant).transpose().map_err(Error::bad)?;
                    let upper=data["invalid_at"].as_str().map(graphicle_memory::temporal::instant).transpose().map_err(Error::bad)?;
                    if lower.is_some_and(|t|t>at) || upper.is_some_and(|t|t<=at) {continue;}
                }
                claims.push(row);
            }
            let mut reply = json!({"claims":claims,"unknown_dates_are_not_inferred":true});
            let problems =
                interval_problems(db, s(&repository, "id"), p.memory_scope(), &memories)?;
            if !problems.is_empty() {
                reply["interval_problems"] = json!(problems);
            }
            Ok(reply)
        })
    }
}
