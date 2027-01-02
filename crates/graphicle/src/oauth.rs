//! Authorization-code connections with one-use state, PKCE and encrypted tokens.
use crate::{
    Error, Result, digest, id, model, now,
    store::{Store, read_scope},
    string,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use graphicle_store::secrets::{
    Authority, NewAccount, OAuthAccount, OAuthStore, PendingConnection, RotatedTokens, SecretStore,
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub client_id: String,
    pub client_secret_ref: Option<String>,
    pub authorization_url: String,
    pub token_url: String,
    pub identity_url: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub pkce: bool,
}
fn account_summary(account: &OAuthAccount) -> Value {
    json!({"id":account.id,"provider":account.provider,"external_id":account.external_id,"email":account.email,"display_name":account.display_name,"expires_at":account.expires_at,"scopes":account.scopes,"state":account.state})
}
fn expiring(account: &OAuthAccount) -> bool {
    account
        .expires_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .is_some_and(|at| at < chrono::Utc::now() + chrono::Duration::seconds(60))
}
const OAUTH_CONFIG_PREFIX: &str = "oauth-config:";

fn providers(store: &Store, workspace: &str) -> Result<BTreeMap<String, Provider>> {
    let mut map = BTreeMap::new();
    let path = store.directory.join(format!("oauth-{workspace}.json"));
    if path.exists() {
        if path.is_symlink() {
            return Err(Error::bad("OAuth configuration cannot be a symlink"));
        }
        let bytes = std::fs::read(&path)?;
        if bytes.len() > 65536 {
            return Err(Error::bad("OAuth configuration exceeds limits"));
        }
        let legacy: BTreeMap<String, Provider> = serde_json::from_slice(&bytes)?;
        map.extend(legacy);
    }
    for (name, value) in store.list_named_secrets(workspace, OAUTH_CONFIG_PREFIX)? {
        if let Some(provider_name) = name.strip_prefix(OAUTH_CONFIG_PREFIX) {
            let config: Provider = serde_json::from_str(&value)?;
            map.insert(provider_name.to_string(), config);
        }
    }
    Ok(map)
}
/// The OAuth providers of the core's connectors; an installed extension's
/// sources may use others (`extension::Source::oauth_provider`).
const CORE_PROVIDERS: &[&str] = &["github", "slack", "notion", "gdrive", "atlassian"];
fn validate_with_hosted(name: &str, p: &Provider, hosted: bool) -> Result<()> {
    if !(CORE_PROVIDERS.contains(&name)
        || crate::extension::installed().oauth_source(name).is_some())
        || p.client_id.is_empty()
        || p.client_id.len() > 1000
        || p.scopes.len() > 30
    {
        return Err(Error::bad("Invalid OAuth provider"));
    }
    for value in [&p.authorization_url, &p.token_url, &p.identity_url] {
        model::checked_url_for(value, hosted)?;
    }
    if p.scopes
        .iter()
        .any(|v| v.is_empty() || v.len() > 200 || v.contains(['\r', '\n']))
    {
        return Err(Error::bad("Invalid OAuth scope"));
    }
    if !p.pkce && p.client_secret_ref.is_none() {
        return Err(Error::bad(
            "A confidential OAuth client secret is required when PKCE is unavailable",
        ));
    }
    Ok(())
}
pub fn configure(store: &Store, workspace: &str, capability: &str, args: &Value) -> Result<Value> {
    configure_with_hosted(store, workspace, capability, args, false)
}
pub fn configure_with_hosted(
    store: &Store,
    workspace: &str,
    capability: &str,
    args: &Value,
    hosted: bool,
) -> Result<Value> {
    store.read_as(&read_scope(workspace, capability, "admin"), |_, _| Ok(()))?;
    let name = string(args, "provider", 20)?;
    let config: Provider = serde_json::from_value(args["config"].clone())?;
    validate_with_hosted(name, &config, hosted)?;
    if let Some(reference) = &config.client_secret_ref {
        store.resolve_credential(workspace, reference)?;
    }
    let serialized = serde_json::to_string(&config)?;
    store.upsert_named_secret(
        &store.authority(capability, "admin")?,
        workspace,
        &format!("{OAUTH_CONFIG_PREFIX}{name}"),
        &serialized,
    )?;
    Ok(json!({"configured": name}))
}
pub fn status(store: &Store, workspace: &str, capability: &str) -> Result<Value> {
    let admin = store.read_as(&read_scope(workspace, capability, "read"), |_, p| {
        Ok(p.permits("admin"))
    })?;
    let accounts = if admin {
        store
            .vault()
            .accounts(workspace)?
            .iter()
            .map(account_summary)
            .collect()
    } else {
        vec![]
    };
    Ok(
        json!({"providers":providers(store,workspace)?.keys().collect::<Vec<_>>(),"accounts":accounts}),
    )
}
pub fn start(
    store: &Store,
    workspace: &str,
    capability: &str,
    name: &str,
    redirect: &str,
) -> Result<Value> {
    start_with_initiator(store, workspace, capability, name, redirect, None)
}
pub fn start_with_initiator(
    store: &Store,
    workspace: &str,
    capability: &str,
    name: &str,
    redirect: &str,
    initiator_hash: Option<&str>,
) -> Result<Value> {
    let principal = store.read_as(&read_scope(workspace, capability, "admin"), |_, p| {
        Ok(p.clone())
    })?;
    let all = providers(store, workspace)?;
    let config = all
        .get(name)
        .ok_or_else(|| Error::bad("Register this OAuth application in Connections first"))?;
    let hosted = model::is_hosted();
    validate_with_hosted(name, config, hosted)?;
    model::checked_url_for(redirect, hosted)?;
    let mut random = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    let verifier = URL_SAFE_NO_PAD.encode(random);
    OsRng.fill_bytes(&mut random);
    let state = URL_SAFE_NO_PAD.encode(random);
    let state_hash = digest(&json!(state));
    let mut binding = json!({
        "verifier": verifier,
        "configuration": digest(&serde_json::to_value(config)?)
    });
    if let Some(initiator) = initiator_hash {
        binding["initiator_hash"] = json!(initiator);
    }
    let secret = store.save_secret(
        workspace,
        &format!("oauth-verifier:{state_hash}"),
        &binding.to_string(),
    )?;
    let expires = (chrono::Utc::now() + chrono::Duration::minutes(10))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let request = PendingConnection {
        state_hash,
        workspace: workspace.to_string(),
        principal_hash: principal.hash.clone(),
        provider: name.to_string(),
        redirect_uri: redirect.to_string(),
        verifier_secret: secret.clone(),
        expires_at: expires.clone(),
    };
    let by = Authority {
        principal_hash: principal.hash.clone(),
        permission: "admin".into(),
    };
    let begun = store.vault().begin(&by, &request, &now(), 20);
    if !matches!(begun, Ok(true)) {
        let _ = store.vault().delete(&[&secret]);
    }
    if !begun? {
        return Err(Error::bad(
            "Too many pending connection requests; allow them to expire",
        ));
    }
    let mut url = model::checked_url_for(&config.authorization_url, hosted)?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("client_id", &config.client_id)
            .append_pair("redirect_uri", redirect)
            .append_pair("response_type", "code")
            .append_pair("state", &state);
        q.append_pair(
            if name == "slack" {
                "user_scope"
            } else {
                "scope"
            },
            &config.scopes.join(if name == "slack" { "," } else { " " }),
        );
        if config.pkce {
            q.append_pair("code_challenge_method", "S256").append_pair(
                "code_challenge",
                &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            );
        }
        if name == "gdrive" {
            q.append_pair("access_type", "offline")
                .append_pair("prompt", "consent");
        }
        if name == "notion" {
            q.append_pair("owner", "user");
        }
        if name == "atlassian" {
            q.append_pair("audience", "api.atlassian.com")
                .append_pair("prompt", "consent");
        }
    }
    Ok(json!({"authorization_url":url.as_str(),"expires_at":expires,"provider":name}))
}
async fn exchange(
    client: &reqwest::Client,
    store: &Store,
    workspace: &str,
    name: &str,
    p: &Provider,
    form: &[(String, String)],
) -> Result<Value> {
    let _ = model::checked_url_for(&p.token_url, model::is_hosted())?;
    let client = model::client_for_hosted_or_default(
        &p.token_url,
        std::time::Duration::from_secs(180),
        client,
    )?;
    let mut request = client
        .post(&p.token_url)
        .header("Accept", "application/json");
    let mut values = form.to_vec();
    values.push(("client_id".into(), p.client_id.clone()));
    if let Some(secret) = &p.client_secret_ref {
        let store = store.clone();
        let workspace = workspace.to_owned();
        let reference = secret.clone();
        let secret =
            crate::product::blocking(move || store.resolve_credential(&workspace, &reference))
                .await?;
        if name == "notion" {
            request = request.basic_auth(&p.client_id, Some(secret));
        } else {
            values.push(("client_secret".into(), secret));
        }
    }
    if ["notion", "atlassian"].contains(&name) {
        request = request.json(&values.iter().cloned().collect::<BTreeMap<_, _>>());
    } else {
        request = request.form(&values);
    }
    let value = model::bounded_json(
        request
            .send()
            .await
            .map_err(|_| Error::bad("OAuth token exchange failed"))?,
    )
    .await?;
    if value.get("error").is_some() || value.get("ok") == Some(&json!(false)) {
        return Err(Error::bad(
            "Provider declined authorization; reconnect the account",
        ));
    }
    Ok(value)
}
fn token_fields<'a>(value: &'a Value, name: &str) -> &'a Value {
    if name == "slack" && value["authed_user"]["access_token"].is_string() {
        &value["authed_user"]
    } else {
        value
    }
}
fn access(value: &Value, name: &str) -> Result<String> {
    Ok(string(token_fields(value, name), "access_token", 32768)?.to_string())
}
pub async fn callback(
    store: &Store,
    client: &reqwest::Client,
    name: &str,
    state: &str,
    code: &str,
) -> Result<Value> {
    callback_with_initiator(store, client, name, state, code, None).await
}
pub async fn callback_with_initiator(
    store: &Store,
    client: &reqwest::Client,
    name: &str,
    state: &str,
    code: &str,
    initiator_hash: Option<&str>,
) -> Result<Value> {
    if state.len() > 200 || code.len() > 8192 || code.is_empty() {
        return Err(Error::bad("Invalid OAuth response"));
    }
    let state_hash = digest(&json!(state));
    let (pending, config, verifier) = {
        let store = store.clone();
        let name = name.to_owned();
        let state_hash = state_hash.clone();
        let initiator_hash = initiator_hash.map(str::to_owned);
        crate::product::blocking(move || {
            let preview = store
                .vault()
                .preview_pending("admin", &state_hash, &name, &now())?
                .ok_or_else(|| Error::bad("Connection request expired or was already used"))?;
            let bound: Value =
                serde_json::from_str(&store.secret(&preview.workspace, &preview.verifier_secret)?)?;
            let matches_initiator = match (
                bound.get("initiator_hash").and_then(Value::as_str),
                initiator_hash.as_deref(),
            ) {
                (Some(expected), Some(actual)) => {
                    expected.len() == actual.len()
                        && bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
                }
                (None, None) => true,
                _ => false,
            };
            if !matches_initiator {
                return Err(Error::denied());
            }
            let pending = store
                .vault()
                .take_pending("admin", &state_hash, &name, &now())?
                .ok_or_else(|| Error::bad("Connection request expired or was already used"))?;
            let all = providers(&store, &pending.workspace)?;
            let config = all
                .get(&name)
                .cloned()
                .ok_or_else(|| Error::bad("OAuth provider was removed"))?;
            if bound["configuration"] != digest(&serde_json::to_value(&config)?) {
                return Err(Error::conflict(
                    "OAuth application changed; start a new connection",
                ));
            }
            let verifier = string(&bound, "verifier", 200)?.to_string();
            Ok((pending, config, verifier))
        })
        .await?
    };
    let workspace = pending.workspace.as_str();
    let mut form = vec![
        ("grant_type".into(), "authorization_code".into()),
        ("code".into(), code.into()),
        ("redirect_uri".into(), pending.redirect_uri.clone()),
    ];
    if config.pkce {
        form.push(("code_verifier".into(), verifier));
    }
    let tokens = exchange(client, store, workspace, name, &config, &form).await?;
    let token = access(&tokens, name)?;
    let _ = model::checked_url_for(&config.identity_url, model::is_hosted())?;
    let identity_client = model::client_for_hosted_or_default(
        &config.identity_url,
        std::time::Duration::from_secs(180),
        client,
    )?;
    let mut request = identity_client
        .get(&config.identity_url)
        .bearer_auth(&token)
        .header("User-Agent", "Graphicle/0.3");
    if name == "notion" {
        request = request.header("Notion-Version", "2025-09-03");
    }
    let who = model::bounded_json(
        request
            .send()
            .await
            .map_err(|_| Error::bad("Account identity request failed"))?,
    )
    .await?;
    if who.get("ok") == Some(&json!(false)) {
        return Err(Error::bad("Could not verify provider account"));
    }
    // A provider an extension's source uses reads its own identity response.
    let added = if CORE_PROVIDERS.contains(&name) {
        None
    } else {
        crate::extension::installed()
            .oauth_source(name)
            .and_then(|source| source.oauth_identity(&who))
    };
    let external = match name {
        "github" => who["id"]
            .as_i64()
            .map(|v| v.to_string())
            .or_else(|| who["id"].as_str().map(str::to_string)),
        "slack" => who["user_id"].as_str().map(str::to_string),
        "gdrive" => who["sub"].as_str().map(str::to_string),
        "atlassian" => who["account_id"].as_str().map(str::to_string),
        "notion" => tokens["owner"]["user"]["id"]
            .as_str()
            .or(who["id"].as_str())
            .map(str::to_string),
        _ => added.as_ref().map(|(account, _)| account.clone()),
    }
    .filter(|v| !v.is_empty())
    .ok_or_else(|| Error::bad("Provider did not return a stable account identity"))?;
    let display = match added {
        Some((_, display)) if !display.is_empty() => display,
        _ => who["name"]
            .as_str()
            .or(who["login"].as_str())
            .or(who["user"].as_str())
            .unwrap_or(&external)
            .to_string(),
    };
    let email = if name == "gdrive" && who["email_verified"] == true {
        who["email"].as_str().map(str::to_owned)
    } else {
        None
    };
    let store = store.clone();
    let workspace = workspace.to_owned();
    let name = name.to_owned();
    crate::product::blocking(move || {
        let token_secret = store.save_secret(&workspace, &format!("{name}:access"), &token)?;
        let token_metadata = token_fields(&tokens, &name);
        let refresh_secret = match token_metadata["refresh_token"].as_str() {
            Some(s) => match store.save_secret(&workspace, &format!("{name}:refresh"), s) {
                Ok(id) => Some(id),
                Err(err) => {
                    let _ = store.vault().delete(&[&token_secret]);
                    return Err(err);
                }
            },
            None => None,
        };
        let expiry = token_metadata["expires_in"]
            .as_i64()
            .filter(|n| *n > 0)
            .map(|n| {
                (chrono::Utc::now() + chrono::Duration::seconds(n.min(31536000)))
                    .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            });
        let identifier = id();
        let result = store
            .vault()
            .connect(
                &Authority {
                    principal_hash: pending.principal_hash.clone(),
                    permission: "admin".into(),
                },
                &workspace,
                &NewAccount {
                    id: identifier.clone(),
                    provider: name.clone(),
                    external_id: external,
                    email,
                    display_name: display.clone(),
                    token_secret: token_secret.clone(),
                    refresh_secret: refresh_secret.clone(),
                    expires_at: expiry,
                    scopes: token_metadata["scope"].as_str().unwrap_or("").to_string(),
                },
                &pending,
                &now(),
            )
            .map_err(Error::from);
        if result.is_err() {
            let fresh: Vec<&str> = std::iter::once(token_secret.as_str())
                .chain(refresh_secret.as_deref())
                .collect();
            let _ = store.vault().delete(&fresh);
        }
        result?;
        Ok(
            json!({"connected":true,"provider":name,"account_id":identifier,"display_name":display,"credential_ref":format!("oauth:{identifier}")}),
        )
    })
    .await
}
pub async fn refresh(
    store: &Store,
    client: &reqwest::Client,
    workspace: &str,
    capability: &str,
    identifier: &str,
) -> Result<Value> {
    let principal = {
        let store = store.clone();
        let workspace = workspace.to_owned();
        let capability = capability.to_owned();
        crate::product::blocking(move || {
            store.read_as(&read_scope(&workspace, &capability, "admin"), |_, p| {
                Ok(p.hash.clone())
            })
        })
        .await?
    };
    refresh_as(store, client, workspace, &principal, "admin", identifier).await
}
async fn refresh_as(
    store: &Store,
    client: &reqwest::Client,
    workspace: &str,
    principal: &str,
    permission: &str,
    identifier: &str,
) -> Result<Value> {
    let (account, name, profile, refresh) = {
        let store = store.clone();
        let workspace = workspace.to_owned();
        let principal = principal.to_owned();
        let permission = permission.to_owned();
        let identifier = identifier.to_owned();
        crate::product::blocking(move || {
            let by = Authority {
                principal_hash: principal,
                permission,
            };
            let account = store
                .vault()
                .account_as(&by, &workspace, &identifier)?
                .ok_or_else(|| Error::bad("Account unavailable"))?;
            let name = account.provider.clone();
            let all = providers(&store, &workspace)?;
            let profile = profile_for(&all, &name)?.clone();
            let refresh = store.secret(
                &workspace,
                account
                    .refresh_secret
                    .as_deref()
                    .ok_or_else(|| Error::bad("Stored credential is unavailable"))?,
            )?;
            Ok((account, name, profile, refresh))
        })
        .await?
    };
    let response = exchange(
        client,
        store,
        workspace,
        &name,
        &profile,
        &[
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), refresh),
        ],
    )
    .await?;
    let store = store.clone();
    let workspace = workspace.to_owned();
    let principal = principal.to_owned();
    let permission = permission.to_owned();
    let identifier = identifier.to_owned();
    crate::product::blocking(move || {
        let access = store.renew_secret(
            &workspace,
            &format!("{name}:access"),
            &access(&response, &name)?,
        )?;
        let token_metadata = token_fields(&response, &name);
        let renewed = token_metadata["refresh_token"]
            .as_str()
            .map(|v| store.renew_secret(&workspace, &format!("{name}:refresh"), v))
            .transpose()?;
        let expires = token_metadata["expires_in"]
            .as_i64()
            .filter(|n| *n > 0)
            .map(|n| {
                (chrono::Utc::now() + chrono::Duration::seconds(n.min(31536000)))
                    .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            });
        let by = Authority {
            principal_hash: principal,
            permission,
        };
        let result = store
            .vault()
            .rotate(
                &by,
                &workspace,
                &identifier,
                &account.token_secret,
                &RotatedTokens {
                    token_secret: access.clone(),
                    refresh_secret: renewed.clone(),
                    expires_at: expires.clone(),
                },
                &now(),
            )
            .map_err(Error::from)
            .and_then(|rotated| {
                if rotated {
                    Ok(json!({"refreshed":true,"expires_at":expires}))
                } else {
                    Err(Error::conflict("Account changed while refreshing"))
                }
            });
        if result.is_err() {
            let fresh: Vec<&str> = std::iter::once(access.as_str())
                .chain(renewed.as_deref())
                .collect();
            store.vault().delete(&fresh)?;
        }
        result
    })
    .await
}
fn profile_for<'a>(profiles: &'a BTreeMap<String, Provider>, name: &str) -> Result<&'a Provider> {
    profiles
        .get(name)
        .ok_or_else(|| Error::bad("Provider unavailable"))
}
/// Called only after a connector job has passed its normal source/actor guard.
pub(crate) async fn for_connector(
    store: &Store,
    client: &reqwest::Client,
    job: &crate::jobs::Job,
    reference: &str,
) -> Result<String> {
    if let Some(identifier) = reference.strip_prefix("oauth:") {
        let account = {
            let store = store.clone();
            let workspace = job.workspace.clone();
            let principal_hash = job.principal_hash.clone();
            let identifier = identifier.to_owned();
            crate::product::blocking(move || {
                let by = Authority {
                    principal_hash,
                    permission: "collect".into(),
                };
                store
                    .vault()
                    .account_as(&by, &workspace, &identifier)?
                    .ok_or_else(|| Error::bad("Connected account unavailable"))
            })
            .await?
        };
        if expiring(&account) {
            refresh_as(
                store,
                client,
                &job.workspace,
                &job.principal_hash,
                "collect",
                identifier,
            )
            .await?;
        }
    }
    let store = store.clone();
    let workspace = job.workspace.clone();
    let reference = reference.to_owned();
    crate::product::blocking(move || store.resolve_credential(&workspace, &reference)).await
}
pub fn disconnect(
    store: &Store,
    workspace: &str,
    capability: &str,
    identifier: &str,
) -> Result<Value> {
    let repositories = store
        .vault()
        .disconnect(
            &store.authority(capability, "admin")?,
            workspace,
            identifier,
        )?
        .ok_or_else(|| Error::bad("Account unavailable"))?;
    let _ = &repositories;
    Ok(json!({"disconnected":true,"provider_token_revoked":false}))
}
pub async fn resources(
    store: &Store,
    client: &reqwest::Client,
    workspace: &str,
    token: &str,
    args: &Value,
) -> Result<Value> {
    let account_id = string(args, "account_id", 100)?;
    let account = {
        let store = store.clone();
        let workspace = workspace.to_owned();
        let token = token.to_owned();
        let account_id = account_id.to_owned();
        crate::product::blocking(move || {
            store.read_as(&read_scope(&workspace, &token, "admin"), |_, _| Ok(()))?;
            store
                .vault()
                .account(&workspace, &account_id, true)?
                .filter(|account| account.provider == "atlassian")
                .ok_or_else(|| Error::bad("Choose a connected Atlassian account"))
        })
        .await?
    };
    if expiring(&account) {
        refresh(store, client, workspace, token, account_id).await?;
    }
    let (origin, bearer) = {
        let store = store.clone();
        let workspace = workspace.to_owned();
        let account_id = account_id.to_owned();
        crate::product::blocking(move || {
            let profiles = providers(&store, &workspace)?;
            let profile = profile_for(&profiles, "atlassian")?;
            let origin = model::checked_url_for(&profile.identity_url, model::is_hosted())?
                .origin()
                .ascii_serialization();
            let bearer = store.resolve_credential(&workspace, &format!("oauth:{account_id}"))?;
            Ok((origin, bearer))
        })
        .await?
    };
    let target = format!("{origin}/oauth/token/accessible-resources");
    let resources_client =
        model::client_for_hosted_or_default(&target, std::time::Duration::from_secs(180), client)?;
    let response = model::bounded_json(
        resources_client
            .get(&target)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|_| Error::bad("Cannot list authorized Atlassian sites"))?,
    )
    .await?;
    let rows = response
        .as_array()
        .filter(|v| v.len() <= 500)
        .ok_or_else(|| Error::bad("Invalid Atlassian site list"))?;
    let sites: Vec<Value> = rows
        .iter()
        .map(|r| {
            string(r, "id", 200)?;
            string(r, "name", 300)?;
            model::checked_url_for(string(r, "url", 2000)?, model::is_hosted())?;
            Ok(json!({"id":r["id"],"name":r["name"],"url":r["url"],"scopes":r["scopes"]}))
        })
        .collect::<Result<_>>()?;
    let store = store.clone();
    let workspace = workspace.to_owned();
    let token = token.to_owned();
    crate::product::blocking(move || {
        store.read_as(&read_scope(&workspace, &token, "admin"), |_, _| {
            Ok(json!({"sites":sites}))
        })
    })
    .await
}
