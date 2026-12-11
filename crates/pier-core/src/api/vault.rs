//! Vault hot-store read surface (multi-cloud PaaS line, ADR
//! pier-multi-cloud-paas #14). KV v2 over plain REST with `reqwest` — same
//! thin-client verdict as the Cloudflare face: vaultrs 0.8 drags in the
//! rustify stack for what is three JSON endpoints behind an `X-Vault-Token`.
//!
//! **MCP red line (fleet discipline)**: values never leave this module.
//! The exposed faces are health (seal/init/version), key listing (names
//! only) and per-key metadata (versions/timestamps). There is deliberately
//! no read-the-value handler; value flows stay in the vault_sync channel
//! on the agent side.
//!
//! Credentials: a `cloud_credentials` row with provider `vault` — the
//! secret is the token; `options_json.address` is the api_addr (falls back
//! to VAULT_ADDR env, then http://127.0.0.1:8200).

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::api::cloud_creds;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct VaultQuery {
    /// Label of the vault credential row in cloud_credentials.
    pub credential: String,
    /// KV v2 mount point (default "secret").
    #[serde(default = "default_mount")]
    pub mount: String,
}

fn default_mount() -> String {
    "secret".to_string()
}

#[derive(Deserialize)]
pub struct VaultListQuery {
    pub credential: String,
    #[serde(default = "default_mount")]
    pub mount: String,
    /// Sub-path to list under ("" = mount root). Trailing-slash entries in
    /// the response mark directories.
    #[serde(default)]
    pub path: String,
}

fn vault_addr(secret: &cloud_creds::CloudSecret) -> String {
    let from_options = secret
        .options
        .get("address")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('/').to_string());
    from_options
        .or_else(|| std::env::var("VAULT_ADDR").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8200".to_string())
}

async fn vault_get(
    addr: &str,
    token: &str,
    path: &str,
    list: bool,
) -> AppResult<serde_json::Value> {
    let client = reqwest::Client::new();
    let mut req = client
        .get(format!("{addr}/v1/{path}"))
        .header("X-Vault-Token", token);
    if list {
        req = req.query(&[("list", "true")]);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Vault API unreachable ({addr}): {e}")))?;
    // /sys/health answers non-200 for sealed/standby states — body is still
    // the status JSON, so parse regardless of code and let callers judge.
    resp.json::<serde_json::Value>()
        .await
        .map_err(|e| AppError::BadRequest(format!("Vault body: {e}")))
}

/// GET /api/v1/vault/status?credential=<label>
pub async fn status(
    State(state): State<SharedState>,
    Query(q): Query<VaultQuery>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "vault", &q.credential)?;
    let addr = vault_addr(&secret);
    let body = vault_get(&addr, &secret.secret_key, "sys/health", false).await?;
    let d = &body["data"];
    Ok(Json(serde_json::json!({
        "address": addr,
        "initialized": d["initialized"],
        "sealed": d["sealed"],
        "standby": d["standby"],
        "version": d["version"],
        "cluster_name": d["cluster_name"],
    })))
}

/// GET /api/v1/vault/keys[?credential=&mount=&path=]
///
/// Names only — a trailing `/` in an entry means "directory, recurse into
/// me". This is the LIST /<mount>/metadata/<path> projection.
pub async fn keys(
    State(state): State<SharedState>,
    Query(q): Query<VaultListQuery>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "vault", &q.credential)?;
    let addr = vault_addr(&secret);
    let sub = q.path.trim_matches('/');
    let endpoint = if sub.is_empty() {
        format!("{}/metadata", q.mount)
    } else {
        format!("{}/metadata/{}", q.mount, sub)
    };
    let body = vault_get(&addr, &secret.secret_key, &endpoint, true).await?;
    let d = &body["data"];
    let keys: Vec<String> = d["keys"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|k| k.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "mount": q.mount,
        "path": sub,
        "count": keys.len(),
        "keys": keys,
    })))
}

/// GET /api/v1/vault/keys/{*path}?credential=&mount=
///
/// KV v2 metadata for one key: versions, timestamps, deletion state. The
/// value itself is intentionally not fetched.
pub async fn key_metadata(
    State(state): State<SharedState>,
    Path(path): Path<String>,
    Query(q): Query<VaultQuery>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "vault", &q.credential)?;
    let addr = vault_addr(&secret);
    let clean = path.trim_matches('/');
    if clean.is_empty() {
        return Err(AppError::BadRequest("path required".into()));
    }
    let body = vault_get(
        &addr,
        &secret.secret_key,
        &format!("{}/metadata/{}", q.mount, clean),
        false,
    )
    .await?;
    let d = &body["data"];

    Ok(Json(serde_json::json!({
        "mount": q.mount,
        "path": clean,
        "created_time": d["created_time"],
        "current_version": d["current_version"],
        "oldest_version": d["oldest_version"],
        "max_versions": d["max_versions"],
        "versions": d["versions"],
        "custom_metadata": d["custom_metadata"],
    })))
}
