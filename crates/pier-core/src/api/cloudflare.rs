//! Cloudflare read surface (multi-cloud PaaS line, ADR pier-multi-cloud-paas
//! #11). Bearer-token calls straight to the CF API v4 with `reqwest` — same
//! shape as the Bunny.net client. The `cloudflare-rs` crate was evaluated at
//! design time but its generated bindings pull far more surface than the two
//! read endpoints the fleet matrix needs.
//!
//! Read tier: `zones` (id/name/status/name_servers) and per-zone
//! `dns_records` (A/AAAA/CNAME/MX/TXT …). Write tier (record create/update/
//! delete) lands in the #13 DNS five-source increment behind the tier gate.

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::api::cloud_creds;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

#[derive(Deserialize)]
pub struct CfZonesQuery {
    /// Label of the cloudflare credential row in cloud_credentials.
    pub credential: String,
}

#[derive(Deserialize)]
pub struct CfRecordsQuery {
    pub credential: String,
}

fn cf_token(state: &SharedState, label: &str) -> AppResult<String> {
    Ok(cloud_creds::load_secret(state, "cloudflare", label)?.secret_key)
}

async fn cf_get(token: &str, path: &str, query: &[(&str, &str)]) -> AppResult<serde_json::Value> {
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{CF_API_BASE}{path}"))
        .bearer_auth(token)
        .query(query)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare API: {e}")))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare body: {e}")))?;
    if !status.is_success() || body["success"] != serde_json::json!(true) {
        let errs = body["errors"].to_string();
        return Err(AppError::BadRequest(format!(
            "Cloudflare API {status}: {errs}"
        )));
    }
    Ok(body["result"].clone())
}

/// GET /api/v1/cloudflare/zones?credential=<label>
pub async fn zones(
    State(state): State<SharedState>,
    Query(q): Query<CfZonesQuery>,
) -> AppResult<impl IntoResponse> {
    let token = cf_token(&state, &q.credential)?;
    let result = cf_get(&token, "/zones", &[("per_page", "50")]).await?;
    let zones: Vec<serde_json::Value> = result
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|z| {
                    serde_json::json!({
                        "id": z["id"],
                        "name": z["name"],
                        "status": z["status"],
                        "paused": z["paused"],
                        "name_servers": z["name_servers"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "provider": "cloudflare",
        "count": zones.len(),
        "zones": zones,
    })))
}

/// GET /api/v1/cloudflare/zones/{zone}/records?credential=<label>
pub async fn dns_records(
    State(state): State<SharedState>,
    Path(zone): Path<String>,
    Query(q): Query<CfRecordsQuery>,
) -> AppResult<impl IntoResponse> {
    let token = cf_token(&state, &q.credential)?;
    let result = cf_get(&token, &format!("/zones/{zone}/dns_records"), &[]).await?;
    let records: Vec<serde_json::Value> = result
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r["id"],
                        "type": r["type"],
                        "name": r["name"],
                        "content": r["content"],
                        "proxied": r["proxied"],
                        "ttl": r["ttl"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "provider": "cloudflare",
        "zone": zone,
        "count": records.len(),
        "records": records,
    })))
}
