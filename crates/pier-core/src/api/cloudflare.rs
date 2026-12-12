//! Cloudflare surface (multi-cloud PaaS line, ADR pier-multi-cloud-paas #11
//! + first DNS source of #13).
//!
//! Bearer-token calls straight to the CF API v4 with `reqwest` — same
//! shape as the Bunny.net client. The `cloudflare-rs` crate was evaluated
//! at design time but its generated bindings pull far more surface than
//! the endpoints the fleet matrix needs.
//!
//! Read: `zones`, per-zone `dns_records`. Write (record create/update)
//! and destructive (record delete) are gated by the credential row's tier
//! (`cloud_creds::tier_gate`) — the first real bite of the ADR tier model.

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

// ────────────────────────── write tier (#13 DNS source 1) ──────────────────────────

#[derive(Deserialize)]
pub struct CfRecordCreateRequest {
    pub credential: String,
    pub zone: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub ttl: Option<i64>,
    #[serde(default)]
    pub proxied: Option<bool>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Deserialize)]
pub struct CfRecordUpdateRequest {
    pub credential: String,
    pub zone: String,
    pub record: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub ttl: Option<i64>,
    #[serde(default)]
    pub proxied: Option<bool>,
    #[serde(default)]
    pub priority: Option<i64>,
}

async fn cf_send_json(
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: &serde_json::Value,
) -> AppResult<serde_json::Value> {
    let client = reqwest::Client::new();
    let resp = client
        .request(method, format!("{CF_API_BASE}{path}"))
        .bearer_auth(token)
        .json(body)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare API: {e}")))?;
    let status = resp.status();
    let parsed: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Cloudflare body: {e}")))?;
    if !status.is_success() || parsed["success"] != serde_json::json!(true) {
        let errs = parsed["errors"].to_string();
        return Err(AppError::BadRequest(format!(
            "Cloudflare API {status}: {errs}"
        )));
    }
    Ok(parsed["result"].clone())
}

fn record_body(
    record_type: &str,
    name: &str,
    content: &str,
    ttl: Option<i64>,
    proxied: Option<bool>,
    priority: Option<i64>,
    comment: Option<&str>,
) -> serde_json::Value {
    let mut v = serde_json::json!({
        "type": record_type,
        "name": name,
        "content": content,
    });
    if let Some(t) = ttl {
        v["ttl"] = serde_json::json!(t);
    }
    if let Some(p) = proxied {
        v["proxied"] = serde_json::json!(p);
    }
    if let Some(p) = priority {
        v["priority"] = serde_json::json!(p);
    }
    if let Some(c) = comment {
        v["comment"] = serde_json::json!(c);
    }
    v
}

/// POST /api/v1/cloudflare/records
///
/// Create a DNS record. Tier gate: `write`.
pub async fn create_record(
    State(state): State<SharedState>,
    Json(body): Json<CfRecordCreateRequest>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "cloudflare", &body.credential)?;
    let tier = cloud_creds::tier_gate(&secret, "write")?;
    let result = cf_send_json(
        &secret.secret_key,
        reqwest::Method::POST,
        &format!("/zones/{}/dns_records", body.zone),
        &record_body(
            &body.record_type,
            &body.name,
            &body.content,
            body.ttl,
            body.proxied,
            body.priority,
            body.comment.as_deref(),
        ),
    )
    .await?;

    Ok((
        axum::http::StatusCode::CREATED,
        Json(serde_json::json!({
            "provider": "cloudflare",
            "tier": tier,
            "record": {
                "id": result["id"],
                "type": result["type"],
                "name": result["name"],
                "content": result["content"],
            },
        })),
    ))
}

/// PUT /api/v1/cloudflare/records
///
/// Update (overwrite) a DNS record. Tier gate: `write`.
pub async fn update_record(
    State(state): State<SharedState>,
    Json(body): Json<CfRecordUpdateRequest>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "cloudflare", &body.credential)?;
    let tier = cloud_creds::tier_gate(&secret, "write")?;
    let result = cf_send_json(
        &secret.secret_key,
        reqwest::Method::PUT,
        &format!("/zones/{}/dns_records/{}", body.zone, body.record),
        &record_body(
            &body.record_type,
            &body.name,
            &body.content,
            body.ttl,
            body.proxied,
            body.priority,
            None,
        ),
    )
    .await?;

    Ok(Json(serde_json::json!({
        "provider": "cloudflare",
        "tier": tier,
        "record": {
            "id": result["id"],
            "type": result["type"],
            "name": result["name"],
            "content": result["content"],
        },
    })))
}

#[derive(Deserialize)]
pub struct CfRecordDeleteRequest {
    pub credential: String,
    pub zone: String,
    pub record: String,
}

/// DELETE /api/v1/cloudflare/records
///
/// Delete a DNS record — irreversible. Tier gate: `destructive`.
pub async fn delete_record(
    State(state): State<SharedState>,
    Json(body): Json<CfRecordDeleteRequest>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "cloudflare", &body.credential)?;
    let tier = cloud_creds::tier_gate(&secret, "destructive")?;
    let _ = cf_send_json(
        &secret.secret_key,
        reqwest::Method::DELETE,
        &format!("/zones/{}/dns_records/{}", body.zone, body.record),
        &serde_json::json!({}),
    )
    .await?;

    Ok(Json(serde_json::json!({
        "provider": "cloudflare",
        "tier": tier,
        "deleted": body.record,
    })))
}
