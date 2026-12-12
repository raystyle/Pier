//! HeadScale MagicDNS records — the internal DNS source (#13 source 3).
//!
//! The tailnet's authoritative records live in headscale's
//! `extra-records.json` on the tc-bj anchor (read over SSH, the same
//! channel the fleet already uses). This face normalizes them into the
//! five-source record shape so drift checks can compare headscale ↔
//! Cloudflare ↔ Aliyun directly.
//!
//! Read tier. Write tier (record add/remove + headscale reload) is
//! deliberately deferred — mutating the tailnet's DNS needs the tier gate
//! and a reload discipline (SIGHUP headscale), landing with the write
//! wave.

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::error::{AppError, AppResult};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct HsRecordsQuery {
    /// SSH host alias for the headscale anchor (default "tc-bj").
    #[serde(default = "default_anchor")]
    pub host: String,
    /// Records file path on the anchor.
    #[serde(default = "default_path")]
    pub path: String,
}

fn default_anchor() -> String {
    "tc-bj".into()
}

fn default_path() -> String {
    "/opt/desk/hs-data/extra-records.json".into()
}

/// GET /api/v1/headscale/records?host=tc-bj
///
/// MagicDNS extra records (the `*.ts` A set). `sudo cat` when the file is
/// root-owned; plain cat first.
pub async fn records(
    State(_state): State<SharedState>,
    Query(q): Query<HsRecordsQuery>,
) -> AppResult<impl IntoResponse> {
    if q.host
        .contains(|c: char| !c.is_alphanumeric() && c != '-' && c != '.')
    {
        return Err(AppError::BadRequest("bad host".into()));
    }
    if q.path.contains("..") || !q.path.starts_with('/') {
        return Err(AppError::BadRequest("bad path".into()));
    }

    let script = format!("cat {path} 2>/dev/null || sudo cat {path}", path = q.path);
    let out = std::process::Command::new("ssh")
        .args([
            "-o",
            "ConnectTimeout=5",
            "-o",
            "BatchMode=yes",
            &q.host,
            &script,
        ])
        .output()
        .map_err(|e| AppError::BadRequest(format!("ssh {host}: {e}", host = q.host)))?;
    if !out.status.success() {
        return Err(AppError::BadRequest(format!(
            "ssh {host} failed: {stderr}",
            host = q.host,
            stderr = String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let raw: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)
        .map_err(|e| AppError::BadRequest(format!("headscale records JSON: {e}")))?;
    let records: Vec<serde_json::Value> = raw
        .iter()
        .map(|r| {
            serde_json::json!({
                "type": r["type"],
                "name": r["name"],
                "value": r["value"],
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "provider": "headscale",
        "anchor": q.host,
        "count": records.len(),
        "records": records,
    })))
}
