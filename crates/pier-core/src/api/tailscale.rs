//! Tailnet local face (multi-cloud PaaS line, ADR pier-multi-cloud-paas
//! #8). The private network IS the tailnet (owner ruling) — this module is
//! its node-local read surface: self + peers + online state via the
//! official `tailscale status --json` client (the CLI is the sanctioned
//! client of the local tailscaled API; JSON schema is stable).
//!
//! Read tier. Control-plane admin (headscale devices/ACL/preauth on the
//! tc-bj anchor) is a separate later increment behind a credential
//! (provider `tailscale`); write/destructive faces (up/down/logout) land
//! behind the tier gate.

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::Value;

use crate::error::{AppError, AppResult};
use crate::state::SharedState;

fn run_tailscale_status() -> AppResult<Value> {
    let out = std::process::Command::new("tailscale")
        .args(["status", "--json"])
        .output()
        .map_err(|e| AppError::BadRequest(format!("tailscale CLI unavailable: {e}")))?;
    if !out.status.success() {
        return Err(AppError::BadRequest(format!(
            "tailscale status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|e| AppError::BadRequest(format!("tailscale status JSON: {e}")))
}

fn peer_row(peer: &Value) -> Value {
    serde_json::json!({
        "hostname": peer["HostName"],
        "tailscale_ip": peer["TailscaleIPs"].get(0),
        "os": peer["OS"],
        "online": peer["Online"],
        "last_seen": peer["LastSeen"],
        "exit_node": peer.get("ExitNodeOption").map(|v| v.as_bool().unwrap_or(false)),
        "tags": peer.get("Tags"),
    })
}

/// GET /api/v1/tailscale/status
///
/// Node-local view: this host's identity + tailnet name + peer count.
pub async fn status(State(_state): State<SharedState>) -> AppResult<impl IntoResponse> {
    let v = run_tailscale_status()?;
    let peers = v["Peer"].as_object().map(|m| m.len()).unwrap_or(0);
    Ok(Json(serde_json::json!({
        "self": {
            "hostname": v["Self"]["HostName"],
            "tailscale_ips": v["Self"]["TailscaleIPs"],
            "online": v["Self"]["Online"],
            "os": v["Self"]["OS"],
        },
        "tailnet": v["CurrentTailnet"]["Name"],
        "magicdns_suffix": v["MagicDNSSuffix"],
        "peer_count": peers,
    })))
}

/// GET /api/v1/tailscale/devices
///
/// All tailnet peers: hostname / IP / online / OS / last-seen. The fleet
/// inventory on the private network.
pub async fn devices(State(_state): State<SharedState>) -> AppResult<impl IntoResponse> {
    let v = run_tailscale_status()?;
    let peers = v["Peer"]
        .as_object()
        .map(|m| m.values().map(peer_row).collect::<Vec<_>>())
        .unwrap_or_default();
    let online = peers
        .iter()
        .filter(|p| p["online"].as_bool().unwrap_or(false))
        .count();
    Ok(Json(serde_json::json!({
        "count": peers.len(),
        "online": online,
        "offline": peers.len() - online,
        "devices": peers,
    })))
}
