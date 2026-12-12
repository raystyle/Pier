//! #16 API face — one-shot remote exec over the tailnet, ConnMachine-driven.
//!
//! POST /sessions/run { host, user, command, expect?, timeout_secs? }:
//! open a russh session to a fleet host and run one command (optionally
//! waiting for an expect-pattern). Connection failures drive the
//! ConnMachine (retry with exponential backoff up to `max_attempts`);
//! the machine keeps this honest — no ad-hoc retry loops.
//!
//! Tier posture: remote exec is admin-equivalent and sits behind the
//! standard API auth like every other mutating route; per-host tier gates
//! land with the persistent-session wave.

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use std::time::Duration;

use crate::error::{AppError, AppResult};
use crate::sessions::transport::{HostSession, SshTarget};
use crate::sessions::{Action, ConnEvent, ConnMachine};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct SessionRunRequest {
    /// SSH host (tailnet name or IP).
    pub host: String,
    #[serde(default = "default_user")]
    pub user: String,
    pub command: String,
    /// Substring to wait for in the output (run_and_wait form).
    #[serde(default)]
    pub expect: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_user() -> String {
    "ray".into()
}

fn default_timeout() -> u64 {
    60
}

/// POST /api/v1/sessions/run
pub async fn run(
    State(_state): State<SharedState>,
    Json(body): Json<SessionRunRequest>,
) -> AppResult<impl IntoResponse> {
    let target = SshTarget {
        host: body.host.clone(),
        port: 22,
        user: body.user.clone(),
        key_path: None,
        strict_known_hosts: false,
    };
    let timeout = Duration::from_secs(body.timeout_secs.clamp(1, 600));

    let mut machine = ConnMachine::new();
    machine.on_event(ConnEvent::Connect);
    let mut attempts = 0u32;

    loop {
        attempts += 1;
        match HostSession::connect(&target).await {
            Ok(mut session) => {
                // Successful connect + auth == tunnel ready.
                machine.on_event(ConnEvent::SshOk);
                machine.on_event(ConnEvent::TunnelOk);
                let result = match &body.expect {
                    Some(pattern) => session.run_and_wait(&body.command, pattern, timeout).await,
                    None => session.exec_timeout(&body.command, timeout).await,
                };
                session.disconnect().await;
                let output = result?;
                return Ok(Json(serde_json::json!({
                    "host": body.host,
                    "attempts": attempts,
                    "output": output,
                })));
            }
            Err(e) => {
                // Feed the machine; honor its verdict.
                let action = machine.on_event(ConnEvent::ProbeFail(format!("{e:?}")));
                match action {
                    Some(Action::BackoffThenRetry(delay)) => {
                        tokio::time::sleep(delay).await;
                        machine.on_event(ConnEvent::Retry);
                    }
                    Some(Action::Fail) => {
                        return Err(AppError::BadRequest(format!(
                            "connect to {} failed after {attempts} attempts",
                            body.host
                        )));
                    }
                    // Invalidate on a Ready-drop path (not reachable in the
                    // one-shot form) — nothing cached yet, safe to retry.
                    Some(Action::Invalidate) => {
                        machine.on_event(ConnEvent::Retry);
                    }
                    _ => {}
                }
            }
        }
    }
}
