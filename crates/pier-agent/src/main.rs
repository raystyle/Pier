use anyhow::Result;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use bollard::Docker;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;

#[cfg(unix)]
mod helper_client;

mod shell;
mod tls;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct AgentState {
    token: String,
    docker: Docker,
    data_dir: String,
    /// Lowercase-hex SHA-256 of this agent's TLS leaf cert. Core pins this
    /// value; exposed read-only via `GET /api/v1/agent/tls/fingerprint` for
    /// diagnostics and re-pinning.
    tls_fingerprint: String,
    /// In-memory registry of running and recently-finished shell runs.
    /// Core polls these via `GET /api/v1/agent/shell/{run_id}` to drive the
    /// Tasks UI. Entries are GC'd a few minutes after `finished_at` (see
    /// `shell::start_gc_loop`).
    shell_runs: Arc<RwLock<HashMap<String, Arc<shell::RunHandle>>>>,
}

type SharedState = Arc<AgentState>;

// ---------------------------------------------------------------------------
// Auth middleware helper
// ---------------------------------------------------------------------------

/// Authenticate a request against the configured agent bearer token.
///
/// Two properties are load-bearing here, because this is the *only* gate in
/// front of `/api/v1/agent/exec`, `/deploy`, `/files` and `/shell` — arbitrary
/// command execution and file writes on the host:
///
///   * **Never authenticate against an empty token.** `main` refuses to start
///     without `PIER_AGENT_TOKEN`, but this check keeps the invariant local: an
///     empty `state.token` would otherwise match an empty bearer and turn every
///     route below into an open door on a port the installer opens publicly.
///   * **Constant-time comparison.** `==` on `str` short-circuits at the first
///     differing byte, which leaks a byte-by-byte oracle to anyone who can time
///     the response. The signal is tiny next to network jitter, but the fix is
///     free and the alternative is arguing about how tiny.
pub(crate) fn verify_token(headers: &HeaderMap, state: &AgentState) -> bool {
    token_matches(headers, &state.token)
}

/// The decision itself, split out from `AgentState` so it is testable without a
/// live Docker connection.
fn token_matches(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.strip_prefix("Bearer ").unwrap_or(v))
        .map(|t| bool::from(t.as_bytes().ct_eq(expected.as_bytes())))
        .unwrap_or(false)
}

macro_rules! require_auth {
    ($headers:expr, $state:expr) => {
        if !$crate::verify_token(&$headers, &$state) {
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unauthorized"}))).into_response();
        }
    };
}

pub(crate) use require_auth;

// ---------------------------------------------------------------------------
// Read-only mode (PIER_AGENT_READONLY=1)
// ---------------------------------------------------------------------------

/// Only the literal string `1` enables read-only mode; unset, `0`, `true`
/// and empty are all OFF. A single unambiguous spelling keeps the audit
/// story simple: `PIER_AGENT_READONLY=1` means every write-face route below
/// answers 403, anything else means stock behavior (zero change for
/// existing hosts).
fn readonly_from_value(v: Result<String, std::env::VarError>) -> bool {
    v.as_deref() == Ok("1")
}

pub(crate) fn read_only_enabled() -> bool {
    readonly_from_value(std::env::var("PIER_AGENT_READONLY"))
}

/// Pure predicate: is this method+path part of the agent's write face?
/// Everything else (/health, /metrics, /status, /containers, shell polls,
/// mesh preflight, tls fingerprint) stays readable in read-only mode.
fn is_blocked_write(method: &axum::http::Method, path: &str) -> bool {
    if method != axum::http::Method::POST {
        return false;
    }
    matches!(
        path,
        "/api/v1/agent/deploy"
            | "/api/v1/agent/stop"
            | "/api/v1/agent/promote"
            | "/api/v1/agent/files"
            | "/api/v1/agent/exec"
            | "/api/v1/agent/shell"
            | "/api/v1/agent/auth/rotate"
    ) || (path.starts_with("/api/v1/agent/shell/") && path.ends_with("/cancel"))
        || (path.starts_with("/api/v1/agent/mesh/") && path != "/api/v1/agent/mesh/preflight")
}

/// What the read-only guard should do with one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardDecision {
    /// Read-only is off, or this is not a write-face request: hand off to the
    /// handler unchanged (it runs its own `require_auth!`).
    Allow,
    /// Write-face request while read-only, but no valid bearer: 401 first.
    Unauthorized,
    /// Write-face request while read-only, authenticated: 403.
    Forbidden,
}

/// The complete gate as a pure function, so the read-only-off passthrough and
/// the auth-before-403 ordering are unit-testable without a Router or Docker.
///
/// Three properties are load-bearing:
///
///   * **Read-only off ⇒ always Allow.** The middleware wraps every route, so
///     a gate that fired unconditionally would 403 stock hosts' writes and
///     401 the public `/health` endpoint. `PIER_AGENT_READONLY` not being the
///     literal `1` must be a complete no-op.
///   * **Auth before 403 on write-face requests.** An unauthenticated caller
///     gets the same 401 as with read-only off; answering 403 would leak that
///     this host is the read-only one.
///   * **Read-face requests never gated.** `/health` stays public, and every
///     other read route keeps relying on its handler's own `require_auth!`.
fn guard_decision(
    read_only: bool,
    authenticated: bool,
    method: &axum::http::Method,
    path: &str,
) -> GuardDecision {
    if !read_only || !is_blocked_write(method, path) {
        return GuardDecision::Allow;
    }
    if !authenticated {
        GuardDecision::Unauthorized
    } else {
        GuardDecision::Forbidden
    }
}

/// Middleware mounted via `route_layer` over the whole agent router.
///
/// It is a complete no-op unless `PIER_AGENT_READONLY` is the literal `1`;
/// when armed it only gates the write face, and the handlers keep their
/// existing `require_auth!` behavior for everything else.
async fn readonly_guard(
    axum::extract::State(state): axum::extract::State<SharedState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let decision = guard_decision(
        read_only_enabled(),
        token_matches(req.headers(), &state.token),
        req.method(),
        req.uri().path(),
    );
    match decision {
        GuardDecision::Allow => next.run(req).await,
        GuardDecision::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "unauthorized"})),
        )
            .into_response(),
        GuardDecision::Forbidden => {
            tracing::warn!(
                method = %req.method(),
                path = %req.uri().path(),
                "read-only agent refused write-face request"
            );
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "agent is read-only"})),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// GET /health
// ---------------------------------------------------------------------------

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({"status": "ok"}))
}

// ---------------------------------------------------------------------------
// GET /api/v1/agent/tls/fingerprint
//
// Returns the SHA-256 leaf fingerprint of the cert this agent serves. Core
// pins this during enrollment; the endpoint lets an operator (or a future
// re-pin flow) read it back. Authenticated — the fingerprint is not secret
// (it's in every TLS handshake), but keeping it behind the bearer avoids
// leaking which hosts run an agent.
// ---------------------------------------------------------------------------

async fn tls_fingerprint(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    require_auth!(headers, state);
    Json(serde_json::json!({ "fingerprint": state.tls_fingerprint })).into_response()
}

// ---------------------------------------------------------------------------
// GET /metrics
// ---------------------------------------------------------------------------

/// Latest global CPU usage percentage, stored as the bit pattern of an `f32`.
static CPU_USAGE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Spawn the background CPU sampler. Call exactly once at startup.
///
/// `sysinfo` computes CPU usage as a delta between two samples; a fresh
/// `System` read once always returns 0.0%. Keeping one `System` alive and
/// refreshing it on a cadence yields real readings, cached in [`CPU_USAGE`].
fn spawn_cpu_sampler() {
    use std::sync::atomic::Ordering;
    tokio::spawn(async move {
        let mut sys = sysinfo::System::new_all();
        sys.refresh_cpu_usage();
        tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL).await;
        loop {
            sys.refresh_cpu_usage();
            CPU_USAGE.store(sys.global_cpu_usage().to_bits(), Ordering::Relaxed);
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
}

fn normalized_core_url(raw: Option<&str>) -> Option<String> {
    let v = raw?.trim();
    if v.is_empty() {
        return None;
    }
    Some(v.trim_end_matches('/').to_string())
}

fn core_url() -> Option<String> {
    normalized_core_url(std::env::var("PIER_CORE_URL").ok().as_deref())
}

fn heartbeat_client() -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10));
    match std::env::var("PIER_CORE_CACERT")
        .ok()
        .filter(|p| !p.trim().is_empty())
    {
        Some(path) => {
            let pem = std::fs::read(&path).map_err(|e| anyhow::anyhow!("read {path}: {e}"))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| anyhow::anyhow!("parse {path}: {e}"))?;
            builder = builder.add_root_certificate(cert);
        }
        None => {
            builder = builder.danger_accept_invalid_certs(true);
        }
    }
    Ok(builder.build()?)
}

fn spawn_heartbeat_push(state: SharedState) {
    let Some(base) = core_url() else {
        tracing::info!("PIER_CORE_URL not set; heartbeat push disabled");
        return;
    };
    tokio::spawn(async move {
        let client = match heartbeat_client() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("heartbeat client init failed: {e}");
                return;
            }
        };
        let url = format!("{base}/api/v1/servers/heartbeat");
        let body = serde_json::json!({
            "agent_token": state.token,
            "agent_tls_fingerprint": state.tls_fingerprint,
        });
        loop {
            match client.post(&url).json(&body).send().await {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => tracing::warn!("heartbeat rejected: HTTP {}", resp.status().as_u16()),
                Err(e) => {
                    let cause = std::error::Error::source(&e)
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "none".to_string());
                    tracing::warn!("heartbeat push failed: {e}; cause: {cause}");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });
}

/// Current host CPU usage percentage from the background sampler.
fn current_cpu_usage() -> f32 {
    f32::from_bits(CPU_USAGE.load(std::sync::atomic::Ordering::Relaxed))
}

async fn metrics(State(state): State<SharedState>, headers: HeaderMap) -> impl IntoResponse {
    require_auth!(headers, state);

    let mut sys = sysinfo::System::new_all();
    sys.refresh_all();

    // From the persistent background sampler — a single sample from this fresh
    // `System` would always read 0.0%.
    let cpu_usage = current_cpu_usage();
    let mem_total = sys.total_memory();
    let mem_used = sys.used_memory();
    let mem_pct = if mem_total > 0 {
        (mem_used as f64 / mem_total as f64) * 100.0
    } else {
        0.0
    };

    let disks: Vec<serde_json::Value> = sysinfo::Disks::new_with_refreshed_list()
        .iter()
        .map(|d| {
            serde_json::json!({
                "name": d.name().to_string_lossy(),
                "mount": d.mount_point().to_string_lossy(),
                "total": d.total_space(),
                "available": d.available_space(),
            })
        })
        .collect();

    let docker_info = match state.docker.version().await {
        Ok(v) => serde_json::json!({
            "version": v.version.unwrap_or_default(),
            "api_version": v.api_version.unwrap_or_default(),
            "os": v.os.unwrap_or_default(),
            "arch": v.arch.unwrap_or_default(),
        }),
        Err(_) => serde_json::json!(null),
    };

    let containers = match state.docker.list_containers(None).await {
        Ok(c) => c.len(),
        Err(_) => 0,
    };

    Json(serde_json::json!({
        "cpu_usage": format!("{cpu_usage:.1}"),
        "cpu_count": sys.cpus().len(),
        "memory_total": mem_total,
        "memory_used": mem_used,
        "memory_percent": format!("{mem_pct:.1}"),
        "hostname": sysinfo::System::host_name().unwrap_or_default(),
        "os": format!("{} {}", sysinfo::System::name().unwrap_or_default(), sysinfo::System::os_version().unwrap_or_default()),
        "uptime": sysinfo::System::uptime(),
        "disks": disks,
        "docker": docker_info,
        "containers": containers,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /api/v1/agent/containers — list ALL containers on this host.
//
// Core's servers.rs `containers` handler proxies here for kind='agent'
// hosts. The response shape must stay field-for-field identical to the
// local branch of that handler, because core relays the agent's JSON
// straight through to the UI without re-mapping. Notably `names` is a
// joined string, NOT the array bollard returns.
// ---------------------------------------------------------------------------

async fn list_all_containers(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    require_auth!(headers, state);

    match state
        .docker
        .list_containers(Some(bollard::query_parameters::ListContainersOptions {
            all: true,
            ..Default::default()
        }))
        .await
    {
        Ok(containers) => Json(serde_json::json!({
            "ok": true,
            "containers": containers
                .iter()
                .map(container_item_json)
                .collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("docker list: {e}")})),
        )
            .into_response(),
    }
}

/// One entry of the `/api/v1/agent/containers` payload, in the exact shape
/// core's local branch produces. Split out so tests can pin the contract
/// without a Docker connection.
fn container_item_json(c: &bollard::models::ContainerSummary) -> serde_json::Value {
    serde_json::json!({
        "id": c.id.as_deref().unwrap_or(""),
        "names": c.names.as_ref().map(|n| n.join(", ")).unwrap_or_default(),
        "image": c.image.as_deref().unwrap_or(""),
        // Lowercase, matching `docker::containers::list_containers` and the
        // UI's `c.state === 'running'` comparison. Debug-printing the Option
        // would yield "Some(RUNNING)", which never matches.
        "state": c
            .state
            .map(|s| format!("{s:?}").to_lowercase())
            .unwrap_or_else(|| "unknown".to_string()),
        "status": c.status.as_deref().unwrap_or(""),
        "project": c
            .labels
            .as_ref()
            .and_then(|l| l.get("com.docker.compose.project"))
            .cloned()
            .unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------
// POST /api/v1/agent/deploy
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DeployRequest {
    stack_name: String,
    compose_yaml: String,
}

async fn deploy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<DeployRequest>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    let stack_dir = format!("{}/stacks/{}", state.data_dir, body.stack_name);
    if let Err(e) = tokio::fs::create_dir_all(&stack_dir).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("mkdir: {e}")})),
        )
            .into_response();
    }

    let compose_path = format!("{stack_dir}/docker-compose.yml");
    if let Err(e) = tokio::fs::write(&compose_path, &body.compose_yaml).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("write: {e}")})),
        )
            .into_response();
    }

    let output = tokio::process::Command::new("docker")
        .args(["compose", "-f", &compose_path, "up", "-d"])
        .current_dir(&stack_dir)
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() => Json(serde_json::json!({
            "ok": true,
            "stdout": String::from_utf8_lossy(&out.stdout),
        }))
        .into_response(),
        Ok(out) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": String::from_utf8_lossy(&out.stderr),
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("exec: {e}")})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/agent/files — write (or delete) a file under the agent data dir.
//
// Used by the core to push this agent's Traefik config (static traefik.yml +
// per-service dynamic/*.yml). Paths are RELATIVE to PIER_AGENT_DATA_DIR and
// validated to stay within it (no absolute paths, no `..`), so this endpoint
// can never write outside the agent's data area.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct FileOpRequest {
    /// Path relative to the agent data dir, e.g. "traefik/dynamic/svc.yml".
    path: String,
    #[serde(default)]
    content: String,
    /// When true, delete the file instead of writing.
    #[serde(default)]
    delete: bool,
}

async fn write_file(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<FileOpRequest>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    let rel = std::path::Path::new(&body.path);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::Prefix(_)
            )
        })
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "path must be relative and contain no `..`"})),
        )
            .into_response();
    }
    let target = std::path::Path::new(&state.data_dir).join(rel);

    if body.delete {
        let _ = tokio::fs::remove_file(&target).await;
        return Json(serde_json::json!({"ok": true, "deleted": true})).into_response();
    }

    if let Some(parent) = target.parent() {
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("mkdir: {e}")})),
            )
                .into_response();
        }
    }
    match tokio::fs::write(&target, &body.content).await {
        Ok(()) => Json(serde_json::json!({"ok": true, "path": body.path})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("write: {e}")})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/agent/stop
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct StopRequest {
    stack_name: String,
    /// `docker compose down -v` — also remove the stack's named volumes.
    /// Used by the core on service DELETE; default off keeps "stop" semantics.
    #[serde(default)]
    delete_volumes: bool,
    /// After `down`, remove the stack directory `{data_dir}/stacks/{stack}`.
    /// Used on service DELETE so the agent doesn't accumulate orphan dirs.
    #[serde(default)]
    remove_dir: bool,
}

async fn stop(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<StopRequest>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    let stack_dir = format!("{}/stacks/{}", state.data_dir, body.stack_name);
    let compose_path = format!("{stack_dir}/docker-compose.yml");

    let mut args = vec!["compose", "-f", &compose_path, "down"];
    if body.delete_volumes {
        args.push("-v");
    }
    let output = tokio::process::Command::new("docker")
        .args(&args)
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() => {
            if body.remove_dir {
                // Best-effort: the stack is gone; drop its compose dir too.
                let _ = tokio::fs::remove_dir_all(&stack_dir).await;
            }
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Ok(out) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": String::from_utf8_lossy(&out.stderr),
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("{e}")})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/agent/exec
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ExecRequest {
    container_name: String,
    command: Vec<String>,
}

#[derive(Serialize)]
struct ExecResponse {
    ok: bool,
    exit_code: i32,
    stdout: String,
    stderr: String,
}

async fn exec_cmd(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<ExecRequest>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    let mut args = vec!["exec".to_string(), body.container_name];
    args.extend(body.command);

    let output = tokio::process::Command::new("docker")
        .args(&args)
        .output()
        .await;

    match output {
        Ok(out) => Json(ExecResponse {
            ok: out.status.success(),
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        })
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("{e}")})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Mesh proxy — POST /api/v1/agent/mesh/{op}, GET /api/v1/agent/mesh/preflight
//
// The agent itself never speaks WireGuard. Core sends an op (`apply`,
// `generate_keypair`, …) to the agent; the agent forwards it down to
// pier-net-helper over /run/pier/net.sock and relays the helper's reply
// back over HTTPS. This keeps the privileged code path on the host short
// (helper → root, agent → unprivileged) and uniformly observable in
// Pier's HTTP logs.
//
// Preflight is the one read-only escape hatch: it does NOT round-trip
// through the helper, just checks whether the socket exists. Core uses
// it from the "Enable Mesh" wizard to tell the operator which nodes
// need an install-helper.sh retrofit.
// ---------------------------------------------------------------------------

#[cfg(unix)]
async fn mesh_proxy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(op): Path<String>,
    body: Option<Json<serde_json::Value>>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    // Empty body is acceptable for unit ops (commit/rollback/up/down/status).
    let extra = body.map(|j| j.0).unwrap_or_else(|| serde_json::json!({}));

    // Random id so concurrent core requests don't collide in helper logs.
    // We don't depend on a uuid crate just for this — a 64-bit counter
    // mixed with the request timestamp is enough.
    let id = format!(
        "req-{}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        rand::random::<u32>()
    );

    let body = match helper_client::build_request(&id, &op, &extra) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("bad request: {e:#}")})),
            )
                .into_response();
        }
    };

    match helper_client::call(&body).await {
        Ok(resp) if resp.ok => Json(serde_json::json!({
            "ok": true,
            "result": resp.result.unwrap_or(serde_json::json!({})),
        }))
        .into_response(),
        Ok(resp) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": resp.error.unwrap_or_else(|| "helper returned ok=false with no error".into()),
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("helper unreachable: {e:#}"),
            })),
        )
            .into_response(),
    }
}

#[cfg(not(unix))]
async fn mesh_proxy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(_op): Path<String>,
    _body: Option<Json<serde_json::Value>>,
) -> impl IntoResponse {
    require_auth!(headers, state);
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({
            "ok": false,
            "error": "mesh is Linux-only; this agent is built for a non-unix target",
        })),
    )
        .into_response()
}

#[cfg(unix)]
async fn mesh_preflight(State(state): State<SharedState>, headers: HeaderMap) -> impl IntoResponse {
    require_auth!(headers, state);
    let socket = std::env::var("PIER_NET_HELPER_SOCKET")
        .unwrap_or_else(|_| "/run/pier/net.sock".to_string());

    // Connect, don't stat. A socket can exist and still refuse every
    // caller — that is issue #9, and `Path::exists()` called it healthy.
    use helper_client::Reachability;
    let (helper_available, reason, detail) = match helper_client::probe().await {
        Reachability::Ok => (true, "ok", None),
        Reachability::NotInstalled => (false, "not_installed", None),
        Reachability::PermissionDenied => (
            false,
            "permission_denied",
            Some(format!(
                "{socket} exists but is not accessible — expected root:pier mode 0660. \
                 Check `Group=pier` in /etc/systemd/system/pier-net-helper.service."
            )),
        ),
        Reachability::Other(e) => (false, "other", Some(e)),
    };

    Json(serde_json::json!({
        "helper_available": helper_available,
        "socket_path": socket,
        "reason": reason,
        "detail": detail,
    }))
    .into_response()
}

#[cfg(not(unix))]
async fn mesh_preflight(State(state): State<SharedState>, headers: HeaderMap) -> impl IntoResponse {
    require_auth!(headers, state);
    Json(serde_json::json!({
        "helper_available": false,
        "reason": "other",
        "detail": "mesh is Linux-only; this agent is built for a non-unix target",
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// POST /api/v1/agent/auth/rotate
//
// Core calls this with the CURRENT bearer to swap in a fresh
// long-term token. We overwrite /etc/pier-agent/auth.env (which the
// install script seeded and the systemd unit picks up via
// EnvironmentFile=) and then exit so systemd's Restart=always
// respawns us with the new PIER_AGENT_TOKEN in our environment.
//
// Why exit instead of hot-swapping `state.token`?
//   * `state.token` is held by every in-flight request as `&AgentState`.
//     A mid-request swap would create a race where the SAME request
//     could see both the old and the new value depending on when it
//     reads, since `verify_token` reads the field directly rather than
//     through a guarded accessor. Restarting closes every connection
//     cleanly.
//   * systemd respawn is a well-understood failure mode the operator
//     can already monitor; adding bespoke runtime mutability buys us
//     nothing over it.
//
// Race window: between writing the env file and exit, requests with
// the OLD bearer still authenticate. We delay the exit by ~500ms so
// the rotation response itself reaches core before the process dies;
// if we exited immediately the response might fail at the TCP layer
// even though the rotation succeeded.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RotateRequest {
    new_token: String,
}

async fn auth_rotate(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<RotateRequest>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    let new_token = body.new_token.trim();
    if new_token.is_empty() || !new_token.starts_with("pier_srv_") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "new_token must be a non-empty `pier_srv_…` value",
            })),
        )
            .into_response();
    }

    // Atomic write: dump to a sibling file with 0600, then rename. We
    // can't just append-and-truncate because a crash between truncate
    // and write would leave the agent with no token on next boot.
    let path = "/etc/pier-agent/auth.env";
    let tmp = "/etc/pier-agent/auth.env.new";
    let body = format!("PIER_AGENT_TOKEN={new_token}\n");

    if let Err(e) = tokio::fs::write(tmp, &body).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("write {tmp}: {e}"),
            })),
        )
            .into_response();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) =
            tokio::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o600)).await
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "ok": false,
                    "error": format!("chmod {tmp}: {e}"),
                })),
            )
                .into_response();
        }
    }
    if let Err(e) = tokio::fs::rename(tmp, path).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("rename {tmp} → {path}: {e}"),
            })),
        )
            .into_response();
    }

    // Schedule the respawn just after we return the response. If we
    // exit before the HTTP write finishes, core sees a dropped
    // connection even though the rotation succeeded.
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        tracing::info!("auth rotated — exiting for systemd to respawn with new token");
        std::process::exit(0);
    });

    Json(serde_json::json!({"ok": true})).into_response()
}

// ---------------------------------------------------------------------------
// GET /api/v1/agent/status
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct StatusQuery {
    stack_name: String,
}

async fn stack_status(
    State(state): State<SharedState>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<StatusQuery>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    let compose_path = format!(
        "{}/stacks/{}/docker-compose.yml",
        state.data_dir, q.stack_name
    );

    // Probe the compose file ourselves rather than letting `docker compose`
    // report it: docker's error text embeds the absolute host path, and a
    // missing stack is the client's problem (404), not a server fault (500).
    if let Err(e) = tokio::fs::metadata(&compose_path).await {
        tracing::warn!(stack = %q.stack_name, error = %e, "stack status: compose file unreadable");
        let (status, msg) = stack_status_error(&e);
        return (status, Json(serde_json::json!({ "error": msg }))).into_response();
    }

    let output = tokio::process::Command::new("docker")
        .args(["compose", "-f", &compose_path, "ps", "--format", "json"])
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() => {
            let raw = String::from_utf8_lossy(&out.stdout);
            // docker compose ps --format json outputs one JSON per line
            let containers: Vec<serde_json::Value> = raw
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect();
            Json(serde_json::json!({"ok": true, "containers": containers})).into_response()
        }
        // Both branches below answer with a fixed body: docker's stderr and
        // the spawn error echo the absolute compose path, which must not leak
        // to whoever can reach the agent port. The detail stays in the log.
        Ok(out) => {
            tracing::warn!(
                stack = %q.stack_name,
                stderr = %String::from_utf8_lossy(&out.stderr),
                "stack status: docker compose ps failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "stack status failed" })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::warn!(stack = %q.stack_name, error = %e, "stack status: spawn failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "stack status failed" })),
            )
                .into_response()
        }
    }
}

/// Map a stack-status failure to its HTTP status and body text. The texts are
/// fixed literals because the underlying error (docker's stderr included) can
/// embed the host-absolute compose path — an information leak into the
/// response body; operators get the real detail from `tracing::warn!`.
fn stack_status_error(e: &std::io::Error) -> (StatusCode, &'static str) {
    if e.kind() == std::io::ErrorKind::NotFound {
        (StatusCode::NOT_FOUND, "stack not found")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "stack status failed")
    }
}

// ---------------------------------------------------------------------------
// POST /api/v1/agent/promote
//
// Promotes this agent to a full pier-core. The Core passes in a promotion bundle
// (exported from its database) plus optional parameters. The agent:
//   1. Writes the bundle to its data dir.
//   2. Writes a shell script that downloads pier-core, imports the bundle,
//      installs a systemd unit, stops pier-agent and starts pier.
//   3. Spawns the script detached from the HTTP request and returns 202.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PromoteRequest {
    /// Opaque bundle produced by Core's `GET /api/v1/servers/{id}/promote-bundle`.
    /// We don't validate its structure here — pier-core's `--import-bundle`
    /// CLI does that and fails loudly if the bundle is malformed.
    bundle: serde_json::Value,
    /// Download URL for the pier-core binary. Defaults to GitHub latest release.
    #[serde(default)]
    core_download_url: Option<String>,
    /// Port pier-core should listen on after promotion (default: 8443).
    #[serde(default)]
    core_port: Option<u16>,
}

async fn promote(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(body): Json<PromoteRequest>,
) -> impl IntoResponse {
    require_auth!(headers, state);

    // 1. Write bundle to disk.
    let promote_dir = format!("{}/promote", state.data_dir);
    if let Err(e) = tokio::fs::create_dir_all(&promote_dir).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("mkdir: {e}")})),
        )
            .into_response();
    }
    let bundle_path = format!("{promote_dir}/bundle.json");
    let bundle_text = match serde_json::to_string(&body.bundle) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("bundle serialize: {e}")})),
            )
                .into_response();
        }
    };
    if let Err(e) = tokio::fs::write(&bundle_path, &bundle_text).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("write bundle: {e}")})),
        )
            .into_response();
    }

    // 2. Build and write the promotion shell script.
    let download_url = body.core_download_url.unwrap_or_else(|| {
        "https://github.com/joveptesg/pier/releases/download/latest/pier-linux-amd64".to_string()
    });
    let core_port = body.core_port.unwrap_or(8443);
    let script_path = format!("{promote_dir}/promote.sh");
    let script = promotion_script(&download_url, &bundle_path, core_port);

    if let Err(e) = tokio::fs::write(&script_path, &script).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("write script: {e}")})),
        )
            .into_response();
    }
    // Make the script executable on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ =
            tokio::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).await;
    }

    // 3. Spawn detached. `setsid` detaches from the controlling terminal, and the
    //    final `&` + redirect to a log file ensures the script survives after
    //    pier-agent is killed by its own script.
    let log_path = format!("{promote_dir}/promote.log");
    let spawn_cmd = format!(
        "setsid nohup bash {script_path} >{log_path} 2>&1 </dev/null &",
        script_path = script_path,
        log_path = log_path
    );
    let spawn = tokio::process::Command::new("bash")
        .arg("-c")
        .arg(&spawn_cmd)
        .spawn();
    match spawn {
        Ok(_) => {
            tracing::info!("Promotion started; see {log_path} on the target server for progress");
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "ok": true,
                    "message": "Promotion started. Agent will stop itself and pier-core will take over.",
                    "log_path": log_path,
                    "bundle_path": bundle_path,
                    "script_path": script_path,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("spawn: {e}")})),
        )
            .into_response(),
    }
}

/// Build the self-contained promotion shell script. No interpolation beyond
/// the inputs — keep it portable and debuggable.
fn promotion_script(download_url: &str, bundle_path: &str, core_port: u16) -> String {
    format!(
        r#"#!/bin/bash
set -e
LOG() {{ echo "[$(date '+%F %T')] $*"; }}

LOG "=== pier-agent → pier-core promotion ==="

CORE_URL="{download_url}"
BUNDLE="{bundle_path}"
CORE_DATA_DIR="/var/lib/pier"
CORE_PORT="{core_port}"

mkdir -p /opt/pier/bin "$CORE_DATA_DIR"
LOG "Downloading pier-core from $CORE_URL"
if ! curl -fsSL -o /opt/pier/bin/pier "$CORE_URL"; then
    LOG "ERROR: download failed"
    exit 1
fi
chmod +x /opt/pier/bin/pier

LOG "Importing bundle into fresh database"
PIER_DATA_DIR="$CORE_DATA_DIR" /opt/pier/bin/pier --import-bundle "$BUNDLE"

LOG "Writing systemd unit for pier-core"
cat >/etc/systemd/system/pier.service <<'UNIT'
[Unit]
Description=Pier
After=network.target docker.service
Requires=docker.service

[Service]
Type=simple
Environment="PIER_DATA_DIR=/var/lib/pier"
Environment="PIER_PORT={core_port}"
Environment="RUST_LOG=info"
ExecStart=/opt/pier/bin/pier
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable pier

LOG "Stopping pier-agent"
systemctl stop pier-agent || true

LOG "Starting pier-core on port $CORE_PORT"
systemctl start pier

LOG "Promotion complete. Visit http://$(hostname -I | awk '{{print $1}}'):$CORE_PORT to create an admin user."
"#
    )
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    // Install the process-wide rustls crypto provider before any TLS use.
    // `.ok()` because a second install (e.g. in tests) is harmless.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Refuse to run without a bearer token rather than warning and continuing.
    // Every route but /health is gated by `verify_token`, and the enrollment
    // script opens this port on the host firewall, so a tokenless agent would
    // be an unauthenticated `/api/v1/agent/exec` reachable from anywhere. A
    // systemd crashloop is loud and fixable; the old behavior was silent.
    let token = std::env::var("PIER_AGENT_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        anyhow::bail!(
            "PIER_AGENT_TOKEN is not set — refusing to start. Without it the agent \
             would accept any request on /api/v1/agent/* (including /exec). The \
             installer writes this to /etc/pier-agent/auth.env, which the systemd \
             unit loads via EnvironmentFile=; check that the file exists and is readable."
        );
    }

    let port: u16 = std::env::var("PIER_AGENT_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3001);

    let data_dir =
        std::env::var("PIER_AGENT_DATA_DIR").unwrap_or_else(|_| "/var/lib/pier-agent".into());
    tokio::fs::create_dir_all(&data_dir).await?;

    // TLS: load (or generate) the agent's self-signed cert. The installer
    // normally pre-generates it via openssl so the leaf fingerprint is known
    // to core at handshake time; we generate one here only as a fallback.
    let tls_dir =
        std::env::var("PIER_AGENT_TLS_DIR").unwrap_or_else(|_| "/etc/pier-agent/tls".into());
    let agent_tls = tls::load_or_generate(std::path::Path::new(&tls_dir)).await?;
    tracing::info!("Agent TLS leaf fingerprint: {}", agent_tls.fingerprint);

    let docker = Docker::connect_with_local_defaults()
        .map_err(|e| anyhow::anyhow!("Docker connect failed: {e}"))?;

    let state = Arc::new(AgentState {
        token,
        docker,
        data_dir,
        tls_fingerprint: agent_tls.fingerprint.clone(),
        shell_runs: Arc::new(RwLock::new(HashMap::new())),
    });

    // Periodically drop finished shell runs from the in-memory registry.
    // Core has already persisted them by then; keeping a 5-minute grace
    // window covers a transient core restart that hasn't pulled the final
    // snapshot yet.
    shell::start_gc_loop(state.clone());

    // Persistent CPU sampler. `sysinfo` needs two samples ≥200ms apart to
    // compute a non-zero CPU delta, so the fresh `System` in `metrics()` would
    // otherwise always report 0.0%. This keeps one `System` alive and caches
    // the latest reading for the `/metrics` handler.
    spawn_cpu_sampler();
    spawn_heartbeat_push(state.clone());

    let app = Router::new()
        // Public health endpoint
        .route("/health", get(health))
        // Authenticated endpoints
        .route("/metrics", get(metrics))
        .route("/api/v1/agent/tls/fingerprint", get(tls_fingerprint))
        .route("/api/v1/agent/deploy", post(deploy))
        .route("/api/v1/agent/files", post(write_file))
        .route("/api/v1/agent/stop", post(stop))
        .route("/api/v1/agent/exec", post(exec_cmd))
        .route("/api/v1/agent/status", get(stack_status))
        .route("/api/v1/agent/promote", post(promote))
        // Mesh: thin proxy into pier-net-helper. {op} is the helper op
        // name (install_wireguard, apply, …). Preflight is a read-only
        // check that doesn't round-trip through the helper.
        .route("/api/v1/agent/mesh/preflight", get(mesh_preflight))
        .route("/api/v1/agent/mesh/{op}", post(mesh_proxy))
        // Token rotation. Core posts the new long-term token; the
        // agent rewrites /etc/pier-agent/auth.env and exits so systemd
        // respawns it with the new env var. Auth header is the OLD
        // token — once we exit, that token is invalidated on core too.
        .route("/api/v1/agent/auth/rotate", post(auth_rotate))
        // Ad-hoc shell runner. Core POSTs a command and polls /shell/{id}
        // until status is terminal. No WS — keeps the agent's dependency
        // surface small and the protocol HTTP-cacheable.
        .route("/api/v1/agent/shell", post(shell::start_run))
        .route("/api/v1/agent/shell/{run_id}", get(shell::get_run))
        .route(
            "/api/v1/agent/shell/{run_id}/cancel",
            post(shell::cancel_run),
        )
        // Read-only gate (PIER_AGENT_READONLY=1): every write-face route
        // above answers 403 once enabled, read routes below stay open.
        // `route_layer` only covers routes registered BEFORE it, hence the
        // ordering — writes first, then the layer, then reads. The layer is
        // given the state explicitly (`from_fn_with_state`) because it
        // extracts `State<SharedState>`, and it must be built before the
        // `.with_state(state)` move below.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            readonly_guard,
        ))
        // Read-only routes, deliberately after the guard: all-containers
        // listing (new), plus the read endpoints already declared above
        // only incidentally — GETs pass through `is_blocked_write` untouched.
        .route("/api/v1/agent/containers", get(list_all_containers))
        .with_state(state);

    // `[::]:PORT` binds both IPv4 and IPv6 on Linux by default
    // (IPV6_V6ONLY=0). Without this, an IPv6-only host running this
    // agent can't accept core's API calls — they'd never reach the
    // listener. Operators who need v4-only can override with
    // PIER_AGENT_BIND=0.0.0.0 below.
    let bind_host = std::env::var("PIER_AGENT_BIND").unwrap_or_else(|_| "[::]".to_string());
    let addr = format!("{bind_host}:{port}");
    let sock_addr: std::net::SocketAddr = addr
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address {addr:?}: {e}"))?;
    tracing::info!("Pier Agent listening on https://{addr}");

    // HTTPS only: core pins the leaf fingerprint, so the channel is both
    // encrypted and authenticated against cert swaps.
    axum_server::bind_rustls(sock_addr, agent_tls.config)
        .serve(app.into_make_service())
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOK: &str = "pier_srv_0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn normalizes_core_url() {
        assert_eq!(normalized_core_url(None), None);
        assert_eq!(normalized_core_url(Some("   ")), None);
        assert_eq!(
            normalized_core_url(Some(" https://100.64.0.4:8000/ ")),
            Some("https://100.64.0.4:8000".to_string())
        );
    }

    fn hdrs(auth: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(a) = auth {
            h.insert("authorization", a.parse().unwrap());
        }
        h
    }

    #[test]
    fn accepts_the_configured_token() {
        assert!(token_matches(&hdrs(Some(&format!("Bearer {TOK}"))), TOK));
        // A bare token with no `Bearer ` prefix is accepted too — the
        // `strip_prefix(..).unwrap_or(v)` fallback. Kept deliberately.
        assert!(token_matches(&hdrs(Some(TOK)), TOK));
    }

    #[test]
    fn rejects_wrong_tokens() {
        let mut same_len = TOK.to_string();
        same_len.pop();
        same_len.push('X');

        assert!(!token_matches(
            &hdrs(Some(&format!("Bearer {same_len}"))),
            TOK
        ));
        assert!(!token_matches(&hdrs(Some("Bearer short")), TOK));
        assert!(!token_matches(
            &hdrs(Some(&format!("Bearer {TOK}more"))),
            TOK
        ));
        assert!(!token_matches(&hdrs(None), TOK));
    }

    #[test]
    fn stack_status_error_maps_not_found_to_404_without_path() {
        let (status, msg) = stack_status_error(&std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(msg, "stack not found");
        assert!(!msg.contains("/opt/") && !msg.contains(".yml"));
    }

    #[test]
    fn stack_status_error_maps_other_io_errors_to_500_fixed_text() {
        let (status, msg) =
            stack_status_error(&std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(msg, "stack status failed");
        assert!(!msg.contains("/opt/") && !msg.contains(".yml"));
    }

    /// Regression: an unconfigured token must authenticate nothing. `main`
    /// refuses to start in this state, but if that guard is ever bypassed an
    /// empty token must not match an empty bearer and open `/exec` to anyone.
    #[test]
    fn empty_configured_token_authenticates_nothing() {
        for header in ["", "Bearer ", "Bearer", "anything at all"] {
            assert!(
                !token_matches(&hdrs(Some(header)), ""),
                "empty token accepted header {header:?}"
            );
        }
        assert!(!token_matches(&hdrs(None), ""));
    }

    // -----------------------------------------------------------------------
    // Read-only mode: the 403 decision is `is_blocked_write` (pure, no
    // Router/docker needed) plus the middleware wrapper's auth-first order.
    // -----------------------------------------------------------------------

    use axum::http::Method;

    const WRITE_ROUTES: &[(&str, &str)] = &[
        ("POST", "/api/v1/agent/deploy"),
        ("POST", "/api/v1/agent/stop"),
        ("POST", "/api/v1/agent/promote"),
        ("POST", "/api/v1/agent/files"),
        ("POST", "/api/v1/agent/exec"),
        ("POST", "/api/v1/agent/shell"),
        ("POST", "/api/v1/agent/shell/abc123/cancel"),
        ("POST", "/api/v1/agent/mesh/apply"),
        ("POST", "/api/v1/agent/auth/rotate"),
    ];

    const READ_ROUTES: &[(&str, &str)] = &[
        ("GET", "/health"),
        ("GET", "/metrics"),
        ("GET", "/api/v1/agent/status"),
        ("GET", "/api/v1/agent/containers"),
        ("GET", "/api/v1/agent/shell/abc123"),
        ("GET", "/api/v1/agent/mesh/preflight"),
        ("GET", "/api/v1/agent/tls/fingerprint"),
    ];

    #[test]
    fn readonly_blocks_every_write_route() {
        for (method, path) in WRITE_ROUTES {
            assert!(
                is_blocked_write(&Method::from_bytes(method.as_bytes()).unwrap(), path),
                "{method} {path} should be blocked in read-only mode"
            );
        }
    }

    #[test]
    fn readonly_leaves_read_routes_open() {
        for (method, path) in READ_ROUTES {
            assert!(
                !is_blocked_write(&Method::from_bytes(method.as_bytes()).unwrap(), path),
                "{method} {path} must stay available in read-only mode"
            );
        }
        // Non-POST on a write-face path is never blocked either — the gate
        // is method+path, not path alone.
        assert!(!is_blocked_write(&Method::GET, "/api/v1/agent/deploy"));
    }

    #[test]
    fn readonly_flag_is_literal_one_only() {
        assert!(readonly_from_value(Ok("1".to_string())));
        for v in ["0", "true", "", "yes", "2", " 1", "on", "TRUE"] {
            assert!(
                !readonly_from_value(Ok(v.to_string())),
                "PIER_AGENT_READONLY={v:?} must NOT enable read-only"
            );
        }
        assert!(!readonly_from_value(Err(std::env::VarError::NotPresent)));
    }

    /// Read-only OFF must be a total no-op: the middleware wraps the whole
    /// router, so anything but `Allow` here would 403 stock hosts' writes and
    /// 401 their public `/health` checks.
    #[test]
    fn guard_decision_is_noop_when_readonly_off() {
        for (method, path) in WRITE_ROUTES.iter().chain(READ_ROUTES) {
            let m = Method::from_bytes(method.as_bytes()).unwrap();
            for authenticated in [false, true] {
                assert_eq!(
                    guard_decision(false, authenticated, &m, path),
                    GuardDecision::Allow,
                    "read-only off: {method} {path} must not be gated"
                );
            }
        }
    }

    /// Auth runs FIRST on write-face requests: an unauthenticated caller sees
    /// the same 401 as with read-only off, and only an authenticated one gets
    /// the 403. A 403 to a stranger would advertise this host as read-only.
    #[test]
    fn guard_decision_auth_precedes_403() {
        let method = Method::POST;
        let path = "/api/v1/agent/deploy";
        // Pure decision, using the same token_matches the middleware uses.
        let ok = token_matches(&hdrs(Some(&format!("Bearer {TOK}"))), TOK);
        let bad = token_matches(&hdrs(Some("Bearer wrong")), TOK);
        let none = token_matches(&hdrs(None), TOK);
        assert_eq!(
            guard_decision(true, none, &method, path),
            GuardDecision::Unauthorized
        );
        assert_eq!(
            guard_decision(true, bad, &method, path),
            GuardDecision::Unauthorized
        );
        assert_eq!(
            guard_decision(true, ok, &method, path),
            GuardDecision::Forbidden
        );
    }

    /// Even when armed, read-face traffic passes through — `/health` stays
    /// public and the other reads reach their handlers' own auth checks.
    #[test]
    fn guard_decision_leaves_read_face_open_when_armed() {
        for (method, path) in READ_ROUTES {
            let m = Method::from_bytes(method.as_bytes()).unwrap();
            for authenticated in [false, true] {
                assert_eq!(
                    guard_decision(true, authenticated, &m, path),
                    GuardDecision::Allow,
                    "read-only on: {method} {path} must stay open"
                );
            }
        }
    }

    /// Contract: `/api/v1/agent/containers` must serialize exactly the six
    /// keys core's local branch emits, with `names` joined into a string and
    /// `state` lowercased to match the UI's `c.state === 'running'` check.
    /// Core relays the agent's JSON straight to the UI, so any drift here
    /// is a wire-contract break, not a cosmetic one.
    #[test]
    fn containers_json_matches_core_local_shape() {
        let summary = bollard::models::ContainerSummary {
            id: Some("abc123".to_string()),
            names: Some(vec!["/stack-web-1".to_string(), "stack-web-1".to_string()]),
            image: Some("nginx:1.27".to_string()),
            state: Some(bollard::models::ContainerSummaryStateEnum::RUNNING),
            status: Some("Up 2 hours".to_string()),
            ..Default::default()
        };
        let item = container_item_json(&summary);
        assert_eq!(
            item,
            serde_json::json!({
                "id": "abc123",
                "names": "/stack-web-1, stack-web-1",
                "image": "nginx:1.27",
                "state": "running",
                "status": "Up 2 hours",
                "project": "",
            })
        );
        // Field order is irrelevant on the wire (serde_json's default map is
        // sorted), but the key SET must be exact — pin the six names, no
        // more, no fewer.
        let mut keys: Vec<&str> = item
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["id", "image", "names", "project", "state", "status"]);
        // Empty summary degrades to empty strings, never null/array — the
        // remote branch must mirror the local branch's unwraps exactly.
        let empty = container_item_json(&bollard::models::ContainerSummary::default());
        assert_eq!(empty["names"], serde_json::json!(""));
        assert!(empty["names"].is_string());
        // Unknown state must be the same sentinel the canonical core lister
        // uses ("unknown"), not "none" or the Debug string "Some(EMPTY)".
        assert_eq!(empty["state"], serde_json::json!("unknown"));
    }

    #[test]
    fn container_json_project_empty_without_compose_label() {
        let mut labels = std::collections::HashMap::new();
        labels.insert("helper".to_string(), "x".to_string());
        let summary = bollard::models::ContainerSummary {
            labels: Some(labels),
            ..Default::default()
        };
        let item = container_item_json(&summary);
        assert_eq!(item["project"], serde_json::json!(""));
        assert!(item["project"].is_string());
    }

    #[test]
    fn container_json_project_from_compose_label() {
        let mut labels = std::collections::HashMap::new();
        labels.insert(
            "com.docker.compose.project".to_string(),
            "brain".to_string(),
        );
        let summary = bollard::models::ContainerSummary {
            labels: Some(labels),
            ..Default::default()
        };
        assert_eq!(
            container_item_json(&summary)["project"],
            serde_json::json!("brain")
        );
    }
}
