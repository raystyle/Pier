use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::docker;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct CreateStackRequest {
    pub name: String,
    pub yaml: String,
}

#[derive(Deserialize)]
pub struct UpdateStackRequest {
    #[serde(default)]
    pub server_id: Option<String>,
    pub yaml: String,
    /// When true, apply the new YAML to the running stack (writes compose + .env
    /// to disk and runs `docker compose up`). Defaults to false — same opt-in
    /// semantics as `PUT /api/v1/resources/{id}/env`.
    #[serde(default)]
    pub redeploy: bool,
}

/// GET /api/v1/stacks
pub async fn list(State(state): State<SharedState>) -> AppResult<impl IntoResponse> {
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;

    let mut stmt = db.prepare(
        "SELECT id, name, compose_content, status, created_at, server_id FROM services WHERE service_type = 'compose'"
    )?;

    let stacks: Vec<serde_json::Value> = stmt
        .query_map([], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "name": row.get::<_, String>(1)?,
                "has_yaml": row.get::<_, Option<String>>(2)?.is_some(),
                "status": row.get::<_, String>(3)?,
                "created_at": row.get::<_, String>(4)?,
                "server_id": row.get::<_, Option<String>>(5)?,
            }))
        })?
        .filter_map(|r| r.ok())
        .collect();

    Ok(Json(stacks))
}

/// POST /api/v1/stacks
pub async fn create(
    State(state): State<SharedState>,
    Json(body): Json<CreateStackRequest>,
) -> AppResult<impl IntoResponse> {
    if body.name.trim().is_empty() || body.yaml.trim().is_empty() {
        return Err(AppError::BadRequest(crate::i18n::te(
            "errors.compose.name_and_yaml_required",
        )));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;

    db.execute(
        "INSERT INTO services (id, name, service_type, compose_content, status)
         VALUES (?1, ?2, 'compose', ?3, 'created')",
        rusqlite::params![id, body.name.trim(), body.yaml],
    )?;

    Ok(Json(serde_json::json!({"ok": true, "id": id})))
}

/// GET /api/v1/stacks/:id
pub async fn get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;

    let result = db.query_row(
        "SELECT id, name, compose_content, status, server_id FROM services WHERE id = ?1 AND service_type = 'compose'",
        [&id],
        |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "name": row.get::<_, String>(1)?,
                "yaml": row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                "status": row.get::<_, String>(3)?,
                "server_id": row.get::<_, Option<String>>(4)?,
            }))
        },
    ).map_err(|_| AppError::NotFound(crate::i18n::te_args("errors.compose.stack_not_found", &[("id", &id)])))?;

    Ok(Json(result))
}

/// PUT /api/v1/stacks/:id — update a compose stack's YAML, optionally redeploying.
///
/// Mirrors `create_compose`: Pier identity labels are injected into the stored
/// YAML so container discovery (Logs tab, port-sync, recreate, proxy) keeps
/// working — the previous handler wrote the raw YAML and stripped them. With
/// `redeploy: true` the change is applied to the running stack (writes compose +
/// `.env` to disk, runs `docker compose up`, re-syncs ports); the default
/// `false` only persists to the DB, matching `PUT /env` semantics.
pub async fn update(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateStackRequest>,
) -> AppResult<impl IntoResponse> {
    // Fetch the target compose service first, so we have its name (for the stack
    // dir) and catalog_id (for label injection), and a clean 404 if it doesn't
    // exist or isn't a compose service.
    let (name, catalog_id, server_id): (String, Option<String>, Option<String>) = {
        let db = state
            .db
            .lock()
            .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
        db.query_row(
            "SELECT name, catalog_id, server_id FROM services WHERE id = ?1 AND service_type = 'compose'",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|_| {
            AppError::NotFound(crate::i18n::te_args(
                "errors.compose.stack_not_found",
                &[("id", &id)],
            ))
        })?
    };

    // `server_id` is tri-state: absent (`None`) leaves the column untouched;
    // blank-after-trim unbinds (writes NULL) — the old `filter(!is_empty)`
    // dropped that case entirely, so unbind could never happen; a real id is
    // validated against `servers` before binding.
    if let Some(raw_server_id) = body.server_id.as_deref() {
        let bound = normalize_server_id(raw_server_id);
        let db = state
            .db
            .lock()
            .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
        if let Some(server_id) = bound {
            let exists = db
                .query_row("SELECT 1 FROM servers WHERE id = ?1", [server_id], |_| {
                    Ok(())
                })
                .is_ok();
            if !exists {
                return Err(AppError::BadRequest(crate::i18n::te_args(
                    "errors.servers.server_not_found",
                    &[("id", server_id)],
                )));
            }
        }
        db.execute(
            "UPDATE services SET server_id = ?1, updated_at = datetime('now')
             WHERE id = ?2 AND service_type = 'compose'",
            rusqlite::params![bound, &id],
        )?;
    }

    // Inject Pier identity labels (idempotent) so discovery can correlate this
    // stack's containers by pier.service.id. Without this a PUT strips the labels
    // create_compose added, breaking the Logs tab / port-sync / recreate.
    let yaml = crate::deploy::inject_pier_labels(
        &body.yaml,
        &id,
        catalog_id.as_deref().unwrap_or("docker-compose"),
    );

    // Persist the labeled YAML.
    {
        let db = state
            .db
            .lock()
            .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
        db.execute(
            "UPDATE services SET compose_content = ?1, updated_at = datetime('now')
             WHERE id = ?2 AND service_type = 'compose'",
            rusqlite::params![yaml, id],
        )?;
    }

    if !body.redeploy {
        // DB + labels persisted; running container left untouched (same opt-out
        // semantics as PUT /env with redeploy:false).
        return Ok(Json(serde_json::json!({"ok": true})));
    }

    // Apply to the running stack. The stack name is the raw `services.name` —
    // the same value `deploy` passes and the same one the stack directory on
    // disk is named after (`data/stacks/<name>`, see
    // `docker::compose::stacks_dir`). The old `pier-{slug}` here was the odd one
    // out: it derived a *different* directory and a different compose project,
    // so a redeploy recreated the containers `deploy` had brought up instead of
    // updating them (and left the real stack dir untouched).
    let stack_name = name.clone();

    let auth_map = state
        .db
        .lock()
        .ok()
        .and_then(|db| docker::auth::auth_map_for_service(&db, &id).ok())
        .unwrap_or_default();
    let auth = if auth_map.is_empty() {
        None
    } else {
        Some(auth_map)
    };

    // Same routing as `deploy`. Local path: deploy_service_stack materializes
    // .env + docker-compose.yml on disk and runs `docker compose up`, so DB and
    // disk end up consistent. Remote path: the agent channel
    // (`resources::deploy_to_target`, which also injects mesh `extra_hosts`).
    let result = if routes_to_local(server_id.as_deref()) {
        docker::deploy_service_stack(&state, &id, &stack_name, &yaml, auth)
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("Redeploy failed: {e}")))
    } else {
        let conn =
            crate::api::servers::get_server_info(&state, server_id.as_deref().unwrap_or_default())?;
        crate::api::resources::deploy_to_target(&state, &conn, &id, &stack_name, &yaml, auth, None)
            .await
    };
    if result.is_ok() {
        // Record the real docker-compose container name and re-sync ports so the
        // Logs tab and API reflect the updated stack.
        crate::deploy::persist_container_name(&state, &id, &stack_name).await;
        crate::deploy::update_ports_from_compose(&state, &id, &yaml);
    }
    let status = if result.is_ok() { "running" } else { "failed" };
    {
        let db = state
            .db
            .lock()
            .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
        let _ = db.execute(
            "UPDATE services SET status = ?1, updated_at = datetime('now') WHERE id = ?2",
            rusqlite::params![status, id],
        );
    }
    result?;

    Ok(Json(serde_json::json!({"ok": true, "redeployed": true})))
}

/// POST /api/v1/stacks/:id/deploy
pub async fn deploy(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let (name, yaml, server_id) = {
        let db = state
            .db
            .lock()
            .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
        db.query_row(
            "SELECT name, compose_content, server_id FROM services WHERE id = ?1 AND service_type = 'compose'",
            [&id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .map_err(|_| {
            AppError::NotFound(crate::i18n::te_args(
                "errors.compose.stack_not_found",
                &[("id", &id)],
            ))
        })?
    };

    let yaml =
        yaml.ok_or_else(|| AppError::BadRequest(crate::i18n::te("errors.compose.stack_no_yaml")))?;

    let auth_map = state
        .db
        .lock()
        .ok()
        .and_then(|db| docker::auth::auth_map_for_service(&db, &id).ok())
        .unwrap_or_default();
    let auth = if auth_map.is_empty() {
        None
    } else {
        Some(auth_map)
    };

    // Route by the stack's binding: a stack bound to a remote server runs its
    // compose there, over the agent channel. Running it in-process regardless of
    // `server_id` was the core bug — the absolute stack dir resolved locally
    // doesn't exist for a stack that lives on another host (HTTP 500).
    let output = if routes_to_local(server_id.as_deref()) {
        docker::deploy_service_stack(&state, &id, &name, &yaml, auth).await?
    } else {
        let conn =
            crate::api::servers::get_server_info(&state, server_id.as_deref().unwrap_or_default())?;
        crate::api::resources::deploy_to_target(&state, &conn, &id, &name, &yaml, auth, None)
            .await?
    };

    // Populate port_allocations / services.port from the compose `ports:` so
    // this standalone stack reports its ports like every other deploy path.
    crate::deploy::update_ports_from_compose(&state, &id, &yaml);

    // Update status
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
    let _ = db.execute(
        "UPDATE services SET status = 'running', updated_at = datetime('now') WHERE id = ?1",
        [&id],
    );

    Ok(Json(serde_json::json!({"ok": true, "output": output})))
}

/// POST /api/v1/stacks/:id/down
pub async fn down(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let name = {
        let db = state
            .db
            .lock()
            .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
        db.query_row(
            "SELECT name FROM services WHERE id = ?1 AND service_type = 'compose'",
            [&id],
            |row| row.get::<_, String>(0),
        )
        .map_err(|_| {
            AppError::NotFound(crate::i18n::te_args(
                "errors.compose.stack_not_found",
                &[("id", &id)],
            ))
        })?
    };

    let output = docker::compose::down_stack(&name, &state.config).await?;

    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
    let _ = db.execute(
        "UPDATE services SET status = 'stopped', updated_at = datetime('now') WHERE id = ?1",
        [&id],
    );

    Ok(Json(serde_json::json!({"ok": true, "output": output})))
}

/// DELETE /api/v1/stacks/:id
pub async fn remove(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let name = {
        let db = state
            .db
            .lock()
            .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
        db.query_row(
            "SELECT name FROM services WHERE id = ?1 AND service_type = 'compose'",
            [&id],
            |row| row.get::<_, String>(0),
        )
        .map_err(|_| {
            AppError::NotFound(crate::i18n::te_args(
                "errors.compose.stack_not_found",
                &[("id", &id)],
            ))
        })?
    };

    // Drop the stack's Traefik router with it — left behind, Traefik keeps
    // routing the host and renewing its certificate forever.
    let _ = crate::proxy::config::remove_domain_config(&state.config.data_dir, &id);

    // Down first, ignore errors
    let _ = docker::compose::down_stack(&name, &state.config).await;
    let _ = docker::compose::remove_stack(&name, &state.config).await;

    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
    db.execute("DELETE FROM services WHERE id = ?1", [&id])?;

    Ok(Json(serde_json::json!({"ok": true, "action": "removed"})))
}

/// Does this stack run its compose on *this* core?
///
/// `services.server_id` is tri-state: NULL/blank (never bound), the literal
/// `local` (bound to core), or a `servers.id` (bound to that agent). Only the
/// first two keep the in-process docker path; anything else must go over the
/// agent channel.
fn routes_to_local(server_id: Option<&str>) -> bool {
    matches!(server_id.map(str::trim), None | Some("") | Some("local"))
}

/// Trim a request-body `server_id` into the value written to `services.server_id`:
/// blank after trim means unbind (SQL NULL), otherwise bind the trimmed id.
fn normalize_server_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

#[cfg(test)]
mod tests {
    use super::{normalize_server_id, routes_to_local};

    #[test]
    fn normalize_server_id_maps_blank_to_unbind() {
        assert_eq!(normalize_server_id(""), None);
        assert_eq!(normalize_server_id("   "), None);
        assert_eq!(normalize_server_id("\t\n"), None);
    }

    #[test]
    fn normalize_server_id_keeps_and_trims_binding() {
        assert_eq!(normalize_server_id("srv-1"), Some("srv-1"));
        assert_eq!(normalize_server_id("  srv-1 "), Some("srv-1"));
    }

    #[test]
    fn routes_to_local_for_unbound_and_local_bindings() {
        // Unbound (NULL / blank) and the `local` sentinel keep the in-process
        // docker path — pier-map / ch-mcp deploy on core exactly as before.
        assert!(routes_to_local(None));
        assert!(routes_to_local(Some("")));
        assert!(routes_to_local(Some("   ")));
        assert!(routes_to_local(Some("local")));
        assert!(routes_to_local(Some(" local ")));
    }

    #[test]
    fn routes_to_agent_for_real_server_binding() {
        // A real `servers.id` must NOT run docker compose on core.
        assert!(!routes_to_local(Some("srv-1")));
        assert!(!routes_to_local(Some(
            "0d1a3f7e-2b44-4c8e-9f11-5a6b7c8d9e0f"
        )));
    }
}
