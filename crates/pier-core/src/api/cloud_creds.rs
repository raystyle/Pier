//! Cloud provider credentials (multi-cloud PaaS line, ADR pier-multi-cloud-paas).
//!
//! One row per (provider, label). Secrets are encrypted with the app key —
//! same mechanism as `registry_credentials`. A `fingerprint` (sha256 prefix
//! 8) is the only value-derived datum ever returned; the plaintext secret
//! never leaves this module.
//!
//! Providers today: `aws` (#12), `aliyun` (#9), `tencent` (#10), `cloudflare`
//! (#11). DNS five-source (#13) reuses cloudflare rows. Access tiers follow
//! the ADR model: `read` (default) / `write` / `destructive`.

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

pub const PROVIDERS: &[&str] = &["aws", "aliyun", "tencent", "cloudflare", "vault"];
pub const TIERS: &[&str] = &["read", "write", "destructive"];

#[derive(Deserialize)]
pub struct ListQuery {
    /// Filter by provider; absent = all.
    pub provider: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateCloudCredentialRequest {
    pub provider: String,
    pub label: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub options: Option<serde_json::Value>,
    #[serde(default = "default_tier")]
    pub tier: String,
}

fn default_tier() -> String {
    "read".to_string()
}

#[derive(Deserialize)]
pub struct UpdateCloudCredentialRequest {
    pub secret_key: Option<String>,
    pub region: Option<String>,
    pub options: Option<serde_json::Value>,
    pub tier: Option<String>,
}

fn secret_fingerprint(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(secret.as_bytes());
    format!("{:x}", digest)[..8].to_string()
}

/// GET /api/v1/cloud/credentials[?provider=aws]
pub async fn list(
    State(state): State<SharedState>,
    Query(q): Query<ListQuery>,
) -> AppResult<impl IntoResponse> {
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;

    let sql = "SELECT id, provider, label, access_key, region, tier, fingerprint, options_json, created_at, updated_at
             FROM cloud_credentials
             WHERE (?1 IS NULL OR provider = ?1)
             ORDER BY provider, label";
    let mut stmt = db.prepare(sql)?;
    let rows: Vec<serde_json::Value> = stmt
        .query_map([&q.provider], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "provider": row.get::<_, String>(1)?,
                "label": row.get::<_, String>(2)?,
                "access_key": row.get::<_, String>(3)?,
                "region": row.get::<_, Option<String>>(4)?,
                "tier": row.get::<_, String>(5)?,
                "fingerprint": row.get::<_, String>(6)?,
                "options": row.get::<_, Option<String>>(7)?.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()),
                "created_at": row.get::<_, String>(8)?,
                "updated_at": row.get::<_, String>(9)?,
            }))
        })?
        .filter_map(|r| r.ok())
        .collect();

    Ok(Json(rows))
}

/// POST /api/v1/cloud/credentials
pub async fn create(
    State(state): State<SharedState>,
    Json(body): Json<CreateCloudCredentialRequest>,
) -> AppResult<impl IntoResponse> {
    let provider = body.provider.trim().to_lowercase();
    let label = body.label.trim();
    let access_key = body.access_key.trim();
    if !PROVIDERS.contains(&provider.as_str()) {
        return Err(AppError::BadRequest(format!(
            "provider must be one of {PROVIDERS:?}"
        )));
    }
    if label.is_empty() || access_key.is_empty() || body.secret_key.is_empty() {
        return Err(AppError::BadRequest(crate::i18n::te(
            "errors.registries.fields_required",
        )));
    }
    if !TIERS.contains(&body.tier.as_str()) {
        return Err(AppError::BadRequest(format!(
            "tier must be one of {TIERS:?}"
        )));
    }

    let key = crypto::get_secret_key();
    let secret_enc = crypto::encrypt(&body.secret_key, &key)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("encrypt secret: {e}")))?;
    let options_json = body
        .options
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| AppError::BadRequest(format!("options not serializable: {e}")))?;

    let id = uuid::Uuid::new_v4().to_string();
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
    db.execute(
        "INSERT INTO cloud_credentials
         (id, provider, label, access_key, secret_enc, options_json, region, tier, fingerprint)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            id,
            provider,
            label,
            access_key,
            secret_enc,
            options_json,
            body.region,
            body.tier,
            secret_fingerprint(&body.secret_key),
        ],
    )
    .map_err(|e| AppError::BadRequest(format!("label already used for this provider: {e}")))?;

    Ok((
        axum::http::StatusCode::CREATED,
        Json(serde_json::json!({
            "id": id,
            "provider": provider,
            "label": label,
            "fingerprint": secret_fingerprint(&body.secret_key),
        })),
    ))
}

/// PUT /api/v1/cloud/credentials/{id}
pub async fn update(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateCloudCredentialRequest>,
) -> AppResult<impl IntoResponse> {
    if let Some(tier) = &body.tier {
        if !TIERS.contains(&tier.as_str()) {
            return Err(AppError::BadRequest(format!(
                "tier must be one of {TIERS:?}"
            )));
        }
    }

    let key = crypto::get_secret_key();
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;

    // Secret rotation re-encrypts and refreshes the fingerprint in one pass.
    if let Some(secret) = &body.secret_key {
        if secret.is_empty() {
            return Err(AppError::BadRequest("secret_key must not be empty".into()));
        }
        let secret_enc = crypto::encrypt(secret, &key)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("encrypt secret: {e}")))?;
        db.execute(
            "UPDATE cloud_credentials
             SET secret_enc = ?1, fingerprint = ?2, updated_at = datetime('now')
             WHERE id = ?3",
            rusqlite::params![secret_enc, secret_fingerprint(secret), id],
        )
        .map_err(|e| AppError::BadRequest(format!("update: {e}")))?;
    }
    if body.region.is_some() || body.options.is_some() || body.tier.is_some() {
        let options_json = body
            .options
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| AppError::BadRequest(format!("options not serializable: {e}")))?;
        db.execute(
            "UPDATE cloud_credentials
             SET region = COALESCE(?1, region),
                 options_json = COALESCE(?2, options_json),
                 tier = COALESCE(?3, tier),
                 updated_at = datetime('now')
             WHERE id = ?4",
            rusqlite::params![body.region, options_json, body.tier, id],
        )
        .map_err(|e| AppError::BadRequest(format!("update: {e}")))?;
    }

    Ok(Json(serde_json::json!({"id": id, "updated": true})))
}

/// DELETE /api/v1/cloud/credentials/{id}
pub async fn remove(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
    let n = db.execute("DELETE FROM cloud_credentials WHERE id = ?1", [&id])?;
    if n == 0 {
        return Err(AppError::NotFound("credential not found".into()));
    }
    Ok(axum::http::StatusCode::NO_CONTENT)
}

// ────────────────────────── in-process reader ──────────────────────────

/// Decrypted credential for provider consumers (AWS Lightsail client, TAT
/// signer, Vault token, …). Never serialized to an HTTP response —
/// module-private type.
pub struct CloudSecret {
    pub access_key: String,
    pub secret_key: String,
    pub region: Option<String>,
    /// Provider extras in the clear (e.g. vault api_addr under `address`) —
    /// never secrets.
    pub options: serde_json::Value,
    /// Access tier of the credential row: `read` / `write` / `destructive`.
    /// Consumers MUST call [`tier_gate`] before any mutating call.
    pub tier: String,
}

/// The ADR tier model, enforced at the consumer boundary. `read` rows can
/// never authorize a mutation; `write` authorizes non-destructive ones;
/// `destructive` is required for irreversibles (record delete, host
/// termination). Returns the tier string on allow.
pub fn tier_gate(secret: &CloudSecret, minimum: &str) -> AppResult<&'static str> {
    let ok = match (secret.tier.as_str(), minimum) {
        (_, "read") => true,
        ("read", _) => false,
        ("write", "write") => true,
        ("destructive", _) => true,
        _ => false,
    };
    if ok {
        Ok(match secret.tier.as_str() {
            "destructive" => "destructive",
            "write" => "write",
            _ => "read",
        })
    } else {
        Err(AppError::BadRequest(format!(
            "credential tier '{}' does not permit this action (needs '{}')",
            secret.tier, minimum
        )))
    }
}

/// Load the credential identified by `(provider, label)`; the only sanctioned
/// plaintext surface. Callers must not log the secret.
pub fn load_secret(state: &SharedState, provider: &str, label: &str) -> AppResult<CloudSecret> {
    let db = state
        .db
        .lock()
        .map_err(|e| anyhow::anyhow!("DB lock: {e}"))?;
    let (access_key, secret_enc, region, options_json, tier): (
        String,
        String,
        Option<String>,
        Option<String>,
        String,
    ) = db
        .query_row(
            "SELECT access_key, secret_enc, region, options_json, tier
             FROM cloud_credentials
             WHERE provider = ?1 AND label = ?2",
            [provider, label],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map_err(|_| AppError::NotFound("credential not found".into()))?;

    let key = crypto::get_secret_key();
    let secret_key = crypto::decrypt(&secret_enc, &key)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("decrypt secret: {e}")))?;
    let options = options_json
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(serde_json::json!({}));

    Ok(CloudSecret {
        access_key,
        secret_key,
        region,
        options,
        tier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip: fingerprint is stable for a value, differs across values,
    /// and never contains more than 8 hex chars.
    #[test]
    fn fingerprint_is_stable_and_short() {
        let a = secret_fingerprint("alpha-secret");
        let b = secret_fingerprint("beta-secret");
        assert_eq!(a, secret_fingerprint("alpha-secret"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 8);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    fn secret_with_tier(tier: &str) -> CloudSecret {
        CloudSecret {
            access_key: "ak".into(),
            secret_key: "sk".into(),
            region: None,
            options: serde_json::json!({}),
            tier: tier.into(),
        }
    }

    /// The ADR tier matrix — every cell, including the rejections a read
    /// row must produce for any mutation and the escalating allows.
    #[test]
    fn tier_gate_matrix() {
        let read = secret_with_tier("read");
        let write = secret_with_tier("write");
        let destructive = secret_with_tier("destructive");

        assert!(tier_gate(&read, "read").is_ok());
        assert!(tier_gate(&read, "write").is_err());
        assert!(tier_gate(&read, "destructive").is_err());

        assert!(tier_gate(&write, "read").is_ok());
        assert!(tier_gate(&write, "write").is_ok());
        assert!(tier_gate(&write, "destructive").is_err());

        assert!(tier_gate(&destructive, "read").is_ok());
        assert!(tier_gate(&destructive, "write").is_ok());
        assert!(tier_gate(&destructive, "destructive").is_ok());

        // Unknown tier strings reject everything but read.
        let bogus = secret_with_tier("admin");
        assert!(tier_gate(&bogus, "read").is_ok());
        assert!(tier_gate(&bogus, "write").is_err());
    }
}
