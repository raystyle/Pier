//! Tencent Cloud read surface (multi-cloud PaaS line, ADR
//! pier-multi-cloud-paas #10). TC3-HMAC-SHA256 signature + `reqwest` —
//! same thin-client verdict as CF/Vault/Aliyun (design-phase crate spike
//! found no maintained CVM library worth the dependency).
//!
//! Read tier: CVM `DescribeInstances` for the Tencent quadrant (tc-bj
//! headscale anchor + tc-hk edge-caddy hosts live here). TAT
//! (run-command) and write verbs land behind the tier gate later.
//!
//! TC3 form: <https://cloud.tencent.com/document/api/213/30654> —
//! canonical request → string-to-sign (hashed canonical + meta) →
//! derived signing key (date/service chained HMAC-SHA256) → Authorization
//! header.

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::Json;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::api::cloud_creds;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

const SERVICE: &str = "cvm";

#[derive(Deserialize)]
pub struct TcQuery {
    /// Label of the tencent credential row in cloud_credentials.
    pub credential: String,
    /// Region (e.g. ap-beijing). Falls back to the credential region.
    #[serde(default)]
    pub region: Option<String>,
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Full TC3 signed POST (CVM APIs are POST with JSON payload).
#[allow(clippy::too_many_arguments)]
async fn tc_call(
    secret: &cloud_creds::CloudSecret,
    host: &str,
    region: &str,
    action: &str,
    version: &str,
    payload: &serde_json::Value,
) -> AppResult<serde_json::Value> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let date = chrono::DateTime::<chrono::Utc>::from_timestamp(timestamp as i64, 0)
        .unwrap()
        .format("%Y-%m-%d")
        .to_string();

    let payload_str = serde_json::to_string(payload).unwrap_or_default();
    let hashed_payload = sha256_hex(payload_str.as_bytes());
    let canonical_headers = format!(
        "content-type:application/json\nhost:{host}\nx-tc-action:{action_lower}\n",
        action_lower = action.to_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}");

    let credential_scope = format!("{date}/{SERVICE}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let secret_date = hmac_sha256(
        format!("TC3{}", secret.secret_key).as_bytes(),
        date.as_bytes(),
    );
    let secret_service = hmac_sha256(&secret_date, SERVICE.as_bytes());
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
    let signature = hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "TC3-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        secret.access_key
    );

    let resp = reqwest::Client::new()
        .post(format!("https://{host}/"))
        .header("Authorization", authorization)
        .header("Content-Type", "application/json")
        .header("X-TC-Action", action)
        .header("X-TC-Version", version)
        .header("X-TC-Timestamp", timestamp)
        .header("X-TC-Region", region)
        .json(payload)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Tencent API: {e}")))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Tencent body: {e}")))?;
    if let Some(err) = body["Response"]["Error"].as_object() {
        let code = err.get("Code").and_then(|c| c.as_str()).unwrap_or("");
        let msg = err.get("Message").and_then(|m| m.as_str()).unwrap_or("");
        return Err(AppError::BadRequest(format!(
            "Tencent {action} {status} {code}: {msg}"
        )));
    }
    Ok(body["Response"].clone())
}

/// GET /api/v1/tencent/instances?credential=<label>[&region=ap-beijing]
///
/// CVM inventory for the Tencent quadrant.
pub async fn instances(
    State(state): State<SharedState>,
    Query(q): Query<TcQuery>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "tencent", &q.credential)?;
    let region = q
        .region
        .or_else(|| secret.region.clone())
        .unwrap_or_else(|| "ap-beijing".to_string());
    let host = format!("{SERVICE}.{region}.tencentcloudapi.com");

    let resp = tc_call(
        &secret,
        &host,
        &region,
        "DescribeInstances",
        "2017-03-12",
        &serde_json::json!({"Limit": 100}),
    )
    .await?;

    let instances: Vec<serde_json::Value> = resp["InstanceSet"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|i| {
                    serde_json::json!({
                        "instance_id": i["InstanceId"],
                        "name": i["InstanceName"],
                        "region": region,
                        "state": i["InstanceState"],
                        "instance_type": i["InstanceType"],
                        "public_ip": i["PublicIpAddresses"].get(0),
                        "private_ip": i["PrivateIpAddresses"].get(0),
                        "os": i["OsName"],
                        "created": i["CreatedTime"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let total = resp["TotalCount"].as_i64().unwrap_or(0);

    Ok(Json(serde_json::json!({
        "provider": "tencent",
        "region": region,
        "count": instances.len(),
        "total": total,
        "instances": instances,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TC3 key derivation sanity: chained HMACs produce a 32-byte signing
    /// key, deterministically.
    #[test]
    fn tc3_key_derivation_chain() {
        let secret_date = hmac_sha256(b"TC3SecretId", b"2019-02-26");
        let secret_service = hmac_sha256(&secret_date, b"cvm");
        let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
        // Determinism + length of the derived key.
        assert_eq!(secret_signing.len(), 32);
        assert_eq!(secret_date, hmac_sha256(b"TC3SecretId", b"2019-02-26"));
    }

    #[test]
    fn sha256_hex_known_vector() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
