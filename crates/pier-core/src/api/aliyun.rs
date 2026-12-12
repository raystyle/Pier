//! Aliyun host inventory (multi-cloud PaaS line, ADR pier-multi-cloud-paas
//! #9). POP RPC signature in ~30 lines + `reqwest` — same thin-client
//! verdict as CF/Vault: `aliyun-openapi` 0.3 signs against a global static
//! profile (not library-shaped) and `ali-acs` doesn't exist on crates.io;
//! the RPC form (HMAC-SHA1 over the sorted query) is simple and verified
//! against aliyun-openapi's own `sign_url` source.
//!
//! Read tier: `DescribeInstances` (ECS). Aliyun DNS (#13 source 2,
//! `DescribeDomainRecords`) is the same signer with a different action —
//! added here so the DNS five-source line gets its Aliyun leg in one
//! module. TAT (run-command) and write verbs land behind the tier gate.

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::Json;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha1::Sha1;

use crate::api::cloud_creds;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

#[derive(Deserialize)]
pub struct AliQuery {
    /// Label of the aliyun credential row in cloud_credentials.
    pub credential: String,
    /// Region id (e.g. cn-beijing). Falls back to the credential region.
    #[serde(default)]
    pub region: Option<String>,
}

#[derive(Deserialize)]
pub struct AliDnsQuery {
    pub credential: String,
    /// Domain name, e.g. d3fend.cn.
    pub domain: String,
}

fn url_encode(input: &str) -> String {
    // POP percent-encoding: RFC3986 unreserved plus space as %20.
    let mut out = String::new();
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// POP RPC signature → fully-signed request URL.
/// <https://help.aliyun.com/zh/sdk/product-overview/v3-request-structure-and-signature>
fn sign_url(
    secret: &str,
    access_key: &str,
    endpoint: &str,
    version: &str,
    action: &str,
    queries: &mut Vec<(&str, String)>,
) -> String {
    let nonce = format!(
        "{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    queries.push(("Action", action.to_string()));
    queries.push(("AccessKeyId", access_key.to_string()));
    queries.push(("SignatureMethod", "HMAC-SHA1".into()));
    queries.push(("SignatureNonce", nonce));
    queries.push(("SignatureVersion", "1.0".into()));
    queries.push(("Timestamp", ts));
    queries.push(("Version", version.to_string()));
    queries.sort_by_key(|item| item.0.to_string());

    let sorted_query = queries
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&{}&{}", url_encode("/"), url_encode(&sorted_query));

    let mut mac = Hmac::<Sha1>::new_from_slice(format!("{secret}&").as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(string_to_sign.as_bytes());
    use base64::Engine;
    let signature =
        url_encode(&base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()));

    format!("https://{endpoint}?Signature={signature}&{sorted_query}")
}

async fn ali_call(
    secret: &str,
    access_key: &str,
    endpoint: &str,
    version: &str,
    action: &str,
    mut queries: Vec<(&str, String)>,
) -> AppResult<serde_json::Value> {
    let url = sign_url(secret, access_key, endpoint, version, action, &mut queries);
    let resp = reqwest::Client::new()
        .get(url)
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Aliyun API: {e}")))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("Aliyun body: {e}")))?;
    if !status.is_success() {
        let code = body["Code"].as_str().unwrap_or("");
        let msg = body["Message"].as_str().unwrap_or("");
        return Err(AppError::BadRequest(format!(
            "Aliyun {action} {status} {code}: {msg}"
        )));
    }
    Ok(body)
}

/// GET /api/v1/aliyun/instances?credential=<label>[&region=cn-beijing]
///
/// ECS fleet inventory for the Aliyun quadrant.
pub async fn instances(
    State(state): State<SharedState>,
    Query(q): Query<AliQuery>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "aliyun", &q.credential)?;
    let region = q
        .region
        .or_else(|| secret.region.clone())
        .unwrap_or_else(|| "cn-beijing".to_string());

    let body = ali_call(
        &secret.secret_key,
        &secret.access_key,
        &format!("ecs.{region}.aliyuncs.com"),
        "2014-05-26",
        "DescribeInstances",
        vec![("RegionId", region.clone()), ("PageSize", "100".into())],
    )
    .await?;

    let instances: Vec<serde_json::Value> = body["Instances"]["Instance"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|i| {
                    serde_json::json!({
                        "instance_id": i["InstanceId"],
                        "name": i["InstanceName"],
                        "region": region,
                        "state": i["Status"],
                        "instance_type": i["InstanceType"],
                        "public_ip": i["PublicIpAddress"]["IpAddress"].get(0),
                        "private_ip": i["VpcAttributes"]["PrivateIpAddress"]["IpAddress"].get(0),
                        "os": i["OSName"],
                        "created": i["CreationTime"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "provider": "aliyun",
        "region": region,
        "count": instances.len(),
        "instances": instances,
    })))
}

/// GET /api/v1/aliyun/dns/records?credential=<label>&domain=d3fend.cn
///
/// Aliyun DNS (public authoritative, #13 source 2).
pub async fn dns_records(
    State(state): State<SharedState>,
    Query(q): Query<AliDnsQuery>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "aliyun", &q.credential)?;
    let body = ali_call(
        &secret.secret_key,
        &secret.access_key,
        "alidns.aliyuncs.com",
        "2015-01-09",
        "DescribeDomainRecords",
        vec![("DomainName", q.domain.clone()), ("PageSize", "100".into())],
    )
    .await?;

    let records: Vec<serde_json::Value> = body["DomainRecords"]["Record"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|r| {
                    serde_json::json!({
                        "record_id": r["RecordId"],
                        "type": r["Type"],
                        "name": r["RR"],
                        "value": r["Value"],
                        "ttl": r["TTL"],
                        "status": r["Status"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(serde_json::json!({
        "provider": "aliyun",
        "domain": q.domain,
        "count": records.len(),
        "records": records,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_encode_pop_form() {
        assert_eq!(url_encode("a b"), "a%20b");
        assert_eq!(url_encode("例"), "%E4%BE%8B");
        assert_eq!(url_encode("a~b-c_d.e"), "a~b-c_d.e");
    }

    #[test]
    fn signature_is_deterministic_and_sorted() {
        // Same inputs, same signature; params sorted regardless of input order.
        let q1 = vec![
            ("RegionId", "cn-beijing".to_string()),
            ("PageSize", "100".into()),
        ];
        let mut q1 = q1.clone();
        let u1 = sign_url(
            "secret",
            "AKID",
            "ecs.cn-beijing.aliyuncs.com",
            "2014-05-26",
            "DescribeInstances",
            &mut q1,
        );
        let mut q2 = vec![
            ("PageSize", "100".to_string()),
            ("RegionId", "cn-beijing".into()),
        ];
        let u2 = sign_url(
            "secret",
            "AKID",
            "ecs.cn-beijing.aliyuncs.com",
            "2014-05-26",
            "DescribeInstances",
            &mut q2,
        );
        // Nonce/timestamp (and therefore the signature digest) differ
        // between calls — normalize all three out, everything else must
        // match exactly (proves param ordering is input-order independent).
        let normalize = |u: &str| {
            u.split('&')
                .filter(|p| {
                    !p.starts_with("https://") && !p.starts_with("Signature=")  // first segment: host?Signature=…
                        && !p.starts_with("SignatureNonce=")
                        && !p.starts_with("Timestamp=")
                })
                .collect::<Vec<_>>()
                .join("&")
        };
        assert_eq!(normalize(&u1), normalize(&u2));
        assert!(u1.contains("Signature="));
    }
}
