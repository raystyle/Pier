//! AWS host inventory (multi-cloud PaaS line, ADR pier-multi-cloud-paas #12).
//!
//! Read tier: lists Lightsail instances from the credential stored in
//! `cloud_credentials` (provider `aws`). Owner hosts live on Lightsail, not
//! EC2 — this is the host source of truth for the AWS quadrant of the fleet
//! matrix. Write/destructive tiers (start/stop/static-ip moves) land in later
//! increments behind the tier gate; this module only reads.
//!
//! Secrets flow: `cloud_creds::load_secret` → in-memory client → Lightsail
//! API. No secret ever appears in a response or a log line.

use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::api::cloud_creds;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

pub const DEFAULT_REGION: &str = "us-east-1";

#[derive(Deserialize)]
pub struct AwsListQuery {
    /// Label of the aws credential row in cloud_credentials.
    pub credential: String,
    /// Region override; falls back to the credential's region, then
    /// DEFAULT_REGION.
    pub region: Option<String>,
}

fn lightsail_client(secret: &cloud_creds::CloudSecret, region: &str) -> aws_sdk_lightsail::Client {
    use aws_credential_types::Credentials;
    let creds = Credentials::new(
        &secret.access_key,
        &secret.secret_key,
        None,
        None,
        "pier-cloud",
    );
    let config = aws_sdk_lightsail::Config::builder()
        .behavior_version(aws_sdk_lightsail::config::BehaviorVersion::latest())
        .region(aws_sdk_lightsail::config::Region::new(region.to_string()))
        .credentials_provider(creds)
        .build();
    aws_sdk_lightsail::Client::from_conf(config)
}

/// GET /api/v1/aws/instances?credential=<label>[&region=…]
///
/// One row per Lightsail instance: name, public IP, private IP, state,
/// blueprint, bundle, size tags. Static IPs are merged in by attachment.
pub async fn instances(
    State(state): State<SharedState>,
    Query(q): Query<AwsListQuery>,
) -> AppResult<impl IntoResponse> {
    let secret = cloud_creds::load_secret(&state, "aws", &q.credential)?;
    let region = q
        .region
        .or_else(|| secret.region.clone())
        .unwrap_or_else(|| DEFAULT_REGION.to_string());

    let client = lightsail_client(&secret, &region);
    let resp = client
        .get_instances()
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Lightsail get_instances: {e}")))?;

    let instances: Vec<serde_json::Value> = resp
        .instances()
        .iter()
        .map(|i| {
            serde_json::json!({
                "name": i.name().unwrap_or_default(),
                "arn": i.arn().unwrap_or_default(),
                "region": region,
                "state": i
                    .state()
                    .map(|s| s.name().unwrap_or_default())
                    .unwrap_or_default(),
                "public_ip": i.public_ip_address().unwrap_or_default(),
                "private_ip": i.private_ip_address().unwrap_or_default(),
                "blueprint": i.blueprint_name().unwrap_or_default(),
                "bundle": i.bundle_id().unwrap_or_default(),
                "cpu": i.hardware().and_then(|h| h.cpu_count()).unwrap_or(0),
                "ram_gb": i.hardware().and_then(|h| h.ram_size_in_gb()).unwrap_or(0.0),
                "created": i.created_at().map(|t| t.secs()).unwrap_or(0),
                "tags": i
                    .tags()
                    .iter()
                    .map(|t| serde_json::json!({"key": t.key().unwrap_or_default(), "value": t.value().unwrap_or_default()}))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "provider": "aws",
        "service": "lightsail",
        "region": region,
        "count": instances.len(),
        "instances": instances,
    })))
}
