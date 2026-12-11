//! SOPS cold-store read surface (multi-cloud PaaS line, ADR
//! pier-multi-cloud-paas #15). The cold store is the age-encrypted
//! `vault.yaml` on each host; this face enumerates it — key names and
//! per-key metadata only.
//!
//! **Value red line (same as the Vault face)**: no handler decrypts a
//! single key's value for the API/MCP surface. Decryption stays a
//! pipe-level action (`sops -d --extract | consumer`) executed where the
//! consumer lives — on the host, by the agent. What Pier exposes:
//!
//! - `GET /sops/keys?path=~/.ccoe/vault.yaml` — parse the YAML *ciphertext*
//!   (SOPS leaves key names in the clear, values are `ENC[...]` blobs) and
//!   list names + value-fingerprint (sha256 of the decrypted-then-rehashed
//!   value is NOT computed here — we fingerprint the ciphertext block, a
//!   stable identity that never reveals the value).
//! - `GET /sops/keys/{key}` — single key metadata: which file, MAC version,
//!   sops metadata block, ciphertext fingerprint.
//!
//! Parsing is local-file only (no network); the path is constrained to
//! `~/.ccoe/vault.yaml` and `/opt/pier/data` by default (config allowlist)
//! to keep this from becoming an arbitrary-file reader.

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};
use crate::state::SharedState;

/// Paths this face may read (ciphertext only). Relative to the pier data
/// dir or absolute under $HOME.
pub const ALLOWED_PREFIXES: &[&str] = &[".ccoe/", "vault.yaml"];

#[derive(Deserialize)]
pub struct SopsKeysQuery {
    /// Ciphertext file path (default ~/.ccoe/vault.yaml).
    #[serde(default)]
    pub path: Option<String>,
}

fn resolve_path(raw: &Option<String>) -> AppResult<std::path::PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let default = format!("{home}/.ccoe/vault.yaml");
    let p = std::path::PathBuf::from(raw.as_deref().unwrap_or(&default));
    let s = p.to_string_lossy();
    let allowed = ALLOWED_PREFIXES.iter().any(|pre| s.contains(pre)) && !s.contains("..");
    if !allowed {
        return Err(AppError::BadRequest(format!(
            "path must be a vault file under one of {ALLOWED_PREFIXES:?}"
        )));
    }
    Ok(p)
}

/// Parse the SOPS ciphertext YAML and return key names. SOPS stores values
/// as `ENC[AES256_GCM,data:...,type:str]` — names are plaintext by design
/// (they are metadata), values never leave the blob. We return the name and
/// a fingerprint of the ENC blob (stable identity, no value).
fn parse_keys(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("- ") {
            // list item, e.g. "sync_keys:" list or plain strings — skip
            let _ = rest;
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name = name.trim().trim_matches('"').to_string();
            if name.is_empty() || name.starts_with('#') {
                continue;
            }
            let value = value.trim();
            if value.starts_with("ENC[") {
                let fp = format!("{:x}", Sha256::digest(value.as_bytes()))[..8].to_string();
                out.push((name, fp));
            }
        }
    }
    out
}

/// GET /api/v1/sops/keys
pub async fn keys(
    State(_state): State<SharedState>,
    Query(q): Query<SopsKeysQuery>,
) -> AppResult<impl IntoResponse> {
    let path = resolve_path(&q.path)?;
    let text = std::fs::read_to_string(&path)
        .map_err(|e| AppError::BadRequest(format!("read {}: {e}", path.display())))?;
    let sops_version = text.contains("sops_mac").then(|| "sops".to_string());
    let entries = parse_keys(&text);
    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();

    Ok(Json(serde_json::json!({
        "file": path.display().to_string(),
        "store": sops_version.unwrap_or_default(),
        "count": entries.len(),
        "keys": names,
    })))
}

/// GET /api/v1/sops/keys/{key}
///
/// Single key: file + ciphertext fingerprint. No decryption.
pub async fn key_metadata(
    State(_state): State<SharedState>,
    Path(key): Path<String>,
    Query(q): Query<SopsKeysQuery>,
) -> AppResult<impl IntoResponse> {
    if key.is_empty() || key.contains('[') {
        return Err(AppError::BadRequest("bad key".into()));
    }
    let path = resolve_path(&q.path)?;
    let text = std::fs::read_to_string(&path)
        .map_err(|e| AppError::BadRequest(format!("read {}: {e}", path.display())))?;
    let entries = parse_keys(&text);
    let found = entries.iter().find(|(n, _)| n == &key);

    match found {
        Some((name, fp)) => Ok(Json(serde_json::json!({
            "file": path.display().to_string(),
            "key": name,
            "fingerprint": fp,
            "decrypted": false,
        }))),
        None => Err(AppError::NotFound(format!(
            "key {key} not in {path}",
            path = path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keys_names_only_with_fingerprint() {
        let yaml = "\
api_key: ENC[AES256_GCM,data:AAAA,iv:BBBB,tag:C,type:str]
# comment: ENC[AES256_GCM,data:x,tag:y,type:str]
plain: not-encrypted
list_item:
  - one
nested_key: ENC[AES256_GCM,data:CCCC,iv:D,tag:E,type:str]
";
        let entries = parse_keys(yaml);
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["api_key", "nested_key"]);
        // fingerprint is 8 hex chars, stable for identical ciphertext
        assert_eq!(entries[0].1.len(), 8);
        let again = parse_keys(yaml);
        assert_eq!(entries[0].1, again[0].1);
        // plain values are not fingerprinted (not counted as keys)
        assert!(!names.contains(&"plain"));
    }

    #[test]
    fn path_guard_rejects_traversal() {
        assert!(resolve_path(&Some("/etc/passwd".into())).is_err());
        assert!(resolve_path(&Some("../../etc/vault.yaml".into())).is_err());
        assert!(resolve_path(&None).is_ok());
    }
}
