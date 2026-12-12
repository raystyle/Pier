//! SOPS cold-store read surface (multi-cloud PaaS line, ADR
//! pier-multi-cloud-paas #15) — **library integration via `rops`** (owner
//! ruling: SOPS 走直接集成库, not text parsing, not shelling out). The cold
//! store is the age-encrypted `vault.yaml`; rops parses and decrypts it
//! in-process against the age identity (SOPS_AGE_KEY_FILE / default
//! ~/.config/sops/age/keys.txt).
//!
//! **Value red line (same as the Vault face)**: values are decrypted in
//! memory so we can fingerprint them for drift checks, but no handler ever
//! returns a value — only key names, sha8 value-fingerprints (same J-08
//! form custodian uses), and metadata. Value flows stay pipe-level on the
//! consumer host.
//!
//! - `GET /sops/keys` — names + fingerprints + metadata block version.
//! - `GET /sops/keys/{key}` — single key: file, fingerprint, type.
//!
//! Falls back to ciphertext-only enumeration when no age identity is
//! present (names are plaintext in the file by SOPS design).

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

/// Enumerated key: name + fingerprint. With rops decryption the
/// fingerprint is over the **decrypted value** (same J-08 form custodian's
/// blind verification uses — drift checks against vault hot store compare
/// like-for-like); in ciphertext-fallback mode it is over the ENC blob.
pub struct SopsKey {
    pub name: String,
    pub fingerprint: String,
    pub decrypted: bool,
}

/// Enumerate keys via the rops library: parse + decrypt in-process with the
/// age identity, render the decrypted tree back to YAML text (RopsFile is
/// `Display`), then fingerprint leaf values from that text — values are
/// dropped before returning. rops 0.1.7 keeps its internal map types
/// `pub(crate)`, so the Display round-trip is the sanctioned library exit.
/// Returns None when no identity is available or decryption fails — caller
/// falls back to ciphertext-only enumeration.
fn enumerate_with_rops(text: &str) -> Option<Vec<SopsKey>> {
    use rops::cryptography::cipher::AES256GCM;
    use rops::cryptography::hasher::SHA512;
    use rops::file::format::YamlFileFormat;
    use rops::file::state::EncryptedFile;
    use rops::file::RopsFile;

    let file: RopsFile<EncryptedFile<AES256GCM, SHA512>, YamlFileFormat> = text.parse().ok()?;
    let decrypted = file.decrypt::<YamlFileFormat>().ok()?;
    let plaintext = decrypted.to_string();
    let docs: Vec<serde_yaml::Value> = serde_yaml::Deserializer::from_str(&plaintext)
        .map(serde_yaml::Value::deserialize)
        .collect::<Result<_, _>>()
        .ok()?;

    let mut out = Vec::new();
    for doc in docs {
        walk_yaml("", &doc, &mut out);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Fingerprint leaves of the decrypted YAML. Nested maps flatten to
/// dotted paths; sequences to `[i]`.
fn walk_yaml(prefix: &str, node: &serde_yaml::Value, out: &mut Vec<SopsKey>) {
    match node {
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map {
                if let Some(key) = k.as_str() {
                    let name = if prefix.is_empty() {
                        key.to_string()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    walk_yaml(&name, v, out);
                }
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for (i, v) in seq.iter().enumerate() {
                walk_yaml(&format!("{prefix}[{i}]"), v, out);
            }
        }
        serde_yaml::Value::Null => {}
        leaf => {
            let value_text = match leaf {
                serde_yaml::Value::String(s) => s.clone(),
                serde_yaml::Value::Number(n) => n.to_string(),
                serde_yaml::Value::Bool(b) => b.to_string(),
                _ => String::new(),
            };
            let fp = format!("{:x}", Sha256::digest(value_text.as_bytes()))[..8].to_string();
            out.push(SopsKey {
                name: prefix.to_string(),
                fingerprint: fp,
                decrypted: true,
            });
        }
    }
}

/// Ciphertext-only fallback: names are plaintext in the file by SOPS
/// design; fingerprint the ENC blob (stable identity, never the value).
fn parse_keys(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("- ") {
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

/// Load the cold store: rops first, ciphertext fallback second.
fn load_keys(text: &str) -> Vec<SopsKey> {
    if let Some(keys) = enumerate_with_rops(text) {
        return keys;
    }
    parse_keys(text)
        .into_iter()
        .map(|(name, fingerprint)| SopsKey {
            name,
            fingerprint,
            decrypted: false,
        })
        .collect()
}

/// GET /api/v1/sops/keys
pub async fn keys(
    State(_state): State<SharedState>,
    Query(q): Query<SopsKeysQuery>,
) -> AppResult<impl IntoResponse> {
    let path = resolve_path(&q.path)?;
    let text = std::fs::read_to_string(&path)
        .map_err(|e| AppError::BadRequest(format!("read {}: {e}", path.display())))?;
    let store = if text.contains("sops_mac") {
        "sops"
    } else {
        ""
    };
    let entries = load_keys(&text);
    let names: Vec<&str> = entries.iter().map(|k| k.name.as_str()).collect();
    let decrypted = entries.iter().any(|k| k.decrypted);

    Ok(Json(serde_json::json!({
        "file": path.display().to_string(),
        "store": store,
        "count": entries.len(),
        "values_fingerprinted": decrypted,
        "keys": names,
    })))
}

/// GET /api/v1/sops/keys/{key}
///
/// Single key: file + fingerprint (decrypted-value sha8 when rops had an
/// identity, ENC-blob sha8 otherwise). The value never leaves this module.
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
    let entries = load_keys(&text);
    let found = entries.iter().find(|k| k.name == key);

    match found {
        Some(entry) => Ok(Json(serde_json::json!({
            "file": path.display().to_string(),
            "key": entry.name,
            "fingerprint": entry.fingerprint,
            "fingerprint_basis": if entry.decrypted { "value" } else { "ciphertext" },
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
