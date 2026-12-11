//! #16 transport binding — russh over the tailnet, Action face of the
//! ConnMachine.
//!
//! Channel shape (spike-proven): remote rmux servers must be
//! setsid-detached to survive their spawning shell, and a unix-socket
//! forward (`ssh -L local:/remote`) carries the rmux protocol fully.
//! This module is that channel, native: russh connect → auth (agent or
//! key file) → `channel_open_session` exec for commands; the
//! `direct-streamlocal` socket forward lands when the rmux-sdk client
//! joins (bind = forwarding listener).
//!
//! Host-key checking is TODO against known_hosts — the skeleton accepts
//! and says so loudly; it is the same trust posture as the fleet's
//! BatchMode ssh until then.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::PublicKeyOrCertificate;
use russh::ChannelMsg;

use crate::error::{AppError, AppResult};

/// Accepting handler — host-key pinning is the open TODO.
struct FleetHandler;

impl client::Handler for FleetHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Optional key file; falls back to the SSH agent.
    pub key_path: Option<PathBuf>,
}

pub struct HostSession {
    handle: Handle<FleetHandler>,
}

impl HostSession {
    /// Connect + authenticate. Agent first (fleet default), key file
    /// second.
    pub async fn connect(target: &SshTarget) -> AppResult<Self> {
        let config = russh::client::Config {
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        let mut handle = client::connect(
            Arc::new(config),
            (target.host.as_str(), target.port),
            FleetHandler,
        )
        .await
        .map_err(|e| AppError::BadRequest(format!("ssh connect {}: {e}", target.host)))?;

        let authed = Self::try_auth(&mut handle, target).await?;
        if !authed {
            return Err(AppError::BadRequest(format!(
                "ssh auth failed for {}@{}",
                target.user, target.host
            )));
        }
        Ok(HostSession { handle })
    }

    async fn try_auth(handle: &mut Handle<FleetHandler>, target: &SshTarget) -> AppResult<bool> {
        // Key file path (explicit).
        if let Some(path) = &target.key_path {
            let key = russh::keys::load_secret_key(path, None)
                .map_err(|e| AppError::BadRequest(format!("load key {}: {e}", path.display())))?;
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| AppError::BadRequest(format!("ssh hash: {e}")))?
                .flatten();
            let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
            let auth = handle
                .authenticate_publickey(&target.user, key)
                .await
                .map_err(|e| AppError::BadRequest(format!("ssh auth: {e}")))?;
            return Ok(auth.success());
        }
        // Agent (fleet default on tailnet hosts).
        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            let mut agent =
                russh::keys::agent::client::AgentClient::connect_uds(PathBuf::from(sock))
                    .await
                    .map_err(|e| AppError::BadRequest(format!("ssh agent: {e}")))?;
            let identities = agent.request_identities().await.unwrap_or_default();
            for identity in identities {
                let key = identity.public_key().into_owned();
                if let Ok(auth) = handle
                    .authenticate_publickey_with(
                        &target.user,
                        key,
                        handle
                            .best_supported_rsa_hash()
                            .await
                            .ok()
                            .flatten()
                            .flatten(),
                        &mut agent,
                    )
                    .await
                {
                    if auth.success() {
                        return Ok(true);
                    }
                }
            }
        }
        // Last resort: none-auth (some lab setups).
        let auth = handle
            .authenticate_none(&target.user)
            .await
            .map_err(|e| AppError::BadRequest(format!("ssh none-auth: {e}")))?;
        Ok(auth.success())
    }

    /// Run one command, collect stdout to a String. The run_and_wait
    /// expect/timeout primitive composes on top (later increment).
    pub async fn exec(&mut self, command: &str) -> AppResult<String> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| AppError::BadRequest(format!("ssh channel: {e}")))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| AppError::BadRequest(format!("ssh exec: {e}")))?;

        let mut out = String::new();
        loop {
            let Some(msg) = channel.wait().await else {
                break;
            };
            match msg {
                ChannelMsg::Data { ref data } => {
                    out.push_str(&String::from_utf8_lossy(data));
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    if exit_status != 0 {
                        return Err(AppError::BadRequest(format!(
                            "remote exit {exit_status}: {out}"
                        )));
                    }
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok(out)
    }

    /// Graceful close.
    pub async fn disconnect(self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "bye", "en")
            .await;
    }
}

/// The `Action` executor of the ConnMachine, transport edition. Errors map
/// to `ProbeFail(reason)` events by the caller — this keeps the machine
/// pure and the transport dumb.
pub async fn run_action_probe(action_text: &str, target: &SshTarget) -> AppResult<String> {
    let mut session = HostSession::connect(target).await?;
    session.exec(action_text).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live probe (ignored by default): `cargo test -p pier-core
    /// transport_live -- --ignored`. Requires the tailnet + agent.
    #[tokio::test]
    #[ignore = "live: needs tailnet + ssh agent"]
    async fn transport_live_exec() {
        let target = SshTarget {
            host: "lan-linux".into(),
            port: 22,
            user: "ray".into(),
            key_path: None,
        };
        let out = run_action_probe("hostname; whoami", &target).await.unwrap();
        assert!(out.contains("lan-linux"), "got: {out}");
        assert!(out.contains("ray"), "got: {out}");
    }
}
