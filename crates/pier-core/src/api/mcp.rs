//! Pier MCP server — API 操作面的 Model Context Protocol 投影。
//!
//! 挂载在 `/api/v1/mcp`(Streamable HTTP 单端点),鉴权复用 protected 路由层
//! (session cookie / Bearer API token / X-Pier-Peer-Token 三轨同现有面)。
//!
//! 工具体 = 直接调用既有 axum handler(State<SharedState> 直传,零自代理零重写)。
//! MVP 工具集:resources / stacks / containers / domains / servers / system /
//! proxy / registries / backups / alerts 十面核心操作。

use crate::state::SharedState;
use axum::extract::{Query, State};
use axum::Json;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::schemars;
use rmcp::tool;
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};

// ────────────────────────── 工具参数 schema ──────────────────────────

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ContainerIdParams {
    /// 容器 id(前缀可)
    pub id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct StackIdParams {
    /// 栈 id
    pub id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct RegistryTestParams {
    /// registry id
    pub id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AwsInstancesParams {
    /// 云凭据 label(cloud_credentials 里 provider=aws 的行)
    pub credential: String,
    /// 区域覆盖;缺省走凭据行 region,再缺省 us-east-1
    pub region: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CfZonesParams {
    /// 云凭据 label(provider=cloudflare 的行,secret 即 API token)
    pub credential: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CfRecordsParams {
    /// 云凭据 label
    pub credential: String,
    /// zone id(来自 zones 列表)
    pub zone: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AliParams {
    /// 云凭据 label(provider=aliyun)
    pub credential: String,
    /// 区域 id(如 cn-beijing;缺省走凭据行)
    pub region: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AliDnsParams {
    /// 云凭据 label(provider=aliyun)
    pub credential: String,
    /// 域名(如 d3fend.cn)
    pub domain: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct HsRecordsParams {
    /// headscale 锚点 SSH 别名(默认 tc-bj)
    pub host: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SessionRunParams {
    /// 目标主机(tailnet 名或 IP)
    pub host: String,
    /// SSH 用户(默认 ray)
    pub user: Option<String>,
    /// 要执行的命令
    pub command: String,
    /// 等待输出中出现该子串(run_and_wait 形)
    pub expect: Option<String>,
    /// 超时秒(默认 60,上限 600)
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct TcParams {
    /// 云凭据 label(provider=tencent)
    pub credential: String,
    /// 区域(如 ap-beijing;缺省走凭据行)
    pub region: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct VaultParams {
    /// 云凭据 label(provider=vault;secret 即 Vault token)
    pub credential: String,
    /// KV v2 mount 点(默认 secret)
    pub mount: Option<String>,
    /// 列子路径(空=mount 根;尾 / 表示目录)
    pub path: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SopsKeysParams {
    /// 密文文件路径(默认 ~/.ccoe/vault.yaml;限 vault 文件面)
    pub path: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CfRecordWriteParams {
    /// 云凭据 label(tier=write 才可增改,tier=destructive 才可删)
    pub credential: String,
    /// zone id
    pub zone: String,
    /// 记录类型 A/AAAA/CNAME/MX/TXT…
    #[serde(rename = "record_type")]
    pub record_type: String,
    /// 记录名(如 api.example.com)
    pub name: String,
    /// 记录内容(IP/目标/文本)
    pub content: String,
    /// TTL(秒;CF 代理态固定 1)
    pub ttl: Option<i64>,
    /// 是否走 CF 代理(橙云)
    pub proxied: Option<bool>,
    /// MX/SRV 优先级
    pub priority: Option<i64>,
    /// 记录 id(update/delete 用)
    pub record: Option<String>,
}

/// domains 面需要 Extension<AuthUser>——MCP 端点已在 protected 层鉴权,
/// 工具体内合成 Owner 等效身份(与 peer-token 请求同档)。
fn mcp_owner_user() -> crate::auth::middleware::AuthUser {
    use crate::auth::middleware::AuthUser;
    use crate::auth::rbac::roles::GlobalRole;
    AuthUser {
        id: "mcp".into(),
        username: "mcp-endpoint".into(),
        role: "owner".into(),
        global_role: GlobalRole::Owner,
        session_id: String::new(),
        is_peer: false,
    }
}

// ────────────────────────── MCP handler ──────────────────────────

#[derive(Clone)]
pub struct PierMcp {
    pub state: SharedState,
}

#[rmcp::tool_router(server_handler)]
impl PierMcp {
    // ── 只读全景 ──

    #[tool(description = "列出所有 Docker 容器(全机):id/名称/镜像/状态")]
    async fn containers_list(&self) -> Result<String, String> {
        let r = crate::api::containers::list(
            State(self.state.clone()),
            Query(crate::api::containers::ListParams { all: false }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出所有 compose 栈:id/名称/状态/服务")]
    async fn stacks_list(&self) -> Result<String, String> {
        let r = crate::api::compose::list(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出所有服务器(agent 面):名称/心跳/状态")]
    async fn servers_list(&self) -> Result<String, String> {
        let r = crate::api::servers::list(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出所有已归档域名:domain/service/dns/ssl 状态")]
    async fn domains_list(&self) -> Result<String, String> {
        let r =
            crate::api::domains::list(State(self.state.clone()), axum::Extension(mcp_owner_user()))
                .await
                .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出 daemon 本机镜像(id/tag/大小)")]
    async fn images_list(&self) -> Result<String, String> {
        let r = crate::api::images::list(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出已登记的镜像仓库(registry)及连接状态")]
    async fn registries_list(&self) -> Result<String, String> {
        let r = crate::api::registries::list(
            State(self.state.clone()),
            Query(crate::api::registries::ListQuery {
                project_id: None,
                global: Some(true),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(
        description = "列出云凭据(aws/aliyun/tencent/cloudflare):provider/label/tier/指纹——不回明文"
    )]
    async fn cloud_credentials_list(&self) -> Result<String, String> {
        let r = crate::api::cloud_creds::list(
            State(self.state.clone()),
            Query(crate::api::cloud_creds::ListQuery { provider: None }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出 AWS Lightsail 主机(名称/IP/状态/blueprint):credential=云凭据 label")]
    async fn aws_instances_list(
        &self,
        Parameters(AwsInstancesParams { credential, region }): Parameters<AwsInstancesParams>,
    ) -> Result<String, String> {
        let r = crate::api::aws::instances(
            State(self.state.clone()),
            Query(crate::api::aws::AwsListQuery { credential, region }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出 Cloudflare zones(id/名称/状态/nameservers):credential=云凭据 label")]
    async fn cloudflare_zones(
        &self,
        Parameters(CfZonesParams { credential }): Parameters<CfZonesParams>,
    ) -> Result<String, String> {
        let r = crate::api::cloudflare::zones(
            State(self.state.clone()),
            Query(crate::api::cloudflare::CfZonesQuery { credential }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出 zone 的 DNS 记录(type/name/content/proxied/ttl)")]
    async fn cloudflare_dns_records(
        &self,
        Parameters(CfRecordsParams { credential, zone }): Parameters<CfRecordsParams>,
    ) -> Result<String, String> {
        let r = crate::api::cloudflare::dns_records(
            State(self.state.clone()),
            axum::extract::Path(zone.clone()),
            Query(crate::api::cloudflare::CfRecordsQuery { credential }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "Vault 热端状态:sealed/standby/version/cluster——不读值")]
    async fn vault_status(
        &self,
        Parameters(VaultParams { credential, .. }): Parameters<VaultParams>,
    ) -> Result<String, String> {
        let r = crate::api::vault::status(
            State(self.state.clone()),
            Query(crate::api::vault::VaultQuery {
                credential,
                mount: "secret".into(),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列 Vault KV2 键名(只名不值;尾 / 是目录)——MCP 红线:值永不出库")]
    async fn vault_keys(
        &self,
        Parameters(VaultParams {
            credential,
            mount,
            path,
        }): Parameters<VaultParams>,
    ) -> Result<String, String> {
        let r = crate::api::vault::keys(
            State(self.state.clone()),
            Query(crate::api::vault::VaultListQuery {
                credential,
                mount: mount.unwrap_or_else(|| "secret".into()),
                path: path.unwrap_or_default(),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "Vault 单键元数据:版本表/时间戳/删除态——值不读")]
    async fn vault_key_metadata(
        &self,
        Parameters(VaultParams {
            credential,
            mount,
            path,
        }): Parameters<VaultParams>,
    ) -> Result<String, String> {
        let key_path = path.unwrap_or_default();
        if key_path.trim_matches('/').is_empty() {
            return Err("path required".into());
        }
        let r = crate::api::vault::key_metadata(
            State(self.state.clone()),
            axum::extract::Path(key_path),
            Query(crate::api::vault::VaultQuery {
                credential,
                mount: mount.unwrap_or_else(|| "secret".into()),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(
        description = "列 SOPS 冷源密文键名+指纹(默认 ~/.ccoe/vault.yaml)——值不解密,管道面归消费者"
    )]
    async fn sops_keys(
        &self,
        Parameters(SopsKeysParams { path }): Parameters<SopsKeysParams>,
    ) -> Result<String, String> {
        let r = crate::api::sops::keys(
            State(self.state.clone()),
            Query(crate::api::sops::SopsKeysQuery { path }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "Tailnet 本节点状态:主机名/IP/tailnet 名/peer 数")]
    async fn tailscale_status(&self) -> Result<String, String> {
        let r = crate::api::tailscale::status(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "Tailnet 全设备清单:主机名/IP/在线态/OS/最后在线——私网主机台账")]
    async fn tailscale_devices(&self) -> Result<String, String> {
        let r = crate::api::tailscale::devices(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "CF 建 DNS 记录(tier 门:凭据行须 write)")]
    async fn cloudflare_record_create(
        &self,
        Parameters(CfRecordWriteParams {
            credential,
            zone,
            record_type,
            name,
            content,
            ttl,
            proxied,
            priority,
            record: _,
        }): Parameters<CfRecordWriteParams>,
    ) -> Result<String, String> {
        let r = crate::api::cloudflare::create_record(
            State(self.state.clone()),
            Json(crate::api::cloudflare::CfRecordCreateRequest {
                credential,
                zone,
                record_type,
                name,
                content,
                ttl,
                proxied,
                priority,
                comment: None,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "CF 改 DNS 记录(tier 门:write)")]
    async fn cloudflare_record_update(
        &self,
        Parameters(CfRecordWriteParams {
            credential,
            zone,
            record_type,
            name,
            content,
            ttl,
            proxied,
            priority,
            record,
        }): Parameters<CfRecordWriteParams>,
    ) -> Result<String, String> {
        let record = record.ok_or("record id required for update")?;
        let r = crate::api::cloudflare::update_record(
            State(self.state.clone()),
            Json(crate::api::cloudflare::CfRecordUpdateRequest {
                credential,
                zone,
                record,
                record_type,
                name,
                content,
                ttl,
                proxied,
                priority,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "CF 删 DNS 记录(不可逆;tier 门:destructive)")]
    async fn cloudflare_record_delete(
        &self,
        Parameters(CfRecordWriteParams {
            credential,
            zone,
            record,
            ..
        }): Parameters<CfRecordWriteParams>,
    ) -> Result<String, String> {
        let record = record.ok_or("record id required for delete")?;
        let r = crate::api::cloudflare::delete_record(
            State(self.state.clone()),
            Json(crate::api::cloudflare::CfRecordDeleteRequest {
                credential,
                zone,
                record,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(
        description = "列出阿里云 ECS 主机(instance_id/名称/状态/IP/OS):credential=云凭据 label"
    )]
    async fn aliyun_instances(
        &self,
        Parameters(AliParams { credential, region }): Parameters<AliParams>,
    ) -> Result<String, String> {
        let r = crate::api::aliyun::instances(
            State(self.state.clone()),
            Query(crate::api::aliyun::AliQuery { credential, region }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出阿里云解析记录(公网权威 DNS):credential+domain")]
    async fn aliyun_dns_records(
        &self,
        Parameters(AliDnsParams { credential, domain }): Parameters<AliDnsParams>,
    ) -> Result<String, String> {
        let r = crate::api::aliyun::dns_records(
            State(self.state.clone()),
            Query(crate::api::aliyun::AliDnsQuery { credential, domain }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(
        description = "列出腾讯云 CVM 主机(instance_id/名称/状态/IP/OS):credential=云凭据 label"
    )]
    async fn tencent_instances(
        &self,
        Parameters(TcParams { credential, region }): Parameters<TcParams>,
    ) -> Result<String, String> {
        let r = crate::api::tencent::instances(
            State(self.state.clone()),
            Query(crate::api::tencent::TcQuery { credential, region }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(
        description = "HeadScale MagicDNS 记录(内网 DNS 源,type/name/value):host=锚点别名默认 tc-bj"
    )]
    async fn headscale_records(
        &self,
        Parameters(HsRecordsParams { host }): Parameters<HsRecordsParams>,
    ) -> Result<String, String> {
        let r = crate::api::headscale::records(
            State(self.state.clone()),
            Query(crate::api::headscale::HsRecordsQuery {
                host: host.unwrap_or_else(|| "tc-bj".into()),
                path: "/opt/desk/hs-data/extra-records.json".into(),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(
        description = "远程执行(tailnet SSH 一发式,断线自动指数退避重试):host+command,可选 expect 等输出、timeout 限秒——管理级动词"
    )]
    async fn session_run(
        &self,
        Parameters(SessionRunParams {
            host,
            user,
            command,
            expect,
            timeout_secs,
        }): Parameters<SessionRunParams>,
    ) -> Result<String, String> {
        let r = crate::api::sessions_run::run(
            State(self.state.clone()),
            Json(crate::api::sessions_run::SessionRunRequest {
                host,
                user: user.unwrap_or_else(|| "ray".into()),
                command,
                expect,
                timeout_secs: timeout_secs.unwrap_or(60),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "系统信息:版本/docker/disk-usage/metrics 汇总")]
    async fn system_info(&self) -> Result<String, String> {
        let r = crate::api::system::info(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "反代(Traefik)状态:运行版本/启用态/配置")]
    async fn proxy_status(&self) -> Result<String, String> {
        let r = crate::api::proxy::status(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出备份(全部)")]
    async fn backups_list(&self) -> Result<String, String> {
        let r = crate::api::backups::list_all_backups(
            State(self.state.clone()),
            Query(crate::api::backups::ListAllBackupsQuery { limit: 100 }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "列出告警规则")]
    async fn alerts_list(&self) -> Result<String, String> {
        let r = crate::api::alerts::list(State(self.state.clone()))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    // ── 容器操作 ──

    #[tool(description = "启动容器")]
    async fn container_start(
        &self,
        Parameters(ContainerIdParams { id }): Parameters<ContainerIdParams>,
    ) -> Result<String, String> {
        let r = crate::api::containers::start(State(self.state.clone()), axum::extract::Path(id))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "停止容器")]
    async fn container_stop(
        &self,
        Parameters(ContainerIdParams { id }): Parameters<ContainerIdParams>,
    ) -> Result<String, String> {
        let r = crate::api::containers::stop(State(self.state.clone()), axum::extract::Path(id))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "重启容器")]
    async fn container_restart(
        &self,
        Parameters(ContainerIdParams { id }): Parameters<ContainerIdParams>,
    ) -> Result<String, String> {
        let r = crate::api::containers::restart(State(self.state.clone()), axum::extract::Path(id))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "读容器日志(尾部 100 行,文本)")]
    async fn container_logs(
        &self,
        Parameters(ContainerIdParams { id }): Parameters<ContainerIdParams>,
    ) -> Result<String, String> {
        let r = crate::api::containers::logs(
            State(self.state.clone()),
            axum::extract::Path(id),
            Query(crate::api::containers::LogParams {
                tail: 100,
                timestamps: false,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    // ── 栈操作 ──

    #[tool(description = "部署(或更新)compose 栈")]
    async fn stack_deploy(
        &self,
        Parameters(StackIdParams { id }): Parameters<StackIdParams>,
    ) -> Result<String, String> {
        let r = crate::api::compose::deploy(State(self.state.clone()), axum::extract::Path(id))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    #[tool(description = "下线 compose 栈(容器停删,卷按现语义)")]
    async fn stack_down(
        &self,
        Parameters(StackIdParams { id }): Parameters<StackIdParams>,
    ) -> Result<String, String> {
        let r = crate::api::compose::down(State(self.state.clone()), axum::extract::Path(id))
            .await
            .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }

    // ── registry ──

    #[tool(description = "测试 registry 连接(探测镜像可达性;可选指定 image)")]
    async fn registry_test(
        &self,
        Parameters(RegistryTestParams { id }): Parameters<RegistryTestParams>,
    ) -> Result<String, String> {
        let r = crate::api::registries::test(
            State(self.state.clone()),
            axum::extract::Path(id),
            Query(crate::api::registries::TestQuery { image: None }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(body_to_text(r))
    }
}

// ────────────────────────── 响应转文本 ──────────────────────────

/// axum IntoResponse 结果 → 纯文本(MCP 工具输出走 text 内容块)。
/// 这些 handler 均为即时 JSON,无流。
fn body_to_text<R: axum::response::IntoResponse>(resp: R) -> String {
    let body = resp.into_response().into_body();
    let bytes = futures_executor::block_on(async {
        use http_body_util::BodyExt;
        body.collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default()
    });
    String::from_utf8_lossy(&bytes).to_string()
}

// ────────────────────────── 挂载 ──────────────────────────

/// 独立 /mcp 端点(根路径,与 /registry/npm 同级;不经 /api/v1 前缀)。
/// 自带 require_auth 层:session cookie / Bearer API token / X-Pier-Peer-Token
/// 三轨鉴权与 API 面同档。
pub fn mcp_public_router(state: SharedState) -> axum::Router<SharedState> {
    // allowed_hosts:本地三形恒放行;舰队域从 settings 表 proxy.platform_domain 读
    // (main.rs 同源键,zero hardcode——域变更改设置不改码)。
    // DB 锁拿不到时退化为仅本地三形(域头会被拒,但服务不炸)。
    let platform_domain: String = match state.db.lock() {
        Ok(db) => db
            .query_row(
                "SELECT value FROM settings WHERE key = 'proxy.platform_domain'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    let mut hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if !platform_domain.is_empty() {
        hosts.push(platform_domain);
    }
    mcp_router_with_hosts(state, hosts)
}

fn mcp_router_with_hosts(state: SharedState, hosts: Vec<String>) -> axum::Router<SharedState> {
    use crate::auth::middleware::require_auth;
    use axum::middleware::from_fn_with_state;
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts(hosts);
    let state_for_auth = state.clone();
    let svc = StreamableHttpService::new(
        move || {
            Ok(PierMcp {
                state: state.clone(),
            })
        },
        LocalSessionManager::default().into(),
        config,
    );
    axum::Router::new()
        .route_service("/", svc)
        .layer(from_fn_with_state(state_for_auth, require_auth))
}
