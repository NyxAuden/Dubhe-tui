//! 统一多节点操作抽象层：透明屏蔽 `Local` 直连与 `Agent` 远端桥接差异，
//! 并支持每个远端节点独立的自定义 CA / 自签证书 PEM 严格 TLS 钉扎校验。

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Certificate, Client, RequestBuilder};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub use crate::crypto::validate_agent_url;
use crate::dubhe_client::{DubheAdminClient, apply_local_config_with_client};
use crate::models::{
    AgentApplyRequest, AgentApplyResponse, AgentLogsResponse, DubheConnection,
    DubheConnectionsResponse, DubheStats, DubheStatus, DubheUserStat, Node, NodeMode,
    RealityProbeReport, RealityProbeRequest,
};
use crate::reality_probe::probe_reality_targets;

#[derive(Clone)]
pub struct NodeClient {
    http: Client,
    local_http: Client,
    ca_clients: Arc<Mutex<HashMap<(String, u128), Client>>>,
}

impl Default for NodeClient {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeClient {
    pub fn new() -> Self {
        crate::tls::ensure_crypto_provider();
        let http = Client::builder()
            .timeout(Duration::from_secs(12))
            .build()
            .expect("HTTP 客户端构建失败");
        let local_http = Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .expect("回环 HTTP 客户端构建失败");
        Self {
            http,
            local_http,
            ca_clients: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn local_admin(&self, node: &Node) -> DubheAdminClient {
        DubheAdminClient::with_client(
            self.local_http.clone(),
            &node.dubhe_api_addr,
            &node.dubhe_api_token,
        )
    }

    /// 按节点可选 `agent_ca_cert` 构造或复用带自定义 CA 根信任的 `reqwest::Client`
    /// （按文件路径 + mtime 缓存，磁盘证书轮换后自动刷新；严格校验证书，绝不跳过验证）。
    async fn client_for_node(&self, node: &Node) -> Result<Client> {
        let Some(ca_spec) = node
            .agent_ca_cert
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(self.http.clone());
        };

        let is_inline_pem = ca_spec.contains("-----BEGIN CERTIFICATE-----");
        let mtime_key = if is_inline_pem {
            0u128
        } else {
            tokio::fs::metadata(ca_spec)
                .await
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        };
        let cache_key = (ca_spec.to_owned(), mtime_key);

        if let Some(cached) = self
            .ca_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cache_key)
            .cloned()
        {
            return Ok(cached);
        }

        let pem_bytes = if is_inline_pem {
            ca_spec.as_bytes().to_vec()
        } else {
            tokio::fs::read(ca_spec).await.with_context(|| {
                format!("读取节点 {} 自定义 CA 证书文件失败: {ca_spec}", node.name)
            })?
        };
        let certs = Certificate::from_pem_bundle(&pem_bytes)
            .with_context(|| format!("解析节点 {} 自定义 CA PEM 证书失败", node.name))?;
        if certs.is_empty() {
            bail!("节点 {} 自定义 CA PEM 中不包含有效证书", node.name);
        }
        let built = Client::builder()
            .timeout(Duration::from_secs(12))
            .tls_certs_only(certs)
            .build()
            .context("构建自定义 CA HTTPS 客户端失败")?;

        let mut cache = self.ca_clients.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() > 256 {
            cache.clear();
        }
        cache.retain(|(spec, _), _| spec != ca_spec);
        cache.insert(cache_key, built.clone());
        Ok(built)
    }

    fn agent_creds<'a>(&self, node: &'a Node) -> Result<(String, &'a str)> {
        let raw_url = node
            .agent_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("节点 {} 缺少 agent_url", node.name))?;
        let url = validate_agent_url(raw_url)
            .with_context(|| format!("节点 {} 的 agent_url 无效", node.name))?;
        let token = node
            .agent_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("节点 {} 缺少 agent_token", node.name))?;
        Ok((url, token))
    }

    async fn agent_prepare<'a>(&self, node: &'a Node) -> Result<(Client, String, &'a str)> {
        let (url, token) = self.agent_creds(node)?;
        let http = self.client_for_node(node).await?;
        Ok((http, url, token))
    }

    async fn agent_send_checked(
        req: RequestBuilder,
        token: &str,
        label: &str,
        include_body_on_err: bool,
    ) -> Result<reqwest::Response> {
        let resp = req
            .bearer_auth(token)
            .send()
            .await
            .with_context(|| format!("{label} 请求失败"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            if include_body_on_err {
                let text = resp.text().await.unwrap_or_default();
                bail!("{label} 返回 ({status}): {text}");
            }
            bail!("{label} 返回 {status}");
        }
        Ok(resp)
    }

    async fn agent_get_json<T: DeserializeOwned>(&self, node: &Node, path: &str) -> Result<T> {
        let (http, url, token) = self.agent_prepare(node).await?;
        let label = format!("远端 {path}");
        Self::agent_send_checked(http.get(format!("{url}{path}")), token, &label, false)
            .await?
            .json()
            .await
            .with_context(|| format!("解析远端 {path} 响应 JSON 失败"))
    }

    async fn agent_post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        node: &Node,
        path: &str,
        body: &B,
        timeout: Option<Duration>,
    ) -> Result<T> {
        let (http, url, token) = self.agent_prepare(node).await?;
        let mut req = http.post(format!("{url}{path}")).json(body);
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        let label = format!("远端 Agent {path}");
        Self::agent_send_checked(req, token, &label, true)
            .await?
            .json()
            .await
            .with_context(|| format!("解析远端 {path} 响应失败"))
    }

    async fn agent_delete_ok(&self, node: &Node, path: &str, label: &str) -> Result<()> {
        let (http, url, token) = self.agent_prepare(node).await?;
        Self::agent_send_checked(http.delete(format!("{url}{path}")), token, label, false).await?;
        Ok(())
    }

    pub async fn healthz(&self, node: &Node) -> Result<()> {
        match node.mode {
            NodeMode::Local => self.local_admin(node).healthz().await,
            NodeMode::Agent => {
                let val: Value = self.agent_get_json(node, "/agent/health").await?;
                match val.get("dubhe_healthy").and_then(Value::as_bool) {
                    Some(true) => Ok(()),
                    Some(false) => bail!("远端 Agent 在线，但 dubhe 内核未就绪"),
                    None => bail!("远端 Agent /agent/health 响应缺少布尔字段 dubhe_healthy"),
                }
            }
        }
    }

    pub async fn status(&self, node: &Node) -> Result<DubheStatus> {
        match node.mode {
            NodeMode::Local => self.local_admin(node).status().await,
            NodeMode::Agent => self.agent_get_json(node, "/agent/status").await,
        }
    }

    pub async fn stats(&self, node: &Node) -> Result<DubheStats> {
        match node.mode {
            NodeMode::Local => self.local_admin(node).stats().await,
            NodeMode::Agent => self.agent_get_json(node, "/agent/stats").await,
        }
    }

    pub async fn user_stats(&self, node: &Node) -> Result<Vec<DubheUserStat>> {
        match node.mode {
            NodeMode::Local => self.local_admin(node).user_stats().await,
            NodeMode::Agent => self.agent_get_json(node, "/agent/stats/users").await,
        }
    }

    pub async fn set_user_limits(
        &self,
        node: &Node,
        inbound: &str,
        user: &str,
        quota_bytes: Option<u64>,
        expires_at_ms: Option<u64>,
    ) -> Result<()> {
        match node.mode {
            NodeMode::Local => {
                let _ = self
                    .local_admin(node)
                    .set_user_limits(inbound, user, quota_bytes, expires_at_ms)
                    .await?;
                Ok(())
            }
            NodeMode::Agent => {
                let (http, url, token) = self.agent_prepare(node).await?;
                let mut params = vec![
                    format!("inbound={}", utf8_percent_encode(inbound, NON_ALPHANUMERIC)),
                    format!("user={}", utf8_percent_encode(user, NON_ALPHANUMERIC)),
                ];
                if let Some(q) = quota_bytes {
                    params.push(format!("quota_bytes={q}"));
                }
                if let Some(e) = expires_at_ms {
                    params.push(format!("expires_at_ms={e}"));
                }
                let req = http.post(format!(
                    "{url}/agent/stats/users/limits?{}",
                    params.join("&")
                ));
                Self::agent_send_checked(req, token, "远端 limits", false).await?;
                Ok(())
            }
        }
    }

    pub async fn connections(&self, node: &Node) -> Result<Vec<DubheConnection>> {
        match node.mode {
            NodeMode::Local => self.local_admin(node).connections().await,
            NodeMode::Agent => {
                let body: DubheConnectionsResponse =
                    self.agent_get_json(node, "/agent/connections").await?;
                Ok(body.connections)
            }
        }
    }

    pub async fn close_connection(&self, node: &Node, conn_id: u64) -> Result<bool> {
        match node.mode {
            NodeMode::Local => self.local_admin(node).close_connection(conn_id).await,
            NodeMode::Agent => {
                let (http, url, token) = self.agent_prepare(node).await?;
                let resp = http
                    .delete(format!("{url}/agent/connections/{conn_id}"))
                    .bearer_auth(token)
                    .send()
                    .await?;
                Ok(resp.status().is_success())
            }
        }
    }

    pub async fn close_all_connections(&self, node: &Node) -> Result<()> {
        match node.mode {
            NodeMode::Local => self.local_admin(node).close_all_connections().await,
            NodeMode::Agent => {
                self.agent_delete_ok(node, "/agent/connections", "远端断开全部连接")
                    .await
            }
        }
    }

    pub async fn apply_config(
        &self,
        node: &Node,
        deployment_id: &str,
        config: &Value,
    ) -> Result<AgentApplyResponse> {
        match node.mode {
            NodeMode::Local => {
                let admin = self.local_admin(node);
                apply_local_config_with_client(
                    &node.dubhe_bin,
                    Path::new(&node.dubhe_config_path),
                    &node.dubhe_api_addr,
                    &node.dubhe_api_token,
                    node.dubhe_pid_file.as_deref().map(Path::new),
                    None,
                    deployment_id,
                    config,
                    Some(&admin),
                )
                .await
            }
            NodeMode::Agent => {
                self.agent_post_json(
                    node,
                    "/agent/apply",
                    &AgentApplyRequest {
                        deployment_id: deployment_id.to_owned(),
                        config: config.clone(),
                    },
                    None,
                )
                .await
            }
        }
    }

    /// 拉取节点最近日志（Agent 模式调用 `/agent/logs`，Local 模式尝试读取 systemd `journalctl`）。
    pub async fn logs(&self, node: &Node, tail: usize) -> Result<Vec<String>> {
        let tail = tail.clamp(1, 1000);
        match node.mode {
            NodeMode::Agent => {
                let body: AgentLogsResponse = self
                    .agent_get_json(node, &format!("/agent/logs?tail={tail}"))
                    .await?;
                Ok(body.lines)
            }
            NodeMode::Local => {
                if let Ok(output) = tokio::process::Command::new("journalctl")
                    .args(["-u", "dubhe", "-n", &tail.to_string(), "--no-pager"])
                    .output()
                    .await
                    && output.status.success()
                {
                    let lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
                        .lines()
                        .map(str::to_owned)
                        .collect();
                    if !lines.is_empty() {
                        return Ok(lines);
                    }
                }
                Ok(vec![
                    format!("[local] 节点 {} 为本机直连模式", node.name),
                    format!("[local] dubhe 配置路径: {}", node.dubhe_config_path),
                    format!("[local] dubhe Admin API: {}", node.dubhe_api_addr),
                    format!(
                        "[local] 当前状态: online={} rev={} last_apply={}",
                        node.online,
                        node.active_revision,
                        node.last_apply_result.as_deref().unwrap_or("-")
                    ),
                    "[local] 提示：若需在 TUI 中查看实时 stdout/stderr，请使用 systemd (journalctl -u dubhe) 或 `dubhe-tui agent --manage`。".to_owned(),
                ])
            }
        }
    }

    /// 在目标节点本机执行 REALITY / ShadowTLS 伪装目标探测（Local 模式直接测，Agent 模式委派远端测）。
    pub async fn probe_reality(
        &self,
        node: &Node,
        req: &RealityProbeRequest,
    ) -> Result<RealityProbeReport> {
        let mut effective = req.clone();
        if effective
            .reference_host
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            effective.reference_host = Some(node.public_host.clone());
        }
        match node.mode {
            NodeMode::Local => Ok(probe_reality_targets(&effective).await),
            NodeMode::Agent => {
                self.agent_post_json(
                    node,
                    "/agent/probe-reality",
                    &effective,
                    Some(Duration::from_secs(30)),
                )
                .await
            }
        }
    }
}
