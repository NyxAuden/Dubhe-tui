//! 面向 `dubhe-tui serve` 控制面管理 API 的强类型客户端（供 TUI 与 CLI 复用）。

use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::models::{
    AgentApplyResponse, AgentLogsResponse, AppSettings, BatchActionResult, BatchUsersRequest,
    ClusterConnection, CreateInboundRequest, CreateNodeRequest, CreateUserRequest,
    DailyTrafficPoint, Inbound, Node, NodeDeployment, NodeExtraConfig, OverviewResponse,
    RealityProbeReport, RealityProbeRequest, RenewUserRequest, SubAccessLog, UpdateUserRequest,
    User, UserSubscriptionPreview,
};

#[derive(Clone)]
pub struct PanelClient {
    http: Client,
    base_url: String,
    token: String,
}

impl PanelClient {
    pub fn new(base_url: &str, token: &str) -> Result<Self> {
        crate::tls::ensure_crypto_provider();
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("初始化控制面客户端失败")?;
        let trimmed = base_url.trim().trim_end_matches('/');
        let url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_owned()
        } else {
            format!("http://{trimmed}")
        };
        Ok(Self {
            http,
            base_url: url,
            token: token.to_owned(),
        })
    }

    async fn check_resp(resp: reqwest::Response) -> Result<reqwest::Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if let Ok(val) = serde_json::from_str::<Value>(&text)
            && let Some(msg) = val["error"].as_str()
        {
            bail!("API 错误 ({status}): {msg}");
        }
        bail!("API 错误 ({status}): {text}");
    }

    async fn send_checked(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        Self::check_resp(req.bearer_auth(&self.token).send().await?).await
    }

    async fn send_json<T: DeserializeOwned>(&self, req: reqwest::RequestBuilder) -> Result<T> {
        Ok(self.send_checked(req).await?.json().await?)
    }

    async fn send_ok(&self, req: reqwest::RequestBuilder) -> Result<()> {
        self.send_checked(req).await?;
        Ok(())
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send_json(self.http.get(format!("{}{path}", self.base_url)))
            .await
    }

    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send_json(
            self.http
                .post(format!("{}{path}", self.base_url))
                .json(body),
        )
        .await
    }

    async fn post_empty_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send_json(self.http.post(format!("{}{path}", self.base_url)))
            .await
    }

    async fn post_empty_ok(&self, path: &str) -> Result<()> {
        self.send_ok(self.http.post(format!("{}{path}", self.base_url)))
            .await
    }

    async fn put_json<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T> {
        self.send_json(self.http.put(format!("{}{path}", self.base_url)).json(body))
            .await
    }

    async fn delete_ok(&self, path: &str) -> Result<()> {
        self.send_ok(self.http.delete(format!("{}{path}", self.base_url)))
            .await
    }

    pub async fn overview(&self) -> Result<OverviewResponse> {
        let resp = Self::check_resp(
            self.http
                .get(format!("{}/api/v1/overview", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await
                .context("无法连接到 dubhe-tui 控制面")?,
        )
        .await?;
        resp.json().await.context("解析 overview 失败")
    }

    pub async fn save_settings(&self, settings: &AppSettings) -> Result<AppSettings> {
        self.put_json("/api/v1/settings", settings).await
    }

    pub async fn create_node(&self, req: &CreateNodeRequest) -> Result<Node> {
        self.post_json("/api/v1/nodes", req).await
    }

    pub async fn update_node(&self, id: i64, req: &CreateNodeRequest) -> Result<Node> {
        self.put_json(&format!("/api/v1/nodes/{id}"), req).await
    }

    pub async fn update_node_extra_config(
        &self,
        id: i64,
        extras: &NodeExtraConfig,
    ) -> Result<Node> {
        self.put_json(&format!("/api/v1/nodes/{id}/extras"), extras)
            .await
    }

    pub async fn sync_all_nodes(&self) -> Result<()> {
        self.post_empty_ok("/api/v1/nodes/sync-all").await
    }

    pub async fn preview_node_config(&self, id: i64) -> Result<Value> {
        self.get_json(&format!("/api/v1/nodes/{id}/config")).await
    }

    pub async fn delete_node(&self, id: i64) -> Result<()> {
        self.delete_ok(&format!("/api/v1/nodes/{id}")).await
    }

    pub async fn sync_node(&self, id: i64) -> Result<Value> {
        self.post_empty_json(&format!("/api/v1/nodes/{id}/sync"))
            .await
    }

    pub async fn reset_node_traffic(&self, id: i64) -> Result<Node> {
        self.post_empty_json(&format!("/api/v1/nodes/{id}/reset-traffic"))
            .await
    }

    pub async fn test_node(&self, id: i64) -> Result<Value> {
        self.post_empty_json(&format!("/api/v1/nodes/{id}/test"))
            .await
    }

    pub async fn probe_node_reality(
        &self,
        id: i64,
        req: &RealityProbeRequest,
    ) -> Result<RealityProbeReport> {
        self.send_json(
            self.http
                .post(format!("{}/api/v1/nodes/{id}/probe-reality", self.base_url))
                .timeout(Duration::from_secs(35))
                .json(req),
        )
        .await
    }

    pub async fn create_inbound(&self, req: &CreateInboundRequest) -> Result<Inbound> {
        self.post_json("/api/v1/inbounds", req).await
    }

    pub async fn update_inbound(&self, id: i64, req: &CreateInboundRequest) -> Result<Inbound> {
        self.put_json(&format!("/api/v1/inbounds/{id}"), req).await
    }

    pub async fn generate_self_signed_cert(
        &self,
        domains: &[String],
        days: u32,
        out_dir: &str,
    ) -> Result<Value> {
        self.post_json(
            "/api/v1/certs/self-signed",
            &json!({ "domains": domains, "days": days, "out_dir": out_dir }),
        )
        .await
    }

    pub async fn toggle_inbound(&self, id: i64) -> Result<Inbound> {
        self.post_empty_json(&format!("/api/v1/inbounds/{id}/toggle"))
            .await
    }

    pub async fn rotate_inbound_ech(&self, id: i64, public_name: Option<&str>) -> Result<Inbound> {
        self.post_json(
            &format!("/api/v1/inbounds/{id}/rotate-ech"),
            &json!({ "public_name": public_name }),
        )
        .await
    }

    pub async fn delete_inbound(&self, id: i64) -> Result<()> {
        self.delete_ok(&format!("/api/v1/inbounds/{id}")).await
    }

    pub async fn create_user(&self, req: &CreateUserRequest) -> Result<User> {
        self.post_json("/api/v1/users", req).await
    }

    pub async fn update_user(&self, id: i64, req: &UpdateUserRequest) -> Result<User> {
        self.put_json(&format!("/api/v1/users/{id}"), req).await
    }

    pub async fn delete_user(&self, id: i64) -> Result<()> {
        self.delete_ok(&format!("/api/v1/users/{id}")).await
    }

    pub async fn renew_user(&self, id: i64, days: i64, reset_traffic: bool) -> Result<User> {
        self.post_json(
            &format!("/api/v1/users/{id}/renew"),
            &RenewUserRequest {
                days,
                reset_traffic,
            },
        )
        .await
    }

    pub async fn reset_user_traffic(&self, id: i64) -> Result<User> {
        self.post_empty_json(&format!("/api/v1/users/{id}/reset-traffic"))
            .await
    }

    pub async fn reset_user_token(&self, id: i64) -> Result<User> {
        self.post_empty_json(&format!("/api/v1/users/{id}/reset-token"))
            .await
    }

    pub async fn kick_user(&self, id: i64) -> Result<usize> {
        let val: Value = self
            .post_empty_json(&format!("/api/v1/users/{id}/kick"))
            .await?;
        Ok(val["kicked"].as_u64().unwrap_or(0) as usize)
    }

    pub async fn user_subscription(&self, id: i64) -> Result<UserSubscriptionPreview> {
        self.get_json(&format!("/api/v1/users/{id}/subscription"))
            .await
    }

    pub async fn list_connections(&self) -> Result<Vec<ClusterConnection>> {
        self.get_json("/api/v1/connections").await
    }

    pub async fn close_connection(&self, node_id: i64, conn_id: u64) -> Result<()> {
        self.delete_ok(&format!("/api/v1/connections/{node_id}/{conn_id}"))
            .await
    }

    pub async fn close_node_connections(&self, node_id: i64) -> Result<()> {
        self.delete_ok(&format!("/api/v1/connections/{node_id}"))
            .await
    }

    pub async fn batch_users(&self, req: &BatchUsersRequest) -> Result<BatchActionResult> {
        self.post_json("/api/v1/users/batch", req).await
    }

    pub async fn node_deployments(
        &self,
        node_id: i64,
        limit: usize,
    ) -> Result<Vec<NodeDeployment>> {
        self.get_json(&format!(
            "/api/v1/nodes/{node_id}/deployments?limit={limit}"
        ))
        .await
    }

    pub async fn rollback_node(
        &self,
        node_id: i64,
        deployment_id: &str,
    ) -> Result<AgentApplyResponse> {
        self.post_empty_json(&format!("/api/v1/nodes/{node_id}/rollback/{deployment_id}"))
            .await
    }

    pub async fn node_logs(&self, node_id: i64, tail: usize) -> Result<Vec<String>> {
        let body: AgentLogsResponse = self
            .get_json(&format!("/api/v1/nodes/{node_id}/logs?tail={tail}"))
            .await?;
        Ok(body.lines)
    }

    pub async fn daily_analytics(
        &self,
        days: usize,
        user_id: Option<i64>,
    ) -> Result<Vec<DailyTrafficPoint>> {
        let path = match user_id {
            Some(uid) => format!("/api/v1/analytics/daily?days={days}&user_id={uid}"),
            None => format!("/api/v1/analytics/daily?days={days}"),
        };
        self.get_json(&path).await
    }

    pub async fn sub_logs(&self, user_id: Option<i64>, limit: usize) -> Result<Vec<SubAccessLog>> {
        let path = match user_id {
            Some(uid) => format!("/api/v1/sub-logs?user_id={uid}&limit={limit}"),
            None => format!("/api/v1/sub-logs?limit={limit}"),
        };
        self.get_json(&path).await
    }

    pub async fn backup_db(&self, dest: &str) -> Result<Value> {
        self.post_json("/api/v1/backup", &json!({ "dest": dest }))
            .await
    }
}
