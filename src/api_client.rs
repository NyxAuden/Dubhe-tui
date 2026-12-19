//! 面向 `dubhe-tui serve` 控制面管理 API 的强类型客户端（供 TUI 与 CLI 复用）。

use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde_json::Value;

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
        let resp = Self::check_resp(
            self.http
                .put(format!("{}/api/v1/settings", self.base_url))
                .bearer_auth(&self.token)
                .json(settings)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn create_node(&self, req: &CreateNodeRequest) -> Result<Node> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/nodes", self.base_url))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn update_node(&self, id: i64, req: &CreateNodeRequest) -> Result<Node> {
        let resp = Self::check_resp(
            self.http
                .put(format!("{}/api/v1/nodes/{id}", self.base_url))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn update_node_extra_config(
        &self,
        id: i64,
        extras: &NodeExtraConfig,
    ) -> Result<Node> {
        let resp = Self::check_resp(
            self.http
                .put(format!("{}/api/v1/nodes/{id}/extras", self.base_url))
                .bearer_auth(&self.token)
                .json(extras)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn sync_all_nodes(&self) -> Result<()> {
        Self::check_resp(
            self.http
                .post(format!("{}/api/v1/nodes/sync-all", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    pub async fn preview_node_config(&self, id: i64) -> Result<Value> {
        let resp = Self::check_resp(
            self.http
                .get(format!("{}/api/v1/nodes/{id}/config", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn delete_node(&self, id: i64) -> Result<()> {
        Self::check_resp(
            self.http
                .delete(format!("{}/api/v1/nodes/{id}", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    pub async fn sync_node(&self, id: i64) -> Result<Value> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/nodes/{id}/sync", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn reset_node_traffic(&self, id: i64) -> Result<Node> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/nodes/{id}/reset-traffic", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn test_node(&self, id: i64) -> Result<Value> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/nodes/{id}/test", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn probe_node_reality(
        &self,
        id: i64,
        req: &RealityProbeRequest,
    ) -> Result<RealityProbeReport> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/nodes/{id}/probe-reality", self.base_url))
                .timeout(Duration::from_secs(35))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn create_inbound(&self, req: &CreateInboundRequest) -> Result<Inbound> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/inbounds", self.base_url))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn update_inbound(&self, id: i64, req: &CreateInboundRequest) -> Result<Inbound> {
        let resp = Self::check_resp(
            self.http
                .put(format!("{}/api/v1/inbounds/{id}", self.base_url))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn generate_self_signed_cert(
        &self,
        domains: &[String],
        days: u32,
        out_dir: &str,
    ) -> Result<Value> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/certs/self-signed", self.base_url))
                .bearer_auth(&self.token)
                .json(&serde_json::json!({
                    "domains": domains,
                    "days": days,
                    "out_dir": out_dir,
                }))
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn toggle_inbound(&self, id: i64) -> Result<Inbound> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/inbounds/{id}/toggle", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn rotate_inbound_ech(&self, id: i64, public_name: Option<&str>) -> Result<Inbound> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/inbounds/{id}/rotate-ech", self.base_url))
                .bearer_auth(&self.token)
                .json(&serde_json::json!({ "public_name": public_name }))
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn delete_inbound(&self, id: i64) -> Result<()> {
        Self::check_resp(
            self.http
                .delete(format!("{}/api/v1/inbounds/{id}", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    pub async fn create_user(&self, req: &CreateUserRequest) -> Result<User> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/users", self.base_url))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn update_user(&self, id: i64, req: &UpdateUserRequest) -> Result<User> {
        let resp = Self::check_resp(
            self.http
                .put(format!("{}/api/v1/users/{id}", self.base_url))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn delete_user(&self, id: i64) -> Result<()> {
        Self::check_resp(
            self.http
                .delete(format!("{}/api/v1/users/{id}", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    pub async fn renew_user(&self, id: i64, days: i64, reset_traffic: bool) -> Result<User> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/users/{id}/renew", self.base_url))
                .bearer_auth(&self.token)
                .json(&RenewUserRequest {
                    days,
                    reset_traffic,
                })
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn reset_user_traffic(&self, id: i64) -> Result<User> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/users/{id}/reset-traffic", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn reset_user_token(&self, id: i64) -> Result<User> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/users/{id}/reset-token", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn kick_user(&self, id: i64) -> Result<usize> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/users/{id}/kick", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        let val: Value = resp.json().await?;
        Ok(val["kicked"].as_u64().unwrap_or(0) as usize)
    }

    pub async fn user_subscription(&self, id: i64) -> Result<UserSubscriptionPreview> {
        let resp = Self::check_resp(
            self.http
                .get(format!("{}/api/v1/users/{id}/subscription", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn list_connections(&self) -> Result<Vec<ClusterConnection>> {
        let resp = Self::check_resp(
            self.http
                .get(format!("{}/api/v1/connections", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn close_connection(&self, node_id: i64, conn_id: u64) -> Result<()> {
        Self::check_resp(
            self.http
                .delete(format!(
                    "{}/api/v1/connections/{node_id}/{conn_id}",
                    self.base_url
                ))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    pub async fn close_node_connections(&self, node_id: i64) -> Result<()> {
        Self::check_resp(
            self.http
                .delete(format!("{}/api/v1/connections/{node_id}", self.base_url))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(())
    }

    pub async fn batch_users(&self, req: &BatchUsersRequest) -> Result<BatchActionResult> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/users/batch", self.base_url))
                .bearer_auth(&self.token)
                .json(req)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn node_deployments(
        &self,
        node_id: i64,
        limit: usize,
    ) -> Result<Vec<NodeDeployment>> {
        let resp = Self::check_resp(
            self.http
                .get(format!(
                    "{}/api/v1/nodes/{node_id}/deployments?limit={limit}",
                    self.base_url
                ))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn rollback_node(
        &self,
        node_id: i64,
        deployment_id: &str,
    ) -> Result<AgentApplyResponse> {
        let resp = Self::check_resp(
            self.http
                .post(format!(
                    "{}/api/v1/nodes/{node_id}/rollback/{deployment_id}",
                    self.base_url
                ))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }

    pub async fn node_logs(&self, node_id: i64, tail: usize) -> Result<Vec<String>> {
        let resp = Self::check_resp(
            self.http
                .get(format!(
                    "{}/api/v1/nodes/{node_id}/logs?tail={tail}",
                    self.base_url
                ))
                .bearer_auth(&self.token)
                .send()
                .await?,
        )
        .await?;
        let body: AgentLogsResponse = resp.json().await?;
        Ok(body.lines)
    }

    pub async fn daily_analytics(
        &self,
        days: usize,
        user_id: Option<i64>,
    ) -> Result<Vec<DailyTrafficPoint>> {
        let url = match user_id {
            Some(uid) => format!(
                "{}/api/v1/analytics/daily?days={days}&user_id={uid}",
                self.base_url
            ),
            None => format!("{}/api/v1/analytics/daily?days={days}", self.base_url),
        };
        let resp =
            Self::check_resp(self.http.get(url).bearer_auth(&self.token).send().await?).await?;
        Ok(resp.json().await?)
    }

    pub async fn sub_logs(&self, user_id: Option<i64>, limit: usize) -> Result<Vec<SubAccessLog>> {
        let url = match user_id {
            Some(uid) => format!(
                "{}/api/v1/sub-logs?user_id={uid}&limit={limit}",
                self.base_url
            ),
            None => format!("{}/api/v1/sub-logs?limit={limit}", self.base_url),
        };
        let resp =
            Self::check_resp(self.http.get(url).bearer_auth(&self.token).send().await?).await?;
        Ok(resp.json().await?)
    }

    pub async fn backup_db(&self, dest: &str) -> Result<Value> {
        let resp = Self::check_resp(
            self.http
                .post(format!("{}/api/v1/backup", self.base_url))
                .bearer_auth(&self.token)
                .json(&serde_json::json!({ "dest": dest }))
                .send()
                .await?,
        )
        .await?;
        Ok(resp.json().await?)
    }
}
