//! 节点管理与部署历史快照/回滚查询。

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};

use crate::crypto::generate_secret_token;
use crate::models::{CreateNodeRequest, Node, NodeDeployment, NodeExtraConfig, NodeMode};

use super::Store;
use super::billing::initial_reset_ym_for_day;

/// 节点运行态局部更新参数（实现 `Default`，未显式指定的字段保持原值）。
#[derive(Debug, Clone, Default)]
pub struct NodeRuntimeUpdate<'a> {
    pub online: bool,
    pub last_error: Option<&'a str>,
    pub active_deployment_id: Option<&'a str>,
    pub active_revision: Option<i64>,
    pub last_apply_result: Option<&'a str>,
    pub active_connections: Option<i64>,
    pub total_uplink: Option<i64>,
    pub total_downlink: Option<i64>,
}

/// 节点配置部署历史记录参数。
#[derive(Debug, Clone)]
pub struct DeploymentRecord<'a> {
    pub deployment_id: &'a str,
    pub business_hash: &'a str,
    pub mode: &'a str,
    pub result: &'a str,
    pub active_users: usize,
    pub config_json: &'a str,
    pub message: &'a str,
}

impl Store {
    // ------------------------------------------------------------------------
    // 节点管理与部署历史
    // ------------------------------------------------------------------------

    pub fn list_nodes(&self) -> Result<Vec<Node>> {
        let conn = self.lock();
        list_nodes_conn(&conn)
    }

    pub fn get_node(&self, id: i64) -> Result<Option<Node>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, name, public_host, group_name, mode, enabled, traffic_multiplier,
                    dubhe_bin, dubhe_config_path, dubhe_api_addr, dubhe_api_token, dubhe_pid_file,
                    agent_url, agent_token, agent_ca_cert, online, last_seen_ms, last_error,
                    active_deployment_id, active_revision, last_business_hash, last_apply_result,
                    active_connections, total_uplink, total_downlink, created_at_ms,
                    extra_config_json,
                    quota_bytes, used_uplink, used_downlink, reset_day, last_reset_ym
             FROM nodes WHERE id = ?1",
            params![id],
            map_node,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn create_node(&self, req: CreateNodeRequest) -> Result<Node> {
        let name = req.name.trim();
        let host = req.public_host.trim();
        if name.is_empty() || host.is_empty() {
            bail!("节点名称和公网地址不得为空");
        }
        let api_token = if req.dubhe_api_token.trim().is_empty() {
            generate_secret_token(24)
        } else {
            req.dubhe_api_token.trim().to_owned()
        };
        if api_token.len() < 16 {
            bail!("dubhe Admin API token 长度不得少于 16 字节");
        }
        let agent_url = match req
            .agent_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(crate::crypto::validate_agent_url(raw)?),
            None => None,
        };
        if req.mode == NodeMode::Agent && agent_url.is_none() {
            bail!("Agent 模式节点必须填写 agent_url");
        }
        let multiplier = normalize_multiplier(req.traffic_multiplier)?;
        let quota_bytes = req.quota_bytes.unwrap_or(0).max(0);
        let reset_day = req.reset_day.flatten();
        if let Some(day) = reset_day
            && !(1..=28).contains(&day)
        {
            bail!("节点自动重置日必须在 1..=28 之间");
        }
        let now = Timestamp::now();
        let now_ms = now.as_millisecond();
        let last_reset_ym = initial_reset_ym_for_day(reset_day, now);
        let group = if req.group_name.trim().is_empty() {
            "default".to_owned()
        } else {
            req.group_name.trim().to_owned()
        };
        let extra_json = serde_json::to_string(&req.extra_config.unwrap_or_default())?;
        let id = {
            let conn = self.lock();
            conn.execute(
                "INSERT INTO nodes (
                    name, public_host, group_name, mode, enabled, traffic_multiplier,
                    dubhe_bin, dubhe_config_path, dubhe_api_addr, dubhe_api_token, dubhe_pid_file,
                    agent_url, agent_token, agent_ca_cert, created_at_ms, extra_config_json,
                    quota_bytes, reset_day, last_reset_ym
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                params![
                    name,
                    host,
                    group,
                    req.mode.as_str(),
                    i64::from(req.enabled),
                    multiplier,
                    req.dubhe_bin.trim(),
                    req.dubhe_config_path.trim(),
                    req.dubhe_api_addr.trim(),
                    api_token,
                    req.dubhe_pid_file
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    agent_url,
                    req.agent_token
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    req.agent_ca_cert
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    now_ms,
                    extra_json,
                    quota_bytes,
                    reset_day.map(i64::from),
                    last_reset_ym,
                ],
            )
            .context("创建节点失败（名称可能重复）")?;
            conn.last_insert_rowid()
        };
        let _ = self.record_event(
            "info",
            "node",
            &format!("新增节点 {name} ({host}, 倍率 {multiplier:.2}x)"),
        );
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点刚写入但读取失败"))
    }

    pub fn update_node(&self, id: i64, req: CreateNodeRequest) -> Result<Node> {
        let existing = self
            .get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))?;
        let name = req.name.trim();
        let host = req.public_host.trim();
        if name.is_empty() || host.is_empty() {
            bail!("节点名称与公网地址不能为空");
        }
        let agent_url = match req
            .agent_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(crate::crypto::validate_agent_url(raw)?),
            None => None,
        };
        if req.mode == NodeMode::Agent && agent_url.is_none() {
            bail!("Agent 模式必须填写 agent_url");
        }
        let api_token = if req.dubhe_api_token.trim().is_empty() {
            existing.dubhe_api_token
        } else {
            req.dubhe_api_token.trim().to_owned()
        };
        if api_token.len() < 16 {
            bail!("dubhe Admin API token 长度不得少于 16 字节");
        }
        let agent_token = match req
            .agent_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tok) => Some(tok.to_owned()),
            None => existing.agent_token,
        };
        let multiplier = normalize_multiplier(req.traffic_multiplier)?;
        let quota_bytes = req
            .quota_bytes
            .map(|q| q.max(0))
            .unwrap_or(existing.quota_bytes);
        let reset_day = match req.reset_day {
            Some(day_opt) => {
                if let Some(day) = day_opt
                    && !(1..=28).contains(&day)
                {
                    bail!("节点自动重置日必须在 1..=28 之间");
                }
                day_opt
            }
            None => existing.reset_day,
        };
        let last_reset_ym = if reset_day != existing.reset_day {
            initial_reset_ym_for_day(reset_day, Timestamp::now()).or(existing.last_reset_ym)
        } else {
            existing.last_reset_ym
        };
        let group = if req.group_name.trim().is_empty() {
            "default".to_owned()
        } else {
            req.group_name.trim().to_owned()
        };
        let extra_config = req.extra_config.unwrap_or(existing.extra_config);
        let extra_json = serde_json::to_string(&extra_config)?;
        {
            let conn = self.lock();
            conn.execute(
                "UPDATE nodes SET
                    name = ?1, public_host = ?2, group_name = ?3, mode = ?4, enabled = ?5,
                    traffic_multiplier = ?6, dubhe_bin = ?7, dubhe_config_path = ?8,
                    dubhe_api_addr = ?9, dubhe_api_token = ?10, dubhe_pid_file = ?11,
                    agent_url = ?12, agent_token = ?13, agent_ca_cert = ?14,
                    extra_config_json = ?15, quota_bytes = ?16, reset_day = ?17,
                    last_reset_ym = ?18
                 WHERE id = ?19",
                params![
                    name,
                    host,
                    group,
                    req.mode.as_str(),
                    i64::from(req.enabled),
                    multiplier,
                    req.dubhe_bin.trim(),
                    req.dubhe_config_path.trim(),
                    req.dubhe_api_addr.trim(),
                    api_token,
                    req.dubhe_pid_file
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    agent_url,
                    agent_token,
                    req.agent_ca_cert
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    extra_json,
                    quota_bytes,
                    reset_day.map(i64::from),
                    last_reset_ym,
                    id,
                ],
            )?;
        }
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))
    }

    /// 手动清零单个节点的本账期已用流量（立即解除节点超额熔断）。
    pub fn reset_node_traffic(&self, id: i64) -> Result<Node> {
        let node = self
            .get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))?;
        self.lock().execute(
            "UPDATE nodes SET used_uplink = 0, used_downlink = 0 WHERE id = ?1",
            params![id],
        )?;
        let _ = self.record_event(
            "info",
            "billing",
            &format!("手动清零节点 {} 本账期流量", node.name),
        );
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))
    }

    /// 独立更新节点级高级 Dubhe 配置（出站链/路由/DNS/嗅探/限额/后台服务/Geo）。
    pub fn update_node_extra_config(&self, id: i64, extras: NodeExtraConfig) -> Result<Node> {
        let existing = self
            .get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))?;
        let extra_json = serde_json::to_string(&extras)?;
        {
            let conn = self.lock();
            conn.execute(
                "UPDATE nodes SET extra_config_json = ?1 WHERE id = ?2",
                params![extra_json, id],
            )?;
        }
        let _ = self.record_event(
            "info",
            "node",
            &format!(
                "更新节点 {} 高级 Dubhe 配置（路由/出站/DNS/服务）",
                existing.name
            ),
        );
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))
    }

    pub fn delete_node(&self, id: i64) -> Result<bool> {
        let name = self.get_node(id)?.map(|n| n.name);
        let changed = self
            .lock()
            .execute("DELETE FROM nodes WHERE id = ?1", params![id])?;
        if changed > 0
            && let Some(name) = name
        {
            let _ = self.record_event("warn", "node", &format!("删除节点 {name}"));
        }
        Ok(changed > 0)
    }

    pub fn update_node_runtime(&self, id: i64, update: NodeRuntimeUpdate<'_>) -> Result<()> {
        let now_ms = Timestamp::now().as_millisecond();
        let conn = self.lock();
        conn.execute(
            "UPDATE nodes SET
                online = ?1,
                last_seen_ms = CASE WHEN ?1 = 1 THEN ?2 ELSE last_seen_ms END,
                last_error = ?3,
                active_deployment_id = COALESCE(?4, active_deployment_id),
                active_revision = COALESCE(?5, active_revision),
                last_apply_result = COALESCE(?6, last_apply_result),
                active_connections = COALESCE(?7, active_connections),
                total_uplink = COALESCE(?8, total_uplink),
                total_downlink = COALESCE(?9, total_downlink)
             WHERE id = ?10",
            params![
                i64::from(update.online),
                now_ms,
                update.last_error,
                update.active_deployment_id,
                update.active_revision,
                update.last_apply_result,
                update.active_connections,
                update.total_uplink,
                update.total_downlink,
                id,
            ],
        )?;
        Ok(())
    }

    pub fn set_node_applied_hash(
        &self,
        id: i64,
        business_hash: &str,
        deployment_id: &str,
        apply_result: &str,
    ) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE nodes SET last_business_hash = ?1, active_deployment_id = ?2, last_apply_result = ?3, last_error = NULL WHERE id = ?4",
            params![business_hash, deployment_id, apply_result, id],
        )?;
        Ok(())
    }

    pub fn clear_node_business_hash(&self, id: i64) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE nodes SET last_business_hash = NULL WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn record_node_deployment(&self, node_id: i64, rec: DeploymentRecord<'_>) -> Result<()> {
        let now_ms = Timestamp::now().as_millisecond();
        let conn = self.lock();
        conn.execute(
            "INSERT INTO node_deployments (
                node_id, deployment_id, business_hash, mode, result, active_users, config_json, message, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                node_id,
                rec.deployment_id,
                rec.business_hash,
                rec.mode,
                rec.result,
                rec.active_users as i64,
                rec.config_json,
                rec.message,
                now_ms,
            ],
        )?;
        // 每个节点保留最近 30 份完整部署快照供一键回滚。
        conn.execute(
            "DELETE FROM node_deployments WHERE node_id = ?1 AND id NOT IN (
                SELECT id FROM node_deployments WHERE node_id = ?1 ORDER BY id DESC LIMIT 30
             )",
            params![node_id],
        )?;
        Ok(())
    }

    pub fn list_node_deployments(&self, node_id: i64, limit: usize) -> Result<Vec<NodeDeployment>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, node_id, deployment_id, business_hash, mode, result, active_users, config_json, message, created_at_ms
             FROM node_deployments WHERE node_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![node_id, limit as i64], map_deployment)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn get_node_deployment(
        &self,
        node_id: i64,
        deployment_id: &str,
    ) -> Result<Option<NodeDeployment>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, node_id, deployment_id, business_hash, mode, result, active_users, config_json, message, created_at_ms
             FROM node_deployments WHERE node_id = ?1 AND deployment_id = ?2 ORDER BY id DESC LIMIT 1",
            params![node_id, deployment_id],
            map_deployment,
        )
        .optional()
        .map_err(Into::into)
    }
}

fn normalize_multiplier(raw: f64) -> Result<f64> {
    if !raw.is_finite() || raw < 0.0 || raw > 100.0 {
        bail!("节点流量倍率必须在 0.0..=100.0 之间，收到: {raw}");
    }
    Ok(raw)
}

fn map_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<Node> {
    let mode_raw: String = row.get(4)?;
    let mode = NodeMode::parse(&mode_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, e.into())
    })?;
    let extra_raw: String = row.get(26)?;
    let extra_config: NodeExtraConfig = serde_json::from_str(&extra_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(26, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let reset_day = match row.get::<_, Option<i64>>(30)? {
        Some(v) => {
            let day = u8::try_from(v).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    30,
                    rusqlite::types::Type::Integer,
                    format!("node reset_day 越界 ({v}): {e}").into(),
                )
            })?;
            if !(1..=28).contains(&day) {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    30,
                    rusqlite::types::Type::Integer,
                    format!("node reset_day 超出 1..=28 范围: {day}").into(),
                ));
            }
            Some(day)
        }
        None => None,
    };
    Ok(Node {
        id: row.get(0)?,
        name: row.get(1)?,
        public_host: row.get(2)?,
        group_name: row.get(3)?,
        mode,
        enabled: row.get::<_, i64>(5)? != 0,
        traffic_multiplier: row.get(6)?,
        dubhe_bin: row.get(7)?,
        dubhe_config_path: row.get(8)?,
        dubhe_api_addr: row.get(9)?,
        dubhe_api_token: row.get(10)?,
        dubhe_pid_file: row.get(11)?,
        agent_url: row.get(12)?,
        agent_token: row.get(13)?,
        agent_ca_cert: row.get(14)?,
        extra_config,
        online: row.get::<_, i64>(15)? != 0,
        last_seen_ms: row.get(16)?,
        last_error: row.get(17)?,
        active_deployment_id: row.get(18)?,
        active_revision: row.get(19)?,
        last_business_hash: row.get(20)?,
        last_apply_result: row.get(21)?,
        active_connections: row.get(22)?,
        total_uplink: row.get(23)?,
        total_downlink: row.get(24)?,
        created_at_ms: row.get(25)?,
        quota_bytes: row.get(27)?,
        used_uplink: row.get(28)?,
        used_downlink: row.get(29)?,
        reset_day,
        last_reset_ym: row.get(31)?,
    })
}

fn map_deployment(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeDeployment> {
    Ok(NodeDeployment {
        id: row.get(0)?,
        node_id: row.get(1)?,
        deployment_id: row.get(2)?,
        business_hash: row.get(3)?,
        mode: row.get(4)?,
        result: row.get(5)?,
        active_users: row.get(6)?,
        config_json: row.get(7)?,
        message: row.get(8)?,
        created_at_ms: row.get(9)?,
    })
}

pub(super) fn list_nodes_conn(conn: &Connection) -> Result<Vec<Node>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, public_host, group_name, mode, enabled, traffic_multiplier,
                dubhe_bin, dubhe_config_path, dubhe_api_addr, dubhe_api_token, dubhe_pid_file,
                agent_url, agent_token, agent_ca_cert, online, last_seen_ms, last_error,
                active_deployment_id, active_revision, last_business_hash, last_apply_result,
                active_connections, total_uplink, total_downlink, created_at_ms,
                extra_config_json,
                quota_bytes, used_uplink, used_downlink, reset_day, last_reset_ym
         FROM nodes ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_node)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}
