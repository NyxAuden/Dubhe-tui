//! 节点模式、高级配置、节点实体、创建请求与部署历史快照 DTO。

use jiff::{Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{default_true, deserialize_double_option};

/// 节点接入模式：本机直连管理或通过远端 `dubhe-tui agent` 桥接。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeMode {
    Local,
    Agent,
}

impl NodeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Agent => "agent",
        }
    }

    pub fn parse(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "agent" => Ok(Self::Agent),
            other => anyhow::bail!("不支持的节点模式: {other}（仅支持 local / agent）"),
        }
    }
}

/// 节点级高级 Dubhe v2 配置覆盖（出站链/路由分流/DNS/首包嗅探/限额/后台服务/地理数据集）。
///
/// 全部字段按 Dubhe Schema v2 原样透传并在部署前经 `dubhe check` 严格校验；
/// 省略时沿用默认的单 `direct` 出站与直连路由。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct NodeExtraConfig {
    /// 附加出站列表（如上游代理、`selector`、`urltest`、`reject`、`reverse`、`nw3-vector`、`wireguard`）；
    /// 若未包含 `tag: "direct"`，编译器会自动补齐一个默认 `direct` 出站。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outbounds: Vec<Value>,
    /// 自定义 `route` 对象（含 `default`、`rules`、`domain_strategy`、`geosite:`/`geoip:`/`mmdb:`/`rule_set:` 等）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Value>,
    /// 自定义 `dns` 对象（`servers`、`rules`、`hosts`、`ca_file`、`optimistic` 等）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Value>,
    /// 自定义 `sniffing` 首包嗅探策略（`enabled`、`dest_override`、`route_only`、`timeout_ms`、`inbounds`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing: Option<Value>,
    /// 自定义 `limits` 资源上限（`max_connections`、`idle_timeout_ms`、`handshake_timeout_ms` 等）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Value>,
    /// 顶层后台服务列表（`nw3_egress`、`reverse_bridge`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<Value>,
    /// 地理数据集配置（`geosite`/`geoip`/`mmdb`/`rule_sets` 路径）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<Value>,
}

impl NodeExtraConfig {
    pub fn is_empty(&self) -> bool {
        self.outbounds.is_empty()
            && self.route.is_none()
            && self.dns.is_none()
            && self.sniffing.is_none()
            && self.limits.is_none()
            && self.services.is_empty()
            && self.geo.is_none()
    }
}

/// 节点数据库记录（包含实时运行态快照、计费倍率、自定义 CA 钉扎与节点级高级配置）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    pub id: i64,
    pub name: String,
    /// 对外客户端连接地址（域名或公网 IP，用于生成订阅链接）。
    pub public_host: String,
    /// 可选地区/分组标签（例如 `HK`、`JP`、`US`、`default`），用于按用户授权分流。
    pub group_name: String,
    pub mode: NodeMode,
    pub enabled: bool,
    /// 节点计费流量倍率（例如 `0.5` 优惠节点、`1.0` 标准、`2.0` 专线）。
    #[serde(default = "default_multiplier")]
    pub traffic_multiplier: f64,
    /// 节点月度流量配额上限（字节，`0` 表示不限；超额后仅自动熔断该节点，不影响其他节点）。
    #[serde(default)]
    pub quota_bytes: i64,
    /// 本账期节点已用上行（已按 `traffic_multiplier` 计费）。
    #[serde(default)]
    pub used_uplink: i64,
    /// 本账期节点已用下行（已按 `traffic_multiplier` 计费）。
    #[serde(default)]
    pub used_downlink: i64,
    /// 节点每月自动重置流量日（`1..=28`；`None` 表示不自动重置）。
    #[serde(default)]
    pub reset_day: Option<u8>,
    /// 节点最近一次自动重置年月（`YYYY-MM`）。
    #[serde(default)]
    pub last_reset_ym: Option<String>,

    // Local 模式字段
    pub dubhe_bin: String,
    pub dubhe_config_path: String,
    pub dubhe_api_addr: String,
    pub dubhe_api_token: String,
    pub dubhe_pid_file: Option<String>,

    // Agent 模式字段
    pub agent_url: Option<String>,
    pub agent_token: Option<String>,
    /// 可选自定义 CA / 自签证书 PEM（或本机 PEM 文件路径），用于严格校验自签 HTTPS Agent。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_ca_cert: Option<String>,

    /// 节点级高级 Dubhe 配置（多出站/路由/DNS/嗅探/限额/服务/Geo）。
    #[serde(default)]
    pub extra_config: NodeExtraConfig,

    // 同步与运行态快照
    pub online: bool,
    pub last_seen_ms: Option<i64>,
    pub last_error: Option<String>,
    pub active_deployment_id: Option<String>,
    pub active_revision: i64,
    pub last_business_hash: Option<String>,
    pub last_apply_result: Option<String>,
    pub active_connections: i64,
    pub total_uplink: i64,
    pub total_downlink: i64,
    pub created_at_ms: i64,
}

impl Node {
    /// 本账期节点已用总流量（上行 + 下行，已含倍率）。
    pub fn used_total(&self) -> i64 {
        self.used_uplink.saturating_add(self.used_downlink)
    }

    /// 节点是否已触发月度流量配额上限。
    pub fn is_over_quota(&self) -> bool {
        self.quota_bytes > 0 && self.used_total() >= self.quota_bytes
    }

    /// 计算节点本账期剩余可用字节（`None` 表示不限额）。
    pub fn remaining_bytes(&self) -> Option<u64> {
        if self.quota_bytes <= 0 {
            return None;
        }
        Some(self.quota_bytes.saturating_sub(self.used_total()).max(0) as u64)
    }

    /// 是否到达该节点本月自动流量重置日。
    pub fn should_auto_reset(&self, now: Timestamp) -> Option<String> {
        let reset_day = self.reset_day?;
        if !(1..=28).contains(&reset_day) {
            return None;
        }
        let dt = now.to_zoned(TimeZone::UTC);
        if dt.day() < reset_day as i8 {
            return None;
        }
        let ym = format!("{:04}-{:02}", dt.year(), dt.month());
        if self.last_reset_ym.as_deref() == Some(ym.as_str()) {
            return None;
        }
        Some(ym)
    }
}

fn default_multiplier() -> f64 {
    1.0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateNodeRequest {
    pub name: String,
    pub public_host: String,
    #[serde(default = "default_group")]
    pub group_name: String,
    pub mode: NodeMode,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_multiplier")]
    pub traffic_multiplier: f64,
    /// 可选节点月度流量配额（字节；创建时 `None` 表示 0/不限，更新时 `None` 保持原值，`Some(0)` 清除上限）。
    #[serde(default)]
    pub quota_bytes: Option<i64>,
    /// 可选节点月度自动重置日（`1..=28`；更新时省略保持原值，`null` 清除）。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub reset_day: Option<Option<u8>>,
    #[serde(default = "default_dubhe_bin")]
    pub dubhe_bin: String,
    #[serde(default = "default_dubhe_config")]
    pub dubhe_config_path: String,
    #[serde(default = "default_dubhe_api_addr")]
    pub dubhe_api_addr: String,
    #[serde(default)]
    pub dubhe_api_token: String,
    #[serde(default)]
    pub dubhe_pid_file: Option<String>,
    #[serde(default)]
    pub agent_url: Option<String>,
    #[serde(default)]
    pub agent_token: Option<String>,
    #[serde(default)]
    pub agent_ca_cert: Option<String>,
    #[serde(default)]
    pub extra_config: Option<NodeExtraConfig>,
}

fn default_group() -> String {
    "default".to_owned()
}

fn default_dubhe_bin() -> String {
    "dubhe".to_owned()
}

fn default_dubhe_config() -> String {
    "/etc/dubhe/config.json".to_owned()
}

fn default_dubhe_api_addr() -> String {
    "127.0.0.1:9090".to_owned()
}

/// 节点历史部署快照（支持审计与一键回滚）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeDeployment {
    pub id: i64,
    pub node_id: i64,
    pub deployment_id: String,
    pub business_hash: String,
    pub mode: String,
    pub result: String,
    pub active_users: i64,
    pub config_json: String,
    pub message: String,
    pub created_at_ms: i64,
}
