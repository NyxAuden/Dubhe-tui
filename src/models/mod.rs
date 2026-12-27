//! 核心领域模型、数据库实体、节点/入站/用户协议定义、审计与分析 DTO。

mod inbound;
mod node;
mod protocol;
mod runtime;
mod user;

pub use inbound::{
    AmneziaHeaderSpec, AmneziaWgParams, CreateInboundRequest, Inbound, InboundParams,
};
pub use node::{CreateNodeRequest, Node, NodeDeployment, NodeExtraConfig, NodeMode};
pub use protocol::{InboundProtocol, ProtocolSpec};
pub use runtime::{
    AgentApplyRequest, AgentApplyResponse, AgentInfo, AgentLogsResponse, ClusterConnection,
    DubheApplyRecord, DubheConnection, DubheConnectionsResponse, DubheStats, DubheStatus,
    DubheUserStat, EventRecord, OverviewResponse, RealityProbeCandidate, RealityProbeReport,
    RealityProbeRequest, SubAccessLog, is_apply_error, is_apply_success, is_apply_unconfirmed,
};
pub use user::{
    BatchActionResult, BatchUserAction, BatchUsersRequest, CreateUserRequest, DailyTrafficPoint,
    FormatNodeCounts, RenewUserRequest, UpdateUserRequest, User, UserStatus,
    UserSubscriptionPreview,
};

use jiff::{civil::Date, tz::TimeZone};
use serde::{Deserialize, Serialize};

/// 全局系统设置。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppSettings {
    /// 对外订阅基础 URL（例如 `https://sub.example.com` 或 `http://1.2.3.4:8080`）。
    pub sub_base_url: String,
    /// 订阅配置显示的组合名称（Clash/sing-box 组名与文件名）。
    pub profile_title: String,
    /// 多节点后台对账与巡检间隔（秒）。
    pub sync_interval_secs: u64,
    /// 订阅生成时是否自动剔除当前离线节点（默认 false，避免瞬时抖动清掉节点）。
    #[serde(default)]
    pub sub_exclude_offline: bool,
    /// 订阅路由模板：`rule`（私网直连 + 规则分流，默认）或 `global`（全局代理）。
    #[serde(default = "default_route_mode")]
    pub sub_route_mode: String,
}

fn default_route_mode() -> String {
    "rule".to_owned()
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            sub_base_url: "http://127.0.0.1:8080".to_owned(),
            profile_title: "Dubhe".to_owned(),
            sync_interval_secs: 10,
            sub_exclude_offline: false,
            sub_route_mode: default_route_mode(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// 根据天数续期：若尚未过期则在原到期时间上叠加，若已过期则从当前时刻起算。
pub fn compute_renewed_expiry_ms(
    current_expiry_ms: Option<i64>,
    now_ms: i64,
    days: i64,
) -> Option<i64> {
    if days <= 0 {
        return None;
    }
    let base = match current_expiry_ms {
        Some(existing) if existing > now_ms => existing,
        _ => now_ms,
    };
    Some(base.saturating_add(days.saturating_mul(86_400_000)))
}

/// 解析 `YYYY-MM-DD` 为当日 23:59:59 UTC 毫秒时间戳。
pub fn parse_date_end_ms(text: &str) -> anyhow::Result<i64> {
    let trimmed = text.trim();
    let date: Date = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("日期格式应为 YYYY-MM-DD，收到: {trimmed}"))?;
    let dt = date
        .at(23, 59, 59, 0)
        .to_zoned(TimeZone::UTC)
        .map_err(|_| anyhow::anyhow!("无效日期: {trimmed}"))?;
    Ok(dt.timestamp().as_millisecond())
}

/// 计算距离到期剩余天数（负数表示已过期天数）。
pub fn days_until_expiry(expires_at_ms: i64, now_ms: i64) -> i64 {
    let diff_secs = (expires_at_ms - now_ms) / 1000;
    if diff_secs >= 0 {
        (diff_secs + 86_399) / 86_400
    } else {
        diff_secs / 86_400
    }
}
