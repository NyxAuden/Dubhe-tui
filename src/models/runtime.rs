//! Dubhe 内核 Admin API DTO、Agent DTO、审计日志、总览聚合与 REALITY 探测 DTO。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{AppSettings, DailyTrafficPoint, Inbound, Node, User};

/// 订阅拉取审计日志（追踪源 IP 与客户端 UA，用于发现泄露链接）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubAccessLog {
    pub id: i64,
    pub user_id: Option<i64>,
    pub username: String,
    pub client_ip: String,
    pub user_agent: String,
    pub format: String,
    pub status_code: u16,
    pub ts_ms: i64,
}

/// 系统审计/巡检/部署事件日志。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventRecord {
    pub id: i64,
    pub ts_ms: i64,
    pub level: String,
    pub category: String,
    pub message: String,
}

// ============================================================================
// dubhe 内核 Admin API 协议结构体（精确对齐 dubhe/src/admin.rs 与 dubhe-core）
// ============================================================================

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DubheStats {
    pub connections: u64,
    pub tcp_flows: u64,
    pub udp_associations: u64,
    pub grpc_streams: u64,
    pub xhttp_sessions: u64,
    pub uplink: u64,
    pub downlink: u64,
    pub dropped: u64,
    pub rejected: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DubheUserStat {
    pub inbound: String,
    pub user: String,
    pub uplink: u64,
    pub downlink: u64,
    pub since_ms: u64,
    pub quota_bytes: u64,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DubheApplyRecord {
    pub attempt: u64,
    pub requested_deployment_id: Option<String>,
    pub mode: String,
    pub result: String,
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DubheStatus {
    pub api_version: u32,
    pub instance_id: String,
    pub active_revision: u64,
    pub active_deployment_id: Option<String>,
    pub last_apply: Option<DubheApplyRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DubheConnection {
    pub id: u64,
    pub inbound: String,
    pub outbound: String,
    pub network: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    pub started_ms: u64,
    pub upload: u64,
    pub download: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DubheConnectionsResponse {
    pub connections: Vec<DubheConnection>,
}

/// 跨节点汇总后的单条活跃连接视图。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterConnection {
    pub node_id: i64,
    pub node_name: String,
    #[serde(flatten)]
    pub conn: DubheConnection,
}

/// 远端 Agent 部署请求与结果。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentApplyRequest {
    pub deployment_id: String,
    pub config: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentApplyResponse {
    pub applied: bool,
    pub mode: String,
    pub result: String,
    pub active_deployment_id: Option<String>,
    pub active_revision: u64,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentInfo {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub dubhe_pid: Option<u32>,
    pub managed_process: bool,
    pub dubhe_healthy: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentLogsResponse {
    pub lines: Vec<String>,
}

/// TUI 总览页聚合响应（包含 7 天趋势柱状图与近期订阅审计）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewResponse {
    pub now_ms: i64,
    pub settings: AppSettings,
    pub total_nodes: usize,
    pub online_nodes: usize,
    pub total_inbounds: usize,
    pub total_users: usize,
    pub active_users: usize,
    pub expired_users: usize,
    pub over_quota_users: usize,
    pub active_connections: i64,
    pub cluster_uplink: i64,
    pub cluster_downlink: i64,
    pub nodes: Vec<Node>,
    pub inbounds: Vec<Inbound>,
    pub users: Vec<User>,
    pub events: Vec<EventRecord>,
    #[serde(default)]
    pub daily_traffic: Vec<DailyTrafficPoint>,
    #[serde(default)]
    pub recent_sub_logs: Vec<SubAccessLog>,
}

/// REALITY / ShadowTLS 伪装目标动态探测请求（支持多云精选池 + 同 `/24` 邻居扫描 + 已有入站避重）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RealityProbeRequest {
    /// 部署服务器公网主机名或 IP（用于计算子网邻近度与同 `/24` 邻居扫描基准；留空则自动探测本机出网 IP）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_host: Option<String>,
    /// 额外追加探测的自定义候选域名。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_domains: Vec<String>,
    /// 需要避开的域名（例如同节点其他入站已占用的伪装目标）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_domains: Vec<String>,
    /// 是否同时扫描部署 IP 同 `/24` 网段的 443 邻居站点以发掘超低延迟独享伪装对象。
    #[serde(default)]
    pub scan_neighbors: bool,
    /// 同 `/24` 邻居扫描的最大 IP 数量（默认 48，范围 1..=254）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighbor_limit: Option<usize>,
    /// 单目标探测超时毫秒数（默认 2200ms）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// 是否允许挂在 Cloudflare CDN 上的域名（默认 false，严格硬拦截防 CF 隧道偷流量；其他 CDN 仅降权不淘汰）。
    #[serde(default)]
    pub allow_shared_cdn: bool,
    /// 返回排行榜条数上限（默认 15；0 表示全部返回）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_n: Option<usize>,
}

/// 单个候选伪装目标的实测结果。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RealityProbeCandidate {
    pub domain: String,
    pub port: u16,
    /// 来源：`curated`（内置多云大厂池）| `neighbor`（同 `/24` 邻居发现）| `custom`（用户追加）。
    pub source: String,
    /// 实际测通的目标 IP。
    pub resolved_ip: String,
    pub tcp_rtt_ms: f64,
    pub tls_rtt_ms: f64,
    pub tls13: bool,
    pub h2: bool,
    pub ipv4_ok: bool,
    pub ipv6_ok: bool,
    /// 若本机支持 IPv6 且目标发布 AAAA，但 IPv6 握手失败则为 true（防 Akamai/CDN IPv6 黑洞）。
    pub dual_stack_broken: bool,
    pub same_subnet_24: bool,
    pub same_subnet_16: bool,
    /// 是否命中 Cloudflare 或其他多租户 CDN（Cloudflare 默认硬淘汰防隧道偷流量；其他 CDN 仅降权）。
    #[serde(default)]
    pub shared_cdn: bool,
    /// 是否在中国大陆被 GFW 阻断或高干扰（命中直接硬淘汰，防止客户端 SNI 在出国链路被 RST）。
    #[serde(default)]
    pub gfw_blocked: bool,
    /// HTTPS `HEAD /` 状态码（用于检测 301/302 跨域跳转与 403/429/503 反爬拦截）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// 若发生 30x 重定向则记录目标 `Location`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_location: Option<String>,
    pub cert_valid_days: i64,
    /// 综合评分（越低越优）。
    pub score: f64,
    /// 是否满足全部 REALITY 生产级准入条件（TLS 1.3 + H2 + 合法证书 + 无双栈黑洞）。
    pub eligible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// REALITY / ShadowTLS 伪装目标探测报告。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RealityProbeReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_ipv4: Option<String>,
    pub host_has_ipv6: bool,
    pub scanned_neighbors: usize,
    pub discovered_neighbor_domains: usize,
    pub total_probed: usize,
    pub eligible_count: usize,
    /// 综合延迟、邻近度、双栈健康度并在最优梯队中避重抽选的推荐伪装目标。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended: Option<String>,
    pub candidates: Vec<RealityProbeCandidate>,
    pub elapsed_ms: u64,
}

/// 判断节点配置下发结果是否为明确成功（精确匹配，避免 `contains("ok")` 误判）。
pub fn is_apply_success(result: &str) -> bool {
    matches!(result, "ok" | "applied" | "hot_reloaded" | "staged")
}

/// 判断节点配置下发结果是否为未确认 / 仅落盘状态。
pub fn is_apply_unconfirmed(mode: &str, result: &str) -> bool {
    mode == "write_only" || matches!(result, "unknown" | "unconfirmed")
}

/// 判断节点配置下发结果是否为明确失败状态。
pub fn is_apply_error(result: &str) -> bool {
    matches!(result, "rejected" | "rolled_back" | "failed" | "timeout")
}
