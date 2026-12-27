//! 核心领域模型、数据库实体、节点/入站/用户协议定义、审计与分析 DTO。

use jiff::{Timestamp, civil::Date, tz::TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::Value;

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

fn default_true() -> bool {
    true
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

/// 节点上的协议入站模板（完整覆盖 Dubhe Schema v2 全部 19 种入站协议）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundProtocol {
    VlessReality,
    VlessTls,
    TrojanTls,
    Hysteria2,
    Tuic,
    Shadowsocks,
    Wireguard,
    AnyTls,
    VmessWs,
    Socks5,
    Http,
    Mixed,
    Nw3,
    Snell,
    Naive,
    ShadowTls,
    DokodemoDoor,
    TrustTunnel,
    Sudoku,
}

/// 单点真相协议能力描述符（供编译器、订阅渲染、TUI 默认表单与 `/api/v1/meta/protocols` 共用）。
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProtocolSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub default_tag: &'static str,
    pub default_port: u16,
    pub default_sni: &'static str,
    pub extra_hint: &'static str,
    /// `"required"` | `"optional"` | `"none"`（对应 TLS 证书表单与校验）。
    pub tls_mode: &'static str,
    pub supports_ech: bool,
    pub supports_ktls: bool,
    pub supports_transport: bool,
    pub supports_proxy_protocol: bool,
    pub supports_fallbacks: bool,
    pub supports_uri: bool,
    pub supports_clash: bool,
    pub supports_singbox: bool,
    pub supports_xray: bool,
    pub supports_anywhere: bool,
}

impl InboundProtocol {
    pub const ALL: &'static [Self] = &[
        Self::VlessReality,
        Self::VlessTls,
        Self::TrojanTls,
        Self::Hysteria2,
        Self::Tuic,
        Self::Shadowsocks,
        Self::Wireguard,
        Self::AnyTls,
        Self::VmessWs,
        Self::Nw3,
        Self::Snell,
        Self::Naive,
        Self::ShadowTls,
        Self::Socks5,
        Self::Http,
        Self::Mixed,
        Self::DokodemoDoor,
        Self::TrustTunnel,
        Self::Sudoku,
    ];

    pub const fn spec(self) -> &'static ProtocolSpec {
        match self {
            Self::VlessReality => &ProtocolSpec {
                id: "vless_reality",
                label: "VLESS+REALITY",
                default_tag: "reality-443",
                default_port: 443,
                default_sni: "auto",
                extra_hint: "REALITY 密钥与 ShortID 留空自动生成；目标填 auto 自动实测最近站点",
                tls_mode: "none",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: true,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: true,
            },
            Self::VlessTls => &ProtocolSpec {
                id: "vless_tls",
                label: "VLESS+TLS",
                default_tag: "vless-tls",
                default_port: 443,
                default_sni: "example.com",
                extra_hint: "可选 WS 路径（如 /vless），留空走 Vision TCP",
                tls_mode: "optional",
                supports_ech: true,
                supports_ktls: true,
                supports_transport: true,
                supports_proxy_protocol: true,
                supports_fallbacks: true,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: true,
            },
            Self::TrojanTls => &ProtocolSpec {
                id: "trojan_tls",
                label: "Trojan+TLS",
                default_tag: "trojan-443",
                default_port: 443,
                default_sni: "example.com",
                extra_hint: "无需额外参数",
                tls_mode: "optional",
                supports_ech: true,
                supports_ktls: true,
                supports_transport: true,
                supports_proxy_protocol: true,
                supports_fallbacks: true,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: true,
            },
            Self::Hysteria2 => &ProtocolSpec {
                id: "hysteria2",
                label: "Hysteria2",
                default_tag: "hy2-8443",
                default_port: 8443,
                default_sni: "example.com",
                extra_hint: "可选 Salamander 混淆密码（留空不混淆）",
                tls_mode: "required",
                supports_ech: true,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: false,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: true,
            },
            Self::Tuic => &ProtocolSpec {
                id: "tuic",
                label: "TUIC v5",
                default_tag: "tuic-8443",
                default_port: 8443,
                default_sni: "example.com",
                extra_hint: "拥塞控制（默认 bbr）",
                tls_mode: "required",
                supports_ech: true,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: false,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: false,
                supports_anywhere: false,
            },
            Self::Shadowsocks => &ProtocolSpec {
                id: "shadowsocks",
                label: "Shadowsocks",
                default_tag: "ss2022-8388",
                default_port: 8388,
                default_sni: "",
                extra_hint: "加密方式（默认 2022-blake3-aes-128-gcm）",
                tls_mode: "none",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: true,
            },
            Self::Wireguard => &ProtocolSpec {
                id: "wireguard",
                label: "WireGuard",
                default_tag: "wg-51820",
                default_port: 51820,
                default_sni: "",
                extra_hint: "服务端内网子网 CIDR（默认 10.88.0.1/24）",
                tls_mode: "none",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: false,
                supports_fallbacks: false,
                supports_uri: false,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: false,
                supports_anywhere: false,
            },
            Self::AnyTls => &ProtocolSpec {
                id: "anytls",
                label: "AnyTLS",
                default_tag: "anytls-9443",
                default_port: 9443,
                default_sni: "example.com",
                extra_hint: "无需额外参数",
                tls_mode: "required",
                supports_ech: true,
                supports_ktls: true,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: true,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: false,
                supports_anywhere: true,
            },
            Self::VmessWs => &ProtocolSpec {
                id: "vmess_ws",
                label: "VMess",
                default_tag: "vmess-ws",
                default_port: 10086,
                default_sni: "example.com",
                extra_hint: "传输路径（默认 /ws，可切 grpc/xhttp 等）",
                tls_mode: "optional",
                supports_ech: true,
                supports_ktls: true,
                supports_transport: true,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: false,
            },
            Self::Socks5 => &ProtocolSpec {
                id: "socks5",
                label: "SOCKS5",
                default_tag: "socks5-1080",
                default_port: 1080,
                default_sni: "",
                extra_hint: "无需额外参数",
                tls_mode: "none",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: false,
            },
            Self::Http => &ProtocolSpec {
                id: "http",
                label: "HTTP",
                default_tag: "http-8081",
                default_port: 8081,
                default_sni: "",
                extra_hint: "无需额外参数",
                tls_mode: "optional",
                supports_ech: false,
                supports_ktls: true,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: false,
            },
            Self::Mixed => &ProtocolSpec {
                id: "mixed",
                label: "Mixed",
                default_tag: "mixed-1080",
                default_port: 1080,
                default_sni: "",
                extra_hint: "SOCKS5+HTTP 混合入站（可选填证书开启 TLS）",
                tls_mode: "optional",
                supports_ech: false,
                supports_ktls: true,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: true,
                supports_anywhere: false,
            },
            Self::Nw3 => &ProtocolSpec {
                id: "nw3",
                label: "NW3 (Nowhere)",
                default_tag: "nw3-8443",
                default_port: 8443,
                default_sni: "",
                extra_hint: "默认 full:chacha（兼容 Anywhere），配 TLS 证书启用 CA 校验，密钥自动生成",
                tls_mode: "optional",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: false,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: false,
                supports_singbox: false,
                supports_xray: false,
                supports_anywhere: true,
            },
            Self::Snell => &ProtocolSpec {
                id: "snell",
                label: "Snell v4/v5/v6",
                default_tag: "snell-6160",
                default_port: 6160,
                default_sni: "",
                extra_hint: "版本:模式（如 6:default / 5:tls / 4:http），PSK 自动生成",
                tls_mode: "none",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: false,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: false,
                supports_anywhere: false,
            },
            Self::Naive => &ProtocolSpec {
                id: "naive",
                label: "NaiveProxy",
                default_tag: "naive-8443",
                default_port: 8443,
                default_sni: "example.com",
                extra_hint: "填 h3 启用 HTTP/3 QUIC，留空走 HTTP/2",
                tls_mode: "required",
                supports_ech: true,
                supports_ktls: true,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: false,
                supports_singbox: true,
                supports_xray: false,
                supports_anywhere: false,
            },
            Self::ShadowTls => &ProtocolSpec {
                id: "shadowtls",
                label: "ShadowTLS v3",
                default_tag: "shadowtls-443",
                default_port: 443,
                default_sni: "auto",
                extra_hint: "必填：同节点后端 detour 入站 Tag（如 ss2022-8388）；目标填 auto 自动优选",
                tls_mode: "none",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: false,
                supports_clash: true,
                supports_singbox: true,
                supports_xray: false,
                supports_anywhere: false,
            },
            Self::DokodemoDoor => &ProtocolSpec {
                id: "dokodemo_door",
                label: "Dokodemo-Door",
                default_tag: "doko-12345",
                default_port: 12345,
                default_sni: "",
                extra_hint: "转发目标 host:port（如 127.0.0.1:80）",
                tls_mode: "none",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: false,
                supports_clash: false,
                supports_singbox: false,
                supports_xray: false,
                supports_anywhere: false,
            },
            Self::TrustTunnel => &ProtocolSpec {
                id: "trusttunnel",
                label: "TrustTunnel",
                default_tag: "tt-in",
                default_port: 443,
                default_sni: "example.com",
                extra_hint: "h3=true/false idle=120",
                tls_mode: "required",
                supports_ech: true,
                supports_ktls: true,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: false,
                supports_uri: true,
                supports_clash: true,
                supports_singbox: false,
                supports_xray: false,
                supports_anywhere: false,
            },
            Self::Sudoku => &ProtocolSpec {
                id: "sudoku",
                label: "Sudoku",
                default_tag: "sudoku-in",
                default_port: 8443,
                default_sni: "",
                extra_hint: "mode=legacy aead=chacha20-poly1305 table=prefer_entropy [custom= pad= pure= path= tls= mux= disable=]",
                tls_mode: "optional",
                supports_ech: false,
                supports_ktls: false,
                supports_transport: false,
                supports_proxy_protocol: true,
                supports_fallbacks: true,
                supports_uri: false,
                supports_clash: true,
                supports_singbox: false,
                supports_xray: false,
                supports_anywhere: false,
            },
        }
    }

    /// 返回全部 19 种协议的单点真相能力描述符（顺序与 `Self::ALL` 一致）。
    pub fn all_specs() -> Vec<&'static ProtocolSpec> {
        Self::ALL.iter().map(|p| p.spec()).collect()
    }

    pub fn as_str(self) -> &'static str {
        self.spec().id
    }

    pub fn label(self) -> &'static str {
        self.spec().label
    }

    pub fn parse(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "vless_reality" | "reality" => Ok(Self::VlessReality),
            "vless_tls" | "vless" => Ok(Self::VlessTls),
            "trojan_tls" | "trojan" => Ok(Self::TrojanTls),
            "hysteria2" | "hy2" => Ok(Self::Hysteria2),
            "tuic" | "tuic5" => Ok(Self::Tuic),
            "shadowsocks" | "ss" | "ss2022" => Ok(Self::Shadowsocks),
            "wireguard" | "wg" => Ok(Self::Wireguard),
            "anytls" => Ok(Self::AnyTls),
            "vmess_ws" | "vmess" => Ok(Self::VmessWs),
            "socks5" | "socks" => Ok(Self::Socks5),
            "http" => Ok(Self::Http),
            "mixed" => Ok(Self::Mixed),
            "nw3" | "nowhere" => Ok(Self::Nw3),
            "snell" | "snell4" | "snell5" | "snell6" => Ok(Self::Snell),
            "naive" | "naiveproxy" => Ok(Self::Naive),
            "shadowtls" | "shadow_tls" | "shadow-tls" => Ok(Self::ShadowTls),
            "dokodemo_door" | "dokodemo-door" | "dokodemo" => Ok(Self::DokodemoDoor),
            "trusttunnel" | "tt" => Ok(Self::TrustTunnel),
            "sudoku" => Ok(Self::Sudoku),
            other => anyhow::bail!("不支持的入站协议类型: {other}"),
        }
    }

    /// 是否支持 RFC 9849 服务端 TLS ECH（基于 rustls TLS/QUIC 证书终止的入站）。
    pub fn supports_ech(self) -> bool {
        self.spec().supports_ech
    }

    /// 是否支持 Linux TCP kTLS 内核加解密卸载（TCP+TLS 协议，不含 QUIC/UDP）。
    pub fn supports_ktls(self) -> bool {
        self.spec().supports_ktls
    }

    /// 是否支持正交传输层（raw/ws/grpc/xhttp/httpupgrade/kcp/http/quic）。
    pub fn supports_transport(self) -> bool {
        self.spec().supports_transport
    }

    /// 是否支持认证失败回落（`fallbacks`）。
    pub fn supports_fallbacks(self) -> bool {
        self.spec().supports_fallbacks
    }

    /// 是否支持 TLS 证书配置（`tls_mode` 为 `required` 或 `optional`）。
    pub fn supports_tls_cert(self) -> bool {
        self.spec().tls_mode != "none"
    }
}

/// AmneziaWG 报文魔数：兼容 v1.0 单值整数（`u32`）与 v2.0 区间字符串（`"min-max"`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AmneziaHeaderSpec {
    Single(u32),
    Range(String),
}

impl AmneziaHeaderSpec {
    pub fn as_conf_value(&self) -> String {
        match self {
            Self::Single(v) => v.to_string(),
            Self::Range(s) => s.trim().to_owned(),
        }
    }

    pub fn is_range(&self) -> bool {
        matches!(self, Self::Range(s) if s.contains('-'))
    }
}

/// AmneziaWG (AWG v1.0 / v1.5 / v2.0) 线格式混淆参数（与 Dubhe `amnezia` 及 Mihomo `amnezia-wg-option` 字段一致）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaWgParams {
    #[serde(default)]
    pub jc: u16,
    #[serde(default)]
    pub jmin: u16,
    #[serde(default)]
    pub jmax: u16,
    #[serde(default)]
    pub s1: u16,
    #[serde(default)]
    pub s2: u16,
    #[serde(default)]
    pub s3: u16,
    #[serde(default)]
    pub s4: u16,
    pub h1: AmneziaHeaderSpec,
    pub h2: AmneziaHeaderSpec,
    pub h3: AmneziaHeaderSpec,
    pub h4: AmneziaHeaderSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
}

impl AmneziaWgParams {
    pub fn is_v2(&self) -> bool {
        self.s3 > 0
            || self.s4 > 0
            || self.h1.is_range()
            || self.h2.is_range()
            || self.h3.is_range()
            || self.h4.is_range()
    }
}

/// 各协议的可扩展参数（存入 SQLite JSON 列，完整覆盖 Dubhe v2 的正交传输、安全层与协议扩展）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InboundParams {
    // TLS / kTLS 通用字段
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default)]
    pub allow_insecure: bool,
    /// Linux kTLS 内核发送卸载（需与 `tls_kernel_rx` 成对开启）。
    #[serde(default)]
    pub tls_kernel_tx: bool,
    /// Linux kTLS 内核接收卸载。
    #[serde(default)]
    pub tls_kernel_rx: bool,
    /// RFC 9849 服务端 TLS ECH（Encrypted Client Hello）`ECHConfigList`（标准 Base64 或 PEM）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_config: Option<String>,
    /// RFC 9849 服务端 TLS ECH HPKE 私钥（标准 Base64 32 字节 X25519 私钥）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_private_key: Option<String>,
    /// 可选 ECH 外层公开域名（创建/更新入站时若填此项且未提供密钥则自动生成 ECH 密钥对）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_public_name: Option<String>,
    /// 平滑轮换上一代 ECH `ECHConfigList`（轮换窗口内继续解密旧客户端连接，但不对外公告）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_previous_config: Option<String>,
    /// 平滑轮换上一代 ECH HPKE 私钥（标准 Base64 32 字节 X25519 私钥）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_previous_private_key: Option<String>,
    /// ECH 自动平滑轮换周期（天，0 或 None 表示仅手动轮换）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_rotate_days: Option<u32>,
    /// 最近一次 ECH 密钥生成/轮换时间戳（毫秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_rotated_at_ms: Option<i64>,

    // 入站级公共扩展（PROXY protocol / fallbacks）
    /// PROXY protocol v1/v2 受信任前置代理 CIDR 列表（非空即启用）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_protocol_trusted: Vec<String>,
    /// VLESS / Trojan / AnyTLS 的认证失败回落目标列表（Dubhe `fallbacks` 数组）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<Value>,

    // REALITY 字段
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_target_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    /// REALITY 可选 ML-DSA-65 服务端种子（Dubhe `mldsa65_seed`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_mldsa65_seed: Option<String>,
    /// REALITY 客户端 ML-DSA-65 公钥校验值（订阅导出用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_mldsa65_verify: Option<String>,

    // VLESS / VMess 协议扩展
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_flow: Option<String>,
    /// VLESS Encryption 服务端 `decryption` 配置串（`mlkem768x25519plus...`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_decryption: Option<String>,
    /// VLESS Encryption 客户端 `encryption` 配置串（订阅导出用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_encryption: Option<String>,
    /// VLESS / VMess XUDP 开关（None 使用 Dubhe 默认值 true）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xudp: Option<bool>,
    /// VMess `packetaddr` 开关。
    #[serde(default)]
    pub packetaddr: bool,
    /// VLESS / Trojan 非 TLS 传输显式放行（`allow_insecure_transport`）。
    #[serde(default)]
    pub allow_insecure_transport: bool,

    // 正交传输层（VLESS / VMess / Trojan：`raw`|`ws`|`grpc`|`xhttp`|`httpupgrade`|`kcp`|`http`|`quic`）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    /// gRPC single path（例如 `/grpc/Tun`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_path: Option<String>,
    /// gRPC 可选 multi path（例如 `/grpc/TunMulti`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_multi_path: Option<String>,
    /// XHTTP path（默认 `/xhttp`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_host: Option<String>,
    /// XHTTP 模式：`auto` | `stream-one` | `stream-up` | `packet-up`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<String>,
    /// XHTTP over QUIC/HTTP3（需真实 TLS 证书，REALITY 不支持）。
    #[serde(default)]
    pub xhttp_h3: bool,
    /// XHTTP padding 字节范围（如 `"100-1000"` 或 `"256"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_x_padding_bytes: Option<String>,
    /// XHTTP 禁用 SSE 响应头（`text/event-stream`）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub xhttp_no_sse_header: bool,
    /// XHTTP 单个 POST 请求体上限（字节）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_sc_max_each_post_bytes: Option<u64>,
    /// XHTTP 单会话最大缓冲 POST 请求数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_sc_max_buffered_posts: Option<u64>,
    /// XHTTP stream-up 服务端保活周期秒数（如 `"20-80"` 或 `"30"`；仅客户端导出，Dubhe 服务端暂不支持）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_sc_stream_up_server_secs: Option<String>,
    /// HTTPUpgrade path 与 host。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub httpupgrade_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub httpupgrade_host: Option<String>,
    /// mKCP 传输参数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_tti: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_seed: Option<String>,
    /// mKCP 混淆头：`none` | `srtp` | `utp` | `wechat-video` | `dtls` | `wireguard`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kcp_header: Option<String>,
    /// V2Ray HTTP/2 传输 path 与 hosts。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_hosts: Vec<String>,

    // Shadowsocks
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_server_password: Option<String>,

    // Hysteria2 / TUIC
    /// Hysteria2 混淆类型：`salamander`（默认）或 `gecko`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gecko_min_packet_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gecko_max_packet_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    /// Hysteria2 / TUIC BBR 档位：`conservative` | `standard` | `aggressive`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbr_profile: Option<String>,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    #[serde(default)]
    pub disable_loss_compensation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<Value>,
    /// Hysteria2 客户端端口跳跃范围（如 `"20000-25000"`，配合服务端 nftables DNAT 映射至监听端口）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_ports: Option<String>,
    /// Hysteria2 端口跳跃间隔（秒，默认 30）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hy2_hop_interval: Option<u32>,
    /// TUIC 0-RTT 握手开关与自定义 ALPN。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_rtt_handshake: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tuic_alpn: Vec<String>,

    // AnyTLS
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anytls_padding_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anytls_idle_session_timeout_ms: Option<u64>,

    // WireGuard / AmneziaWG
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_subnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_mtu: Option<u16>,
    /// 可选 AmneziaWG (AWG v1.0) 线格式混淆参数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_amnezia: Option<AmneziaWgParams>,

    // NW3（Nowhere v3.6 Portal）
    /// 32 位小写十六进制共享密钥（创建时自动生成）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_key: Option<String>,
    /// Morph 线格式伪装（默认 true）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_morph: Option<bool>,
    /// Morph 掩码级别：`core`（3.6 默认）或 `full`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_grade: Option<String>,
    /// Morph 流密码：`aes`（3.6 默认）或 `chacha`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_cipher: Option<String>,
    /// Portal 出口模式：`direct`（默认）、`egress` 或 `[USER:PASS@]HOST:PORT`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_dial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_rate: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nw3_etar: Option<u32>,

    // Snell（v4 / v5 / v6）
    /// Snell 协议版本：`4` | `5` | `6`（默认 6）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snell_version: Option<u8>,
    /// Snell 共享 PSK（创建时自动生成）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snell_psk: Option<String>,
    /// Snell v6 记录模式：`default` | `unshaped` | `unsafe-raw`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snell_mode: Option<String>,
    /// Snell v4/v5 混淆模式：`http` | `tls`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snell_obfs_mode: Option<String>,

    // NaiveProxy
    /// 同端口启用 HTTP/3 (QUIC) 入站。
    #[serde(default)]
    pub naive_h3: bool,
    /// 启用 sing-box H1 首八块填充与 UoT。
    #[serde(default)]
    pub naive_h1_padding: bool,

    // ShadowTLS v3
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowtls_handshake_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowtls_handshake_port: Option<u16>,
    /// 同节点内层代理入站 tag（如 shadowsocks / snell / socks5 / http / mixed）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowtls_detour: Option<String>,
    #[serde(default)]
    pub shadowtls_strict_mode: bool,
    /// `authed` 或 `all`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowtls_wildcard_sni: Option<String>,

    // Dokodemo-Door（固定目标转发）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dokodemo_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dokodemo_port: Option<u16>,
    /// `tcp` | `udp` | `tcp,udp`（默认 `tcp,udp`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dokodemo_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dokodemo_sniffing: Option<Value>,

    // TrustTunnel
    /// 同端口启用 HTTP/3 (QUIC) 入站。
    #[serde(default)]
    pub tt_h3: bool,
    /// `_udp2` UDP 会话空闲超时秒数（可选，默认 120）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tt_udp_idle_timeout_secs: Option<u64>,

    // Sudoku
    /// 服务端主密钥 / 公钥 / PSK（必填，空时自动生成 UUID）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_key: Option<String>,
    /// 可选客户端密钥覆写（例如服务端填 Ed25519 公钥，此处填客户端分裂私钥用于订阅下发）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_client_key: Option<String>,
    /// AEAD 算法: "chacha20-poly1305"（默认）| "aes-128-gcm" | "none"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_aead: Option<String>,
    /// 表类型: "prefer_entropy"（默认）| "prefer_ascii" | "up_ascii_down_entropy" | "up_entropy_down_ascii"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_table_type: Option<String>,
    /// 可选 8 字符 x/p/v 自定义表（如 "xpxvvpvv"）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_custom_table: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_padding_min: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_padding_max: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_pure_downlink: Option<bool>,
    /// HTTPMask 模式: "legacy"（默认）| "stream" | "poll" | "auto" | "ws"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_httpmask_mode: Option<String>,
    #[serde(default)]
    pub sudoku_httpmask_disable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_httpmask_path_root: Option<String>,
    /// 订阅客户端拨号是否启用 HTTPMask TLS（当入站配置了 TLS 证书或前端反代 TLS 时设为 true）
    #[serde(default)]
    pub sudoku_httpmask_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_httpmask_host: Option<String>,
    /// 订阅客户端多路复用: "off"（默认）| "auto" | "on"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudoku_multiplex: Option<String>,
}

impl InboundParams {
    /// 只读视图：生效的 Sudoku 填充区间 `(padding_min, padding_max)`（默认 `(10, 30)`）。
    pub fn effective_sudoku_padding(&self) -> (u8, u8) {
        (
            self.sudoku_padding_min.unwrap_or(10),
            self.sudoku_padding_max.unwrap_or(30),
        )
    }

    /// 只读视图：订阅客户端下发的有效 Sudoku 密钥（优先 `sudoku_client_key`，回退 `sudoku_key`）。
    pub fn effective_sudoku_client_key(&self) -> Option<&str> {
        self.sudoku_client_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.sudoku_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inbound {
    pub id: i64,
    pub node_id: i64,
    pub tag: String,
    pub protocol: InboundProtocol,
    pub listen_ip: String,
    pub listen_port: u16,
    /// 可选客户端连接端口（前置 NAT/反代转发场景，默认与 `listen_port` 相同）。
    pub public_port: Option<u16>,
    pub enabled: bool,
    pub params: InboundParams,
    pub created_at_ms: i64,
}

impl Inbound {
    pub fn client_port(&self) -> u16 {
        self.public_port.unwrap_or(self.listen_port)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateInboundRequest {
    pub node_id: i64,
    pub tag: String,
    pub protocol: InboundProtocol,
    #[serde(default = "default_listen_ip")]
    pub listen_ip: String,
    pub listen_port: u16,
    #[serde(default)]
    pub public_port: Option<u16>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub params: InboundParams,
}

fn default_listen_ip() -> String {
    "0.0.0.0".to_owned()
}

/// 用户实态计算结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Disabled,
    Expired,
    OverQuota,
}

impl UserStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "正常",
            Self::Disabled => "已禁用",
            Self::Expired => "已到期",
            Self::OverQuota => "已超额",
        }
    }
}

/// 平台用户（多协议统一身份 + 流量配额 + 到期日 + 自动重置周期 + 订阅审计元数据）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub note: String,
    pub enabled: bool,

    // 多协议凭据（新增用户自动生成）
    pub uuid: String,
    pub password: String,
    pub ss2022_psk_16: String,
    pub ss2022_psk_32: String,
    pub wg_private_key: String,
    pub wg_public_key: String,
    /// 订阅随机 Token（用于 `/sub/{token}`，可随时轮换作废旧链接）。
    pub sub_token: String,

    /// 允许访问的节点分组列表（空数组或含 `"*"` 表示全部启用节点）。
    pub allowed_groups: Vec<String>,

    /// 流量配额上限（字节，0 表示无限）。
    pub quota_bytes: i64,
    pub used_uplink: i64,
    pub used_downlink: i64,

    /// 到期时间戳（Unix 毫秒，None 或 0 表示永不过期）。
    pub expires_at_ms: Option<i64>,
    /// 每月自动重置流量日（1..=28；None 表示不自动重置）。
    pub reset_day: Option<u8>,
    /// 最近一次执行自动重置的年月（`YYYY-MM`）。
    pub last_reset_ym: Option<String>,

    // 订阅拉取审计摘要
    #[serde(default)]
    pub last_sub_pull_ms: Option<i64>,
    #[serde(default)]
    pub last_sub_ip: Option<String>,
    #[serde(default)]
    pub last_sub_ua: Option<String>,
    #[serde(default)]
    pub sub_pull_count: i64,

    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl User {
    pub fn used_total(&self) -> i64 {
        self.used_uplink.saturating_add(self.used_downlink)
    }

    pub fn effective_status(&self, now_ms: i64) -> UserStatus {
        if !self.enabled {
            return UserStatus::Disabled;
        }
        if let Some(exp) = self.expires_at_ms
            && exp > 0
            && now_ms >= exp
        {
            return UserStatus::Expired;
        }
        if self.quota_bytes > 0 && self.used_total() >= self.quota_bytes {
            return UserStatus::OverQuota;
        }
        UserStatus::Active
    }

    pub fn is_active(&self, now_ms: i64) -> bool {
        self.effective_status(now_ms) == UserStatus::Active
    }

    /// 该用户是否有权限使用指定分组的节点。
    pub fn can_access_group(&self, group_name: &str) -> bool {
        if self.allowed_groups.is_empty() {
            return true;
        }
        self.allowed_groups
            .iter()
            .any(|g| g == "*" || g.eq_ignore_ascii_case(group_name))
    }

    /// 计算用户剩余可用字节（None 表示不限额）。
    pub fn remaining_bytes(&self) -> Option<u64> {
        if self.quota_bytes <= 0 {
            return None;
        }
        Some(self.quota_bytes.saturating_sub(self.used_total()).max(0) as u64)
    }

    /// 是否到达本月自动流量重置日。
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub quota_bytes: i64,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub reset_day: Option<u8>,
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    pub note: Option<String>,
    pub enabled: Option<bool>,
    pub allowed_groups: Option<Vec<String>>,
    pub quota_bytes: Option<i64>,
    /// `Some(Some(ms))` 设置到期时间；`Some(None)` 设为永不过期；`None` 不变。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at_ms: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub reset_day: Option<Option<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewUserRequest {
    /// 续期天数（例如 7 / 30 / 90 / 365；0 表示清除到期时间设为永不过期）。
    pub days: i64,
    /// 可选：顺便重置已用流量。
    #[serde(default)]
    pub reset_traffic: bool,
}

/// 批量用户操作请求（供多选批量管理使用）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BatchUserAction {
    Enable,
    Disable,
    Renew {
        days: i64,
        #[serde(default)]
        reset_traffic: bool,
    },
    ResetTraffic,
    Kick,
    Delete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchUsersRequest {
    pub user_ids: Vec<i64>,
    #[serde(flatten)]
    pub action: BatchUserAction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchActionResult {
    pub affected: usize,
    pub errors: Vec<String>,
}

/// 每日流量统计数据点（供 7 天/30 天柱状图展示）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DailyTrafficPoint {
    pub day: String,
    pub uplink: i64,
    pub downlink: i64,
}

impl DailyTrafficPoint {
    pub fn total(&self) -> i64 {
        self.uplink.saturating_add(self.downlink)
    }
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

/// 各客户端格式实际渲染输出的有效代理节点数（不含配额信息展示节点与 direct/block）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatNodeCounts {
    pub clash: usize,
    pub singbox: usize,
    pub xray: usize,
    pub uri: usize,
}

/// 订阅预览响应（供 TUI 订阅弹窗与二维码渲染使用）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserSubscriptionPreview {
    pub username: String,
    pub sub_token: String,
    pub url_auto: String,
    pub url_clash: String,
    pub url_singbox: String,
    pub url_xray: String,
    pub url_uri: String,
    pub url_wg: String,
    #[serde(default)]
    pub url_anywhere: String,
    pub userinfo_header: String,
    pub node_count: usize,
    #[serde(default)]
    pub rendered_counts: Option<FormatNodeCounts>,
    pub uris: Vec<String>,
    pub clash_yaml: String,
    pub singbox_json: String,
    pub xray_json: String,
    pub wg_conf: String,
    #[serde(default)]
    pub anywhere_json: String,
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

fn is_false(value: &bool) -> bool {
    !*value
}
