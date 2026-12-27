//! 入站实体、协议可扩展参数、AmneziaWG 参数与创建请求 DTO。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{InboundProtocol, default_true};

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

fn is_false(value: &bool) -> bool {
    !*value
}
