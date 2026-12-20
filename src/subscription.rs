//! 多格式用户订阅渲染引擎：
//! 支持 Base64 URI、Clash/Mihomo YAML、sing-box JSON、Xray JSON、Anywhere AJSON 与 WireGuard `.conf`，
//! 并自动生成标准 `Subscription-Userinfo` 流量/到期响应头与 User-Agent 自动识别。

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value, json};

use crate::compiler::{effective_transport_kind, wireguard_client_ip};
use crate::models::{AppSettings, Inbound, InboundProtocol, Node, User, UserSubscriptionPreview};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubFormat {
    Base64Uri,
    RawUri,
    Clash,
    SingBox,
    Xray,
    Anywhere,
    Wireguard,
}

impl SubFormat {
    /// 根据显式 `?format=` 参数或客户端 `User-Agent` 自动选择输出格式。
    pub fn resolve(explicit: Option<&str>, user_agent: Option<&str>) -> Self {
        if let Some(fmt) = explicit.map(|s| s.trim().to_ascii_lowercase()) {
            match fmt.as_str() {
                "clash" | "mihomo" | "yaml" => return Self::Clash,
                "singbox" | "sing-box" | "sb" => return Self::SingBox,
                "xray" | "v2ray" => return Self::Xray,
                "anywhere" | "ajson" => return Self::Anywhere,
                "wg" | "wireguard" => return Self::Wireguard,
                "raw" | "text" | "uri" => return Self::RawUri,
                "base64" | "b64" => return Self::Base64Uri,
                _ => {}
            }
        }
        let ua = user_agent.unwrap_or("").to_ascii_lowercase();
        if ua.contains("anywhere") {
            Self::Anywhere
        } else if ua.contains("clash")
            || ua.contains("mihomo")
            || ua.contains("stash")
            || ua.contains("flclash")
        {
            Self::Clash
        } else if ua.contains("sing-box")
            || ua.contains("sfa")
            || ua.contains("sfi")
            || ua.contains("sfm")
            || ua.contains("hiddify")
        {
            Self::SingBox
        } else if ua.contains("xray") {
            Self::Xray
        } else if ua.contains("wireguard") {
            Self::Wireguard
        } else {
            Self::Base64Uri
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Clash => "application/yaml; charset=utf-8",
            Self::SingBox | Self::Xray | Self::Anywhere => "application/json; charset=utf-8",
            Self::Base64Uri | Self::RawUri | Self::Wireguard => "text/plain; charset=utf-8",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base64Uri => "base64",
            Self::RawUri => "raw",
            Self::Clash => "clash",
            Self::SingBox => "singbox",
            Self::Xray => "xray",
            Self::Anywhere => "anywhere",
            Self::Wireguard => "wg",
        }
    }
}

/// 订阅渲染可选参数。
#[derive(Clone, Copy, Debug, Default)]
pub struct RenderOptions {
    /// 兼容 sing-box <= 1.10 旧版将 WireGuard 放在 `outbounds[]` 内的格式（`?compat=legacy`）。
    pub legacy_wg: bool,
    /// 兼容旧版 Clash Meta / Clash Verge / Stash 客户端（`?compat=legacy`）：
    /// 跳过旧内核不支持的现代协议/传输节点（Snell v6、XHTTP、Hy2 Gecko、AmneziaWG、VLESS Encryption），
    /// 并剔除可选现代字段（`ech-opts`、`mldsa65-verify`、`ip-version`）。
    pub legacy_clash: bool,
}

/// 生成符合 Clash Verge Rev / Mihomo / Hiddify 规范的 `Profile-Title: base64:...` 响应头，
/// 避免非 ASCII 中文名称在客户端出现乱码。
pub fn format_profile_title_header(title: &str) -> String {
    format!("base64:{}", STANDARD.encode(title.as_bytes()))
}

/// 生成标准 `Subscription-Userinfo` 响应头，兼容 Clash Verge / Mihomo / Shadowrocket / v2rayN / sing-box。
pub fn format_userinfo_header(user: &User) -> String {
    let expire_secs = user
        .expires_at_ms
        .filter(|v| *v > 0)
        .map(|ms| ms / 1000)
        .unwrap_or(0);
    format!(
        "upload={}; download={}; total={}; expire={}",
        user.used_uplink.max(0),
        user.used_downlink.max(0),
        user.quota_bytes.max(0),
        expire_secs
    )
}

/// 收集某个用户有权限访问的所有已启用 `(Node, Inbound)` 组合。
pub fn user_endpoints<'a>(
    user: &User,
    nodes: &'a [Node],
    inbounds: &'a [Inbound],
) -> Vec<(&'a Node, &'a Inbound)> {
    user_endpoints_filtered(user, nodes, inbounds, false)
}

/// 按是否剔除离线节点策略筛选用户可用 `(Node, Inbound)` 端点。
pub fn user_endpoints_filtered<'a>(
    user: &User,
    nodes: &'a [Node],
    inbounds: &'a [Inbound],
    exclude_offline: bool,
) -> Vec<(&'a Node, &'a Inbound)> {
    let mut out = Vec::new();
    for node in nodes {
        if !node.enabled || node.is_over_quota() || !user.can_access_group(&node.group_name) {
            continue;
        }
        if exclude_offline && !node.online {
            continue;
        }
        for inbound in inbounds {
            if inbound.node_id == node.id && inbound.enabled {
                out.push((node, inbound));
            }
        }
    }
    out
}

/// 生成完整的用户订阅预览对象（含全部 URL、URI 列表与各格式正文）。
pub fn build_user_preview(
    settings: &AppSettings,
    user: &User,
    nodes: &[Node],
    inbounds: &[Inbound],
    all_users: &[User],
) -> UserSubscriptionPreview {
    let base = settings.sub_base_url.trim_end_matches('/');
    let url_auto = format!("{base}/sub/{}", user.sub_token);
    let url_clash = format!("{url_auto}?format=clash");
    let url_singbox = format!("{url_auto}?format=singbox");
    let url_xray = format!("{url_auto}?format=xray");
    let url_anywhere = format!("{url_auto}?format=anywhere");
    let url_uri = format!("{url_auto}?format=base64");
    let url_wg = format!("{url_auto}?format=wg");

    let endpoints = user_endpoints_filtered(user, nodes, inbounds, settings.sub_exclude_offline);
    let info_labels = quota_info_labels(user, nodes, settings.sub_exclude_offline);
    let uris = render_uris_with_info(user, &endpoints, &info_labels);
    let clash_yaml = render_clash_yaml_full(
        &settings.profile_title,
        &settings.sub_route_mode,
        false,
        &info_labels,
        user,
        &endpoints,
        all_users,
    );
    let singbox_json = render_singbox_json_with_info(
        &settings.profile_title,
        &settings.sub_route_mode,
        false,
        &info_labels,
        user,
        &endpoints,
        all_users,
    );
    let xray_json = render_xray_json_with_info(user, &endpoints, &info_labels);
    let anywhere_json =
        render_anywhere_json_with_info(&settings.profile_title, user, &endpoints, &info_labels);
    let wg_conf = render_wireguard_conf_with_info(user, &endpoints, all_users, &info_labels);

    UserSubscriptionPreview {
        username: user.username.clone(),
        sub_token: user.sub_token.clone(),
        url_auto,
        url_clash,
        url_singbox,
        url_xray,
        url_anywhere,
        url_uri,
        url_wg,
        userinfo_header: format_userinfo_header(user),
        node_count: endpoints.len(),
        uris,
        clash_yaml,
        singbox_json,
        xray_json,
        anywhere_json,
        wg_conf,
    }
}

/// 按指定格式与选项渲染 HTTP 订阅响应正文。
pub fn render_subscription_body(
    format: SubFormat,
    opts: RenderOptions,
    settings: &AppSettings,
    user: &User,
    nodes: &[Node],
    inbounds: &[Inbound],
    all_users: &[User],
) -> String {
    let endpoints = user_endpoints_filtered(user, nodes, inbounds, settings.sub_exclude_offline);
    let info_labels = quota_info_labels(user, nodes, settings.sub_exclude_offline);
    match format {
        SubFormat::Base64Uri => {
            let joined = render_uris_with_info(user, &endpoints, &info_labels).join("\n");
            STANDARD.encode(joined.as_bytes())
        }
        SubFormat::RawUri => {
            render_uris_with_info(user, &endpoints, &info_labels).join("\n") + "\n"
        }
        SubFormat::Clash => render_clash_yaml_full(
            &settings.profile_title,
            &settings.sub_route_mode,
            opts.legacy_clash,
            &info_labels,
            user,
            &endpoints,
            all_users,
        ),
        SubFormat::SingBox => render_singbox_json_with_info(
            &settings.profile_title,
            &settings.sub_route_mode,
            opts.legacy_wg,
            &info_labels,
            user,
            &endpoints,
            all_users,
        ),
        SubFormat::Xray => render_xray_json_with_info(user, &endpoints, &info_labels),
        SubFormat::Anywhere => {
            render_anywhere_json_with_info(&settings.profile_title, user, &endpoints, &info_labels)
        }
        SubFormat::Wireguard => {
            render_wireguard_conf_with_info(user, &endpoints, all_users, &info_labels)
        }
    }
}

fn enc(val: &str) -> String {
    utf8_percent_encode(val, NON_ALPHANUMERIC).to_string()
}

fn host_port_bracket(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_owned()
    }
}

fn proxy_display_name(node: &Node, inbound: &Inbound) -> String {
    if node.name.contains(' ') {
        format!("{} {}", node.name, inbound.tag)
    } else if !inbound.tag.is_empty() && inbound.tag.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}{}", node.name, inbound.tag)
    } else {
        format!("{}-{}", node.name, inbound.tag)
    }
}

fn non_empty(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn grpc_service_name(path: &str) -> String {
    let trimmed = path.trim().trim_start_matches('/');
    let svc = trimmed.strip_suffix("/Tun").unwrap_or(trimmed);
    if svc.is_empty() {
        "grpc".to_owned()
    } else {
        svc.to_owned()
    }
}

fn ss_client_password(user: &User, inbound: &Inbound) -> (String, String) {
    let method = non_empty(inbound.params.ss_method.as_deref())
        .unwrap_or("2022-blake3-aes-128-gcm")
        .to_owned();
    let server_pw = inbound
        .params
        .ss_server_password
        .as_deref()
        .unwrap_or("")
        .to_owned();
    let password = if method.starts_with("2022-") {
        let user_pw = if method.contains("256") || method.contains("chacha20") {
            &user.ss2022_psk_32
        } else {
            &user.ss2022_psk_16
        };
        format!("{server_pw}:{user_pw}")
    } else {
        server_pw
    };
    (method, password)
}

fn has_optional_tls(inbound: &Inbound) -> bool {
    non_empty(inbound.params.tls_cert_path.as_deref()).is_some()
        && non_empty(inbound.params.tls_key_path.as_deref()).is_some()
}

fn inbound_ech_b64(inbound: &Inbound) -> Option<String> {
    if !inbound.protocol.supports_ech() {
        return None;
    }
    non_empty(inbound.params.ech_private_key.as_deref())?;
    inbound
        .params
        .ech_config
        .as_deref()
        .and_then(crate::crypto::normalize_ech_config_base64)
}

fn append_clash_ech(block: &mut String, inbound: &Inbound) {
    if let Some(ech) = inbound_ech_b64(inbound) {
        block.push_str("    ech-opts:\n");
        block.push_str("      enable: true\n");
        block.push_str(&format!("      config: {}\n", yaml_quote(&ech)));
    }
}

fn apply_singbox_ech(tls: &mut Value, inbound: &Inbound) {
    if let Some(ech) = inbound_ech_b64(inbound) {
        tls["ech"] = json!({
            "enabled": true,
            "config": [
                "-----BEGIN ECH CONFIGS-----",
                ech,
                "-----END ECH CONFIGS-----"
            ]
        });
    }
}

fn apply_xray_ech(tls: &mut Value, inbound: &Inbound) {
    if let Some(ech) = inbound_ech_b64(inbound) {
        tls["echConfigList"] = json!(ech);
    }
}

fn find_detour_inbound<'a>(
    node_id: i64,
    detour_tag: Option<&str>,
    endpoints: &[(&'a Node, &'a Inbound)],
) -> Option<&'a Inbound> {
    let tag = non_empty(detour_tag)?;
    endpoints
        .iter()
        .find(|(n, ib)| n.id == node_id && ib.tag == tag)
        .map(|(_, ib)| *ib)
}

fn push_quic_varint(buf: &mut Vec<u8>, value: u64) {
    if value <= 63 {
        buf.push(value as u8);
    } else if value <= 16_383 {
        buf.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value <= 1_073_741_823 {
        buf.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        buf.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn push_tt_tlv(buf: &mut Vec<u8>, tag: u64, value: &[u8]) {
    push_quic_varint(buf, tag);
    push_quic_varint(buf, value.len() as u64);
    buf.extend_from_slice(value);
}

/// 编码官方 TrustTunnel Deep Link (`tt://?<base64url TLV>` v1，RFC 9000 VarInt)。
fn encode_trusttunnel_deeplink(node: &Node, inbound: &Inbound, user: &User) -> String {
    let p = &inbound.params;
    let sni_opt = non_empty(p.sni.as_deref());
    let public_host_is_ip = node
        .public_host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    let (hostname, custom_sni) = match sni_opt {
        Some(sni) if !public_host_is_ip && !sni.eq_ignore_ascii_case(node.public_host.trim()) => {
            (node.public_host.as_str(), Some(sni))
        }
        Some(sni) => (sni, None),
        None => (node.public_host.as_str(), None),
    };
    let addr = format!(
        "{}:{}",
        host_port_bracket(&node.public_host),
        inbound.client_port()
    );
    let display_name = proxy_display_name(node, inbound);

    let mut payload = Vec::with_capacity(128);
    // 0x00: version = VarInt 1
    push_tt_tlv(&mut payload, 0x00, &[0x01]);
    // 0x01: hostname
    push_tt_tlv(&mut payload, 0x01, hostname.as_bytes());
    // 0x02: addresses
    push_tt_tlv(&mut payload, 0x02, addr.as_bytes());
    // 0x03: custom_sni（仅在 public_host 为域名且显式 sni 与其不同时填入）
    if let Some(sni) = custom_sni {
        push_tt_tlv(&mut payload, 0x03, sni.as_bytes());
    }
    // 0x05: username
    push_tt_tlv(&mut payload, 0x05, user.username.as_bytes());
    // 0x06: password
    push_tt_tlv(&mut payload, 0x06, user.password.as_bytes());
    // 0x07: skip_verification（默认 false，仅 true 时编码）
    if p.allow_insecure {
        push_tt_tlv(&mut payload, 0x07, &[0x01]);
    }
    // 0x09: upstream_protocol (0x01 = http2, 0x02 = http3)
    push_tt_tlv(&mut payload, 0x09, &[if p.tt_h3 { 0x02 } else { 0x01 }]);
    // 0x0C: name
    push_tt_tlv(&mut payload, 0x0C, display_name.as_bytes());

    format!("tt://?{}", URL_SAFE_NO_PAD.encode(payload))
}

fn uri_transport_query(inbound: &Inbound, default_host: &str) -> String {
    let p = &inbound.params;
    match effective_transport_kind(inbound).as_deref() {
        None => "&type=tcp".to_owned(),
        Some("ws") => {
            let path = non_empty(p.ws_path.as_deref()).unwrap_or("/ws");
            let host = non_empty(p.ws_host.as_deref()).unwrap_or(default_host);
            format!("&type=ws&path={}&host={}", enc(path), enc(host))
        }
        Some("grpc") => {
            let svc = grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
            format!("&type=grpc&serviceName={}", enc(&svc))
        }
        Some("xhttp") => {
            let path = non_empty(p.xhttp_path.as_deref()).unwrap_or("/xhttp");
            let mode = non_empty(p.xhttp_mode.as_deref()).unwrap_or("auto");
            let mut q = format!("&type=xhttp&path={}&mode={}", enc(path), enc(mode));
            if let Some(host) = non_empty(p.xhttp_host.as_deref()) {
                q.push_str(&format!("&host={}", enc(host)));
            }
            if p.xhttp_h3 {
                q.push_str("&alpn=h3");
            }
            q
        }
        Some("httpupgrade") => {
            let path = non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade");
            let host = non_empty(p.httpupgrade_host.as_deref()).unwrap_or(default_host);
            format!("&type=httpupgrade&path={}&host={}", enc(path), enc(host))
        }
        Some("kcp") => {
            let header = non_empty(p.kcp_header.as_deref()).unwrap_or("none");
            let mut q = format!("&type=kcp&headerType={}", enc(header));
            if let Some(seed) = non_empty(p.kcp_seed.as_deref()) {
                q.push_str(&format!("&seed={}", enc(seed)));
            }
            q
        }
        Some("http") => {
            let path = non_empty(p.http_path.as_deref()).unwrap_or("/");
            let host = p
                .http_hosts
                .first()
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_host);
            format!("&type=http&path={}&host={}", enc(path), enc(host))
        }
        Some("quic") => "&type=quic".to_owned(),
        Some(_) => "&type=tcp".to_owned(),
    }
}

fn format_compact_bytes(bytes: i64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * KIB;
    const GIB: f64 = 1024.0 * MIB;
    const TIB: f64 = 1024.0 * GIB;
    let v = bytes.max(0) as f64;
    let fmt_num = |n: f64, decimals: usize| -> String {
        let s = format!("{n:.decimals$}");
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s
        }
    };
    if v >= TIB {
        format!("{}T", fmt_num(v / TIB, 2))
    } else if v >= GIB {
        format!("{}G", fmt_num(v / GIB, 1))
    } else if v >= MIB {
        format!("{}M", fmt_num(v / MIB, 1))
    } else if v >= KIB {
        format!("{}K", fmt_num(v / KIB, 0))
    } else {
        format!("{}B", bytes.max(0))
    }
}

fn clean_info_node_name(raw: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| {
            !matches!(*c, ',' | '#' | '\r' | '\n')
                && !('\u{1F1E6}'..='\u{1F1FF}').contains(c)
                && !c.is_control()
        })
        .collect();
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        raw.trim().to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// 为每台配置了月度流量配额的节点生成机场风格的信息展示节点名称（即使该节点已超额熔断也保留提示）。
pub fn quota_info_labels(user: &User, nodes: &[Node], exclude_offline: bool) -> Vec<String> {
    let mut out = Vec::new();
    for node in nodes {
        if !node.enabled || node.quota_bytes <= 0 || !user.can_access_group(&node.group_name) {
            continue;
        }
        if exclude_offline && !node.online {
            continue;
        }
        let short = clean_info_node_name(&node.name);
        let used = format_compact_bytes(node.used_total());
        let total = format_compact_bytes(node.quota_bytes);
        let reset = node
            .reset_day
            .map(|d| format!("·{d}日重置"))
            .unwrap_or_default();
        if node.is_over_quota() {
            out.push(format!("⛔{short}·已超额{used}/{total}{reset}"));
        } else {
            out.push(format!("📊{short}·已用{used}/{total}{reset}"));
        }
    }
    out
}

pub fn render_uris(user: &User, endpoints: &[(&Node, &Inbound)]) -> Vec<String> {
    render_uris_with_info(user, endpoints, &[])
}

pub fn render_uris_with_info(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    info_labels: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let info_cred = STANDARD.encode("aes-128-gcm:info");
    for label in info_labels {
        out.push(format!("ss://{info_cred}@127.0.0.1:1#{}", enc(label)));
    }
    for (node, inbound) in endpoints {
        let host = host_port_bracket(&node.public_host);
        let port = inbound.client_port();
        let name = enc(&proxy_display_name(node, inbound));
        let p = &inbound.params;
        let transport_kind = effective_transport_kind(inbound);

        let uri = match inbound.protocol {
            InboundProtocol::VlessReality => {
                let sni = non_empty(p.reality_server_name.as_deref())
                    .or_else(|| non_empty(p.reality_target.as_deref()))
                    .unwrap_or("aws.amazon.com");
                let pbk = p.reality_public_key.as_deref().unwrap_or("");
                let sid = p.reality_short_id.as_deref().unwrap_or("");
                let encryption = non_empty(p.vless_encryption.as_deref()).unwrap_or("none");
                let mut q = format!("encryption={}", enc(encryption));
                if transport_kind.is_none() {
                    let flow = non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision");
                    q.push_str(&format!("&flow={}", enc(flow)));
                }
                q.push_str(&format!(
                    "&security=reality&sni={}&fp=chrome&pbk={}&sid={}",
                    enc(sni),
                    enc(pbk),
                    enc(sid)
                ));
                if let Some(pqv) = non_empty(p.reality_mldsa65_verify.as_deref()) {
                    q.push_str(&format!("&pqv={}", enc(pqv)));
                }
                q.push_str(&uri_transport_query(inbound, sni));
                format!("vless://{}@{host}:{port}?{q}#{name}", user.uuid)
            }
            InboundProtocol::VlessTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let encryption = non_empty(p.vless_encryption.as_deref()).unwrap_or("none");
                let mut q = format!("encryption={}", enc(encryption));
                if transport_kind.is_none() {
                    let flow = non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision");
                    q.push_str(&format!("&flow={}", enc(flow)));
                }
                q.push_str(&format!("&security=tls&sni={}", enc(sni)));
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                q.push_str(&uri_transport_query(inbound, sni));
                q.push_str(&format!("&allowInsecure={}", u8::from(p.allow_insecure)));
                format!("vless://{}@{host}:{port}?{q}#{name}", user.uuid)
            }
            InboundProtocol::TrojanTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let mut q = format!(
                    "security=tls&sni={}&allowInsecure={}",
                    enc(sni),
                    u8::from(p.allow_insecure)
                );
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                if transport_kind.is_some() {
                    q.push_str(&uri_transport_query(inbound, sni));
                }
                format!("trojan://{}@{host}:{port}?{q}#{name}", enc(&user.password))
            }
            InboundProtocol::Hysteria2 => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let mut q = format!("sni={}&insecure={}", enc(sni), u8::from(p.allow_insecure));
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                if let Some(obfs) = non_empty(p.obfs_password.as_deref()) {
                    let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                    q.push_str(&format!(
                        "&obfs={}&obfs-password={}",
                        enc(obfs_kind),
                        enc(obfs)
                    ));
                }
                if let Some(ports) = non_empty(p.hy2_ports.as_deref()) {
                    q.push_str(&format!("&mport={}", enc(ports)));
                }
                format!(
                    "hysteria2://{}@{host}:{port}?{q}#{name}",
                    enc(&user.password)
                )
            }
            InboundProtocol::Tuic => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let cc = non_empty(p.congestion_control.as_deref()).unwrap_or("bbr");
                let alpn = if p.tuic_alpn.is_empty() {
                    "h3".to_owned()
                } else {
                    p.tuic_alpn.join(",")
                };
                let mut q = format!(
                    "congestion_control={}&alpn={}&sni={}&udp_relay_mode=native&allow_insecure={}",
                    enc(cc),
                    enc(&alpn),
                    enc(sni),
                    u8::from(p.allow_insecure)
                );
                if p.zero_rtt_handshake == Some(true) {
                    q.push_str("&reduce_rtt=1");
                }
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                format!(
                    "tuic://{}:{}@{host}:{port}?{q}#{name}",
                    user.uuid,
                    enc(&user.password),
                )
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                let userinfo = STANDARD.encode(format!("{method}:{password}").as_bytes());
                format!("ss://{userinfo}@{host}:{port}#{name}")
            }
            InboundProtocol::AnyTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let mut q = format!("sni={}&insecure={}", enc(sni), u8::from(p.allow_insecure));
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                format!("anytls://{}@{host}:{port}?{q}#{name}", enc(&user.password))
            }
            InboundProtocol::VmessWs => {
                let kind = transport_kind.as_deref().unwrap_or("ws");
                let (net, host_hdr, path, hdr_type) = match kind {
                    "grpc" => (
                        "grpc",
                        String::new(),
                        grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun")),
                        "gun",
                    ),
                    "httpupgrade" => (
                        "httpupgrade",
                        non_empty(p.httpupgrade_host.as_deref())
                            .unwrap_or(&node.public_host)
                            .to_owned(),
                        non_empty(p.httpupgrade_path.as_deref())
                            .unwrap_or("/upgrade")
                            .to_owned(),
                        "none",
                    ),
                    "kcp" => (
                        "kcp",
                        String::new(),
                        non_empty(p.kcp_seed.as_deref()).unwrap_or("").to_owned(),
                        non_empty(p.kcp_header.as_deref()).unwrap_or("none"),
                    ),
                    "http" => (
                        "h2",
                        p.http_hosts
                            .first()
                            .cloned()
                            .unwrap_or_else(|| node.public_host.clone()),
                        non_empty(p.http_path.as_deref()).unwrap_or("/").to_owned(),
                        "none",
                    ),
                    "quic" => ("quic", String::new(), String::new(), "none"),
                    _ => (
                        "ws",
                        non_empty(p.ws_host.as_deref())
                            .unwrap_or(&node.public_host)
                            .to_owned(),
                        non_empty(p.ws_path.as_deref()).unwrap_or("/ws").to_owned(),
                        "none",
                    ),
                };
                let tls = if has_optional_tls(inbound) { "tls" } else { "" };
                let payload = json!({
                    "v": "2",
                    "ps": proxy_display_name(node, inbound),
                    "add": node.public_host,
                    "port": port.to_string(),
                    "id": user.uuid,
                    "aid": "0",
                    "scy": "auto",
                    "net": net,
                    "type": hdr_type,
                    "host": host_hdr,
                    "path": path,
                    "tls": tls,
                    "sni": non_empty(p.sni.as_deref()).unwrap_or(if host_hdr.is_empty() { &node.public_host } else { &host_hdr })
                });
                format!(
                    "vmess://{}",
                    STANDARD.encode(payload.to_string().as_bytes())
                )
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => {
                let cred =
                    STANDARD.encode(format!("{}:{}", user.username, user.password).as_bytes());
                format!("socks5://{cred}@{host}:{port}#{name}")
            }
            InboundProtocol::Http => {
                format!(
                    "http://{}:{}@{host}:{port}#{name}",
                    enc(&user.username),
                    enc(&user.password)
                )
            }
            InboundProtocol::Nw3 => {
                let key = non_empty(p.nw3_key.as_deref()).unwrap_or("");
                let morph = u8::from(p.nw3_morph.unwrap_or(true));
                let mut q = format!("morph={morph}");
                if let Some(grade) = non_empty(p.nw3_grade.as_deref()) {
                    q.push_str(&format!("&grade={}", enc(grade)));
                }
                if let Some(cipher) = non_empty(p.nw3_cipher.as_deref()) {
                    q.push_str(&format!("&cipher={}", enc(cipher)));
                }
                format!("nowhere://{}@{host}:{port}?{q}#{name}", enc(key))
            }
            InboundProtocol::Naive => {
                let scheme = if p.naive_h3 {
                    "naive+quic"
                } else {
                    "naive+https"
                };
                format!(
                    "{scheme}://{}:{}@{host}:{port}?padding={}#{name}",
                    enc(&user.username),
                    enc(&user.password),
                    p.naive_h1_padding
                )
            }
            InboundProtocol::TrustTunnel => encode_trusttunnel_deeplink(node, inbound, user),
            InboundProtocol::Wireguard
            | InboundProtocol::Snell
            | InboundProtocol::ShadowTls
            | InboundProtocol::DokodemoDoor
            | InboundProtocol::Sudoku => {
                // 无通用单行 URI 标准或为服务端透明/转发入站，改用专用客户端订阅格式。
                continue;
            }
        };
        out.push(uri);
    }
    out
}

fn yaml_quote(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => escaped.push(' '),
            c => escaped.push(c),
        }
    }
    format!("\"{escaped}\"")
}

/// 为 Clash/Mihomo 追加正交传输层配置；若客户端不支持该传输层则返回 `false` 跳过该节点。
fn append_clash_transport(
    block: &mut String,
    inbound: &Inbound,
    default_host: &str,
    legacy: bool,
) -> bool {
    let p = &inbound.params;
    match effective_transport_kind(inbound).as_deref() {
        None => {
            block.push_str("    network: tcp\n");
            true
        }
        Some("ws") => {
            let ws_path = non_empty(p.ws_path.as_deref()).unwrap_or("/ws");
            block.push_str("    network: ws\n");
            block.push_str("    ws-opts:\n");
            block.push_str(&format!("      path: {}\n", yaml_quote(ws_path)));
            if let Some(ws_host) = non_empty(p.ws_host.as_deref()) {
                block.push_str("      headers:\n");
                block.push_str(&format!("        Host: {}\n", yaml_quote(ws_host)));
            }
            true
        }
        Some("grpc") => {
            let svc = grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
            block.push_str("    network: grpc\n");
            block.push_str("    grpc-opts:\n");
            block.push_str(&format!("      grpc-service-name: {}\n", yaml_quote(&svc)));
            true
        }
        Some("httpupgrade") => {
            let path = non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade");
            let host = non_empty(p.httpupgrade_host.as_deref()).unwrap_or(default_host);
            block.push_str("    network: ws\n");
            block.push_str("    ws-opts:\n");
            block.push_str(&format!("      path: {}\n", yaml_quote(path)));
            block.push_str("      v2ray-http-upgrade: true\n");
            block.push_str("      headers:\n");
            block.push_str(&format!("        Host: {}\n", yaml_quote(host)));
            true
        }
        Some("xhttp") if !legacy && !p.xhttp_h3 => {
            let path = non_empty(p.xhttp_path.as_deref()).unwrap_or("/xhttp");
            let mode = non_empty(p.xhttp_mode.as_deref()).unwrap_or("auto");
            block.push_str("    network: xhttp\n");
            block.push_str("    xhttp-opts:\n");
            block.push_str(&format!("      path: {}\n", yaml_quote(path)));
            block.push_str(&format!("      mode: {}\n", yaml_quote(mode)));
            if let Some(host) = non_empty(p.xhttp_host.as_deref()) {
                block.push_str(&format!("      host: {}\n", yaml_quote(host)));
            }
            true
        }
        Some("kcp")
            if non_empty(p.kcp_header.as_deref())
                .is_none_or(|h| h.eq_ignore_ascii_case("none"))
                && non_empty(p.kcp_seed.as_deref()).is_none() =>
        {
            block.push_str("    network: mkcp\n");
            true
        }
        Some("http") => {
            let path = non_empty(p.http_path.as_deref()).unwrap_or("/");
            block.push_str("    network: http\n");
            block.push_str("    http-opts:\n");
            block.push_str("      path:\n");
            block.push_str(&format!("        - {}\n", yaml_quote(path)));
            if !p.http_hosts.is_empty() {
                block.push_str("      headers:\n");
                block.push_str("        Host:\n");
                for h in &p.http_hosts {
                    block.push_str(&format!("          - {}\n", yaml_quote(h)));
                }
            }
            true
        }
        Some(_) => false,
    }
}

pub fn render_clash_yaml(
    title: &str,
    route_mode: &str,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_clash_yaml_with_compat(title, route_mode, false, user, endpoints, all_users)
}

pub fn render_clash_yaml_with_compat(
    title: &str,
    route_mode: &str,
    legacy: bool,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_clash_yaml_full(title, route_mode, legacy, &[], user, endpoints, all_users)
}

pub fn render_clash_yaml_full(
    title: &str,
    route_mode: &str,
    legacy: bool,
    info_labels: &[String],
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    let is_global = route_mode.eq_ignore_ascii_case("global");
    // 清理可能破坏 Clash 规则逗号分隔或 DNS `#策略组` 语法的控制字符
    let safe_title: String = title
        .chars()
        .filter(|c| !matches!(c, ',' | '#' | '\r' | '\n'))
        .collect();
    let safe_title = safe_title.trim();
    let safe_title = if safe_title.is_empty() {
        "Dubhe"
    } else {
        safe_title
    };
    let select_group = format!("{safe_title}-选择");
    let auto_group = format!("{safe_title}-自动");
    let mut y = String::new();
    y.push_str("mixed-port: 7890\n");
    y.push_str("allow-lan: false\n");
    y.push_str(&format!(
        "mode: {}\n",
        if is_global { "global" } else { "rule" }
    ));
    y.push_str("log-level: info\n");
    y.push_str("ipv6: true\n");
    y.push_str("unified-delay: true\n");
    y.push_str("tcp-concurrent: true\n");
    y.push_str("keep-alive-interval: 60\n");
    y.push_str("find-process-mode: strict\n\n");
    y.push_str("profile:\n");
    y.push_str("  store-selected: true\n");
    y.push_str("  store-fake-ip: true\n\n");
    // 吸收 AIsouler/MyClash 防 DNS 泄露与零污染架构（兼容 Mihomo / Clash Verge Rev / FlClash）
    y.push_str("dns:\n");
    y.push_str("  enable: true\n");
    y.push_str("  ipv6: true\n");
    y.push_str("  use-hosts: true\n");
    y.push_str("  use-system-hosts: true\n");
    y.push_str("  cache-algorithm: arc\n");
    y.push_str("  enhanced-mode: fake-ip\n");
    y.push_str("  fake-ip-range: 198.18.0.1/16\n");
    if !is_global {
        y.push_str("  fake-ip-filter:\n");
        y.push_str("    - \"rule-set:private\"\n");
        y.push_str("    - \"rule-set:fakeip-filter\"\n");
        y.push_str("    - \"rule-set:games-cn\"\n");
        y.push_str("    - \"rule-set:apple-cn\"\n");
        y.push_str("    - \"rule-set:microsoft-cn\"\n");
        y.push_str("    - \"rule-set:cn\"\n");
    } else {
        y.push_str("  fake-ip-filter:\n");
        y.push_str("    - \"*.lan\"\n");
        y.push_str("    - \"*.local\"\n");
        y.push_str("    - \"+.stun.*.*\"\n");
        y.push_str("    - \"time.*.com\"\n");
    }
    y.push_str("  default-nameserver:\n");
    y.push_str("    - 223.5.5.5\n");
    y.push_str("    - 119.29.29.29\n");
    y.push_str("  proxy-server-nameserver:\n");
    y.push_str("    - \"223.5.5.5#DIRECT\"\n");
    y.push_str("    - \"119.29.29.29#DIRECT\"\n");
    y.push_str("    - \"https://doh.pub/dns-query#DIRECT\"\n");
    y.push_str("  direct-nameserver:\n");
    y.push_str("    - \"223.5.5.5#DIRECT\"\n");
    y.push_str("    - \"119.29.29.29#DIRECT\"\n");
    y.push_str("  direct-nameserver-follow-policy: true\n");
    y.push_str("  nameserver:\n");
    y.push_str(&format!(
        "    - {}\n",
        yaml_quote(&format!("1.1.1.1#{select_group}"))
    ));
    y.push_str(&format!(
        "    - {}\n",
        yaml_quote(&format!("https://dns.google/dns-query#{select_group}"))
    ));
    if !is_global {
        y.push_str("  nameserver-policy:\n");
        y.push_str("    \"rule-set:private\": system\n");
        for rs in ["games-cn", "apple-cn", "microsoft-cn", "cn"] {
            y.push_str(&format!("    \"rule-set:{rs}\":\n"));
            y.push_str("      - \"223.5.5.5#DIRECT\"\n");
            y.push_str("      - \"119.29.29.29#DIRECT\"\n");
        }
    }
    y.push_str("\nhosts:\n");
    y.push_str("  \"doh.pub\": [1.12.12.12, 120.53.53.53]\n");
    y.push_str("  \"dns.google\": [8.8.8.8, 8.8.4.4]\n");
    y.push_str("  \"services.googleapis.cn\": services.googleapis.com\n");
    y.push_str("  \"+.mcdn.bilivideo.com\": [0.0.0.0]\n");
    y.push_str("  \"+.mcdn.bilivideo.cn\": [0.0.0.0]\n\n");
    y.push_str("sniffer:\n");
    y.push_str("  enable: true\n");
    y.push_str("  force-dns-mapping: true\n");
    y.push_str("  parse-pure-ip: true\n");
    y.push_str("  sniff:\n");
    y.push_str("    HTTP:\n");
    y.push_str("      ports: [80, 8080-8880]\n");
    y.push_str("      override-destination: true\n");
    y.push_str("    TLS:\n");
    y.push_str("      ports: [443, 8443]\n");
    y.push_str("    QUIC:\n");
    y.push_str("      ports: [443, 8443]\n");
    y.push_str("  skip-domain:\n");
    y.push_str("    - \"Mijia Cloud\"\n");
    y.push_str("    - \"+.push.apple.com\"\n\n");
    y.push_str("proxies:\n");

    for label in info_labels {
        y.push_str(&format!("  - name: {}\n", yaml_quote(label)));
        y.push_str("    type: ss\n");
        y.push_str("    server: \"127.0.0.1\"\n");
        y.push_str("    port: 1\n");
        y.push_str("    cipher: \"aes-128-gcm\"\n");
        y.push_str("    password: \"info\"\n");
        y.push_str("    udp: false\n");
    }

    let mut names = Vec::new();
    for (node, inbound) in endpoints {
        let name = proxy_display_name(node, inbound);
        let p = &inbound.params;
        let port = inbound.client_port();
        let host = &node.public_host;
        let transport_kind = effective_transport_kind(inbound);

        let mut block = String::new();
        let included = match inbound.protocol {
            InboundProtocol::VlessReality => {
                let vless_enc = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"));
                if legacy && vless_enc.is_some() {
                    false
                } else {
                    let sni = non_empty(p.reality_server_name.as_deref())
                        .or_else(|| non_empty(p.reality_target.as_deref()))
                        .unwrap_or("aws.amazon.com");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: vless\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                    if let Some(enc_str) = vless_enc {
                        block.push_str(&format!("    encryption: {}\n", yaml_quote(enc_str)));
                    }
                    block.push_str("    udp: true\n");
                    block.push_str("    tls: true\n");
                    let ok = append_clash_transport(&mut block, inbound, sni, legacy);
                    if ok {
                        if transport_kind.is_none() {
                            block.push_str(&format!(
                                "    flow: {}\n",
                                yaml_quote(
                                    non_empty(p.vless_flow.as_deref())
                                        .unwrap_or("xtls-rprx-vision")
                                )
                            ));
                        }
                        block.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                        block.push_str("    client-fingerprint: chrome\n");
                        block.push_str("    reality-opts:\n");
                        block.push_str(&format!(
                            "      public-key: {}\n",
                            yaml_quote(p.reality_public_key.as_deref().unwrap_or(""))
                        ));
                        block.push_str(&format!(
                            "      short-id: {}\n",
                            yaml_quote(p.reality_short_id.as_deref().unwrap_or(""))
                        ));
                        if !legacy && let Some(pqv) = non_empty(p.reality_mldsa65_verify.as_deref())
                        {
                            block.push_str(&format!("      mldsa65-verify: {}\n", yaml_quote(pqv)));
                        }
                    }
                    ok
                }
            }
            InboundProtocol::VlessTls => {
                let vless_enc = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"));
                if legacy && vless_enc.is_some() {
                    false
                } else {
                    let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: vless\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                    if let Some(enc_str) = vless_enc {
                        block.push_str(&format!("    encryption: {}\n", yaml_quote(enc_str)));
                    }
                    block.push_str("    udp: true\n");
                    block.push_str("    tls: true\n");
                    block.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    if !legacy {
                        append_clash_ech(&mut block, inbound);
                    }
                    if transport_kind.is_none() {
                        block.push_str(&format!(
                            "    flow: {}\n",
                            yaml_quote(
                                non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision")
                            )
                        ));
                        true
                    } else {
                        append_clash_transport(&mut block, inbound, sni, legacy)
                    }
                }
            }
            InboundProtocol::TrojanTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: trojan\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                block.push_str("    udp: true\n");
                block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                if !legacy {
                    append_clash_ech(&mut block, inbound);
                }
                if transport_kind.is_some() {
                    append_clash_transport(&mut block, inbound, sni, legacy)
                } else {
                    true
                }
            }
            InboundProtocol::Hysteria2 => {
                let obfs_pass = non_empty(p.obfs_password.as_deref());
                let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                if legacy && obfs_pass.is_some() && obfs_kind.eq_ignore_ascii_case("gecko") {
                    false
                } else {
                    let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: hysteria2\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                    block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    if !legacy {
                        append_clash_ech(&mut block, inbound);
                    }
                    if let Some(obfs) = obfs_pass {
                        block.push_str(&format!("    obfs: {}\n", yaml_quote(obfs_kind)));
                        block.push_str(&format!("    obfs-password: {}\n", yaml_quote(obfs)));
                        if obfs_kind.eq_ignore_ascii_case("gecko") {
                            if let Some(min) = p.gecko_min_packet_size {
                                block.push_str(&format!("    obfs-min-packet-size: {min}\n"));
                            }
                            if let Some(max) = p.gecko_max_packet_size {
                                block.push_str(&format!("    obfs-max-packet-size: {max}\n"));
                            }
                        }
                    }
                    if let Some(up) = p.up_mbps.filter(|v| *v > 0) {
                        block.push_str(&format!("    up: \"{up} Mbps\"\n"));
                    }
                    if let Some(down) = p.down_mbps.filter(|v| *v > 0) {
                        block.push_str(&format!("    down: \"{down} Mbps\"\n"));
                    }
                    if let Some(ports) = non_empty(p.hy2_ports.as_deref()) {
                        block.push_str(&format!("    ports: {}\n", yaml_quote(ports)));
                        let interval = p.hy2_hop_interval.filter(|v| *v > 0).unwrap_or(30);
                        block.push_str(&format!("    hop-interval: {interval}\n"));
                    }
                    true
                }
            }
            InboundProtocol::Tuic => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let cc = non_empty(p.congestion_control.as_deref()).unwrap_or("bbr");
                let alpn_list = if p.tuic_alpn.is_empty() {
                    vec!["h3".to_owned()]
                } else {
                    p.tuic_alpn.clone()
                };
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: tuic\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                let alpn_quoted: Vec<String> = alpn_list.iter().map(|a| yaml_quote(a)).collect();
                block.push_str(&format!("    alpn: [{}]\n", alpn_quoted.join(", ")));
                block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                block.push_str(&format!("    congestion-controller: {}\n", yaml_quote(cc)));
                block.push_str("    udp-relay-mode: native\n");
                if p.zero_rtt_handshake == Some(true) {
                    block.push_str("    reduce-rtt: true\n");
                }
                block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                if !legacy {
                    append_clash_ech(&mut block, inbound);
                }
                true
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: ss\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    cipher: {}\n", yaml_quote(&method)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&password)));
                block.push_str("    udp: true\n");
                true
            }
            InboundProtocol::Wireguard => {
                if legacy && p.wg_amnezia.is_some() {
                    false
                } else {
                    let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
                    let ip = wireguard_client_ip(subnet, user.id, all_users)
                        .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
                    let ip_only = ip.split('/').next().unwrap_or("10.88.0.2");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: wireguard\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    ip: {}\n", yaml_quote(ip_only)));
                    block.push_str(&format!(
                        "    private-key: {}\n",
                        yaml_quote(&user.wg_private_key)
                    ));
                    block.push_str(&format!(
                        "    public-key: {}\n",
                        yaml_quote(p.wg_public_key.as_deref().unwrap_or(""))
                    ));
                    block.push_str(&format!("    mtu: {}\n", p.wg_mtu.unwrap_or(1420)));
                    block.push_str("    allowed-ips: ['0.0.0.0/0']\n");
                    block.push_str("    remote-dns-resolve: true\n");
                    if let Some(awg) = &p.wg_amnezia {
                        block.push_str("    amnezia-wg-option:\n");
                        if awg.is_v2() {
                            block.push_str("      version: 2\n");
                        }
                        block.push_str(&format!("      jc: {}\n", awg.jc));
                        block.push_str(&format!("      jmin: {}\n", awg.jmin));
                        block.push_str(&format!("      jmax: {}\n", awg.jmax));
                        block.push_str(&format!("      s1: {}\n", awg.s1));
                        block.push_str(&format!("      s2: {}\n", awg.s2));
                        if awg.s3 > 0 {
                            block.push_str(&format!("      s3: {}\n", awg.s3));
                        }
                        if awg.s4 > 0 {
                            block.push_str(&format!("      s4: {}\n", awg.s4));
                        }
                        for (k, h) in [
                            ("h1", &awg.h1),
                            ("h2", &awg.h2),
                            ("h3", &awg.h3),
                            ("h4", &awg.h4),
                        ] {
                            match h {
                                crate::models::AmneziaHeaderSpec::Single(v) => {
                                    block.push_str(&format!("      {k}: {v}\n"));
                                }
                                crate::models::AmneziaHeaderSpec::Range(s) => {
                                    block.push_str(&format!(
                                        "      {k}: {}\n",
                                        yaml_quote(s.trim())
                                    ));
                                }
                            }
                        }
                        for (k, v) in [
                            ("i1", &awg.i1),
                            ("i2", &awg.i2),
                            ("i3", &awg.i3),
                            ("i4", &awg.i4),
                            ("i5", &awg.i5),
                        ] {
                            if let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                block.push_str(&format!("      {k}: {}\n", yaml_quote(s)));
                            }
                        }
                    }
                    block.push_str("    udp: true\n");
                    true
                }
            }
            InboundProtocol::AnyTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: anytls\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                if !legacy {
                    append_clash_ech(&mut block, inbound);
                }
                block.push_str("    udp: true\n");
                true
            }
            InboundProtocol::VmessWs => {
                let has_tls = has_optional_tls(inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: vmess\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                block.push_str("    alterId: 0\n");
                block.push_str("    cipher: auto\n");
                if p.packetaddr {
                    block.push_str("    packet-encoding: \"packetaddr\"\n");
                } else if p.xudp == Some(true) {
                    block.push_str("    packet-encoding: \"xudp\"\n");
                }
                block.push_str("    udp: true\n");
                block.push_str(&format!("    tls: {has_tls}\n"));
                if has_tls {
                    if let Some(sni) = non_empty(p.sni.as_deref()) {
                        block.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                    }
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    if !legacy {
                        append_clash_ech(&mut block, inbound);
                    }
                }
                append_clash_transport(&mut block, inbound, host, legacy)
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => {
                let has_tls = has_optional_tls(inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: socks5\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    username: {}\n", yaml_quote(&user.username)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                if has_tls {
                    block.push_str("    tls: true\n");
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                }
                block.push_str("    udp: true\n");
                true
            }
            InboundProtocol::Http => {
                let has_tls = has_optional_tls(inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: http\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    username: {}\n", yaml_quote(&user.username)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                if has_tls {
                    block.push_str("    tls: true\n");
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                }
                true
            }
            InboundProtocol::Snell => {
                // Mihomo v1.19.35 正式支持 Snell v1..v6（v6 支持 per-user userkey 与 mode，禁用 simple-obfs）；
                // 旧版 Clash Meta（?compat=legacy）仅支持到 Snell v5。
                let ver = p.snell_version.unwrap_or(6);
                let max_ver = if legacy { 5 } else { 6 };
                if ver == 0 || ver > max_ver {
                    false
                } else {
                    let psk = non_empty(p.snell_psk.as_deref()).unwrap_or("");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: snell\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    psk: {}\n", yaml_quote(psk)));
                    block.push_str(&format!("    version: {ver}\n"));
                    if ver == 6 {
                        block.push_str(&format!("    userkey: {}\n", yaml_quote(&user.password)));
                        if let Some(mode) = non_empty(p.snell_mode.as_deref()) {
                            block.push_str(&format!("    mode: {}\n", yaml_quote(mode)));
                        }
                    } else if let Some(obfs) =
                        non_empty(p.snell_obfs_mode.as_deref()).filter(|m| *m != "none")
                    {
                        block.push_str("    obfs-opts:\n");
                        block.push_str(&format!("      mode: {}\n", yaml_quote(obfs)));
                        if let Some(sni) = non_empty(p.sni.as_deref()) {
                            block.push_str(&format!("      host: {}\n", yaml_quote(sni)));
                        }
                    }
                    block.push_str("    udp: true\n");
                    true
                }
            }
            InboundProtocol::ShadowTls => {
                // Mihomo 通过 `type: ss` + `plugin: shadow-tls` 承载 ShadowTLS v3 → Shadowsocks 链路。
                if let Some(detour) =
                    find_detour_inbound(node.id, p.shadowtls_detour.as_deref(), endpoints)
                        .filter(|ib| ib.protocol == InboundProtocol::Shadowsocks)
                {
                    let (method, ss_pass) = ss_client_password(user, detour);
                    let hs = non_empty(p.shadowtls_handshake_server.as_deref())
                        .unwrap_or("aws.amazon.com");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: ss\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    cipher: {}\n", yaml_quote(&method)));
                    block.push_str(&format!("    password: {}\n", yaml_quote(&ss_pass)));
                    block.push_str("    plugin: shadow-tls\n");
                    block.push_str("    plugin-opts:\n");
                    block.push_str(&format!("      host: {}\n", yaml_quote(hs)));
                    block.push_str(&format!("      password: {}\n", yaml_quote(&user.password)));
                    block.push_str("      version: 3\n");
                    block.push_str("      client-fingerprint: chrome\n");
                    block.push_str("    udp: true\n");
                    true
                } else {
                    false
                }
            }
            InboundProtocol::TrustTunnel => {
                // Mihomo v1.19+ 原生支持 TrustTunnel；旧版 Clash Meta（?compat=legacy）不识别该类型。
                if legacy {
                    false
                } else {
                    let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                    let alpn = if p.tt_h3 { "h3" } else { "h2" };
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: trusttunnel\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    username: {}\n", yaml_quote(&user.username)));
                    block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                    block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    block.push_str("    udp: true\n");
                    block.push_str("    health-check: true\n");
                    block.push_str(&format!("    quic: {}\n", p.tt_h3));
                    block.push_str(&format!("    alpn: [{}]\n", yaml_quote(alpn)));
                    append_clash_ech(&mut block, inbound);
                    true
                }
            }
            InboundProtocol::Sudoku => {
                // Mihomo v1.19+ 原生支持 Sudoku；旧版 Clash Meta（?compat=legacy）不识别该类型。
                let key = non_empty(p.sudoku_client_key.as_deref())
                    .or_else(|| non_empty(p.sudoku_key.as_deref()))
                    .unwrap_or("");
                if legacy || key.is_empty() {
                    false
                } else {
                    let aead = non_empty(p.sudoku_aead.as_deref()).unwrap_or("chacha20-poly1305");
                    let pad_min = p.sudoku_padding_min.unwrap_or(10);
                    let pad_max = p.sudoku_padding_max.unwrap_or(30);
                    let table_type =
                        non_empty(p.sudoku_table_type.as_deref()).unwrap_or("prefer_entropy");
                    let pure_downlink = p.sudoku_pure_downlink.unwrap_or(true);
                    let hm_mode = non_empty(p.sudoku_httpmask_mode.as_deref()).unwrap_or("legacy");
                    let hm_tls = p.sudoku_httpmask_tls || has_optional_tls(inbound);
                    let hm_host = non_empty(p.sudoku_httpmask_host.as_deref()).or_else(|| {
                        if hm_tls {
                            non_empty(p.sni.as_deref())
                        } else {
                            None
                        }
                    });
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: sudoku\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    key: {}\n", yaml_quote(key)));
                    block.push_str(&format!("    aead-method: {}\n", yaml_quote(aead)));
                    block.push_str(&format!("    padding-min: {pad_min}\n"));
                    block.push_str(&format!("    padding-max: {pad_max}\n"));
                    block.push_str(&format!("    table-type: {}\n", yaml_quote(table_type)));
                    if let Some(custom_table) = non_empty(p.sudoku_custom_table.as_deref()) {
                        block
                            .push_str(&format!("    custom-table: {}\n", yaml_quote(custom_table)));
                    }
                    block.push_str(&format!("    enable-pure-downlink: {pure_downlink}\n"));
                    block.push_str("    udp: true\n");
                    if p.sudoku_httpmask_disable {
                        block.push_str("    httpmask:\n");
                        block.push_str("      disable: true\n");
                        if let Some(mux) = non_empty(p.sudoku_multiplex.as_deref())
                            .filter(|m| !m.eq_ignore_ascii_case("off"))
                        {
                            block.push_str(&format!("    multiplex: {}\n", yaml_quote(mux)));
                        }
                    } else {
                        block.push_str("    httpmask:\n");
                        block.push_str("      disable: false\n");
                        block.push_str(&format!("      mode: {}\n", yaml_quote(hm_mode)));
                        block.push_str(&format!("      tls: {hm_tls}\n"));
                        if let Some(hm_host) = hm_host {
                            block.push_str(&format!("      host: {}\n", yaml_quote(hm_host)));
                        }
                        if let Some(path_root) = non_empty(p.sudoku_httpmask_path_root.as_deref()) {
                            block
                                .push_str(&format!("      path-root: {}\n", yaml_quote(path_root)));
                        }
                        if let Some(mux) = non_empty(p.sudoku_multiplex.as_deref())
                            .filter(|m| !m.eq_ignore_ascii_case("off"))
                        {
                            block.push_str(&format!("      multiplex: {}\n", yaml_quote(mux)));
                        }
                    }
                    true
                }
            }
            InboundProtocol::Nw3 | InboundProtocol::Naive | InboundProtocol::DokodemoDoor => false,
        };

        if included {
            if !legacy && host.trim().parse::<std::net::IpAddr>().is_err() {
                block.push_str("    ip-version: ipv4-prefer\n");
            }
            names.push(name);
            y.push_str(&block);
        }
    }

    let ai_group = "AI";
    let google_group = "Google";
    let github_group = "GitHub";
    let telegram_group = "Telegram";
    let steam_group = "Steam";
    let ad_group = "广告拦截";
    let direct_group = "全球直连";
    let final_group = "漏网之鱼";

    let append_select_group = |out: &mut String, gname: &str, include_direct: bool| {
        out.push_str(&format!("  - name: {}\n", yaml_quote(gname)));
        out.push_str("    type: select\n");
        out.push_str("    proxies:\n");
        out.push_str(&format!("      - {}\n", yaml_quote(&select_group)));
        if !names.is_empty() {
            out.push_str(&format!("      - {}\n", yaml_quote(&auto_group)));
        }
        for n in &names {
            out.push_str(&format!("      - {}\n", yaml_quote(n)));
        }
        if include_direct {
            out.push_str("      - DIRECT\n");
        }
    };

    y.push_str("\nproxy-groups:\n");
    y.push_str(&format!("  - name: {}\n", yaml_quote(&select_group)));
    y.push_str("    type: select\n");
    y.push_str("    proxies:\n");
    if !names.is_empty() {
        y.push_str(&format!("      - {}\n", yaml_quote(&auto_group)));
    }
    for label in info_labels {
        y.push_str(&format!("      - {}\n", yaml_quote(label)));
    }
    for n in &names {
        y.push_str(&format!("      - {}\n", yaml_quote(n)));
    }
    y.push_str("      - DIRECT\n");

    if !names.is_empty() {
        y.push_str(&format!("  - name: {}\n", yaml_quote(&auto_group)));
        y.push_str("    type: url-test\n");
        y.push_str("    url: \"https://www.apple.com/library/test/success.html\"\n");
        y.push_str("    interval: 300\n");
        y.push_str("    tolerance: 50\n");
        y.push_str("    lazy: true\n");
        y.push_str("    proxies:\n");
        for n in &names {
            y.push_str(&format!("      - {}\n", yaml_quote(n)));
        }
    }

    if !is_global {
        append_select_group(&mut y, ai_group, false);
        append_select_group(&mut y, google_group, false);
        append_select_group(&mut y, github_group, true);
        append_select_group(&mut y, telegram_group, false);
        append_select_group(&mut y, steam_group, true);

        y.push_str(&format!("  - name: {}\n", yaml_quote(ad_group)));
        y.push_str("    type: select\n");
        y.push_str("    proxies:\n");
        y.push_str("      - REJECT\n");
        y.push_str("      - DIRECT\n");

        y.push_str(&format!("  - name: {}\n", yaml_quote(direct_group)));
        y.push_str("    type: select\n");
        y.push_str("    proxies:\n");
        y.push_str("      - DIRECT\n");
        y.push_str(&format!("      - {}\n", yaml_quote(&select_group)));

        y.push_str(&format!("  - name: {}\n", yaml_quote(final_group)));
        y.push_str("    type: select\n");
        y.push_str("    proxies:\n");
        y.push_str(&format!("      - {}\n", yaml_quote(&select_group)));
        y.push_str("      - DIRECT\n");

        // 活跃上游二进制 MRS 规则集（MetaCubeX/meta-rules-dat + MyClash fakeip-filter，jsDelivr 加速）
        let mrs_providers: &[(&str, &str, &str)] = &[
            (
                "ads",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs",
            ),
            (
                "private",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs",
            ),
            (
                "fakeip-filter",
                "domain",
                "https://fastly.jsdelivr.net/gh/appshubcc/bett-rules@meta/geo/geosite/fakeip-filter.mrs",
            ),
            (
                "cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs",
            ),
            (
                "apple-cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple@cn.mrs",
            ),
            (
                "microsoft-cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft@cn.mrs",
            ),
            (
                "games-cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games@cn.mrs",
            ),
            (
                "ai",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs",
            ),
            (
                "google",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs",
            ),
            (
                "github",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs",
            ),
            (
                "telegram",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs",
            ),
            (
                "steam",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/steam.mrs",
            ),
            (
                "geolocation-!cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.mrs",
            ),
            (
                "cn-ip",
                "ipcidr",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
            ),
            (
                "google-ip",
                "ipcidr",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/google.mrs",
            ),
            (
                "telegram-ip",
                "ipcidr",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs",
            ),
        ];

        y.push_str("\nrule-providers:\n");
        for (pname, behavior, url) in mrs_providers {
            y.push_str(&format!("  {pname}:\n"));
            y.push_str("    type: http\n");
            y.push_str(&format!("    behavior: {behavior}\n"));
            y.push_str("    format: mrs\n");
            y.push_str(&format!("    url: \"{url}\"\n"));
            y.push_str(&format!("    path: ./ruleset/{pname}.mrs\n"));
            y.push_str("    interval: 86400\n");
        }
    }

    y.push_str("\nrules:\n");
    if !is_global {
        // 1. 广告拦截
        y.push_str(&format!("  - RULE-SET,ads,{ad_group}\n"));
        // 2. 私有网络直连（无 DNS 解析）
        y.push_str("  - RULE-SET,private,DIRECT\n");
        y.push_str("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n");
        y.push_str("  - DOMAIN-SUFFIX,local,DIRECT\n");
        // 3. 国内直连优先（含 Apple/Microsoft/游戏 CN 下载域名，防偷跑流量）
        y.push_str(&format!("  - RULE-SET,games-cn,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,apple-cn,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,microsoft-cn,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,cn,{direct_group}\n"));
        // 4. 海外高频服务分流（域名优先）
        y.push_str(&format!("  - RULE-SET,ai,{ai_group}\n"));
        y.push_str(&format!("  - DOMAIN,cdn.usefathom.com,{ai_group}\n"));
        y.push_str(&format!("  - DOMAIN-SUFFIX,intercom.io,{ai_group}\n"));
        y.push_str(&format!("  - RULE-SET,google,{google_group}\n"));
        y.push_str(&format!("  - RULE-SET,github,{github_group}\n"));
        y.push_str(&format!("  - RULE-SET,telegram,{telegram_group}\n"));
        y.push_str(&format!("  - RULE-SET,steam,{steam_group}\n"));
        y.push_str(&format!("  - RULE-SET,geolocation-!cn,{select_group}\n"));
        // 5. IP 兜底规则
        y.push_str(&format!("  - RULE-SET,cn-ip,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,google-ip,{google_group}\n"));
        y.push_str(&format!("  - RULE-SET,telegram-ip,{telegram_group}\n"));
        y.push_str(&format!("  - MATCH,{final_group}\n"));
    } else {
        y.push_str(&format!("  - MATCH,{select_group}\n"));
    }
    y
}

fn singbox_transport_value(inbound: &Inbound, default_host: &str) -> Result<Option<Value>, ()> {
    let p = &inbound.params;
    match effective_transport_kind(inbound).as_deref() {
        None => Ok(None),
        Some("ws") => {
            let mut ws = json!({
                "type": "ws",
                "path": non_empty(p.ws_path.as_deref()).unwrap_or("/ws")
            });
            if let Some(h) = non_empty(p.ws_host.as_deref()) {
                ws["headers"] = json!({ "Host": h });
            }
            Ok(Some(ws))
        }
        Some("grpc") => {
            let svc = grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
            Ok(Some(json!({
                "type": "grpc",
                "service_name": svc
            })))
        }
        Some("httpupgrade") => {
            let host = non_empty(p.httpupgrade_host.as_deref()).unwrap_or(default_host);
            Ok(Some(json!({
                "type": "httpupgrade",
                "path": non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade"),
                "host": host
            })))
        }
        Some("http") => {
            let mut obj = json!({
                "type": "http",
                "path": non_empty(p.http_path.as_deref()).unwrap_or("/")
            });
            if !p.http_hosts.is_empty() {
                obj["host"] = json!(&p.http_hosts);
            }
            Ok(Some(obj))
        }
        Some("quic") => Ok(Some(json!({ "type": "quic" }))),
        Some(_) => Err(()),
    }
}

pub fn render_singbox_json(
    title: &str,
    route_mode: &str,
    legacy_wg: bool,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_singbox_json_with_info(
        title,
        route_mode,
        legacy_wg,
        &[],
        user,
        endpoints,
        all_users,
    )
}

pub fn render_singbox_json_with_info(
    title: &str,
    route_mode: &str,
    legacy_wg: bool,
    info_labels: &[String],
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    let is_global = route_mode.eq_ignore_ascii_case("global");
    let mut proxy_tags = Vec::new();
    let mut node_outbounds = Vec::new();
    let mut wg_endpoints = Vec::new();

    for (node, inbound) in endpoints {
        let tag = proxy_display_name(node, inbound);
        let host = &node.public_host;
        let port = inbound.client_port();
        let p = &inbound.params;

        if inbound.protocol == InboundProtocol::Wireguard && !legacy_wg {
            // 原生 sing-box 不支持 AmneziaWG 报文头混淆参数，跳过避免客户端静默握手失败（由 Mihomo / .wg 导出承接）。
            if p.wg_amnezia.is_some() {
                continue;
            }
            // sing-box 1.11 / 1.12+ 规范：WireGuard 作为顶层 endpoints[] 声明，由 selector/urltest 通过 tag 引用。
            let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
            let ip = wireguard_client_ip(subnet, user.id, all_users)
                .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
            wg_endpoints.push(json!({
                "type": "wireguard",
                "tag": tag,
                "address": [ip],
                "private_key": user.wg_private_key,
                "mtu": p.wg_mtu.unwrap_or(1420),
                "peers": [{
                    "address": host,
                    "port": port,
                    "public_key": p.wg_public_key.as_deref().unwrap_or(""),
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "persistent_keepalive_interval": 25
                }]
            }));
            proxy_tags.push(tag);
            continue;
        }

        let ob = match inbound.protocol {
            InboundProtocol::VlessReality => {
                let sni = non_empty(p.reality_server_name.as_deref())
                    .or_else(|| non_empty(p.reality_target.as_deref()))
                    .unwrap_or("aws.amazon.com");
                let Ok(transport) = singbox_transport_value(inbound, sni) else {
                    continue;
                };
                let mut obj = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "tls": {
                        "enabled": true,
                        "server_name": sni,
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": {
                            "enabled": true,
                            "public_key": p.reality_public_key.as_deref().unwrap_or(""),
                            "short_id": p.reality_short_id.as_deref().unwrap_or("")
                        }
                    }
                });
                if let Some(enc_str) = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"))
                {
                    obj["encryption"] = json!(enc_str);
                }
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                } else {
                    obj["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                obj
            }
            InboundProtocol::VlessTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let Ok(transport) = singbox_transport_value(inbound, sni) else {
                    continue;
                };
                let mut tls =
                    json!({ "enabled": true, "server_name": sni, "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "tls": tls
                });
                if let Some(enc_str) = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"))
                {
                    obj["encryption"] = json!(enc_str);
                }
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                } else {
                    obj["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                obj
            }
            InboundProtocol::TrojanTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let Ok(transport) = singbox_transport_value(inbound, sni) else {
                    continue;
                };
                let mut tls =
                    json!({ "enabled": true, "server_name": sni, "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "trojan",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": user.password,
                    "tls": tls
                });
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                }
                obj
            }
            InboundProtocol::Hysteria2 => {
                let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                if non_empty(p.obfs_password.as_deref()).is_some()
                    && obfs_kind.eq_ignore_ascii_case("gecko")
                {
                    continue;
                }
                let mut tls = json!({ "enabled": true, "server_name": non_empty(p.sni.as_deref()).unwrap_or(host), "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "hysteria2",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": user.password,
                    "tls": tls
                });
                if let Some(obfs) = non_empty(p.obfs_password.as_deref()) {
                    obj["obfs"] = json!({ "type": "salamander", "password": obfs });
                }
                if let Some(up) = p.up_mbps.filter(|v| *v > 0) {
                    obj["up_mbps"] = json!(up);
                }
                if let Some(down) = p.down_mbps.filter(|v| *v > 0) {
                    obj["down_mbps"] = json!(down);
                }
                if let Some(ports) = non_empty(p.hy2_ports.as_deref()) {
                    let sb_ports: Vec<String> = ports
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|seg| seg.replace('-', ":"))
                        .collect();
                    if !sb_ports.is_empty() {
                        obj["server_ports"] = json!(sb_ports);
                        let interval = p.hy2_hop_interval.filter(|v| *v > 0).unwrap_or(30);
                        obj["hop_interval"] = json!(format!("{interval}s"));
                    }
                }
                obj
            }
            InboundProtocol::Tuic => {
                let alpn = if p.tuic_alpn.is_empty() {
                    vec!["h3".to_owned()]
                } else {
                    p.tuic_alpn.clone()
                };
                let mut tls = json!({
                    "enabled": true,
                    "alpn": alpn,
                    "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                    "insecure": p.allow_insecure
                });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "tuic",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "password": user.password,
                    "congestion_control": non_empty(p.congestion_control.as_deref()).unwrap_or("bbr"),
                    "udp_relay_mode": "native",
                    "tls": tls
                });
                if p.zero_rtt_handshake == Some(true) {
                    obj["zero_rtt_handshake"] = json!(true);
                }
                obj
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                json!({
                    "type": "shadowsocks",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "method": method,
                    "password": password
                })
            }
            InboundProtocol::Wireguard => {
                if p.wg_amnezia.is_some() {
                    continue;
                }
                let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
                let ip = wireguard_client_ip(subnet, user.id, all_users)
                    .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
                json!({
                    "type": "wireguard",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "local_address": [ip],
                    "private_key": user.wg_private_key,
                    "peer_public_key": p.wg_public_key.as_deref().unwrap_or(""),
                    "mtu": p.wg_mtu.unwrap_or(1420)
                })
            }
            InboundProtocol::AnyTls => {
                let mut tls = json!({ "enabled": true, "server_name": non_empty(p.sni.as_deref()).unwrap_or(host), "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                json!({
                    "type": "anytls",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": user.password,
                    "tls": tls
                })
            }
            InboundProtocol::VmessWs => {
                let Ok(transport) = singbox_transport_value(inbound, host) else {
                    continue;
                };
                let mut obj = json!({
                    "type": "vmess",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "security": "auto"
                });
                if p.packetaddr {
                    obj["packet_encoding"] = json!("packetaddr");
                } else if p.xudp == Some(true) {
                    obj["packet_encoding"] = json!("xudp");
                }
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                }
                if has_optional_tls(inbound) {
                    let mut tls = json!({
                        "enabled": true,
                        "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                        "insecure": p.allow_insecure
                    });
                    apply_singbox_ech(&mut tls, inbound);
                    obj["tls"] = tls;
                }
                obj
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => {
                let mut obj = json!({
                    "type": "socks",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "username": user.username,
                    "password": user.password
                });
                if has_optional_tls(inbound) {
                    obj["tls"] = json!({
                        "enabled": true,
                        "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                        "insecure": p.allow_insecure
                    });
                }
                obj
            }
            InboundProtocol::Http => {
                let mut obj = json!({
                    "type": "http",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "username": user.username,
                    "password": user.password
                });
                if has_optional_tls(inbound) {
                    obj["tls"] = json!({
                        "enabled": true,
                        "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                        "insecure": p.allow_insecure
                    });
                }
                obj
            }
            InboundProtocol::Naive => {
                let mut tls = json!({
                    "enabled": true,
                    "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                    "insecure": p.allow_insecure
                });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "naive",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "username": user.username,
                    "password": user.password,
                    "tls": tls
                });
                if p.naive_h3 {
                    obj["quic"] = json!(true);
                }
                obj
            }
            InboundProtocol::ShadowTls => {
                let hs =
                    non_empty(p.shadowtls_handshake_server.as_deref()).unwrap_or("aws.amazon.com");
                let stls_tag = format!("{tag}-stls");
                let stls_ob = json!({
                    "type": "shadowtls",
                    "tag": stls_tag,
                    "server": host,
                    "server_port": port,
                    "version": 3,
                    "password": user.password,
                    "tls": {
                        "enabled": true,
                        "server_name": hs,
                        "utls": { "enabled": true, "fingerprint": "chrome" }
                    }
                });
                if let Some(detour) =
                    find_detour_inbound(node.id, p.shadowtls_detour.as_deref(), endpoints)
                {
                    let inner = match detour.protocol {
                        InboundProtocol::Shadowsocks => {
                            let (method, password) = ss_client_password(user, detour);
                            Some(json!({
                                "type": "shadowsocks",
                                "tag": tag,
                                "method": method,
                                "password": password,
                                "detour": stls_tag
                            }))
                        }
                        InboundProtocol::Socks5 | InboundProtocol::Mixed => Some(json!({
                            "type": "socks",
                            "tag": tag,
                            "username": user.username,
                            "password": user.password,
                            "detour": stls_tag
                        })),
                        InboundProtocol::VmessWs => Some(json!({
                            "type": "vmess",
                            "tag": tag,
                            "uuid": user.uuid,
                            "security": "auto",
                            "detour": stls_tag
                        })),
                        _ => None,
                    };
                    if let Some(inner_ob) = inner {
                        node_outbounds.push(stls_ob);
                        proxy_tags.push(tag);
                        node_outbounds.push(inner_ob);
                    }
                }
                continue;
            }
            InboundProtocol::Snell => {
                let ver = p.snell_version.unwrap_or(6);
                let wire = if (4..=5).contains(&ver) { 4 } else { 6 };
                let obfs = non_empty(p.snell_obfs_mode.as_deref());
                if wire == 4 && obfs.is_some_and(|m| m.eq_ignore_ascii_case("tls")) {
                    continue;
                }
                let mut obj = json!({
                    "type": "snell",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "version": wire,
                    "psk": non_empty(p.snell_psk.as_deref()).unwrap_or("")
                });
                if wire == 4 {
                    if let Some(m) = obfs {
                        obj["obfs_mode"] = json!(m);
                    }
                } else {
                    obj["userkey"] = json!(user.password);
                    if let Some(mode) = non_empty(p.snell_mode.as_deref()) {
                        obj["mode"] = json!(mode);
                    }
                }
                obj
            }
            InboundProtocol::Nw3
            | InboundProtocol::DokodemoDoor
            | InboundProtocol::TrustTunnel
            | InboundProtocol::Sudoku => {
                continue;
            }
        };
        proxy_tags.push(tag);
        node_outbounds.push(ob);
    }

    let mut selector_members = Vec::new();
    if !proxy_tags.is_empty() {
        selector_members.push(format!("{title}-auto"));
    } else {
        selector_members.push("direct".to_owned());
    }
    for label in info_labels {
        selector_members.push(label.clone());
        node_outbounds.push(json!({
            "type": "shadowsocks",
            "tag": label,
            "server": "127.0.0.1",
            "server_port": 1,
            "method": "aes-128-gcm",
            "password": "info"
        }));
    }
    selector_members.extend(proxy_tags.clone());
    if !proxy_tags.is_empty() {
        selector_members.push("direct".to_owned());
    }
    let active_detour = if proxy_tags.is_empty() {
        "direct"
    } else {
        title
    };

    let mut outbounds = vec![json!({
        "type": "selector",
        "tag": title,
        "outbounds": selector_members
    })];
    if !proxy_tags.is_empty() {
        outbounds.push(json!({
            "type": "urltest",
            "tag": format!("{title}-auto"),
            "outbounds": proxy_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m"
        }));
    }
    outbounds.extend(node_outbounds);
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let route = if is_global {
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": [
                { "ip_is_private": true, "outbound": "direct" },
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" }
            ],
            "final": title
        })
    } else {
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rule_set": [
                {
                    "tag": "geosite-ads",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ads-all.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-private",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-private.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-apple-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-apple@cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-microsoft-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-microsoft@cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-ai",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ai-!cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-google",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-google.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-github",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-github.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-telegram",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-telegram.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-geolocation-!cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-geolocation-!cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geoip-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
                    "download_detour": active_detour
                }
            ],
            "rules": [
                { "ip_is_private": true, "outbound": "direct" },
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "rule_set": ["geosite-ads"], "action": "reject" },
                { "rule_set": ["geosite-private", "geosite-apple-cn", "geosite-microsoft-cn", "geosite-cn"], "outbound": "direct" },
                { "rule_set": ["geosite-ai", "geosite-google", "geosite-github", "geosite-telegram", "geosite-geolocation-!cn"], "outbound": title },
                { "rule_set": ["geoip-cn"], "outbound": "direct" }
            ],
            "final": title
        })
    };

    let mut root = Map::new();
    root.insert(
        "dns".to_owned(),
        if is_global {
            json!({
                "servers": [
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": active_detour },
                    { "type": "udp", "tag": "dns-local", "server": "223.5.5.5" }
                ],
                "final": "dns-remote"
            })
        } else {
            json!({
                "servers": [
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": active_detour },
                    { "type": "udp", "tag": "dns-local", "server": "223.5.5.5" }
                ],
                "rules": [
                    { "rule_set": ["geosite-private", "geosite-apple-cn", "geosite-microsoft-cn", "geosite-cn"], "server": "dns-local" }
                ],
                "final": "dns-remote"
            })
        },
    );
    if !wg_endpoints.is_empty() {
        root.insert("endpoints".to_owned(), json!(wg_endpoints));
    }
    root.insert("outbounds".to_owned(), json!(outbounds));
    root.insert("route".to_owned(), route);

    serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_else(|_| "{}".to_owned()) + "\n"
}

fn build_xray_stream_settings(
    inbound: &Inbound,
    default_host: &str,
    security_kind: Option<&str>,
    security_obj: Option<(&str, Value)>,
) -> Value {
    let p = &inbound.params;
    let mut ss = Map::new();

    match effective_transport_kind(inbound).as_deref() {
        None => {
            ss.insert("network".into(), json!("tcp"));
        }
        Some("ws") => {
            let mut ws = json!({
                "path": non_empty(p.ws_path.as_deref()).unwrap_or("/ws")
            });
            if let Some(h) = non_empty(p.ws_host.as_deref()) {
                ws["host"] = json!(h);
            }
            ss.insert("network".into(), json!("ws"));
            ss.insert("wsSettings".into(), ws);
        }
        Some("grpc") => {
            let svc = grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
            ss.insert("network".into(), json!("grpc"));
            ss.insert("grpcSettings".into(), json!({ "serviceName": svc }));
        }
        Some("xhttp") => {
            let mut xh = json!({
                "path": non_empty(p.xhttp_path.as_deref()).unwrap_or("/xhttp"),
                "mode": non_empty(p.xhttp_mode.as_deref()).unwrap_or("auto")
            });
            if let Some(h) = non_empty(p.xhttp_host.as_deref()) {
                xh["host"] = json!(h);
            }
            ss.insert("network".into(), json!("xhttp"));
            ss.insert("xhttpSettings".into(), xh);
        }
        Some("httpupgrade") => {
            let mut up = json!({
                "path": non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade")
            });
            if let Some(h) = non_empty(p.httpupgrade_host.as_deref()) {
                up["host"] = json!(h);
            }
            ss.insert("network".into(), json!("httpupgrade"));
            ss.insert("httpupgradeSettings".into(), up);
        }
        Some("kcp") => {
            let mut kcp = json!({
                "header": { "type": non_empty(p.kcp_header.as_deref()).unwrap_or("none") }
            });
            if let Some(mtu) = p.kcp_mtu {
                kcp["mtu"] = json!(mtu);
            }
            if let Some(tti) = p.kcp_tti {
                kcp["tti"] = json!(tti);
            }
            if let Some(seed) = non_empty(p.kcp_seed.as_deref()) {
                kcp["seed"] = json!(seed);
            }
            ss.insert("network".into(), json!("kcp"));
            ss.insert("kcpSettings".into(), kcp);
        }
        Some("http") => {
            let hosts = if p.http_hosts.is_empty() {
                vec![default_host.to_owned()]
            } else {
                p.http_hosts.clone()
            };
            ss.insert("network".into(), json!("h2"));
            ss.insert(
                "httpSettings".into(),
                json!({
                    "path": non_empty(p.http_path.as_deref()).unwrap_or("/"),
                    "host": hosts
                }),
            );
        }
        Some("quic") => {
            ss.insert("network".into(), json!("quic"));
            ss.insert("quicSettings".into(), json!({}));
        }
        Some(_) => {
            ss.insert("network".into(), json!("tcp"));
        }
    }

    if let Some(kind) = security_kind {
        ss.insert("security".into(), json!(kind));
    }
    if let Some((key, mut obj)) = security_obj {
        if effective_transport_kind(inbound).as_deref() == Some("xhttp")
            && p.xhttp_h3
            && key == "tlsSettings"
        {
            obj["alpn"] = json!(["h3"]);
        }
        ss.insert(key.into(), obj);
    }

    Value::Object(ss)
}

pub fn render_xray_json(user: &User, endpoints: &[(&Node, &Inbound)]) -> String {
    render_xray_json_with_info(user, endpoints, &[])
}

pub fn render_xray_json_with_info(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    info_labels: &[String],
) -> String {
    let mut outbounds = Vec::new();
    for (node, inbound) in endpoints {
        let tag = proxy_display_name(node, inbound);
        let host = &node.public_host;
        let port = inbound.client_port();
        let p = &inbound.params;
        let transport_kind = effective_transport_kind(inbound);

        let ob = match inbound.protocol {
            InboundProtocol::VlessReality => {
                let sni = non_empty(p.reality_server_name.as_deref())
                    .or_else(|| non_empty(p.reality_target.as_deref()))
                    .unwrap_or("aws.amazon.com");
                let mut u = json!({
                    "id": user.uuid,
                    "encryption": non_empty(p.vless_encryption.as_deref()).unwrap_or("none")
                });
                if transport_kind.is_none() {
                    u["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                let mut reality = json!({
                    "serverName": sni,
                    "fingerprint": "chrome",
                    "publicKey": p.reality_public_key.as_deref().unwrap_or(""),
                    "shortId": p.reality_short_id.as_deref().unwrap_or("")
                });
                if let Some(pqv) = non_empty(p.reality_mldsa65_verify.as_deref()) {
                    reality["mldsa65Verify"] = json!(pqv);
                }
                json!({
                    "tag": tag,
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": host,
                            "port": port,
                            "users": [u]
                        }]
                    },
                    "streamSettings": build_xray_stream_settings(
                        inbound,
                        sni,
                        Some("reality"),
                        Some(("realitySettings", reality))
                    )
                })
            }
            InboundProtocol::VlessTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let mut u = json!({
                    "id": user.uuid,
                    "encryption": non_empty(p.vless_encryption.as_deref()).unwrap_or("none")
                });
                if transport_kind.is_none() {
                    u["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                let mut tls = json!({
                    "serverName": sni,
                    "allowInsecure": p.allow_insecure
                });
                apply_xray_ech(&mut tls, inbound);
                json!({
                    "tag": tag,
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": host,
                            "port": port,
                            "users": [u]
                        }]
                    },
                    "streamSettings": build_xray_stream_settings(
                        inbound,
                        sni,
                        Some("tls"),
                        Some(("tlsSettings", tls))
                    )
                })
            }
            InboundProtocol::TrojanTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let mut tls = json!({
                    "serverName": sni,
                    "allowInsecure": p.allow_insecure
                });
                apply_xray_ech(&mut tls, inbound);
                json!({
                    "tag": tag,
                    "protocol": "trojan",
                    "settings": {
                        "servers": [{ "address": host, "port": port, "password": user.password }]
                    },
                    "streamSettings": build_xray_stream_settings(
                        inbound,
                        sni,
                        Some("tls"),
                        Some(("tlsSettings", tls))
                    )
                })
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                let mut obj = json!({
                    "tag": tag,
                    "protocol": "shadowsocks",
                    "settings": {
                        "servers": [{ "address": host, "port": port, "method": method, "password": password }]
                    }
                });
                if transport_kind.is_some() {
                    obj["streamSettings"] = build_xray_stream_settings(inbound, host, None, None);
                }
                obj
            }
            InboundProtocol::VmessWs => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let (sec_kind, sec_obj) = if has_optional_tls(inbound) {
                    let mut tls = json!({ "serverName": sni, "allowInsecure": p.allow_insecure });
                    apply_xray_ech(&mut tls, inbound);
                    (Some("tls"), Some(("tlsSettings", tls)))
                } else {
                    (None, None)
                };
                json!({
                    "tag": tag,
                    "protocol": "vmess",
                    "settings": {
                        "vnext": [{
                            "address": host,
                            "port": port,
                            "users": [{ "id": user.uuid, "security": "auto" }]
                        }]
                    },
                    "streamSettings": build_xray_stream_settings(inbound, sni, sec_kind, sec_obj)
                })
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => json!({
                "tag": tag,
                "protocol": "socks",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "users": [{ "user": user.username, "pass": user.password }]
                    }]
                }
            }),
            InboundProtocol::Http => json!({
                "tag": tag,
                "protocol": "http",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "users": [{ "user": user.username, "pass": user.password }]
                    }]
                }
            }),
            _ => continue,
        };
        outbounds.push(ob);
    }
    // Xray 将 outbounds[0] 作为默认出站，因此信息展示节点追加在真实代理之后、direct/block 之前。
    for label in info_labels {
        outbounds.push(json!({
            "tag": label,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "127.0.0.1",
                    "port": 1,
                    "method": "aes-128-gcm",
                    "password": "info"
                }]
            }
        }));
    }
    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));
    let routing = json!({
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            { "type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block" },
            { "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" },
            { "type": "field", "domain": ["geosite:cn"], "outboundTag": "direct" },
            { "type": "field", "ip": ["geoip:cn"], "outboundTag": "direct" }
        ]
    });
    serde_json::to_string_pretty(&json!({ "outbounds": outbounds, "routing": routing }))
        .unwrap_or_else(|_| "{}".into())
        + "\n"
}

/// 生成 Anywhere 客户端 AJSON 订阅（与 Dubhe `dubhe export --target anywhere` 格式完全对齐）。
pub fn render_anywhere_json(title: &str, user: &User, endpoints: &[(&Node, &Inbound)]) -> String {
    render_anywhere_json_with_info(title, user, endpoints, &[])
}

pub fn render_anywhere_json_with_info(
    title: &str,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    info_labels: &[String],
) -> String {
    let mut proxies = Vec::new();

    for (index, (node, inbound)) in endpoints.iter().enumerate() {
        let p = &inbound.params;
        let transport_kind = effective_transport_kind(inbound);
        let mut out = Map::new();
        out.insert("id".into(), json!(format!("n{index}")));
        out.insert("name".into(), json!(proxy_display_name(node, inbound)));
        out.insert("server".into(), json!(node.public_host));
        out.insert("port".into(), json!(inbound.client_port()));

        let is_vless = matches!(
            inbound.protocol,
            InboundProtocol::VlessReality | InboundProtocol::VlessTls
        );

        match inbound.protocol {
            InboundProtocol::VlessReality | InboundProtocol::VlessTls => {
                out.insert("protocol".into(), json!("vless"));
                out.insert("uuid".into(), json!(user.uuid));
                if transport_kind.is_none() {
                    let flow = non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision");
                    out.insert("flow".into(), json!(flow));
                }
                if let Some(enc_str) = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"))
                {
                    out.insert("encryption".into(), json!(enc_str));
                }
            }
            InboundProtocol::TrojanTls => {
                out.insert("protocol".into(), json!("trojan"));
                out.insert("password".into(), json!(user.password));
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                out.insert("protocol".into(), json!("shadowsocks"));
                out.insert("method".into(), json!(method));
                out.insert("password".into(), json!(password));
            }
            InboundProtocol::Hysteria2 => {
                out.insert("protocol".into(), json!("hysteria"));
                out.insert("password".into(), json!(user.password));
                if let Some(up) = p.up_mbps.filter(|v| *v > 0) {
                    out.insert("upMbps".into(), json!(up));
                }
                if let Some(down) = p.down_mbps.filter(|v| *v > 0) {
                    out.insert("downMbps".into(), json!(down));
                }
                if let Some(obfs_pw) = non_empty(p.obfs_password.as_deref()) {
                    let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                    let mut opts = json!({ "type": obfs_kind, "password": obfs_pw });
                    if let Some(min) = p.gecko_min_packet_size {
                        opts["minPacketSize"] = json!(min);
                    }
                    if let Some(max) = p.gecko_max_packet_size {
                        opts["maxPacketSize"] = json!(max);
                    }
                    out.insert("obfs".into(), opts);
                }
            }
            InboundProtocol::AnyTls => {
                out.insert("protocol".into(), json!("anytls"));
                out.insert("password".into(), json!(user.password));
            }
            InboundProtocol::Nw3 => {
                out.insert("protocol".into(), json!("nowhere"));
                out.insert(
                    "key".into(),
                    json!(non_empty(p.nw3_key.as_deref()).unwrap_or("")),
                );
                out.insert("morph".into(), json!(p.nw3_morph.unwrap_or(true)));
                if let Some(grade) = non_empty(p.nw3_grade.as_deref()) {
                    out.insert("grade".into(), json!(grade));
                }
                if let Some(cipher) = non_empty(p.nw3_cipher.as_deref()) {
                    out.insert("cipher".into(), json!(cipher));
                }
            }
            _ => continue,
        }

        // Anywhere AJSON 仅对 VLESS 读取 transport（支持 ws/grpc/httpupgrade/xhttp 非 h3）
        if is_vless {
            match transport_kind.as_deref() {
                None => {}
                Some("ws") => {
                    let mut ws = json!({
                        "type": "ws",
                        "path": non_empty(p.ws_path.as_deref()).unwrap_or("/ws")
                    });
                    if let Some(h) = non_empty(p.ws_host.as_deref()) {
                        ws["host"] = json!(h);
                    }
                    out.insert("transport".into(), ws);
                }
                Some("grpc") => {
                    let svc =
                        grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
                    out.insert(
                        "transport".into(),
                        json!({
                            "type": "grpc",
                            "serviceName": svc,
                            "multiMode": false
                        }),
                    );
                }
                Some("httpupgrade") => {
                    let mut up = json!({
                        "type": "httpupgrade",
                        "path": non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade")
                    });
                    if let Some(h) = non_empty(p.httpupgrade_host.as_deref()) {
                        up["host"] = json!(h);
                    }
                    out.insert("transport".into(), up);
                }
                Some("xhttp") => {
                    if p.xhttp_h3 {
                        continue;
                    }
                    let mut xh = json!({
                        "type": "xhttp",
                        "path": non_empty(p.xhttp_path.as_deref()).unwrap_or("/xhttp"),
                        "mode": non_empty(p.xhttp_mode.as_deref()).unwrap_or("auto")
                    });
                    if let Some(h) = non_empty(p.xhttp_host.as_deref()) {
                        xh["host"] = json!(h);
                    }
                    out.insert("transport".into(), xh);
                }
                Some(_) => continue,
            }
        } else if transport_kind.is_some() {
            continue;
        }

        // nowhere 固定 TLS 1.3，AJSON 中不接受 security 字段
        if inbound.protocol == InboundProtocol::Nw3 {
            proxies.push(Value::Object(out));
            continue;
        }

        match inbound.protocol {
            InboundProtocol::VlessReality => {
                let sni = non_empty(p.reality_server_name.as_deref())
                    .or_else(|| non_empty(p.reality_target.as_deref()))
                    .unwrap_or("aws.amazon.com");
                out.insert(
                    "security".into(),
                    json!({
                        "type": "reality",
                        "sni": sni,
                        "publicKey": p.reality_public_key.as_deref().unwrap_or(""),
                        "shortId": p.reality_short_id.as_deref().unwrap_or(""),
                        "fingerprint": "chrome"
                    }),
                );
            }
            InboundProtocol::VlessTls
            | InboundProtocol::TrojanTls
            | InboundProtocol::Hysteria2
            | InboundProtocol::AnyTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let mut tls = json!({ "type": "tls", "sni": sni });
                if inbound.protocol != InboundProtocol::Hysteria2
                    && let Some(ech) = inbound_ech_b64(inbound)
                {
                    tls["ech"] = json!(ech);
                }
                out.insert("security".into(), tls);
            }
            InboundProtocol::Shadowsocks => {}
            _ => {}
        }

        proxies.push(Value::Object(out));
    }

    // 信息展示节点追加在真实代理之后，确保客户端默认索引 0 指向真实节点而非 127.0.0.1:1。
    for (idx, label) in info_labels.iter().enumerate() {
        proxies.push(json!({
            "id": format!("info{idx}"),
            "name": label,
            "protocol": "shadowsocks",
            "server": "127.0.0.1",
            "port": 1,
            "method": "aes-128-gcm",
            "password": "info"
        }));
    }

    serde_json::to_string_pretty(&json!({
        "anywhere": 1,
        "name": title,
        "proxies": proxies
    }))
    .unwrap_or_else(|_| "{}".to_owned())
        + "\n"
}

pub fn render_wireguard_conf(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_wireguard_conf_with_info(user, endpoints, all_users, &[])
}

pub fn render_wireguard_conf_with_info(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
    info_labels: &[String],
) -> String {
    let wg_endpoints: Vec<(&Node, &Inbound)> = endpoints
        .iter()
        .copied()
        .filter(|(_, inbound)| inbound.protocol == InboundProtocol::Wireguard)
        .collect();
    let Some((node, inbound)) = wg_endpoints.first().copied() else {
        return "# 当前用户未分配 WireGuard 入站节点\n".to_owned();
    };
    let mut out = String::new();
    for label in info_labels {
        out.push_str(&format!("# {label}\n"));
    }
    let p = &inbound.params;
    let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
    let ip = wireguard_client_ip(subnet, user.id, all_users)
        .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
    out.push_str(&format!("# Node: {} ({})\n", node.name, inbound.tag));
    if wg_endpoints.len() > 1 {
        let others: Vec<String> = wg_endpoints[1..]
            .iter()
            .map(|(n, ib)| format!("{} ({})", n.name, ib.tag))
            .collect();
        out.push_str(&format!(
            "# Note: WireGuard .conf supports a single [Interface]; skipped {} additional WG inbound(s): {}\n",
            others.len(),
            others.join(", ")
        ));
    }
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {}\n", user.wg_private_key));
    out.push_str(&format!("Address = {ip}\n"));
    out.push_str("DNS = 1.1.1.1, 8.8.8.8\n");
    out.push_str(&format!("MTU = {}\n", p.wg_mtu.unwrap_or(1420)));
    if let Some(awg) = &p.wg_amnezia {
        out.push_str(&format!("Jc = {}\n", awg.jc));
        out.push_str(&format!("Jmin = {}\n", awg.jmin));
        out.push_str(&format!("Jmax = {}\n", awg.jmax));
        out.push_str(&format!("S1 = {}\n", awg.s1));
        out.push_str(&format!("S2 = {}\n", awg.s2));
        if awg.s3 > 0 {
            out.push_str(&format!("S3 = {}\n", awg.s3));
        }
        if awg.s4 > 0 {
            out.push_str(&format!("S4 = {}\n", awg.s4));
        }
        out.push_str(&format!("H1 = {}\n", awg.h1.as_conf_value()));
        out.push_str(&format!("H2 = {}\n", awg.h2.as_conf_value()));
        out.push_str(&format!("H3 = {}\n", awg.h3.as_conf_value()));
        out.push_str(&format!("H4 = {}\n", awg.h4.as_conf_value()));
        for (k, v) in [
            ("I1", &awg.i1),
            ("I2", &awg.i2),
            ("I3", &awg.i3),
            ("I4", &awg.i4),
            ("I5", &awg.i5),
        ] {
            if let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                out.push_str(&format!("{k} = {s}\n"));
            }
        }
    }
    out.push('\n');
    out.push_str("[Peer]\n");
    out.push_str(&format!(
        "PublicKey = {}\n",
        p.wg_public_key.as_deref().unwrap_or("")
    ));
    out.push_str(&format!(
        "Endpoint = {}:{}\n",
        host_port_bracket(&node.public_host),
        inbound.client_port()
    ));
    out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    out.push_str("PersistentKeepalive = 25\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Store;
    use crate::models::{
        CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundParams, NodeMode,
    };

    #[test]
    fn renders_all_subscription_formats_and_userinfo_header() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "jp-1".into(),
                public_host: "jp.example.com".into(),
                group_name: "JP".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/jp.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "reality".into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "0.0.0.0".into(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "wg0".into(),
                protocol: InboundProtocol::Wireguard,
                listen_ip: "0.0.0.0".into(),
                listen_port: 51820,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
        let user = store
            .create_user(CreateUserRequest {
                username: "bob".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec!["JP".into()],
                quota_bytes: 100 * 1024 * 1024 * 1024,
                expires_at_ms: Some(1_800_000_000_000),
                reset_day: Some(1),
            })
            .unwrap();

        let settings = AppSettings {
            sub_base_url: "https://sub.example.com".into(),
            profile_title: "MyDubhe".into(),
            sync_interval_secs: 10,
            sub_exclude_offline: false,
            sub_route_mode: "rule".into(),
        };
        let nodes = store.list_nodes().unwrap();
        let inbounds = store.list_inbounds(None).unwrap();
        let users = store.list_users().unwrap();

        let preview = build_user_preview(&settings, &user, &nodes, &inbounds, &users);
        assert_eq!(preview.node_count, 2);
        assert_eq!(preview.uris.len(), 1);
        assert!(preview.uris[0].starts_with("vless://"));
        assert!(preview.clash_yaml.contains("type: vless"));
        assert!(preview.clash_yaml.contains("type: wireguard"));
        assert!(preview.clash_yaml.contains("allowed-ips: ['0.0.0.0/0']"));
        assert!(preview.clash_yaml.contains("enhanced-mode: fake-ip"));
        assert!(
            preview
                .clash_yaml
                .contains("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
        );

        let ajson: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
        assert_eq!(ajson["anywhere"], 1);
        assert_eq!(ajson["name"], "MyDubhe");
        assert_eq!(ajson["proxies"][0]["protocol"], "vless");
        assert_eq!(ajson["proxies"][0]["security"]["type"], "reality");

        // sing-box 1.12+ 默认将 WireGuard 放在顶层 endpoints[] 中
        let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
        assert_eq!(sb["endpoints"][0]["type"], "wireguard");
        assert_eq!(sb["endpoints"][0]["peers"][0]["port"], 51820);
        assert!(
            !sb["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["type"] == "wireguard")
        );
        assert_eq!(sb["route"]["rules"][0]["ip_is_private"], true);

        // ?compat=legacy 兼容 sing-box <= 1.10 将 WireGuard 放回 outbounds[]
        let legacy_sb_text = render_subscription_body(
            SubFormat::SingBox,
            RenderOptions {
                legacy_wg: true,
                ..Default::default()
            },
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        );
        let legacy_sb: Value = serde_json::from_str(&legacy_sb_text).unwrap();
        assert!(legacy_sb.get("endpoints").is_none());
        assert!(
            legacy_sb["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["type"] == "wireguard")
        );

        // sub_exclude_offline 开启时过滤掉离线节点
        let strict_settings = AppSettings {
            sub_exclude_offline: true,
            ..settings.clone()
        };
        let strict_preview = build_user_preview(&strict_settings, &user, &nodes, &inbounds, &users);
        assert_eq!(strict_preview.node_count, 0);

        assert!(preview.wg_conf.contains("Address = 10.88.0.2/32"));
        assert!(format_profile_title_header("我的Dubhe").starts_with("base64:"));
        assert_eq!(
            preview.userinfo_header,
            "upload=0; download=0; total=107374182400; expire=1800000000"
        );
        assert_eq!(
            SubFormat::resolve(None, Some("ClashVerge/2.0")),
            SubFormat::Clash
        );
        assert_eq!(
            SubFormat::resolve(None, Some("sing-box 1.12")),
            SubFormat::SingBox
        );
        assert_eq!(
            SubFormat::resolve(Some("anywhere"), None),
            SubFormat::Anywhere
        );
        assert_eq!(
            SubFormat::resolve(None, Some("Anywhere/1.4")),
            SubFormat::Anywhere
        );
        assert_eq!(
            SubFormat::resolve(Some("wg"), Some("ClashVerge/2.0")),
            SubFormat::Wireguard
        );

        // 数字序号 Tag 直接拼接无连字符（如 🇺🇸US + 01 -> 🇺🇸US01）
        let mut num_node = nodes[0].clone();
        num_node.name = "🇺🇸US".into();
        let mut num_ib = inbounds[0].clone();
        num_ib.tag = "01".into();
        assert_eq!(proxy_display_name(&num_node, &num_ib), "🇺🇸US01");
    }

    #[test]
    fn renders_new_protocols_transports_and_anywhere_ajson() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "hk-2".into(),
                public_host: "hk.example.com".into(),
                group_name: "HK".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/hk.json".into(),
                dubhe_api_addr: "127.0.0.1:9091".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();

        // NW3 v3.6 (grade + cipher)
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "nw3-in".into(),
                protocol: InboundProtocol::Nw3,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    nw3_morph: Some(true),
                    nw3_grade: Some("core".into()),
                    nw3_cipher: Some("aes".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        // Snell v5（Clash/Mihomo 兼容最高 v5）+ Snell v6（sing-box 承接）
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "snell-v5".into(),
                protocol: InboundProtocol::Snell,
                listen_ip: "0.0.0.0".into(),
                listen_port: 6159,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    snell_version: Some(5),
                    ..Default::default()
                },
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "snell-in".into(),
                protocol: InboundProtocol::Snell,
                listen_ip: "0.0.0.0".into(),
                listen_port: 6160,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    snell_version: Some(6),
                    snell_mode: Some("default".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        // Naive H3
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "naive-in".into(),
                protocol: InboundProtocol::Naive,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8444,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    sni: Some("naive.example.com".into()),
                    naive_h3: true,
                    ..Default::default()
                },
            })
            .unwrap();

        // Shadowsocks + ShadowTLS v3 detour chain
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "ss-inner".into(),
                protocol: InboundProtocol::Shadowsocks,
                listen_ip: "127.0.0.1".into(),
                listen_port: 8388,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "stls-in".into(),
                protocol: InboundProtocol::ShadowTls,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8445,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    shadowtls_handshake_server: Some("www.apple.com".into()),
                    shadowtls_detour: Some("ss-inner".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        // VLESS + REALITY + XHTTP
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "vless-xhttp".into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8446,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    transport_type: Some("xhttp".into()),
                    xhttp_path: Some("/xh".into()),
                    xhttp_mode: Some("packet-up".into()),
                    vless_encryption: Some("mlkem768x25519plus.native.0rtt.test".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        // Hysteria2 + Gecko
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "hy2-gecko".into(),
                protocol: InboundProtocol::Hysteria2,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8447,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    sni: Some("hy2.example.com".into()),
                    obfs_type: Some("gecko".into()),
                    obfs_password: Some("gecko-secret".into()),
                    gecko_min_packet_size: Some(64),
                    gecko_max_packet_size: Some(1200),
                    ..Default::default()
                },
            })
            .unwrap();

        let user = store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec!["HK".into()],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();

        let settings = AppSettings::default();
        let nodes = store.list_nodes().unwrap();
        let inbounds = store.list_inbounds(None).unwrap();
        let users = store.list_users().unwrap();
        let preview = build_user_preview(&settings, &user, &nodes, &inbounds, &users);

        assert!(preview.uris.iter().any(|u| u.starts_with("nowhere://")));
        assert!(preview.uris.iter().any(|u| u.starts_with("naive+quic://")));
        assert!(
            preview
                .uris
                .iter()
                .any(|u| u.contains("type=xhttp") && u.contains("packet%2Dup"))
        );

        // Clash/Mihomo v1.19.35+: 同时输出 Snell v5 与 Snell v6（含 userkey/mode），以及 XHTTP / VLESS Encryption / Hy2 Gecko / ShadowTLS
        assert!(preview.clash_yaml.contains("type: snell"));
        assert!(preview.clash_yaml.contains("version: 5"));
        assert!(preview.clash_yaml.contains("version: 6"));
        assert!(preview.clash_yaml.contains("userkey: "));
        assert!(preview.clash_yaml.contains("mode: \"default\""));
        assert!(preview.clash_yaml.contains("network: xhttp"));
        assert!(
            preview
                .clash_yaml
                .contains("encryption: \"mlkem768x25519plus.native.0rtt.test\"")
        );
        assert!(preview.clash_yaml.contains("obfs: \"gecko\""));
        assert!(preview.clash_yaml.contains("obfs-min-packet-size: 64"));
        assert!(preview.clash_yaml.contains("plugin: shadow-tls"));
        assert!(preview.clash_yaml.contains("\"rule-set:apple-cn\":"));
        assert!(preview.clash_yaml.contains("\"rule-set:games-cn\":"));
        assert!(preview.clash_yaml.contains("ip-version: ipv4-prefer"));

        // sing-box: default_domain_resolver + Naive + ShadowTLS + Snell v5(wire 4)/v6
        let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
        assert_eq!(sb["route"]["default_domain_resolver"], "dns-local");
        let obs = sb["outbounds"].as_array().unwrap();
        assert!(
            obs.iter()
                .any(|o| o["type"] == "naive" && o["quic"] == true)
        );
        assert!(
            obs.iter()
                .any(|o| o["type"] == "snell" && o["version"] == 6 && o["mode"] == "default")
        );
        assert!(
            obs.iter()
                .any(|o| o["type"] == "snell" && o["version"] == 4)
        );
        assert!(
            obs.iter()
                .any(|o| o["type"] == "shadowtls" && o["version"] == 3)
        );
        assert!(
            obs.iter()
                .any(|o| o["type"] == "shadowsocks" && o["detour"] == "hk-2-stls-in-stls")
        );

        // Xray: VLESS XHTTP + VLESS encryption
        let xr: Value = serde_json::from_str(&preview.xray_json).unwrap();
        let xobs = xr["outbounds"].as_array().unwrap();
        assert!(xobs.iter().any(|o| {
            o["tag"] == "hk-2-vless-xhttp"
                && o["streamSettings"]["network"] == "xhttp"
                && o["settings"]["vnext"][0]["users"][0]["encryption"]
                    == "mlkem768x25519plus.native.0rtt.test"
        }));

        // Anywhere AJSON: NW3 + VLESS XHTTP + Hy2 Gecko
        let ajson: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
        let proxies = ajson["proxies"].as_array().unwrap();
        assert!(proxies.iter().any(|p| {
            p["protocol"] == "nowhere"
                && p["grade"] == "core"
                && p["cipher"] == "aes"
                && p.get("security").is_none()
        }));
        assert!(proxies.iter().any(|p| {
            p["protocol"] == "vless"
                && p["transport"]["type"] == "xhttp"
                && p["encryption"] == "mlkem768x25519plus.native.0rtt.test"
        }));
        assert!(proxies.iter().any(|p| {
            p["protocol"] == "hysteria"
                && p["obfs"]["type"] == "gecko"
                && p["obfs"]["minPacketSize"] == 64
        }));
    }

    #[test]
    fn ech_keygen_compiles_and_renders_for_all_clients() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "us-ech".into(),
                group_name: "US".into(),
                public_host: "us.example.com".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/etc/dubhe/config.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let anytls = store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "anytls-ech".into(),
                protocol: InboundProtocol::AnyTls,
                listen_ip: "::".into(),
                listen_port: 8444,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                    tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                    sni: Some("us.example.com".into()),
                    ech_public_name: Some("cloudflare-ech.com".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        let ech_cfg = anytls.params.ech_config.clone().expect("auto ech_config");
        let ech_priv = anytls
            .params
            .ech_private_key
            .clone()
            .expect("auto ech_private_key");

        let vless_tls = store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "vless-tls-ech".into(),
                protocol: InboundProtocol::VlessTls,
                listen_ip: "::".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                    tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                    sni: Some("us.example.com".into()),
                    ech_config: Some(ech_cfg.clone()),
                    ech_private_key: Some(ech_priv.clone()),
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(
            vless_tls.params.ech_config.as_deref(),
            Some(ech_cfg.as_str())
        );

        let user = store
            .create_user(CreateUserRequest {
                username: "bob".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec!["US".into()],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let nodes = store.list_nodes().unwrap();
        let inbounds = store.list_inbounds(None).unwrap();
        let users = store.list_users().unwrap();

        // Compiler emits security.ech
        let compiled = crate::compiler::compile_node_config(&node, &inbounds, &users, 0).unwrap();
        let comp_inb = compiled.config["inbounds"].as_array().unwrap();
        assert_eq!(comp_inb[0]["security"]["ech"]["config"], ech_cfg);
        assert_eq!(comp_inb[0]["security"]["ech"]["private_key"], ech_priv);

        // Subscriptions across all clients
        let preview = build_user_preview(&AppSettings::default(), &user, &nodes, &inbounds, &users);
        assert!(
            preview
                .uris
                .iter()
                .any(|u| u.starts_with("anytls://") && u.contains("&ech="))
        );
        assert!(preview.clash_yaml.contains("ech-opts:"));
        assert!(preview.clash_yaml.contains(&ech_cfg));

        let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
        let obs = sb["outbounds"].as_array().unwrap();
        assert!(obs.iter().any(|o| {
            o["type"] == "anytls"
                && o["tls"]["ech"]["enabled"] == true
                && o["tls"]["ech"]["config"][0] == "-----BEGIN ECH CONFIGS-----"
                && o["tls"]["ech"]["config"][1] == ech_cfg
        }));

        let xr: Value = serde_json::from_str(&preview.xray_json).unwrap();
        let xobs = xr["outbounds"].as_array().unwrap();
        assert!(xobs.iter().any(|o| {
            o["protocol"] == "vless"
                && o["streamSettings"]["tlsSettings"]["echConfigList"] == ech_cfg
        }));

        let aw: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
        let proxies = aw["proxies"].as_array().unwrap();
        assert!(
            proxies
                .iter()
                .any(|p| { p["protocol"] == "anytls" && p["security"]["ech"] == ech_cfg })
        );
    }

    #[test]
    fn ech_smooth_rotation_and_amnezia_wg_compile_and_export() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "us-1".into(),
                public_host: "us.example.com".into(),
                group_name: "US".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/etc/dubhe/config.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "test_admin_token_123456".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let anytls = store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "anytls-rot".into(),
                protocol: InboundProtocol::AnyTls,
                listen_ip: "::".into(),
                listen_port: 8444,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                    tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                    sni: Some("us.example.com".into()),
                    ech_public_name: Some("cloudflare-ech.com".into()),
                    ech_rotate_days: Some(7),
                    ..Default::default()
                },
            })
            .unwrap();
        let old_cfg = anytls.params.ech_config.clone().unwrap();
        let old_priv = anytls.params.ech_private_key.clone().unwrap();
        let base_ts = anytls.params.ech_rotated_at_ms.unwrap();

        // Not due yet
        assert_eq!(
            store
                .run_ech_auto_rotations(base_ts + 3 * 86_400_000)
                .unwrap(),
            0
        );
        // Due after 7 days -> smooth rotation preserves old key in previous_keys
        assert_eq!(
            store
                .run_ech_auto_rotations(base_ts + 7 * 86_400_000)
                .unwrap(),
            1
        );
        let rotated = store.get_inbound(anytls.id).unwrap().unwrap();
        assert_ne!(rotated.params.ech_config.as_deref(), Some(old_cfg.as_str()));
        assert_eq!(
            rotated.params.ech_previous_config.as_deref(),
            Some(old_cfg.as_str())
        );
        assert_eq!(
            rotated.params.ech_previous_private_key.as_deref(),
            Some(old_priv.as_str())
        );

        let awg = crate::crypto::generate_amnezia_wg_params();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "awg-in".into(),
                protocol: InboundProtocol::Wireguard,
                listen_ip: "0.0.0.0".into(),
                listen_port: 51820,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    wg_amnezia: Some(awg.clone()),
                    ..Default::default()
                },
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "hy2-hop".into(),
                protocol: InboundProtocol::Hysteria2,
                listen_ip: "::".into(),
                listen_port: 8445,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                    tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                    sni: Some("us.example.com".into()),
                    hy2_ports: Some("20000-25000".into()),
                    hy2_hop_interval: Some(30),
                    ..Default::default()
                },
            })
            .unwrap();

        let user = store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec!["US".into()],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let nodes = store.list_nodes().unwrap();
        let inbounds = store.list_inbounds(None).unwrap();
        let users = store.list_users().unwrap();

        let compiled = crate::compiler::compile_node_config(&node, &inbounds, &users, 0).unwrap();
        let comp_inb = compiled.config["inbounds"].as_array().unwrap();
        assert_eq!(
            comp_inb[0]["security"]["ech"]["previous_keys"][0]["config"],
            old_cfg
        );
        assert_eq!(comp_inb[1]["amnezia"]["h1"], awg.h1.as_conf_value());
        assert_eq!(comp_inb[1]["amnezia"]["s1"], awg.s1);
        assert_eq!(comp_inb[1]["amnezia"]["s3"], awg.s3);
        assert_eq!(comp_inb[1]["amnezia"]["s4"], awg.s4);

        let preview = build_user_preview(&AppSettings::default(), &user, &nodes, &inbounds, &users);
        assert!(preview.clash_yaml.contains("amnezia-wg-option:"));
        assert!(preview.clash_yaml.contains("version: 2"));
        assert!(preview.clash_yaml.contains(&awg.h1.as_conf_value()));
        assert!(preview.clash_yaml.contains("ports: \"20000-25000\""));
        assert!(preview.clash_yaml.contains("hop-interval: 30"));
        assert!(
            preview
                .wg_conf
                .contains(&format!("H1 = {}", awg.h1.as_conf_value()))
        );
        assert!(preview.wg_conf.contains(&format!("S4 = {}", awg.s4)));
        assert!(preview.uris.iter().any(|u| u.contains("mport=20000")));

        // sing-box 1.14+ typed DNS servers & Hy2 server_ports，且 AmneziaWG 不应误输出到原生 sing-box
        let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
        assert_eq!(sb["dns"]["servers"][0]["type"], "https");
        assert_eq!(sb["dns"]["servers"][1]["type"], "udp");
        assert!(sb["dns"].get("independent_cache").is_none());
        assert!(sb.get("endpoints").is_none());
        let obs = sb["outbounds"].as_array().unwrap();
        assert!(obs.iter().any(|o| {
            o["type"] == "hysteria2"
                && o["server_ports"] == json!(["20000:25000"])
                && o["hop_interval"] == "30s"
        }));

        // sing-box global 模式仍包含 dns 与 default_domain_resolver
        let endpoints: Vec<(&Node, &Inbound)> = inbounds.iter().map(|ib| (&nodes[0], ib)).collect();
        let sb_global: Value = serde_json::from_str(&render_singbox_json(
            "Dubhe", "global", false, &user, &endpoints, &users,
        ))
        .unwrap();
        assert_eq!(sb_global["route"]["default_domain_resolver"], "dns-local");
        assert_eq!(sb_global["dns"]["final"], "dns-remote");

        // Clash title 中的逗号/# 字符必须净化，防止破坏 rules / DNS 策略语法
        let clash_dirty =
            render_clash_yaml("My,Title#1\nInject", "rule", &user, &endpoints, &users);
        assert!(clash_dirty.contains("MyTitle1Inject-选择"));
        assert!(!clash_dirty.contains("My,Title#1"));

        // 多个 WireGuard 入站时 .conf 仅允许输出一个 [Interface] 区块
        let wg_pair = vec![(&nodes[0], &inbounds[1]), (&nodes[0], &inbounds[1])];
        let wg_conf = render_wireguard_conf(&user, &wg_pair, &users);
        assert_eq!(
            wg_conf
                .lines()
                .filter(|line| line.trim() == "[Interface]")
                .count(),
            1
        );
        assert!(wg_conf.contains("skipped 1 additional WG inbound(s)"));
    }

    #[test]
    fn clash_legacy_compat_filters_modern_nodes_and_strips_optional_fields() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "us-legacy".into(),
                public_host: "us.example.com".into(),
                group_name: "US".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/etc/dubhe/config.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "test_admin_token_123456".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();

        // 1. 应保留但剥离可选现代字段（mldsa65-verify / ip-version）：VLESS+REALITY Vision
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "vless-vision".into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "::".into(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    reality_mldsa65_verify: Some("test-pqv-verify".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        // 2. 应保留但剥离 ech-opts：Hysteria2 Salamander + ECH
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "hy2-sal".into(),
                protocol: InboundProtocol::Hysteria2,
                listen_ip: "::".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/etc/dubhe/cert.pem".into()),
                    tls_key_path: Some("/etc/dubhe/key.pem".into()),
                    sni: Some("us.example.com".into()),
                    ech_public_name: Some("cloudflare-ech.com".into()),
                    obfs_type: Some("salamander".into()),
                    obfs_password: Some("sal-secret".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        // 3. 应保留：Snell v5
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "snell-v5".into(),
                protocol: InboundProtocol::Snell,
                listen_ip: "::".into(),
                listen_port: 6150,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    snell_version: Some(5),
                    ..Default::default()
                },
            })
            .unwrap();
        // 4. 应跳过：Snell v6
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "snell-v6".into(),
                protocol: InboundProtocol::Snell,
                listen_ip: "::".into(),
                listen_port: 6160,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    snell_version: Some(6),
                    snell_mode: Some("mix".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        // 5. 应跳过：VLESS XHTTP
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "vless-xhttp".into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "::".into(),
                listen_port: 8444,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    transport_type: Some("xhttp".into()),
                    xhttp_path: Some("/xhttp".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        // 6. 应跳过：VLESS Encryption
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "vless-pq".into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "::".into(),
                listen_port: 8445,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    vless_encryption: Some("mlkem768x25519plus.native.0rtt.test".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        // 7. 应跳过：Hysteria2 Gecko
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "hy2-gecko".into(),
                protocol: InboundProtocol::Hysteria2,
                listen_ip: "::".into(),
                listen_port: 8446,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/etc/dubhe/cert.pem".into()),
                    tls_key_path: Some("/etc/dubhe/key.pem".into()),
                    sni: Some("us.example.com".into()),
                    obfs_type: Some("gecko".into()),
                    obfs_password: Some("gecko-secret".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        // 8. 应跳过：AmneziaWG
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "wg-awg".into(),
                protocol: InboundProtocol::Wireguard,
                listen_ip: "0.0.0.0".into(),
                listen_port: 51820,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    wg_amnezia: Some(crate::crypto::generate_amnezia_wg_params()),
                    ..Default::default()
                },
            })
            .unwrap();

        let user = store
            .create_user(CreateUserRequest {
                username: "bob".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec!["US".into()],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let nodes = store.list_nodes().unwrap();
        let inbounds = store.list_inbounds(None).unwrap();
        let users = store.list_users().unwrap();
        let settings = AppSettings::default();

        // 默认模式包含全部现代特性
        let modern = render_subscription_body(
            SubFormat::Clash,
            RenderOptions::default(),
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        );
        for expected in [
            "vless-vision",
            "hy2-sal",
            "snell-v5",
            "snell-v6",
            "vless-xhttp",
            "vless-pq",
            "hy2-gecko",
            "wg-awg",
            "mldsa65-verify:",
            "ech-opts:",
            "ip-version: ipv4-prefer",
            "network: xhttp",
            "obfs: \"gecko\"",
            "amnezia-wg-option:",
            "version: 6",
        ] {
            assert!(modern.contains(expected), "modern clash missing {expected}");
        }

        // Legacy 模式仅保留旧版兼容节点并剥离现代可选字段
        let legacy = render_subscription_body(
            SubFormat::Clash,
            RenderOptions {
                legacy_wg: true,
                legacy_clash: true,
            },
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        );
        for kept in [
            "vless-vision",
            "hy2-sal",
            "snell-v5",
            "version: 5",
            "obfs: \"salamander\"",
        ] {
            assert!(legacy.contains(kept), "legacy clash should keep {kept}");
        }
        for dropped in [
            "snell-v6",
            "vless-xhttp",
            "vless-pq",
            "hy2-gecko",
            "wg-awg",
            "mldsa65-verify:",
            "ech-opts:",
            "ip-version: ipv4-prefer",
            "network: xhttp",
            "obfs: \"gecko\"",
            "amnezia-wg-option:",
            "version: 6",
            "encryption:",
        ] {
            assert!(
                !legacy.contains(dropped),
                "legacy clash should drop {dropped}"
            );
        }
    }

    #[test]
    fn per_node_quota_info_nodes_render_in_clash_uri_and_singbox_excluding_urltest() {
        let store = Store::open_in_memory().unwrap();
        let us = store
            .create_node(CreateNodeRequest {
                name: "🇺🇸US·Aiyun".into(),
                public_host: "us.example.com".into(),
                group_name: "US".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 2.0,
                quota_bytes: Some(1_649_267_441_664), // 1.5 TiB
                reset_day: Some(Some(22)),
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/us.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "test_admin_token_123456".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let hk = store
            .create_node(CreateNodeRequest {
                name: "🇭🇰HK·VpsQuan".into(),
                public_host: "hk.example.com".into(),
                group_name: "HK".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 2.0,
                quota_bytes: Some(536_870_912_000), // 500 GiB
                reset_day: Some(Some(20)),
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/hk.json".into(),
                dubhe_api_addr: "127.0.0.1:9091".into(),
                dubhe_api_token: "test_admin_token_123457".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        for nid in [us.id, hk.id] {
            store
                .create_inbound(CreateInboundRequest {
                    node_id: nid,
                    tag: "01".into(),
                    protocol: InboundProtocol::VlessReality,
                    listen_ip: "::".into(),
                    listen_port: 443,
                    public_port: None,
                    enabled: true,
                    params: InboundParams::default(),
                })
                .unwrap();
        }
        let user = store
            .create_user(CreateUserRequest {
                username: "default".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 2_186_138_353_664,
                expires_at_ms: None,
                reset_day: Some(22),
            })
            .unwrap();

        // US 用 100 GiB (200 GiB 双向), HK 用 250 GiB (500 GiB 双向 -> 触发超额熔断!)
        store
            .ingest_user_stats(
                us.id,
                &[crate::models::DubheUserStat {
                    inbound: "01".into(),
                    user: "default".into(),
                    uplink: 0,
                    downlink: 100 * 1024 * 1024 * 1024,
                    since_ms: 1,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();
        store
            .ingest_user_stats(
                hk.id,
                &[crate::models::DubheUserStat {
                    inbound: "01".into(),
                    user: "default".into(),
                    uplink: 0,
                    downlink: 250 * 1024 * 1024 * 1024,
                    since_ms: 1,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();

        let nodes = store.list_nodes().unwrap();
        let inbounds = store.list_inbounds(None).unwrap();
        let users = store.list_users().unwrap();
        let settings = AppSettings {
            profile_title: "愚者云".into(),
            ..Default::default()
        };

        let clash = render_subscription_body(
            SubFormat::Clash,
            RenderOptions::default(),
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        );
        let us_label = "📊US·Aiyun·已用200G/1.5T·22日重置";
        let hk_label = "⛔HK·VpsQuan·已超额500G/500G·20日重置";
        assert!(clash.contains(us_label), "missing US info node:\n{clash}");
        assert!(
            clash.contains(hk_label),
            "missing HK over-quota info node:\n{clash}"
        );
        assert!(clash.contains("🇺🇸US·Aiyun01"));
        assert!(
            !clash.contains("🇭🇰HK·VpsQuan01"),
            "over-quota HK proxy must be excluded"
        );

        // 信息节点只出现在 愚者云-选择 中，绝不进入 愚者云-自动 (url-test) 或 AI 分流组
        let auto_section = clash
            .split("- name: \"愚者云-自动\"")
            .nth(1)
            .unwrap()
            .split("- name: \"AI\"")
            .next()
            .unwrap();
        assert!(!auto_section.contains(us_label));
        assert!(!auto_section.contains(hk_label));

        // Base64/Raw URI 顶部也包含两个信息展示节点
        let raw_uri = render_subscription_body(
            SubFormat::RawUri,
            RenderOptions::default(),
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        );
        let uri_lines: Vec<&str> = raw_uri.lines().collect();
        assert_eq!(uri_lines.len(), 3); // 2 info + 1 active US
        assert!(uri_lines[0].starts_with("ss://") && uri_lines[0].contains("@127.0.0.1:1#"));
        assert!(uri_lines[1].starts_with("ss://") && uri_lines[1].contains("@127.0.0.1:1#"));

        // sing-box: 信息节点仅进 selector，不进 urltest
        let sb: Value = serde_json::from_str(&render_subscription_body(
            SubFormat::SingBox,
            RenderOptions::default(),
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        ))
        .unwrap();
        let obs = sb["outbounds"].as_array().unwrap();
        let sel = obs.iter().find(|o| o["type"] == "selector").unwrap();
        let ut = obs.iter().find(|o| o["type"] == "urltest").unwrap();
        let sel_list = sel["outbounds"].as_array().unwrap();
        let ut_list = ut["outbounds"].as_array().unwrap();
        assert_eq!(sel_list[0], "愚者云-auto");
        assert!(sel_list.iter().any(|v| v == us_label));
        assert!(sel_list.iter().any(|v| v == hk_label));
        assert!(!ut_list.iter().any(|v| v == us_label));
        assert!(!ut_list.iter().any(|v| v == hk_label));

        // Anywhere (AJSON): 真实节点在前，信息节点追加在后（默认索引 0 指向真实节点）
        let aw: Value = serde_json::from_str(&render_subscription_body(
            SubFormat::Anywhere,
            RenderOptions::default(),
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        ))
        .unwrap();
        let aw_proxies = aw["proxies"].as_array().unwrap();
        assert_eq!(aw_proxies[0]["name"], "🇺🇸US·Aiyun01");
        assert_eq!(aw_proxies[1]["name"], us_label);
        assert_eq!(aw_proxies[2]["name"], hk_label);

        // Xray JSON: outbounds[0] 保持真实代理，信息节点追加在真实代理之后、direct 之前
        let xr: Value = serde_json::from_str(&render_subscription_body(
            SubFormat::Xray,
            RenderOptions::default(),
            &settings,
            &user,
            &nodes,
            &inbounds,
            &users,
        ))
        .unwrap();
        let xobs = xr["outbounds"].as_array().unwrap();
        assert_eq!(xobs[0]["tag"], "🇺🇸US·Aiyun01");
        assert!(xobs.iter().any(|o| o["tag"] == us_label));
        assert!(xobs.iter().any(|o| o["tag"] == hk_label));
    }

    #[test]
    fn singbox_empty_endpoints_with_info_falls_back_to_direct() {
        let store = Store::open_in_memory().unwrap();
        let user = store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let info = vec!["⛔HK·已超额500G/500G·20日重置".to_owned()];

        for mode in ["rule", "global"] {
            let sb: Value = serde_json::from_str(&render_singbox_json_with_info(
                "愚者云",
                mode,
                false,
                &info,
                &user,
                &[],
                &[],
            ))
            .unwrap();
            let obs = sb["outbounds"].as_array().unwrap();
            let sel = obs.iter().find(|o| o["type"] == "selector").unwrap();
            let sel_list = sel["outbounds"].as_array().unwrap();
            assert_eq!(sel_list[0], "direct", "mode={mode}");
            assert_eq!(sel_list[1], info[0], "mode={mode}");
            assert_eq!(
                sel_list
                    .iter()
                    .filter(|v| v.as_str() == Some("direct"))
                    .count(),
                1,
                "mode={mode}: direct should not be duplicated"
            );

            let dns_remote = sb["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["tag"] == "dns-remote")
                .unwrap();
            assert_eq!(dns_remote["detour"], "direct", "mode={mode}");

            if let Some(rule_sets) = sb["route"]["rule_set"].as_array() {
                for rs in rule_sets {
                    assert_eq!(
                        rs["download_detour"], "direct",
                        "rule_set {} should fall back to direct",
                        rs["tag"]
                    );
                }
            }
        }
    }

    fn read_quic_varint(buf: &[u8], pos: &mut usize) -> u64 {
        let first = buf[*pos];
        let prefix = first >> 6;
        let len = 1usize << prefix;
        let mut val = (first & 0x3f) as u64;
        for i in 1..len {
            val = (val << 8) | buf[*pos + i] as u64;
        }
        *pos += len;
        val
    }

    #[test]
    fn trusttunnel_deeplink_and_clash_mihomo_and_sudoku_render_correctly() {
        let store = crate::db::Store::open_in_memory().unwrap();
        let node = store
            .create_node(crate::models::CreateNodeRequest {
                name: "jp-tt".into(),
                public_host: "2001:db8::1".into(),
                group_name: "default".into(),
                mode: crate::models::NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/jp.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let user = store
            .create_user(crate::models::CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
        store
            .create_inbound(crate::models::CreateInboundRequest {
                node_id: node.id,
                tag: "tt-h3".into(),
                protocol: InboundProtocol::TrustTunnel,
                listen_ip: "::".into(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: crate::models::InboundParams {
                    tls_cert_path: Some("/tmp/cert.pem".into()),
                    tls_key_path: Some("/tmp/key.pem".into()),
                    sni: Some("tt.example.com".into()),
                    allow_insecure: true,
                    ech_config: Some(ech.config_base64.clone()),
                    ech_private_key: Some(ech.private_key_base64.clone()),
                    tt_h3: true,
                    ..Default::default()
                },
            })
            .unwrap();
        store
            .create_inbound(crate::models::CreateInboundRequest {
                node_id: node.id,
                tag: "sudoku-in".into(),
                protocol: InboundProtocol::Sudoku,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: crate::models::InboundParams {
                    sudoku_client_key: Some("client-override-key".into()),
                    sudoku_aead: Some("aes-128-gcm".into()),
                    sudoku_table_type: Some("up_ascii_down_entropy".into()),
                    sudoku_custom_table: Some("xpxvvpvv".into()),
                    sudoku_padding_min: Some(8),
                    sudoku_padding_max: Some(24),
                    sudoku_pure_downlink: Some(false),
                    sudoku_httpmask_mode: Some("stream".into()),
                    sudoku_httpmask_tls: true,
                    sudoku_httpmask_host: Some("cdn.example.com".into()),
                    sudoku_httpmask_path_root: Some("mask".into()),
                    sudoku_multiplex: Some("auto".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        let inbounds = store.list_inbounds(Some(node.id)).unwrap();
        let preview = build_user_preview(
            &AppSettings::default(),
            &user,
            &[node],
            &inbounds,
            std::slice::from_ref(&user),
        );

        // 1. TrustTunnel tt:// TLV deep link decode verification; Sudoku omitted from URI list
        assert_eq!(preview.uris.len(), 1);
        let raw_b64 = preview.uris[0].strip_prefix("tt://?").unwrap();
        assert!(!raw_b64.contains('='));
        let payload = URL_SAFE_NO_PAD.decode(raw_b64).unwrap();
        let mut pos = 0usize;
        let mut tlvs = std::collections::HashMap::new();
        while pos < payload.len() {
            let tag = read_quic_varint(&payload, &mut pos);
            let len = read_quic_varint(&payload, &mut pos) as usize;
            let val = payload[pos..pos + len].to_vec();
            pos += len;
            tlvs.insert(tag, val);
        }
        assert_eq!(tlvs.get(&0x00).map(Vec::as_slice), Some(&[0x01][..]));
        assert_eq!(std::str::from_utf8(&tlvs[&0x01]).unwrap(), "tt.example.com");
        assert_eq!(
            std::str::from_utf8(&tlvs[&0x02]).unwrap(),
            "[2001:db8::1]:443"
        );
        assert_eq!(std::str::from_utf8(&tlvs[&0x05]).unwrap(), "alice");
        assert_eq!(
            std::str::from_utf8(&tlvs[&0x06]).unwrap(),
            user.password.as_str()
        );
        assert_eq!(tlvs.get(&0x07).map(Vec::as_slice), Some(&[0x01][..]));
        assert_eq!(tlvs.get(&0x09).map(Vec::as_slice), Some(&[0x02][..]));
        assert_eq!(std::str::from_utf8(&tlvs[&0x0C]).unwrap(), "jp-tt-tt-h3");

        // 2. Clash/Mihomo YAML verification
        assert!(preview.clash_yaml.contains("type: trusttunnel"));
        assert!(preview.clash_yaml.contains("sni: \"tt.example.com\""));
        assert!(preview.clash_yaml.contains("health-check: true"));
        assert!(preview.clash_yaml.contains("quic: true"));
        assert!(preview.clash_yaml.contains("alpn: [\"h3\"]"));
        assert!(preview.clash_yaml.contains("ech-opts:"));
        assert!(!preview.clash_yaml.contains(
            "type: trusttunnel\n    server: \"2001:db8::1\"\n    port: 443\n    tls: true"
        ));

        assert!(preview.clash_yaml.contains("type: sudoku"));
        assert!(preview.clash_yaml.contains("key: \"client-override-key\""));
        assert!(preview.clash_yaml.contains("aead-method: \"aes-128-gcm\""));
        assert!(preview.clash_yaml.contains("padding-min: 8"));
        assert!(preview.clash_yaml.contains("padding-max: 24"));
        assert!(
            preview
                .clash_yaml
                .contains("table-type: \"up_ascii_down_entropy\"")
        );
        assert!(preview.clash_yaml.contains("custom-table: \"xpxvvpvv\""));
        assert!(preview.clash_yaml.contains("enable-pure-downlink: false"));
        assert!(preview.clash_yaml.contains("httpmask:"));
        assert!(preview.clash_yaml.contains("mode: \"stream\""));
        assert!(preview.clash_yaml.contains("tls: true"));
        assert!(preview.clash_yaml.contains("host: \"cdn.example.com\""));
        assert!(preview.clash_yaml.contains("path-root: \"mask\""));
        assert!(preview.clash_yaml.contains("multiplex: \"auto\""));

        // 3. sing-box and Anywhere cleanly skip TrustTunnel and Sudoku
        let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
        let sb_obs = sb["outbounds"].as_array().unwrap();
        assert!(
            !sb_obs
                .iter()
                .any(|o| o["type"] == "trusttunnel" || o["type"] == "sudoku")
        );

        let aw: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
        let aw_proxies = aw["proxies"].as_array().unwrap();
        assert!(aw_proxies.is_empty());
    }

    #[test]
    fn trusttunnel_deeplink_encodes_custom_sni_for_domain_host_and_ech_uses_supports_ech() {
        let store = crate::db::Store::open_in_memory().unwrap();
        let node = store
            .create_node(crate::models::CreateNodeRequest {
                name: "dom-tt".into(),
                public_host: "vpn.example.com".into(),
                group_name: "default".into(),
                mode: crate::models::NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/dom.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let user = store
            .create_user(crate::models::CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
        let tt_ib = store
            .create_inbound(crate::models::CreateInboundRequest {
                node_id: node.id,
                tag: "tt-dom".into(),
                protocol: InboundProtocol::TrustTunnel,
                listen_ip: "0.0.0.0".into(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: crate::models::InboundParams {
                    tls_cert_path: Some("/tmp/cert.pem".into()),
                    tls_key_path: Some("/tmp/key.pem".into()),
                    sni: Some("sni.example.com".into()),
                    ech_config: Some(ech.config_base64.clone()),
                    ech_private_key: Some(ech.private_key_base64.clone()),
                    ..Default::default()
                },
            })
            .unwrap();
        let sudoku_ib = store
            .create_inbound(crate::models::CreateInboundRequest {
                node_id: node.id,
                tag: "sudoku-off".into(),
                protocol: InboundProtocol::Sudoku,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: crate::models::InboundParams {
                    ech_config: Some(ech.config_base64),
                    ech_private_key: Some(ech.private_key_base64),
                    sudoku_httpmask_disable: true,
                    sudoku_httpmask_mode: Some("stream".into()),
                    sudoku_httpmask_tls: true,
                    sudoku_httpmask_host: Some("cdn.example.com".into()),
                    sudoku_httpmask_path_root: Some("mask".into()),
                    sudoku_multiplex: Some("auto".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        // 统一真源：supports_ech() 为 false 的协议绝不导出 ECH
        assert!(inbound_ech_b64(&tt_ib).is_some());
        assert!(inbound_ech_b64(&sudoku_ib).is_none());

        // public_host 为域名且与 sni 不同时：0x01=public_host, 0x03=custom_sni
        let uri = encode_trusttunnel_deeplink(&node, &tt_ib, &user);
        let raw_b64 = uri.strip_prefix("tt://?").unwrap();
        let payload = URL_SAFE_NO_PAD.decode(raw_b64).unwrap();
        let mut pos = 0usize;
        let mut tlvs = std::collections::HashMap::new();
        while pos < payload.len() {
            let tag = read_quic_varint(&payload, &mut pos);
            let len = read_quic_varint(&payload, &mut pos) as usize;
            let val = payload[pos..pos + len].to_vec();
            pos += len;
            tlvs.insert(tag, val);
        }
        assert_eq!(
            std::str::from_utf8(&tlvs[&0x01]).unwrap(),
            "vpn.example.com"
        );
        assert_eq!(
            std::str::from_utf8(&tlvs[&0x03]).unwrap(),
            "sni.example.com"
        );

        // Sudoku httpmask.disable: true 仅输出 disable: true，且保留顶层 multiplex
        let preview = build_user_preview(
            &AppSettings::default(),
            &user,
            &[node],
            &[tt_ib, sudoku_ib],
            std::slice::from_ref(&user),
        );
        let sudoku_section = preview.clash_yaml.split("type: sudoku").nth(1).unwrap();
        assert!(
            sudoku_section
                .contains("    httpmask:\n      disable: true\n    multiplex: \"auto\"\n")
        );
        assert!(!sudoku_section.contains("      mode:"));
        assert!(!sudoku_section.contains("      tls:"));
        assert!(!sudoku_section.contains("      host:"));
        assert!(!sudoku_section.contains("      path-root:"));
    }
}
