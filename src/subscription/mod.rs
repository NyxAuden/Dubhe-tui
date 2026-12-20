//! 多格式用户订阅渲染引擎：
//! 支持 Base64 URI、Clash/Mihomo YAML、sing-box JSON、Xray JSON、Anywhere AJSON 与 WireGuard `.conf`，
//! 并自动生成标准 `Subscription-Userinfo` 流量/到期响应头与 User-Agent 自动识别。

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use crate::models::{AppSettings, Inbound, Node, User, UserSubscriptionPreview};

mod anywhere;
mod clash;
mod deeplink;
mod singbox;
mod uri;
mod wireguard;
mod xray;

#[cfg(test)]
mod tests;

pub use anywhere::{render_anywhere_json, render_anywhere_json_with_info};
pub use clash::{render_clash_yaml, render_clash_yaml_full, render_clash_yaml_with_compat};
pub use singbox::{render_singbox_json, render_singbox_json_with_info};
pub use uri::{render_uris, render_uris_with_info};
pub use wireguard::{render_wireguard_conf, render_wireguard_conf_with_info};
pub use xray::{render_xray_json, render_xray_json_with_info};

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

pub(super) fn enc(val: &str) -> String {
    utf8_percent_encode(val, NON_ALPHANUMERIC).to_string()
}

pub(super) fn host_port_bracket(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_owned()
    }
}

pub(super) fn proxy_display_name(node: &Node, inbound: &Inbound) -> String {
    if node.name.contains(' ') {
        format!("{} {}", node.name, inbound.tag)
    } else if !inbound.tag.is_empty() && inbound.tag.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}{}", node.name, inbound.tag)
    } else {
        format!("{}-{}", node.name, inbound.tag)
    }
}

pub(super) fn non_empty(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn grpc_service_name(path: &str) -> String {
    let trimmed = path.trim().trim_start_matches('/');
    let svc = trimmed.strip_suffix("/Tun").unwrap_or(trimmed);
    if svc.is_empty() {
        "grpc".to_owned()
    } else {
        svc.to_owned()
    }
}

pub(super) fn ss_client_password(user: &User, inbound: &Inbound) -> (String, String) {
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

pub(super) fn has_optional_tls(inbound: &Inbound) -> bool {
    non_empty(inbound.params.tls_cert_path.as_deref()).is_some()
        && non_empty(inbound.params.tls_key_path.as_deref()).is_some()
}

pub(super) fn inbound_ech_b64(inbound: &Inbound) -> Option<String> {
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

pub(super) fn append_clash_ech(block: &mut String, inbound: &Inbound) {
    if let Some(ech) = inbound_ech_b64(inbound) {
        block.push_str("    ech-opts:\n");
        block.push_str("      enable: true\n");
        block.push_str(&format!("      config: {}\n", clash::yaml_quote(&ech)));
    }
}

pub(super) fn apply_singbox_ech(tls: &mut Value, inbound: &Inbound) {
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

pub(super) fn apply_xray_ech(tls: &mut Value, inbound: &Inbound) {
    if let Some(ech) = inbound_ech_b64(inbound) {
        tls["echConfigList"] = json!(ech);
    }
}

pub(super) fn find_detour_inbound<'a>(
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
