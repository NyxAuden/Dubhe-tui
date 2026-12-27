//! 将节点、入站与当前活跃用户编译为 `dubhe` v2 严格 JSON 配置，并计算业务哈希与 WireGuard 客户端 IP。
//!
//! 完整覆盖 Dubhe Schema v2 全部 19 种入站协议、正交传输层（WS / gRPC / XHTTP(h1/h2/h3) /
//! HTTPUpgrade / mKCP / HTTP / QUIC）、安全与协议扩展（VLESS Encryption / REALITY ML-DSA-65 /
//! kTLS / PROXY protocol / fallbacks / Hysteria2 Gecko & BBR / TUIC 0-RTT / AnyTLS padding）
//! 以及节点级多出站/路由/DNS/嗅探/限额/后台服务/Geo 配置。

mod common;
mod protocols;
mod transport;

#[cfg(test)]
mod tests;

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::crypto::{generate_deployment_id, sha256_hex};
use crate::models::{Inbound, InboundProtocol, Node, User};

pub use common::validate_optional_tls_pair;
pub use protocols::classic::wireguard_client_ip;
pub use protocols::modern::validate_sudoku_params;

#[cfg(test)]
use protocols::classic::wireguard_ip_at_offset;

/// 编译后的单节点 `dubhe` 配置产物。
#[derive(Clone, Debug)]
pub struct CompiledNodeConfig {
    pub deployment_id: String,
    /// 不含 `deployment_id` 的确定性业务内容 SHA-256，用于判定是否需要触发 `SIGHUP`。
    pub business_hash: String,
    pub config: Value,
    /// 当前被编入该节点的活跃用户名列表。
    pub active_usernames: Vec<String>,
}

/// 归一化入站的有效传输类型（`None` 表示原生 RAW TCP）。
pub fn effective_transport_kind(inbound: &Inbound) -> Option<String> {
    let p = &inbound.params;
    if let Some(raw) = opt_trimmed(&p.transport_type) {
        let lowered = raw.to_ascii_lowercase();
        return match lowered.as_str() {
            "raw" | "tcp" | "none" => None,
            other => Some(other.to_owned()),
        };
    }
    match inbound.protocol {
        InboundProtocol::VmessWs => Some("ws".to_owned()),
        InboundProtocol::VlessTls if opt_str(&p.ws_path).is_some() => Some("ws".to_owned()),
        _ => None,
    }
}

/// 为指定节点的全部启用入站、活跃用户与节点级高级配置生成完整 `dubhe` v2 配置。
pub fn compile_node_config(
    node: &Node,
    inbounds: &[Inbound],
    all_users: &[User],
    now_ms: i64,
) -> Result<CompiledNodeConfig> {
    let enabled_inbounds: Vec<&Inbound> = inbounds
        .iter()
        .filter(|i| i.node_id == node.id && i.enabled)
        .collect();
    if enabled_inbounds.is_empty() {
        bail!("节点 {} 尚未配置任何启用的入站协议", node.name);
    }

    let active_users: Vec<&User> = if node.is_over_quota() {
        Vec::new()
    } else {
        all_users
            .iter()
            .filter(|u| u.is_active(now_ms) && u.can_access_group(&node.group_name))
            .collect()
    };

    let mut compiled_inbounds = Vec::with_capacity(enabled_inbounds.len());
    for inbound in &enabled_inbounds {
        compiled_inbounds.push(compile_inbound(node, inbound, &active_users, all_users)?);
    }

    let extras = &node.extra_config;
    let mut outbounds = extras.outbounds.clone();
    let has_direct = outbounds
        .iter()
        .any(|o| o.get("tag").and_then(Value::as_str) == Some("direct"));
    if !has_direct {
        outbounds.insert(0, json!({ "tag": "direct", "type": "direct" }));
    }

    let route = extras
        .route
        .clone()
        .unwrap_or_else(|| json!({ "default": "direct" }));

    let mut config = json!({
        "version": 2,
        "inbounds": compiled_inbounds,
        "outbounds": outbounds,
        "route": route,
        "api": {
            "listen": node.dubhe_api_addr,
            "token": node.dubhe_api_token
        }
    });

    if let Some(obj) = config.as_object_mut() {
        if let Some(dns) = &extras.dns {
            obj.insert("dns".to_owned(), dns.clone());
        }
        if let Some(sniffing) = &extras.sniffing {
            obj.insert("sniffing".to_owned(), sniffing.clone());
        }
        if let Some(limits) = &extras.limits {
            obj.insert("limits".to_owned(), limits.clone());
        }
        if !extras.services.is_empty() {
            obj.insert("services".to_owned(), Value::Array(extras.services.clone()));
        }
        if let Some(geo) = &extras.geo {
            obj.insert("geo".to_owned(), geo.clone());
        }
    }

    // 在插入 deployment_id 之前计算业务哈希，确保相同业务配置不会重复触发 SIGHUP。
    let canonical = serde_json::to_vec(&config)?;
    let business_hash = sha256_hex(&canonical);

    let deployment_id = generate_deployment_id();
    if let Some(obj) = config.as_object_mut() {
        obj.insert("deployment_id".to_owned(), json!(deployment_id));
    }

    Ok(CompiledNodeConfig {
        deployment_id,
        business_hash,
        config,
        active_usernames: active_users.iter().map(|u| u.username.clone()).collect(),
    })
}

fn compile_inbound(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
    all_users: &[User],
) -> Result<Value> {
    let _ = common::validate_optional_tls_pair(&inbound.tag, &inbound.params)?;
    let mut obj = match inbound.protocol {
        InboundProtocol::VlessReality => {
            protocols::v2ray::compile_vless_reality(node, inbound, active_users)?
        }
        InboundProtocol::VlessTls => {
            protocols::v2ray::compile_vless_tls(node, inbound, active_users)?
        }
        InboundProtocol::TrojanTls => {
            protocols::v2ray::compile_trojan_tls(node, inbound, active_users)?
        }
        InboundProtocol::VmessWs => {
            protocols::v2ray::compile_vmess_ws(node, inbound, active_users)?
        }
        InboundProtocol::Hysteria2 => {
            protocols::quic::compile_hysteria2(node, inbound, active_users)?
        }
        InboundProtocol::Tuic => protocols::quic::compile_tuic(node, inbound, active_users)?,
        InboundProtocol::Shadowsocks => {
            protocols::classic::compile_shadowsocks(node, inbound, active_users)?
        }
        InboundProtocol::Wireguard => {
            protocols::classic::compile_wireguard(node, inbound, active_users, all_users)?
        }
        InboundProtocol::Socks5 => {
            protocols::classic::compile_basic_proxy("socks5", false, node, inbound, active_users)?
        }
        InboundProtocol::Http => {
            protocols::classic::compile_basic_proxy("http", true, node, inbound, active_users)?
        }
        InboundProtocol::Mixed => {
            protocols::classic::compile_basic_proxy("mixed", true, node, inbound, active_users)?
        }
        InboundProtocol::DokodemoDoor => protocols::classic::compile_dokodemo_door(inbound)?,
        InboundProtocol::AnyTls => protocols::modern::compile_anytls(node, inbound, active_users)?,
        InboundProtocol::Nw3 => protocols::modern::compile_nw3(inbound)?,
        InboundProtocol::Snell => protocols::modern::compile_snell(inbound, active_users)?,
        InboundProtocol::Naive => protocols::modern::compile_naive(node, inbound, active_users)?,
        InboundProtocol::ShadowTls => {
            protocols::modern::compile_shadowtls(node, inbound, active_users)?
        }
        InboundProtocol::TrustTunnel => {
            protocols::modern::compile_trusttunnel(node, inbound, active_users)?
        }
        InboundProtocol::Sudoku => protocols::modern::compile_sudoku(inbound)?,
    };

    // PROXY protocol 仅支持标准 TCP 入站（不支持 NW3 与纯 UDP 协议）。
    if !inbound.params.proxy_protocol_trusted.is_empty() && common::supports_proxy_protocol(inbound)
    {
        obj["proxy_protocol"] = json!({
            "trusted_proxies": inbound.params.proxy_protocol_trusted
        });
    }

    Ok(obj)
}

pub(super) fn opt_str(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| !s.is_empty())
}

pub(super) fn opt_trimmed(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn set_opt_str(obj: &mut Value, key: &str, v: &Option<String>) {
    if let Some(s) = opt_str(v) {
        obj[key] = json!(s);
    }
}

pub(super) fn set_opt_trimmed(obj: &mut Value, key: &str, v: &Option<String>) {
    if let Some(s) = opt_trimmed(v) {
        obj[key] = json!(s);
    }
}

pub(super) fn require_str<'a>(v: &'a Option<String>, tag: &str, field: &str) -> Result<&'a str> {
    opt_str(v).ok_or_else(|| anyhow::anyhow!("入站 {tag} 缺少 {field}"))
}

pub(super) fn base_inbound_json(kind: &str, inbound: &Inbound) -> Value {
    json!({
        "type": kind,
        "tag": inbound.tag,
        "listen": common::format_listen(&inbound.listen_ip, inbound.listen_port)
    })
}
