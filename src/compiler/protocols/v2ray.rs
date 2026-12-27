use anyhow::Result;
use serde_json::{Value, json};

use crate::models::{Inbound, InboundParams, Node, User};

use super::super::common::{
    locked_uuid, password_users, tls_security, validate_optional_tls_pair, vless_users,
};
use super::super::transport::compile_v2ray_transport;
use super::super::{base_inbound_json, opt_str, opt_trimmed, require_str, set_opt_str};

fn compile_vless_base(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<(Value, Option<Value>)> {
    let transport = compile_v2ray_transport(inbound)?;
    // Dubhe 仅允许 RAW TCP VLESS 使用 Vision flow。
    let flow = if transport.is_none() {
        opt_str(&inbound.params.vless_flow).or(Some("xtls-rprx-vision"))
    } else {
        None
    };
    let mut out = base_inbound_json("vless", inbound);
    out["users"] = json!(vless_users(node, inbound, active_users, flow));
    Ok((out, transport))
}

fn apply_vless_extensions(out: &mut Value, p: &InboundParams, allow_fallbacks: bool) {
    set_opt_str(out, "decryption", &p.vless_decryption);
    if let Some(xudp) = p.xudp {
        out["xudp"] = json!(xudp);
    }
    if p.allow_insecure_transport && out.get("transport").is_some() {
        out["allow_insecure_transport"] = json!(true);
    }
    if allow_fallbacks && !p.fallbacks.is_empty() {
        out["fallbacks"] = Value::Array(p.fallbacks.clone());
    }
}

pub(crate) fn compile_vless_reality(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let (mut out, transport) = compile_vless_base(node, inbound, active_users)?;
    let target_host = opt_str(&p.reality_target).unwrap_or("aws.amazon.com");
    let target_port = p.reality_target_port.unwrap_or(443);
    let sni = opt_str(&p.reality_server_name).unwrap_or(target_host);
    let priv_key = require_str(&p.reality_private_key, &inbound.tag, "reality_private_key")?;
    let short_id = opt_str(&p.reality_short_id).unwrap_or("01020304");
    let mut security = json!({
        "type": "reality",
        "target": { "host": target_host, "port": target_port },
        "private_key": priv_key,
        "server_names": [sni],
        "short_ids": [short_id],
        "strict_fallback_sni": true
    });
    set_opt_str(&mut security, "mldsa65_seed", &p.reality_mldsa65_seed);
    out["security"] = security;
    if let Some(tr) = transport {
        out["transport"] = tr;
    }
    apply_vless_extensions(&mut out, p, false);
    Ok(out)
}

pub(crate) fn compile_vless_tls(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let (mut out, transport) = compile_vless_base(node, inbound, active_users)?;
    // RAW VLESS+TLS 必须带 TLS 证书。
    if validate_optional_tls_pair(&inbound.tag, p)? || transport.is_none() {
        out["security"] = tls_security(inbound)?;
    }
    if let Some(tr) = transport {
        out["transport"] = tr;
    }
    let allow_fallbacks =
        out.get("transport").is_none() && opt_trimmed(&p.vless_decryption).is_none();
    apply_vless_extensions(&mut out, p, allow_fallbacks);
    Ok(out)
}

pub(crate) fn compile_trojan_tls(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let transport = compile_v2ray_transport(inbound)?;
    let mut out = base_inbound_json("trojan", inbound);
    out["users"] = json!(password_users(node, inbound, active_users));
    if validate_optional_tls_pair(&inbound.tag, p)? || transport.is_none() {
        out["security"] = tls_security(inbound)?;
    }
    if let Some(tr) = transport {
        out["transport"] = tr;
        if p.allow_insecure_transport {
            out["allow_insecure_transport"] = json!(true);
        }
    } else if !p.fallbacks.is_empty() {
        out["fallbacks"] = Value::Array(p.fallbacks.clone());
    }
    Ok(out)
}

pub(crate) fn compile_vmess_ws(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let users: Vec<Value> = if active_users.is_empty() {
        vec![json!({
            "name": "__dubhe_locked__",
            "uuid": locked_uuid(&node.dubhe_api_token, &inbound.tag)
        })]
    } else {
        active_users
            .iter()
            .map(|u| json!({ "name": u.username, "uuid": u.uuid }))
            .collect()
    };
    let mut out = base_inbound_json("vmess", inbound);
    out["users"] = json!(users);
    if let Some(tr) = compile_v2ray_transport(inbound)? {
        out["transport"] = tr;
    }
    if validate_optional_tls_pair(&inbound.tag, p)? {
        out["security"] = tls_security(inbound)?;
    }
    if let Some(xudp) = p.xudp {
        out["xudp"] = json!(xudp);
    }
    if p.packetaddr {
        out["packetaddr"] = json!(true);
    }
    Ok(out)
}
