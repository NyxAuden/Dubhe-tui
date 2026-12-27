//! 将节点、入站与当前活跃用户编译为 `dubhe` v2 严格 JSON 配置，并计算业务哈希与 WireGuard 客户端 IP。
//!
//! 完整覆盖 Dubhe Schema v2 全部 19 种入站协议、正交传输层（WS / gRPC / XHTTP(h1/h2/h3) /
//! HTTPUpgrade / mKCP / HTTP / QUIC）、安全与协议扩展（VLESS Encryption / REALITY ML-DSA-65 /
//! kTLS / PROXY protocol / fallbacks / Hysteria2 Gecko & BBR / TUIC 0-RTT / AnyTLS padding）
//! 以及节点级多出站/路由/DNS/嗅探/限额/后台服务/Geo 配置。

use std::net::Ipv4Addr;

use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::crypto::{generate_deployment_id, sha256_hex};
use crate::models::{Inbound, InboundParams, InboundProtocol, Node, User};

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
    if let Some(raw) = p
        .transport_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let lowered = raw.to_ascii_lowercase();
        return match lowered.as_str() {
            "raw" | "tcp" | "none" => None,
            other => Some(other.to_owned()),
        };
    }
    match inbound.protocol {
        InboundProtocol::VmessWs => Some("ws".to_owned()),
        InboundProtocol::VlessTls if p.ws_path.as_deref().is_some_and(|s| !s.is_empty()) => {
            Some("ws".to_owned())
        }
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
    let listen = format_listen(&inbound.listen_ip, inbound.listen_port);
    let p = &inbound.params;

    let mut obj = match inbound.protocol {
        InboundProtocol::VlessReality => {
            let transport = compile_v2ray_transport(inbound)?;
            // Dubhe 仅允许 RAW TCP VLESS 使用 Vision flow。
            let flow = if transport.is_none() {
                p.vless_flow
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or(Some("xtls-rprx-vision"))
            } else {
                None
            };
            let users = vless_users(node, inbound, active_users, flow);
            let target_host = p
                .reality_target
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("aws.amazon.com");
            let target_port = p.reality_target_port.unwrap_or(443);
            let sni = p
                .reality_server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(target_host);
            let priv_key = p
                .reality_private_key
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 reality_private_key", inbound.tag))?;
            let short_id = p
                .reality_short_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("01020304");
            let mut security = json!({
                "type": "reality",
                "target": { "host": target_host, "port": target_port },
                "private_key": priv_key,
                "server_names": [sni],
                "short_ids": [short_id],
                "strict_fallback_sni": true
            });
            if let Some(seed) = p.reality_mldsa65_seed.as_deref().filter(|s| !s.is_empty()) {
                security["mldsa65_seed"] = json!(seed);
            }
            let mut out = json!({
                "type": "vless",
                "tag": inbound.tag,
                "listen": listen,
                "users": users,
                "security": security
            });
            if let Some(tr) = transport {
                out["transport"] = tr;
            }
            apply_vless_extensions(&mut out, p, false);
            out
        }
        InboundProtocol::VlessTls => {
            let transport = compile_v2ray_transport(inbound)?;
            let flow = if transport.is_none() {
                p.vless_flow
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or(Some("xtls-rprx-vision"))
            } else {
                None
            };
            let users = vless_users(node, inbound, active_users, flow);
            let mut out = json!({
                "type": "vless",
                "tag": inbound.tag,
                "listen": listen,
                "users": users
            });
            if has_tls_paths(p) {
                out["security"] = tls_security(inbound)?;
            } else if transport.is_none() {
                // RAW VLESS+TLS 必须带 TLS 证书。
                out["security"] = tls_security(inbound)?;
            }
            if let Some(tr) = transport {
                out["transport"] = tr;
            }
            let allow_fallbacks = out.get("transport").is_none()
                && p.vless_decryption
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty();
            apply_vless_extensions(&mut out, p, allow_fallbacks);
            out
        }
        InboundProtocol::TrojanTls => {
            let users = password_users(node, inbound, active_users);
            let transport = compile_v2ray_transport(inbound)?;
            let mut out = json!({
                "type": "trojan",
                "tag": inbound.tag,
                "listen": listen,
                "users": users
            });
            if has_tls_paths(p) || transport.is_none() {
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
            out
        }
        InboundProtocol::Hysteria2 => {
            let users = password_users(node, inbound, active_users);
            let mut out = json!({
                "type": "hysteria2",
                "tag": inbound.tag,
                "listen": listen,
                "users": users,
                "security": tls_security(inbound)?
            });
            if let Some(obfs_pw) = p.obfs_password.as_deref().filter(|s| !s.is_empty()) {
                let kind = p
                    .obfs_type
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("salamander");
                let mut obfs = json!({ "type": kind, "password": obfs_pw });
                if kind.eq_ignore_ascii_case("gecko") {
                    if let Some(min) = p.gecko_min_packet_size {
                        obfs["min_packet_size"] = json!(min);
                    }
                    if let Some(max) = p.gecko_max_packet_size {
                        obfs["max_packet_size"] = json!(max);
                    }
                }
                out["obfs"] = obfs;
            }
            // Dubhe 服务端语义为本机 TX/RX（与客户端下载/上传方向相反）：
            // 服务端 up_mbps = 客户端下行上限，服务端 down_mbps = 客户端上行上限。
            if let Some(down) = p.down_mbps.filter(|v| *v > 0) {
                out["up_mbps"] = json!(down);
            }
            if let Some(up) = p.up_mbps.filter(|v| *v > 0) {
                out["down_mbps"] = json!(up);
            }
            if p.ignore_client_bandwidth {
                out["ignore_client_bandwidth"] = json!(true);
            }
            if p.disable_loss_compensation {
                out["disable_loss_compensation"] = json!(true);
            }
            let cc = p
                .congestion_control
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    p.bbr_profile
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(|_| "bbr")
                });
            if let Some(cc) = cc {
                out["congestion_control"] = json!(cc);
            }
            if let Some(profile) = p.bbr_profile.as_deref().filter(|s| !s.is_empty())
                && cc == Some("bbr")
            {
                out["bbr_profile"] = json!(profile);
            }
            if let Some(masq) = &p.masquerade {
                out["masquerade"] = masq.clone();
            }
            out
        }
        InboundProtocol::Tuic => {
            let users: Vec<Value> = if active_users.is_empty() {
                vec![json!({
                    "name": "__dubhe_locked__",
                    "uuid": locked_uuid(&node.dubhe_api_token, &inbound.tag),
                    "password": locked_password(&node.dubhe_api_token, &inbound.tag)
                })]
            } else {
                active_users
                    .iter()
                    .map(|u| json!({ "name": u.username, "uuid": u.uuid, "password": u.password }))
                    .collect()
            };
            let mut out = json!({
                "type": "tuic",
                "tag": inbound.tag,
                "listen": listen,
                "users": users,
                "security": tls_security(inbound)?
            });
            let cc = p
                .congestion_control
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    p.bbr_profile
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(|_| "bbr")
                });
            if let Some(cc) = cc {
                out["congestion_control"] = json!(cc);
            }
            if let Some(profile) = p.bbr_profile.as_deref().filter(|s| !s.is_empty())
                && cc == Some("bbr")
            {
                out["bbr_profile"] = json!(profile);
            }
            if let Some(z) = p.zero_rtt_handshake {
                out["zero_rtt_handshake"] = json!(z);
            }
            if !p.tuic_alpn.is_empty() {
                out["alpn"] = json!(p.tuic_alpn);
            }
            out
        }
        InboundProtocol::Shadowsocks => {
            let method = p
                .ss_method
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("2022-blake3-aes-128-gcm");
            let server_pw = p
                .ss_server_password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 ss_server_password", inbound.tag))?;
            let is_2022 = method.starts_with("2022-");
            let mut out = json!({
                "type": "shadowsocks",
                "tag": inbound.tag,
                "listen": listen,
                "method": method,
                "password": server_pw
            });
            if is_2022 {
                let use_32 = method.contains("256") || method.contains("chacha20");
                let users: Vec<Value> = if active_users.is_empty() {
                    vec![json!({
                        "name": "__dubhe_locked__",
                        "password": locked_ss2022_psk(&node.dubhe_api_token, &inbound.tag, if use_32 { 32 } else { 16 })
                    })]
                } else {
                    active_users
                        .iter()
                        .map(|u| {
                            let pw = if use_32 {
                                &u.ss2022_psk_32
                            } else {
                                &u.ss2022_psk_16
                            };
                            json!({ "name": u.username, "password": pw })
                        })
                        .collect()
                };
                out["users"] = json!(users);
            }
            out
        }
        InboundProtocol::Wireguard => {
            let priv_key = p
                .wg_private_key
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 wg_private_key", inbound.tag))?;
            let subnet = p
                .wg_subnet
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("10.88.0.1/24");
            let peers: Vec<Value> = if active_users.is_empty() {
                vec![json!({
                    "public_key": locked_wg_pubkey(&node.dubhe_api_token, &inbound.tag),
                    "allowed_ips": [wireguard_ip_at_offset(subnet, 254)?],
                    "keepalive": 25
                })]
            } else {
                let mut list = Vec::with_capacity(active_users.len());
                for u in active_users {
                    let ip = wireguard_client_ip(subnet, u.id, all_users)?;
                    list.push(json!({
                        "public_key": u.wg_public_key,
                        "allowed_ips": [ip],
                        "keepalive": 25
                    }));
                }
                list
            };
            let mut out = json!({
                "type": "wireguard",
                "tag": inbound.tag,
                "listen": listen,
                "private_key": priv_key,
                "address": [subnet],
                "peers": peers,
                "mtu": p.wg_mtu.unwrap_or(1420)
            });
            if let Some(awg) = &p.wg_amnezia {
                let mut obj = json!({
                    "jc": awg.jc,
                    "jmin": awg.jmin,
                    "jmax": awg.jmax,
                    "s1": awg.s1,
                    "s2": awg.s2,
                    "h1": awg.h1,
                    "h2": awg.h2,
                    "h3": awg.h3,
                    "h4": awg.h4
                });
                if awg.s3 > 0 {
                    obj["s3"] = json!(awg.s3);
                }
                if awg.s4 > 0 {
                    obj["s4"] = json!(awg.s4);
                }
                for (k, v) in [
                    ("i1", &awg.i1),
                    ("i2", &awg.i2),
                    ("i3", &awg.i3),
                    ("i4", &awg.i4),
                    ("i5", &awg.i5),
                ] {
                    if let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        obj[k] = json!(s);
                    }
                }
                out["amnezia"] = obj;
            }
            out
        }
        InboundProtocol::AnyTls => {
            let users = password_users(node, inbound, active_users);
            let mut out = json!({
                "type": "anytls",
                "tag": inbound.tag,
                "listen": listen,
                "users": users,
                "security": tls_security(inbound)?
            });
            if let Some(scheme) = p.anytls_padding_scheme.as_deref().filter(|s| !s.is_empty()) {
                out["padding_scheme"] = json!(scheme);
            }
            if let Some(idle_ms) = p.anytls_idle_session_timeout_ms {
                out["idle_session_timeout_ms"] = json!(idle_ms);
            }
            if !p.fallbacks.is_empty() {
                out["fallbacks"] = Value::Array(p.fallbacks.clone());
            }
            out
        }
        InboundProtocol::VmessWs => {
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
            let transport = compile_v2ray_transport(inbound)?;
            let mut out = json!({
                "type": "vmess",
                "tag": inbound.tag,
                "listen": listen,
                "users": users
            });
            if let Some(tr) = transport {
                out["transport"] = tr;
            }
            if has_tls_paths(p) {
                out["security"] = tls_security(inbound)?;
            }
            if let Some(xudp) = p.xudp {
                out["xudp"] = json!(xudp);
            }
            if p.packetaddr {
                out["packetaddr"] = json!(true);
            }
            out
        }
        InboundProtocol::Socks5 => {
            let users = password_users(node, inbound, active_users);
            let mut out = json!({
                "type": "socks5",
                "tag": inbound.tag,
                "listen": listen,
                "users": users
            });
            if p.allow_insecure {
                out["allow_insecure"] = json!(true);
            }
            out
        }
        InboundProtocol::Http => {
            let users = password_users(node, inbound, active_users);
            let mut out = json!({
                "type": "http",
                "tag": inbound.tag,
                "listen": listen,
                "users": users
            });
            if p.allow_insecure {
                out["allow_insecure"] = json!(true);
            }
            if has_tls_paths(p) {
                out["security"] = tls_security(inbound)?;
            }
            out
        }
        InboundProtocol::Mixed => {
            let users = password_users(node, inbound, active_users);
            let mut out = json!({
                "type": "mixed",
                "tag": inbound.tag,
                "listen": listen,
                "users": users
            });
            if p.allow_insecure {
                out["allow_insecure"] = json!(true);
            }
            if has_tls_paths(p) {
                out["security"] = tls_security(inbound)?;
            }
            out
        }
        InboundProtocol::Nw3 => {
            let key = p
                .nw3_key
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 nw3_key", inbound.tag))?;
            let morph = p.nw3_morph.unwrap_or(true);
            let out_mode = p
                .nw3_out
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("direct");
            let mut out = json!({
                "type": "nw3",
                "tag": inbound.tag,
                "listen": listen,
                "key": key,
                "morph": morph,
                "out": out_mode
            });
            if let Some(grade) = p.nw3_grade.as_deref().filter(|s| !s.is_empty()) {
                out["grade"] = json!(grade);
            }
            if let Some(cipher) = p.nw3_cipher.as_deref().filter(|s| !s.is_empty()) {
                out["cipher"] = json!(cipher);
            }
            if let Some(dial) = p.nw3_dial.as_deref().filter(|s| !s.is_empty()) {
                out["dial"] = json!(dial);
            }
            if let Some(rate) = p.nw3_rate {
                out["rate"] = json!(rate);
            }
            if let Some(etar) = p.nw3_etar {
                out["etar"] = json!(etar);
            }
            if has_tls_paths(p) {
                out["security"] = tls_security(inbound)?;
            }
            out
        }
        InboundProtocol::Snell => {
            let version = p.snell_version.unwrap_or(6);
            let psk = p
                .snell_psk
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 snell_psk", inbound.tag))?;
            let mut out = json!({
                "type": "snell",
                "tag": inbound.tag,
                "listen": listen,
                "version": version,
                "psk": psk
            });
            if version == 6 {
                if let Some(mode) = p.snell_mode.as_deref().filter(|s| !s.is_empty()) {
                    out["mode"] = json!(mode);
                }
                if !active_users.is_empty() {
                    let users: Vec<Value> = active_users
                        .iter()
                        .map(|u| json!({ "name": u.username, "userkey": u.password }))
                        .collect();
                    out["users"] = json!(users);
                }
            } else if let Some(obfs_mode) = p.snell_obfs_mode.as_deref().filter(|s| !s.is_empty()) {
                out["obfs_mode"] = json!(obfs_mode);
            }
            out
        }
        InboundProtocol::Naive => {
            let users = password_users(node, inbound, active_users);
            let mut out = json!({
                "type": "naive",
                "tag": inbound.tag,
                "listen": listen,
                "users": users,
                "security": tls_security(inbound)?
            });
            if p.naive_h3 {
                out["h3"] = json!(true);
            }
            if p.naive_h1_padding {
                out["h1_padding"] = json!(true);
            }
            out
        }
        InboundProtocol::ShadowTls => {
            let users = password_users(node, inbound, active_users);
            let server = p
                .shadowtls_handshake_server
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("aws.amazon.com");
            let server_port = p.shadowtls_handshake_port.unwrap_or(443);
            let detour = p
                .shadowtls_detour
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "ShadowTLS 入站 {} 必须配置 shadowtls_detour（内层代理 tag）",
                        inbound.tag
                    )
                })?;
            let mut out = json!({
                "type": "shadowtls",
                "tag": inbound.tag,
                "listen": listen,
                "version": 3,
                "users": users,
                "handshake": {
                    "server": server,
                    "server_port": server_port
                },
                "strict_mode": p.shadowtls_strict_mode,
                "detour": detour
            });
            if let Some(wildcard) = p
                .shadowtls_wildcard_sni
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                out["wildcard_sni"] = json!(wildcard);
            }
            out
        }
        InboundProtocol::DokodemoDoor => {
            let address = p
                .dokodemo_address
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 dokodemo_address", inbound.tag))?;
            let port = p
                .dokodemo_port
                .filter(|port| *port > 0)
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少有效 dokodemo_port", inbound.tag))?;
            let network = p
                .dokodemo_network
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("tcp,udp");
            let mut out = json!({
                "type": "dokodemo-door",
                "tag": inbound.tag,
                "listen": listen,
                "address": address,
                "port": port,
                "network": network
            });
            if let Some(sniff) = &p.dokodemo_sniffing {
                out["sniffing"] = sniff.clone();
            }
            out
        }
        InboundProtocol::TrustTunnel => {
            if p.tt_udp_idle_timeout_secs == Some(0) {
                bail!(
                    "TrustTunnel 入站 {} 的 tt_udp_idle_timeout_secs 不得为 0",
                    inbound.tag
                );
            }
            for u in active_users {
                if u.username.contains(':') {
                    bail!(
                        "TrustTunnel 入站 {} 的用户名 {:?} 不得包含 ':'",
                        inbound.tag,
                        u.username
                    );
                }
            }
            let users = password_users(node, inbound, active_users);
            let mut out = json!({
                "type": "trusttunnel",
                "tag": inbound.tag,
                "listen": listen,
                "users": users,
                "security": tls_security(inbound)?
            });
            if p.tt_h3 {
                out["h3"] = json!(true);
            }
            if let Some(secs) = p.tt_udp_idle_timeout_secs.filter(|s| *s > 0) {
                out["udp_idle_timeout_secs"] = json!(secs);
            }
            out
        }
        InboundProtocol::Sudoku => {
            validate_sudoku_params(&inbound.tag, p)?;
            let key = p
                .sudoku_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 sudoku_key", inbound.tag))?;
            let mut out = json!({
                "type": "sudoku",
                "tag": inbound.tag,
                "listen": listen,
                "key": key
            });
            if let Some(aead) = p
                .sudoku_aead
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out["aead_method"] = json!(aead);
            }
            if let Some(table_type) = p
                .sudoku_table_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out["table_type"] = json!(table_type);
            }
            if let Some(custom_table) = p
                .sudoku_custom_table
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out["custom_table"] = json!(custom_table);
            }
            if let Some(min) = p.sudoku_padding_min {
                out["padding_min"] = json!(min);
            }
            if let Some(max) = p.sudoku_padding_max {
                out["padding_max"] = json!(max);
            }
            if let Some(pure) = p.sudoku_pure_downlink {
                out["enable_pure_downlink"] = json!(pure);
            }
            let mut hm = serde_json::Map::new();
            if p.sudoku_httpmask_disable {
                hm.insert("disable".to_owned(), json!(true));
            } else {
                if let Some(mode) = p
                    .sudoku_httpmask_mode
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    hm.insert("mode".to_owned(), json!(mode));
                }
                if let Some(path_root) = p
                    .sudoku_httpmask_path_root
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    hm.insert("path_root".to_owned(), json!(path_root));
                }
            }
            if !hm.is_empty() {
                out["httpmask"] = Value::Object(hm);
            }
            if !p.fallbacks.is_empty() {
                out["fallbacks"] = Value::Array(p.fallbacks.clone());
            }
            if has_tls_paths(p) {
                out["security"] = tls_security(inbound)?;
            }
            out
        }
    };

    // PROXY protocol 仅支持标准 TCP 入站（不支持 NW3 与纯 UDP 协议）。
    if !p.proxy_protocol_trusted.is_empty() && supports_proxy_protocol(inbound) {
        obj["proxy_protocol"] = json!({
            "trusted_proxies": p.proxy_protocol_trusted
        });
    }

    Ok(obj)
}

/// 校验 Sudoku 入站参数（对齐 Dubhe `crates/dubhe-config/src/sudoku.rs`）。
pub fn validate_sudoku_params(tag: &str, p: &InboundParams) -> Result<()> {
    if let Some(aead) = p
        .sudoku_aead
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !matches!(aead, "chacha20-poly1305" | "aes-128-gcm" | "none")
    {
        bail!(
            "Sudoku 入站 {tag} 的 sudoku_aead 必须是 chacha20-poly1305、aes-128-gcm 或 none，当前为 {aead:?}"
        );
    }

    if let Some(table_type) = p
        .sudoku_table_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw = table_type.to_ascii_lowercase();
        let valid_direct = matches!(
            raw.as_str(),
            "prefer_entropy" | "entropy" | "prefer_ascii" | "ascii"
        );
        let valid_asym = raw
            .strip_prefix("up_")
            .and_then(|rest| rest.split_once("_down_"))
            .is_some_and(|(up, down)| {
                let valid_tok = |t: &str| {
                    matches!(
                        t.trim(),
                        "ascii" | "prefer_ascii" | "entropy" | "prefer_entropy"
                    )
                };
                valid_tok(up) && valid_tok(down)
            });
        if !valid_direct && !valid_asym {
            bail!("Sudoku 入站 {tag} 的 sudoku_table_type 无效: {table_type:?}");
        }
    }

    let (eff_min, eff_max) = p.effective_sudoku_padding();
    if eff_min > 100 || eff_max > 100 || eff_min > eff_max {
        bail!(
            "Sudoku 入站 {tag} 的 padding_min/padding_max 必须满足 0 <= min <= max <= 100（当前生效 {eff_min}..={eff_max}）"
        );
    }

    if let Some(pattern) = p
        .sudoku_custom_table
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let cleaned: String = pattern
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if !cleaned.is_empty() {
            if cleaned.len() != 8 {
                bail!("Sudoku 入站 {tag} 的 sudoku_custom_table 必须是恰好 8 个字符");
            }
            let (mut x, mut pc, mut v) = (0usize, 0usize, 0usize);
            for ch in cleaned.chars() {
                match ch {
                    'x' => x += 1,
                    'p' => pc += 1,
                    'v' => v += 1,
                    _ => bail!(
                        "Sudoku 入站 {tag} 的 sudoku_custom_table 包含非法字符 {ch:?}（仅允许 x/p/v）"
                    ),
                }
            }
            if x != 2 || pc != 2 || v != 4 {
                bail!(
                    "Sudoku 入站 {tag} 的 sudoku_custom_table 必须恰好包含 2 个 x、2 个 p 和 4 个 v"
                );
            }
        }
    }

    if let Some(mode) = p
        .sudoku_httpmask_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let low = mode.to_ascii_lowercase();
        if !matches!(low.as_str(), "legacy" | "stream" | "poll" | "auto" | "ws") {
            bail!("Sudoku 入站 {tag} 的 sudoku_httpmask_mode 无效: {mode:?}");
        }
    }

    if let Some(root) = p
        .sudoku_httpmask_path_root
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let trimmed = root.trim_matches('/');
        if !trimmed.is_empty()
            && (trimmed.contains('/')
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        {
            bail!(
                "Sudoku 入站 {tag} 的 sudoku_httpmask_path_root 必须是仅含 [A-Za-z0-9_-] 的单段路径: {root:?}"
            );
        }
    }

    if let Some(mux) = p
        .sudoku_multiplex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let low = mux.to_ascii_lowercase();
        if !matches!(low.as_str(), "off" | "auto" | "on") {
            bail!("Sudoku 入站 {tag} 的 sudoku_multiplex 必须是 off、auto 或 on: {mux:?}");
        }
    }

    Ok(())
}

fn supports_proxy_protocol(inbound: &Inbound) -> bool {
    if !inbound.protocol.spec().supports_proxy_protocol {
        return false;
    }
    if matches!(
        effective_transport_kind(inbound).as_deref(),
        Some("kcp" | "quic")
    ) {
        return false;
    }
    if effective_transport_kind(inbound).as_deref() == Some("xhttp")
        && inbound.params.xhttp_h3
        && inbound.protocol != InboundProtocol::VlessReality
    {
        return false;
    }
    true
}

fn has_tls_paths(p: &InboundParams) -> bool {
    p.tls_cert_path.as_deref().is_some_and(|s| !s.is_empty())
        && p.tls_key_path.as_deref().is_some_and(|s| !s.is_empty())
}

fn vless_users(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
    flow: Option<&str>,
) -> Vec<Value> {
    if active_users.is_empty() {
        let mut entry = json!({
            "name": "__dubhe_locked__",
            "uuid": locked_uuid(&node.dubhe_api_token, &inbound.tag)
        });
        if let Some(flow) = flow {
            entry["flow"] = json!(flow);
        }
        vec![entry]
    } else {
        active_users
            .iter()
            .map(|u| {
                let mut entry = json!({ "name": u.username, "uuid": u.uuid });
                if let Some(flow) = flow {
                    entry["flow"] = json!(flow);
                }
                entry
            })
            .collect()
    }
}

fn apply_vless_extensions(out: &mut Value, p: &InboundParams, allow_fallbacks: bool) {
    if let Some(dec) = p.vless_decryption.as_deref().filter(|s| !s.is_empty()) {
        out["decryption"] = json!(dec);
    }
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

fn parse_xhttp_padding_range(raw: &str) -> Result<(usize, usize)> {
    let trimmed = raw.trim();
    if let Ok(n) = trimmed.parse::<usize>() {
        if n > 16_384 {
            bail!("xhttp_x_padding_bytes 超出 Dubhe 上限 16384: {trimmed}");
        }
        return Ok((n, n));
    }
    let Some((left, right)) = trimmed.split_once('-') else {
        bail!("xhttp_x_padding_bytes 格式应为整数或 \"from-to\"（如 100-1000），收到: {trimmed}");
    };
    let a = left.trim().parse::<usize>().map_err(|_| {
        anyhow::anyhow!(
            "xhttp_x_padding_bytes 格式应为整数或 \"from-to\"（如 100-1000），收到: {trimmed}"
        )
    })?;
    let b = right.trim().parse::<usize>().map_err(|_| {
        anyhow::anyhow!(
            "xhttp_x_padding_bytes 格式应为整数或 \"from-to\"（如 100-1000），收到: {trimmed}"
        )
    })?;
    let (from, to) = (a.min(b), a.max(b));
    if to > 16_384 {
        bail!("xhttp_x_padding_bytes 超出 Dubhe 上限 16384: {trimmed}");
    }
    Ok((from, to))
}

fn compile_v2ray_transport(inbound: &Inbound) -> Result<Option<Value>> {
    let p = &inbound.params;
    let Some(kind) = effective_transport_kind(inbound) else {
        return Ok(None);
    };
    let transport = match kind.as_str() {
        "ws" => {
            let path = p
                .ws_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("/ws");
            let mut obj = json!({ "type": "ws", "path": path });
            if let Some(host) = p.ws_host.as_deref().filter(|s| !s.is_empty()) {
                obj["host"] = json!(host);
            }
            obj
        }
        "grpc" => {
            let path = p
                .grpc_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| p.ws_path.as_deref().filter(|s| !s.is_empty()))
                .unwrap_or("/grpc/Tun");
            let mut obj = json!({ "type": "grpc", "path": path });
            if let Some(multi) = p.grpc_multi_path.as_deref().filter(|s| !s.is_empty()) {
                obj["multi_path"] = json!(multi);
            }
            obj
        }
        "xhttp" => {
            let path = p
                .xhttp_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| p.ws_path.as_deref().filter(|s| !s.is_empty()))
                .unwrap_or("/xhttp");
            let mut obj = json!({ "type": "xhttp", "path": path });
            if let Some(host) = p
                .xhttp_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| p.ws_host.as_deref().filter(|s| !s.is_empty()))
            {
                obj["host"] = json!(host);
            }
            if let Some(mode) = p.xhttp_mode.as_deref().filter(|s| !s.is_empty()) {
                obj["mode"] = json!(mode);
            }
            if p.xhttp_h3 && inbound.protocol != InboundProtocol::VlessReality {
                obj["h3"] = json!(true);
            }
            if let Some(raw_pad) = p
                .xhttp_x_padding_bytes
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // Dubhe 顶层 x_padding 严格接受 {"from": usize, "to": usize}（deny_unknown_fields）。
                let (from, to) = parse_xhttp_padding_range(raw_pad)?;
                obj["x_padding"] = json!({ "from": from, "to": to });
            }
            if p.xhttp_no_sse_header {
                obj["no_sse_header"] = json!(true);
            }
            if let Some(n) = p.xhttp_sc_max_each_post_bytes.filter(|v| *v > 0) {
                obj["sc_max_each_post_bytes"] = json!(n);
            }
            if let Some(n) = p.xhttp_sc_max_buffered_posts.filter(|v| *v > 0) {
                obj["sc_max_buffered_posts"] = json!(n);
            }
            if let Some(secs) = p
                .xhttp_sc_stream_up_server_secs
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                obj["sc_stream_up_server_secs"] = json!(secs);
            }
            obj
        }
        "httpupgrade" => {
            let path = p
                .httpupgrade_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| p.ws_path.as_deref().filter(|s| !s.is_empty()))
                .unwrap_or("/upgrade");
            let mut obj = json!({ "type": "httpupgrade", "path": path });
            if let Some(host) = p
                .httpupgrade_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| p.ws_host.as_deref().filter(|s| !s.is_empty()))
            {
                obj["host"] = json!(host);
            }
            obj
        }
        "kcp" => {
            let mut obj = json!({ "type": "kcp" });
            if let Some(mtu) = p.kcp_mtu {
                obj["mtu"] = json!(mtu);
            }
            if let Some(tti) = p.kcp_tti {
                obj["tti"] = json!(tti);
            }
            if let Some(seed) = p.kcp_seed.as_deref().filter(|s| !s.is_empty()) {
                obj["seed"] = json!(seed);
            }
            if let Some(header) = p.kcp_header.as_deref().filter(|s| !s.is_empty()) {
                let lowered = header.to_ascii_lowercase();
                let kind = match lowered.as_str() {
                    "wechat-video" => "wechat",
                    other => other,
                };
                obj["header"] = json!({ "type": kind });
            }
            obj
        }
        "http" => {
            let path = p
                .http_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| p.ws_path.as_deref().filter(|s| !s.is_empty()))
                .unwrap_or("/");
            let mut obj = json!({ "type": "http", "path": path });
            if !p.http_hosts.is_empty() {
                obj["host"] = json!(p.http_hosts);
            } else if let Some(host) = p.ws_host.as_deref().filter(|s| !s.is_empty()) {
                obj["host"] = json!([host]);
            }
            obj
        }
        "quic" => json!({ "type": "quic" }),
        other => bail!("入站 {} 使用了不支持的传输类型: {other}", inbound.tag),
    };
    Ok(Some(transport))
}

fn tls_security(inbound: &Inbound) -> Result<Value> {
    let cert = inbound
        .params
        .tls_cert_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("入站 {} 需要 tls_cert_path", inbound.tag))?;
    let key = inbound
        .params
        .tls_key_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("入站 {} 需要 tls_key_path", inbound.tag))?;
    let mut obj = json!({
        "type": "tls",
        "certificate": cert,
        "private_key": key
    });
    let raw_vless = inbound.protocol == InboundProtocol::VlessTls
        && inbound
            .params
            .transport_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("raw"))
            .is_none();
    if inbound.protocol.supports_ktls() && !raw_vless {
        if inbound.params.tls_kernel_tx {
            obj["kernel_tx"] = json!(true);
        }
        if inbound.params.tls_kernel_rx {
            obj["kernel_rx"] = json!(true);
        }
    }
    if inbound.protocol != InboundProtocol::Nw3
        && let (Some(ech_cfg), Some(ech_priv)) = (
            inbound
                .params
                .ech_config
                .as_deref()
                .and_then(crate::crypto::normalize_ech_config_base64),
            inbound
                .params
                .ech_private_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
    {
        let mut ech_obj = json!({
            "config": ech_cfg,
            "private_key": ech_priv
        });
        if let (Some(prev_cfg), Some(prev_priv)) = (
            inbound
                .params
                .ech_previous_config
                .as_deref()
                .and_then(crate::crypto::normalize_ech_config_base64),
            inbound
                .params
                .ech_previous_private_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            ech_obj["previous_keys"] = json!([{
                "config": prev_cfg,
                "private_key": prev_priv
            }]);
        }
        obj["ech"] = ech_obj;
    }
    Ok(obj)
}

fn password_users(node: &Node, inbound: &Inbound, active_users: &[&User]) -> Vec<Value> {
    if active_users.is_empty() {
        vec![json!({
            "name": "__dubhe_locked__",
            "password": locked_password(&node.dubhe_api_token, &inbound.tag)
        })]
    } else {
        active_users
            .iter()
            .map(|u| json!({ "name": u.username, "password": u.password }))
            .collect()
    }
}

fn format_listen(ip: &str, port: u16) -> String {
    let trimmed = ip.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn parse_wireguard_subnet(subnet: &str) -> Result<(u32, u32, u32, u32)> {
    let mut parts = subnet.split('/');
    let ip_part = parts.next().unwrap_or("10.88.0.1").trim();
    let prefix: u32 = parts
        .next()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(24);
    if !(8..=30).contains(&prefix) {
        bail!("WireGuard 子网前缀长度必须在 /8..=/30 之间: {subnet}");
    }
    let server_ip: Ipv4Addr = ip_part
        .parse()
        .map_err(|_| anyhow::anyhow!("WireGuard 子网不是有效 IPv4 CIDR: {subnet}"))?;
    let host_bits = 32 - prefix;
    let total_addrs = 1u32 << host_bits;
    let mask = !0u32 << host_bits;
    let network = u32::from(server_ip) & mask;
    let server_host = u32::from(server_ip) & !mask;
    // 可用主机范围：1 ..= (total_addrs - 2)，排除网络地址 0、广播地址 total_addrs-1 与 server_host。
    let max_host = total_addrs.saturating_sub(2);
    Ok((network, server_host, max_host, prefix))
}

fn wireguard_ip_at_offset(subnet: &str, offset: u32) -> Result<String> {
    let (network, server_host, max_host, _prefix) = parse_wireguard_subnet(subnet)?;
    let mut candidate = offset.clamp(1, max_host);
    if candidate == server_host {
        candidate = if candidate > 1 {
            candidate - 1
        } else {
            candidate + 1
        };
    }
    if candidate == 0 || candidate > max_host || candidate == server_host {
        bail!("WireGuard 子网没有可用占位地址: {subnet}");
    }
    Ok(format!("{}/32", Ipv4Addr::from(network | candidate)))
}

/// 确定性为 WireGuard 用户分配 `/32` 隧道内网 IP：
/// 基于稳定的 `user_id` 映射（而非列表下标），删除其他用户不会导致存量用户 IP 漂移；
/// 同时严格遵循子网 CIDR 前缀并自动跳过服务端宿主 IP。
pub fn wireguard_client_ip(subnet: &str, user_id: i64, _all_users: &[User]) -> Result<String> {
    if user_id <= 0 {
        bail!("无效 WireGuard 用户 ID: {user_id}");
    }
    let (network, server_host, max_host, prefix) = parse_wireguard_subnet(subnet)?;
    let mut candidate = u32::try_from(user_id).unwrap_or(u32::MAX);
    // 若 server_host 为常见 .1，user_id=1 直接落在 .2（与既有惯例保持一致）。
    if candidate >= server_host {
        candidate = candidate.saturating_add(1);
    }
    if candidate == 0 || candidate > max_host || candidate == server_host {
        bail!("WireGuard 子网 /{prefix} 可用地址不足，无法为用户 #{user_id} 分配稳定 IP");
    }
    let assigned = Ipv4Addr::from(network | candidate);
    Ok(format!("{assigned}/32"))
}

fn derive_locked_seed(secret: &str, tag: &str, domain: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(b":");
    h.update(secret.as_bytes());
    h.update(b":");
    h.update(tag.as_bytes());
    h.finalize().into()
}

fn locked_uuid(secret: &str, tag: &str) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-uuid");
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&seed[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn locked_password(secret: &str, tag: &str) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-pass");
    hex::encode(&seed[..16])
}

fn locked_ss2022_psk(secret: &str, tag: &str, len: usize) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-ss2022");
    STANDARD.encode(&seed[..len])
}

fn locked_wg_pubkey(secret: &str, tag: &str) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-wg");
    let sk = x25519_dalek::StaticSecret::from(seed);
    let pk = x25519_dalek::PublicKey::from(&sk);
    STANDARD.encode(pk.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Store;
    use crate::models::{
        CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundParams, NodeExtraConfig,
        NodeMode,
    };

    #[test]
    fn compiler_hash_is_stable_and_handles_zero_and_active_users() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "local".into(),
                public_host: "1.2.3.4".into(),
                group_name: "default".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/c.json".into(),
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
        let inbounds = store.list_inbounds(Some(node.id)).unwrap();
        let now = jiff::Timestamp::now().as_millisecond();

        let c1 = compile_node_config(&node, &inbounds, &[], now).unwrap();
        let c2 = compile_node_config(&node, &inbounds, &[], now).unwrap();
        assert_eq!(c1.business_hash, c2.business_hash);
        assert_ne!(c1.deployment_id, c2.deployment_id);
        assert_eq!(
            c1.config["inbounds"][0]["users"][0]["name"],
            "__dubhe_locked__"
        );

        let _alice = store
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
        let users = store.list_users().unwrap();
        let c3 = compile_node_config(&node, &inbounds, &users, now).unwrap();
        assert_ne!(c3.business_hash, c1.business_hash);
        assert_eq!(c3.active_usernames, vec!["alice"]);
        assert_eq!(c3.config["inbounds"][0]["users"][0]["name"], "alice");
    }

    #[test]
    fn compiler_emits_all_new_protocols_transports_and_node_extras() {
        let store = Store::open_in_memory().unwrap();
        let extras = NodeExtraConfig {
            outbounds: vec![json!({ "tag": "block", "type": "reject" })],
            route: Some(json!({
                "default": "direct",
                "rules": [{ "ip_is_private": true, "outbound": "block" }]
            })),
            dns: Some(json!({ "servers": ["1.1.1.1:53"] })),
            sniffing: Some(json!({ "enabled": true, "dest_override": ["tls", "http"] })),
            limits: Some(json!({ "max_connections": 2048 })),
            services: vec![],
            geo: None,
        };
        let node = store
            .create_node(CreateNodeRequest {
                name: "full-node".into(),
                public_host: "node.example.com".into(),
                group_name: "default".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/full.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: Some(extras),
            })
            .unwrap();
        let _alice = store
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

        // NW3 (with grade + cipher)
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "nw3-in".into(),
                protocol: InboundProtocol::Nw3,
                listen_ip: "0.0.0.0".into(),
                listen_port: 2000,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    nw3_grade: Some("core".into()),
                    nw3_cipher: Some("aes".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        // Snell v6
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
        // VLESS + XHTTP + TLS + kTLS + PROXY protocol
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "vless-xhttp".into(),
                protocol: InboundProtocol::VlessTls,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/tmp/cert.pem".into()),
                    tls_key_path: Some("/tmp/key.pem".into()),
                    tls_kernel_tx: true,
                    tls_kernel_rx: true,
                    transport_type: Some("xhttp".into()),
                    xhttp_path: Some("/xh".into()),
                    xhttp_mode: Some("stream-up".into()),
                    proxy_protocol_trusted: vec!["127.0.0.1/32".into()],
                    ..Default::default()
                },
            })
            .unwrap();
        // Hysteria2 带宽方向：客户端 up=100 / down=500 -> 服务端 up_mbps(TX)=500 / down_mbps(RX)=100
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "hy2-brutal".into(),
                protocol: InboundProtocol::Hysteria2,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8445,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/tmp/cert.pem".into()),
                    tls_key_path: Some("/tmp/key.pem".into()),
                    up_mbps: Some(100),
                    down_mbps: Some(500),
                    congestion_control: Some("bbr".into()),
                    bbr_profile: Some("aggressive".into()),
                    ..Default::default()
                },
            })
            .unwrap();

        let inbounds = store.list_inbounds(Some(node.id)).unwrap();
        let users = store.list_users().unwrap();
        let compiled = compile_node_config(
            &node,
            &inbounds,
            &users,
            jiff::Timestamp::now().as_millisecond(),
        )
        .unwrap();

        // 验证 node extras 完整注入且自动保留 direct 出站
        assert_eq!(compiled.config["outbounds"][0]["tag"], "direct");
        assert_eq!(compiled.config["outbounds"][1]["tag"], "block");
        assert_eq!(compiled.config["dns"]["servers"][0], "1.1.1.1:53");
        assert_eq!(compiled.config["sniffing"]["enabled"], true);
        assert_eq!(compiled.config["limits"]["max_connections"], 2048);

        // 验证 NW3 / Snell / VLESS+XHTTP
        let nw3 = &compiled.config["inbounds"][0];
        assert_eq!(nw3["type"], "nw3");
        assert_eq!(nw3["grade"], "core");
        assert_eq!(nw3["cipher"], "aes");

        let snell = &compiled.config["inbounds"][1];
        assert_eq!(snell["type"], "snell");
        assert_eq!(snell["version"], 6);
        assert_eq!(snell["users"][0]["name"], "alice");

        let xhttp = &compiled.config["inbounds"][2];
        assert_eq!(xhttp["transport"]["type"], "xhttp");
        assert_eq!(xhttp["transport"]["mode"], "stream-up");
        assert!(xhttp["users"][0].get("flow").is_none());
        assert_eq!(xhttp["security"]["kernel_tx"], true);
        assert_eq!(
            xhttp["proxy_protocol"]["trusted_proxies"][0],
            "127.0.0.1/32"
        );

        let hy2 = &compiled.config["inbounds"][3];
        assert_eq!(hy2["type"], "hysteria2");
        assert_eq!(hy2["up_mbps"], 500);
        assert_eq!(hy2["down_mbps"], 100);
        assert_eq!(hy2["bbr_profile"], "aggressive");
    }

    #[test]
    fn compiler_emits_trusttunnel_and_sudoku_with_optional_tls_and_ech_ktls() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "tt-sudoku-node".into(),
                public_host: "tt.example.com".into(),
                group_name: "default".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/ts.json".into(),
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
            .create_user(CreateUserRequest {
                username: "bob".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();

        let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
        // TrustTunnel with H3, udp idle timeout, kTLS & ECH
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "tt-in".into(),
                protocol: InboundProtocol::TrustTunnel,
                listen_ip: "0.0.0.0".into(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/tmp/cert.pem".into()),
                    tls_key_path: Some("/tmp/key.pem".into()),
                    tls_kernel_tx: true,
                    tls_kernel_rx: true,
                    ech_config: Some(ech.config_base64),
                    ech_private_key: Some(ech.private_key_base64),
                    tt_h3: true,
                    tt_udp_idle_timeout_secs: Some(90),
                    ..Default::default()
                },
            })
            .unwrap();

        // Sudoku bare TCP (no TLS) with httpmask & autofilled key/defaults
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "sudoku-raw".into(),
                protocol: InboundProtocol::Sudoku,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    sudoku_custom_table: Some("xpxvvpvv".into()),
                    sudoku_padding_min: Some(12),
                    sudoku_padding_max: Some(28),
                    sudoku_pure_downlink: Some(false),
                    sudoku_httpmask_mode: Some("stream".into()),
                    sudoku_httpmask_path_root: Some("cdn_mask".into()),
                    fallbacks: vec![json!({ "dest": "127.0.0.1:8080" })],
                    proxy_protocol_trusted: vec!["127.0.0.1/32".into()],
                    ..Default::default()
                },
            })
            .unwrap();

        // Sudoku with optional TLS
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "sudoku-tls".into(),
                protocol: InboundProtocol::Sudoku,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8444,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/tmp/cert.pem".into()),
                    tls_key_path: Some("/tmp/key.pem".into()),
                    sudoku_httpmask_disable: true,
                    ..Default::default()
                },
            })
            .unwrap();

        let inbounds = store.list_inbounds(Some(node.id)).unwrap();
        let users = store.list_users().unwrap();
        let compiled = compile_node_config(
            &node,
            &inbounds,
            &users,
            jiff::Timestamp::now().as_millisecond(),
        )
        .unwrap();

        let tt = &compiled.config["inbounds"][0];
        assert_eq!(tt["type"], "trusttunnel");
        assert_eq!(tt["h3"], true);
        assert_eq!(tt["udp_idle_timeout_secs"], 90);
        assert_eq!(tt["users"][0]["name"], "bob");
        assert_eq!(tt["security"]["kernel_tx"], true);
        assert_eq!(tt["security"]["kernel_rx"], true);
        assert!(tt["security"].get("ech").is_some());

        let sr = &compiled.config["inbounds"][1];
        assert_eq!(sr["type"], "sudoku");
        assert!(sr["key"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(sr["aead_method"], "chacha20-poly1305");
        assert_eq!(sr["table_type"], "prefer_entropy");
        assert_eq!(sr["custom_table"], "xpxvvpvv");
        assert_eq!(sr["padding_min"], 12);
        assert_eq!(sr["padding_max"], 28);
        assert_eq!(sr["enable_pure_downlink"], false);
        assert_eq!(sr["httpmask"]["mode"], "stream");
        assert_eq!(sr["httpmask"]["path_root"], "cdn_mask");
        assert!(sr["httpmask"].get("disable").is_none());
        assert_eq!(sr["fallbacks"][0]["dest"], "127.0.0.1:8080");
        assert_eq!(sr["proxy_protocol"]["trusted_proxies"][0], "127.0.0.1/32");
        assert!(sr.get("security").is_none());

        let st = &compiled.config["inbounds"][2];
        assert_eq!(st["type"], "sudoku");
        assert_eq!(st["httpmask"]["disable"], true);
        assert!(st["httpmask"].get("mode").is_none());
        assert_eq!(st["security"]["type"], "tls");
    }

    #[test]
    fn compiler_rejects_invalid_sudoku_and_trusttunnel_params() {
        let make_env = |username: &str, protocol: InboundProtocol, params: InboundParams| {
            let store = Store::open_in_memory().unwrap();
            let node = store
                .create_node(CreateNodeRequest {
                    name: "val-node".into(),
                    public_host: "val.example.com".into(),
                    group_name: "default".into(),
                    mode: NodeMode::Local,
                    enabled: true,
                    traffic_multiplier: 1.0,
                    quota_bytes: None,
                    reset_day: None,
                    dubhe_bin: "dubhe".into(),
                    dubhe_config_path: "/tmp/val.json".into(),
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
                .create_user(CreateUserRequest {
                    username: username.into(),
                    note: String::new(),
                    enabled: true,
                    allowed_groups: vec![],
                    quota_bytes: 0,
                    expires_at_ms: None,
                    reset_day: None,
                })
                .unwrap();
            store
                .create_inbound(CreateInboundRequest {
                    node_id: node.id,
                    tag: "val-in".into(),
                    protocol,
                    listen_ip: "0.0.0.0".into(),
                    listen_port: 8443,
                    public_port: None,
                    enabled: true,
                    params,
                })
                .unwrap();
            let inbounds = store.list_inbounds(Some(node.id)).unwrap();
            let users = store.list_users().unwrap();
            compile_node_config(
                &node,
                &inbounds,
                &users,
                jiff::Timestamp::now().as_millisecond(),
            )
        };

        let base_sudoku = || InboundParams {
            sudoku_key: Some("01234567-89ab-4def-8123-456789abcdef".into()),
            ..Default::default()
        };

        // 非法 path_root（含内部 /）
        let mut p = base_sudoku();
        p.sudoku_httpmask_path_root = Some("api/v1".into());
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        // padding_min > 100
        let mut p = base_sudoku();
        p.sudoku_padding_min = Some(101);
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        // padding_min > padding_max（含单边缺省 def_max=30）
        let mut p = base_sudoku();
        p.sudoku_padding_min = Some(40);
        p.sudoku_padding_max = None;
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        let mut p = base_sudoku();
        p.sudoku_padding_min = Some(25);
        p.sudoku_padding_max = Some(20);
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        // 非法 custom_table
        for bad in ["xpxvvpv", "xpxvvpvvx", "xpxvvpvz", "xxxxpppp"] {
            let mut p = base_sudoku();
            p.sudoku_custom_table = Some(bad.into());
            assert!(
                make_env("bob", InboundProtocol::Sudoku, p).is_err(),
                "custom_table={bad} 应被拦截"
            );
        }

        // 非法 aead / table_type / httpmask_mode / multiplex
        let mut p = base_sudoku();
        p.sudoku_aead = Some("invalid-aead".into());
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        let mut p = base_sudoku();
        p.sudoku_table_type = Some("up_bad_down_ascii".into());
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        let mut p = base_sudoku();
        p.sudoku_httpmask_mode = Some("grpc".into());
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        let mut p = base_sudoku();
        p.sudoku_multiplex = Some("force".into());
        assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

        // TrustTunnel udp_idle_timeout_secs == 0
        let tt_params = || InboundParams {
            tls_cert_path: Some("/tmp/cert.pem".into()),
            tls_key_path: Some("/tmp/key.pem".into()),
            ..Default::default()
        };
        let mut p = tt_params();
        p.tt_udp_idle_timeout_secs = Some(0);
        assert!(make_env("bob", InboundProtocol::TrustTunnel, p).is_err());

        // TrustTunnel 活跃用户名包含 ':'（模拟绕过创建校验的历史脏数据直达编译层）
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "val-node".into(),
                public_host: "val.example.com".into(),
                group_name: "default".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/val.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let base_user = store
            .create_user(CreateUserRequest {
                username: "bob".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let mut evil_user = base_user;
        evil_user.username = "bob:evil".into();
        let tt_ib = store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "tt-evil".into(),
                protocol: InboundProtocol::TrustTunnel,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: tt_params(),
            })
            .unwrap();
        assert!(
            compile_node_config(
                &node,
                &[tt_ib],
                &[evil_user],
                jiff::Timestamp::now().as_millisecond(),
            )
            .is_err()
        );
    }

    #[test]
    fn wireguard_client_ip_is_stable_across_user_deletions_and_cidr_bounded() {
        assert_eq!(
            wireguard_client_ip("10.88.0.1/24", 1, &[]).unwrap(),
            "10.88.0.2/32"
        );
        assert_eq!(
            wireguard_client_ip("10.88.0.1/24", 2, &[]).unwrap(),
            "10.88.0.3/32"
        );
        // 即使删除 user #1 后只剩 user #2，其隧道 IP 仍严格保持 .3 不漂移
        assert_eq!(
            wireguard_client_ip("10.88.0.1/24", 2, &[]).unwrap(),
            "10.88.0.3/32"
        );
        // 非 .1 服务端地址也正确跳过
        assert_eq!(
            wireguard_client_ip("10.88.0.2/29", 1, &[]).unwrap(),
            "10.88.0.1/32"
        );
        assert_eq!(
            wireguard_client_ip("10.88.0.2/29", 2, &[]).unwrap(),
            "10.88.0.3/32"
        );
        // /29 仅有 6 个主机位（减去 server_host 后剩余 5 个），user_id=6 必须拒绝而非越界
        assert!(wireguard_client_ip("10.88.0.1/29", 6, &[]).is_err());
        // 占位哨兵在 /29 子网下应自动收缩到合法最大主机位 .6
        assert_eq!(
            wireguard_ip_at_offset("10.88.0.1/29", 254).unwrap(),
            "10.88.0.6/32"
        );
    }
}
