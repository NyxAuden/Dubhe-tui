use std::net::Ipv4Addr;

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::models::{Inbound, Node, User};

use super::super::common::{
    locked_ss2022_psk, locked_wg_pubkey, password_users, tls_security, validate_optional_tls_pair,
};
use super::super::{base_inbound_json, opt_str, require_str, set_opt_trimmed};

pub(crate) fn compile_shadowsocks(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let method = opt_str(&p.ss_method).unwrap_or("2022-blake3-aes-128-gcm");
    let server_pw = require_str(&p.ss_server_password, &inbound.tag, "ss_server_password")?;
    let mut out = base_inbound_json("shadowsocks", inbound);
    out["method"] = json!(method);
    out["password"] = json!(server_pw);
    if method.starts_with("2022-") {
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
    Ok(out)
}

pub(crate) fn compile_wireguard(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
    all_users: &[User],
) -> Result<Value> {
    let p = &inbound.params;
    let priv_key = require_str(&p.wg_private_key, &inbound.tag, "wg_private_key")?;
    let subnet = opt_str(&p.wg_subnet).unwrap_or("10.88.0.1/24");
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
    let mut out = base_inbound_json("wireguard", inbound);
    out["private_key"] = json!(priv_key);
    out["address"] = json!([subnet]);
    out["peers"] = json!(peers);
    out["mtu"] = json!(p.wg_mtu.unwrap_or(1420));
    if let Some(awg) = &p.wg_amnezia {
        let mut obj = json!({
            "jc": awg.jc, "jmin": awg.jmin, "jmax": awg.jmax,
            "s1": awg.s1, "s2": awg.s2,
            "h1": awg.h1, "h2": awg.h2, "h3": awg.h3, "h4": awg.h4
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
            set_opt_trimmed(&mut obj, k, v);
        }
        out["amnezia"] = obj;
    }
    Ok(out)
}

pub(crate) fn compile_basic_proxy(
    kind: &str,
    allow_tls: bool,
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let mut out = base_inbound_json(kind, inbound);
    out["users"] = json!(password_users(node, inbound, active_users));
    if p.allow_insecure {
        out["allow_insecure"] = json!(true);
    }
    if allow_tls && validate_optional_tls_pair(&inbound.tag, p)? {
        out["security"] = tls_security(inbound)?;
    }
    Ok(out)
}

pub(crate) fn compile_dokodemo_door(inbound: &Inbound) -> Result<Value> {
    let p = &inbound.params;
    let address = require_str(&p.dokodemo_address, &inbound.tag, "dokodemo_address")?;
    let port = p
        .dokodemo_port
        .filter(|port| *port > 0)
        .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少有效 dokodemo_port", inbound.tag))?;
    let network = opt_str(&p.dokodemo_network).unwrap_or("tcp,udp");
    let mut out = base_inbound_json("dokodemo-door", inbound);
    out["address"] = json!(address);
    out["port"] = json!(port);
    out["network"] = json!(network);
    if let Some(sniff) = &p.dokodemo_sniffing {
        out["sniffing"] = sniff.clone();
    }
    Ok(out)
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

pub(crate) fn wireguard_ip_at_offset(subnet: &str, offset: u32) -> Result<String> {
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
