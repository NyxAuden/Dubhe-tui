use anyhow::Result;
use serde_json::{Value, json};

use crate::models::{Inbound, Node, User};

use super::super::common::{
    apply_quic_cc, locked_password, locked_uuid, password_users, tls_security,
};
use super::super::{base_inbound_json, opt_str};

pub(crate) fn compile_hysteria2(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let mut out = base_inbound_json("hysteria2", inbound);
    out["users"] = json!(password_users(node, inbound, active_users));
    out["security"] = tls_security(inbound)?;
    if let Some(obfs_pw) = opt_str(&p.obfs_password) {
        let kind = opt_str(&p.obfs_type).unwrap_or("salamander");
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
    apply_quic_cc(&mut out, p);
    if let Some(masq) = &p.masquerade {
        out["masquerade"] = masq.clone();
    }
    Ok(out)
}

pub(crate) fn compile_tuic(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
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
    let mut out = base_inbound_json("tuic", inbound);
    out["users"] = json!(users);
    out["security"] = tls_security(inbound)?;
    apply_quic_cc(&mut out, p);
    if let Some(z) = p.zero_rtt_handshake {
        out["zero_rtt_handshake"] = json!(z);
    }
    if !p.tuic_alpn.is_empty() {
        out["alpn"] = json!(p.tuic_alpn);
    }
    Ok(out)
}
