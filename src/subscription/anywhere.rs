//! Anywhere 客户端 AJSON 订阅渲染。

use serde_json::{Map, Value, json};

use crate::compiler::effective_transport_kind;
use crate::models::{Inbound, InboundProtocol, Node, User};

use super::{
    grpc_service_name, inbound_ech_b64, non_empty, proxy_display_name, ss_client_password,
};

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
