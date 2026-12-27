//! Anywhere 客户端 AJSON 订阅渲染。

use serde_json::{Map, Value, json};

use crate::models::{Inbound, InboundProtocol, Node, User};

use super::non_empty;
use super::resolved::{ResolvedEndpoint, ResolvedTransport};

fn anywhere_transport(transport: &ResolvedTransport<'_>) -> Result<Option<Value>, ()> {
    match transport {
        ResolvedTransport::Raw => Ok(None),
        ResolvedTransport::Ws { path, host } => {
            let mut ws = json!({ "type": "ws", "path": path });
            if let Some(h) = host {
                ws["host"] = json!(h);
            }
            Ok(Some(ws))
        }
        ResolvedTransport::Grpc { service_name } => Ok(Some(json!({
            "type": "grpc",
            "serviceName": service_name,
            "multiMode": false
        }))),
        ResolvedTransport::HttpUpgrade { path, host } => {
            let mut up = json!({ "type": "httpupgrade", "path": path });
            if let Some(h) = host {
                up["host"] = json!(h);
            }
            Ok(Some(up))
        }
        ResolvedTransport::Xhttp {
            path,
            host,
            mode,
            h3: false,
            ..
        } => {
            let mut xh = json!({ "type": "xhttp", "path": path, "mode": mode });
            if let Some(h) = host {
                xh["host"] = json!(h);
            }
            Ok(Some(xh))
        }
        _ => Err(()),
    }
}

fn render_anywhere_proxy(index: usize, ep: &ResolvedEndpoint<'_>, user: &User) -> Option<Value> {
    let p = ep.params;
    let mut out = Map::new();
    out.insert("id".into(), json!(format!("n{index}")));
    out.insert("name".into(), json!(ep.tag));
    out.insert("server".into(), json!(ep.host));
    out.insert("port".into(), json!(ep.port));

    let is_vless = matches!(
        ep.protocol,
        InboundProtocol::VlessReality | InboundProtocol::VlessTls
    );
    match ep.protocol {
        InboundProtocol::VlessReality | InboundProtocol::VlessTls => {
            out.insert("protocol".into(), json!("vless"));
            out.insert("uuid".into(), json!(user.uuid));
            if let Some(flow) = ep.vless_flow() {
                out.insert("flow".into(), json!(flow));
            }
            if let Some(enc_str) = ep.vless_encryption() {
                out.insert("encryption".into(), json!(enc_str));
            }
        }
        InboundProtocol::TrojanTls => {
            out.insert("protocol".into(), json!("trojan"));
            out.insert("password".into(), json!(user.password));
        }
        InboundProtocol::Shadowsocks => {
            let (method, password) = ep.ss_password(user);
            out.insert("protocol".into(), json!("shadowsocks"));
            out.insert("method".into(), json!(method));
            out.insert("password".into(), json!(password));
        }
        InboundProtocol::Hysteria2 => {
            out.insert("protocol".into(), json!("hysteria"));
            out.insert("password".into(), json!(user.password));
            if let Some(up) = ep.up_mbps() {
                out.insert("upMbps".into(), json!(up));
            }
            if let Some(down) = ep.down_mbps() {
                out.insert("downMbps".into(), json!(down));
            }
            if let Some((kind, pass)) = ep.hy2_obfs() {
                let mut opts = json!({ "type": kind, "password": pass });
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
        _ => return None,
    }

    if is_vless {
        if let Some(tr) = anywhere_transport(&ep.transport).ok()? {
            out.insert("transport".into(), tr);
        }
    } else if !ep.transport.is_raw() {
        return None;
    }

    match ep.protocol {
        InboundProtocol::VlessReality => {
            out.insert(
                "security".into(),
                json!({
                    "type": "reality",
                    "sni": ep.reality_sni(),
                    "publicKey": ep.reality_public_key(),
                    "shortId": ep.reality_short_id(),
                    "fingerprint": "chrome"
                }),
            );
        }
        InboundProtocol::VlessTls
        | InboundProtocol::TrojanTls
        | InboundProtocol::Hysteria2
        | InboundProtocol::AnyTls => {
            let mut tls = json!({ "type": "tls", "sni": ep.tls_sni() });
            if ep.protocol != InboundProtocol::Hysteria2
                && let Some(ech) = ep.ech_b64()
            {
                tls["ech"] = json!(ech);
            }
            out.insert("security".into(), tls);
        }
        _ => {}
    }
    Some(Value::Object(out))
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
    let mut proxies: Vec<Value> = endpoints
        .iter()
        .enumerate()
        .filter_map(|(i, (node, inbound))| {
            render_anywhere_proxy(i, &ResolvedEndpoint::new(node, inbound), user)
        })
        .collect();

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

    serde_json::to_string_pretty(&json!({ "anywhere": 1, "name": title, "proxies": proxies }))
        .unwrap_or_else(|_| "{}".to_owned())
        + "\n"
}
