//! Xray JSON 订阅渲染（对齐 Xray-core v26 扁平出站格式）。

use serde_json::{Map, Value, json};

use crate::models::{Inbound, InboundProtocol, Node, User};

use super::resolved::{ResolvedEndpoint, ResolvedTransport};

fn xray_tls(ep: &ResolvedEndpoint<'_>, sni: &str) -> Value {
    let mut tls = json!({ "serverName": sni });
    if ep.allow_insecure() {
        tls["allowInsecure"] = json!(true);
    }
    if let Some(ech) = ep.ech_b64() {
        tls["echConfigList"] = json!(ech);
    }
    tls
}

fn build_xray_stream_settings(
    ep: &ResolvedEndpoint<'_>,
    default_host: &str,
    security_kind: Option<&str>,
    security_obj: Option<(&str, Value)>,
) -> Value {
    let mut ss = Map::new();
    match &ep.transport {
        ResolvedTransport::Raw => {
            let network = if ep.protocol == InboundProtocol::Hysteria2 {
                "hysteria"
            } else {
                "tcp"
            };
            ss.insert("network".into(), json!(network));
        }
        ResolvedTransport::Ws { path, host } => {
            let mut ws = json!({ "path": path });
            if let Some(h) = host {
                ws["host"] = json!(h);
            }
            ss.insert("network".into(), json!("ws"));
            ss.insert("wsSettings".into(), ws);
        }
        ResolvedTransport::Grpc { service_name } => {
            ss.insert("network".into(), json!("grpc"));
            ss.insert(
                "grpcSettings".into(),
                json!({ "serviceName": service_name }),
            );
        }
        ResolvedTransport::Xhttp {
            path, host, mode, ..
        } => {
            let mut xh = json!({ "path": path, "mode": mode });
            if let Some(h) = host {
                xh["host"] = json!(h);
            }
            if let Some(extra) = ep.transport.xhttp_extra_json() {
                xh["extra"] = extra;
            }
            ss.insert("network".into(), json!("xhttp"));
            ss.insert("xhttpSettings".into(), xh);
        }
        ResolvedTransport::HttpUpgrade { path, host } => {
            let mut up = json!({ "path": path });
            if let Some(h) = host {
                up["host"] = json!(h);
            }
            ss.insert("network".into(), json!("httpupgrade"));
            ss.insert("httpupgradeSettings".into(), up);
        }
        ResolvedTransport::Kcp {
            header,
            mtu,
            tti,
            seed,
        } => {
            let mut kcp = json!({ "header": { "type": header } });
            if let Some(m) = mtu {
                kcp["mtu"] = json!(m);
            }
            if let Some(t) = tti {
                kcp["tti"] = json!(t);
            }
            if let Some(s) = seed {
                kcp["seed"] = json!(s);
            }
            ss.insert("network".into(), json!("kcp"));
            ss.insert("kcpSettings".into(), kcp);
        }
        ResolvedTransport::Http { path, hosts } => {
            let hosts = if hosts.is_empty() {
                vec![default_host.to_owned()]
            } else {
                (*hosts).to_vec()
            };
            ss.insert("network".into(), json!("h2"));
            ss.insert(
                "httpSettings".into(),
                json!({ "path": path, "host": hosts }),
            );
        }
        ResolvedTransport::Quic => {
            ss.insert("network".into(), json!("quic"));
            ss.insert("quicSettings".into(), json!({}));
        }
        ResolvedTransport::Unknown => {
            ss.insert("network".into(), json!("tcp"));
        }
    }

    if let Some(kind) = security_kind {
        ss.insert("security".into(), json!(kind));
    }
    if let Some((key, mut obj)) = security_obj {
        if ep.transport.is_xhttp_h3()
            && ep.protocol != InboundProtocol::VlessReality
            && key == "tlsSettings"
        {
            obj["alpn"] = json!(["h3"]);
        }
        ss.insert(key.into(), obj);
    }
    Value::Object(ss)
}

fn render_xray_outbound(ep: &ResolvedEndpoint<'_>, user: &User) -> Option<Value> {
    let p = ep.params;
    let ob = match ep.protocol {
        InboundProtocol::VlessReality | InboundProtocol::VlessTls => {
            let is_reality = ep.protocol == InboundProtocol::VlessReality;
            let sni = if is_reality {
                ep.reality_sni()
            } else {
                ep.tls_sni()
            };
            let mut settings = json!({
                "address": ep.host,
                "port": ep.port,
                "id": user.uuid,
                "encryption": ep.vless_encryption_or_none()
            });
            if let Some(flow) = ep.vless_flow() {
                settings["flow"] = json!(flow);
            }
            let (sec_kind, sec_obj) = if is_reality {
                let mut reality = json!({
                    "serverName": sni,
                    "fingerprint": "chrome",
                    "password": ep.reality_public_key(),
                    "shortId": ep.reality_short_id()
                });
                if let Some(pqv) = ep.reality_pqv() {
                    reality["mldsa65Verify"] = json!(pqv);
                }
                ("reality", ("realitySettings", reality))
            } else {
                ("tls", ("tlsSettings", xray_tls(ep, sni)))
            };
            json!({
                "tag": ep.tag,
                "protocol": "vless",
                "settings": settings,
                "streamSettings": build_xray_stream_settings(ep, sni, Some(sec_kind), Some(sec_obj))
            })
        }
        InboundProtocol::TrojanTls => {
            let sni = ep.tls_sni();
            json!({
                "tag": ep.tag,
                "protocol": "trojan",
                "settings": { "address": ep.host, "port": ep.port, "password": user.password },
                "streamSettings": build_xray_stream_settings(ep, sni, Some("tls"), Some(("tlsSettings", xray_tls(ep, sni))))
            })
        }
        InboundProtocol::Hysteria2 => {
            let sni = ep.tls_sni();
            let mut stream = build_xray_stream_settings(
                ep,
                sni,
                Some("tls"),
                Some(("tlsSettings", xray_tls(ep, sni))),
            );
            let mut hysteria = json!({ "version": 2, "auth": user.password });
            if let Some(up) = ep.up_mbps() {
                hysteria["up_mbps"] = json!(up);
            }
            if let Some(down) = ep.down_mbps() {
                hysteria["down_mbps"] = json!(down);
            }
            stream["hysteriaSettings"] = hysteria;
            if let Some((kind, pass)) = ep.hy2_obfs() {
                let mut obfs_settings = json!({ "password": pass });
                if kind.eq_ignore_ascii_case("gecko") {
                    obfs_settings["packetSize"] = json!(format!(
                        "{}-{}",
                        p.gecko_min_packet_size.unwrap_or(512),
                        p.gecko_max_packet_size.unwrap_or(1200)
                    ));
                }
                stream["finalmask"] =
                    json!({ "udp": [{ "type": "salamander", "settings": obfs_settings }] });
            }
            json!({
                "tag": ep.tag,
                "protocol": "hysteria",
                "settings": { "version": 2, "address": ep.host, "port": ep.port },
                "streamSettings": stream
            })
        }
        InboundProtocol::Shadowsocks => {
            let (method, password) = ep.ss_password(user);
            let mut obj = json!({
                "tag": ep.tag,
                "protocol": "shadowsocks",
                "settings": { "address": ep.host, "port": ep.port, "method": method, "password": password }
            });
            if !ep.transport.is_raw() {
                obj["streamSettings"] = build_xray_stream_settings(ep, ep.host, None, None);
            }
            obj
        }
        InboundProtocol::VmessWs => {
            let sni = ep.tls_sni();
            let (sec_kind, sec_obj) = if ep.optional_tls() {
                (Some("tls"), Some(("tlsSettings", xray_tls(ep, sni))))
            } else {
                (None, None)
            };
            json!({
                "tag": ep.tag,
                "protocol": "vmess",
                "settings": { "address": ep.host, "port": ep.port, "id": user.uuid, "security": "auto" },
                "streamSettings": build_xray_stream_settings(ep, sni, sec_kind, sec_obj)
            })
        }
        InboundProtocol::Socks5 | InboundProtocol::Mixed | InboundProtocol::Http => json!({
            "tag": ep.tag,
            "protocol": if ep.protocol == InboundProtocol::Http { "http" } else { "socks" },
            "settings": { "address": ep.host, "port": ep.port, "user": user.username, "pass": user.password }
        }),
        _ => return None,
    };
    Some(ob)
}

pub fn render_xray_json(user: &User, endpoints: &[(&Node, &Inbound)]) -> String {
    render_xray_json_with_info(user, endpoints, &[])
}

pub fn render_xray_json_with_info(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    info_labels: &[String],
) -> String {
    let mut outbounds: Vec<Value> = endpoints
        .iter()
        .filter_map(|(node, inbound)| {
            render_xray_outbound(&ResolvedEndpoint::new(node, inbound), user)
        })
        .collect();
    // Xray 将 outbounds[0] 作为默认出站，因此信息展示节点追加在真实代理之后、direct/block 之前。
    for label in info_labels {
        outbounds.push(json!({
            "tag": label,
            "protocol": "shadowsocks",
            "settings": { "address": "127.0.0.1", "port": 1, "method": "aes-128-gcm", "password": "info" }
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
