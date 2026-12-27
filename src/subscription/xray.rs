//! Xray JSON 订阅渲染（对齐 Xray-core v26 扁平出站格式）。

use serde_json::{Map, Value, json};

use crate::compiler::effective_transport_kind;
use crate::models::{Inbound, InboundParams, InboundProtocol, Node, User};

use super::{
    apply_xray_ech, grpc_service_name, has_optional_tls, non_empty, proxy_display_name,
    ss_client_password,
};

pub(super) fn build_xhttp_extra(p: &InboundParams) -> Option<Value> {
    let mut extra = Map::new();
    if let Some(val) = non_empty(p.xhttp_x_padding_bytes.as_deref()) {
        extra.insert("xPaddingBytes".into(), json!(val));
    }
    if p.xhttp_no_sse_header {
        extra.insert("noSSEHeader".into(), json!(true));
    }
    if let Some(n) = p.xhttp_sc_max_each_post_bytes.filter(|v| *v > 0) {
        extra.insert("scMaxEachPostBytes".into(), json!(n));
    }
    if let Some(n) = p.xhttp_sc_max_buffered_posts.filter(|v| *v > 0) {
        extra.insert("scMaxBufferedPosts".into(), json!(n));
    }
    if let Some(val) = non_empty(p.xhttp_sc_stream_up_server_secs.as_deref()) {
        extra.insert("scStreamUpServerSecs".into(), json!(val));
    }
    if extra.is_empty() {
        None
    } else {
        Some(Value::Object(extra))
    }
}

fn apply_xray_allow_insecure(tls: &mut Value, allow_insecure: bool) {
    if allow_insecure {
        tls["allowInsecure"] = json!(true);
    }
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
            let network = if inbound.protocol == InboundProtocol::Hysteria2 {
                "hysteria"
            } else {
                "tcp"
            };
            ss.insert("network".into(), json!(network));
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
            if let Some(extra) = build_xhttp_extra(p) {
                xh["extra"] = extra;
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
            && inbound.protocol != InboundProtocol::VlessReality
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
                let mut settings = json!({
                    "address": host,
                    "port": port,
                    "id": user.uuid,
                    "encryption": non_empty(p.vless_encryption.as_deref()).unwrap_or("none")
                });
                if transport_kind.is_none() {
                    settings["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                let mut reality = json!({
                    "serverName": sni,
                    "fingerprint": "chrome",
                    "password": p.reality_public_key.as_deref().unwrap_or(""),
                    "shortId": p.reality_short_id.as_deref().unwrap_or("")
                });
                if let Some(pqv) = non_empty(p.reality_mldsa65_verify.as_deref()) {
                    reality["mldsa65Verify"] = json!(pqv);
                }
                json!({
                    "tag": tag,
                    "protocol": "vless",
                    "settings": settings,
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
                let mut settings = json!({
                    "address": host,
                    "port": port,
                    "id": user.uuid,
                    "encryption": non_empty(p.vless_encryption.as_deref()).unwrap_or("none")
                });
                if transport_kind.is_none() {
                    settings["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                let mut tls = json!({ "serverName": sni });
                apply_xray_allow_insecure(&mut tls, p.allow_insecure);
                apply_xray_ech(&mut tls, inbound);
                json!({
                    "tag": tag,
                    "protocol": "vless",
                    "settings": settings,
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
                let mut tls = json!({ "serverName": sni });
                apply_xray_allow_insecure(&mut tls, p.allow_insecure);
                apply_xray_ech(&mut tls, inbound);
                json!({
                    "tag": tag,
                    "protocol": "trojan",
                    "settings": {
                        "address": host,
                        "port": port,
                        "password": user.password
                    },
                    "streamSettings": build_xray_stream_settings(
                        inbound,
                        sni,
                        Some("tls"),
                        Some(("tlsSettings", tls))
                    )
                })
            }
            InboundProtocol::Hysteria2 => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let mut tls = json!({ "serverName": sni });
                apply_xray_allow_insecure(&mut tls, p.allow_insecure);
                apply_xray_ech(&mut tls, inbound);
                let mut stream = build_xray_stream_settings(
                    inbound,
                    sni,
                    Some("tls"),
                    Some(("tlsSettings", tls)),
                );
                let mut hysteria = json!({ "version": 2, "auth": user.password });
                if let Some(up) = p.up_mbps.filter(|v| *v > 0) {
                    hysteria["up_mbps"] = json!(up);
                }
                if let Some(down) = p.down_mbps.filter(|v| *v > 0) {
                    hysteria["down_mbps"] = json!(down);
                }
                stream["hysteriaSettings"] = hysteria;
                if let Some(obfs_pw) = non_empty(p.obfs_password.as_deref()) {
                    let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                    let mut obfs_settings = json!({ "password": obfs_pw });
                    if obfs_kind.eq_ignore_ascii_case("gecko") {
                        obfs_settings["packetSize"] = json!(format!(
                            "{}-{}",
                            p.gecko_min_packet_size.unwrap_or(512),
                            p.gecko_max_packet_size.unwrap_or(1200)
                        ));
                    }
                    stream["finalmask"] = json!({
                        "udp": [{
                            "type": "salamander",
                            "settings": obfs_settings
                        }]
                    });
                }
                json!({
                    "tag": tag,
                    "protocol": "hysteria",
                    "settings": {
                        "version": 2,
                        "address": host,
                        "port": port
                    },
                    "streamSettings": stream
                })
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                let mut obj = json!({
                    "tag": tag,
                    "protocol": "shadowsocks",
                    "settings": {
                        "address": host,
                        "port": port,
                        "method": method,
                        "password": password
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
                    let mut tls = json!({ "serverName": sni });
                    apply_xray_allow_insecure(&mut tls, p.allow_insecure);
                    apply_xray_ech(&mut tls, inbound);
                    (Some("tls"), Some(("tlsSettings", tls)))
                } else {
                    (None, None)
                };
                json!({
                    "tag": tag,
                    "protocol": "vmess",
                    "settings": {
                        "address": host,
                        "port": port,
                        "id": user.uuid,
                        "security": "auto"
                    },
                    "streamSettings": build_xray_stream_settings(inbound, sni, sec_kind, sec_obj)
                })
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => json!({
                "tag": tag,
                "protocol": "socks",
                "settings": {
                    "address": host,
                    "port": port,
                    "user": user.username,
                    "pass": user.password
                }
            }),
            InboundProtocol::Http => json!({
                "tag": tag,
                "protocol": "http",
                "settings": {
                    "address": host,
                    "port": port,
                    "user": user.username,
                    "pass": user.password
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
                "address": "127.0.0.1",
                "port": 1,
                "method": "aes-128-gcm",
                "password": "info"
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
