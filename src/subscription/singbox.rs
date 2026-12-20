//! sing-box JSON 订阅渲染（兼容 1.12+ WireGuard `endpoints[]` 与 `?compat=legacy`）。

use serde_json::{Map, Value, json};

use crate::compiler::{effective_transport_kind, wireguard_client_ip};
use crate::models::{Inbound, InboundProtocol, Node, User};

use super::{
    apply_singbox_ech, find_detour_inbound, grpc_service_name, has_optional_tls, non_empty,
    proxy_display_name, ss_client_password,
};

fn singbox_transport_value(inbound: &Inbound, default_host: &str) -> Result<Option<Value>, ()> {
    let p = &inbound.params;
    match effective_transport_kind(inbound).as_deref() {
        None => Ok(None),
        Some("ws") => {
            let mut ws = json!({
                "type": "ws",
                "path": non_empty(p.ws_path.as_deref()).unwrap_or("/ws")
            });
            if let Some(h) = non_empty(p.ws_host.as_deref()) {
                ws["headers"] = json!({ "Host": h });
            }
            Ok(Some(ws))
        }
        Some("grpc") => {
            let svc = grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
            Ok(Some(json!({
                "type": "grpc",
                "service_name": svc
            })))
        }
        Some("httpupgrade") => {
            let host = non_empty(p.httpupgrade_host.as_deref()).unwrap_or(default_host);
            Ok(Some(json!({
                "type": "httpupgrade",
                "path": non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade"),
                "host": host
            })))
        }
        Some("http") => {
            let mut obj = json!({
                "type": "http",
                "path": non_empty(p.http_path.as_deref()).unwrap_or("/")
            });
            if !p.http_hosts.is_empty() {
                obj["host"] = json!(&p.http_hosts);
            }
            Ok(Some(obj))
        }
        Some("quic") => Ok(Some(json!({ "type": "quic" }))),
        Some(_) => Err(()),
    }
}

pub fn render_singbox_json(
    title: &str,
    route_mode: &str,
    legacy_wg: bool,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_singbox_json_with_info(
        title,
        route_mode,
        legacy_wg,
        &[],
        user,
        endpoints,
        all_users,
    )
}

pub fn render_singbox_json_with_info(
    title: &str,
    route_mode: &str,
    legacy_wg: bool,
    info_labels: &[String],
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    let is_global = route_mode.eq_ignore_ascii_case("global");
    let mut proxy_tags = Vec::new();
    let mut node_outbounds = Vec::new();
    let mut wg_endpoints = Vec::new();

    for (node, inbound) in endpoints {
        let tag = proxy_display_name(node, inbound);
        let host = &node.public_host;
        let port = inbound.client_port();
        let p = &inbound.params;

        if inbound.protocol == InboundProtocol::Wireguard && !legacy_wg {
            // 原生 sing-box 不支持 AmneziaWG 报文头混淆参数，跳过避免客户端静默握手失败（由 Mihomo / .wg 导出承接）。
            if p.wg_amnezia.is_some() {
                continue;
            }
            // sing-box 1.11 / 1.12+ 规范：WireGuard 作为顶层 endpoints[] 声明，由 selector/urltest 通过 tag 引用。
            let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
            let ip = wireguard_client_ip(subnet, user.id, all_users)
                .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
            wg_endpoints.push(json!({
                "type": "wireguard",
                "tag": tag,
                "address": [ip],
                "private_key": user.wg_private_key,
                "mtu": p.wg_mtu.unwrap_or(1420),
                "peers": [{
                    "address": host,
                    "port": port,
                    "public_key": p.wg_public_key.as_deref().unwrap_or(""),
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "persistent_keepalive_interval": 25
                }]
            }));
            proxy_tags.push(tag);
            continue;
        }

        let ob = match inbound.protocol {
            InboundProtocol::VlessReality => {
                let sni = non_empty(p.reality_server_name.as_deref())
                    .or_else(|| non_empty(p.reality_target.as_deref()))
                    .unwrap_or("aws.amazon.com");
                let Ok(transport) = singbox_transport_value(inbound, sni) else {
                    continue;
                };
                let mut obj = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "tls": {
                        "enabled": true,
                        "server_name": sni,
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": {
                            "enabled": true,
                            "public_key": p.reality_public_key.as_deref().unwrap_or(""),
                            "short_id": p.reality_short_id.as_deref().unwrap_or("")
                        }
                    }
                });
                if let Some(enc_str) = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"))
                {
                    obj["encryption"] = json!(enc_str);
                }
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                } else {
                    obj["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                obj
            }
            InboundProtocol::VlessTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let Ok(transport) = singbox_transport_value(inbound, sni) else {
                    continue;
                };
                let mut tls =
                    json!({ "enabled": true, "server_name": sni, "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "tls": tls
                });
                if let Some(enc_str) = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"))
                {
                    obj["encryption"] = json!(enc_str);
                }
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                } else {
                    obj["flow"] =
                        json!(non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"));
                }
                obj
            }
            InboundProtocol::TrojanTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let Ok(transport) = singbox_transport_value(inbound, sni) else {
                    continue;
                };
                let mut tls =
                    json!({ "enabled": true, "server_name": sni, "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "trojan",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": user.password,
                    "tls": tls
                });
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                }
                obj
            }
            InboundProtocol::Hysteria2 => {
                let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                if non_empty(p.obfs_password.as_deref()).is_some()
                    && obfs_kind.eq_ignore_ascii_case("gecko")
                {
                    continue;
                }
                let mut tls = json!({ "enabled": true, "server_name": non_empty(p.sni.as_deref()).unwrap_or(host), "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "hysteria2",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": user.password,
                    "tls": tls
                });
                if let Some(obfs) = non_empty(p.obfs_password.as_deref()) {
                    obj["obfs"] = json!({ "type": "salamander", "password": obfs });
                }
                if let Some(up) = p.up_mbps.filter(|v| *v > 0) {
                    obj["up_mbps"] = json!(up);
                }
                if let Some(down) = p.down_mbps.filter(|v| *v > 0) {
                    obj["down_mbps"] = json!(down);
                }
                if let Some(ports) = non_empty(p.hy2_ports.as_deref()) {
                    let sb_ports: Vec<String> = ports
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|seg| seg.replace('-', ":"))
                        .collect();
                    if !sb_ports.is_empty() {
                        obj["server_ports"] = json!(sb_ports);
                        let interval = p.hy2_hop_interval.filter(|v| *v > 0).unwrap_or(30);
                        obj["hop_interval"] = json!(format!("{interval}s"));
                    }
                }
                obj
            }
            InboundProtocol::Tuic => {
                let alpn = if p.tuic_alpn.is_empty() {
                    vec!["h3".to_owned()]
                } else {
                    p.tuic_alpn.clone()
                };
                let mut tls = json!({
                    "enabled": true,
                    "alpn": alpn,
                    "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                    "insecure": p.allow_insecure
                });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "tuic",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "password": user.password,
                    "congestion_control": non_empty(p.congestion_control.as_deref()).unwrap_or("bbr"),
                    "udp_relay_mode": "native",
                    "tls": tls
                });
                if p.zero_rtt_handshake == Some(true) {
                    obj["zero_rtt_handshake"] = json!(true);
                }
                obj
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                json!({
                    "type": "shadowsocks",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "method": method,
                    "password": password
                })
            }
            InboundProtocol::Wireguard => {
                if p.wg_amnezia.is_some() {
                    continue;
                }
                let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
                let ip = wireguard_client_ip(subnet, user.id, all_users)
                    .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
                json!({
                    "type": "wireguard",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "local_address": [ip],
                    "private_key": user.wg_private_key,
                    "peer_public_key": p.wg_public_key.as_deref().unwrap_or(""),
                    "mtu": p.wg_mtu.unwrap_or(1420)
                })
            }
            InboundProtocol::AnyTls => {
                let mut tls = json!({ "enabled": true, "server_name": non_empty(p.sni.as_deref()).unwrap_or(host), "insecure": p.allow_insecure });
                apply_singbox_ech(&mut tls, inbound);
                json!({
                    "type": "anytls",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": user.password,
                    "tls": tls
                })
            }
            InboundProtocol::VmessWs => {
                let Ok(transport) = singbox_transport_value(inbound, host) else {
                    continue;
                };
                let mut obj = json!({
                    "type": "vmess",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": user.uuid,
                    "security": "auto"
                });
                if p.packetaddr {
                    obj["packet_encoding"] = json!("packetaddr");
                } else if p.xudp == Some(true) {
                    obj["packet_encoding"] = json!("xudp");
                }
                if let Some(tr) = transport {
                    obj["transport"] = tr;
                }
                if has_optional_tls(inbound) {
                    let mut tls = json!({
                        "enabled": true,
                        "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                        "insecure": p.allow_insecure
                    });
                    apply_singbox_ech(&mut tls, inbound);
                    obj["tls"] = tls;
                }
                obj
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => {
                let mut obj = json!({
                    "type": "socks",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "username": user.username,
                    "password": user.password
                });
                if has_optional_tls(inbound) {
                    obj["tls"] = json!({
                        "enabled": true,
                        "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                        "insecure": p.allow_insecure
                    });
                }
                obj
            }
            InboundProtocol::Http => {
                let mut obj = json!({
                    "type": "http",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "username": user.username,
                    "password": user.password
                });
                if has_optional_tls(inbound) {
                    obj["tls"] = json!({
                        "enabled": true,
                        "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                        "insecure": p.allow_insecure
                    });
                }
                obj
            }
            InboundProtocol::Naive => {
                let mut tls = json!({
                    "enabled": true,
                    "server_name": non_empty(p.sni.as_deref()).unwrap_or(host),
                    "insecure": p.allow_insecure
                });
                apply_singbox_ech(&mut tls, inbound);
                let mut obj = json!({
                    "type": "naive",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "username": user.username,
                    "password": user.password,
                    "tls": tls
                });
                if p.naive_h3 {
                    obj["quic"] = json!(true);
                }
                obj
            }
            InboundProtocol::ShadowTls => {
                let hs =
                    non_empty(p.shadowtls_handshake_server.as_deref()).unwrap_or("aws.amazon.com");
                let stls_tag = format!("{tag}-stls");
                let stls_ob = json!({
                    "type": "shadowtls",
                    "tag": stls_tag,
                    "server": host,
                    "server_port": port,
                    "version": 3,
                    "password": user.password,
                    "tls": {
                        "enabled": true,
                        "server_name": hs,
                        "utls": { "enabled": true, "fingerprint": "chrome" }
                    }
                });
                if let Some(detour) =
                    find_detour_inbound(node.id, p.shadowtls_detour.as_deref(), endpoints)
                {
                    let inner = match detour.protocol {
                        InboundProtocol::Shadowsocks => {
                            let (method, password) = ss_client_password(user, detour);
                            Some(json!({
                                "type": "shadowsocks",
                                "tag": tag,
                                "method": method,
                                "password": password,
                                "detour": stls_tag
                            }))
                        }
                        InboundProtocol::Socks5 | InboundProtocol::Mixed => Some(json!({
                            "type": "socks",
                            "tag": tag,
                            "username": user.username,
                            "password": user.password,
                            "detour": stls_tag
                        })),
                        InboundProtocol::VmessWs => Some(json!({
                            "type": "vmess",
                            "tag": tag,
                            "uuid": user.uuid,
                            "security": "auto",
                            "detour": stls_tag
                        })),
                        _ => None,
                    };
                    if let Some(inner_ob) = inner {
                        node_outbounds.push(stls_ob);
                        proxy_tags.push(tag);
                        node_outbounds.push(inner_ob);
                    }
                }
                continue;
            }
            InboundProtocol::Snell => {
                let ver = p.snell_version.unwrap_or(6);
                let wire = if (4..=5).contains(&ver) { 4 } else { 6 };
                let obfs = non_empty(p.snell_obfs_mode.as_deref());
                if wire == 4 && obfs.is_some_and(|m| m.eq_ignore_ascii_case("tls")) {
                    continue;
                }
                let mut obj = json!({
                    "type": "snell",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "version": wire,
                    "psk": non_empty(p.snell_psk.as_deref()).unwrap_or("")
                });
                if wire == 4 {
                    if let Some(m) = obfs {
                        obj["obfs_mode"] = json!(m);
                    }
                } else {
                    obj["userkey"] = json!(user.password);
                    if let Some(mode) = non_empty(p.snell_mode.as_deref()) {
                        obj["mode"] = json!(mode);
                    }
                }
                obj
            }
            InboundProtocol::Nw3
            | InboundProtocol::DokodemoDoor
            | InboundProtocol::TrustTunnel
            | InboundProtocol::Sudoku => {
                continue;
            }
        };
        proxy_tags.push(tag);
        node_outbounds.push(ob);
    }

    let mut selector_members = Vec::new();
    if !proxy_tags.is_empty() {
        selector_members.push(format!("{title}-auto"));
    } else {
        selector_members.push("direct".to_owned());
    }
    for label in info_labels {
        selector_members.push(label.clone());
        node_outbounds.push(json!({
            "type": "shadowsocks",
            "tag": label,
            "server": "127.0.0.1",
            "server_port": 1,
            "method": "aes-128-gcm",
            "password": "info"
        }));
    }
    selector_members.extend(proxy_tags.clone());
    if !proxy_tags.is_empty() {
        selector_members.push("direct".to_owned());
    }
    let active_detour = if proxy_tags.is_empty() {
        "direct"
    } else {
        title
    };

    let mut outbounds = vec![json!({
        "type": "selector",
        "tag": title,
        "outbounds": selector_members
    })];
    if !proxy_tags.is_empty() {
        outbounds.push(json!({
            "type": "urltest",
            "tag": format!("{title}-auto"),
            "outbounds": proxy_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m"
        }));
    }
    outbounds.extend(node_outbounds);
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let route = if is_global {
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": [
                { "ip_is_private": true, "outbound": "direct" },
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" }
            ],
            "final": title
        })
    } else {
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rule_set": [
                {
                    "tag": "geosite-ads",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ads-all.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-private",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-private.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-apple-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-apple@cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-microsoft-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-microsoft@cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-ai",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ai-!cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-google",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-google.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-github",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-github.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-telegram",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-telegram.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geosite-geolocation-!cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-geolocation-!cn.srs",
                    "download_detour": active_detour
                },
                {
                    "tag": "geoip-cn",
                    "type": "remote",
                    "format": "binary",
                    "url": "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
                    "download_detour": active_detour
                }
            ],
            "rules": [
                { "ip_is_private": true, "outbound": "direct" },
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "rule_set": ["geosite-ads"], "action": "reject" },
                { "rule_set": ["geosite-private", "geosite-apple-cn", "geosite-microsoft-cn", "geosite-cn"], "outbound": "direct" },
                { "rule_set": ["geosite-ai", "geosite-google", "geosite-github", "geosite-telegram", "geosite-geolocation-!cn"], "outbound": title },
                { "rule_set": ["geoip-cn"], "outbound": "direct" }
            ],
            "final": title
        })
    };

    let mut root = Map::new();
    root.insert(
        "dns".to_owned(),
        if is_global {
            json!({
                "servers": [
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": active_detour },
                    { "type": "udp", "tag": "dns-local", "server": "223.5.5.5" }
                ],
                "final": "dns-remote"
            })
        } else {
            json!({
                "servers": [
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": active_detour },
                    { "type": "udp", "tag": "dns-local", "server": "223.5.5.5" }
                ],
                "rules": [
                    { "rule_set": ["geosite-private", "geosite-apple-cn", "geosite-microsoft-cn", "geosite-cn"], "server": "dns-local" }
                ],
                "final": "dns-remote"
            })
        },
    );
    if !wg_endpoints.is_empty() {
        root.insert("endpoints".to_owned(), json!(wg_endpoints));
    }
    root.insert("outbounds".to_owned(), json!(outbounds));
    root.insert("route".to_owned(), route);

    serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_else(|_| "{}".to_owned()) + "\n"
}
