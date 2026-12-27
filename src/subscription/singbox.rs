//! sing-box JSON 订阅渲染（兼容 1.12+ WireGuard `endpoints[]` 与 `?compat=legacy`）。

use serde_json::{Map, Value, json};

use crate::models::{Inbound, InboundProtocol, Node, User};

use super::resolved::{ResolvedEndpoint, ResolvedTransport};
use super::{find_detour_inbound, non_empty, ss_client_password};

const GEOSITE_BASE: &str = "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/";
const RULE_SETS: &[(&str, &str)] = &[
    ("geosite-ads", "geosite-category-ads-all.srs"),
    ("geosite-private", "geosite-private.srs"),
    ("geosite-apple-cn", "geosite-apple@cn.srs"),
    ("geosite-microsoft-cn", "geosite-microsoft@cn.srs"),
    ("geosite-cn", "geosite-cn.srs"),
    ("geosite-ai", "geosite-category-ai-!cn.srs"),
    ("geosite-google", "geosite-google.srs"),
    ("geosite-github", "geosite-github.srs"),
    ("geosite-telegram", "geosite-telegram.srs"),
    ("geosite-geolocation-!cn", "geosite-geolocation-!cn.srs"),
    (
        "geoip-cn",
        "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs",
    ),
];

fn tls_obj(ep: &ResolvedEndpoint<'_>, sni: &str, with_ech: bool) -> Value {
    let mut tls = json!({
        "enabled": true,
        "server_name": sni,
        "insecure": ep.allow_insecure()
    });
    if with_ech && let Some(ech) = ep.ech_b64() {
        tls["ech"] = json!({
            "enabled": true,
            "config": [
                "-----BEGIN ECH CONFIGS-----",
                ech,
                "-----END ECH CONFIGS-----"
            ]
        });
    }
    tls
}

fn base_outbound(ep: &ResolvedEndpoint<'_>, typ: &str) -> Value {
    json!({
        "type": typ,
        "tag": ep.tag,
        "server": ep.host,
        "server_port": ep.port
    })
}

fn singbox_transport(ep: &ResolvedEndpoint<'_>, default_host: &str) -> Result<Option<Value>, ()> {
    match &ep.transport {
        ResolvedTransport::Raw => Ok(None),
        ResolvedTransport::Ws { path, host } => {
            let mut ws = json!({ "type": "ws", "path": path });
            if let Some(h) = host {
                ws["headers"] = json!({ "Host": h });
            }
            Ok(Some(ws))
        }
        ResolvedTransport::Grpc { service_name } => Ok(Some(
            json!({ "type": "grpc", "service_name": service_name }),
        )),
        ResolvedTransport::HttpUpgrade { path, host } => Ok(Some(json!({
            "type": "httpupgrade",
            "path": path,
            "host": host.unwrap_or(default_host)
        }))),
        ResolvedTransport::Http { path, hosts } => {
            let mut obj = json!({ "type": "http", "path": path });
            if !hosts.is_empty() {
                obj["host"] = json!(hosts);
            }
            Ok(Some(obj))
        }
        ResolvedTransport::Quic => Ok(Some(json!({ "type": "quic" }))),
        _ => Err(()),
    }
}

fn render_shadowtls_pair(
    ep: &ResolvedEndpoint<'_>,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
) -> Option<[Value; 2]> {
    let detour = find_detour_inbound(ep.node.id, ep.params.shadowtls_detour.as_deref(), endpoints)?;
    let stls_tag = format!("{}-stls", ep.tag);
    let inner = match detour.protocol {
        InboundProtocol::Shadowsocks => {
            let (method, password) = ss_client_password(user, detour);
            json!({ "type": "shadowsocks", "tag": ep.tag, "method": method, "password": password, "detour": stls_tag })
        }
        InboundProtocol::Socks5 | InboundProtocol::Mixed => {
            json!({ "type": "socks", "tag": ep.tag, "username": user.username, "password": user.password, "detour": stls_tag })
        }
        InboundProtocol::VmessWs => {
            json!({ "type": "vmess", "tag": ep.tag, "uuid": user.uuid, "security": "auto", "detour": stls_tag })
        }
        _ => return None,
    };
    let stls = json!({
        "type": "shadowtls",
        "tag": stls_tag,
        "server": ep.host,
        "server_port": ep.port,
        "version": 3,
        "password": user.password,
        "tls": {
            "enabled": true,
            "server_name": ep.shadowtls_handshake(),
            "utls": { "enabled": true, "fingerprint": "chrome" }
        }
    });
    Some([stls, inner])
}

fn render_singbox_outbound(
    ep: &ResolvedEndpoint<'_>,
    user: &User,
    all_users: &[User],
) -> Option<Value> {
    let p = ep.params;
    let obj = match ep.protocol {
        InboundProtocol::VlessReality | InboundProtocol::VlessTls => {
            let is_reality = ep.protocol == InboundProtocol::VlessReality;
            let sni = if is_reality {
                ep.reality_sni()
            } else {
                ep.tls_sni()
            };
            let transport = singbox_transport(ep, sni).ok()?;
            let mut ob = base_outbound(ep, "vless");
            ob["uuid"] = json!(user.uuid);
            ob["tls"] = if is_reality {
                json!({
                    "enabled": true,
                    "server_name": sni,
                    "utls": { "enabled": true, "fingerprint": "chrome" },
                    "reality": {
                        "enabled": true,
                        "public_key": ep.reality_public_key(),
                        "short_id": ep.reality_short_id()
                    }
                })
            } else {
                tls_obj(ep, sni, true)
            };
            if let Some(enc_str) = ep.vless_encryption() {
                ob["encryption"] = json!(enc_str);
            }
            if let Some(tr) = transport {
                ob["transport"] = tr;
            } else if let Some(flow) = ep.vless_flow() {
                ob["flow"] = json!(flow);
            }
            ob
        }
        InboundProtocol::TrojanTls => {
            let sni = ep.tls_sni();
            let transport = singbox_transport(ep, sni).ok()?;
            let mut ob = base_outbound(ep, "trojan");
            ob["password"] = json!(user.password);
            ob["tls"] = tls_obj(ep, sni, true);
            if let Some(tr) = transport {
                ob["transport"] = tr;
            }
            ob
        }
        InboundProtocol::Hysteria2 => {
            if ep.hy2_is_gecko() {
                return None;
            }
            let mut ob = base_outbound(ep, "hysteria2");
            ob["password"] = json!(user.password);
            ob["tls"] = tls_obj(ep, ep.tls_sni(), true);
            if let Some((_, pass)) = ep.hy2_obfs() {
                ob["obfs"] = json!({ "type": "salamander", "password": pass });
            }
            if let Some(up) = ep.up_mbps() {
                ob["up_mbps"] = json!(up);
            }
            if let Some(down) = ep.down_mbps() {
                ob["down_mbps"] = json!(down);
            }
            if let Some((ports, interval)) = ep.hy2_ports() {
                let sb_ports: Vec<String> = ports
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|seg| seg.replace('-', ":"))
                    .collect();
                if !sb_ports.is_empty() {
                    ob["server_ports"] = json!(sb_ports);
                    ob["hop_interval"] = json!(format!("{interval}s"));
                }
            }
            ob
        }
        InboundProtocol::Tuic => {
            let mut tls = tls_obj(ep, ep.tls_sni(), true);
            tls["alpn"] = json!(ep.tuic_alpn());
            let mut ob = base_outbound(ep, "tuic");
            ob["uuid"] = json!(user.uuid);
            ob["password"] = json!(user.password);
            ob["congestion_control"] = json!(ep.tuic_cc());
            ob["udp_relay_mode"] = json!("native");
            ob["tls"] = tls;
            if p.zero_rtt_handshake == Some(true) {
                ob["zero_rtt_handshake"] = json!(true);
            }
            ob
        }
        InboundProtocol::Shadowsocks => {
            let (method, password) = ep.ss_password(user);
            let mut ob = base_outbound(ep, "shadowsocks");
            ob["method"] = json!(method);
            ob["password"] = json!(password);
            ob
        }
        InboundProtocol::Wireguard => {
            if p.wg_amnezia.is_some() {
                return None;
            }
            let mut ob = base_outbound(ep, "wireguard");
            ob["local_address"] = json!([ep.wg_client_ip(user, all_users)]);
            ob["private_key"] = json!(user.wg_private_key);
            ob["peer_public_key"] = json!(p.wg_public_key.as_deref().unwrap_or(""));
            ob["mtu"] = json!(p.wg_mtu.unwrap_or(1420));
            ob
        }
        InboundProtocol::AnyTls => {
            let mut ob = base_outbound(ep, "anytls");
            ob["password"] = json!(user.password);
            ob["tls"] = tls_obj(ep, ep.tls_sni(), true);
            ob
        }
        InboundProtocol::VmessWs => {
            let transport = singbox_transport(ep, ep.host).ok()?;
            let mut ob = base_outbound(ep, "vmess");
            ob["uuid"] = json!(user.uuid);
            ob["security"] = json!("auto");
            if let Some(enc) = ep.packet_encoding() {
                ob["packet_encoding"] = json!(enc);
            }
            if let Some(tr) = transport {
                ob["transport"] = tr;
            }
            if ep.optional_tls() {
                ob["tls"] = tls_obj(ep, ep.tls_sni(), true);
            }
            ob
        }
        InboundProtocol::Socks5 | InboundProtocol::Mixed | InboundProtocol::Http => {
            let typ = if ep.protocol == InboundProtocol::Http {
                "http"
            } else {
                "socks"
            };
            let mut ob = base_outbound(ep, typ);
            ob["username"] = json!(user.username);
            ob["password"] = json!(user.password);
            if ep.optional_tls() {
                ob["tls"] = tls_obj(ep, ep.tls_sni(), false);
            }
            ob
        }
        InboundProtocol::Naive => {
            let mut ob = base_outbound(ep, "naive");
            ob["username"] = json!(user.username);
            ob["password"] = json!(user.password);
            ob["tls"] = tls_obj(ep, ep.tls_sni(), true);
            if p.naive_h3 {
                ob["quic"] = json!(true);
            }
            ob
        }
        InboundProtocol::Snell => {
            let ver = p.snell_version.unwrap_or(6);
            if !(4..=6).contains(&ver) {
                return None;
            }
            let wire = if (4..=5).contains(&ver) { 4 } else { 6 };
            let obfs = non_empty(p.snell_obfs_mode.as_deref());
            if wire == 4 && obfs.is_some_and(|m| m.eq_ignore_ascii_case("tls")) {
                return None;
            }
            let mut ob = base_outbound(ep, "snell");
            ob["version"] = json!(wire);
            ob["psk"] = json!(non_empty(p.snell_psk.as_deref()).unwrap_or(""));
            if wire == 4 {
                if let Some(m) = obfs {
                    ob["obfs_mode"] = json!(m);
                }
            } else {
                ob["userkey"] = json!(user.password);
                if let Some(mode) = non_empty(p.snell_mode.as_deref()) {
                    ob["mode"] = json!(mode);
                }
            }
            ob
        }
        InboundProtocol::ShadowTls
        | InboundProtocol::Nw3
        | InboundProtocol::DokodemoDoor
        | InboundProtocol::TrustTunnel
        | InboundProtocol::Sudoku => return None,
    };
    Some(obj)
}

fn build_dns_and_route(is_global: bool, title: &str, active_detour: &str) -> (Value, Value) {
    let servers = json!([
        { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": active_detour },
        { "type": "udp", "tag": "dns-local", "server": "223.5.5.5" }
    ]);
    if is_global {
        return (
            json!({ "servers": servers, "final": "dns-remote" }),
            json!({
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-local",
                "rules": [
                    { "ip_is_private": true, "outbound": "direct" },
                    { "action": "sniff" },
                    { "protocol": "dns", "action": "hijack-dns" }
                ],
                "final": title
            }),
        );
    }
    let rule_set: Vec<Value> = RULE_SETS
        .iter()
        .map(|(tag, path)| {
            let url = if path.starts_with("https://") {
                (*path).to_owned()
            } else {
                format!("{GEOSITE_BASE}{path}")
            };
            json!({
                "tag": tag,
                "type": "remote",
                "format": "binary",
                "url": url,
                "download_detour": active_detour
            })
        })
        .collect();
    let dns = json!({
        "servers": servers,
        "rules": [{ "rule_set": ["geosite-private", "geosite-apple-cn", "geosite-microsoft-cn", "geosite-cn"], "server": "dns-local" }],
        "final": "dns-remote"
    });
    let route = json!({
        "auto_detect_interface": true,
        "default_domain_resolver": "dns-local",
        "rule_set": rule_set,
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
    });
    (dns, route)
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
    render_singbox_json_counted(
        title,
        route_mode,
        legacy_wg,
        info_labels,
        user,
        endpoints,
        all_users,
    )
    .0
}

pub(super) fn render_singbox_json_counted(
    title: &str,
    route_mode: &str,
    legacy_wg: bool,
    info_labels: &[String],
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> (String, usize) {
    let is_global = route_mode.eq_ignore_ascii_case("global");
    let mut proxy_tags = Vec::new();
    let mut node_outbounds = Vec::new();
    let mut wg_endpoints = Vec::new();

    for (node, inbound) in endpoints {
        let ep = ResolvedEndpoint::new(node, inbound);
        if ep.protocol == InboundProtocol::Wireguard && !legacy_wg {
            if ep.params.wg_amnezia.is_some() {
                continue;
            }
            wg_endpoints.push(json!({
                "type": "wireguard",
                "tag": ep.tag,
                "address": [ep.wg_client_ip(user, all_users)],
                "private_key": user.wg_private_key,
                "mtu": ep.params.wg_mtu.unwrap_or(1420),
                "peers": [{
                    "address": ep.host,
                    "port": ep.port,
                    "public_key": ep.params.wg_public_key.as_deref().unwrap_or(""),
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "persistent_keepalive_interval": 25
                }]
            }));
            proxy_tags.push(ep.tag);
        } else if ep.protocol == InboundProtocol::ShadowTls {
            if let Some([stls, inner]) = render_shadowtls_pair(&ep, user, endpoints) {
                node_outbounds.push(stls);
                proxy_tags.push(ep.tag);
                node_outbounds.push(inner);
            }
        } else if let Some(ob) = render_singbox_outbound(&ep, user, all_users) {
            proxy_tags.push(ep.tag);
            node_outbounds.push(ob);
        }
    }

    let rendered_count = proxy_tags.len();
    let mut selector_members = vec![if proxy_tags.is_empty() {
        "direct".to_owned()
    } else {
        format!("{title}-auto")
    }];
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

    let mut outbounds =
        vec![json!({ "type": "selector", "tag": title, "outbounds": selector_members })];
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

    let (dns, route) = build_dns_and_route(is_global, title, active_detour);
    let mut root = Map::new();
    root.insert("dns".into(), dns);
    if !wg_endpoints.is_empty() {
        root.insert("endpoints".into(), json!(wg_endpoints));
    }
    root.insert("outbounds".into(), json!(outbounds));
    root.insert("route".into(), route);
    (
        serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_else(|_| "{}".to_owned())
            + "\n",
        rendered_count,
    )
}
