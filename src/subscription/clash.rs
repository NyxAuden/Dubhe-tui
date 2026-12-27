//! Clash / Mihomo YAML 订阅与规则模板渲染。

use crate::compiler::{effective_transport_kind, wireguard_client_ip};
use crate::models::{Inbound, InboundProtocol, Node, User};

use super::{
    append_clash_ech, find_detour_inbound, grpc_service_name, has_optional_tls, non_empty,
    proxy_display_name, ss_client_password,
};

pub(super) fn yaml_quote(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => escaped.push(' '),
            c => escaped.push(c),
        }
    }
    format!("\"{escaped}\"")
}

/// 为 Clash/Mihomo 追加正交传输层配置；若客户端不支持该传输层则返回 `false` 跳过该节点。
fn append_clash_transport(
    block: &mut String,
    inbound: &Inbound,
    default_host: &str,
    legacy: bool,
) -> bool {
    let p = &inbound.params;
    match effective_transport_kind(inbound).as_deref() {
        None => {
            block.push_str("    network: tcp\n");
            true
        }
        Some("ws") => {
            let ws_path = non_empty(p.ws_path.as_deref()).unwrap_or("/ws");
            block.push_str("    network: ws\n");
            block.push_str("    ws-opts:\n");
            block.push_str(&format!("      path: {}\n", yaml_quote(ws_path)));
            if let Some(ws_host) = non_empty(p.ws_host.as_deref()) {
                block.push_str("      headers:\n");
                block.push_str(&format!("        Host: {}\n", yaml_quote(ws_host)));
            }
            true
        }
        Some("grpc") => {
            let svc = grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
            block.push_str("    network: grpc\n");
            block.push_str("    grpc-opts:\n");
            block.push_str(&format!("      grpc-service-name: {}\n", yaml_quote(&svc)));
            true
        }
        Some("httpupgrade") => {
            let path = non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade");
            let host = non_empty(p.httpupgrade_host.as_deref()).unwrap_or(default_host);
            block.push_str("    network: ws\n");
            block.push_str("    ws-opts:\n");
            block.push_str(&format!("      path: {}\n", yaml_quote(path)));
            block.push_str("      v2ray-http-upgrade: true\n");
            block.push_str("      headers:\n");
            block.push_str(&format!("        Host: {}\n", yaml_quote(host)));
            true
        }
        Some("xhttp") if !legacy && !p.xhttp_h3 => {
            let path = non_empty(p.xhttp_path.as_deref()).unwrap_or("/xhttp");
            let mode = non_empty(p.xhttp_mode.as_deref()).unwrap_or("auto");
            block.push_str("    network: xhttp\n");
            block.push_str("    xhttp-opts:\n");
            block.push_str(&format!("      path: {}\n", yaml_quote(path)));
            block.push_str(&format!("      mode: {}\n", yaml_quote(mode)));
            if let Some(host) = non_empty(p.xhttp_host.as_deref()) {
                block.push_str(&format!("      host: {}\n", yaml_quote(host)));
            }
            if p.xhttp_no_sse_header {
                block.push_str("      no-sse-header: true\n");
            }
            if let Some(pad) = non_empty(p.xhttp_x_padding_bytes.as_deref()) {
                block.push_str(&format!("      x-padding-bytes: {}\n", yaml_quote(pad)));
            }
            if let Some(max_post) = p.xhttp_sc_max_each_post_bytes.filter(|v| *v > 0) {
                block.push_str(&format!("      sc-max-each-post-bytes: {max_post}\n"));
            }
            true
        }
        Some("kcp")
            if non_empty(p.kcp_header.as_deref())
                .is_none_or(|h| h.eq_ignore_ascii_case("none"))
                && non_empty(p.kcp_seed.as_deref()).is_none() =>
        {
            block.push_str("    network: mkcp\n");
            true
        }
        Some("http") => {
            let path = non_empty(p.http_path.as_deref()).unwrap_or("/");
            block.push_str("    network: http\n");
            block.push_str("    http-opts:\n");
            block.push_str("      path:\n");
            block.push_str(&format!("        - {}\n", yaml_quote(path)));
            if !p.http_hosts.is_empty() {
                block.push_str("      headers:\n");
                block.push_str("        Host:\n");
                for h in &p.http_hosts {
                    block.push_str(&format!("          - {}\n", yaml_quote(h)));
                }
            }
            true
        }
        Some(_) => false,
    }
}

pub fn render_clash_yaml(
    title: &str,
    route_mode: &str,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_clash_yaml_with_compat(title, route_mode, false, user, endpoints, all_users)
}

pub fn render_clash_yaml_with_compat(
    title: &str,
    route_mode: &str,
    legacy: bool,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_clash_yaml_full(title, route_mode, legacy, &[], user, endpoints, all_users)
}

pub fn render_clash_yaml_full(
    title: &str,
    route_mode: &str,
    legacy: bool,
    info_labels: &[String],
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    let is_global = route_mode.eq_ignore_ascii_case("global");
    // 清理可能破坏 Clash 规则逗号分隔或 DNS `#策略组` 语法的控制字符
    let safe_title: String = title
        .chars()
        .filter(|c| !matches!(c, ',' | '#' | '\r' | '\n'))
        .collect();
    let safe_title = safe_title.trim();
    let safe_title = if safe_title.is_empty() {
        "Dubhe"
    } else {
        safe_title
    };
    let select_group = format!("{safe_title}-选择");
    let auto_group = format!("{safe_title}-自动");
    let mut y = String::new();
    y.push_str("mixed-port: 7890\n");
    y.push_str("allow-lan: false\n");
    y.push_str(&format!(
        "mode: {}\n",
        if is_global { "global" } else { "rule" }
    ));
    y.push_str("log-level: info\n");
    y.push_str("ipv6: true\n");
    y.push_str("unified-delay: true\n");
    y.push_str("tcp-concurrent: true\n");
    y.push_str("keep-alive-interval: 60\n");
    y.push_str("find-process-mode: strict\n\n");
    y.push_str("profile:\n");
    y.push_str("  store-selected: true\n");
    y.push_str("  store-fake-ip: true\n\n");
    // 吸收 AIsouler/MyClash 防 DNS 泄露与零污染架构（兼容 Mihomo / Clash Verge Rev / FlClash）
    y.push_str("dns:\n");
    y.push_str("  enable: true\n");
    y.push_str("  ipv6: true\n");
    y.push_str("  use-hosts: true\n");
    y.push_str("  use-system-hosts: true\n");
    y.push_str("  cache-algorithm: arc\n");
    y.push_str("  enhanced-mode: fake-ip\n");
    y.push_str("  fake-ip-range: 198.18.0.1/16\n");
    if !is_global {
        y.push_str("  fake-ip-filter:\n");
        y.push_str("    - \"rule-set:private\"\n");
        y.push_str("    - \"rule-set:fakeip-filter\"\n");
        y.push_str("    - \"rule-set:games-cn\"\n");
        y.push_str("    - \"rule-set:apple-cn\"\n");
        y.push_str("    - \"rule-set:microsoft-cn\"\n");
        y.push_str("    - \"rule-set:cn\"\n");
    } else {
        y.push_str("  fake-ip-filter:\n");
        y.push_str("    - \"*.lan\"\n");
        y.push_str("    - \"*.local\"\n");
        y.push_str("    - \"+.stun.*.*\"\n");
        y.push_str("    - \"time.*.com\"\n");
    }
    y.push_str("  default-nameserver:\n");
    y.push_str("    - 223.5.5.5\n");
    y.push_str("    - 119.29.29.29\n");
    y.push_str("  proxy-server-nameserver:\n");
    y.push_str("    - \"223.5.5.5#DIRECT\"\n");
    y.push_str("    - \"119.29.29.29#DIRECT\"\n");
    y.push_str("    - \"https://doh.pub/dns-query#DIRECT\"\n");
    y.push_str("  direct-nameserver:\n");
    y.push_str("    - \"223.5.5.5#DIRECT\"\n");
    y.push_str("    - \"119.29.29.29#DIRECT\"\n");
    y.push_str("  direct-nameserver-follow-policy: true\n");
    y.push_str("  nameserver:\n");
    y.push_str(&format!(
        "    - {}\n",
        yaml_quote(&format!("1.1.1.1#{select_group}"))
    ));
    y.push_str(&format!(
        "    - {}\n",
        yaml_quote(&format!("https://dns.google/dns-query#{select_group}"))
    ));
    if !is_global {
        y.push_str("  nameserver-policy:\n");
        y.push_str("    \"rule-set:private\": system\n");
        for rs in ["games-cn", "apple-cn", "microsoft-cn", "cn"] {
            y.push_str(&format!("    \"rule-set:{rs}\":\n"));
            y.push_str("      - \"223.5.5.5#DIRECT\"\n");
            y.push_str("      - \"119.29.29.29#DIRECT\"\n");
        }
    }
    y.push_str("\nhosts:\n");
    y.push_str("  \"doh.pub\": [1.12.12.12, 120.53.53.53]\n");
    y.push_str("  \"dns.google\": [8.8.8.8, 8.8.4.4]\n");
    y.push_str("  \"services.googleapis.cn\": services.googleapis.com\n");
    y.push_str("  \"+.mcdn.bilivideo.com\": [0.0.0.0]\n");
    y.push_str("  \"+.mcdn.bilivideo.cn\": [0.0.0.0]\n\n");
    y.push_str("sniffer:\n");
    y.push_str("  enable: true\n");
    y.push_str("  force-dns-mapping: true\n");
    y.push_str("  parse-pure-ip: true\n");
    y.push_str("  sniff:\n");
    y.push_str("    HTTP:\n");
    y.push_str("      ports: [80, 8080-8880]\n");
    y.push_str("      override-destination: true\n");
    y.push_str("    TLS:\n");
    y.push_str("      ports: [443, 8443]\n");
    y.push_str("    QUIC:\n");
    y.push_str("      ports: [443, 8443]\n");
    y.push_str("  skip-domain:\n");
    y.push_str("    - \"Mijia Cloud\"\n");
    y.push_str("    - \"+.push.apple.com\"\n\n");
    y.push_str("proxies:\n");

    for label in info_labels {
        y.push_str(&format!("  - name: {}\n", yaml_quote(label)));
        y.push_str("    type: ss\n");
        y.push_str("    server: \"127.0.0.1\"\n");
        y.push_str("    port: 1\n");
        y.push_str("    cipher: \"aes-128-gcm\"\n");
        y.push_str("    password: \"info\"\n");
        y.push_str("    udp: false\n");
    }

    let mut names = Vec::new();
    for (node, inbound) in endpoints {
        let name = proxy_display_name(node, inbound);
        let p = &inbound.params;
        let port = inbound.client_port();
        let host = &node.public_host;
        let transport_kind = effective_transport_kind(inbound);

        let mut block = String::new();
        let included = match inbound.protocol {
            InboundProtocol::VlessReality => {
                let vless_enc = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"));
                if legacy && vless_enc.is_some() {
                    false
                } else {
                    let sni = non_empty(p.reality_server_name.as_deref())
                        .or_else(|| non_empty(p.reality_target.as_deref()))
                        .unwrap_or("aws.amazon.com");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: vless\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                    if let Some(enc_str) = vless_enc {
                        block.push_str(&format!("    encryption: {}\n", yaml_quote(enc_str)));
                    }
                    block.push_str("    udp: true\n");
                    block.push_str("    tls: true\n");
                    let ok = append_clash_transport(&mut block, inbound, sni, legacy);
                    if ok {
                        if transport_kind.is_none() {
                            block.push_str(&format!(
                                "    flow: {}\n",
                                yaml_quote(
                                    non_empty(p.vless_flow.as_deref())
                                        .unwrap_or("xtls-rprx-vision")
                                )
                            ));
                        }
                        block.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                        block.push_str("    client-fingerprint: chrome\n");
                        block.push_str("    reality-opts:\n");
                        block.push_str(&format!(
                            "      public-key: {}\n",
                            yaml_quote(p.reality_public_key.as_deref().unwrap_or(""))
                        ));
                        block.push_str(&format!(
                            "      short-id: {}\n",
                            yaml_quote(p.reality_short_id.as_deref().unwrap_or(""))
                        ));
                        if !legacy && let Some(pqv) = non_empty(p.reality_mldsa65_verify.as_deref())
                        {
                            block.push_str(&format!("      mldsa65-verify: {}\n", yaml_quote(pqv)));
                        }
                    }
                    ok
                }
            }
            InboundProtocol::VlessTls => {
                let vless_enc = non_empty(p.vless_encryption.as_deref())
                    .filter(|e| !e.eq_ignore_ascii_case("none"));
                if legacy && vless_enc.is_some() {
                    false
                } else {
                    let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: vless\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                    if let Some(enc_str) = vless_enc {
                        block.push_str(&format!("    encryption: {}\n", yaml_quote(enc_str)));
                    }
                    block.push_str("    udp: true\n");
                    block.push_str("    tls: true\n");
                    block.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    if !legacy {
                        append_clash_ech(&mut block, inbound);
                    }
                    if transport_kind.is_none() {
                        block.push_str(&format!(
                            "    flow: {}\n",
                            yaml_quote(
                                non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision")
                            )
                        ));
                        true
                    } else {
                        append_clash_transport(&mut block, inbound, sni, legacy)
                    }
                }
            }
            InboundProtocol::TrojanTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: trojan\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                block.push_str("    udp: true\n");
                block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                if !legacy {
                    append_clash_ech(&mut block, inbound);
                }
                if transport_kind.is_some() {
                    append_clash_transport(&mut block, inbound, sni, legacy)
                } else {
                    true
                }
            }
            InboundProtocol::Hysteria2 => {
                let obfs_pass = non_empty(p.obfs_password.as_deref());
                let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                if legacy && obfs_pass.is_some() && obfs_kind.eq_ignore_ascii_case("gecko") {
                    false
                } else {
                    let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: hysteria2\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                    block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    if !legacy {
                        append_clash_ech(&mut block, inbound);
                    }
                    if let Some(obfs) = obfs_pass {
                        block.push_str(&format!("    obfs: {}\n", yaml_quote(obfs_kind)));
                        block.push_str(&format!("    obfs-password: {}\n", yaml_quote(obfs)));
                        if obfs_kind.eq_ignore_ascii_case("gecko") {
                            if let Some(min) = p.gecko_min_packet_size {
                                block.push_str(&format!("    obfs-min-packet-size: {min}\n"));
                            }
                            if let Some(max) = p.gecko_max_packet_size {
                                block.push_str(&format!("    obfs-max-packet-size: {max}\n"));
                            }
                        }
                    }
                    if let Some(up) = p.up_mbps.filter(|v| *v > 0) {
                        block.push_str(&format!("    up: \"{up} Mbps\"\n"));
                    }
                    if let Some(down) = p.down_mbps.filter(|v| *v > 0) {
                        block.push_str(&format!("    down: \"{down} Mbps\"\n"));
                    }
                    if let Some(ports) = non_empty(p.hy2_ports.as_deref()) {
                        block.push_str(&format!("    ports: {}\n", yaml_quote(ports)));
                        let interval = p.hy2_hop_interval.filter(|v| *v > 0).unwrap_or(30);
                        block.push_str(&format!("    hop-interval: {interval}\n"));
                    }
                    true
                }
            }
            InboundProtocol::Tuic => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                let cc = non_empty(p.congestion_control.as_deref()).unwrap_or("bbr");
                let alpn_list = if p.tuic_alpn.is_empty() {
                    vec!["h3".to_owned()]
                } else {
                    p.tuic_alpn.clone()
                };
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: tuic\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                let alpn_quoted: Vec<String> = alpn_list.iter().map(|a| yaml_quote(a)).collect();
                block.push_str(&format!("    alpn: [{}]\n", alpn_quoted.join(", ")));
                block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                block.push_str(&format!("    congestion-controller: {}\n", yaml_quote(cc)));
                block.push_str("    udp-relay-mode: native\n");
                if p.zero_rtt_handshake == Some(true) {
                    block.push_str("    reduce-rtt: true\n");
                }
                block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                if !legacy {
                    append_clash_ech(&mut block, inbound);
                }
                true
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: ss\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    cipher: {}\n", yaml_quote(&method)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&password)));
                block.push_str("    udp: true\n");
                true
            }
            InboundProtocol::Wireguard => {
                if legacy && p.wg_amnezia.is_some() {
                    false
                } else {
                    let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
                    let ip = wireguard_client_ip(subnet, user.id, all_users)
                        .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
                    let ip_only = ip.split('/').next().unwrap_or("10.88.0.2");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: wireguard\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    ip: {}\n", yaml_quote(ip_only)));
                    block.push_str(&format!(
                        "    private-key: {}\n",
                        yaml_quote(&user.wg_private_key)
                    ));
                    block.push_str(&format!(
                        "    public-key: {}\n",
                        yaml_quote(p.wg_public_key.as_deref().unwrap_or(""))
                    ));
                    block.push_str(&format!("    mtu: {}\n", p.wg_mtu.unwrap_or(1420)));
                    block.push_str("    allowed-ips: ['0.0.0.0/0']\n");
                    block.push_str("    remote-dns-resolve: true\n");
                    if let Some(awg) = &p.wg_amnezia {
                        block.push_str("    amnezia-wg-option:\n");
                        if awg.is_v2() {
                            block.push_str("      version: 2\n");
                        }
                        block.push_str(&format!("      jc: {}\n", awg.jc));
                        block.push_str(&format!("      jmin: {}\n", awg.jmin));
                        block.push_str(&format!("      jmax: {}\n", awg.jmax));
                        block.push_str(&format!("      s1: {}\n", awg.s1));
                        block.push_str(&format!("      s2: {}\n", awg.s2));
                        if awg.s3 > 0 {
                            block.push_str(&format!("      s3: {}\n", awg.s3));
                        }
                        if awg.s4 > 0 {
                            block.push_str(&format!("      s4: {}\n", awg.s4));
                        }
                        for (k, h) in [
                            ("h1", &awg.h1),
                            ("h2", &awg.h2),
                            ("h3", &awg.h3),
                            ("h4", &awg.h4),
                        ] {
                            match h {
                                crate::models::AmneziaHeaderSpec::Single(v) => {
                                    block.push_str(&format!("      {k}: {v}\n"));
                                }
                                crate::models::AmneziaHeaderSpec::Range(s) => {
                                    block.push_str(&format!(
                                        "      {k}: {}\n",
                                        yaml_quote(s.trim())
                                    ));
                                }
                            }
                        }
                        for (k, v) in [
                            ("i1", &awg.i1),
                            ("i2", &awg.i2),
                            ("i3", &awg.i3),
                            ("i4", &awg.i4),
                            ("i5", &awg.i5),
                        ] {
                            if let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                block.push_str(&format!("      {k}: {}\n", yaml_quote(s)));
                            }
                        }
                    }
                    block.push_str("    udp: true\n");
                    true
                }
            }
            InboundProtocol::AnyTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: anytls\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                if !legacy {
                    append_clash_ech(&mut block, inbound);
                }
                block.push_str("    udp: true\n");
                true
            }
            InboundProtocol::VmessWs => {
                let has_tls = has_optional_tls(inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: vmess\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    uuid: {}\n", yaml_quote(&user.uuid)));
                block.push_str("    alterId: 0\n");
                block.push_str("    cipher: auto\n");
                if p.packetaddr {
                    block.push_str("    packet-encoding: \"packetaddr\"\n");
                } else if p.xudp == Some(true) {
                    block.push_str("    packet-encoding: \"xudp\"\n");
                }
                block.push_str("    udp: true\n");
                block.push_str(&format!("    tls: {has_tls}\n"));
                if has_tls {
                    if let Some(sni) = non_empty(p.sni.as_deref()) {
                        block.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                    }
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    if !legacy {
                        append_clash_ech(&mut block, inbound);
                    }
                }
                append_clash_transport(&mut block, inbound, host, legacy)
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => {
                let has_tls = has_optional_tls(inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: socks5\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    username: {}\n", yaml_quote(&user.username)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                if has_tls {
                    block.push_str("    tls: true\n");
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                }
                block.push_str("    udp: true\n");
                true
            }
            InboundProtocol::Http => {
                let has_tls = has_optional_tls(inbound);
                block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                block.push_str("    type: http\n");
                block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                block.push_str(&format!("    port: {port}\n"));
                block.push_str(&format!("    username: {}\n", yaml_quote(&user.username)));
                block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                if has_tls {
                    block.push_str("    tls: true\n");
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                }
                true
            }
            InboundProtocol::Snell => {
                // Mihomo v1.19.35 正式支持 Snell v1..v6（v6 支持 per-user userkey 与 mode，禁用 simple-obfs）；
                // 旧版 Clash Meta（?compat=legacy）仅支持到 Snell v5。
                let ver = p.snell_version.unwrap_or(6);
                let max_ver = if legacy { 5 } else { 6 };
                if ver == 0 || ver > max_ver {
                    false
                } else {
                    let psk = non_empty(p.snell_psk.as_deref()).unwrap_or("");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: snell\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    psk: {}\n", yaml_quote(psk)));
                    block.push_str(&format!("    version: {ver}\n"));
                    if ver == 6 {
                        block.push_str(&format!("    userkey: {}\n", yaml_quote(&user.password)));
                        if let Some(mode) = non_empty(p.snell_mode.as_deref()) {
                            block.push_str(&format!("    mode: {}\n", yaml_quote(mode)));
                        }
                    } else if let Some(obfs) =
                        non_empty(p.snell_obfs_mode.as_deref()).filter(|m| *m != "none")
                    {
                        block.push_str("    obfs-opts:\n");
                        block.push_str(&format!("      mode: {}\n", yaml_quote(obfs)));
                        if let Some(sni) = non_empty(p.sni.as_deref()) {
                            block.push_str(&format!("      host: {}\n", yaml_quote(sni)));
                        }
                    }
                    block.push_str("    udp: true\n");
                    true
                }
            }
            InboundProtocol::ShadowTls => {
                // Mihomo 通过 `type: ss` + `plugin: shadow-tls` 承载 ShadowTLS v3 → Shadowsocks 链路。
                if let Some(detour) =
                    find_detour_inbound(node.id, p.shadowtls_detour.as_deref(), endpoints)
                        .filter(|ib| ib.protocol == InboundProtocol::Shadowsocks)
                {
                    let (method, ss_pass) = ss_client_password(user, detour);
                    let hs = non_empty(p.shadowtls_handshake_server.as_deref())
                        .unwrap_or("aws.amazon.com");
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: ss\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    cipher: {}\n", yaml_quote(&method)));
                    block.push_str(&format!("    password: {}\n", yaml_quote(&ss_pass)));
                    block.push_str("    plugin: shadow-tls\n");
                    block.push_str("    plugin-opts:\n");
                    block.push_str(&format!("      host: {}\n", yaml_quote(hs)));
                    block.push_str(&format!("      password: {}\n", yaml_quote(&user.password)));
                    block.push_str("      version: 3\n");
                    block.push_str("      client-fingerprint: chrome\n");
                    block.push_str("    udp: true\n");
                    true
                } else {
                    false
                }
            }
            InboundProtocol::TrustTunnel => {
                // Mihomo v1.19+ 原生支持 TrustTunnel；旧版 Clash Meta（?compat=legacy）不识别该类型。
                if legacy {
                    false
                } else {
                    let sni = non_empty(p.sni.as_deref()).unwrap_or(host);
                    let alpn = if p.tt_h3 { "h3" } else { "h2" };
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: trusttunnel\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    username: {}\n", yaml_quote(&user.username)));
                    block.push_str(&format!("    password: {}\n", yaml_quote(&user.password)));
                    block.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    block.push_str(&format!("    skip-cert-verify: {}\n", p.allow_insecure));
                    block.push_str("    udp: true\n");
                    block.push_str("    health-check: true\n");
                    block.push_str(&format!("    quic: {}\n", p.tt_h3));
                    block.push_str(&format!("    alpn: [{}]\n", yaml_quote(alpn)));
                    append_clash_ech(&mut block, inbound);
                    true
                }
            }
            InboundProtocol::Sudoku => {
                // Mihomo v1.19+ 原生支持 Sudoku；旧版 Clash Meta（?compat=legacy）不识别该类型。
                let key = p.effective_sudoku_client_key().unwrap_or("");
                if legacy || key.is_empty() {
                    false
                } else {
                    let aead = non_empty(p.sudoku_aead.as_deref()).unwrap_or("chacha20-poly1305");
                    let (pad_min, pad_max) = p.effective_sudoku_padding();
                    let table_type =
                        non_empty(p.sudoku_table_type.as_deref()).unwrap_or("prefer_entropy");
                    let pure_downlink = p.sudoku_pure_downlink.unwrap_or(true);
                    let hm_mode = non_empty(p.sudoku_httpmask_mode.as_deref()).unwrap_or("legacy");
                    let hm_tls = p.sudoku_httpmask_tls || has_optional_tls(inbound);
                    let hm_host = non_empty(p.sudoku_httpmask_host.as_deref()).or_else(|| {
                        if hm_tls {
                            non_empty(p.sni.as_deref())
                        } else {
                            None
                        }
                    });
                    block.push_str(&format!("  - name: {}\n", yaml_quote(&name)));
                    block.push_str("    type: sudoku\n");
                    block.push_str(&format!("    server: {}\n", yaml_quote(host)));
                    block.push_str(&format!("    port: {port}\n"));
                    block.push_str(&format!("    key: {}\n", yaml_quote(key)));
                    block.push_str(&format!("    aead-method: {}\n", yaml_quote(aead)));
                    block.push_str(&format!("    padding-min: {pad_min}\n"));
                    block.push_str(&format!("    padding-max: {pad_max}\n"));
                    block.push_str(&format!("    table-type: {}\n", yaml_quote(table_type)));
                    if let Some(custom_table) = non_empty(p.sudoku_custom_table.as_deref()) {
                        block
                            .push_str(&format!("    custom-table: {}\n", yaml_quote(custom_table)));
                    }
                    block.push_str(&format!("    enable-pure-downlink: {pure_downlink}\n"));
                    block.push_str("    udp: true\n");
                    if p.sudoku_httpmask_disable {
                        block.push_str("    httpmask:\n");
                        block.push_str("      disable: true\n");
                        if let Some(mux) = non_empty(p.sudoku_multiplex.as_deref())
                            .filter(|m| !m.eq_ignore_ascii_case("off"))
                        {
                            block.push_str(&format!("    multiplex: {}\n", yaml_quote(mux)));
                        }
                    } else {
                        block.push_str("    httpmask:\n");
                        block.push_str("      disable: false\n");
                        block.push_str(&format!("      mode: {}\n", yaml_quote(hm_mode)));
                        block.push_str(&format!("      tls: {hm_tls}\n"));
                        if let Some(hm_host) = hm_host {
                            block.push_str(&format!("      host: {}\n", yaml_quote(hm_host)));
                        }
                        if let Some(path_root) = non_empty(p.sudoku_httpmask_path_root.as_deref()) {
                            block
                                .push_str(&format!("      path-root: {}\n", yaml_quote(path_root)));
                        }
                        if let Some(mux) = non_empty(p.sudoku_multiplex.as_deref())
                            .filter(|m| !m.eq_ignore_ascii_case("off"))
                        {
                            block.push_str(&format!("      multiplex: {}\n", yaml_quote(mux)));
                        }
                    }
                    true
                }
            }
            InboundProtocol::Nw3 | InboundProtocol::Naive | InboundProtocol::DokodemoDoor => false,
        };

        if included {
            if !legacy && host.trim().parse::<std::net::IpAddr>().is_err() {
                block.push_str("    ip-version: ipv4-prefer\n");
            }
            names.push(name);
            y.push_str(&block);
        }
    }

    let ai_group = "AI";
    let google_group = "Google";
    let github_group = "GitHub";
    let telegram_group = "Telegram";
    let steam_group = "Steam";
    let ad_group = "广告拦截";
    let direct_group = "全球直连";
    let final_group = "漏网之鱼";

    let append_select_group = |out: &mut String, gname: &str, include_direct: bool| {
        out.push_str(&format!("  - name: {}\n", yaml_quote(gname)));
        out.push_str("    type: select\n");
        out.push_str("    proxies:\n");
        out.push_str(&format!("      - {}\n", yaml_quote(&select_group)));
        if !names.is_empty() {
            out.push_str(&format!("      - {}\n", yaml_quote(&auto_group)));
        }
        for n in &names {
            out.push_str(&format!("      - {}\n", yaml_quote(n)));
        }
        if include_direct {
            out.push_str("      - DIRECT\n");
        }
    };

    y.push_str("\nproxy-groups:\n");
    y.push_str(&format!("  - name: {}\n", yaml_quote(&select_group)));
    y.push_str("    type: select\n");
    y.push_str("    proxies:\n");
    if !names.is_empty() {
        y.push_str(&format!("      - {}\n", yaml_quote(&auto_group)));
    }
    for label in info_labels {
        y.push_str(&format!("      - {}\n", yaml_quote(label)));
    }
    for n in &names {
        y.push_str(&format!("      - {}\n", yaml_quote(n)));
    }
    y.push_str("      - DIRECT\n");

    if !names.is_empty() {
        y.push_str(&format!("  - name: {}\n", yaml_quote(&auto_group)));
        y.push_str("    type: url-test\n");
        y.push_str("    url: \"https://www.apple.com/library/test/success.html\"\n");
        y.push_str("    interval: 300\n");
        y.push_str("    tolerance: 50\n");
        y.push_str("    lazy: true\n");
        y.push_str("    proxies:\n");
        for n in &names {
            y.push_str(&format!("      - {}\n", yaml_quote(n)));
        }
    }

    if !is_global {
        append_select_group(&mut y, ai_group, false);
        append_select_group(&mut y, google_group, false);
        append_select_group(&mut y, github_group, true);
        append_select_group(&mut y, telegram_group, false);
        append_select_group(&mut y, steam_group, true);

        y.push_str(&format!("  - name: {}\n", yaml_quote(ad_group)));
        y.push_str("    type: select\n");
        y.push_str("    proxies:\n");
        y.push_str("      - REJECT\n");
        y.push_str("      - DIRECT\n");

        y.push_str(&format!("  - name: {}\n", yaml_quote(direct_group)));
        y.push_str("    type: select\n");
        y.push_str("    proxies:\n");
        y.push_str("      - DIRECT\n");
        y.push_str(&format!("      - {}\n", yaml_quote(&select_group)));

        y.push_str(&format!("  - name: {}\n", yaml_quote(final_group)));
        y.push_str("    type: select\n");
        y.push_str("    proxies:\n");
        y.push_str(&format!("      - {}\n", yaml_quote(&select_group)));
        y.push_str("      - DIRECT\n");

        // 活跃上游二进制 MRS 规则集（MetaCubeX/meta-rules-dat + MyClash fakeip-filter，jsDelivr 加速）
        let mrs_providers: &[(&str, &str, &str)] = &[
            (
                "ads",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs",
            ),
            (
                "private",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs",
            ),
            (
                "fakeip-filter",
                "domain",
                "https://fastly.jsdelivr.net/gh/appshubcc/bett-rules@meta/geo/geosite/fakeip-filter.mrs",
            ),
            (
                "cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs",
            ),
            (
                "apple-cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple@cn.mrs",
            ),
            (
                "microsoft-cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft@cn.mrs",
            ),
            (
                "games-cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games@cn.mrs",
            ),
            (
                "ai",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs",
            ),
            (
                "google",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs",
            ),
            (
                "github",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs",
            ),
            (
                "telegram",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs",
            ),
            (
                "steam",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/steam.mrs",
            ),
            (
                "geolocation-!cn",
                "domain",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.mrs",
            ),
            (
                "cn-ip",
                "ipcidr",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
            ),
            (
                "google-ip",
                "ipcidr",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/google.mrs",
            ),
            (
                "telegram-ip",
                "ipcidr",
                "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs",
            ),
        ];

        y.push_str("\nrule-providers:\n");
        for (pname, behavior, url) in mrs_providers {
            y.push_str(&format!("  {pname}:\n"));
            y.push_str("    type: http\n");
            y.push_str(&format!("    behavior: {behavior}\n"));
            y.push_str("    format: mrs\n");
            y.push_str(&format!("    url: \"{url}\"\n"));
            y.push_str(&format!("    path: ./ruleset/{pname}.mrs\n"));
            y.push_str("    interval: 86400\n");
        }
    }

    y.push_str("\nrules:\n");
    if !is_global {
        // 1. 广告拦截
        y.push_str(&format!("  - RULE-SET,ads,{ad_group}\n"));
        // 2. 私有网络直连（无 DNS 解析）
        y.push_str("  - RULE-SET,private,DIRECT\n");
        y.push_str("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n");
        y.push_str("  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n");
        y.push_str("  - DOMAIN-SUFFIX,local,DIRECT\n");
        // 3. 国内直连优先（含 Apple/Microsoft/游戏 CN 下载域名，防偷跑流量）
        y.push_str(&format!("  - RULE-SET,games-cn,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,apple-cn,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,microsoft-cn,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,cn,{direct_group}\n"));
        // 4. 海外高频服务分流（域名优先）
        y.push_str(&format!("  - RULE-SET,ai,{ai_group}\n"));
        y.push_str(&format!("  - DOMAIN,cdn.usefathom.com,{ai_group}\n"));
        y.push_str(&format!("  - DOMAIN-SUFFIX,intercom.io,{ai_group}\n"));
        y.push_str(&format!("  - RULE-SET,google,{google_group}\n"));
        y.push_str(&format!("  - RULE-SET,github,{github_group}\n"));
        y.push_str(&format!("  - RULE-SET,telegram,{telegram_group}\n"));
        y.push_str(&format!("  - RULE-SET,steam,{steam_group}\n"));
        y.push_str(&format!("  - RULE-SET,geolocation-!cn,{select_group}\n"));
        // 5. IP 兜底规则
        y.push_str(&format!("  - RULE-SET,cn-ip,{direct_group}\n"));
        y.push_str(&format!("  - RULE-SET,google-ip,{google_group}\n"));
        y.push_str(&format!("  - RULE-SET,telegram-ip,{telegram_group}\n"));
        y.push_str(&format!("  - MATCH,{final_group}\n"));
    } else {
        y.push_str(&format!("  - MATCH,{select_group}\n"));
    }
    y
}
