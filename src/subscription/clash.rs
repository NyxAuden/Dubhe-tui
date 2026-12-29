//! Clash / Mihomo YAML 订阅与规则模板渲染。

use std::fmt::{Display, Write as _};

use crate::models::{AmneziaHeaderSpec, Inbound, InboundProtocol, Node, User};

use super::resolved::{ResolvedEndpoint, ResolvedTransport};
use super::{find_detour_inbound, non_empty, ss_client_password};

const CLASH_SETTINGS: &str = concat!(
    "log-level: info\n",
    "ipv6: true\n",
    "unified-delay: true\n",
    "tcp-concurrent: true\n",
    "keep-alive-interval: 60\n",
    "find-process-mode: strict\n\n",
    "profile:\n",
    "  store-selected: true\n",
    "  store-fake-ip: true\n\n",
    "dns:\n",
    "  enable: true\n",
    "  ipv6: true\n",
    "  use-hosts: true\n",
    "  use-system-hosts: true\n",
    "  cache-algorithm: arc\n",
    "  enhanced-mode: fake-ip\n",
    "  fake-ip-range: 198.18.0.1/16\n",
    "  fake-ip-filter:\n",
);

const CLASH_DNS_COMMON: &str = concat!(
    "  default-nameserver:\n",
    "    - 223.5.5.5\n",
    "    - 119.29.29.29\n",
    "  proxy-server-nameserver:\n",
    "    - \"223.5.5.5#DIRECT\"\n",
    "    - \"119.29.29.29#DIRECT\"\n",
    "    - \"https://doh.pub/dns-query#DIRECT\"\n",
    "  direct-nameserver:\n",
    "    - \"223.5.5.5#DIRECT\"\n",
    "    - \"119.29.29.29#DIRECT\"\n",
    "  direct-nameserver-follow-policy: true\n",
    "  nameserver:\n",
);

const CLASH_HOSTS_SNIFFER: &str = "
hosts:
  \"doh.pub\": [1.12.12.12, 120.53.53.53]
  \"dns.google\": [8.8.8.8, 8.8.4.4]
  \"services.googleapis.cn\": services.googleapis.com
  \"+.mcdn.bilivideo.com\": [0.0.0.0]
  \"+.mcdn.bilivideo.cn\": [0.0.0.0]

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - \"Mijia Cloud\"
    - \"+.push.apple.com\"

proxies:
";

const META_BASE: &str = "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/";
const BETT_FILTER_URL: &str =
    "https://fastly.jsdelivr.net/gh/appshubcc/bett-rules@meta/geo/geosite/fakeip-filter.mrs";

const MRS_PROVIDERS: &[(&str, &str, &str)] = &[
    ("ads", "domain", "geosite/category-ads-all.mrs"),
    ("private", "domain", "geosite/private.mrs"),
    ("fakeip-filter", "domain", BETT_FILTER_URL),
    ("cn", "domain", "geosite/cn.mrs"),
    ("apple-cn", "domain", "geosite/apple@cn.mrs"),
    ("microsoft-cn", "domain", "geosite/microsoft@cn.mrs"),
    ("games-cn", "domain", "geosite/category-games@cn.mrs"),
    ("ai", "domain", "geosite/category-ai-!cn.mrs"),
    ("google", "domain", "geosite/google.mrs"),
    ("github", "domain", "geosite/github.mrs"),
    ("telegram", "domain", "geosite/telegram.mrs"),
    ("steam", "domain", "geosite/steam.mrs"),
    ("geolocation-!cn", "domain", "geosite/geolocation-!cn.mrs"),
    ("cn-ip", "ipcidr", "geoip/cn.mrs"),
    ("google-ip", "ipcidr", "geoip/google.mrs"),
    ("telegram-ip", "ipcidr", "geoip/telegram.mrs"),
];

fn yaml_quote(s: &str) -> String {
    let mut esc = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '\\' => esc.push_str("\\\\"),
            '"' => esc.push_str("\\\""),
            '\n' => esc.push_str("\\n"),
            '\r' => esc.push_str("\\r"),
            '\t' => esc.push_str("\\t"),
            c if c.is_control() => esc.push(' '),
            c => esc.push(c),
        }
    }
    format!("\"{esc}\"")
}

struct YamlBuf(String);

impl YamlBuf {
    fn kv(&mut self, k: &str, v: impl Display) {
        let _ = writeln!(self.0, "    {k}: {v}");
    }
    fn q(&mut self, k: &str, v: &str) {
        let _ = writeln!(self.0, "    {k}: {}", yaml_quote(v));
    }
    fn nq(&mut self, indent: &str, k: &str, v: &str) {
        let _ = writeln!(self.0, "{indent}{k}: {}", yaml_quote(v));
    }
    fn header(&mut self, ep: &ResolvedEndpoint<'_>, typ: &str) {
        let _ = writeln!(self.0, "  - name: {}", yaml_quote(&ep.tag));
        self.kv("type", typ);
        self.q("server", ep.host);
        self.kv("port", ep.port);
    }
    fn ech(&mut self, ep: &ResolvedEndpoint<'_>) {
        if let Some(ech) = ep.ech_b64() {
            self.0.push_str("    ech-opts:\n      enable: true\n");
            self.nq("      ", "config", &ech);
        }
    }
    fn tls(&mut self, ep: &ResolvedEndpoint<'_>, sni_key: &str, sni: &str, legacy: bool) {
        self.q(sni_key, sni);
        self.kv("skip-cert-verify", ep.allow_insecure());
        if !legacy {
            self.ech(ep);
        }
    }
    fn transport(&mut self, ep: &ResolvedEndpoint<'_>, default_host: &str, legacy: bool) -> bool {
        match &ep.transport {
            ResolvedTransport::Raw => self.kv("network", "tcp"),
            ResolvedTransport::Ws { path, host } => {
                self.0.push_str("    network: ws\n    ws-opts:\n");
                self.nq("      ", "path", path);
                if let Some(h) = host {
                    self.nq("      headers:\n        ", "Host", h);
                }
            }
            ResolvedTransport::Grpc { service_name } => {
                self.0.push_str("    network: grpc\n    grpc-opts:\n");
                self.nq("      ", "grpc-service-name", service_name);
            }
            ResolvedTransport::HttpUpgrade { path, host } => {
                self.0.push_str("    network: ws\n    ws-opts:\n");
                self.nq("      ", "path", path);
                self.0.push_str("      v2ray-http-upgrade: true\n");
                self.nq(
                    "      headers:\n        ",
                    "Host",
                    host.unwrap_or(default_host),
                );
            }
            ResolvedTransport::Xhttp {
                path,
                host,
                mode,
                h3,
                x_padding_bytes,
                no_sse_header,
                sc_max_each_post_bytes,
                ..
            } if !legacy && !h3 => {
                self.0.push_str("    network: xhttp\n    xhttp-opts:\n");
                self.nq("      ", "path", path);
                self.nq("      ", "mode", mode);
                if let Some(h) = host {
                    self.nq("      ", "host", h);
                }
                if *no_sse_header {
                    self.0.push_str("      no-sse-header: true\n");
                }
                if let Some(pad) = x_padding_bytes {
                    self.nq("      ", "x-padding-bytes", pad);
                }
                if let Some(mp) = sc_max_each_post_bytes {
                    let _ = writeln!(self.0, "      sc-max-each-post-bytes: {mp}");
                }
            }
            ResolvedTransport::Kcp { header, seed, .. }
                if header.eq_ignore_ascii_case("none") && seed.is_none() =>
            {
                self.kv("network", "mkcp");
            }
            ResolvedTransport::Http { path, hosts } => {
                let _ = writeln!(
                    self.0,
                    "    network: http\n    http-opts:\n      path:\n        - {}",
                    yaml_quote(path)
                );
                if !hosts.is_empty() {
                    self.0.push_str("      headers:\n        Host:\n");
                    for h in *hosts {
                        let _ = writeln!(self.0, "          - {}", yaml_quote(h));
                    }
                }
            }
            _ => return false,
        }
        true
    }
    fn amnezia(&mut self, awg: &crate::models::AmneziaWgParams) {
        self.0.push_str("    amnezia-wg-option:\n");
        if awg.is_v2() {
            self.0.push_str("      version: 2\n");
        }
        let _ = writeln!(
            self.0,
            "      jc: {}\n      jmin: {}\n      jmax: {}\n      s1: {}\n      s2: {}",
            awg.jc, awg.jmin, awg.jmax, awg.s1, awg.s2
        );
        if awg.s3 > 0 {
            let _ = writeln!(self.0, "      s3: {}", awg.s3);
        }
        if awg.s4 > 0 {
            let _ = writeln!(self.0, "      s4: {}", awg.s4);
        }
        for (k, h) in [
            ("h1", &awg.h1),
            ("h2", &awg.h2),
            ("h3", &awg.h3),
            ("h4", &awg.h4),
        ] {
            match h {
                AmneziaHeaderSpec::Single(v) => {
                    let _ = writeln!(self.0, "      {k}: {v}");
                }
                AmneziaHeaderSpec::Range(s) => self.nq("      ", k, s.trim()),
            }
        }
        for (k, v) in [
            ("i1", &awg.i1),
            ("i2", &awg.i2),
            ("i3", &awg.i3),
            ("i4", &awg.i4),
            ("i5", &awg.i5),
        ] {
            if let Some(s) = non_empty(v.as_deref()) {
                self.nq("      ", k, s);
            }
        }
    }
    fn sudoku(&mut self, ep: &ResolvedEndpoint<'_>, legacy: bool) -> bool {
        let p = ep.params;
        let key = p.effective_sudoku_client_key().unwrap_or("");
        if legacy || key.is_empty() {
            return false;
        }
        let (pad_min, pad_max) = p.effective_sudoku_padding();
        let hm_tls = p.sudoku_httpmask_tls || ep.optional_tls();
        let hm_host = non_empty(p.sudoku_httpmask_host.as_deref())
            .or_else(|| hm_tls.then(|| ep.explicit_sni()).flatten());
        let mux =
            non_empty(p.sudoku_multiplex.as_deref()).filter(|m| !m.eq_ignore_ascii_case("off"));
        self.header(ep, "sudoku");
        self.q("key", key);
        self.q(
            "aead-method",
            non_empty(p.sudoku_aead.as_deref()).unwrap_or("chacha20-poly1305"),
        );
        self.kv("padding-min", pad_min);
        self.kv("padding-max", pad_max);
        self.q(
            "table-type",
            non_empty(p.sudoku_table_type.as_deref()).unwrap_or("prefer_entropy"),
        );
        if let Some(ct) = non_empty(p.sudoku_custom_table.as_deref()) {
            self.q("custom-table", ct);
        }
        self.kv(
            "enable-pure-downlink",
            p.sudoku_pure_downlink.unwrap_or(true),
        );
        self.kv("udp", true);
        if p.sudoku_httpmask_disable {
            self.0.push_str("    httpmask:\n      disable: true\n");
            if let Some(m) = mux {
                self.q("multiplex", m);
            }
        } else {
            let mode = non_empty(p.sudoku_httpmask_mode.as_deref()).unwrap_or("legacy");
            self.0.push_str("    httpmask:\n      disable: false\n");
            self.nq("      ", "mode", mode);
            let _ = writeln!(self.0, "      tls: {hm_tls}");
            if let Some(h) = hm_host {
                self.nq("      ", "host", h);
            }
            if let Some(pr) = non_empty(p.sudoku_httpmask_path_root.as_deref()) {
                self.nq("      ", "path-root", pr);
            }
            if let Some(m) = mux {
                self.nq("      ", "multiplex", m);
            }
        }
        true
    }
}

fn render_clash_proxy(
    ep: &ResolvedEndpoint<'_>,
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
    legacy: bool,
) -> Option<String> {
    let p = ep.params;
    let mut b = YamlBuf(String::new());
    let ok = match ep.protocol {
        InboundProtocol::VlessReality | InboundProtocol::VlessTls => {
            let vless_enc = ep.vless_encryption();
            if legacy && vless_enc.is_some() {
                return None;
            }
            b.header(ep, "vless");
            b.q("uuid", &user.uuid);
            if let Some(e) = vless_enc {
                b.q("encryption", e);
            }
            b.kv("udp", true);
            b.kv("tls", true);
            if ep.protocol == InboundProtocol::VlessReality {
                let sni = ep.reality_sni();
                if !b.transport(ep, sni, legacy) {
                    return None;
                }
                if let Some(flow) = ep.vless_flow() {
                    b.q("flow", flow);
                }
                b.q("servername", sni);
                b.kv("client-fingerprint", "chrome");
                b.0.push_str("    reality-opts:\n");
                b.nq("      ", "public-key", ep.reality_public_key());
                b.nq("      ", "short-id", ep.reality_short_id());
                if !legacy && let Some(pqv) = ep.reality_pqv() {
                    b.nq("      ", "mldsa65-verify", pqv);
                }
                true
            } else {
                let sni = ep.tls_sni();
                b.tls(ep, "servername", sni, legacy);
                if let Some(flow) = ep.vless_flow() {
                    b.q("flow", flow);
                    true
                } else {
                    b.transport(ep, sni, legacy)
                }
            }
        }
        InboundProtocol::TrojanTls => {
            let sni = ep.tls_sni();
            b.header(ep, "trojan");
            b.q("password", &user.password);
            b.kv("udp", true);
            b.tls(ep, "sni", sni, legacy);
            ep.transport.is_raw() || b.transport(ep, sni, legacy)
        }
        InboundProtocol::Hysteria2 => {
            if legacy && ep.hy2_is_gecko() {
                return None;
            }
            b.header(ep, "hysteria2");
            b.q("password", &user.password);
            b.tls(ep, "sni", ep.tls_sni(), legacy);
            if let Some((kind, pass)) = ep.hy2_obfs() {
                b.q("obfs", kind);
                b.q("obfs-password", pass);
                if kind.eq_ignore_ascii_case("gecko") {
                    if let Some(min) = p.gecko_min_packet_size {
                        b.kv("obfs-min-packet-size", min);
                    }
                    if let Some(max) = p.gecko_max_packet_size {
                        b.kv("obfs-max-packet-size", max);
                    }
                }
            }
            if let Some(up) = ep.up_mbps() {
                b.kv("up", format!("\"{up} Mbps\""));
            }
            if let Some(down) = ep.down_mbps() {
                b.kv("down", format!("\"{down} Mbps\""));
            }
            if let Some((ports, interval)) = ep.hy2_ports() {
                b.q("ports", ports);
                b.kv("hop-interval", interval);
            }
            true
        }
        InboundProtocol::Tuic => {
            let alpn: Vec<String> = ep.tuic_alpn().into_iter().map(yaml_quote).collect();
            b.header(ep, "tuic");
            b.q("uuid", &user.uuid);
            b.q("password", &user.password);
            b.kv("alpn", format!("[{}]", alpn.join(", ")));
            b.q("sni", ep.tls_sni());
            b.q("congestion-controller", ep.tuic_cc());
            b.kv("udp-relay-mode", "native");
            if p.zero_rtt_handshake == Some(true) {
                b.kv("reduce-rtt", true);
            }
            b.kv("skip-cert-verify", ep.allow_insecure());
            if !legacy {
                b.ech(ep);
            }
            true
        }
        InboundProtocol::Shadowsocks => {
            let (method, password) = ep.ss_password(user);
            b.header(ep, "ss");
            b.q("cipher", &method);
            b.q("password", &password);
            b.kv("udp", true);
            true
        }
        InboundProtocol::Wireguard => {
            if legacy && p.wg_amnezia.is_some() {
                return None;
            }
            let ip = ep.wg_client_ip(user, all_users);
            b.header(ep, "wireguard");
            b.q("ip", ip.split('/').next().unwrap_or("10.88.0.2"));
            b.q("private-key", &user.wg_private_key);
            b.q("public-key", p.wg_public_key.as_deref().unwrap_or(""));
            b.kv("mtu", p.wg_mtu.unwrap_or(1420));
            b.0.push_str("    allowed-ips: ['0.0.0.0/0']\n    remote-dns-resolve: true\n");
            if let Some(awg) = &p.wg_amnezia {
                b.amnezia(awg);
            }
            b.kv("udp", true);
            true
        }
        InboundProtocol::AnyTls => {
            b.header(ep, "anytls");
            b.q("password", &user.password);
            b.tls(ep, "sni", ep.tls_sni(), legacy);
            b.kv("udp", true);
            true
        }
        InboundProtocol::VmessWs => {
            let has_tls = ep.optional_tls();
            b.header(ep, "vmess");
            b.q("uuid", &user.uuid);
            b.kv("alterId", 0);
            b.kv("cipher", "auto");
            if let Some(enc) = ep.packet_encoding() {
                b.q("packet-encoding", enc);
            }
            b.kv("udp", true);
            b.kv("tls", has_tls);
            if has_tls {
                if let Some(sni) = ep.explicit_sni() {
                    b.q("servername", sni);
                }
                b.kv("skip-cert-verify", ep.allow_insecure());
                if !legacy {
                    b.ech(ep);
                }
            }
            b.transport(ep, ep.host, legacy)
        }
        InboundProtocol::Socks5 | InboundProtocol::Mixed | InboundProtocol::Http => {
            let is_http = ep.protocol == InboundProtocol::Http;
            b.header(ep, if is_http { "http" } else { "socks5" });
            b.q("username", &user.username);
            b.q("password", &user.password);
            if ep.optional_tls() {
                b.kv("tls", true);
                b.kv("skip-cert-verify", ep.allow_insecure());
            }
            if !is_http {
                b.kv("udp", true);
            }
            true
        }
        InboundProtocol::Snell => {
            let ver = p.snell_version.unwrap_or(6);
            let max_ver = if legacy { 5 } else { 6 };
            if !(4..=max_ver).contains(&ver) {
                return None;
            }
            b.header(ep, "snell");
            b.q("psk", non_empty(p.snell_psk.as_deref()).unwrap_or(""));
            b.kv("version", ver);
            if ver == 6 {
                b.q("userkey", &user.password);
                if let Some(mode) = non_empty(p.snell_mode.as_deref()) {
                    b.q("mode", mode);
                }
            } else if let Some(obfs) =
                non_empty(p.snell_obfs_mode.as_deref()).filter(|m| *m != "none")
            {
                b.0.push_str("    obfs-opts:\n");
                b.nq("      ", "mode", obfs);
                if let Some(sni) = ep.explicit_sni() {
                    b.nq("      ", "host", sni);
                }
            }
            b.kv("udp", true);
            true
        }
        InboundProtocol::ShadowTls => {
            let detour = find_detour_inbound(ep.node.id, p.shadowtls_detour.as_deref(), endpoints)
                .filter(|ib| ib.protocol == InboundProtocol::Shadowsocks)?;
            let (method, ss_pass) = ss_client_password(user, detour);
            b.header(ep, "ss");
            b.q("cipher", &method);
            b.q("password", &ss_pass);
            b.0.push_str("    plugin: shadow-tls\n    plugin-opts:\n");
            b.nq("      ", "host", ep.shadowtls_handshake());
            b.nq("      ", "password", &user.password);
            b.0.push_str("      version: 3\n      client-fingerprint: chrome\n    udp: true\n");
            true
        }
        InboundProtocol::TrustTunnel if !legacy => {
            let alpn = if p.tt_h3 { "h3" } else { "h2" };
            b.header(ep, "trusttunnel");
            b.q("username", &user.username);
            b.q("password", &user.password);
            b.q("sni", ep.tls_sni());
            b.kv("skip-cert-verify", ep.allow_insecure());
            b.kv("udp", true);
            b.kv("health-check", true);
            b.kv("quic", p.tt_h3);
            b.kv("alpn", format!("[{}]", yaml_quote(alpn)));
            b.ech(ep);
            true
        }
        InboundProtocol::Naive if !legacy => {
            b.header(ep, "naive");
            b.q("username", &user.username);
            b.q("password", &user.password);
            b.q("protocol", if p.naive_h3 { "quic" } else { "https" });
            b.q("sni", ep.tls_sni());
            b.kv("udp", true);
            b.kv("udp-over-tcp", true);
            b.kv("udp-over-tcp-version", 2);
            b.ech(ep);
            true
        }
        InboundProtocol::Sudoku => b.sudoku(ep, legacy),
        InboundProtocol::TrustTunnel
        | InboundProtocol::Naive
        | InboundProtocol::Nw3
        | InboundProtocol::DokodemoDoor => false,
    };
    if !ok {
        return None;
    }
    if !legacy && ep.host.trim().parse::<std::net::IpAddr>().is_err() {
        b.kv("ip-version", "ipv4-prefer");
    }
    Some(b.0)
}

fn append_select_group(
    out: &mut String,
    gname: &str,
    members: &[&str],
    names: &[String],
    include_direct: bool,
) {
    let _ = writeln!(
        out,
        "  - name: {}\n    type: select\n    proxies:",
        yaml_quote(gname)
    );
    for m in members {
        let _ = writeln!(out, "      - {}", yaml_quote(m));
    }
    for n in names {
        let _ = writeln!(out, "      - {}", yaml_quote(n));
    }
    if include_direct {
        out.push_str("      - DIRECT\n");
    }
}

fn append_clash_preamble(y: &mut String, is_global: bool, select_group: &str) {
    let mode = if is_global { "global" } else { "rule" };
    let _ = write!(
        y,
        "mixed-port: 7890\nallow-lan: false\nmode: {mode}\n{CLASH_SETTINGS}"
    );
    let filters: &[&str] = if is_global {
        &["*.lan", "*.local", "+.stun.*.*", "time.*.com"]
    } else {
        &[
            "rule-set:private",
            "rule-set:fakeip-filter",
            "rule-set:games-cn",
            "rule-set:apple-cn",
            "rule-set:microsoft-cn",
            "rule-set:cn",
        ]
    };
    for f in filters {
        let _ = writeln!(y, "    - \"{f}\"");
    }
    let _ = writeln!(
        y,
        "{CLASH_DNS_COMMON}    - {}\n    - {}",
        yaml_quote(&format!("1.1.1.1#{select_group}")),
        yaml_quote(&format!("https://dns.google/dns-query#{select_group}"))
    );
    if !is_global {
        y.push_str("  nameserver-policy:\n    \"rule-set:private\": system\n");
        for rs in ["games-cn", "apple-cn", "microsoft-cn", "cn"] {
            let _ = writeln!(
                y,
                "    \"rule-set:{rs}\":\n      - \"223.5.5.5#DIRECT\"\n      - \"119.29.29.29#DIRECT\""
            );
        }
    }
    y.push_str(CLASH_HOSTS_SNIFFER);
}

fn append_clash_groups_and_rules(
    y: &mut String,
    is_global: bool,
    (select_group, auto_group): (&str, &str),
    info_labels: &[String],
    names: &[String],
) {
    let _ = writeln!(
        y,
        "\nproxy-groups:\n  - name: {}\n    type: select\n    proxies:",
        yaml_quote(select_group)
    );
    if !names.is_empty() {
        let _ = writeln!(y, "      - {}", yaml_quote(auto_group));
    }
    for n in info_labels.iter().chain(names.iter()) {
        let _ = writeln!(y, "      - {}", yaml_quote(n));
    }
    y.push_str("      - DIRECT\n");
    if !names.is_empty() {
        let _ = writeln!(
            y,
            "  - name: {}\n    type: url-test\n    url: \"https://www.apple.com/library/test/success.html\"\n    interval: 300\n    tolerance: 50\n    lazy: true\n    proxies:",
            yaml_quote(auto_group)
        );
        for n in names {
            let _ = writeln!(y, "      - {}", yaml_quote(n));
        }
    }
    if is_global {
        let _ = writeln!(y, "\nrules:\n  - MATCH,{select_group}");
        return;
    }
    let grp_refs: Vec<&str> = if names.is_empty() {
        vec![select_group]
    } else {
        vec![select_group, auto_group]
    };
    for (gname, direct) in [
        ("AI", false),
        ("Google", false),
        ("GitHub", true),
        ("Telegram", false),
        ("Steam", true),
    ] {
        append_select_group(y, gname, &grp_refs, names, direct);
    }
    let _ = writeln!(
        y,
        "  - name: {}\n    type: select\n    proxies:\n      - REJECT\n      - DIRECT\n  - name: {}\n    type: select\n    proxies:\n      - DIRECT\n      - {}\n  - name: {}\n    type: select\n    proxies:\n      - {}\n      - DIRECT\n\nrule-providers:",
        yaml_quote("广告拦截"),
        yaml_quote("全球直连"),
        yaml_quote(select_group),
        yaml_quote("漏网之鱼"),
        yaml_quote(select_group)
    );
    for (pname, behavior, path) in MRS_PROVIDERS {
        let url = if path.starts_with("https://") {
            (*path).to_owned()
        } else {
            format!("{META_BASE}{path}")
        };
        let _ = writeln!(
            y,
            "  {pname}:\n    type: http\n    behavior: {behavior}\n    format: mrs\n    url: \"{url}\"\n    path: ./ruleset/{pname}.mrs\n    interval: 86400"
        );
    }
    let _ = write!(
        y,
        "\nrules:\n  - RULE-SET,ads,广告拦截\n  - RULE-SET,private,DIRECT\n  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n  - DOMAIN-SUFFIX,local,DIRECT\n  - RULE-SET,games-cn,全球直连\n  - RULE-SET,apple-cn,全球直连\n  - RULE-SET,microsoft-cn,全球直连\n  - RULE-SET,cn,全球直连\n  - RULE-SET,ai,AI\n  - DOMAIN,cdn.usefathom.com,AI\n  - DOMAIN-SUFFIX,intercom.io,AI\n  - RULE-SET,google,Google\n  - RULE-SET,github,GitHub\n  - RULE-SET,telegram,Telegram\n  - RULE-SET,steam,Steam\n  - RULE-SET,geolocation-!cn,{select_group}\n  - RULE-SET,cn-ip,全球直连\n  - RULE-SET,google-ip,Google\n  - RULE-SET,telegram-ip,Telegram\n  - MATCH,漏网之鱼\n"
    );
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
    render_clash_yaml_counted(
        title,
        route_mode,
        legacy,
        info_labels,
        user,
        endpoints,
        all_users,
    )
    .0
}

pub(super) fn render_clash_yaml_counted(
    title: &str,
    route_mode: &str,
    legacy: bool,
    info_labels: &[String],
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> (String, usize) {
    let is_global = route_mode.eq_ignore_ascii_case("global");
    let safe_title: String = title
        .chars()
        .filter(|c| !matches!(c, ',' | '#' | '\r' | '\n'))
        .collect();
    let safe_title = match safe_title.trim() {
        "" => "Dubhe",
        s => s,
    };
    let (select_group, auto_group) = (format!("{safe_title}-选择"), format!("{safe_title}-自动"));
    let mut y = String::new();
    append_clash_preamble(&mut y, is_global, &select_group);
    for label in info_labels {
        let _ = writeln!(
            y,
            "  - name: {}\n    type: ss\n    server: \"127.0.0.1\"\n    port: 1\n    cipher: \"aes-128-gcm\"\n    password: \"info\"\n    udp: false",
            yaml_quote(label)
        );
    }
    let mut names = Vec::new();
    for (node, inbound) in endpoints {
        let ep = ResolvedEndpoint::new(node, inbound);
        if let Some(block) = render_clash_proxy(&ep, user, endpoints, all_users, legacy) {
            names.push(ep.tag);
            y.push_str(&block);
        }
    }
    let count = names.len();
    append_clash_groups_and_rules(
        &mut y,
        is_global,
        (&select_group, &auto_group),
        info_labels,
        &names,
    );
    (y, count)
}
