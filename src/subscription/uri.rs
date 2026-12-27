//! 单行代理 URI（VLESS / Trojan / Hysteria2 / TUIC / Shadowsocks / AnyTLS / VMess / HTTP / SOCKS5 / NW3 / Naive / TrustTunnel）渲染。

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;

use crate::compiler::effective_transport_kind;
use crate::models::{Inbound, InboundProtocol, Node, User};

use super::deeplink::encode_trusttunnel_deeplink;
use super::xray::build_xhttp_extra;
use super::{
    enc, grpc_service_name, has_optional_tls, host_port_bracket, inbound_ech_b64, non_empty,
    proxy_display_name, ss_client_password,
};

fn uri_transport_query(inbound: &Inbound, default_host: &str) -> String {
    let p = &inbound.params;
    match effective_transport_kind(inbound).as_deref() {
        None => "&type=tcp".to_owned(),
        Some("ws") => {
            let path = non_empty(p.ws_path.as_deref()).unwrap_or("/ws");
            let host = non_empty(p.ws_host.as_deref()).unwrap_or(default_host);
            format!("&type=ws&path={}&host={}", enc(path), enc(host))
        }
        Some("grpc") => {
            let svc = grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"));
            format!("&type=grpc&serviceName={}", enc(&svc))
        }
        Some("xhttp") => {
            let path = non_empty(p.xhttp_path.as_deref()).unwrap_or("/xhttp");
            let mode = non_empty(p.xhttp_mode.as_deref()).unwrap_or("auto");
            let mut q = format!("&type=xhttp&path={}&mode={}", enc(path), enc(mode));
            if let Some(host) = non_empty(p.xhttp_host.as_deref()) {
                q.push_str(&format!("&host={}", enc(host)));
            }
            if p.xhttp_h3 && inbound.protocol != InboundProtocol::VlessReality {
                q.push_str("&alpn=h3");
            }
            if let Some(extra) = build_xhttp_extra(p) {
                q.push_str(&format!("&extra={}", enc(&extra.to_string())));
            }
            q
        }
        Some("httpupgrade") => {
            let path = non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade");
            let host = non_empty(p.httpupgrade_host.as_deref()).unwrap_or(default_host);
            format!("&type=httpupgrade&path={}&host={}", enc(path), enc(host))
        }
        Some("kcp") => {
            let header = non_empty(p.kcp_header.as_deref()).unwrap_or("none");
            let mut q = format!("&type=kcp&headerType={}", enc(header));
            if let Some(seed) = non_empty(p.kcp_seed.as_deref()) {
                q.push_str(&format!("&seed={}", enc(seed)));
            }
            q
        }
        Some("http") => {
            let path = non_empty(p.http_path.as_deref()).unwrap_or("/");
            let host = p
                .http_hosts
                .first()
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_host);
            format!("&type=http&path={}&host={}", enc(path), enc(host))
        }
        Some("quic") => "&type=quic".to_owned(),
        Some(_) => "&type=tcp".to_owned(),
    }
}

pub fn render_uris(user: &User, endpoints: &[(&Node, &Inbound)]) -> Vec<String> {
    render_uris_with_info(user, endpoints, &[])
}

pub fn render_uris_with_info(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    info_labels: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let info_cred = STANDARD.encode("aes-128-gcm:info");
    for label in info_labels {
        out.push(format!("ss://{info_cred}@127.0.0.1:1#{}", enc(label)));
    }
    for (node, inbound) in endpoints {
        let host = host_port_bracket(&node.public_host);
        let port = inbound.client_port();
        let name = enc(&proxy_display_name(node, inbound));
        let p = &inbound.params;
        let transport_kind = effective_transport_kind(inbound);

        let uri = match inbound.protocol {
            InboundProtocol::VlessReality => {
                let sni = non_empty(p.reality_server_name.as_deref())
                    .or_else(|| non_empty(p.reality_target.as_deref()))
                    .unwrap_or("aws.amazon.com");
                let pbk = p.reality_public_key.as_deref().unwrap_or("");
                let sid = p.reality_short_id.as_deref().unwrap_or("");
                let encryption = non_empty(p.vless_encryption.as_deref()).unwrap_or("none");
                let mut q = format!("encryption={}", enc(encryption));
                if transport_kind.is_none() {
                    let flow = non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision");
                    q.push_str(&format!("&flow={}", enc(flow)));
                }
                q.push_str(&format!(
                    "&security=reality&sni={}&fp=chrome&pbk={}&sid={}",
                    enc(sni),
                    enc(pbk),
                    enc(sid)
                ));
                if let Some(pqv) = non_empty(p.reality_mldsa65_verify.as_deref()) {
                    q.push_str(&format!("&pqv={}", enc(pqv)));
                }
                q.push_str(&uri_transport_query(inbound, sni));
                format!("vless://{}@{host}:{port}?{q}#{name}", user.uuid)
            }
            InboundProtocol::VlessTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let encryption = non_empty(p.vless_encryption.as_deref()).unwrap_or("none");
                let mut q = format!("encryption={}", enc(encryption));
                if transport_kind.is_none() {
                    let flow = non_empty(p.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision");
                    q.push_str(&format!("&flow={}", enc(flow)));
                }
                q.push_str(&format!("&security=tls&sni={}", enc(sni)));
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                q.push_str(&uri_transport_query(inbound, sni));
                q.push_str(&format!("&allowInsecure={}", u8::from(p.allow_insecure)));
                format!("vless://{}@{host}:{port}?{q}#{name}", user.uuid)
            }
            InboundProtocol::TrojanTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let mut q = format!(
                    "security=tls&sni={}&allowInsecure={}",
                    enc(sni),
                    u8::from(p.allow_insecure)
                );
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                if transport_kind.is_some() {
                    q.push_str(&uri_transport_query(inbound, sni));
                }
                format!("trojan://{}@{host}:{port}?{q}#{name}", enc(&user.password))
            }
            InboundProtocol::Hysteria2 => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let mut q = format!("sni={}&insecure={}", enc(sni), u8::from(p.allow_insecure));
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                if let Some(obfs) = non_empty(p.obfs_password.as_deref()) {
                    let obfs_kind = non_empty(p.obfs_type.as_deref()).unwrap_or("salamander");
                    q.push_str(&format!(
                        "&obfs={}&obfs-password={}",
                        enc(obfs_kind),
                        enc(obfs)
                    ));
                }
                if let Some(ports) = non_empty(p.hy2_ports.as_deref()) {
                    q.push_str(&format!("&mport={}", enc(ports)));
                }
                format!(
                    "hysteria2://{}@{host}:{port}?{q}#{name}",
                    enc(&user.password)
                )
            }
            InboundProtocol::Tuic => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let cc = non_empty(p.congestion_control.as_deref()).unwrap_or("bbr");
                let alpn = if p.tuic_alpn.is_empty() {
                    "h3".to_owned()
                } else {
                    p.tuic_alpn.join(",")
                };
                let mut q = format!(
                    "congestion_control={}&alpn={}&sni={}&udp_relay_mode=native&allow_insecure={}",
                    enc(cc),
                    enc(&alpn),
                    enc(sni),
                    u8::from(p.allow_insecure)
                );
                if p.zero_rtt_handshake == Some(true) {
                    q.push_str("&reduce_rtt=1");
                }
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                format!(
                    "tuic://{}:{}@{host}:{port}?{q}#{name}",
                    user.uuid,
                    enc(&user.password),
                )
            }
            InboundProtocol::Shadowsocks => {
                let (method, password) = ss_client_password(user, inbound);
                let userinfo = STANDARD.encode(format!("{method}:{password}").as_bytes());
                format!("ss://{userinfo}@{host}:{port}#{name}")
            }
            InboundProtocol::AnyTls => {
                let sni = non_empty(p.sni.as_deref()).unwrap_or(&node.public_host);
                let mut q = format!("sni={}&insecure={}", enc(sni), u8::from(p.allow_insecure));
                if let Some(ech) = inbound_ech_b64(inbound) {
                    q.push_str(&format!("&ech={}", enc(&ech)));
                }
                format!("anytls://{}@{host}:{port}?{q}#{name}", enc(&user.password))
            }
            InboundProtocol::VmessWs => {
                let kind = transport_kind.as_deref().unwrap_or("ws");
                let (net, host_hdr, path, hdr_type) = match kind {
                    "grpc" => (
                        "grpc",
                        String::new(),
                        grpc_service_name(non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun")),
                        "gun",
                    ),
                    "httpupgrade" => (
                        "httpupgrade",
                        non_empty(p.httpupgrade_host.as_deref())
                            .unwrap_or(&node.public_host)
                            .to_owned(),
                        non_empty(p.httpupgrade_path.as_deref())
                            .unwrap_or("/upgrade")
                            .to_owned(),
                        "none",
                    ),
                    "kcp" => (
                        "kcp",
                        String::new(),
                        non_empty(p.kcp_seed.as_deref()).unwrap_or("").to_owned(),
                        non_empty(p.kcp_header.as_deref()).unwrap_or("none"),
                    ),
                    "http" => (
                        "h2",
                        p.http_hosts
                            .first()
                            .cloned()
                            .unwrap_or_else(|| node.public_host.clone()),
                        non_empty(p.http_path.as_deref()).unwrap_or("/").to_owned(),
                        "none",
                    ),
                    "quic" => ("quic", String::new(), String::new(), "none"),
                    _ => (
                        "ws",
                        non_empty(p.ws_host.as_deref())
                            .unwrap_or(&node.public_host)
                            .to_owned(),
                        non_empty(p.ws_path.as_deref()).unwrap_or("/ws").to_owned(),
                        "none",
                    ),
                };
                let tls = if has_optional_tls(inbound) { "tls" } else { "" };
                let payload = json!({
                    "v": "2",
                    "ps": proxy_display_name(node, inbound),
                    "add": node.public_host,
                    "port": port.to_string(),
                    "id": user.uuid,
                    "aid": "0",
                    "scy": "auto",
                    "net": net,
                    "type": hdr_type,
                    "host": host_hdr,
                    "path": path,
                    "tls": tls,
                    "sni": non_empty(p.sni.as_deref()).unwrap_or(if host_hdr.is_empty() { &node.public_host } else { &host_hdr })
                });
                format!(
                    "vmess://{}",
                    STANDARD.encode(payload.to_string().as_bytes())
                )
            }
            InboundProtocol::Socks5 | InboundProtocol::Mixed => {
                let cred =
                    STANDARD.encode(format!("{}:{}", user.username, user.password).as_bytes());
                format!("socks5://{cred}@{host}:{port}#{name}")
            }
            InboundProtocol::Http => {
                format!(
                    "http://{}:{}@{host}:{port}#{name}",
                    enc(&user.username),
                    enc(&user.password)
                )
            }
            InboundProtocol::Nw3 => {
                let key = non_empty(p.nw3_key.as_deref()).unwrap_or("");
                let morph = u8::from(p.nw3_morph.unwrap_or(true));
                let mut q = format!("morph={morph}");
                if let Some(grade) = non_empty(p.nw3_grade.as_deref()) {
                    q.push_str(&format!("&grade={}", enc(grade)));
                }
                if let Some(cipher) = non_empty(p.nw3_cipher.as_deref()) {
                    q.push_str(&format!("&cipher={}", enc(cipher)));
                }
                format!("nowhere://{}@{host}:{port}?{q}#{name}", enc(key))
            }
            InboundProtocol::Naive => {
                let scheme = if p.naive_h3 {
                    "naive+quic"
                } else {
                    "naive+https"
                };
                format!(
                    "{scheme}://{}:{}@{host}:{port}?padding={}#{name}",
                    enc(&user.username),
                    enc(&user.password),
                    p.naive_h1_padding
                )
            }
            InboundProtocol::TrustTunnel => encode_trusttunnel_deeplink(node, inbound, user),
            InboundProtocol::Wireguard
            | InboundProtocol::Snell
            | InboundProtocol::ShadowTls
            | InboundProtocol::DokodemoDoor
            | InboundProtocol::Sudoku => {
                // 无通用单行 URI 标准或为服务端透明/转发入站，改用专用客户端订阅格式。
                continue;
            }
        };
        out.push(uri);
    }
    out
}
