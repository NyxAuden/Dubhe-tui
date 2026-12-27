//! 单行代理 URI（VLESS / Trojan / Hysteria2 / TUIC / Shadowsocks / AnyTLS / VMess / HTTP / SOCKS5 / NW3 / Naive / TrustTunnel）渲染。

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;

use crate::models::{Inbound, InboundProtocol, Node, User};

use super::deeplink::encode_trusttunnel_deeplink;
use super::resolved::{ResolvedEndpoint, ResolvedTransport};
use super::{enc, host_port_bracket, non_empty};

fn push_ech_query(q: &mut String, ep: &ResolvedEndpoint<'_>) {
    if let Some(ech) = ep.ech_b64() {
        q.push_str(&format!("&ech={}", enc(&ech)));
    }
}

fn uri_transport_query(ep: &ResolvedEndpoint<'_>, default_host: &str) -> String {
    match &ep.transport {
        ResolvedTransport::Ws { path, host } => {
            format!(
                "&type=ws&path={}&host={}",
                enc(path),
                enc(host.unwrap_or(default_host))
            )
        }
        ResolvedTransport::Grpc { service_name } => {
            format!("&type=grpc&serviceName={}", enc(service_name))
        }
        ResolvedTransport::Xhttp {
            path,
            host,
            mode,
            h3,
            ..
        } => {
            let mut q = format!("&type=xhttp&path={}&mode={}", enc(path), enc(mode));
            if let Some(h) = host {
                q.push_str(&format!("&host={}", enc(h)));
            }
            if *h3 && ep.protocol != InboundProtocol::VlessReality {
                q.push_str("&alpn=h3");
            }
            if let Some(extra) = ep.transport.xhttp_extra_json() {
                q.push_str(&format!("&extra={}", enc(&extra.to_string())));
            }
            q
        }
        ResolvedTransport::HttpUpgrade { path, host } => format!(
            "&type=httpupgrade&path={}&host={}",
            enc(path),
            enc(host.unwrap_or(default_host))
        ),
        ResolvedTransport::Kcp { header, seed, .. } => {
            let mut q = format!("&type=kcp&headerType={}", enc(header));
            if let Some(s) = seed {
                q.push_str(&format!("&seed={}", enc(s)));
            }
            q
        }
        ResolvedTransport::Http { path, hosts } => {
            let host = hosts
                .first()
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_host);
            format!("&type=http&path={}&host={}", enc(path), enc(host))
        }
        ResolvedTransport::Quic => "&type=quic".to_owned(),
        ResolvedTransport::Raw | ResolvedTransport::Unknown => "&type=tcp".to_owned(),
    }
}

fn render_vmess_uri(ep: &ResolvedEndpoint<'_>, user: &User) -> String {
    let (net, host_hdr, path, hdr_type) = match &ep.transport {
        ResolvedTransport::Grpc { service_name } => {
            ("grpc", String::new(), service_name.clone(), "gun")
        }
        ResolvedTransport::HttpUpgrade { path, host } => (
            "httpupgrade",
            host.unwrap_or(ep.host).to_owned(),
            (*path).to_owned(),
            "none",
        ),
        ResolvedTransport::Kcp { header, seed, .. } => {
            ("kcp", String::new(), seed.unwrap_or("").to_owned(), *header)
        }
        ResolvedTransport::Http { path, hosts } => (
            "h2",
            hosts.first().cloned().unwrap_or_else(|| ep.host.to_owned()),
            (*path).to_owned(),
            "none",
        ),
        ResolvedTransport::Quic => ("quic", String::new(), String::new(), "none"),
        ResolvedTransport::Ws { path, host } => (
            "ws",
            host.unwrap_or(ep.host).to_owned(),
            (*path).to_owned(),
            "none",
        ),
        _ => (
            "ws",
            non_empty(ep.params.ws_host.as_deref())
                .unwrap_or(ep.host)
                .to_owned(),
            non_empty(ep.params.ws_path.as_deref())
                .unwrap_or("/ws")
                .to_owned(),
            "none",
        ),
    };
    let sni = ep.explicit_sni().unwrap_or(if host_hdr.is_empty() {
        ep.host
    } else {
        &host_hdr
    });
    let payload = json!({
        "v": "2",
        "ps": ep.tag,
        "add": ep.host,
        "port": ep.port.to_string(),
        "id": user.uuid,
        "aid": "0",
        "scy": "auto",
        "net": net,
        "type": hdr_type,
        "host": host_hdr,
        "path": path,
        "tls": if ep.optional_tls() { "tls" } else { "" },
        "sni": sni
    });
    format!(
        "vmess://{}",
        STANDARD.encode(payload.to_string().as_bytes())
    )
}

fn render_endpoint_uri(ep: &ResolvedEndpoint<'_>, user: &User) -> Option<String> {
    let host = host_port_bracket(ep.host);
    let port = ep.port;
    let name = enc(&ep.tag);
    let p = ep.params;
    let uri = match ep.protocol {
        InboundProtocol::VlessReality | InboundProtocol::VlessTls => {
            let is_reality = ep.protocol == InboundProtocol::VlessReality;
            let sni = if is_reality {
                ep.reality_sni()
            } else {
                ep.tls_sni()
            };
            let mut q = format!("encryption={}", enc(ep.vless_encryption_or_none()));
            if let Some(flow) = ep.vless_flow() {
                q.push_str(&format!("&flow={}", enc(flow)));
            }
            if is_reality {
                q.push_str(&format!(
                    "&security=reality&sni={}&fp=chrome&pbk={}&sid={}",
                    enc(sni),
                    enc(ep.reality_public_key()),
                    enc(ep.reality_short_id())
                ));
                if let Some(pqv) = ep.reality_pqv() {
                    q.push_str(&format!("&pqv={}", enc(pqv)));
                }
                q.push_str(&uri_transport_query(ep, sni));
            } else {
                q.push_str(&format!("&security=tls&sni={}", enc(sni)));
                push_ech_query(&mut q, ep);
                q.push_str(&uri_transport_query(ep, sni));
                q.push_str(&format!("&allowInsecure={}", u8::from(ep.allow_insecure())));
            }
            format!("vless://{}@{host}:{port}?{q}#{name}", user.uuid)
        }
        InboundProtocol::TrojanTls => {
            let sni = ep.tls_sni();
            let mut q = format!(
                "security=tls&sni={}&allowInsecure={}",
                enc(sni),
                u8::from(ep.allow_insecure())
            );
            push_ech_query(&mut q, ep);
            if !ep.transport.is_raw() {
                q.push_str(&uri_transport_query(ep, sni));
            }
            format!("trojan://{}@{host}:{port}?{q}#{name}", enc(&user.password))
        }
        InboundProtocol::Hysteria2 => {
            let mut q = format!(
                "sni={}&insecure={}",
                enc(ep.tls_sni()),
                u8::from(ep.allow_insecure())
            );
            push_ech_query(&mut q, ep);
            if let Some((kind, pass)) = ep.hy2_obfs() {
                q.push_str(&format!("&obfs={}&obfs-password={}", enc(kind), enc(pass)));
            }
            if let Some((ports, _)) = ep.hy2_ports() {
                q.push_str(&format!("&mport={}", enc(ports)));
            }
            format!(
                "hysteria2://{}@{host}:{port}?{q}#{name}",
                enc(&user.password)
            )
        }
        InboundProtocol::Tuic => {
            let alpn = ep.tuic_alpn().join(",");
            let mut q = format!(
                "congestion_control={}&alpn={}&sni={}&udp_relay_mode=native&allow_insecure={}",
                enc(ep.tuic_cc()),
                enc(&alpn),
                enc(ep.tls_sni()),
                u8::from(ep.allow_insecure())
            );
            if p.zero_rtt_handshake == Some(true) {
                q.push_str("&reduce_rtt=1");
            }
            push_ech_query(&mut q, ep);
            format!(
                "tuic://{}:{}@{host}:{port}?{q}#{name}",
                user.uuid,
                enc(&user.password)
            )
        }
        InboundProtocol::Shadowsocks => {
            let (method, password) = ep.ss_password(user);
            format!(
                "ss://{}@{host}:{port}#{name}",
                STANDARD.encode(format!("{method}:{password}").as_bytes())
            )
        }
        InboundProtocol::AnyTls => {
            let mut q = format!(
                "sni={}&insecure={}",
                enc(ep.tls_sni()),
                u8::from(ep.allow_insecure())
            );
            push_ech_query(&mut q, ep);
            format!("anytls://{}@{host}:{port}?{q}#{name}", enc(&user.password))
        }
        InboundProtocol::VmessWs => render_vmess_uri(ep, user),
        InboundProtocol::Socks5 | InboundProtocol::Mixed => {
            let cred = STANDARD.encode(format!("{}:{}", user.username, user.password).as_bytes());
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
            let mut q = format!("morph={}", u8::from(p.nw3_morph.unwrap_or(true)));
            if let Some(grade) = non_empty(p.nw3_grade.as_deref()) {
                q.push_str(&format!("&grade={}", enc(grade)));
            }
            if let Some(cipher) = non_empty(p.nw3_cipher.as_deref()) {
                q.push_str(&format!("&cipher={}", enc(cipher)));
            }
            format!(
                "nowhere://{}@{host}:{port}?{q}#{name}",
                enc(non_empty(p.nw3_key.as_deref()).unwrap_or(""))
            )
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
        InboundProtocol::TrustTunnel => encode_trusttunnel_deeplink(ep.node, ep.inbound, user),
        InboundProtocol::Wireguard
        | InboundProtocol::Snell
        | InboundProtocol::ShadowTls
        | InboundProtocol::DokodemoDoor
        | InboundProtocol::Sudoku => return None,
    };
    Some(uri)
}

pub fn render_uris(user: &User, endpoints: &[(&Node, &Inbound)]) -> Vec<String> {
    render_uris_with_info(user, endpoints, &[])
}

pub fn render_uris_with_info(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    info_labels: &[String],
) -> Vec<String> {
    let info_cred = STANDARD.encode("aes-128-gcm:info");
    let mut out: Vec<String> = info_labels
        .iter()
        .map(|label| format!("ss://{info_cred}@127.0.0.1:1#{}", enc(label)))
        .collect();
    out.extend(endpoints.iter().filter_map(|(node, inbound)| {
        render_endpoint_uri(&ResolvedEndpoint::new(node, inbound), user)
    }));
    out
}
