//! 订阅渲染共享的归一化中间视图（单源真值），消除各客户端渲染器对协议/传输/TLS 字段的重复提取与兜底。

use serde_json::{Map, Value, json};

use crate::compiler::{effective_transport_kind, wireguard_client_ip};
use crate::models::{Inbound, InboundParams, InboundProtocol, Node, User};

use super::{inbound_ech_b64, non_empty, proxy_display_name, ss_client_password};

fn grpc_service_name(path: &str) -> String {
    let svc = path.trim().trim_start_matches('/');
    let svc = svc.strip_suffix("/Tun").unwrap_or(svc);
    if svc.is_empty() { "grpc" } else { svc }.to_owned()
}

/// 已归一化的正交传输层视图。
#[derive(Clone, Debug)]
pub(super) enum ResolvedTransport<'a> {
    Raw,
    Ws {
        path: &'a str,
        host: Option<&'a str>,
    },
    Grpc {
        service_name: String,
    },
    Xhttp {
        path: &'a str,
        host: Option<&'a str>,
        mode: &'a str,
        h3: bool,
        x_padding_bytes: Option<&'a str>,
        no_sse_header: bool,
        sc_max_each_post_bytes: Option<u64>,
        sc_max_buffered_posts: Option<u64>,
        sc_stream_up_server_secs: Option<&'a str>,
    },
    HttpUpgrade {
        path: &'a str,
        host: Option<&'a str>,
    },
    Http {
        path: &'a str,
        hosts: &'a [String],
    },
    Kcp {
        header: &'a str,
        mtu: Option<u32>,
        tti: Option<u32>,
        seed: Option<&'a str>,
    },
    Quic,
    Unknown,
}

impl<'a> ResolvedTransport<'a> {
    pub(super) fn from_inbound(inbound: &'a Inbound) -> Self {
        let p = &inbound.params;
        match effective_transport_kind(inbound).as_deref() {
            None => Self::Raw,
            Some("ws") => Self::Ws {
                path: non_empty(p.ws_path.as_deref()).unwrap_or("/ws"),
                host: non_empty(p.ws_host.as_deref()),
            },
            Some("grpc") => Self::Grpc {
                service_name: grpc_service_name(
                    non_empty(p.grpc_path.as_deref()).unwrap_or("/grpc/Tun"),
                ),
            },
            Some("xhttp") => Self::Xhttp {
                path: non_empty(p.xhttp_path.as_deref()).unwrap_or("/xhttp"),
                host: non_empty(p.xhttp_host.as_deref()),
                mode: non_empty(p.xhttp_mode.as_deref()).unwrap_or("auto"),
                h3: p.xhttp_h3,
                x_padding_bytes: non_empty(p.xhttp_x_padding_bytes.as_deref()),
                no_sse_header: p.xhttp_no_sse_header,
                sc_max_each_post_bytes: p.xhttp_sc_max_each_post_bytes.filter(|v| *v > 0),
                sc_max_buffered_posts: p.xhttp_sc_max_buffered_posts.filter(|v| *v > 0),
                sc_stream_up_server_secs: non_empty(p.xhttp_sc_stream_up_server_secs.as_deref()),
            },
            Some("httpupgrade") => Self::HttpUpgrade {
                path: non_empty(p.httpupgrade_path.as_deref()).unwrap_or("/upgrade"),
                host: non_empty(p.httpupgrade_host.as_deref()),
            },
            Some("http") => Self::Http {
                path: non_empty(p.http_path.as_deref()).unwrap_or("/"),
                hosts: &p.http_hosts,
            },
            Some("kcp") => Self::Kcp {
                header: non_empty(p.kcp_header.as_deref()).unwrap_or("none"),
                mtu: p.kcp_mtu,
                tti: p.kcp_tti,
                seed: non_empty(p.kcp_seed.as_deref()),
            },
            Some("quic") => Self::Quic,
            Some(_) => Self::Unknown,
        }
    }

    pub(super) fn is_raw(&self) -> bool {
        matches!(self, Self::Raw)
    }

    pub(super) fn is_xhttp_h3(&self) -> bool {
        matches!(self, Self::Xhttp { h3: true, .. })
    }

    /// 构建 Xray / URI 共享的 XHTTP `extra` JSON 对象；若无可选项则返回 `None`。
    pub(super) fn xhttp_extra_json(&self) -> Option<Value> {
        let Self::Xhttp {
            x_padding_bytes,
            no_sse_header,
            sc_max_each_post_bytes,
            sc_max_buffered_posts,
            sc_stream_up_server_secs,
            ..
        } = self
        else {
            return None;
        };
        let mut extra = Map::new();
        if let Some(val) = x_padding_bytes {
            extra.insert("xPaddingBytes".into(), json!(val));
        }
        if *no_sse_header {
            extra.insert("noSSEHeader".into(), json!(true));
        }
        if let Some(n) = sc_max_each_post_bytes {
            extra.insert("scMaxEachPostBytes".into(), json!(n));
        }
        if let Some(n) = sc_max_buffered_posts {
            extra.insert("scMaxBufferedPosts".into(), json!(n));
        }
        if let Some(val) = sc_stream_up_server_secs {
            extra.insert("scStreamUpServerSecs".into(), json!(val));
        }
        if extra.is_empty() {
            None
        } else {
            Some(Value::Object(extra))
        }
    }
}

/// 一次归一化后的 `(Node, Inbound)` 订阅渲染视图。
pub(super) struct ResolvedEndpoint<'a> {
    pub node: &'a Node,
    pub inbound: &'a Inbound,
    pub params: &'a InboundParams,
    pub protocol: InboundProtocol,
    pub tag: String,
    pub host: &'a str,
    pub port: u16,
    pub transport: ResolvedTransport<'a>,
}

impl<'a> ResolvedEndpoint<'a> {
    pub(super) fn new(node: &'a Node, inbound: &'a Inbound) -> Self {
        Self {
            node,
            inbound,
            params: &inbound.params,
            protocol: inbound.protocol,
            tag: proxy_display_name(node, inbound),
            host: &node.public_host,
            port: inbound.client_port(),
            transport: ResolvedTransport::from_inbound(inbound),
        }
    }

    pub(super) fn tls_sni(&self) -> &'a str {
        non_empty(self.params.sni.as_deref()).unwrap_or(self.host)
    }

    pub(super) fn explicit_sni(&self) -> Option<&'a str> {
        non_empty(self.params.sni.as_deref())
    }

    pub(super) fn reality_sni(&self) -> &'a str {
        non_empty(self.params.reality_server_name.as_deref())
            .or_else(|| non_empty(self.params.reality_target.as_deref()))
            .unwrap_or("aws.amazon.com")
    }

    pub(super) fn reality_public_key(&self) -> &'a str {
        self.params.reality_public_key.as_deref().unwrap_or("")
    }

    pub(super) fn reality_short_id(&self) -> &'a str {
        self.params.reality_short_id.as_deref().unwrap_or("")
    }

    pub(super) fn reality_pqv(&self) -> Option<&'a str> {
        non_empty(self.params.reality_mldsa65_verify.as_deref())
    }

    pub(super) fn vless_flow(&self) -> Option<&'a str> {
        self.transport
            .is_raw()
            .then(|| non_empty(self.params.vless_flow.as_deref()).unwrap_or("xtls-rprx-vision"))
    }

    pub(super) fn vless_encryption(&self) -> Option<&'a str> {
        non_empty(self.params.vless_encryption.as_deref())
            .filter(|e| !e.eq_ignore_ascii_case("none"))
    }

    pub(super) fn vless_encryption_or_none(&self) -> &'a str {
        non_empty(self.params.vless_encryption.as_deref()).unwrap_or("none")
    }

    pub(super) fn ech_b64(&self) -> Option<String> {
        inbound_ech_b64(self.inbound)
    }

    pub(super) fn optional_tls(&self) -> bool {
        non_empty(self.params.tls_cert_path.as_deref()).is_some()
            && non_empty(self.params.tls_key_path.as_deref()).is_some()
    }

    pub(super) fn allow_insecure(&self) -> bool {
        self.params.allow_insecure
    }

    /// 返回 `(obfs_type, password)`；仅在配置了非空 `obfs_password` 时返回 `Some`。
    pub(super) fn hy2_obfs(&self) -> Option<(&'a str, &'a str)> {
        let pass = non_empty(self.params.obfs_password.as_deref())?;
        let kind = non_empty(self.params.obfs_type.as_deref()).unwrap_or("salamander");
        Some((kind, pass))
    }

    pub(super) fn hy2_is_gecko(&self) -> bool {
        matches!(self.hy2_obfs(), Some((k, _)) if k.eq_ignore_ascii_case("gecko"))
    }

    pub(super) fn hy2_ports(&self) -> Option<(&'a str, u32)> {
        let ports = non_empty(self.params.hy2_ports.as_deref())?;
        let interval = self
            .params
            .hy2_hop_interval
            .filter(|v| *v > 0)
            .unwrap_or(30);
        Some((ports, interval))
    }

    pub(super) fn up_mbps(&self) -> Option<u64> {
        self.params.up_mbps.filter(|v| *v > 0)
    }

    pub(super) fn down_mbps(&self) -> Option<u64> {
        self.params.down_mbps.filter(|v| *v > 0)
    }

    pub(super) fn tuic_cc(&self) -> &'a str {
        non_empty(self.params.congestion_control.as_deref()).unwrap_or("bbr")
    }

    pub(super) fn tuic_alpn(&self) -> Vec<&'a str> {
        if self.params.tuic_alpn.is_empty() {
            vec!["h3"]
        } else {
            self.params.tuic_alpn.iter().map(String::as_str).collect()
        }
    }

    pub(super) fn packet_encoding(&self) -> Option<&'static str> {
        if self.params.packetaddr {
            Some("packetaddr")
        } else if self.params.xudp == Some(true) {
            Some("xudp")
        } else {
            None
        }
    }

    pub(super) fn ss_password(&self, user: &User) -> (String, String) {
        ss_client_password(user, self.inbound)
    }

    pub(super) fn wg_client_ip(&self, user: &User, all_users: &[User]) -> String {
        let subnet = non_empty(self.params.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
        wireguard_client_ip(subnet, user.id, all_users).unwrap_or_else(|_| "10.88.0.2/32".into())
    }

    pub(super) fn shadowtls_handshake(&self) -> &'a str {
        non_empty(self.params.shadowtls_handshake_server.as_deref()).unwrap_or("aws.amazon.com")
    }
}
