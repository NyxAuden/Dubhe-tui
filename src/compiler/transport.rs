use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::models::{Inbound, InboundProtocol};

use super::{effective_transport_kind, opt_str, opt_trimmed, set_opt_str, set_opt_trimmed};

fn parse_xhttp_padding_range(raw: &str) -> Result<(usize, usize)> {
    let trimmed = raw.trim();
    if let Ok(n) = trimmed.parse::<usize>() {
        if n > 16_384 {
            bail!("xhttp_x_padding_bytes 超出 Dubhe 上限 16384: {trimmed}");
        }
        return Ok((n, n));
    }
    let fmt_err = || {
        anyhow::anyhow!(
            "xhttp_x_padding_bytes 格式应为整数或 \"from-to\"（如 100-1000），收到: {trimmed}"
        )
    };
    let (left, right) = trimmed.split_once('-').ok_or_else(fmt_err)?;
    let a = left.trim().parse::<usize>().map_err(|_| fmt_err())?;
    let b = right.trim().parse::<usize>().map_err(|_| fmt_err())?;
    let (from, to) = (a.min(b), a.max(b));
    if to > 16_384 {
        bail!("xhttp_x_padding_bytes 超出 Dubhe 上限 16384: {trimmed}");
    }
    Ok((from, to))
}

fn fallback_opt<'a>(primary: &'a Option<String>, secondary: &'a Option<String>) -> Option<&'a str> {
    opt_str(primary).or_else(|| opt_str(secondary))
}

pub(super) fn compile_v2ray_transport(inbound: &Inbound) -> Result<Option<Value>> {
    let p = &inbound.params;
    let Some(kind) = effective_transport_kind(inbound) else {
        return Ok(None);
    };
    let transport = match kind.as_str() {
        "ws" => {
            let mut obj = json!({ "type": "ws", "path": opt_str(&p.ws_path).unwrap_or("/ws") });
            set_opt_str(&mut obj, "host", &p.ws_host);
            obj
        }
        "grpc" => {
            let path = fallback_opt(&p.grpc_path, &p.ws_path).unwrap_or("/grpc/Tun");
            let mut obj = json!({ "type": "grpc", "path": path });
            set_opt_str(&mut obj, "multi_path", &p.grpc_multi_path);
            obj
        }
        "xhttp" => {
            let path = fallback_opt(&p.xhttp_path, &p.ws_path).unwrap_or("/xhttp");
            let mut obj = json!({ "type": "xhttp", "path": path });
            if let Some(host) = fallback_opt(&p.xhttp_host, &p.ws_host) {
                obj["host"] = json!(host);
            }
            set_opt_str(&mut obj, "mode", &p.xhttp_mode);
            if p.xhttp_h3 && inbound.protocol != InboundProtocol::VlessReality {
                obj["h3"] = json!(true);
            }
            if let Some(raw_pad) = opt_trimmed(&p.xhttp_x_padding_bytes) {
                // Dubhe 顶层 x_padding 严格接受 {"from": usize, "to": usize}（deny_unknown_fields）。
                let (from, to) = parse_xhttp_padding_range(raw_pad)?;
                obj["x_padding"] = json!({ "from": from, "to": to });
            }
            if p.xhttp_no_sse_header {
                obj["no_sse_header"] = json!(true);
            }
            if let Some(n) = p.xhttp_sc_max_each_post_bytes.filter(|v| *v > 0) {
                obj["sc_max_each_post_bytes"] = json!(n);
            }
            if let Some(n) = p.xhttp_sc_max_buffered_posts.filter(|v| *v > 0) {
                obj["sc_max_buffered_posts"] = json!(n);
            }
            set_opt_trimmed(
                &mut obj,
                "sc_stream_up_server_secs",
                &p.xhttp_sc_stream_up_server_secs,
            );
            obj
        }
        "httpupgrade" => {
            let path = fallback_opt(&p.httpupgrade_path, &p.ws_path).unwrap_or("/upgrade");
            let mut obj = json!({ "type": "httpupgrade", "path": path });
            if let Some(host) = fallback_opt(&p.httpupgrade_host, &p.ws_host) {
                obj["host"] = json!(host);
            }
            obj
        }
        "kcp" => {
            let mut obj = json!({ "type": "kcp" });
            if let Some(mtu) = p.kcp_mtu {
                obj["mtu"] = json!(mtu);
            }
            if let Some(tti) = p.kcp_tti {
                obj["tti"] = json!(tti);
            }
            set_opt_str(&mut obj, "seed", &p.kcp_seed);
            if let Some(header) = opt_str(&p.kcp_header) {
                let lowered = header.to_ascii_lowercase();
                let kind = match lowered.as_str() {
                    "wechat-video" => "wechat",
                    other => other,
                };
                obj["header"] = json!({ "type": kind });
            }
            obj
        }
        "http" => {
            let path = fallback_opt(&p.http_path, &p.ws_path).unwrap_or("/");
            let mut obj = json!({ "type": "http", "path": path });
            if !p.http_hosts.is_empty() {
                obj["host"] = json!(p.http_hosts);
            } else if let Some(host) = opt_str(&p.ws_host) {
                obj["host"] = json!([host]);
            }
            obj
        }
        "quic" => json!({ "type": "quic" }),
        other => bail!("入站 {} 使用了不支持的传输类型: {other}", inbound.tag),
    };
    Ok(Some(transport))
}
