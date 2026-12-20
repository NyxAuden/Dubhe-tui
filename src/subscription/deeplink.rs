//! TrustTunnel `tt://` RFC 9000 VarInt + TLV 深链编码。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::models::{Inbound, Node, User};

use super::{host_port_bracket, non_empty, proxy_display_name};

fn push_quic_varint(buf: &mut Vec<u8>, value: u64) {
    if value <= 63 {
        buf.push(value as u8);
    } else if value <= 16_383 {
        buf.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value <= 1_073_741_823 {
        buf.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        buf.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub(super) fn push_tt_tlv(buf: &mut Vec<u8>, tag: u64, value: &[u8]) {
    push_quic_varint(buf, tag);
    push_quic_varint(buf, value.len() as u64);
    buf.extend_from_slice(value);
}

/// 编码官方 TrustTunnel Deep Link (`tt://?<base64url TLV>` v1，RFC 9000 VarInt)。
pub(super) fn encode_trusttunnel_deeplink(node: &Node, inbound: &Inbound, user: &User) -> String {
    let p = &inbound.params;
    let sni_opt = non_empty(p.sni.as_deref());
    let public_host_is_ip = node
        .public_host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    let (hostname, custom_sni) = match sni_opt {
        Some(sni) if !public_host_is_ip && !sni.eq_ignore_ascii_case(node.public_host.trim()) => {
            (node.public_host.as_str(), Some(sni))
        }
        Some(sni) => (sni, None),
        None => (node.public_host.as_str(), None),
    };
    let addr = format!(
        "{}:{}",
        host_port_bracket(&node.public_host),
        inbound.client_port()
    );
    let display_name = proxy_display_name(node, inbound);

    let mut payload = Vec::with_capacity(128);
    // 0x00: version = VarInt 1
    push_tt_tlv(&mut payload, 0x00, &[0x01]);
    // 0x01: hostname
    push_tt_tlv(&mut payload, 0x01, hostname.as_bytes());
    // 0x02: addresses
    push_tt_tlv(&mut payload, 0x02, addr.as_bytes());
    // 0x03: custom_sni（仅在 public_host 为域名且显式 sni 与其不同时填入）
    if let Some(sni) = custom_sni {
        push_tt_tlv(&mut payload, 0x03, sni.as_bytes());
    }
    // 0x05: username
    push_tt_tlv(&mut payload, 0x05, user.username.as_bytes());
    // 0x06: password
    push_tt_tlv(&mut payload, 0x06, user.password.as_bytes());
    // 0x07: skip_verification（默认 false，仅 true 时编码）
    if p.allow_insecure {
        push_tt_tlv(&mut payload, 0x07, &[0x01]);
    }
    // 0x09: upstream_protocol (0x01 = http2, 0x02 = http3)
    push_tt_tlv(&mut payload, 0x09, &[if p.tt_h3 { 0x02 } else { 0x01 }]);
    // 0x0C: name
    push_tt_tlv(&mut payload, 0x0C, display_name.as_bytes());

    format!("tt://?{}", URL_SAFE_NO_PAD.encode(payload))
}
