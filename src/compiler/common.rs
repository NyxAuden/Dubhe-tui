use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::models::{Inbound, InboundParams, InboundProtocol, Node, User};

use super::{effective_transport_kind, opt_str, opt_trimmed};

pub(super) fn supports_proxy_protocol(inbound: &Inbound) -> bool {
    if !inbound.protocol.spec().supports_proxy_protocol {
        return false;
    }
    let tr = effective_transport_kind(inbound);
    if matches!(tr.as_deref(), Some("kcp" | "quic")) {
        return false;
    }
    if tr.as_deref() == Some("xhttp")
        && inbound.params.xhttp_h3
        && inbound.protocol != InboundProtocol::VlessReality
    {
        return false;
    }
    true
}

pub(super) fn has_tls_paths(p: &InboundParams) -> bool {
    opt_str(&p.tls_cert_path).is_some() && opt_str(&p.tls_key_path).is_some()
}

pub(super) fn tls_security(inbound: &Inbound) -> Result<Value> {
    let cert = opt_str(&inbound.params.tls_cert_path)
        .ok_or_else(|| anyhow::anyhow!("入站 {} 需要 tls_cert_path", inbound.tag))?;
    let key = opt_str(&inbound.params.tls_key_path)
        .ok_or_else(|| anyhow::anyhow!("入站 {} 需要 tls_key_path", inbound.tag))?;
    let mut obj = json!({
        "type": "tls",
        "certificate": cert,
        "private_key": key
    });
    let raw_vless = inbound.protocol == InboundProtocol::VlessTls
        && opt_trimmed(&inbound.params.transport_type)
            .filter(|s| !s.eq_ignore_ascii_case("raw"))
            .is_none();
    if inbound.protocol.supports_ktls() && !raw_vless {
        if inbound.params.tls_kernel_tx {
            obj["kernel_tx"] = json!(true);
        }
        if inbound.params.tls_kernel_rx {
            obj["kernel_rx"] = json!(true);
        }
    }
    if inbound.protocol != InboundProtocol::Nw3
        && let (Some(ech_cfg), Some(ech_priv)) = (
            inbound
                .params
                .ech_config
                .as_deref()
                .and_then(crate::crypto::normalize_ech_config_base64),
            opt_trimmed(&inbound.params.ech_private_key),
        )
    {
        let mut ech_obj = json!({
            "config": ech_cfg,
            "private_key": ech_priv
        });
        if let (Some(prev_cfg), Some(prev_priv)) = (
            inbound
                .params
                .ech_previous_config
                .as_deref()
                .and_then(crate::crypto::normalize_ech_config_base64),
            opt_trimmed(&inbound.params.ech_previous_private_key),
        ) {
            ech_obj["previous_keys"] = json!([{
                "config": prev_cfg,
                "private_key": prev_priv
            }]);
        }
        obj["ech"] = ech_obj;
    }
    Ok(obj)
}

pub(super) fn password_users(node: &Node, inbound: &Inbound, active_users: &[&User]) -> Vec<Value> {
    if active_users.is_empty() {
        vec![json!({
            "name": "__dubhe_locked__",
            "password": locked_password(&node.dubhe_api_token, &inbound.tag)
        })]
    } else {
        active_users
            .iter()
            .map(|u| json!({ "name": u.username, "password": u.password }))
            .collect()
    }
}

pub(super) fn vless_users(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
    flow: Option<&str>,
) -> Vec<Value> {
    let build = |name: &str, uuid: &str| {
        let mut entry = json!({ "name": name, "uuid": uuid });
        if let Some(flow) = flow {
            entry["flow"] = json!(flow);
        }
        entry
    };
    if active_users.is_empty() {
        vec![build(
            "__dubhe_locked__",
            &locked_uuid(&node.dubhe_api_token, &inbound.tag),
        )]
    } else {
        active_users
            .iter()
            .map(|u| build(&u.username, &u.uuid))
            .collect()
    }
}

pub(super) fn apply_quic_cc(out: &mut Value, p: &InboundParams) {
    let cc = opt_str(&p.congestion_control).or_else(|| opt_str(&p.bbr_profile).map(|_| "bbr"));
    if let Some(cc) = cc {
        out["congestion_control"] = json!(cc);
    }
    if let Some(profile) = opt_str(&p.bbr_profile)
        && cc == Some("bbr")
    {
        out["bbr_profile"] = json!(profile);
    }
}

pub(super) fn format_listen(ip: &str, port: u16) -> String {
    let trimmed = ip.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn derive_locked_seed(secret: &str, tag: &str, domain: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(b":");
    h.update(secret.as_bytes());
    h.update(b":");
    h.update(tag.as_bytes());
    h.finalize().into()
}

pub(super) fn locked_uuid(secret: &str, tag: &str) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-uuid");
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&seed[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

pub(super) fn locked_password(secret: &str, tag: &str) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-pass");
    hex::encode(&seed[..16])
}

pub(super) fn locked_ss2022_psk(secret: &str, tag: &str, len: usize) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-ss2022");
    STANDARD.encode(&seed[..len])
}

pub(super) fn locked_wg_pubkey(secret: &str, tag: &str) -> String {
    let seed = derive_locked_seed(secret, tag, "dubhe-tui-locked-wg");
    let sk = x25519_dalek::StaticSecret::from(seed);
    let pk = x25519_dalek::PublicKey::from(&sk);
    STANDARD.encode(pk.as_bytes())
}
