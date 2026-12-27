//! 入站协议默认参数与密钥自动填充逻辑。

use anyhow::Result;
use jiff::Timestamp;

use crate::crypto::{
    generate_nw3_key, generate_snell_psk, generate_ss2022_psk, generate_sudoku_key,
    generate_wireguard_keypair,
};
use crate::models::{InboundParams, InboundProtocol};

pub(super) fn autofill_inbound_params(
    protocol: InboundProtocol,
    params: &mut InboundParams,
) -> Result<()> {
    match protocol {
        InboundProtocol::VlessReality => {
            if params
                .reality_private_key
                .as_deref()
                .unwrap_or("")
                .is_empty()
            {
                let (priv_k, pub_k) = crate::crypto::generate_reality_keypair();
                params.reality_private_key = Some(priv_k);
                params.reality_public_key = Some(pub_k);
            }
            if params.reality_short_id.as_deref().unwrap_or("").is_empty() {
                params.reality_short_id = Some(crate::crypto::generate_short_id(8));
            }
            if crate::reality_probe::is_auto_target(params.reality_target.as_deref()) {
                params.reality_target = Some(crate::reality_probe::fallback_diverse_target(&[]));
            }
            if params.reality_target_port.is_none() {
                params.reality_target_port = Some(443);
            }
            if crate::reality_probe::is_auto_target(params.reality_server_name.as_deref()) {
                params.reality_server_name = params.reality_target.clone();
            }
            if params.vless_flow.is_none() {
                params.vless_flow = Some("xtls-rprx-vision".to_owned());
            }
        }
        InboundProtocol::Shadowsocks => {
            let method = params
                .ss_method
                .get_or_insert_with(|| "2022-blake3-aes-128-gcm".to_owned())
                .clone();
            if params
                .ss_server_password
                .as_deref()
                .unwrap_or("")
                .is_empty()
            {
                let bytes = if method.contains("256") || method.contains("chacha20") {
                    32
                } else {
                    16
                };
                params.ss_server_password = Some(generate_ss2022_psk(bytes));
            }
        }
        InboundProtocol::Wireguard => {
            if params.wg_private_key.as_deref().unwrap_or("").is_empty() {
                let (priv_k, pub_k) = generate_wireguard_keypair();
                params.wg_private_key = Some(priv_k);
                params.wg_public_key = Some(pub_k);
            } else if params.wg_public_key.as_deref().unwrap_or("").is_empty()
                && let Some(priv_k) = params.wg_private_key.as_deref()
            {
                params.wg_public_key = Some(crate::crypto::wireguard_public_from_private(priv_k)?);
            }
            if params.wg_subnet.as_deref().unwrap_or("").is_empty() {
                params.wg_subnet = Some("10.88.0.1/24".to_owned());
            }
            if params.wg_mtu.is_none() {
                params.wg_mtu = Some(1420);
            }
        }
        InboundProtocol::VmessWs if params.ws_path.as_deref().unwrap_or("").is_empty() => {
            params.ws_path = Some("/ws".to_owned());
        }
        InboundProtocol::Tuic
            if params
                .congestion_control
                .as_deref()
                .unwrap_or("")
                .is_empty() =>
        {
            params.congestion_control = Some("bbr".to_owned());
        }
        InboundProtocol::Nw3 => {
            if params.nw3_key.as_deref().unwrap_or("").is_empty() {
                params.nw3_key = Some(generate_nw3_key());
            }
            if params.nw3_morph.is_none() {
                params.nw3_morph = Some(true);
            }
            // 默认使用 full + chacha，确保与 Anywhere 客户端及 Nowhere 3.5/3.6 均兼容；
            // 高级用户可显式设为 core / aes。
            if params.nw3_grade.as_deref().unwrap_or("").is_empty() {
                params.nw3_grade = Some("full".to_owned());
            }
            if params.nw3_cipher.as_deref().unwrap_or("").is_empty() {
                params.nw3_cipher = Some("chacha".to_owned());
            }
            if params.nw3_out.as_deref().unwrap_or("").is_empty() {
                params.nw3_out = Some("direct".to_owned());
            }
        }
        InboundProtocol::Snell => {
            if params.snell_version.is_none() {
                params.snell_version = Some(6);
            }
            if params.snell_psk.as_deref().unwrap_or("").is_empty() {
                params.snell_psk = Some(generate_snell_psk());
            }
        }
        InboundProtocol::ShadowTls => {
            if crate::reality_probe::is_auto_target(params.shadowtls_handshake_server.as_deref()) {
                params.shadowtls_handshake_server =
                    Some(crate::reality_probe::fallback_diverse_target(&[]));
            }
            if params.shadowtls_handshake_port.is_none() {
                params.shadowtls_handshake_port = Some(443);
            }
        }
        InboundProtocol::DokodemoDoor => {
            if params.dokodemo_address.as_deref().unwrap_or("").is_empty() {
                params.dokodemo_address = Some("127.0.0.1".to_owned());
            }
            if params.dokodemo_port.is_none() {
                params.dokodemo_port = Some(53);
            }
            if params.dokodemo_network.as_deref().unwrap_or("").is_empty() {
                params.dokodemo_network = Some("tcp,udp".to_owned());
            }
        }
        InboundProtocol::Sudoku => {
            if params.sudoku_key.as_deref().unwrap_or("").trim().is_empty() {
                params.sudoku_key = Some(generate_sudoku_key());
            }
            if params
                .sudoku_aead
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                params.sudoku_aead = Some("chacha20-poly1305".to_owned());
            }
            if params
                .sudoku_table_type
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                params.sudoku_table_type = Some("prefer_entropy".to_owned());
            }
            if params
                .sudoku_httpmask_mode
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                params.sudoku_httpmask_mode = Some("legacy".to_owned());
            }
        }
        _ => {}
    }
    // 仅当 ech_public_name 非空且 ech_config 与 ech_private_key 两者均为空时才自动生成；
    // 若用户只填了其中一个，绝不覆盖用户填写的那一半，交由随后的 validate_ech_params 报错。
    if protocol.supports_ech() {
        let pub_name = params
            .ech_public_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_cfg = params
            .ech_config
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let has_priv = params
            .ech_private_key
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if let Some(pub_name) = pub_name
            && !has_cfg
            && !has_priv
        {
            let kp = crate::crypto::generate_ech_keypair(pub_name)?;
            params.ech_public_name = Some(kp.public_name);
            params.ech_config = Some(kp.config_base64);
            params.ech_private_key = Some(kp.private_key_base64);
            if params.ech_rotated_at_ms.is_none() {
                params.ech_rotated_at_ms = Some(Timestamp::now().as_millisecond());
            }
        }
    }
    Ok(())
}
