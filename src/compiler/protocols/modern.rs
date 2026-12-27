use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::models::{Inbound, InboundParams, Node, User};

use super::super::common::{password_users, tls_security, validate_optional_tls_pair};
use super::super::{
    base_inbound_json, opt_str, opt_trimmed, require_str, set_opt_str, set_opt_trimmed,
};

pub(crate) fn compile_anytls(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let mut out = base_inbound_json("anytls", inbound);
    out["users"] = json!(password_users(node, inbound, active_users));
    out["security"] = tls_security(inbound)?;
    set_opt_str(&mut out, "padding_scheme", &p.anytls_padding_scheme);
    if let Some(idle_ms) = p.anytls_idle_session_timeout_ms {
        out["idle_session_timeout_ms"] = json!(idle_ms);
    }
    if !p.fallbacks.is_empty() {
        out["fallbacks"] = Value::Array(p.fallbacks.clone());
    }
    Ok(out)
}

pub(crate) fn compile_nw3(inbound: &Inbound) -> Result<Value> {
    let p = &inbound.params;
    let key = require_str(&p.nw3_key, &inbound.tag, "nw3_key")?;
    let mut out = base_inbound_json("nw3", inbound);
    out["key"] = json!(key);
    out["morph"] = json!(p.nw3_morph.unwrap_or(true));
    out["out"] = json!(opt_str(&p.nw3_out).unwrap_or("direct"));
    set_opt_str(&mut out, "grade", &p.nw3_grade);
    set_opt_str(&mut out, "cipher", &p.nw3_cipher);
    set_opt_str(&mut out, "dial", &p.nw3_dial);
    if let Some(rate) = p.nw3_rate {
        out["rate"] = json!(rate);
    }
    if let Some(etar) = p.nw3_etar {
        out["etar"] = json!(etar);
    }
    if validate_optional_tls_pair(&inbound.tag, p)? {
        out["security"] = tls_security(inbound)?;
    }
    Ok(out)
}

pub(crate) fn compile_snell(inbound: &Inbound, active_users: &[&User]) -> Result<Value> {
    let p = &inbound.params;
    let version = p.snell_version.unwrap_or(6);
    let psk = require_str(&p.snell_psk, &inbound.tag, "snell_psk")?;
    let mut out = base_inbound_json("snell", inbound);
    out["version"] = json!(version);
    out["psk"] = json!(psk);
    if version == 6 {
        set_opt_str(&mut out, "mode", &p.snell_mode);
        if !active_users.is_empty() {
            let users: Vec<Value> = active_users
                .iter()
                .map(|u| json!({ "name": u.username, "userkey": u.password }))
                .collect();
            out["users"] = json!(users);
        }
    } else {
        set_opt_str(&mut out, "obfs_mode", &p.snell_obfs_mode);
    }
    Ok(out)
}

pub(crate) fn compile_naive(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let mut out = base_inbound_json("naive", inbound);
    out["users"] = json!(password_users(node, inbound, active_users));
    out["security"] = tls_security(inbound)?;
    if p.naive_h3 {
        out["h3"] = json!(true);
    }
    if p.naive_h1_padding {
        out["h1_padding"] = json!(true);
    }
    Ok(out)
}

pub(crate) fn compile_shadowtls(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    let server = opt_str(&p.shadowtls_handshake_server).unwrap_or("aws.amazon.com");
    let server_port = p.shadowtls_handshake_port.unwrap_or(443);
    let detour = opt_str(&p.shadowtls_detour).ok_or_else(|| {
        anyhow::anyhow!(
            "ShadowTLS 入站 {} 必须配置 shadowtls_detour（内层代理 tag）",
            inbound.tag
        )
    })?;
    let mut out = base_inbound_json("shadowtls", inbound);
    out["version"] = json!(3);
    out["users"] = json!(password_users(node, inbound, active_users));
    out["handshake"] = json!({ "server": server, "server_port": server_port });
    out["strict_mode"] = json!(p.shadowtls_strict_mode);
    out["detour"] = json!(detour);
    set_opt_str(&mut out, "wildcard_sni", &p.shadowtls_wildcard_sni);
    Ok(out)
}

pub(crate) fn compile_trusttunnel(
    node: &Node,
    inbound: &Inbound,
    active_users: &[&User],
) -> Result<Value> {
    let p = &inbound.params;
    if p.tt_udp_idle_timeout_secs == Some(0) {
        bail!(
            "TrustTunnel 入站 {} 的 tt_udp_idle_timeout_secs 不得为 0",
            inbound.tag
        );
    }
    for u in active_users {
        if u.username.contains(':') {
            bail!(
                "TrustTunnel 入站 {} 的用户名 {:?} 不得包含 ':'",
                inbound.tag,
                u.username
            );
        }
    }
    let mut out = base_inbound_json("trusttunnel", inbound);
    out["users"] = json!(password_users(node, inbound, active_users));
    out["security"] = tls_security(inbound)?;
    if p.tt_h3 {
        out["h3"] = json!(true);
    }
    if let Some(secs) = p.tt_udp_idle_timeout_secs.filter(|s| *s > 0) {
        out["udp_idle_timeout_secs"] = json!(secs);
    }
    Ok(out)
}

pub(crate) fn compile_sudoku(inbound: &Inbound) -> Result<Value> {
    let p = &inbound.params;
    validate_sudoku_params(&inbound.tag, p)?;
    let key = opt_trimmed(&p.sudoku_key)
        .ok_or_else(|| anyhow::anyhow!("入站 {} 缺少 sudoku_key", inbound.tag))?;
    let mut out = base_inbound_json("sudoku", inbound);
    out["key"] = json!(key);
    set_opt_trimmed(&mut out, "aead_method", &p.sudoku_aead);
    set_opt_trimmed(&mut out, "table_type", &p.sudoku_table_type);
    set_opt_trimmed(&mut out, "custom_table", &p.sudoku_custom_table);
    if let Some(min) = p.sudoku_padding_min {
        out["padding_min"] = json!(min);
    }
    if let Some(max) = p.sudoku_padding_max {
        out["padding_max"] = json!(max);
    }
    if let Some(pure) = p.sudoku_pure_downlink {
        out["enable_pure_downlink"] = json!(pure);
    }
    let mut hm = serde_json::Map::new();
    if p.sudoku_httpmask_disable {
        hm.insert("disable".to_owned(), json!(true));
    } else {
        if let Some(mode) = opt_trimmed(&p.sudoku_httpmask_mode) {
            hm.insert("mode".to_owned(), json!(mode));
        }
        if let Some(path_root) = opt_trimmed(&p.sudoku_httpmask_path_root) {
            hm.insert("path_root".to_owned(), json!(path_root));
        }
    }
    if !hm.is_empty() {
        out["httpmask"] = Value::Object(hm);
    }
    if !p.fallbacks.is_empty() {
        out["fallbacks"] = Value::Array(p.fallbacks.clone());
    }
    if validate_optional_tls_pair(&inbound.tag, p)? {
        out["security"] = tls_security(inbound)?;
    }
    Ok(out)
}

/// 校验 Sudoku 入站参数（对齐 Dubhe `crates/dubhe-config/src/sudoku.rs`）。
pub fn validate_sudoku_params(tag: &str, p: &InboundParams) -> Result<()> {
    if let Some(aead) = opt_trimmed(&p.sudoku_aead)
        && !matches!(aead, "chacha20-poly1305" | "aes-128-gcm" | "none")
    {
        bail!(
            "Sudoku 入站 {tag} 的 sudoku_aead 必须是 chacha20-poly1305、aes-128-gcm 或 none，当前为 {aead:?}"
        );
    }

    if let Some(table_type) = opt_trimmed(&p.sudoku_table_type) {
        let raw = table_type.to_ascii_lowercase();
        let valid_direct = matches!(
            raw.as_str(),
            "prefer_entropy" | "entropy" | "prefer_ascii" | "ascii"
        );
        let valid_asym = raw
            .strip_prefix("up_")
            .and_then(|rest| rest.split_once("_down_"))
            .is_some_and(|(up, down)| {
                let valid_tok = |t: &str| {
                    matches!(
                        t.trim(),
                        "ascii" | "prefer_ascii" | "entropy" | "prefer_entropy"
                    )
                };
                valid_tok(up) && valid_tok(down)
            });
        if !valid_direct && !valid_asym {
            bail!("Sudoku 入站 {tag} 的 sudoku_table_type 无效: {table_type:?}");
        }
    }

    let (eff_min, eff_max) = p.effective_sudoku_padding();
    if eff_min > 100 || eff_max > 100 || eff_min > eff_max {
        bail!(
            "Sudoku 入站 {tag} 的 padding_min/padding_max 必须满足 0 <= min <= max <= 100（当前生效 {eff_min}..={eff_max}）"
        );
    }

    if let Some(pattern) = opt_trimmed(&p.sudoku_custom_table) {
        let cleaned: String = pattern
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if !cleaned.is_empty() {
            if cleaned.len() != 8 {
                bail!("Sudoku 入站 {tag} 的 sudoku_custom_table 必须是恰好 8 个字符");
            }
            let (mut x, mut pc, mut v) = (0usize, 0usize, 0usize);
            for ch in cleaned.chars() {
                match ch {
                    'x' => x += 1,
                    'p' => pc += 1,
                    'v' => v += 1,
                    _ => bail!(
                        "Sudoku 入站 {tag} 的 sudoku_custom_table 包含非法字符 {ch:?}（仅允许 x/p/v）"
                    ),
                }
            }
            if x != 2 || pc != 2 || v != 4 {
                bail!(
                    "Sudoku 入站 {tag} 的 sudoku_custom_table 必须恰好包含 2 个 x、2 个 p 和 4 个 v"
                );
            }
        }
    }

    if let Some(mode) = opt_trimmed(&p.sudoku_httpmask_mode) {
        let low = mode.to_ascii_lowercase();
        if !matches!(low.as_str(), "legacy" | "stream" | "poll" | "auto" | "ws") {
            bail!("Sudoku 入站 {tag} 的 sudoku_httpmask_mode 无效: {mode:?}");
        }
    }

    if let Some(root) = opt_trimmed(&p.sudoku_httpmask_path_root) {
        let trimmed = root.trim_matches('/');
        if !trimmed.is_empty()
            && (trimmed.contains('/')
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        {
            bail!(
                "Sudoku 入站 {tag} 的 sudoku_httpmask_path_root 必须是仅含 [A-Za-z0-9_-] 的单段路径: {root:?}"
            );
        }
    }

    if let Some(mux) = opt_trimmed(&p.sudoku_multiplex) {
        let low = mux.to_ascii_lowercase();
        if !matches!(low.as_str(), "off" | "auto" | "on") {
            bail!("Sudoku 入站 {tag} 的 sudoku_multiplex 必须是 off、auto 或 on: {mux:?}");
        }
    }

    Ok(())
}
