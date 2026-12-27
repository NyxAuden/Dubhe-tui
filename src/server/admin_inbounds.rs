//! 入站域管理 API：入站 CRUD、启停、自动伪装目标选择、ECH 轮换与密钥生成。

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::crypto::{
    generate_nw3_key, generate_reality_keypair, generate_secret_token, generate_short_id,
    generate_snell_psk, generate_ss2022_psk, generate_uuid, generate_wireguard_keypair,
};
use crate::models::{CreateInboundRequest, InboundProtocol, RealityProbeRequest};
use crate::reality_probe::{fallback_diverse_target, is_auto_target};

use super::admin_nodes::collect_node_used_camouflage_targets;
use super::security::auth;
use super::{ApiErr, ControlState, bad_req, internal_err};

#[derive(Deserialize)]
pub(super) struct InboundQuery {
    node_id: Option<i64>,
}

pub(super) async fn api_list_inbounds(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<InboundQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list = state.store.list_inbounds(q.node_id).map_err(internal_err)?;
    Ok(Json(json!(list)))
}

async fn resolve_auto_camouflage_target(
    state: &ControlState,
    req: &mut CreateInboundRequest,
    exclude_inbound_id: Option<i64>,
) {
    let need_reality = req.protocol == InboundProtocol::VlessReality
        && is_auto_target(req.params.reality_target.as_deref());
    let need_shadowtls = req.protocol == InboundProtocol::ShadowTls
        && is_auto_target(req.params.shadowtls_handshake_server.as_deref());
    if !need_reality && !need_shadowtls {
        return;
    }

    let exclude =
        collect_node_used_camouflage_targets(&state.store, req.node_id, exclude_inbound_id);
    let chosen = if let Ok(Some(node)) = state.store.get_node(req.node_id) {
        let probe_req = RealityProbeRequest {
            reference_host: Some(node.public_host.clone()),
            exclude_domains: exclude.clone(),
            scan_neighbors: false,
            timeout_ms: Some(1800),
            top_n: Some(10),
            ..Default::default()
        };
        state
            .sync
            .client
            .probe_reality(&node, &probe_req)
            .await
            .ok()
            .and_then(|r| r.recommended)
            .unwrap_or_else(|| fallback_diverse_target(&exclude))
    } else {
        fallback_diverse_target(&exclude)
    };

    if need_reality {
        req.params.reality_target = Some(chosen.clone());
        if is_auto_target(req.params.reality_server_name.as_deref()) {
            req.params.reality_server_name = Some(chosen);
        }
    } else if need_shadowtls {
        req.params.shadowtls_handshake_server = Some(chosen);
    }
}

pub(super) async fn api_create_inbound(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(mut req): Json<CreateInboundRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    resolve_auto_camouflage_target(&state, &mut req, None).await;
    let item = state.store.create_inbound(req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(item)))
}

pub(super) async fn api_update_inbound(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(mut req): Json<CreateInboundRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    resolve_auto_camouflage_target(&state, &mut req, Some(id)).await;
    let item = state.store.update_inbound(id, req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(item)))
}

pub(super) async fn api_toggle_inbound(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let item = state.store.toggle_inbound(id).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(item)))
}

#[derive(Default, Deserialize)]
pub(super) struct RotateEchRequest {
    #[serde(default)]
    public_name: Option<String>,
}

pub(super) async fn api_rotate_inbound_ech(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    body: Option<Json<RotateEchRequest>>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let pub_name = body.and_then(|Json(b)| b.public_name);
    let now_ms = Timestamp::now().as_millisecond();
    let item = state
        .store
        .rotate_inbound_ech(id, pub_name.as_deref(), now_ms)
        .map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(item)))
}

pub(super) async fn api_delete_inbound(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<StatusCode, ApiErr> {
    auth(&headers, &state)?;
    if state.store.delete_inbound(id).map_err(internal_err)? {
        state.sync.trigger_sync();
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "inbound not found" })),
        ))
    }
}

#[derive(Default, Deserialize)]
pub(super) struct KeygenQuery {
    #[serde(default)]
    public_name: Option<String>,
}

pub(super) async fn api_keygen(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<KeygenQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let ech_public_name = match q
        .public_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => crate::crypto::validate_dns_name(raw, "ECH public_name").map_err(bad_req)?,
        None => "ech.example.net".to_owned(),
    };
    let (r_priv, r_pub) = generate_reality_keypair();
    let (w_priv, w_pub) = generate_wireguard_keypair();
    let (vless_dec, vless_enc) = crate::crypto::generate_vless_encryption_pair();
    let awg = crate::crypto::generate_amnezia_wg_params();
    let ech = crate::crypto::generate_ech_keypair(&ech_public_name).map_err(internal_err)?;
    let ech_https_rr = crate::crypto::format_ech_https_rr(&ech.public_name, &ech.config_base64);
    let dubhe_bin = state
        .store
        .list_nodes()
        .ok()
        .and_then(|ns| {
            ns.into_iter()
                .find(|n| {
                    n.mode == crate::models::NodeMode::Local && !n.dubhe_bin.trim().is_empty()
                })
                .map(|n| n.dubhe_bin)
        })
        .unwrap_or_else(|| "dubhe".to_owned());
    let mldsa =
        tokio::task::spawn_blocking(move || crate::crypto::generate_mldsa65_via_dubhe(&dubhe_bin))
            .await
            .ok()
            .flatten();
    let mut payload = json!({
        "reality_private_key": r_priv,
        "reality_public_key": r_pub,
        "reality_short_id": generate_short_id(8),
        "vless_decryption": vless_dec,
        "vless_encryption": vless_enc,
        "wg_private_key": w_priv,
        "wg_public_key": w_pub,
        "amnezia_wg": awg,
        "ss2022_psk_16": generate_ss2022_psk(16),
        "ss2022_psk_32": generate_ss2022_psk(32),
        "nw3_key": generate_nw3_key(),
        "snell_psk": generate_snell_psk(),
        "sudoku_key": crate::crypto::generate_sudoku_key(),
        "ech_config": ech.config_base64,
        "ech_config_pem": ech.config_pem,
        "ech_private_key": ech.private_key_base64,
        "ech_public_name": ech.public_name,
        "ech_https_rr": ech_https_rr,
        "uuid": generate_uuid(),
        "password": generate_secret_token(18),
    });
    if let Some((seed, verify)) = mldsa {
        payload["reality_mldsa65_seed"] = json!(seed);
        payload["reality_mldsa65_verify"] = json!(verify);
    }
    Ok(Json(payload))
}
