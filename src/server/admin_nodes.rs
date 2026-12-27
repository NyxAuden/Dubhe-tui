//! 节点域管理 API：节点 CRUD、同步、预览、部署历史/回滚、日志与 REALITY 探测。

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::db::Store;
use crate::models::{
    AgentLogsResponse, CreateNodeRequest, Node, NodeExtraConfig, RealityProbeRequest,
};

use super::security::auth;
use super::{ApiErr, ControlState, bad_req, internal_err};

/// 脱敏管理 API 返回的节点对象，避免向前端/调用方泄露明文 Token。
pub(super) fn redact_node_for_api(mut node: Node) -> Node {
    node.dubhe_api_token.clear();
    node.agent_token = None;
    node
}

pub(super) fn collect_node_used_camouflage_targets(
    store: &Store,
    node_id: i64,
    exclude_inbound_id: Option<i64>,
) -> Vec<String> {
    let mut used = Vec::new();
    if let Ok(inbounds) = store.list_inbounds(Some(node_id)) {
        for ib in inbounds {
            if Some(ib.id) == exclude_inbound_id {
                continue;
            }
            for cand in [
                ib.params.reality_target.as_deref(),
                ib.params.reality_server_name.as_deref(),
                ib.params.shadowtls_handshake_server.as_deref(),
            ] {
                if let Some(d) = cand.map(str::trim).filter(|s| !s.is_empty())
                    && !used.iter().any(|u: &String| u.eq_ignore_ascii_case(d))
                {
                    used.push(d.to_owned());
                }
            }
        }
    }
    used
}

pub(super) async fn api_list_nodes(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let nodes: Vec<Node> = state
        .store
        .list_nodes()
        .map_err(internal_err)?
        .into_iter()
        .map(redact_node_for_api)
        .collect();
    Ok(Json(json!(nodes)))
}

pub(super) async fn api_create_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<CreateNodeRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let mut node = state.store.create_node(req).map_err(bad_req)?;
    // 创建时一次性返回 dubhe_api_token（供 CLI 初始化与自动生成场景展示）；agent_token 仍脱敏。
    node.agent_token = None;
    state.sync.trigger_sync();
    Ok(Json(json!(node)))
}

pub(super) async fn api_update_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<CreateNodeRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state.store.update_node(id, req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_node_for_api(node))))
}

pub(super) async fn api_update_node_extras(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(extras): Json<NodeExtraConfig>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state
        .store
        .update_node_extra_config(id, extras)
        .map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_node_for_api(node))))
}

pub(super) async fn api_reset_node_traffic(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state.store.reset_node_traffic(id).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_node_for_api(node))))
}

pub(super) async fn api_delete_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<StatusCode, ApiErr> {
    auth(&headers, &state)?;
    if state.store.delete_node(id).map_err(internal_err)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "node not found" })),
        ))
    }
}

pub(super) async fn api_sync_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let res = state
        .sync
        .sync_single_node(id, true)
        .await
        .map_err(bad_req)?;
    Ok(Json(json!({ "result": res })))
}

pub(super) async fn api_sync_all_nodes(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    state.sync.sync_all_nodes(true).await.map_err(|err| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": err.to_string() })),
        )
    })?;
    Ok(Json(json!({ "synced": true })))
}

pub(super) async fn api_preview_node_config(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state
        .store
        .get_node(id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "node not found" })),
            )
        })?;
    let inbounds = state.store.list_inbounds(Some(id)).map_err(internal_err)?;
    let users = state.store.list_users().map_err(internal_err)?;
    let compiled = crate::compiler::compile_node_config(
        &node,
        &inbounds,
        &users,
        Timestamp::now().as_millisecond(),
    )
    .map_err(bad_req)?;
    let redacted_config = crate::crypto::redact_config_secrets(&compiled.config);
    Ok(Json(json!({
        "node_name": node.name,
        "business_hash": compiled.business_hash,
        "active_usernames": compiled.active_usernames,
        "config": redacted_config,
    })))
}

pub(super) async fn api_test_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state
        .store
        .get_node(id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "node not found" })),
            )
        })?;
    match state.sync.client.healthz(&node).await {
        Ok(()) => Ok(Json(json!({ "online": true }))),
        Err(err) => Ok(Json(json!({ "online": false, "error": err.to_string() }))),
    }
}

pub(super) async fn api_probe_node_reality(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    req: Option<Json<RealityProbeRequest>>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let Some(node) = state.store.get_node(id).map_err(internal_err)? else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "node not found" })),
        ));
    };
    let mut probe_req = req.map(|Json(r)| r).unwrap_or_default();
    if probe_req.exclude_domains.is_empty() {
        probe_req.exclude_domains = collect_node_used_camouflage_targets(&state.store, id, None);
    }
    let report = state
        .sync
        .client
        .probe_reality(&node, &probe_req)
        .await
        .map_err(bad_req)?;
    Ok(Json(json!(report)))
}

#[derive(Deserialize)]
pub(super) struct DeploymentsQuery {
    limit: Option<usize>,
}

pub(super) async fn api_node_deployments(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Query(q): Query<DeploymentsQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list: Vec<_> = state
        .store
        .list_node_deployments(id, q.limit.unwrap_or(20).clamp(1, 100))
        .map_err(internal_err)?
        .into_iter()
        .map(|mut dep| {
            dep.config_json = match serde_json::from_str::<Value>(&dep.config_json) {
                Ok(parsed) => {
                    let redacted = crate::crypto::redact_config_secrets(&parsed);
                    serde_json::to_string_pretty(&redacted)
                        .unwrap_or_else(|_| "[REDACTED]".to_owned())
                }
                Err(_) => "[REDACTED]".to_owned(),
            };
            dep
        })
        .collect();
    Ok(Json(json!(list)))
}

pub(super) async fn api_rollback_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath((id, dep_id)): AxumPath<(i64, String)>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let res = state
        .sync
        .rollback_node(id, &dep_id)
        .await
        .map_err(bad_req)?;
    Ok(Json(json!(res)))
}

#[derive(Deserialize)]
pub(super) struct NodeLogsQuery {
    tail: Option<usize>,
}

pub(super) async fn api_node_logs(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Query(q): Query<NodeLogsQuery>,
) -> Result<Json<AgentLogsResponse>, ApiErr> {
    auth(&headers, &state)?;
    let lines = state
        .sync
        .fetch_node_logs(id, q.tail.unwrap_or(200))
        .await
        .map_err(bad_req)?;
    Ok(Json(AgentLogsResponse { lines }))
}
