//! 系统运维域管理 API：Health、Meta、Overview、Settings、连接/踢线、事件、证书、Metrics、分析、订阅日志与备份。

use std::path::PathBuf;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::cert::{generate_self_signed, inspect_certificate};
use crate::models::{AppSettings, InboundProtocol, OverviewResponse, ProtocolSpec, UserStatus};

use super::admin_nodes::redact_node_for_api;
use super::admin_users::redact_user_for_api;
use super::security::auth;
use super::{ApiErr, ControlState, bad_req, internal_err};

pub(super) async fn api_health(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    Ok(Json(json!({ "status": "ok" })))
}

pub(super) async fn api_meta_protocols(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Vec<&'static ProtocolSpec>>, ApiErr> {
    auth(&headers, &state)?;
    Ok(Json(InboundProtocol::all_specs()))
}

pub(super) async fn api_overview(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<OverviewResponse>, ApiErr> {
    auth(&headers, &state)?;
    let now_ms = Timestamp::now().as_millisecond();
    let settings = state.store.get_settings().map_err(internal_err)?;
    let nodes = state.store.list_nodes().map_err(internal_err)?;
    let inbounds = state.store.list_inbounds(None).map_err(internal_err)?;
    let users = state.store.list_users().map_err(internal_err)?;
    let events = state.store.list_events(50).map_err(internal_err)?;
    let daily_traffic = state
        .store
        .daily_traffic_series(7, None)
        .map_err(internal_err)?;
    let recent_sub_logs = state
        .store
        .list_sub_access_logs(None, 25)
        .map_err(internal_err)?;

    let online_nodes = nodes.iter().filter(|n| n.online).count();
    let active_users = users.iter().filter(|u| u.is_active(now_ms)).count();
    let expired_users = users
        .iter()
        .filter(|u| u.effective_status(now_ms) == UserStatus::Expired)
        .count();
    let over_quota_users = users
        .iter()
        .filter(|u| u.effective_status(now_ms) == UserStatus::OverQuota)
        .count();
    let active_connections: i64 = nodes.iter().map(|n| n.active_connections).sum();
    let cluster_uplink: i64 = users.iter().map(|u| u.used_uplink).sum();
    let cluster_downlink: i64 = users.iter().map(|u| u.used_downlink).sum();

    Ok(Json(OverviewResponse {
        now_ms,
        settings,
        total_nodes: nodes.len(),
        online_nodes,
        total_inbounds: inbounds.len(),
        total_users: users.len(),
        active_users,
        expired_users,
        over_quota_users,
        active_connections,
        cluster_uplink,
        cluster_downlink,
        nodes: nodes.into_iter().map(redact_node_for_api).collect(),
        inbounds,
        users: users.into_iter().map(redact_user_for_api).collect(),
        events,
        daily_traffic,
        recent_sub_logs,
    }))
}

pub(super) async fn api_get_settings(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<AppSettings>, ApiErr> {
    auth(&headers, &state)?;
    Ok(Json(state.store.get_settings().map_err(internal_err)?))
}

pub(super) async fn api_save_settings(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(settings): Json<AppSettings>,
) -> Result<Json<AppSettings>, ApiErr> {
    auth(&headers, &state)?;
    state.store.save_settings(&settings).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(state.store.get_settings().map_err(internal_err)?))
}

pub(super) async fn api_list_connections(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list = state
        .sync
        .list_cluster_connections()
        .await
        .map_err(internal_err)?;
    Ok(Json(json!(list)))
}

pub(super) async fn api_close_node_connections(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<i64>,
) -> Result<StatusCode, ApiErr> {
    auth(&headers, &state)?;
    let node = state
        .store
        .get_node(node_id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "node not found" })),
            )
        })?;
    state
        .sync
        .client
        .close_all_connections(&node)
        .await
        .map_err(bad_req)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn api_close_single_connection(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath((node_id, conn_id)): AxumPath<(i64, u64)>,
) -> Result<StatusCode, ApiErr> {
    auth(&headers, &state)?;
    let node = state
        .store
        .get_node(node_id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "node not found" })),
            )
        })?;
    state
        .sync
        .client
        .close_connection(&node, conn_id)
        .await
        .map_err(bad_req)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn api_list_events(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let events = state.store.list_events(100).map_err(internal_err)?;
    Ok(Json(json!(events)))
}

#[derive(Deserialize)]
pub(super) struct SelfSignedReq {
    domains: Vec<String>,
    #[serde(default = "default_cert_days")]
    days: u32,
    out_dir: std::path::PathBuf,
}

fn default_cert_days() -> u32 {
    3650
}

pub(super) async fn api_cert_self_signed(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<SelfSignedReq>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let cert = generate_self_signed(&req.domains, req.days, &req.out_dir).map_err(bad_req)?;
    let _ = state.store.record_event(
        "info",
        "cert",
        &format!("签发自签证书: {}", cert.cert_path.display()),
    );
    Ok(Json(json!(cert)))
}

#[derive(Deserialize)]
pub(super) struct CertStatusQuery {
    path: std::path::PathBuf,
}

pub(super) async fn api_cert_status(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<CertStatusQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let status = inspect_certificate(&q.path).map_err(bad_req)?;
    Ok(Json(json!(status)))
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub(super) async fn api_metrics(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Response, ApiErr> {
    auth(&headers, &state)?;
    let now_ms = Timestamp::now().as_millisecond();
    let nodes = state.store.list_nodes().map_err(internal_err)?;
    let users = state.store.list_users().map_err(internal_err)?;

    let online_nodes = nodes.iter().filter(|n| n.online).count();
    let active_users = users.iter().filter(|u| u.is_active(now_ms)).count();
    let cluster_conns: i64 = nodes.iter().map(|n| n.active_connections).sum();
    let cluster_up: i64 = users.iter().map(|u| u.used_uplink).sum();
    let cluster_down: i64 = users.iter().map(|u| u.used_downlink).sum();

    let mut out = String::new();
    out.push_str("# HELP dubhe_nodes_total Total registered nodes.\n");
    out.push_str("# TYPE dubhe_nodes_total gauge\n");
    out.push_str(&format!("dubhe_nodes_total {}\n", nodes.len()));
    out.push_str("# HELP dubhe_nodes_online Online nodes count.\n");
    out.push_str("# TYPE dubhe_nodes_online gauge\n");
    out.push_str(&format!("dubhe_nodes_online {online_nodes}\n"));
    out.push_str("# HELP dubhe_users_total Total registered users.\n");
    out.push_str("# TYPE dubhe_users_total gauge\n");
    out.push_str(&format!("dubhe_users_total {}\n", users.len()));
    out.push_str("# HELP dubhe_users_active Currently active users.\n");
    out.push_str("# TYPE dubhe_users_active gauge\n");
    out.push_str(&format!("dubhe_users_active {active_users}\n"));
    out.push_str("# HELP dubhe_cluster_connections Active proxy connections across cluster.\n");
    out.push_str("# TYPE dubhe_cluster_connections gauge\n");
    out.push_str(&format!("dubhe_cluster_connections {cluster_conns}\n"));
    out.push_str("# HELP dubhe_cluster_uplink_bytes Total billed uplink bytes.\n");
    out.push_str("# TYPE dubhe_cluster_uplink_bytes counter\n");
    out.push_str(&format!("dubhe_cluster_uplink_bytes {cluster_up}\n"));
    out.push_str("# HELP dubhe_cluster_downlink_bytes Total billed downlink bytes.\n");
    out.push_str("# TYPE dubhe_cluster_downlink_bytes counter\n");
    out.push_str(&format!("dubhe_cluster_downlink_bytes {cluster_down}\n"));

    out.push_str("# HELP dubhe_node_up Node online state (1=online, 0=offline).\n");
    out.push_str("# TYPE dubhe_node_up gauge\n");
    for n in &nodes {
        out.push_str(&format!(
            "dubhe_node_up{{node=\"{}\",group=\"{}\",mode=\"{}\"}} {}\n",
            prom_escape(&n.name),
            prom_escape(&n.group_name),
            n.mode.as_str(),
            u8::from(n.online)
        ));
    }
    out.push_str("# HELP dubhe_node_connections Active connections per node.\n");
    out.push_str("# TYPE dubhe_node_connections gauge\n");
    for n in &nodes {
        out.push_str(&format!(
            "dubhe_node_connections{{node=\"{}\"}} {}\n",
            prom_escape(&n.name),
            n.active_connections
        ));
    }
    out.push_str("# HELP dubhe_user_traffic_bytes Per-user billed traffic bytes by direction.\n");
    out.push_str("# TYPE dubhe_user_traffic_bytes counter\n");
    for u in &users {
        let name = prom_escape(&u.username);
        out.push_str(&format!(
            "dubhe_user_traffic_bytes{{user=\"{name}\",direction=\"uplink\"}} {}\n",
            u.used_uplink
        ));
        out.push_str(&format!(
            "dubhe_user_traffic_bytes{{user=\"{name}\",direction=\"downlink\"}} {}\n",
            u.used_downlink
        ));
    }

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Deserialize)]
pub(super) struct DailyQuery {
    days: Option<usize>,
    user_id: Option<i64>,
}

pub(super) async fn api_daily_analytics(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<DailyQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let series = state
        .store
        .daily_traffic_series(q.days.unwrap_or(7), q.user_id)
        .map_err(internal_err)?;
    Ok(Json(json!(series)))
}

#[derive(Deserialize)]
pub(super) struct SubLogsQuery {
    user_id: Option<i64>,
    limit: Option<usize>,
}

pub(super) async fn api_sub_logs(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<SubLogsQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let logs = state
        .store
        .list_sub_access_logs(q.user_id, q.limit.unwrap_or(50).clamp(1, 500))
        .map_err(internal_err)?;
    Ok(Json(json!(logs)))
}

pub(super) fn qr_svg_response(text: &str) -> Result<Response, ApiErr> {
    let svg = crate::format::render_svg_qr(text).map_err(bad_req)?;
    let mut resp = (StatusCode::OK, svg).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Deserialize)]
pub(super) struct QrPostReq {
    text: String,
}

pub(super) async fn api_qr_svg_post(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<QrPostReq>,
) -> Result<Response, ApiErr> {
    auth(&headers, &state)?;
    qr_svg_response(&req.text)
}

#[derive(Deserialize)]
pub(super) struct BackupReq {
    dest: PathBuf,
}

pub(super) async fn api_backup(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<BackupReq>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let store = state.store.clone();
    let dest = req.dest.clone();
    tokio::task::spawn_blocking(move || store.backup_to(&dest))
        .await
        .map_err(|e| internal_err(anyhow::anyhow!("备份任务异常中断: {e}")))?
        .map_err(bad_req)?;
    let _ = state.store.record_event(
        "info",
        "backup",
        &format!("SQLite 在线备份完成: {}", req.dest.display()),
    );
    Ok(Json(json!({ "saved": req.dest.display().to_string() })))
}
