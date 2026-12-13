//! 控制平面管理 API (`/api/v1/*`，Bearer 认证) + 对外 HTTP URL 订阅服务 (`/sub/{token}`)。

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, FromRequestParts, Path as AxumPath, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::cert::{generate_self_signed, inspect_certificate};
use crate::crypto::{
    constant_time_eq, extract_bearer, generate_nw3_key, generate_reality_keypair,
    generate_secret_token, generate_short_id, generate_snell_psk, generate_ss2022_psk,
    generate_uuid, generate_wireguard_keypair,
};
use crate::db::Store;
use crate::models::{
    AgentLogsResponse, AppSettings, BatchUsersRequest, CreateInboundRequest, CreateNodeRequest,
    CreateUserRequest, InboundProtocol, NodeExtraConfig, OverviewResponse, RealityProbeRequest,
    RenewUserRequest, UpdateUserRequest, UserStatus,
};
use crate::reality_probe::{fallback_diverse_target, is_auto_target};
use crate::subscription::{
    RenderOptions, SubFormat, build_user_preview, format_profile_title_header,
    format_userinfo_header, render_subscription_body,
};
use crate::sync::SyncEngine;
use crate::tls::{TlsIdentity, serve_router_maybe_tls_with_shutdown, shutdown_signal};

/// 订阅接口每 IP 固定时间窗限流器（防止恶意枚举 Token 或高频刷爆 CPU）。
#[derive(Clone)]
pub struct SubRateLimiter {
    max_per_window: u32,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

impl SubRateLimiter {
    pub fn new(max_per_window: u32, window: Duration) -> Self {
        Self {
            max_per_window: max_per_window.max(1),
            window,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn allow(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 4096 {
            map.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        // 防止分布式肉鸡伪造海量 IP 撑爆内存：满载时直接按新桶限流（fail-closed）。
        if map.len() >= 8192 && !map.contains_key(ip) {
            return false;
        }
        let entry = map.entry(ip.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.max_per_window {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// 检查某 IP 是否已超过失败上限（不递增计数，用于管理 API 鉴权前置拦截）。
    pub fn is_blocked(&self, ip: &str) -> bool {
        let now = Instant::now();
        let map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.get(ip).is_some_and(|(start, count)| {
            now.duration_since(*start) < self.window && *count >= self.max_per_window
        })
    }

    /// 记录一次鉴权失败（超过窗口阈值后触发临时封禁）。
    pub fn record_failure(&self, ip: &str) {
        let _ = self.allow(ip);
    }
}

#[derive(Clone)]
pub struct ControlState {
    pub store: Store,
    pub sync: SyncEngine,
    pub admin_token: Arc<String>,
    pub sub_limiter: SubRateLimiter,
    pub admin_auth_limiter: SubRateLimiter,
}

impl ControlState {
    pub fn new(store: Store, sync: SyncEngine, admin_token: String) -> Self {
        Self {
            store,
            sync,
            admin_token: Arc::new(admin_token),
            sub_limiter: SubRateLimiter::new(60, Duration::from_secs(60)),
            admin_auth_limiter: SubRateLimiter::new(20, Duration::from_secs(60)),
        }
    }

    pub fn with_sub_rate_limit(mut self, max_per_minute: u32) -> Self {
        self.sub_limiter = SubRateLimiter::new(max_per_minute, Duration::from_secs(60));
        self
    }
}

struct ClientIp(String);

fn extract_client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    // 仅当连接来自本机回环反代（Nginx/Caddy）时才信任 X-Forwarded-For / X-Real-IP，
    // 防止公网直连攻击者伪造请求头绕过限流与污染审计日志。
    let trust_forwarded = peer.is_some_and(|addr| addr.ip().to_canonical().is_loopback());
    if trust_forwarded {
        if let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return xff.to_owned();
        }
        if let Some(xri) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return xri.to_owned();
        }
    }
    if let Some(addr) = peer {
        return addr.ip().to_canonical().to_string();
    }
    "unknown".to_owned()
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        Ok(Self(extract_client_ip(&parts.headers, peer)))
    }
}

/// 构造控制平面管理 API 路由（仅暴露 `/api/v1/*` 与 `/metrics`，全部需 Bearer token）。
pub fn build_admin_router(state: ControlState) -> Router {
    Router::new()
        .route("/metrics", get(api_metrics))
        .route("/api/v1/health", get(api_health))
        .route("/api/v1/overview", get(api_overview))
        .route("/api/v1/analytics/daily", get(api_daily_analytics))
        .route("/api/v1/sub-logs", get(api_sub_logs))
        .route("/api/v1/backup", post(api_backup))
        .route(
            "/api/v1/settings",
            get(api_get_settings).put(api_save_settings),
        )
        .route("/api/v1/nodes", get(api_list_nodes).post(api_create_node))
        .route("/api/v1/nodes/sync-all", post(api_sync_all_nodes))
        .route(
            "/api/v1/nodes/{id}",
            put(api_update_node).delete(api_delete_node),
        )
        .route("/api/v1/nodes/{id}/extras", put(api_update_node_extras))
        .route("/api/v1/nodes/{id}/sync", post(api_sync_node))
        .route("/api/v1/nodes/{id}/test", post(api_test_node))
        .route(
            "/api/v1/nodes/{id}/probe-reality",
            post(api_probe_node_reality),
        )
        .route("/api/v1/nodes/{id}/config", get(api_preview_node_config))
        .route("/api/v1/nodes/{id}/deployments", get(api_node_deployments))
        .route(
            "/api/v1/nodes/{id}/rollback/{dep_id}",
            post(api_rollback_node),
        )
        .route("/api/v1/nodes/{id}/logs", get(api_node_logs))
        .route(
            "/api/v1/inbounds",
            get(api_list_inbounds).post(api_create_inbound),
        )
        .route(
            "/api/v1/inbounds/{id}",
            put(api_update_inbound).delete(api_delete_inbound),
        )
        .route("/api/v1/inbounds/{id}/toggle", post(api_toggle_inbound))
        .route(
            "/api/v1/inbounds/{id}/rotate-ech",
            post(api_rotate_inbound_ech),
        )
        .route("/api/v1/inbounds/keygen", post(api_keygen))
        .route("/api/v1/users", get(api_list_users).post(api_create_user))
        .route("/api/v1/users/batch", post(api_batch_users))
        .route(
            "/api/v1/users/{id}",
            put(api_update_user).delete(api_delete_user),
        )
        .route("/api/v1/users/{id}/renew", post(api_renew_user))
        .route("/api/v1/users/{id}/reset-traffic", post(api_reset_traffic))
        .route("/api/v1/users/{id}/reset-token", post(api_reset_token))
        .route("/api/v1/users/{id}/kick", post(api_kick_user))
        .route(
            "/api/v1/users/{id}/subscription",
            get(api_user_subscription),
        )
        .route("/api/v1/connections", get(api_list_connections))
        .route(
            "/api/v1/connections/{node_id}",
            delete(api_close_node_connections),
        )
        .route(
            "/api/v1/connections/{node_id}/{conn_id}",
            delete(api_close_single_connection),
        )
        .route("/api/v1/events", get(api_list_events))
        .route("/api/v1/certs/self-signed", post(api_cert_self_signed))
        .route("/api/v1/certs/status", get(api_cert_status))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin_auth_rate_limit,
        ))
        .with_state(state)
}

async fn admin_auth_rate_limit(
    State(state): State<ControlState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let ip = extract_client_ip(req.headers(), peer);
    if state.admin_auth_limiter.is_blocked(&ip) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many failed auth attempts" })),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    }
    let resp = next.run(req).await;
    if resp.status() == StatusCode::UNAUTHORIZED {
        state.admin_auth_limiter.record_failure(&ip);
    }
    resp
}

/// 构造对外 HTTP 订阅路由（独立监听端口，仅暴露 `/sub/{token}`，其他路径与无效令牌统一返回中性 404，防主动探测识别）。
pub fn build_subscription_router(state: ControlState) -> Router {
    Router::new()
        .route("/sub/{token}", get(handle_subscription))
        .fallback(handle_sub_not_found)
        .with_state(state)
}

async fn handle_sub_not_found() -> Response {
    let mut resp = (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// 同时启动控制平面 API、订阅 HTTP/HTTPS 服务与后台同步引擎，支持 SIGTERM/SIGINT 优雅停机与 SQLite WAL checkpoint。
pub async fn run_server(
    api_listen: SocketAddr,
    sub_listen: SocketAddr,
    sub_tls: Option<TlsIdentity>,
    admin_token: String,
    store: Store,
) -> Result<()> {
    let sync = SyncEngine::new(store.clone());
    let bg = sync.clone().spawn_background();

    let state = ControlState::new(store.clone(), sync, admin_token);

    let api_listener = TcpListener::bind(api_listen)
        .await
        .with_context(|| format!("管理 API 监听绑定失败: {api_listen}"))?;
    let sub_listener = TcpListener::bind(sub_listen)
        .await
        .with_context(|| format!("订阅服务监听绑定失败: {sub_listen}"))?;

    tracing::info!(
        %api_listen,
        %sub_listen,
        sub_https = sub_tls.is_some(),
        "dubhe-tui 控制面与订阅服务已启动"
    );

    let api_router = build_admin_router(state.clone());
    let sub_router = build_subscription_router(state);

    let (stop_tx, stop_rx_api) = tokio::sync::watch::channel(false);
    let stop_rx_sub = stop_tx.subscribe();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("收到系统停机信号，开始优雅关闭控制面与订阅服务...");
        let _ = stop_tx.send(true);
    });

    let wait_api = async move {
        let mut rx = stop_rx_api;
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    };
    let wait_sub = async move {
        let mut rx = stop_rx_sub;
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    };

    let res = tokio::try_join!(
        async {
            axum::serve(
                api_listener,
                api_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(wait_api)
            .await
            .map_err(anyhow::Error::from)
        },
        async {
            serve_router_maybe_tls_with_shutdown(
                sub_listener,
                sub_router,
                sub_tls.as_ref(),
                wait_sub,
            )
            .await
        },
    );

    bg.abort();
    store.checkpoint_wal();
    tracing::info!("SQLite WAL checkpoint 完成，控制面已安全退出");
    res.map(|_| ())
}

// ============================================================================
// 对外 URL 订阅处理（含限流 + 拉取审计 + Profile-Title + sing-box 1.12+ 兼容）
// ============================================================================

#[derive(Deserialize)]
struct SubQuery {
    format: Option<String>,
    compat: Option<String>,
}

async fn handle_subscription(
    State(state): State<ControlState>,
    ClientIp(client_ip): ClientIp,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<SubQuery>,
    headers: HeaderMap,
) -> Response {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let fmt = SubFormat::resolve(query.format.as_deref(), Some(ua));

    if !state.sub_limiter.allow(&client_ip) {
        let _ = state.store.record_sub_access(
            None,
            "rate_limited",
            &client_ip,
            ua,
            fmt.as_str(),
            StatusCode::TOO_MANY_REQUESTS.as_u16(),
        );
        let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    }

    let user = match state.store.get_user_by_token(&token) {
        Ok(Some(u)) => u,
        _ => {
            let _ = state.store.record_sub_access(
                None,
                "unknown",
                &client_ip,
                ua,
                fmt.as_str(),
                StatusCode::NOT_FOUND.as_u16(),
            );
            return handle_sub_not_found().await;
        }
    };

    let now_ms = Utc::now().timestamp_millis();
    let status = user.effective_status(now_ms);
    if status != UserStatus::Active {
        let msg = match status {
            UserStatus::Disabled => "account disabled",
            UserStatus::Expired => "subscription expired",
            UserStatus::OverQuota => "traffic quota exceeded",
            UserStatus::Active => unreachable!(),
        };
        let _ = state.store.record_sub_access(
            Some(user.id),
            &user.username,
            &client_ip,
            ua,
            fmt.as_str(),
            StatusCode::FORBIDDEN.as_u16(),
        );
        return (StatusCode::FORBIDDEN, msg).into_response();
    }

    let settings = state.store.get_settings().unwrap_or_default();
    let nodes = state.store.list_nodes().unwrap_or_default();
    let inbounds = state.store.list_inbounds(None).unwrap_or_default();
    let all_users = state.store.list_users().unwrap_or_default();

    let opts = RenderOptions {
        legacy_wg: query
            .compat
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("legacy")),
    };
    let body = render_subscription_body(fmt, opts, &settings, &user, &nodes, &inbounds, &all_users);

    let _ = state.store.record_sub_access(
        Some(user.id),
        &user.username,
        &client_ip,
        ua,
        fmt.as_str(),
        StatusCode::OK.as_u16(),
    );

    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(fmt.content_type()) {
        h.insert(header::CONTENT_TYPE, ct);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(ui) = HeaderValue::from_str(&format_userinfo_header(&user)) {
        h.insert("subscription-userinfo", ui);
    }
    if let Ok(pt) = HeaderValue::from_str(&format_profile_title_header(&settings.profile_title)) {
        h.insert("profile-title", pt);
    }
    h.insert("profile-update-interval", HeaderValue::from_static("12"));
    let filename = format!("{}-{}", settings.profile_title, user.username);
    let encoded = utf8_percent_encode(&filename, NON_ALPHANUMERIC).to_string();
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename*=UTF-8''{encoded}")) {
        h.insert(header::CONTENT_DISPOSITION, cd);
    }
    resp
}

// ============================================================================
// 管理 API 处理函数
// ============================================================================

type ApiErr = (StatusCode, Json<Value>);

fn auth(headers: &HeaderMap, state: &ControlState) -> Result<(), ApiErr> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if extract_bearer(raw).is_some_and(|t| constant_time_eq(t, &state.admin_token)) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        ))
    }
}

fn bad_req(err: anyhow::Error) -> ApiErr {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": err.to_string() })),
    )
}

fn internal_err(err: anyhow::Error) -> ApiErr {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": err.to_string() })),
    )
}

async fn api_health(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    Ok(Json(json!({ "status": "ok" })))
}

async fn api_overview(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<OverviewResponse>, ApiErr> {
    auth(&headers, &state)?;
    let now_ms = Utc::now().timestamp_millis();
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
        nodes,
        inbounds,
        users,
        events,
        daily_traffic,
        recent_sub_logs,
    }))
}

async fn api_get_settings(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<AppSettings>, ApiErr> {
    auth(&headers, &state)?;
    Ok(Json(state.store.get_settings().map_err(internal_err)?))
}

async fn api_save_settings(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(settings): Json<AppSettings>,
) -> Result<Json<AppSettings>, ApiErr> {
    auth(&headers, &state)?;
    state.store.save_settings(&settings).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(state.store.get_settings().map_err(internal_err)?))
}

async fn api_list_nodes(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let nodes = state.store.list_nodes().map_err(internal_err)?;
    Ok(Json(json!(nodes)))
}

async fn api_create_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<CreateNodeRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state.store.create_node(req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(node)))
}

async fn api_update_node(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<CreateNodeRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state.store.update_node(id, req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(node)))
}

async fn api_update_node_extras(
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
    Ok(Json(json!(node)))
}

async fn api_delete_node(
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

async fn api_sync_node(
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

async fn api_sync_all_nodes(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    state.sync.sync_all_nodes(true).await.map_err(bad_req)?;
    Ok(Json(json!({ "synced": true })))
}

async fn api_preview_node_config(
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
        Utc::now().timestamp_millis(),
    )
    .map_err(bad_req)?;
    Ok(Json(json!({
        "node_name": node.name,
        "business_hash": compiled.business_hash,
        "active_usernames": compiled.active_usernames,
        "config": compiled.config,
    })))
}

async fn api_test_node(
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

#[derive(Deserialize)]
struct InboundQuery {
    node_id: Option<i64>,
}

async fn api_list_inbounds(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<InboundQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list = state.store.list_inbounds(q.node_id).map_err(internal_err)?;
    Ok(Json(json!(list)))
}

fn collect_node_used_camouflage_targets(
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

async fn api_probe_node_reality(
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

async fn api_create_inbound(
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

async fn api_update_inbound(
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

async fn api_toggle_inbound(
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
struct RotateEchRequest {
    #[serde(default)]
    public_name: Option<String>,
}

async fn api_rotate_inbound_ech(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    body: Option<Json<RotateEchRequest>>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let pub_name = body.and_then(|Json(b)| b.public_name);
    let now_ms = Utc::now().timestamp_millis();
    let item = state
        .store
        .rotate_inbound_ech(id, pub_name.as_deref(), now_ms)
        .map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(item)))
}

async fn api_delete_inbound(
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

async fn api_keygen(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let (r_priv, r_pub) = generate_reality_keypair();
    let (w_priv, w_pub) = generate_wireguard_keypair();
    let (vless_dec, vless_enc) = crate::crypto::generate_vless_encryption_pair();
    let awg = crate::crypto::generate_amnezia_wg_params();
    let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").map_err(internal_err)?;
    let ech_https_rr = crate::crypto::format_ech_https_rr("example.com", &ech.config_base64);
    let dubhe_bin = state
        .store
        .list_nodes()
        .ok()
        .and_then(|ns| {
            ns.into_iter()
                .find(|n| !n.dubhe_bin.trim().is_empty())
                .map(|n| n.dubhe_bin)
        })
        .unwrap_or_else(|| "dubhe".to_owned());
    let mldsa = crate::crypto::generate_mldsa65_via_dubhe(&dubhe_bin);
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

async fn api_list_users(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list = state.store.list_users().map_err(internal_err)?;
    Ok(Json(json!(list)))
}

async fn api_create_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.create_user(req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(user)))
}

async fn api_update_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.update_user(id, req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(user)))
}

async fn api_delete_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<StatusCode, ApiErr> {
    auth(&headers, &state)?;
    if state.store.delete_user(id).map_err(internal_err)? {
        state.sync.trigger_sync();
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "user not found" })),
        ))
    }
}

async fn api_renew_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<RenewUserRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.renew_user(id, req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(user)))
}

async fn api_reset_traffic(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.reset_user_traffic(id).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(user)))
}

async fn api_reset_token(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.reset_user_token(id).map_err(bad_req)?;
    Ok(Json(json!(user)))
}

async fn api_kick_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state
        .store
        .get_user(id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "user not found" })),
            )
        })?;
    let kicked = state
        .sync
        .kick_user(&user.username)
        .await
        .map_err(internal_err)?;
    Ok(Json(json!({ "kicked": kicked })))
}

async fn api_user_subscription(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state
        .store
        .get_user(id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "user not found" })),
            )
        })?;
    let settings = state.store.get_settings().map_err(internal_err)?;
    let nodes = state.store.list_nodes().map_err(internal_err)?;
    let inbounds = state.store.list_inbounds(None).map_err(internal_err)?;
    let all_users = state.store.list_users().map_err(internal_err)?;
    let preview = build_user_preview(&settings, &user, &nodes, &inbounds, &all_users);
    Ok(Json(json!(preview)))
}

async fn api_list_connections(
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

async fn api_close_node_connections(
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

async fn api_close_single_connection(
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

async fn api_list_events(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let events = state.store.list_events(100).map_err(internal_err)?;
    Ok(Json(json!(events)))
}

#[derive(Deserialize)]
struct SelfSignedReq {
    domains: Vec<String>,
    #[serde(default = "default_cert_days")]
    days: u32,
    out_dir: std::path::PathBuf,
}

fn default_cert_days() -> u32 {
    3650
}

async fn api_cert_self_signed(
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
struct CertStatusQuery {
    path: std::path::PathBuf,
}

async fn api_cert_status(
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

async fn api_metrics(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Response, ApiErr> {
    auth(&headers, &state)?;
    let now_ms = Utc::now().timestamp_millis();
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
struct DailyQuery {
    days: Option<usize>,
    user_id: Option<i64>,
}

async fn api_daily_analytics(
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
struct SubLogsQuery {
    user_id: Option<i64>,
    limit: Option<usize>,
}

async fn api_sub_logs(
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

#[derive(Deserialize)]
struct DeploymentsQuery {
    limit: Option<usize>,
}

async fn api_node_deployments(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Query(q): Query<DeploymentsQuery>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list = state
        .store
        .list_node_deployments(id, q.limit.unwrap_or(20).clamp(1, 100))
        .map_err(internal_err)?;
    Ok(Json(json!(list)))
}

async fn api_rollback_node(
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
struct NodeLogsQuery {
    tail: Option<usize>,
}

async fn api_node_logs(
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

async fn api_batch_users(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<BatchUsersRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let res = state.sync.execute_batch_users(req).await.map_err(bad_req)?;
    Ok(Json(json!(res)))
}

#[derive(Deserialize)]
struct BackupReq {
    dest: PathBuf,
}

async fn api_backup(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<BackupReq>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    state.store.backup_to(&req.dest).map_err(bad_req)?;
    let _ = state.store.record_event(
        "info",
        "backup",
        &format!("SQLite 在线备份完成: {}", req.dest.display()),
    );
    Ok(Json(json!({ "saved": req.dest.display().to_string() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ip_ignores_spoofed_forwarded_headers_from_public_peers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.insert("x-real-ip", HeaderValue::from_static("5.6.7.8"));

        let public_peer: SocketAddr = "203.0.113.9:54321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, Some(public_peer)),
            "203.0.113.9"
        );

        let v4_mapped_public: SocketAddr = "[::ffff:203.0.113.9]:54321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, Some(v4_mapped_public)),
            "203.0.113.9"
        );

        let loopback_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        assert_eq!(extract_client_ip(&headers, Some(loopback_peer)), "1.2.3.4");

        let loopback_v6: SocketAddr = "[::1]:54321".parse().unwrap();
        assert_eq!(extract_client_ip(&headers, Some(loopback_v6)), "1.2.3.4");
    }

    #[test]
    fn admin_auth_limiter_blocks_after_threshold() {
        let limiter = SubRateLimiter::new(3, Duration::from_secs(60));
        assert!(!limiter.is_blocked("198.51.100.2"));
        limiter.record_failure("198.51.100.2");
        limiter.record_failure("198.51.100.2");
        assert!(!limiter.is_blocked("198.51.100.2"));
        limiter.record_failure("198.51.100.2");
        assert!(limiter.is_blocked("198.51.100.2"));
    }
}
