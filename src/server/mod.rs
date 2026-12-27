//! 控制平面管理 API (`/api/v1/*`，Bearer 认证) + 对外 HTTP URL 订阅服务 (`/sub/{token}`)。

mod admin_inbounds;
mod admin_nodes;
mod admin_ops;
mod admin_users;
mod security;
mod subscription;
#[cfg(test)]
mod tests;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::db::Store;
use crate::sync::SyncEngine;
use crate::tls::{TlsIdentity, serve_router_maybe_tls_with_shutdown, shutdown_signal};
use crate::web::{self, normalize_web_secret_path};

pub use security::{
    AuditThrottle, SubAnomalyDetector, SubRateLimiter, WebMountContext, WebSessionStore,
};

#[derive(Clone)]
pub struct ControlState {
    pub store: Store,
    pub sync: SyncEngine,
    pub admin_token: Arc<String>,
    pub sub_limiter: SubRateLimiter,
    pub sub_not_found_audit: AuditThrottle,
    pub sub_anomaly: SubAnomalyDetector,
    pub admin_auth_limiter: SubRateLimiter,
    pub sessions: WebSessionStore,
}

impl ControlState {
    pub fn new(store: Store, sync: SyncEngine, admin_token: String) -> Self {
        Self {
            store,
            sync,
            admin_token: Arc::new(admin_token),
            sub_limiter: SubRateLimiter::new(60, Duration::from_secs(60)),
            sub_not_found_audit: AuditThrottle::new(Duration::from_secs(60), 4096),
            sub_anomaly: SubAnomalyDetector::default_policy(),
            admin_auth_limiter: SubRateLimiter::new(20, Duration::from_secs(60)),
            sessions: WebSessionStore::default(),
        }
    }

    pub fn with_sub_rate_limit(mut self, max_per_minute: u32) -> Self {
        self.sub_limiter = SubRateLimiter::new(max_per_minute, Duration::from_secs(60));
        self
    }
}

pub(super) struct ClientIp(pub(super) String);

pub(super) fn extract_client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    // 仅当连接来自本机回环反代（Nginx/Caddy）时才信任 X-Real-IP / X-Forwarded-For，
    // 防止公网直连攻击者伪造请求头绕过限流与污染审计日志。
    let trust_forwarded = peer.is_some_and(|addr| addr.ip().to_canonical().is_loopback());
    if trust_forwarded {
        if let Some(xri) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return xri.to_owned();
        }
        if let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').rev().map(str::trim).find(|s| !s.is_empty()))
        {
            return xff.to_owned();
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

pub(super) type ApiErr = (StatusCode, Json<Value>);

pub(super) fn bad_req(err: anyhow::Error) -> ApiErr {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": err.to_string() })),
    )
}

pub(super) fn internal_err(err: anyhow::Error) -> ApiErr {
    tracing::error!(%err, "control plane internal error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "internal server error" })),
    )
}

/// 构造控制平面管理 API + WebUI 路由（默认挂载于管理监听口 `/`）。
pub fn build_admin_router(state: ControlState) -> Router {
    build_admin_router_with_mount(
        state,
        WebMountContext {
            cookie_path: "/".to_owned(),
            cookie_secure: false,
        },
    )
}

/// 构造带挂载上下文的控制平面管理 API + WebUI 路由（同时复用于管理口 `/` 与公网隐藏路径 `/<secret>/`）。
pub fn build_admin_router_with_mount(state: ControlState, mount: WebMountContext) -> Router {
    Router::new()
        .route("/", get(web::serve_index))
        .route("/assets/app.css", get(web::serve_css))
        .route("/assets/js/{name}", get(web::serve_js_module))
        .route("/api/v1/auth/login", post(security::api_auth_login))
        .route("/api/v1/auth/logout", post(security::api_auth_logout))
        .route("/api/v1/auth/session", get(security::api_auth_session))
        .route(
            "/api/v1/qr.svg",
            get(admin_users::api_qr_svg).post(admin_ops::api_qr_svg_post),
        )
        .route("/metrics", get(admin_ops::api_metrics))
        .route("/api/v1/health", get(admin_ops::api_health))
        .route("/api/v1/meta/protocols", get(admin_ops::api_meta_protocols))
        .route("/api/v1/overview", get(admin_ops::api_overview))
        .route(
            "/api/v1/analytics/daily",
            get(admin_ops::api_daily_analytics),
        )
        .route("/api/v1/sub-logs", get(admin_ops::api_sub_logs))
        .route("/api/v1/backup", post(admin_ops::api_backup))
        .route(
            "/api/v1/settings",
            get(admin_ops::api_get_settings).put(admin_ops::api_save_settings),
        )
        .route(
            "/api/v1/nodes",
            get(admin_nodes::api_list_nodes).post(admin_nodes::api_create_node),
        )
        .route(
            "/api/v1/nodes/sync-all",
            post(admin_nodes::api_sync_all_nodes),
        )
        .route(
            "/api/v1/nodes/{id}",
            put(admin_nodes::api_update_node).delete(admin_nodes::api_delete_node),
        )
        .route(
            "/api/v1/nodes/{id}/extras",
            put(admin_nodes::api_update_node_extras),
        )
        .route(
            "/api/v1/nodes/{id}/reset-traffic",
            post(admin_nodes::api_reset_node_traffic),
        )
        .route("/api/v1/nodes/{id}/sync", post(admin_nodes::api_sync_node))
        .route("/api/v1/nodes/{id}/test", post(admin_nodes::api_test_node))
        .route(
            "/api/v1/nodes/{id}/probe-reality",
            post(admin_nodes::api_probe_node_reality),
        )
        .route(
            "/api/v1/nodes/{id}/config",
            get(admin_nodes::api_preview_node_config),
        )
        .route(
            "/api/v1/nodes/{id}/deployments",
            get(admin_nodes::api_node_deployments),
        )
        .route(
            "/api/v1/nodes/{id}/rollback/{dep_id}",
            post(admin_nodes::api_rollback_node),
        )
        .route("/api/v1/nodes/{id}/logs", get(admin_nodes::api_node_logs))
        .route(
            "/api/v1/inbounds",
            get(admin_inbounds::api_list_inbounds).post(admin_inbounds::api_create_inbound),
        )
        .route(
            "/api/v1/inbounds/{id}",
            put(admin_inbounds::api_update_inbound).delete(admin_inbounds::api_delete_inbound),
        )
        .route(
            "/api/v1/inbounds/{id}/toggle",
            post(admin_inbounds::api_toggle_inbound),
        )
        .route(
            "/api/v1/inbounds/{id}/rotate-ech",
            post(admin_inbounds::api_rotate_inbound_ech),
        )
        .route("/api/v1/inbounds/keygen", post(admin_inbounds::api_keygen))
        .route(
            "/api/v1/users",
            get(admin_users::api_list_users).post(admin_users::api_create_user),
        )
        .route("/api/v1/users/batch", post(admin_users::api_batch_users))
        .route(
            "/api/v1/users/{id}",
            put(admin_users::api_update_user).delete(admin_users::api_delete_user),
        )
        .route(
            "/api/v1/users/{id}/renew",
            post(admin_users::api_renew_user),
        )
        .route(
            "/api/v1/users/{id}/reset-traffic",
            post(admin_users::api_reset_traffic),
        )
        .route(
            "/api/v1/users/{id}/reset-token",
            post(admin_users::api_reset_token),
        )
        .route("/api/v1/users/{id}/kick", post(admin_users::api_kick_user))
        .route(
            "/api/v1/users/{id}/subscription",
            get(admin_users::api_user_subscription),
        )
        .route("/api/v1/connections", get(admin_ops::api_list_connections))
        .route(
            "/api/v1/connections/{node_id}",
            delete(admin_ops::api_close_node_connections),
        )
        .route(
            "/api/v1/connections/{node_id}/{conn_id}",
            delete(admin_ops::api_close_single_connection),
        )
        .route("/api/v1/events", get(admin_ops::api_list_events))
        .route(
            "/api/v1/certs/self-signed",
            post(admin_ops::api_cert_self_signed),
        )
        .route("/api/v1/certs/status", get(admin_ops::api_cert_status))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(Extension(mount))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            security::admin_auth_rate_limit,
        ))
        .with_state(state)
}

/// 构造对外 HTTP 订阅路由（独立监听端口，仅暴露 `/sub/{token}`，其他路径与无效令牌统一返回中性 404，防主动探测识别）。
pub fn build_subscription_router(state: ControlState) -> Router {
    build_subscription_router_with_web(state, None, false)
}

/// 构造对外订阅路由，并在显式配置 `web_secret_path` 时于 `/<web_secret_path>/` 挂载隐蔽 WebUI。
///
/// 未配置或访问任意非匹配路径（含 `/`、`/admin`、`/api/v1/*`）均统一返回中性 404，不泄露面板指纹。
pub fn build_subscription_router_with_web(
    state: ControlState,
    web_secret_path: Option<&str>,
    sub_https: bool,
) -> Router {
    let mut router: Router<()> = Router::new()
        .route("/sub/{token}", get(subscription::handle_subscription))
        .fallback(subscription::handle_sub_not_found)
        .with_state(state.clone());
    if let Some(prefix) = web_secret_path
        && let Ok(clean) = normalize_web_secret_path(prefix)
    {
        let mount = WebMountContext {
            cookie_path: format!("/{clean}/"),
            cookie_secure: sub_https,
        };
        let nested = build_admin_router_with_mount(state, mount);
        router = router
            .route(&format!("/{clean}/"), get(web::serve_index))
            .nest(&format!("/{clean}"), nested);
    }
    router
}

/// 同时启动控制平面 API/WebUI、订阅 HTTP/HTTPS 服务与后台同步引擎，支持 SIGTERM/SIGINT 优雅停机与 SQLite WAL checkpoint。
pub async fn run_server(
    api_listen: SocketAddr,
    sub_listen: SocketAddr,
    sub_tls: Option<TlsIdentity>,
    admin_token: String,
    store: Store,
    web_secret_path: Option<String>,
) -> Result<()> {
    let normalized_web_path = match web_secret_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_web_secret_path(raw)?),
        None => None,
    };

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
        web_hidden_mount = normalized_web_path.is_some(),
        "dubhe-tui 控制面、WebUI 与订阅服务已启动"
    );

    let api_router = build_admin_router(state.clone());
    let sub_router = build_subscription_router_with_web(
        state,
        normalized_web_path.as_deref(),
        sub_tls.is_some(),
    );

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
