//! 控制平面管理 API (`/api/v1/*`，Bearer 认证) + 对外 HTTP URL 订阅服务 (`/sub/{token}`)。

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, Extension, FromRequestParts, Path as AxumPath, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use jiff::Timestamp;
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
    CreateUserRequest, InboundProtocol, Node, NodeExtraConfig, OverviewResponse, ProtocolSpec,
    RealityProbeRequest, RenewUserRequest, UpdateUserRequest, User, UserStatus,
};
use crate::reality_probe::{fallback_diverse_target, is_auto_target};
use crate::subscription::{
    RenderOptions, SubFormat, build_user_preview, format_profile_title_header,
    format_userinfo_header, render_subscription_body,
};
use crate::sync::SyncEngine;
use crate::tls::{TlsIdentity, serve_router_maybe_tls_with_shutdown, shutdown_signal};
use crate::web::{self, normalize_web_secret_path};

const SESSION_COOKIE_NAME: &str = "dubhe_session";
const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_WEB_SESSIONS: usize = 256;

/// WebUI 内存会话存储（256-bit 随机令牌 + 24 小时滑动过期 + 上限淘汰）。
#[derive(Clone, Default)]
pub struct WebSessionStore {
    sessions: Arc<Mutex<HashMap<String, Instant>>>,
}

impl WebSessionStore {
    pub fn create(&self) -> String {
        let now = Instant::now();
        let sid = generate_secret_token(32);
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, ts| now.duration_since(*ts) < SESSION_TTL);
        if guard.len() >= MAX_WEB_SESSIONS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(sid.clone(), now);
        sid
    }

    pub fn validate_and_touch(&self, sid: &str) -> bool {
        if sid.is_empty() || sid.len() > 128 {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ts) = guard.get_mut(sid) {
            if now.duration_since(*ts) < SESSION_TTL {
                *ts = now;
                return true;
            }
            guard.remove(sid);
        }
        false
    }

    pub fn revoke(&self, sid: &str) {
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(sid);
    }
}

/// WebUI 挂载上下文（区分管理口根路径 `/` 与公网订阅口隐藏路径 `/<secret>/` 的 Cookie 作用域与 Secure 标志）。
#[derive(Clone, Debug)]
pub struct WebMountContext {
    pub cookie_path: String,
    pub cookie_secure: bool,
}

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

    /// 检查并递增计数；返回 `(allowed, first_rejection_in_window)`。
    /// 首个超限请求会标记 `first_rejection = true` 以便写入单条审计日志，同窗口内后续洪泛直接静默拒绝，避免打满 SQLite。
    pub fn check(&self, ip: &str) -> (bool, bool) {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 4096 {
            map.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        // 防止分布式肉鸡伪造海量 IP 撑爆内存：满载时直接按新桶限流（fail-closed，不写库）。
        if map.len() >= 8192 && !map.contains_key(ip) {
            return (false, false);
        }
        let entry = map.entry(ip.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 1);
            return (true, false);
        }
        if entry.1 >= self.max_per_window {
            let first_reject = entry.1 == self.max_per_window;
            if first_reject {
                entry.1 = self.max_per_window.saturating_add(1);
            }
            return (false, first_reject);
        }
        entry.1 += 1;
        (true, false)
    }

    pub fn allow(&self, ip: &str) -> bool {
        self.check(ip).0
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

const SUB_LEAK_WINDOW: Duration = Duration::from_secs(15 * 60);
const SUB_LEAK_COOLDOWN: Duration = Duration::from_secs(15 * 60);
const SUB_LEAK_DISTINCT_IP_THRESHOLD: usize = 5;
const SUB_LEAK_MAX_IPS_PER_USER: usize = 64;

struct UserIpWindow {
    ips: HashMap<String, Instant>,
    last_alert: Option<Instant>,
}

/// 订阅泄露异常检测器：按用户维护滑动时间窗内拉取订阅的来源 IP 集合。
/// 当单个用户在窗口内被超过阈值的不同 IP 拉取订阅时触发去重审计告警，提示轮换 `sub_token`。
#[derive(Clone)]
pub struct SubAnomalyDetector {
    threshold: usize,
    window: Duration,
    cooldown: Duration,
    users: Arc<Mutex<HashMap<i64, UserIpWindow>>>,
}

impl SubAnomalyDetector {
    pub fn new(threshold: usize, window: Duration, cooldown: Duration) -> Self {
        Self {
            threshold: threshold.max(2),
            window,
            cooldown,
            users: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn default_policy() -> Self {
        Self::new(
            SUB_LEAK_DISTINCT_IP_THRESHOLD,
            SUB_LEAK_WINDOW,
            SUB_LEAK_COOLDOWN,
        )
    }

    /// 记录某用户一次成功的订阅拉取；若在当前冷却期内首次达到不同 IP 告警阈值，返回窗口内不同 IP 数量。
    pub fn record(&self, user_id: i64, ip: &str) -> Option<usize> {
        self.record_at(user_id, ip, Instant::now())
    }

    fn record_at(&self, user_id: i64, ip: &str, now: Instant) -> Option<usize> {
        let ip = ip.trim();
        if ip.is_empty() || ip == "unknown" {
            return None;
        }
        let mut users = self.users.lock().unwrap_or_else(|e| e.into_inner());
        if users.len() > 4096 {
            users.retain(|_, w| {
                w.ips.retain(|_, ts| now.duration_since(*ts) < self.window);
                !w.ips.is_empty()
                    || w.last_alert
                        .is_some_and(|last| now.duration_since(last) < self.cooldown)
            });
        }
        if users.len() >= 8192 && !users.contains_key(&user_id) {
            return None;
        }
        let entry = users.entry(user_id).or_insert_with(|| UserIpWindow {
            ips: HashMap::new(),
            last_alert: None,
        });
        entry
            .ips
            .retain(|_, ts| now.duration_since(*ts) < self.window);
        if let Some(ts) = entry.ips.get_mut(ip) {
            *ts = now;
        } else if entry.ips.len() < SUB_LEAK_MAX_IPS_PER_USER {
            entry.ips.insert(ip.to_owned(), now);
        }
        let distinct = entry.ips.len();
        if distinct >= self.threshold {
            let in_cooldown = entry
                .last_alert
                .is_some_and(|last| now.duration_since(last) < self.cooldown);
            if !in_cooldown {
                entry.last_alert = Some(now);
                return Some(distinct);
            }
        }
        None
    }

    /// 轮换用户订阅令牌后清理旧窗口状态，避免旧 IP 记录触发误报。
    pub fn reset_user(&self, user_id: i64) {
        let mut users = self.users.lock().unwrap_or_else(|e| e.into_inner());
        users.remove(&user_id);
    }
}

/// 按 IP 对低优先级审计日志（如未知 Token 404）做时间窗去重，避免公网扫描器刷爆并洗掉合法日志。
#[derive(Clone)]
pub struct AuditThrottle {
    window: Duration,
    max_entries: usize,
    seen: Arc<Mutex<HashMap<String, Instant>>>,
}

impl AuditThrottle {
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries: max_entries.max(1),
            seen: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 若该 IP 在当前窗口内尚未写入过审计日志，则返回 `true` 并记录时间戳；
    /// 达到 `max_entries` 上限时先清理过期项，仍满载则 fail-closed 跳过写库以防内存无限增长。
    pub fn should_log(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut map = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ts) = map.get_mut(ip) {
            if now.duration_since(*ts) >= self.window {
                *ts = now;
                return true;
            }
            return false;
        }
        if map.len() >= self.max_entries {
            map.retain(|_, ts| now.duration_since(*ts) < self.window);
            if map.len() >= self.max_entries {
                return false;
            }
        }
        map.insert(ip.to_owned(), now);
        true
    }
}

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

struct ClientIp(String);

fn extract_client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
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
        .route("/assets/app.js", get(web::serve_js))
        .route("/api/v1/auth/login", post(api_auth_login))
        .route("/api/v1/auth/logout", post(api_auth_logout))
        .route("/api/v1/auth/session", get(api_auth_session))
        .route("/api/v1/qr.svg", get(api_qr_svg))
        .route("/metrics", get(api_metrics))
        .route("/api/v1/health", get(api_health))
        .route("/api/v1/meta/protocols", get(api_meta_protocols))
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
        .route(
            "/api/v1/nodes/{id}/reset-traffic",
            post(api_reset_node_traffic),
        )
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
        .layer(Extension(mount))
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

    // CSRF 防护：非 Bearer（即浏览器 Cookie 会话或登录）的状态变更请求必须携带自定义头 `X-Requested-With: dubhe-web`。
    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    if is_mutating && req.uri().path().starts_with("/api/v1/") {
        let has_bearer = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| extract_bearer(Some(raw)))
            .is_some();
        if !has_bearer {
            let xrw = req
                .headers()
                .get("x-requested-with")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !xrw.eq_ignore_ascii_case("dubhe-web") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "missing X-Requested-With header" })),
                )
                    .into_response();
            }
        }
    }

    let resp = next.run(req).await;
    if resp.status() == StatusCode::UNAUTHORIZED {
        state.admin_auth_limiter.record_failure(&ip);
    }
    resp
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
        .route("/sub/{token}", get(handle_subscription))
        .fallback(handle_sub_not_found)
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

async fn handle_sub_not_found() -> Response {
    let mut resp = (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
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

    let (allowed, first_reject) = state.sub_limiter.check(&client_ip);
    if !allowed {
        // 仅在每个 IP 窗口首次触发限流时记录 1 条 429 审计，后续洪泛静默拒绝以防锁死 SQLite。
        if first_reject {
            let _ = state.store.record_sub_access(
                None,
                "rate-limited",
                &client_ip,
                ua,
                fmt.as_str(),
                StatusCode::TOO_MANY_REQUESTS.as_u16(),
            );
        }
        let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    }

    let user = match state.store.get_user_by_token(&token) {
        Ok(Some(u)) => u,
        _ => {
            if state.sub_not_found_audit.should_log(&client_ip) {
                let _ = state.store.record_sub_access(
                    None,
                    "unknown",
                    &client_ip,
                    ua,
                    fmt.as_str(),
                    StatusCode::NOT_FOUND.as_u16(),
                );
            }
            return handle_sub_not_found().await;
        }
    };

    let now_ms = Timestamp::now().as_millisecond();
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

    let (settings, nodes, inbounds, all_users) = match state.store.load_subscription_context() {
        Ok(ctx) => ctx,
        Err(err) => {
            tracing::error!(
                user_id = user.id,
                username = %user.username,
                %err,
                "failed to load subscription context; refusing to serve empty subscription"
            );
            let _ = state.store.record_sub_access(
                Some(user.id),
                &user.username,
                &client_ip,
                ua,
                fmt.as_str(),
                StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            );
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "subscription temporarily unavailable",
            )
                .into_response();
        }
    };

    let compat_legacy = query
        .compat
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("legacy"));
    let opts = RenderOptions {
        legacy_wg: compat_legacy,
        legacy_clash: compat_legacy,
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
    if let Some(distinct_ips) = state.sub_anomaly.record(user.id, &client_ip) {
        let msg = format!(
            "疑似订阅泄露：用户 {} 在 15 分钟内被 {} 个不同 IP 拉取订阅（最新来源 {}），建议及时轮换 sub_token",
            user.username, distinct_ips, client_ip
        );
        tracing::warn!(
            user_id = user.id,
            username = %user.username,
            distinct_ips,
            client_ip = %client_ip,
            "subscription leak anomaly detected"
        );
        let _ = state.store.record_event("warn", "sub_leak", &msg);
    }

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

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.split_once('=')
                && k.trim() == SESSION_COOKIE_NAME
            {
                let sid = v.trim();
                if !sid.is_empty() {
                    return Some(sid.to_owned());
                }
            }
        }
    }
    None
}

fn auth(headers: &HeaderMap, state: &ControlState) -> Result<(), ApiErr> {
    // 若显式携带 Authorization 头，则严格按 Bearer 令牌鉴权，禁止降级回退到 Cookie 会话。
    if let Some(raw_hdr) = headers.get(header::AUTHORIZATION) {
        let ok = raw_hdr
            .to_str()
            .ok()
            .and_then(|s| extract_bearer(Some(s)))
            .is_some_and(|t| constant_time_eq(t, &state.admin_token));
        return if ok {
            Ok(())
        } else {
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized" })),
            ))
        };
    }
    if let Some(sid) = extract_session_cookie(headers)
        && state.sessions.validate_and_touch(&sid)
    {
        return Ok(());
    }
    Err((
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    ))
}

#[derive(Deserialize)]
struct LoginReq {
    token: String,
}

fn build_session_cookie(
    value: &str,
    max_age: u64,
    mount: &WebMountContext,
    headers: &HeaderMap,
    trust_forwarded: bool,
) -> String {
    let forwarded_https = trust_forwarded
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("https"));
    let secure_attr = if mount.cookie_secure || forwarded_https {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{SESSION_COOKIE_NAME}={value}; Path={}; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure_attr}",
        mount.cookie_path
    )
}

async fn api_auth_login(
    State(state): State<ControlState>,
    Extension(mount): Extension<WebMountContext>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Result<Response, ApiErr> {
    if !constant_time_eq(req.token.trim(), &state.admin_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid admin token" })),
        ));
    }
    let trust_forwarded = peer.is_some_and(|Extension(c)| c.0.ip().to_canonical().is_loopback());
    let sid = state.sessions.create();
    let cookie = build_session_cookie(
        &sid,
        SESSION_TTL.as_secs(),
        &mount,
        &headers,
        trust_forwarded,
    );
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn api_auth_logout(
    State(state): State<ControlState>,
    Extension(mount): Extension<WebMountContext>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(sid) = extract_session_cookie(&headers) {
        state.sessions.revoke(&sid);
    }
    let trust_forwarded = peer.is_some_and(|Extension(c)| c.0.ip().to_canonical().is_loopback());
    let cookie = build_session_cookie("", 0, &mount, &headers, trust_forwarded);
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": false }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn api_auth_session(
    State(state): State<ControlState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
) -> Json<Value> {
    // 仅校验浏览器会话 Cookie（不接受 Bearer 令牌，防止无状态 GET 探测绕过防爆破限流）。
    let authenticated = if let Some(sid) = extract_session_cookie(&headers) {
        if state.sessions.validate_and_touch(&sid) {
            true
        } else {
            state.admin_auth_limiter.record_failure(&client_ip);
            false
        }
    } else {
        false
    };
    Json(json!({ "authenticated": authenticated }))
}

#[derive(Deserialize)]
struct QrQuery {
    text: String,
}

async fn api_qr_svg(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<QrQuery>,
) -> Result<Response, ApiErr> {
    auth(&headers, &state)?;
    let svg = crate::format::render_svg_qr(&q.text).map_err(bad_req)?;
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

/// 脱敏管理 API 返回的节点对象，避免向前端/调用方泄露明文 Token。
fn redact_node_for_api(mut node: Node) -> Node {
    node.dubhe_api_token.clear();
    node.agent_token = None;
    node
}

/// 脱敏管理 API 返回的用户对象，避免向前端/调用方泄露 WireGuard 私钥。
fn redact_user_for_api(mut user: User) -> User {
    user.wg_private_key.clear();
    user
}

async fn api_health(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    Ok(Json(json!({ "status": "ok" })))
}

async fn api_meta_protocols(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Vec<&'static ProtocolSpec>>, ApiErr> {
    auth(&headers, &state)?;
    Ok(Json(InboundProtocol::all_specs()))
}

async fn api_overview(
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
    let nodes: Vec<Node> = state
        .store
        .list_nodes()
        .map_err(internal_err)?
        .into_iter()
        .map(redact_node_for_api)
        .collect();
    Ok(Json(json!(nodes)))
}

async fn api_create_node(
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

async fn api_update_node(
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
    Ok(Json(json!(redact_node_for_api(node))))
}

async fn api_reset_node_traffic(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let node = state.store.reset_node_traffic(id).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_node_for_api(node))))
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
    state.sync.sync_all_nodes(true).await.map_err(|err| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": err.to_string() })),
        )
    })?;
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
        Timestamp::now().as_millisecond(),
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
    let now_ms = Timestamp::now().as_millisecond();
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

async fn api_list_users(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list: Vec<User> = state
        .store
        .list_users()
        .map_err(internal_err)?
        .into_iter()
        .map(redact_user_for_api)
        .collect();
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
    Ok(Json(json!(redact_user_for_api(user))))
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
    Ok(Json(json!(redact_user_for_api(user))))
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
    Ok(Json(json!(redact_user_for_api(user))))
}

async fn api_reset_traffic(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.reset_user_traffic(id).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_user_for_api(user))))
}

async fn api_reset_token(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.reset_user_token(id).map_err(bad_req)?;
    state.sub_anomaly.reset_user(id);
    Ok(Json(json!(redact_user_for_api(user))))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ip_ignores_spoofed_forwarded_headers_from_public_peers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.9"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));

        let public_peer: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, Some(public_peer)),
            "198.51.100.7"
        );

        let v4_mapped_public: SocketAddr = "[::ffff:198.51.100.7]:54321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, Some(v4_mapped_public)),
            "198.51.100.7"
        );

        // 回环反代下优先使用 X-Real-IP，不被最左侧伪造 X-Forwarded-For 覆盖
        let loopback_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, Some(loopback_peer)),
            "203.0.113.9"
        );

        let loopback_v6: SocketAddr = "[::1]:54321".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, Some(loopback_v6)),
            "203.0.113.9"
        );

        // 无 X-Real-IP 时取 X-Forwarded-For 最右侧非空项，忽略左侧伪造值
        let mut xff_only = HeaderMap::new();
        xff_only.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.9, "),
        );
        assert_eq!(
            extract_client_ip(&xff_only, Some(loopback_peer)),
            "203.0.113.9"
        );
        assert_eq!(
            extract_client_ip(&xff_only, Some(public_peer)),
            "198.51.100.7"
        );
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

    #[test]
    fn web_session_store_lifecycle_and_revocation() {
        let store = WebSessionStore::default();
        assert!(!store.validate_and_touch(""));
        assert!(!store.validate_and_touch("nonexistent"));
        let sid = store.create();
        assert!(sid.len() >= 32);
        assert!(store.validate_and_touch(&sid));
        store.revoke(&sid);
        assert!(!store.validate_and_touch(&sid));
    }

    #[test]
    fn update_user_request_distinguishes_null_vs_omitted_double_option() {
        let omitted: UpdateUserRequest = serde_json::from_str(r#"{"note":"hi"}"#).unwrap();
        assert!(omitted.expires_at_ms.is_none());
        assert!(omitted.reset_day.is_none());

        let cleared: UpdateUserRequest =
            serde_json::from_str(r#"{"expires_at_ms":null,"reset_day":null}"#).unwrap();
        assert_eq!(cleared.expires_at_ms, Some(None));
        assert_eq!(cleared.reset_day, Some(None));

        let set_val: UpdateUserRequest =
            serde_json::from_str(r#"{"expires_at_ms":1799999999000,"reset_day":22}"#).unwrap();
        assert_eq!(set_val.expires_at_ms, Some(Some(1_799_999_999_000)));
        assert_eq!(set_val.reset_day, Some(Some(22)));
    }

    async fn send_in_memory_http(
        router: Router,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, HashMap<String, String>, String) {
        send_in_memory_http_from(
            router,
            "203.0.113.42:40000".parse().unwrap(),
            method,
            path,
            extra_headers,
            body,
        )
        .await
    }

    async fn send_in_memory_http_from(
        router: Router,
        peer: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, HashMap<String, String>, String) {
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use hyper_util::server::conn::auto::Builder as HyperBuilder;
        use hyper_util::service::TowerToHyperService;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client_io, server_io) = tokio::io::duplex(65_536);
        let conn_router = router.layer(axum::middleware::from_fn(
            move |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                req.extensions_mut().insert(ConnectInfo(peer));
                next.run(req).await
            },
        ));
        let srv = tokio::spawn(async move {
            let service = TowerToHyperService::new(conn_router);
            let _ = HyperBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });

        let payload = body.unwrap_or("");
        let mut raw_req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
            payload.len()
        );
        for (k, v) in extra_headers {
            raw_req.push_str(&format!("{k}: {v}\r\n"));
        }
        raw_req.push_str("\r\n");
        raw_req.push_str(payload);

        client_io.write_all(raw_req.as_bytes()).await.unwrap();
        client_io.flush().await.unwrap();

        let mut raw_resp = Vec::new();
        client_io.read_to_end(&mut raw_resp).await.unwrap();
        let _ = srv.await;

        let text = String::from_utf8_lossy(&raw_resp).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        (status, headers, resp_body.to_owned())
    }

    #[tokio::test]
    async fn hidden_web_mount_preserves_stealth_404_and_enforces_csrf_and_cookie_auth() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("test.db")).unwrap();
        let sync = SyncEngine::new(store.clone());
        let token = "SuperSecretAdminToken123456";
        let state = ControlState::new(store, sync, token.to_owned());

        let router = build_subscription_router_with_web(state, Some("p/x9k2m7p4q8"), true);

        // 1. 隐身校验：非隐藏路径统一中性 404
        for p in [
            "/",
            "/admin",
            "/login",
            "/api/v1/health",
            "/p/wrongpath999/",
        ] {
            let (status, _, body) = send_in_memory_http(router.clone(), "GET", p, &[], None).await;
            assert_eq!(status, 404, "path {p} must 404");
            assert_eq!(body, "404 page not found\n");
        }

        // 2. 隐藏路径无尾斜杠自动 308 补齐
        let (status, headers, _) =
            send_in_memory_http(router.clone(), "GET", "/p/x9k2m7p4q8", &[], None).await;
        assert_eq!(status, 308);
        assert_eq!(
            headers.get("location").map(String::as_str),
            Some("/p/x9k2m7p4q8/")
        );

        // 3. 隐藏路径入口与静态资源返回 200 且附带严格安全响应头
        let (status, headers, body) =
            send_in_memory_http(router.clone(), "GET", "/p/x9k2m7p4q8/", &[], None).await;
        assert_eq!(status, 200);
        assert!(headers.contains_key("content-security-policy"));
        assert!(body.contains("Dubhe Console"));

        let (status, _, body) = send_in_memory_http(
            router.clone(),
            "GET",
            "/p/x9k2m7p4q8/assets/app.js",
            &[],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert!(body.contains("dubhe-web"));

        // 4. CSRF 拦截：不带 X-Requested-With 的非 Bearer 变更请求返回 403
        let login_json = serde_json::to_string(&json!({ "token": token })).unwrap();
        let (status, _, _) = send_in_memory_http(
            router.clone(),
            "POST",
            "/p/x9k2m7p4q8/api/v1/auth/login",
            &[("Content-Type", "application/json")],
            Some(&login_json),
        )
        .await;
        assert_eq!(status, 403);

        // 5. 错误 Token 返回 401
        let bad_json = serde_json::to_string(&json!({ "token": "wrong-token" })).unwrap();
        let (status, _, _) = send_in_memory_http(
            router.clone(),
            "POST",
            "/p/x9k2m7p4q8/api/v1/auth/login",
            &[
                ("Content-Type", "application/json"),
                ("X-Requested-With", "dubhe-web"),
            ],
            Some(&bad_json),
        )
        .await;
        assert_eq!(status, 401);

        // 6. 正确登录下发 HttpOnly + SameSite=Strict + Secure + 隔离 Path Cookie
        let (status, headers, _) = send_in_memory_http(
            router.clone(),
            "POST",
            "/p/x9k2m7p4q8/api/v1/auth/login",
            &[
                ("Content-Type", "application/json"),
                ("X-Requested-With", "dubhe-web"),
            ],
            Some(&login_json),
        )
        .await;
        assert_eq!(status, 200);
        let set_cookie = headers.get("set-cookie").unwrap().clone();
        assert!(set_cookie.contains("dubhe_session="));
        assert!(set_cookie.contains("Path=/p/x9k2m7p4q8/"));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Secure"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

        // 7. Cookie 可访问管理接口与 SVG 二维码接口（含 nosniff 与 sandbox CSP）
        let (status, _, _) = send_in_memory_http(
            router.clone(),
            "GET",
            "/p/x9k2m7p4q8/api/v1/health",
            &[("Cookie", &cookie_pair)],
            None,
        )
        .await;
        assert_eq!(status, 200);

        // 显式携带错误 Bearer 时不得降级回退到 Cookie 会话
        let (status, _, _) = send_in_memory_http(
            router.clone(),
            "GET",
            "/p/x9k2m7p4q8/api/v1/health",
            &[
                ("Authorization", "Bearer wrong-token"),
                ("Cookie", &cookie_pair),
            ],
            None,
        )
        .await;
        assert_eq!(status, 401);

        // /auth/session 仅校验浏览器会话 Cookie，不接受 Bearer（防无状态 GET 爆破）
        let (status, _, sess_bearer_body) = send_in_memory_http(
            router.clone(),
            "GET",
            "/p/x9k2m7p4q8/api/v1/auth/session",
            &[("Authorization", &format!("Bearer {token}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert!(sess_bearer_body.contains("false"));

        let (status, qr_headers, qr_body) = send_in_memory_http(
            router.clone(),
            "GET",
            "/p/x9k2m7p4q8/api/v1/qr.svg?text=https://example.com",
            &[("Cookie", &cookie_pair)],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            qr_headers.get("x-content-type-options").map(String::as_str),
            Some("nosniff")
        );
        assert_eq!(
            qr_headers
                .get("content-security-policy")
                .map(String::as_str),
            Some("default-src 'none'; sandbox")
        );
        assert!(qr_body.contains("<svg") && qr_body.contains("<path"));

        // 8. Bearer 模式保持向后兼容（TUI/CLI 无需 X-Requested-With）
        let bearer = format!("Bearer {token}");
        let (status, _, _) = send_in_memory_http(
            router.clone(),
            "POST",
            "/p/x9k2m7p4q8/api/v1/inbounds/keygen",
            &[("Authorization", &bearer)],
            None,
        )
        .await;
        assert_eq!(status, 200);

        // 9. 登出后 Cookie 立即失效
        let (status, _, _) = send_in_memory_http(
            router.clone(),
            "POST",
            "/p/x9k2m7p4q8/api/v1/auth/logout",
            &[("X-Requested-With", "dubhe-web"), ("Cookie", &cookie_pair)],
            None,
        )
        .await;
        assert_eq!(status, 200);

        let (status, _, _) = send_in_memory_http(
            router.clone(),
            "GET",
            "/p/x9k2m7p4q8/api/v1/health",
            &[("Cookie", &cookie_pair)],
            None,
        )
        .await;
        assert_eq!(status, 401);
    }

    #[test]
    fn sub_anomaly_detector_triggers_once_and_respects_window_and_reset() {
        let detector =
            SubAnomalyDetector::new(5, Duration::from_secs(900), Duration::from_secs(900));
        let t0 = Instant::now();

        // 空值或 unknown 不计入不同 IP
        assert_eq!(detector.record_at(1, "", t0), None);
        assert_eq!(detector.record_at(1, "unknown", t0), None);

        // 前 4 个不同 IP 及重复 IP 不触发告警
        for ip in ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"] {
            assert_eq!(detector.record_at(1, ip, t0), None);
        }
        assert_eq!(
            detector.record_at(1, "203.0.113.1", t0 + Duration::from_secs(10)),
            None
        );

        // 第 5 个不同 IP 首次触发，返回窗口内不同 IP 计数
        assert_eq!(
            detector.record_at(1, "203.0.113.5", t0 + Duration::from_secs(20)),
            Some(5)
        );

        // 冷却期内第 6 个不同 IP 不重复刷告警
        assert_eq!(
            detector.record_at(1, "203.0.113.6", t0 + Duration::from_secs(30)),
            None
        );

        // 超过滑动窗口后旧记录失效，单个新 IP 不触发
        assert_eq!(
            detector.record_at(1, "198.51.100.1", t0 + Duration::from_secs(1000)),
            None
        );

        // 轮换 token 后清空窗口
        let t2 = t0 + Duration::from_secs(1010);
        for ip in ["198.51.100.2", "198.51.100.3", "198.51.100.4"] {
            assert_eq!(detector.record_at(1, ip, t2), None);
        }
        detector.reset_user(1);
        assert_eq!(detector.record_at(1, "198.51.100.5", t2), None);
    }

    #[tokio::test]
    async fn subscription_endpoint_emits_leak_audit_event_and_clash_legacy_compat() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("test.db")).unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "us-test".into(),
                public_host: "us.example.com".into(),
                group_name: "US".into(),
                mode: crate::models::NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/etc/dubhe/config.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "test_admin_token_123456".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "snell-v6".into(),
                protocol: InboundProtocol::Snell,
                listen_ip: "::".into(),
                listen_port: 6160,
                public_port: None,
                enabled: true,
                params: crate::models::InboundParams {
                    snell_version: Some(6),
                    snell_mode: Some("mix".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "hy2-ech".into(),
                protocol: InboundProtocol::Hysteria2,
                listen_ip: "::".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: crate::models::InboundParams {
                    tls_cert_path: Some("/etc/dubhe/cert.pem".into()),
                    tls_key_path: Some("/etc/dubhe/key.pem".into()),
                    sni: Some("us.example.com".into()),
                    ech_public_name: Some("cloudflare-ech.com".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        let user = store
            .create_user(CreateUserRequest {
                username: "leaktest".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec!["US".into()],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();

        let sync = SyncEngine::new(store.clone());
        let state = ControlState::new(store.clone(), sync, "SuperSecretAdminToken123456".into());
        let router = build_subscription_router_with_web(state, None, false);

        // 1. 默认 Clash 订阅包含 Snell v6 与 ECH
        let (status, _, normal_body) = send_in_memory_http_from(
            router.clone(),
            "203.0.113.1:40001".parse().unwrap(),
            "GET",
            &format!("/sub/{}?format=clash", user.sub_token),
            &[],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert!(normal_body.contains("type: snell"));
        assert!(normal_body.contains("ech-opts:"));

        // 2. ?format=clash&compat=legacy 跳过 Snell v6 并剔除 ech-opts，保留 Hy2 节点
        let (status, _, legacy_body) = send_in_memory_http_from(
            router.clone(),
            "203.0.113.2:40002".parse().unwrap(),
            "GET",
            &format!("/sub/{}?format=clash&compat=legacy", user.sub_token),
            &[],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert!(!legacy_body.contains("type: snell"));
        assert!(!legacy_body.contains("ech-opts:"));
        assert!(legacy_body.contains("type: hysteria2"));

        // 3. 继续使用第 3、4、5、6 个不同 IP 拉取，仅写入 1 条 sub_leak 警告审计事件
        for peer in [
            "203.0.113.3:40003",
            "203.0.113.4:40004",
            "203.0.113.5:40005",
            "203.0.113.6:40006",
        ] {
            let (status, _, _) = send_in_memory_http_from(
                router.clone(),
                peer.parse().unwrap(),
                "GET",
                &format!("/sub/{}?format=clash", user.sub_token),
                &[],
                None,
            )
            .await;
            assert_eq!(status, 200);
        }
        let leak_events: Vec<_> = store
            .list_events(50)
            .unwrap()
            .into_iter()
            .filter(|e| e.category == "sub_leak")
            .collect();
        assert_eq!(leak_events.len(), 1);
        assert_eq!(leak_events[0].level, "warn");
        assert!(leak_events[0].message.contains("leaktest"));
        assert!(leak_events[0].message.contains("5 个不同 IP"));
    }

    #[tokio::test]
    async fn api_redacts_secrets_and_preserves_tokens_on_empty_update() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("test.db")).unwrap();
        let dubhe_secret = "dubhe-secret-token-abcdef123456";
        let agent_secret = "agent-secret-token-xyz789";
        let node = store
            .create_node(CreateNodeRequest {
                name: "hk-agent".into(),
                public_host: "hk.example.com".into(),
                group_name: "HK".into(),
                mode: crate::models::NodeMode::Agent,
                enabled: true,
                traffic_multiplier: 2.0,
                quota_bytes: Some(500 * 1024 * 1024 * 1024),
                reset_day: Some(Some(1)),
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/etc/dubhe/config.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: dubhe_secret.into(),
                dubhe_pid_file: None,
                agent_url: Some("https://hk.example.com:9191".into()),
                agent_token: Some(agent_secret.into()),
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let user = store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec!["HK".into()],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        assert!(!user.wg_private_key.is_empty());

        let sync = SyncEngine::new(store.clone());
        let admin_token = "SuperSecretAdminToken123456";
        let bearer = format!("Bearer {admin_token}");
        let state = ControlState::new(store.clone(), sync, admin_token.into());
        let router = build_admin_router(state);

        // 1. overview / nodes / users 均不得回传 dubhe_api_token、agent_token、wg_private_key 明文。
        for path in ["/api/v1/overview", "/api/v1/nodes", "/api/v1/users"] {
            let (status, _, body) = send_in_memory_http(
                router.clone(),
                "GET",
                path,
                &[("Authorization", &bearer)],
                None,
            )
            .await;
            assert_eq!(status, 200, "path {path} should succeed");
            assert!(
                !body.contains(dubhe_secret),
                "{path} leaked dubhe_api_token"
            );
            assert!(!body.contains(agent_secret), "{path} leaked agent_token");
            assert!(
                !body.contains(&user.wg_private_key),
                "{path} leaked wg_private_key"
            );
        }

        let (_, _, nodes_body) = send_in_memory_http(
            router.clone(),
            "GET",
            "/api/v1/nodes",
            &[("Authorization", &bearer)],
            None,
        )
        .await;
        let nodes_json: Value = serde_json::from_str(&nodes_body).unwrap();
        assert_eq!(nodes_json[0]["dubhe_api_token"], json!(""));
        assert!(nodes_json[0]["agent_token"].is_null());

        let (_, _, users_body) = send_in_memory_http(
            router.clone(),
            "GET",
            "/api/v1/users",
            &[("Authorization", &bearer)],
            None,
        )
        .await;
        let users_json: Value = serde_json::from_str(&users_body).unwrap();
        assert_eq!(users_json[0]["wg_private_key"], json!(""));

        // 2. 编辑节点时留空 dubhe_api_token / agent_token: null，数据库原值保持不变，响应仍脱敏。
        let update_payload = serde_json::to_string(&json!({
            "name": "hk-agent-updated",
            "public_host": "hk.example.com",
            "group_name": "HK",
            "mode": "agent",
            "enabled": true,
            "traffic_multiplier": 2.0,
            "quota_bytes": 500_i64 * 1024 * 1024 * 1024,
            "reset_day": 1,
            "dubhe_bin": "dubhe",
            "dubhe_config_path": "/etc/dubhe/config.json",
            "dubhe_api_addr": "127.0.0.1:9090",
            "dubhe_api_token": "",
            "dubhe_pid_file": null,
            "agent_url": "https://hk.example.com:9191",
            "agent_token": null,
            "agent_ca_cert": null,
            "extra_config": {}
        }))
        .unwrap();
        let (status, _, upd_body) = send_in_memory_http(
            router.clone(),
            "PUT",
            &format!("/api/v1/nodes/{}", node.id),
            &[
                ("Authorization", &bearer),
                ("Content-Type", "application/json"),
            ],
            Some(&update_payload),
        )
        .await;
        assert_eq!(status, 200);
        assert!(!upd_body.contains(dubhe_secret));
        assert!(!upd_body.contains(agent_secret));

        let stored = store.get_node(node.id).unwrap().unwrap();
        assert_eq!(stored.name, "hk-agent-updated");
        assert_eq!(stored.dubhe_api_token, dubhe_secret);
        assert_eq!(stored.agent_token.as_deref(), Some(agent_secret));

        // 3. POST /api/v1/nodes 创建时一次性返回 dubhe_api_token，但仍脱敏 agent_token；
        //    后续 GET /api/v1/overview 与 GET /api/v1/nodes 两者均脱敏。
        let new_dubhe_secret = "new-node-dubhe-secret-123456";
        let new_agent_secret = "new-node-agent-secret-654321";
        let create_payload = serde_json::to_string(&json!({
            "name": "sg-agent-created",
            "public_host": "sg.example.com",
            "group_name": "SG",
            "mode": "agent",
            "enabled": true,
            "traffic_multiplier": 1.0,
            "dubhe_bin": "dubhe",
            "dubhe_config_path": "/etc/dubhe/config.json",
            "dubhe_api_addr": "127.0.0.1:9091",
            "dubhe_api_token": new_dubhe_secret,
            "agent_url": "https://sg.example.com:9191",
            "agent_token": new_agent_secret
        }))
        .unwrap();
        let (status, _, create_body) = send_in_memory_http(
            router.clone(),
            "POST",
            "/api/v1/nodes",
            &[
                ("Authorization", &bearer),
                ("Content-Type", "application/json"),
            ],
            Some(&create_payload),
        )
        .await;
        assert_eq!(status, 200);
        let created_json: Value = serde_json::from_str(&create_body).unwrap();
        assert_eq!(created_json["dubhe_api_token"], json!(new_dubhe_secret));
        assert!(created_json["agent_token"].is_null());
        assert!(!create_body.contains(new_agent_secret));

        for path in ["/api/v1/overview", "/api/v1/nodes"] {
            let (status, _, body) = send_in_memory_http(
                router.clone(),
                "GET",
                path,
                &[("Authorization", &bearer)],
                None,
            )
            .await;
            assert_eq!(status, 200);
            assert!(
                !body.contains(new_dubhe_secret),
                "{path} leaked newly created dubhe_api_token"
            );
            assert!(
                !body.contains(new_agent_secret),
                "{path} leaked newly created agent_token"
            );
        }
    }

    #[tokio::test]
    async fn sub_not_found_audit_throttles_repeated_404_per_ip() {
        let store = Store::open_in_memory().unwrap();
        let alice = store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let sync = SyncEngine::new(store.clone());
        let state = ControlState::new(store.clone(), sync, "SuperSecretAdminToken123456".into());
        let router = build_subscription_router(state);

        // 先写入 1 条合法订阅拉取日志
        let (ok_status, _, _) = send_in_memory_http_from(
            router.clone(),
            "198.51.100.10:50000".parse().unwrap(),
            "GET",
            &format!("/sub/{}", alice.sub_token),
            &[],
            None,
        )
        .await;
        assert_eq!(ok_status, 200);

        // 同一扫描器 IP 连续探测 5 个未知 Token
        let scanner_peer: SocketAddr = "203.0.113.77:50001".parse().unwrap();
        for i in 0..5 {
            let (status, _, _) = send_in_memory_http_from(
                router.clone(),
                scanner_peer,
                "GET",
                &format!("/sub/nonexistent-token-{i}"),
                &[],
                None,
            )
            .await;
            assert_eq!(status, 404);
        }

        // 审计日志中应只有 1 条合法 200 记录 + 1 条来自扫描器 IP 的 404 记录
        let logs = store.list_sub_access_logs(None, 20).unwrap();
        assert_eq!(logs.len(), 2);
        assert_eq!(
            logs.iter()
                .filter(|l| l.status_code == 404 && l.client_ip == "203.0.113.77")
                .count(),
            1
        );
        assert_eq!(
            logs.iter()
                .filter(|l| l.status_code == 200 && l.username == "alice")
                .count(),
            1
        );
    }

    #[test]
    fn audit_throttle_caps_entries_at_limit() {
        let throttle = AuditThrottle::new(Duration::from_secs(60), 2);
        assert!(throttle.should_log("192.0.2.1"));
        assert!(!throttle.should_log("192.0.2.1"));
        assert!(throttle.should_log("192.0.2.2"));
        assert!(
            !throttle.should_log("192.0.2.3"),
            "map full within active window should reject new entries"
        );
    }

    #[tokio::test]
    async fn meta_protocols_endpoint_requires_auth_and_returns_all_19_specs() {
        let store = Store::open_in_memory().unwrap();
        let sync = SyncEngine::new(store.clone());
        let token = "SuperSecretAdminToken123456";
        let state = ControlState::new(store, sync, token.into());
        let router = build_admin_router(state);

        let (unauth_status, _, _) =
            send_in_memory_http(router.clone(), "GET", "/api/v1/meta/protocols", &[], None).await;
        assert_eq!(unauth_status, 401);

        let bearer = format!("Bearer {token}");
        let (status, _, body) = send_in_memory_http(
            router,
            "GET",
            "/api/v1/meta/protocols",
            &[("Authorization", &bearer)],
            None,
        )
        .await;
        assert_eq!(status, 200);
        let specs: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(specs.len(), 19);
        assert!(specs.iter().any(|s| s["id"] == "trusttunnel"));
        assert!(specs.iter().any(|s| s["id"] == "sudoku"));
        let tt = specs.iter().find(|s| s["id"] == "trusttunnel").unwrap();
        assert_eq!(tt["supports_ech"], json!(true));
        assert_eq!(tt["supports_ktls"], json!(true));
        assert_eq!(tt["tls_mode"], json!("required"));
        let sudoku = specs.iter().find(|s| s["id"] == "sudoku").unwrap();
        assert_eq!(sudoku["supports_ech"], json!(false));
        assert_eq!(sudoku["supports_fallbacks"], json!(true));
        assert_eq!(sudoku["tls_mode"], json!("optional"));
    }

    #[tokio::test]
    async fn subscription_returns_503_instead_of_empty_200_on_db_context_error() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sub_err.db");
        let store = Store::open(&db_path).unwrap();
        let alice = store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        let sync = SyncEngine::new(store.clone());
        let state = ControlState::new(store, sync, "SuperSecretAdminToken123456".into());
        let router = build_subscription_router(state);

        // 模拟 SQLite 结构/读取故障：删除 nodes 表，使令牌校验仍通过但上下文读取失败。
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn
            .execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE nodes;")
            .unwrap();
        drop(raw_conn);

        let (status, _, body) = send_in_memory_http(
            router,
            "GET",
            &format!("/sub/{}?format=clash", alice.sub_token),
            &[],
            None,
        )
        .await;
        assert_eq!(status, 503);
        assert!(body.contains("temporarily unavailable"));
    }

    #[tokio::test]
    async fn api_sync_all_nodes_returns_502_when_any_enabled_node_fails() {
        let store = Store::open_in_memory().unwrap();
        store
            .create_node(CreateNodeRequest {
                name: "unreachable-node".into(),
                public_host: "down.example.com".into(),
                group_name: "down".into(),
                mode: crate::models::NodeMode::Agent,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: String::new(),
                dubhe_config_path: String::new(),
                dubhe_api_addr: String::new(),
                dubhe_api_token: String::new(),
                dubhe_pid_file: None,
                agent_url: Some("http://127.0.0.1:1".into()),
                agent_token: Some("tok-down".into()),
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let sync = SyncEngine::new(store.clone());
        let token = "SuperSecretAdminToken123456";
        let state = ControlState::new(store, sync, token.into());
        let router = build_admin_router(state);
        let bearer = format!("Bearer {token}");

        let (status, _, body) = send_in_memory_http(
            router,
            "POST",
            "/api/v1/nodes/sync-all",
            &[("Authorization", &bearer)],
            None,
        )
        .await;
        assert_eq!(status, 502);
        let payload: Value = serde_json::from_str(&body).unwrap();
        assert!(
            payload["error"]
                .as_str()
                .is_some_and(|e| e.contains("unreachable-node")),
            "expected error mentioning failed node, got: {body}"
        );
    }
}
