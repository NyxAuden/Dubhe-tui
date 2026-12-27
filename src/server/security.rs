//! 会话存储、挂载上下文、限流器、订阅泄露检测、审计去重以及 Cookie/CSRF/Bearer 鉴权。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::crypto::{constant_time_eq, extract_bearer, generate_secret_token};

use super::{ApiErr, ClientIp, ControlState, extract_client_ip};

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

    pub(super) fn record_at(&self, user_id: i64, ip: &str, now: Instant) -> Option<usize> {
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

pub(super) async fn admin_auth_rate_limit(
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

pub(super) fn auth(headers: &HeaderMap, state: &ControlState) -> Result<(), ApiErr> {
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
pub(super) struct LoginReq {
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

pub(super) async fn api_auth_login(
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

pub(super) async fn api_auth_logout(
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

pub(super) async fn api_auth_session(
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
