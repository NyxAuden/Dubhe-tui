//! 远端节点轻量代理 (`dubhe-tui agent`)：
//! 部署在每台远端 `dubhe` VPS 上，经 Bearer 认证安全桥接回环 Admin API 与原子热更新，
//! 可选直接托管启动 `dubhe run` 子进程。

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use jiff::{Timestamp, tz::TimeZone};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

use crate::crypto::{constant_time_eq, extract_bearer};
use crate::dubhe_client::{
    DubheAdminClient, apply_local_config_with_client, resolve_dubhe_pid_for_bin,
};
use crate::models::{
    AgentApplyRequest, AgentApplyResponse, AgentInfo, AgentLogsResponse, RealityProbeReport,
    RealityProbeRequest,
};
use crate::reality_probe::probe_reality_targets;
use crate::server::SubRateLimiter;
use crate::tls::{TlsIdentity, serve_router_maybe_tls_with_shutdown, shutdown_signal};

const LOG_RING_CAPACITY: usize = 1000;
const MAX_CONCURRENT_REALITY_PROBES: usize = 2;
const MAX_CONCURRENT_LOG_REQUESTS: usize = 8;

pub type AgentLogBuffer = Arc<Mutex<VecDeque<String>>>;

pub fn push_agent_log(logs: &AgentLogBuffer, source: &str, line: &str) {
    let ts = Timestamp::now()
        .to_zoned(TimeZone::UTC)
        .strftime("%H:%M:%S")
        .to_string();
    let entry = format!("[{ts}] [{source}] {line}");
    let mut guard = logs.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= LOG_RING_CAPACITY {
        guard.pop_front();
    }
    guard.push_back(entry);
}

#[derive(Clone)]
pub struct AgentConfig {
    pub listen: SocketAddr,
    pub agent_token: String,
    pub dubhe_bin: String,
    pub dubhe_config_path: PathBuf,
    pub dubhe_api_addr: String,
    pub dubhe_api_token: String,
    pub dubhe_pid_file: Option<PathBuf>,
    pub manage_process: bool,
    pub tls: Option<TlsIdentity>,
}

fn resolve_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

#[derive(Clone)]
struct AgentState {
    cfg: Arc<AgentConfig>,
    admin: DubheAdminClient,
    hostname: String,
    managed_pid: Arc<Mutex<Option<u32>>>,
    logs: AgentLogBuffer,
    apply_lock: Arc<tokio::sync::Mutex<()>>,
    probe_sem: Arc<tokio::sync::Semaphore>,
    logs_sem: Arc<tokio::sync::Semaphore>,
    auth_limiter: SubRateLimiter,
}

fn is_private_or_tailscale(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                // Tailscale / CGNAT 100.64.0.0/10
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            // fc00::/7 unique local 与 fe80::/10 link-local
            (segments[0] & 0xfe00) == 0xfc00 || (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

/// 校验 Agent 监听安全策略：
/// - 回环监听无需 TLS；
/// - 任意非回环监听启用 TLS 即允许（公网部署显式配置 `--listen` + TLS 不被破坏）；
/// - 非回环且未启用 TLS 默认拒绝；仅在私网/Tailscale 地址上显式允许
///   `allow_insecure_private` 时才放行。
pub fn validate_agent_listen_policy(
    listen: SocketAddr,
    tls_enabled: bool,
    allow_insecure_private: bool,
) -> Result<()> {
    let ip = listen.ip().to_canonical();
    if tls_enabled || ip.is_loopback() {
        return Ok(());
    }
    if allow_insecure_private && is_private_or_tailscale(ip) {
        return Ok(());
    }
    if is_private_or_tailscale(ip) {
        bail!(
            "Agent 监听 {listen} 为非回环私网/Tailscale 地址且未配置 TLS；请配置 --tls-cert/--tls-key，或仅在私网/Tailscale 场景显式追加 --allow-insecure-listen"
        );
    }
    bail!(
        "Agent 监听 {listen} 为公网/未指定地址且未配置 TLS；公网部署必须配置 --tls-cert/--tls-key，或改为监听回环 127.0.0.1:9290"
    )
}

/// 构造 Agent Axum 路由（抽离为独立函数，便于端到端集成测试直接绑定 `:0` 运行）。
pub fn build_agent_router(
    cfg: AgentConfig,
    managed_pid: Arc<Mutex<Option<u32>>>,
) -> Result<Router> {
    build_agent_router_with_logs(cfg, managed_pid, Arc::new(Mutex::new(VecDeque::new())))
}

/// 构造带实时日志环形缓冲区的 Agent Axum 路由。
pub fn build_agent_router_with_logs(
    cfg: AgentConfig,
    managed_pid: Arc<Mutex<Option<u32>>>,
    logs: AgentLogBuffer,
) -> Result<Router> {
    build_agent_router_inner(cfg, managed_pid, logs, false)
}

fn build_agent_router_inner(
    cfg: AgentConfig,
    managed_pid: Arc<Mutex<Option<u32>>>,
    logs: AgentLogBuffer,
    allow_insecure_private: bool,
) -> Result<Router> {
    validate_agent_listen_policy(cfg.listen, cfg.tls.is_some(), allow_insecure_private)?;
    let admin = DubheAdminClient::new(&cfg.dubhe_api_addr, &cfg.dubhe_api_token)?;
    push_agent_log(
        &logs,
        "agent",
        &format!(
            "agent initialized (config={}, managed={})",
            cfg.dubhe_config_path.display(),
            cfg.manage_process
        ),
    );
    let state = AgentState {
        cfg: Arc::new(cfg),
        admin,
        hostname: resolve_hostname(),
        managed_pid,
        logs,
        apply_lock: Arc::new(tokio::sync::Mutex::new(())),
        probe_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_REALITY_PROBES)),
        logs_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOG_REQUESTS)),
        auth_limiter: SubRateLimiter::new(20, Duration::from_secs(60)),
    };

    Ok(Router::new()
        .route("/agent/health", get(handle_health))
        .route("/agent/info", get(handle_info))
        .route("/agent/logs", get(handle_logs))
        .route("/agent/status", get(handle_status))
        .route("/agent/stats", get(handle_stats))
        .route("/agent/stats/users", get(handle_user_stats))
        .route("/agent/stats/users/limits", post(handle_user_limits))
        .route("/agent/stats/users/reset", post(handle_user_reset))
        .route(
            "/agent/connections",
            get(handle_connections).delete(handle_close_all_connections),
        )
        .route("/agent/connections/{id}", delete(handle_close_connection))
        .route("/agent/apply", post(handle_apply))
        .route("/agent/probe-reality", post(handle_probe_reality))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            agent_auth_rate_limit,
        ))
        .with_state(state))
}

async fn agent_auth_rate_limit(
    State(state): State<AgentState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical().to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    if state.auth_limiter.is_blocked(&ip) {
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
        state.auth_limiter.record_failure(&ip);
    }
    resp
}

/// 启动远端节点 Agent HTTP/HTTPS 服务（默认拒绝非回环明文监听）。
pub async fn run_agent(cfg: AgentConfig) -> Result<()> {
    run_agent_with_policy(cfg, false).await
}

/// 启动远端节点 Agent；`allow_insecure_private` 仅允许私网/Tailscale 地址上的明文监听。
pub async fn run_agent_with_policy(cfg: AgentConfig, allow_insecure_private: bool) -> Result<()> {
    validate_agent_listen_policy(cfg.listen, cfg.tls.is_some(), allow_insecure_private)?;
    if cfg.tls.is_none() && !cfg.listen.ip().to_canonical().is_loopback() {
        tracing::warn!(
            listen = %cfg.listen,
            "Agent 在私网/Tailscale 地址上以无 TLS 明文模式启动（已显式允许）"
        );
    }
    let managed_pid = Arc::new(Mutex::new(None));
    let logs: AgentLogBuffer = Arc::new(Mutex::new(VecDeque::new()));
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

    let supervisor_handle = if cfg.manage_process {
        let bin = cfg.dubhe_bin.clone();
        let config_path = cfg.dubhe_config_path.clone();
        let pid_slot = Arc::clone(&managed_pid);
        let log_buf = Arc::clone(&logs);
        Some(tokio::spawn(async move {
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                if !config_path.exists() {
                    push_agent_log(
                        &log_buf,
                        "supervisor",
                        &format!("waiting for config {}", config_path.display()),
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        _ = stop_rx.changed() => break,
                    }
                    continue;
                }
                push_agent_log(
                    &log_buf,
                    "supervisor",
                    &format!("spawning `{bin} run -c {}`", config_path.display()),
                );
                match tokio::process::Command::new(&bin)
                    .arg("run")
                    .arg("-c")
                    .arg(&config_path)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    Ok(mut child) => {
                        let pid = child.id();
                        *pid_slot.lock().unwrap_or_else(|e| e.into_inner()) = pid;
                        push_agent_log(
                            &log_buf,
                            "supervisor",
                            &format!("dubhe started (pid={pid:?})"),
                        );
                        if let Some(stdout) = child.stdout.take() {
                            let buf = Arc::clone(&log_buf);
                            tokio::spawn(async move {
                                let mut lines = BufReader::new(stdout).lines();
                                while let Ok(Some(line)) = lines.next_line().await {
                                    push_agent_log(&buf, "stdout", &line);
                                }
                            });
                        }
                        if let Some(stderr) = child.stderr.take() {
                            let buf = Arc::clone(&log_buf);
                            tokio::spawn(async move {
                                let mut lines = BufReader::new(stderr).lines();
                                while let Ok(Some(line)) = lines.next_line().await {
                                    push_agent_log(&buf, "stderr", &line);
                                }
                            });
                        }
                        tokio::select! {
                            status = child.wait() => {
                                *pid_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
                                push_agent_log(
                                    &log_buf,
                                    "supervisor",
                                    &format!("dubhe exited ({status:?}), restarting in 3s"),
                                );
                            }
                            _ = stop_rx.changed() => {
                                push_agent_log(&log_buf, "supervisor", "stopping managed dubhe child");
                                #[cfg(unix)]
                                if let Some(pid) = child.id() {
                                    // 先发送 SIGTERM 给 dubhe 排空存量连接，3 秒超时后再 SIGKILL。
                                    unsafe {
                                        libc::kill(pid as libc::pid_t, libc::SIGTERM);
                                    }
                                    if tokio::time::timeout(Duration::from_secs(3), child.wait())
                                        .await
                                        .is_err()
                                    {
                                        let _ = child.kill().await;
                                        let _ = child.wait().await;
                                    }
                                } else {
                                    let _ = child.kill().await;
                                    let _ = child.wait().await;
                                }
                                #[cfg(not(unix))]
                                {
                                    let _ = child.kill().await;
                                    let _ = child.wait().await;
                                }
                                *pid_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        push_agent_log(
                            &log_buf,
                            "supervisor",
                            &format!("failed to spawn dubhe: {err}"),
                        );
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                    _ = stop_rx.changed() => break,
                }
            }
        }))
    } else {
        None
    };

    let listen = cfg.listen;
    let tls = cfg.tls.clone();
    let router = build_agent_router_inner(cfg, managed_pid, logs, allow_insecure_private)?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("Agent 监听绑定失败: {listen}"))?;
    tracing::info!(%listen, tls = tls.is_some(), "dubhe-tui agent 已启动");

    let stop_for_sig = stop_tx.clone();
    serve_router_maybe_tls_with_shutdown(listener, router, tls.as_ref(), async move {
        shutdown_signal().await;
        let _ = stop_for_sig.send(true);
    })
    .await?;

    let _ = stop_tx.send(true);
    if let Some(handle) = supervisor_handle {
        let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    }
    Ok(())
}

fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), (StatusCode, Json<Value>)> {
    let header_val = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let ok = extract_bearer(header_val).is_some_and(|cand| constant_time_eq(cand, expected));
    if ok {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        ))
    }
}

fn err_502(err: anyhow::Error) -> (StatusCode, Json<Value>) {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({ "error": err.to_string() })),
    )
}

async fn handle_health(
    State(state): State<AgentState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let dubhe_ok = state.admin.healthz().await.is_ok();
    Ok(Json(json!({ "status": "ok", "dubhe_healthy": dubhe_ok })))
}

async fn handle_info(
    State(state): State<AgentState>,
    headers: HeaderMap,
) -> Result<Json<AgentInfo>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let managed = *state.managed_pid.lock().unwrap_or_else(|e| e.into_inner());
    let pid = managed.or_else(|| {
        resolve_dubhe_pid_for_bin(
            &state.cfg.dubhe_bin,
            state.cfg.dubhe_pid_file.as_deref(),
            &state.cfg.dubhe_config_path,
        )
    });
    let healthy = state.admin.healthz().await.is_ok();

    Ok(Json(AgentInfo {
        hostname: state.hostname.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        dubhe_pid: pid,
        managed_process: state.cfg.manage_process,
        dubhe_healthy: healthy,
    }))
}

async fn handle_status(
    State(state): State<AgentState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let status = state.admin.status().await.map_err(err_502)?;
    Ok(Json(serde_json::to_value(status).unwrap_or_default()))
}

async fn handle_stats(
    State(state): State<AgentState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let stats = state.admin.stats().await.map_err(err_502)?;
    Ok(Json(serde_json::to_value(stats).unwrap_or_default()))
}

async fn handle_user_stats(
    State(state): State<AgentState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let stats = state.admin.user_stats().await.map_err(err_502)?;
    Ok(Json(serde_json::to_value(stats).unwrap_or_default()))
}

#[derive(Deserialize)]
struct LimitsQuery {
    inbound: String,
    user: String,
    quota_bytes: Option<u64>,
    expires_at_ms: Option<u64>,
}

async fn handle_user_limits(
    State(state): State<AgentState>,
    headers: HeaderMap,
    Query(q): Query<LimitsQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let updated = state
        .admin
        .set_user_limits(&q.inbound, &q.user, q.quota_bytes, q.expires_at_ms)
        .await
        .map_err(err_502)?;
    Ok(Json(json!({ "updated": updated })))
}

#[derive(Deserialize)]
struct ResetQuery {
    inbound: Option<String>,
    user: Option<String>,
}

async fn handle_user_reset(
    State(state): State<AgentState>,
    headers: HeaderMap,
    Query(q): Query<ResetQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let reset = state
        .admin
        .reset_user_stats(q.inbound.as_deref(), q.user.as_deref())
        .await
        .map_err(err_502)?;
    Ok(Json(json!({ "reset": reset })))
}

async fn handle_connections(
    State(state): State<AgentState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let conns = state.admin.connections().await.map_err(err_502)?;
    Ok(Json(json!({ "connections": conns })))
}

async fn handle_close_all_connections(
    State(state): State<AgentState>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    state.admin.close_all_connections().await.map_err(err_502)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_close_connection(
    State(state): State<AgentState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<u64>,
) -> Result<StatusCode, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let ok = state.admin.close_connection(id).await.map_err(err_502)?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "connection not found" })),
        ))
    }
}

#[derive(Deserialize)]
struct LogsQuery {
    tail: Option<usize>,
}

async fn handle_logs(
    State(state): State<AgentState>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Result<Json<AgentLogsResponse>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let _permit = state.logs_sem.clone().try_acquire_owned().map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many concurrent log requests" })),
        )
    })?;
    let tail = q.tail.unwrap_or(200).clamp(1, LOG_RING_CAPACITY);
    let guard = state.logs.lock().unwrap_or_else(|e| e.into_inner());
    let skip = guard.len().saturating_sub(tail);
    let lines = guard.iter().skip(skip).cloned().collect();
    Ok(Json(AgentLogsResponse { lines }))
}

async fn handle_apply(
    State(state): State<AgentState>,
    headers: HeaderMap,
    Json(req): Json<AgentApplyRequest>,
) -> Result<Json<AgentApplyResponse>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let _apply_guard = state.apply_lock.lock().await;
    let managed = *state.managed_pid.lock().unwrap_or_else(|e| e.into_inner());
    let resp = apply_local_config_with_client(
        &state.cfg.dubhe_bin,
        &state.cfg.dubhe_config_path,
        &state.cfg.dubhe_api_addr,
        &state.cfg.dubhe_api_token,
        state.cfg.dubhe_pid_file.as_deref(),
        managed,
        &req.deployment_id,
        &req.config,
        Some(&state.admin),
    )
    .await
    .map_err(|err| {
        push_agent_log(
            &state.logs,
            "apply",
            &format!("deployment {} failed: {err}", req.deployment_id),
        );
        err_502(err)
    })?;
    push_agent_log(
        &state.logs,
        "apply",
        &format!(
            "deployment {} -> applied={} mode={} result={} rev={}",
            req.deployment_id, resp.applied, resp.mode, resp.result, resp.active_revision
        ),
    );
    Ok(Json(resp))
}

async fn handle_probe_reality(
    State(state): State<AgentState>,
    headers: HeaderMap,
    Json(req): Json<RealityProbeRequest>,
) -> Result<Json<RealityProbeReport>, (StatusCode, Json<Value>)> {
    check_auth(&headers, &state.cfg.agent_token)?;
    let _permit = state.probe_sem.clone().try_acquire_owned().map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many concurrent reality probes" })),
        )
    })?;
    let report = probe_reality_targets(&req).await;
    push_agent_log(
        &state.logs,
        "probe",
        &format!(
            "reality probe: probed={} eligible={} recommended={} elapsed={}ms",
            report.total_probed,
            report.eligible_count,
            report.recommended.as_deref().unwrap_or("-"),
            report.elapsed_ms
        ),
    );
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_listen_policy_defaults_safe_but_keeps_explicit_tls_and_private_opt_in() {
        let loopback: SocketAddr = "127.0.0.1:9290".parse().unwrap();
        let public: SocketAddr = "0.0.0.0:9290".parse().unwrap();
        let private: SocketAddr = "10.0.0.5:9290".parse().unwrap();
        let tailscale: SocketAddr = "100.64.0.5:9290".parse().unwrap();
        let public_ip: SocketAddr = "203.0.113.5:9290".parse().unwrap();

        assert!(validate_agent_listen_policy(loopback, false, false).is_ok());
        assert!(validate_agent_listen_policy(public, true, false).is_ok());
        assert!(validate_agent_listen_policy(public, false, false).is_err());
        assert!(validate_agent_listen_policy(public, false, true).is_err());
        assert!(validate_agent_listen_policy(public_ip, true, false).is_ok());
        assert!(validate_agent_listen_policy(public_ip, false, true).is_err());
        assert!(validate_agent_listen_policy(private, false, false).is_err());
        assert!(validate_agent_listen_policy(private, false, true).is_ok());
        assert!(validate_agent_listen_policy(tailscale, false, true).is_ok());
        assert!(validate_agent_listen_policy("[::1]:9290".parse().unwrap(), false, false).is_ok());
    }

    #[tokio::test]
    async fn handle_probe_reality_returns_429_when_probe_sem_exhausted() {
        let token = "test-agent-token-0123456789";
        let cfg = AgentConfig {
            listen: "127.0.0.1:9290".parse().unwrap(),
            agent_token: token.to_owned(),
            dubhe_bin: "dubhe".to_owned(),
            dubhe_config_path: PathBuf::from("/tmp/dubhe-agent-test.json"),
            dubhe_api_addr: "127.0.0.1:9090".to_owned(),
            dubhe_api_token: "test-api-token".to_owned(),
            dubhe_pid_file: None,
            manage_process: false,
            tls: None,
        };
        let state = AgentState {
            admin: DubheAdminClient::new(&cfg.dubhe_api_addr, &cfg.dubhe_api_token).unwrap(),
            cfg: Arc::new(cfg),
            hostname: "test-host".to_owned(),
            managed_pid: Arc::new(Mutex::new(None)),
            logs: Arc::new(Mutex::new(VecDeque::new())),
            apply_lock: Arc::new(tokio::sync::Mutex::new(())),
            probe_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_REALITY_PROBES)),
            logs_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LOG_REQUESTS)),
            auth_limiter: SubRateLimiter::new(20, Duration::from_secs(60)),
        };

        // 占满全部探测并发 permit
        let _p1 = state.probe_sem.clone().try_acquire_owned().unwrap();
        let _p2 = state.probe_sem.clone().try_acquire_owned().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let err = handle_probe_reality(State(state), headers, Json(RealityProbeRequest::default()))
            .await
            .expect_err("并发 permit 耗尽时应返回 429");
        assert_eq!(err.0, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            err.1.0["error"],
            json!("too many concurrent reality probes")
        );
    }
}
