//! 远端节点轻量代理 (`dubhe-tui agent`)：
//! 部署在每台远端 `dubhe` VPS 上，经 Bearer 认证安全桥接回环 Admin API 与原子热更新，
//! 可选直接托管启动 `dubhe run` 子进程。

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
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
    DubheAdminClient, apply_local_config_with_client, resolve_dubhe_pid,
};
use crate::models::{
    AgentApplyRequest, AgentApplyResponse, AgentInfo, AgentLogsResponse, RealityProbeReport,
    RealityProbeRequest,
};
use crate::reality_probe::probe_reality_targets;
use crate::server::SubRateLimiter;
use crate::tls::{TlsIdentity, serve_router_maybe_tls_with_shutdown, shutdown_signal};

const LOG_RING_CAPACITY: usize = 1000;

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
    auth_limiter: SubRateLimiter,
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

/// 启动远端节点 Agent HTTP/HTTPS 服务（可选托管 `dubhe run` 子进程并实时采集日志）。
pub async fn run_agent(cfg: AgentConfig) -> Result<()> {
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
    let router = build_agent_router_with_logs(cfg, managed_pid, logs)?;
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
        resolve_dubhe_pid(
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
