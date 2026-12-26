//! `dubhe` 内核回环 Admin API 客户端 + 本机 `dubhe check` / 原子写盘 / `SIGHUP` 热重载执行器。

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::Client;
use serde_json::Value;

use crate::crypto::write_private_atomic;
use crate::models::{
    AgentApplyResponse, DubheConnection, DubheConnectionsResponse, DubheStats, DubheStatus,
    DubheUserStat,
};

/// 面向单个 `dubhe` 进程回环 Admin API 的强类型 HTTP 客户端。
#[derive(Clone)]
pub struct DubheAdminClient {
    http: Client,
    base_url: String,
    token: String,
}

impl DubheAdminClient {
    pub fn new(api_addr: &str, token: &str) -> Result<Self> {
        crate::tls::ensure_crypto_provider();
        let http = Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .context("初始化 HTTP 客户端失败")?;
        Ok(Self::with_client(http, api_addr, token))
    }

    /// 复用已构建好的无代理 `reqwest::Client` 连接池，避免每次本地 RPC 重建连接池。
    pub fn with_client(http: Client, api_addr: &str, token: &str) -> Self {
        let trimmed = api_addr.trim().trim_end_matches('/');
        let base_url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_owned()
        } else {
            format!("http://{trimmed}")
        };
        Self {
            http,
            base_url,
            token: token.to_owned(),
        }
    }

    pub async fn healthz(&self) -> Result<()> {
        let resp = self
            .http
            .get(format!("{}/healthz", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("请求 dubhe /healthz 失败")?;
        if !resp.status().is_success() {
            bail!("dubhe /healthz 返回状态码 {}", resp.status());
        }
        Ok(())
    }

    pub async fn status(&self) -> Result<DubheStatus> {
        let resp = self
            .http
            .get(format!("{}/status", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("请求 dubhe /status 失败")?;
        if !resp.status().is_success() {
            bail!("dubhe /status 返回状态码 {}", resp.status());
        }
        resp.json().await.context("解析 dubhe /status 失败")
    }

    pub async fn stats(&self) -> Result<DubheStats> {
        let resp = self
            .http
            .get(format!("{}/stats", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("请求 dubhe /stats 失败")?;
        if !resp.status().is_success() {
            bail!("dubhe /stats 返回状态码 {}", resp.status());
        }
        resp.json().await.context("解析 dubhe /stats 失败")
    }

    pub async fn user_stats(&self) -> Result<Vec<DubheUserStat>> {
        let resp = self
            .http
            .get(format!("{}/stats/users", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("请求 dubhe /stats/users 失败")?;
        if !resp.status().is_success() {
            bail!("dubhe /stats/users 返回状态码 {}", resp.status());
        }
        resp.json().await.context("解析 dubhe /stats/users 失败")
    }

    pub async fn set_user_limits(
        &self,
        inbound: &str,
        user: &str,
        quota_bytes: Option<u64>,
        expires_at_ms: Option<u64>,
    ) -> Result<usize> {
        let mut params = vec![
            format!("inbound={}", encode_query(inbound)),
            format!("user={}", encode_query(user)),
        ];
        if let Some(q) = quota_bytes {
            params.push(format!("quota_bytes={q}"));
        }
        if let Some(e) = expires_at_ms {
            params.push(format!("expires_at_ms={e}"));
        }
        let url = format!("{}/stats/users/limits?{}", self.base_url, params.join("&"));
        let resp = self
            .http
            .post(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .context("请求 dubhe /stats/users/limits 失败")?;
        if !resp.status().is_success() {
            bail!("dubhe /stats/users/limits 返回状态码 {}", resp.status());
        }
        let body: Value = resp.json().await.unwrap_or_default();
        Ok(body["updated"].as_u64().unwrap_or(0) as usize)
    }

    pub async fn reset_user_stats(
        &self,
        inbound: Option<&str>,
        user: Option<&str>,
    ) -> Result<usize> {
        let mut params = Vec::new();
        if let Some(i) = inbound {
            params.push(format!("inbound={}", encode_query(i)));
        }
        if let Some(u) = user {
            params.push(format!("user={}", encode_query(u)));
        }
        let query = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };
        let resp = self
            .http
            .post(format!("{}/stats/users/reset{query}", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("请求 dubhe /stats/users/reset 失败")?;
        if !resp.status().is_success() {
            bail!("dubhe /stats/users/reset 返回状态码 {}", resp.status());
        }
        let body: Value = resp.json().await.unwrap_or_default();
        Ok(body["reset"].as_u64().unwrap_or(0) as usize)
    }

    pub async fn connections(&self) -> Result<Vec<DubheConnection>> {
        let resp = self
            .http
            .get(format!("{}/connections", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("请求 dubhe /connections 失败")?;
        if !resp.status().is_success() {
            bail!("dubhe /connections 返回状态码 {}", resp.status());
        }
        let body: DubheConnectionsResponse = resp.json().await.context("解析连接列表失败")?;
        Ok(body.connections)
    }

    pub async fn close_connection(&self, id: u64) -> Result<bool> {
        let resp = self
            .http
            .delete(format!("{}/connections/{id}", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("断开单条连接失败")?;
        Ok(resp.status().is_success())
    }

    pub async fn close_all_connections(&self) -> Result<()> {
        let resp = self
            .http
            .delete(format!("{}/connections", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .context("断开全部连接失败")?;
        if !resp.status().is_success() {
            bail!("断开全部连接返回 {}", resp.status());
        }
        Ok(())
    }
}

fn encode_query(val: &str) -> String {
    utf8_percent_encode(val, NON_ALPHANUMERIC).to_string()
}

/// 在本机执行完整部署闭环：
/// 1. 写入临时 0600 文件并用 `dubhe check -c` 预校验；
/// 2. 原子替换目标配置文件；
/// 3. 查找 PID 发送 `SIGHUP`（若提供了运行中的 `dubhe` 进程）；
/// 4. 轮询回环 `GET /status` 最多 8 秒确认 `deployment_id` 生效或回滚。
#[allow(clippy::too_many_arguments)]
pub async fn apply_local_config(
    dubhe_bin: &str,
    config_path: &Path,
    api_addr: &str,
    api_token: &str,
    pid_file: Option<&Path>,
    explicit_pid: Option<u32>,
    deployment_id: &str,
    config: &Value,
) -> Result<AgentApplyResponse> {
    apply_local_config_with_client(
        dubhe_bin,
        config_path,
        api_addr,
        api_token,
        pid_file,
        explicit_pid,
        deployment_id,
        config,
        None,
    )
    .await
}

/// 同 [`apply_local_config`]，但支持复用既有的 [`DubheAdminClient`] 连接池。
#[allow(clippy::too_many_arguments)]
pub async fn apply_local_config_with_client(
    dubhe_bin: &str,
    config_path: &Path,
    api_addr: &str,
    api_token: &str,
    pid_file: Option<&Path>,
    explicit_pid: Option<u32>,
    deployment_id: &str,
    config: &Value,
    admin_client: Option<&DubheAdminClient>,
) -> Result<AgentApplyResponse> {
    let rendered = serde_json::to_string_pretty(config)? + "\n";

    // 1. 写入同目录唯一临时文件并用 `dubhe check` 做严格语法/端口/证书校验。
    let safe_dep: String = deployment_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();
    let check_path = config_path.with_extension(format!(
        "check.{}.{}.tmp.json",
        std::process::id(),
        if safe_dep.is_empty() { "0" } else { &safe_dep }
    ));
    write_private_atomic(&check_path, rendered.as_bytes())?;
    let check_out = tokio::process::Command::new(dubhe_bin)
        .arg("check")
        .arg("-c")
        .arg(&check_path)
        .output()
        .await;
    let _ = tokio::fs::remove_file(&check_path).await;

    let output = check_out.with_context(|| format!("调用 `{dubhe_bin} check` 失败"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!("dubhe check 校验失败: {} {}", stdout.trim(), stderr.trim());
    }

    // 2. 校验通过前备份旧配置，校验通过后原子替换正式配置文件（0600）。
    let previous = tokio::fs::read(config_path).await.ok();
    write_private_atomic(config_path, rendered.as_bytes())?;

    // 3. 定位 dubhe PID 并发送 SIGHUP。
    let pid = explicit_pid.or_else(|| resolve_dubhe_pid(pid_file, config_path));
    let Some(pid) = pid else {
        return Ok(AgentApplyResponse {
            applied: true,
            mode: "write_only".into(),
            result: "written".into(),
            active_deployment_id: None,
            active_revision: 0,
            message: format!(
                "配置已校验并写入 {}（未检测到运行中的 dubhe PID，未发 SIGHUP）",
                config_path.display()
            ),
        });
    };

    if let Err(err) = send_sighup(pid) {
        let rollback_note = restore_previous_config(config_path, previous.as_deref());
        return Err(err.context(format!("发送 SIGHUP 失败{rollback_note}")));
    }

    // 4. 轮询回环 `/status` 等待 `deployment_id` 落地确认（优先复用既有连接池）。
    let owned_client;
    let client = match admin_client {
        Some(existing) => existing,
        None => {
            owned_client = DubheAdminClient::new(api_addr, api_token)?;
            &owned_client
        }
    };
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut last_status: Option<DubheStatus> = None;

    while Instant::now() < deadline {
        if let Ok(status) = client.status().await {
            if status.active_deployment_id.as_deref() == Some(deployment_id) {
                let (mode, res) = status
                    .last_apply
                    .as_ref()
                    .map(|r| (r.mode.clone(), r.result.clone()))
                    .unwrap_or_else(|| ("hot".into(), "applied".into()));
                return Ok(AgentApplyResponse {
                    applied: true,
                    mode,
                    result: res,
                    active_deployment_id: status.active_deployment_id,
                    active_revision: status.active_revision,
                    message: "配置已热更新并确认生效".into(),
                });
            }
            if let Some(ref rec) = status.last_apply
                && rec.requested_deployment_id.as_deref() == Some(deployment_id)
                && matches!(rec.result.as_str(), "rejected" | "rolled_back")
            {
                let rollback_note = restore_previous_config(config_path, previous.as_deref());
                return Ok(AgentApplyResponse {
                    applied: false,
                    mode: rec.mode.clone(),
                    result: rec.result.clone(),
                    active_deployment_id: status.active_deployment_id,
                    active_revision: status.active_revision,
                    message: format!(
                        "内核未采用新配置: {} ({:?}){rollback_note}",
                        rec.result, rec.error_code
                    ),
                });
            }
            last_status = Some(status);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let rollback_note = restore_previous_config(config_path, previous.as_deref());
    Ok(AgentApplyResponse {
        applied: false,
        mode: "timeout".into(),
        result: "timeout".into(),
        active_deployment_id: last_status
            .as_ref()
            .and_then(|s| s.active_deployment_id.clone()),
        active_revision: last_status.map(|s| s.active_revision).unwrap_or(0),
        message: format!(
            "已发送 SIGHUP，但 8s 内未在 /status 观察到目标 deployment_id{rollback_note}"
        ),
    })
}

fn restore_previous_config(config_path: &Path, previous: Option<&[u8]>) -> String {
    let Some(prev) = previous else {
        return String::new();
    };
    match write_private_atomic(config_path, prev) {
        Ok(()) => "（已自动回滚磁盘配置）".to_owned(),
        Err(err) => format!("（警告：磁盘旧配置回滚失败: {err}）"),
    }
}

/// 发现本机运行中的 `dubhe` PID（优先读取 pid_file，其次用 `pgrep -f` 匹配配置路径）。
pub fn resolve_dubhe_pid(pid_file: Option<&Path>, config_path: &Path) -> Option<u32> {
    if let Some(path) = pid_file
        && let Ok(text) = std::fs::read_to_string(path)
        && let Ok(pid) = text.trim().parse::<u32>()
        && is_pid_alive(pid)
    {
        return Some(pid);
    }

    #[cfg(unix)]
    {
        let cfg_str = config_path.to_string_lossy();
        // 使用 `ps -eo pid=,args=` 精确校验可执行文件名为 `dubhe` 且参数包含配置路径，
        // 避免 `pgrep -f` 正则误匹配编辑器或 `dubhe-tui agent` 等非内核进程。
        if let Ok(out) = Command::new("ps").args(["-eo", "pid=,args="]).output()
            && out.status.success()
        {
            let me = std::process::id();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let trimmed = line.trim();
                let Some((pid_str, args)) = trimmed.split_once(char::is_whitespace) else {
                    continue;
                };
                let Ok(pid) = pid_str.parse::<u32>() else {
                    continue;
                };
                if pid == me || !is_pid_alive(pid) {
                    continue;
                }
                let mut parts = args.split_whitespace();
                let Some(exe) = parts.next() else {
                    continue;
                };
                let exe_name = Path::new(exe)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if exe_name == "dubhe" && parts.any(|a| a == cfg_str.as_ref()) {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    // SAFETY: `kill(pid, 0)` 不发送信号，仅探测目标进程是否存在且可访问。
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

#[cfg(not(unix))]
pub fn is_pid_alive(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
pub fn send_sighup(pid: u32) -> Result<()> {
    // SAFETY: 目标 PID 由本地管理员配置或受管子进程提供，仅发标准 SIGHUP。
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) };
    if rc != 0 {
        bail!(
            "向 PID {pid} 发送 SIGHUP 失败: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn send_sighup(_pid: u32) -> Result<()> {
    bail!("当前非 Unix 平台不支持 SIGHUP 热重载")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[tokio::test]
    async fn apply_local_config_restores_previous_file_on_kernel_reject() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.json");
        let original = r#"{"old":true}"#;
        std::fs::write(&config_path, original).unwrap();

        let mock_dubhe = dir.path().join("mock-dubhe");
        std::fs::write(&mock_dubhe, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&mock_dubhe, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 启动忽略 SIGHUP 的轻量占位进程，避免向测试进程自身发信号
        let dummy = ChildGuard(
            Command::new("sh")
                .args(["-c", "trap '' HUP; sleep 10"])
                .spawn()
                .unwrap(),
        );
        let dummy_pid = dummy.0.id();

        let dep_id = "dep-reject-test";
        let app = Router::new().route(
            "/status",
            get(move || async move {
                Json(json!({
                    "api_version": 1,
                    "instance_id": "mock-dubhe",
                    "active_revision": 3,
                    "active_deployment_id": "dep-old",
                    "last_apply": {
                        "attempt": 4,
                        "requested_deployment_id": dep_id,
                        "mode": "hot",
                        "result": "rejected",
                        "error_code": "invalid_config"
                    }
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let new_cfg = json!({ "new": true });
        let resp = apply_local_config_with_client(
            mock_dubhe.to_str().unwrap(),
            &config_path,
            &addr.to_string(),
            "test-token-0123456789",
            None,
            Some(dummy_pid),
            dep_id,
            &new_cfg,
            None,
        )
        .await
        .unwrap();

        srv.abort();
        drop(dummy);

        assert!(!resp.applied);
        assert_eq!(resp.result, "rejected");
        assert!(
            resp.message.contains("已自动回滚磁盘配置"),
            "消息应包含回滚确认，实际: {}",
            resp.message
        );
        let disk_after = std::fs::read_to_string(&config_path).unwrap();
        assert_eq!(disk_after, original);
    }
}
