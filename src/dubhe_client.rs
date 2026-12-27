//! `dubhe` 内核回环 Admin API 客户端 + 本机 `dubhe check` / 原子写盘 / `SIGHUP` 热重载执行器。

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use tokio::time::Instant;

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
        let body: Value = resp
            .json()
            .await
            .context("解析 dubhe /stats/users/limits 响应 JSON 失败")?;
        let updated = body
            .get("updated")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("dubhe /stats/users/limits 响应缺少数值字段 updated"))?;
        Ok(updated as usize)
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
        let body: Value = resp
            .json()
            .await
            .context("解析 dubhe /stats/users/reset 响应 JSON 失败")?;
        let reset = body
            .get("reset")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("dubhe /stats/users/reset 响应缺少数值字段 reset"))?;
        Ok(reset as usize)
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

struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn encode_query(val: &str) -> String {
    utf8_percent_encode(val, NON_ALPHANUMERIC).to_string()
}

/// 在本机执行完整部署闭环：
/// 1. 写入临时 0600 文件并用 `dubhe check -c` 预校验；
/// 2. 原子替换目标配置文件；
/// 3. 校验 PID 确为配置的 `dubhe` 进程且使用目标配置后发送 `SIGHUP`；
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
    let _check_guard = TempFileGuard(check_path.clone());
    write_private_atomic(&check_path, rendered.as_bytes())?;
    let check_out = tokio::process::Command::new(dubhe_bin)
        .arg("check")
        .arg("-c")
        .arg(&check_path)
        .output()
        .await;
    drop(_check_guard);

    let output = check_out.with_context(|| format!("调用 `{dubhe_bin} check` 失败"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!("dubhe check 校验失败: {} {}", stdout.trim(), stderr.trim());
    }

    // 2. 校验通过前备份旧配置，校验通过后原子替换正式配置文件（0600）。
    let previous = tokio::fs::read(config_path).await.ok();
    write_private_atomic(config_path, rendered.as_bytes())?;

    // 3. 定位并校验 dubhe PID 后发送 SIGHUP。显式 PID 与自动发现都必须是
    //    配置的可执行文件，且命令行包含 `run` 与目标 `-c/--config <config_path>`。
    let mut pid_reject_note = None;
    let pid = if let Some(pid) = explicit_pid {
        if is_expected_dubhe_process(pid, dubhe_bin, config_path) {
            Some(pid)
        } else {
            pid_reject_note = Some(format!(
                "显式 PID {pid} 未通过 Dubhe 进程校验（可执行文件或配置路径不匹配）"
            ));
            resolve_dubhe_pid_for_bin(dubhe_bin, pid_file, config_path)
        }
    } else {
        resolve_dubhe_pid_for_bin(dubhe_bin, pid_file, config_path)
    };
    let Some(pid) = pid else {
        let detail = pid_reject_note
            .map(|note| format!("；{note}"))
            .unwrap_or_default();
        return Ok(AgentApplyResponse {
            applied: false,
            mode: "write_only".into(),
            result: "unconfirmed".into(),
            active_deployment_id: None,
            active_revision: 0,
            message: format!(
                "配置已校验并写入 {}（未检测到可确认的运行中 Dubhe 进程，未发 SIGHUP；运行态未确认）{detail}",
                config_path.display()
            ),
        });
    };

    // 发送信号前再次校验，缩小 PID 复用竞态窗口。
    if !is_expected_dubhe_process(pid, dubhe_bin, config_path) {
        return Ok(AgentApplyResponse {
            applied: false,
            mode: "write_only".into(),
            result: "unconfirmed".into(),
            active_deployment_id: None,
            active_revision: 0,
            message: format!(
                "配置已校验并写入 {}，但 PID {pid} 在发送 SIGHUP 前未通过 Dubhe 进程校验（可执行文件或配置路径不匹配），未发信号；运行态未确认",
                config_path.display()
            ),
        });
    }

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
            if let Some(resp) = applied_response_if_matched(&status, deployment_id) {
                return Ok(resp);
            }
            if let Some(resp) = rejected_response_if_matched(
                &status,
                deployment_id,
                config_path,
                previous.as_deref(),
            ) {
                return Ok(resp);
            }
            last_status = Some(status);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // 轮询窗口结束、进入受控回滚分支前再复查一次 /status，防止刚落地或已拒绝的新配置被误回滚或误发 SIGHUP。
    if let Ok(status) = client.status().await {
        if let Some(resp) = applied_response_if_matched(&status, deployment_id) {
            return Ok(resp);
        }
        if let Some(resp) =
            rejected_response_if_matched(&status, deployment_id, config_path, previous.as_deref())
        {
            return Ok(resp);
        }
        last_status = Some(status);
    }

    // 5. 超时：运行态未知。不能只恢复磁盘文件而假设内核仍在跑旧配置：
    //    - 从未拿到 /status 或没有旧配置可回滚时，保留本次新配置在磁盘并明确返回 unknown；
    //    - /status 可达且存在旧配置时，执行受控回滚（恢复旧文件 + 再次 SIGHUP），
    //      只有轮询确认旧 deployment_id 已生效才报告 rolled_back，否则返回 unknown。
    let (active_dep, active_rev) = last_status
        .as_ref()
        .map(|s| (s.active_deployment_id.clone(), s.active_revision))
        .unwrap_or((None, 0));
    let Some(previous_bytes) = previous.as_deref() else {
        return Ok(unknown_timeout_response(
            active_dep,
            active_rev,
            "已发送 SIGHUP，但 8s 内未在 /status 观察到目标 deployment_id；磁盘无旧配置可回滚，保留本次新配置，运行态未确认（unknown）"
                .into(),
        ));
    };
    if last_status.is_none() {
        return Ok(unknown_timeout_response(
            active_dep,
            active_rev,
            "已发送 SIGHUP，但 8s 内未在 /status 观察到目标 deployment_id 且 /status 不可达；磁盘保留本次新配置，未执行磁盘回滚，运行态未确认（unknown）"
                .into(),
        ));
    }
    if !is_expected_dubhe_process(pid, dubhe_bin, config_path) {
        return Ok(unknown_timeout_response(
            active_dep,
            active_rev,
            format!(
                "已发送 SIGHUP，但 8s 内未确认生效；PID {pid} 已不匹配目标 Dubhe 进程，磁盘保留本次新配置，未执行回滚，运行态未确认（unknown）"
            ),
        ));
    }
    if let Err(err) = write_private_atomic(config_path, previous_bytes) {
        return Ok(unknown_timeout_response(
            active_dep,
            active_rev,
            format!(
                "已发送 SIGHUP，但 8s 内未确认生效；恢复磁盘旧配置失败: {err}，运行态未确认（unknown）"
            ),
        ));
    }
    if let Err(err) = send_sighup(pid) {
        let restore_note = match write_private_atomic(config_path, rendered.as_bytes()) {
            Ok(()) => "已把本次新配置重新写回磁盘".to_owned(),
            Err(restore_err) => format!("重新写回本次新配置也失败: {restore_err}"),
        };
        return Ok(unknown_timeout_response(
            active_dep,
            active_rev,
            format!(
                "已发送 SIGHUP，但 8s 内未确认生效；恢复旧配置后发送回滚 SIGHUP 失败: {err}，{restore_note}；运行态未确认（unknown）"
            ),
        ));
    }

    let Some(previous_dep_id) = deployment_id_from_config(previous_bytes) else {
        return Ok(unknown_timeout_response(
            active_dep,
            active_rev,
            "已发送 SIGHUP，但 8s 内未确认生效；已恢复磁盘旧配置并发送回滚 SIGHUP，但旧配置缺少 deployment_id，无法确认运行态（unknown）"
                .into(),
        ));
    };

    let rollback_deadline = Instant::now() + Duration::from_secs(3);
    let mut rollback_status: Option<DubheStatus> = None;
    while Instant::now() < rollback_deadline {
        if let Ok(status) = client.status().await {
            let settled = status
                .last_apply
                .as_ref()
                .is_none_or(|rec| rec.result != "pending");
            if settled && status.active_deployment_id.as_deref() == Some(previous_dep_id.as_str()) {
                return Ok(AgentApplyResponse {
                    applied: false,
                    mode: "timeout".into(),
                    result: "rolled_back".into(),
                    active_deployment_id: status.active_deployment_id,
                    active_revision: status.active_revision,
                    message: format!(
                        "已发送 SIGHUP，但 8s 内未确认新配置生效；已恢复磁盘旧配置并确认内核回滚至旧 deployment_id {previous_dep_id}（受控回滚已确认）"
                    ),
                });
            }
            rollback_status = Some(status);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let (dep, rev) = rollback_status
        .or(last_status)
        .map(|s| (s.active_deployment_id, s.active_revision))
        .unwrap_or((None, 0));
    Ok(unknown_timeout_response(
        dep,
        rev,
        "已发送 SIGHUP，但 8s 内未确认新配置生效；已恢复磁盘旧配置并发送回滚 SIGHUP，但未能在确认窗口内确认内核运行态（unknown），请人工核查"
            .into(),
    ))
}

fn applied_response_if_matched(
    status: &DubheStatus,
    deployment_id: &str,
) -> Option<AgentApplyResponse> {
    if status.active_deployment_id.as_deref() != Some(deployment_id) {
        return None;
    }
    let (mode, res) = status
        .last_apply
        .as_ref()
        .map(|r| (r.mode.clone(), r.result.clone()))
        .unwrap_or_else(|| ("hot".into(), "applied".into()));
    Some(AgentApplyResponse {
        applied: true,
        mode,
        result: res,
        active_deployment_id: status.active_deployment_id.clone(),
        active_revision: status.active_revision,
        message: "配置已热更新并确认生效".into(),
    })
}

fn rejected_response_if_matched(
    status: &DubheStatus,
    deployment_id: &str,
    config_path: &Path,
    previous: Option<&[u8]>,
) -> Option<AgentApplyResponse> {
    let rec = status.last_apply.as_ref()?;
    if rec.requested_deployment_id.as_deref() != Some(deployment_id)
        || !matches!(rec.result.as_str(), "rejected" | "rolled_back")
    {
        return None;
    }
    let rollback_note = restore_previous_config(config_path, previous);
    Some(AgentApplyResponse {
        applied: false,
        mode: rec.mode.clone(),
        result: rec.result.clone(),
        active_deployment_id: status.active_deployment_id.clone(),
        active_revision: status.active_revision,
        message: format!(
            "内核未采用新配置: {} ({:?}){rollback_note}",
            rec.result, rec.error_code
        ),
    })
}

fn unknown_timeout_response(
    active_deployment_id: Option<String>,
    active_revision: u64,
    message: String,
) -> AgentApplyResponse {
    AgentApplyResponse {
        applied: false,
        mode: "timeout".into(),
        result: "unknown".into(),
        active_deployment_id,
        active_revision,
        message,
    }
}

fn deployment_id_from_config(bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(bytes)
        .ok()?
        .get("deployment_id")?
        .as_str()
        .map(str::to_owned)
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

/// 发现本机运行中的 `dubhe` PID（优先读取 pid_file，其次用 `ps` 匹配配置路径）。
/// 兼容旧调用方：默认可执行文件名为 `dubhe`；节点/Agent 路径应使用
/// [`resolve_dubhe_pid_for_bin`] 校验配置的实际可执行文件。
pub fn resolve_dubhe_pid(pid_file: Option<&Path>, config_path: &Path) -> Option<u32> {
    resolve_dubhe_pid_for_bin("dubhe", pid_file, config_path)
}

/// 发现本机运行中的指定 `dubhe_bin` 进程：必须同时匹配可执行文件与目标 `config_path`。
pub fn resolve_dubhe_pid_for_bin(
    dubhe_bin: &str,
    pid_file: Option<&Path>,
    config_path: &Path,
) -> Option<u32> {
    if let Some(path) = pid_file
        && let Ok(text) = std::fs::read_to_string(path)
        && let Ok(pid) = text.trim().parse::<u32>()
        && is_expected_dubhe_process(pid, dubhe_bin, config_path)
    {
        return Some(pid);
    }

    #[cfg(unix)]
    {
        // 使用 `ps -eo pid=,args=` 列出候选 PID，再通过进程可执行文件/命令行精确校验，
        // 避免 `pgrep -f` 正则误匹配编辑器或 `dubhe-tui agent` 等非内核进程。
        if let Ok(out) = Command::new("ps")
            .args(["-ww", "-eo", "pid=,args="])
            .output()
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
                let args_vec: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
                if !args_mention_run_and_config(&args_vec, config_path) {
                    continue;
                }
                if is_expected_dubhe_process(pid, dubhe_bin, config_path) {
                    return Some(pid);
                }
            }
        }
    }
    None
}

struct ProcessInvocation {
    exe: String,
    args: Vec<String>,
}

#[cfg(target_os = "linux")]
fn process_invocation(pid: u32) -> Option<ProcessInvocation> {
    let exe_raw = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()?
        .to_string_lossy()
        .into_owned();
    let exe = exe_raw
        .strip_suffix(" (deleted)")
        .unwrap_or(&exe_raw)
        .to_owned();
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut args: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    if args.is_empty() {
        args.push(exe.clone());
    }
    Some(ProcessInvocation { exe, args })
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_invocation(pid: u32) -> Option<ProcessInvocation> {
    let pid_str = pid.to_string();
    let comm = Command::new("ps")
        .args(["-ww", "-p", &pid_str, "-o", "comm="])
        .output()
        .ok()?;
    if !comm.status.success() {
        return None;
    }
    let exe = String::from_utf8_lossy(&comm.stdout).trim().to_owned();
    if exe.is_empty() {
        return None;
    }
    let args_out = Command::new("ps")
        .args(["-ww", "-p", &pid_str, "-o", "args="])
        .output()
        .ok()?;
    if !args_out.status.success() {
        return None;
    }
    let args = String::from_utf8_lossy(&args_out.stdout)
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    Some(ProcessInvocation { exe, args })
}

#[cfg(not(unix))]
fn process_invocation(_pid: u32) -> Option<ProcessInvocation> {
    None
}

fn args_mention_run_and_config(args: &[String], config_path: &Path) -> bool {
    args.iter().any(|arg| arg == "run")
        && extract_config_arg(args).is_some_and(|arg| path_arg_matches(arg, config_path))
}

fn extract_config_arg(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-c" || arg == "--config" {
            return args.get(i + 1).map(String::as_str);
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            return Some(value);
        }
        if let Some(value) = arg.strip_prefix("-c=") {
            return Some(value);
        }
        if arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--") {
            return Some(&arg[2..]);
        }
        i += 1;
    }
    None
}

fn path_arg_matches(arg: &str, target: &Path) -> bool {
    let arg_path = Path::new(arg);
    if arg_path == target {
        return true;
    }
    if let (Ok(a), Ok(b)) = (
        std::fs::canonicalize(arg_path),
        std::fs::canonicalize(target),
    ) {
        return a == b;
    }
    false
}

fn invocation_matches_executable(inv: &ProcessInvocation, dubhe_bin: &str) -> bool {
    let mut candidates: Vec<&str> = vec![inv.exe.as_str()];
    if let Some(argv0) = inv.args.first() {
        candidates.push(argv0.as_str());
    }
    // 兼容测试/包装脚本：解释器进程的第二个参数可能是配置的脚本路径。
    let is_shell = |path: &str| {
        let name = Path::new(path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        matches!(name, "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash")
    };
    if (is_shell(&inv.exe) || inv.args.first().is_some_and(|arg| is_shell(arg)))
        && let Some(script) = inv.args.get(1)
        && !script.starts_with('-')
    {
        candidates.push(script.as_str());
    }
    candidates
        .into_iter()
        .any(|candidate| path_matches_executable(candidate, dubhe_bin))
}

fn path_matches_executable(candidate: &str, configured: &str) -> bool {
    if candidate.is_empty() || configured.is_empty() {
        return false;
    }
    let candidate_path = Path::new(candidate);
    let configured_path = Path::new(configured);
    if candidate_path == configured_path {
        return true;
    }
    if let (Ok(cand), Ok(cfg)) = (
        std::fs::canonicalize(candidate_path),
        std::fs::canonicalize(configured_path),
    ) && cand == cfg
    {
        return true;
    }
    // 配置为 PATH 中的命令名（如默认 `dubhe`）时按可执行文件 basename 匹配。
    let configured_is_bare = !configured.contains('/') && !configured.contains('\\');
    configured_is_bare && candidate_path.file_name().and_then(|s| s.to_str()) == Some(configured)
}

/// 校验 PID 对应的进程确实是配置的 Dubhe 可执行文件，并以目标 `config_path` 运行 `run`。
pub fn is_expected_dubhe_process(pid: u32, dubhe_bin: &str, config_path: &Path) -> bool {
    if !is_pid_alive(pid) {
        return false;
    }
    let Some(inv) = process_invocation(pid) else {
        return false;
    };
    if !invocation_matches_executable(&inv, dubhe_bin) {
        return false;
    }
    args_mention_run_and_config(&inv.args, config_path)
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
    // SAFETY: 目标 PID 已由调用方按可执行文件与配置路径校验，仅发标准 SIGHUP。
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
        std::fs::write(
            &mock_dubhe,
            "#!/bin/sh\nif [ \"$1\" = check ]; then exit 0; fi\ntrap '' HUP\nsleep 10\n",
        )
        .unwrap();
        std::fs::set_permissions(&mock_dubhe, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 以 `run -c <config_path>` 启动忽略 SIGHUP 的占位进程，满足 PID 校验。
        let dummy = ChildGuard(
            Command::new(&mock_dubhe)
                .args(["run", "-c"])
                .arg(&config_path)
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

    #[tokio::test]
    async fn apply_local_config_reports_not_running_when_pid_invalid_or_missing() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("config.json");
        std::fs::write(&config_path, r#"{"old":true}"#).unwrap();
        let mock_dubhe = dir.path().join("mock-dubhe");
        std::fs::write(&mock_dubhe, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&mock_dubhe, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 当前进程不是目标 dubhe 进程，显式 PID 必须被拒绝且不得发送 SIGHUP。
        let resp = apply_local_config_with_client(
            mock_dubhe.to_str().unwrap(),
            &config_path,
            "127.0.0.1:1",
            "test-token-0123456789",
            None,
            Some(std::process::id()),
            "dep-not-running-test",
            &json!({ "new": true }),
            None,
        )
        .await
        .unwrap();

        assert!(!resp.applied);
        assert_eq!(resp.mode, "write_only");
        assert_eq!(resp.result, "unconfirmed");
        assert!(
            std::fs::read_to_string(&config_path)
                .unwrap()
                .contains("\"new\"")
        );
    }
}
