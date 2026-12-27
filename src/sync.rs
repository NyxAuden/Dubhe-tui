//! 多节点后台同步、单节点互斥锁对账、历史版本回滚与批量用户管控引擎：
//! - 每节点独立异步互斥锁，彻底避免定时巡检、用户变更触发与手动部署/回滚的并发竞态；
//! - 定时拉取在线节点的 `/healthz`、`/status`、`/stats`、`/stats/users`，写入按倍率计费的 SQLite 总账；
//! - 每次配置下发自动记录完整快照至 `node_deployments`，支持一键回滚到任意历史修订；
//! - 执行月度账期自动重置、内存级软限额同步与批量用户运维操作。

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, bail};
use jiff::Timestamp;
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::compiler::compile_node_config;
use crate::crypto::generate_deployment_id;
use crate::db::Store;
use crate::models::{
    AgentApplyResponse, BatchActionResult, BatchUserAction, BatchUsersRequest, ClusterConnection,
    DubheUserStat, Node, RenewUserRequest, UpdateUserRequest,
};
use crate::node_ops::NodeClient;

type LimitCacheKey = (i64, String, String);

const MAX_CONCURRENT_NODE_SYNCS: usize = 8;
const NODE_SYNC_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone)]
pub struct SyncEngine {
    pub store: Store,
    pub client: NodeClient,
    pub wake: Arc<Notify>,
    node_locks: Arc<Mutex<HashMap<i64, Arc<AsyncMutex<()>>>>>,
    sync_sem: Arc<tokio::sync::Semaphore>,
    pushed_limits: Arc<Mutex<HashMap<LimitCacheKey, (u64, u64)>>>,
    warned_empty_inbounds: Arc<Mutex<HashSet<i64>>>,
}

impl SyncEngine {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            client: NodeClient::new(),
            wake: Arc::new(Notify::new()),
            node_locks: Arc::new(Mutex::new(HashMap::new())),
            sync_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_NODE_SYNCS)),
            pushed_limits: Arc::new(Mutex::new(HashMap::new())),
            warned_empty_inbounds: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn invalidate_node_limits(&self, node_id: i64) {
        self.pushed_limits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(nid, _, _), _| *nid != node_id);
    }

    fn node_lock(&self, node_id: i64) -> Arc<AsyncMutex<()>> {
        let mut map = self.node_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(node_id)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    /// 触发后台立即执行一轮同步（例如用户在 TUI 中新增/续期/禁用了账号）。
    pub fn trigger_sync(&self) {
        self.wake.notify_one();
    }

    /// 启动 7x24h 后台定时对账与管控循环。
    pub fn spawn_background(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if let Err(err) = self.sync_all_nodes(false).await {
                    tracing::warn!(%err, "多节点巡检周期异常");
                }
                let interval = self
                    .store
                    .get_settings()
                    .map(|s| s.sync_interval_secs)
                    .unwrap_or(10)
                    .clamp(2, 3600);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
                    _ = self.wake.notified() => {}
                }
            }
        })
    }

    /// 对全部启用节点执行一次完整对账、月度重置和自动配置同步。
    pub async fn sync_all_nodes(&self, force_apply: bool) -> Result<()> {
        let now = Timestamp::now();
        let _ = self.store.run_billing_resets(now)?;
        let _ = self.store.run_ech_auto_rotations(now.as_millisecond())?;

        let nodes = self.store.list_nodes()?;
        let live_ids: HashSet<i64> = nodes.iter().map(|n| n.id).collect();
        self.node_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|id, _| live_ids.contains(id));
        self.pushed_limits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _, _), _| live_ids.contains(id));
        self.warned_empty_inbounds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|id| live_ids.contains(id));
        let mut handles = Vec::new();
        for node in nodes {
            if !node.enabled {
                continue;
            }
            let engine = self.clone();
            let node_id = node.id;
            let node_name = node.name.clone();
            handles.push((
                node_id,
                node_name,
                tokio::spawn(async move {
                    run_bounded_node_sync(engine.sync_sem.clone(), NODE_SYNC_TIMEOUT, || {
                        engine.sync_single_node(node_id, force_apply)
                    })
                    .await
                }),
            ));
        }
        let mut failures = Vec::new();
        for (node_id, node_name, handle) in handles {
            match handle.await {
                Ok(Ok(Some(resp))) if !resp.applied || is_unconfirmed_apply(&resp) => {
                    let err = format!(
                        "配置未确认生效 (mode={}, result={}): {}",
                        resp.mode, resp.result, resp.message
                    );
                    tracing::warn!(node_id, node = %node_name, %err, "节点配置应用未成功");
                    failures.push(format!("{node_name} (#{node_id}): {err}"));
                }
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::warn!(node_id, node = %node_name, %err, "节点同步失败");
                    failures.push(format!("{node_name} (#{node_id}): {err}"));
                }
                Err(join_err) => {
                    tracing::error!(node_id, node = %node_name, %join_err, "节点同步任务异常终止");
                    failures.push(format!(
                        "{node_name} (#{node_id}): task join error: {join_err}"
                    ));
                }
            }
        }
        if !failures.is_empty() {
            anyhow::bail!("{} 个节点同步失败: {}", failures.len(), failures.join("; "));
        }
        Ok(())
    }

    /// 针对单个节点执行健康检查 -> 流量记账 -> 按需原子热更新 -> 软限额同步（单节点串行互斥）。
    pub async fn sync_single_node(
        &self,
        node_id: i64,
        force_apply: bool,
    ) -> Result<Option<AgentApplyResponse>> {
        let lock = self.node_lock(node_id);
        let _guard = lock.lock().await;

        let Some(node) = self.store.get_node(node_id)? else {
            return Ok(None);
        };

        // 1. 探测节点健康与运行态统计。
        if let Err(err) = self.client.healthz(&node).await {
            self.invalidate_node_limits(node.id);
            let msg = err.to_string();
            let _ = self.store.update_node_runtime(
                node.id,
                false,
                Some(&msg),
                None,
                None,
                None,
                Some(0),
                None,
                None,
            );
            // 若要求强制写入配置，即使 dubhe 尚未启动也允许落盘初始配置；
            // 但若因无启用入站被跳过（未实际下发），仍须向上报告 healthz 失败。
            if force_apply && let Some(resp) = self.compile_and_apply(&node, true).await? {
                return Ok(Some(resp));
            }
            return Err(err);
        }

        let status = self.client.status(&node).await.ok();
        let stats = self.client.stats(&node).await.ok();
        let user_stats_res = self.client.user_stats(&node).await;

        let active_dep = status
            .as_ref()
            .and_then(|s| s.active_deployment_id.as_deref());
        let active_rev = status.as_ref().map(|s| s.active_revision as i64);
        let last_apply = status
            .as_ref()
            .and_then(|s| s.last_apply.as_ref().map(|r| r.result.as_str()));

        let user_stats = match user_stats_res {
            Ok(user_stats) => {
                // 2. 重启安全增量记账（按节点倍率计费，记账后用户可能恰好触发超额！）。
                let _ = self.store.ingest_user_stats(node.id, &user_stats)?;

                self.store.update_node_runtime(
                    node.id,
                    true,
                    None,
                    active_dep,
                    active_rev,
                    last_apply,
                    stats.as_ref().map(|s| s.connections as i64),
                    stats.as_ref().map(|s| s.uplink as i64),
                    stats.as_ref().map(|s| s.downlink as i64),
                )?;
                user_stats
            }
            Err(stats_err) => {
                tracing::warn!(
                    node_id = node.id,
                    node = %node.name,
                    %stats_err,
                    "user_stats 拉取失败，跳过流量记账与软限额推送以防误封活跃用户"
                );
                let err_msg = format!("user_stats 拉取失败: {stats_err}");
                self.store.update_node_runtime(
                    node.id,
                    true,
                    Some(&err_msg),
                    active_dep,
                    active_rev,
                    last_apply,
                    stats.as_ref().map(|s| s.connections as i64),
                    stats.as_ref().map(|s| s.uplink as i64),
                    stats.as_ref().map(|s| s.downlink as i64),
                )?;
                if force_apply {
                    let refreshed_node = self.store.get_node(node.id)?.unwrap_or(node);
                    self.compile_and_apply(&refreshed_node, true).await?;
                }
                return Err(stats_err);
            }
        };

        // 3. 重新读取记账后的最新节点与用户，决定是否需要下发新配置。
        let refreshed_node = self.store.get_node(node.id)?.unwrap_or(node);
        let apply_res = self.compile_and_apply(&refreshed_node, force_apply).await?;

        // 4. 对所有当前活跃用户同步内核内存级软限额（余量配额 + 到期时间），实现同步间隔内秒级拦截。
        self.push_soft_limits(&refreshed_node, &user_stats).await;

        Ok(apply_res)
    }

    async fn compile_and_apply(
        &self,
        node: &Node,
        force_apply: bool,
    ) -> Result<Option<AgentApplyResponse>> {
        let inbounds = self.store.list_inbounds(Some(node.id))?;
        if inbounds.iter().all(|i| !i.enabled) {
            if (!inbounds.is_empty() || node.last_business_hash.is_some())
                && self
                    .warned_empty_inbounds
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(node.id)
            {
                let _ = self.store.record_event(
                    "warn",
                    "sync",
                    &format!(
                        "节点 {} 当前无已启用的入站，已跳过配置下发（运行中内核将继续沿用旧配置）",
                        node.name
                    ),
                );
            }
            return Ok(None);
        }
        self.warned_empty_inbounds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&node.id);
        let all_users = self.store.list_users()?;
        let now_ms = Timestamp::now().as_millisecond();
        let compiled = compile_node_config(node, &inbounds, &all_users, now_ms)?;

        if !force_apply
            && node.last_business_hash.as_deref() == Some(compiled.business_hash.as_str())
        {
            return Ok(None);
        }

        let resp = self
            .client
            .apply_config(node, &compiled.deployment_id, &compiled.config)
            .await?;

        let config_json =
            serde_json::to_string_pretty(&compiled.config).unwrap_or_else(|_| "{}".to_owned());
        let _ = self.store.record_node_deployment(
            node.id,
            &compiled.deployment_id,
            &compiled.business_hash,
            &resp.mode,
            &resp.result,
            compiled.active_usernames.len(),
            &config_json,
            &resp.message,
        );

        let unconfirmed = is_unconfirmed_apply(&resp);

        if resp.applied && !unconfirmed {
            self.invalidate_node_limits(node.id);
            self.store.set_node_applied_hash(
                node.id,
                &compiled.business_hash,
                &compiled.deployment_id,
                &resp.result,
            )?;
            let _ = self.store.record_event(
                "info",
                "deploy",
                &format!(
                    "节点 {} 下发成功 (dep={}, mode={}, result={}, active_users={})",
                    node.name,
                    compiled.deployment_id,
                    resp.mode,
                    resp.result,
                    compiled.active_usernames.len()
                ),
            );
        } else {
            // write_only/unknown 表示运行态未确认：保留已知活跃部署信息，
            // 不把未生效误标为成功；清空 hash 以确保下一轮必定重试下发。
            let active_dep = if unconfirmed {
                None
            } else {
                resp.active_deployment_id.as_deref()
            };
            let active_rev = if unconfirmed {
                None
            } else {
                Some(resp.active_revision as i64)
            };
            let _ = self.store.update_node_runtime(
                node.id,
                node.online,
                Some(&resp.message),
                active_dep,
                active_rev,
                Some(&resp.result),
                None,
                None,
                None,
            );
            if unconfirmed {
                self.store.clear_node_business_hash(node.id)?;
            }
            let (level, action) = if resp.mode == "write_only" {
                ("warn", "配置已写入但运行态未确认")
            } else if unconfirmed {
                ("warn", "配置下发结果未确认")
            } else {
                ("error", "下发失败")
            };
            let _ = self.store.record_event(
                level,
                "deploy",
                &format!("节点 {} {action}: {}", node.name, resp.message),
            );
        }

        Ok(Some(resp))
    }

    /// 将指定节点回滚到某次历史部署快照（重新签发 `rb-...` deployment_id 触发 `dubhe` 原子热更新）。
    pub async fn rollback_node(
        &self,
        node_id: i64,
        target_deployment_id: &str,
    ) -> Result<AgentApplyResponse> {
        let lock = self.node_lock(node_id);
        let _guard = lock.lock().await;

        let node = self
            .store
            .get_node(node_id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {node_id}"))?;
        let snapshot = self
            .store
            .get_node_deployment(node_id, target_deployment_id)?
            .ok_or_else(|| {
                anyhow::anyhow!("未找到节点 {} 的部署历史 {target_deployment_id}", node.name)
            })?;

        let mut cfg: Value = serde_json::from_str(&snapshot.config_json)
            .map_err(|e| anyhow::anyhow!("历史快照 JSON 损坏: {e}"))?;
        // dubhe 内核严格要求 deployment_id 为 32 位小写十六进制。
        let new_dep_id = generate_deployment_id();
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("deployment_id".to_owned(), json!(new_dep_id));
        } else {
            bail!("历史快照不是有效 JSON 对象");
        }

        let resp = self.client.apply_config(&node, &new_dep_id, &cfg).await?;
        let cfg_text = serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".to_owned());
        let note = format!("rollback from {target_deployment_id}: {}", resp.message);
        let _ = self.store.record_node_deployment(
            node.id,
            &new_dep_id,
            &snapshot.business_hash,
            &format!("rollback:{}", resp.mode),
            &resp.result,
            snapshot.active_users.max(0) as usize,
            &cfg_text,
            &note,
        );

        let unconfirmed = is_unconfirmed_apply(&resp);
        if resp.applied && !unconfirmed {
            self.invalidate_node_limits(node.id);
            // 将 last_business_hash 钉住为当前数据库编译态哈希（若当前态无法编译则回退快照哈希），
            // 确保后续 10s 后台巡检不会立即覆盖回滚版本，直到管理员显式修改配置或触发手动强同步。
            let pinned_hash = (|| -> Result<String> {
                let inbounds = self.store.list_inbounds(Some(node.id))?;
                let users = self.store.list_users()?;
                let compiled = compile_node_config(
                    &node,
                    &inbounds,
                    &users,
                    Timestamp::now().as_millisecond(),
                )?;
                Ok(compiled.business_hash)
            })()
            .unwrap_or_else(|_| snapshot.business_hash.clone());
            self.store
                .set_node_applied_hash(node.id, &pinned_hash, &new_dep_id, &resp.result)?;
            let _ = self.store.record_event(
                "warn",
                "rollback",
                &format!(
                    "节点 {} 已回滚至历史版本 {} (新部署 {})",
                    node.name, target_deployment_id, new_dep_id
                ),
            );
        } else {
            let active_dep = if unconfirmed {
                None
            } else {
                resp.active_deployment_id.as_deref()
            };
            let active_rev = if unconfirmed {
                None
            } else {
                Some(resp.active_revision as i64)
            };
            let _ = self.store.update_node_runtime(
                node.id,
                node.online,
                Some(&resp.message),
                active_dep,
                active_rev,
                Some(&resp.result),
                None,
                None,
                None,
            );
            if unconfirmed {
                self.store.clear_node_business_hash(node.id)?;
            }
            let (level, action) = if resp.mode == "write_only" {
                ("warn", "回滚配置已写入但运行态未确认")
            } else if unconfirmed {
                ("warn", "回滚结果未确认")
            } else {
                ("error", "回滚失败")
            };
            let _ = self.store.record_event(
                level,
                "rollback",
                &format!(
                    "节点 {} {action} (目标 {}): {}",
                    node.name, target_deployment_id, resp.message
                ),
            );
        }
        Ok(resp)
    }

    /// 拉取指定节点的运行日志（远端 Agent 日志缓冲或本机 journalctl）。
    pub async fn fetch_node_logs(&self, node_id: i64, tail: usize) -> Result<Vec<String>> {
        let node = self
            .store
            .get_node(node_id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {node_id}"))?;
        self.client.logs(&node, tail).await
    }

    async fn push_soft_limits(&self, node: &Node, user_stats: &[DubheUserStat]) {
        if node.is_over_quota() {
            return;
        }
        let Ok(inbounds) = self.store.list_inbounds(Some(node.id)) else {
            return;
        };
        let Ok(users) = self.store.list_users() else {
            return;
        };
        let kernel_used: HashMap<(&str, &str), u64> = user_stats
            .iter()
            .map(|s| {
                (
                    (s.inbound.as_str(), s.user.as_str()),
                    s.uplink.saturating_add(s.downlink),
                )
            })
            .collect();
        let now_ms = Timestamp::now().as_millisecond();
        let node_rem = node.remaining_bytes();
        let mut dirty = Vec::new();
        {
            let cache = self.pushed_limits.lock().unwrap_or_else(|e| e.into_inner());
            for inbound in inbounds.iter().filter(|i| i.enabled) {
                for user in users
                    .iter()
                    .filter(|u| u.is_active(now_ms) && u.can_access_group(&node.group_name))
                {
                    let billed_rem = match (user.remaining_bytes(), node_rem) {
                        (Some(u), Some(n)) => Some(u.min(n)),
                        (Some(u), None) => Some(u),
                        (None, Some(n)) => Some(n),
                        (None, None) => None,
                    };
                    let kernel_used_raw = kernel_used
                        .get(&(inbound.tag.as_str(), user.username.as_str()))
                        .copied()
                        .unwrap_or(0);
                    // dubhe 内核按原始字节累计计数，下发值须为「内核已用原始字节 + 剩余计费额度折算原始字节」。
                    let quota = compute_kernel_soft_quota(
                        billed_rem,
                        node.traffic_multiplier,
                        kernel_used_raw,
                    );
                    let exp = user
                        .expires_at_ms
                        .filter(|v| *v > 0)
                        .map(|v| v as u64)
                        .unwrap_or(0);
                    let key = (node.id, inbound.tag.clone(), user.username.clone());
                    if cache.get(&key) != Some(&(quota, exp)) {
                        dirty.push((key, quota, exp));
                    }
                }
            }
        }
        if dirty.is_empty() {
            return;
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut handles = Vec::with_capacity(dirty.len());
        for (key, quota, exp) in dirty {
            let permit = match sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let client = self.client.clone();
            let node = node.clone();
            let cache = Arc::clone(&self.pushed_limits);
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                if client
                    .set_user_limits(&node, &key.1, &key.2, Some(quota), Some(exp))
                    .await
                    .is_ok()
                {
                    cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key, (quota, exp));
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    /// 执行批量用户运维操作（启用/禁用/续期/清零流量/踢线/删除），逐条容错并触发一次统一同步。
    pub async fn execute_batch_users(&self, req: BatchUsersRequest) -> Result<BatchActionResult> {
        let mut seen = HashSet::new();
        let ids: Vec<i64> = req
            .user_ids
            .into_iter()
            .filter(|id| seen.insert(*id))
            .collect();
        if ids.is_empty() {
            bail!("未选择任何用户");
        }

        let mut affected = 0usize;
        let mut errors = Vec::new();
        let action_label = match &req.action {
            BatchUserAction::Enable => "批量启用",
            BatchUserAction::Disable => "批量禁用",
            BatchUserAction::Renew { .. } => "批量续期",
            BatchUserAction::ResetTraffic => "批量清零流量",
            BatchUserAction::Kick => "批量踢线",
            BatchUserAction::Delete => "批量删除",
        };

        for id in ids {
            let res: Result<()> = match &req.action {
                BatchUserAction::Enable => self
                    .store
                    .update_user(
                        id,
                        UpdateUserRequest {
                            enabled: Some(true),
                            ..Default::default()
                        },
                    )
                    .map(|_| ()),
                BatchUserAction::Disable => self
                    .store
                    .update_user(
                        id,
                        UpdateUserRequest {
                            enabled: Some(false),
                            ..Default::default()
                        },
                    )
                    .map(|_| ()),
                BatchUserAction::Renew {
                    days,
                    reset_traffic,
                } => self
                    .store
                    .renew_user(
                        id,
                        RenewUserRequest {
                            days: *days,
                            reset_traffic: *reset_traffic,
                        },
                    )
                    .map(|_| ()),
                BatchUserAction::ResetTraffic => self.store.reset_user_traffic(id).map(|_| ()),
                BatchUserAction::Kick => match self.store.get_user(id)? {
                    Some(u) => self.kick_user(&u.username).await.map(|_| ()),
                    None => Err(anyhow::anyhow!("用户不存在: {id}")),
                },
                BatchUserAction::Delete => {
                    if self.store.delete_user(id)? {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!("用户不存在: {id}"))
                    }
                }
            };
            match res {
                Ok(()) => affected += 1,
                Err(err) => errors.push(format!("#{id}: {err}")),
            }
        }

        if affected > 0 {
            let _ = self.store.record_event(
                "info",
                "batch",
                &format!("{action_label}完成: 成功 {affected}，失败 {}", errors.len()),
            );
            if !matches!(req.action, BatchUserAction::Kick) {
                self.trigger_sync();
            }
        }

        Ok(BatchActionResult { affected, errors })
    }

    /// 并发聚合全集群全部在线节点的活跃连接列表（避免单台离线节点串联放大超时）。
    pub async fn list_cluster_connections(&self) -> Result<Vec<ClusterConnection>> {
        let nodes = self.store.list_nodes()?;
        let mut handles = Vec::new();
        for node in nodes.into_iter().filter(|n| n.enabled) {
            let client = self.client.clone();
            handles.push(tokio::spawn(async move {
                let mut rows = Vec::new();
                if let Ok(conns) = client.connections(&node).await {
                    for conn in conns {
                        rows.push(ClusterConnection {
                            node_id: node.id,
                            node_name: node.name.clone(),
                            conn,
                        });
                    }
                }
                rows
            }));
        }
        let mut out = Vec::new();
        for h in handles {
            if let Ok(rows) = h.await {
                out.extend(rows);
            }
        }
        Ok(out)
    }

    /// 跨全集群并发强制踢出某个用户当前所有活跃连接。
    pub async fn kick_user(&self, username: &str) -> Result<usize> {
        let nodes = self.store.list_nodes()?;
        let mut handles = Vec::new();
        for node in nodes.into_iter().filter(|n| n.enabled) {
            let client = self.client.clone();
            let target_user = username.to_owned();
            handles.push(tokio::spawn(async move {
                let mut count = 0usize;
                if let Ok(conns) = client.connections(&node).await {
                    for conn in conns {
                        if conn.user.as_deref() == Some(target_user.as_str())
                            && client
                                .close_connection(&node, conn.id)
                                .await
                                .unwrap_or(false)
                        {
                            count += 1;
                        }
                    }
                }
                count
            }));
        }
        let mut kicked = 0usize;
        for h in handles {
            if let Ok(n) = h.await {
                kicked += n;
            }
        }
        let _ = self.store.record_event(
            "info",
            "connection",
            &format!("强制断开用户 {username} 的 {kicked} 条活跃连接"),
        );
        Ok(kicked)
    }
}

fn is_unconfirmed_apply(resp: &AgentApplyResponse) -> bool {
    resp.mode == "write_only" || resp.result == "unknown"
}

/// 受全局并发信号量与单节点超时约束执行一次节点同步。
async fn run_bounded_node_sync<T, F, Fut>(
    sem: Arc<tokio::sync::Semaphore>,
    timeout: Duration,
    work: F,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let _permit = sem
        .acquire_owned()
        .await
        .map_err(|_| anyhow::anyhow!("节点同步信号量已关闭"))?;
    tokio::time::timeout(timeout, work())
        .await
        .map_err(|_| anyhow::anyhow!("节点同步超时（超过 {}s）", timeout.as_secs()))?
}

/// 计算下发给 `dubhe` 内核的内存级原始字节软限额（`0` 表示不限）。
///
/// 内核配额对比的是进程当前累计原始字节 `uplink + downlink`，因此必须用
/// `kernel_used_raw + ceil(billed_rem / traffic_multiplier)`，避免 50%+ 用量时提前熔断
/// 或账期重置后被旧内存计数误拦。
fn compute_kernel_soft_quota(
    billed_rem: Option<u64>,
    traffic_multiplier: f64,
    kernel_used_raw: u64,
) -> u64 {
    match billed_rem {
        Some(rem) if traffic_multiplier > 0.0 => {
            let rem_raw = ((rem as f64) / traffic_multiplier).ceil() as u64;
            kernel_used_raw.saturating_add(rem_raw).max(1)
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{SyncEngine, compute_kernel_soft_quota};
    use crate::db::Store;
    use crate::models::{
        CreateInboundRequest, CreateNodeRequest, InboundParams, InboundProtocol, NodeMode,
    };

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn compute_kernel_soft_quota_handles_multiplier_half_usage() {
        // 1x: 500 GiB 限额，已用 300 GiB，余 200 GiB -> 下发 500 GiB raw。
        assert_eq!(
            compute_kernel_soft_quota(Some(200 * GIB), 1.0, 300 * GIB),
            500 * GIB
        );
        // 2x: 500 GiB 计费额，已用 250 GiB 计费量（125 GiB raw），余 250 GiB 计费额（125 GiB raw）
        // -> 下发 250 GiB raw，刚好对应 100% 计费额。
        assert_eq!(
            compute_kernel_soft_quota(Some(250 * GIB), 2.0, 125 * GIB),
            250 * GIB
        );
        // 非整除向上取整。
        assert_eq!(compute_kernel_soft_quota(Some(101), 2.0, 50), 101);
    }

    #[test]
    fn compute_kernel_soft_quota_handles_monthly_reset_with_nonzero_kernel_counter() {
        // 月度重置后内核未重启，旧计数仍在 250 GiB raw；新周期 500 GiB 计费额（2x -> 250 GiB raw）
        // -> 下发 500 GiB raw，正常放行并在用满新周期时精确拦截。
        assert_eq!(
            compute_kernel_soft_quota(Some(500 * GIB), 2.0, 250 * GIB),
            500 * GIB
        );
    }

    #[test]
    fn compute_kernel_soft_quota_handles_zero_remaining() {
        assert_eq!(compute_kernel_soft_quota(Some(0), 1.0, 1234), 1234);
        assert_eq!(compute_kernel_soft_quota(Some(0), 2.0, 0), 1);
    }

    #[test]
    fn compute_kernel_soft_quota_handles_unlimited_and_zero_multiplier() {
        assert_eq!(compute_kernel_soft_quota(None, 1.0, 50 * GIB), 0);
        assert_eq!(compute_kernel_soft_quota(None, 2.0, 0), 0);
        assert_eq!(compute_kernel_soft_quota(Some(100), 0.0, 50 * GIB), 0);
        assert_eq!(compute_kernel_soft_quota(Some(100), -1.0, 50 * GIB), 0);
    }

    #[tokio::test]
    async fn compile_and_apply_warns_once_when_all_inbounds_disabled_and_rearns() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "test-node".to_owned(),
                public_host: "node.example.com".to_owned(),
                group_name: "default".to_owned(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "/nonexistent/dubhe".to_owned(),
                dubhe_config_path: "/tmp/dubhe-sync-test-nonexistent.json".to_owned(),
                dubhe_api_addr: "127.0.0.1:1".to_owned(),
                dubhe_api_token: "test-token-0123456789".to_owned(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let inbound = store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "in-socks".to_owned(),
                protocol: InboundProtocol::Socks5,
                listen_ip: "127.0.0.1".to_owned(),
                listen_port: 1080,
                public_port: None,
                enabled: false,
                params: InboundParams::default(),
            })
            .unwrap();

        let engine = SyncEngine::new(store.clone());

        // 连续两次跳过仅记录 1 条 warn 审计事件（防刷屏）。
        assert!(
            engine
                .compile_and_apply(&node, false)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            engine
                .compile_and_apply(&node, false)
                .await
                .unwrap()
                .is_none()
        );
        let warn_events = || {
            store
                .list_events(50)
                .unwrap()
                .into_iter()
                .filter(|e| e.level == "warn" && e.category == "sync")
                .count()
        };
        assert_eq!(warn_events(), 1);

        // 重新启用入站后再触发一次 compile_and_apply（即使下发失败也会清除告警记忆）。
        store
            .update_inbound(
                inbound.id,
                CreateInboundRequest {
                    node_id: node.id,
                    tag: inbound.tag.clone(),
                    protocol: inbound.protocol,
                    listen_ip: inbound.listen_ip.clone(),
                    listen_port: inbound.listen_port,
                    public_port: inbound.public_port,
                    enabled: true,
                    params: inbound.params.clone(),
                },
            )
            .unwrap();
        let _ = engine.compile_and_apply(&node, false).await;

        // 再次禁用全部入站，应重新记录第 2 条 warn 审计事件。
        store
            .update_inbound(
                inbound.id,
                CreateInboundRequest {
                    node_id: node.id,
                    tag: inbound.tag,
                    protocol: inbound.protocol,
                    listen_ip: inbound.listen_ip,
                    listen_port: inbound.listen_port,
                    public_port: inbound.public_port,
                    enabled: false,
                    params: inbound.params,
                },
            )
            .unwrap();
        assert!(
            engine
                .compile_and_apply(&node, false)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(warn_events(), 2);
        // 再次调用仍保持防刷屏，不会变成 3 条。
        assert!(
            engine
                .compile_and_apply(&node, false)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(warn_events(), 2);
    }

    #[tokio::test]
    async fn compile_and_apply_keeps_active_state_on_timeout_unknown() {
        use axum::Json;
        use axum::Router;
        use axum::routing::post;
        use serde_json::json;

        let app = Router::new().route(
            "/agent/apply",
            post(|| async {
                Json(json!({
                    "applied": false,
                    "mode": "timeout",
                    "result": "unknown",
                    "active_deployment_id": null,
                    "active_revision": 0,
                    "message": "已发送 SIGHUP，但 8s 内未确认新配置生效（unknown）"
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "unknown-node".to_owned(),
                public_host: "unknown.example.com".to_owned(),
                group_name: "default".to_owned(),
                mode: NodeMode::Agent,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: String::new(),
                dubhe_config_path: String::new(),
                dubhe_api_addr: String::new(),
                dubhe_api_token: String::new(),
                dubhe_pid_file: None,
                agent_url: Some(format!("http://{addr}")),
                agent_token: Some("test-agent-token".to_owned()),
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "in-socks".to_owned(),
                protocol: InboundProtocol::Socks5,
                listen_ip: "127.0.0.1".to_owned(),
                listen_port: 1080,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
        store
            .update_node_runtime(
                node.id,
                true,
                None,
                Some("dep-old"),
                Some(7),
                Some("applied"),
                None,
                None,
                None,
            )
            .unwrap();
        store
            .set_node_applied_hash(node.id, "old-hash", "dep-old", "applied")
            .unwrap();

        let engine = SyncEngine::new(store.clone());
        let resp = engine
            .compile_and_apply(&node, true)
            .await
            .unwrap()
            .expect("应返回下发结果");
        srv.abort();

        assert_eq!(resp.result, "unknown");
        assert!(!resp.applied);
        let updated = store.get_node(node.id).unwrap().unwrap();
        assert_eq!(updated.active_deployment_id.as_deref(), Some("dep-old"));
        assert_eq!(updated.active_revision, 7);
        assert_eq!(updated.last_business_hash, None);
        assert_eq!(updated.last_apply_result.as_deref(), Some("unknown"));
    }

    #[tokio::test]
    async fn unconfirmed_apply_clears_matching_hash_and_retries_next_sync() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use axum::Json;
        use axum::Router;
        use axum::routing::{get, post};
        use serde_json::json;

        use crate::compiler::compile_node_config;

        let apply_calls = Arc::new(AtomicUsize::new(0));
        let recovered = Arc::new(AtomicBool::new(false));
        let apply_calls_srv = Arc::clone(&apply_calls);
        let recovered_srv = Arc::clone(&recovered);

        let app = Router::new()
            .route(
                "/agent/health",
                get(|| async { Json(json!({ "status": "ok", "dubhe_healthy": true })) }),
            )
            .route(
                "/agent/status",
                get(|| async {
                    Json(json!({
                        "api_version": 1,
                        "instance_id": "mock-inst",
                        "active_revision": 7,
                        "active_deployment_id": "dep-old",
                        "last_apply": null
                    }))
                }),
            )
            .route(
                "/agent/stats",
                get(|| async {
                    Json(json!({
                        "connections": 0,
                        "tcp_flows": 0,
                        "udp_associations": 0,
                        "grpc_streams": 0,
                        "xhttp_sessions": 0,
                        "uplink": 0,
                        "downlink": 0,
                        "dropped": 0,
                        "rejected": 0
                    }))
                }),
            )
            .route("/agent/stats/users", get(|| async { Json(json!([])) }))
            .route(
                "/agent/apply",
                post(move || {
                    let calls = Arc::clone(&apply_calls_srv);
                    let recovered = Arc::clone(&recovered_srv);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if recovered.load(Ordering::SeqCst) {
                            Json(json!({
                                "applied": true,
                                "mode": "hot_reload",
                                "result": "applied",
                                "active_deployment_id": "dep-new",
                                "active_revision": 8,
                                "message": "ok"
                            }))
                        } else {
                            Json(json!({
                                "applied": false,
                                "mode": "timeout",
                                "result": "unknown",
                                "active_deployment_id": null,
                                "active_revision": 0,
                                "message": "未确认"
                            }))
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "retry-node".to_owned(),
                public_host: "retry.example.com".to_owned(),
                group_name: "default".to_owned(),
                mode: NodeMode::Agent,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: String::new(),
                dubhe_config_path: String::new(),
                dubhe_api_addr: String::new(),
                dubhe_api_token: String::new(),
                dubhe_pid_file: None,
                agent_url: Some(format!("http://{addr}")),
                agent_token: Some("test-agent-token".to_owned()),
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "in-socks".to_owned(),
                protocol: InboundProtocol::Socks5,
                listen_ip: "127.0.0.1".to_owned(),
                listen_port: 1080,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
        let candidate = compile_node_config(
            &node,
            &store.list_inbounds(Some(node.id)).unwrap(),
            &store.list_users().unwrap(),
            jiff::Timestamp::now().as_millisecond(),
        )
        .unwrap();
        store
            .update_node_runtime(
                node.id,
                true,
                None,
                Some("dep-old"),
                Some(7),
                Some("applied"),
                None,
                None,
                None,
            )
            .unwrap();
        store
            .set_node_applied_hash(node.id, &candidate.business_hash, "dep-old", "applied")
            .unwrap();

        let engine = SyncEngine::new(store.clone());

        let first = engine
            .sync_single_node(node.id, true)
            .await
            .unwrap()
            .expect("强制同步应返回下发结果");
        assert_eq!(first.result, "unknown");
        assert_eq!(apply_calls.load(Ordering::SeqCst), 1);
        let after_unknown = store.get_node(node.id).unwrap().unwrap();
        assert_eq!(after_unknown.last_business_hash, None);
        assert_eq!(
            after_unknown.active_deployment_id.as_deref(),
            Some("dep-old")
        );
        assert_eq!(after_unknown.active_revision, 7);

        recovered.store(true, Ordering::SeqCst);
        let second = engine
            .sync_single_node(node.id, false)
            .await
            .unwrap()
            .expect("节点恢复后下一轮必须重新申请应用");
        assert!(second.applied);
        assert_eq!(apply_calls.load(Ordering::SeqCst), 2);
        let after_recovered = store.get_node(node.id).unwrap().unwrap();
        assert_eq!(
            after_recovered.last_business_hash.as_deref(),
            Some(candidate.business_hash.as_str())
        );
        assert_eq!(
            after_recovered.last_apply_result.as_deref(),
            Some("applied")
        );
        srv.abort();
    }

    #[tokio::test]
    async fn sync_all_nodes_reports_partial_node_failures() {
        let store = Store::open_in_memory().unwrap();
        let failed = store
            .create_node(CreateNodeRequest {
                name: "broken-hk".to_owned(),
                public_host: "hk.example.com".to_owned(),
                group_name: "hk".to_owned(),
                mode: NodeMode::Agent,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: String::new(),
                dubhe_config_path: String::new(),
                dubhe_api_addr: String::new(),
                dubhe_api_token: String::new(),
                dubhe_pid_file: None,
                agent_url: Some("http://127.0.0.1:1".to_owned()),
                agent_token: Some("tok-broken".to_owned()),
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let _disabled = store
            .create_node(CreateNodeRequest {
                name: "disabled-node".to_owned(),
                public_host: "off.example.com".to_owned(),
                group_name: "off".to_owned(),
                mode: NodeMode::Agent,
                enabled: false,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: String::new(),
                dubhe_config_path: String::new(),
                dubhe_api_addr: String::new(),
                dubhe_api_token: String::new(),
                dubhe_pid_file: None,
                agent_url: Some("http://127.0.0.1:2".to_owned()),
                agent_token: Some("tok-off".to_owned()),
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();

        let engine = SyncEngine::new(store.clone());
        let err = engine
            .sync_all_nodes(false)
            .await
            .expect_err("不可达启用节点必须返回失败而非静默成功");
        let msg = err.to_string();
        assert!(
            msg.contains("broken-hk") && msg.contains(&format!("#{}", failed.id)),
            "错误信息应包含失败节点名称与 ID: {msg}"
        );
        assert!(
            !msg.contains("disabled-node"),
            "禁用节点不应参与同步报错: {msg}"
        );
    }

    #[tokio::test]
    async fn sync_single_node_skips_soft_limits_when_user_stats_fails() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use serde_json::json;

        let limit_calls = Arc::new(AtomicUsize::new(0));
        let limit_calls_srv = Arc::clone(&limit_calls);
        let limit_calls_srv_alt = Arc::clone(&limit_calls);

        let app = Router::new()
            .route("/healthz", get(|| async { StatusCode::OK }))
            .route(
                "/status",
                get(|| async {
                    Json(json!({
                        "api_version": 1,
                        "instance_id": "mock-inst",
                        "active_revision": 1,
                        "active_deployment_id": "dep-1",
                        "last_apply": null
                    }))
                }),
            )
            .route(
                "/stats",
                get(|| async {
                    Json(json!({
                        "connections": 1,
                        "tcp_flows": 1,
                        "udp_associations": 0,
                        "grpc_streams": 0,
                        "xhttp_sessions": 0,
                        "uplink": 100,
                        "downlink": 200,
                        "dropped": 0,
                        "rejected": 0
                    }))
                }),
            )
            .route(
                "/stats/users",
                get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .route(
                "/stats/users/limits",
                post(move || {
                    let counter = Arc::clone(&limit_calls_srv);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "updated": 1 }))
                    }
                }),
            )
            .route(
                "/stats/users/limit",
                post(move || {
                    let counter = Arc::clone(&limit_calls_srv_alt);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "updated": 1 }))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "mock-stats-fail".to_owned(),
                public_host: "mock.example.com".to_owned(),
                group_name: "default".to_owned(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "/nonexistent/dubhe".to_owned(),
                dubhe_config_path: "/tmp/dubhe-stats-fail.json".to_owned(),
                dubhe_api_addr: addr.to_string(),
                dubhe_api_token: "test-token-0123456789".to_owned(),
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
                tag: "vless-1".to_owned(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "::".to_owned(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
        store
            .create_user(crate::models::CreateUserRequest {
                username: "alice".to_owned(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 10 * GIB as i64,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();

        let engine = SyncEngine::new(store.clone());
        let res = engine.sync_single_node(node.id, false).await;
        srv.abort();

        assert!(
            res.is_err(),
            "user_stats 拉取失败时 sync_single_node 应返回 Err"
        );
        assert_eq!(
            limit_calls.load(Ordering::SeqCst),
            0,
            "user_stats 失败时严禁调用 /stats/users/limit(s) 推空统计软限额"
        );
        let updated = store.get_node(node.id).unwrap().unwrap();
        assert!(updated.online);
        assert!(
            updated
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("user_stats 拉取失败")),
            "应记录 user_stats 失败原因，实际: {:?}",
            updated.last_error
        );
    }

    #[tokio::test]
    async fn sync_sem_limits_global_concurrency_and_enforces_timeout() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let store = Store::open_in_memory().unwrap();
        let engine = SyncEngine::new(store);
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..24 {
            let sem = engine.sync_sem.clone();
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            handles.push(tokio::spawn(async move {
                super::run_bounded_node_sync(sem, Duration::from_secs(5), || async {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                })
                .await
            }));
        }
        for h in handles {
            h.await.unwrap().unwrap();
        }
        let observed_peak = peak.load(Ordering::SeqCst);
        assert!(
            observed_peak <= super::MAX_CONCURRENT_NODE_SYNCS,
            "并发峰值 {observed_peak} 不得超过上限 {}",
            super::MAX_CONCURRENT_NODE_SYNCS
        );
        assert!(observed_peak >= 2, "应实际并发执行而非完全串行");

        let timeout_err = super::run_bounded_node_sync(
            engine.sync_sem.clone(),
            Duration::from_millis(20),
            || async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(())
            },
        )
        .await
        .expect_err("超过单节点超时应返回错误");
        assert!(timeout_err.to_string().contains("超时"));
    }
}
