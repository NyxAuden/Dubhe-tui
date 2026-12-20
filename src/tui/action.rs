//! 异步非阻塞 TEA 命令与消息通道：
//! 所有控制面 HTTP 请求均在独立 Tokio 任务中执行，UI 事件循环永不阻塞，
//! 并通过 `UiMsg` 将结果回传给状态机触发按需重绘。

use anyhow::Result;
use jiff::Timestamp;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::api_client::PanelClient;
use crate::format::parse_quota_bytes;
use crate::models::{
    AppSettings, BatchUsersRequest, ClusterConnection, CreateInboundRequest, CreateNodeRequest,
    CreateUserRequest, Inbound, InboundParams, InboundProtocol, NodeDeployment, NodeMode,
    OverviewResponse, RealityProbeReport, RealityProbeRequest, UpdateUserRequest,
    UserSubscriptionPreview, parse_date_end_ms,
};

use super::state::{FormKind, FormModal, SubUrlKind};

/// 后台异步工作任务指令（绝不在 UI 帧循环内直接 `.await`）。
#[derive(Clone, Debug)]
pub enum WorkerCmd {
    RefreshOverview,
    RefreshConnections,
    FetchSubPreview {
        user_id: i64,
        username: String,
        open_modal: bool,
        show_body: bool,
        copy_url_kind: Option<SubUrlKind>,
    },
    SyncNode {
        node_id: i64,
        node_name: String,
    },
    SyncNodesBatch {
        nodes: Vec<(i64, String)>,
    },
    SyncAllNodes,
    TestNode {
        node_id: i64,
        node_name: String,
    },
    PreviewNodeConfig {
        node_id: i64,
        node_name: String,
    },
    FetchNodeDeployments {
        node_id: i64,
        node_name: String,
    },
    RollbackNode {
        node_id: i64,
        node_name: String,
        deployment_id: String,
    },
    FetchNodeLogs {
        node_id: i64,
        node_name: String,
        tail: usize,
    },
    DeleteNode(i64),
    ToggleInbound(i64),
    RotateInboundEch(i64),
    ToggleInboundKtls(Box<Inbound>),
    ToggleInboundAwg(Box<Inbound>),
    DeleteInbound(i64),
    ProbeReality {
        node_id: i64,
        node_name: String,
        apply_inbound: Option<Box<Inbound>>,
    },
    ToggleUser {
        user_id: i64,
        username: String,
        next_enabled: bool,
    },
    RenewUser {
        user_id: i64,
        username: String,
        label: String,
        days: i64,
        reset_traffic: bool,
    },
    ResetTraffic(i64),
    ResetToken {
        user_id: i64,
        refresh_modal: bool,
    },
    KickUser {
        user_id: i64,
        username: String,
    },
    DeleteUser(i64),
    BatchUsers {
        req: BatchUsersRequest,
        summary: String,
    },
    CloseConnection {
        node_id: i64,
        conn_id: u64,
    },
    CloseNodeConnections(i64),
    SubmitForm(Box<FormModal>),
}

/// 异步任务完成后发回 UI 主循环的结果消息。
#[derive(Debug)]
pub enum UiMsg {
    OverviewLoaded {
        tracked: bool,
        res: Result<OverviewResponse, String>,
    },
    ConnectionsLoaded {
        tracked: bool,
        res: Result<Vec<ClusterConnection>, String>,
    },
    SubPreviewLoaded {
        tracked: bool,
        user_id: i64,
        username: String,
        open_modal: bool,
        show_body: bool,
        copy_url_kind: Option<SubUrlKind>,
        res: Result<UserSubscriptionPreview, String>,
    },
    NodeConfigLoaded {
        node_name: String,
        res: Result<Value, String>,
    },
    RealityProbeLoaded {
        node_name: String,
        applied_tag: Option<String>,
        res: Result<RealityProbeReport, String>,
    },
    NodeDeploymentsLoaded {
        node_id: i64,
        node_name: String,
        res: Result<Vec<NodeDeployment>, String>,
    },
    NodeLogsLoaded {
        node_name: String,
        res: Result<Vec<String>, String>,
    },
    TokenRotated {
        user_id: i64,
        preview: Option<UserSubscriptionPreview>,
        ok: bool,
        msg: String,
    },
    MutationDone {
        ok: bool,
        msg: String,
        need_refresh: bool,
        reopen_form: Option<Box<FormModal>>,
    },
}

/// 将任意 `WorkerCmd` 派发至后台 Tokio 任务，绝不阻塞终端事件循环。
pub fn spawn_cmd(
    client: PanelClient,
    cmd: WorkerCmd,
    tx: mpsc::UnboundedSender<UiMsg>,
    tracked: bool,
) {
    tokio::spawn(async move {
        let msg = match cmd {
            WorkerCmd::RefreshOverview => UiMsg::OverviewLoaded {
                tracked,
                res: client.overview().await.map_err(|e| e.to_string()),
            },
            WorkerCmd::RefreshConnections => UiMsg::ConnectionsLoaded {
                tracked,
                res: client.list_connections().await.map_err(|e| e.to_string()),
            },
            WorkerCmd::FetchSubPreview {
                user_id,
                username,
                open_modal,
                show_body,
                copy_url_kind,
            } => UiMsg::SubPreviewLoaded {
                tracked,
                user_id,
                username,
                open_modal,
                show_body,
                copy_url_kind,
                res: client
                    .user_subscription(user_id)
                    .await
                    .map_err(|e| e.to_string()),
            },
            WorkerCmd::SyncNode { node_id, node_name } => match client.sync_node(node_id).await {
                Ok(_) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!("节点 {node_name} 同步下发完成"),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("节点 {node_name} 下发失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::SyncNodesBatch { nodes } => {
                let total = nodes.len();
                let mut ok_n = 0usize;
                let mut failed = Vec::new();
                for (nid, name) in nodes {
                    match client.sync_node(nid).await {
                        Ok(_) => ok_n += 1,
                        Err(e) => failed.push(format!("{name}: {e}")),
                    }
                }
                if failed.is_empty() {
                    UiMsg::MutationDone {
                        ok: true,
                        msg: format!("已批量同步 {ok_n}/{total} 个节点"),
                        need_refresh: true,
                        reopen_form: None,
                    }
                } else {
                    UiMsg::MutationDone {
                        ok: false,
                        msg: format!(
                            "批量同步完成 ({ok_n}/{total} 成功)，失败: {}",
                            failed.join("; ")
                        ),
                        need_refresh: true,
                        reopen_form: None,
                    }
                }
            }
            WorkerCmd::SyncAllNodes => match client.sync_all_nodes().await {
                Ok(()) => UiMsg::MutationDone {
                    ok: true,
                    msg: "全集群启用节点同步完成".to_owned(),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("全量同步失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::TestNode { node_id, node_name } => match client.test_node(node_id).await {
                Ok(val) if val["online"].as_bool() == Some(true) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!("节点 {node_name} 健康探测通过"),
                    need_refresh: true,
                    reopen_form: None,
                },
                Ok(val) => {
                    let err = val["error"].as_str().unwrap_or("不可达");
                    UiMsg::MutationDone {
                        ok: false,
                        msg: format!("节点 {node_name} 离线: {err}"),
                        need_refresh: true,
                        reopen_form: None,
                    }
                }
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("测活失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::PreviewNodeConfig { node_id, node_name } => UiMsg::NodeConfigLoaded {
                node_name,
                res: client
                    .preview_node_config(node_id)
                    .await
                    .map_err(|e| e.to_string()),
            },
            WorkerCmd::FetchNodeDeployments { node_id, node_name } => {
                UiMsg::NodeDeploymentsLoaded {
                    node_id,
                    node_name,
                    res: client
                        .node_deployments(node_id, 25)
                        .await
                        .map_err(|e| e.to_string()),
                }
            }
            WorkerCmd::RollbackNode {
                node_id,
                node_name,
                deployment_id,
            } => match client.rollback_node(node_id, &deployment_id).await {
                Ok(resp) if resp.applied => UiMsg::MutationDone {
                    ok: true,
                    msg: format!(
                        "节点 {node_name} 已回滚至 {deployment_id} ({})",
                        resp.result
                    ),
                    need_refresh: true,
                    reopen_form: None,
                },
                Ok(resp) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("节点 {node_name} 回滚未生效: {}", resp.message),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("节点 {node_name} 回滚失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::FetchNodeLogs {
                node_id,
                node_name,
                tail,
            } => UiMsg::NodeLogsLoaded {
                node_name,
                res: client
                    .node_logs(node_id, tail)
                    .await
                    .map_err(|e| e.to_string()),
            },
            WorkerCmd::DeleteNode(id) => match client.delete_node(id).await {
                Ok(()) => UiMsg::MutationDone {
                    ok: true,
                    msg: "节点已删除".to_owned(),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("删除节点失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::ToggleInbound(id) => match client.toggle_inbound(id).await {
                Ok(updated) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!(
                        "入站 {} 已{}",
                        updated.tag,
                        if updated.enabled { "启用" } else { "停用" }
                    ),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("切换入站失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::RotateInboundEch(id) => match client.rotate_inbound_ech(id, None).await {
                Ok(updated) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!(
                        "入站 {} ECH 密钥已平滑轮换{}",
                        updated.tag,
                        if updated.params.ech_previous_config.is_some() {
                            "（旧密钥保留兼容窗口）"
                        } else {
                            "（已启用 ECH）"
                        }
                    ),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("轮换 ECH 失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::ToggleInboundKtls(inb) => {
                let next = !(inb.params.tls_kernel_tx && inb.params.tls_kernel_rx);
                let mut params = inb.params.clone();
                params.tls_kernel_tx = next;
                params.tls_kernel_rx = next;
                let req = CreateInboundRequest {
                    node_id: inb.node_id,
                    tag: inb.tag.clone(),
                    protocol: inb.protocol,
                    listen_ip: inb.listen_ip.clone(),
                    listen_port: inb.listen_port,
                    public_port: inb.public_port,
                    enabled: inb.enabled,
                    params,
                };
                match client.update_inbound(inb.id, &req).await {
                    Ok(updated) => UiMsg::MutationDone {
                        ok: true,
                        msg: format!(
                            "入站 {} kTLS 卸载已{}",
                            updated.tag,
                            if next { "启用" } else { "关闭" }
                        ),
                        need_refresh: true,
                        reopen_form: None,
                    },
                    Err(err) => UiMsg::MutationDone {
                        ok: false,
                        msg: format!("切换 kTLS 失败: {err}"),
                        need_refresh: false,
                        reopen_form: None,
                    },
                }
            }
            WorkerCmd::ToggleInboundAwg(inb) => {
                let enable = inb.params.wg_amnezia.is_none();
                let mut params = inb.params.clone();
                params.wg_amnezia = if enable {
                    Some(crate::crypto::generate_amnezia_wg_params())
                } else {
                    None
                };
                let req = CreateInboundRequest {
                    node_id: inb.node_id,
                    tag: inb.tag.clone(),
                    protocol: inb.protocol,
                    listen_ip: inb.listen_ip.clone(),
                    listen_port: inb.listen_port,
                    public_port: inb.public_port,
                    enabled: inb.enabled,
                    params,
                };
                match client.update_inbound(inb.id, &req).await {
                    Ok(updated) => UiMsg::MutationDone {
                        ok: true,
                        msg: format!(
                            "入站 {} AmneziaWG 混淆已{}",
                            updated.tag,
                            if enable { "启用" } else { "关闭" }
                        ),
                        need_refresh: true,
                        reopen_form: None,
                    },
                    Err(err) => UiMsg::MutationDone {
                        ok: false,
                        msg: format!("切换 AmneziaWG 失败: {err}"),
                        need_refresh: false,
                        reopen_form: None,
                    },
                }
            }
            WorkerCmd::DeleteInbound(id) => match client.delete_inbound(id).await {
                Ok(()) => UiMsg::MutationDone {
                    ok: true,
                    msg: "入站已删除".to_owned(),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("删除入站失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::ProbeReality {
                node_id,
                node_name,
                apply_inbound,
            } => {
                // 遵循 XTLS/RealiTLScanner 建议：绝不在云 VPS 上自动执行网段端口扫描，仅对安全域名池做正常 HTTPS/TLS 测速。
                let req = RealityProbeRequest {
                    scan_neighbors: false,
                    top_n: Some(15),
                    ..Default::default()
                };
                match client.probe_node_reality(node_id, &req).await {
                    Ok(report) => {
                        let mut applied_tag = None;
                        if let Some(mut inb) = apply_inbound
                            && let Some(chosen) = report.recommended.clone()
                        {
                            let supported = match inb.protocol {
                                InboundProtocol::VlessReality => {
                                    inb.params.reality_target = Some(chosen.clone());
                                    inb.params.reality_server_name = Some(chosen);
                                    true
                                }
                                InboundProtocol::ShadowTls => {
                                    inb.params.shadowtls_handshake_server = Some(chosen);
                                    true
                                }
                                _ => false,
                            };
                            if supported {
                                let upd = CreateInboundRequest {
                                    node_id: inb.node_id,
                                    tag: inb.tag.clone(),
                                    protocol: inb.protocol,
                                    listen_ip: inb.listen_ip.clone(),
                                    listen_port: inb.listen_port,
                                    public_port: inb.public_port,
                                    enabled: inb.enabled,
                                    params: inb.params,
                                };
                                if client.update_inbound(inb.id, &upd).await.is_ok() {
                                    let _ = client.sync_node(inb.node_id).await;
                                    applied_tag = Some(inb.tag);
                                }
                            }
                        }
                        UiMsg::RealityProbeLoaded {
                            node_name,
                            applied_tag,
                            res: Ok(report),
                        }
                    }
                    Err(err) => UiMsg::RealityProbeLoaded {
                        node_name,
                        applied_tag: None,
                        res: Err(err.to_string()),
                    },
                }
            }
            WorkerCmd::ToggleUser {
                user_id,
                username,
                next_enabled,
            } => match client
                .update_user(
                    user_id,
                    &UpdateUserRequest {
                        enabled: Some(next_enabled),
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(_) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!(
                        "用户 {username} 已{}（已触发热更新）",
                        if next_enabled { "启用" } else { "禁用" }
                    ),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("切换用户失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::RenewUser {
                user_id,
                username,
                label,
                days,
                reset_traffic,
            } => match client.renew_user(user_id, days, reset_traffic).await {
                Ok(_) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!("用户 {username} 续期成功 ({label})"),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("续期失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::ResetTraffic(id) => match client.reset_user_traffic(id).await {
                Ok(u) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!("已清零用户 {} 流量", u.username),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("清零失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::ResetToken {
                user_id,
                refresh_modal,
            } => match client.reset_user_token(user_id).await {
                Ok(_) => {
                    let preview = if refresh_modal {
                        client.user_subscription(user_id).await.ok()
                    } else {
                        None
                    };
                    UiMsg::TokenRotated {
                        user_id,
                        preview,
                        ok: true,
                        msg: "订阅 Token 已轮换，旧链接立即失效".to_owned(),
                    }
                }
                Err(err) => UiMsg::TokenRotated {
                    user_id,
                    preview: None,
                    ok: false,
                    msg: format!("轮换 Token 失败: {err}"),
                },
            },
            WorkerCmd::KickUser { user_id, username } => match client.kick_user(user_id).await {
                Ok(n) => UiMsg::MutationDone {
                    ok: true,
                    msg: format!("已断开 {username} 的 {n} 条活跃连接"),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("踢线失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::DeleteUser(id) => match client.delete_user(id).await {
                Ok(()) => UiMsg::MutationDone {
                    ok: true,
                    msg: "用户已永久删除".to_owned(),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("删除用户失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::BatchUsers { req, summary } => match client.batch_users(&req).await {
                Ok(res) if res.errors.is_empty() => UiMsg::MutationDone {
                    ok: true,
                    msg: format!("{summary}: 成功处理 {} 位用户", res.affected),
                    need_refresh: true,
                    reopen_form: None,
                },
                Ok(res) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!(
                        "{summary}: 成功 {}, 失败 {} ({})",
                        res.affected,
                        res.errors.len(),
                        res.errors.join("; ")
                    ),
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("{summary}失败: {err}"),
                    need_refresh: false,
                    reopen_form: None,
                },
            },
            WorkerCmd::CloseConnection { node_id, conn_id } => {
                match client.close_connection(node_id, conn_id).await {
                    Ok(()) => UiMsg::MutationDone {
                        ok: true,
                        msg: format!("已断开连接 #{conn_id}"),
                        need_refresh: true,
                        reopen_form: None,
                    },
                    Err(err) => UiMsg::MutationDone {
                        ok: false,
                        msg: format!("断开失败: {err}"),
                        need_refresh: false,
                        reopen_form: None,
                    },
                }
            }
            WorkerCmd::CloseNodeConnections(node_id) => {
                match client.close_node_connections(node_id).await {
                    Ok(()) => UiMsg::MutationDone {
                        ok: true,
                        msg: "已断开该节点全部活跃连接".to_owned(),
                        need_refresh: true,
                        reopen_form: None,
                    },
                    Err(err) => UiMsg::MutationDone {
                        ok: false,
                        msg: format!("断开全部连接失败: {err}"),
                        need_refresh: false,
                        reopen_form: None,
                    },
                }
            }
            WorkerCmd::SubmitForm(form) => match submit_form(&client, &form).await {
                Ok(msg) => UiMsg::MutationDone {
                    ok: true,
                    msg,
                    need_refresh: true,
                    reopen_form: None,
                },
                Err(err) => UiMsg::MutationDone {
                    ok: false,
                    msg: format!("提交失败: {err}"),
                    need_refresh: false,
                    reopen_form: Some(form),
                },
            },
        };
        let _ = tx.send(msg);
    });
}

async fn submit_form(client: &PanelClient, form: &FormModal) -> Result<String> {
    let val = |idx: usize| form.fields.get(idx).map(|f| f.value.trim()).unwrap_or("");
    let sel_idx = |idx: usize| form.selectors.get(idx).map(|s| s.selected).unwrap_or(0);

    match &form.kind {
        FormKind::AddNode => {
            let mode = if sel_idx(0) == 1 {
                NodeMode::Agent
            } else {
                NodeMode::Local
            };
            let multiplier: f64 = if val(3).is_empty() {
                1.0
            } else {
                val(3)
                    .parse()
                    .map_err(|_| anyhow::anyhow!("流量倍率必须为数字，如 1.0 或 0.5"))?
            };
            let node = client
                .create_node(&CreateNodeRequest {
                    name: val(0).to_owned(),
                    public_host: val(1).to_owned(),
                    group_name: val(2).to_owned(),
                    mode,
                    enabled: true,
                    traffic_multiplier: multiplier,
                    quota_bytes: None,
                    reset_day: None,
                    dubhe_api_addr: val(4).to_owned(),
                    dubhe_api_token: val(5).to_owned(),
                    dubhe_config_path: val(6).to_owned(),
                    dubhe_bin: val(7).to_owned(),
                    dubhe_pid_file: None,
                    agent_url: (!val(8).is_empty()).then(|| val(8).to_owned()),
                    agent_token: (!val(9).is_empty()).then(|| val(9).to_owned()),
                    agent_ca_cert: (!val(10).is_empty()).then(|| val(10).to_owned()),
                    extra_config: None,
                })
                .await?;
            Ok(format!(
                "新增节点 {} 成功 (倍率 {:.2}x)",
                node.name, node.traffic_multiplier
            ))
        }
        FormKind::EditNode {
            node_id,
            enabled,
            dubhe_pid_file,
        } => {
            let mode = if sel_idx(0) == 1 {
                NodeMode::Agent
            } else {
                NodeMode::Local
            };
            let multiplier: f64 = if val(3).is_empty() {
                1.0
            } else {
                val(3)
                    .parse()
                    .map_err(|_| anyhow::anyhow!("流量倍率必须为数字，如 1.0 或 0.5"))?
            };
            let node = client
                .update_node(
                    *node_id,
                    &CreateNodeRequest {
                        name: val(0).to_owned(),
                        public_host: val(1).to_owned(),
                        group_name: val(2).to_owned(),
                        mode,
                        enabled: *enabled,
                        traffic_multiplier: multiplier,
                        quota_bytes: None,
                        reset_day: None,
                        dubhe_api_addr: val(4).to_owned(),
                        dubhe_api_token: val(5).to_owned(),
                        dubhe_config_path: val(6).to_owned(),
                        dubhe_bin: val(7).to_owned(),
                        dubhe_pid_file: dubhe_pid_file.clone(),
                        agent_url: (!val(8).is_empty()).then(|| val(8).to_owned()),
                        agent_token: (!val(9).is_empty()).then(|| val(9).to_owned()),
                        agent_ca_cert: (!val(10).is_empty()).then(|| val(10).to_owned()),
                        extra_config: None,
                    },
                )
                .await?;
            Ok(format!("节点 {} 已更新", node.name))
        }
        FormKind::AddInbound { node_ids } => {
            let node_id = *node_ids
                .get(sel_idx(0))
                .ok_or_else(|| anyhow::anyhow!("未选择有效节点"))?;
            let protocol = InboundProtocol::ALL
                .get(sel_idx(1))
                .copied()
                .unwrap_or(InboundProtocol::VlessReality);
            let transport_choice = super::state::TRANSPORT_CHOICES
                .get(sel_idx(2))
                .copied()
                .filter(|t| *t != "default/raw");
            let req = build_inbound_request(
                node_id,
                protocol,
                transport_choice,
                "::",
                true,
                InboundParams::default(),
                val,
            )?;
            let item = client.create_inbound(&req).await?;
            Ok(format!(
                "新增入站 {} ({}) 成功",
                item.tag,
                item.protocol.label()
            ))
        }
        FormKind::EditInbound {
            inbound_id,
            node_ids,
            listen_ip,
            enabled,
            original_params,
        } => {
            let node_id = *node_ids
                .get(sel_idx(0))
                .ok_or_else(|| anyhow::anyhow!("未选择有效节点"))?;
            let protocol = InboundProtocol::ALL
                .get(sel_idx(1))
                .copied()
                .unwrap_or(InboundProtocol::VlessReality);
            let transport_choice = super::state::TRANSPORT_CHOICES
                .get(sel_idx(2))
                .copied()
                .filter(|t| *t != "default/raw");
            let req = build_inbound_request(
                node_id,
                protocol,
                transport_choice,
                listen_ip,
                *enabled,
                (**original_params).clone(),
                val,
            )?;
            let item = client.update_inbound(*inbound_id, &req).await?;
            Ok(format!("入站 {} 已更新并触发热同步", item.tag))
        }
        FormKind::GenerateCert => {
            let domains: Vec<String> = val(0)
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            let days: u32 = val(1)
                .parse()
                .map_err(|_| anyhow::anyhow!("有效天数必须为正整数"))?;
            let out_dir = val(2);
            let res = client
                .generate_self_signed_cert(&domains, days, out_dir)
                .await?;
            let cert_path = res["cert_path"].as_str().unwrap_or(out_dir);
            let ca_path = res["ca_cert_path"].as_str().unwrap_or("");
            if ca_path.is_empty() {
                Ok(format!("自签证书已生成: {cert_path}"))
            } else {
                Ok(format!("自签证书已生成: {cert_path} (CA: {ca_path})"))
            }
        }
        FormKind::AddUser => {
            let quota = parse_quota_bytes(val(2))?;
            let days: i64 = if val(3).is_empty() {
                0
            } else {
                val(3)
                    .parse()
                    .map_err(|_| anyhow::anyhow!("有效天数必须为整数"))?
            };
            let expires_at_ms = if days > 0 {
                Some(Timestamp::now().as_millisecond() + days * 86_400_000)
            } else {
                None
            };
            let reset_day: Option<u8> = if val(4).is_empty() {
                None
            } else {
                Some(
                    val(4)
                        .parse()
                        .map_err(|_| anyhow::anyhow!("月度重置日必须为 1-28"))?,
                )
            };
            let allowed_groups = parse_groups(val(5));
            let user = client
                .create_user(&CreateUserRequest {
                    username: val(0).to_owned(),
                    note: val(1).to_owned(),
                    enabled: true,
                    allowed_groups,
                    quota_bytes: quota,
                    expires_at_ms,
                    reset_day,
                })
                .await?;
            Ok(format!(
                "新增用户 {} 成功（已自动生成订阅链接）",
                user.username
            ))
        }
        FormKind::EditUser { user_id } => {
            let quota = parse_quota_bytes(val(1))?;
            let exp = if val(2).is_empty() {
                None
            } else {
                Some(parse_date_end_ms(val(2))?)
            };
            let reset_day: Option<u8> = if val(3).is_empty() {
                None
            } else {
                Some(
                    val(3)
                        .parse()
                        .map_err(|_| anyhow::anyhow!("月度重置日必须为 1-28"))?,
                )
            };
            let groups = parse_groups(val(4));
            let user = client
                .update_user(
                    *user_id,
                    &UpdateUserRequest {
                        note: Some(val(0).to_owned()),
                        enabled: None,
                        allowed_groups: Some(groups),
                        quota_bytes: Some(quota),
                        expires_at_ms: Some(exp),
                        reset_day: Some(reset_day),
                    },
                )
                .await?;
            Ok(format!("已更新用户 {}", user.username))
        }
        FormKind::EditSettings => {
            let interval: u64 = val(2)
                .parse()
                .map_err(|_| anyhow::anyhow!("巡检间隔必须为正整数"))?;
            let sub_exclude_offline = sel_idx(0) == 1;
            let sub_route_mode = if sel_idx(1) == 1 {
                "global".to_owned()
            } else {
                "rule".to_owned()
            };
            client
                .save_settings(&AppSettings {
                    sub_base_url: val(0).to_owned(),
                    profile_title: val(1).to_owned(),
                    sync_interval_secs: interval,
                    sub_exclude_offline,
                    sub_route_mode,
                })
                .await?;
            Ok("全局订阅与同步设置已保存".to_owned())
        }
        FormKind::BackupDb => {
            let dest = val(0);
            if dest.is_empty() {
                anyhow::bail!("备份输出路径不得为空");
            }
            let res = client.backup_db(dest).await?;
            let saved = res["saved"].as_str().unwrap_or(dest);
            Ok(format!("SQLite 在线一致备份已保存: {saved}"))
        }
    }
}

fn build_inbound_request<'a>(
    node_id: i64,
    protocol: InboundProtocol,
    transport_choice: Option<&str>,
    listen_ip: &str,
    enabled: bool,
    mut params: InboundParams,
    val: impl Fn(usize) -> &'a str,
) -> Result<CreateInboundRequest> {
    let listen_port: u16 = val(1)
        .parse()
        .map_err(|_| anyhow::anyhow!("监听端口必须为 1-65535"))?;
    let public_port = if val(2).is_empty() {
        None
    } else {
        Some(
            val(2)
                .parse()
                .map_err(|_| anyhow::anyhow!("公网端口必须为 1-65535"))?,
        )
    };
    let sni = (!val(3).is_empty()).then(|| val(3).to_owned());
    let cert = (!val(4).is_empty()).then(|| val(4).to_owned());
    let key = (!val(5).is_empty()).then(|| val(5).to_owned());
    let extra = (!val(6).is_empty()).then(|| val(6).to_owned());

    params.tls_cert_path = cert;
    params.tls_key_path = key;
    params.sni = sni.clone();
    params.transport_type = transport_choice.map(str::to_owned);
    match protocol {
        InboundProtocol::VlessReality => {
            params.reality_target = sni.clone();
            params.reality_server_name = sni;
            if let Some(path) = extra.filter(|s| s.starts_with('/')) {
                assign_transport_path(&mut params, transport_choice, path);
            }
        }
        InboundProtocol::Hysteria2 => params.obfs_password = extra,
        InboundProtocol::Shadowsocks => params.ss_method = extra,
        InboundProtocol::Wireguard => params.wg_subnet = extra,
        InboundProtocol::VmessWs | InboundProtocol::VlessTls | InboundProtocol::TrojanTls => {
            if let Some(path) = extra {
                assign_transport_path(&mut params, transport_choice, path);
            }
        }
        InboundProtocol::Tuic => params.congestion_control = extra,
        InboundProtocol::Nw3 => {
            if let Some(raw) = extra {
                let mut parts = raw.split(':');
                if let Some(g) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                    params.nw3_grade = Some(g.to_owned());
                }
                if let Some(c) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                    params.nw3_cipher = Some(c.to_owned());
                }
            }
        }
        InboundProtocol::Snell => {
            if let Some(raw) = extra {
                let mut parts = raw.split(':');
                if let Some(v) = parts.next().and_then(|s| s.trim().parse::<u8>().ok()) {
                    params.snell_version = Some(v);
                }
                if let Some(m) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                    if params.snell_version == Some(6) {
                        params.snell_mode = Some(m.to_owned());
                    } else {
                        params.snell_obfs_mode = Some(m.to_owned());
                    }
                }
            }
        }
        InboundProtocol::Naive => {
            if let Some(raw) = extra {
                let low = raw.trim().to_ascii_lowercase();
                params.naive_h3 = matches!(low.as_str(), "h3" | "quic" | "true" | "1");
            }
        }
        InboundProtocol::ShadowTls => {
            params.shadowtls_handshake_server = sni;
            params.shadowtls_detour = extra;
        }
        InboundProtocol::DokodemoDoor => {
            if let Some(raw) = extra {
                if let Some((host, port_str)) = raw.rsplit_once(':')
                    && let Ok(p) = port_str.trim().parse::<u16>()
                {
                    params.dokodemo_address = Some(host.trim().to_owned());
                    params.dokodemo_port = Some(p);
                } else {
                    params.dokodemo_address = Some(raw);
                }
            }
        }
        InboundProtocol::TrustTunnel => {
            if let Some(raw) = extra {
                let low = raw.trim().to_ascii_lowercase();
                params.tt_h3 = matches!(low.as_str(), "h3" | "h3=true" | "quic" | "true" | "1");
            }
        }
        InboundProtocol::Sudoku => {
            if let Some(raw) = extra {
                for tok in raw.split_whitespace() {
                    if let Some((k, v)) = tok.split_once('=') {
                        let v = v.trim();
                        if v.is_empty() {
                            continue;
                        }
                        match k.trim().to_ascii_lowercase().as_str() {
                            "mode" | "httpmask" => params.sudoku_httpmask_mode = Some(v.to_owned()),
                            "aead" => params.sudoku_aead = Some(v.to_owned()),
                            "table" => params.sudoku_table_type = Some(v.to_owned()),
                            "key" => params.sudoku_key = Some(v.to_owned()),
                            _ => {}
                        }
                    } else if !tok.is_empty() {
                        params.sudoku_httpmask_mode = Some(tok.to_owned());
                    }
                }
            }
        }
        _ => {}
    }

    // 字段 7: ECH 自动平滑轮换天数
    let ech_rot_raw = val(7);
    if !ech_rot_raw.is_empty() {
        let days: u32 = ech_rot_raw
            .parse()
            .map_err(|_| anyhow::anyhow!("ECH 轮换天数必须为非负整数"))?;
        params.ech_rotate_days = if days > 0 { Some(days) } else { None };
        if days > 0
            && protocol.supports_ech()
            && params
                .ech_public_name
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            params.ech_public_name = Some("cloudflare-ech.com".to_owned());
        }
    } else {
        params.ech_rotate_days = None;
    }

    // 字段 8: Hysteria2 端口跳跃（支持 "20000-25000" 或 "20000-25000@30"）
    let hy2_hop_raw = val(8);
    if protocol == InboundProtocol::Hysteria2 {
        if hy2_hop_raw.is_empty() {
            params.hy2_ports = None;
            params.hy2_hop_interval = None;
        } else if let Some((ports, sec)) = hy2_hop_raw.rsplit_once('@') {
            let interval: u32 = sec
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("Hy2 跳跃间隔必须为正整数秒"))?;
            params.hy2_ports = Some(ports.trim().to_owned());
            params.hy2_hop_interval = Some(interval.max(5));
        } else {
            params.hy2_ports = Some(hy2_hop_raw.to_owned());
            if params.hy2_hop_interval.is_none() {
                params.hy2_hop_interval = Some(30);
            }
        }
    }

    // 字段 9: 回落 / 反代伪装
    let masq_raw = val(9);
    if protocol == InboundProtocol::Hysteria2 {
        if masq_raw.is_empty() {
            params.masquerade = None;
        } else if masq_raw.starts_with("http://") || masq_raw.starts_with("https://") {
            let mut m = serde_json::json!({
                "type": "proxy",
                "url": masq_raw,
                "rewrite_host": true,
            });
            if masq_raw.starts_with("https://") {
                m["ca_file"] = serde_json::json!("/etc/ssl/certs/ca-certificates.crt");
            }
            params.masquerade = Some(m);
        }
    } else if matches!(
        protocol,
        InboundProtocol::AnyTls | InboundProtocol::VlessTls | InboundProtocol::TrojanTls
    ) {
        if masq_raw.is_empty() {
            params.fallbacks.clear();
        } else {
            params.fallbacks = vec![serde_json::json!({ "dest": masq_raw })];
        }
    }

    // 字段 10: VLESS 后量子加密 (PQ)
    let pq_raw = val(10);
    if matches!(
        protocol,
        InboundProtocol::VlessReality | InboundProtocol::VlessTls
    ) {
        match pq_raw.to_ascii_lowercase().as_str() {
            "" | "off" | "none" => {
                params.vless_decryption = None;
                params.vless_encryption = None;
            }
            "auto" => {
                let (dec, enc) = crate::crypto::generate_vless_encryption_pair();
                params.vless_decryption = Some(dec);
                params.vless_encryption = Some(enc);
            }
            "enabled" => {
                // 保持原密钥不变
            }
            _ => {}
        }
    }

    Ok(CreateInboundRequest {
        node_id,
        tag: val(0).to_owned(),
        protocol,
        listen_ip: if listen_ip.trim().is_empty() {
            "::".to_owned()
        } else {
            listen_ip.trim().to_owned()
        },
        listen_port,
        public_port,
        enabled,
        params,
    })
}

fn assign_transport_path(params: &mut InboundParams, transport: Option<&str>, path: String) {
    match transport {
        Some("grpc") => params.grpc_path = Some(path),
        Some("xhttp") => params.xhttp_path = Some(path),
        Some("httpupgrade") => params.httpupgrade_path = Some(path),
        Some("http") => params.http_path = Some(path),
        _ => params.ws_path = Some(path),
    }
}

fn parse_groups(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "*")
        .collect()
}
