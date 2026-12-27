//! 异步非阻塞 TEA 命令与消息通道：
//! 所有控制面 HTTP 请求均在独立 Tokio 任务中执行，UI 事件循环永不阻塞，
//! 并通过 `UiMsg` 将结果回传给状态机触发按需重绘。

use anyhow::Result;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::api_client::PanelClient;
use crate::models::{
    BatchUsersRequest, ClusterConnection, CreateInboundRequest, Inbound, InboundParams,
    InboundProtocol, NodeDeployment, OverviewResponse, RealityProbeReport, RealityProbeRequest,
    UpdateUserRequest, UserSubscriptionPreview,
};

use super::forms::submit_form;
use super::state::{FormModal, SubUrlKind};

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

fn ok_done(msg: impl Into<String>) -> UiMsg {
    UiMsg::MutationDone {
        ok: true,
        msg: msg.into(),
        need_refresh: true,
        reopen_form: None,
    }
}

fn err_done(msg: impl Into<String>, need_refresh: bool) -> UiMsg {
    UiMsg::MutationDone {
        ok: false,
        msg: msg.into(),
        need_refresh,
        reopen_form: None,
    }
}

fn inbound_update_req(inb: &Inbound, params: InboundParams) -> CreateInboundRequest {
    CreateInboundRequest {
        node_id: inb.node_id,
        tag: inb.tag.clone(),
        protocol: inb.protocol,
        listen_ip: inb.listen_ip.clone(),
        listen_port: inb.listen_port,
        public_port: inb.public_port,
        enabled: inb.enabled,
        params,
    }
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
                Ok(_) => ok_done(format!("节点 {node_name} 同步下发完成")),
                Err(err) => err_done(format!("节点 {node_name} 下发失败: {err}"), false),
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
                    ok_done(format!("已批量同步 {ok_n}/{total} 个节点"))
                } else {
                    err_done(
                        format!(
                            "批量同步完成 ({ok_n}/{total} 成功)，失败: {}",
                            failed.join("; ")
                        ),
                        true,
                    )
                }
            }
            WorkerCmd::SyncAllNodes => match client.sync_all_nodes().await {
                Ok(()) => ok_done("全集群启用节点同步完成"),
                Err(err) => err_done(format!("全量同步失败: {err}"), false),
            },
            WorkerCmd::TestNode { node_id, node_name } => match client.test_node(node_id).await {
                Ok(val) if val["online"].as_bool() == Some(true) => {
                    ok_done(format!("节点 {node_name} 健康探测通过"))
                }
                Ok(val) => {
                    let err = val["error"].as_str().unwrap_or("不可达");
                    err_done(format!("节点 {node_name} 离线: {err}"), true)
                }
                Err(err) => err_done(format!("测活失败: {err}"), false),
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
                Ok(resp) if resp.applied => ok_done(format!(
                    "节点 {node_name} 已回滚至 {deployment_id} ({})",
                    resp.result
                )),
                Ok(resp) => err_done(
                    format!("节点 {node_name} 回滚未生效: {}", resp.message),
                    true,
                ),
                Err(err) => err_done(format!("节点 {node_name} 回滚失败: {err}"), false),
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
                Ok(()) => ok_done("节点已删除"),
                Err(err) => err_done(format!("删除节点失败: {err}"), false),
            },
            WorkerCmd::ToggleInbound(id) => match client.toggle_inbound(id).await {
                Ok(updated) => ok_done(format!(
                    "入站 {} 已{}",
                    updated.tag,
                    if updated.enabled { "启用" } else { "停用" }
                )),
                Err(err) => err_done(format!("切换入站失败: {err}"), false),
            },
            WorkerCmd::RotateInboundEch(id) => match client.rotate_inbound_ech(id, None).await {
                Ok(updated) => ok_done(format!(
                    "入站 {} ECH 密钥已平滑轮换{}",
                    updated.tag,
                    if updated.params.ech_previous_config.is_some() {
                        "（旧密钥保留兼容窗口）"
                    } else {
                        "（已启用 ECH）"
                    }
                )),
                Err(err) => err_done(format!("轮换 ECH 失败: {err}"), false),
            },
            WorkerCmd::ToggleInboundKtls(inb) => {
                let next = !(inb.params.tls_kernel_tx && inb.params.tls_kernel_rx);
                let mut params = inb.params.clone();
                params.tls_kernel_tx = next;
                params.tls_kernel_rx = next;
                let req = inbound_update_req(&inb, params);
                match client.update_inbound(inb.id, &req).await {
                    Ok(updated) => ok_done(format!(
                        "入站 {} kTLS 卸载已{}",
                        updated.tag,
                        if next { "启用" } else { "关闭" }
                    )),
                    Err(err) => err_done(format!("切换 kTLS 失败: {err}"), false),
                }
            }
            WorkerCmd::ToggleInboundAwg(inb) => {
                let enable = inb.params.wg_amnezia.is_none();
                let mut params = inb.params.clone();
                params.wg_amnezia = enable.then(crate::crypto::generate_amnezia_wg_params);
                let req = inbound_update_req(&inb, params);
                match client.update_inbound(inb.id, &req).await {
                    Ok(updated) => ok_done(format!(
                        "入站 {} AmneziaWG 混淆已{}",
                        updated.tag,
                        if enable { "启用" } else { "关闭" }
                    )),
                    Err(err) => err_done(format!("切换 AmneziaWG 失败: {err}"), false),
                }
            }
            WorkerCmd::DeleteInbound(id) => match client.delete_inbound(id).await {
                Ok(()) => ok_done("入站已删除"),
                Err(err) => err_done(format!("删除入站失败: {err}"), false),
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
                                let upd = inbound_update_req(&inb, inb.params.clone());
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
                Ok(_) => ok_done(format!(
                    "用户 {username} 已{}（已触发热更新）",
                    if next_enabled { "启用" } else { "禁用" }
                )),
                Err(err) => err_done(format!("切换用户失败: {err}"), false),
            },
            WorkerCmd::RenewUser {
                user_id,
                username,
                label,
                days,
                reset_traffic,
            } => match client.renew_user(user_id, days, reset_traffic).await {
                Ok(_) => ok_done(format!("用户 {username} 续期成功 ({label})")),
                Err(err) => err_done(format!("续期失败: {err}"), false),
            },
            WorkerCmd::ResetTraffic(id) => match client.reset_user_traffic(id).await {
                Ok(u) => ok_done(format!("已清零用户 {} 流量", u.username)),
                Err(err) => err_done(format!("清零失败: {err}"), false),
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
                Ok(n) => ok_done(format!("已断开 {username} 的 {n} 条活跃连接")),
                Err(err) => err_done(format!("踢线失败: {err}"), false),
            },
            WorkerCmd::DeleteUser(id) => match client.delete_user(id).await {
                Ok(()) => ok_done("用户已永久删除"),
                Err(err) => err_done(format!("删除用户失败: {err}"), false),
            },
            WorkerCmd::BatchUsers { req, summary } => match client.batch_users(&req).await {
                Ok(res) if res.errors.is_empty() => {
                    ok_done(format!("{summary}: 成功处理 {} 位用户", res.affected))
                }
                Ok(res) => err_done(
                    format!(
                        "{summary}: 成功 {}, 失败 {} ({})",
                        res.affected,
                        res.errors.len(),
                        res.errors.join("; ")
                    ),
                    true,
                ),
                Err(err) => err_done(format!("{summary}失败: {err}"), false),
            },
            WorkerCmd::CloseConnection { node_id, conn_id } => {
                match client.close_connection(node_id, conn_id).await {
                    Ok(()) => ok_done(format!("已断开连接 #{conn_id}")),
                    Err(err) => err_done(format!("断开失败: {err}"), false),
                }
            }
            WorkerCmd::CloseNodeConnections(node_id) => {
                match client.close_node_connections(node_id).await {
                    Ok(()) => ok_done("已断开该节点全部活跃连接"),
                    Err(err) => err_done(format!("断开全部连接失败: {err}"), false),
                }
            }
            WorkerCmd::SubmitForm(form) => match submit_form(&client, &form).await {
                Ok(msg) => ok_done(msg),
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

#[cfg(test)]
mod tests {
    use super::super::forms::inbound::build_inbound_request;
    use super::*;

    fn build_with_extra(
        protocol: InboundProtocol,
        transport_choice: Option<&str>,
        extra: &str,
        base_params: InboundParams,
    ) -> Result<CreateInboundRequest> {
        let fields = ["test-in", "8443", "", "", "", "", extra, "", "", "", ""];
        build_inbound_request(
            1,
            protocol,
            transport_choice,
            "0.0.0.0",
            true,
            base_params,
            |idx| fields.get(idx).copied().unwrap_or(""),
        )
    }

    #[test]
    fn dokodemo_parses_ipv6_and_host_port_safely() {
        let req = build_with_extra(
            InboundProtocol::DokodemoDoor,
            None,
            "[2001:db8::1]:80",
            InboundParams::default(),
        )
        .unwrap();
        assert_eq!(req.params.dokodemo_address.as_deref(), Some("2001:db8::1"));
        assert_eq!(req.params.dokodemo_port, Some(80));

        // 无端口纯 IPv6 不得误切分为 host="2001:db8:" port=1
        let req = build_with_extra(
            InboundProtocol::DokodemoDoor,
            None,
            "2001:db8::1",
            InboundParams::default(),
        )
        .unwrap();
        assert_eq!(req.params.dokodemo_address.as_deref(), Some("2001:db8::1"));
        assert_eq!(req.params.dokodemo_port, None);

        let req = build_with_extra(
            InboundProtocol::DokodemoDoor,
            None,
            "backend.internal:443",
            InboundParams::default(),
        )
        .unwrap();
        assert_eq!(
            req.params.dokodemo_address.as_deref(),
            Some("backend.internal")
        );
        assert_eq!(req.params.dokodemo_port, Some(443));
    }

    #[test]
    fn sudoku_parses_kv_tokens_and_rejects_unknown_keys() {
        let req = build_with_extra(
            InboundProtocol::Sudoku,
            Some("ws"),
            "mode = stream aead=aes-128-gcm table=prefer_ascii custom=xpxvvpvv pad=10-30 pure=false path=cdn_mask tls=true mux=auto disable=false key=my-key",
            InboundParams::default(),
        )
        .unwrap();
        let p = &req.params;
        // 非传输协议不得被无条件覆写 transport_type
        assert_eq!(p.transport_type, None);
        assert_eq!(p.sudoku_httpmask_mode.as_deref(), Some("stream"));
        assert_eq!(p.sudoku_aead.as_deref(), Some("aes-128-gcm"));
        assert_eq!(p.sudoku_table_type.as_deref(), Some("prefer_ascii"));
        assert_eq!(p.sudoku_custom_table.as_deref(), Some("xpxvvpvv"));
        assert_eq!(p.sudoku_padding_min, Some(10));
        assert_eq!(p.sudoku_padding_max, Some(30));
        assert_eq!(p.sudoku_pure_downlink, Some(false));
        assert_eq!(p.sudoku_httpmask_path_root.as_deref(), Some("cdn_mask"));
        assert!(p.sudoku_httpmask_tls);
        assert_eq!(p.sudoku_multiplex.as_deref(), Some("auto"));
        assert!(!p.sudoku_httpmask_disable);
        assert_eq!(p.sudoku_key.as_deref(), Some("my-key"));

        // 未知键与无效片段均应报错
        assert!(
            build_with_extra(
                InboundProtocol::Sudoku,
                None,
                "mode=stream bogus=1",
                InboundParams::default()
            )
            .is_err()
        );
        assert!(
            build_with_extra(
                InboundProtocol::Sudoku,
                None,
                "not_a_mode",
                InboundParams::default()
            )
            .is_err()
        );
    }

    #[test]
    fn trusttunnel_and_naive_parse_bool_and_idle_strictly() {
        let req = build_with_extra(
            InboundProtocol::TrustTunnel,
            Some("grpc"),
            "h3=on idle=90",
            InboundParams::default(),
        )
        .unwrap();
        assert_eq!(req.params.transport_type, None);
        assert!(req.params.tt_h3);
        assert_eq!(req.params.tt_udp_idle_timeout_secs, Some(90));

        assert!(
            build_with_extra(
                InboundProtocol::TrustTunnel,
                None,
                "h3=maybe",
                InboundParams::default()
            )
            .is_err()
        );
        assert!(
            build_with_extra(
                InboundProtocol::TrustTunnel,
                None,
                "idle=0",
                InboundParams::default()
            )
            .is_err()
        );

        let req = build_with_extra(
            InboundProtocol::Naive,
            None,
            "h3=yes",
            InboundParams::default(),
        )
        .unwrap();
        assert!(req.params.naive_h3);
        assert!(
            build_with_extra(
                InboundProtocol::Naive,
                None,
                "h3=invalid",
                InboundParams::default()
            )
            .is_err()
        );
    }
}
