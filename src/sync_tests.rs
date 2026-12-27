use super::{SyncEngine, compute_kernel_soft_quota};
use crate::db::{NodeRuntimeUpdate, Store};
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
            NodeRuntimeUpdate {
                online: true,
                active_deployment_id: Some("dep-old"),
                active_revision: Some(7),
                last_apply_result: Some("applied"),
                ..Default::default()
            },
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
            NodeRuntimeUpdate {
                online: true,
                active_deployment_id: Some("dep-old"),
                active_revision: Some(7),
                last_apply_result: Some("applied"),
                ..Default::default()
            },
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
