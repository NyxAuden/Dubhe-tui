//! 真实多节点端到端集成测试：
//! 同时拉起 2 个真实 `dubhe` 内核进程（节点 1 走 Local 直连，节点 2 走原生自签 HTTPS + 自定义 CA 钉扎 Remote Agent），
//! 全链路验证：
//! 1. 编译、`dubhe check`、`0600` 原子写盘、`SIGHUP` 热更新与远端 Agent 实时日志 (`/agent/logs`)；
//! 2. 多节点 HTTPS/HTTP URL 订阅（sing-box 1.12+ WireGuard `endpoints[]`、`?compat=legacy`、Clash/Mihomo DNS 防泄露、`Profile-Title`、`Subscription-Userinfo`）；
//! 3. 订阅拉取审计 (`sub_access_logs`) 与每 IP 速率限制 (`429 Too Many Requests`)；
//! 4. 节点部署快照历史 (`node_deployments`) 与一键真实回滚 (`POST /api/v1/nodes/{id}/rollback/{dep_id}`)；
//! 5. 节点计费流量倍率 (`2.0x`) + 每日趋势统计 (`/api/v1/analytics/daily`)；
//! 6. 批量用户运维 (`/api/v1/users/batch`)、Prometheus `/metrics` 与在线 `VACUUM INTO` 热备份。

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use dubhe_tui::agent::{AgentConfig, build_agent_router};
use dubhe_tui::api_client::PanelClient;
use dubhe_tui::cert::{generate_self_signed, inspect_certificate};
use dubhe_tui::compiler::compile_node_config;
use dubhe_tui::crypto::write_private_atomic;
use dubhe_tui::db::Store;
use dubhe_tui::models::{
    AppSettings, BatchUserAction, BatchUsersRequest, CreateInboundRequest, CreateNodeRequest,
    CreateUserRequest, DubheUserStat, InboundParams, InboundProtocol, NodeExtraConfig, NodeMode,
    UpdateUserRequest,
};
use dubhe_tui::server::{ControlState, build_admin_router, build_subscription_router};
use dubhe_tui::sync::SyncEngine;
use dubhe_tui::tls::{TlsIdentity, ensure_crypto_provider, serve_router_maybe_tls};
use jiff::Timestamp;
use reqwest::Client;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("分配空闲端口");
    listener.local_addr().unwrap().port()
}

fn find_dubhe_binary() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("DUBHE_BIN") {
        let p = PathBuf::from(path);
        if p.exists() {
            return Some(p);
        }
    }
    let candidates = [
        PathBuf::from("../Dubhe/target/debug/dubhe"),
        PathBuf::from("../Dubhe/target/release/dubhe"),
        PathBuf::from("../dubhe/target/debug/dubhe"),
        PathBuf::from("../dubhe/target/release/dubhe"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

fn require_dubhe_binary(test_name: &str) -> Option<PathBuf> {
    if let Some(p) = find_dubhe_binary() {
        return Some(p);
    }
    let required = std::env::var("DUBHE_E2E_REQUIRED")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if required {
        panic!("DUBHE_E2E_REQUIRED=1 但未找到 dubhe 二进制（可通过 DUBHE_BIN 指定）: {test_name}");
    }
    eprintln!("跳过 {test_name}：未找到预构建 dubhe 二进制");
    None
}

async fn wait_health(url: &str, token: &str) {
    ensure_crypto_provider();
    let http = Client::builder().no_proxy().build().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(resp) = http.get(url).bearer_auth(token).send().await
            && resp.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("等待 {url} 就绪超时");
}

#[tokio::test]
async fn multi_node_local_and_ca_pinned_https_agent_full_production_flow() {
    let Some(dubhe_bin) =
        require_dubhe_binary("multi_node_local_and_ca_pinned_https_agent_full_production_flow")
    else {
        return;
    };
    let dubhe_bin_str = dubhe_bin.to_string_lossy().into_owned();
    let tmp = TempDir::new().unwrap();

    // 1. 初始化控制面 SQLite + API + 订阅 HTTP 服务。
    let store = Store::open(&tmp.path().join("panel.db")).unwrap();
    let sync = SyncEngine::new(store.clone());
    let admin_token = "panel_admin_token_0123456789abcdef".to_owned();
    let state = ControlState::new(store.clone(), sync.clone(), admin_token.clone());

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let sub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sub_addr = sub_listener.local_addr().unwrap();

    let api_router = build_admin_router(state.clone());
    let sub_router = build_subscription_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(
            api_listener,
            api_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(
            sub_listener,
            sub_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let panel = PanelClient::new(&format!("http://{api_addr}"), &admin_token).unwrap();
    let sub_base = format!("http://{sub_addr}");
    panel
        .save_settings(&AppSettings {
            sub_base_url: sub_base.clone(),
            profile_title: "DubheCluster".into(),
            sync_interval_secs: 60,
            sub_exclude_offline: false,
            sub_route_mode: "rule".into(),
        })
        .await
        .unwrap();

    // 2. 准备节点 1（Local 模式）和节点 2（原生自签 HTTPS + 自定义 CA 钉扎 Remote Agent 模式）。
    let n1_api_port = free_port();
    let n1_vless_port = free_port();
    let n1_wg_port = free_port();
    let n1_cfg = tmp.path().join("node1.json");
    let n1_pid_file = tmp.path().join("node1.pid");
    let n1_api_token = "node1_dubhe_api_token_0123456789".to_owned();

    let n2_api_port = free_port();
    let n2_ss_port = free_port();
    let n2_cfg = tmp.path().join("node2.json");
    let n2_api_token = "node2_dubhe_api_token_0123456789".to_owned();
    let agent_token = "agent_secret_token_0123456789abcd".to_owned();

    // 为节点 2 的 Remote Agent 生成自签名 ECDSA 证书并启用原生 HTTPS！
    let agent_cert_dir = tmp.path().join("agent-certs");
    let agent_cert = generate_self_signed(
        &["127.0.0.1".into(), "localhost".into()],
        30,
        &agent_cert_dir,
    )
    .unwrap();
    let agent_tls = TlsIdentity {
        cert_path: agent_cert.cert_path.clone(),
        key_path: agent_cert.key_path.clone(),
    };

    let agent_pid_slot = Arc::new(Mutex::new(None));
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = agent_listener.local_addr().unwrap();
    let agent_router = build_agent_router(
        AgentConfig {
            listen: agent_addr,
            agent_token: agent_token.clone(),
            dubhe_bin: dubhe_bin_str.clone(),
            dubhe_config_path: n2_cfg.clone(),
            dubhe_api_addr: format!("127.0.0.1:{n2_api_port}"),
            dubhe_api_token: n2_api_token.clone(),
            dubhe_pid_file: None,
            manage_process: false,
            tls: Some(agent_tls.clone()),
        },
        Arc::clone(&agent_pid_slot),
    )
    .unwrap();
    tokio::spawn(async move {
        let _ = serve_router_maybe_tls(agent_listener, agent_router, Some(&agent_tls)).await;
    });

    // 通过 PanelClient 注册两个节点：节点 2 使用 https:// + agent_ca_cert 严格校验，计费倍率 2.0x。
    let node1 = panel
        .create_node(&CreateNodeRequest {
            name: "hk-local".into(),
            public_host: "hk.example.com".into(),
            group_name: "HK".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: dubhe_bin_str.clone(),
            dubhe_config_path: n1_cfg.to_string_lossy().into_owned(),
            dubhe_api_addr: format!("127.0.0.1:{n1_api_port}"),
            dubhe_api_token: n1_api_token.clone(),
            dubhe_pid_file: Some(n1_pid_file.to_string_lossy().into_owned()),
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .await
        .unwrap();

    let node2 = panel
        .create_node(&CreateNodeRequest {
            name: "jp-agent".into(),
            public_host: "jp.example.com".into(),
            group_name: "JP".into(),
            mode: NodeMode::Agent,
            enabled: true,
            traffic_multiplier: 2.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: dubhe_bin_str.clone(),
            dubhe_config_path: n2_cfg.to_string_lossy().into_owned(),
            dubhe_api_addr: format!("127.0.0.1:{n2_api_port}"),
            dubhe_api_token: n2_api_token.clone(),
            dubhe_pid_file: None,
            agent_url: Some(format!("https://{agent_addr}")),
            agent_token: Some(agent_token.clone()),
            agent_ca_cert: Some(agent_cert.ca_cert_path.to_string_lossy().into_owned()),
            extra_config: None,
        })
        .await
        .unwrap();

    // 在两个节点分别挂载 VLESS+REALITY、WireGuard 与 Shadowsocks 2022 入站。
    panel
        .create_inbound(&CreateInboundRequest {
            node_id: node1.id,
            tag: "hk-reality".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "127.0.0.1".into(),
            listen_port: n1_vless_port,
            public_port: Some(443),
            enabled: true,
            params: InboundParams::default(),
        })
        .await
        .unwrap();
    panel
        .create_inbound(&CreateInboundRequest {
            node_id: node1.id,
            tag: "hk-wg".into(),
            protocol: InboundProtocol::Wireguard,
            listen_ip: "127.0.0.1".into(),
            listen_port: n1_wg_port,
            public_port: Some(51820),
            enabled: true,
            params: InboundParams::default(),
        })
        .await
        .unwrap();
    panel
        .create_inbound(&CreateInboundRequest {
            node_id: node2.id,
            tag: "jp-ss2022".into(),
            protocol: InboundProtocol::Shadowsocks,
            listen_ip: "127.0.0.1".into(),
            listen_port: n2_ss_port,
            public_port: Some(8388),
            enabled: true,
            params: InboundParams::default(),
        })
        .await
        .unwrap();

    let exp_ms = Timestamp::now().as_millisecond() + 30 * 86_400_000;
    let alice = panel
        .create_user(&CreateUserRequest {
            username: "alice".into(),
            note: "e2e".into(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 100 * 1024 * 1024 * 1024,
            expires_at_ms: Some(exp_ms),
            reset_day: Some(1),
        })
        .await
        .unwrap();

    // 3. 编译两台节点的初始配置并拉起两个真实 `dubhe` 内核进程。
    let all_inbounds = store.list_inbounds(None).unwrap();
    let all_users = store.list_users().unwrap();
    let now_ms = Timestamp::now().as_millisecond();

    let init1 = compile_node_config(&node1, &all_inbounds, &all_users, now_ms).unwrap();
    let init2 = compile_node_config(&node2, &all_inbounds, &all_users, now_ms).unwrap();
    write_private_atomic(
        &n1_cfg,
        serde_json::to_string_pretty(&init1.config)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    write_private_atomic(
        &n2_cfg,
        serde_json::to_string_pretty(&init2.config)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();

    let child1 = ChildGuard(
        Command::new(&dubhe_bin)
            .args(["run", "-c"])
            .arg(&n1_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动节点 1 真实 dubhe 进程失败"),
    );
    std::fs::write(&n1_pid_file, child1.0.id().to_string()).unwrap();

    let child2 = ChildGuard(
        Command::new(&dubhe_bin)
            .args(["run", "-c"])
            .arg(&n2_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动节点 2 真实 dubhe 进程失败"),
    );
    *agent_pid_slot.lock().unwrap() = Some(child2.0.id());

    wait_health(
        &format!("http://127.0.0.1:{n1_api_port}/healthz"),
        &n1_api_token,
    )
    .await;
    wait_health(
        &format!("http://127.0.0.1:{n2_api_port}/healthz"),
        &n2_api_token,
    )
    .await;

    // 4. 全集群首次同步：节点 2 通过严格 CA 钉扎 HTTPS Agent 完成 SIGHUP 热更新！
    sync.sync_all_nodes(true).await.unwrap();
    let ov = panel.overview().await.unwrap();
    assert_eq!(ov.online_nodes, 2);
    assert_eq!(ov.active_users, 1);
    for n in &ov.nodes {
        assert!(n.online, "节点 {} 应在线: {:?}", n.name, n.last_error);
        assert_eq!(n.last_apply_result.as_deref(), Some("applied"));
    }

    // 验证远端 Agent 实时日志接口 `/api/v1/nodes/{id}/logs` 返回了刚发生的部署记录！
    let agent_logs = panel.node_logs(node2.id, 50).await.unwrap();
    assert!(
        agent_logs.iter().any(|l| l.contains("applied=true")),
        "远端 Agent 日志应记录 apply 成功: {agent_logs:?}"
    );

    // 5. 验证 HTTP URL 订阅服务：多格式（含 sing-box 1.12+ endpoints[]）+ Profile-Title + 拉取审计。
    ensure_crypto_provider();
    let http = Client::builder().no_proxy().build().unwrap();
    let sub_url = format!("{sub_base}/sub/{}", alice.sub_token);

    let clash_resp = http
        .get(&sub_url)
        .header("User-Agent", "ClashVerge/2.0")
        .header("X-Forwarded-For", "198.51.100.42")
        .send()
        .await
        .unwrap();
    assert_eq!(clash_resp.status(), 200);
    assert!(
        clash_resp
            .headers()
            .get("profile-title")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("base64:")
    );
    let userinfo = clash_resp
        .headers()
        .get("subscription-userinfo")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(userinfo.contains("total=107374182400"), "{userinfo}");
    assert!(
        userinfo.contains(&format!("expire={}", exp_ms / 1000)),
        "{userinfo}"
    );
    let clash_body = clash_resp.text().await.unwrap();
    assert!(clash_body.contains("hk-local-hk-reality"));
    assert!(clash_body.contains("hk-local-hk-wg"));
    assert!(clash_body.contains("jp-agent-jp-ss2022"));
    assert!(clash_body.contains("allowed-ips: ['0.0.0.0/0']"));
    assert!(clash_body.contains("enhanced-mode: fake-ip"));

    // 5b. sing-box 1.12+ 默认将 WireGuard 放在顶层 endpoints[] 中。
    let sb_resp = http
        .get(&sub_url)
        .header("User-Agent", "sing-box 1.12.0")
        .send()
        .await
        .unwrap();
    assert_eq!(sb_resp.status(), 200);
    let sb_json: serde_json::Value = sb_resp.json().await.unwrap();
    assert_eq!(sb_json["endpoints"][0]["type"], "wireguard");
    assert_eq!(sb_json["endpoints"][0]["peers"][0]["port"], 51820);
    assert_eq!(sb_json["route"]["rules"][0]["ip_is_private"], true);

    // 5c. ?compat=legacy 兼容 sing-box <= 1.10。
    let sb_legacy: serde_json::Value = http
        .get(format!("{sub_url}?format=singbox&compat=legacy"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sb_legacy.get("endpoints").is_none());
    assert!(
        sb_legacy["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["type"] == "wireguard")
    );

    // 5d. Base64 URI 与 WireGuard .conf。
    let b64_text = http
        .get(format!("{sub_url}?format=base64"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let decoded = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(b64_text.trim())
            .unwrap(),
    )
    .unwrap();
    assert!(decoded.contains("vless://"));
    assert!(decoded.contains("ss://"));

    let wg_text = http
        .get(format!("{sub_url}?format=wg"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(wg_text.contains("[Interface]"));
    assert!(wg_text.contains("Address = 10.88.0.2/32"));

    // 验证订阅拉取审计日志正确记录了 X-Forwarded-For IP、UA 与拉取次数！
    let sub_logs = panel.sub_logs(Some(alice.id), 20).await.unwrap();
    assert!(sub_logs.len() >= 5);
    assert!(
        sub_logs
            .iter()
            .any(|l| l.client_ip == "198.51.100.42" && l.format == "clash")
    );
    let ov_after_sub = panel.overview().await.unwrap();
    let alice_fresh = ov_after_sub
        .users
        .iter()
        .find(|u| u.id == alice.id)
        .unwrap();
    assert!(alice_fresh.sub_pull_count >= 5);

    // 6. 验证节点计费倍率 (2.0x) 与每日趋势分析接口。
    let (billed_up, billed_down) = store
        .ingest_user_stats(
            node2.id,
            &[DubheUserStat {
                inbound: "jp-ss2022".into(),
                user: "alice".into(),
                uplink: 1000,
                downlink: 2500,
                since_ms: 999_000,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();
    assert_eq!((billed_up, billed_down), (2000, 5000));
    let daily = panel.daily_analytics(7, Some(alice.id)).await.unwrap();
    assert_eq!(daily.len(), 7);
    assert_eq!(daily.last().unwrap().total(), 7000);

    // 7. 到期自动封禁 + 双节点真实 SIGHUP 热更新剔除用户 + 验证历史部署快照与一键回滚！
    let deps_before = panel.node_deployments(node1.id, 10).await.unwrap();
    assert!(!deps_before.is_empty());
    let dep_with_alice = deps_before[0].deployment_id.clone();

    let past_ms = Timestamp::now().as_millisecond() - 60_000;
    panel
        .update_user(
            alice.id,
            &UpdateUserRequest {
                expires_at_ms: Some(Some(past_ms)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    sync.sync_all_nodes(false).await.unwrap();

    assert_eq!(http.get(&sub_url).send().await.unwrap().status(), 403);
    assert!(
        !std::fs::read_to_string(&n1_cfg)
            .unwrap()
            .contains("\"alice\"")
    );
    assert!(
        !std::fs::read_to_string(&n2_cfg)
            .unwrap()
            .contains("\"alice\"")
    );

    // 一键回滚节点 1 至 dep_with_alice：真实 dubhe 内核立即热更新回滚，alice 恢复落盘！
    let rb_resp = panel
        .rollback_node(node1.id, &dep_with_alice)
        .await
        .unwrap();
    assert!(rb_resp.applied, "回滚应热更新成功: {rb_resp:?}");
    assert!(
        std::fs::read_to_string(&n1_cfg)
            .unwrap()
            .contains("\"alice\"")
    );
    let deps_after_rb = panel.node_deployments(node1.id, 10).await.unwrap();
    assert!(deps_after_rb.len() >= 3);
    assert!(deps_after_rb[0].mode.starts_with("rollback:"));
    assert_eq!(deps_after_rb[0].deployment_id.len(), 32);

    // 8. 续期恢复 + Token 轮换。
    panel.renew_user(alice.id, 30, true).await.unwrap();
    sync.sync_all_nodes(false).await.unwrap();
    assert_eq!(http.get(&sub_url).send().await.unwrap().status(), 200);

    let rotated = panel.reset_user_token(alice.id).await.unwrap();
    assert_ne!(rotated.sub_token, alice.sub_token);
    assert_eq!(http.get(&sub_url).send().await.unwrap().status(), 404);
    assert_eq!(
        http.get(format!("{sub_base}/sub/{}", rotated.sub_token))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 9. 批量用户 API（创建 2 人 -> 批量禁用 -> 批量续期 -> 批量删除）。
    let bu1 = panel
        .create_user(&CreateUserRequest {
            username: "batch_u1".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .await
        .unwrap();
    let bu2 = panel
        .create_user(&CreateUserRequest {
            username: "batch_u2".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .await
        .unwrap();
    let b_dis = panel
        .batch_users(&BatchUsersRequest {
            user_ids: vec![bu1.id, bu2.id],
            action: BatchUserAction::Disable,
        })
        .await
        .unwrap();
    assert_eq!(b_dis.affected, 2);
    assert!(b_dis.errors.is_empty());
    let b_del = panel
        .batch_users(&BatchUsersRequest {
            user_ids: vec![bu1.id, bu2.id],
            action: BatchUserAction::Delete,
        })
        .await
        .unwrap();
    assert_eq!(b_del.affected, 2);

    // 10. 验证控制面 Prometheus `/metrics` 与在线一致热备份 (`/api/v1/backup`)。
    let metrics_resp = http
        .get(format!("http://{api_addr}/metrics"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), 200);
    let metrics_text = metrics_resp.text().await.unwrap();
    assert!(metrics_text.contains("dubhe_nodes_online 2"));
    assert!(
        metrics_text.contains("dubhe_node_up{node=\"jp-agent\",group=\"JP\",mode=\"agent\"} 1")
    );
    assert!(metrics_text.contains("dubhe_user_traffic_bytes{user=\"alice\""));

    let backup_path = tmp.path().join("online-backup.db");
    panel
        .backup_db(backup_path.to_str().unwrap())
        .await
        .unwrap();
    let reopened = Store::open(&backup_path).unwrap();
    assert_eq!(reopened.list_nodes().unwrap().len(), 2);
    assert_eq!(reopened.list_users().unwrap().len(), 1);

    drop(child1);
    drop(child2);
}

#[tokio::test]
async fn native_https_subscription_rate_limit_and_deploy_templates_work() {
    use dubhe_tui::deploy::{
        render_agent_service, render_caddyfile, render_dubhe_service, render_nginx_conf,
        render_panel_service,
    };

    let tmp = TempDir::new().unwrap();
    let generated =
        generate_self_signed(&["127.0.0.1".into(), "localhost".into()], 30, tmp.path()).unwrap();
    let st = inspect_certificate(&generated.cert_path).unwrap();
    assert!(!st.expired);
    assert!(st.days_remaining >= 29);

    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "tls-node".into(),
            public_host: "tls.example.com".into(),
            group_name: "default".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/dubhe.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcdef".into(),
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
            tag: "reality".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "0.0.0.0".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    let user = store
        .create_user(CreateUserRequest {
            username: "https_user".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 50 * 1024 * 1024 * 1024,
            expires_at_ms: Some(Timestamp::now().as_millisecond() + 10 * 86_400_000),
            reset_day: None,
        })
        .unwrap();

    // 设置每分钟 2 次限流，验证第 3 次请求返回 429 并记录审计。
    let state = ControlState::new(
        store.clone(),
        SyncEngine::new(store.clone()),
        "admin_token_0123456789".into(),
    )
    .with_sub_rate_limit(2);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_subscription_router(state);
    let identity = TlsIdentity {
        cert_path: generated.cert_path.clone(),
        key_path: generated.key_path.clone(),
    };
    tokio::spawn(async move {
        let _ = serve_router_maybe_tls(listener, router, Some(&identity)).await;
    });

    ensure_crypto_provider();
    let cert_pem = std::fs::read(&generated.ca_cert_path).unwrap();
    let reqwest_cert = reqwest::Certificate::from_pem(&cert_pem).unwrap();
    let https_client = Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest_cert)
        .build()
        .unwrap();

    let url = format!("https://{addr}/sub/{}", user.sub_token);
    let r1 = https_client
        .get(&url)
        .header("User-Agent", "ClashVerge/2.0")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert!(
        r1.headers()
            .get("subscription-userinfo")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("total=53687091200")
    );
    let body = r1.text().await.unwrap();
    assert!(body.contains("tls-node-reality"));

    let r2 = https_client.get(&url).send().await.unwrap();
    assert_eq!(r2.status(), 200);

    // 第 3 次触发限流 429 Too Many Requests！
    let r3 = https_client.get(&url).send().await.unwrap();
    assert_eq!(r3.status(), 429);
    assert_eq!(
        r3.headers().get("retry-after").unwrap().to_str().unwrap(),
        "60"
    );
    let logs = store.list_sub_access_logs(None, 10).unwrap();
    assert!(logs.iter().any(|l| l.status_code == 429));
    // HTTPS 下 ConnectInfo(peer) 也正确记录了真实来源 IP 127.0.0.1！
    assert!(
        logs.iter()
            .any(|l| l.client_ip == "127.0.0.1" && l.status_code == 200)
    );

    // 验证 systemd / Caddy / Nginx 模板生成内容完整。
    assert!(
        render_dubhe_service("/usr/local/bin/dubhe", "/etc/dubhe/config.json", "dubhe")
            .unwrap()
            .contains("ExecReload=/bin/kill -HUP")
    );
    assert!(
        render_panel_service(
            "/usr/local/bin/dubhe-tui",
            "/etc/dubhe-tui/panel.toml",
            "/var/lib/dubhe-tui",
            "dubhe"
        )
        .unwrap()
        .contains("serve")
    );
    assert!(
        render_agent_service(
            "/usr/local/bin/dubhe-tui",
            "0.0.0.0:9290",
            "/etc/dubhe-tui/agent.token",
            "/usr/local/bin/dubhe",
            "/etc/dubhe/config.json",
            "127.0.0.1:9090",
            "/etc/dubhe/api.token",
            Some("/etc/dubhe/certs/cert.pem"),
            Some("/etc/dubhe/certs/key.pem"),
            true,
            "dubhe"
        )
        .unwrap()
        .contains("--tls-cert")
    );
    assert!(
        render_caddyfile("sub.example.com", "127.0.0.1:8080")
            .unwrap()
            .contains("handle /sub/*")
    );
    assert!(
        render_nginx_conf(
            "sub.example.com",
            "127.0.0.1:8080",
            "/etc/c.pem",
            "/etc/k.pem"
        )
        .unwrap()
        .contains("location /sub/")
    );
}

#[test]
fn all_16_dubhe_protocols_transports_and_node_extras_pass_real_dubhe_check() {
    use dubhe_tui::subscription::build_user_preview;
    use serde_json::json;

    let Some(dubhe_bin) = require_dubhe_binary(
        "all_16_dubhe_protocols_transports_and_node_extras_pass_real_dubhe_check",
    ) else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let cert = generate_self_signed(
        &["full.example.com".into(), "127.0.0.1".into()],
        30,
        tmp.path(),
    )
    .unwrap();
    let cert_p = cert.cert_path.to_string_lossy().into_owned();
    let key_p = cert.key_path.to_string_lossy().into_owned();

    let store = Store::open_in_memory().unwrap();
    let extras = NodeExtraConfig {
        outbounds: vec![json!({ "type": "reject", "tag": "block" })],
        route: Some(json!({
            "default": "direct",
            "rules": [
                { "outbound": "block", "domain_suffix": ["ads.example"] }
            ]
        })),
        dns: Some(json!({
            "servers": ["1.1.1.1:53"]
        })),
        sniffing: Some(json!({ "enabled": true, "dest_override": ["tls", "http", "quic"] })),
        limits: Some(json!({ "max_connections": 4096 })),
        services: vec![],
        geo: None,
    };

    let node = store
        .create_node(CreateNodeRequest {
            name: "full-parity".into(),
            public_host: "full.example.com".into(),
            group_name: "FULL".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: dubhe_bin.to_string_lossy().into_owned(),
            dubhe_config_path: tmp.path().join("full.json").to_string_lossy().into_owned(),
            dubhe_api_addr: "127.0.0.1:19090".into(),
            dubhe_api_token: "token_0123456789abcdef".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: Some(extras),
        })
        .unwrap();

    let add_ib = |tag: &str, proto: InboundProtocol, port: u16, params: InboundParams| {
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: tag.into(),
                protocol: proto,
                listen_ip: "127.0.0.1".into(),
                listen_port: port,
                public_port: None,
                enabled: true,
                params,
            })
            .unwrap();
    };

    // 1. VLESS + REALITY (RAW + Vision)
    add_ib(
        "vless-reality",
        InboundProtocol::VlessReality,
        20001,
        InboundParams::default(),
    );
    // 2. VLESS + TLS + WS + kTLS + ProxyProtocol
    add_ib(
        "vless-ws",
        InboundProtocol::VlessTls,
        20002,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            sni: Some("full.example.com".into()),
            transport_type: Some("ws".into()),
            ws_path: Some("/vless-ws".into()),
            tls_kernel_tx: true,
            tls_kernel_rx: true,
            proxy_protocol_trusted: vec!["127.0.0.1/32".into()],
            ..Default::default()
        },
    );
    // 3. VLESS + TLS + gRPC
    add_ib(
        "vless-grpc",
        InboundProtocol::VlessTls,
        20003,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            transport_type: Some("grpc".into()),
            grpc_path: Some("/vless.svc/Tun".into()),
            ..Default::default()
        },
    );
    // 4. VLESS + TLS + XHTTP/3（Mihomo 不支持 XHTTP/3，Clash 中应自动跳过）
    add_ib(
        "vless-xhttp-h3",
        InboundProtocol::VlessTls,
        20004,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            transport_type: Some("xhttp".into()),
            xhttp_path: Some("/xh".into()),
            xhttp_mode: Some("packet-up".into()),
            xhttp_h3: true,
            ..Default::default()
        },
    );
    // 4b. VLESS + REALITY + XHTTP（TCP/H2，Mihomo/Xray/Anywhere 均支持）
    add_ib(
        "vless-reality-xhttp",
        InboundProtocol::VlessReality,
        20024,
        InboundParams {
            transport_type: Some("xhttp".into()),
            xhttp_path: Some("/xhttp".into()),
            xhttp_mode: Some("auto".into()),
            ..Default::default()
        },
    );
    // 5. VLESS + TLS + HTTPUpgrade
    add_ib(
        "vless-upgrade",
        InboundProtocol::VlessTls,
        20005,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            transport_type: Some("httpupgrade".into()),
            httpupgrade_path: Some("/up".into()),
            ..Default::default()
        },
    );
    // 6. VLESS + TLS + mKCP
    add_ib(
        "vless-kcp",
        InboundProtocol::VlessTls,
        20006,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            transport_type: Some("kcp".into()),
            kcp_mtu: Some(1350),
            kcp_tti: Some(50),
            kcp_seed: Some("seed-test".into()),
            kcp_header: Some("none".into()),
            ..Default::default()
        },
    );
    // 7. VLESS + TLS + V2Ray HTTP
    add_ib(
        "vless-http",
        InboundProtocol::VlessTls,
        20007,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            transport_type: Some("http".into()),
            http_path: Some("/h2".into()),
            http_hosts: vec!["full.example.com".into()],
            ..Default::default()
        },
    );
    // 8. VLESS + TLS + V2Ray QUIC
    add_ib(
        "vless-quic",
        InboundProtocol::VlessTls,
        20008,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            transport_type: Some("quic".into()),
            ..Default::default()
        },
    );
    // 9. Trojan + TLS
    add_ib(
        "trojan-in",
        InboundProtocol::TrojanTls,
        20009,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            sni: Some("full.example.com".into()),
            ..Default::default()
        },
    );
    // 10. Hysteria2 + Gecko + BBR profile
    add_ib(
        "hy2-gecko",
        InboundProtocol::Hysteria2,
        20010,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            sni: Some("full.example.com".into()),
            obfs_type: Some("gecko".into()),
            obfs_password: Some("gecko-secret-123".into()),
            gecko_min_packet_size: Some(64),
            gecko_max_packet_size: Some(1200),
            congestion_control: Some("bbr".into()),
            bbr_profile: Some("aggressive".into()),
            ignore_client_bandwidth: true,
            ..Default::default()
        },
    );
    // 11. TUIC + 0-RTT + ALPN
    add_ib(
        "tuic-in",
        InboundProtocol::Tuic,
        20011,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            sni: Some("full.example.com".into()),
            zero_rtt_handshake: Some(true),
            tuic_alpn: vec!["h3".into()],
            ..Default::default()
        },
    );
    // 12. Shadowsocks 2022
    add_ib(
        "ss-in",
        InboundProtocol::Shadowsocks,
        20012,
        InboundParams::default(),
    );
    // 13. WireGuard
    add_ib(
        "wg-in",
        InboundProtocol::Wireguard,
        20013,
        InboundParams::default(),
    );
    // 14. AnyTLS + padding
    add_ib(
        "anytls-in",
        InboundProtocol::AnyTls,
        20014,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            sni: Some("full.example.com".into()),
            anytls_padding_scheme: Some("stop=8\n0=30-30".into()),
            anytls_idle_session_timeout_ms: Some(30_000),
            ..Default::default()
        },
    );
    // 15. VMess + WS + TLS
    add_ib(
        "vmess-in",
        InboundProtocol::VmessWs,
        20015,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            ws_path: Some("/vmess".into()),
            ..Default::default()
        },
    );
    // 16. SOCKS5
    add_ib(
        "socks5-in",
        InboundProtocol::Socks5,
        20016,
        InboundParams::default(),
    );
    // 17. HTTP
    add_ib(
        "http-in",
        InboundProtocol::Http,
        20017,
        InboundParams::default(),
    );
    // 18. Mixed
    add_ib(
        "mixed-in",
        InboundProtocol::Mixed,
        20018,
        InboundParams::default(),
    );
    // 19. Nowhere NW3 v3.6 (grade + cipher)
    add_ib(
        "nw3-in",
        InboundProtocol::Nw3,
        20019,
        InboundParams {
            nw3_morph: Some(true),
            nw3_grade: Some("core".into()),
            nw3_cipher: Some("aes".into()),
            ..Default::default()
        },
    );
    // 20. Snell v6
    add_ib(
        "snell-in",
        InboundProtocol::Snell,
        20020,
        InboundParams {
            snell_version: Some(6),
            snell_mode: Some("default".into()),
            ..Default::default()
        },
    );
    // 21. Naive + H3
    add_ib(
        "naive-in",
        InboundProtocol::Naive,
        20021,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            sni: Some("full.example.com".into()),
            naive_h3: true,
            ..Default::default()
        },
    );
    // 22. ShadowTLS v3 -> ss-in
    add_ib(
        "shadowtls-in",
        InboundProtocol::ShadowTls,
        20022,
        InboundParams {
            shadowtls_handshake_server: Some("www.microsoft.com".into()),
            shadowtls_handshake_port: Some(443),
            shadowtls_detour: Some("ss-in".into()),
            shadowtls_strict_mode: true,
            ..Default::default()
        },
    );
    // 23. Dokodemo-door
    add_ib(
        "doko-in",
        InboundProtocol::DokodemoDoor,
        20023,
        InboundParams {
            dokodemo_address: Some("127.0.0.1".into()),
            dokodemo_port: Some(8080),
            dokodemo_network: Some("tcp,udp".into()),
            ..Default::default()
        },
    );
    // 25. TrustTunnel + H3
    add_ib(
        "tt-in",
        InboundProtocol::TrustTunnel,
        20025,
        InboundParams {
            tls_cert_path: Some(cert_p.clone()),
            tls_key_path: Some(key_p.clone()),
            sni: Some("full.example.com".into()),
            tt_h3: true,
            tt_udp_idle_timeout_secs: Some(120),
            ..Default::default()
        },
    );
    // 26. Sudoku + HTTPMask
    add_ib(
        "sudoku-in",
        InboundProtocol::Sudoku,
        20026,
        InboundParams {
            sudoku_aead: Some("chacha20-poly1305".into()),
            sudoku_table_type: Some("prefer_entropy".into()),
            sudoku_httpmask_mode: Some("stream".into()),
            ..Default::default()
        },
    );

    let user = store
        .create_user(CreateUserRequest {
            username: "full_tester".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["FULL".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();

    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let users = store.list_users().unwrap();
    let compiled = compile_node_config(&node, &inbounds, &users, Timestamp::now().as_millisecond())
        .expect("编译全协议 Dubhe v2 配置成功");

    let rendered_json = serde_json::to_string_pretty(&compiled.config).unwrap();
    let cfg_path = tmp.path().join("full-parity.json");
    write_private_atomic(&cfg_path, rendered_json.as_bytes()).unwrap();

    // 真实调用 Dubhe 内核执行 `dubhe check -c <path>` 严格 Schema 校验！
    let out = Command::new(&dubhe_bin)
        .args(["check", "-c"])
        .arg(&cfg_path)
        .output()
        .expect("调用 dubhe check");
    assert!(
        out.status.success(),
        "真实 dubhe check 失败!\nstdout: {}\nstderr: {}\nconfig:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        rendered_json
    );

    // 验证全协议多客户端订阅输出无崩溃且包含 Anywhere AJSON / Mihomo XHTTP & Gecko / sing-box Snell v6
    let preview = build_user_preview(&AppSettings::default(), &user, &[node], &inbounds, &users);
    assert!(preview.anywhere_json.contains("\"anywhere\": 1"));
    assert!(preview.anywhere_json.contains("\"protocol\": \"nowhere\""));
    assert!(preview.anywhere_json.contains("\"type\": \"gecko\""));
    assert!(preview.clash_yaml.contains("network: xhttp"));
    assert!(preview.clash_yaml.contains("vless-reality-xhttp"));
    assert!(!preview.clash_yaml.contains("vless-xhttp-h3"));
    assert!(preview.clash_yaml.contains("obfs: \"gecko\""));
    assert!(preview.clash_yaml.contains("type: snell"));
    assert!(preview.clash_yaml.contains("version: 6"));
    assert!(preview.clash_yaml.contains("userkey: "));
    assert!(preview.singbox_json.contains("\"type\": \"snell\""));
    assert!(preview.singbox_json.contains("\"type\": \"naive\""));
    assert!(preview.singbox_json.contains("\"type\": \"shadowtls\""));
    assert!(
        preview
            .singbox_json
            .contains("\"default_domain_resolver\": \"dns-local\"")
    );
    assert!(preview.clash_yaml.contains("type: trusttunnel"));
    assert!(preview.clash_yaml.contains("type: sudoku"));
    assert!(preview.clash_yaml.contains("httpmask:"));
    assert!(preview.uris.iter().any(|u| u.starts_with("tt://?")));
    assert!(preview.xray_json.contains("\"network\": \"xhttp\""));
    assert!(preview.xray_json.contains("\"network\": \"kcp\""));
    assert!(preview.xray_json.contains("\"network\": \"quic\""));
}

#[tokio::test]
async fn real_dubhe_ech_config_check_and_run_healthz() {
    let Some(dubhe_bin) = require_dubhe_binary("real_dubhe_ech_config_check_and_run_healthz")
    else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let cert = generate_self_signed(
        &["ech.example.net".into(), "127.0.0.1".into()],
        30,
        tmp.path(),
    )
    .unwrap();
    let ech = dubhe_tui::crypto::generate_ech_keypair("ech.example.net")
        .expect("生成 RFC 9849 ECH 密钥对");

    let api_port = free_port();
    let vless_port = free_port();
    let api_token = "ech_e2e_api_token_0123456789abcdef".to_owned();
    let cfg_path = tmp.path().join("ech-vless.json");

    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "ech-real".into(),
            public_host: "ech.example.net".into(),
            group_name: "ECH".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: dubhe_bin.to_string_lossy().into_owned(),
            dubhe_config_path: cfg_path.to_string_lossy().into_owned(),
            dubhe_api_addr: format!("127.0.0.1:{api_port}"),
            dubhe_api_token: api_token.clone(),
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
            tag: "vless-tls-ech".into(),
            protocol: InboundProtocol::VlessTls,
            listen_ip: "127.0.0.1".into(),
            listen_port: vless_port,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some(cert.cert_path.to_string_lossy().into_owned()),
                tls_key_path: Some(cert.key_path.to_string_lossy().into_owned()),
                sni: Some("ech.example.net".into()),
                ech_public_name: Some(ech.public_name.clone()),
                ech_config: Some(ech.config_base64.clone()),
                ech_private_key: Some(ech.private_key_base64.clone()),
                ..Default::default()
            },
        })
        .unwrap();
    store
        .create_user(CreateUserRequest {
            username: "ech_user".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["ECH".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();

    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let users = store.list_users().unwrap();
    let compiled = compile_node_config(&node, &inbounds, &users, Timestamp::now().as_millisecond())
        .expect("编译 VLESS+TLS+ECH 配置成功");
    assert_eq!(
        compiled.config["inbounds"][0]["security"]["ech"]["config"],
        ech.config_base64
    );
    assert_eq!(
        compiled.config["inbounds"][0]["security"]["ech"]["private_key"],
        ech.private_key_base64
    );

    let rendered = serde_json::to_string_pretty(&compiled.config).unwrap();
    write_private_atomic(&cfg_path, rendered.as_bytes()).unwrap();

    let out = Command::new(&dubhe_bin)
        .args(["check", "-c"])
        .arg(&cfg_path)
        .output()
        .expect("调用 dubhe check");
    assert!(
        out.status.success(),
        "真实 dubhe check 校验 ECH 配置失败!\nstdout: {}\nstderr: {}\nconfig:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        rendered
    );

    let _child = ChildGuard(
        Command::new(&dubhe_bin)
            .args(["run", "-c"])
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动带 ECH 配置的真实 dubhe 进程失败"),
    );
    wait_health(&format!("http://127.0.0.1:{api_port}/healthz"), &api_token).await;
}
