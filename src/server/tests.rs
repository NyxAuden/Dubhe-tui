use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};

use crate::db::{DeploymentRecord, Store};
use crate::models::{
    CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundProtocol, UpdateUserRequest,
};
use crate::sync::SyncEngine;

use super::{
    AuditThrottle, ControlState, SubAnomalyDetector, SubRateLimiter, WebSessionStore,
    build_admin_router, build_subscription_router, build_subscription_router_with_web,
    extract_client_ip,
};

#[test]
fn client_ip_ignores_spoofed_forwarded_headers_from_public_peers() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.2.3.4, 203.0.113.9"),
    );
    headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));

    let public_peer: SocketAddr = "198.51.100.7:54321".parse().unwrap();
    assert_eq!(
        extract_client_ip(&headers, Some(public_peer)),
        "198.51.100.7"
    );

    let v4_mapped_public: SocketAddr = "[::ffff:198.51.100.7]:54321".parse().unwrap();
    assert_eq!(
        extract_client_ip(&headers, Some(v4_mapped_public)),
        "198.51.100.7"
    );

    // 回环反代下优先使用 X-Real-IP，不被最左侧伪造 X-Forwarded-For 覆盖
    let loopback_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    assert_eq!(
        extract_client_ip(&headers, Some(loopback_peer)),
        "203.0.113.9"
    );

    let loopback_v6: SocketAddr = "[::1]:54321".parse().unwrap();
    assert_eq!(
        extract_client_ip(&headers, Some(loopback_v6)),
        "203.0.113.9"
    );

    // 无 X-Real-IP 时取 X-Forwarded-For 最右侧非空项，忽略左侧伪造值
    let mut xff_only = HeaderMap::new();
    xff_only.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.2.3.4, 203.0.113.9, "),
    );
    assert_eq!(
        extract_client_ip(&xff_only, Some(loopback_peer)),
        "203.0.113.9"
    );
    assert_eq!(
        extract_client_ip(&xff_only, Some(public_peer)),
        "198.51.100.7"
    );
}

#[test]
fn admin_auth_limiter_blocks_after_threshold() {
    let limiter = SubRateLimiter::new(3, Duration::from_secs(60));
    assert!(!limiter.is_blocked("198.51.100.2"));
    limiter.record_failure("198.51.100.2");
    limiter.record_failure("198.51.100.2");
    assert!(!limiter.is_blocked("198.51.100.2"));
    limiter.record_failure("198.51.100.2");
    assert!(limiter.is_blocked("198.51.100.2"));
}

#[test]
fn web_session_store_lifecycle_and_revocation() {
    let store = WebSessionStore::default();
    assert!(!store.validate_and_touch(""));
    assert!(!store.validate_and_touch("nonexistent"));
    let sid = store.create();
    assert!(sid.len() >= 32);
    assert!(store.validate_and_touch(&sid));
    store.revoke(&sid);
    assert!(!store.validate_and_touch(&sid));
}

#[test]
fn update_user_request_distinguishes_null_vs_omitted_double_option() {
    let omitted: UpdateUserRequest = serde_json::from_str(r#"{"note":"hi"}"#).unwrap();
    assert!(omitted.expires_at_ms.is_none());
    assert!(omitted.reset_day.is_none());

    let cleared: UpdateUserRequest =
        serde_json::from_str(r#"{"expires_at_ms":null,"reset_day":null}"#).unwrap();
    assert_eq!(cleared.expires_at_ms, Some(None));
    assert_eq!(cleared.reset_day, Some(None));

    let set_val: UpdateUserRequest =
        serde_json::from_str(r#"{"expires_at_ms":1799999999000,"reset_day":22}"#).unwrap();
    assert_eq!(set_val.expires_at_ms, Some(Some(1_799_999_999_000)));
    assert_eq!(set_val.reset_day, Some(Some(22)));
}

async fn send_in_memory_http(
    router: Router,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, HashMap<String, String>, String) {
    send_in_memory_http_from(
        router,
        "203.0.113.42:40000".parse().unwrap(),
        method,
        path,
        extra_headers,
        body,
    )
    .await
}

async fn send_in_memory_http_from(
    router: Router,
    peer: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, HashMap<String, String>, String) {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as HyperBuilder;
    use hyper_util::service::TowerToHyperService;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut client_io, server_io) = tokio::io::duplex(65_536);
    let conn_router = router.layer(axum::middleware::from_fn(
        move |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            req.extensions_mut().insert(ConnectInfo(peer));
            next.run(req).await
        },
    ));
    let srv = tokio::spawn(async move {
        let service = TowerToHyperService::new(conn_router);
        let _ = HyperBuilder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });

    let payload = body.unwrap_or("");
    let mut raw_req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        raw_req.push_str(&format!("{k}: {v}\r\n"));
    }
    raw_req.push_str("\r\n");
    raw_req.push_str(payload);

    client_io.write_all(raw_req.as_bytes()).await.unwrap();
    client_io.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    client_io.read_to_end(&mut raw_resp).await.unwrap();
    let _ = srv.await;

    let text = String::from_utf8_lossy(&raw_resp).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (status, headers, resp_body.to_owned())
}

#[tokio::test]
async fn hidden_web_mount_preserves_stealth_404_and_enforces_csrf_and_cookie_auth() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(&tmp.path().join("test.db")).unwrap();
    let sync = SyncEngine::new(store.clone());
    let token = "SuperSecretAdminToken123456";
    let state = ControlState::new(store, sync, token.to_owned());

    let router = build_subscription_router_with_web(state, Some("p/x9k2m7p4q8"), true);

    // 1. 隐身校验：非隐藏路径统一中性 404
    for p in [
        "/",
        "/admin",
        "/login",
        "/api/v1/health",
        "/p/wrongpath999/",
    ] {
        let (status, _, body) = send_in_memory_http(router.clone(), "GET", p, &[], None).await;
        assert_eq!(status, 404, "path {p} must 404");
        assert_eq!(body, "404 page not found\n");
    }

    // 2. 隐藏路径无尾斜杠自动 308 补齐
    let (status, headers, _) =
        send_in_memory_http(router.clone(), "GET", "/p/x9k2m7p4q8", &[], None).await;
    assert_eq!(status, 308);
    assert_eq!(
        headers.get("location").map(String::as_str),
        Some("/p/x9k2m7p4q8/")
    );

    // 3. 隐藏路径入口与静态资源返回 200 且附带严格安全响应头
    let (status, headers, body) =
        send_in_memory_http(router.clone(), "GET", "/p/x9k2m7p4q8/", &[], None).await;
    assert_eq!(status, 200);
    assert!(headers.contains_key("content-security-policy"));
    assert!(body.contains("Dubhe Console"));

    let (status, headers, body) = send_in_memory_http(
        router.clone(),
        "GET",
        "/p/x9k2m7p4q8/assets/js/core.js",
        &[],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        headers
            .get("content-type")
            .is_some_and(|v| v.starts_with("application/javascript"))
    );
    assert!(body.contains("dubhe-web"));

    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "GET",
        "/p/x9k2m7p4q8/assets/js/nonexistent.js",
        &[],
        None,
    )
    .await;
    assert_eq!(status, 404);

    // 4. CSRF 拦截：不带 X-Requested-With 的非 Bearer 变更请求返回 403
    let login_json = serde_json::to_string(&json!({ "token": token })).unwrap();
    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "POST",
        "/p/x9k2m7p4q8/api/v1/auth/login",
        &[("Content-Type", "application/json")],
        Some(&login_json),
    )
    .await;
    assert_eq!(status, 403);

    // 5. 错误 Token 返回 401
    let bad_json = serde_json::to_string(&json!({ "token": "wrong-token" })).unwrap();
    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "POST",
        "/p/x9k2m7p4q8/api/v1/auth/login",
        &[
            ("Content-Type", "application/json"),
            ("X-Requested-With", "dubhe-web"),
        ],
        Some(&bad_json),
    )
    .await;
    assert_eq!(status, 401);

    // 6. 正确登录下发 HttpOnly + SameSite=Strict + Secure + 隔离 Path Cookie
    let (status, headers, _) = send_in_memory_http(
        router.clone(),
        "POST",
        "/p/x9k2m7p4q8/api/v1/auth/login",
        &[
            ("Content-Type", "application/json"),
            ("X-Requested-With", "dubhe-web"),
        ],
        Some(&login_json),
    )
    .await;
    assert_eq!(status, 200);
    let set_cookie = headers.get("set-cookie").unwrap().clone();
    assert!(set_cookie.contains("dubhe_session="));
    assert!(set_cookie.contains("Path=/p/x9k2m7p4q8/"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Secure"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    // 7. Cookie 可访问管理接口与 SVG 二维码接口（含 nosniff 与 sandbox CSP）
    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "GET",
        "/p/x9k2m7p4q8/api/v1/health",
        &[("Cookie", &cookie_pair)],
        None,
    )
    .await;
    assert_eq!(status, 200);

    // 显式携带错误 Bearer 时不得降级回退到 Cookie 会话
    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "GET",
        "/p/x9k2m7p4q8/api/v1/health",
        &[
            ("Authorization", "Bearer wrong-token"),
            ("Cookie", &cookie_pair),
        ],
        None,
    )
    .await;
    assert_eq!(status, 401);

    // /auth/session 仅校验浏览器会话 Cookie，不接受 Bearer（防无状态 GET 爆破）
    let (status, _, sess_bearer_body) = send_in_memory_http(
        router.clone(),
        "GET",
        "/p/x9k2m7p4q8/api/v1/auth/session",
        &[("Authorization", &format!("Bearer {token}"))],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(sess_bearer_body.contains("false"));

    let (status, qr_headers, qr_body) = send_in_memory_http(
        router.clone(),
        "GET",
        "/p/x9k2m7p4q8/api/v1/qr.svg?text=https://example.com",
        &[("Cookie", &cookie_pair)],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        qr_headers.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        qr_headers
            .get("content-security-policy")
            .map(String::as_str),
        Some("default-src 'none'; sandbox")
    );
    assert!(qr_body.contains("<svg") && qr_body.contains("<path"));

    // 8. Bearer 模式保持向后兼容（TUI/CLI 无需 X-Requested-With）
    let bearer = format!("Bearer {token}");
    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "POST",
        "/p/x9k2m7p4q8/api/v1/inbounds/keygen",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 200);

    // 9. 登出后 Cookie 立即失效
    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "POST",
        "/p/x9k2m7p4q8/api/v1/auth/logout",
        &[("X-Requested-With", "dubhe-web"), ("Cookie", &cookie_pair)],
        None,
    )
    .await;
    assert_eq!(status, 200);

    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "GET",
        "/p/x9k2m7p4q8/api/v1/health",
        &[("Cookie", &cookie_pair)],
        None,
    )
    .await;
    assert_eq!(status, 401);
}

#[test]
fn sub_anomaly_detector_triggers_once_and_respects_window_and_reset() {
    let detector = SubAnomalyDetector::new(5, Duration::from_secs(900), Duration::from_secs(900));
    let t0 = Instant::now();

    // 空值或 unknown 不计入不同 IP
    assert_eq!(detector.record_at(1, "", t0), None);
    assert_eq!(detector.record_at(1, "unknown", t0), None);

    // 前 4 个不同 IP 及重复 IP 不触发告警
    for ip in ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"] {
        assert_eq!(detector.record_at(1, ip, t0), None);
    }
    assert_eq!(
        detector.record_at(1, "203.0.113.1", t0 + Duration::from_secs(10)),
        None
    );

    // 第 5 个不同 IP 首次触发，返回窗口内不同 IP 计数
    assert_eq!(
        detector.record_at(1, "203.0.113.5", t0 + Duration::from_secs(20)),
        Some(5)
    );

    // 冷却期内第 6 个不同 IP 不重复刷告警
    assert_eq!(
        detector.record_at(1, "203.0.113.6", t0 + Duration::from_secs(30)),
        None
    );

    // 超过滑动窗口后旧记录失效，单个新 IP 不触发
    assert_eq!(
        detector.record_at(1, "198.51.100.1", t0 + Duration::from_secs(1000)),
        None
    );

    // 轮换 token 后清空窗口
    let t2 = t0 + Duration::from_secs(1010);
    for ip in ["198.51.100.2", "198.51.100.3", "198.51.100.4"] {
        assert_eq!(detector.record_at(1, ip, t2), None);
    }
    detector.reset_user(1);
    assert_eq!(detector.record_at(1, "198.51.100.5", t2), None);
}

#[tokio::test]
async fn subscription_endpoint_emits_leak_audit_event_and_clash_legacy_compat() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(&tmp.path().join("test.db")).unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "us-test".into(),
            public_host: "us.example.com".into(),
            group_name: "US".into(),
            mode: crate::models::NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/etc/dubhe/config.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "test_admin_token_123456".into(),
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
            tag: "snell-v6".into(),
            protocol: InboundProtocol::Snell,
            listen_ip: "::".into(),
            listen_port: 6160,
            public_port: None,
            enabled: true,
            params: crate::models::InboundParams {
                snell_version: Some(6),
                snell_mode: Some("mix".into()),
                ..Default::default()
            },
        })
        .unwrap();
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-ech".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "::".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: crate::models::InboundParams {
                tls_cert_path: Some("/etc/dubhe/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/key.pem".into()),
                sni: Some("us.example.com".into()),
                ech_public_name: Some("cloudflare-ech.com".into()),
                ..Default::default()
            },
        })
        .unwrap();
    let user = store
        .create_user(CreateUserRequest {
            username: "leaktest".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["US".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();

    let sync = SyncEngine::new(store.clone());
    let state = ControlState::new(store.clone(), sync, "SuperSecretAdminToken123456".into());
    let router = build_subscription_router_with_web(state, None, false);

    // 1. 默认 Clash 订阅包含 Snell v6 与 ECH
    let (status, _, normal_body) = send_in_memory_http_from(
        router.clone(),
        "203.0.113.1:40001".parse().unwrap(),
        "GET",
        &format!("/sub/{}?format=clash", user.sub_token),
        &[],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(normal_body.contains("type: snell"));
    assert!(normal_body.contains("ech-opts:"));

    // 2. ?format=clash&compat=legacy 跳过 Snell v6 并剔除 ech-opts，保留 Hy2 节点
    let (status, _, legacy_body) = send_in_memory_http_from(
        router.clone(),
        "203.0.113.2:40002".parse().unwrap(),
        "GET",
        &format!("/sub/{}?format=clash&compat=legacy", user.sub_token),
        &[],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(!legacy_body.contains("type: snell"));
    assert!(!legacy_body.contains("ech-opts:"));
    assert!(legacy_body.contains("type: hysteria2"));

    // 3. 继续使用第 3、4、5、6 个不同 IP 拉取，仅写入 1 条 sub_leak 警告审计事件
    for peer in [
        "203.0.113.3:40003",
        "203.0.113.4:40004",
        "203.0.113.5:40005",
        "203.0.113.6:40006",
    ] {
        let (status, _, _) = send_in_memory_http_from(
            router.clone(),
            peer.parse().unwrap(),
            "GET",
            &format!("/sub/{}?format=clash", user.sub_token),
            &[],
            None,
        )
        .await;
        assert_eq!(status, 200);
    }
    let leak_events: Vec<_> = store
        .list_events(50)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "sub_leak")
        .collect();
    assert_eq!(leak_events.len(), 1);
    assert_eq!(leak_events[0].level, "warn");
    assert!(leak_events[0].message.contains("leaktest"));
    assert!(leak_events[0].message.contains("5 个不同 IP"));
}

#[tokio::test]
async fn api_redacts_secrets_and_preserves_tokens_on_empty_update() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(&tmp.path().join("test.db")).unwrap();
    let dubhe_secret = "dubhe-secret-token-abcdef123456";
    let agent_secret = "agent-secret-token-xyz789";
    let node = store
        .create_node(CreateNodeRequest {
            name: "hk-agent".into(),
            public_host: "hk.example.com".into(),
            group_name: "HK".into(),
            mode: crate::models::NodeMode::Agent,
            enabled: true,
            traffic_multiplier: 2.0,
            quota_bytes: Some(500 * 1024 * 1024 * 1024),
            reset_day: Some(Some(1)),
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/etc/dubhe/config.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: dubhe_secret.into(),
            dubhe_pid_file: None,
            agent_url: Some("https://hk.example.com:9191".into()),
            agent_token: Some(agent_secret.into()),
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let user = store
        .create_user(CreateUserRequest {
            username: "alice".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["HK".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    assert!(!user.wg_private_key.is_empty());

    let sync = SyncEngine::new(store.clone());
    let admin_token = "SuperSecretAdminToken123456";
    let bearer = format!("Bearer {admin_token}");
    let state = ControlState::new(store.clone(), sync, admin_token.into());
    let router = build_admin_router(state);

    // 1. overview / nodes / users 均不得回传 dubhe_api_token、agent_token、wg_private_key 明文。
    for path in ["/api/v1/overview", "/api/v1/nodes", "/api/v1/users"] {
        let (status, _, body) = send_in_memory_http(
            router.clone(),
            "GET",
            path,
            &[("Authorization", &bearer)],
            None,
        )
        .await;
        assert_eq!(status, 200, "path {path} should succeed");
        assert!(
            !body.contains(dubhe_secret),
            "{path} leaked dubhe_api_token"
        );
        assert!(!body.contains(agent_secret), "{path} leaked agent_token");
        assert!(
            !body.contains(&user.wg_private_key),
            "{path} leaked wg_private_key"
        );
    }

    let (_, _, nodes_body) = send_in_memory_http(
        router.clone(),
        "GET",
        "/api/v1/nodes",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    let nodes_json: Value = serde_json::from_str(&nodes_body).unwrap();
    assert_eq!(nodes_json[0]["dubhe_api_token"], json!(""));
    assert!(nodes_json[0]["agent_token"].is_null());

    let (_, _, users_body) = send_in_memory_http(
        router.clone(),
        "GET",
        "/api/v1/users",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    let users_json: Value = serde_json::from_str(&users_body).unwrap();
    assert_eq!(users_json[0]["wg_private_key"], json!(""));

    // 2. 编辑节点时留空 dubhe_api_token / agent_token: null，数据库原值保持不变，响应仍脱敏。
    let update_payload = serde_json::to_string(&json!({
        "name": "hk-agent-updated",
        "public_host": "hk.example.com",
        "group_name": "HK",
        "mode": "agent",
        "enabled": true,
        "traffic_multiplier": 2.0,
        "quota_bytes": 500_i64 * 1024 * 1024 * 1024,
        "reset_day": 1,
        "dubhe_bin": "dubhe",
        "dubhe_config_path": "/etc/dubhe/config.json",
        "dubhe_api_addr": "127.0.0.1:9090",
        "dubhe_api_token": "",
        "dubhe_pid_file": null,
        "agent_url": "https://hk.example.com:9191",
        "agent_token": null,
        "agent_ca_cert": null,
        "extra_config": {}
    }))
    .unwrap();
    let (status, _, upd_body) = send_in_memory_http(
        router.clone(),
        "PUT",
        &format!("/api/v1/nodes/{}", node.id),
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        Some(&update_payload),
    )
    .await;
    assert_eq!(status, 200);
    assert!(!upd_body.contains(dubhe_secret));
    assert!(!upd_body.contains(agent_secret));

    let stored = store.get_node(node.id).unwrap().unwrap();
    assert_eq!(stored.name, "hk-agent-updated");
    assert_eq!(stored.dubhe_api_token, dubhe_secret);
    assert_eq!(stored.agent_token.as_deref(), Some(agent_secret));

    // 3. POST /api/v1/nodes 创建时一次性返回 dubhe_api_token，但仍脱敏 agent_token；
    //    后续 GET /api/v1/overview 与 GET /api/v1/nodes 两者均脱敏。
    let new_dubhe_secret = "new-node-dubhe-secret-123456";
    let new_agent_secret = "new-node-agent-secret-654321";
    let create_payload = serde_json::to_string(&json!({
        "name": "sg-agent-created",
        "public_host": "sg.example.com",
        "group_name": "SG",
        "mode": "agent",
        "enabled": true,
        "traffic_multiplier": 1.0,
        "dubhe_bin": "dubhe",
        "dubhe_config_path": "/etc/dubhe/config.json",
        "dubhe_api_addr": "127.0.0.1:9091",
        "dubhe_api_token": new_dubhe_secret,
        "agent_url": "https://sg.example.com:9191",
        "agent_token": new_agent_secret
    }))
    .unwrap();
    let (status, _, create_body) = send_in_memory_http(
        router.clone(),
        "POST",
        "/api/v1/nodes",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        Some(&create_payload),
    )
    .await;
    assert_eq!(status, 200);
    let created_json: Value = serde_json::from_str(&create_body).unwrap();
    assert_eq!(created_json["dubhe_api_token"], json!(new_dubhe_secret));
    assert!(created_json["agent_token"].is_null());
    assert!(!create_body.contains(new_agent_secret));

    for path in ["/api/v1/overview", "/api/v1/nodes"] {
        let (status, _, body) = send_in_memory_http(
            router.clone(),
            "GET",
            path,
            &[("Authorization", &bearer)],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert!(
            !body.contains(new_dubhe_secret),
            "{path} leaked newly created dubhe_api_token"
        );
        assert!(
            !body.contains(new_agent_secret),
            "{path} leaked newly created agent_token"
        );
    }

    // 4. 部署历史 API 必须递归脱敏 config_json（含 previous_private_key / client_key），
    //    同时保留数据库内原始快照供 rollback_node 使用；损坏 JSON 统一返回 "[REDACTED]"。
    let dep_token = "dep-api-token-plain-secret";
    let dep_password = "dep-password-plain-secret";
    let dep_priv = "dep-private-key-plain-secret";
    let dep_prev_priv = "dep-prev-private-key-plain-secret";
    let dep_client_key = "dep-client-key-plain-secret";
    let dep_uuid = "11111111-2222-4333-8444-555555555555";
    let raw_snapshot = serde_json::to_string(&json!({
        "admin": { "token": dep_token },
        "inbounds": [{
            "tls": {
                "private_key": dep_priv,
                "previous_private_key": dep_prev_priv
            },
            "users": [{
                "password": dep_password,
                "uuid": dep_uuid,
                "client_key": dep_client_key
            }]
        }]
    }))
    .unwrap();
    store
        .record_node_deployment(
            node.id,
            DeploymentRecord {
                deployment_id: "dep-redact-001",
                business_hash: "hash-001",
                mode: "hot",
                result: "applied",
                active_users: 1,
                config_json: &raw_snapshot,
                message: "ok",
            },
        )
        .unwrap();
    store
        .record_node_deployment(
            node.id,
            DeploymentRecord {
                deployment_id: "dep-corrupt-002",
                business_hash: "hash-002",
                mode: "hot",
                result: "applied",
                active_users: 0,
                config_json: "{not-valid-json secret-leak-check",
                message: "corrupt",
            },
        )
        .unwrap();

    let (status, _, deps_body) = send_in_memory_http(
        router,
        "GET",
        &format!("/api/v1/nodes/{}/deployments", node.id),
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 200);
    for secret in [
        dep_token,
        dep_password,
        dep_priv,
        dep_prev_priv,
        dep_client_key,
        dep_uuid,
        "secret-leak-check",
    ] {
        assert!(
            !deps_body.contains(secret),
            "deployments API leaked secret: {secret}"
        );
    }
    let deps_json: Value = serde_json::from_str(&deps_body).unwrap();
    let arr = deps_json.as_array().unwrap();
    let valid_dep = arr
        .iter()
        .find(|d| d["deployment_id"] == "dep-redact-001")
        .unwrap();
    let parsed_cfg: Value =
        serde_json::from_str(valid_dep["config_json"].as_str().unwrap()).unwrap();
    assert_eq!(parsed_cfg["admin"]["token"], json!("[REDACTED]"));
    assert_eq!(
        parsed_cfg["inbounds"][0]["tls"]["private_key"],
        json!("[REDACTED]")
    );
    assert_eq!(
        parsed_cfg["inbounds"][0]["tls"]["previous_private_key"],
        json!("[REDACTED]")
    );
    assert_eq!(
        parsed_cfg["inbounds"][0]["users"][0]["password"],
        json!("[REDACTED]")
    );
    assert_eq!(
        parsed_cfg["inbounds"][0]["users"][0]["uuid"],
        json!("[REDACTED]")
    );
    assert_eq!(
        parsed_cfg["inbounds"][0]["users"][0]["client_key"],
        json!("[REDACTED]")
    );

    let corrupt_dep = arr
        .iter()
        .find(|d| d["deployment_id"] == "dep-corrupt-002")
        .unwrap();
    assert_eq!(corrupt_dep["config_json"], json!("[REDACTED]"));

    // 数据库内原样保留未脱敏快照，确保回滚可用。
    let stored_dep = store
        .get_node_deployment(node.id, "dep-redact-001")
        .unwrap()
        .unwrap();
    assert!(stored_dep.config_json.contains(dep_token));
    assert!(stored_dep.config_json.contains(dep_priv));
    assert!(stored_dep.config_json.contains(dep_prev_priv));
    assert!(stored_dep.config_json.contains(dep_client_key));
    assert!(stored_dep.config_json.contains(dep_uuid));
}

#[tokio::test]
async fn sub_not_found_audit_throttles_repeated_404_per_ip() {
    let store = Store::open_in_memory().unwrap();
    let alice = store
        .create_user(CreateUserRequest {
            username: "alice".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let sync = SyncEngine::new(store.clone());
    let state = ControlState::new(store.clone(), sync, "SuperSecretAdminToken123456".into());
    let router = build_subscription_router(state);

    // 先写入 1 条合法订阅拉取日志
    let (ok_status, _, _) = send_in_memory_http_from(
        router.clone(),
        "198.51.100.10:50000".parse().unwrap(),
        "GET",
        &format!("/sub/{}", alice.sub_token),
        &[],
        None,
    )
    .await;
    assert_eq!(ok_status, 200);

    // 同一扫描器 IP 连续探测 5 个未知 Token
    let scanner_peer: SocketAddr = "203.0.113.77:50001".parse().unwrap();
    for i in 0..5 {
        let (status, _, _) = send_in_memory_http_from(
            router.clone(),
            scanner_peer,
            "GET",
            &format!("/sub/nonexistent-token-{i}"),
            &[],
            None,
        )
        .await;
        assert_eq!(status, 404);
    }

    // 审计日志中应只有 1 条合法 200 记录 + 1 条来自扫描器 IP 的 404 记录
    let logs = store.list_sub_access_logs(None, 20).unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(
        logs.iter()
            .filter(|l| l.status_code == 404 && l.client_ip == "203.0.113.77")
            .count(),
        1
    );
    assert_eq!(
        logs.iter()
            .filter(|l| l.status_code == 200 && l.username == "alice")
            .count(),
        1
    );
}

#[test]
fn audit_throttle_caps_entries_at_limit() {
    let throttle = AuditThrottle::new(Duration::from_secs(60), 2);
    assert!(throttle.should_log("192.0.2.1"));
    assert!(!throttle.should_log("192.0.2.1"));
    assert!(throttle.should_log("192.0.2.2"));
    assert!(
        !throttle.should_log("192.0.2.3"),
        "map full within active window should reject new entries"
    );
}

#[tokio::test]
async fn meta_protocols_endpoint_requires_auth_and_returns_all_19_specs() {
    let store = Store::open_in_memory().unwrap();
    let sync = SyncEngine::new(store.clone());
    let token = "SuperSecretAdminToken123456";
    let state = ControlState::new(store, sync, token.into());
    let router = build_admin_router(state);

    let (unauth_status, _, _) =
        send_in_memory_http(router.clone(), "GET", "/api/v1/meta/protocols", &[], None).await;
    assert_eq!(unauth_status, 401);

    let bearer = format!("Bearer {token}");
    let (status, _, body) = send_in_memory_http(
        router,
        "GET",
        "/api/v1/meta/protocols",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 200);
    let specs: Vec<Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(specs.len(), 19);
    assert!(specs.iter().any(|s| s["id"] == "trusttunnel"));
    assert!(specs.iter().any(|s| s["id"] == "sudoku"));
    let tt = specs.iter().find(|s| s["id"] == "trusttunnel").unwrap();
    assert_eq!(tt["supports_ech"], json!(true));
    assert_eq!(tt["supports_ktls"], json!(true));
    assert_eq!(tt["tls_mode"], json!("required"));
    let sudoku = specs.iter().find(|s| s["id"] == "sudoku").unwrap();
    assert_eq!(sudoku["supports_ech"], json!(false));
    assert_eq!(sudoku["supports_fallbacks"], json!(true));
    assert_eq!(sudoku["tls_mode"], json!("optional"));
}

#[tokio::test]
async fn subscription_returns_503_instead_of_empty_200_on_db_context_error() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("sub_err.db");
    let store = Store::open(&db_path).unwrap();
    let alice = store
        .create_user(CreateUserRequest {
            username: "alice".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let sync = SyncEngine::new(store.clone());
    let state = ControlState::new(store, sync, "SuperSecretAdminToken123456".into());
    let router = build_subscription_router(state);

    // 模拟 SQLite 结构/读取故障：删除 nodes 表，使令牌校验仍通过但上下文读取失败。
    let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
    raw_conn
        .execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE nodes;")
        .unwrap();
    drop(raw_conn);

    let (status, _, body) = send_in_memory_http(
        router,
        "GET",
        &format!("/sub/{}?format=clash", alice.sub_token),
        &[],
        None,
    )
    .await;
    assert_eq!(status, 503);
    assert!(body.contains("temporarily unavailable"));
}

#[tokio::test]
async fn api_sync_all_nodes_returns_502_when_any_enabled_node_fails() {
    let store = Store::open_in_memory().unwrap();
    store
        .create_node(CreateNodeRequest {
            name: "unreachable-node".into(),
            public_host: "down.example.com".into(),
            group_name: "down".into(),
            mode: crate::models::NodeMode::Agent,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: String::new(),
            dubhe_config_path: String::new(),
            dubhe_api_addr: String::new(),
            dubhe_api_token: String::new(),
            dubhe_pid_file: None,
            agent_url: Some("http://127.0.0.1:1".into()),
            agent_token: Some("tok-down".into()),
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let sync = SyncEngine::new(store.clone());
    let token = "SuperSecretAdminToken123456";
    let state = ControlState::new(store, sync, token.into());
    let router = build_admin_router(state);
    let bearer = format!("Bearer {token}");

    let (status, _, body) = send_in_memory_http(
        router,
        "POST",
        "/api/v1/nodes/sync-all",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 502);
    let payload: Value = serde_json::from_str(&body).unwrap();
    assert!(
        payload["error"]
            .as_str()
            .is_some_and(|e| e.contains("unreachable-node")),
        "expected error mentioning failed node, got: {body}"
    );
}

#[tokio::test]
async fn post_qr_svg_enforces_csrf_and_returns_sandboxed_svg() {
    let store = Store::open_in_memory().unwrap();
    let sync = SyncEngine::new(store.clone());
    let token = "SuperSecretAdminToken123456";
    let state = ControlState::new(store, sync, token.into());
    let router = build_admin_router(state);

    let payload =
        serde_json::to_string(&json!({ "text": "https://sub.example.com/sub/secret-tok" }))
            .unwrap();

    // Missing CSRF header without Bearer -> 403
    let (status, _, _) = send_in_memory_http(
        router.clone(),
        "POST",
        "/api/v1/qr.svg",
        &[("Content-Type", "application/json")],
        Some(&payload),
    )
    .await;
    assert_eq!(status, 403);

    // Bearer auth succeeds with security headers
    let bearer = format!("Bearer {token}");
    let (status, headers, body) = send_in_memory_http(
        router.clone(),
        "POST",
        "/api/v1/qr.svg",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        Some(&payload),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("image/svg+xml; charset=utf-8")
    );
    assert_eq!(
        headers.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("content-security-policy").map(String::as_str),
        Some("default-src 'none'; sandbox")
    );
    assert_eq!(
        headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    assert!(body.contains("<svg") && body.contains("<path"));
}

#[tokio::test]
async fn preview_node_config_redacts_secrets_and_keygen_matches_ech_domain() {
    let store = Store::open_in_memory().unwrap();
    let api_secret = "node-preview-api-secret-987654321";
    let node = store
        .create_node(CreateNodeRequest {
            name: "preview-redact".into(),
            public_host: "preview.example.com".into(),
            group_name: "PR".into(),
            mode: crate::models::NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/etc/dubhe/config.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: api_secret.into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let ech = crate::crypto::generate_ech_keypair("ech.example.net").unwrap();
    let ib = store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-tls-ech".into(),
            protocol: InboundProtocol::VlessTls,
            listen_ip: "127.0.0.1".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: crate::models::InboundParams {
                tls_cert_path: Some("/etc/dubhe/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/key.pem".into()),
                sni: Some("preview.example.com".into()),
                ech_public_name: Some("ech.example.net".into()),
                ech_config: Some(ech.config_base64),
                ech_private_key: Some(ech.private_key_base64.clone()),
                ..Default::default()
            },
        })
        .unwrap();
    let user = store
        .create_user(CreateUserRequest {
            username: "charlie".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["PR".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();

    let sync = SyncEngine::new(store.clone());
    let token = "SuperSecretAdminToken123456";
    let bearer = format!("Bearer {token}");
    let state = ControlState::new(store, sync, token.into());
    let router = build_admin_router(state);

    let (status, _, body) = send_in_memory_http(
        router.clone(),
        "GET",
        &format!("/api/v1/nodes/{}/config", node.id),
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 200);
    for secret in [
        api_secret,
        &user.uuid,
        &user.password,
        &ech.private_key_base64,
        ib.params.ech_private_key.as_deref().unwrap(),
    ] {
        assert!(
            !body.contains(secret),
            "preview config leaked secret: {secret}"
        );
    }
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["config"]["api"]["token"], json!("[REDACTED]"));
    assert_eq!(
        parsed["config"]["inbounds"][0]["security"]["ech"]["private_key"],
        json!("[REDACTED]")
    );
    assert_eq!(
        parsed["config"]["inbounds"][0]["users"][0]["uuid"],
        json!("[REDACTED]")
    );

    // keygen default uses ech.example.net (not cloudflare-ech.com) and matches HTTPS RR domain
    let (status, _, kg_default) = send_in_memory_http(
        router.clone(),
        "POST",
        "/api/v1/inbounds/keygen",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 200);
    let kg: Value = serde_json::from_str(&kg_default).unwrap();
    assert_eq!(kg["ech_public_name"], json!("ech.example.net"));
    assert!(
        kg["ech_https_rr"]
            .as_str()
            .is_some_and(|s| s.starts_with("ech.example.net. 300 IN HTTPS 1 . ech="))
    );

    // keygen custom public_name matches HTTPS RR
    let (status, _, kg_custom) = send_in_memory_http(
        router.clone(),
        "POST",
        "/api/v1/inbounds/keygen?public_name=cdn.my-domain.org",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 200);
    let kgc: Value = serde_json::from_str(&kg_custom).unwrap();
    assert_eq!(kgc["ech_public_name"], json!("cdn.my-domain.org"));
    assert!(
        kgc["ech_https_rr"]
            .as_str()
            .is_some_and(|s| s.starts_with("cdn.my-domain.org. 300 IN HTTPS 1 . ech="))
    );

    // keygen rejects invalid DNS public_name
    let (status, _, _) = send_in_memory_http(
        router,
        "POST",
        "/api/v1/inbounds/keygen?public_name=127.0.0.1",
        &[("Authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, 400);
}

#[test]
fn internal_err_sanitizes_http_message() {
    let (status, axum::Json(body)) =
        super::internal_err(anyhow::anyhow!("sqlite path /secret/panel.db corrupt"));
    assert_eq!(status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, json!({ "error": "internal server error" }));
}
