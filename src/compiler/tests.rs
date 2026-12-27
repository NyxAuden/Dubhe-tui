use super::*;
use crate::db::Store;
use crate::models::{
    CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundParams, NodeExtraConfig,
    NodeMode,
};

#[test]
fn compiler_hash_is_stable_and_handles_zero_and_active_users() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "local".into(),
            public_host: "1.2.3.4".into(),
            group_name: "default".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/c.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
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
    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let now = jiff::Timestamp::now().as_millisecond();

    let c1 = compile_node_config(&node, &inbounds, &[], now).unwrap();
    let c2 = compile_node_config(&node, &inbounds, &[], now).unwrap();
    assert_eq!(c1.business_hash, c2.business_hash);
    assert_ne!(c1.deployment_id, c2.deployment_id);
    assert_eq!(
        c1.config["inbounds"][0]["users"][0]["name"],
        "__dubhe_locked__"
    );

    let _alice = store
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
    let users = store.list_users().unwrap();
    let c3 = compile_node_config(&node, &inbounds, &users, now).unwrap();
    assert_ne!(c3.business_hash, c1.business_hash);
    assert_eq!(c3.active_usernames, vec!["alice"]);
    assert_eq!(c3.config["inbounds"][0]["users"][0]["name"], "alice");
}

#[test]
fn compiler_emits_all_new_protocols_transports_and_node_extras() {
    let store = Store::open_in_memory().unwrap();
    let extras = NodeExtraConfig {
        outbounds: vec![json!({ "tag": "block", "type": "reject" })],
        route: Some(json!({
            "default": "direct",
            "rules": [{ "ip_is_private": true, "outbound": "block" }]
        })),
        dns: Some(json!({ "servers": ["1.1.1.1:53"] })),
        sniffing: Some(json!({ "enabled": true, "dest_override": ["tls", "http"] })),
        limits: Some(json!({ "max_connections": 2048 })),
        services: vec![],
        geo: None,
    };
    let node = store
        .create_node(CreateNodeRequest {
            name: "full-node".into(),
            public_host: "node.example.com".into(),
            group_name: "default".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/full.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: Some(extras),
        })
        .unwrap();
    let _alice = store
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

    // NW3 (with grade + cipher)
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "nw3-in".into(),
            protocol: InboundProtocol::Nw3,
            listen_ip: "0.0.0.0".into(),
            listen_port: 2000,
            public_port: None,
            enabled: true,
            params: InboundParams {
                nw3_grade: Some("core".into()),
                nw3_cipher: Some("aes".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // Snell v6
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "snell-in".into(),
            protocol: InboundProtocol::Snell,
            listen_ip: "0.0.0.0".into(),
            listen_port: 6160,
            public_port: None,
            enabled: true,
            params: InboundParams {
                snell_version: Some(6),
                snell_mode: Some("default".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // VLESS + XHTTP + TLS + kTLS + PROXY protocol
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-xhttp".into(),
            protocol: InboundProtocol::VlessTls,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/cert.pem".into()),
                tls_key_path: Some("/tmp/key.pem".into()),
                tls_kernel_tx: true,
                tls_kernel_rx: true,
                transport_type: Some("xhttp".into()),
                xhttp_path: Some("/xh".into()),
                xhttp_mode: Some("stream-up".into()),
                proxy_protocol_trusted: vec!["127.0.0.1/32".into()],
                ..Default::default()
            },
        })
        .unwrap();
    // Hysteria2 带宽方向：客户端 up=100 / down=500 -> 服务端 up_mbps(TX)=500 / down_mbps(RX)=100
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-brutal".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8445,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/cert.pem".into()),
                tls_key_path: Some("/tmp/key.pem".into()),
                up_mbps: Some(100),
                down_mbps: Some(500),
                congestion_control: Some("bbr".into()),
                bbr_profile: Some("aggressive".into()),
                ..Default::default()
            },
        })
        .unwrap();

    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let users = store.list_users().unwrap();
    let compiled = compile_node_config(
        &node,
        &inbounds,
        &users,
        jiff::Timestamp::now().as_millisecond(),
    )
    .unwrap();

    // 验证 node extras 完整注入且自动保留 direct 出站
    assert_eq!(compiled.config["outbounds"][0]["tag"], "direct");
    assert_eq!(compiled.config["outbounds"][1]["tag"], "block");
    assert_eq!(compiled.config["dns"]["servers"][0], "1.1.1.1:53");
    assert_eq!(compiled.config["sniffing"]["enabled"], true);
    assert_eq!(compiled.config["limits"]["max_connections"], 2048);

    // 验证 NW3 / Snell / VLESS+XHTTP
    let nw3 = &compiled.config["inbounds"][0];
    assert_eq!(nw3["type"], "nw3");
    assert_eq!(nw3["grade"], "core");
    assert_eq!(nw3["cipher"], "aes");

    let snell = &compiled.config["inbounds"][1];
    assert_eq!(snell["type"], "snell");
    assert_eq!(snell["version"], 6);
    assert_eq!(snell["users"][0]["name"], "alice");

    let xhttp = &compiled.config["inbounds"][2];
    assert_eq!(xhttp["transport"]["type"], "xhttp");
    assert_eq!(xhttp["transport"]["mode"], "stream-up");
    assert!(xhttp["users"][0].get("flow").is_none());
    assert_eq!(xhttp["security"]["kernel_tx"], true);
    assert_eq!(
        xhttp["proxy_protocol"]["trusted_proxies"][0],
        "127.0.0.1/32"
    );

    let hy2 = &compiled.config["inbounds"][3];
    assert_eq!(hy2["type"], "hysteria2");
    assert_eq!(hy2["up_mbps"], 500);
    assert_eq!(hy2["down_mbps"], 100);
    assert_eq!(hy2["bbr_profile"], "aggressive");
}

#[test]
fn compiler_emits_trusttunnel_and_sudoku_with_optional_tls_and_ech_ktls() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "tt-sudoku-node".into(),
            public_host: "tt.example.com".into(),
            group_name: "default".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/ts.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    store
        .create_user(CreateUserRequest {
            username: "bob".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();

    let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
    // TrustTunnel with H3, udp idle timeout, kTLS & ECH
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "tt-in".into(),
            protocol: InboundProtocol::TrustTunnel,
            listen_ip: "0.0.0.0".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/cert.pem".into()),
                tls_key_path: Some("/tmp/key.pem".into()),
                tls_kernel_tx: true,
                tls_kernel_rx: true,
                ech_config: Some(ech.config_base64),
                ech_private_key: Some(ech.private_key_base64),
                tt_h3: true,
                tt_udp_idle_timeout_secs: Some(90),
                ..Default::default()
            },
        })
        .unwrap();

    // Sudoku bare TCP (no TLS) with httpmask & autofilled key/defaults
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "sudoku-raw".into(),
            protocol: InboundProtocol::Sudoku,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                sudoku_custom_table: Some("xpxvvpvv".into()),
                sudoku_padding_min: Some(12),
                sudoku_padding_max: Some(28),
                sudoku_pure_downlink: Some(false),
                sudoku_httpmask_mode: Some("stream".into()),
                sudoku_httpmask_path_root: Some("cdn_mask".into()),
                fallbacks: vec![json!({ "dest": "127.0.0.1:8080" })],
                proxy_protocol_trusted: vec!["127.0.0.1/32".into()],
                ..Default::default()
            },
        })
        .unwrap();

    // Sudoku with optional TLS
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "sudoku-tls".into(),
            protocol: InboundProtocol::Sudoku,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8444,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/cert.pem".into()),
                tls_key_path: Some("/tmp/key.pem".into()),
                sudoku_httpmask_disable: true,
                ..Default::default()
            },
        })
        .unwrap();

    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let users = store.list_users().unwrap();
    let compiled = compile_node_config(
        &node,
        &inbounds,
        &users,
        jiff::Timestamp::now().as_millisecond(),
    )
    .unwrap();

    let tt = &compiled.config["inbounds"][0];
    assert_eq!(tt["type"], "trusttunnel");
    assert_eq!(tt["h3"], true);
    assert_eq!(tt["udp_idle_timeout_secs"], 90);
    assert_eq!(tt["users"][0]["name"], "bob");
    assert_eq!(tt["security"]["kernel_tx"], true);
    assert_eq!(tt["security"]["kernel_rx"], true);
    assert!(tt["security"].get("ech").is_some());

    let sr = &compiled.config["inbounds"][1];
    assert_eq!(sr["type"], "sudoku");
    assert!(sr["key"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(sr["aead_method"], "chacha20-poly1305");
    assert_eq!(sr["table_type"], "prefer_entropy");
    assert_eq!(sr["custom_table"], "xpxvvpvv");
    assert_eq!(sr["padding_min"], 12);
    assert_eq!(sr["padding_max"], 28);
    assert_eq!(sr["enable_pure_downlink"], false);
    assert_eq!(sr["httpmask"]["mode"], "stream");
    assert_eq!(sr["httpmask"]["path_root"], "cdn_mask");
    assert!(sr["httpmask"].get("disable").is_none());
    assert_eq!(sr["fallbacks"][0]["dest"], "127.0.0.1:8080");
    assert_eq!(sr["proxy_protocol"]["trusted_proxies"][0], "127.0.0.1/32");
    assert!(sr.get("security").is_none());

    let st = &compiled.config["inbounds"][2];
    assert_eq!(st["type"], "sudoku");
    assert_eq!(st["httpmask"]["disable"], true);
    assert!(st["httpmask"].get("mode").is_none());
    assert_eq!(st["security"]["type"], "tls");
}

#[test]
fn compiler_rejects_invalid_sudoku_and_trusttunnel_params() {
    let make_env = |username: &str, protocol: InboundProtocol, params: InboundParams| {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "val-node".into(),
                public_host: "val.example.com".into(),
                group_name: "default".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/val.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "token_0123456789abcd".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        store
            .create_user(CreateUserRequest {
                username: username.into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "val-in".into(),
                protocol,
                listen_ip: "0.0.0.0".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params,
            })
            .unwrap();
        let inbounds = store.list_inbounds(Some(node.id)).unwrap();
        let users = store.list_users().unwrap();
        compile_node_config(
            &node,
            &inbounds,
            &users,
            jiff::Timestamp::now().as_millisecond(),
        )
    };

    let base_sudoku = || InboundParams {
        sudoku_key: Some("01234567-89ab-4def-8123-456789abcdef".into()),
        ..Default::default()
    };

    // 非法 path_root（含内部 /）
    let mut p = base_sudoku();
    p.sudoku_httpmask_path_root = Some("api/v1".into());
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    // padding_min > 100
    let mut p = base_sudoku();
    p.sudoku_padding_min = Some(101);
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    // padding_min > padding_max（含单边缺省 def_max=30）
    let mut p = base_sudoku();
    p.sudoku_padding_min = Some(40);
    p.sudoku_padding_max = None;
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    let mut p = base_sudoku();
    p.sudoku_padding_min = Some(25);
    p.sudoku_padding_max = Some(20);
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    // 非法 custom_table
    for bad in ["xpxvvpv", "xpxvvpvvx", "xpxvvpvz", "xxxxpppp"] {
        let mut p = base_sudoku();
        p.sudoku_custom_table = Some(bad.into());
        assert!(
            make_env("bob", InboundProtocol::Sudoku, p).is_err(),
            "custom_table={bad} 应被拦截"
        );
    }

    // 非法 aead / table_type / httpmask_mode / multiplex
    let mut p = base_sudoku();
    p.sudoku_aead = Some("invalid-aead".into());
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    let mut p = base_sudoku();
    p.sudoku_table_type = Some("up_bad_down_ascii".into());
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    let mut p = base_sudoku();
    p.sudoku_httpmask_mode = Some("grpc".into());
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    let mut p = base_sudoku();
    p.sudoku_multiplex = Some("force".into());
    assert!(make_env("bob", InboundProtocol::Sudoku, p).is_err());

    // TrustTunnel udp_idle_timeout_secs == 0
    let tt_params = || InboundParams {
        tls_cert_path: Some("/tmp/cert.pem".into()),
        tls_key_path: Some("/tmp/key.pem".into()),
        ..Default::default()
    };
    let mut p = tt_params();
    p.tt_udp_idle_timeout_secs = Some(0);
    assert!(make_env("bob", InboundProtocol::TrustTunnel, p).is_err());

    // TrustTunnel 活跃用户名包含 ':'（模拟绕过创建校验的历史脏数据直达编译层）
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "val-node".into(),
            public_host: "val.example.com".into(),
            group_name: "default".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/val.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let base_user = store
        .create_user(CreateUserRequest {
            username: "bob".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let mut evil_user = base_user;
    evil_user.username = "bob:evil".into();
    let tt_ib = store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "tt-evil".into(),
            protocol: InboundProtocol::TrustTunnel,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: tt_params(),
        })
        .unwrap();
    assert!(
        compile_node_config(
            &node,
            &[tt_ib],
            &[evil_user],
            jiff::Timestamp::now().as_millisecond(),
        )
        .is_err()
    );
}

#[test]
fn wireguard_client_ip_is_stable_across_user_deletions_and_cidr_bounded() {
    assert_eq!(
        wireguard_client_ip("10.88.0.1/24", 1, &[]).unwrap(),
        "10.88.0.2/32"
    );
    assert_eq!(
        wireguard_client_ip("10.88.0.1/24", 2, &[]).unwrap(),
        "10.88.0.3/32"
    );
    // 即使删除 user #1 后只剩 user #2，其隧道 IP 仍严格保持 .3 不漂移
    assert_eq!(
        wireguard_client_ip("10.88.0.1/24", 2, &[]).unwrap(),
        "10.88.0.3/32"
    );
    // 非 .1 服务端地址也正确跳过
    assert_eq!(
        wireguard_client_ip("10.88.0.2/29", 1, &[]).unwrap(),
        "10.88.0.1/32"
    );
    assert_eq!(
        wireguard_client_ip("10.88.0.2/29", 2, &[]).unwrap(),
        "10.88.0.3/32"
    );
    // /29 仅有 6 个主机位（减去 server_host 后剩余 5 个），user_id=6 必须拒绝而非越界
    assert!(wireguard_client_ip("10.88.0.1/29", 6, &[]).is_err());
    // 占位哨兵在 /29 子网下应自动收缩到合法最大主机位 .6
    assert_eq!(
        wireguard_ip_at_offset("10.88.0.1/29", 254).unwrap(),
        "10.88.0.6/32"
    );
}
