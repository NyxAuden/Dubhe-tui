use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::deeplink::encode_trusttunnel_deeplink;
use super::*;
use crate::db::Store;
use crate::models::{
    CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundParams, InboundProtocol,
    NodeMode,
};

#[test]
fn renders_all_subscription_formats_and_userinfo_header() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "jp-1".into(),
            public_host: "jp.example.com".into(),
            group_name: "JP".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/jp.json".into(),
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
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "wg0".into(),
            protocol: InboundProtocol::Wireguard,
            listen_ip: "0.0.0.0".into(),
            listen_port: 51820,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    let user = store
        .create_user(CreateUserRequest {
            username: "bob".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["JP".into()],
            quota_bytes: 100 * 1024 * 1024 * 1024,
            expires_at_ms: Some(1_800_000_000_000),
            reset_day: Some(1),
        })
        .unwrap();

    let settings = AppSettings {
        sub_base_url: "https://sub.example.com".into(),
        profile_title: "MyDubhe".into(),
        sync_interval_secs: 10,
        sub_exclude_offline: false,
        sub_route_mode: "rule".into(),
    };
    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();

    let preview = build_user_preview(&settings, &user, &nodes, &inbounds, &users);
    assert_eq!(preview.node_count, 2);
    assert_eq!(preview.uris.len(), 1);
    assert!(preview.uris[0].starts_with("vless://"));
    assert!(preview.clash_yaml.contains("type: vless"));
    assert!(preview.clash_yaml.contains("type: wireguard"));
    assert!(preview.clash_yaml.contains("allowed-ips: ['0.0.0.0/0']"));
    assert!(preview.clash_yaml.contains("enhanced-mode: fake-ip"));
    assert!(
        preview
            .clash_yaml
            .contains("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
    );

    let ajson: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
    assert_eq!(ajson["anywhere"], 1);
    assert_eq!(ajson["name"], "MyDubhe");
    assert_eq!(ajson["proxies"][0]["protocol"], "vless");
    assert_eq!(ajson["proxies"][0]["security"]["type"], "reality");

    // sing-box 1.12+ 默认将 WireGuard 放在顶层 endpoints[] 中
    let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
    assert_eq!(sb["endpoints"][0]["type"], "wireguard");
    assert_eq!(sb["endpoints"][0]["peers"][0]["port"], 51820);
    assert!(
        !sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["type"] == "wireguard")
    );
    assert_eq!(sb["route"]["rules"][0]["ip_is_private"], true);

    // ?compat=legacy 兼容 sing-box <= 1.10 将 WireGuard 放回 outbounds[]
    let legacy_sb_text = render_subscription_body(
        SubFormat::SingBox,
        RenderOptions {
            legacy_wg: true,
            ..Default::default()
        },
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    );
    let legacy_sb: Value = serde_json::from_str(&legacy_sb_text).unwrap();
    assert!(legacy_sb.get("endpoints").is_none());
    assert!(
        legacy_sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["type"] == "wireguard")
    );

    // sub_exclude_offline 开启时过滤掉离线节点
    let strict_settings = AppSettings {
        sub_exclude_offline: true,
        ..settings.clone()
    };
    let strict_preview = build_user_preview(&strict_settings, &user, &nodes, &inbounds, &users);
    assert_eq!(strict_preview.node_count, 0);

    assert!(preview.wg_conf.contains("Address = 10.88.0.2/32"));
    assert!(format_profile_title_header("我的Dubhe").starts_with("base64:"));
    assert_eq!(
        preview.userinfo_header,
        "upload=0; download=0; total=107374182400; expire=1800000000"
    );
    assert_eq!(
        SubFormat::resolve(None, Some("ClashVerge/2.0")),
        SubFormat::Clash
    );
    assert_eq!(
        SubFormat::resolve(None, Some("sing-box 1.12")),
        SubFormat::SingBox
    );
    assert_eq!(
        SubFormat::resolve(Some("anywhere"), None),
        SubFormat::Anywhere
    );
    assert_eq!(
        SubFormat::resolve(None, Some("Anywhere/1.4")),
        SubFormat::Anywhere
    );
    assert_eq!(
        SubFormat::resolve(Some("wg"), Some("ClashVerge/2.0")),
        SubFormat::Wireguard
    );

    // 数字序号 Tag 直接拼接无连字符（如 🇺🇸US + 01 -> 🇺🇸US01）
    let mut num_node = nodes[0].clone();
    num_node.name = "🇺🇸US".into();
    let mut num_ib = inbounds[0].clone();
    num_ib.tag = "01".into();
    assert_eq!(proxy_display_name(&num_node, &num_ib), "🇺🇸US01");
}

#[test]
fn renders_new_protocols_transports_and_anywhere_ajson() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "hk-2".into(),
            public_host: "hk.example.com".into(),
            group_name: "HK".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/hk.json".into(),
            dubhe_api_addr: "127.0.0.1:9091".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();

    // NW3 v3.6 (grade + cipher)
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "nw3-in".into(),
            protocol: InboundProtocol::Nw3,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                nw3_morph: Some(true),
                nw3_grade: Some("core".into()),
                nw3_cipher: Some("aes".into()),
                ..Default::default()
            },
        })
        .unwrap();

    // Snell v5（Clash/Mihomo 兼容最高 v5）+ Snell v6（sing-box 承接）
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "snell-v5".into(),
            protocol: InboundProtocol::Snell,
            listen_ip: "0.0.0.0".into(),
            listen_port: 6159,
            public_port: None,
            enabled: true,
            params: InboundParams {
                snell_version: Some(5),
                ..Default::default()
            },
        })
        .unwrap();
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

    // Naive H3
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "naive-in".into(),
            protocol: InboundProtocol::Naive,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8444,
            public_port: None,
            enabled: true,
            params: InboundParams {
                sni: Some("naive.example.com".into()),
                naive_h3: true,
                ..Default::default()
            },
        })
        .unwrap();

    // Shadowsocks + ShadowTLS v3 detour chain
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "ss-inner".into(),
            protocol: InboundProtocol::Shadowsocks,
            listen_ip: "127.0.0.1".into(),
            listen_port: 8388,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "stls-in".into(),
            protocol: InboundProtocol::ShadowTls,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8445,
            public_port: None,
            enabled: true,
            params: InboundParams {
                shadowtls_handshake_server: Some("www.apple.com".into()),
                shadowtls_detour: Some("ss-inner".into()),
                ..Default::default()
            },
        })
        .unwrap();

    // VLESS + REALITY + XHTTP
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-xhttp".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8446,
            public_port: None,
            enabled: true,
            params: InboundParams {
                transport_type: Some("xhttp".into()),
                xhttp_path: Some("/xh".into()),
                xhttp_mode: Some("packet-up".into()),
                vless_encryption: Some("mlkem768x25519plus.native.0rtt.test".into()),
                ..Default::default()
            },
        })
        .unwrap();

    // Hysteria2 + Gecko
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-gecko".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8447,
            public_port: None,
            enabled: true,
            params: InboundParams {
                sni: Some("hy2.example.com".into()),
                obfs_type: Some("gecko".into()),
                obfs_password: Some("gecko-secret".into()),
                gecko_min_packet_size: Some(64),
                gecko_max_packet_size: Some(1200),
                ..Default::default()
            },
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

    let settings = AppSettings::default();
    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();
    let preview = build_user_preview(&settings, &user, &nodes, &inbounds, &users);

    assert!(preview.uris.iter().any(|u| u.starts_with("nowhere://")));
    assert!(preview.uris.iter().any(|u| u.starts_with("naive+quic://")));
    assert!(
        preview
            .uris
            .iter()
            .any(|u| u.contains("type=xhttp") && u.contains("packet%2Dup"))
    );

    // Clash/Mihomo v1.19.35+: 同时输出 Snell v5 与 Snell v6（含 userkey/mode），以及 XHTTP / VLESS Encryption / Hy2 Gecko / ShadowTLS
    assert!(preview.clash_yaml.contains("type: snell"));
    assert!(preview.clash_yaml.contains("version: 5"));
    assert!(preview.clash_yaml.contains("version: 6"));
    assert!(preview.clash_yaml.contains("userkey: "));
    assert!(preview.clash_yaml.contains("mode: \"default\""));
    assert!(preview.clash_yaml.contains("network: xhttp"));
    assert!(
        preview
            .clash_yaml
            .contains("encryption: \"mlkem768x25519plus.native.0rtt.test\"")
    );
    assert!(preview.clash_yaml.contains("obfs: \"gecko\""));
    assert!(preview.clash_yaml.contains("obfs-min-packet-size: 64"));
    assert!(preview.clash_yaml.contains("plugin: shadow-tls"));
    assert!(preview.clash_yaml.contains("\"rule-set:apple-cn\":"));
    assert!(preview.clash_yaml.contains("\"rule-set:games-cn\":"));
    assert!(preview.clash_yaml.contains("ip-version: ipv4-prefer"));

    // Clash/Mihomo v1.19.36+: 原生 NaiveProxy（QUIC + HTTPS + ECH + udp-over-tcp v2，无 skip-cert-verify）
    let naive_block = preview
        .clash_yaml
        .split("  - name: \"hk-2-naive-in\"\n")
        .nth(1)
        .and_then(|s| s.split("\n  - name:").next())
        .expect("naive-in block missing in clash yaml");
    assert!(naive_block.contains("type: naive\n"));
    assert!(naive_block.contains("protocol: \"quic\"\n"));
    assert!(naive_block.contains(&format!("username: \"{}\"\n", user.username)));
    assert!(naive_block.contains(&format!("password: \"{}\"\n", user.password)));
    assert!(naive_block.contains("sni: \"naive.example.com\"\n"));
    assert!(naive_block.contains("udp: true\n"));
    assert!(naive_block.contains("udp-over-tcp: true\n"));
    assert!(naive_block.contains("udp-over-tcp-version: 2\n"));
    assert!(!naive_block.contains("skip-cert-verify"));

    let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
    let naive_https_ib = Inbound {
        id: 999,
        node_id: node.id,
        tag: "naive-https".into(),
        protocol: InboundProtocol::Naive,
        listen_ip: "0.0.0.0".into(),
        listen_port: 8448,
        public_port: None,
        enabled: true,
        params: InboundParams {
            sni: Some("naive-h2.example.com".into()),
            naive_h3: false,
            ech_config: Some(ech.config_base64.clone()),
            ech_private_key: Some(ech.private_key_base64),
            ..Default::default()
        },
        created_at_ms: 0,
    };
    let naive_https_clash = render_clash_yaml(
        "Test",
        "rule",
        &user,
        &[(&nodes[0], &naive_https_ib)],
        &users,
    );
    let naive_https_block = naive_https_clash
        .split("  - name: \"hk-2-naive-https\"\n")
        .nth(1)
        .and_then(|s| s.split("\nproxy-groups:").next())
        .expect("naive-https block missing in clash yaml");
    assert!(naive_https_block.contains("type: naive\n"));
    assert!(naive_https_block.contains("protocol: \"https\"\n"));
    assert!(naive_https_block.contains("sni: \"naive-h2.example.com\"\n"));
    assert!(naive_https_block.contains("udp-over-tcp: true\n"));
    assert!(naive_https_block.contains("udp-over-tcp-version: 2\n"));
    assert!(naive_https_block.contains("ech-opts:\n      enable: true\n"));
    assert!(naive_https_block.contains(&ech.config_base64));
    assert!(!naive_https_block.contains("skip-cert-verify"));

    // sing-box: default_domain_resolver + Naive + ShadowTLS + Snell v5(wire 4)/v6
    let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
    assert_eq!(sb["route"]["default_domain_resolver"], "dns-local");
    let obs = sb["outbounds"].as_array().unwrap();
    assert!(
        obs.iter()
            .any(|o| o["type"] == "naive" && o["quic"] == true)
    );
    assert!(
        obs.iter()
            .any(|o| o["type"] == "snell" && o["version"] == 6 && o["mode"] == "default")
    );
    assert!(
        obs.iter()
            .any(|o| o["type"] == "snell" && o["version"] == 4)
    );
    assert!(
        obs.iter()
            .any(|o| o["type"] == "shadowtls" && o["version"] == 3)
    );
    assert!(
        obs.iter()
            .any(|o| o["type"] == "shadowsocks" && o["detour"] == "hk-2-stls-in-stls")
    );

    // Xray v26 flat: VLESS XHTTP + VLESS encryption
    let xr: Value = serde_json::from_str(&preview.xray_json).unwrap();
    let xobs = xr["outbounds"].as_array().unwrap();
    assert!(xobs.iter().any(|o| {
        o["tag"] == "hk-2-vless-xhttp"
            && o["streamSettings"]["network"] == "xhttp"
            && o["settings"]["encryption"] == "mlkem768x25519plus.native.0rtt.test"
            && o["settings"].get("vnext").is_none()
    }));

    // Anywhere AJSON: NW3 + VLESS XHTTP + Hy2 Gecko
    let ajson: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
    let proxies = ajson["proxies"].as_array().unwrap();
    assert!(proxies.iter().any(|p| {
        p["protocol"] == "nowhere"
            && p["grade"] == "core"
            && p["cipher"] == "aes"
            && p.get("security").is_none()
    }));
    assert!(proxies.iter().any(|p| {
        p["protocol"] == "vless"
            && p["transport"]["type"] == "xhttp"
            && p["encryption"] == "mlkem768x25519plus.native.0rtt.test"
    }));
    assert!(proxies.iter().any(|p| {
        p["protocol"] == "hysteria"
            && p["obfs"]["type"] == "gecko"
            && p["obfs"]["minPacketSize"] == 64
    }));
}

#[test]
fn ech_keygen_compiles_and_renders_for_all_clients() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "us-ech".into(),
            group_name: "US".into(),
            public_host: "us.example.com".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/etc/dubhe/config.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let anytls = store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "anytls-ech".into(),
            protocol: InboundProtocol::AnyTls,
            listen_ip: "::".into(),
            listen_port: 8444,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                sni: Some("us.example.com".into()),
                ech_public_name: Some("cloudflare-ech.com".into()),
                ..Default::default()
            },
        })
        .unwrap();
    let ech_cfg = anytls.params.ech_config.clone().expect("auto ech_config");
    let ech_priv = anytls
        .params
        .ech_private_key
        .clone()
        .expect("auto ech_private_key");

    let vless_tls = store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-tls-ech".into(),
            protocol: InboundProtocol::VlessTls,
            listen_ip: "::".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                sni: Some("us.example.com".into()),
                ech_config: Some(ech_cfg.clone()),
                ech_private_key: Some(ech_priv.clone()),
                ..Default::default()
            },
        })
        .unwrap();
    assert_eq!(
        vless_tls.params.ech_config.as_deref(),
        Some(ech_cfg.as_str())
    );

    let user = store
        .create_user(CreateUserRequest {
            username: "bob".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["US".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();

    // Compiler emits security.ech
    let compiled = crate::compiler::compile_node_config(&node, &inbounds, &users, 0).unwrap();
    let comp_inb = compiled.config["inbounds"].as_array().unwrap();
    assert_eq!(comp_inb[0]["security"]["ech"]["config"], ech_cfg);
    assert_eq!(comp_inb[0]["security"]["ech"]["private_key"], ech_priv);

    // Subscriptions across all clients
    let preview = build_user_preview(&AppSettings::default(), &user, &nodes, &inbounds, &users);
    assert!(
        preview
            .uris
            .iter()
            .any(|u| u.starts_with("anytls://") && u.contains("&ech="))
    );
    assert!(preview.clash_yaml.contains("ech-opts:"));
    assert!(preview.clash_yaml.contains(&ech_cfg));

    let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
    let obs = sb["outbounds"].as_array().unwrap();
    assert!(obs.iter().any(|o| {
        o["type"] == "anytls"
            && o["tls"]["ech"]["enabled"] == true
            && o["tls"]["ech"]["config"][0] == "-----BEGIN ECH CONFIGS-----"
            && o["tls"]["ech"]["config"][1] == ech_cfg
    }));

    let xr: Value = serde_json::from_str(&preview.xray_json).unwrap();
    let xobs = xr["outbounds"].as_array().unwrap();
    assert!(xobs.iter().any(|o| {
        o["protocol"] == "vless" && o["streamSettings"]["tlsSettings"]["echConfigList"] == ech_cfg
    }));

    let aw: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
    let proxies = aw["proxies"].as_array().unwrap();
    assert!(
        proxies
            .iter()
            .any(|p| { p["protocol"] == "anytls" && p["security"]["ech"] == ech_cfg })
    );
}

#[test]
fn ech_smooth_rotation_and_amnezia_wg_compile_and_export() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "us-1".into(),
            public_host: "us.example.com".into(),
            group_name: "US".into(),
            mode: NodeMode::Local,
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
    let anytls = store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "anytls-rot".into(),
            protocol: InboundProtocol::AnyTls,
            listen_ip: "::".into(),
            listen_port: 8444,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                sni: Some("us.example.com".into()),
                ech_public_name: Some("cloudflare-ech.com".into()),
                ech_rotate_days: Some(7),
                ..Default::default()
            },
        })
        .unwrap();
    let old_cfg = anytls.params.ech_config.clone().unwrap();
    let old_priv = anytls.params.ech_private_key.clone().unwrap();
    let base_ts = anytls.params.ech_rotated_at_ms.unwrap();

    // Not due yet
    assert_eq!(
        store
            .run_ech_auto_rotations(base_ts + 3 * 86_400_000)
            .unwrap(),
        0
    );
    // Due after 7 days -> smooth rotation preserves old key in previous_keys
    assert_eq!(
        store
            .run_ech_auto_rotations(base_ts + 7 * 86_400_000)
            .unwrap(),
        1
    );
    let rotated = store.get_inbound(anytls.id).unwrap().unwrap();
    assert_ne!(rotated.params.ech_config.as_deref(), Some(old_cfg.as_str()));
    assert_eq!(
        rotated.params.ech_previous_config.as_deref(),
        Some(old_cfg.as_str())
    );
    assert_eq!(
        rotated.params.ech_previous_private_key.as_deref(),
        Some(old_priv.as_str())
    );

    let awg = crate::crypto::generate_amnezia_wg_params();
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "awg-in".into(),
            protocol: InboundProtocol::Wireguard,
            listen_ip: "0.0.0.0".into(),
            listen_port: 51820,
            public_port: None,
            enabled: true,
            params: InboundParams {
                wg_amnezia: Some(awg.clone()),
                ..Default::default()
            },
        })
        .unwrap();
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-hop".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "::".into(),
            listen_port: 8445,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/etc/dubhe/certs/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/certs/key.pem".into()),
                sni: Some("us.example.com".into()),
                hy2_ports: Some("20000-25000".into()),
                hy2_hop_interval: Some(30),
                ..Default::default()
            },
        })
        .unwrap();

    let user = store
        .create_user(CreateUserRequest {
            username: "alice".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["US".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();

    let compiled = crate::compiler::compile_node_config(&node, &inbounds, &users, 0).unwrap();
    let comp_inb = compiled.config["inbounds"].as_array().unwrap();
    assert_eq!(
        comp_inb[0]["security"]["ech"]["previous_keys"][0]["config"],
        old_cfg
    );
    assert_eq!(comp_inb[1]["amnezia"]["h1"], awg.h1.as_conf_value());
    assert_eq!(comp_inb[1]["amnezia"]["s1"], awg.s1);
    assert_eq!(comp_inb[1]["amnezia"]["s3"], awg.s3);
    assert_eq!(comp_inb[1]["amnezia"]["s4"], awg.s4);

    let preview = build_user_preview(&AppSettings::default(), &user, &nodes, &inbounds, &users);
    assert!(preview.clash_yaml.contains("amnezia-wg-option:"));
    assert!(preview.clash_yaml.contains("version: 2"));
    assert!(preview.clash_yaml.contains(&awg.h1.as_conf_value()));
    assert!(preview.clash_yaml.contains("ports: \"20000-25000\""));
    assert!(preview.clash_yaml.contains("hop-interval: 30"));
    assert!(
        preview
            .wg_conf
            .contains(&format!("H1 = {}", awg.h1.as_conf_value()))
    );
    assert!(preview.wg_conf.contains(&format!("S4 = {}", awg.s4)));
    assert!(preview.uris.iter().any(|u| u.contains("mport=20000")));

    // sing-box 1.14+ typed DNS servers & Hy2 server_ports，且 AmneziaWG 不应误输出到原生 sing-box
    let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
    assert_eq!(sb["dns"]["servers"][0]["type"], "https");
    assert_eq!(sb["dns"]["servers"][1]["type"], "udp");
    assert!(sb["dns"].get("independent_cache").is_none());
    assert!(sb.get("endpoints").is_none());
    let obs = sb["outbounds"].as_array().unwrap();
    assert!(obs.iter().any(|o| {
        o["type"] == "hysteria2"
            && o["server_ports"] == json!(["20000:25000"])
            && o["hop_interval"] == "30s"
    }));

    // sing-box global 模式仍包含 dns 与 default_domain_resolver
    let endpoints: Vec<(&Node, &Inbound)> = inbounds.iter().map(|ib| (&nodes[0], ib)).collect();
    let sb_global: Value = serde_json::from_str(&render_singbox_json(
        "Dubhe", "global", false, &user, &endpoints, &users,
    ))
    .unwrap();
    assert_eq!(sb_global["route"]["default_domain_resolver"], "dns-local");
    assert_eq!(sb_global["dns"]["final"], "dns-remote");

    // Clash title 中的逗号/# 字符必须净化，防止破坏 rules / DNS 策略语法
    let clash_dirty = render_clash_yaml("My,Title#1\nInject", "rule", &user, &endpoints, &users);
    assert!(clash_dirty.contains("MyTitle1Inject-选择"));
    assert!(!clash_dirty.contains("My,Title#1"));

    // 多个 WireGuard 入站时 .conf 仅允许输出一个 [Interface] 区块
    let wg_pair = vec![(&nodes[0], &inbounds[1]), (&nodes[0], &inbounds[1])];
    let wg_conf = render_wireguard_conf(&user, &wg_pair, &users);
    assert_eq!(
        wg_conf
            .lines()
            .filter(|line| line.trim() == "[Interface]")
            .count(),
        1
    );
    assert!(wg_conf.contains("skipped 1 additional WG inbound(s)"));
}

#[test]
fn clash_legacy_compat_filters_modern_nodes_and_strips_optional_fields() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "us-legacy".into(),
            public_host: "us.example.com".into(),
            group_name: "US".into(),
            mode: NodeMode::Local,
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

    // 1. 应保留但剥离可选现代字段（mldsa65-verify / ip-version）：VLESS+REALITY Vision
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-vision".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "::".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                reality_mldsa65_verify: Some("test-pqv-verify".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // 2. 应保留但剥离 ech-opts：Hysteria2 Salamander + ECH
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-sal".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "::".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/etc/dubhe/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/key.pem".into()),
                sni: Some("us.example.com".into()),
                ech_public_name: Some("cloudflare-ech.com".into()),
                obfs_type: Some("salamander".into()),
                obfs_password: Some("sal-secret".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // 3. 应保留：Snell v5
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "snell-v5".into(),
            protocol: InboundProtocol::Snell,
            listen_ip: "::".into(),
            listen_port: 6150,
            public_port: None,
            enabled: true,
            params: InboundParams {
                snell_version: Some(5),
                ..Default::default()
            },
        })
        .unwrap();
    // 4. 应跳过：Snell v6
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "snell-v6".into(),
            protocol: InboundProtocol::Snell,
            listen_ip: "::".into(),
            listen_port: 6160,
            public_port: None,
            enabled: true,
            params: InboundParams {
                snell_version: Some(6),
                snell_mode: Some("mix".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // 5. 应跳过：VLESS XHTTP
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-xhttp".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "::".into(),
            listen_port: 8444,
            public_port: None,
            enabled: true,
            params: InboundParams {
                transport_type: Some("xhttp".into()),
                xhttp_path: Some("/xhttp".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // 6. 应跳过：VLESS Encryption
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-pq".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "::".into(),
            listen_port: 8445,
            public_port: None,
            enabled: true,
            params: InboundParams {
                vless_encryption: Some("mlkem768x25519plus.native.0rtt.test".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // 7. 应跳过：Hysteria2 Gecko
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-gecko".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "::".into(),
            listen_port: 8446,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/etc/dubhe/cert.pem".into()),
                tls_key_path: Some("/etc/dubhe/key.pem".into()),
                sni: Some("us.example.com".into()),
                obfs_type: Some("gecko".into()),
                obfs_password: Some("gecko-secret".into()),
                ..Default::default()
            },
        })
        .unwrap();
    // 8. 应跳过：AmneziaWG
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "wg-awg".into(),
            protocol: InboundProtocol::Wireguard,
            listen_ip: "0.0.0.0".into(),
            listen_port: 51820,
            public_port: None,
            enabled: true,
            params: InboundParams {
                wg_amnezia: Some(crate::crypto::generate_amnezia_wg_params()),
                ..Default::default()
            },
        })
        .unwrap();
    // 9. 应跳过：NaiveProxy（仅 Mihomo v1.19.36+ 原生支持）
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "naive-h2".into(),
            protocol: InboundProtocol::Naive,
            listen_ip: "::".into(),
            listen_port: 8447,
            public_port: None,
            enabled: true,
            params: InboundParams {
                sni: Some("naive.example.com".into()),
                ..Default::default()
            },
        })
        .unwrap();

    let user = store
        .create_user(CreateUserRequest {
            username: "bob".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["US".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();
    let settings = AppSettings::default();

    // 默认模式包含全部现代特性
    let modern = render_subscription_body(
        SubFormat::Clash,
        RenderOptions::default(),
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    );
    for expected in [
        "vless-vision",
        "hy2-sal",
        "snell-v5",
        "snell-v6",
        "vless-xhttp",
        "vless-pq",
        "hy2-gecko",
        "wg-awg",
        "naive-h2",
        "type: naive",
        "mldsa65-verify:",
        "ech-opts:",
        "ip-version: ipv4-prefer",
        "network: xhttp",
        "obfs: \"gecko\"",
        "amnezia-wg-option:",
        "version: 6",
    ] {
        assert!(modern.contains(expected), "modern clash missing {expected}");
    }

    // Legacy 模式仅保留旧版兼容节点并剥离现代可选字段
    let legacy = render_subscription_body(
        SubFormat::Clash,
        RenderOptions {
            legacy_wg: true,
            legacy_clash: true,
        },
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    );
    for kept in [
        "vless-vision",
        "hy2-sal",
        "snell-v5",
        "version: 5",
        "obfs: \"salamander\"",
    ] {
        assert!(legacy.contains(kept), "legacy clash should keep {kept}");
    }
    for dropped in [
        "snell-v6",
        "vless-xhttp",
        "vless-pq",
        "hy2-gecko",
        "wg-awg",
        "naive-h2",
        "type: naive",
        "mldsa65-verify:",
        "ech-opts:",
        "ip-version: ipv4-prefer",
        "network: xhttp",
        "obfs: \"gecko\"",
        "amnezia-wg-option:",
        "version: 6",
        "encryption:",
    ] {
        assert!(
            !legacy.contains(dropped),
            "legacy clash should drop {dropped}"
        );
    }
}

#[test]
fn per_node_quota_info_nodes_render_in_clash_uri_and_singbox_excluding_urltest() {
    let store = Store::open_in_memory().unwrap();
    let us = store
        .create_node(CreateNodeRequest {
            name: "🇺🇸US·Aiyun".into(),
            public_host: "us.example.com".into(),
            group_name: "US".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 2.0,
            quota_bytes: Some(1_649_267_441_664), // 1.5 TiB
            reset_day: Some(Some(22)),
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/us.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "test_admin_token_123456".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let hk = store
        .create_node(CreateNodeRequest {
            name: "🇭🇰HK·VpsQuan".into(),
            public_host: "hk.example.com".into(),
            group_name: "HK".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 2.0,
            quota_bytes: Some(536_870_912_000), // 500 GiB
            reset_day: Some(Some(20)),
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/hk.json".into(),
            dubhe_api_addr: "127.0.0.1:9091".into(),
            dubhe_api_token: "test_admin_token_123457".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    for nid in [us.id, hk.id] {
        store
            .create_inbound(CreateInboundRequest {
                node_id: nid,
                tag: "01".into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "::".into(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
    }
    let user = store
        .create_user(CreateUserRequest {
            username: "default".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 2_186_138_353_664,
            expires_at_ms: None,
            reset_day: Some(22),
        })
        .unwrap();

    // US 用 100 GiB (200 GiB 双向), HK 用 250 GiB (500 GiB 双向 -> 触发超额熔断!)
    store
        .ingest_user_stats(
            us.id,
            &[crate::models::DubheUserStat {
                inbound: "01".into(),
                user: "default".into(),
                uplink: 0,
                downlink: 100 * 1024 * 1024 * 1024,
                since_ms: 1,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();
    store
        .ingest_user_stats(
            hk.id,
            &[crate::models::DubheUserStat {
                inbound: "01".into(),
                user: "default".into(),
                uplink: 0,
                downlink: 250 * 1024 * 1024 * 1024,
                since_ms: 1,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();

    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();
    let settings = AppSettings {
        profile_title: "愚者云".into(),
        ..Default::default()
    };

    let clash = render_subscription_body(
        SubFormat::Clash,
        RenderOptions::default(),
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    );
    let us_label = "📊US·Aiyun·已用200G/1.5T·22日重置";
    let hk_label = "⛔HK·VpsQuan·已超额500G/500G·20日重置";
    assert!(clash.contains(us_label), "missing US info node:\n{clash}");
    assert!(
        clash.contains(hk_label),
        "missing HK over-quota info node:\n{clash}"
    );
    assert!(clash.contains("🇺🇸US·Aiyun01"));
    assert!(
        !clash.contains("🇭🇰HK·VpsQuan01"),
        "over-quota HK proxy must be excluded"
    );

    // 信息节点只出现在 愚者云-选择 中，绝不进入 愚者云-自动 (url-test) 或 AI 分流组
    let auto_section = clash
        .split("- name: \"愚者云-自动\"")
        .nth(1)
        .unwrap()
        .split("- name: \"AI\"")
        .next()
        .unwrap();
    assert!(!auto_section.contains(us_label));
    assert!(!auto_section.contains(hk_label));

    // Base64/Raw URI 顶部也包含两个信息展示节点
    let raw_uri = render_subscription_body(
        SubFormat::RawUri,
        RenderOptions::default(),
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    );
    let uri_lines: Vec<&str> = raw_uri.lines().collect();
    assert_eq!(uri_lines.len(), 3); // 2 info + 1 active US
    assert!(uri_lines[0].starts_with("ss://") && uri_lines[0].contains("@127.0.0.1:1#"));
    assert!(uri_lines[1].starts_with("ss://") && uri_lines[1].contains("@127.0.0.1:1#"));

    // sing-box: 信息节点仅进 selector，不进 urltest
    let sb: Value = serde_json::from_str(&render_subscription_body(
        SubFormat::SingBox,
        RenderOptions::default(),
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    ))
    .unwrap();
    let obs = sb["outbounds"].as_array().unwrap();
    let sel = obs.iter().find(|o| o["type"] == "selector").unwrap();
    let ut = obs.iter().find(|o| o["type"] == "urltest").unwrap();
    let sel_list = sel["outbounds"].as_array().unwrap();
    let ut_list = ut["outbounds"].as_array().unwrap();
    assert_eq!(sel_list[0], "愚者云-auto");
    assert!(sel_list.iter().any(|v| v == us_label));
    assert!(sel_list.iter().any(|v| v == hk_label));
    assert!(!ut_list.iter().any(|v| v == us_label));
    assert!(!ut_list.iter().any(|v| v == hk_label));

    // Anywhere (AJSON): 真实节点在前，信息节点追加在后（默认索引 0 指向真实节点）
    let aw: Value = serde_json::from_str(&render_subscription_body(
        SubFormat::Anywhere,
        RenderOptions::default(),
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    ))
    .unwrap();
    let aw_proxies = aw["proxies"].as_array().unwrap();
    assert_eq!(aw_proxies[0]["name"], "🇺🇸US·Aiyun01");
    assert_eq!(aw_proxies[1]["name"], us_label);
    assert_eq!(aw_proxies[2]["name"], hk_label);

    // Xray JSON: outbounds[0] 保持真实代理，信息节点追加在真实代理之后、direct 之前
    let xr: Value = serde_json::from_str(&render_subscription_body(
        SubFormat::Xray,
        RenderOptions::default(),
        &settings,
        &user,
        &nodes,
        &inbounds,
        &users,
    ))
    .unwrap();
    let xobs = xr["outbounds"].as_array().unwrap();
    assert_eq!(xobs[0]["tag"], "🇺🇸US·Aiyun01");
    assert!(xobs.iter().any(|o| o["tag"] == us_label));
    assert!(xobs.iter().any(|o| o["tag"] == hk_label));
}

#[test]
fn singbox_empty_endpoints_with_info_falls_back_to_direct() {
    let store = Store::open_in_memory().unwrap();
    let user = store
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
    let info = vec!["⛔HK·已超额500G/500G·20日重置".to_owned()];

    for mode in ["rule", "global"] {
        let sb: Value = serde_json::from_str(&render_singbox_json_with_info(
            "愚者云",
            mode,
            false,
            &info,
            &user,
            &[],
            &[],
        ))
        .unwrap();
        let obs = sb["outbounds"].as_array().unwrap();
        let sel = obs.iter().find(|o| o["type"] == "selector").unwrap();
        let sel_list = sel["outbounds"].as_array().unwrap();
        assert_eq!(sel_list[0], "direct", "mode={mode}");
        assert_eq!(sel_list[1], info[0], "mode={mode}");
        assert_eq!(
            sel_list
                .iter()
                .filter(|v| v.as_str() == Some("direct"))
                .count(),
            1,
            "mode={mode}: direct should not be duplicated"
        );

        let dns_remote = sb["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-remote")
            .unwrap();
        assert_eq!(dns_remote["detour"], "direct", "mode={mode}");

        if let Some(rule_sets) = sb["route"]["rule_set"].as_array() {
            for rs in rule_sets {
                assert_eq!(
                    rs["download_detour"], "direct",
                    "rule_set {} should fall back to direct",
                    rs["tag"]
                );
            }
        }
    }
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> u64 {
    let first = buf[*pos];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let mut val = (first & 0x3f) as u64;
    for i in 1..len {
        val = (val << 8) | buf[*pos + i] as u64;
    }
    *pos += len;
    val
}

#[test]
fn trusttunnel_deeplink_and_clash_mihomo_and_sudoku_render_correctly() {
    let store = crate::db::Store::open_in_memory().unwrap();
    let node = store
        .create_node(crate::models::CreateNodeRequest {
            name: "jp-tt".into(),
            public_host: "2001:db8::1".into(),
            group_name: "default".into(),
            mode: crate::models::NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/jp.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let user = store
        .create_user(crate::models::CreateUserRequest {
            username: "alice".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
    store
        .create_inbound(crate::models::CreateInboundRequest {
            node_id: node.id,
            tag: "tt-h3".into(),
            protocol: InboundProtocol::TrustTunnel,
            listen_ip: "::".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: crate::models::InboundParams {
                tls_cert_path: Some("/tmp/cert.pem".into()),
                tls_key_path: Some("/tmp/key.pem".into()),
                sni: Some("tt.example.com".into()),
                allow_insecure: true,
                ech_config: Some(ech.config_base64.clone()),
                ech_private_key: Some(ech.private_key_base64.clone()),
                tt_h3: true,
                ..Default::default()
            },
        })
        .unwrap();
    store
        .create_inbound(crate::models::CreateInboundRequest {
            node_id: node.id,
            tag: "sudoku-in".into(),
            protocol: InboundProtocol::Sudoku,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: crate::models::InboundParams {
                sudoku_client_key: Some("client-override-key".into()),
                sudoku_aead: Some("aes-128-gcm".into()),
                sudoku_table_type: Some("up_ascii_down_entropy".into()),
                sudoku_custom_table: Some("xpxvvpvv".into()),
                sudoku_padding_min: Some(8),
                sudoku_padding_max: Some(24),
                sudoku_pure_downlink: Some(false),
                sudoku_httpmask_mode: Some("stream".into()),
                sudoku_httpmask_tls: true,
                sudoku_httpmask_host: Some("cdn.example.com".into()),
                sudoku_httpmask_path_root: Some("mask".into()),
                sudoku_multiplex: Some("auto".into()),
                ..Default::default()
            },
        })
        .unwrap();

    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let preview = build_user_preview(
        &AppSettings::default(),
        &user,
        &[node],
        &inbounds,
        std::slice::from_ref(&user),
    );

    // 1. TrustTunnel tt:// TLV deep link decode verification; Sudoku omitted from URI list
    assert_eq!(preview.uris.len(), 1);
    let raw_b64 = preview.uris[0].strip_prefix("tt://?").unwrap();
    assert!(!raw_b64.contains('='));
    let payload = URL_SAFE_NO_PAD.decode(raw_b64).unwrap();
    let mut pos = 0usize;
    let mut tlvs = std::collections::HashMap::new();
    while pos < payload.len() {
        let tag = read_quic_varint(&payload, &mut pos);
        let len = read_quic_varint(&payload, &mut pos) as usize;
        let val = payload[pos..pos + len].to_vec();
        pos += len;
        tlvs.insert(tag, val);
    }
    assert_eq!(tlvs.get(&0x00).map(Vec::as_slice), Some(&[0x01][..]));
    assert_eq!(std::str::from_utf8(&tlvs[&0x01]).unwrap(), "tt.example.com");
    assert_eq!(
        std::str::from_utf8(&tlvs[&0x02]).unwrap(),
        "[2001:db8::1]:443"
    );
    assert_eq!(std::str::from_utf8(&tlvs[&0x05]).unwrap(), "alice");
    assert_eq!(
        std::str::from_utf8(&tlvs[&0x06]).unwrap(),
        user.password.as_str()
    );
    assert_eq!(tlvs.get(&0x07).map(Vec::as_slice), Some(&[0x01][..]));
    assert_eq!(tlvs.get(&0x09).map(Vec::as_slice), Some(&[0x02][..]));
    assert_eq!(std::str::from_utf8(&tlvs[&0x0C]).unwrap(), "jp-tt-tt-h3");

    // 2. Clash/Mihomo YAML verification
    assert!(preview.clash_yaml.contains("type: trusttunnel"));
    assert!(preview.clash_yaml.contains("sni: \"tt.example.com\""));
    assert!(preview.clash_yaml.contains("health-check: true"));
    assert!(preview.clash_yaml.contains("quic: true"));
    assert!(preview.clash_yaml.contains("alpn: [\"h3\"]"));
    assert!(preview.clash_yaml.contains("ech-opts:"));
    assert!(
        !preview.clash_yaml.contains(
            "type: trusttunnel\n    server: \"2001:db8::1\"\n    port: 443\n    tls: true"
        )
    );

    assert!(preview.clash_yaml.contains("type: sudoku"));
    assert!(preview.clash_yaml.contains("key: \"client-override-key\""));
    assert!(preview.clash_yaml.contains("aead-method: \"aes-128-gcm\""));
    assert!(preview.clash_yaml.contains("padding-min: 8"));
    assert!(preview.clash_yaml.contains("padding-max: 24"));
    assert!(
        preview
            .clash_yaml
            .contains("table-type: \"up_ascii_down_entropy\"")
    );
    assert!(preview.clash_yaml.contains("custom-table: \"xpxvvpvv\""));
    assert!(preview.clash_yaml.contains("enable-pure-downlink: false"));
    assert!(preview.clash_yaml.contains("httpmask:"));
    assert!(preview.clash_yaml.contains("mode: \"stream\""));
    assert!(preview.clash_yaml.contains("tls: true"));
    assert!(preview.clash_yaml.contains("host: \"cdn.example.com\""));
    assert!(preview.clash_yaml.contains("path-root: \"mask\""));
    assert!(preview.clash_yaml.contains("multiplex: \"auto\""));

    // 3. sing-box and Anywhere cleanly skip TrustTunnel and Sudoku
    let sb: Value = serde_json::from_str(&preview.singbox_json).unwrap();
    let sb_obs = sb["outbounds"].as_array().unwrap();
    assert!(
        !sb_obs
            .iter()
            .any(|o| o["type"] == "trusttunnel" || o["type"] == "sudoku")
    );

    let aw: Value = serde_json::from_str(&preview.anywhere_json).unwrap();
    let aw_proxies = aw["proxies"].as_array().unwrap();
    assert!(aw_proxies.is_empty());
}

#[test]
fn trusttunnel_deeplink_encodes_custom_sni_for_domain_host_and_ech_uses_supports_ech() {
    let store = crate::db::Store::open_in_memory().unwrap();
    let node = store
        .create_node(crate::models::CreateNodeRequest {
            name: "dom-tt".into(),
            public_host: "vpn.example.com".into(),
            group_name: "default".into(),
            mode: crate::models::NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/dom.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let user = store
        .create_user(crate::models::CreateUserRequest {
            username: "alice".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
    let tt_ib = store
        .create_inbound(crate::models::CreateInboundRequest {
            node_id: node.id,
            tag: "tt-dom".into(),
            protocol: InboundProtocol::TrustTunnel,
            listen_ip: "0.0.0.0".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: crate::models::InboundParams {
                tls_cert_path: Some("/tmp/cert.pem".into()),
                tls_key_path: Some("/tmp/key.pem".into()),
                sni: Some("sni.example.com".into()),
                ech_config: Some(ech.config_base64.clone()),
                ech_private_key: Some(ech.private_key_base64.clone()),
                ..Default::default()
            },
        })
        .unwrap();
    let sudoku_ib = store
        .create_inbound(crate::models::CreateInboundRequest {
            node_id: node.id,
            tag: "sudoku-off".into(),
            protocol: InboundProtocol::Sudoku,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: crate::models::InboundParams {
                ech_config: Some(ech.config_base64),
                ech_private_key: Some(ech.private_key_base64),
                sudoku_httpmask_disable: true,
                sudoku_httpmask_mode: Some("stream".into()),
                sudoku_httpmask_tls: true,
                sudoku_httpmask_host: Some("cdn.example.com".into()),
                sudoku_httpmask_path_root: Some("mask".into()),
                sudoku_multiplex: Some("auto".into()),
                ..Default::default()
            },
        })
        .unwrap();

    // 统一真源：supports_ech() 为 false 的协议绝不导出 ECH
    assert!(inbound_ech_b64(&tt_ib).is_some());
    assert!(inbound_ech_b64(&sudoku_ib).is_none());

    // public_host 为域名且与 sni 不同时：0x01=public_host, 0x03=custom_sni
    let uri = encode_trusttunnel_deeplink(&node, &tt_ib, &user);
    let raw_b64 = uri.strip_prefix("tt://?").unwrap();
    let payload = URL_SAFE_NO_PAD.decode(raw_b64).unwrap();
    let mut pos = 0usize;
    let mut tlvs = std::collections::HashMap::new();
    while pos < payload.len() {
        let tag = read_quic_varint(&payload, &mut pos);
        let len = read_quic_varint(&payload, &mut pos) as usize;
        let val = payload[pos..pos + len].to_vec();
        pos += len;
        tlvs.insert(tag, val);
    }
    assert_eq!(
        std::str::from_utf8(&tlvs[&0x01]).unwrap(),
        "vpn.example.com"
    );
    assert_eq!(
        std::str::from_utf8(&tlvs[&0x03]).unwrap(),
        "sni.example.com"
    );

    // Sudoku httpmask.disable: true 仅输出 disable: true，且保留顶层 multiplex
    let preview = build_user_preview(
        &AppSettings::default(),
        &user,
        &[node],
        &[tt_ib, sudoku_ib],
        std::slice::from_ref(&user),
    );
    let sudoku_section = preview.clash_yaml.split("type: sudoku").nth(1).unwrap();
    assert!(
        sudoku_section.contains("    httpmask:\n      disable: true\n    multiplex: \"auto\"\n")
    );
    assert!(!sudoku_section.contains("      mode:"));
    assert!(!sudoku_section.contains("      tls:"));
    assert!(!sudoku_section.contains("      host:"));
    assert!(!sudoku_section.contains("      path-root:"));
}

#[test]
fn protocol_spec_covers_all_19_protocols_consistently() {
    let specs = InboundProtocol::all_specs();
    assert_eq!(specs.len(), 19);
    assert_eq!(specs.len(), InboundProtocol::ALL.len());

    let mut seen = std::collections::HashSet::new();
    for proto in InboundProtocol::ALL {
        let spec = proto.spec();
        assert!(seen.insert(spec.id), "duplicate spec id: {}", spec.id);
        assert_eq!(spec.id, proto.as_str());
        assert_eq!(spec.label, proto.label());
        assert_eq!(spec.supports_ech, proto.supports_ech());
        assert_eq!(spec.supports_ktls, proto.supports_ktls());
        assert_eq!(spec.tls_mode != "none", proto.supports_tls_cert());
        assert_eq!(spec.supports_transport, proto.supports_transport());
        assert_eq!(spec.supports_fallbacks, proto.supports_fallbacks());
        assert!(
            matches!(spec.tls_mode, "required" | "optional" | "none"),
            "invalid tls_mode for {}: {}",
            spec.id,
            spec.tls_mode
        );
        assert!(!spec.default_tag.is_empty());
        assert!(spec.default_port > 0);
        if spec.supports_ktls && !matches!(proto, InboundProtocol::Http | InboundProtocol::Mixed) {
            assert!(
                spec.supports_ech,
                "TCP+TLS kTLS protocol {} should also support ECH",
                spec.id
            );
        }
    }

    assert!(InboundProtocol::VlessReality.supports_transport());
    assert!(InboundProtocol::VlessTls.supports_transport());
    assert!(InboundProtocol::TrojanTls.supports_transport());
    assert!(InboundProtocol::VmessWs.supports_transport());
    assert!(!InboundProtocol::Sudoku.supports_transport());
    assert!(!InboundProtocol::TrustTunnel.supports_transport());
    assert!(InboundProtocol::TrustTunnel.supports_ech());
    assert!(InboundProtocol::TrustTunnel.supports_ktls());
    assert!(!InboundProtocol::Http.supports_ech());
    assert!(!InboundProtocol::Mixed.supports_ech());
    assert!(!InboundProtocol::Sudoku.supports_ech());
    assert!(InboundProtocol::Sudoku.supports_fallbacks());
    assert!(InboundProtocol::Hysteria2.spec().supports_xray);
}

#[test]
fn xray_v26_flat_outbounds_hysteria2_finalmask_and_xhttp_extra() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "sg-1".into(),
            public_host: "sg.example.com".into(),
            group_name: "SG".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/sg.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();

    // Backward-compat: legacy JSON without new XHTTP fields deserializes cleanly
    let legacy_params: InboundParams =
        serde_json::from_str(r#"{"transport_type":"xhttp","xhttp_path":"/old"}"#).unwrap();
    assert_eq!(legacy_params.xhttp_x_padding_bytes, None);
    assert!(!legacy_params.xhttp_no_sse_header);
    assert_eq!(legacy_params.xhttp_sc_max_each_post_bytes, None);
    assert_eq!(legacy_params.xhttp_sc_max_buffered_posts, None);
    assert_eq!(legacy_params.xhttp_sc_stream_up_server_secs, None);
    let ser = serde_json::to_value(&legacy_params).unwrap();
    assert!(ser.get("xhttp_no_sse_header").is_none());
    assert!(ser.get("xhttp_x_padding_bytes").is_none());

    // 1. VLESS+REALITY + xhttp_h3 (must NOT emit h3/alpn) + XHTTP extra
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "reality-xh".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "0.0.0.0".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                reality_server_name: Some("www.apple.com".into()),
                reality_public_key: Some("pbk-test".into()),
                reality_short_id: Some("abcd".into()),
                reality_mldsa65_verify: Some("pqv-test".into()),
                transport_type: Some("xhttp".into()),
                xhttp_path: Some("/xh".into()),
                xhttp_host: Some("cdn.example.com".into()),
                xhttp_mode: Some("packet-up".into()),
                xhttp_h3: true,
                xhttp_x_padding_bytes: Some("100-1000".into()),
                xhttp_no_sse_header: true,
                xhttp_sc_max_each_post_bytes: Some(1_000_000),
                xhttp_sc_max_buffered_posts: Some(30),
                xhttp_sc_stream_up_server_secs: Some("20-80".into()),
                ..Default::default()
            },
        })
        .unwrap();

    // 2. VLESS+TLS + allow_insecure=false (must omit allowInsecure)
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vless-tls".into(),
            protocol: InboundProtocol::VlessTls,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8443,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/c.pem".into()),
                tls_key_path: Some("/tmp/k.pem".into()),
                sni: Some("tls.example.com".into()),
                allow_insecure: false,
                ..Default::default()
            },
        })
        .unwrap();

    // 3. Trojan+TLS + allow_insecure=true
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "trojan-in".into(),
            protocol: InboundProtocol::TrojanTls,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8444,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/c.pem".into()),
                tls_key_path: Some("/tmp/k.pem".into()),
                allow_insecure: true,
                ..Default::default()
            },
        })
        .unwrap();

    // 4. Hysteria2 + salamander + bandwidth
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-sal".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8445,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/c.pem".into()),
                tls_key_path: Some("/tmp/k.pem".into()),
                sni: Some("hy2.example.com".into()),
                obfs_type: Some("salamander".into()),
                obfs_password: Some("sal-pw".into()),
                up_mbps: Some(50),
                down_mbps: Some(200),
                ..Default::default()
            },
        })
        .unwrap();

    // 5. Hysteria2 + gecko
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "hy2-gecko".into(),
            protocol: InboundProtocol::Hysteria2,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8446,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/c.pem".into()),
                tls_key_path: Some("/tmp/k.pem".into()),
                obfs_type: Some("gecko".into()),
                obfs_password: Some("gecko-pw".into()),
                gecko_min_packet_size: Some(64),
                gecko_max_packet_size: Some(1200),
                ..Default::default()
            },
        })
        .unwrap();

    // 6. VMess + SOCKS5 + HTTP
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "vmess-in".into(),
            protocol: InboundProtocol::VmessWs,
            listen_ip: "0.0.0.0".into(),
            listen_port: 10086,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "socks-in".into(),
            protocol: InboundProtocol::Socks5,
            listen_ip: "0.0.0.0".into(),
            listen_port: 1080,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "http-in".into(),
            protocol: InboundProtocol::Http,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8081,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();

    // 7. VLESS+TLS + XHTTP (without h3 so Clash exports xhttp-opts)
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "tls-xh".into(),
            protocol: InboundProtocol::VlessTls,
            listen_ip: "0.0.0.0".into(),
            listen_port: 8447,
            public_port: None,
            enabled: true,
            params: InboundParams {
                tls_cert_path: Some("/tmp/c.pem".into()),
                tls_key_path: Some("/tmp/k.pem".into()),
                transport_type: Some("xhttp".into()),
                xhttp_path: Some("/xh-tls".into()),
                xhttp_x_padding_bytes: Some("100-1000".into()),
                xhttp_no_sse_header: true,
                xhttp_sc_max_each_post_bytes: Some(500_000),
                ..Default::default()
            },
        })
        .unwrap();

    let user = store
        .create_user(CreateUserRequest {
            username: "carol".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["SG".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();
    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let users = vec![user.clone()];
    let endpoints: Vec<(&Node, &Inbound)> = inbounds.iter().map(|ib| (&node, ib)).collect();

    // Compiler: REALITY+xhttp_h3 omits h3; emits x_padding object, no_sse_header, sc_max_*, sc_stream_up_server_secs
    let compiled = crate::compiler::compile_node_config(&node, &inbounds, &users, 0).unwrap();
    let comp_xh = compiled.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "reality-xh")
        .unwrap();
    assert!(comp_xh["transport"].get("h3").is_none());
    assert_eq!(
        comp_xh["transport"]["x_padding"],
        json!({ "from": 100, "to": 1000 })
    );
    assert_eq!(comp_xh["transport"]["no_sse_header"], true);
    assert_eq!(comp_xh["transport"]["sc_max_each_post_bytes"], 1_000_000);
    assert_eq!(comp_xh["transport"]["sc_max_buffered_posts"], 30);
    assert_eq!(comp_xh["transport"]["sc_stream_up_server_secs"], "20-80");

    // Xray v26 JSON
    let xr: Value = serde_json::from_str(&render_xray_json_with_info(
        &user,
        &endpoints,
        &["INFO-NODE".to_owned()],
    ))
    .unwrap();
    let obs = xr["outbounds"].as_array().unwrap();
    let find = |tag: &str| obs.iter().find(|o| o["tag"] == tag).unwrap();

    let rx = find("sg-1-reality-xh");
    assert_eq!(rx["settings"]["address"], "sg.example.com");
    assert_eq!(rx["settings"]["port"], 443);
    assert_eq!(rx["settings"]["id"], user.uuid);
    assert_eq!(rx["settings"]["encryption"], "none");
    assert!(rx["settings"].get("vnext").is_none());
    assert!(rx["settings"].get("flow").is_none());
    let reality_ib = inbounds.iter().find(|i| i.tag == "reality-xh").unwrap();
    let expected_pbk = reality_ib.params.reality_public_key.as_deref().unwrap();
    assert!(!expected_pbk.is_empty());
    assert_eq!(
        rx["streamSettings"]["realitySettings"]["password"],
        expected_pbk
    );
    assert!(
        rx["streamSettings"]["realitySettings"]
            .get("publicKey")
            .is_none()
    );
    assert_eq!(
        rx["streamSettings"]["realitySettings"]["mldsa65Verify"],
        "pqv-test"
    );
    assert_eq!(
        rx["streamSettings"]["xhttpSettings"]["extra"],
        json!({
            "xPaddingBytes": "100-1000",
            "noSSEHeader": true,
            "scMaxEachPostBytes": 1_000_000,
            "scMaxBufferedPosts": 30,
            "scStreamUpServerSecs": "20-80"
        })
    );

    let vt = find("sg-1-vless-tls");
    assert_eq!(vt["settings"]["flow"], "xtls-rprx-vision");
    assert!(
        vt["streamSettings"]["tlsSettings"]
            .get("allowInsecure")
            .is_none()
    );

    let tr = find("sg-1-trojan-in");
    assert_eq!(tr["settings"]["address"], "sg.example.com");
    assert_eq!(tr["settings"]["password"], user.password);
    assert!(tr["settings"].get("servers").is_none());
    assert_eq!(tr["streamSettings"]["tlsSettings"]["allowInsecure"], true);

    let hy_sal = find("sg-1-hy2-sal");
    assert_eq!(hy_sal["protocol"], "hysteria");
    assert_eq!(
        hy_sal["settings"],
        json!({ "version": 2, "address": "sg.example.com", "port": 8445 })
    );
    assert_eq!(hy_sal["streamSettings"]["network"], "hysteria");
    assert_eq!(hy_sal["streamSettings"]["security"], "tls");
    assert_eq!(
        hy_sal["streamSettings"]["hysteriaSettings"],
        json!({ "version": 2, "auth": user.password, "up_mbps": 50, "down_mbps": 200 })
    );
    assert_eq!(
        hy_sal["streamSettings"]["finalmask"]["udp"][0],
        json!({ "type": "salamander", "settings": { "password": "sal-pw" } })
    );

    let hy_gecko = find("sg-1-hy2-gecko");
    assert_eq!(
        hy_gecko["streamSettings"]["finalmask"]["udp"][0],
        json!({ "type": "salamander", "settings": { "password": "gecko-pw", "packetSize": "64-1200" } })
    );

    let vm = find("sg-1-vmess-in");
    assert_eq!(
        vm["settings"],
        json!({ "address": "sg.example.com", "port": 10086, "id": user.uuid, "security": "auto" })
    );

    let sk = find("sg-1-socks-in");
    assert_eq!(
        sk["settings"],
        json!({ "address": "sg.example.com", "port": 1080, "user": "carol", "pass": user.password })
    );

    let hp = find("sg-1-http-in");
    assert_eq!(
        hp["settings"],
        json!({ "address": "sg.example.com", "port": 8081, "user": "carol", "pass": user.password })
    );

    let info = find("INFO-NODE");
    assert_eq!(
        info["settings"],
        json!({ "address": "127.0.0.1", "port": 1, "method": "aes-128-gcm", "password": "info" })
    );

    // URI: REALITY + xhttp_h3 must NOT include &alpn=h3; extra must be encoded
    let uris = render_uris(&user, &endpoints);
    let rx_uri = uris
        .iter()
        .find(|u| u.contains("sg%2D1%2Dreality%2Dxh"))
        .unwrap();
    assert!(!rx_uri.contains("alpn=h3"));
    assert!(rx_uri.contains("&extra="));
    assert!(rx_uri.contains("xPaddingBytes"));
    assert!(rx_uri.contains("noSSEHeader"));

    // Clash Mihomo xhttp-opts & DNS indentation guard (prevents Rust `"\` whitespace stripping)
    for route_mode in ["rule", "global"] {
        let clash = render_clash_yaml("Test", route_mode, &user, &endpoints, &users);
        assert!(
            clash.contains("\n  default-nameserver:\n    - 223.5.5.5\n"),
            "dns.default-nameserver must stay indented under dns (mode={route_mode})"
        );
        assert!(
            !clash.contains("\ndefault-nameserver:"),
            "default-nameserver must never leak to column 0 (mode={route_mode})"
        );
        let dns_section = clash
            .split("\ndns:\n")
            .nth(1)
            .and_then(|s| s.split("\nhosts:\n").next())
            .expect("dns..hosts section must exist");
        for line in dns_section.lines() {
            assert!(
                line.starts_with("  "),
                "every line under dns: must be indented (mode={route_mode}): {line:?}"
            );
        }
        if route_mode == "rule" {
            assert!(clash.contains("      no-sse-header: true\n"));
            assert!(clash.contains("      x-padding-bytes: \"100-1000\"\n"));
            assert!(clash.contains("      sc-max-each-post-bytes: 500000\n"));
        }
    }
}

#[test]
fn snell_out_of_range_versions_skipped_and_rendered_counts_match() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "cnt-node".into(),
            public_host: "cnt.example.com".into(),
            group_name: "CNT".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: Some(100 * 1024 * 1024 * 1024),
            reset_day: Some(Some(1)),
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/cnt.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcd".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();

    // Valid VLESS+REALITY (supported by all 4)
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "reality-ok".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "0.0.0.0".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    // Valid Snell v6 (Clash + sing-box only, not Xray or URI)
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "snell-v6-ok".into(),
            protocol: InboundProtocol::Snell,
            listen_ip: "0.0.0.0".into(),
            listen_port: 6160,
            public_port: None,
            enabled: true,
            params: InboundParams {
                snell_version: Some(6),
                ..Default::default()
            },
        })
        .unwrap();
    let user = store
        .create_user(CreateUserRequest {
            username: "counter".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec!["CNT".into()],
            quota_bytes: 0,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();

    // Out-of-range Snell versions (0, 3, 7) must be skipped by both Clash and sing-box
    for (idx, bad_ver) in [0u8, 3, 7].into_iter().enumerate() {
        let ib = Inbound {
            id: 900 + idx as i64,
            node_id: node.id,
            tag: format!("snell-bad-{bad_ver}"),
            protocol: InboundProtocol::Snell,
            listen_ip: "0.0.0.0".into(),
            listen_port: 6200 + idx as u16,
            public_port: None,
            enabled: true,
            params: InboundParams {
                snell_version: Some(bad_ver),
                snell_psk: Some("0123456789abcdef0123456789abcdef".into()),
                ..Default::default()
            },
            created_at_ms: 0,
        };
        let eps = [(&node, &ib)];
        let clash = render_clash_yaml("T", "rule", &user, &eps, std::slice::from_ref(&user));
        assert!(
            !clash.contains(&ib.tag),
            "Clash must skip snell_version={bad_ver}"
        );
        let sb = render_singbox_json("T", "rule", false, &user, &eps, std::slice::from_ref(&user));
        assert!(
            !sb.contains(&ib.tag),
            "sing-box must skip snell_version={bad_ver}"
        );
    }

    let inbounds = store.list_inbounds(Some(node.id)).unwrap();
    let users = store.list_users().unwrap();
    let preview = build_user_preview(&AppSettings::default(), &user, &[node], &inbounds, &users);

    assert_eq!(preview.node_count, 2);
    // Quota info label adds 1 display entry to uris, clash, singbox, xray, but rendered_counts excludes it
    assert_eq!(
        preview.rendered_counts,
        Some(crate::models::FormatNodeCounts {
            clash: 2,
            singbox: 2,
            xray: 1,
            uri: 1,
        })
    );
}
