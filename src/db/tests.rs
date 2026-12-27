use jiff::civil::date;
use jiff::{Timestamp, tz::TimeZone};
use rusqlite::params;
use tempfile::TempDir;

use crate::models::{
    CreateInboundRequest, CreateNodeRequest, CreateUserRequest, DubheUserStat, InboundParams,
    InboundProtocol, NodeMode, UpdateUserRequest,
};

use super::Store;

#[cfg(unix)]
#[test]
fn open_tightens_parent_dir_and_db_file_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let parent = dir.path().join("data");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let db_path = parent.join("panel.db");
    std::fs::write(&db_path, b"").unwrap();
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let _store = Store::open(&db_path).unwrap();
    let dir_mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
    let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    // 已存在目录保持原权限，仅收紧数据库文件。
    assert_eq!(dir_mode, 0o755);
    assert_eq!(file_mode, 0o600);

    // 本次新建的最终父目录收紧到 0700。
    let nested = dir.path().join("nested");
    let nested_db = nested.join("panel.db");
    let _store = Store::open(&nested_db).unwrap();
    let nested_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
    assert_eq!(nested_mode, 0o700);
    let nested_file_mode = std::fs::metadata(&nested_db).unwrap().permissions().mode() & 0o777;
    assert_eq!(nested_file_mode, 0o600);
}

#[test]
fn traffic_multiplier_restart_safety_daily_analytics_and_backup() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("main.db");
    let store = Store::open(&db_path).unwrap();

    // 倍率 2.0x 专线节点。
    let node = store
        .create_node(CreateNodeRequest {
            name: "hk-iepl".into(),
            public_host: "hk.example.com".into(),
            group_name: "HK".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 2.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/dubhe.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "0123456789abcdef0123".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let alice = store
        .create_user(CreateUserRequest {
            username: "alice".into(),
            note: "vip".into(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 10_000,
            expires_at_ms: None,
            reset_day: Some(15),
        })
        .unwrap();

    // 首次 100 / 200 × 2.0x = 200 / 400。
    let (du, dd) = store
        .ingest_user_stats(
            node.id,
            &[DubheUserStat {
                inbound: "reality".into(),
                user: "alice".into(),
                uplink: 100,
                downlink: 200,
                since_ms: 1_000,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();
    assert_eq!((du, dd), (200, 400));

    // 增长到 150 / 350 -> 原始增量 50 / 150 × 2.0x = 100 / 300。
    let (du, dd) = store
        .ingest_user_stats(
            node.id,
            &[DubheUserStat {
                inbound: "reality".into(),
                user: "alice".into(),
                uplink: 150,
                downlink: 350,
                since_ms: 1_000,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();
    assert_eq!((du, dd), (100, 300));

    // 内核重启后归零再跑 40 / 60 × 2.0x = 80 / 120 -> 累计 380 / 820。
    let (du, dd) = store
        .ingest_user_stats(
            node.id,
            &[DubheUserStat {
                inbound: "reality".into(),
                user: "alice".into(),
                uplink: 40,
                downlink: 60,
                since_ms: 2_000,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();
    assert_eq!((du, dd), (80, 120));

    let updated = store.get_user(alice.id).unwrap().unwrap();
    assert_eq!((updated.used_uplink, updated.used_downlink), (380, 820));

    // 7 天每日序列最后一天应等于今日计费总和。
    let series = store.daily_traffic_series(7, None).unwrap();
    assert_eq!(series.len(), 7);
    assert_eq!(series.last().unwrap().total(), 1200);

    // 在线 VACUUM INTO 备份验证。
    let bak_path = dir.path().join("backup.db");
    store.backup_to(&bak_path).unwrap();
    let reopened = Store::open(&bak_path).unwrap();
    assert_eq!(
        reopened.get_user(alice.id).unwrap().unwrap().used_total(),
        1200
    );

    // 月度自动重置幂等性（动态取下个自然月，避免依赖运行日期）。
    let today = Timestamp::now().to_zoned(TimeZone::UTC).date();
    let (next_year, next_month) = if today.month() == 12 {
        (today.year() + 1, 1)
    } else {
        (today.year(), today.month() + 1)
    };
    let d14 = date(next_year, next_month, 14)
        .at(12, 0, 0, 0)
        .to_zoned(TimeZone::UTC)
        .unwrap()
        .timestamp();
    assert_eq!(store.run_billing_resets(d14).unwrap(), 0);
    let d15 = date(next_year, next_month, 15)
        .at(0, 5, 0, 0)
        .to_zoned(TimeZone::UTC)
        .unwrap()
        .timestamp();
    assert_eq!(store.run_billing_resets(d15).unwrap(), 1);
    assert_eq!(store.get_user(alice.id).unwrap().unwrap().used_total(), 0);
    assert_eq!(store.run_billing_resets(d15).unwrap(), 0);
}

#[test]
fn node_quota_circuit_breaker_and_independent_reset_days() {
    let store = Store::open_in_memory().unwrap();

    // US: 1500B / 每月 22 日重置 / 2.0x; HK: 1000B / 每月 20 日重置 / 2.0x
    let us = store
        .create_node(CreateNodeRequest {
            name: "us-aiyun".into(),
            public_host: "us.example.com".into(),
            group_name: "US".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 2.0,
            quota_bytes: Some(1_500),
            reset_day: Some(Some(22)),
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/us.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "0123456789abcdef0123".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let hk = store
        .create_node(CreateNodeRequest {
            name: "hk-vpsquan".into(),
            public_host: "hk.example.com".into(),
            group_name: "HK".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 2.0,
            quota_bytes: Some(1_000),
            reset_day: Some(Some(20)),
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/hk.json".into(),
            dubhe_api_addr: "127.0.0.1:9091".into(),
            dubhe_api_token: "0123456789abcdef0124".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    for (nid, tag, port) in [(us.id, "01", 443), (hk.id, "01", 443)] {
        store
            .create_inbound(CreateInboundRequest {
                node_id: nid,
                tag: tag.into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "::".into(),
                listen_port: port,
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
            quota_bytes: 2_500,
            expires_at_ms: None,
            reset_day: Some(22),
        })
        .unwrap();

    // US 跑 200+100=300 原始字节 × 2.0x = 600B (<1500B); HK 跑 200+300=500 原始字节 × 2.0x = 1000B (==1000B 触发熔断!)
    store
        .ingest_user_stats(
            us.id,
            &[DubheUserStat {
                inbound: "01".into(),
                user: "default".into(),
                uplink: 200,
                downlink: 100,
                since_ms: 100,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();
    store
        .ingest_user_stats(
            hk.id,
            &[DubheUserStat {
                inbound: "01".into(),
                user: "default".into(),
                uplink: 200,
                downlink: 300,
                since_ms: 100,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();

    let us_now = store.get_node(us.id).unwrap().unwrap();
    let hk_now = store.get_node(hk.id).unwrap().unwrap();
    assert_eq!(us_now.used_total(), 600);
    assert!(!us_now.is_over_quota());
    assert_eq!(hk_now.used_total(), 1_000);
    assert!(hk_now.is_over_quota());

    // 仅 HK 触发超额熔断：编译时 HK 活跃用户为 0、US 仍保留 default；订阅仅保留 US！
    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();
    let us_compiled = crate::compiler::compile_node_config(&us_now, &inbounds, &users, 0).unwrap();
    let hk_compiled = crate::compiler::compile_node_config(&hk_now, &inbounds, &users, 0).unwrap();
    assert_eq!(us_compiled.active_usernames, vec!["default".to_owned()]);
    assert!(hk_compiled.active_usernames.is_empty());

    let eps = crate::subscription::user_endpoints(&user, &nodes, &inbounds);
    assert_eq!(eps.len(), 1);
    assert_eq!(eps[0].0.id, us.id);

    // 动态取下个自然月：20 日仅重置 HK 节点并恢复，US 与用户暂不重置！
    let today = Timestamp::now().to_zoned(TimeZone::UTC).date();
    let (next_year, next_month) = if today.month() == 12 {
        (today.year() + 1, 1)
    } else {
        (today.year(), today.month() + 1)
    };
    let d20 = date(next_year, next_month, 20)
        .at(0, 10, 0, 0)
        .to_zoned(TimeZone::UTC)
        .unwrap()
        .timestamp();
    assert_eq!(store.run_billing_resets(d20).unwrap(), 1);
    assert_eq!(store.get_node(hk.id).unwrap().unwrap().used_total(), 0);
    assert!(!store.get_node(hk.id).unwrap().unwrap().is_over_quota());
    assert_eq!(store.get_node(us.id).unwrap().unwrap().used_total(), 600);
    assert_eq!(
        store.get_user(user.id).unwrap().unwrap().used_total(),
        1_600
    );

    // 下个月 22 日重置 US 节点与 default 用户，HK 幂等不重复重置！
    let d22 = date(next_year, next_month, 22)
        .at(0, 10, 0, 0)
        .to_zoned(TimeZone::UTC)
        .unwrap()
        .timestamp();
    assert_eq!(store.run_billing_resets(d22).unwrap(), 2);
    assert_eq!(store.get_node(us.id).unwrap().unwrap().used_total(), 0);
    assert_eq!(store.get_user(user.id).unwrap().unwrap().used_total(), 0);
    assert_eq!(store.run_billing_resets(d22).unwrap(), 0);
}

#[test]
fn load_subscription_context_skips_users_without_enabled_wireguard() {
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
            dubhe_api_token: "0123456789abcdef0123".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    store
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
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "reality".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "::".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    let wg = store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "wg0".into(),
            protocol: InboundProtocol::Wireguard,
            listen_ip: "0.0.0.0".into(),
            listen_port: 51820,
            public_port: None,
            enabled: false,
            params: InboundParams::default(),
        })
        .unwrap();

    let (settings, nodes, inbounds, users) = store.load_subscription_context().unwrap();
    assert_eq!(settings.sub_route_mode, "rule");
    assert_eq!(nodes.len(), 1);
    assert_eq!(inbounds.len(), 2);
    assert!(
        users.is_empty(),
        "without enabled WireGuard inbound, all_users must be skipped"
    );

    store.toggle_inbound(wg.id).unwrap();
    let (_, _, _, users_with_wg) = store.load_subscription_context().unwrap();
    assert_eq!(users_with_wg.len(), 1);
    assert_eq!(users_with_wg[0].username, "alice");
}

#[test]
fn event_and_sub_log_prune_periodically_every_64_writes() {
    let store = Store::open_in_memory().unwrap();
    {
        let conn = store.lock();
        for i in 0..1005 {
            conn.execute(
                "INSERT INTO events(ts_ms, level, category, message) VALUES (?1, 'info', 't', 'm')",
                params![i as i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO sub_access_logs(user_id, username, client_ip, user_agent, format, status_code, ts_ms)
                 VALUES (NULL, 'u', '127.0.0.1', 'ua', 'clash', 200, ?1)",
                params![i as i64],
            )
            .unwrap();
        }
    }
    // 前 63 次写入不触发裁剪
    for i in 0..63 {
        store.record_event("info", "t", &format!("e{i}")).unwrap();
        store
            .record_sub_access(None, "u", "127.0.0.1", "ua", "clash", 200)
            .unwrap();
    }
    let event_count_before: i64 = store
        .lock()
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .unwrap();
    let sub_count_before: i64 = store
        .lock()
        .query_row("SELECT COUNT(*) FROM sub_access_logs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(event_count_before, 1005 + 63);
    assert_eq!(sub_count_before, 1005 + 63);

    // 第 64 次写入触发裁剪至 1000 条
    store.record_event("info", "t", "trigger").unwrap();
    store
        .record_sub_access(None, "u", "127.0.0.1", "ua", "clash", 200)
        .unwrap();
    let event_count_after: i64 = store
        .lock()
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .unwrap();
    let sub_count_after: i64 = store
        .lock()
        .query_row("SELECT COUNT(*) FROM sub_access_logs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(event_count_after, 1000);
    assert_eq!(sub_count_after, 1000);
}

#[test]
fn setting_reset_day_after_current_day_does_not_wipe_existing_usage() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "jp-billing".into(),
            public_host: "jp.example.com".into(),
            group_name: "JP".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: Some(1_000_000),
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/jp.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "0123456789abcdef0123".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();
    let user = store
        .create_user(CreateUserRequest {
            username: "bob".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 1_000_000,
            expires_at_ms: None,
            reset_day: None,
        })
        .unwrap();

    // 已有用量
    store
        .ingest_user_stats(
            node.id,
            &[DubheUserStat {
                inbound: "reality".into(),
                user: "bob".into(),
                uplink: 120_000,
                downlink: 280_000,
                since_ms: 1_000,
                quota_bytes: 0,
                expires_at_ms: 0,
            }],
        )
        .unwrap();
    assert_eq!(
        store.get_node(node.id).unwrap().unwrap().used_total(),
        400_000
    );
    assert_eq!(
        store.get_user(user.id).unwrap().unwrap().used_total(),
        400_000
    );

    let now = Timestamp::now();
    let today = now.to_zoned(TimeZone::UTC).date();
    let reset_day = (today.day() as u8).min(28);
    let cur_ym = format!("{:04}-{:02}", today.year(), today.month());

    // 修改为当天或已过的 reset_day，应立即标记本月已完成重置，不误清零
    let updated_node = store
        .update_node(
            node.id,
            CreateNodeRequest {
                name: node.name.clone(),
                public_host: node.public_host.clone(),
                group_name: node.group_name.clone(),
                mode: node.mode,
                enabled: node.enabled,
                traffic_multiplier: node.traffic_multiplier,
                quota_bytes: Some(node.quota_bytes),
                reset_day: Some(Some(reset_day)),
                dubhe_bin: node.dubhe_bin.clone(),
                dubhe_config_path: node.dubhe_config_path.clone(),
                dubhe_api_addr: node.dubhe_api_addr.clone(),
                dubhe_api_token: node.dubhe_api_token.clone(),
                dubhe_pid_file: node.dubhe_pid_file.clone(),
                agent_url: node.agent_url.clone(),
                agent_token: node.agent_token.clone(),
                agent_ca_cert: node.agent_ca_cert.clone(),
                extra_config: Some(node.extra_config.clone()),
            },
        )
        .unwrap();
    let updated_user = store
        .update_user(
            user.id,
            UpdateUserRequest {
                reset_day: Some(Some(reset_day)),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(updated_node.last_reset_ym.as_deref(), Some(cur_ym.as_str()));
    assert_eq!(updated_user.last_reset_ym.as_deref(), Some(cur_ym.as_str()));

    assert_eq!(store.run_billing_resets(now).unwrap(), 0);
    assert_eq!(
        store.get_node(node.id).unwrap().unwrap().used_total(),
        400_000
    );
    assert_eq!(
        store.get_user(user.id).unwrap().unwrap().used_total(),
        400_000
    );

    // 推进到下个月该重置日，应正常清零并保持幂等
    let (next_year, next_month) = if today.month() == 12 {
        (today.year() + 1, 1)
    } else {
        (today.year(), today.month() + 1)
    };
    let next_ts = date(next_year, next_month, reset_day as i8)
        .at(0, 5, 0, 0)
        .to_zoned(TimeZone::UTC)
        .unwrap()
        .timestamp();
    assert_eq!(store.run_billing_resets(next_ts).unwrap(), 2);
    assert_eq!(store.get_node(node.id).unwrap().unwrap().used_total(), 0);
    assert_eq!(store.get_user(user.id).unwrap().unwrap().used_total(), 0);
    assert_eq!(store.run_billing_resets(next_ts).unwrap(), 0);
}
