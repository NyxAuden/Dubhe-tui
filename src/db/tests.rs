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

#[test]
fn fail_closed_on_corrupted_sqlite_rows_and_out_of_range_ints() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "fc-node".into(),
            public_host: "fc.example.com".into(),
            group_name: "default".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/fc.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "0123456789abcdef0123".into(),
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
            tag: "fc-in".into(),
            protocol: InboundProtocol::Socks5,
            listen_ip: "127.0.0.1".into(),
            listen_port: 1080,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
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

    // 损坏 user.allowed_groups 必须报错，绝不能静默变成 [] 放开全部分组访问
    store
        .lock()
        .execute(
            "UPDATE users SET allowed_groups = '{bad json' WHERE id = ?1",
            params![user.id],
        )
        .unwrap();
    assert!(store.get_user(user.id).is_err());
    assert!(store.list_users().is_err());

    // 修复 allowed_groups 后，越界 reset_day 必须报错
    store
        .lock()
        .execute(
            "UPDATE users SET allowed_groups = '[\"HK\"]', reset_day = 29 WHERE id = ?1",
            params![user.id],
        )
        .unwrap();
    assert!(store.get_user(user.id).is_err());

    // 损坏 inbound.protocol 必须报错，绝不能静默变成 VlessReality
    store
        .lock()
        .execute(
            "UPDATE inbounds SET protocol = 'unknown_proto' WHERE id = ?1",
            params![inbound.id],
        )
        .unwrap();
    assert!(store.get_inbound(inbound.id).is_err());

    // 损坏 inbound.params_json 必须报错
    store
        .lock()
        .execute(
            "UPDATE inbounds SET protocol = 'socks5', params_json = 'not-json' WHERE id = ?1",
            params![inbound.id],
        )
        .unwrap();
    assert!(store.get_inbound(inbound.id).is_err());

    // 越界 listen_port 必须报错
    store
        .lock()
        .execute(
            "UPDATE inbounds SET params_json = '{}', listen_port = 70000 WHERE id = ?1",
            params![inbound.id],
        )
        .unwrap();
    assert!(store.get_inbound(inbound.id).is_err());

    // 损坏 node.mode 与 extra_config_json 及越界 reset_day 必须报错
    store
        .lock()
        .execute(
            "UPDATE nodes SET mode = 'bogus' WHERE id = ?1",
            params![node.id],
        )
        .unwrap();
    assert!(store.get_node(node.id).is_err());

    store
        .lock()
        .execute(
            "UPDATE nodes SET mode = 'local', extra_config_json = '{bad' WHERE id = ?1",
            params![node.id],
        )
        .unwrap();
    assert!(store.get_node(node.id).is_err());

    store
        .lock()
        .execute(
            "UPDATE nodes SET extra_config_json = '{}', reset_day = 99 WHERE id = ?1",
            params![node.id],
        )
        .unwrap();
    assert!(store.get_node(node.id).is_err());
}

#[test]
fn users_reject_negative_quota_expiry_and_renew_days() {
    let store = Store::open_in_memory().unwrap();
    // 负数 quota / expires 必须拒绝
    assert!(
        store
            .create_user(CreateUserRequest {
                username: "neg-quota".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: -1,
                expires_at_ms: None,
                reset_day: None,
            })
            .is_err()
    );
    assert!(
        store
            .create_user(CreateUserRequest {
                username: "neg-exp".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: Some(-100),
                reset_day: None,
            })
            .is_err()
    );

    // 0 表示不限流量 / 永不过期，必须允许
    let user = store
        .create_user(CreateUserRequest {
            username: "valid-zero".into(),
            note: String::new(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: Some(0),
            reset_day: None,
        })
        .unwrap();
    assert_eq!(user.quota_bytes, 0);
    assert_eq!(user.expires_at_ms, None);

    // 更新为负数必须拒绝
    assert!(
        store
            .update_user(
                user.id,
                UpdateUserRequest {
                    quota_bytes: Some(-5),
                    ..Default::default()
                },
            )
            .is_err()
    );
    assert!(
        store
            .update_user(
                user.id,
                UpdateUserRequest {
                    expires_at_ms: Some(Some(-1)),
                    ..Default::default()
                },
            )
            .is_err()
    );

    // renew_user 负数天必须拒绝，0 天允许（永不过期）
    assert!(
        store
            .renew_user(
                user.id,
                crate::models::RenewUserRequest {
                    days: -1,
                    reset_traffic: false,
                },
            )
            .is_err()
    );
    let renewed = store
        .renew_user(
            user.id,
            crate::models::RenewUserRequest {
                days: 0,
                reset_traffic: false,
            },
        )
        .unwrap();
    assert_eq!(renewed.expires_at_ms, None);
}

#[test]
fn inbound_rejects_half_filled_tls_and_ech_without_overwriting() {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "sec-node".into(),
            public_host: "sec.example.com".into(),
            group_name: "default".into(),
            mode: NodeMode::Local,
            enabled: true,
            traffic_multiplier: 1.0,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/tmp/sec.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "0123456789abcdef0123".into(),
            dubhe_pid_file: None,
            agent_url: None,
            agent_token: None,
            agent_ca_cert: None,
            extra_config: None,
        })
        .unwrap();

    // TLS 只填 cert 或只填 key 必须报错
    assert!(
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "tls-cert-only".into(),
                protocol: InboundProtocol::VmessWs,
                listen_ip: "::".into(),
                listen_port: 8443,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: Some("/tmp/cert.pem".into()),
                    tls_key_path: None,
                    ..Default::default()
                },
            })
            .is_err()
    );
    assert!(
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "tls-key-only".into(),
                protocol: InboundProtocol::Http,
                listen_ip: "::".into(),
                listen_port: 8444,
                public_port: None,
                enabled: true,
                params: InboundParams {
                    tls_cert_path: None,
                    tls_key_path: Some("/tmp/key.pem".into()),
                    ..Default::default()
                },
            })
            .is_err()
    );

    // ECH 半填（即使填了 ech_public_name）必须报错，且 autofill 绝不覆盖用户填写的那一半
    let ech = crate::crypto::generate_ech_keypair("cloudflare-ech.com").unwrap();
    let mut half_params = InboundParams {
        tls_cert_path: Some("/tmp/cert.pem".into()),
        tls_key_path: Some("/tmp/key.pem".into()),
        ech_public_name: Some("cloudflare-ech.com".into()),
        ech_config: Some(ech.config_base64.clone()),
        ech_private_key: None,
        ..Default::default()
    };
    super::autofill::autofill_inbound_params(InboundProtocol::AnyTls, &mut half_params).unwrap();
    assert_eq!(
        half_params.ech_config.as_deref(),
        Some(ech.config_base64.as_str())
    );
    assert!(half_params.ech_private_key.is_none());
    assert!(crate::crypto::validate_ech_params(&half_params).is_err());

    assert!(
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "ech-half".into(),
                protocol: InboundProtocol::AnyTls,
                listen_ip: "::".into(),
                listen_port: 8445,
                public_port: None,
                enabled: true,
                params: half_params,
            })
            .is_err()
    );

    // ECH public_name 为 IP / 空白 / 非法 DNS 域名必须报错
    assert!(crate::crypto::generate_ech_keypair("1.1.1.1").is_err());
    assert!(crate::crypto::generate_ech_keypair("bad domain.com").is_err());
    assert!(crate::crypto::generate_ech_keypair("").is_err());

    // ECH previous_keys 半填必须报错
    let bad_prev = InboundParams {
        ech_config: Some(ech.config_base64.clone()),
        ech_private_key: Some(ech.private_key_base64.clone()),
        ech_previous_config: Some(ech.config_base64.clone()),
        ech_previous_private_key: None,
        ..Default::default()
    };
    assert!(crate::crypto::validate_ech_params(&bad_prev).is_err());

    // 损坏 ECH config / 非 32 字节私钥在编译期也必须报错
    let mut bad_priv = InboundParams {
        tls_cert_path: Some("/tmp/cert.pem".into()),
        tls_key_path: Some("/tmp/key.pem".into()),
        ech_config: Some(ech.config_base64.clone()),
        ech_private_key: Some("AQID".into()),
        ..Default::default()
    };
    assert!(crate::crypto::validate_ech_params(&bad_priv).is_err());
    bad_priv.ech_config = Some("!!!invalid!!!".into());
    bad_priv.ech_private_key = Some(ech.private_key_base64.clone());
    assert!(crate::crypto::validate_ech_params(&bad_priv).is_err());

    // format_ech_https_rr 默认不强塞 alpn="h3,h2"，with_alpn 可按需追加
    let rr_default = crate::crypto::format_ech_https_rr("example.com", &ech.config_base64);
    assert!(!rr_default.contains("alpn="));
    assert!(rr_default.contains(&format!("ech=\"{}\"", ech.config_base64)));
    let rr_alpn =
        crate::crypto::format_ech_https_rr_with_alpn("example.com", &ech.config_base64, Some("h2"));
    assert!(rr_alpn.contains("alpn=\"h2\""));

    // validate_agent_url 严格校验
    assert!(crate::node_ops::validate_agent_url("https://agent.example.com:9290").is_ok());
    assert!(crate::node_ops::validate_agent_url("http://127.0.0.1:9290").is_ok());
    assert!(crate::node_ops::validate_agent_url("http://[::1]:9290").is_ok());
    assert!(crate::node_ops::validate_agent_url("http://localhost:9290").is_ok());
    assert!(crate::node_ops::validate_agent_url("http://agent.example.com:9290").is_err());
    assert!(
        crate::node_ops::validate_agent_url("https://user:pass@agent.example.com:9290").is_err()
    );
    assert!(crate::node_ops::validate_agent_url("https://agent.example.com:9290?a=1").is_err());
    assert!(crate::node_ops::validate_agent_url("ftp://agent.example.com:9290").is_err());
    assert!(crate::node_ops::validate_agent_url("https://agent.example.com:9290\n").is_ok()); // trimmed
    assert!(crate::node_ops::validate_agent_url("https://agent.example.com\x07:9290").is_err());
}
