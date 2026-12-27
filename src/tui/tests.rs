use super::*;
use crate::db::Store;
use crate::models::{
    CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundParams, InboundProtocol,
    NodeDeployment, NodeMode, OverviewResponse,
};
use crate::subscription::build_user_preview;
use jiff::Timestamp;
use ratatui::backend::TestBackend;
use state::{CommandPaletteModal, FormField, NodeSort, UserFilter, UserSort};

fn sample_state() -> AppState {
    let store = Store::open_in_memory().unwrap();
    let node = store
        .create_node(CreateNodeRequest {
            name: "hk-1".into(),
            public_host: "hk.example.com".into(),
            group_name: "HK".into(),
            mode: NodeMode::Agent,
            enabled: true,
            traffic_multiplier: 1.5,
            quota_bytes: None,
            reset_day: None,
            dubhe_bin: "dubhe".into(),
            dubhe_config_path: "/etc/dubhe/config.json".into(),
            dubhe_api_addr: "127.0.0.1:9090".into(),
            dubhe_api_token: "token_0123456789abcdef".into(),
            dubhe_pid_file: None,
            agent_url: Some("https://hk.example.com:9290".into()),
            agent_token: Some("agent_secret_0123456789".into()),
            agent_ca_cert: Some("/etc/dubhe/certs/ca.pem".into()),
            extra_config: None,
        })
        .unwrap();
    store
        .create_inbound(CreateInboundRequest {
            node_id: node.id,
            tag: "reality-443".into(),
            protocol: InboundProtocol::VlessReality,
            listen_ip: "0.0.0.0".into(),
            listen_port: 443,
            public_port: None,
            enabled: true,
            params: InboundParams::default(),
        })
        .unwrap();
    let now_ms = Timestamp::now().as_millisecond();
    let alice = store
        .create_user(CreateUserRequest {
            username: "alice".into(),
            note: "vip".into(),
            enabled: true,
            allowed_groups: vec!["HK".into()],
            quota_bytes: 100 * 1024 * 1024 * 1024,
            expires_at_ms: Some(now_ms + 3 * 86_400_000),
            reset_day: Some(1),
        })
        .unwrap();
    let _expired = store
        .create_user(CreateUserRequest {
            username: "old_bob".into(),
            note: "expired".into(),
            enabled: true,
            allowed_groups: vec![],
            quota_bytes: 0,
            expires_at_ms: Some(now_ms - 86_400_000),
            reset_day: None,
        })
        .unwrap();

    store
        .record_sub_access(
            Some(alice.id),
            "alice",
            "203.0.113.8",
            "ClashVerge/2.0",
            "clash",
            200,
        )
        .unwrap();

    let settings = store.get_settings().unwrap();
    let nodes = store.list_nodes().unwrap();
    let inbounds = store.list_inbounds(None).unwrap();
    let users = store.list_users().unwrap();
    let events = store.list_events(20).unwrap();
    let daily_traffic = store.daily_traffic_series(7, None).unwrap();
    let recent_sub_logs = store.list_sub_access_logs(None, 20).unwrap();
    let preview = build_user_preview(&settings, &alice, &nodes, &inbounds, &users);

    let mut app = AppState::default();
    app.update_overview(OverviewResponse {
        now_ms,
        settings,
        total_nodes: nodes.len(),
        online_nodes: 1,
        total_inbounds: inbounds.len(),
        total_users: users.len(),
        active_users: 1,
        expired_users: 1,
        over_quota_users: 0,
        active_connections: 2,
        cluster_uplink: 1024 * 1024,
        cluster_downlink: 4 * 1024 * 1024,
        nodes,
        inbounds,
        users,
        events,
        daily_traffic,
        recent_sub_logs,
    });
    app.sub_preview_cache = Some(preview);
    app
}

#[test]
fn form_field_utf8_cursor_editing_and_protocol_defaults() {
    let mut f = FormField::new("备注", "测试A", "");
    f.move_left();
    f.insert_char('中');
    assert_eq!(f.value, "测试中A");
    f.backspace();
    assert_eq!(f.value, "测试A");
    f.home();
    f.delete();
    assert_eq!(f.value, "试A");
    f.end();
    f.clear();
    assert!(f.value.is_empty());

    let mut app = sample_state();
    app.open_add_inbound_modal();
    let Some(Modal::Form(mut form)) = app.modal.take() else {
        panic!("应打开表单弹窗");
    };
    let wg_idx = InboundProtocol::ALL
        .iter()
        .position(|p| *p == InboundProtocol::Wireguard)
        .unwrap();
    form.selectors[1].selected = wg_idx;
    form.sync_inbound_protocol_defaults();
    assert_eq!(form.fields[0].value, "wg-51820");
    assert_eq!(form.fields[1].value, "51820");
}

#[test]
fn user_filter_sorting_multiselect_and_palette_fuzzy_search() {
    let mut app = sample_state();
    assert_eq!(app.filtered_users().len(), 2);

    // 筛选
    app.user_filter = UserFilter::ExpiringSoon;
    assert_eq!(app.filtered_users().len(), 1);
    assert_eq!(app.filtered_users()[0].username, "alice");

    app.user_filter = UserFilter::Expired;
    assert_eq!(app.filtered_users().len(), 1);
    assert_eq!(app.filtered_users()[0].username, "old_bob");

    app.user_filter = UserFilter::All;
    // 排序：按订阅拉取次数降序，alice(1次)应排在 old_bob(0次) 之前
    app.user_sort = UserSort::SubPullsDesc;
    assert_eq!(app.filtered_users()[0].username, "alice");
    app.user_sort = UserSort::NameAsc;
    assert_eq!(app.filtered_users()[0].username, "alice");

    // 节点排序循环
    app.node_sort = NodeSort::TrafficDesc;
    assert_eq!(app.filtered_nodes().len(), 1);

    // 命令面板模糊搜索同时能命中页面、节点与用户
    assert!(
        app.palette_items("hk-1")
            .iter()
            .any(|p| p.category == "节点")
    );
    assert!(
        app.palette_items("alice")
            .iter()
            .any(|p| p.category == "用户")
    );
    assert!(
        app.palette_items("backup")
            .iter()
            .any(|p| p.category == "操作")
    );
}

#[test]
fn headless_render_all_themes_tabs_and_modals_across_narrow_and_wide() {
    let mut app = sample_state();
    app.in_flight_jobs = 2;
    app.selected_user_ids.insert(1);
    app.selected_node_ids.insert(1);

    for &theme_id in ThemeId::ALL {
        app.theme_id = theme_id;
        for (w, h) in [(80u16, 24u16), (140u16, 40u16)] {
            let backend = TestBackend::new(w, h);
            let mut term = Terminal::new(backend).unwrap();

            // 1. 离线引导页
            let disconnected = AppState {
                theme_id,
                ..AppState::default()
            };
            term.draw(|f| draw_app(f, &disconnected)).unwrap();

            // 2. 全部 6 个标签页（含搜索栏与右侧审查侧栏）
            app.search_mode = true;
            app.search_query = "hk".into();
            for &tab in Tab::ALL {
                app.tab = tab;
                term.draw(|f| draw_app(f, &app)).unwrap();
            }
            app.search_mode = false;
            app.search_query.clear();

            // 3. 全部 9 类弹窗
            app.open_edit_node_modal();
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.open_edit_inbound_modal();
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.open_edit_settings_modal();
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.open_backup_modal();
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.open_generate_cert_modal();
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.open_agent_command_modal();
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.modal = Some(Modal::CommandPalette(CommandPaletteModal {
                query: "hk".into(),
                selected: 0,
            }));
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.modal = Some(Modal::BatchUsers(BatchUsersModal {
                user_ids: vec![1, 2],
                selected: 2,
            }));
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.modal = Some(Modal::Deployments(DeploymentsModal {
                node_id: 1,
                node_name: "hk-1".into(),
                items: vec![NodeDeployment {
                    id: 1,
                    node_id: 1,
                    deployment_id: "dep-1001".into(),
                    business_hash: "abcdef1234567890".into(),
                    mode: "hot_reload".into(),
                    result: "ok".into(),
                    active_users: 2,
                    config_json: "{\"version\":2}".into(),
                    message: "applied".into(),
                    created_at_ms: Timestamp::now().as_millisecond(),
                }],
                selected: 0,
            }));
            term.draw(|f| draw_app(f, &app)).unwrap();

            app.modal = Some(Modal::Help);
            term.draw(|f| draw_app(f, &app)).unwrap();

            let preview = app.sub_preview_cache.clone().unwrap();
            app.modal = Some(Modal::SubPreview(Box::new(SubPreviewModal {
                user_id: 1,
                preview,
                url_kind: state::SubUrlKind::Clash,
                show_body: false,
                scroll: 0,
            })));
            term.draw(|f| draw_app(f, &app)).unwrap();
            app.modal = None;
        }
    }
}
