//! 终端键盘/鼠标主界面交互分发：标签页切换、列表排序、多选及各资源标签页快捷键。

use std::collections::HashSet;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

use crate::models::InboundProtocol;

use super::Dispatcher;
use super::action::WorkerCmd;
use super::modal_handlers::{
    handle_modal_key, handle_modal_mouse, handle_sub_export_key, open_confirm, wrap_step,
};
use super::state::{AppState, BatchUsersModal, ConfirmAction, Modal, RenewModal, Tab};

pub(super) use crate::crypto::redact_config_secrets;

fn toggle_single_id(set: &mut HashSet<i64>, id: i64) {
    if !set.remove(&id) {
        set.insert(id);
    }
}

fn toggle_all_ids(
    app: &mut AppState,
    set_users: bool,
    visible_ids: Vec<i64>,
    clear_msg: &str,
    select_fmt: &str,
) {
    if visible_ids.is_empty() {
        return;
    }
    let set = if set_users {
        &mut app.selected_user_ids
    } else {
        &mut app.selected_node_ids
    };
    if visible_ids.iter().all(|id| set.contains(id)) {
        for id in visible_ids {
            set.remove(&id);
        }
        app.set_toast(false, clear_msg);
    } else {
        for id in visible_ids {
            set.insert(id);
        }
        let count = set.len();
        app.set_toast(false, select_fmt.replace("{}", &count.to_string()));
    }
}

pub(super) fn handle_mouse(disp: &Dispatcher, app: &mut AppState, mouse: MouseEvent) {
    if app.modal.is_some() {
        handle_modal_mouse(app, mouse);
        return;
    }
    match mouse.kind {
        MouseEventKind::ScrollDown | MouseEventKind::ScrollUp => {
            let delta = if matches!(mouse.kind, MouseEventKind::ScrollDown) {
                1
            } else {
                -1
            };
            move_selection(app, delta);
            if app.tab == Tab::Subscriptions {
                disp.refresh_sub_preview(app, false);
            }
            app.mark_dirty();
        }
        MouseEventKind::Down(MouseButton::Left) if mouse.row <= 2 => {
            let tab_idx = (mouse.column.saturating_sub(1) / 10) as usize;
            if let Some(&tab) = Tab::ALL.get(tab_idx)
                && tab != app.tab
            {
                switch_tab(disp, app, tab);
            }
        }
        _ => {}
    }
}

pub(super) fn handle_key(disp: &Dispatcher, app: &mut AppState, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }
    if app.modal.is_some() {
        handle_modal_key(disp, app, key);
        return;
    }
    if app.search_mode {
        handle_search_key(app, key);
        return;
    }
    if key.code == KeyCode::Char(':')
        || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p'))
    {
        app.open_command_palette();
        return;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('a') {
        toggle_select_all(app);
        return;
    }

    match key.code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => {
            app.modal = Some(Modal::Help);
            app.mark_dirty();
        }
        KeyCode::Char('T') => {
            app.theme_id = app.theme_id.next();
            app.set_toast(false, format!("已切换主题: {}", app.theme_id.label()));
        }
        KeyCode::Char('/') => {
            app.search_mode = true;
            app.mark_dirty();
        }
        KeyCode::Esc if !app.search_query.is_empty() => {
            app.search_query.clear();
            app.clamp_selections();
            app.mark_dirty();
        }
        KeyCode::Esc if !app.selected_user_ids.is_empty() || !app.selected_node_ids.is_empty() => {
            app.selected_user_ids.clear();
            app.selected_node_ids.clear();
            app.set_toast(false, "已清空多选");
        }
        KeyCode::Tab => switch_tab(disp, app, app.tab.next()),
        KeyCode::BackTab => switch_tab(disp, app, app.tab.prev()),
        KeyCode::Char(d @ '1'..='6') => {
            switch_tab(disp, app, Tab::ALL[(d as u8 - b'1') as usize]);
        }
        KeyCode::Char('R') => {
            disp.refresh_all(app, true);
            app.set_toast(false, "已发起异步集群刷新");
        }
        KeyCode::Char('>') | KeyCode::Char('.') => cycle_sort(app, true),
        KeyCode::Char('<') | KeyCode::Char(',') => cycle_sort(app, false),
        KeyCode::Up | KeyCode::Char('k') | KeyCode::Down | KeyCode::Char('j') => {
            let delta = if matches!(key.code, KeyCode::Up | KeyCode::Char('k')) {
                -1
            } else {
                1
            };
            move_selection(app, delta);
            if app.tab == Tab::Subscriptions {
                disp.refresh_sub_preview(app, false);
            }
            app.mark_dirty();
        }
        _ => handle_tab_action(disp, app, key.code),
    }
}

fn handle_search_key(app: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            app.search_query.clear();
            app.search_mode = false;
        }
        KeyCode::Enter => app.search_mode = false,
        KeyCode::Backspace => {
            app.search_query.pop();
        }
        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            app.search_query.clear();
        }
        KeyCode::Char(c) => app.search_query.push(c),
        _ => return,
    }
    app.clamp_selections();
    app.mark_dirty();
}

fn switch_tab(disp: &Dispatcher, app: &mut AppState, tab: Tab) {
    app.tab = tab;
    app.mark_dirty();
    disp.refresh_all(app, false);
}

fn cycle_sort(app: &mut AppState, forward: bool) {
    let label = match app.tab {
        Tab::Nodes => {
            app.node_sort = if forward {
                app.node_sort.next()
            } else {
                app.node_sort.prev()
            };
            format!("节点排序: {}", app.node_sort.label())
        }
        Tab::Users => {
            app.user_sort = if forward {
                app.user_sort.next()
            } else {
                app.user_sort.prev()
            };
            format!("用户排序: {}", app.user_sort.label())
        }
        Tab::Connections => {
            app.conn_sort = if forward {
                app.conn_sort.next()
            } else {
                app.conn_sort.prev()
            };
            format!("连接排序: {}", app.conn_sort.label())
        }
        _ => return,
    };
    app.clamp_selections();
    app.set_toast(false, label);
}

fn toggle_select_all(app: &mut AppState) {
    match app.tab {
        Tab::Users => {
            let ids: Vec<i64> = app.filtered_users().iter().map(|u| u.id).collect();
            toggle_all_ids(
                app,
                true,
                ids,
                "已取消全部用户选中",
                "已选中 {} 位用户（按 B 打开批量运维弹窗）",
            );
        }
        Tab::Nodes => {
            let ids: Vec<i64> = app.filtered_nodes().iter().map(|n| n.id).collect();
            toggle_all_ids(
                app,
                false,
                ids,
                "已取消全部节点选中",
                "已选中 {} 个节点（按 s 批量同步下发）",
            );
        }
        _ => {}
    }
}

fn move_selection(app: &mut AppState, delta: isize) {
    let len = match app.tab {
        Tab::Nodes => app.filtered_nodes().len(),
        Tab::Inbounds => app.filtered_inbounds().len(),
        Tab::Users => app.filtered_users().len(),
        Tab::Subscriptions => app.overview.as_ref().map(|o| o.users.len()).unwrap_or(0),
        Tab::Connections => app.filtered_connections().len(),
        Tab::Dashboard => 0,
    };
    if len == 0 {
        return;
    }
    let slot = match app.tab {
        Tab::Nodes => &mut app.selected_node,
        Tab::Inbounds => &mut app.selected_inbound,
        Tab::Users => &mut app.selected_user,
        Tab::Subscriptions => &mut app.selected_sub_user,
        Tab::Connections => &mut app.selected_conn,
        Tab::Dashboard => return,
    };
    *slot = wrap_step(*slot, len, delta);
}

fn handle_tab_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match app.tab {
        Tab::Dashboard => match code {
            KeyCode::Char('c') => app.open_edit_settings_modal(),
            KeyCode::Char('b') => app.open_backup_modal(),
            KeyCode::Char('S') => {
                disp.send(app, WorkerCmd::SyncAllNodes, true);
                app.set_toast(false, "后台正在同步全集群启用节点...");
            }
            _ => {}
        },
        Tab::Nodes => handle_nodes_action(disp, app, code),
        Tab::Inbounds => handle_inbounds_action(disp, app, code),
        Tab::Users => handle_users_action(disp, app, code),
        Tab::Subscriptions => handle_subs_action(disp, app, code),
        Tab::Connections => handle_connections_action(disp, app, code),
    }
}

fn handle_connections_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char('r') => {
            disp.send(app, WorkerCmd::RefreshConnections, true);
            app.set_toast(false, "正在刷新活跃连接...");
        }
        KeyCode::Char('d') => {
            if let Some(c) = app
                .filtered_connections()
                .get(app.selected_conn)
                .copied()
                .cloned()
            {
                disp.send(
                    app,
                    WorkerCmd::CloseConnection {
                        node_id: c.node_id,
                        conn_id: c.conn.id,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('D') => {
            if let Some(c) = app.filtered_connections().get(app.selected_conn).copied() {
                let msg = format!("确定断开节点 [{}] 的全部活跃连接吗？", c.node_name);
                let node_id = c.node_id;
                open_confirm(
                    app,
                    "断开节点全部连接",
                    msg,
                    ConfirmAction::CloseNodeConnections(node_id),
                );
            }
        }
        _ => {}
    }
}

fn handle_nodes_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char(' ') => {
            if let Some(n) = app.current_node() {
                toggle_single_id(&mut app.selected_node_ids, n.id);
                app.mark_dirty();
            }
        }
        KeyCode::Char('a') => app.open_add_node_modal(),
        KeyCode::Char('e') => app.open_edit_node_modal(),
        KeyCode::Char('i') => app.open_agent_command_modal(),
        KeyCode::Char('S') => {
            disp.send(app, WorkerCmd::SyncAllNodes, true);
            app.set_toast(false, "正在同步全集群所有启用节点...");
        }
        KeyCode::Char('s') => sync_selected_or_current_node(disp, app),
        KeyCode::Char('v' | 'l' | 'H' | 't' | 'd') => {
            let Some(n) = app.current_node() else { return };
            match code {
                KeyCode::Char('v') => disp.send(
                    app,
                    WorkerCmd::PreviewNodeConfig {
                        node_id: n.id,
                        node_name: n.name,
                    },
                    true,
                ),
                KeyCode::Char('l') => disp.send(
                    app,
                    WorkerCmd::FetchNodeLogs {
                        node_id: n.id,
                        node_name: n.name,
                        tail: 200,
                    },
                    true,
                ),
                KeyCode::Char('H') => disp.send(
                    app,
                    WorkerCmd::FetchNodeDeployments {
                        node_id: n.id,
                        node_name: n.name,
                    },
                    true,
                ),
                KeyCode::Char('t') => disp.send(
                    app,
                    WorkerCmd::TestNode {
                        node_id: n.id,
                        node_name: n.name,
                    },
                    true,
                ),
                _ => open_confirm(
                    app,
                    "确认删除节点",
                    format!("确定删除节点 [{}] 及其全部入站配置吗？", n.name),
                    ConfirmAction::DeleteNode(n.id),
                ),
            }
        }
        _ => {}
    }
}

fn sync_selected_or_current_node(disp: &Dispatcher, app: &mut AppState) {
    if !app.selected_node_ids.is_empty() {
        let targets: Vec<(i64, String)> = app
            .overview
            .as_ref()
            .map(|ov| {
                ov.nodes
                    .iter()
                    .filter(|n| app.selected_node_ids.contains(&n.id))
                    .map(|n| (n.id, n.name.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if !targets.is_empty() {
            let count = targets.len();
            app.selected_node_ids.clear();
            disp.send(app, WorkerCmd::SyncNodesBatch { nodes: targets }, true);
            app.set_toast(false, format!("正在批量同步 {count} 个节点..."));
        }
    } else if let Some(n) = app.current_node() {
        let name = n.name.clone();
        disp.send(
            app,
            WorkerCmd::SyncNode {
                node_id: n.id,
                node_name: n.name,
            },
            true,
        );
        app.set_toast(false, format!("正在同步下发节点 {name}..."));
    }
}

fn handle_inbounds_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char('a') => app.open_add_inbound_modal(),
        KeyCode::Char('e') => app.open_edit_inbound_modal(),
        KeyCode::Char('g') => app.open_generate_cert_modal(),
        KeyCode::Char('p' | 'P') => {
            let apply = matches!(code, KeyCode::Char('P'));
            let target = if let Some(inb) = app.current_inbound() {
                let node_name = app
                    .overview
                    .as_ref()
                    .and_then(|ov| ov.nodes.iter().find(|n| n.id == inb.node_id))
                    .map(|n| n.name.clone())
                    .unwrap_or_else(|| format!("#{}", inb.node_id));
                Some((inb.node_id, node_name, apply.then(|| Box::new(inb))))
            } else {
                app.current_node().map(|n| (n.id, n.name, None))
            };
            if let Some((node_id, node_name, apply_inbound)) = target {
                app.set_toast(
                    false,
                    format!("正在节点 [{node_name}] 实测最近 REALITY 伪装目标..."),
                );
                disp.send(
                    app,
                    WorkerCmd::ProbeReality {
                        node_id,
                        node_name,
                        apply_inbound,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('t' | 'E' | 'K' | 'A' | 'd') => {
            let Some(inb) = app.current_inbound() else {
                return;
            };
            match code {
                KeyCode::Char('t') => disp.send(app, WorkerCmd::ToggleInbound(inb.id), true),
                KeyCode::Char('E') if inb.protocol.supports_ech() => {
                    disp.send(app, WorkerCmd::RotateInboundEch(inb.id), true);
                }
                KeyCode::Char('E') => app.set_toast(
                    true,
                    format!("入站 {} ({}) 不支持 TLS ECH", inb.tag, inb.protocol.label()),
                ),
                KeyCode::Char('K') if inb.protocol.supports_ktls() => {
                    disp.send(app, WorkerCmd::ToggleInboundKtls(Box::new(inb)), true);
                }
                KeyCode::Char('K') => app.set_toast(
                    true,
                    format!(
                        "入站 {} ({}) 不支持 TCP kTLS 卸载",
                        inb.tag,
                        inb.protocol.label()
                    ),
                ),
                KeyCode::Char('A') if inb.protocol == InboundProtocol::Wireguard => {
                    disp.send(app, WorkerCmd::ToggleInboundAwg(Box::new(inb)), true);
                }
                KeyCode::Char('A') => app.set_toast(
                    true,
                    format!("入站 {} 不是 WireGuard，无法切换 AmneziaWG", inb.tag),
                ),
                _ => open_confirm(
                    app,
                    "确认删除入站",
                    format!("确定删除入站 [{}] 吗？", inb.tag),
                    ConfirmAction::DeleteInbound(inb.id),
                ),
            }
        }
        _ => {}
    }
}

fn handle_users_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char(' ') => {
            if let Some(u) = app.current_user() {
                toggle_single_id(&mut app.selected_user_ids, u.id);
                app.mark_dirty();
            }
        }
        KeyCode::Char('B') => {
            let mut ids: Vec<i64> = app.selected_user_ids.iter().copied().collect();
            if ids.is_empty()
                && let Some(u) = app.current_user()
            {
                ids.push(u.id);
            }
            if ids.is_empty() {
                app.set_toast(true, "请先用 Space 选中或高亮用户");
            } else {
                ids.sort_unstable();
                app.modal = Some(Modal::BatchUsers(BatchUsersModal {
                    user_ids: ids,
                    selected: 0,
                }));
                app.mark_dirty();
            }
        }
        KeyCode::Char('I') => {
            app.show_inspector = !app.show_inspector;
            app.mark_dirty();
        }
        KeyCode::Char('a') => app.open_add_user_modal(),
        KeyCode::Char('e') => app.open_edit_user_modal(),
        KeyCode::Char('F') => {
            app.user_filter = app.user_filter.next();
            app.clamp_selections();
            app.set_toast(false, format!("用户筛选: {}", app.user_filter.label()));
        }
        KeyCode::Char('+' | 'w' | 'r' | 't' | 'c' | 's' | 'K' | 'd') | KeyCode::Enter => {
            let Some(u) = app.current_user() else { return };
            match code {
                KeyCode::Char('+' | 'w') => {
                    app.modal = Some(Modal::Renew(RenewModal {
                        user_id: u.id,
                        username: u.username,
                        selected: 1,
                        reset_traffic: false,
                    }));
                    app.mark_dirty();
                }
                KeyCode::Char('r') => open_confirm(
                    app,
                    "清零流量",
                    format!("确定将用户 [{}] 的累计流量清零吗？", u.username),
                    ConfirmAction::ResetTraffic(u.id),
                ),
                KeyCode::Char('t') => disp.send(
                    app,
                    WorkerCmd::ToggleUser {
                        user_id: u.id,
                        username: u.username,
                        next_enabled: !u.enabled,
                    },
                    true,
                ),
                KeyCode::Char('K') => disp.send(
                    app,
                    WorkerCmd::KickUser {
                        user_id: u.id,
                        username: u.username,
                    },
                    true,
                ),
                KeyCode::Char('d') => open_confirm(
                    app,
                    "确认删除用户",
                    format!("确定永久删除用户 [{}] 吗？", u.username),
                    ConfirmAction::DeleteUser(u.id),
                ),
                _ => {
                    let copy = matches!(code, KeyCode::Char('c'));
                    disp.send(
                        app,
                        WorkerCmd::FetchSubPreview {
                            user_id: u.id,
                            username: u.username,
                            open_modal: !copy,
                            show_body: false,
                            copy_url_kind: copy.then_some(app.sub_url_kind),
                        },
                        true,
                    );
                }
            }
        }
        _ => {}
    }
}

fn handle_subs_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char('g') => app.open_edit_settings_modal(),
        KeyCode::Char('f') | KeyCode::Right => {
            app.sub_url_kind = app.sub_url_kind.next();
            app.mark_dirty();
        }
        KeyCode::Left => {
            app.sub_url_kind = app.sub_url_kind.prev();
            app.mark_dirty();
        }
        KeyCode::Char('c' | 'C' | 'o') => {
            if let Some(preview) = app.sub_preview_cache.clone() {
                handle_sub_export_key(app, &preview, app.sub_url_kind, code);
            }
        }
        KeyCode::Enter => {
            if let Some(u) = app
                .overview
                .as_ref()
                .and_then(|o| o.users.get(app.selected_sub_user))
                .cloned()
            {
                disp.send(
                    app,
                    WorkerCmd::FetchSubPreview {
                        user_id: u.id,
                        username: u.username,
                        open_modal: true,
                        show_body: true,
                        copy_url_kind: None,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('x') => {
            if let Some(u) = app
                .overview
                .as_ref()
                .and_then(|o| o.users.get(app.selected_sub_user))
            {
                open_confirm(
                    app,
                    "重置订阅 Token",
                    format!("重置后 [{}] 的旧订阅链接将立刻失效，是否继续？", u.username),
                    ConfirmAction::ResetToken(u.id),
                );
            }
        }
        _ => {}
    }
}
