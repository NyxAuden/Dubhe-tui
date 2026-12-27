//! 终端键盘/鼠标交互分发：主界面标签页快捷键、弹窗按键处理、命令面板与配置脱敏。

use std::collections::HashSet;
use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use serde_json::Value;

use crate::models::{BatchUserAction, BatchUsersRequest, InboundProtocol};

use super::Dispatcher;
use super::action::WorkerCmd;
use super::clipboard::{copy_to_clipboard, export_to_local_file};
use super::state::{
    AppState, BatchUsersModal, ConfirmAction, ConfirmModal, Modal, PaletteAction, RenewModal, Tab,
    TextViewerModal, UserFilter,
};

fn copy_with_toast(app: &mut AppState, text: &str, label: &str) {
    match copy_to_clipboard(text) {
        Ok(how) => app.set_toast(false, format!("{label}{how}")),
        Err(err) => app.set_toast(true, format!("复制失败: {err}")),
    }
}

fn export_with_toast(app: &mut AppState, filename: &str, content: &str) {
    match export_to_local_file(Path::new("exports"), filename, content) {
        Ok(p) => app.set_toast(false, format!("已导出至 {}", p.display())),
        Err(err) => app.set_toast(true, format!("导出失败: {err}")),
    }
}

fn open_confirm(app: &mut AppState, title: &str, message: String, action: ConfirmAction) {
    app.modal = Some(Modal::Confirm(ConfirmModal {
        title: title.into(),
        message,
        action,
    }));
    app.mark_dirty();
}

fn nav_delta(code: KeyCode) -> Option<isize> {
    match code {
        KeyCode::Up | KeyCode::Char('k') => Some(-1),
        KeyCode::Down | KeyCode::Char('j') => Some(1),
        _ => None,
    }
}

fn wrap_step(cur: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        0
    } else {
        ((cur as isize) + delta).rem_euclid(len as isize) as usize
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
    let set: &mut HashSet<i64> = if set_users {
        &mut app.selected_user_ids
    } else {
        &mut app.selected_node_ids
    };
    let all_selected = visible_ids.iter().all(|id| set.contains(id));
    if all_selected {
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
    if let Some(modal) = &mut app.modal {
        let step = match mouse.kind {
            MouseEventKind::ScrollDown => Some(3i16),
            MouseEventKind::ScrollUp => Some(-3i16),
            _ => None,
        };
        if let Some(d) = step {
            match modal {
                Modal::SubPreview(s) => {
                    s.scroll = if d > 0 {
                        s.scroll.saturating_add(d as u16)
                    } else {
                        s.scroll.saturating_sub((-d) as u16)
                    };
                    app.mark_dirty();
                }
                Modal::TextViewer(v) => {
                    v.scroll = if d > 0 {
                        v.scroll.saturating_add(d as u16)
                    } else {
                        v.scroll.saturating_sub((-d) as u16)
                    };
                    app.mark_dirty();
                }
                Modal::Deployments(dep) if !dep.items.is_empty() => {
                    dep.selected =
                        wrap_step(dep.selected, dep.items.len(), if d > 0 { 1 } else { -1 });
                    app.mark_dirty();
                }
                _ => {}
            }
        }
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
        return;
    }

    // 全局命令面板快捷键：`:` 或 `Ctrl+P`
    if key.code == KeyCode::Char(':')
        || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p'))
    {
        app.open_command_palette();
        return;
    }

    // 多选全选快捷键：`Ctrl+A`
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
        KeyCode::Char('1') => switch_tab(disp, app, Tab::Dashboard),
        KeyCode::Char('2') => switch_tab(disp, app, Tab::Nodes),
        KeyCode::Char('3') => switch_tab(disp, app, Tab::Inbounds),
        KeyCode::Char('4') => switch_tab(disp, app, Tab::Users),
        KeyCode::Char('5') => switch_tab(disp, app, Tab::Subscriptions),
        KeyCode::Char('6') => switch_tab(disp, app, Tab::Connections),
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
        Tab::Connections => match code {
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
        },
    }
}

fn handle_nodes_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char(' ') => {
            if let Some(node) = app.current_node() {
                if !app.selected_node_ids.remove(&node.id) {
                    app.selected_node_ids.insert(node.id);
                }
                app.mark_dirty();
            }
        }
        KeyCode::Char('a') => app.open_add_node_modal(),
        KeyCode::Char('e') => app.open_edit_node_modal(),
        KeyCode::Char('i') => app.open_agent_command_modal(),
        KeyCode::Char('v') => {
            if let Some(n) = app.current_node() {
                disp.send(
                    app,
                    WorkerCmd::PreviewNodeConfig {
                        node_id: n.id,
                        node_name: n.name,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('l') => {
            if let Some(n) = app.current_node() {
                disp.send(
                    app,
                    WorkerCmd::FetchNodeLogs {
                        node_id: n.id,
                        node_name: n.name,
                        tail: 200,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('H') => {
            if let Some(n) = app.current_node() {
                disp.send(
                    app,
                    WorkerCmd::FetchNodeDeployments {
                        node_id: n.id,
                        node_name: n.name,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('s') => {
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
        KeyCode::Char('S') => {
            disp.send(app, WorkerCmd::SyncAllNodes, true);
            app.set_toast(false, "正在同步全集群所有启用节点...");
        }
        KeyCode::Char('t') => {
            if let Some(n) = app.current_node() {
                disp.send(
                    app,
                    WorkerCmd::TestNode {
                        node_id: n.id,
                        node_name: n.name,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('d') => {
            if let Some(n) = app.current_node() {
                open_confirm(
                    app,
                    "确认删除节点",
                    format!("确定删除节点 [{}] 及其全部入站配置吗？", n.name),
                    ConfirmAction::DeleteNode(n.id),
                );
            }
        }
        _ => {}
    }
}

fn handle_inbounds_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char('a') => app.open_add_inbound_modal(),
        KeyCode::Char('e') => app.open_edit_inbound_modal(),
        KeyCode::Char('g') => app.open_generate_cert_modal(),
        KeyCode::Char('p') | KeyCode::Char('P') => {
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
        KeyCode::Char('t') => {
            if let Some(inb) = app.current_inbound() {
                disp.send(app, WorkerCmd::ToggleInbound(inb.id), true);
            }
        }
        KeyCode::Char('E') => {
            if let Some(inb) = app.current_inbound() {
                if inb.protocol.supports_ech() {
                    disp.send(app, WorkerCmd::RotateInboundEch(inb.id), true);
                } else {
                    app.set_toast(
                        true,
                        format!("入站 {} ({}) 不支持 TLS ECH", inb.tag, inb.protocol.label()),
                    );
                }
            }
        }
        KeyCode::Char('K') => {
            if let Some(inb) = app.current_inbound() {
                if inb.protocol.supports_ktls() {
                    disp.send(app, WorkerCmd::ToggleInboundKtls(Box::new(inb)), true);
                } else {
                    app.set_toast(
                        true,
                        format!(
                            "入站 {} ({}) 不支持 TCP kTLS 卸载",
                            inb.tag,
                            inb.protocol.label()
                        ),
                    );
                }
            }
        }
        KeyCode::Char('A') => {
            if let Some(inb) = app.current_inbound() {
                if inb.protocol == InboundProtocol::Wireguard {
                    disp.send(app, WorkerCmd::ToggleInboundAwg(Box::new(inb)), true);
                } else {
                    app.set_toast(
                        true,
                        format!("入站 {} 不是 WireGuard，无法切换 AmneziaWG", inb.tag),
                    );
                }
            }
        }
        KeyCode::Char('d') => {
            if let Some(inb) = app.current_inbound() {
                open_confirm(
                    app,
                    "确认删除入站",
                    format!("确定删除入站 [{}] 吗？", inb.tag),
                    ConfirmAction::DeleteInbound(inb.id),
                );
            }
        }
        _ => {}
    }
}

fn handle_users_action(disp: &Dispatcher, app: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char(' ') => {
            if let Some(u) = app.current_user() {
                if !app.selected_user_ids.remove(&u.id) {
                    app.selected_user_ids.insert(u.id);
                }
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
        KeyCode::Char('+') | KeyCode::Char('w') => {
            if let Some(u) = app.current_user() {
                app.modal = Some(Modal::Renew(RenewModal {
                    user_id: u.id,
                    username: u.username,
                    selected: 1,
                    reset_traffic: false,
                }));
                app.mark_dirty();
            }
        }
        KeyCode::Char('r') => {
            if let Some(u) = app.current_user() {
                open_confirm(
                    app,
                    "清零流量",
                    format!("确定将用户 [{}] 的累计流量清零吗？", u.username),
                    ConfirmAction::ResetTraffic(u.id),
                );
            }
        }
        KeyCode::Char('t') => {
            if let Some(u) = app.current_user() {
                disp.send(
                    app,
                    WorkerCmd::ToggleUser {
                        user_id: u.id,
                        username: u.username,
                        next_enabled: !u.enabled,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('c') | KeyCode::Char('s') | KeyCode::Enter => {
            if let Some(u) = app.current_user() {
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
        KeyCode::Char('K') => {
            if let Some(u) = app.current_user() {
                disp.send(
                    app,
                    WorkerCmd::KickUser {
                        user_id: u.id,
                        username: u.username,
                    },
                    true,
                );
            }
        }
        KeyCode::Char('d') => {
            if let Some(u) = app.current_user() {
                open_confirm(
                    app,
                    "确认删除用户",
                    format!("确定永久删除用户 [{}] 吗？", u.username),
                    ConfirmAction::DeleteUser(u.id),
                );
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
        KeyCode::Char('c') => {
            if let Some(p) = &app.sub_preview_cache {
                let url = app.sub_url_kind.pick_url(p).to_owned();
                copy_with_toast(app, &url, "链接");
            }
        }
        KeyCode::Char('C') => {
            if let Some(p) = &app.sub_preview_cache {
                let body = app.sub_url_kind.pick_body(p);
                copy_with_toast(app, &body, "配置正文");
            }
        }
        KeyCode::Char('o') => {
            if let Some(p) = &app.sub_preview_cache {
                let body = app.sub_url_kind.pick_body(p);
                let fname = format!("{}.{}", p.username, app.sub_url_kind.file_ext());
                export_with_toast(app, &fname, &body);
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

fn handle_modal_key(disp: &Dispatcher, app: &mut AppState, key: KeyEvent) {
    let Some(mut modal) = app.modal.take() else {
        return;
    };
    app.mark_dirty();

    let keep = match &mut modal {
        Modal::Help => !matches!(
            key.code,
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::Enter
        ),
        Modal::CommandPalette(pal) => match key.code {
            KeyCode::Esc => false,
            KeyCode::Up | KeyCode::Down => {
                let n = app.palette_items(&pal.query).len();
                let d = if key.code == KeyCode::Up { -1 } else { 1 };
                pal.selected = wrap_step(pal.selected, n, d);
                true
            }
            KeyCode::Backspace => {
                pal.query.pop();
                pal.selected = 0;
                true
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                pal.query.clear();
                pal.selected = 0;
                true
            }
            KeyCode::Char(c) => {
                pal.query.push(c);
                pal.selected = 0;
                true
            }
            KeyCode::Enter => {
                let items = app.palette_items(&pal.query);
                if let Some(chosen) = items.get(pal.selected.min(items.len().saturating_sub(1))) {
                    execute_palette_action(disp, app, chosen.action.clone());
                }
                false
            }
            _ => true,
        },
        Modal::BatchUsers(batch) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => false,
            code if nav_delta(code).is_some() => {
                batch.selected = wrap_step(
                    batch.selected,
                    BatchUsersModal::OPTIONS.len(),
                    nav_delta(code).unwrap(),
                );
                true
            }
            KeyCode::Enter => {
                let ids = batch.user_ids.clone();
                let specs: [(BatchUserAction, &str); 6] = [
                    (BatchUserAction::Enable, "批量启用"),
                    (BatchUserAction::Disable, "批量禁用"),
                    (
                        BatchUserAction::Renew {
                            days: 30,
                            reset_traffic: false,
                        },
                        "批量续期+30天",
                    ),
                    (
                        BatchUserAction::Renew {
                            days: 30,
                            reset_traffic: true,
                        },
                        "批量续期+30天并清零",
                    ),
                    (BatchUserAction::ResetTraffic, "批量清零流量"),
                    (BatchUserAction::Kick, "批量踢线"),
                ];
                if let Some((action, summary)) = specs.into_iter().nth(batch.selected) {
                    app.selected_user_ids.clear();
                    disp.send(
                        app,
                        WorkerCmd::BatchUsers {
                            req: BatchUsersRequest {
                                user_ids: ids,
                                action,
                            },
                            summary: summary.into(),
                        },
                        true,
                    );
                } else {
                    open_confirm(
                        app,
                        "确认批量永久删除",
                        format!(
                            "即将永久删除 {} 位选中用户及其全部凭据，操作不可恢复，确定继续吗？",
                            ids.len()
                        ),
                        ConfirmAction::BatchDeleteUsers(ids),
                    );
                }
                false
            }
            _ => true,
        },
        Modal::Deployments(deps) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => false,
            code if nav_delta(code).is_some() && !deps.items.is_empty() => {
                deps.selected =
                    wrap_step(deps.selected, deps.items.len(), nav_delta(code).unwrap());
                true
            }
            KeyCode::Char('v') => {
                if let Some(d) = deps.items.get(deps.selected) {
                    let parsed: Value = serde_json::from_str(&d.config_json).unwrap_or(Value::Null);
                    let redacted = serde_json::to_string_pretty(&redact_config_secrets(&parsed))
                        .unwrap_or_else(|_| d.config_json.clone());
                    app.modal = Some(Modal::TextViewer(Box::new(TextViewerModal {
                        title: format!("历史快照 [{}] {}", deps.node_name, d.deployment_id),
                        subtitle: "c复制 | p显隐密钥 | o导出JSON | Esc关".to_owned(),
                        content: d.config_json.clone(),
                        redacted_content: Some(redacted),
                        show_secrets: false,
                        export_filename: format!("{}-{}.json", deps.node_name, d.deployment_id),
                        scroll: 0,
                    })));
                    false
                } else {
                    true
                }
            }
            KeyCode::Enter | KeyCode::Char('r') => {
                if let Some(d) = deps.items.get(deps.selected) {
                    open_confirm(
                        app,
                        "确认回滚节点配置",
                        format!(
                            "确定将节点 [{}] 回滚至历史版本 {} (活跃用户 {}) 吗？",
                            deps.node_name, d.deployment_id, d.active_users
                        ),
                        ConfirmAction::RollbackNode {
                            node_id: deps.node_id,
                            node_name: deps.node_name.clone(),
                            deployment_id: d.deployment_id.clone(),
                        },
                    );
                    false
                } else {
                    true
                }
            }
            _ => true,
        },
        Modal::Form(form) => match key.code {
            KeyCode::Esc => false,
            KeyCode::Enter => {
                if let Modal::Form(owned) = modal {
                    disp.send(app, WorkerCmd::SubmitForm(Box::new(owned)), true);
                }
                return;
            }
            _ => {
                handle_form_key(form, key);
                true
            }
        },
        Modal::Renew(renew) => match key.code {
            KeyCode::Esc => false,
            code if nav_delta(code).is_some() => {
                renew.selected = wrap_step(
                    renew.selected,
                    RenewModal::OPTIONS.len(),
                    nav_delta(code).unwrap(),
                );
                true
            }
            KeyCode::Char(' ') => {
                renew.reset_traffic = !renew.reset_traffic;
                true
            }
            KeyCode::Enter => {
                let (label, days) = RenewModal::OPTIONS[renew.selected];
                disp.send(
                    app,
                    WorkerCmd::RenewUser {
                        user_id: renew.user_id,
                        username: renew.username.clone(),
                        label: label.to_owned(),
                        days,
                        reset_traffic: renew.reset_traffic,
                    },
                    true,
                );
                false
            }
            _ => true,
        },
        Modal::Confirm(confirm) => match key.code {
            KeyCode::Esc | KeyCode::Char('n') => false,
            KeyCode::Enter | KeyCode::Char('y') => {
                let cmd = match confirm.action.clone() {
                    ConfirmAction::DeleteNode(id) => WorkerCmd::DeleteNode(id),
                    ConfirmAction::DeleteInbound(id) => WorkerCmd::DeleteInbound(id),
                    ConfirmAction::DeleteUser(id) => WorkerCmd::DeleteUser(id),
                    ConfirmAction::ResetTraffic(id) => WorkerCmd::ResetTraffic(id),
                    ConfirmAction::ResetToken(id) => WorkerCmd::ResetToken {
                        user_id: id,
                        refresh_modal: false,
                    },
                    ConfirmAction::CloseNodeConnections(id) => WorkerCmd::CloseNodeConnections(id),
                    ConfirmAction::RollbackNode {
                        node_id,
                        node_name,
                        deployment_id,
                    } => WorkerCmd::RollbackNode {
                        node_id,
                        node_name,
                        deployment_id,
                    },
                    ConfirmAction::BatchDeleteUsers(ids) => {
                        app.selected_user_ids.clear();
                        WorkerCmd::BatchUsers {
                            req: BatchUsersRequest {
                                user_ids: ids,
                                action: BatchUserAction::Delete,
                            },
                            summary: "批量永久删除".into(),
                        }
                    }
                };
                disp.send(app, cmd, true);
                false
            }
            _ => true,
        },
        Modal::SubPreview(sub) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => false,
            KeyCode::Char('f') | KeyCode::Right => {
                sub.url_kind = sub.url_kind.next();
                sub.scroll = 0;
                true
            }
            KeyCode::Left => {
                sub.url_kind = sub.url_kind.prev();
                sub.scroll = 0;
                true
            }
            KeyCode::Char('v') => {
                sub.show_body = !sub.show_body;
                sub.scroll = 0;
                true
            }
            KeyCode::Char('c') => {
                let url = sub.url_kind.pick_url(&sub.preview).to_owned();
                copy_with_toast(app, &url, "链接");
                true
            }
            KeyCode::Char('C') => {
                let body = sub.url_kind.pick_body(&sub.preview);
                copy_with_toast(app, &body, "配置正文");
                true
            }
            KeyCode::Char('o') => {
                let body = sub.url_kind.pick_body(&sub.preview);
                let fname = format!("{}.{}", sub.preview.username, sub.url_kind.file_ext());
                export_with_toast(app, &fname, &body);
                true
            }
            KeyCode::Down | KeyCode::Char('j') => {
                sub.scroll = sub.scroll.saturating_add(2);
                true
            }
            KeyCode::Up | KeyCode::Char('k') => {
                sub.scroll = sub.scroll.saturating_sub(2);
                true
            }
            KeyCode::Char('x') => {
                disp.send(
                    app,
                    WorkerCmd::ResetToken {
                        user_id: sub.user_id,
                        refresh_modal: true,
                    },
                    true,
                );
                true
            }
            _ => true,
        },
        Modal::TextViewer(viewer) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => false,
            KeyCode::Down | KeyCode::Char('j') => {
                viewer.scroll = viewer.scroll.saturating_add(2);
                true
            }
            KeyCode::Up | KeyCode::Char('k') => {
                viewer.scroll = viewer.scroll.saturating_sub(2);
                true
            }
            KeyCode::PageDown => {
                viewer.scroll = viewer.scroll.saturating_add(15);
                true
            }
            KeyCode::PageUp => {
                viewer.scroll = viewer.scroll.saturating_sub(15);
                true
            }
            KeyCode::Char('p') if viewer.redacted_content.is_some() => {
                viewer.show_secrets = !viewer.show_secrets;
                true
            }
            KeyCode::Char('c') => {
                let text = viewer.visible_text().to_owned();
                copy_with_toast(app, &text, "内容");
                true
            }
            KeyCode::Char('o') => {
                let text = viewer.visible_text().to_owned();
                export_with_toast(app, &viewer.export_filename, &text);
                true
            }
            _ => true,
        },
    };
    if keep {
        app.modal = Some(modal);
    }
}

fn handle_form_key(form: &mut super::state::FormModal, key: KeyEvent) {
    match key.code {
        KeyCode::Tab | KeyCode::Down => form.focus_next(),
        KeyCode::BackTab | KeyCode::Up => form.focus_prev(),
        KeyCode::Left | KeyCode::Right => {
            let fwd = key.code == KeyCode::Right;
            if let Some((sel_idx, sel)) = form.focused_selector_mut() {
                if fwd {
                    sel.next()
                } else {
                    sel.prev()
                };
                if sel_idx == 1 {
                    form.sync_inbound_protocol_defaults();
                }
            } else if let Some(f) = form.focused_field_mut() {
                if fwd {
                    f.move_right()
                } else {
                    f.move_left()
                };
            }
        }
        KeyCode::Char(' ') if form.focused_selector_mut().is_some() => {
            if let Some((sel_idx, sel)) = form.focused_selector_mut() {
                sel.next();
                if sel_idx == 1 {
                    form.sync_inbound_protocol_defaults();
                }
            }
        }
        code => {
            let Some(f) = form.focused_field_mut() else {
                return;
            };
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            match code {
                KeyCode::Home => f.home(),
                KeyCode::End => f.end(),
                KeyCode::Backspace => f.backspace(),
                KeyCode::Delete => f.delete(),
                KeyCode::Char('u') if ctrl => f.clear(),
                KeyCode::Char('w') if ctrl => f.delete_word(),
                KeyCode::Char(c) => f.insert_char(c),
                _ => {}
            }
        }
    }
}

fn execute_palette_action(disp: &Dispatcher, app: &mut AppState, action: PaletteAction) {
    match action {
        PaletteAction::SwitchTab(tab) => switch_tab(disp, app, tab),
        PaletteAction::CycleTheme => {
            app.theme_id = app.theme_id.next();
            app.set_toast(false, format!("已切换主题: {}", app.theme_id.label()));
        }
        PaletteAction::SyncAllNodes => {
            disp.send(app, WorkerCmd::SyncAllNodes, true);
            app.set_toast(false, "正在同步全集群启用节点...");
        }
        PaletteAction::EditSettings => app.open_edit_settings_modal(),
        PaletteAction::GenerateCert => app.open_generate_cert_modal(),
        PaletteAction::BackupDb => app.open_backup_modal(),
        PaletteAction::Refresh => {
            disp.refresh_all(app, true);
            app.set_toast(false, "已发起异步刷新");
        }
        PaletteAction::Help => {
            app.modal = Some(Modal::Help);
            app.mark_dirty();
        }
        PaletteAction::Quit => app.should_quit = true,
        PaletteAction::JumpNode(node_id) => {
            app.tab = Tab::Nodes;
            app.search_query.clear();
            if let Some(pos) = app.filtered_nodes().iter().position(|n| n.id == node_id) {
                app.selected_node = pos;
            }
            app.mark_dirty();
        }
        PaletteAction::JumpUser(user_id) => {
            app.tab = Tab::Users;
            app.search_query.clear();
            app.user_filter = UserFilter::All;
            if let Some(pos) = app.filtered_users().iter().position(|u| u.id == user_id) {
                app.selected_user = pos;
            }
            app.mark_dirty();
        }
    }
}

/// 递归脱敏预览 JSON 中的敏感密钥字段（私钥、密码、UUID、API Token）。
pub(super) fn redact_config_secrets(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let sensitive = matches!(
                    k.as_str(),
                    "token"
                        | "password"
                        | "private_key"
                        | "preshared_key"
                        | "uuid"
                        | "key"
                        | "decryption"
                        | "mldsa65_seed"
                        | "psk"
                        | "userkey"
                        | "seed"
                );
                if sensitive && v.is_string() {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k.clone(), redact_config_secrets(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_config_secrets).collect()),
        other => other.clone(),
    }
}
