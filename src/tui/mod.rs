//! 生产级异步非阻塞 TEA 终端 TUI 主循环：
//! - Panic Hook + RAII `TerminalGuard` 保障任意异常退出均 100% 恢复终端状态；
//! - `tokio::select!` 合并 `crossterm::event::EventStream`、后台 `UiMsg` 通道、120ms 动画帧与 2s 巡检；
//! - 按需重绘 (`dirty: bool`)，空闲 CPU 趋近于 0%；所有控制面 HTTP 请求全异步派发，UI 永不卡顿。

mod action;
mod clipboard;
mod modals;
mod state;
mod theme;
mod views;

use std::io;
use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, Event, EventStream, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use futures_util::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::{Frame, Terminal};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::api_client::PanelClient;
use crate::models::{BatchUserAction, BatchUsersRequest};

use self::action::{UiMsg, WorkerCmd, spawn_cmd};
use self::clipboard::{copy_to_clipboard, export_to_local_file};
use self::state::{
    AppState, BatchUsersModal, ConfirmAction, ConfirmModal, DeploymentsModal, Modal, PaletteAction,
    RenewModal, SubPreviewModal, Tab, TextViewerModal,
};
use self::theme::ThemeId;

static PANIC_HOOK_INIT: Once = Once::new();

fn restore_terminal_best_effort() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(stdout, DisableMouseCapture, LeaveAlternateScreen);
}

fn install_panic_hook() {
    PANIC_HOOK_INIT.call_once(|| {
        let orig = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal_best_effort();
            orig(info);
        }));
    });
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        install_panic_hook();
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = self.terminal.show_cursor();
    }
}

/// 渲染完整 TUI 帧（主界面 + 顶层弹窗），同时供无头 `TestBackend` 测试调用。
pub fn draw_app(f: &mut Frame, app: &AppState) {
    views::draw_main(f, app);
    if let Some(modal) = &app.modal {
        modals::draw_modal(f, app, modal);
    }
}

/// 启动全异步非阻塞 TUI。
pub async fn run_tui(client: PanelClient, initial_theme: Option<&str>) -> Result<()> {
    let mut guard = TerminalGuard::enter()?;
    run_loop(&mut guard.terminal, client, ThemeId::parse(initial_theme)).await
}

struct Dispatcher {
    client: PanelClient,
    tx: mpsc::UnboundedSender<UiMsg>,
}

impl Dispatcher {
    fn send(&self, app: &mut AppState, cmd: WorkerCmd, tracked: bool) {
        if tracked {
            app.in_flight_jobs = app.in_flight_jobs.saturating_add(1);
            app.mark_dirty();
        }
        spawn_cmd(self.client.clone(), cmd, self.tx.clone(), tracked);
    }

    fn refresh_all(&self, app: &mut AppState, tracked: bool) {
        self.send(app, WorkerCmd::RefreshOverview, tracked);
        if app.tab == Tab::Connections {
            self.send(app, WorkerCmd::RefreshConnections, tracked);
        }
        if app.tab == Tab::Subscriptions {
            self.refresh_sub_preview(app, tracked);
        }
    }

    fn refresh_sub_preview(&self, app: &mut AppState, tracked: bool) {
        let target = app
            .overview
            .as_ref()
            .and_then(|ov| ov.users.get(app.selected_sub_user))
            .map(|u| (u.id, u.username.clone()));
        if let Some((user_id, username)) = target {
            self.send(
                app,
                WorkerCmd::FetchSubPreview {
                    user_id,
                    username,
                    open_modal: false,
                    show_body: false,
                    copy_url_kind: None,
                },
                tracked,
            );
        } else {
            app.sub_preview_cache = None;
            app.mark_dirty();
        }
    }
}

async fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    client: PanelClient,
    initial_theme: ThemeId,
) -> Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel::<UiMsg>();
    let disp = Dispatcher { client, tx };

    let mut app = AppState {
        theme_id: initial_theme,
        ..AppState::default()
    };

    // 首帧立即异步发起 overview 拉取（UI 毫秒级弹出，不阻塞终端启动）。
    disp.refresh_all(&mut app, true);

    let mut event_stream = EventStream::new();
    let mut anim_tick = tokio::time::interval(Duration::from_millis(120));
    let mut refresh_tick = tokio::time::interval(Duration::from_secs(2));
    // 跳过首个立刻触发的 2s tick，避免与首帧拉取重复。
    refresh_tick.tick().await;

    while !app.should_quit {
        if app.dirty {
            terminal.draw(|f| draw_app(f, &app))?;
            app.dirty = false;
        }

        tokio::select! {
            maybe_ev = event_stream.next() => {
                match maybe_ev {
                    Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                        handle_key(&disp, &mut app, key);
                    }
                    Some(Ok(Event::Mouse(mouse))) => {
                        handle_mouse(&disp, &mut app, mouse);
                    }
                    Some(Ok(Event::Resize(_, _))) => {
                        app.mark_dirty();
                    }
                    Some(Err(err)) => return Err(err.into()),
                    None => break,
                    _ => {}
                }
            }
            Some(msg) = rx.recv() => {
                handle_ui_msg(&disp, &mut app, msg);
            }
            _ = anim_tick.tick() => {
                if app.in_flight_jobs > 0 {
                    app.spinner_frame = app.spinner_frame.wrapping_add(1);
                    app.mark_dirty();
                }
                if let Some(t) = &app.toast
                    && t.created_at.elapsed().as_secs() >= 6
                {
                    app.toast = None;
                    app.mark_dirty();
                }
            }
            _ = refresh_tick.tick() => {
                if app.modal.is_none() && !app.search_mode {
                    disp.refresh_all(&mut app, false);
                }
            }
        }
    }
    Ok(())
}

fn handle_ui_msg(disp: &Dispatcher, app: &mut AppState, msg: UiMsg) {
    match msg {
        UiMsg::OverviewLoaded { tracked, res } => {
            if tracked {
                app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            }
            let had_overview = app.overview.is_some();
            match res {
                Ok(ov) => {
                    app.update_overview(ov);
                    if !had_overview && app.tab == Tab::Subscriptions {
                        disp.refresh_sub_preview(app, false);
                    }
                }
                Err(err) => {
                    app.last_fetch_error = Some(err.clone());
                    if tracked {
                        app.set_toast(true, format!("刷新失败: {err}"));
                    }
                }
            }
            app.mark_dirty();
        }
        UiMsg::ConnectionsLoaded { tracked, res } => {
            if tracked {
                app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            }
            if let Ok(conns) = res {
                app.connections = conns;
                app.clamp_selections();
            }
            app.mark_dirty();
        }
        UiMsg::SubPreviewLoaded {
            tracked,
            user_id,
            username,
            open_modal,
            show_body,
            copy_url_kind,
            res,
        } => {
            if tracked {
                app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            }
            match res {
                Ok(preview) => {
                    if let Some(kind) = copy_url_kind {
                        let url = kind.pick_url(&preview).to_owned();
                        match copy_to_clipboard(&url) {
                            Ok(how) => app.set_toast(false, format!("{username} 订阅链接{how}")),
                            Err(err) => app.set_toast(true, format!("复制失败: {err}")),
                        }
                    } else if open_modal {
                        app.modal = Some(Modal::SubPreview(Box::new(SubPreviewModal {
                            user_id,
                            preview,
                            url_kind: app.sub_url_kind,
                            show_body,
                            scroll: 0,
                        })));
                    } else {
                        app.sub_preview_cache = Some(preview);
                    }
                }
                Err(err) => {
                    if tracked {
                        app.set_toast(true, format!("获取订阅失败: {err}"));
                    }
                }
            }
            app.mark_dirty();
        }
        UiMsg::NodeConfigLoaded { node_name, res } => {
            app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            match res {
                Ok(val) => {
                    let cfg = &val["config"];
                    let raw = serde_json::to_string_pretty(cfg).unwrap_or_default();
                    let redacted = serde_json::to_string_pretty(&redact_config_secrets(cfg))
                        .unwrap_or_default();
                    let active_n = val["active_usernames"]
                        .as_array()
                        .map(|a| a.len())
                        .unwrap_or(0);
                    app.modal = Some(Modal::TextViewer(Box::new(TextViewerModal {
                        title: format!("编译配置预览 [{node_name}] (活跃用户 {active_n} 人)"),
                        subtitle: "c复制 | p显隐密钥 | o导出JSON | ↑↓滚动 | Esc关".to_owned(),
                        content: raw,
                        redacted_content: Some(redacted),
                        show_secrets: false,
                        export_filename: format!("dubhe-{node_name}.json"),
                        scroll: 0,
                    })));
                }
                Err(err) => app.set_toast(true, format!("编译预览失败: {err}")),
            }
            app.mark_dirty();
        }
        UiMsg::RealityProbeLoaded {
            node_name,
            applied_tag,
            res,
        } => {
            app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            match res {
                Ok(report) => {
                    let text = crate::reality_probe::format_probe_report_text(&report);
                    let title = if let Some(tag) = &applied_tag {
                        let rec = report.recommended.as_deref().unwrap_or("-");
                        app.set_toast(false, format!("已为 [{tag}] 自动切换最近伪装目标: {rec}"));
                        disp.send(app, WorkerCmd::RefreshOverview, false);
                        format!("REALITY 伪装探测 [{node_name}] -> 已应用到 [{tag}]")
                    } else {
                        format!("REALITY 伪装目标实测排行 [{node_name}]")
                    };
                    app.modal = Some(Modal::TextViewer(Box::new(TextViewerModal {
                        title,
                        subtitle: "c复制 | o导出 | ↑↓滚动 | Esc关闭".to_owned(),
                        content: text,
                        redacted_content: None,
                        show_secrets: true,
                        export_filename: format!("reality-probe-{node_name}.txt"),
                        scroll: 0,
                    })));
                }
                Err(err) => app.set_toast(true, format!("伪装目标探测失败: {err}")),
            }
            app.mark_dirty();
        }
        UiMsg::NodeDeploymentsLoaded {
            node_id,
            node_name,
            res,
        } => {
            app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            match res {
                Ok(items) => {
                    app.modal = Some(Modal::Deployments(DeploymentsModal {
                        node_id,
                        node_name,
                        items,
                        selected: 0,
                    }));
                }
                Err(err) => app.set_toast(true, format!("拉取部署历史失败: {err}")),
            }
            app.mark_dirty();
        }
        UiMsg::NodeLogsLoaded { node_name, res } => {
            app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            match res {
                Ok(lines) => {
                    let text = if lines.is_empty() {
                        "(暂无日志输出)".to_owned()
                    } else {
                        lines.join("\n")
                    };
                    let scroll = lines.len().saturating_sub(25).min(u16::MAX as usize) as u16;
                    app.modal = Some(Modal::TextViewer(Box::new(TextViewerModal {
                        title: format!("节点实时日志 [{node_name}] (最近 {} 行)", lines.len()),
                        subtitle: "c复制 | o导出日志 | ↑↓/PgUp/PgDn 滚动 | Esc关".to_owned(),
                        content: text,
                        redacted_content: None,
                        show_secrets: true,
                        export_filename: format!("logs-{node_name}.log"),
                        scroll,
                    })));
                }
                Err(err) => app.set_toast(true, format!("拉取节点日志失败: {err}")),
            }
            app.mark_dirty();
        }
        UiMsg::TokenRotated {
            user_id,
            preview,
            ok,
            msg,
        } => {
            app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            app.set_toast(!ok, msg);
            if let Some(p) = preview {
                if let Some(Modal::SubPreview(modal)) = &mut app.modal
                    && modal.user_id == user_id
                {
                    modal.preview = p.clone();
                }
                app.sub_preview_cache = Some(p);
            }
            if ok {
                disp.refresh_all(app, false);
            }
            app.mark_dirty();
        }
        UiMsg::MutationDone {
            ok,
            msg,
            need_refresh,
            reopen_form,
        } => {
            app.in_flight_jobs = app.in_flight_jobs.saturating_sub(1);
            app.set_toast(!ok, msg);
            if let Some(form) = reopen_form {
                app.modal = Some(Modal::Form(*form));
            }
            if need_refresh {
                disp.refresh_all(app, false);
            }
            app.mark_dirty();
        }
    }
}

fn handle_mouse(disp: &Dispatcher, app: &mut AppState, mouse: MouseEvent) {
    if let Some(modal) = &mut app.modal {
        match mouse.kind {
            MouseEventKind::ScrollDown => match modal {
                Modal::SubPreview(s) => {
                    s.scroll = s.scroll.saturating_add(3);
                    app.mark_dirty();
                }
                Modal::TextViewer(v) => {
                    v.scroll = v.scroll.saturating_add(3);
                    app.mark_dirty();
                }
                Modal::Deployments(d) if !d.items.is_empty() => {
                    d.selected = (d.selected + 1) % d.items.len();
                    app.mark_dirty();
                }
                _ => {}
            },
            MouseEventKind::ScrollUp => match modal {
                Modal::SubPreview(s) => {
                    s.scroll = s.scroll.saturating_sub(3);
                    app.mark_dirty();
                }
                Modal::TextViewer(v) => {
                    v.scroll = v.scroll.saturating_sub(3);
                    app.mark_dirty();
                }
                Modal::Deployments(d) if !d.items.is_empty() => {
                    d.selected = (d.selected + d.items.len() - 1) % d.items.len();
                    app.mark_dirty();
                }
                _ => {}
            },
            _ => {}
        }
        return;
    }

    match mouse.kind {
        MouseEventKind::ScrollDown => {
            move_selection(app, 1);
            if app.tab == Tab::Subscriptions {
                disp.refresh_sub_preview(app, false);
            }
            app.mark_dirty();
        }
        MouseEventKind::ScrollUp => {
            move_selection(app, -1);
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
                app.tab = tab;
                app.mark_dirty();
                disp.refresh_all(app, false);
            }
        }
        _ => {}
    }
}

fn handle_key(disp: &Dispatcher, app: &mut AppState, key: KeyEvent) {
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
                app.clamp_selections();
            }
            KeyCode::Enter => {
                app.search_mode = false;
                app.clamp_selections();
            }
            KeyCode::Backspace => {
                app.search_query.pop();
                app.clamp_selections();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.search_query.clear();
                app.clamp_selections();
            }
            KeyCode::Char(c) => {
                app.search_query.push(c);
                app.clamp_selections();
            }
            _ => {}
        }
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
        KeyCode::Tab => {
            app.tab = app.tab.next();
            app.mark_dirty();
            disp.refresh_all(app, false);
        }
        KeyCode::BackTab => {
            app.tab = app.tab.prev();
            app.mark_dirty();
            disp.refresh_all(app, false);
        }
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
        KeyCode::Up | KeyCode::Char('k') => {
            move_selection(app, -1);
            if app.tab == Tab::Subscriptions {
                disp.refresh_sub_preview(app, false);
            }
            app.mark_dirty();
        }
        KeyCode::Down | KeyCode::Char('j') => {
            move_selection(app, 1);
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
    match app.tab {
        Tab::Nodes => {
            app.node_sort = if forward {
                app.node_sort.next()
            } else {
                app.node_sort.prev()
            };
            app.clamp_selections();
            app.set_toast(false, format!("节点排序: {}", app.node_sort.label()));
        }
        Tab::Users => {
            app.user_sort = if forward {
                app.user_sort.next()
            } else {
                app.user_sort.prev()
            };
            app.clamp_selections();
            app.set_toast(false, format!("用户排序: {}", app.user_sort.label()));
        }
        Tab::Connections => {
            app.conn_sort = if forward {
                app.conn_sort.next()
            } else {
                app.conn_sort.prev()
            };
            app.clamp_selections();
            app.set_toast(false, format!("连接排序: {}", app.conn_sort.label()));
        }
        _ => {}
    }
}

fn toggle_select_all(app: &mut AppState) {
    match app.tab {
        Tab::Users => {
            let visible_ids: Vec<i64> = app.filtered_users().iter().map(|u| u.id).collect();
            if visible_ids.is_empty() {
                return;
            }
            let all_selected = visible_ids
                .iter()
                .all(|id| app.selected_user_ids.contains(id));
            if all_selected {
                for id in visible_ids {
                    app.selected_user_ids.remove(&id);
                }
                app.set_toast(false, "已取消全部用户选中");
            } else {
                for id in visible_ids {
                    app.selected_user_ids.insert(id);
                }
                app.set_toast(
                    false,
                    format!(
                        "已选中 {} 位用户（按 B 打开批量运维弹窗）",
                        app.selected_user_ids.len()
                    ),
                );
            }
        }
        Tab::Nodes => {
            let visible_ids: Vec<i64> = app.filtered_nodes().iter().map(|n| n.id).collect();
            if visible_ids.is_empty() {
                return;
            }
            let all_selected = visible_ids
                .iter()
                .all(|id| app.selected_node_ids.contains(id));
            if all_selected {
                for id in visible_ids {
                    app.selected_node_ids.remove(&id);
                }
                app.set_toast(false, "已取消全部节点选中");
            } else {
                for id in visible_ids {
                    app.selected_node_ids.insert(id);
                }
                app.set_toast(
                    false,
                    format!(
                        "已选中 {} 个节点（按 s 批量同步下发）",
                        app.selected_node_ids.len()
                    ),
                );
            }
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
    *slot = ((*slot as isize) + delta).rem_euclid(len as isize) as usize;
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
        Tab::Nodes => match code {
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
                if let Some(node) = app.current_node() {
                    disp.send(
                        app,
                        WorkerCmd::PreviewNodeConfig {
                            node_id: node.id,
                            node_name: node.name,
                        },
                        true,
                    );
                }
            }
            KeyCode::Char('l') => {
                if let Some(node) = app.current_node() {
                    disp.send(
                        app,
                        WorkerCmd::FetchNodeLogs {
                            node_id: node.id,
                            node_name: node.name,
                            tail: 200,
                        },
                        true,
                    );
                }
            }
            KeyCode::Char('H') => {
                if let Some(node) = app.current_node() {
                    disp.send(
                        app,
                        WorkerCmd::FetchNodeDeployments {
                            node_id: node.id,
                            node_name: node.name,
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
                } else if let Some(node) = app.current_node() {
                    let name = node.name.clone();
                    disp.send(
                        app,
                        WorkerCmd::SyncNode {
                            node_id: node.id,
                            node_name: node.name,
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
                if let Some(node) = app.current_node() {
                    disp.send(
                        app,
                        WorkerCmd::TestNode {
                            node_id: node.id,
                            node_name: node.name,
                        },
                        true,
                    );
                }
            }
            KeyCode::Char('d') => {
                if let Some(node) = app.current_node() {
                    app.modal = Some(Modal::Confirm(ConfirmModal {
                        title: "确认删除节点".into(),
                        message: format!("确定删除节点 [{}] 及其全部入站配置吗？", node.name),
                        action: ConfirmAction::DeleteNode(node.id),
                    }));
                    app.mark_dirty();
                }
            }
            _ => {}
        },
        Tab::Inbounds => match code {
            KeyCode::Char('a') => app.open_add_inbound_modal(),
            KeyCode::Char('e') => app.open_edit_inbound_modal(),
            KeyCode::Char('g') => app.open_generate_cert_modal(),
            KeyCode::Char('p') | KeyCode::Char('P') => {
                let apply = matches!(code, KeyCode::Char('P'));
                if let Some(inb) = app.current_inbound() {
                    let node_name = app
                        .overview
                        .as_ref()
                        .and_then(|ov| ov.nodes.iter().find(|n| n.id == inb.node_id))
                        .map(|n| n.name.clone())
                        .unwrap_or_else(|| format!("#{}", inb.node_id));
                    app.set_toast(
                        false,
                        format!("正在节点 [{node_name}] 实测最近 REALITY 伪装目标..."),
                    );
                    disp.send(
                        app,
                        WorkerCmd::ProbeReality {
                            node_id: inb.node_id,
                            node_name,
                            apply_inbound: if apply { Some(Box::new(inb)) } else { None },
                        },
                        true,
                    );
                } else if let Some(node) = app.current_node() {
                    app.set_toast(
                        false,
                        format!("正在节点 [{}] 实测最近 REALITY 伪装目标...", node.name),
                    );
                    disp.send(
                        app,
                        WorkerCmd::ProbeReality {
                            node_id: node.id,
                            node_name: node.name,
                            apply_inbound: None,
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
                    if inb.protocol == crate::models::InboundProtocol::Wireguard {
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
                    app.modal = Some(Modal::Confirm(ConfirmModal {
                        title: "确认删除入站".into(),
                        message: format!("确定删除入站 [{}] 吗？", inb.tag),
                        action: ConfirmAction::DeleteInbound(inb.id),
                    }));
                    app.mark_dirty();
                }
            }
            _ => {}
        },
        Tab::Users => match code {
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
                    app.modal = Some(Modal::Confirm(ConfirmModal {
                        title: "清零流量".into(),
                        message: format!("确定将用户 [{}] 的累计流量清零吗？", u.username),
                        action: ConfirmAction::ResetTraffic(u.id),
                    }));
                    app.mark_dirty();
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
            KeyCode::Char('c') => {
                if let Some(u) = app.current_user() {
                    disp.send(
                        app,
                        WorkerCmd::FetchSubPreview {
                            user_id: u.id,
                            username: u.username,
                            open_modal: false,
                            show_body: false,
                            copy_url_kind: Some(app.sub_url_kind),
                        },
                        true,
                    );
                }
            }
            KeyCode::Char('s') | KeyCode::Enter => {
                if let Some(u) = app.current_user() {
                    disp.send(
                        app,
                        WorkerCmd::FetchSubPreview {
                            user_id: u.id,
                            username: u.username,
                            open_modal: true,
                            show_body: false,
                            copy_url_kind: None,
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
                    app.modal = Some(Modal::Confirm(ConfirmModal {
                        title: "确认删除用户".into(),
                        message: format!("确定永久删除用户 [{}] 吗？", u.username),
                        action: ConfirmAction::DeleteUser(u.id),
                    }));
                    app.mark_dirty();
                }
            }
            _ => {}
        },
        Tab::Subscriptions => match code {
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
                if let Some(preview) = &app.sub_preview_cache {
                    let url = app.sub_url_kind.pick_url(preview).to_owned();
                    match copy_to_clipboard(&url) {
                        Ok(how) => app.set_toast(false, format!("链接{how}")),
                        Err(err) => app.set_toast(true, format!("复制失败: {err}")),
                    }
                }
            }
            KeyCode::Char('C') => {
                if let Some(preview) = &app.sub_preview_cache {
                    let body = app.sub_url_kind.pick_body(preview);
                    match copy_to_clipboard(&body) {
                        Ok(how) => app.set_toast(false, format!("配置正文{how}")),
                        Err(err) => app.set_toast(true, format!("复制失败: {err}")),
                    }
                }
            }
            KeyCode::Char('o') => {
                if let Some(preview) = &app.sub_preview_cache {
                    let body = app.sub_url_kind.pick_body(preview);
                    let fname = format!("{}.{}", preview.username, app.sub_url_kind.file_ext());
                    match export_to_local_file(Path::new("exports"), &fname, &body) {
                        Ok(p) => app.set_toast(false, format!("已导出至 {}", p.display())),
                        Err(err) => app.set_toast(true, format!("导出失败: {err}")),
                    }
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
                    app.modal = Some(Modal::Confirm(ConfirmModal {
                        title: "重置订阅 Token".into(),
                        message: format!(
                            "重置后 [{}] 的旧订阅链接将立刻失效，是否继续？",
                            u.username
                        ),
                        action: ConfirmAction::ResetToken(u.id),
                    }));
                    app.mark_dirty();
                }
            }
            _ => {}
        },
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
                    app.modal = Some(Modal::Confirm(ConfirmModal {
                        title: "断开节点全部连接".into(),
                        message: format!("确定断开节点 [{}] 的全部活跃连接吗？", c.node_name),
                        action: ConfirmAction::CloseNodeConnections(c.node_id),
                    }));
                    app.mark_dirty();
                }
            }
            _ => {}
        },
    }
}

fn handle_modal_key(disp: &Dispatcher, app: &mut AppState, key: KeyEvent) {
    let Some(mut modal) = app.modal.take() else {
        return;
    };
    app.mark_dirty();

    match &mut modal {
        Modal::Help => {
            if !matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::Enter
            ) {
                app.modal = Some(modal);
            }
        }
        Modal::CommandPalette(pal) => match key.code {
            KeyCode::Esc => (),
            KeyCode::Up => {
                let n = app.palette_items(&pal.query).len();
                if n > 0 {
                    pal.selected = (pal.selected + n - 1) % n;
                }
                app.modal = Some(modal);
            }
            KeyCode::Down => {
                let n = app.palette_items(&pal.query).len();
                if n > 0 {
                    pal.selected = (pal.selected + 1) % n;
                }
                app.modal = Some(modal);
            }
            KeyCode::Backspace => {
                pal.query.pop();
                pal.selected = 0;
                app.modal = Some(modal);
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                pal.query.clear();
                pal.selected = 0;
                app.modal = Some(modal);
            }
            KeyCode::Char(c) => {
                pal.query.push(c);
                pal.selected = 0;
                app.modal = Some(modal);
            }
            KeyCode::Enter => {
                let items = app.palette_items(&pal.query);
                if let Some(chosen) = items.get(pal.selected.min(items.len().saturating_sub(1))) {
                    execute_palette_action(disp, app, chosen.action.clone());
                }
            }
            _ => app.modal = Some(modal),
        },
        Modal::BatchUsers(batch) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => (),
            KeyCode::Up | KeyCode::Char('k') => {
                let n = BatchUsersModal::OPTIONS.len();
                batch.selected = (batch.selected + n - 1) % n;
                app.modal = Some(modal);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                batch.selected = (batch.selected + 1) % BatchUsersModal::OPTIONS.len();
                app.modal = Some(modal);
            }
            KeyCode::Enter => {
                let ids = batch.user_ids.clone();
                match batch.selected {
                    0 => {
                        app.selected_user_ids.clear();
                        disp.send(
                            app,
                            WorkerCmd::BatchUsers {
                                req: BatchUsersRequest {
                                    user_ids: ids,
                                    action: BatchUserAction::Enable,
                                },
                                summary: "批量启用".into(),
                            },
                            true,
                        );
                    }
                    1 => {
                        app.selected_user_ids.clear();
                        disp.send(
                            app,
                            WorkerCmd::BatchUsers {
                                req: BatchUsersRequest {
                                    user_ids: ids,
                                    action: BatchUserAction::Disable,
                                },
                                summary: "批量禁用".into(),
                            },
                            true,
                        );
                    }
                    2 => {
                        app.selected_user_ids.clear();
                        disp.send(
                            app,
                            WorkerCmd::BatchUsers {
                                req: BatchUsersRequest {
                                    user_ids: ids,
                                    action: BatchUserAction::Renew {
                                        days: 30,
                                        reset_traffic: false,
                                    },
                                },
                                summary: "批量续期+30天".into(),
                            },
                            true,
                        );
                    }
                    3 => {
                        app.selected_user_ids.clear();
                        disp.send(
                            app,
                            WorkerCmd::BatchUsers {
                                req: BatchUsersRequest {
                                    user_ids: ids,
                                    action: BatchUserAction::Renew {
                                        days: 30,
                                        reset_traffic: true,
                                    },
                                },
                                summary: "批量续期+30天并清零".into(),
                            },
                            true,
                        );
                    }
                    4 => {
                        app.selected_user_ids.clear();
                        disp.send(
                            app,
                            WorkerCmd::BatchUsers {
                                req: BatchUsersRequest {
                                    user_ids: ids,
                                    action: BatchUserAction::ResetTraffic,
                                },
                                summary: "批量清零流量".into(),
                            },
                            true,
                        );
                    }
                    5 => {
                        app.selected_user_ids.clear();
                        disp.send(
                            app,
                            WorkerCmd::BatchUsers {
                                req: BatchUsersRequest {
                                    user_ids: ids,
                                    action: BatchUserAction::Kick,
                                },
                                summary: "批量踢线".into(),
                            },
                            true,
                        );
                    }
                    _ => {
                        app.modal = Some(Modal::Confirm(ConfirmModal {
                            title: "确认批量永久删除".into(),
                            message: format!(
                                "即将永久删除 {} 位选中用户及其全部凭据，操作不可恢复，确定继续吗？",
                                ids.len()
                            ),
                            action: ConfirmAction::BatchDeleteUsers(ids),
                        }));
                    }
                }
            }
            _ => app.modal = Some(modal),
        },
        Modal::Deployments(deps) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => (),
            KeyCode::Up | KeyCode::Char('k') if !deps.items.is_empty() => {
                let n = deps.items.len();
                deps.selected = (deps.selected + n - 1) % n;
                app.modal = Some(modal);
            }
            KeyCode::Down | KeyCode::Char('j') if !deps.items.is_empty() => {
                deps.selected = (deps.selected + 1) % deps.items.len();
                app.modal = Some(modal);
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
                } else {
                    app.modal = Some(modal);
                }
            }
            KeyCode::Enter | KeyCode::Char('r') => {
                if let Some(d) = deps.items.get(deps.selected) {
                    app.modal = Some(Modal::Confirm(ConfirmModal {
                        title: "确认回滚节点配置".into(),
                        message: format!(
                            "确定将节点 [{}] 回滚至历史版本 {} (活跃用户 {}) 吗？",
                            deps.node_name, d.deployment_id, d.active_users
                        ),
                        action: ConfirmAction::RollbackNode {
                            node_id: deps.node_id,
                            node_name: deps.node_name.clone(),
                            deployment_id: d.deployment_id.clone(),
                        },
                    }));
                } else {
                    app.modal = Some(modal);
                }
            }
            _ => app.modal = Some(modal),
        },
        Modal::Form(form) => match key.code {
            KeyCode::Esc => (),
            KeyCode::Tab | KeyCode::Down => {
                form.focus_next();
                app.modal = Some(modal);
            }
            KeyCode::BackTab | KeyCode::Up => {
                form.focus_prev();
                app.modal = Some(modal);
            }
            KeyCode::Left => {
                if let Some((sel_idx, sel)) = form.focused_selector_mut() {
                    sel.prev();
                    if sel_idx == 1 {
                        form.sync_inbound_protocol_defaults();
                    }
                } else if let Some(field) = form.focused_field_mut() {
                    field.move_left();
                }
                app.modal = Some(modal);
            }
            KeyCode::Right => {
                if let Some((sel_idx, sel)) = form.focused_selector_mut() {
                    sel.next();
                    if sel_idx == 1 {
                        form.sync_inbound_protocol_defaults();
                    }
                } else if let Some(field) = form.focused_field_mut() {
                    field.move_right();
                }
                app.modal = Some(modal);
            }
            KeyCode::Char(' ') if form.focused_selector_mut().is_some() => {
                if let Some((sel_idx, sel)) = form.focused_selector_mut() {
                    sel.next();
                    if sel_idx == 1 {
                        form.sync_inbound_protocol_defaults();
                    }
                }
                app.modal = Some(modal);
            }
            KeyCode::Home => {
                if let Some(f) = form.focused_field_mut() {
                    f.home();
                }
                app.modal = Some(modal);
            }
            KeyCode::End => {
                if let Some(f) = form.focused_field_mut() {
                    f.end();
                }
                app.modal = Some(modal);
            }
            KeyCode::Backspace => {
                if let Some(f) = form.focused_field_mut() {
                    f.backspace();
                }
                app.modal = Some(modal);
            }
            KeyCode::Delete => {
                if let Some(f) = form.focused_field_mut() {
                    f.delete();
                }
                app.modal = Some(modal);
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(f) = form.focused_field_mut() {
                    f.clear();
                }
                app.modal = Some(modal);
            }
            KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(f) = form.focused_field_mut() {
                    f.delete_word();
                }
                app.modal = Some(modal);
            }
            KeyCode::Char(c) => {
                if let Some(f) = form.focused_field_mut() {
                    f.insert_char(c);
                }
                app.modal = Some(modal);
            }
            KeyCode::Enter => {
                if let Modal::Form(owned_form) = modal {
                    disp.send(app, WorkerCmd::SubmitForm(Box::new(owned_form)), true);
                }
            }
            _ => app.modal = Some(modal),
        },
        Modal::Renew(renew) => match key.code {
            KeyCode::Esc => (),
            KeyCode::Up | KeyCode::Char('k') => {
                let n = RenewModal::OPTIONS.len();
                renew.selected = (renew.selected + n - 1) % n;
                app.modal = Some(modal);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                renew.selected = (renew.selected + 1) % RenewModal::OPTIONS.len();
                app.modal = Some(modal);
            }
            KeyCode::Char(' ') => {
                renew.reset_traffic = !renew.reset_traffic;
                app.modal = Some(modal);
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
            }
            _ => app.modal = Some(modal),
        },
        Modal::Confirm(confirm) => match key.code {
            KeyCode::Esc | KeyCode::Char('n') => (),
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
            }
            _ => app.modal = Some(modal),
        },
        Modal::SubPreview(sub) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => (),
            KeyCode::Char('f') | KeyCode::Right => {
                sub.url_kind = sub.url_kind.next();
                sub.scroll = 0;
                app.modal = Some(modal);
            }
            KeyCode::Left => {
                sub.url_kind = sub.url_kind.prev();
                sub.scroll = 0;
                app.modal = Some(modal);
            }
            KeyCode::Char('v') => {
                sub.show_body = !sub.show_body;
                sub.scroll = 0;
                app.modal = Some(modal);
            }
            KeyCode::Char('c') => {
                let url = sub.url_kind.pick_url(&sub.preview).to_owned();
                match copy_to_clipboard(&url) {
                    Ok(how) => app.set_toast(false, format!("链接{how}")),
                    Err(err) => app.set_toast(true, format!("复制失败: {err}")),
                }
                app.modal = Some(modal);
            }
            KeyCode::Char('C') => {
                let body = sub.url_kind.pick_body(&sub.preview);
                match copy_to_clipboard(&body) {
                    Ok(how) => app.set_toast(false, format!("配置正文{how}")),
                    Err(err) => app.set_toast(true, format!("复制失败: {err}")),
                }
                app.modal = Some(modal);
            }
            KeyCode::Char('o') => {
                let body = sub.url_kind.pick_body(&sub.preview);
                let fname = format!("{}.{}", sub.preview.username, sub.url_kind.file_ext());
                match export_to_local_file(Path::new("exports"), &fname, &body) {
                    Ok(p) => app.set_toast(false, format!("已导出至 {}", p.display())),
                    Err(err) => app.set_toast(true, format!("导出失败: {err}")),
                }
                app.modal = Some(modal);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                sub.scroll = sub.scroll.saturating_add(2);
                app.modal = Some(modal);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                sub.scroll = sub.scroll.saturating_sub(2);
                app.modal = Some(modal);
            }
            KeyCode::Char('x') => {
                let uid = sub.user_id;
                app.modal = Some(modal);
                disp.send(
                    app,
                    WorkerCmd::ResetToken {
                        user_id: uid,
                        refresh_modal: true,
                    },
                    true,
                );
            }
            _ => app.modal = Some(modal),
        },
        Modal::TextViewer(viewer) => match key.code {
            KeyCode::Esc | KeyCode::Char('q') => (),
            KeyCode::Down | KeyCode::Char('j') => {
                viewer.scroll = viewer.scroll.saturating_add(2);
                app.modal = Some(modal);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                viewer.scroll = viewer.scroll.saturating_sub(2);
                app.modal = Some(modal);
            }
            KeyCode::PageDown => {
                viewer.scroll = viewer.scroll.saturating_add(15);
                app.modal = Some(modal);
            }
            KeyCode::PageUp => {
                viewer.scroll = viewer.scroll.saturating_sub(15);
                app.modal = Some(modal);
            }
            KeyCode::Char('p') if viewer.redacted_content.is_some() => {
                viewer.show_secrets = !viewer.show_secrets;
                app.modal = Some(modal);
            }
            KeyCode::Char('c') => {
                let text = viewer.visible_text().to_owned();
                match copy_to_clipboard(&text) {
                    Ok(how) => app.set_toast(false, format!("内容{how}")),
                    Err(err) => app.set_toast(true, format!("复制失败: {err}")),
                }
                app.modal = Some(modal);
            }
            KeyCode::Char('o') => {
                let text = viewer.visible_text().to_owned();
                match export_to_local_file(Path::new("exports"), &viewer.export_filename, &text) {
                    Ok(p) => app.set_toast(false, format!("已导出至 {}", p.display())),
                    Err(err) => app.set_toast(true, format!("导出失败: {err}")),
                }
                app.modal = Some(modal);
            }
            _ => app.modal = Some(modal),
        },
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
            app.user_filter = state::UserFilter::All;
            if let Some(pos) = app.filtered_users().iter().position(|u| u.id == user_id) {
                app.selected_user = pos;
            }
            app.mark_dirty();
        }
    }
}

/// 递归脱敏预览 JSON 中的敏感密钥字段（私钥、密码、UUID、API Token）。
fn redact_config_secrets(val: &Value) -> Value {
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

#[cfg(test)]
mod tests {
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
}
