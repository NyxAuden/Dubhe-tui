//! 生产级异步非阻塞 TEA 终端 TUI 主循环：
//! - Panic Hook + RAII `TerminalGuard` 保障任意异常退出均 100% 恢复终端状态；
//! - `tokio::select!` 合并 `crossterm::event::EventStream`、后台 `UiMsg` 通道、120ms 动画帧与 2s 巡检；
//! - 按需重绘 (`dirty: bool`)，空闲 CPU 趋近于 0%；所有控制面 HTTP 请求全异步派发，UI 永不卡顿。

mod action;
mod clipboard;
mod forms;
mod handlers;
mod modal_handlers;
mod modals;
mod state;
mod theme;
mod views;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Once;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{DisableMouseCapture, EnableMouseCapture, Event, EventStream, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use futures_util::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::{Frame, Terminal};
use tokio::sync::mpsc;

use crate::api_client::PanelClient;

use self::action::{UiMsg, WorkerCmd, spawn_cmd};
use self::clipboard::copy_to_clipboard;
use self::handlers::{handle_key, handle_mouse, redact_config_secrets};
use self::state::{AppState, DeploymentsModal, Modal, SubPreviewModal, Tab, TextViewerModal};
use self::theme::ThemeId;

#[cfg(test)]
use self::state::BatchUsersModal;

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

pub(super) struct Dispatcher {
    client: PanelClient,
    tx: mpsc::UnboundedSender<UiMsg>,
}

impl Dispatcher {
    pub(super) fn send(&self, app: &mut AppState, cmd: WorkerCmd, tracked: bool) {
        if tracked {
            app.in_flight_jobs = app.in_flight_jobs.saturating_add(1);
            app.mark_dirty();
        }
        spawn_cmd(self.client.clone(), cmd, self.tx.clone(), tracked);
    }

    pub(super) fn refresh_all(&self, app: &mut AppState, tracked: bool) {
        self.send(app, WorkerCmd::RefreshOverview, tracked);
        if app.tab == Tab::Connections {
            self.send(app, WorkerCmd::RefreshConnections, tracked);
        }
        if app.tab == Tab::Subscriptions {
            self.refresh_sub_preview(app, tracked);
        }
    }

    pub(super) fn refresh_sub_preview(&self, app: &mut AppState, tracked: bool) {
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
