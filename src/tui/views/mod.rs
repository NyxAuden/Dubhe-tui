//! 6 大功能标签页渲染视图入口：顶栏、搜索栏、断连引导、底栏及跨子视图共享绘图助手。

mod dashboard;
mod resources;
mod subs_conns;

pub use self::dashboard::draw_dashboard;
pub use self::resources::{draw_inbounds, draw_nodes, draw_users};
pub use self::subs_conns::{draw_connections, draw_subscriptions};

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Cell, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs, Wrap,
};

use crate::format::format_rate;
use crate::models::{Node, UserStatus};

use super::state::{AppState, Tab};
use super::theme::Theme;

pub fn draw_main(f: &mut Frame, app: &AppState) {
    let show_search = app.search_mode || !app.search_query.is_empty();
    let search_h = if show_search { 3 } else { 0 };
    let body_min = if show_search { 8 } else { 10 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(search_h),
            Constraint::Min(body_min),
            Constraint::Length(2),
        ])
        .split(f.area());

    draw_header(f, chunks[0], app);
    if show_search {
        draw_search_bar(f, chunks[1], app);
    }

    if let Some(ov) = &app.overview {
        match app.tab {
            Tab::Dashboard => draw_dashboard(f, chunks[2], app, ov),
            Tab::Nodes => draw_nodes(f, chunks[2], app, ov),
            Tab::Inbounds => draw_inbounds(f, chunks[2], app, ov),
            Tab::Users => draw_users(f, chunks[2], app, ov),
            Tab::Subscriptions => draw_subscriptions(f, chunks[2], app, ov),
            Tab::Connections => draw_connections(f, chunks[2], app, ov),
        }
    } else {
        draw_disconnected_guide(f, chunks[2], app);
    }

    draw_footer(f, chunks[3], app);
}

fn draw_header(f: &mut Frame, area: Rect, app: &AppState) {
    let theme = app.theme();
    let compact = area.width < 102;
    let badge_w = if compact { 28 } else { 52 };
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(30), Constraint::Length(badge_w)])
        .split(area);

    let titles: Vec<Line> = Tab::ALL
        .iter()
        .map(|t| Line::from(Span::raw(format!(" {} ", t.title()))))
        .collect();
    let tabs = Tabs::new(titles)
        .block(theme.block(" Dubhe 控制面 [: 命令面板 | T 主题 | ? 帮助] "))
        .select(app.tab.index())
        .style(Style::default().fg(theme.subtext))
        .highlight_style(
            Style::default()
                .fg(theme.tab_active_fg)
                .bg(theme.tab_active_bg)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, cols[0]);

    let theme_tag = app.theme_id.short_label();
    let (badge_text, badge_color) = if app.in_flight_jobs > 0 {
        (
            format!(
                " {} 异步执行中 ({}) [{}]",
                app.spinner_glyph(),
                app.in_flight_jobs,
                theme_tag
            ),
            theme.warn,
        )
    } else if let Some(ov) = &app.overview {
        let text = if compact {
            format!(
                " {}/{} | {}连 [{}]",
                ov.online_nodes, ov.total_nodes, ov.active_connections, theme_tag
            )
        } else {
            format!(
                " 节点 {}/{} | 连接 {} | ↑{} ↓{} [{}]",
                ov.online_nodes,
                ov.total_nodes,
                ov.active_connections,
                format_rate(app.current_up_bps),
                format_rate(app.current_down_bps),
                theme_tag
            )
        };
        (text, theme.accent)
    } else {
        (format!(" 未连接控制面 [{theme_tag}]"), theme.err)
    };

    let badge = Paragraph::new(Line::from(Span::styled(
        badge_text,
        Style::default()
            .fg(badge_color)
            .add_modifier(Modifier::BOLD),
    )))
    .block(theme.block(" 状态 "));
    f.render_widget(badge, cols[1]);
}

fn draw_search_bar(f: &mut Frame, area: Rect, app: &AppState) {
    let theme = app.theme();
    let cursor = if app.search_mode { "▏" } else { "" };
    let mode_hint = if app.search_mode {
        "  (实时过滤 | Enter 确认 | Esc 清空)"
    } else {
        "  (已过滤 | / 编辑 | Esc 清空)"
    };
    let line = Line::from(vec![
        Span::styled(
            " / ",
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{}{cursor}", app.search_query),
            Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
        ),
        Span::styled(mode_hint, Style::default().fg(theme.muted)),
    ]);
    let border = if app.search_mode {
        theme.warn
    } else {
        theme.border
    };
    f.render_widget(
        Paragraph::new(line).block(theme.modal_block(" 快速过滤 ", border)),
        area,
    );
}

fn draw_disconnected_guide(f: &mut Frame, area: Rect, app: &AppState) {
    let theme = app.theme();
    let err = app
        .last_fetch_error
        .as_deref()
        .unwrap_or("正在异步连接 dubhe-tui 控制面...");
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "  尚未连接到 dubhe-tui 控制面服务",
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("  当前状态: {err}"),
            Style::default().fg(theme.err),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "  可选启动方式：",
            Style::default().fg(theme.text),
        )),
        Line::from(Span::styled(
            "    1) 后台守护模式（推荐，7x24h 记账与 HTTPS URL 订阅）:",
            Style::default().fg(theme.accent),
        )),
        Line::from("       dubhe-tui init --sub-base-url https://sub.example.com"),
        Line::from("       dubhe-tui serve"),
        Line::from(""),
        Line::from(Span::styled(
            "    2) 单进程免配置直启模式（本机快速试用）:",
            Style::default().fg(theme.accent),
        )),
        Line::from("       dubhe-tui ui --standalone"),
        Line::from(""),
        Line::from(Span::styled(
            "  按 R 立即重连 | 按 : 打开命令面板 | 按 T 切主题 | 按 ? 查看快捷键 | 按 q 退出",
            Style::default().fg(theme.muted),
        )),
    ];
    let p = Paragraph::new(lines)
        .block(theme.block(" 控制面连接引导 "))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn draw_footer(f: &mut Frame, area: Rect, app: &AppState) {
    let theme = app.theme();
    let global =
        " : 命令面板 | T 切主题 | 1-6/Tab 切页 | / 搜索 | </> 排序 | ? 帮助 | R 刷新 | q 退出 ";
    let toast_span = if let Some(toast) = &app.toast
        && toast.created_at.elapsed().as_secs() < 6
    {
        Span::styled(
            format!(
                "  [{}] {}",
                if toast.is_error { "错误" } else { "提示" },
                toast.text
            ),
            Style::default()
                .fg(if toast.is_error { theme.err } else { theme.ok })
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };
    let line = Line::from(vec![
        Span::styled(global, Style::default().fg(theme.muted)),
        toast_span,
    ]);
    f.render_widget(Paragraph::new(line), area);
}

pub(super) fn node_status_cell(node: &Node, theme: Theme) -> Cell<'static> {
    if !node.enabled {
        Cell::from("已停用").style(Style::default().fg(theme.muted))
    } else if node.is_over_quota() {
        Cell::from("! 超额").style(Style::default().fg(theme.err))
    } else if node.online {
        Cell::from("● 在线").style(Style::default().fg(theme.ok))
    } else {
        Cell::from("○ 离线").style(Style::default().fg(theme.err))
    }
}

pub(super) fn node_mult_cell(node: &Node, theme: Theme, normal_color: Color) -> Cell<'static> {
    if (node.traffic_multiplier - 1.0).abs() > 0.001 {
        Cell::from(format!("{:.1}x", node.traffic_multiplier))
            .style(Style::default().fg(theme.warn))
    } else {
        Cell::from("1.0x").style(Style::default().fg(normal_color))
    }
}

pub(super) fn checkbox_cell(selected: bool, theme: Theme) -> Cell<'static> {
    if selected {
        Cell::from("[✓]").style(Style::default().fg(theme.accent))
    } else {
        Cell::from("[ ]").style(Style::default().fg(theme.muted))
    }
}

pub(super) fn user_status_color(status: UserStatus, theme: Theme) -> Color {
    match status {
        UserStatus::Active => theme.ok,
        UserStatus::Disabled => theme.warn,
        UserStatus::Expired | UserStatus::OverQuota => theme.err,
    }
}

pub(super) fn render_scrollbar(
    f: &mut Frame,
    area: Rect,
    total: usize,
    pos: usize,
    app: &AppState,
) {
    if total <= 1 || area.height < 4 {
        return;
    }
    let theme = app.theme();
    let mut sb_state = ScrollbarState::new(total).position(pos.min(total - 1));
    let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(None)
        .end_symbol(None)
        .style(Style::default().fg(theme.muted));
    f.render_stateful_widget(
        sb,
        area.inner(Margin {
            vertical: 1,
            horizontal: 0,
        }),
        &mut sb_state,
    );
}
