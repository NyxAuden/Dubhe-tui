//! 订阅管理（链接/审计/二维码）与全集群活跃连接视图。

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};

use crate::format::{format_bytes, format_duration_ms, format_time_hms, render_terminal_qr};
use crate::models::{OverviewResponse, UserStatus};

use super::super::state::AppState;
use super::render_scrollbar;

pub fn draw_subscriptions(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(10)])
        .split(area);

    let bar = Paragraph::new(Line::from(vec![
        Span::styled(" 订阅根地址: ", Style::default().fg(theme.subtext)),
        Span::styled(
            ov.settings.sub_base_url.clone(),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                " | 标题: {} | 路由: {} | 离线过滤: {} (g改设置 c复制URL C复制正文 o导出)",
                ov.settings.profile_title,
                ov.settings.sub_route_mode,
                if ov.settings.sub_exclude_offline {
                    "剔除"
                } else {
                    "保留"
                },
            ),
            Style::default().fg(theme.subtext),
        ),
    ]))
    .block(theme.block(" 订阅服务设置 (sing-box 1.12+ / Mihomo DNS防泄露 / 限流审计) "));
    f.render_widget(bar, rows[0]);

    let narrow = area.width < 104;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(30), Constraint::Min(40)])
        .split(rows[1]);

    // 左侧拆分：上方用户列表 + 下方最近订阅拉取审计日志
    let left_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(cols[0]);

    let u_rows: Vec<Row> = ov
        .users
        .iter()
        .map(|u| {
            let st = u.effective_status(ov.now_ms);
            let color = if st == UserStatus::Active {
                theme.ok
            } else {
                theme.err
            };
            Row::new(vec![
                Cell::from(u.username.clone()).style(Style::default().fg(theme.text)),
                Cell::from(st.label()).style(Style::default().fg(color)),
                Cell::from(format!("{}次", u.sub_pull_count))
                    .style(Style::default().fg(theme.muted)),
            ])
        })
        .collect();
    let u_table = Table::new(
        u_rows,
        [
            Constraint::Min(12),
            Constraint::Length(6),
            Constraint::Length(5),
        ],
    )
    .header(Row::new(vec!["用户", "状态", "拉取"]).style(theme.table_header_style()))
    .block(theme.block(" 选择用户 "))
    .row_highlight_style(theme.row_highlight_style());
    let mut u_state = TableState::default();
    if !ov.users.is_empty() {
        u_state.select(Some(app.selected_sub_user.min(ov.users.len() - 1)));
    }
    f.render_stateful_widget(u_table, left_split[0], &mut u_state);

    let audit_lines: Vec<Line> = if ov.recent_sub_logs.is_empty() {
        vec![Line::from(Span::styled(
            " 暂无订阅拉取记录",
            Style::default().fg(theme.muted),
        ))]
    } else {
        ov.recent_sub_logs
            .iter()
            .take(16)
            .map(|log| {
                let st_color = match log.status_code {
                    200 => theme.ok,
                    429 => theme.warn,
                    _ => theme.err,
                };
                Line::from(vec![
                    Span::styled(
                        format!("{} ", format_time_hms(log.ts_ms)),
                        Style::default().fg(theme.muted),
                    ),
                    Span::styled(
                        format!("{} ", log.status_code),
                        Style::default().fg(st_color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{} ", log.username),
                        Style::default().fg(theme.text),
                    ),
                    Span::styled(
                        format!("{} ({})", log.client_ip, log.format),
                        Style::default().fg(theme.subtext),
                    ),
                ])
            })
            .collect()
    };
    f.render_widget(
        Paragraph::new(audit_lines)
            .block(theme.block(" 订阅拉取审计 "))
            .wrap(Wrap { trim: true }),
        left_split[1],
    );

    let right_split = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
        .split(cols[1]);

    if let Some(preview) = &app.sub_preview_cache {
        let active_url = app.sub_url_kind.pick_url(preview);
        let lines = vec![
            Line::from(vec![
                Span::styled(
                    "当前格式 (f / ←→ 切换): ",
                    Style::default().fg(theme.subtext),
                ),
                Span::styled(
                    app.sub_url_kind.label(),
                    Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "当前选中链接 (按 c 一键复制):",
                Style::default().fg(theme.subtext),
            )),
            Line::from(Span::styled(
                active_url.to_owned(),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(format!("Auto:      {}", preview.url_auto)),
            Line::from(format!("Clash:     {}", preview.url_clash)),
            Line::from(format!("sing-box:  {}", preview.url_singbox)),
            Line::from(format!("Xray JSON: {}", preview.url_xray)),
            Line::from(format!("Anywhere:  {}", preview.url_anywhere)),
            Line::from(format!("Base64:    {}", preview.url_uri)),
            Line::from(format!("WireGuard: {}", preview.url_wg)),
            Line::from(""),
            Line::from(Span::styled(
                format!("可用节点数: {} | Userinfo:", preview.node_count),
                Style::default().fg(theme.subtext),
            )),
            Line::from(Span::styled(
                preview.userinfo_header.clone(),
                Style::default().fg(theme.ok),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Enter 预览配置正文 | c 复制链接 | C 复制正文 | o 导出文件 | x 重置Token",
                Style::default().fg(theme.muted),
            )),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .block(theme.block(format!(" 订阅链接 [{}] ", preview.username)))
                .wrap(Wrap { trim: false }),
            right_split[0],
        );

        let qr_lines: Vec<Line> = match render_terminal_qr(active_url) {
            Ok(rows) => rows.into_iter().map(Line::from).collect(),
            Err(e) => vec![Line::from(format!("二维码渲染失败: {e}"))],
        };
        f.render_widget(
            Paragraph::new(qr_lines)
                .block(theme.block(format!(" 终端二维码 [{}] ", app.sub_url_kind.label()))),
            right_split[1],
        );
    } else {
        f.render_widget(
            Paragraph::new(" 暂无用户，请先在 [4 用户] 中按 a 新增用户。")
                .block(theme.block(" 订阅详情 ")),
            cols[1],
        );
    }
}

pub fn draw_connections(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let now_ms = ov.now_ms.max(0) as u64;
    let filtered = app.filtered_connections();
    let rows: Vec<Row> = filtered
        .iter()
        .map(|c| {
            let age = now_ms.saturating_sub(c.conn.started_ms);
            Row::new(vec![
                Cell::from(c.node_name.clone()).style(Style::default().fg(theme.accent)),
                Cell::from(c.conn.inbound.clone()),
                Cell::from(c.conn.user.clone().unwrap_or_else(|| "-".into()))
                    .style(Style::default().fg(theme.text)),
                Cell::from(c.conn.network.clone()),
                Cell::from(format!("{}:{}", c.conn.host, c.conn.port)),
                Cell::from(c.conn.peer.clone().unwrap_or_else(|| "-".into()))
                    .style(Style::default().fg(theme.subtext)),
                Cell::from(format!(
                    "↑{} ↓{}",
                    format_bytes(c.conn.upload as i64),
                    format_bytes(c.conn.download as i64)
                )),
                Cell::from(format_duration_ms(age)),
            ])
        })
        .collect();

    let title = format!(
        " 全集群活跃连接 ({}/{}) [排序:{} </>] | r刷新 /搜索 d断开连接 D断开节点全部连接 ",
        filtered.len(),
        app.connections.len(),
        app.conn_sort.label(),
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(14),
            Constraint::Length(12),
            Constraint::Length(5),
            Constraint::Min(22),
            Constraint::Length(18),
            Constraint::Length(20),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(vec![
            "节点",
            "入站",
            "用户",
            "协议",
            "目标地址",
            "来源 IP",
            "流量",
            "时长",
        ])
        .style(theme.table_header_style()),
    )
    .block(theme.block(title))
    .row_highlight_style(theme.row_highlight_style());

    let mut state = TableState::default();
    if !filtered.is_empty() {
        state.select(Some(app.selected_conn.min(filtered.len() - 1)));
    }
    f.render_stateful_widget(table, area, &mut state);
    render_scrollbar(f, area, filtered.len(), app.selected_conn, app);
}
