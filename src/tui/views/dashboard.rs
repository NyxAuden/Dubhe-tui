//! 仪表盘视图：KPI 状态卡片、实时速率 Sparkline、近 7 天流量柱状图、节点概览与审计日志。

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Bar, BarChart, BarGroup, Cell, Paragraph, Row, Sparkline, Table, Wrap};

use crate::format::{format_bytes, format_rate, format_time_hms};
use crate::models::OverviewResponse;

use super::super::state::AppState;
use super::{node_mult_cell, node_status_cell};

pub fn draw_dashboard(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Min(8),
        ])
        .split(area);

    draw_kpis(f, rows[0], app, ov);

    let split_dir = if area.width < 96 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let charts = Layout::default()
        .direction(split_dir)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);
    draw_rate_sparkline(f, charts[0], app, ov);
    draw_daily_barchart(f, charts[1], app, ov);

    let bottom = Layout::default()
        .direction(split_dir)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(rows[2]);
    draw_cluster_nodes_summary(f, bottom[0], app, ov);
    draw_recent_events(f, bottom[1], app, ov);
}

fn draw_kpis(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let kpis = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(area);

    render_kpi(
        f,
        kpis[0],
        app,
        " 节点在线 ",
        &format!("{} / {}", ov.online_nodes, ov.total_nodes),
        &format!("入站协议 {} 个", ov.total_inbounds),
        if ov.online_nodes == ov.total_nodes && ov.total_nodes > 0 {
            theme.ok
        } else {
            theme.warn
        },
    );
    render_kpi(
        f,
        kpis[1],
        app,
        " 用户状态 ",
        &format!("{} 正常 / {} 总计", ov.active_users, ov.total_users),
        &format!("到期 {} | 超额 {}", ov.expired_users, ov.over_quota_users),
        if ov.expired_users > 0 || ov.over_quota_users > 0 {
            theme.warn
        } else {
            theme.ok
        },
    );
    render_kpi(
        f,
        kpis[2],
        app,
        " 实时连接与速率 ",
        &format!("{} 条活跃连接", ov.active_connections),
        &format!(
            "↑ {}  ↓ {}",
            format_rate(app.current_up_bps),
            format_rate(app.current_down_bps)
        ),
        theme.accent,
    );
    render_kpi(
        f,
        kpis[3],
        app,
        " 用户总账累计流量 ",
        &format_bytes(ov.cluster_uplink + ov.cluster_downlink),
        &format!(
            "↑ {}  ↓ {}",
            format_bytes(ov.cluster_uplink),
            format_bytes(ov.cluster_downlink)
        ),
        theme.accent_alt,
    );
}

fn draw_rate_sparkline(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let data: Vec<u64> = app.rate_history.iter().copied().collect();
    let spark = Sparkline::default()
        .block(theme.block(format!(
            " 实时吞吐 (KiB/s) | c设置 S同步 b热备份 | {} ",
            ov.settings.sub_base_url
        )))
        .data(&data)
        .style(Style::default().fg(theme.accent));
    f.render_widget(spark, area);
}

fn draw_cluster_nodes_summary(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let node_rows: Vec<Row> = ov
        .nodes
        .iter()
        .map(|n| {
            Row::new(vec![
                Cell::from(n.name.clone()).style(Style::default().fg(theme.text)),
                Cell::from(n.group_name.clone()).style(Style::default().fg(theme.subtext)),
                Cell::from(n.mode.as_str()).style(Style::default().fg(theme.subtext)),
                node_status_cell(n, theme),
                node_mult_cell(n, theme, theme.muted),
                Cell::from(format!("{}", n.active_connections)),
                Cell::from(n.last_apply_result.clone().unwrap_or_else(|| "-".into())),
            ])
        })
        .collect();
    let node_tbl = Table::new(
        node_rows,
        [
            Constraint::Min(12),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Length(5),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new(vec!["节点", "分组", "模式", "状态", "倍率", "连接", "部署"])
            .style(theme.table_header_style()),
    )
    .block(theme.block(" 集群节点状态 "));
    f.render_widget(node_tbl, area);
}

fn draw_recent_events(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let event_lines: Vec<Line> = ov
        .events
        .iter()
        .take(24)
        .map(|e| {
            let color = match e.level.as_str() {
                "error" => theme.err,
                "warn" => theme.warn,
                _ => theme.ok,
            };
            Line::from(vec![
                Span::styled(
                    format!("{} ", format_time_hms(e.ts_ms)),
                    Style::default().fg(theme.muted),
                ),
                Span::styled(format!("[{}] ", e.category), Style::default().fg(color)),
                Span::styled(e.message.clone(), Style::default().fg(theme.text)),
            ])
        })
        .collect();
    let events_widget = Paragraph::new(event_lines)
        .block(theme.block(" 最近部署、审计与巡检日志 "))
        .wrap(Wrap { trim: true });
    f.render_widget(events_widget, area);
}

fn draw_daily_barchart(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let total_7d: i64 = ov.daily_traffic.iter().map(|d| d.total()).sum();
    let title = format!(" 近 7 天计费流量趋势 (总计 {}) ", format_bytes(total_7d));

    if ov.daily_traffic.is_empty() {
        f.render_widget(
            Paragraph::new(" 暂无近 7 天流量记录").block(theme.block(title)),
            area,
        );
        return;
    }

    let bars: Vec<Bar> = ov
        .daily_traffic
        .iter()
        .map(|pt| {
            let label = if pt.day.len() >= 10 {
                pt.day[5..10].to_owned()
            } else {
                pt.day.clone()
            };
            let bytes = pt.total().max(0) as u64;
            let val = if bytes == 0 { 0 } else { (bytes / 1024).max(1) };
            Bar::default()
                .value(val)
                .label(Line::from(label))
                .text_value(if bytes == 0 {
                    "0".to_owned()
                } else {
                    format_bytes(pt.total())
                })
                .style(Style::default().fg(theme.accent_alt))
                .value_style(Style::default().fg(theme.text).add_modifier(Modifier::BOLD))
        })
        .collect();

    let inner_w = area.width.saturating_sub(4);
    let count = bars.len().max(1) as u16;
    let bar_w = (inner_w / count).saturating_sub(1).clamp(4, 9);

    let chart = BarChart::default()
        .block(theme.block(title))
        .data(BarGroup::default().bars(&bars))
        .bar_width(bar_w)
        .bar_gap(1)
        .label_style(Style::default().fg(theme.subtext));
    f.render_widget(chart, area);
}

fn render_kpi(
    f: &mut Frame,
    area: Rect,
    app: &AppState,
    title: &str,
    value: &str,
    sub: &str,
    accent: Color,
) {
    let theme = app.theme();
    let text = vec![
        Line::from(Span::styled(
            format!(" {value}"),
            Style::default().fg(accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!(" {sub}"),
            Style::default().fg(theme.subtext),
        )),
    ];
    f.render_widget(Paragraph::new(text).block(theme.block(title)), area);
}
