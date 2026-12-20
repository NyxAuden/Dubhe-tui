//! 6 大功能标签页渲染视图（全 24-bit 主题适配 + 圆角边框 + 7 天流量柱状图 + 多选 + 列排序 + 用户详情侧栏 + 订阅审计 + 滚动条）。

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Bar, BarChart, BarGroup, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Sparkline, Table, TableState, Tabs, Wrap,
};

use crate::format::{
    format_bytes, format_duration_ms, format_expiry, format_rate, format_time_hms,
    render_terminal_qr,
};
use crate::models::{OverviewResponse, User, UserStatus};

use super::state::{AppState, Tab, UserFilter};

pub fn draw_main(f: &mut Frame, app: &AppState) {
    let show_search = app.search_mode || !app.search_query.is_empty();
    let chunks = if show_search {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(2),
            ])
            .split(f.area())
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(0),
                Constraint::Min(10),
                Constraint::Length(2),
            ])
            .split(f.area())
    };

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
        if compact {
            (
                format!(
                    " {}/{} | {}连 [{}]",
                    ov.online_nodes, ov.total_nodes, ov.active_connections, theme_tag
                ),
                theme.accent,
            )
        } else {
            (
                format!(
                    " 节点 {}/{} | 连接 {} | ↑{} ↓{} [{}]",
                    ov.online_nodes,
                    ov.total_nodes,
                    ov.active_connections,
                    format_rate(app.current_up_bps),
                    format_rate(app.current_down_bps),
                    theme_tag
                ),
                theme.accent,
            )
        }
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

fn draw_dashboard(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Min(8),
        ])
        .split(area);

    let kpis = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(rows[0]);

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

    // 中间图表区：左侧实时速率 Sparkline + 右侧 7 天每日计费流量 BarChart
    let charts_dir = if area.width < 96 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let charts = Layout::default()
        .direction(charts_dir)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);

    let data: Vec<u64> = app.rate_history.iter().copied().collect();
    let spark = Sparkline::default()
        .block(theme.block(format!(
            " 实时吞吐 (KiB/s) | c设置 S同步 b热备份 | {} ",
            ov.settings.sub_base_url
        )))
        .data(&data)
        .style(Style::default().fg(theme.accent));
    f.render_widget(spark, charts[0]);

    draw_daily_barchart(f, charts[1], app, ov);

    let bottom_dir = if area.width < 96 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let bottom = Layout::default()
        .direction(bottom_dir)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(rows[2]);

    let node_rows: Vec<Row> = ov
        .nodes
        .iter()
        .map(|n| {
            let status = if !n.enabled {
                Cell::from("已停用").style(Style::default().fg(theme.muted))
            } else if n.is_over_quota() {
                Cell::from("! 超额").style(Style::default().fg(theme.err))
            } else if n.online {
                Cell::from("● 在线").style(Style::default().fg(theme.ok))
            } else {
                Cell::from("○ 离线").style(Style::default().fg(theme.err))
            };
            let mult = if (n.traffic_multiplier - 1.0).abs() > 0.001 {
                Cell::from(format!("{:.1}x", n.traffic_multiplier))
                    .style(Style::default().fg(theme.warn))
            } else {
                Cell::from("1.0x").style(Style::default().fg(theme.muted))
            };
            Row::new(vec![
                Cell::from(n.name.clone()).style(Style::default().fg(theme.text)),
                Cell::from(n.group_name.clone()).style(Style::default().fg(theme.subtext)),
                Cell::from(n.mode.as_str()).style(Style::default().fg(theme.subtext)),
                status,
                mult,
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
    f.render_widget(node_tbl, bottom[0]);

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
    f.render_widget(events_widget, bottom[1]);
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
    accent: ratatui::style::Color,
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

fn draw_nodes(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(6)])
        .split(area);

    let filtered = app.filtered_nodes();
    let rows: Vec<Row> = filtered
        .iter()
        .map(|n| {
            let checked = if app.selected_node_ids.contains(&n.id) {
                Cell::from("[✓]").style(Style::default().fg(theme.accent))
            } else {
                Cell::from("[ ]").style(Style::default().fg(theme.muted))
            };
            let inbound_cnt = ov.inbounds.iter().filter(|i| i.node_id == n.id).count();
            let status = if !n.enabled {
                Cell::from("已停用").style(Style::default().fg(theme.muted))
            } else if n.is_over_quota() {
                Cell::from("! 超额").style(Style::default().fg(theme.err))
            } else if n.online {
                Cell::from("● 在线").style(Style::default().fg(theme.ok))
            } else {
                Cell::from("○ 离线").style(Style::default().fg(theme.err))
            };
            let mult = if (n.traffic_multiplier - 1.0).abs() > 0.001 {
                Cell::from(format!("{:.1}x", n.traffic_multiplier))
                    .style(Style::default().fg(theme.warn))
            } else {
                Cell::from("1.0x").style(Style::default().fg(theme.subtext))
            };
            let endpoint = match n.mode {
                crate::models::NodeMode::Local => n.dubhe_api_addr.clone(),
                crate::models::NodeMode::Agent => {
                    let base = n.agent_url.clone().unwrap_or_else(|| "-".into());
                    if n.agent_ca_cert.as_deref().is_some_and(|s| !s.is_empty()) {
                        format!("[CA] {base}")
                    } else {
                        base
                    }
                }
            };
            Row::new(vec![
                checked,
                Cell::from(format!("#{}", n.id)).style(Style::default().fg(theme.muted)),
                Cell::from(n.name.clone()).style(Style::default().fg(theme.text)),
                Cell::from(n.public_host.clone()).style(Style::default().fg(theme.subtext)),
                Cell::from(n.group_name.clone()),
                Cell::from(n.mode.as_str()),
                status,
                mult,
                Cell::from(format!("{inbound_cnt}")),
                Cell::from(format!("{}", n.active_connections)),
                Cell::from(if n.quota_bytes > 0 {
                    format!(
                        "{}/{}",
                        format_bytes(n.used_total()),
                        format_bytes(n.quota_bytes)
                    )
                } else {
                    format_bytes(n.total_uplink + n.total_downlink)
                }),
                Cell::from(format!("r{}", n.active_revision)),
                Cell::from(endpoint),
            ])
        })
        .collect();

    let sel_badge = if app.selected_node_ids.is_empty() {
        String::new()
    } else {
        format!(" [已选{}]", app.selected_node_ids.len())
    };
    let title = format!(
        " 节点 ({}/{}){} [排序:{} </>] | Space多选 a增 e编 v配置 l日志 H回滚 i命令 s同步 S全同步 t测活 d删 ",
        filtered.len(),
        ov.nodes.len(),
        sel_badge,
        app.node_sort.label(),
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Length(4),
            Constraint::Length(13),
            Constraint::Min(14),
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Length(4),
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length(4),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(vec![
            "选",
            "ID",
            "名称",
            "公网地址",
            "分组",
            "模式",
            "状态",
            "倍率",
            "入站",
            "连接",
            "内核流量",
            "版本",
            "管理端点",
        ])
        .style(theme.table_header_style()),
    )
    .block(theme.block(title))
    .row_highlight_style(theme.row_highlight_style());

    let mut state = TableState::default();
    if !filtered.is_empty() {
        state.select(Some(app.selected_node.min(filtered.len() - 1)));
    }
    f.render_stateful_widget(table, split[0], &mut state);
    render_scrollbar(f, split[0], filtered.len(), app.selected_node, app);

    let detail = if let Some(n) = filtered.get(app.selected_node) {
        let ca_status = if n.agent_ca_cert.as_deref().is_some_and(|s| !s.is_empty()) {
            "已启用自定义 CA 严格 TLS 钉扎"
        } else {
            "系统默认根证书"
        };
        vec![
            Line::from(format!(
                " 配置: {} | 命令: {} | 倍率: {:.2}x | TLS: {ca_status}",
                n.dubhe_config_path, n.dubhe_bin, n.traffic_multiplier
            )),
            Line::from(format!(
                " 活跃部署: {} | 最近结果: {} | l 实时日志 | H 历史与一键回滚 | v 预览JSON | i Agent命令",
                n.active_deployment_id.as_deref().unwrap_or("-"),
                n.last_apply_result.as_deref().unwrap_or("-")
            )),
            Line::from(Span::styled(
                format!(" 最近错误: {}", n.last_error.as_deref().unwrap_or("无")),
                Style::default().fg(if n.last_error.is_some() {
                    theme.err
                } else {
                    theme.ok
                }),
            )),
        ]
    } else {
        vec![Line::from(
            " 暂无匹配节点，按 a 新增节点或按 Esc 清空搜索条件。",
        )]
    };
    f.render_widget(
        Paragraph::new(detail).block(theme.block(" 节点详情 ")),
        split[1],
    );
}

fn draw_inbounds(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let filtered = app.filtered_inbounds();
    let rows: Vec<Row> = filtered
        .iter()
        .map(|i| {
            let node_name = ov
                .nodes
                .iter()
                .find(|n| n.id == i.node_id)
                .map(|n| n.name.as_str())
                .unwrap_or("?");
            let status = if i.enabled {
                Cell::from("● 启用").style(Style::default().fg(theme.ok))
            } else {
                Cell::from("○ 停用").style(Style::default().fg(theme.muted))
            };
            let tr_badge = i
                .params
                .transport_type
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|t| format!(" [{t}]"))
                .unwrap_or_default();
            let mut summary = match i.protocol {
                crate::models::InboundProtocol::VlessReality => format!(
                    "SNI={} sid={}{tr_badge}",
                    i.params.reality_server_name.as_deref().unwrap_or("-"),
                    i.params.reality_short_id.as_deref().unwrap_or("-")
                ),
                crate::models::InboundProtocol::Shadowsocks => {
                    format!("{}{tr_badge}", i.params.ss_method.as_deref().unwrap_or("-"))
                }
                crate::models::InboundProtocol::Wireguard => format!(
                    "子网={} MTU={}",
                    i.params.wg_subnet.as_deref().unwrap_or("10.88.0.1/24"),
                    i.params.wg_mtu.unwrap_or(1420)
                ),
                crate::models::InboundProtocol::Hysteria2 => format!(
                    "SNI={} obfs={}",
                    i.params.sni.as_deref().unwrap_or("-"),
                    if i.params.obfs_password.is_some() {
                        i.params.obfs_type.as_deref().unwrap_or("salamander")
                    } else {
                        "none"
                    }
                ),
                crate::models::InboundProtocol::Nw3 => format!(
                    "grade={} cipher={} morph={}",
                    i.params.nw3_grade.as_deref().unwrap_or("full"),
                    i.params.nw3_cipher.as_deref().unwrap_or("chacha"),
                    i.params.nw3_morph.unwrap_or(true)
                ),
                crate::models::InboundProtocol::Snell => format!(
                    "v{} mode={}",
                    i.params.snell_version.unwrap_or(5),
                    i.params
                        .snell_mode
                        .as_deref()
                        .or(i.params.snell_obfs_mode.as_deref())
                        .unwrap_or("-")
                ),
                crate::models::InboundProtocol::Naive => format!(
                    "SNI={} {}",
                    i.params.sni.as_deref().unwrap_or("-"),
                    if i.params.naive_h3 { "H3" } else { "H2" }
                ),
                crate::models::InboundProtocol::ShadowTls => format!(
                    "hs={} -> {}",
                    i.params
                        .shadowtls_handshake_server
                        .as_deref()
                        .unwrap_or("-"),
                    i.params.shadowtls_detour.as_deref().unwrap_or("?")
                ),
                crate::models::InboundProtocol::DokodemoDoor => format!(
                    "-> {}:{} ({})",
                    i.params.dokodemo_address.as_deref().unwrap_or("127.0.0.1"),
                    i.params.dokodemo_port.unwrap_or(80),
                    i.params.dokodemo_network.as_deref().unwrap_or("tcp,udp")
                ),
                crate::models::InboundProtocol::TrustTunnel => format!(
                    "SNI={} {}",
                    i.params.sni.as_deref().unwrap_or("-"),
                    if i.params.tt_h3 { "H3" } else { "H2" }
                ),
                crate::models::InboundProtocol::Sudoku => format!(
                    "{} / {}",
                    i.params
                        .sudoku_table_type
                        .as_deref()
                        .unwrap_or("prefer_entropy"),
                    i.params.sudoku_httpmask_mode.as_deref().unwrap_or("legacy")
                ),
                _ => format!("{}{tr_badge}", i.params.sni.as_deref().unwrap_or("-")),
            };
            let mut badges = Vec::new();
            if i.params
                .ech_config
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && i.params
                    .ech_private_key
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
            {
                if let Some(days) = i.params.ech_rotate_days.filter(|d| *d > 0) {
                    badges.push(format!("ECH/{days}d"));
                } else {
                    badges.push("ECH".to_owned());
                }
            }
            if i.params.tls_kernel_tx || i.params.tls_kernel_rx {
                badges.push("kTLS".to_owned());
            }
            if i.params.masquerade.is_some() || !i.params.fallbacks.is_empty() {
                badges.push("masq".to_owned());
            }
            if i.params
                .hy2_ports
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                badges.push("hop".to_owned());
            }
            if i.params.wg_amnezia.is_some() {
                badges.push("AWG".to_owned());
            }
            if i.params
                .vless_decryption
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty() && s.trim() != "none")
            {
                badges.push("PQ".to_owned());
            }
            if !badges.is_empty() {
                summary.push_str(&format!(" [{}]", badges.join("+")));
            }
            Row::new(vec![
                Cell::from(format!("#{}", i.id)).style(Style::default().fg(theme.muted)),
                Cell::from(node_name.to_owned()).style(Style::default().fg(theme.subtext)),
                Cell::from(i.tag.clone()).style(Style::default().fg(theme.text)),
                Cell::from(i.protocol.label()).style(Style::default().fg(theme.accent_alt)),
                Cell::from(format!("{}:{}", i.listen_ip, i.listen_port)),
                Cell::from(format!("{}", i.client_port())),
                status,
                Cell::from(summary),
            ])
        })
        .collect();

    let title = format!(
        " 入站 ({}/{}) | a新增 e编辑 t启停 E轮换ECH K切kTLS A切AWG p探测伪装 g证书 d删除 /搜索 ",
        filtered.len(),
        ov.inbounds.len()
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(14),
            Constraint::Length(16),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec![
            "ID",
            "所属节点",
            "Tag",
            "协议",
            "监听地址",
            "公网端口",
            "状态",
            "关键参数",
        ])
        .style(theme.table_header_style()),
    )
    .block(theme.block(title))
    .row_highlight_style(theme.row_highlight_style());

    let mut state = TableState::default();
    if !filtered.is_empty() {
        state.select(Some(app.selected_inbound.min(filtered.len() - 1)));
    }
    f.render_stateful_widget(table, area, &mut state);
    render_scrollbar(f, area, filtered.len(), app.selected_inbound, app);
}

fn draw_users(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let show_drawer = app.show_inspector && area.width >= 112;
    let (table_area, drawer_area) = if show_drawer {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(68), Constraint::Length(38)])
            .split(area);
        (cols[0], Some(cols[1]))
    } else {
        (area, None)
    };

    let filtered = app.filtered_users();
    let rows: Vec<Row> = filtered
        .iter()
        .map(|u| {
            let checked = if app.selected_user_ids.contains(&u.id) {
                Cell::from("[✓]").style(Style::default().fg(theme.accent))
            } else {
                Cell::from("[ ]").style(Style::default().fg(theme.muted))
            };
            let st = u.effective_status(ov.now_ms);
            let st_color = match st {
                UserStatus::Active => theme.ok,
                UserStatus::Disabled => theme.warn,
                UserStatus::Expired | UserStatus::OverQuota => theme.err,
            };
            let used = u.used_total();
            let (quota_col, quota_color) = if u.quota_bytes <= 0 {
                (format!("{} / 无限", format_bytes(used)), theme.subtext)
            } else {
                let pct = ((used as f64 / u.quota_bytes as f64) * 100.0).clamp(0.0, 999.0);
                let filled = ((pct / 100.0) * 8.0).round().clamp(0.0, 8.0) as usize;
                let bar = format!("{}{}", "█".repeat(filled), "░".repeat(8 - filled));
                let color = if pct >= 95.0 {
                    theme.err
                } else if pct >= 75.0 {
                    theme.warn
                } else {
                    theme.ok
                };
                (
                    format!(
                        "[{bar}] {pct:.0}% ({}/{})",
                        format_bytes(used),
                        format_bytes(u.quota_bytes)
                    ),
                    color,
                )
            };
            let groups = if u.allowed_groups.is_empty() {
                "*".to_owned()
            } else {
                u.allowed_groups.join(",")
            };
            let reset_str = u
                .reset_day
                .map(|d| format!("{d}日"))
                .unwrap_or_else(|| "-".into());
            Row::new(vec![
                checked,
                Cell::from(format!("#{}", u.id)).style(Style::default().fg(theme.muted)),
                Cell::from(u.username.clone()).style(Style::default().fg(theme.text)),
                Cell::from(st.label()).style(Style::default().fg(st_color)),
                Cell::from(quota_col).style(Style::default().fg(quota_color)),
                Cell::from(format_expiry(u.expires_at_ms, ov.now_ms)),
                Cell::from(reset_str),
                Cell::from(groups),
                Cell::from(format!("{}", u.sub_pull_count))
                    .style(Style::default().fg(theme.subtext)),
            ])
        })
        .collect();

    let filter_tag = if app.user_filter == UserFilter::All {
        String::new()
    } else {
        format!(" [筛选:{}]", app.user_filter.label())
    };
    let sel_tag = if app.selected_user_ids.is_empty() {
        String::new()
    } else {
        format!(" [已选{}|B批量]", app.selected_user_ids.len())
    };
    let title = format!(
        " 用户 ({}/{}){}{} [排序:{} </>] | Space多选 B批量 I详情 a增 e编 +续 r清 t启停 s订阅 c复制 K踢 F筛 d删 ",
        filtered.len(),
        ov.users.len(),
        filter_tag,
        sel_tag,
        app.user_sort.label(),
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Length(4),
            Constraint::Length(13),
            Constraint::Length(6),
            Constraint::Min(24),
            Constraint::Length(18),
            Constraint::Length(4),
            Constraint::Length(8),
            Constraint::Length(4),
        ],
    )
    .header(
        Row::new(vec![
            "选",
            "ID",
            "用户名",
            "状态",
            "流量用量 / 配额",
            "到期日期",
            "重置",
            "分组",
            "拉取",
        ])
        .style(theme.table_header_style()),
    )
    .block(theme.block(title))
    .row_highlight_style(theme.row_highlight_style());

    let mut state = TableState::default();
    if !filtered.is_empty() {
        state.select(Some(app.selected_user.min(filtered.len() - 1)));
    }
    f.render_stateful_widget(table, table_area, &mut state);
    render_scrollbar(f, table_area, filtered.len(), app.selected_user, app);

    if let Some(d_area) = drawer_area {
        let selected = filtered.get(app.selected_user).copied();
        draw_user_inspector(f, d_area, app, ov, selected);
    }
}

fn draw_user_inspector(
    f: &mut Frame,
    area: Rect,
    app: &AppState,
    ov: &OverviewResponse,
    user: Option<&User>,
) {
    let theme = app.theme();
    let Some(u) = user else {
        f.render_widget(
            Paragraph::new(" 未选中任何用户").block(theme.block(" 用户审查面板 (I 折叠) ")),
            area,
        );
        return;
    };
    let st = u.effective_status(ov.now_ms);
    let st_color = match st {
        UserStatus::Active => theme.ok,
        UserStatus::Disabled => theme.warn,
        UserStatus::Expired | UserStatus::OverQuota => theme.err,
    };
    let rem = u
        .remaining_bytes()
        .map(|b| format_bytes(b as i64))
        .unwrap_or_else(|| "无限".to_owned());
    let last_pull = u
        .last_sub_pull_ms
        .map(format_time_hms)
        .unwrap_or_else(|| "从未拉取".to_owned());
    let uuid_short: String = u.uuid.chars().take(18).collect();
    let tok_short: String = u.sub_token.chars().take(14).collect();
    let groups = if u.allowed_groups.is_empty() {
        "* (全部)".to_owned()
    } else {
        u.allowed_groups.join(", ")
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(" 账号: ", Style::default().fg(theme.subtext)),
            Span::styled(
                format!("{} (#{}) ", u.username, u.id),
                Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("[{}]", st.label()),
                Style::default().fg(st_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled(
            format!(" 备注: {}", if u.note.is_empty() { "-" } else { &u.note }),
            Style::default().fg(theme.subtext),
        )),
        Line::from(""),
        Line::from(Span::styled(
            " ── 流量与账期 ──",
            Style::default().fg(theme.accent),
        )),
        Line::from(format!(
            " 上行: {} | 下行: {}",
            format_bytes(u.used_uplink),
            format_bytes(u.used_downlink)
        )),
        Line::from(format!(" 剩余配额: {rem}")),
        Line::from(format!(
            " 到期: {}",
            format_expiry(u.expires_at_ms, ov.now_ms)
        )),
        Line::from(format!(
            " 重置日: {} | 分组: {}",
            u.reset_day
                .map(|d| format!("每月{d}日"))
                .unwrap_or_else(|| "关".into()),
            groups
        )),
        Line::from(""),
        Line::from(Span::styled(
            " ── 订阅拉取审计 ──",
            Style::default().fg(theme.accent_alt),
        )),
        Line::from(format!(" 累计成功拉取: {} 次", u.sub_pull_count)),
        Line::from(format!(" 最近拉取时间: {last_pull}")),
        Line::from(format!(
            " 最近拉取 IP:  {}",
            u.last_sub_ip.as_deref().unwrap_or("-")
        )),
        Line::from(format!(
            " 最近客户端:   {}",
            u.last_sub_ua.as_deref().unwrap_or("-")
        )),
        Line::from(""),
        Line::from(Span::styled(
            " ── 凭据摘要 ──",
            Style::default().fg(theme.accent),
        )),
        Line::from(format!(" UUID:  {uuid_short}...")),
        Line::from(format!(" Token: {tok_short}...")),
        Line::from(""),
        Line::from(Span::styled(
            " 提示: s二维码 c复制 e编辑 +续期 K踢线",
            Style::default().fg(theme.muted),
        )),
    ];

    f.render_widget(
        Paragraph::new(lines)
            .block(theme.block(" 用户审查面板 (I 折叠) "))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn draw_subscriptions(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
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

fn draw_connections(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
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

fn render_scrollbar(f: &mut Frame, area: Rect, total: usize, pos: usize, app: &AppState) {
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
