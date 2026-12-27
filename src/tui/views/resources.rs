//! 核心资源视图：节点列表、入站协议表、用户列表及用户详情审查侧栏。

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};

use crate::format::{format_bytes, format_expiry, format_time_hms};
use crate::models::{Inbound, InboundProtocol, NodeMode, OverviewResponse, User};

use super::super::state::{AppState, UserFilter};
use super::{checkbox_cell, node_mult_cell, node_status_cell, render_scrollbar, user_status_color};

pub fn draw_nodes(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
    let theme = app.theme();
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(6)])
        .split(area);

    let filtered = app.filtered_nodes();
    let rows: Vec<Row> = filtered
        .iter()
        .map(|n| {
            let inbound_cnt = ov.inbounds.iter().filter(|i| i.node_id == n.id).count();
            let endpoint = match n.mode {
                NodeMode::Local => n.dubhe_api_addr.clone(),
                NodeMode::Agent => {
                    let base = n.agent_url.clone().unwrap_or_else(|| "-".into());
                    if n.agent_ca_cert.as_deref().is_some_and(|s| !s.is_empty()) {
                        format!("[CA] {base}")
                    } else {
                        base
                    }
                }
            };
            let traffic = if n.quota_bytes > 0 {
                format!(
                    "{}/{}",
                    format_bytes(n.used_total()),
                    format_bytes(n.quota_bytes)
                )
            } else {
                format_bytes(n.total_uplink + n.total_downlink)
            };
            Row::new(vec![
                checkbox_cell(app.selected_node_ids.contains(&n.id), theme),
                Cell::from(format!("#{}", n.id)).style(Style::default().fg(theme.muted)),
                Cell::from(n.name.clone()).style(Style::default().fg(theme.text)),
                Cell::from(n.public_host.clone()).style(Style::default().fg(theme.subtext)),
                Cell::from(n.group_name.clone()),
                Cell::from(n.mode.as_str()),
                node_status_cell(n, theme),
                node_mult_cell(n, theme, theme.subtext),
                Cell::from(format!("{inbound_cnt}")),
                Cell::from(format!("{}", n.active_connections)),
                Cell::from(traffic),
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

pub fn draw_inbounds(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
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
            Row::new(vec![
                Cell::from(format!("#{}", i.id)).style(Style::default().fg(theme.muted)),
                Cell::from(node_name.to_owned()).style(Style::default().fg(theme.subtext)),
                Cell::from(i.tag.clone()).style(Style::default().fg(theme.text)),
                Cell::from(i.protocol.label()).style(Style::default().fg(theme.accent_alt)),
                Cell::from(format!("{}:{}", i.listen_ip, i.listen_port)),
                Cell::from(format!("{}", i.client_port())),
                status,
                Cell::from(format_inbound_summary(i)),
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

fn format_inbound_summary(i: &Inbound) -> String {
    let p = &i.params;
    let non_empty = |opt: &Option<String>| opt.as_deref().is_some_and(|s| !s.trim().is_empty());
    let tr_badge = p
        .transport_type
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|t| format!(" [{t}]"))
        .unwrap_or_default();
    let mut summary = match i.protocol {
        InboundProtocol::VlessReality => format!(
            "SNI={} sid={}{tr_badge}",
            p.reality_server_name.as_deref().unwrap_or("-"),
            p.reality_short_id.as_deref().unwrap_or("-")
        ),
        InboundProtocol::Shadowsocks => {
            format!("{}{tr_badge}", p.ss_method.as_deref().unwrap_or("-"))
        }
        InboundProtocol::Wireguard => format!(
            "子网={} MTU={}",
            p.wg_subnet.as_deref().unwrap_or("10.88.0.1/24"),
            p.wg_mtu.unwrap_or(1420)
        ),
        InboundProtocol::Hysteria2 => format!(
            "SNI={} obfs={}",
            p.sni.as_deref().unwrap_or("-"),
            if p.obfs_password.is_some() {
                p.obfs_type.as_deref().unwrap_or("salamander")
            } else {
                "none"
            }
        ),
        InboundProtocol::Nw3 => format!(
            "grade={} cipher={} morph={}",
            p.nw3_grade.as_deref().unwrap_or("full"),
            p.nw3_cipher.as_deref().unwrap_or("chacha"),
            p.nw3_morph.unwrap_or(true)
        ),
        InboundProtocol::Snell => format!(
            "v{} mode={}",
            p.snell_version.unwrap_or(5),
            p.snell_mode
                .as_deref()
                .or(p.snell_obfs_mode.as_deref())
                .unwrap_or("-")
        ),
        InboundProtocol::Naive => format!(
            "SNI={} {}",
            p.sni.as_deref().unwrap_or("-"),
            if p.naive_h3 { "H3" } else { "H2" }
        ),
        InboundProtocol::ShadowTls => format!(
            "hs={} -> {}",
            p.shadowtls_handshake_server.as_deref().unwrap_or("-"),
            p.shadowtls_detour.as_deref().unwrap_or("?")
        ),
        InboundProtocol::DokodemoDoor => format!(
            "-> {}:{} ({})",
            p.dokodemo_address.as_deref().unwrap_or("127.0.0.1"),
            p.dokodemo_port.unwrap_or(80),
            p.dokodemo_network.as_deref().unwrap_or("tcp,udp")
        ),
        InboundProtocol::TrustTunnel => format!(
            "SNI={} {}",
            p.sni.as_deref().unwrap_or("-"),
            if p.tt_h3 { "H3" } else { "H2" }
        ),
        InboundProtocol::Sudoku => format!(
            "{} / {}",
            p.sudoku_table_type.as_deref().unwrap_or("prefer_entropy"),
            p.sudoku_httpmask_mode.as_deref().unwrap_or("legacy")
        ),
        _ => format!("{}{tr_badge}", p.sni.as_deref().unwrap_or("-")),
    };
    let mut badges = Vec::new();
    if non_empty(&p.ech_config) && non_empty(&p.ech_private_key) {
        if let Some(days) = p.ech_rotate_days.filter(|d| *d > 0) {
            badges.push(format!("ECH/{days}d"));
        } else {
            badges.push("ECH".to_owned());
        }
    }
    if p.tls_kernel_tx || p.tls_kernel_rx {
        badges.push("kTLS".to_owned());
    }
    if p.masquerade.is_some() || !p.fallbacks.is_empty() {
        badges.push("masq".to_owned());
    }
    if non_empty(&p.hy2_ports) {
        badges.push("hop".to_owned());
    }
    if p.wg_amnezia.is_some() {
        badges.push("AWG".to_owned());
    }
    if p.vless_decryption
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty() && s.trim() != "none")
    {
        badges.push("PQ".to_owned());
    }
    if !badges.is_empty() {
        summary.push_str(&format!(" [{}]", badges.join("+")));
    }
    summary
}

pub fn draw_users(f: &mut Frame, area: Rect, app: &AppState, ov: &OverviewResponse) {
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
            let st = u.effective_status(ov.now_ms);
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
                checkbox_cell(app.selected_user_ids.contains(&u.id), theme),
                Cell::from(format!("#{}", u.id)).style(Style::default().fg(theme.muted)),
                Cell::from(u.username.clone()).style(Style::default().fg(theme.text)),
                Cell::from(st.label()).style(Style::default().fg(user_status_color(st, theme))),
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
        draw_user_inspector(f, d_area, app, ov, filtered.get(app.selected_user).copied());
    }
}

pub fn draw_user_inspector(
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
                Style::default()
                    .fg(user_status_color(st, theme))
                    .add_modifier(Modifier::BOLD),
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
