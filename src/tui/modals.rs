//! TUI 交互弹窗渲染（全主题 + 圆角边框）：
//! 表单（双选择器 + UTF-8 光标）、命令面板、多选批量用户操作、部署历史回滚、快捷续期、订阅二维码、文本预览器与帮助总览。

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Cell, Clear, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table,
    TableState, Wrap,
};

use crate::format::{format_time_hms, render_terminal_qr};

use super::state::{
    AppState, BatchUsersModal, CommandPaletteModal, ConfirmModal, DeploymentsModal, FormModal,
    Modal, RenewModal, SubPreviewModal, TextViewerModal,
};

pub fn draw_modal(f: &mut Frame, app: &AppState, modal: &Modal) {
    match modal {
        Modal::Form(form) => draw_form_modal(f, app, form),
        Modal::Renew(renew) => draw_renew_modal(f, app, renew),
        Modal::BatchUsers(batch) => draw_batch_users_modal(f, app, batch),
        Modal::Deployments(deps) => draw_deployments_modal(f, app, deps),
        Modal::CommandPalette(pal) => draw_command_palette_modal(f, app, pal),
        Modal::Confirm(confirm) => draw_confirm_modal(f, app, confirm),
        Modal::SubPreview(sub) => draw_sub_preview_modal(f, app, sub),
        Modal::TextViewer(viewer) => draw_text_viewer_modal(f, app, viewer),
        Modal::Help => draw_help_modal(f, app),
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn draw_command_palette_modal(f: &mut Frame, app: &AppState, pal: &CommandPaletteModal) {
    let theme = app.theme();
    let area = centered_rect(72, 72, f.area());
    f.render_widget(Clear, area);

    let block = theme.modal_block(
        " 命令面板 (模糊搜索页面 / 操作 / 节点 / 用户) ",
        theme.border_focus,
    );
    let inner = block.inner(area);
    f.render_widget(block, area);

    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(inner);

    let input = Paragraph::new(Line::from(vec![
        Span::styled(
            " > ",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{}▏", pal.query),
            Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
        ),
    ]));
    f.render_widget(input, parts[0]);

    let matches = app.palette_items(&pal.query);
    if matches.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled(
                "  无匹配命令或实体",
                Style::default().fg(theme.muted),
            )),
            parts[1],
        );
    } else {
        let rows: Vec<Row> = matches
            .iter()
            .map(|it| {
                let cat_color = match it.category {
                    "节点" => theme.ok,
                    "用户" => theme.accent_alt,
                    "页面" => theme.accent,
                    _ => theme.warn,
                };
                Row::new(vec![
                    Cell::from(format!("[{}]", it.category))
                        .style(Style::default().fg(cat_color).add_modifier(Modifier::BOLD)),
                    Cell::from(it.label.clone()).style(Style::default().fg(theme.text)),
                    Cell::from(it.detail.clone()).style(Style::default().fg(theme.muted)),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Length(7),
                Constraint::Percentage(48),
                Constraint::Percentage(45),
            ],
        )
        .row_highlight_style(theme.row_highlight_style());
        let mut st = TableState::default();
        st.select(Some(pal.selected.min(matches.len() - 1)));
        f.render_stateful_widget(table, parts[1], &mut st);
    }

    let hint = Paragraph::new(Line::from(Span::styled(
        "  ↑↓ 选择 | Enter 执行 | Backspace 删除 | Esc 关闭",
        Style::default().fg(theme.muted),
    )));
    f.render_widget(hint, parts[2]);
}

fn draw_batch_users_modal(f: &mut Frame, app: &AppState, batch: &BatchUsersModal) {
    let theme = app.theme();
    let area = centered_rect(58, 56, f.area());
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            format!("  已选中 {} 位用户，请选择批量操作：", batch.user_ids.len()),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];

    for (idx, label) in BatchUsersModal::OPTIONS.iter().enumerate() {
        let active = idx == batch.selected;
        let is_danger = idx == BatchUsersModal::OPTIONS.len() - 1;
        let style = if active {
            Style::default()
                .fg(theme.tab_active_fg)
                .bg(if is_danger { theme.err } else { theme.accent })
                .add_modifier(Modifier::BOLD)
        } else if is_danger {
            Style::default().fg(theme.err)
        } else {
            Style::default().fg(theme.text)
        };
        lines.push(Line::from(Span::styled(
            format!("  {} {label}  ", if active { "▶" } else { " " }),
            style,
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  ↑↓/jk 选择 | Enter 异步执行 | Esc 取消（删除将弹出二次确认）",
        Style::default().fg(theme.muted),
    )));

    f.render_widget(
        Paragraph::new(lines)
            .block(theme.modal_block(" 批量用户操作 ", theme.accent_alt))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_deployments_modal(f: &mut Frame, app: &AppState, deps: &DeploymentsModal) {
    let theme = app.theme();
    let area = centered_rect(84, 74, f.area());
    f.render_widget(Clear, area);

    let title = format!(
        " 节点 [{}] 历史部署快照 ({} 条) | Enter/r 一键回滚 | v 审查JSON | ↑↓ 选择 | Esc 关 ",
        deps.node_name,
        deps.items.len()
    );
    let block = theme.modal_block(title, theme.accent);

    if deps.items.is_empty() {
        f.render_widget(
            Paragraph::new(" 暂无部署历史记录，请先对节点执行一次配置同步 (s)。").block(block),
            area,
        );
        return;
    }

    let rows: Vec<Row> = deps
        .items
        .iter()
        .map(|d| {
            let hash_short: String = d.business_hash.chars().take(10).collect();
            let res_color = if crate::models::is_apply_success(&d.result) {
                theme.ok
            } else if crate::models::is_apply_unconfirmed(&d.mode, &d.result) {
                theme.warn
            } else {
                theme.err
            };
            Row::new(vec![
                Cell::from(format_time_hms(d.created_at_ms))
                    .style(Style::default().fg(theme.muted)),
                Cell::from(d.deployment_id.clone()).style(Style::default().fg(theme.text)),
                Cell::from(d.mode.clone()).style(Style::default().fg(theme.subtext)),
                Cell::from(d.result.clone()).style(Style::default().fg(res_color)),
                Cell::from(format!("{}", d.active_users)),
                Cell::from(hash_short).style(Style::default().fg(theme.accent_alt)),
                Cell::from(d.message.clone()).style(Style::default().fg(theme.subtext)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(22),
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(6),
            Constraint::Length(11),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(vec![
            "时间",
            "Deployment ID",
            "模式",
            "结果",
            "用户",
            "业务哈希",
            "说明",
        ])
        .style(theme.table_header_style()),
    )
    .block(block)
    .row_highlight_style(theme.row_highlight_style());

    let mut st = TableState::default();
    st.select(Some(deps.selected.min(deps.items.len() - 1)));
    f.render_stateful_widget(table, area, &mut st);
}

fn draw_form_modal(f: &mut Frame, app: &AppState, form: &FormModal) {
    let theme = app.theme();
    let area = centered_rect(80, 86, f.area());
    f.render_widget(Clear, area);

    let mut lines = Vec::new();

    for (s_idx, sel) in form.selectors.iter().enumerate() {
        let active = form.focused == s_idx;
        let marker = if active { "▶ " } else { "  " };
        let label_style = if active {
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.subtext)
        };
        let badge_style = if active {
            Style::default()
                .fg(theme.cursor_fg)
                .bg(theme.warn)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.warn)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{marker}{:<12} ", sel.label), label_style),
            Span::styled(format!(" ◀ {} ▶ ", sel.current()), badge_style),
            Span::styled(
                if active {
                    "  (←/→ 或 Space 切换)"
                } else {
                    ""
                },
                Style::default().fg(theme.muted),
            ),
        ]));
    }
    if !form.selectors.is_empty() {
        lines.push(Line::from(""));
    }

    for (f_idx, field) in form.fields.iter().enumerate() {
        let row_idx = form.selectors.len() + f_idx;
        let active = form.focused == row_idx;
        let marker = if active { "▶ " } else { "  " };
        let label_style = if active {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.subtext)
        };

        let mut spans = vec![Span::styled(
            format!("{marker}{:<12} ", field.label),
            label_style,
        )];
        if active {
            let chars: Vec<char> = field.value.chars().collect();
            let pos = field.cursor.min(chars.len());
            let before: String = chars[..pos].iter().collect();
            let at_cursor = chars.get(pos).copied().unwrap_or(' ');
            let after: String = if pos < chars.len() {
                chars[pos + 1..].iter().collect()
            } else {
                String::new()
            };
            let bg_style = Style::default()
                .fg(theme.input_fg)
                .bg(theme.input_bg)
                .add_modifier(Modifier::BOLD);
            let cur_style = Style::default()
                .fg(theme.cursor_fg)
                .bg(theme.cursor_bg)
                .add_modifier(Modifier::BOLD);
            spans.push(Span::styled(" ", bg_style));
            if !before.is_empty() {
                spans.push(Span::styled(before, bg_style));
            }
            spans.push(Span::styled(at_cursor.to_string(), cur_style));
            if !after.is_empty() {
                spans.push(Span::styled(after, bg_style));
            }
            spans.push(Span::styled(" ", bg_style));
        } else if field.value.is_empty() {
            spans.push(Span::styled(
                format!(" {} ", field.hint),
                Style::default().fg(theme.muted),
            ));
        } else {
            spans.push(Span::styled(
                format!(" {} ", field.value),
                Style::default().fg(theme.text),
            ));
        }
        lines.push(Line::from(spans));

        if active {
            lines.push(Line::from(Span::styled(
                format!("               提示: {}", field.hint),
                Style::default().fg(theme.muted),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Tab/↑↓ 切项 | ←/→ 移光标或切选项 | Ctrl+U 清空 | Ctrl+W 删词 | Enter 保存 | Esc 取消",
        Style::default().fg(theme.warn),
    )));

    f.render_widget(
        Paragraph::new(lines)
            .block(theme.modal_block(format!(" {} ", form.title), theme.border_focus))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_renew_modal(f: &mut Frame, app: &AppState, renew: &RenewModal) {
    let theme = app.theme();
    let area = centered_rect(54, 54, f.area());
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            format!("  为用户 [{}] 选择续期时长：", renew.username),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    for (idx, (label, _)) in RenewModal::OPTIONS.iter().enumerate() {
        let active = idx == renew.selected;
        let style = if active {
            Style::default()
                .fg(theme.tab_active_fg)
                .bg(theme.ok)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.text)
        };
        lines.push(Line::from(Span::styled(
            format!("  {} {label}  ", if active { "▶" } else { " " }),
            style,
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            "  [Space] 续期同时清零已用流量: ",
            Style::default().fg(theme.subtext),
        ),
        Span::styled(
            if renew.reset_traffic {
                "是 [✓]"
            } else {
                "否 [ ]"
            },
            Style::default().fg(if renew.reset_traffic {
                theme.ok
            } else {
                theme.warn
            }),
        ),
    ]));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  ↑↓/jk 选择 | Space 切换清零 | Enter 确认续期 | Esc 取消",
        Style::default().fg(theme.muted),
    )));

    f.render_widget(
        Paragraph::new(lines).block(theme.modal_block(" 快捷续期 ", theme.ok)),
        area,
    );
}

fn draw_confirm_modal(f: &mut Frame, app: &AppState, confirm: &ConfirmModal) {
    let theme = app.theme();
    let area = centered_rect(56, 30, f.area());
    f.render_widget(Clear, area);

    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  {}", confirm.message),
            Style::default().fg(theme.text),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "  按 y / Enter 确认执行，按 n / Esc 取消",
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        )),
    ];
    f.render_widget(
        Paragraph::new(lines)
            .block(theme.modal_block(format!(" {} ", confirm.title), theme.err))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_sub_preview_modal(f: &mut Frame, app: &AppState, sub: &SubPreviewModal) {
    let theme = app.theme();
    let area = centered_rect(90, 86, f.area());
    f.render_widget(Clear, area);

    let block = theme.modal_block(
        format!(
            " 订阅 [{}] [{}] | ←/→切格式 | c复制URL C复制正文 o导出 | v正文/码 | x重置Token | Esc关 ",
            sub.preview.username,
            sub.url_kind.label()
        ),
        theme.accent,
    );

    if sub.show_body {
        let body = sub.url_kind.pick_body(&sub.preview);
        let total_lines = body.lines().count();
        let p = Paragraph::new(body)
            .block(block)
            .scroll((sub.scroll, 0))
            .wrap(Wrap { trim: false });
        f.render_widget(p, area);
        render_modal_scrollbar(f, area, total_lines, sub.scroll as usize, app);
        return;
    }

    let inner = block.inner(area);
    f.render_widget(block, area);

    let cols = Layout::default()
        .direction(if inner.width < 88 {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(inner);

    let active_url = sub.url_kind.pick_url(&sub.preview);
    let info = vec![
        Line::from(Span::styled(
            format!("当前扫码链接 ({}) — 按 c 一键复制:", sub.url_kind.label()),
            Style::default().fg(theme.warn),
        )),
        Line::from(Span::styled(
            active_url.to_owned(),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!("Auto:      {}", sub.preview.url_auto)),
        Line::from(format!("Clash:     {}", sub.preview.url_clash)),
        Line::from(format!("sing-box:  {}", sub.preview.url_singbox)),
        Line::from(format!("Xray:      {}", sub.preview.url_xray)),
        Line::from(format!("Anywhere:  {}", sub.preview.url_anywhere)),
        Line::from(format!("Base64:    {}", sub.preview.url_uri)),
        Line::from(format!("WireGuard: {}", sub.preview.url_wg)),
        Line::from(""),
        Line::from(Span::styled(
            format!("Userinfo: {}", sub.preview.userinfo_header),
            Style::default().fg(theme.ok),
        )),
        Line::from(format!("可用节点数: {}", sub.preview.node_count)),
    ];
    f.render_widget(Paragraph::new(info).wrap(Wrap { trim: false }), cols[0]);

    let qr: Vec<Line> = match render_terminal_qr(active_url) {
        Ok(lines) => lines.into_iter().map(Line::from).collect(),
        Err(e) => vec![Line::from(format!("二维码渲染失败: {e}"))],
    };
    f.render_widget(Paragraph::new(qr), cols[1]);
}

fn draw_text_viewer_modal(f: &mut Frame, app: &AppState, viewer: &TextViewerModal) {
    let theme = app.theme();
    let area = centered_rect(88, 84, f.area());
    f.render_widget(Clear, area);

    let text = viewer.visible_text();
    let total_lines = text.lines().count();
    let already_redacted = viewer
        .redacted_content
        .as_deref()
        .is_some_and(|red| red == viewer.content);
    let secret_badge =
        if already_redacted || (viewer.redacted_content.is_none() && !viewer.show_secrets) {
            " [密钥已脱敏]"
        } else if viewer.redacted_content.is_some() {
            if viewer.show_secrets {
                " [明文密钥]"
            } else {
                " [密钥已脱敏]"
            }
        } else {
            ""
        };
    let subtitle = if already_redacted {
        "c复制 | o导出JSON | Esc关"
    } else {
        viewer.subtitle.as_str()
    };
    let title = format!(
        " {}{} | 行 {}/{} | {} ",
        viewer.title,
        secret_badge,
        (viewer.scroll as usize + 1).min(total_lines.max(1)),
        total_lines,
        subtitle
    );

    let p = Paragraph::new(text.to_owned())
        .block(theme.modal_block(title, theme.warn))
        .scroll((viewer.scroll, 0))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
    render_modal_scrollbar(f, area, total_lines, viewer.scroll as usize, app);
}

fn draw_help_modal(f: &mut Frame, app: &AppState) {
    let theme = app.theme();
    let area = centered_rect(80, 84, f.area());
    f.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            "  全局快捷键（全异步非阻塞 TEA 事件循环）",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("    : / Ctrl+P             打开命令面板（模糊跳转页面、节点、用户与全局操作）"),
        Line::from(
            "    T                      热切换 24-bit 主题（Catppuccin Mocha / Tokyo Night / Nord / HC）",
        ),
        Line::from("    1-6 / Tab / Shift+Tab  切换标签页（支持鼠标点击顶栏）"),
        Line::from("    ↑↓ / j k / 鼠标滚轮     上下移动选中行"),
        Line::from("    < / > (或 , / .)       在节点 / 用户 / 连接表之间循环切换列排序"),
        Line::from("    /                      实时关键词搜索（Esc 清空）"),
        Line::from("    R / ? / q              刷新 / 帮助 / 退出"),
        Line::from(""),
        Line::from(Span::styled(
            "  [1 总览] 与 [2 节点]",
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        )),
        Line::from("    总览: c 全局设置 | S 全集群同步 | b 在线 SQLite 一致热备份"),
        Line::from(
            "    节点: Space 多选 | Ctrl+A 全选 | a 新增 | e 编辑(含倍率与自定义CA) | l 远端日志",
        ),
        Line::from(
            "          H 部署历史与一键回滚 | v 预览脱敏配置 | i Agent命令 | s 同步(支持批量) | t 测活 | d 删除",
        ),
        Line::from(""),
        Line::from(Span::styled(
            "  [3 入站] 与 [4 用户]",
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        )),
        Line::from(
            "    入站: a 新增(16协议/17模板自动填默认端口与密钥) | e 编辑 | t 启停 | p/P REALITY探测 | E 轮换ECH | K kTLS | A AWG | g 证书 | d 删除",
        ),
        Line::from(
            "    用户: Space 多选 | Ctrl+A 全选 | B 批量运维弹窗 | I 展开/折叠右侧审查侧栏(含订阅拉取审计)",
        ),
        Line::from(
            "          a 新增 | e 编辑 | +/w 续期 | r 清流量 | t 启停 | s 订阅二维码 | c 复制链接 | K 踢线 | F 筛选",
        ),
        Line::from(""),
        Line::from(Span::styled(
            "  [5 订阅] 与 [6 连接]",
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        )),
        Line::from(
            "    订阅: f / ←→ 切格式 | c 复制URL | C 复制正文 | o 导出 ./exports/ | x 重置Token | g 全局设置",
        ),
        Line::from("    连接: r 刷新 | d 断开选中连接 | D 断开该节点全部连接"),
        Line::from(""),
        Line::from(Span::styled(
            "  按 Esc / q / ? / Enter 关闭此帮助窗口",
            Style::default().fg(theme.ok),
        )),
    ];
    f.render_widget(
        Paragraph::new(lines)
            .block(theme.modal_block(" Dubhe-TUI 快捷键一览 ", theme.accent))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_modal_scrollbar(f: &mut Frame, area: Rect, total: usize, pos: usize, app: &AppState) {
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
