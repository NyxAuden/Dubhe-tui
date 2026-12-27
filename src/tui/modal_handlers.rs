//! 弹窗与模态框交互处理：命令面板、批量用户、部署历史/回滚、表单、续期、确认、订阅预览与文本查看器。

use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind};
use serde_json::Value;

use crate::crypto::redact_config_secrets;
use crate::models::{BatchUserAction, BatchUsersRequest, UserSubscriptionPreview};

use super::Dispatcher;
use super::action::WorkerCmd;
use super::clipboard::{copy_to_clipboard, export_to_local_file};
use super::state::{
    AppState, BatchUsersModal, CommandPaletteModal, ConfirmAction, ConfirmModal, DeploymentsModal,
    FormModal, Modal, PaletteAction, RenewModal, SubPreviewModal, SubUrlKind, Tab, TextViewerModal,
    UserFilter,
};

pub(super) fn copy_with_toast(app: &mut AppState, text: &str, label: &str) {
    match copy_to_clipboard(text) {
        Ok(how) => app.set_toast(false, format!("{label}{how}")),
        Err(err) => app.set_toast(true, format!("复制失败: {err}")),
    }
}

pub(super) fn export_with_toast(app: &mut AppState, filename: &str, content: &str) {
    match export_to_local_file(Path::new("exports"), filename, content) {
        Ok(p) => app.set_toast(false, format!("已导出至 {}", p.display())),
        Err(err) => app.set_toast(true, format!("导出失败: {err}")),
    }
}

pub(super) fn open_confirm(
    app: &mut AppState,
    title: &str,
    message: String,
    action: ConfirmAction,
) {
    app.modal = Some(Modal::Confirm(ConfirmModal {
        title: title.into(),
        message,
        action,
    }));
    app.mark_dirty();
}

pub(super) fn nav_delta(code: KeyCode) -> Option<isize> {
    match code {
        KeyCode::Up | KeyCode::Char('k') => Some(-1),
        KeyCode::Down | KeyCode::Char('j') => Some(1),
        _ => None,
    }
}

pub(super) fn wrap_step(cur: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        0
    } else {
        ((cur as isize) + delta).rem_euclid(len as isize) as usize
    }
}

pub(super) fn handle_sub_export_key(
    app: &mut AppState,
    preview: &UserSubscriptionPreview,
    url_kind: SubUrlKind,
    code: KeyCode,
) -> bool {
    match code {
        KeyCode::Char('c') => {
            let url = url_kind.pick_url(preview).to_owned();
            copy_with_toast(app, &url, "链接");
            true
        }
        KeyCode::Char('C') => {
            let body = url_kind.pick_body(preview);
            copy_with_toast(app, &body, "配置正文");
            true
        }
        KeyCode::Char('o') => {
            let body = url_kind.pick_body(preview);
            let fname = format!("{}.{}", preview.username, url_kind.file_ext());
            export_with_toast(app, &fname, &body);
            true
        }
        _ => false,
    }
}

pub(super) fn handle_modal_mouse(app: &mut AppState, mouse: MouseEvent) {
    let step = match mouse.kind {
        MouseEventKind::ScrollDown => Some(3i16),
        MouseEventKind::ScrollUp => Some(-3i16),
        _ => None,
    };
    let Some(d) = step else { return };
    let Some(modal) = &mut app.modal else { return };
    let scroll_by = |s: &mut u16| {
        *s = if d > 0 {
            s.saturating_add(d as u16)
        } else {
            s.saturating_sub((-d) as u16)
        };
    };
    match modal {
        Modal::SubPreview(s) => {
            scroll_by(&mut s.scroll);
            app.mark_dirty();
        }
        Modal::TextViewer(v) => {
            scroll_by(&mut v.scroll);
            app.mark_dirty();
        }
        Modal::Deployments(dep) if !dep.items.is_empty() => {
            dep.selected = wrap_step(dep.selected, dep.items.len(), if d > 0 { 1 } else { -1 });
            app.mark_dirty();
        }
        _ => {}
    }
}

pub(super) fn handle_modal_key(disp: &Dispatcher, app: &mut AppState, key: KeyEvent) {
    let Some(mut modal) = app.modal.take() else {
        return;
    };
    app.mark_dirty();

    let keep = match &mut modal {
        Modal::Help => !matches!(
            key.code,
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::Enter
        ),
        Modal::CommandPalette(pal) => handle_palette_key(disp, app, pal, key),
        Modal::BatchUsers(batch) => handle_batch_users_key(disp, app, batch, key.code),
        Modal::Deployments(deps) => handle_deployments_key(app, deps, key.code),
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
        Modal::Renew(renew) => handle_renew_key(disp, app, renew, key.code),
        Modal::Confirm(confirm) => handle_confirm_key(disp, app, confirm, key.code),
        Modal::SubPreview(sub) => handle_sub_preview_key(disp, app, sub, key.code),
        Modal::TextViewer(viewer) => handle_text_viewer_key(app, viewer, key.code),
    };
    if keep {
        app.modal = Some(modal);
    }
}

fn handle_palette_key(
    disp: &Dispatcher,
    app: &mut AppState,
    pal: &mut CommandPaletteModal,
    key: KeyEvent,
) -> bool {
    match key.code {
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
    }
}

fn handle_batch_users_key(
    disp: &Dispatcher,
    app: &mut AppState,
    batch: &mut BatchUsersModal,
    code: KeyCode,
) -> bool {
    match code {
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
    }
}

fn handle_deployments_key(app: &mut AppState, deps: &mut DeploymentsModal, code: KeyCode) -> bool {
    match code {
        KeyCode::Esc | KeyCode::Char('q') => false,
        code if nav_delta(code).is_some() && !deps.items.is_empty() => {
            deps.selected = wrap_step(deps.selected, deps.items.len(), nav_delta(code).unwrap());
            true
        }
        KeyCode::Char('v') => {
            let Some(d) = deps.items.get(deps.selected) else {
                return true;
            };
            let parsed: Value = serde_json::from_str(&d.config_json).unwrap_or(Value::Null);
            let raw =
                serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| d.config_json.clone());
            let redacted = serde_json::to_string_pretty(&redact_config_secrets(&parsed))
                .unwrap_or_else(|_| d.config_json.clone());
            let server_redacted = raw == redacted || d.config_json.trim() == "[REDACTED]";
            let (subtitle, redacted_content) = if server_redacted {
                ("c复制 | o导出JSON | Esc关".to_owned(), None)
            } else {
                (
                    "c复制 | p显隐密钥 | o导出JSON | Esc关".to_owned(),
                    Some(redacted),
                )
            };
            app.modal = Some(Modal::TextViewer(Box::new(TextViewerModal {
                title: format!("历史快照 [{}] {}", deps.node_name, d.deployment_id),
                subtitle,
                content: d.config_json.clone(),
                redacted_content,
                show_secrets: false,
                export_filename: format!("{}-{}.json", deps.node_name, d.deployment_id),
                scroll: 0,
            })));
            false
        }
        KeyCode::Enter | KeyCode::Char('r') => {
            let Some(d) = deps.items.get(deps.selected) else {
                return true;
            };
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
        }
        _ => true,
    }
}

fn handle_renew_key(
    disp: &Dispatcher,
    app: &mut AppState,
    renew: &mut RenewModal,
    code: KeyCode,
) -> bool {
    match code {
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
    }
}

fn handle_confirm_key(
    disp: &Dispatcher,
    app: &mut AppState,
    confirm: &ConfirmModal,
    code: KeyCode,
) -> bool {
    match code {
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
    }
}

fn handle_sub_preview_key(
    disp: &Dispatcher,
    app: &mut AppState,
    sub: &mut SubPreviewModal,
    code: KeyCode,
) -> bool {
    match code {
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
        other => {
            handle_sub_export_key(app, &sub.preview, sub.url_kind, other);
            true
        }
    }
}

fn handle_text_viewer_key(app: &mut AppState, viewer: &mut TextViewerModal, code: KeyCode) -> bool {
    match code {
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
        KeyCode::Char('p')
            if viewer
                .redacted_content
                .as_deref()
                .is_some_and(|red| red != viewer.content) =>
        {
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
    }
}

fn handle_form_key(form: &mut FormModal, key: KeyEvent) {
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
        PaletteAction::SwitchTab(tab) => {
            app.tab = tab;
            app.mark_dirty();
            disp.refresh_all(app, false);
        }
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
