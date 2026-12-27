//! TUI 表单双向映射（表驱动构建 + 提交解析）统一入口。

pub mod entities;
pub mod inbound;

use anyhow::Result;

use crate::api_client::PanelClient;

use super::state::{FormKind, FormModal};

pub(crate) fn form_val(form: &FormModal, idx: usize) -> &str {
    form.fields.get(idx).map(|f| f.value.trim()).unwrap_or("")
}

pub(crate) fn form_sel_idx(form: &FormModal, idx: usize) -> usize {
    form.selectors.get(idx).map(|s| s.selected).unwrap_or(0)
}

pub(crate) fn opt_non_empty(raw: &str) -> Option<String> {
    (!raw.is_empty()).then(|| raw.to_owned())
}

pub(crate) fn tokenize_kv(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut iter = raw.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "=" {
            if let (Some(prev), Some(next)) = (out.last_mut(), iter.next()) {
                prev.push('=');
                prev.push_str(next);
            } else {
                out.push(tok.to_owned());
            }
        } else if tok.ends_with('=') {
            let mut combined = tok.to_owned();
            if let Some(next) = iter.next() {
                combined.push_str(next);
            }
            out.push(combined);
        } else if let Some(rest) = tok.strip_prefix('=') {
            if let Some(prev) = out.last_mut() {
                prev.push('=');
                prev.push_str(rest);
            } else {
                out.push(tok.to_owned());
            }
        } else {
            out.push(tok.to_owned());
        }
    }
    out
}

pub(crate) fn parse_tui_bool(raw: &str, field: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "on" | "yes" => Ok(true),
        "false" | "0" | "off" | "no" => Ok(false),
        other => {
            anyhow::bail!("{field} 参数值无效: {other:?}（支持 true/false/1/0/on/off/yes/no）")
        }
    }
}

pub async fn submit_form(client: &PanelClient, form: &FormModal) -> Result<String> {
    match &form.kind {
        FormKind::AddNode | FormKind::EditNode { .. } => entities::submit_node(client, form).await,
        FormKind::AddInbound { .. } | FormKind::EditInbound { .. } => {
            inbound::submit_inbound(client, form).await
        }
        FormKind::AddUser | FormKind::EditUser { .. } => entities::submit_user(client, form).await,
        FormKind::EditSettings => entities::submit_settings(client, form).await,
        FormKind::GenerateCert => entities::submit_generate_cert(client, form).await,
        FormKind::BackupDb => entities::submit_backup_db(client, form).await,
    }
}
