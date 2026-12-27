//! Node / User / Settings / Cert / Backup / AgentCommand 表单构建与提交。

use anyhow::Result;
use jiff::{Timestamp, tz::TimeZone};

use crate::api_client::PanelClient;
use crate::format::parse_quota_bytes;
use crate::models::{
    AppSettings, CreateNodeRequest, CreateUserRequest, Node, NodeMode, UpdateUserRequest, User,
    parse_date_end_ms,
};

use super::super::state::{
    AppState, FormField, FormKind, FormModal, FormSelector, Modal, TextViewerModal,
};
use super::{form_sel_idx, form_val, opt_non_empty};

fn node_selectors(mode: NodeMode) -> Vec<FormSelector> {
    vec![FormSelector {
        label: "接入模式",
        choices: vec![
            NodeMode::Local.as_str().to_owned(),
            NodeMode::Agent.as_str().to_owned(),
        ],
        selected: usize::from(mode == NodeMode::Agent),
    }]
}

fn node_form_fields(existing: Option<&Node>) -> Vec<FormField> {
    let pick = |e: &'static str, a: &'static str| if existing.is_some() { e } else { a };
    let v = |f: fn(&Node) -> &str, def: &'static str| existing.map_or(def, f);
    let vo = |f: fn(&Node) -> Option<&str>| existing.and_then(f).unwrap_or_default();
    let mult = existing.map_or_else(
        || "1.0".to_owned(),
        |n| format!("{:.2}", n.traffic_multiplier),
    );
    vec![
        FormField::new(
            "节点名称",
            v(|n| &n.name, ""),
            pick("节点唯一名称", "例如 hk-edge-01"),
        ),
        FormField::new(
            "公网地址",
            v(|n| &n.public_host, ""),
            pick("域名或公网 IP", "域名或公网 IP（订阅使用）"),
        ),
        FormField::new(
            "分组标签",
            v(|n| &n.group_name, "default"),
            pick("例如 HK / JP / default", "例如 HK / JP / US / default"),
        ),
        FormField::new(
            "流量倍率",
            mult,
            pick(
                "计费倍率 (0.0..=100.0)",
                "计费倍率，例如 0.5 优惠 / 1.0 标准 / 2.0 专线",
            ),
        ),
        FormField::new(
            "dubhe API",
            v(|n| &n.dubhe_api_addr, "127.0.0.1:9090"),
            pick("回环 Admin API 地址", "本机回环 Admin API 地址"),
        ),
        FormField::new(
            "API Token",
            v(|n| &n.dubhe_api_token, ""),
            pick(
                "留空保持原密钥不变",
                "留空自动生成 >=24B 密钥，或填已有密钥",
            ),
        ),
        FormField::new(
            "dubhe 路径",
            v(|n| &n.dubhe_config_path, "/etc/dubhe/config.json"),
            "dubhe 配置文件路径",
        ),
        FormField::new(
            "dubhe 命令",
            v(|n| &n.dubhe_bin, "dubhe"),
            "dubhe 可执行文件路径",
        ),
        FormField::new(
            "Agent URL",
            vo(|n| n.agent_url.as_deref()),
            pick(
                "Agent 模式填 https://ip:9290",
                "Agent 模式填 https://ip:9290 或 http://ip:9290",
            ),
        ),
        FormField::new(
            "Agent Token",
            vo(|n| n.agent_token.as_deref()),
            pick("Agent 模式 Bearer 密钥", "Agent 模式 Bearer 认证密钥"),
        ),
        FormField::new(
            "自定义 CA",
            vo(|n| n.agent_ca_cert.as_deref()),
            pick(
                "可选：自签 HTTPS Agent 的 PEM 证书路径",
                "可选：自签 HTTPS Agent 的 PEM 证书文件路径（严格校验）",
            ),
        ),
    ]
}

fn format_user_quota(bytes: i64) -> String {
    if bytes <= 0 {
        return "0".to_owned();
    }
    let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if (gib - gib.round()).abs() < 0.01 && gib >= 1.0 {
        format!("{}G", gib.round() as i64)
    } else {
        bytes.to_string()
    }
}

fn user_form_fields(existing: Option<&User>) -> Vec<FormField> {
    if let Some(u) = existing {
        let exp_str = u
            .expires_at_ms
            .filter(|v| *v > 0)
            .and_then(|ms| Timestamp::from_millisecond(ms).ok())
            .map(|ts| ts.to_zoned(TimeZone::UTC).date().to_string())
            .unwrap_or_default();
        let reset_str = u.reset_day.map(|d| d.to_string()).unwrap_or_default();
        let groups_str = if u.allowed_groups.is_empty() {
            "*".to_owned()
        } else {
            u.allowed_groups.join(",")
        };
        vec![
            FormField::new("备注", u.note.clone(), "可选描述"),
            FormField::new(
                "流量配额",
                format_user_quota(u.quota_bytes),
                "如 100G / 1T，0 表示无限",
            ),
            FormField::new("到期日期", exp_str, "YYYY-MM-DD，留空设为永不过期"),
            FormField::new("月度重置日", reset_str, "1-28，留空关闭自动重置"),
            FormField::new("授权节点分组", groups_str, "逗号分隔或 * 表示全部"),
        ]
    } else {
        vec![
            FormField::new("用户名", "", "仅限字母数字及 _ - . @"),
            FormField::new("备注", "", "可选描述"),
            FormField::new("流量配额", "100G", "如 500M / 100G / 1T，0 表示无限"),
            FormField::new("有效天数", "30", "如 30 / 365，0 表示永不过期"),
            FormField::new("月度重置日", "1", "1-28（每月该日自动清零，留空关闭）"),
            FormField::new("授权节点分组", "*", "逗号分隔，如 HK,JP，留空或 * 全部"),
        ]
    }
}

impl AppState {
    pub fn open_backup_modal(&mut self) {
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::BackupDb,
            title: "SQLite 在线一致热备份 (VACUUM INTO)".to_owned(),
            selectors: vec![],
            focused: 0,
            fields: vec![FormField::new(
                "备份路径",
                "exports/dubhe-tui-backup.db",
                "单文件一致快照路径（权限自动 0600）",
            )],
        }));
        self.dirty = true;
    }

    pub fn open_add_node_modal(&mut self) {
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::AddNode,
            title: "新增节点（支持本机 Local 与远端 HTTPS Agent + CA 钉扎）".to_owned(),
            selectors: node_selectors(NodeMode::Local),
            focused: 0,
            fields: node_form_fields(None),
        }));
        self.dirty = true;
    }

    pub fn open_edit_node_modal(&mut self) {
        let Some(node) = self.current_node() else {
            return;
        };
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::EditNode {
                node_id: node.id,
                enabled: node.enabled,
                dubhe_pid_file: node.dubhe_pid_file.clone(),
            },
            title: format!("编辑节点 [{}]", node.name),
            selectors: node_selectors(node.mode),
            focused: 1,
            fields: node_form_fields(Some(&node)),
        }));
        self.dirty = true;
    }

    pub fn open_generate_cert_modal(&mut self) {
        let default_domain = self
            .current_node()
            .map(|n| n.public_host)
            .unwrap_or_else(|| "example.com".to_owned());
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::GenerateCert,
            title: "一键生成自签名 ECDSA TLS 证书（cert.pem + 0600 key.pem）".to_owned(),
            selectors: vec![],
            focused: 0,
            fields: vec![
                FormField::new(
                    "域名 / IP",
                    default_domain,
                    "逗号分隔，例如 hk.example.com,127.0.0.1",
                ),
                FormField::new("有效天数", "3650", "1-3650 天"),
                FormField::new("输出目录", "/etc/dubhe/certs", "证书与私钥保存目录"),
            ],
        }));
        self.dirty = true;
    }

    pub fn open_add_user_modal(&mut self) {
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::AddUser,
            title: "新增用户（UUID / 密码 / WG 密钥 / 订阅 Token 自动生成）".to_owned(),
            selectors: vec![],
            focused: 0,
            fields: user_form_fields(None),
        }));
        self.dirty = true;
    }

    pub fn open_edit_user_modal(&mut self) {
        let Some(user) = self.current_user() else {
            return;
        };
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::EditUser { user_id: user.id },
            title: format!("编辑用户 [{}]", user.username),
            selectors: vec![],
            focused: 0,
            fields: user_form_fields(Some(&user)),
        }));
        self.dirty = true;
    }

    pub fn open_edit_settings_modal(&mut self) {
        let settings = self
            .overview
            .as_ref()
            .map(|o| o.settings.clone())
            .unwrap_or_default();
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::EditSettings,
            title: "编辑全局订阅与同步设置".to_owned(),
            selectors: vec![
                FormSelector {
                    label: "离线节点策略",
                    choices: vec![
                        "保留离线节点（防瞬时抖动）".to_owned(),
                        "自动剔除离线节点".to_owned(),
                    ],
                    selected: usize::from(settings.sub_exclude_offline),
                },
                FormSelector {
                    label: "订阅路由模式",
                    choices: vec![
                        "rule (私网直连+规则分流)".to_owned(),
                        "global (全局代理)".to_owned(),
                    ],
                    selected: usize::from(settings.sub_route_mode.eq_ignore_ascii_case("global")),
                },
            ],
            focused: 2,
            fields: vec![
                FormField::new(
                    "订阅基础 URL",
                    settings.sub_base_url,
                    "例如 https://sub.example.com",
                ),
                FormField::new("订阅配置标题", settings.profile_title, "客户端显示的组名"),
                FormField::new(
                    "巡检间隔(秒)",
                    settings.sync_interval_secs.to_string(),
                    "多节点对账与到期检查周期 (2-3600)",
                ),
            ],
        }));
        self.dirty = true;
    }

    pub fn open_agent_command_modal(&mut self) {
        let Some(node) = self.current_node() else {
            return;
        };
        let token_hint = node
            .agent_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("<AGENT_TOKEN>");
        let api_token_hint = if node.dubhe_api_token.trim().is_empty() {
            "<DUBHE_API_TOKEN>"
        } else {
            node.dubhe_api_token.as_str()
        };
        let tls_hint = if node
            .agent_url
            .as_deref()
            .is_some_and(|u| u.starts_with("https://"))
        {
            " \\\n  --tls-cert /etc/dubhe/certs/cert.pem \\\n  --tls-key /etc/dubhe/certs/key.pem"
        } else {
            ""
        };
        let build = |at: &str, dt: &str| {
            format!(
                "dubhe-tui agent \\\n  --listen 0.0.0.0:9290 \\\n  --token {at} \\\n  --dubhe-bin {} \\\n  --dubhe-config {} \\\n  --dubhe-api {} \\\n  --dubhe-api-token {dt}{tls_hint} \\\n  --manage",
                node.dubhe_bin, node.dubhe_config_path, node.dubhe_api_addr
            )
        };
        self.modal = Some(Modal::TextViewer(Box::new(TextViewerModal {
            title: format!("远端节点 Agent 一键启动命令 [{}]", node.name),
            subtitle: "c复制 | p显隐密钥 | o导出脚本 | Esc关".to_owned(),
            content: build(token_hint, api_token_hint),
            redacted_content: Some(build("[REDACTED]", "[REDACTED]")),
            show_secrets: false,
            export_filename: format!("agent-{}.sh", node.name),
            scroll: 0,
        })));
        self.dirty = true;
    }
}

fn parse_node_request(
    form: &FormModal,
    enabled: bool,
    dubhe_pid_file: Option<String>,
) -> Result<CreateNodeRequest> {
    let val = |idx: usize| form_val(form, idx);
    let mode = if form_sel_idx(form, 0) == 1 {
        NodeMode::Agent
    } else {
        NodeMode::Local
    };
    let traffic_multiplier: f64 = if val(3).is_empty() {
        1.0
    } else {
        val(3)
            .parse()
            .map_err(|_| anyhow::anyhow!("流量倍率必须为数字，如 1.0 或 0.5"))?
    };
    Ok(CreateNodeRequest {
        name: val(0).to_owned(),
        public_host: val(1).to_owned(),
        group_name: val(2).to_owned(),
        mode,
        enabled,
        traffic_multiplier,
        quota_bytes: None,
        reset_day: None,
        dubhe_api_addr: val(4).to_owned(),
        dubhe_api_token: val(5).to_owned(),
        dubhe_config_path: val(6).to_owned(),
        dubhe_bin: val(7).to_owned(),
        dubhe_pid_file,
        agent_url: opt_non_empty(val(8)),
        agent_token: opt_non_empty(val(9)),
        agent_ca_cert: opt_non_empty(val(10)),
        extra_config: None,
    })
}

pub(super) async fn submit_node(client: &PanelClient, form: &FormModal) -> Result<String> {
    match &form.kind {
        FormKind::AddNode => {
            let req = parse_node_request(form, true, None)?;
            let node = client.create_node(&req).await?;
            Ok(format!(
                "新增节点 {} 成功 (倍率 {:.2}x)",
                node.name, node.traffic_multiplier
            ))
        }
        FormKind::EditNode {
            node_id,
            enabled,
            dubhe_pid_file,
        } => {
            let req = parse_node_request(form, *enabled, dubhe_pid_file.clone())?;
            let node = client.update_node(*node_id, &req).await?;
            Ok(format!("节点 {} 已更新", node.name))
        }
        _ => unreachable!(),
    }
}

fn parse_reset_day(raw: &str) -> Result<Option<u8>> {
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        raw.parse()
            .map_err(|_| anyhow::anyhow!("月度重置日必须为 1-28"))?,
    ))
}

fn parse_groups(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "*")
        .collect()
}

pub(super) async fn submit_user(client: &PanelClient, form: &FormModal) -> Result<String> {
    let val = |idx: usize| form_val(form, idx);
    match &form.kind {
        FormKind::AddUser => {
            let quota_bytes = parse_quota_bytes(val(2))?;
            let days: i64 = if val(3).is_empty() {
                0
            } else {
                val(3)
                    .parse()
                    .map_err(|_| anyhow::anyhow!("有效天数必须为整数"))?
            };
            let expires_at_ms =
                (days > 0).then(|| Timestamp::now().as_millisecond() + days * 86_400_000);
            let reset_day = parse_reset_day(val(4))?;
            let allowed_groups = parse_groups(val(5));
            let user = client
                .create_user(&CreateUserRequest {
                    username: val(0).to_owned(),
                    note: val(1).to_owned(),
                    enabled: true,
                    allowed_groups,
                    quota_bytes,
                    expires_at_ms,
                    reset_day,
                })
                .await?;
            Ok(format!(
                "新增用户 {} 成功（已自动生成订阅链接）",
                user.username
            ))
        }
        FormKind::EditUser { user_id } => {
            let quota = parse_quota_bytes(val(1))?;
            let exp = if val(2).is_empty() {
                None
            } else {
                Some(parse_date_end_ms(val(2))?)
            };
            let reset_day = parse_reset_day(val(3))?;
            let groups = parse_groups(val(4));
            let user = client
                .update_user(
                    *user_id,
                    &UpdateUserRequest {
                        note: Some(val(0).to_owned()),
                        enabled: None,
                        allowed_groups: Some(groups),
                        quota_bytes: Some(quota),
                        expires_at_ms: Some(exp),
                        reset_day: Some(reset_day),
                    },
                )
                .await?;
            Ok(format!("已更新用户 {}", user.username))
        }
        _ => unreachable!(),
    }
}

pub(super) async fn submit_settings(client: &PanelClient, form: &FormModal) -> Result<String> {
    let val = |idx: usize| form_val(form, idx);
    let interval: u64 = val(2)
        .parse()
        .map_err(|_| anyhow::anyhow!("巡检间隔必须为正整数"))?;
    let sub_route_mode = if form_sel_idx(form, 1) == 1 {
        "global"
    } else {
        "rule"
    };
    client
        .save_settings(&AppSettings {
            sub_base_url: val(0).to_owned(),
            profile_title: val(1).to_owned(),
            sync_interval_secs: interval,
            sub_exclude_offline: form_sel_idx(form, 0) == 1,
            sub_route_mode: sub_route_mode.to_owned(),
        })
        .await?;
    Ok("全局订阅与同步设置已保存".to_owned())
}

pub(super) async fn submit_generate_cert(client: &PanelClient, form: &FormModal) -> Result<String> {
    let val = |idx: usize| form_val(form, idx);
    let domains: Vec<String> = val(0)
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let days: u32 = val(1)
        .parse()
        .map_err(|_| anyhow::anyhow!("有效天数必须为正整数"))?;
    let out_dir = val(2);
    let res = client
        .generate_self_signed_cert(&domains, days, out_dir)
        .await?;
    let cert_path = res["cert_path"].as_str().unwrap_or(out_dir);
    let ca_path = res["ca_cert_path"].as_str().unwrap_or("");
    if ca_path.is_empty() {
        Ok(format!("自签证书已生成: {cert_path}"))
    } else {
        Ok(format!("自签证书已生成: {cert_path} (CA: {ca_path})"))
    }
}

pub(super) async fn submit_backup_db(client: &PanelClient, form: &FormModal) -> Result<String> {
    let dest = form_val(form, 0);
    if dest.is_empty() {
        anyhow::bail!("备份输出路径不得为空");
    }
    let res = client.backup_db(dest).await?;
    let saved = res["saved"].as_str().unwrap_or(dest);
    Ok(format!("SQLite 在线一致备份已保存: {saved}"))
}
