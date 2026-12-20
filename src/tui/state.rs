//! TUI 核心状态机：多选批量、列排序、命令面板模糊匹配、可编辑表单（双选择器 + UTF-8 光标）与弹窗模型。

use std::collections::{HashSet, VecDeque};
use std::time::Instant;

use jiff::{Timestamp, tz::TimeZone};

use crate::models::{
    ClusterConnection, Inbound, InboundParams, InboundProtocol, Node, NodeDeployment, NodeMode,
    OverviewResponse, User, UserStatus, UserSubscriptionPreview, days_until_expiry,
};

use super::theme::{Theme, ThemeId};

pub const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Nodes,
    Inbounds,
    Users,
    Subscriptions,
    Connections,
}

impl Tab {
    pub const ALL: &'static [Self] = &[
        Self::Dashboard,
        Self::Nodes,
        Self::Inbounds,
        Self::Users,
        Self::Subscriptions,
        Self::Connections,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "1 总览",
            Self::Nodes => "2 节点",
            Self::Inbounds => "3 入站",
            Self::Users => "4 用户",
            Self::Subscriptions => "5 订阅",
            Self::Connections => "6 连接",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::Dashboard => 0,
            Self::Nodes => 1,
            Self::Inbounds => 2,
            Self::Users => 3,
            Self::Subscriptions => 4,
            Self::Connections => 5,
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserFilter {
    All,
    Active,
    ExpiringSoon,
    Expired,
    OverQuota,
    Disabled,
}

impl UserFilter {
    pub const ALL: &'static [Self] = &[
        Self::All,
        Self::Active,
        Self::ExpiringSoon,
        Self::Expired,
        Self::OverQuota,
        Self::Disabled,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Active => "仅正常",
            Self::ExpiringSoon => "7天内到期",
            Self::Expired => "已到期",
            Self::OverQuota => "已超额",
            Self::Disabled => "已禁用",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn matches(self, user: &User, now_ms: i64) -> bool {
        let st = user.effective_status(now_ms);
        match self {
            Self::All => true,
            Self::Active => st == UserStatus::Active,
            Self::ExpiringSoon => {
                st == UserStatus::Active
                    && user
                        .expires_at_ms
                        .filter(|v| *v > 0)
                        .is_some_and(|exp| days_until_expiry(exp, now_ms) <= 7)
            }
            Self::Expired => st == UserStatus::Expired,
            Self::OverQuota => st == UserStatus::OverQuota,
            Self::Disabled => st == UserStatus::Disabled,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UserSort {
    #[default]
    IdAsc,
    UsedDesc,
    ExpiryAsc,
    NameAsc,
    SubPullsDesc,
}

impl UserSort {
    pub const ALL: &'static [Self] = &[
        Self::IdAsc,
        Self::UsedDesc,
        Self::ExpiryAsc,
        Self::NameAsc,
        Self::SubPullsDesc,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::IdAsc => "ID▲",
            Self::UsedDesc => "流量▼",
            Self::ExpiryAsc => "到期▲",
            Self::NameAsc => "名称▲",
            Self::SubPullsDesc => "拉取▼",
        }
    }

    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let i = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(i + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NodeSort {
    #[default]
    IdAsc,
    OnlineFirst,
    ConnsDesc,
    TrafficDesc,
    NameAsc,
}

impl NodeSort {
    pub const ALL: &'static [Self] = &[
        Self::IdAsc,
        Self::OnlineFirst,
        Self::ConnsDesc,
        Self::TrafficDesc,
        Self::NameAsc,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::IdAsc => "ID▲",
            Self::OnlineFirst => "在线▼",
            Self::ConnsDesc => "连接▼",
            Self::TrafficDesc => "流量▼",
            Self::NameAsc => "名称▲",
        }
    }

    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let i = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(i + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnSort {
    #[default]
    TrafficDesc,
    DurationDesc,
    NodeAsc,
    UserAsc,
}

impl ConnSort {
    pub const ALL: &'static [Self] = &[
        Self::TrafficDesc,
        Self::DurationDesc,
        Self::NodeAsc,
        Self::UserAsc,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::TrafficDesc => "流量▼",
            Self::DurationDesc => "时长▼",
            Self::NodeAsc => "节点▲",
            Self::UserAsc => "用户▲",
        }
    }

    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let i = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(i + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubUrlKind {
    Auto,
    Clash,
    SingBox,
    Xray,
    Anywhere,
    Base64Uri,
    Wireguard,
}

impl SubUrlKind {
    pub const ALL: &'static [Self] = &[
        Self::Auto,
        Self::Clash,
        Self::SingBox,
        Self::Xray,
        Self::Anywhere,
        Self::Base64Uri,
        Self::Wireguard,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "自动识别 (Auto)",
            Self::Clash => "Clash / Mihomo",
            Self::SingBox => "sing-box 1.12+",
            Self::Xray => "Xray",
            Self::Anywhere => "Anywhere AJSON",
            Self::Base64Uri => "通用 Base64",
            Self::Wireguard => "WireGuard",
        }
    }

    pub fn file_ext(self) -> &'static str {
        match self {
            Self::Clash => "yaml",
            Self::SingBox | Self::Xray | Self::Anywhere => "json",
            Self::Wireguard => "conf",
            Self::Auto | Self::Base64Uri => "txt",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn pick_url(self, preview: &UserSubscriptionPreview) -> &str {
        match self {
            Self::Auto => &preview.url_auto,
            Self::Clash => &preview.url_clash,
            Self::SingBox => &preview.url_singbox,
            Self::Xray => &preview.url_xray,
            Self::Anywhere => &preview.url_anywhere,
            Self::Base64Uri => &preview.url_uri,
            Self::Wireguard => &preview.url_wg,
        }
    }

    pub fn pick_body(self, preview: &UserSubscriptionPreview) -> String {
        match self {
            Self::Clash => preview.clash_yaml.clone(),
            Self::SingBox => preview.singbox_json.clone(),
            Self::Xray => preview.xray_json.clone(),
            Self::Anywhere => preview.anywhere_json.clone(),
            Self::Wireguard => preview.wg_conf.clone(),
            Self::Auto | Self::Base64Uri => preview.uris.join("\n"),
        }
    }
}

pub const TRANSPORT_CHOICES: &[&str] = &[
    "default/raw",
    "ws",
    "grpc",
    "xhttp",
    "httpupgrade",
    "kcp",
    "http",
    "quic",
];

/// 表单枚举选择器行（独立占一个焦点槽，避免与文本光标 `←/→` 冲突）。
#[derive(Clone, Debug)]
pub struct FormSelector {
    pub label: &'static str,
    pub choices: Vec<String>,
    pub selected: usize,
}

impl FormSelector {
    pub fn next(&mut self) {
        if !self.choices.is_empty() {
            self.selected = (self.selected + 1) % self.choices.len();
        }
    }

    pub fn prev(&mut self) {
        if !self.choices.is_empty() {
            self.selected = (self.selected + self.choices.len() - 1) % self.choices.len();
        }
    }

    pub fn current(&self) -> &str {
        self.choices
            .get(self.selected)
            .map(String::as_str)
            .unwrap_or("-")
    }
}

/// 支持完整光标移动、词删除与清空的表单输入字段。
#[derive(Clone, Debug)]
pub struct FormField {
    pub label: &'static str,
    pub value: String,
    pub hint: String,
    pub cursor: usize,
    pub touched: bool,
}

impl FormField {
    pub fn new(label: &'static str, value: impl Into<String>, hint: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = value.chars().count();
        Self {
            label,
            value,
            hint: hint.into(),
            cursor,
            touched: false,
        }
    }

    pub fn set_default(&mut self, value: impl Into<String>, hint: impl Into<String>) {
        self.hint = hint.into();
        if !self.touched {
            self.value = value.into();
            self.cursor = self.value.chars().count();
        }
    }

    fn byte_index_at(&self, char_idx: usize) -> usize {
        self.value
            .char_indices()
            .nth(char_idx)
            .map(|(i, _)| i)
            .unwrap_or(self.value.len())
    }

    pub fn insert_char(&mut self, ch: char) {
        let idx = self.byte_index_at(self.cursor);
        self.value.insert(idx, ch);
        self.cursor += 1;
        self.touched = true;
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let end = self.byte_index_at(self.cursor);
        let start = self.byte_index_at(self.cursor - 1);
        self.value.replace_range(start..end, "");
        self.cursor -= 1;
        self.touched = true;
    }

    pub fn delete(&mut self) {
        let len = self.value.chars().count();
        if self.cursor >= len {
            return;
        }
        let start = self.byte_index_at(self.cursor);
        let end = self.byte_index_at(self.cursor + 1);
        self.value.replace_range(start..end, "");
        self.touched = true;
    }

    pub fn move_left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let len = self.value.chars().count();
        if self.cursor < len {
            self.cursor += 1;
        }
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.value.chars().count();
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
        self.touched = true;
    }

    pub fn delete_word(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let chars: Vec<char> = self.value.chars().collect();
        let mut pos = self.cursor;
        while pos > 0 && chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        while pos > 0 && !chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        let start = self.byte_index_at(pos);
        let end = self.byte_index_at(self.cursor);
        self.value.replace_range(start..end, "");
        self.cursor = pos;
        self.touched = true;
    }
}

#[derive(Clone, Debug)]
pub enum FormKind {
    AddNode,
    EditNode {
        node_id: i64,
        enabled: bool,
        dubhe_pid_file: Option<String>,
    },
    AddInbound {
        node_ids: Vec<i64>,
    },
    EditInbound {
        inbound_id: i64,
        node_ids: Vec<i64>,
        listen_ip: String,
        enabled: bool,
        original_params: Box<InboundParams>,
    },
    AddUser,
    EditUser {
        user_id: i64,
    },
    EditSettings,
    GenerateCert,
    BackupDb,
}

#[derive(Clone, Debug)]
pub struct FormModal {
    pub kind: FormKind,
    pub title: String,
    pub selectors: Vec<FormSelector>,
    pub fields: Vec<FormField>,
    pub focused: usize,
}

impl FormModal {
    pub fn total_rows(&self) -> usize {
        self.selectors.len() + self.fields.len()
    }

    pub fn focus_next(&mut self) {
        let n = self.total_rows();
        if n > 0 {
            self.focused = (self.focused + 1) % n;
        }
    }

    pub fn focus_prev(&mut self) {
        let n = self.total_rows();
        if n > 0 {
            self.focused = (self.focused + n - 1) % n;
        }
    }

    pub fn focused_selector_mut(&mut self) -> Option<(usize, &mut FormSelector)> {
        if self.focused < self.selectors.len() {
            Some((self.focused, &mut self.selectors[self.focused]))
        } else {
            None
        }
    }

    pub fn focused_field_mut(&mut self) -> Option<&mut FormField> {
        self.focused
            .checked_sub(self.selectors.len())
            .and_then(|idx| self.fields.get_mut(idx))
    }

    pub fn sync_inbound_protocol_defaults(&mut self) {
        if !matches!(self.kind, FormKind::AddInbound { .. }) {
            return;
        }
        let Some(proto_sel) = self.selectors.get(1) else {
            return;
        };
        let proto = InboundProtocol::ALL
            .get(proto_sel.selected)
            .copied()
            .unwrap_or(InboundProtocol::VlessReality);
        let (tag, port, sni, extra_hint) = protocol_defaults(proto);
        if let Some(f) = self.fields.get_mut(0) {
            f.set_default(tag, "节点内唯一标识");
        }
        if let Some(f) = self.fields.get_mut(1) {
            f.set_default(port, "1-65535");
        }
        if let Some(f) = self.fields.get_mut(3) {
            f.set_default(sni, "REALITY 伪装目标或 TLS SNI");
        }
        if let Some(f) = self.fields.get_mut(6) {
            f.hint = extra_hint.to_owned();
        }
    }
}

pub fn protocol_defaults(
    proto: InboundProtocol,
) -> (&'static str, &'static str, &'static str, &'static str) {
    match proto {
        InboundProtocol::VlessReality => (
            "reality-443",
            "443",
            "auto",
            "REALITY 密钥与 ShortID 留空自动生成；目标填 auto 自动实测最近站点",
        ),
        InboundProtocol::VlessTls => (
            "vless-tls",
            "443",
            "example.com",
            "可选 WS 路径（如 /vless），留空走 Vision TCP",
        ),
        InboundProtocol::TrojanTls => ("trojan-443", "443", "example.com", "无需额外参数"),
        InboundProtocol::Hysteria2 => (
            "hy2-8443",
            "8443",
            "example.com",
            "可选 Salamander 混淆密码（留空不混淆）",
        ),
        InboundProtocol::Tuic => ("tuic-8443", "8443", "example.com", "拥塞控制（默认 bbr）"),
        InboundProtocol::Shadowsocks => (
            "ss2022-8388",
            "8388",
            "",
            "加密方式（默认 2022-blake3-aes-128-gcm）",
        ),
        InboundProtocol::Wireguard => (
            "wg-51820",
            "51820",
            "",
            "服务端内网子网 CIDR（默认 10.88.0.1/24）",
        ),
        InboundProtocol::AnyTls => ("anytls-9443", "9443", "example.com", "无需额外参数"),
        InboundProtocol::VmessWs => (
            "vmess-ws",
            "10086",
            "example.com",
            "传输路径（默认 /ws，可切 grpc/xhttp 等）",
        ),
        InboundProtocol::Socks5 => ("socks5-1080", "1080", "", "无需额外参数"),
        InboundProtocol::Http => ("http-8081", "8081", "", "无需额外参数"),
        InboundProtocol::Mixed => (
            "mixed-1080",
            "1080",
            "",
            "SOCKS5+HTTP 混合入站（可选填证书开启 TLS）",
        ),
        InboundProtocol::Nw3 => (
            "nw3-8443",
            "8443",
            "",
            "默认 full:chacha（兼容 Anywhere），配 TLS 证书启用 CA 校验，密钥自动生成",
        ),
        InboundProtocol::Snell => (
            "snell-6160",
            "6160",
            "",
            "版本:模式（如 6:default / 5:tls / 4:http），PSK 自动生成",
        ),
        InboundProtocol::Naive => (
            "naive-8443",
            "8443",
            "example.com",
            "填 h3 启用 HTTP/3 QUIC，留空走 HTTP/2",
        ),
        InboundProtocol::ShadowTls => (
            "shadowtls-443",
            "443",
            "auto",
            "必填：同节点后端 detour 入站 Tag（如 ss2022-8388）；目标填 auto 自动优选",
        ),
        InboundProtocol::DokodemoDoor => (
            "doko-12345",
            "12345",
            "",
            "转发目标 host:port（如 127.0.0.1:80）",
        ),
        InboundProtocol::TrustTunnel => ("tt-in", "443", "example.com", "h3=true/false idle=120"),
        InboundProtocol::Sudoku => (
            "sudoku-in",
            "8443",
            "",
            "mode=legacy aead=chacha20-poly1305 table=prefer_entropy [custom= pad= pure= path= tls= mux= disable=]",
        ),
    }
}

#[derive(Clone, Debug)]
pub struct RenewModal {
    pub user_id: i64,
    pub username: String,
    pub selected: usize,
    pub reset_traffic: bool,
}

impl RenewModal {
    pub const OPTIONS: &'static [(&'static str, i64)] = &[
        ("+7 天", 7),
        ("+30 天 (月付)", 30),
        ("+90 天 (季付)", 90),
        ("+180 天 (半年)", 180),
        ("+365 天 (年付)", 365),
        ("永不过期", 0),
    ];
}

#[derive(Clone, Debug)]
pub struct BatchUsersModal {
    pub user_ids: Vec<i64>,
    pub selected: usize,
}

impl BatchUsersModal {
    pub const OPTIONS: &'static [&'static str] = &[
        "批量启用选中用户 (Enable)",
        "批量禁用选中用户 (Disable)",
        "批量续期 +30 天",
        "批量续期 +30 天并清零已用流量",
        "批量清零已用流量 (Reset Traffic)",
        "批量强制踢出所有活跃连接 (Kick)",
        "批量永久删除选中用户 (Delete!)",
    ];
}

#[derive(Clone, Debug)]
pub struct DeploymentsModal {
    pub node_id: i64,
    pub node_name: String,
    pub items: Vec<NodeDeployment>,
    pub selected: usize,
}

#[derive(Clone, Debug)]
pub enum PaletteAction {
    SwitchTab(Tab),
    CycleTheme,
    SyncAllNodes,
    EditSettings,
    GenerateCert,
    BackupDb,
    Refresh,
    Help,
    Quit,
    JumpNode(i64),
    JumpUser(i64),
}

#[derive(Clone, Debug)]
pub struct PaletteItem {
    pub category: &'static str,
    pub label: String,
    pub detail: String,
    pub action: PaletteAction,
}

#[derive(Clone, Debug, Default)]
pub struct CommandPaletteModal {
    pub query: String,
    pub selected: usize,
}

#[derive(Clone, Debug)]
pub struct ConfirmModal {
    pub title: String,
    pub message: String,
    pub action: ConfirmAction,
}

#[derive(Clone, Debug)]
pub enum ConfirmAction {
    DeleteNode(i64),
    DeleteInbound(i64),
    DeleteUser(i64),
    ResetTraffic(i64),
    ResetToken(i64),
    CloseNodeConnections(i64),
    RollbackNode {
        node_id: i64,
        node_name: String,
        deployment_id: String,
    },
    BatchDeleteUsers(Vec<i64>),
}

#[derive(Clone, Debug)]
pub struct SubPreviewModal {
    pub user_id: i64,
    pub preview: UserSubscriptionPreview,
    pub url_kind: SubUrlKind,
    pub show_body: bool,
    pub scroll: u16,
}

#[derive(Clone, Debug)]
pub struct TextViewerModal {
    pub title: String,
    pub subtitle: String,
    pub content: String,
    pub redacted_content: Option<String>,
    pub show_secrets: bool,
    pub export_filename: String,
    pub scroll: u16,
}

impl TextViewerModal {
    pub fn visible_text(&self) -> &str {
        if self.show_secrets {
            &self.content
        } else {
            self.redacted_content.as_deref().unwrap_or(&self.content)
        }
    }
}

#[derive(Clone, Debug)]
pub enum Modal {
    Form(FormModal),
    Renew(RenewModal),
    BatchUsers(BatchUsersModal),
    Deployments(DeploymentsModal),
    CommandPalette(CommandPaletteModal),
    Confirm(ConfirmModal),
    SubPreview(Box<SubPreviewModal>),
    TextViewer(Box<TextViewerModal>),
    Help,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub is_error: bool,
    pub text: String,
    pub created_at: Instant,
}

pub struct AppState {
    pub tab: Tab,
    pub theme_id: ThemeId,
    pub overview: Option<OverviewResponse>,
    pub last_fetch_error: Option<String>,
    pub connections: Vec<ClusterConnection>,

    pub selected_node: usize,
    pub selected_inbound: usize,
    pub selected_user: usize,
    pub selected_sub_user: usize,
    pub selected_conn: usize,

    pub selected_node_ids: HashSet<i64>,
    pub selected_user_ids: HashSet<i64>,

    pub node_sort: NodeSort,
    pub user_sort: UserSort,
    pub conn_sort: ConnSort,
    pub show_inspector: bool,

    pub search_mode: bool,
    pub search_query: String,
    pub user_filter: UserFilter,

    pub sub_url_kind: SubUrlKind,
    pub sub_preview_cache: Option<UserSubscriptionPreview>,

    pub modal: Option<Modal>,
    pub toast: Option<Toast>,
    pub should_quit: bool,

    // 异步任务追踪与按需重绘状态
    pub in_flight_jobs: usize,
    pub spinner_frame: usize,
    pub dirty: bool,

    // 集群实时速率计算（bytes/sec）与趋势图历史
    pub last_sample_at: Option<Instant>,
    pub last_total_up: i64,
    pub last_total_down: i64,
    pub current_up_bps: u64,
    pub current_down_bps: u64,
    pub rate_history: VecDeque<u64>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            tab: Tab::Dashboard,
            theme_id: ThemeId::CatppuccinMocha,
            overview: None,
            last_fetch_error: None,
            connections: Vec::new(),
            selected_node: 0,
            selected_inbound: 0,
            selected_user: 0,
            selected_sub_user: 0,
            selected_conn: 0,
            selected_node_ids: HashSet::new(),
            selected_user_ids: HashSet::new(),
            node_sort: NodeSort::IdAsc,
            user_sort: UserSort::IdAsc,
            conn_sort: ConnSort::TrafficDesc,
            show_inspector: true,
            search_mode: false,
            search_query: String::new(),
            user_filter: UserFilter::All,
            sub_url_kind: SubUrlKind::Auto,
            sub_preview_cache: None,
            modal: None,
            toast: None,
            should_quit: false,
            in_flight_jobs: 0,
            spinner_frame: 0,
            dirty: true,
            last_sample_at: None,
            last_total_up: 0,
            last_total_down: 0,
            current_up_bps: 0,
            current_down_bps: 0,
            rate_history: VecDeque::from(vec![0; 48]),
        }
    }
}

impl AppState {
    pub fn theme(&self) -> Theme {
        self.theme_id.palette()
    }

    pub fn spinner_glyph(&self) -> &'static str {
        SPINNER_FRAMES[self.spinner_frame % SPINNER_FRAMES.len()]
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn set_toast(&mut self, is_error: bool, text: impl Into<String>) {
        self.toast = Some(Toast {
            is_error,
            text: text.into(),
            created_at: Instant::now(),
        });
        self.dirty = true;
    }

    pub fn update_overview(&mut self, next: OverviewResponse) {
        self.last_fetch_error = None;
        let total_up: i64 = next.nodes.iter().map(|n| n.total_uplink).sum();
        let total_down: i64 = next.nodes.iter().map(|n| n.total_downlink).sum();
        let now = Instant::now();

        if let Some(prev_at) = self.last_sample_at {
            let secs = now.duration_since(prev_at).as_secs_f64();
            if secs >= 0.3 {
                let dup = total_up.saturating_sub(self.last_total_up).max(0) as f64;
                let ddown = total_down.saturating_sub(self.last_total_down).max(0) as f64;
                self.current_up_bps = (dup / secs) as u64;
                self.current_down_bps = (ddown / secs) as u64;
                let total_kib = (self.current_up_bps + self.current_down_bps) / 1024;
                if self.rate_history.len() >= 60 {
                    self.rate_history.pop_front();
                }
                self.rate_history.push_back(total_kib);
                self.last_sample_at = Some(now);
                self.last_total_up = total_up;
                self.last_total_down = total_down;
            }
        } else {
            self.last_sample_at = Some(now);
            self.last_total_up = total_up;
            self.last_total_down = total_down;
        }

        // 清理已删除实体的残留多选 ID。
        let valid_nodes: HashSet<i64> = next.nodes.iter().map(|n| n.id).collect();
        let valid_users: HashSet<i64> = next.users.iter().map(|u| u.id).collect();
        self.selected_node_ids.retain(|id| valid_nodes.contains(id));
        self.selected_user_ids.retain(|id| valid_users.contains(id));

        self.overview = Some(next);
        self.clamp_selections();
        self.dirty = true;
    }

    pub fn clamp_selections(&mut self) {
        let n_nodes = self.filtered_nodes().len();
        let n_inbounds = self.filtered_inbounds().len();
        let n_users = self.filtered_users().len();
        let n_sub_users = self.overview.as_ref().map(|o| o.users.len()).unwrap_or(0);
        let n_conns = self.filtered_connections().len();

        clamp_idx(&mut self.selected_node, n_nodes);
        clamp_idx(&mut self.selected_inbound, n_inbounds);
        clamp_idx(&mut self.selected_user, n_users);
        clamp_idx(&mut self.selected_sub_user, n_sub_users);
        clamp_idx(&mut self.selected_conn, n_conns);
    }

    fn query_lower(&self) -> String {
        self.search_query.trim().to_ascii_lowercase()
    }

    pub fn filtered_nodes(&self) -> Vec<&Node> {
        let Some(ov) = &self.overview else {
            return Vec::new();
        };
        let q = self.query_lower();
        let mut list: Vec<&Node> = ov
            .nodes
            .iter()
            .filter(|n| {
                q.is_empty()
                    || n.name.to_ascii_lowercase().contains(&q)
                    || n.public_host.to_ascii_lowercase().contains(&q)
                    || n.group_name.to_ascii_lowercase().contains(&q)
                    || n.mode.as_str().contains(&q)
            })
            .collect();
        match self.node_sort {
            NodeSort::IdAsc => list.sort_by_key(|n| n.id),
            NodeSort::OnlineFirst => list.sort_by(|a, b| {
                b.online
                    .cmp(&a.online)
                    .then_with(|| b.active_connections.cmp(&a.active_connections))
                    .then_with(|| a.id.cmp(&b.id))
            }),
            NodeSort::ConnsDesc => list.sort_by(|a, b| {
                b.active_connections
                    .cmp(&a.active_connections)
                    .then_with(|| a.id.cmp(&b.id))
            }),
            NodeSort::TrafficDesc => list.sort_by(|a, b| {
                (b.total_uplink + b.total_downlink)
                    .cmp(&(a.total_uplink + a.total_downlink))
                    .then_with(|| a.id.cmp(&b.id))
            }),
            NodeSort::NameAsc => list.sort_by(|a, b| a.name.cmp(&b.name)),
        }
        list
    }

    pub fn filtered_inbounds(&self) -> Vec<&Inbound> {
        let Some(ov) = &self.overview else {
            return Vec::new();
        };
        let q = self.query_lower();
        ov.inbounds
            .iter()
            .filter(|i| {
                if q.is_empty() {
                    return true;
                }
                let node_name = ov
                    .nodes
                    .iter()
                    .find(|n| n.id == i.node_id)
                    .map(|n| n.name.as_str())
                    .unwrap_or("");
                i.tag.to_ascii_lowercase().contains(&q)
                    || i.protocol.label().to_ascii_lowercase().contains(&q)
                    || node_name.to_ascii_lowercase().contains(&q)
                    || i.listen_port.to_string().contains(&q)
            })
            .collect()
    }

    pub fn filtered_users(&self) -> Vec<&User> {
        let Some(ov) = &self.overview else {
            return Vec::new();
        };
        let q = self.query_lower();
        let mut list: Vec<&User> = ov
            .users
            .iter()
            .filter(|u| {
                if !self.user_filter.matches(u, ov.now_ms) {
                    return false;
                }
                q.is_empty()
                    || u.username.to_ascii_lowercase().contains(&q)
                    || u.note.to_ascii_lowercase().contains(&q)
                    || u.allowed_groups
                        .iter()
                        .any(|g| g.to_ascii_lowercase().contains(&q))
            })
            .collect();
        match self.user_sort {
            UserSort::IdAsc => list.sort_by_key(|u| u.id),
            UserSort::UsedDesc => list.sort_by(|a, b| {
                b.used_total()
                    .cmp(&a.used_total())
                    .then_with(|| a.id.cmp(&b.id))
            }),
            UserSort::ExpiryAsc => list.sort_by(|a, b| {
                let ea = a.expires_at_ms.filter(|v| *v > 0).unwrap_or(i64::MAX);
                let eb = b.expires_at_ms.filter(|v| *v > 0).unwrap_or(i64::MAX);
                ea.cmp(&eb).then_with(|| a.id.cmp(&b.id))
            }),
            UserSort::NameAsc => list.sort_by(|a, b| a.username.cmp(&b.username)),
            UserSort::SubPullsDesc => list.sort_by(|a, b| {
                b.sub_pull_count
                    .cmp(&a.sub_pull_count)
                    .then_with(|| a.id.cmp(&b.id))
            }),
        }
        list
    }

    pub fn filtered_connections(&self) -> Vec<&ClusterConnection> {
        let q = self.query_lower();
        let mut list: Vec<&ClusterConnection> = self
            .connections
            .iter()
            .filter(|c| {
                q.is_empty()
                    || c.node_name.to_ascii_lowercase().contains(&q)
                    || c.conn.inbound.to_ascii_lowercase().contains(&q)
                    || c.conn.host.to_ascii_lowercase().contains(&q)
                    || c.conn
                        .user
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .collect();
        match self.conn_sort {
            ConnSort::TrafficDesc => list.sort_by(|a, b| {
                (b.conn.upload + b.conn.download).cmp(&(a.conn.upload + a.conn.download))
            }),
            ConnSort::DurationDesc => list.sort_by_key(|c| c.conn.started_ms),
            ConnSort::NodeAsc => list.sort_by(|a, b| a.node_name.cmp(&b.node_name)),
            ConnSort::UserAsc => list.sort_by(|a, b| a.conn.user.cmp(&b.conn.user)),
        }
        list
    }

    pub fn current_node(&self) -> Option<Node> {
        self.filtered_nodes()
            .get(self.selected_node)
            .copied()
            .cloned()
    }

    pub fn current_inbound(&self) -> Option<Inbound> {
        self.filtered_inbounds()
            .get(self.selected_inbound)
            .copied()
            .cloned()
    }

    pub fn current_user(&self) -> Option<User> {
        self.filtered_users()
            .get(self.selected_user)
            .copied()
            .cloned()
    }

    /// 构建命令面板候选列表并按输入关键词模糊过滤。
    pub fn palette_items(&self, query: &str) -> Vec<PaletteItem> {
        let mut items = vec![
            PaletteItem {
                category: "页面",
                label: "切换到 [1 总览] Dashboard".into(),
                detail: "KPI / 实时速率 / 7天流量柱状图 / 巡检事件".into(),
                action: PaletteAction::SwitchTab(Tab::Dashboard),
            },
            PaletteItem {
                category: "页面",
                label: "切换到 [2 节点] Nodes".into(),
                detail: "多节点管理 / 同步 / 远程日志 / 版本回滚".into(),
                action: PaletteAction::SwitchTab(Tab::Nodes),
            },
            PaletteItem {
                category: "页面",
                label: "切换到 [3 入站] Inbounds".into(),
                detail: "11 协议入站配置与证书管理".into(),
                action: PaletteAction::SwitchTab(Tab::Inbounds),
            },
            PaletteItem {
                category: "页面",
                label: "切换到 [4 用户] Users".into(),
                detail: "配额、到期、多选批量与订阅审计侧栏".into(),
                action: PaletteAction::SwitchTab(Tab::Users),
            },
            PaletteItem {
                category: "页面",
                label: "切换到 [5 订阅] Subscriptions".into(),
                detail: "多格式链接、二维码与拉取审计".into(),
                action: PaletteAction::SwitchTab(Tab::Subscriptions),
            },
            PaletteItem {
                category: "页面",
                label: "切换到 [6 连接] Connections".into(),
                detail: "全集群实时活跃连接监控与踢线".into(),
                action: PaletteAction::SwitchTab(Tab::Connections),
            },
            PaletteItem {
                category: "操作",
                label: format!("切换配色主题 / Theme (当前: {})", self.theme_id.label()),
                detail: "快捷键 T (Mocha / Tokyo / Nord / HC)".into(),
                action: PaletteAction::CycleTheme,
            },
            PaletteItem {
                category: "操作",
                label: "全集群强制同步下发 (Sync All Nodes)".into(),
                detail: "快捷键 S".into(),
                action: PaletteAction::SyncAllNodes,
            },
            PaletteItem {
                category: "操作",
                label: "编辑全局订阅与路由设置 (Settings)".into(),
                detail: "订阅根 URL / 标题 / 离线节点过滤 / rule|global".into(),
                action: PaletteAction::EditSettings,
            },
            PaletteItem {
                category: "操作",
                label: "生成自签名 ECDSA TLS 证书 (Cert Wizard)".into(),
                detail: "生成 cert.pem + 0600 key.pem".into(),
                action: PaletteAction::GenerateCert,
            },
            PaletteItem {
                category: "操作",
                label: "SQLite 在线一致热备份 (Backup / VACUUM INTO)".into(),
                detail: "零锁导出单文件数据库备份 (快捷键 b)".into(),
                action: PaletteAction::BackupDb,
            },
            PaletteItem {
                category: "操作",
                label: "立即刷新集群数据 (Refresh)".into(),
                detail: "快捷键 R".into(),
                action: PaletteAction::Refresh,
            },
            PaletteItem {
                category: "帮助",
                label: "打开快捷键总览 (Help)".into(),
                detail: "快捷键 ?".into(),
                action: PaletteAction::Help,
            },
            PaletteItem {
                category: "系统",
                label: "退出管理台 (Quit)".into(),
                detail: "快捷键 q / Ctrl+C".into(),
                action: PaletteAction::Quit,
            },
        ];

        if let Some(ov) = &self.overview {
            for n in &ov.nodes {
                items.push(PaletteItem {
                    category: "节点",
                    label: format!("{} ({})", n.name, n.group_name),
                    detail: format!(
                        "{} | {} | {:.1}x",
                        n.public_host,
                        if n.online { "在线" } else { "离线" },
                        n.traffic_multiplier
                    ),
                    action: PaletteAction::JumpNode(n.id),
                });
            }
            for u in &ov.users {
                items.push(PaletteItem {
                    category: "用户",
                    label: u.username.clone(),
                    detail: format!(
                        "{} | {}",
                        u.effective_status(ov.now_ms).label(),
                        if u.note.is_empty() { "-" } else { &u.note }
                    ),
                    action: PaletteAction::JumpUser(u.id),
                });
            }
        }

        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return items;
        }
        items
            .into_iter()
            .filter(|it| {
                let hay =
                    format!("{} {} {}", it.category, it.label, it.detail).to_ascii_lowercase();
                fuzzy_contains(&hay, &q)
            })
            .collect()
    }

    pub fn open_command_palette(&mut self) {
        self.modal = Some(Modal::CommandPalette(CommandPaletteModal::default()));
        self.dirty = true;
    }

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
            selectors: vec![FormSelector {
                label: "接入模式",
                choices: vec![
                    NodeMode::Local.as_str().to_owned(),
                    NodeMode::Agent.as_str().to_owned(),
                ],
                selected: 0,
            }],
            focused: 0,
            fields: vec![
                FormField::new("节点名称", "", "例如 hk-edge-01"),
                FormField::new("公网地址", "", "域名或公网 IP（订阅使用）"),
                FormField::new("分组标签", "default", "例如 HK / JP / US / default"),
                FormField::new(
                    "流量倍率",
                    "1.0",
                    "计费倍率，例如 0.5 优惠 / 1.0 标准 / 2.0 专线",
                ),
                FormField::new("dubhe API", "127.0.0.1:9090", "本机回环 Admin API 地址"),
                FormField::new("API Token", "", "留空自动生成 >=24B 密钥，或填已有密钥"),
                FormField::new("dubhe 路径", "/etc/dubhe/config.json", "dubhe 配置文件路径"),
                FormField::new("dubhe 命令", "dubhe", "dubhe 可执行文件路径"),
                FormField::new(
                    "Agent URL",
                    "",
                    "Agent 模式填 https://ip:9290 或 http://ip:9290",
                ),
                FormField::new("Agent Token", "", "Agent 模式 Bearer 认证密钥"),
                FormField::new(
                    "自定义 CA",
                    "",
                    "可选：自签 HTTPS Agent 的 PEM 证书文件路径（严格校验）",
                ),
            ],
        }));
        self.dirty = true;
    }

    pub fn open_edit_node_modal(&mut self) {
        let Some(node) = self.current_node() else {
            return;
        };
        let mode_idx = usize::from(node.mode == NodeMode::Agent);
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::EditNode {
                node_id: node.id,
                enabled: node.enabled,
                dubhe_pid_file: node.dubhe_pid_file.clone(),
            },
            title: format!("编辑节点 [{}]", node.name),
            selectors: vec![FormSelector {
                label: "接入模式",
                choices: vec![
                    NodeMode::Local.as_str().to_owned(),
                    NodeMode::Agent.as_str().to_owned(),
                ],
                selected: mode_idx,
            }],
            focused: 1,
            fields: vec![
                FormField::new("节点名称", node.name, "节点唯一名称"),
                FormField::new("公网地址", node.public_host, "域名或公网 IP"),
                FormField::new("分组标签", node.group_name, "例如 HK / JP / default"),
                FormField::new(
                    "流量倍率",
                    format!("{:.2}", node.traffic_multiplier),
                    "计费倍率 (0.0..=100.0)",
                ),
                FormField::new("dubhe API", node.dubhe_api_addr, "回环 Admin API 地址"),
                FormField::new("API Token", node.dubhe_api_token, "留空保持原密钥不变"),
                FormField::new("dubhe 路径", node.dubhe_config_path, "dubhe 配置文件路径"),
                FormField::new("dubhe 命令", node.dubhe_bin, "dubhe 可执行文件路径"),
                FormField::new(
                    "Agent URL",
                    node.agent_url.unwrap_or_default(),
                    "Agent 模式填 https://ip:9290",
                ),
                FormField::new(
                    "Agent Token",
                    node.agent_token.unwrap_or_default(),
                    "Agent 模式 Bearer 密钥",
                ),
                FormField::new(
                    "自定义 CA",
                    node.agent_ca_cert.unwrap_or_default(),
                    "可选：自签 HTTPS Agent 的 PEM 证书路径",
                ),
            ],
        }));
        self.dirty = true;
    }

    pub fn open_add_inbound_modal(&mut self) {
        let Some(ov) = &self.overview else {
            self.set_toast(true, "尚未加载数据");
            return;
        };
        if ov.nodes.is_empty() {
            self.set_toast(true, "请先在 [2 节点] 中添加至少一个节点");
            return;
        }
        let node_ids: Vec<i64> = ov.nodes.iter().map(|n| n.id).collect();
        let node_names: Vec<String> = ov
            .nodes
            .iter()
            .map(|n| format!("#{} {}", n.id, n.name))
            .collect();
        let initial_node_idx = self
            .current_node()
            .and_then(|n| node_ids.iter().position(|id| *id == n.id))
            .unwrap_or(0);

        let mut modal = FormModal {
            kind: FormKind::AddInbound { node_ids },
            title: "新增协议入站（切协议自动填默认端口，密钥留空自动生成）".to_owned(),
            selectors: vec![
                FormSelector {
                    label: "所属节点",
                    choices: node_names,
                    selected: initial_node_idx,
                },
                FormSelector {
                    label: "协议类型",
                    choices: InboundProtocol::ALL
                        .iter()
                        .map(|p| p.label().to_owned())
                        .collect(),
                    selected: 0,
                },
                FormSelector {
                    label: "传输层",
                    choices: TRANSPORT_CHOICES.iter().map(|s| (*s).to_owned()).collect(),
                    selected: 0,
                },
            ],
            focused: 1,
            fields: vec![
                FormField::new("入站 Tag", "reality-443", "节点内唯一标识"),
                FormField::new("监听端口", "443", "1-65535"),
                FormField::new("公网端口", "", "留空则同监听端口"),
                FormField::new(
                    "SNI / 目标",
                    "auto",
                    "填 auto 自动实测最近目标，或手填 REALITY/TLS 域名",
                ),
                FormField::new(
                    "TLS 证书路径",
                    "",
                    "TLS/HY2/TUIC/Trojan 必填（可在入站页按 g 生成）",
                ),
                FormField::new("TLS 私钥路径", "", "TLS/HY2/TUIC/Trojan 必填"),
                FormField::new("扩展参数", "", "REALITY 密钥与 ShortID 留空自动生成"),
                FormField::new("ECH 轮换天数", "", "如 14（填>0 自动启用并定期轮换 ECH）"),
                FormField::new("Hy2 端口跳跃", "", "如 20000-25000 或 20000-25000@30"),
                FormField::new(
                    "回落 / 反代伪装",
                    "",
                    "Hy2 填 https://... 反代；AnyTLS/VLESS 填 host:port 回落",
                ),
                FormField::new("后量子加密(PQ)", "", "VLESS 填 auto 自动生成，填 off 清除"),
            ],
        };
        modal.sync_inbound_protocol_defaults();
        self.modal = Some(Modal::Form(modal));
        self.dirty = true;
    }

    pub fn open_edit_inbound_modal(&mut self) {
        let Some(ov) = &self.overview else { return };
        let Some(inb) = self.current_inbound() else {
            return;
        };
        let node_ids: Vec<i64> = ov.nodes.iter().map(|n| n.id).collect();
        let node_names: Vec<String> = ov
            .nodes
            .iter()
            .map(|n| format!("#{} {}", n.id, n.name))
            .collect();
        let node_idx = node_ids
            .iter()
            .position(|id| *id == inb.node_id)
            .unwrap_or(0);
        let proto_idx = InboundProtocol::ALL
            .iter()
            .position(|p| *p == inb.protocol)
            .unwrap_or(0);

        let sni_val = match inb.protocol {
            InboundProtocol::VlessReality => inb
                .params
                .reality_server_name
                .clone()
                .or_else(|| inb.params.reality_target.clone())
                .unwrap_or_default(),
            InboundProtocol::ShadowTls => inb
                .params
                .shadowtls_handshake_server
                .clone()
                .unwrap_or_default(),
            _ => inb.params.sni.clone().unwrap_or_default(),
        };
        let tr_idx = inb
            .params
            .transport_type
            .as_deref()
            .and_then(|t| {
                TRANSPORT_CHOICES
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(t))
            })
            .unwrap_or(0);
        let extra_val = match inb.protocol {
            InboundProtocol::Hysteria2 => inb.params.obfs_password.clone().unwrap_or_default(),
            InboundProtocol::Shadowsocks => inb.params.ss_method.clone().unwrap_or_default(),
            InboundProtocol::Wireguard => inb.params.wg_subnet.clone().unwrap_or_default(),
            InboundProtocol::VmessWs
            | InboundProtocol::VlessTls
            | InboundProtocol::VlessReality
            | InboundProtocol::TrojanTls => inb
                .params
                .ws_path
                .clone()
                .or_else(|| inb.params.grpc_path.clone())
                .or_else(|| inb.params.xhttp_path.clone())
                .or_else(|| inb.params.httpupgrade_path.clone())
                .or_else(|| inb.params.http_path.clone())
                .unwrap_or_default(),
            InboundProtocol::Tuic => inb.params.congestion_control.clone().unwrap_or_default(),
            InboundProtocol::Nw3 => match (&inb.params.nw3_grade, &inb.params.nw3_cipher) {
                (Some(g), Some(c)) => format!("{g}:{c}"),
                (Some(g), None) => g.clone(),
                _ => String::new(),
            },
            InboundProtocol::Snell => {
                let v = inb.params.snell_version.unwrap_or(6);
                let tail = inb
                    .params
                    .snell_mode
                    .as_deref()
                    .or(inb.params.snell_obfs_mode.as_deref());
                if let Some(m) = tail {
                    format!("{v}:{m}")
                } else {
                    v.to_string()
                }
            }
            InboundProtocol::Naive => {
                if inb.params.naive_h3 {
                    "h3".to_owned()
                } else {
                    String::new()
                }
            }
            InboundProtocol::ShadowTls => inb.params.shadowtls_detour.clone().unwrap_or_default(),
            InboundProtocol::DokodemoDoor => {
                match (&inb.params.dokodemo_address, inb.params.dokodemo_port) {
                    (Some(a), Some(p)) if a.contains(':') && !a.starts_with('[') => {
                        format!("[{a}]:{p}")
                    }
                    (Some(a), Some(p)) => format!("{a}:{p}"),
                    (Some(a), None) => a.clone(),
                    _ => String::new(),
                }
            }
            InboundProtocol::TrustTunnel => {
                let mut parts = vec![if inb.params.tt_h3 {
                    "h3=true".to_owned()
                } else {
                    "h3=false".to_owned()
                }];
                if let Some(idle) = inb.params.tt_udp_idle_timeout_secs.filter(|s| *s > 0) {
                    parts.push(format!("idle={idle}"));
                }
                parts.join(" ")
            }
            InboundProtocol::Sudoku => {
                let mut parts = Vec::new();
                if let Some(m) = inb
                    .params
                    .sudoku_httpmask_mode
                    .as_deref()
                    .filter(|s| !s.is_empty())
                {
                    parts.push(format!("mode={m}"));
                }
                if let Some(a) = inb.params.sudoku_aead.as_deref().filter(|s| !s.is_empty()) {
                    parts.push(format!("aead={a}"));
                }
                if let Some(t) = inb
                    .params
                    .sudoku_table_type
                    .as_deref()
                    .filter(|s| !s.is_empty())
                {
                    parts.push(format!("table={t}"));
                }
                if let Some(c) = inb
                    .params
                    .sudoku_custom_table
                    .as_deref()
                    .filter(|s| !s.is_empty())
                {
                    parts.push(format!("custom={c}"));
                }
                if inb.params.sudoku_padding_min.is_some()
                    || inb.params.sudoku_padding_max.is_some()
                {
                    let min = inb.params.sudoku_padding_min.unwrap_or(10);
                    let max = inb.params.sudoku_padding_max.unwrap_or(30);
                    parts.push(format!("pad={min}-{max}"));
                }
                if inb.params.sudoku_pure_downlink == Some(false) {
                    parts.push("pure=false".to_owned());
                }
                if let Some(path) = inb
                    .params
                    .sudoku_httpmask_path_root
                    .as_deref()
                    .filter(|s| !s.is_empty())
                {
                    parts.push(format!("path={path}"));
                }
                if inb.params.sudoku_httpmask_tls {
                    parts.push("tls=true".to_owned());
                }
                if inb.params.sudoku_httpmask_disable {
                    parts.push("disable=true".to_owned());
                }
                if let Some(mux) = inb
                    .params
                    .sudoku_multiplex
                    .as_deref()
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("off"))
                {
                    parts.push(format!("mux={mux}"));
                }
                parts.join(" ")
            }
            _ => String::new(),
        };
        let (_, _, _, extra_hint) = protocol_defaults(inb.protocol);
        let ech_rot_val = inb
            .params
            .ech_rotate_days
            .filter(|d| *d > 0)
            .map(|d| d.to_string())
            .unwrap_or_default();
        let hy2_hop_val = match (&inb.params.hy2_ports, inb.params.hy2_hop_interval) {
            (Some(ports), Some(sec)) if !ports.trim().is_empty() && sec > 0 => {
                format!("{ports}@{sec}")
            }
            (Some(ports), _) if !ports.trim().is_empty() => ports.clone(),
            _ => String::new(),
        };
        let masq_val = if let Some(m) = &inb.params.masquerade {
            m.get("url")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .unwrap_or_default()
        } else if let Some(fb) = inb.params.fallbacks.first() {
            fb.get("dest")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .unwrap_or_default()
        } else {
            String::new()
        };
        let pq_val = if inb
            .params
            .vless_decryption
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty() && s.trim() != "none")
        {
            "enabled".to_owned()
        } else {
            String::new()
        };

        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::EditInbound {
                inbound_id: inb.id,
                node_ids,
                listen_ip: inb.listen_ip.clone(),
                enabled: inb.enabled,
                original_params: Box::new(inb.params.clone()),
            },
            title: format!("编辑入站 [{}]（保留已有私钥，修改即时触发热更新）", inb.tag),
            selectors: vec![
                FormSelector {
                    label: "所属节点",
                    choices: node_names,
                    selected: node_idx,
                },
                FormSelector {
                    label: "协议类型",
                    choices: InboundProtocol::ALL
                        .iter()
                        .map(|p| p.label().to_owned())
                        .collect(),
                    selected: proto_idx,
                },
                FormSelector {
                    label: "传输层",
                    choices: TRANSPORT_CHOICES.iter().map(|s| (*s).to_owned()).collect(),
                    selected: tr_idx,
                },
            ],
            focused: 3,
            fields: vec![
                FormField::new("入站 Tag", inb.tag, "节点内唯一标识"),
                FormField::new("监听端口", inb.listen_port.to_string(), "1-65535"),
                FormField::new(
                    "公网端口",
                    inb.public_port.map(|p| p.to_string()).unwrap_or_default(),
                    "留空则同监听端口",
                ),
                FormField::new("SNI / 目标", sni_val, "REALITY 伪装目标或 TLS SNI"),
                FormField::new(
                    "TLS 证书路径",
                    inb.params.tls_cert_path.unwrap_or_default(),
                    "TLS/HY2/TUIC/Trojan 必填",
                ),
                FormField::new(
                    "TLS 私钥路径",
                    inb.params.tls_key_path.unwrap_or_default(),
                    "TLS/HY2/TUIC/Trojan 必填",
                ),
                FormField::new("扩展参数", extra_val, extra_hint),
                FormField::new(
                    "ECH 轮换天数",
                    ech_rot_val,
                    "如 14（填>0 自动启用并定期轮换 ECH，留空/0 仅手动）",
                ),
                FormField::new(
                    "Hy2 端口跳跃",
                    hy2_hop_val,
                    "如 20000-25000 或 20000-25000@30（留空关闭）",
                ),
                FormField::new(
                    "回落 / 反代伪装",
                    masq_val,
                    "Hy2 填 https://... 反代；AnyTLS/VLESS 填 host:port 回落",
                ),
                FormField::new(
                    "后量子加密(PQ)",
                    pq_val,
                    "VLESS 填 auto 自动生成，填 off 清除，保持 enabled 不变",
                ),
            ],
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
            fields: vec![
                FormField::new("用户名", "", "仅限字母数字及 _ - . @"),
                FormField::new("备注", "", "可选描述"),
                FormField::new("流量配额", "100G", "如 500M / 100G / 1T，0 表示无限"),
                FormField::new("有效天数", "30", "如 30 / 365，0 表示永不过期"),
                FormField::new("月度重置日", "1", "1-28（每月该日自动清零，留空关闭）"),
                FormField::new("授权节点分组", "*", "逗号分隔，如 HK,JP，留空或 * 全部"),
            ],
        }));
        self.dirty = true;
    }

    pub fn open_edit_user_modal(&mut self) {
        let Some(user) = self.current_user() else {
            return;
        };
        let quota = if user.quota_bytes <= 0 {
            "0".to_owned()
        } else {
            let gib = user.quota_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            if (gib - gib.round()).abs() < 0.01 && gib >= 1.0 {
                format!("{}G", gib.round() as i64)
            } else {
                format!("{}", user.quota_bytes)
            }
        };
        let exp_str = user
            .expires_at_ms
            .filter(|v| *v > 0)
            .and_then(|ms| Timestamp::from_millisecond(ms).ok())
            .map(|ts| ts.to_zoned(TimeZone::UTC).date().to_string())
            .unwrap_or_default();
        let reset_str = user.reset_day.map(|d| d.to_string()).unwrap_or_default();
        let groups_str = if user.allowed_groups.is_empty() {
            "*".to_owned()
        } else {
            user.allowed_groups.join(",")
        };
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::EditUser { user_id: user.id },
            title: format!("编辑用户 [{}]", user.username),
            selectors: vec![],
            focused: 0,
            fields: vec![
                FormField::new("备注", user.note, "可选描述"),
                FormField::new("流量配额", quota, "如 100G / 1T，0 表示无限"),
                FormField::new("到期日期", exp_str, "YYYY-MM-DD，留空设为永不过期"),
                FormField::new("月度重置日", reset_str, "1-28，留空关闭自动重置"),
                FormField::new("授权节点分组", groups_str, "逗号分隔或 * 表示全部"),
            ],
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
        let cmd = format!(
            "dubhe-tui agent \\\n  --listen 0.0.0.0:9290 \\\n  --token {token_hint} \\\n  --dubhe-bin {} \\\n  --dubhe-config {} \\\n  --dubhe-api {} \\\n  --dubhe-api-token {api_token_hint}{tls_hint} \\\n  --manage",
            node.dubhe_bin, node.dubhe_config_path, node.dubhe_api_addr
        );
        let redacted = format!(
            "dubhe-tui agent \\\n  --listen 0.0.0.0:9290 \\\n  --token [REDACTED] \\\n  --dubhe-bin {} \\\n  --dubhe-config {} \\\n  --dubhe-api {} \\\n  --dubhe-api-token [REDACTED]{tls_hint} \\\n  --manage",
            node.dubhe_bin, node.dubhe_config_path, node.dubhe_api_addr
        );
        self.modal = Some(Modal::TextViewer(Box::new(TextViewerModal {
            title: format!("远端节点 Agent 一键启动命令 [{}]", node.name),
            subtitle: "c复制 | p显隐密钥 | o导出脚本 | Esc关".to_owned(),
            content: cmd,
            redacted_content: Some(redacted),
            show_secrets: false,
            export_filename: format!("agent-{}.sh", node.name),
            scroll: 0,
        })));
        self.dirty = true;
    }
}

fn clamp_idx(slot: &mut usize, len: usize) {
    if len == 0 {
        *slot = 0;
    } else if *slot >= len {
        *slot = len - 1;
    }
}

/// 简单高效的子串/子序列模糊匹配（支持按空格拆词 AND 匹配及顺序子序列）。
fn fuzzy_contains(haystack: &str, query: &str) -> bool {
    if haystack.contains(query) {
        return true;
    }
    let words: Vec<&str> = query.split_whitespace().collect();
    if words.len() > 1 && words.iter().all(|w| haystack.contains(w)) {
        return true;
    }
    let mut chars = haystack.chars();
    for qc in query.chars() {
        if qc.is_whitespace() {
            continue;
        }
        if !chars.any(|hc| hc == qc) {
            return false;
        }
    }
    true
}
