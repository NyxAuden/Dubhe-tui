//! 用户实体、状态、CRUD/批量操作请求、流量统计与订阅预览 DTO。

use jiff::{Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};

use super::{default_true, deserialize_double_option};

/// 用户实态计算结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Disabled,
    Expired,
    OverQuota,
}

impl UserStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "正常",
            Self::Disabled => "已禁用",
            Self::Expired => "已到期",
            Self::OverQuota => "已超额",
        }
    }
}

/// 平台用户（多协议统一身份 + 流量配额 + 到期日 + 自动重置周期 + 订阅审计元数据）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub note: String,
    pub enabled: bool,

    // 多协议凭据（新增用户自动生成）
    pub uuid: String,
    pub password: String,
    pub ss2022_psk_16: String,
    pub ss2022_psk_32: String,
    pub wg_private_key: String,
    pub wg_public_key: String,
    /// 订阅随机 Token（用于 `/sub/{token}`，可随时轮换作废旧链接）。
    pub sub_token: String,

    /// 允许访问的节点分组列表（空数组或含 `"*"` 表示全部启用节点）。
    pub allowed_groups: Vec<String>,

    /// 流量配额上限（字节，0 表示无限）。
    pub quota_bytes: i64,
    pub used_uplink: i64,
    pub used_downlink: i64,

    /// 到期时间戳（Unix 毫秒，None 或 0 表示永不过期）。
    pub expires_at_ms: Option<i64>,
    /// 每月自动重置流量日（1..=28；None 表示不自动重置）。
    pub reset_day: Option<u8>,
    /// 最近一次执行自动重置的年月（`YYYY-MM`）。
    pub last_reset_ym: Option<String>,

    // 订阅拉取审计摘要
    #[serde(default)]
    pub last_sub_pull_ms: Option<i64>,
    #[serde(default)]
    pub last_sub_ip: Option<String>,
    #[serde(default)]
    pub last_sub_ua: Option<String>,
    #[serde(default)]
    pub sub_pull_count: i64,

    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl User {
    pub fn used_total(&self) -> i64 {
        self.used_uplink.saturating_add(self.used_downlink)
    }

    pub fn effective_status(&self, now_ms: i64) -> UserStatus {
        if !self.enabled {
            return UserStatus::Disabled;
        }
        if let Some(exp) = self.expires_at_ms
            && exp > 0
            && now_ms >= exp
        {
            return UserStatus::Expired;
        }
        if self.quota_bytes > 0 && self.used_total() >= self.quota_bytes {
            return UserStatus::OverQuota;
        }
        UserStatus::Active
    }

    pub fn is_active(&self, now_ms: i64) -> bool {
        self.effective_status(now_ms) == UserStatus::Active
    }

    /// 该用户是否有权限使用指定分组的节点。
    pub fn can_access_group(&self, group_name: &str) -> bool {
        if self.allowed_groups.is_empty() {
            return true;
        }
        self.allowed_groups
            .iter()
            .any(|g| g == "*" || g.eq_ignore_ascii_case(group_name))
    }

    /// 计算用户剩余可用字节（None 表示不限额）。
    pub fn remaining_bytes(&self) -> Option<u64> {
        if self.quota_bytes <= 0 {
            return None;
        }
        Some(self.quota_bytes.saturating_sub(self.used_total()).max(0) as u64)
    }

    /// 是否到达本月自动流量重置日。
    pub fn should_auto_reset(&self, now: Timestamp) -> Option<String> {
        let reset_day = self.reset_day?;
        if !(1..=28).contains(&reset_day) {
            return None;
        }
        let dt = now.to_zoned(TimeZone::UTC);
        if dt.day() < reset_day as i8 {
            return None;
        }
        let ym = format!("{:04}-{:02}", dt.year(), dt.month());
        if self.last_reset_ym.as_deref() == Some(ym.as_str()) {
            return None;
        }
        Some(ym)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub quota_bytes: i64,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub reset_day: Option<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    pub note: Option<String>,
    pub enabled: Option<bool>,
    pub allowed_groups: Option<Vec<String>>,
    pub quota_bytes: Option<i64>,
    /// `Some(Some(ms))` 设置到期时间；`Some(None)` 设为永不过期；`None` 不变。
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at_ms: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub reset_day: Option<Option<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewUserRequest {
    /// 续期天数（例如 7 / 30 / 90 / 365；0 表示清除到期时间设为永不过期）。
    pub days: i64,
    /// 可选：顺便重置已用流量。
    #[serde(default)]
    pub reset_traffic: bool,
}

/// 批量用户操作请求（供多选批量管理使用）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BatchUserAction {
    Enable,
    Disable,
    Renew {
        days: i64,
        #[serde(default)]
        reset_traffic: bool,
    },
    ResetTraffic,
    Kick,
    Delete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchUsersRequest {
    pub user_ids: Vec<i64>,
    #[serde(flatten)]
    pub action: BatchUserAction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchActionResult {
    pub affected: usize,
    pub errors: Vec<String>,
}

/// 每日流量统计数据点（供 7 天/30 天柱状图展示）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DailyTrafficPoint {
    pub day: String,
    pub uplink: i64,
    pub downlink: i64,
}

impl DailyTrafficPoint {
    pub fn total(&self) -> i64 {
        self.uplink.saturating_add(self.downlink)
    }
}

/// 各客户端格式实际渲染输出的有效代理节点数（不含配额信息展示节点与 direct/block）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatNodeCounts {
    pub clash: usize,
    pub singbox: usize,
    pub xray: usize,
    pub uri: usize,
}

/// 订阅预览响应（供 TUI 订阅弹窗与二维码渲染使用）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserSubscriptionPreview {
    pub username: String,
    pub sub_token: String,
    pub url_auto: String,
    pub url_clash: String,
    pub url_singbox: String,
    pub url_xray: String,
    pub url_uri: String,
    pub url_wg: String,
    #[serde(default)]
    pub url_anywhere: String,
    pub userinfo_header: String,
    pub node_count: usize,
    #[serde(default)]
    pub rendered_counts: Option<FormatNodeCounts>,
    pub uris: Vec<String>,
    pub clash_yaml: String,
    pub singbox_json: String,
    pub xray_json: String,
    pub wg_conf: String,
    #[serde(default)]
    pub anywhere_json: String,
}
