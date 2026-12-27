//! 用户管理、令牌查询与订阅渲染上下文加载。

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};

use crate::crypto::{
    generate_secret_token, generate_ss2022_psk, generate_uuid, generate_wireguard_keypair,
};
use crate::models::{
    CreateUserRequest, InboundProtocol, RenewUserRequest, UpdateUserRequest, User,
    compute_renewed_expiry_ms,
};

use super::billing::initial_reset_ym_for_day;
use super::inbounds::list_inbounds_conn;
use super::nodes::list_nodes_conn;
use super::{Store, SubscriptionContext, get_settings_conn};

impl Store {
    /// 在单次锁内读取订阅渲染上下文；仅当存在已启用的 WireGuard 入站时才查询全量用户列表。
    pub fn load_subscription_context(&self) -> Result<SubscriptionContext> {
        let conn = self.lock();
        let settings = get_settings_conn(&conn)?;
        let nodes = list_nodes_conn(&conn)?;
        let inbounds = list_inbounds_conn(&conn, None)?;
        let needs_users = inbounds
            .iter()
            .any(|ib| ib.enabled && ib.protocol == InboundProtocol::Wireguard);
        let all_users = if needs_users {
            list_users_conn(&conn)?
        } else {
            Vec::new()
        };
        Ok((settings, nodes, inbounds, all_users))
    }

    // ------------------------------------------------------------------------
    // 用户管理
    // ------------------------------------------------------------------------

    pub fn list_users(&self) -> Result<Vec<User>> {
        let conn = self.lock();
        list_users_conn(&conn)
    }

    pub fn get_user(&self, id: i64) -> Result<Option<User>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, username, note, enabled, uuid, password, ss2022_psk_16, ss2022_psk_32,
                    wg_private_key, wg_public_key, sub_token, allowed_groups,
                    quota_bytes, used_uplink, used_downlink, expires_at_ms, reset_day, last_reset_ym,
                    last_sub_pull_ms, last_sub_ip, last_sub_ua, sub_pull_count,
                    created_at_ms, updated_at_ms
             FROM users WHERE id = ?1",
            params![id],
            map_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_user_by_token(&self, token: &str) -> Result<Option<User>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, username, note, enabled, uuid, password, ss2022_psk_16, ss2022_psk_32,
                    wg_private_key, wg_public_key, sub_token, allowed_groups,
                    quota_bytes, used_uplink, used_downlink, expires_at_ms, reset_day, last_reset_ym,
                    last_sub_pull_ms, last_sub_ip, last_sub_ua, sub_pull_count,
                    created_at_ms, updated_at_ms
             FROM users WHERE sub_token = ?1",
            params![token],
            map_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn create_user(&self, req: CreateUserRequest) -> Result<User> {
        let username = req.username.trim();
        if username.is_empty()
            || !username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
        {
            bail!("用户名仅允许字母、数字及 _ - . @");
        }
        if let Some(day) = req.reset_day
            && !(1..=28).contains(&day)
        {
            bail!("自动重置日必须在 1..=28 之间");
        }
        let now = Timestamp::now();
        let now_ms = now.as_millisecond();
        let last_reset_ym = initial_reset_ym_for_day(req.reset_day, now);
        let uuid = generate_uuid();
        let password = generate_secret_token(18);
        let ss16 = generate_ss2022_psk(16);
        let ss32 = generate_ss2022_psk(32);
        let (wg_priv, wg_pub) = generate_wireguard_keypair();
        let sub_token = generate_secret_token(24);
        let groups_json = serde_json::to_string(&req.allowed_groups)?;
        if req.quota_bytes < 0 {
            bail!("用户流量配额不得为负数（0 表示不限）");
        }
        if req.expires_at_ms.is_some_and(|v| v < 0) {
            bail!("用户到期时间不得为负数（0 或空表示永不过期）");
        }
        let expires = req.expires_at_ms.filter(|v| *v > 0);
        let quota = req.quota_bytes;

        let id = {
            let conn = self.lock();
            conn.execute(
                "INSERT INTO users (
                    username, note, enabled, uuid, password, ss2022_psk_16, ss2022_psk_32,
                    wg_private_key, wg_public_key, sub_token, allowed_groups,
                    quota_bytes, expires_at_ms, reset_day, last_reset_ym, created_at_ms, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16)",
                params![
                    username,
                    req.note.trim(),
                    i64::from(req.enabled),
                    uuid,
                    password,
                    ss16,
                    ss32,
                    wg_priv,
                    wg_pub,
                    sub_token,
                    groups_json,
                    quota,
                    expires,
                    req.reset_day.map(i64::from),
                    last_reset_ym,
                    now_ms,
                ],
            )
            .context("创建用户失败（用户名可能重复）")?;
            conn.last_insert_rowid()
        };
        let _ = self.record_event("info", "user", &format!("新增用户 {username}"));
        self.get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户刚写入但读取失败"))
    }

    pub fn update_user(&self, id: i64, req: UpdateUserRequest) -> Result<User> {
        let mut user = self
            .get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))?;
        if let Some(note) = req.note {
            user.note = note.trim().to_owned();
        }
        if let Some(enabled) = req.enabled {
            user.enabled = enabled;
        }
        if let Some(groups) = req.allowed_groups {
            user.allowed_groups = groups;
        }
        if let Some(quota) = req.quota_bytes {
            if quota < 0 {
                bail!("用户流量配额不得为负数（0 表示不限）");
            }
            user.quota_bytes = quota;
        }
        if let Some(expires) = req.expires_at_ms {
            if expires.is_some_and(|v| v < 0) {
                bail!("用户到期时间不得为负数（0 或空表示永不过期）");
            }
            user.expires_at_ms = expires.filter(|v| *v > 0);
        }
        let old_reset_day = user.reset_day;
        if let Some(day) = req.reset_day {
            if let Some(d) = day
                && !(1..=28).contains(&d)
            {
                bail!("自动重置日必须在 1..=28 之间");
            }
            user.reset_day = day;
        }
        let now = Timestamp::now();
        if user.reset_day != old_reset_day
            && let Some(ym) = initial_reset_ym_for_day(user.reset_day, now)
        {
            user.last_reset_ym = Some(ym);
        }
        let now_ms = now.as_millisecond();
        let groups_json = serde_json::to_string(&user.allowed_groups)?;
        {
            let conn = self.lock();
            conn.execute(
                "UPDATE users SET note = ?1, enabled = ?2, allowed_groups = ?3,
                    quota_bytes = ?4, expires_at_ms = ?5, reset_day = ?6, last_reset_ym = ?7,
                    updated_at_ms = ?8
                 WHERE id = ?9",
                params![
                    user.note,
                    i64::from(user.enabled),
                    groups_json,
                    user.quota_bytes,
                    user.expires_at_ms,
                    user.reset_day.map(i64::from),
                    user.last_reset_ym,
                    now_ms,
                    id,
                ],
            )?;
        }
        self.get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))
    }

    pub fn renew_user(&self, id: i64, req: RenewUserRequest) -> Result<User> {
        if req.days < 0 {
            bail!("续期天数不得为负数（0 表示设为永不过期）");
        }
        let user = self
            .get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))?;
        let now_ms = Timestamp::now().as_millisecond();
        let next_exp = compute_renewed_expiry_ms(user.expires_at_ms, now_ms, req.days);
        {
            let conn = self.lock();
            if req.reset_traffic {
                conn.execute(
                    "UPDATE users SET expires_at_ms = ?1, used_uplink = 0, used_downlink = 0, enabled = 1, updated_at_ms = ?2 WHERE id = ?3",
                    params![next_exp, now_ms, id],
                )?;
            } else {
                conn.execute(
                    "UPDATE users SET expires_at_ms = ?1, enabled = 1, updated_at_ms = ?2 WHERE id = ?3",
                    params![next_exp, now_ms, id],
                )?;
            }
        }
        let desc = if req.days <= 0 {
            format!("用户 {} 设为永不过期", user.username)
        } else {
            format!("用户 {} 续期 +{} 天", user.username, req.days)
        };
        let _ = self.record_event("info", "billing", &desc);
        self.get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))
    }

    pub fn reset_user_traffic(&self, id: i64) -> Result<User> {
        let user = self
            .get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))?;
        let now_ms = Timestamp::now().as_millisecond();
        self.lock().execute(
            "UPDATE users SET used_uplink = 0, used_downlink = 0, updated_at_ms = ?1 WHERE id = ?2",
            params![now_ms, id],
        )?;
        let _ = self.record_event(
            "info",
            "billing",
            &format!("清零用户 {} 流量", user.username),
        );
        self.get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))
    }

    pub fn reset_user_token(&self, id: i64) -> Result<User> {
        let user = self
            .get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))?;
        let token = generate_secret_token(24);
        let now_ms = Timestamp::now().as_millisecond();
        self.lock().execute(
            "UPDATE users SET sub_token = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![token, now_ms, id],
        )?;
        let _ = self.record_event(
            "warn",
            "subscription",
            &format!("重置用户 {} 订阅 Token（旧链接已失效）", user.username),
        );
        self.get_user(id)?
            .ok_or_else(|| anyhow::anyhow!("用户不存在: {id}"))
    }

    pub fn delete_user(&self, id: i64) -> Result<bool> {
        let username = self.get_user(id)?.map(|u| u.username);
        let changed = self
            .lock()
            .execute("DELETE FROM users WHERE id = ?1", params![id])?;
        if changed > 0
            && let Some(username) = username
        {
            let _ = self.record_event("warn", "user", &format!("删除用户 {username}"));
        }
        Ok(changed > 0)
    }
}

fn map_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    let groups_raw: String = row.get(11)?;
    let allowed_groups: Vec<String> = serde_json::from_str(&groups_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(11, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let reset_day = match row.get::<_, Option<i64>>(16)? {
        Some(d) => {
            let day = u8::try_from(d).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    16,
                    rusqlite::types::Type::Integer,
                    format!("user reset_day 越界 ({d}): {e}").into(),
                )
            })?;
            if !(1..=28).contains(&day) {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    16,
                    rusqlite::types::Type::Integer,
                    format!("user reset_day 超出 1..=28 范围: {day}").into(),
                ));
            }
            Some(day)
        }
        None => None,
    };
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        note: row.get(2)?,
        enabled: row.get::<_, i64>(3)? != 0,
        uuid: row.get(4)?,
        password: row.get(5)?,
        ss2022_psk_16: row.get(6)?,
        ss2022_psk_32: row.get(7)?,
        wg_private_key: row.get(8)?,
        wg_public_key: row.get(9)?,
        sub_token: row.get(10)?,
        allowed_groups,
        quota_bytes: row.get(12)?,
        used_uplink: row.get(13)?,
        used_downlink: row.get(14)?,
        expires_at_ms: row.get(15)?,
        reset_day,
        last_reset_ym: row.get(17)?,
        last_sub_pull_ms: row.get(18)?,
        last_sub_ip: row.get(19)?,
        last_sub_ua: row.get(20)?,
        sub_pull_count: row.get(21)?,
        created_at_ms: row.get(22)?,
        updated_at_ms: row.get(23)?,
    })
}

fn list_users_conn(conn: &Connection) -> Result<Vec<User>> {
    let mut stmt = conn.prepare(
        "SELECT id, username, note, enabled, uuid, password, ss2022_psk_16, ss2022_psk_32,
                wg_private_key, wg_public_key, sub_token, allowed_groups,
                quota_bytes, used_uplink, used_downlink, expires_at_ms, reset_day, last_reset_ym,
                last_sub_pull_ms, last_sub_ip, last_sub_ua, sub_pull_count,
                created_at_ms, updated_at_ms
         FROM users ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_user)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}
