//! SQLite 持久化账本：
//! - WAL 模式 + 严格外键 + `PRAGMA user_version` 幂等版本迁移；
//! - 跨内核重启不丢账增量流量游标 + 按节点流量倍率 (`traffic_multiplier`) 计费；
//! - 节点部署历史快照与回滚查询；
//! - 订阅拉取审计日志、7/30 天每日流量分析与 `VACUUM INTO` 在线热备份。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use jiff::{Span, Timestamp, tz::TimeZone};
use rusqlite::{Connection, OptionalExtension, params};

use crate::crypto::{
    generate_nw3_key, generate_secret_token, generate_snell_psk, generate_ss2022_psk,
    generate_sudoku_key, generate_uuid, generate_wireguard_keypair,
};
use crate::models::{
    AppSettings, CreateInboundRequest, CreateNodeRequest, CreateUserRequest, DailyTrafficPoint,
    DubheUserStat, EventRecord, Inbound, InboundParams, InboundProtocol, Node, NodeDeployment,
    NodeExtraConfig, NodeMode, RenewUserRequest, SubAccessLog, UpdateUserRequest, User,
    compute_renewed_expiry_ms,
};

const CURRENT_SCHEMA_VERSION: i64 = 4;
const LOG_PRUNE_INTERVAL: u64 = 64;

pub type SubscriptionContext = (AppSettings, Vec<Node>, Vec<Inbound>, Vec<User>);

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    db_path: Option<PathBuf>,
    event_writes: Arc<AtomicU64>,
    sub_log_writes: Arc<AtomicU64>,
}

impl Store {
    /// 打开或创建 SQLite 数据库（自动启用 WAL、外键并执行版本化迁移）。
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建数据库目录失败: {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("打开 SQLite 数据库失败: {}", path.display()))?;
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Self::init_conn(conn, Some(canonical))
    }

    /// 内存数据库（供单测与集成测试使用）。
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn, None)
    }

    fn init_conn(mut conn: Connection, db_path: Option<PathBuf>) -> Result<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;

        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > CURRENT_SCHEMA_VERSION {
            bail!("数据库 schema 版本 ({version}) 高于当前程序支持版本 ({CURRENT_SCHEMA_VERSION})");
        }

        if version < 1 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS settings (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS nodes (
                    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                    name                 TEXT NOT NULL UNIQUE,
                    public_host          TEXT NOT NULL,
                    group_name           TEXT NOT NULL DEFAULT 'default',
                    mode                 TEXT NOT NULL DEFAULT 'local',
                    enabled              INTEGER NOT NULL DEFAULT 1,
                    dubhe_bin            TEXT NOT NULL DEFAULT 'dubhe',
                    dubhe_config_path    TEXT NOT NULL DEFAULT '/etc/dubhe/config.json',
                    dubhe_api_addr       TEXT NOT NULL DEFAULT '127.0.0.1:9090',
                    dubhe_api_token      TEXT NOT NULL DEFAULT '',
                    dubhe_pid_file       TEXT,
                    agent_url            TEXT,
                    agent_token          TEXT,
                    online               INTEGER NOT NULL DEFAULT 0,
                    last_seen_ms         INTEGER,
                    last_error           TEXT,
                    active_deployment_id TEXT,
                    active_revision      INTEGER NOT NULL DEFAULT 0,
                    last_business_hash   TEXT,
                    last_apply_result    TEXT,
                    active_connections   INTEGER NOT NULL DEFAULT 0,
                    total_uplink         INTEGER NOT NULL DEFAULT 0,
                    total_downlink       INTEGER NOT NULL DEFAULT 0,
                    created_at_ms        INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS inbounds (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id       INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                    tag           TEXT NOT NULL,
                    protocol      TEXT NOT NULL,
                    listen_ip     TEXT NOT NULL DEFAULT '0.0.0.0',
                    listen_port   INTEGER NOT NULL,
                    public_port   INTEGER,
                    enabled       INTEGER NOT NULL DEFAULT 1,
                    params_json   TEXT NOT NULL DEFAULT '{}',
                    created_at_ms INTEGER NOT NULL,
                    UNIQUE(node_id, tag)
                );

                CREATE TABLE IF NOT EXISTS users (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    username        TEXT NOT NULL UNIQUE,
                    note            TEXT NOT NULL DEFAULT '',
                    enabled         INTEGER NOT NULL DEFAULT 1,
                    uuid            TEXT NOT NULL,
                    password        TEXT NOT NULL,
                    ss2022_psk_16   TEXT NOT NULL,
                    ss2022_psk_32   TEXT NOT NULL,
                    wg_private_key  TEXT NOT NULL,
                    wg_public_key   TEXT NOT NULL,
                    sub_token       TEXT NOT NULL UNIQUE,
                    allowed_groups  TEXT NOT NULL DEFAULT '[]',
                    quota_bytes     INTEGER NOT NULL DEFAULT 0,
                    used_uplink     INTEGER NOT NULL DEFAULT 0,
                    used_downlink   INTEGER NOT NULL DEFAULT 0,
                    expires_at_ms   INTEGER,
                    reset_day       INTEGER,
                    last_reset_ym   TEXT,
                    created_at_ms   INTEGER NOT NULL,
                    updated_at_ms   INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS traffic_cursors (
                    node_id       INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                    inbound_tag   TEXT NOT NULL,
                    username      TEXT NOT NULL,
                    last_since_ms INTEGER NOT NULL,
                    last_uplink   INTEGER NOT NULL,
                    last_downlink INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (node_id, inbound_tag, username)
                );

                CREATE TABLE IF NOT EXISTS traffic_daily (
                    day      TEXT NOT NULL,
                    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    node_id  INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                    uplink   INTEGER NOT NULL DEFAULT 0,
                    downlink INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, user_id, node_id)
                );

                CREATE TABLE IF NOT EXISTS events (
                    id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms    INTEGER NOT NULL,
                    level    TEXT NOT NULL,
                    category TEXT NOT NULL,
                    message  TEXT NOT NULL
                );
                PRAGMA user_version = 1;
                ",
            )?;
            tx.commit()?;
        }

        if version < 2 {
            let tx = conn.transaction()?;
            ensure_column(
                &tx,
                "nodes",
                "traffic_multiplier",
                "REAL NOT NULL DEFAULT 1.0",
            )?;
            ensure_column(&tx, "nodes", "agent_ca_cert", "TEXT")?;
            ensure_column(&tx, "users", "last_sub_pull_ms", "INTEGER")?;
            ensure_column(&tx, "users", "last_sub_ip", "TEXT")?;
            ensure_column(&tx, "users", "last_sub_ua", "TEXT")?;
            ensure_column(&tx, "users", "sub_pull_count", "INTEGER NOT NULL DEFAULT 0")?;

            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS node_deployments (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id       INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                    deployment_id TEXT NOT NULL,
                    business_hash TEXT NOT NULL,
                    mode          TEXT NOT NULL,
                    result        TEXT NOT NULL,
                    active_users  INTEGER NOT NULL DEFAULT 0,
                    config_json   TEXT NOT NULL,
                    message       TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_node_deployments_node_id
                    ON node_deployments(node_id, id DESC);

                CREATE TABLE IF NOT EXISTS sub_access_logs (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    username    TEXT NOT NULL,
                    client_ip   TEXT NOT NULL,
                    user_agent  TEXT NOT NULL,
                    format      TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    ts_ms       INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sub_access_logs_ts
                    ON sub_access_logs(id DESC);

                PRAGMA user_version = 2;
                ",
            )?;
            tx.commit()?;
        }

        if version < 3 {
            let tx = conn.transaction()?;
            ensure_column(
                &tx,
                "nodes",
                "extra_config_json",
                "TEXT NOT NULL DEFAULT '{}'",
            )?;
            tx.execute_batch("PRAGMA user_version = 3;")?;
            tx.commit()?;
        }

        if version < 4 {
            let tx = conn.transaction()?;
            ensure_column(&tx, "nodes", "quota_bytes", "INTEGER NOT NULL DEFAULT 0")?;
            ensure_column(&tx, "nodes", "used_uplink", "INTEGER NOT NULL DEFAULT 0")?;
            ensure_column(&tx, "nodes", "used_downlink", "INTEGER NOT NULL DEFAULT 0")?;
            ensure_column(&tx, "nodes", "reset_day", "INTEGER")?;
            ensure_column(&tx, "nodes", "last_reset_ym", "TEXT")?;
            tx.execute_batch("PRAGMA user_version = 4;")?;
            tx.commit()?;
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path,
            event_writes: Arc::new(AtomicU64::new(0)),
            sub_log_writes: Arc::new(AtomicU64::new(0)),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// 执行 SQLite 在线一致性热备份（`VACUUM INTO` 写入私有临时目录后原子替换，避免覆盖活跃库或产生权限竞态）。
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        let parent = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let file_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| anyhow::anyhow!("备份目标缺少有效文件名"))?;
        std::fs::create_dir_all(parent)?;
        let canon_parent = std::fs::canonicalize(parent)?;
        let resolved_dest = canon_parent.join(file_name);
        if let Some(active) = &self.db_path
            && *active == resolved_dest
        {
            bail!("禁止将备份目标指向当前活跃数据库文件");
        }

        // 先在 0700 临时子目录中执行 VACUUM INTO，设置 0600 后再原子替换目标文件，
        // 避免先删旧备份导致失败损毁，也消除 0644 -> 0600 的权限暴露窗口。
        let stage_dir = canon_parent.join(format!(
            ".dubhe-backup-{}-{}",
            std::process::id(),
            generate_secret_token(8)
        ));
        std::fs::create_dir(&stage_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700));
        }
        let stage_file = stage_dir.join(file_name);
        let stage_str = stage_file
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("备份路径必须为有效 UTF-8"))?;

        let vacuum_res = self
            .lock()
            .execute("VACUUM INTO ?1", params![stage_str])
            .with_context(|| format!("SQLite 在线备份失败: {}", dest.display()));
        if let Err(err) = vacuum_res {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err(err);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&stage_file, std::fs::Permissions::from_mode(0o600));
        }
        let rename_res = std::fs::rename(&stage_file, &resolved_dest)
            .with_context(|| format!("原子替换备份文件失败: {}", dest.display()));
        let _ = std::fs::remove_dir_all(&stage_dir);
        rename_res
    }

    /// 优雅退出前刷新 WAL 日志回主库，确保零未落盘事务。
    pub fn checkpoint_wal(&self) {
        let conn = self.lock();
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    // ------------------------------------------------------------------------
    // 全局设置
    // ------------------------------------------------------------------------

    pub fn get_settings(&self) -> Result<AppSettings> {
        let conn = self.lock();
        get_settings_conn(&conn)
    }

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

    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        let conn = self.lock();
        let sync = settings.sync_interval_secs.clamp(2, 3600).to_string();
        let exclude = if settings.sub_exclude_offline {
            "true"
        } else {
            "false"
        };
        let route_mode = if settings.sub_route_mode.eq_ignore_ascii_case("global") {
            "global"
        } else {
            "rule"
        };
        let pairs = [
            ("sub_base_url", settings.sub_base_url.trim_end_matches('/')),
            ("profile_title", settings.profile_title.trim()),
            ("sync_interval_secs", sync.as_str()),
            ("sub_exclude_offline", exclude),
            ("sub_route_mode", route_mode),
        ];
        for (k, v) in pairs {
            conn.execute(
                "INSERT INTO settings(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 事件日志与订阅审计
    // ------------------------------------------------------------------------

    pub fn record_event(&self, level: &str, category: &str, message: &str) -> Result<()> {
        let conn = self.lock();
        let now_ms = Timestamp::now().as_millisecond();
        conn.execute(
            "INSERT INTO events(ts_ms, level, category, message) VALUES (?1, ?2, ?3, ?4)",
            params![now_ms, level, category, message],
        )?;
        let count = self.event_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_multiple_of(LOG_PRUNE_INTERVAL) {
            conn.execute(
                "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 1000)",
                [],
            )?;
        }
        Ok(())
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<EventRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, ts_ms, level, category, message FROM events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(EventRecord {
                id: row.get(0)?,
                ts_ms: row.get(1)?,
                level: row.get(2)?,
                category: row.get(3)?,
                message: row.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn record_sub_access(
        &self,
        user_id: Option<i64>,
        username: &str,
        client_ip: &str,
        user_agent: &str,
        format: &str,
        status_code: u16,
    ) -> Result<()> {
        let now_ms = Timestamp::now().as_millisecond();
        let ua_trimmed: String = user_agent.chars().take(160).collect();
        let conn = self.lock();
        conn.execute(
            "INSERT INTO sub_access_logs(user_id, username, client_ip, user_agent, format, status_code, ts_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                user_id,
                username,
                client_ip,
                ua_trimmed,
                format,
                i64::from(status_code),
                now_ms
            ],
        )?;
        if let Some(uid) = user_id
            && status_code == 200
        {
            conn.execute(
                "UPDATE users SET last_sub_pull_ms = ?1, last_sub_ip = ?2, last_sub_ua = ?3, sub_pull_count = sub_pull_count + 1 WHERE id = ?4",
                params![now_ms, client_ip, ua_trimmed, uid],
            )?;
        }
        let count = self.sub_log_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_multiple_of(LOG_PRUNE_INTERVAL) {
            conn.execute(
                "DELETE FROM sub_access_logs WHERE id NOT IN (SELECT id FROM sub_access_logs ORDER BY id DESC LIMIT 1000)",
                [],
            )?;
        }
        Ok(())
    }

    pub fn list_sub_access_logs(
        &self,
        user_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<SubAccessLog>> {
        let conn = self.lock();
        if let Some(uid) = user_id {
            let mut stmt = conn.prepare(
                "SELECT id, user_id, username, client_ip, user_agent, format, status_code, ts_ms
                 FROM sub_access_logs WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![uid, limit as i64], map_sub_log)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, user_id, username, client_ip, user_agent, format, status_code, ts_ms
                 FROM sub_access_logs ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], map_sub_log)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
        }
    }

    // ------------------------------------------------------------------------
    // 节点管理与部署历史
    // ------------------------------------------------------------------------

    pub fn list_nodes(&self) -> Result<Vec<Node>> {
        let conn = self.lock();
        list_nodes_conn(&conn)
    }

    pub fn get_node(&self, id: i64) -> Result<Option<Node>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, name, public_host, group_name, mode, enabled, traffic_multiplier,
                    dubhe_bin, dubhe_config_path, dubhe_api_addr, dubhe_api_token, dubhe_pid_file,
                    agent_url, agent_token, agent_ca_cert, online, last_seen_ms, last_error,
                    active_deployment_id, active_revision, last_business_hash, last_apply_result,
                    active_connections, total_uplink, total_downlink, created_at_ms,
                    extra_config_json,
                    quota_bytes, used_uplink, used_downlink, reset_day, last_reset_ym
             FROM nodes WHERE id = ?1",
            params![id],
            map_node,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn create_node(&self, req: CreateNodeRequest) -> Result<Node> {
        let name = req.name.trim();
        let host = req.public_host.trim();
        if name.is_empty() || host.is_empty() {
            bail!("节点名称和公网地址不得为空");
        }
        let api_token = if req.dubhe_api_token.trim().is_empty() {
            generate_secret_token(24)
        } else {
            req.dubhe_api_token.trim().to_owned()
        };
        if api_token.len() < 16 {
            bail!("dubhe Admin API token 长度不得少于 16 字节");
        }
        if req.mode == NodeMode::Agent
            && req
                .agent_url
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            bail!("Agent 模式节点必须填写 agent_url");
        }
        let multiplier = normalize_multiplier(req.traffic_multiplier)?;
        let quota_bytes = req.quota_bytes.unwrap_or(0).max(0);
        let reset_day = req.reset_day.flatten();
        if let Some(day) = reset_day
            && !(1..=28).contains(&day)
        {
            bail!("节点自动重置日必须在 1..=28 之间");
        }
        let now = Timestamp::now();
        let now_ms = now.as_millisecond();
        let last_reset_ym = initial_reset_ym_for_day(reset_day, now);
        let group = if req.group_name.trim().is_empty() {
            "default".to_owned()
        } else {
            req.group_name.trim().to_owned()
        };
        let extra_json = serde_json::to_string(&req.extra_config.unwrap_or_default())?;
        let id = {
            let conn = self.lock();
            conn.execute(
                "INSERT INTO nodes (
                    name, public_host, group_name, mode, enabled, traffic_multiplier,
                    dubhe_bin, dubhe_config_path, dubhe_api_addr, dubhe_api_token, dubhe_pid_file,
                    agent_url, agent_token, agent_ca_cert, created_at_ms, extra_config_json,
                    quota_bytes, reset_day, last_reset_ym
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                params![
                    name,
                    host,
                    group,
                    req.mode.as_str(),
                    i64::from(req.enabled),
                    multiplier,
                    req.dubhe_bin.trim(),
                    req.dubhe_config_path.trim(),
                    req.dubhe_api_addr.trim(),
                    api_token,
                    req.dubhe_pid_file
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    req.agent_url
                        .as_deref()
                        .map(|s| s.trim().trim_end_matches('/'))
                        .filter(|s| !s.is_empty()),
                    req.agent_token
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    req.agent_ca_cert
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    now_ms,
                    extra_json,
                    quota_bytes,
                    reset_day.map(i64::from),
                    last_reset_ym,
                ],
            )
            .context("创建节点失败（名称可能重复）")?;
            conn.last_insert_rowid()
        };
        let _ = self.record_event(
            "info",
            "node",
            &format!("新增节点 {name} ({host}, 倍率 {multiplier:.2}x)"),
        );
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点刚写入但读取失败"))
    }

    pub fn update_node(&self, id: i64, req: CreateNodeRequest) -> Result<Node> {
        let existing = self
            .get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))?;
        let name = req.name.trim();
        let host = req.public_host.trim();
        if name.is_empty() || host.is_empty() {
            bail!("节点名称与公网地址不能为空");
        }
        let agent_url = req
            .agent_url
            .as_deref()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty());
        if req.mode == NodeMode::Agent && agent_url.is_none() {
            bail!("Agent 模式必须填写 agent_url");
        }
        let api_token = if req.dubhe_api_token.trim().is_empty() {
            existing.dubhe_api_token
        } else {
            req.dubhe_api_token.trim().to_owned()
        };
        if api_token.len() < 16 {
            bail!("dubhe Admin API token 长度不得少于 16 字节");
        }
        let agent_token = match req
            .agent_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tok) => Some(tok.to_owned()),
            None => existing.agent_token,
        };
        let multiplier = normalize_multiplier(req.traffic_multiplier)?;
        let quota_bytes = req
            .quota_bytes
            .map(|q| q.max(0))
            .unwrap_or(existing.quota_bytes);
        let reset_day = match req.reset_day {
            Some(day_opt) => {
                if let Some(day) = day_opt
                    && !(1..=28).contains(&day)
                {
                    bail!("节点自动重置日必须在 1..=28 之间");
                }
                day_opt
            }
            None => existing.reset_day,
        };
        let last_reset_ym = if reset_day != existing.reset_day {
            initial_reset_ym_for_day(reset_day, Timestamp::now()).or(existing.last_reset_ym)
        } else {
            existing.last_reset_ym
        };
        let group = if req.group_name.trim().is_empty() {
            "default".to_owned()
        } else {
            req.group_name.trim().to_owned()
        };
        let extra_config = req.extra_config.unwrap_or(existing.extra_config);
        let extra_json = serde_json::to_string(&extra_config)?;
        {
            let conn = self.lock();
            conn.execute(
                "UPDATE nodes SET
                    name = ?1, public_host = ?2, group_name = ?3, mode = ?4, enabled = ?5,
                    traffic_multiplier = ?6, dubhe_bin = ?7, dubhe_config_path = ?8,
                    dubhe_api_addr = ?9, dubhe_api_token = ?10, dubhe_pid_file = ?11,
                    agent_url = ?12, agent_token = ?13, agent_ca_cert = ?14,
                    extra_config_json = ?15, quota_bytes = ?16, reset_day = ?17,
                    last_reset_ym = ?18
                 WHERE id = ?19",
                params![
                    name,
                    host,
                    group,
                    req.mode.as_str(),
                    i64::from(req.enabled),
                    multiplier,
                    req.dubhe_bin.trim(),
                    req.dubhe_config_path.trim(),
                    req.dubhe_api_addr.trim(),
                    api_token,
                    req.dubhe_pid_file
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    agent_url,
                    agent_token,
                    req.agent_ca_cert
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    extra_json,
                    quota_bytes,
                    reset_day.map(i64::from),
                    last_reset_ym,
                    id,
                ],
            )?;
        }
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))
    }

    /// 手动清零单个节点的本账期已用流量（立即解除节点超额熔断）。
    pub fn reset_node_traffic(&self, id: i64) -> Result<Node> {
        let node = self
            .get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))?;
        self.lock().execute(
            "UPDATE nodes SET used_uplink = 0, used_downlink = 0 WHERE id = ?1",
            params![id],
        )?;
        let _ = self.record_event(
            "info",
            "billing",
            &format!("手动清零节点 {} 本账期流量", node.name),
        );
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))
    }

    /// 独立更新节点级高级 Dubhe 配置（出站链/路由/DNS/嗅探/限额/后台服务/Geo）。
    pub fn update_node_extra_config(&self, id: i64, extras: NodeExtraConfig) -> Result<Node> {
        let existing = self
            .get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))?;
        let extra_json = serde_json::to_string(&extras)?;
        {
            let conn = self.lock();
            conn.execute(
                "UPDATE nodes SET extra_config_json = ?1 WHERE id = ?2",
                params![extra_json, id],
            )?;
        }
        let _ = self.record_event(
            "info",
            "node",
            &format!(
                "更新节点 {} 高级 Dubhe 配置（路由/出站/DNS/服务）",
                existing.name
            ),
        );
        self.get_node(id)?
            .ok_or_else(|| anyhow::anyhow!("节点不存在: {id}"))
    }

    pub fn delete_node(&self, id: i64) -> Result<bool> {
        let name = self.get_node(id)?.map(|n| n.name);
        let changed = self
            .lock()
            .execute("DELETE FROM nodes WHERE id = ?1", params![id])?;
        if changed > 0
            && let Some(name) = name
        {
            let _ = self.record_event("warn", "node", &format!("删除节点 {name}"));
        }
        Ok(changed > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_node_runtime(
        &self,
        id: i64,
        online: bool,
        last_error: Option<&str>,
        active_deployment_id: Option<&str>,
        active_revision: Option<i64>,
        last_apply_result: Option<&str>,
        active_connections: Option<i64>,
        total_uplink: Option<i64>,
        total_downlink: Option<i64>,
    ) -> Result<()> {
        let now_ms = Timestamp::now().as_millisecond();
        let conn = self.lock();
        conn.execute(
            "UPDATE nodes SET
                online = ?1,
                last_seen_ms = CASE WHEN ?1 = 1 THEN ?2 ELSE last_seen_ms END,
                last_error = ?3,
                active_deployment_id = COALESCE(?4, active_deployment_id),
                active_revision = COALESCE(?5, active_revision),
                last_apply_result = COALESCE(?6, last_apply_result),
                active_connections = COALESCE(?7, active_connections),
                total_uplink = COALESCE(?8, total_uplink),
                total_downlink = COALESCE(?9, total_downlink)
             WHERE id = ?10",
            params![
                i64::from(online),
                now_ms,
                last_error,
                active_deployment_id,
                active_revision,
                last_apply_result,
                active_connections,
                total_uplink,
                total_downlink,
                id,
            ],
        )?;
        Ok(())
    }

    pub fn set_node_applied_hash(
        &self,
        id: i64,
        business_hash: &str,
        deployment_id: &str,
        apply_result: &str,
    ) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE nodes SET last_business_hash = ?1, active_deployment_id = ?2, last_apply_result = ?3, last_error = NULL WHERE id = ?4",
            params![business_hash, deployment_id, apply_result, id],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_node_deployment(
        &self,
        node_id: i64,
        deployment_id: &str,
        business_hash: &str,
        mode: &str,
        result: &str,
        active_users: usize,
        config_json: &str,
        message: &str,
    ) -> Result<()> {
        let now_ms = Timestamp::now().as_millisecond();
        let conn = self.lock();
        conn.execute(
            "INSERT INTO node_deployments (
                node_id, deployment_id, business_hash, mode, result, active_users, config_json, message, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                node_id,
                deployment_id,
                business_hash,
                mode,
                result,
                active_users as i64,
                config_json,
                message,
                now_ms,
            ],
        )?;
        // 每个节点保留最近 30 份完整部署快照供一键回滚。
        conn.execute(
            "DELETE FROM node_deployments WHERE node_id = ?1 AND id NOT IN (
                SELECT id FROM node_deployments WHERE node_id = ?1 ORDER BY id DESC LIMIT 30
             )",
            params![node_id],
        )?;
        Ok(())
    }

    pub fn list_node_deployments(&self, node_id: i64, limit: usize) -> Result<Vec<NodeDeployment>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, node_id, deployment_id, business_hash, mode, result, active_users, config_json, message, created_at_ms
             FROM node_deployments WHERE node_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![node_id, limit as i64], map_deployment)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn get_node_deployment(
        &self,
        node_id: i64,
        deployment_id: &str,
    ) -> Result<Option<NodeDeployment>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, node_id, deployment_id, business_hash, mode, result, active_users, config_json, message, created_at_ms
             FROM node_deployments WHERE node_id = ?1 AND deployment_id = ?2 ORDER BY id DESC LIMIT 1",
            params![node_id, deployment_id],
            map_deployment,
        )
        .optional()
        .map_err(Into::into)
    }

    // ------------------------------------------------------------------------
    // 入站管理
    // ------------------------------------------------------------------------

    pub fn list_inbounds(&self, node_id: Option<i64>) -> Result<Vec<Inbound>> {
        let conn = self.lock();
        list_inbounds_conn(&conn, node_id)
    }

    pub fn get_inbound(&self, id: i64) -> Result<Option<Inbound>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, node_id, tag, protocol, listen_ip, listen_port, public_port, enabled, params_json, created_at_ms
             FROM inbounds WHERE id = ?1",
            params![id],
            map_inbound,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn create_inbound(&self, mut req: CreateInboundRequest) -> Result<Inbound> {
        let tag = req.tag.trim().to_owned();
        if tag.is_empty() {
            bail!("入站 tag 不得为空");
        }
        if req.listen_port == 0 {
            bail!("入站监听端口不得为 0");
        }
        autofill_inbound_params(req.protocol, &mut req.params)?;
        let params_json = serde_json::to_string(&req.params)?;
        let now_ms = Timestamp::now().as_millisecond();
        let id = {
            let conn = self.lock();
            conn.execute(
                "INSERT INTO inbounds (node_id, tag, protocol, listen_ip, listen_port, public_port, enabled, params_json, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    req.node_id,
                    tag,
                    req.protocol.as_str(),
                    req.listen_ip.trim(),
                    i64::from(req.listen_port),
                    req.public_port.map(i64::from),
                    i64::from(req.enabled),
                    params_json,
                    now_ms,
                ],
            )
            .context("创建入站失败（节点不存在或同节点 tag 重复）")?;
            conn.last_insert_rowid()
        };
        let _ = self.record_event(
            "info",
            "inbound",
            &format!(
                "新增入站 {tag} ({}, port {})",
                req.protocol.label(),
                req.listen_port
            ),
        );
        self.get_inbound(id)?
            .ok_or_else(|| anyhow::anyhow!("入站刚写入但读取失败"))
    }

    pub fn update_inbound(&self, id: i64, mut req: CreateInboundRequest) -> Result<Inbound> {
        let tag = req.tag.trim();
        if tag.is_empty() {
            bail!("入站 tag 不能为空");
        }
        if req.listen_port == 0 {
            bail!("监听端口不能为 0");
        }
        autofill_inbound_params(req.protocol, &mut req.params)?;
        let params_json = serde_json::to_string(&req.params)?;
        {
            let conn = self.lock();
            conn.execute(
                "UPDATE inbounds SET node_id = ?1, tag = ?2, protocol = ?3, listen_ip = ?4,
                    listen_port = ?5, public_port = ?6, enabled = ?7, params_json = ?8
                 WHERE id = ?9",
                params![
                    req.node_id,
                    tag,
                    req.protocol.as_str(),
                    req.listen_ip.trim(),
                    i64::from(req.listen_port),
                    req.public_port.map(i64::from),
                    i64::from(req.enabled),
                    params_json,
                    id,
                ],
            )?;
        }
        self.get_inbound(id)?
            .ok_or_else(|| anyhow::anyhow!("入站不存在: {id}"))
    }

    pub fn toggle_inbound(&self, id: i64) -> Result<Inbound> {
        let mut inbound = self
            .get_inbound(id)?
            .ok_or_else(|| anyhow::anyhow!("入站不存在: {id}"))?;
        inbound.enabled = !inbound.enabled;
        self.lock().execute(
            "UPDATE inbounds SET enabled = ?1 WHERE id = ?2",
            params![i64::from(inbound.enabled), id],
        )?;
        Ok(inbound)
    }

    /// 对支持 ECH 的入站执行平滑密钥轮换：当前活跃密钥移入 `previous_keys`，生成新活跃密钥。
    pub fn rotate_inbound_ech(
        &self,
        id: i64,
        public_name_override: Option<&str>,
        now_ms: i64,
    ) -> Result<Inbound> {
        let mut inbound = self
            .get_inbound(id)?
            .ok_or_else(|| anyhow::anyhow!("入站不存在: {id}"))?;
        if !inbound.protocol.supports_ech() {
            anyhow::bail!(
                "入站 {} ({}) 不支持 TLS ECH",
                inbound.tag,
                inbound.protocol.label()
            );
        }
        let pub_name = public_name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                inbound
                    .params
                    .ech_public_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("cloudflare-ech.com")
            .to_owned();

        let prev_id = inbound
            .params
            .ech_config
            .as_deref()
            .and_then(crate::crypto::ech_config_id_byte);

        // 若已有活跃 ECH 密钥对，将其保留为上一代平滑解密密钥。
        if let (Some(cur_cfg), Some(cur_priv)) = (
            inbound
                .params
                .ech_config
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            inbound
                .params
                .ech_private_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            inbound.params.ech_previous_config = Some(cur_cfg.to_owned());
            inbound.params.ech_previous_private_key = Some(cur_priv.to_owned());
        }

        // 尽量避免与上一代密钥 config_id 相同，确保客户端快速命中对应解密器。
        let mut kp = crate::crypto::generate_ech_keypair(&pub_name)?;
        if let Some(old_id) = prev_id {
            for _ in 0..8 {
                if kp.config_id != old_id {
                    break;
                }
                kp = crate::crypto::generate_ech_keypair(&pub_name)?;
            }
        }
        inbound.params.ech_public_name = Some(pub_name.clone());
        inbound.params.ech_config = Some(kp.config_base64);
        inbound.params.ech_private_key = Some(kp.private_key_base64);
        inbound.params.ech_rotated_at_ms = Some(now_ms);

        let params_json = serde_json::to_string(&inbound.params)?;
        self.lock().execute(
            "UPDATE inbounds SET params_json = ?1 WHERE id = ?2",
            params![params_json, id],
        )?;
        let _ = self.record_event(
            "info",
            "ech",
            &format!(
                "入站 {} 已平滑轮换 ECH 密钥 (public_name={}, config_id={}, previous={})",
                inbound.tag,
                pub_name,
                kp.config_id,
                inbound.params.ech_previous_config.is_some()
            ),
        );
        Ok(inbound)
    }

    /// 扫描所有配置了 `ech_rotate_days > 0` 的启用入站，到期时自动执行平滑轮换。
    pub fn run_ech_auto_rotations(&self, now_ms: i64) -> Result<usize> {
        let inbounds = self.list_inbounds(None)?;
        let mut rotated = 0usize;
        for ib in inbounds {
            if !ib.enabled || !ib.protocol.supports_ech() {
                continue;
            }
            let Some(days) = ib.params.ech_rotate_days.filter(|d| *d > 0) else {
                continue;
            };
            let has_active = ib
                .params
                .ech_config
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && ib
                    .params
                    .ech_private_key
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
            if !has_active {
                continue;
            }
            let Some(last_rotated) = ib.params.ech_rotated_at_ms else {
                // 首次启用自动轮换：写入基准时间戳，不立即打断当前密钥。
                let mut params = ib.params.clone();
                params.ech_rotated_at_ms = Some(now_ms);
                let params_json = serde_json::to_string(&params)?;
                let _ = self.lock().execute(
                    "UPDATE inbounds SET params_json = ?1 WHERE id = ?2",
                    params![params_json, ib.id],
                );
                continue;
            };
            let period_ms = i64::from(days).saturating_mul(86_400_000);
            if now_ms.saturating_sub(last_rotated) >= period_ms {
                self.rotate_inbound_ech(ib.id, None, now_ms)?;
                rotated += 1;
            }
        }
        Ok(rotated)
    }

    pub fn delete_inbound(&self, id: i64) -> Result<bool> {
        let tag = self.get_inbound(id)?.map(|i| i.tag);
        let changed = self
            .lock()
            .execute("DELETE FROM inbounds WHERE id = ?1", params![id])?;
        if changed > 0
            && let Some(tag) = tag
        {
            let _ = self.record_event("warn", "inbound", &format!("删除入站 {tag}"));
        }
        Ok(changed > 0)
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
        let expires = req.expires_at_ms.filter(|v| *v > 0);
        let quota = req.quota_bytes.max(0);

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
            user.quota_bytes = quota.max(0);
        }
        if let Some(expires) = req.expires_at_ms {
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

    // ------------------------------------------------------------------------
    // 跨重启不丢账增量流量记账（含节点流量倍率）、每日趋势分析与月度重置
    // ------------------------------------------------------------------------

    /// 摄取某个节点的 `GET /stats/users` 快照，按节点 `traffic_multiplier` 计算计费增量并入账。
    pub fn ingest_user_stats(&self, node_id: i64, stats: &[DubheUserStat]) -> Result<(i64, i64)> {
        let now = Timestamp::now();
        let now_ms = now.as_millisecond();
        let day = now.to_zoned(TimeZone::UTC).date().to_string();
        let mut conn = self.lock();
        let tx = conn.transaction()?;

        let multiplier: f64 = tx
            .query_row(
                "SELECT traffic_multiplier FROM nodes WHERE id = ?1",
                params![node_id],
                |row| row.get::<_, f64>(0),
            )
            .optional()?
            .unwrap_or(1.0_f64)
            .clamp(0.0, 100.0);

        let mut total_up = 0i64;
        let mut total_down = 0i64;

        for item in stats {
            let user_id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM users WHERE username = ?1",
                    params![item.user],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(user_id) = user_id else {
                continue;
            };

            let prev: Option<(i64, i64, i64)> = tx
                .query_row(
                    "SELECT last_since_ms, last_uplink, last_downlink
                     FROM traffic_cursors
                     WHERE node_id = ?1 AND inbound_tag = ?2 AND username = ?3",
                    params![node_id, item.inbound, item.user],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;

            let cur_since = item.since_ms as i64;
            let cur_up = item.uplink as i64;
            let cur_down = item.downlink as i64;

            let (raw_up, raw_down) = match prev {
                Some((prev_since, prev_up, prev_down))
                    if prev_since == cur_since && cur_up >= prev_up && cur_down >= prev_down =>
                {
                    (cur_up - prev_up, cur_down - prev_down)
                }
                _ => (cur_up, cur_down),
            };

            tx.execute(
                "INSERT INTO traffic_cursors (node_id, inbound_tag, username, last_since_ms, last_uplink, last_downlink, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(node_id, inbound_tag, username) DO UPDATE SET
                    last_since_ms = excluded.last_since_ms,
                    last_uplink   = excluded.last_uplink,
                    last_downlink = excluded.last_downlink,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    node_id,
                    item.inbound,
                    item.user,
                    cur_since,
                    cur_up,
                    cur_down,
                    now_ms
                ],
            )?;

            let billed_up = ((raw_up as f64) * multiplier).round() as i64;
            let billed_down = ((raw_down as f64) * multiplier).round() as i64;

            if billed_up > 0 || billed_down > 0 {
                tx.execute(
                    "UPDATE users SET used_uplink = used_uplink + ?1, used_downlink = used_downlink + ?2, updated_at_ms = ?3 WHERE id = ?4",
                    params![billed_up, billed_down, now_ms, user_id],
                )?;
                tx.execute(
                    "INSERT INTO traffic_daily (day, user_id, node_id, uplink, downlink)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(day, user_id, node_id) DO UPDATE SET
                        uplink   = uplink + excluded.uplink,
                        downlink = downlink + excluded.downlink",
                    params![day, user_id, node_id, billed_up, billed_down],
                )?;
                total_up = total_up.saturating_add(billed_up);
                total_down = total_down.saturating_add(billed_down);
            }
        }

        let mut node_tripped: Option<(String, Option<i64>)> = None;
        if total_up > 0 || total_down > 0 {
            let before: Option<(String, i64, i64, i64, Option<i64>)> = tx
                .query_row(
                    "SELECT name, quota_bytes, used_uplink, used_downlink, reset_day FROM nodes WHERE id = ?1",
                    params![node_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
                )
                .optional()?;
            tx.execute(
                "UPDATE nodes SET used_uplink = used_uplink + ?1, used_downlink = used_downlink + ?2 WHERE id = ?3",
                params![total_up, total_down, node_id],
            )?;
            if let Some((nname, nquota, prev_u, prev_d, rday)) = before {
                let prev_total = prev_u.saturating_add(prev_d);
                let next_total = prev_total
                    .saturating_add(total_up)
                    .saturating_add(total_down);
                if nquota > 0 && prev_total < nquota && next_total >= nquota {
                    node_tripped = Some((nname, rday));
                }
            }
        }

        tx.commit()?;
        drop(conn);
        if let Some((nname, rday)) = node_tripped {
            let hint = rday
                .map(|d| format!("，将于每月 {d} 日自动重置恢复"))
                .unwrap_or_default();
            let _ = self.record_event(
                "warn",
                "billing",
                &format!("节点 {nname} 已达当月流量上限，已自动熔断（不影响其他节点{hint}）"),
            );
        }
        Ok((total_up, total_down))
    }

    /// 返回最近 `days` 天（含今日，无流量日期自动补 0）的每日流量序列。
    pub fn daily_traffic_series(
        &self,
        days: usize,
        user_id: Option<i64>,
    ) -> Result<Vec<DailyTrafficPoint>> {
        let count = days.clamp(1, 90);
        let today = Timestamp::now().to_zoned(TimeZone::UTC).date();
        let start = today
            .checked_sub(Span::new().days((count - 1) as i64))
            .unwrap_or(today);
        let start_str = start.to_string();

        let conn = self.lock();
        let mut by_day: HashMap<String, (i64, i64)> = HashMap::new();
        if let Some(uid) = user_id {
            let mut stmt = conn.prepare(
                "SELECT day, SUM(uplink), SUM(downlink) FROM traffic_daily
                 WHERE user_id = ?1 AND day >= ?2 GROUP BY day",
            )?;
            let rows = stmt.query_map(params![uid, start_str], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for r in rows {
                let (d, u, dn) = r?;
                by_day.insert(d, (u, dn));
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT day, SUM(uplink), SUM(downlink) FROM traffic_daily
                 WHERE day >= ?1 GROUP BY day",
            )?;
            let rows = stmt.query_map(params![start_str], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for r in rows {
                let (d, u, dn) = r?;
                by_day.insert(d, (u, dn));
            }
        }

        let mut out = Vec::with_capacity(count);
        for offset in 0..count {
            let d = start
                .checked_add(Span::new().days(offset as i64))
                .unwrap_or(start)
                .to_string();
            let (up, dn) = by_day.get(&d).copied().unwrap_or((0, 0));
            out.push(DailyTrafficPoint {
                day: d,
                uplink: up,
                downlink: dn,
            });
        }
        Ok(out)
    }

    /// 检查所有配置了 `reset_day` 的用户与节点，若已到达本月重置日则自动归零已用流量。
    pub fn run_billing_resets(&self, now: Timestamp) -> Result<usize> {
        let users = self.list_users()?;
        let nodes = self.list_nodes()?;
        let mut reset_users = Vec::new();
        let mut reset_nodes = Vec::new();
        let now_ms = now.as_millisecond();
        {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            for user in &users {
                if let Some(ym) = user.should_auto_reset(now) {
                    tx.execute(
                        "UPDATE users SET used_uplink = 0, used_downlink = 0, last_reset_ym = ?1, updated_at_ms = ?2 WHERE id = ?3",
                        params![ym, now_ms, user.id],
                    )?;
                    reset_users.push((user.username.clone(), ym));
                }
            }
            for node in &nodes {
                if let Some(ym) = node.should_auto_reset(now) {
                    tx.execute(
                        "UPDATE nodes SET used_uplink = 0, used_downlink = 0, last_reset_ym = ?1 WHERE id = ?2",
                        params![ym, node.id],
                    )?;
                    reset_nodes.push((node.name.clone(), ym));
                }
            }
            tx.commit()?;
        }
        for (name, ym) in &reset_users {
            let _ = self.record_event(
                "info",
                "billing",
                &format!("月度账期重置({ym})：已清零用户 {name} 流量"),
            );
        }
        for (name, ym) in &reset_nodes {
            let _ = self.record_event(
                "info",
                "billing",
                &format!("节点月度账期重置({ym})：已清零节点 {name} 流量并恢复服务"),
            );
        }
        Ok(reset_users.len() + reset_nodes.len())
    }
}

fn initial_reset_ym_for_day(reset_day: Option<u8>, now: Timestamp) -> Option<String> {
    let day = reset_day?;
    if !(1..=28).contains(&day) {
        return None;
    }
    let dt = now.to_zoned(TimeZone::UTC);
    if dt.day() >= day as i8 {
        Some(format!("{:04}-{:02}", dt.year(), dt.month()))
    } else {
        None
    }
}

fn ensure_column(tx: &rusqlite::Transaction<'_>, table: &str, col: &str, spec: &str) -> Result<()> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let exists = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .filter_map(std::result::Result::ok)
        .any(|name| name == col);
    if !exists {
        tx.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {spec}"), [])?;
    }
    Ok(())
}

fn normalize_multiplier(raw: f64) -> Result<f64> {
    if !raw.is_finite() || raw < 0.0 || raw > 100.0 {
        bail!("节点流量倍率必须在 0.0..=100.0 之间，收到: {raw}");
    }
    Ok(raw)
}

fn autofill_inbound_params(protocol: InboundProtocol, params: &mut InboundParams) -> Result<()> {
    match protocol {
        InboundProtocol::VlessReality => {
            if params
                .reality_private_key
                .as_deref()
                .unwrap_or("")
                .is_empty()
            {
                let (priv_k, pub_k) = crate::crypto::generate_reality_keypair();
                params.reality_private_key = Some(priv_k);
                params.reality_public_key = Some(pub_k);
            }
            if params.reality_short_id.as_deref().unwrap_or("").is_empty() {
                params.reality_short_id = Some(crate::crypto::generate_short_id(8));
            }
            if crate::reality_probe::is_auto_target(params.reality_target.as_deref()) {
                params.reality_target = Some(crate::reality_probe::fallback_diverse_target(&[]));
            }
            if params.reality_target_port.is_none() {
                params.reality_target_port = Some(443);
            }
            if crate::reality_probe::is_auto_target(params.reality_server_name.as_deref()) {
                params.reality_server_name = params.reality_target.clone();
            }
            if params.vless_flow.is_none() {
                params.vless_flow = Some("xtls-rprx-vision".to_owned());
            }
        }
        InboundProtocol::Shadowsocks => {
            let method = params
                .ss_method
                .get_or_insert_with(|| "2022-blake3-aes-128-gcm".to_owned())
                .clone();
            if params
                .ss_server_password
                .as_deref()
                .unwrap_or("")
                .is_empty()
            {
                let bytes = if method.contains("256") || method.contains("chacha20") {
                    32
                } else {
                    16
                };
                params.ss_server_password = Some(generate_ss2022_psk(bytes));
            }
        }
        InboundProtocol::Wireguard => {
            if params.wg_private_key.as_deref().unwrap_or("").is_empty() {
                let (priv_k, pub_k) = generate_wireguard_keypair();
                params.wg_private_key = Some(priv_k);
                params.wg_public_key = Some(pub_k);
            } else if params.wg_public_key.as_deref().unwrap_or("").is_empty()
                && let Some(priv_k) = params.wg_private_key.as_deref()
            {
                params.wg_public_key = Some(crate::crypto::wireguard_public_from_private(priv_k)?);
            }
            if params.wg_subnet.as_deref().unwrap_or("").is_empty() {
                params.wg_subnet = Some("10.88.0.1/24".to_owned());
            }
            if params.wg_mtu.is_none() {
                params.wg_mtu = Some(1420);
            }
        }
        InboundProtocol::VmessWs if params.ws_path.as_deref().unwrap_or("").is_empty() => {
            params.ws_path = Some("/ws".to_owned());
        }
        InboundProtocol::Tuic
            if params
                .congestion_control
                .as_deref()
                .unwrap_or("")
                .is_empty() =>
        {
            params.congestion_control = Some("bbr".to_owned());
        }
        InboundProtocol::Nw3 => {
            if params.nw3_key.as_deref().unwrap_or("").is_empty() {
                params.nw3_key = Some(generate_nw3_key());
            }
            if params.nw3_morph.is_none() {
                params.nw3_morph = Some(true);
            }
            // 默认使用 full + chacha，确保与 Anywhere 客户端及 Nowhere 3.5/3.6 均兼容；
            // 高级用户可显式设为 core / aes。
            if params.nw3_grade.as_deref().unwrap_or("").is_empty() {
                params.nw3_grade = Some("full".to_owned());
            }
            if params.nw3_cipher.as_deref().unwrap_or("").is_empty() {
                params.nw3_cipher = Some("chacha".to_owned());
            }
            if params.nw3_out.as_deref().unwrap_or("").is_empty() {
                params.nw3_out = Some("direct".to_owned());
            }
        }
        InboundProtocol::Snell => {
            if params.snell_version.is_none() {
                params.snell_version = Some(6);
            }
            if params.snell_psk.as_deref().unwrap_or("").is_empty() {
                params.snell_psk = Some(generate_snell_psk());
            }
        }
        InboundProtocol::ShadowTls => {
            if crate::reality_probe::is_auto_target(params.shadowtls_handshake_server.as_deref()) {
                params.shadowtls_handshake_server =
                    Some(crate::reality_probe::fallback_diverse_target(&[]));
            }
            if params.shadowtls_handshake_port.is_none() {
                params.shadowtls_handshake_port = Some(443);
            }
        }
        InboundProtocol::DokodemoDoor => {
            if params.dokodemo_address.as_deref().unwrap_or("").is_empty() {
                params.dokodemo_address = Some("127.0.0.1".to_owned());
            }
            if params.dokodemo_port.is_none() {
                params.dokodemo_port = Some(53);
            }
            if params.dokodemo_network.as_deref().unwrap_or("").is_empty() {
                params.dokodemo_network = Some("tcp,udp".to_owned());
            }
        }
        InboundProtocol::Sudoku => {
            if params.sudoku_key.as_deref().unwrap_or("").trim().is_empty() {
                params.sudoku_key = Some(generate_sudoku_key());
            }
            if params
                .sudoku_aead
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                params.sudoku_aead = Some("chacha20-poly1305".to_owned());
            }
            if params
                .sudoku_table_type
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                params.sudoku_table_type = Some("prefer_entropy".to_owned());
            }
            if params
                .sudoku_httpmask_mode
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                params.sudoku_httpmask_mode = Some("legacy".to_owned());
            }
        }
        _ => {}
    }
    // 若用户显式填写了 ech_public_name 且未手工提供 ECH 密钥对，自动生成标准 X25519 ECH 密钥对。
    if protocol.supports_ech()
        && let Some(pub_name) = params
            .ech_public_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && (params.ech_config.as_deref().unwrap_or("").trim().is_empty()
            || params
                .ech_private_key
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty())
    {
        let kp = crate::crypto::generate_ech_keypair(pub_name)?;
        params.ech_config = Some(kp.config_base64);
        params.ech_private_key = Some(kp.private_key_base64);
        if params.ech_rotated_at_ms.is_none() {
            params.ech_rotated_at_ms = Some(Timestamp::now().as_millisecond());
        }
    }
    Ok(())
}

fn map_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<Node> {
    let mode_raw: String = row.get(4)?;
    let mode = NodeMode::parse(&mode_raw).unwrap_or(NodeMode::Local);
    let extra_raw: String = row.get(26)?;
    let extra_config: NodeExtraConfig = serde_json::from_str(&extra_raw).unwrap_or_default();
    Ok(Node {
        id: row.get(0)?,
        name: row.get(1)?,
        public_host: row.get(2)?,
        group_name: row.get(3)?,
        mode,
        enabled: row.get::<_, i64>(5)? != 0,
        traffic_multiplier: row.get(6)?,
        dubhe_bin: row.get(7)?,
        dubhe_config_path: row.get(8)?,
        dubhe_api_addr: row.get(9)?,
        dubhe_api_token: row.get(10)?,
        dubhe_pid_file: row.get(11)?,
        agent_url: row.get(12)?,
        agent_token: row.get(13)?,
        agent_ca_cert: row.get(14)?,
        extra_config,
        online: row.get::<_, i64>(15)? != 0,
        last_seen_ms: row.get(16)?,
        last_error: row.get(17)?,
        active_deployment_id: row.get(18)?,
        active_revision: row.get(19)?,
        last_business_hash: row.get(20)?,
        last_apply_result: row.get(21)?,
        active_connections: row.get(22)?,
        total_uplink: row.get(23)?,
        total_downlink: row.get(24)?,
        created_at_ms: row.get(25)?,
        quota_bytes: row.get(27)?,
        used_uplink: row.get(28)?,
        used_downlink: row.get(29)?,
        reset_day: row.get::<_, Option<i64>>(30)?.map(|v| v as u8),
        last_reset_ym: row.get(31)?,
    })
}

fn map_inbound(row: &rusqlite::Row<'_>) -> rusqlite::Result<Inbound> {
    let proto_raw: String = row.get(3)?;
    let protocol = InboundProtocol::parse(&proto_raw).unwrap_or(InboundProtocol::VlessReality);
    let params_raw: String = row.get(8)?;
    let params: InboundParams = serde_json::from_str(&params_raw).unwrap_or_default();
    Ok(Inbound {
        id: row.get(0)?,
        node_id: row.get(1)?,
        tag: row.get(2)?,
        protocol,
        listen_ip: row.get(4)?,
        listen_port: row.get::<_, i64>(5)? as u16,
        public_port: row.get::<_, Option<i64>>(6)?.map(|p| p as u16),
        enabled: row.get::<_, i64>(7)? != 0,
        params,
        created_at_ms: row.get(9)?,
    })
}

fn map_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    let groups_raw: String = row.get(11)?;
    let allowed_groups: Vec<String> = serde_json::from_str(&groups_raw).unwrap_or_default();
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
        reset_day: row.get::<_, Option<i64>>(16)?.map(|d| d as u8),
        last_reset_ym: row.get(17)?,
        last_sub_pull_ms: row.get(18)?,
        last_sub_ip: row.get(19)?,
        last_sub_ua: row.get(20)?,
        sub_pull_count: row.get(21)?,
        created_at_ms: row.get(22)?,
        updated_at_ms: row.get(23)?,
    })
}

fn map_deployment(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeDeployment> {
    Ok(NodeDeployment {
        id: row.get(0)?,
        node_id: row.get(1)?,
        deployment_id: row.get(2)?,
        business_hash: row.get(3)?,
        mode: row.get(4)?,
        result: row.get(5)?,
        active_users: row.get(6)?,
        config_json: row.get(7)?,
        message: row.get(8)?,
        created_at_ms: row.get(9)?,
    })
}

fn map_sub_log(row: &rusqlite::Row<'_>) -> rusqlite::Result<SubAccessLog> {
    Ok(SubAccessLog {
        id: row.get(0)?,
        user_id: row.get(1)?,
        username: row.get(2)?,
        client_ip: row.get(3)?,
        user_agent: row.get(4)?,
        format: row.get(5)?,
        status_code: row.get::<_, i64>(6)? as u16,
        ts_ms: row.get(7)?,
    })
}

fn get_settings_conn(conn: &Connection) -> Result<AppSettings> {
    let mut settings = AppSettings::default();
    let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for item in rows {
        let (k, v) = item?;
        match k.as_str() {
            "sub_base_url" => settings.sub_base_url = v,
            "profile_title" => settings.profile_title = v,
            "sync_interval_secs" => {
                if let Ok(parsed) = v.parse::<u64>() {
                    settings.sync_interval_secs = parsed.clamp(2, 3600);
                }
            }
            "sub_exclude_offline" => {
                settings.sub_exclude_offline = v == "true" || v == "1";
            }
            "sub_route_mode" => {
                if matches!(v.as_str(), "rule" | "global") {
                    settings.sub_route_mode = v;
                }
            }
            _ => {}
        }
    }
    Ok(settings)
}

fn list_nodes_conn(conn: &Connection) -> Result<Vec<Node>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, public_host, group_name, mode, enabled, traffic_multiplier,
                dubhe_bin, dubhe_config_path, dubhe_api_addr, dubhe_api_token, dubhe_pid_file,
                agent_url, agent_token, agent_ca_cert, online, last_seen_ms, last_error,
                active_deployment_id, active_revision, last_business_hash, last_apply_result,
                active_connections, total_uplink, total_downlink, created_at_ms,
                extra_config_json,
                quota_bytes, used_uplink, used_downlink, reset_day, last_reset_ym
         FROM nodes ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_node)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

fn list_inbounds_conn(conn: &Connection, node_id: Option<i64>) -> Result<Vec<Inbound>> {
    if let Some(nid) = node_id {
        let mut stmt = conn.prepare(
            "SELECT id, node_id, tag, protocol, listen_ip, listen_port, public_port, enabled, params_json, created_at_ms
             FROM inbounds WHERE node_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![nid], map_inbound)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, node_id, tag, protocol, listen_ip, listen_port, public_port, enabled, params_json, created_at_ms
             FROM inbounds ORDER BY node_id ASC, id ASC",
        )?;
        let rows = stmt.query_map([], map_inbound)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;
    use tempfile::TempDir;

    #[test]
    fn traffic_multiplier_restart_safety_daily_analytics_and_backup() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("main.db");
        let store = Store::open(&db_path).unwrap();

        // 倍率 2.0x 专线节点。
        let node = store
            .create_node(CreateNodeRequest {
                name: "hk-iepl".into(),
                public_host: "hk.example.com".into(),
                group_name: "HK".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 2.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/dubhe.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "0123456789abcdef0123".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let alice = store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: "vip".into(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 10_000,
                expires_at_ms: None,
                reset_day: Some(15),
            })
            .unwrap();

        // 首次 100 / 200 × 2.0x = 200 / 400。
        let (du, dd) = store
            .ingest_user_stats(
                node.id,
                &[DubheUserStat {
                    inbound: "reality".into(),
                    user: "alice".into(),
                    uplink: 100,
                    downlink: 200,
                    since_ms: 1_000,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();
        assert_eq!((du, dd), (200, 400));

        // 增长到 150 / 350 -> 原始增量 50 / 150 × 2.0x = 100 / 300。
        let (du, dd) = store
            .ingest_user_stats(
                node.id,
                &[DubheUserStat {
                    inbound: "reality".into(),
                    user: "alice".into(),
                    uplink: 150,
                    downlink: 350,
                    since_ms: 1_000,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();
        assert_eq!((du, dd), (100, 300));

        // 内核重启后归零再跑 40 / 60 × 2.0x = 80 / 120 -> 累计 380 / 820。
        let (du, dd) = store
            .ingest_user_stats(
                node.id,
                &[DubheUserStat {
                    inbound: "reality".into(),
                    user: "alice".into(),
                    uplink: 40,
                    downlink: 60,
                    since_ms: 2_000,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();
        assert_eq!((du, dd), (80, 120));

        let updated = store.get_user(alice.id).unwrap().unwrap();
        assert_eq!((updated.used_uplink, updated.used_downlink), (380, 820));

        // 7 天每日序列最后一天应等于今日计费总和。
        let series = store.daily_traffic_series(7, None).unwrap();
        assert_eq!(series.len(), 7);
        assert_eq!(series.last().unwrap().total(), 1200);

        // 在线 VACUUM INTO 备份验证。
        let bak_path = dir.path().join("backup.db");
        store.backup_to(&bak_path).unwrap();
        let reopened = Store::open(&bak_path).unwrap();
        assert_eq!(
            reopened.get_user(alice.id).unwrap().unwrap().used_total(),
            1200
        );

        // 月度自动重置幂等性（动态取下个自然月，避免依赖运行日期）。
        let today = Timestamp::now().to_zoned(TimeZone::UTC).date();
        let (next_year, next_month) = if today.month() == 12 {
            (today.year() + 1, 1)
        } else {
            (today.year(), today.month() + 1)
        };
        let d14 = date(next_year, next_month, 14)
            .at(12, 0, 0, 0)
            .to_zoned(TimeZone::UTC)
            .unwrap()
            .timestamp();
        assert_eq!(store.run_billing_resets(d14).unwrap(), 0);
        let d15 = date(next_year, next_month, 15)
            .at(0, 5, 0, 0)
            .to_zoned(TimeZone::UTC)
            .unwrap()
            .timestamp();
        assert_eq!(store.run_billing_resets(d15).unwrap(), 1);
        assert_eq!(store.get_user(alice.id).unwrap().unwrap().used_total(), 0);
        assert_eq!(store.run_billing_resets(d15).unwrap(), 0);
    }

    #[test]
    fn node_quota_circuit_breaker_and_independent_reset_days() {
        let store = Store::open_in_memory().unwrap();

        // US: 1500B / 每月 22 日重置 / 2.0x; HK: 1000B / 每月 20 日重置 / 2.0x
        let us = store
            .create_node(CreateNodeRequest {
                name: "us-aiyun".into(),
                public_host: "us.example.com".into(),
                group_name: "US".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 2.0,
                quota_bytes: Some(1_500),
                reset_day: Some(Some(22)),
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/us.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "0123456789abcdef0123".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let hk = store
            .create_node(CreateNodeRequest {
                name: "hk-vpsquan".into(),
                public_host: "hk.example.com".into(),
                group_name: "HK".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 2.0,
                quota_bytes: Some(1_000),
                reset_day: Some(Some(20)),
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/hk.json".into(),
                dubhe_api_addr: "127.0.0.1:9091".into(),
                dubhe_api_token: "0123456789abcdef0124".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        for (nid, tag, port) in [(us.id, "01", 443), (hk.id, "01", 443)] {
            store
                .create_inbound(CreateInboundRequest {
                    node_id: nid,
                    tag: tag.into(),
                    protocol: InboundProtocol::VlessReality,
                    listen_ip: "::".into(),
                    listen_port: port,
                    public_port: None,
                    enabled: true,
                    params: InboundParams::default(),
                })
                .unwrap();
        }
        let user = store
            .create_user(CreateUserRequest {
                username: "default".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 2_500,
                expires_at_ms: None,
                reset_day: Some(22),
            })
            .unwrap();

        // US 跑 200+100=300 原始字节 × 2.0x = 600B (<1500B); HK 跑 200+300=500 原始字节 × 2.0x = 1000B (==1000B 触发熔断!)
        store
            .ingest_user_stats(
                us.id,
                &[DubheUserStat {
                    inbound: "01".into(),
                    user: "default".into(),
                    uplink: 200,
                    downlink: 100,
                    since_ms: 100,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();
        store
            .ingest_user_stats(
                hk.id,
                &[DubheUserStat {
                    inbound: "01".into(),
                    user: "default".into(),
                    uplink: 200,
                    downlink: 300,
                    since_ms: 100,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();

        let us_now = store.get_node(us.id).unwrap().unwrap();
        let hk_now = store.get_node(hk.id).unwrap().unwrap();
        assert_eq!(us_now.used_total(), 600);
        assert!(!us_now.is_over_quota());
        assert_eq!(hk_now.used_total(), 1_000);
        assert!(hk_now.is_over_quota());

        // 仅 HK 触发超额熔断：编译时 HK 活跃用户为 0、US 仍保留 default；订阅仅保留 US！
        let nodes = store.list_nodes().unwrap();
        let inbounds = store.list_inbounds(None).unwrap();
        let users = store.list_users().unwrap();
        let us_compiled =
            crate::compiler::compile_node_config(&us_now, &inbounds, &users, 0).unwrap();
        let hk_compiled =
            crate::compiler::compile_node_config(&hk_now, &inbounds, &users, 0).unwrap();
        assert_eq!(us_compiled.active_usernames, vec!["default".to_owned()]);
        assert!(hk_compiled.active_usernames.is_empty());

        let eps = crate::subscription::user_endpoints(&user, &nodes, &inbounds);
        assert_eq!(eps.len(), 1);
        assert_eq!(eps[0].0.id, us.id);

        // 动态取下个自然月：20 日仅重置 HK 节点并恢复，US 与用户暂不重置！
        let today = Timestamp::now().to_zoned(TimeZone::UTC).date();
        let (next_year, next_month) = if today.month() == 12 {
            (today.year() + 1, 1)
        } else {
            (today.year(), today.month() + 1)
        };
        let d20 = date(next_year, next_month, 20)
            .at(0, 10, 0, 0)
            .to_zoned(TimeZone::UTC)
            .unwrap()
            .timestamp();
        assert_eq!(store.run_billing_resets(d20).unwrap(), 1);
        assert_eq!(store.get_node(hk.id).unwrap().unwrap().used_total(), 0);
        assert!(!store.get_node(hk.id).unwrap().unwrap().is_over_quota());
        assert_eq!(store.get_node(us.id).unwrap().unwrap().used_total(), 600);
        assert_eq!(
            store.get_user(user.id).unwrap().unwrap().used_total(),
            1_600
        );

        // 下个月 22 日重置 US 节点与 default 用户，HK 幂等不重复重置！
        let d22 = date(next_year, next_month, 22)
            .at(0, 10, 0, 0)
            .to_zoned(TimeZone::UTC)
            .unwrap()
            .timestamp();
        assert_eq!(store.run_billing_resets(d22).unwrap(), 2);
        assert_eq!(store.get_node(us.id).unwrap().unwrap().used_total(), 0);
        assert_eq!(store.get_user(user.id).unwrap().unwrap().used_total(), 0);
        assert_eq!(store.run_billing_resets(d22).unwrap(), 0);
    }

    #[test]
    fn load_subscription_context_skips_users_without_enabled_wireguard() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "jp-1".into(),
                public_host: "jp.example.com".into(),
                group_name: "JP".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: None,
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/jp.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "0123456789abcdef0123".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        store
            .create_user(CreateUserRequest {
                username: "alice".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 0,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();
        store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "reality".into(),
                protocol: InboundProtocol::VlessReality,
                listen_ip: "::".into(),
                listen_port: 443,
                public_port: None,
                enabled: true,
                params: InboundParams::default(),
            })
            .unwrap();
        let wg = store
            .create_inbound(CreateInboundRequest {
                node_id: node.id,
                tag: "wg0".into(),
                protocol: InboundProtocol::Wireguard,
                listen_ip: "0.0.0.0".into(),
                listen_port: 51820,
                public_port: None,
                enabled: false,
                params: InboundParams::default(),
            })
            .unwrap();

        let (settings, nodes, inbounds, users) = store.load_subscription_context().unwrap();
        assert_eq!(settings.sub_route_mode, "rule");
        assert_eq!(nodes.len(), 1);
        assert_eq!(inbounds.len(), 2);
        assert!(
            users.is_empty(),
            "without enabled WireGuard inbound, all_users must be skipped"
        );

        store.toggle_inbound(wg.id).unwrap();
        let (_, _, _, users_with_wg) = store.load_subscription_context().unwrap();
        assert_eq!(users_with_wg.len(), 1);
        assert_eq!(users_with_wg[0].username, "alice");
    }

    #[test]
    fn event_and_sub_log_prune_periodically_every_64_writes() {
        let store = Store::open_in_memory().unwrap();
        {
            let conn = store.lock();
            for i in 0..1005 {
                conn.execute(
                    "INSERT INTO events(ts_ms, level, category, message) VALUES (?1, 'info', 't', 'm')",
                    params![i as i64],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO sub_access_logs(user_id, username, client_ip, user_agent, format, status_code, ts_ms)
                     VALUES (NULL, 'u', '127.0.0.1', 'ua', 'clash', 200, ?1)",
                    params![i as i64],
                )
                .unwrap();
            }
        }
        // 前 63 次写入不触发裁剪
        for i in 0..63 {
            store.record_event("info", "t", &format!("e{i}")).unwrap();
            store
                .record_sub_access(None, "u", "127.0.0.1", "ua", "clash", 200)
                .unwrap();
        }
        let event_count_before: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .unwrap();
        let sub_count_before: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM sub_access_logs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(event_count_before, 1005 + 63);
        assert_eq!(sub_count_before, 1005 + 63);

        // 第 64 次写入触发裁剪至 1000 条
        store.record_event("info", "t", "trigger").unwrap();
        store
            .record_sub_access(None, "u", "127.0.0.1", "ua", "clash", 200)
            .unwrap();
        let event_count_after: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .unwrap();
        let sub_count_after: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM sub_access_logs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(event_count_after, 1000);
        assert_eq!(sub_count_after, 1000);
    }

    #[test]
    fn setting_reset_day_after_current_day_does_not_wipe_existing_usage() {
        let store = Store::open_in_memory().unwrap();
        let node = store
            .create_node(CreateNodeRequest {
                name: "jp-billing".into(),
                public_host: "jp.example.com".into(),
                group_name: "JP".into(),
                mode: NodeMode::Local,
                enabled: true,
                traffic_multiplier: 1.0,
                quota_bytes: Some(1_000_000),
                reset_day: None,
                dubhe_bin: "dubhe".into(),
                dubhe_config_path: "/tmp/jp.json".into(),
                dubhe_api_addr: "127.0.0.1:9090".into(),
                dubhe_api_token: "0123456789abcdef0123".into(),
                dubhe_pid_file: None,
                agent_url: None,
                agent_token: None,
                agent_ca_cert: None,
                extra_config: None,
            })
            .unwrap();
        let user = store
            .create_user(CreateUserRequest {
                username: "bob".into(),
                note: String::new(),
                enabled: true,
                allowed_groups: vec![],
                quota_bytes: 1_000_000,
                expires_at_ms: None,
                reset_day: None,
            })
            .unwrap();

        // 已有用量
        store
            .ingest_user_stats(
                node.id,
                &[DubheUserStat {
                    inbound: "reality".into(),
                    user: "bob".into(),
                    uplink: 120_000,
                    downlink: 280_000,
                    since_ms: 1_000,
                    quota_bytes: 0,
                    expires_at_ms: 0,
                }],
            )
            .unwrap();
        assert_eq!(
            store.get_node(node.id).unwrap().unwrap().used_total(),
            400_000
        );
        assert_eq!(
            store.get_user(user.id).unwrap().unwrap().used_total(),
            400_000
        );

        let now = Timestamp::now();
        let today = now.to_zoned(TimeZone::UTC).date();
        let reset_day = (today.day() as u8).min(28);
        let cur_ym = format!("{:04}-{:02}", today.year(), today.month());

        // 修改为当天或已过的 reset_day，应立即标记本月已完成重置，不误清零
        let updated_node = store
            .update_node(
                node.id,
                CreateNodeRequest {
                    name: node.name.clone(),
                    public_host: node.public_host.clone(),
                    group_name: node.group_name.clone(),
                    mode: node.mode,
                    enabled: node.enabled,
                    traffic_multiplier: node.traffic_multiplier,
                    quota_bytes: Some(node.quota_bytes),
                    reset_day: Some(Some(reset_day)),
                    dubhe_bin: node.dubhe_bin.clone(),
                    dubhe_config_path: node.dubhe_config_path.clone(),
                    dubhe_api_addr: node.dubhe_api_addr.clone(),
                    dubhe_api_token: node.dubhe_api_token.clone(),
                    dubhe_pid_file: node.dubhe_pid_file.clone(),
                    agent_url: node.agent_url.clone(),
                    agent_token: node.agent_token.clone(),
                    agent_ca_cert: node.agent_ca_cert.clone(),
                    extra_config: Some(node.extra_config.clone()),
                },
            )
            .unwrap();
        let updated_user = store
            .update_user(
                user.id,
                UpdateUserRequest {
                    reset_day: Some(Some(reset_day)),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated_node.last_reset_ym.as_deref(), Some(cur_ym.as_str()));
        assert_eq!(updated_user.last_reset_ym.as_deref(), Some(cur_ym.as_str()));

        assert_eq!(store.run_billing_resets(now).unwrap(), 0);
        assert_eq!(
            store.get_node(node.id).unwrap().unwrap().used_total(),
            400_000
        );
        assert_eq!(
            store.get_user(user.id).unwrap().unwrap().used_total(),
            400_000
        );

        // 推进到下个月该重置日，应正常清零并保持幂等
        let (next_year, next_month) = if today.month() == 12 {
            (today.year() + 1, 1)
        } else {
            (today.year(), today.month() + 1)
        };
        let next_ts = date(next_year, next_month, reset_day as i8)
            .at(0, 5, 0, 0)
            .to_zoned(TimeZone::UTC)
            .unwrap()
            .timestamp();
        assert_eq!(store.run_billing_resets(next_ts).unwrap(), 2);
        assert_eq!(store.get_node(node.id).unwrap().unwrap().used_total(), 0);
        assert_eq!(store.get_user(user.id).unwrap().unwrap().used_total(), 0);
        assert_eq!(store.run_billing_resets(next_ts).unwrap(), 0);
    }
}
