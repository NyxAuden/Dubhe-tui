//! SQLite 连接初始化、建表 DDL 与幂等 `PRAGMA user_version` 版本迁移。

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use rusqlite::Connection;

use super::Store;

const CURRENT_SCHEMA_VERSION: i64 = 4;

pub(super) fn init_conn(mut conn: Connection, db_path: Option<PathBuf>) -> Result<Store> {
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

    Ok(Store {
        conn: Arc::new(Mutex::new(conn)),
        db_path,
        event_writes: Arc::new(AtomicU64::new(0)),
        sub_log_writes: Arc::new(AtomicU64::new(0)),
    })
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
