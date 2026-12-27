//! 事件日志与订阅拉取审计日志（含定期定量裁剪）。

use std::sync::atomic::Ordering;

use anyhow::Result;
use jiff::Timestamp;
use rusqlite::params;

use crate::models::{EventRecord, SubAccessLog};

use super::Store;

const LOG_PRUNE_INTERVAL: u64 = 64;

impl Store {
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
