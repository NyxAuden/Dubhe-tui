//! 跨重启不丢账增量流量记账（含节点流量倍率）、每日趋势分析与月度重置。

use std::collections::HashMap;

use anyhow::Result;
use jiff::{Span, Timestamp, tz::TimeZone};
use rusqlite::{OptionalExtension, params};

use crate::models::{DailyTrafficPoint, DubheUserStat};

use super::Store;

impl Store {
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

pub(super) fn initial_reset_ym_for_day(reset_day: Option<u8>, now: Timestamp) -> Option<String> {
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
