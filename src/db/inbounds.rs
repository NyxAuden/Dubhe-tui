//! 入站 CRUD 与 TLS ECH 平滑轮换。

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};

use crate::models::{CreateInboundRequest, Inbound, InboundParams, InboundProtocol};

use super::Store;
use super::autofill::autofill_inbound_params;

impl Store {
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
        crate::compiler::validate_optional_tls_pair(&tag, &req.params)?;
        crate::crypto::validate_ech_params(&req.params)?;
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
        crate::compiler::validate_optional_tls_pair(tag, &req.params)?;
        crate::crypto::validate_ech_params(&req.params)?;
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
}

fn map_inbound(row: &rusqlite::Row<'_>) -> rusqlite::Result<Inbound> {
    let proto_raw: String = row.get(3)?;
    let protocol = InboundProtocol::parse(&proto_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, e.into())
    })?;
    let listen_port_raw: i64 = row.get(5)?;
    let listen_port = u16::try_from(listen_port_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Integer,
            format!("listen_port 越界 ({listen_port_raw}): {e}").into(),
        )
    })?;
    let public_port = match row.get::<_, Option<i64>>(6)? {
        Some(p) => Some(u16::try_from(p).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                format!("public_port 越界 ({p}): {e}").into(),
            )
        })?),
        None => None,
    };
    let params_raw: String = row.get(8)?;
    let params: InboundParams = serde_json::from_str(&params_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(Inbound {
        id: row.get(0)?,
        node_id: row.get(1)?,
        tag: row.get(2)?,
        protocol,
        listen_ip: row.get(4)?,
        listen_port,
        public_port,
        enabled: row.get::<_, i64>(7)? != 0,
        params,
        created_at_ms: row.get(9)?,
    })
}

pub(super) fn list_inbounds_conn(conn: &Connection, node_id: Option<i64>) -> Result<Vec<Inbound>> {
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
