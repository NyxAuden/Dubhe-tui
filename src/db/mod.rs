//! SQLite 持久化账本：
//! - WAL 模式 + 严格外键 + `PRAGMA user_version` 幂等版本迁移；
//! - 跨内核重启不丢账增量流量游标 + 按节点流量倍率 (`traffic_multiplier`) 计费；
//! - 节点部署历史快照与回滚查询；
//! - 订阅拉取审计日志、7/30 天每日流量分析与 `VACUUM INTO` 在线热备份。

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, params};

use crate::crypto::generate_secret_token;
use crate::models::{AppSettings, Inbound, Node, User};

mod audit;
mod autofill;
mod billing;
mod inbounds;
mod nodes;
mod schema;
mod users;

#[cfg(test)]
mod tests;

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
            let newly_created = !parent.exists();
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建数据库目录失败: {}", parent.display()))?;
            // 仅收紧本次新建的最终父目录；已存在目录（如 /var/lib 或共享目录）绝不改权限。
            #[cfg(unix)]
            if newly_created {
                tighten_dir_permissions(parent)?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // 已有文件先收紧权限再打开；新库文件在 SQLite 打开前就以 0600 创建，
            // 避免默认 umask 产生 0644 暴露窗口。
            tighten_db_file_permissions(path)?;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("创建数据库文件失败: {}", path.display()))?;
            tighten_db_file_permissions(path)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("打开 SQLite 数据库失败: {}", path.display()))?;
        #[cfg(unix)]
        tighten_db_file_permissions(path)?;
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let store = schema::init_conn(conn, Some(canonical))?;
        #[cfg(unix)]
        {
            tighten_db_file_permissions(path)?;
            for suffix in ["-wal", "-shm"] {
                let mut os = path.as_os_str().to_os_string();
                os.push(suffix);
                tighten_db_file_permissions(&PathBuf::from(os))?;
            }
        }
        Ok(store)
    }

    /// 内存数据库（供单测与集成测试使用）。
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        schema::init_conn(conn, None)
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(&stage_dir)?;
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
}

#[cfg(unix)]
fn tighten_dir_permissions(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(dir)
        .with_context(|| format!("读取数据库目录元数据失败: {}", dir.display()))?;
    let mode = meta.permissions().mode() & 0o7777;
    // 共享 sticky 临时目录（如 /tmp）不剥夺其他用户权限；其他目录收紧为属主 0700，
    // 保留 setuid/setgid/sticky 等特殊位。
    let shared_sticky = mode & 0o1000 != 0 && mode & 0o002 != 0;
    let desired = if shared_sticky {
        mode | 0o700
    } else {
        (mode & 0o7000) | 0o700
    };
    if desired != mode {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(desired))
            .with_context(|| format!("收紧数据库目录权限失败: {}", dir.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn tighten_db_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("读取数据库文件元数据失败: {}", path.display()));
        }
    };
    if meta.uid() != unsafe { libc::geteuid() } {
        return Ok(());
    }
    let mode = meta.permissions().mode() & 0o7777;
    let desired = (mode & 0o7000) | 0o600;
    if desired != mode {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(desired))
            .with_context(|| format!("收紧数据库文件权限失败: {}", path.display()))?;
    }
    Ok(())
}

pub(super) fn get_settings_conn(conn: &Connection) -> Result<AppSettings> {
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
