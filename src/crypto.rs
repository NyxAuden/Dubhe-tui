//! 密钥生成、常量时间 Bearer 认证与 0600 原子写文件工具。

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

/// 生成 X25519 密钥对（返回 `(private_b64url_nopad, public_b64url_nopad)`，用于 REALITY）。
pub fn generate_reality_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.as_bytes()),
    )
}

/// 生成 WireGuard X25519 密钥对（返回 `(private_std_b64, public_std_b64)`）。
pub fn generate_wireguard_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

/// 从 WireGuard 标准 Base64 私钥派生公钥。
pub fn wireguard_public_from_private(private_b64: &str) -> Result<String> {
    let raw = STANDARD
        .decode(private_b64.trim())
        .context("WireGuard 私钥 Base64 无效")?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard 私钥长度必须为 32 字节"))?;
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    Ok(STANDARD.encode(public.as_bytes()))
}

/// 生成 REALITY short_id（默认 8 字节 = 16 位小写十六进制）。
pub fn generate_short_id(byte_len: usize) -> String {
    let len = byte_len.clamp(1, 8);
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 生成 Shadowsocks 2022 密钥（16 字节或 32 字节标准 Base64）。
pub fn generate_ss2022_psk(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    STANDARD.encode(buf)
}

/// 生成标准 v4 UUID。
pub fn generate_uuid() -> String {
    Uuid::new_v4().to_string()
}

/// 生成可见 URL-safe 随机密码/Token（`byte_len` 字节熵）。
pub fn generate_secret_token(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// 生成 `dubhe` 要求的 32 位小写十六进制 `deployment_id`。
pub fn generate_deployment_id() -> String {
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 生成 NW3（Nowhere v3）共享密钥（32 位小写十六进制）。
pub fn generate_nw3_key() -> String {
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 生成 Snell 共享 PSK（32 位小写十六进制 ASCII 字符）。
pub fn generate_snell_psk() -> String {
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 计算 SHA-256 十六进制摘要（用于比较配置业务内容是否发生变化）。
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// 常量时间比较两个密钥字符串（先经 SHA-256 定长摘要，防长度与时序侧信道）。
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let left_hash = Sha256::digest(left.as_bytes());
    let right_hash = Sha256::digest(right.as_bytes());
    bool::from(left_hash.as_slice().ct_eq(right_hash.as_slice()))
}

/// 解析 HTTP `Authorization: Bearer <token>` 请求头。
pub fn extract_bearer(header_val: Option<&str>) -> Option<&str> {
    let raw = header_val?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

/// 原子写入 0600 敏感配置文件（先创建同目录 0600 临时文件，fsync 后 rename 替换）。
pub fn write_private_atomic(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建目录失败: {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.json".to_owned());
    let tmp_name = format!(".{file_name}.{}.tmp", generate_short_id(4));
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("创建临时文件失败: {}", tmp_path.display()))?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("创建临时文件失败: {}", tmp_path.display()))?;

        file.write_all(content)?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "原子替换配置文件失败: {} -> {}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}
