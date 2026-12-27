//! 密钥生成、常量时间 Bearer 认证与 0600 原子写文件工具。

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::{RngExt as _, TryRng as _};
use reqwest::Url;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

fn fill_os_random(buf: &mut [u8]) {
    rand::rngs::SysRng
        .try_fill_bytes(buf)
        .expect("操作系统 CSPRNG 获取随机字节失败");
}

/// 生成 X25519 密钥对（返回 `(private_b64url_nopad, public_b64url_nopad)`，用于 REALITY）。
pub fn generate_reality_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    fill_os_random(&mut raw);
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
    fill_os_random(&mut raw);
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
    fill_os_random(&mut buf);
    hex::encode(buf)
}

/// 生成 Shadowsocks 2022 密钥（16 字节或 32 字节标准 Base64）。
pub fn generate_ss2022_psk(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    fill_os_random(&mut buf);
    STANDARD.encode(buf)
}

/// 生成标准 v4 UUID。
pub fn generate_uuid() -> String {
    Uuid::new_v4().to_string()
}

/// 生成可见 URL-safe 随机密码/Token（`byte_len` 字节熵）。
pub fn generate_secret_token(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    fill_os_random(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// 生成 `dubhe` 要求的 32 位小写十六进制 `deployment_id`。
pub fn generate_deployment_id() -> String {
    let mut buf = [0u8; 16];
    fill_os_random(&mut buf);
    hex::encode(buf)
}

/// 生成 NW3（Nowhere v3）共享密钥（32 位小写十六进制）。
pub fn generate_nw3_key() -> String {
    let mut buf = [0u8; 16];
    fill_os_random(&mut buf);
    hex::encode(buf)
}

/// 生成 Snell 共享 PSK（32 位小写十六进制 ASCII 字符）。
pub fn generate_snell_psk() -> String {
    let mut buf = [0u8; 16];
    fill_os_random(&mut buf);
    hex::encode(buf)
}

/// 生成 Sudoku 密钥（UUID v4 100% 无歧义且兼容所有 Sudoku 客户端与服务端）。
pub fn generate_sudoku_key() -> String {
    generate_uuid()
}

/// 生成的 RFC 9849 TLS ECH 密钥对与分发格式。
#[derive(Clone, Debug)]
pub struct GeneratedEchKeyPair {
    pub config_id: u8,
    pub public_name: String,
    pub config_base64: String,
    pub config_pem: String,
    pub private_key_base64: String,
}

/// 校验严格 DNS 域名（拒绝空串、空白字符、超 253 字节及 IP 字面量，与 Dubhe `DnsName::try_from` 对齐）。
pub fn validate_dns_name(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{label} 不得为空");
    }
    if trimmed.chars().any(char::is_whitespace) {
        anyhow::bail!("{label} 不得包含空白字符");
    }
    let name = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if name.is_empty() || name.len() > 253 {
        anyhow::bail!("{label} 长度必须在 1..=253 字节之间");
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        anyhow::bail!("{label} 必须是有效 DNS 域名，不能是 IP 地址");
    }
    rustls_pki_types::DnsName::try_from(name.to_owned())
        .map_err(|_| anyhow::anyhow!("{label} 必须是有效 DNS 域名"))?;
    Ok(name.to_owned())
}

/// 严格校验远端 Agent 控制面 URL：
/// - 禁止控制字符、userinfo（username/password）、query 与 fragment；
/// - 仅允许 `https`；仅当 host 为显式回环（`127.0.0.1`、`::1`、`localhost`）时允许 `http`。
pub fn validate_agent_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("agent_url 不得为空");
    }
    if trimmed.chars().any(char::is_control) {
        bail!("agent_url 不得包含控制字符");
    }
    let url = Url::parse(trimmed).context("agent_url 不是合法 URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("agent_url 不得包含用户名或密码");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("agent_url 不得包含查询参数或片段");
    }
    let Some(host) = url.host_str() else {
        bail!("agent_url 缺少主机名");
    };
    let is_explicit_loopback =
        matches!(host, "127.0.0.1" | "::1" | "[::1]") || host.eq_ignore_ascii_case("localhost");
    match url.scheme() {
        "https" => {}
        "http" if is_explicit_loopback => {}
        "http" => bail!("远端 agent_url 必须使用 https（仅允许对本机回环地址使用 http）"),
        other => bail!("agent_url 不支持协议 scheme: {other}"),
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// 高可用离线兜底伪装目标列表（均要求：纯国外 + 无大陆本土节点 + 无 GFW 封锁 + 非 Cloudflare）。
pub const FALLBACK_CAMOUFLAGE_TARGETS: &[&str] = &[
    "www.debian.org",
    "www.freebsd.org",
    "www.ietf.org",
    "www.iana.org",
    "www.hetzner.com",
    "www.cisco.com",
    "www.oracle.com",
    "aws.amazon.com",
];

/// 判断目标字段是否要求自动优选（空字符串或 `auto`）。
pub fn is_auto_target(val: Option<&str>) -> bool {
    match val.map(str::trim) {
        None | Some("") => true,
        Some(s) => s.eq_ignore_ascii_case("auto"),
    }
}

/// 离线/失败时的多样化兜底选择（避开当前节点已有入站占用的目标）。
pub fn fallback_diverse_target(exclude_domains: &[String]) -> String {
    let excluded: HashSet<String> = exclude_domains
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let pool: Vec<&str> = FALLBACK_CAMOUFLAGE_TARGETS
        .iter()
        .copied()
        .filter(|d| !excluded.contains(*d))
        .collect();
    let candidates = if pool.is_empty() {
        FALLBACK_CAMOUFLAGE_TARGETS
    } else {
        &pool
    };
    let mut rng = rand::rng();
    candidates[rng.random_range(0..candidates.len())].to_owned()
}

/// 生成标准 RFC 9849 ECH 密钥对（`DHKEM(X25519, HKDF-SHA256)` + AES-128-GCM / ChaCha20-Poly1305 / AES-256-GCM）。
pub fn generate_ech_keypair(public_name: &str) -> Result<GeneratedEchKeyPair> {
    let name = validate_dns_name(public_name, "ECH public_name")?;
    let mut raw = [0u8; 32];
    fill_os_random(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);

    let mut cid_buf = [0u8; 1];
    fill_os_random(&mut cid_buf);
    let config_id = if cid_buf[0] == 0 { 1 } else { cid_buf[0] };

    // RFC 9849 ECHConfigContents
    let mut contents = Vec::with_capacity(64 + name.len());
    contents.push(config_id);
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(public.as_bytes());
    // cipher_suites: HKDF-SHA256 + {AES-128-GCM, ChaCha20Poly1305, AES-256-GCM}
    contents.extend_from_slice(&12u16.to_be_bytes());
    for (kdf, aead) in [(0x0001u16, 0x0001u16), (0x0001, 0x0003), (0x0001, 0x0002)] {
        contents.extend_from_slice(&kdf.to_be_bytes());
        contents.extend_from_slice(&aead.to_be_bytes());
    }
    contents.push(64); // maximum_name_length
    contents.push(name.len() as u8);
    contents.extend_from_slice(name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions (empty)

    // ECHConfig: version(0xfe0d) + length + contents
    let mut ech_config = Vec::with_capacity(4 + contents.len());
    ech_config.extend_from_slice(&0xfe0du16.to_be_bytes());
    ech_config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    ech_config.extend_from_slice(&contents);

    // ECHConfigList: length + ech_config
    let mut config_list = Vec::with_capacity(2 + ech_config.len());
    config_list.extend_from_slice(&(ech_config.len() as u16).to_be_bytes());
    config_list.extend_from_slice(&ech_config);

    let config_base64 = STANDARD.encode(&config_list);
    let config_pem = format_ech_config_pem(&config_base64);
    let private_key_base64 = STANDARD.encode(secret.to_bytes());
    Ok(GeneratedEchKeyPair {
        config_id,
        public_name: name.to_owned(),
        config_base64,
        config_pem,
        private_key_base64,
    })
}

/// 包装为 sing-box 要求的 `ECH CONFIGS` PEM 格式。
pub fn format_ech_config_pem(config_base64: &str) -> String {
    format!("-----BEGIN ECH CONFIGS-----\n{config_base64}\n-----END ECH CONFIGS-----")
}

/// 生成可直接粘贴到 DNS（Cloudflare/BIND）的 HTTPS RR (TYPE65) 记录文本。
///
/// 默认不强塞 `alpn="h3,h2"`（并非所有 TCP 代理均适用）；需要显式 ALPN 时请调用 [`format_ech_https_rr_with_alpn`]。
pub fn format_ech_https_rr(domain: &str, config_base64: &str) -> String {
    format_ech_https_rr_with_alpn(domain, config_base64, None)
}

/// 生成带可选 `alpn` 参数的 DNS HTTPS RR (TYPE65) 记录文本。
pub fn format_ech_https_rr_with_alpn(
    domain: &str,
    config_base64: &str,
    alpn: Option<&str>,
) -> String {
    let host = domain.trim().trim_end_matches('.');
    match alpn.map(str::trim).filter(|s| !s.is_empty()) {
        Some(alpn_val) => {
            format!("{host}. 300 IN HTTPS 1 . alpn=\"{alpn_val}\" ech=\"{config_base64}\"")
        }
        None => format!("{host}. 300 IN HTTPS 1 . ech=\"{config_base64}\""),
    }
}

/// 生成 VLESS Encryption（`mlkem768x25519plus` X25519 0-RTT）服务端 `decryption` 与客户端 `encryption` 密钥对。
pub fn generate_vless_encryption_pair() -> (String, String) {
    let (priv_b64, pub_b64) = generate_reality_keypair();
    (
        format!("mlkem768x25519plus.native.600s.{priv_b64}"),
        format!("mlkem768x25519plus.native.0rtt.{pub_b64}"),
    )
}

/// 若本机存在 `dubhe` 可执行文件且支持 `mldsa65-keygen`，则直接调用其 FIPS 204 ML-DSA-65 密钥生成。
pub fn generate_mldsa65_via_dubhe(dubhe_bin: &str) -> Option<(String, String)> {
    let bin = if dubhe_bin.trim().is_empty() {
        "dubhe"
    } else {
        dubhe_bin.trim()
    };
    let out = std::process::Command::new(bin)
        .arg("mldsa65-keygen")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let seed = val.get("mldsa65_seed")?.as_str()?.trim().to_owned();
    let verify = val.get("mldsa65_verify")?.as_str()?.trim().to_owned();
    if seed.is_empty() || verify.is_empty() {
        return None;
    }
    Some((seed, verify))
}

/// 提取标准 Base64 形态的 `ECHConfigList`（兼容裸 Base64 与 PEM 块）。
pub fn normalize_ech_config_base64(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let b64 = if trimmed.contains("-----BEGIN") {
        let mut body = String::new();
        let mut in_block = false;
        for line in trimmed.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN") {
                in_block = true;
                continue;
            }
            if l.starts_with("-----END") {
                in_block = false;
                continue;
            }
            if in_block {
                body.push_str(l);
            }
        }
        body
    } else {
        trimmed.chars().filter(|c| !c.is_whitespace()).collect()
    };
    let bytes = STANDARD
        .decode(&b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&b64))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&b64))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&b64))
        .ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(STANDARD.encode(bytes))
}

/// 校验并归一化 ECH X25519 私钥为标准 Base64（解码后必须恰好为 32 字节）。
pub fn normalize_ech_private_key_base64(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("ECH 私钥不得为空");
    }
    if trimmed.chars().any(char::is_whitespace) {
        anyhow::bail!("ECH 私钥不得包含空白字符");
    }
    let bytes = STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .context("ECH 私钥 Base64 无效")?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "ECH 私钥长度必须为 32 字节 X25519 密钥，收到 {} 字节",
            bytes.len()
        );
    }
    Ok(STANDARD.encode(bytes))
}

fn validate_ech_pair(cfg_opt: Option<&str>, priv_opt: Option<&str>, label: &str) -> Result<bool> {
    let cfg = cfg_opt.map(str::trim).filter(|s| !s.is_empty());
    let priv_k = priv_opt.map(str::trim).filter(|s| !s.is_empty());
    match (cfg, priv_k) {
        (None, None) => Ok(false),
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("{label} 的 config 与 private_key 必须同时填写")
        }
        (Some(c), Some(k)) => {
            if normalize_ech_config_base64(c).is_none() {
                anyhow::bail!("{label} 的 config 不是有效的 Base64/PEM ECHConfigList");
            }
            let _ = normalize_ech_private_key_base64(k)
                .with_context(|| format!("{label} 的 private_key 无效"))?;
            Ok(true)
        }
    }
}

/// 严格校验入站 ECH 参数（拒绝半填密钥、损坏 Base64、非 32 字节私钥及非法 DNS 域名）。
pub fn validate_ech_params(p: &crate::models::InboundParams) -> Result<()> {
    let _ = validate_ech_pair(p.ech_config.as_deref(), p.ech_private_key.as_deref(), "ECH")?;
    if let Some(pub_name) = p
        .ech_public_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = validate_dns_name(pub_name, "ECH public_name")?;
    }
    let _ = validate_ech_pair(
        p.ech_previous_config.as_deref(),
        p.ech_previous_private_key.as_deref(),
        "ECH previous_keys",
    )?;
    Ok(())
}

/// 从标准 Base64 / PEM 的 `ECHConfigList` 提取首个 `ECHConfig.config_id`（用于轮换时避免 ID 冲突）。
pub fn ech_config_id_byte(raw: &str) -> Option<u8> {
    let b64 = normalize_ech_config_base64(raw)?;
    let bytes = STANDARD.decode(b64).ok()?;
    // ECHConfigList: 2B list_len + 2B version(0xfe0d) + 2B contents_len + 1B config_id
    bytes.get(6).copied()
}

/// 生成一组符合校验约束的 AmneziaWG v2.0 随机混淆参数（含 `S3/S4` 与两两互不相交的 `H1..H4` 区间）。
pub fn generate_amnezia_wg_params() -> crate::models::AmneziaWgParams {
    use crate::models::AmneziaHeaderSpec;
    use rand::RngExt as _;
    let mut rng = rand::rng();
    let s1 = rng.random_range(15u16..=80);
    let mut s2 = rng.random_range(15u16..=80);
    while 148usize + usize::from(s1) == 92usize + usize::from(s2) {
        s2 = rng.random_range(15u16..=80);
    }
    let mut s3 = rng.random_range(12u16..=64);
    while 64usize + usize::from(s3) == 148usize + usize::from(s1)
        || 64usize + usize::from(s3) == 92usize + usize::from(s2)
    {
        s3 = rng.random_range(12u16..=64);
    }
    let s4 = rng.random_range(8u16..=24);

    // 4 段严格互不相交的随机区间（每段宽 50_000~200_000），杜绝单值魔数指纹。
    let mut bases = [0u32; 4];
    for (idx, slot) in bases.iter_mut().enumerate() {
        let sector_start = 100_000u32 + (idx as u32) * 400_000_000;
        *slot = rng.random_range(sector_start..=(sector_start + 300_000_000));
    }
    let mk_range = |base: u32, rng: &mut rand::rngs::ThreadRng| {
        let span = rng.random_range(50_000u32..=200_000);
        AmneziaHeaderSpec::Range(format!("{base}-{}", base + span))
    };
    let h1 = mk_range(bases[0], &mut rng);
    let h2 = mk_range(bases[1], &mut rng);
    let h3 = mk_range(bases[2], &mut rng);
    let h4 = mk_range(bases[3], &mut rng);
    crate::models::AmneziaWgParams {
        jc: 4,
        jmin: 40,
        jmax: 70,
        s1,
        s2,
        s3,
        s4,
        h1,
        h2,
        h3,
        h4,
        i1: None,
        i2: None,
        i3: None,
        i4: None,
        i5: None,
    }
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

/// 原子写入指定权限文件（自动创建父目录、同目录唯一临时文件写入并 fsync、rename 替换，Unix 下再 fsync 父目录）。
pub fn write_atomic_with_mode(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if parent != Path::new(".") {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建目录失败: {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.json".to_owned());
    let tmp_name = format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp_path)
                .with_context(|| format!("创建临时文件失败: {}", tmp_path.display()))?
        };
        #[cfg(not(unix))]
        let mut file = {
            let _ = mode;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| format!("创建临时文件失败: {}", tmp_path.display()))?
        };

        file.write_all(content)
            .with_context(|| format!("写入临时文件失败: {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("同步临时文件失败: {}", tmp_path.display()))?;
        drop(file);

        std::fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "原子替换文件失败: {} -> {}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res?;

    #[cfg(unix)]
    {
        match std::fs::File::open(parent).and_then(|dir| dir.sync_all()) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::InvalidInput
                        | std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::Unsupported
                        | std::io::ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                tracing::warn!(
                    parent = %parent.display(),
                    %err,
                    "父目录不支持 fsync，已降级忽略（文件本身已完成 fsync 与原子 rename）"
                );
            }
            Err(err) => {
                return Err(err).with_context(|| format!("同步父目录失败: {}", parent.display()));
            }
        }
    }
    Ok(())
}

/// 原子写入 0600 敏感配置文件（先创建同目录 0600 临时文件，fsync 后 rename 替换并 fsync 父目录）。
pub fn write_private_atomic(path: &Path, content: &[u8]) -> Result<()> {
    write_atomic_with_mode(path, content, 0o600)
}

/// 递归脱敏预览与 API JSON 中的敏感密钥字段（私钥、密码、UUID、API Token）。
pub fn redact_config_secrets(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let sensitive = matches!(
                    k.as_str(),
                    "token"
                        | "password"
                        | "private_key"
                        | "previous_private_key"
                        | "client_key"
                        | "preshared_key"
                        | "uuid"
                        | "key"
                        | "decryption"
                        | "mldsa65_seed"
                        | "psk"
                        | "userkey"
                        | "seed"
                );
                if sensitive && v.is_string() {
                    out.insert(
                        k.clone(),
                        serde_json::Value::String("[REDACTED]".to_owned()),
                    );
                } else {
                    out.insert(k.clone(), redact_config_secrets(v));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(redact_config_secrets).collect())
        }
        other => other.clone(),
    }
}
