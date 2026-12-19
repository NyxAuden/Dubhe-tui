//! 内置 TLS 证书工具箱：
//! - 纯 Rust 自签 X.509 v3（ECDSA P-256）证书生成（适配 Hysteria2/TUIC/Trojan/AnyTLS/Agent HTTPS）；
//! - 证书到期时间与 SAN 状态巡检；
//! - ACME（`acme.sh` / `certbot`）非交互签发与零停机 `dubhe` `SIGHUP` 证书轮换协同。

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use jiff::{Span, Timestamp, tz::TimeZone};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::crypto::write_private_atomic;
use crate::dubhe_client::{resolve_dubhe_pid, send_sighup};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeneratedCert {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    #[serde(default)]
    pub ca_cert_path: PathBuf,
    pub domains: Vec<String>,
    pub valid_days: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertStatus {
    pub path: PathBuf,
    pub subject: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub expired: bool,
    pub expiring_soon: bool,
}

#[derive(Clone, Debug)]
pub struct AcmeIssueRequest {
    pub domain: String,
    pub email: String,
    pub out_dir: PathBuf,
    pub webroot: Option<PathBuf>,
    pub staging: bool,
    pub dubhe_pid_file: Option<PathBuf>,
    pub dubhe_config_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcmeIssueOutcome {
    pub provider: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub reloaded_pid: Option<u32>,
    pub renew_hint: String,
}

/// 纯 Rust 生成符合 RFC 5280 的私有 ECDSA Root CA（`ca.pem`，`CA:TRUE`）与服务端叶子证书
/// （`cert.pem`，`CA:FALSE` + `0600` `key.pem`），零外部 openssl 依赖。
///
/// 相比单张 `CA:TRUE` 自签证书，拆分为 CA + Leaf 可通过 Linux `webpki` / `rustls-platform-verifier`
/// 的严格验证（避免 `CaUsedAsEndEntity` 拒绝）；临时 CA 私钥仅用于内存签发，不落盘。
pub fn generate_self_signed(
    domains: &[String],
    valid_days: u32,
    out_dir: &Path,
) -> Result<GeneratedCert> {
    let clean_domains: Vec<String> = domains
        .iter()
        .map(|d| d.trim().to_owned())
        .filter(|d| !d.is_empty())
        .collect();
    if clean_domains.is_empty() {
        bail!("至少需要提供一个域名或 IP（例如 --domains example.com,127.0.0.1）");
    }
    let days = valid_days.clamp(1, 3650);

    let now_z = Timestamp::now().to_zoned(TimeZone::UTC);
    let not_before_date = now_z
        .date()
        .checked_sub(Span::new().days(1))
        .unwrap_or_else(|_| now_z.date());
    let not_before = rcgen::date_time_ymd(
        i32::from(not_before_date.year()),
        not_before_date.month() as u8,
        not_before_date.day() as u8,
    );
    let until_date = now_z
        .date()
        .checked_add(Span::new().days(i64::from(days)))
        .unwrap_or_else(|_| now_z.date());
    let until = rcgen::date_time_ymd(
        i32::from(until_date.year()),
        until_date.month() as u8,
        until_date.day() as u8,
    );

    // 1. 临时私有 Root CA（CA:TRUE，仅用于签发叶子证书，私钥不落盘）
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(
        DnType::CommonName,
        format!("Dubhe Private CA ({})", clean_domains[0]),
    );
    ca_dn.push(DnType::OrganizationName, "Dubhe Private CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = not_before;
    ca_params.not_after = until;

    let ca_key = KeyPair::generate().context("生成私有 CA ECDSA 私钥失败")?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .context("签发私有 Root CA 证书失败")?;
    let ca_issuer = Issuer::new(ca_params, ca_key);

    // 2. 服务端叶子证书（CA:FALSE + ServerAuth EKU + 全部域名/IP SAN）
    let mut leaf_params =
        CertificateParams::new(clean_domains.clone()).context("构造 X.509 SAN 参数失败")?;
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, clean_domains[0].clone());
    leaf_dn.push(DnType::OrganizationName, "Dubhe Self-Signed");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before = not_before;
    leaf_params.not_after = until;

    let leaf_key = KeyPair::generate().context("生成服务端 ECDSA 私钥失败")?;
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_issuer)
        .context("签发服务端叶子证书失败")?;

    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("创建证书目录失败: {}", out_dir.display()))?;
    let cert_path = out_dir.join("cert.pem");
    let key_path = out_dir.join("key.pem");
    let ca_cert_path = out_dir.join("ca.pem");

    std::fs::write(&ca_cert_path, ca_cert.pem())
        .with_context(|| format!("写入 CA 证书文件失败: {}", ca_cert_path.display()))?;
    std::fs::write(&cert_path, leaf_cert.pem())
        .with_context(|| format!("写入证书文件失败: {}", cert_path.display()))?;
    write_private_atomic(&key_path, leaf_key.serialize_pem().as_bytes())?;

    Ok(GeneratedCert {
        cert_path,
        key_path,
        ca_cert_path,
        domains: clean_domains,
        valid_days: days,
    })
}

/// 解析本地 PEM 证书的 Subject、SAN、有效期与到期剩余天数。
pub fn inspect_certificate(cert_path: &Path) -> Result<CertStatus> {
    let first_der = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("读取证书失败: {}", cert_path.display()))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("证书文件中没有有效 PEM 块: {}", cert_path.display()))?
        .with_context(|| format!("解析 PEM 失败: {}", cert_path.display()))?;

    let (_, parsed) = X509Certificate::from_der(first_der.as_ref())
        .map_err(|e| anyhow::anyhow!("解析 X.509 DER 失败: {e}"))?;

    let subject = parsed.subject().to_string();
    let mut sans = Vec::new();
    for ext in parsed.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                sans.push(name.to_string());
            }
        }
    }

    let nb_ts = parsed.validity().not_before.timestamp();
    let na_ts = parsed.validity().not_after.timestamp();
    let now_ts = Timestamp::now().as_second();
    let days_remaining = (na_ts - now_ts) / 86_400;

    let fmt_ts = |ts: i64| {
        Timestamp::from_second(ts)
            .map(|t| {
                t.to_zoned(TimeZone::UTC)
                    .strftime("%Y-%m-%d %H:%M:%S UTC")
                    .to_string()
            })
            .unwrap_or_else(|_| ts.to_string())
    };

    Ok(CertStatus {
        path: cert_path.to_path_buf(),
        subject,
        sans,
        not_before: fmt_ts(nb_ts),
        not_after: fmt_ts(na_ts),
        days_remaining,
        expired: na_ts <= now_ts,
        expiring_soon: days_remaining <= 15,
    })
}

/// 自动探测 `acme.sh` 或 `certbot` 申请 Let's Encrypt 正式证书，安装到 `out_dir/{cert,key}.pem`，
/// 并在提供运行中的 `dubhe` 进程时自动发 `SIGHUP` 触发零停机证书轮换。
pub fn issue_acme_certificate(req: &AcmeIssueRequest) -> Result<AcmeIssueOutcome> {
    let domain = req.domain.trim();
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('-')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || domain
            .split('.')
            .any(|lbl| lbl.is_empty() || lbl.starts_with('-') || lbl.ends_with('-'))
    {
        bail!("ACME 域名非法（必须为合法 DNS 主机名）: {domain}");
    }
    std::fs::create_dir_all(&req.out_dir)
        .with_context(|| format!("创建输出目录失败: {}", req.out_dir.display()))?;
    let cert_path = req.out_dir.join("cert.pem");
    let key_path = req.out_dir.join("key.pem");

    let provider = if let Some(acme_sh) = find_acme_sh() {
        run_acme_sh(&acme_sh, req, &cert_path, &key_path)?;
        "acme.sh".to_owned()
    } else if command_exists("certbot") {
        run_certbot(req, &cert_path, &key_path)?;
        "certbot".to_owned()
    } else {
        bail!(
            "未检测到 acme.sh 或 certbot。\n\
             可选方案：\n\
             1) 安装 acme.sh: curl https://get.acme.sh | sh -s email={}\n\
             2) 使用 Caddy 自动 HTTPS: dubhe-tui deploy caddy --sub-domain {domain}\n\
             3) 测试/自签场景: dubhe-tui cert self-signed --domains {domain} --out-dir {}",
            req.email,
            req.out_dir.display()
        );
    };

    // 签发后若指定了运行中的 dubhe 进程，直接发 SIGHUP 触发零停机 TLS 证书轮换。
    let reloaded_pid = if let Some(cfg_path) = req.dubhe_config_path.as_deref() {
        if let Some(pid) = resolve_dubhe_pid(req.dubhe_pid_file.as_deref(), cfg_path) {
            send_sighup(pid)?;
            Some(pid)
        } else {
            None
        }
    } else {
        None
    };

    let renew_hint = format!(
        "0 3 * * * dubhe-tui cert acme-issue --domain {domain} --email {} --out-dir {}{}",
        req.email,
        req.out_dir.display(),
        req.webroot
            .as_ref()
            .map(|w| format!(" --webroot {}", w.display()))
            .unwrap_or_default()
    );

    Ok(AcmeIssueOutcome {
        provider,
        cert_path,
        key_path,
        reloaded_pid,
        renew_hint,
    })
}

fn find_acme_sh() -> Option<PathBuf> {
    if command_exists("acme.sh") {
        return Some(PathBuf::from("acme.sh"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join(".acme.sh").join("acme.sh");
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn command_exists(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin} >/dev/null 2>&1")])
        .status()
        .is_ok_and(|s| s.success())
}

fn run_acme_sh(
    bin: &Path,
    req: &AcmeIssueRequest,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    let mut issue = Command::new(bin);
    issue.args(["--issue", "-d", &req.domain, "--keylength", "ec-256"]);
    if req.staging {
        issue.arg("--staging");
    }
    if let Some(webroot) = &req.webroot {
        issue.arg("-w").arg(webroot);
    } else {
        issue.arg("--standalone");
    }
    let out = issue.output().context("执行 acme.sh --issue 失败")?;
    // acme.sh 返回码 2 表示证书仍在有效期内无需重签，继续执行安装即可。
    if !out.status.success() && out.status.code() != Some(2) {
        bail!(
            "acme.sh 签发失败: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let install = Command::new(bin)
        .args([
            "--install-cert",
            "-d",
            &req.domain,
            "--ecc",
            "--fullchain-file",
        ])
        .arg(cert_path)
        .arg("--key-file")
        .arg(key_path)
        .output()
        .context("执行 acme.sh --install-cert 失败")?;
    if !install.status.success() {
        bail!(
            "acme.sh 安装证书失败: {}",
            String::from_utf8_lossy(&install.stderr)
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn run_certbot(req: &AcmeIssueRequest, cert_path: &Path, key_path: &Path) -> Result<()> {
    let mut cmd = Command::new("certbot");
    cmd.args([
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--key-type",
        "ecdsa",
        "-m",
        &req.email,
        "-d",
        &req.domain,
    ]);
    if req.staging {
        cmd.arg("--staging");
    }
    if let Some(webroot) = &req.webroot {
        cmd.arg("--webroot").arg("-w").arg(webroot);
    } else {
        cmd.arg("--standalone");
    }
    let out = cmd.output().context("执行 certbot 失败")?;
    if !out.status.success() {
        bail!(
            "certbot 签发失败: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let live_dir = PathBuf::from("/etc/letsencrypt/live").join(&req.domain);
    let fullchain = std::fs::read(live_dir.join("fullchain.pem"))
        .with_context(|| format!("读取 certbot fullchain 失败: {}", live_dir.display()))?;
    let privkey = std::fs::read(live_dir.join("privkey.pem"))
        .with_context(|| format!("读取 certbot privkey 失败: {}", live_dir.display()))?;
    std::fs::write(cert_path, fullchain)?;
    write_private_atomic(key_path, &privkey)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn self_signed_cert_generates_valid_pem_and_inspects_cleanly() {
        let dir = TempDir::new().unwrap();
        let generated = generate_self_signed(
            &["sub.example.com".into(), "127.0.0.1".into()],
            365,
            dir.path(),
        )
        .unwrap();
        assert!(generated.cert_path.exists());
        assert!(generated.key_path.exists());
        assert!(generated.ca_cert_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&generated.key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 严格校验证书角色：ca.pem 为 CA:TRUE，cert.pem 为 CA:FALSE（避免 webpki 报 CaUsedAsEndEntity）。
        let ca_der = CertificateDer::pem_file_iter(&generated.ca_cert_path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let (_, ca_parsed) = X509Certificate::from_der(ca_der.as_ref()).unwrap();
        assert!(ca_parsed.is_ca(), "ca.pem must be a CA certificate");

        let leaf_der = CertificateDer::pem_file_iter(&generated.cert_path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let (_, leaf_parsed) = X509Certificate::from_der(leaf_der.as_ref()).unwrap();
        assert!(
            !leaf_parsed.is_ca(),
            "cert.pem must be an end-entity leaf certificate (CA:FALSE)"
        );

        let status = inspect_certificate(&generated.cert_path).unwrap();
        assert!(!status.expired);
        assert!(status.days_remaining >= 360);
        assert!(status.sans.iter().any(|s| s.contains("sub.example.com")));

        // 同时验证能直接被 rustls 服务端配置加载，并通过严格 webpki 服务端证书链验证（DNS + IP）。
        let cfg =
            crate::tls::load_server_config(&generated.cert_path, &generated.key_path).unwrap();
        assert_eq!(cfg.alpn_protocols.len(), 2);

        use rustls::client::danger::ServerCertVerifier;
        crate::tls::ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let provider = rustls::crypto::CryptoProvider::get_default()
            .expect("crypto provider installed")
            .clone();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            provider,
        )
        .build()
        .unwrap();
        let now = rustls_pki_types::UnixTime::now();
        for host in ["sub.example.com", "127.0.0.1"] {
            let server_name = rustls_pki_types::ServerName::try_from(host).unwrap();
            verifier
                .verify_server_cert(&leaf_der, &[], &server_name, &[], now)
                .unwrap_or_else(|e| panic!("webpki verification failed for {host}: {e:?}"));
        }
    }
}
