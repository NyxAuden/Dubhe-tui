//! 生产部署模板生成器：systemd 服务单元（dubhe / panel / agent）、Caddyfile 与 Nginx HTTPS 配置。

use std::path::Path;

use anyhow::{Result, bail};

fn reject_control_chars(field: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("{field} 不能为空");
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        bail!("{field} 不得包含控制字符");
    }
    Ok(())
}

fn validate_unix_user(run_user: &str) -> Result<()> {
    reject_control_chars("systemd 运行用户", run_user)?;
    if run_user.len() > 256 || run_user.starts_with('-') || run_user.starts_with('.') {
        bail!("systemd 运行用户非法: {run_user}");
    }
    if !run_user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
    {
        bail!("systemd 运行用户包含非法字符: {run_user}");
    }
    Ok(())
}

fn validate_abs_path(field: &str, value: &str) -> Result<()> {
    reject_control_chars(field, value)?;
    if !value.starts_with('/') {
        bail!("{field} 必须是绝对路径: {value}");
    }
    Ok(())
}

fn escape_systemd_arg(value: &str) -> Result<String> {
    reject_control_chars("systemd 参数", value)?;
    // systemd 会解释 `%` specifier 与 `$` 环境变量；先转义为字面量。
    let escaped = value.replace('%', "%%").replace('$', "$$");
    if escaped.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '/' | '.' | '_' | '-' | ':' | '@' | '+' | '=' | ',')
    }) {
        return Ok(escaped);
    }
    let mut out = String::with_capacity(escaped.len() + 2);
    out.push('"');
    for c in escaped.chars() {
        if c == '\\' || c == '"' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

fn validate_hostname(field: &str, value: &str) -> Result<()> {
    reject_control_chars(field, value)?;
    if value.trim() != value || value.len() > 253 {
        bail!("{field} 非法: {value}");
    }
    if value.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if value.starts_with('.') || value.ends_with('.') || value.contains("..") {
        bail!("{field} 非法: {value}");
    }
    for label in value.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            bail!("{field} 非法: {value}");
        }
    }
    Ok(())
}

fn validate_port(field: &str, port: &str) -> Result<()> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        bail!("{field} 端口非法: {port}");
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("{field} 端口超出范围: {port}"))?;
    if parsed == 0 {
        bail!("{field} 端口不能为 0");
    }
    Ok(())
}

struct ValidatedUpstream {
    scheme: Option<String>,
    host: String,
    host_port: String,
}

fn validate_upstream(field: &str, value: &str) -> Result<ValidatedUpstream> {
    reject_control_chars(field, value)?;
    if value.trim() != value || value.chars().any(char::is_whitespace) {
        bail!("{field} 不得包含空白字符: {value}");
    }
    let (scheme, rest) = match value.split_once("://") {
        Some((scheme, rest)) => {
            let scheme = scheme.to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                bail!("{field} scheme 仅支持 http/https: {value}");
            }
            (Some(scheme), rest)
        }
        None => (None, value),
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
    {
        bail!("{field} 非法: {value}");
    }
    let (host, host_port) = if let Some(after_open) = rest.strip_prefix('[') {
        let (host, after_close) = after_open
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("{field} IPv6 地址缺少 ]: {value}"))?;
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| anyhow::anyhow!("{field} IPv6 地址非法: {value}"))?;
        let port_part = if after_close.is_empty() {
            String::new()
        } else if let Some(port) = after_close.strip_prefix(':') {
            validate_port(field, port)?;
            format!(":{port}")
        } else {
            bail!("{field} 非法: {value}");
        };
        (host.to_string(), format!("[{host}]{port_part}"))
    } else {
        let (host, port_part) = match rest.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    bail!("{field} IPv6 地址必须使用方括号: {value}");
                }
                validate_port(field, port)?;
                (host, format!(":{port}"))
            }
            None => (rest, String::new()),
        };
        validate_hostname(field, host)?;
        (host.to_string(), format!("{host}{port_part}"))
    };
    Ok(ValidatedUpstream {
        scheme,
        host,
        host_port,
    })
}

fn validate_nginx_path(field: &str, value: &str) -> Result<()> {
    reject_control_chars(field, value)?;
    if value.trim() != value
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '{' | '}' | '"' | '\'' | '#' | '$'))
    {
        bail!("{field} 包含不安全字符: {value}");
    }
    Ok(())
}

/// 生成加固版 `dubhe.service`（含 `ExecReload=SIGHUP` 热重载与 100 万 FD 上限）。
pub fn render_dubhe_service(dubhe_bin: &str, config_path: &str, run_user: &str) -> Result<String> {
    validate_unix_user(run_user)?;
    validate_abs_path("dubhe_bin", dubhe_bin)?;
    validate_abs_path("config_path", config_path)?;
    let dubhe_bin = escape_systemd_arg(dubhe_bin)?;
    let config_path = escape_systemd_arg(config_path)?;
    Ok(format!(
        "\
[Unit]
Description=Dubhe High-Performance Proxy Kernel
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User={run_user}
Group={run_user}
ExecStartPre={dubhe_bin} check -c {config_path}
ExecStart={dubhe_bin} run -c {config_path}
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadOnlyPaths=/etc/dubhe

[Install]
WantedBy=multi-user.target
"
    ))
}

/// 生成加固版 `dubhe-tui-panel.service`（控制面 API + HTTP(S) 订阅服务 + 后台巡检）。
pub fn render_panel_service(
    tui_bin: &str,
    config_path: &str,
    data_dir: &str,
    run_user: &str,
) -> Result<String> {
    validate_unix_user(run_user)?;
    validate_abs_path("tui_bin", tui_bin)?;
    validate_abs_path("config_path", config_path)?;
    validate_abs_path("data_dir", data_dir)?;
    let tui_bin = escape_systemd_arg(tui_bin)?;
    let config_path = escape_systemd_arg(config_path)?;
    let data_dir = escape_systemd_arg(data_dir)?;
    Ok(format!(
        "\
[Unit]
Description=Dubhe-TUI Control Plane & Subscription Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={run_user}
Group={run_user}
ExecStart={tui_bin} --config {config_path} serve
Restart=on-failure
RestartSec=3s
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths={data_dir} /etc/dubhe

[Install]
WantedBy=multi-user.target
"
    ))
}

/// 生成加固版远端节点 `dubhe-tui-agent.service`（可选内置 HTTPS TLS 与 `--manage` 托管子进程）。
#[allow(clippy::too_many_arguments)]
pub fn render_agent_service(
    tui_bin: &str,
    listen: &str,
    agent_token_file: &str,
    dubhe_bin: &str,
    dubhe_config: &str,
    dubhe_api: &str,
    dubhe_api_token_file: &str,
    tls_cert: Option<&str>,
    tls_key: Option<&str>,
    manage_dubhe: bool,
    run_user: &str,
) -> Result<String> {
    validate_unix_user(run_user)?;
    validate_abs_path("tui_bin", tui_bin)?;
    validate_abs_path("agent_token_file", agent_token_file)?;
    validate_abs_path("dubhe_bin", dubhe_bin)?;
    validate_abs_path("dubhe_config", dubhe_config)?;
    validate_abs_path("dubhe_api_token_file", dubhe_api_token_file)?;
    reject_control_chars("listen", listen)?;
    let listen_addr = listen
        .parse::<std::net::SocketAddr>()
        .map_err(|_| anyhow::anyhow!("listen 必须为合法 SocketAddr: {listen}"))?;
    reject_control_chars("dubhe_api", dubhe_api)?;
    let listen = escape_systemd_arg(listen)?;
    let agent_token_file = escape_systemd_arg(agent_token_file)?;
    let dubhe_bin = escape_systemd_arg(dubhe_bin)?;
    let dubhe_config = escape_systemd_arg(dubhe_config)?;
    let dubhe_api = escape_systemd_arg(dubhe_api)?;
    let dubhe_api_token_file = escape_systemd_arg(dubhe_api_token_file)?;
    let tls_paths = match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            validate_abs_path("tls_cert", cert)?;
            validate_abs_path("tls_key", key)?;
            Some((escape_systemd_arg(cert)?, escape_systemd_arg(key)?))
        }
        (None, None) => None,
        _ => bail!("tls_cert 与 tls_key 必须同时提供"),
    };
    // 与 CLI 默认策略一致：非回环明文监听会被 Agent 拒绝启动，模板直接报错。
    if tls_paths.is_none() && !listen_addr.ip().to_canonical().is_loopback() {
        bail!("listen 为非回环地址且未配置 TLS，生成的 service 将无法启动: {listen}");
    }
    let tui_bin = escape_systemd_arg(tui_bin)?;

    let mut flags = format!(
        "  --listen {listen} \\\n  --token-file {agent_token_file} \\\n  --dubhe-bin {dubhe_bin} \\\n  --dubhe-config {dubhe_config} \\\n  --dubhe-api {dubhe_api} \\\n  --dubhe-api-token-file {dubhe_api_token_file}"
    );
    if let Some((cert, key)) = tls_paths {
        flags.push_str(&format!(" \\\n  --tls-cert {cert} \\\n  --tls-key {key}"));
    }
    if manage_dubhe {
        flags.push_str(" \\\n  --manage");
    }

    Ok(format!(
        "\
[Unit]
Description=Dubhe-TUI Remote Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={run_user}
Group={run_user}
ExecStart={tui_bin} agent \\
{flags}
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/etc/dubhe

[Install]
WantedBy=multi-user.target
"
    ))
}

/// 生成自动 HTTPS（Let's Encrypt）Caddyfile：仅反代 `/sub/*`，绝不暴露控制面 `/api/v1/*`。
pub fn render_caddyfile(sub_domain: &str, sub_upstream: &str) -> Result<String> {
    validate_hostname("Caddy sub_domain", sub_domain)?;
    let upstream = validate_upstream("Caddy sub_upstream", sub_upstream)?;
    let upstream_target = match upstream.scheme.as_deref() {
        Some(scheme) => format!("{scheme}://{}", upstream.host_port),
        None => upstream.host_port,
    };
    Ok(format!(
        "\
{sub_domain} {{
    encode gzip zstd

    header {{
        X-Robots-Tag \"noindex, nofollow\"
        X-Content-Type-Options \"nosniff\"
        Referrer-Policy \"no-referrer\"
    }}

    handle /sub/* {{
        reverse_proxy {upstream_target}
    }}

    handle {{
        respond \"Not Found\" 404
    }}
}}
"
    ))
}

const DEFAULT_UPSTREAM_CA_CERT: &str = "/etc/ssl/certs/ca-certificates.crt";

/// 生成生产 Nginx HTTPS 订阅反代配置（仅暴露 `/sub/`），HTTPS 上游使用系统 CA 校验证书。
pub fn render_nginx_conf(
    sub_domain: &str,
    sub_upstream: &str,
    cert_path: &str,
    key_path: &str,
) -> Result<String> {
    render_nginx_conf_with_ca(
        sub_domain,
        sub_upstream,
        cert_path,
        key_path,
        DEFAULT_UPSTREAM_CA_CERT,
    )
}

/// 同 [`render_nginx_conf`]，但可指定 HTTPS 上游的 CA 证书路径。
pub fn render_nginx_conf_with_ca(
    sub_domain: &str,
    sub_upstream: &str,
    cert_path: &str,
    key_path: &str,
    upstream_ca_path: &str,
) -> Result<String> {
    validate_hostname("Nginx sub_domain", sub_domain)?;
    validate_nginx_path("cert_path", cert_path)?;
    validate_nginx_path("key_path", key_path)?;
    validate_nginx_path("upstream_ca_path", upstream_ca_path)?;
    let upstream = validate_upstream("Nginx sub_upstream", sub_upstream)?;
    let scheme = upstream.scheme.as_deref().unwrap_or("http");
    let proxy_target = format!("{scheme}://{}", upstream.host_port);
    let upstream_tls = if scheme == "https" {
        format!(
            "        proxy_ssl_server_name on;\n        proxy_ssl_name {};\n        proxy_ssl_verify on;\n        proxy_ssl_trusted_certificate {};\n",
            upstream.host, upstream_ca_path
        )
    } else {
        String::new()
    };
    Ok(format!(
        "\
server {{
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name {sub_domain};

    ssl_certificate     {cert_path};
    ssl_certificate_key {key_path};
    ssl_protocols       TLSv1.2 TLSv1.3;

    add_header X-Robots-Tag \"noindex, nofollow\" always;
    add_header X-Content-Type-Options \"nosniff\" always;

    location /sub/ {{
        proxy_pass {proxy_target};
{upstream_tls}        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }}

    location / {{
        return 404;
    }}
}}
"
    ))
}

fn validate_deploy_filename(filename: &str) -> Result<()> {
    let mut components = Path::new(filename).components();
    let single_normal = matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(name)), None)
            if name == std::ffi::OsStr::new(filename)
    );
    if !single_normal || filename.contains(['\\', '\0']) {
        bail!("部署文件名非法（必须是 out_dir 下的单一文件名）: {filename:?}");
    }
    Ok(())
}

/// 将内容写入指定目录的部署文件（同目录临时文件写入并 fsync 后原子替换，权限 0644）。
pub fn write_deploy_file(
    out_dir: &Path,
    filename: &str,
    content: &str,
) -> Result<std::path::PathBuf> {
    validate_deploy_filename(filename)?;
    let path = out_dir.join(filename);
    crate::crypto::write_atomic_with_mode(&path, content.as_bytes(), 0o644)?;
    Ok(path)
}

#[cfg(test)]
#[path = "deploy_tests.rs"]
mod tests;
