//! 生产部署模板生成器：systemd 服务单元（dubhe / panel / agent）、Caddyfile 与 Nginx HTTPS 配置。

use std::path::Path;

use anyhow::{Context, Result};

/// 生成加固版 `dubhe.service`（含 `ExecReload=SIGHUP` 热重载与 100 万 FD 上限）。
pub fn render_dubhe_service(dubhe_bin: &str, config_path: &str, run_user: &str) -> String {
    format!(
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
    )
}

/// 生成加固版 `dubhe-tui-panel.service`（控制面 API + HTTP(S) 订阅服务 + 后台巡检）。
pub fn render_panel_service(
    tui_bin: &str,
    config_path: &str,
    data_dir: &str,
    run_user: &str,
) -> String {
    format!(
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
    )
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
) -> String {
    let mut flags = format!(
        "  --listen {listen} \\\n  --token-file {agent_token_file} \\\n  --dubhe-bin {dubhe_bin} \\\n  --dubhe-config {dubhe_config} \\\n  --dubhe-api {dubhe_api} \\\n  --dubhe-api-token-file {dubhe_api_token_file}"
    );
    if let (Some(c), Some(k)) = (tls_cert, tls_key) {
        flags.push_str(&format!(" \\\n  --tls-cert {c} \\\n  --tls-key {k}"));
    }
    if manage_dubhe {
        flags.push_str(" \\\n  --manage");
    }

    format!(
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
    )
}

/// 生成自动 HTTPS（Let's Encrypt）Caddyfile：仅反代 `/sub/*`，绝不暴露控制面 `/api/v1/*`。
pub fn render_caddyfile(sub_domain: &str, sub_upstream: &str) -> String {
    format!(
        "\
{sub_domain} {{
    encode gzip zstd

    header {{
        X-Robots-Tag \"noindex, nofollow\"
        X-Content-Type-Options \"nosniff\"
        Referrer-Policy \"no-referrer\"
    }}

    handle /sub/* {{
        reverse_proxy {sub_upstream}
    }}

    handle {{
        respond \"Not Found\" 404
    }}
}}
"
    )
}

/// 生成生产 Nginx HTTPS 订阅反代配置（仅暴露 `/sub/`）。
pub fn render_nginx_conf(
    sub_domain: &str,
    sub_upstream: &str,
    cert_path: &str,
    key_path: &str,
) -> String {
    let upstream = sub_upstream
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    format!(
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
        proxy_pass http://{upstream};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }}

    location / {{
        return 404;
    }}
}}
"
    )
}

/// 将内容写入指定目录的部署文件。
pub fn write_deploy_file(
    out_dir: &Path,
    filename: &str,
    content: &str,
) -> Result<std::path::PathBuf> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("创建部署输出目录失败: {}", out_dir.display()))?;
    let path = out_dir.join(filename);
    std::fs::write(&path, content)
        .with_context(|| format!("写入部署文件失败: {}", path.display()))?;
    Ok(path)
}
