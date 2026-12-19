use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use dubhe_tui::agent::{AgentConfig, run_agent};
use dubhe_tui::api_client::PanelClient;
use dubhe_tui::cert::{
    AcmeIssueRequest, generate_self_signed, inspect_certificate, issue_acme_certificate,
};
use dubhe_tui::crypto::{
    generate_nw3_key, generate_reality_keypair, generate_secret_token, generate_short_id,
    generate_snell_psk, generate_ss2022_psk, generate_uuid, generate_wireguard_keypair,
    write_private_atomic,
};
use dubhe_tui::db::Store;
use dubhe_tui::deploy::{
    render_agent_service, render_caddyfile, render_dubhe_service, render_nginx_conf,
    render_panel_service, write_deploy_file,
};
use dubhe_tui::format::{format_bytes, format_expiry, parse_quota_bytes, render_terminal_qr};
use dubhe_tui::models::{
    AppSettings, CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundParams,
    InboundProtocol, NodeExtraConfig, NodeMode, RealityProbeRequest, parse_date_end_ms,
};
use dubhe_tui::reality_probe::{format_probe_report_text, probe_reality_targets};
use dubhe_tui::server::run_server;
use dubhe_tui::tls::TlsIdentity;
use dubhe_tui::tui::run_tui;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PanelConfigFile {
    db_path: PathBuf,
    api_listen: String,
    sub_listen: String,
    admin_token: String,
    #[serde(default = "default_sub_base")]
    sub_base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sub_tls_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sub_tls_key: Option<PathBuf>,
    /// 可选：在对外订阅 HTTPS 端口挂载 WebUI 的随机隐藏路径（如 `p/K9x...`，留空则仅挂管理口）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_secret_path: Option<String>,
}

fn default_sub_base() -> String {
    "http://127.0.0.1:8080".to_owned()
}

fn default_config_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("dubhe-tui").join("panel.toml")
}

fn default_db_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("dubhe-tui").join("dubhe-tui.db")
}

fn load_panel_config(path: &Path) -> Result<PanelConfigFile> {
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "未找到面板配置文件 {}，请先运行 `dubhe-tui init` 初始化",
            path.display()
        )
    })?;
    toml::from_str(&text).with_context(|| format!("解析面板配置失败: {}", path.display()))
}

#[derive(Parser)]
#[command(
    name = "dubhe-tui",
    version,
    about = "Dubhe 多节点代理内核 TUI 管理台、控制面守护进程、远端 Agent 与 URL 订阅服务"
)]
struct Cli {
    /// 面板配置文件路径（默认 ~/.config/dubhe-tui/panel.toml）
    #[arg(long, global = true, env = "DUBHE_TUI_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// 一键初始化面板配置、随机 Token 与 SQLite 数据库
    Init {
        #[arg(long, default_value = "127.0.0.1:9190")]
        api_listen: String,
        #[arg(long, default_value = "0.0.0.0:8080")]
        sub_listen: String,
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        sub_base_url: String,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// 启动控制面守护进程（管理 API + HTTP/HTTPS 订阅服务 + 7x24h 多节点记账与到期自动巡检）
    Serve {
        #[arg(long)]
        api_listen: Option<SocketAddr>,
        #[arg(long)]
        sub_listen: Option<SocketAddr>,
        /// 可选：为订阅服务启用原生 HTTPS 的 PEM 证书路径
        #[arg(long)]
        sub_tls_cert: Option<PathBuf>,
        /// 可选：为订阅服务启用原生 HTTPS 的 PEM 私钥路径
        #[arg(long)]
        sub_tls_key: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, env = "DUBHE_TUI_TOKEN")]
        token: Option<String>,
        /// 可选：在订阅 HTTPS 端口启用 WebUI 的随机隐藏路径（至少 8 字符，如 `p/K9x...`）
        #[arg(long, env = "DUBHE_TUI_WEB_SECRET_PATH")]
        web_secret_path: Option<String>,
    },
    /// 在远端 dubhe VPS 上启动轻量节点代理（安全桥接回环 Admin API 与 SIGHUP 原子部署）
    Agent {
        /// Agent 监听地址（建议仅绑定私网/Tailscale 或启用 --tls-cert/--tls-key）
        #[arg(long, default_value = "0.0.0.0:9290")]
        listen: SocketAddr,
        /// Agent Bearer 认证密钥（或通过 --token-file 读取）
        #[arg(long, env = "DUBHE_AGENT_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// dubhe 内核可执行文件路径
        #[arg(long, default_value = "dubhe")]
        dubhe_bin: String,
        /// dubhe 配置文件路径
        #[arg(long, default_value = "/etc/dubhe/config.json")]
        dubhe_config: PathBuf,
        /// 本机 dubhe 回环 Admin API 地址
        #[arg(long, default_value = "127.0.0.1:9090")]
        dubhe_api: String,
        /// 本机 dubhe Admin API Token（或通过 --dubhe-api-token-file 读取）
        #[arg(long, env = "DUBHE_API_TOKEN")]
        dubhe_api_token: Option<String>,
        #[arg(long)]
        dubhe_api_token_file: Option<PathBuf>,
        /// 可选 PID 文件路径
        #[arg(long)]
        dubhe_pid_file: Option<PathBuf>,
        /// 可选：为 Agent 启用原生 HTTPS 的 PEM 证书路径
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// 可选：为 Agent 启用原生 HTTPS 的 PEM 私钥路径
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// 直接由 Agent 托管启动并守护 `dubhe run` 子进程
        #[arg(long)]
        manage: bool,
    },
    /// 启动交互式 6 标签终端 TUI（缺省子命令）
    Ui {
        /// 控制面地址（省略则自动读取 panel.toml）
        #[arg(long, env = "DUBHE_TUI_SERVER")]
        server: Option<String>,
        /// 控制面 Bearer Token
        #[arg(long, env = "DUBHE_TUI_TOKEN")]
        token: Option<String>,
        /// 单进程免配置直启模式（内置拉起控制面与订阅服务，适合本机快速管理）
        #[arg(long)]
        standalone: bool,
        /// standalone 模式下订阅监听地址
        #[arg(long, default_value = "0.0.0.0:8080")]
        sub_listen: SocketAddr,
        /// 初始配色主题（mocha / tokyo / nord / hc）
        #[arg(long)]
        theme: Option<String>,
    },
    /// 在线一致备份 SQLite 数据库（基于 VACUUM INTO，零锁阻塞）
    Backup {
        /// 备份输出文件路径
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// 快捷生成协议密钥（reality / wireguard / ss2022 / uuid / token）
    Keygen {
        #[arg(value_name = "KIND")]
        kind: String,
    },
    /// 动态探测与当前部署 IP 最近且支持 TLS 1.3 + H2 + 双栈健康的 REALITY / ShadowTLS 伪装目标
    ProbeReality {
        /// 可选：指定控制面中的节点 ID（经面板 API 探测，Agent 节点将在远端 VPS 本机执行）
        #[arg(long)]
        node: Option<i64>,
        /// 可选：本机直测时的部署公网域名或 IP（用于同段邻近度评分与 `/24` 邻居扫描）
        #[arg(long)]
        host: Option<String>,
        /// 扫描目标 IP 同 `/24` 邻居 443 端口（仅建议在本地电脑执行；云 VPS 上扫段可能触发机房风控！）
        #[arg(long)]
        scan_neighbors: bool,
        /// 同 `/24` 邻居扫描上限（默认 48，范围 1..=254）
        #[arg(long, default_value_t = 48)]
        neighbor_limit: usize,
        /// 额外追加探测的域名（逗号分隔）
        #[arg(long)]
        domains: Option<String>,
        /// 输出排行榜条数上限（默认 15，0 表示全部）
        #[arg(long, default_value_t = 15)]
        top: usize,
        /// 单目标探测超时毫秒数（默认 2200）
        #[arg(long, default_value_t = 2200)]
        timeout_ms: u64,
        /// 一键将推荐的伪装目标应用到指定入站 ID 并触发热更新（需面板运行中）
        #[arg(long)]
        apply_inbound: Option<i64>,
        /// 允许 Cloudflare CDN 且取消其他 CDN 降权（默认严格排除 CF 防隧道偷流量、其他 CDN 降权）
        #[arg(long)]
        allow_shared_cdn: bool,
        /// 以 JSON 格式输出完整探测报告
        #[arg(long)]
        json: bool,
    },
    /// 命令行节点管理
    Node {
        #[command(subcommand)]
        action: NodeCmd,
    },
    /// 命令行入站管理
    Inbound {
        #[command(subcommand)]
        action: InboundCmd,
    },
    /// 命令行用户、用量、到期与订阅管理
    User {
        #[command(subcommand)]
        action: UserCmd,
    },
    /// TLS 证书签发、ACME 协同与到期巡检工具
    Cert {
        #[command(subcommand)]
        action: CertCmd,
    },
    /// 生成生产环境 systemd / Caddy / Nginx 部署模板
    Deploy {
        #[command(subcommand)]
        action: DeployCmd,
    },
}

#[derive(Subcommand)]
enum CertCmd {
    /// 纯 Rust 生成 ECDSA 自签名证书（cert.pem + 0600 key.pem）
    SelfSigned {
        /// 域名或 IP，逗号分隔（例如 sub.example.com,127.0.0.1）
        #[arg(long)]
        domains: String,
        #[arg(long, default_value_t = 3650)]
        days: u32,
        #[arg(long, default_value = "/etc/dubhe/certs")]
        out_dir: PathBuf,
    },
    /// 检查本地 PEM 证书 Subject、SAN 与剩余有效天数
    Status { path: PathBuf },
    /// 调用 acme.sh / certbot 申请 Let's Encrypt 证书并可选 SIGHUP 轮换 dubhe
    AcmeIssue {
        #[arg(long)]
        domain: String,
        #[arg(long)]
        email: String,
        #[arg(long, default_value = "/etc/dubhe/certs")]
        out_dir: PathBuf,
        #[arg(long)]
        webroot: Option<PathBuf>,
        #[arg(long)]
        staging: bool,
        #[arg(long)]
        dubhe_config: Option<PathBuf>,
        #[arg(long)]
        dubhe_pid_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DeployCmd {
    /// 生成加固版 systemd 单元文件（role 可选 dubhe / panel / agent / all）
    Systemd {
        #[arg(long, default_value = "all")]
        role: String,
        #[arg(long, default_value = "/usr/local/bin/dubhe")]
        dubhe_bin: String,
        #[arg(long, default_value = "/usr/local/bin/dubhe-tui")]
        tui_bin: String,
        #[arg(long, default_value = "/etc/dubhe/config.json")]
        dubhe_config: String,
        #[arg(long, default_value = "/etc/dubhe-tui/panel.toml")]
        panel_config: String,
        #[arg(long, default_value = "/var/lib/dubhe-tui")]
        data_dir: String,
        #[arg(long, default_value = "dubhe")]
        user: String,
        /// 输出目录；省略则打印到标准输出
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// 生成自动 HTTPS（Let's Encrypt）Caddyfile，仅暴露 /sub/*
    Caddy {
        #[arg(long)]
        sub_domain: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        sub_upstream: String,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// 生成 Nginx HTTPS 订阅反代配置
    Nginx {
        #[arg(long)]
        sub_domain: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        sub_upstream: String,
        #[arg(long, default_value = "/etc/dubhe/certs/cert.pem")]
        cert: String,
        #[arg(long, default_value = "/etc/dubhe/certs/key.pem")]
        key: String,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct NodeAddArgs {
    #[arg(long)]
    name: String,
    #[arg(long)]
    host: String,
    #[arg(long, default_value = "default")]
    group: String,
    #[arg(long, default_value = "local")]
    mode: String,
    #[arg(long, default_value = "dubhe")]
    dubhe_bin: String,
    #[arg(long, default_value = "/etc/dubhe/config.json")]
    dubhe_config: String,
    #[arg(long, default_value = "127.0.0.1:9090")]
    dubhe_api: String,
    #[arg(long, default_value = "")]
    dubhe_api_token: String,
    #[arg(long)]
    agent_url: Option<String>,
    #[arg(long)]
    agent_token: Option<String>,
    /// 节点计费流量倍率（默认 1.0）
    #[arg(long, default_value_t = 1.0)]
    multiplier: f64,
    /// 可选节点月度流量配额（例如 1TB / 1.5TB / 500GB；0 表示不限）
    #[arg(long, default_value = "0")]
    quota: String,
    /// 可选节点每月自动重置流量日（1..=28）
    #[arg(long)]
    reset_day: Option<u8>,
    /// 可选自定义 CA / 自签证书 PEM 文件路径，用于校验自签 HTTPS Agent
    #[arg(long)]
    agent_ca_cert: Option<String>,
}

#[derive(Subcommand)]
enum NodeCmd {
    List,
    Add(Box<NodeAddArgs>),
    Sync {
        id: i64,
    },
    /// 清零指定节点本账期已用流量并解除超额熔断
    ResetTraffic {
        id: i64,
    },
    /// 查看节点最近日志（Agent 日志缓冲或本机 journalctl）
    Logs {
        id: i64,
        #[arg(long, default_value_t = 100)]
        tail: usize,
    },
    /// 查看节点部署历史或一键回滚至指定 deployment_id
    Rollback {
        id: i64,
        deployment_id: String,
    },
    /// 配置节点级 Dubhe v2 高级区块（outbounds / route / dns / sniffing / limits / services / geo）
    SetExtras {
        id: i64,
        /// JSON 文件路径（与 --json / --clear 三选一）
        #[arg(long)]
        file: Option<PathBuf>,
        /// 内联 JSON 字符串
        #[arg(long)]
        json: Option<String>,
        /// 清空节点高级配置
        #[arg(long)]
        clear: bool,
    },
}

#[derive(clap::Args)]
struct InboundAddArgs {
    #[arg(long)]
    node_id: i64,
    #[arg(long)]
    tag: String,
    #[arg(long)]
    protocol: String,
    #[arg(long, default_value = "0.0.0.0")]
    listen_ip: String,
    #[arg(long)]
    port: u16,
    #[arg(long)]
    public_port: Option<u16>,
    #[arg(long)]
    sni: Option<String>,
    #[arg(long)]
    cert: Option<String>,
    #[arg(long)]
    key: Option<String>,
    /// 可选正交传输层（ws / grpc / xhttp / httpupgrade / kcp / http / quic）
    #[arg(long)]
    transport: Option<String>,
    /// 可选完整 InboundParams JSON（用于设置 kTLS / VLESS Encryption / ProxyProtocol / NW3 / Snell / ShadowTLS 等全部高级参数）
    #[arg(long)]
    params_json: Option<String>,
}

#[derive(Subcommand)]
enum InboundCmd {
    List,
    Add(Box<InboundAddArgs>),
}

#[derive(Subcommand)]
enum UserCmd {
    List,
    Add {
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long, default_value = "0")]
        quota: String,
        #[arg(long, default_value = "0")]
        days: i64,
        #[arg(long)]
        expires: Option<String>,
        #[arg(long)]
        reset_day: Option<u8>,
        #[arg(long, default_value = "*")]
        groups: String,
    },
    Renew {
        id: i64,
        #[arg(long, default_value = "30")]
        days: i64,
        #[arg(long)]
        reset_traffic: bool,
    },
    ResetTraffic {
        id: i64,
    },
    Sub {
        id: i64,
        #[arg(long)]
        qr: bool,
    },
}

fn read_secret_arg(direct: Option<String>, file: Option<PathBuf>, label: &str) -> Result<String> {
    if let Some(val) = direct.filter(|s| !s.trim().is_empty()) {
        return Ok(val.trim().to_owned());
    }
    if let Some(path) = file {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("读取 {label} 文件失败: {}", path.display()))?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            bail!("{label} 文件为空: {}", path.display());
        }
        return Ok(trimmed.to_owned());
    }
    bail!("必须提供 {label} 或其密钥文件")
}

fn build_client(
    cfg_path: &Path,
    server: Option<String>,
    token: Option<String>,
) -> Result<PanelClient> {
    match (server, token) {
        (Some(s), Some(t)) => PanelClient::new(&s, &t),
        (srv_opt, tok_opt) => {
            let cfg = load_panel_config(cfg_path)?;
            let url = srv_opt.unwrap_or(cfg.api_listen);
            let tok = tok_opt.unwrap_or(cfg.admin_token);
            PanelClient::new(&url, &tok)
        }
    }
}

/// 单进程直启模式：自动初始化/打开本地 SQLite，在进程内拉起控制面 API + 订阅服务，返回直连客户端与优雅清理句柄。
async fn start_standalone_embedded(
    cfg_path: &Path,
    sub_listen: SocketAddr,
) -> Result<(
    PanelClient,
    Store,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
)> {
    let file_cfg = load_panel_config(cfg_path).ok();
    let db_path = file_cfg
        .as_ref()
        .map(|c| c.db_path.clone())
        .unwrap_or_else(default_db_path);
    let admin_token = file_cfg
        .as_ref()
        .map(|c| c.admin_token.clone())
        .unwrap_or_else(|| generate_secret_token(24));
    let web_secret_path = file_cfg.as_ref().and_then(|c| c.web_secret_path.clone());
    let sub_tls = file_cfg
        .as_ref()
        .map(|c| {
            TlsIdentity::from_optional(
                c.sub_tls_cert.clone(),
                c.sub_tls_key.clone(),
                "订阅服务 HTTPS",
            )
        })
        .transpose()?
        .flatten();

    let store = Store::open(&db_path)?;
    let sync = dubhe_tui::sync::SyncEngine::new(store.clone());
    let sync_bg = sync.clone().spawn_background();

    let state = dubhe_tui::server::ControlState::new(store.clone(), sync, admin_token.clone());

    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let api_addr = api_listener.local_addr()?;
    let sub_listener = tokio::net::TcpListener::bind(sub_listen)
        .await
        .with_context(|| format!("standalone 订阅监听绑定失败: {sub_listen}"))?;

    let api_router = dubhe_tui::server::build_admin_router(state.clone());
    let sub_router = dubhe_tui::server::build_subscription_router_with_web(
        state,
        web_secret_path.as_deref(),
        sub_tls.is_some(),
    );

    let bg = tokio::spawn(async move {
        let _ = tokio::join!(
            async {
                let _ = axum::serve(
                    api_listener,
                    api_router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await;
            },
            async {
                let _ = dubhe_tui::tls::serve_router_maybe_tls(
                    sub_listener,
                    sub_router,
                    sub_tls.as_ref(),
                )
                .await;
            }
        );
    });

    let client = PanelClient::new(&format!("http://{api_addr}"), &admin_token)?;
    Ok((client, store, sync_bg, bg))
}

#[tokio::main]
async fn main() -> Result<()> {
    dubhe_tui::tls::ensure_crypto_provider();
    let cli = Cli::parse();
    let cfg_path = cli.config.unwrap_or_else(default_config_path);

    let is_ui = matches!(cli.command, None | Some(Commands::Ui { .. }));
    if !is_ui {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

    match cli.command {
        Some(Commands::Init {
            api_listen,
            sub_listen,
            sub_base_url,
            db,
            force,
        }) => {
            if cfg_path.exists() && !force {
                bail!(
                    "配置文件 {} 已存在（如需覆盖请追加 --force）",
                    cfg_path.display()
                );
            }
            let db_path = db.unwrap_or_else(default_db_path);
            let admin_token = generate_secret_token(24);
            let cfg = PanelConfigFile {
                db_path: db_path.clone(),
                api_listen: api_listen.clone(),
                sub_listen: sub_listen.clone(),
                admin_token: admin_token.clone(),
                sub_base_url: sub_base_url.clone(),
                sub_tls_cert: None,
                sub_tls_key: None,
                web_secret_path: None,
            };
            let store = Store::open(&db_path)?;
            store.save_settings(&AppSettings {
                sub_base_url: sub_base_url.clone(),
                profile_title: "Dubhe".to_owned(),
                sync_interval_secs: 10,
                sub_exclude_offline: false,
                sub_route_mode: "rule".to_owned(),
            })?;
            let toml_text = toml::to_string_pretty(&cfg)?;
            write_private_atomic(&cfg_path, toml_text.as_bytes())?;
            println!("初始化完成:");
            println!("  配置文件:   {}", cfg_path.display());
            println!("  数据库:     {}", db_path.display());
            println!("  管理 API:   http://{api_listen}");
            println!("  订阅服务:   http://{sub_listen}  (对外根地址: {sub_base_url})");
            println!("  管理员Token: {admin_token}");
            println!("\n下一步:");
            println!("  1) 启动控制面与订阅服务: dubhe-tui serve");
            println!("  2) 启动交互式终端界面:   dubhe-tui ui");
        }
        Some(Commands::Serve {
            api_listen,
            sub_listen,
            sub_tls_cert,
            sub_tls_key,
            db,
            token,
            web_secret_path,
        }) => {
            let file_cfg = load_panel_config(&cfg_path).ok();
            let api_addr: SocketAddr = match api_listen {
                Some(a) => a,
                None => file_cfg
                    .as_ref()
                    .map(|c| c.api_listen.as_str())
                    .unwrap_or("127.0.0.1:9190")
                    .parse()
                    .context("无效 api_listen 地址")?,
            };
            let sub_addr: SocketAddr = match sub_listen {
                Some(a) => a,
                None => file_cfg
                    .as_ref()
                    .map(|c| c.sub_listen.as_str())
                    .unwrap_or("0.0.0.0:8080")
                    .parse()
                    .context("无效 sub_listen 地址")?,
            };
            let cert =
                sub_tls_cert.or_else(|| file_cfg.as_ref().and_then(|c| c.sub_tls_cert.clone()));
            let key = sub_tls_key.or_else(|| file_cfg.as_ref().and_then(|c| c.sub_tls_key.clone()));
            let sub_tls = TlsIdentity::from_optional(cert, key, "订阅服务 HTTPS")?;
            let db_path = db
                .or_else(|| file_cfg.as_ref().map(|c| c.db_path.clone()))
                .unwrap_or_else(default_db_path);
            let admin_token = token
                .or_else(|| file_cfg.as_ref().map(|c| c.admin_token.clone()))
                .ok_or_else(|| {
                    anyhow::anyhow!("缺少 admin_token（请先执行 dubhe-tui init 或传 --token）")
                })?;
            let web_path = web_secret_path
                .or_else(|| file_cfg.as_ref().and_then(|c| c.web_secret_path.clone()));
            let store = Store::open(&db_path)?;
            run_server(api_addr, sub_addr, sub_tls, admin_token, store, web_path).await?;
        }
        Some(Commands::Agent {
            listen,
            token,
            token_file,
            dubhe_bin,
            dubhe_config,
            dubhe_api,
            dubhe_api_token,
            dubhe_api_token_file,
            dubhe_pid_file,
            tls_cert,
            tls_key,
            manage,
        }) => {
            let agent_token = read_secret_arg(token, token_file, "--token")?;
            let api_token =
                read_secret_arg(dubhe_api_token, dubhe_api_token_file, "--dubhe-api-token")?;
            let tls = TlsIdentity::from_optional(tls_cert, tls_key, "Agent HTTPS")?;
            run_agent(AgentConfig {
                listen,
                agent_token,
                dubhe_bin,
                dubhe_config_path: dubhe_config,
                dubhe_api_addr: dubhe_api,
                dubhe_api_token: api_token,
                dubhe_pid_file,
                manage_process: manage,
                tls,
            })
            .await?;
        }
        None => {
            let client = build_client(&cfg_path, None, None)?;
            run_tui(client, None).await?;
        }
        Some(Commands::Ui {
            server,
            token,
            standalone,
            sub_listen,
            theme,
        }) => {
            if standalone {
                let (client, store, sync_bg, bg) =
                    start_standalone_embedded(&cfg_path, sub_listen).await?;
                let ui_res = run_tui(client, theme.as_deref()).await;
                sync_bg.abort();
                bg.abort();
                store.checkpoint_wal();
                ui_res?;
            } else {
                let client = build_client(&cfg_path, server, token)?;
                run_tui(client, theme.as_deref()).await?;
            }
        }
        Some(Commands::Backup { out, db }) => {
            let file_cfg = load_panel_config(&cfg_path).ok();
            let db_path = db
                .or_else(|| file_cfg.as_ref().map(|c| c.db_path.clone()))
                .unwrap_or_else(default_db_path);
            let store = Store::open(&db_path)?;
            store.backup_to(&out)?;
            println!("SQLite 在线一致备份已完成: {}", out.display());
        }
        Some(Commands::Keygen { kind }) => match kind.to_ascii_lowercase().as_str() {
            "reality" => {
                let (priv_k, pub_k) = generate_reality_keypair();
                println!("private_key = {priv_k}");
                println!("public_key  = {pub_k}");
                println!("short_id    = {}", generate_short_id(8));
            }
            "wireguard" | "wg" => {
                let (priv_k, pub_k) = generate_wireguard_keypair();
                println!("private_key = {priv_k}");
                println!("public_key  = {pub_k}");
            }
            "ss2022" => {
                println!("aes-128-gcm (16B) = {}", generate_ss2022_psk(16));
                println!("aes-256-gcm (32B) = {}", generate_ss2022_psk(32));
            }
            "nw3" | "nowhere" => println!("key = {}", generate_nw3_key()),
            "snell" => println!("psk = {}", generate_snell_psk()),
            "uuid" => println!("{}", generate_uuid()),
            "token" => println!("{}", generate_secret_token(24)),
            other => {
                bail!(
                    "未知密钥类型: {other}（可选 reality / wireguard / ss2022 / nw3 / snell / uuid / token）"
                )
            }
        },
        Some(Commands::ProbeReality {
            node,
            host,
            scan_neighbors,
            neighbor_limit,
            domains,
            top,
            timeout_ms,
            apply_inbound,
            allow_shared_cdn,
            json: as_json,
        }) => {
            let extra_domains: Vec<String> = domains
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            let req = RealityProbeRequest {
                reference_host: host,
                extra_domains,
                exclude_domains: Vec::new(),
                scan_neighbors,
                neighbor_limit: Some(neighbor_limit),
                timeout_ms: Some(timeout_ms),
                allow_shared_cdn,
                top_n: Some(top),
            };

            let (report, client_opt, target_inb_opt) = if let Some(inb_id) = apply_inbound {
                let client = build_client(&cfg_path, None, None)?;
                let ov = client.overview().await?;
                let inb = ov
                    .inbounds
                    .into_iter()
                    .find(|i| i.id == inb_id)
                    .ok_or_else(|| anyhow::anyhow!("未找到入站 #{inb_id}"))?;
                let target_node_id = node.unwrap_or(inb.node_id);
                let report = client.probe_node_reality(target_node_id, &req).await?;
                (report, Some(client), Some(inb))
            } else if let Some(node_id) = node {
                let client = build_client(&cfg_path, None, None)?;
                let report = client.probe_node_reality(node_id, &req).await?;
                (report, Some(client), None)
            } else {
                (probe_reality_targets(&req).await, None, None)
            };

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_probe_report_text(&report));
            }

            if let (Some(client), Some(mut inb)) = (client_opt, target_inb_opt) {
                let Some(chosen) = report.recommended.clone() else {
                    bail!("探测未找到合格的伪装目标，未修改入站 #{}", inb.id);
                };
                match inb.protocol {
                    InboundProtocol::VlessReality => {
                        inb.params.reality_target = Some(chosen.clone());
                        inb.params.reality_server_name = Some(chosen.clone());
                    }
                    InboundProtocol::ShadowTls => {
                        inb.params.shadowtls_handshake_server = Some(chosen.clone());
                    }
                    other => {
                        bail!(
                            "入站 #{} ({}) 协议为 {}，仅 VLESS REALITY / ShadowTLS 支持伪装目标",
                            inb.id,
                            inb.tag,
                            other.label()
                        );
                    }
                }
                let updated = client
                    .update_inbound(
                        inb.id,
                        &CreateInboundRequest {
                            node_id: inb.node_id,
                            tag: inb.tag.clone(),
                            protocol: inb.protocol,
                            listen_ip: inb.listen_ip.clone(),
                            listen_port: inb.listen_port,
                            public_port: inb.public_port,
                            enabled: inb.enabled,
                            params: inb.params,
                        },
                    )
                    .await?;
                let _ = client.sync_node(updated.node_id).await;
                if !as_json {
                    println!(
                        "\n已将入站 #{} [{}] 伪装目标更新为 {} 并触发热更新",
                        updated.id, updated.tag, chosen
                    );
                }
            }
        }
        Some(Commands::Node { action }) => {
            let client = build_client(&cfg_path, None, None)?;
            match action {
                NodeCmd::List => {
                    let ov = client.overview().await?;
                    for n in ov.nodes {
                        let quota_str = if n.quota_bytes > 0 {
                            let rday = n.reset_day.map(|d| format!("@{d}日")).unwrap_or_default();
                            let over = if n.is_over_quota() { " [超额]" } else { "" };
                            format!(
                                "{}/{}{}{}",
                                format_bytes(n.used_total()),
                                format_bytes(n.quota_bytes),
                                rday,
                                over
                            )
                        } else {
                            format!("{}/∞", format_bytes(n.used_total()))
                        };
                        println!(
                            "#{:<3} {:<16} {:<20} group={:<8} mode={:<5} online={} mult={:.1}x quota={} conns={}",
                            n.id,
                            n.name,
                            n.public_host,
                            n.group_name,
                            n.mode.as_str(),
                            n.online,
                            n.traffic_multiplier,
                            quota_str,
                            n.active_connections
                        );
                    }
                }
                NodeCmd::Add(args) => {
                    let NodeAddArgs {
                        name,
                        host,
                        group,
                        mode,
                        dubhe_bin,
                        dubhe_config,
                        dubhe_api,
                        dubhe_api_token,
                        agent_url,
                        agent_token,
                        multiplier,
                        quota,
                        reset_day,
                        agent_ca_cert,
                    } = *args;
                    let quota_bytes = parse_quota_bytes(&quota)?;
                    let node = client
                        .create_node(&CreateNodeRequest {
                            name,
                            public_host: host,
                            group_name: group,
                            mode: NodeMode::parse(&mode)?,
                            enabled: true,
                            traffic_multiplier: multiplier,
                            quota_bytes: Some(quota_bytes),
                            reset_day: Some(reset_day),
                            dubhe_bin,
                            dubhe_config_path: dubhe_config,
                            dubhe_api_addr: dubhe_api,
                            dubhe_api_token,
                            dubhe_pid_file: None,
                            agent_url,
                            agent_token,
                            agent_ca_cert,
                            extra_config: None,
                        })
                        .await?;
                    println!(
                        "已新增节点 #{} {} (倍率 {:.2}x, dubhe_api_token={})",
                        node.id, node.name, node.traffic_multiplier, node.dubhe_api_token
                    );
                }
                NodeCmd::Sync { id } => {
                    let res = client.sync_node(id).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                NodeCmd::ResetTraffic { id } => {
                    let n = client.reset_node_traffic(id).await?;
                    println!("已清零节点 #{} {} 本账期流量", n.id, n.name);
                }
                NodeCmd::Logs { id, tail } => {
                    let lines = client.node_logs(id, tail).await?;
                    for line in lines {
                        println!("{line}");
                    }
                }
                NodeCmd::Rollback { id, deployment_id } => {
                    let res = client.rollback_node(id, &deployment_id).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                NodeCmd::SetExtras {
                    id,
                    file,
                    json,
                    clear,
                } => {
                    let extras: NodeExtraConfig = if clear {
                        NodeExtraConfig::default()
                    } else if let Some(path) = file {
                        let raw = std::fs::read_to_string(&path)
                            .with_context(|| format!("读取高级配置失败: {}", path.display()))?;
                        serde_json::from_str(&raw).context("解析节点高级配置 JSON 失败")?
                    } else if let Some(raw) = json {
                        serde_json::from_str(&raw).context("解析 --json 失败")?
                    } else {
                        bail!("请提供 --file <path>、--json <str> 或 --clear");
                    };
                    let node = client.update_node_extra_config(id, &extras).await?;
                    println!(
                        "已更新节点 #{} {} 的 Dubhe v2 高级配置 (active={})",
                        node.id,
                        node.name,
                        !node.extra_config.is_empty()
                    );
                }
            }
        }
        Some(Commands::Inbound { action }) => {
            let client = build_client(&cfg_path, None, None)?;
            match action {
                InboundCmd::List => {
                    let ov = client.overview().await?;
                    for i in ov.inbounds {
                        let tr = i.params.transport_type.as_deref().unwrap_or("-");
                        println!(
                            "#{:<3} node=#{:<3} {:<16} {:<14} tr={:<10} {}:{} enabled={}",
                            i.id,
                            i.node_id,
                            i.tag,
                            i.protocol.label(),
                            tr,
                            i.listen_ip,
                            i.listen_port,
                            i.enabled
                        );
                    }
                }
                InboundCmd::Add(args) => {
                    let InboundAddArgs {
                        node_id,
                        tag,
                        protocol,
                        listen_ip,
                        port,
                        public_port,
                        sni,
                        cert,
                        key,
                        transport,
                        params_json,
                    } = *args;
                    let proto = InboundProtocol::parse(&protocol)?;
                    let mut params: InboundParams = if let Some(raw) = params_json {
                        serde_json::from_str(&raw).context("解析 --params-json 失败")?
                    } else {
                        InboundParams::default()
                    };
                    if cert.is_some() {
                        params.tls_cert_path = cert;
                    }
                    if key.is_some() {
                        params.tls_key_path = key;
                    }
                    if transport.is_some() {
                        params.transport_type = transport;
                    }
                    if let Some(s) = sni {
                        params.sni = Some(s.clone());
                        if proto == InboundProtocol::VlessReality {
                            params.reality_target = Some(s.clone());
                            params.reality_server_name = Some(s);
                        } else if proto == InboundProtocol::ShadowTls {
                            params.shadowtls_handshake_server = Some(s);
                        }
                    }
                    let item = client
                        .create_inbound(&CreateInboundRequest {
                            node_id,
                            tag,
                            protocol: proto,
                            listen_ip,
                            listen_port: port,
                            public_port,
                            enabled: true,
                            params,
                        })
                        .await?;
                    println!(
                        "已新增入站 #{} {} ({})",
                        item.id,
                        item.tag,
                        item.protocol.label()
                    );
                }
            }
        }
        Some(Commands::User { action }) => {
            let client = build_client(&cfg_path, None, None)?;
            match action {
                UserCmd::List => {
                    let ov = client.overview().await?;
                    for u in ov.users {
                        println!(
                            "#{:<3} {:<14} {:<6} {}/{:<10} {}",
                            u.id,
                            u.username,
                            u.effective_status(ov.now_ms).label(),
                            format_bytes(u.used_total()),
                            if u.quota_bytes <= 0 {
                                "无限".to_owned()
                            } else {
                                format_bytes(u.quota_bytes)
                            },
                            format_expiry(u.expires_at_ms, ov.now_ms)
                        );
                    }
                }
                UserCmd::Add {
                    username,
                    note,
                    quota,
                    days,
                    expires,
                    reset_day,
                    groups,
                } => {
                    let quota_bytes = parse_quota_bytes(&quota)?;
                    let expires_at_ms = if let Some(d) = expires {
                        Some(parse_date_end_ms(&d)?)
                    } else if days > 0 {
                        Some(Timestamp::now().as_millisecond() + days * 86_400_000)
                    } else {
                        None
                    };
                    let allowed_groups: Vec<String> =
                        if groups.trim() == "*" || groups.trim().is_empty() {
                            vec![]
                        } else {
                            groups
                                .split(',')
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                                .collect()
                        };
                    let user = client
                        .create_user(&CreateUserRequest {
                            username,
                            note,
                            enabled: true,
                            allowed_groups,
                            quota_bytes,
                            expires_at_ms,
                            reset_day,
                        })
                        .await?;
                    let sub = client.user_subscription(user.id).await?;
                    println!("已创建用户 #{} {}", user.id, user.username);
                    println!("  订阅链接 (Auto):  {}", sub.url_auto);
                    println!("  Clash/Mihomo:     {}", sub.url_clash);
                    println!("  sing-box:         {}", sub.url_singbox);
                    println!("  Anywhere AJSON:   {}", sub.url_anywhere);
                }
                UserCmd::Renew {
                    id,
                    days,
                    reset_traffic,
                } => {
                    let u = client.renew_user(id, days, reset_traffic).await?;
                    println!(
                        "用户 {} 已续期 -> {}",
                        u.username,
                        format_expiry(u.expires_at_ms, Timestamp::now().as_millisecond())
                    );
                }
                UserCmd::ResetTraffic { id } => {
                    let u = client.reset_user_traffic(id).await?;
                    println!("用户 {} 流量已清零", u.username);
                }
                UserCmd::Sub { id, qr } => {
                    let sub = client.user_subscription(id).await?;
                    println!("用户:       {}", sub.username);
                    println!("Auto URL:   {}", sub.url_auto);
                    println!("Clash URL:  {}", sub.url_clash);
                    println!("sing-box:   {}", sub.url_singbox);
                    println!("Xray JSON:  {}", sub.url_xray);
                    println!("Anywhere:   {}", sub.url_anywhere);
                    println!("Base64 URI: {}", sub.url_uri);
                    println!("WireGuard:  {}", sub.url_wg);
                    println!("Userinfo:   {}", sub.userinfo_header);
                    if qr {
                        println!();
                        for line in render_terminal_qr(&sub.url_auto)? {
                            println!("{line}");
                        }
                    }
                }
            }
        }
        Some(Commands::Cert { action }) => match action {
            CertCmd::SelfSigned {
                domains,
                days,
                out_dir,
            } => {
                let list: Vec<String> = domains
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                let generated = generate_self_signed(&list, days, &out_dir)?;
                println!(
                    "已生成私有 CA + 服务端 ECDSA 证书对 (有效期 {} 天):",
                    generated.valid_days
                );
                println!("  证书: {} (CA:FALSE)", generated.cert_path.display());
                println!("  私钥: {} (0600)", generated.key_path.display());
                println!(
                    "  CA根: {} (供 --agent-ca-cert 钉扎)",
                    generated.ca_cert_path.display()
                );
                println!("  SAN:  {}", generated.domains.join(", "));
            }
            CertCmd::Status { path } => {
                let st = inspect_certificate(&path)?;
                println!("证书路径: {}", st.path.display());
                println!("Subject:  {}", st.subject);
                println!("SAN:      {}", st.sans.join(", "));
                println!("生效时间: {}", st.not_before);
                println!("到期时间: {}", st.not_after);
                println!(
                    "剩余天数: {} 天{}",
                    st.days_remaining,
                    if st.expired {
                        " [已过期!]"
                    } else if st.expiring_soon {
                        " [即将过期，请及时续签]"
                    } else {
                        " [正常]"
                    }
                );
            }
            CertCmd::AcmeIssue {
                domain,
                email,
                out_dir,
                webroot,
                staging,
                dubhe_config,
                dubhe_pid_file,
            } => {
                let outcome = issue_acme_certificate(&AcmeIssueRequest {
                    domain,
                    email,
                    out_dir,
                    webroot,
                    staging,
                    dubhe_pid_file,
                    dubhe_config_path: dubhe_config,
                })?;
                println!("ACME 签发完成 (工具: {}):", outcome.provider);
                println!("  证书: {}", outcome.cert_path.display());
                println!("  私钥: {} (0600)", outcome.key_path.display());
                if let Some(pid) = outcome.reloaded_pid {
                    println!("  已向 dubhe (PID {pid}) 发送 SIGHUP 触发零停机证书轮换");
                }
                println!("建议加入 crontab 定时续签:\n  {}", outcome.renew_hint);
            }
        },
        Some(Commands::Deploy { action }) => match action {
            DeployCmd::Systemd {
                role,
                dubhe_bin,
                tui_bin,
                dubhe_config,
                panel_config,
                data_dir,
                user,
                out_dir,
            } => {
                let files: Vec<(&str, String)> = match role.to_ascii_lowercase().as_str() {
                    "dubhe" => vec![(
                        "dubhe.service",
                        render_dubhe_service(&dubhe_bin, &dubhe_config, &user),
                    )],
                    "panel" => vec![(
                        "dubhe-tui-panel.service",
                        render_panel_service(&tui_bin, &panel_config, &data_dir, &user),
                    )],
                    "agent" => vec![(
                        "dubhe-tui-agent.service",
                        render_agent_service(
                            &tui_bin,
                            "0.0.0.0:9290",
                            "/etc/dubhe-tui/agent.token",
                            &dubhe_bin,
                            &dubhe_config,
                            "127.0.0.1:9090",
                            "/etc/dubhe/api.token",
                            Some("/etc/dubhe/certs/cert.pem"),
                            Some("/etc/dubhe/certs/key.pem"),
                            true,
                            &user,
                        ),
                    )],
                    "all" => vec![
                        (
                            "dubhe.service",
                            render_dubhe_service(&dubhe_bin, &dubhe_config, &user),
                        ),
                        (
                            "dubhe-tui-panel.service",
                            render_panel_service(&tui_bin, &panel_config, &data_dir, &user),
                        ),
                        (
                            "dubhe-tui-agent.service",
                            render_agent_service(
                                &tui_bin,
                                "0.0.0.0:9290",
                                "/etc/dubhe-tui/agent.token",
                                &dubhe_bin,
                                &dubhe_config,
                                "127.0.0.1:9090",
                                "/etc/dubhe/api.token",
                                Some("/etc/dubhe/certs/cert.pem"),
                                Some("/etc/dubhe/certs/key.pem"),
                                true,
                                &user,
                            ),
                        ),
                    ],
                    other => bail!("未知 role: {other}（可选 dubhe / panel / agent / all）"),
                };
                if let Some(dir) = out_dir {
                    for (name, content) in files {
                        let written = write_deploy_file(&dir, name, &content)?;
                        println!("已生成: {}", written.display());
                    }
                } else {
                    for (name, content) in files {
                        println!("# === {name} ===\n{content}");
                    }
                }
            }
            DeployCmd::Caddy {
                sub_domain,
                sub_upstream,
                out_dir,
            } => {
                let content = render_caddyfile(&sub_domain, &sub_upstream);
                if let Some(dir) = out_dir {
                    let p = write_deploy_file(&dir, "Caddyfile", &content)?;
                    println!("已生成: {}", p.display());
                } else {
                    print!("{content}");
                }
            }
            DeployCmd::Nginx {
                sub_domain,
                sub_upstream,
                cert,
                key,
                out_dir,
            } => {
                let content = render_nginx_conf(&sub_domain, &sub_upstream, &cert, &key);
                if let Some(dir) = out_dir {
                    let p = write_deploy_file(&dir, "dubhe-sub.conf", &content)?;
                    println!("已生成: {}", p.display());
                } else {
                    print!("{content}");
                }
            }
        },
    }
    Ok(())
}
