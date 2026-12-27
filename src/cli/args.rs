use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "dubhe-tui",
    version,
    about = "Dubhe 多节点代理内核 TUI 管理台、控制面守护进程、远端 Agent 与 URL 订阅服务"
)]
pub struct Cli {
    /// 面板配置文件路径（默认 ~/.config/dubhe-tui/panel.toml）
    #[arg(long, global = true, env = "DUBHE_TUI_CONFIG")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// 一键初始化面板配置、随机 Token 与 SQLite 数据库
    Init(InitArgs),
    /// 启动控制面守护进程（管理 API + HTTP/HTTPS 订阅服务 + 7x24h 多节点记账与到期自动巡检）
    Serve(Box<ServeArgs>),
    /// 在远端 dubhe VPS 上启动轻量节点代理（安全桥接回环 Admin API 与 SIGHUP 原子部署）
    Agent(Box<AgentArgs>),
    /// 启动交互式 6 标签终端 TUI（缺省子命令）
    Ui(UiArgs),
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
    ProbeReality(Box<ProbeRealityArgs>),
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

#[derive(Args)]
pub struct InitArgs {
    #[arg(long, default_value = "127.0.0.1:9190")]
    pub api_listen: String,
    #[arg(long, default_value = "0.0.0.0:8080")]
    pub sub_listen: String,
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    pub sub_base_url: String,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct ServeArgs {
    #[arg(long)]
    pub api_listen: Option<SocketAddr>,
    #[arg(long)]
    pub sub_listen: Option<SocketAddr>,
    /// 可选：为订阅服务启用原生 HTTPS 的 PEM 证书路径
    #[arg(long)]
    pub sub_tls_cert: Option<PathBuf>,
    /// 可选：为订阅服务启用原生 HTTPS 的 PEM 私钥路径
    #[arg(long)]
    pub sub_tls_key: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long, env = "DUBHE_TUI_TOKEN")]
    pub token: Option<String>,
    /// 可选：在订阅 HTTPS 端口启用 WebUI 的随机隐藏路径（至少 8 字符，如 `p/K9x...`）
    #[arg(long, env = "DUBHE_TUI_WEB_SECRET_PATH")]
    pub web_secret_path: Option<String>,
}

#[derive(Args)]
pub struct AgentArgs {
    /// Agent 监听地址（默认仅回环；公网部署请显式监听并配置 --tls-cert/--tls-key）
    #[arg(long, default_value = "127.0.0.1:9290")]
    pub listen: SocketAddr,
    /// Agent Bearer 认证密钥（或通过 --token-file 读取）
    #[arg(long, env = "DUBHE_AGENT_TOKEN")]
    pub token: Option<String>,
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// dubhe 内核可执行文件路径
    #[arg(long, default_value = "dubhe")]
    pub dubhe_bin: String,
    /// dubhe 配置文件路径
    #[arg(long, default_value = "/etc/dubhe/config.json")]
    pub dubhe_config: PathBuf,
    /// 本机 dubhe 回环 Admin API 地址
    #[arg(long, default_value = "127.0.0.1:9090")]
    pub dubhe_api: String,
    /// 本机 dubhe Admin API Token（或通过 --dubhe-api-token-file 读取）
    #[arg(long, env = "DUBHE_API_TOKEN")]
    pub dubhe_api_token: Option<String>,
    #[arg(long)]
    pub dubhe_api_token_file: Option<PathBuf>,
    /// 可选 PID 文件路径
    #[arg(long)]
    pub dubhe_pid_file: Option<PathBuf>,
    /// 可选：为 Agent 启用原生 HTTPS 的 PEM 证书路径
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    /// 可选：为 Agent 启用原生 HTTPS 的 PEM 私钥路径
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    /// 仅在私网/Tailscale 地址上显式允许无 TLS 明文监听（公网仍强制 TLS）
    #[arg(long)]
    pub allow_insecure_listen: bool,
    /// 直接由 Agent 托管启动并守护 `dubhe run` 子进程
    #[arg(long)]
    pub manage: bool,
}

#[derive(Args)]
pub struct UiArgs {
    /// 控制面地址（省略则自动读取 panel.toml）
    #[arg(long, env = "DUBHE_TUI_SERVER")]
    pub server: Option<String>,
    /// 控制面 Bearer Token
    #[arg(long, env = "DUBHE_TUI_TOKEN")]
    pub token: Option<String>,
    /// 单进程免配置直启模式（内置拉起控制面与订阅服务，适合本机快速管理）
    #[arg(long)]
    pub standalone: bool,
    /// standalone 模式下订阅监听地址
    #[arg(long, default_value = "0.0.0.0:8080")]
    pub sub_listen: SocketAddr,
    /// 初始配色主题（mocha / tokyo / nord / hc）
    #[arg(long)]
    pub theme: Option<String>,
}

#[derive(Args)]
pub struct ProbeRealityArgs {
    /// 可选：指定控制面中的节点 ID（经面板 API 探测，Agent 节点将在远端 VPS 本机执行）
    #[arg(long)]
    pub node: Option<i64>,
    /// 可选：本机直测时的部署公网域名或 IP（用于同段邻近度评分与 `/24` 邻居扫描）
    #[arg(long)]
    pub host: Option<String>,
    /// 扫描目标 IP 同 `/24` 邻居 443 端口（仅建议在本地电脑执行；云 VPS 上扫段可能触发机房风控！）
    #[arg(long)]
    pub scan_neighbors: bool,
    /// 同 `/24` 邻居扫描上限（默认 48，范围 1..=254）
    #[arg(long, default_value_t = 48)]
    pub neighbor_limit: usize,
    /// 额外追加探测的域名（逗号分隔）
    #[arg(long)]
    pub domains: Option<String>,
    /// 输出排行榜条数上限（默认 15，0 表示全部）
    #[arg(long, default_value_t = 15)]
    pub top: usize,
    /// 单目标探测超时毫秒数（默认 2200）
    #[arg(long, default_value_t = 2200)]
    pub timeout_ms: u64,
    /// 一键将推荐的伪装目标应用到指定入站 ID 并触发热更新（需面板运行中）
    #[arg(long)]
    pub apply_inbound: Option<i64>,
    /// 允许 Cloudflare CDN 且取消其他 CDN 降权（默认严格排除 CF 防隧道偷流量、其他 CDN 降权）
    #[arg(long)]
    pub allow_shared_cdn: bool,
    /// 以 JSON 格式输出完整探测报告
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand)]
pub enum CertCmd {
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
pub enum DeployCmd {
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

#[derive(Args)]
pub struct NodeAddArgs {
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub host: String,
    #[arg(long, default_value = "default")]
    pub group: String,
    #[arg(long, default_value = "local")]
    pub mode: String,
    #[arg(long, default_value = "dubhe")]
    pub dubhe_bin: String,
    #[arg(long, default_value = "/etc/dubhe/config.json")]
    pub dubhe_config: String,
    #[arg(long, default_value = "127.0.0.1:9090")]
    pub dubhe_api: String,
    #[arg(long, default_value = "")]
    pub dubhe_api_token: String,
    #[arg(long)]
    pub agent_url: Option<String>,
    #[arg(long)]
    pub agent_token: Option<String>,
    /// 节点计费流量倍率（默认 1.0）
    #[arg(long, default_value_t = 1.0)]
    pub multiplier: f64,
    /// 可选节点月度流量配额（例如 1TB / 1.5TB / 500GB；0 表示不限）
    #[arg(long, default_value = "0")]
    pub quota: String,
    /// 可选节点每月自动重置流量日（1..=28）
    #[arg(long)]
    pub reset_day: Option<u8>,
    /// 可选自定义 CA / 自签证书 PEM 文件路径，用于校验自签 HTTPS Agent
    #[arg(long)]
    pub agent_ca_cert: Option<String>,
}

#[derive(Subcommand)]
pub enum NodeCmd {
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

#[derive(Args)]
pub struct InboundAddArgs {
    #[arg(long)]
    pub node_id: i64,
    #[arg(long)]
    pub tag: String,
    #[arg(long)]
    pub protocol: String,
    #[arg(long, default_value = "0.0.0.0")]
    pub listen_ip: String,
    #[arg(long)]
    pub port: u16,
    #[arg(long)]
    pub public_port: Option<u16>,
    #[arg(long)]
    pub sni: Option<String>,
    #[arg(long)]
    pub cert: Option<String>,
    #[arg(long)]
    pub key: Option<String>,
    /// 可选正交传输层（ws / grpc / xhttp / httpupgrade / kcp / http / quic）
    #[arg(long)]
    pub transport: Option<String>,
    /// 可选完整 InboundParams JSON（用于设置 kTLS / VLESS Encryption / ProxyProtocol / NW3 / Snell / ShadowTLS 等全部高级参数）
    #[arg(long)]
    pub params_json: Option<String>,
}

#[derive(Subcommand)]
pub enum InboundCmd {
    List,
    Add(Box<InboundAddArgs>),
}

#[derive(Subcommand)]
pub enum UserCmd {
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
