use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use dubhe_tui::agent::{AgentConfig, run_agent_with_policy};
use dubhe_tui::api_client::PanelClient;
use dubhe_tui::crypto::{generate_secret_token, write_private_atomic};
use dubhe_tui::db::Store;
use dubhe_tui::models::AppSettings;
use dubhe_tui::server::run_server;
use dubhe_tui::tls::TlsIdentity;
use dubhe_tui::tui::run_tui;

use super::args::{AgentArgs, InitArgs, ServeArgs, UiArgs};
use super::config::{
    PanelConfigFile, build_client, default_db_path, load_panel_config, read_secret_arg,
};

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

pub fn handle_init(cfg_path: &Path, args: InitArgs) -> Result<()> {
    if cfg_path.exists() && !args.force {
        bail!(
            "配置文件 {} 已存在（如需覆盖请追加 --force）",
            cfg_path.display()
        );
    }
    let db_path = args.db.unwrap_or_else(default_db_path);
    let admin_token = generate_secret_token(24);
    let cfg = PanelConfigFile {
        db_path: db_path.clone(),
        api_listen: args.api_listen.clone(),
        sub_listen: args.sub_listen.clone(),
        admin_token: admin_token.clone(),
        sub_base_url: args.sub_base_url.clone(),
        sub_tls_cert: None,
        sub_tls_key: None,
        web_secret_path: None,
    };
    let store = Store::open(&db_path)?;
    store.save_settings(&AppSettings {
        sub_base_url: args.sub_base_url.clone(),
        profile_title: "Dubhe".to_owned(),
        sync_interval_secs: 10,
        sub_exclude_offline: false,
        sub_route_mode: "rule".to_owned(),
    })?;
    let toml_text = toml::to_string_pretty(&cfg)?;
    write_private_atomic(cfg_path, toml_text.as_bytes())?;
    println!("初始化完成:");
    println!("  配置文件:   {}", cfg_path.display());
    println!("  数据库:     {}", db_path.display());
    println!("  管理 API:   http://{}", args.api_listen);
    println!(
        "  订阅服务:   http://{}  (对外根地址: {})",
        args.sub_listen, args.sub_base_url
    );
    println!("  管理员Token: {admin_token}");
    println!("\n下一步:");
    println!("  1) 启动控制面与订阅服务: dubhe-tui serve");
    println!("  2) 启动交互式终端界面:   dubhe-tui ui");
    Ok(())
}

pub async fn handle_serve(cfg_path: &Path, args: ServeArgs) -> Result<()> {
    let file_cfg = load_panel_config(cfg_path).ok();
    let api_addr: SocketAddr = match args.api_listen {
        Some(a) => a,
        None => file_cfg
            .as_ref()
            .map(|c| c.api_listen.as_str())
            .unwrap_or("127.0.0.1:9190")
            .parse()
            .context("无效 api_listen 地址")?,
    };
    let sub_addr: SocketAddr = match args.sub_listen {
        Some(a) => a,
        None => file_cfg
            .as_ref()
            .map(|c| c.sub_listen.as_str())
            .unwrap_or("0.0.0.0:8080")
            .parse()
            .context("无效 sub_listen 地址")?,
    };
    let cert = args
        .sub_tls_cert
        .or_else(|| file_cfg.as_ref().and_then(|c| c.sub_tls_cert.clone()));
    let key = args
        .sub_tls_key
        .or_else(|| file_cfg.as_ref().and_then(|c| c.sub_tls_key.clone()));
    let sub_tls = TlsIdentity::from_optional(cert, key, "订阅服务 HTTPS")?;
    let db_path = args
        .db
        .or_else(|| file_cfg.as_ref().map(|c| c.db_path.clone()))
        .unwrap_or_else(default_db_path);
    let admin_token = args
        .token
        .or_else(|| file_cfg.as_ref().map(|c| c.admin_token.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!("缺少 admin_token（请先执行 dubhe-tui init 或传 --token）")
        })?;
    let web_path = args
        .web_secret_path
        .or_else(|| file_cfg.as_ref().and_then(|c| c.web_secret_path.clone()));
    let store = Store::open(&db_path)?;
    run_server(api_addr, sub_addr, sub_tls, admin_token, store, web_path).await
}

pub async fn handle_agent(args: AgentArgs) -> Result<()> {
    let agent_token = read_secret_arg(args.token, args.token_file, "--token")?;
    let api_token = read_secret_arg(
        args.dubhe_api_token,
        args.dubhe_api_token_file,
        "--dubhe-api-token",
    )?;
    let tls = TlsIdentity::from_optional(args.tls_cert, args.tls_key, "Agent HTTPS")?;
    run_agent_with_policy(
        AgentConfig {
            listen: args.listen,
            agent_token,
            dubhe_bin: args.dubhe_bin,
            dubhe_config_path: args.dubhe_config,
            dubhe_api_addr: args.dubhe_api,
            dubhe_api_token: api_token,
            dubhe_pid_file: args.dubhe_pid_file,
            manage_process: args.manage,
            tls,
        },
        args.allow_insecure_listen,
    )
    .await
}

pub async fn handle_ui(cfg_path: &Path, args: Option<UiArgs>) -> Result<()> {
    let Some(args) = args else {
        let client = build_client(cfg_path, None, None)?;
        return run_tui(client, None).await;
    };
    if args.standalone {
        let (client, store, sync_bg, bg) =
            start_standalone_embedded(cfg_path, args.sub_listen).await?;
        let ui_res = run_tui(client, args.theme.as_deref()).await;
        sync_bg.abort();
        bg.abort();
        store.checkpoint_wal();
        ui_res
    } else {
        let client = build_client(cfg_path, args.server, args.token)?;
        run_tui(client, args.theme.as_deref()).await
    }
}

pub fn handle_backup(cfg_path: &Path, out: PathBuf, db: Option<PathBuf>) -> Result<()> {
    let file_cfg = load_panel_config(cfg_path).ok();
    let db_path = db
        .or_else(|| file_cfg.as_ref().map(|c| c.db_path.clone()))
        .unwrap_or_else(default_db_path);
    let store = Store::open(&db_path)?;
    store.backup_to(&out)?;
    println!("SQLite 在线一致备份已完成: {}", out.display());
    Ok(())
}
