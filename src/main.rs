mod cli;

use anyhow::Result;
use clap::Parser;

use cli::{Cli, Commands, default_config_path};

#[tokio::main]
async fn main() -> Result<()> {
    dubhe_tui::tls::ensure_crypto_provider();
    let cli = Cli::parse();
    let cfg_path = cli.config.unwrap_or_else(default_config_path);

    let is_ui = matches!(cli.command, None | Some(Commands::Ui(_)));
    if !is_ui {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

    match cli.command {
        Some(Commands::Init(args)) => cli::runtime::handle_init(&cfg_path, args),
        Some(Commands::Serve(args)) => cli::runtime::handle_serve(&cfg_path, *args).await,
        Some(Commands::Agent(args)) => cli::runtime::handle_agent(*args).await,
        None => cli::runtime::handle_ui(&cfg_path, None).await,
        Some(Commands::Ui(args)) => cli::runtime::handle_ui(&cfg_path, Some(args)).await,
        Some(Commands::Backup { out, db }) => cli::runtime::handle_backup(&cfg_path, out, db),
        Some(Commands::Keygen { kind }) => cli::tools::handle_keygen(&kind),
        Some(Commands::ProbeReality(args)) => {
            cli::resources::handle_probe_reality(&cfg_path, *args).await
        }
        Some(Commands::Node { action }) => cli::resources::handle_node(&cfg_path, action).await,
        Some(Commands::Inbound { action }) => {
            cli::resources::handle_inbound(&cfg_path, action).await
        }
        Some(Commands::User { action }) => cli::resources::handle_user(&cfg_path, action).await,
        Some(Commands::Cert { action }) => cli::tools::handle_cert(action),
        Some(Commands::Deploy { action }) => cli::tools::handle_deploy(action),
    }
}
