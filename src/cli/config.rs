use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use dubhe_tui::api_client::PanelClient;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PanelConfigFile {
    pub db_path: PathBuf,
    pub api_listen: String,
    pub sub_listen: String,
    pub admin_token: String,
    #[serde(default = "default_sub_base")]
    pub sub_base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_tls_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_tls_key: Option<PathBuf>,
    /// 可选：在对外订阅 HTTPS 端口挂载 WebUI 的随机隐藏路径（如 `p/K9x...`，留空则仅挂管理口）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_secret_path: Option<String>,
}

fn default_sub_base() -> String {
    "http://127.0.0.1:8080".to_owned()
}

pub fn default_config_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("dubhe-tui").join("panel.toml")
}

pub fn default_db_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("dubhe-tui").join("dubhe-tui.db")
}

pub fn load_panel_config(path: &Path) -> Result<PanelConfigFile> {
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "未找到面板配置文件 {}，请先运行 `dubhe-tui init` 初始化",
            path.display()
        )
    })?;
    toml::from_str(&text).with_context(|| format!("解析面板配置失败: {}", path.display()))
}

pub fn read_secret_arg(
    direct: Option<String>,
    file: Option<PathBuf>,
    label: &str,
) -> Result<String> {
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

pub fn build_client(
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
