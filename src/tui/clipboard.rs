//! 终端剪贴板复制（OSC 52 跨 SSH + macOS/Linux 本地剪贴板回退）与订阅文件导出。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::crypto::write_private_atomic;

/// 将文本复制到剪贴板：
/// 1. 始终向 stdout 输出 OSC 52 序列（在 iTerm2 / Ghostty / WezTerm / Kitty / tmux / SSH 场景无缝生效）；
/// 2. 同时尝试调用本机 `pbcopy` / `wl-copy` / `xclip`，兼容未开启 OSC 52 的本地终端。
pub fn copy_to_clipboard(text: &str) -> Result<&'static str> {
    let encoded = STANDARD.encode(text.as_bytes());
    let osc52 = format!("\x1b]52;c;{encoded}\x07");
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(osc52.as_bytes());
    let _ = stdout.flush();
    drop(stdout);

    if try_pipe_cmd("pbcopy", &[], text) {
        return Ok("已复制 (OSC 52 + pbcopy)");
    }
    if try_pipe_cmd("wl-copy", &[], text) {
        return Ok("已复制 (OSC 52 + wl-copy)");
    }
    if try_pipe_cmd("xclip", &["-selection", "clipboard"], text) {
        return Ok("已复制 (OSC 52 + xclip)");
    }
    Ok("已发送至终端剪贴板 (OSC 52)")
}

fn try_pipe_cmd(bin: &str, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(text.as_bytes()).is_err()
    {
        return false;
    }
    child.wait().is_ok_and(|st| st.success())
}

/// 将订阅正文或配置导出到 `./exports/<filename>`（0600 原子写入）。
pub fn export_to_local_file(dir: &Path, filename: &str, content: &str) -> Result<PathBuf> {
    let safe_name: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let path = dir.join(safe_name);
    write_private_atomic(&path, content.as_bytes())
        .with_context(|| format!("导出文件失败: {}", path.display()))?;
    Ok(path)
}
