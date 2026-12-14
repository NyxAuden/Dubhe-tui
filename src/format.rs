//! 人类可读字节、日期、速率格式化/解析，以及终端半块 Unicode 二维码渲染器。

use anyhow::{Result, bail};
use jiff::{Timestamp, tz::TimeZone};
use qrcode::{Color, QrCode};

/// 格式化字节数为人类可读字符串（如 `1.25 GiB`、`512.0 MiB`、`0 B`）。
pub fn format_bytes(bytes: i64) -> String {
    let negative = bytes < 0;
    let abs = bytes.unsigned_abs() as f64;
    let (val, unit) = if abs >= 1024.0 * 1024.0 * 1024.0 * 1024.0 {
        (abs / (1024.0 * 1024.0 * 1024.0 * 1024.0), "TiB")
    } else if abs >= 1024.0 * 1024.0 * 1024.0 {
        (abs / (1024.0 * 1024.0 * 1024.0), "GiB")
    } else if abs >= 1024.0 * 1024.0 {
        (abs / (1024.0 * 1024.0), "MiB")
    } else if abs >= 1024.0 {
        (abs / 1024.0, "KiB")
    } else {
        return if negative {
            format!("-{} B", bytes.unsigned_abs())
        } else {
            format!("{} B", bytes.unsigned_abs())
        };
    };
    if negative {
        format!("-{val:.2} {unit}")
    } else {
        format!("{val:.2} {unit}")
    }
}

/// 格式化速率（bytes/sec）。
pub fn format_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec as i64))
}

/// 解析人类可读配额字符串（支持 `0`、`500M`、`100G`、`1.5T`、`100GB`、`200GiB`、纯字节）。
pub fn parse_quota_bytes(input: &str) -> Result<i64> {
    let raw = input.trim();
    if raw.is_empty() || raw == "0" || raw.eq_ignore_ascii_case("unlimited") || raw == "无限" {
        return Ok(0);
    }
    let split_idx = raw
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(raw.len());
    let (num_str, unit_raw) = raw.split_at(split_idx);
    let num: f64 = num_str
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("配额数值无效: {raw}"))?;
    if !num.is_finite() || num < 0.0 {
        bail!("配额不能为负数或非法数值: {raw}");
    }
    let unit = unit_raw.trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => bail!("不支持的容量单位: {other}（可用 B / K / M / G / T）"),
    };
    Ok((num * mult).round() as i64)
}

/// 格式化到期时间与剩余天数。
pub fn format_expiry(expires_at_ms: Option<i64>, now_ms: i64) -> String {
    let Some(ms) = expires_at_ms.filter(|v| *v > 0) else {
        return "永不过期".to_owned();
    };
    let Ok(ts) = Timestamp::from_millisecond(ms) else {
        return "无效日期".to_owned();
    };
    let date_str = ts
        .to_zoned(TimeZone::system())
        .strftime("%Y-%m-%d")
        .to_string();
    let days = crate::models::days_until_expiry(ms, now_ms);
    if days < 0 {
        format!("{date_str} (过期{}天)", -days)
    } else if days == 0 {
        format!("{date_str} (今日)")
    } else {
        format!("{date_str} ({days}天)")
    }
}

/// 格式化时间戳为本地 `HH:MM:SS`。
pub fn format_time_hms(ts_ms: i64) -> String {
    Timestamp::from_millisecond(ts_ms)
        .map(|ts| {
            ts.to_zoned(TimeZone::system())
                .strftime("%H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| "--:--:--".to_owned())
}

/// 格式化持续时长（毫秒）。
pub fn format_duration_ms(ms: u64) -> String {
    let secs = ms / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// 将任意 URL / 文本渲染为紧凑高清晰 Unicode 半块终端二维码（每行编码 2 行像素）。
pub fn render_terminal_qr(content: &str) -> Result<Vec<String>> {
    let code =
        QrCode::new(content.as_bytes()).map_err(|e| anyhow::anyhow!("二维码编码失败: {e}"))?;
    let width = code.width();
    let colors = code.to_colors();
    let is_dark = |x: isize, y: isize| -> bool {
        if x < 0 || y < 0 || x >= width as isize || y >= width as isize {
            false
        } else {
            colors[(y as usize) * width + (x as usize)] == Color::Dark
        }
    };

    // 保留 1 格白色安静区（quiet zone），反转成深色终端易扫的白底黑码风格：
    // 在浅/深背景终端上，用全块/上下半块组合清晰呈现。
    let mut lines = Vec::new();
    let pad = 1isize;
    let total = width as isize + pad * 2;
    let mut y = -pad;
    while y < width as isize + pad {
        let mut line = String::with_capacity(total as usize * 3);
        for x in -pad..width as isize + pad {
            let top = !is_dark(x, y);
            let bottom = if y + 1 < width as isize + pad {
                !is_dark(x, y + 1)
            } else {
                true
            };
            let ch = match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            line.push(ch);
        }
        lines.push(line);
        y += 2;
    }
    Ok(lines)
}

/// 将任意 URL / 文本渲染为矢量 SVG 二维码（带白色安静区，深浅主题下皆可清晰扫码）。
pub fn render_svg_qr(content: &str) -> Result<String> {
    if content.is_empty() || content.len() > 2048 {
        bail!("二维码内容长度必须在 1..=2048 字节之间");
    }
    let code =
        QrCode::new(content.as_bytes()).map_err(|e| anyhow::anyhow!("二维码编码失败: {e}"))?;
    let width = code.width();
    let colors = code.to_colors();
    let pad = 2usize;
    let total = width + pad * 2;

    let mut path = String::with_capacity(width * width * 6);
    for y in 0..width {
        let mut x = 0;
        while x < width {
            if colors[y * width + x] == Color::Dark {
                let start = x;
                while x < width && colors[y * width + x] == Color::Dark {
                    x += 1;
                }
                let run = x - start;
                let px = start + pad;
                let py = y + pad;
                path.push_str(&format!("M{px},{py}h{run}v1h-{run}z"));
            } else {
                x += 1;
            }
        }
    }

    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR Code\"><rect width=\"{total}\" height=\"{total}\" fill=\"#ffffff\"/><path d=\"{path}\" fill=\"#0f172a\"/></svg>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_parsing_handles_human_units() {
        assert_eq!(parse_quota_bytes("0").unwrap(), 0);
        assert_eq!(parse_quota_bytes("unlimited").unwrap(), 0);
        assert_eq!(parse_quota_bytes("100G").unwrap(), 100 * 1024 * 1024 * 1024);
        assert_eq!(parse_quota_bytes("512MiB").unwrap(), 512 * 1024 * 1024);
        assert_eq!(
            parse_quota_bytes("1.5T").unwrap(),
            (1.5 * 1024.0 * 1024.0 * 1024.0 * 1024.0) as i64
        );
        assert!(parse_quota_bytes("-5G").is_err());
    }

    #[test]
    fn qr_rendering_produces_non_empty_lines() {
        let lines = render_terminal_qr("https://sub.example.com/sub/test-token").unwrap();
        assert!(lines.len() >= 10);
        assert!(lines.iter().all(|l| !l.is_empty()));
        let svg = render_svg_qr("https://sub.example.com/sub/test-token").unwrap();
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("<path d=\"M"));
        assert!(svg.ends_with("</svg>"));
        assert!(render_svg_qr("").is_err());
    }
}
