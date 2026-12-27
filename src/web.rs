//! 单二进制内嵌零构建 WebUI 静态资源与隐藏路径校验。

use anyhow::{Result, bail};
use axum::extract::{OriginalUri, Path};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

pub const INDEX_HTML: &str = include_str!("web/index.html");
pub const APP_CSS: &str = include_str!("web/app.css");
pub const WEB_JS_FILES: &[(&str, &str)] = &[
    ("main.js", include_str!("web/js/main.js")),
    ("core.js", include_str!("web/js/core.js")),
    ("dashboard.js", include_str!("web/js/dashboard.js")),
    ("nodes.js", include_str!("web/js/nodes.js")),
    ("inbounds.js", include_str!("web/js/inbounds.js")),
    ("inbound_form.js", include_str!("web/js/inbound_form.js")),
    ("users.js", include_str!("web/js/users.js")),
    ("connections.js", include_str!("web/js/connections.js")),
    ("settings.js", include_str!("web/js/settings.js")),
];

const WEB_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// 校验并规范化公网隐藏 WebUI 路径（去除首尾 `/`，拒绝过短、保留字或非法字符）。
pub fn normalize_web_secret_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.len() < 8 || trimmed.len() > 96 {
        bail!("web_secret_path 长度必须在 8..=96 字符之间（防公网扫描枚举）");
    }
    if trimmed.contains("..") || trimmed.contains("//") {
        bail!("web_secret_path 不允许包含 `..` 或连续斜杠");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
    {
        bail!("web_secret_path 仅允许 ASCII 字母、数字、`-`、`_` 与 `/`");
    }
    let first_seg = trimmed.split('/').next().unwrap_or("");
    if matches!(
        first_seg.to_ascii_lowercase().as_str(),
        "" | "sub" | "api" | "assets" | "metrics" | "admin" | "login"
    ) {
        bail!("web_secret_path 首段不能使用保留或易猜路径: {first_seg}");
    }
    Ok(trimmed.to_owned())
}

fn apply_security_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(WEB_CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
}

/// WebUI 入口 HTML：若嵌套在隐藏路径且缺少末尾 `/`，返回 308 补齐斜杠以保证相对资源路径正确解析。
pub async fn serve_index(OriginalUri(uri): OriginalUri) -> Response {
    let path = uri.path();
    if !path.ends_with('/') {
        let target = match uri.query() {
            Some(q) if !q.is_empty() => format!("{path}/?{q}"),
            _ => format!("{path}/"),
        };
        let mut resp = StatusCode::PERMANENT_REDIRECT.into_response();
        if let Ok(val) = HeaderValue::from_str(&target) {
            resp.headers_mut().insert(header::LOCATION, val);
        }
        return resp;
    }
    let mut resp = (StatusCode::OK, INDEX_HTML).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_security_headers(&mut resp);
    resp
}

pub async fn serve_css() -> Response {
    let mut resp = (StatusCode::OK, APP_CSS).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    apply_security_headers(&mut resp);
    resp
}

/// 按严格白名单返回内嵌 ES Module，避免任意路径遍历。
pub async fn serve_js_module(Path(name): Path<String>) -> Response {
    let Some((_, body)) = WEB_JS_FILES.iter().find(|(file, _)| *file == name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = (StatusCode::OK, *body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    apply_security_headers(&mut resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_validates_web_secret_path() {
        assert_eq!(
            normalize_web_secret_path("/p/aB3dE6fG9h/").unwrap(),
            "p/aB3dE6fG9h"
        );
        assert_eq!(
            normalize_web_secret_path("console-x9k2m7p4").unwrap(),
            "console-x9k2m7p4"
        );
        assert!(normalize_web_secret_path("short").is_err());
        assert!(normalize_web_secret_path("sub/abcdef1234").is_err());
        assert!(normalize_web_secret_path("admin/abcdef1234").is_err());
        assert!(normalize_web_secret_path("p/../abcdef12").is_err());
        assert!(normalize_web_secret_path("p//abcdef1234").is_err());
    }

    #[test]
    fn app_js_uses_protocol_metadata_and_csp_safe_markup() {
        let all_js: String = WEB_JS_FILES
            .iter()
            .map(|(_, content)| *content)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all_js.contains("const API_BASE = \"./api/v1\";"));
        assert!(all_js.contains("apiFetch(\"/meta/protocols\")"));
        assert!(!all_js.contains("19 种代理协议"));
        assert!(!all_js.contains("TLS_PROTOS"));
        assert!(!all_js.contains("TRANSPORT_PROTOS"));
        for cap in ["tls", "ech", "ktls", "transport", "fallbacks"] {
            assert!(
                all_js.contains(&format!("data-cap=\"{cap}\"")),
                "missing data-cap={cap}"
            );
        }
        // Only single-protocol sections may use data-protos
        for (name, content) in WEB_JS_FILES {
            for (idx, _) in content.match_indices("data-protos=\"") {
                let rest = &content[idx + "data-protos=\"".len()..];
                let end = rest.find('"').expect("unterminated data-protos attribute");
                assert!(
                    !rest[..end].contains(','),
                    "multi-protocol data-protos found in {name}: {}",
                    &rest[..end]
                );
            }
            for bad in ["onclick=", "onchange=", "oninput=", "onsubmit="] {
                assert!(
                    !content.contains(bad),
                    "inline handler found in {name}: {bad}"
                );
            }
        }
        for bad in ["onclick=", "onchange=", "oninput=", "onsubmit="] {
            assert!(
                !INDEX_HTML.contains(bad),
                "inline handler found in index.html: {bad}"
            );
        }
    }

    fn extract_js_str_field<'a>(entry: &'a str, key: &str) -> &'a str {
        let needle = format!("{key}: \"");
        let start = entry
            .find(&needle)
            .unwrap_or_else(|| panic!("missing string field {key} in: {entry}"))
            + needle.len();
        let end = entry[start..]
            .find('"')
            .unwrap_or_else(|| panic!("unterminated string field {key} in: {entry}"));
        &entry[start..start + end]
    }

    fn extract_js_bool_field(entry: &str, key: &str) -> bool {
        let needle = format!("{key}: ");
        let start = entry
            .find(&needle)
            .unwrap_or_else(|| panic!("missing bool field {key} in: {entry}"))
            + needle.len();
        let rest = &entry[start..];
        let val = rest.split([',', '}']).next().unwrap_or("").trim();
        match val {
            "true" => true,
            "false" => false,
            other => panic!("invalid bool value for {key}: {other:?} in: {entry}"),
        }
    }

    #[test]
    fn fallback_protocols_match_backend_protocol_specs() {
        let core_js = WEB_JS_FILES
            .iter()
            .find(|(name, _)| *name == "core.js")
            .map(|(_, body)| *body)
            .expect("core.js missing from WEB_JS_FILES");
        let marker = "export const FALLBACK_PROTOCOLS = [";
        let start = core_js
            .find(marker)
            .expect("FALLBACK_PROTOCOLS missing in core.js")
            + marker.len();
        let end = core_js[start..]
            .find("];")
            .expect("unterminated FALLBACK_PROTOCOLS array");
        let block = &core_js[start..start + end];

        let entries: Vec<&str> = block
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with('{'))
            .collect();

        let specs = crate::models::InboundProtocol::all_specs();
        assert_eq!(
            entries.len(),
            specs.len(),
            "FALLBACK_PROTOCOLS count ({}) != InboundProtocol::all_specs() count ({})",
            entries.len(),
            specs.len()
        );

        for (entry, spec) in entries.iter().zip(specs.iter()) {
            assert_eq!(extract_js_str_field(entry, "id"), spec.id);
            assert_eq!(
                extract_js_str_field(entry, "tls_mode"),
                spec.tls_mode,
                "tls_mode mismatch for {}",
                spec.id
            );
            assert_eq!(
                extract_js_bool_field(entry, "supports_ech"),
                spec.supports_ech,
                "supports_ech mismatch for {}",
                spec.id
            );
            assert_eq!(
                extract_js_bool_field(entry, "supports_ktls"),
                spec.supports_ktls,
                "supports_ktls mismatch for {}",
                spec.id
            );
            assert_eq!(
                extract_js_bool_field(entry, "supports_transport"),
                spec.supports_transport,
                "supports_transport mismatch for {}",
                spec.id
            );
            assert_eq!(
                extract_js_bool_field(entry, "supports_fallbacks"),
                spec.supports_fallbacks,
                "supports_fallbacks mismatch for {}",
                spec.id
            );
        }
    }
}
