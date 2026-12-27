//! 对外 URL 订阅处理（含限流 + 拉取审计 + Profile-Title + sing-box 1.12+ 兼容）。

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;

use crate::models::UserStatus;
use crate::subscription::{
    RenderOptions, SubFormat, format_profile_title_header, format_userinfo_header,
    render_subscription_body,
};

use super::{ClientIp, ControlState};

pub(super) async fn handle_sub_not_found() -> Response {
    let mut resp = (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

#[derive(Deserialize)]
pub(super) struct SubQuery {
    format: Option<String>,
    compat: Option<String>,
}

pub(super) async fn handle_subscription(
    State(state): State<ControlState>,
    ClientIp(client_ip): ClientIp,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<SubQuery>,
    headers: HeaderMap,
) -> Response {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let fmt = SubFormat::resolve(query.format.as_deref(), Some(ua));

    let (allowed, first_reject) = state.sub_limiter.check(&client_ip);
    if !allowed {
        // 仅在每个 IP 窗口首次触发限流时记录 1 条 429 审计，后续洪泛静默拒绝以防锁死 SQLite。
        if first_reject {
            let _ = state.store.record_sub_access(
                None,
                "rate-limited",
                &client_ip,
                ua,
                fmt.as_str(),
                StatusCode::TOO_MANY_REQUESTS.as_u16(),
            );
        }
        let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    }

    let user = match state.store.get_user_by_token(&token) {
        Ok(Some(u)) => u,
        _ => {
            if state.sub_not_found_audit.should_log(&client_ip) {
                let _ = state.store.record_sub_access(
                    None,
                    "unknown",
                    &client_ip,
                    ua,
                    fmt.as_str(),
                    StatusCode::NOT_FOUND.as_u16(),
                );
            }
            return handle_sub_not_found().await;
        }
    };

    let now_ms = Timestamp::now().as_millisecond();
    let status = user.effective_status(now_ms);
    if status != UserStatus::Active {
        let msg = match status {
            UserStatus::Disabled => "account disabled",
            UserStatus::Expired => "subscription expired",
            UserStatus::OverQuota => "traffic quota exceeded",
            UserStatus::Active => unreachable!(),
        };
        let _ = state.store.record_sub_access(
            Some(user.id),
            &user.username,
            &client_ip,
            ua,
            fmt.as_str(),
            StatusCode::FORBIDDEN.as_u16(),
        );
        return (StatusCode::FORBIDDEN, msg).into_response();
    }

    let (settings, nodes, inbounds, all_users) = match state.store.load_subscription_context() {
        Ok(ctx) => ctx,
        Err(err) => {
            tracing::error!(
                user_id = user.id,
                username = %user.username,
                %err,
                "failed to load subscription context; refusing to serve empty subscription"
            );
            let _ = state.store.record_sub_access(
                Some(user.id),
                &user.username,
                &client_ip,
                ua,
                fmt.as_str(),
                StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            );
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "subscription temporarily unavailable",
            )
                .into_response();
        }
    };

    let compat_legacy = query
        .compat
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("legacy"));
    let opts = RenderOptions {
        legacy_wg: compat_legacy,
        legacy_clash: compat_legacy,
    };
    let body = render_subscription_body(fmt, opts, &settings, &user, &nodes, &inbounds, &all_users);

    let _ = state.store.record_sub_access(
        Some(user.id),
        &user.username,
        &client_ip,
        ua,
        fmt.as_str(),
        StatusCode::OK.as_u16(),
    );
    if let Some(distinct_ips) = state.sub_anomaly.record(user.id, &client_ip) {
        let msg = format!(
            "疑似订阅泄露：用户 {} 在 15 分钟内被 {} 个不同 IP 拉取订阅（最新来源 {}），建议及时轮换 sub_token",
            user.username, distinct_ips, client_ip
        );
        tracing::warn!(
            user_id = user.id,
            username = %user.username,
            distinct_ips,
            client_ip = %client_ip,
            "subscription leak anomaly detected"
        );
        let _ = state.store.record_event("warn", "sub_leak", &msg);
    }

    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(fmt.content_type()) {
        h.insert(header::CONTENT_TYPE, ct);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(ui) = HeaderValue::from_str(&format_userinfo_header(&user)) {
        h.insert("subscription-userinfo", ui);
    }
    if let Ok(pt) = HeaderValue::from_str(&format_profile_title_header(&settings.profile_title)) {
        h.insert("profile-title", pt);
    }
    h.insert("profile-update-interval", HeaderValue::from_static("12"));
    let filename = format!("{}-{}", settings.profile_title, user.username);
    let encoded = utf8_percent_encode(&filename, NON_ALPHANUMERIC).to_string();
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename*=UTF-8''{encoded}")) {
        h.insert(header::CONTENT_DISPOSITION, cd);
    }
    resp
}
