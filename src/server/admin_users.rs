//! 用户域管理 API：用户 CRUD、续期、重置流量/令牌、踢线、订阅预览、批量操作与二维码。

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::models::{
    BatchUsersRequest, CreateUserRequest, RenewUserRequest, UpdateUserRequest, User,
};
use crate::subscription::build_user_preview;

use super::security::auth;
use super::{ApiErr, ControlState, bad_req, internal_err};

/// 脱敏管理 API 返回的用户对象，避免向前端/调用方泄露 WireGuard 私钥。
pub(super) fn redact_user_for_api(mut user: User) -> User {
    user.wg_private_key.clear();
    user
}

#[derive(Deserialize)]
pub(super) struct QrQuery {
    text: String,
}

pub(super) async fn api_qr_svg(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<QrQuery>,
) -> Result<Response, ApiErr> {
    auth(&headers, &state)?;
    let svg = crate::format::render_svg_qr(&q.text).map_err(bad_req)?;
    let mut resp = (StatusCode::OK, svg).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

pub(super) async fn api_list_users(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let list: Vec<User> = state
        .store
        .list_users()
        .map_err(internal_err)?
        .into_iter()
        .map(redact_user_for_api)
        .collect();
    Ok(Json(json!(list)))
}

pub(super) async fn api_create_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.create_user(req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_user_for_api(user))))
}

pub(super) async fn api_update_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.update_user(id, req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_user_for_api(user))))
}

pub(super) async fn api_delete_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<StatusCode, ApiErr> {
    auth(&headers, &state)?;
    if state.store.delete_user(id).map_err(internal_err)? {
        state.sync.trigger_sync();
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "user not found" })),
        ))
    }
}

pub(super) async fn api_renew_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<RenewUserRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.renew_user(id, req).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_user_for_api(user))))
}

pub(super) async fn api_reset_traffic(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.reset_user_traffic(id).map_err(bad_req)?;
    state.sync.trigger_sync();
    Ok(Json(json!(redact_user_for_api(user))))
}

pub(super) async fn api_reset_token(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state.store.reset_user_token(id).map_err(bad_req)?;
    state.sub_anomaly.reset_user(id);
    Ok(Json(json!(redact_user_for_api(user))))
}

pub(super) async fn api_kick_user(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state
        .store
        .get_user(id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "user not found" })),
            )
        })?;
    let kicked = state
        .sync
        .kick_user(&user.username)
        .await
        .map_err(internal_err)?;
    Ok(Json(json!({ "kicked": kicked })))
}

pub(super) async fn api_user_subscription(
    State(state): State<ControlState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let user = state
        .store
        .get_user(id)
        .map_err(internal_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "user not found" })),
            )
        })?;
    let settings = state.store.get_settings().map_err(internal_err)?;
    let nodes = state.store.list_nodes().map_err(internal_err)?;
    let inbounds = state.store.list_inbounds(None).map_err(internal_err)?;
    let all_users = state.store.list_users().map_err(internal_err)?;
    let preview = build_user_preview(&settings, &user, &nodes, &inbounds, &all_users);
    Ok(Json(json!(preview)))
}

pub(super) async fn api_batch_users(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(req): Json<BatchUsersRequest>,
) -> Result<Json<Value>, ApiErr> {
    auth(&headers, &state)?;
    let res = state.sync.execute_batch_users(req).await.map_err(bad_req)?;
    Ok(Json(json!(res)))
}
