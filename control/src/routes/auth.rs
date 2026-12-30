//! 管理后台登录/会话接口。

use std::sync::Arc;

use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{parse_json, request_ip, request_ua};
use crate::AppState;
use crate::auth::{
    self, AdminAuth, AuthUser, SESSION_COOKIE, create_session, detail_user, refresh_step_up,
    verify_password,
};
use crate::error::{ApiError, ApiResult};
use crate::ids::now_ms;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/auth/config", get(config))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/me", get(me))
        .route("/api/v1/me/step-up", post(step_up))
}

async fn config(State(state): State<Arc<AppState>>) -> Json<Value> {
    let name = {
        let conn = state.db.lock();
        crate::settings::control_plane_name(&conn, &state.config.control_plane_name)
    };
    Json(json!({
        "localLoginEnabled": true,
        "passkeyEnabled": false,
        "oidc": {"enabled": false, "issuer": "", "clientId": ""},
        "controlPlaneName": name,
    }))
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
}

async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    payload: Result<Json<LoginBody>, JsonRejection>,
) -> ApiResult<Response> {
    let body = parse_json(payload)?;
    let email = body.email.trim().to_lowercase();
    let ip = request_ip(&headers);
    let ua = request_ua(&headers);

    let row: Option<(String, String, String, Option<String>)> = {
        let conn = state.db.lock();
        conn.query_row(
            "SELECT id, tenant_id, status, password_hash FROM users WHERE lower(email) = ?1
             ORDER BY created_at LIMIT 1",
            [&email],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
    };

    let Some((user_id, tenant_id, status, password_hash)) = row else {
        let conn = state.db.lock();
        if let Some(tenant_id) = first_tenant(&conn) {
            let _ = auth::record_admin_audit_system(
                &conn,
                &tenant_id,
                "auth.login_failed",
                "unknown email",
                ip.as_deref(),
            );
        }
        return Err(ApiError::unauthorized("invalid email or password"));
    };

    let ok = status == "active"
        && password_hash
            .as_deref()
            .is_some_and(|h| verify_password(&body.password, h));
    if !ok {
        let conn = state.db.lock();
        let _ = auth::record_admin_audit_system(
            &conn,
            &tenant_id,
            "auth.login_failed",
            "invalid password or disabled account",
            ip.as_deref(),
        );
        return Err(ApiError::unauthorized("invalid email or password"));
    }

    let (token, csrf) = {
        let conn = state.db.lock();
        let (token, csrf) = create_session(&conn, &user_id, ip.as_deref(), ua.as_deref())?;
        conn.execute(
            "UPDATE users SET last_login_at = ?1 WHERE id = ?2",
            params![now_ms(), user_id],
        )?;
        crate::audit::record_system_event(
            &conn,
            &tenant_id,
            "auth",
            "auth.login_success",
            "user",
            Some(&user_id),
            None,
            None,
            None,
            Some("auth.login"),
            Some(&user_id),
            "success",
            "low",
            json!({"ip": ip, "userAgent": ua}),
        )?;
        (token, csrf)
    };
    let user: AuthUser = {
        let conn = state.db.lock();
        let session_id = crate::ids::hex(&crate::ids::sha256(token.as_bytes()));
        let _ = session_id;
        // 直接从数据库取回权限
        let user_row: (String, String, String, String) = conn.query_row(
            "SELECT tenant_id, email, display_name, status FROM users WHERE id = ?1",
            [&user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let (roles, perms) = auth::load_roles_permissions(&conn, &user_id)?;
        AuthUser {
            user_id: user_id.clone(),
            tenant_id: user_row.0,
            email: user_row.1,
            display_name: user_row.2,
            roles,
            permissions: perms,
            session_id: String::new(),
            csrf_token: csrf.clone(),
            step_up_until: Some(now_ms() + 5 * 60 * 1000),
        }
    };
    let cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"
    );
    let mut res = Json(json!({
        "user": detail_user(&user),
        "csrfToken": csrf,
    }))
    .into_response();
    res.headers_mut()
        .insert(SET_COOKIE, cookie.parse().map_err(|_| ApiError::internal("cookie"))?);
    Ok(res)
}

fn first_tenant(conn: &rusqlite::Connection) -> Option<String> {
    conn.query_row(
        "SELECT id FROM tenants ORDER BY created_at LIMIT 1",
        [],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

async fn logout(State(state): State<Arc<AppState>>, AdminAuth(user): AdminAuth) -> ApiResult<Response> {
    {
        let conn = state.db.lock();
        conn.execute(
            "UPDATE admin_sessions SET revoked_at = ?1 WHERE id = ?2",
            params![now_ms(), user.session_id],
        )?;
        let _ = auth::record_admin_audit(&conn, &user, "auth.logout", Some(&user.user_id), "success", json!({}));
    }
    let cookie = format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut()
        .insert(SET_COOKIE, cookie.parse().map_err(|_| ApiError::internal("cookie"))?);
    Ok(res)
}

async fn me(user: AuthUser) -> Json<Value> {
    Json(json!({
        "user": detail_user(&user),
        "roles": user.roles,
        "permissions": user.permissions,
        "csrfToken": user.csrf_token,
        "stepUpExpiresAt": user.step_up_until.map(crate::ids::rfc3339),
    }))
}

#[derive(Deserialize)]
struct StepUpBody {
    password: String,
}

async fn step_up(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<StepUpBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    let hash: Option<String> = conn
        .query_row(
            "SELECT password_hash FROM users WHERE id = ?1",
            [&user.user_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if !hash
        .as_deref()
        .is_some_and(|h| verify_password(&body.password, h))
    {
        let _ = auth::record_admin_audit(&conn, &user, "auth.step_up_failed", None, "denied", json!({}));
        return Err(ApiError::unauthorized("invalid password"));
    }
    let until = refresh_step_up(&conn, &user.session_id)?;
    let _ = auth::record_admin_audit(&conn, &user, "auth.step_up", None, "success", json!({}));
    Ok(Json(json!({"stepUpExpiresAt": crate::ids::rfc3339(until)})))
}
