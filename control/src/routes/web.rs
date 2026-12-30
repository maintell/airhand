//! 网页控制台（v11）辅助接口：浏览器会话换 web 设备绑定 UserToken、设备侧信任包、公开运行配置。

use std::sync::Arc;

use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{Value, json};

use super::devices::DeviceUser;
use super::internal::build_trust_bundle;
use super::{parse_json, request_ip, request_ua};
use crate::AppState;
use crate::auth::AdminAuth;
use crate::error::{ApiError, ApiResult};
use crate::ids::{b64url, format_uuid, now_ms, parse_uuid, rfc3339};
use crate::pki::user_token_claims;
use crate::settings;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/web/token", post(web_token))
        .route("/api/v1/web/config", get(web_config))
        .route("/api/v1/device/trust-bundle", get(device_trust_bundle))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebTokenBody {
    device_id: String,
}

fn tenant_setting_i64(conn: &rusqlite::Connection, tenant_id: &str, key: &str, default: i64) -> i64 {
    conn.query_row(
        "SELECT settings_json FROM tenants WHERE id=?1",
        [tenant_id],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    .and_then(|v| v.get(key).and_then(Value::as_i64))
    .unwrap_or(default)
}

/// 浏览器登录会话（Cookie + CSRF）→ 绑定到 web 控制台设备的短时 UserToken。
/// web 设备必须先以 `device_class=web` 注册并通过审批；调用者需要 `console.connect` 权限。
async fn web_token(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    headers: HeaderMap,
    payload: Result<Json<WebTokenBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("console.connect")?;
    let body = parse_json(payload)?;
    let device_id = parse_uuid(&body.device_id)
        .map(|id| format_uuid(&id))
        .ok_or_else(|| ApiError::validation("invalid deviceId"))?;
    let conn = state.db.lock();
    let device: Option<(String, String, String)> = conn
        .query_row(
            "SELECT tenant_id, device_class, status FROM devices WHERE id=?1",
            [&device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((tenant_id, device_class, status)) = device else {
        return Err(ApiError::not_found("device not found"));
    };
    if tenant_id != user.tenant_id {
        return Err(ApiError::not_found("device not found"));
    }
    if device_class != "web" {
        return Err(ApiError::validation("device is not a web device"));
    }
    if status != "active" {
        return Err(ApiError::forbidden("device is not active"));
    }
    let ttl = tenant_setting_i64(&conn, &tenant_id, "userTokenTtlSeconds", 900).clamp(60, 3600);
    let claims = user_token_claims(&user.user_id, &tenant_id, &device_id, ttl);
    let token = state.pki.sign_jwt(&claims)?;
    let ip = request_ip(&headers);
    let ua = request_ua(&headers);
    crate::audit::record_system_event(
        &conn,
        &tenant_id,
        "auth",
        "auth.web_token_issued",
        "device",
        Some(&user.user_id),
        Some(&device_id),
        None,
        None,
        Some("auth.web_token"),
        Some(&user.user_id),
        "success",
        "low",
        json!({"deviceId": device_id, "ip": ip, "userAgent": ua}),
    )?;
    Ok(Json(json!({
        "accessToken": token,
        "expiresIn": ttl,
        "expiresAt": rfc3339((claims.exp) * 1000),
        "tenantId": tenant_id,
        "deviceId": device_id,
        "user": {
            "id": user.user_id,
            "email": user.email,
            "displayName": user.display_name
        }
    })))
}

/// 设备侧信任包：与中继内部 `/internal/v1/trust-bundle` 同构，用设备绑定的 UserToken 鉴权。
async fn device_trust_bundle(State(state): State<Arc<AppState>>, dev: DeviceUser) -> ApiResult<Json<Value>> {
    let now = now_ms();
    let conn = state.db.lock();
    let _ = (&dev.tenant_id, &dev.user_id, &dev.device_id);
    Ok(Json(build_trust_bundle(&state, &conn, now)?))
}

/// 公开运行配置（web 服务与前端启动时读取；不含敏感字段）。
async fn web_config(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let (settings, version) = {
        let conn = state.db.lock();
        (settings::instance_settings(&conn), crate::meta::trust_version(&conn).unwrap_or(1))
    };
    let name = settings["controlPlaneName"]
        .as_str()
        .unwrap_or(&state.config.control_plane_name);
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": 11,
        "controlPlaneName": name,
        "relay": settings["relay"],
        "console": {
            "enabled": settings["console"]["enabled"],
            "path": settings["console"]["path"],
        },
        "trustBundleVersion": version,
        "policyCacheTtlSeconds": 5,
        "tokenClockSkewSeconds": 30,
        "tokenKeys": [{
            "kid": state.pki.token_kid,
            "alg": "EdDSA",
            "publicKey": b64url(&state.pki.token_public_key)
        }],
        "deviceCaPem": state.pki.device_ca_cert_pem,
        "serviceCaPem": state.pki.service_ca_cert_pem,
    })))
}
