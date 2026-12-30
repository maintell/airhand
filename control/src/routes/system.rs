//! 系统、租户设置与中继节点状态。

use std::sync::Arc;

use axum::Json;
use axum::extract::{State, rejection::JsonRejection};
use axum::routing::get;
use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value, json};

use super::parse_json;
use crate::AppState;
use crate::auth::{AdminAuth, record_admin_audit};
use crate::error::{ApiError, ApiResult};
use crate::ids::now_ms;
use crate::pki::cert_fingerprint_sha256;

const ALLOWED_SETTINGS: &[&str] = &[
    "userTokenTtlSeconds",
    "grantConnectDeadlineSeconds",
    "grantDefaultSessionMinutes",
    "grantMaxSessionMinutes",
    "auditRetentionDays",
    "auditMaxLevel",
    "allowDirect",
    "forceRelayDefault",
    "enrollmentAutoApprove",
    "oidc",
    "agent",
];

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(healthz))
        .route("/api/v1/system/info", get(system_info))
        .route(
            "/api/v1/system/settings",
            get(get_system_settings).patch(patch_system_settings),
        )
        .route("/api/v1/settings", get(get_settings).patch(patch_settings))
        .route("/api/v1/relays", get(list_relays))
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn system_info(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let device_ca = cert_fingerprint_sha256(&state.pki.device_ca_cert_pem)?;
    let service_ca = cert_fingerprint_sha256(&state.pki.service_ca_cert_pem)?;
    let (settings, trust_version) = {
        let conn = state.db.lock();
        (
            crate::settings::instance_settings(&conn),
            crate::meta::trust_version(&conn).unwrap_or(1),
        )
    };
    let name = settings["controlPlaneName"]
        .as_str()
        .unwrap_or(&state.config.control_plane_name);
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": 11,
        "controlPlaneName": name,
        "deviceCaFingerprint": device_ca,
        "serviceCaFingerprint": service_ca,
        "tokenKeyIds": [state.pki.token_kid],
        "tokenKeyId": state.pki.token_kid,
        "tokenKeys": [{
            "kid": state.pki.token_kid,
            "alg": "EdDSA",
            "publicKey": crate::ids::b64url(&state.pki.token_public_key)
        }],
        "deviceCaPem": state.pki.device_ca_cert_pem,
        "serviceCaPem": state.pki.service_ca_cert_pem,
        "relay": settings["relay"],
        "console": {
            "enabled": settings["console"]["enabled"],
            "path": settings["console"]["path"],
        },
        "trustBundleVersion": trust_version,
        "endpoints": {
            "publicListen": state.config.public_listen.to_string(),
            "internalListen": state.config.internal_listen.to_string()
        }
    })))
}

/// 实例级设置（后台「设置 → 系统」）：控制面名称、中继、网页控制台入口、证书 SAN。
async fn get_system_settings(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
) -> ApiResult<Json<Value>> {
    user.require("settings.read")?;
    let conn = state.db.lock();
    Ok(Json(crate::settings::instance_settings(&conn)))
}

async fn patch_system_settings(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<Value>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("settings.write")?;
    user.require_step_up()?;
    let patch = parse_json(payload)?;
    let conn = state.db.lock();
    let (merged, changed) =
        crate::settings::patch_instance(&conn, &patch).map_err(ApiError::validation)?;
    record_admin_audit(
        &conn,
        &user,
        "admin.system_settings_updated",
        None,
        "success",
        json!({"keys": changed}),
    )?;
    Ok(Json(merged))
}

async fn get_settings(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
) -> ApiResult<Json<Value>> {
    user.require("settings.read")?;
    let conn = state.db.lock();
    let raw: String = conn.query_row(
        "SELECT settings_json FROM tenants WHERE id = ?1",
        [&user.tenant_id],
        |r| r.get(0),
    )?;
    let mut value: Value = serde_json::from_str(&raw)?;
    crate::agent::sanitize_tenant_settings(&mut value);
    Ok(Json(value))
}

/// 校验并写租户设置（`agent` 走加密与脱敏；调用方负责权限与 step-up）。
pub(crate) fn apply_settings_patch(
    conn: &rusqlite::Connection,
    data_dir: &std::path::Path,
    user: &crate::auth::AuthUser,
    patch: &Value,
) -> ApiResult<Value> {
    let obj = patch
        .as_object()
        .ok_or_else(|| ApiError::validation("settings body must be an object"))?;
    for key in obj.keys() {
        if !ALLOWED_SETTINGS.contains(&key.as_str()) {
            return Err(ApiError::validation(format!("unknown setting: {key}")));
        }
    }
    let raw: String = conn.query_row(
        "SELECT settings_json FROM tenants WHERE id = ?1",
        [&user.tenant_id],
        |r| r.get(0),
    )?;
    let mut current: Map<String, Value> = serde_json::from_str(&raw)?;
    for (k, v) in obj {
        if k == "agent" {
            crate::agent::merge_agent_patch(&mut current, data_dir, v)?;
        } else {
            current.insert(k.clone(), v.clone());
        }
    }
    let merged = Value::Object(current);
    // 简单数值范围校验
    if let Some(v) = merged.get("auditRetentionDays").and_then(Value::as_i64)
        && !(30..=1095).contains(&v)
    {
        return Err(ApiError::validation("auditRetentionDays must be 30..=1095"));
    }
    if let Some(v) = merged.get("userTokenTtlSeconds").and_then(Value::as_i64)
        && !(60..=3600).contains(&v)
    {
        return Err(ApiError::validation("userTokenTtlSeconds must be 60..=3600"));
    }
    conn.execute(
        "UPDATE tenants SET settings_json = ?1, updated_at = ?2 WHERE id = ?3",
        params![merged.to_string(), now_ms(), user.tenant_id],
    )?;
    record_admin_audit(conn, user, "admin.settings_updated", None, "success", json!({"keys": obj_keys(patch)}))?;
    let mut sanitized = merged;
    crate::agent::sanitize_tenant_settings(&mut sanitized);
    Ok(sanitized)
}

async fn patch_settings(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<Value>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("settings.write")?;
    let patch = parse_json(payload)?;
    if patch.as_object().is_some_and(|o| o.contains_key("agent")) {
        user.require_step_up()?;
    }
    let conn = state.db.lock();
    let merged = apply_settings_patch(&conn, &state.config.data_dir, &user, &patch)?;
    Ok(Json(merged))
}

fn obj_keys(v: &Value) -> Vec<String> {
    v.as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

async fn list_relays(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
) -> ApiResult<Json<Value>> {
    user.require("relays.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare(
        "SELECT id, name, endpoint, version, status, last_heartbeat_at, registered_at, cert_serial
         FROM relay_nodes ORDER BY name",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "name": r.get::<_, String>(1)?,
                "endpoint": r.get::<_, String>(2)?,
                "version": r.get::<_, Option<String>>(3)?,
                "status": r.get::<_, String>(4)?,
                "lastHeartbeatAt": r.get::<_, Option<i64>>(5)?.map(crate::ids::rfc3339),
                "registeredAt": crate::ids::rfc3339(r.get::<_, i64>(6)?),
                "certSerial": r.get::<_, Option<String>>(7)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({"items": rows})))
}

#[allow(dead_code)]
pub fn tenant_exists(conn: &rusqlite::Connection, tenant_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT 1 FROM tenants WHERE id = ?1",
        [tenant_id],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .map(|v| v.is_some())
}
