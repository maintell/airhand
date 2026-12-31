//! 新客户端接入 / token 提权 / 树形列表 / 第三方 Open API。
//!
//! * `/api/v1/client/*`：设备证书（mTLS）认证，自动接入后的被控/控制端调用。
//! * `/api/v1/open/*`：HTTP Header token 认证，供第三方业务系统对接。

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{parse_json, request_ip};
use crate::AppState;
use crate::client_access::{self, ClientBinding, ClientRole, ScopedDevice};
use crate::error::{ApiError, ApiResult};
use crate::ids::now_ms;
use crate::pki::user_token_claims;
use crate::routes::devices::DeviceCert;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/client/me", get(client_me))
        .route("/api/v1/client/report", post(client_report))
        .route("/api/v1/client/token", post(client_verify_token).delete(client_clear_token))
        .route("/api/v1/client/session-token", post(client_session_token))
        .route("/api/v1/client/tree", get(client_tree))
        .route("/api/v1/client/targets", get(client_targets))
        .route("/api/v1/open/me", get(open_me))
        .route("/api/v1/open/tree", get(open_tree))
        .route("/api/v1/open/tenants", get(open_tenants))
        .route("/api/v1/open/devices", get(open_devices))
        .route("/api/v1/open/devices/{code}", get(open_device).patch(open_patch_device))
        .route("/api/v1/open/devices/{code}/connect", post(open_connect))
}

fn header_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-airhand-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

fn status_of(conn: &rusqlite::Connection, device_id: &str) -> ApiResult<Value> {
    let binding = client_access::binding_for(conn, device_id)?;
    client_access::device_status_json(conn, device_id, binding.as_ref())?
        .ok_or_else(|| ApiError::not_found("device not found"))
}

async fn client_me(State(state): State<Arc<AppState>>, cert: DeviceCert) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    Ok(Json(status_of(&conn, &cert.device_id)?))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ReportBody {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    #[serde(default)]
    windows_build: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    client_version: Option<String>,
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    remark: Option<String>,
    #[serde(default)]
    network: Option<Value>,
    /// 物理网卡 MAC 列表（用于按硬件匹配设备）
    #[serde(default)]
    macs: Vec<String>,
    #[serde(default)]
    posture: Option<Value>,
}

async fn client_report(
    State(state): State<Arc<AppState>>,
    cert: DeviceCert,
    headers: HeaderMap,
    payload: Result<Json<ReportBody>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload).unwrap_or_default();
    let now = now_ms();
    let ip = request_ip(&headers);
    let conn = state.db.lock();
    let binding = client_access::binding_for(&conn, &cert.device_id)?;
    let identity = body.identity.filter(|s| !s.trim().is_empty());
    let remark = body.remark.filter(|s| !s.trim().is_empty());
    let network = body
        .network
        .as_ref()
        .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()));
    let macs = crate::client_access::collect_request_macs(
        &body.macs,
        body.network.as_ref().unwrap_or(&Value::Null),
    );
    let macs_json = crate::client_access::macs_json_for(&macs);
    let posture = body
        .posture
        .as_ref()
        .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "{}".into()));
    conn.execute(
        "UPDATE devices SET
            display_name = COALESCE(NULLIF(?1,''), display_name),
            hostname = COALESCE(NULLIF(?2,''), hostname),
            os = COALESCE(NULLIF(?3,''), os),
            os_version = COALESCE(NULLIF(?4,''), os_version),
            windows_build = COALESCE(NULLIF(?5,''), windows_build),
            arch = COALESCE(NULLIF(?6,''), arch),
            client_version = COALESCE(NULLIF(?7,''), client_version),
            identity = CASE WHEN ?8 IS NOT NULL AND ?9 = 0 THEN ?8 ELSE identity END,
            remark = CASE WHEN ?10 IS NOT NULL AND ?9 = 0 THEN ?10 ELSE remark END,
            network_json = COALESCE(?11, network_json),
            macs_json = COALESCE(?12, macs_json),
            posture_json = COALESCE(?13, posture_json),
            last_ip = COALESCE(?14, last_ip),
            last_seen_at = ?15,
            updated_at = ?15
         WHERE id = ?16",
        params![
            body.display_name.unwrap_or_default().trim(),
            body.hostname.unwrap_or_default().trim(),
            body.os.unwrap_or_default().trim(),
            body.os_version.unwrap_or_default().trim(),
            body.windows_build.unwrap_or_default().trim(),
            body.arch.unwrap_or_default().trim(),
            body.client_version.unwrap_or_default().trim(),
            identity,
            if binding.is_some() { 1 } else { 0 },
            remark,
            network,
            macs_json,
            posture,
            ip,
            now,
            cert.device_id
        ],
    )?;
    Ok(Json(status_of(&conn, &cert.device_id)?))
}

#[derive(Deserialize, Default)]
struct TokenBody {
    #[serde(default)]
    token: String,
}

async fn client_verify_token(
    State(state): State<Arc<AppState>>,
    cert: DeviceCert,
    headers: HeaderMap,
    payload: Result<Json<TokenBody>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload).unwrap_or_default();
    let token = if body.token.trim().is_empty() {
        header_token(&headers).unwrap_or_default()
    } else {
        body.token.trim().to_string()
    };
    if token.is_empty() {
        return Err(ApiError::validation("token is required"));
    }
    let conn = state.db.lock();
    let _binding = client_access::bind_device_token(&conn, &cert.device_id, &token)?;
    Ok(Json(status_of(&conn, &cert.device_id)?))
}

async fn client_clear_token(State(state): State<Arc<AppState>>, cert: DeviceCert) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    client_access::clear_device_token(&conn, &cert.device_id)?;
    Ok(Json(status_of(&conn, &cert.device_id)?))
}

async fn client_session_token(State(state): State<Arc<AppState>>, cert: DeviceCert) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let binding = client_access::binding_for(&conn, &cert.device_id)?
        .ok_or_else(|| ApiError::forbidden("token verification required for controller mode"))?;
    if !binding.role.is_controller() {
        return Err(ApiError::forbidden("current role can't control other devices"));
    }
    let ttl = client_ttl(&conn, &cert.tenant_id);
    let principal = client_access::token_principal_id(&conn, &binding.token_id)?;
    let claims = user_token_claims(&principal, &cert.tenant_id, &cert.device_id, ttl);
    let token = state.pki.sign_jwt(&claims)?;
    Ok(Json(json!({
        "accessToken": token,
        "expiresIn": ttl,
        "tenantId": cert.tenant_id,
        "deviceId": cert.device_id,
        "role": binding.role.as_str(),
        "roleLabel": binding.role.label(),
    })))
}

fn client_ttl(conn: &rusqlite::Connection, tenant_id: &str) -> i64 {
    conn.query_row(
        "SELECT settings_json FROM tenants WHERE id=?1",
        [tenant_id],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    .and_then(|v| v.get("userTokenTtlSeconds").and_then(Value::as_i64))
    .unwrap_or(3600)
    .clamp(120, 3600)
}

async fn client_tree(
    State(state): State<Arc<AppState>>,
    cert: DeviceCert,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let Some(binding) = client_access::binding_for(&conn, &cert.device_id)? else {
        return Ok(Json(json!({"role": "guest_user", "roleLabel": "GuestUser", "tenants": [], "self": status_of(&conn, &cert.device_id)?})));
    };
    if !binding.role.is_controller() {
        return Ok(Json(json!({
            "role": binding.role.as_str(),
            "roleLabel": binding.role.label(),
            "identity": binding.identity,
            "remark": binding.remark,
            "tenants": [],
            "self": status_of(&conn, &cert.device_id)?,
        })));
    }
    let tree = client_access::tree_json(&conn, &binding, &cert.device_id, q.get("q").map(String::as_str))?;
    Ok(Json(json!({
        "role": binding.role.as_str(),
        "roleLabel": binding.role.label(),
        "identity": binding.identity,
        "remark": binding.remark,
        "tenants": tree["tenants"],
        "self": status_of(&conn, &cert.device_id)?,
    })))
}

fn target_item(d: &ScopedDevice, now: i64) -> Value {
    let mut v = client_access::scoped_json(d, now);
    let scopes = crate::scope_util::bits_to_names(airhand_proto::access::ALL_SCOPES);
    v["displayName"] = json!(d.display_name);
    v["deviceClass"] = json!(d.device_class);
    v["os"] = json!(d.os);
    v["online"] = json!(d.last_seen_at.is_some_and(|t| t > now - 120_000));
    v["scopes"] = json!(scopes);
    v["requiresHostConsent"] = json!(false);
    v["requiresAdminApproval"] = json!(false);
    v["forceRelay"] = json!(true);
    v
}

async fn client_targets(State(state): State<Arc<AppState>>, cert: DeviceCert) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let Some(binding) = client_access::binding_for(&conn, &cert.device_id)? else {
        return Ok(Json(json!({"items": [], "nextCursor": null})));
    };
    let devices = client_access::scoped_devices(&conn, &binding, &cert.device_id, None)?;
    let now = now_ms();
    let items: Vec<Value> = devices
        .iter()
        .filter(|d| d.device_class == "host")
        .map(|d| target_item(d, now))
        .collect();
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

// ───────────────────────────── Open API（HTTP Header token） ─────────────────────────────

/// 第三方 Open API 的 token 认证提取器（`X-Airhand-Token` 或 `Authorization: Bearer`）。
pub struct OpenToken(pub ClientBinding);

impl axum::extract::FromRequestParts<Arc<AppState>> for OpenToken {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = header_token(&parts.headers)
            .ok_or_else(|| ApiError::unauthorized("token header required"))?;
        let conn = state.db.lock();
        let binding = client_access::token_principal_by_plaintext(&conn, &token)?
            .ok_or_else(|| ApiError::unauthorized("invalid, expired or revoked token"))?;
        Ok(OpenToken(binding))
    }
}

async fn open_me(State(state): State<Arc<AppState>>, OpenToken(binding): OpenToken) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let bound: i64 = conn.query_row(
        "SELECT COUNT(*) FROM device_token_bindings WHERE token_id=?1",
        [&binding.token_id],
        |r| r.get(0),
    )?;
    Ok(Json(json!({
        "tokenId": binding.token_id,
        "name": binding.identity,
        "remark": binding.remark,
        "role": binding.role.as_str(),
        "roleLabel": binding.role.label(),
        "tenantId": binding.tenant_id,
        "tenantName": binding.tenant_name,
        "authorizedTenants": binding.authorized_tenants.iter().map(|t| t.json()).collect::<Vec<_>>(),
        "boundDeviceCount": bound,
    })))
}

async fn open_tree(
    State(state): State<Arc<AppState>>,
    OpenToken(binding): OpenToken,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let tree = client_access::tree_json(&conn, &binding, "", q.get("q").map(String::as_str))?;
    Ok(Json(json!({
        "role": binding.role.as_str(),
        "roleLabel": binding.role.label(),
        "identity": binding.identity,
        "remark": binding.remark,
        "tenants": tree["tenants"],
    })))
}

async fn open_tenants(State(state): State<Arc<AppState>>, OpenToken(binding): OpenToken) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let tree = client_access::tree_json(&conn, &binding, "", None)?;
    let tenants: Vec<Value> = tree["tenants"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|g| json!({"id": g["tenantId"], "name": g["tenantName"]}))
                .collect()
        })
        .unwrap_or_default();
    Ok(Json(json!({"items": tenants})))
}

fn open_scope_devices(
    conn: &rusqlite::Connection,
    binding: &ClientBinding,
    query: &std::collections::HashMap<String, String>,
) -> ApiResult<Vec<ScopedDevice>> {
    let devices = client_access::scoped_devices(conn, binding, "", query.get("q").map(String::as_str))?;
    if let Some(tid) = query.get("tenantId").filter(|s| !s.is_empty()) {
        if binding.role == ClientRole::TenantManager && tid != &binding.tenant_id {
            return Ok(Vec::new());
        }
        if binding.role == ClientRole::AgentUser
            && !binding.authorized_tenants.iter().any(|t| &t.id == tid)
        {
            return Ok(Vec::new());
        }
        return Ok(devices.into_iter().filter(|d| &d.tenant_id == tid).collect());
    }
    Ok(devices)
}

async fn open_devices(
    State(state): State<Arc<AppState>>,
    OpenToken(binding): OpenToken,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let devices = open_scope_devices(&conn, &binding, &q)?;
    let now = now_ms();
    let items: Vec<Value> = devices.iter().map(|d| client_access::scoped_json(d, now)).collect();
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

async fn open_device(
    State(state): State<Arc<AppState>>,
    OpenToken(binding): OpenToken,
    Path(code): Path<String>,
) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let device = client_access::scoped_device_by_code(&conn, &binding, "", &code)?
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    Ok(Json(client_access::scoped_json(&device, now_ms())))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PatchBody {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    remark: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

async fn open_patch_device(
    State(state): State<Arc<AppState>>,
    OpenToken(binding): OpenToken,
    Path(code): Path<String>,
    payload: Result<Json<PatchBody>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    let device = client_access::scoped_device_by_code(&conn, &binding, "", &code)?
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    let tags = body.tags.map(|t| serde_json::to_string(&t).unwrap_or_else(|_| "[]".into()));
    conn.execute(
        "UPDATE devices SET
            display_name=COALESCE(NULLIF(?1,''), display_name),
            identity=COALESCE(?2, identity),
            remark=COALESCE(?3, remark),
            tags_json=COALESCE(?4, tags_json),
            updated_at=?5
         WHERE id=?6",
        params![
            body.display_name.unwrap_or_default().trim(),
            body.identity,
            body.remark,
            tags,
            now_ms(),
            device.id
        ],
    )?;
    let device = client_access::scoped_device_by_code(&conn, &binding, "", &code)?
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    Ok(Json(client_access::scoped_json(&device, now_ms())))
}

async fn open_connect(
    State(state): State<Arc<AppState>>,
    OpenToken(binding): OpenToken,
    Path(code): Path<String>,
) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let device = client_access::scoped_device_by_code(&conn, &binding, "", &code)?
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    if device.device_class != "host" {
        return Err(ApiError::validation("device is not a controllable host"));
    }
    let settings = crate::settings::instance_settings(&conn);
    let relay = settings.get("relay").cloned().unwrap_or_else(|| json!({}));
    Ok(Json(json!({
        "deviceId": device.id,
        "shortCode": device.short_code,
        "displayName": device.display_name,
        "os": device.os,
        "online": device.last_seen_at.is_some_and(|t| t > now_ms() - 120_000),
        "relay": relay,
        "controlPlaneName": settings.get("controlPlaneName").cloned().unwrap_or(Value::Null),
        "deepLink": format!("airhand://connect?deviceId={}", device.id),
    })))
}
