//! 设备分组、设备生命周期、设备侧令牌/目标列表/证书续期 API。

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::{get, post};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_json;
use crate::AppState;
use crate::auth::{AdminAuth, record_admin_audit, verify_password};
use crate::error::{ApiError, ApiResult};
use crate::ids::{b64_decode, now_ms, rfc3339, uuid_v7};
use crate::pki::{UserTokenClaims, csr_spki_der, user_token_claims};
use crate::policy::{DeviceRef, evaluate};
use crate::scope_util::bits_to_names;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/device-groups", get(list_groups).post(create_group))
        .route(
            "/api/v1/device-groups/{id}",
            get(get_group).patch(patch_group).delete(delete_group),
        )
        .route("/api/v1/devices", get(list_devices))
        .route("/api/v1/devices/bulk", post(bulk_devices))
        .route("/api/v1/devices/{id}", get(get_device).patch(patch_device))
        .route("/api/v1/devices/{id}/suspend", post(suspend_device))
        .route("/api/v1/devices/{id}/resume", post(resume_device))
        .route("/api/v1/devices/{id}/revoke", post(revoke_device))
        .route("/api/v1/devices/{id}/sessions", get(device_sessions))
        .route(
            "/api/v1/devices/{id}/disconnect-sessions",
            post(disconnect_device_sessions),
        )
        // 设备侧
        .route("/api/v1/device/token", post(issue_device_token))
        .route("/api/v1/device/me", get(device_me))
        .route("/api/v1/device/targets", get(device_targets))
        .route("/api/v1/device/certificate/renew", post(renew_certificate))
}

// ───────────────────────────── 设备侧认证 ─────────────────────────────

struct CertIdentity {
    tenant_id: String,
    device_id: String,
}

/// 从设备证书 DER 的 SAN URI `airhand://tenant/<uuid>/device/<uuid>` 解析租户与设备 ID。
fn parse_device_cert(der: &[u8]) -> Result<(String, String), &'static str> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| "invalid device certificate")?;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| "invalid device certificate")?
        .ok_or("device certificate has no SAN")?;
    for gn in &san.value.general_names {
        let x509_parser::extensions::GeneralName::URI(uri) = gn else {
            continue;
        };
        let Some(rest) = uri.strip_prefix("airhand://tenant/") else {
            continue;
        };
        let Some((tenant, device)) = rest.split_once("/device/") else {
            continue;
        };
        if let (Some(t), Some(d)) = (
            crate::ids::parse_uuid(tenant),
            crate::ids::parse_uuid(device),
        ) {
            return Ok((crate::ids::format_uuid(&t), crate::ids::format_uuid(&d)));
        }
    }
    Err("device certificate has no tenant/device SAN")
}

/// 校验请求携带的设备客户端证书：证书必须是当前设备证书（指纹匹配、设备 active、租户一致）。
/// 公开监听的 TLS 层已按 device CA 校验证书链；这里再确认它确实是 DB 里这台设备当前的证书。
fn verified_device_cert(parts: &Parts, state: &Arc<AppState>) -> Result<CertIdentity, ApiError> {
    let chain = parts
        .extensions
        .get::<crate::PeerCertChain>()
        .ok_or_else(|| ApiError::unauthorized("device client certificate required"))?;
    let der = chain
        .0
        .as_deref()
        .ok_or_else(|| ApiError::unauthorized("device client certificate required"))?;
    let (tenant_id, device_id) = parse_device_cert(der).map_err(ApiError::unauthorized)?;
    let fingerprint = crate::ids::hex(&crate::ids::sha256(der));
    let conn = state.db.lock();
    let row: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT tenant_id, status, cert_fingerprint_sha256 FROM devices WHERE id=?1",
            [&device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    drop(conn);
    let Some((db_tenant, status, cert_fp)) = row else {
        return Err(ApiError::unauthorized("unknown device certificate"));
    };
    if db_tenant != tenant_id {
        return Err(ApiError::unauthorized("device certificate tenant mismatch"));
    }
    if status != "active" {
        return Err(ApiError::forbidden("device is not active"));
    }
    if cert_fp.as_deref() != Some(fingerprint.as_str()) {
        return Err(ApiError::unauthorized("device certificate is not current"));
    }
    Ok(CertIdentity {
        tenant_id,
        device_id,
    })
}

/// 只需要有效设备证书的调用（登录换取 UserToken 前：设备证书 + 密码）。
pub struct DeviceCert {
    pub tenant_id: String,
    pub device_id: String,
}

impl FromRequestParts<Arc<AppState>> for DeviceCert {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let id = verified_device_cert(parts, state)?;
        Ok(DeviceCert {
            tenant_id: id.tenant_id,
            device_id: id.device_id,
        })
    }
}

/// 设备绑定用户令牌 + 有效设备客户端证书的调用：令牌的 `device_id`/`tenant_id` 必须与证书一致。
pub struct DeviceUser {
    pub claims: UserTokenClaims,
    pub tenant_id: String,
    pub user_id: String,
    pub device_id: String,
}

impl FromRequestParts<Arc<AppState>> for DeviceUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let cert = verified_device_cert(parts, state)?;
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(|s| s.trim())
            .ok_or_else(|| ApiError::unauthorized("device bearer token required"))?;
        let claims = state
            .pki
            .verify_jwt(token, now_ms())
            .map_err(|_| ApiError::unauthorized("invalid device token"))?;
        if claims.device_id != cert.device_id || claims.tenant_id != cert.tenant_id {
            return Err(ApiError::unauthorized(
                "device token is not bound to this device certificate",
            ));
        }
        let user_id = claims.sub.clone();
        Ok(DeviceUser {
            tenant_id: cert.tenant_id,
            device_id: cert.device_id,
            user_id,
            claims,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceTokenBody {
    email: String,
    password: String,
    device_id: String,
}

/// 本地账号令牌换取：设备证书有效（`DeviceCert`）、设备 active、用户密码通过后签发设备绑定 JWT。
/// 请求体里的 `deviceId` 必须等于客户端证书里的设备；后续替换为 OAuth 2.0 PKCE / OIDC。
async fn issue_device_token(
    State(state): State<Arc<AppState>>,
    cert: DeviceCert,
    payload: Result<Json<DeviceTokenBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload)?;
    let email = body.email.trim().to_lowercase();
    let requested = crate::ids::parse_uuid(&body.device_id)
        .map(|d| crate::ids::format_uuid(&d))
        .ok_or_else(|| ApiError::validation("invalid deviceId"))?;
    if requested != cert.device_id {
        return Err(ApiError::forbidden(
            "device token request does not match the client certificate",
        ));
    }
    let conn = state.db.lock();
    let user: Option<(String, String, String, Option<String>)> = conn
        .query_row(
            "SELECT id, status, display_name, password_hash FROM users WHERE tenant_id=?1 AND lower(email)=?2",
            params![cert.tenant_id, email],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((user_id, user_status, display_name, hash)) = user else {
        return Err(ApiError::unauthorized("invalid credentials or device"));
    };
    if user_status != "active" || !hash.as_deref().is_some_and(|h| verify_password(&body.password, h)) {
        return Err(ApiError::unauthorized("invalid credentials or device"));
    }
    let ttl = tenant_settings_i64(&conn, &cert.tenant_id, "userTokenTtlSeconds", 900).clamp(60, 3600);
    let claims = user_token_claims(&user_id, &cert.tenant_id, &cert.device_id, ttl);
    let token = state.pki.sign_jwt(&claims)?;
    let _ = crate::audit::record_system_event(
        &conn,
        &cert.tenant_id,
        "auth",
        "auth.device_token_issued",
        "user",
        Some(&user_id),
        Some(&cert.device_id),
        None,
        None,
        Some("auth.device_token"),
        Some(&cert.device_id),
        "success",
        "low",
        json!({"email": email}),
    );
    Ok(Json(json!({
        "accessToken": token,
        "expiresIn": ttl,
        "tenantId": cert.tenant_id,
        "deviceId": cert.device_id,
        "user": {"id": user_id, "email": email, "displayName": display_name}
    })))
}

fn tenant_settings_i64(conn: &rusqlite::Connection, tenant_id: &str, key: &str, default: i64) -> i64 {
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

async fn device_me(
    State(state): State<Arc<AppState>>,
    dev: DeviceUser,
) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT * FROM devices WHERE id=?1 AND tenant_id=?2",
            params![dev.device_id, dev.tenant_id],
            |r| device_json(&conn, r),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    Ok(Json(json!({
        "device": row,
        "user": {"id": dev.user_id},
        "tenantId": dev.tenant_id,
        "tokenExpiresAt": rfc3339(dev.claims.exp * 1000),
    })))
}

async fn device_targets(
    State(state): State<Arc<AppState>>,
    dev: DeviceUser,
) -> ApiResult<Json<Value>> {
    let conn = state.db.lock();
    let mut roles_stmt = conn.prepare("SELECT role_id FROM user_roles WHERE user_id=?1")?;
    let role_ids: Vec<String> = roles_stmt
        .query_map([&dev.user_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut stmt = conn.prepare(
        "SELECT d.id, d.display_name, d.os, d.group_id, g.name, d.last_seen_at
         FROM devices d LEFT JOIN device_groups g ON g.id = d.group_id
         WHERE d.tenant_id=?1 AND d.status='active' AND d.device_class='host' AND d.id<>?2
         ORDER BY d.display_name, d.id",
    )?;
    let rows = stmt
        .query_map(params![dev.tenant_id, dev.device_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let now = now_ms();
    let mut items = Vec::new();
    for (id, display_name, os, group_id, group_name, last_seen) in rows {
        let target = DeviceRef {
            id: id.clone(),
            class: "host".into(),
            group_id: group_id.clone(),
        };
        let d = evaluate(
            &conn,
            &dev.tenant_id,
            &dev.user_id,
            &role_ids,
            &target,
            airhand_proto::access::ALL_SCOPES,
            None,
            now,
        )?;
        if d.grantable_bits == 0 {
            continue;
        }
        items.push(json!({
            "deviceId": id,
            "displayName": display_name,
            "deviceClass": "host",
            "os": os,
            "online": last_seen.is_some_and(|t| t > now - 120_000),
            "group": group_id.map(|gid| json!({"id": gid, "name": group_name.unwrap_or_default()})),
            "scopes": bits_to_names(d.grantable_bits),
            "requiresHostConsent": d.requires_host_consent,
            "requiresAdminApproval": d.requires_admin_approval,
            "forceRelay": d.force_relay,
        }));
    }
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RenewBody {
    csr_pem: String,
}

async fn renew_certificate(
    State(state): State<Arc<AppState>>,
    cert: DeviceCert,
    payload: Result<Json<RenewBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload)?;
    let csr_spki = csr_spki_der(&body.csr_pem).map_err(|e| ApiError::validation(e.to_string()))?;
    let conn = state.db.lock();
    let (spki, tenant_id): (Vec<u8>, String) = conn
        .query_row(
            "SELECT public_key_spki, tenant_id FROM devices WHERE id=?1",
            [&cert.device_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    if csr_spki != spki {
        return Err(ApiError::validation("CSR public key does not match the registered device key"));
    }
    let issued = state
        .pki
        .issue_device_cert(&body.csr_pem, &tenant_id, &cert.device_id)
        .map_err(|e| ApiError::validation(e.to_string()))?;
    let now = now_ms();
    conn.execute(
        "UPDATE device_certificates SET status='revoked', revoked_at=?1, revocation_reason='renewed'
         WHERE device_id=?2 AND status='valid'",
        params![now, cert.device_id],
    )?;
    conn.execute(
        "INSERT INTO device_certificates(serial, tenant_id, device_id, subject, cert_pem, fingerprint_sha256, not_before, not_after, status, created_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'valid',?9)",
        params![
            issued.serial,
            tenant_id,
            cert.device_id,
            format!("CN=airhand-device-{}", cert.device_id),
            issued.cert_pem,
            issued.fingerprint_sha256,
            issued.not_before_ms,
            issued.not_after_ms,
            now
        ],
    )?;
    conn.execute(
        "UPDATE devices SET cert_serial=?1, cert_fingerprint_sha256=?2, cert_not_after=?3, updated_at=?4 WHERE id=?5",
        params![issued.serial, issued.fingerprint_sha256, issued.not_after_ms, now, cert.device_id],
    )?;
    let version = crate::meta::bump_trust_version(&conn)?;
    let _ = crate::audit::record_system_event(
        &conn,
        &tenant_id,
        "auth",
        "auth.device_certificate_renewed",
        "device",
        None,
        Some(&cert.device_id),
        None,
        None,
        Some("device.certificate.renew"),
        Some(&cert.device_id),
        "success",
        "low",
        json!({"serial": issued.serial}),
    );
    Ok(Json(json!({
        "deviceId": cert.device_id,
        "certificatePem": issued.cert_pem,
        "certificateSerial": issued.serial,
        "notAfter": rfc3339(issued.not_after_ms),
        "trustBundleVersion": version
    })))
}

// ───────────────────────────── 管理端：设备分组 ─────────────────────────────

fn group_json(conn: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: String = row.get("id")?;
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM devices WHERE group_id=?1",
        [&id],
        |r| r.get(0),
    )?;
    Ok(json!({
        "id": id,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "parentId": row.get::<_, Option<String>>("parent_id")?,
        "name": row.get::<_, String>("name")?,
        "description": row.get::<_, String>("description")?,
        "deviceCount": count,
        "createdAt": rfc3339(row.get::<_, i64>("created_at")?),
    }))
}

async fn list_groups(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("groups.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare("SELECT * FROM device_groups WHERE tenant_id=?1 ORDER BY name, id")?;
    let mut items = Vec::new();
    for row in stmt.query_map([&user.tenant_id], |r| group_json(&conn, r))? {
        let item = row?;
        if let Some(parent) = q.get("parentId") {
            if parent.is_empty() && item["parentId"].is_null() {
                items.push(item);
            } else if item["parentId"] == parent.as_str() {
                items.push(item);
            }
        } else {
            items.push(item);
        }
    }
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupBody {
    name: String,
    #[serde(default)]
    parent_id: Option<String>,
    #[serde(default)]
    description: String,
}

async fn create_group(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<GroupBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("groups.write")?;
    let body = parse_json(payload)?;
    if body.name.trim().is_empty() {
        return Err(ApiError::validation("name is required"));
    }
    let conn = state.db.lock();
    if let Some(parent) = &body.parent_id {
        let ok: Option<String> = conn
            .query_row(
                "SELECT id FROM device_groups WHERE id=?1 AND tenant_id=?2",
                params![parent, user.tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        if ok.is_none() {
            return Err(ApiError::validation("unknown parent group"));
        }
    }
    let id = uuid_v7();
    let now = now_ms();
    if let Err(e) = conn.execute(
        "INSERT INTO device_groups(id, tenant_id, parent_id, name, description, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?6)",
        params![id, user.tenant_id, body.parent_id, body.name.trim(), body.description, now],
    ) {
        if format!("{e}").contains("UNIQUE") {
            return Err(ApiError::conflict("already_exists", "group name already exists"));
        }
        return Err(e.into());
    }
    record_admin_audit(&conn, &user, "admin.group_created", Some(&id), "success", json!({"name": body.name}))?;
    let row = conn.query_row("SELECT * FROM device_groups WHERE id=?1", [&id], |r| group_json(&conn, r))?;
    Ok((StatusCode::CREATED, Json(row)))
}

async fn get_group(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("groups.read")?;
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT * FROM device_groups WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| group_json(&conn, r),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("group not found"))?;
    Ok(Json(row))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PatchGroupBody {
    name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    parent_id: Option<Option<String>>,
    description: Option<String>,
}

fn double_option<'de, D>(de: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(de).map(|v| Some(v))
}

async fn patch_group(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<PatchGroupBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("groups.write")?;
    let body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    let existing: Option<(String, Option<String>, String)> = conn
        .query_row(
            "SELECT name, parent_id, description FROM device_groups WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((name, parent_id, description)) = existing else {
        return Err(ApiError::not_found("group not found"));
    };
    let new_name = body.name.unwrap_or(name);
    let new_parent = body.parent_id.unwrap_or(parent_id);
    let new_desc = body.description.unwrap_or(description);
    if let Some(p) = &new_parent {
        if p == &id {
            return Err(ApiError::validation("group cannot be its own parent"));
        }
        let ok: Option<String> = conn
            .query_row(
                "SELECT id FROM device_groups WHERE id=?1 AND tenant_id=?2",
                params![p, user.tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        if ok.is_none() {
            return Err(ApiError::validation("unknown parent group"));
        }
    }
    conn.execute(
        "UPDATE device_groups SET name=?1, parent_id=?2, description=?3, updated_at=?4 WHERE id=?5",
        params![new_name.trim(), new_parent, new_desc, now_ms(), id],
    )?;
    record_admin_audit(&conn, &user, "admin.group_updated", Some(&id), "success", json!({}))?;
    let row = conn.query_row("SELECT * FROM device_groups WHERE id=?1", [&id], |r| group_json(&conn, r))?;
    Ok(Json(row))
}

async fn delete_group(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("groups.write")?;
    let conn = state.db.lock();
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM device_groups WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(ApiError::not_found("group not found"));
    }
    let devices: i64 = conn.query_row("SELECT COUNT(*) FROM devices WHERE group_id=?1", [&id], |r| r.get(0))?;
    let children: i64 = conn.query_row("SELECT COUNT(*) FROM device_groups WHERE parent_id=?1", [&id], |r| r.get(0))?;
    if devices > 0 || children > 0 {
        return Err(ApiError::conflict("group_not_empty", "group still has devices or child groups"));
    }
    conn.execute("DELETE FROM device_groups WHERE id=?1", [&id])?;
    record_admin_audit(&conn, &user, "admin.group_deleted", Some(&id), "success", json!({}))?;
    Ok(Json(json!({"id": id, "deleted": true})))
}

// ───────────────────────────── 管理端：设备 ─────────────────────────────

pub fn device_json(conn: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: String = row.get("id")?;
    let tags_json: String = row.get("tags_json")?;
    let tags: Value = serde_json::from_str(&tags_json).unwrap_or_default();
    let status: String = row.get("status")?;
    let last_seen: Option<i64> = row.get("last_seen_at")?;
    let online = status == "active" && last_seen.is_some_and(|t| t > now_ms() - 120_000);
    let macs = crate::client_access::macs_from_json(
        &row.get::<_, Option<String>>("macs_json")?.unwrap_or_else(|| "[]".into()),
    );
    let group_name: Option<String> = row
        .get::<_, Option<String>>("group_id")?
        .and_then(|gid| {
            conn.query_row("SELECT name FROM device_groups WHERE id=?1", [gid], |r| r.get(0))
                .optional()
                .ok()
                .flatten()
        });
    // 生效角色/租户/身份/备注：有效 token 绑定优先，其次设备自身字段
    let binding: Option<(String, String, String, String, String)> = conn
        .query_row(
            "SELECT t.role, t.tenant_id, tn.name, COALESCE(t.identity,''), COALESCE(t.remark,'')
             FROM device_token_bindings b JOIN api_tokens t ON t.id=b.token_id
             JOIN tenants tn ON tn.id=t.tenant_id
             WHERE b.device_id=?1 AND t.revoked_at IS NULL
               AND (t.expires_at IS NULL OR t.expires_at > ?2)",
            params![id, now_ms()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let device_tenant: String = row.get("tenant_id")?;
    let device_identity: String = row.get::<_, Option<String>>("identity")?.unwrap_or_default();
    let device_remark: String = row.get::<_, Option<String>>("remark")?.unwrap_or_default();
    let (role, role_label, tenant_id, tenant_name, identity, remark) = match binding {
        Some((role, tenant_id, tenant_name, b_identity, b_remark)) => {
            let parsed = crate::client_access::ClientRole::parse(&role)
                .unwrap_or(crate::client_access::ClientRole::GuestUser);
            (
                parsed.as_str().to_string(),
                parsed.label().to_string(),
                tenant_id,
                tenant_name,
                if b_identity.trim().is_empty() { device_identity } else { b_identity },
                if b_remark.trim().is_empty() { device_remark } else { b_remark },
            )
        }
        None => {
            let tn: Option<String> = conn
                .query_row("SELECT name FROM tenants WHERE id=?1", [&device_tenant], |r| r.get(0))
                .optional()?;
            (
                "guest_user".to_string(),
                "GuestUser".to_string(),
                device_tenant,
                tn.unwrap_or_else(|| "未分配".into()),
                device_identity,
                device_remark,
            )
        }
    };
    Ok(json!({
        "id": id,
        "shortCode": row.get::<_, Option<String>>("short_code")?,
        "tenantId": tenant_id,
        "tenantName": tenant_name,
        "role": role,
        "roleLabel": role_label,
        "displayName": row.get::<_, String>("display_name")?,
        "hostname": row.get::<_, String>("hostname")?,
        "os": row.get::<_, String>("os")?,
        "osVersion": row.get::<_, String>("os_version")?,
        "arch": row.get::<_, String>("arch")?,
        "clientVersion": row.get::<_, String>("client_version")?,
        "deviceClass": row.get::<_, String>("device_class")?,
        "managementMode": row.get::<_, String>("management_mode")?,
        "status": status,
        "online": online,
        "macs": macs,
        "groupId": row.get::<_, Option<String>>("group_id")?,
        "groupName": group_name,
        "ownerUserId": row.get::<_, Option<String>>("owner_user_id")?,
        "identity": identity,
        "remark": remark,
        "windowsBuild": row.get::<_, Option<String>>("windows_build")?.unwrap_or_default(),
        "network": serde_json::from_str::<Value>(&row.get::<_, Option<String>>("network_json")?.unwrap_or_else(|| "[]".into())).unwrap_or_default(),
        "tags": tags,
        "certSerial": row.get::<_, Option<String>>("cert_serial")?,
        "certFingerprint": row.get::<_, Option<String>>("cert_fingerprint_sha256")?,
        "certNotAfter": row.get::<_, Option<i64>>("cert_not_after")?.map(rfc3339),
        "lastSeenAt": last_seen.map(rfc3339),
        "lastIp": row.get::<_, Option<String>>("last_ip")?,
        "posture": serde_json::from_str::<Value>(&row.get::<_, String>("posture_json")?).unwrap_or_default(),
        "approvedBy": row.get::<_, Option<String>>("approved_by")?,
        "approvedAt": row.get::<_, Option<i64>>("approved_at")?.map(rfc3339),
        "createdAt": rfc3339(row.get::<_, i64>("created_at")?),
    }))
}

/// 管理端能否访问该设备：本租户证书设备，或绑定了本租户有效 token 的设备；
/// 超级管理员（`*`）可查看/管理全部设备。
fn admin_device_visible(
    conn: &rusqlite::Connection,
    user: &crate::auth::AuthUser,
    device_id: &str,
) -> rusqlite::Result<bool> {
    if user.has_permission("*") {
        return Ok(true);
    }
    let own: Option<String> = conn
        .query_row("SELECT tenant_id FROM devices WHERE id=?1", [device_id], |r| r.get(0))
        .optional()?;
    let Some(own) = own else {
        return Ok(false);
    };
    if own == user.tenant_id {
        return Ok(true);
    }
    let bound: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM device_token_bindings b JOIN api_tokens t ON t.id=b.token_id
             WHERE b.device_id=?1 AND t.tenant_id=?2 AND t.revoked_at IS NULL
               AND (t.expires_at IS NULL OR t.expires_at > ?3)",
            params![device_id, user.tenant_id, now_ms()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(bound.is_some())
}

async fn list_devices(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("devices.read")?;
    let conn = state.db.lock();
    let all = if user.has_permission("*") { 1 } else { 0 };
    let mut stmt = conn.prepare(
        "SELECT DISTINCT d.* FROM devices d
         LEFT JOIN device_token_bindings b ON b.device_id=d.id
         LEFT JOIN api_tokens t ON t.id=b.token_id AND t.revoked_at IS NULL
         WHERE ?2 = 1 OR d.tenant_id=?1 OR t.tenant_id=?1
         ORDER BY d.created_at DESC, d.id",
    )?;
    let mut items = Vec::new();
    for row in stmt.query_map(params![user.tenant_id, all], |r| device_json(&conn, r))? {
        let item = row?;
        if let Some(v) = q.get("status")
            && item["status"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("online") {
            let want = matches!(v.as_str(), "true" | "1" | "online");
            if item["online"].as_bool().unwrap_or(false) != want {
                continue;
            }
        }
        if let Some(v) = q.get("class")
            && item["deviceClass"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("groupId")
            && item["groupId"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("ownerUserId")
            && item["ownerUserId"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("tag")
            && !item["tags"].as_array().is_some_and(|a| a.iter().any(|t| t == v.as_str()))
        {
            continue;
        }
        if let Some(v) = q.get("q") {
            let t = v.to_lowercase();
            let macs_text = item["macs"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            let hay = format!(
                "{} {} {} {} {} {} {} {}",
                item["displayName"].as_str().unwrap_or(""),
                item["hostname"].as_str().unwrap_or(""),
                item["os"].as_str().unwrap_or(""),
                item["shortCode"].as_str().unwrap_or(""),
                item["identity"].as_str().unwrap_or(""),
                item["remark"].as_str().unwrap_or(""),
                item["id"].as_str().unwrap_or(""),
                macs_text
            )
            .to_lowercase();
            if !hay.contains(&t) {
                continue;
            }
        }
        items.push(item);
    }
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

async fn get_device(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("devices.read")?;
    let conn = state.db.lock();
    if !admin_device_visible(&conn, &user, &id)? {
        return Err(ApiError::not_found("device not found"));
    }
    let row = conn
        .query_row("SELECT * FROM devices WHERE id=?1", [&id], |r| device_json(&conn, r))
        .optional()?
        .ok_or_else(|| ApiError::not_found("device not found"))?;
    Ok(Json(row))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PatchDeviceBody {
    display_name: Option<String>,
    identity: Option<String>,
    remark: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    group_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    owner_user_id: Option<Option<String>>,
    tags: Option<Vec<String>>,
    management_mode: Option<String>,
}

async fn patch_device(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<PatchDeviceBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("devices.write")?;
    let body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    if !admin_device_visible(&conn, &user, &id)? {
        return Err(ApiError::not_found("device not found"));
    }
    let existing: Option<(String, Option<String>, Option<String>, String, String, String, String)> = conn
        .query_row(
            "SELECT display_name, group_id, owner_user_id, tags_json, management_mode, COALESCE(identity,''), COALESCE(remark,'') FROM devices WHERE id=?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?;
    let Some((name, group_id, owner_id, tags_json, mode, identity, remark)) = existing else {
        return Err(ApiError::not_found("device not found"));
    };
    let new_name = body.display_name.unwrap_or(name);
    let new_group = body.group_id.unwrap_or(group_id);
    let new_owner = body.owner_user_id.unwrap_or(owner_id);
    let new_tags = match body.tags {
        Some(t) => serde_json::to_string(&t)?,
        None => tags_json,
    };
    let new_mode = body.management_mode.unwrap_or(mode);
    let new_identity = body.identity.unwrap_or(identity);
    let new_remark = body.remark.unwrap_or(remark);
    if !matches!(new_mode.as_str(), "managed" | "byod") {
        return Err(ApiError::validation("invalid managementMode"));
    }
    if let Some(gid) = &new_group {
        let ok: Option<String> = conn
            .query_row(
                "SELECT id FROM device_groups WHERE id=?1 AND tenant_id=?2",
                params![gid, user.tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        if ok.is_none() {
            return Err(ApiError::validation("unknown device group"));
        }
    }
    if let Some(uid) = &new_owner {
        let ok: Option<String> = conn
            .query_row(
                "SELECT id FROM users WHERE id=?1 AND tenant_id=?2",
                params![uid, user.tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        if ok.is_none() {
            return Err(ApiError::validation("unknown owner user"));
        }
    }
    conn.execute(
        "UPDATE devices SET display_name=?1, group_id=?2, owner_user_id=?3, tags_json=?4, management_mode=?5, identity=?6, remark=?7, updated_at=?8
         WHERE id=?9",
        params![new_name.trim(), new_group, new_owner, new_tags, new_mode, new_identity.trim(), new_remark.trim(), now_ms(), id],
    )?;
    record_admin_audit(&conn, &user, "admin.device_updated", Some(&id), "success", json!({}))?;
    let row = conn.query_row("SELECT * FROM devices WHERE id=?1", [&id], |r| device_json(&conn, r))?;
    Ok(Json(row))
}

#[derive(Deserialize, Default)]
struct ReasonBody {
    reason: Option<String>,
}

fn set_device_status(
    conn: &rusqlite::Connection,
    actor: &crate::auth::AuthUser,
    id: &str,
    status: &str,
    reason: Option<&str>,
    action: &str,
) -> ApiResult<()> {
    if !admin_device_visible(conn, actor, id)? {
        return Err(ApiError::not_found("device not found"));
    }
    let existing: Option<String> = conn
        .query_row("SELECT status FROM devices WHERE id=?1", [id], |r| r.get(0))
        .optional()?;
    let Some(old) = existing else {
        return Err(ApiError::not_found("device not found"));
    };
    if status == "revoked" && old == "revoked" {
        return Err(ApiError::conflict("conflict", "device already revoked"));
    }
    conn.execute(
        "UPDATE devices SET status=?1, updated_at=?2 WHERE id=?3",
        params![status, now_ms(), id],
    )?;
    if status == "revoked" {
        // 吊销回收 6 位 ID（重新分配时不再占用）；长期离线不回收
        conn.execute("UPDATE devices SET short_code=NULL WHERE id=?1", [id])?;
        let _ = crate::client_access::clear_device_token(conn, id);
        conn.execute(
            "UPDATE device_certificates SET status='revoked', revoked_at=?1, revocation_reason=?2
             WHERE device_id=?3 AND status='valid'",
            params![now_ms(), reason.unwrap_or("revoked"), id],
        )?;
        let _ = crate::meta::bump_trust_version(conn)?;
        crate::meta::push_event(
            conn,
            Some(&actor.tenant_id),
            None,
            "device.revoked",
            json!({"deviceId": id}),
        )?;
    } else if status == "suspended" {
        crate::meta::push_event(
            conn,
            Some(&actor.tenant_id),
            None,
            "device.suspended",
            json!({"deviceId": id}),
        )?;
    }
    record_admin_audit(
        conn,
        actor,
        action,
        Some(id),
        "success",
        json!({"from": old, "to": status, "reason": reason}),
    )?;
    Ok(())
}

async fn suspend_device(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<ReasonBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("devices.revoke")?;
    let body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    set_device_status(&conn, &user, &id, "suspended", body.reason.as_deref(), "admin.device_suspended")?;
    Ok(Json(json!({"id": id, "status": "suspended"})))
}

async fn resume_device(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("devices.revoke")?;
    let conn = state.db.lock();
    if !admin_device_visible(&conn, &user, &id)? {
        return Err(ApiError::not_found("device not found"));
    }
    let status: Option<String> = conn
        .query_row("SELECT status FROM devices WHERE id=?1", [&id], |r| r.get(0))
        .optional()?;
    let Some(status) = status else {
        return Err(ApiError::not_found("device not found"));
    };
    if status != "suspended" {
        return Err(ApiError::conflict("conflict", format!("device is {status}, not suspended")));
    }
    conn.execute(
        "UPDATE devices SET status='active', updated_at=?1 WHERE id=?2",
        params![now_ms(), id],
    )?;
    record_admin_audit(&conn, &user, "admin.device_resumed", Some(&id), "success", json!({}))?;
    Ok(Json(json!({"id": id, "status": "active"})))
}

async fn revoke_device(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<ReasonBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("devices.revoke")?;
    user.require_step_up()?;
    let body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    set_device_status(&conn, &user, &id, "revoked", body.reason.as_deref(), "admin.device_revoked")?;
    Ok(Json(json!({"id": id, "status": "revoked"})))
}

pub fn session_json(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        // 64 位随机会话 ID 超出 JavaScript 安全整数范围，按十进制字符串返回避免前端精度丢失
        "id": row.get::<_, i64>("id")?.to_string(),
        "tenantId": row.get::<_, String>("tenant_id")?,
        "grantId": row.get::<_, String>("grant_id")?,
        "controllerDeviceId": row.get::<_, String>("controller_device_id")?,
        "controllerUserId": row.get::<_, Option<String>>("controller_user_id")?,
        "targetDeviceId": row.get::<_, String>("target_device_id")?,
        "requestedScopes": bits_to_names(row.get::<_, i64>("requested_scopes")? as u64),
        "grantedScopes": bits_to_names(row.get::<_, i64>("granted_scopes")? as u64),
        "route": row.get::<_, String>("route")?,
        "status": row.get::<_, String>("status")?,
        "forceRelay": row.get::<_, i64>("force_relay")? != 0,
        "startedAt": row.get::<_, Option<i64>>("started_at")?.map(rfc3339),
        "endedAt": row.get::<_, Option<i64>>("ended_at")?.map(rfc3339),
        "bytesFromController": row.get::<_, i64>("bytes_from_controller")?,
        "bytesFromHost": row.get::<_, i64>("bytes_from_host")?,
        "endReason": row.get::<_, Option<String>>("end_reason")?,
        "controllerIp": row.get::<_, Option<String>>("controller_ip")?,
        "relayNode": row.get::<_, Option<String>>("relay_node")?,
        "createdAt": rfc3339(row.get::<_, i64>("created_at")?),
    }))
}

async fn device_sessions(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("sessions.read")?;
    let conn = state.db.lock();
    if !admin_device_visible(&conn, &user, &id)? {
        return Err(ApiError::not_found("device not found"));
    }
    let mut stmt = conn.prepare(
        "SELECT * FROM sessions WHERE tenant_id=?1 AND (target_device_id=?2 OR controller_device_id=?2)
         ORDER BY created_at DESC LIMIT 100",
    )?;
    let items = stmt
        .query_map(params![user.tenant_id, id], session_json)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

async fn disconnect_device_sessions(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("sessions.disconnect")?;
    let conn = state.db.lock();
    if !admin_device_visible(&conn, &user, &id)? {
        return Err(ApiError::not_found("device not found"));
    }
    let mut stmt = conn.prepare(
        "SELECT id FROM sessions WHERE tenant_id=?1 AND status IN ('active','pending') AND (target_device_id=?2 OR controller_device_id=?2)",
    )?;
    let session_ids: Vec<i64> = stmt
        .query_map(params![user.tenant_id, id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for sid in &session_ids {
        crate::meta::push_event(
            &conn,
            Some(&user.tenant_id),
            None,
            "session.disconnect",
            json!({"sessionId": sid, "reason": "admin_disconnect"}),
        )?;
    }
    record_admin_audit(
        &conn,
        &user,
        "admin.device_sessions_disconnected",
        Some(&id),
        "success",
        json!({"count": session_ids.len()}),
    )?;
    Ok(Json(json!({"disconnected": session_ids.len(), "sessionIds": session_ids})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkBody {
    device_ids: Vec<String>,
    action: String,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    owner_user_id: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    reason: Option<String>,
}

async fn bulk_devices(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<BulkBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload)?;
    if body.device_ids.is_empty() || body.device_ids.len() > 500 {
        return Err(ApiError::validation("deviceIds must contain 1..=500 ids"));
    }
    match body.action.as_str() {
        "move_group" | "set_tags" | "set_owner" => user.require("devices.write")?,
        "suspend" | "revoke" => user.require("devices.revoke")?,
        _ => return Err(ApiError::validation("unknown bulk action")),
    }
    let conn = state.db.lock();
    let mut results = Vec::new();
    for id in &body.device_ids {
        let res: Result<(), ApiError> = (|| {
            match body.action.as_str() {
                "move_group" => {
                    if let Some(gid) = &body.group_id {
                        let ok: Option<String> = conn
                            .query_row(
                                "SELECT id FROM device_groups WHERE id=?1 AND tenant_id=?2",
                                params![gid, user.tenant_id],
                                |r| r.get(0),
                            )
                            .optional()?;
                        if ok.is_none() {
                            return Err(ApiError::validation("unknown device group"));
                        }
                    }
                    if !admin_device_visible(&conn, &user, id)? {
                        return Err(ApiError::not_found("device not found"));
                    }
                    conn.execute(
                        "UPDATE devices SET group_id=?1, updated_at=?2 WHERE id=?3",
                        params![body.group_id, now_ms(), id],
                    )?;
                }
                "set_tags" => {
                    if !admin_device_visible(&conn, &user, id)? {
                        return Err(ApiError::not_found("device not found"));
                    }
                    let tags = serde_json::to_string(&body.tags.clone().unwrap_or_default())?;
                    conn.execute(
                        "UPDATE devices SET tags_json=?1, updated_at=?2 WHERE id=?3",
                        params![tags, now_ms(), id],
                    )?;
                }
                "set_owner" => {
                    if !admin_device_visible(&conn, &user, id)? {
                        return Err(ApiError::not_found("device not found"));
                    }
                    conn.execute(
                        "UPDATE devices SET owner_user_id=?1, updated_at=?2 WHERE id=?3",
                        params![body.owner_user_id, now_ms(), id],
                    )?;
                }
                "suspend" => {
                    set_device_status(&conn, &user, id, "suspended", body.reason.as_deref(), "admin.device_suspended")?;
                }
                "revoke" => {
                    set_device_status(&conn, &user, id, "revoked", body.reason.as_deref(), "admin.device_revoked")?;
                }
                _ => unreachable!(),
            }
            Ok(())
        })();
        results.push(json!({"deviceId": id, "ok": res.is_ok(), "error": res.err().map(|e| e.message)}));
    }
    record_admin_audit(
        &conn,
        &user,
        "admin.devices_bulk",
        None,
        "success",
        json!({"action": body.action, "count": body.device_ids.len()}),
    )?;
    Ok(Json(json!({"results": results})))
}
