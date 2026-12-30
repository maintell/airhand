//! 管理端租户 token 管理：创建（一次性明文）、列表（含多设备绑定）、吊销。

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_json;
use crate::AppState;
use crate::auth::{AdminAuth, record_admin_audit};
use crate::client_access::{self, ClientRole};
use crate::error::{ApiError, ApiResult};
use crate::ids::{now_ms, uuid_v7};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{id}", axum::routing::patch(patch_token))
        .route("/api/v1/tokens/{id}/revoke", post(revoke_token))
}

fn token_json(conn: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: String = row.get("id")?;
    let role_s: String = row.get("role")?;
    let role = ClientRole::parse(&role_s).unwrap_or(ClientRole::TenantUser);
    let tenant_ids: Vec<String> =
        serde_json::from_str::<Vec<String>>(&row.get::<_, String>("tenant_ids_json")?)
            .unwrap_or_default();
    let bound: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM device_token_bindings WHERE token_id=?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    Ok(json!({
        "id": id,
        "name": row.get::<_, String>("name")?,
        "role": role.as_str(),
        "roleLabel": role.label(),
        "tenantId": row.get::<_, String>("tenant_id")?,
        "tenantIds": tenant_ids,
        "identity": row.get::<_, String>("identity")?,
        "remark": row.get::<_, String>("remark")?,
        "tokenPrefix": row.get::<_, String>("token_prefix")?,
        "createdAt": crate::ids::rfc3339(row.get::<_, i64>("created_at")?),
        "expiresAt": row.get::<_, Option<i64>>("expires_at")?.map(crate::ids::rfc3339),
        "revokedAt": row.get::<_, Option<i64>>("revoked_at")?.map(crate::ids::rfc3339),
        "lastUsedAt": row.get::<_, Option<i64>>("last_used_at")?.map(crate::ids::rfc3339),
        "boundDeviceCount": bound,
    }))
}

async fn list_tokens(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(_q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("tokens.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare(
        "SELECT * FROM api_tokens WHERE tenant_id=?1 AND role <> 'admin_api' ORDER BY created_at DESC, id",
    )?;
    let mut items = Vec::new();
    for row in stmt.query_map([&user.tenant_id], |r| token_json(&conn, r))? {
        let mut item = row?;
        let token_id = item["id"].as_str().unwrap_or("").to_string();
        let mut devs = Vec::new();
        let mut dstmt = conn.prepare(
            "SELECT d.id, COALESCE(d.short_code,''), d.display_name, d.hostname, d.os, d.status,
                    d.last_seen_at, b.verified_at
             FROM device_token_bindings b JOIN devices d ON d.id=b.device_id
             WHERE b.token_id=?1 ORDER BY b.verified_at DESC, d.id",
        )?;
        for d in dstmt.query_map([&token_id], |r| {
            Ok(json!({
                "deviceId": r.get::<_, String>(0)?,
                "shortCode": r.get::<_, String>(1)?,
                "displayName": r.get::<_, String>(2)?,
                "hostname": r.get::<_, String>(3)?,
                "os": r.get::<_, String>(4)?,
                "status": r.get::<_, String>(5)?,
                "lastSeenAt": r.get::<_, Option<i64>>(6)?.map(crate::ids::rfc3339),
                "verifiedAt": r.get::<_, Option<i64>>(7)?.map(crate::ids::rfc3339),
            }))
        })? {
            devs.push(d?);
        }
        item["devices"] = json!(devs);
        items.push(item);
    }
    Ok(Json(json!({"items": items})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateBody {
    name: String,
    role: String,
    #[serde(default)]
    tenant_ids: Vec<String>,
    #[serde(default)]
    identity: String,
    #[serde(default)]
    remark: String,
    #[serde(default)]
    expires_at: Option<i64>,
}

async fn create_token(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<CreateBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("tokens.write")?;
    let body = parse_json(payload)?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::validation("name is required"));
    }
    let role = ClientRole::parse(&body.role)
        .filter(|r| r.is_token_role())
        .ok_or_else(|| ApiError::validation("role must be tenant_user, tenant_manager, agent_user, service_user or system_admin"))?;
    if matches!(role, ClientRole::ServiceUser | ClientRole::SystemAdmin) && !user.has_permission("*") {
        return Err(ApiError::forbidden("only super admin can create service_user/system_admin tokens"));
    }
    let conn = state.db.lock();
    let tenant_ids = if role == ClientRole::AgentUser {
        let list = if body.tenant_ids.is_empty() {
            vec![user.tenant_id.clone()]
        } else {
            body.tenant_ids
        };
        for tid in &list {
            let exists: Option<String> = conn
                .query_row("SELECT id FROM tenants WHERE id=?1 AND status='active'", [tid], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
                return Err(ApiError::validation(format!("unknown tenant {tid}")));
            }
        }
        list
    } else {
        Vec::new()
    };
    let (plaintext, prefix) = client_access::new_plaintext_token(role);
    let hash = client_access::token_hash(&plaintext);
    let id = uuid_v7();
    let now = now_ms();
    conn.execute(
        "INSERT INTO api_tokens(id, tenant_id, user_id, name, token_hash, permissions_json,
            created_at, expires_at, role, identity, remark, tenant_ids_json, token_prefix)
         VALUES (?1,?2,?3,?4,?5,'[]',?6,?7,?8,?9,?10,?11,?12)",
        params![
            id,
            user.tenant_id,
            user.user_id,
            name,
            hash,
            now,
            body.expires_at,
            role.as_str(),
            body.identity.trim(),
            body.remark.trim(),
            serde_json::to_string(&tenant_ids).unwrap_or_else(|_| "[]".into()),
            prefix
        ],
    )?;
    record_admin_audit(
        &conn,
        &user,
        "admin.token_created",
        Some(&id),
        "success",
        json!({"name": name, "role": role.as_str(), "tenantIds": tenant_ids}),
    )?;
    let row = conn.query_row("SELECT * FROM api_tokens WHERE id=?1", [&id], |r| token_json(&conn, r))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"token": plaintext, "item": row})),
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PatchBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    remark: Option<String>,
    #[serde(default)]
    tenant_ids: Option<Vec<String>>,
}

async fn patch_token(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<PatchBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("tokens.write")?;
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT name, role FROM api_tokens WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((name, role)) = row else {
        return Err(ApiError::not_found("token not found"));
    };
    let tenant_ids = if let Some(list) = body.tenant_ids {
        if role == ClientRole::AgentUser.as_str() {
            for tid in &list {
                let exists: Option<String> = conn
                    .query_row("SELECT id FROM tenants WHERE id=?1", [tid], |r| r.get(0))
                    .optional()?;
                if exists.is_none() {
                    return Err(ApiError::validation(format!("unknown tenant {tid}")));
                }
            }
            serde_json::to_string(&list).unwrap_or_else(|_| "[]".into())
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    conn.execute(
        "UPDATE api_tokens SET name=?1, identity=COALESCE(?2, identity), remark=COALESCE(?3, remark),
            tenant_ids_json = CASE WHEN ?4 = '' THEN tenant_ids_json ELSE ?4 END
         WHERE id=?5 AND tenant_id=?6",
        params![
            body.name.unwrap_or(name),
            body.identity,
            body.remark,
            tenant_ids,
            id,
            user.tenant_id
        ],
    )?;
    let row = conn.query_row("SELECT * FROM api_tokens WHERE id=?1", [&id], |r| token_json(&conn, r))?;
    Ok(Json(row))
}

async fn revoke_token(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("tokens.write")?;
    let conn = state.db.lock();
    let affected = conn.execute(
        "UPDATE api_tokens SET revoked_at=?1 WHERE id=?2 AND tenant_id=?3 AND revoked_at IS NULL",
        params![now_ms(), id, user.tenant_id],
    )?;
    if affected == 0 {
        return Err(ApiError::not_found("token not found or already revoked"));
    }
    // 吊销后绑定设备立即回到 GuestUser
    conn.execute("DELETE FROM device_token_bindings WHERE token_id=?1", [&id])?;
    record_admin_audit(&conn, &user, "admin.token_revoked", Some(&id), "success", json!({}))?;
    Ok(Json(json!({"id": id, "revoked": true})))
}
