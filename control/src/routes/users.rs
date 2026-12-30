//! 用户、角色与权限管理 API。

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_json;
use crate::AppState;
use crate::auth::{ALL_PERMISSIONS, AdminAuth, hash_password, record_admin_audit, system_roles};
use crate::error::{ApiError, ApiResult};
use crate::ids::{now_ms, uuid_v7};

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/users", get(list_users).post(create_user))
        .route(
            "/api/v1/users/{id}",
            get(get_user).patch(patch_user).delete(disable_user),
        )
        .route("/api/v1/users/{id}/roles", put(set_user_roles))
        .route("/api/v1/roles", get(list_roles).post(create_role))
        .route("/api/v1/roles/{id}", axum::routing::patch(patch_role).delete(delete_role))
        .route("/api/v1/permissions", get(list_permissions))
}

fn user_to_json(conn: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: String = row.get("id")?;
    let mut stmt = conn.prepare(
        "SELECT r.id, r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ?1 ORDER BY r.name",
    )?;
    let roles: Vec<Value> = stmt
        .query_map([&id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?})))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(json!({
        "id": id,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "email": row.get::<_, String>("email")?,
        "displayName": row.get::<_, String>("display_name")?,
        "idpSubject": row.get::<_, Option<String>>("idp_subject")?,
        "status": row.get::<_, String>("status")?,
        "roles": roles,
        "createdAt": crate::ids::rfc3339(row.get::<_, i64>("created_at")?),
        "lastLoginAt": row.get::<_, Option<i64>>("last_login_at")?.map(crate::ids::rfc3339),
    }))
}

async fn list_users(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("users.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare(
        "SELECT id, tenant_id, email, display_name, idp_subject, status, created_at, last_login_at
         FROM users WHERE tenant_id = ?1 ORDER BY created_at DESC, id",
    )?;
    let rows = stmt.query_map([&user.tenant_id], |row| user_to_json(&conn, row))?;
    let mut items = Vec::new();
    for r in rows {
        let item = r?;
        if let Some(status) = q.get("status")
            && item["status"] != status.as_str()
        {
            continue;
        }
        if let Some(role_id) = q.get("roleId")
            && !item["roles"]
                .as_array()
                .is_some_and(|a| a.iter().any(|r| r["id"] == role_id.as_str()))
        {
            continue;
        }
        if let Some(text) = q.get("q") {
            let t = text.to_lowercase();
            let hay = format!(
                "{} {}",
                item["email"].as_str().unwrap_or(""),
                item["displayName"].as_str().unwrap_or("")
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

#[derive(Deserialize)]
struct CreateUserBody {
    email: String,
    #[serde(rename = "displayName")]
    display_name: String,
    #[serde(rename = "idpSubject")]
    idp_subject: Option<String>,
    password: Option<String>,
    #[serde(rename = "roleIds", default)]
    role_ids: Vec<String>,
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<CreateUserBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("users.write")?;
    let body = parse_json(payload)?;
    let email = body.email.trim().to_lowercase();
    if !email.contains('@') {
        return Err(ApiError::validation("invalid email"));
    }
    if body.display_name.trim().is_empty() {
        return Err(ApiError::validation("displayName is required"));
    }
    let password_hash = match body.password.as_deref() {
        Some(p) if !p.is_empty() => Some(hash_password(p)?),
        _ => None,
    };
    let id = uuid_v7();
    let now = now_ms();
    let conn = state.db.lock();
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM users WHERE tenant_id = ?1 AND lower(email) = ?2",
            params![user.tenant_id, email],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Err(ApiError::conflict("already_exists", "user with this email already exists"));
    }
    let tx_conn = &conn;
    tx_conn.execute(
        "INSERT INTO users(id, tenant_id, email, display_name, idp_subject, status, password_hash, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?7, ?7)",
        params![id, user.tenant_id, email, body.display_name.trim(), body.idp_subject, password_hash, now],
    )?;
    for role_id in &body.role_ids {
        assign_role_checked(tx_conn, &user, &id, role_id)?;
    }
    record_admin_audit(tx_conn, &user, "admin.user_created", Some(&id), "success", json!({"email": email}))?;
    let row = tx_conn.query_row(
        "SELECT id, tenant_id, email, display_name, idp_subject, status, created_at, last_login_at FROM users WHERE id=?1",
        [&id],
        |r| user_to_json(tx_conn, r),
    )?;
    Ok((StatusCode::CREATED, Json(row)))
}

fn assign_role_checked(
    conn: &rusqlite::Connection,
    actor: &crate::auth::AuthUser,
    user_id: &str,
    role_id: &str,
) -> Result<(), ApiError> {
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM roles WHERE id=?1 AND tenant_id=?2",
            params![role_id, actor.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(ApiError::validation(format!("unknown role: {role_id}")));
    }
    conn.execute(
        "INSERT OR IGNORE INTO user_roles(user_id, role_id, granted_by, granted_at) VALUES (?1, ?2, ?3, ?4)",
        params![user_id, role_id, actor.user_id, now_ms()],
    )?;
    Ok(())
}

async fn get_user(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("users.read")?;
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT id, tenant_id, email, display_name, idp_subject, status, created_at, last_login_at
             FROM users WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| user_to_json(&conn, r),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    Ok(Json(row))
}

#[derive(Deserialize)]
struct PatchUserBody {
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    email: Option<String>,
    #[serde(rename = "idpSubject")]
    idp_subject: Option<String>,
    status: Option<String>,
    password: Option<String>,
}

async fn patch_user(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<PatchUserBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    actor.require("users.write")?;
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    let existing: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT status, password_hash FROM users WHERE id=?1 AND tenant_id=?2",
            params![id, actor.tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((old_status, _old_hash)) = existing else {
        return Err(ApiError::not_found("user not found"));
    };
    let disabled_now = body.status.as_deref() == Some("disabled") && old_status == "active";
    if let Some(status) = &body.status {
        if !["active", "disabled"].contains(&status.as_str()) {
            return Err(ApiError::validation("status must be active or disabled"));
        }
        if status == "disabled" && old_status == "active" {
            ensure_not_last_super_admin(&conn, &actor, &id)?;
            conn.execute(
                "UPDATE admin_sessions SET revoked_at=?1 WHERE user_id=?2 AND revoked_at IS NULL",
                params![now_ms(), id],
            )?;
        }
    }
    let mut sets: Vec<&str> = Vec::new();
    let mut vals: Vec<String> = Vec::new();
    if let Some(v) = &body.display_name {
        sets.push("display_name");
        vals.push(v.trim().to_string());
    }
    if let Some(v) = &body.email {
        sets.push("email");
        vals.push(v.trim().to_lowercase());
    }
    if let Some(v) = &body.idp_subject {
        sets.push("idp_subject");
        vals.push(v.clone());
    }
    if let Some(v) = &body.status {
        sets.push("status");
        vals.push(v.clone());
    }
    if let Some(v) = &body.password
        && !v.is_empty()
    {
        sets.push("password_hash");
        vals.push(hash_password(v)?);
    }
    if sets.is_empty() {
        return Err(ApiError::validation("no fields to update"));
    }
    let mut sql = String::from("UPDATE users SET updated_at=?1");
    let mut idx = 2;
    for col in &sets {
        sql.push_str(&format!(", {col}=?{idx}"));
        idx += 1;
    }
    sql.push_str(&format!(" WHERE id=?{} AND tenant_id=?{}", idx, idx + 1));
    let now_value = now_ms();
    let mut dyn_params: Vec<&dyn rusqlite::ToSql> = vec![&now_value];
    for v in &vals {
        dyn_params.push(v);
    }
    dyn_params.push(&id);
    dyn_params.push(&actor.tenant_id);
    conn.execute(&sql, dyn_params.as_slice())?;
    if disabled_now {
        disconnect_user_sessions(&conn, &actor.tenant_id, &id)?;
    }
    record_admin_audit(&conn, &actor, "admin.user_updated", Some(&id), "success", json!({"fields": sets}))?;
    let row = conn.query_row(
        "SELECT id, tenant_id, email, display_name, idp_subject, status, created_at, last_login_at FROM users WHERE id=?1",
        [&id],
        |r| user_to_json(&conn, r),
    )?;
    Ok(Json(row))
}

async fn disable_user(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    actor.require("users.write")?;
    if id == actor.user_id {
        return Err(ApiError::conflict("conflict", "cannot disable the current user"));
    }
    let conn = state.db.lock();
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM users WHERE id=?1 AND tenant_id=?2",
            params![id, actor.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(ApiError::not_found("user not found"));
    }
    ensure_not_last_super_admin(&conn, &actor, &id)?;
    conn.execute(
        "UPDATE users SET status='disabled', updated_at=?1 WHERE id=?2",
        params![now_ms(), id],
    )?;
    conn.execute(
        "UPDATE admin_sessions SET revoked_at=?1 WHERE user_id=?2 AND revoked_at IS NULL",
        params![now_ms(), id],
    )?;
    disconnect_user_sessions(&conn, &actor.tenant_id, &id)?;
    record_admin_audit(&conn, &actor, "admin.user_disabled", Some(&id), "success", json!({}))?;
    Ok(Json(json!({"id": id, "status": "disabled"})))
}

/// 停用用户时断开其正在进行的远程会话（控制面事件 → 中继结束会话并向控制台下发关闭事件）
fn disconnect_user_sessions(
    conn: &rusqlite::Connection,
    tenant_id: &str,
    user_id: &str,
) -> rusqlite::Result<()> {
    let ids: Vec<i64> = conn
        .prepare(
            "SELECT id FROM sessions WHERE tenant_id=?1 AND controller_user_id=?2
             AND status='active' AND ended_at IS NULL",
        )?
        .query_map(params![tenant_id, user_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for sid in ids {
        crate::meta::push_event(
            conn,
            Some(tenant_id),
            None,
            "session.disconnect",
            json!({"sessionId": sid, "reason": "user_disabled"}),
        )?;
    }
    Ok(())
}

fn ensure_not_last_super_admin(
    conn: &rusqlite::Connection,
    actor: &crate::auth::AuthUser,
    target_user: &str,
) -> Result<(), ApiError> {
    let is_super: bool = conn
        .query_row(
            "SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id
             WHERE ur.user_id=?1 AND r.tenant_id=?2 AND r.name='super_admin'",
            params![target_user, actor.tenant_id],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !is_super {
        return Ok(());
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT ur.user_id) FROM user_roles ur
         JOIN roles r ON r.id=ur.role_id JOIN users u ON u.id=ur.user_id
         WHERE r.tenant_id=?1 AND r.name='super_admin' AND u.status='active'",
        [&actor.tenant_id],
        |r| r.get(0),
    )?;
    if count <= 1 {
        return Err(ApiError::conflict(
            "conflict",
            "cannot remove or disable the last active super_admin",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct SetRolesBody {
    #[serde(rename = "roleIds")]
    role_ids: Vec<String>,
}

async fn set_user_roles(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<SetRolesBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    actor.require("users.write")?;
    actor.require_step_up()?;
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM users WHERE id=?1 AND tenant_id=?2",
            params![id, actor.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(ApiError::not_found("user not found"));
    }
    let has_super_new: bool = body.role_ids.iter().any(|rid| {
        conn.query_row(
            "SELECT name FROM roles WHERE id=?1 AND tenant_id=?2",
            params![rid, actor.tenant_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .is_some_and(|n| n == "super_admin")
    });
    if !has_super_new {
        ensure_not_last_super_admin(&conn, &actor, &id)?;
    }
    for rid in &body.role_ids {
        let exists_role: Option<String> = conn
            .query_row(
                "SELECT id FROM roles WHERE id=?1 AND tenant_id=?2",
                params![rid, actor.tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists_role.is_none() {
            return Err(ApiError::validation(format!("unknown role: {rid}")));
        }
    }
    conn.execute("DELETE FROM user_roles WHERE user_id=?1", [&id])?;
    for rid in &body.role_ids {
        conn.execute(
            "INSERT OR IGNORE INTO user_roles(user_id, role_id, granted_by, granted_at) VALUES (?1,?2,?3,?4)",
            params![id, rid, actor.user_id, now_ms()],
        )?;
    }
    record_admin_audit(&conn, &actor, "admin.user_roles_updated", Some(&id), "success", json!({"roleIds": body.role_ids}))?;
    Ok(Json(json!({"userId": id, "roleIds": body.role_ids})))
}

async fn list_permissions(AdminAuth(user): AdminAuth) -> ApiResult<Json<Value>> {
    user.require("roles.read")?;
    Ok(Json(json!({
        "permissions": ALL_PERMISSIONS,
        "wildcard": ["*"]
    })))
}

fn role_to_json(conn: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: String = row.get("id")?;
    let mut stmt = conn.prepare("SELECT permission FROM role_permissions WHERE role_id=?1 ORDER BY permission")?;
    let perms: Vec<String> = stmt
        .query_map([&id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(json!({
        "id": id,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "name": row.get::<_, String>("name")?,
        "description": row.get::<_, String>("description")?,
        "isSystem": row.get::<_, i64>("is_system")? != 0,
        "permissions": perms,
        "createdAt": crate::ids::rfc3339(row.get::<_, i64>("created_at")?),
    }))
}

async fn list_roles(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
) -> ApiResult<Json<Value>> {
    user.require("roles.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare(
        "SELECT id, tenant_id, name, description, is_system, created_at FROM roles WHERE tenant_id=?1 ORDER BY is_system DESC, name",
    )?;
    let items = stmt
        .query_map([&user.tenant_id], |r| role_to_json(&conn, r))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({"items": items})))
}

fn validate_permissions(actor: &crate::auth::AuthUser, perms: &[String]) -> Result<(), ApiError> {
    if perms.is_empty() {
        return Ok(());
    }
    for p in perms {
        if p == "*" {
            return Err(ApiError::validation("wildcard permission is only for system super_admin"));
        }
        if !ALL_PERMISSIONS.contains(&p.as_str()) {
            return Err(ApiError::validation(format!("unknown permission: {p}")));
        }
        if !actor.has_permission(p) {
            return Err(ApiError::forbidden(format!("cannot grant permission you don't have: {p}")));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct RoleBody {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    permissions: Vec<String>,
}

async fn create_role(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    payload: Result<Json<RoleBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    actor.require("roles.write")?;
    let body = parse_json(payload)?;
    if body.name.trim().is_empty() || body.name.chars().count() > 60 {
        return Err(ApiError::validation("invalid role name"));
    }
    validate_permissions(&actor, &body.permissions)?;
    let id = uuid_v7();
    let now = now_ms();
    let conn = state.db.lock();
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM roles WHERE tenant_id=?1 AND name=?2",
            params![actor.tenant_id, body.name.trim()],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Err(ApiError::conflict("already_exists", "role already exists"));
    }
    conn.execute(
        "INSERT INTO roles(id, tenant_id, name, description, is_system, created_at, updated_at)
         VALUES (?1,?2,?3,?4,0,?5,?5)",
        params![id, actor.tenant_id, body.name.trim(), body.description, now],
    )?;
    for p in &body.permissions {
        conn.execute(
            "INSERT OR IGNORE INTO role_permissions(role_id, permission) VALUES (?1,?2)",
            params![id, p],
        )?;
    }
    record_admin_audit(&conn, &actor, "admin.role_created", Some(&id), "success", json!({"name": body.name}))?;
    let row = conn.query_row(
        "SELECT id, tenant_id, name, description, is_system, created_at FROM roles WHERE id=?1",
        [&id],
        |r| role_to_json(&conn, r),
    )?;
    Ok((StatusCode::CREATED, Json(row)))
}

#[derive(Deserialize)]
struct PatchRoleBody {
    description: Option<String>,
    permissions: Option<Vec<String>>,
}

async fn patch_role(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<PatchRoleBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    actor.require("roles.write")?;
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    let existing: Option<(String, i64)> = conn
        .query_row(
            "SELECT name, is_system FROM roles WHERE id=?1 AND tenant_id=?2",
            params![id, actor.tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((_name, is_system)) = existing else {
        return Err(ApiError::not_found("role not found"));
    };
    if let Some(desc) = &body.description {
        conn.execute(
            "UPDATE roles SET description=?1, updated_at=?2 WHERE id=?3",
            params![desc, now_ms(), id],
        )?;
    }
    if let Some(perms) = &body.permissions {
        if is_system != 0 {
            return Err(ApiError::forbidden("system role permissions cannot be changed"));
        }
        validate_permissions(&actor, perms)?;
        conn.execute("DELETE FROM role_permissions WHERE role_id=?1", [&id])?;
        for p in perms {
            conn.execute(
                "INSERT OR IGNORE INTO role_permissions(role_id, permission) VALUES (?1,?2)",
                params![id, p],
            )?;
        }
    }
    record_admin_audit(&conn, &actor, "admin.role_updated", Some(&id), "success", json!({}))?;
    let row = conn.query_row(
        "SELECT id, tenant_id, name, description, is_system, created_at FROM roles WHERE id=?1",
        [&id],
        |r| role_to_json(&conn, r),
    )?;
    Ok(Json(row))
}

async fn delete_role(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    actor.require("roles.write")?;
    let conn = state.db.lock();
    let existing: Option<i64> = conn
        .query_row(
            "SELECT is_system FROM roles WHERE id=?1 AND tenant_id=?2",
            params![id, actor.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(is_system) = existing else {
        return Err(ApiError::not_found("role not found"));
    };
    if is_system != 0 {
        return Err(ApiError::forbidden("system roles cannot be deleted"));
    }
    let in_use: i64 = conn.query_row(
        "SELECT COUNT(*) FROM user_roles WHERE role_id=?1",
        [&id],
        |r| r.get(0),
    )?;
    if in_use > 0 {
        return Err(ApiError::conflict("conflict", "role is still assigned to users"));
    }
    conn.execute("DELETE FROM roles WHERE id=?1", [&id])?;
    record_admin_audit(&conn, &actor, "admin.role_deleted", Some(&id), "success", json!({}))?;
    Ok(Json(json!({"id": id, "deleted": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_role_names_unique() {
        let mut names: Vec<_> = system_roles().into_iter().map(|r| r.0).collect();
        let len = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), len);
    }
}
