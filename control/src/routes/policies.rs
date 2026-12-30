//! 授权策略 CRUD 与试算 API。

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::routing::{get, post};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_json;
use crate::AppState;
use crate::auth::{AdminAuth, record_admin_audit};
use crate::error::{ApiError, ApiResult};
use crate::ids::{now_ms, uuid_v7};
use crate::policy::{Conditions, DeviceRef, evaluate, policy_from_row, validate_conditions};
use crate::scope_util::{bits_to_names, names_to_bits};

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/policies", get(list_policies).post(create_policy))
        .route(
            "/api/v1/policies/{id}",
            get(get_policy).patch(update_policy).delete(delete_policy),
        )
        .route("/api/v1/policies/simulate", post(simulate))
        .route("/api/v1/policies/effective", get(effective))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_priority")]
    pub priority: i64,
    pub subject_kind: String,
    pub subject_id: Option<String>,
    pub target_kind: String,
    pub target_id: Option<String>,
    pub target_class: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub deny_scopes: Vec<String>,
    #[serde(default)]
    pub conditions: Conditions,
}

fn default_enabled() -> bool {
    true
}
fn default_priority() -> i64 {
    100
}

fn validate_policy(
    conn: &rusqlite::Connection,
    tenant_id: &str,
    p: &PolicyInput,
) -> Result<(u64, u64), ApiError> {
    if p.name.trim().is_empty() || p.name.chars().count() > 100 {
        return Err(ApiError::validation("invalid policy name"));
    }
    match p.subject_kind.as_str() {
        "all" => {
            if p.subject_id.is_some() {
                return Err(ApiError::validation("subjectId must be null for subjectKind=all"));
            }
        }
        "role" | "user" => {
            let Some(sid) = &p.subject_id else {
                return Err(ApiError::validation("subjectId is required"));
            };
            let table = if p.subject_kind == "role" { "roles" } else { "users" };
            let ok: Option<String> = conn
                .query_row(
                    &format!("SELECT id FROM {table} WHERE id=?1 AND tenant_id=?2"),
                    params![sid, tenant_id],
                    |r| r.get(0),
                )
                .optional()?;
            if ok.is_none() {
                return Err(ApiError::validation(format!("unknown {}: {sid}", p.subject_kind)));
            }
        }
        _ => return Err(ApiError::validation("invalid subjectKind")),
    }
    match p.target_kind.as_str() {
        "all" => {
            if p.target_id.is_some() || p.target_class.is_some() {
                return Err(ApiError::validation("targetId/targetClass must be null for targetKind=all"));
            }
        }
        "class" => {
            if p.target_id.is_some() {
                return Err(ApiError::validation("targetId must be null for targetKind=class"));
            }
            if !matches!(p.target_class.as_deref(), Some("host" | "controller" | "web" | "agent")) {
                return Err(ApiError::validation("invalid targetClass"));
            }
        }
        "group" => {
            let Some(tid) = &p.target_id else {
                return Err(ApiError::validation("targetId is required"));
            };
            let ok: Option<String> = conn
                .query_row(
                    "SELECT id FROM device_groups WHERE id=?1 AND tenant_id=?2",
                    params![tid, tenant_id],
                    |r| r.get(0),
                )
                .optional()?;
            if ok.is_none() {
                return Err(ApiError::validation("unknown device group"));
            }
        }
        "device" => {
            let Some(tid) = &p.target_id else {
                return Err(ApiError::validation("targetId is required"));
            };
            let ok: Option<String> = conn
                .query_row(
                    "SELECT id FROM devices WHERE id=?1 AND tenant_id=?2",
                    params![tid, tenant_id],
                    |r| r.get(0),
                )
                .optional()?;
            if ok.is_none() {
                return Err(ApiError::validation("unknown device"));
            }
        }
        _ => return Err(ApiError::validation("invalid targetKind")),
    }
    let allow = names_to_bits(&p.scopes)?;
    if allow == 0 {
        return Err(ApiError::validation("scopes must not be empty"));
    }
    let deny = names_to_bits(&p.deny_scopes)?;
    validate_conditions(&p.conditions).map_err(ApiError::validation)?;
    Ok((allow, deny))
}

async fn list_policies(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("policies.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare(
        "SELECT * FROM policies WHERE tenant_id=?1 ORDER BY priority, created_at",
    )?;
    let items = stmt
        .query_map([&user.tenant_id], |r| policy_from_row(&conn, r))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let items: Vec<Value> = items
        .into_iter()
        .filter(|p| {
            q.get("enabled").is_none_or(|v| {
                let want = matches!(v.as_str(), "1" | "true");
                p["enabled"].as_bool() == Some(want)
            })
        })
        .filter(|p| q.get("subjectKind").is_none_or(|v| p["subjectKind"] == v.as_str()))
        .filter(|p| q.get("targetKind").is_none_or(|v| p["targetKind"] == v.as_str()))
        .collect();
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

async fn create_policy(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<PolicyInput>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("policies.write")?;
    let p = parse_json(payload)?;
    let conn = state.db.lock();
    let (allow, deny) = validate_policy(&conn, &user.tenant_id, &p)?;
    let id = uuid_v7();
    let now = now_ms();
    conn.execute(
        "INSERT INTO policies(id, tenant_id, name, description, enabled, priority,
            subject_kind, subject_id, target_kind, target_id, target_class,
            scopes_json, deny_scopes_json, conditions_json, created_by, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?16)",
        params![
            id,
            user.tenant_id,
            p.name.trim(),
            p.description,
            p.enabled as i64,
            p.priority,
            p.subject_kind,
            p.subject_id,
            p.target_kind,
            p.target_id,
            p.target_class,
            serde_json::to_string(&p.scopes)?,
            serde_json::to_string(&p.deny_scopes)?,
            serde_json::to_string(&p.conditions)?,
            user.user_id,
            now,
        ],
    )?;
    let _ = (allow, deny);
    record_admin_audit(&conn, &user, "admin.policy_created", Some(&id), "success", json!({"name": p.name}))?;
    let row = conn.query_row("SELECT * FROM policies WHERE id=?1", [&id], |r| policy_from_row(&conn, r))?;
    Ok((StatusCode::CREATED, Json(row)))
}

async fn get_policy(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("policies.read")?;
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT * FROM policies WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| policy_from_row(&conn, r),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("policy not found"))?;
    Ok(Json(row))
}

async fn update_policy(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<PolicyInput>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("policies.write")?;
    let p = parse_json(payload)?;
    let conn = state.db.lock();
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM policies WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(ApiError::not_found("policy not found"));
    }
    validate_policy(&conn, &user.tenant_id, &p)?;
    conn.execute(
        "UPDATE policies SET name=?1, description=?2, enabled=?3, priority=?4,
            subject_kind=?5, subject_id=?6, target_kind=?7, target_id=?8, target_class=?9,
            scopes_json=?10, deny_scopes_json=?11, conditions_json=?12, updated_at=?13
         WHERE id=?14 AND tenant_id=?15",
        params![
            p.name.trim(),
            p.description,
            p.enabled as i64,
            p.priority,
            p.subject_kind,
            p.subject_id,
            p.target_kind,
            p.target_id,
            p.target_class,
            serde_json::to_string(&p.scopes)?,
            serde_json::to_string(&p.deny_scopes)?,
            serde_json::to_string(&p.conditions)?,
            now_ms(),
            id,
            user.tenant_id,
        ],
    )?;
    record_admin_audit(&conn, &user, "admin.policy_updated", Some(&id), "success", json!({}))?;
    let row = conn.query_row("SELECT * FROM policies WHERE id=?1", [&id], |r| policy_from_row(&conn, r))?;
    Ok(Json(row))
}

async fn delete_policy(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("policies.write")?;
    user.require_step_up()?;
    let conn = state.db.lock();
    let changed = conn.execute(
        "DELETE FROM policies WHERE id=?1 AND tenant_id=?2",
        params![id, user.tenant_id],
    )?;
    if changed == 0 {
        return Err(ApiError::not_found("policy not found"));
    }
    record_admin_audit(&conn, &user, "admin.policy_deleted", Some(&id), "success", json!({}))?;
    Ok(Json(json!({"id": id, "deleted": true})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SimulateBody {
    user_id: String,
    target_device_id: String,
    #[serde(default)]
    requested_scopes: Vec<String>,
}

async fn simulate(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<SimulateBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("policies.read")?;
    let body = parse_json(payload)?;
    let conn = state.db.lock();
    simulate_inner(&conn, &user.tenant_id, &body.user_id, &body.target_device_id, &body.requested_scopes)
}

pub fn simulate_inner(
    conn: &rusqlite::Connection,
    tenant_id: &str,
    user_id: &str,
    target_device_id: &str,
    requested_scope_names: &[String],
) -> ApiResult<Json<Value>> {
    let user_exists: Option<String> = conn
        .query_row(
            "SELECT id FROM users WHERE id=?1 AND tenant_id=?2",
            params![user_id, tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    if user_exists.is_none() {
        return Err(ApiError::not_found("user not found"));
    }
    let target: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT id, device_class, group_id FROM devices WHERE id=?1 AND tenant_id=?2",
            params![target_device_id, tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((id, class, group_id)) = target else {
        return Err(ApiError::not_found("device not found"));
    };
    let mut stmt = conn.prepare("SELECT role_id FROM user_roles WHERE user_id=?1")?;
    let role_ids: Vec<String> = stmt
        .query_map([user_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let requested = if requested_scope_names.is_empty() {
        airhand_proto::access::ALL_SCOPES
    } else {
        names_to_bits(requested_scope_names)?
    };
    let d = evaluate(
        conn,
        tenant_id,
        user_id,
        &role_ids,
        &DeviceRef { id, class, group_id },
        requested,
        None,
        now_ms(),
    )?;
    Ok(Json(json!({
        "allowedScopes": bits_to_names(d.allowed_bits),
        "deniedScopes": bits_to_names(d.denied_bits),
        "denyReason": if d.denied_bits != 0 { Some("scope_not_allowed") } else { None },
        "matchedPolicies": d.matched_policies,
        "requiresHostConsent": d.requires_host_consent,
        "requiresAdminApproval": d.requires_admin_approval,
        "forceRelay": d.force_relay,
        "maxSessionMinutes": d.max_session_minutes,
        "maxConcurrentSessions": d.max_concurrent_sessions,
    })))
}

async fn effective(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("policies.read")?;
    let user_id = q.get("userId").ok_or_else(|| ApiError::validation("userId is required"))?;
    let target = q
        .get("targetDeviceId")
        .ok_or_else(|| ApiError::validation("targetDeviceId is required"))?;
    let requested: Vec<String> = q
        .get("requestedScopes")
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let conn = state.db.lock();
    simulate_inner(&conn, &user.tenant_id, user_id, target, &requested)
}
