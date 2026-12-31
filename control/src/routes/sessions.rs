//! 会话查看、强制断开、连接/动作审批。

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::routing::{get, post};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::devices::session_json;
use super::parse_json;
use crate::AppState;
use crate::auth::{AdminAuth, record_admin_audit};
use crate::error::{ApiError, ApiResult};
use crate::grants::{GrantParams, PermitParams, args_digest_bytes, issue_action_permit, issue_session_grant};
use crate::ids::{now_ms, parse_rfc3339, rfc3339};
use crate::meta;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/sessions", get(list_sessions))
        .route("/api/v1/sessions/{id}", get(get_session))
        .route("/api/v1/sessions/{id}/disconnect", post(disconnect_session))
        .route("/api/v1/approvals", get(list_approvals))
        .route("/api/v1/approvals/{id}", get(get_approval))
        .route("/api/v1/approvals/{id}/decide", post(decide_approval))
}

async fn list_sessions(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("sessions.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare("SELECT * FROM sessions WHERE tenant_id=?1 ORDER BY created_at DESC, id DESC")?;
    let mut items = Vec::new();
    for row in stmt.query_map([&user.tenant_id], session_json)? {
        let item = row?;
        if let Some(v) = q.get("status")
            && item["status"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("targetDeviceId")
            && item["targetDeviceId"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("controllerUserId")
            && item["controllerUserId"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("route")
            && item["route"] != v.as_str()
        {
            continue;
        }
        if let Some(from) = q.get("from").and_then(|s| parse_rfc3339(s))
            && item["createdAt"].as_str().and_then(parse_rfc3339).unwrap_or(0) < from
        {
            continue;
        }
        if let Some(to) = q.get("to").and_then(|s| parse_rfc3339(s))
            && item["createdAt"].as_str().and_then(parse_rfc3339).unwrap_or(0) > to
        {
            continue;
        }
        items.push(item);
        if items.len() >= 200 {
            break;
        }
    }
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

async fn get_session(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("sessions.read")?;
    let sid: i64 = id.parse().map_err(|_| ApiError::validation("invalid session id"))?;
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT * FROM sessions WHERE id=?1 AND tenant_id=?2",
            params![sid, user.tenant_id],
            session_json,
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("session not found"))?;
    Ok(Json(row))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DisconnectBody {
    reason: Option<String>,
}

async fn disconnect_session(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<DisconnectBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("sessions.disconnect")?;
    let body = parse_json(payload).unwrap_or_default();
    let sid: i64 = id.parse().map_err(|_| ApiError::validation("invalid session id"))?;
    let conn = state.db.lock();
    let exists: Option<i64> = conn
        .query_row(
            "SELECT id FROM sessions WHERE id=?1 AND tenant_id=?2",
            params![sid, user.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(ApiError::not_found("session not found"));
    }
    let reason = body.reason.unwrap_or_else(|| "admin_disconnect".into());
    meta::push_event(
        &conn,
        Some(&user.tenant_id),
        None,
        "session.disconnect",
        json!({"sessionId": sid, "reason": reason}),
    )?;
    record_admin_audit(&conn, &user, "admin.session_disconnect_requested", Some(&id), "success", json!({"reason": reason}))?;
    Ok((StatusCode::ACCEPTED, Json(json!({"sessionId": sid, "queued": true}))))
}

fn approval_json(conn: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: String = row.get("id")?;
    let _ = conn;
    let ctx: String = row.get("context_json")?;
    let action: Option<String> = row.get("action_json")?;
    Ok(json!({
        "id": id,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "kind": row.get::<_, String>("kind")?,
        "status": row.get::<_, String>("status")?,
        "requestedByUserId": row.get::<_, Option<String>>("requested_by_user_id")?,
        "requestedByDeviceId": row.get::<_, Option<String>>("requested_by_device_id")?,
        "targetDeviceId": row.get::<_, Option<String>>("target_device_id")?,
        "sessionId": row.get::<_, Option<i64>>("session_id")?,
        "requestedScopes": crate::scope_util::bits_to_names(row.get::<_, i64>("requested_scopes")? as u64),
        "action": action.and_then(|s| serde_json::from_str::<Value>(&s).ok()),
        "context": serde_json::from_str::<Value>(&ctx).unwrap_or_default(),
        "reason": row.get::<_, Option<String>>("reason")?,
        "createdAt": rfc3339(row.get::<_, i64>("created_at")?),
        "expiresAt": rfc3339(row.get::<_, i64>("expires_at")?),
        "decidedBy": row.get::<_, Option<String>>("decided_by")?,
        "decidedAt": row.get::<_, Option<i64>>("decided_at")?.map(rfc3339),
        "decisionNote": row.get::<_, Option<String>>("decision_note")?,
    }))
}

async fn list_approvals(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("approvals.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare("SELECT * FROM approvals WHERE tenant_id=?1 ORDER BY created_at DESC, id")?;
    let mut items = Vec::new();
    for row in stmt.query_map([&user.tenant_id], |r| approval_json(&conn, r))? {
        let item = row?;
        if let Some(v) = q.get("status")
            && item["status"] != v.as_str()
        {
            continue;
        }
        if let Some(v) = q.get("kind")
            && item["kind"] != v.as_str()
        {
            continue;
        }
        items.push(item);
    }
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

async fn get_approval(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("approvals.read")?;
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT * FROM approvals WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| approval_json(&conn, r),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("approval not found"))?;
    Ok(Json(row))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecideBody {
    decision: String,
    note: Option<String>,
}

async fn decide_approval(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<DecideBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    actor.require("approvals.decide")?;
    let body = parse_json(payload)?;
    if !matches!(body.decision.as_str(), "approve" | "deny") {
        return Err(ApiError::validation("decision must be approve or deny"));
    }
    actor.require_step_up()?;
    let now = now_ms();
    let conn = state.db.lock();
    let row: Option<(
        String, String, String, Option<String>, Option<String>, Option<String>, Option<i64>, i64, Option<String>, String, i64,
    )> = conn
        .query_row(
            "SELECT tenant_id, kind, status, requested_by_user_id, requested_by_device_id, target_device_id,
                    session_id, requested_scopes, action_json, context_json, expires_at
             FROM approvals WHERE id=?1",
            [&id],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?,
                ))
            },
        )
        .optional()?;
    let Some((tenant_id, kind, status, _by_user, by_device, target_device, session_id, scopes, action_json, context_json, expires_at)) = row else {
        return Err(ApiError::not_found("approval not found"));
    };
    if tenant_id != actor.tenant_id {
        return Err(ApiError::not_found("approval not found"));
    }
    if status != "pending" {
        return Err(ApiError::conflict("conflict", format!("approval is {status}")));
    }
    if expires_at <= now {
        conn.execute("UPDATE approvals SET status='expired' WHERE id=?1", [&id])?;
        return Err(ApiError::conflict("conflict", "approval expired"));
    }

    if body.decision == "deny" {
        conn.execute(
            "UPDATE approvals SET status='denied', decided_by=?1, decided_at=?2, decision_note=?3 WHERE id=?4",
            params![actor.user_id, now, body.note, id],
        )?;
        meta::push_event(
            &conn,
            Some(&tenant_id),
            None,
            "approval.resolved",
            json!({
                "approvalId": id,
                "decision": "denied",
                "kind": kind,
                "sessionId": session_id,
                "targetDeviceId": target_device,
                "grantTicket": null,
                "permitId": null,
                "permitToken": null
            }),
        )?;
        record_admin_audit(&conn, &actor, "admin.approval_denied", Some(&id), "success", json!({"kind": kind, "note": body.note}))?;
        let row = conn.query_row("SELECT * FROM approvals WHERE id=?1", [&id], |r| approval_json(&conn, r))?;
        return Ok(Json(row));
    }

    // approve
    let ctx: Value = serde_json::from_str(&context_json).unwrap_or_else(|_| json!({}));
    match kind.as_str() {
        "connect" => {
            let Some(by_user) = _by_user.clone() else {
                return Err(ApiError::internal("approval has no requesting user"));
            };
            let Some(by_device) = by_device.clone() else {
                return Err(ApiError::internal("approval has no requesting device"));
            };
            let Some(target_device) = target_device.clone() else {
                return Err(ApiError::internal("approval has no target device"));
            };
            let Some(session_id) = session_id else {
                return Err(ApiError::internal("approval has no session id"));
            };
            let deadline_secs = ctx.get("connectDeadlineSeconds").and_then(Value::as_i64).unwrap_or(60).clamp(5, 600);
            let session_minutes = ctx.get("sessionMinutes").and_then(Value::as_i64).unwrap_or(480).clamp(1, 720);
            let force_relay = ctx.get("forceRelay").and_then(Value::as_bool).unwrap_or(false);
            let host_consent = ctx.get("hostConsentRequired").and_then(Value::as_bool).unwrap_or(false);
            let connect_deadline = now + deadline_secs * 1000;
            let expires = now + session_minutes * 60 * 1000;
            let issued = issue_session_grant(
                &conn,
                &state.pki,
                GrantParams {
                    tenant_id: &tenant_id,
                    session_id: session_id as u64,
                    controller_device_id: &by_device,
                    controller_user_id: &by_user,
                    target_device_id: &target_device,
                    scopes: scopes as u64,
                    force_relay,
                    host_consent_required: host_consent,
                    agent_session: airhand_proto::access::is_agent_only_scopes(scopes as u64),
                    issued_at_ms: now,
                    connect_deadline_ms: connect_deadline,
                    expires_at_ms: expires,
                    approval_id: Some(&id),
                },
            )?;
            conn.execute(
                "UPDATE approvals SET status='approved', decided_by=?1, decided_at=?2, decision_note=?3 WHERE id=?4",
                params![actor.user_id, now, body.note, id],
            )?;
            meta::push_event(
                &conn,
                Some(&tenant_id),
                None,
                "approval.resolved",
                json!({
                    "approvalId": id,
                    "decision": "approved",
                    "kind": kind,
                    "sessionId": session_id,
                    "targetDeviceId": target_device,
                    "grantTicket": issued.ticket_b64,
                    "permitId": null,
                    "permitToken": null
                }),
            )?;
            record_admin_audit(&conn, &actor, "admin.approval_approved", Some(&id), "success", json!({"kind": kind, "grantId": issued.grant_id}))?;
        }
        "action" => {
            let Some(target_device) = target_device.clone() else {
                return Err(ApiError::internal("approval has no target device"));
            };
            let Some(session_id) = session_id else {
                return Err(ApiError::internal("approval has no session id"));
            };
            let action: Value = action_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .ok_or_else(|| ApiError::internal("approval has no action"))?;
            let tool = action.get("tool").and_then(Value::as_str).unwrap_or("");
            let scope = action.get("scope").and_then(Value::as_str).unwrap_or("");
            let args_digest = action.get("argsDigest").and_then(Value::as_str).unwrap_or("");
            let scope_index = airhand_proto::access::scope_index(scope)
                .ok_or_else(|| ApiError::internal("approval has invalid scope"))?;
            let permit = issue_action_permit(
                &state.pki,
                PermitParams {
                    tenant_id: &tenant_id,
                    session_id: session_id as u64,
                    target_device_id: &target_device,
                    tool,
                    scope_index,
                    args_digest: args_digest_bytes(args_digest),
                    issued_at_ms: now,
                    expires_at_ms: now + 120 * 1000,
                },
            )?;
            conn.execute(
                "UPDATE approvals SET status='approved', decided_by=?1, decided_at=?2, decision_note=?3 WHERE id=?4",
                params![actor.user_id, now, body.note, id],
            )?;
            meta::push_event(
                &conn,
                Some(&tenant_id),
                None,
                "approval.resolved",
                json!({
                    "approvalId": id,
                    "decision": "approved",
                    "kind": kind,
                    "sessionId": session_id,
                    "targetDeviceId": target_device,
                    "grantTicket": null,
                    "permitId": permit.permit_id,
                    "permitToken": permit.token_b64
                }),
            )?;
            record_admin_audit(&conn, &actor, "admin.approval_approved", Some(&id), "success", json!({"kind": kind, "permitId": permit.permit_id}))?;
        }
        other => return Err(ApiError::internal(format!("unknown approval kind: {other}"))),
    }
    let row = conn.query_row("SELECT * FROM approvals WHERE id=?1", [&id], |r| approval_json(&conn, r))?;
    Ok(Json(row))
}
