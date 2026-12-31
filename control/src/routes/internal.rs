//! 中继节点内部 mTLS API：注册/心跳/信任包/授权/审计批次/会话事件/事件长轮询。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State, rejection::JsonRejection};
use axum::routing::{get, post};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_json;
use crate::AppState;
use crate::audit::{self, AuditEnvelope, IngestOutcome};
use crate::auth::load_roles_permissions;
use crate::error::{ApiError, ApiResult};
use crate::grants::{GrantParams, PermitParams, args_digest_bytes, issue_action_permit, issue_session_grant};
use crate::ids::{b64, b64_decode, b64url, from_hex, now_ms, parse_rfc3339, parse_uuid, rfc3339, uuid_v7};
use crate::meta;
use crate::policy::{DeviceRef, evaluate};
use crate::scope_util::{bits_to_names, names_to_bits};

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/internal/v1/relays/register", post(register_relay))
        .route("/internal/v1/relays/{relay_id}/heartbeat", post(heartbeat))
        .route("/internal/v1/trust-bundle", get(trust_bundle))
        .route("/internal/v1/authorize/session", post(authorize_session))
        .route("/internal/v1/authorize/action", post(authorize_action))
        .route("/internal/v1/authorize/presence", post(authorize_presence))
        .route("/internal/v1/audit/batches", post(audit_batches))
        .route("/internal/v1/events/session", post(session_events))
        .route("/internal/v1/events", get(poll_events))
}

fn tenant_settings(conn: &rusqlite::Connection, tenant_id: &str) -> Value {
    conn.query_row(
        "SELECT settings_json FROM tenants WHERE id=?1",
        [tenant_id],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_else(|| json!({}))
}

fn setting_i64(settings: &Value, key: &str, default: i64) -> i64 {
    settings.get(key).and_then(Value::as_i64).unwrap_or(default)
}

fn setting_bool(settings: &Value, key: &str, default: bool) -> bool {
    settings.get(key).and_then(Value::as_bool).unwrap_or(default)
}

// ───────────────────────────── 中继节点 ─────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterRelayBody {
    relay_id: String,
    name: String,
    endpoint: String,
    version: Option<String>,
    cert_serial: Option<String>,
}

async fn register_relay(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<RegisterRelayBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let b = parse_json(payload)?;
    let now = now_ms();
    let conn = state.db.lock();
    conn.execute(
        "INSERT INTO relay_nodes(id, name, endpoint, cert_serial, version, status, last_heartbeat_at, registered_at)
         VALUES (?1,?2,?3,?4,?5,'online',?6,?6)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, endpoint=excluded.endpoint,
            cert_serial=excluded.cert_serial, version=excluded.version, status='online',
            last_heartbeat_at=excluded.last_heartbeat_at",
        params![b.relay_id, b.name, b.endpoint, b.cert_serial, b.version, now],
    )?;
    let v = meta::trust_version(&conn)?;
    Ok(Json(json!({
        "relayId": b.relay_id,
        "trustBundleVersion": v,
        "heartbeatSeconds": 30,
        "eventPollWaitSeconds": 25
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeartbeatBody {
    version: Option<String>,
    online_hosts: Option<i64>,
    active_sessions: Option<i64>,
    trust_bundle_version: Option<i64>,
}

async fn heartbeat(
    State(state): State<Arc<AppState>>,
    Path(relay_id): Path<String>,
    payload: Result<Json<HeartbeatBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let b = parse_json(payload)?;
    let now = now_ms();
    let conn = state.db.lock();
    let changed = conn.execute(
        "UPDATE relay_nodes SET status='online', last_heartbeat_at=?1, version=COALESCE(?2, version) WHERE id=?3",
        params![now, b.version, relay_id],
    )?;
    if changed == 0 {
        return Err(ApiError::not_found("relay not registered"));
    }
    let v = meta::trust_version(&conn)?;
    let _ = (b.online_hosts, b.active_sessions, b.trust_bundle_version);
    Ok(Json(json!({
        "serverTime": rfc3339(now),
        "trustBundleVersion": v,
        "trustBundleValidUntil": rfc3339(now + 5 * 60 * 1000)
    })))
}

async fn trust_bundle(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let now = now_ms();
    let conn = state.db.lock();
    Ok(Json(build_trust_bundle(&state, &conn, now)?))
}

/// 信任包内容（中继内部接口与设备侧 `/api/v1/device/trust-bundle` 共用）。
pub(crate) fn build_trust_bundle(state: &AppState, conn: &rusqlite::Connection, now: i64) -> rusqlite::Result<Value> {
    let version = meta::trust_version(conn)?;
    let revoked_certs: Vec<String> = conn
        .prepare("SELECT serial FROM device_certificates WHERE status='revoked' ORDER BY revoked_at DESC LIMIT 5000")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let revoked_devices: Vec<String> = conn
        .prepare("SELECT id FROM devices WHERE status='revoked' LIMIT 5000")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let suspended_devices: Vec<String> = conn
        .prepare("SELECT id FROM devices WHERE status='suspended' LIMIT 5000")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(json!({
        "version": version,
        "issuedAt": rfc3339(now),
        "validUntil": rfc3339(now + 5 * 60 * 1000),
        "deviceCaPem": state.pki.device_ca_cert_pem,
        "serviceCaPem": state.pki.service_ca_cert_pem,
        "tokenKeys": [{
            "kid": state.pki.token_kid,
            "alg": "EdDSA",
            "publicKey": b64url(&state.pki.token_public_key)
        }],
        "revokedCertSerials": revoked_certs,
        "revokedDeviceIds": revoked_devices,
        "suspendedDeviceIds": suspended_devices,
        "policyCacheTtlSeconds": 5,
        "tokenClockSkewSeconds": 30
    }))
}

// ───────────────────────────── 会话授权 ─────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizeSessionBody {
    #[serde(default)]
    relay_id: Option<String>,
    tenant_id: String,
    session_id: u64,
    controller_device_id: String,
    controller_user_id: String,
    target_device_id: String,
    requested_scopes: Vec<String>,
    source_ip: Option<String>,
    requested_at: Option<String>,
}

fn deny(decision: &str, reason_code: &str, message: &str) -> Json<Value> {
    Json(json!({"decision": decision, "reasonCode": reason_code, "message": message}))
}

async fn authorize_session(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<AuthorizeSessionBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let b = parse_json(payload)?;
    let requested_bits = names_to_bits(&b.requested_scopes)?;
    if requested_bits == 0 {
        return Err(ApiError::validation("requestedScopes must not be empty"));
    }
    let now = now_ms();
    if b.session_id == 0 || b.session_id > i64::MAX as u64 {
        return Err(ApiError::validation("invalid sessionId"));
    }
    let conn = state.db.lock();
    let tenant_exists: Option<String> = conn
        .query_row("SELECT id FROM tenants WHERE id=?1 AND status='active'", [&b.tenant_id], |r| r.get(0))
        .optional()?;
    if tenant_exists.is_none() {
        return Ok(deny("deny", "tenant_suspended", "tenant not active"));
    }
    // 控制端设备状态
    let controller: Option<(String, String)> = conn
        .query_row(
            "SELECT status, tenant_id FROM devices WHERE id=?1",
            [&b.controller_device_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match controller {
        None => return Ok(deny("deny", "policy_denied", "controller device not found")),
        Some((st, t)) if t != b.tenant_id => return Ok(deny("deny", "policy_denied", "controller device not found")),
        Some((st, _)) if st == "revoked" => return Ok(deny("deny", "device_revoked", "controller device revoked")),
        Some((st, _)) if st == "suspended" => return Ok(deny("deny", "controller_suspended", "controller device suspended")),
        Some((st, _)) if st != "active" => return Ok(deny("deny", "policy_denied", "controller device not active")),
        _ => {}
    }
    // 新版客户端：设备证书 + 租户 token 绑定（跨租户可见性由角色决定）
    if let Some(binding) = crate::client_access::binding_for(&conn, &b.controller_device_id)? {
        if binding.role.is_controller() {
            let principal = crate::client_access::token_principal_id(&conn, &binding.token_id)?;
            if principal != b.controller_user_id {
                return Ok(deny("deny", "policy_denied", "controller principal mismatch"));
            }
            return authorize_session_with_binding(&state, &conn, &binding, &b, now);
        }
        return Ok(deny("deny", "policy_denied", "current role can't control devices"));
    }
    // 用户状态
    let user_row: Option<(String, String)> = conn
        .query_row(
            "SELECT status, tenant_id FROM users WHERE id=?1",
            [&b.controller_user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match user_row {
        None => return Ok(deny("deny", "policy_denied", "user not found")),
        Some((_, t)) if t != b.tenant_id => return Ok(deny("deny", "policy_denied", "user not found")),
        Some((st, _)) if st != "active" => return Ok(deny("deny", "user_disabled", "user disabled")),
        _ => {}
    }
    // 目标设备
    let target: Option<(String, String, String, Option<String>)> = conn
        .query_row(
            "SELECT status, tenant_id, device_class, group_id FROM devices WHERE id=?1",
            [&b.target_device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((t_status, t_tenant, t_class, t_group)) = target else {
        return Ok(deny("deny", "policy_denied", "target device not found"));
    };
    if t_tenant != b.tenant_id {
        return Ok(deny("deny", "policy_denied", "target device not found"));
    }
    if t_status == "revoked" {
        return Ok(deny("deny", "device_revoked", "target device revoked"));
    }
    if t_status == "suspended" {
        return Ok(deny("deny", "device_suspended", "target device suspended"));
    }
    if t_status != "active" || t_class != "host" {
        return Ok(deny("deny", "policy_denied", "target device not available"));
    }

    let role_ids: Vec<String> = conn
        .prepare("SELECT role_id FROM user_roles WHERE user_id=?1")?
        .query_map([&b.controller_user_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let decision = evaluate(
        &conn,
        &b.tenant_id,
        &b.controller_user_id,
        &role_ids,
        &DeviceRef { id: b.target_device_id.clone(), class: t_class, group_id: t_group },
        requested_bits,
        b.source_ip.as_deref(),
        now,
    )?;
    if decision.allowed_bits == 0 || decision.denied_bits != 0 {
        let reason = if decision.matched_policies.is_empty() {
            "policy_denied"
        } else {
            "scope_not_allowed"
        };
        let _ = audit::record_system_event(
            &conn,
            &b.tenant_id,
            "connection",
            "connection.session_denied",
            "device",
            Some(&b.controller_user_id),
            Some(&b.controller_device_id),
            Some(&b.target_device_id),
            Some(b.session_id as i64),
            Some("session.authorize"),
            Some(&b.target_device_id),
            "denied",
            "medium",
            json!({"reasonCode": reason, "requestedScopes": b.requested_scopes}),
        );
        return Ok(deny(
            "deny",
            reason,
            if reason == "policy_denied" { "no matching allow policy" } else { "requested scope is not allowed" },
        ));
    }
    let settings = tenant_settings(&conn, &b.tenant_id);
    let connect_deadline_secs = setting_i64(&settings, "grantConnectDeadlineSeconds", 60).clamp(5, 600);
    let default_minutes = setting_i64(&settings, "grantDefaultSessionMinutes", 480).clamp(1, 720);
    let max_minutes = setting_i64(&settings, "grantMaxSessionMinutes", 720).clamp(1, 720);
    let session_minutes = decision
        .max_session_minutes
        .unwrap_or(default_minutes)
        .min(max_minutes);

    // 并发会话限制
    if let Some(limit) = decision.max_concurrent_sessions {
        let active: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE tenant_id=?1 AND controller_user_id=?2 AND target_device_id=?3 AND status IN ('pending','active')",
            params![b.tenant_id, b.controller_user_id, b.target_device_id],
            |r| r.get(0),
        )?;
        if active >= limit {
            return Ok(deny("deny", "max_sessions", "too many concurrent sessions"));
        }
    }

    if decision.requires_admin_approval {
        let approval_id = uuid_v7();
        let expires = now + 5 * 60 * 1000;
        let force_relay_now = decision.force_relay || setting_bool(&settings, "forceRelayDefault", false);
        conn.execute(
            "INSERT INTO approvals(id, tenant_id, kind, status, requested_by_user_id, requested_by_device_id,
                target_device_id, session_id, requested_scopes, context_json, created_at, expires_at)
             VALUES (?1,?2,'connect','pending',?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                approval_id,
                b.tenant_id,
                b.controller_user_id,
                b.controller_device_id,
                b.target_device_id,
                b.session_id as i64,
                requested_bits as i64,
                json!({
                    "relayId": b.relay_id,
                    "sourceIp": b.source_ip,
                    "forceRelay": force_relay_now,
                    "hostConsentRequired": decision.requires_host_consent,
                    "sessionMinutes": session_minutes,
                    "connectDeadlineSeconds": connect_deadline_secs
                })
                .to_string(),
                now,
                expires
            ],
        )?;
        let _ = audit::record_system_event(
            &conn,
            &b.tenant_id,
            "connection",
            "connection.approval_requested",
            "device",
            Some(&b.controller_user_id),
            Some(&b.controller_device_id),
            Some(&b.target_device_id),
            Some(b.session_id as i64),
            Some("session.authorize"),
            Some(&approval_id),
            "info",
            "medium",
            json!({"requestedScopes": b.requested_scopes}),
        );
        return Ok(Json(json!({
            "decision": "approval_required",
            "approvalId": approval_id,
            "expiresAt": rfc3339(expires)
        })));
    }

    let force_relay = decision.force_relay || setting_bool(&settings, "forceRelayDefault", false);
    let connect_deadline = now + connect_deadline_secs * 1000;
    let expires_at = now + session_minutes * 60 * 1000;
    let issued = issue_session_grant(
        &conn,
        &state.pki,
        GrantParams {
            tenant_id: &b.tenant_id,
            session_id: b.session_id,
            controller_device_id: &b.controller_device_id,
            controller_user_id: &b.controller_user_id,
            target_device_id: &b.target_device_id,
            scopes: requested_bits,
            force_relay,
            host_consent_required: decision.requires_host_consent,
            agent_session: airhand_proto::access::is_agent_only_scopes(requested_bits),
            issued_at_ms: now,
            connect_deadline_ms: connect_deadline,
            expires_at_ms: expires_at,
            approval_id: None,
        },
    )?;
    let _ = audit::record_system_event(
        &conn,
        &b.tenant_id,
        "connection",
        "connection.session_authorized",
        "device",
        Some(&b.controller_user_id),
        Some(&b.controller_device_id),
        Some(&b.target_device_id),
        Some(b.session_id as i64),
        Some("session.authorize"),
        Some(&issued.grant_id),
        "success",
        "low",
        json!({"scopes": bits_to_names(requested_bits), "forceRelay": force_relay}),
    );
    Ok(Json(json!({
        "decision": "allow",
        "grantId": issued.grant_id,
        "scopes": bits_to_names(requested_bits),
        "grantTicket": issued.ticket_b64,
        "forceRelay": force_relay,
        "hostConsentRequired": decision.requires_host_consent,
        "connectDeadlineAt": rfc3339(connect_deadline),
        "expiresAt": rfc3339(expires_at)
    })))
}

/// 租户 token 提权角色的跨租户连接授权：目标设备按有效租户/角色范围判断，GrantTicket 的租户写目标设备证书租户。
fn authorize_session_with_binding(
    state: &Arc<AppState>,
    conn: &rusqlite::Connection,
    binding: &crate::client_access::ClientBinding,
    b: &AuthorizeSessionBody,
    now: i64,
) -> ApiResult<Json<Value>> {
    let target: Option<(String, String, String)> = conn
        .query_row(
            "SELECT status, tenant_id, device_class FROM devices WHERE id=?1",
            [&b.target_device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((t_status, t_tenant, t_class)) = target else {
        return Ok(deny("deny", "policy_denied", "target device not found"));
    };
    let requested_bits = names_to_bits(&b.requested_scopes)?;
    let agent_session = airhand_proto::access::is_agent_only_scopes(requested_bits);
    // 交互式控制只授予交互 scope：浏览器/桌面客户端默认请求 ALL_SCOPES，不能把 agent.*
    // 一起带上，否则被控端（尤其旧版本）会把人工控制的会话当成 Agent 会话丢掉输入。
    let granted_bits = if agent_session {
        requested_bits
    } else {
        requested_bits & airhand_proto::access::INTERACTIVE_SCOPE_MASK
    };
    if granted_bits == 0 {
        return Err(ApiError::validation("requestedScopes must not be empty"));
    }
    let allowed = t_status == "active"
        && t_class == "host"
        && crate::client_access::can_connect_target(conn, binding, &b.controller_device_id, &b.target_device_id)?;
    if !allowed {
        let _ = audit::record_system_event(
            conn,
            &t_tenant,
            "connection",
            "connection.session_denied",
            "device",
            Some(&b.controller_user_id),
            Some(&b.controller_device_id),
            Some(&b.target_device_id),
            Some(b.session_id as i64),
            Some("session.authorize"),
            Some(&b.target_device_id),
            "denied",
            "medium",
            json!({"reasonCode": "policy_denied", "role": binding.role.as_str()}),
        );
        return Ok(deny("deny", "policy_denied", "target device is not in this role scope"));
    }
    let settings = tenant_settings(conn, &t_tenant);
    let connect_deadline_secs = setting_i64(&settings, "grantConnectDeadlineSeconds", 60).clamp(5, 600);
    let default_minutes = setting_i64(&settings, "grantDefaultSessionMinutes", 480).clamp(1, 720);
    let max_minutes = setting_i64(&settings, "grantMaxSessionMinutes", 720).clamp(1, 720);
    let session_minutes = default_minutes.min(max_minutes);
    let connect_deadline = now + connect_deadline_secs * 1000;
    let expires_at = now + session_minutes * 60 * 1000;
    let issued = issue_session_grant(
        conn,
        &state.pki,
        GrantParams {
            tenant_id: &t_tenant,
            session_id: b.session_id,
            controller_device_id: &b.controller_device_id,
            controller_user_id: &b.controller_user_id,
            target_device_id: &b.target_device_id,
            scopes: granted_bits,
            force_relay: true,
            host_consent_required: false,
            agent_session,
            issued_at_ms: now,
            connect_deadline_ms: connect_deadline,
            expires_at_ms: expires_at,
            approval_id: None,
        },
    )?;
    let _ = audit::record_system_event(
        conn,
        &t_tenant,
        "connection",
        "connection.session_authorized",
        "device",
        Some(&b.controller_user_id),
        Some(&b.controller_device_id),
        Some(&b.target_device_id),
        Some(b.session_id as i64),
        Some("session.authorize"),
        Some(&issued.grant_id),
        "success",
        "low",
        json!({"scopes": bits_to_names(granted_bits), "forceRelay": true, "role": binding.role.as_str(), "agentSession": agent_session}),
    );
    Ok(Json(json!({
        "decision": "allow",
        "grantId": issued.grant_id,
        "scopes": bits_to_names(granted_bits),
        "grantTicket": issued.ticket_b64,
        "forceRelay": true,
        "hostConsentRequired": false,
        "connectDeadlineAt": rfc3339(connect_deadline),
        "expiresAt": rfc3339(expires_at)
    })))
}

// ───────────────────────────── 动作许可 ─────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizeActionBody {
    #[serde(default)]
    relay_id: Option<String>,
    tenant_id: String,
    session_id: u64,
    controller_device_id: String,
    controller_user_id: String,
    target_device_id: String,
    tool: String,
    scope: String,
    args_digest: String,
    requested_at: Option<String>,
}

async fn authorize_action(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<AuthorizeActionBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let b = parse_json(payload)?;
    let Some(scope_idx) = airhand_proto::access::scope_index(&b.scope) else {
        return Err(ApiError::validation(format!("unknown scope: {}", b.scope)));
    };
    let Some(scope_bit) = airhand_proto::access::scope_bit(&b.scope) else {
        return Err(ApiError::validation("unknown scope"));
    };
    let now = now_ms();
    let conn = state.db.lock();
    let session: Option<(String, String, String, String, String, i64, Option<i64>, Option<String>)> = conn
        .query_row(
            "SELECT tenant_id, controller_device_id, controller_user_id, target_device_id, grant_id, granted_scopes, ended_at, controller_ip
             FROM sessions WHERE id=?1",
            [&(b.session_id as i64)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        )
        .optional()?;
    let Some((tenant, cdev, cuser, tdev, grant_id, granted, ended, session_ip)) = session else {
        return Ok(deny("deny", "session_not_active", "session not found"));
    };
    if ended.is_some() {
        return Ok(deny("deny", "session_not_active", "session has ended"));
    }
    if tenant != b.tenant_id
        || cdev != b.controller_device_id
        || cuser != b.controller_user_id
        || tdev != b.target_device_id
    {
        return Ok(deny("deny", "session_mismatch", "session does not match request"));
    }
    if granted as u64 & scope_bit == 0 {
        return Ok(deny("deny", "scope_not_allowed", "scope was not granted for this session"));
    }
    // 策略的 riskRequiresPermit：该 scope 的高风险动作必须由管理员审批后才签发 PermitToken
    let role_ids: Vec<String> = conn
        .prepare("SELECT role_id FROM user_roles WHERE user_id=?1")?
        .query_map([&b.controller_user_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let target_row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT device_class, group_id FROM devices WHERE id=?1",
            [&b.target_device_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (t_class, t_group) = target_row.unwrap_or_else(|| ("host".into(), None));
    let policy_decision = evaluate(
        &conn,
        &b.tenant_id,
        &b.controller_user_id,
        &role_ids,
        &DeviceRef { id: b.target_device_id.clone(), class: t_class, group_id: t_group },
        scope_bit,
        session_ip.as_deref(),
        now,
    )?;
    if policy_decision.risk_requires_permit.iter().any(|s| s == &b.scope) {
        let approval_id = uuid_v7();
        let approval_expires = now + 120 * 1000;
        conn.execute(
            "INSERT INTO approvals(id, tenant_id, kind, status, requested_by_user_id, requested_by_device_id,
                target_device_id, session_id, requested_scopes, action_json, context_json, created_at, expires_at)
             VALUES (?1,?2,'action','pending',?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                approval_id,
                b.tenant_id,
                b.controller_user_id,
                b.controller_device_id,
                b.target_device_id,
                b.session_id as i64,
                scope_bit as i64,
                json!({"tool": b.tool, "scope": b.scope, "argsDigest": b.args_digest}).to_string(),
                json!({"relayId": b.relay_id, "sourceIp": session_ip}).to_string(),
                now,
                approval_expires
            ],
        )?;
        let _ = audit::record_system_event(
            &conn,
            &b.tenant_id,
            "agent",
            "agent.action_approval_requested",
            "device",
            Some(&b.controller_user_id),
            Some(&b.controller_device_id),
            Some(&b.target_device_id),
            Some(b.session_id as i64),
            Some(&b.tool),
            Some(&approval_id),
            "info",
            "high",
            json!({"scope": b.scope, "argsDigest": b.args_digest}),
        );
        return Ok(Json(json!({
            "decision": "approval_required",
            "approvalId": approval_id,
            "expiresAt": rfc3339(approval_expires)
        })));
    }
    let digest = args_digest_bytes(&b.args_digest);
    let expires_at = now + 120 * 1000;
    let issued = issue_action_permit(
        &state.pki,
        PermitParams {
            tenant_id: &b.tenant_id,
            session_id: b.session_id,
            target_device_id: &b.target_device_id,
            tool: &b.tool,
            scope_index: scope_idx,
            args_digest: digest,
            issued_at_ms: now,
            expires_at_ms: expires_at,
        },
    )?;
    let _ = audit::record_system_event(
        &conn,
        &b.tenant_id,
        "agent",
        "agent.action_permit_issued",
        "device",
        Some(&b.controller_user_id),
        Some(&b.controller_device_id),
        Some(&b.target_device_id),
        Some(b.session_id as i64),
        Some(&b.tool),
        Some(&grant_id),
        "success",
        "high",
        json!({"scope": b.scope, "permitId": issued.permit_id}),
    );
    Ok(Json(json!({
        "decision": "allow",
        "permitId": issued.permit_id,
        "permitToken": issued.token_b64,
        "expiresAt": rfc3339(expires_at)
    })))
}

// ───────────────────────────── 可见设备过滤 ─────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PresenceBody {
    #[serde(default)]
    relay_id: Option<String>,
    tenant_id: String,
    controller_device_id: String,
    controller_user_id: String,
    device_ids: Vec<String>,
}

async fn authorize_presence(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<PresenceBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let b = parse_json(payload)?;
    let conn = state.db.lock();
    if let Some(binding) = crate::client_access::binding_for(&conn, &b.controller_device_id)? {
        let mut allowed = Vec::new();
        let principal = crate::client_access::token_principal_id(&conn, &binding.token_id)?;
        if binding.role.is_controller() && principal == b.controller_user_id {
            for id in &b.device_ids {
                if crate::client_access::role_can_access(&conn, &binding, &b.controller_device_id, id)? {
                    let class: Option<String> = conn
                        .query_row("SELECT device_class FROM devices WHERE id=?1 AND status='active'", [id], |r| r.get(0))
                        .optional()?;
                    if class.as_deref() == Some("host") {
                        allowed.push(id.clone());
                    }
                }
            }
        }
        return Ok(Json(json!({"allowedDeviceIds": allowed})));
    }
    let role_ids: Vec<String> = conn
        .prepare("SELECT role_id FROM user_roles WHERE user_id=?1")?
        .query_map([&b.controller_user_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut allowed = Vec::new();
    let now = now_ms();
    for id in &b.device_ids {
        let dev: Option<(String, String, String, Option<String>)> = conn
            .query_row(
                "SELECT status, tenant_id, device_class, group_id FROM devices WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((status, tenant, class, group_id)) = dev else { continue };
        if status != "active" || tenant != b.tenant_id || class != "host" {
            continue;
        }
        let d = evaluate(
            &conn,
            &b.tenant_id,
            &b.controller_user_id,
            &role_ids,
            &DeviceRef { id: id.clone(), class, group_id },
            airhand_proto::access::ALL_SCOPES,
            None,
            now,
        )?;
        if d.grantable_bits != 0 {
            allowed.push(id.clone());
        }
    }
    Ok(Json(json!({"allowedDeviceIds": allowed})))
}

// ───────────────────────────── 审计批次 ─────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditBatchesBody {
    #[serde(default)]
    relay_id: Option<String>,
    batches: Vec<AuditBatchIn>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditBatchIn {
    batch_id: u64,
    signer_device_id: String,
    events: Vec<AuditEventIn>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditEventIn {
    event_id: String,
    body: String,
    hash: String,
    signature: String,
}

async fn audit_batches(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<AuditBatchesBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let b = parse_json(payload).unwrap_or(AuditBatchesBody { relay_id: None, batches: vec![] });
    if b.batches.len() > 100 {
        return Err(ApiError::validation("too many batches"));
    }
    let conn = state.db.lock();
    let mut results = Vec::new();
    for batch in b.batches {
        let tenant: Option<String> = conn
            .query_row(
                "SELECT tenant_id FROM devices WHERE id=?1",
                [&batch.signer_device_id],
                |r| r.get(0),
            )
            .optional()?;
        let mut accepted = 0u32;
        let mut rejected = Vec::new();
        if batch.events.len() > 64 {
            for e in &batch.events {
                rejected.push(json!({"eventId": e.event_id, "code": "too_large"}));
            }
            results.push(json!({"batchId": batch.batch_id, "accepted": 0, "rejected": rejected}));
            continue;
        }
        for e in &batch.events {
            let Some(tenant_id) = tenant.as_deref() else {
                rejected.push(json!({"eventId": e.event_id, "code": "unknown_device"}));
                continue;
            };
            let Some(body) = b64_decode(&e.body) else {
                rejected.push(json!({"eventId": e.event_id, "code": "bad_payload"}));
                continue;
            };
            let Some(hash_vec) = from_hex(&e.hash).filter(|h| h.len() == 32) else {
                rejected.push(json!({"eventId": e.event_id, "code": "bad_hash"}));
                continue;
            };
            let Some(sig) = b64_decode(&e.signature) else {
                rejected.push(json!({"eventId": e.event_id, "code": "bad_signature"}));
                continue;
            };
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&hash_vec);
            let env = AuditEnvelope {
                event_id: e.event_id.clone(),
                body,
                hash,
                signature: sig,
            };
            match audit::ingest_endpoint_event(&conn, tenant_id, &batch.signer_device_id, &env)? {
                IngestOutcome::Accepted | IngestOutcome::Duplicate => accepted += 1,
                IngestOutcome::Rejected(code) => rejected.push(json!({"eventId": e.event_id, "code": code})),
            }
        }
        results.push(json!({"batchId": batch.batch_id, "accepted": accepted, "rejected": rejected}));
    }
    Ok(Json(json!({"results": results})))
}

// ───────────────────────────── 会话/设备事件 ─────────────────────────────

fn parse_ts(v: Option<&Value>, default: i64) -> i64 {
    v.and_then(Value::as_str)
        .and_then(parse_rfc3339)
        .unwrap_or(default)
}

fn scopes_bits_from_value(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Array(arr)) => {
            let names: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_string())
                .collect();
            names_to_bits(&names).unwrap_or(0)
        }
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        _ => 0,
    }
}

async fn session_events(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<Value>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload)?;
    let events = body
        .get("events")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let relay_id = body.get("relayId").and_then(Value::as_str).map(|s| s.to_string());
    let now = now_ms();
    let conn = state.db.lock();
    let mut accepted = 0u32;
    let mut rejected: Vec<Value> = Vec::new();
    for ev in events {
        let typ = ev.get("type").and_then(Value::as_str).unwrap_or("");
        let res: rusqlite::Result<()> = (|| {
            match typ {
                "session.started" => {
                    let tenant_id = ev.get("tenantId").and_then(Value::as_str).ok_or(rusqlite::Error::InvalidQuery)?;
                    let session_id = ev.get("sessionId").and_then(Value::as_i64).ok_or(rusqlite::Error::InvalidQuery)?;
                    let grant_id = ev.get("grantId").and_then(Value::as_str).unwrap_or("");
                    let controller_device_id = ev.get("controllerDeviceId").and_then(Value::as_str).unwrap_or("");
                    let controller_user_id = ev.get("controllerUserId").and_then(Value::as_str);
                    let target_device_id = ev.get("targetDeviceId").and_then(Value::as_str).unwrap_or("");
                    let granted = scopes_bits_from_value(ev.get("grantedScopes"));
                    let route = ev.get("route").and_then(Value::as_str).unwrap_or("relay");
                    let route = if matches!(route, "relay" | "direct" | "pending") { route } else { "relay" };
                    let force_relay = ev.get("forceRelay").and_then(Value::as_bool).unwrap_or(false);
                    let started_at = parse_ts(ev.get("startedAt"), now);
                    let source_ip = ev.get("sourceIp").and_then(Value::as_str);
                    let relay_node = ev.get("relayNode").and_then(Value::as_str).or(relay_id.as_deref());
                    let exists: Option<i64> = conn
                        .query_row("SELECT id FROM sessions WHERE id=?1", [session_id], |r| r.get(0))
                        .optional()?;
                    if exists.is_none() {
                        let req_scopes: i64 = conn
                            .query_row("SELECT scopes FROM session_grants WHERE id=?1", [grant_id], |r| r.get(0))
                            .optional()?
                            .unwrap_or(granted as i64);
                        conn.execute(
                            "INSERT INTO sessions(id, tenant_id, grant_id, controller_device_id, controller_user_id,
                                target_device_id, requested_scopes, granted_scopes, route, status, force_relay,
                                started_at, controller_ip, relay_node, created_at)
                             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'active',?10,?11,?12,?13,?14)",
                            params![
                                session_id, tenant_id, grant_id, controller_device_id, controller_user_id,
                                target_device_id, req_scopes, granted as i64, route, force_relay as i64,
                                started_at, source_ip, relay_node, started_at
                            ],
                        )?;
                        conn.execute(
                            "UPDATE session_grants SET status='active', consumed_at=?1 WHERE id=?2 AND status='issued'",
                            params![now, grant_id],
                        )?;
                        conn.execute(
                            "UPDATE devices SET last_seen_at=?1, last_ip=COALESCE(?2,last_ip) WHERE id=?3",
                            params![started_at, source_ip, target_device_id],
                        )?;
                        let _ = audit::record_system_event(
                            &conn, tenant_id, "session", "session.started", "device",
                            controller_user_id, Some(controller_device_id), Some(target_device_id),
                            Some(session_id), Some("session.started"), Some(grant_id), "success", "low",
                            json!({"route": route, "grantedScopes": bits_to_names(granted), "sourceIp": source_ip}),
                        )?;
                    }
                }
                "session.route_changed" => {
                    let session_id = ev.get("sessionId").and_then(Value::as_i64).ok_or(rusqlite::Error::InvalidQuery)?;
                    let route = ev.get("route").and_then(Value::as_str).unwrap_or("relay");
                    if !matches!(route, "relay" | "direct") {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    conn.execute("UPDATE sessions SET route=?1 WHERE id=?2", params![route, session_id])?;
                }
                "session.ended" => {
                    let session_id = ev.get("sessionId").and_then(Value::as_i64).ok_or(rusqlite::Error::InvalidQuery)?;
                    let ended_at = parse_ts(ev.get("endedAt"), now);
                    let route = ev.get("route").and_then(Value::as_str).unwrap_or("relay");
                    let bytes_in = ev.get("bytesFromController").and_then(Value::as_i64).unwrap_or(0);
                    let bytes_out = ev.get("bytesFromHost").and_then(Value::as_i64).unwrap_or(0);
                    let reason = ev.get("endReason").and_then(Value::as_str).unwrap_or("closed");
                    let row: Option<(String, Option<String>, Option<String>)> = conn
                        .query_row(
                            "SELECT tenant_id, controller_user_id, target_device_id FROM sessions WHERE id=?1",
                            [session_id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    if let Some((tenant_id, user_id, target)) = row {
                        conn.execute(
                            "UPDATE sessions SET status='closed', ended_at=?1, route=?2, bytes_from_controller=?3,
                                bytes_from_host=?4, end_reason=?5 WHERE id=?6",
                            params![ended_at, route, bytes_in, bytes_out, reason, session_id],
                        )?;
                        conn.execute(
                            "UPDATE session_grants SET status='expired' WHERE session_id=?1 AND status IN ('issued','active')",
                            [session_id],
                        )?;
                        let _ = audit::record_system_event(
                            &conn, &tenant_id, "session", "session.ended", "device",
                            user_id.as_deref(), None, target.as_deref(), Some(session_id),
                            Some("session.ended"), None, "success", "low",
                            json!({"route": route, "endReason": reason, "bytesFromController": bytes_in, "bytesFromHost": bytes_out}),
                        )?;
                    }
                }
                "session.denied" => {
                    let tenant_id = ev.get("tenantId").and_then(Value::as_str).unwrap_or("");
                    if !tenant_id.is_empty() {
                        let _ = audit::record_system_event(
                            &conn, tenant_id, "connection", "connection.session_denied", "device",
                            ev.get("controllerUserId").and_then(Value::as_str),
                            ev.get("controllerDeviceId").and_then(Value::as_str),
                            ev.get("targetDeviceId").and_then(Value::as_str),
                            ev.get("sessionId").and_then(Value::as_i64),
                            Some("session.denied"), None, "denied", "medium", ev.clone(),
                        )?;
                    }
                }
                "device.online" => {
                    let device_id = ev.get("deviceId").and_then(Value::as_str).unwrap_or("");
                    let at = parse_ts(ev.get("at"), now);
                    let ip = ev.get("ip").and_then(Value::as_str);
                    conn.execute(
                        "UPDATE devices SET last_seen_at=?1, last_ip=COALESCE(?2,last_ip) WHERE id=?3",
                        params![at, ip, device_id],
                    )?;
                }
                "device.offline" => {
                    // last_seen 保留；仅确认设备存在
                    let device_id = ev.get("deviceId").and_then(Value::as_str).unwrap_or("");
                    conn.execute(
                        "UPDATE devices SET last_seen_at=COALESCE(last_seen_at, ?1) WHERE id=?2",
                        params![parse_ts(ev.get("at"), now), device_id],
                    )?;
                }
                _ => return Err(rusqlite::Error::InvalidQuery),
            }
            Ok(())
        })();
        match res {
            Ok(()) => accepted += 1,
            Err(e) => rejected.push(json!({"type": typ, "error": e.to_string()})),
        }
    }
    Ok(Json(json!({"accepted": accepted, "rejected": rejected})))
}

// ───────────────────────────── 长轮询事件流 ─────────────────────────────

fn fetch_events(
    conn: &rusqlite::Connection,
    after: i64,
    relay_id: Option<&str>,
) -> rusqlite::Result<(Vec<Value>, i64)> {
    let mut rows_out = Vec::new();
    let mut last = after;
    let mut stmt = conn.prepare(
        "SELECT seq, event_type, payload_json FROM control_events
         WHERE seq > ?1 AND (?2 IS NULL OR relay_id IS NULL OR relay_id = ?2)
         ORDER BY seq LIMIT 200",
    )?;
    let mapped = stmt.query_map(params![after, relay_id], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
    })?;
    for row in mapped {
        let (seq, event_type, payload_json) = row?;
        last = seq;
        let mut payload: Value = serde_json::from_str(&payload_json).unwrap_or_else(|_| json!({}));
        if let Some(obj) = payload.as_object_mut() {
            obj.entry("type".to_string()).or_insert_with(|| json!(event_type));
        }
        rows_out.push(payload);
    }
    Ok((rows_out, last))
}

async fn poll_events(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let after: i64 = q.get("after").and_then(|s| s.parse().ok()).unwrap_or(0);
    let wait: u64 = q
        .get("wait")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .min(25);
    let relay_id = q.get("relayId").cloned();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
    loop {
        let (events, last) = {
            let conn = state.db.lock();
            fetch_events(&conn, after, relay_id.as_deref())?
        };
        if !events.is_empty() || tokio::time::Instant::now() >= deadline {
            return Ok(Json(json!({
                "cursor": last.to_string(),
                "events": events
            })));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[allow(dead_code)]
fn _use_imports() {
    let _ = (HashSet::<String>::new(), parse_uuid(""), b64(&[0u8; 1]));
}
