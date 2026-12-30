//! 管理员本地认证、会话、CSRF 与 RBAC。

use std::sync::Arc;

use argon2::password_hash::{PasswordHash, SaltString};
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use axum::extract::{FromRequestParts, Request};
use axum::http::Method;
use axum::http::header::COOKIE;
use axum::http::request::Parts;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::json;

use crate::AppState;
use crate::db::Db;
use crate::error::ApiError;
use crate::ids::{hex, now_ms, random_token, sha256};

pub const SESSION_COOKIE: &str = "airhand_control_session";
const SESSION_TTL_MS: i64 = 8 * 3600 * 1000;
const STEP_UP_TTL_MS: i64 = 5 * 60 * 1000;

pub const ALL_PERMISSIONS: &[&str] = &[
    "devices.read",
    "devices.write",
    "devices.approve",
    "devices.revoke",
    "groups.read",
    "groups.write",
    "enrollments.read",
    "enrollments.approve",
    "users.read",
    "users.write",
    "roles.read",
    "roles.write",
    "policies.read",
    "policies.write",
    "sessions.read",
    "sessions.disconnect",
    "approvals.read",
    "approvals.decide",
    "audit.read",
    "audit.export",
    "audit.sinks.manage",
    "settings.read",
    "settings.write",
    "relays.read",
    "console.connect",
    "agent.use",
    "tokens.read",
    "tokens.write",
];

/// 启动时补齐系统角色的默认权限（新增权限如 `console.connect` / `agent.use` 不会随升级自动出现在旧库里）
pub fn sync_system_role_permissions(conn: &Connection) -> rusqlite::Result<()> {
    let tenants: Vec<String> = conn
        .prepare("SELECT id FROM tenants")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for tenant in tenants {
        for (name, _, perms) in system_roles() {
            let role: Option<String> = conn
                .query_row(
                    "SELECT id FROM roles WHERE tenant_id=?1 AND name=?2 AND is_system=1",
                    params![tenant, name],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(role_id) = role {
                for perm in perms {
                    conn.execute(
                        "INSERT OR IGNORE INTO role_permissions(role_id, permission) VALUES (?1, ?2)",
                        params![role_id, perm],
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub fn system_roles() -> Vec<(&'static str, &'static str, Vec<&'static str>)> {
    vec![
        (
            "super_admin",
            "Full control of the tenant, including settings and role management",
            vec!["*"],
        ),
        (
            "security_admin",
            "Policies, approvals, audit and security settings (read-only)",
            vec![
                "policies.read",
                "policies.write",
                "approvals.read",
                "approvals.decide",
                "audit.read",
                "audit.export",
                "audit.sinks.manage",
                "settings.read",
                "devices.read",
            ],
        ),
        (
            "device_admin",
            "Device enrollment, classification, lifecycle and group management",
            vec![
                "devices.read",
                "devices.write",
                "devices.approve",
                "devices.revoke",
                "groups.read",
                "groups.write",
                "enrollments.read",
                "enrollments.approve",
                "sessions.read",
                "approvals.read",
            ],
        ),
        (
            "auditor",
            "Read-only access to audit logs, sessions, devices and policies",
            vec![
                "audit.read",
                "audit.export",
                "sessions.read",
                "devices.read",
                "policies.read",
                "users.read",
                "approvals.read",
            ],
        ),
        (
            "operator",
            "View and disconnect live sessions",
            vec![
                "sessions.read",
                "sessions.disconnect",
                "devices.read",
                "approvals.read",
                "console.connect",
                "agent.use",
            ],
        ),
        (
            "end_user",
            "End-user console/controller account",
            vec!["console.connect"],
        ),
        ("service_agent", "Automation / MCP service account", vec![]),
    ]
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::encode_b64(&crate::ids::random_bytes::<16>())
        .map_err(|e| anyhow::anyhow!("salt encoding failed: {e}"))?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub const DEFAULT_SETTINGS_JSON: &str = r#"{
  "userTokenTtlSeconds": 900,
  "grantConnectDeadlineSeconds": 60,
  "grantDefaultSessionMinutes": 480,
  "grantMaxSessionMinutes": 720,
  "auditRetentionDays": 180,
  "auditMaxLevel": "metadata_and_args",
  "allowDirect": true,
  "forceRelayDefault": false,
  "enrollmentAutoApprove": false,
  "oidc": {"enabled": false, "issuer": "", "clientId": "", "scopes": "openid profile email"}
}"#;

#[derive(Debug, Clone, Serialize)]
pub struct AuthUser {
    pub user_id: String,
    pub tenant_id: String,
    pub email: String,
    pub display_name: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub session_id: String,
    #[serde(skip)]
    pub csrf_token: String,
    pub step_up_until: Option<i64>,
}

impl AuthUser {
    pub fn has_permission(&self, perm: &str) -> bool {
        self.permissions.iter().any(|p| p == "*" || p == perm)
    }

    pub fn require(&self, perm: &str) -> Result<(), ApiError> {
        if self.has_permission(perm) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!("missing permission {perm}")))
        }
    }

    pub fn require_step_up(&self) -> Result<(), ApiError> {
        if self.step_up_until.unwrap_or(0) > now_ms() {
            Ok(())
        } else {
            Err(ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                "step_up_required",
                "re-authentication required for this operation",
            ))
        }
    }

    /// 管理端写操作前的 CSRF 校验（GET/HEAD 不校验）。
    pub fn check_csrf(&self, method: &Method, headers: &axum::http::HeaderMap) -> Result<(), ApiError> {
        if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Ok(());
        }
        let token = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if token.is_empty() || token != self.csrf_token {
            return Err(ApiError::new(
                axum::http::StatusCode::PRECONDITION_FAILED,
                "precondition_failed",
                "missing or invalid X-CSRF-Token",
            ));
        }
        Ok(())
    }
}

pub fn load_roles_permissions(
    conn: &Connection,
    user_id: &str,
) -> rusqlite::Result<(Vec<String>, Vec<String>)> {
    let mut stmt = conn.prepare(
        "SELECT r.name, rp.permission FROM user_roles ur
         JOIN roles r ON r.id = ur.role_id
         LEFT JOIN role_permissions rp ON rp.role_id = r.id
         WHERE ur.user_id = ?1
         ORDER BY r.name, rp.permission",
    )?;
    let mut roles = Vec::new();
    let mut perms = Vec::new();
    let mut rows = stmt.query([user_id])?;
    while let Some(row) = rows.next()? {
        let role: String = row.get(0)?;
        if !roles.contains(&role) {
            roles.push(role);
        }
        let perm: Option<String> = row.get(1)?;
        if let Some(p) = perm
            && !perms.contains(&p)
        {
            perms.push(p);
        }
    }
    Ok((roles, perms))
}

fn load_session(conn: &Connection, token: &str) -> rusqlite::Result<Option<AuthUser>> {
    let id = hex(&sha256(token.as_bytes()));
    let now = now_ms();
    let row = conn
        .query_row(
            "SELECT s.id, s.user_id, s.csrf_token, s.step_up_until, u.tenant_id, u.email, u.display_name, u.status
             FROM admin_sessions s JOIN users u ON u.id = s.user_id
             WHERE s.id = ?1 AND s.revoked_at IS NULL AND s.expires_at > ?2",
            params![id, now],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((session_id, user_id, csrf_token, step_up_until, tenant_id, email, display_name, status)) =
        row
    else {
        return Ok(None);
    };
    if status != "active" {
        return Ok(None);
    }
    let (roles, permissions) = load_roles_permissions(conn, &user_id)?;
    Ok(Some(AuthUser {
        user_id,
        tenant_id,
        email,
        display_name,
        roles,
        permissions,
        session_id,
        csrf_token,
        step_up_until,
    }))
}

fn cookie_token(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().strip_prefix(SESSION_COOKIE)?.strip_prefix('='))
        .map(|s| s.to_string())
        .next()
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = cookie_token(&parts.headers)
            .ok_or_else(|| ApiError::unauthorized("login required"))?;
        let conn = state.db.lock();
        load_session(&conn, &token)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::unauthorized("session expired or invalid"))
    }
}

/// 管理员身份 + 写请求自动校验 CSRF。
pub struct AdminAuth(pub AuthUser);

impl FromRequestParts<Arc<AppState>> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let method = parts.method.clone();
        let user = AuthUser::from_request_parts(parts, state).await?;
        user.check_csrf(&method, &parts.headers)?;
        Ok(AdminAuth(user))
    }
}

/// 客户端 AI Agent 鉴权：既支持管理后台 Cookie 会话（保留 CSRF），也支持
/// ServiceUser / SystemAdmin 租户 token 的 HTTP Header（X-Airhand-Token 或 Authorization: Bearer）。
pub struct AgentAuth(pub AuthUser);

impl FromRequestParts<Arc<AppState>> for AgentAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        if let Some(token) = cookie_token(&parts.headers) {
            let conn = state.db.lock();
            if let Some(user) = load_session(&conn, &token).map_err(ApiError::from)? {
                drop(conn);
                user.check_csrf(&parts.method, &parts.headers)?;
                return Ok(AgentAuth(user));
            }
        }
        let raw = parts
            .headers
            .get("x-airhand-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                parts
                    .headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .ok_or_else(|| ApiError::unauthorized("login or token required"))?;
        let conn = state.db.lock();
        let binding = crate::client_access::token_principal_by_plaintext(&conn, &raw)?
            .ok_or_else(|| ApiError::unauthorized("invalid, expired or revoked token"))?;
        if !matches!(
            binding.role,
            crate::client_access::ClientRole::ServiceUser | crate::client_access::ClientRole::SystemAdmin
        ) {
            return Err(ApiError::forbidden("AI Agent requires ServiceUser or SystemAdmin"));
        }
        let creator: Option<String> = conn
            .query_row(
                "SELECT user_id FROM api_tokens WHERE id=?1",
                [&binding.token_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        let Some(user_id) = creator else {
            return Err(ApiError::unauthorized("token has no owner account"));
        };
        let (tenant_id, email, display_name): (String, String, String) = conn
            .query_row(
                "SELECT tenant_id, email, display_name FROM users WHERE id=?1 AND status='active'",
                [&user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| ApiError::unauthorized("token owner account is not active"))?;
        Ok(AgentAuth(AuthUser {
            user_id,
            tenant_id,
            email,
            display_name: if binding.identity.trim().is_empty() { display_name } else { binding.identity.clone() },
            roles: vec![binding.role.as_str().to_string()],
            permissions: vec!["*".to_string(), "agent.use".to_string()],
            session_id: binding.token_id.clone(),
            csrf_token: String::new(),
            step_up_until: None,
        }))
    }
}

pub fn create_session(
    conn: &Connection,
    user_id: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> rusqlite::Result<(String, String)> {
    let token = random_token(32);
    let id = hex(&sha256(token.as_bytes()));
    let csrf = random_token(24);
    let now = now_ms();
    conn.execute(
        "INSERT INTO admin_sessions(id, user_id, csrf_token, ip, user_agent, created_at, expires_at, step_up_until)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id,
            user_id,
            csrf,
            ip,
            user_agent,
            now,
            now + SESSION_TTL_MS,
            now + STEP_UP_TTL_MS
        ],
    )?;
    Ok((token, csrf))
}

pub fn refresh_step_up(conn: &Connection, session_id: &str) -> rusqlite::Result<i64> {
    let until = now_ms() + STEP_UP_TTL_MS;
    conn.execute(
        "UPDATE admin_sessions SET step_up_until = ?1 WHERE id = ?2",
        params![until, session_id],
    )?;
    Ok(until)
}

pub struct BootstrapResult {
    pub tenant_id: String,
    pub user_id: String,
}

/// 创建租户、内置角色与 super_admin（首次初始化 / 测试/CLI 使用）。
pub fn bootstrap(
    db: &Db,
    slug: &str,
    tenant_name: &str,
    admin_email: &str,
    admin_password: &str,
) -> anyhow::Result<BootstrapResult> {
    let password_hash = hash_password(admin_password)?;
    let now = now_ms();
    let tenant_id = crate::ids::uuid_v7();
    let user_id = crate::ids::uuid_v7();
    db.tx(|tx| {
        tx.execute(
            "INSERT INTO tenants(id, slug, name, status, settings_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?5)",
            params![tenant_id, slug, tenant_name, DEFAULT_SETTINGS_JSON, now],
        )?;
        let mut super_admin_role = String::new();
        for (name, desc, perms) in system_roles() {
            let role_id = crate::ids::uuid_v7();
            tx.execute(
                "INSERT INTO roles(id, tenant_id, name, description, is_system, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)",
                params![role_id, tenant_id, name, desc, now],
            )?;
            for perm in perms {
                tx.execute(
                    "INSERT INTO role_permissions(role_id, permission) VALUES (?1, ?2)",
                    params![role_id, perm],
                )?;
            }
            if name == "super_admin" {
                super_admin_role = role_id;
            }
        }
        tx.execute(
            "INSERT INTO users(id, tenant_id, email, display_name, status, password_hash, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?6)",
            params![user_id, tenant_id, admin_email, admin_email.split('@').next().unwrap_or("admin"), password_hash, now],
        )?;
        tx.execute(
            "INSERT INTO user_roles(user_id, role_id, granted_at) VALUES (?1, ?2, ?3)",
            params![user_id, super_admin_role, now],
        )?;
        Ok(())
    })?;
    Ok(BootstrapResult {
        tenant_id,
        user_id,
    })
}

/// 登录失败等没有会话的认证审计。
pub fn record_admin_audit_system(
    conn: &Connection,
    tenant_id: &str,
    action: &str,
    reason: &str,
    ip: Option<&str>,
) -> rusqlite::Result<()> {
    crate::audit::record_system_event(
        conn,
        tenant_id,
        "auth",
        action,
        "system",
        None,
        None,
        None,
        None,
        Some(action),
        None,
        "denied",
        "low",
        json!({"reason": reason, "ip": ip}),
    )
    .map(|_| ())
}

/// 写管理员操作审计（在调用方的连接/事务内写入）。
pub fn record_admin_audit(
    conn: &Connection,
    user: &AuthUser,
    action: &str,
    resource: Option<&str>,
    result: &str,
    detail: serde_json::Value,
) -> rusqlite::Result<()> {
    crate::audit::record_system_event(
        conn,
        &user.tenant_id,
        "admin",
        action,
        "user",
        Some(&user.user_id),
        None,
        None,
        None,
        Some(action),
        resource,
        result,
        "low",
        detail,
    )
    .map(|_| ())
}

/// 供登录接口使用的内部请求信息辅助。
pub fn client_ip(req: &Request) -> Option<String> {
    req.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
}

pub fn detail_user(user: &AuthUser) -> serde_json::Value {
    json!({
        "userId": user.user_id,
        "tenantId": user.tenant_id,
        "email": user.email,
        "displayName": user.display_name,
        "roles": user.roles,
        "stepUpUntil": user.step_up_until.map(crate::ids::rfc3339),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_roundtrip() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(h.starts_with("$argon2"));
        assert!(verify_password("correct horse battery staple", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn bootstrap_creates_roles_and_session() {
        let db = Db::open_in_memory().unwrap();
        let r = bootstrap(&db, "default", "Default", "admin@example.com", "secret-pass").unwrap();
        let conn = db.lock();
        let (token, csrf) = create_session(&conn, &r.user_id, None, None).unwrap();
        let user = load_session(&conn, &token).unwrap().unwrap();
        assert_eq!(user.user_id, r.user_id);
        assert!(user.has_permission("*"));
        assert!(user.has_permission("devices.revoke"));
        assert!(user.roles.contains(&"super_admin".to_string()));
        assert_eq!(user.csrf_token, csrf);
        let roles: i64 = conn.query_row("SELECT COUNT(*) FROM roles WHERE tenant_id=?1", [&r.tenant_id], |r| r.get(0)).unwrap();
        assert_eq!(roles, system_roles().len() as i64);
    }
}
