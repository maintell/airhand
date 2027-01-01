//! 客户端自动接入与租户 token 提权模型。
//!
//! 默认设备自动接入为 GuestUser（没有任何控制/列表能力，只能被控）；携带租户 token
//! 验证后在 `device_token_bindings` 建立绑定，按角色决定可见/可控范围。同一 token
//! 可以被多台设备绑定，每台设备仍然有独立的设备 ID 与 6 位数字 ID。

use std::collections::HashSet;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::error::ApiError;
use crate::ids::{b64url, now_ms, random_bytes, sha256};

/// 未分配租户：所有无 token 自动接入的 GuestUser 设备都落在该租户。
/// 只有 ServiceUser / SystemAdmin 能列出该租户的客户端。
pub const GUEST_TENANT_ID: &str = "00000000-0000-7000-8000-000000000001";
pub const GUEST_TENANT_SLUG: &str = "__guest__";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientRole {
    GuestUser,
    TenantUser,
    TenantManager,
    AgentUser,
    ServiceUser,
    SystemAdmin,
}

impl ClientRole {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "guest" | "guest_user" | "GuestUser" => Some(Self::GuestUser),
            "tenant_user" | "TenantUser" => Some(Self::TenantUser),
            "tenant_manager" | "TenantManager" => Some(Self::TenantManager),
            "agent_user" | "AgentUser" => Some(Self::AgentUser),
            "service_user" | "ServiceUser" => Some(Self::ServiceUser),
            "system_admin" | "SystemAdmin" => Some(Self::SystemAdmin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GuestUser => "guest_user",
            Self::TenantUser => "tenant_user",
            Self::TenantManager => "tenant_manager",
            Self::AgentUser => "agent_user",
            Self::ServiceUser => "service_user",
            Self::SystemAdmin => "system_admin",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GuestUser => "GuestUser",
            Self::TenantUser => "TenantUser",
            Self::TenantManager => "TenantManager",
            Self::AgentUser => "AgentUser",
            Self::ServiceUser => "ServiceUser",
            Self::SystemAdmin => "SystemAdmin",
        }
    }

    /// 可以通过 token 创建的角色（GuestUser 是默认无 token 状态）。
    pub fn is_token_role(self) -> bool {
        !matches!(self, Self::GuestUser)
    }

    /// 可以获取控制端会话令牌、列出/连接其他客户端的角色。
    pub fn is_controller(self) -> bool {
        matches!(
            self,
            Self::TenantManager | Self::AgentUser | Self::ServiceUser | Self::SystemAdmin
        )
    }
}

#[derive(Debug, Clone)]
pub struct ClientBinding {
    pub device_id: String,
    pub token_id: String,
    pub tenant_id: String,
    pub tenant_name: String,
    pub role: ClientRole,
    pub authorized_tenants: Vec<TenantRef>,
    pub identity: String,
    pub remark: String,
    pub verified_at: i64,
}

#[derive(Debug, Clone)]
pub struct TenantRef {
    pub id: String,
    pub name: String,
}

impl TenantRef {
    pub fn json(&self) -> Value {
        serde_json::json!({"id": self.id, "name": self.name})
    }
}

/// 设备作用域描述（列表 / 连接授权使用）。
#[derive(Debug, Clone)]
pub struct ScopedDevice {
    pub id: String,
    pub short_code: String,
    pub tenant_id: String,
    pub tenant_name: String,
    pub display_name: String,
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub windows_build: String,
    pub arch: String,
    pub client_version: String,
    pub device_class: String,
    pub status: String,
    pub identity: String,
    pub remark: String,
    pub last_seen_at: Option<i64>,
    pub last_ip: Option<String>,
    pub effective_role: ClientRole,
    pub network: Value,
    pub posture: Value,
}

pub fn ensure_guest_tenant(conn: &Connection) -> rusqlite::Result<()> {
    let now = now_ms();
    conn.execute(
        "INSERT OR IGNORE INTO tenants(id, slug, name, status, settings_json, created_at, updated_at)
         VALUES (?1, ?2, '未分配', 'active', '{}', ?3, ?3)",
        params![GUEST_TENANT_ID, GUEST_TENANT_SLUG, now],
    )?;
    Ok(())
}

/// 随机分配 100000..=999999 的 6 位数字 ID，冲突重试（不产生前置 0）。
pub fn allocate_short_code(conn: &Connection) -> rusqlite::Result<String> {
    for _ in 0..2048 {
        let bytes = random_bytes::<4>();
        let n = 100_000u32 + (u32::from_le_bytes(bytes) % 900_000);
        let code = n.to_string();
        let exists: Option<i64> = conn
            .query_row("SELECT 1 FROM devices WHERE short_code=?1", [&code], |r| r.get(0))
            .optional()?;
        if exists.is_none() {
            return Ok(code);
        }
    }
    Err(rusqlite::Error::InvalidQuery)
}

pub fn backfill_short_codes(conn: &Connection) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(
        "SELECT id FROM devices WHERE (short_code IS NULL OR short_code='') AND status <> 'revoked'",
    )?;
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);
    for id in ids {
        let code = allocate_short_code(conn)?;
        conn.execute("UPDATE devices SET short_code=?1 WHERE id=?2", params![code, id])?;
    }
    Ok(())
}

// ───────────────────────────── 硬件标识（MAC + 主机名） ─────────────────────────────

/// 规范化 MAC 为 `AA:BB:CC:DD:EE:FF`；去掉分隔符后必须是 12 位十六进制，全 0 / 全 F 丢弃。
pub fn normalize_mac(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 12 || hex.chars().all(|c| c == '0') || hex.chars().all(|c| c == 'F') {
        return None;
    }
    let pairs: Vec<String> = (0..12).step_by(2).map(|i| hex[i..i + 2].to_string()).collect();
    Some(pairs.join(":"))
}

pub fn normalize_macs<I: IntoIterator<Item = String>>(macs: I) -> Vec<String> {
    let mut out = Vec::new();
    for raw in macs {
        if let Some(m) = normalize_mac(&raw)
            && !out.contains(&m)
        {
            out.push(m);
        }
    }
    out
}

pub fn macs_from_network(network: &Value) -> Vec<String> {
    network
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|item| item.get("mac").and_then(Value::as_str).map(str::to_string))
                .collect::<Vec<_>>()
        })
        .map(normalize_macs)
        .unwrap_or_default()
}

pub fn macs_from_json(raw: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .map(normalize_macs)
        .unwrap_or_default()
}

/// 请求里提交的 MAC：显式 `macs` 优先并合并 network 适配器里的 `mac` 字段。
pub fn collect_request_macs(explicit: &[String], network: &Value) -> Vec<String> {
    // 客户端把物理网卡 MAC 放在顶层 macs；只有老客户端没有提交 macs 时才退回 network 里的 mac
    let explicit = normalize_macs(explicit.iter().cloned());
    if !explicit.is_empty() {
        return explicit;
    }
    macs_from_network(network)
}

pub fn macs_json_for(macs: &[String]) -> Option<String> {
    (!macs.is_empty()).then(|| serde_json::to_string(macs).unwrap_or_else(|_| "[]".into()))
}

/// 这台控制面服务器上是否已经接入了另一个未吊销的 Web 控制台。
/// 每台服务器只允许接入一个 Web 控制台；`exclude_device_id` 用于排除正在复用/重新批准的同一台设备。
pub fn other_web_console_exists(
    conn: &Connection,
    exclude_device_id: Option<&str>,
) -> rusqlite::Result<bool> {
    let count: i64 = match exclude_device_id {
        Some(id) => conn.query_row(
            "SELECT COUNT(*) FROM devices
             WHERE device_class='web' AND status <> 'revoked' AND id <> ?1",
            [id],
            |r| r.get(0),
        )?,
        None => conn.query_row(
            "SELECT COUNT(*) FROM devices WHERE device_class='web' AND status <> 'revoked'",
            [],
            |r| r.get(0),
        )?,
    };
    Ok(count > 0)
}

#[derive(Debug, Clone)]
pub struct ExistingDevice {
    pub id: String,
    pub tenant_id: String,
    pub short_code: String,
    pub display_name: String,
    pub hostname: String,
    pub macs: Vec<String>,
}

/// 按设备类型 +（物理网卡 MAC 交集，或旧设备无 MAC 数据时主机名相同）找活跃设备，用于复用原设备与 6 位 ID。
/// `tenant_filter`：手动审批时限定在同一租户内；自动接入传 None（跨租户按硬件匹配）。
pub fn find_existing_device_for_enroll(
    conn: &Connection,
    device_class: &str,
    hostname: &str,
    macs: &[String],
    tenant_filter: Option<&str>,
) -> rusqlite::Result<Option<ExistingDevice>> {
    let host = hostname.trim().to_lowercase();
    let mut stmt = conn.prepare(
        "SELECT id, tenant_id, COALESCE(short_code,''), display_name, hostname,
                COALESCE(macs_json,'[]'), COALESCE(network_json,'[]')
         FROM devices
         WHERE status='active' AND device_class=?1
         ORDER BY COALESCE(last_seen_at, created_at) DESC, created_at DESC, id DESC",
    )?;
    let rows = stmt.query_map([device_class], |r| {
        let macs_raw: String = r.get(5)?;
        let network_raw: String = r.get(6)?;
        let mut found = macs_from_json(&macs_raw);
        // 老设备的 macs_json 为空时才从 network 里找 mac；避免把虚拟网卡的 mac 混进匹配集合
        if found.is_empty()
            && let Ok(net) = serde_json::from_str::<Value>(&network_raw)
        {
            found = macs_from_network(&net);
        }
        Ok(ExistingDevice {
            id: r.get(0)?,
            tenant_id: r.get(1)?,
            short_code: r.get(2)?,
            display_name: r.get(3)?,
            hostname: r.get(4)?,
            macs: found,
        })
    })?;
    let mut host_only: Option<ExistingDevice> = None;
    let mut mac_only: Option<ExistingDevice> = None;
    for d in rows {
        let d = d?;
        if let Some(tf) = tenant_filter
            && d.tenant_id != tf
        {
            continue;
        }
        let same_host = !host.is_empty() && d.hostname.trim().to_lowercase() == host;
        if !macs.is_empty() && !d.macs.is_empty() {
            if macs.iter().any(|m| d.macs.contains(m)) {
                if same_host {
                    return Ok(Some(d));
                }
                if mac_only.is_none() {
                    mac_only = Some(d);
                }
            }
        } else if same_host && host_only.is_none() {
            // 旧设备还没有 MAC 数据（或客户端没拿到 MAC）：退回用主机名匹配
            host_only = Some(d);
        }
    }
    Ok(mac_only.or(host_only))
}

pub fn token_hash(token: &str) -> Vec<u8> {
    sha256(token.trim().as_bytes()).to_vec()
}

pub fn new_plaintext_token(role: ClientRole) -> (String, String) {
    let raw = b64url(&random_bytes::<32>());
    let token = format!("ah_{}_{}", role.as_str(), raw);
    let prefix: String = token.chars().take(14).collect();
    (token, prefix)
}

fn parse_tenant_ids(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn tenant_names(conn: &Connection, ids: &[String]) -> rusqlite::Result<Vec<TenantRef>> {
    let mut out = Vec::new();
    for id in ids {
        if let Some(name) = conn
            .query_row("SELECT name FROM tenants WHERE id=?1", [id], |r| r.get::<_, String>(0))
            .optional()?
        {
            out.push(TenantRef { id: id.clone(), name });
        }
    }
    Ok(out)
}

/// 按明文 token 查询有效 token（未吊销、未过期）。
pub fn token_principal_by_plaintext(
    conn: &Connection,
    token: &str,
) -> Result<Option<ClientBinding>, ApiError> {
    let hash = token_hash(token);
    let row = conn
        .query_row(
            "SELECT t.id, t.tenant_id, t.role, t.identity, t.remark, t.tenant_ids_json,
                    tn.name
             FROM api_tokens t JOIN tenants tn ON tn.id=t.tenant_id
             WHERE t.token_hash=?1 AND t.revoked_at IS NULL
               AND (t.expires_at IS NULL OR t.expires_at > ?2)",
            params![hash, now_ms()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((token_id, tenant_id, role_s, identity, remark, tenant_ids_json, tenant_name)) = row
    else {
        return Ok(None);
    };
    let Some(role) = ClientRole::parse(&role_s) else {
        return Ok(None);
    };
    if role == ClientRole::GuestUser {
        return Ok(None);
    }
    let mut authorized_tenants = Vec::new();
    if role == ClientRole::AgentUser {
        for id in parse_tenant_ids(&tenant_ids_json) {
            if let Some(name) = conn
                .query_row("SELECT name FROM tenants WHERE id=?1", [&id], |r| r.get::<_, String>(0))
                .optional()?
            {
                authorized_tenants.push(TenantRef { id, name });
            }
        }
        if authorized_tenants.is_empty() {
            authorized_tenants.push(TenantRef {
                id: tenant_id.clone(),
                name: tenant_name.clone(),
            });
        }
    }
    Ok(Some(ClientBinding {
        device_id: String::new(),
        token_id,
        tenant_id,
        tenant_name,
        role,
        authorized_tenants,
        identity,
        remark,
        verified_at: now_ms(),
    }))
}

/// 当前设备当前有效的 token 绑定（token 被吊销/过期后自动失效并清理）。
pub fn binding_for(conn: &Connection, device_id: &str) -> rusqlite::Result<Option<ClientBinding>> {
    let row = conn
        .query_row(
            "SELECT b.token_id, t.tenant_id, t.role, t.identity, t.remark, t.tenant_ids_json,
                    tn.name, b.verified_at
             FROM device_token_bindings b
             JOIN api_tokens t ON t.id = b.token_id
             JOIN tenants tn ON tn.id = t.tenant_id
             WHERE b.device_id=?1 AND t.revoked_at IS NULL
               AND (t.expires_at IS NULL OR t.expires_at > ?2)",
            params![device_id, now_ms()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((token_id, tenant_id, role_s, identity, remark, tenant_ids_json, tenant_name, verified_at)) = row
    else {
        // 清理指向已吊销/过期 token 的陈旧绑定
        let stale: Option<String> = conn
            .query_row(
                "SELECT b.token_id FROM device_token_bindings b LEFT JOIN api_tokens t ON t.id=b.token_id
                 WHERE b.device_id=?1 AND (t.id IS NULL OR t.revoked_at IS NOT NULL
                   OR (t.expires_at IS NOT NULL AND t.expires_at <= ?2))",
                params![device_id, now_ms()],
                |r| r.get(0),
            )
            .optional()?;
        if stale.is_some() {
            conn.execute("DELETE FROM device_token_bindings WHERE device_id=?1", [device_id])?;
        }
        // 网页控制台是特殊客户端：没有显式 token 绑定时默认拥有 SystemAdmin 角色，可管理/控制所有客户端
        return web_console_binding(conn, device_id);
    };
    let Some(role) = ClientRole::parse(&role_s) else {
        return Ok(None);
    };
    let mut authorized_tenants = Vec::new();
    if role == ClientRole::AgentUser {
        for id in parse_tenant_ids(&tenant_ids_json) {
            if let Some(name) = conn
                .query_row("SELECT name FROM tenants WHERE id=?1", [&id], |r| r.get::<_, String>(0))
                .optional()?
            {
                authorized_tenants.push(TenantRef { id, name });
            }
        }
        if authorized_tenants.is_empty() {
            authorized_tenants.push(TenantRef {
                id: tenant_id.clone(),
                name: tenant_name.clone(),
            });
        }
    }
    Ok(Some(ClientBinding {
        device_id: device_id.to_string(),
        token_id,
        tenant_id,
        tenant_name,
        role,
        authorized_tenants,
        identity,
        remark,
        verified_at,
    }))
}

/// 网页控制台（`device_class='web'`）的默认特殊角色：未绑定 token 时视为 SystemAdmin，
/// 可列出并控制所有租户下的客户端。绑定主体取一个活跃超级管理员，满足授权与会话外键。
fn web_console_binding(conn: &Connection, device_id: &str) -> rusqlite::Result<Option<ClientBinding>> {
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT d.tenant_id, COALESCE(tn.name,''), d.device_class
             FROM devices d LEFT JOIN tenants tn ON tn.id=d.tenant_id
             WHERE d.id=?1 AND d.status='active'",
            [device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((tenant_id, tenant_name, device_class)) = row else {
        return Ok(None);
    };
    if device_class != "web" {
        return Ok(None);
    }
    let principal: Option<String> = conn
        .query_row(
            "SELECT u.id FROM users u
             JOIN user_roles ur ON ur.user_id=u.id
             JOIN roles r ON r.id=ur.role_id
             WHERE r.name='super_admin' AND u.status='active'
             ORDER BY u.created_at LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .or(conn
            .query_row(
                "SELECT id FROM users WHERE status='active' ORDER BY created_at LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?);
    let Some(principal) = principal else {
        return Ok(None);
    };
    Ok(Some(ClientBinding {
        device_id: device_id.to_string(),
        token_id: principal,
        tenant_id,
        tenant_name: if tenant_name.is_empty() { "未分配".into() } else { tenant_name },
        role: ClientRole::SystemAdmin,
        authorized_tenants: Vec::new(),
        identity: String::new(),
        remark: String::new(),
        verified_at: now_ms(),
    }))
}

/// 绑定（或替换）设备的 token；同一 token 可绑定多台设备。
pub fn bind_device_token(
    conn: &Connection,
    device_id: &str,
    token: &str,
) -> Result<ClientBinding, ApiError> {
    let mut principal = token_principal_by_plaintext(conn, token)?
        .ok_or_else(|| ApiError::unauthorized("invalid, expired or revoked token"))?;
    principal.device_id = device_id.to_string();
    let authorized_json = serde_json::to_string(
        &principal
            .authorized_tenants
            .iter()
            .map(|t| t.id.clone())
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".into());
    conn.execute(
        "INSERT INTO device_token_bindings(device_id, token_id, tenant_id, role,
            authorized_tenants_json, identity, remark, verified_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(device_id) DO UPDATE SET
            token_id=excluded.token_id, tenant_id=excluded.tenant_id, role=excluded.role,
            authorized_tenants_json=excluded.authorized_tenants_json,
            identity=excluded.identity, remark=excluded.remark, verified_at=excluded.verified_at",
        params![
            device_id,
            principal.token_id,
            principal.tenant_id,
            principal.role.as_str(),
            authorized_json,
            principal.identity,
            principal.remark,
            principal.verified_at,
        ],
    )?;
    // token 上的身份/备注覆盖设备预留字段（空值不覆盖）
    if !principal.identity.trim().is_empty() {
        conn.execute(
            "UPDATE devices SET identity=?1, updated_at=?2 WHERE id=?3",
            params![principal.identity, now_ms(), device_id],
        )?;
    }
    if !principal.remark.trim().is_empty() {
        conn.execute(
            "UPDATE devices SET remark=?1, updated_at=?2 WHERE id=?3",
            params![principal.remark, now_ms(), device_id],
        )?;
    }
    Ok(principal)
}

pub fn clear_device_token(conn: &Connection, device_id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM device_token_bindings WHERE device_id=?1", [device_id])?;
    Ok(())
}

/// 控制面主体 ID（UserToken sub、GrantTicket controller_user_id）使用 token 创建者账号，
/// 以满足 session_grants/audit 等对 users(id) 的外键约束；创建者缺失时回退到 token id。
pub fn token_principal_id(conn: &Connection, token_id: &str) -> rusqlite::Result<String> {
    let owner: Option<String> = conn
        .query_row(
            "SELECT user_id FROM api_tokens WHERE id=?1",
            [token_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    Ok(owner.filter(|s| !s.is_empty()).unwrap_or_else(|| token_id.to_string()))
}

pub fn effective_role(conn: &Connection, device_id: &str) -> rusqlite::Result<ClientRole> {
    Ok(binding_for(conn, device_id)?
        .map(|b| b.role)
        .unwrap_or(ClientRole::GuestUser))
}

/// 设备生效租户：有 token 绑定用 token 租户，否则用设备自身租户（无 token 自动接入为 guest 租户）。
pub fn effective_tenant(conn: &Connection, device_id: &str) -> rusqlite::Result<String> {
    if let Some(b) = binding_for(conn, device_id)? {
        return Ok(b.tenant_id);
    }
    Ok(conn.query_row(
        "SELECT tenant_id FROM devices WHERE id=?1",
        [device_id],
        |r| r.get(0),
    )?)
}

fn binding_tenant_names(conn: &Connection, binding: &ClientBinding) -> rusqlite::Result<Vec<TenantRef>> {
    if binding.role == ClientRole::AgentUser {
        return Ok(binding.authorized_tenants.clone());
    }
    tenant_names(conn, &[binding.tenant_id.clone()])
}

/// 指定 token 主体是否可以看见/控制某台目标设备。
/// `target` 按设备当前有效租户与有效角色判断。
pub fn role_can_access(
    conn: &Connection,
    binding: &ClientBinding,
    controller_device_id: &str,
    target_device_id: &str,
) -> rusqlite::Result<bool> {
    if !binding.role.is_controller() || target_device_id == controller_device_id {
        return Ok(false);
    }
    let row: Option<(String, String, String, Option<String>)> = conn
        .query_row(
            "SELECT status, tenant_id, device_class, (
                SELECT t.role FROM device_token_bindings b JOIN api_tokens t ON t.id=b.token_id
                WHERE b.device_id=devices.id AND t.revoked_at IS NULL
                  AND (t.expires_at IS NULL OR t.expires_at > ?2)
             ) FROM devices WHERE id=?1",
            params![target_device_id, now_ms()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((status, cert_tenant, device_class, target_role_s)) = row else {
        return Ok(false);
    };
    if status != "active" {
        return Ok(false);
    }
    // 目标可以是 host（可被控）；web/controller 等客户端只列在树里不可控，由调用方区分。
    let _ = device_class;
    let target_role = target_role_s
        .as_deref()
        .and_then(ClientRole::parse)
        .unwrap_or(ClientRole::GuestUser);
    let target_tenant = if target_role == ClientRole::GuestUser {
        cert_tenant
    } else {
        conn.query_row(
            "SELECT t.tenant_id FROM device_token_bindings b JOIN api_tokens t ON t.id=b.token_id
             WHERE b.device_id=?1 AND t.revoked_at IS NULL",
            [target_device_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or(cert_tenant)
    };
    Ok(match binding.role {
        ClientRole::GuestUser | ClientRole::TenantUser => false,
        ClientRole::TenantManager => target_tenant == binding.tenant_id,
        ClientRole::AgentUser => binding.authorized_tenants.iter().any(|t| t.id == target_tenant),
        ClientRole::ServiceUser => target_role != ClientRole::ServiceUser,
        ClientRole::SystemAdmin => true,
    })
}

/// 按角色与搜索词列出当前控制端可见的客户端。
pub fn scoped_devices(
    conn: &Connection,
    binding: &ClientBinding,
    controller_device_id: &str,
    query: Option<&str>,
) -> rusqlite::Result<Vec<ScopedDevice>> {
    if !binding.role.is_controller() {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT d.id, COALESCE(d.short_code,''), d.tenant_id, COALESCE(tn.name,''), d.display_name,
                d.hostname, d.os, d.os_version, COALESCE(d.windows_build,''), d.arch,
                d.client_version, d.device_class, d.status, COALESCE(d.identity,''),
                COALESCE(d.remark,''), d.last_seen_at, d.last_ip,
                COALESCE(d.network_json,'[]'), COALESCE(d.posture_json,'{}')
         FROM devices d LEFT JOIN tenants tn ON tn.id=d.tenant_id
         WHERE d.status='active' AND d.id <> ?1 AND d.device_class <> 'web'
         ORDER BY d.display_name, d.id",
    )?;
    let rows = stmt.query_map([controller_device_id], |r| {
        Ok(ScopedDevice {
            id: r.get(0)?,
            short_code: r.get(1)?,
            tenant_id: r.get(2)?,
            tenant_name: r.get(3)?,
            display_name: r.get(4)?,
            hostname: r.get(5)?,
            os: r.get(6)?,
            os_version: r.get(7)?,
            windows_build: r.get(8)?,
            arch: r.get(9)?,
            client_version: r.get(10)?,
            device_class: r.get(11)?,
            status: r.get(12)?,
            identity: r.get(13)?,
            remark: r.get(14)?,
            last_seen_at: r.get(15)?,
            last_ip: r.get(16)?,
            effective_role: ClientRole::GuestUser,
            network: serde_json::from_str::<Value>(&r.get::<_, String>(17)?).unwrap_or_default(),
            posture: serde_json::from_str::<Value>(&r.get::<_, String>(18)?).unwrap_or_default(),
        })
    })?;
    let q = query.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let mut out = Vec::new();
    for row in rows {
        let mut d = row?;
        let bind = binding_for(conn, &d.id)?;
        let role = bind.as_ref().map(|b| b.role).unwrap_or(ClientRole::GuestUser);
        let eff_tenant = bind
            .as_ref()
            .map(|b| (b.tenant_id.clone(), b.tenant_name.clone()));
        if let Some((tid, tname)) = eff_tenant {
            d.tenant_id = tid;
            d.tenant_name = tname;
        } else if d.tenant_name.is_empty() {
            d.tenant_name = "未分配".into();
        }
        d.effective_role = role;
        if let Some(b) = &bind {
            if !b.identity.is_empty() {
                d.identity = b.identity.clone();
            }
            if !b.remark.is_empty() {
                d.remark = b.remark.clone();
            }
        }
        if !role_allows_device(binding, &d) {
            continue;
        }
        if let Some(q) = &q {
            let hay = format!(
                "{} {} {} {} {} {}",
                d.short_code, d.display_name, d.hostname, d.identity, d.remark, d.tenant_name
            )
            .to_lowercase();
            if !hay.contains(q) {
                continue;
            }
        }
        out.push(d);
    }
    Ok(out)
}

fn role_allows_device(binding: &ClientBinding, device: &ScopedDevice) -> bool {
    match binding.role {
        ClientRole::GuestUser | ClientRole::TenantUser => false,
        ClientRole::TenantManager => device.tenant_id == binding.tenant_id,
        ClientRole::AgentUser => binding
            .authorized_tenants
            .iter()
            .any(|t| t.id == device.tenant_id),
        ClientRole::ServiceUser => device.effective_role != ClientRole::ServiceUser,
        ClientRole::SystemAdmin => true,
    }
}

pub fn scoped_device_by_code(
    conn: &Connection,
    binding: &ClientBinding,
    controller_device_id: &str,
    code: &str,
) -> rusqlite::Result<Option<ScopedDevice>> {
    let all = scoped_devices(conn, binding, controller_device_id, Some(code))?;
    Ok(all.into_iter().find(|d| d.short_code == code))
}

/// 控端是否可以通过 relay 连接目标：范围 + 目标必须为 active host；ServiceUser 不控制 ServiceUser 设备。
pub fn can_connect_target(
    conn: &Connection,
    binding: &ClientBinding,
    controller_device_id: &str,
    target_device_id: &str,
) -> rusqlite::Result<bool> {
    if !role_can_access(conn, binding, controller_device_id, target_device_id)? {
        return Ok(false);
    }
    let class: Option<String> = conn
        .query_row(
            "SELECT device_class FROM devices WHERE id=?1 AND status='active'",
            [target_device_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(class.as_deref() == Some("host"))
}

pub fn scoped_json(d: &ScopedDevice, now: i64) -> Value {
    serde_json::json!({
        "deviceId": d.id,
        "shortCode": d.short_code,
        "tenantId": d.tenant_id,
        "tenantName": d.tenant_name,
        "displayName": d.display_name,
        "hostname": d.hostname,
        "deviceClass": d.device_class,
        "os": d.os,
        "osVersion": d.os_version,
        "windowsBuild": d.windows_build,
        "arch": d.arch,
        "clientVersion": d.client_version,
        "identity": d.identity,
        "remark": d.remark,
        "online": d.last_seen_at.is_some_and(|t| t > now - 120_000),
        "lastSeenAt": d.last_seen_at,
        "lastIp": d.last_ip,
        "role": d.effective_role.as_str(),
        "roleLabel": d.effective_role.label(),
        "network": d.network,
        "posture": d.posture,
        "controllable": d.device_class == "host",
    })
}

/// 构建两级树：租户 → 客户端。同一 token 绑定多台设备时按设备逐条列出。
pub fn tree_json(
    conn: &Connection,
    binding: &ClientBinding,
    controller_device_id: &str,
    query: Option<&str>,
) -> rusqlite::Result<Value> {
    let devices = scoped_devices(conn, binding, controller_device_id, query)?;
    let now = now_ms();
    let mut tenants = binding_tenant_names(conn, binding)?;
    if binding.role == ClientRole::ServiceUser || binding.role == ClientRole::SystemAdmin {
        let mut stmt = conn.prepare("SELECT id, name FROM tenants WHERE status='active' ORDER BY name, id")?;
        tenants = stmt
            .query_map([], |r| Ok(TenantRef { id: r.get(0)?, name: r.get(1)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
    }
    // 保证所有实际出现设备的租户都在根节点里
    for d in &devices {
        if !tenants.iter().any(|t| t.id == d.tenant_id) {
            tenants.push(TenantRef { id: d.tenant_id.clone(), name: d.tenant_name.clone() });
        }
    }
    let mut groups = Vec::new();
    for t in tenants {
        let items: Vec<Value> = devices
            .iter()
            .filter(|d| d.tenant_id == t.id)
            .map(|d| scoped_json(d, now))
            .collect();
        if query.is_some() && items.is_empty() && binding.role != ClientRole::TenantManager {
            continue;
        }
        groups.push(serde_json::json!({
            "tenantId": t.id,
            "tenantName": t.name,
            "devices": items,
        }));
    }
    Ok(serde_json::json!({
        "role": binding.role.as_str(),
        "roleLabel": binding.role.label(),
        "tenants": groups,
    }))
}

/// 设备自身状态描述（client/me、report 用）。
pub fn device_status_json(
    conn: &Connection,
    device_id: &str,
    binding: Option<&ClientBinding>,
) -> rusqlite::Result<Option<Value>> {
    let row = conn
        .query_row(
            "SELECT d.id, COALESCE(d.short_code,''), d.tenant_id, COALESCE(tn.name,''), d.display_name,
                    d.hostname, d.os, d.os_version, COALESCE(d.windows_build,''), d.arch,
                    d.client_version, d.device_class, d.status, COALESCE(d.identity,''),
                    COALESCE(d.remark,''), d.last_seen_at, d.last_ip,
                    COALESCE(d.network_json,'[]'), COALESCE(d.posture_json,'{}'), COALESCE(d.macs_json,'[]')
             FROM devices d LEFT JOIN tenants tn ON tn.id=d.tenant_id WHERE d.id=?1",
            [device_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?, r.get::<_, String>(7)?, r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?, r.get::<_, String>(10)?, r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?, r.get::<_, String>(13)?, r.get::<_, String>(14)?,
                    r.get::<_, Option<i64>>(15)?, r.get::<_, Option<String>>(16)?,
                    r.get::<_, String>(17)?, r.get::<_, String>(18)?, r.get::<_, String>(19)?,
                ))
            },
        )
        .optional()?;
    let Some((id, short_code, cert_tenant, cert_tenant_name, display_name, hostname, os, os_version,
        windows_build, arch, client_version, device_class, status, identity, remark, last_seen_at,
        last_ip, network_json, posture_json, macs_json)) = row else { return Ok(None); };
    let online = status == "active" && last_seen_at.is_some_and(|t| t > now_ms() - 120_000);
    let (role, tenant_id, tenant_name, identity, remark, authorized) = match binding {
        Some(b) => (
            b.role,
            b.tenant_id.clone(),
            b.tenant_name.clone(),
            if b.identity.trim().is_empty() { identity } else { b.identity.clone() },
            if b.remark.trim().is_empty() { remark } else { b.remark.clone() },
            b.authorized_tenants
                .iter()
                .map(|t| t.json())
                .collect::<Vec<_>>(),
        ),
        None => (
            ClientRole::GuestUser,
            cert_tenant,
            if cert_tenant_name.is_empty() { "未分配".into() } else { cert_tenant_name },
            identity,
            remark,
            Vec::new(),
        ),
    };
    Ok(Some(serde_json::json!({
        "protocolVersion": 12,
        "deviceId": id,
        "shortCode": short_code,
        "deviceClass": device_class,
        "displayName": display_name,
        "hostname": hostname,
        "os": os,
        "osVersion": os_version,
        "windowsBuild": windows_build,
        "arch": arch,
        "clientVersion": client_version,
        "status": status,
        "tenantId": tenant_id,
        "tenantName": tenant_name,
        "identity": identity,
        "remark": remark,
        "role": role.as_str(),
        "roleLabel": role.label(),
        "authorizedTenants": authorized,
        "tokenBound": binding.is_some(),
        "tokenId": binding.map(|b| b.token_id.clone()),
        "online": online,
        "lastSeenAt": last_seen_at,
        "lastIp": last_ip,
        "macs": macs_from_json(&macs_json),
        "network": serde_json::from_str::<Value>(&network_json).unwrap_or_default(),
        "posture": serde_json::from_str::<Value>(&posture_json).unwrap_or_default(),
    })))
}

/// 提供给 open API / 旧管理接口的角色可见设备查询用的租户集合（去重）。
pub fn allowed_tenant_ids(conn: &Connection, binding: &ClientBinding) -> rusqlite::Result<HashSet<String>> {
    let mut set = HashSet::new();
    match binding.role {
        ClientRole::TenantManager => {
            set.insert(binding.tenant_id.clone());
        }
        ClientRole::AgentUser => {
            for t in &binding.authorized_tenants {
                set.insert(t.id.clone());
            }
        }
        _ => {}
    }
    let _ = conn;
    Ok(set)
}
