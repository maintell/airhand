//! 授权票据与动作许可的签发/编码辅助。

use airhand_proto::access::{
    GRANT_FLAG_AGENT_SESSION, GRANT_FLAG_FORCE_RELAY, GRANT_FLAG_HOST_CONSENT,
    GRANT_FLAG_SESSION_KIND, GrantClaims, GrantTicket, PermitClaims, PermitToken,
};
use anyhow::{Result, bail};
use rusqlite::{Connection, params};
use serde_json::Value;

use crate::ids::{b64, parse_uuid};
use crate::pki::Pki;

pub struct SessionGrantIssued {
    pub grant_id: String,
    pub ticket: GrantTicket,
    pub ticket_cbor: Vec<u8>,
    pub ticket_b64: String,
}

pub struct GrantParams<'a> {
    pub tenant_id: &'a str,
    pub session_id: u64,
    pub controller_device_id: &'a str,
    pub controller_user_id: &'a str,
    pub target_device_id: &'a str,
    pub scopes: u64,
    pub force_relay: bool,
    pub host_consent_required: bool,
    /// 控制面按请求 scope 判定的 Agent 工具会话；交互控制（含默认请求 ALL_SCOPES）必须为 false。
    pub agent_session: bool,
    pub issued_at_ms: i64,
    pub connect_deadline_ms: i64,
    pub expires_at_ms: i64,
    pub approval_id: Option<&'a str>,
}

pub fn issue_session_grant(
    conn: &Connection,
    pki: &Pki,
    p: GrantParams<'_>,
) -> Result<SessionGrantIssued> {
    let grant_id = crate::ids::uuid_v7();
    let mut flags = GRANT_FLAG_SESSION_KIND;
    if p.force_relay {
        flags |= GRANT_FLAG_FORCE_RELAY;
    }
    if p.host_consent_required {
        flags |= GRANT_FLAG_HOST_CONSENT;
    }
    if p.agent_session {
        flags |= GRANT_FLAG_AGENT_SESSION;
    }
    let claims = GrantClaims {
        version: 1,
        grant_id: parse_uuid(&grant_id).ok_or_else(|| anyhow::anyhow!("bad grant id"))?,
        tenant_id: parse_uuid(p.tenant_id).ok_or_else(|| anyhow::anyhow!("bad tenant id"))?,
        session_id: p.session_id,
        controller_device_id: parse_uuid(p.controller_device_id)
            .ok_or_else(|| anyhow::anyhow!("bad controller device id"))?,
        controller_user_id: parse_uuid(p.controller_user_id)
            .ok_or_else(|| anyhow::anyhow!("bad controller user id"))?,
        target_device_id: parse_uuid(p.target_device_id)
            .ok_or_else(|| anyhow::anyhow!("bad target device id"))?,
        scopes: p.scopes,
        flags,
        issued_at_ms: p.issued_at_ms as u64,
        connect_deadline_ms: p.connect_deadline_ms as u64,
        expires_at_ms: p.expires_at_ms as u64,
        issuer_kid: String::new(),
    };
    if !airhand_proto::access::validate_scope_bits(p.scopes) {
        bail!("invalid scope bits");
    }
    let ticket = pki.sign_grant(claims)?;
    let ticket_cbor = minicbor::to_vec(&ticket)?;
    let ticket_b64 = b64(&ticket_cbor);
    conn.execute(
        "INSERT INTO session_grants(id, tenant_id, session_id, controller_device_id, controller_user_id,
            target_device_id, scopes, flags, status, approval_id, issued_at, connect_deadline_at,
            expires_at, issuer_key_id)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'issued',?9,?10,?11,?12,?13)",
        params![
            grant_id,
            p.tenant_id,
            p.session_id as i64,
            p.controller_device_id,
            p.controller_user_id,
            p.target_device_id,
            p.scopes as i64,
            flags as i64,
            p.approval_id,
            p.issued_at_ms,
            p.connect_deadline_ms,
            p.expires_at_ms,
            ticket.issuer_kid,
        ],
    )?;
    Ok(SessionGrantIssued {
        grant_id,
        ticket,
        ticket_cbor,
        ticket_b64,
    })
}

pub struct PermitIssued {
    pub permit_id: String,
    pub token: PermitToken,
    pub token_cbor: Vec<u8>,
    pub token_b64: String,
    pub expires_at_ms: i64,
}

pub struct PermitParams<'a> {
    pub tenant_id: &'a str,
    pub session_id: u64,
    pub target_device_id: &'a str,
    pub tool: &'a str,
    pub scope_index: u32,
    pub args_digest: [u8; 32],
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

pub fn issue_action_permit(pki: &Pki, p: PermitParams<'_>) -> Result<PermitIssued> {
    let permit_id = crate::ids::uuid_v7();
    let claims = PermitClaims {
        version: 1,
        permit_id: parse_uuid(&permit_id).ok_or_else(|| anyhow::anyhow!("bad permit id"))?,
        tenant_id: parse_uuid(p.tenant_id).ok_or_else(|| anyhow::anyhow!("bad tenant id"))?,
        session_id: p.session_id,
        target_device_id: parse_uuid(p.target_device_id)
            .ok_or_else(|| anyhow::anyhow!("bad target id"))?,
        tool: p.tool.to_string(),
        scope: p.scope_index,
        args_digest: p.args_digest,
        issued_at_ms: p.issued_at_ms as u64,
        expires_at_ms: p.expires_at_ms as u64,
        issuer_kid: String::new(),
    };
    let token = pki.sign_permit(claims)?;
    let token_cbor = minicbor::to_vec(&token)?;
    let token_b64 = b64(&token_cbor);
    Ok(PermitIssued {
        permit_id,
        token,
        token_cbor,
        token_b64,
        expires_at_ms: p.expires_at_ms,
    })
}

/// 解析 argsDigest 字符串（`sha256:<hex>` 或任意文本）为 32 字节摘要。
pub fn args_digest_bytes(s: &str) -> [u8; 32] {
    if let Some(hexstr) = s.strip_prefix("sha256:")
        && let Some(bytes) = crate::ids::from_hex(hexstr)
        && bytes.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return out;
    }
    crate::ids::sha256(s.as_bytes())
}

pub fn approval_value(v: &Value) -> Value {
    v.clone()
}
