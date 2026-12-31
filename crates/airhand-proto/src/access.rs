//! 协议 v11 的集中身份/授权类型（与旧 v10 协议模块并存，供控制面与后续 v11 信令复用）。
//!
//! 这里只做编解码和位图/规范签名输入，不依赖异步运行时、不做 IO。

use minicbor::{Decode, Encode};

/// 16 字节 ID（UUID），线上用 CBOR byte string(16)。
pub type Id16 = [u8; 16];

/// Scope 名称与位图值。位 18..63 保留，置位视为非法。
pub const SCOPE_NAMES: &[(&str, u64)] = &[
    ("screen.view", 1 << 0),
    ("input.control", 1 << 1),
    ("clipboard.text", 1 << 2),
    ("file.read", 1 << 3),
    ("file.write", 1 << 4),
    ("audio.listen", 1 << 5),
    ("audio.mic", 1 << 6),
    ("terminal.interactive", 1 << 7),
    ("app.launch", 1 << 8),
    ("display.virtual", 1 << 9),
    ("privacy.mode", 1 << 10),
    ("power.control", 1 << 11),
    ("agent.screen", 1 << 12),
    ("agent.input", 1 << 13),
    ("agent.files", 1 << 14),
    ("agent.clipboard", 1 << 15),
    ("agent.terminal", 1 << 16),
    ("agent.exec", 1 << 17),
];

/// 所有合法位；未知/保留位（18..63）不允许。
pub const ALL_SCOPES: u64 = (1 << 18) - 1;

/// Agent 工具会话使用的 scope（agent.screen .. agent.exec，位 12..17）。
pub const AGENT_SCOPE_MASK: u64 = 0x3F_000;
/// 交互式远程控制使用的 scope（screen.view .. power.control，位 0..11）。
pub const INTERACTIVE_SCOPE_MASK: u64 = ALL_SCOPES & !AGENT_SCOPE_MASK;

/// 请求的 scope 只有 Agent 位（没有交互控制位）时是 Agent 会话；
/// 交互客户端默认请求 ALL_SCOPES（含 agent.*），不能因此被当成 Agent 会话。
pub fn is_agent_only_scopes(bits: u64) -> bool {
    bits != 0 && bits & !AGENT_SCOPE_MASK == 0
}

pub fn scope_bit(name: &str) -> Option<u64> {
    SCOPE_NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, b)| *b)
}

pub fn scope_names(mut bits: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (name, bit) in SCOPE_NAMES {
        if bits & *bit != 0 {
            out.push(*name);
            bits &= !*bit;
        }
    }
    // 保留位不展开；调用方应先用 validate_scope_bits 拒绝
    out
}

pub fn scope_names_all(bits: u64) -> Option<Vec<&'static str>> {
    validate_scope_bits(bits).then(|| scope_names(bits))
}

/// 把名称列表解析为位图；未知名称或重复不影响结果（位或），空列表返回 0。
pub fn parse_scope_names(names: &[String]) -> Result<u64, String> {
    let mut bits = 0;
    for name in names {
        let bit = scope_bit(name).ok_or_else(|| format!("unknown scope: {name}"))?;
        bits |= bit;
    }
    Ok(bits)
}

pub fn validate_scope_bits(bits: u64) -> bool {
    bits & !ALL_SCOPES == 0
}

/// 单个 scope 的位序号（0..18）；用于 `PermitRequest.scope`。
pub fn scope_index(name: &str) -> Option<u32> {
    SCOPE_NAMES
        .iter()
        .position(|(n, _)| *n == name)
        .map(|i| i as u32)
}

/// 请求/票据中的 Scope 位图。
pub use scope_bit as scope_mask;

// ───────────────────────────── GrantTicket ─────────────────────────────

/// 无签名的票据主体（签名的规范 CBOR 输入）。
#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct GrantClaims {
    #[n(0)]
    pub version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub grant_id: Id16,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub tenant_id: Id16,
    #[n(3)]
    pub session_id: u64,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub controller_device_id: Id16,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub controller_user_id: Id16,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub target_device_id: Id16,
    #[n(7)]
    pub scopes: u64,
    #[n(8)]
    pub flags: u8,
    #[n(9)]
    pub issued_at_ms: u64,
    #[n(10)]
    pub connect_deadline_ms: u64,
    #[n(11)]
    pub expires_at_ms: u64,
    #[n(12)]
    pub issuer_kid: String,
}

#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct GrantTicket {
    #[n(0)]
    pub version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub grant_id: Id16,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub tenant_id: Id16,
    #[n(3)]
    pub session_id: u64,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub controller_device_id: Id16,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub controller_user_id: Id16,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub target_device_id: Id16,
    #[n(7)]
    pub scopes: u64,
    #[n(8)]
    pub flags: u8,
    #[n(9)]
    pub issued_at_ms: u64,
    #[n(10)]
    pub connect_deadline_ms: u64,
    #[n(11)]
    pub expires_at_ms: u64,
    #[n(12)]
    pub issuer_kid: String,
    #[cbor(n(13), with = "minicbor::bytes")]
    pub signature: [u8; 64],
}

impl GrantTicket {
    pub fn claims(&self) -> GrantClaims {
        GrantClaims {
            version: self.version,
            grant_id: self.grant_id,
            tenant_id: self.tenant_id,
            session_id: self.session_id,
            controller_device_id: self.controller_device_id,
            controller_user_id: self.controller_user_id,
            target_device_id: self.target_device_id,
            scopes: self.scopes,
            flags: self.flags,
            issued_at_ms: self.issued_at_ms,
            connect_deadline_ms: self.connect_deadline_ms,
            expires_at_ms: self.expires_at_ms,
            issuer_kid: self.issuer_kid.clone(),
        }
    }

    pub fn from_claims(claims: GrantClaims, signature: [u8; 64]) -> Self {
        Self {
            version: claims.version,
            grant_id: claims.grant_id,
            tenant_id: claims.tenant_id,
            session_id: claims.session_id,
            controller_device_id: claims.controller_device_id,
            controller_user_id: claims.controller_user_id,
            target_device_id: claims.target_device_id,
            scopes: claims.scopes,
            flags: claims.flags,
            issued_at_ms: claims.issued_at_ms,
            connect_deadline_ms: claims.connect_deadline_ms,
            expires_at_ms: claims.expires_at_ms,
            issuer_kid: claims.issuer_kid,
            signature,
        }
    }

    /// 签名的规范输入：仅 claims（字段 0..=12）的 CBOR 编码。
    pub fn signing_bytes(&self) -> Vec<u8> {
        minicbor::to_vec(self.claims()).expect("CBOR encoding of GrantClaims cannot fail")
    }
}

pub const GRANT_FLAG_FORCE_RELAY: u8 = 1 << 0;
pub const GRANT_FLAG_HOST_CONSENT: u8 = 1 << 1;
/// Agent 会话（高风险原语必须逐次申请 PermitToken）。
pub const GRANT_FLAG_AGENT_SESSION: u8 = 1 << 2;
/// 控制面明确标出了会话类型（配合 [`GRANT_FLAG_AGENT_SESSION`]）；旧票据没有这一位。
pub const GRANT_FLAG_SESSION_KIND: u8 = 1 << 3;

/// 会话是否按 Agent 会话做许可门禁。新控制面用票据里的显式标志；
/// 没有标志的旧票据仍按"授权 scope 中含 agent.*"判断。
pub fn is_agent_session(scopes: u64, flags: u8) -> bool {
    if flags & GRANT_FLAG_SESSION_KIND != 0 {
        flags & GRANT_FLAG_AGENT_SESSION != 0
    } else {
        scopes & AGENT_SCOPE_MASK != 0
    }
}

// ───────────────────────────── PermitToken ─────────────────────────────

#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct PermitClaims {
    #[n(0)]
    pub version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub permit_id: Id16,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub tenant_id: Id16,
    #[n(3)]
    pub session_id: u64,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub target_device_id: Id16,
    #[n(5)]
    pub tool: String,
    #[n(6)]
    pub scope: u32,
    #[cbor(n(7), with = "minicbor::bytes")]
    pub args_digest: [u8; 32],
    #[n(8)]
    pub issued_at_ms: u64,
    #[n(9)]
    pub expires_at_ms: u64,
    #[n(10)]
    pub issuer_kid: String,
}

#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct PermitToken {
    #[n(0)]
    pub version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub permit_id: Id16,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub tenant_id: Id16,
    #[n(3)]
    pub session_id: u64,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub target_device_id: Id16,
    #[n(5)]
    pub tool: String,
    #[n(6)]
    pub scope: u32,
    #[cbor(n(7), with = "minicbor::bytes")]
    pub args_digest: [u8; 32],
    #[n(8)]
    pub issued_at_ms: u64,
    #[n(9)]
    pub expires_at_ms: u64,
    #[n(10)]
    pub issuer_kid: String,
    #[cbor(n(11), with = "minicbor::bytes")]
    pub signature: [u8; 64],
}

impl PermitToken {
    pub fn claims(&self) -> PermitClaims {
        PermitClaims {
            version: self.version,
            permit_id: self.permit_id,
            tenant_id: self.tenant_id,
            session_id: self.session_id,
            target_device_id: self.target_device_id,
            tool: self.tool.clone(),
            scope: self.scope,
            args_digest: self.args_digest,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            issuer_kid: self.issuer_kid.clone(),
        }
    }

    pub fn from_claims(claims: PermitClaims, signature: [u8; 64]) -> Self {
        Self {
            version: claims.version,
            permit_id: claims.permit_id,
            tenant_id: claims.tenant_id,
            session_id: claims.session_id,
            target_device_id: claims.target_device_id,
            tool: claims.tool,
            scope: claims.scope,
            args_digest: claims.args_digest,
            issued_at_ms: claims.issued_at_ms,
            expires_at_ms: claims.expires_at_ms,
            issuer_kid: claims.issuer_kid,
            signature,
        }
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        minicbor::to_vec(self.claims()).expect("CBOR encoding of PermitClaims cannot fail")
    }
}

// ───────────────────────────── AuditEventBody ─────────────────────────────

/// 端点签名审计事件的主体（`signature` 在 `AuditEvent` 外层）。
#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct AuditEventBody {
    #[n(0)]
    pub version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub event_id: Id16,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub tenant_id: Id16,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub signer_device_id: Id16,
    #[n(4)]
    pub ts_ms: u64,
    #[n(5)]
    pub seq: u64,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub prev_hash: [u8; 32],
    #[n(7)]
    pub category: String,
    #[n(8)]
    pub event_type: String,
    #[cbor(n(9), with = "minicbor::bytes")]
    pub actor_user_id: Option<Id16>,
    #[n(10)]
    pub agent_id: Option<String>,
    #[cbor(n(11), with = "minicbor::bytes")]
    pub target_device_id: Option<Id16>,
    #[n(12)]
    pub session_id: Option<u64>,
    #[cbor(n(13), with = "minicbor::bytes")]
    pub grant_id: Option<Id16>,
    #[n(14)]
    pub tool: Option<String>,
    #[n(15)]
    pub scope: Option<u32>,
    #[n(16)]
    pub action: Option<String>,
    #[n(17)]
    pub resource: Option<String>,
    #[cbor(n(18), with = "minicbor::bytes")]
    pub args_digest: Option<[u8; 32]>,
    #[n(19)]
    pub result: String,
    #[n(20)]
    pub risk: String,
    #[n(21)]
    pub reason_code: Option<String>,
    #[n(22)]
    pub detail_json: String,
    #[cbor(n(23), with = "minicbor::bytes")]
    pub approval_id: Option<Id16>,
    #[cbor(n(24), with = "minicbor::bytes")]
    pub permit_id: Option<Id16>,
}

impl AuditEventBody {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        minicbor::to_vec(self).expect("CBOR encoding of AuditEventBody cannot fail")
    }
}

/// 端点签名后的审计事件（`body` 为 [`AuditEventBody`] 的规范 CBOR）。
#[derive(Encode, Decode, Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub body: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub hash: [u8; 32],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub signature: [u8; 64],
}

impl AuditEvent {
    /// 事件哈希输入：`body || prev_hash` 的 SHA-256。
    pub fn compute_hash(body: &[u8], prev_hash: &[u8; 32]) -> [u8; 32] {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(body);
        h.update(prev_hash);
        h.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Id16 {
        [n; 16]
    }

    #[test]
    fn scope_table_roundtrip() {
        assert_eq!(scope_bit("screen.view"), Some(1));
        assert_eq!(scope_bit("agent.exec"), Some(1 << 17));
        assert_eq!(scope_bit("no.such"), None);
        assert_eq!(scope_index("input.control"), Some(1));
        let names = vec!["screen.view".to_string(), "input.control".to_string()];
        let bits = parse_scope_names(&names).unwrap();
        assert_eq!(bits, 3);
        assert!(validate_scope_bits(bits));
        assert_eq!(scope_names(bits), vec!["screen.view", "input.control"]);
        assert!(!validate_scope_bits(1 << 18));
        assert!(parse_scope_names(&["bogus".into()]).is_err());
        assert_eq!(scope_names(1 << 18), Vec::<&str>::new());
    }

    #[test]
    fn grant_ticket_roundtrip_and_signature_input() {
        let claims = GrantClaims {
            version: 1,
            grant_id: id(1),
            tenant_id: id(2),
            session_id: 42,
            controller_device_id: id(3),
            controller_user_id: id(4),
            target_device_id: id(5),
            scopes: 3,
            flags: GRANT_FLAG_FORCE_RELAY,
            issued_at_ms: 1000,
            connect_deadline_ms: 2000,
            expires_at_ms: 3000,
            issuer_kid: "k1".into(),
        };
        let ticket = GrantTicket::from_claims(claims.clone(), [7; 64]);
        let bytes = minicbor::to_vec(&ticket).unwrap();
        let back: GrantTicket = minicbor::decode(&bytes).unwrap();
        assert_eq!(ticket, back);
        assert_eq!(back.claims(), claims);
        assert_eq!(back.signing_bytes(), minicbor::to_vec(&claims).unwrap());

        let mut changed = claims.clone();
        changed.scopes = 1;
        assert_ne!(minicbor::to_vec(&changed).unwrap(), back.signing_bytes());
    }

    #[test]
    fn permit_token_roundtrip() {
        let claims = PermitClaims {
            version: 1,
            permit_id: id(9),
            tenant_id: id(2),
            session_id: 7,
            target_device_id: id(5),
            tool: "airhand_exec".into(),
            scope: 17,
            args_digest: [3; 32],
            issued_at_ms: 10,
            expires_at_ms: 20,
            issuer_kid: "k1".into(),
        };
        let token = PermitToken::from_claims(claims.clone(), [1; 64]);
        let back: PermitToken =
            minicbor::decode(&minicbor::to_vec(&token).unwrap()).unwrap();
        assert_eq!(back.claims(), claims);
        assert_eq!(back.signing_bytes(), minicbor::to_vec(&claims).unwrap());
    }

    #[test]
    fn audit_event_body_roundtrip() {
        let body = AuditEventBody {
            version: 1,
            event_id: id(1),
            tenant_id: id(2),
            signer_device_id: id(3),
            ts_ms: 100,
            seq: 1,
            prev_hash: [0; 32],
            category: "agent".into(),
            event_type: "agent.tool_call".into(),
            actor_user_id: Some(id(4)),
            agent_id: Some("mcp:test".into()),
            target_device_id: Some(id(5)),
            session_id: Some(6),
            grant_id: None,
            tool: Some("airhand_exec".into()),
            scope: Some(17),
            action: Some("exec".into()),
            resource: Some("cmd:powershell".into()),
            args_digest: Some([9; 32]),
            result: "success".into(),
            risk: "high".into(),
            reason_code: None,
            detail_json: "{}".into(),
            approval_id: None,
            permit_id: None,
        };
        let bytes = body.canonical_bytes();
        let back: AuditEventBody = minicbor::decode(&bytes).unwrap();
        assert_eq!(back, body);
        assert_eq!(bytes, back.canonical_bytes());
    }
}
