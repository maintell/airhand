//! 审计：系统/管理/连接事件写入、端点 AuditBatch 验签与追加写、基础校验。

use airhand_proto::access::{AuditEventBody, SCOPE_NAMES};
use anyhow::anyhow;
use ring::signature::{self, UnparsedPublicKey, ED25519};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::ids::{format_uuid, hex, now_ms, parse_uuid, sha256, uuid_v7};

#[allow(clippy::too_many_arguments)]
pub fn record_system_event(
    conn: &Connection,
    tenant_id: &str,
    category: &str,
    event_type: &str,
    actor_type: &str,
    actor_user_id: Option<&str>,
    actor_device_id: Option<&str>,
    target_device_id: Option<&str>,
    session_id: Option<i64>,
    action: Option<&str>,
    resource: Option<&str>,
    result: &str,
    risk: &str,
    detail: Value,
) -> rusqlite::Result<String> {
    let id = uuid_v7();
    let ts = now_ms();
    let detail_json = detail.to_string();
    let prev: Option<Vec<u8>> = conn
        .query_row(
            "SELECT hash FROM audit_events WHERE tenant_id = ?1 ORDER BY seq DESC LIMIT 1",
            [tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    let prev_hash: Vec<u8> = prev.unwrap_or_else(|| vec![0u8; 32]);
    let mut input = format!(
        "sys|{id}|{tenant_id}|{ts}|{category}|{event_type}|{actor_type}|{}|{}|{}|{}|{}|{}|{result}|{risk}|{detail_json}",
        actor_user_id.unwrap_or(""),
        actor_device_id.unwrap_or(""),
        target_device_id.unwrap_or(""),
        session_id.map(|v| v.to_string()).unwrap_or_default(),
        action.unwrap_or(""),
        resource.unwrap_or(""),
    )
    .into_bytes();
    input.extend_from_slice(&prev_hash);
    let hash = sha256(&input);
    conn.execute(
        "INSERT INTO audit_events(
            id, tenant_id, ts, received_at, category, event_type, actor_type,
            actor_user_id, actor_device_id, target_device_id, session_id, action,
            resource, result, risk, detail_json, prev_hash, hash, abnormal
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,0)",
        params![
            id,
            tenant_id,
            ts,
            ts,
            category,
            event_type,
            actor_type,
            actor_user_id,
            actor_device_id,
            target_device_id,
            session_id,
            action,
            resource,
            result,
            risk,
            detail_json,
            prev_hash,
            hash,
        ],
    )?;
    Ok(id)
}

#[derive(Debug, Clone)]
pub struct AuditEnvelope {
    pub event_id: String,
    pub body: Vec<u8>,
    pub hash: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum IngestOutcome {
    Accepted,
    Duplicate,
    Rejected(String),
}

/// 处理一条端点签名审计事件（在调用方事务中）。
pub fn ingest_endpoint_event(
    conn: &Connection,
    expected_tenant_id: &str,
    signer_device_id: &str,
    env: &AuditEnvelope,
) -> rusqlite::Result<IngestOutcome> {
    // 先做幂等判断
    let exists: bool = conn
        .query_row(
            "SELECT 1 FROM audit_events WHERE id = ?1 LIMIT 1",
            [&env.event_id],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if exists {
        return Ok(IngestOutcome::Duplicate);
    }

    if env.event_id.len() > 80 || env.event_id.is_empty() {
        return Ok(IngestOutcome::Rejected("bad_event_id".into()));
    }
    let body: AuditEventBody = match minicbor::decode(&env.body) {
        Ok(b) => b,
        Err(_) => return Ok(IngestOutcome::Rejected("bad_body".into())),
    };
    if body.version != 1 {
        return Ok(IngestOutcome::Rejected("unsupported_version".into()));
    }
    if format_uuid(&body.tenant_id) != expected_tenant_id {
        return Ok(IngestOutcome::Rejected("tenant_mismatch".into()));
    }
    if format_uuid(&body.signer_device_id) != signer_device_id {
        return Ok(IngestOutcome::Rejected("signer_mismatch".into()));
    }
    if format_uuid(&body.event_id) != env.event_id {
        return Ok(IngestOutcome::Rejected("bad_event_id".into()));
    }
    if body.detail_json.len() > 8192 || serde_json::from_str::<Value>(&body.detail_json).is_err() {
        return Ok(IngestOutcome::Rejected("bad_detail".into()));
    }
    let valid_results = ["success", "denied", "error", "info"];
    if !valid_results.contains(&body.result.as_str()) {
        return Ok(IngestOutcome::Rejected("bad_result".into()));
    }
    let valid_risks = ["low", "medium", "high", "critical"];
    if !valid_risks.contains(&body.risk.as_str()) {
        return Ok(IngestOutcome::Rejected("bad_risk".into()));
    }
    let valid_categories = ["auth", "connection", "session", "admin", "agent", "policy"];
    if !valid_categories.contains(&body.category.as_str()) {
        return Ok(IngestOutcome::Rejected("bad_category".into()));
    }

    // hash = SHA-256(body || prev_hash)
    let mut hash_input = env.body.clone();
    hash_input.extend_from_slice(&body.prev_hash);
    let expected_hash = sha256(&hash_input);
    if expected_hash != env.hash {
        return Ok(IngestOutcome::Rejected("bad_hash".into()));
    }

    // 取设备审计公钥并验签（signature over hash）
    let pubkey: Option<Vec<u8>> = conn
        .query_row(
            "SELECT audit_public_key FROM devices WHERE id = ?1 AND tenant_id = ?2",
            params![signer_device_id, expected_tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(pubkey) = pubkey else {
        return Ok(IngestOutcome::Rejected("unknown_device".into()));
    };
    if pubkey.len() != 32 || env.signature.len() != 64 {
        return Ok(IngestOutcome::Rejected("bad_signature".into()));
    }
    if UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(&env.hash, &env.signature)
        .is_err()
    {
        return Ok(IngestOutcome::Rejected("bad_signature".into()));
    }

    // 检查设备链 seq / prev_hash
    let last: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT device_seq, hash FROM audit_events
             WHERE tenant_id = ?1 AND signer_device_id = ?2 AND device_seq IS NOT NULL
             ORDER BY device_seq DESC LIMIT 1",
            params![expected_tenant_id, signer_device_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (expected_seq, expected_prev) = match &last {
        None => (1i64, vec![0u8; 32]),
        Some((seq, hash)) => (seq + 1, hash.clone()),
    };
    let mut abnormal = 0i64;
    let seq = body.seq as i64;
    if seq < expected_seq {
        return Ok(IngestOutcome::Rejected("seq_gap".into()));
    }
    if seq != expected_seq {
        abnormal = 1;
    }
    if seq == expected_seq && body.prev_hash.as_slice() != expected_prev.as_slice() {
        return Ok(IngestOutcome::Rejected("chain_broken".into()));
    }

    let row_id = format_uuid(&body.event_id);

    let to_uuid = |b: &[u8; 16]| format_uuid(b);
    let scope_name: Option<String> = body
        .scope
        .and_then(|i| SCOPE_NAMES.get(i as usize).map(|(n, _)| (*n).to_string()));
    let actor_type = if body.agent_id.is_some() {
        "agent"
    } else if body.actor_user_id.is_some() {
        "user"
    } else {
        "device"
    };
    let ts = body.ts_ms as i64;
    let session_id = body.session_id.map(|v| v as i64);
    conn.execute(
        "INSERT INTO audit_events(
            id, tenant_id, ts, received_at, category, event_type, actor_type,
            actor_user_id, actor_device_id, agent_id, target_device_id, session_id, grant_id,
            scope, action, resource, result, risk, reason_code, detail_json,
            approval_id, permit_id, device_seq, prev_hash, hash, signature, signer_device_id, abnormal
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28)",
        params![
            row_id,
            expected_tenant_id,
            ts,
            now_ms(),
            body.category,
            body.event_type,
            actor_type,
            body.actor_user_id.map(|b| to_uuid(&b)),
            signer_device_id,
            body.agent_id,
            body.target_device_id.map(|b| to_uuid(&b)),
            session_id,
            body.grant_id.map(|b| to_uuid(&b)),
            scope_name,
            body.tool.or(body.action),
            body.resource,
            body.result,
            body.risk,
            body.reason_code,
            body.detail_json,
            body.approval_id.map(|b| to_uuid(&b)),
            body.permit_id.map(|b| to_uuid(&b)),
            seq,
            body.prev_hash.to_vec(),
            env.hash.to_vec(),
            env.signature.clone(),
            signer_device_id,
            abnormal,
        ],
    )?;
    Ok(IngestOutcome::Accepted)
}

/// 行 → JSON（管理 API 输出）。
pub fn row_to_json(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let detail_json: String = row.get("detail_json")?;
    let detail: Value = serde_json::from_str(&detail_json).unwrap_or(Value::Null);
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "ts": crate::ids::rfc3339(row.get::<_, i64>("ts")?),
        "receivedAt": crate::ids::rfc3339(row.get::<_, i64>("received_at")?),
        "category": row.get::<_, String>("category")?,
        "eventType": row.get::<_, String>("event_type")?,
        "actorType": row.get::<_, String>("actor_type")?,
        "actorUserId": row.get::<_, Option<String>>("actor_user_id")?,
        "actorDeviceId": row.get::<_, Option<String>>("actor_device_id")?,
        "agentId": row.get::<_, Option<String>>("agent_id")?,
        "targetDeviceId": row.get::<_, Option<String>>("target_device_id")?,
        "sessionId": row.get::<_, Option<i64>>("session_id")?,
        "grantId": row.get::<_, Option<String>>("grant_id")?,
        "scope": row.get::<_, Option<String>>("scope")?,
        "action": row.get::<_, Option<String>>("action")?,
        "resource": row.get::<_, Option<String>>("resource")?,
        "result": row.get::<_, String>("result")?,
        "risk": row.get::<_, String>("risk")?,
        "reasonCode": row.get::<_, Option<String>>("reason_code")?,
        "detail": detail,
        "approvalId": row.get::<_, Option<String>>("approval_id")?,
        "permitId": row.get::<_, Option<String>>("permit_id")?,
        "sourceIp": row.get::<_, Option<String>>("source_ip")?,
        "deviceSeq": row.get::<_, Option<i64>>("device_seq")?,
        "signerDeviceId": row.get::<_, Option<String>>("signer_device_id")?,
        "hash": hex(&row.get::<_, Vec<u8>>("hash")?),
        "prevHash": row.get::<_, Option<Vec<u8>>>("prev_hash")?.map(|b| hex(&b)),
        "signature": row.get::<_, Option<Vec<u8>>>("signature")?.map(|b| hex(&b)),
        "abnormal": row.get::<_, i64>("abnormal")? != 0,
    }))
}

/// 校验租户审计里端点事件签名/哈希/设备序号链。
pub fn verify_chain(conn: &Connection, tenant_id: &str) -> rusqlite::Result<(bool, u64, Option<i64>)> {
    // 说明：不存 body 原文，端点签名/哈希只能重验签名（hash 签名字段）与序号链；
    // hash 原文重算需客户端重传 body，这里验证签名针对 hash、以及每设备 prev_hash 链。
    let mut checked = 0u64;
    let mut per_device: std::collections::HashMap<String, (i64, Vec<u8>)> = std::collections::HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT seq, signer_device_id, device_seq, prev_hash, hash, signature, tenant_id
         FROM audit_events WHERE tenant_id = ?1 AND device_seq IS NOT NULL ORDER BY device_seq, seq",
    )?;
    let mut rows = stmt.query([tenant_id])?;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let signer: String = row.get(1)?;
        let device_seq: i64 = row.get(2)?;
        let prev_hash: Vec<u8> = row.get(3)?;
        let hash: Vec<u8> = row.get(4)?;
        let signature: Vec<u8> = row.get(5)?;
        let tenant: String = row.get(6)?;
        checked += 1;
        let pubkey: Option<Vec<u8>> = conn
            .query_row(
                "SELECT audit_public_key FROM devices WHERE id = ?1 AND tenant_id = ?2",
                params![signer, tenant],
                |r| r.get(0),
            )
            .optional()?;
        let Some(pubkey) = pubkey else {
            return Ok((false, checked, Some(seq)));
        };
        if pubkey.len() != 32
            || UnparsedPublicKey::new(&ED25519, &pubkey)
                .verify(&hash, &signature)
                .is_err()
        {
            return Ok((false, checked, Some(seq)));
        }
        match per_device.get(&signer) {
            None => {
                if device_seq != 1 || prev_hash.iter().any(|b| *b != 0) {
                    return Ok((false, checked, Some(seq)));
                }
            }
            Some((last_seq, last_hash)) => {
                if device_seq != last_seq + 1 || &prev_hash != last_hash {
                    return Ok((false, checked, Some(seq)));
                }
            }
        }
        per_device.insert(signer, (device_seq, hash));
    }
    Ok((true, checked, None))
}

pub fn parse_uuid_or_err(s: &str) -> Result<[u8; 16], String> {
    parse_uuid(s).ok_or_else(|| format!("invalid uuid: {s}"))
}

pub fn invalid(msg: &str) -> anyhow::Error {
    anyhow!(msg.to_string())
}

pub fn verify_device_pubkey_signature(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&signature::ED25519, pubkey)
        .verify(msg, sig)
        .is_ok()
}
