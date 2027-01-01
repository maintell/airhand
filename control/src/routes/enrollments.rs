//! 设备注册：无凭据挑战签名 → 提交 CSR → 管理端审批 → 设备轮询领取证书。

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State, rejection::JsonRejection};
use axum::http::StatusCode;
use axum::routing::{get, post};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use x509_parser::prelude::FromDer;

use super::{parse_json, request_ip};
use crate::AppState;
use crate::auth::{AdminAuth, record_admin_audit};
use crate::error::{ApiError, ApiResult};
use crate::ids::{b64, b64_decode, now_ms, random_bytes, rfc3339, uuid_v7};
use crate::pki::{csr_spki_der, verify_p256_spki};

const CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;
const ENROLLMENT_TTL_MS: i64 = 24 * 3600 * 1000;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/enrollments/challenge", post(challenge))
        .route("/api/v1/enrollments", get(list_enrollments).post(submit))
        .route("/api/v1/enrollments/{id}", get(get_enrollment))
        .route("/api/v1/enrollments/{id}/poll", post(poll))
        .route("/api/v1/enrollments/{id}/approve", post(approve))
        .route("/api/v1/enrollments/{id}/deny", post(deny))
}

fn default_tenant_id(conn: &rusqlite::Connection) -> Result<String, ApiError> {
    // 自动接入的 Guest 设备落在未分配租户（最早创建），手动审批注册默认归属真实租户
    conn.query_row(
        "SELECT id FROM tenants WHERE status='active' AND id <> ?1 ORDER BY created_at LIMIT 1",
        [crate::client_access::GUEST_TENANT_ID],
        |r| r.get(0),
    )
    .optional()?
    .ok_or_else(|| ApiError::conflict("conflict", "no active tenant"))
}

fn valid_device_class(c: &str) -> bool {
    matches!(c, "host" | "controller" | "web" | "agent")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChallengeBody {
    public_key_spki: String,
    audit_public_key: String,
    device_class: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    os_version: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    client_version: String,
    #[serde(default)]
    display_name: String,
}

async fn challenge(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    payload: Result<Json<ChallengeBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let body = parse_json(payload)?;
    if !valid_device_class(&body.device_class) {
        return Err(ApiError::validation("invalid deviceClass"));
    }
    let spki = b64_decode(&body.public_key_spki)
        .ok_or_else(|| ApiError::validation("publicKeySpki must be base64"))?;
    x509_parser::x509::SubjectPublicKeyInfo::from_der(&spki)
        .map_err(|_| ApiError::validation("publicKeySpki is not a valid SPKI"))?;
    let audit_key = b64_decode(&body.audit_public_key)
        .ok_or_else(|| ApiError::validation("auditPublicKey must be base64"))?;
    if audit_key.len() != 32 {
        return Err(ApiError::validation("auditPublicKey must be 32 bytes"));
    }
    let tenant_id = {
        let conn = state.db.lock();
        default_tenant_id(&conn)?
    };
    let _ = tenant_id;
    let id = uuid_v7();
    let nonce = random_bytes::<32>();
    let now = now_ms();
    let conn = state.db.lock();
    conn.execute(
        "INSERT INTO enrollment_challenges(id, nonce, device_public_key_spki, source_ip, created_at, expires_at)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            id,
            nonce.to_vec(),
            spki,
            request_ip(&headers),
            now,
            now + CHALLENGE_TTL_MS
        ],
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "challengeId": id,
            "nonce": b64(&nonce),
            "expiresAt": rfc3339(now + CHALLENGE_TTL_MS)
        })),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubmitBody {
    challenge_id: String,
    nonce: String,
    device_class: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    os_version: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    client_version: String,
    /// true：客户端自动接入（GuestUser），不需要管理员审批，立即签发设备证书并分配 6 位 ID
    #[serde(default)]
    auto_approve: bool,
    #[serde(default)]
    windows_build: String,
    #[serde(default)]
    network: Value,
    /// 物理网卡 MAC 列表（用于按硬件复用已有设备和 6 位 ID）
    #[serde(default)]
    macs: Vec<String>,
    #[serde(default)]
    identity: String,
    #[serde(default)]
    remark: String,
    public_key_spki: String,
    audit_public_key: String,
    csr_pem: String,
    ownership_proof: String,
}

async fn submit(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    payload: Result<Json<SubmitBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let body = parse_json(payload)?;
    if !valid_device_class(&body.device_class) {
        return Err(ApiError::validation("invalid deviceClass"));
    }
    let spki = b64_decode(&body.public_key_spki)
        .ok_or_else(|| ApiError::validation("publicKeySpki must be base64"))?;
    let audit_key = b64_decode(&body.audit_public_key)
        .ok_or_else(|| ApiError::validation("auditPublicKey must be base64"))?;
    if audit_key.len() != 32 {
        return Err(ApiError::validation("auditPublicKey must be 32 bytes"));
    }
    let nonce = b64_decode(&body.nonce)
        .ok_or_else(|| ApiError::validation("nonce must be base64"))?;
    let proof = b64_decode(&body.ownership_proof)
        .ok_or_else(|| ApiError::validation("ownershipProof must be base64"))?;
    let csr_spki = csr_spki_der(&body.csr_pem).map_err(|e| ApiError::validation(e.to_string()))?;
    if csr_spki != spki {
        return Err(ApiError::validation("CSR public key does not match publicKeySpki"));
    }
    let msg = format!("airhand-enroll-v1\n{}\n{}", body.challenge_id, b64(&nonce));
    verify_p256_spki(&spki, msg.as_bytes(), &proof)
        .map_err(|_| ApiError::validation("ownershipProof verification failed"))?;

    let now = now_ms();
    let enrollment_id = uuid_v7();
    let conn = state.db.lock();
    let macs = crate::client_access::collect_request_macs(&body.macs, &body.network);
    let existing = if body.auto_approve {
        crate::client_access::find_existing_device_for_enroll(
            &conn,
            &body.device_class,
            body.hostname.trim(),
            &macs,
            None,
        )?
    } else {
        None
    };
    let tenant_id = if let Some(d) = &existing {
        d.tenant_id.clone()
    } else if body.auto_approve {
        crate::client_access::ensure_guest_tenant(&conn)?;
        crate::client_access::GUEST_TENANT_ID.to_string()
    } else {
        default_tenant_id(&conn)?
    };
    let ch: Option<(Vec<u8>, Vec<u8>, Option<i64>, i64)> = conn
        .query_row(
            "SELECT nonce, device_public_key_spki, used_at, expires_at FROM enrollment_challenges WHERE id=?1",
            [&body.challenge_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((stored_nonce, stored_spki, used_at, expires_at)) = ch else {
        return Err(ApiError::validation("unknown challenge"));
    };
    if used_at.is_some() || expires_at <= now {
        return Err(ApiError::validation("challenge expired or already used"));
    }
    if stored_nonce != nonce || stored_spki != spki {
        return Err(ApiError::validation("challenge does not match request"));
    }
    // 每台服务器只允许接入一个 Web 控制台：同一台重新接入（按 MAC/主机名复用）放行，其它一律拒绝
    if body.device_class == "web"
        && crate::client_access::other_web_console_exists(
            &conn,
            existing.as_ref().map(|d| d.id.as_str()),
        )?
    {
        return Err(ApiError::conflict(
            "web_console_limit",
            "only one web console can be connected to this server",
        ));
    }
    conn.execute(
        "UPDATE enrollment_challenges SET used_at=?1 WHERE id=?2",
        params![now, body.challenge_id],
    )?;
    let macs_json = serde_json::to_string(&macs).unwrap_or_else(|_| "[]".into());
    conn.execute(
        "INSERT INTO device_enrollments(
            id, tenant_id, device_class, display_name, hostname, os, os_version, arch,
            client_version, public_key_spki, audit_public_key, csr_pem, challenge_id,
            source_ip, status, created_at, expires_at, macs_json
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,'pending',?15,?16,?17)",
        params![
            enrollment_id.clone(),
            tenant_id,
            body.device_class,
            body.display_name,
            body.hostname,
            body.os,
            body.os_version,
            body.arch,
            body.client_version,
            spki,
            audit_key,
            body.csr_pem,
            body.challenge_id,
            request_ip(&headers),
            now,
            now + ENROLLMENT_TTL_MS,
            macs_json
        ],
    )?;
    if body.auto_approve {
        // 自动接入的 GuestUser：已有相同物理网卡 MAC（或旧设备无 MAC 数据时同主机名 + 同设备类型）的活跃设备
        // 时复用原设备与 6 位 ID，只重新签发证书；没有才新建设备并分配新的全局唯一 6 位数字 ID。
        let network_json = serde_json::to_string(&body.network).unwrap_or_else(|_| "[]".into());
        let final_name = if body.display_name.trim().is_empty() {
            if body.hostname.trim().is_empty() { "未命名设备" } else { body.hostname.trim() }
        } else {
            body.display_name.trim()
        };
        if let Some(d) = existing {
            let issued = state
                .pki
                .issue_device_cert(&body.csr_pem, &d.tenant_id, &d.id)
                .map_err(|e| ApiError::validation(e.to_string()))?;
            let short_code = if d.short_code.trim().is_empty() {
                let code = crate::client_access::allocate_short_code(&conn)?;
                conn.execute("UPDATE devices SET short_code=?1 WHERE id=?2", params![code, d.id])?;
                code
            } else {
                d.short_code.clone()
            };
            conn.execute(
                "UPDATE devices SET
                    display_name = CASE WHEN display_name='' THEN ?1 ELSE display_name END,
                    hostname=?2, os=?3, os_version=?4, arch=?5, client_version=?6,
                    identity = CASE WHEN ?7 <> '' THEN ?7 ELSE identity END,
                    remark = CASE WHEN ?8 <> '' THEN ?8 ELSE remark END,
                    network_json=?9, macs_json=?10, windows_build=?11, short_code=?12,
                    public_key_spki=?13, audit_public_key=?14, cert_serial=?15,
                    cert_fingerprint_sha256=?16, cert_not_after=?17, updated_at=?18
                 WHERE id=?19",
                params![
                    final_name,
                    body.hostname.trim(),
                    body.os.trim(),
                    body.os_version.trim(),
                    body.arch.trim(),
                    body.client_version.trim(),
                    body.identity.trim(),
                    body.remark.trim(),
                    network_json,
                    macs_json,
                    body.windows_build.trim(),
                    short_code,
                    spki,
                    audit_key,
                    issued.serial,
                    issued.fingerprint_sha256,
                    issued.not_after_ms,
                    now,
                    d.id
                ],
            )?;
            conn.execute(
                "INSERT INTO device_certificates(serial, tenant_id, device_id, subject, cert_pem, fingerprint_sha256, not_before, not_after, status, created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'valid',?9)",
                params![
                    issued.serial,
                    d.tenant_id,
                    d.id,
                    format!("CN=airhand-device-{}", d.id),
                    issued.cert_pem,
                    issued.fingerprint_sha256,
                    issued.not_before_ms,
                    issued.not_after_ms,
                    now
                ],
            )?;
            let enroll_name = if d.display_name.trim().is_empty() { final_name.to_string() } else { d.display_name.clone() };
            conn.execute(
                "UPDATE device_enrollments SET status='approved', device_id=?1, display_name=?2,
                    reviewed_at=?3 WHERE id=?4",
                params![d.id, enroll_name, now, enrollment_id],
            )?;
            let _ = crate::meta::bump_trust_version(&conn)?;
            let role = crate::client_access::binding_for(&conn, &d.id)?
                .map(|b| b.role.as_str().to_string())
                .unwrap_or_else(|| "guest_user".to_string());
            return Ok((
                StatusCode::CREATED,
                Json(json!({
                    "enrollmentId": enrollment_id,
                    "deviceId": d.id,
                    "shortCode": short_code,
                    "status": "approved",
                    "role": role,
                    "reused": true,
                    "expiresAt": rfc3339(now + ENROLLMENT_TTL_MS),
                })),
            ));
        }
        // 没有匹配到已有设备：新建设备
        let device_id = uuid_v7();
        let issued = state
            .pki
            .issue_device_cert(&body.csr_pem, &tenant_id, &device_id)
            .map_err(|e| ApiError::validation(e.to_string()))?;
        let short_code = crate::client_access::allocate_short_code(&conn)?;
        conn.execute(
            "INSERT INTO devices(id, tenant_id, display_name, hostname, os, os_version, arch,
                client_version, device_class, management_mode, status, tags_json, identity, remark,
                network_json, macs_json, windows_build, short_code, public_key_spki, audit_public_key,
                cert_serial, cert_fingerprint_sha256, cert_not_after, approved_at, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'managed','active','[]',?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?21,?21)",
            params![
                device_id,
                tenant_id,
                final_name,
                body.hostname.trim(),
                body.os.trim(),
                body.os_version.trim(),
                body.arch.trim(),
                body.client_version.trim(),
                body.device_class,
                body.identity.trim(),
                body.remark.trim(),
                network_json,
                macs_json,
                body.windows_build.trim(),
                short_code,
                spki,
                audit_key,
                issued.serial,
                issued.fingerprint_sha256,
                issued.not_after_ms,
                now
            ],
        )?;
        conn.execute(
            "INSERT INTO device_certificates(serial, tenant_id, device_id, subject, cert_pem, fingerprint_sha256, not_before, not_after, status, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'valid',?9)",
            params![
                issued.serial,
                tenant_id,
                device_id,
                format!("CN=airhand-device-{device_id}"),
                issued.cert_pem,
                issued.fingerprint_sha256,
                issued.not_before_ms,
                issued.not_after_ms,
                now
            ],
        )?;
        conn.execute(
            "UPDATE device_enrollments SET status='approved', device_id=?1, display_name=?2,
                reviewed_at=?3 WHERE id=?4",
            params![device_id, final_name, now, enrollment_id],
        )?;
        let _ = crate::meta::bump_trust_version(&conn)?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({
                "enrollmentId": enrollment_id,
                "deviceId": device_id,
                "shortCode": short_code,
                "status": "approved",
                "role": "guest_user",
                "reused": false,
                "expiresAt": rfc3339(now + ENROLLMENT_TTL_MS),
            })),
        ));
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "enrollmentId": enrollment_id,
            "status": "pending",
            "expiresAt": rfc3339(now + ENROLLMENT_TTL_MS)
        })),
    ))
}

#[derive(Deserialize)]
struct PollBody {
    proof: String,
}

async fn poll(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    payload: Result<Json<PollBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let body = parse_json(payload)?;
    let proof = b64_decode(&body.proof)
        .ok_or_else(|| ApiError::validation("proof must be base64"))?;
    let conn = state.db.lock();
    let row: Option<(Vec<u8>, String, Option<String>, Option<i64>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT public_key_spki, status, device_id, expires_at, review_reason, tenant_id
             FROM device_enrollments WHERE id=?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((spki, status, device_id, expires_at, review_reason, tenant_id)) = row else {
        return Err(ApiError::not_found("enrollment not found"));
    };
    let msg = format!("airhand-enroll-poll-v1\n{id}");
    verify_p256_spki(&spki, msg.as_bytes(), &proof)
        .map_err(|_| ApiError::unauthorized("invalid poll proof"))?;

    if status == "pending" && expires_at.unwrap_or(0) <= now_ms() {
        conn.execute(
            "UPDATE device_enrollments SET status='expired' WHERE id=?1",
            [&id],
        )?;
        return Ok(Json(json!({"status": "expired"})));
    }
    match status.as_str() {
        "pending" => Ok(Json(json!({"status": "pending"}))),
        "denied" => Ok(Json(json!({"status": "denied", "reason": review_reason}))),
        "expired" => Ok(Json(json!({"status": "expired"}))),
        "approved" => {
            let Some(device_id) = device_id else {
                return Err(ApiError::internal("approved enrollment has no device"));
            };
            let cert: Option<String> = conn
                .query_row(
                    "SELECT cert_pem FROM device_certificates WHERE device_id=?1 AND status='valid' ORDER BY created_at DESC LIMIT 1",
                    [&device_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(certificate_pem) = cert else {
                return Err(ApiError::internal("approved device has no certificate"));
            };
            let trust_version = crate::meta::trust_version(&conn)?;
            let _ = tenant_id;
            let short_code: Option<String> = conn
                .query_row(
                    "SELECT short_code FROM devices WHERE id=?1",
                    [&device_id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten();
            Ok(Json(json!({
                "status": "approved",
                "deviceId": device_id,
                "shortCode": short_code,
                "certificatePem": certificate_pem,
                "deviceCaPem": state.pki.device_ca_cert_pem,
                "controlPlaneCaPem": state.pki.root_cert_pem,
                "trustBundleVersion": trust_version
            })))
        }
        _ => Err(ApiError::internal("unexpected enrollment status")),
    }
}

fn enrollment_json(conn: &rusqlite::Connection, row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let spki: Vec<u8> = row.get("public_key_spki")?;
    let audit_key: Vec<u8> = row.get("audit_public_key")?;
    let _ = conn;
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "deviceId": row.get::<_, Option<String>>("device_id")?,
        "deviceClass": row.get::<_, String>("device_class")?,
        "displayName": row.get::<_, String>("display_name")?,
        "hostname": row.get::<_, String>("hostname")?,
        "os": row.get::<_, String>("os")?,
        "osVersion": row.get::<_, String>("os_version")?,
        "arch": row.get::<_, String>("arch")?,
        "clientVersion": row.get::<_, String>("client_version")?,
        "publicKeyFingerprint": crate::ids::hex(&crate::ids::sha256(&spki))[..16].to_string(),
        "auditKeyFingerprint": crate::ids::hex(&crate::ids::sha256(&audit_key))[..16].to_string(),
        "sourceIp": row.get::<_, Option<String>>("source_ip")?,
        "status": row.get::<_, String>("status")?,
        "groupId": row.get::<_, Option<String>>("group_id")?,
        "ownerUserId": row.get::<_, Option<String>>("owner_user_id")?,
        "reviewedBy": row.get::<_, Option<String>>("reviewed_by")?,
        "reviewedAt": row.get::<_, Option<i64>>("reviewed_at")?.map(rfc3339),
        "reviewReason": row.get::<_, Option<String>>("review_reason")?,
        "createdAt": rfc3339(row.get::<_, i64>("created_at")?),
        "expiresAt": rfc3339(row.get::<_, i64>("expires_at")?),
    }))
}

async fn list_enrollments(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("enrollments.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare(
        "SELECT * FROM device_enrollments WHERE tenant_id=?1 ORDER BY created_at DESC, id",
    )?;
    let mut items = Vec::new();
    for row in stmt.query_map([&user.tenant_id], |r| enrollment_json(&conn, r))? {
        let item = row?;
        if let Some(status) = q.get("status")
            && item["status"] != status.as_str()
        {
            continue;
        }
        if let Some(class) = q.get("deviceClass")
            && item["deviceClass"] != class.as_str()
        {
            continue;
        }
        if let Some(qtext) = q.get("q") {
            let t = qtext.to_lowercase();
            let hay = format!(
                "{} {} {}",
                item["displayName"].as_str().unwrap_or(""),
                item["hostname"].as_str().unwrap_or(""),
                item["os"].as_str().unwrap_or("")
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

async fn get_enrollment(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("enrollments.read")?;
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT * FROM device_enrollments WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| enrollment_json(&conn, r),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("enrollment not found"))?;
    Ok(Json(row))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ApproveBody {
    display_name: Option<String>,
    device_class: Option<String>,
    group_id: Option<String>,
    owner_user_id: Option<String>,
    management_mode: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

async fn approve(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<ApproveBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    actor.require("enrollments.approve")?;
    let body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    let row: Option<(
        String, String, String, String, String, String, String, String, Vec<u8>, Vec<u8>, String, String, String,
    )> = conn
        .query_row(
            "SELECT tenant_id, device_class, display_name, hostname, os, os_version, arch,
                    client_version, public_key_spki, audit_public_key, csr_pem, status,
                    COALESCE(macs_json,'[]')
             FROM device_enrollments WHERE id=?1",
            [&id],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?,
                ))
            },
        )
        .optional()?;
    let Some((tenant_id, device_class, display_name, hostname, os, os_version, arch, client_version, spki, audit_key, csr_pem, status, macs_raw)) = row else {
        return Err(ApiError::not_found("enrollment not found"));
    };
    if tenant_id != actor.tenant_id {
        return Err(ApiError::not_found("enrollment not found"));
    }
    if status != "pending" {
        return Err(ApiError::conflict("conflict", format!("enrollment is {status}")));
    }
    let device_class = body.device_class.unwrap_or(device_class);
    if !valid_device_class(&device_class) {
        return Err(ApiError::validation("invalid deviceClass"));
    }
    let macs = crate::client_access::macs_from_json(&macs_raw);
    let existing = crate::client_access::find_existing_device_for_enroll(
        &conn,
        &device_class,
        hostname.trim(),
        &macs,
        Some(&tenant_id),
    )?;
    if device_class == "web"
        && crate::client_access::other_web_console_exists(
            &conn,
            existing.as_ref().map(|d| d.id.as_str()),
        )?
    {
        return Err(ApiError::conflict(
            "web_console_limit",
            "only one web console can be connected to this server",
        ));
    }
    if let Some(mode) = &body.management_mode
        && !matches!(mode.as_str(), "managed" | "byod")
    {
        return Err(ApiError::validation("invalid managementMode"));
    }
    if let Some(gid) = &body.group_id {
        let ok: Option<String> = conn
            .query_row(
                "SELECT id FROM device_groups WHERE id=?1 AND tenant_id=?2",
                params![gid, tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        if ok.is_none() {
            return Err(ApiError::validation("unknown device group"));
        }
    }
    if let Some(uid) = &body.owner_user_id {
        let ok: Option<String> = conn
            .query_row(
                "SELECT id FROM users WHERE id=?1 AND tenant_id=?2",
                params![uid, tenant_id],
                |r| r.get(0),
            )
            .optional()?;
        if ok.is_none() {
            return Err(ApiError::validation("unknown owner user"));
        }
    }
    let now = now_ms();
    let final_name = body
        .display_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| if display_name.is_empty() { hostname.clone() } else { display_name.clone() });
    let tags = body.tags.unwrap_or_default();
    let mode = body.management_mode.unwrap_or_else(|| "managed".into());
    let macs_json = serde_json::to_string(&macs).unwrap_or_else(|_| "[]".into());
    if let Some(d) = existing {
        let device_id = d.id;
        let issued = state
            .pki
            .issue_device_cert(&csr_pem, &tenant_id, &device_id)
            .map_err(|e| ApiError::validation(e.to_string()))?;
        let short_code = if d.short_code.trim().is_empty() {
            let code = crate::client_access::allocate_short_code(&conn)?;
            conn.execute("UPDATE devices SET short_code=?1 WHERE id=?2", params![code, device_id])?;
            code
        } else {
            d.short_code.clone()
        };
        conn.execute(
            "UPDATE devices SET display_name=?1, hostname=?2, os=?3, os_version=?4, arch=?5,
                client_version=?6, device_class=?7, management_mode=?8, group_id=?9, owner_user_id=?10,
                tags_json=?11, macs_json=COALESCE(?12, macs_json), short_code=?13,
                public_key_spki=?14, audit_public_key=?15, cert_serial=?16,
                cert_fingerprint_sha256=?17, cert_not_after=?18, approved_by=?19, approved_at=?20,
                updated_at=?20
             WHERE id=?21",
            params![
                final_name.trim(),
                hostname,
                os,
                os_version,
                arch,
                client_version,
                device_class,
                mode,
                body.group_id,
                body.owner_user_id,
                serde_json::to_string(&tags)?,
                macs_json,
                short_code,
                spki,
                audit_key,
                issued.serial,
                issued.fingerprint_sha256,
                issued.not_after_ms,
                actor.user_id,
                now,
                device_id
            ],
        )?;
        conn.execute(
            "INSERT INTO device_certificates(serial, tenant_id, device_id, subject, cert_pem, fingerprint_sha256, not_before, not_after, status, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'valid',?9)",
            params![
                issued.serial,
                tenant_id,
                device_id,
                format!("CN=airhand-device-{device_id}"),
                issued.cert_pem,
                issued.fingerprint_sha256,
                issued.not_before_ms,
                issued.not_after_ms,
                now
            ],
        )?;
        conn.execute(
            "UPDATE device_enrollments SET status='approved', device_id=?1, display_name=?2, device_class=?3,
                group_id=?4, owner_user_id=?5, reviewed_by=?6, reviewed_at=?7
             WHERE id=?8",
            params![
                device_id,
                final_name.trim(),
                device_class,
                body.group_id,
                body.owner_user_id,
                actor.user_id,
                now,
                id
            ],
        )?;
        let _ = crate::meta::bump_trust_version(&conn)?;
        record_admin_audit(&conn, &actor, "admin.enrollment_approved", Some(&id), "success", json!({"deviceId": device_id, "reused": true}))?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({
                "deviceId": device_id,
                "shortCode": short_code,
                "certificateSerial": issued.serial,
                "status": "approved",
                "reused": true
            })),
        ));
    }
    let device_id = uuid_v7();
    let issued = state
        .pki
        .issue_device_cert(&csr_pem, &tenant_id, &device_id)
        .map_err(|e| ApiError::validation(e.to_string()))?;
    let short_code = crate::client_access::allocate_short_code(&conn)?;
    conn.execute(
        "INSERT INTO devices(id, tenant_id, display_name, hostname, os, os_version, arch, client_version,
            device_class, management_mode, status, group_id, owner_user_id, tags_json, macs_json,
            short_code, public_key_spki, audit_public_key, cert_serial, cert_fingerprint_sha256, cert_not_after,
            approved_by, approved_at, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'active',?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?22,?22)",
        params![
            device_id,
            tenant_id,
            final_name.trim(),
            hostname,
            os,
            os_version,
            arch,
            client_version,
            device_class,
            mode,
            body.group_id,
            body.owner_user_id,
            serde_json::to_string(&tags)?,
            macs_json,
            short_code,
            spki,
            audit_key,
            issued.serial,
            issued.fingerprint_sha256,
            issued.not_after_ms,
            actor.user_id,
            now
        ],
    )?;
    conn.execute(
        "INSERT INTO device_certificates(serial, tenant_id, device_id, subject, cert_pem, fingerprint_sha256, not_before, not_after, status, created_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'valid',?9)",
        params![
            issued.serial,
            tenant_id,
            device_id,
            format!("CN=airhand-device-{device_id}"),
            issued.cert_pem,
            issued.fingerprint_sha256,
            issued.not_before_ms,
            issued.not_after_ms,
            now
        ],
    )?;
    conn.execute(
        "UPDATE device_enrollments SET status='approved', device_id=?1, display_name=?2, device_class=?3,
            group_id=?4, owner_user_id=?5, reviewed_by=?6, reviewed_at=?7
         WHERE id=?8",
        params![
            device_id,
            final_name.trim(),
            device_class,
            body.group_id,
            body.owner_user_id,
            actor.user_id,
            now,
            id
        ],
    )?;
    let _ = crate::meta::bump_trust_version(&conn)?;
    record_admin_audit(&conn, &actor, "admin.enrollment_approved", Some(&id), "success", json!({"deviceId": device_id, "reused": false}))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "deviceId": device_id,
            "shortCode": short_code,
            "certificateSerial": issued.serial,
            "status": "approved",
            "reused": false
        })),
    ))
}

#[derive(Deserialize, Default)]
struct DenyBody {
    reason: Option<String>,
}

async fn deny(
    State(state): State<Arc<AppState>>,
    AdminAuth(actor): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<DenyBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    actor.require("enrollments.approve")?;
    let body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    let status: Option<String> = conn
        .query_row(
            "SELECT status FROM device_enrollments WHERE id=?1 AND tenant_id=?2",
            params![id, actor.tenant_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(status) = status else {
        return Err(ApiError::not_found("enrollment not found"));
    };
    if status != "pending" {
        return Err(ApiError::conflict("conflict", format!("enrollment is {status}")));
    }
    let now = now_ms();
    conn.execute(
        "UPDATE device_enrollments SET status='denied', reviewed_by=?1, reviewed_at=?2, review_reason=?3 WHERE id=?4",
        params![actor.user_id, now, body.reason, id],
    )?;
    record_admin_audit(&conn, &actor, "admin.enrollment_denied", Some(&id), "success", json!({"reason": body.reason}))?;
    Ok(Json(json!({"id": id, "status": "denied"})))
}
