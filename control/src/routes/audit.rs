//! 审计查询、导出、校验、锚点与 SIEM 出口管理。

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State, rejection::JsonRejection};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_json;
use crate::AppState;
use crate::auth::{AdminAuth, record_admin_audit};
use crate::error::{ApiError, ApiResult};
use crate::ids::{b64_decode, hex, now_ms, parse_rfc3339, rfc3339, sha256, uuid_v7};

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/api/v1/audit/events", get(list_events))
        .route("/api/v1/audit/events/{id}", get(get_event))
        .route("/api/v1/audit/exports", post(create_export))
        .route("/api/v1/audit/exports/{id}", get(get_export))
        .route("/api/v1/audit/exports/{id}/download", get(download_export))
        .route("/api/v1/audit/verify", post(verify))
        .route("/api/v1/audit/anchors", get(list_anchors))
        .route("/api/v1/audit/sinks", get(list_sinks).post(create_sink))
        .route(
            "/api/v1/audit/sinks/{id}",
            axum::routing::patch(patch_sink).delete(delete_sink),
        )
}

struct EventRow {
    seq: i64,
    value: Value,
}

fn load_events(
    conn: &rusqlite::Connection,
    tenant_id: &str,
    from: Option<i64>,
    to: Option<i64>,
) -> rusqlite::Result<Vec<EventRow>> {
    let mut stmt = conn.prepare("SELECT * FROM audit_events WHERE tenant_id=?1 ORDER BY seq DESC LIMIT 5000")?;
    let mut rows = stmt.query([tenant_id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get("seq")?;
        let ts: i64 = row.get("ts")?;
        if from.is_some_and(|f| ts < f) || to.is_some_and(|t| ts > t) {
            continue;
        }
        out.push(EventRow {
            seq,
            value: crate::audit::row_to_json(row)?,
        });
    }
    Ok(out)
}

async fn list_events(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("audit.read")?;
    let now = now_ms();
    let from = q
        .get("from")
        .and_then(|s| parse_rfc3339(s))
        .unwrap_or(now - 30 * 24 * 3600 * 1000);
    let to = q.get("to").and_then(|s| parse_rfc3339(s)).unwrap_or(now + 1000);
    let limit: usize = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(50).clamp(1, 200);
    let cursor: Option<i64> = q.get("cursor").and_then(|s| s.parse().ok());
    let conn = state.db.lock();
    let all = load_events(&conn, &user.tenant_id, Some(from), Some(to))?;
    let mut items = Vec::new();
    let mut next_cursor = None;
    let mut more = false;
    for row in all {
        if let Some(c) = cursor
            && row.seq >= c
        {
            continue;
        }
        let v = &row.value;
        let mut ok = true;
        for (param, field) in [
            ("category", "category"),
            ("eventType", "eventType"),
            ("actorUserId", "actorUserId"),
            ("actorDeviceId", "actorDeviceId"),
            ("targetDeviceId", "targetDeviceId"),
            ("result", "result"),
            ("risk", "risk"),
        ] {
            if let Some(want) = q.get(param)
                && v[field] != want.as_str()
            {
                ok = false;
                break;
            }
        }
        if ok
            && let Some(sid) = q.get("sessionId").and_then(|s| s.parse::<i64>().ok())
            && v["sessionId"].as_i64() != Some(sid)
        {
            ok = false;
        }
        if ok
            && let Some(qtext) = q.get("q")
        {
            let t = qtext.to_lowercase();
            if !v.to_string().to_lowercase().contains(&t) {
                ok = false;
            }
        }
        if !ok {
            continue;
        }
        if items.len() >= limit {
            more = true;
            break;
        }
        next_cursor = Some(row.seq);
        items.push(row.value);
    }
    Ok(Json(json!({
        "items": items,
        "nextCursor": if more { next_cursor.map(|s| s.to_string()) } else { None }
    })))
}

async fn get_event(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("audit.read")?;
    let conn = state.db.lock();
    let row = conn
        .query_row(
            "SELECT * FROM audit_events WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| crate::audit::row_to_json(r),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("audit event not found"))?;
    Ok(Json(row))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportBody {
    from: Option<String>,
    to: Option<String>,
    #[serde(default = "default_format")]
    format: String,
    filters: Option<Value>,
}

fn default_format() -> String {
    "jsonl".into()
}

async fn create_export(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<ExportBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("audit.export")?;
    user.require_step_up()?;
    let body = parse_json(payload)?;
    if !matches!(body.format.as_str(), "jsonl" | "csv") {
        return Err(ApiError::validation("format must be jsonl or csv"));
    }
    let now = now_ms();
    let from = body
        .from
        .as_deref()
        .and_then(parse_rfc3339)
        .unwrap_or(now - 30 * 24 * 3600 * 1000);
    let to = body.to.as_deref().and_then(parse_rfc3339).unwrap_or(now + 1000);
    let _ = &body.filters;
    let conn = state.db.lock();
    let events = load_events(&conn, &user.tenant_id, Some(from), Some(to))?;
    let export_id = uuid_v7();
    let mut content = String::new();
    if body.format == "jsonl" {
        for e in &events {
            content.push_str(&e.value.to_string());
            content.push('\n');
        }
    } else {
        content.push_str("seq,id,ts,tenantId,category,eventType,actorType,actorUserId,actorDeviceId,agentId,targetDeviceId,sessionId,grantId,scope,action,resource,result,risk,hash\n");
        for e in &events {
            let v = &e.value;
            let cols = [
                e.seq.to_string(),
                s(v, "id"),
                s(v, "ts"),
                s(v, "tenantId"),
                s(v, "category"),
                s(v, "eventType"),
                s(v, "actorType"),
                s(v, "actorUserId"),
                s(v, "actorDeviceId"),
                s(v, "agentId"),
                s(v, "targetDeviceId"),
                v["sessionId"].to_string(),
                s(v, "grantId"),
                s(v, "scope"),
                s(v, "action"),
                s(v, "resource"),
                s(v, "result"),
                s(v, "risk"),
                s(v, "hash"),
            ];
            let line: Vec<String> = cols.iter().map(|c| csv_escape(c)).collect();
            content.push_str(&line.join(","));
            content.push('\n');
        }
    }
    let sha = hex(&sha256(content.as_bytes()));
    let dir = state.config.data_dir.join("exports");
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::internal(format!("export dir: {e}")))?;
    let path = dir.join(format!("{export_id}.{}", body.format));
    std::fs::write(&path, content.as_bytes()).map_err(|e| ApiError::internal(format!("export write: {e}")))?;
    let size = content.len() as u64;
    record_admin_audit(
        &conn,
        &user,
        "admin.audit_exported",
        Some(&export_id),
        "success",
        json!({"format": body.format, "events": events.len(), "sha256": sha}),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "exportId": export_id,
            "status": "ready",
            "format": body.format,
            "sizeBytes": size,
            "sha256": sha,
            "downloadUrl": format!("/api/v1/audit/exports/{export_id}/download"),
            "anchorsIncluded": false
        })),
    ))
}

fn s(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn export_path(state: &AppState, id: &str) -> Option<(std::path::PathBuf, String)> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    let dir = state.config.data_dir.join("exports");
    for fmt in ["jsonl", "csv"] {
        let p = dir.join(format!("{id}.{fmt}"));
        if p.is_file() {
            return Some((p, fmt.to_string()));
        }
    }
    None
}

async fn get_export(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("audit.export")?;
    let (path, fmt) = export_path(&state, &id).ok_or_else(|| ApiError::not_found("export not found"))?;
    let bytes = std::fs::read(&path).map_err(|e| ApiError::internal(format!("read export: {e}")))?;
    Ok(Json(json!({
        "exportId": id,
        "status": "ready",
        "format": fmt,
        "sizeBytes": bytes.len() as u64,
        "sha256": hex(&sha256(&bytes)),
        "downloadUrl": format!("/api/v1/audit/exports/{id}/download"),
        "anchorsIncluded": false
    })))
}

async fn download_export(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    user.require("audit.export")?;
    let (path, fmt) = export_path(&state, &id).ok_or_else(|| ApiError::not_found("export not found"))?;
    let bytes = std::fs::read(&path).map_err(|e| ApiError::internal(format!("read export: {e}")))?;
    let sha = hex(&sha256(&bytes));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if fmt == "csv" { "text/csv; charset=utf-8" } else { "application/x-ndjson" }),
    );
    headers.insert("x-airhand-sha256", HeaderValue::from_str(&sha).unwrap());
    Ok((headers, Body::from(bytes)).into_response())
}

#[derive(Deserialize, Default)]
struct VerifyBody {
    from: Option<String>,
    to: Option<String>,
}

async fn verify(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<VerifyBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("audit.read")?;
    let _body = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    let (valid, checked, broken) = crate::audit::verify_chain(&conn, &user.tenant_id)?;
    Ok(Json(json!({
        "valid": valid,
        "checkedEvents": checked,
        "brokenAtSeq": broken
    })))
}

async fn list_anchors(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    user.require("audit.read")?;
    let from = q.get("from").and_then(|s| parse_rfc3339(s)).unwrap_or(0);
    let to = q.get("to").and_then(|s| parse_rfc3339(s)).unwrap_or(i64::MAX);
    let conn = state.db.lock();
    let mut stmt = conn.prepare(
        "SELECT id, period_start, period_end, first_seq, last_seq, last_hash, merkle_root, signature, signer_key_id, created_at
         FROM audit_anchors WHERE tenant_id=?1 AND period_start>=?2 AND period_end<=?3 ORDER BY period_start DESC LIMIT 200",
    )?;
    let items = stmt
        .query_map(params![user.tenant_id, from, to], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "periodStart": rfc3339(r.get::<_, i64>(1)?),
                "periodEnd": rfc3339(r.get::<_, i64>(2)?),
                "firstSeq": r.get::<_, i64>(3)?,
                "lastSeq": r.get::<_, i64>(4)?,
                "lastHash": hex(&r.get::<_, Vec<u8>>(5)?),
                "merkleRoot": hex(&r.get::<_, Vec<u8>>(6)?),
                "signature": hex(&r.get::<_, Vec<u8>>(7)?),
                "signerKeyId": r.get::<_, String>(8)?,
                "createdAt": rfc3339(r.get::<_, i64>(9)?),
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

// ───────────────────────────── SIEM sinks ─────────────────────────────

fn sink_json(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "tenantId": row.get::<_, String>("tenant_id")?,
        "name": row.get::<_, String>("name")?,
        "kind": row.get::<_, String>("kind")?,
        "endpoint": row.get::<_, String>("endpoint")?,
        "filter": serde_json::from_str::<Value>(&row.get::<_, String>("filter_json")?).unwrap_or_default(),
        "enabled": row.get::<_, i64>("enabled")? != 0,
        "createdAt": rfc3339(row.get::<_, i64>("created_at")?),
        "lastSuccessAt": row.get::<_, Option<i64>>("last_success_at")?.map(rfc3339),
        "lastError": row.get::<_, Option<String>>("last_error")?,
    }))
}

async fn list_sinks(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
) -> ApiResult<Json<Value>> {
    user.require("audit.read")?;
    let conn = state.db.lock();
    let mut stmt = conn.prepare("SELECT * FROM audit_sinks WHERE tenant_id=?1 ORDER BY name")?;
    let items = stmt
        .query_map([&user.tenant_id], sink_json)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({"items": items, "nextCursor": null})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SinkBody {
    name: String,
    kind: String,
    endpoint: String,
    secret: Option<String>,
    filter: Option<Value>,
    enabled: Option<bool>,
}

async fn create_sink(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    payload: Result<Json<SinkBody>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    user.require("audit.sinks.manage")?;
    let b = parse_json(payload)?;
    if b.name.trim().is_empty() || b.endpoint.trim().is_empty() {
        return Err(ApiError::validation("name and endpoint are required"));
    }
    if !matches!(b.kind.as_str(), "syslog" | "webhook" | "otlp") {
        return Err(ApiError::validation("invalid sink kind"));
    }
    let id = uuid_v7();
    let now = now_ms();
    let conn = state.db.lock();
    conn.execute(
        "INSERT INTO audit_sinks(id, tenant_id, name, kind, endpoint, secret_encrypted, filter_json, enabled, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",
        params![
            id,
            user.tenant_id,
            b.name.trim(),
            b.kind,
            b.endpoint.trim(),
            b.secret.map(|s| b64_decode(&s).unwrap_or_else(|| s.into_bytes())),
            b.filter.unwrap_or_else(|| json!({})).to_string(),
            b.enabled.unwrap_or(true) as i64,
            now
        ],
    )?;
    record_admin_audit(&conn, &user, "admin.audit_sink_created", Some(&id), "success", json!({"name": b.name, "kind": b.kind}))?;
    let row = conn.query_row("SELECT * FROM audit_sinks WHERE id=?1", [&id], sink_json)?;
    Ok((StatusCode::CREATED, Json(row)))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SinkPatch {
    name: Option<String>,
    endpoint: Option<String>,
    filter: Option<Value>,
    enabled: Option<bool>,
    secret: Option<String>,
}

async fn patch_sink(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
    payload: Result<Json<SinkPatch>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("audit.sinks.manage")?;
    let b = parse_json(payload).unwrap_or_default();
    let conn = state.db.lock();
    let existing: Option<(String, String, String, i64)> = conn
        .query_row(
            "SELECT name, endpoint, filter_json, enabled FROM audit_sinks WHERE id=?1 AND tenant_id=?2",
            params![id, user.tenant_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((name, endpoint, filter, enabled)) = existing else {
        return Err(ApiError::not_found("sink not found"));
    };
    conn.execute(
        "UPDATE audit_sinks SET name=?1, endpoint=?2, filter_json=?3, enabled=?4, updated_at=?5 WHERE id=?6",
        params![
            b.name.unwrap_or(name),
            b.endpoint.unwrap_or(endpoint),
            b.filter.map(|v| v.to_string()).unwrap_or(filter),
            b.enabled.map(|v| v as i64).unwrap_or(enabled),
            now_ms(),
            id
        ],
    )?;
    if let Some(secret) = b.secret {
        conn.execute(
            "UPDATE audit_sinks SET secret_encrypted=?1 WHERE id=?2",
            params![b64_decode(&secret).unwrap_or_else(|| secret.into_bytes()), id],
        )?;
    }
    record_admin_audit(&conn, &user, "admin.audit_sink_updated", Some(&id), "success", json!({}))?;
    let row = conn.query_row("SELECT * FROM audit_sinks WHERE id=?1", [&id], sink_json)?;
    Ok(Json(row))
}

async fn delete_sink(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    user.require("audit.sinks.manage")?;
    let conn = state.db.lock();
    let changed = conn.execute(
        "DELETE FROM audit_sinks WHERE id=?1 AND tenant_id=?2",
        params![id, user.tenant_id],
    )?;
    if changed == 0 {
        return Err(ApiError::not_found("sink not found"));
    }
    record_admin_audit(&conn, &user, "admin.audit_sink_deleted", Some(&id), "success", json!({}))?;
    Ok(Json(json!({"id": id, "deleted": true})))
}
