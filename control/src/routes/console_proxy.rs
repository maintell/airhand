//! 网页控制台同源反代：`/console/*` → 实例设置 `console.upstreamUrl`（内网 web-v11），
//! 支持普通 HTTP 与 WebSocket（`/console/ws`）；是否启用/目标地址实时读 `instance_settings`。
//!
//! 安全门禁：网页控制台只能从管理端发起。浏览器在管理端点“远程控制”时先调
//! `POST /api/v1/console/launch` 拿到一次性启动票据，打开 `/console/?ticket=...` 后
//! 由这里校验管理员登录会话、消费票据并下发 `airhand_console_session` Cookie；之后该页面
//! 的静态资源、API 和 WebSocket 都必须带这个有效会话。没有有效启动票据/会话时，
//! 页面请求被送回 `/admin/`，其余请求返回 401——不能直接登录或浏览控制台。

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use hyper::body::Body as _;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpStream;

use super::parse_json;
use crate::AppState;
use crate::auth::AdminAuth;
use crate::error::{ApiError, ApiResult};
use crate::ids::{format_uuid, hex, now_ms, parse_uuid, random_token, rfc3339, sha256, uuid_v7};
use crate::settings;

const MAX_BODY: usize = 16 * 1024 * 1024;
const CONSOLE_COOKIE: &str = "airhand_console_session";
/// 启动票据从管理端签发到浏览器打开页面的有效期（一次性）
const TICKET_TTL_MS: i64 = 60_000;
/// 控制台会话最长有效期（同时不超过绑定的管理员登录会话）
const CONSOLE_SESSION_TTL_MS: i64 = 8 * 3600 * 1000;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/console", any(proxy))
        .route("/console/", any(proxy))
        .route("/console/{*path}", any(proxy))
        .route("/api/v1/console/launch", post(launch_console))
}

fn hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

async fn collect_incoming(mut body: hyper::body::Incoming, limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Ok(data) = frame.into_data() {
            if buf.len() + data.len() > limit {
                return Err("body too large".into());
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(buf)
}

fn error(status: StatusCode, message: impl Into<String>) -> Response {
    let mut res = (status, message.into()).into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

/// 读取当前实例设置里的控制台配置：(enabled, upstreamUrl)。
fn console_settings(state: &AppState) -> (bool, String) {
    let conn = state.db.lock();
    let v = settings::instance_settings(&conn);
    (
        v["console"]["enabled"].as_bool().unwrap_or(false),
        v["console"]["upstreamUrl"].as_str().unwrap_or("").to_string(),
    )
}

/// `http://host:port[/base]` → (host, port, base_prefix)
fn parse_upstream(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse::<u16>().ok()?),
        _ => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, prefix))
}

/// 去掉 `/console` 前缀（保留查询串）。
fn upstream_path(original: &str, base_prefix: &str) -> String {
    let stripped = if let Some(rest) = original.strip_prefix("/console") {
        if rest.is_empty() {
            "/".to_string()
        } else if rest.starts_with('/') {
            rest.to_string()
        } else {
            // 例如 /consolews 不归这里（axum 路由也不会匹配），兜底原样
            original.to_string()
        }
    } else {
        original.to_string()
    };
    if base_prefix.is_empty() {
        stripped
    } else if stripped == "/" {
        format!("{base_prefix}/")
    } else {
        format!("{base_prefix}{stripped}")
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
        .next()
}

fn token_hash(token: &str) -> String {
    hex(&sha256(token.as_bytes()))
}

/// 管理端发起：校验权限与目标设备，生成一次性启动票据，返回只能由当前管理员会话兑换的入口地址。
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LaunchBody {
    #[serde(default)]
    device_id: Option<String>,
}

async fn launch_console(
    State(state): State<Arc<AppState>>,
    AdminAuth(user): AdminAuth,
    headers: HeaderMap,
    payload: Result<Json<LaunchBody>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    user.require("console.connect")?;
    let body = parse_json(payload).unwrap_or_default();
    let (enabled, upstream) = console_settings(&state);
    if !enabled {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "console_disabled",
            "web console is disabled",
        ));
    }
    if upstream.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "console_unavailable",
            "web console upstream is not configured",
        ));
    }
    let conn = state.db.lock();
    let device_id = match body.device_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let id = parse_uuid(raw)
                .map(|b| format_uuid(&b))
                .ok_or_else(|| ApiError::validation("invalid deviceId"))?;
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT device_class, status FROM devices WHERE id=?1",
                    [&id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((class, status)) = row else {
                return Err(ApiError::not_found("device not found"));
            };
            if status != "active" {
                return Err(ApiError::validation("device is not active"));
            }
            if !matches!(class.as_str(), "host" | "controller") {
                return Err(ApiError::validation("device is not a controllable device"));
            }
            Some(id)
        }
        None => None,
    };
    let now = now_ms();
    let _ = conn.execute(
        "DELETE FROM console_launch_tickets WHERE expires_at < ?1",
        params![now - 3600_000],
    );
    let token = random_token(32);
    let expires_at = now + TICKET_TTL_MS;
    conn.execute(
        "INSERT INTO console_launch_tickets(
            id, token_hash, admin_session_id, user_id, tenant_id, device_id, created_at, expires_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            uuid_v7(),
            token_hash(&token),
            user.session_id,
            user.user_id,
            user.tenant_id,
            device_id,
            now,
            expires_at
        ],
    )?;
    let mut url = format!("/console/?ticket={token}");
    if let Some(dev) = &device_id {
        url.push_str("&device=");
        url.push_str(dev);
    }
    let ip = crate::routes::request_ip(&headers);
    let ua = crate::routes::request_ua(&headers);
    crate::auth::record_admin_audit(
        &conn,
        &user,
        "admin.console_launch",
        device_id.as_deref(),
        "success",
        json!({"ip": ip, "userAgent": ua, "expiresAt": rfc3339(expires_at)}),
    )?;
    Ok(Json(json!({
        "url": url,
        "expiresAt": rfc3339(expires_at),
        "expiresIn": TICKET_TTL_MS / 1000,
    })))
}

fn console_unauthorized(is_page: bool, method: &Method) -> Response {
    if is_page && matches!(*method, Method::GET | Method::HEAD) {
        // 不允许直接打开/浏览控制台：送回管理端，由管理端的“远程控制”重新发起
        let mut res = StatusCode::FOUND.into_response();
        res.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_static("/admin/"));
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return res;
    }
    let mut res = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": {
                "code": "console_unauthorized",
                "message": "open the web console from the admin console"
            }
        })),
    )
        .into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

fn console_session_valid(state: &AppState, token: &str) -> bool {
    let now = now_ms();
    let conn = state.db.lock();
    conn.query_row(
        "SELECT 1 FROM console_sessions cs
         JOIN admin_sessions s ON s.id=cs.admin_session_id AND s.revoked_at IS NULL AND s.expires_at > ?2
         JOIN users u ON u.id=cs.user_id AND u.status='active'
         WHERE cs.token_hash=?1 AND cs.revoked_at IS NULL AND cs.expires_at > ?2",
        params![token_hash(token), now],
        |_| Ok::<(), rusqlite::Error>(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

/// 校验 `/console` 访问：带启动票据的首次页面请求兑换控制台会话；其余请求必须带有效控制台会话。
fn console_gate(state: &Arc<AppState>, req: &Request) -> Option<Response> {
    let path = req.uri().path();
    let is_page = path == "/console" || path == "/console/";
    let params: HashMap<String, String> = Query::<HashMap<String, String>>::try_from_uri(req.uri())
        .ok()
        .map(|q| q.0)
        .unwrap_or_default();
    if req.method() == Method::GET
        && is_page
        && let Some(ticket) = params.get("ticket").map(|s| s.trim()).filter(|s| !s.is_empty())
    {
        return Some(exchange_ticket(state, req, ticket, params.get("device").map(String::as_str)));
    }
    let Some(cookie) = cookie_value(req.headers(), CONSOLE_COOKIE) else {
        return Some(console_unauthorized(is_page, req.method()));
    };
    if !console_session_valid(state, &cookie) {
        return Some(console_unauthorized(is_page, req.method()));
    }
    None
}

fn exchange_ticket(
    state: &Arc<AppState>,
    req: &Request,
    ticket: &str,
    device_param: Option<&str>,
) -> Response {
    let deny = || {
        error(
            StatusCode::FORBIDDEN,
            "this console launch link is invalid, expired or was already used; open the web console again from the admin console",
        )
    };
    let Some(admin_cookie) = cookie_value(req.headers(), crate::auth::SESSION_COOKIE) else {
        return deny();
    };
    let admin_session_id = token_hash(&admin_cookie);
    let now = now_ms();
    let conn = state.db.lock();
    let row: Option<(String, String, Option<String>, i64, Option<i64>, String, String)> = conn
        .query_row(
            "SELECT id, admin_session_id, device_id, expires_at, consumed_at, user_id, tenant_id
             FROM console_launch_tickets WHERE token_hash=?1",
            [token_hash(ticket)],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
        .unwrap_or(None);
    let Some((ticket_id, ticket_session, device_id, expires_at, consumed_at, user_id, tenant_id)) = row
    else {
        return deny();
    };
    if consumed_at.is_some() || expires_at <= now || ticket_session != admin_session_id {
        return deny();
    }
    // 管理员登录会话必须仍然有效、用户仍处于启用状态
    let session_expires: Option<i64> = conn
        .query_row(
            "SELECT s.expires_at FROM admin_sessions s JOIN users u ON u.id=s.user_id
             WHERE s.id=?1 AND s.revoked_at IS NULL AND s.expires_at > ?2 AND u.status='active'",
            params![admin_session_id, now],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    let Some(session_expires) = session_expires else {
        return deny();
    };
    if let Some(bound) = &device_id
        && device_param != Some(bound.as_str())
    {
        return deny();
    }
    let changed = conn
        .execute(
            "UPDATE console_launch_tickets SET consumed_at=?1 WHERE id=?2 AND consumed_at IS NULL",
            params![now, ticket_id],
        )
        .unwrap_or(0);
    if changed != 1 {
        return deny();
    }
    let token = random_token(32);
    let expires = (now + CONSOLE_SESSION_TTL_MS).min(session_expires);
    let _ = conn.execute(
        "DELETE FROM console_sessions WHERE expires_at < ?1",
        params![now - 3600_000],
    );
    if let Err(e) = conn.execute(
        "INSERT INTO console_sessions(id, token_hash, admin_session_id, user_id, tenant_id, created_at, expires_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            uuid_v7(),
            token_hash(&token),
            admin_session_id,
            user_id,
            tenant_id,
            now,
            expires
        ],
    ) {
        return error(StatusCode::INTERNAL_SERVER_ERROR, format!("can't create console session: {e}"));
    }
    let mut location = "/console/".to_string();
    if let Some(dev) = &device_id {
        location.push_str("?device=");
        location.push_str(dev);
    }
    let max_age = ((expires - now) / 1000).max(1);
    let cookie = format!(
        "{CONSOLE_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/console; Max-Age={max_age}"
    );
    let mut res = StatusCode::SEE_OTHER.into_response();
    res.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&location).unwrap_or_else(|_| HeaderValue::from_static("/console/")),
    );
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static("airhand_console_session=; Path=/console; Max-Age=0")),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

async fn proxy(State(state): State<Arc<AppState>>, req: Request) -> Response {
    // 只反代浏览器控制台路径；web 内部 Agent 执行端点（/internal/*）不得经公网入口暴露
    if req.uri().path().starts_with("/console/internal") {
        return error(StatusCode::NOT_FOUND, "not found");
    }
    let (enabled, upstream) = console_settings(&state);
    if !enabled {
        return error(StatusCode::NOT_FOUND, "console is disabled");
    }
    let Some((host, port, base_prefix)) = parse_upstream(&upstream) else {
        return error(StatusCode::NOT_FOUND, "console upstream is not configured");
    };
    if let Some(resp) = console_gate(&state, &req) {
        return resp;
    }
    let is_ws = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_ws {
        proxy_ws(req, &host, port, &base_prefix).await
    } else {
        proxy_http(req, &host, port, &base_prefix).await
    }
}

fn forwarded_host(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

async fn proxy_http(req: Request, host: &str, port: u16, base_prefix: &str) -> Response {
    let (parts, body) = req.into_parts();
    let Ok(body) = to_bytes(body, MAX_BODY).await else {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    };
    let orig = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/console/".to_string());
    let path = upstream_path(&orig, base_prefix);
    let orig_host = forwarded_host(&parts.headers);

    let tcp = match TcpStream::connect((host, port)).await {
        Ok(t) => t,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("console upstream unreachable: {e}")),
    };
    let (mut sender, conn) = match http1::handshake(TokioIo::new(tcp)).await {
        Ok(v) => v,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("console handshake failed: {e}")),
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().method(parts.method.clone()).uri(path);
    for (name, value) in parts.headers.iter() {
        if name == header::HOST || hop_header(name) {
            continue;
        }
        builder = builder.header(name, value);
    }
    if let Some(h) = orig_host {
        builder = builder.header("x-forwarded-host", h);
    }
    builder = builder.header(header::HOST, format!("{host}:{port}"));
    builder = builder.header(header::CONNECTION, "close");
    let req = match builder.body(Body::from(body)) {
        Ok(r) => r,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("bad proxy request: {e}")),
    };
    let resp = match sender.send_request(req).await {
        Ok(r) => r,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("console request failed: {e}")),
    };
    let status = resp.status();
    let mut builder = Response::builder().status(status);
    for (name, value) in resp.headers() {
        if hop_header(name) || name == header::CONTENT_LENGTH {
            continue;
        }
        builder = builder.header(name, value);
    }
    let bytes = match collect_incoming(resp.into_body(), MAX_BODY * 8).await {
        Ok(b) => b,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("console response failed: {e}")),
    };
    match builder.body(Body::from(bytes)) {
        Ok(r) => r,
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, format!("bad proxy response: {e}")),
    }
}

async fn proxy_ws(mut req: Request, host: &str, port: u16, base_prefix: &str) -> Response {
    let orig = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/console/ws".to_string());
    let path = upstream_path(&orig, base_prefix);
    let headers = req.headers().clone();
    let orig_host = forwarded_host(&headers);
    let server_upgrade = hyper::upgrade::on(&mut req);

    let tcp = match TcpStream::connect((host, port)).await {
        Ok(t) => t,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("console upstream unreachable: {e}")),
    };
    let _ = tcp.set_nodelay(true);
    let (mut sender, conn) = match http1::handshake(TokioIo::new(tcp)).await {
        Ok(v) => v,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("console handshake failed: {e}")),
    };
    tokio::spawn(async move {
        // 客户端侧也必须 with_upgrades，否则 101 后 hyper 不会交出升级后的 IO（OnUpgrade 直接失败）
        let _ = conn.with_upgrades().await;
    });
    let mut builder = Request::builder()
        .method(axum::http::Method::GET)
        .uri(path)
        .header(header::HOST, format!("{host}:{port}"))
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket");
    for (name, value) in headers.iter() {
        if name == header::HOST || hop_header(name) || name == header::CONTENT_LENGTH {
            continue;
        }
        builder = builder.header(name, value);
    }
    if let Some(h) = orig_host {
        builder = builder.header("x-forwarded-host", h);
    }
    let out_req = match builder.body(Body::empty()) {
        Ok(r) => r,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("bad ws request: {e}")),
    };
    let mut resp = match sender.send_request(out_req).await {
        Ok(r) => r,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("console ws request failed: {e}")),
    };
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let status = resp.status();
        let mut builder = Response::builder().status(status);
        for (name, value) in resp.headers() {
            if hop_header(name) || name == header::CONTENT_LENGTH {
                continue;
            }
            builder = builder.header(name, value);
        }
        let bytes = collect_incoming(resp.into_body(), MAX_BODY).await.unwrap_or_default();
        return builder.body(Body::from(bytes)).unwrap_or_else(|_| error(status, "ws upgrade rejected"));
    }
    let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for (name, value) in resp.headers() {
        if name == header::CONTENT_LENGTH {
            continue;
        }
        builder = builder.header(name, value);
    }
    let client_upgrade = hyper::upgrade::on(&mut resp);
    tokio::spawn(async move {
        // 连接结束前别丢掉 sender（http1 客户端在 sender 全丢后可能关连接）
        let _sender = sender;
        match (server_upgrade.await, client_upgrade.await) {
            (Ok(server), Ok(client)) => {
                let mut a = TokioIo::new(server);
                let mut b = TokioIo::new(client);
                let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
            }
            (Err(e), _) => tracing::warn!(error = %e, "browser ws upgrade failed"),
            (_, Err(e)) => tracing::warn!(error = %e, "console ws upgrade failed"),
        }
    });
    builder
        .body(Body::empty())
        .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "bad ws response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_parsing_and_path_strip() {
        assert_eq!(parse_upstream("http://airhand-web-v11:8080"), Some(("airhand-web-v11".into(), 8080, "".into())));
        assert_eq!(parse_upstream("http://127.0.0.1:8080/"), Some(("127.0.0.1".into(), 8080, "".into())));
        assert_eq!(parse_upstream("http://h:9/base/"), Some(("h".into(), 9, "/base".into())));
        assert!(parse_upstream("https://h:9").is_none());
        assert_eq!(upstream_path("/console/", ""), "/");
        assert_eq!(upstream_path("/console/api/config?x=1", ""), "/api/config?x=1");
        assert_eq!(upstream_path("/console/ws", ""), "/ws");
        assert_eq!(upstream_path("/console", ""), "/");
        assert_eq!(upstream_path("/console/ws", "/base"), "/base/ws");
    }

    #[test]
    fn cookie_value_parses_only_matching_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; airhand_console_session=tok-1; b=2"));
        assert_eq!(cookie_value(&h, CONSOLE_COOKIE).as_deref(), Some("tok-1"));
        assert_eq!(cookie_value(&h, "missing"), None);
        let mut h2 = HeaderMap::new();
        h2.insert(header::COOKIE, HeaderValue::from_static("airhand_console_session_x=no; airhand_console_session=yes"));
        assert_eq!(cookie_value(&h2, CONSOLE_COOKIE).as_deref(), Some("yes"));
    }
}
