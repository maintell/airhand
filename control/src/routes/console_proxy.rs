//! 网页控制台同源反代：`/console/*` → 实例设置 `console.upstreamUrl`（内网 web-v11），
//! 支持普通 HTTP 与 WebSocket（`/console/ws`）；是否启用/目标地址实时读 `instance_settings`。

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use hyper::body::Body as _;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

use crate::AppState;
use crate::settings;

const MAX_BODY: usize = 16 * 1024 * 1024;

pub fn router() -> axum::Router<Arc<AppState>> {
    axum::Router::new()
        .route("/console", any(proxy))
        .route("/console/", any(proxy))
        .route("/console/{*path}", any(proxy))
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
}
