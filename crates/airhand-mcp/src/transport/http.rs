use std::convert::Infallible;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::protocol::{self, Era, RpcError};
use crate::server::McpServer;

pub const MAX_BODY: usize = 16 * 1024 * 1024;

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn check_host(host: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
}

pub fn bearer_ok(header: Option<&str>, token: &str) -> bool {
    let Some(v) = header else { return false };
    let Some(t) = v.strip_prefix("Bearer ") else { return false };
    ct_eq(t.as_bytes(), token.as_bytes())
}

fn reply(status: StatusCode, body: Option<Value>) -> Response<Full<Bytes>> {
    match body {
        Some(v) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(v.to_string())))
            .unwrap(),
        None => Response::builder().status(status).body(Full::new(Bytes::new())).unwrap(),
    }
}

fn unauthorized() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Bearer")
        .body(Full::new(Bytes::new()))
        .unwrap()
}

pub async fn serve(
    listener: TcpListener,
    server: Arc<McpServer>,
    token: Arc<RwLock<String>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    let (server, token) = (server.clone(), token.clone());
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let (server, token) = (server.clone(), token.clone());
                            async move { Ok::<_, Infallible>(handle(req, &server, &token, port).await) }
                        });
                        if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                            debug!(error = %e, "mcp http connection ended");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "mcp http accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

async fn handle(req: Request<Incoming>, server: &McpServer, token: &RwLock<String>, port: u16) -> Response<Full<Bytes>> {
    if req.headers().contains_key(ORIGIN) {
        return reply(StatusCode::FORBIDDEN, None);
    }
    let host_ok = req.headers().get(HOST).and_then(|v| v.to_str().ok()).is_some_and(|h| check_host(h, port));
    if !host_ok {
        return reply(StatusCode::FORBIDDEN, None);
    }
    let token_now = token.read().map(|t| t.clone()).unwrap_or_default();
    let auth = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    if !bearer_ok(auth, &token_now) {
        return unauthorized();
    }
    if req.uri().path() != "/mcp" {
        return reply(StatusCode::NOT_FOUND, None);
    }
    if req.method() != Method::POST {
        return reply(StatusCode::METHOD_NOT_ALLOWED, None);
    }
    // `into_body()` 会消耗请求，先把版本校验需要的头保存下来
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_ascii_lowercase(), s.to_owned())))
        .collect();
    let body = match Limited::new(req.into_body(), MAX_BODY).collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            let too_big = e.downcast_ref::<http_body_util::LengthLimitError>().is_some();
            let status = if too_big { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::BAD_REQUEST };
            return reply(status, None);
        }
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(None, &RpcError::parse_error(e)))),
    };
    let kind = match protocol::classify(&msg) {
        Ok(k) => k,
        Err(e) => return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(msg.get("id"), &e))),
    };
    let (id, method, params, is_request) = match kind {
        protocol::Kind::Request { id, method, params } => (Some(id.clone()), method.to_owned(), params.clone(), true),
        protocol::Kind::Notification { method, params } => (None, method.to_owned(), params.clone(), false),
    };
    let get_header = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    let header_version = get_header("mcp-protocol-version");
    let body_version = protocol::body_version(&params);
    let era = match protocol::detect_era(&method, header_version, body_version) {
        Ok(e) => e,
        Err(e) => return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(id.as_ref(), &e))),
    };
    if era == Era::Modern
        && let Err(e) = protocol::validate_modern_headers(get_header, &method, &params)
    {
        return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(id.as_ref(), &e)));
    }
    if !is_request {
        return reply(StatusCode::ACCEPTED, None);
    }
    let id = id.unwrap_or(Value::Null);
    let cancel = crate::cancel::Cancel::new();
    let response = server.request(&id, &method, &params, era, cancel).await;
    let modern_method_missing = era == Era::Modern
        && response.get("error").and_then(|e| e.get("code")).and_then(Value::as_i64) == Some(-32601);
    let status = if modern_method_missing { StatusCode::NOT_FOUND } else { StatusCode::OK };
    reply(status, Some(response))
}
