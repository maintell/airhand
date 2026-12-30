use std::sync::{Arc, RwLock};
use std::time::Duration;

use airhand_mcp::env::McpEnv;
use airhand_mcp::protocol::{META_VERSION, MODERN_VERSION};
use airhand_mcp::server::McpServer;
use airhand_mcp::tools::{BoxFuture, ToolDef, ToolOutput, schema_object, s_prop};
use airhand_mcp::ToolResult;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn env() -> McpEnv {
    McpEnv {
        link: Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "t".to_string(), "t".to_string()).unwrap()),
        identity: airhand_link::secure::Identity::generate(),
        devices: vec![],
        version: "0.5.8".into(),
        session_guard: None,
        token_watch: None,
    }
}
fn echo(_: Arc<airhand_mcp::peer::PeerManager>, args: Value, _: airhand_mcp::cancel::Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move { Ok(ToolOutput::Json(json!({"ok": args}))) })
}
fn tools() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "airhand_echo",
        title: "Echo",
        description: "Echo the arguments back for tests.",
        read_only: true,
        destructive: false,
        open_world: false,
        schema: || schema_object(json!({"text": s_prop("text")}), &["text"]),
        handler: echo,
    }]
}
async fn start() -> (std::net::SocketAddr, tokio::sync::watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let server = McpServer::with_tools(env(), tools());
    tokio::spawn(airhand_mcp::transport::http::serve(
        listener,
        server,
        Arc::new(RwLock::new(TOKEN.into())),
        rx,
    ));
    (addr, tx)
}
async fn raw(addr: std::net::SocketAddr, req: String) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await.unwrap().unwrap();
    let text = String::from_utf8(out).unwrap();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}
fn post(addr: std::net::SocketAddr, extra: &str, body: &Value) -> String {
    let b = body.to_string();
    format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
        b.len()
    )
}

#[tokio::test]
async fn legacy_initialize_and_tools_call_work() {
    let (addr, _stop) = start().await;
    let (st, body) = raw(
        addr,
        post(
            addr,
            "",
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    let (st, body) = raw(
        addr,
        post(
            addr,
            "",
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"airhand_echo","arguments":{"text":"hi"}}}),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"]["content"][0]["type"], "text");
}

#[tokio::test]
async fn modern_request_validates_headers() {
    let (addr, _stop) = start().await;
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"airhand_echo","arguments":{"text":"hi"},"_meta":{META_VERSION:MODERN_VERSION}}});
    let extra = format!("MCP-Protocol-Version: {MODERN_VERSION}\r\nMcp-Method: tools/call\r\nMcp-Name: airhand_echo\r\n");
    let (st, b) = raw(addr, post(addr, &extra, &body)).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["result"]["resultType"], "complete");
    // 缺 Mcp-Name
    let extra2 = format!("MCP-Protocol-Version: {MODERN_VERSION}\r\nMcp-Method: tools/call\r\n");
    let (st, b) = raw(addr, post(addr, &extra2, &body)).await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["error"]["code"], -32020);
}

#[tokio::test]
async fn rejects_bad_auth_origin_host_and_methods() {
    let (addr, _stop) = start().await;
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let ok = post(addr, "", &body);
    let no_auth = ok.replace(&format!("Authorization: Bearer {TOKEN}\r\n"), "");
    assert_eq!(raw(addr, no_auth).await.0, 401);
    let bad_auth = ok.replace(TOKEN, &"0".repeat(64));
    assert_eq!(raw(addr, bad_auth).await.0, 401);
    let with_origin = ok.replace("Content-Type:", "Origin: https://evil.example\r\nContent-Type:");
    assert_eq!(raw(addr, with_origin).await.0, 403);
    let bad_host = ok.replace(&format!("Host: {addr}"), "Host: evil.example");
    assert_eq!(raw(addr, bad_host).await.0, 403);
    let get = format!("GET /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n");
    assert_eq!(raw(addr, get).await.0, 405);
    let (st, _) = raw(
        addr,
        format!(
            "POST /other HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert_eq!(st, 404);
}
