//! 本地 MCP 的端到端测试：真实中转服务器 + 真实被控端（headless）+ MCP 工具调用。
//!
//! 先启动服务器（仓库根目录）：
//! `AIRHAND_CERT=target/e2e/cert.pem AIRHAND_KEY=target/e2e/key.pem cargo run -p airhand-server`
//! 再在 `client/src-tauri/` 下：
//! `cargo test --lib mcp_e2e -- --ignored --nocapture`

use std::time::Duration;

use airhand_mcp::cancel::Cancel;
use airhand_mcp::protocol::Era;
use airhand_mcp::server::McpServer;
use serde_json::{Value, json};

use crate::host::{HostCode, HostService};
use crate::status;

async fn wait_host(hub: &status::StatusHub) -> (u32, Option<String>) {
    let mut rx = hub.subscribe();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        {
            let st = rx.borrow_and_update();
            if let (airhand_link::ServerState::Connected, Some(code)) = (&st.host.server, st.host.code) {
                return (code, st.host.pairing.clone());
            }
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!left.is_zero(), "被控端未能注册");
        let _ = tokio::time::timeout(left, rx.changed()).await;
    }
}

async fn call(server: &McpServer, name: &str, args: Value) -> Value {
    let resp = server
        .request(
            &json!(1),
            "tools/call",
            &json!({"name": name, "arguments": args}),
            Era::Legacy,
            Cancel::new(),
        )
        .await;
    assert!(resp.get("error").is_none(), "protocol error from {name}: {resp}");
    let result = &resp["result"];
    let text = result["content"][0]["text"].as_str().expect("tool text content");
    if result["isError"] == json!(true) {
        panic!("tool {name} failed: {text}");
    }
    serde_json::from_str(text).unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn mcp_e2e_tools_roundtrip() {
    use base64::Engine as _;

    let _ = tracing_subscriber::fmt().with_env_filter("info,quinn=warn").try_init();
    let hub = status::new_hub();
    let _host = HostService::start(hub.clone(), HostCode::default());
    let (code, pairing) = wait_host(&hub).await;

    let env = airhand_mcp::McpEnv {
        link: crate::config::link(),
        identity: airhand_link::secure::Identity::generate(),
        devices: vec![],
        version: crate::config::VERSION.to_string(),
        session_guard: None,
    };
    let server = McpServer::new(env);

    let mut args = json!({"code": code.to_string()});
    if let Some(p) = pairing {
        args["pairing"] = json!(p);
    }
    let connected = call(&server, "airhand_peer_connect", args).await;
    let peer = connected["peer"].as_str().expect("peer handle").to_owned();
    println!("connected: {connected}");

    // exec
    let r = call(&server, "airhand_exec", json!({"peer": peer, "command": "echo airhand-mcp-ok"})).await;
    assert!(r["output"].as_str().unwrap().contains("airhand-mcp-ok"), "{r}");
    assert_eq!(r["exit_code"], 0, "{r}");

    // screenshot（真实桌面采集 + H.264 关键帧解码 + PNG）
    let resp = server
        .request(
            &json!(2),
            "tools/call",
            &json!({"name": "airhand_screenshot", "arguments": {"peer": peer}}),
            Era::Legacy,
            Cancel::new(),
        )
        .await;
    assert!(resp.get("error").is_none(), "{resp}");
    let content = resp["result"]["content"].as_array().expect("screenshot content");
    assert_eq!(resp["result"]["isError"], Value::Null, "{resp}");
    assert_eq!(content[1]["type"], "image", "{resp}");
    let png = base64::engine::general_purpose::STANDARD
        .decode(content[1]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    let meta: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert!(meta["width"].as_u64().unwrap() > 0 && meta["height"].as_u64().unwrap() > 0, "{meta}");

    // 键鼠输入
    let c = call(&server, "airhand_mouse_click", json!({"peer": peer, "x": 5, "y": 5})).await;
    assert_eq!(c["ok"], true);
    let k = call(&server, "airhand_key", json!({"peer": peer, "combo": "shift"})).await;
    assert_eq!(k["ok"], true);

    // 文件往返
    let path = std::env::temp_dir().join(format!("airhand-mcp-e2e-{}.txt", std::process::id()));
    let path_str = path.to_string_lossy().to_string();
    let w = call(&server, "airhand_write_file", json!({"peer": peer, "path": path_str, "content": "hello-mcp"})).await;
    assert_eq!(w["bytes_written"], 9, "{w}");
    let r = call(&server, "airhand_read_file", json!({"peer": peer, "path": path_str})).await;
    assert_eq!(r["encoding"], "utf8", "{r}");
    assert_eq!(r["text"], "hello-mcp", "{r}");
    let _ = std::fs::remove_file(&path);

    let d = call(&server, "airhand_peer_disconnect", json!({"peer": peer})).await;
    assert_eq!(d["ok"], true);
}
