use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::cancel::Cancel;
use crate::protocol::{self, RpcError};
use crate::server::McpServer;

pub const MAX_LINE: usize = 16 * 1024 * 1024;

pub async fn serve<R, W>(mut reader: R, mut writer: W, server: Arc<McpServer>) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer_task = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if writer.write_all(b"\n").await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
    });

    let in_flight: Arc<Mutex<HashMap<String, Cancel>>> = Arc::default();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_LINE {
            break;
        }
        while matches!(buf.last(), Some(b'\r' | b'\n')) {
            buf.pop();
        }
        let text = match std::str::from_utf8(&buf) {
            Ok(t) => t.to_owned(),
            Err(_) => {
                let _ = tx.send(protocol::error_response(None, &RpcError::parse_error("invalid UTF-8")).to_string());
                continue;
            }
        };
        let msg: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.send(protocol::error_response(None, &RpcError::parse_error(e)).to_string());
                continue;
            }
        };
        let kind = match protocol::classify(&msg) {
            Ok(k) => k,
            Err(e) => {
                let id = msg.get("id");
                let _ = tx.send(protocol::error_response(id, &e).to_string());
                continue;
            }
        };
        match kind {
            protocol::Kind::Notification { method, params } => {
                if method == "notifications/cancelled"
                    && let Some(rid) = params.get("requestId")
                    && let Some(c) = in_flight.lock().unwrap().get(&rid.to_string())
                {
                    c.cancel();
                }
            }
            protocol::Kind::Request { id, method, params } => {
                let method = method.to_owned();
                let id = id.clone();
                let params = params.clone();
                let era = match protocol::detect_era(&method, None, protocol::body_version(&params)) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = tx.send(protocol::response(&id, Err(e)).to_string());
                        continue;
                    }
                };
                let cancel = Cancel::new();
                let key = id.to_string();
                in_flight.lock().unwrap().insert(key.clone(), cancel.clone());
                let (tx, server, map) = (tx.clone(), server.clone(), in_flight.clone());
                tokio::spawn(async move {
                    let response = server.request(&id, &method, &params, era, cancel).await;
                    map.lock().unwrap().remove(&key);
                    let _ = tx.send(response.to_string());
                });
            }
        }
    }
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::McpEnv;
    use crate::tools::{BoxFuture, ToolDef, ToolOutput, schema_object};
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};

    fn test_env() -> McpEnv {
        McpEnv {
            link: Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "t".to_string(), "t".to_string()).unwrap()),
            identity: airhand_link::secure::Identity::generate(),
            devices: vec![],
            version: "0.5.8".into(),
            session_guard: None,
            token_watch: None,
        }
    }
    fn slow(_: Arc<crate::peer::PeerManager>, _: Value, _: Cancel) -> BoxFuture<crate::ToolResult<ToolOutput>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(ToolOutput::Json(json!({"done": true})))
        })
    }
    fn tools() -> Vec<ToolDef> {
        vec![ToolDef {
            name: "airhand_slow",
            title: "Slow",
            description: "Slow tool for cancellation test",
            read_only: true,
            destructive: false,
            open_world: false,
            schema: || schema_object(json!({}), &[]),
            handler: slow,
        }]
    }

    #[tokio::test]
    async fn stdio_handles_initialize_list_and_cancel() {
        let server = McpServer::with_tools(test_env(), tools());
        let (mut input, server_read) = duplex(64 * 1024);
        let (server_write, mut client_out) = duplex(64 * 1024);
        let task = tokio::spawn(serve(BufReader::new(server_read), server_write, server));
        input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}\n")
            .await
            .unwrap();
        input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"airhand_slow\",\"arguments\":{}}}\n")
            .await
            .unwrap();
        input
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":2}}\n")
            .await
            .unwrap();
        let mut lines = BufReader::new(&mut client_out).lines();
        let first: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(first["id"], 1);
        assert_eq!(first["result"]["protocolVersion"], "2025-06-18");
        let second = tokio::time::timeout(Duration::from_secs(1), lines.next_line()).await.unwrap().unwrap().unwrap();
        let v: Value = serde_json::from_str(&second).unwrap();
        assert_eq!(v["id"], 2);
        drop(lines);
        drop(input);
        let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
    }

    #[tokio::test]
    async fn parse_error_has_null_id() {
        let server = McpServer::with_tools(test_env(), tools());
        let (mut input, server_read) = duplex(4096);
        let (server_write, mut client_out) = duplex(4096);
        let task = tokio::spawn(serve(BufReader::new(server_read), server_write, server));
        input.write_all(b"not json\n").await.unwrap();
        drop(input);
        let mut line = String::new();
        BufReader::new(&mut client_out).read_line(&mut line).await.unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["error"]["code"], -32700);
        assert!(v["id"].is_null());
        task.await.unwrap().unwrap();
    }
}
