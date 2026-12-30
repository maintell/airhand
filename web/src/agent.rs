//! 服务端远程操作 Agent 工具执行（供控制面工作台内部调用）：
//! 复用 `airhand-mcp` 的工具定义与会话（ControllerService + PermitToken 握手），但控制器身份是本 web 控制台设备。
//! 仅监听容器内网 HTTP，外部不可达（控制面 `/console/*` 反代已封堵 `/console/internal/*`）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use airhand_link::LinkConfig;
use airhand_link::secure::Identity;
use airhand_mcp::args::Args;
use airhand_mcp::cancel::Cancel;
use airhand_mcp::env::{McpDevice, McpEnv};
use airhand_mcp::peer::{Peer, PeerManager, tool_scope};
use airhand_mcp::tools::ToolOutput;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::v11::{V11App, decode_uuid};

const TASK_IDLE: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
pub struct AgentRuntime {
    tasks: Mutex<HashMap<String, Arc<TaskEntry>>>,
}

struct TaskEntry {
    manager: Arc<PeerManager>,
    peer: Mutex<Option<Arc<Peer>>>,
    last_used: StdMutex<Instant>,
}

impl TaskEntry {
    fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
    fn idle(&self) -> Duration {
        self.last_used.lock().unwrap().elapsed()
    }
}

fn json_error(status: StatusCode, code: &str, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"ok": false, "code": code, "error": message.into()})),
    )
}

/// 列出可给 Agent 工作台使用的远程工具（来自 `airhand-mcp` 注册表，排除 peer 管理/本地等待工具）。
pub async fn tools() -> Json<Value> {
    let list: Vec<Value> = airhand_mcp::tools::registry()
        .into_iter()
        .filter(|t| tool_scope(t.name).is_some())
        .map(|t| {
            let mut d = t.descriptor();
            // peer 句柄由运行时自动注入，不需要（也不应）让模型填写
            if let Some(props) = d["inputSchema"]["properties"].as_object_mut() {
                props.remove("peer");
            }
            if let Some(req) = d["inputSchema"]["required"].as_array_mut() {
                req.retain(|v| v.as_str() != Some("peer"));
            }
            d["readOnly"] = json!(t.read_only);
            d
        })
        .collect();
    Json(json!({"tools": list}))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExecuteBody {
    task_id: String,
    device_id: String,
    tool: String,
    #[serde(default)]
    arguments: Value,
    cookie: String,
}

fn tool_error_json(e: &airhand_mcp::ToolError) -> Value {
    json!({"ok": false, "code": e.code, "error": e.message, "hint": e.hint})
}

async fn build_task(app: &V11App, _cookie: &str, device_id: &str) -> Result<Arc<TaskEntry>, (StatusCode, Json<Value>)> {
    let auth = app
        .client_session_token()
        .await
        .map_err(|resp| {
            json_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                format!("client session token failed ({})", resp.status()),
            )
        })?;
    let rt = app.runtime().await;
    let rt_device = decode_uuid(&app.cfg.device_id)
        .ok_or_else(|| json_error(StatusCode::INTERNAL_SERVER_ERROR, "bad_config", "device.json deviceId invalid"))?;
    let cert_pem = app.cert_pem.read().await.clone();
    let key_pem = app.key_pem.read().await.clone();
    let cfg = LinkConfig::new(
        rt.relay_endpoint.clone(),
        &rt.relay_fingerprint,
        app.cfg.name.clone().unwrap_or_else(|| "Airhand Web".into()),
        format!("{} (agent runtime)", std::env::consts::OS),
    )
    .map_err(|e| json_error(StatusCode::BAD_GATEWAY, "config_error", format!("{e:#}")))?
    .with_auth(auth.tenant_id, rt_device, Some(auth.token.clone()), rt.grant_public_key)
    .with_client_cert(cert_pem, key_pem)
    .with_device_ca(rt.device_ca_pem.clone());
    let env = McpEnv {
        link: Arc::new(cfg),
        identity: Identity::generate(),
        devices: vec![McpDevice {
            device_id: device_id.to_string(),
            display_name: "agent target".into(),
            os: String::new(),
            online: true,
        }],
        version: env!("CARGO_PKG_VERSION").into(),
        session_guard: None,
        token_watch: None,
    };
    Ok(Arc::new(TaskEntry {
        manager: Arc::new(PeerManager::new(&env)),
        peer: Mutex::new(None),
        last_used: StdMutex::new(Instant::now()),
    }))
}

pub async fn execute(
    State(app): State<Arc<V11App>>,
    Json(body): Json<ExecuteBody>,
) -> (StatusCode, Json<Value>) {
    if body.task_id.is_empty() || body.task_id.len() > 128 || decode_uuid(&body.device_id).is_none() {
        return json_error(StatusCode::BAD_REQUEST, "invalid_argument", "invalid taskId or deviceId");
    }
    let def = airhand_mcp::tools::registry().into_iter().find(|t| t.name == body.tool);
    let Some(def) = def else {
        return json_error(StatusCode::BAD_REQUEST, "unknown_tool", format!("unknown tool {}", body.tool));
    };
    let Some(scope) = tool_scope(def.name) else {
        return json_error(StatusCode::BAD_REQUEST, "unsupported_tool", "tool is not a remote agent tool");
    };
    // 清理过期的任务会话
    {
        let mut tasks = app.agent.tasks.lock().await;
        let expired: Vec<Arc<TaskEntry>> = tasks
            .iter()
            .filter(|(_, t)| t.idle() >= TASK_IDLE)
            .map(|(_, t)| t.clone())
            .collect();
        tasks.retain(|_, t| t.idle() < TASK_IDLE);
        for t in expired {
            t.manager.disconnect_all();
        }
    }
    let entry = {
        let existing = app.agent.tasks.lock().await.get(&body.task_id).cloned();
        match existing {
            Some(e) => e,
            None => {
                let e = match build_task(&app, &body.cookie, &body.device_id).await {
                    Ok(e) => e,
                    Err(resp) => return resp,
                };
                let mut tasks = app.agent.tasks.lock().await;
                tasks.entry(body.task_id.clone()).or_insert_with(|| e).clone()
            }
        }
    };
    entry.touch();
    let peer = {
        let mut slot = entry.peer.lock().await;
        if let Some(p) = slot.as_ref() {
            p.clone()
        } else {
            let args = match Args::new(json!({"device": body.device_id})) {
                Ok(a) => a,
                Err(e) => return (StatusCode::OK, Json(tool_error_json(&e))),
            };
            match entry.manager.connect(&args).await {
                Ok(p) => {
                    *slot = Some(p.clone());
                    p
                }
                Err(e) => return (StatusCode::OK, Json(tool_error_json(&e))),
            }
        }
    };
    let mut args_val = if body.arguments.is_object() {
        body.arguments.clone()
    } else {
        json!({})
    };
    args_val["peer"] = json!(peer.handle);
    let args = match Args::new(args_val) {
        Ok(a) => a,
        Err(e) => return (StatusCode::OK, Json(tool_error_json(&e))),
    };
    let gate = match entry.manager.authorize_tool(def.name, scope, args.raw()).await {
        Ok(g) => g,
        Err(e) => return (StatusCode::OK, Json(tool_error_json(&e))),
    };
    let out = (def.handler)(entry.manager.clone(), args.raw().clone(), Cancel::new()).await;
    if let Some((sid, idx)) = gate {
        entry.manager.release_tool(sid, idx).await;
    }
    entry.touch();
    let value = match out {
        Ok(ToolOutput::Json(v)) => json!({"ok": true, "kind": "json", "result": v}),
        Ok(ToolOutput::Image { meta, png }) => json!({
            "ok": true,
            "kind": "image",
            "meta": meta,
            "imageBase64": base64::engine::general_purpose::STANDARD.encode(&png),
        }),
        Err(e) => tool_error_json(&e),
    };
    (StatusCode::OK, Json(value))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CloseBody {
    task_id: String,
}

pub async fn close(State(app): State<Arc<V11App>>, Json(body): Json<CloseBody>) -> Json<Value> {
    let removed = app.agent.tasks.lock().await.remove(&body.task_id);
    if let Some(entry) = removed {
        entry.manager.disconnect_all();
    }
    Json(json!({"ok": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tools_list_contains_only_remote_tools() {
        let Json(v) = tools().await;
        let arr = v["tools"].as_array().unwrap();
        assert_eq!(arr.len(), 25);
        let names: Vec<&str> = arr.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"airhand_screenshot"));
        assert!(names.contains(&"airhand_exec"));
        assert!(!names.contains(&"airhand_peer_connect"));
        assert!(!names.contains(&"airhand_wait"));
        let shot = arr.iter().find(|t| t["name"] == "airhand_screenshot").unwrap();
        assert!(shot["inputSchema"]["properties"]["peer"].is_null());
        let required = shot["inputSchema"]["required"].as_array().cloned().unwrap_or_default();
        assert!(required.is_empty(), "{required:?}");
    }
}
