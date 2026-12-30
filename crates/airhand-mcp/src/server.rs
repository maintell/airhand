use std::sync::Arc;

use serde_json::{Value, json};

use crate::cancel::Cancel;
use crate::env::McpEnv;
use crate::peer::PeerManager;
use crate::protocol::{
    self, Era, MODERN_VERSION, RpcError, add_complete_if_modern, initialize_result,
};
use crate::tools::ToolDef;

pub struct McpServer {
    pub env: McpEnv,
    pub peers: Arc<PeerManager>,
    tools: Vec<ToolDef>,
}

impl McpServer {
    pub fn new(env: McpEnv) -> Arc<Self> {
        Self::with_tools(env, crate::tools::registry())
    }

    pub fn with_tools(env: McpEnv, tools: Vec<ToolDef>) -> Arc<Self> {
        let peers = Arc::new(PeerManager::new(&env));
        Arc::new(Self { env, peers, tools })
    }

    pub fn list_tools(&self) -> Value {
        json!({ "tools": self.tools.iter().map(ToolDef::descriptor).collect::<Vec<_>>() })
    }

    fn tool(&self, name: &str) -> Option<&ToolDef> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// 处理一条 JSON-RPC 请求，返回完整的 JSON-RPC 响应对象
    pub async fn request(&self, id: &Value, method: &str, params: &Value, era: Era, cancel: Cancel) -> Value {
        let outcome = self.dispatch(method, params, era, cancel).await;
        protocol::response(id, outcome)
    }

    async fn dispatch(&self, method: &str, params: &Value, era: Era, cancel: Cancel) -> Result<Value, RpcError> {
        match method {
            "initialize" => Ok(initialize_result(params.get("protocolVersion").and_then(Value::as_str), &self.env.version)),
            "ping" if era == Era::Legacy => Ok(json!({})),
            "server/discover" => {
                let mut r = json!({
                    "supportedVersions": [MODERN_VERSION],
                    "capabilities": { "tools": {} },
                    "instructions": "Control a paired Airhand peer: call airhand_peer_list / airhand_peer_connect first, then pass the returned peer handle to the other tools.",
                    "ttlMs": 3_600_000,
                    "cacheScope": "public"
                });
                protocol::add_complete(&mut r, &self.env.version);
                Ok(r)
            }
            "tools/list" => {
                let mut r = self.list_tools();
                if era == Era::Modern {
                    r["ttlMs"] = json!(3_600_000);
                    r["cacheScope"] = json!("public");
                }
                add_complete_if_modern(&mut r, era, &self.env.version);
                Ok(r)
            }
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).ok_or_else(|| RpcError::invalid_params("missing tool name"))?;
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let Some(tool) = self.tool(name) else {
                    return Err(RpcError::invalid_params(format!("Unknown tool: {name}")));
                };
                // 所有远程工具（有 peer 且映射到 agent.* scope）执行前必须拿到被控端校验过的 PermitToken
                let gate = match crate::peer::tool_scope(name) {
                    Some(scope) if args.get("peer").and_then(Value::as_str).is_some() => {
                        match self.peers.authorize_tool(name, scope, &args).await {
                            Ok(g) => g,
                            Err(e) => {
                                let mut result = json!({ "content": [{"type": "text", "text": e.text()}], "isError": true });
                                add_complete_if_modern(&mut result, era, &self.env.version);
                                return Ok(result);
                            }
                        }
                    }
                    _ => None,
                };
                let outcome = (tool.handler)(self.peers.clone(), args, cancel).await;
                if let Some((sid, scope_idx)) = gate {
                    self.peers.release_tool(sid, scope_idx).await;
                }
                let mut result = match outcome {
                    Ok(out) => json!({ "content": out.content() }),
                    Err(e) => json!({ "content": [{"type": "text", "text": e.text()}], "isError": true }),
                };
                add_complete_if_modern(&mut result, era, &self.env.version);
                Ok(result)
            }
            other => Err(RpcError::method_not_found(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{BoxFuture, ToolOutput, s_prop, schema_object};
    use crate::{ToolError, ToolResult};
    use serde_json::json;

    fn echo(_: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
        Box::pin(async move { Ok(ToolOutput::Json(json!({"echo": args}))) })
    }
    fn fail(_: Arc<PeerManager>, _: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
        Box::pin(async move { Err(ToolError::new("host_offline", "gone").hint("retry later")) })
    }
    fn test_tools() -> Vec<ToolDef> {
        vec![
            ToolDef {
                name: "airhand_echo",
                title: "Echo",
                description: "Echo the arguments back for tests.",
                read_only: true,
                destructive: false,
                open_world: false,
                schema: || schema_object(json!({"text": s_prop("text")}), &["text"]),
                handler: echo,
            },
            ToolDef {
                name: "airhand_fail",
                title: "Fail",
                description: "Always returns a tool error for tests.",
                read_only: true,
                destructive: false,
                open_world: false,
                schema: || schema_object(json!({}), &[]),
                handler: fail,
            },
        ]
    }
    fn test_env() -> McpEnv {
        McpEnv {
            link: Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "test".to_string(), "test".to_string()).unwrap()),
            identity: airhand_link::secure::Identity::generate(),
            devices: vec![],
            version: "0.5.8".into(),
            session_guard: None,
            token_watch: None,
        }
    }

    #[tokio::test]
    async fn tools_list_is_deterministic_and_described() {
        let s = McpServer::with_tools(test_env(), test_tools());
        let list = s.list_tools();
        assert_eq!(list["tools"][0]["name"], "airhand_echo");
        assert_eq!(list["tools"][0]["annotations"]["readOnlyHint"], true);
        assert_eq!(list["tools"][0]["inputSchema"]["additionalProperties"], false);
        assert_eq!(list["tools"][1]["name"], "airhand_fail");
        assert_eq!(s.list_tools(), list);
    }

    #[tokio::test]
    async fn tools_call_shapes_success_and_tool_errors() {
        let s = McpServer::with_tools(test_env(), test_tools());
        let ok = s
            .request(&json!(1), "tools/call", &json!({"name": "airhand_echo", "arguments": {"text": "hi"}}), Era::Legacy, Cancel::new())
            .await;
        assert_eq!(ok["result"]["content"][0]["type"], "text");
        assert_eq!(
            serde_json::from_str::<Value>(ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap()["echo"]["text"],
            "hi"
        );
        assert!(ok["result"].get("isError").is_none());

        let bad = s
            .request(&json!(2), "tools/call", &json!({"name": "airhand_fail", "arguments": {}}), Era::Legacy, Cancel::new())
            .await;
        assert_eq!(bad["result"]["isError"], true);
        let body: Value = serde_json::from_str(bad["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["code"], "host_offline");
        assert_eq!(body["hint"], "retry later");

        let unknown = s
            .request(&json!(3), "tools/call", &json!({"name": "nope", "arguments": {}}), Era::Legacy, Cancel::new())
            .await;
        assert_eq!(unknown["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn every_registered_tool_validates_missing_arguments() {
        let s = McpServer::new(test_env());
        let reg = crate::tools::registry();
        assert_eq!(reg.len(), 30);
        for tool in &reg {
            // 本地工具不需要 peer；wait 没有必需参数
            if matches!(tool.name, "airhand_peer_list" | "airhand_wait") {
                continue;
            }
            let r = s
                .request(
                    &json!(1),
                    "tools/call",
                    &json!({"name": tool.name, "arguments": {}}),
                    Era::Legacy,
                    Cancel::new(),
                )
                .await;
            assert!(r.get("error").is_none(), "{}: {r}", tool.name);
            assert_eq!(r["result"]["isError"], true, "{} should fail without args: {r}", tool.name);
            let text = r["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                text.contains("invalid_argument") || text.contains("invalid_device") || text.contains("invalid"),
                "{} should report an argument error: {text}",
                tool.name
            );
        }
        // peer_list 不依赖网络/设备也可工作
        let r = s
            .request(
                &json!(2),
                "tools/call",
                &json!({"name": "airhand_peer_list", "arguments": {}}),
                Era::Legacy,
                Cancel::new(),
            )
            .await;
        assert!(r["result"].get("isError").is_none(), "{r}");
    }

    static GATE_HANDLER_HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn gate_stub(_: Arc<PeerManager>, _: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
        GATE_HANDLER_HITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(ToolOutput::Json(json!({"ran": true}))) })
    }

    #[tokio::test]
    async fn every_remote_tool_must_pass_permit_gate_before_handler() {
        let mut tools = vec![ToolDef {
            name: "airhand_peer_list",
            title: "list",
            description: "local stub for gate test",
            read_only: true,
            destructive: false,
            open_world: false,
            schema: || schema_object(json!({}), &[]),
            handler: gate_stub,
        }];
        let mut remote = 0;
        for t in crate::tools::registry() {
            if crate::peer::tool_scope(t.name).is_some() {
                remote += 1;
                tools.push(ToolDef {
                    name: t.name,
                    title: t.title,
                    description: "remote stub for permit gate coverage",
                    read_only: true,
                    destructive: false,
                    open_world: false,
                    schema: || schema_object(json!({"peer": s_prop("peer")}), &["peer"]),
                    handler: gate_stub,
                });
            }
        }
        assert_eq!(remote, 25);
        let s = McpServer::with_tools(test_env(), tools);
        for t in crate::tools::registry() {
            if crate::peer::tool_scope(t.name).is_none() {
                continue;
            }
            // 用不存在的 peer：许可门禁应最先失败，处理器绝不能被调用
            let r = s
                .request(
                    &json!(1),
                    "tools/call",
                    &json!({"name": t.name, "arguments": {"peer": "deadbeef"}}),
                    Era::Legacy,
                    Cancel::new(),
                )
                .await;
            assert_eq!(r["result"]["isError"], true, "{} should be blocked: {r}", t.name);
            let body: Value = serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(body["code"], "peer_not_found", "{} should fail at permit gate: {r}", t.name);
        }
        // 本地工具不走许可门禁，处理器正常执行
        let r = s
            .request(
                &json!(2),
                "tools/call",
                &json!({"name": "airhand_peer_list", "arguments": {}}),
                Era::Legacy,
                Cancel::new(),
            )
            .await;
        assert!(r["result"].get("isError").is_none(), "{r}");
        assert_eq!(GATE_HANDLER_HITS.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn modern_requests_get_complete_results() {
        let s = McpServer::with_tools(test_env(), test_tools());
        let r = s
            .request(
                &json!(1),
                "tools/list",
                &json!({"_meta": {crate::protocol::META_VERSION: MODERN_VERSION}}),
                Era::Modern,
                Cancel::new(),
            )
            .await;
        assert_eq!(r["result"]["resultType"], "complete");
        assert_eq!(r["result"]["tools"][0]["name"], "airhand_echo");
        let d = s.request(&json!(2), "server/discover", &json!({}), Era::Modern, Cancel::new()).await;
        assert_eq!(d["result"]["supportedVersions"], json!([MODERN_VERSION]));
        assert_eq!(d["result"]["capabilities"], json!({"tools": {}}));
        let legacy = s.request(&json!(3), "tools/list", &json!({}), Era::Legacy, Cancel::new()).await;
        assert!(legacy["result"].get("resultType").is_none());
    }
}
