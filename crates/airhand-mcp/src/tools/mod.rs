pub mod clipboard;
pub mod files;
pub mod input;
pub mod peer;
pub mod screen;
pub mod terminal;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::cancel::Cancel;
use crate::peer::PeerManager;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub type Handler = fn(Arc<PeerManager>, Value, Cancel) -> BoxFuture<crate::ToolResult<ToolOutput>>;

#[derive(Debug, Clone)]
pub enum ToolOutput {
    Json(Value),
    Image { meta: Value, png: Vec<u8> },
}

impl ToolOutput {
    pub fn json(v: Value) -> Self {
        Self::Json(v)
    }
    pub fn content(&self) -> Value {
        match self {
            ToolOutput::Json(v) => json!([{"type": "text", "text": v.to_string()}]),
            ToolOutput::Image { meta, png } => json!([
                {"type": "text", "text": meta.to_string()},
                {"type": "image", "mimeType": "image/png", "data": STANDARD.encode(png)}
            ]),
        }
    }
}

pub struct ToolDef {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub read_only: bool,
    pub destructive: bool,
    pub open_world: bool,
    pub schema: fn() -> Value,
    pub handler: Handler,
}

impl ToolDef {
    pub fn descriptor(&self) -> Value {
        json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": (self.schema)(),
            "annotations": {
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "openWorldHint": self.open_world
            }
        })
    }
}

pub fn schema_object(props: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false
    })
}
pub fn s_prop(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}
pub fn i_prop(desc: &str) -> Value {
    json!({"type": "integer", "description": desc})
}
pub fn n_prop(desc: &str) -> Value {
    json!({"type": "number", "description": desc})
}
pub fn b_prop(desc: &str) -> Value {
    json!({"type": "boolean", "description": desc})
}

/// 各模块的 `tools() -> Vec<ToolDef>` 汇总，顺序就是 `tools/list` 的顺序
pub fn registry() -> Vec<ToolDef> {
    Vec::new()
}

pub fn find(name: &str) -> Option<ToolDef> {
    registry().into_iter().find(|t| t.name == name)
}
