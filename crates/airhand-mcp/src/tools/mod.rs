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
pub fn str_list_prop(desc: &str) -> Value {
    json!({"type": "array", "items": {"type": "string"}, "description": desc})
}

/// 各模块的 `tools() -> Vec<ToolDef>` 汇总，顺序就是 `tools/list` 的顺序
pub fn registry() -> Vec<ToolDef> {
    let mut all = Vec::with_capacity(30);
    all.extend(peer::tools());
    all.extend(terminal::tools());
    all.extend(screen::tools());
    all.extend(input::tools());
    all.extend(clipboard::tools());
    all.extend(files::tools());
    all
}

pub fn find(name: &str) -> Option<ToolDef> {
    registry().into_iter().find(|t| t.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_all_30_tools_in_stable_order() {
        let names: Vec<&str> = registry().iter().map(|t| t.name).collect();
        assert_eq!(
            names,
            vec![
                "airhand_peer_list",
                "airhand_peer_connect",
                "airhand_peer_status",
                "airhand_peer_disconnect",
                "airhand_terminal_open",
                "airhand_terminal_write",
                "airhand_terminal_read",
                "airhand_terminal_resize",
                "airhand_terminal_close",
                "airhand_exec",
                "airhand_displays",
                "airhand_screenshot",
                "airhand_zoom",
                "airhand_cursor_position",
                "airhand_mouse_move",
                "airhand_mouse_click",
                "airhand_mouse_drag",
                "airhand_mouse_down",
                "airhand_mouse_up",
                "airhand_scroll",
                "airhand_key",
                "airhand_hold_key",
                "airhand_type_text",
                "airhand_release_all",
                "airhand_wait",
                "airhand_actions",
                "airhand_clipboard_get",
                "airhand_clipboard_set",
                "airhand_read_file",
                "airhand_write_file",
            ]
        );
        for t in registry() {
            let schema = (t.schema)();
            assert_eq!(schema["type"], "object", "{}", t.name);
            assert_eq!(schema["additionalProperties"], false, "{}", t.name);
            assert!(t.description.len() > 20, "{} description too short", t.name);
            assert!(schema["properties"].is_object(), "{}", t.name);
            if !matches!(t.name, "airhand_peer_list" | "airhand_peer_connect" | "airhand_wait") {
                assert_eq!(schema["properties"]["peer"]["type"], "string", "{}", t.name);
                assert_eq!(schema["required"][0], "peer", "{}", t.name);
            }
        }
        let click = (find("airhand_mouse_click").unwrap().schema)();
        assert_eq!(click["properties"]["modifiers"]["type"], "array");
        let drag = (find("airhand_mouse_drag").unwrap().schema)();
        assert_eq!(drag["properties"]["modifiers"]["type"], "array");
        assert_eq!(drag["properties"]["waypoints"]["type"], "array");
        let scroll = (find("airhand_scroll").unwrap().schema)();
        assert_eq!(scroll["properties"]["modifiers"]["type"], "array");
        let key = (find("airhand_key").unwrap().schema)();
        assert_eq!(key["properties"]["repeat"]["type"], "integer");
        let zoom = (find("airhand_zoom").unwrap().schema)();
        assert_eq!(zoom["required"], json!(["peer", "x", "y", "width", "height"]));
        let actions = (find("airhand_actions").unwrap().schema)();
        assert_eq!(actions["properties"]["steps"]["type"], "array");
        assert_eq!(actions["properties"]["steps"]["items"]["properties"]["action"]["type"], "string");
        assert_eq!(actions["required"], json!(["peer", "steps"]));
    }
}
