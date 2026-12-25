use std::sync::Arc;

use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::PeerManager;
use crate::tools::{BoxFuture, ToolDef, ToolOutput, i_prop, s_prop, schema_object};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_clipboard_get",
            title: "Read the peer clipboard text",
            description: "Return the latest clipboard text observed from the peer in this peer's desktop session (Airhand pushes changes made on the host). wait_ms waits for the next change. Read-only.",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "wait_ms": i_prop("Wait up to this many ms for a clipboard change, 0..5000 (default 0)")
                    }),
                    &["peer"],
                )
            },
            handler: get,
        },
        ToolDef {
            name: "airhand_clipboard_set",
            title: "Set the peer clipboard text",
            description: "Replace the peer's clipboard with the given text (UTF-8, at most 1 MiB).",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({"peer": s_prop("Peer handle"), "text": s_prop("Clipboard text (UTF-8, max 1 MiB)")}),
                    &["peer", "text"],
                )
            },
            handler: set,
        },
    ]
}

fn get(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let d = peers.ensure_desktop(&peer).await?;
        let (text, changed) = d.wait_clipboard(a.u64_or("wait_ms", 0)?).await;
        Ok(ToolOutput::json(json!({"text": text, "changed": changed})))
    })
}

fn set(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let text = a.str("text")?;
        if text.len() > 1024 * 1024 {
            return Err(ToolError::invalid("clipboard text is limited to 1 MiB"));
        }
        let d = peers.ensure_desktop(&peer).await?;
        d.set_clipboard(text.to_string())?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}
