use std::sync::Arc;

use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::ToolResult;
use crate::peer::PeerManager;
use crate::tools::{BoxFuture, ToolDef, ToolOutput, i_prop, s_prop, schema_object};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_displays",
            title: "List the peer's displays",
            description: "List displays on the peer (index, name, native pixel size, primary). Opens the desktop session on first use. Read-only.",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || schema_object(json!({"peer": s_prop("Peer handle")}), &["peer"]),
            handler: displays,
        },
        ToolDef {
            name: "airhand_screenshot",
            title: "Screenshot the peer's display",
            description: "Capture a fresh PNG screenshot of one display (default: the currently selected one). Returns metadata (display, native width/height, image_width/image_height, scale) plus an image/png content block. Mouse tool coordinates are native display pixels (the `width`/`height` values). `max_width` scales the returned image down (0 = native).",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "display": i_prop("Display index from airhand_displays (default: current)"),
                        "max_width": i_prop("Maximum width of the returned PNG in pixels; 0 = native (default 0)")
                    }),
                    &["peer"],
                )
            },
            handler: screenshot,
        },
    ]
}

fn displays(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let d = peers.ensure_desktop(&peer).await?;
        let hello = d.wait_hello(std::time::Duration::from_secs(10)).await?;
        Ok(ToolOutput::json(json!({
            "displays": hello.displays.iter().map(|x| json!({
                "index": x.index, "name": x.name, "width": x.width, "height": x.height,
                "primary": x.primary, "x": x.x, "y": x.y
            })).collect::<Vec<_>>(),
            "current": hello.current
        })))
    })
}

fn screenshot(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let display = a.opt_u32("display")?.map(|v| v as u8);
        let max_width = a.u32_or("max_width", 0)?.min(16_384);
        let d = peers.ensure_desktop(&peer).await?;
        d.wait_hello(std::time::Duration::from_secs(10)).await?;
        let shot = d.screenshot(display, max_width, &cancel).await?;
        let meta = json!({
            "display": shot.display,
            "width": shot.width,
            "height": shot.height,
            "image_width": shot.image_width,
            "image_height": shot.image_height,
            "scale": shot.scale
        });
        Ok(ToolOutput::Image { meta, png: shot.png })
    })
}
