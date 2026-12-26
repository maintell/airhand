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
            description: "Capture a fresh PNG screenshot of one display (default: the currently selected one). Returns metadata (display, native width/height, image_width/image_height, scale) plus an image/png content block. Mouse tool coordinates are native display pixels (the `width`/`height` values). `max_width` scales the returned image down (0 = native, automatically capped at a 2560 px longer edge so very large displays still fit model image limits).",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "display": i_prop("Display index from airhand_displays (default: current)"),
                        "max_width": i_prop("Maximum width of the returned PNG in pixels; 0 = native, capped at a 2560 px longer edge (default 0)")
                    }),
                    &["peer"],
                )
            },
            handler: screenshot,
        },
        ToolDef {
            name: "airhand_zoom",
            title: "Zoom into a region of the peer's display",
            description: "Capture a rectangular region of a display at native resolution (no downscaling). Coordinates are native display pixels; use airhand_screenshot/airhand_displays first, then zoom to inspect tiny text or controls without sending a huge full-screen image. Region sides are limited to 2560 px so the result fits model image limits. Returns metadata plus an image/png content block the exact size of the region.",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "display": i_prop("Display index from airhand_displays (default: current)"),
                        "x": i_prop("Left edge in native display pixels"),
                        "y": i_prop("Top edge in native display pixels"),
                        "width": i_prop("Region width in native display pixels (must be positive)"),
                        "height": i_prop("Region height in native display pixels (must be positive)")
                    }),
                    &["peer", "x", "y", "width", "height"],
                )
            },
            handler: zoom,
        },
        ToolDef {
            name: "airhand_cursor_position",
            title: "Report the peer pointer position",
            description: "Return the last pointer position in native display pixels as tracked from input sent through this MCP peer. Airhand doesn't query the host OS pointer, so movement made outside this MCP session isn't visible; known=false until the first airhand_mouse_move/click/drag/scroll.",
            read_only: true,
            destructive: false,
            open_world: true,
            schema: || schema_object(json!({"peer": s_prop("Peer handle")}), &["peer"]),
            handler: cursor_position,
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

fn zoom(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let display = a.opt_u32("display")?.map(|v| v as u8);
        let (x, y, width, height) = (a.u32("x")?, a.u32("y")?, a.u32("width")?, a.u32("height")?);
        if width == 0 || height == 0 {
            return Err(ToolError::invalid("zoom width and height must be positive"));
        }
        let d = peers.ensure_desktop(&peer).await?;
        d.wait_hello(std::time::Duration::from_secs(10)).await?;
        let shot = d.zoom(display, x, y, width, height, &cancel).await?;
        let meta = json!({
            "display": shot.display,
            "x": shot.x,
            "y": shot.y,
            "width": shot.width,
            "height": shot.height,
            "display_width": shot.display_width,
            "display_height": shot.display_height
        });
        Ok(ToolOutput::Image { meta, png: shot.png })
    })
}

fn cursor_position(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let d = peers.ensure_desktop(&peer).await?;
        let hello = d.wait_hello(std::time::Duration::from_secs(10)).await?;
        match d.pointer() {
            Some(p) => {
                let (dw, dh) = hello
                    .displays
                    .iter()
                    .find(|x| x.index == p.display)
                    .map(|x| (x.width, x.height))
                    .unwrap_or((0, 0));
                Ok(ToolOutput::json(json!({
                    "known": true,
                    "display": p.display,
                    "x": p.x.round() as u32,
                    "y": p.y.round() as u32,
                    "display_width": dw,
                    "display_height": dh,
                    "current_display": hello.current
                })))
            }
            None => Ok(ToolOutput::json(json!({
                "known": false,
                "current_display": hello.current,
                "note": "move the pointer first with airhand_mouse_move, click, drag or scroll"
            }))),
        }
    })
}
