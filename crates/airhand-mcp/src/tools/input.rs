use std::sync::Arc;
use std::time::Duration;

use airhand_proto::session::{InputEvent, MouseButton};
use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::PeerManager;
use crate::peer::desktop::DesktopSession;
use crate::peer::keys;
use crate::tools::{BoxFuture, ToolDef, ToolOutput, i_prop, n_prop, s_prop, schema_object};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_mouse_move",
            title: "Move the peer pointer",
            description: "Move the peer's mouse pointer to (x, y) in native display pixels of the chosen display (default: current).",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "x": n_prop("X in native display pixels (same space as the screenshot's width)"),
                        "y": n_prop("Y in native display pixels (same space as the screenshot's height)"),
                        "display": i_prop("Display index from airhand_displays (default: current)")
                    }),
                    &["peer", "x", "y"],
                )
            },
            handler: mouse_move,
        },
        ToolDef {
            name: "airhand_mouse_click",
            title: "Click on the peer",
            description: "Move the pointer to (x, y) in native display pixels and click the given button `count` times (1..10).",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "x": n_prop("X in native display pixels"),
                        "y": n_prop("Y in native display pixels"),
                        "display": i_prop("Display index from airhand_displays (default: current)"),
                        "button": s_prop("left (default), right, middle, back or forward"),
                        "count": i_prop("Number of clicks, 1..10 (default 1)")
                    }),
                    &["peer", "x", "y"],
                )
            },
            handler: mouse_click,
        },
        ToolDef {
            name: "airhand_mouse_drag",
            title: "Drag on the peer",
            description: "Press the chosen button at (from_x, from_y), move in interpolated steps to (to_x, to_y) over duration_ms, then release. All coordinates are native display pixels.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "from_x": n_prop("Start X in native display pixels"),
                        "from_y": n_prop("Start Y in native display pixels"),
                        "to_x": n_prop("End X in native display pixels"),
                        "to_y": n_prop("End Y in native display pixels"),
                        "button": s_prop("left (default), right, middle, back or forward"),
                        "duration_ms": i_prop("Drag duration in ms, 30..10000 (default 300)"),
                        "display": i_prop("Display index (default: current)")
                    }),
                    &["peer", "from_x", "from_y", "to_x", "to_y"],
                )
            },
            handler: mouse_drag,
        },
        ToolDef {
            name: "airhand_scroll",
            title: "Scroll on the peer",
            description: "Move to (x, y) in native display pixels and turn the wheel: positive `vertical` scrolls up (content moves down), positive `horizontal` scrolls right. Units are notches (1 notch = one wheel detent), -100..=100.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "x": n_prop("X in native display pixels"),
                        "y": n_prop("Y in native display pixels"),
                        "display": i_prop("Display index from airhand_displays (default: current)"),
                        "vertical": i_prop("Vertical notches, positive = up (-100..=100, default 0)"),
                        "horizontal": i_prop("Horizontal notches, positive = right (-100..=100, default 0)")
                    }),
                    &["peer", "x", "y"],
                )
            },
            handler: scroll,
        },
        ToolDef {
            name: "airhand_key",
            title: "Press keys on the peer",
            description: "Press and release a key or chord, e.g. \"enter\", \"f5\", \"ctrl+shift+p\", \"alt+tab\". Modifiers: ctrl, shift, alt, meta (cmd/win).",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({"peer": s_prop("Peer handle"), "combo": s_prop("Key or chord like ctrl+shift+p")}),
                    &["peer", "combo"],
                )
            },
            handler: key,
        },
        ToolDef {
            name: "airhand_type_text",
            title: "Type text on the peer",
            description: "Type a Unicode string into the focused window on the peer (uses the host's text input path, no key-name mapping).",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({"peer": s_prop("Peer handle"), "text": s_prop("Text to type (1..100000 characters)")}),
                    &["peer", "text"],
                )
            },
            handler: type_text,
        },
    ]
}

async fn desktop(peers: &PeerManager, peer: &crate::peer::Peer) -> ToolResult<Arc<DesktopSession>> {
    let d = peers.ensure_desktop(peer).await?;
    d.wait_hello(Duration::from_secs(10)).await?;
    Ok(d)
}

async fn point(peers: &PeerManager, peer: &crate::peer::Peer, a: &Args) -> ToolResult<(Arc<DesktopSession>, f32, f32, u8)> {
    let d = desktop(peers, peer).await?;
    let target = d.ensure_display(a.opt_u32("display")?.map(|v| v as u8)).await?;
    let x = a.f64("x")?;
    let y = a.f64("y")?;
    check_point(x, y, &target)?;
    Ok((d, (x / target.width as f64) as f32, (y / target.height as f64) as f32, target.index))
}

fn check_point(x: f64, y: f64, target: &airhand_proto::session::DisplayInfo) -> ToolResult<()> {
    if !(0.0..=target.width as f64).contains(&x) || !(0.0..=target.height as f64).contains(&y) {
        return Err(ToolError::invalid(format!(
            "point ({x}, {y}) is outside display {} ({}x{})",
            target.index, target.width, target.height
        )));
    }
    Ok(())
}

fn button_of(a: &Args) -> ToolResult<MouseButton> {
    keys::mouse_button(a.opt_str("button")?.unwrap_or("left"))
        .ok_or_else(|| ToolError::invalid("button must be left, right, middle, back or forward"))
}

fn mouse_move(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        d.input(vec![InputEvent::MouseMove { x, y, stream: 0 }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn mouse_click(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let button = button_of(&a)?;
        let count = a.u32_or("count", 1)?;
        if !(1..=10).contains(&count) {
            return Err(ToolError::invalid("count must be 1..10"));
        }
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        let mut events = vec![InputEvent::MouseMove { x, y, stream: 0 }];
        for _ in 0..count {
            events.push(InputEvent::MouseButton { button, down: true });
            events.push(InputEvent::MouseButton { button, down: false });
        }
        d.input(events).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn mouse_drag(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let button = button_of(&a)?;
        let duration_ms = a.u64_or("duration_ms", 300)?.clamp(30, 10_000);
        let d = desktop(&peers, &peer).await?;
        let target = d.ensure_display(a.opt_u32("display")?.map(|v| v as u8)).await?;
        let (fx, fy) = (a.f64("from_x")?, a.f64("from_y")?);
        let (tx, ty) = (a.f64("to_x")?, a.f64("to_y")?);
        check_point(fx, fy, &target)?;
        check_point(tx, ty, &target)?;
        let nx = |x: f64| (x / target.width as f64) as f32;
        let ny = |y: f64| (y / target.height as f64) as f32;
        let steps = (duration_ms / 15).clamp(2, 60);
        d.input(vec![
            InputEvent::MouseMove { x: nx(fx), y: ny(fy), stream: 0 },
            InputEvent::MouseButton { button, down: true },
        ])
        .await?;
        for i in 1..=steps {
            let t = i as f64 / steps as f64;
            tokio::time::sleep(Duration::from_millis((duration_ms / steps).max(1))).await;
            d.input(vec![InputEvent::MouseMove { x: nx(fx + (tx - fx) * t), y: ny(fy + (ty - fy) * t), stream: 0 }])
                .await?;
        }
        d.input(vec![InputEvent::MouseButton { button, down: false }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn scroll(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let int = |key: &str| -> ToolResult<i64> {
            match a.raw().get(key) {
                None => Ok(0),
                Some(v) => v.as_i64().ok_or_else(|| ToolError::invalid(format!("`{key}` must be an integer"))),
            }
        };
        let (vertical, horizontal) = (int("vertical")?, int("horizontal")?);
        if vertical.abs() > 100 || horizontal.abs() > 100 {
            return Err(ToolError::invalid("scroll amounts are limited to -100..=100 notches"));
        }
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        d.input(vec![
            InputEvent::MouseMove { x, y, stream: 0 },
            InputEvent::Wheel { dx: (horizontal * 120) as i16, dy: (vertical * 120) as i16 },
        ])
        .await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn key(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let events = keys::parse_combo(a.str("combo")?)?;
        let d = desktop(&peers, &peer).await?;
        d.input(events).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn type_text(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let text = a.str("text")?;
        if text.is_empty() || text.chars().count() > 100_000 {
            return Err(ToolError::invalid("text must be 1..100000 characters"));
        }
        let d = desktop(&peers, &peer).await?;
        d.input(vec![InputEvent::Text { text: text.to_owned() }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}
