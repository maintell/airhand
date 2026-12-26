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
use crate::tools::{BoxFuture, ToolDef, ToolOutput, i_prop, n_prop, s_prop, schema_object, str_list_prop};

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
            description: "Move the pointer to (x, y) in native display pixels and click the given button `count` times (1..10). `modifiers` (ctrl, shift, alt, meta) are held during every click; multiple clicks are spaced like a human double/triple click.",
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
                        "count": i_prop("Number of clicks, 1..10 (default 1)"),
                        "modifiers": str_list_prop("Modifier keys held during the clicks: ctrl, shift, alt, meta (e.g. [\"ctrl\"] for Ctrl+click)")
                    }),
                    &["peer", "x", "y"],
                )
            },
            handler: mouse_click,
        },
        ToolDef {
            name: "airhand_mouse_drag",
            title: "Drag on the peer",
            description: "Press the chosen button at (from_x, from_y), move in interpolated steps to (to_x, to_y) over duration_ms, then release. All coordinates are native display pixels. `modifiers` are held for the whole drag (e.g. shift for range selection).",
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
                        "display": i_prop("Display index (default: current)"),
                        "modifiers": str_list_prop("Modifier keys held during the drag: ctrl, shift, alt, meta")
                    }),
                    &["peer", "from_x", "from_y", "to_x", "to_y"],
                )
            },
            handler: mouse_drag,
        },
        ToolDef {
            name: "airhand_mouse_down",
            title: "Press a mouse button on the peer",
            description: "Press and hold a mouse button (default left). Optional x/y (both or neither) move to native display pixels first. Pair with airhand_mouse_up; call airhand_release_all if a gesture is interrupted.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "x": n_prop("Optional X in native display pixels (pass both x and y to move first)"),
                        "y": n_prop("Optional Y in native display pixels (pass both x and y to move first)"),
                        "display": i_prop("Display index for x/y (default: current)"),
                        "button": s_prop("left (default), right, middle, back or forward")
                    }),
                    &["peer"],
                )
            },
            handler: mouse_down,
        },
        ToolDef {
            name: "airhand_mouse_up",
            title: "Release a mouse button on the peer",
            description: "Release a mouse button (default left) previously pressed with airhand_mouse_down. Optional x/y (both or neither) move to native display pixels before releasing.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "x": n_prop("Optional X in native display pixels (pass both x and y to move first)"),
                        "y": n_prop("Optional Y in native display pixels (pass both x and y to move first)"),
                        "display": i_prop("Display index for x/y (default: current)"),
                        "button": s_prop("left (default), right, middle, back or forward")
                    }),
                    &["peer"],
                )
            },
            handler: mouse_up,
        },
        ToolDef {
            name: "airhand_scroll",
            title: "Scroll on the peer",
            description: "Move to (x, y) in native display pixels and turn the wheel: positive `vertical` scrolls up (content moves down), positive `horizontal` scrolls right. Units are notches (1 notch = one wheel detent), -100..=100. `modifiers` are held during the wheel turn (e.g. ctrl to zoom).",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "x": n_prop("X in native display pixels"),
                        "y": n_prop("Y in native display pixels"),
                        "display": i_prop("Display index (default: current)"),
                        "vertical": i_prop("Vertical notches, positive = up (-100..=100, default 0)"),
                        "horizontal": i_prop("Horizontal notches, positive = right (-100..=100, default 0)"),
                        "modifiers": str_list_prop("Modifier keys held during scrolling: ctrl, shift, alt, meta")
                    }),
                    &["peer", "x", "y"],
                )
            },
            handler: scroll,
        },
        ToolDef {
            name: "airhand_key",
            title: "Press keys on the peer",
            description: "Press and release a key or chord, e.g. \"enter\", \"f5\", \"ctrl+shift+p\", \"alt+tab\". Modifiers: ctrl, shift, alt, meta (cmd/win). Use `repeat` (1..100) to press the same key or chord repeatedly with a short gap.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "combo": s_prop("Key or chord like ctrl+shift+p"),
                        "repeat": i_prop("How many times to press the chord, 1..100 (default 1)")
                    }),
                    &["peer", "combo"],
                )
            },
            handler: key,
        },
        ToolDef {
            name: "airhand_hold_key",
            title: "Hold keys on the peer",
            description: "Press and hold one or more keys (modifiers or normal keys, e.g. \"shift\", \"space\", \"ctrl+shift\") for duration_ms, then release them in reverse order. Always auto-releases after duration_ms or cancellation.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "key": s_prop("Key or chord to hold, e.g. shift, space, ctrl+shift"),
                        "duration_ms": i_prop("How long to hold in ms, 1..10000 (default 1000)")
                    }),
                    &["peer", "key"],
                )
            },
            handler: hold_key,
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
                    &["peer"],
                )
            },
            handler: type_text,
        },
        ToolDef {
            name: "airhand_release_all",
            title: "Release held keys and mouse buttons",
            description: "Release every key and mouse button still held on the peer (recovery after an interrupted airhand_hold_key or airhand_mouse_down gesture). Safe to call at any time.",
            read_only: false,
            destructive: false,
            open_world: true,
            schema: || schema_object(json!({"peer": s_prop("Peer handle")}), &["peer"]),
            handler: release_all,
        },
        ToolDef {
            name: "airhand_wait",
            title: "Wait",
            description: "Wait for duration_ms (0..60000, default 1000) without sending input, so animations, menus or page loads can settle before the next screenshot. Can be cancelled.",
            read_only: true,
            destructive: false,
            open_world: false,
            schema: || {
                schema_object(
                    json!({"duration_ms": i_prop("How long to wait in ms, 0..60000 (default 1000)")}),
                    &[],
                )
            },
            handler: wait,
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

fn cancelled() -> ToolError {
    ToolError::new("cancelled", "the operation was cancelled")
}

async fn release_keys(d: &DesktopSession) {
    let _ = d.input(vec![InputEvent::ReleaseAll]).await;
}

/// Send events; on failure ask the host to release everything so no key/button sticks.
async fn send(d: &DesktopSession, events: Vec<InputEvent>) -> ToolResult<()> {
    if events.is_empty() {
        return Ok(());
    }
    match d.input(events).await {
        Ok(()) => Ok(()),
        Err(e) => {
            release_keys(d).await;
            Err(e)
        }
    }
}

async fn wait_or_cancel(cancel: &Cancel, ms: u64) -> bool {
    if ms == 0 {
        return cancel.is_cancelled();
    }
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(ms)) => false,
        _ = cancel.cancelled() => true,
    }
}

fn key_event(code: &str, down: bool) -> InputEvent {
    InputEvent::Key { code: code.to_owned(), down, caps_lock: None }
}

fn modifiers_of(a: &Args) -> ToolResult<Vec<&'static str>> {
    keys::parse_modifiers(&a.str_list("modifiers")?)
}

fn modifier_events(mods: &[&'static str], down: bool) -> Vec<InputEvent> {
    if down {
        mods.iter().map(|c| key_event(c, true)).collect()
    } else {
        mods.iter().rev().map(|c| key_event(c, false)).collect()
    }
}

fn mouse_move(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        send(&d, vec![InputEvent::MouseMove { x, y, stream: 0 }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn mouse_click(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let button = button_of(&a)?;
        let count = a.u32_or("count", 1)?;
        if !(1..=10).contains(&count) {
            return Err(ToolError::invalid("count must be 1..10"));
        }
        let mods = modifiers_of(&a)?;
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        let mut pre = modifier_events(&mods, true);
        pre.push(InputEvent::MouseMove { x, y, stream: 0 });
        send(&d, pre).await?;
        let result: ToolResult<()> = async {
            for i in 0..count {
                if i > 0 && wait_or_cancel(&cancel, 25).await {
                    return Err(cancelled());
                }
                send(
                    &d,
                    vec![
                        InputEvent::MouseButton { button, down: true },
                        InputEvent::MouseButton { button, down: false },
                    ],
                )
                .await?;
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => {
                let tail = modifier_events(&mods, false);
                send(&d, tail).await?;
            }
            Err(e) => {
                release_keys(&d).await;
                return Err(e);
            }
        }
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn mouse_drag(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let button = button_of(&a)?;
        let duration_ms = a.u64_or("duration_ms", 300)?.clamp(30, 10_000);
        let mods = modifiers_of(&a)?;
        let d = desktop(&peers, &peer).await?;
        let target = d.ensure_display(a.opt_u32("display")?.map(|v| v as u8)).await?;
        let (fx, fy) = (a.f64("from_x")?, a.f64("from_y")?);
        let (tx, ty) = (a.f64("to_x")?, a.f64("to_y")?);
        check_point(fx, fy, &target)?;
        check_point(tx, ty, &target)?;
        let nx = |x: f64| (x / target.width as f64) as f32;
        let ny = |y: f64| (y / target.height as f64) as f32;
        let steps = (duration_ms / 15).clamp(2, 60);
        let step_ms = (duration_ms / steps).max(1);
        let mut pre = modifier_events(&mods, true);
        pre.push(InputEvent::MouseMove { x: nx(fx), y: ny(fy), stream: 0 });
        pre.push(InputEvent::MouseButton { button, down: true });
        send(&d, pre).await?;
        let result: ToolResult<()> = async {
            for i in 1..=steps {
                if wait_or_cancel(&cancel, step_ms).await {
                    return Err(cancelled());
                }
                let t = i as f64 / steps as f64;
                send(
                    &d,
                    vec![InputEvent::MouseMove {
                        x: nx(fx + (tx - fx) * t),
                        y: ny(fy + (ty - fy) * t),
                        stream: 0,
                    }],
                )
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = result {
            release_keys(&d).await;
            return Err(e);
        }
        let mut tail = vec![InputEvent::MouseButton { button, down: false }];
        tail.extend(modifier_events(&mods, false));
        send(&d, tail).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

async fn press_button(peers: Arc<PeerManager>, args: Value, down: bool) -> ToolResult<ToolOutput> {
    let a = Args::new(args)?;
    let peer = peers.get(a.str("peer")?)?;
    let button = button_of(&a)?;
    let d = desktop(&peers, &peer).await?;
    let has_x = matches!(a.raw().get("x"), Some(v) if !v.is_null());
    let has_y = matches!(a.raw().get("y"), Some(v) if !v.is_null());
    if has_x != has_y {
        return Err(ToolError::invalid("pass both `x` and `y`, or neither"));
    }
    let mut events = Vec::new();
    if has_x {
        let target = d.ensure_display(a.opt_u32("display")?.map(|v| v as u8)).await?;
        let x = a.f64("x")?;
        let y = a.f64("y")?;
        check_point(x, y, &target)?;
        events.push(InputEvent::MouseMove {
            x: (x / target.width as f64) as f32,
            y: (y / target.height as f64) as f32,
            stream: 0,
        });
    }
    events.push(InputEvent::MouseButton { button, down });
    send(&d, events).await?;
    Ok(ToolOutput::json(json!({"ok": true})))
}

fn mouse_down(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move { press_button(peers, args, true).await })
}

fn mouse_up(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move { press_button(peers, args, false).await })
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
        let mods = modifiers_of(&a)?;
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        let mut events = modifier_events(&mods, true);
        events.push(InputEvent::MouseMove { x, y, stream: 0 });
        events.push(InputEvent::Wheel { dx: (horizontal * 120) as i16, dy: (vertical * 120) as i16 });
        events.extend(modifier_events(&mods, false));
        send(&d, events).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn key(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let repeat = a.u32_or("repeat", 1)?;
        if !(1..=100).contains(&repeat) {
            return Err(ToolError::invalid("repeat must be 1..100"));
        }
        let events = keys::parse_combo(a.str("combo")?)?;
        let d = desktop(&peers, &peer).await?;
        for i in 0..repeat {
            if cancel.is_cancelled() {
                release_keys(&d).await;
                return Err(cancelled());
            }
            send(&d, events.clone()).await?;
            if i + 1 < repeat && wait_or_cancel(&cancel, 20).await {
                release_keys(&d).await;
                return Err(cancelled());
            }
        }
        Ok(ToolOutput::json(json!({"ok": true, "repeat": repeat})))
    })
}

fn hold_key(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let codes = keys::parse_hold_keys(a.str("key")?)?;
        let duration_ms = a.u64_or("duration_ms", 1000)?.clamp(1, 10_000);
        let d = desktop(&peers, &peer).await?;
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let down: Vec<InputEvent> = codes.iter().map(|c| key_event(c, true)).collect();
        send(&d, down).await?;
        if wait_or_cancel(&cancel, duration_ms).await {
            release_keys(&d).await;
            return Err(cancelled());
        }
        let up: Vec<InputEvent> = codes.iter().rev().map(|c| key_event(c, false)).collect();
        send(&d, up).await?;
        Ok(ToolOutput::json(json!({"ok": true, "held_ms": duration_ms})))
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
        send(&d, vec![InputEvent::Text { text: text.to_owned() }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn release_all(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let desktop = peer.desktop.lock().await.clone();
        if let Some(d) = desktop {
            d.input(vec![InputEvent::ReleaseAll]).await?;
        }
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn wait(_peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let duration_ms = a.u64_or("duration_ms", 1000)?;
        if duration_ms > 60_000 {
            return Err(ToolError::invalid("duration_ms must be 0..60000"));
        }
        let started = tokio::time::Instant::now();
        if wait_or_cancel(&cancel, duration_ms).await {
            return Err(cancelled());
        }
        Ok(ToolOutput::json(json!({"ok": true, "waited_ms": started.elapsed().as_millis() as u64})))
    })
}
