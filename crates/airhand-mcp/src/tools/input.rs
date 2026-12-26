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
            description: "Press the chosen button at (from_x, from_y), move in interpolated steps to (to_x, to_y) over duration_ms, then release. All coordinates are native display pixels. `waypoints` adds intermediate points for a custom path. `modifiers` are held for the whole drag (e.g. shift for range selection).",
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
                        "waypoints": waypoints_schema(),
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
        ToolDef {
            name: "airhand_actions",
            title: "Run a sequence of actions on the peer",
            description: "Execute an ordered batch of low-level actions in one tool call (bounded 1..50 steps), with optional `delay_ms` between steps. Each step has an `action`: move (x,y), click (x?,y?,button?,count?,modifiers?), drag (from_x,from_y,to_x,to_y,waypoints?,button?,duration_ms?,modifiers?), down/up (x?,y?,button?), scroll (x?,y?,vertical?,horizontal?,modifiers?), key (combo,repeat?), hold_key (key,duration_ms?), type (text), wait (duration_ms), release_all. Optional x/y on click/down/up/scroll use the current pointer position. All steps are validated before any input is sent; an error or cancellation releases held keys/buttons.",
            read_only: false,
            destructive: true,
            open_world: true,
            schema: || {
                schema_object(
                    json!({
                        "peer": s_prop("Peer handle"),
                        "delay_ms": i_prop("Optional pause between steps in ms, 0..5000 (default 0)"),
                        "steps": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 50,
                            "description": "Ordered actions to execute; see the tool description for supported action names and fields",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "action": {"type": "string", "description": "move, click, drag, down, up, scroll, key, hold_key, type, wait or release_all"},
                                    "x": n_prop("X in native display pixels"),
                                    "y": n_prop("Y in native display pixels"),
                                    "from_x": n_prop("Drag start X in native display pixels"),
                                    "from_y": n_prop("Drag start Y in native display pixels"),
                                    "to_x": n_prop("Drag end X in native display pixels"),
                                    "to_y": n_prop("Drag end Y in native display pixels"),
                                    "waypoints": waypoints_schema(),
                                    "display": i_prop("Display index (default: current)"),
                                    "button": s_prop("left (default), right, middle, back or forward"),
                                    "count": i_prop("Click count, 1..10 (default 1)"),
                                    "modifiers": str_list_prop("Modifier keys: ctrl, shift, alt, meta"),
                                    "duration_ms": i_prop("Duration in ms (drag: 30..10000, hold_key/wait: 1..60000)"),
                                    "vertical": i_prop("Scroll vertical notches (-100..=100)"),
                                    "horizontal": i_prop("Scroll horizontal notches (-100..=100)"),
                                    "combo": s_prop("Key or chord like ctrl+shift+p"),
                                    "repeat": i_prop("Key repeat count, 1..100 (default 1)"),
                                    "key": s_prop("Key or chord to hold, e.g. shift or ctrl+shift"),
                                    "text": s_prop("Text to type (1..100000 characters)")
                                },
                                "required": ["action"]
                            }
                        }
                    }),
                    &["peer", "steps"],
                )
            },
            handler: actions,
        },
    ]
}

fn waypoints_schema() -> Value {
    json!({
        "type": "array",
        "maxItems": 20,
        "description": "Optional intermediate points between from and to: [{x, y}, ...] in native display pixels",
        "items": {
            "type": "object",
            "properties": {"x": n_prop("X in native display pixels"), "y": n_prop("Y in native display pixels")},
            "required": ["x", "y"]
        }
    })
}

async fn desktop(peers: &PeerManager, peer: &crate::peer::Peer) -> ToolResult<Arc<DesktopSession>> {
    let d = peers.ensure_desktop(peer).await?;
    d.wait_hello(Duration::from_secs(10)).await?;
    Ok(d)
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

async fn normalized(d: &DesktopSession, display: Option<u8>, x: f64, y: f64) -> ToolResult<(f32, f32)> {
    let target = d.ensure_display(display).await?;
    check_point(x, y, &target)?;
    Ok(((x / target.width as f64) as f32, (y / target.height as f64) as f32))
}

fn button_of(a: &Args) -> ToolResult<MouseButton> {
    keys::mouse_button(a.opt_str("button")?.unwrap_or("left"))
        .ok_or_else(|| ToolError::invalid("button must be left, right, middle, back or forward"))
}

fn opt_point(a: &Args) -> ToolResult<Option<(f64, f64)>> {
    let has_x = matches!(a.raw().get("x"), Some(v) if !v.is_null());
    let has_y = matches!(a.raw().get("y"), Some(v) if !v.is_null());
    if has_x != has_y {
        return Err(ToolError::invalid("pass both `x` and `y`, or neither"));
    }
    if has_x { Ok(Some((a.f64("x")?, a.f64("y")?))) } else { Ok(None) }
}

fn waypoints_arg(a: &Args, key: &str) -> ToolResult<Vec<(f64, f64)>> {
    let Some(v) = a.raw().get(key).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| ToolError::invalid(format!("`{key}` must be an array of {{x, y}} objects")))?;
    if arr.len() > 20 {
        return Err(ToolError::invalid(format!("`{key}` allows at most 20 points")));
    }
    arr.iter()
        .map(|item| {
            let p = Args::new(item.clone())?;
            Ok((p.f64("x")?, p.f64("y")?))
        })
        .collect()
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

fn sample_polyline(points: &[(f64, f64)], t: f64) -> (f64, f64) {
    if points.is_empty() {
        return (0.0, 0.0);
    }
    if points.len() == 1 {
        return points[0];
    }
    let t = t.clamp(0.0, 1.0);
    let mut lengths = Vec::with_capacity(points.len() - 1);
    let mut total = 0.0;
    for w in points.windows(2) {
        let (dx, dy) = (w[1].0 - w[0].0, w[1].1 - w[0].1);
        let len = (dx * dx + dy * dy).sqrt();
        lengths.push(len);
        total += len;
    }
    if total <= f64::EPSILON {
        return points[0];
    }
    let target = total * t;
    let mut acc = 0.0;
    for (i, len) in lengths.iter().enumerate() {
        if target <= acc + *len || i + 1 == lengths.len() {
            let s = if *len <= f64::EPSILON { 0.0 } else { (target - acc) / *len };
            let s = s.clamp(0.0, 1.0);
            let (a, b) = (points[i], points[i + 1]);
            return (a.0 + (b.0 - a.0) * s, a.1 + (b.1 - a.1) * s);
        }
        acc += *len;
    }
    *points.last().unwrap()
}

async fn do_move(d: &DesktopSession, display: Option<u8>, x: f64, y: f64) -> ToolResult<()> {
    let (nx, ny) = normalized(d, display, x, y).await?;
    send(d, vec![InputEvent::MouseMove { x: nx, y: ny, stream: 0 }]).await
}

async fn do_click(
    d: &DesktopSession,
    display: Option<u8>,
    point: Option<(f64, f64)>,
    button: MouseButton,
    count: u32,
    mods: &[&'static str],
    cancel: &Cancel,
) -> ToolResult<()> {
    let mut pre = modifier_events(mods, true);
    if let Some((x, y)) = point {
        let (nx, ny) = normalized(d, display, x, y).await?;
        pre.push(InputEvent::MouseMove { x: nx, y: ny, stream: 0 });
    }
    send(d, pre).await?;
    let result: ToolResult<()> = async {
        for i in 0..count {
            if i > 0 && wait_or_cancel(cancel, 25).await {
                return Err(cancelled());
            }
            send(
                d,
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
        Ok(()) => send(d, modifier_events(mods, false)).await,
        Err(e) => {
            release_keys(d).await;
            Err(e)
        }
    }
}

async fn do_drag(
    d: &DesktopSession,
    display: Option<u8>,
    from: (f64, f64),
    to: (f64, f64),
    waypoints: &[(f64, f64)],
    button: MouseButton,
    duration_ms: u64,
    mods: &[&'static str],
    cancel: &Cancel,
) -> ToolResult<()> {
    let target = d.ensure_display(display).await?;
    let mut native = vec![from];
    native.extend_from_slice(waypoints);
    native.push(to);
    for &(x, y) in &native {
        check_point(x, y, &target)?;
    }
    let nx = |x: f64| (x / target.width as f64) as f32;
    let ny = |y: f64| (y / target.height as f64) as f32;
    let steps = (duration_ms / 15).clamp(2, 60);
    let step_ms = (duration_ms / steps).max(1);
    let mut pre = modifier_events(mods, true);
    pre.push(InputEvent::MouseMove { x: nx(from.0), y: ny(from.1), stream: 0 });
    pre.push(InputEvent::MouseButton { button, down: true });
    send(d, pre).await?;
    let result: ToolResult<()> = async {
        for i in 1..=steps {
            if wait_or_cancel(cancel, step_ms).await {
                return Err(cancelled());
            }
            let t = i as f64 / steps as f64;
            let (x, y) = sample_polyline(&native, t);
            send(d, vec![InputEvent::MouseMove { x: nx(x), y: ny(y), stream: 0 }]).await?;
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => {
            let mut tail = vec![InputEvent::MouseButton { button, down: false }];
            tail.extend(modifier_events(mods, false));
            send(d, tail).await
        }
        Err(e) => {
            release_keys(d).await;
            Err(e)
        }
    }
}

async fn do_press(
    d: &DesktopSession,
    display: Option<u8>,
    point: Option<(f64, f64)>,
    button: MouseButton,
    down: bool,
) -> ToolResult<()> {
    let mut events = Vec::new();
    if let Some((x, y)) = point {
        let (nx, ny) = normalized(d, display, x, y).await?;
        events.push(InputEvent::MouseMove { x: nx, y: ny, stream: 0 });
    }
    events.push(InputEvent::MouseButton { button, down });
    send(d, events).await
}

async fn do_scroll(
    d: &DesktopSession,
    display: Option<u8>,
    point: Option<(f64, f64)>,
    vertical: i64,
    horizontal: i64,
    mods: &[&'static str],
) -> ToolResult<()> {
    let mut events = modifier_events(mods, true);
    if let Some((x, y)) = point {
        let (nx, ny) = normalized(d, display, x, y).await?;
        events.push(InputEvent::MouseMove { x: nx, y: ny, stream: 0 });
    }
    events.push(InputEvent::Wheel { dx: (horizontal * 120) as i16, dy: (vertical * 120) as i16 });
    events.extend(modifier_events(mods, false));
    send(d, events).await
}

async fn do_key(d: &DesktopSession, events: &[InputEvent], repeat: u32, cancel: &Cancel) -> ToolResult<()> {
    for i in 0..repeat {
        if cancel.is_cancelled() {
            release_keys(d).await;
            return Err(cancelled());
        }
        send(d, events.to_vec()).await?;
        if i + 1 < repeat && wait_or_cancel(cancel, 20).await {
            release_keys(d).await;
            return Err(cancelled());
        }
    }
    Ok(())
}

async fn do_hold_key(d: &DesktopSession, codes: &[String], duration_ms: u64, cancel: &Cancel) -> ToolResult<()> {
    if cancel.is_cancelled() {
        return Err(cancelled());
    }
    let down: Vec<InputEvent> = codes.iter().map(|c| key_event(c, true)).collect();
    send(d, down).await?;
    if wait_or_cancel(cancel, duration_ms).await {
        release_keys(d).await;
        return Err(cancelled());
    }
    let up: Vec<InputEvent> = codes.iter().rev().map(|c| key_event(c, false)).collect();
    send(d, up).await
}

async fn do_type(d: &DesktopSession, text: &str) -> ToolResult<()> {
    send(d, vec![InputEvent::Text { text: text.to_owned() }]).await
}

fn mouse_move(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let d = desktop(&peers, &peer).await?;
        let display = a.opt_u32("display")?.map(|v| v as u8);
        do_move(&d, display, a.f64("x")?, a.f64("y")?).await?;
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
        let display = a.opt_u32("display")?.map(|v| v as u8);
        let point = (a.f64("x")?, a.f64("y")?);
        let d = desktop(&peers, &peer).await?;
        do_click(&d, display, Some(point), button, count, &mods, &cancel).await?;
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
        let display = a.opt_u32("display")?.map(|v| v as u8);
        let from = (a.f64("from_x")?, a.f64("from_y")?);
        let to = (a.f64("to_x")?, a.f64("to_y")?);
        let waypoints = waypoints_arg(&a, "waypoints")?;
        let d = desktop(&peers, &peer).await?;
        do_drag(&d, display, from, to, &waypoints, button, duration_ms, &mods, &cancel).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

async fn press_button(peers: Arc<PeerManager>, args: Value, down: bool) -> ToolResult<ToolOutput> {
    let a = Args::new(args)?;
    let peer = peers.get(a.str("peer")?)?;
    let button = button_of(&a)?;
    let display = a.opt_u32("display")?.map(|v| v as u8);
    let point = opt_point(&a)?;
    let d = desktop(&peers, &peer).await?;
    do_press(&d, display, point, button, down).await?;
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
        let display = a.opt_u32("display")?.map(|v| v as u8);
        let point = (a.f64("x")?, a.f64("y")?);
        let d = desktop(&peers, &peer).await?;
        do_scroll(&d, display, Some(point), vertical, horizontal, &mods).await?;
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
        do_key(&d, &events, repeat, &cancel).await?;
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
        do_hold_key(&d, &codes, duration_ms, &cancel).await?;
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
        do_type(&d, text).await?;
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

#[derive(Debug)]
enum BatchStep {
    Move { x: f64, y: f64, display: Option<u8> },
    Click { point: Option<(f64, f64)>, button: MouseButton, count: u32, mods: Vec<&'static str>, display: Option<u8> },
    Drag {
        from: (f64, f64),
        to: (f64, f64),
        waypoints: Vec<(f64, f64)>,
        button: MouseButton,
        duration_ms: u64,
        mods: Vec<&'static str>,
        display: Option<u8>,
    },
    Press { down: bool, point: Option<(f64, f64)>, button: MouseButton, display: Option<u8> },
    Scroll { point: Option<(f64, f64)>, vertical: i64, horizontal: i64, mods: Vec<&'static str>, display: Option<u8> },
    Key { events: Vec<InputEvent>, repeat: u32 },
    HoldKey { codes: Vec<String>, duration_ms: u64 },
    Type { text: String },
    Wait { duration_ms: u64 },
    ReleaseAll,
}

fn parse_step(raw: &Value) -> ToolResult<BatchStep> {
    let a = Args::new(raw.clone())?;
    let action = a.str("action")?;
    let display = a.opt_u32("display")?.map(|v| v as u8);
    match action {
        "move" => Ok(BatchStep::Move { x: a.f64("x")?, y: a.f64("y")?, display }),
        "click" => {
            let button = button_of(&a)?;
            let count = a.u32_or("count", 1)?;
            if !(1..=10).contains(&count) {
                return Err(ToolError::invalid("count must be 1..10"));
            }
            Ok(BatchStep::Click {
                point: opt_point(&a)?,
                button,
                count,
                mods: modifiers_of(&a)?,
                display,
            })
        }
        "drag" => Ok(BatchStep::Drag {
            from: (a.f64("from_x")?, a.f64("from_y")?),
            to: (a.f64("to_x")?, a.f64("to_y")?),
            waypoints: waypoints_arg(&a, "waypoints")?,
            button: button_of(&a)?,
            duration_ms: a.u64_or("duration_ms", 300)?.clamp(30, 10_000),
            mods: modifiers_of(&a)?,
            display,
        }),
        "down" | "up" => Ok(BatchStep::Press {
            down: action == "down",
            point: opt_point(&a)?,
            button: button_of(&a)?,
            display,
        }),
        "scroll" => {
            let int = |key: &str| -> ToolResult<i64> {
                match a.raw().get(key).filter(|v| !v.is_null()) {
                    None => Ok(0),
                    Some(v) => v.as_i64().ok_or_else(|| ToolError::invalid(format!("`{key}` must be an integer"))),
                }
            };
            let (vertical, horizontal) = (int("vertical")?, int("horizontal")?);
            if vertical.abs() > 100 || horizontal.abs() > 100 {
                return Err(ToolError::invalid("scroll amounts are limited to -100..=100 notches"));
            }
            Ok(BatchStep::Scroll { point: opt_point(&a)?, vertical, horizontal, mods: modifiers_of(&a)?, display })
        }
        "key" => {
            let repeat = a.u32_or("repeat", 1)?;
            if !(1..=100).contains(&repeat) {
                return Err(ToolError::invalid("repeat must be 1..100"));
            }
            Ok(BatchStep::Key { events: keys::parse_combo(a.str("combo")?)?, repeat })
        }
        "hold_key" => Ok(BatchStep::HoldKey {
            codes: keys::parse_hold_keys(a.str("key")?)?,
            duration_ms: a.u64_or("duration_ms", 1000)?.clamp(1, 10_000),
        }),
        "type" => {
            let text = a.str("text")?.to_owned();
            if text.is_empty() || text.chars().count() > 100_000 {
                return Err(ToolError::invalid("text must be 1..100000 characters"));
            }
            Ok(BatchStep::Type { text })
        }
        "wait" => {
            let duration_ms = a.u64_or("duration_ms", 0)?;
            if duration_ms > 60_000 {
                return Err(ToolError::invalid("wait duration_ms must be 0..60000"));
            }
            Ok(BatchStep::Wait { duration_ms })
        }
        "release_all" => Ok(BatchStep::ReleaseAll),
        other => Err(ToolError::invalid(format!(
            "unknown action `{other}`; use move, click, drag, down, up, scroll, key, hold_key, type, wait or release_all"
        ))),
    }
}

fn parse_steps(v: Option<&Value>) -> ToolResult<Vec<BatchStep>> {
    let arr = v.and_then(Value::as_array).ok_or_else(|| ToolError::invalid("`steps` must be an array of actions"))?;
    if arr.is_empty() || arr.len() > 50 {
        return Err(ToolError::invalid("`steps` must contain 1..50 actions"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, raw) in arr.iter().enumerate() {
        let step = parse_step(raw).map_err(|e| ToolError {
            code: e.code,
            message: format!("step {}: {}", i + 1, e.message),
            hint: e.hint,
        })?;
        out.push(step);
    }
    Ok(out)
}

async fn run_step(d: &DesktopSession, step: BatchStep, cancel: &Cancel) -> ToolResult<()> {
    match step {
        BatchStep::Move { x, y, display } => do_move(d, display, x, y).await,
        BatchStep::Click { point, button, count, mods, display } => {
            do_click(d, display, point, button, count, &mods, cancel).await
        }
        BatchStep::Drag { from, to, waypoints, button, duration_ms, mods, display } => {
            do_drag(d, display, from, to, &waypoints, button, duration_ms, &mods, cancel).await
        }
        BatchStep::Press { down, point, button, display } => do_press(d, display, point, button, down).await,
        BatchStep::Scroll { point, vertical, horizontal, mods, display } => {
            do_scroll(d, display, point, vertical, horizontal, &mods).await
        }
        BatchStep::Key { events, repeat } => do_key(d, &events, repeat, cancel).await,
        BatchStep::HoldKey { codes, duration_ms } => do_hold_key(d, &codes, duration_ms, cancel).await,
        BatchStep::Type { text } => do_type(d, &text).await,
        BatchStep::Wait { duration_ms } => {
            if wait_or_cancel(cancel, duration_ms).await {
                release_keys(d).await;
                return Err(cancelled());
            }
            Ok(())
        }
        BatchStep::ReleaseAll => send(d, vec![InputEvent::ReleaseAll]).await,
    }
}

fn actions(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let steps = parse_steps(a.raw().get("steps"))?;
        let delay_ms = a.u64_or("delay_ms", 0)?;
        if delay_ms > 5_000 {
            return Err(ToolError::invalid("delay_ms must be 0..5000"));
        }
        let d = desktop(&peers, &peer).await?;
        let total = steps.len();
        for (i, step) in steps.into_iter().enumerate() {
            if cancel.is_cancelled() {
                release_keys(&d).await;
                return Err(cancelled());
            }
            if let Err(e) = run_step(&d, step, &cancel).await {
                release_keys(&d).await;
                return Err(ToolError {
                    code: e.code,
                    message: format!("action {}: {}", i + 1, e.message),
                    hint: e.hint,
                });
            }
            if i + 1 < total && delay_ms > 0 && wait_or_cancel(&cancel, delay_ms).await {
                release_keys(&d).await;
                return Err(cancelled());
            }
        }
        Ok(ToolOutput::json(json!({"ok": true, "executed": total})))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn samples_polyline_by_distance() {
        let pts = vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0)];
        assert_eq!(sample_polyline(&pts, 0.25), (5.0, 0.0));
        assert_eq!(sample_polyline(&pts, 0.5), (10.0, 0.0));
        assert_eq!(sample_polyline(&pts, 0.75), (10.0, 5.0));
        assert_eq!(sample_polyline(&pts, 1.0), (10.0, 10.0));
        assert_eq!(sample_polyline(&[(1.0, 2.0)], 0.5), (1.0, 2.0));
        assert_eq!(sample_polyline(&[(1.0, 2.0), (1.0, 2.0)], 0.5), (1.0, 2.0));
    }

    #[test]
    fn parses_batch_steps_and_rejects_bad_ones_before_running() {
        let raw = json!([
            {"action": "move", "x": 1, "y": 2},
            {"action": "click", "x": 3, "y": 4, "modifiers": ["shift"], "count": 2},
            {"action": "drag", "from_x": 0, "from_y": 0, "to_x": 9, "to_y": 9, "waypoints": [{"x": 4, "y": 1}]},
            {"action": "down"},
            {"action": "up", "button": "left"},
            {"action": "scroll", "vertical": -3, "modifiers": "ctrl+shift"},
            {"action": "key", "combo": "ctrl+a", "repeat": 2},
            {"action": "hold_key", "key": "shift", "duration_ms": 20},
            {"action": "type", "text": "hello"},
            {"action": "wait", "duration_ms": 10},
            {"action": "release_all"}
        ]);
        let steps = parse_steps(Some(&raw)).unwrap();
        assert_eq!(steps.len(), 11);

        let bad_action = json!([{"action": "move", "x": 1, "y": 2}, {"action": "nope"}]);
        let e = parse_steps(Some(&bad_action)).unwrap_err();
        assert_eq!(e.code, "invalid_argument");
        assert!(e.message.contains("step 2"), "{}", e.message);

        let bad_point = json!([{"action": "click", "x": 1}]);
        assert!(parse_steps(Some(&bad_point)).is_err());
        assert!(parse_steps(None).is_err());
        assert!(parse_steps(Some(&json!([]))).is_err());
        let too_many = json!(vec![json!({"action": "release_all"}); 51]);
        assert!(parse_steps(Some(&too_many)).is_err());
    }
}
