use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use airhand_link::Problem;
use airhand_link::console::SessionGuard;
use airhand_link::controller::{Command, ControllerService, SessionEvent, SessionUi, UiClosed};
use airhand_proto::media::{self, Kind, VideoHeader};
use airhand_proto::session::{Codec, DisplayInfo, InputEvent, Platform, QualitySettings};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult, map_problem};
use crate::peer::decode;

#[derive(Debug, Clone)]
pub struct HelloInfo {
    pub displays: Vec<DisplayInfo>,
    pub current: u8,
    pub platform: Platform,
}

#[derive(Debug, Clone)]
pub struct KeyFrame {
    pub id: u64,
    pub width: u16,
    pub height: u16,
    pub rgb: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct PointerPosition {
    pub display: u8,
    pub x: f64,
    pub y: f64,
}

struct Inner {
    hello: Option<HelloInfo>,
    displays: Vec<DisplayInfo>,
    current: u8,
    encoder: Option<Value>,
    frames: u64,
    key: Option<KeyFrame>,
    key_error: Option<String>,
    clipboard: Option<String>,
    clipboard_seq: u64,
    pointer: Option<PointerPosition>,
    closed: Option<Problem>,
    closed_retry: bool,
}

pub struct DesktopState {
    inner: Mutex<Inner>,
    notify: Notify,
}

impl DesktopState {
    fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                hello: None,
                displays: Vec::new(),
                current: 0,
                encoder: None,
                frames: 0,
                key: None,
                key_error: None,
                clipboard: None,
                clipboard_seq: 0,
                pointer: None,
                closed: None,
                closed_retry: true,
            }),
            notify: Notify::new(),
        }
    }

    fn display(&self, index: Option<u8>) -> ToolResult<DisplayInfo> {
        let g = self.inner.lock().unwrap();
        let idx = index.unwrap_or(g.current);
        g.displays
            .iter()
            .find(|d| d.index == idx)
            .cloned()
            .ok_or_else(|| ToolError::new("display_not_found", format!("the peer has no display {idx}")))
    }

    fn on_event(&self, ev: &SessionEvent) {
        {
            let mut g = self.inner.lock().unwrap();
            match ev {
                SessionEvent::Hello { displays, current, platform, .. } => {
                    g.hello = Some(HelloInfo { displays: displays.clone(), current: *current, platform: *platform });
                    g.displays = displays.clone();
                    g.current = *current;
                }
                SessionEvent::Displays { displays, current, .. } => {
                    g.displays = displays.clone();
                    g.current = *current;
                }
                SessionEvent::Encoder { stream: 0, codec, name, hardware, width, height, .. } => {
                    g.encoder = Some(json!({"codec": codec, "name": name, "hardware": hardware, "width": width, "height": height}));
                }
                SessionEvent::Clipboard { text } => {
                    g.clipboard = Some(text.clone());
                    g.clipboard_seq += 1;
                }
                SessionEvent::Closed { reason, retry } => {
                    g.closed = Some(reason.clone());
                    g.closed_retry = *retry;
                }
                _ => {}
            }
        }
        self.notify.notify_waiters();
    }
}

pub struct ZoomOut {
    pub display: u8,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub display_width: u32,
    pub display_height: u32,
    pub png: Vec<u8>,
}

pub struct DesktopSession {
    svc: Arc<ControllerService>,
    sid: OnceLock<u32>,
    state: Arc<DesktopState>,
    _guard: Option<SessionGuard>,
}

pub struct ScreenshotOut {
    pub display: u8,
    pub width: u32,
    pub height: u32,
    pub image_width: u32,
    pub image_height: u32,
    pub scale: f32,
    pub png: Vec<u8>,
}

impl Drop for DesktopSession {
    fn drop(&mut self) {
        if let Some(sid) = self.sid.get().copied() {
            self.svc.disconnect(sid);
        }
    }
}

impl DesktopSession {
    pub fn new(svc: Arc<ControllerService>, guard: Option<SessionGuard>) -> Arc<Self> {
        Arc::new(Self { svc, sid: OnceLock::new(), state: Arc::new(DesktopState::new()), _guard: guard })
    }
    pub fn bind(&self, sid: u32) {
        let _ = self.sid.set(sid);
    }
    /// 已绑定的会话号（未绑定为 None）。
    pub fn bound_sid(&self) -> Option<u32> {
        self.sid.get().copied()
    }
    pub fn is_closed(&self) -> bool {
        self.state.inner.lock().unwrap().closed.is_some()
    }
    /// `(reason, retryable)` once the host side ended this desktop session.
    pub fn closed_status(&self) -> Option<(Problem, bool)> {
        let g = self.state.inner.lock().unwrap();
        g.closed.clone().map(|p| (p, g.closed_retry))
    }
    pub fn pointer(&self) -> Option<PointerPosition> {
        self.state.inner.lock().unwrap().pointer
    }
    fn sid(&self) -> ToolResult<u32> {
        self.sid.get().copied().ok_or_else(|| ToolError::new("session_ended", "the desktop session isn't ready yet"))
    }
    fn cmd(&self, cmd: Command) -> ToolResult<()> {
        self.svc.command(cmd).map_err(map_problem)
    }
    pub(crate) fn settings(&self, paused: bool) -> QualitySettings {
        QualitySettings {
            fps: 5,
            bitrate_kbps: 20_000,
            max_short: 0,
            adaptive: false,
            codec: Codec::H264,
            draw_cursor: true,
            video_paused: paused,
            riv_video_mask: 0,
        }
    }

    pub async fn wait_hello(&self, timeout: Duration) -> ToolResult<HelloInfo> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let g = self.state.inner.lock().unwrap();
                if let Some(h) = &g.hello {
                    return Ok(h.clone());
                }
                if let Some(p) = &g.closed {
                    return Err(map_problem(p.clone()));
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ToolError::new("timeout", "the host didn't answer the desktop session handshake"));
            }
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    pub async fn ensure_display(&self, display: Option<u8>) -> ToolResult<DisplayInfo> {
        let info = self.state.display(display)?;
        {
            let g = self.state.inner.lock().unwrap();
            if g.current == info.index {
                return Ok(info);
            }
        }
        self.cmd(Command::Display { sid: self.sid()?, index: info.index })?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let g = self.state.inner.lock().unwrap();
                if g.current == info.index {
                    return Ok(info);
                }
                if let Some(p) = &g.closed {
                    return Err(map_problem(p.clone()));
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ToolError::new("timeout", "the host didn't switch the display in time"));
            }
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    /// 请求并等待一张新的关键帧；无论成功失败都在结尾把视频重新暂停
    async fn capture_frame(&self, display: Option<u8>, cancel: &Cancel) -> ToolResult<(DisplayInfo, KeyFrame)> {
        let target = self.ensure_display(display).await?;
        let frame: ToolResult<KeyFrame> = async {
            let baseline = self.state.inner.lock().unwrap().frames;
            self.cmd(Command::Settings { sid: self.sid()?, settings: self.settings(false) })?;
            self.cmd(Command::Keyframe { sid: self.sid()?, stream: 0 })?;
            let started = tokio::time::Instant::now();
            let deadline = started + Duration::from_secs(8);
            let mut retried = false;
            loop {
                let notified = self.state.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut g = self.state.inner.lock().unwrap();
                    if let Some(k) = &g.key
                        && k.id > baseline
                    {
                        let k = k.clone();
                        g.key = None;
                        break Ok(k);
                    }
                    if let Some(p) = &g.closed {
                        break Err(map_problem(p.clone()));
                    }
                }
                let now = tokio::time::Instant::now();
                if now >= deadline || cancel.is_cancelled() {
                    let err = self.state.inner.lock().unwrap().key_error.clone();
                    let msg = match err {
                        Some(e) => format!("the host's keyframe couldn't be decoded: {e}"),
                        None => "the host didn't send a fresh keyframe in time".to_string(),
                    };
                    break Err(
                        ToolError::new("screenshot_failed", msg)
                            .hint("check the host screen state; it may be locked or missing capture permission"),
                    );
                }
                let left = deadline.saturating_duration_since(now);
                let _ = tokio::time::timeout(left.min(Duration::from_secs(2)), notified).await;
                if !retried && started.elapsed() >= Duration::from_secs(4) {
                    retried = true;
                    let _ = self.cmd(Command::Keyframe { sid: self.sid()?, stream: 0 });
                }
            }
        }
        .await;
        let _ = self.cmd(Command::Settings { sid: self.sid()?, settings: self.settings(true) });
        let frame = frame?;
        Ok((target, frame))
    }

    pub async fn screenshot(&self, display: Option<u8>, max_width: u32, cancel: &Cancel) -> ToolResult<ScreenshotOut> {
        let (target, frame) = self.capture_frame(display, cancel).await?;
        let native_w = target.width.max(1);
        let native_h = target.height.max(1);
        let sw = frame.width as u32;
        let sh = frame.height as u32;
        // 未指定 max_width 时保持原生分辨率，但超过 2560 长边的 4K/5K 屏自动等比缩小，
        // 避免超出模型图像限制被客户端直接拒绝。
        let effective = if max_width == 0 && sw.max(sh) > 2560 { decode::fit_long_edge(sw, sh, 2560) } else { max_width };
        let (rgb, img_w, img_h) = decode::downscale_rgb(&frame.rgb, sw, sh, effective);
        let png = decode::encode_png_rgb(img_w, img_h, &rgb).map_err(|e| ToolError::new("screenshot_failed", e))?;
        Ok(ScreenshotOut {
            display: target.index,
            width: native_w,
            height: native_h,
            image_width: img_w,
            image_height: img_h,
            scale: img_w as f32 / native_w as f32,
            png,
        })
    }

    pub async fn zoom(
        &self,
        display: Option<u8>,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        cancel: &Cancel,
    ) -> ToolResult<ZoomOut> {
        if width == 0 || height == 0 {
            return Err(ToolError::invalid("zoom region width and height must be positive"));
        }
        if width.max(height) > 2560 {
            return Err(ToolError::invalid("zoom region is too large (max 2560 px per side); request a smaller area or use airhand_screenshot")
                .hint("zoom returns a full-resolution crop; keep one side at or under 2560 px"));
        }
        let (target, frame) = self.capture_frame(display, cancel).await?;
        let fw = frame.width as u32;
        let fh = frame.height as u32;
        if x as u64 + width as u64 > fw as u64 || y as u64 + height as u64 > fh as u64 {
            return Err(ToolError::invalid(format!(
                "zoom region ({x}, {y}, {width}x{height}) is outside the display ({fw}x{fh})"
            )));
        }
        let rgb = decode::crop_rgb(&frame.rgb, fw, fh, x, y, width, height)
            .map_err(|e| ToolError::new("screenshot_failed", e))?;
        let png = decode::encode_png_rgb(width, height, &rgb).map_err(|e| ToolError::new("screenshot_failed", e))?;
        Ok(ZoomOut {
            display: target.index,
            x,
            y,
            width,
            height,
            display_width: target.width.max(1),
            display_height: target.height.max(1),
            png,
        })
    }

    pub async fn input(&self, events: Vec<InputEvent>) -> ToolResult<()> {
        let pointer = {
            let g = self.state.inner.lock().unwrap();
            let mut update = None;
            for ev in &events {
                if let InputEvent::MouseMove { x, y, .. } = ev
                    && let Some(d) = g.displays.iter().find(|d| d.index == g.current)
                    && d.width > 0
                    && d.height > 0
                {
                    let w = (d.width.saturating_sub(1)) as f64;
                    let h = (d.height.saturating_sub(1)) as f64;
                    update = Some(PointerPosition {
                        display: g.current,
                        x: w * (*x).clamp(0.0, 1.0) as f64,
                        y: h * (*y).clamp(0.0, 1.0) as f64,
                    });
                }
            }
            update
        };
        self.cmd(Command::Input { sid: self.sid()?, events })?;
        if let Some(p) = pointer {
            self.state.inner.lock().unwrap().pointer = Some(p);
        }
        Ok(())
    }

    pub fn set_clipboard(&self, text: String) -> ToolResult<()> {
        self.cmd(Command::Clipboard { sid: self.sid()?, text })
    }

    pub async fn wait_clipboard(&self, wait_ms: u64) -> (String, bool) {
        let start_seq = self.state.inner.lock().unwrap().clipboard_seq;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(5000));
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (text, seq) = {
                let g = self.state.inner.lock().unwrap();
                (g.clipboard.clone().unwrap_or_default(), g.clipboard_seq)
            };
            if seq != start_seq || tokio::time::Instant::now() >= deadline {
                return (text, seq != start_seq);
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return (text, false);
            }
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    pub fn status_json(&self) -> Value {
        let g = self.state.inner.lock().unwrap();
        json!({
            "open": g.closed.is_none(),
            "display": g.current,
            "displays": g.displays,
            "encoder": g.encoder,
            "pointer": g.pointer.as_ref().map(|p| json!({"display": p.display, "x": p.x.round() as u32, "y": p.y.round() as u32}))
        })
    }
}

impl SessionUi for DesktopSession {
    fn packet(&self, packet: Vec<u8>) -> Result<(), UiClosed> {
        if Kind::of(&packet) != Some(Kind::Video) {
            return Ok(());
        }
        let Some(h) = VideoHeader::decode_any(&packet) else { return Ok(()) };
        if h.stream == 0 {
            if let Some(sid) = self.sid.get().copied() {
                let _ = self.svc.ack(sid, h.stream, h.seq);
            }
            let mut g = self.state.inner.lock().unwrap();
            g.frames += 1;
            let id = g.frames;
            if h.key && h.codec == Codec::H264 {
                match media::payload(&packet) {
                    Some(data) => match decode::decode_h264_keyframe(data, h.width as u32, h.height as u32) {
                        Ok(rgb) => {
                            g.key = Some(KeyFrame { id, width: h.width, height: h.height, rgb });
                            g.key_error = None;
                        }
                        Err(e) => g.key_error = Some(e),
                    },
                    None => g.key_error = Some("video packet has no payload".into()),
                }
            }
        }
        self.state.notify.notify_waiters();
        Ok(())
    }

    fn event(&self, event: SessionEvent) -> Result<(), UiClosed> {
        self.state.on_event(&event);
        Ok(())
    }
}
