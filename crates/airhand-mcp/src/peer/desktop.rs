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
    closed: Option<Problem>,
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
                closed: None,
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
                SessionEvent::Closed { reason, .. } => g.closed = Some(reason.clone()),
                _ => {}
            }
        }
        self.notify.notify_waiters();
    }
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

impl DesktopSession {
    pub fn new(svc: Arc<ControllerService>, guard: Option<SessionGuard>) -> Arc<Self> {
        Arc::new(Self { svc, sid: OnceLock::new(), state: Arc::new(DesktopState::new()), _guard: guard })
    }
    pub fn bind(&self, sid: u32) {
        let _ = self.sid.set(sid);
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

    pub async fn screenshot(&self, display: Option<u8>, max_width: u32, cancel: &Cancel) -> ToolResult<ScreenshotOut> {
        let target = self.ensure_display(display).await?;
        let baseline = self.state.inner.lock().unwrap().frames;
        self.cmd(Command::Settings { sid: self.sid()?, settings: self.settings(false) })?;
        self.cmd(Command::Keyframe { sid: self.sid()?, stream: 0 })?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let frame = loop {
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
                    break k;
                }
                if let Some(p) = &g.closed {
                    return Err(map_problem(p.clone()));
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() || cancel.is_cancelled() {
                let err = self.state.inner.lock().unwrap().key_error.clone();
                let msg = match err {
                    Some(e) => format!("the host's keyframe couldn't be decoded: {e}"),
                    None => "the host didn't send a fresh keyframe in time".to_string(),
                };
                return Err(
                    ToolError::new("screenshot_failed", msg).hint("check the host screen state; it may be locked or missing capture permission")
                );
            }
            let _ = tokio::time::timeout(left, notified).await;
        };
        let _ = self.cmd(Command::Settings { sid: self.sid()?, settings: self.settings(true) });
        let native_w = target.width.max(1);
        let native_h = target.height.max(1);
        let (rgb, img_w, img_h) = decode::downscale_rgb(&frame.rgb, frame.width as u32, frame.height as u32, max_width);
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

    pub async fn input(&self, events: Vec<InputEvent>) -> ToolResult<()> {
        self.cmd(Command::Input { sid: self.sid()?, events })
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
            "open": true,
            "display": g.current,
            "displays": g.displays,
            "encoder": g.encoder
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
