use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use airhand_link::Problem;
use airhand_link::console::SessionGuard;
use airhand_link::controller::{Command, ControllerService, SessionEvent, SessionUi, UiClosed};
use airhand_proto::session::Platform;
use airhand_proto::terminal::TermError;
use tokio::sync::Notify;

use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult, map_problem, map_term_error};

const READ_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct TermInfo {
    pub opened: bool,
    pub offset: u64,
    pub pending: String,
    pub dropped_bytes: u64,
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub failed: Option<(TermError, Option<String>)>,
}

#[derive(Debug, Clone, Default)]
pub struct ReadOutcome {
    pub output: String,
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub dropped_bytes: u64,
    pub failed: Option<(TermError, Option<String>)>,
    pub closed: Option<Problem>,
}

pub struct TerminalState {
    inner: Mutex<Inner>,
    notify: Notify,
}

struct Inner {
    terms: HashMap<u32, TermInfo>,
    platform: Option<Platform>,
    closed: Option<Problem>,
}

impl TerminalState {
    pub const LIMIT: usize = READ_LIMIT;

    pub fn new() -> Self {
        Self { inner: Mutex::new(Inner { terms: HashMap::new(), platform: None, closed: None }), notify: Notify::new() }
    }

    pub fn on_event(&self, ev: &SessionEvent) {
        {
            let mut g = self.inner.lock().unwrap();
            match ev {
                SessionEvent::Hello { platform, .. } => g.platform = Some(*platform),
                SessionEvent::TerminalOpened { term, offset, .. } => {
                    let t = g.terms.entry(*term).or_default();
                    t.opened = true;
                    t.offset = *offset;
                }
                SessionEvent::TerminalOutput { term, data, bytes } => {
                    let t = g.terms.entry(*term).or_default();
                    t.pending.push_str(data);
                    t.offset += u64::from(*bytes);
                    if t.pending.len() > Self::LIMIT {
                        let mut cut = t.pending.len() - Self::LIMIT;
                        while cut < t.pending.len() && !t.pending.is_char_boundary(cut) {
                            cut += 1;
                        }
                        t.pending.drain(..cut);
                        t.dropped_bytes += cut as u64;
                    }
                }
                SessionEvent::TerminalExited { term, code } => {
                    let t = g.terms.entry(*term).or_default();
                    t.exited = true;
                    t.exit_code = *code;
                }
                SessionEvent::TerminalFailed { term, error, detail } => {
                    let t = g.terms.entry(*term).or_default();
                    t.failed = Some((*error, detail.clone()));
                }
                SessionEvent::Closed { reason, .. } => g.closed = Some(reason.clone()),
                _ => return,
            }
        }
        self.notify.notify_waiters();
    }

    pub fn platform(&self) -> Option<Platform> {
        self.inner.lock().unwrap().platform
    }
    pub fn closed(&self) -> Option<Problem> {
        self.inner.lock().unwrap().closed.clone()
    }
    pub fn register(&self, term: u32) {
        self.inner.lock().unwrap().terms.entry(term).or_default();
    }
    pub fn ack_offset(&self, term: u32) -> Option<u64> {
        self.inner.lock().unwrap().terms.get(&term).map(|t| t.offset)
    }
    pub fn dropped_bytes(&self, term: u32) -> u64 {
        self.inner.lock().unwrap().terms.get(&term).map_or(0, |t| t.dropped_bytes)
    }

    pub fn read(&self, term: u32, max_bytes: usize) -> ReadOutcome {
        let mut g = self.inner.lock().unwrap();
        let closed = g.closed.clone();
        let Some(t) = g.terms.get_mut(&term) else {
            return ReadOutcome { closed, ..Default::default() };
        };
        let mut cut = max_bytes.min(t.pending.len());
        while cut > 0 && !t.pending.is_char_boundary(cut) {
            cut -= 1;
        }
        let output = t.pending.drain(..cut).collect();
        ReadOutcome {
            output,
            exited: t.exited,
            exit_code: t.exit_code,
            timed_out: false,
            dropped_bytes: t.dropped_bytes,
            failed: t.failed.clone(),
            closed,
        }
    }

    async fn wait(&self, term: u32, wait_ms: u64, max_bytes: usize, cancel: &Cancel) -> ReadOutcome {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.read(term, max_bytes);
            if !r.output.is_empty() || r.exited || r.failed.is_some() || r.closed.is_some() {
                return r;
            }
            let now = tokio::time::Instant::now();
            if wait_ms == 0 || now >= deadline {
                return ReadOutcome { timed_out: true, ..r };
            }
            let left = deadline - now;
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(left) => {
                    return ReadOutcome { timed_out: true, ..self.read(term, max_bytes) };
                }
                _ = cancel.cancelled() => {
                    return ReadOutcome { timed_out: true, ..self.read(term, max_bytes) };
                }
            }
        }
    }
}

impl Default for TerminalState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct TerminalSession {
    svc: Arc<ControllerService>,
    sid: OnceLock<u32>,
    state: Arc<TerminalState>,
    next_term: std::sync::atomic::AtomicU32,
    _guard: Option<SessionGuard>,
}

impl TerminalSession {
    pub fn new(svc: Arc<ControllerService>, guard: Option<SessionGuard>) -> Arc<Self> {
        Arc::new(Self {
            svc,
            sid: OnceLock::new(),
            state: Arc::new(TerminalState::new()),
            next_term: std::sync::atomic::AtomicU32::new(1),
            _guard: guard,
        })
    }
    pub fn bind(&self, sid: u32) {
        let _ = self.sid.set(sid);
    }
    fn sid(&self) -> ToolResult<u32> {
        self.sid.get().copied().ok_or_else(|| ToolError::new("session_ended", "the terminal session isn't ready yet"))
    }
    pub fn state(&self) -> &Arc<TerminalState> {
        &self.state
    }
    pub fn term_exists(&self, term: u32) -> bool {
        self.state.inner.lock().unwrap().terms.contains_key(&term)
    }
    pub fn alive(&self) -> bool {
        self.state.closed().is_none()
    }

    pub async fn open(&self, cols: u16, rows: u16) -> ToolResult<u32> {
        let term = self.next_term.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.state.register(term);
        let size = airhand_proto::terminal::TermSize { cols, rows }.sanitized();
        self.svc
            .command(Command::TerminalOpen { sid: self.sid()?, term, size, resume: None })
            .map_err(map_problem)?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(err) = self.state.closed() {
                return Err(map_problem(err));
            }
            {
                let g = self.state.inner.lock().unwrap();
                if let Some(t) = g.terms.get(&term) {
                    if let Some((e, detail)) = &t.failed {
                        return Err(map_term_error(e.clone(), detail.clone(), term));
                    }
                    if t.opened {
                        return Ok(term);
                    }
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ToolError::new("timeout", "the host didn't open the terminal in time"));
            }
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    pub fn write(&self, term: u32, data: &str) -> ToolResult<usize> {
        if data.len() > 4 * 1024 * 1024 {
            return Err(ToolError::invalid("terminal input is limited to 4 MiB"));
        }
        self.svc
            .command(Command::TerminalInput { sid: self.sid()?, term, data: data.to_owned() })
            .map_err(map_problem)?;
        Ok(data.len())
    }

    pub async fn read(&self, term: u32, wait_ms: u64, max_bytes: usize, cancel: &Cancel) -> ToolResult<ReadOutcome> {
        let wait_ms = wait_ms.min(30_000);
        let max_bytes = max_bytes.clamp(1, 1024 * 1024);
        let r = self.state.wait(term, wait_ms, max_bytes, cancel).await;
        if let Some((e, detail)) = r.failed.clone() {
            return Err(map_term_error(e, detail, term));
        }
        if let Some(closed) = r.closed.clone() {
            return Err(map_problem(closed));
        }
        Ok(r)
    }

    pub fn resize(&self, term: u32, cols: u16, rows: u16) -> ToolResult<()> {
        let size = airhand_proto::terminal::TermSize { cols, rows }.sanitized();
        self.svc.command(Command::TerminalResize { sid: self.sid()?, term, size }).map_err(map_problem)
    }
    pub fn close(&self, term: u32) -> ToolResult<()> {
        self.svc.command(Command::TerminalClose { sid: self.sid()?, term }).map_err(map_problem)
    }
}

impl SessionUi for TerminalSession {
    fn packet(&self, _packet: Vec<u8>) -> Result<(), UiClosed> {
        Ok(())
    }
    fn event(&self, event: SessionEvent) -> Result<(), UiClosed> {
        self.state.on_event(&event);
        if let (SessionEvent::TerminalOutput { term, .. }, Some(sid)) = (&event, self.sid.get().copied())
            && let Some(offset) = self.state.ack_offset(*term)
        {
            let _ = self.svc.command(Command::TerminalAck { sid, term: *term, offset });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opened(offset: u64) -> SessionEvent {
        SessionEvent::TerminalOpened { term: 1, token: "aa".into(), offset, resumed: false, number: None, replay: 0 }
    }
    fn output(term: u32, data: &str, bytes: u32) -> SessionEvent {
        SessionEvent::TerminalOutput { term, data: data.into(), bytes }
    }

    #[test]
    fn output_buffers_and_acks_by_bytes() {
        let s = TerminalState::new();
        s.on_event(&opened(0));
        s.on_event(&output(1, "hello\r\n", 7));
        let r = s.read(1, 1024);
        assert_eq!(r.output, "hello\r\n");
        assert_eq!(s.ack_offset(1), Some(7));
        assert_eq!(s.platform(), None);
        s.on_event(&output(1, &"x".repeat(TerminalState::LIMIT + 10), (TerminalState::LIMIT + 10) as u32));
        let r = s.read(1, 8);
        assert_eq!(r.output.len(), 8);
        assert_eq!(s.dropped_bytes(1), 10);
    }

    #[test]
    fn failure_is_reported() {
        let s = TerminalState::new();
        s.on_event(&SessionEvent::TerminalFailed { term: 1, error: TermError::NoUser, detail: Some("nobody".into()) });
        let r = s.read(1, 10);
        assert!(matches!(r.failed, Some((TermError::NoUser, Some(_)))));
    }
}
