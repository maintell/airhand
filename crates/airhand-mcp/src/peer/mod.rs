use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use airhand_link::controller::{ConnectOptions, ControllerService, Frontend, SessionInfo};
use airhand_proto::signal::ResumeToken;
use serde_json::{Value, json};
use tokio::sync::{Mutex, OnceCell};

use crate::args::Args;
use crate::env::{McpDevice, McpEnv};
use crate::error::{ToolError, ToolResult, map_problem};
use crate::peer::desktop::DesktopSession;
use crate::peer::terminal::TerminalSession;

pub mod decode;
pub mod desktop;
pub mod exec;
pub mod files;
pub mod keys;
pub mod terminal;

pub const MAX_PEERS: usize = 16;
pub const IDLE_TTL: Duration = Duration::from_secs(30 * 60);

#[derive(Debug)]
pub struct Resolved {
    pub code: String,
    pub host_key: Option<String>,
    pub resume: Option<ResumeToken>,
    pub device: Option<McpDevice>,
}

pub fn new_handle() -> String {
    let bytes: [u8; 16] = rand::random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct Peer {
    pub handle: String,
    pub code: String,
    pub info: SessionInfo,
    pub host_key: String,
    pub created: Instant,
    pub last_used: StdMutex<Instant>,
    pub terminal: Arc<TerminalSession>,
    pub desktop: Mutex<Option<Arc<DesktopSession>>>,
    pub exec: Mutex<Option<exec::ExecState>>,
    pub exec_busy: Mutex<()>,
}

impl Peer {
    pub fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
    pub fn idle(&self) -> Duration {
        self.last_used.lock().unwrap().elapsed()
    }
    pub fn sid(&self) -> u32 {
        self.info.sid
    }
    pub fn summary(&self) -> Value {
        json!({ "peer": self.handle, "code": self.code, "host_name": self.info.host_name, "os": self.info.host_os })
    }
}

pub struct PeerManager {
    pub env: McpEnv,
    service: OnceCell<Arc<ControllerService>>,
    peers: StdMutex<HashMap<String, Arc<Peer>>>,
}

impl PeerManager {
    pub fn new(env: &McpEnv) -> Self {
        Self {
            env: McpEnv {
                link: env.link.clone(),
                identity: env.identity.clone(),
                devices: env.devices.clone(),
                version: env.version.clone(),
                session_guard: env.session_guard,
            },
            service: OnceCell::new(),
            peers: StdMutex::new(HashMap::new()),
        }
    }

    pub async fn service(&self) -> ToolResult<Arc<ControllerService>> {
        self.service
            .get_or_try_init(|| async {
                let report: airhand_link::net::Report = Arc::new(|_| {});
                let host_online: airhand_link::controller::HostOnline = Arc::new(|_| {});
                Ok::<_, ToolError>(Arc::new(ControllerService::start(
                    self.env.link.clone(),
                    tokio::runtime::Handle::current(),
                    report,
                    host_online,
                    self.env.identity.clone(),
                )))
            })
            .await
            .cloned()
    }

    pub fn resolve(&self, args: &Args) -> ToolResult<Resolved> {
        let code_arg = args.opt_str("code")?;
        let device_arg = args.opt_str("device")?;
        if let Some(code) = code_arg {
            let code = airhand_proto::parse_code(code)
                .ok_or_else(|| ToolError::new("invalid_code", "the control code isn't 6 digits"))?;
            let code = format!("{code:06}");
            let device = self.devices().into_iter().find(|d| d.code == code);
            let (host_key, resume) = device.as_ref().map_or((None, None), |d| (d.host_key.clone(), d.resume));
            return Ok(Resolved { code, host_key, resume, device });
        }
        let Some(query) = device_arg.filter(|s| !s.trim().is_empty()) else {
            return Err(ToolError::invalid("pass `device` (saved device name) or `code` (6-digit control code)"));
        };
        let q = query.trim().to_lowercase();
        if let Some(d) = self
            .devices()
            .into_iter()
            .find(|d| d.code == q || d.display_name().to_lowercase() == q || d.name.to_lowercase() == q)
        {
            return Ok(Resolved { code: d.code.clone(), host_key: d.host_key.clone(), resume: d.resume, device: Some(d) });
        }
        if let Some(code) = airhand_proto::parse_code(query) {
            return Ok(Resolved { code: format!("{code:06}"), host_key: None, resume: None, device: None });
        }
        Err(ToolError::new("invalid_device", format!("no saved device matches {query:?}"))
            .hint("call airhand_peer_list to see saved devices, or pass a 6-digit control code"))
    }

    pub fn devices(&self) -> Vec<McpDevice> {
        self.env.devices.clone()
    }

    pub async fn connect(&self, args: &Args) -> ToolResult<Arc<Peer>> {
        self.sweep(IDLE_TTL);
        if self.peers.lock().unwrap().len() >= MAX_PEERS {
            return Err(ToolError::new("too_many_peers", "too many peers are connected; disconnect one first"));
        }
        let resolved = self.resolve(args)?;
        let pairing = args.opt_str("pairing")?.map(str::to_owned);
        let svc = self.service().await?;
        let guard = self.env.session_guard.map(|new| new());
        let terminal = TerminalSession::new(svc.clone(), guard);
        let opts = ConnectOptions {
            terminal: true,
            host_key: resolved.host_key.clone(),
            resume: resolved.resume,
            pairing,
            ..ConnectOptions::default()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let info = loop {
            match svc.connect(&resolved.code, opts.clone(), terminal.clone(), Frontend::Browser).await {
                Ok(i) => break i,
                Err(airhand_link::Problem::NotConnected) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => return Err(map_problem(e)),
            }
        };
        terminal.bind(info.sid);
        let handle = new_handle();
        let peer = Arc::new(Peer {
            handle: handle.clone(),
            code: resolved.code,
            host_key: info.host_key.clone(),
            info,
            created: Instant::now(),
            last_used: StdMutex::new(Instant::now()),
            terminal,
            desktop: Mutex::new(None),
            exec: Mutex::new(None),
            exec_busy: Mutex::new(()),
        });
        self.peers.lock().unwrap().insert(handle, peer.clone());
        Ok(peer)
    }

    pub fn get(&self, handle: &str) -> ToolResult<Arc<Peer>> {
        let peer = self
            .peers
            .lock()
            .unwrap()
            .get(handle)
            .cloned()
            .ok_or_else(|| {
                ToolError::new("peer_not_found", "unknown or disconnected peer handle")
                    .hint("call airhand_peer_connect to get a new handle")
            })?;
        peer.touch();
        Ok(peer)
    }

    pub fn remove(&self, handle: &str) -> Option<Arc<Peer>> {
        self.peers.lock().unwrap().remove(handle)
    }

    /// 关闭全部 peer 的会话并清空句柄（应用关闭 MCP 服务 / 进程退出时）
    pub fn disconnect_all(&self) {
        let peers: Vec<Arc<Peer>> = self.peers.lock().unwrap().drain().map(|(_, p)| p).collect();
        if let Some(svc) = self.service.get() {
            for p in peers {
                svc.disconnect(p.sid());
            }
        }
    }

    pub fn list(&self) -> Vec<Arc<Peer>> {
        let mut peers: Vec<Arc<Peer>> = self.peers.lock().unwrap().values().cloned().collect();
        peers.sort_by(|a, b| b.created.cmp(&a.created));
        peers
    }

    pub fn sweep(&self, idle: Duration) {
        let mut peers = self.peers.lock().unwrap();
        let expired: Vec<String> = peers.iter().filter(|(_, p)| p.idle() >= idle).map(|(h, _)| h.clone()).collect();
        if expired.is_empty() {
            return;
        }
        let svc = self.service.get().cloned();
        for h in expired {
            if let Some(p) = peers.remove(&h)
                && let Some(svc) = &svc
            {
                svc.disconnect(p.sid());
            }
        }
    }

    pub async fn ensure_desktop(&self, peer: &Peer) -> ToolResult<Arc<DesktopSession>> {
        let mut slot = peer.desktop.lock().await;
        if let Some(d) = slot.as_ref() {
            if let Some((reason, retry)) = d.closed_status() {
                if !retry {
                    return Err(map_problem(reason));
                }
                // 会话被网络抖动等可恢复原因关闭：丢掉旧会话，下面重建
                *slot = None;
            } else {
                return Ok(d.clone());
            }
        }
        let svc = self.service().await?;
        let guard = self.env.session_guard.map(|new| new());
        let session = DesktopSession::new(svc.clone(), guard);
        let opts = ConnectOptions {
            host_key: Some(peer.host_key.clone()),
            settings: session.settings(true),
            ..ConnectOptions::default()
        };
        let info = svc
            .connect(&peer.code, opts, session.clone(), Frontend::Browser)
            .await
            .map_err(map_problem)?;
        session.bind(info.sid);
        session.wait_hello(Duration::from_secs(10)).await?;
        *slot = Some(session.clone());
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn env(devices: Vec<McpDevice>) -> McpEnv {
        McpEnv {
            link: Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "t".to_string(), "t".to_string()).unwrap()),
            identity: airhand_link::secure::Identity::generate(),
            devices,
            version: "0.5.8".into(),
            session_guard: None,
        }
    }
    fn dev(code: &str, alias: Option<&str>, name: &str) -> McpDevice {
        McpDevice {
            server: "127.0.0.1:4433".into(),
            code: code.into(),
            alias: alias.map(str::to_owned),
            name: name.into(),
            os: "Windows 11".into(),
            resume: None,
            host_key: None,
        }
    }

    #[test]
    fn resolves_device_by_alias_name_or_code_and_raw_code() {
        let m = PeerManager::new(&env(vec![dev("123456", Some("Build PC"), "DESKTOP-1"), dev("654321", None, "Lab Mac")]));
        let r = m.resolve(&crate::args::Args::new(json!({"device": "build pc"})).unwrap()).unwrap();
        assert_eq!(r.code, "123456");
        assert_eq!(r.device.as_ref().unwrap().display_name(), "Build PC");
        let r = m.resolve(&crate::args::Args::new(json!({"device": "LAB MAC"})).unwrap()).unwrap();
        assert_eq!(r.code, "654321");
        let r = m.resolve(&crate::args::Args::new(json!({"code": "123 456"})).unwrap()).unwrap();
        assert_eq!(r.code, "123456");
        let e = m.resolve(&crate::args::Args::new(json!({"device": "nope"})).unwrap()).unwrap_err();
        assert_eq!(e.code, "invalid_device");
        let e = m.resolve(&crate::args::Args::new(json!({})).unwrap()).unwrap_err();
        assert_eq!(e.code, "invalid_argument");
    }

    #[test]
    fn handles_are_128_bit_hex_and_never_repeat() {
        let a = new_handle();
        let b = new_handle();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
