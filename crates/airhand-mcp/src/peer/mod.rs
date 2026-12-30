use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use airhand_link::controller::{ConnectOptions, ControllerService, Frontend, SessionInfo};
use airhand_link::secure;
use serde_json::{Value, json};
use tokio::sync::{Mutex, OnceCell};

use crate::args::Args;
use crate::env::{McpDevice, McpEnv, agent_scopes};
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
    pub device_id: String,
    pub device: Option<McpDevice>,
}

pub fn new_handle() -> String {
    let bytes: [u8; 16] = rand::random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// UUID（带或不带连字符）规范化为小写带连字符形式；非法返回 None。
pub fn normalize_uuid(s: &str) -> Option<String> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let clean = clean.to_ascii_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &clean[0..8],
        &clean[8..12],
        &clean[12..16],
        &clean[16..20],
        &clean[20..32]
    ))
}

/// 工具调用默认向被控端请求许可的 scope 名称（本地 MCP 工具 → 控制面 agent.* scope）。
pub fn tool_scope(name: &str) -> Option<&'static str> {
    Some(match name {
        "airhand_terminal_open"
        | "airhand_terminal_write"
        | "airhand_terminal_read"
        | "airhand_terminal_resize"
        | "airhand_terminal_close" => "agent.terminal",
        "airhand_exec" => "agent.exec",
        "airhand_displays" | "airhand_screenshot" | "airhand_zoom" | "airhand_cursor_position" => {
            "agent.screen"
        }
        "airhand_mouse_move"
        | "airhand_mouse_click"
        | "airhand_mouse_drag"
        | "airhand_mouse_down"
        | "airhand_mouse_up"
        | "airhand_scroll"
        | "airhand_key"
        | "airhand_hold_key"
        | "airhand_type_text"
        | "airhand_release_all"
        | "airhand_actions" => "agent.input",
        "airhand_clipboard_get" | "airhand_clipboard_set" => "agent.clipboard",
        "airhand_read_file" | "airhand_write_file" => "agent.files",
        _ => return None,
    })
}

fn is_desktop_scope(scope: &str) -> bool {
    matches!(scope, "agent.screen" | "agent.input" | "agent.clipboard")
}

pub struct Peer {
    pub handle: String,
    pub device_id: String,
    pub info: SessionInfo,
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
        json!({ "peer": self.handle, "device_id": self.device_id, "host_name": self.info.host_name, "os": self.info.host_os })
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
                token_watch: env.token_watch.clone(),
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
                let svc = Arc::new(ControllerService::start(
                    self.env.link.clone(),
                    tokio::runtime::Handle::current(),
                    report,
                    host_online,
                    self.env.identity.clone(),
                ));
                // 令牌刷新后控制器在重连时使用新令牌（已有会话/连接不打断）
                if let Some(mut tokens) = self.env.token_watch.clone() {
                    svc.set_user_token(tokens.borrow_and_update().clone());
                    let svc = svc.clone();
                    tokio::spawn(async move {
                        while tokens.changed().await.is_ok() {
                            svc.set_user_token(tokens.borrow_and_update().clone());
                        }
                    });
                }
                Ok::<_, ToolError>(svc)
            })
            .await
            .cloned()
    }

    pub fn resolve(&self, args: &Args) -> ToolResult<Resolved> {
        let Some(query) = args.opt_str("device")?.filter(|s| !s.trim().is_empty()) else {
            return Err(ToolError::invalid("pass `device` (device name or UUID)"));
        };
        let q = query.trim().to_lowercase();
        let q_uuid = normalize_uuid(&q);
        if let Some(d) = self.devices().into_iter().find(|d| {
            d.display_name.to_lowercase() == q
                || d.device_id.to_lowercase() == q
                || normalize_uuid(&d.device_id) == q_uuid
        }) {
            let id = normalize_uuid(&d.device_id).unwrap_or_else(|| d.device_id.clone());
            return Ok(Resolved { device_id: id, device: Some(d) });
        }
        if let Some(id) = q_uuid {
            return Ok(Resolved { device_id: id, device: None });
        }
        Err(ToolError::new("invalid_device", format!("no device matches {query:?}"))
            .hint("call airhand_peer_list to see available devices, or pass a device UUID"))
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
        let svc = self.service().await?;
        let guard = self.env.session_guard.map(|new| new());
        let terminal = TerminalSession::new(svc.clone(), guard);
        let opts = ConnectOptions {
            terminal: true,
            scopes: agent_scopes(),
            ..ConnectOptions::default()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let info = loop {
            match svc.connect(&resolved.device_id, opts.clone(), terminal.clone(), Frontend::Browser).await {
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
            device_id: resolved.device_id,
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

    /// 工具执行前向被控端申请并校验 PermitToken；返回 (sid, scope_idx) 供调用结束后释放。
    pub async fn authorize_tool(
        &self,
        tool: &str,
        scope: &str,
        args: &Value,
    ) -> ToolResult<Option<(u32, u32)>> {
        let Some(handle) = args.get("peer").and_then(Value::as_str) else {
            return Ok(None);
        };
        let peer = self.get(handle)?;
        let idx = airhand_proto::access::scope_index(scope)
            .ok_or_else(|| ToolError::new("invalid_scope", format!("unknown scope {scope}")))?;
        let sid = if is_desktop_scope(scope) {
            // 桌面类工具（画面/输入/剪贴板）在独立的桌面会话上执行
            self.ensure_desktop(&peer).await?.bound_sid().ok_or_else(|| {
                ToolError::new("session_ended", "the desktop session isn't ready yet")
            })?
        } else {
            peer.sid()
        };
        let bytes = serde_json::to_vec(args).map_err(|e| ToolError::invalid(e.to_string()))?;
        let digest = secure::digest_args(&bytes);
        let svc = self.service().await?;
        svc.authorize_tool(sid, tool, idx, digest)
            .await
            .map_err(|p| map_problem(p))?;
        Ok(Some((sid, idx)))
    }

    pub async fn release_tool(&self, sid: u32, scope_idx: u32) {
        if let Ok(svc) = self.service().await {
            let _ = svc.release_tool(sid, scope_idx);
        }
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
            scopes: agent_scopes(),
            settings: session.settings(true),
            ..ConnectOptions::default()
        };
        let info = svc
            .connect(&peer.device_id, opts, session.clone(), Frontend::Browser)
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
            token_watch: None,
        }
    }
    fn dev(id: &str, name: &str, os: &str) -> McpDevice {
        McpDevice {
            device_id: id.into(),
            display_name: name.into(),
            os: os.into(),
            online: true,
        }
    }

    #[test]
    fn resolves_device_by_name_or_uuid() {
        let a = "01a2bc92-d08a-7e05-8b3c-3e5fd8480c5f";
        let b = "01a2bc92-d0ba-7311-92e9-474236cdd6c3";
        let m = PeerManager::new(&env(vec![dev(a, "Build PC", "Windows 11"), dev(b, "Lab Mac", "macOS")]));
        let r = m.resolve(&crate::args::Args::new(json!({"device": "build pc"})).unwrap()).unwrap();
        assert_eq!(r.device_id, a);
        assert_eq!(r.device.as_ref().unwrap().display_name(), "Build PC");
        let r = m.resolve(&crate::args::Args::new(json!({"device": "LAB MAC"})).unwrap()).unwrap();
        assert_eq!(r.device_id, b);
        // 直接传 UUID（带/不带连字符）也可以
        let r = m.resolve(&crate::args::Args::new(json!({"device": a.replace('-', "")})).unwrap()).unwrap();
        assert_eq!(r.device_id, a);
        let r = m.resolve(&crate::args::Args::new(json!({"device": "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"})).unwrap()).unwrap();
        assert_eq!(r.device_id, "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b");
        assert!(r.device.is_none());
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

    #[test]
    fn every_remote_tool_maps_to_a_valid_agent_scope() {
        let scoped = [
            ("airhand_terminal_open", "agent.terminal"),
            ("airhand_terminal_write", "agent.terminal"),
            ("airhand_terminal_read", "agent.terminal"),
            ("airhand_terminal_resize", "agent.terminal"),
            ("airhand_terminal_close", "agent.terminal"),
            ("airhand_exec", "agent.exec"),
            ("airhand_displays", "agent.screen"),
            ("airhand_screenshot", "agent.screen"),
            ("airhand_zoom", "agent.screen"),
            ("airhand_cursor_position", "agent.screen"),
            ("airhand_mouse_move", "agent.input"),
            ("airhand_mouse_click", "agent.input"),
            ("airhand_mouse_drag", "agent.input"),
            ("airhand_mouse_down", "agent.input"),
            ("airhand_mouse_up", "agent.input"),
            ("airhand_scroll", "agent.input"),
            ("airhand_key", "agent.input"),
            ("airhand_hold_key", "agent.input"),
            ("airhand_type_text", "agent.input"),
            ("airhand_release_all", "agent.input"),
            ("airhand_actions", "agent.input"),
            ("airhand_clipboard_get", "agent.clipboard"),
            ("airhand_clipboard_set", "agent.clipboard"),
            ("airhand_read_file", "agent.files"),
            ("airhand_write_file", "agent.files"),
        ];
        for (name, scope) in scoped {
            assert_eq!(tool_scope(name), Some(scope), "{name}");
            assert!(airhand_proto::access::scope_index(scope).is_some(), "{scope}");
        }
        for local in [
            "airhand_peer_list",
            "airhand_peer_connect",
            "airhand_peer_status",
            "airhand_peer_disconnect",
            "airhand_wait",
        ] {
            assert_eq!(tool_scope(local), None, "{local}");
        }
        // 注册表中的每个工具都在映射里（要么有 scope，要么明确本地工具）
        for t in crate::tools::registry() {
            assert!(tool_scope(t.name).is_some() || !t.name.starts_with("airhand_") || matches!(
                t.name,
                "airhand_peer_list" | "airhand_peer_connect" | "airhand_peer_status" | "airhand_peer_disconnect" | "airhand_wait"
            ), "unmapped tool {}", t.name);
        }
    }
}
