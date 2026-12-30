//! 信令与会话中转（协议 v11）。
//!
//! 服务器只做三件事：
//! 1. 接入：校验设备 mTLS 证书/信任状态、`ClientHello` 与角色首条消息（`Register` / `Authenticate`）；
//! 2. 授权与会话：控制端 `Connect` 时调用控制面 `/internal/v1/authorize/session`，把 `GrantTicket`
//!    转给两端；被控端 `IncomingDecision` 接受后向两端发 `SessionReady`；
//! 3. 转发：两端的通道（单向流）与数据报按会话 ID 在两端之间原样转发（见 [`relay`]）。
//!
//! 不再有 6 位控制码、配对码、重连凭证或应用层 Noise 握手。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use airhand_link::wire::{read_frame, write_msg};
use airhand_proto::framing;
use airhand_proto::intro::MAX_MSG;
use airhand_proto::signal::{
    ClientHello, ConnectError, DevicePresence, ServerHello, ServerMsg,
};
use airhand_proto::{MAX_SIGNAL_MSG, Role, SIGNAL_VERSION};
use anyhow::{Context, Result, bail};
use quinn::{SendStream, VarInt};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::control::{ControlClient, TrustBundle, format_uuid, now_ms, rfc3339};

mod audit;
mod controller;
mod events;
mod host;
mod limits;
mod lock;
mod presence;
mod relay;
#[cfg(test)]
mod tests;

use limits::{Limiter, limiter_key};
use lock::{Rank, Ranked};
use relay::Session;

/// 握手、等第一条消息、等会话头最多等这么久
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 信任包过期时间（超过后中继拒绝新建连接，已建立会话继续）
pub(super) const TRUST_MAX_AGE: Duration = Duration::from_secs(300);

/// 关闭连接的原因（QUIC 的应用错误码，见协议 v11 设计文档 6.4）
pub(super) mod close {
    pub const REPLACED: u32 = 2;
    pub const SIGNAL: u32 = 3;
    pub const TOO_MANY_CONNECTIONS: u32 = 5;
    pub const UNAUTHORIZED: u32 = 6;
    pub const FORBIDDEN: u32 = 7;
    pub const VERSION: u32 = 8;
    pub const RATE_LIMITED: u32 = 9;
}

pub struct Config {
    pub max_sessions_per_host: usize,
    pub max_conns_per_ip: usize,
    /// 同一来源（IP）一分钟内向同一台被控端发起会话的上限
    pub connects_per_minute: usize,
    /// 一次粘贴经中转最多传多少字节（`None` 不限；`Some(0)` 中转不传文件，只能走直连）
    pub file_limit: Option<u64>,
    /// 本中继节点 ID（与控制面注册一致）
    pub relay_id: String,
    pub relay_name: String,
    pub relay_endpoint: String,
    /// 是否强制要求客户端提供受信任的设备证书（生产环境应为 true；单元测试可关）
    pub require_mtls: bool,
}

impl Config {
    pub const DEFAULT_MAX_CONNS_PER_IP: usize = 128;
    pub const DEFAULT_CONNECTS_PER_MINUTE: usize = 6;
    pub const DEFAULT_FILE_LIMIT: u64 = 50 << 20;
}

/// 信任包及上次拉取时间
pub struct TrustState {
    bundle: std::sync::RwLock<TrustBundle>,
    fetched_at: std::sync::Mutex<Instant>,
}

impl TrustState {
    pub fn new(bundle: TrustBundle) -> Self {
        Self {
            bundle: std::sync::RwLock::new(bundle),
            fetched_at: std::sync::Mutex::new(Instant::now()),
        }
    }

    pub fn get(&self) -> TrustBundle {
        self.bundle.read().unwrap().clone()
    }

    pub fn update(&self, bundle: TrustBundle) {
        *self.bundle.write().unwrap() = bundle;
        *self.fetched_at.lock().unwrap() = Instant::now();
    }

    pub fn is_stale(&self) -> bool {
        self.fetched_at.lock().unwrap().elapsed() > TRUST_MAX_AGE
    }

    /// 是否该在后台刷新信任包（在过期前刷新，避免新连接被 fail-closed 拒绝）
    pub fn needs_refresh(&self) -> bool {
        self.fetched_at.lock().unwrap().elapsed() > Duration::from_secs(240)
    }
}

/// Bounded signaling output. A non-reading peer is disconnected on overflow,
/// rather than retaining arbitrarily many replies or silently losing grants.
#[derive(Clone)]
pub(super) struct SignalTx {
    tx: mpsc::Sender<ServerMsg>,
    /// 列表只需要最新快照。
    presence: watch::Sender<DevicePresence>,
    conn: quinn::Connection,
}

impl SignalTx {
    pub(super) fn send(&self, msg: ServerMsg) -> Result<(), ()> {
        self.tx.try_send(msg).map_err(|_| {
            self.conn
                .close(VarInt::from_u32(close::SIGNAL), b"signal queue overflow");
        })
    }
}

pub(super) struct ConnEntry {
    pub device_id: [u8; 16],
    pub tenant_id: [u8; 16],
    pub role: Role,
    pub conn: quinn::Connection,
}

/// 已连接的控制端信息（用于会话交付与审批事件）
#[derive(Clone)]
pub(super) struct CtrlDelivery {
    pub conn_id: u64,
    pub peer: SocketAddr,
    pub name: String,
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub user_id: [u8; 16],
    pub tx: SignalTx,
}

/// 等待管理员审批的连接请求
pub(super) struct PendingApproval {
    pub ctrl: CtrlDelivery,
    pub req_id: u32,
    pub session_id: u64,
    pub target_device_id: [u8; 16],
    pub requested_scopes: u64,
    pub expires_at_ms: u64,
}

/// 等待管理员审批的动作许可
pub(super) struct PendingPermit {
    pub conn_id: u64,
    pub tx: SignalTx,
    pub req_id: u32,
    pub expires_at_ms: u64,
}

pub struct Broker {
    pub(super) cfg: Config,
    pub(super) control: Arc<dyn ControlClient>,
    pub(super) trust: Arc<TrustState>,
    // 锁的先后见 lock.rs 的 Rank（按字段顺序排）
    /// 在线的被控端（设备 ID → 登记）
    pub(super) hosts: Ranked<HashMap<[u8; 16], host::HostEntry>>,
    /// 会话（会话 ID → 两端）
    pub(super) sessions: Ranked<HashMap<u64, Session>>,
    /// 设备 ID → 等它上线的控制端
    pub(super) waiters: Ranked<HashMap<[u8; 16], Vec<Waiter>>>,
    pub(super) watchers: Ranked<presence::Watchers>,
    pub(super) connections: Ranked<HashMap<u64, ConnEntry>>,
    pub(super) pending_approvals: Ranked<HashMap<[u8; 16], PendingApproval>>,
    pub(super) pending_permits: Ranked<HashMap<[u8; 16], PendingPermit>>,
    /// 向同一台被控端发起会话的限速（来源 IP、控制端设备 ID、目标设备 ID）
    pub(super) connects: Limiter<(std::net::IpAddr, [u8; 16], [u8; 16])>,
    /// 审计批次上报限速（按连接）
    pub(super) audit_batches: Limiter<u64>,
    /// 每个来源现在有几条连接
    pub(super) conns: Ranked<HashMap<std::net::IpAddr, usize>>,
    next_conn: AtomicU64,
    /// 启动以来文件流一共转发了多少字节（见 [`relay`]）
    pub(super) file_bytes: Arc<AtomicU64>,
}

pub(super) struct Waiter {
    pub conn_id: u64,
    pub tx: SignalTx,
}

/// 服务器现在的状况（[`Broker::stats`]）
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// 连着服务器的被控端（登记成功）
    pub hosts: usize,
    /// 会话：已 `SessionReady` 或等待被控端决定
    pub sessions: usize,
    /// 其中等待被控端接受的
    pub starting: usize,
}

async fn writer_loop(
    mut send: SendStream,
    mut rx: mpsc::Receiver<ServerMsg>,
    mut presence: watch::Receiver<DevicePresence>,
) {
    loop {
        let msg = tokio::select! {
            m = rx.recv() => match m {
                Some(m) => m,
                None => break,
            },
            Ok(()) = presence.changed() => ServerMsg::DevicePresence(presence.borrow_and_update().clone()),
        };
        if write_msg(&mut send, &msg).await.is_err() {
            break;
        }
    }
}

pub(super) fn observed(conn: &quinn::Connection) -> SocketAddr {
    let a = conn.remote_address();
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

impl Broker {
    pub fn new(
        cfg: Config,
        control: Arc<dyn ControlClient>,
        trust: Arc<TrustState>,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            control,
            trust,
            hosts: Ranked::default_with(Rank::Hosts),
            sessions: Ranked::default_with(Rank::Sessions),
            waiters: Ranked::default_with(Rank::Waiters),
            watchers: Ranked::default_with(Rank::Watchers),
            connections: Ranked::default_with(Rank::Connections),
            pending_approvals: Ranked::default_with(Rank::Approvals),
            pending_permits: Ranked::default_with(Rank::Permits),
            connects: Limiter::new(Rank::Connects, limits::CONNECT_WINDOW),
            audit_batches: Limiter::new(Rank::Audit, limits::AUDIT_WINDOW),
            conns: Ranked::default_with(Rank::Conns),
            next_conn: AtomicU64::new(1),
            file_bytes: Arc::default(),
        })
    }

    /// 周期性清理过期数据。
    pub async fn janitor(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let now = Instant::now();
            let now_ms = now_ms();
            self.expire_sessions(now, now_ms);
            self.expire_approvals(now_ms);
            self.connects.cleanup();
            self.audit_batches.cleanup();
        }
    }

    /// 服务器现在的状况（定时记进日志）
    pub fn stats(&self) -> Stats {
        let hosts = self.hosts.lock().len();
        let (sessions, starting) = self.session_counts();
        Stats {
            hosts,
            sessions,
            starting,
        }
    }

    /// 启动以来文件流（剪贴板里的文件）一共经中转转发了多少字节
    pub fn relayed_file_bytes(&self) -> u64 {
        self.file_bytes.load(Ordering::Relaxed)
    }

    pub async fn handle_incoming(self: Arc<Self>, incoming: quinn::Incoming) {
        let remote = incoming.remote_address();
        let peer = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let conn = match timeout(HANDSHAKE_TIMEOUT, incoming).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                debug!(%peer, "handshake failed: {e}");
                return;
            }
            Err(_) => {
                debug!(%peer, "handshake timed out");
                return;
            }
        };
        let Some(_slot) = self.admit(limiter_key(peer.ip())) else {
            info!(%peer, "too many connections from this network, refusing");
            conn.close(
                VarInt::from_u32(close::TOO_MANY_CONNECTIONS),
                b"too many connections from this network",
            );
            return;
        };
        if let Err(e) = self.handle_conn(conn.clone(), peer).await {
            debug!(%peer, "connection ended: {e:#}");
        }
        conn.close(VarInt::from_u32(0), b"bye");
    }

    async fn handle_conn(self: &Arc<Self>, conn: quinn::Connection, peer: SocketAddr) -> Result<()> {
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = timeout(HANDSHAKE_TIMEOUT, conn.accept_bi())
            .await
            .context("timed out waiting for the control stream")??;
        let mut buf = Vec::new();
        let got = timeout(
            HANDSHAKE_TIMEOUT,
            read_frame(&mut recv, MAX_SIGNAL_MSG, &mut buf),
        )
        .await
        .context("timed out waiting for Hello")??;
        if !got {
            bail!("peer closed the stream");
        }
        let hello: ClientHello =
            framing::decode_known(&buf).context("the first message must be ClientHello")?;
        let mut server_hello = ServerHello::new(self.cfg.file_limit, now_ms());
        if hello.role == Role::Observe && hello.version == SIGNAL_VERSION {
            server_hello.observed = Some(observed(&conn));
            write_msg(&mut send, &server_hello).await?;
            send.finish()?;
            let _ = timeout(HANDSHAKE_TIMEOUT, send.stopped()).await;
            return Ok(());
        }
        if hello.version != SIGNAL_VERSION {
            info!(%peer, version = hello.version, "rejected client: signal version mismatch");
            write_msg(&mut send, &server_hello).await?;
            send.finish()?;
            let _ = timeout(HANDSHAKE_TIMEOUT, send.stopped()).await;
            return Ok(());
        }
        if !hello.role.is_known() || hello.role == Role::Observe {
            send.finish()?;
            bail!("unknown role {:?}", hello.role);
        }
        if let Err((code, reason)) = self.verify_client_identity(&conn, &hello) {
            info!(%peer, reason, "client rejected");
            conn.close(VarInt::from_u32(code), reason.as_bytes());
            return Ok(());
        }
        write_msg(&mut send, &server_hello).await?;
        let mut name = hello.name.clone();
        let mut os = hello.os.clone();
        for field in [&mut name, &mut os] {
            if let Some((end, _)) = field.char_indices().nth(64) {
                field.truncate(end);
            }
        }
        let role = hello.role;
        let tenant_id = hello.tenant_id;
        let device_id = hello.device_id;
        info!(
            %peer,
            conn_id,
            ?role,
            %name,
            %os,
            device = %format_uuid(&device_id),
            version = hello.version,
            "client connected"
        );

        let (tx, rx) = mpsc::channel::<ServerMsg>(64);
        let (presence, snapshots) = watch::channel(DevicePresence::default());
        let tx = SignalTx {
            tx,
            presence,
            conn: conn.clone(),
        };
        let writer_conn = conn.clone();
        let writer = tokio::spawn(async move {
            writer_loop(send, rx, snapshots).await;
            writer_conn.close(VarInt::from_u32(close::SIGNAL), b"signal writer ended");
        });
        let acceptor = tokio::spawn(self.clone().accept_lanes(conn.clone(), conn_id, role));
        let datagrams = tokio::spawn(self.clone().relay_datagrams(conn.clone(), conn_id));
        self.connections.lock().insert(
            conn_id,
            ConnEntry {
                device_id,
                tenant_id,
                role,
                conn: conn.clone(),
            },
        );

        let res = match role {
            Role::Host => {
                let host = host::HostCtx {
                    conn_id,
                    peer,
                    name: name.clone(),
                    os: os.clone(),
                    tenant_id,
                    device_id,
                    tx: tx.clone(),
                    conn: conn.clone(),
                };
                self.host_loop(host, recv, &mut buf).await
            }
            Role::Controller => {
                self.controller_loop(
                    conn_id, peer, name.clone(), tenant_id, device_id, tx.clone(), recv, &mut buf,
                )
                .await
            }
            _ => Ok(()),
        };

        acceptor.abort();
        datagrams.abort();
        writer.abort();
        self.cleanup_conn(conn_id, role, device_id, peer);
        info!(%peer, conn_id, ?role, "client disconnected");
        res
    }

    fn verify_client_identity(&self, conn: &quinn::Connection, hello: &ClientHello) -> std::result::Result<(), (u32, &'static str)> {
        let trust = self.trust.get();
        if self.trust.is_stale() {
            return Err((close::FORBIDDEN, "trust bundle is stale"));
        }
        let cert = crate::identity::peer_device_identity(conn);
        if let Some(cid) = cert {
            if cid.tenant_id != hello.tenant_id || cid.device_id != hello.device_id {
                return Err((close::UNAUTHORIZED, "client identity does not match certificate"));
            }
            if trust.suspended_device_ids.contains(&cid.device_id)
                || trust.revoked_device_ids.contains(&cid.device_id)
            {
                return Err((close::FORBIDDEN, "device is not active"));
            }
            let serial = crate::identity::normalize_serial(&cid.serial);
            if trust
                .revoked_cert_serials
                .iter()
                .any(|s| crate::identity::normalize_serial(s) == serial)
            {
                return Err((close::FORBIDDEN, "certificate revoked"));
            }
        } else if self.cfg.require_mtls {
            return Err((close::UNAUTHORIZED, "client certificate required"));
        } else {
            if hello.tenant_id == [0; 16] || hello.device_id == [0; 16] {
                return Err((close::UNAUTHORIZED, "missing device identity"));
            }
            if trust.suspended_device_ids.contains(&hello.device_id)
                || trust.revoked_device_ids.contains(&hello.device_id)
            {
                return Err((close::FORBIDDEN, "device is not active"));
            }
        }
        Ok(())
    }

    fn cleanup_conn(&self, conn_id: u64, role: Role, device_id: [u8; 16], _peer: SocketAddr) {
        self.watchers.lock().remove(&conn_id);
        {
            let mut waiters = self.waiters.lock();
            waiters.retain(|_, list| {
                list.retain(|w| w.conn_id != conn_id);
                !list.is_empty()
            });
        }
        self.pending_approvals
            .lock()
            .retain(|_, p| p.ctrl.conn_id != conn_id);
        self.pending_permits
            .lock()
            .retain(|_, p| p.conn_id != conn_id);
        self.connections.lock().remove(&conn_id);
        let session_ids: Vec<u64> = {
            let sessions = self.sessions.lock();
            sessions
                .iter()
                .filter(|(_, s)| match role {
                    Role::Host => s.host_conn_id == conn_id,
                    _ => s.ctrl_conn_id == conn_id,
                })
                .map(|(id, _)| *id)
                .collect()
        };
        for id in session_ids {
            self.end_session(id, airhand_proto::signal::SessionCloseReason::Transport, true);
        }
        if role == Role::Host {
            let removed = {
                let mut hosts = self.hosts.lock();
                if hosts.get(&device_id).is_some_and(|h| h.conn_id == conn_id) {
                    hosts.remove(&device_id)
                } else {
                    None
                }
            };
            if removed.is_some() {
                self.presence_changed(&device_id, false);
                let ev = json!({
                    "type": "device.offline",
                    "deviceId": format_uuid(&device_id),
                    "at": rfc3339(now_ms()),
                });
                let control = self.control.clone();
                let relay_id = self.cfg.relay_id.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = control.post_events(&relay_id, vec![ev]).await;
                    });
                }
            }
        }
    }

    /// 在线的被控端列表（用于可见性过滤）
    pub(super) fn online_host_ids(&self) -> HashSet<[u8; 16]> {
        self.hosts.lock().keys().copied().collect()
    }

    /// 控制面事件入口（由 main 的事件长轮询循环调用）
    pub async fn handle_control_event(self: &Arc<Self>, event: Value) {
        self.on_control_event(event).await;
    }

    pub(super) fn relay_post_events(&self, events: Vec<Value>) {
        if events.is_empty() {
            return;
        }
        let control = self.control.clone();
        let relay_id = self.cfg.relay_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = control.post_events(&relay_id, events).await;
            });
        }
    }
}
