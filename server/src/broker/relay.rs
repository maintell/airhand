//! 会话中转（v11）。会话由 [`super::controller`] 授权后登记（[`Broker::add_session`]），
//! 被控端 `IncomingDecision{accept:true}` 后标记为 ready；从那时起：
//!
//! * 每条流的头只携带会话 ID 和通道编号。中转按通道设置优先级，成批转发已有的 `Bytes` 块（[`pipe`]），不解析负载；
//! * 控制和大块通道每端各一条常驻流；视频每帧一条流，文件每次取用一条流；
//! * 文件流仍受 `Config::file_limit` 约束；流 reset / 叫停原样传递；
//! * 会话的数据报按开头的会话 ID 在两端之间原样转发；
//! * 只有 ready 的会话才接受通道与数据报转发。
//!
//! 任何一端的控制通道（0 号）结束，整个会话结束：其它通道随之断开、不再转发数据报、归还会话槽位。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use airhand_proto::files::{self, reset};
use airhand_proto::signal::{SessionCloseReason, ServerMsg};
use airhand_proto::{
    MAX_FILE_STREAMS, MAX_FRAME_STREAMS, Role, SessionHeader, SessionLane, datagram,
};
use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use quinn::{ReadError, RecvStream, SendStream, VarInt, WriteError};
use rand::Rng;
use serde_json::json;
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, info};

use super::limits::SlotGuard;
use super::{Broker, HANDSHAKE_TIMEOUT, SignalTx};
use crate::control::{format_uuid, now_ms, rfc3339};

/// 两端的控制通道最多等这么久（票据里的 connect_deadline 更早时以票据为准）
const PENDING_TTL: Duration = Duration::from_secs(20);

/// 创建一个会话需要的元数据（由授权/票据决定）
pub(super) struct SessionMeta {
    pub tenant_id: [u8; 16],
    pub controller_device_id: [u8; 16],
    pub controller_user_id: [u8; 16],
    pub target_device_id: [u8; 16],
    pub grant_id: [u8; 16],
    pub scopes: u64,
    pub force_relay: bool,
    pub controller_ip: IpAddr,
    pub connect_deadline_ms: u64,
    pub expires_at_ms: u64,
}

/// 一个会话：从服务器批准开始，到任何一端的控制通道结束或票据过期为止
pub(super) struct Session {
    /// 两端的连接（编号和连接）
    pub host_conn_id: u64,
    pub ctrl_conn_id: u64,
    pub host_conn: quinn::Connection,
    pub ctrl_conn: quinn::Connection,
    pub host_tx: SignalTx,
    pub ctrl_tx: SignalTx,
    /// 被控端是否已回 IncomingDecision accept（SessionReady 已发）
    pub ready: bool,
    pub created: Instant,
    /// 会话元数据
    pub tenant_id: [u8; 16],
    pub controller_device_id: [u8; 16],
    pub controller_user_id: [u8; 16],
    pub target_device_id: [u8; 16],
    pub grant_id: [u8; 16],
    pub scopes: u64,
    pub force_relay: bool,
    pub controller_ip: IpAddr,
    pub connect_deadline_ms: u64,
    pub expires_at_ms: u64,
    /// 每一端开过哪些通道（第 i 位是 i 号通道），`[被控端, 控制端]`
    opened: [u8; 2],
    /// 每一端同时开着几条帧流，`[被控端, 控制端]`
    frames: [u16; 2],
    /// 每一端同时开着几条文件流
    files: [u16; 2],
    /// 这个会话的文件流一共转发了多少字节（会话结束时记进日志）
    file_bytes: Arc<AtomicU64>,
    /// 会话结束时告诉所有转发任务
    ended: watch::Sender<bool>,
    /// 被控端的一个会话槽位，会话结束时归还
    _slot: SlotGuard,
    label: String,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        host_conn_id: u64,
        host_conn: quinn::Connection,
        host_tx: SignalTx,
        ctrl_conn_id: u64,
        ctrl_conn: quinn::Connection,
        ctrl_tx: SignalTx,
        slot: SlotGuard,
        label: String,
        meta: SessionMeta,
    ) -> Self {
        Self {
            host_conn_id,
            ctrl_conn_id,
            host_conn,
            ctrl_conn,
            host_tx,
            ctrl_tx,
            ready: false,
            created: Instant::now(),
            tenant_id: meta.tenant_id,
            controller_device_id: meta.controller_device_id,
            controller_user_id: meta.controller_user_id,
            target_device_id: meta.target_device_id,
            grant_id: meta.grant_id,
            scopes: meta.scopes,
            force_relay: meta.force_relay,
            controller_ip: meta.controller_ip,
            connect_deadline_ms: meta.connect_deadline_ms,
            expires_at_ms: meta.expires_at_ms,
            opened: [0; 2],
            frames: [0; 2],
            files: [0; 2],
            file_bytes: Arc::default(),
            ended: watch::Sender::new(false),
            _slot: slot,
            label,
        }
    }

    /// 连接 `conn_id` 发来的东西转给谁；不是这个会话的两端时为 `None`
    fn peer_of(&self, conn_id: u64) -> Option<&quinn::Connection> {
        if conn_id == self.host_conn_id {
            Some(&self.ctrl_conn)
        } else if conn_id == self.ctrl_conn_id {
            Some(&self.host_conn)
        } else {
            None
        }
    }
}

const CONTROL: u8 = 1 << SessionLane::Control.number();

fn reject(recv: RecvStream) {
    reject_with(recv, 1);
}

fn reject_with(mut recv: RecvStream, code: u32) {
    let _ = recv.stop(VarInt::from_u32(code));
}

/// 一条文件流最多转发多少字节、转发了的记在哪里
pub(super) struct Budget {
    left: Option<u64>,
    counted: [Arc<AtomicU64>; 2],
}

/// [`pipe`] 为什么停下来：另一端也用同一个错误码断开
enum Stop {
    Reset(VarInt),
    Stopped(VarInt),
    OverLimit,
    Other,
}

async fn pipe(
    mut rx: RecvStream,
    mut tx: SendStream,
    mut ended: watch::Receiver<bool>,
    mut budget: Option<Budget>,
) {
    let stopped = budget.is_some().then(|| tx.stopped());
    let copy = async {
        let mut chunks = [const { Bytes::new() }; 16];
        loop {
            let n = match rx.read_chunks(&mut chunks).await {
                Ok(Some(n)) => n,
                Ok(None) => return Ok(()),
                Err(ReadError::Reset(code)) => return Err(Stop::Reset(code)),
                Err(_) => return Err(Stop::Other),
            };
            let batch = &mut chunks[..n];
            if let Some(b) = &mut budget {
                let n = batch.iter().map(|chunk| chunk.len() as u64).sum();
                if let Some(left) = &mut b.left {
                    *left = left.checked_sub(n).ok_or(Stop::OverLimit)?;
                }
                for c in &b.counted {
                    c.fetch_add(n, Ordering::Relaxed);
                }
            }
            match tx.write_all_chunks(batch).await {
                Ok(()) => {}
                Err(WriteError::Stopped(code)) => return Err(Stop::Stopped(code)),
                Err(_) => return Err(Stop::Other),
            }
        }
    };
    let r = tokio::select! {
        r = copy => r,
        _ = ended.wait_for(|e| *e) => Err(Stop::Other),
        r = async {
            match stopped {
                Some(stopped) => stopped.await,
                None => std::future::pending().await,
            }
        } => Err(match r {
            Ok(Some(code)) => Stop::Stopped(code),
            _ => Stop::Other,
        }),
    };
    let zero = VarInt::from_u32(0);
    let limit = VarInt::from_u32(reset::RELAY_LIMIT);
    let (reset_with, stop_with) = match r {
        Ok(()) => {
            let _ = tx.finish();
            return;
        }
        Err(Stop::Reset(code)) => (code, zero),
        Err(Stop::Stopped(code)) => (zero, code),
        Err(Stop::OverLimit) => (limit, limit),
        Err(Stop::Other) => (zero, zero),
    };
    let _ = tx.reset(reset_with);
    let _ = rx.stop(stop_with);
}

fn reason_str(reason: SessionCloseReason) -> &'static str {
    match reason {
        SessionCloseReason::HostDenied => "host_denied",
        SessionCloseReason::PolicyDenied => "policy_denied",
        SessionCloseReason::Timeout => "timeout",
        SessionCloseReason::Revoked => "revoked",
        SessionCloseReason::Busy => "busy",
        SessionCloseReason::Expired => "expired",
        SessionCloseReason::Transport => "transport",
        SessionCloseReason::Replaced => "replaced",
        SessionCloseReason::Internal => "internal",
        SessionCloseReason::Unknown(_) => "unknown",
    }
}

impl Broker {
    /// 登记一个新会话（session_id 由控制端 Connect 时分配，随机且唯一）
    pub(super) fn add_session(&self, id: u64, s: Session) -> bool {
        let mut sessions = self.sessions.lock();
        if sessions.contains_key(&id) {
            return false;
        }
        sessions.insert(id, s);
        true
    }

    /// 结束一个会话：转发任务随之断开各自的通道，不再转发数据报，归还会话槽位。
    /// `notify`：向两端发送 `SessionClosed`。
    pub(super) fn end_session(&self, id: u64, reason: SessionCloseReason, notify: bool) {
        let Some(s) = self.sessions.lock().remove(&id) else {
            return;
        };
        s.ended.send_replace(true);
        if notify {
            let _ = s.host_tx.send(ServerMsg::SessionClosed {
                session_id: id,
                reason,
            });
            let _ = s.ctrl_tx.send(ServerMsg::SessionClosed {
                session_id: id,
                reason,
            });
        }
        let file_bytes = s.file_bytes.load(Ordering::Relaxed);
        if file_bytes > 0 {
            info!(
                session_id = id,
                file_bytes,
                "{}: session ended, {} of clipboard files relayed",
                s.label,
                crate::format_size(file_bytes)
            );
        } else {
            info!(session_id = id, "{}: session ended ({reason:?})", s.label);
        }
        if s.ready {
            let event = json!({
                "type": "session.ended",
                "sessionId": id,
                "endedAt": rfc3339(now_ms()),
                "route": "relay",
                "bytesFromController": 0,
                "bytesFromHost": 0,
                "endReason": reason_str(reason),
            });
            self.relay_post_events(vec![event]);
        }
    }

    /// (会话, 其中等待被控端接受或控制通道还没都到的)
    pub(super) fn session_counts(&self) -> (usize, usize) {
        let sessions = self.sessions.lock();
        let starting = sessions.values().filter(|s| !s.ready).count();
        (sessions.len(), starting)
    }

    /// 过期会话（被控端未在 connect_deadline 内接受，或已超过票据 expires_at）
    pub(super) fn expire_sessions(&self, now: Instant, now_ms: u64) {
        let expired: Vec<(u64, SessionCloseReason)> = {
            let sessions = self.sessions.lock();
            sessions
                .iter()
                .filter_map(|(id, s)| {
                    if !s.ready {
                        if now_ms >= s.connect_deadline_ms || now.saturating_duration_since(s.created) > PENDING_TTL {
                            return Some((*id, SessionCloseReason::Timeout));
                        }
                    } else if now_ms >= s.expires_at_ms {
                        return Some((*id, SessionCloseReason::Expired));
                    }
                    None
                })
                .collect()
        };
        for (id, reason) in expired {
            debug!(session_id = id, ?reason, "session expired");
            self.end_session(id, reason, true);
        }
    }

    /// 转发连接 `conn_id` 发来的数据报
    pub(super) async fn relay_datagrams(self: Arc<Self>, conn: quinn::Connection, conn_id: u64) {
        let mut peers: HashMap<u64, (quinn::Connection, watch::Receiver<bool>)> = HashMap::new();
        let live = |ended: &watch::Receiver<bool>| matches!(ended.has_changed(), Ok(false));
        while let Ok(d) = conn.read_datagram().await {
            let Some(session_id) = datagram::session(&d) else {
                continue;
            };
            if let Some((to, ended)) = peers.get(&session_id)
                && live(ended)
            {
                let _ = to.send_datagram(d);
                continue;
            }
            peers.retain(|_, (_, ended)| live(ended));
            let found = self.sessions.lock().get(&session_id).and_then(|s| {
                if !s.ready {
                    return None;
                }
                let to = s.peer_of(conn_id)?.clone();
                Some((to, s.ended.subscribe()))
            });
            if let Some((to, ended)) = found {
                let _ = to.send_datagram(d);
                peers.insert(session_id, (to, ended));
            }
        }
    }

    /// 接受连接 `conn_id`（角色是 `role`）开过来的通道，各自转给会话的另一端
    pub(super) async fn accept_lanes(
        self: Arc<Self>,
        conn: quinn::Connection,
        conn_id: u64,
        role: Role,
    ) {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                stream = conn.accept_uni() => {
                    let Ok(recv) = stream else { break };
                    let me = self.clone();
                    tasks.spawn(async move {
                        if let Err(e) = me.forward(conn_id, role, recv).await {
                            debug!(conn_id, "session lane rejected: {e:#}");
                        }
                    });
                }
                Some(_) = tasks.join_next() => {}
            }
        }
    }

    /// 会话 `session_id` 的被控端现在开着几条帧流（测试用）
    #[cfg(test)]
    pub(super) fn host_frame_streams(&self, session_id: u64) -> u16 {
        self.sessions
            .lock()
            .get(&session_id)
            .map_or(0, |s| s.frames[0])
    }

    /// 一条帧流转发完了（或者没转成）：会话 `session_id` 第 `side` 端开着的帧流（`file`：文件流）少了一条
    fn frame_done(&self, session_id: u64, side: usize, file: bool) {
        if let Some(s) = self.sessions.lock().get_mut(&session_id) {
            let n = if file {
                &mut s.files[side]
            } else {
                &mut s.frames[side]
            };
            *n = n.saturating_sub(1);
        }
    }

    /// 会话 `session_id` 的文件流一共转发了多少字节（测试用）
    #[cfg(test)]
    pub(super) fn session_file_bytes(&self, session_id: u64) -> u64 {
        self.sessions
            .lock()
            .get(&session_id)
            .map_or(0, |s| s.file_bytes.load(Ordering::Relaxed))
    }

    /// 一条通道（或者一条帧流）：读会话头，向会话的另一端开一条单向流、写同样的会话头，转发到结束。
    /// 控制通道结束时整个会话结束
    async fn forward(
        self: Arc<Self>,
        conn_id: u64,
        role: Role,
        mut recv: RecvStream,
    ) -> Result<()> {
        let mut hdr = [0u8; SessionHeader::LEN];
        timeout(HANDSHAKE_TIMEOUT, recv.read_exact(&mut hdr))
            .await
            .context("timed out reading the session header")??;
        let Some(h) = SessionHeader::decode(&hdr) else {
            reject(recv);
            bail!("invalid session header");
        };
        let session_id = h.session_id;
        let lane = h.lane;
        let file = lane == SessionLane::File;
        let file_budget = file.then(|| self.cfg.file_limit.map(files::wire_size));
        if file && self.cfg.file_limit == Some(0) {
            reject_with(recv, reset::RELAY_LIMIT);
            bail!("this server doesn't relay files");
        }
        let found = {
            let mut sessions = self.sessions.lock();
            sessions.get_mut(&session_id).and_then(|s| {
                if !s.ready {
                    return Some(Err("the session isn't ready"));
                }
                let side = match role {
                    Role::Host if s.host_conn_id == conn_id => 0,
                    Role::Controller if s.ctrl_conn_id == conn_id => 1,
                    _ => return None,
                };
                if file {
                    if s.files[side] >= MAX_FILE_STREAMS {
                        return Some(Err("too many file streams are open"));
                    }
                    s.files[side] += 1;
                } else if matches!(lane, SessionLane::Video(_)) {
                    if s.frames[side] >= MAX_FRAME_STREAMS {
                        return Some(Err("too many frame streams are open"));
                    }
                    s.frames[side] += 1;
                } else {
                    let bit = 1 << lane.number();
                    if s.opened[side] & bit != 0 {
                        return Some(Err("the lane was opened twice"));
                    }
                    s.opened[side] |= bit;
                }
                let peer = s.peer_of(conn_id).expect("one of the two ends").clone();
                let budget = file_budget.map(|left| Budget {
                    left,
                    counted: [s.file_bytes.clone(), self.file_bytes.clone()],
                });
                let _ = CONTROL;
                Some(Ok((peer, s.ended.subscribe(), side, budget)))
            })
        };
        let (peer, ended, side, budget) = match found {
            Some(Ok(found)) => found,
            Some(Err(why)) => {
                reject(recv);
                bail!("session lane {lane:?} rejected: {why}");
            }
            None => {
                reject(recv);
                bail!("no such session on this connection: {session_id}");
            }
        };
        let open = async {
            let mut send = peer.open_uni().await?;
            send.set_priority(lane.priority())?;
            send.write_all(&h.encode()).await?;
            anyhow::Ok(send)
        };
        let piped = match timeout(HANDSHAKE_TIMEOUT, open).await {
            Ok(Ok(send)) => {
                pipe(recv, send, ended, budget).await;
                Ok(())
            }
            r => {
                reject(recv);
                Err(anyhow!("can't open the lane to the other end: {r:?}"))
            }
        };
        match lane {
            SessionLane::Video(_) | SessionLane::File => self.frame_done(session_id, side, file),
            SessionLane::Control => self.end_session(session_id, SessionCloseReason::Transport, true),
            SessionLane::Bulk => {}
        }
        piped
    }
}
