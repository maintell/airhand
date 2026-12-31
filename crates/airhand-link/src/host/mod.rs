//! 被控端：与服务器的连接（注册、接收会话、断开所有控制端），以及每个会话。
//!
//! 桌面版（`client/src-tauri/src/host/`）和 Android（`android/native/src/host/`）共用这里，协议层的事只有这一份；
//! 采集、编码、注入输入这些各平台不同的事情由它们实现 [`Platform`]：
//!
//! * [`run`]：一直连着服务器（掉线自动重连），每来一个控制端就调用 `session` 开始一个会话；
//!   发生了什么通过 [`HostEvents`] 告诉外面（托盘、Android 的界面）；
//! * [`serve`]（[`session`]）：一个会话从接入到结束：失联检测、踢人时发 Bye、画质设置的校验，
//!   控制端的请求换成 [`Request`] 交给 [`Platform`]；
//! * [`HostStreams`]：会话的链路（写任务在 `write`）。v11 由控制面签发 GrantTicket 授权：
//!   [`Incoming`] 里带着已校验的授权与由票据派生的对端身份，控制端在控制通道的第一帧发
//!   `ControllerIntro`（[`crate::secure::respond`] 校验会话版本与本机能力后再无需 Noise 握手）。
//!   过时的输入在读任务里就换成了"释放所有按键"（见 [`InputClock`]）；Ping（控制数据报）在读任务里回 Pong，
//!   画面确认在读任务里交给平台的 [`Acks`]，控制端麦克风的声音交给平台的 [`MicSink`]，都不等会话的主循环；
//! * [`Outbox`]（[`queue`]）：发给控制端的消息。按消息挑通道（大的走大块通道），只关心最新值的状态
//!   （显示器列表、光标可见性）只留最新的一个、排在前面；
//! * [`CursorCache`]：控制端缓存了哪些光标形状；
//! * [`terminal`]：远程终端（终端会话里开的终端、断线后留着等控制端接回来的），平台只实现开伪终端的 [`Shells`]；
//! * 每条服务器连接一个 [`Router`]（控制端的通道、数据报按会话 ID 交给会话）和一个 [`DirectHub`]
//!   （接受控制端连过来的直连），每个会话一个直连任务（在 [`HostStreams`] 里，见 [`crate::direct`]）。

pub mod audit;
mod clock;
mod cursor;
pub mod pairing;
pub mod permit;
pub mod queue;
pub mod session;
mod streams;
pub mod terminal;
mod write;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use airhand_proto::MAX_SIGNAL_MSG;
use airhand_proto::Role;
use airhand_proto::access::GRANT_FLAG_HOST_CONSENT;
use airhand_proto::intro::PublicKey;
use airhand_proto::session::ByeReason;
use airhand_proto::signal::{ClientMsg, DenyReason, Peer, Reclaim, ServerMsg};
use anyhow::{Result, anyhow, bail};
use quinn::Connection;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::ServerState;
pub use crate::direct::{DirectHub, HostLink};
pub use crate::lanes::Router;
use crate::net::{self, LinkConfig, Reconnect, Report};
use crate::secure;
use crate::tasks::OwnedTask;
use crate::wire::{read_msg, write_msg};

pub use crate::secure::{Admission, Gate};
pub use clock::InputClock;
pub use cursor::CursorCache;
pub use pairing::{Paired, Pairing, PairingState, PairingStore};
pub use queue::{Encoded, Outbox, SendError};
pub use session::{
    Acks, Either, Flows, MicSink, PEER_TIMEOUT, Platform, Request, Senders, Start, resolve_view,
    serve,
};
pub use streams::{Admitted, ControllerReceiver, HostStreams, Writer};
pub use terminal::{Pty, PtyControl, SessionTerms, Shells, SpawnError, TermHost};

/// 本机用户的命令（托盘菜单、Android 的界面）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCmd {
    /// 断开所有正在控制本机的控制端
    KickAll,
    /// 断开所有控制端并重新注册（v11 没有控制码，等价于踢掉全部后重连）
    NewCode,
}

impl HostCmd {
    /// 告诉被断开的控制端的原因
    pub fn reason(self) -> ByeReason {
        match self {
            HostCmd::KickAll => ByeReason::Kicked,
            HostCmd::NewCode => ByeReason::CodeChanged,
        }
    }
}

/// 控制面要求被控端本机用户同意这次连接（GrantTicket 带 `host_consent_required`）
#[derive(Clone, Debug)]
pub struct Consent {
    pub session_id: u64,
    pub peer: Peer,
    pub scopes: u64,
    /// 连接截止时间（Unix 毫秒）：超过仍未决定按拒绝处理
    pub deadline_ms: u64,
}

/// 被控端服务发生的事（桌面版写进托盘的状态，Android 变成给 Kotlin 的事件）
pub trait HostEvents: Send + Sync + 'static {
    /// 与服务器的连接状态（注册成功之后才算 `Connected`）
    fn server(&self, state: ServerState);
    /// 注册成功（每次连上服务器都会）。v11 不再有控制码，`code` 仅用于兼容旧界面的保存流程：
    /// `code.code` 为 0，`code.secret` 是本机设备 ID。
    fn registered(&self, code: Reclaim, changed: bool) -> impl Future<Output = ()> + Send;
    /// 重新注册/断开重连前调用（兼容旧界面清理已保存的控制码）
    fn released(&self) -> impl Future<Output = ()> + Send;
    /// 会话结束了
    fn ended(&self, session_id: u64);
    /// 与服务器的连接断了（所有会话随之结束）
    fn offline(&self);
    /// 本机用户断开了所有控制端（包括更换控制码），会话正在结束
    fn kicked(&self, _cmd: HostCmd) {}
    /// 控制面要求本机用户同意这次连接（`host_consent_required`），返回是否接受。
    /// 默认直接接受；没有本机确认界面的平台可以保持默认。
    fn consent(&self, _req: Consent) -> impl Future<Output = bool> + Send {
        async { true }
    }
}

/// 有控制端要连进来（交给 `run` 的 `session`）
pub struct Incoming {
    pub conn: Connection,
    /// 这条服务器连接上的会话的通道、数据报从这里来
    pub router: Arc<Router>,
    pub session_id: u64,
    /// 服务器看到的控制端（名称是控制端自己报的，IP 是服务器看到的）
    pub peer: Peer,
    /// 由 GrantTicket 派生的控制端展示身份（公钥表示）
    pub peer_key: PublicKey,
    /// 由 GrantTicket 派生的安全码（与控制端显示的是同一个）
    pub safety: String,
    /// 本次会话的授权票据 grant_id 与控制端设备 ID（直连 v2 绑定用）
    pub grant_id: [u8; 16],
    pub controller_device_id: [u8; 16],
    /// 本机用户断开所有控制端时收到原因：会话应发 Bye 然后结束
    pub kick: watch::Receiver<ByeReason>,
    /// 直连（见 [`crate::direct`]）：这条服务器连接上的 [`DirectHub`] 和服务器看到的本机地址；`None`：不建直连
    pub direct: Option<HostLink>,
    /// 一次粘贴经中转最多传多少（剪贴板里的文件，服务器在版本握手里说的，见 `airhand_proto::files`）：`None` 不限
    pub file_limit: Option<u64>,
    /// 通过信令向控制面申请 PermitToken 的通道
    pub permit: Arc<permit::PermitBroker>,
    /// 控制面签发 GrantTicket/PermitToken 的 Ed25519 公钥
    pub grant_public_key: [u8; 32],
    /// 本次会话 GrantTicket 授权的 scope 位图（见 [`crate::host::permit::PermitState`]）
    pub grant_scopes: u64,
    /// GrantTicket 的标志位（是否 Agent 会话由 [`airhand_proto::access::is_agent_session`] 判定）
    pub grant_flags: u8,
    /// GrantTicket 里的目标设备 ID（校验 PermitToken 绑定）
    pub target_device_id: [u8; 16],
    /// GrantTicket 里的控制端用户 ID（审计事件 actor）
    pub controller_user_id: [u8; 16],
    /// 端点签名审计链（未配置审计密钥时为 None）
    pub audit: Option<Arc<audit::AuditChain>>,
}

/// 等待 `SessionReady` 的已接受会话（控制面已授权、本机已回 IncomingDecision accept）
struct PendingIncoming {
    peer: Peer,
    observed: std::net::SocketAddr,
    peer_key: PublicKey,
    safety: String,
    grant_id: [u8; 16],
    controller_device_id: [u8; 16],
    controller_user_id: [u8; 16],
    scopes: u64,
    flags: u8,
    target_device_id: [u8; 16],
}

/// 被控端服务：一直连着服务器，直到 future 被丢掉（丢掉时依次释放会话、QUIC 连接）。
///
/// * `keep`：兼容旧参数（v11 忽略；设备身份由控制面签发的证书/设备 ID 决定）；
/// * `reclaim`：兼容旧参数（v11 忽略）；
/// * `session`：开始一个会话（[`serve`]）。
pub async fn run<E, S, F>(
    link: Arc<LinkConfig>,
    _keep: bool,
    reclaim: Option<Reclaim>,
    events: Arc<E>,
    session: S,
    mut cmds: mpsc::UnboundedReceiver<HostCmd>,
) where
    E: HostEvents,
    S: Fn(Incoming) -> F + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let report: Report = {
        let e = events.clone();
        Arc::new(move |s| e.server(s))
    };
    let mut reconnect = Reconnect::new(report);
    let mut last = reclaim;
    let audit_chain = link.audit_key.and_then(|seed| match audit::AuditChain::new(link.tenant_id, link.device_id, seed) {
        Ok(c) => Some(Arc::new(c)),
        Err(e) => {
            warn!("endpoint audit disabled: {e}");
            None
        }
    });
    loop {
        reconnect.begin();
        let result = connect_once(&link, &mut last, &events, &session, &mut cmds, audit_chain.as_ref()).await;
        events.offline();
        reconnect.end("host", result).await;
    }
}

/// 返回 `Ok(())` 表示需要立即重连（更换控制码/重新注册），`Err` 表示掉线。
async fn connect_once<E, S, F>(
    link: &LinkConfig,
    reclaim: &mut Option<Reclaim>,
    events: &Arc<E>,
    session: &S,
    cmds: &mut mpsc::UnboundedReceiver<HostCmd>,
    audit_chain: Option<&Arc<audit::AuditChain>>,
) -> Result<()>
where
    E: HostEvents,
    S: Fn(Incoming) -> F,
    F: Future<Output = ()> + Send + 'static,
{
    // v11：被控端的第一条信令消息是 Register（无控制码/密钥）
    let register = ClientMsg::Register;
    let mut sig = net::connect_signal(link, Role::Host, Some(&register)).await?;

    // 独立的读任务，保证 select 中的接收是取消安全的
    let (tx, mut rx) = mpsc::channel::<ServerMsg>(16);
    let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(64);
    let permit_broker = Arc::new(permit::PermitBroker::new(out_tx));
    let mut recv = sig.recv;
    let _reader = OwnedTask(tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Ok(Some(m)) = read_msg::<_, ServerMsg>(&mut recv, MAX_SIGNAL_MSG, &mut buf).await
        {
            if tx.send(m).await.is_err() {
                break;
            }
        }
    }));

    let first = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .map_err(|_| anyhow!("registration timed out"))?;
    let Some(first) = first else {
        match tokio::time::timeout(Duration::from_secs(2), sig.conn.closed()).await {
            Ok(quinn::ConnectionError::ApplicationClosed(c)) => bail!(
                "the server refused to register: {}",
                String::from_utf8_lossy(&c.reason)
            ),
            Ok(e) => bail!("the server closed the connection before registering: {e}"),
            Err(_) => bail!("the server closed the control stream before registering"),
        }
    };
    let ServerMsg::Registered = first else {
        bail!("registration failed: {first:?}");
    };
    // 兼容旧界面：用设备 ID 作为 secret，code 置 0
    let got = Reclaim {
        code: 0,
        secret: link.device_id,
    };
    let changed = *reclaim != Some(got);
    *reclaim = Some(got);
    events.registered(got, changed).await;
    info!(device = %secure::hex(&link.device_id), "host connected to the server");
    events.server(ServerState::Connected);
    // 控制端的通道和数据报按会话交给会话；控制端连过来的直连（见 crate::direct），建不了就只走中转
    let (router, _router) = Router::start(&sig.conn);
    let direct = DirectHub::start(&sig.endpoint, &sig.punch, &sig.conn, link)
        .inspect_err(|e| warn!("direct paths are unavailable: {e:#}"))
        .ok();

    let grant_key = link
        .grant_public_key
        .ok_or_else(|| anyhow!("missing GrantTicket verification key"))?;
    let mut sessions: JoinSet<u64> = JoinSet::new();
    // 每次发送都会让所有会话向控制端发送 Bye（带上这个原因）并结束
    let (kick_tx, _) = watch::channel(ByeReason::Kicked);
    let mut pending: HashMap<u64, PendingIncoming> = HashMap::new();
    let (consent_tx, mut consent_rx) = mpsc::channel::<(u64, bool)>(16);
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(ServerMsg::Incoming { session_id, peer, grant, observed }) => {
                    info!(session_id, name = %peer.name, ip = %peer.ip, "controller wants to connect");
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let mut consent_req = None;
                    let accepted = match secure::verify_grant(&grant, &grant_key, now_ms) {
                        Ok(claims) => {
                            if link.device_id != [0; 16] && claims.target_device_id != link.device_id {
                                warn!(session_id, "ignoring Incoming whose GrantTicket targets another device");
                                false
                            } else if claims.session_id != session_id {
                                warn!(session_id, "ignoring Incoming whose GrantTicket has a different session");
                                false
                            } else {
                                let (peer_key, safety) = secure::peer_identity(
                                    Role::Controller,
                                    &claims.controller_device_id,
                                    &claims.grant_id,
                                );
                                if claims.flags & GRANT_FLAG_HOST_CONSENT != 0 {
                                    consent_req = Some(Consent {
                                        session_id,
                                        peer: peer.clone(),
                                        scopes: claims.scopes,
                                        deadline_ms: claims.connect_deadline_ms,
                                    });
                                }
                                pending.insert(
                                    session_id,
                                    PendingIncoming {
                                        peer,
                                        observed,
                                        peer_key,
                                        safety,
                                        grant_id: claims.grant_id,
                                        controller_device_id: claims.controller_device_id,
                                        controller_user_id: claims.controller_user_id,
                                        scopes: claims.scopes,
                                        flags: claims.flags,
                                        target_device_id: claims.target_device_id,
                                    },
                                );
                                consent_req.is_none()
                            }
                        }
                        Err(e) => {
                            warn!(session_id, "rejecting Incoming with invalid GrantTicket: {e:#}");
                            false
                        }
                    };
                    if let Some(req) = consent_req {
                        let tx = consent_tx.clone();
                        let events = events.clone();
                        tokio::spawn(async move {
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64)
                                .unwrap_or(0);
                            let left = req.deadline_ms.saturating_sub(now_ms).max(1);
                            let accepted = tokio::time::timeout(
                                Duration::from_millis(left),
                                events.consent(req),
                            )
                            .await
                            .unwrap_or(false);
                            let _ = tx.send((session_id, accepted)).await;
                        });
                        continue;
                    }
                    let decision = ClientMsg::IncomingDecision {
                        session_id,
                        accept: accepted,
                        reason: (!accepted).then_some(DenyReason::PolicyDenied),
                    };
                    write_msg(&mut sig.send, &decision).await?;
                }
                Some(ServerMsg::SessionReady { session_id }) => {
                    let Some(p) = pending.remove(&session_id) else {
                        warn!(session_id, "SessionReady for an unknown pending session");
                        continue;
                    };
                    let run = session(Incoming {
                        conn: sig.conn.clone(),
                        router: router.clone(),
                        session_id,
                        peer: p.peer,
                        peer_key: p.peer_key,
                        safety: p.safety,
                        grant_id: p.grant_id,
                        controller_device_id: p.controller_device_id,
                        kick: kick_tx.subscribe(),
                        direct: direct.as_ref().map(|(hub, _)| HostLink {
                            hub: hub.clone(),
                            observed: p.observed,
                        }),
                        file_limit: sig.file_limit,
                        permit: permit_broker.clone(),
                        grant_public_key: grant_key,
                        grant_scopes: p.scopes,
                        grant_flags: p.flags,
                        target_device_id: p.target_device_id,
                        controller_user_id: p.controller_user_id,
                        audit: audit_chain.cloned(),
                    });
                    sessions.spawn(async move {
                        run.await;
                        session_id
                    });
                }
                Some(ServerMsg::PermitResult {
                    req_id,
                    permit,
                    error,
                }) => {
                    permit_broker.resolve(req_id, permit, error.map(|e| format!("{e:?}")));
                }
                Some(ServerMsg::SessionClosed { session_id, reason }) => {
                    pending.remove(&session_id);
                    info!(session_id, ?reason, "session closed by the server");
                }
                Some(ServerMsg::Registered) => {}
                Some(other) => warn!("ignoring server message: {other:?}"),
                None => match sig.conn.close_reason() {
                    Some(reason) => bail!(reason),
                    None => bail!("the server closed the control stream"),
                },
            },
            Some((session_id, accepted)) = consent_rx.recv() => {
                if !accepted {
                    pending.remove(&session_id);
                }
                let decision = ClientMsg::IncomingDecision {
                    session_id,
                    accept: accepted,
                    reason: (!accepted).then_some(DenyReason::UserDeclined),
                };
                write_msg(&mut sig.send, &decision).await?;
            }
            Some(out) = out_rx.recv() => {
                write_msg(&mut sig.send, &out).await?;
            }
            Some(done) = sessions.join_next() => {
                if let Ok(id) = done {
                    events.ended(id);
                }
            }
            Some(cmd) = cmds.recv() => {
                info!(?cmd, "command from the local user");
                events.kicked(cmd);
                kick_tx.send_replace(cmd.reason());
                if cmd == HostCmd::NewCode {
                    // 给会话一点时间把 Bye 发出去，然后断开并重新注册
                    let _ = tokio::time::timeout(Duration::from_millis(800), async {
                        while sessions.join_next().await.is_some() {}
                    })
                    .await;
                    sig.conn.close(quinn::VarInt::from_u32(0), b"new code");
                    events.released().await;
                    return Ok(());
                }
            }
            reason = sig.conn.closed() => bail!(reason),
        }
    }
}
