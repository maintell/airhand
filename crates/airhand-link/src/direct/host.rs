//! 被控端的直连（见 [`super`] 的模块说明）。
//!
//! * [`DirectHub`]：被控端和服务器的一条连接上一个。在连中转的 endpoint 上接受控制端连过来的直连，按控制端证书的指纹
//!   交给那个会话（有会话在发候选地址时才接受：被控端不是一台随便能连的服务器）；
//! * [`run`]：每个会话一个任务。会话开始之后发一轮候选地址（[`HostMsg::Direct`]，带着本端证书的指纹），等控制端回答
//!   （带着它的指纹）、打洞、等它连过来（它可能从好几个地址都连上了：用它开了流的那一条，见 [`chosen`]）；
//!   通了之后接到会话的 [`Paths`] 上，每 [`PROBE_EVERY`] 在两条路上各探测一次（`HostDatagram::Probe`），
//!   按 [`Selector`] 换路；断了过一会儿再来一轮。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use airhand_proto::SessionLane;
use airhand_proto::intro::{DirectBind, RoutePolicy};
use airhand_proto::session::{DirectOffer, HostDatagram, HostMsg, PathReport, PathState};
use anyhow::{Context, Result, anyhow, bail};
use quinn::{Connection, Endpoint};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::select::{PROBE_EVERY, Selector, Switch};
use super::tls::{self, Cert};
use super::{Punch, Via, candidates, usable};
use crate::clock::now_us;
use crate::host::{Acks, Outbox, Request};
use crate::lanes::{Feed, accept_direct, open_lane};
use crate::paths::{DatagramSender, Paths};
use crate::tasks::OwnedTask;

/// 同时最多这么多条还没交给会话的直连（握手中、等控制端的回答到）
const MAX_ARRIVING: usize = 8;
/// 发了候选地址之后最多等控制端的回答这么久
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// 收到控制端的回答之后最多等它连过来这么久；连过来的连接最多等它的回答这么久（回答和连接谁先到都可能）
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// 直连断了之后过这么久再来一轮
const RETRY_AFTER_LOSS: Duration = Duration::from_secs(2);
/// 打不通（例如对称 NAT）：再试几次，间隔越来越长，之后这个会话不再试
const RETRY_AFTER_FAILURE: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(30)];

#[derive(Default)]
struct HubState {
    /// 正在发候选地址的会话有几个：只有这时才接受直连
    offering: usize,
    /// 会话 ID → 等控制端带 DirectBind 连过来的会话
    expecting: HashMap<u64, BindingExpect>,
}

struct BindingExpect {
    grant_id: [u8; 16],
    controller_device_id: Option<[u8; 16]>,
    tx: mpsc::Sender<Connection>,
}

/// 被控端和服务器的一条连接上的直连（见模块说明）
pub struct DirectHub {
    endpoint: Endpoint,
    punch: Punch,
    relay: Connection,
    cert: Cert,
    state: Mutex<HubState>,
    /// 有会话开始等控制端了
    expected: Notify,
}

/// 交给每个会话的直连（[`crate::host::Incoming::direct`]）
#[derive(Clone)]
pub struct HostLink {
    pub hub: Arc<DirectHub>,
    /// 服务器看到的本机地址（`ServerMsg::Incoming::observed`）
    pub observed: SocketAddr,
}

/// 一个会话在发候选地址（[`DirectHub::offering`]），丢掉时不再算
struct Offering(Arc<DirectHub>);

impl Drop for Offering {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().offering -= 1;
    }
}

/// 一个会话在等控制端带 DirectBind 连过来（[`DirectHub::expect`]），丢掉时不再等
struct Expecting(Arc<DirectHub>, u64);

impl Drop for Expecting {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().expecting.remove(&self.1);
    }
}

impl DirectHub {
    /// 在被控端和服务器的连接上开始接受直连（`endpoint`、`punch`、`relay` 是 [`crate::net::Signal`] 里的）。
    /// 返回的任务丢掉时停止
    pub fn start(
        endpoint: &Endpoint,
        punch: &Punch,
        relay: &Connection,
        cfg: &crate::net::LinkConfig,
    ) -> Result<(Arc<Self>, OwnedTask<()>)> {
        let cert = Cert::from_link(cfg)?;
        endpoint.set_server_config(Some(tls::server_config(&cert)?));
        let hub = Arc::new(Self {
            endpoint: endpoint.clone(),
            punch: punch.clone(),
            relay: relay.clone(),
            cert,
            state: Mutex::default(),
            expected: Notify::new(),
        });
        let task = OwnedTask(tokio::spawn(hub.clone().accept()));
        Ok((hub, task))
    }

    fn offering(self: &Arc<Self>) -> Offering {
        self.state.lock().unwrap().offering += 1;
        Offering(self.clone())
    }

    fn expect(
        self: &Arc<Self>,
        session_id: u64,
        grant_id: [u8; 16],
        controller_device_id: Option<[u8; 16]>,
    ) -> (mpsc::Receiver<Connection>, Expecting) {
        let (tx, rx) = mpsc::channel(1);
        self.state.lock().unwrap().expecting.insert(
            session_id,
            BindingExpect {
                grant_id,
                controller_device_id,
                tx,
            },
        );
        self.expected.notify_waiters();
        (rx, Expecting(self.clone(), session_id))
    }

    async fn accept(self: Arc<Self>) {
        let arriving = Arc::new(Semaphore::new(MAX_ARRIVING));
        while let Some(incoming) = self.endpoint.accept().await {
            let wanted = self.state.lock().unwrap().offering > 0;
            let permit = arriving.clone().try_acquire_owned();
            let (true, Ok(permit)) = (wanted, permit) else {
                incoming.refuse();
                continue;
            };
            let hub = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let from = incoming.remote_address();
                match tokio::time::timeout(CONNECT_TIMEOUT, hub.arrive(incoming)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => debug!(%from, "refused a direct connection: {e:#}"),
                    Err(_) => debug!(%from, "a direct connection isn't expected by any session"),
                }
            });
        }
    }

    /// 控制端连过来：完成 mTLS 握手，读取控制流的首条 `DirectBind{session_id, grant_id}`，
    /// 核对证书设备 ID（如果配置了 device CA）与活跃会话一致后交给在等它的会话。
    async fn arrive(&self, incoming: quinn::Incoming) -> Result<()> {
        let conn = incoming.accept()?.await?;
        let peer_id = tls::peer_device_id(&conn);
        let _peer_fp = tls::peer_fingerprint(&conn).context("no client certificate")?;
        let mut recv = tokio::time::timeout(CONNECT_TIMEOUT, conn.accept_uni())
            .await
            .map_err(|_| anyhow!("timed out waiting for DirectBind"))??;
        let mut buf = Vec::new();
        let got = tokio::time::timeout(CONNECT_TIMEOUT, crate::wire::read_frame(&mut recv, 4096, &mut buf))
            .await
            .map_err(|_| anyhow!("timed out reading DirectBind"))??;
        anyhow::ensure!(got, "connection closed before DirectBind");
        let bind: DirectBind =
            airhand_proto::framing::decode_known(&buf).context("invalid DirectBind")?;
        let to = {
            let st = self.state.lock().unwrap();
            let Some(expect) = st.expecting.get(&bind.session_id) else {
                bail!("no session is expecting a direct connection");
            };
            if expect.grant_id != bind.grant_id {
                bail!("DirectBind grant_id does not match the session");
            }
            if let Some(want) = expect.controller_device_id {
                let strict = self
                    .cert
                    .device_ca_pem
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
                let ok = match peer_id {
                    Some(got) => got == want,
                    None => !strict,
                };
                if !ok {
                    bail!("controller device certificate does not match the session ticket");
                }
            }
            expect.tx.clone()
        };
        drop(recv);
        to.send(conn).await.ok().context("the session ended")?;
        Ok(())
    }
}

/// 会话的直连任务要的东西（[`crate::host::HostStreams`] 给）
pub(crate) struct Session {
    pub policy: RoutePolicy,
    pub link: HostLink,
    pub session_id: u64,
    /// 会话的两条路：直连通了接上去、断了拿下来，画面、声音走哪条由这里决定
    pub paths: Paths,
    /// 发探测（控制数据报，每条路各一个）
    pub datagrams: DatagramSender,
    /// 弹回来的探测：从哪条路来、发出的时刻（`ControllerDatagram::Echo`，读任务转过来的）
    pub echoes: mpsc::Receiver<(Via, u64)>,
    /// 直连上来的流、数据报交给会话
    pub feed: Feed,
    /// 发 [`HostMsg::Direct`]
    pub out: Outbox,
    /// 控制端的回答（[`airhand_proto::session::ControllerMsg::Direct`]，读任务转过来的）
    pub answers: mpsc::Receiver<DirectOffer>,
    /// 画面的确认交给谁（平台的，会话开始时才有）：换路时告诉它
    pub acks: Arc<OnceLock<Arc<dyn Acks>>>,
    /// 直连断了要一个关键帧：交给会话
    pub keyframe: mpsc::WeakSender<Request>,
    /// 会话开始了（发了 Hello）才开始：之前不把本机的地址告诉控制端
    pub started: Arc<Notify>,
    /// 本次会话的 GrantTicket grant_id（直连绑定）
    pub grant_id: [u8; 16],
    /// 本次会话授权票据里的控制端设备 ID
    pub controller_device_id: Option<[u8; 16]>,
}

/// 会话的直连任务（见模块说明）。会话结束时被丢掉
pub(crate) async fn run(mut s: Session) {
    s.started.notified().await;
    let mut round = 0;
    let mut failures = 0;
    loop {
        round += 1;
        let hub = s.link.hub.clone();
        let (ours, families) = candidates(
            &hub.endpoint,
            &hub.punch,
            &hub.relay,
            s.link.observed,
            round,
        )
        .await;
        debug!(
            session_id = s.session_id,
            round,
            ?ours,
            "offering a direct path"
        );
        // 先开始接受再发：控制端一收到就会连过来
        let offering = hub.offering();
        let (mut arrived, _expecting) =
            hub.expect(s.session_id, s.grant_id, s.controller_device_id);
        let token = rand::random();
        let offer = DirectOffer {
            round,
            addrs: ours,
            cert: hub.cert.fingerprint,
            punch: Some(token),
            observed: Some(families),
        };
        if s.out.send(&HostMsg::Direct(offer)).is_err() {
            return;
        }
        let conn = establish(&mut s, round, token, &mut arrived).await;
        drop(offering);
        drop(_expecting);
        let used = match conn {
            Ok(conn) => {
                info!(
                    session_id = s.session_id,
                    peer = %conn.remote_address(),
                    "direct connection established, media path not yet selected"
                );
                serve(&mut s, round, conn).await
            }
            Err(state) => {
                info!(
                    session_id = s.session_id,
                    round,
                    ?state,
                    "direct path attempt failed"
                );
                let _ = s.out.send(&HostMsg::PathReport(PathReport {
                    round,
                    state,
                    relay_us: None,
                    direct_us: None,
                }));
                false
            }
        };
        if used {
            failures = 0;
            tokio::time::sleep(RETRY_AFTER_LOSS).await;
            continue;
        }
        // 没连上，或者连上了却用不了：都算没打通，间隔越来越长（不能每轮都当成"通过又断了"，那样会一直重来）
        let Some(wait) = RETRY_AFTER_FAILURE.get(failures) else {
            info!(
                session_id = s.session_id,
                "no direct path, staying on the relay"
            );
            return;
        };
        failures += 1;
        debug!(
            session_id = s.session_id,
            round, "no direct path this round"
        );
        tokio::time::sleep(*wait).await;
    }
}

/// 等控制端回答这一轮、打洞、等它带着 DirectBind 连过来
async fn establish(
    s: &mut Session,
    round: u32,
    token: [u8; 16],
    arrived: &mut mpsc::Receiver<Connection>,
) -> Result<Connection, PathState> {
    let answer = tokio::time::timeout(ANSWER_TIMEOUT, async {
        loop {
            let a = s.answers.recv().await?;
            if a.round == round {
                return Some(a);
            }
        }
    })
    .await
    .ok()
    .flatten()
    .ok_or(PathState::NoAnswer)?;
    let hub = s.link.hub.clone();
    let addrs = usable(&answer.addrs, &hub.endpoint);
    if addrs.is_empty() {
        return Err(PathState::Unavailable);
    }
    debug!(session_id = s.session_id, ?addrs, "punching");
    let mut listening = hub.punch.listen_with(token, &addrs);
    let mut shots = hub.punch.shots(&addrs, answer.punch);
    let result = tokio::time::timeout(CONNECT_TIMEOUT, async {
        loop {
            tokio::select! {
                addr = shots.next(&mut listening.learned) => debug!(%addr, "punching the observed controller port"),
                conn = arrived.recv() => return conn,
            }
        }
    })
    .await
    .ok()
    .flatten();
    result.ok_or_else(|| {
        if listening.heard() {
            PathState::HandshakeFailed
        } else {
            PathState::PunchFailed
        }
    })
}

/// 直连通着的时候：两条路上探测，按 [`Selector`] 换路，直到直连断了。
/// 本端的通道开不了（直连没用上）时返回 false
async fn serve(s: &mut Session, round: u32, conn: Connection) -> bool {
    let mut tasks = JoinSet::new();
    tasks.spawn(accept_direct(
        conn.clone(),
        s.session_id,
        s.feed.clone(),
        None,
    ));
    match open_lane(&conn, s.session_id, SessionLane::Control).await {
        Ok(send) => {
            tasks.spawn(s.paths.attach(conn.clone(), send));
        }
        Err(e) => {
            warn!(
                session_id = s.session_id,
                "can't open the direct lanes: {e:#}"
            );
            conn.close(0u32.into(), b"lanes");
            return false;
        }
    }
    // 直连已接上，但还没有量过往返时延，媒体仍走中转。
    select_media(s, Via::Relay);
    let mut sel = Selector::new(s.policy);
    let connected = Instant::now();
    let mut last_report: Option<(PathReport, Instant)> = None;
    // 往这条直连上写画面失败了（之前报告的都是别的直连的）
    let mut broken = s.paths.broken();
    let mut tick = tokio::time::interval(PROBE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let switch = tokio::select! {
            _ = tick.tick() => {
                // 两条路上各发一个探测，控制端从同一条路弹回来
                let probe = HostDatagram::Probe { t: now_us() };
                s.datagrams.send_on(Via::Relay, &probe);
                s.datagrams.send_on(Via::Direct, &probe);
                sel.decide(Instant::now())
            }
            e = s.echoes.recv() => {
                let Some((via, t)) = e else { break };
                let rtt = now_us().saturating_sub(t) as f64 / 1000.0;
                sel.sample(via, rtt, Instant::now());
                continue;
            }
            r = broken.changed() => {
                if r.is_err() {
                    break;
                }
                Some(sel.broken(Instant::now()))
            }
            e = conn.closed() => {
                info!(session_id = s.session_id, "direct path closed: {e}");
                break;
            }
        };
        if let Some(sw) = switch {
            info!(
                session_id = s.session_id,
                to = ?sw.to,
                lost = sw.lost,
                relay_ms = ?sel.rtt(Via::Relay),
                direct_ms = ?sel.rtt(Via::Direct),
                "video and audio switch paths"
            );
            apply(s, sw);
        }
        let now = Instant::now();
        let mut report = sel.report(round, now);
        if report.state == PathState::Measuring
            && now.duration_since(connected) >= Duration::from_secs(3)
        {
            report.state = PathState::Standby;
        }
        if last_report.is_none_or(|(old, sent)| {
            old.state != report.state
                || (old != report && now.duration_since(sent) >= Duration::from_secs(2))
        }) {
            if last_report.is_none_or(|(old, _)| old.state != report.state) {
                info!(session_id = s.session_id, ?report, "direct path status");
            }
            let _ = s.out.send(&HostMsg::PathReport(report));
            last_report = Some((report, now));
        }
    }
    if sel.media() == Via::Direct {
        apply(
            s,
            Switch {
                to: Via::Relay,
                lost: true,
            },
        );
    }
    s.paths.detach();
    conn.close(0u32.into(), b"closed");
    true
}

/// 控制通道可靠有序，且中转上始终有一份。即使直连刚断、画面不动，控制端也能跟上选路。
fn select_media(s: &Session, via: Via) {
    let direct = s.paths.set_media(via);
    let _ = s.out.send(&HostMsg::MediaPath { direct });
}

/// 换路：画面、声音的写任务下一帧走新的路，告诉平台的码率控制（新的路时延不一样；断了的话在途的帧不会确认了），
/// 断了的话要一个关键帧（接收端不再等断在直连上的帧）
fn apply(s: &Session, sw: Switch) {
    select_media(s, sw.to);
    if let Some(acks) = s.acks.get() {
        acks.path_changed(sw.lost);
    }
    if sw.lost
        && let Some(tx) = s.keyframe.upgrade()
    {
        let _ = tx.try_send(Request::Keyframe(None));
    }
}

#[cfg(test)]
mod tests {}
