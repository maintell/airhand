//! Minimal v11 protocol probe used to verify control plane + relay deployment across machines.
//!
//! Host mode runs the real `airhand_link::host::run` + `host::serve` flow (Register, Incoming,
//! GrantTicket verification, IncomingDecision, SessionReady, ControllerIntro) with a stub platform.
//! Controller mode authenticates with a device-bound user JWT, requests a GrantTicket and calls
//! `controller::establish` so both directions of the relay control lane are exercised.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use airhand_link::controller::{FromHost, establish};
use airhand_link::host::{
    self, Acks, Gate, HostEvents, Incoming, Platform, Request, Senders, Start, serve,
};
use airhand_link::lanes::Router;
use airhand_link::net::{LinkConfig, connect_signal};
use airhand_link::secure::{self, Identity};
use airhand_link::wire::{read_msg, write_msg};
use airhand_proto::access::ALL_SCOPES;
use airhand_proto::intro::{PublicKey, RoutePolicy};
use airhand_proto::session::{ByeReason, DeviceActionStatus, HostMsg, QualitySettings};
use airhand_proto::signal::{ClientMsg, ServerMsg};
use airhand_proto::{MAX_SIGNAL_MSG, Role};
use anyhow::{Context, Result, anyhow, bail};
use tokio::sync::{mpsc, oneshot};

fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        bail!("invalid uuid: {s}");
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("invalid uuid: {s}"))?;
    }
    Ok(out)
}

fn parse_hex32(s: &str) -> Result<[u8; 32]> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 64 {
        bail!("expected 32-byte hex key");
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

fn build_link(
    server: &str,
    fp: &str,
    tenant: &str,
    device: &str,
    cert_path: &str,
    key_path: &str,
    grant_pub: &str,
    device_ca_path: Option<&str>,
    user_token: Option<String>,
    name: &str,
) -> Result<LinkConfig> {
    let cert = std::fs::read_to_string(cert_path)
        .with_context(|| format!("can't read device cert {cert_path}"))?;
    let key = std::fs::read_to_string(key_path)
        .with_context(|| format!("can't read device key {key_path}"))?;
    let mut cfg = LinkConfig::new(server, fp, name, std::env::consts::OS)?
        .with_auth(
            parse_uuid(tenant)?,
            parse_uuid(device)?,
            user_token,
            parse_hex32(grant_pub)?,
        )
        .with_client_cert(cert, key);
    if let Some(path) = device_ca_path {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("can't read device CA {path}"))?;
        cfg = cfg.with_device_ca(pem);
    }
    Ok(cfg)
}

// ───────────────────────────── host mode ─────────────────────────────

#[derive(Clone, Copy)]
enum ConsentMode {
    Auto,
    AcceptAfter(u64),
    DenyAfter(u64),
}

struct Events {
    consent: ConsentMode,
}

impl HostEvents for Events {
    fn server(&self, state: airhand_link::ServerState) {
        eprintln!("[probe] server state: {state:?}");
    }
    fn registered(&self, _code: airhand_proto::signal::Reclaim, changed: bool) -> impl Future<Output = ()> + Send {
        eprintln!("[probe] HOST_REGISTERED changed={changed}");
        async {}
    }
    fn released(&self) -> impl Future<Output = ()> + Send {
        async {}
    }
    fn ended(&self, session_id: u64) {
        eprintln!("[probe] HOST_SESSION_ENDED_EVENT {session_id}");
    }
    fn offline(&self) {
        eprintln!("[probe] HOST_OFFLINE");
    }
    fn consent(&self, req: airhand_link::host::Consent) -> impl Future<Output = bool> + Send {
        let mode = self.consent;
        async move {
            eprintln!(
                "[probe] HOST_CONSENT_REQUEST session={} peer={} ip={} scopes={:#x} deadline={}",
                req.session_id, req.peer.name, req.peer.ip, req.scopes, req.deadline_ms
            );
            match mode {
                ConsentMode::Auto => true,
                ConsentMode::AcceptAfter(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    true
                }
                ConsentMode::DenyAfter(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    false
                }
            }
        }
    }
}

struct ProbeGate;

impl Gate for ProbeGate {
    fn identity(&self) -> Identity {
        Identity::generate()
    }
    fn is_known(&self, _key: &PublicKey) -> bool {
        true
    }
    fn terminal(&self) -> bool {
        true
    }
}

struct NullAcks;

impl Acks for NullAcks {
    fn ack(&self, _stream: u8, _seq: u32, _arrived: u64) {}
}

struct ProbePlatform {
    out: airhand_link::host::Outbox,
}

impl Platform for ProbePlatform {
    type Event = ();

    fn acks(&self) -> Arc<dyn Acks> {
        Arc::new(NullAcks)
    }

    fn start(&mut self, _start: Start) -> impl Future<Output = Result<()>> + Send {
        eprintln!("[probe] HOST_SESSION_STARTED");
        let platform = if cfg!(windows) {
            airhand_proto::session::Platform::Windows
        } else if cfg!(target_os = "macos") {
            airhand_proto::session::Platform::Mac
        } else {
            airhand_proto::session::Platform::Linux
        };
        let result = self.out.send(&HostMsg::Hello(airhand_proto::session::HostHello {
            hostname: "v11-probe".into(),
            os: "Probe OS".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            displays: vec![airhand_proto::session::DisplayInfo {
                index: 0,
                name: "Probe Display".into(),
                x: 0,
                y: 0,
                width: 1280,
                height: 720,
                primary: true,
            }],
            current_display: 0,
            codecs: vec![airhand_proto::session::Codec::H264],
            platform,
            touch: false,
            actions: Vec::new(),
            shown: vec![0],
            streams: 1,
        }));
        std::future::ready(result.map_err(|e| anyhow!("send Hello failed: {e:?}")))
    }

    fn request(&mut self, req: Request) -> impl Future<Output = Result<()>> + Send {
        eprintln!("[probe] HOST_REQUEST {req:?}");
        std::future::ready(Ok(()))
    }

    fn next_event(&mut self) -> impl Future<Output = Self::Event> + Send {
        std::future::pending()
    }

    fn event(
        &mut self,
        _event: Self::Event,
    ) -> impl Future<Output = Result<Option<ByeReason>>> + Send {
        std::future::ready(Ok(None))
    }

    fn stop(self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

async fn run_host(args: &[String]) -> Result<()> {
    if args.len() < 9 {
        bail!(
            "usage: v11-probe host <server> <fp> <tenant> <device> <cert> <key> <grantPubHex> <deviceCaPem|-> <name> [auditSeedHex|-] [consent accept:<ms>|deny:<ms>] [persist]"
        );
    }
    let mut cfg = build_link(
        &args[0],
        &args[1],
        &args[2],
        &args[3],
        &args[4],
        &args[5],
        &args[6],
        if args[7] == "-" { None } else { Some(&args[7]) },
        None,
        &args[8],
    )?;
    if let Some(seed) = args.get(9).filter(|s| s.as_str() != "-") {
        cfg = cfg.with_audit_key(parse_hex32(seed)?);
    }
    let consent = match args.get(10).map(String::as_str) {
        Some(s) if s.starts_with("accept:") => ConsentMode::AcceptAfter(s[7..].parse()?),
        Some(s) if s.starts_with("deny:") => ConsentMode::DenyAfter(s[5..].parse()?),
        Some("deny") => ConsentMode::DenyAfter(0),
        _ => ConsentMode::Auto,
    };
    let persist = args.iter().skip(10).any(|a| a == "persist");
    eprintln!("[probe] connecting host to {}", cfg.server);
    let (done_tx, done_rx) = oneshot::channel();
    let done_tx = Arc::new(Mutex::new(Some(done_tx)));
    let gate = Arc::new(ProbeGate);
    let session = move |inc: Incoming| {
        let gate = gate.clone();
        let done_tx = done_tx.clone();
        async move {
            let result = serve(
                inc,
                &*gate,
                4,
                4,
                |_, _| std::future::ready(DeviceActionStatus::Accepted),
                |_, senders: Senders| ProbePlatform { out: senders.out },
            )
            .await;
            eprintln!("[probe] HOST_SESSION_FINISHED {result:?}");
            if let Some(tx) = done_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
    };
    let (_cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let host_task = tokio::spawn(host::run(
        Arc::new(cfg),
        false,
        None,
        Arc::new(Events { consent }),
        session,
        cmd_rx,
    ));
    if persist {
        // 多会话联调：一个会话结束后继续保持在线，直到超时或被外部结束
        tokio::select! {
            _ = host_task => {}
            _ = tokio::time::sleep(Duration::from_secs(120)) => {
                eprintln!("[probe] HOST_TIMEOUT");
            }
        }
    } else {
        tokio::select! {
            _ = host_task => {}
            _ = done_rx => {}
            _ = tokio::time::sleep(Duration::from_secs(120)) => {
                eprintln!("[probe] HOST_TIMEOUT");
            }
        }
    }
    Ok(())
}

// ───────────────────────────── controller mode ─────────────────────────────

async fn run_controller(args: &[String]) -> Result<()> {
    if args.len() < 10 {
        bail!(
            "usage: v11-probe controller <server> <fp> <tenant> <device> <cert> <key> <user> <userToken> <targetDevice> <grantPubHex> [deviceCaPem|-]"
        );
    }
    let target = parse_uuid(&args[8])?;
    let user = parse_uuid(&args[6])?;
    let _ = user;
    let cfg = build_link(
        &args[0],
        &args[1],
        &args[2],
        &args[3],
        &args[4],
        &args[5],
        &args[9],
        if args.len() > 10 && args[10] != "-" {
            Some(&args[10])
        } else {
            None
        },
        Some(args[7].clone()),
        "v11-probe-controller",
    )?;
    eprintln!("[probe] connecting controller to {}", cfg.server);
    let authenticate = ClientMsg::Authenticate {
        user_token: args[7].clone(),
    };
    let mut sig = connect_signal(&cfg, Role::Controller, Some(&authenticate))
        .await
        .map_err(|e| anyhow!("connect_signal failed: {e}"))?;
    let (router, _router_task) = Router::start(&sig.conn);
    write_msg(
        &mut sig.send,
        &ClientMsg::Connect {
            req_id: 1,
            target_device_id: target,
            requested_scopes: ALL_SCOPES,
        },
    )
    .await?;
    let mut buf = Vec::new();
    let mut session_id = None;
    let mut ticket = None;
    loop {
        let msg: ServerMsg = tokio::time::timeout(
            Duration::from_secs(20),
            read_msg(&mut sig.recv, MAX_SIGNAL_MSG, &mut buf),
        )
        .await
        .context("timeout waiting for ConnectResult/SessionReady")??
        .ok_or_else(|| anyhow!("server closed signaling stream"))?;
        match msg {
            ServerMsg::ConnectResult {
                req_id: 1,
                grant: Some(t),
                error: None,
            } => {
                eprintln!("[probe] CONTROLLER_GOT_GRANT bytes={}", t.len());
                ticket = Some(t);
            }
            ServerMsg::ConnectResult { error, .. } => {
                bail!("ConnectResult error: {error:?}");
            }
            ServerMsg::ConnectPending {
                approval_id,
                expires_at_ms,
                ..
            } => {
                eprintln!("[probe] CONNECT_PENDING approval={approval_id:?} expires={expires_at_ms}");
            }
            ServerMsg::SessionReady { session_id: sid } => {
                session_id = Some(sid);
                break;
            }
            ServerMsg::SessionClosed { session_id, reason } => {
                bail!("session closed before ready: {session_id} {reason:?}");
            }
            _ => {}
        }
    }
    let ticket = ticket.ok_or_else(|| anyhow!("SessionReady without ConnectResult grant"))?;
    let session_id = session_id.unwrap();
    let claims = secure::verify_grant(
        &ticket,
        &parse_hex32(&args[9])?,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
    )
    .context("GrantTicket verification failed in controller probe")?;
    if claims.session_id != session_id || claims.target_device_id != target {
        bail!("GrantTicket does not match session/target");
    }
    let intro = secure::controller_intro(
        "v11-probe",
        std::env::consts::OS,
        QualitySettings::default(),
        false,
        Vec::new(),
        false,
    );
    let mut intro = intro;
    intro.route = None;
    intro.mode = airhand_proto::intro::SessionMode::Desktop;
    let initiator = secure::initiator_from_grant(intro, &target, &claims.grant_id);
    let mut link = tokio::time::timeout(
        Duration::from_secs(20),
        establish(&router, &sig.conn, session_id, initiator),
    )
    .await
    .context("timeout establishing session control lane")?
    .context("establish failed")?;
    eprintln!(
        "[probe] CONTROLLER_SESSION_ESTABLISHED session={} safety={}",
        link.session_id, link.safety
    );
    // Try reading either HostMsg or close briefly; host probe does not send Hello, so just verify
    // the control lane exists and the session is established.
    match tokio::time::timeout(Duration::from_millis(500), link.receiver.recv()).await {
        Ok(Ok(FromHost::Control(msg))) => eprintln!("[probe] first control msg: {msg:?}"),
        Ok(other) => eprintln!("[probe] first receiver event: {other:?}"),
        Err(_) => {}
    }
    let _ = RoutePolicy::Auto;
    let _ = std::mem::size_of::<HostMsg>();
    eprintln!("[probe] CONTROLLER_SUCCESS");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first() else {
        bail!("usage: v11-probe <host|controller> ...");
    };
    match mode.as_str() {
        "host" => run_host(&args[1..]).await,
        "controller" => run_controller(&args[1..]).await,
        other => bail!("unknown mode: {other}"),
    }
}
