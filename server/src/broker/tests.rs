//! 协议 v11 中继测试：认证、授权（许可/审批/离线/拒绝）、会话建立与转发、在线状态过滤、许可与审计。
//!
//! 控制面用进程内 [`MockControl`] 代替；QUIC 客户端直接使用 `airhand_link::wire` 收发 v11 信令。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use airhand_link::wire::{read_msg, write_msg};
use airhand_proto::access::{
    AuditEvent, AuditEventBody, GrantClaims, GrantTicket, ALL_SCOPES,
};
use airhand_proto::signal::{
    ClientHello, ClientMsg, ConnectError, DenyReason, DevicePresence, ServerHello, ServerMsg,
    SessionCloseReason,
};
use airhand_proto::{MAX_SIGNAL_MSG, Role, SIGNAL_VERSION, SessionHeader, SessionLane, datagram};
use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::time::timeout;

use super::{Broker, Config, TrustState, close};
use crate::control::{
    AuditBatchOut, AuditBatchResult, AuthorizeActionReq, AuthorizeActionResp,
    AuthorizeSessionReq, AuthorizeSessionResp, BoxFuture, ControlClient, PollEvents, PresenceReq,
    RegisterRelayReq, TrustBundle, b64, format_uuid, now_ms,
};

// ───────────────────────────── 测试用控制面 ─────────────────────────────

#[derive(Clone)]
enum SessionMode {
    Allow,
    Deny,
    Approval,
}

#[derive(Clone)]
enum ActionMode {
    Allow,
    Deny,
    Approval,
}

struct MockState {
    trust: TrustBundle,
    key: Arc<Ed25519KeyPair>,
    kid: String,
    session_mode: SessionMode,
    action_mode: ActionMode,
    presence_allowed: Option<Vec<[u8; 16]>>,
    last_session_request: Option<AuthorizeSessionReq>,
    last_action_request: Option<AuthorizeActionReq>,
    last_presence_request: Option<PresenceReq>,
    audit_batches: Vec<AuditBatchOut>,
    posted_events: Vec<Value>,
    approval_id: [u8; 16],
    permit_approval_id: [u8; 16],
    permit_token: Vec<u8>,
    audit_accept: bool,
}

struct MockControl {
    state: Mutex<MockState>,
}

impl MockControl {
    fn new(key: Arc<Ed25519KeyPair>, kid: &str) -> Arc<Self> {
        let pubkey: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let mut token_keys = HashMap::new();
        token_keys.insert(kid.to_string(), pubkey);
        let trust = TrustBundle {
            version: 1,
            device_ca_pem: String::new(),
            service_ca_pem: String::new(),
            token_keys,
            revoked_device_ids: HashSet::new(),
            suspended_device_ids: HashSet::new(),
            revoked_cert_serials: HashSet::new(),
        };
        Arc::new(Self {
            state: Mutex::new(MockState {
                trust,
                key,
                kid: kid.to_string(),
                session_mode: SessionMode::Allow,
                action_mode: ActionMode::Allow,
                presence_allowed: None,
                last_session_request: None,
                last_action_request: None,
                last_presence_request: None,
                audit_batches: Vec::new(),
                posted_events: Vec::new(),
                approval_id: [0xA1; 16],
                permit_approval_id: [0xB2; 16],
                permit_token: vec![1, 2, 3, 4],
                audit_accept: true,
            }),
        })
    }

    fn trust(&self) -> TrustBundle {
        self.state.lock().unwrap().trust.clone()
    }
}

fn sign_ticket(key: &Ed25519KeyPair, claims: GrantClaims) -> Vec<u8> {
    let signing = minicbor::to_vec(&claims).unwrap();
    let sig = key.sign(&signing);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(sig.as_ref());
    let ticket = GrantTicket::from_claims(claims, signature);
    minicbor::to_vec(&ticket).unwrap()
}

fn sign_jwt(key: &Ed25519KeyPair, kid: &str, claims: &Value) -> String {
    use base64::Engine as _;
    let header = json!({"alg": "EdDSA", "kid": kid, "typ": "JWT"});
    let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).unwrap());
    let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(claims).unwrap());
    let msg = format!("{h}.{p}");
    let sig = key.sign(msg.as_bytes());
    format!(
        "{msg}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.as_ref())
    )
}

fn user_token(
    key: &Ed25519KeyPair,
    kid: &str,
    user: [u8; 16],
    tenant: [u8; 16],
    device: [u8; 16],
) -> String {
    let now = (now_ms() / 1000) as i64;
    sign_jwt(
        key,
        kid,
        &json!({
            "iss": "airhand-control",
            "aud": "airhand-relay",
            "sub": format_uuid(&user),
            "tenant_id": format_uuid(&tenant),
            "device_id": format_uuid(&device),
            "iat": now,
            "exp": now + 900,
            "jti": "test",
        }),
    )
}

impl ControlClient for MockControl {
    fn trust_bundle(&self) -> BoxFuture<'_, anyhow::Result<TrustBundle>> {
        let trust = self.trust();
        Box::pin(async move { Ok(trust) })
    }

    fn authorize_session(
        &self,
        req: AuthorizeSessionReq,
    ) -> BoxFuture<'_, anyhow::Result<AuthorizeSessionResp>> {
        let result = {
            let mut st = self.state.lock().unwrap();
            st.last_session_request = Some(req.clone());
            match st.session_mode.clone() {
                SessionMode::Allow => {
                    let now = now_ms();
                    let claims = GrantClaims {
                        version: 1,
                        grant_id: [0x77; 16],
                        tenant_id: req.tenant_id,
                        session_id: req.session_id,
                        controller_device_id: req.controller_device_id,
                        controller_user_id: req.controller_user_id,
                        target_device_id: req.target_device_id,
                        scopes: req.requested_scopes,
                        flags: 0,
                        issued_at_ms: now,
                        connect_deadline_ms: now + 60_000,
                        expires_at_ms: now + 3_600_000,
                        issuer_kid: st.kid.clone(),
                    };
                    Ok(AuthorizeSessionResp::Allow {
                        ticket_bytes: sign_ticket(&st.key, claims),
                    })
                }
                SessionMode::Deny => Ok(AuthorizeSessionResp::Deny {
                    reason_code: "policy_denied".into(),
                    message: "denied".into(),
                }),
                SessionMode::Approval => Ok(AuthorizeSessionResp::ApprovalRequired {
                    approval_id: st.approval_id,
                    expires_at_ms: now_ms() + 300_000,
                }),
            }
        };
        Box::pin(async move { result })
    }

    fn authorize_action(
        &self,
        req: AuthorizeActionReq,
    ) -> BoxFuture<'_, anyhow::Result<AuthorizeActionResp>> {
        let result = {
            let mut st = self.state.lock().unwrap();
            st.last_action_request = Some(req);
            match st.action_mode.clone() {
                ActionMode::Allow => Ok(AuthorizeActionResp::Allow {
                    permit_id: [0x55; 16],
                    permit_token: st.permit_token.clone(),
                    expires_at_ms: now_ms() + 120_000,
                }),
                ActionMode::Deny => Ok(AuthorizeActionResp::Deny {
                    reason_code: "scope_not_allowed".into(),
                    message: "denied".into(),
                }),
                ActionMode::Approval => Ok(AuthorizeActionResp::ApprovalRequired {
                    approval_id: st.permit_approval_id,
                    expires_at_ms: now_ms() + 300_000,
                }),
            }
        };
        Box::pin(async move { result })
    }

    fn authorize_presence(
        &self,
        req: PresenceReq,
    ) -> BoxFuture<'_, anyhow::Result<Vec<[u8; 16]>>> {
        let allowed = {
            let mut st = self.state.lock().unwrap();
            let ids = match &st.presence_allowed {
                Some(list) => list.clone(),
                None => req.device_ids.clone(),
            };
            st.last_presence_request = Some(req);
            ids
        };
        Box::pin(async move { Ok(allowed) })
    }

    fn audit_batches(
        &self,
        batches: Vec<AuditBatchOut>,
    ) -> BoxFuture<'_, anyhow::Result<Vec<AuditBatchResult>>> {
        let results = {
            let mut st = self.state.lock().unwrap();
            st.audit_batches.extend(batches.iter().cloned());
            batches
                .iter()
                .map(|b| AuditBatchResult {
                    batch_id: b.batch_id,
                    accepted: if st.audit_accept {
                        b.events.len() as u32
                    } else {
                        0
                    },
                    rejected: Vec::new(),
                })
                .collect()
        };
        Box::pin(async move { Ok(results) })
    }

    fn post_events(
        &self,
        _relay_id: &str,
        events: Vec<Value>,
    ) -> BoxFuture<'_, anyhow::Result<()>> {
        self.state
            .lock()
            .unwrap()
            .posted_events
            .extend(events);
        Box::pin(async { Ok(()) })
    }

    fn poll_events(
        &self,
        _relay_id: &str,
        after: &str,
        _wait_secs: u64,
    ) -> BoxFuture<'_, anyhow::Result<PollEvents>> {
        let cursor = after.to_string();
        Box::pin(async move {
            Ok(PollEvents {
                cursor,
                events: Vec::new(),
            })
        })
    }

    fn register_relay(&self, _req: RegisterRelayReq) -> BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn heartbeat(
        &self,
        _relay_id: &str,
        _version: String,
        _online_hosts: i64,
        _active_sessions: i64,
        trust_version: i64,
    ) -> BoxFuture<'_, anyhow::Result<i64>> {
        Box::pin(async move { Ok(trust_version) })
    }
}

// ───────────────────────────── 测试用 QUIC 端点与客户端 ─────────────────────────────

struct TestServer {
    _endpoint: Endpoint,
    addr: SocketAddr,
    broker: Arc<Broker>,
    mock: Arc<MockControl>,
    key: Arc<Ed25519KeyPair>,
}

fn test_config() -> Config {
    Config {
        max_sessions_per_host: 4,
        max_conns_per_ip: 128,
        connects_per_minute: 30,
        file_limit: None,
        relay_id: "relay-test".into(),
        relay_name: "relay-test".into(),
        relay_endpoint: "udp://127.0.0.1:0".into(),
        require_mtls: false,
    }
}

fn new_key() -> Arc<Ed25519KeyPair> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap())
}

async fn start_server_with(cfg: Config, key: Arc<Ed25519KeyPair>, kid: &str) -> TestServer {
    let mock = MockControl::new(key.clone(), kid);
    let trust = Arc::new(TrustState::new(mock.trust()));
    let broker = Broker::new(cfg, mock.clone() as Arc<dyn ControlClient>, trust);
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let chain = vec![ck.cert.der().clone()];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let server_cfg = crate::server_config(chain, key_der, None).unwrap();
    let endpoint = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let accept_broker = broker.clone();
    let accept_ep = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            tokio::spawn(accept_broker.clone().handle_incoming(incoming));
        }
    });
    TestServer {
        _endpoint: endpoint,
        addr,
        broker,
        mock,
        key,
    }
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct Client {
    _ep: Endpoint,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
}

impl Client {
    async fn send(&mut self, msg: &impl minicbor::Encode<()>) {
        write_msg(&mut self.send, msg).await.unwrap();
    }

    async fn recv(&mut self) -> ServerMsg {
        recv_msg(&mut self.recv).await
    }

    async fn recv_until<F>(&mut self, mut f: F) -> ServerMsg
    where
        F: FnMut(&ServerMsg) -> bool,
    {
        loop {
            let msg = self.recv().await;
            if f(&msg) {
                return msg;
            }
        }
    }
}

async fn recv_msg(recv: &mut RecvStream) -> ServerMsg {
    let mut buf = Vec::new();
    timeout(
        Duration::from_secs(5),
        read_msg::<_, ServerMsg>(recv, MAX_SIGNAL_MSG, &mut buf),
    )
    .await
    .expect("timed out waiting for a server message")
    .unwrap()
    .expect("server closed the stream")
}

async fn connect_raw(addr: SocketAddr, hello: ClientHello) -> Client {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![airhand_proto::ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(Arc::new(airhand_link::net::transport_config()));
    let mut ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(cfg);
    let conn = timeout(
        Duration::from_secs(5),
        ep.connect(addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_msg(&mut send, &hello).await.unwrap();
    let mut buf = Vec::new();
    let resp: ServerHello = timeout(
        Duration::from_secs(5),
        read_msg::<_, ServerHello>(&mut recv, MAX_SIGNAL_MSG, &mut buf),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(resp.version, SIGNAL_VERSION);
    Client {
        _ep: ep,
        conn,
        send,
        recv,
    }
}

async fn connect_host(
    srv: &TestServer,
    tenant: [u8; 16],
    device: [u8; 16],
    name: &str,
) -> Client {
    let mut c = connect_raw(
        srv.addr,
        ClientHello::new(
            Role::Host,
            name.into(),
            "test".into(),
            "0.6.0".into(),
            tenant,
            device,
        ),
    )
    .await;
    c.send(&ClientMsg::Register).await;
    match c.recv().await {
        ServerMsg::Registered => {}
        other => panic!("expected Registered, got {other:?}"),
    }
    c
}

async fn connect_controller(
    srv: &TestServer,
    tenant: [u8; 16],
    device: [u8; 16],
    user: [u8; 16],
    token: &str,
) -> Client {
    let mut c = connect_raw(
        srv.addr,
        ClientHello::new(
            Role::Controller,
            "controller".into(),
            "test".into(),
            "0.6.0".into(),
            tenant,
            device,
        ),
    )
    .await;
    c.send(&ClientMsg::Authenticate {
        user_token: token.to_string(),
    })
    .await;
    c
}

const TENANT: [u8; 16] = [1; 16];
const HOST_DEV: [u8; 16] = [2; 16];
const CTRL_DEV: [u8; 16] = [3; 16];
const CTRL_USER: [u8; 16] = [4; 16];
const KID: &str = "k1";

fn token_for(srv: &TestServer) -> String {
    user_token(&srv.key, KID, CTRL_USER, TENANT, CTRL_DEV)
}

async fn establish_ready_session(srv: &TestServer) -> (Client, Client, u64, Vec<u8>) {
    let mut host = connect_host(srv, TENANT, HOST_DEV, "host").await;
    let mut ctrl = connect_controller(srv, TENANT, CTRL_DEV, CTRL_USER, &token_for(srv)).await;
    ctrl.send(&ClientMsg::Connect {
        req_id: 7,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    let ticket = match ctrl.recv().await {
        ServerMsg::ConnectResult {
            req_id: 7,
            grant: Some(t),
            error: None,
        } => t,
        other => panic!("expected ConnectResult, got {other:?}"),
    };
    let session_id = match host.recv().await {
        ServerMsg::Incoming {
            session_id, grant, ..
        } => {
            assert_eq!(grant, ticket);
            session_id
        }
        other => panic!("expected Incoming, got {other:?}"),
    };
    host.send(&ClientMsg::IncomingDecision {
        session_id,
        accept: true,
        reason: None,
    })
    .await;
    match ctrl.recv().await {
        ServerMsg::SessionReady { session_id: sid } => assert_eq!(sid, session_id),
        other => panic!("expected controller SessionReady, got {other:?}"),
    }
    match host.recv().await {
        ServerMsg::SessionReady { session_id: sid } => assert_eq!(sid, session_id),
        other => panic!("expected host SessionReady, got {other:?}"),
    }
    (host, ctrl, session_id, ticket)
}

// ───────────────────────────── 测试 ─────────────────────────────

#[tokio::test]
async fn granted_session_becomes_ready_and_relays_lanes_and_datagrams() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    let (host, mut ctrl, session_id, _ticket) = establish_ready_session(&srv).await;

    // 被控端 → 控制端的控制通道
    let mut hsend = host.conn.open_uni().await.unwrap();
    hsend
        .write_all(&SessionHeader::new(session_id, SessionLane::Control).encode())
        .await
        .unwrap();
    hsend.write_all(b"hello-controller").await.unwrap();
    // 控制通道保持打开（关闭控制通道会结束整个会话）
    let mut crecv = timeout(Duration::from_secs(5), ctrl.conn.accept_uni())
        .await
        .unwrap()
        .unwrap();
    let mut hdr = [0u8; SessionHeader::LEN];
    crecv.read_exact(&mut hdr).await.unwrap();
    let got = SessionHeader::decode(&hdr).unwrap();
    assert_eq!(got, SessionHeader::new(session_id, SessionLane::Control));
    let mut payload = vec![0u8; b"hello-controller".len()];
    crecv.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, b"hello-controller");

    // 控制端 → 被控端的大块通道
    let mut csend = ctrl.conn.open_uni().await.unwrap();
    csend
        .write_all(&SessionHeader::new(session_id, SessionLane::Bulk).encode())
        .await
        .unwrap();
    csend.write_all(b"bulk-to-host").await.unwrap();
    csend.finish().unwrap();
    let mut hrecv = timeout(Duration::from_secs(5), host.conn.accept_uni())
        .await
        .unwrap()
        .unwrap();
    let mut hdr = [0u8; SessionHeader::LEN];
    hrecv.read_exact(&mut hdr).await.unwrap();
    let got = SessionHeader::decode(&hdr).unwrap();
    assert_eq!(got, SessionHeader::new(session_id, SessionLane::Bulk));
    assert_eq!(hrecv.read_to_end(1024).await.unwrap(), b"bulk-to-host");

    // 数据报转发
    let d = Bytes::from(datagram::header(session_id, datagram::CONTROL).to_vec());
    host.conn.send_datagram(d.clone()).unwrap();
    let got = timeout(Duration::from_secs(5), ctrl.conn.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, d);

    // 控制通道结束 → 整会话结束，另一端收到 SessionClosed
    drop(hsend);
    host.conn.close(quinn::VarInt::from_u32(0), b"done");
    let closed = timeout(
        Duration::from_secs(5),
        ctrl.recv_until(|m| matches!(m, ServerMsg::SessionClosed { .. })),
    )
    .await
    .unwrap();
    match closed {
        ServerMsg::SessionClosed { session_id: sid, .. } => assert_eq!(sid, session_id),
        _ => unreachable!(),
    }
    // 会话最终从登记表移除
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(srv.broker.stats().sessions, 0);
    // 审计事件：session.started / session.ended
    tokio::time::sleep(Duration::from_millis(50)).await;
    let posted = srv.mock.state.lock().unwrap().posted_events.clone();
    assert!(posted.iter().any(|e| e.get("type").and_then(Value::as_str) == Some("session.started")));
    assert!(posted.iter().any(|e| e.get("type").and_then(Value::as_str) == Some("session.ended")));
    assert_eq!(
        srv.mock.state.lock().unwrap().last_session_request.as_ref().unwrap().requested_scopes,
        ALL_SCOPES
    );
}

#[tokio::test]
async fn host_denial_closes_session_and_releases_slot() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    let mut host = connect_host(&srv, TENANT, HOST_DEV, "host").await;
    let mut ctrl = connect_controller(&srv, TENANT, CTRL_DEV, CTRL_USER, &token_for(&srv)).await;
    ctrl.send(&ClientMsg::Connect {
        req_id: 1,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    let session_id = match ctrl.recv().await {
        ServerMsg::ConnectResult { grant: Some(_), .. } => match host.recv().await {
            ServerMsg::Incoming { session_id, .. } => session_id,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    host.send(&ClientMsg::IncomingDecision {
        session_id,
        accept: false,
        reason: Some(DenyReason::UserDeclined),
    })
    .await;
    let closed = ctrl
        .recv_until(|m| matches!(m, ServerMsg::SessionClosed { .. }))
        .await;
    match closed {
        ServerMsg::SessionClosed {
            session_id: sid,
            reason,
        } => {
            assert_eq!(sid, session_id);
            assert_eq!(reason, SessionCloseReason::HostDenied);
        }
        _ => unreachable!(),
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(srv.broker.stats().sessions, 0);
}

#[tokio::test]
async fn offline_target_returns_offline_and_host_online_wakes_controller() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    let mut ctrl = connect_controller(&srv, TENANT, CTRL_DEV, CTRL_USER, &token_for(&srv)).await;
    ctrl.send(&ClientMsg::Connect {
        req_id: 5,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    match ctrl.recv().await {
        ServerMsg::ConnectResult {
            req_id: 5,
            grant: None,
            error: Some(ConnectError::Offline),
        } => {}
        other => panic!("expected Offline, got {other:?}"),
    }
    assert!(srv.mock.state.lock().unwrap().last_session_request.is_some());
    let _host = connect_host(&srv, TENANT, HOST_DEV, "host").await;
    let online = ctrl
        .recv_until(|m| matches!(m, ServerMsg::HostOnline { .. }))
        .await;
    match online {
        ServerMsg::HostOnline { target_device_id } => assert_eq!(target_device_id, HOST_DEV),
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn controller_must_authenticate_first_with_device_bound_token() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;

    // 第一条不是 Authenticate → 连接以 UNAUTHORIZED 关闭
    let mut bad = connect_raw(
        srv.addr,
        ClientHello::new(
            Role::Controller,
            "c".into(),
            "test".into(),
            "0.6.0".into(),
            TENANT,
            CTRL_DEV,
        ),
    )
    .await;
    bad.send(&ClientMsg::Connect {
        req_id: 1,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    let err = timeout(Duration::from_secs(5), bad.conn.closed())
        .await
        .unwrap();
    match err {
        quinn::ConnectionError::ApplicationClosed(frame) => {
            assert_eq!(frame.error_code.into_inner(), close::UNAUTHORIZED as u64);
        }
        other => panic!("expected UNAUTHORIZED close, got {other:?}"),
    }

    // 令牌绑定了别的设备 → 拒绝
    let other_token = user_token(&srv.key, KID, CTRL_USER, TENANT, [9; 16]);
    let mut bad2 = connect_controller(&srv, TENANT, CTRL_DEV, CTRL_USER, &other_token).await;
    bad2.send(&ClientMsg::Connect {
        req_id: 1,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    let err = timeout(Duration::from_secs(5), bad2.conn.closed())
        .await
        .unwrap();
    match err {
        quinn::ConnectionError::ApplicationClosed(frame) => {
            assert_eq!(frame.error_code.into_inner(), close::UNAUTHORIZED as u64);
        }
        other => panic!("expected UNAUTHORIZED close, got {other:?}"),
    }
}

#[tokio::test]
async fn denied_authorization_returns_forbidden_and_does_not_contact_host() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    srv.mock.state.lock().unwrap().session_mode = SessionMode::Deny;
    let mut host = connect_host(&srv, TENANT, HOST_DEV, "host").await;
    let mut ctrl = connect_controller(&srv, TENANT, CTRL_DEV, CTRL_USER, &token_for(&srv)).await;
    ctrl.send(&ClientMsg::Connect {
        req_id: 2,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    match ctrl.recv().await {
        ServerMsg::ConnectResult {
            req_id: 2,
            grant: None,
            error: Some(ConnectError::Forbidden),
        } => {}
        other => panic!("expected Forbidden, got {other:?}"),
    }
    let mut buf = Vec::new();
    let got = timeout(
        Duration::from_millis(200),
        read_msg::<_, ServerMsg>(&mut host.recv, MAX_SIGNAL_MSG, &mut buf),
    )
    .await;
    assert!(
        got.is_err(),
        "host should not receive Incoming when policy denies"
    );
}

#[tokio::test]
async fn approval_required_connect_pending_then_approved_by_control_event() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    srv.mock.state.lock().unwrap().session_mode = SessionMode::Approval;
    let mut host = connect_host(&srv, TENANT, HOST_DEV, "host").await;
    let mut ctrl = connect_controller(&srv, TENANT, CTRL_DEV, CTRL_USER, &token_for(&srv)).await;
    ctrl.send(&ClientMsg::Connect {
        req_id: 11,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    let pending = ctrl.recv().await;
    let approval_id = match pending {
        ServerMsg::ConnectPending {
            req_id: 11,
            approval_id,
            ..
        } => approval_id,
        other => panic!("expected ConnectPending, got {other:?}"),
    };
    let req = srv
        .mock
        .state
        .lock()
        .unwrap()
        .last_session_request
        .clone()
        .unwrap();
    let now = now_ms();
    let claims = GrantClaims {
        version: 1,
        grant_id: [0x88; 16],
        tenant_id: req.tenant_id,
        session_id: req.session_id,
        controller_device_id: req.controller_device_id,
        controller_user_id: req.controller_user_id,
        target_device_id: req.target_device_id,
        scopes: req.requested_scopes,
        flags: 0,
        issued_at_ms: now,
        connect_deadline_ms: now + 60_000,
        expires_at_ms: now + 3_600_000,
        issuer_kid: KID.into(),
    };
    let ticket = sign_ticket(&srv.key, claims);
    let event = json!({
        "type": "approval.resolved",
        "approvalId": format_uuid(&approval_id),
        "decision": "approved",
        "kind": "connect",
        "sessionId": req.session_id,
        "targetDeviceId": format_uuid(&HOST_DEV),
        "grantTicket": b64(&ticket),
        "permitId": null,
        "permitToken": null,
    });
    srv.broker.handle_control_event(event).await;

    let grant = match ctrl.recv().await {
        ServerMsg::ConnectResult {
            req_id: 11,
            grant: Some(t),
            error: None,
        } => t,
        other => panic!("expected ConnectResult after approval, got {other:?}"),
    };
    assert_eq!(grant, ticket);
    let session_id = match host.recv().await {
        ServerMsg::Incoming {
            session_id,
            grant: g,
            ..
        } => {
            assert_eq!(g, ticket);
            session_id
        }
        other => panic!("expected Incoming after approval, got {other:?}"),
    };
    host.send(&ClientMsg::IncomingDecision {
        session_id,
        accept: true,
        reason: None,
    })
    .await;
    match ctrl.recv().await {
        ServerMsg::SessionReady { session_id: sid } => assert_eq!(sid, session_id),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn approval_denied_returns_approval_denied_error() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    srv.mock.state.lock().unwrap().session_mode = SessionMode::Approval;
    let mut ctrl = connect_controller(&srv, TENANT, CTRL_DEV, CTRL_USER, &token_for(&srv)).await;
    ctrl.send(&ClientMsg::Connect {
        req_id: 12,
        target_device_id: HOST_DEV,
        requested_scopes: ALL_SCOPES,
    })
    .await;
    let approval_id = match ctrl.recv().await {
        ServerMsg::ConnectPending { approval_id, .. } => approval_id,
        other => panic!("{other:?}"),
    };
    srv.broker
        .handle_control_event(json!({
            "type": "approval.resolved",
            "approvalId": format_uuid(&approval_id),
            "decision": "denied",
            "kind": "connect",
            "sessionId": 1,
            "targetDeviceId": format_uuid(&HOST_DEV),
            "grantTicket": null,
            "permitId": null,
            "permitToken": null,
        }))
        .await;
    match ctrl.recv().await {
        ServerMsg::ConnectResult {
            req_id: 12,
            grant: None,
            error: Some(ConnectError::ApprovalDenied),
        } => {}
        other => panic!("expected ApprovalDenied, got {other:?}"),
    }
}

#[tokio::test]
async fn watch_devices_only_reports_authorized_ids_and_tracks_online_state() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    let host_dev = HOST_DEV;
    let hidden_dev = [9; 16];
    srv.mock.state.lock().unwrap().presence_allowed = Some(vec![host_dev]);
    let host = connect_host(&srv, TENANT, host_dev, "host").await;
    let mut ctrl = connect_controller(&srv, TENANT, CTRL_DEV, CTRL_USER, &token_for(&srv)).await;
    ctrl.send(&ClientMsg::WatchDevices {
        generation: 7,
        device_ids: vec![host_dev, hidden_dev],
    })
    .await;
    let snap = ctrl
        .recv_until(|m| matches!(m, ServerMsg::DevicePresence(_)))
        .await;
    match snap {
        ServerMsg::DevicePresence(DevicePresence {
            generation,
            online,
            offline,
        }) => {
            assert_eq!(generation, 7);
            assert_eq!(online, vec![host_dev]);
            assert!(offline.is_empty());
            assert!(!online.contains(&hidden_dev));
        }
        _ => unreachable!(),
    }
    let presence_req = srv
        .mock
        .state
        .lock()
        .unwrap()
        .last_presence_request
        .clone()
        .unwrap();
    assert_eq!(presence_req.device_ids, vec![host_dev, hidden_dev]);

    host.conn.close(quinn::VarInt::from_u32(0), b"bye");
    let snap = timeout(Duration::from_secs(5), async {
        loop {
            let m = ctrl.recv().await;
            if let ServerMsg::DevicePresence(p) = &m
                && p.offline == vec![host_dev]
            {
                return m;
            }
        }
    })
    .await
    .unwrap();
    match snap {
        ServerMsg::DevicePresence(p) => {
            assert_eq!(p.generation, 7);
            assert!(p.online.is_empty());
            assert_eq!(p.offline, vec![host_dev]);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn permit_request_and_audit_batch_roundtrip() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    srv.mock.state.lock().unwrap().action_mode = ActionMode::Allow;
    srv.mock.state.lock().unwrap().permit_token = vec![9, 8, 7];
    let (mut host, _ctrl, session_id, _ticket) = establish_ready_session(&srv).await;

    host.send(&ClientMsg::PermitRequest {
        req_id: 3,
        session_id,
        tool: "airhand_exec".into(),
        scope: 17,
        args_digest: [7; 32],
    })
    .await;
    match host.recv().await {
        ServerMsg::PermitResult {
            req_id: 3,
            permit: Some(p),
            error: None,
        } => assert_eq!(p, vec![9, 8, 7]),
        other => panic!("expected PermitResult, got {other:?}"),
    }
    let req = srv
        .mock
        .state
        .lock()
        .unwrap()
        .last_action_request
        .clone()
        .unwrap();
    assert_eq!(req.tool, "airhand_exec");
    assert_eq!(req.scope, "agent.exec");
    assert_eq!(req.args_digest, [7; 32]);
    assert_eq!(req.session_id, session_id);

    let body = AuditEventBody {
        version: 1,
        event_id: [5; 16],
        tenant_id: TENANT,
        signer_device_id: HOST_DEV,
        ts_ms: now_ms(),
        seq: 1,
        prev_hash: [0; 32],
        category: "agent".into(),
        event_type: "agent.tool_call".into(),
        actor_user_id: Some(CTRL_USER),
        agent_id: Some("mcp:test".into()),
        target_device_id: Some(HOST_DEV),
        session_id: Some(session_id),
        grant_id: Some([0x77; 16]),
        tool: Some("airhand_exec".into()),
        scope: Some(17),
        action: Some("exec".into()),
        resource: Some("cmd:test".into()),
        args_digest: Some([7; 32]),
        result: "success".into(),
        risk: "high".into(),
        reason_code: None,
        detail_json: "{}".into(),
        approval_id: None,
        permit_id: None,
    };
    let body_bytes = body.canonical_bytes();
    let event = AuditEvent {
        body: body_bytes,
        hash: [1; 32],
        signature: [2; 64],
    };
    let event_bytes = minicbor::to_vec(&event).unwrap();
    host.send(&ClientMsg::AuditBatch {
        batch_id: 42,
        events: vec![event_bytes],
    })
    .await;
    match host.recv().await {
        ServerMsg::AuditResult {
            batch_id: 42,
            accepted: 1,
            rejected,
        } => assert!(rejected.is_empty()),
        other => panic!("expected AuditResult, got {other:?}"),
    }
    {
        let st = srv.mock.state.lock().unwrap();
        assert_eq!(st.audit_batches.len(), 1);
        assert_eq!(
            st.audit_batches[0].events[0].event_id,
            format_uuid(&[5; 16])
        );
        assert_eq!(st.audit_batches[0].signer_device_id, HOST_DEV);
    }
}

#[tokio::test]
async fn device_revoked_event_disconnects_host_and_ends_sessions() {
    let key = new_key();
    let srv = start_server_with(test_config(), key, KID).await;
    let (host, mut ctrl, session_id, _) = establish_ready_session(&srv).await;
    srv.broker
        .handle_control_event(json!({
            "type": "device.revoked",
            "deviceId": format_uuid(&HOST_DEV),
        }))
        .await;
    let closed = ctrl
        .recv_until(|m| matches!(m, ServerMsg::SessionClosed { .. }))
        .await;
    match closed {
        ServerMsg::SessionClosed {
            session_id: sid,
            reason,
        } => {
            assert_eq!(sid, session_id);
            assert_eq!(reason, SessionCloseReason::Revoked);
        }
        _ => unreachable!(),
    }
    let err = timeout(Duration::from_secs(5), host.conn.closed())
        .await
        .unwrap();
    match err {
        quinn::ConnectionError::ApplicationClosed(frame) => {
            assert_eq!(frame.error_code.into_inner(), close::FORBIDDEN as u64);
        }
        other => panic!("expected FORBIDDEN, got {other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(srv.broker.stats().sessions, 0);
}
