//! 协议 v11 编解码测试：信令、会话介绍、Access 票据与 Scope 位图。

use airhand_proto::access::{
    AuditEvent, AuditEventBody, GrantClaims, GrantTicket, PermitClaims, PermitToken, scope_bit,
    scope_names,
};
use airhand_proto::intro::{
    ControllerIntro, DeviceAction, DirectBind, ExtensionResolution, RoutePolicy, SessionMode,
    controller_intro,
};
use airhand_proto::signal::{
    ClientHello, ClientMsg, ConnectError, DenyReason, DevicePresence, Peer, ServerHello, ServerMsg,
    SessionCloseReason, connect_outcome,
};
use airhand_proto::{Role, SESSION_VERSION, SIGNAL_VERSION};

fn roundtrip<T>(v: T) -> T
where
    T: minicbor::Encode<()> + for<'b> minicbor::Decode<'b, ()>,
{
    let bytes = minicbor::to_vec(&v).unwrap();
    minicbor::decode(&bytes).unwrap()
}

#[test]
fn versions_are_v11() {
    assert_eq!(SIGNAL_VERSION, 11);
    assert_eq!(SESSION_VERSION, 2);
    assert_eq!(AIRHAND_ALPN, b"airhand/1");
}

const AIRHAND_ALPN: &[u8] = airhand_proto::ALPN;

#[test]
fn hello_and_server_hello() {
    let h = ClientHello::new(
        Role::Controller,
        "laptop".into(),
        "Windows 11".into(),
        "0.6.0".into(),
        [1; 16],
        [2; 16],
    );
    let back = roundtrip(h.clone());
    assert_eq!(back, h);
    let sh = ServerHello {
        version: 11,
        file_limit: Some(50 << 20),
        observed: Some("203.0.113.5:4433".parse().unwrap()),
        server_time_ms: 123456,
    };
    assert_eq!(roundtrip(sh.clone()), sh);
}

#[test]
fn client_messages_roundtrip() {
    let msgs = vec![
        ClientMsg::Register,
        ClientMsg::Connect {
            req_id: 9,
            target_device_id: [7; 16],
            requested_scopes: scope_bit("screen.view").unwrap() | scope_bit("input.control").unwrap(),
        },
        ClientMsg::IncomingDecision {
            session_id: 42,
            accept: true,
            reason: None,
        },
        ClientMsg::IncomingDecision {
            session_id: 42,
            accept: false,
            reason: Some(DenyReason::UserDeclined),
        },
        ClientMsg::WatchDevices {
            generation: 3,
            device_ids: vec![[1; 16], [2; 16]],
        },
        ClientMsg::Authenticate {
            user_token: "header.payload.sig".into(),
        },
        ClientMsg::AuditBatch {
            batch_id: 5,
            events: vec![vec![1, 2, 3]],
        },
        ClientMsg::PermitRequest {
            req_id: 7,
            session_id: 42,
            tool: "airhand_exec".into(),
            scope: 17,
            args_digest: [8; 32],
        },
    ];
    for m in msgs {
        let bytes = minicbor::to_vec(&m).unwrap();
        let back: ClientMsg = minicbor::decode(&bytes).unwrap();
        assert_eq!(format!("{m:?}"), format!("{back:?}"));
    }
}

#[test]
fn server_messages_roundtrip() {
    let msgs = vec![
        ServerMsg::Registered,
        ServerMsg::ConnectResult {
            req_id: 1,
            grant: Some(vec![9, 8, 7]),
            error: None,
        },
        ServerMsg::ConnectResult {
            req_id: 2,
            grant: None,
            error: Some(ConnectError::Forbidden),
        },
        ServerMsg::Incoming {
            session_id: 42,
            peer: Peer {
                name: "alice".into(),
                device_id: [3; 16],
                ip: "10.0.0.8".parse().unwrap(),
            },
            grant: vec![1, 2],
            observed: "203.0.113.5:4000".parse().unwrap(),
        },
        ServerMsg::HostOnline {
            target_device_id: [4; 16],
        },
        ServerMsg::DevicePresence(DevicePresence {
            generation: 1,
            online: vec![[5; 16]],
            offline: vec![],
        }),
        ServerMsg::SessionReady { session_id: 42 },
        ServerMsg::SessionClosed {
            session_id: 42,
            reason: SessionCloseReason::HostDenied,
        },
        ServerMsg::ConnectPending {
            req_id: 3,
            approval_id: [6; 16],
            expires_at_ms: 999,
        },
        ServerMsg::AuditResult {
            batch_id: 4,
            accepted: 1,
            rejected: vec![airhand_proto::signal::AuditReject {
                event_id: "x".into(),
                code: "bad_signature".into(),
            }],
        },
        ServerMsg::PermitResult {
            req_id: 8,
            permit: Some(vec![1]),
            error: None,
        },
    ];
    for m in msgs {
        let bytes = minicbor::to_vec(&m).unwrap();
        let back: ServerMsg = minicbor::decode(&bytes).unwrap();
        assert_eq!(format!("{m:?}"), format!("{back:?}"));
    }
}

#[test]
fn connect_errors_and_unknowns() {
    assert_eq!(connect_outcome(Some(vec![1]), None).unwrap(), vec![1]);
    assert_eq!(
        connect_outcome(None, Some(ConnectError::Forbidden)).unwrap_err(),
        ConnectError::Forbidden
    );
    assert!(matches!(
        connect_outcome(None, None).unwrap_err(),
        ConnectError::Unknown(_)
    ));
}

#[test]
fn session_intro_roundtrip() {
    let mut intro = controller_intro(
        "laptop",
        "Linux",
        Default::default(),
        true,
        vec![],
        false,
    );
    intro.route = Some(RoutePolicy::PreferDirect);
    intro.mode = SessionMode::Extension(ExtensionResolution { width: 1920, height: 1080 });
    let back: ControllerIntro = roundtrip(intro.clone());
    assert_eq!(back, intro);
    assert_eq!(back.version, 2);
    let action = controller_intro("a", "b", Default::default(), false, vec![], false);
    let mut action = action;
    action.mode = SessionMode::DeviceAction(DeviceAction::Restart);
    assert_eq!(roundtrip(action.clone()), action);
}

#[test]
fn grant_and_permit_roundtrip() {
    let ticket = GrantTicket::from_claims(
        GrantClaims {
            version: 1,
            grant_id: [1; 16],
            tenant_id: [2; 16],
            session_id: 100,
            controller_device_id: [3; 16],
            controller_user_id: [4; 16],
            target_device_id: [5; 16],
            scopes: scope_bit("screen.view").unwrap() | scope_bit("agent.exec").unwrap(),
            flags: 1,
            issued_at_ms: 1,
            connect_deadline_ms: 2,
            expires_at_ms: 3,
            issuer_kid: "kid".into(),
        },
        [6; 64],
    );
    let back: GrantTicket = roundtrip(ticket.clone());
    assert_eq!(back, ticket);
    assert_eq!(scope_names(back.scopes), vec!["screen.view", "agent.exec"]);
    let permit = PermitToken::from_claims(
        PermitClaims {
            version: 1,
            permit_id: [7; 16],
            tenant_id: [2; 16],
            session_id: 100,
            target_device_id: [5; 16],
            tool: "airhand_exec".into(),
            scope: 17,
            args_digest: [8; 32],
            issued_at_ms: 4,
            expires_at_ms: 5,
            issuer_kid: "kid".into(),
        },
        [9; 64],
    );
    assert_eq!(roundtrip(permit.clone()), permit);
}

#[test]
fn audit_body_roundtrip() {
    let body = AuditEventBody {
        version: 1,
        event_id: [1; 16],
        tenant_id: [2; 16],
        signer_device_id: [3; 16],
        ts_ms: 123,
        seq: 1,
        prev_hash: [0; 32],
        category: "agent".into(),
        event_type: "agent.tool_call".into(),
        actor_user_id: Some([4; 16]),
        agent_id: Some("mcp".into()),
        target_device_id: Some([5; 16]),
        session_id: Some(100),
        grant_id: Some([6; 16]),
        tool: Some("airhand_screenshot".into()),
        scope: Some(12),
        action: Some("screenshot".into()),
        resource: None,
        args_digest: None,
        result: "success".into(),
        risk: "low".into(),
        reason_code: None,
        detail_json: "{}".into(),
        approval_id: None,
        permit_id: None,
    };
    assert_eq!(roundtrip(body.clone()), body);
}

#[test]
fn audit_event_and_direct_bind_roundtrip() {
    let event = AuditEvent {
        body: vec![1, 2, 3],
        hash: [4; 32],
        signature: [5; 64],
    };
    assert_eq!(roundtrip(event.clone()), event);
    let bind = DirectBind {
        session_id: 42,
        grant_id: [7; 16],
    };
    assert_eq!(roundtrip(bind.clone()), bind);
}
