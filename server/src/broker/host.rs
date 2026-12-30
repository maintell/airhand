//! 被控端连接：Register、IncomingDecision、PermitRequest、AuditBatch 与在线状态。

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use airhand_proto::session::ByeReason;
use airhand_proto::signal::{
    ClientMsg, ConnectError, DenyReason, ServerMsg, SessionCloseReason,
};
use airhand_proto::MAX_SIGNAL_MSG;
use anyhow::{Result, bail};
use quinn::{Connection, RecvStream, VarInt};
use serde_json::json;
use tracing::{debug, info, warn};

use super::{Broker, HANDSHAKE_TIMEOUT, SignalTx, close};
use crate::control::{
    AuthorizeActionReq, AuthorizeActionResp, format_uuid, now_ms, rfc3339,
};

pub(super) struct HostEntry {
    pub conn_id: u64,
    pub tenant_id: [u8; 16],
    pub name: String,
    pub os: String,
    pub tx: SignalTx,
    pub conn: Connection,
    pub sessions: Arc<AtomicUsize>,
}

pub(super) struct HostCtx {
    pub conn_id: u64,
    pub peer: SocketAddr,
    pub name: String,
    pub os: String,
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub tx: SignalTx,
    pub conn: Connection,
}

impl Broker {
    pub(super) async fn host_loop(
        self: &Arc<Self>,
        host: HostCtx,
        mut recv: RecvStream,
        buf: &mut Vec<u8>,
    ) -> Result<()> {
        let first = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            airhand_link::wire::read_msg::<_, ClientMsg>(&mut recv, MAX_SIGNAL_MSG, buf),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for Register"))??;
        let Some(ClientMsg::Register) = first else {
            bail!("the host's first message must be Register");
        };

        // 登记新连接；同一设备重复连接时替换旧连接（关闭码 REPLACED）
        let old = {
            let mut hosts = self.hosts.lock();
            let entry = HostEntry {
                conn_id: host.conn_id,
                tenant_id: host.tenant_id,
                name: host.name.clone(),
                os: host.os.clone(),
                tx: host.tx.clone(),
                conn: host.conn.clone(),
                sessions: Arc::new(AtomicUsize::new(0)),
            };
            let old = hosts.insert(host.device_id, entry);
            // 在锁内先排队 Registered，保证后续 Incoming 不会排在它前面
            let _ = host.tx.send(ServerMsg::Registered);
            old
        };
        if let Some(old) = old {
            if old.conn_id != host.conn_id {
                info!(device = %format_uuid(&host.device_id), "replacing the previous host connection");
                old.conn.close(VarInt::from_u32(close::REPLACED), b"replaced");
            }
        }
        self.notify_waiters(&host.device_id);
        self.presence_changed(&host.device_id, true);
        self.relay_post_events(vec![json!({
            "type": "device.online",
            "deviceId": format_uuid(&host.device_id),
            "at": rfc3339(now_ms()),
            "ip": host.peer.ip().to_string(),
        })]);
        info!(
            device = %format_uuid(&host.device_id),
            name = %host.name,
            "host registered"
        );

        while let Some(msg) =
            airhand_link::wire::read_msg::<_, ClientMsg>(&mut recv, MAX_SIGNAL_MSG, buf).await?
        {
            match msg {
                ClientMsg::IncomingDecision {
                    session_id,
                    accept,
                    reason,
                } => self.on_incoming_decision(&host, session_id, accept, reason),
                ClientMsg::PermitRequest {
                    req_id,
                    session_id,
                    tool,
                    scope,
                    args_digest,
                } => {
                    self.on_permit_request(&host, req_id, session_id, tool, scope, args_digest)
                        .await
                }
                ClientMsg::AuditBatch { batch_id, events } => {
                    self.handle_audit_batch(
                        host.device_id,
                        host.conn_id,
                        &host.tx,
                        batch_id,
                        events,
                    )
                    .await
                }
                ClientMsg::Register => warn!("duplicate Register from host"),
                other => warn!("invalid message from host: {other:?}"),
            }
        }
        // 断开时仅确认旧连接不影响新连接；会话与在线状态由 Broker cleanup 统一处理
        let _ = host.peer;
        Ok(())
    }

    fn notify_waiters(&self, device_id: &[u8; 16]) {
        let list = self.waiters.lock().remove(device_id);
        if let Some(list) = list {
            for w in list {
                debug!(
                    device = %format_uuid(device_id),
                    ctrl = w.conn_id,
                    "telling a waiting controller that the host is back"
                );
                let _ = w.tx.send(ServerMsg::HostOnline {
                    target_device_id: *device_id,
                });
            }
        }
    }

    fn on_incoming_decision(
        &self,
        host: &HostCtx,
        session_id: u64,
        accept: bool,
        reason: Option<DenyReason>,
    ) {
        enum Outcome {
            Accepted {
                host_tx: SignalTx,
                ctrl_tx: SignalTx,
                event: serde_json::Value,
            },
            Denied {
                event: serde_json::Value,
            },
        }
        let outcome = {
            let mut sessions = self.sessions.lock();
            match sessions.get_mut(&session_id) {
                Some(s) if s.host_conn_id == host.conn_id && !s.ready => {
                    if accept {
                        s.ready = true;
                        let event = started_event(session_id, s);
                        Outcome::Accepted {
                            host_tx: s.host_tx.clone(),
                            ctrl_tx: s.ctrl_tx.clone(),
                            event,
                        }
                    } else {
                        let event = denied_event(session_id, s, reason.as_ref());
                        Outcome::Denied { event }
                    }
                }
                _ => {
                    warn!(session_id, "IncomingDecision for an unknown or already decided session");
                    return;
                }
            }
        };
        match outcome {
            Outcome::Accepted {
                host_tx,
                ctrl_tx,
                event,
            } => {
                let _ = host_tx.send(ServerMsg::SessionReady { session_id });
                let _ = ctrl_tx.send(ServerMsg::SessionReady { session_id });
                self.relay_post_events(vec![event]);
                info!(session_id, "session ready");
            }
            Outcome::Denied { event } => {
                let close_reason = match reason {
                    Some(DenyReason::Busy) => SessionCloseReason::Busy,
                    Some(DenyReason::Internal) => SessionCloseReason::Internal,
                    Some(DenyReason::PolicyDenied) | Some(DenyReason::ScopeNotAllowed) => {
                        SessionCloseReason::PolicyDenied
                    }
                    Some(DenyReason::UserDeclined) | None => SessionCloseReason::HostDenied,
                    Some(DenyReason::Unknown(_)) => SessionCloseReason::HostDenied,
                };
                self.end_session(session_id, close_reason, true);
                self.relay_post_events(vec![event]);
                info!(session_id, "host denied the session");
            }
        }
    }

    async fn on_permit_request(
        &self,
        host: &HostCtx,
        req_id: u32,
        session_id: u64,
        tool: String,
        scope: u32,
        args_digest: [u8; 32],
    ) {
        let meta = {
            let sessions = self.sessions.lock();
            sessions
                .get(&session_id)
                .filter(|s| s.host_conn_id == host.conn_id && s.ready)
                .map(|s| {
                    (
                        s.tenant_id,
                        s.controller_device_id,
                        s.controller_user_id,
                        s.target_device_id,
                        s.scopes,
                    )
                })
        };
        let Some((tenant_id, controller_device_id, controller_user_id, target_device_id, scopes)) =
            meta
        else {
            let _ = host.tx.send(ServerMsg::PermitResult {
                req_id,
                permit: None,
                error: Some(ConnectError::Forbidden),
            });
            return;
        };
        let Some((scope_name, bit)) = airhand_proto::access::SCOPE_NAMES.get(scope as usize) else {
            let _ = host.tx.send(ServerMsg::PermitResult {
                req_id,
                permit: None,
                error: Some(ConnectError::Forbidden),
            });
            return;
        };
        if *bit != (1u64 << scope) || scopes & *bit == 0 {
            let _ = host.tx.send(ServerMsg::PermitResult {
                req_id,
                permit: None,
                error: Some(ConnectError::Forbidden),
            });
            return;
        }
        let req = AuthorizeActionReq {
            relay_id: self.cfg.relay_id.clone(),
            tenant_id,
            session_id,
            controller_device_id,
            controller_user_id,
            target_device_id,
            tool,
            scope: scope_name.to_string(),
            args_digest,
        };
        match self.control.authorize_action(req).await {
            Ok(AuthorizeActionResp::Allow { permit_token, .. }) => {
                let _ = host.tx.send(ServerMsg::PermitResult {
                    req_id,
                    permit: Some(permit_token),
                    error: None,
                });
            }
            Ok(AuthorizeActionResp::Deny { reason_code, .. }) => {
                info!(session_id, reason_code, "action permit denied");
                let _ = host.tx.send(ServerMsg::PermitResult {
                    req_id,
                    permit: None,
                    error: Some(ConnectError::Forbidden),
                });
            }
            Ok(AuthorizeActionResp::ApprovalRequired {
                approval_id,
                expires_at_ms,
            }) => {
                self.pending_permits.lock().insert(
                    approval_id,
                    super::PendingPermit {
                        conn_id: host.conn_id,
                        tx: host.tx.clone(),
                        req_id,
                        expires_at_ms,
                    },
                );
            }
            Err(e) => {
                warn!(session_id, "authorize/action failed: {e:#}");
                let _ = host.tx.send(ServerMsg::PermitResult {
                    req_id,
                    permit: None,
                    error: Some(ConnectError::Internal),
                });
            }
        }
    }
}

fn started_event(session_id: u64, s: &super::relay::Session) -> serde_json::Value {
    json!({
        "type": "session.started",
        "tenantId": format_uuid(&s.tenant_id),
        "sessionId": session_id,
        "grantId": format_uuid(&s.grant_id),
        "controllerDeviceId": format_uuid(&s.controller_device_id),
        "controllerUserId": format_uuid(&s.controller_user_id),
        "targetDeviceId": format_uuid(&s.target_device_id),
        "grantedScopes": airhand_proto::access::scope_names(s.scopes),
        "route": "relay",
        "forceRelay": s.force_relay,
        "startedAt": rfc3339(now_ms()),
        "sourceIp": s.controller_ip.to_string(),
    })
}

fn denied_event(
    session_id: u64,
    s: &super::relay::Session,
    reason: Option<&DenyReason>,
) -> serde_json::Value {
    json!({
        "type": "session.denied",
        "tenantId": format_uuid(&s.tenant_id),
        "sessionId": session_id,
        "controllerDeviceId": format_uuid(&s.controller_device_id),
        "controllerUserId": format_uuid(&s.controller_user_id),
        "targetDeviceId": format_uuid(&s.target_device_id),
        "reason": format!("{reason:?}"),
    })
}

// 保留 ByeReason 引用以兼容（会话关闭走 SessionClosed，不再使用 Bye）
#[allow(dead_code)]
fn _bye_reason_marker(_r: ByeReason) {}
