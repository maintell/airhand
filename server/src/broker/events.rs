//! 控制面事件流处理：审批结果、会话断开、设备吊销/停用，以及审批请求超时。

use std::sync::Arc;

use airhand_proto::signal::{ConnectError, ServerMsg, SessionCloseReason};
use quinn::VarInt;
use serde_json::Value;
use tracing::{info, warn};

use super::{Broker, PendingApproval, PendingPermit, close};
use crate::control::{b64_decode, format_uuid, parse_uuid};

impl Broker {
    pub(super) async fn on_control_event(self: &Arc<Self>, event: Value) {
        let typ = event.get("type").and_then(Value::as_str).unwrap_or("");
        match typ {
            "approval.resolved" => self.on_approval_resolved(&event).await,
            "session.disconnect" => {
                if let Some(sid) = event.get("sessionId").and_then(Value::as_u64) {
                    info!(session_id = sid, "closing session requested by control plane");
                    self.end_session(sid, SessionCloseReason::Revoked, true);
                }
            }
            "device.revoked" | "device.suspended" => {
                if let Some(id) = event
                    .get("deviceId")
                    .and_then(Value::as_str)
                    .and_then(parse_uuid)
                {
                    info!(device = %format_uuid(&id), typ, "disconnecting device");
                    self.disconnect_device(&id);
                }
            }
            "trust.updated" | "policy.changed" => {
                info!(typ, "control plane event received");
            }
            other => tracing::debug!(typ = other, "ignoring control event"),
        }
    }

    async fn on_approval_resolved(self: &Arc<Self>, event: &Value) {
        let Some(approval_id) = event
            .get("approvalId")
            .and_then(Value::as_str)
            .and_then(parse_uuid)
        else {
            return;
        };
        let decision = event.get("decision").and_then(Value::as_str).unwrap_or("");
        let kind = event.get("kind").and_then(Value::as_str).unwrap_or("");
        let approved = decision == "approved";

        // 连接审批
        let connect_approval = self.pending_approvals.lock().remove(&approval_id);
        if let Some(p) = connect_approval {
            if approved {
                let ticket = event
                    .get("grantTicket")
                    .and_then(Value::as_str)
                    .and_then(b64_decode);
                match ticket {
                    Some(ticket) => {
                        if let Err(e) = self
                            .deliver_grant(
                                &p.ctrl,
                                p.req_id,
                                p.session_id,
                                p.target_device_id,
                                ticket,
                            )
                            .await
                        {
                            let _ = p.ctrl.tx.send(ServerMsg::connect_result(p.req_id, Err(e)));
                        }
                    }
                    None => {
                        warn!(
                            approval = %format_uuid(&approval_id),
                            "approved connect without grantTicket"
                        );
                        let _ = p
                            .ctrl
                            .tx
                            .send(ServerMsg::connect_result(p.req_id, Err(ConnectError::Internal)));
                    }
                }
            } else {
                let _ = p.ctrl.tx.send(ServerMsg::connect_result(
                    p.req_id,
                    Err(ConnectError::ApprovalDenied),
                ));
            }
            return;
        }

        // 动作许可审批
        let permit_approval = self.pending_permits.lock().remove(&approval_id);
        if let Some(p) = permit_approval {
            if approved {
                match event
                    .get("permitToken")
                    .and_then(Value::as_str)
                    .and_then(b64_decode)
                {
                    Some(token) => {
                        let _ = p.tx.send(ServerMsg::PermitResult {
                            req_id: p.req_id,
                            permit: Some(token),
                            error: None,
                        });
                    }
                    None => {
                        warn!(
                            approval = %format_uuid(&approval_id),
                            "approved action without permitToken"
                        );
                        let _ = p.tx.send(ServerMsg::PermitResult {
                            req_id: p.req_id,
                            permit: None,
                            error: Some(ConnectError::Internal),
                        });
                    }
                }
            } else {
                let _ = p.tx.send(ServerMsg::PermitResult {
                    req_id: p.req_id,
                    permit: None,
                    error: Some(ConnectError::ApprovalDenied),
                });
            }
        }
        let _ = kind;
    }

    pub(super) fn expire_approvals(&self, now_ms: u64) {
        let expired: Vec<PendingApproval> = {
            let mut map = self.pending_approvals.lock();
            let keys: Vec<[u8; 16]> = map
                .iter()
                .filter(|(_, p)| now_ms >= p.expires_at_ms)
                .map(|(k, _)| *k)
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        for p in expired {
            let _ = p
                .ctrl
                .tx
                .send(ServerMsg::connect_result(p.req_id, Err(ConnectError::ApprovalExpired)));
        }
        let expired_permits: Vec<PendingPermit> = {
            let mut map = self.pending_permits.lock();
            let keys: Vec<[u8; 16]> = map
                .iter()
                .filter(|(_, p)| now_ms >= p.expires_at_ms)
                .map(|(k, _)| *k)
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        for p in expired_permits {
            let _ = p.tx.send(ServerMsg::PermitResult {
                req_id: p.req_id,
                permit: None,
                error: Some(ConnectError::ApprovalExpired),
            });
        }
    }

    fn disconnect_device(&self, device_id: &[u8; 16]) {
        let conns: Vec<quinn::Connection> = self
            .connections
            .lock()
            .values()
            .filter(|c| &c.device_id == device_id)
            .map(|c| c.conn.clone())
            .collect();
        let session_ids: Vec<u64> = {
            let sessions = self.sessions.lock();
            sessions
                .iter()
                .filter(|(_, s)| {
                    &s.target_device_id == device_id || &s.controller_device_id == device_id
                })
                .map(|(id, _)| *id)
                .collect()
        };
        for sid in session_ids {
            self.end_session(sid, SessionCloseReason::Revoked, true);
        }
        for conn in conns {
            conn.close(VarInt::from_u32(close::FORBIDDEN), b"device revoked");
        }
    }
}
