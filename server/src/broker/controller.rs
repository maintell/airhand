//! 控制端连接：Authenticate（设备绑定用户 JWT）、Connect（授权 + GrantTicket）、
//! WatchDevices（授权可见性过滤）、AuditBatch 与等待目标上线。

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use airhand_proto::access::{GRANT_FLAG_FORCE_RELAY, validate_scope_bits};
use airhand_proto::signal::{
    ClientMsg, ConnectError, MAX_WATCHED_DEVICES, Peer, ServerMsg, SessionCloseReason,
};
use airhand_proto::MAX_SIGNAL_MSG;
use anyhow::{Result, anyhow, bail};
use quinn::{RecvStream, VarInt};
use tokio::time::timeout;
use tracing::{info, warn};

use super::limits::{SlotGuard, limiter_key};
use super::relay::{Session, SessionMeta};
use super::{
    Broker, CtrlDelivery, HANDSHAKE_TIMEOUT, PendingApproval, SignalTx, Waiter, close, observed,
};
use crate::control::{
    AuthorizeSessionReq, AuthorizeSessionResp, format_uuid, now_ms, parse_uuid,
    PresenceReq,
};

/// 每条控制端连接最多同时等待审批的连接请求
const MAX_PENDING_APPROVALS: usize = 8;
/// 每条控制端连接最多同时等多少台被控端上线
const MAX_WAITING: usize = 32;

impl Broker {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn controller_loop(
        self: &Arc<Self>,
        conn_id: u64,
        peer: SocketAddr,
        name: String,
        tenant_id: [u8; 16],
        device_id: [u8; 16],
        tx: SignalTx,
        mut recv: RecvStream,
        buf: &mut Vec<u8>,
    ) -> Result<()> {
        let first = timeout(
            HANDSHAKE_TIMEOUT,
            airhand_link::wire::read_msg::<_, ClientMsg>(&mut recv, MAX_SIGNAL_MSG, buf),
        )
        .await
        .map_err(|_| anyhow!("timed out waiting for Authenticate"))??;
        let Some(ClientMsg::Authenticate { user_token }) = first else {
            tx.conn
                .close(VarInt::from_u32(close::UNAUTHORIZED), b"authentication required");
            bail!("the controller's first message must be Authenticate");
        };
        let trust = self.trust.get();
        let claims = match trust.verify_token(&user_token, now_ms()) {
            Ok(c) => c,
            Err(e) => {
                tx.conn
                    .close(VarInt::from_u32(close::UNAUTHORIZED), b"invalid user token");
                bail!("invalid user token: {e:#}");
            }
        };
        if claims.tenant_id != tenant_id || claims.device_id != device_id {
            tx.conn.close(
                VarInt::from_u32(close::UNAUTHORIZED),
                b"token does not match device",
            );
            bail!("user token is not bound to this device");
        }
        let ctrl = CtrlDelivery {
            conn_id,
            peer,
            name,
            tenant_id,
            device_id,
            user_id: claims.user_id,
            tx: tx.clone(),
        };
        info!(%peer, conn_id, user = %format_uuid(&ctrl.user_id), "controller authenticated");

        let mut last_watch: Option<Instant> = None;
        while let Some(msg) =
            airhand_link::wire::read_msg::<_, ClientMsg>(&mut recv, MAX_SIGNAL_MSG, buf).await?
        {
            match msg {
                ClientMsg::Connect {
                    req_id,
                    target_device_id,
                    requested_scopes,
                } => {
                    self.handle_connect(&ctrl, req_id, target_device_id, requested_scopes)
                        .await;
                }
                ClientMsg::WatchDevices {
                    generation,
                    device_ids,
                } => {
                    if device_ids.len() > MAX_WATCHED_DEVICES {
                        bail!("too many watched devices");
                    }
                    if !device_ids.is_empty() {
                        if let Some(last) = last_watch {
                            let wait = Duration::from_millis(100).saturating_sub(last.elapsed());
                            if !wait.is_zero() {
                                tokio::time::sleep(wait).await;
                            }
                        }
                        last_watch = Some(Instant::now());
                    }
                    self.handle_watch(&ctrl, generation, device_ids).await;
                }
                ClientMsg::AuditBatch { batch_id, events } => {
                    self.handle_audit_batch(device_id, conn_id, &tx, batch_id, events)
                        .await;
                }
                ClientMsg::Authenticate { .. } => warn!("duplicate Authenticate from controller"),
                other => warn!("invalid message from controller: {other:?}"),
            }
        }
        Ok(())
    }

    fn fresh_session_id(&self) -> u64 {
        let sessions = self.sessions.lock();
        loop {
            let id = random_session_id();
            if id != 0 && !sessions.contains_key(&id) {
                return id;
            }
        }
    }

    async fn handle_connect(
        self: &Arc<Self>,
        ctrl: &CtrlDelivery,
        req_id: u32,
        target: [u8; 16],
        requested_scopes: u64,
    ) {
        if target == [0; 16] || requested_scopes == 0 || !validate_scope_bits(requested_scopes) {
            let _ = ctrl
                .tx
                .send(ServerMsg::connect_result(req_id, Err(ConnectError::Forbidden)));
            return;
        }
        let key = (limiter_key(ctrl.peer.ip()), ctrl.device_id, target);
        if self.connects.count(&key) >= self.cfg.connects_per_minute {
            let _ = ctrl
                .tx
                .send(ServerMsg::connect_result(req_id, Err(ConnectError::RateLimited)));
            return;
        }
        self.connects.hit(key);
        let session_id = self.fresh_session_id();
        let req = AuthorizeSessionReq {
            relay_id: self.cfg.relay_id.clone(),
            tenant_id: ctrl.tenant_id,
            session_id,
            controller_device_id: ctrl.device_id,
            controller_user_id: ctrl.user_id,
            target_device_id: target,
            requested_scopes,
            source_ip: ctrl.peer.ip(),
        };
        match self.control.authorize_session(req).await {
            Ok(AuthorizeSessionResp::Deny {
                reason_code,
                message,
            }) => {
                info!(session_id, reason_code, %message, "session authorization denied");
                let _ = ctrl
                    .tx
                    .send(ServerMsg::connect_result(req_id, Err(ConnectError::Forbidden)));
            }
            Ok(AuthorizeSessionResp::ApprovalRequired {
                approval_id,
                expires_at_ms,
            }) => {
                let count = self
                    .pending_approvals
                    .lock()
                    .values()
                    .filter(|p| p.ctrl.conn_id == ctrl.conn_id)
                    .count();
                if count >= MAX_PENDING_APPROVALS {
                    let _ = ctrl
                        .tx
                        .send(ServerMsg::connect_result(req_id, Err(ConnectError::RateLimited)));
                    return;
                }
                self.pending_approvals.lock().insert(
                    approval_id,
                    PendingApproval {
                        ctrl: ctrl.clone(),
                        req_id,
                        session_id,
                        target_device_id: target,
                        requested_scopes,
                        expires_at_ms,
                    },
                );
                let _ = ctrl.tx.send(ServerMsg::ConnectPending {
                    req_id,
                    approval_id,
                    expires_at_ms,
                });
                info!(session_id, approval = %format_uuid(&approval_id), "connection is waiting for approval");
            }
            Ok(AuthorizeSessionResp::Allow { ticket_bytes }) => {
                if let Err(e) = self
                    .deliver_grant(ctrl, req_id, session_id, target, ticket_bytes)
                    .await
                {
                    let _ = ctrl.tx.send(ServerMsg::connect_result(req_id, Err(e)));
                }
            }
            Err(e) => {
                warn!("authorize/session failed: {e:#}");
                let _ = ctrl
                    .tx
                    .send(ServerMsg::connect_result(req_id, Err(ConnectError::Internal)));
            }
        }
    }

    /// 把控制面签发的 GrantTicket 交给两端；返回 `Err` 时由调用方回复控制端。
    pub(super) async fn deliver_grant(
        self: &Arc<Self>,
        ctrl: &CtrlDelivery,
        req_id: u32,
        session_id: u64,
        target: [u8; 16],
        ticket_bytes: Vec<u8>,
    ) -> Result<(), ConnectError> {
        let trust = self.trust.get();
        let claims = trust.verify_ticket(&ticket_bytes, now_ms()).map_err(|e| {
            warn!("invalid GrantTicket from control plane: {e:#}");
            ConnectError::Internal
        })?;
        if claims.session_id != session_id
            || claims.controller_device_id != ctrl.device_id
            || claims.controller_user_id != ctrl.user_id
            || claims.target_device_id != target
        {
            warn!(session_id, "GrantTicket does not match the connection request");
            return Err(ConnectError::Forbidden);
        }
        let host = self.hosts.lock().get(&claims.target_device_id).map(|h| {
            (
                h.tenant_id,
                h.conn_id,
                h.conn.clone(),
                h.tx.clone(),
                h.sessions.clone(),
            )
        });
        let Some((host_tenant, host_conn_id, host_conn, host_tx, host_sessions)) = host else {
            self.add_waiter(&claims.target_device_id, &ctrl.tx, ctrl.conn_id);
            return Err(ConnectError::Offline);
        };
        // 租户提权角色可以跨租户控制：GrantTicket 的租户必须等于目标主机证书租户。
        if host_tenant != claims.tenant_id {
            warn!(session_id, "GrantTicket tenant does not match the target host");
            return Err(ConnectError::Forbidden);
        }
        let (slot, before) = SlotGuard::take(&host_sessions);
        if before >= self.cfg.max_sessions_per_host {
            return Err(ConnectError::Busy);
        }
        let label = format!(
            "{}@{} -> {}",
            ctrl.name,
            ctrl.peer,
            format_uuid(&claims.target_device_id)
        );
        let meta = SessionMeta {
            tenant_id: claims.tenant_id,
            controller_device_id: claims.controller_device_id,
            controller_user_id: claims.controller_user_id,
            target_device_id: claims.target_device_id,
            grant_id: claims.grant_id,
            scopes: claims.scopes,
            force_relay: claims.flags & GRANT_FLAG_FORCE_RELAY != 0,
            controller_ip: ctrl.peer.ip(),
            connect_deadline_ms: claims.connect_deadline_ms,
            expires_at_ms: claims.expires_at_ms,
        };
        let session = Session::new(
            host_conn_id,
            host_conn.clone(),
            host_tx.clone(),
            ctrl.conn_id,
            ctrl.tx.conn.clone(),
            ctrl.tx.clone(),
            slot,
            label.clone(),
            meta,
        );
        if !self.add_session(session_id, session) {
            return Err(ConnectError::Internal);
        }
        let peer = Peer {
            name: ctrl.name.clone(),
            device_id: ctrl.device_id,
            ip: ctrl.peer.ip(),
        };
        let incoming = ServerMsg::Incoming {
            session_id,
            peer,
            grant: ticket_bytes.clone(),
            observed: observed(&host_conn),
        };
        if host_tx.send(incoming).is_err() {
            self.end_session(session_id, SessionCloseReason::Transport, false);
            self.add_waiter(&claims.target_device_id, &ctrl.tx, ctrl.conn_id);
            return Err(ConnectError::Offline);
        }
        if ctrl
            .tx
            .send(ServerMsg::connect_result(req_id, Ok(ticket_bytes)))
            .is_err()
        {
            self.end_session(session_id, SessionCloseReason::Transport, false);
            return Ok(());
        }
        info!(session_id, "{label}: session created");
        Ok(())
    }

    fn add_waiter(&self, target: &[u8; 16], tx: &SignalTx, conn_id: u64) {
        let mut waiters = self.waiters.lock();
        let count: usize = waiters
            .values()
            .map(|list| list.iter().filter(|w| w.conn_id == conn_id).count())
            .sum();
        if count >= MAX_WAITING {
            return;
        }
        let list = waiters.entry(*target).or_default();
        list.retain(|w| w.conn_id != conn_id);
        list.push(Waiter {
            conn_id,
            tx: tx.clone(),
        });
    }

    async fn handle_watch(
        self: &Arc<Self>,
        ctrl: &CtrlDelivery,
        generation: u32,
        device_ids: Vec<[u8; 16]>,
    ) {
        if device_ids.is_empty() {
            self.set_watch(ctrl.conn_id, ctrl.tx.clone(), generation, Vec::new());
            return;
        }
        let req = PresenceReq {
            relay_id: self.cfg.relay_id.clone(),
            tenant_id: ctrl.tenant_id,
            controller_device_id: ctrl.device_id,
            controller_user_id: ctrl.user_id,
            device_ids: device_ids.clone(),
        };
        let allowed = match self.control.authorize_presence(req).await {
            Ok(a) => a,
            Err(e) => {
                warn!("authorize/presence failed: {e:#}");
                Vec::new()
            }
        };
        let allowed_set: HashSet<[u8; 16]> = allowed.into_iter().collect();
        let filtered: Vec<[u8; 16]> = device_ids
            .into_iter()
            .filter(|id| allowed_set.contains(id))
            .collect();
        self.set_watch(ctrl.conn_id, ctrl.tx.clone(), generation, filtered);
    }
}

// 保留 parse_uuid 引用供后续事件解析使用
#[allow(dead_code)]
fn _parse_uuid_marker(s: &str) -> Option<[u8; 16]> {
    parse_uuid(s)
}

/// 会话 ID 用 63 位随机数：控制面以 SQLite 有符号 64 位整数保存 `sessionId`，只接受 `1..=i64::MAX`。
fn random_session_id() -> u64 {
    rand::Rng::random::<u64>(&mut rand::rng()) & (i64::MAX as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_fit_control_plane_signed_range() {
        for _ in 0..10_000 {
            let id = random_session_id();
            assert_ne!(id, 0);
            assert!(id <= i64::MAX as u64, "session id {id} exceeds i64::MAX");
        }
    }
}
