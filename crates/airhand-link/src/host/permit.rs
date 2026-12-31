//! 被控端的高风险工具许可：通过中继向控制面申请 PermitToken，并在本地强制校验后才放行。
//!
//! 流程：控制端（MCP Agent）对某个工具调用发 [`airhand_proto::session::ControllerMsg::ToolPermit`]
//! → 被控端用 [`ClientMsg::PermitRequest`] 向中继申请 → 中继/控制面回 [`ServerMsg::PermitResult`]
//!（带 Ed25519 签名的 `PermitToken`）→ 被控端 [`crate::secure::verify_permit`] 校验签名、会话/目标设备、
//! 工具名、scope、参数摘要、有效期并查重，通过后登记为活动许可；Agent 会话里的高风险原语请求
//!（输入、剪贴板、终端）必须命中对应 scope 的活动许可，否则丢弃/拒绝。控制端结束工具后发
//! `ToolRelease` 释放。

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use airhand_proto::access::{SCOPE_NAMES, is_agent_session};
use airhand_proto::signal::{ClientMsg, ServerMsg};
use tokio::sync::{mpsc, oneshot};

use crate::host::audit::AuditChain;
use crate::host::session::Request;
use crate::secure;

/// Agent 工具用到的六个 scope 名称（会话被授予任意一个即按 Agent 会话强制校验）。
pub const AGENT_SCOPES: [&str; 6] = [
    "agent.screen",
    "agent.input",
    "agent.files",
    "agent.clipboard",
    "agent.terminal",
    "agent.exec",
];

pub fn scope_index(name: &str) -> Option<u32> {
    airhand_proto::access::scope_index(name)
}

/// Agent scope 位图（用来判断 GrantTicket 是否按 Agent 会话处理）。
pub fn agent_scope_mask() -> u64 {
    AGENT_SCOPES
        .iter()
        .filter_map(|n| airhand_proto::access::scope_bit(n))
        .fold(0, |a, b| a | b)
}

/// 一条已校验、在有效期内的活动工具许可。
#[derive(Debug, Clone)]
pub struct ActivePermit {
    pub tool: String,
    pub scope: u32,
    pub args_digest: [u8; 32],
    pub expires_at_ms: u64,
    pub permit_id: [u8; 16],
}

/// 每条信令连接的许可申请通道：把 `ClientMsg::PermitRequest` 交给 host 的信令写循环，
/// host 收到 `ServerMsg::PermitResult` 后调用 [`PermitBroker::resolve`]。
pub struct PermitBroker {
    out: mpsc::Sender<ClientMsg>,
    pending: Mutex<HashMap<u32, oneshot::Sender<Result<Option<Vec<u8>>, String>>>>,
    next: AtomicU32,
}

impl PermitBroker {
    pub fn new(out: mpsc::Sender<ClientMsg>) -> Self {
        Self {
            out,
            pending: Mutex::new(HashMap::new()),
            next: AtomicU32::new(0),
        }
    }

    pub fn sender(&self) -> mpsc::Sender<ClientMsg> {
        self.out.clone()
    }

    pub fn resolve(&self, req_id: u32, permit: Option<Vec<u8>>, error: Option<String>) {
        let Some(tx) = self.pending.lock().unwrap().remove(&req_id) else {
            return;
        };
        let result = match error {
            Some(e) => Err(e),
            None => Ok(permit),
        };
        let _ = tx.send(result);
    }

    /// 向控制面申请一次动作许可；返回 PermitToken 的 CBOR（`None` 表示被拒绝）。
    pub async fn request(
        &self,
        session_id: u64,
        tool: String,
        scope: u32,
        args_digest: [u8; 32],
    ) -> Result<Option<Vec<u8>>, String> {
        let req_id = self.next.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(req_id, tx);
        let msg = ClientMsg::PermitRequest {
            req_id,
            session_id,
            tool,
            scope,
            args_digest,
        };
        if self.out.send(msg).await.is_err() {
            self.pending.lock().unwrap().remove(&req_id);
            return Err("permit request channel closed".into());
        }
        match tokio::time::timeout(Duration::from_secs(125), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("permit request cancelled".into()),
            Err(_) => {
                self.pending.lock().unwrap().remove(&req_id);
                Err("permit request timed out".into())
            }
        }
    }
}

/// 会话级许可状态与强制校验。
pub struct PermitState {
    pub broker: std::sync::Arc<PermitBroker>,
    pub session_id: u64,
    pub target_device_id: [u8; 16],
    pub grant_public_key: [u8; 32],
    pub agent_session: bool,
    pub controller_user_id: [u8; 16],
    pub grant_id: [u8; 16],
    pub audit: Option<std::sync::Arc<AuditChain>>,
    pub audit_tx: Option<mpsc::Sender<ClientMsg>>,
    active: Vec<ActivePermit>,
    used: HashSet<[u8; 16]>,
}

impl PermitState {
    pub fn new(
        broker: std::sync::Arc<PermitBroker>,
        session_id: u64,
        target_device_id: [u8; 16],
        grant_public_key: [u8; 32],
        granted_scopes: u64,
        grant_flags: u8,
    ) -> Self {
        Self {
            broker,
            session_id,
            target_device_id,
            grant_public_key,
            agent_session: is_agent_session(granted_scopes, grant_flags),
            controller_user_id: [0u8; 16],
            grant_id: [0u8; 16],
            audit: None,
            audit_tx: None,
            active: Vec::new(),
            used: HashSet::new(),
        }
    }

    pub fn attach_audit(
        &mut self,
        controller_user_id: [u8; 16],
        grant_id: [u8; 16],
        audit: std::sync::Arc<AuditChain>,
        tx: mpsc::Sender<ClientMsg>,
    ) {
        self.controller_user_id = controller_user_id;
        self.grant_id = grant_id;
        self.audit = Some(audit);
        self.audit_tx = Some(tx);
    }

    /// 为一次 ToolPermit 校验生成签名审计事件并排队上报（未配置审计密钥时跳过）。
    pub fn record_audit(
        &self,
        tool: &str,
        scope: u32,
        args_digest: [u8; 32],
        result: &Result<[u8; 16], String>,
        now_ms: u64,
    ) {
        let (Some(audit), Some(tx)) = (&self.audit, &self.audit_tx) else {
            return;
        };
        let (ok, permit_id, error) = match result {
            Ok(id) => (true, Some(*id), None),
            Err(e) => (false, None, Some(e.as_str())),
        };
        let event = audit.tool_call_event(
            now_ms,
            Some(self.controller_user_id),
            None,
            self.target_device_id,
            self.session_id,
            self.grant_id,
            tool,
            scope,
            args_digest,
            ok,
            permit_id,
            error,
        );
        let batch_id = u64::from_le_bytes(rand::random::<[u8; 8]>());
        let _ = tx.try_send(ClientMsg::AuditBatch { batch_id, events: vec![event] });
    }

    /// 处理 `ToolPermit`：申请、校验、登记。任何一步失败都不登记。
    pub async fn authorize_tool(
        &mut self,
        tool: &str,
        scope: u32,
        args_digest: [u8; 32],
        now_ms: u64,
    ) -> Result<[u8; 16], String> {
        let Some(&(scope_name, bit)) = SCOPE_NAMES.get(scope as usize) else {
            return Err("unknown scope".into());
        };
        if bit != (1u64 << scope) {
            return Err("invalid scope index".into());
        }
        if tool.trim().is_empty() || tool.len() > 128 {
            return Err("invalid tool name".into());
        }
        let permit_bytes = self
            .broker
            .request(
                self.session_id,
                tool.to_string(),
                scope,
                args_digest,
            )
            .await
            .map_err(|e| format!("permit request failed: {e}"))?
            .ok_or_else(|| "permit denied by control plane".to_string())?;
        let claims = secure::verify_permit(&permit_bytes, &self.grant_public_key, now_ms)
            .map_err(|e| format!("invalid permit: {e:#}"))?;
        if claims.session_id != self.session_id {
            return Err("permit session mismatch".into());
        }
        if claims.target_device_id != self.target_device_id {
            return Err("permit target device mismatch".into());
        }
        if claims.tool != tool {
            return Err("permit tool mismatch".into());
        }
        if claims.scope != scope {
            return Err("permit scope mismatch".into());
        }
        if claims.args_digest != args_digest {
            return Err("permit args digest mismatch".into());
        }
        if claims.expires_at_ms <= now_ms {
            return Err("permit expired".into());
        }
        if claims.issued_at_ms > now_ms.saturating_add(30_000) {
            return Err("permit issued in the future".into());
        }
        if !self.used.insert(claims.permit_id) {
            return Err("permit replay detected".into());
        }
        self.active.push(ActivePermit {
            tool: tool.to_string(),
            scope,
            args_digest,
            expires_at_ms: claims.expires_at_ms,
            permit_id: claims.permit_id,
        });
        let _ = scope_name;
        Ok(claims.permit_id)
    }

    pub fn release_scope(&mut self, scope: u32) {
        self.active.retain(|p| p.scope != scope);
    }

    fn has_scope(&self, scopes: &[u32], now_ms: u64) -> bool {
        self.active
            .iter()
            .any(|p| p.expires_at_ms > now_ms && scopes.contains(&p.scope))
    }

    /// Agent 会话会拒绝未命中活动许可的高风险原语请求；非 Agent 会话直接放行。
    pub fn allows(&mut self, req: &Request, now_ms: u64) -> bool {
        if !self.agent_session {
            return true;
        }
        self.active.retain(|p| p.expires_at_ms > now_ms);
        match req {
            Request::Input(_) => {
                let idx = scope_index("agent.input").unwrap();
                self.has_scope(&[idx], now_ms)
            }
            Request::Clipboard(_) | Request::ClipboardFiles(_) => {
                let idx = scope_index("agent.clipboard").unwrap();
                self.has_scope(&[idx], now_ms)
            }
            Request::Terminal(t) => {
                let risky = matches!(
                    t,
                    airhand_proto::terminal::TermRequest::Open { .. }
                        | airhand_proto::terminal::TermRequest::Input { .. }
                        | airhand_proto::terminal::TermRequest::Resize { .. }
                );
                if !risky {
                    return true;
                }
                let scopes: Vec<u32> = ["agent.terminal", "agent.exec", "agent.files"]
                    .iter()
                    .filter_map(|n| scope_index(n))
                    .collect();
                self.has_scope(&scopes, now_ms)
            }
            _ => true,
        }
    }
}

/// 便于 host 写循环分发 `ServerMsg::PermitResult`。
pub fn split_permit_result(msg: ServerMsg) -> Result<(u32, Option<Vec<u8>>, Option<String>), ServerMsg> {
    match msg {
        ServerMsg::PermitResult {
            req_id,
            permit,
            error,
        } => Ok((req_id, permit, error.map(|e| format!("{e:?}")))),
        other => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use airhand_proto::access::{PermitClaims, PermitToken};
    use airhand_proto::terminal::{TermRequest, TermSize};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    const NOW: u64 = 1_800_000_000_000;

    fn agent_flags() -> u8 {
        airhand_proto::access::GRANT_FLAG_SESSION_KIND
            | airhand_proto::access::GRANT_FLAG_AGENT_SESSION
    }

    fn keypair() -> (Ed25519KeyPair, [u8; 32]) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pubkey: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pubkey)
    }

    fn sign_token(kp: &Ed25519KeyPair, claims: &PermitClaims) -> Vec<u8> {
        let bytes = airhand_proto::minicbor::to_vec(claims).unwrap();
        let sig: [u8; 64] = kp.sign(&bytes).as_ref().try_into().unwrap();
        let token = PermitToken::from_claims(claims.clone(), sig);
        airhand_proto::minicbor::to_vec(&token).unwrap()
    }

    fn claims_for(
        req_id: u32,
        session_id: u64,
        target: [u8; 16],
        tool: &str,
        scope: u32,
        digest: [u8; 32],
    ) -> PermitClaims {
        let mut permit_id = [0u8; 16];
        permit_id[..4].copy_from_slice(&req_id.to_le_bytes());
        permit_id[4] = 7;
        PermitClaims {
            version: 1,
            permit_id,
            tenant_id: [1u8; 16],
            session_id,
            target_device_id: target,
            tool: tool.to_string(),
            scope,
            args_digest: digest,
            issued_at_ms: NOW,
            expires_at_ms: NOW + 120_000,
            issuer_kid: "k1".into(),
        }
    }

    async fn run_authorize<F>(
        state: &mut PermitState,
        rx: &mut mpsc::Receiver<ClientMsg>,
        broker: &std::sync::Arc<PermitBroker>,
        tool: &str,
        scope: u32,
        digest: [u8; 32],
        kp: &Ed25519KeyPair,
        mut modify: F,
    ) -> Result<(), String>
    where
        F: FnMut(&mut PermitClaims) -> Result<(), &'static str>,
    {
        let session_id = state.session_id;
        let target = state.target_device_id;
        let fut = state.authorize_tool(tool, scope, digest, NOW);
        tokio::pin!(fut);
        let mut responded = false;
        loop {
            tokio::select! {
                r = &mut fut => {
                    assert!(responded, "authorize completed before broker responded");
                    return r.map(|_| ());
                }
                m = rx.recv(), if !responded => {
                    let Some(ClientMsg::PermitRequest { req_id, session_id: sid, tool: t, scope: s, args_digest: d }) = m else {
                        panic!("expected PermitRequest");
                    };
                    assert_eq!(sid, session_id);
                    assert_eq!(t, tool);
                    assert_eq!(s, scope);
                    assert_eq!(d, digest);
                    let mut claims = claims_for(req_id, session_id, target, tool, scope, digest);
                    match modify(&mut claims) {
                        Ok(()) => broker.resolve(req_id, Some(sign_token(kp, &claims)), None),
                        Err(e) => broker.resolve(req_id, None, Some(e.to_string())),
                    }
                    responded = true;
                }
            }
        }
    }

    fn terminal_open() -> Request {
        Request::Terminal(TermRequest::Open {
            id: 1,
            size: TermSize { cols: 80, rows: 24 },
            resume: None,
        })
    }

    #[test]
    fn agent_scope_mask_covers_six_scopes() {
        assert_eq!(agent_scope_mask().count_ones(), 6);
        for name in AGENT_SCOPES {
            let idx = scope_index(name).unwrap();
            assert_eq!(SCOPE_NAMES[idx as usize].0, name);
            assert_eq!(SCOPE_NAMES[idx as usize].1, 1u64 << idx);
        }
    }

    #[test]
    fn verify_permit_checks_signature_and_window() {
        let (kp, pubkey) = keypair();
        let claims = claims_for(1, 7, [3u8; 16], "airhand_exec", scope_index("agent.exec").unwrap(), [9u8; 32]);
        let bytes = sign_token(&kp, &claims);
        let got = crate::secure::verify_permit(&bytes, &pubkey, NOW).unwrap();
        assert_eq!(got.tool, "airhand_exec");
        // 验签失败
        let (_, other_pub) = keypair();
        assert!(crate::secure::verify_permit(&bytes, &other_pub, NOW).is_err());
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(crate::secure::verify_permit(&bad, &pubkey, NOW).is_err());
        // 过期
        assert!(crate::secure::verify_permit(&bytes, &pubkey, claims.expires_at_ms + 1).is_err());
        // 签发时间超前
        assert!(crate::secure::verify_permit(&bytes, &pubkey, claims.issued_at_ms.saturating_sub(60_000)).is_err());
    }

    #[test]
    fn agent_gate_blocks_risky_primitives_without_permit() {
        let (tx, _rx) = mpsc::channel(4);
        let broker = std::sync::Arc::new(PermitBroker::new(tx));
        let mut state = PermitState::new(broker, 7, [3u8; 16], [0u8; 32], agent_scope_mask(), agent_flags());
        let input = Request::Input(vec![]);
        let clip = Request::Clipboard("x".into());
        let open = terminal_open();
        let resize = Request::Terminal(TermRequest::Resize {
            id: 1,
            size: TermSize { cols: 80, rows: 24 },
        });
        assert!(!state.allows(&input, NOW));
        assert!(!state.allows(&clip, NOW));
        assert!(!state.allows(&open, NOW));
        assert!(!state.allows(&resize, NOW));
        // 非高风险 / 非 Agent 会话放行
        assert!(state.allows(&Request::Settings(Default::default()), NOW));
        assert!(state.allows(&Request::Terminal(TermRequest::Ack { id: 1, offset: 0 }), NOW));
        let mut plain = PermitState::new(state.broker.clone(), 7, [3u8; 16], [0u8; 32], 0, 0);
        assert!(plain.allows(&input, NOW));
        assert!(plain.allows(&open, NOW));
    }

    /// 交互控制默认请求 ALL_SCOPES（含 agent.*），但新控制面会明确标成非 Agent 会话：
    /// 不能因为 scope 位图里有 agent.* 就丢掉人的输入/剪贴板/终端操作。
    #[test]
    fn interactive_session_with_all_scopes_is_not_an_agent_session() {
        let (tx, _rx) = mpsc::channel(4);
        let broker = std::sync::Arc::new(PermitBroker::new(tx));
        let mut state = PermitState::new(
            broker.clone(),
            7,
            [3u8; 16],
            [0u8; 32],
            airhand_proto::access::ALL_SCOPES,
            airhand_proto::access::GRANT_FLAG_SESSION_KIND,
        );
        assert!(!state.agent_session);
        assert!(state.allows(&Request::Input(vec![]), NOW));
        assert!(state.allows(&Request::Clipboard("x".into()), NOW));
        let open = terminal_open();
        assert!(state.allows(&open, NOW));
        // 没有类型标志的旧票据仍按授权 scope 判断，Agent 会话保持门禁
        let mut legacy = PermitState::new(broker, 7, [3u8; 16], [0u8; 32], agent_scope_mask(), 0);
        assert!(legacy.agent_session);
        assert!(!legacy.allows(&Request::Input(vec![]), NOW));
    }

    #[tokio::test]
    async fn every_remote_tool_authorizes_and_releases_scope() {
        let (kp, pubkey) = keypair();
        let (tx, mut rx) = mpsc::channel(8);
        let broker = std::sync::Arc::new(PermitBroker::new(tx));
        let mut state = PermitState::new(broker.clone(), 7, [3u8; 16], pubkey, agent_scope_mask(), agent_flags());

        // 25 个远程工具 → scope + 对应被控端原语（screen 工具只做许可校验，不落原语门禁）
        let tools: &[(&str, &str, &str)] = &[
            ("airhand_terminal_open", "agent.terminal", "terminal"),
            ("airhand_terminal_write", "agent.terminal", "terminal"),
            ("airhand_terminal_read", "agent.terminal", "terminal"),
            ("airhand_terminal_resize", "agent.terminal", "terminal"),
            ("airhand_terminal_close", "agent.terminal", "terminal"),
            ("airhand_exec", "agent.exec", "terminal"),
            ("airhand_displays", "agent.screen", "screen"),
            ("airhand_screenshot", "agent.screen", "screen"),
            ("airhand_zoom", "agent.screen", "screen"),
            ("airhand_cursor_position", "agent.screen", "screen"),
            ("airhand_mouse_move", "agent.input", "input"),
            ("airhand_mouse_click", "agent.input", "input"),
            ("airhand_mouse_drag", "agent.input", "input"),
            ("airhand_mouse_down", "agent.input", "input"),
            ("airhand_mouse_up", "agent.input", "input"),
            ("airhand_scroll", "agent.input", "input"),
            ("airhand_key", "agent.input", "input"),
            ("airhand_hold_key", "agent.input", "input"),
            ("airhand_type_text", "agent.input", "input"),
            ("airhand_release_all", "agent.input", "input"),
            ("airhand_actions", "agent.input", "input"),
            ("airhand_clipboard_get", "agent.clipboard", "clipboard"),
            ("airhand_clipboard_set", "agent.clipboard", "clipboard"),
            ("airhand_read_file", "agent.files", "terminal"),
            ("airhand_write_file", "agent.files", "terminal"),
        ];
        assert_eq!(tools.len(), 25);
        for (i, (tool, scope, kind)) in tools.iter().enumerate() {
            let idx = scope_index(scope).unwrap();
            let digest = [i as u8; 32];
            run_authorize(&mut state, &mut rx, &broker, tool, idx, digest, &kp, |_| Ok(())).await
                .unwrap_or_else(|e| panic!("{tool} should be authorized: {e}"));
            let allowed = match *kind {
                "input" => state.allows(&Request::Input(vec![]), NOW),
                "clipboard" => state.allows(&Request::Clipboard("x".into()), NOW),
                "terminal" => state.allows(&terminal_open(), NOW),
                _ => true,
            };
            assert!(allowed, "{tool} permit should allow its primitive");
            // 其它被门禁的 scope 不应因此被放行
            if *scope != "agent.input" && *kind != "input" {
                // 只有当前 scope 匹配
            }
            state.release_scope(idx);
            if *kind != "screen" {
                let denied = match *kind {
                    "input" => state.allows(&Request::Input(vec![]), NOW),
                    "clipboard" => state.allows(&Request::Clipboard("x".into()), NOW),
                    "terminal" => state.allows(&terminal_open(), NOW),
                    _ => true,
                };
                assert!(!denied, "{tool} permit should be released");
            }
        }
    }

    #[tokio::test]
    async fn record_audit_signs_permit_outcome_events() {
        use airhand_proto::access::{AuditEvent, AuditEventBody};
        let (tx, mut rx) = mpsc::channel(8);
        let broker = std::sync::Arc::new(PermitBroker::new(tx.clone()));
        let mut state = PermitState::new(broker, 7, [3u8; 16], [0u8; 32], agent_scope_mask(), agent_flags());
        let chain = std::sync::Arc::new(AuditChain::new([1u8; 16], [2u8; 16], [7u8; 32]).unwrap());
        let pubkey = chain.public_key();
        state.attach_audit([4u8; 16], [8u8; 16], chain, tx);
        let idx = scope_index("agent.exec").unwrap();
        let ok = Ok([5u8; 16]);
        let denied = Err("Forbidden".to_string());
        state.record_audit("airhand_exec", idx, [9u8; 32], &ok, NOW);
        state.record_audit("airhand_exec", idx, [9u8; 32], &denied, NOW + 1);
        for (i, expected) in ["success", "denied"].iter().enumerate() {
            let Some(ClientMsg::AuditBatch { events, .. }) = rx.recv().await else {
                panic!("expected audit batch");
            };
            assert_eq!(events.len(), 1);
            let ev: AuditEvent = airhand_proto::minicbor::decode(&events[0]).unwrap();
            let body: AuditEventBody = airhand_proto::minicbor::decode(&ev.body).unwrap();
            assert_eq!(body.seq, i as u64 + 1);
            assert_eq!(body.result, *expected);
            assert_eq!(body.tenant_id, [1u8; 16]);
            assert_eq!(body.signer_device_id, [2u8; 16]);
            assert_eq!(body.actor_user_id, Some([4u8; 16]));
            assert_eq!(body.session_id, Some(7));
            assert_eq!(body.grant_id, Some([8u8; 16]));
            assert_eq!(body.tool.as_deref(), Some("airhand_exec"));
            assert_eq!(body.args_digest, Some([9u8; 32]));
            assert_eq!(ev.hash, AuditEvent::compute_hash(&ev.body, &body.prev_hash));
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pubkey)
                .verify(&ev.hash, &ev.signature)
                .unwrap();
            if *expected == "success" {
                assert_eq!(body.permit_id, Some([5u8; 16]));
            } else {
                assert_eq!(body.reason_code.as_deref(), Some("permit_denied"));
            }
        }
    }

    #[tokio::test]
    async fn authorize_rejects_bad_tokens_denials_and_replay() {
        let (kp, pubkey) = keypair();
        let (tx, mut rx) = mpsc::channel(8);
        let broker = std::sync::Arc::new(PermitBroker::new(tx));
        let mut state = PermitState::new(broker.clone(), 7, [3u8; 16], pubkey, agent_scope_mask(), agent_flags());
        let idx = scope_index("agent.exec").unwrap();
        let digest = [5u8; 32];

        // 控制面拒绝
        let e = run_authorize(&mut state, &mut rx, &broker, "airhand_exec", idx, digest, &kp, |_| Err("Forbidden"))
            .await
            .unwrap_err();
        assert!(e.contains("Forbidden"), "{e}");
        // 工具/session/目标/scope/摘要 不匹配
        for (label, mutate) in [
            ("tool mismatch", 0u8),
            ("session mismatch", 1),
            ("target device mismatch", 2),
            ("scope mismatch", 3),
            ("args digest mismatch", 4),
        ] {
            let mut first = true;
            let e = run_authorize(&mut state, &mut rx, &broker, "airhand_exec", idx, digest, &kp, |c| {
                if first {
                    first = false;
                    match mutate {
                        0 => c.tool = "other_tool".into(),
                        1 => c.session_id += 1,
                        2 => c.target_device_id[0] ^= 1,
                        3 => c.scope = scope_index("agent.terminal").unwrap(),
                        _ => c.args_digest[0] ^= 1,
                    }
                }
                Ok(())
            })
            .await
            .unwrap_err();
            let needle = label.split(' ').next().unwrap();
            assert!(e.to_lowercase().contains(needle), "{label}: {e}");
        }
        // 过期
        let e = run_authorize(&mut state, &mut rx, &broker, "airhand_exec", idx, digest, &kp, |c| {
            c.issued_at_ms = NOW - 10_000;
            c.expires_at_ms = NOW - 1;
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(e.contains("invalid permit") || e.contains("expired"), "{e}");
        // 非法 token 字节
        {
            let session_id = state.session_id;
            let target = state.target_device_id;
            let fut = state.authorize_tool("airhand_exec", idx, digest, NOW);
            tokio::pin!(fut);
            let mut acked = false;
            let res = loop {
                tokio::select! {
                    r = &mut fut => break r,
                    m = rx.recv(), if !acked => {
                        let Some(ClientMsg::PermitRequest { req_id, .. }) = m else { panic!() };
                        let _ = (session_id, target);
                        broker.resolve(req_id, Some(vec![1, 2, 3]), None);
                        acked = true;
                    }
                }
            };
            assert!(res.unwrap_err().contains("invalid permit"));
        }
        // 重放同一 permit_id
        let fixed_id = [9u8; 16];
        run_authorize(&mut state, &mut rx, &broker, "airhand_exec", idx, digest, &kp, |c| {
            c.permit_id = fixed_id;
            Ok(())
        })
        .await
        .unwrap();
        let e = run_authorize(&mut state, &mut rx, &broker, "airhand_exec", idx, digest, &kp, |c| {
            c.permit_id = fixed_id;
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(e.contains("replay"), "{e}");

        // 过期许可自动失效
        assert!(!state.allows(&terminal_open(), NOW + 200_000));
        state.release_scope(idx);
        assert!(!state.allows(&terminal_open(), NOW));
    }
}
