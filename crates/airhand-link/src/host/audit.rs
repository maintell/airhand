//! Host 端点签名审计：Agent 工具许可校验后生成 `agent.tool_call` 事件并按设备链（seq/prev_hash）签名。
//!
//! 控制面 `AuditBatch` 验签规则：`hash = SHA-256(canonical_body || prev_hash)`，Ed25519 签名针对 `hash`。

use std::sync::Mutex;

use airhand_proto::access::{AuditEvent, AuditEventBody};
use ring::signature::{Ed25519KeyPair, KeyPair};

pub struct AuditChain {
    tenant_id: [u8; 16],
    device_id: [u8; 16],
    key: Ed25519KeyPair,
    state: Mutex<ChainState>,
}

#[derive(Default)]
struct ChainState {
    seq: u64,
    prev_hash: [u8; 32],
}

impl AuditChain {
    pub fn new(tenant_id: [u8; 16], device_id: [u8; 16], seed: [u8; 32]) -> Result<Self, String> {
        let key = Ed25519KeyPair::from_seed_unchecked(seed.as_ref())
            .map_err(|e| format!("invalid audit signing seed: {e}"))?;
        Ok(Self {
            tenant_id,
            device_id,
            key,
            state: Mutex::new(ChainState::default()),
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.public_key().as_ref().try_into().expect("ed25519 public key is 32 bytes")
    }

    /// 为一次 Agent 工具许可校验生成签名审计事件（CBOR `AuditEvent`）。
    #[allow(clippy::too_many_arguments)]
    pub fn tool_call_event(
        &self,
        ts_ms: u64,
        actor_user_id: Option<[u8; 16]>,
        agent_id: Option<String>,
        target_device_id: [u8; 16],
        session_id: u64,
        grant_id: [u8; 16],
        tool: &str,
        scope: u32,
        args_digest: [u8; 32],
        ok: bool,
        permit_id: Option<[u8; 16]>,
        error: Option<&str>,
    ) -> Vec<u8> {
        let mut st = self.state.lock().unwrap();
        st.seq += 1;
        let seq = st.seq;
        let prev_hash = st.prev_hash;
        let mut event_id: [u8; 16] = rand::random();
        event_id[6] = (event_id[6] & 0x0f) | 0x70;
        event_id[8] = (event_id[8] & 0x3f) | 0x80;
        let detail = serde_json::json!({
            "argsDigest": hex(&args_digest),
            "ok": ok,
            "error": error,
            "permitId": permit_id.map(|p| hex(&p)),
        })
        .to_string();
        let body = AuditEventBody {
            version: 1,
            event_id,
            tenant_id: self.tenant_id,
            signer_device_id: self.device_id,
            ts_ms,
            seq,
            prev_hash,
            category: "agent".into(),
            event_type: "agent.tool_call".into(),
            actor_user_id,
            agent_id,
            target_device_id: Some(target_device_id),
            session_id: Some(session_id),
            grant_id: Some(grant_id),
            tool: Some(tool.to_string()),
            scope: Some(scope),
            action: Some("tool_call".into()),
            resource: None,
            args_digest: Some(args_digest),
            result: if ok { "success".into() } else { "denied".into() },
            risk: "high".into(),
            reason_code: (!ok).then(|| "permit_denied".to_string()),
            detail_json: detail,
            approval_id: None,
            permit_id,
        };
        let body_bytes = body.canonical_bytes();
        let hash = AuditEvent::compute_hash(&body_bytes, &prev_hash);
        let sig = self.key.sign(&hash);
        let signature: [u8; 64] = sig.as_ref().try_into().expect("ed25519 signature is 64 bytes");
        let event = AuditEvent { body: body_bytes, hash, signature };
        st.prev_hash = hash;
        drop(st);
        airhand_proto::minicbor::to_vec(&event).expect("CBOR encoding of AuditEvent cannot fail")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ED25519, UnparsedPublicKey};

    #[test]
    fn signs_chained_events_and_verifies() {
        let chain = AuditChain::new([1u8; 16], [2u8; 16], [7u8; 32]).unwrap();
        let pubkey = chain.public_key();
        let e1 = chain.tool_call_event(
            100,
            Some([4u8; 16]),
            Some("mcp".into()),
            [3u8; 16],
            7,
            [8u8; 16],
            "airhand_exec",
            17,
            [9u8; 32],
            true,
            Some([5u8; 16]),
            None,
        );
        let ev1: AuditEvent = airhand_proto::minicbor::decode(&e1).unwrap();
        let body1: AuditEventBody = airhand_proto::minicbor::decode(&ev1.body).unwrap();
        assert_eq!(body1.seq, 1);
        assert_eq!(body1.prev_hash, [0u8; 32]);
        assert_eq!(body1.category, "agent");
        assert_eq!(body1.event_type, "agent.tool_call");
        assert_eq!(body1.result, "success");
        assert_eq!(body1.tool.as_deref(), Some("airhand_exec"));
        assert_eq!(body1.scope, Some(17));
        assert_eq!(body1.tenant_id, [1u8; 16]);
        assert_eq!(body1.signer_device_id, [2u8; 16]);
        assert_eq!(ev1.hash, AuditEvent::compute_hash(&ev1.body, &[0u8; 32]));
        UnparsedPublicKey::new(&ED25519, &pubkey).verify(&ev1.hash, &ev1.signature).unwrap();

        let e2 = chain.tool_call_event(
            200,
            None,
            None,
            [3u8; 16],
            7,
            [8u8; 16],
            "airhand_terminal_open",
            16,
            [10u8; 32],
            false,
            None,
            Some("permit denied"),
        );
        let ev2: AuditEvent = airhand_proto::minicbor::decode(&e2).unwrap();
        let body2: AuditEventBody = airhand_proto::minicbor::decode(&ev2.body).unwrap();
        assert_eq!(body2.seq, 2);
        assert_eq!(body2.prev_hash, ev1.hash);
        assert_eq!(body2.result, "denied");
        assert_eq!(body2.reason_code.as_deref(), Some("permit_denied"));
        assert_eq!(ev2.hash, AuditEvent::compute_hash(&ev2.body, &ev1.hash));
        UnparsedPublicKey::new(&ED25519, &pubkey).verify(&ev2.hash, &ev2.signature).unwrap();
    }
}
