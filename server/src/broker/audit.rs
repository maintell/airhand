//! 端点签名的审计事件批量上报：解码 `AuditEvent` CBOR、校验签名设备、转发控制面。

use airhand_proto::access::{AuditEvent, AuditEventBody};
use airhand_proto::signal::{AuditReject, ServerMsg};
use tracing::warn;

use super::{Broker, SignalTx};
use crate::control::{AuditBatchOut, AuditEventOut, format_uuid};

const MAX_EVENTS_PER_BATCH: usize = 64;
const MAX_BATCH_BYTES: usize = 48 * 1024;
const MAX_BATCHES_PER_MINUTE: usize = 100;

fn decode_event_id(raw: &[u8]) -> String {
    let Ok(env) = minicbor::decode::<AuditEvent>(raw) else {
        return String::new();
    };
    let Ok(body) = minicbor::decode::<AuditEventBody>(&env.body) else {
        return String::new();
    };
    format_uuid(&body.event_id)
}

fn decode_audit_event(
    raw: &[u8],
    signer_device_id: &[u8; 16],
) -> Result<(AuditEvent, AuditEventBody), (String, &'static str)> {
    let env: AuditEvent = minicbor::decode(raw).map_err(|_| (String::new(), "bad_payload"))?;
    let body: AuditEventBody =
        minicbor::decode(&env.body).map_err(|_| (String::new(), "bad_body"))?;
    let event_id = format_uuid(&body.event_id);
    if body.version != 1 {
        return Err((event_id, "unsupported_version"));
    }
    if &body.signer_device_id != signer_device_id {
        return Err((event_id, "signer_mismatch"));
    }
    Ok((env, body))
}

impl Broker {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_audit_batch(
        &self,
        signer_device_id: [u8; 16],
        conn_id: u64,
        tx: &SignalTx,
        batch_id: u64,
        events: Vec<Vec<u8>>,
    ) {
        let mut rejected: Vec<AuditReject> = Vec::new();
        let total_size: usize = events.iter().map(Vec::len).sum();
        let rate_limited = self.audit_batches.count(&conn_id) >= MAX_BATCHES_PER_MINUTE;
        if !rate_limited {
            self.audit_batches.hit(conn_id);
        }
        if events.len() > MAX_EVENTS_PER_BATCH || total_size > MAX_BATCH_BYTES {
            for raw in events.iter().take(MAX_EVENTS_PER_BATCH) {
                rejected.push(AuditReject {
                    event_id: decode_event_id(raw),
                    code: "too_large".to_string(),
                });
            }
            let _ = tx.send(ServerMsg::AuditResult {
                batch_id,
                accepted: 0,
                rejected,
            });
            return;
        }
        let mut out_events: Vec<AuditEventOut> = Vec::new();
        for raw in events {
            match decode_audit_event(&raw, &signer_device_id) {
                Ok((env, body)) => {
                    let event_id = format_uuid(&body.event_id);
                    if rate_limited {
                        rejected.push(AuditReject {
                            event_id,
                            code: "rate_limited".to_string(),
                        });
                        continue;
                    }
                    out_events.push(AuditEventOut {
                        event_id,
                        body: env.body,
                        hash: env.hash,
                        signature: env.signature.to_vec(),
                    });
                }
                Err((event_id, code)) => rejected.push(AuditReject {
                    event_id,
                    code: code.to_string(),
                }),
            }
        }
        let mut accepted = 0u32;
        if !out_events.is_empty() {
            let batch = AuditBatchOut {
                batch_id,
                signer_device_id,
                events: out_events,
            };
            match self.control.audit_batches(vec![batch]).await {
                Ok(results) => {
                    if let Some(r) = results.into_iter().find(|r| r.batch_id == batch_id) {
                        accepted = r.accepted;
                        for (event_id, code) in r.rejected {
                            rejected.push(AuditReject { event_id, code });
                        }
                    } else {
                        rejected.push(AuditReject {
                            event_id: String::new(),
                            code: "control_no_result".to_string(),
                        });
                    }
                }
                Err(e) => {
                    warn!("audit/batches failed: {e:#}");
                    rejected.push(AuditReject {
                        event_id: String::new(),
                        code: "control_unavailable".to_string(),
                    });
                }
            }
        }
        let _ = tx.send(ServerMsg::AuditResult {
            batch_id,
            accepted,
            rejected,
        });
    }
}
