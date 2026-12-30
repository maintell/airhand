//! 控制面内部 API 客户端与信任包（协议 v11）。
//!
//! 中继节点通过内部 mTLS（或开发环境的 HTTP）访问 `airhand-control` 的 `/internal/v1/*`
//! 接口：信任包、中继注册/心跳、会话/动作/可见性授权、审计批次、会话事件与事件长轮询。

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use airhand_proto::access::{GrantClaims, GrantTicket, scope_names, validate_scope_bits};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ───────────────────────────── 基础辅助 ─────────────────────────────

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

pub fn format_uuid(b: &[u8; 16]) -> String {
    let h = hex(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        return None;
    }
    from_hex(&clean)?.try_into().ok()
}

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim())
        .ok()
}

pub fn rfc3339(ms: u64) -> String {
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    dt.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let dt = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    Some((dt.unix_timestamp_nanos() / 1_000_000) as u64)
}

// ───────────────────────────── 信任包 ─────────────────────────────

#[derive(Debug, Clone)]
pub struct TrustBundle {
    pub version: i64,
    pub device_ca_pem: String,
    pub service_ca_pem: String,
    pub token_keys: HashMap<String, [u8; 32]>,
    pub revoked_device_ids: HashSet<[u8; 16]>,
    pub suspended_device_ids: HashSet<[u8; 16]>,
    pub revoked_cert_serials: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTokenClaims {
    pub user_id: [u8; 16],
    pub tenant_id: [u8; 16],
    pub device_id: [u8; 16],
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Deserialize)]
struct UserTokenClaimsRaw {
    iss: String,
    aud: String,
    sub: String,
    tenant_id: String,
    device_id: String,
    iat: i64,
    exp: i64,
    jti: String,
}

impl TrustBundle {
    pub fn parse(v: &Value) -> Result<Self> {
        let mut token_keys = HashMap::new();
        if let Some(keys) = v.get("tokenKeys").and_then(Value::as_array) {
            for k in keys {
                let Some(kid) = k.get("kid").and_then(Value::as_str) else { continue };
                let Some(pub_b64) = k.get("publicKey").and_then(Value::as_str) else { continue };
                let Some(bytes) = b64url_decode(pub_b64) else { continue };
                if bytes.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&bytes);
                    token_keys.insert(kid.to_string(), key);
                }
            }
        }
        let parse_ids = |key: &str| -> HashSet<[u8; 16]> {
            v.get(key)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter_map(parse_uuid)
                        .collect()
                })
                .unwrap_or_default()
        };
        let revoked_cert_serials = v
            .get("revokedCertSerials")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            version: v.get("version").and_then(Value::as_i64).unwrap_or(1),
            device_ca_pem: v
                .get("deviceCaPem")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            service_ca_pem: v
                .get("serviceCaPem")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            token_keys,
            revoked_device_ids: parse_ids("revokedDeviceIds"),
            suspended_device_ids: parse_ids("suspendedDeviceIds"),
            revoked_cert_serials,
        })
    }

    /// 验签并校验设备绑定的用户 JWT（EdDSA）。
    pub fn verify_token(&self, token: &str, now_ms: u64) -> Result<UserTokenClaims> {
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64)) =
            (parts.next(), parts.next(), parts.next())
        else {
            bail!("malformed token");
        };
        if parts.next().is_some() {
            bail!("malformed token");
        }
        let header_raw = b64url_decode(header_b64).ok_or_else(|| anyhow!("bad token header encoding"))?;
        let header: Value = serde_json::from_slice(&header_raw).context("bad token header json")?;
        if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
            bail!("unsupported token alg");
        }
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("token missing kid"))?;
        let key = self
            .token_keys
            .get(kid)
            .ok_or_else(|| anyhow!("unknown token kid"))?;
        let sig = b64url_decode(sig_b64).ok_or_else(|| anyhow!("bad token signature encoding"))?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| anyhow!("invalid token signature"))?;
        let payload = b64url_decode(payload_b64).ok_or_else(|| anyhow!("bad token payload encoding"))?;
        let raw: UserTokenClaimsRaw =
            serde_json::from_slice(&payload).context("bad token payload json")?;
        if raw.iss != "airhand-control" || raw.aud != "airhand-relay" {
            bail!("invalid token audience");
        }
        let now_secs = (now_ms / 1000) as i64;
        if raw.exp <= now_secs {
            bail!("token expired");
        }
        if raw.iat > now_secs + 300 {
            bail!("token issued in the future");
        }
        let user_id = parse_uuid(&raw.sub).ok_or_else(|| anyhow!("bad token subject"))?;
        let tenant_id = parse_uuid(&raw.tenant_id).ok_or_else(|| anyhow!("bad token tenant"))?;
        let device_id = parse_uuid(&raw.device_id).ok_or_else(|| anyhow!("bad token device"))?;
        Ok(UserTokenClaims {
            user_id,
            tenant_id,
            device_id,
            iat: raw.iat,
            exp: raw.exp,
            jti: raw.jti,
        })
    }

    /// 验签 GrantTicket 并返回 claims；校验版本、Scope 位图与有效期。
    pub fn verify_ticket(&self, ticket_bytes: &[u8], now_ms: u64) -> Result<GrantClaims> {
        let ticket: GrantTicket =
            minicbor::decode(ticket_bytes).context("invalid GrantTicket CBOR")?;
        if ticket.version != 1 {
            bail!("unsupported GrantTicket version {}", ticket.version);
        }
        if ticket.scopes == 0 || !validate_scope_bits(ticket.scopes) {
            bail!("invalid scopes in GrantTicket");
        }
        let key = self
            .token_keys
            .get(&ticket.issuer_kid)
            .ok_or_else(|| anyhow!("unknown GrantTicket issuer kid"))?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
            .verify(&ticket.signing_bytes(), &ticket.signature)
            .map_err(|_| anyhow!("invalid GrantTicket signature"))?;
        let claims = ticket.claims();
        if now_ms > claims.connect_deadline_ms {
            bail!("GrantTicket expired before connect");
        }
        if now_ms > claims.expires_at_ms {
            bail!("GrantTicket session window expired");
        }
        Ok(claims)
    }
}

// ───────────────────────────── 请求/响应类型 ─────────────────────────────

#[derive(Debug, Clone)]
pub struct AuthorizeSessionReq {
    pub relay_id: String,
    pub tenant_id: [u8; 16],
    pub session_id: u64,
    pub controller_device_id: [u8; 16],
    pub controller_user_id: [u8; 16],
    pub target_device_id: [u8; 16],
    pub requested_scopes: u64,
    pub source_ip: IpAddr,
}

#[derive(Debug, Clone)]
pub enum AuthorizeSessionResp {
    Allow { ticket_bytes: Vec<u8> },
    Deny { reason_code: String, message: String },
    ApprovalRequired { approval_id: [u8; 16], expires_at_ms: u64 },
}

#[derive(Debug, Clone)]
pub struct AuthorizeActionReq {
    pub relay_id: String,
    pub tenant_id: [u8; 16],
    pub session_id: u64,
    pub controller_device_id: [u8; 16],
    pub controller_user_id: [u8; 16],
    pub target_device_id: [u8; 16],
    pub tool: String,
    pub scope: String,
    pub args_digest: [u8; 32],
}

#[derive(Debug, Clone)]
pub enum AuthorizeActionResp {
    Allow { permit_id: [u8; 16], permit_token: Vec<u8>, expires_at_ms: u64 },
    Deny { reason_code: String, message: String },
    ApprovalRequired { approval_id: [u8; 16], expires_at_ms: u64 },
}

#[derive(Debug, Clone)]
pub struct PresenceReq {
    pub relay_id: String,
    pub tenant_id: [u8; 16],
    pub controller_device_id: [u8; 16],
    pub controller_user_id: [u8; 16],
    pub device_ids: Vec<[u8; 16]>,
}

#[derive(Debug, Clone)]
pub struct AuditEventOut {
    pub event_id: String,
    pub body: Vec<u8>,
    pub hash: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AuditBatchOut {
    pub batch_id: u64,
    pub signer_device_id: [u8; 16],
    pub events: Vec<AuditEventOut>,
}

#[derive(Debug, Clone)]
pub struct AuditBatchResult {
    pub batch_id: u64,
    pub accepted: u32,
    pub rejected: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct PollEvents {
    pub cursor: String,
    pub events: Vec<Value>,
}

#[derive(Debug, Clone)]
pub struct RegisterRelayReq {
    pub relay_id: String,
    pub name: String,
    pub endpoint: String,
    pub version: String,
}

pub trait ControlClient: Send + Sync + 'static {
    fn trust_bundle(&self) -> BoxFuture<'_, Result<TrustBundle>>;
    fn authorize_session(&self, req: AuthorizeSessionReq) -> BoxFuture<'_, Result<AuthorizeSessionResp>>;
    fn authorize_action(&self, req: AuthorizeActionReq) -> BoxFuture<'_, Result<AuthorizeActionResp>>;
    fn authorize_presence(&self, req: PresenceReq) -> BoxFuture<'_, Result<Vec<[u8; 16]>>>;
    fn audit_batches(&self, batches: Vec<AuditBatchOut>) -> BoxFuture<'_, Result<Vec<AuditBatchResult>>>;
    fn post_events(&self, relay_id: &str, events: Vec<Value>) -> BoxFuture<'_, Result<()>>;
    fn poll_events(&self, relay_id: &str, after: &str, wait_secs: u64) -> BoxFuture<'_, Result<PollEvents>>;
    fn register_relay(&self, req: RegisterRelayReq) -> BoxFuture<'_, Result<()>>;
    fn heartbeat(
        &self,
        relay_id: &str,
        version: String,
        online_hosts: i64,
        active_sessions: i64,
        trust_version: i64,
    ) -> BoxFuture<'_, Result<i64>>;
}

// ───────────────────────────── HTTP 客户端 ─────────────────────────────

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub struct HttpControl {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
    tls: Option<TlsConnector>,
}

impl HttpControl {
    pub fn new(
        base_url: &str,
        service_ca_pem: Option<&str>,
        client_cert_pem: Option<&str>,
        client_key_pem: Option<&str>,
    ) -> Result<Self> {
        let (scheme, rest) = base_url
            .split_once("://")
            .ok_or_else(|| anyhow!("invalid control URL: {base_url}"))?;
        let https = match scheme {
            "https" => true,
            "http" => false,
            other => bail!("unsupported control URL scheme: {other}"),
        };
        let (authority, base_path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (h, p) = stripped
                .split_once(']')
                .ok_or_else(|| anyhow!("invalid control authority: {authority}"))?;
            let port = p
                .strip_prefix(':')
                .map(|p| p.parse::<u16>())
                .transpose()?
                .unwrap_or(if https { 443 } else { 80 });
            (h.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            (h.to_string(), p.parse::<u16>()?)
        } else {
            (
                authority.to_string(),
                if https { 443 } else { 80 },
            )
        };
        let tls = if https {
            use rustls::pki_types::pem::PemObject;
            use rustls::pki_types::{CertificateDer, PrivateKeyDer};
            let ca_pem = service_ca_pem.ok_or_else(|| anyhow!("control HTTPS requires a service CA PEM"))?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
                roots.add(cert?)?;
            }
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let builder = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots);
            let mut tls = match (client_cert_pem, client_key_pem) {
                (Some(cert), Some(key)) => {
                    let chain: Vec<CertificateDer<'static>> =
                        CertificateDer::pem_slice_iter(cert.as_bytes())
                            .collect::<Result<_, _>>()?;
                    let key = PrivateKeyDer::from_pem_slice(key.as_bytes())?;
                    builder
                        .with_client_auth_cert(chain, key)
                        .context("bad relay mTLS certificate/key")?
                }
                _ => builder.with_no_client_auth(),
            };
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(TlsConnector::from(Arc::new(tls)))
        } else {
            None
        };
        Ok(Self {
            https,
            host,
            port,
            host_header: authority.to_string(),
            base_path,
            tls,
        })
    }

    async fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let addr = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .with_context(|| format!("resolve control host {}", self.host))?
            .next()
            .ok_or_else(|| anyhow!("control host {} has no address", self.host))?;
        let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
            .await
            .context("control connect timed out")??;
        let stream: Box<dyn Io> = if self.https {
            let tls = self.tls.as_ref().ok_or_else(|| anyhow!("missing TLS config"))?;
            let name = rustls::pki_types::ServerName::try_from(self.host.clone())
                .context("invalid control server name")?;
            Box::new(
                tokio::time::timeout(Duration::from_secs(10), tls.connect(name, tcp))
                    .await
                    .context("control TLS handshake timed out")??,
            )
        } else {
            Box::new(tcp)
        };
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .context("control HTTP handshake failed")?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let full_path = format!("{}{}", self.base_path, path);
        let payload = match body {
            Some(v) => bytes::Bytes::from(serde_json::to_vec(v)?),
            None => bytes::Bytes::new(),
        };
        let req = hyper::Request::builder()
            .method(method)
            .uri(&full_path)
            .header("host", &self.host_header)
            .header("content-type", "application/json")
            .header("connection", "close")
            .body(Full::new(payload))?;
        let resp = tokio::time::timeout(Duration::from_secs(60), sender.send_request(req))
            .await
            .context("control request timed out")?
            .context("control request failed")?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes();
        conn_task.abort();
        if !status.is_success() {
            bail!(
                "control API {method} {path} failed ({status}): {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(serde_json::from_slice(&bytes)?)
        }
    }
}

impl ControlClient for HttpControl {
    fn trust_bundle(&self) -> BoxFuture<'_, Result<TrustBundle>> {
        Box::pin(async move {
            let v = self.request("GET", "/internal/v1/trust-bundle", None).await?;
            TrustBundle::parse(&v)
        })
    }

    fn authorize_session(&self, req: AuthorizeSessionReq) -> BoxFuture<'_, Result<AuthorizeSessionResp>> {
        Box::pin(async move {
            let scopes: Vec<&str> = scope_names(req.requested_scopes);
            let body = json!({
                "relayId": req.relay_id,
                "tenantId": format_uuid(&req.tenant_id),
                "sessionId": req.session_id,
                "controllerDeviceId": format_uuid(&req.controller_device_id),
                "controllerUserId": format_uuid(&req.controller_user_id),
                "targetDeviceId": format_uuid(&req.target_device_id),
                "requestedScopes": scopes,
                "sourceIp": req.source_ip.to_string(),
            });
            let v = self.request("POST", "/internal/v1/authorize/session", Some(&body)).await?;
            let decision = v.get("decision").and_then(Value::as_str).unwrap_or("");
            match decision {
                "allow" => {
                    let ticket = v
                        .get("grantTicket")
                        .and_then(Value::as_str)
                        .and_then(b64_decode)
                        .ok_or_else(|| anyhow!("authorize/session allow without grantTicket"))?;
                    Ok(AuthorizeSessionResp::Allow { ticket_bytes: ticket })
                }
                "approval_required" => {
                    let approval_id = v
                        .get("approvalId")
                        .and_then(Value::as_str)
                        .and_then(parse_uuid)
                        .ok_or_else(|| anyhow!("approval_required without approvalId"))?;
                    let expires_at_ms = v
                        .get("expiresAt")
                        .and_then(Value::as_str)
                        .and_then(parse_rfc3339)
                        .unwrap_or_else(|| now_ms() + 5 * 60 * 1000);
                    Ok(AuthorizeSessionResp::ApprovalRequired { approval_id, expires_at_ms })
                }
                _ => Ok(AuthorizeSessionResp::Deny {
                    reason_code: v.get("reasonCode").and_then(Value::as_str).unwrap_or("denied").into(),
                    message: v.get("message").and_then(Value::as_str).unwrap_or("").into(),
                }),
            }
        })
    }

    fn authorize_action(&self, req: AuthorizeActionReq) -> BoxFuture<'_, Result<AuthorizeActionResp>> {
        Box::pin(async move {
            let body = json!({
                "relayId": req.relay_id,
                "tenantId": format_uuid(&req.tenant_id),
                "sessionId": req.session_id,
                "controllerDeviceId": format_uuid(&req.controller_device_id),
                "controllerUserId": format_uuid(&req.controller_user_id),
                "targetDeviceId": format_uuid(&req.target_device_id),
                "tool": req.tool,
                "scope": req.scope,
                "argsDigest": format!("sha256:{}", hex(&req.args_digest)),
            });
            let v = self.request("POST", "/internal/v1/authorize/action", Some(&body)).await?;
            let decision = v.get("decision").and_then(Value::as_str).unwrap_or("");
            match decision {
                "allow" => {
                    let permit_id = v
                        .get("permitId")
                        .and_then(Value::as_str)
                        .and_then(parse_uuid)
                        .ok_or_else(|| anyhow!("authorize/action allow without permitId"))?;
                    let permit_token = v
                        .get("permitToken")
                        .and_then(Value::as_str)
                        .and_then(b64_decode)
                        .ok_or_else(|| anyhow!("authorize/action allow without permitToken"))?;
                    let expires_at_ms = v
                        .get("expiresAt")
                        .and_then(Value::as_str)
                        .and_then(parse_rfc3339)
                        .unwrap_or_else(|| now_ms() + 120 * 1000);
                    Ok(AuthorizeActionResp::Allow { permit_id, permit_token, expires_at_ms })
                }
                "approval_required" => {
                    let approval_id = v
                        .get("approvalId")
                        .and_then(Value::as_str)
                        .and_then(parse_uuid)
                        .ok_or_else(|| anyhow!("approval_required without approvalId"))?;
                    let expires_at_ms = v
                        .get("expiresAt")
                        .and_then(Value::as_str)
                        .and_then(parse_rfc3339)
                        .unwrap_or_else(|| now_ms() + 5 * 60 * 1000);
                    Ok(AuthorizeActionResp::ApprovalRequired { approval_id, expires_at_ms })
                }
                _ => Ok(AuthorizeActionResp::Deny {
                    reason_code: v.get("reasonCode").and_then(Value::as_str).unwrap_or("denied").into(),
                    message: v.get("message").and_then(Value::as_str).unwrap_or("").into(),
                }),
            }
        })
    }

    fn authorize_presence(&self, req: PresenceReq) -> BoxFuture<'_, Result<Vec<[u8; 16]>>> {
        Box::pin(async move {
            let ids: Vec<String> = req.device_ids.iter().map(format_uuid).collect();
            let body = json!({
                "relayId": req.relay_id,
                "tenantId": format_uuid(&req.tenant_id),
                "controllerDeviceId": format_uuid(&req.controller_device_id),
                "controllerUserId": format_uuid(&req.controller_user_id),
                "deviceIds": ids,
            });
            let v = self.request("POST", "/internal/v1/authorize/presence", Some(&body)).await?;
            Ok(v.get("allowedDeviceIds")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter_map(parse_uuid)
                        .collect()
                })
                .unwrap_or_default())
        })
    }

    fn audit_batches(&self, batches: Vec<AuditBatchOut>) -> BoxFuture<'_, Result<Vec<AuditBatchResult>>> {
        Box::pin(async move {
            let batches_json: Vec<Value> = batches
                .iter()
                .map(|b| {
                    let events: Vec<Value> = b
                        .events
                        .iter()
                        .map(|e| {
                            json!({
                                "eventId": e.event_id,
                                "body": b64(&e.body),
                                "hash": hex(&e.hash),
                                "signature": b64(&e.signature),
                            })
                        })
                        .collect();
                    json!({
                        "batchId": b.batch_id,
                        "signerDeviceId": format_uuid(&b.signer_device_id),
                        "events": events,
                    })
                })
                .collect();
            let body = json!({ "batches": batches_json });
            let v = self.request("POST", "/internal/v1/audit/batches", Some(&body)).await?;
            let mut out = Vec::new();
            if let Some(results) = v.get("results").and_then(Value::as_array) {
                for r in results {
                    let batch_id = r.get("batchId").and_then(Value::as_u64).unwrap_or(0);
                    let accepted = r.get("accepted").and_then(Value::as_u64).unwrap_or(0) as u32;
                    let rejected = r
                        .get("rejected")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .map(|x| {
                                    (
                                        x.get("eventId").and_then(Value::as_str).unwrap_or("").to_string(),
                                        x.get("code").and_then(Value::as_str).unwrap_or("rejected").to_string(),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    out.push(AuditBatchResult { batch_id, accepted, rejected });
                }
            }
            Ok(out)
        })
    }

    fn post_events(&self, relay_id: &str, events: Vec<Value>) -> BoxFuture<'_, Result<()>> {
        let relay_id = relay_id.to_string();
        Box::pin(async move {
            if events.is_empty() {
                return Ok(());
            }
            let body = json!({ "relayId": relay_id, "events": events });
            let _ = self.request("POST", "/internal/v1/events/session", Some(&body)).await?;
            Ok(())
        })
    }

    fn poll_events(&self, relay_id: &str, after: &str, wait_secs: u64) -> BoxFuture<'_, Result<PollEvents>> {
        let relay_id = relay_id.to_string();
        let after = after.to_string();
        let path = format!(
            "/internal/v1/events?after={}&wait={}&relayId={}",
            after, wait_secs, relay_id
        );
        Box::pin(async move {
            let v = self.request("GET", &path, None).await?;
            let cursor = match v.get("cursor") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => after.to_string(),
            };
            let events = v
                .get("events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(PollEvents { cursor, events })
        })
    }

    fn register_relay(&self, req: RegisterRelayReq) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let body = json!({
                "relayId": req.relay_id,
                "name": req.name,
                "endpoint": req.endpoint,
                "version": req.version,
            });
            self.request("POST", "/internal/v1/relays/register", Some(&body)).await?;
            Ok(())
        })
    }

    fn heartbeat(
        &self,
        relay_id: &str,
        version: String,
        online_hosts: i64,
        active_sessions: i64,
        trust_version: i64,
    ) -> BoxFuture<'_, Result<i64>> {
        let path = format!("/internal/v1/relays/{relay_id}/heartbeat");
        Box::pin(async move {
            let body = json!({
                "version": version,
                "onlineHosts": online_hosts,
                "activeSessions": active_sessions,
                "trustBundleVersion": trust_version,
            });
            let v = self.request("POST", &path, Some(&body)).await?;
            Ok(v.get("trustBundleVersion").and_then(Value::as_i64).unwrap_or(trust_version))
        })
    }
}
