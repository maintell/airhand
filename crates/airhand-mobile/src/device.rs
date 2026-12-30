//! v11 控制面设备身份、账号登录与目标设备（Android / iOS 共用，无界面、无平台存储）。
//!
//! 平台（Kotlin / Swift）把上一次保存的 [`DeviceSettings`] JSON 和一条命令 JSON 传进来，
//! 核心完成网络与密码学操作，返回更新后的 `settings` / `status`（以及 `targets`）。
//! 持久化、加密存储都由平台负责；这里不落盘。
//!
//! 命令：
//! * `status`：只看本地状态；
//! * `enroll { displayName? }`：生成设备密钥与审计密钥，走控制面注册挑战/提交/轮询直到批准，
//!   保存设备证书/CA/中继与 Grant 验签配置（阻塞到批准、拒绝或超时，应在后台线程调用）；
//! * `login { email, password }`：用设备证书 + 密码换设备绑定的用户令牌，并刷新目标设备；
//! * `logout`：清除令牌、用户和目标设备；
//! * `refresh`：到期前 1 年自动续期证书，刷新中继配置与目标设备（令牌有效时）；
//! * `targets { refresh? }`：读取缓存的或重新拉取目标设备；
//! * `renew`：强制续期设备证书。

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rcgen::SigningKey as _;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PROTOCOL_VERSION: u32 = 11;

const RENEW_BEFORE_MS: i64 = 365 * 24 * 60 * 60 * 1000;
const ENROLL_POLL_MS: u64 = 2;
const ENROLL_TIMEOUT_MS: u64 = 30 * 60 * 1000;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn format_uuid16(b: &[u8; 16]) -> String {
    let hex = hex_lower(b);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

pub(crate) fn parse_uuid16(s: &str) -> Option<[u8; 16]> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(clean.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

pub(crate) fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Grant 验签公钥：64 位十六进制或 base64url（有无填充都行）
pub(crate) fn parse_grant_key(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(key) = parse_hex32(s) {
        return Some(key);
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .ok()?;
    raw.try_into().ok()
}

fn pem_body(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("")
}

/// 平台保存的设备身份与运行时配置（JSON camelCase）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceSettings {
    pub control_url: String,
    pub control_ca_pem: String,
    /// 注册时告诉控制面的设备名称（默认用平台设备名）
    pub display_name: String,
    pub tenant_id: String,
    pub device_id: String,
    pub relay_endpoint: String,
    pub relay_fingerprint: String,
    pub grant_public_key: String,
    pub device_ca_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    /// 端点签名审计 Ed25519 种子（64 位十六进制）
    pub audit_seed: String,
    pub access_token: Option<String>,
    pub token_expires_at_ms: Option<i64>,
    pub user_email: Option<String>,
    pub user_display_name: Option<String>,
    pub control_plane_name: String,
    /// 最近一次 `/device/targets` 的缓存
    pub targets: Vec<Target>,
}

impl DeviceSettings {
    pub fn enrolled(&self) -> bool {
        !self.control_url.trim().is_empty()
            && !self.tenant_id.trim().is_empty()
            && !self.device_id.trim().is_empty()
            && !self.client_cert_pem.trim().is_empty()
            && !self.client_key_pem.trim().is_empty()
    }

    pub fn ready(&self) -> bool {
        self.enrolled()
            && !self.relay_endpoint.trim().is_empty()
            && parse_grant_key(&self.grant_public_key).is_some()
    }

    /// 当前令牌是否仍有效（本地判断；服务端提前失效时下一次请求会清掉）
    pub fn token_valid(&self) -> bool {
        self.access_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
            && self
                .token_expires_at_ms
                .is_some_and(|exp| exp > now_ms())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Target {
    pub device_id: String,
    pub display_name: String,
    pub device_class: String,
    pub os: String,
    pub online: bool,
    pub scopes: Vec<String>,
    pub requires_host_consent: bool,
    pub requires_admin_approval: bool,
    pub force_relay: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatus {
    pub protocol_version: u32,
    pub enrolled: bool,
    pub ready: bool,
    pub device_id: Option<String>,
    pub tenant_id: Option<String>,
    pub control_url: Option<String>,
    pub control_plane_name: Option<String>,
    pub name: Option<String>,
    pub relay_endpoint: Option<String>,
    pub logged_in: bool,
    pub session_expired: bool,
    pub user_email: Option<String>,
    pub user_display_name: Option<String>,
    pub token_expires_at_ms: Option<i64>,
}

pub fn status(s: &DeviceSettings) -> DeviceStatus {
    let logged_in = s.token_valid();
    let expired = !logged_in
        && s.user_email
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty());
    let text = |v: &str| (!v.trim().is_empty()).then(|| v.trim().to_string());
    DeviceStatus {
        protocol_version: PROTOCOL_VERSION,
        enrolled: s.enrolled(),
        ready: s.ready(),
        device_id: text(&s.device_id),
        tenant_id: text(&s.tenant_id),
        control_url: text(&s.control_url),
        control_plane_name: text(&s.control_plane_name),
        name: text(&s.display_name),
        relay_endpoint: text(&s.relay_endpoint),
        logged_in,
        session_expired: expired,
        user_email: s.user_email.clone().filter(|e| !e.trim().is_empty()),
        user_display_name: s
            .user_display_name
            .clone()
            .filter(|e| !e.trim().is_empty()),
        token_expires_at_ms: s.token_expires_at_ms,
    }
}

// ───────────────────────────── 控制面 HTTP ─────────────────────────────

struct ControlHttp {
    agent: ureq::Agent,
    base: String,
}

impl ControlHttp {
    fn new(base: &str, ca_pem: &str) -> Result<Self> {
        Self::build(base, ca_pem, None)
    }

    fn with_client_cert(base: &str, ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<Self> {
        Self::build(base, ca_pem, Some((cert_pem, key_pem)))
    }

    fn build(base: &str, ca_pem: &str, client: Option<(&str, &str)>) -> Result<Self> {
        let base = base.trim().trim_end_matches('/');
        if base.is_empty() {
            bail!("control plane URL is required");
        }
        let Some((scheme, rest)) = base.split_once("://") else {
            bail!("control plane URL must start with https:// or http://");
        };
        if scheme != "https" && scheme != "http" {
            bail!("control plane URL must start with https:// or http://");
        }
        if rest.is_empty() {
            bail!("control plane URL has no host");
        }
        let mut builder = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(format!(
                "Airhand/{} ({})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS
            ));
        if scheme == "https" {
            use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};
            let mut tls = if ca_pem.trim().is_empty() {
                TlsConfig::builder()
            } else {
                let cert = Certificate::from_pem(ca_pem.as_bytes())
                    .map_err(|e| anyhow!("invalid control plane CA PEM: {e}"))?;
                TlsConfig::builder().root_certs(RootCerts::new_with_certs(&[cert]))
            };
            if let Some((cert_pem, key_pem)) = client {
                let cert = Certificate::from_pem(cert_pem.as_bytes())
                    .map_err(|e| anyhow!("invalid device certificate PEM: {e}"))?;
                let key = PrivateKey::from_pem(key_pem.as_bytes())
                    .map_err(|e| anyhow!("invalid device private key PEM: {e}"))?;
                tls = tls.client_cert(Some(ClientCert::new_with_certs(&[cert], key)));
            }
            builder = builder.tls_config(tls.build());
        }
        Ok(Self {
            agent: builder.build().new_agent(),
            base: base.to_string(),
        })
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let url = format!("{}{}", self.base, path);
        let mut resp = match method {
            "GET" => {
                let req = self.agent.get(&url);
                let req = match bearer {
                    Some(token) => req.header("authorization", format!("Bearer {token}")),
                    None => req,
                };
                req.call()
            }
            "POST" => {
                let req = self.agent.post(&url);
                let req = match bearer {
                    Some(token) => req.header("authorization", format!("Bearer {token}")),
                    None => req,
                };
                let body = match body {
                    Some(b) => serde_json::to_string(b)?,
                    None => String::new(),
                };
                req.header("content-type", "application/json").send(body)
            }
            other => bail!("unsupported HTTP method {other}"),
        }
        .map_err(|e| anyhow!("control plane request failed: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(1 << 20)
            .read_to_string()
            .unwrap_or_default();
        let value = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok((status, value))
    }
}

fn api_error(status: u16, value: &Value) -> String {
    let msg = value
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("control plane request failed");
    let code = value
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("");
    if code.is_empty() {
        format!("{msg} (HTTP {status})")
    } else {
        format!("{msg} (HTTP {status}, {code})")
    }
}

fn device_http(s: &DeviceSettings) -> Result<ControlHttp> {
    if !s.enrolled() {
        bail!("device is not enrolled");
    }
    ControlHttp::with_client_cert(
        &s.control_url,
        &s.control_ca_pem,
        &s.client_cert_pem,
        &s.client_key_pem,
    )
}

// ───────────────────────────── 注册 ─────────────────────────────

fn apply_system_info(s: &mut DeviceSettings, info: &Value) {
    if let Some(relay) = info.get("relay") {
        if let Some(ep) = relay.get("endpoint").and_then(Value::as_str) {
            s.relay_endpoint = ep.trim().to_string();
        }
        if let Some(fp) = relay.get("fingerprint").and_then(Value::as_str) {
            s.relay_fingerprint = fp.trim().to_string();
        }
    }
    if let Some(key) = info.pointer("/tokenKeys/0/publicKey").and_then(Value::as_str) {
        s.grant_public_key = key.trim().to_string();
    }
    if let Some(name) = info.get("controlPlaneName").and_then(Value::as_str) {
        s.control_plane_name = name.trim().to_string();
    }
    if let Some(ca) = info.get("deviceCaPem").and_then(Value::as_str)
        && !ca.trim().is_empty()
    {
        s.device_ca_pem = ca.to_string();
    }
}

fn refresh_runtime_from_control(s: &mut DeviceSettings, http: &ControlHttp) -> Result<()> {
    let (st, info) = http.request("GET", "/api/v1/system/info", None, None)?;
    if st != 200 {
        bail!("{}", api_error(st, &info));
    }
    apply_system_info(s, &info);
    Ok(())
}

fn enroll_impl(s: &mut DeviceSettings, display_name: Option<&str>) -> Result<()> {
    let base = s.control_url.trim().trim_end_matches('/').to_string();
    let display_name = display_name
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| s.display_name.trim())
        .to_string();
    let display_name = if display_name.is_empty() {
        format!("Airhand {}", std::env::consts::OS)
    } else {
        display_name
    };
    let http = ControlHttp::new(&base, &s.control_ca_pem)?;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let key_pem = key.serialize_pem();
    let spki_der = B64
        .decode(pem_body(&key.public_key_pem()))
        .context("decoding generated public key")?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let csr_pem = params.serialize_request(&key)?.pem()?;
    let audit_seed: [u8; 32] = rand_bytes();
    let audit_key = Ed25519KeyPair::from_seed_unchecked(&audit_seed)
        .map_err(|_| anyhow!("can't build Ed25519 audit key"))?;
    let audit_pub = audit_key.public_key().as_ref().to_vec();
    let body = json!({
        "publicKeySpki": B64.encode(&spki_der),
        "auditPublicKey": B64.encode(&audit_pub),
        "deviceClass": "host",
        "hostname": display_name,
        "os": std::env::consts::OS,
        "osVersion": "",
        "arch": std::env::consts::ARCH,
        "clientVersion": env!("CARGO_PKG_VERSION"),
        "displayName": display_name,
    });
    let (st, challenge) = http.request("POST", "/api/v1/enrollments/challenge", None, Some(&body))?;
    if st != 201 {
        bail!("{}", api_error(st, &challenge));
    }
    let challenge_id = challenge["challengeId"]
        .as_str()
        .context("challengeId missing")?
        .to_string();
    let nonce = challenge["nonce"]
        .as_str()
        .context("nonce missing")?
        .to_string();
    let proof_msg = format!("airhand-enroll-v1\n{challenge_id}\n{nonce}");
    let proof = key.sign(proof_msg.as_bytes())?;
    let mut submit = body.clone();
    submit["challengeId"] = json!(challenge_id);
    submit["nonce"] = json!(nonce);
    submit["csrPem"] = json!(csr_pem);
    submit["ownershipProof"] = json!(B64.encode(&proof));
    let (st, submitted) = http.request("POST", "/api/v1/enrollments", None, Some(&submit))?;
    if st != 201 {
        bail!("{}", api_error(st, &submitted));
    }
    let enrollment_id = submitted["enrollmentId"]
        .as_str()
        .context("enrollmentId missing")?
        .to_string();
    let poll_msg = format!("airhand-enroll-poll-v1\n{enrollment_id}");
    let poll_proof = B64.encode(key.sign(poll_msg.as_bytes())?);
    let poll_body = json!({ "proof": poll_proof });
    let poll_path = format!("/api/v1/enrollments/{enrollment_id}/poll");
    let deadline = Instant::now() + Duration::from_millis(ENROLL_TIMEOUT_MS);
    loop {
        if Instant::now() >= deadline {
            bail!("timed out waiting for enrollment approval");
        }
        match http.request("POST", &poll_path, None, Some(&poll_body)) {
            Ok((200, res)) => match res["status"].as_str().unwrap_or("") {
                "pending" => {}
                "approved" => {
                    let device_id = res["deviceId"]
                        .as_str()
                        .context("approved enrollment has no deviceId")?
                        .to_string();
                    let cert_pem = res["certificatePem"]
                        .as_str()
                        .context("approved enrollment has no certificatePem")?
                        .to_string();
                    let (tenant, cert_device) = airhand_link::secure::device_cert_ids(&cert_pem)
                        .context("device certificate has no tenant/device SAN")?;
                    let tenant_id = format_uuid16(&tenant);
                    let device_id = parse_uuid16(&device_id)
                        .map(|d| format_uuid16(&d))
                        .unwrap_or_else(|| format_uuid16(&cert_device));
                    let device_ca_pem = res
                        .get("deviceCaPem")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let control_ca_pem = res
                        .get("controlPlaneCaPem")
                        .and_then(Value::as_str)
                        .filter(|v| !v.trim().is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| s.control_ca_pem.clone());
                    // 运行时配置（公开接口），失败时仍保存身份，之后 refresh 补齐
                    let runtime = ControlHttp::new(&base, &control_ca_pem)
                        .and_then(|h| h.request("GET", "/api/v1/system/info", None, None))
                        .ok()
                        .filter(|(st, _)| *st == 200)
                        .map(|(_, v)| v)
                        .unwrap_or(Value::Null);
                    *s = DeviceSettings {
                        control_url: base.clone(),
                        control_ca_pem,
                        display_name,
                        tenant_id,
                        device_id,
                        relay_endpoint: runtime
                            .pointer("/relay/endpoint")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string(),
                        relay_fingerprint: runtime
                            .pointer("/relay/fingerprint")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string(),
                        grant_public_key: runtime
                            .pointer("/tokenKeys/0/publicKey")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string(),
                        device_ca_pem: if device_ca_pem.trim().is_empty() {
                            runtime
                                .get("deviceCaPem")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string()
                        } else {
                            device_ca_pem
                        },
                        client_cert_pem: cert_pem,
                        client_key_pem: key_pem,
                        audit_seed: hex_lower(&audit_seed),
                        control_plane_name: runtime
                            .get("controlPlaneName")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string(),
                        access_token: None,
                        token_expires_at_ms: None,
                        user_email: None,
                        user_display_name: None,
                        targets: Vec::new(),
                    };
                    return Ok(());
                }
                "denied" => {
                    let reason = res["reason"].as_str().unwrap_or("(no reason)");
                    bail!("enrollment denied: {reason}");
                }
                "expired" => bail!("enrollment expired"),
                other => bail!("unexpected enrollment status: {other}"),
            },
            Ok((st, res)) => bail!("{}", api_error(st, &res)),
            Err(e) => {
                tracing::warn!("enrollment poll failed, retrying: {e:#}");
            }
        }
        std::thread::sleep(Duration::from_secs(ENROLL_POLL_MS));
    }
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .expect("system random is available");
    out
}

// ───────────────────────────── 证书续期 ─────────────────────────────

fn renew_impl(s: &mut DeviceSettings) -> Result<()> {
    let key = rcgen::KeyPair::from_pem(&s.client_key_pem).context("invalid device private key")?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let csr_pem = params.serialize_request(&key)?.pem()?;
    let http = device_http(s)?;
    let (st, res) = http.request(
        "POST",
        "/api/v1/device/certificate/renew",
        None,
        Some(&json!({ "csrPem": csr_pem })),
    )?;
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    let new_cert = res["certificatePem"]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .context("renewal response has no certificatePem")?
        .to_string();
    if airhand_link::secure::device_cert_ids(&new_cert).is_none() {
        bail!("renewed certificate has no device identity");
    }
    s.client_cert_pem = new_cert;
    Ok(())
}

fn renew_if_needed(s: &mut DeviceSettings) -> Result<bool> {
    if !s.enrolled() {
        return Ok(false);
    }
    let Some(not_after) = airhand_link::secure::device_cert_not_after_ms(&s.client_cert_pem) else {
        return Ok(false);
    };
    if not_after - now_ms() > RENEW_BEFORE_MS {
        return Ok(false);
    }
    renew_impl(s)?;
    Ok(true)
}

// ───────────────────────────── 登录 / 目标设备 ─────────────────────────────

fn fetch_targets(s: &mut DeviceSettings) -> Result<Vec<Target>> {
    let token = s
        .access_token
        .clone()
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| anyhow!("sign-in required"))?;
    let http = device_http(s)?;
    let (st, res) = http.request("GET", "/api/v1/device/targets", Some(&token), None)?;
    if st == 401 {
        s.access_token = None;
        s.token_expires_at_ms = None;
        s.targets.clear();
        bail!("sign-in expired; please sign in again");
    }
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    let mut out = Vec::new();
    if let Some(items) = res.get("items").and_then(Value::as_array) {
        for item in items {
            if let Ok(t) = serde_json::from_value::<Target>(item.clone()) {
                out.push(t);
            }
        }
    }
    s.targets = out.clone();
    Ok(out)
}

fn login_impl(s: &mut DeviceSettings, email: &str, password: &str) -> Result<()> {
    let email = email.trim();
    if email.is_empty() || password.is_empty() {
        bail!("email and password are required");
    }
    if !s.enrolled() {
        bail!("device is not enrolled");
    }
    let http = device_http(s)?;
    let payload = json!({
        "email": email,
        "password": password,
        "deviceId": s.device_id,
    });
    let (st, res) = http.request("POST", "/api/v1/device/token", None, Some(&payload))?;
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    let token = res["accessToken"]
        .as_str()
        .filter(|v| !v.is_empty())
        .context("accessToken missing")?
        .to_string();
    let expires_in = res["expiresIn"].as_i64().unwrap_or(900).clamp(60, 3600);
    s.access_token = Some(token);
    s.token_expires_at_ms = Some(now_ms() + expires_in * 1000);
    let user = &res["user"];
    s.user_email = Some(user["email"].as_str().unwrap_or(email).to_string());
    s.user_display_name = Some(user["displayName"].as_str().unwrap_or("").to_string());
    // 登录后立刻拉目标设备；失败不影响登录结果
    if let Err(e) = fetch_targets(s) {
        tracing::warn!("can't load targets after sign-in: {e:#}");
    }
    Ok(())
}

fn refresh_impl(s: &mut DeviceSettings) -> Result<()> {
    if !s.enrolled() {
        bail!("device is not enrolled");
    }
    if let Err(e) = renew_if_needed(s) {
        tracing::warn!("can't renew the device certificate: {e:#}");
    }
    let http = device_http(s)?;
    refresh_runtime_from_control(s, &http)?;
    if s.token_valid()
        && let Err(e) = fetch_targets(s)
    {
        tracing::warn!("can't refresh targets: {e:#}");
    }
    Ok(())
}

// ───────────────────────────── 命令入口 ─────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Command {
    Status,
    Enroll {
        #[serde(default)]
        display_name: Option<String>,
    },
    Login {
        email: String,
        password: String,
    },
    Logout,
    Refresh,
    Targets {
        #[serde(default = "default_true")]
        refresh: bool,
    },
    Renew,
}

fn default_true() -> bool {
    true
}

fn ok_reply(s: &DeviceSettings) -> Value {
    json!({
        "ok": {
            "settings": s,
            "status": status(s),
            "targets": s.targets,
        }
    })
}

fn err_reply(msg: impl Into<String>) -> Value {
    json!({ "err": { "kind": "failed", "detail": msg.into() } })
}

/// `settings_json`：上次保存的 [`DeviceSettings`]；`cmd_json`：命令 JSON。返回 `{"ok": ...}` 或 `{"err": Problem}`。
/// 属于阻塞调用（注册轮询、网络请求），界面应在后台线程调用。
pub fn command(settings_json: &str, cmd_json: &str) -> String {
    let mut settings: DeviceSettings = match serde_json::from_str(settings_json) {
        Ok(s) => s,
        Err(e) => return err_reply(format!("bad device settings: {e}")).to_string(),
    };
    let cmd: Command = match serde_json::from_str(cmd_json) {
        Ok(c) => c,
        Err(e) => return err_reply(format!("bad device command: {e}")).to_string(),
    };
    let result = match cmd {
        Command::Status => Ok(()),
        Command::Enroll { display_name } => enroll_impl(&mut settings, display_name.as_deref()),
        Command::Login { email, password } => login_impl(&mut settings, &email, &password),
        Command::Logout => {
            settings.access_token = None;
            settings.token_expires_at_ms = None;
            settings.user_email = None;
            settings.user_display_name = None;
            settings.targets.clear();
            Ok(())
        }
        Command::Refresh => refresh_impl(&mut settings),
        Command::Targets { refresh } => {
            if refresh && settings.token_valid() {
                match fetch_targets(&mut settings) {
                    Ok(_) => {}
                    Err(e) => tracing::warn!("can't refresh targets: {e:#}"),
                }
            }
            Ok(())
        }
        Command::Renew => renew_impl(&mut settings),
    };
    match result {
        Ok(()) => ok_reply(&settings).to_string(),
        Err(e) => err_reply(format!("{e:#}")).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_helpers() {
        let id = "01a2bc92-d08a-7e05-8b3c-3e5fd8480c5f";
        let bytes = parse_uuid16(id).unwrap();
        assert_eq!(format_uuid16(&bytes), id);
        assert!(parse_uuid16("123").is_none());
        assert!(parse_grant_key(&"ab".repeat(32)).is_some());
        assert!(parse_grant_key("not-a-key").is_none());
    }

    #[test]
    fn status_requires_enrollment_and_valid_token() {
        let mut s = DeviceSettings::default();
        assert!(!status(&s).enrolled);
        s.control_url = "https://control.example:38443".into();
        s.tenant_id = "01a2bc7b-510b-71d0-ad28-657c1e478ae5".into();
        s.device_id = "01a2bc92-d08a-7e05-8b3c-3e5fd8480c5f".into();
        s.client_cert_pem = "cert".into();
        s.client_key_pem = "key".into();
        assert!(status(&s).enrolled);
        assert!(!status(&s).logged_in);
        s.access_token = Some("token".into());
        s.token_expires_at_ms = Some(now_ms() + 60_000);
        assert!(status(&s).logged_in);
        s.token_expires_at_ms = Some(now_ms() - 1);
        s.user_email = Some("u@example.com".into());
        let st = status(&s);
        assert!(!st.logged_in && st.session_expired);
    }

    #[test]
    fn command_status_and_logout_keep_settings_roundtrip() {
        let s = DeviceSettings {
            control_url: "https://control.example".into(),
            display_name: "Pixel".into(),
            ..Default::default()
        };
        let text = serde_json::to_string(&s).unwrap();
        let out: Value = serde_json::from_str(&command(&text, r#"{"cmd":"status"}"#)).unwrap();
        assert_eq!(out["ok"]["settings"]["displayName"], "Pixel");
        let mut s = serde_json::from_str::<DeviceSettings>(&text).unwrap();
        s.access_token = Some("t".into());
        s.targets = vec![Target {
            device_id: "dev".into(),
            ..Default::default()
        }];
        let out: Value = serde_json::from_str(&command(
            &serde_json::to_string(&s).unwrap(),
            r#"{"cmd":"logout"}"#,
        ))
        .unwrap();
        assert!(out["ok"]["settings"]["accessToken"].is_null());
        assert_eq!(out["ok"]["targets"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn enrollment_and_login_require_control_plane_for_missing_enrollment() {
        let out: Value = serde_json::from_str(&command(
            r#"{"controlUrl":"","controlCaPem":""}"#,
            r#"{"cmd":"login","email":"a@b.c","password":"x"}"#,
        ))
        .unwrap();
        assert!(out["err"]["detail"].as_str().unwrap().contains("not enrolled"));
        let out: Value = serde_json::from_str(&command(
            r#"{"controlUrl":"","controlCaPem":""}"#,
            r#"{"cmd":"enroll"}"#,
        ))
        .unwrap();
        assert!(out["err"]["detail"].as_str().unwrap().contains("URL is required"));
    }
}
