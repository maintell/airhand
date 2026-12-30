//! v11 控制面设备身份、登录与目标设备。
//!
//! * 设备注册（enroll）：生成 P-256 设备密钥/CSR + Ed25519 审计公钥 → 控制面挑战/提交 → 轮询管理员审批
//!   → 保存 `[device]`（设备 ID/租户/证书路径/中继配置）和加密的私钥、审计种子；
//! * 登录：`POST /api/v1/device/token`（邮箱+密码+设备 ID）换取设备绑定的 UserToken，保存在内存和
//!   配置（加密）里，控制端/本地 MCP 用它连中继；密码只在本次进程内存在内存里用于到期前自动续期；
//! * 目标设备：`GET /api/v1/device/targets`，刷新后写缓存文件供界面和 `airhand mcp` 共用；
//! * 运行配置：`GET /api/v1/system/info` 刷新中继地址/指纹、Grant 验签公钥、设备 CA。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use airhand_link::Problem;
use airhand_mcp::McpDevice;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rcgen::SigningKey as _;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::config::{self, DeviceSettings};

pub const PROTOCOL_VERSION: u32 = config::PROTOCOL_VERSION;

pub(crate) const DEVICE_CERT: &str = "device-cert.pem";
pub(crate) const DEVICE_CA: &str = "device-ca.pem";
pub(crate) const CONTROL_CA: &str = "control-ca.pem";
const TARGETS_FILE: &str = "device-targets.json";

/// 为所有用户安装（系统服务维护 config.toml）：托盘/CLI 写不了安装目录，要经服务管道代写
#[cfg(windows)]
fn service_mode() -> bool {
    static MODE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *MODE.get_or_init(crate::winsvc::installed_here)
}

#[cfg(not(windows))]
fn service_mode() -> bool {
    false
}

/// 注册/刷新时要一起写的公开证书和 CA（相对配置文件目录）
#[derive(Default)]
struct DeviceFiles {
    cert: Option<String>,
    device_ca: Option<String>,
    control_ca: Option<String>,
}

/// 只更新设备证书文件并重建链路：续期时不重写 `[device]`，避免与服务里被控端/托盘刚保存的令牌互相覆盖。
fn persist_certificate(d: &DeviceSettings, cert_pem: &str) -> Result<()> {
    #[cfg(windows)]
    if service_mode() && !crate::winsvc::is_agent() {
        let current = config::device_settings().unwrap_or_else(|| d.clone());
        crate::winsvc::ipc::save_device_blocking(
            current,
            Some(cert_pem.to_string()),
            None,
            None,
            true,
        )?;
        config::reload_link();
        return Ok(());
    }
    let dir = config::path()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .ok_or_else(|| anyhow!("no configuration directory"))?;
    std::fs::create_dir_all(&dir).with_context(|| format!("can't create {}", dir.display()))?;
    config::write_atomic(&dir.join(DEVICE_CERT), cert_pem.as_bytes())?;
    config::reload_link();
    Ok(())
}

/// 保存 `[device]`（以及证书文件）。服务模式下转发给系统服务里的被控端并把结果等回来。
fn persist_device(d: &DeviceSettings, files: DeviceFiles, reload: bool) -> Result<()> {
    #[cfg(windows)]
    if service_mode() && !crate::winsvc::is_agent() {
        crate::winsvc::ipc::save_device_blocking(
            d.clone(),
            files.cert,
            files.device_ca,
            files.control_ca,
            reload,
        )?;
        if reload {
            config::reload_link();
        }
        return Ok(());
    }
    if files.cert.is_some() || files.device_ca.is_some() || files.control_ca.is_some() {
        let dir = config::path()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .ok_or_else(|| anyhow!("no configuration directory"))?;
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("can't create {}", dir.display()))?;
        for (name, pem) in [
            (DEVICE_CERT, &files.cert),
            (DEVICE_CA, &files.device_ca),
            (CONTROL_CA, &files.control_ca),
        ] {
            if let Some(pem) = pem {
                config::write_atomic(&dir.join(name), pem.as_bytes())?;
            }
        }
    }
    config::save_device_settings(d)?;
    if reload {
        config::reload_link();
    }
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn format_uuid16(b: &[u8; 16]) -> String {
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

// ───────────────────────────── 会话（登录态） ─────────────────────────────

#[derive(Debug, Clone, Default)]
struct SessionMeta {
    email: String,
    display_name: String,
    expires_at_ms: i64,
}

static SESSION: LazyLock<Mutex<SessionMeta>> = LazyLock::new(|| Mutex::new(initial_meta()));
static TOKEN: LazyLock<watch::Sender<Option<String>>> = LazyLock::new(|| watch::Sender::new(initial_token()));
/// 本次进程登录过的邮箱+密码（只在内存里，用于令牌到期前自动续期；不落盘）
static PASSWORD: LazyLock<Mutex<Option<(String, String)>>> = LazyLock::new(|| Mutex::new(None));

struct Pending {
    id: String,
    cancel: Arc<AtomicBool>,
}

static PENDING: LazyLock<Mutex<Option<Pending>>> = LazyLock::new(|| Mutex::new(None));
static LAST_ERROR: LazyLock<Mutex<Option<String>>> = LazyLock::new(|| Mutex::new(None));
static DEVICE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static TICK: AtomicU32 = AtomicU32::new(0);

fn initial_meta() -> SessionMeta {
    match config::device_settings() {
        Some(d) => SessionMeta {
            email: d.user_email.unwrap_or_default(),
            display_name: d.user_display_name.unwrap_or_default(),
            expires_at_ms: d.token_expires_at_ms.unwrap_or(0),
        },
        None => SessionMeta::default(),
    }
}

fn initial_token() -> Option<String> {
    let d = config::device_settings()?;
    if d.token_expires_at_ms.unwrap_or(0) <= now_ms() {
        return None;
    }
    let raw = config::open_device_secret(
        d.access_token_sealed.as_deref()?,
        config::secret::Kind::DeviceToken,
    )
    .ok()?;
    String::from_utf8(raw).ok().filter(|s| !s.is_empty())
}

/// 当前有效的 UserToken（过期或未登录时为 `None`）；控制端/本地 MCP 连中继时使用。
pub fn auth_token() -> Option<String> {
    let meta = SESSION.lock().unwrap();
    if meta.expires_at_ms <= now_ms() {
        return None;
    }
    drop(meta);
    TOKEN.borrow().clone()
}

/// 用户令牌变化（登录/刷新/退出/过期）：控制端服务在断线重连时改用新令牌，不断开现有会话
pub fn watch_auth() -> watch::Receiver<Option<String>> {
    TOKEN.subscribe()
}

/// 重新读取 `config.toml` 里加密保存的登录态（`airhand mcp` 独立进程用，跟随桌面端续期）。
pub fn reload_auth_from_config() -> bool {
    let Some(d) = config::device_settings() else {
        return false;
    };
    let expires = d.token_expires_at_ms.unwrap_or(0);
    let token = if expires > now_ms() {
        d.access_token_sealed
            .as_deref()
            .and_then(|s| config::open_device_secret(s, config::secret::Kind::DeviceToken).ok())
            .and_then(|raw| String::from_utf8(raw).ok())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    {
        let mut meta = SESSION.lock().unwrap();
        *meta = SessionMeta {
            email: d.user_email.unwrap_or_default(),
            display_name: d.user_display_name.unwrap_or_default(),
            expires_at_ms: expires,
        };
    }
    let changed = TOKEN.borrow().as_deref() != token.as_deref();
    if changed {
        TOKEN.send_replace(token);
    }
    changed
}

fn set_error(msg: impl Into<String>) {
    *LAST_ERROR.lock().unwrap() = Some(msg.into());
}

fn clear_error() {
    *LAST_ERROR.lock().unwrap() = None;
}

// ───────────────────────────── 状态 ─────────────────────────────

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
    pub pending_enrollment_id: Option<String>,
    pub last_error: Option<String>,
    pub logged_in: bool,
    pub session_expired: bool,
    pub user_email: Option<String>,
    pub user_display_name: Option<String>,
    pub token_expires_at_ms: Option<i64>,
}

pub fn status() -> DeviceStatus {
    let d = config::device_settings();
    let meta = SESSION.lock().unwrap().clone();
    let pending = PENDING.lock().unwrap().as_ref().map(|p| p.id.clone());
    let has_token = TOKEN.borrow().as_ref().is_some();
    let logged_in = has_token && meta.expires_at_ms > now_ms();
    let expired = !logged_in
        && (!meta.email.is_empty()
            || d.as_ref()
                .is_some_and(|d| d.user_email.as_deref().is_some_and(|e| !e.is_empty())));
    let text = |v: &Option<String>| v.clone().filter(|s| !s.is_empty());
    DeviceStatus {
        protocol_version: PROTOCOL_VERSION,
        enrolled: d.as_ref().is_some_and(DeviceSettings::enrolled),
        ready: d.as_ref().is_some_and(DeviceSettings::ready),
        device_id: d.as_ref().map(|d| d.device_id.clone()).filter(|s| !s.is_empty()),
        tenant_id: d.as_ref().map(|d| d.tenant_id.clone()).filter(|s| !s.is_empty()),
        control_url: d.as_ref().map(|d| d.control_url.clone()).filter(|s| !s.is_empty()),
        control_plane_name: d
            .as_ref()
            .and_then(|d| text(&Some(d.control_plane_name.clone()))),
        name: d.as_ref().map(|d| d.name.clone()).filter(|s| !s.is_empty()),
        relay_endpoint: d
            .as_ref()
            .and_then(|d| text(&Some(d.relay_endpoint.clone()))),
        pending_enrollment_id: pending,
        last_error: LAST_ERROR.lock().unwrap().clone(),
        logged_in,
        session_expired: expired,
        user_email: Some(meta.email)
            .filter(|s| !s.is_empty())
            .or_else(|| d.as_ref().and_then(|d| d.user_email.clone())),
        user_display_name: Some(meta.display_name)
            .filter(|s| !s.is_empty())
            .or_else(|| d.as_ref().and_then(|d| d.user_display_name.clone())),
        token_expires_at_ms: d.as_ref().and_then(|d| d.token_expires_at_ms),
    }
}

fn emit_status(app: &AppHandle) {
    let st = status();
    let _ = app.emit_to(crate::CONSOLE, "device-changed", &st);
}

/// 通知界面设备状态变化，并按需重建应用内 MCP 运行时
fn notify_changed(app: &AppHandle) {
    emit_status(app);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        crate::mcp::refresh_runtime(app).await;
    });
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

    fn with_client_cert(
        base: &str,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<Self> {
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
                config::VERSION,
                std::env::consts::OS
            ));
        if scheme == "https" {
            use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};
            let mut tls = if ca_pem.trim().is_empty() {
                TlsConfig::builder().root_certs(RootCerts::PlatformVerifier)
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
                let json = match body {
                    Some(b) => serde_json::to_string(b)?,
                    None => String::new(),
                };
                req.header("content-type", "application/json").send(json)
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

fn read_text_file(path: &Option<PathBuf>) -> String {
    path.as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default()
}

fn control_ca_for(d: &DeviceSettings) -> String {
    read_text_file(&config::device_file(&d.control_ca_path))
}

/// 控制面客户端：已注册设备带客户端证书（`/api/v1/device/*` 要求 mTLS），未注册时（注册流程）不带证书。
fn device_http(d: &DeviceSettings, require_cert: bool) -> Result<ControlHttp> {
    let ca_pem = control_ca_for(d);
    if !require_cert {
        return ControlHttp::new(&d.control_url, &ca_pem);
    }
    let cert_path = config::device_file(&d.cert_path)
        .ok_or_else(|| anyhow!("no configuration directory for the device certificate"))?;
    let cert_pem = std::fs::read_to_string(&cert_path)
        .with_context(|| format!("can't read device certificate {}", cert_path.display()))?;
    let sealed = d
        .key_sealed
        .as_deref()
        .ok_or_else(|| anyhow!("device private key is missing; enroll the device again"))?;
    let key_pem = String::from_utf8(config::open_device_secret(
        sealed,
        config::secret::Kind::DeviceKey,
    )?)
    .context("device private key is not valid UTF-8")?;
    ControlHttp::with_client_cert(&d.control_url, &ca_pem, &cert_pem, &key_pem)
}

// ───────────────────────────── 注册（enroll） ─────────────────────────────

fn pem_body(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("")
}

struct EnrollmentJob {
    base: String,
    ca_pem: String,
    key_pem: String,
    audit_seed: [u8; 32],
    enrollment_id: String,
    poll_proof: String,
    display_name: String,
}

fn enroll_impl(
    control_url: &str,
    control_ca_pem: &str,
    display_name: &str,
    app: Option<AppHandle>,
) -> Result<DeviceStatus> {
    let base = control_url.trim().trim_end_matches('/').to_string();
    let http = ControlHttp::new(&base, control_ca_pem)?;
    let hostname = crate::sysinfo::host_identity().0;
    let display_name = if display_name.trim().is_empty() {
        hostname.clone()
    } else {
        display_name.trim().to_string()
    };

    // 本地密钥：P-256 设备密钥/CSR + Ed25519 审计密钥（只保存种子）
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let key_pem = key.serialize_pem();
    let spki_der = B64
        .decode(pem_body(&key.public_key_pem()))
        .context("decoding generated public key")?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let csr_pem = params.serialize_request(&key)?.pem()?;
    let audit_seed: [u8; 32] = rand::random();
    let audit_key = Ed25519KeyPair::from_seed_unchecked(&audit_seed)
        .map_err(|_| anyhow!("can't build Ed25519 audit key"))?;
    let audit_pub = audit_key.public_key().as_ref().to_vec();

    let base_body = json!({
        "publicKeySpki": B64.encode(&spki_der),
        "auditPublicKey": B64.encode(&audit_pub),
        "deviceClass": "host",
        "hostname": hostname,
        "os": std::env::consts::OS,
        "osVersion": "",
        "arch": std::env::consts::ARCH,
        "clientVersion": config::VERSION,
        "displayName": display_name,
    });

    let (st, challenge) =
        http.request("POST", "/api/v1/enrollments/challenge", None, Some(&base_body))?;
    if st != 201 {
        bail!("{}", api_error(st, &challenge));
    }
    let challenge_id = challenge["challengeId"]
        .as_str()
        .context("challengeId missing")?
        .to_string();
    let nonce = challenge["nonce"].as_str().context("nonce missing")?.to_string();
    let proof_msg = format!("airhand-enroll-v1\n{challenge_id}\n{nonce}");
    let proof = key.sign(proof_msg.as_bytes())?;

    let mut submit = base_body.clone();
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

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut pending = PENDING.lock().unwrap();
        if let Some(old) = pending.take() {
            old.cancel.store(true, Ordering::Relaxed);
        }
        *pending = Some(Pending {
            id: enrollment_id.clone(),
            cancel: cancel.clone(),
        });
    }
    clear_error();
    let job = EnrollmentJob {
        base,
        ca_pem: control_ca_pem.to_string(),
        key_pem,
        audit_seed,
        enrollment_id: enrollment_id.clone(),
        poll_proof,
        display_name,
    };
    info!(enrollment = %enrollment_id, "device enrollment submitted, waiting for approval");
    std::thread::spawn(move || poll_enrollment(job, cancel, app));
    Ok(status())
}

fn clear_pending(id: &str) {
    let mut pending = PENDING.lock().unwrap();
    if pending.as_ref().is_some_and(|p| p.id == id) {
        *pending = None;
    }
}

fn poll_enrollment(job: EnrollmentJob, cancel: Arc<AtomicBool>, app: Option<AppHandle>) {
    let deadline = Instant::now() + Duration::from_secs(30 * 60);
    let http = match ControlHttp::new(&job.base, &job.ca_pem) {
        Ok(h) => h,
        Err(e) => {
            set_error(format!("{e:#}"));
            clear_pending(&job.enrollment_id);
            if let Some(app) = app {
                notify_changed(&app);
            }
            return;
        }
    };
    let path = format!("/api/v1/enrollments/{}/poll", job.enrollment_id);
    let body = json!({ "proof": job.poll_proof });
    loop {
        if cancel.load(Ordering::Relaxed) {
            clear_pending(&job.enrollment_id);
            return;
        }
        if Instant::now() >= deadline {
            set_error("timed out waiting for enrollment approval");
            clear_pending(&job.enrollment_id);
            if let Some(app) = app {
                notify_changed(&app);
            }
            return;
        }
        match http.request("POST", &path, None, Some(&body)) {
            Ok((200, res)) => match res["status"].as_str().unwrap_or("") {
                "pending" => {}
                "approved" => {
                    if cancel.load(Ordering::Relaxed) {
                        clear_pending(&job.enrollment_id);
                        return;
                    }
                    let result = finalize_enrollment(&job, &res);
                    clear_pending(&job.enrollment_id);
                    match result {
                        Ok(()) => {
                            info!(device = ?config::device_settings().map(|d| d.device_id), "device enrollment approved");
                            clear_error();
                        }
                        Err(e) => {
                            warn!("device enrollment finalize failed: {e:#}");
                            set_error(format!("{e:#}"));
                        }
                    }
                    if let Some(app) = app {
                        notify_changed(&app);
                    }
                    return;
                }
                "denied" => {
                    let reason = res["reason"].as_str().unwrap_or("(no reason)");
                    set_error(format!("enrollment denied: {reason}"));
                    clear_pending(&job.enrollment_id);
                    if let Some(app) = app {
                        notify_changed(&app);
                    }
                    return;
                }
                "expired" => {
                    set_error("enrollment expired");
                    clear_pending(&job.enrollment_id);
                    if let Some(app) = app {
                        notify_changed(&app);
                    }
                    return;
                }
                other => {
                    set_error(format!("unexpected enrollment status: {other}"));
                    clear_pending(&job.enrollment_id);
                    if let Some(app) = app {
                        notify_changed(&app);
                    }
                    return;
                }
            },
            Ok((st, res)) => {
                set_error(api_error(st, &res));
                clear_pending(&job.enrollment_id);
                if let Some(app) = app {
                    notify_changed(&app);
                }
                return;
            }
            Err(e) => warn!("enrollment poll failed, retrying: {e:#}"),
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn finalize_enrollment(job: &EnrollmentJob, approved: &Value) -> Result<()> {
    let device_id = approved["deviceId"]
        .as_str()
        .context("approved enrollment has no deviceId")?
        .to_string();
    let cert_pem = approved["certificatePem"]
        .as_str()
        .context("approved enrollment has no certificatePem")?
        .to_string();
    let (tenant, cert_device) =
        airhand_link::secure::device_cert_ids(&cert_pem).context("device certificate has no tenant SAN")?;
    let tenant_id = format_uuid16(&tenant);
    let cert_device = format_uuid16(&cert_device);
    let uuid = config::parse_uuid16(&device_id)
        .map(|d| format_uuid16(&d))
        .unwrap_or(cert_device);
    let device_ca_pem = approved["deviceCaPem"].as_str().unwrap_or("").to_string();
    let control_ca_pem = approved["controlPlaneCaPem"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&job.ca_pem)
        .to_string();

    // 中继运行配置（公开接口）；失败时仍保存设备身份，后续 device_refresh 可补齐
    let http = ControlHttp::new(&job.base, &control_ca_pem)?;
    let runtime = http
        .request("GET", "/api/v1/system/info", None, None)
        .ok()
        .filter(|(st, _)| *st == 200)
        .map(|(_, v)| v)
        .unwrap_or(Value::Null);
    let relay_endpoint = runtime
        .pointer("/relay/endpoint")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let relay_fingerprint = runtime
        .pointer("/relay/fingerprint")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let grant_public_key = runtime
        .pointer("/tokenKeys/0/publicKey")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let control_plane_name = runtime
        .get("controlPlaneName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let device_ca_final = if device_ca_pem.trim().is_empty() {
        runtime
            .get("deviceCaPem")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    } else {
        device_ca_pem
    };

    let _guard = DEVICE_LOCK.lock();
    let key_sealed = config::seal_device_secret(job.key_pem.as_bytes(), config::secret::Kind::DeviceKey)?;
    let audit_sealed =
        config::seal_device_secret(&job.audit_seed, config::secret::Kind::DeviceAudit)?;
    let settings = DeviceSettings {
        control_url: job.base.clone(),
        tenant_id,
        device_id: uuid,
        relay_endpoint,
        relay_fingerprint,
        grant_public_key,
        control_plane_name,
        name: job.display_name.clone(),
        cert_path: DEVICE_CERT.to_string(),
        device_ca_path: DEVICE_CA.to_string(),
        control_ca_path: CONTROL_CA.to_string(),
        key_sealed: Some(key_sealed),
        audit_key_sealed: Some(audit_sealed),
        access_token_sealed: None,
        token_expires_at_ms: None,
        user_email: None,
        user_display_name: None,
    };
    persist_device(
        &settings,
        DeviceFiles {
            cert: Some(cert_pem),
            device_ca: Some(device_ca_final),
            control_ca: Some(control_ca_pem),
        },
        true,
    )?;
    drop(_guard);
    // 新设备身份：旧登录令牌不再绑定这台设备
    *SESSION.lock().unwrap() = SessionMeta::default();
    TOKEN.send_replace(None);
    PASSWORD.lock().unwrap().take();
    if let Some(path) = targets_path()
        && let Err(e) = std::fs::remove_file(path)
    {
        if e.kind() != std::io::ErrorKind::NotFound {
            warn!("can't remove old targets cache: {e}");
        }
    }
    if settings.relay_endpoint.is_empty() {
        set_error("device enrolled, but the control plane has no relay endpoint configured yet");
    } else {
        clear_error();
    }
    Ok(())
}

// ───────────────────────────── 设备证书自动续期 ─────────────────────────────

/// 到期前 1 年自动续期（内部系统：设备证书有效期约 50 年）
const RENEW_BEFORE_MS: i64 = 365 * 24 * 60 * 60 * 1000;
/// 续期失败后一小时再试，避免每 30 秒打一次控制面
const RENEW_RETRY_MS: u64 = 60 * 60 * 1000;
static RENEW_RETRY: LazyLock<Mutex<Option<Instant>>> = LazyLock::new(|| Mutex::new(None));

fn cert_pem_of(d: &DeviceSettings) -> Option<String> {
    let path = config::device_file(&d.cert_path)?;
    std::fs::read_to_string(path).ok()
}

/// 需要续期时用原设备密钥生成新 CSR 向控制面续期，写回新证书并重建链路。
/// 续期端点只需要有效设备客户端证书（mTLS），不需要用户令牌；USER 登录态不影响。
fn renew_certificate_locked(d: &DeviceSettings) -> Result<()> {
    let cert_pem = cert_pem_of(d).ok_or_else(|| anyhow!("device certificate is missing"))?;
    let sealed = d
        .key_sealed
        .as_deref()
        .ok_or_else(|| anyhow!("[device] key_pem is missing"))?;
    let key_pem = String::from_utf8(config::open_device_secret(sealed, config::secret::Kind::DeviceKey)?)
        .context("device key isn't UTF-8")?;
    let key = rcgen::KeyPair::from_pem(&key_pem).context("invalid device private key")?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let csr_pem = params.serialize_request(&key)?.pem()?;
    // 用当前（尚未过期的）证书完成 mTLS 握手
    let http = device_http(d, true)?;
    let payload = json!({ "csrPem": csr_pem });
    let (st, res) = http.request(
        "POST",
        "/api/v1/device/certificate/renew",
        None,
        Some(&payload),
    )?;
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    let new_cert = res["certificatePem"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .context("renewal response has no certificatePem")?
        .to_string();
    if airhand_link::secure::device_cert_ids(&new_cert).is_none() {
        bail!("renewed certificate has no device identity");
    }
    let old_not_after = airhand_link::secure::device_cert_not_after_ms(&cert_pem);
    persist_certificate(d, &new_cert)?;
    let fresh_pem = cert_pem_of(d);
    let new_not_after = fresh_pem
        .as_deref()
        .and_then(airhand_link::secure::device_cert_not_after_ms);
    info!(
        old_not_after = ?old_not_after,
        new_not_after = ?new_not_after,
        "device certificate renewed"
    );
    Ok(())
}

/// 后台调用：证书在 1 年内到期（或已经过期）时尝试续期，返回是否续期成功。
/// 为所有用户安装时由系统服务里的被控端（`--agent`，SYSTEM）负责续期，托盘不重复请求，避免两边抢着重签。
pub fn maybe_renew_certificate() -> bool {
    #[cfg(windows)]
    if service_mode() && !crate::winsvc::is_agent() {
        return false;
    }
    let Some(d) = config::device_settings().filter(DeviceSettings::enrolled) else {
        return false;
    };
    let Some(cert_pem) = cert_pem_of(&d) else {
        return false;
    };
    let Some(not_after) = airhand_link::secure::device_cert_not_after_ms(&cert_pem) else {
        warn!("can't read the device certificate expiry");
        return false;
    };
    if not_after - now_ms() > RENEW_BEFORE_MS {
        return false;
    }
    {
        let guard = RENEW_RETRY.lock().unwrap();
        if guard.is_some_and(|at| at.elapsed().as_millis() < u128::from(RENEW_RETRY_MS)) {
            return false;
        }
    }
    let _device = DEVICE_LOCK.lock();
    let Some(d) = config::device_settings().filter(DeviceSettings::enrolled) else {
        return false;
    };
    match renew_certificate_locked(&d) {
        Ok(()) => {
            *RENEW_RETRY.lock().unwrap() = None;
            clear_error();
            true
        }
        Err(e) => {
            *RENEW_RETRY.lock().unwrap() = Some(Instant::now());
            warn!("can't renew the device certificate: {e:#}");
            false
        }
    }
}

// ───────────────────────────── 运行配置刷新 ─────────────────────────────

fn refresh_runtime_locked(d: &mut DeviceSettings) -> Result<bool> {
    let http = device_http(d, true)?;
    let (st, info) = http.request("GET", "/api/v1/system/info", None, None)?;
    if st != 200 {
        bail!("{}", api_error(st, &info));
    }
    let endpoint = info
        .pointer("/relay/endpoint")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let fp = info
        .pointer("/relay/fingerprint")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let grant = info
        .pointer("/tokenKeys/0/publicKey")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let name = info
        .get("controlPlaneName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let device_ca = info.get("deviceCaPem").and_then(Value::as_str).unwrap_or("");
    let mut changed = d.relay_endpoint != endpoint
        || d.relay_fingerprint != fp
        || d.grant_public_key != grant
        || d.control_plane_name != name;
    d.relay_endpoint = endpoint;
    d.relay_fingerprint = fp;
    d.grant_public_key = grant;
    d.control_plane_name = name;
    let mut new_ca = None;
    if !device_ca.trim().is_empty()
        && let Some(path) = config::device_file(&d.device_ca_path)
    {
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        if old != device_ca {
            new_ca = Some(device_ca.to_string());
            changed = true;
        }
    }
    if changed {
        persist_device(
            d,
            DeviceFiles {
                device_ca: new_ca,
                ..Default::default()
            },
            true,
        )?;
    }
    Ok(changed)
}

fn refresh_runtime_impl() -> Result<bool> {
    let _guard = DEVICE_LOCK.lock();
    let Some(mut d) = config::device_settings().filter(DeviceSettings::enrolled) else {
        bail!("device is not enrolled");
    };
    let result = refresh_runtime_locked(&mut d);
    if result.as_ref().is_ok_and(|changed| *changed) {
        clear_error();
    }
    result
}

// ───────────────────────────── 登录 / 退出 ─────────────────────────────

fn login_impl(email: &str, password: &str) -> Result<DeviceStatus> {
    let email = email.trim();
    if email.is_empty() || password.is_empty() {
        bail!("email and password are required");
    }
    let mut d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let http = device_http(&d, true)?;
    let payload = json!({
        "email": email,
        "password": password,
        "deviceId": d.device_id,
    });
    let (st, res) = http.request("POST", "/api/v1/device/token", None, Some(&payload))?;
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    let token = res["accessToken"]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("accessToken missing")?
        .to_string();
    let expires_in = res["expiresIn"].as_i64().unwrap_or(900).clamp(60, 3600);
    let expires_at = now_ms() + expires_in * 1000;
    let user = &res["user"];
    let user_email = user["email"].as_str().unwrap_or(email).to_string();
    let display_name = user["displayName"].as_str().unwrap_or("").to_string();
    let tenant = res["tenantId"].as_str().unwrap_or("");
    let sealed = config::seal_device_secret(token.as_bytes(), config::secret::Kind::DeviceToken)?;
    d.access_token_sealed = Some(sealed);
    d.token_expires_at_ms = Some(expires_at);
    d.user_email = Some(user_email.clone());
    d.user_display_name = Some(display_name.clone());
    if !tenant.is_empty() && tenant != d.tenant_id {
        // 控制面返回的租户应与设备证书 SAN 一致；不一致时保留设备身份里的租户
        warn!("device token tenant differs from device certificate");
    }
    {
        let _guard = DEVICE_LOCK.lock();
        persist_device(&d, DeviceFiles::default(), false)?;
    }
    {
        let mut meta = SESSION.lock().unwrap();
        *meta = SessionMeta {
            email: user_email.clone(),
            display_name,
            expires_at_ms: expires_at,
        };
    }
    TOKEN.send_replace(Some(token));
    *PASSWORD.lock().unwrap() = Some((email.to_string(), password.to_string()));
    clear_error();
    info!(user = %user_email, "device user signed in");
    // 登录后立刻拉一次目标设备（失败不影响登录结果）
    if let Err(e) = refresh_targets_locked() {
        warn!("can't load targets after sign-in: {e:#}");
    }
    Ok(status())
}

fn logout_impl() -> Result<DeviceStatus> {
    let Some(mut d) = config::device_settings().filter(DeviceSettings::enrolled) else {
        bail!("device is not enrolled");
    };
    d.access_token_sealed = None;
    d.token_expires_at_ms = None;
    d.user_email = None;
    d.user_display_name = None;
    {
        let _guard = DEVICE_LOCK.lock();
        persist_device(&d, DeviceFiles::default(), false)?;
    }
    *SESSION.lock().unwrap() = SessionMeta::default();
    TOKEN.send_replace(None);
    PASSWORD.lock().unwrap().take();
    if let Some(path) = targets_path() {
        let _ = std::fs::remove_file(path);
    }
    clear_error();
    info!("device user signed out");
    Ok(status())
}

// ───────────────────────────── 目标设备 ─────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub device_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub device_class: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub requires_host_consent: bool,
    #[serde(default)]
    pub requires_admin_approval: bool,
    #[serde(default)]
    pub force_relay: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TargetCache {
    #[serde(default)]
    saved_at_ms: i64,
    #[serde(default)]
    items: Vec<Target>,
}

/// 服务模式下当前用户自己的数据目录（安装目录只读）：`%LOCALAPPDATA%\Airhand`
fn user_data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("Airhand"))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 目标设备缓存的位置：服务模式下安装目录只读，放在当前用户自己的目录（界面和 `airhand mcp` 共用）
fn targets_dir() -> Option<PathBuf> {
    if service_mode() {
        user_data_dir()
    } else {
        config::path().and_then(|p| p.parent().map(Path::to_path_buf))
    }
}

fn targets_path() -> Option<PathBuf> {
    Some(targets_dir()?.join(TARGETS_FILE))
}

fn cached_targets() -> Vec<Target> {
    let Some(path) = targets_path() else {
        return Vec::new();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<TargetCache>(&raw)
        .map(|c| c.items)
        .unwrap_or_default()
}

fn save_targets_cache(items: &[Target]) {
    let Some(path) = targets_path() else {
        return;
    };
    let cache = TargetCache {
        saved_at_ms: now_ms(),
        items: items.to_vec(),
    };
    if let Ok(bytes) = serde_json::to_vec(&cache) {
        if let Err(e) = config::write_atomic(&path, &bytes) {
            warn!("can't save the targets cache: {e:#}");
        }
    }
}

fn fetch_targets(http: &ControlHttp, token: &str) -> Result<Vec<Target>> {
    let (st, res) = http.request("GET", "/api/v1/device/targets", Some(token), None)?;
    if st == 401 {
        invalidate_expired_session();
        bail!("{}", api_error(st, &res));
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
    Ok(out)
}

fn invalidate_expired_session() {
    {
        let mut meta = SESSION.lock().unwrap();
        meta.expires_at_ms = 0;
    }
    TOKEN.send_replace(None);
    if let Some(mut d) = config::device_settings() {
        d.access_token_sealed = None;
        d.token_expires_at_ms = None;
        let _guard = DEVICE_LOCK.lock();
        let _ = persist_device(&d, DeviceFiles::default(), false);
    }
    set_error("sign-in expired; please sign in again");
}

fn refresh_targets_locked() -> Result<Vec<Target>> {
    let d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let token = auth_token().ok_or_else(|| anyhow!("sign-in required"))?;
    let http = device_http(&d, true)?;
    let items = fetch_targets(&http, &token)?;
    save_targets_cache(&items);
    Ok(items)
}

/// 界面和本地 MCP 用的目标设备列表：有令牌时尝试刷新，失败回退缓存。
pub fn targets_best_effort(refresh: bool) -> Vec<Target> {
    if refresh && auth_token().is_some() {
        match refresh_targets_locked() {
            Ok(items) => return items,
            Err(e) => warn!("can't refresh targets: {e:#}"),
        }
    }
    cached_targets()
}

pub fn mcp_devices() -> Vec<McpDevice> {
    // MCP 构造环境时不能阻塞在控制面请求上：用登录/后台刷新写下的缓存（`device-targets.json`）
    targets_best_effort(false)
        .into_iter()
        .map(|t| McpDevice {
            device_id: t.device_id,
            display_name: t.display_name,
            os: t.os,
            online: t.online,
        })
        .collect()
}

/// 映射成前端"我的设备"列表（`SavedDevice`）；`code` 字段放设备 UUID。
pub fn ui_devices() -> Vec<crate::devices::Device> {
    targets_best_effort(true)
        .into_iter()
        .map(|t| crate::devices::Device {
            server: "v11".into(),
            code: t.device_id,
            alias: None,
            name: t.display_name,
            os: t.os,
            resume: None,
            host_key: None,
            last_used: 0,
            quality: None,
            mouse: None,
            swap_ctrl_command: false,
            auto_privacy: false,
            auto_host_mute: false,
            view_style: None,
            virtual_display: None,
            virtual_layout: Vec::new(),
        })
        .collect()
}

// ───────────────────────────── 后台任务 ─────────────────────────────

/// 启动后台刷新：运行配置、目标设备、令牌到期前自动续期（仅本次进程登录过时）。
pub fn start_background(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let handle = app.clone();
            let _ = tauri::async_runtime::spawn_blocking(move || background_tick(&handle)).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

fn background_tick(app: &AppHandle) {
    let Some(d) = config::device_settings().filter(DeviceSettings::enrolled) else {
        return;
    };
    let tick = TICK.fetch_add(1, Ordering::Relaxed);
    let mut emit = false;
    let mut mcp_dirty = false;

    // 服务里的被控端续期后证书文件会变化：托盘重载链路和 MCP，改用新证书
    if let Some(cert) = cert_pem_of(&d)
        && config::link().client_cert_pem.as_deref() != Some(cert.as_str())
    {
        config::reload_link();
        emit = true;
        mcp_dirty = true;
    }
    // 证书到期前 1 年自动续期（每 30 秒检查一次，失败一小时后再试；服务模式下由被控端负责）
    if maybe_renew_certificate() {
        emit = true;
        mcp_dirty = true;
    }

    // 中继配置：首次或每 5 分钟刷新
    if d.relay_endpoint.is_empty() || tick % 10 == 0 {
        match refresh_runtime_impl() {
            Ok(c) => {
                emit |= c;
                mcp_dirty |= c;
            }
            Err(e) => warn!("can't refresh control plane runtime config: {e:#}"),
        }
    }

    // 令牌到期前自动续期（有本次进程登录的密码时）。
    // 只更新界面状态：控制端服务通过令牌 watch 在下次重连时使用新令牌，现有连接/会话不打断；
    // MCP 运行时也不在这里重建（避免周期性断开正在使用 MCP 的客户端）。
    let meta = SESSION.lock().unwrap().clone();
    if meta.expires_at_ms > 0 && meta.expires_at_ms <= now_ms() + 180_000 {
        let creds = PASSWORD.lock().unwrap().clone();
        if let Some((email, password)) = creds {
            match login_impl(&email, &password) {
                Ok(_) => emit = true,
                Err(e) => warn!("can't renew device user token: {e:#}"),
            }
        } else if meta.expires_at_ms <= now_ms() && TOKEN.borrow().is_some() {
            TOKEN.send_replace(None);
            emit = true;
        }
    }

    // 目标设备：登录时刷新，变化才写缓存/通知
    if auth_token().is_some() {
        let before = cached_targets();
        match refresh_targets_locked() {
            Ok(items) => {
                if items != before {
                    emit = true;
                    mcp_dirty = true;
                }
            }
            Err(e) => warn!("can't refresh targets in background: {e:#}"),
        }
    }

    if mcp_dirty {
        notify_changed(app);
    } else if emit {
        emit_status(app);
    }
}

// ───────────────────────────── Tauri 命令 ─────────────────────────────

#[tauri::command]
pub async fn device_status() -> Result<DeviceStatus, Problem> {
    Ok(status())
}

#[tauri::command]
pub async fn device_enroll(
    app: AppHandle,
    control_url: String,
    control_ca_pem: String,
    display_name: Option<String>,
) -> Result<DeviceStatus, Problem> {
    let handle = app.clone();
    let name = display_name.unwrap_or_default();
    let result = tauri::async_runtime::spawn_blocking(move || {
        enroll_impl(&control_url, &control_ca_pem, &name, Some(handle))
    })
    .await
    .map_err(|e| Problem::failed(e.to_string()))?;
    match result {
        Ok(st) => {
            notify_changed(&app);
            Ok(st)
        }
        Err(e) => {
            set_error(format!("{e:#}"));
            notify_changed(&app);
            Err(Problem::failed(format!("{e:#}")))
        }
    }
}

#[tauri::command]
pub async fn device_cancel_enroll(app: AppHandle) -> Result<DeviceStatus, Problem> {
    if let Some(p) = PENDING.lock().unwrap().take() {
        p.cancel.store(true, Ordering::Relaxed);
    }
    clear_error();
    notify_changed(&app);
    Ok(status())
}

#[tauri::command]
pub async fn device_login(
    app: AppHandle,
    email: String,
    password: String,
) -> Result<DeviceStatus, Problem> {
    let result = tauri::async_runtime::spawn_blocking(move || login_impl(&email, &password))
        .await
        .map_err(|e| Problem::failed(e.to_string()))?;
    match result {
        Ok(st) => {
            notify_changed(&app);
            Ok(st)
        }
        Err(e) => {
            set_error(format!("{e:#}"));
            notify_changed(&app);
            Err(Problem::failed(format!("{e:#}")))
        }
    }
}

#[tauri::command]
pub async fn device_logout(app: AppHandle) -> Result<DeviceStatus, Problem> {
    let result = tauri::async_runtime::spawn_blocking(logout_impl)
        .await
        .map_err(|e| Problem::failed(e.to_string()))?;
    match result {
        Ok(st) => {
            notify_changed(&app);
            Ok(st)
        }
        Err(e) => Err(Problem::failed(format!("{e:#}"))),
    }
}

#[tauri::command]
pub async fn device_refresh(app: AppHandle) -> Result<DeviceStatus, Problem> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        refresh_runtime_impl()?;
        let _ = refresh_targets_locked();
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|e| Problem::failed(e.to_string()))?;
    match result {
        Ok(()) => {
            clear_error();
            notify_changed(&app);
            Ok(status())
        }
        Err(e) => {
            set_error(format!("{e:#}"));
            notify_changed(&app);
            Err(Problem::failed(format!("{e:#}")))
        }
    }
}

// ───────────────────────────── 命令行（`airhand device ...`） ─────────────────────────────

fn usage() -> i32 {
    eprintln!(
        "usage:\n  airhand device status\n  airhand device enroll --control-url URL [--ca FILE] [--name NAME]\n  airhand device login --email EMAIL (--password-file FILE | --password-stdin)\n  airhand device refresh\n  airhand device renew\n  airhand device logout"
    );
    2
}

fn print_status() {
    match serde_json::to_string(&status()) {
        Ok(text) => println!("{text}"),
        Err(e) => eprintln!("airhand device: can't serialize status: {e}"),
    }
}

/// `airhand device ...`：无界面完成注册/登录/刷新，便于测试、脚本和排障。返回进程退出码。
pub fn cli(args: &[String]) -> i32 {
    config::set_device_secret_machine_scope(service_mode());
    let Some(cmd) = args.first().map(String::as_str) else {
        return usage();
    };
    let mut control_url = String::new();
    let mut ca_file: Option<PathBuf> = None;
    let mut name = String::new();
    let mut email = String::new();
    let mut password_file: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |i: &mut usize| -> Option<String> {
            *i += 1;
            args.get(*i).cloned()
        };
        match flag {
            "--control-url" => control_url = next(&mut i).unwrap_or_default(),
            "--ca" => ca_file = next(&mut i).map(PathBuf::from),
            "--name" => name = next(&mut i).unwrap_or_default(),
            "--email" => email = next(&mut i).unwrap_or_default(),
            "--password-file" => password_file = next(&mut i).map(PathBuf::from),
            "--password-stdin" => password_stdin = true,
            other => {
                eprintln!("airhand device: unknown option {other}");
                return usage();
            }
        }
        i += 1;
    }
    match cmd {
        "status" => {
            print_status();
            0
        }
        "enroll" => {
            if control_url.trim().is_empty() {
                eprintln!("airhand device: --control-url is required");
                return usage();
            }
            let ca_pem = match ca_file {
                Some(path) => match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(e) => {
                        eprintln!("airhand device: can't read {}: {e}", path.display());
                        return 1;
                    }
                },
                None => String::new(),
            };
            if let Err(e) = enroll_impl(&control_url, &ca_pem, &name, None) {
                eprintln!("airhand device: {e:#}");
                return 1;
            }
            let deadline = Instant::now() + Duration::from_secs(30 * 60);
            loop {
                if PENDING.lock().unwrap().is_none() {
                    let st = status();
                    if st.enrolled && st.last_error.is_none() {
                        print_status();
                        return 0;
                    }
                    eprintln!(
                        "airhand device: enrollment failed: {}",
                        st.last_error.unwrap_or_else(|| "unknown error".into())
                    );
                    return 1;
                }
                if Instant::now() >= deadline {
                    eprintln!("airhand device: timed out waiting for enrollment approval");
                    return 1;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "login" => {
            if email.trim().is_empty() {
                eprintln!("airhand device: --email is required");
                return usage();
            }
            let password = if let Some(path) = password_file {
                match std::fs::read_to_string(path) {
                    Ok(text) => text.trim_end_matches(['\r', '\n']).to_string(),
                    Err(e) => {
                        eprintln!("airhand device: can't read password file: {e}");
                        return 1;
                    }
                }
            } else if password_stdin {
                use std::io::Read as _;
                let mut text = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut text) {
                    eprintln!("airhand device: can't read password from stdin: {e}");
                    return 1;
                }
                text.trim_start_matches('\u{feff}')
                    .trim_end_matches(['\r', '\n'])
                    .to_string()
            } else {
                eprintln!("airhand device: pass --password-file or --password-stdin");
                return usage();
            };
            match login_impl(&email, &password) {
                Ok(_) => {
                    print_status();
                    0
                }
                Err(e) => {
                    eprintln!("airhand device: {e:#}");
                    1
                }
            }
        }
        "refresh" => {
            if let Err(e) = refresh_runtime_impl() {
                eprintln!("airhand device: {e:#}");
                return 1;
            }
            let _ = refresh_targets_locked();
            print_status();
            0
        }
        "renew" => {
            let Some(d) = config::device_settings().filter(DeviceSettings::enrolled) else {
                eprintln!("airhand device: device is not enrolled");
                return 1;
            };
            let _guard = DEVICE_LOCK.lock();
            match renew_certificate_locked(&d) {
                Ok(()) => {
                    print_status();
                    0
                }
                Err(e) => {
                    eprintln!("airhand device: {e:#}");
                    1
                }
            }
        }
        "logout" => match logout_impl() {
            Ok(_) => {
                print_status();
                0
            }
            Err(e) => {
                eprintln!("airhand device: {e:#}");
                1
            }
        },
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_and_pem_helpers() {
        assert_eq!(format_uuid16(&[0x01; 16]), "01010101-0101-0101-0101-010101010101");
        assert!(config::parse_uuid16("01010101-0101-0101-0101-010101010101").is_some());
        assert!(config::parse_uuid16("not-a-uuid").is_none());
        assert_eq!(pem_body("-----BEGIN X-----\nQUJD\n-----END X-----"), "QUJD");
    }

    #[test]
    fn control_http_accepts_http_and_https() {
        assert!(ControlHttp::new("http://127.0.0.1:38445/", "").is_ok());
        assert!(ControlHttp::new("https://example.com:38443", "").is_ok());
        assert!(ControlHttp::new("", "").is_err());
        assert!(ControlHttp::new("ftp://example.com", "").is_err());
    }
}
