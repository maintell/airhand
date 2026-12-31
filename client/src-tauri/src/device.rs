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
    pub short_code: Option<String>,
    pub role: String,
    pub role_label: String,
    pub identity: String,
    pub remark: String,
    pub tenant_name: Option<String>,
    pub authorized_tenants: Vec<Value>,
    pub token_present: bool,
    pub token_source: Option<String>,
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
    let (client_token, token_source) = d
        .as_ref()
        .map(effective_token)
        .unwrap_or((None, "none"));
    let role = d
        .as_ref()
        .map(|d| d.role.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "guest_user".into());
    let role_label = d
        .as_ref()
        .map(|d| d.role_label.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "GuestUser".into());
    let authorized_tenants = d
        .as_ref()
        .map(|d| parse_authorized_tenants(&d.authorized_tenants_json))
        .unwrap_or_default();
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
        short_code: d.as_ref().map(|d| d.short_code.clone()).filter(|s| !s.is_empty()),
        role,
        role_label,
        identity: d.as_ref().map(|d| d.identity.clone()).unwrap_or_default(),
        remark: d.as_ref().map(|d| d.remark.clone()).unwrap_or_default(),
        tenant_name: d.as_ref().map(|d| d.tenant_name.clone()).filter(|s| !s.is_empty()),
        authorized_tenants,
        token_present: client_token.is_some(),
        token_source: (token_source != "none").then(|| token_source.to_string()),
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


fn parse_authorized_tenants(raw: &str) -> Vec<Value> {
    serde_json::from_str::<Vec<Value>>(raw).unwrap_or_default()
}

fn effective_token(d: &DeviceSettings) -> (Option<String>, &'static str) {
    let reg = config::registry_provisioning();
    if let Some(t) = reg.tenant_token.filter(|s| !s.trim().is_empty()) {
        return (Some(t), "registry");
    }
    if let Some(sealed) = d.client_token_sealed.as_deref()
        && let Ok(raw) = config::open_device_secret(sealed, config::secret::Kind::ClientToken)
        && let Ok(s) = String::from_utf8(raw)
    {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return (Some(s), "local");
        }
    }
    (None, "none")
}

/// 把控制面 `client/me` / `client/report` / `client/token` 返回的状态写进本地 DeviceSettings。
fn apply_client_status(d: &mut DeviceSettings, v: &Value) {
    let text = |key: &str| v.get(key).and_then(Value::as_str).map(str::to_string);
    if let Some(s) = text("shortCode") {
        d.short_code = s;
    }
    if let Some(s) = text("role") {
        d.role = s;
    }
    if let Some(s) = text("roleLabel") {
        d.role_label = s;
    }
    if let Some(s) = text("identity") {
        d.identity = s;
    }
    if let Some(s) = text("remark") {
        d.remark = s;
    }
    if let Some(s) = text("tenantName") {
        d.tenant_name = s;
    }
    if let Some(list) = v.get("authorizedTenants").and_then(Value::as_array) {
        d.authorized_tenants_json = serde_json::to_string(list).unwrap_or_else(|_| "[]".into());
    }
    if let Some(s) = text("displayName").filter(|s| !s.trim().is_empty())
        && d.name.trim().is_empty()
    {
        d.name = s;
    }
    d.user_display_name = if d.identity.trim().is_empty() { None } else { Some(d.identity.clone()) };
}

fn role_is_controller(role: &str) -> bool {
    matches!(role, "tenant_manager" | "agent_user" | "service_user" | "system_admin")
}

fn clear_auth_session() {
    *SESSION.lock().unwrap() = SessionMeta::default();
    TOKEN.send_replace(None);
    PASSWORD.lock().unwrap().take();
}

fn refresh_session_token(d: &mut DeviceSettings) -> Result<()> {
    if !role_is_controller(&d.role) {
        d.access_token_sealed = None;
        d.token_expires_at_ms = None;
        clear_auth_session();
        return Ok(());
    }
    let http = device_http(d, true)?;
    let (st, res) = http.request("POST", "/api/v1/client/session-token", None, Some(&json!({})))?;
    if st == 200 {
        let token = res["accessToken"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("session-token response missing accessToken")?
            .to_string();
        let expires_in = res["expiresIn"].as_i64().unwrap_or(3600).clamp(60, 3600);
        let expires_at = now_ms() + expires_in * 1000;
        let sealed = config::seal_device_secret(token.as_bytes(), config::secret::Kind::DeviceToken)?;
        d.access_token_sealed = Some(sealed);
        d.token_expires_at_ms = Some(expires_at);
        {
            let mut meta = SESSION.lock().unwrap();
            *meta = SessionMeta {
                email: d.user_email.clone().unwrap_or_default(),
                display_name: d.identity.clone(),
                expires_at_ms: expires_at,
            };
        }
        TOKEN.send_replace(Some(token));
        return Ok(());
    }
    if st == 401 || st == 403 {
        d.access_token_sealed = None;
        d.token_expires_at_ms = None;
        clear_auth_session();
        return Ok(());
    }
    bail!("{}", api_error(st, &res));
}

fn verify_token_locked(persist: bool) -> Result<DeviceStatus> {
    let mut d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let (token, source) = effective_token(&d);
    let http = device_http(&d, true)?;
    let (st, res) = if let Some(t) = token.as_deref() {
        http.request("POST", "/api/v1/client/token", None, Some(&json!({ "token": t })))?
    } else {
        http.request("DELETE", "/api/v1/client/token", None, None)?
    };
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    apply_client_status(&mut d, &res);
    if persist && source == "local" {
        // 本地输入/注册表变化时由调用方写入；这里保留现有加密 token
    }
    if source == "registry" {
        d.client_token_sealed = None;
    }
    d.access_token_sealed = None;
    d.token_expires_at_ms = None;
    clear_auth_session();
    refresh_session_token(&mut d)?;
    {
        let _guard = DEVICE_LOCK.lock();
        persist_device(&d, DeviceFiles::default(), false)?;
    }
    let _ = refresh_targets_locked();
    clear_error();
    Ok(status())
}

/// 控件/CLI/后台调用：用租户 token 提权并绑定当前设备（registry 的 token 作为优先来源，不落盘）。
pub fn set_token_impl(token: &str) -> Result<DeviceStatus> {
    let token = token.trim();
    if token.is_empty() {
        bail!("token is required");
    }
    let mut d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let registry_token = config::registry_provisioning().tenant_token;
    let sealed = config::seal_device_secret(token.as_bytes(), config::secret::Kind::ClientToken)?;
    d.client_token_sealed = Some(sealed);
    // 本地输入 token：先保存再让统一校验流程使用（若注册表 token 存在会在 verify 中按注册表优先）
    let _ = registry_token;
    {
        let _guard = DEVICE_LOCK.lock();
        persist_device(&d, DeviceFiles::default(), false)?;
    }
    verify_token_locked(true)
}

/// 清除本地 token 绑定（注册表管理的 token 不允许在客户端清除）。
pub fn clear_token_impl() -> Result<DeviceStatus> {
    if config::registry_provisioning().tenant_token.is_some() {
        bail!("token is managed by Windows registry Provisioning\\TenantToken");
    }
    let mut d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let http = device_http(&d, true)?;
    let (st, res) = http.request("DELETE", "/api/v1/client/token", None, None)?;
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    apply_client_status(&mut d, &res);
    d.client_token_sealed = None;
    d.access_token_sealed = None;
    d.token_expires_at_ms = None;
    clear_auth_session();
    {
        let _guard = DEVICE_LOCK.lock();
        persist_device(&d, DeviceFiles::default(), false)?;
    }
    if let Some(path) = targets_path() {
        let _ = std::fs::remove_file(path);
    }
    clear_error();
    Ok(status())
}

fn report_fields() -> Value {
    let (hostname, os) = crate::sysinfo::host_identity();
    #[cfg(windows)]
    let autostart = crate::winsvc::autostart_report();
    #[cfg(not(windows))]
    let autostart = Value::Null;
    let reg = config::registry_provisioning();
    let d = config::device_settings().unwrap_or_default();
    json!({
        "hostname": hostname,
        "os": os,
        "osVersion": os,
        "windowsBuild": crate::sysinfo::windows_build_text(),
        "arch": std::env::consts::ARCH,
        "clientVersion": config::VERSION,
        "identity": reg.identity.unwrap_or(d.identity),
        "remark": reg.remark.unwrap_or(d.remark),
        "network": crate::sysinfo::network_info(),
        "macs": crate::sysinfo::physical_macs(),
        "posture": { "autostart": autostart },
    })
}

/// 上报本机信息（Windows 版本、网卡地址、自启动状态等）并写回最新角色/6 位 ID/身份备注。
pub fn report_now() -> Result<DeviceStatus> {
    let mut d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let http = device_http(&d, true)?;
    let body = report_fields();
    let (st, res) = http.request("POST", "/api/v1/client/report", None, Some(&body))?;
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    let before = d.clone();
    apply_client_status(&mut d, &res);
    let status_changed = before.short_code != d.short_code
        || before.role != d.role
        || before.role_label != d.role_label
        || before.identity != d.identity
        || before.remark != d.remark
        || before.tenant_name != d.tenant_name
        || before.authorized_tenants_json != d.authorized_tenants_json;
    if status_changed {
        let _guard = DEVICE_LOCK.lock();
        persist_device(&d, DeviceFiles::default(), false)?;
    }
    clear_error();
    Ok(status())
}

fn auto_enroll_sync(
    control_url: &str,
    control_ca_pem: &str,
    display_name: &str,
    identity: &str,
    remark: &str,
) -> Result<()> {
    let base = control_url.trim().trim_end_matches('/').to_string();
    let http = ControlHttp::new(&base, control_ca_pem)?;
    let (hostname, os) = crate::sysinfo::host_identity();
    let display_name = if display_name.trim().is_empty() {
        hostname.clone()
    } else {
        display_name.trim().to_string()
    };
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
        "osVersion": os,
        "arch": std::env::consts::ARCH,
        "clientVersion": config::VERSION,
        "displayName": display_name,
        "autoApprove": true,
        "windowsBuild": crate::sysinfo::windows_build_text(),
        "network": crate::sysinfo::network_info(),
        "macs": crate::sysinfo::physical_macs(),
        "identity": identity.trim(),
        "remark": remark.trim(),
    });
    let (st, challenge) = http.request("POST", "/api/v1/enrollments/challenge", None, Some(&base_body))?;
    if st != 201 {
        bail!("{}", api_error(st, &challenge));
    }
    let challenge_id = challenge["challengeId"]
        .as_str()
        .context("challengeId missing")?
        .to_string();
    let nonce = challenge["nonce"].as_str().context("nonce missing")?.to_string();
    let proof = key.sign(format!("airhand-enroll-v1\n{challenge_id}\n{nonce}").as_bytes())?;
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
    let poll_proof = B64.encode(key.sign(format!("airhand-enroll-poll-v1\n{enrollment_id}").as_bytes())?);
    let poll_path = format!("/api/v1/enrollments/{enrollment_id}/poll");
    let poll_body = json!({ "proof": poll_proof });
    for _ in 0..20 {
        let (st, res) = http.request("POST", &poll_path, None, Some(&poll_body))?;
        if st == 200 {
            match res["status"].as_str().unwrap_or("") {
                "approved" => {
                    let job = EnrollmentJob {
                        base: base.clone(),
                        ca_pem: control_ca_pem.to_string(),
                        key_pem,
                        audit_seed,
                        enrollment_id: enrollment_id.clone(),
                        poll_proof,
                        display_name: display_name.clone(),
                    };
                    finalize_enrollment(&job, &res)?;
                    info!(device = ?config::device_settings().map(|d| d.device_id), "device auto-enrolled as GuestUser");
                    return Ok(());
                }
                "pending" => {}
                "denied" | "expired" => bail!("enrollment {}", res["status"].as_str().unwrap_or("failed")),
                other => bail!("unexpected enrollment status: {other}"),
            }
        } else {
            bail!("{}", api_error(st, &res));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    bail!("auto enrollment did not complete");
}

static LAST_TOKEN_SYNC: LazyLock<Mutex<Option<String>>> = LazyLock::new(|| Mutex::new(None));

fn clear_binding_remote(d: &DeviceSettings) -> Result<()> {
    let http = device_http(d, true)?;
    let (st, res) = http.request("DELETE", "/api/v1/client/token", None, None)?;
    if st == 200 {
        Ok(())
    } else {
        bail!("{}", api_error(st, &res))
    }
}

/// 后台自动接入与同步：无配置时按注册表 ControlUrl/ControlCa 自动以 GuestUser 注册；
/// 有租户 token（注册表优先，其次本地）时自动验证提权；刷新控制端会话令牌并上报本机信息。
pub fn sync_connection() -> bool {
    let result = (|| -> Result<bool> {
        let reg = config::registry_provisioning();
        let mut d = config::device_settings().unwrap_or_default();
        let mut changed = false;
        let name = if d.name.trim().is_empty() {
            crate::sysinfo::host_identity().0
        } else {
            d.name.clone()
        };
        if !d.enrolled() {
            let Some(url) = reg.control_url.clone().filter(|s| !s.trim().is_empty()) else {
                return Ok(false);
            };
            let ca_pem = match reg.control_ca.clone() {
                Some(ca) if ca.contains("BEGIN CERTIFICATE") => ca,
                Some(ca) => std::fs::read_to_string(ca).unwrap_or_default(),
                None => control_ca_for(&d),
            };
            auto_enroll_sync(
                &url,
                &ca_pem,
                &name,
                reg.identity.as_deref().unwrap_or(""),
                reg.remark.as_deref().unwrap_or(""),
            )?;
            config::reload_link();
            d = config::device_settings().unwrap_or_default();
            changed = true;
        }
        if !d.enrolled() {
            return Ok(changed);
        }
        let (token, source) = effective_token(&d);
        let token_key = token.clone().unwrap_or_default();
        let last = LAST_TOKEN_SYNC.lock().unwrap().clone();
        let needs_verify = if token.is_some() {
            last.as_deref() != Some(token_key.as_str())
                || (d.role == "guest_user" && !d.short_code.is_empty() && last.is_none())
        } else {
            last.as_deref().is_some_and(|s| !s.is_empty())
        };
        if needs_verify {
            let http = device_http(&d, true)?;
            let (st, res) = if let Some(t) = token.as_deref() {
                http.request("POST", "/api/v1/client/token", None, Some(&json!({ "token": t })))?
            } else {
                http.request("DELETE", "/api/v1/client/token", None, None)?
            };
            if st == 200 {
                apply_client_status(&mut d, &res);
                if source == "registry" {
                    d.client_token_sealed = None;
                }
                d.access_token_sealed = None;
                d.token_expires_at_ms = None;
                clear_auth_session();
                refresh_session_token(&mut d)?;
                {
                    let _guard = DEVICE_LOCK.lock();
                    persist_device(&d, DeviceFiles::default(), false)?;
                }
                *LAST_TOKEN_SYNC.lock().unwrap() = Some(token_key.clone());
                changed = true;
            } else if st == 401 {
                // token 无效：不覆盖本地记录，只清空绑定状态
                set_error(api_error(st, &res));
                clear_auth_session();
            } else {
                bail!("{}", api_error(st, &res));
            }
        }
        // 控制端会话令牌：缺失或 5 分钟内过期就刷新
        let need_session = role_is_controller(&d.role)
            && (auth_token().is_none()
                || d.token_expires_at_ms.unwrap_or(0) <= now_ms() + 300_000);
        if need_session {
            let mut fresh = config::device_settings().unwrap_or_default();
            refresh_session_token(&mut fresh)?;
            {
                let _guard = DEVICE_LOCK.lock();
                persist_device(&fresh, DeviceFiles::default(), false)?;
            }
            changed = true;
        } else if !role_is_controller(&d.role) && TOKEN.borrow().is_some() {
            clear_auth_session();
            changed = true;
        }
        // 上报机器信息（每次同步一次；含 Windows 版本、网卡、自启动状态）
        let before = d.clone();
        match report_now() {
            Ok(_) => {
                let now_d = config::device_settings().unwrap_or_default();
                if before.short_code != now_d.short_code
                    || before.role != now_d.role
                    || before.role_label != now_d.role_label
                    || before.identity != now_d.identity
                    || before.remark != now_d.remark
                    || before.tenant_name != now_d.tenant_name
                    || before.authorized_tenants_json != now_d.authorized_tenants_json
                {
                    changed = true;
                }
            }
            Err(e) => warn!("can't report client status: {e:#}"),
        }
        Ok(changed)
    })();
    match result {
        Ok(changed) => changed,
        Err(e) => {
            set_error(format!("{e:#}"));
            false
        }
    }
}

pub fn tree_impl(query: Option<&str>) -> Result<Value> {
    let d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let http = device_http(&d, true)?;
    let path = match query.map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => format!("/api/v1/client/tree?q={}", percent_encode(q)),
        None => "/api/v1/client/tree".to_string(),
    };
    let (st, res) = http.request("GET", &path, None, None)?;
    if st != 200 {
        bail!("{}", api_error(st, &res));
    }
    Ok(res)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ───────────────────────────── 控制面 HTTP ─────────────────────────────


struct ControlHttp {
    agent: ureq::Agent,
    base: String,
}

impl ControlHttp {
    fn new(base: &str, ca_pem: &str) -> Result<Self> {
        Self::build(base, ca_pem, None, 30)
    }

    fn with_client_cert(
        base: &str,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<Self> {
        Self::build(base, ca_pem, Some((cert_pem, key_pem)), 30)
    }

    fn with_client_cert_timeout(
        base: &str,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
        timeout_secs: u64,
    ) -> Result<Self> {
        Self::build(base, ca_pem, Some((cert_pem, key_pem)), timeout_secs)
    }

    fn build(
        base: &str,
        ca_pem: &str,
        client: Option<(&str, &str)>,
        timeout_secs: u64,
    ) -> Result<Self> {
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
            .timeout_recv_response(Some(Duration::from_secs(timeout_secs.min(120))))
            .timeout_global(Some(Duration::from_secs(timeout_secs)))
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
            "PATCH" => {
                let req = self.agent.patch(&url);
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
            "DELETE" => {
                let _ = body;
                let req = match bearer {
                    Some(token) => self.agent.delete(&url).header("authorization", format!("Bearer {token}")),
                    None => self.agent.delete(&url),
                };
                req.call()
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
    device_http_with_timeout(d, require_cert, 30)
}

fn device_http_with_timeout(
    d: &DeviceSettings,
    require_cert: bool,
    timeout_secs: u64,
) -> Result<ControlHttp> {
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
    ControlHttp::with_client_cert_timeout(
        &d.control_url,
        &ca_pem,
        &cert_pem,
        &key_pem,
        timeout_secs,
    )
}

fn agent_http(d: &DeviceSettings) -> Result<ControlHttp> {
    device_http_with_timeout(d, true, 600)
}

fn agent_token(d: &DeviceSettings) -> Result<String> {
    if !matches!(d.role.as_str(), "service_user" | "system_admin") {
        bail!("AI Agent requires ServiceUser or SystemAdmin role");
    }
    let (token, _) = effective_token(d);
    token.ok_or_else(|| anyhow!("tenant token is required for AI Agent"))
}

fn agent_path_part(s: &str) -> Result<&str> {
    if s.is_empty()
        || s.len() > 128
        || !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        bail!("invalid identifier");
    }
    Ok(s)
}

pub fn agent_request_impl(method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
    if !path.starts_with("/api/v1/agent/") {
        bail!("unsupported agent path");
    }
    let d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let token = agent_token(&d)?;
    let http = agent_http(&d)?;
    let (st, res) = http.request(method, path, Some(&token), body)?;
    if !(200..300).contains(&st) {
        bail!("{}", api_error(st, &res));
    }
    Ok(res)
}

pub fn agent_config_impl() -> Result<Value> {
    agent_request_impl("GET", "/api/v1/agent/config", None)
}

pub fn agent_conversations_impl() -> Result<Value> {
    agent_request_impl("GET", "/api/v1/agent/conversations", None)
}

pub fn agent_create_conversation_impl(title: Option<&str>) -> Result<Value> {
    let body = json!({ "title": title.unwrap_or("").trim() });
    agent_request_impl("POST", "/api/v1/agent/conversations", Some(&body))
}

pub fn agent_conversation_impl(id: &str) -> Result<Value> {
    let id = agent_path_part(id)?;
    agent_request_impl("GET", &format!("/api/v1/agent/conversations/{id}"), None)
}

pub fn agent_delete_conversation_impl(id: &str) -> Result<()> {
    let id = agent_path_part(id)?;
    let _ = agent_request_impl("DELETE", &format!("/api/v1/agent/conversations/{id}"), None)?;
    Ok(())
}

pub fn agent_action_impl(id: &str, kind: &str) -> Result<Value> {
    if kind != "confirm" && kind != "cancel" {
        bail!("invalid action kind");
    }
    let id = agent_path_part(id)?;
    agent_request_impl(
        "POST",
        &format!("/api/v1/agent/actions/{id}/{kind}"),
        Some(&json!({})),
    )
}

/// 发送消息并逐行转发控制面的 SSE 事件到控制台（`agent-stream`）。
pub fn agent_send_impl(app: &AppHandle, conversation_id: &str, content: &str) -> Result<()> {
    use std::io::{BufRead, BufReader};
    let cid = agent_path_part(conversation_id)?.to_string();
    let d = config::device_settings()
        .filter(DeviceSettings::enrolled)
        .ok_or_else(|| anyhow!("device is not enrolled"))?;
    let token = agent_token(&d)?;
    let http = agent_http(&d)?;
    let url = format!("{}/api/v1/agent/conversations/{cid}/messages", http.base);
    let payload = json!({ "content": content }).to_string();
    let mut resp = http
        .agent
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .send(payload)
        .map_err(|e| anyhow!("agent request failed: {e}"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        let text = resp
            .body_mut()
            .with_config()
            .limit(1 << 20)
            .read_to_string()
            .unwrap_or_default();
        let value = serde_json::from_str(&text).unwrap_or(Value::Null);
        bail!("{}", api_error(status, &value));
    }
    let reader = resp.into_body().into_reader();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).context("reading agent stream")?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else { continue };
        let Ok(ev) = serde_json::from_str::<Value>(data.trim()) else { continue };
        let _ = app.emit_to(
            crate::CONSOLE,
            "agent-stream",
            json!({ "conversationId": cid, "event": ev }),
        );
    }
    Ok(())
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

    let reg = config::registry_provisioning();
    let (_host, os_version) = crate::sysinfo::host_identity();
    let base_body = json!({
        "publicKeySpki": B64.encode(&spki_der),
        "auditPublicKey": B64.encode(&audit_pub),
        "deviceClass": "host",
        "hostname": hostname,
        "os": std::env::consts::OS,
        "osVersion": os_version,
        "arch": std::env::consts::ARCH,
        "clientVersion": config::VERSION,
        "displayName": display_name,
        "autoApprove": true,
        "windowsBuild": crate::sysinfo::windows_build_text(),
        "network": crate::sysinfo::network_info(),
        "macs": crate::sysinfo::physical_macs(),
        "identity": reg.identity.as_deref().unwrap_or(""),
        "remark": reg.remark.as_deref().unwrap_or(""),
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
        short_code: approved["shortCode"].as_str().unwrap_or("").to_string(),
        role: "guest_user".into(),
        role_label: "GuestUser".into(),
        identity: String::new(),
        remark: String::new(),
        tenant_name: String::new(),
        authorized_tenants_json: String::new(),
        client_token_sealed: None,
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
    #[serde(default)]
    pub short_code: String,
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub tenant_name: String,
    #[serde(default)]
    pub role_label: String,
    #[serde(default)]
    pub controllable: bool,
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

fn fetch_targets(http: &ControlHttp, _token: &str) -> Result<Vec<Target>> {
    let (st, res) = http.request("GET", "/api/v1/client/targets", None, None)?;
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
    let http = device_http(&d, true)?;
    let items = fetch_targets(&http, "")?;
    save_targets_cache(&items);
    Ok(items)
}

/// 界面和本地 MCP 用的目标设备列表：尝试刷新，失败回退缓存。
pub fn targets_best_effort(refresh: bool) -> Vec<Target> {
    if refresh {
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
    let synced = sync_connection();
    let Some(d) = config::device_settings().filter(DeviceSettings::enrolled) else {
        return;
    };
    let tick = TICK.fetch_add(1, Ordering::Relaxed);
    let mut emit = synced;
    let mut mcp_dirty = synced;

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

    // 旧版“邮箱+密码”登录态续期（仅兼容旧账号登录流程；新客户端走 device token 自动提权）
    let meta = SESSION.lock().unwrap().clone();
    if meta.expires_at_ms > 0 && meta.expires_at_ms <= now_ms() + 180_000 {
        let creds = PASSWORD.lock().unwrap().clone();
        if let Some((email, password)) = creds {
            match login_impl(&email, &password) {
                Ok(_) => emit = true,
                Err(e) => warn!("can't renew device user token: {e:#}"),
            }
        }
    }

    // 目标设备：刷新（控制端角色由服务端 token 绑定决定；guest 返回空列表）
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
pub async fn device_set_token(app: AppHandle, token: String) -> Result<DeviceStatus, Problem> {
    let result = tauri::async_runtime::spawn_blocking(move || set_token_impl(&token))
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
pub async fn device_clear_token(app: AppHandle) -> Result<DeviceStatus, Problem> {
    let result = tauri::async_runtime::spawn_blocking(clear_token_impl)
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
pub async fn client_tree(query: Option<String>) -> Result<Value, Problem> {
    tauri::async_runtime::spawn_blocking(move || tree_impl(query.as_deref()))
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn agent_config() -> Result<Value, Problem> {
    tauri::async_runtime::spawn_blocking(agent_config_impl)
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn agent_conversations() -> Result<Value, Problem> {
    tauri::async_runtime::spawn_blocking(agent_conversations_impl)
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn agent_create_conversation(title: Option<String>) -> Result<Value, Problem> {
    tauri::async_runtime::spawn_blocking(move || agent_create_conversation_impl(title.as_deref()))
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn agent_conversation(id: String) -> Result<Value, Problem> {
    tauri::async_runtime::spawn_blocking(move || agent_conversation_impl(&id))
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn agent_delete_conversation(id: String) -> Result<(), Problem> {
    tauri::async_runtime::spawn_blocking(move || agent_delete_conversation_impl(&id))
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn agent_confirm_action(id: String, kind: String) -> Result<Value, Problem> {
    tauri::async_runtime::spawn_blocking(move || agent_action_impl(&id, &kind))
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn agent_send(app: AppHandle, conversation_id: String, content: String) -> Result<(), Problem> {
    tauri::async_runtime::spawn_blocking(move || agent_send_impl(&app, &conversation_id, &content))
        .await
        .map_err(|e| Problem::failed(e.to_string()))?
        .map_err(|e| Problem::failed(format!("{e:#}")))
}

#[tauri::command]
pub async fn device_refresh(app: AppHandle) -> Result<DeviceStatus, Problem> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        let _ = sync_connection();
        if config::device_settings().is_some_and(|d| d.enrolled()) {
            refresh_runtime_impl()?;
            let _ = report_now();
            let _ = refresh_targets_locked();
        }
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
        "usage:\n  airhand device status\n  airhand device enroll --control-url URL [--ca FILE] [--name NAME]\n  airhand device token --token-file FILE\n  airhand device clear-token\n  airhand device sync\n  airhand device login --email EMAIL (--password-file FILE | --password-stdin)\n  airhand device refresh\n  airhand device renew\n  airhand device logout"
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
    let mut token_file: Option<PathBuf> = None;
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
            "--token-file" => token_file = next(&mut i).map(PathBuf::from),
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
        "token" => {
            let Some(path) = token_file else {
                eprintln!("airhand device: --token-file is required");
                return usage();
            };
            let token = match std::fs::read_to_string(&path) {
                Ok(t) => t.trim().to_string(),
                Err(e) => {
                    eprintln!("airhand device: can't read {}: {e}", path.display());
                    return 1;
                }
            };
            match set_token_impl(&token) {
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
        "clear-token" => match clear_token_impl() {
            Ok(_) => {
                print_status();
                0
            }
            Err(e) => {
                eprintln!("airhand device: {e:#}");
                1
            }
        },
        "sync" => {
            sync_connection();
            print_status();
            0
        }
        "refresh" => {
            sync_connection();
            if config::device_settings().is_some_and(|d| d.enrolled()) {
                if let Err(e) = refresh_runtime_impl() {
                    eprintln!("airhand device: {e:#}");
                    return 1;
                }
                let _ = report_now();
                let _ = refresh_targets_locked();
            }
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
