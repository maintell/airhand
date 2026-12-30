//! 网页控制台 v11 模式：设备身份来自 `device.json`，浏览器登录态来自控制面 Cookie，
//! 运行时配置（中继地址/指纹、信任材料、控制台开关）全部从控制面读取，不读取业务环境变量。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use airhand_link::console::{self, MAX_MESSAGE, Setup, WsMessage};
use airhand_link::secure::Identity;
use airhand_link::LinkConfig;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use anyhow::Context as _;
use futures_util::{SinkExt, StreamExt, future};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, warn};

use crate::control::ControlHttp;
use crate::enroll::{self, DeviceConfig};

#[derive(Clone)]
pub(crate) struct Runtime {
    pub(crate) relay_endpoint: String,
    pub(crate) relay_fingerprint: String,
    pub(crate) device_ca_pem: String,
    pub(crate) grant_public_key: [u8; 32],
    control_plane_name: String,
    console_enabled: bool,
    console_path: String,
}

pub struct V11App {
    pub cfg: DeviceConfig,
    data_dir: PathBuf,
    control_ca: String,
    /// 设备 mTLS 证书到期前自动续期后整体替换（见 [`V11App::renew_if_needed`]）
    control: RwLock<ControlHttp>,
    pub(crate) cert_pem: RwLock<String>,
    pub(crate) key_pem: RwLock<String>,
    pub(crate) runtime: RwLock<Runtime>,
    pub(crate) agent: crate::agent::AgentRuntime,
    web_root: PathBuf,
    renew_attempt: std::sync::Mutex<Option<std::time::Instant>>,
}

pub struct V11Options {
    pub data_dir: PathBuf,
    pub web_root: PathBuf,
    pub listen: SocketAddr,
}

pub(crate) fn decode_uuid(s: &str) -> Option<[u8; 16]> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// 联系控制面时用的会话 Cookie 原文（整条 Cookie 头）。
fn cookie_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| v.contains("airhand_control_session="))
        .map(str::to_string)
}

fn err_json(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let mut res = (
        status,
        Json(json!({"error": {"code": code, "message": message.into()}})),
    )
        .into_response();
    res.headers_mut()
        .insert(axum::http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

fn control_error(status: u16, value: &Value) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let message = value
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("control plane request failed")
        .to_string();
    let err_code = value
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("control_error");
    err_json(code, err_code, message)
}

pub(crate) struct Auth {
    pub(crate) cookie: String,
    pub(crate) csrf: String,
    pub(crate) token: String,
    pub(crate) tenant_id: [u8; 16],
}

impl V11App {
    async fn me(&self, cookie: &str) -> Result<Value, Response> {
        let (status, value) = self
            .control
            .read()
            .await
            .request("GET", "/api/v1/me", &[("cookie", cookie)], None)
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, "control_unreachable", e.to_string()))?;
        if status != 200 {
            return Err(control_error(status, &value));
        }
        Ok(value)
    }

    async fn auth(&self, headers: &HeaderMap) -> Result<Auth, Response> {
        let cookie = cookie_header(headers)
            .ok_or_else(|| err_json(StatusCode::UNAUTHORIZED, "unauthorized", "login required"))?;
        let me = self.me(&cookie).await?;
        let csrf = me["csrfToken"].as_str().unwrap_or("").to_string();
        let (status, tok) = self
            .control
            .read()
            .await
            .request(
                "POST",
                "/api/v1/web/token",
                &[("cookie", &cookie), ("x-csrf-token", &csrf)],
                Some(&json!({"deviceId": self.cfg.device_id})),
            )
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, "control_unreachable", e.to_string()))?;
        if status != 200 {
            return Err(control_error(status, &tok));
        }
        let token = tok["accessToken"].as_str().unwrap_or("").to_string();
        let tenant_id = tok["tenantId"].as_str().and_then(decode_uuid).ok_or_else(|| {
            err_json(StatusCode::BAD_GATEWAY, "control_error", "web/token response missing tenantId")
        })?;
        Ok(Auth {
            cookie,
            csrf,
            token,
            tenant_id,
        })
    }

    async fn refresh_runtime(&self) -> anyhow::Result<()> {
        let (status, cfg) = self
            .control
            .read()
            .await
            .request("GET", "/api/v1/web/config", &[], None)
            .await?;
        if status != 200 {
            anyhow::bail!("web/config failed ({status}): {cfg}");
        }
        let pubkey = cfg
            .pointer("/tokenKeys/0/publicKey")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("web/config has no tokenKeys"))?;
        let key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(pubkey)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(pubkey))
            .map_err(|e| anyhow::anyhow!("bad token public key: {e}"))?;
        let grant_public_key: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("token public key is not 32 bytes"))?;
        let runtime = Runtime {
            relay_endpoint: cfg
                .pointer("/relay/endpoint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            relay_fingerprint: cfg
                .pointer("/relay/fingerprint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            device_ca_pem: cfg
                .get("deviceCaPem")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            grant_public_key,
            control_plane_name: cfg
                .get("controlPlaneName")
                .and_then(Value::as_str)
                .unwrap_or("Airhand Control")
                .to_string(),
            console_enabled: cfg
                .pointer("/console/enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            console_path: cfg
                .pointer("/console/path")
                .and_then(Value::as_str)
                .unwrap_or("/console/")
                .to_string(),
        };
        *self.runtime.write().await = runtime;
        Ok(())
    }

    pub(crate) async fn runtime(&self) -> Runtime {
        self.runtime.read().await.clone()
    }

    /// 设备证书到期前 1 年自动续期：只凭当前设备证书（mTLS）提交原密钥的新 CSR，
    /// 写回磁盘并把控制面客户端和之后的新会话切到新证书。失败后一小时再试。
    async fn renew_if_needed(&self) -> anyhow::Result<bool> {
        let cert_pem = self.cert_pem.read().await.clone();
        let not_after = airhand_link::secure::device_cert_not_after_ms(&cert_pem)
            .context("device certificate has no expiry")?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if not_after - now_ms > 365 * 24 * 60 * 60 * 1000 {
            return Ok(false);
        }
        {
            let mut guard = self.renew_attempt.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some_and(|at| at.elapsed().as_millis() < 60 * 60 * 1000) {
                return Ok(false);
            }
            *guard = Some(std::time::Instant::now());
        }
        let key_pem = self.key_pem.read().await.clone();
        let key = rcgen::KeyPair::from_pem(&key_pem).context("invalid device private key")?;
        let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        let csr_pem = params.serialize_request(&key)?.pem()?;
        let control = self.control.read().await.clone();
        let (status, res) = control
            .request(
                "POST",
                "/api/v1/device/certificate/renew",
                &[],
                Some(&json!({"csrPem": csr_pem})),
            )
            .await?;
        if status != 200 {
            anyhow::bail!("device certificate renewal failed ({status}): {res}");
        }
        let new_cert = res["certificatePem"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .context("renewal response has no certificatePem")?
            .to_string();
        if airhand_link::secure::device_cert_ids(&new_cert).is_none() {
            anyhow::bail!("renewed certificate has no device identity");
        }
        let new_not_after = airhand_link::secure::device_cert_not_after_ms(&new_cert);
        enroll::write_private(&self.data_dir.join(&self.cfg.cert_file), new_cert.as_bytes())?;
        let new_control = ControlHttp::with_client_cert(
            &self.cfg.control_url,
            &self.control_ca,
            &new_cert,
            &key_pem,
        )?;
        *self.cert_pem.write().await = new_cert;
        *self.control.write().await = new_control;
        info!(?not_after, ?new_not_after, "web console device certificate renewed");
        Ok(true)
    }

    /// 用浏览器 Cookie 头完成控制面登录态校验并换一个绑定本 web 设备的 UserToken（Agent 运行时用）。
    pub(crate) async fn auth_cookie(&self, cookie: &str) -> Result<Auth, String> {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(cookie).map_err(|_| "invalid cookie header".to_string())?,
        );
        self.auth(&headers).await.map_err(|resp| format!("auth failed ({})", resp.status()))
    }
}

/// 控制面反代过来的入口：`/api/*`、`/ws`、静态资源（SPA）。
pub fn router(app: Arc<V11App>) -> Router {
    let root = app.web_root.clone();
    let index = root.join("index.html");
    Router::new()
        .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
        .route("/api/config", get(api_config))
        .route("/api/me", get(api_me))
        .route("/api/targets", get(api_targets))
        .route("/ws", get(ws_upgrade))
        .route("/internal/agent/tools", get(crate::agent::tools))
        .route("/internal/agent/execute", post(crate::agent::execute))
        .route("/internal/agent/close", post(crate::agent::close))
        .fallback_service(ServeDir::new(root).fallback(ServeFile::new(index)))
        .with_state(app)
}

async fn api_config(State(app): State<Arc<V11App>>) -> Response {
    let rt = app.runtime().await;
    Json(json!({
        "protocolVersion": 11,
        "controlPlaneName": rt.control_plane_name,
        "relay": {"endpoint": rt.relay_endpoint, "fingerprint": rt.relay_fingerprint},
        "console": {"enabled": rt.console_enabled, "path": rt.console_path},
        "deviceId": app.cfg.device_id,
    }))
    .into_response()
}

async fn api_me(State(app): State<Arc<V11App>>, headers: HeaderMap) -> Response {
    let Some(cookie) = cookie_header(&headers) else {
        return err_json(StatusCode::UNAUTHORIZED, "unauthorized", "login required");
    };
    match app.me(&cookie).await {
        Ok(v) => Json(json!({
            "user": v.get("user").cloned().unwrap_or(Value::Null),
            "roles": v.get("roles").cloned().unwrap_or(Value::Null),
            "permissions": v.get("permissions").cloned().unwrap_or(Value::Null),
            "csrfToken": v.get("csrfToken").cloned().unwrap_or(Value::Null),
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

async fn api_targets(State(app): State<Arc<V11App>>, headers: HeaderMap) -> Response {
    let auth = match app.auth(&headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let bearer = format!("Bearer {}", auth.token);
    let _ = (&auth.cookie, &auth.csrf);
    let (status, value) = match app
        .control
        .read()
        .await
        .request(
            "GET",
            "/api/v1/device/targets",
            &[("authorization", &bearer)],
            None,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_GATEWAY, "control_unreachable", e.to_string()),
    };
    if status != 200 {
        return control_error(status, &value);
    }
    let _ = auth.tenant_id;
    Json(value).into_response()
}

/// 与旧网页控制台相同的同源检查：允许同 Host，或经反代时的 X-Forwarded-Host / 配置的允许来源。
fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(ORIGIN) else {
        return true;
    };
    let Some(origin_host) = origin
        .to_str()
        .ok()
        .and_then(|o| o.split_once("://"))
        .map(|(_, host)| host.trim())
    else {
        return false;
    };
    [HOST.as_str(), "x-forwarded-host"]
        .into_iter()
        .filter_map(|h| headers.get(h)?.to_str().ok())
        .filter_map(|v| v.split(',').next())
        .any(|h| h.trim().eq_ignore_ascii_case(origin_host))
}

async fn ws_upgrade(
    ws: WebSocketUpgrade,
    State(app): State<Arc<V11App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !same_origin(&headers) {
        warn!(%peer, origin = ?headers.get(ORIGIN), "rejected a WebSocket opened by another website");
        return StatusCode::FORBIDDEN.into_response();
    }
    let auth = match app.auth(&headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    ws.max_message_size(MAX_MESSAGE)
        .on_upgrade(move |socket| run_console(socket, app, auth, peer))
}

async fn run_console(socket: WebSocket, app: Arc<V11App>, auth: Auth, peer: SocketAddr) {
    let rt = app.runtime().await;
    if rt.relay_endpoint.trim().is_empty() {
        warn!(%peer, "relay endpoint is not configured in control plane settings");
        return;
    }
    let name = app.cfg.name.clone().unwrap_or_else(|| "Airhand Web".into());
    let Some(device_uuid) = decode_uuid(&app.cfg.device_id) else {
        warn!(%peer, "device.json has an invalid deviceId");
        return;
    };
    let cert_pem = app.cert_pem.read().await.clone();
    let key_pem = app.key_pem.read().await.clone();
    let cfg = match LinkConfig::new(
        rt.relay_endpoint.clone(),
        &rt.relay_fingerprint,
        name.clone(),
        format!("{} (web console)", std::env::consts::OS),
    ) {
        Ok(c) => c
            .with_auth(auth.tenant_id, device_uuid, Some(auth.token.clone()), rt.grant_public_key)
            .with_client_cert(cert_pem, key_pem)
            .with_device_ca(rt.device_ca_pem.clone()),
        Err(e) => {
            warn!(%peer, "invalid relay configuration: {e:#}");
            return;
        }
    };
    let _ = (&auth.cookie, &auth.csrf);
    info!(%peer, relay = %rt.relay_endpoint, device = %app.cfg.device_id, "console opened (v11)");
    let socket = socket
        .with(|m| future::ready(Ok::<_, axum::Error>(to_axum(m))))
        .map(|m| m.map(from_axum));
    let setup = Setup {
        link: Arc::new(cfg),
        identity: Identity::generate(),
        info: json!({
            "version": env!("CARGO_PKG_VERSION"),
            "server": rt.relay_endpoint,
            "pinned": !rt.relay_fingerprint.trim().is_empty(),
            "hostname": name,
            "protocolVersion": 11,
            "controlPlaneName": rt.control_plane_name,
        }),
        report: None,
        clipboard: None,
        session: None,
        video: None,
        local_decode: None,
        user_token: None,
    };
    match console::serve(socket, setup).await {
        Ok(()) => info!(%peer, "console closed"),
        Err(e) => info!(%peer, "console closed: {e:#}"),
    }
}

fn from_axum(m: Message) -> WsMessage {
    match m {
        Message::Text(t) => WsMessage::Text(t.as_str().to_owned()),
        Message::Binary(b) => WsMessage::Binary(b),
        Message::Ping(_) | Message::Pong(_) => WsMessage::Ping,
        Message::Close(_) => WsMessage::Close,
    }
}

fn to_axum(m: WsMessage) -> Message {
    match m {
        WsMessage::Text(t) => Message::Text(t.into()),
        WsMessage::Binary(b) => Message::Binary(b),
        WsMessage::Ping => Message::Ping(Default::default()),
        WsMessage::Close => Message::Close(None),
    }
}

/// 启动 v11 网页控制台（纯 HTTP，仅内网；对外由控制面 `/console/` 反代）。
pub async fn run(opts: V11Options) -> anyhow::Result<()> {
    let cfg = DeviceConfig::load(&opts.data_dir)?;
    enroll::validate_device_config(&cfg)?;
    let control_ca = enroll::read_data_file(&opts.data_dir, &cfg.control_ca_file)?;
    let cert_pem = enroll::read_data_file(&opts.data_dir, &cfg.cert_file)?;
    let key_pem = enroll::read_data_file(&opts.data_dir, &cfg.key_file)?;
    let _device_ca_file_pem = enroll::read_data_file(&opts.data_dir, &cfg.device_ca_file).unwrap_or_default();
    let control = ControlHttp::with_client_cert(&cfg.control_url, &control_ca, &cert_pem, &key_pem)?;
    let web_root = if opts.web_root.join("index.html").is_file() {
        opts.web_root
    } else {
        PathBuf::from("../client/dist")
    };
    if !web_root.join("index.html").is_file() {
        anyhow::bail!(
            "console frontend isn't built: {} has no index.html (run `npm run build` in client/)",
            web_root.display()
        );
    }
    let app = Arc::new(V11App {
        cfg: cfg.clone(),
        data_dir: opts.data_dir.clone(),
        control_ca,
        control: RwLock::new(control),
        cert_pem: RwLock::new(cert_pem),
        key_pem: RwLock::new(key_pem),
        renew_attempt: std::sync::Mutex::new(None),
        runtime: RwLock::new(Runtime {
            relay_endpoint: String::new(),
            relay_fingerprint: String::new(),
            device_ca_pem: String::new(),
            grant_public_key: [0u8; 32],
            control_plane_name: "Airhand Control".into(),
            console_enabled: true,
            console_path: "/console/".into(),
        }),
        agent: crate::agent::AgentRuntime::default(),
        web_root,
    });
    // 首次配置从控制面拉取；失败直接退出（避免带着错误配置接连接）
    app.refresh_runtime().await?;
    let refresh = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            if let Err(e) = refresh.renew_if_needed().await {
                warn!("renewing the device certificate failed: {e:#}");
            }
            if let Err(e) = refresh.refresh_runtime().await {
                warn!("refreshing control plane config failed: {e:#}");
            }
        }
    });
    let listener = TcpListener::bind(opts.listen).await?;
    info!(
        listen = %opts.listen,
        control = %cfg.control_url,
        device = %cfg.device_id,
        "airhand-web v11 started (internal HTTP; fronted by control plane /console/)"
    );
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

/// 供 main 判断是否 v11 模式：数据目录存在 `device.json`。
pub fn is_v11(data_dir: &Path) -> bool {
    data_dir.join("device.json").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn renewal_rotates_certificate_before_expiry() {
        use rcgen::{CertificateParams, KeyPair, SanType, PKCS_ECDSA_P256_SHA256};
        let tenant = "01a2bc7b-510b-71d0-ad28-657c1e478ae5";
        let device = "01a2bc92-d08a-7e05-8b3c-3e5fd8480c5f";
        let uri: rcgen::string::Ia5String = format!("airhand://tenant/{tenant}/device/{device}")
            .try_into()
            .unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = vec![SanType::URI(uri.clone())];
        params.not_after = rcgen::date_time_ymd(2027, 1, 1);
        let old_cert = params.self_signed(&key).unwrap().pem();
        let new_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut new_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        new_params.subject_alt_names = vec![SanType::URI(uri)];
        // 新证书有效期远大于 1 年，续期后不再触发
        new_params.not_after = rcgen::date_time_ymd(2077, 1, 1);
        let new_cert = new_params.self_signed(&new_key).unwrap().pem();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = new_cert.clone();
        let router = Router::new().route(
            "/api/v1/device/certificate/renew",
            axum::routing::post(move || {
                let cert = served.clone();
                async move { Json(json!({"certificatePem": cert})) }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let dir = std::env::temp_dir().join(format!(
            "airhand-web-renew-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("device-cert.pem"), &old_cert).unwrap();
        let control = ControlHttp::new(&format!("http://{addr}"), "").unwrap();
        let app = V11App {
            cfg: DeviceConfig {
                control_url: format!("http://{addr}"),
                device_id: device.into(),
                cert_file: "device-cert.pem".into(),
                key_file: "device-key.pem".into(),
                device_ca_file: "device-ca.pem".into(),
                control_ca_file: "control-ca.pem".into(),
                name: None,
            },
            data_dir: dir.clone(),
            control_ca: String::new(),
            control: RwLock::new(control),
            cert_pem: RwLock::new(old_cert),
            key_pem: RwLock::new(key.serialize_pem()),
            runtime: RwLock::new(Runtime {
                relay_endpoint: String::new(),
                relay_fingerprint: String::new(),
                device_ca_pem: String::new(),
                grant_public_key: [0; 32],
                control_plane_name: "Test".into(),
                console_enabled: false,
                console_path: "/console/".into(),
            }),
            agent: crate::agent::AgentRuntime::default(),
            web_root: dir.clone(),
            renew_attempt: std::sync::Mutex::new(None),
        };
        assert!(app.renew_if_needed().await.unwrap());
        assert_eq!(
            std::fs::read_to_string(dir.join("device-cert.pem")).unwrap(),
            new_cert
        );
        assert_eq!(*app.cert_pem.read().await, new_cert);
        assert!(!app.renew_if_needed().await.unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn origin_and_cookie_helpers() {
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_static("47.100.42.54:38443"));
        h.insert(ORIGIN, HeaderValue::from_static("https://47.100.42.54:38443"));
        assert!(same_origin(&h));
        h.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!same_origin(&h));
        h.insert(axum::http::header::COOKIE, HeaderValue::from_static("a=1; airhand_control_session=xyz"));
        assert!(cookie_header(&h).is_some());
        h.insert(axum::http::header::COOKIE, HeaderValue::from_static("a=1"));
        assert!(cookie_header(&h).is_none());
        assert!(decode_uuid("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b").is_some());
        assert!(decode_uuid("123").is_none());
    }
}
