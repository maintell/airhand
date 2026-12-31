//! 网页控制台 v11 模式：设备身份来自 `device.json`，浏览器登录态来自控制面 Cookie，
//! 运行时配置（中继地址/指纹、信任材料、控制台开关）全部从控制面读取，不读取业务环境变量。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use airhand_link::console::{self, MAX_MESSAGE, Setup, WsMessage};
use airhand_link::secure::Identity;
use airhand_link::LinkConfig;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use anyhow::Context as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, future};
use hyper::body::Body as _;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, warn};

use crate::control::ControlHttp;
use crate::enroll::{self, DeviceConfig};

const TENANT_TOKEN_FILE: &str = "tenant-token.txt";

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
    pub(crate) token: String,
    pub(crate) tenant_id: [u8; 16],
}

fn env_token() -> Option<String> {
    std::env::var("AIRHAND_TENANT_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn url_encode(s: &str) -> String {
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

impl V11App {
    /// 控制面返回本机 6 位 ID 后写回 device.json（客户端本地存储）。
    fn persist_short_code(&self, code: &str) {
        let code = code.trim();
        if code.is_empty() {
            return;
        }
        let path = self.data_dir.join("device.json");
        let Ok(raw) = std::fs::read_to_string(&path) else { return };
        let Ok(mut doc) = serde_json::from_str::<Value>(&raw) else { return };
        if doc.get("shortCode").and_then(Value::as_str) == Some(code) {
            return;
        }
        doc["shortCode"] = json!(code);
        if let Err(e) = enroll::write_private(&path, doc.to_string().as_bytes()) {
            warn!("can't persist shortCode to device.json: {e:#}");
        }
    }

    /// 本地租户 token：环境变量优先（外部管理），其次 data 目录的 tenant-token.txt。
    fn local_token(&self) -> Option<(&'static str, String)> {
        if let Some(t) = env_token() {
            return Some(("env", t));
        }
        std::fs::read_to_string(self.data_dir.join(TENANT_TOKEN_FILE))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|t| ("local", t))
    }

    fn token_managed(&self) -> bool {
        env_token().is_some()
    }

    async fn client_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), Response> {
        self.control
            .read()
            .await
            .request(method, path, &[], body)
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, "control_unreachable", e.to_string()))
    }

    /// 控制面返回的本机状态，补充 token 来源与运行时配置。
    async fn client_status(&self) -> Result<Value, Response> {
        let (status, mut v) = self.client_request("GET", "/api/v1/client/me", None).await?;
        if status != 200 {
            return Err(control_error(status, &v));
        }
        if !v.is_object() {
            v = json!({});
        }
        if let Some(code) = v.get("shortCode").and_then(Value::as_str) {
            self.persist_short_code(code);
        } else if let Some(code) = &self.cfg.short_code {
            v["shortCode"] = json!(code);
        }
        let rt = self.runtime().await;
        let source = self.local_token().map(|(s, _)| s).unwrap_or("none");
        let bound = v.get("tokenBound").and_then(Value::as_bool).unwrap_or(false);
        let role = v.get("role").and_then(Value::as_str).unwrap_or("guest_user").to_string();
        v["tokenSource"] = json!(source);
        v["tokenPresent"] = json!(bound || source != "none");
        v["tokenManaged"] = json!(self.token_managed());
        v["enrolled"] = json!(true);
        v["ready"] = json!(!rt.relay_endpoint.trim().is_empty());
        v["controlPlaneName"] = json!(rt.control_plane_name);
        v["relayEndpoint"] = json!(rt.relay_endpoint);
        v["name"] = v
            .get("name")
            .cloned()
            .filter(|x| !x.is_null())
            .or_else(|| Some(json!(self.cfg.name)))
            .unwrap_or(Value::Null);
        v["loggedIn"] = json!(matches!(
            role.as_str(),
            "tenant_manager" | "agent_user" | "service_user" | "system_admin"
        ));
        v["sessionExpired"] = json!(false);
        v["lastError"] = json!(null);
        Ok(v)
    }

    async fn report_host(&self) {
        let name = self.cfg.name.clone().unwrap_or_else(|| "Airhand Web".into());
        let body = json!({
            "displayName": name,
            "hostname": std::env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| name.clone()),
            "os": std::env::consts::OS,
            "osVersion": format!("{} (web console)", std::env::consts::OS),
            "windowsBuild": "",
            "arch": std::env::consts::ARCH,
            "clientVersion": env!("CARGO_PKG_VERSION"),
            "network": [],
            "macs": enroll::host_macs(),
            "posture": {},
        });
        match self.client_request("POST", "/api/v1/client/report", Some(&body)).await {
            Ok((200, _)) => {}
            Ok((st, v)) => warn!(status = st, "web client report failed: {v}"),
            Err(_) => {}
        }
    }

    /// 有本地 token 但控制面显示尚未绑定时（新部署/重置），自动验证并绑定一次。
    async fn sync_token(&self) {
        let Some((source, token)) = self.local_token() else { return };
        let (status, me) = match self.client_request("GET", "/api/v1/client/me", None).await {
            Ok(v) => v,
            Err(_) => return,
        };
        if status != 200 {
            return;
        }
        if me.get("tokenBound").and_then(Value::as_bool) == Some(true) {
            return;
        }
        let (st, res) = match self
            .client_request("POST", "/api/v1/client/token", Some(&json!({"token": token})))
            .await
        {
            Ok(v) => v,
            Err(_) => return,
        };
        if st == 200 {
            let role_s = res.get("roleLabel").and_then(Value::as_str).unwrap_or("?").to_string();
            let short_s = res.get("shortCode").and_then(Value::as_str).unwrap_or("?").to_string();
            info!(source, role = %role_s, short_code = %short_s, "web client tenant token verified");
        } else {
            warn!(status = st, "web client tenant token verification failed: {res}");
        }
    }

    pub(crate) async fn client_session_token(&self) -> Result<Auth, Response> {
        let (status, tok) = self
            .control
            .read()
            .await
            .request("POST", "/api/v1/client/session-token", &[], Some(&json!({})))
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, "control_unreachable", e.to_string()))?;
        if status != 200 {
            return Err(control_error(status, &tok));
        }
        let token = tok["accessToken"].as_str().unwrap_or("").to_string();
        let tenant_id = tok["tenantId"].as_str().and_then(decode_uuid).ok_or_else(|| {
            err_json(StatusCode::BAD_GATEWAY, "control_error", "session-token response missing tenantId")
        })?;
        Ok(Auth { token, tenant_id })
    }

    /// 调用控制面 Agent API（使用租户 token 的 HTTP Header 认证）。
    async fn agent_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), Response> {
        let Some((_, token)) = self.local_token() else {
            return Err(err_json(
                StatusCode::UNAUTHORIZED,
                "token_required",
                "tenant token is required for AI Agent",
            ));
        };
        self.control
            .read()
            .await
            .request(method, path, &[("x-airhand-token", &token)], body)
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, "control_unreachable", e.to_string()))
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

}

/// 控制面反代过来的入口：`/api/*`、`/ws`、静态资源（SPA）。
pub fn router(app: Arc<V11App>) -> Router {
    let root = app.web_root.clone();
    let index = root.join("index.html");
    Router::new()
        .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
        .route("/api/config", get(api_config))
        .route("/api/client/me", get(api_client_me))
        .route("/api/client/status", get(api_client_me))
        .route("/api/client/token", post(api_client_token_set).delete(api_client_token_clear))
        .route("/api/client/tree", get(api_client_tree))
        .route("/api/client/targets", get(api_client_targets))
        .route("/api/client/report", post(api_client_report))
        .route("/api/targets", get(api_client_targets))
        .route("/api/agent/config", get(api_agent_config))
        .route("/api/agent/conversations", get(api_agent_conversations).post(api_agent_create_conversation))
        .route(
            "/api/agent/conversations/{id}",
            get(api_agent_conversation).delete(api_agent_delete_conversation),
        )
        .route("/api/agent/conversations/{id}/messages", post(api_agent_send))
        .route("/api/agent/actions/{id}/{kind}", post(api_agent_action))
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

async fn api_client_me(State(app): State<Arc<V11App>>) -> Response {
    match app.client_status().await {
        Ok(v) => Json(v).into_response(),
        Err(resp) => resp,
    }
}

async fn api_client_token_set(State(app): State<Arc<V11App>>, Json(body): Json<Value>) -> Response {
    let token = body
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if token.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "validation_error", "token is required");
    }
    let (status, value) = match app
        .client_request("POST", "/api/v1/client/token", Some(&json!({"token": token})))
        .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if status != 200 {
        return control_error(status, &value);
    }
    if !app.token_managed() {
        if let Err(e) = enroll::write_private(&app.data_dir.join(TENANT_TOKEN_FILE), token.as_bytes()) {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", format!("{e:#}"));
        }
    }
    match app.client_status().await {
        Ok(v) => Json(v).into_response(),
        Err(resp) => resp,
    }
}

async fn api_client_token_clear(State(app): State<Arc<V11App>>) -> Response {
    if app.token_managed() {
        return err_json(
            StatusCode::FORBIDDEN,
            "token_managed",
            "tenant token is managed by AIRHAND_TENANT_TOKEN",
        );
    }
    let (status, value) = match app
        .client_request("DELETE", "/api/v1/client/token", None)
        .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if status != 200 {
        return control_error(status, &value);
    }
    let _ = std::fs::remove_file(app.data_dir.join(TENANT_TOKEN_FILE));
    match app.client_status().await {
        Ok(v) => Json(v).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize, Default)]
struct TreeQuery {
    #[serde(default)]
    q: Option<String>,
}

async fn api_client_tree(State(app): State<Arc<V11App>>, Query(query): Query<TreeQuery>) -> Response {
    let path = match query.q.map(|q| q.trim().to_string()).filter(|q| !q.is_empty()) {
        Some(q) => format!("/api/v1/client/tree?q={}", url_encode(&q)),
        None => "/api/v1/client/tree".to_string(),
    };
    match app.client_request("GET", &path, None).await {
        Ok((200, v)) => Json(v).into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_client_targets(State(app): State<Arc<V11App>>) -> Response {
    match app.client_request("GET", "/api/v1/client/targets", None).await {
        Ok((200, v)) => Json(v).into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_client_report(State(app): State<Arc<V11App>>) -> Response {
    app.report_host().await;
    match app.client_status().await {
        Ok(v) => Json(v).into_response(),
        Err(resp) => resp,
    }
}

async fn api_agent_config(State(app): State<Arc<V11App>>) -> Response {
    match app.agent_request("GET", "/api/v1/agent/config", None).await {
        Ok((200, v)) => Json(v).into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_agent_conversations(State(app): State<Arc<V11App>>) -> Response {
    match app.agent_request("GET", "/api/v1/agent/conversations", None).await {
        Ok((200, v)) => Json(v).into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_agent_create_conversation(
    State(app): State<Arc<V11App>>,
    Json(body): Json<Value>,
) -> Response {
    match app.agent_request("POST", "/api/v1/agent/conversations", Some(&body)).await {
        Ok((200 | 201, v)) => Json(v).into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_agent_conversation(State(app): State<Arc<V11App>>, AxumPath(id): AxumPath<String>) -> Response {
    if !valid_id(&id) {
        return err_json(StatusCode::BAD_REQUEST, "validation_error", "invalid id");
    }
    match app
        .agent_request("GET", &format!("/api/v1/agent/conversations/{id}"), None)
        .await
    {
        Ok((200, v)) => Json(v).into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_agent_delete_conversation(
    State(app): State<Arc<V11App>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !valid_id(&id) {
        return err_json(StatusCode::BAD_REQUEST, "validation_error", "invalid id");
    }
    match app
        .agent_request("DELETE", &format!("/api/v1/agent/conversations/{id}"), None)
        .await
    {
        Ok((200 | 204, _)) => StatusCode::NO_CONTENT.into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_agent_action(
    State(app): State<Arc<V11App>>,
    AxumPath((id, kind)): AxumPath<(String, String)>,
) -> Response {
    if !valid_id(&id) || (kind != "confirm" && kind != "cancel") {
        return err_json(StatusCode::BAD_REQUEST, "validation_error", "invalid action");
    }
    match app
        .agent_request(
            "POST",
            &format!("/api/v1/agent/actions/{id}/{kind}"),
            Some(&json!({})),
        )
        .await
    {
        Ok((200, v)) => Json(v).into_response(),
        Ok((st, v)) => control_error(st, &v),
        Err(resp) => resp,
    }
}

async fn api_agent_send(
    State(app): State<Arc<V11App>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Response {
    if !valid_id(&id) {
        return err_json(StatusCode::BAD_REQUEST, "validation_error", "invalid id");
    }
    let Some((_, token)) = app.local_token() else {
        return err_json(
            StatusCode::UNAUTHORIZED,
            "token_required",
            "tenant token is required for AI Agent",
        );
    };
    let control = app.control.read().await.clone();
    let path = format!("/api/v1/agent/conversations/{id}/messages");
    let (status, content_type, incoming) = match control
        .request_stream("POST", &path, &[("x-airhand-token", &token)], Some(&body))
        .await
    {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_GATEWAY, "control_unreachable", e.to_string()),
    };
    if status != 200 {
        return err_json(
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            "control_error",
            format!("agent message request failed (HTTP {status})"),
        );
    }
    let stream = futures_util::stream::unfold((incoming, false), |(mut body, done)| async move {
        if done {
            return None;
        }
        loop {
            match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Some((Ok::<Bytes, std::io::Error>(data), (body, false)));
                    }
                }
                Some(Err(e)) => {
                    return Some((Err(std::io::Error::other(e.to_string())), (body, true)));
                }
                None => return None,
            }
        }
    });
    let mut res = Response::new(Body::from_stream(stream));
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("text/event-stream; charset=utf-8")),
    );
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    res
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
    let auth = match app.client_session_token().await {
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
            refresh.sync_token().await;
            refresh.report_host().await;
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
                short_code: None,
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
        assert!(valid_id("abc-123"));
        assert!(!valid_id("../etc"));
        assert_eq!(url_encode("a b"), "a%20b");
        assert!(decode_uuid("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b").is_some());
        assert!(decode_uuid("123").is_none());
    }
}
