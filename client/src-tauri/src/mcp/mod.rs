//! 桌面客户端的本地 MCP：环境组装、`airhand mcp`（stdio）入口，以及应用内 loopback HTTP 运行时。

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, RwLock};

use airhand_link::Problem;
use airhand_mcp::McpEnv;
use serde::Serialize;
use tauri::Manager;
use tokio::sync::watch;

/// 组装 MCP 环境；返回的新控制端密钥（如果有）由调用方按既有方式保存。
///
/// v11：可连接设备（UUID）来自控制面 `/api/v1/device/targets`，需要通过控制面登录拿到 UserToken；
/// 桌面端尚未接入 v11 控制面登录前先返回空列表（迁移计划见 M5）。
pub fn build_env() -> (McpEnv, Option<String>) {
    let link = crate::config::link_for_controller();
    let (identity, new_key) = crate::config::controller_identity();
    let env = McpEnv {
        link,
        identity,
        devices: crate::device::mcp_devices(),
        version: crate::config::VERSION.to_string(),
        session_guard: crate::console::session_guard(),
        token_watch: Some(crate::device::watch_auth()),
    };
    (env, new_key)
}

/// 登录/设备/目标设备变化后重建应用内的 MCP HTTP 服务（未启用或未运行时什么也不做）。
/// `airhand mcp`（stdio）每次启动会重新读取配置和令牌。
pub async fn refresh_runtime(app: tauri::AppHandle) {
    let cfg = crate::config::mcp_settings();
    if !cfg.enabled {
        return;
    }
    let state = app.state::<crate::AppState>();
    if state.mcp.inner.lock().unwrap().server.is_none() {
        return;
    }
    let Some(token) = cfg.token else {
        return;
    };
    state.mcp.stop();
    match start_http(app.clone(), cfg.port, token).await {
        Ok(running) => {
            let mut inner = state.mcp.inner.lock().unwrap();
            inner.server = Some(running);
            inner.error = None;
        }
        Err(e) => {
            let mut inner = state.mcp.inner.lock().unwrap();
            inner.server = None;
            inner.error = Some(e);
        }
    }
}

/// 把新生成的控制端密钥存进 config.toml（Windows 全用户安装走服务管道）
pub fn save_new_controller_key(app: &tauri::AppHandle, key: String) {
    let state = app.state::<crate::AppState>();
    let sv = state.services.lock().unwrap();
    crate::save_controller_key(&sv, key);
}

/// `airhand mcp`：stdio 服务，返回进程退出码
pub fn cli_stdio() -> i32 {
    let cfg = crate::config::mcp_settings();
    if !cfg.enabled {
        eprintln!("airhand mcp: local MCP is disabled. Enable it in Airhand Settings → General → Local MCP.");
        return 1;
    }
    let (env, new_key) = build_env();
    if let Some(key) = new_key
        && let Err(e) = crate::config::save_controller_key(&key)
    {
        eprintln!("airhand mcp: can't save the controller identity ({e:#}); pairing may repeat after restarts");
    }
    // stdio 是独立进程：桌面端续期后会把新令牌加密写入 config.toml，这里定期重新读取并解封
    std::thread::spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(15));
        crate::device::reload_auth_from_config();
    });
    airhand_mcp::run_stdio(env)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpStatus {
    pub enabled: bool,
    pub running: bool,
    pub port: u16,
    pub url: Option<String>,
    pub token: Option<String>,
    pub error: Option<String>,
    pub stdio_command: String,
}

struct Running {
    url: String,
    shutdown: watch::Sender<bool>,
    token: Arc<RwLock<String>>,
    server: Arc<airhand_mcp::server::McpServer>,
}

#[derive(Default)]
pub struct McpRuntime {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    server: Option<Running>,
    error: Option<String>,
}

fn stdio_command_for(exe: &std::path::Path) -> String {
    let s = exe.display().to_string();
    if s.contains(' ') { format!("\"{s}\" mcp") } else { format!("{s} mcp") }
}

fn current_stdio_command() -> String {
    std::env::current_exe().map(|p| stdio_command_for(&p)).unwrap_or_else(|_| "airhand mcp".into())
}

/// 写配置：Windows 全用户安装时经服务管道，否则直接写
async fn persist(app: &tauri::AppHandle, enabled: bool, sealed_token: Option<String>) -> Result<(), String> {
    let state = app.state::<crate::AppState>();
    #[cfg(windows)]
    if state.service_mode {
        return state
            .send_to_service(crate::winsvc::ipc::ToAgent::SetMcp { enabled, token: sealed_token })
            .map_err(|e| format!("{e:?}"));
    }
    let _ = &state;
    tauri::async_runtime::spawn_blocking(move || crate::config::save_mcp(enabled, sealed_token.as_deref()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{e:#}"))
}

impl McpRuntime {
    pub fn status(&self, exe_cmd: String) -> McpStatus {
        let cfg = crate::config::mcp_settings();
        let inner = self.inner.lock().unwrap();
        McpStatus {
            enabled: cfg.enabled,
            running: inner.server.is_some(),
            port: cfg.port,
            url: inner
                .server
                .as_ref()
                .map(|s| s.url.clone())
                .or_else(|| if cfg.enabled { Some(format!("http://127.0.0.1:{}/mcp", cfg.port)) } else { None }),
            token: cfg.token,
            error: inner.error.clone(),
            stdio_command: exe_cmd,
        }
    }

    fn stop(&self) {
        if let Some(r) = self.inner.lock().unwrap().server.take() {
            r.server.peers.disconnect_all();
            let _ = r.shutdown.send(true);
        }
    }
}

async fn start_http(app: tauri::AppHandle, port: u16, token: String) -> Result<Running, String> {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|e| format!("can't listen on 127.0.0.1:{port}: {e}"))?;
    let (env, new_key) = build_env();
    let server = airhand_mcp::server::McpServer::new(env);
    let token = Arc::new(RwLock::new(token));
    let (shutdown, rx) = watch::channel(false);
    let token_for_task = token.clone();
    let server_for_task = server.clone();
    tokio::spawn(async move {
        airhand_mcp::transport::http::serve(listener, server_for_task, token_for_task, rx).await;
    });
    if let Some(key) = new_key {
        save_new_controller_key(&app, key);
    }
    Ok(Running { url: format!("http://127.0.0.1:{port}/mcp"), shutdown, token, server })
}

pub async fn set_enabled(app: tauri::AppHandle, on: bool) -> Result<McpStatus, String> {
    let state = app.state::<crate::AppState>();
    let exe_cmd = current_stdio_command();
    if !on {
        state.mcp.stop();
        persist(&app, false, None).await?;
        return Ok(state.mcp.status(exe_cmd));
    }
    let cfg = crate::config::mcp_settings();
    let (token_hex, sealed) = match &cfg.token {
        Some(t) => (t.clone(), None),
        None => {
            let token: [u8; 32] = rand::random();
            let sealed = crate::config::seal_mcp_token(&token).map_err(|e| format!("{e:#}"))?;
            (crate::config::hex_token(&token), Some(sealed))
        }
    };
    persist(&app, true, sealed).await?;
    state.mcp.stop();
    match start_http(app.clone(), cfg.port, token_hex).await {
        Ok(running) => {
            let mut inner = state.mcp.inner.lock().unwrap();
            inner.server = Some(running);
            inner.error = None;
        }
        Err(e) => {
            let mut inner = state.mcp.inner.lock().unwrap();
            inner.server = None;
            inner.error = Some(e);
        }
    }
    Ok(state.mcp.status(exe_cmd))
}

pub async fn reset_token(app: tauri::AppHandle) -> Result<McpStatus, String> {
    let state = app.state::<crate::AppState>();
    let exe_cmd = current_stdio_command();
    let cfg = crate::config::mcp_settings();
    let token: [u8; 32] = rand::random();
    let sealed = crate::config::seal_mcp_token(&token).map_err(|e| format!("{e:#}"))?;
    let plain = crate::config::hex_token(&token);
    persist(&app, cfg.enabled, Some(sealed)).await?;
    {
        let inner = state.mcp.inner.lock().unwrap();
        if let Some(r) = &inner.server {
            *r.token.write().unwrap() = plain;
        }
    }
    Ok(state.mcp.status(exe_cmd))
}

pub fn auto_start(app: &tauri::AppHandle) {
    let cfg = crate::config::mcp_settings();
    if !cfg.enabled {
        return;
    }
    let Some(token) = cfg.token else {
        let state = app.state::<crate::AppState>();
        state.mcp.inner.lock().unwrap().error =
            Some("the MCP token is missing; toggle Local MCP off and on to recreate it".into());
        return;
    };
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<crate::AppState>();
        match start_http(app.clone(), cfg.port, token).await {
            Ok(running) => {
                let mut inner = state.mcp.inner.lock().unwrap();
                inner.server = Some(running);
                inner.error = None;
            }
            Err(e) => {
                let mut inner = state.mcp.inner.lock().unwrap();
                inner.server = None;
                inner.error = Some(e);
            }
        }
    });
}

#[tauri::command]
pub async fn mcp_status(state: tauri::State<'_, crate::AppState>) -> Result<McpStatus, Problem> {
    Ok(state.mcp.status(current_stdio_command()))
}

#[tauri::command]
pub async fn mcp_set_enabled(app: tauri::AppHandle, on: bool) -> Result<McpStatus, Problem> {
    set_enabled(app, on).await.map_err(Problem::failed)
}

#[tauri::command]
pub async fn mcp_reset_token(app: tauri::AppHandle) -> Result<McpStatus, Problem> {
    reset_token(app).await.map_err(Problem::failed)
}

#[cfg(test)]
mod e2e;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_command_quotes_paths_with_spaces() {
        assert_eq!(
            stdio_command_for(std::path::Path::new("C:\\Program Files\\Airhand\\airhand.exe")),
            "\"C:\\Program Files\\Airhand\\airhand.exe\" mcp"
        );
        assert_eq!(stdio_command_for(std::path::Path::new("/usr/bin/airhand")), "/usr/bin/airhand mcp");
    }
}
