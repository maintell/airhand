use std::sync::Arc;

use airhand_link::LinkConfig;
use airhand_link::console::SessionGuard;
use airhand_link::secure::Identity;

/// v11 可连接的一台设备（设备 UUID 来自控制面；不再有 6 位控制码/配对码/重连凭证）。
#[derive(Debug, Clone)]
pub struct McpDevice {
    pub device_id: String,
    pub display_name: String,
    pub os: String,
    pub online: bool,
}

impl McpDevice {
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
}

/// MCP 服务需要的客户端环境；由客户端或测试构造。
/// `link` 需已配置 v11 身份（`LinkConfig::with_auth` + 设备证书/CA），`devices` 是当前账号可连接的设备。
pub struct McpEnv {
    pub link: Arc<LinkConfig>,
    pub identity: Identity,
    pub devices: Vec<McpDevice>,
    pub version: String,
    pub session_guard: Option<fn() -> SessionGuard>,
    /// 用户令牌变化（登录/刷新/过期）：控制器断线重连时改用新令牌，已有会话不打断
    pub token_watch: Option<tokio::sync::watch::Receiver<Option<String>>>,
}

/// Agent 工具会话请求的 scope 集合（控制面策略取交集后实际授权）。
pub const AGENT_SCOPES: [&str; 6] = [
    "agent.screen",
    "agent.input",
    "agent.files",
    "agent.clipboard",
    "agent.terminal",
    "agent.exec",
];

pub fn agent_scopes() -> Vec<String> {
    AGENT_SCOPES.iter().map(|s| (*s).to_string()).collect()
}
