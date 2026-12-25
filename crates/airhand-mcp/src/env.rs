use std::sync::Arc;

use airhand_link::LinkConfig;
use airhand_link::console::SessionGuard;
use airhand_link::secure::Identity;
use airhand_proto::signal::ResumeToken;

/// 保存的一台设备（从客户端的 `devices::Device` 映射而来）
#[derive(Debug, Clone)]
pub struct McpDevice {
    pub server: String,
    pub code: String,
    pub alias: Option<String>,
    pub name: String,
    pub os: String,
    pub resume: Option<ResumeToken>,
    pub host_key: Option<String>,
}

impl McpDevice {
    pub fn display_name(&self) -> &str {
        self.alias.as_deref().filter(|s| !s.is_empty()).unwrap_or(&self.name)
    }
}

/// MCP 服务需要的客户端环境；由客户端或测试构造
pub struct McpEnv {
    pub link: Arc<LinkConfig>,
    pub identity: Identity,
    pub devices: Vec<McpDevice>,
    pub version: String,
    pub session_guard: Option<fn() -> SessionGuard>,
}
