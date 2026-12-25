use crate::env::McpEnv;

pub mod terminal;

pub struct PeerManager {
    pub env: McpEnv,
}

impl PeerManager {
    pub fn new(env: &McpEnv) -> Self {
        Self {
            env: McpEnv {
                link: env.link.clone(),
                identity: env.identity.clone(),
                devices: env.devices.clone(),
                version: env.version.clone(),
                session_guard: env.session_guard,
            },
        }
    }
}
