use serde_json::Value;

/// 桌面会话（Task 9 完成完整实现；这里先给 `Peer` 一个可持有的类型）
pub struct DesktopSession;

impl DesktopSession {
    pub fn status_json(&self) -> Value {
        serde_json::json!({"open": true})
    }
}
