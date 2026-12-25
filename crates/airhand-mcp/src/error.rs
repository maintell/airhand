use serde_json::{Value, json};

use airhand_link::Problem;
use airhand_proto::handshake::Refusal;
use airhand_proto::terminal::TermError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
}

impl ToolError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), hint: None }
    }
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_argument", message)
    }
    pub fn json(&self) -> Value {
        let mut v = json!({ "code": self.code, "message": self.message });
        if let Some(h) = &self.hint {
            v["hint"] = json!(h);
        }
        v
    }
    pub fn text(&self) -> String {
        self.json().to_string()
    }
}

pub type ToolResult<T> = Result<T, ToolError>;

/// `Problem`（`ControllerService::connect` 等返回的错误）→ 工具错误
pub fn map_problem(p: Problem) -> ToolError {
    match p {
        Problem::InvalidCode => ToolError::new("invalid_code", "the control code is not 6 digits"),
        Problem::NotConnected => ToolError::new("server_connecting", "the local controller is still connecting to the relay server")
            .hint("retry in a moment"),
        Problem::CodeNotFound => ToolError::new("host_offline", "the control code is unknown or the host is offline")
            .hint("check the code on the host's Home screen and that Airhand is running there"),
        Problem::RateLimited => ToolError::new("rate_limited", "too many attempts; wait a moment and retry"),
        Problem::HostBusy => ToolError::new("host_busy", "the host has too many sessions"),
        Problem::ServerUnreachable { detail } | Problem::ServerLost { detail } => {
            ToolError::new("server_unreachable", format!("can't reach the relay server: {detail}"))
                .hint("check the relay server address in Airhand Settings → Server")
        }
        Problem::HostOffline => ToolError::new("host_offline", "the host is offline")
            .hint("wait until the host comes online, then call airhand_peer_connect again"),
        Problem::PairingRequired => ToolError::new("pairing_required", "the host requires its pairing code")
            .hint("call airhand_peer_connect again with the 6-digit pairing code shown in Airhand on the host"),
        Problem::PairingFailed => ToolError::new("pairing_failed", "the pairing code is wrong")
            .hint("check the 6-digit pairing code shown in Airhand on the host"),
        Problem::PairingUnavailable => ToolError::new("pairing_failed", "the host isn't accepting pairing right now")
            .hint("the host paused pairing after too many attempts; ask the host user to refresh the pairing code"),
        Problem::HostKeyChanged => ToolError::new("host_key_changed", "the host's identity changed")
            .hint("the host was reinstalled or someone is impersonating it; ask the host user before pairing again"),
        Problem::TerminalUnavailable => ToolError::new("remote_terminal_disabled", "the host doesn't offer remote terminal")
            .hint("the host is a phone, or the host user turned off Settings → This device → Allow remote terminal"),
        Problem::HostEnded => ToolError::new("host_disconnected", "the host ended the session"),
        Problem::HostUnresponsive => ToolError::new("host_disconnected", "the host stopped responding"),
        Problem::Kicked => ToolError::new("host_disconnected", "the host user disconnected this controller")
            .hint("ask the host user to allow the connection again"),
        Problem::CodeChanged => ToolError::new("host_disconnected", "the host changed its control code")
            .hint("get the new control code from the host and call airhand_peer_connect again"),
        Problem::SessionEnded | Problem::NoSession => ToolError::new("session_ended", "the session has ended")
            .hint("call airhand_peer_connect again"),
        other => ToolError::new("internal_error", format!("{other:?}")),
    }
}

pub fn map_term_error(e: TermError, detail: Option<String>, term: u32) -> ToolError {
    let msg = match e {
        TermError::Unavailable => "the host can't open a terminal".to_string(),
        TermError::NoUser => "no user is signed in on the host".to_string(),
        TermError::TooMany => "too many terminals are open on the host".to_string(),
        TermError::Expired => "the terminal has expired".to_string(),
        TermError::SpawnFailed => match detail {
            Some(d) => format!("the host couldn't start the shell: {d}"),
            None => "the host couldn't start the shell".to_string(),
        },
        TermError::Unknown(_) => format!("the host returned an unknown terminal error for terminal {term}"),
    };
    let code = match e {
        TermError::Unavailable | TermError::NoUser | TermError::SpawnFailed => "remote_terminal_disabled",
        TermError::TooMany => "terminal_limit",
        TermError::Expired => "terminal_not_found",
        TermError::Unknown(_) => "internal_error",
    };
    let err = ToolError::new(code, msg);
    if matches!(e, TermError::NoUser) {
        err.hint("remote terminal needs a signed-in desktop user on the host")
    } else if matches!(e, TermError::Unavailable) {
        err.hint("check that the host allows remote terminal in Settings → This device")
    } else {
        err
    }
}

/// `SessionMode` 握手里的拒绝（目前只用于把 TerminalUnavailable 的细节留下来）
pub fn map_refusal(r: Refusal) -> ToolError {
    match r {
        Refusal::TerminalUnavailable => map_problem(Problem::TerminalUnavailable),
        other => ToolError::new("connection_refused", format!("the host refused the session: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_error_json_has_stable_shape() {
        let e = ToolError::new("pairing_required", "the host needs a pairing code")
            .hint("call airhand_peer_connect with pairing");
        assert_eq!(
            e.json(),
            serde_json::json!({
                "code": "pairing_required",
                "message": "the host needs a pairing code",
                "hint": "call airhand_peer_connect with pairing"
            })
        );
        let bare = ToolError::invalid("bad argument");
        assert_eq!(bare.json(), serde_json::json!({"code": "invalid_argument", "message": "bad argument"}));
    }
}
