# Airhand 客户端本地 MCP 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在桌面客户端里加入本机 MCP 服务：`airhand mcp`（stdio）和应用内 loopback HTTP 两个入口，共用 22 个 `airhand_*` 工具，让 Agent 控制已连接的对端（终端/exec、截图、键鼠、剪贴板、文件）。

**Architecture:** 新 crate `crates/airhand-mcp` 承载协议、工具注册表、`PeerManager` 和两种传输；它只依赖 `airhand-link` / `airhand-proto`，经现有 `ControllerService` 连接被控端（终端会话 + 按需桌面会话）。`client/src-tauri` 负责 `[mcp]` 配置、控制端身份/设备适配、`airhand mcp` 入口分流、应用内 HTTP 生命周期；React 设置页提供开关与信息展示。

**Tech Stack:** Rust 2024、tokio、serde_json、hyper 1（http1）、http-body-util、hyper-util、openh264、png、base64、toml_edit、Tauri 2、React/TypeScript。

**设计文档：** `docs/superpowers/specs/2026-12-25-client-mcp-design.md`

## Global Constraints

- 不改 `crates/airhand-proto`、`crates/airhand-link`、`server/`、`web/`；不改线上协议、`SESSION_VERSION`、`SIGNAL_VERSION`。所有操作走现有 `ControllerService` / `Command` / `TermRequest`。
- MCP 版本：现代 `2026-07-28`（无状态、`server/discover`、`resultType: "complete"`、HTTP 头 `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` 校验）与 legacy `2025-11-25`、`2025-06-18`（`initialize` 握手）；`capabilities` 只有 `tools`；不实现 resources/prompts/logging/SSE/progress。
- HTTP：只绑 `127.0.0.1`，默认端口 `47531`（config `[mcp] port`）；只接受 `POST /mcp`，`GET`/`DELETE` → 405；响应 `application/json` 单对象；body 上限 16 MiB；所有请求要 `Authorization: Bearer <64 位十六进制令牌>`（常量时间比较）；任何带 `Origin` 的请求 403；`Host` 只允许 `127.0.0.1:<port>` 或 `localhost:<port>`。
- stdio：单行 JSON（行内无换行），stdout 只写协议，日志全部 stderr；`airhand mcp` 在单实例检查之前分流，不启动 Tauri/被控端。
- 开关：`config.toml` 的 `[mcp] enabled` 默认 `false`，是 stdio 与 HTTP 的总开关；`token` 用 `config::secret::Kind::McpToken` 密封（Windows 当前用户 DPAPI，macOS/Linux 依赖 0600）。
- 22 个工具名固定为 `airhand_*`（见 Task 12 表）；`tools/list` 顺序固定；`peer` 句柄是 32 个十六进制字符（128 位随机数）；工具失败用 `isError: true` + `{"code","message","hint"?}`。
- 界面文案中英文同时补齐（`client/src/locales/zh.ts`、`en.ts`）；日志和内部错误英文。
- 每个任务按 TDD：先写失败测试 → 跑失败 → 最小实现 → 跑通过 → 提交。提交信息用 `feat(client): ...` / `test(client): ...` 等（不新增 scope）。
- 测试命令：`cargo test -p airhand-mcp`（新 crate）、`cargo test -p airhand-mcp --test http`（集成测试时）、`cargo test --lib`（在 `client/src-tauri/`）、`npm test`（在 `client/`）。

---

## 文件结构

| 文件 | 职责 |
|---|---|
| `crates/airhand-mcp/Cargo.toml` | 新 crate；路径依赖 `../airhand-proto`、`../airhand-link` |
| `crates/airhand-mcp/src/lib.rs` | 模块导出；`run_stdio(env) -> i32` |
| `crates/airhand-mcp/src/env.rs` | `McpEnv`、`McpDevice` |
| `crates/airhand-mcp/src/error.rs` | `ToolError`、错误码、Problem/TermError 映射 |
| `crates/airhand-mcp/src/args.rs` | `Args`：JSON 参数类型校验 |
| `crates/airhand-mcp/src/cancel.rs` | `Cancel`：取消信号 |
| `crates/airhand-mcp/src/protocol.rs` | JSON-RPC / MCP 版本判定、头校验、错误码、信封 |
| `crates/airhand-mcp/src/server.rs` | `McpServer`：分发、`tools/list`、`tools/call` |
| `crates/airhand-mcp/src/transport/stdio.rs` | stdio 传输（行协议、并发、取消） |
| `crates/airhand-mcp/src/transport/http.rs` | Streamable HTTP 子集（鉴权、Host/Origin、头校验、状态码） |
| `crates/airhand-mcp/src/peer/mod.rs` | `PeerManager`、`Peer`、设备解析、句柄、空闲回收 |
| `crates/airhand-mcp/src/peer/terminal.rs` | `TerminalSession`（`SessionUi`）+ `TerminalState` 缓冲/等待/ack |
| `crates/airhand-mcp/src/peer/exec.rs` | shell 探测、哨兵脚本、ANSI 清理、`ExecResult`、`Accum` |
| `crates/airhand-mcp/src/peer/desktop.rs` | `DesktopSession`（`SessionUi`）：Hello/Displays/Encoder、关键帧等待、截图、输入、剪贴板 |
| `crates/airhand-mcp/src/peer/decode.rs` | `decode_h264_keyframe`、`downscale_rgb`、`encode_png_rgb` |
| `crates/airhand-mcp/src/peer/keys.rs` | 组合键解析、W3C `KeyboardEvent.code` 映射 |
| `crates/airhand-mcp/src/peer/files.rs` | 文件读写的 shell 脚本生成（PowerShell / POSIX 引号、base64 分块）、结果解析 |
| `crates/airhand-mcp/src/tools/mod.rs` | `ToolDef`、`ToolOutput`、schema 辅助、`registry()` |
| `crates/airhand-mcp/src/tools/{peer,terminal,screen,input,clipboard,files}.rs` | 各工具 handler 与 schema |
| `client/src-tauri/Cargo.toml` | 增加 `airhand-mcp` 依赖 |
| `client/src-tauri/src/config.rs` | `[mcp]` 读取/写入、`McpToken` secret、`McpConfig` |
| `client/src-tauri/src/mcp/mod.rs` | `McpRuntime`、`build_env`、HTTP 启停、Tauri 命令 |
| `client/src-tauri/src/lib.rs` | `mcp` 模块、`AppState.mcp`、`airhand mcp` 分流、启动时自动启用、invoke_handler |
| `client/src-tauri/src/winsvc/ipc.rs` | `ToAgent::SetMcp` 及处理、离线队列 |
| `client/src/lib/api.ts`、`client/src/lib/backend/tauri.ts` | `McpStatus` / `McpApi` 接口与实现 |
| `client/src/components/SettingsView.tsx` | `设置 → 通用` 的“本地 MCP”分组 |
| `client/src/locales/zh.ts`、`en.ts` | 新文案（中英齐全） |
| `docs/usage.zh-CN.md`、`docs/usage.md` | 使用说明 + Agent 配置示例 |
| `client/src-tauri/src/mcp/e2e.rs`（`#[cfg(test)]`） | 真实中转 + 被控端的 MCP e2e 测试 |

---

### Task 1: 新建 `crates/airhand-mcp` 骨架（错误、参数、取消、环境）

**Files:**
- Create: `crates/airhand-mcp/Cargo.toml`, `crates/airhand-mcp/src/lib.rs`, `src/env.rs`, `src/error.rs`, `src/args.rs`, `src/cancel.rs`
- Modify: `Cargo.toml`（根 workspace members）

**Interfaces:**
- Consumes: 无（只用现有依赖）
- Produces: `McpEnv`, `McpDevice`, `ToolError`, `ToolResult<T>`, `Args`, `Cancel`

- [ ] **Step 1: 写失败测试（`error.rs`、`args.rs`、`cancel.rs` 的 `#[cfg(test)] mod tests`）**

```rust
// src/error.rs 末尾
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tool_error_json_has_stable_shape() {
        let e = ToolError::new("pairing_required", "the host needs a pairing code").hint("call airhand_peer_connect with pairing");
        assert_eq!(e.json(), serde_json::json!({
            "code": "pairing_required",
            "message": "the host needs a pairing code",
            "hint": "call airhand_peer_connect with pairing"
        }));
        let bare = ToolError::invalid("bad argument");
        assert_eq!(bare.json(), serde_json::json!({"code": "invalid_argument", "message": "bad argument"}));
    }
}
```

```rust
// src/args.rs 末尾
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn args_check_types_and_defaults() {
        let a = Args::new(json!({"code": "123456", "timeout_ms": 1500, "wait": true})).unwrap();
        assert_eq!(a.str("code").unwrap(), "123456");
        assert_eq!(a.u64_or("timeout_ms", 30000).unwrap(), 1500);
        assert_eq!(a.u64_or("missing", 30000).unwrap(), 30000);
        assert!(a.bool_or("wait", false).unwrap());
        assert_eq!(a.str("missing").unwrap_err().code, "invalid_argument");
        assert!(Args::new(json!([1, 2])).is_err());
    }
}
```

```rust
// src/cancel.rs 末尾
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancel_wakes_waiters() {
        let c = Cancel::new();
        let c2 = c.clone();
        let wait = tokio::spawn(async move { c2.cancelled().await; });
        c.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), wait).await.unwrap().unwrap();
        assert!(c.is_cancelled());
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp`
Expected: FAIL（crate 还不存在）/ 编译失败

- [ ] **Step 3: 写根 `Cargo.toml` 与 crate 文件**

根 `Cargo.toml` 的 `members` 改为：

```toml
members = ["crates/airhand-proto", "crates/airhand-link", "crates/airhand-mobile", "crates/airhand-mcp", "server"]
```

`crates/airhand-mcp/Cargo.toml`：

```toml
[package]
name = "airhand-mcp"
description = "Local MCP server for the Airhand desktop client: control a paired peer over the existing controller sessions"
version = "0.5.8"
edition = "2024"
license = "MIT"

[dependencies]
airhand-proto = { path = "../airhand-proto" }
airhand-link = { path = "../airhand-link" }
tokio = { version = "1", features = ["rt", "rt-multi-thread", "macros", "sync", "time", "net", "io-util", "io-std"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
bytes = "1"
base64 = "0.23"
rand = "0.9"
tracing = "0.1"
openh264 = "0.9"
png = "0.18"
hyper = { version = "1", features = ["server", "http1"] }
hyper-util = { version = "0.1", features = ["tokio"] }
http-body-util = "0.1"
```

`src/error.rs`：

```rust
use serde_json::{Value, json};

use airhand_link::Problem;
use airhand_proto::session::Refusal;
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
```

`src/args.rs`：

```rust
use serde_json::Value;

use crate::error::{ToolError, ToolResult};

#[derive(Clone, Debug)]
pub struct Args(Value);

impl Args {
    pub fn new(v: Value) -> ToolResult<Self> {
        if v.is_null() {
            return Ok(Self(serde_json::json!({})));
        }
        if v.is_object() {
            Ok(Self(v))
        } else {
            Err(ToolError::invalid("arguments must be a JSON object"))
        }
    }
    fn get(&self, key: &str) -> Option<&Value> {
        self.0.get(key).filter(|v| !v.is_null())
    }
    pub fn str(&self, key: &str) -> ToolResult<&str> {
        self.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::invalid(format!("missing or invalid string argument `{key}`")))
    }
    pub fn opt_str(&self, key: &str) -> ToolResult<Option<&str>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v
                .as_str()
                .map(Some)
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a string"))),
        }
    }
    pub fn f64(&self, key: &str) -> ToolResult<f64> {
        self.get(key)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .ok_or_else(|| ToolError::invalid(format!("missing or invalid number argument `{key}`")))
    }
    pub fn u64_or(&self, key: &str, default: u64) -> ToolResult<u64> {
        match self.get(key) {
            None => Ok(default),
            Some(v) => v
                .as_u64()
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a non-negative integer"))),
        }
    }
    pub fn u32_or(&self, key: &str, default: u32) -> ToolResult<u32> {
        let v = self.u64_or(key, u64::from(default))?;
        u32::try_from(v).map_err(|_| ToolError::invalid(format!("`{key}` is too large")))
    }
    pub fn opt_u32(&self, key: &str) -> ToolResult<Option<u32>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a non-negative integer"))),
        }
    }
    pub fn bool_or(&self, key: &str, default: bool) -> ToolResult<bool> {
        match self.get(key) {
            None => Ok(default),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| ToolError::invalid(format!("`{key}` must be a boolean"))),
        }
    }
    pub fn raw(&self) -> &Value {
        &self.0
    }
}
```

`src/cancel.rs`：

```rust
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

#[derive(Clone, Default)]
pub struct Cancel(Arc<Inner>);

#[derive(Default)]
struct Inner {
    flag: AtomicBool,
    notify: Notify,
}

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        if !self.0.flag.swap(true, Ordering::SeqCst) {
            self.0.notify.notify_waiters();
        }
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }
    pub async fn cancelled(&self) {
        loop {
            let notified = self.0.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}
```

`src/env.rs`：

```rust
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
```

`src/lib.rs`：

```rust
pub mod args;
pub mod cancel;
pub mod env;
pub mod error;

pub use env::{McpDevice, McpEnv};
pub use error::{ToolError, ToolResult};
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp`
Expected: PASS（3 组测试通过；未用到的 `map_refusal` 等由后续任务使用，可先加 `#[allow(dead_code)]` 或等 Task 3 接上）

- [ ] **Step 5: 提交**

```powershell
git add Cargo.toml Cargo.lock crates/airhand-mcp
git commit -m "feat(client): scaffold airhand-mcp crate"
```

---

### Task 2: 协议层（JSON-RPC、双时代版本判定、头校验、错误码与信封）

**Files:**
- Create: `crates/airhand-mcp/src/protocol.rs`
- Modify: `crates/airhand-mcp/src/lib.rs`（`pub mod protocol;`）

**Interfaces:**
- Produces:
  - `const MODERN_VERSION`, `LEGACY_VERSIONS`, `SUPPORTED_VERSIONS`, `META_VERSION`, `META_SERVER_INFO`
  - `enum Era { Modern, Legacy }`
  - `struct RpcError { code, message, data }` + 构造器（`parse_error`, `invalid_request`, `method_not_found`, `invalid_params`, `header_mismatch`, `unsupported_version`）
  - `enum Kind<'a> { Request { id, method, params }, Notification { method, params } }` + `classify(&Value)`
  - `fn stdio_era(&Value) -> Result<Era, RpcError>`
  - `fn detect_era(method, header_version: Option<&str>, body_version: Option<&str>) -> Result<Era, RpcError>`
  - `fn validate_modern_headers(get: impl Fn(&str) -> Option<&str>, method: &str, params: &Value) -> Result<(), RpcError>`（`get` 不区分大小写由调用方保证）
  - `fn decode_header_name(raw: &str) -> Option<String>`（`=?base64?...?=` 哨兵）
  - `fn response(id: &Value, outcome: Result<Value, RpcError>) -> Value`、`fn error_response(id: Option<&Value>, err: &RpcError) -> Value`
  - `fn initialize_result(requested: Option<&str>, version: &str) -> Value`、`fn add_complete(result: &mut Value, version: &str)`

- [ ] **Step 1: 写测试**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn era_detection_covers_modern_legacy_and_unknown() {
        assert_eq!(stdio_era(&json!({"method": "initialize"})).unwrap(), Era::Legacy);
        assert_eq!(stdio_era(&json!({"method": "server/discover"})).unwrap(), Era::Modern);
        assert_eq!(stdio_era(&json!({"method": "tools/list"})).unwrap(), Era::Legacy);
        assert_eq!(stdio_era(&json!({"method": "tools/list", "params": {"_meta": {META_VERSION: MODERN_VERSION}}})).unwrap(), Era::Modern);
        let err = stdio_era(&json!({"method": "tools/list", "params": {"_meta": {META_VERSION: "1999-01-01"}}})).unwrap_err();
        assert_eq!(err.code, -32022);
        assert_eq!(err.data.unwrap()["supported"], json!(SUPPORTED_VERSIONS));
    }

    #[test]
    fn modern_headers_must_match_body() {
        let params = json!({"_meta": {META_VERSION: MODERN_VERSION}, "name": "airhand_exec"});
        let headers = |v: &str| move |k: &str| match (k, v) {
            ("mcp-protocol-version", "2026-07-28") => Some("2026-07-28"),
            ("mcp-method", "2026-07-28") => Some("tools/call"),
            ("mcp-name", "2026-07-28") => Some("airhand_exec"),
            ("mcp-protocol-version", "legacy") => Some("2025-06-18"),
            _ => None,
        };
        assert!(validate_modern_headers(headers("2026-07-28"), "tools/call", &params).is_ok());
        let wrong = validate_modern_headers(headers("legacy"), "tools/call", &params).unwrap_err();
        assert_eq!(wrong.code, -32020);
        let no_name = validate_modern_headers(headers("2026-07-28"), "tools/call", &json!({"_meta": {META_VERSION: MODERN_VERSION}, "name": "x"})).unwrap_err();
        assert_eq!(no_name.code, -32020);
    }

    #[test]
    fn base64_header_name_sentinel_decodes() {
        // "exec" 的 base64 是 "ZXhlYw=="；含非 ASCII 的名字才需要哨兵，这里直接验证格式
        let raw = format!("=?base64?{}?=", base64::engine::general_purpose::STANDARD.encode("工具"));
        assert_eq!(decode_header_name(&raw).unwrap(), "工具");
        assert_eq!(decode_header_name("airhand_exec").unwrap(), "airhand_exec");
        assert!(decode_header_name("=?base64?@@" ).is_none());
    }

    #[test]
    fn initialize_echoes_supported_legacy_version() {
        let v = initialize_result(Some("2025-06-18"), "0.5.8");
        assert_eq!(v["protocolVersion"], "2025-06-18");
        assert_eq!(v["capabilities"], json!({"tools": {}}));
        assert_eq!(v["serverInfo"], json!({"name": "airhand", "version": "0.5.8"}));
        assert_eq!(initialize_result(Some("2024-11-05"), "0.5.8")["protocolVersion"], "2025-11-25");
    }

    #[test]
    fn complete_result_adds_type_and_server_info() {
        let mut r = json!({"tools": []});
        add_complete(&mut r, "0.5.8");
        assert_eq!(r["resultType"], "complete");
        assert_eq!(r["_meta"][META_SERVER_INFO], json!({"name": "airhand", "version": "0.5.8"}));
    }
}
```

- [ ] **Step 2: 运行测试确认编译失败**

Run: `cargo test -p airhand-mcp protocol`
Expected: FAIL（`protocol` 模块不存在）

- [ ] **Step 3: 实现 `protocol.rs`**

```rust
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

pub const MODERN_VERSION: &str = "2026-07-28";
pub const LEGACY_VERSIONS: [&str; 2] = ["2025-11-25", "2025-06-18"];
pub const SUPPORTED_VERSIONS: [&str; 3] = [MODERN_VERSION, "2025-11-25", "2025-06-18"];
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CLIENT_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const HEADER_MISMATCH: i64 = -32020;
pub const UNSUPPORTED_VERSION: i64 = -32022;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    Modern,
    Legacy,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
    pub fn parse_error(detail: impl std::fmt::Display) -> Self {
        Self::new(-32700, format!("Parse error: {detail}"))
    }
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(-32600, message)
    }
    pub fn method_not_found(method: &str) -> Self {
        Self::new(-32601, format!("Method not found: {method}"))
    }
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
    pub fn header_mismatch(message: impl Into<String>) -> Self {
        Self::new(HEADER_MISMATCH, message)
    }
    pub fn unsupported_version(requested: &str) -> Self {
        Self::new(UNSUPPORTED_VERSION, format!("Unsupported protocol version: {requested}"))
            .with_data(json!({"supported": SUPPORTED_VERSIONS, "requested": requested}))
    }
    pub fn to_json(&self) -> Value {
        let mut e = json!({"code": self.code, "message": self.message});
        if let Some(d) = &self.data {
            e["data"] = d.clone();
        }
        e
    }
}

pub enum Kind<'a> {
    Request { id: &'a Value, method: &'a str, params: &'a Value },
    Notification { method: &'a str, params: &'a Value },
}

/// params 归一化：缺失或 null 当作空对象 `{}` 的借用比较由调用方用 `Option`
pub fn params_of(v: &Value) -> &Value {
    static EMPTY: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    v.get("params").filter(|p| !p.is_null()).unwrap_or_else(|| EMPTY.get_or_init(|| json!({})))
}

pub fn classify(v: &Value) -> Result<Kind<'_>, RpcError> {
    let Some(obj) = v.as_object() else {
        return Err(RpcError::invalid_request("a JSON-RPC message must be an object"));
    };
    if obj.get("jsonrpc") != Some(&json!("2.0")) {
        return Err(RpcError::invalid_request("jsonrpc must be \"2.0\""));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err(RpcError::invalid_request("a client message must have a method"));
    };
    let params = params_of(v);
    if let Some(id) = obj.get("id") {
        Ok(Kind::Request { id, method, params })
    } else {
        Ok(Kind::Notification { method, params })
    }
}

pub fn body_version(params: &Value) -> Option<&str> {
    params.get("_meta").and_then(|m| m.get(META_VERSION)).and_then(Value::as_str)
}

/// stdio：没有 HTTP 头，每请求按方法和 `_meta` 判定
pub fn stdio_era(v: &Value) -> Result<Era, RpcError> {
    let method = v.get("method").and_then(Value::as_str).unwrap_or("");
    detect_era(method, None, body_version(params_of(v)))
}

pub fn detect_era(method: &str, header_version: Option<&str>, body_version: Option<&str>) -> Result<Era, RpcError> {
    if method == "initialize" {
        return Ok(Era::Legacy);
    }
    if method == "server/discover" {
        return Ok(Era::Modern);
    }
    if let Some(h) = header_version && !SUPPORTED_VERSIONS.contains(&h) {
        return Err(RpcError::unsupported_version(h));
    }
    if let Some(b) = body_version && !SUPPORTED_VERSIONS.contains(&b) {
        return Err(RpcError::unsupported_version(b));
    }
    if header_version == Some(MODERN_VERSION) || body_version == Some(MODERN_VERSION) {
        return Ok(Era::Modern);
    }
    Ok(Era::Legacy)
}

pub fn decode_header_name(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Some(inner) = raw.strip_prefix("=?base64?").and_then(|s| s.strip_suffix("?=")) {
        let bytes = STANDARD.decode(inner).ok()?;
        return String::from_utf8(bytes).ok();
    }
    // HTTP 头值不允许控制字符
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(raw.to_string())
}

/// `get(name)` 用不区分大小写的头名查找，值需已解码为 UTF-8
pub fn validate_modern_headers<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
    method: &str,
    params: &Value,
) -> Result<(), RpcError> {
    let hv = get("mcp-protocol-version");
    let bv = body_version(params);
    if hv != Some(MODERN_VERSION) || bv != Some(MODERN_VERSION) {
        return Err(RpcError::header_mismatch(format!(
            "MCP-Protocol-Version header {:?} does not match body protocolVersion {:?}",
            hv, bv
        )));
    }
    if get("mcp-method") != Some(method) {
        return Err(RpcError::header_mismatch(format!(
            "Mcp-Method header {:?} does not match method {method:?}",
            get("mcp-method")
        )));
    }
    if method == "tools/call" {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let Some(hn) = get("mcp-name").and_then(decode_header_name) else {
            return Err(RpcError::header_mismatch("Mcp-Name header is missing or malformed"));
        };
        if hn != name {
            return Err(RpcError::header_mismatch(format!(
                "Mcp-Name header {hn:?} does not match tool name {name:?}"
            )));
        }
    }
    Ok(())
}

pub fn response(id: &Value, outcome: Result<Value, RpcError>) -> Value {
    match outcome {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(err) => json!({"jsonrpc": "2.0", "id": id, "error": err.to_json()}),
    }
}

pub fn error_response(id: Option<&Value>, err: &RpcError) -> Value {
    json!({"jsonrpc": "2.0", "id": id.cloned().unwrap_or(Value::Null), "error": err.to_json()})
}

pub fn initialize_result(requested: Option<&str>, version: &str) -> Value {
    let chosen = requested.filter(|v| LEGACY_VERSIONS.contains(v)).unwrap_or("2025-11-25");
    json!({
        "protocolVersion": chosen,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "airhand", "version": version }
    })
}

pub fn add_complete(result: &mut Value, version: &str) {
    result["resultType"] = json!("complete");
    result["_meta"] = json!({ META_SERVER_INFO: { "name": "airhand", "version": version } });
}

pub fn add_complete_if_modern(result: &mut Value, era: Era, version: &str) {
    if era == Era::Modern {
        add_complete(result, version);
    }
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp protocol`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/protocol.rs crates/airhand-mcp/src/lib.rs
git commit -m "feat(client): add MCP protocol version and header validation"
```

---

### Task 3: `McpServer` 分发与工具注册表

**Files:**
- Create: `crates/airhand-mcp/src/tools/mod.rs`, `src/server.rs`
- Modify: `src/lib.rs`（`pub mod tools; pub mod server;`）
- Note: `PeerManager` 在 Task 6 之前用一个最小占位类型（只含 `McpEnv`）放在 `src/peer/mod.rs`；Task 6 替换为完整实现，接口不变。

**Interfaces:**
- Produces:
  - `ToolOutput { Json(Value), Image { meta: Value, png: Vec<u8> } }`，`content() -> Value`
  - `ToolDef { name, title, description, read_only, destructive, open_world, schema, handler }` + `descriptor()`
  - `Handler = fn(Arc<PeerManager>, Value, Cancel) -> BoxFuture<Result<ToolOutput, ToolError>>`
  - `schema_object(props, required)`, `s_prop/i_prop/n_prop/b_prop(desc)`
  - `McpServer::new(env) -> Arc<Self>`、`with_tools(env, Vec<ToolDef>) -> Arc<Self>`、`list_tools() -> Value`、`request(&self, id, method, params, era, cancel) -> Value`
  - 最小 `PeerManager::new(&McpEnv)`

- [ ] **Step 1: 写失败测试（`server.rs` 测试用一个返回 JSON 的测试工具）**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{ToolDef, ToolOutput, schema_object, s_prop};
    use serde_json::json;
    use std::future::Future;
    use std::pin::Pin;

    fn echo(_: Arc<PeerManager>, args: Value, _: Cancel) -> Pin<Box<dyn Future<Output = crate::ToolResult<ToolOutput>> + Send>> {
        Box::pin(async move { Ok(ToolOutput::Json(json!({"echo": args}))) })
    }
    fn fail(_: Arc<PeerManager>, _: Value, _: Cancel) -> Pin<Box<dyn Future<Output = crate::ToolResult<ToolOutput>> + Send>> {
        Box::pin(async move { Err(crate::ToolError::new("host_offline", "gone").hint("retry later")) })
    }
    fn test_tools() -> Vec<ToolDef> {
        vec![
            ToolDef { name: "airhand_echo", title: "Echo", description: "Echo", read_only: true, destructive: false, open_world: false,
                schema: || schema_object(json!({"text": s_prop("text")}), &["text"]), handler: echo },
            ToolDef { name: "airhand_fail", title: "Fail", description: "Fail", read_only: true, destructive: false, open_world: false,
                schema: || schema_object(json!({}), &[]), handler: fail },
        ]
    }
    fn test_env() -> McpEnv {
        McpEnv { link: Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "test".into(), "test".into()).unwrap()),
            identity: airhand_link::secure::Identity::generate(), devices: vec![], version: "0.5.8".into(), session_guard: None }
    }

    #[tokio::test]
    async fn tools_list_is_deterministic_and_described() {
        let s = McpServer::with_tools(test_env(), test_tools());
        let list = s.list_tools();
        assert_eq!(list["tools"][0]["name"], "airhand_echo");
        assert_eq!(list["tools"][0]["annotations"]["readOnlyHint"], true);
        assert_eq!(list["tools"][0]["inputSchema"]["additionalProperties"], false);
        assert_eq!(list["tools"][1]["name"], "airhand_fail");
        assert_eq!(s.list_tools(), list);
    }

    #[tokio::test]
    async fn tools_call_shapes_success_and_tool_errors() {
        let s = McpServer::with_tools(test_env(), test_tools());
        let ok = s.request(&json!(1), "tools/call", &json!({"name": "airhand_echo", "arguments": {"text": "hi"}}), Era::Legacy, Cancel::new()).await;
        assert_eq!(ok["result"]["content"][0]["type"], "text");
        assert_eq!(serde_json::from_str::<Value>(ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap()["echo"]["text"], "hi");
        assert!(ok["result"].get("isError").is_none());

        let bad = s.request(&json!(2), "tools/call", &json!({"name": "airhand_fail", "arguments": {}}), Era::Legacy, Cancel::new()).await;
        assert_eq!(bad["result"]["isError"], true);
        let body: Value = serde_json::from_str(bad["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["code"], "host_offline");
        assert_eq!(body["hint"], "retry later");

        let unknown = s.request(&json!(3), "tools/call", &json!({"name": "nope", "arguments": {}}), Era::Legacy, Cancel::new()).await;
        assert_eq!(unknown["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn modern_requests_get_complete_results() {
        let s = McpServer::with_tools(test_env(), test_tools());
        let r = s.request(&json!(1), "tools/list", &json!({"_meta": {crate::protocol::META_VERSION: MODERN_VERSION}}), Era::Modern, Cancel::new()).await;
        assert_eq!(r["result"]["resultType"], "complete");
        assert_eq!(r["result"]["tools"][0]["name"], "airhand_echo");
        let d = s.request(&json!(2), "server/discover", &json!({}), Era::Modern, Cancel::new()).await;
        assert_eq!(d["result"]["supportedVersions"], json!([MODERN_VERSION]));
        assert_eq!(d["result"]["capabilities"], json!({"tools": {}}));
        let legacy = s.request(&json!(3), "tools/list", &json!({}), Era::Legacy, Cancel::new()).await;
        assert!(legacy["result"].get("resultType").is_none());
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp server`
Expected: FAIL（模块不存在）

- [ ] **Step 3: 实现 `tools/mod.rs`、`peer/mod.rs` 占位与 `server.rs`**

`src/tools/mod.rs`：

```rust
pub mod clipboard;
pub mod files;
pub mod input;
pub mod peer;
pub mod screen;
pub mod terminal;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::cancel::Cancel;
use crate::error::ToolError;
use crate::peer::PeerManager;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub type Handler = fn(Arc<PeerManager>, Value, Cancel) -> BoxFuture<crate::ToolResult<ToolOutput>>;

#[derive(Debug, Clone)]
pub enum ToolOutput {
    Json(Value),
    Image { meta: Value, png: Vec<u8> },
}

impl ToolOutput {
    pub fn json(v: Value) -> Self {
        Self::Json(v)
    }
    pub fn content(&self) -> Value {
        match self {
            ToolOutput::Json(v) => json!([{"type": "text", "text": v.to_string()}]),
            ToolOutput::Image { meta, png } => json!([
                {"type": "text", "text": meta.to_string()},
                {"type": "image", "mimeType": "image/png", "data": STANDARD.encode(png)}
            ]),
        }
    }
}

pub struct ToolDef {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub read_only: bool,
    pub destructive: bool,
    pub open_world: bool,
    pub schema: fn() -> Value,
    pub handler: Handler,
}

impl ToolDef {
    pub fn descriptor(&self) -> Value {
        json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": (self.schema)(),
            "annotations": {
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "openWorldHint": self.open_world
            }
        })
    }
}

pub fn schema_object(props: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false
    })
}
pub fn s_prop(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}
pub fn i_prop(desc: &str) -> Value {
    json!({"type": "integer", "description": desc})
}
pub fn n_prop(desc: &str) -> Value {
    json!({"type": "number", "description": desc})
}
pub fn b_prop(desc: &str) -> Value {
    json!({"type": "boolean", "description": desc})
}

/// 各模块的 `tools() -> Vec<ToolDef>` 汇总，顺序就是 `tools/list` 的顺序（Task 12 填满 22 个）
pub fn registry() -> Vec<ToolDef> {
    Vec::new()
}

pub fn find(name: &str) -> Option<ToolDef> {
    registry().into_iter().find(|t| t.name == name)
}
```

`src/peer/mod.rs`（Task 6 会扩展）：

```rust
use crate::env::McpEnv;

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
```

`src/server.rs`：

```rust
use std::sync::Arc;

use serde_json::{Value, json};

use crate::cancel::Cancel;
use crate::env::McpEnv;
use crate::peer::PeerManager;
use crate::protocol::{
    self, Era, RpcError, SUPPORTED_VERSIONS, add_complete_if_modern, initialize_result,
};
use crate::tools::ToolDef;

pub struct McpServer {
    pub env: McpEnv,
    pub peers: Arc<PeerManager>,
    tools: Vec<ToolDef>,
}

impl McpServer {
    pub fn new(env: McpEnv) -> Arc<Self> {
        Self::with_tools(env, crate::tools::registry())
    }

    pub fn with_tools(env: McpEnv, tools: Vec<ToolDef>) -> Arc<Self> {
        let peers = Arc::new(PeerManager::new(&env));
        Arc::new(Self { env, peers, tools })
    }

    pub fn list_tools(&self) -> Value {
        json!({ "tools": self.tools.iter().map(ToolDef::descriptor).collect::<Vec<_>>() })
    }

    fn tool(&self, name: &str) -> Option<&ToolDef> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// 处理一条 JSON-RPC 请求，返回完整的 JSON-RPC 响应对象
    pub async fn request(&self, id: &Value, method: &str, params: &Value, era: Era, cancel: Cancel) -> Value {
        let outcome = self.dispatch(method, params, era, cancel).await;
        protocol::response(id, outcome)
    }

    async fn dispatch(&self, method: &str, params: &Value, era: Era, cancel: Cancel) -> Result<Value, RpcError> {
        match method {
            "initialize" => Ok(initialize_result(params.get("protocolVersion").and_then(Value::as_str), &self.env.version)),
            "ping" if era == Era::Legacy => Ok(json!({})),
            "server/discover" => {
                let mut r = json!({
                    "supportedVersions": SUPPORTED_VERSIONS,
                    "capabilities": { "tools": {} },
                    "instructions": "Control a paired Airhand peer: call airhand_peer_list / airhand_peer_connect first, then pass the returned peer handle to the other tools.",
                    "ttlMs": 3_600_000,
                    "cacheScope": "public"
                });
                protocol::add_complete(&mut r, &self.env.version);
                Ok(r)
            }
            "tools/list" => {
                let mut r = self.list_tools();
                if era == Era::Modern {
                    r["ttlMs"] = json!(3_600_000);
                    r["cacheScope"] = json!("public");
                }
                add_complete_if_modern(&mut r, era, &self.env.version);
                Ok(r)
            }
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).ok_or_else(|| RpcError::invalid_params("missing tool name"))?;
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let Some(tool) = self.tool(name) else {
                    return Err(RpcError::invalid_params(format!("Unknown tool: {name}")));
                };
                let mut result = match (tool.handler)(self.peers.clone(), args, cancel).await {
                    Ok(out) => json!({ "content": out.content() }),
                    Err(e) => json!({ "content": [{"type": "text", "text": e.text()}], "isError": true }),
                };
                add_complete_if_modern(&mut result, era, &self.env.version);
                Ok(result)
            }
            other => Err(RpcError::method_not_found(other)),
        }
    }
}
```

并让 `src/lib.rs` 增加 `pub mod tools; pub mod server; pub mod peer;`。`LinkConfig` 用 `LinkConfig::new(server, fp, name, os)` 构造（见客户端 `config.rs`）。

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp server`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/server.rs crates/airhand-mcp/src/tools crates/airhand-mcp/src/peer crates/airhand-mcp/src/lib.rs
git commit -m "feat(client): add MCP server dispatch and tool registry"
```

---

### Task 4: stdio 传输

**Files:**
- Create: `crates/airhand-mcp/src/transport/mod.rs`, `src/transport/stdio.rs`
- Modify: `src/lib.rs`（`pub mod transport;` 和 `run_stdio`）

**Interfaces:**
- Consumes: `McpServer::request`、`protocol::{classify, stdio_era, error_response, RpcError}`、`Cancel`
- Produces:
  - `transport::stdio::serve(reader, writer, server) -> std::io::Result<()>`（`reader: AsyncBufRead + Unpin + Send + 'static`，`writer: AsyncWrite + Unpin + Send + 'static`）
  - `pub fn run_stdio(env: McpEnv) -> i32`

- [ ] **Step 1: 写失败测试**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::McpEnv;
    use crate::server::McpServer;
    use crate::tools::{ToolDef, ToolOutput, schema_object};
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
    use tokio::time::sleep;

    fn test_env() -> McpEnv {
        McpEnv { link: Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "t".into(), "t".into()).unwrap()),
            identity: airhand_link::secure::Identity::generate(), devices: vec![], version: "0.5.8".into(), session_guard: None }
    }
    fn slow(_: Arc<crate::peer::PeerManager>, _: Value, _: crate::cancel::Cancel) -> crate::tools::BoxFuture<crate::ToolResult<ToolOutput>> {
        Box::pin(async move { tokio::time::sleep(Duration::from_millis(300)).await; Ok(ToolOutput::Json(json!({"done": true}))) })
    }
    fn tools() -> Vec<ToolDef> {
        vec![ToolDef { name: "airhand_slow", title: "Slow", description: "Slow", read_only: true, destructive: false, open_world: false,
            schema: || schema_object(json!({}), &[]), handler: slow }]
    }

    #[tokio::test]
    async fn stdio_handles_initialize_list_and_cancel() {
        let server = McpServer::with_tools(test_env(), tools());
        let (client_in, server_read) = duplex(64 * 1024);
        let (server_write, mut client_out) = duplex(64 * 1024);
        let task = tokio::spawn(serve(BufReader::new(server_read), server_write, server));
        let mut input = client_in;
        input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}\n").await.unwrap();
        input.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
        input.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"airhand_slow\",\"arguments\":{}}}\n").await.unwrap();
        input.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":2}}\n").await.unwrap();
        let mut lines = BufReader::new(&mut client_out).lines();
        let first: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(first["id"], 1);
        assert_eq!(first["result"]["protocolVersion"], "2025-06-18");
        // 被取消的调用也会得到一条响应（不能挂死）
        let second = tokio::time::timeout(Duration::from_secs(1), lines.next_line()).await.unwrap().unwrap().unwrap();
        let v: Value = serde_json::from_str(&second).unwrap();
        assert_eq!(v["id"], 2);
        drop(input);
        // 读取端关闭后 serve 结束
        let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
    }

    #[tokio::test]
    async fn parse_error_has_null_id() {
        let server = McpServer::with_tools(test_env(), tools());
        let (mut input, server_read) = duplex(4096);
        let (server_write, mut client_out) = duplex(4096);
        let task = tokio::spawn(serve(BufReader::new(server_read), server_write, server));
        input.write_all(b"not json\n").await.unwrap();
        drop(input);
        let mut line = String::new();
        BufReader::new(&mut client_out).read_line(&mut line).await.unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["error"]["code"], -32700);
        assert!(v["id"].is_null());
        task.await.unwrap().unwrap();
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp stdio`
Expected: FAIL（`transport` 不存在）

- [ ] **Step 3: 实现 `transport/stdio.rs` 与 `run_stdio`**

`src/transport/mod.rs`：

```rust
pub mod http;
pub mod stdio;
```

`src/transport/stdio.rs`：

```rust
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::cancel::Cancel;
use crate::protocol::{self, RpcError};
use crate::server::McpServer;

pub const MAX_LINE: usize = 16 * 1024 * 1024;

pub async fn serve<R, W>(mut reader: R, mut writer: W, server: Arc<McpServer>) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer_task = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if writer.write_all(b"\n").await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
    });

    let in_flight: Arc<Mutex<HashMap<String, Cancel>>> = Arc::default();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_LINE {
            break;
        }
        while matches!(buf.last(), Some(b'\r' | b'\n')) {
            buf.pop();
        }
        let text = match std::str::from_utf8(&buf) {
            Ok(t) => t.to_owned(),
            Err(_) => {
                let _ = tx.send(protocol::error_response(None, &RpcError::parse_error("invalid UTF-8")).to_string());
                continue;
            }
        };
        let msg: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.send(protocol::error_response(None, &RpcError::parse_error(e)).to_string());
                continue;
            }
        };
        let kind = match protocol::classify(&msg) {
            Ok(k) => k,
            Err(e) => {
                let id = msg.get("id");
                let _ = tx.send(protocol::error_response(id, &e).to_string());
                continue;
            }
        };
        match kind {
            protocol::Kind::Notification { method, params } => {
                if method == "notifications/cancelled"
                    && let Some(rid) = params.get("requestId")
                    && let Some(c) = in_flight.lock().unwrap().get(&rid.to_string())
                {
                    c.cancel();
                }
            }
            protocol::Kind::Request { id, method, params } => {
                let method = method.to_owned();
                let id = id.clone();
                let params = params.clone();
                let era = match protocol::detect_era(&method, None, protocol::body_version(&params)) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = tx.send(protocol::response(&id, Err(e)).to_string());
                        continue;
                    }
                };
                let cancel = Cancel::new();
                let key = id.to_string();
                in_flight.lock().unwrap().insert(key.clone(), cancel.clone());
                let (tx, server, map) = (tx.clone(), server.clone(), in_flight.clone());
                tokio::spawn(async move {
                    let response = server.request(&id, &method, &params, era, cancel).await;
                    map.lock().unwrap().remove(&key);
                    let _ = tx.send(response.to_string());
                });
            }
        }
    }
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}
```

`src/lib.rs` 增加（同时把已有的 `pub use env::{McpDevice, McpEnv};` 留着，测试和 `run_stdio` 用 `crate::env::McpEnv` 的导入即可）：

```rust
use crate::env::McpEnv;

pub mod peer;
pub mod protocol;
pub mod server;
pub mod tools;
pub mod transport;

pub fn run_stdio(env: McpEnv) -> i32 {
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("airhand mcp: can't start the async runtime: {e}");
            return 1;
        }
    };
    rt.block_on(async {
        let server = server::McpServer::new(env);
        let reader = tokio::io::BufReader::new(tokio::io::stdin());
        let writer = tokio::io::stdout();
        match transport::stdio::serve(reader, writer, server).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("airhand mcp: {e}");
                1
            }
        }
    })
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp stdio`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/transport crates/airhand-mcp/src/lib.rs
git commit -m "feat(client): add MCP stdio transport"
```

---

### Task 5: HTTP 传输（Streamable HTTP 子集）

**Files:**
- Create: `crates/airhand-mcp/src/transport/http.rs`
- Modify: `src/transport/mod.rs`（已声明）

**Interfaces:**
- Consumes: `McpServer::request`、`protocol::{classify, detect_era, validate_modern_headers, error_response, RpcError, Era}`
- Produces:
  - `pub async fn serve(listener: tokio::net::TcpListener, server: Arc<McpServer>, token: Arc<std::sync::RwLock<String>>, shutdown: tokio::sync::watch::Receiver<bool>)`
  - 便于单测的纯函数：`fn check_host(host: &str, port: u16) -> bool`、`fn ct_eq(a: &[u8], b: &[u8]) -> bool`、`fn bearer_ok(header: Option<&str>, token: &str) -> bool`

- [ ] **Step 1: 写集成测试 `crates/airhand-mcp/tests/http.rs`**

```rust
// crates/airhand-mcp/tests/http.rs
use std::sync::{Arc, RwLock};
use std::time::Duration;

use airhand_mcp::env::McpEnv;
use airhand_mcp::protocol::{META_VERSION, MODERN_VERSION};
use airhand_mcp::server::McpServer;
use airhand_mcp::tools::{ToolDef, ToolOutput, schema_object, s_prop};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn env() -> McpEnv {
    McpEnv { link: Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "t".into(), "t".into()).unwrap()),
        identity: airhand_link::secure::Identity::generate(), devices: vec![], version: "0.5.8".into(), session_guard: None }
}
fn echo(_: Arc<airhand_mcp::peer::PeerManager>, args: Value, _: airhand_mcp::cancel::Cancel) -> airhand_mcp::tools::BoxFuture<airhand_mcp::ToolResult<ToolOutput>> {
    Box::pin(async move { Ok(ToolOutput::Json(json!({"ok": args}))) })
}
fn tools() -> Vec<ToolDef> {
    vec![ToolDef { name: "airhand_echo", title: "Echo", description: "Echo", read_only: true, destructive: false, open_world: false,
        schema: || schema_object(json!({"text": s_prop("text")}), &["text"]), handler: echo }]
}
async fn start() -> (std::net::SocketAddr, tokio::sync::watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let server = McpServer::with_tools(env(), tools());
    tokio::spawn(airhand_mcp::transport::http::serve(listener, server, Arc::new(RwLock::new(TOKEN.into())), rx));
    (addr, tx)
}
async fn raw(addr: std::net::SocketAddr, req: String) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await.unwrap().unwrap();
    let text = String::from_utf8(out).unwrap();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}
fn post(addr: std::net::SocketAddr, extra: &str, body: &Value) -> String {
    let b = body.to_string();
    format!("POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
}

#[tokio::test]
async fn legacy_initialize_and_tools_call_work() {
    let (addr, _stop) = start().await;
    let (st, body) = raw(addr, post(addr, "", &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}))).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    let (st, body) = raw(addr, post(addr, "", &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"airhand_echo","arguments":{"text":"hi"}}})).await).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"]["content"][0]["type"], "text");
}

#[tokio::test]
async fn modern_request_validates_headers() {
    let (addr, _stop) = start().await;
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"airhand_echo","arguments":{"text":"hi"},"_meta":{META_VERSION:MODERN_VERSION}}});
    let extra = format!("MCP-Protocol-Version: {MODERN_VERSION}\r\nMcp-Method: tools/call\r\nMcp-Name: airhand_echo\r\n");
    let (st, b) = raw(addr, post(addr, &extra, &body)).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["result"]["resultType"], "complete");
    // 缺 Mcp-Name
    let extra2 = format!("MCP-Protocol-Version: {MODERN_VERSION}\r\nMcp-Method: tools/call\r\n");
    let (st, b) = raw(addr, post(addr, &extra2, &body)).await;
    assert_eq!(st, 400);
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["error"]["code"], -32020);
}

#[tokio::test]
async fn rejects_bad_auth_origin_host_and_methods() {
    let (addr, _stop) = start().await;
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let ok = post(addr, "", &body);
    let no_auth = ok.replace(&format!("Authorization: Bearer {TOKEN}\r\n"), "");
    assert_eq!(raw(addr, no_auth).await.0, 401);
    let bad_auth = ok.replace(TOKEN, &"0".repeat(64));
    assert_eq!(raw(addr, bad_auth).await.0, 401);
    let with_origin = ok.replace("Content-Type:", "Origin: https://evil.example\r\nContent-Type:");
    assert_eq!(raw(addr, with_origin).await.0, 403);
    let bad_host = ok.replace(&format!("Host: {addr}"), "Host: evil.example");
    assert_eq!(raw(addr, bad_host).await.0, 403);
    let get = format!("GET /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n");
    assert_eq!(raw(addr, get).await.0, 405);
    let (st, _) = raw(addr, format!("POST /other HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}")).await;
    assert_eq!(st, 404);
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp --test http`
Expected: FAIL（`transport::http` 不存在）

- [ ] **Step 3: 实现 `http.rs`**

```rust
use std::convert::Infallible;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::protocol::{self, Era, RpcError};
use crate::server::McpServer;

pub const MAX_BODY: usize = 16 * 1024 * 1024;

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn check_host(host: &str, port: u16) -> bool {
    let h = host.trim();
    let h = h.to_ascii_lowercase();
    h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
}

pub fn bearer_ok(header: Option<&str>, token: &str) -> bool {
    let Some(v) = header else { return false };
    let Some(t) = v.strip_prefix("Bearer ") else { return false };
    ct_eq(t.as_bytes(), token.as_bytes())
}

fn reply(status: StatusCode, body: Option<Value>) -> Response<Full<Bytes>> {
    match body {
        Some(v) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(v.to_string())))
            .unwrap(),
        None => Response::builder().status(status).body(Full::new(Bytes::new())).unwrap(),
    }
}

fn unauthorized() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Bearer")
        .body(Full::new(Bytes::new()))
        .unwrap()
}

pub async fn serve(
    listener: TcpListener,
    server: Arc<McpServer>,
    token: Arc<RwLock<String>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    let (server, token) = (server.clone(), token.clone());
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let (server, token) = (server.clone(), token.clone());
                            async move { Ok::<_, Infallible>(handle(req, &server, &token, port).await) }
                        });
                        if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                            debug!(error = %e, "mcp http connection ended");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "mcp http accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

async fn handle(req: Request<Incoming>, server: &McpServer, token: &RwLock<String>, port: u16) -> Response<Full<Bytes>> {
    if req.headers().contains_key(ORIGIN) {
        return reply(StatusCode::FORBIDDEN, None);
    }
    let host_ok = req.headers().get(HOST).and_then(|v| v.to_str().ok()).is_some_and(|h| check_host(h, port));
    if !host_ok {
        return reply(StatusCode::FORBIDDEN, None);
    }
    let token_now = token.read().map(|t| t.clone()).unwrap_or_default();
    let auth = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    if !bearer_ok(auth, &token_now) {
        return unauthorized();
    }
    if req.uri().path() != "/mcp" {
        return reply(StatusCode::NOT_FOUND, None);
    }
    if req.method() != Method::POST {
        return reply(StatusCode::METHOD_NOT_ALLOWED, None);
    }
    // `into_body()` 会消耗请求，先把版本校验需要的头保存下来
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_ascii_lowercase(), s.to_owned())))
        .collect();
    let body = match Limited::new(req.into_body(), MAX_BODY).collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            let too_big = e.downcast_ref::<http_body_util::LengthLimitError>().is_some();
            let status = if too_big { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::BAD_REQUEST };
            return reply(status, None);
        }
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(None, &RpcError::parse_error(e)))),
    };
    let kind = match protocol::classify(&msg) {
        Ok(k) => k,
        Err(e) => return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(msg.get("id"), &e))),
    };
    let (id, method, params, is_request) = match kind {
        protocol::Kind::Request { id, method, params } => (Some(id.clone()), method.to_owned(), params.clone(), true),
        protocol::Kind::Notification { method, params } => (None, method.to_owned(), params.clone(), false),
    };
    let get_header = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    let header_version = get_header("mcp-protocol-version");
    let body_version = protocol::body_version(&params);
    let era = match protocol::detect_era(&method, header_version, body_version) {
        Ok(e) => e,
        Err(e) => return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(id.as_ref(), &e))),
    };
    if era == Era::Modern {
        if let Err(e) = protocol::validate_modern_headers(get_header, &method, &params) {
            return reply(StatusCode::BAD_REQUEST, Some(protocol::error_response(id.as_ref(), &e)));
        }
    }
    if !is_request {
        return reply(StatusCode::ACCEPTED, None);
    }
    let id = id.unwrap_or(Value::Null);
    let cancel = crate::cancel::Cancel::new();
    let response = server.request(&id, &method, &params, era, cancel).await;
    let modern_method_missing = era == Era::Modern
        && response.get("error").and_then(|e| e.get("code")).and_then(Value::as_i64) == Some(-32601);
    let status = if modern_method_missing { StatusCode::NOT_FOUND } else { StatusCode::OK };
    reply(status, Some(response))
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp --test http`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/transport/http.rs crates/airhand-mcp/tests/http.rs
git commit -m "feat(client): serve MCP over loopback Streamable HTTP"
```

---

### Task 6: 终端会话 `TerminalSession`（`SessionUi` + 状态/缓冲/ack）

**Files:**
- Create: `crates/airhand-mcp/src/peer/terminal.rs`
- Modify: `src/peer/mod.rs`（补 `Peer`、`PeerManager`、`peer_*` 工具所需）

**Interfaces:**
- Consumes: `airhand_link::controller::{ControllerService, Command, SessionEvent, SessionUi, UiClosed, Frontend, ConnectOptions, SessionInfo}`、`airhand_proto::terminal::{TermError, TermSize}`
- Produces:
  - `pub struct TerminalState`（纯状态，可单测）：`on_event(&SessionEvent)`、`open_response(term, ready) -> bool`、`read(term, max_bytes) -> ReadOutcome`、`wait(term, wait_ms, max_bytes, cancel) -> ReadOutcome`、`platform() -> Option<Platform>`
  - `pub struct TerminalSession { svc: Arc<ControllerService>, sid: OnceLock<u32>, state: Arc<TerminalState>, guard: Option<SessionGuard> }`，实现 `SessionUi`；方法：`bind(sid)`、`open(cols, rows) -> ToolResult<u32>`、`write(term, data) -> ToolResult<usize>`、`read(term, wait_ms, max_bytes, cancel) -> ToolResult<ReadOutcome>`、`resize(term, cols, rows)`、`close(term)`、`alive() -> bool`、`closed() -> Option<Problem>`
  - `ReadOutcome { pub output: String, pub exited: bool, pub exit_code: Option<i32>, pub timed_out: bool, pub dropped_bytes: u64, pub failed: Option<(TermError, Option<String>)>, pub closed: Option<Problem> }`

- [ ] **Step 1: 写 `TerminalState` 单测（放在 `terminal.rs` 末尾）**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use airhand_proto::session::{Platform, SessionEvent};
    use serde_json::json;

    fn opened(offset: u64) -> SessionEvent {
        SessionEvent::TerminalOpened { term: 1, token: "aa".into(), offset, resumed: false, number: None, replay: None }
    }
    fn output(term: u32, data: &str, bytes: u32) -> SessionEvent {
        SessionEvent::TerminalOutput { term, data: data.into(), bytes }
    }

    #[test]
    fn output_buffers_and_acks_by_bytes() {
        let s = TerminalState::new();
        s.on_event(&opened(0));
        s.on_event(&output(1, "hello\r\n", 7));
        let r = s.read(1, 1024);
        assert_eq!(r.output, "hello\r\n");
        assert_eq!(s.ack_offset(1), Some(7));
        assert_eq!(s.platform(), None);
        // 超过 2 MiB 丢最旧并累计 dropped_bytes
        s.on_event(&output(1, &"x".repeat(TerminalState::LIMIT + 10), (TerminalState::LIMIT + 10) as u32));
        let r = s.read(1, 8);
        assert_eq!(r.output.len(), 8);
        assert_eq!(s.dropped_bytes(1), 10);
    }

    #[test]
    fn exit_and_failure_are_reported_once() {
        let s = TerminalState::new();
        s.on_event(&SessionEvent::TerminalFailed { term: 1, error: TermError::NoUser, detail: Some("nobody".into()) });
        let r = s.read(1, 10);
        assert!(matches!(r.failed, Some((TermError::NoUser, Some(_)))));
        assert_eq!(s.platform(), None);
        let _ = Platform::Windows;
        let _ = json!({"type":"terminalOutput"});
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp terminal`
Expected: FAIL（模块不存在）

- [ ] **Step 3: 实现 `terminal.rs`**

```rust
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use airhand_link::Problem;
use airhand_link::console::SessionGuard;
use airhand_link::controller::{Command, ControllerService, SessionEvent, SessionUi, UiClosed};
use airhand_proto::session::Platform;
use airhand_proto::terminal::TermError;
use tokio::sync::Notify;

use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult, map_problem, map_term_error};

const READ_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct TermInfo {
    pub opened: bool,
    pub offset: u64,
    pub pending: String,
    pub dropped_bytes: u64,
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub failed: Option<(TermError, Option<String>)>,
}

#[derive(Debug, Clone, Default)]
pub struct ReadOutcome {
    pub output: String,
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub dropped_bytes: u64,
    pub failed: Option<(TermError, Option<String>)>,
    pub closed: Option<Problem>,
}

pub struct TerminalState {
    inner: Mutex<Inner>,
    notify: Notify,
}

struct Inner {
    terms: HashMap<u32, TermInfo>,
    platform: Option<Platform>,
    closed: Option<Problem>,
}

impl TerminalState {
    pub const LIMIT: usize = READ_LIMIT;

    pub fn new() -> Self {
        Self { inner: Mutex::new(Inner { terms: HashMap::new(), platform: None, closed: None }), notify: Notify::new() }
    }

    pub fn on_event(&self, ev: &SessionEvent) {
        let mut g = self.inner.lock().unwrap();
        match ev {
            SessionEvent::Hello { platform, .. } => g.platform = Some(*platform),
            SessionEvent::TerminalOpened { term, offset, .. } => {
                let t = g.terms.entry(*term).or_default();
                t.opened = true;
                t.offset = *offset;
            }
            SessionEvent::TerminalOutput { term, data, bytes } => {
                let t = g.terms.entry(*term).or_default();
                t.pending.push_str(data);
                t.offset += u64::from(*bytes);
                if t.pending.len() > Self::LIMIT {
                    let mut cut = t.pending.len() - Self::LIMIT;
                    while !t.pending.is_char_boundary(cut) {
                        cut += 1;
                    }
                    t.pending.drain(..cut);
                    t.dropped_bytes += cut as u64;
                }
            }
            SessionEvent::TerminalExited { term, code } => {
                let t = g.terms.entry(*term).or_default();
                t.exited = true;
                t.exit_code = *code;
            }
            SessionEvent::TerminalFailed { term, error, detail } => {
                let t = g.terms.entry(*term).or_default();
                // TermError 是 open_enum；保真度不重要：未知值也按原样放 Unknown
                t.failed = Some((*error, detail.clone()));
            }
            SessionEvent::Closed { reason, .. } => g.closed = Some(reason.clone()),
            _ => return,
        }
        drop(g);
        self.notify.notify_waiters();
    }

    pub fn platform(&self) -> Option<Platform> {
        self.inner.lock().unwrap().platform
    }
    pub fn closed(&self) -> Option<Problem> {
        self.inner.lock().unwrap().closed.clone()
    }
    pub fn register(&self, term: u32) {
        self.inner.lock().unwrap().terms.entry(term).or_default();
    }
    pub fn is_opened(&self, term: u32) -> bool {
        self.inner.lock().unwrap().terms.get(&term).is_some_and(|t| t.opened)
    }
    pub fn ack_offset(&self, term: u32) -> Option<u64> {
        self.inner.lock().unwrap().terms.get(&term).map(|t| t.offset)
    }
    pub fn dropped_bytes(&self, term: u32) -> u64 {
        self.inner.lock().unwrap().terms.get(&term).map_or(0, |t| t.dropped_bytes)
    }

    pub fn read(&self, term: u32, max_bytes: usize) -> ReadOutcome {
        let mut g = self.inner.lock().unwrap();
        let closed = g.closed.clone();
        let Some(t) = g.terms.get_mut(&term) else {
            return ReadOutcome { closed, ..Default::default() };
        };
        let mut cut = max_bytes.min(t.pending.len());
        while cut > 0 && !t.pending.is_char_boundary(cut) {
            cut -= 1;
        }
        let output = t.pending.drain(..cut).collect();
        ReadOutcome {
            output,
            exited: t.exited,
            exit_code: t.exit_code,
            timed_out: false,
            dropped_bytes: t.dropped_bytes,
            failed: t.failed.clone(),
            closed,
        }
    }

    fn has_data(&self, term: u32) -> bool {
        let g = self.inner.lock().unwrap();
        g.closed.is_some()
            || g.terms.get(&term).is_some_and(|t| {
                !t.pending.is_empty() || t.exited || t.failed.is_some() || !t.opened
            })
    }

    async fn wait(&self, term: u32, wait_ms: u64, max_bytes: usize, cancel: &Cancel) -> ReadOutcome {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let r = self.read(term, max_bytes);
            if !r.output.is_empty() || r.exited || r.failed.is_some() || r.closed.is_some() {
                return r;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline || wait_ms == 0 {
                return ReadOutcome { timed_out: true, ..r };
            }
            let notified = self.notify.notified();
            if self.has_data(term) && !r.output.is_empty() {
                continue;
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(deadline - now) => {
                    return ReadOutcome { timed_out: true, ..self.read(term, max_bytes) };
                }
                _ = cancel.cancelled() => {
                    return ReadOutcome { timed_out: true, ..self.read(term, max_bytes) };
                }
            }
        }
    }
}

pub struct TerminalSession {
    svc: Arc<ControllerService>,
    sid: OnceLock<u32>,
    state: Arc<TerminalState>,
    next_term: std::sync::atomic::AtomicU32,
    guard: Option<SessionGuard>,
}

impl TerminalSession {
    pub fn new(svc: Arc<ControllerService>, guard: Option<SessionGuard>) -> Arc<Self> {
        Arc::new(Self {
            svc,
            sid: OnceLock::new(),
            state: Arc::new(TerminalState::new()),
            next_term: std::sync::atomic::AtomicU32::new(1),
            guard,
        })
    }
    pub fn bind(&self, sid: u32) {
        let _ = self.sid.set(sid);
    }
    fn sid(&self) -> ToolResult<u32> {
        self.sid.get().copied().ok_or_else(|| ToolError::new("session_ended", "the terminal session isn't ready yet"))
    }
    pub fn state(&self) -> &Arc<TerminalState> {
        &self.state
    }
    pub fn alive(&self) -> bool {
        self.state.closed().is_none()
    }

    pub async fn open(&self, cols: u16, rows: u16) -> ToolResult<u32> {
        let term = self.next_term.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.state.register(term);
        let size = airhand_proto::terminal::TermSize { cols, rows }.sanitized();
        self.svc
            .command(Command::TerminalOpen { sid: self.sid()?, term, size, resume: None })
            .map_err(map_problem)?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(err) = self.state.closed() {
                return Err(map_problem(err));
            }
            {
                let g = self.state.inner.lock().unwrap();
                if let Some(t) = g.terms.get(&term) {
                    if let Some((e, detail)) = t.failed {
                        return Err(map_term_error(e, detail.clone(), term));
                    }
                    if t.opened {
                        return Ok(term);
                    }
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ToolError::new("timeout", "the host didn't open the terminal in time"));
            }
            let _ = tokio::time::timeout(left, self.state.notify.notified()).await;
        }
    }

    pub fn write(&self, term: u32, data: &str) -> ToolResult<usize> {
        if data.len() > 1024 * 1024 {
            return Err(ToolError::invalid("terminal input is limited to 1 MiB"));
        }
        self.svc
            .command(Command::TerminalInput { sid: self.sid()?, term, data: data.to_owned() })
            .map_err(map_problem)?;
        Ok(data.len())
    }

    pub async fn read(&self, term: u32, wait_ms: u64, max_bytes: usize, cancel: &Cancel) -> ToolResult<ReadOutcome> {
        let wait_ms = wait_ms.min(30_000);
        let max_bytes = max_bytes.clamp(1, 1024 * 1024);
        let r = self.state.wait(term, wait_ms, max_bytes, cancel).await;
        if let Some((e, detail)) = r.failed.clone() {
            return Err(map_term_error(e, detail, term));
        }
        if let Some(closed) = r.closed.clone() {
            return Err(map_problem(closed));
        }
        Ok(r)
    }

    pub fn resize(&self, term: u32, cols: u16, rows: u16) -> ToolResult<()> {
        let size = airhand_proto::terminal::TermSize { cols, rows }.sanitized();
        self.svc.command(Command::TerminalResize { sid: self.sid()?, term, size }).map_err(map_problem)
    }
    pub fn close(&self, term: u32) -> ToolResult<()> {
        self.svc.command(Command::TerminalClose { sid: self.sid()?, term }).map_err(map_problem)
    }
    pub fn term_exists(&self, term: u32) -> bool {
        self.state.inner.lock().unwrap().terms.contains_key(&term)
    }
}

impl SessionUi for TerminalSession {
    fn packet(&self, _packet: Vec<u8>) -> Result<(), UiClosed> {
        Ok(())
    }
    fn event(&self, event: SessionEvent) -> Result<(), UiClosed> {
        self.state.on_event(&event);
        if let (SessionEvent::TerminalOutput { term, .. }, Some(sid)) = (&event, self.sid.get().copied())
            && let Some(offset) = self.state.ack_offset(*term)
        {
            let _ = self.svc.command(Command::TerminalAck { sid, term: *term, offset });
        }
        Ok(())
    }
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp terminal`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/peer/terminal.rs
git commit -m "feat(client): add terminal session state for MCP"
```

---

### Task 7: `PeerManager`、`Peer` 与 `peer_*` 工具

**Files:**
- Modify: `crates/airhand-mcp/src/peer/mod.rs`
- Create: `crates/airhand-mcp/src/tools/peer.rs`

**Interfaces:**
- Consumes: `TerminalSession`（Task 6）、`ControllerService`（`connect`、`command`、`disconnect`）、`ConnectOptions`
- Produces:
  - `PeerManager::new(&McpEnv)`（保留 Task 3 的签名）、`service(&self) -> ToolResult<Arc<ControllerService>>`（`OnceCell` 懒启动）、`resolve(&self, args: &Args) -> ToolResult<Resolved>`、`connect(&self, args: &Args) -> ToolResult<Arc<Peer>>`、`get(&self, handle: &str) -> ToolResult<Arc<Peer>>`、`remove(&self, handle)`、`list(&self) -> Vec<PeerSummary>`、`sweep(&self, idle: Duration)`
  - `Peer { handle, code, info: SessionInfo, host_key, created, last_used: Mutex<Instant>, terminal: Arc<TerminalSession>, desktop: tokio::sync::Mutex<Option<Arc<DesktopSession>>>, exec: tokio::sync::Mutex<Option<ExecState>> }`
  - `tools::peer::tools() -> Vec<ToolDef>`：`airhand_peer_list`、`airhand_peer_connect`、`airhand_peer_status`、`airhand_peer_disconnect`

- [ ] **Step 1: 写纯函数测试（放在 `peer/mod.rs`）**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn env(devices: Vec<McpDevice>) -> McpEnv {
        McpEnv { link: std::sync::Arc::new(airhand_link::LinkConfig::new("127.0.0.1:4433", "", "t".into(), "t".into()).unwrap()),
            identity: airhand_link::secure::Identity::generate(), devices, version: "0.5.8".into(), session_guard: None }
    }
    fn dev(code: &str, alias: Option<&str>, name: &str) -> McpDevice {
        McpDevice { server: "127.0.0.1:4433".into(), code: code.into(), alias: alias.map(str::to_owned), name: name.into(), os: "Windows 11".into(), resume: None, host_key: None }
    }

    #[test]
    fn resolves_device_by_alias_name_or_code_and_raw_code() {
        let m = PeerManager::new(&env(vec![dev("123456", Some("Build PC"), "DESKTOP-1"), dev("654321", None, "Lab Mac")]));
        let r = m.resolve(&crate::args::Args::new(json!({"device": "build pc"})).unwrap()).unwrap();
        assert_eq!(r.code, "123456");
        assert_eq!(r.device.as_ref().unwrap().display_name(), "Build PC");
        let r = m.resolve(&crate::args::Args::new(json!({"device": "LAB MAC"})).unwrap()).unwrap();
        assert_eq!(r.code, "654321");
        let r = m.resolve(&crate::args::Args::new(json!({"code": "123 456"})).unwrap()).unwrap();
        assert_eq!(r.code, "123456");
        let e = m.resolve(&crate::args::Args::new(json!({"device": "nope"})).unwrap()).unwrap_err();
        assert_eq!(e.code, "invalid_device");
        let e = m.resolve(&crate::args::Args::new(json!({})).unwrap()).unwrap_err();
        assert_eq!(e.code, "invalid_argument");
    }

    #[test]
    fn handles_are_128_bit_hex_and_never_repeat() {
        let a = new_handle();
        let b = new_handle();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp peer`
Expected: FAIL（`resolve`/`new_handle` 不存在）

- [ ] **Step 3: 实现 `peer/mod.rs` 与 `tools/peer.rs`**

`peer/mod.rs` 关键部分：

```rust
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use airhand_link::Problem;
use airhand_link::controller::{Command, ConnectOptions, ControllerService, Frontend, SessionInfo};
use airhand_proto::session::QualitySettings;
use serde_json::{Value, json};
use tokio::sync::{Mutex, OnceCell};

use crate::args::Args;
use crate::env::{McpDevice, McpEnv};
use crate::error::{ToolError, ToolResult, map_problem};
use crate::peer::terminal::TerminalSession;

pub mod desktop;
pub mod exec;
pub mod files;
pub mod keys;
pub mod terminal;
pub mod decode;

pub const MAX_PEERS: usize = 16;
pub const IDLE_TTL: Duration = Duration::from_secs(30 * 60);

pub struct Resolved {
    pub code: String,
    pub host_key: Option<String>,
    pub resume: Option<airhand_proto::signal::ResumeToken>,
    pub device: Option<McpDevice>,
}

pub fn new_handle() -> String {
    let bytes: [u8; 16] = rand::random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct Peer {
    pub handle: String,
    pub code: String,
    pub info: SessionInfo,
    pub host_key: String,
    pub created: Instant,
    pub last_used: StdMutex<Instant>,
    pub terminal: Arc<TerminalSession>,
    pub desktop: Mutex<Option<Arc<desktop::DesktopSession>>>,
    pub exec: Mutex<Option<exec::ExecState>>,
}

impl Peer {
    pub fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
    pub fn idle(&self) -> Duration {
        self.last_used.lock().unwrap().elapsed()
    }
    pub fn sid(&self) -> u32 {
        self.info.sid
    }
    pub fn summary(&self) -> Value {
        json!({ "peer": self.handle, "code": self.code, "host_name": self.info.host_name, "os": self.info.host_os })
    }
}

pub struct PeerManager {
    pub env: McpEnv,
    service: OnceCell<Arc<ControllerService>>,
    peers: StdMutex<HashMap<String, Arc<Peer>>>,
}

impl PeerManager {
    pub fn new(env: &McpEnv) -> Self {
        Self {
            env: McpEnv { link: env.link.clone(), identity: env.identity.clone(), devices: env.devices.clone(), version: env.version.clone(), session_guard: env.session_guard },
            service: OnceCell::new(),
            peers: StdMutex::new(HashMap::new()),
        }
    }

    pub async fn service(&self) -> ToolResult<Arc<ControllerService>> {
        self.service
            .get_or_try_init(|| async {
                let report: airhand_link::net::Report = Arc::new(|_| {});
                let host_online: airhand_link::controller::HostOnline = Arc::new(|_| {});
                Ok::<_, ToolError>(Arc::new(ControllerService::start(
                    self.env.link.clone(),
                    tokio::runtime::Handle::current(),
                    report,
                    host_online,
                    self.env.identity.clone(),
                )))
            })
            .await
            .cloned()
    }

    pub fn resolve(&self, args: &Args) -> ToolResult<Resolved> {
        let code_arg = args.opt_str("code")?;
        let device_arg = args.opt_str("device")?;
        if let Some(code) = code_arg {
            let code = airhand_proto::parse_code(code).ok_or_else(|| ToolError::new("invalid_code", "the control code isn't 6 digits"))?;
            let code = format!("{code:06}");
            let device = self.devices().into_iter().find(|d| d.code == code);
            let (host_key, resume) = device.as_ref().map_or((None, None), |d| (d.host_key.clone(), d.resume));
            return Ok(Resolved { code, host_key, resume, device });
        }
        let Some(query) = device_arg.filter(|s| !s.trim().is_empty()) else {
            return Err(ToolError::invalid("pass `device` (saved device name) or `code` (6-digit control code)"));
        };
        let q = query.trim().to_lowercase();
        if let Some(d) = self.devices().into_iter().find(|d| {
            d.code == q || d.display_name().to_lowercase() == q || d.name.to_lowercase() == q
        }) {
            return Ok(Resolved { code: d.code.clone(), host_key: d.host_key.clone(), resume: d.resume, device: Some(d) });
        }
        if let Some(code) = airhand_proto::parse_code(query) {
            return Ok(Resolved { code: format!("{code:06}"), host_key: None, resume: None, device: None });
        }
        Err(ToolError::new("invalid_device", format!("no saved device matches {query:?}"))
            .hint("call airhand_peer_list to see saved devices, or pass a 6-digit control code"))
    }

    pub fn devices(&self) -> Vec<McpDevice> {
        self.env.devices.clone()
    }

    pub async fn connect(&self, args: &Args) -> ToolResult<Arc<Peer>> {
        let resolved = self.resolve(args)?;
        let pairing = args.opt_str("pairing")?.map(str::to_owned);
        let svc = self.service().await?;
        let guard = self.env.session_guard.map(|new| new());
        let terminal = TerminalSession::new(svc.clone(), guard);
        let opts = ConnectOptions {
            terminal: true,
            host_key: resolved.host_key.clone(),
            resume: resolved.resume,
            pairing,
            ..ConnectOptions::default()
        };
        let info = svc
            .connect(&resolved.code, opts, terminal.clone(), Frontend::Browser)
            .await
            .map_err(map_problem)?;
        terminal.bind(info.sid);
        let handle = new_handle();
        let peer = Arc::new(Peer {
            handle: handle.clone(),
            code: resolved.code,
            host_key: info.host_key.clone(),
            info,
            created: Instant::now(),
            last_used: StdMutex::new(Instant::now()),
            terminal,
            desktop: Mutex::new(None),
            exec: Mutex::new(None),
        });
        let mut peers = self.peers.lock().unwrap();
        if peers.len() >= MAX_PEERS {
            return Err(ToolError::new("too_many_peers", "too many peers are connected; disconnect one first"));
        }
        peers.insert(handle, peer.clone());
        Ok(peer)
    }

    pub fn get(&self, handle: &str) -> ToolResult<Arc<Peer>> {
        let peer = self
            .peers
            .lock()
            .unwrap()
            .get(handle)
            .cloned()
            .ok_or_else(|| ToolError::new("peer_not_found", "unknown or disconnected peer handle").hint("call airhand_peer_connect to get a new handle"))?;
        peer.touch();
        Ok(peer)
    }

    pub fn remove(&self, handle: &str) -> Option<Arc<Peer>> {
        self.peers.lock().unwrap().remove(handle)
    }

    pub fn list(&self) -> Vec<Arc<Peer>> {
        self.peers.lock().unwrap().values().cloned().collect()
    }

    pub fn sweep(&self, idle: Duration) {
        let mut peers = self.peers.lock().unwrap();
        let expired: Vec<String> = peers.iter().filter(|(_, p)| p.idle() >= idle).map(|(h, _)| h.clone()).collect();
        for h in expired {
            if let Some(p) = peers.remove(&h) {
                let svc = self.service.get().cloned();
                if let Some(svc) = svc {
                    svc.disconnect(p.sid());
                }
            }
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        // PeerManager::remove / sweep 会先 disconnect；这里不再持有 svc 引用
    }
}
```

说明：`Peer` 不持有 `ControllerService`，`peer_disconnect` 里调 `manager.service().await` 拿 `svc.disconnect(peer.sid())`。`ConnectOptions` 未设置 `settings`（终端会话用不到），`Default` 已实现。

`tools/peer.rs`：

```rust
use std::sync::Arc;

use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::ToolResult;
use crate::peer::PeerManager;
use crate::tools::{Handler, ToolDef, ToolOutput, schema_object, s_prop};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_peer_list",
            title: "List paired devices and connected peers",
            description: "List saved devices (from Airhand's “My devices”) and the peer handles currently connected in this MCP server. Read-only.",
            read_only: true, destructive: false, open_world: false,
            schema: schema_object(json!({}), &[]),
            handler: list,
        },
        ToolDef {
            name: "airhand_peer_connect",
            title: "Connect to a peer",
            description: "Connect to a saved device (by name/alias/code) or a 6-digit control code. Returns a `peer` handle; pass it to every other tool. On first connection the host may require its pairing code: call again with `pairing` when you get `pairing_required`.",
            read_only: false, destructive: false, open_world: true,
            schema: schema_object(json!({
                "device": s_prop("Saved device name, alias or 6-digit code"),
                "code": s_prop("6-digit control code (digits, spaces allowed)"),
                "pairing": s_prop("6-digit pairing code shown in Airhand on the host, when the host requires one")
            }), &[]),
            handler: connect,
        },
        ToolDef {
            name: "airhand_peer_status",
            title: "Peer session status",
            description: "Return connection and session state for a peer handle (host name, OS, terminal and desktop session state). Read-only.",
            read_only: true, destructive: false, open_world: false,
            schema: schema_object(json!({"peer": s_prop("Peer handle returned by airhand_peer_connect")}), &["peer"]),
            handler: status,
        },
        ToolDef {
            name: "airhand_peer_disconnect",
            title: "Disconnect a peer",
            description: "Disconnect the sessions behind a peer handle and forget the handle. Terminals still running on the host are kept by Airhand's detach rule; close them first with airhand_terminal_close if you want them ended.",
            read_only: false, destructive: true, open_world: false,
            schema: schema_object(json!({"peer": s_prop("Peer handle returned by airhand_peer_connect")}), &["peer"]),
            handler: disconnect,
        },
    ]
}

fn list(peers: Arc<PeerManager>, _: Value, _: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let devices: Vec<Value> = peers.devices().into_iter().map(|d| json!({
            "name": d.name, "alias": d.alias, "code": d.code, "os": d.os
        })).collect();
        let connected: Vec<Value> = peers.list().iter().map(|p| p.summary()).collect();
        Ok(ToolOutput::json(json!({ "devices": devices, "peers": connected })))
    })
}

fn connect(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let args = Args::new(args)?;
        let peer = peers.connect(&args).await?;
        let info = json!({
            "peer": peer.handle,
            "code": peer.code,
            "host_name": peer.info.host_name,
            "os": peer.info.host_os,
            "host_key": peer.host_key,
            "safety": peer.info.safety
        });
        Ok(ToolOutput::json(info))
    })
}

fn status(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let args = Args::new(args)?;
        let peer = peers.get(args.str("peer")?)?;
        let desktop_open = peer.desktop.lock().await.is_some();
        Ok(ToolOutput::json(json!({
            "peer": peer.handle,
            "code": peer.code,
            "host_name": peer.info.host_name,
            "os": peer.info.host_os,
            "terminal_alive": peer.terminal.alive(),
            "desktop_open": desktop_open
        })))
    })
}

fn disconnect(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let args = Args::new(args)?;
        let handle = args.str("peer")?.to_owned();
        let peer = peers.get(&handle)?;
        peers.remove(&handle);
        if let Ok(svc) = peers.service().await {
            svc.disconnect(peer.sid());
        }
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}
```

（Task 9 加 `DesktopSession::status_json()` 之后，把 `status` 里的 `desktop_open` 布尔值换成 `let desktop = peer.desktop.lock().await.as_ref().map(|s| s.status_json());` 并返回 `"desktop": desktop`。）

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp peer`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/peer/mod.rs crates/airhand-mcp/src/tools/peer.rs
git commit -m "feat(client): add peer manager and peer tools"
```

---

### Task 8: 终端工具与 `airhand_exec`（探测、哨兵、ANSI、累加器）

**Files:**
- Create: `crates/airhand-mcp/src/peer/exec.rs`、`src/tools/terminal.rs`
- Modify: `crates/airhand-mcp/src/peer/mod.rs`（加 `Peer::run_script`、`Peer::shell`）、`src/lib.rs`（模块已声明）

**Interfaces:**
- Consumes: `TerminalSession`（Task 6）、`Peer`
- Produces:
  - `exec::Shell { PowerShell, Posix }`、`exec::probe_script(marker)`、`exec::parse_probe(out, marker) -> Option<Shell>`、`exec::strip_ansi(&str) -> String`、`exec::split_marker(text, marker) -> Option<(usize, String)>`、`exec::build_script(shell, cmd, marker) -> String`、`exec::parse_result(out, marker) -> Option<(String, i32)>`、`exec::Accum { new(limit), push(&str), finish() -> (String, u64) }`、`exec::ExecState { term: u32, shell: Shell }`
  - `Peer::ensure_exec_shell(&self) -> ToolResult<ExecState>`、`Peer::run_script(&self, script: &str, timeout_ms: u64, collect_limit: usize, cancel: &Cancel) -> ToolResult<ExecOutcome>`（`ExecOutcome { output: String, exit_code: Option<i32>, timed_out: bool, truncated_bytes: u64 }`）
  - `tools::terminal::tools()`：`airhand_terminal_open/write/read/resize/close`、`airhand_exec`

- [ ] **Step 1: 写纯函数测试**

```rust
// exec.rs 末尾
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_csi_and_osc() {
        assert_eq!(strip_ansi("\x1b[31mred\x1b[0m plain"), "red plain");
        assert_eq!(strip_ansi("a\x1b]0;title\x07b"), "ab");
    }

    #[test]
    fn split_marker_ignores_echoed_command_lines() {
        let text = "PS C:\\> Write-Output '__AIRHAND_EXEC_x__:0'\r\n__AIRHAND_EXEC_x__:0\r\nPS C:\\>";
        let (pos, code) = split_marker(text, "__AIRHAND_EXEC_x__").unwrap();
        assert_eq!(code, "0");
        assert!(text[..pos].contains("Write-Output"));
        assert!(!text[..pos].contains("__AIRHAND_EXEC_x__:0\n"));
    }

    #[test]
    fn parse_probe_detects_powershell_and_posix() {
        let ps = "PS C:\\> $PSVersionTable.PSVersion.Major; echo '__AH_PROBE__'\r\n7\r\n__AH_PROBE__\r\nPS C:\\>";
        assert_eq!(parse_probe(ps, "__AH_PROBE__"), Some(Shell::PowerShell));
        let sh = "$ $PSVersionTable.PSVersion.Major; echo '__AH_PROBE__'\r\n__AH_PROBE__\r\n$ ";
        assert_eq!(parse_probe(sh, "__AH_PROBE__"), Some(Shell::Posix));
    }

    #[test]
    fn posix_and_powershell_scripts_append_marker() {
        let s = build_script(Shell::Posix, "echo hi", "__M__");
        assert!(s.contains("echo hi") && s.contains("printf") && s.contains("__M__"));
        let p = build_script(Shell::PowerShell, "Write-Output hi", "__M__");
        assert!(p.contains("Write-Output hi") && p.contains("Write-Output \"__M__:$__ah_code\""));
    }

    #[test]
    fn parse_result_returns_exit_code_and_text() {
        let out = "echo hi\r\nhi\r\n__M__:3\r\n";
        let (text, code) = parse_result(out, "__M__").unwrap();
        assert_eq!(code, 3);
        assert!(text.contains("hi"));
    }

    #[test]
    fn accum_keeps_tail_and_counts_truncated_bytes() {
        let mut a = Accum::new(8);
        a.push("1234");
        a.push("5678");
        a.push("90");
        let (s, skipped) = a.finish();
        assert_eq!(skipped, 2);
        assert_eq!(s, "34567890");
        let _ = tokio::time::sleep(std::time::Duration::ZERO);
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp exec`
Expected: FAIL（模块不存在）

- [ ] **Step 3: 实现 `exec.rs`**

```rust
use std::time::Duration;

use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::Peer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    PowerShell,
    Posix,
}

#[derive(Debug, Clone, Copy)]
pub struct ExecState {
    pub term: u32,
    pub shell: Shell,
}

const PROBE_MARKER: &str = "__AIRHAND_SHELL_PROBE__";

pub fn probe_script() -> String {
    format!("$PSVersionTable.PSVersion.Major; echo '{PROBE_MARKER}'\n")
}

pub fn parse_probe(output: &str, marker: &str) -> Option<Shell> {
    let clean = strip_ansi(output);
    let pos = clean.lines().position(|l| l.trim() == marker)?;
    let before: Vec<&str> = clean.lines().take(pos).collect();
    let saw_number = before.iter().rev().take(8).any(|l| {
        let t = l.trim();
        !t.is_empty() && (t.chars().all(|c| c.is_ascii_digit()) || (t.starts_with("PS ") && t.contains("Major")))
    });
    let saw_version = before.iter().rev().take(8).any(|l| {
        let t = l.trim();
        !t.is_empty() && t.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    });
    if saw_number || saw_version { Some(Shell::PowerShell) } else { Some(Shell::Posix) }
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('[') => {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\x07' || c == '\x1b' {
                        if c == '\x1b' {
                            let _ = chars.next();
                        }
                        break;
                    }
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    out.replace("\r\n", "\n").replace('\r', "")
}

/// 找最后一行以 `<marker>:` 开头；返回 (该行之前的字节偏移, 冒号后的内容)
pub fn split_marker(text: &str, marker: &str) -> Option<(usize, String)> {
    let mut offset = 0usize;
    let mut found = None;
    for line in text.split_inclusive('\n') {
        let clean = line.trim_matches(['\r', '\n', ' ', '\t']);
        if let Some(rest) = clean.strip_prefix(marker).and_then(|r| r.strip_prefix(':')) {
            found = Some((offset, rest.trim().to_string()));
        }
        offset += line.len();
    }
    found
}

pub fn build_script(shell: Shell, command: &str, marker: &str) -> String {
    match shell {
        Shell::PowerShell => format!(
            "$global:LASTEXITCODE = 0\n{command}\n$__ah_code = if ($?) {{ if ($global:LASTEXITCODE -ne 0) {{ $global:LASTEXITCODE }} else {{ 0 }} }} else {{ if ($global:LASTEXITCODE -ne 0) {{ $global:LASTEXITCODE }} else {{ 1 }} }}\nWrite-Output \"{marker}:$__ah_code\"\n"
        ),
        Shell::Posix => format!(
            "{command}\n__ah_rc=$?\nprintf '\\n{marker}:%s\\n' \"$__ah_rc\"\n"
        ),
    }
}

pub fn parse_result(output: &str, marker: &str) -> Option<(String, i32)> {
    let clean = strip_ansi(output);
    let (pos, code) = split_marker(&clean, marker)?;
    let text = clean[..pos].trim_end_matches(['\n', ' ']).to_string();
    Some((text, code.parse().ok()?))
}

/// 只保留末尾 `limit` 字节（字符边界），前面的计入 skipped
pub struct Accum {
    pub text: String,
    pub skipped: u64,
    limit: usize,
}

impl Accum {
    pub fn new(limit: usize) -> Self {
        Self { text: String::new(), skipped: 0, limit }
    }
    pub fn push(&mut self, s: &str) {
        self.text.push_str(s);
        if self.text.len() > self.limit {
            let mut cut = self.text.len() - self.limit;
            while cut < self.text.len() && !self.text.is_char_boundary(cut) {
                cut += 1;
            }
            self.text.drain(..cut);
            self.skipped += cut as u64;
        }
    }
    pub fn finish(self) -> (String, u64) {
        (self.text, self.skipped)
    }
}

pub struct ExecOutcome {
    pub output: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated_bytes: u64,
}

fn marker(prefix: &str) -> String {
    format!("{prefix}{:08x}{:08x}", rand::random::<u32>(), rand::random::<u32>())
}

impl Peer {
    /// 取（必要时建立并探测）这个 peer 的专用 exec shell
    pub async fn ensure_exec_shell(&self) -> ToolResult<ExecState> {
        let mut slot = self.exec.lock().await;
        if let Some(s) = *slot {
            return Ok(s);
        }
        let term = self.terminal.open(120, 40).await?;
        let probe = marker("__AIRHAND_PROBE_");
        self.terminal.write(term, &probe_script())?;
        let mut acc = Accum::new(64 * 1024);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let shell = loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                let _ = self.terminal.close(term);
                return Err(ToolError::new("unsupported_shell", "the host shell didn't answer the probe")
                    .hint("the host's terminal shell may be cmd.exe; use airhand_terminal_* tools instead"));
            }
            let step = left.min(Duration::from_millis(500)).as_millis() as u64;
            let r = self.terminal.read(term, step, 64 * 1024, &Cancel::new()).await?;
            acc.push(&r.output);
            if let Some(shell) = parse_probe(&acc.text, &probe) {
                break shell;
            }
        };
        // 清掉探测留下的提示/回显
        let drain = peer_drain(&self.terminal, term).await;
        let _ = drain;
        let state = ExecState { term, shell };
        *slot = Some(state);
        Ok(state)
    }

    pub async fn run_script(
        &self,
        script: &str,
        timeout_ms: u64,
        collect_limit: usize,
        cancel: &Cancel,
    ) -> ToolResult<ExecOutcome> {
        let state = self.ensure_exec_shell().await?;
        let marker = marker("__AIRHAND_EXEC_");
        let full = build_script(state.shell, script, &marker);
        self.terminal.write(state.term, &full)?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.min(300_000));
        let mut acc = Accum::new(collect_limit + 256);
        loop {
            let r = self.terminal.read(state.term, 200, 64 * 1024, cancel).await?;
            acc.push(&r.output);
            if let Some((pos, code)) = split_marker(&acc.text, &marker) {
                let code: i32 = code.parse().unwrap_or(1);
                let body = acc.text[..pos].to_string();
                let clean = strip_ansi(&body);
                let mut out = Accum::new(collect_limit);
                out.push(&clean);
                let (output, skipped) = out.finish();
                return Ok(ExecOutcome { output, exit_code: Some(code), timed_out: false, truncated_bytes: acc.skipped + skipped });
            }
            if r.exited || r.closed.is_some() || r.failed.is_some() {
                let (output, skipped) = acc.finish();
                return Ok(ExecOutcome { output: strip_ansi(&output), exit_code: r.exit_code, timed_out: false, truncated_bytes: skipped });
            }
            let now = tokio::time::Instant::now();
            if now >= deadline || cancel.is_cancelled() {
                let _ = self.terminal.close(state.term);
                *self.exec.lock().await = None;
                let (output, skipped) = acc.finish();
                return Ok(ExecOutcome { output: strip_ansi(&output), exit_code: None, timed_out: true, truncated_bytes: skipped });
            }
        }
    }
}

async fn peer_drain(terminal: &crate::peer::terminal::TerminalSession, term: u32) -> String {
    let mut out = String::new();
    loop {
        let r = match terminal.read(term, 20, 64 * 1024, &Cancel::new()).await {
            Ok(r) => r,
            Err(_) => break,
        };
        out.push_str(&r.output);
        if r.output.is_empty() || r.timed_out {
            break;
        }
    }
    out
}
```

（`Platform` 未用可删；`map_problem`/`map_term_error` 未用可删；`Peer::terminal` 是 `Arc<TerminalSession>`，`TerminalSession::read` 接受 `&Cancel`，用 `&Cancel::new()` 时临时值生命周期没问题因为调用在本表达式内；`ensure_exec_shell` 里的 drain 是防止探测输出混入下一次 exec；`peer_drain` 命名冲突风险小可改 `drain_quiet`。）

在 `peer/mod.rs` 中 `PeerManager::connect` 之后 `Peer` 已有 `exec: Mutex<Option<ExecState>>`（Task 7 已加）。

`tools/terminal.rs`：

```rust
use std::sync::Arc;

use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::peer::PeerManager;
use crate::tools::{ToolDef, ToolOutput, schema_object, i_prop, s_prop};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_terminal_open",
            title: "Open a terminal on the peer",
            description: "Open a new interactive pseudo-terminal on the peer (runs the host user's shell). Use terminal_write to send input and terminal_read to read output. Returns a numeric `terminal` id valid for this peer.",
            read_only: false, destructive: false, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"),
                "cols": i_prop("Terminal columns, default 120"),
                "rows": i_prop("Terminal rows, default 30")
            }), &["peer"]),
            handler: open,
        },
        ToolDef {
            name: "airhand_terminal_write",
            title: "Write to a peer terminal",
            description: "Send UTF-8 text (keystrokes / pasted text, e.g. \"ls\\n\") to a terminal opened on the peer. Data is chunked internally.",
            read_only: false, destructive: true, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"),
                "terminal": i_prop("Terminal id returned by airhand_terminal_open"),
                "data": s_prop("Text to write (UTF-8)")
            }), &["peer", "terminal", "data"]),
            handler: write,
        },
        ToolDef {
            name: "airhand_terminal_read",
            title: "Read from a peer terminal",
            description: "Read buffered output from a terminal, waiting up to wait_ms for new output. Returns text, exit state and dropped byte count. timed_out=true with empty output just means nothing new arrived.",
            read_only: true, destructive: false, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"),
                "terminal": i_prop("Terminal id"),
                "wait_ms": i_prop("How long to wait for output, 0..30000 (default 1000)"),
                "max_bytes": i_prop("Maximum output bytes to return, 1..1048576 (default 65536)")
            }), &["peer", "terminal"]),
            handler: read,
        },
        ToolDef {
            name: "airhand_terminal_resize",
            title: "Resize a peer terminal",
            description: "Tell the peer terminal its new size in columns and rows.",
            read_only: false, destructive: false, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"),
                "terminal": i_prop("Terminal id"),
                "cols": i_prop("Columns"),
                "rows": i_prop("Rows")
            }), &["peer", "terminal", "cols", "rows"]),
            handler: resize,
        },
        ToolDef {
            name: "airhand_terminal_close",
            title: "Close a peer terminal",
            description: "End the shell running in a terminal on the peer. If the terminal already exited, this is a no-op.",
            read_only: false, destructive: true, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"),
                "terminal": i_prop("Terminal id")
            }), &["peer", "terminal"]),
            handler: close,
        },
        ToolDef {
            name: "airhand_exec",
            title: "Run a command on the peer",
            description: "Run a shell command on the peer non-interactively and return stdout+stderr text and the exit code. Uses a dedicated persistent shell per peer (PowerShell or POSIX sh; unsupported shells return unsupported_shell — use airhand_terminal_* then). A non-zero exit code is a normal result. Output is truncated to the last max_output_bytes bytes. For long-running or interactive programs use airhand_terminal_* instead.",
            read_only: false, destructive: true, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"),
                "command": s_prop("Command line / script to run in the peer shell"),
                "timeout_ms": i_prop("Timeout in ms, default 30000, max 300000"),
                "max_output_bytes": i_prop("Keep at most this many trailing output bytes, default 65536, max 1048576")
            }), &["peer", "command"]),
            handler: exec_tool,
        },
    ]
}

fn open(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<crate::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let cols = a.u32_or("cols", 120)?.clamp(20, 500) as u16;
        let rows = a.u32_or("rows", 30)?.clamp(5, 200) as u16;
        let term = peer.terminal.open(cols, rows).await?;
        Ok(ToolOutput::json(json!({"terminal": term})))
    })
}

fn write(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<crate::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        let written = peer.terminal.write(term, a.str("data")?)?;
        Ok(ToolOutput::json(json!({"written": written})))
    })
}

fn read(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> crate::tools::BoxFuture<crate::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        let r = peer.terminal.read(term, a.u64_or("wait_ms", 1000)?, a.u64_or("max_bytes", 65536)? as usize, &cancel).await?;
        Ok(ToolOutput::json(json!({
            "output": r.output,
            "bytes": r.output.len(),
            "exited": r.exited,
            "exit_code": r.exit_code,
            "timed_out": r.timed_out,
            "dropped_bytes": r.dropped_bytes
        })))
    })
}

fn resize(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<crate::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        peer.terminal.resize(term, a.u32_or("cols", 120)?.clamp(20, 500) as u16, a.u32_or("rows", 30)?.clamp(5, 200) as u16)?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn close(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<crate::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let term = a.u32_or("terminal", 0)?;
        peer.terminal.close(term)?;
        if let Some(state) = *peer.exec.lock().await && state.term == term {
            *peer.exec.lock().await = None;
        }
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn exec_tool(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> crate::tools::BoxFuture<crate::tools::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let command = a.str("command")?;
        let timeout_ms = a.u64_or("timeout_ms", 30_000)?.min(300_000);
        let max_out = a.u64_or("max_output_bytes", 65_536)?.min(1_048_576) as usize;
        let started = std::time::Instant::now();
        let out = peer.run_script(command, timeout_ms, max_out, &cancel).await?;
        Ok(ToolOutput::json(json!({
            "output": out.output,
            "exit_code": out.exit_code,
            "timed_out": out.timed_out,
            "duration_ms": started.elapsed().as_millis() as u64,
            "truncated_bytes": out.truncated_bytes
        })))
    })
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp exec`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/peer/exec.rs crates/airhand-mcp/src/tools/terminal.rs
git commit -m "feat(client): add terminal tools and exec wrapper"
```

---

### Task 9: 桌面会话、截图（关键帧解码/缩放/PNG）与画面工具

**Files:**
- Create: `crates/airhand-mcp/src/peer/desktop.rs`、`src/peer/decode.rs`、`src/tools/screen.rs`
- Modify: `crates/airhand-mcp/src/peer/mod.rs`（`Peer::ensure_desktop`）

**Interfaces:**
- Consumes: `ControllerService::{connect, command, ack}`、`SessionEvent`、`SessionUi`、`VideoHeader`、`media::payload`、`openh264`、`png`
- Produces:
  - `decode::decode_h264_keyframe(data, width, height) -> Result<Vec<u8>, String>`（RGB8）
  - `decode::downscale_rgb(src, sw, sh, max_width) -> (Vec<u8>, u32, u32)`、`decode::encode_png_rgb(w, h, rgb) -> Result<Vec<u8>, String>`
  - `DesktopSession { svc, sid: OnceLock<u32>, state: Arc<DesktopState>, _guard }`（`impl SessionUi`）；`new(svc, guard)`、`bind(sid)`、`wait_hello(timeout) -> ToolResult<HelloInfo>`、`ensure_display(display: Option<u8>) -> ToolResult<DisplayInfo>`、`screenshot(display: Option<u8>, max_width: u32, cancel: &Cancel) -> ToolResult<ScreenshotOut>`、`input(events) -> ToolResult<()>`、`command(Command)`、`wait_clipboard(wait_ms) -> (String, bool)`、`clipboard_text() -> Option<String>`、`set_clipboard(text)`、`status_json() -> Value`
  - `Peer::ensure_desktop(&self) -> ToolResult<Arc<DesktopSession>>`
  - `tools::screen::tools()`：`airhand_displays`、`airhand_screenshot`

- [ ] **Step 1: 写纯函数测试（`decode.rs` + `desktop.rs` 的帧选择）**

```rust
// decode.rs 末尾
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn downscale_keeps_aspect_and_reduces() {
        let src = vec![255u8; 4 * 2 * 3];
        let (out, w, h) = downscale_rgb(&src, 4, 2, 2);
        assert_eq!((w, h), (2, 1));
        assert_eq!(out.len(), 2 * 1 * 3);
        let (same, w, h) = downscale_rgb(&src, 4, 2, 0);
        assert_eq!((w, h), (4, 2));
        assert_eq!(same.len(), src.len());
    }
    #[test]
    fn png_has_signature_and_ihdr_size() {
        let rgb = vec![10u8; 8 * 4 * 3];
        let png = encode_png_rgb(8, 4, &rgb).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 8);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 4);
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp decode`
Expected: FAIL

- [ ] **Step 3: 实现 `decode.rs`**

```rust
use openh264::decoder::Decoder;
use openh264::formats::YUVSource;

/// 只解一帧关键帧（IDR），返回 RGB8（w*h*3）
pub fn decode_h264_keyframe(data: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let mut dec = Decoder::new().map_err(|e| format!("can't start the H.264 decoder: {e}"))?;
    let yuv = dec
        .decode(data)
        .map_err(|e| format!("can't decode the keyframe: {e}"))?
        .ok_or_else(|| "the keyframe contained no picture".to_string())?;
    let (w, h) = yuv.dimensions();
    if (w as u32, h as u32) != (width, height) {
        return Err(format!("decoded frame is {w}x{h}, expected {width}x{height}"));
    }
    let mut rgb = vec![0u8; yuv.estimate_rgb_u8_size()];
    yuv.write_rgb8(&mut rgb);
    Ok(rgb)
}

pub fn downscale_rgb(src: &[u8], sw: u32, sh: u32, max_width: u32) -> (Vec<u8>, u32, u32) {
    if max_width == 0 || sw <= max_width || sw == 0 || sh == 0 {
        return (src.to_vec(), sw, sh);
    }
    let dw = max_width;
    let dh = (((sh as u64) * (dw as u64) + (sw as u64) / 2) / (sw as u64)).max(1) as u32;
    let mut out = vec![0u8; (dw as usize) * (dh as usize) * 3];
    for y in 0..dh {
        let sy = ((y as u64) * (sh as u64) / (dh as u64)) as usize;
        for x in 0..dw {
            let sx = ((x as u64) * (sw as u64) / (dw as u64)) as usize;
            let si = (sy * sw as usize + sx) * 3;
            let di = (y as usize * dw as usize + x as usize) * 3;
            out[di..di + 3].copy_from_slice(&src[si..si + 3]);
        }
    }
    (out, dw, dh)
}

pub fn encode_png_rgb(width: u32, height: u32, rgb: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| e.to_string())?;
        writer.write_image_data(rgb).map_err(|e| e.to_string())?;
    }
    Ok(out)
}
```

`desktop.rs` 关键实现（含 `DesktopState`、`DesktopSession`、`PeerManager::ensure_desktop`）：

```rust
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use airhand_link::Problem;
use airhand_link::console::SessionGuard;
use airhand_link::controller::{Command, ConnectOptions, ControllerService, Frontend, SessionEvent, SessionUi, UiClosed};
use airhand_proto::media::{self, Kind, VideoHeader};
use airhand_proto::session::{Codec, DisplayInfo, InputEvent, Platform, QualitySettings};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult, map_problem};
use crate::peer::decode;
use crate::peer::Peer;

#[derive(Debug, Clone)]
pub struct HelloInfo {
    pub displays: Vec<DisplayInfo>,
    pub current: u8,
    pub platform: Platform,
}

#[derive(Debug, Clone)]
pub struct KeyFrame {
    pub seq: u32,
    pub width: u16,
    pub height: u16,
    pub rgb: Vec<u8>, // 已解码好，避免重复解码；on_packet 里解码
    pub captured_at: Instant,
}

struct Inner {
    hello: Option<HelloInfo>,
    displays: Vec<DisplayInfo>,
    current: u8,
    selected: u8,
    encoder: Option<Value>,
    last_seq: Option<u32>,
    key: Option<KeyFrame>,
    clipboard: Option<String>,
    clipboard_seq: u64,
    notice: Option<Value>,
    closed: Option<Problem>,
}

pub struct DesktopState {
    inner: Mutex<Inner>,
    notify: Notify,
}

impl DesktopState {
    fn new() -> Self {
        Self {
            inner: Mutex::new(Inner { hello: None, displays: Vec::new(), current: 0, selected: 0, encoder: None, last_seq: None, key: None, clipboard: None, clipboard_seq: 0, notice: None, closed: None }),
            notify: Notify::new(),
        }
    }
    fn display(&self, index: Option<u8>) -> ToolResult<DisplayInfo> {
        let g = self.inner.lock().unwrap();
        let idx = index.unwrap_or(g.current);
        g.displays.iter().find(|d| d.index == idx).cloned().ok_or_else(|| ToolError::new("display_not_found", format!("the peer has no display {idx}")))
    }
    fn on_event(&self, ev: &SessionEvent) {
        {
            let mut g = self.inner.lock().unwrap();
            match ev {
                SessionEvent::Hello { displays, current, platform, .. } => {
                    g.hello = Some(HelloInfo { displays: displays.clone(), current: *current, platform: *platform });
                    g.displays = displays.clone();
                    g.current = *current;
                    g.selected = *current;
                }
                SessionEvent::Displays { displays, current, .. } => {
                    g.displays = displays.clone();
                    g.current = *current;
                }
                SessionEvent::Encoder { stream: 0, codec, name, hardware, width, height, .. } => {
                    g.encoder = Some(json!({"codec": codec, "name": name, "hardware": hardware, "width": width, "height": height}));
                }
                SessionEvent::Clipboard { text } => {
                    g.clipboard = Some(text.clone());
                    g.clipboard_seq += 1;
                }
                SessionEvent::Notice { notice } => g.notice = Some(serde_json::to_value(notice).unwrap_or(Value::Null)),
                SessionEvent::Closed { reason, .. } => g.closed = Some(reason.clone()),
                _ => {}
            }
        }
        self.notify.notify_waiters();
    }
}

pub struct DesktopSession {
    svc: Arc<ControllerService>,
    sid: OnceLock<u32>,
    state: Arc<DesktopState>,
    _guard: Option<SessionGuard>,
    shot_gen: std::sync::atomic::AtomicU64,
}

pub struct ScreenshotOut {
    pub display: u8,
    pub width: u32,
    pub height: u32,
    pub image_width: u32,
    pub image_height: u32,
    pub scale: f32,
    pub png: Vec<u8>,
}

impl DesktopSession {
    pub fn new(svc: Arc<ControllerService>, guard: Option<SessionGuard>) -> Arc<Self> {
        Arc::new(Self { svc, sid: OnceLock::new(), state: Arc::new(DesktopState::new()), _guard: guard, shot_gen: std::sync::atomic::AtomicU64::new(0) })
    }
    pub fn bind(self: &Arc<Self>, sid: u32) {
        let _ = self.sid.set(sid);
    }
    fn sid(&self) -> ToolResult<u32> {
        self.sid.get().copied().ok_or_else(|| ToolError::new("session_ended", "the desktop session isn't ready yet"))
    }
    fn cmd(&self, cmd: Command) -> ToolResult<()> {
        self.svc.command(cmd).map_err(map_problem)
    }
    pub(crate) fn settings(&self, paused: bool) -> QualitySettings {
        QualitySettings { fps: 5, bitrate_kbps: 20_000, max_short: 0, adaptive: false, codec: Codec::H264, draw_cursor: true, video_paused: paused, riv_video_mask: 0 }
    }

    pub async fn wait_hello(&self, timeout: Duration) -> ToolResult<HelloInfo> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            {
                let g = self.state.inner.lock().unwrap();
                if let Some(h) = &g.hello {
                    return Ok(h.clone());
                }
                if let Some(p) = &g.closed {
                    return Err(map_problem(p.clone()));
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ToolError::new("timeout", "the host didn't answer the desktop session handshake"));
            }
            let notified = self.state.notify.notified();
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    pub async fn ensure_display(&self, display: Option<u8>) -> ToolResult<DisplayInfo> {
        let info = self.state.display(display)?;
        self.cmd(Command::Display { sid: self.sid()?, index: info.index })?;
        let me = self;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            {
                let mut g = me.state.inner.lock().unwrap();
                if g.current == info.index {
                    g.selected = info.index;
                    return Ok(info);
                }
                if let Some(p) = &g.closed {
                    return Err(map_problem(p.clone()));
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(ToolError::new("timeout", "the host didn't switch the display in time"));
            }
            let notified = me.state.notify.notified();
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    pub async fn screenshot(self: &Arc<Self>, display: Option<u8>, max_width: u32, cancel: &Cancel) -> ToolResult<ScreenshotOut> {
        let target = self.ensure_display(display).await?;
        let baseline = {
            let g = self.state.inner.lock().unwrap();
            g.last_seq.unwrap_or(0)
        };
        self.cmd(Command::Settings { sid: self.sid()?, settings: self.settings(false) })?;
        self.cmd(Command::Keyframe { sid: self.sid()?, stream: 0 })?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let frame = loop {
            {
                let mut g = self.state.inner.lock().unwrap();
                if let Some(k) = &g.key && k.seq != baseline && k.seq.wrapping_sub(baseline) > 0 {
                    let k = k.clone();
                    g.key = None;
                    break k;
                }
                if let Some(p) = &g.closed {
                    return Err(map_problem(p.clone()));
                }
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() || cancel.is_cancelled() {
                return Err(ToolError::new("timeout", "the host didn't send a fresh keyframe in time").hint("check the host screen state; it may be locked or missing capture permission"));
            }
            let notified = self.state.notify.notified();
            let _ = tokio::time::timeout(left, notified).await;
        };
        let _ = self.cmd(Command::Settings { sid: self.sid()?, settings: self.settings(true) }); // 先尝试立刻暂停；若失败不影响截图
        let native_w = target.width.max(1) as u32;
        let native_h = target.height.max(1) as u32;
        let (rgb, img_w, img_h) = decode::downscale_rgb(&frame.rgb, frame.width as u32, frame.height as u32, max_width);
        let png = decode::encode_png_rgb(img_w, img_h, &rgb).map_err(|e| ToolError::new("screenshot_failed", e))?;
        Ok(ScreenshotOut { display: target.index, width: native_w, height: native_h, image_width: img_w, image_height: img_h, scale: img_w as f32 / native_w as f32, png })
    }

    pub async fn input(&self, events: Vec<InputEvent>) -> ToolResult<()> {
        self.cmd(Command::Input { sid: self.sid()?, events })
    }

    pub fn clipboard(&self) -> Option<String> {
        self.state.inner.lock().unwrap().clipboard.clone()
    }

    pub fn set_clipboard(&self, text: String) -> ToolResult<()> {
        self.cmd(Command::Clipboard { sid: self.sid()?, text })
    }

    pub async fn wait_clipboard(&self, wait_ms: u64) -> (String, bool) {
        let start_seq = self.state.inner.lock().unwrap().clipboard_seq;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(5000));
        loop {
            let (text, seq) = {
                let g = self.state.inner.lock().unwrap();
                (g.clipboard.clone().unwrap_or_default(), g.clipboard_seq)
            };
            if seq != start_seq || tokio::time::Instant::now() >= deadline {
                return (text, seq != start_seq);
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return (text, false);
            }
            let notified = self.state.notify.notified();
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    pub fn status_json(&self) -> Value {
        let g = self.state.inner.lock().unwrap();
        json!({
            "open": true,
            "display": g.current,
            "displays": g.displays,
            "encoder": g.encoder,
            "paused": true
        })
    }
}

impl SessionUi for DesktopSession {
    fn packet(&self, packet: Vec<u8>) -> Result<(), UiClosed> {
        if Kind::of(&packet) != Some(Kind::Video) {
            return Ok(());
        }
        let Some(h) = VideoHeader::decode_any(&packet) else { return Ok(()) };
        if h.stream == 0 {
            if let Some(sid) = self.sid.get().copied() {
                let _ = self.svc.ack(sid, h.stream, h.seq);
            }
            let new_key = h.key && h.codec == Codec::H264;
            if new_key {
                let payload = media::payload(&packet).map(|p| p.to_vec());
                let mut g = self.state.inner.lock().unwrap();
                g.last_seq = Some(h.seq);
                if let Some(data) = payload {
                    if let Ok(rgb) = decode::decode_h264_keyframe(&data, h.width as u32, h.height as u32) {
                        g.key = Some(KeyFrame { seq: h.seq, width: h.width, height: h.height, rgb, captured_at: Instant::now() });
                    }
                }
            } else {
                self.state.inner.lock().unwrap().last_seq = Some(h.seq);
            }
        }
        self.state.notify.notify_waiters();
        Ok(())
    }
    fn event(&self, event: SessionEvent) -> Result<(), UiClosed> {
        self.state.on_event(&event);
        Ok(())
    }
}
```

`Peer` 没有 `svc` 字段，所以 `ensure_desktop` 放在 `PeerManager`（`peer/mod.rs`）：

```rust
impl PeerManager {
    pub async fn ensure_desktop(&self, peer: &Peer) -> ToolResult<Arc<DesktopSession>> {
        let mut slot = peer.desktop.lock().await;
        if let Some(d) = slot.as_ref() {
            return Ok(d.clone());
        }
        let svc = self.service().await?;
        let guard = self.env.session_guard.map(|new| new());
        let session = DesktopSession::new(svc.clone(), guard);
        let opts = ConnectOptions {
            host_key: Some(peer.host_key.clone()),
            settings: session.settings(true),
            ..ConnectOptions::default()
        };
        let info = svc.connect(&peer.code, opts, session.clone(), Frontend::Browser).await.map_err(map_problem)?;
        session.bind(info.sid);
        session.wait_hello(Duration::from_secs(10)).await?;
        *slot = Some(session.clone());
        Ok(session)
    }
}
```

（`DesktopSession::settings` 改成 `pub(crate) fn settings`，`PeerManager::ensure_desktop` 用到它；`opts.settings` 初始 `video_paused=true`，桌面会话一开始不推视频。）

`tools/screen.rs`（tools 里 `Airhand` 两个工具）：

```rust
use std::sync::Arc;
use serde_json::{Value, json};
use crate::args::Args;
use crate::cancel::Cancel;
use crate::peer::PeerManager;
use crate::tools::{ToolDef, ToolOutput, schema_object, i_prop, s_prop};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_displays",
            title: "List the peer's displays",
            description: "List displays on the peer (index, name, native pixel size, primary). Opens the desktop session on first use. Read-only.",
            read_only: true, destructive: false, open_world: true,
            schema: schema_object(json!({"peer": s_prop("Peer handle")}), &["peer"]),
            handler: displays,
        },
        ToolDef {
            name: "airhand_screenshot",
            title: "Screenshot the peer's display",
            description: "Capture a fresh PNG screenshot of one display (default: the currently selected one). Returns metadata (display, native width/height, image_width/image_height, scale) plus an image/png content block. Mouse tool coordinates are native display pixels (the `width`/`height` values). `max_width` scales the returned image down (0 = native).",
            read_only: true, destructive: false, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"),
                "display": i_prop("Display index from airhand_displays (default: current)"),
                "max_width": i_prop("Maximum width of the returned PNG in pixels; 0 = native (default 0)")
            }), &["peer"]),
            handler: screenshot,
        },
    ]
}

fn displays(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<crate::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let d = peers.ensure_desktop(&peer).await?;
        let hello = d.wait_hello(std::time::Duration::from_secs(10)).await?;
        Ok(ToolOutput::json(json!({
            "displays": hello.displays.iter().map(|x| json!({"index": x.index, "name": x.name, "width": x.width, "height": x.height, "primary": x.primary, "x": x.x, "y": x.y})).collect::<Vec<_>>(),
            "current": hello.current
        })))
    })
}

fn screenshot(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> crate::tools::BoxFuture<crate::tools::ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let display = a.opt_u32("display")?.map(|v| v as u8);
        let max_width = a.u32_or("max_width", 0)?.min(16_384);
        let d = peers.ensure_desktop(&peer).await?;
        d.wait_hello(std::time::Duration::from_secs(10)).await?;
        let shot = d.screenshot(display, max_width, &cancel).await?;
        let meta = json!({
            "display": shot.display,
            "width": shot.width,
            "height": shot.height,
            "image_width": shot.image_width,
            "image_height": shot.image_height,
            "scale": shot.scale
        });
        Ok(ToolOutput::Image { meta, png: shot.png })
    })
}
```

Task 7 的 `status` 工具里把 `desktop_open` 换成：

```rust
let desktop = { let d = peer.desktop.lock().await; d.as_ref().map(|s| s.status_json()) };
...
"desktop": desktop
```

并在 `peer/mod.rs` 加 `PeerManager::ensure_desktop`；`desktop.rs` 的 `DesktopSession::settings` 改成 `pub(crate) fn settings`。

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp decode`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/peer/decode.rs crates/airhand-mcp/src/peer/desktop.rs crates/airhand-mcp/src/peer/mod.rs crates/airhand-mcp/src/tools/screen.rs
git commit -m "feat(client): capture screenshots over the desktop session"
```

---

### Task 10: 输入工具（键位映射、坐标、点击/拖动/滚动/文本）

**Files:**
- Create: `crates/airhand-mcp/src/peer/keys.rs`、`src/tools/input.rs`

**Interfaces:**
- Produces:
  - `keys::key_code(name: &str) -> Option<String>`（W3C `KeyboardEvent.code`）
  - `keys::parse_combo(combo: &str) -> ToolResult<Vec<InputEvent>>`（modifiers down → key down/up → modifiers up）
  - `keys::mouse_button(name: &str) -> Option<MouseButton>`
  - `tools::input::tools()`：`airhand_mouse_move/click/drag/scroll/key/type_text`

- [ ] **Step 1: 写测试**

```rust
// keys.rs 末尾
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_combo_to_press_and_release() {
        let ev = parse_combo("ctrl+shift+p").unwrap();
        assert_eq!(ev, vec![
            InputEvent::Key { code: "ControlLeft".into(), down: true, caps_lock: None },
            InputEvent::Key { code: "ShiftLeft".into(), down: true, caps_lock: None },
            InputEvent::Key { code: "KeyP".into(), down: true, caps_lock: None },
            InputEvent::Key { code: "KeyP".into(), down: false, caps_lock: None },
            InputEvent::Key { code: "ShiftLeft".into(), down: false, caps_lock: None },
            InputEvent::Key { code: "ControlLeft".into(), down: false, caps_lock: None },
        ]);
    }
    #[test]
    fn maps_named_and_character_keys() {
        assert_eq!(key_code("enter").as_deref(), Some("Enter"));
        assert_eq!(key_code("f5").as_deref(), Some("F5"));
        assert_eq!(key_code("a").as_deref(), Some("KeyA"));
        assert_eq!(key_code("7").as_deref(), Some("Digit7"));
        assert_eq!(key_code(",").as_deref(), Some("Comma"));
        assert!(parse_combo("p+ctrl").is_err());
        assert!(parse_combo("ctrl+nope").is_err());
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp keys`
Expected: FAIL

- [ ] **Step 3: 实现 `keys.rs`**

```rust
use airhand_proto::session::{InputEvent, MouseButton};

use crate::error::{ToolError, ToolResult};

pub fn key_code(name: &str) -> Option<String> {
    let n = name.trim();
    if n.len() == 1 {
        let c = n.chars().next().unwrap();
        if c.is_ascii_alphabetic() {
            return Some(format!("Key{}", c.to_ascii_uppercase()));
        }
        if c.is_ascii_digit() {
            return Some(format!("Digit{c}"));
        }
    }
    let lower = n.to_ascii_lowercase();
    let fixed = match lower.as_str() {
        "enter" | "return" => "Enter",
        "tab" => "Tab",
        "esc" | "escape" => "Escape",
        "space" | "spacebar" => "Space",
        "backspace" | "back" => "Backspace",
        "delete" | "del" => "Delete",
        "insert" | "ins" => "Insert",
        "home" => "Home",
        "end" => "End",
        "pageup" | "pgup" => "PageUp",
        "pagedown" | "pgdn" => "PageDown",
        "up" | "arrowup" => "ArrowUp",
        "down" | "arrowdown" => "ArrowDown",
        "left" | "arrowleft" => "ArrowLeft",
        "right" | "arrowright" => "ArrowRight",
        "printscreen" | "prtsc" => "PrintScreen",
        "pause" => "Pause",
        "contextmenu" | "menu" => "ContextMenu",
        "`" | "backquote" => "Backquote",
        "-" | "minus" => "Minus",
        "=" | "equal" => "Equal",
        "[" | "bracketleft" => "BracketLeft",
        "]" | "bracketright" => "BracketRight",
        "\\" | "backslash" => "Backslash",
        ";" | "semicolon" => "Semicolon",
        "'" | "quote" => "Quote",
        "," | "comma" => "Comma",
        "." | "period" => "Period",
        "/" | "slash" => "Slash",
        "f1" => "F1", "f2" => "F2", "f3" => "F3", "f4" => "F4", "f5" => "F5", "f6" => "F6",
        "f7" => "F7", "f8" => "F8", "f9" => "F9", "f10" => "F10", "f11" => "F11", "f12" => "F12",
        _ => return None,
    };
    Some(fixed.to_string())
}

fn modifier(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => Some("ControlLeft"),
        "shift" => Some("ShiftLeft"),
        "alt" | "option" => Some("AltLeft"),
        "meta" | "cmd" | "command" | "win" | "super" => Some("MetaLeft"),
        _ => None,
    }
}

pub fn parse_combo(combo: &str) -> ToolResult<Vec<InputEvent>> {
    let parts: Vec<&str> = combo.split('+').map(str::trim).filter(|s| !s.is_empty()).collect();
    let Some((key, mods)) = parts.split_last() else {
        return Err(ToolError::invalid("empty key combo"));
    };
    let mut modifier_codes = Vec::new();
    for m in mods {
        let Some(code) = modifier(m) else {
            return Err(ToolError::invalid(format!("`{m}` isn't a modifier (use ctrl, shift, alt, meta)")));
        };
        if !modifier_codes.contains(&code) {
            modifier_codes.push(code);
        }
    }
    let Some(code) = key_code(key) else {
        return Err(ToolError::invalid(format!("unknown key `{key}`")));
    };
    let mut events: Vec<InputEvent> = modifier_codes.iter().map(|c| InputEvent::Key { code: (*c).into(), down: true, caps_lock: None }).collect();
    events.push(InputEvent::Key { code: code.clone(), down: true, caps_lock: None });
    events.push(InputEvent::Key { code, down: false, caps_lock: None });
    for c in modifier_codes.iter().rev() {
        events.push(InputEvent::Key { code: (*c).into(), down: false, caps_lock: None });
    }
    Ok(events)
}

pub fn mouse_button(name: &str) -> Option<MouseButton> {
    match name.trim().to_ascii_lowercase().as_str() {
        "left" => Some(MouseButton::Left),
        "right" => Some(MouseButton::Right),
        "middle" => Some(MouseButton::Middle),
        "back" => Some(MouseButton::Back),
        "forward" => Some(MouseButton::Forward),
        _ => None,
    }
}
```

`tools/input.rs`（完整）：

```rust
use std::sync::Arc;
use std::time::Duration;

use airhand_proto::session::InputEvent;
use serde_json::{Value, json};

use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::PeerManager;
use crate::peer::desktop::DesktopSession;
use crate::peer::keys;
use crate::tools::{BoxFuture, ToolDef, ToolOutput, i_prop, n_prop, s_prop, schema_object};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_mouse_move", title: "Move the peer pointer",
            description: "Move the peer's mouse pointer to (x, y) in native display pixels of the chosen display (default: current).",
            read_only: false, destructive: true, open_world: true,
            schema: || schema_object(json!({
                "peer": s_prop("Peer handle"),
                "x": n_prop("X in native display pixels (same space as the screenshot's width)"),
                "y": n_prop("Y in native display pixels (same space as the screenshot's height)"),
                "display": i_prop("Display index from airhand_displays (default: current)")
            }), &["peer", "x", "y"]),
            handler: mouse_move,
        },
        ToolDef {
            name: "airhand_mouse_click", title: "Click on the peer",
            description: "Move the pointer to (x, y) in native display pixels and click the given button `count` times (1..10).",
            read_only: false, destructive: true, open_world: true,
            schema: || schema_object(json!({
                "peer": s_prop("Peer handle"),
                "x": n_prop("X in native display pixels"), "y": n_prop("Y in native display pixels"),
                "display": i_prop("Display index from airhand_displays (default: current)"),
                "button": s_prop("left (default), right, middle, back or forward"),
                "count": i_prop("Number of clicks, 1..10 (default 1)")
            }), &["peer", "x", "y"]),
            handler: mouse_click,
        },
        ToolDef {
            name: "airhand_mouse_drag", title: "Drag on the peer",
            description: "Press the chosen button at (from_x, from_y), move in interpolated steps to (to_x, to_y) over duration_ms, then release. All coordinates are native display pixels.",
            read_only: false, destructive: true, open_world: true,
            schema: || schema_object(json!({
                "peer": s_prop("Peer handle"),
                "from_x": n_prop("Start X in native display pixels"), "from_y": n_prop("Start Y in native display pixels"),
                "to_x": n_prop("End X in native display pixels"), "to_y": n_prop("End Y in native display pixels"),
                "button": s_prop("left (default), right, middle, back or forward"),
                "duration_ms": i_prop("Drag duration in ms, 30..10000 (default 300)"),
                "display": i_prop("Display index (default: current)")
            }), &["peer", "from_x", "from_y", "to_x", "to_y"]),
            handler: mouse_drag,
        },
        ToolDef {
            name: "airhand_scroll", title: "Scroll on the peer",
            description: "Move to (x, y) in native display pixels and turn the wheel: positive `vertical` scrolls up (content moves down), positive `horizontal` scrolls right. Units are notches (1 notch = one wheel detent), -100..=100.",
            read_only: false, destructive: true, open_world: true,
            schema: || schema_object(json!({
                "peer": s_prop("Peer handle"),
                "x": n_prop("X in native display pixels"), "y": n_prop("Y in native display pixels"),
                "display": i_prop("Display index from airhand_displays (default: current)"),
                "vertical": i_prop("Vertical notches, positive = up (-100..=100, default 0)"),
                "horizontal": i_prop("Horizontal notches, positive = right (-100..=100, default 0)")
            }), &["peer", "x", "y"]),
            handler: scroll,
        },
        ToolDef {
            name: "airhand_key", title: "Press keys on the peer",
            description: "Press and release a key or chord, e.g. \"enter\", \"f5\", \"ctrl+shift+p\", \"alt+tab\". Modifiers: ctrl, shift, alt, meta (cmd/win).",
            read_only: false, destructive: true, open_world: true,
            schema: || schema_object(json!({"peer": s_prop("Peer handle"), "combo": s_prop("Key or chord like ctrl+shift+p")}), &["peer", "combo"]),
            handler: key,
        },
        ToolDef {
            name: "airhand_type_text", title: "Type text on the peer",
            description: "Type a Unicode string into the focused window on the peer (uses the host's text input path, no key-name mapping).",
            read_only: false, destructive: true, open_world: true,
            schema: || schema_object(json!({"peer": s_prop("Peer handle"), "text": s_prop("Text to type (1..100000 characters)")}), &["peer", "text"]),
            handler: type_text,
        },
    ]
}

async fn desktop(peers: &PeerManager, peer: &crate::peer::Peer) -> ToolResult<Arc<DesktopSession>> {
    let d = peers.ensure_desktop(peer).await?;
    d.wait_hello(Duration::from_secs(10)).await?;
    Ok(d)
}

async fn point(peers: &PeerManager, peer: &crate::peer::Peer, a: &Args) -> ToolResult<(Arc<DesktopSession>, f32, f32, u8)> {
    let d = desktop(peers, peer).await?;
    let target = d.ensure_display(a.opt_u32("display")?.map(|v| v as u8)).await?;
    let x = a.f64("x")?;
    let y = a.f64("y")?;
    if !(0.0..=target.width as f64).contains(&x) || !(0.0..=target.height as f64).contains(&y) {
        return Err(ToolError::invalid(format!("point ({x}, {y}) is outside display {} ({}x{})", target.index, target.width, target.height)));
    }
    Ok((d, (x / target.width as f64) as f32, (y / target.height as f64) as f32, target.index))
}

fn button_of(a: &Args) -> ToolResult<airhand_proto::session::MouseButton> {
    keys::mouse_button(a.opt_str("button")?.unwrap_or("left"))
        .ok_or_else(|| ToolError::invalid("button must be left, right, middle, back or forward"))
}

fn mouse_move(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        d.input(vec![InputEvent::MouseMove { x, y, stream: 0 }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn mouse_click(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let button = button_of(&a)?;
        let count = a.u32_or("count", 1)?;
        if !(1..=10).contains(&count) {
            return Err(ToolError::invalid("count must be 1..10"));
        }
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        let mut events = vec![InputEvent::MouseMove { x, y, stream: 0 }];
        for _ in 0..count {
            events.push(InputEvent::MouseButton { button, down: true });
            events.push(InputEvent::MouseButton { button, down: false });
        }
        d.input(events).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn mouse_drag(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let button = button_of(&a)?;
        let duration_ms = a.u64_or("duration_ms", 300)?.clamp(30, 10_000);
        let d = desktop(&peers, &peer).await?;
        let target = d.ensure_display(a.opt_u32("display")?.map(|v| v as u8)).await?;
        let (fx, fy) = (a.f64("from_x")?, a.f64("from_y")?);
        let (tx, ty) = (a.f64("to_x")?, a.f64("to_y")?);
        for (x, y) in [(fx, fy), (tx, ty)] {
            if !(0.0..=target.width as f64).contains(&x) || !(0.0..=target.height as f64).contains(&y) {
                return Err(ToolError::invalid(format!("point ({x}, {y}) is outside display {} ({}x{})", target.index, target.width, target.height)));
            }
        }
        let nx = |x: f64| (x / target.width as f64) as f32;
        let ny = |y: f64| (y / target.height as f64) as f32;
        let steps = (duration_ms / 15).clamp(2, 60);
        d.input(vec![
            InputEvent::MouseMove { x: nx(fx), y: ny(fy), stream: 0 },
            InputEvent::MouseButton { button, down: true },
        ]).await?;
        for i in 1..=steps {
            let t = i as f64 / steps as f64;
            tokio::time::sleep(Duration::from_millis((duration_ms / steps).max(1))).await;
            d.input(vec![InputEvent::MouseMove { x: nx(fx + (tx - fx) * t), y: ny(fy + (ty - fy) * t), stream: 0 }]).await?;
        }
        d.input(vec![InputEvent::MouseButton { button, down: false }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn scroll(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let int = |key: &str| -> ToolResult<i64> {
            match a.raw().get(key) {
                None => Ok(0),
                Some(v) => v.as_i64().ok_or_else(|| ToolError::invalid(format!("`{key}` must be an integer"))),
            }
        };
        let (vertical, horizontal) = (int("vertical")?, int("horizontal")?);
        if vertical.abs() > 100 || horizontal.abs() > 100 {
            return Err(ToolError::invalid("scroll amounts are limited to -100..=100 notches"));
        }
        let (d, x, y, _) = point(&peers, &peer, &a).await?;
        d.input(vec![
            InputEvent::MouseMove { x, y, stream: 0 },
            InputEvent::Wheel { dx: (horizontal * 120) as i16, dy: (vertical * 120) as i16 },
        ]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn key(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let events = keys::parse_combo(a.str("combo")?)?;
        let d = desktop(&peers, &peer).await?;
        d.input(events).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}

fn type_text(peers: Arc<PeerManager>, args: Value, _: Cancel) -> BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let text = a.str("text")?;
        if text.is_empty() || text.chars().count() > 100_000 {
            return Err(ToolError::invalid("text must be 1..100000 characters"));
        }
        let d = desktop(&peers, &peer).await?;
        d.input(vec![InputEvent::Text { text: text.to_owned() }]).await?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp keys`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/peer/keys.rs crates/airhand-mcp/src/tools/input.rs
git commit -m "feat(client): add pointer and keyboard input tools"
```

---

### Task 11: 剪贴板工具与文件工具

**Files:**
- Create: `crates/airhand-mcp/src/tools/clipboard.rs`、`crates/airhand-mcp/src/peer/files.rs`、`src/tools/files.rs`

**Interfaces:**
- Produces:
  - `files::sh_quote(&str) -> String`、`files::ps_quote(&str) -> String`、`files::wrap76(&str) -> String`
  - `files::read_script(shell: Shell, platform: Platform, path: &str, offset: u64, max_bytes: u32) -> String`（包含 `__AIRHAND_FILE_BEGIN__` / `__AIRHAND_FILE_END__:<size>`）
  - `files::write_script(shell: Shell, platform: Platform, path: &str, base64: &str, append: bool) -> String`
  - `files::parse_read(output: &str) -> Result<(Vec<u8>, u64), ToolError>`（`(bytes, total_size)`）
  - `tools::clipboard::tools()`：`airhand_clipboard_get/set`；`tools::files::tools()`：`airhand_read_file/write_file`

- [ ] **Step 1: 写测试（`files.rs`）**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use airhand_proto::session::Platform;

    #[test]
    fn quotes_are_shell_safe() {
        assert_eq!(sh_quote("/tmp/a b'c"), "'/tmp/a b'\\''c'");
        assert_eq!(ps_quote("C:\\it's.txt"), "'C:\\it''s.txt'");
        assert_eq!(wrap76(&"A".repeat(160)), format!("{}\n{}\n{}", "A".repeat(76), "A".repeat(76), "A".repeat(8)));
    }

    #[test]
    fn scripts_use_platform_specific_decoder_and_quotes() {
        let mac = write_script(Shell::Posix, Platform::Mac, "/tmp/x y", "QUJD", false);
        assert!(mac.contains("base64 -D > '/tmp/x y' <<'__AIRHAND_EOF__'"));
        let linux = write_script(Shell::Posix, Platform::Linux, "/tmp/x", "QUJD", true);
        assert!(linux.contains("base64 -d >> '/tmp/x' <<'__AIRHAND_EOF__'"));
        let ps = write_script(Shell::PowerShell, Platform::Windows, "C:\\a b.txt", "QUJD", false);
        assert!(ps.contains("[Convert]::FromBase64String(@'"));
        assert!(ps.contains("[System.IO.File]::WriteAllBytes('C:\\a b.txt', $__ah_bytes)"));
        let rd = read_script(Shell::PowerShell, Platform::Windows, "C:\\a.txt", 10, 4096);
        assert!(rd.contains("$__ah_fs.Seek(10, [System.IO.SeekOrigin]::Begin)"));
        assert!(rd.contains("__AIRHAND_FILE_END__"));
    }

    #[test]
    fn parse_read_decodes_base64_between_markers() {
        let out = "echo hi\r\n__AIRHAND_FILE_BEGIN__\r\nQUJD\r\nREVG\r\n__AIRHAND_FILE_END__:7\r\n";
        let (bytes, size) = parse_read(out).unwrap();
        assert_eq!(bytes, b"ABCDEF");
        assert_eq!(size, 7);
        assert!(parse_read("nothing").is_err());
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp files`
Expected: FAIL

- [ ] **Step 3: 实现 `files.rs`**

```rust
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use airhand_proto::session::Platform;

use crate::error::{ToolError, ToolResult};
use crate::peer::exec::{Shell, split_marker, strip_ansi};

pub const BEGIN: &str = "__AIRHAND_FILE_BEGIN__";
pub const END: &str = "__AIRHAND_FILE_END__";
pub const HEREDOC: &str = "__AIRHAND_EOF__";

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}
pub fn wrap76(s: &str) -> String {
    s.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n")
}

pub fn read_script(shell: Shell, platform: Platform, path: &str, offset: u64, max_bytes: u32) -> String {
    match shell {
        Shell::PowerShell => format!(
            "Write-Output \"{BEGIN}\"\n$__ah_fs = [System.IO.File]::OpenRead({p})\ntry {{ $__ah_fs.Seek({offset}, [System.IO.SeekOrigin]::Begin) | Out-Null; $__ah_buf = New-Object byte[] {max_bytes}; $__ah_n = $__ah_fs.Read($__ah_buf, 0, {max_bytes}); Write-Output ([Convert]::ToBase64String($__ah_buf, 0, $__ah_n)); Write-Output (\"{END}:\" + $__ah_fs.Length) }} finally {{ $__ah_fs.Dispose() }}\n",
            p = ps_quote(path)
        ),
        Shell::Posix => {
            let q = sh_quote(path);
            let skip = offset.saturating_add(1);
            format!("echo {BEGIN}\ntail -c +{skip} -- {q} | head -c {max_bytes} | base64\necho \"{END}:$(wc -c < {q} | tr -d ' ')\"\n")
        }
    }
}

pub fn write_script(shell: Shell, platform: Platform, path: &str, base64: &str, append: bool) -> String {
    let wrapped = wrap76(base64);
    match shell {
        Shell::PowerShell => {
            let open = if append {
                format!("$__ah_fs = [System.IO.File]::Open({p}, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)\ntry {{ $__ah_fs.Write($__ah_bytes, 0, $__ah_bytes.Length) }} finally {{ $__ah_fs.Dispose() }}", p = ps_quote(path))
            } else {
                format!("[System.IO.File]::WriteAllBytes({p}, $__ah_bytes)", p = ps_quote(path))
            };
            format!("$__ah_bytes = [Convert]::FromBase64String(@'\n{wrapped}\n'@)\n{open}\n")
        }
        Shell::Posix => {
            let flag = if platform == Platform::Mac { "-D" } else { "-d" };
            let redir = if append { ">>" } else { ">" };
            format!("base64 {flag} {redir} {p} <<'{HEREDOC}'\n{wrapped}\n{HEREDOC}\n", p = sh_quote(path))
        }
    }
}

pub fn parse_read(output: &str) -> ToolResult<(Vec<u8>, u64)> {
    let clean = strip_ansi(output);
    let (pos, suffix) = split_marker(&clean, END)
        .ok_or_else(|| ToolError::new("file_error", "the peer didn't finish reading the file"))?;
    let size: u64 = suffix.parse().map_err(|_| ToolError::new("file_error", format!("bad file size from peer: {suffix:?}")))?;
    let before = &clean[..pos];
    let Some(start) = before.lines().position(|l| l.trim() == BEGIN) else {
        return Err(ToolError::new("file_error", "the peer response is missing the begin marker"));
    };
    let b64: String = before.lines().skip(start + 1).collect::<Vec<_>>().join("");
    let b64: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD.decode(b64).map_err(|e| ToolError::new("file_error", format!("bad base64 from peer: {e}")))?;
    Ok((bytes, size))
}
```

`tools/clipboard.rs`：

```rust
use std::sync::Arc;
use serde_json::{Value, json};
use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::PeerManager;
use crate::tools::{ToolDef, ToolOutput, schema_object, i_prop, s_prop};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_clipboard_get",
            title: "Read the peer clipboard text",
            description: "Return the latest clipboard text observed from the peer in this peer's desktop session (Airhand pushes changes made on the host). wait_ms waits for the next change. Read-only.",
            read_only: true, destructive: false, open_world: true,
            schema: schema_object(json!({"peer": s_prop("Peer handle"), "wait_ms": i_prop("Wait up to this many ms for a clipboard change, 0..5000 (default 0)")}), &["peer"]),
            handler: get,
        },
        ToolDef {
            name: "airhand_clipboard_set",
            title: "Set the peer clipboard text",
            description: "Replace the peer's clipboard with the given text (UTF-8, at most 1 MiB).",
            read_only: false, destructive: true, open_world: true,
            schema: schema_object(json!({"peer": s_prop("Peer handle"), "text": s_prop("Clipboard text (UTF-8, max 1 MiB)")}), &["peer", "text"]),
            handler: set,
        },
    ]
}

fn get(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let d = peers.ensure_desktop(&peer).await?;
        let (text, changed) = d.wait_clipboard(a.u64_or("wait_ms", 0)?).await;
        Ok(ToolOutput::json(json!({"text": text, "changed": changed})))
    })
}

fn set(peers: Arc<PeerManager>, args: Value, _: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let text = a.str("text")?;
        if text.len() > 1024 * 1024 {
            return Err(ToolError::invalid("clipboard text is limited to 1 MiB"));
        }
        let d = peers.ensure_desktop(&peer).await?;
        d.wait_hello(std::time::Duration::from_secs(10)).await?;
        d.set_clipboard(text.to_string())?;
        Ok(ToolOutput::json(json!({"ok": true})))
    })
}
```

`tools/files.rs`：

```rust
use std::sync::Arc;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use airhand_proto::session::Platform;
use crate::args::Args;
use crate::cancel::Cancel;
use crate::error::{ToolError, ToolResult};
use crate::peer::{PeerManager, exec, files};
use crate::tools::{ToolDef, ToolOutput, schema_object, b_prop, i_prop, s_prop};

pub fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "airhand_read_file",
            title: "Read a file on the peer",
            description: "Read bytes from a file on the peer (as its signed-in user). Returns UTF-8 `text` when the bytes are valid UTF-8, otherwise `base64`. offset/max_bytes limit the range (max 4 MiB).",
            read_only: true, destructive: false, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"), "path": s_prop("Absolute or relative path on the peer OS"),
                "offset": i_prop("Byte offset to start at, default 0"), "max_bytes": i_prop("Maximum bytes to read, default 262144, max 4194304")
            }), &["peer", "path"]),
            handler: read,
        },
        ToolDef {
            name: "airhand_write_file",
            title: "Write a file on the peer",
            description: "Write text or base64-encoded bytes to a file on the peer (as its signed-in user; at most 1 MiB). Pass exactly one of `content` or `content_base64`. Set append=true to append.",
            read_only: false, destructive: true, open_world: true,
            schema: schema_object(json!({
                "peer": s_prop("Peer handle"), "path": s_prop("Path on the peer OS"),
                "content": s_prop("UTF-8 text content"), "content_base64": s_prop("Base64-encoded bytes"),
                "append": b_prop("Append instead of overwrite (default false)")
            }), &["peer", "path"]),
            handler: write,
        },
    ]
}

async fn shell_of(peers: &PeerManager, peer: &crate::peer::Peer) -> ToolResult<(exec::Shell, Platform)> {
    let state = peer.ensure_exec_shell().await?;
    let platform = peer.terminal.state().platform().unwrap_or(Platform::Linux);
    Ok((state.shell, platform))
}

fn read(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let path = a.str("path")?;
        let offset = a.u64_or("offset", 0)?;
        let max_bytes = a.u64_or("max_bytes", 262_144)?.min(4_194_304) as u32;
        let (shell, platform) = shell_of(&peers, &peer).await?;
        let script = files::read_script(shell, platform, path, offset, max_bytes);
        let out = peer.run_script(&script, 30_000, 6 * 1024 * 1024, &cancel).await?;
        let (bytes, size) = files::parse_read(&out.output)?;
        let eof = offset.saturating_add(bytes.len() as u64) >= size;
        let mut res = json!({"offset": offset, "bytes": bytes.len(), "size": size, "eof": eof});
        match String::from_utf8(bytes) {
            Ok(text) => { res["encoding"] = json!("utf8"); res["text"] = json!(text); }
            Err(e) => { res["encoding"] = json!("base64"); res["base64"] = json!(STANDARD.encode(e.as_bytes())); }
        }
        Ok(ToolOutput::json(res))
    })
}

fn write(peers: Arc<PeerManager>, args: Value, cancel: Cancel) -> crate::tools::BoxFuture<ToolResult<ToolOutput>> {
    Box::pin(async move {
        let a = Args::new(args)?;
        let peer = peers.get(a.str("peer")?)?;
        let path = a.str("path")?;
        let text = a.opt_str("content")?;
        let b64 = a.opt_str("content_base64")?;
        let bytes = match (text, b64) {
            (Some(t), None) => t.as_bytes().to_vec(),
            (None, Some(b)) => STANDARD.decode(b).map_err(|e| ToolError::invalid(format!("content_base64 is not valid base64: {e}")))?,
            _ => return Err(ToolError::invalid("pass exactly one of `content` or `content_base64`")),
        };
        if bytes.len() > 1024 * 1024 {
            return Err(ToolError::invalid("write_file is limited to 1 MiB"));
        }
        let append = a.bool_or("append", false)?;
        let (shell, platform) = shell_of(&peers, &peer).await?;
        let script = files::write_script(shell, platform, path, &STANDARD.encode(&bytes), append);
        let out = peer.run_script(&script, 60_000, 64 * 1024, &cancel).await?;
        if out.timed_out {
            return Err(ToolError::new("timeout", "writing the file timed out"));
        }
        if out.exit_code != Some(0) {
            return Err(ToolError::new("file_error", format!("the peer shell exited with {:?}: {}", out.exit_code, out.output))
                .hint("check the path and permissions on the peer"));
        }
        Ok(ToolOutput::json(json!({"bytes_written": bytes.len()})))
    })
}
```

**需要同步调整**：`run_script` 里 `TerminalSession::write` 现限制 1 MiB；`write_file` 的 base64 脚本可达 ~1.4 MiB。把 `TerminalSession::write` 的上限改为 `4 * 1024 * 1024`，并在 `peer/exec.rs` 的 `run_script` 中把 `full` 按 16 KiB 分片逐条 `Command::TerminalInput`（`TerminalSession::write` 目前一次 `Command::TerminalInput`，`ControllerService` 内部已按 `MAX_INPUT = 16 KiB` 分片，只需放宽上限即可）。同时 `Accum::new(collect_limit + 256)` 对读文件时 8 MiB 收集需要 `run_script` 内部的 `max_bytes` 读取按 64 KiB 逐步读；`read` 的 `max_bytes` 仍固定 64 KiB 每次，没问题。`read_file` 调 `run_script(..., 6 * 1024 * 1024, ...)`，其 `Accum` 上限是 `6MiB + 256`，足够。

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p airhand-mcp files`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/peer/files.rs crates/airhand-mcp/src/tools/clipboard.rs crates/airhand-mcp/src/tools/files.rs crates/airhand-mcp/src/peer/desktop.rs crates/airhand-mcp/src/peer/terminal.rs
git commit -m "feat(client): add clipboard and file tools"
```

---

### Task 12: 汇总 22 个工具进注册表，补全 server 集成断言

**Files:**
- Modify: `crates/airhand-mcp/src/tools/mod.rs`（`registry()` 按顺序拼接各模块 `tools()`）
- Modify: `crates/airhand-mcp/src/peer/mod.rs`（`PeerManager::sweep` 由 server/transport 定期调用；至少在 `peer_connect` 与 `peer_list` 前调用 `self.sweep(IDLE_TTL)`）

**Interfaces:**
- Produces: `tools::registry() -> Vec<ToolDef>`，恰好 22 个工具；`McpServer::new(env)` 即完整工具集

- [ ] **Step 1: 写失败测试（`tools/mod.rs` 的测试）**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_has_all_22_tools_in_stable_order() {
        let names: Vec<&str> = registry().iter().map(|t| t.name).collect();
        assert_eq!(names, vec![
            "airhand_peer_list", "airhand_peer_connect", "airhand_peer_status", "airhand_peer_disconnect",
            "airhand_terminal_open", "airhand_terminal_write", "airhand_terminal_read", "airhand_terminal_resize", "airhand_terminal_close", "airhand_exec",
            "airhand_displays", "airhand_screenshot",
            "airhand_mouse_move", "airhand_mouse_click", "airhand_mouse_drag", "airhand_scroll", "airhand_key", "airhand_type_text",
            "airhand_clipboard_get", "airhand_clipboard_set",
            "airhand_read_file", "airhand_write_file",
        ]);
        for t in registry() {
            let schema = (t.schema)();
            assert_eq!(schema["type"], "object", "{}", t.name);
            assert_eq!(schema["additionalProperties"], false, "{}", t.name);
            assert!(t.description.len() > 20, "{} description too short", t.name);
        }
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p airhand-mcp registry`
Expected: FAIL（`registry()` 为空）

- [ ] **Step 3: 修改 `tools/mod.rs` 与 `peer/mod.rs`**

`tools/mod.rs`：

```rust
pub fn registry() -> Vec<ToolDef> {
    let mut all = Vec::with_capacity(22);
    all.extend(peer::tools());
    all.extend(terminal::tools());
    all.extend(screen::tools());
    all.extend(input::tools());
    all.extend(clipboard::tools());
    all.extend(files::tools());
    all
}
```

`peer/mod.rs`：在 `connect` 开头、`list` 开头调用 `self.sweep(IDLE_TTL);`（`sweep` 是 async 之外同步函数，内部 `service.get()` 若未启动则跳过）。`PeerManager::remove` 里若 `service` 已启动可 `disconnect`；`peer_disconnect` 已做。

- [ ] **Step 4: 运行全部 crate 测试**

Run: `cargo test -p airhand-mcp`
Expected: PASS（所有单测 + `tests/http.rs`）

- [ ] **Step 5: 提交**

```powershell
git add crates/airhand-mcp/src/tools/mod.rs crates/airhand-mcp/src/peer/mod.rs
git commit -m "feat(client): register all 22 airhand MCP tools"
```

---

### Task 13: 客户端配置 `[mcp]`、`McpEnv` 组装与 `airhand mcp` 入口

**Files:**
- Modify: `client/src-tauri/Cargo.toml`（`airhand-mcp = { path = "../../crates/airhand-mcp" }`）
- Modify: `client/src-tauri/src/config.rs`（`McpConfig`、`mcp_settings()`、`save_mcp()`、`save_mcp_token()`、`secret::Kind::McpToken`）
- Create: `client/src-tauri/src/mcp/mod.rs`（先放 `build_env`、`cli_stdio`）
- Modify: `client/src-tauri/src/lib.rs`（`pub mod mcp;`、`run()` 分流、`AppState` 稍后 Task 14）
- Modify: `client/src-tauri/src/console.rs`（把 `session_guard` 改成 `pub(crate)` 供 `mcp` 复用）

**Interfaces:**
- Produces:
  - `config::McpConfig { enabled: bool, port: u16, token: Option<String> }`、`config::MCP_DEFAULT_PORT: u16 = 47531`
  - `config::mcp_settings() -> McpConfig`、`config::save_mcp(enabled: bool, sealed_token: Option<&str>) -> Result<()>`
  - `config::seal_mcp_token(token: &[u8; 32]) -> Result<String>`、`config::hex_token(token: &[u8]) -> String`
  - `mcp::build_env() -> (McpEnv, Option<String /* new controller key */>)`（调用后由调用方保存新 key）
  - `mcp::cli_stdio() -> i32`（读 `[mcp] enabled`，未开启则 stderr 提示并返回 1；否则 `airhand_mcp::run_stdio(env)`）
- 测试：`cargo test --lib config::tests::mcp_config_roundtrip`（在 `client/src-tauri/`）

- [ ] **Step 1: 写失败测试（`config.rs` 的 tests 模块里加）**

```rust
#[test]
fn mcp_config_roundtrip_preserves_comments_and_seals_token() {
    let dir = std::env::temp_dir().join(format!("airhand-mcp-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    std::fs::write(&path, "# my comment\nserver = \"127.0.0.1:4433\"\n").unwrap();
    TEST_PATH.with(|p| *p.borrow_mut() = Some(path.clone()));
    let token: [u8; 32] = [7u8; 32];
    let sealed = seal_mcp_token(&token).unwrap();
    save_mcp(true, Some(&sealed)).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# my comment"), "{text}");
    assert!(text.contains("[mcp]") && text.contains("enabled = true"), "{text}");
    assert!(!text.contains("07070707"), "the token must be sealed, not plaintext: {text}");
    let cfg = mcp_settings();
    assert!(cfg.enabled);
    assert_eq!(cfg.port, MCP_DEFAULT_PORT);
    assert_eq!(cfg.token.as_deref(), Some("0707070707070707070707070707070707070707070707070707070707070707"));
    // 关闭但保留令牌与端口
    save_mcp(false, None).unwrap();
    let cfg = mcp_settings();
    assert!(!cfg.enabled);
    assert!(cfg.token.is_some());
    TEST_PATH.with(|p| *p.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: 在 `client/src-tauri/` 下 `cargo test --lib mcp_config_roundtrip`
Expected: FAIL（函数不存在）

- [ ] **Step 3: 实现配置与入口**

`config.rs` 新增（放在其他 `pub fn` 附近）：

```rust
pub const MCP_DEFAULT_PORT: u16 = 47531;

/// `[mcp]` 段的当前值；令牌已解封成 64 位十六进制明文，解不开时为 None
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfig {
    pub enabled: bool,
    pub port: u16,
    pub token: Option<String>,
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_token(token: &[u8]) -> String {
    hex_bytes(token)
}

pub fn seal_mcp_token(token: &[u8; 32]) -> Result<String> {
    secret::seal_bytes(token, secret::Kind::McpToken)
}

pub fn mcp_settings() -> McpConfig {
    let doc = read_text().and_then(|t| t.parse::<DocumentMut>().ok());
    let table = doc.as_ref().and_then(|d| d.get("mcp")).and_then(Item::as_table);
    let enabled = table.and_then(|t| t.get("enabled")).and_then(Item::as_bool).unwrap_or(false);
    let port = table
        .and_then(|t| t.get("port"))
        .and_then(Item::as_integer)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .unwrap_or(MCP_DEFAULT_PORT);
    let token = table.and_then(|t| t.get("token")).and_then(Item::as_str).and_then(|sealed| {
        let raw = secret::open_bytes(sealed, secret::Kind::McpToken).ok()?;
        if raw.len() != 32 {
            return None;
        }
        Some(hex_bytes(&raw))
    });
    McpConfig { enabled, port, token }
}

/// 写入 `[mcp]`：enabled 必写；`sealed_token` 为 Some 时同时更新 token；port 没有时写入默认值
pub fn save_mcp(enabled: bool, sealed_token: Option<&str>) -> Result<()> {
    edit(|doc| {
        if !matches!(doc.get("mcp"), Some(Item::Table(_))) {
            doc["mcp"] = toml_edit::table();
            doc["mcp"]["port"] = toml_edit::value(MCP_DEFAULT_PORT as i64);
        }
        let table = doc["mcp"].as_table_mut().expect("[mcp] is a table");
        if !table.contains_key("port") {
            table["port"] = toml_edit::value(MCP_DEFAULT_PORT as i64);
        }
        table["enabled"] = toml_edit::value(enabled);
        if let Some(sealed) = sealed_token {
            table["token"] = toml_edit::value(sealed);
        }
        Ok(())
    })
}
```

`secret` 模块：`enum Kind` 增加 `McpToken`，Windows `entropy()` 增加 `Kind::McpToken => b"airhand local mcp token v1"`；其余两处（`match kind`）同步覆盖。

`client/src-tauri/Cargo.toml` 依赖区加：

```toml
# 本地 MCP 服务（stdio / app 内 loopback HTTP）
airhand-mcp = { path = "../../crates/airhand-mcp" }
```

`console.rs` 的 `fn session_guard()` 改成 `pub(crate) fn session_guard()`。

`client/src-tauri/src/mcp/mod.rs`（Task 13 部分）：

```rust
//! 桌面客户端的本地 MCP：环境组装、`airhand mcp` stdio 入口，以及 Task 14 的应用内 HTTP 运行时。

use std::sync::Arc;

use airhand_mcp::{McpDevice, McpEnv};
use tauri::Manager;

/// 当前中转服务器下保存的设备
fn devices_for_current_relay() -> Vec<McpDevice> {
    let primary = crate::config::read_text()
        .and_then(|t| t.parse::<toml_edit::DocumentMut>().ok())
        .map(|d| crate::config::configured_server(&d).to_string())
        .unwrap_or_default();
    crate::devices::load()
        .into_iter()
        .filter(|d| d.server == primary)
        .map(|d| McpDevice {
            server: d.server,
            code: d.code,
            alias: d.alias,
            name: d.name,
            os: d.os,
            resume: d.resume,
            host_key: d.host_key,
        })
        .collect()
}

/// 组装 MCP 环境；返回的新控制端密钥（如果有）由调用方按既有方式保存
pub fn build_env() -> (McpEnv, Option<String>) {
    let link = crate::config::link();
    let (identity, new_key) = crate::config::controller_identity();
    let env = McpEnv {
        link,
        identity,
        devices: devices_for_current_relay(),
        version: crate::config::VERSION.to_string(),
        session_guard: crate::console::session_guard(),
    };
    (env, new_key)
}

/// 把新生成的控制端密钥存进 config.toml（Windows 全用户安装走服务管道，和 `lib.rs` 的 `save_controller_key` 相同）
pub fn save_new_controller_key(app: &tauri::AppHandle, key: String) {
    let state = app.state::<crate::AppState>();
    let sv = state.services.lock().unwrap();
    crate::save_controller_key(&sv, key);
}

/// `airhand mcp`：stdio 服务。返回进程退出码
pub fn cli_stdio() -> i32 {
    let cfg = crate::config::mcp_settings();
    if !cfg.enabled {
        eprintln!("airhand mcp: local MCP is disabled. Enable it in Airhand Settings → General → Local MCP.");
        return 1;
    }
    let (env, new_key) = build_env();
    if let Some(key) = new_key {
        if let Err(e) = crate::config::save_controller_key(&key) {
            eprintln!("airhand mcp: can't save the controller identity ({e:#}); pairing may repeat after restarts");
        }
    }
    airhand_mcp::run_stdio(env)
}
```

`lib.rs`：
- 顶部模块列表加 `pub mod mcp;`
- `save_controller_key(sv: &Services, key: String)` 改为 `pub(crate) fn save_controller_key(sv: &Services, key: String)`（`mcp.rs` 调用需要 `&mut Services` 但函数参数是 `&Services`，所以 `mcp.rs` 传 `&*sv`，即 `crate::save_controller_key(&*sv, key)`）
- `run()` 中在 `init_logging();` 之后、所有 Windows 安装检查之前加入：

```rust
if std::env::args().nth(1).as_deref() == Some("mcp") {
    std::process::exit(mcp::cli_stdio());
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: 在 `client/src-tauri/` 下 `cargo test --lib mcp_config_roundtrip`
Expected: PASS；再跑 `cargo check -p airhand`（在 `client/src-tauri/` 下 `cargo check`）确认新模块编译

- [ ] **Step 5: 提交**

```powershell
git add client/src-tauri/Cargo.toml client/src-tauri/src/config.rs client/src-tauri/src/console.rs client/src-tauri/src/mcp/mod.rs client/src-tauri/src/lib.rs
git commit -m "feat(client): add [mcp] config and airhand mcp stdio entry"
```

---

### Task 14: 应用内 loopback HTTP 生命周期、Tauri 命令与 Windows 服务写入

**Files:**
- Modify: `client/src-tauri/src/mcp/mod.rs`（`McpRuntime`、`McpStatus`、`start/stop/set_enabled/reset_token/status/auto_start`）
- Modify: `client/src-tauri/src/lib.rs`（`AppState { mcp: mcp::McpRuntime }`、`setup` 里自动启动、`invoke_handler` 注册 `mcp_status`/`mcp_set_enabled`/`mcp_reset_token`）
- Modify: `client/src-tauri/src/winsvc/ipc.rs`（`ToAgent::SetMcp { enabled, token: Option<String> }`、处理与离线队列）

**Interfaces:**
- Produces:
  - `mcp::McpStatus`（`serde::Serialize`，camelCase）：`enabled: bool, running: bool, port: u16, url: Option<String>, token: Option<String>, error: Option<String>, stdio_command: String`
  - `#[tauri::command] async fn mcp_status(state) -> McpStatus`
  - `#[tauri::command] async fn mcp_set_enabled(app, state, on: bool) -> Result<McpStatus, Problem>`
  - `#[tauri::command] async fn mcp_reset_token(app, state) -> Result<McpStatus, Problem>`
  - `ToAgent::SetMcp { enabled: bool, token: Option<String> }`（`token` 是密封后的字符串）

- [ ] **Step 1: 写运行时测试（在 `mcp/mod.rs` 里放不依赖 AppHandle 的单元测试）**

把运行时拆成可测的纯部分：`stdio_command_for(exe: &Path) -> String`、`McpRuntime::inner_snapshot(&self) -> (bool, Option<String>, Option<String>)`。测试：

```rust
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stdio_command_quotes_paths_with_spaces() {
        assert_eq!(stdio_command_for(std::path::Path::new("C:\\Program Files\\Airhand\\airhand.exe")), "\"C:\\Program Files\\Airhand\\airhand.exe\" mcp");
        assert_eq!(stdio_command_for(std::path::Path::new("/usr/bin/airhand")), "/usr/bin/airhand mcp");
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: 在 `client/src-tauri/` 下 `cargo test --lib stdio_command_quotes`
Expected: FAIL

- [ ] **Step 3: 实现运行时与命令**

`mcp/mod.rs` 追加：

```rust
use std::net::Ipv4Addr;
use std::sync::Mutex;

use serde::Serialize;
use tauri::Manager;
use tokio::sync::watch;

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
    token: Arc<std::sync::RwLock<String>>,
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
    let _ = app;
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
            url: inner.server.as_ref().map(|s| s.url.clone()).or_else(|| if cfg.enabled && inner.error.is_none() { Some(format!("http://127.0.0.1:{}/mcp", cfg.port)) } else { None }),
            token: cfg.token,
            error: inner.error.clone(),
            stdio_command: exe_cmd,
        }
    }

    fn stop(&self) {
        if let Some(r) = self.inner.lock().unwrap().server.take() {
            let _ = r.shutdown.send(true);
        }
    }
}

async fn start_http(app: tauri::AppHandle, port: u16, token: String) -> Result<Running, String> {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.map_err(|e| format!("can't listen on 127.0.0.1:{port}: {e}"))?;
    let (env, new_key) = build_env();
    let server = airhand_mcp::server::McpServer::new(env);
    let token = Arc::new(std::sync::RwLock::new(token));
    let (shutdown, rx) = watch::channel(false);
    let token_for_task = token.clone();
    tokio::spawn(async move {
        airhand_mcp::transport::http::serve(listener, server, token_for_task, rx).await;
    });
    if let Some(key) = new_key {
        save_new_controller_key(&app, key);
    }
    Ok(Running { url: format!("http://127.0.0.1:{port}/mcp"), shutdown, token })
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
    let inner = state.mcp.inner.lock().unwrap();
    if let Some(r) = &inner.server {
        *r.token.write().unwrap() = plain;
    }
    drop(inner);
    Ok(state.mcp.status(exe_cmd))
}

pub fn auto_start(app: &tauri::AppHandle) {
    let cfg = crate::config::mcp_settings();
    if !cfg.enabled {
        return;
    }
    let Some(token) = cfg.token else {
        let state = app.state::<crate::AppState>();
        state.mcp.inner.lock().unwrap().error = Some("the MCP token is missing; toggle Local MCP off and on to recreate it".into());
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
pub async fn mcp_status(state: tauri::State<'_, crate::AppState>) -> McpStatus {
    state.mcp.status(current_stdio_command())
}

#[tauri::command]
pub async fn mcp_set_enabled(app: tauri::AppHandle, on: bool) -> Result<McpStatus, crate::Problem> {
    set_enabled(app, on).await.map_err(crate::Problem::failed)
}

#[tauri::command]
pub async fn mcp_reset_token(app: tauri::AppHandle) -> Result<McpStatus, crate::Problem> {
    reset_token(app).await.map_err(crate::Problem::failed)
}
```

注意：
- `crate::Problem` 是 `airhand_link::Problem` 的再导出吗？`lib.rs` 里已 `use airhand_link::Problem`；Tauri 命令用 `Result<McpStatus, Problem>`，在 `mcp/mod.rs` 写 `use airhand_link::Problem;` 并让错误转成 `Problem::failed(msg)`。
- `rand` 在 `client/src-tauri` 已依赖。
- `McpRuntime` 的 `inner` 字段在 `mcp/mod.rs` 同一模块内可见（模块内函数直接访问），Tauri 命令也在同一模块。

`lib.rs` 修改：
- `AppState` 增加字段 `mcp: mcp::McpRuntime`（`McpRuntime: Default`）；`.manage(AppState { ... mcp: Default::default(), ... })`。
- `setup` 末尾（在状态就绪后）加 `mcp::auto_start(&handle);`。
- `invoke_handler` 列表加 `mcp::mcp_status, mcp::mcp_set_enabled, mcp::mcp_reset_token`。
- `AppState` 内 `send_to_service` 的 `queued` matches 增加 `| ToAgent::SetMcp { .. }`。

`winsvc/ipc.rs`：
- `ToAgent` 增加：

```rust
    /// 设置页的“本地 MCP 服务”：`token` 是已密封的新令牌（不改令牌时为 None）
    SetMcp {
        enabled: bool,
        token: Option<String>,
    },
```

- 处理分支（仿 `SetPlayRemoteSound`）：

```rust
        ToAgent::SetMcp { enabled, token } => {
            let r = tokio::task::spawn_blocking(move || {
                crate::config::save_mcp(enabled, token.as_deref())
            })
            .await;
            match r {
                Ok(Ok(())) => debug!(enabled, "local MCP settings saved"),
                Ok(Err(e)) => warn!("can't save the local MCP settings: {e:#}"),
                Err(e) => warn!("can't save the local MCP settings: {e}"),
            }
        }
```

- 离线队列（`winsvc/ipc.rs` 的 `run`）：在 `let mut update = None;` 之后加 `let mut mcp = None;`；重连时的 `let first = [ ... ];` 数组加一项 `mcp.take(),`；断开期间的 `match msg` 加 `ToAgent::SetMcp { .. } => mcp = Some(msg),`。

- [ ] **Step 4: 编译与测试**

Run: 在 `client/src-tauri/` 下 `cargo test --lib stdio_command_quotes` 然后 `cargo check`
Expected: PASS / 编译通过

- [ ] **Step 5: 提交**

```powershell
git add client/src-tauri/src/mcp/mod.rs client/src-tauri/src/lib.rs client/src-tauri/src/winsvc/ipc.rs
git commit -m "feat(client): run local MCP HTTP server from the desktop app"
```

---

### Task 15: 设置页 UI、文案、文档与端到端测试

**Files:**
- Modify: `client/src/lib/api.ts`、`client/src/lib/backend/tauri.ts`、`client/src/components/SettingsView.tsx`、`client/src/locales/zh.ts`、`client/src/locales/en.ts`
- Modify: `docs/usage.zh-CN.md`、`docs/usage.md`
- Create: `client/src-tauri/src/mcp/e2e.rs`（`#[cfg(test)] mod e2e;`，或直接加到现有 `e2e.rs` 末尾；使用同目录 `#[cfg(test)] mod mcp_e2e`）

**Interfaces:**
- Consumes: Tauri 命令 `mcp_status` / `mcp_set_enabled` / `mcp_reset_token`（Task 14）
- Produces: `Backend.mcp?: McpApi`；设置页“本地 MCP”分组；e2e `mcp_stdio_and_http_roundtrip`；文档两节

- [ ] **Step 1: 前端类型与调用**

`client/src/lib/api.ts` 增加：

```ts
/** 本地 MCP 状态（见 src-tauri/src/mcp/mod.rs 的 McpStatus） */
export interface McpStatus {
  enabled: boolean;
  running: boolean;
  port: number;
  url: string | null;
  token: string | null;
  error: string | null;
  stdioCommand: string;
}

export interface McpApi {
  status(): Promise<McpStatus>;
  setEnabled(on: boolean): Promise<McpStatus>;
  resetToken(): Promise<McpStatus>;
}
```

并在 `Backend` 接口加 `readonly mcp?: McpApi;`。

`client/src/lib/backend/tauri.ts` 的 `DesktopConsole` 增加：

```ts
  readonly mcp: McpApi = {
    status: () => invoke<McpStatus>("mcp_status"),
    setEnabled: (on) => invoke<McpStatus>("mcp_set_enabled", { on }),
    resetToken: () => invoke<McpStatus>("mcp_reset_token"),
  };
```

导入 `type McpApi, McpStatus`。

- [ ] **Step 2: 设置页分组**

`SettingsView.tsx` 的 `GeneralPage` 在 `settings.preferences` 的 `<Group>` 之后加 `{api.mcp && <McpGroup />}`，并把 `McpStatus` 加进文件顶部从 `../lib/api` 的类型导入（`import { api, toProblem, type HostState, type McpStatus, ... } from "../lib/api";`）。同文件新增组件（使用文件里已有的 `Group`、`ToggleRow`、`Row`、`useT`、`useState`、`useEffect`）：

```tsx
function McpGroup() {
  const t = useT();
  const [status, setStatus] = useState<McpStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [shown, setShown] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);
  useEffect(() => {
    void api.mcp?.status().then(setStatus, () => setStatus(null));
  }, []);
  if (!api.mcp || !status) return null;
  const run = (p: Promise<McpStatus>) => {
    setBusy(true);
    void p.then((s) => setStatus(s), (e) => setStatus({ ...status, error: String(e) })).finally(() => setBusy(false));
  };
  const copy = (key: string, value: string) => {
    void navigator.clipboard.writeText(value).then(() => {
      setCopied(key);
      window.setTimeout(() => setCopied((k) => (k === key ? null : k)), 1500);
    });
  };
  return (
    <Group title={t("settings.mcp")}>
      <ToggleRow
        title={t("settings.mcpEnable")}
        desc={status.error ? <span role="alert">{status.error}</span> : t("settings.mcpHint")}
        checked={status.enabled}
        onChange={(on) => { if (!busy) run(api.mcp!.setEnabled(on)); }}
      />
      {status.enabled && (
        <>
          <Row title={t("settings.mcpHttp")} desc={status.running ? t("settings.mcpRunning") : t("settings.mcpStopped")}>
            <span className="row-value">{status.url ?? `http://127.0.0.1:${status.port}/mcp`}</span>
            <button type="button" onClick={() => copy("url", status.url ?? `http://127.0.0.1:${status.port}/mcp`)}>
              {copied === "url" ? t("settings.mcpCopied") : t("settings.mcpCopy")}
            </button>
          </Row>
          <Row title={t("settings.mcpToken")}>
            <span className="row-value">{shown ? status.token ?? "" : "••••••••••••"}</span>
            <button type="button" onClick={() => setShown((s) => !s)}>{t(shown ? "settings.mcpHide" : "settings.mcpShow")}</button>
            <button type="button" onClick={() => status.token && copy("token", status.token)}>
              {copied === "token" ? t("settings.mcpCopied") : t("settings.mcpCopy")}
            </button>
            <button type="button" disabled={busy} onClick={() => run(api.mcp!.resetToken())}>{t("settings.mcpReset")}</button>
          </Row>
          <Row title={t("settings.mcpStdio")}>
            <span className="row-value">{status.stdioCommand}</span>
            <button type="button" onClick={() => copy("cmd", status.stdioCommand)}>
              {copied === "cmd" ? t("settings.mcpCopied") : t("settings.mcpCopy")}
            </button>
          </Row>
        </>
      )}
    </Group>
  );
}
```

确保文件顶部导入 `useEffect`（若没有）、`api`、`McpStatus` 类型与 `Group`/`Row`/`ToggleRow`（同文件已定义/导入）。`ToggleRow` 若要求 `onChange: (v: boolean) => void` 则上面写法可用。

`client/src/locales/zh.ts` 增加：

```ts
  "settings.mcp": "本地 MCP",
  "settings.mcpEnable": "本地 MCP 服务",
  "settings.mcpHint": "让本机的 AI Agent 通过 MCP 控制已连接的对端电脑。默认关闭；开启后本机监听 127.0.0.1。",
  "settings.mcpHttp": "HTTP 地址",
  "settings.mcpRunning": "正在运行",
  "settings.mcpStopped": "未运行",
  "settings.mcpToken": "访问令牌",
  "settings.mcpShow": "显示",
  "settings.mcpHide": "隐藏",
  "settings.mcpCopy": "复制",
  "settings.mcpCopied": "已复制",
  "settings.mcpReset": "重置令牌",
  "settings.mcpStdio": "stdio 启动命令",
```

`en.ts` 对应（key 必须一一对应）：

```ts
  "settings.mcp": "Local MCP",
  "settings.mcpEnable": "Local MCP server",
  "settings.mcpHint": "Let AI agents on this computer control paired peers through MCP. Off by default; when on, it listens on 127.0.0.1 only.",
  "settings.mcpHttp": "HTTP endpoint",
  "settings.mcpRunning": "Running",
  "settings.mcpStopped": "Not running",
  "settings.mcpToken": "Access token",
  "settings.mcpShow": "Show",
  "settings.mcpHide": "Hide",
  "settings.mcpCopy": "Copy",
  "settings.mcpCopied": "Copied",
  "settings.mcpReset": "Reset token",
  "settings.mcpStdio": "stdio command",
```

- [ ] **Step 3: e2e 测试（真实 server + host，stdio 与 HTTP 两个入口）**

在 `client/src-tauri/src/e2e.rs` 新增 `#[test] #[ignore] fn mcp_stdio_roundtrip(...)` 和在 `src/mcp/e2e.rs` 的 HTTP 版本，复用 `e2e.rs` 里启动 headless host / server 的现有辅助（`crate::e2e::mcp_fixture()` 由你把这个测试需要的“启动 headless_host 相关的 HostService/status hub”抽成一个 `pub(crate) async fn mcp_fixture() -> (McpEnv ...)`，参考现有 `e2e_roundtrip` 的 setup）。核心断言（stdio 入口直接用 `run_stdio` 太重，改为 `serve` + `duplex` 驱动 `McpServer::new(env)`）：

```rust
// 关键断言（两个入口共用一份函数）
async fn mcp_smoke(server: Arc<McpServer>, call: impl Fn(&str, Value) -> BoxFuture<Value>) {
    // 1. peer_connect（fixture 返回 code + pairing）
    let connected = call("tools/call", json!({"name": "airhand_peer_connect", "arguments": {"code": code, "pairing": pairing}})).await;
    let peer = parse_tool_json(&connected)["peer"].as_str().unwrap().to_owned();
    // 2. exec
    let r = parse_tool_json(&call("tools/call", json!({"name": "airhand_exec", "arguments": {"peer": peer, "command": "echo airhand-mcp-ok"}})).await);
    assert!(r["output"].as_str().unwrap().contains("airhand-mcp-ok"));
    assert_eq!(r["exit_code"], 0);
    // 3. screenshot
    let shot = call("tools/call", json!({"name": "airhand_screenshot", "arguments": {"peer": peer}})).await;
    let content = shot["result"]["content"].as_array().unwrap();
    assert_eq!(content[1]["type"], "image");
    let png = BASE64.decode(content[1]["data"].as_str().unwrap()).unwrap();
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    let meta: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert!(meta["width"].as_u64().unwrap() > 0 && meta["height"].as_u64().unwrap() > 0);
    // 4. click / text 不报错
    let c = parse_tool_json(&call("tools/call", json!({"name": "airhand_mouse_click", "arguments": {"peer": peer, "x": 5, "y": 5}})).await);
    assert_eq!(c["ok"], true);
    // 5. file roundtrip
    let path = std::env::temp_dir().join("airhand-mcp-e2e.txt");
    let w = parse_tool_json(&call("tools/call", json!({"name": "airhand_write_file", "arguments": {"peer": peer, "path": path, "content": "hello-mcp"}})).await);
    assert_eq!(w["bytes_written"], 9);
    let r = parse_tool_json(&call("tools/call", json!({"name": "airhand_read_file", "arguments": {"peer": peer, "path": path}})).await);
    assert_eq!(r["encoding"], "utf8");
    assert_eq!(r["text"], "hello-mcp");
    // 6. disconnect
    let d = parse_tool_json(&call("tools/call", json!({"name": "airhand_peer_disconnect", "arguments": {"peer": peer}})).await);
    assert_eq!(d["ok"], true);
}
```

（`parse_tool_json(resp) -> Value`：取 `resp["result"]["content"][0]["text"]` 解析 JSON，`isError==true` 时直接 panic 显示错误文本。测试用 `#[ignore]`，运行命令沿用 `e2e_roundtrip` 的启动方式：先起 `airhand-server`，再在 `client/src-tauri/` 下 `cargo test --lib mcp_ -- --ignored --nocapture`。）

- [ ] **Step 4: 文档**

`docs/usage.zh-CN.md`（在“远程终端”之后或“界面语言”之前）增加“本地 MCP”一节：

- 在哪里打开（设置 → 通用 → 本地 MCP 服务），默认关闭；开启后得到 HTTP 地址与令牌；也可在 Agent 里用 `airhand mcp`（stdio）。
- Agent 配置示例（stdio）：

```json
{ "mcpServers": { "airhand": { "command": "C:\\Program Files\\Airhand\\airhand.exe", "args": ["mcp"] } } }
```

- HTTP 示例：地址 `http://127.0.0.1:47531/mcp`，请求头 `Authorization: Bearer <令牌>`。
- 安全提示：令牌等同远程控制权；重置令牌使旧配置失效；被控端的配对/仅观看/允许远程终端仍然生效；终端与文件以被控端登录用户身份运行。
- 工具列表简述 + 首次连接需要配对码（`pairing` 参数）。

`docs/usage.md` 写对应英文版本。

- [ ] **Step 5: 全量检查**

```powershell
cargo test -p airhand-mcp
cd client/src-tauri; cargo test --lib; cd ../..
cd client; npm test; cd ..
```

Expected: 全部 PASS（`npm test` 包含中英文案检查与 TypeScript 类型检查）；`mcp_` e2e 在起好-server 后 `cargo test --lib mcp_ -- --ignored --nocapture` 通过。

- [ ] **Step 6: 提交**

```powershell
git add client/src/lib/api.ts client/src/lib/backend/tauri.ts client/src/components/SettingsView.tsx client/src/locales/zh.ts client/src/locales/en.ts docs/usage.zh-CN.md docs/usage.md client/src-tauri/src/e2e.rs client/src-tauri/src/mcp
git commit -m "feat(client): add local MCP settings, docs and e2e test"
```

---

## 完成标准

- `cargo test -p airhand-mcp` 全绿；`cargo test --lib`（`client/src-tauri/`）全绿；`npm test`（`client/`）全绿。
- 手动：打开设置 → 通用 → 本地 MCP 服务，复制 HTTP 地址与令牌，用任一 HTTP MCP 客户端连上并看到 22 个工具；用 MCode/Claude Code 配 `airhand mcp`（stdio）跑通 `peer_list → peer_connect → exec → screenshot → click → read_file`。
- 关闭开关：HTTP 端口不再监听；`airhand mcp` 退出码 1 并在 stderr 说明未开启。
- 被控端“正在控制本机”能看到 MCP 会话，断开后被控端会话立即失效且工具返回 `host_disconnected`。
