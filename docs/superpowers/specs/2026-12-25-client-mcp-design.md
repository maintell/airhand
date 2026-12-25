# 客户端本地 MCP 能力设计

- 日期：2026-12-25
- 状态：待评审（方向已确认：首版同时提供 stdio 子命令与本机 HTTP 入口）
- 范围：桌面客户端（Windows / macOS / Linux）

## 1. 背景与目标

Airhand 桌面客户端同时是控制端：`ControllerService` 已经具备端到端加密、配对、重连、直连、多会话、远程终端（PTY）和桌面会话（画面、输入、剪贴板）。本设计在客户端里加入本地 **MCP（Model Context Protocol）** 服务，让本机的编码 Agent（Claude Code、Codex、MCode 等）像控制台一样操作对端电脑，用于开发和 bug 查找：

- 执行命令（远程终端 / `exec`）
- 看屏幕（截图）、操作键鼠、输入文字
- 读写剪贴板
- 读写文件
- 管理连接（列出并连接已保存设备或控制码；首次配对）

“控制对端的所有资源、执行所有操作”在 Airhand 的安全模型内成立：**MCP 只是本机控制端身份的另一个客户端**，不绕过被控端的配对、仅观看、允许远程终端等授权；第一版不改中转服务器和线上协议，不新增提权路径。

### 验收标准

1. `airhand mcp` 能被任意 MCP 客户端用 stdio 拉起，完成 `tools/list` / `tools/call`。
2. 在设置页开启“本地 MCP 服务”后，桌面客户端在本机 `127.0.0.1:<port>` 提供 Streamable HTTP MCP 入口；无需重启，关闭立即停止并断开相关会话。
3. 两个入口提供同一组工具、同一份行为和错误。
4. 同时兼容 MCP `2026-07-28`（无状态）与 `2025-06-18` / `2025-11-25`（`initialize` 握手）两类客户端。
5. 已配对设备上 `peer_connect` 不再需要配对码；未配对时接受 `pairing` 参数，缺失时返回明确错误。
6. 未开启时 `airhand mcp` 拒绝运行（退出码 1，原因写 stderr），HTTP 端口不监听。
7. 自动化测试覆盖协议校验、鉴权、工具调用（真实中转 + 被控端的 e2e）；手动在 Windows / macOS / Linux 上用 MCode 或 Claude Code 验证。

## 2. 设计原则

- **薄封装，不造第二条控制通道**：所有操作经现有 `ControllerService` / `Command` / `TermRequest` 完成。
- **无状态工具面**：`airhand_peer_connect` 返回不可猜的 `peer` 句柄，其余工具显式携带；服务端按句柄管理终端会话和桌面会话。这既适配 `2026-07-28` 的无状态协议，也避免多个 Agent 共用“当前会话”互相踩。
- **复用身份与设备记录**：读 `config.toml` 的控制端身份和“我的设备”，已配对设备免配对码，首次连接仍按 Airhand 规则输配对码。
- **默认关闭，最小暴露面**：`enabled` 是总开关；stdio 不监听端口；HTTP 只绑 `127.0.0.1`、Bearer 令牌、校验 `Host` 并拒绝 `Origin`。
- **为 Agent 优化**：稳定的工具名和 JSON Schema；错误用 `isError` + 稳定的 `code`/`message`/`hint`；大输出有上限并标明截断；`tools/list` 顺序固定。

## 3. 总体架构

```text
Agent ──stdio──▶ airhand.exe mcp ──┐
Agent ──HTTP───▶ 127.0.0.1:<port> ─┼─▶ McpServer（工具注册表 + PeerManager）
                                   │       └─ airhand_peer_connect
                                   │            ├─ 终端会话（SessionMode::Terminal）──┐
                                   │            └─ 桌面会话（H264，截图/输入/剪贴板）─┤
                                   │                                                ▼
                                   └─ 复用 config.toml（中转、控制端身份、设备）──▶ 中转 / 被控端
```

### 3.1 新 crate：`crates/airhand-mcp`

加入根 `Cargo.toml` 的 workspace members；不依赖 Tauri 和 `client/` 的模块，便于单测和以后复用。

| 模块 | 内容 |
|---|---|
| `protocol` | JSON-RPC 2.0 编解码；MCP 现代（2026-07-28）与 legacy（2025-06-18 / 2025-11-25）消息与错误码；`tools/list`、`tools/call`、`initialize`、`server/discover` 等的结构与校验 |
| `server` | `McpServer`：工具注册表、`PeerManager`、请求分发、取消、审计日志；与传输无关 |
| `tools` | 各工具的参数校验、调用、结果组装（见第 7 节） |
| `peer` | 一个 `peer` 的终端会话与桌面会话封装、截图关键帧解码、终端读写/流控、shell 家族探测、坐标换算、键名映射 |
| `transport::stdio` | 行分隔 JSON-RPC（每条消息一行，不得含换行）；stdout 只写协议，日志全部 stderr |
| `transport::http` | Streamable HTTP 子集（`hyper` 1，依赖已在客户端锁文件里）：`POST /mcp`，单对象 JSON 响应 |
| `env` | `McpEnv`：调用方传入的 `LinkConfig`、`Identity`、已保存设备、版本号、会话钩子（macOS 远程控制期间暂停 AWDL，复用 `console.rs` 的 `session_guard`） |

依赖：`airhand-link`、`airhand-proto`、`tokio`、`serde`、`serde_json`、`openh264`、`png`、`base64`、`hyper`、`http-body-util`、`hyper-util`、`tracing`、`rand`、`bytes`；不引入 MCP SDK（协议面小，且需要双时代兼容与精确的 HTTP 状态码）。

### 3.2 客户端接线（`client/src-tauri`）

- **新增 `src/mcp/`**：组装 `McpEnv`（`config::settings()` 的中转地址/指纹、`config::controller_identity()`、`devices::load()` 按当前中转过滤、`VERSION`、token、端口），管理 app 内 HTTP 服务的启停，注册 Tauri 命令。
- **`run()` 入口**：在单实例检查、Tauri 初始化之前解析参数；`airhand mcp` 直接调用 `airhand_mcp::run_stdio(env)`，不建窗口、不占单实例锁、不启动被控端。Windows 发布版是 GUI 子系统，由父进程以管道拉起时 stdio 仍可用；若实测个别启动器有问题，再补一个 console 子系统的同名伴随 exe，工具层不变。
- **设置页**（React）：`设置 → 通用` 增加“本地 MCP”分组（见第 5 节）。
- **配置读写**：Windows 为所有用户安装时，写 `config.toml` 沿用现有命名管道路径（新增 `ToAgent` 消息，由服务里的被控端落盘）；token 在托盘进程用当前账户的 DPAPI 密封后再发送。

## 4. 会话模型

Airhand 的会话种类在握手时确定，`SessionMode::Terminal` 没有画面，`Desktop` 才有视频/输入/剪贴板。一个 MCP `peer` 因此最多持有两种底层会话：

- **终端会话**（`peer_connect` 时立即建立）：`ConnectOptions.terminal = true`。建立即完成连接、配对校验和 `host_key` 学习；后续 `exec` / `terminal_*` / 文件工具都走它。无画面，开销小。Host 关闭了“允许远程终端”或无人登录时在这里返回明确错误。
- **桌面会话**（按需建立：第一次 `displays` / `screenshot` / 鼠标 / 键盘 / 剪贴板工具）：`ConnectOptions` 用终端会话学到的 `host_key`，`Frontend::Browser`（不碰本机剪贴板），`QualitySettings`：`codec = H264`、`max_short = 0`、`bitrate_kbps = 20000`、`fps = 5`、`adaptive = false`、`draw_cursor = true`、初始 `video_paused = true`。

`airhand_peer_connect` 返回的句柄为 128 位随机数（十六进制），由 `McpServer` 内的 `PeerManager` 维护；同一设备可以连多次，每次得到独立句柄和独立控制端会话，被控端“正在控制本机”里都能看到。空闲 30 分钟或 `airhand_peer_disconnect` 时释放并断开会话；服务停止/进程退出时全部断开。

### 4.1 截图

不需要改协议：

1. 需要截图时，把桌面会话的 `video_paused` 设为 `false`（`Command::Settings`），发 `Command::Keyframe { stream: 0, after }`。
2. 只解码**新的关键帧**（`VideoHeader.key = true` 且 `seq` 比请求时新）：关键帧是自包含的 IDR，不依赖参考帧，避开硬件编码器的长期参考帧与 OpenH264 解码器不兼容的问题。解码用现有的 `openh264`（`Decoder::decode` + `YUVSource::write_rgb8`，e2e 已用于帧解码），PNG 编码用 `png`。
3. 把该帧对应的显示器、原生尺寸、图片尺寸返回；随后在 15 秒无截图/观看需求时暂停视频。
4. `SessionUi::packet` 收到视频包后调用 `ControllerService::ack`；非关键帧不用解码，直接确认。
5. 超时（约 5 秒）或解码失败返回 `screenshot_failed`，附 `hint`（被控端仅观看、采集权限缺失、屏幕在睡眠等）。
6. `displays` / `screenshot` 的 `display` 参数用 `Command::Display { index }` 切换第 0 路画面到该显示器（每次切换后等新的关键帧）。

### 4.2 输入

- 鼠标/触控坐标：工具参数是**显示器原生像素**（与该次 `screenshot` 的 `width`/`height` 一致；若截图带了 `max_width` 缩放，返回的 `scale` 供 Agent 换算）。服务端按当前显示器的原生宽高换算成协议用的归一化 `0..1`，以 `InputEvent::MouseMove { x, y, stream: 0 }` 发送。
- `airhand_mouse_click`：移动 + `MouseButton` 按下/抬起（`count` 次，每次之间留有短暂间隔）。
- `airhand_mouse_drag`：移动 + 按下 + 按 `duration_ms` 插值的多段移动 + 抬起（避免只发首尾导致部分程序不认）。
- `airhand_scroll`：`x`、`y` 定位后发 `InputEvent::Wheel`，参数以“格”计，内部乘 120。
- `airhand_key`：组合键字符串（如 `ctrl+shift+p`、`alt+tab`、`enter`、`f5`）映射到 W3C `KeyboardEvent.code`（`ControlLeft`、`KeyP`、`Enter`…），按下顺序发送、反向抬起；`airhand_type_text` 用 `InputEvent::Text`（Unicode 直接输入）。
- 所有输入一个批次发送给 `Command::Input`，并受被控端现有的“仅观看/过时输入”规则约束。

### 4.3 终端与 `exec`

- `airhand_terminal_*` 直接映射 `TermRequest` / `TermEvent`：每个终端有独立读取缓冲（上限 2 MiB，超出丢最旧并记 `dropped_bytes`）；数据进入缓冲即回 `TerminalAck`，避免 128 KiB 窗口把被控端程序卡住。
- `airhand_exec` 是便捷封装：每个 peer 一个专用 shell 终端（首次按需打开）；启动时发探测命令识别 shell 家族（PowerShell 7 / Windows PowerShell 统一按 PowerShell 处理；`sh`/`bash`/`zsh` 按 POSIX 处理；`cmd.exe` 等其它 shell 不支持，返回 `unsupported_shell`，提示改用 `airhand_terminal_*`）。命令后追加唯一结束标记，读取输出和结束状态（PowerShell 的 `$?`/`$LASTEXITCODE`，POSIX 的 `$?`），去掉 ANSI 转义；超过 `timeout_ms` 时关闭该专用终端并返回已收到的输出与 `timed_out: true`，下次 `exec` 重新打开。非零退出码是正常结果（`exit_code` 非零，不是工具错误）。

### 4.4 剪贴板与文件

- 桌面会话用 `Frontend::Browser` 语义：`SessionEvent::Clipboard` 缓存被控端最新文本，`Command::Clipboard` 写入被控端剪贴板（协议上限 1 MiB）。`airhand_clipboard_get` 返回本会话缓存到的文本（Airhand 只在被控端剪贴板变化时推送，没有主动查询；可带 `wait_ms` 等待下一次变化）；需要读当前值可临时用 `exec` 调系统命令。
- 文件读写第一版经终端完成（Linux/macOS 用 `base64`，Windows 用 PowerShell `[Convert]::ToBase64String` / `FromBase64String`，按 8 KiB 分块写临时文件再落盘）：`read_file` 支持 `offset`/`max_bytes`（上限 4 MiB），内容为合法 UTF-8 时返回 `text`，否则返回 `base64`；`write_file` 上限 1 MiB。路径按被控端操作系统解释，以被控端登录用户权限读写。

## 5. 开关、配置与设置界面

`config.toml` 新增：

```toml
[mcp]
enabled = false      # 总开关；stdio 与 HTTP 都受它控制
port = 47531         # 本机 HTTP 端口（只绑 127.0.0.1）
token = "<密封后的令牌>"  # 首次开启时生成；32 字节随机数的十六进制（64 字符）
```

- `config::secret::Kind` 增加 `McpToken`（Windows 当前用户 DPAPI，macOS/Linux 依赖配置文件 0600）；`config.rs` 增加读取/保存函数（保留注释和格式，沿用现有写法）。
- 设置 → 通用 → “本地 MCP”：
  - 开关“本地 MCP 服务”：切换即写配置并立即启停 HTTP 监听（无需重启）。
  - 开启后展示并可复制：HTTP 地址 `http://127.0.0.1:<port>/mcp`、令牌（默认隐藏，可显示/复制）、“重置令牌”（旧令牌立即失效）、“stdio 启动命令”（当前 `airhand` 可执行文件路径 + `mcp`）。不绑定具体 Agent 的配置格式。
  - 状态行：运行中 / 已停止 / 启动失败（如端口被占）。失败时不自动换端口（避免 Agent 里保存的地址失效），显示原因和端口；修复后重启应用或重新切换开关再试。
  - 新文案同时加中英文（`client/src/locales/zh.ts`、`en.ts`），满足现有文案测试。
- 生命周期：
  - 应用启动时若 `enabled`，无论主窗口是否打开都启动 HTTP 监听；关闭应用即停止。
  - Toggle 或关闭时，停止监听并关闭全部 MCP `peer`（断开对应控制端会话）。
  - HTTP 服务独立于控制台窗口的 `set_console_service`；需要控制端身份时按既有路径获取（首次生成时同样经 `save_controller_key` 保存）。
- `airhand mcp`（stdio）：读取同一份配置；`enabled = false` 时向 stderr 打印“本地 MCP 未开启，请在设置中开启”并退出 1；不需要令牌。日志级别沿用 `AIRHAND_LOG`，全部写 stderr。

## 6. MCP 协议兼容

只实现 `tools` 能力（`capabilities: { "tools": {} }`）；不提供 resources、prompts、logging、sampling、roots、progress、SSE 流。

### 6.1 支持的版本与形态

| 形态 | 版本 | 行为 |
|---|---|---|
| 现代（无状态） | `2026-07-28` | 无 `initialize`、无 `Mcp-Session-Id`；每个请求 `_meta` 携带 `io.modelcontextprotocol/protocolVersion`、`io.modelcontextprotocol/clientCapabilities`（可选 `clientInfo`）；结果为 `resultType: "complete"`，结果 `_meta` 可带 `io.modelcontextprotocol/serverInfo`；必须实现 `server/discover` |
| Legacy | `2025-06-18`、`2025-11-25` | `initialize` → `notifications/initialized` → `tools/list` / `tools/call`；不分配也不要求 `Mcp-Session-Id`；`ping` 返回 `{}`；不支持 JSON-RPC batching |

每个请求按以下规则判定形态，响应按对应形态输出（legacy 结果不带 `resultType`，现代结果必带）：

- 方法为 `initialize` → legacy；
- HTTP 带 `MCP-Protocol-Version: 2026-07-28`，或方法为 `server/discover`，或请求 `_meta` 里带现代版本 → 现代；
- 其余（HTTP 无该请求头或为 `2025-*` 的请求头；stdio 无 `_meta` 版本）→ legacy 方法分发；
- 声明了不支持/未知版本 → `UnsupportedProtocolVersion`（`-32022`），`data.supported` 列出 `["2026-07-28", "2025-11-25", "2025-06-18"]`（HTTP 状态 400；stdio 返回 JSON-RPC error）。

`initialize`（legacy）响应：`protocolVersion` 回显客户端请求的受支持版本（否则回 `2025-11-25`），`capabilities: { tools: {} }`，`serverInfo: { name: "airhand", version }`。

`server/discover`（现代）响应：`resultType: "complete"`、`supportedVersions: ["2026-07-28"]`、`capabilities: { tools: {} }`、`_meta["io.modelcontextprotocol/serverInfo"]`、`ttlMs: 3600000`、`cacheScope: "public"`、`instructions`（简短用法说明，英文）。

`tools/list` 结果带 `ttlMs` / `cacheScope`（现代）和固定顺序的工具数组；工具定义含 `name`、`title`、`description`、`inputSchema`（JSON Schema 2020-12，根 `type: "object"`，带 `additionalProperties: false`）和 `annotations`（`readOnlyHint`、`destructiveHint`、`openWorldHint`）。

### 6.2 Streamable HTTP 子集

- 只接受 `POST /mcp`；`GET` / `DELETE /mcp` 返回 `405`，其它路径 `404`。不提供 SSE 流：所有请求返回单对象 `application/json`。
- 请求体必须是一条 JSON-RPC request 或 notification；notification（含 `notifications/initialized`）返回 `202` 无正文；request 返回 `200` JSON-RPC 响应。
- 现代请求校验（失败返回 `400` + JSON-RPC 错误）：
  - `MCP-Protocol-Version` 必须存在且等于 `params._meta["io.modelcontextprotocol/protocolVersion"]`；`Mcp-Method` 等于 body 的 `method`；`tools/call` 还需 `Mcp-Name` 等于 `params.name`（支持 `=?base64?...?=` 编码形式）；缺失/不一致 → `-32020` `HeaderMismatch`；
  - 版本不支持 → `-32022` `UnsupportedProtocolVersion`，`data.supported` 列出支持版本；
  - 未知方法 → HTTP `404` + JSON-RPC `-32601`（legacy 请求走 `200` + `-32601` 的 JSON-RPC 错误）。
- 请求体上限 16 MiB（超限 `413`）；解析错误 `400` + `-32700`。

### 6.3 stdio

- 每条消息单行 JSON（行内不得有换行），写响应时串行化；stdout 只写协议，日志写 stderr。
- 请求可并发处理，响应按完成顺序写回；`notifications/cancelled` 取消同一连接上对应 `id` 的进行中请求（正在等待 `terminal_read` / `exec` 的立即返回并释放等待）。
- 首条方法为 `initialize` 时是 legacy 客户端；否则按第 6.1 节规则逐个请求判定。

### 6.4 结果格式

- 成功：`content` 数组；普通结果为一段 `type: "text"` 的 JSON 文本；截图为一段 text 元数据 + 一段 `type: "image"`（`mimeType: "image/png"`、`data` 为 base64）。
- 工具失败：`isError: true`，`content` 为 `[{"type":"text","text":"{\"code\":\"...\",\"message\":\"...\",\"hint\":\"...\"}"}]`；协议/参数结构错误才用 JSON-RPC error（未知工具 `-32602`）。
- 错误码（稳定）：`invalid_argument`、`peer_not_found`、`too_many_peers`、`invalid_code`、`invalid_device`、`pairing_required`、`pairing_failed`、`host_offline`、`host_disconnected`、`host_view_only`、`remote_terminal_disabled`、`no_user_session`、`unsupported_platform`、`unsupported_shell`、`session_ended`、`timeout`、`cancelled`、`display_not_found`、`screenshot_failed`、`file_too_large`、`file_error`、`terminal_not_found`、`internal_error`。`hint` 是可执行的下一步（例如去被控端设置里开启允许远程终端、呼叫 `airhand_peer_connect` 带 `pairing`）。

## 7. 工具清单（首版）

所有需要已连接对端的工具都必填 `peer`（`airhand_peer_connect` 的返回值）。只读工具标 `readOnlyHint: true`；执行/输入/写入类标 `destructiveHint: true`。

| 工具 | 说明 | 参数 → 返回 |
|---|---|---|
| `airhand_peer_list` | 列出已保存设备与当前已连接的 peer（只读） | 无 → `{ devices:[{ name, alias, code, last_used }], peers:[{ peer, code, host_name, os }] }` |
| `airhand_peer_connect` | 连接设备或控制码，建立终端会话并返回句柄 | `{ device?（名称/别名/控制码）, code?, pairing? }` → `{ peer, code, host_name, os, host_key, safety }` |
| `airhand_peer_status` | 会话状态（只读） | `{ peer }` → `{ peer, host_name, os, terminal: {...}, desktop: { open, display, width, height, paused, encoder } }` |
| `airhand_peer_disconnect` | 断开并释放句柄（不自动关闭仍在运行的终端，遵循 Airhand 的“断开保留任务”） | `{ peer }` → `{ ok: true }` |
| `airhand_terminal_open` | 新开终端 | `{ peer, cols?=120, rows?=30 }` → `{ terminal }`（会话内编号） |
| `airhand_terminal_write` | 向终端输入（内部按 16 KiB 分片） | `{ peer, terminal, data }` → `{ written }` |
| `airhand_terminal_read` | 读取输出；可等待 | `{ peer, terminal, wait_ms?=1000（0..30000）, max_bytes?=65536（≤1 MiB） }` → `{ output, bytes, exited, exit_code?, timed_out, dropped_bytes }` |
| `airhand_terminal_resize` | 改终端大小 | `{ peer, terminal, cols, rows }` → `{ ok: true }` |
| `airhand_terminal_close` | 结束终端里的程序 | `{ peer, terminal }` → `{ ok: true }` |
| `airhand_exec` | 一次性执行命令 | `{ peer, command, timeout_ms?=30000（≤300000）, max_output_bytes?=65536（≤1 MiB） }` → `{ output, exit_code, timed_out, duration_ms, truncated_bytes }` |
| `airhand_displays` | 列出对端显示器（必要时建立桌面会话，只读） | `{ peer }` → `{ displays:[{ index, name, width, height, primary? }], current }` |
| `airhand_screenshot` | 截取指定显示器（默认当前），返回 PNG 图片 + 元数据 | `{ peer, display?, max_width?=0（0 为原生） }` → text `{ display, width, height, image_width, image_height, scale }` + image/png |
| `airhand_mouse_move` | 移动鼠标 | `{ peer, x, y, display? }` → `{ ok: true }` |
| `airhand_mouse_click` | 点击 | `{ peer, x, y, button?="left", count?=1, display? }` → `{ ok: true }` |
| `airhand_mouse_drag` | 拖动 | `{ peer, from_x, from_y, to_x, to_y, button?="left", duration_ms?=300, display? }` → `{ ok: true }` |
| `airhand_scroll` | 滚轮 | `{ peer, x, y, vertical?=0, horizontal?=0, display? }`（单位：格） → `{ ok: true }` |
| `airhand_key` | 按键 / 组合键 | `{ peer, combo }`（如 `ctrl+shift+p`、`enter`、`f5`） → `{ ok: true }` |
| `airhand_type_text` | 输入 Unicode 文本 | `{ peer, text }` → `{ ok: true }` |
| `airhand_clipboard_get` | 取本会话观察到的被控端剪贴板文本（只读） | `{ peer, wait_ms?=0（≤5000） }` → `{ text, changed: bool }` |
| `airhand_clipboard_set` | 写入被控端剪贴板 | `{ peer, text（≤1 MiB UTF-8） }` → `{ ok: true }` |
| `airhand_read_file` | 读被控端文件（只读） | `{ peer, path, offset?=0, max_bytes?=262144（≤4 MiB） }` → `{ encoding:"utf8"\|"base64", text?, base64?, offset, bytes, size, eof }` |
| `airhand_write_file` | 写被控端文件 | `{ peer, path, content? , content_base64?, append?=false }`（≤1 MiB） → `{ bytes_written }` |

补充约定：

- 截图默认原生分辨率；带 `max_width` 时按比例缩小，`scale = image_width / width`。
- `airhand_exec` 的退出码非零不是工具错误；超时是正常结果（`timed_out: true`，退出码为空）。输出超过上限时保留末尾并返回 `truncated_bytes`。
- `terminal_read` 的 `wait_ms` 内没有新输出就返回空 `output`（`timed_out: true`），不算错误。
- 所有工具调用并发安全：不同 `peer` 可并行；同一 `peer` 的桌面输入/截图按调用顺序串行，终端的读等待不阻塞写。

## 8. 安全

- **本地默认关闭**：`enabled = false`；不开时 `airhand mcp` 退出，HTTP 不监听。两个入口都受同一个开关控制。
- **HTTP 防护**：
  - 只监听 `127.0.0.1`；只接受 `Host` 为 `127.0.0.1:<port>` 或 `localhost:<port>` 的请求，否则 `403`；
  - 任何带 `Origin` 请求头的请求一律 `403`（不提供 CORS，防 DNS rebinding / 浏览器页面调用）；
  - 所有请求要求 `Authorization: Bearer <token>`（常量时间比较），缺失或错误返回 `401` + `WWW-Authenticate: Bearer`；不支持把令牌放查询参数；
  - 令牌 32 字节随机数，密封存储，不写日志；设置页可显示/复制/重置；重置立即生效。
- **被控端权限不变**：MCP 创建的会话和界面连接一样公开显示在“正在控制本机”，可被断开；仅观看、关闭“允许远程终端”、更换控制码/配对码、被控端退出都会让它立即失效。MCP 不绕过这些规则。
- **权限边界**：远程终端以被控端登录用户身份运行（Windows 服务安装时是登录用户而不是 SYSTEM）；需要管理员权限的操作仍会在对端弹 UAC。iOS 被控端只能观看；Android 被控端需要开启无障碍。
- **审计日志**（tracing）：每次工具调用记录工具名、peer 短标识、耗时和成功/失败，不记录令牌；不默认记录命令正文、剪贴板内容或文件内容。
- **与界面并存**：MCP 与 GUI 的会话互相独立；同时向同一台机器注入输入会互相抢，文档里写明。
- 配对码只通过工具参数传入握手，不持久化、不记录。

## 9. 测试与验证

### 9.1 `crates/airhand-mcp` 单元测试

- 协议：现代/legacy 判定；`initialize`、`notifications/initialized`、`ping`、`server/discover`、`tools/list`、`tools/call` 的响应形状；现代结果 `resultType` 与 `_meta`；`-32020`、`-32022`、`-32601`、`-32602`、`-32700`；`Mcp-Name` base64 哨兵解码。
- HTTP：`401`（无/错令牌）、`403`（Origin、Host）、`405`（GET/DELETE）、`404`（路径/未知方法）、`413`（超大 body）、`202`（通知）；只绑 loopback。
- stdio：逐行编解码、并发响应、`notifications/cancelled` 取消等待中的调用。
- 工具：坐标换算（原生像素↔归一化、不同显示器、缩放截图）、组合键解析与 W3C code 映射、ANSI 清理与哨兵解析、shell 家族探测、文件 base64 分片、输出截断与 `dropped_bytes`、peer 空闲回收。
- 截图状态机：用合成的关键帧/增量帧测试“只解码关键帧、忽略旧帧、超时、视频暂停”。

### 9.2 端到端（`client/src-tauri`）

复用现有真实中转 + 被控端（`e2e.rs` / `headless_host` 模式）搭一个 MCP 测试：

- stdio 与 HTTP 两个入口各跑一遍：`tools/list` → `peer_connect`（带配对码）→ `airhand_exec` 输出与退出码 → `airhand_screenshot` 返回有效 PNG（签名、尺寸、非全黑）→ `airhand_mouse_click` / `airhand_type_text` 不报错 → `airhand_clipboard_set` 被被控端看到 → `airhand_write_file` 后再 `airhand_read_file` 内容一致 → `airhand_peer_disconnect`。
- 现代客户端（`server/discover` + `_meta`/请求头）与 legacy 客户端（`2025-06-18` `initialize`）都通过。
- 负例：未开启时 `airhand mcp` 退出 1；错误令牌 401；被控端仅观看/关闭远程终端时返回对应 `code` 与 `hint`。
- 设置页文案中英文齐全（`npm test`）。

### 9.3 手动验证

- Windows（仅当前用户安装、所有用户安装）、macOS、Linux 各连一台被控端；用 MCode / Claude Code 分别配 stdio 和 HTTP 跑一遍：看截图、点按钮、输入文字、执行命令、改一个文件。
- 验证开关即时生效、令牌重置、端口被占的提示、Windows 全用户安装时配置改写经服务成功、被控端“正在控制本机”可见并可断开。

## 10. 范围与后续

**首版包含**：`airhand mcp` stdio 入口；应用内 loopback HTTP 入口；设置页开关/令牌/复制；第 7 节 22 个工具；MCP 2026-07-28 与 2025-06-18/2025-11-25 兼容；上述测试与文档（`docs/usage.zh-CN.md`、`docs/usage.md` 增加 MCP 一节及 Agent 配置示例）。

**首版不做（后续）**：

- 协议级一次性执行（`TermRequest` 增加 `Exec`：command/cwd/timeout → stdout/stderr/exit code），替换 `airhand_exec` 的内部实现，工具 schema 不变；同时去掉对 shell 家族探测的依赖。
- 按路径的文件传输 RPC（分块 Get/Put），替换经终端的文件读写并放开大小限制。
- 远程应用/窗口、系统动作、音频、虚拟屏/扩展屏、防窥、标注、手柄等其余协议能力对应的工具（均无需改协议，按需补）。
- HTTP SSE / 进度通知 / MCP resources、prompts；非 loopback 监听；自动 OAuth。
- 非桌面客户端的 MCP 服务端。

**风险与缓解**：

- 硬件 H.264 编码器的长期参考帧与 OpenH264 解码器不兼容 → 截图只解码新请求的关键帧（IDR），不依赖增量帧；失败时返回明确错误。
- `exec` / 文件工具依赖 shell 家族识别，自定义 shell（如 `cmd.exe`）不支持 → 明确报 `unsupported_shell` 并提示用 `airhand_terminal_*`；二期协议级执行解决。
- HTTP 端口冲突或 Windows 服务模式下配置写入 → 不自动换端口并在设置页显示原因；配置写入走既有服务管道。
