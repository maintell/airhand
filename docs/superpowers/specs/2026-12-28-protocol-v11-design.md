# Airhand 协议 v11 详细设计：集中身份、中心授权与审计

- 日期：2026-12-28
- 状态：待评审（方向已确认：方案 A 独立控制面；取消端到端 Noise 加密，改为每段 TLS + 中心下发证书/令牌）
- 关联文档：
  - [控制面数据库 Schema 设计](2026-12-28-control-plane-schema-design.md)
  - [管理 API 详细设计](2026-12-28-management-api-design.md)
- 范围：`crates/airhand-proto`、`crates/airhand-link`、`crates/airhand-mcp`、`server`、桌面客户端、Android/iOS、网页控制台与新增控制面

## 1. 目标与非目标

### 1.1 目标

1. **去掉验证码/授权码**：v11 不再有 6 位控制码、6 位配对码、SPAKE2 配对和重连凭证。设备用控制面签发的身份接入，控制端用户用组织身份登录，会话按设备 ID + 策略授权。
2. **中心控制信任与加密下发**：`airhand-control` 是唯一根信任方，统一签发中继服务器 TLS 证书、设备 mTLS 证书、设备/用户认证令牌、会话授权票据（`GrantTicket`）和审计锚点签名密钥；客户端/中继只信任中心下发的证书和公钥。
3. **取消端到端加密层**：删除 Noise 握手（`Pattern::Known/First/Pairing`）、SPAKE2、`HandshakeInit/Reply/Finish`、`ControllerIntro` 的握手携带方式，以及逐帧密封单元 `密文 | 标签 | 计数`（`handshake.rs` 与 `airhand-link::secure`）。会话内容靠每段 QUIC/TLS 1.3 保护：客户端↔中继一段、中继↔另一端一段；中继在处理转发时可以解开/看到明文，直连时中继看不到内容，二者均可接受。
4. **被控端仍做最后授权**：中继和中心负责粗粒度授权（谁能连哪台设备、允许哪些 scope），被控端验证签名票据并结合本机策略后决定是否接受，并在会话内强制 scope。
5. **可审计**：新增 `AuditBatch` 端点签名上报、`PermitRequest` 高风险动作在线许可，供控制面落库、查询、导出。

### 1.2 非目标

- 不在 v11 中实现管理后台 UI、数据库实现或具体策略引擎（见另外两份文档）。
- 不做多中继节点间会话迁移；会话归属于一条中继连接。
- 不为直连提供中继可见性；需要时由策略 `force_relay=true` 强制走中转。
- 不保留 v10 信令互操作。v11 服务端拒绝 v10 客户端，升级需各端同步。

## 2. 与 v10 的总体差异

| 项 | v10 | v11 |
|---|---|---|
| 信令版本 `SIGNAL_VERSION` | 10 | **11** |
| 会话版本 `SESSION_VERSION` | 1 | **2**（去掉握手与密封层） |
| 首次信任 | 控制码 + 6 位配对码（SPAKE2） | 设备注册审批 + 控制面签发 mTLS 证书 |
| 控制端身份 | 控制码 + 端到端 Noise 公钥 | mTLS 设备证书 + 设备绑定的用户 JWT |
| 路由标识 | 6 位数字控制码 | 16 字节 `device_id`（UUID） |
| 会话授权 | 被控端配对列表 + 配对码 | 控制面 `GrantTicket` + 被控端本地策略 |
| 会话保密 | 每段 TLS + 端到端 Noise + AES-GCM | 每段 TLS 1.3；中继可见转发明文；直连为中继不可见的两端 mTLS |
| 会话握手消息 | `HandshakeInit/Reply/Finish`，首条在 `Connect::init` | 删除；`Connect` 后由 `ServerMsg::Incoming` 带来票据，控制通道首条改为 `ControllerHello` |
| 重连凭证 | `ResumeToken` + `Revoke` | 删除；重连=重新鉴权 + 新 `Connect`，票据过期即拒绝 |
| 过期/吊销 | 更换控制码/配对码 | 控制面撤销设备/证书/用户令牌，中继推送断开 |
| 审计 | 仅中继日志（连接元数据） | 连接元数据 + 端点签名的 `AuditBatch` + 高风险 `PermitRequest` |
| ALPN | `airhand/1`、`airhand-direct/1` | 不变（版本在 Hello/会话介绍中精确校验） |

> 本设计明确接受：**经中继转发的会话对中继进程可见明文**。因此中继日志默认不记录会话载荷，仅记录元数据（谁、何时、目标、scope、流量、时长、路径）；内容级记录/防泄漏属于策略可选项，需单独开启。

## 3. 信任与加密模型

### 3.1 中心控制的证书与密钥下发

`airhand-control`（控制面）持有以下密钥材料（具体存储见 schema 文档，私钥只放控制面数据目录，不入库明文）：

1. **根 CA**（自签，ECDSA P-256）：签发两个中间 CA：
   - `device CA`：签发设备 mTLS 客户端证书（桌面、移动、agent 服务）；
   - `service CA`：签发中继服务器 TLS 证书、网页控制台/控制面 HTTPS 证书、中继节点内部 mTLS 证书。
2. **令牌签名密钥**（Ed25519，带 `kid`）：签发用户 `UserToken`（JWT）、`GrantTicket`、`PermitToken`、审计锚点签名。公钥随信任包下发给中继、设备和客户端；轮换时新旧密钥并存至旧票据全部过期。
3. **服务器证书指纹**：中继 TLS 证书的 SHA-256 指纹（或 `service CA` 指纹）在设备注册/配置下发时固定到客户端；客户端连接中继时仍做证书固定，防止中间人替换中继。

客户端证书由设备在**注册审批**时获得：设备生成 P-256 密钥对（优先放系统密钥库/TPM/Keystore/Secure Enclave），向控制面提交 CSR 和持有证明；管理员批准后由 `device CA` 签发 X.509 v3 客户端证书。证书有效期内自动续期；吊销通过控制面撤销列表下发到中继（及已连接设备）。

### 3.2 每段 TLS 与会话可见性

- 客户端与中继之间：QUIC + TLS 1.3，双向认证（mTLS，客户端证书；服务器证书固定）。这是信令与所有中转会话流的传输层。
- 中继与另一客户端之间：另一段独立 QUIC + TLS 1.3（另一客户端到中继的 mTLS）。
- 中继转发时会解密两段 TLS 后按 `SessionHeader` 转发字节；由于没有应用层端到端加密，**中继能读到控制、画面、声音、文件、剪贴板的明文**。这满足“中继无所谓是否能看到内容”。
- 直连（客户端↔客户端）：两端直接建立 QUIC + TLS 1.3 的 mTLS，使用各自的设备证书认证；直连载荷在该 TLS 内，中继看不到内容。这满足“直连看不到也没有关系”。
- 任何会话数据不再有 `| 16 字节标签 | 8 字节计数` 后缀；`SEAL_OVERHEAD`、`handshake::TAG_LEN` 等随端到端层一起删除。

### 3.3 会话数据可见性的边界

- 中继默认**不落盘**会话载荷；审计与日志只写元数据。若组织启用 DLP/录制策略，可在中继侧对转发明文做检测或采样，策略只对 `force_relay=true` 的会话生效（直连绕过中继，不做内容审计）。
- 事件时序、流量大小等侧信道仍然存在，不做隐藏。

## 4. 身份与凭证格式

### 4.1 DeviceId 与设备证书

```rust
/// 16 字节 UUID（v7，控制面在审批时分配；线上以 CBOR byte string(16) 编码）
pub type DeviceId = [u8; 16];
pub type UserId = [u8; 16];
pub type TenantId = [u8; 16];
```

设备 X.509 客户端证书要求：

- 公钥：ECDSA P-256（客户端的硬件密钥库不支持时退化为软件密钥，但需在 posture 标记）。
- 扩展：`ExtendedKeyUsage = clientAuth`；`KeyUsage = digitalSignature`。
- SAN：URI `airhand://tenant/<tenant-uuid>/device/<device-uuid>`；可选 DNSName=主机名。
- 有效期：内部系统约 50 年，到期前 1 年自动续期（同一密钥重签或轮换密钥）。
- 设备类别（host/controller/web/agent）、管理属性、分组、负责人、状态以控制面数据库为准，不写入证书扩展；中继从控制面同步的信任包/吊销表获取状态。

中继校验流程（每个 QUIC 连接 TLS 握手阶段）：

1. 校验证书链到 `device CA`、有效期、EKU；
2. 从 SAN URI 解析 `tenant_id` 与 `device_id`；
3. 检查撤销快照中该证书序列号/设备 ID 未吊销；
4. 检查设备状态为 `active`（`suspended`/`revoked` 拒绝，关闭码 `FORBIDDEN`；尚未批准的注册没有证书，TLS 阶段即被拒绝）；
5. 证书解析出的 tenant/device 必须与随后 `ClientHello` 中字段一致，否则关闭连接。

### 4.2 用户令牌 `UserToken`

控制端连接必须先发送 `ClientMsg::Authenticate { user_token }`。`user_token` 是控制面签发的紧凑 JWT（EdDSA）：

```json
{
  "iss": "airhand-control",
  "aud": "airhand-relay",
  "sub": "<user_id>",
  "tenant_id": "<tenant_id>",
  "device_id": "<controller_device_id>",
  "iat": 1790000000,
  "exp": 1790000900,
  "jti": "<random>"
}
```

- 有效期 ≤ 15 分钟，由控制面通过 `POST /api/v1/device/token` 下发/刷新；刷新凭证绑定设备密钥（mTLS）。
- 中继用信任包中的 Ed25519 公钥验签，并校验 `tenant_id`、`device_id` 与 mTLS 证书一致；`device_id` 不一致视为伪造。
- 角色/管理员权限不放进常用用户令牌，策略判断由控制面完成；`sub` 仅用于标识审计主体。

### 4.3 会话授权票据 `GrantTicket`

控制面策略引擎批准一次连接后签发，中继把原样字节通过 `ConnectResult`/`Incoming`/`ConnectApproved` 交给两端。客户端和被控端都验证签名（用信任包公钥）。

```rust
/// CBOR 编码；signature 覆盖 fields 0..=11 的规范 CBOR 编码（字段顺序固定、无多余键）
pub struct GrantTicket {
    #[n(0)] pub version: u8,                    // = 1
    #[n(1)] pub grant_id: [u8; 16],             // UUID
    #[n(2)] pub tenant_id: [u8; 16],
    #[n(3)] pub session_id: u64,                // 中继分配的会话 ID
    #[n(4)] pub controller_device_id: [u8; 16],
    #[n(5)] pub controller_user_id: [u8; 16],
    #[n(6)] pub target_device_id: [u8; 16],
    #[n(7)] pub scopes: u64,                    // Scope 位图，见 4.4
    #[n(8)] pub flags: u8,                      // bit0 force_relay, bit1 host_consent_required
    #[n(9)] pub issued_at_ms: u64,
    #[n(10)] pub connect_deadline_ms: u64,      // 握手/被控端确认截止（默认签发后 60 秒）
    #[n(11)] pub expires_at_ms: u64,            // 会话最晚结束时间（默认签发后 8 小时，受策略限制）
    #[n(12)] pub issuer_kid: String,
    #[n(13)] pub signature: [u8; 64],           // Ed25519
}
```

约束：

- `connect_deadline_ms` 之前必须完成 `IncomingDecision` 并进入 `SessionReady`，超时中继销毁会话。
- `expires_at_ms` 到点后中继结束会话（`SessionClosed{reason=Expired}`），并通知两端。
- 中继校验 `tenant_id`、`controller_device_id`、`target_device_id`、`scopes` 与当前连接/请求一致；被控端校验 `target_device_id` 等于自己、票据签名有效、未被撤销。
- 票据不落客户端长期存储；仅保存在会话内存与审计记录中。

### 4.4 Scope 定义

授权范围用 64 位位图（`u64`）表示；线协议用 CBOR 整数（Scope 名称只用于 API/策略，避免字符串膨胀）。

| 位 | 值 | 名称 | 含义 |
|---:|---:|---|---|
| 0 | 1 | `screen.view` | 查看画面（含仅观看） |
| 1 | 2 | `input.control` | 键鼠/触摸输入 |
| 2 | 4 | `clipboard.text` | 文本剪贴板双向同步 |
| 3 | 8 | `file.read` | 从被控端读取文件（剪贴板文件/文件传输） |
| 4 | 16 | `file.write` | 向被控端写入文件 |
| 5 | 32 | `audio.listen` | 听取被控端系统声音 |
| 6 | 64 | `audio.mic` | 控制端麦克风转发到被控端 |
| 7 | 128 | `terminal.interactive` | 交互式远程终端 |
| 8 | 256 | `app.launch` | 远程应用/启动应用 |
| 9 | 512 | `display.virtual` | 扩展屏/虚拟显示器 |
| 10 | 1024 | `privacy.mode` | 防窥模式 |
| 11 | 2048 | `power.control` | 锁屏/重启/关机 |
| 12 | 4096 | `agent.screen` | Agent 截图/查看屏幕 |
| 13 | 8192 | `agent.input` | Agent 键鼠/文字输入 |
| 14 | 16384 | `agent.files` | Agent 文件读写（需同时含 `file.read`/`file.write` 对应方向） |
| 15 | 32768 | `agent.clipboard` | Agent 剪贴板读写 |
| 16 | 65536 | `agent.terminal` | Agent 终端会话控制 |
| 17 | 131072 | `agent.exec` | Agent 执行命令（`airhand_exec`） |
| 18..63 | — | 保留 | 请求或票据中置位视为非法，拒绝处理（不静默降级） |

未知位：中继/被控端拒绝请求（`Forbidden`），不静默降级。MCP 工具与 scope 的映射：`airhand_screenshot` → `agent.screen`；`airhand_mouse_*/key/type_text/wait` → `agent.input`；`airhand_read_file` → `agent.files + file.read`；`airhand_write_file` → `agent.files + file.write`；`airhand_clipboard_*` → `agent.clipboard + clipboard.text`；`airhand_terminal_*` → `agent.terminal + terminal.interactive`；`airhand_exec` → `agent.exec + terminal.interactive`；`airhand_peer_*` 仅管理本地连接，不额外授予远程 scope（连接本身仍需上述 scope）。

## 5. 连接与信令流程

### 5.1 ClientHello / ServerHello

```rust
pub struct ClientHello {
    #[n(0)] pub version: u16,          // 必须为 11
    #[n(1)] pub role: Role,            // Host=0, Controller=1, Observe=2
    #[n(2)] pub name: String,
    #[n(3)] pub os: String,
    #[n(4)] pub app_version: String,   // 如 "0.6.0"
    #[n(5)] pub tenant_id: [u8; 16],
    #[n(6)] pub device_id: [u8; 16],
}

pub struct ServerHello {
    #[n(0)] pub version: u16,          // 11
    #[n(1)] pub file_limit: Option<u64>,
    #[n(2)] pub observed: Option<SocketAddr>, // 仅 Observe
    #[n(3)] pub server_time_ms: u64,
}
```

- 版本不一致：按 v10 现有约定，服务器在 `ServerHello` 中报告自己的版本并关闭；客户端提示升级。`version != 11` 时不读后续消息。
- `tenant_id`/`device_id` 必须等于 mTLS 证书 SAN 的解析结果。
- 连接建立后：
  - Host 第一条消息必须是 `Register`；
  - Controller 第一条消息必须是 `Authenticate`；
  - Observe 到此结束。

### 5.2 ClientMsg / ServerMsg

变体编号在 v11 内固定，不能改、不能复用；未列出的旧变体（原 3/4/5 等）保留编号不复用。

```rust
pub enum ClientMsg {
    #[n(1)] Register, // 被控端上线
    #[n(2)] Connect {
        #[n(0)] req_id: u32,
        #[n(1)] target_device_id: [u8; 16],
        #[n(2)] requested_scopes: u64,
    },
    #[n(3)] IncomingDecision {
        #[n(0)] session_id: u64,
        #[n(1)] accept: bool,
        #[n(2)] reason: Option<DenyReason>,
    },
    #[n(4)] WatchDevices {
        #[n(0)] generation: u32,
        #[n(1)] device_ids: Vec<[u8; 16]>,
    },
    #[n(5)] Authenticate {
        #[n(0)] user_token: String,
    },
    #[n(6)] AuditBatch {
        #[n(0)] batch_id: u64,
        #[n(1)] events: Vec<Vec<u8>>, // 每项为一个已签名的 AuditEvent CBOR
    },
    #[n(7)] PermitRequest {
        #[n(0)] req_id: u32,
        #[n(1)] session_id: u64,
        #[n(2)] tool: String,
        #[n(3)] scope: u32,           // Scope 位序号
        #[n(4)] args_digest: [u8; 32],
    },
}

pub enum ServerMsg {
    #[n(1)] Registered, // 不再返回控制码/密钥
    #[n(2)] ConnectResult {
        #[n(0)] req_id: u32,
        #[n(1)] grant: Option<Vec<u8>>, // GrantTicket 的规范 CBOR
        #[n(2)] error: Option<ConnectError>,
    },
    #[n(3)] Incoming {
        #[n(0)] session_id: u64,
        #[n(1)] peer: Peer,
        #[n(2)] grant: Vec<u8>,         // GrantTicket 的规范 CBOR
        #[n(3)] observed: SocketAddr,
    },
    #[n(4)] HostOnline {
        #[n(0)] target_device_id: [u8; 16],
    },
    #[n(5)] DevicePresence(DevicePresence),
    #[n(6)] SessionReady {
        #[n(0)] session_id: u64,
    },
    #[n(7)] SessionClosed {
        #[n(0)] session_id: u64,
        #[n(1)] reason: SessionCloseReason,
    },
    #[n(8)] ConnectPending {
        #[n(0)] req_id: u32,
        #[n(1)] approval_id: [u8; 16],
        #[n(2)] expires_at_ms: u64,
    },
    #[n(9)] AuditResult {
        #[n(0)] batch_id: u64,
        #[n(1)] accepted: u32,
        #[n(2)] rejected: Vec<AuditReject>,
    },
    #[n(10)] PermitResult {
        #[n(0)] req_id: u32,
        #[n(1)] permit: Option<Vec<u8>>, // PermitToken CBOR
        #[n(2)] error: Option<ConnectError>,
    },
}

pub struct Peer {
    #[n(0)] pub name: String,
    #[n(1)] pub device_id: [u8; 16],
    #[n(2)] pub ip: IpAddr,
}

open_enum! {
    pub enum ConnectError {
        NotFound = 0,
        RateLimited = 1,
        Busy = 2,
        Offline = 3,
        Forbidden = 4,          // 策略拒绝 / scope 不允许
        ApprovalDenied = 5,     // 管理员或本机拒绝
        ApprovalExpired = 6,
        HostDenied = 7,
        Expired = 8,
        Internal = 9,
    }
}

open_enum! {
    pub enum SessionCloseReason {
        HostDenied = 0,
        PolicyDenied = 1,
        Timeout = 2,
        Revoked = 3,
        Busy = 4,
        Expired = 5,
        Transport = 6,
        Replaced = 7,
        Internal = 8,
    }
}

open_enum! {
    pub enum DenyReason {
        UserDeclined = 0,
        PolicyDenied = 1,
        ScopeNotAllowed = 2,
        Busy = 3,
        Internal = 4,
    }
}

pub struct DevicePresence {
    #[n(0)] pub generation: u32,
    #[n(1)] pub online: Vec<[u8; 16]>,
    #[n(2)] pub offline: Vec<[u8; 16]>,
}
```

`AuditReject { event_id: String, code: String }`、`AuditEvent` 编码见第 5.7 节。

### 5.3 被控端上线

```text
Host ──TLS(mTLS, device cert)──▶ Relay
Host ──ClientHello{11, Host, tenant, device}──▶ Relay
Relay ──ServerHello{11, file_limit, server_time_ms}──▶ Host
Host ──ClientMsg::Register──▶ Relay
Relay ──ServerMsg::Registered──▶ Host
```

- 中继校验设备状态为 active（来自信任包/吊销表）；重复设备连接用新连接替换旧的（关闭码 `REPLACED`，与 v10 行为一致）。
- 上线后中继向控制面 `/internal/v1/events/session` 记录 `device.online`；掉线记录 `device.offline`。
- 控制面可推送 `session.disconnect` / `device.revoked` / `device.suspended` 事件，中继用 `Connection::close` 断开对应设备。

### 5.4 控制端认证与会话授权时序

```text
Controller ──TLS(mTLS, device cert)──▶ Relay
Controller ──ClientHello{11, Controller, tenant, device}──▶ Relay
Relay ──ServerHello──▶ Controller
Controller ──ClientMsg::Authenticate{user_token}──▶ Relay   // 验签+校验绑定，否则关闭 UNAUTHORIZED
Controller ──ClientMsg::Connect{req_id, target, requested_scopes}──▶ Relay
Relay ──POST /internal/v1/authorize/session──▶ Control
Control ──200 allow{grant_ticket, force_relay, host_consent_required}──▶ Relay
Relay ──ServerMsg::ConnectResult{req_id, grant}──▶ Controller
Relay ──ServerMsg::Incoming{session_id, peer, grant, observed}──▶ Host
Host ──验签+本地策略（必要时本机确认）──▶ ClientMsg::IncomingDecision
Relay ──ServerMsg::SessionReady{session_id}──▶ Controller & Host
```

需管理员审批时：

```text
Relay ──ServerMsg::ConnectPending{req_id, approval_id, expires_at}──▶ Controller
（管理员在控制台批准/拒绝；控制面通过内部事件流通知中继）
Relay ──ServerMsg::ConnectResult{req_id, grant} 或 {error=ApprovalDenied/ApprovalExpired}──▶ Controller
批准后 Relay 再向 Host 发 Incoming，流程同上。
```

详细约束：

1. `Connect` 前必须已完成 `Authenticate`，否则中继关闭连接（`UNAUTHORIZED`）。
2. `requested_scopes` 不能为 0；未知位直接 `Forbidden`。
3. 控制面对每次 `Connect` 都执行策略评估（见 API 文档），即使目标离线也先授权：`Forbidden` 不能透露设备是否存在/在线；`Offline` 只在策略允许后返回，并登记等待（`HostOnline` 后控制端需重新 `Connect`，但中继可复用同一策略结果直到票据截止）。
4. 中继检查 `target_device_id != controller_device_id`；v11 禁止控制端连接自身设备（自连由控制面以 `Forbidden` 拒绝，协议不特判）。
5. 被控端收到 `Incoming` 后：
   - 验证 `GrantTicket` 签名、`target_device_id`、`tenant_id`、`session_id`、有效期；
   - 校验 `grant.scopes` 每个位是否被本机“允许的 scope 上限”覆盖（本机设置只能比控制面更严格）；
   - 若 `host_consent_required=true` 或本机策略要求确认，则在本地界面请求用户同意（不输入码，点击允许/拒绝）；
   - 超时（默认 60 秒，`connect_deadline_ms` 之前）或拒绝返回 `IncomingDecision{accept:false, reason}`；
   - 接受则返回 `IncomingDecision{accept:true}`，之后中继发 `SessionReady`，两端可在会话流上发送 `SessionHeader{session_id, lane}`。
6. 任一端拒绝/取消/超时，中继向另一端发 `SessionClosed`，释放会话槽位。
7. 设备状态变化（`suspended`/`revoked`）或用户被禁用：控制面事件流推给中继，中继立即关闭该设备所有连接/会话，并发送 `SessionClosed{Revoked}`。

### 5.5 等待目标上线

- 目标离线且授权通过时：中继返回 `ConnectResult{error=Offline}` 并记录 waiter `(conn_id, target_device_id, req_id, requested_scopes, grant_deadline)`。
- 目标上线后中继发 `ServerMsg::HostOnline{target_device_id}`；控制端重新发 `Connect`（或协议允许中继直接重新授权？为保持策略实时性，必须重新 `Connect`）。
- `WatchDevices`：控制端订阅自己感兴趣的 `device_ids`（来自 `GET /api/v1/device/targets`），中继调用控制面 `POST /internal/v1/authorize/presence` 过滤未授权 ID，只对授权设备推送 `DevicePresence` 完整快照；未授权 ID 不暴露在线状态（可视为 unknown，不在 online/offline 任一列表）。

### 5.6 审计事件协议

端侧（Host 和 Controller 各自的设备身份）为每条审计事件签名并批量上报。两种角色都通过自己的信令连接发送 `ClientMsg::AuditBatch`。

```rust
/// CBOR，签名前的事件体
pub struct AuditEventBody {
    #[n(0)] pub version: u8,          // = 1
    #[n(1)] pub event_id: [u8; 16],
    #[n(2)] pub tenant_id: [u8; 16],
    #[n(3)] pub signer_device_id: [u8; 16],
    #[n(4)] pub ts_ms: u64,
    #[n(5)] pub seq: u64,             // 每设备从 1 递增；重启后从控制面签发状态恢复
    #[n(6)] pub prev_hash: [u8; 32],  // 该设备上一条事件的 hash；首条为 0
    #[n(7)] pub category: String,     // "agent" | "session" | "auth" | "policy"
    #[n(8)] pub event_type: String,   // 如 "agent.tool_call"、"session.started"
    #[n(9)] pub actor_user_id: Option<[u8; 16]>,
    #[n(10)] pub agent_id: Option<String>,
    #[n(11)] pub target_device_id: Option<[u8; 16]>,
    #[n(12)] pub session_id: Option<u64>,
    #[n(13)] pub grant_id: Option<[u8; 16]>,
    #[n(14)] pub tool: Option<String>,
    #[n(15)] pub scope: Option<u32>,          // Scope 位序号
    #[n(16)] pub action: Option<String>,
    #[n(17)] pub resource: Option<String>,    // 已脱敏的路径/命令摘要/目标
    #[n(18)] pub args_digest: Option<[u8; 32]>,
    #[n(19)] pub result: String,              // success | denied | error | info
    #[n(20)] pub risk: String,                // low | medium | high | critical
    #[n(21)] pub reason_code: Option<String>,
    #[n(22)] pub detail_json: String,         // 已脱敏 JSON，≤ 8 KiB；禁止密钥/令牌
    #[n(23)] pub approval_id: Option<[u8; 16]>,
    #[n(24)] pub permit_id: Option<[u8; 16]>,
}

pub struct AuditEvent {
    #[n(0)] pub body: Vec<u8>,       // AuditEventBody 的规范 CBOR
    #[n(1)] pub hash: [u8; 32],      // SHA-256(body 规范 CBOR || prev_hash)
    #[n(2)] pub signature: [u8; 64], // signer 设备 Ed25519 密钥对 hash 的签名
}
```

- 签名密钥：注册时为设备额外生成 Ed25519 审计签名密钥（与 mTLS P-256 密钥分离），公钥登记在设备记录；中继/控制面按 `signer_device_id` 查公钥验签。
- 批量限制：每条 `AuditBatch` ≤ 64 条事件且编码后 ≤ 48 KiB；中继原样转发控制面 `POST /internal/v1/audit/batches`，按逐条结果返回 `ServerMsg::AuditResult{accepted, rejected}`。
- 控制面校验每设备 `seq` 连续性：发现跳号把缺口记录为 `audit_events(abnormal=1, event_type="audit.gap")` 并触发告警；乱序但可恢复的按 seq 缓存重排（窗口 1024 条），超过窗口按异常处理。
- Host 执行侧对 Agent 的每一步操作产生回执事件（与 Controller MCP 发起事件通过 `event_id` 或 `(session_id, tool, args_digest)` 关联）；`result` 必须是实际结果。
- 离线缓冲：端侧本地最多缓存 10,000 条/7 天（加密存储），上线后按 seq 顺序补报；超过上限丢弃最旧并产生一条 `audit.overflow` 异常事件（带丢弃计数）。

### 5.7 高风险在线动作许可（`PermitRequest`）

适用于策略要求“执行前必须在线审批”的高风险动作（如 `agent.exec`、`terminal.interactive`、`file.write`、`power.control`）：

```text
Host 收到 Agent 工具调用（scope 高风险且策略要求许可）
Host ──ClientMsg::PermitRequest{req_id, session_id, tool, scope, args_digest}──▶ Relay
Relay ──POST /internal/v1/authorize/action──▶ Control
Control ──allow{permit_token} / approval_required{approval_id} / deny──▶ Relay
Relay ──ServerMsg::PermitResult{req_id, permit}──▶ Host
```

`PermitToken` CBOR 字段：`version=1, permit_id[16], tenant_id, session_id, target_device_id, tool, scope, args_digest[32], issued_at_ms, expires_at_ms (≤120s), issuer_kid, signature[64]`。Host 验签、核对 `args_digest` 与当前调用一致后执行，否则以 `PolicyDenied` 拒绝并上报审计。控制面可通过内部事件流推送审批结果；超时未批自动拒绝。

## 6. 会话通道（v2，无应用层加密）

### 6.1 通道与帧格式

- `SessionLane` 保持不变：Control=0、Bulk=1、Video(0..3)=2..5、File=6。
- 通道仍是单向 QUIC 流，开头 9 字节 `SessionHeader { session_id: u64 LE, lane: u8 }`；只有两端属于同一 `session_id` 且会话状态为 `SessionReady` 时中继才转发。
- 流上每条消息：`u32 LE 长度 | 负载`。负载**不再加密**、不再附带 16 字节标签和 8 字节计数；媒体包、CBOR 结构与 v10 相同（仅去掉外层的密封包装）。
- 上限：Control 64 KiB，Bulk 2 MiB（文件流仍受中继 `file_limit` 约束），视频每帧仍一条流；`MAX_STREAMS`、`MAX_FRAME_STREAMS`、`MAX_FILE_STREAMS` 不变。
- 中继仍可按 lane 设置优先级、限制并发流数、按会话结束关闭所有流；区别仅在于它现在能看到明文（默认不记录）。

### 6.2 会话首消息：ControllerHello / HostHello

`SessionReady` 后，控制端在被控端/控制端都打开控制通道（0 号 lane），第一条控制消息必须是 `ControllerHello`（原 `ControllerIntro` 的字段迁到这里，去掉握手语义）：

```rust
pub struct ControllerHello {
    #[n(0)] pub session_version: u16, // 必须为 2
    #[n(1)] pub route: RoutePreference, // Auto | PreferDirect | RelayOnly
    #[n(2)] pub view: Vec<u32>,       // 同原 ControllerIntro::view
    #[n(3)] pub quality: QualitySettings,
    #[n(4)] pub privacy: bool,
    #[n(5)] pub audio: bool,
    // 其余原 ControllerIntro 字段按原编号保留，必要时在 v11 文档附表中列出；
    // 不再包含 Noise/PSK 相关字段
}
```

- 被控端在控制通道上回 `HostHello`（沿用原结构，`session_version=2`、平台、能力、显示器路数等），之后进入正常媒体/输入/终端/文件/剪贴板流程；`HostMsg` / `ControllerMsg` 的消息体保持 v10 定义，去掉密封计数语义。
- 版本不一致：被控端回 `HostError::VersionMismatch { supported: 2 }` 并关闭会话。
- 不再有 Confirm 帧/防重放层：QUIC/TLS 本身保证传输层新鲜性与顺序；授权新鲜性由 `GrantTicket`（`connect_deadline_ms`）与被控端本地确认保证。

### 6.3 数据报

- 格式：`session_id: u64 LE (8 字节) | kind: u8 | payload`（原密文密封单元去掉）。
- QUIC 数据报仍受该段 TLS 1.3 加密保护；中继解密后按 `session_id` 转发到另一端，直连则由两端直接收发。
- 仅以下消息使用数据报：Ping、Pong、画面确认、探测/回声、声音包（与 v10 相同）。

### 6.4 关闭码与错误

QUIC `CONNECTION_CLOSE` 应用错误码（替换 v10 的超集）：

| 码 | 名称 | 用途 |
|---:|---|---|
| 2 | `REPLACED` | 同一设备新连接替换旧连接 |
| 3 | `SIGNAL` | 信令队列溢出/协议错误 |
| 5 | `TOO_MANY_CONNECTIONS` | 单来源连接数超限 |
| 6 | `UNAUTHORIZED` | 证书/认证失败、令牌无效 |
| 7 | `FORBIDDEN` | 设备被停用/策略禁止 |
| 8 | `VERSION` | 协议版本不匹配 |
| 9 | `RATE_LIMITED` | 限流拒绝 |

## 7. 直连 v2

- 触发：`GrantTicket.flags.force_relay=false` 且 `ControllerHello.route != RelayOnly`。策略可设 `force_relay=true` 强制走中继（用于需要中继可见的内容审计/DLP）。
- 候选地址交换：沿用控制通道上的 `HostMsg::Direct` / `ControllerMsg::Direct`（现在经中转 TLS 明文传输，直连建立前两端已通过 `SessionReady` 与票据确认身份）；字段结构保持 v10，去掉端到端密文包裹。
- 直连 QUIC：`DIRECT_ALPN = airhand-direct/1` 不变；TLS 1.3 双向认证，两端出示各自的设备证书（`device CA` 签发）。握手后双方检查：
  - 对端证书 SAN 的 `device_id` 等于当前会话 `GrantTicket` 中的另一方 `device_id`；
  - 对端发送的首个控制流消息 `DirectBind { session_id, grant_id }` 与本地活跃会话一致，且 `grant_id` 签名有效、未过期；
  - 双方进程内当前活跃会话确实包含该 `grant_id` + `session_id`。
- 通过后，直连上按 `SessionHeader` 打开各 lane，负载同样是明文（TLS 保护），无 Noise、无逐帧密文计数；直连控制通道与控制数据报仍按 v10 在直连与中转两条路各发一份、接收端按原计数去重（`merge.rs` 逻辑可复用，计数改为明文帧内序号）。
- 中继看不到直连载荷；中继收到被控端上报的 `session.route_changed(route=direct)` 审计事件后更新会话路径。
- 直连证书/票据校验失败或会话结束：立即回落/关闭，不重试旧 ticket。

## 8. 限流与安全

保留并调整 v10 的限流（`server/src/broker/limits.rs`）：

| 限制 | v11 语义 |
|---|---|
| `AIRHAND_MAX_CONNS_PER_IP` | 不变（按 IPv4 / IPv6 /64），每条连接仍要过 mTLS |
| 新建设备/注册 | 由控制面审批与设备状态控制；中继不再分配控制码 |
| 会话请求频率 | 按 `(controller_device_id, target_device_id)` 与来源 IP 双维度；默认 6 次/分钟（保留 `AIRHAND_CONNECTS_PER_MINUTE`），授权拒绝也计数 |
| 每设备最大会话数 | `AIRHAND_MAX_SESSIONS` 默认 4，统计已 `SessionReady` 与 `Incoming` 待被控端决定的会话；`ConnectPending` 状态的审批请求单独限量，每控制端 ≤ 8 条 |
| 伪造/无效 mTLS 或 token | TLS 握手层拒绝并记录指标；按来源 IP 限速 |
| 审计上报 | 每连接 ≤ 100 批/分钟、≤ 48 KiB/批；超限要求退避 |

安全属性：

- 中继信任控制面下发的 CA/公钥/吊销快照；快照过期超过 5 分钟则中继拒绝新建连接（fail-closed），已建立会话继续到票据过期或收到撤销事件。
- `device_id` 不可枚举不等于保密：授权拒绝与不存在统一返回 `Forbidden`（不泄露目标是否存在）。
- 令牌、GrantTicket 有效期短；吊销通过事件流 + 快照双通道，最坏延迟 30 秒（令牌自然过期 15 分钟）。
- 浏览器/管理 API 密码/令牌规则见管理 API 文档。

## 9. 兼容与迁移

1. **协议版本**：`SIGNAL_VERSION` 从 10 升到 11，`SESSION_VERSION` 从 1 升到 2；v11 中继收到 v10 `ClientHello` 时回复 `ServerHello.version=11` 并关闭（客户端提示升级）。所有端同时升级，无降级模式。
2. **代码删除/替换**：
   - 删除 `crates/airhand-proto/src/handshake.rs`（Noise/SPAKE2/safety code）及其在 `signal.rs` 的 `Pattern` 引用；
   - 删除 `crates/airhand-link/src/secure.rs` 的 Noise/Sealer/Opener 与各通道 `seal/open` 调用，保留帧编解码与文件/终端逻辑；
   - 删除 `Pairing`、`codes`（控制码/配对码）与 `ResumeToken/Rekey` 相关信令；
   - `server/src/codes.rs` 的旧 `airhand.db` 只做迁移脚本读取：旧控制码/绑定不再参与 v11 认证，部署前归档备份；新控制面数据库独立。
3. **配置**：客户端 `config.toml` 的 `server`/`server_fp` 保留服务器地址与证书固定；新增 `[device]`（device_id、证书路径/系统密钥库引用、租户、控制面 URL）与 `[[relay]]` 可保留控制端附加服务器（均受设备授权约束）。原 `[host]` 控制码/配对码/配对列表删除或迁移为空。
4. **mTLS**：`quinn`/`rustls` 客户端配置增加客户端证书与私钥；服务端 `ServerConfig` 启用 `WebPkiClientVerifier`（按 `device CA`），证书在 TLS 层校验。桌面/移动优先用系统密钥库保存 P-256 私钥；网页控制台作为服务端控制端使用自身的服务设备证书（控制面注册为 `device_class=web`）。
5. **回滚**：v11 不兼容 v10；回滚需要恢复旧镜像与旧 `data/` 备份，旧客户端同步回滚。控制面数据与新审计库保留。

## 10. 测试与验收

1. **编解码黄金样例**：`crates/airhand-proto/tests/v11.rs` 生成 `signal.json` 样例，Rust/TypeScript/Kotlin 三端测试共享（延续 `protocol.json` 做法）。
2. **身份测试**：无证书/过期证书/被吊销证书/错误 SAN/tenant 不一致均被 TLS 或 `ClientHello` 拒绝；`UserToken` 过期、换绑、错误 `device_id` 被拒绝。
3. **授权测试**：`Forbidden` 对不存在与无权设备一致；`Offline` 只对已授权目标返回；`GrantTicket` 篡改/过期/换 `session_id`/换目标被被控端拒绝；被控端本地更严格策略生效；`force_relay` 禁止直连。
4. **会话测试**：`SessionReady` 后 `ControllerHello(session_version=2)` 正常建流；v1/错误版本被拒绝；去掉密封层后媒体/输入/终端/文件测试全部通过；直连 mTLS 双方证书 `device_id` 与票据绑定校验、直连断线回落中转。
5. **审计测试**：每条 Agent 工具调用生成签名事件并成功批量入库；seq 跳号触发异常；离线补报顺序正确；Agent 请求无权限 scope 在执行前被拒并产生 `denied` 审计。
6. **审批/许可**：管理员审批通过/拒绝/超时三条路径；`permit_token` 篡改、过期、args_digest 不匹配被 Host 拒绝。
7. **端到端**：桌面被控 + 桌面/网页/Android 控制端（至少一个平台）+ 本地 MCP Agent 的真实中转与直连测试，检查审计查询结果与 UI 行为。
