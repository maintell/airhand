# Airhand 控制面 MVP 实施计划（阶段 1）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** 新建独立控制面服务 `airhand-control`（方案 A），实现数据库 schema、管理 API、设备注册/目标列表、策略引擎、授权票据、内部中继 API 与审计（MVP），不改动现有 v10 数据面代码，保证现有功能不被破坏。

**Architecture:** `control/` 是独立 Cargo 工作区（与 `web/` 相同），使用 axum 0.8 + rusqlite（bundled SQLite）+ rcgen/ring（CA、设备证书、Ed25519 票据/JWT）+ tokio-rustls。公开监听 38443（HTTPS，管理后台/设备 API），内部监听 127.0.0.1:38444（mTLS，中继 API）。策略/票据/审计全部通过控制面数据库（`/data/control.db`）。

**Tech Stack:** Rust 2024、axum 0.8、tokio、rusqlite 0.40（bundled）、rcgen 0.14、ring 0.17、minicbor 2、serde/serde_json、sha2、base64、time、argon2。

## Global Constraints

- 不破坏现有 `server` / `client` / `web` / v10 协议编译与测试；协议 v11 与客户端迁移放到后续阶段。
- 所有端到端新接口按 2026-12-28 三份设计文档实现（协议 v11 的 `GrantTicket`/`AuditEventBody` 编解码放在 `crates/airhand-proto/src/access.rs` 供控制面和后续 v11 共用）。
- 本地构建统一 `CARGO_INCREMENTAL=0`；不使用增量编译。
- 新 API JSON 字段 camelCase；DB JSON 内部 snake_case；时间 RFC 3339 UTC；scope API 为名称数组、票据为位图。
- 不存在默认密码/默认令牌；不实现短信/邮件验证码。
- 每个任务结束都要跑对应测试；本次不主动提交 git（用户未要求提交）。

## 文件结构

| 路径 | 责任 |
|---|---|
| `crates/airhand-proto/src/access.rs` | v11 核心类型：Scope 位图与名称、DeviceId、GrantTicket/PermitToken/AuditEventBody CBOR 编解码与规范签名输入 |
| `control/Cargo.toml`、`control/Cargo.lock` | 独立工作区与依赖 |
| `control/migrations/0001_init.sql` | 控制面 schema（与 schema 设计文档一致） |
| `control/src/lib.rs` | 模块导出与 `build_router` 入口（供测试/主程序复用） |
| `control/src/config.rs` | 环境变量配置、默认端口与路径 |
| `control/src/db.rs` | SQLite 连接、迁移、事务辅助、查询辅助 |
| `control/src/ids.rs` | UUID v7、随机令牌、hex/base64、RFC3339 时间格式化 |
| `control/src/error.rs` | API 错误信封与 `IntoResponse` |
| `control/src/pki.rs` | 根 CA/device CA/service CA、设备证书签发/续期、Ed25519 令牌密钥、JWT 签发/校验、内部 mTLS 配置 |
| `control/src/scope.rs` | Scope 名称/位图/校验（复用 `airhand_proto::access`） |
| `control/src/auth.rs` | 密码哈希、Cookie 会话、CSRF、RBAC 权限检查、API token |
| `control/src/audit.rs` | 管理/连接/会话审计写入、端点 AuditBatch 验签与入库、哈希链/锚点/校验 |
| `control/src/policy.rs` | 策略条件解析、评估、有效 scope 计算、条件合并 |
| `control/src/grants.rs` | GrantTicket/PermitToken 签发、连接/动作审批、内部事件队列 |
| `control/src/routes/mod.rs` | 组装公开 `/api/v1` 与内部 `/internal/v1` 路由 |
| `control/src/routes/auth.rs` | 登录/登出/me/step-up |
| `control/src/routes/users.rs` | 用户/角色/权限 |
| `control/src/routes/devices.rs` | 分组/设备/设备侧令牌与目标列表/证书续期 |
| `control/src/routes/enrollments.rs` | 设备注册挑战/提交/轮询/审批 |
| `control/src/routes/policies.rs` | 策略 CRUD/模拟 |
| `control/src/routes/sessions.rs` | 会话/审批/强断 |
| `control/src/routes/audit.rs` | 审计查询/导出/校验/锚点/sinks |
| `control/src/routes/internal.rs` | 中继注册/心跳/信任包/授权/审计批次/会话事件/长轮询事件 |
| `control/src/routes/system.rs` | settings/relays/system/health |
| `control/src/main.rs` | 启动公开 HTTPS 与内部 mTLS 监听、bootstrap CLI |
| `control/tests/api.rs` | 集成测试：bootstrap、登录、注册审批、策略模拟、内部授权、审计验签、审批流 |

### Task 1: 协议访问类型 `airhand_proto::access`

**Files:** Create `crates/airhand-proto/src/access.rs`; Modify `crates/airhand-proto/src/lib.rs`（`pub mod access;`）

**Interfaces:**
- `pub const SCOPE_NAMES: &[(&str, u64)]`、`pub fn scope_bit(name: &str) -> Option<u64>`、`pub fn scope_names(bits: u64) -> Vec<&'static str>`、`pub fn validate_scope_bits(bits: u64) -> bool`
- `#[derive(minicbor::Encode, minicbor::Decode)] pub struct GrantTicket { version, grant_id: [u8;16], tenant_id: [u8;16], session_id: u64, controller_device_id: [u8;16], controller_user_id: [u8;16], target_device_id: [u8;16], scopes: u64, flags: u8, issued_at_ms: u64, connect_deadline_ms: u64, expires_at_ms: u64, issuer_kid: String, signature: [u8;64] }`，`GrantTicket::signing_bytes(&self) -> Vec<u8>`（仅 0..=11 字段的规范 CBOR，用无签名字段结构编码）
- `PermitToken` 同构（version, permit_id, tenant_id, session_id, target_device_id, tool, scope: u32, args_digest:[u8;32], issued_at_ms, expires_at_ms, issuer_kid, signature）
- `AuditEventBody { version, event_id, tenant_id, signer_device_id, ts_ms, seq, prev_hash, category, event_type, actor_user_id: Option<[u8;16]>, agent_id: Option<String>, target_device_id: Option<[u8;16]>, session_id: Option<u64>, grant_id: Option<[u8;16]>, tool: Option<String>, scope: Option<u32>, action: Option<String>, resource: Option<String>, args_digest: Option<[u8;32]>, result, risk, reason_code: Option<String>, detail_json, approval_id: Option<[u8;16]>, permit_id: Option<[u8;16]> }`

- [x] 写单元测试：scope 位图往返、未知名字/位拒绝、GrantTicket 编码后签名输入与解码一致
- [x] 运行 `cargo test -p airhand-proto access`（`CARGO_INCREMENTAL=0`）通过

### Task 2: 控制面脚手架与数据库迁移

**Files:** Create `control/Cargo.toml`、`control/src/{lib.rs,config.rs,db.rs,ids.rs,error.rs,main.rs}`、`control/migrations/0001_init.sql`

**Interfaces:**
- `Db::open(path: &Path, data_dir: &Path)`（不存在时创建目录并生成 PKI）、`Db::open_in_memory(data_dir: &Path)`（测试）
- `Db::with<T>(&self, f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T>`；事务 `Db::tx`
- `AppState { db: Db, pki: Arc<Pki>, config: Config }`
- `build_router(app: Arc<AppState>) -> Router`，初始有 `GET /healthz`、`GET /api/v1/system/info`

- [x] 把 schema 设计文档 DDL 写入 `control/migrations/0001_init.sql`
- [x] 单元测试 `Db::open_in_memory` 后 `schema_migrations` 有 1 条记录、23 张业务表存在
- [x] 运行 `cargo test --manifest-path control/Cargo.toml db::tests`

### Task 3: PKI 与令牌

**Files:** Create `control/src/pki.rs`；测试放同文件 `#[cfg(test)]`

**Interfaces:**
- `Pki::load_or_create(data_dir: &Path) -> Result<Arc<Pki>>`；`Pki::in_memory() -> Result<Arc<Pki>>`
- 生成/加载：`root_ca.pem/key.pem`、`device_ca.pem/key.pem`、`service_ca.pem/key.pem`、`token_ed25519.key/pem`、`issue_server_cert(names) -> (cert_pem, key_pem)`、`issue_device_cert(csr_pem, tenant_id, device_id) -> Result<IssuedCert>`（内部系统固定约 50 年有效期）、`issue_relay_cert(relay_id)`
- `sign_grant(claims) -> GrantTicket`、`verify_grant(&GrantTicket) -> Result<GrantClaims>`、`sign_permit`、`verify_permit`、`sign_jwt(UserTokenClaims) -> String`、`verify_jwt(&str) -> Result<UserTokenClaims>`（ring Ed25519，base64url header.payload.sig）
- `internal_tls() -> (ServerTlsConfig, RootCertPem)` 供内部 mTLS 监听使用
- `fingerprint_sha256(cert_pem)` / `cert_serial_hex`

- [x] 单元测试：CA 链可被 x509-parser 解析；设备 CSR 签发出证书 SAN URI 为 `airhand://tenant/<t>/device/<d>`、EKU clientAuth；GrantTicket 签发/验签（篡改后失败）；JWT 签发/校验/过期失败
- [x] 运行 `cargo test --manifest-path control/Cargo.toml pki::tests`

### Task 4: 认证、会话与 RBAC

**Files:** Create `control/src/auth.rs`、`control/src/routes/auth.rs`；`control/Cargo.toml` 加 `argon2`

**Interfaces:**
- `bootstrap(db, pki, tenant_slug, tenant_name, admin_email, admin_password) -> Result<BootstrapResult>`（CLI 调用，建默认租户、seed 5 个系统角色与权限、建 super_admin 用户）
- `hash_password(&str) -> String`（Argon2id PHC）、`verify_password`
- `AuthUser { user_id, tenant_id, email, display_name, roles, permissions, session_id, csrf_token }`
- extractor/中间件：`require_session`（Cookie `airhand_control_session`）、`require_permission(perm)`、写请求校验 `X-CSRF-Token`
- 路由：`GET /api/v1/auth/config`、`POST /api/v1/auth/login`、`POST /api/v1/auth/logout`、`GET /api/v1/me`、`POST /api/v1/me/step-up`

- [x] 测试：错误密码 401 并写 `auth.login_failed`；正确密码创建会话、`/me` 返回 roles/permissions；无 CSRF 的写请求 412；缺权限 403
- [x] 运行 `cargo test --manifest-path control/Cargo.toml auth::tests`

### Task 5: 用户、角色、权限、设置 API

**Files:** Create `control/src/routes/users.rs`、`control/src/routes/system.rs`

**Interfaces:** `GET/POST /api/v1/users`、`GET/PATCH/DELETE /api/v1/users/{id}`、`PUT /api/v1/users/{id}/roles`、`GET/POST /api/v1/roles`、`PATCH/DELETE /api/v1/roles/{id}`、`GET /api/v1/permissions`、`GET/PATCH /api/v1/settings`、`GET /api/v1/relays`、`GET /api/v1/system/info`、`GET /healthz`

- [x] 测试：创建用户/角色/分配角色；不能删除最后一个 super_admin；无 `users.write` 403；管理员写操作生成 `admin.*` 审计事件
- [x] 运行对应集成测试

### Task 6: 设备分组、注册审批与设备管理

**Files:** Create `control/src/routes/devices.rs`、`control/src/routes/enrollments.rs`

**Interfaces:** 公开注册三步（challenge/submit/poll）；管理端 `GET /api/v1/enrollments`、`approve`、`deny`；分组 CRUD；设备列表/详情/PATCH/suspend/resume/revoke/bulk；设备侧 mTLS API `GET /api/v1/device/me`、`GET /api/v1/device/targets`、`POST /api/v1/device/certificate/renew`
- `sign_enrollment_proof` 验证：ECDSA P-256 SHA-256（`ring::signature::UnparsedPublicKey` + `ECDSA_P256_SHA256_ASN1`）；CSR 公钥需与 `publicKeySpki` 一致（解析 CSR 后比对 SPKI；MVP 以 CSR 为准并校验请求 SPKI 解码合法）
- 批准时调用 `pki.issue_device_cert` 并把 cert 存 `device_enrollments`（通过 `device_certificates` + 生成后返回 poll）

- [x] 测试：完整注册挑战→提交→批准→poll 拿到证书；未批准 poll 返回 pending；被拒绝返回 denied；停用设备后 target 列表不返回；证书续期更新 `device_certificates`
- [x] 运行对应集成测试

### Task 7: 策略引擎与模拟

**Files:** Create `control/src/policy.rs`、`control/src/routes/policies.rs`

**Interfaces:**
- `evaluate(conn, tenant_id, user_id, user_role_ids, target_device: &Device, requested_bits, source_ip, now_local) -> PolicyDecision { allowed_bits, denied_bits, matched_policies, requires_host_consent, requires_admin_approval, force_relay, max_session_minutes, max_concurrent_sessions, risk_requires_permit }`
- 策略 CRUD 路由与 `POST /api/v1/policies/simulate`

- [x] 单元测试覆盖：无匹配默认拒绝；并集 allow 减 deny；条件 `sourceCidrs`/`timeWindows` 不满足跳过；`forceRelay`/`requireHostConsent`/`sessionMaxMinutes` 取最严格；未知 scope/未知条件字段 400
- [x] 运行 `cargo test --manifest-path control/Cargo.toml policy::tests`

### Task 8: 授权票据、审批、会话与内部 API

**Files:** Create `control/src/grants.rs`、`control/src/routes/internal.rs`、`control/src/routes/sessions.rs`、`control/src/routes/audit.rs`

**Interfaces:**
- 内部：`POST /internal/v1/relays/register`、`POST /internal/v1/relays/{id}/heartbeat`、`GET /internal/v1/trust-bundle`、`POST /internal/v1/authorize/session`、`POST /internal/v1/authorize/action`、`POST /internal/v1/authorize/presence`、`POST /internal/v1/audit/batches`、`POST /internal/v1/events/session`、`GET /internal/v1/events?after&wait`
- 管理：`GET /api/v1/sessions`、`GET /api/v1/sessions/{id}`、`POST /api/v1/sessions/{id}/disconnect`、`GET /api/v1/approvals`、`GET /api/v1/approvals/{id}`、`POST /api/v1/approvals/{id}/decide`
- 事件缓冲区：`events` 表（或内存 + DB 持久化 `control_events(seq autoincrement, relay_id, payload_json, created_at)`；内部长轮询按 cursor 读）
- 授权流程：`authorize/session` 评估策略→allow 签 GrantTicket 并写 `session_grants`；需管理员审批时写 `approvals` 并返回 `approval_required`；审批通过时签票据并追加事件 `approval.resolved`
- 审计：`audit_events` 写入、AuditBatch 验签（设备 `audit_public_key` Ed25519 + seq/prev_hash 链）、去重、缺口异常；审计查询/导出（JSONL）/verify/anchors/sinks 基础实现；`GET /api/v1/audit/events` 等管理路由

- [x] 测试：allow 返回可验签的 `grantTicket` 且 `session_grants` 落库；deny 返回统一 `policy_denied`；`approval_required` → 管理端 approve → 事件流返回 `approval.resolved` 且带票据；`audit/batches` 接受已签名事件、篡改签名拒绝、seq 缺口标记 `abnormal=1`；`session/events` 驱动 sessions 状态；审计导出 JSONL 成功
- [x] 运行 `cargo test --manifest-path control/Cargo.toml` 全绿

### Task 9: 第三阶段衔接（后续计划，不在本次范围）

- 计划 2：协议 v11 在 `airhand-proto`/`airhand-link`/`server` 落地（去 Noise、mTLS、设备认证、Connect 票据、会话首消息、直连 v2、审计批量）
- 计划 3：客户端迁移（桌面、Android、iOS、网页控制台、MCP Agent 审计埋点、管理后台 UI）
- 计划 4：Docker 镜像/部署与 shanghai-relay-server 升级迁移
