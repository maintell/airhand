# Airhand 控制面数据库 Schema 详细设计

- 日期：2026-12-28
- 状态：待评审（方案 A：独立控制面 `airhand-control`）
- 关联文档：
  - [协议 v11 详细设计](2026-12-28-protocol-v11-design.md)
  - [管理 API 详细设计](2026-12-28-management-api-design.md)
- 范围：控制面数据库（身份、设备、分类、策略、授权票据、审批、审计、SIEM 出口、中继节点），含 SQLite DDL 与 PostgreSQL 迁移注意事项

## 1. 约定

- **首版存储**：SQLite 3（WAL 模式，`foreign_keys=ON`，`busy_timeout=5000`，`synchronous=NORMAL`），单文件挂载在控制面 `/data/control.db`；表结构与 SQL 尽量保持 PostgreSQL 兼容（`TEXT` JSON 改 `JSONB`、`INTEGER` 时间戳保持 `BIGINT`）。
- **ID**：业务主键统一 `TEXT` 存 UUID v7 字符串（36 字符），便于 API/日志直接使用；协议线上用 16 字节二进制表示，由 CBOR 编解码层转换。`session_id` 为 64 位正整数，由中继生成。
- **时间**：数据库一律 Unix 毫秒（`INTEGER` / `BIGINT`），UTC；API 用 RFC 3339 字符串表示，由 API 层转换。
- **枚举**：`TEXT` + `CHECK` 约束，不建数据库 ENUM（便于 SQLite/PG 迁移）。
- **JSON**：SQLite 用 `TEXT` 加 `CHECK (json_valid(col))`；PostgreSQL 用 `JSONB`。JSON 字段的合法结构由 API 层校验并在本文第 5 节给出约束。库内 JSON 的键与 API 一致，统一用 **camelCase**（如 `requireHostConsent`、`argsDigest`），API 层直接存取，避免两套命名转换。
- **多租户**：所有业务表都带 `tenant_id`；首版可建一个默认租户，为后续多租户预留。控制面管理员若属于租户则只能访问本租户；`super_admin` 也是租户内角色（平台级超管在第一版不单独建模，需要时加 `is_platform_admin` 或独立库）。
- **迁移**：SQL 放 `control/migrations/NNNN_<name>.sql`，启动时按版本号顺序执行并写入 `schema_migrations`。
- **敏感信息**：数据库只存设备公钥、证书 PEM、密码哈希（Argon2id）、令牌哈希（SHA-256）和加密后的 webhook 密钥；**不存设备私钥、CA 私钥、用户明文令牌**。CA/签名私钥放 `/data/pki/`（文件权限 600，可选 OS 级加密）。

## 2. 实体关系总览

```mermaid
erDiagram
    tenants ||--o{ users : has
    tenants ||--o{ roles : has
    users }o--o{ roles : user_roles
    tenants ||--o{ device_groups : has
    tenants ||--o{ devices : owns
    device_groups ||--o{ devices : groups
    users ||--o{ devices : owns
    devices ||--o{ device_certificates : certs
    tenants ||--o{ device_enrollments : requests
    tenants ||--o{ policies : has
    tenants ||--o{ session_grants : issues
    tenants ||--o{ sessions : logs
    tenants ||--o{ approvals : has
    tenants ||--o{ audit_events : records
    tenants ||--o{ audit_anchors : anchors
    tenants ||--o{ audit_sinks : exports
    devices ||--o{ audit_events : signs
    sessions ||--o{ audit_events : correlates
    session_grants ||--o{ approvals : optional
```

主要关系说明：

- `devices.owner_user_id` 为设备负责人（可选）；`devices.group_id` 指向设备分组。
- `device_enrollments` 是**注册审批队列**：设备提交公钥与持有证明后在此表 `pending`，管理员批准时创建 `devices`、`device_certificates` 并签发证书；拒绝/过期保留记录。
- `session_grants` 记录每次签发的 `GrantTicket`（审计与追溯），可关联 `approvals.id`。
- `sessions` 由中继回传的会话事件驱动写入（开始/路径/结束/流量/断开原因）。
- `audit_events` 为追加写审计表，连接/会话/管理/Agent/策略事件共用；端点签名事件保留设备哈希链字段。

## 3. 表结构说明

### 3.1 租户与身份

| 表 | 用途 | 关键点 |
|---|---|---|
| `tenants` | 租户/组织 | `settings_json` 存 token TTL、grant 默认/最大时长、审计保留天数、直连开关等 |
| `users` | 用户（管理后台 + 控制端登录） | 支持本地密码哈希（Argon2id）与 OIDC `idp_subject`；同一租户 email 唯一 |
| `roles` | 角色 | 每个租户建一个内置角色集（`is_system=1`），允许自定义角色 |
| `role_permissions` | 角色→权限点 | 权限点为字符串（见 API 文档权限目录） |
| `user_roles` | 用户→角色 | 多对多 |
| `webauthn_credentials` | Passkey/WebAuthn 凭证 | 替代短信/邮件验证码；存 credential id、公钥、计数器 |
| `admin_sessions` | 管理后台浏览器会话 | 只存 Cookie 令牌的 SHA-256 哈希；含 CSRF token、过期时间、重新认证时间 `step_up_until` |
| `api_tokens` | 自动化 API 令牌（可选） | 只存 SHA-256 哈希；权限子集、可过期/撤销 |

### 3.2 设备与注册

| 表 | 用途 | 关键点 |
|---|---|---|
| `device_groups` | 设备分组（可嵌套） | 同租户同父下名称唯一；顶层用部分唯一索引 |
| `enrollment_challenges` | 注册挑战 nonce | 防止伪造/重放注册请求，一次性使用，5 分钟过期 |
| `device_enrollments` | 注册审批请求 | 设备公钥 + mTLS CSR + 审计签名公钥 + 设备信息；状态 `pending/approved/denied/expired`；批准后记录 `device_id` 供设备轮询领取证书 |
| `devices` | 已批准设备 | `id` 即协议 `device_id`；`device_class`、`management_mode`、`status`、`group_id`、`owner_user_id`、`tags_json`、当前证书指纹、审计验签公钥 |
| `device_certificates` | 设备证书历史 | 支持轮换/续期；吊销记录 `revoked_at` + `revocation_reason`；序列号唯一 |

设备状态机：

```text
enrollment: pending ──approve──▶ approved（生成 device active + 证书）
              │
              ├──deny──▶ denied
              └──expires──▶ expired

device: active ──suspend──▶ suspended ──resume──▶ active
           │                     │
           ├──revoke──▶ revoked ◀┘（不可恢复，需重新注册新设备）
           └──cert rotate/renew──▶ active（旧证书记 revoked 或过期）
```

### 3.3 授权策略

`policies` 是声明式授权规则：

- 主体：`subject_kind` = `all` / `role` / `user`；`subject_id` 为对应 role/user 的 id。
- 目标：`target_kind` = `all` / `class` / `group` / `device`；`target_class` 为 `host/controller/web/agent` 之一，或 `target_id` 为分组/设备 id。
- 允许与拒绝：`scopes_json` 为允许的 scope 名称数组，`deny_scopes_json` 为显式拒绝数组。
- 条件 `conditions_json` 可包含（均可省略）：
  ```json
  {
    "require_host_consent": true,
    "require_admin_approval": false,
    "force_relay": false,
    "session_max_minutes": 480,
    "max_concurrent_sessions": 4,
    "source_cidrs": ["10.0.0.0/8"],
    "time_windows": [{"days": [1,2,3,4,5], "start": "08:00", "end": "20:00", "tz": "Asia/Shanghai"}],
    "risk_requires_permit": ["agent.exec", "terminal.interactive", "file.write"]
  }
  ```
- **评估语义**：
  1. 只考虑 `enabled=1` 且主体、目标匹配的规则；
  2. 所有 `conditions` 必须满足（AND），时间窗口/来源 CIDR 不满足则该规则不参与；
  3. 对所有匹配规则取 `scopes` 并集，再减去所有匹配规则 `deny_scopes_json` 并集（显式拒绝优先）；
  4. 默认拒绝：无任何匹配规则或无允许 scope 时拒绝；
  5. 某些条件取最严格值：`force_relay` 任一规则为 true 则 true；`require_host_consent` / `require_admin_approval` 任一 true 则 true；`session_max_minutes` 取最小；`max_concurrent_sessions` 取最小；
  6. 最终 `GrantTicket.scopes` 再与被控端本地上限求交（在端侧执行）。
- 策略变更（创建/修改/删除/启用）写 `audit_events(category='admin', event_type='admin.policy_*')`；中继在下一次 `authorize/session` 调用时拿到新结果，无需推送（缓存 TTL ≤ 5 秒）。

### 3.4 授权票据、会话与审批

| 表 | 用途 | 关键点 |
|---|---|---|
| `session_grants` | 每次签发的 GrantTicket 记录 | 含 `session_id`、主体、目标、scope 位图、连接截止/会话截止、flags、审批 id、是否已消费/撤销 |
| `sessions` | 会话生命周期 | 中继回传创建，含路径 `relay/direct/pending`、状态、起止时间、流量、结束原因 |
| `approvals` | 管理员/动作在线审批 | `kind=connect`（管理员审批连接）/`action`（高风险 Permit 审批） |

`session_grants.flags` 位定义：`bit0 = force_relay`，`bit1 = host_consent_required`。`session_grants.status` 可用 `issued / active / expired / revoked`（由事件推进，默认 `issued`）。

### 3.5 审计与导出

| 表 | 用途 | 关键点 |
|---|---|---|
| `audit_events` | 追加写审计事件（连接/会话/管理/Agent/策略） | 含端点签名事件字段（`device_seq`、`prev_hash`、`hash`、`signature`、`signer_device_id`）；`abnormal=1` 标记序号缺口/溢出等异常 |
| `audit_anchors` | 定期 Merkle/链锚点 | 由控制面签名，审计员可验证历史未被篡改 |
| `audit_sinks` | SIEM 导出目标（syslog/webhook/OTLP） | 密钥加密存储；记录最近成功/错误 |
| `relay_nodes` | 中继节点注册与心跳 | 记录证书序列号、版本、状态 |
| `control_events` | 中继内部事件流 | `approval.resolved`、`session.disconnect`、`device.revoked/suspended`、`device.*` 等，中继通过长轮询按 cursor（seq）消费 |
| `meta` | 控制面元数据 | `trust_version` 信任包版本等键值 |

`audit_events` 的哈希链：

- **端点事件**：`hash = SHA-256( canonical_cbor(body) || prev_hash )`，`prev_hash` 为该设备上一条事件的 `hash`；首条 `prev_hash = 32 字节 0`。`signature = Ed25519(signer 审计私钥, hash)`。`device_seq` 从 1 递增。
- **系统/中继/管理事件**：由控制面写入，`hash = SHA-256( canonical_json(事件规范化视图) || prev_hash )`，`prev_hash` 取同一租户审计表上一条 `hash`；`signature = NULL`，由 `audit_anchors` 定期签名提供批量完整性。两类事件共用 `seq` 自增主键，但 `device_seq` 只对端点事件非空。
- **追加入口约束**：应用层只允许 INSERT；SQLite 用触发器阻止 UPDATE/DELETE（保留期归档走专门维护窗口流程，见 6.3）。

## 4. SQLite 初始化 DDL

> 执行顺序按外键依赖排列。PostgreSQL 迁移时：`INTEGER` 时间→`BIGINT`，`TEXT PRIMARY KEY` 保持或改 `UUID`（应用层兼容），`BLOB` 保持 `BYTEA`，`JSON` 文本改 `JSONB`，`AUTOINCREMENT` 改 `BIGSERIAL`/identity；其余语义不变。

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  settings_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(settings_json)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  idp_subject TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  password_hash TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_login_at INTEGER,
  UNIQUE (tenant_id, email),
  UNIQUE (tenant_id, idp_subject)
);

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission TEXT NOT NULL,
  PRIMARY KEY (role_id, permission)
);

CREATE TABLE IF NOT EXISTS user_roles (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  granted_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id BLOB NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(transports)),
  name TEXT NOT NULL DEFAULT '',
  aaguid TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id TEXT PRIMARY KEY,                  -- SHA-256(cookie token) 的十六进制
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  step_up_until INTEGER
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions(user_id, expires_at);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  token_hash BLOB NOT NULL UNIQUE,
  permissions_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(permissions_json)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  last_used_at INTEGER,
  revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS device_groups (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  parent_id TEXT REFERENCES device_groups(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (tenant_id, parent_id, name)
);
-- SQLite 的 UNIQUE 中 NULL 互不相等，顶层同名需部分唯一索引补充
CREATE UNIQUE INDEX IF NOT EXISTS uq_device_groups_top
  ON device_groups(tenant_id, name) WHERE parent_id IS NULL;

CREATE TABLE IF NOT EXISTS enrollment_challenges (
  id TEXT PRIMARY KEY,
  nonce BLOB NOT NULL,                 -- 32 字节随机数
  device_public_key_spki BLOB NOT NULL,
  source_ip TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_enroll_challenges_exp ON enrollment_challenges(expires_at);

CREATE TABLE IF NOT EXISTS device_enrollments (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id TEXT,
  device_class TEXT NOT NULL CHECK (device_class IN ('host','controller','web','agent')),
  display_name TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  client_version TEXT NOT NULL DEFAULT '',
  public_key_spki BLOB NOT NULL,       -- 设备 mTLS P-256 公钥（SPKI）
  audit_public_key BLOB NOT NULL,      -- 设备审计签名 Ed25519 公钥（32 字节）
  csr_pem TEXT NOT NULL,
  challenge_id TEXT REFERENCES enrollment_challenges(id) ON DELETE SET NULL,
  source_ip TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied','expired')),
  group_id TEXT REFERENCES device_groups(id) ON DELETE SET NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at INTEGER,
  review_reason TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_enrollments_tenant_status
  ON device_enrollments(tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,                 -- 协议 device_id（UUID v7）
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  client_version TEXT NOT NULL DEFAULT '',
  device_class TEXT NOT NULL CHECK (device_class IN ('host','controller','web','agent')),
  management_mode TEXT NOT NULL DEFAULT 'managed' CHECK (management_mode IN ('managed','byod')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','revoked')),
  group_id TEXT REFERENCES device_groups(id) ON DELETE SET NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  tags_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tags_json)),
  public_key_spki BLOB NOT NULL,
  audit_public_key BLOB NOT NULL,
  cert_serial TEXT,
  cert_fingerprint_sha256 TEXT,
  cert_not_after INTEGER,
  posture_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(posture_json)),
  last_seen_at INTEGER,
  last_ip TEXT,
  approved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  approved_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_tenant_status ON devices(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_devices_tenant_class ON devices(tenant_id, device_class);
CREATE INDEX IF NOT EXISTS idx_devices_group ON devices(group_id);

CREATE TABLE IF NOT EXISTS device_certificates (
  serial TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  cert_pem TEXT NOT NULL,
  fingerprint_sha256 TEXT NOT NULL UNIQUE,
  not_before INTEGER NOT NULL,
  not_after INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'valid' CHECK (status IN ('valid','revoked','expired')),
  revoked_at INTEGER,
  revocation_reason TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_certs_device ON device_certificates(device_id, status);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  priority INTEGER NOT NULL DEFAULT 100,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('all','role','user')),
  subject_id TEXT,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('all','class','group','device')),
  target_id TEXT,
  target_class TEXT,
  scopes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(scopes_json)),
  deny_scopes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(deny_scopes_json)),
  conditions_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(conditions_json)),
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK ((subject_kind = 'all' AND subject_id IS NULL) OR (subject_kind <> 'all' AND subject_id IS NOT NULL)),
  CHECK (
    (target_kind = 'all' AND target_id IS NULL AND target_class IS NULL) OR
    (target_kind = 'class' AND target_id IS NULL AND target_class IN ('host','controller','web','agent')) OR
    (target_kind IN ('group','device') AND target_id IS NOT NULL)
  )
);
CREATE INDEX IF NOT EXISTS idx_policies_tenant ON policies(tenant_id, enabled);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('connect','action')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied','expired','cancelled')),
  requested_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  requested_by_device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
  target_device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
  session_id INTEGER,
  requested_scopes INTEGER NOT NULL DEFAULT 0,   -- Scope 位图
  action_json TEXT CHECK (action_json IS NULL OR json_valid(action_json)),
  context_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(context_json)),
  reason TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  decided_at INTEGER,
  decision_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approvals(tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS session_grants (
  id TEXT PRIMARY KEY,                 -- grant_id（36 字符 UUID 文本）
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  session_id INTEGER NOT NULL,
  controller_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  controller_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  scopes INTEGER NOT NULL,             -- Scope 位图
  flags INTEGER NOT NULL DEFAULT 0,    -- bit0 force_relay, bit1 host_consent_required
  status TEXT NOT NULL DEFAULT 'issued' CHECK (status IN ('issued','active','expired','revoked')),
  approval_id TEXT REFERENCES approvals(id) ON DELETE SET NULL,
  issued_at INTEGER NOT NULL,
  connect_deadline_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  revoked_at INTEGER,
  issuer_key_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grants_session ON session_grants(session_id);
CREATE INDEX IF NOT EXISTS idx_grants_target ON session_grants(target_device_id, issued_at);

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY,              -- 中继分配的 session_id
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  grant_id TEXT NOT NULL,
  controller_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  controller_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  target_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  requested_scopes INTEGER NOT NULL DEFAULT 0,
  granted_scopes INTEGER NOT NULL DEFAULT 0,
  route TEXT NOT NULL DEFAULT 'pending' CHECK (route IN ('pending','relay','direct')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','closed','denied')),
  deny_reason TEXT,
  force_relay INTEGER NOT NULL DEFAULT 0 CHECK (force_relay IN (0,1)),
  started_at INTEGER,
  ended_at INTEGER,
  bytes_from_controller INTEGER NOT NULL DEFAULT 0,
  bytes_from_host INTEGER NOT NULL DEFAULT 0,
  end_reason TEXT,
  controller_ip TEXT,
  relay_node TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_tenant_created ON sessions(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_target_status ON sessions(target_device_id, status);
CREATE INDEX IF NOT EXISTS idx_sessions_controller_user ON sessions(controller_user_id, created_at);

CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,             -- 事件 UUID
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,                 -- 事件发生时间（端点/中继时钟）
  received_at INTEGER NOT NULL,        -- 控制面入库时间
  category TEXT NOT NULL CHECK (category IN ('auth','connection','session','admin','agent','policy')),
  event_type TEXT NOT NULL,            -- 如 session.started / agent.tool_call / admin.policy_updated
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user','device','agent','system')),
  actor_user_id TEXT,
  actor_device_id TEXT,
  agent_id TEXT,
  target_device_id TEXT,
  session_id INTEGER,
  grant_id TEXT,
  scope TEXT,                          -- Scope 名称（如果事件针对单个 scope）
  action TEXT,                         -- 工具名/管理动作名
  resource TEXT,                       -- 脱敏后的资源描述
  result TEXT NOT NULL CHECK (result IN ('success','denied','error','info')),
  risk TEXT NOT NULL DEFAULT 'low' CHECK (risk IN ('low','medium','high','critical')),
  reason_code TEXT,
  detail_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(detail_json)),
  approval_id TEXT,
  permit_id TEXT,
  source_ip TEXT,
  device_seq INTEGER,                  -- 端点事件的每设备序号
  prev_hash BLOB,                      -- 32 字节；端点事件必填
  hash BLOB NOT NULL,                  -- 32 字节
  signature BLOB,                      -- 64 字节 Ed25519；端点事件必填
  signer_device_id TEXT,
  abnormal INTEGER NOT NULL DEFAULT 0 CHECK (abnormal IN (0,1))
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_events(tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_cat_ts ON audit_events(tenant_id, category, ts);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(tenant_id, session_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_target_ts ON audit_events(tenant_id, target_device_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor_user_ts ON audit_events(tenant_id, actor_user_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_device_seq ON audit_events(signer_device_id, device_seq);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE IF NOT EXISTS audit_anchors (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  period_start INTEGER NOT NULL,
  period_end INTEGER NOT NULL,
  first_seq INTEGER NOT NULL,
  last_seq INTEGER NOT NULL,
  last_hash BLOB NOT NULL,
  merkle_root BLOB NOT NULL,
  signature BLOB NOT NULL,
  signer_key_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (tenant_id, period_start, period_end)
);

CREATE TABLE IF NOT EXISTS audit_sinks (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('syslog','webhook','otlp')),
  endpoint TEXT NOT NULL,
  secret_encrypted BLOB,
  filter_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(filter_json)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_success_at INTEGER,
  last_error TEXT,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS relay_nodes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  endpoint TEXT NOT NULL,
  cert_serial TEXT,
  version TEXT,
  status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online','offline','disabled')),
  last_heartbeat_at INTEGER,
  registered_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS control_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT,
  relay_id TEXT,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_control_events_relay ON control_events(relay_id, seq);
```

## 5. 关键 JSON 字段与值格式

### 5.1 `tenants.settings_json`

```json
{
  "user_token_ttl_seconds": 900,
  "grant_connect_deadline_seconds": 60,
  "grant_default_session_minutes": 480,
  "grant_max_session_minutes": 720,
  "audit_retention_days": 180,
  "audit_max_level": "metadata_and_args",
  "allow_direct": true,
  "force_relay_default": false,
  "enrollment_auto_approve": false,
  "oidc": {
    "enabled": false,
    "issuer": "",
    "client_id": "",
    "scopes": "openid profile email"
  }
}
```

### 5.2 `policies.conditions_json`

字段均可选；未知字段拒绝（API 校验失败），避免静默放宽策略：

| 字段 | 类型 | 说明 |
|---|---|---|
| `require_host_consent` | bool | 被控端必须由本机用户点击同意（不输入码） |
| `require_admin_approval` | bool | 连接需管理后台审批（`ApprovalRequired`） |
| `force_relay` | bool | 禁止直连，强制走中继 |
| `session_max_minutes` | int(1..720) | 单会话最长分钟数 |
| `max_concurrent_sessions` | int(1..64) | 该用户/设备对目标的最大并发 |
| `source_cidrs` | string[] | 控制端来源 IP 必须命中其一（按中继观测地址） |
| `time_windows` | object[] | `{days:[1..7], start:"HH:MM", end:"HH:MM", tz:"IANA"}`，按控制面 `tz` 本地时间判断 |
| `risk_requires_permit` | string[] | 这些 scope 的 Agent/高风险动作需在线 `PermitRequest` |

### 5.3 `audit_events.detail_json` 与脱敏

- 允许的键：`client_version`、`os`、`route`、`reason_detail`、`file_path_digest`、`command_digest`、`args_summary`、`bytes`、`duration_ms`、`policy_ids` 等。
- 禁止写入：密码、令牌、私钥、明文授权码、未脱敏的敏感文件内容（L3 内容采集另见审计策略；默认只记录摘要与人工可读的资源名）。
- `resource` 对文件路径保存经过归一化/截断的路径；对命令保存可执行文件名与参数摘要，可配置是否保留完整命令行（由 `audit_max_level` 决定：`metadata` / `metadata_and_args` / `full`）。

## 6. 运行、保留与安全

### 6.1 事务与并发

- SQLite 单写者：控制面用单个连接池 + `BEGIN IMMEDIATE` 处理写事务；`busy_timeout=5000`。审计批量写入用短事务（每批一次），不阻塞策略读取。
- 读多写少（策略评估、查询）可用只读连接（`PRAGMA query_only=ON`）与缓存；策略评估缓存 TTL ≤ 5 秒，写策略后立即失效本进程缓存。
- 中继不直连数据库；所有读写经控制面内部 API（见管理 API 文档）。

### 6.2 索引原则

- `audit_events` 按 `(tenant_id, ts)`、`(tenant_id, category, ts)`、`(tenant_id, session_id, ts)`、`(tenant_id, target_device_id, ts)`、`(tenant_id, actor_user_id, ts)`、`(signer_device_id, device_seq)` 建索引；查询必须带 `tenant_id` 与时间范围，API 默认限制最近 30 天、单页 ≤ 200 条。
- `sessions` 按租户+时间、目标+状态、控制端用户+时间建索引；保留期后归档。
- `policies` 按 `(tenant_id, enabled)`；`device_enrollments` 按 `(tenant_id, status, created_at)`。

### 6.3 保留与归档

- 默认：`sessions` 保留 180 天、`audit_events` 保留 180 天（`tenants.settings_json.audit_retention_days` 可调 30–1095）、`session_grants` 保留 90 天、`device_enrollments` 保留 1 年。
- 归档流程（维护窗口）：导出目标租户的时间段到签名 JSONL（含 `audit_anchors` 与 hash 链）→ 记录归档文件 SHA-256 → 在维护事务中临时删除/重建 `audit_events_no_delete` 触发器并按 `seq` 分段删除 → 重新创建触发器 → 写一条 `admin.audit_archived` 审计事件（归档动作本身可追溯）。该流程仅由本机运维 CLI 执行并记审计。
- `audit_anchors` 每小时生成一次（只针对上一小时有数据的租户），保留 ≤ 审计保留期 + 1 年；锚点用于独立核验历史不可篡改。
- `admin_sessions` 过期后由 janitor 清理；`enrollment_challenges` 24 小时后清理；过期未审批的 `device_enrollments` 自动置 `expired`。

### 6.4 种子数据

每个租户创建时自动写入内置角色与权限：

| 角色 | 权限点 |
|---|---|
| `super_admin` | `*`（全部） |
| `security_admin` | `policies.read/write`、`approvals.read/decide`、`audit.read/export`、`audit.sinks.manage`、`settings.read`、`devices.read` |
| `device_admin` | `devices.read/write/approve/revoke`、`groups.read/write`、`enrollments.read/approve`、`sessions.read`、`approvals.read` |
| `auditor` | `audit.read/export`、`sessions.read`、`devices.read`、`policies.read`、`users.read`、`approvals.read` |
| `operator` | `sessions.read/disconnect`、`devices.read`、`approvals.read` |
| `end_user` | 仅用户端 API（不作为管理 API 权限） |
| `service_agent` | 设备/Agent 令牌专用（不作为管理 API 权限） |

租户初始管理员通过本机 CLI `airhand-control bootstrap` 创建（写 `tenants`、`users`、`user_roles`），并要求首次登录注册 Passkey；不设置默认密码或通用初始化验证码。无任何默认密码/默认 token。

### 6.5 PostgreSQL 迁移备注

- `TEXT` JSON → `JSONB`，`CHECK (json_valid(...))` 用 `CHECK (jsonb_typeof(col) IN ('object','array'))` 约束。
- `audit_events.seq` → `BIGINT GENERATED ALWAYS AS IDENTITY`；时间列 → `BIGINT`（或 `TIMESTAMPTZ`，若改则全库统一并在 API 转换）。
- 追加写权限用角色授权实现（应用角色仅 INSERT/SELECT，无 UPDATE/DELETE），不再需要触发器；保留期删除由单独的维护角色执行并写审计。
- 多中继节点时控制面支持行级锁/`SELECT ... FOR UPDATE SKIP LOCKED` 处理审批与事件游标；SQLite 版仅单控制面实例。
