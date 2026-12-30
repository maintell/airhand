# Airhand 管理 API 详细设计

- 日期：2026-12-28
- 状态：待评审（方案 A：独立控制面 `airhand-control`）
- 关联文档：
  - [协议 v11 详细设计](2026-12-28-protocol-v11-design.md)
  - [控制面数据库 Schema 设计](2026-12-28-control-plane-schema-design.md)
- 范围：管理后台使用的公开 HTTPS API、客户端注册/登录/目标列表 API、中继节点使用的内部 mTLS API

## 1. 部署与基础约定

### 1.1 监听与 URL

| 监听 | 默认配置 | 用途 |
|---|---|---|
| 公开 HTTPS | `AIRHAND_CONTROL_LISTEN=0.0.0.0:38443` | 管理后台 `/admin/`、管理 API `/api/v1/*`、用户登录 OAuth 端点、设备注册/令牌/目标列表 API、审计下载 |
| 内部 mTLS HTTPS | `AIRHAND_CONTROL_INTERNAL_LISTEN=127.0.0.1:38444` | 中继节点调用 `/internal/v1/*`，只接受 `service CA` 签发的中继节点证书 |
| 数据库 | `AIRHAND_CONTROL_DB=/data/control.db` | 控制面 schema（见 schema 文档） |
| 数据目录 | `AIRHAND_CONTROL_DATA=/data` | `pki/`（CA/签名私钥）、导出临时文件等，文件权限 600 |

- 管理后台在控制面域名下 `/admin/` 提供；生产环境建议只对管理网/VPN/白名单开放 38443，或者放在受控反向代理后（保留 `Host`、`X-Forwarded-Proto`）。
- 中继到控制面走 `https://127.0.0.1:38444` 或 Docker 内网 `https://airhand-control:38444`；中继节点需配置 `AIRHAND_CONTROL_URL`、`AIRHAND_CONTROL_CA`、`AIRHAND_CONTROL_CERT`、`AIRHAND_CONTROL_KEY`。
- 所有请求/响应为 `application/json; charset=utf-8`（审计导出文件除外）；字段名 **camelCase**；时间用 RFC 3339 UTC 字符串（如 `2026-12-28T12:00:00Z`）；ID 用 UUID 字符串；scope 在 API 中用名称数组。

### 1.2 统一响应格式

成功：直接返回资源对象或 `{ "items": [...], "nextCursor": "..." }`。

错误统一信封：

```json
{
  "error": {
    "code": "policy_denied",
    "message": "human readable summary",
    "details": {},
    "requestId": "req_01J..."
  }
}
```

通用错误码：

| HTTP | `error.code` | 说明 |
|---:|---|---|
| 400 | `validation_failed` | 字段缺失/格式错误/未知字段 |
| 400 | `malformed_request` | JSON 解析失败 |
| 401 | `unauthorized` | 未登录/令牌无效或过期 |
| 403 | `forbidden` | 已认证但无权限 |
| 404 | `not_found` | 资源不存在（对感知识别目标的接口统一 403，不泄露存在性） |
| 409 | `conflict` / `group_not_empty` / `already_exists` | 状态冲突 |
| 412 | `precondition_failed` | 缺 CSRF/需要重新认证 |
| 429 | `rate_limited` | 频率超限，带 `Retry-After` |
| 500 | `internal_error` | 服务端错误 |

- 每个响应带 `X-Request-Id`；错误信封也带同值 `requestId`。
- 分页：`?limit=50&cursor=<opaque>`，`limit` 默认 50、最大 200；响应 `nextCursor` 为 `null` 表示结束。排序稳定（按时间倒序 + id）。游标内容为 `base64url(JSON)`，客户端不解析。
- 幂等：创建类 POST 支持 `Idempotency-Key` 请求头（24 小时内相同键返回首次结果），用于管理员重试。
- 所有管理类写操作在同一个事务内写一条 `audit_events(category='admin')`。

### 1.3 认证与授权

#### 1.3.1 管理后台（浏览器）

- 登录方式（不提供短信/邮件验证码）：
  1. **OIDC/SSO**：`/api/v1/auth/config` 返回 OIDC 登录地址；走 Authorization Code + PKCE；支持联邦到企业 IdP（若租户配置）。
  2. **本地账号 + Passkey（WebAuthn）**：`/api/v1/auth/webauthn/login/begin` → `finish`；首次管理员由本机 CLI 创建并通过 `/api/v1/auth/webauthn/register/begin|finish` 注册 Passkey。
  3. 本地密码登录仅作可选兜底：`POST /api/v1/auth/login`（邮箱 + Argon2id 校验），要求管理员开启且不推荐；禁止默认密码。
- 成功登录后下发 Cookie：`airhand_control_session=<opaque>`，属性 `HttpOnly; Secure; SameSite=Strict; Path=/`，服务端 `admin_sessions` 存 SHA-256 哈希。
- 会话默认 8 小时、空闲 30 分钟过期；要求重复认证的高危操作（角色变更、吊销设备、删除策略、审计导出）在 5 分钟内无重新认证时返回 `403 error.code="step_up_required"`，前端引导 Passkey/SSO 重新确认。
- 所有非 GET 请求必须带 `X-CSRF-Token`（登录响应体/`GET /api/v1/me` 返回），否则 412。
- 登录失败限速：同邮箱/IP 指数退避；失败事件写审计 `auth.login_failed`（不记录密码）。

#### 1.3.2 设备/客户端 API

- 设备使用 mTLS（`device CA` 签发的设备证书，TLS 客户端证书）访问所有设备 API；只有注册三步接口（`/api/v1/enrollments/challenge`、`POST /api/v1/enrollments`、`POST /api/v1/enrollments/{id}/poll`）在拿证书之前使用，靠挑战签名而非 mTLS。
- 用户相关接口（控制端登录后的令牌刷新、`/device/targets`、`/device/me`）还必须带 `Authorization: Bearer <UserToken>`；令牌 `device_id` 必须等于 mTLS 证书的 `device_id`。
- 注册与令牌接口：
  - 注册前用 TLS 服务器固定（安装包内预置控制面证书指纹或 CA 指纹）；
  - 已注册设备证书续期用 mTLS；
  - 用户登录采用 OAuth 2.0 Authorization Code + PKCE：控制台打开系统浏览器到 `/oauth/authorize`（控制面内置登录页或联邦企业 IdP，登录页支持 Passkey/SSO），回调携带 code；桌面/移动用设备证书 mTLS 调用 `POST /api/v1/device/token` 换 `UserToken` + 刷新令牌。刷新令牌绑定设备证书且轮换使用。

#### 1.3.3 内部 API（中继节点）

- `https://<control>:38444/internal/v1/*`，仅接受 `service CA` 签发的中继节点证书（SAN URI `airhand://relay/<relayId>`）；控制面校验 `relayId` 已在 `relay_nodes` 注册且状态非 disabled。
- 不使用 Cookie/JWT；每个请求按 `relayId` 记内部审计（采样或全量写入 `session.*` 事件）。
- 内部 API 不对外网开放，防火墙只允许中继节点 IP/内网访问。

## 2. 权限目录与内置角色

### 2.1 权限点

| 权限点 | 说明 |
|---|---|
| `devices.read` | 查看设备与详情 |
| `devices.write` | 修改设备显示名、分组、负责人、标签、管理属性 |
| `devices.approve` | 批准/拒绝设备注册 |
| `devices.revoke` | 停用、恢复、吊销设备 |
| `groups.read` / `groups.write` | 设备分组查看/管理 |
| `enrollments.read` / `enrollments.approve` | 注册队列查看/审批 |
| `users.read` / `users.write` | 用户查看/管理（含角色分配） |
| `roles.read` / `roles.write` | 角色查看/管理 |
| `policies.read` / `policies.write` | 授权策略查看/编辑 |
| `sessions.read` / `sessions.disconnect` | 在线会话查看/强制断开 |
| `approvals.read` / `approvals.decide` | 审批查看/批准拒绝 |
| `audit.read` / `audit.export` | 审计查询/导出与校验 |
| `audit.sinks.manage` | SIEM 导出目标管理 |
| `settings.read` / `settings.write` | 租户设置查看/修改 |
| `relays.read` | 中继节点状态查看 |

### 2.2 内置角色矩阵

| 权限组 | super_admin | security_admin | device_admin | auditor | operator |
|---|---:|---:|---:|---:|---:|
| devices.read | ✓ | ✓ | ✓ | ✓ | ✓ |
| devices.write / approve / revoke | ✓ | — | ✓ | — | — |
| groups.* / enrollments.* | ✓ | — | ✓ | — | — |
| users.* / roles.* | ✓ | — | — | users.read | — |
| policies.* | ✓ | ✓ | — | policies.read | — |
| approvals.read / decide | ✓ | ✓ | approvals.read | approvals.read | approvals.read |
| sessions.read / disconnect | ✓ | — | sessions.read | sessions.read | ✓ |
| audit.read / export | ✓ | ✓ | — | ✓ | — |
| audit.sinks.manage | ✓ | ✓ | — | — | — |
| settings.read / write | ✓ | settings.read | — | — | — |
| relays.read | ✓ | — | — | — | — |

`super_admin` 拥有 `*`；角色为租户级；自定义角色只能授予调用者自身拥有的权限子集（防止提权）。

## 3. 认证与会话 API（管理后台）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/auth/config` | 公开 | 返回登录方式：`{localLoginEnabled, passkeyEnabled, oidc:{enabled, issuer, clientId}, controlPlaneName}` |
| POST | `/api/v1/auth/login` | 公开 | 本地密码登录（可选），成功写 Cookie 并返回 `{user, csrfToken}`；限速 |
| POST | `/api/v1/auth/logout` | 会话 | 撤销当前会话，清 Cookie |
| GET | `/api/v1/me` | 会话 | 当前用户、角色、权限列表、`csrfToken`、`stepUpExpiresAt` |
| POST | `/api/v1/auth/webauthn/register/begin` | 会话 | 生成 Passkey 注册选项（挑战） |
| POST | `/api/v1/auth/webauthn/register/finish` | 会话 | 提交 attestation，保存凭证 |
| POST | `/api/v1/auth/webauthn/login/begin` | 公开 | 生成登录断言挑战（按邮箱/租户） |
| POST | `/api/v1/auth/webauthn/login/finish` | 公开 | 校验断言，创建会话 |
| GET | `/api/v1/me/webauthn` | 会话 | 列出当前用户 Passkey |
| DELETE | `/api/v1/me/webauthn/{credentialId}` | 会话 | 删除 Passkey（至少保留一个或由管理员重置） |
| POST | `/api/v1/me/step-up` | 会话 | 重新验证 Passkey/密码，刷新 `stepUpExpiresAt`（5 分钟） |
| GET | `/oauth/authorize`、`POST /oauth/token` | 公开/OAuth | 控制面 OIDC/OAuth 授权端点（浏览器登录/联邦 IdP），用于控制台/控制端 PKCE 登录 |

`GET /api/v1/me` 示例：

```json
{
  "user": {
    "id": "018f...",
    "tenantId": "018f...",
    "email": "alice@example.com",
    "displayName": "Alice",
    "status": "active"
  },
  "roles": ["device_admin"],
  "permissions": ["devices.read","devices.write","devices.approve","devices.revoke","groups.read","groups.write","enrollments.read","enrollments.approve","sessions.read"],
  "csrfToken": "csrf_...",
  "stepUpExpiresAt": "2026-12-28T12:10:00Z"
}
```

## 4. 用户与角色 API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/users?q=&status=&roleId=` | users.read | 用户列表 |
| POST | `/api/v1/users` | users.write | 创建用户 `{email, displayName, idpSubject?}`；不设密码，由用户通过 SSO/Passkey 激活 |
| GET | `/api/v1/users/{id}` | users.read | 用户详情及角色 |
| PATCH | `/api/v1/users/{id}` | users.write | 修改 `displayName`、`email`、`idpSubject`、`status`（禁用即撤销全部令牌/会话） |
| DELETE | `/api/v1/users/{id}` | users.write | 禁用并软删除（`status=disabled`），不物理删除以保留审计关联；审计记录的人名由 id 关联 |
| PUT | `/api/v1/users/{id}/roles` | users.write | 覆盖式设置角色列表 `{roleIds:[...]}`；不能移除最后一个 `super_admin` |
| GET | `/api/v1/roles` | roles.read | 角色及权限 |
| POST | `/api/v1/roles` | roles.write | 创建自定义角色 `{name, description, permissions:[...]}` |
| PATCH | `/api/v1/roles/{id}` | roles.write | 修改描述/权限（系统角色仅可改描述） |
| DELETE | `/api/v1/roles/{id}` | roles.write | 删除自定义角色（仍有用户绑定时 409） |
| GET | `/api/v1/permissions` | roles.read | 权限点目录及说明 |

用户详情包含 `roles`、`passkeys` 数量、最近登录时间；不返回密码哈希、令牌。

## 5. 设备分组与注册审批 API

### 5.1 设备分组

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/device-groups?parentId=` | groups.read | 分组列表（含设备数） |
| POST | `/api/v1/device-groups` | groups.write | `{name, parentId?, description?}` |
| GET | `/api/v1/device-groups/{id}` | groups.read | 详情、子分组、设备数 |
| PATCH | `/api/v1/device-groups/{id}` | groups.write | 改名、移动父节点、描述；禁止成环 |
| DELETE | `/api/v1/device-groups/{id}` | groups.write | 仅空分组可删；否则 409 `group_not_empty` |

### 5.2 设备侧注册接口（无预先凭据，使用挑战签名）

**第一步：申请挑战**

`POST /api/v1/enrollments/challenge`

```json
{
  "publicKeySpki": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...",
  "auditPublicKey": "base64(32-byte Ed25519 public key)",
  "deviceClass": "host",
  "hostname": "DESKTOP-ABC",
  "os": "Windows 11",
  "osVersion": "10.0.26100",
  "arch": "x86_64",
  "clientVersion": "0.6.0",
  "displayName": "研发机-01"
}
```

响应 `201`：

```json
{ "challengeId": "018f...", "nonce": "base64(32 bytes)", "expiresAt": "2026-12-28T12:10:00Z" }
```

限速：同一 IP 每分钟 ≤ 10 次、每天 ≤ 100 次；`challengeId` 一次性使用，5 分钟过期。

**第二步：提交注册申请**

`POST /api/v1/enrollments`

```json
{
  "challengeId": "018f...",
  "nonce": "base64(32 bytes)",
  "deviceClass": "host",
  "displayName": "研发机-01",
  "hostname": "DESKTOP-ABC",
  "os": "Windows 11",
  "osVersion": "10.0.26100",
  "arch": "x86_64",
  "clientVersion": "0.6.0",
  "publicKeySpki": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...",
  "auditPublicKey": "base64(32 bytes)",
  "csrPem": "-----BEGIN CERTIFICATE REQUEST-----\n...",
  "ownershipProof": "base64(ECDSA P-256 SHA-256 DER signature)"
}
```

- `ownershipProof` 签名的消息为 `airhand-enroll-v1\n{challengeId}\n{base64(nonce)}`；
- CSR 公钥必须与 `publicKeySpki` 一致；服务器校验签名、CSR 自签、nonce 未使用且未过期；
- 响应 `201`：`{ "enrollmentId": "018f...", "status": "pending", "expiresAt": "2026-12-29T12:00:00Z" }`；
- 设备信息进入管理后台“待批准设备”列表，不返回任何验证码。

**第三步：轮询审批结果**

`POST /api/v1/enrollments/{enrollmentId}/poll`

```json
{ "proof": "base64(ECDSA signature over 'airhand-enroll-poll-v1\\n{enrollmentId}')" }
```

响应 `200`：

```json
{
  "status": "pending"
}
```

批准后：

```json
{
  "status": "approved",
  "deviceId": "018f...",
  "certificatePem": "-----BEGIN CERTIFICATE-----\n...",
  "deviceCaPem": "-----BEGIN CERTIFICATE-----\n...",
  "controlPlaneCaPem": "-----BEGIN CERTIFICATE-----\n...",
  "trustBundleVersion": 124
}
```

- 被拒绝/过期返回 `{ "status": "denied"|"expired", "reason": "..." }`；
- 证书私钥从不经过控制面：设备用本地生成的私钥配对返回的证书；证书只签发一次，设备未取走前重复 poll 返回同一证书；轮询受限速。

### 5.3 管理端注册审批

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/enrollments?status=pending&deviceClass=&q=` | enrollments.read | 待审批/历史列表，含设备指纹、IP、主机名、OS、请求时间 |
| GET | `/api/v1/enrollments/{id}` | enrollments.read | 详情（含 CSR 解析出的公钥/指纹） |
| POST | `/api/v1/enrollments/{id}/approve` | enrollments.approve | 批准并签发设备证书，创建 device；响应 `{deviceId, certificateSerial, device}` |
| POST | `/api/v1/enrollments/{id}/deny` | enrollments.approve | `{reason}`；设备轮询得到 denied |

`POST /api/v1/enrollments/{id}/approve` 请求：

```json
{
  "displayName": "研发机-01",
  "deviceClass": "host",
  "groupId": "018f...",
  "ownerUserId": "018f...",
  "managementMode": "managed",
  "tags": ["rd", "windows"]
}
```

批准事务：创建 `devices(status=active)` → 签发 `device CA` 客户端证书 → 写 `device_certificates` → 更新 `device_enrollments(status=approved)` → 写管理员审计事件 → 使信任包版本 +1。

## 6. 设备管理 API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/devices?status=&class=&groupId=&tag=&ownerUserId=&q=&limit=&cursor=` | devices.read | 设备列表；支持按分类、状态、分组、标签、名称搜索 |
| GET | `/api/v1/devices/{id}` | devices.read | 设备详情：分类、管理属性、分组、负责人、标签、证书序列号/有效期、posture、最后在线/IP、版本 |
| PATCH | `/api/v1/devices/{id}` | devices.write | 可改 `displayName`、`groupId`、`ownerUserId`、`tags`、`managementMode`；`deviceClass` 不可在线改（需重新注册/管理员特殊流程） |
| POST | `/api/v1/devices/{id}/suspend` | devices.revoke | `{reason}` → `suspended`；信任包 +1，中继断开该设备连接并拒绝重连 |
| POST | `/api/v1/devices/{id}/resume` | devices.revoke | `suspended → active` |
| POST | `/api/v1/devices/{id}/revoke` | devices.revoke | `{reason}` → `revoked`、吊销所有设备证书、断开连接；不可恢复 |
| GET | `/api/v1/devices/{id}/sessions?limit=&cursor=` | sessions.read | 该设备参与的历史会话 |
| POST | `/api/v1/devices/{id}/disconnect-sessions` | sessions.disconnect | 断开该设备当前全部会话（向中继发 `session.disconnect` 事件） |

批量管理（按分组/标签筛选）：

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/api/v1/devices/bulk` | devices.write / devices.revoke（按动作） | `{deviceIds:[...], action:"move_group"|"set_tags"|"set_owner"|"suspend"|"revoke", ...}`；返回逐项结果；一次 ≤ 500 台 |

设备列表响应示例：

```json
{
  "items": [
    {
      "id": "018f...",
      "tenantId": "018f...",
      "displayName": "研发机-01",
      "hostname": "DESKTOP-ABC",
      "os": "Windows 11",
      "osVersion": "10.0.26100",
      "arch": "x86_64",
      "clientVersion": "0.6.0",
      "deviceClass": "host",
      "managementMode": "managed",
      "status": "active",
      "groupId": "018f...",
      "groupName": "研发组",
      "ownerUserId": "018f...",
      "tags": ["rd", "windows"],
      "certSerial": "3a1f...",
      "certNotAfter": "2027-01-27T00:00:00Z",
      "lastSeenAt": "2026-12-28T12:00:00Z",
      "lastIp": "203.0.113.10",
      "createdAt": "2026-12-01T08:00:00Z"
    }
  ],
  "nextCursor": null
}
```

### 6.1 设备侧令牌、目标列表与证书续期

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| POST | `/api/v1/device/token` | mTLS 设备证书 | 用 PKCE code/refresh token 换取设备绑定的 `UserToken`（≤15 分钟）与刷新令牌（≤30 天，轮换） |
| GET | `/api/v1/device/me` | mTLS + UserToken | 当前设备记录摘要、租户设置摘要、所属分组 |
| GET | `/api/v1/device/targets?limit=&cursor=` | mTLS + UserToken | 当前用户按策略可连接的设备列表（不包含未授权设备） |
| POST | `/api/v1/device/certificate/renew` | mTLS 设备证书 | 提交新 CSR `{csrPem}`，返回续期证书；旧证书保留至过期或设为 revoked；信任包 +1 |

`GET /api/v1/device/targets` 响应示例：

```json
{
  "items": [
    {
      "deviceId": "018f...",
      "displayName": "研发机-01",
      "deviceClass": "host",
      "os": "Windows 11",
      "online": true,
      "group": { "id": "018f...", "name": "研发组" },
      "scopes": ["screen.view","input.control","clipboard.text","agent.screen","agent.input"],
      "requiresHostConsent": true,
      "requiresAdminApproval": false
    }
  ],
  "nextCursor": null
}
```

- 只返回至少有一个允许 scope 的目标；`online` 来自中继回传的在线状态（延迟 ≤ 5 秒），不可用时为 `false` 且不泄露未授权设备。
- `scopes` 为当前用户对目标的有效权限（已做策略合并与拒绝，未与设备本地限制求交；设备最终决定以 `GrantTicket` + 本机策略为准）。

## 7. 授权策略 API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/policies?enabled=&subjectKind=&targetKind=` | policies.read | 策略列表 |
| POST | `/api/v1/policies` | policies.write | 创建策略 |
| GET | `/api/v1/policies/{id}` | policies.read | 详情 |
| PATCH | `/api/v1/policies/{id}` | policies.write | 修改名称/主体/目标/scope/条件/启用；写审计 |
| DELETE | `/api/v1/policies/{id}` | policies.write | 删除策略；写审计 |
| POST | `/api/v1/policies/simulate` | policies.read | 试算某用户对某设备的有效 scope 与条件，不产生副作用 |
| GET | `/api/v1/policies/effective?userId=&targetDeviceId=` | policies.read | 同上（GET 查询版） |

创建策略请求示例：

```json
{
  "name": "研发组-远程桌面+Agent",
  "description": "工作日可完全控制研发组主机，Agent 基础能力开放",
  "enabled": true,
  "subjectKind": "role",
  "subjectId": "018f-role-enduser",
  "targetKind": "group",
  "targetId": "018f-group-rd",
  "scopes": ["screen.view","input.control","clipboard.text","agent.screen","agent.input","agent.files"],
  "denyScopes": ["power.control"],
  "conditions": {
    "requireHostConsent": false,
    "requireAdminApproval": false,
    "forceRelay": false,
    "sessionMaxMinutes": 480,
    "maxConcurrentSessions": 4,
    "sourceCidrs": ["10.0.0.0/8", "203.0.113.0/24"],
    "timeWindows": [{"days":[1,2,3,4,5],"start":"08:00","end":"20:00","tz":"Asia/Shanghai"}],
    "riskRequiresPermit": ["agent.exec","terminal.interactive","file.write"]
  }
}
```

响应 `201` 返回完整策略（含 `id`、`createdBy`、`createdAt`、`updatedAt`）。

`POST /api/v1/policies/simulate` 请求与响应：

```json
// request
{ "userId": "018f...", "targetDeviceId": "018f...", "requestedScopes": ["screen.view","input.control","terminal.interactive"] }

// response
{
  "allowedScopes": ["screen.view","input.control"],
  "deniedScopes": ["terminal.interactive"],
  "denyReason": "scope_not_allowed",
  "matchedPolicies": [
    { "id": "018f...", "name": "研发组-远程桌面+Agent", "effect": "allow" }
  ],
  "requiresHostConsent": false,
  "requiresAdminApproval": false,
  "forceRelay": false,
  "maxSessionMinutes": 480
}
```

## 8. 会话、审批与强制断开 API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/sessions?status=active&targetDeviceId=&controllerUserId=&route=&from=&to=` | sessions.read | 会话列表 |
| GET | `/api/v1/sessions/{id}` | sessions.read | 会话详情：主体/目标/票据 id/scope/路径/流量/起止/结束原因/关联审计事件数 |
| POST | `/api/v1/sessions/{id}/disconnect` | sessions.disconnect | `{reason?}`；控制面通过内部事件流让中继关闭该会话；响应 202 |
| GET | `/api/v1/approvals?status=pending&kind=connect|action` | approvals.read | 待审批列表 |
| GET | `/api/v1/approvals/{id}` | approvals.read | 详情（谁、哪台设备、请求 scope/动作摘要、来源 IP、到期时间） |
| POST | `/api/v1/approvals/{id}/decide` | approvals.decide | `{decision:"approve"|"deny", note?}`；高危需重新认证；连接审批通过时签发 GrantTicket 并推给中继，动作审批通过时签发 PermitToken |

审批详情示例：

```json
{
  "id": "018f...",
  "kind": "connect",
  "status": "pending",
  "requestedBy": { "userId": "018f...", "displayName": "Alice", "deviceId": "018f...", "deviceName": "ALICE-PC" },
  "targetDevice": { "deviceId": "018f...", "displayName": "研发机-01", "groupName": "研发组" },
  "requestedScopes": ["screen.view","input.control","terminal.interactive"],
  "sessionId": 7340022334455661122,
  "sourceIp": "203.0.113.20",
  "createdAt": "2026-12-28T12:00:00Z",
  "expiresAt": "2026-12-28T12:05:00Z"
}
```

## 9. 审计 API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/audit/events?from=&to=&category=&eventType=&actorUserId=&actorDeviceId=&targetDeviceId=&sessionId=&result=&risk=&q=&limit=&cursor=` | audit.read | 审计事件查询，默认最近 30 天，单页 ≤ 200 |
| GET | `/api/v1/audit/events/{id}` | audit.read | 单条事件详情（含脱敏 detail、签名、hash、seq、设备 seq） |
| POST | `/api/v1/audit/exports` | audit.export | 创建导出任务 `{from, to, format:"jsonl"|"csv", filters?}` → `{exportId,status:"running"}` |
| GET | `/api/v1/audit/exports/{id}` | audit.export | 任务状态与结果 `{status, sizeBytes, sha256, downloadUrl, anchorsIncluded}` |
| GET | `/api/v1/audit/exports/{id}/download` | audit.export | 下载导出文件，响应头 `X-Airhand-SHA256`、`X-Airhand-Anchor-Range` |
| POST | `/api/v1/audit/verify` | audit.read | `{from, to}` → `{valid, checkedEvents, brokenAtSeq?, brokenReason?}`，校验哈希链/设备签名/锚点 |
| GET | `/api/v1/audit/anchors?from=&to=` | audit.read | 列出审计锚点及签名 |
| GET | `/api/v1/audit/sinks` | audit.read | SIEM 出口列表（密钥不回显） |
| POST | `/api/v1/audit/sinks` | audit.sinks.manage | `{name, kind, endpoint, secret?, filter?}` |
| PATCH | `/api/v1/audit/sinks/{id}` | audit.sinks.manage | 修改/启停 |
| DELETE | `/api/v1/audit/sinks/{id}` | audit.sinks.manage | 删除 |

审计事件查询响应示例：

```json
{
  "items": [
    {
      "id": "018f...",
      "tenantId": "018f...",
      "ts": "2026-12-28T12:00:05Z",
      "receivedAt": "2026-12-28T12:00:06Z",
      "category": "agent",
      "eventType": "agent.tool_call",
      "actorType": "agent",
      "actorUserId": "018f...",
      "actorDeviceId": "018f...",
      "agentId": "mcp:desktop-claude-code:pid=1234",
      "targetDeviceId": "018f...",
      "sessionId": 7340022334455661122,
      "grantId": "018f...",
      "scope": "agent.exec",
      "action": "airhand_exec",
      "resource": "cmd:powershell.exe",
      "result": "success",
      "risk": "high",
      "reasonCode": null,
      "detail": { "argsDigest": "sha256:...", "bytes": 1024, "durationMs": 482 },
      "approvalId": null,
      "permitId": "018f...",
      "sourceIp": "203.0.113.20",
      "deviceSeq": 128,
      "signerDeviceId": "018f...",
      "abnormal": false
    }
  ],
  "nextCursor": "eyJ0cyI6..."
}
```

导出文件：`application/x-ndjson`（每行一个事件 JSON，含 `hash`/`prevHash`/`signature` 字段）或 CSV（固定列：`seq,id,ts,tenantId,category,eventType,actorType,actorUserId,actorDeviceId,agentId,targetDeviceId,sessionId,grantId,scope,action,resource,result,risk,detailJson,hash`）；导出同时生成 `anchors.json` 并打包为 zip（`X-Airhand-Anchor-Range` 标注覆盖锚点）。导出任务创建/下载本身写管理员审计事件。

## 10. 设置、中继与系统 API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/api/v1/settings` | settings.read | 租户设置（不含密钥明文） |
| PATCH | `/api/v1/settings` | settings.write | 修改 `tenants.settings_json` 允许字段；写审计；`auditRetentionDays` 缩短需重新认证 |
| GET | `/api/v1/relays` | relays.read | 中继节点列表：名称、地址、版本、在线状态、心跳时间、会话数 |
| GET | `/api/v1/system/info` | 公开（可限制） | `{version, controlPlaneName, deviceCaFingerprint, serviceCaFingerprint, tokenKeyIds:[...], endpoints:{relayDefault?}}` |
| GET | `/healthz` | 公开 | `200 {"status":"ok"}`；`/readyz` 检查 DB 可用 |

## 11. 内部 API（中继节点 → 控制面，mTLS）

所有路径位于 `https://<control>:38444/internal/v1`，请求头 `X-Airhand-Relay-Id` 可选（证书 SAN 必须匹配）；以下 JSON 均 camelCase。

### 11.1 中继注册与心跳

`POST /internal/v1/relays/register`

```json
{ "relayId": "018f...", "name": "shanghai-relay", "endpoint": "47.100.42.54:34433", "version": "0.6.0", "certSerial": "3a1f..." }
```

响应：`{ "relayId": "...", "trustBundleVersion": 124, "heartbeatSeconds": 30, "eventPollWaitSeconds": 25 }`

`POST /internal/v1/relays/{relayId}/heartbeat`

```json
{ "version": "0.6.0", "onlineHosts": 12, "activeSessions": 3, "trustBundleVersion": 124 }
```

响应：`{ "serverTime": "2026-12-28T12:00:00Z", "trustBundleVersion": 124, "trustBundleValidUntil": "2026-12-28T12:05:00Z" }`

### 11.2 信任包与吊销

`GET /internal/v1/trust-bundle`

```json
{
  "version": 124,
  "issuedAt": "2026-12-28T12:00:00Z",
  "validUntil": "2026-12-28T12:05:00Z",
  "deviceCaPem": "-----BEGIN CERTIFICATE-----\n...",
  "serviceCaPem": "-----BEGIN CERTIFICATE-----\n...",
  "tokenKeys": [ { "kid": "2026-12-a", "alg": "EdDSA", "publicKey": "base64url..." } ],
  "revokedCertSerials": ["3a1f...", "9b2c..."],
  "revokedDeviceIds": ["018f..."],
  "suspendedDeviceIds": ["018f..."],
  "policyCacheTtlSeconds": 5,
  "tokenClockSkewSeconds": 30
}
```

- 中继每 30 秒刷新一次或收到 `trust.updated` 事件后立即刷新；`validUntil` 过期且无法刷新时，新连接/新会话一律拒绝（fail-closed），已有会话在 `GrantTicket.expires_at` 到期后结束。
- 撤销列表规模超过 5000 条时改为增量：`GET /internal/v1/revocations?since=<version>` 返回变更项，首版可直接在信任包返回全量。

### 11.3 连接与会话授权

`POST /internal/v1/authorize/session`

请求：

```json
{
  "relayId": "018f...",
  "sessionId": 7340022334455661122,
  "tenantId": "018f...",
  "controllerDeviceId": "018f...",
  "controllerUserId": "018f...",
  "targetDeviceId": "018f...",
  "requestedScopes": ["screen.view","input.control"],
  "sourceIp": "203.0.113.20",
  "requestedAt": "2026-12-28T12:00:00Z"
}
```

响应 `200`（三种 `decision` 之一）：

```json
{
  "decision": "allow",
  "grantId": "018f...",
  "scopes": ["screen.view","input.control"],
  "grantTicket": "base64(canonical CBOR GrantTicket)",
  "forceRelay": false,
  "hostConsentRequired": false,
  "connectDeadlineAt": "2026-12-28T12:01:00Z",
  "expiresAt": "2026-12-28T20:00:00Z"
}
```

```json
{ "decision": "deny", "reasonCode": "policy_denied", "message": "no matching allow policy" }
```

```json
{ "decision": "approval_required", "approvalId": "018f...", "expiresAt": "2026-12-28T12:05:00Z" }
```

`deny` 的 `reasonCode` 集合：`policy_denied`、`scope_not_allowed`、`device_suspended`、`device_revoked`、`user_disabled`、`controller_suspended`、`max_sessions`、`tenant_suspended`。控制面同时检查 `sessions` 中该用户/设备对目标的活动会话数（`max_concurrent_sessions`）；中继还会执行自己的 `AIRHAND_MAX_SESSIONS` 上限。

`POST /internal/v1/authorize/action`（高风险动作在线许可）

请求：

```json
{
  "relayId": "018f...",
  "tenantId": "018f...",
  "sessionId": 7340022334455661122,
  "controllerDeviceId": "018f...",
  "controllerUserId": "018f...",
  "targetDeviceId": "018f...",
  "tool": "airhand_exec",
  "scope": "agent.exec",
  "argsDigest": "sha256:...",
  "requestedAt": "2026-12-28T12:04:00Z"
}
```

响应：`allow` 带 `permitId`、`permitToken`（base64 CBOR）、`expiresAt`（≤120 秒）；`deny` 带 `reasonCode`；或 `approval_required` 带 `approvalId`、`expiresAt`。审批通过后控制面在内部事件流中下发带 `permitToken` 的 `approval.resolved` 事件。

`POST /internal/v1/authorize/presence`

请求：`{ "relayId": "...", "tenantId": "...", "controllerDeviceId": "...", "controllerUserId": "...", "deviceIds": ["...","..."] }`
响应：`{ "allowedDeviceIds": ["..."] }`（仅返回当前用户有任意允许 scope 的设备）。

### 11.4 审计与事件上报

`POST /internal/v1/audit/batches`

```json
{
  "relayId": "018f...",
  "batches": [
    {
      "batchId": 42,
      "signerDeviceId": "018f...",
      "events": [
        {
          "eventId": "018f...",
          "body": "base64(canonical CBOR AuditEventBody)",
          "hash": "hex(32 bytes)",
          "signature": "base64(64 bytes Ed25519)"
        }
      ]
    }
  ]
}
```

响应：

```json
{
  "results": [
    { "batchId": 42, "accepted": 1, "rejected": [] }
  ]
}
```

- 验签失败、公钥不匹配、链断裂、租户不匹配 → 对应事件进 `rejected`：`{eventId, code:"bad_signature"|"chain_broken"|"unknown_device"|"tenant_mismatch"|"seq_gap"|"too_large", message?}`；
- `eventId` 重复视为幂等成功（计入 `accepted`，不重复入库）；
- `seq_gap` 事件仍入库并标记 `abnormal=1`，同时生成一条 `audit.gap` 异常审计；后续到达的迟到事件按窗口重排或同样标记异常；
- 每批上限：请求体 ≤ 1 MiB、每批 64 条事件、每条 body ≤ 8 KiB。

`POST /internal/v1/events/session`

```json
{
  "relayId": "018f...",
  "events": [
    {
      "type": "session.started",
      "tenantId": "018f...",
      "sessionId": 7340022334455661122,
      "grantId": "018f...",
      "controllerDeviceId": "018f...",
      "controllerUserId": "018f...",
      "targetDeviceId": "018f...",
      "grantedScopes": ["screen.view","input.control"],
      "route": "relay",
      "forceRelay": false,
      "sourceIp": "203.0.113.20",
      "relayNode": "shanghai-relay",
      "startedAt": "2026-12-28T12:00:02Z"
    },
    {
      "type": "session.route_changed",
      "sessionId": 7340022334455661122,
      "route": "direct",
      "changedAt": "2026-12-28T12:00:05Z"
    },
    {
      "type": "session.ended",
      "sessionId": 7340022334455661122,
      "endedAt": "2026-12-28T12:10:00Z",
      "route": "direct",
      "bytesFromController": 123456,
      "bytesFromHost": 98765432,
      "endReason": "closed"
    },
    {
      "type": "device.online",
      "tenantId": "018f...",
      "deviceId": "018f...",
      "ip": "203.0.113.10",
      "at": "2026-12-28T11:59:00Z"
    }
  ]
}
```

- `type` 允许：`session.started`、`session.route_changed`、`session.ended`、`session.denied`、`device.online`、`device.offline`；
- `session.started` 更新 `sessions` 为 active 与 `session_grants.status=active`；`session.ended` 写结束时延/流量/原因并置 closed；`session.denied` 写审计事件（`connection` 类）；
- 对应事件也同步写一条中继侧 `audit_events(category='connection'|'session')`（`actor_type='device'`, `signer_device_id=NULL`，由控制面生成 hash 链）；
- 响应 `{ "accepted": 4, "rejected": [] }`（重复 `sessionId` 的状态回退按幂等处理）。

### 11.5 审批、撤销与断开事件流

`GET /internal/v1/events?after=<cursor>&wait=25`

长轮询（最多等待 25 秒，无事件返回空数组 + 当前 cursor）：

```json
{
  "cursor": "eyJpZCI6MTIzfQ",
  "events": [
    {
      "type": "approval.resolved",
      "approvalId": "018f...",
      "decision": "approved",
      "sessionId": 7340022334455661122,
      "targetDeviceId": "018f...",
      "grantTicket": "base64(canonical CBOR GrantTicket)",
      "permitId": null,
      "permitToken": null
    },
    { "type": "session.disconnect", "sessionId": 7340022334455661122, "reason": "admin_disconnect" },
    { "type": "device.revoked", "deviceId": "018f..." },
    { "type": "trust.updated", "trustBundleVersion": 125 },
    { "type": "policy.changed", "tenantId": "018f..." }
  ]
}
```

- 中继按 cursor 持久化消费位置；断开重连后从上次 cursor 继续；超过 24 小时的旧事件由控制面滚动清理（中继每 30 秒还会拉信任包与心跳，丢失事件可由快照兜底）。
- 收到 `device.revoked`/`device.suspended` → 中继断开对应设备连接；收到 `session.disconnect` → 关闭指定会话并通知两端 `SessionClosed`；收到 `approval.resolved(approved, kind=connect)` → 中继发送 `ConnectResult` 票据（如控制端还在等待）并继续向被控端发 `Incoming`；`kind=action` → 发 `PermitResult` 给 Host。

## 12. 审计覆盖与安全细节

- **管理端操作审计**：所有 POST/PATCH/PUT/DELETE 管理接口在成功和失败（403/409）时都写 `audit_events(category='admin')`，字段：`actorUserId`、`action`（如 `admin.device.revoke`）、`resource`（对象 id）、`result`、`detailJson`（前后字段摘要，不含密钥/令牌）。
- **登录审计**：成功 `auth.login_success`、失败 `auth.login_failed`、Passkey 注册/删除、令牌刷新异常；按 IP/账号限速并记录。
- **敏感端点限速**：`/enrollments/*` 注册（IP 维度）、`/oauth/token`、`/auth/login`、`/devices/{id}/certificates/renew`；返回 429 + `Retry-After`。
- **响应脱敏**：不返回 `password_hash`、`token_hash`、`secret_encrypted`、CSR 私钥、其他租户对象；`GET /api/v1/enrollments` 只展示公钥指纹与必要设备信息。
- **设备令牌校验**：中继验 `UserToken` 签名/`exp`/`aud`/`tenant_id`/`device_id=证书 device_id`；管理 API 同样校验；控制面可维护 `token_keys`（公私钥对存放 `/data/pki/`，轮换时在信任包保留旧公钥直到旧票据过期）。
- **CORS/CSRF/CSP**：管理后台同源；仅允许配置的管理后台来源；Cookie `SameSite=Strict` + `X-CSRF-Token`；管理页面加 CSP `default-src 'self'`。
- **中继配置**：`AIRHAND_CONTROL_URL`、`AIRHAND_CONTROL_CA`、`AIRHAND_CONTROL_CERT`、`AIRHAND_CONTROL_KEY`、`AIRHAND_TRUST_FAIL_OPEN=false`（默认 fail-closed）；中继不暴露任何管理 HTTP 端口，现有 UDP 34433 仅处理 QUIC 信令/中转。
- **部署建议**：38443/38444 不对公网开放给无关来源；管理后台额外加 VPN/源 IP 白名单；审计导出文件下载 URL 带一次性 token（5 分钟有效）或仅会话 Cookie 直下。

## 13. 接口验收清单

1. 管理后台登录（Passkey/OIDC）后可完成：用户/角色/分组 CRUD、设备审批/分类/停用/吊销、策略创建与模拟、会话查看/强断、审计查询/导出/校验、设置修改、中继状态查看。
2. 设备注册：挑战 → 提交 → 后台待审批 → 批准 → 设备 poll 取得证书 → mTLS 连接中继成功；全流程无人工输入验证码/授权码。
3. 控制端：OAuth PKCE 登录获得 UserToken → `/device/targets` 返回授权设备与 scope → 中继 `Connect` 授权成功/拒绝/待审批三种结果与内部 API 一致。
4. 内部 API：信任包刷新、撤销即时断开、审批通过后票据/许可下发、审计批次验签/去重/seq 缺口标记、会话事件驱动 `sessions` 状态变化。
5. 权限与审计：无权限角色调用对应接口返回 403 且写入管理员失败审计；每个 `/api/v1` 写操作均有审计记录；默认拒绝、scope 交集、拒绝优先与 schema 文档第 3.3 节一致。

## 14. MVP 实现状态（2026-12-28）

控制面 MVP 已按本设计落地 `control/`（独立 Cargo 工作区），以下为与目标设计的已知差异，后续阶段补齐：

- **登录/令牌**：已实现本地账号密码登录 + Cookie 会话 + CSRF + RBAC；`POST /api/v1/device/token` 暂为本地密码换取设备绑定 JWT（body `{email,password,deviceId}`），OIDC、OAuth 2.0 Authorization Code + PKCE、Passkey/WebAuthn 端点尚未实现；设备 API 当前以 JWT 的 `device_id` 绑定为准，TLS 接入层的客户端证书提取（mTLS 强制校验）待协议 v11 客户端接入时启用。
- **设备注册**：challenge / submit / poll / approve / deny、分组、设备生命周期（suspend/resume/revoke/bulk）、证书续期均已实现；注册速率限制和自动审批策略暂未启用。
- **策略与授权**：策略 CRUD、模拟、默认拒绝/并集允许减拒绝/条件判断、`/internal/v1/authorize/session`、`authorize/presence`、`authorize/action`、信任包、中继注册/心跳、审批通过/拒绝与事件流均已实现；`authorize/action` 当前在会话有效且 scope 已授权时直接签发 `PermitToken`，需要审批的动作分支预留。
- **审计**：管理/认证/连接/会话系统事件、端点 `AuditBatch` 验签/去重/序号缺口标记、查询/单条/同步导出 JSONL/CSV/签名重验均已实现；`audit/verify` 当前校验端点事件签名与设备序号链（不保存 body 原文，未重算 body 哈希）；锚点/出口（sinks）提供查询与 CRUD，定时锚点生成与真实 SIEM 推送尚未接入。
- **管理后台 UI**：已实现并挂载于控制面同源 `/admin/`（源码 `control/admin/`，Vite + React + TypeScript，构建产物由 `AIRHAND_CONTROL_ADMIN_DIR` 指定，镜像内 `/usr/share/airhand/admin`）；覆盖本地密码登录、总览、设备/分组/入网审批、策略与试算、会话、审批、用户/角色、审计（事件/校验/导出/出口/锚点）、中继与设置；登录会话自带 5 分钟 step-up 有效期，过期后高危操作由前端弹出重新验证。Passkey/WebAuthn 与 OIDC 登录尚未接入（`/api/v1/auth/config` 目前只开放本地密码登录）。
- **部署**：已提供 `control/Dockerfile` 与 compose 示例（见 `control/docker-compose.yml`），尚未在测试服务器实际替换部署。
