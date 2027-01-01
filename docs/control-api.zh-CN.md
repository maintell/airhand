# 控制面客户端接入、角色与 Open API

本文说明 v11 控制面的客户端自动接入、租户 token、角色可见范围，以及给第三方系统对接的 HTTP Open API。

## 1. 客户端自动接入

客户端（桌面版 / 网页版）首次启动、没有设备证书时会自动向控制面注册，**无需管理员审批、无需二次登录**，默认获得 GuestUser 身份与一个 6 位数字 ID：

- 6 位 ID 范围 `100000`–`999999`，随机分配、冲突重试，**无前置 0**。
- 设备被吊销时回收 6 位 ID；设备长期离线不回收。
- 自动上报本机信息：主机名、操作系统与版本、Windows build、物理网卡 MAC（`macs`）、网卡名称与地址（含掩码/前缀）、客户端版本、自启动自检结果（`posture.autostart`）。
- **按物理网卡 MAC + 主机名复用设备**：客户端连入时提交物理网卡 MAC 列表与主机名；控制面若找到相同 MAC（或旧设备没有 MAC 数据时同主机名）的活跃设备，直接复用原设备 ID 和原 6 位 ID 并重新签发证书（旧证书随即失效），不再分配新 ID；客户端拿到 6 位 ID 后写入本地存储（桌面端 `config.toml` 的 `[device] short_code`/`device_id`，Web 端 `device.json` 的 `shortCode`/`deviceId`）。只有 MAC 不同的设备才会得到新的 6 位 ID。
- 预留三个管理字段：租户、身份（`identity`）、备注（`remark`）；填写租户 token 后，身份/备注以 token 上的设置为准。
- 管理端设备列表返回 `online`（活跃且最近 120 秒内有上报心跳为在线）、`lastSeenAt`、`macs` 等字段，支持按在线/离线筛选（`/api/v1/devices?online=true|false`），管理后台设备页每 15 秒刷新并显示在线列。
- **每台控制面服务器只允许接入一个 Web 控制台**（`device_class=web`）：已有未吊销的 Web 控制台时，另一台 Web 控制台自动接入返回 `409 web_console_limit`；同一台（按 MAC/主机名复用）重新接入不受影响。吊销原 Web 控制台后才允许接入新的。Web 控制台不出现在管理端设备列表、客户端树和 Open API 设备列表中（按 `class=web` 筛选也不返回）。

### 配置来源（优先级从高到低）

Windows 客户端：`HKLM\SOFTWARE\Airhand\Provisioning`（若不存在回退 `HKCU\SOFTWARE\Airhand\Provisioning`）

| 值名 | 说明 |
|---|---|
| `ControlUrl` | 控制面地址，如 `https://control.example:38443` |
| `ControlCa` | 控制面 CA 证书（PEM 内容或文件路径） |
| `TenantToken` | 租户 token（第三方系统写入后客户端自动提权） |
| `Identity` / `Remark` | 显示的身份与备注 |

网页版：启动时可用环境变量自动注册并绑定 token

`AIRHAND_CONTROL_URL`、`AIRHAND_CONTROL_CA`、`AIRHAND_TENANT_TOKEN`、`AIRHAND_IDENTITY`、`AIRHAND_REMARK`、`AIRHAND_NAME`；或在**设置 → 设备与账号**填写 token（保存在数据目录 `tenant-token.txt`，权限 0600）。

桌面端也可在**设置 → 设备与账号**本地填写/清除租户 token；token 用 Windows DPAPI 按机器范围加密保存，供系统服务的被控端与托盘进程共用。

## 2. 租户 token 与角色

管理后台「租户令牌」页面（需要权限 `tokens.read` / `tokens.write`）创建、查看、修改、吊销 token。**明文只在创建时返回一次**。

- 同一个 token 可以绑定多台设备，控制面接受并逐台列出（每台设备有独立 6 位 ID）。
- token 吊销或删除后，绑定设备立即回落为 GuestUser。
- 状态：Device 的生效角色/租户取「绑定且未吊销、未过期的最新 token」，身份/备注同样由 token 覆盖；没有绑定时为 GuestUser，租户为「未分配」。

| 角色 | 能否作为控制端 | 可见范围 | AI Agent |
|---|---|---|---|
| GuestUser | 否 | 只能被控，设备树为空 | 否 |
| TenantUser | 否 | 只能被控；显示管理端设置的身份、备注 | 否 |
| TenantManager | 是 | 当前租户下全部客户端 | 否 |
| AgentUser | 是 | 授权租户（`tenantIds`）下全部客户端 | 否 |
| ServiceUser | 是 | 所有租户的客户端（含 AgentUser）；不能看到/控制 ServiceUser 设备（含自身与其他 ServiceUser） | 是 |
| SystemAdmin | 是 | 所有角色的客户端 | 是 |

网页版视同客户端接入：使用设备证书 mTLS 访问控制面，数据面 `/ws` 用设备证书换取会话 token，不再依赖管理员 Cookie；界面按角色显示两级树（租户 → 客户端，可搜索）。未绑定 token 的 GuestUser 只显示“仅受控”提示。

### 网页控制台门禁（只能从管理端发起）

网页控制台（`/console/`）不能直接登录或浏览，只能由已登录的管理端页面发起：

1. 管理员在设备列表点「远程控制」或在工作台选中主机时，管理端调用 `POST /api/v1/console/launch`（需要 `console.connect` 权限，走管理员 Cookie + CSRF；可选 `{"deviceId":"..."}` 绑定目标被控端）。接口生成一次性启动票据，返回 `{url: "/console/?ticket=<一次性票据>[&device=<id>]", expiresAt, expiresIn}`。
2. 浏览器打开该 URL，控制面 `/console` 代理校验票据（60 秒有效、单次使用、绑定签发它的管理员登录会话和目标设备），消费票据后下发 HttpOnly 的 `airhand_console_session` Cookie（`Path=/console`，有效期不超过管理员登录会话），再 303 跳到 `/console/?device=...`。
3. 之后 `/console/` 下的静态资源、`/console/api/*` 和 `/console/ws` 都必须带有效的控制台会话 Cookie；直接访问 `/console/`（没有从管理端发起）会被送回 `/admin/`，API/WebSocket 返回 `401 console_unauthorized`。管理员退出登录后，已签发的控制台会话立即失效。

## 3. 客户端接口（设备证书 mTLS）

由客户端设备证书（自动注册后获得）认证，路径前缀 `/api/v1/client`：

| 方法与路径 | 说明 |
|---|---|
| `GET /me` | 当前设备的 6 位 ID、生效角色、租户、身份/备注、token 状态、自启动自检、在线状态 |
| `POST /report` | 上报主机名/OS/版本/Windows build/网卡/自启动自检（绑定 token 期间不覆盖 identity/remark） |
| `POST /token` | 校验并绑定租户 token（`{"token":"..."}`） |
| `DELETE /token` | 解除本机 token 绑定，回落 GuestUser |
| `POST /session-token` | 用设备证书换取数据面会话 token（给中继/Agent 用） |
| `GET /tree?q=` | 当前角色可见的两级树（租户 → 客户端）；`q` 可搜 6 位 ID、名称、身份、备注 |
| `GET /targets` | 当前角色可见的可控主机列表（供连接端下拉/树使用） |

## 4. 第三方 Open API（HTTP Header token）

认证：请求头 `X-Airhand-Token: <token>`，或 `Authorization: Bearer <token>`。token 即租户令牌，角色与可见范围同上。

| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/open/me` | token 自身的角色、租户、授权租户、身份/备注、已绑定设备数 |
| `GET /api/v1/open/tree?q=` | 两级树（租户 → 客户端），可按 6 位 ID/名称/身份/备注搜索 |
| `GET /api/v1/open/tenants` | 可见租户列表 `{items:[{id,name}]}` |
| `GET /api/v1/open/devices?q=&tenantId=` | 可见客户端列表（支持按 6 位 ID/名称/身份/备注搜索、按租户过滤） |
| `GET /api/v1/open/devices/{code}` | 按 6 位 ID 查看单台设备（含 `role`、`windowsBuild`、`network`、`posture`、`online` 等） |
| `PATCH /api/v1/open/devices/{code}` | 修改 `displayName` / `identity` / `remark` / `tags` |
| `POST /api/v1/open/devices/{code}/connect` | 解析连接信息：设备 ID、6 位 ID、中继地址/指纹、`airhand://connect?deviceId=...` 深链；非主机返回错误 |

示例：

```bash
curl -H "X-Airhand-Token: $AIRHAND_TENANT_TOKEN" \
  "https://control.example:38443/api/v1/open/devices?q=100843"
```

## 5. AI Agent 接口

需要 ServiceUser 或 SystemAdmin 角色的 token（或管理员登录 Cookie），认证同样支持 `X-Airhand-Token` / `Authorization: Bearer`；其他角色返回 403。

| 方法与路径 | 说明 |
|---|---|
| `GET|PATCH /api/v1/agent/config` | 查看/设置模型（`enabled`、`baseUrl`、`model`、`apiKey` 等；`apiKey` 只写不读） |
| `POST /api/v1/agent/test` | 测试模型连通性 |
| `GET /api/v1/agent/summary` | 受管客户端概览 |
| `GET|POST /api/v1/agent/conversations` | 会话列表 / 新建会话 |
| `GET|DELETE /api/v1/agent/conversations/{id}` | 会话详情 / 删除 |
| `POST /api/v1/agent/conversations/{id}/messages` | 发送消息；响应为 SSE 流（`text/event-stream`） |
| `POST /api/v1/agent/actions/{id}/confirm`、`/cancel` | 确认或取消需要人工确认的写操作 |
| `/api/v1/agent/workbench/tasks...` | 工作台任务（创建、查询、暂停、取消、确认、产物下载） |

桌面客户端与网页版在 ServiceUser / SystemAdmin 角色下会在设备列表顶部显示「AI 助手」入口。

## 6. 管理端 token 接口（管理员会话）

`/api/v1/tokens` 使用管理员登录 Cookie（与后台页面同一套会话）：

| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/tokens` | 当前租户的 token 列表（含绑定设备，不含明文） |
| `POST /api/v1/tokens` | 创建：`{name, role, tenantIds?, identity?, remark?, expiresAt?}`；返回 `{token, item}`，`token` 为一次性明文。`role` 取值 `tenant_user` / `tenant_manager` / `agent_user` / `service_user` / `system_admin`；创建 `service_user`/`system_admin` 需要超级管理员权限 `*` |
| `PATCH /api/v1/tokens/{id}` | 修改 `name` / `identity` / `remark` / `tenantIds`（仅 AgentUser 使用 `tenantIds`） |
| `POST /api/v1/tokens/{id}/revoke` | 吊销 token，绑定设备回落 GuestUser |

## 7. 部署镜像

发布流水线会构建多平台 Docker 镜像 `ghcr.io/<owner>/airhand-control:<version>`（同时有 `airhand-server`、`airhand-web`）。镜像构建前会先在 CI 中编译管理后台前端产物（`control/admin`），因此 `control/Dockerfile` 里的 `control/admin/dist` 无需提交。控制面容器监听 `38443`（公开 HTTPS / 管理后台）与 `38444`（内部 mTLS），数据卷 `/data`。
