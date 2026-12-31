// 与管理 API `/api/v1` 对应的数据结构（camelCase，时间为 RFC3339 字符串）。

export interface MeUser {
  userId: string
  tenantId: string
  email: string
  displayName: string
  roles: string[]
  stepUpUntil?: string | null
}

export interface Me {
  user: MeUser
  roles: string[]
  permissions: string[]
  csrfToken: string
  stepUpExpiresAt?: string | null
}

export interface AuthConfig {
  localLoginEnabled: boolean
  passkeyEnabled: boolean
  oidc: { enabled: boolean; issuer: string; clientId: string }
  controlPlaneName: string
}

export interface RoleRef {
  id: string
  name: string
}

export interface User {
  id: string
  tenantId: string
  email: string
  displayName: string
  idpSubject?: string | null
  status: string
  roles: RoleRef[]
  createdAt: string
  lastLoginAt?: string | null
}

export interface Role {
  id: string
  tenantId: string
  name: string
  description: string
  isSystem: boolean
  permissions: string[]
  createdAt: string
}

export interface DeviceGroup {
  id: string
  tenantId: string
  parentId?: string | null
  name: string
  description: string
  deviceCount: number
  createdAt: string
}

export interface Device {
  id: string
  tenantId: string
  displayName: string
  hostname: string
  os: string
  osVersion: string
  arch: string
  clientVersion: string
  deviceClass: string
  managementMode: string
  status: string
  online?: boolean
  macs?: string[]
  groupId?: string | null
  groupName?: string | null
  ownerUserId?: string | null
  tags: string[]
  certSerial?: string | null
  certFingerprint?: string | null
  certNotAfter?: string | null
  lastSeenAt?: string | null
  lastIp?: string | null
  posture?: unknown
  approvedBy?: string | null
  approvedAt?: string | null
  createdAt: string
  shortCode?: string | null
  identity?: string | null
  remark?: string | null
  role?: string | null
  roleLabel?: string | null
  tenantName?: string | null
  windowsBuild?: string | null
  network?: {
    name?: string
    ip?: string
    prefix?: number
    mask?: string
    mac?: string | null
    addresses?: { address?: string; family?: string; prefixLen?: number; netmask?: string }[]
  }[]
}

export interface TokenDevice {
  deviceId: string
  shortCode: string
  displayName: string
  hostname: string
  os: string
  status: string
  lastSeenAt?: string | null
  verifiedAt?: string | null
}

export interface ApiToken {
  id: string
  name: string
  role: string
  roleLabel: string
  tenantId: string
  tenantIds?: string[]
  identity?: string
  remark?: string
  tokenPrefix?: string
  createdAt?: string
  expiresAt?: string | null
  revokedAt?: string | null
  lastUsedAt?: string | null
  boundDeviceCount: number
  devices?: TokenDevice[]
}

export interface Enrollment {
  id: string
  tenantId: string
  deviceId?: string | null
  deviceClass: string
  displayName: string
  hostname: string
  os: string
  osVersion: string
  arch: string
  clientVersion: string
  publicKeyFingerprint: string
  auditKeyFingerprint: string
  sourceIp?: string | null
  status: string
  groupId?: string | null
  ownerUserId?: string | null
  reviewedBy?: string | null
  reviewedAt?: string | null
  reviewReason?: string | null
  createdAt: string
  expiresAt: string
}

export interface PolicyConditions {
  requireHostConsent: boolean
  requireAdminApproval: boolean
  forceRelay: boolean
  sessionMaxMinutes?: number | null
  maxConcurrentSessions?: number | null
  sourceCidrs: string[]
  timeWindows: { days: number[]; start: string; end: string; tz: string }[]
  riskRequiresPermit: string[]
}

export interface Policy {
  id: string
  tenantId: string
  name: string
  description: string
  enabled: boolean
  priority: number
  subjectKind: string
  subjectId?: string | null
  targetKind: string
  targetId?: string | null
  targetClass?: string | null
  scopes: string[]
  denyScopes: string[]
  conditions: Partial<PolicyConditions>
  createdBy?: string | null
  createdAt: string
  updatedAt: string
}

export interface SimulateResult {
  allowedScopes: string[]
  deniedScopes: string[]
  denyReason?: string | null
  matchedPolicies: { id: string; name: string; effect: string }[]
  requiresHostConsent: boolean
  requiresAdminApproval: boolean
  forceRelay: boolean
  maxSessionMinutes?: number | null
  maxConcurrentSessions?: number | null
}

export interface SessionItem {
  id: string
  tenantId: string
  grantId: string
  controllerDeviceId: string
  controllerUserId?: string | null
  targetDeviceId: string
  requestedScopes: string[]
  grantedScopes: string[]
  route: string
  status: string
  forceRelay: boolean
  startedAt?: string | null
  endedAt?: string | null
  bytesFromController: number
  bytesFromHost: number
  endReason?: string | null
  controllerIp?: string | null
  relayNode?: string | null
  createdAt: string
}

export interface Approval {
  id: string
  tenantId: string
  kind: string
  status: string
  requestedByUserId?: string | null
  requestedByDeviceId?: string | null
  targetDeviceId?: string | null
  sessionId?: number | null
  requestedScopes: string[]
  action?: { tool?: string; scope?: string; argsDigest?: string } | null
  context?: Record<string, unknown>
  reason?: string | null
  createdAt: string
  expiresAt: string
  decidedBy?: string | null
  decidedAt?: string | null
  decisionNote?: string | null
}

export interface AuditEvent {
  id: string
  tenantId: string
  ts: string
  receivedAt: string
  category: string
  eventType: string
  actorType: string
  actorUserId?: string | null
  actorDeviceId?: string | null
  agentId?: string | null
  targetDeviceId?: string | null
  sessionId?: number | null
  grantId?: string | null
  scope?: string | null
  action?: string | null
  resource?: string | null
  result: string
  risk: string
  reasonCode?: string | null
  detail?: unknown
  approvalId?: string | null
  permitId?: string | null
  sourceIp?: string | null
  deviceSeq?: number | null
  signerDeviceId?: string | null
  hash?: string
  prevHash?: string | null
  signature?: string | null
  abnormal: boolean
}

export interface AuditAnchor {
  id: string
  periodStart: string
  periodEnd: string
  firstSeq: number
  lastSeq: number
  lastHash: string
  merkleRoot: string
  signature: string
  signerKeyId: string
  createdAt: string
}

export interface AuditSink {
  id: string
  tenantId: string
  name: string
  kind: string
  endpoint: string
  filter: unknown
  enabled: boolean
  createdAt: string
  lastSuccessAt?: string | null
  lastError?: string | null
}

export interface ExportResult {
  exportId: string
  status: string
  format: string
  sizeBytes: number
  sha256: string
  downloadUrl: string
  anchorsIncluded: boolean
}

export interface Relay {
  id: string
  name: string
  endpoint: string
  version?: string | null
  status: string
  lastHeartbeatAt?: string | null
  registeredAt: string
  certSerial?: string | null
}

export interface SystemInfo {
  version: string
  protocolVersion?: number
  controlPlaneName: string
  deviceCaFingerprint: string
  serviceCaFingerprint: string
  tokenKeyId: string
  tokenKeyIds: string[]
  tokenKeys?: { kid: string; alg: string; publicKey: string }[]
  deviceCaPem: string
  serviceCaPem: string
  relay?: { endpoint: string; fingerprint: string }
  console?: { enabled: boolean; path: string }
  trustBundleVersion?: number
  endpoints: { publicListen: string; internalListen: string }
}

export interface SystemSettings {
  controlPlaneName: string
  certNames: string[]
  relay: { endpoint: string; fingerprint: string }
  console: { enabled: boolean; path: string; upstreamUrl: string; allowedOrigins: string[] }
}

export interface ListResponse<T> {
  items: T[]
  nextCursor?: string | null
}

export interface AgentConfig {
  enabled: boolean
  configured: boolean
  provider: string
  baseUrl: string
  model: string
  apiKeySet: boolean
  apiKeyLast4: string
  maxOutputTokens: number
  timeoutSeconds: number
  maxSteps: number
  allowedHosts: string[]
  features?: { assistant?: boolean; remoteAgent?: boolean }
}

export interface AgentSummary {
  agentDevices: number
  agentDevicesOnline: number
  auditCalls24h: number
  pendingApprovals: number
  pendingActions: number
}

export interface AgentConversation {
  id: string
  title: string
  createdAt: string
  updatedAt: string
}

export interface AgentMessage {
  id: string
  role: string
  content: {
    role?: string
    content?: string | null
    tool_calls?: { id?: string; function?: { name?: string; arguments?: string } }[]
    tool_call_id?: string
    name?: string
  }
  createdAt: string
}

export interface AgentAction {
  id: string
  tool: string
  args: Record<string, unknown>
  status: string
  result?: unknown
  createdAt: string
  decidedAt?: string | null
}

export interface AgentConversationDetail {
  conversation: AgentConversation
  messages: AgentMessage[]
  actions: AgentAction[]
}

export interface AgentTask {
  id: string
  deviceId: string
  deviceName?: string | null
  userId: string
  prompt: string
  mode?: string
  paused?: boolean
  status: string
  error?: string | null
  deadlineAt?: string | null
  tokenBudget?: number
  tokensUsed?: number
  /** ask 模式下正在等待用户确认工具调用（重连/刷新时用于恢复确认卡片） */
  awaitingConfirm?: boolean
  pendingConfirm?: { id?: string; name?: string; arguments?: unknown } | null
  createdAt: string
  updatedAt: string
  endedAt?: string | null
}

export interface AgentTaskStep {
  id: string
  seq: number
  kind: string
  payload: Record<string, unknown>
  createdAt: string
}

export interface AgentTaskDetail {
  task: AgentTask
  steps: AgentTaskStep[]
}
