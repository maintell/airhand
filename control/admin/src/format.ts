// 展示用的常量与格式化辅助：scope/权限/角色中文名、时间与状态文本。

export interface ScopeMeta {
  name: string
  label: string
  group: string
}

export const SCOPES: ScopeMeta[] = [
  { name: 'screen.view', label: '查看屏幕', group: '桌面' },
  { name: 'input.control', label: '键鼠控制', group: '桌面' },
  { name: 'clipboard.text', label: '剪贴板文本', group: '桌面' },
  { name: 'file.read', label: '读取文件', group: '文件' },
  { name: 'file.write', label: '写入文件', group: '文件' },
  { name: 'audio.listen', label: '监听音频', group: '音频' },
  { name: 'audio.mic', label: '麦克风', group: '音频' },
  { name: 'terminal.interactive', label: '交互终端', group: '系统' },
  { name: 'app.launch', label: '启动应用', group: '系统' },
  { name: 'display.virtual', label: '虚拟显示器', group: '桌面' },
  { name: 'privacy.mode', label: '隐私模式', group: '桌面' },
  { name: 'power.control', label: '电源控制', group: '系统' },
  { name: 'agent.screen', label: '智能体·屏幕', group: '智能体' },
  { name: 'agent.input', label: '智能体·输入', group: '智能体' },
  { name: 'agent.files', label: '智能体·文件', group: '智能体' },
  { name: 'agent.clipboard', label: '智能体·剪贴板', group: '智能体' },
  { name: 'agent.terminal', label: '智能体·终端', group: '智能体' },
  { name: 'agent.exec', label: '智能体·执行', group: '智能体' },
]

export const SCOPE_NAMES = SCOPES.map((s) => s.name)

export function scopeLabel(name: string): string {
  const meta = SCOPES.find((s) => s.name === name)
  return meta ? `${meta.label}` : name
}

export interface PermissionMeta {
  name: string
  label: string
  group: string
}

export const PERMISSIONS: PermissionMeta[] = [
  { name: 'devices.read', label: '查看设备', group: '设备' },
  { name: 'devices.write', label: '修改设备', group: '设备' },
  { name: 'devices.approve', label: '批准设备', group: '设备' },
  { name: 'devices.revoke', label: '停用与吊销', group: '设备' },
  { name: 'groups.read', label: '查看分组', group: '设备' },
  { name: 'groups.write', label: '管理分组', group: '设备' },
  { name: 'enrollments.read', label: '查看入网', group: '设备' },
  { name: 'enrollments.approve', label: '审批入网', group: '设备' },
  { name: 'users.read', label: '查看用户', group: '身份' },
  { name: 'users.write', label: '管理用户', group: '身份' },
  { name: 'roles.read', label: '查看角色', group: '身份' },
  { name: 'roles.write', label: '管理角色', group: '身份' },
  { name: 'policies.read', label: '查看策略', group: '授权' },
  { name: 'policies.write', label: '编辑策略', group: '授权' },
  { name: 'sessions.read', label: '查看会话', group: '授权' },
  { name: 'sessions.disconnect', label: '断开会话', group: '授权' },
  { name: 'approvals.read', label: '查看审批', group: '授权' },
  { name: 'approvals.decide', label: '处理审批', group: '授权' },
  { name: 'console.connect', label: '网页远程控制', group: '授权' },
  { name: 'agent.use', label: '使用管理助手', group: '智能' },
  { name: 'audit.read', label: '查看审计', group: '审计' },
  { name: 'audit.export', label: '导出审计', group: '审计' },
  { name: 'audit.sinks.manage', label: '管理出口', group: '审计' },
  { name: 'settings.read', label: '查看设置', group: '系统' },
  { name: 'settings.write', label: '修改设置', group: '系统' },
  { name: 'relays.read', label: '查看中继', group: '系统' },
]

export function permissionLabel(name: string): string {
  if (name === '*') return '全部权限'
  return PERMISSIONS.find((p) => p.name === name)?.label ?? name
}

export const ROLE_LABELS: Record<string, string> = {
  super_admin: '超级管理员',
  security_admin: '安全管理员',
  device_admin: '设备管理员',
  auditor: '审计员',
  operator: '运维操作员',
  end_user: '普通用户',
}

export function roleLabel(name: string): string {
  return ROLE_LABELS[name] ?? name
}

export const ROLE_LABELS_DESC: Record<string, string> = {
  super_admin: '租户全部权限',
  security_admin: '策略、审批、审计与出口',
  device_admin: '设备、分组与入网审批',
  auditor: '只读审计与策略',
  operator: '会话查看与断开',
  end_user: '普通终端用户',
}

const STATUS_TEXT: Record<string, string> = {
  active: '活跃',
  suspended: '已暂停',
  revoked: '已吊销',
  pending: '待处理',
  approved: '已批准',
  denied: '已拒绝',
  expired: '已过期',
  closed: '已关闭',
  online: '在线',
  offline: '离线',
  enabled: '启用',
  disabled: '禁用',
  valid: '有效',
  open: '进行中',
  success: '成功',
  failure: '失败',
  failed: '失败',
  error: '错误',
  allow: '允许',
  deny: '拒绝',
  relay: '中继',
  direct: '直连',
  host: '被控端',
  controller: '主控端',
  web: '网页端',
  agent: '智能体',
  managed: '受管',
  byod: '自带设备',
  connect: '连接',
  action: '动作',
  low: '低',
  medium: '中',
  high: '高',
  critical: '严重',
  info: '信息',
}

export function statusText(s: string | null | undefined): string {
  if (!s) return '—'
  return STATUS_TEXT[s] ?? s
}

export function canDo(me: { permissions: string[] }, perm: string): boolean {
  return me.permissions.includes('*') || me.permissions.includes(perm)
}

export function statusTone(s: string | null | undefined): 'ok' | 'warn' | 'bad' | 'info' | 'muted' {
  switch (s) {
    case 'active':
    case 'approved':
    case 'online':
    case 'enabled':
    case 'valid':
    case 'success':
    case 'open':
    case 'allow':
      return 'ok'
    case 'suspended':
    case 'pending':
    case 'medium':
    case 'high':
    case 'direct':
      return 'warn'
    case 'revoked':
    case 'denied':
    case 'failure':
    case 'failed':
    case 'error':
    case 'critical':
      return 'bad'
    case 'relay':
    case 'host':
    case 'controller':
      return 'info'
    default:
      return 'muted'
  }
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function fmtTimeSec(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function relTime(iso?: string | null): string {
  if (!iso) return '—'
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return iso
  const diff = Date.now() - t
  if (diff < 0) return fmtTime(iso)
  const min = Math.floor(diff / 60000)
  if (min < 1) return '刚刚'
  if (min < 60) return `${min} 分钟前`
  const h = Math.floor(min / 60)
  if (h < 24) return `${h} 小时前`
  const d = Math.floor(h / 24)
  if (d < 30) return `${d} 天前`
  return fmtTime(iso)
}

export function shortId(id?: string | null, n = 8): string {
  if (!id) return '—'
  return id.length > n ? id.slice(0, n) : id
}

export function shortHash(h?: string | null): string {
  if (!h) return '—'
  return h.length > 12 ? `${h.slice(0, 12)}…` : h
}

export function fmtBytes(n: number): string {
  if (!n) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i += 1
  }
  return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`
}

export function duration(start?: string | null, end?: string | null): string {
  if (!start) return '—'
  const a = new Date(start).getTime()
  const b = end ? new Date(end).getTime() : Date.now()
  if (Number.isNaN(a) || Number.isNaN(b)) return '—'
  const sec = Math.max(0, Math.floor((b - a) / 1000))
  if (sec < 60) return `${sec} 秒`
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min} 分`
  return `${Math.floor(min / 60)} 小时 ${min % 60} 分`
}

export function splitTags(s: string): string[] {
  return s
    .split(/[,，\s]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}

export function datetimeLocalValue(ms: number): string {
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function toRFC3339(local: string): string | undefined {
  if (!local) return undefined
  const d = new Date(local)
  if (Number.isNaN(d.getTime())) return undefined
  return d.toISOString()
}
