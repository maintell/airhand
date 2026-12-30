import { useMemo, useState } from 'react'
import { del, get, patch, post } from '../api'
import { canDo, SCOPES, scopeLabel, shortId, statusText } from '../format'
import type {
  Device,
  DeviceGroup,
  ListResponse,
  Me,
  Policy,
  PolicyConditions,
  Role,
  SimulateResult,
  User,
} from '../types'
import {
  Badge,
  Chip,
  ConfirmDialog,
  Drawer,
  Empty,
  ErrorNote,
  Field,
  Loading,
  PageHead,
  useAsync,
  useToast,
} from '../ui'

interface TimeWindow {
  days: number[]
  start: string
  end: string
  tz: string
}

const TZ_OPTIONS = ['Asia/Shanghai', 'UTC', 'Asia/Tokyo', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles']
const WEEKDAYS = [
  { d: 1, label: '一' },
  { d: 2, label: '二' },
  { d: 3, label: '三' },
  { d: 4, label: '四' },
  { d: 5, label: '五' },
  { d: 6, label: '六' },
  { d: 7, label: '日' },
]

interface Lookups {
  roles: Role[]
  users: User[]
  groups: DeviceGroup[]
  devices: Device[]
}

export function Policies({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const state = useAsync(() => get<ListResponse<Policy>>('/api/v1/policies'), [])
  const lookups = useAsync<Lookups>(async () => {
    const empty = { items: [] as never[] }
    const [roles, users, groups, devices] = await Promise.all([
      can('roles.read') ? get<ListResponse<Role>>('/api/v1/roles').catch(() => empty) : Promise.resolve({ items: [] as Role[] }),
      can('users.read') ? get<ListResponse<User>>('/api/v1/users').catch(() => empty) : Promise.resolve({ items: [] as User[] }),
      can('groups.read') ? get<ListResponse<DeviceGroup>>('/api/v1/device-groups').catch(() => empty) : Promise.resolve({ items: [] as DeviceGroup[] }),
      can('devices.read') ? get<ListResponse<Device>>('/api/v1/devices').catch(() => empty) : Promise.resolve({ items: [] as Device[] }),
    ])
    return { roles: roles.items, users: users.items, groups: groups.items, devices: devices.items }
  }, [])

  const [editing, setEditing] = useState<Policy | 'new' | null>(null)
  const [simulateOpen, setSimulateOpen] = useState(false)
  const policies = state.data?.items ?? []
  const lk: Lookups = lookups.data ?? { roles: [], users: [], groups: [], devices: [] }

  const roleMap = useMemo(() => new Map(lk.roles.map((r) => [r.id, r.name])), [lk.roles])
  const userMap = useMemo(() => new Map(lk.users.map((u) => [u.id, u.displayName || u.email])), [lk.users])
  const groupMap = useMemo(() => new Map(lk.groups.map((g) => [g.id, g.name])), [lk.groups])
  const deviceMap = useMemo(() => new Map(lk.devices.map((d) => [d.id, d.displayName])), [lk.devices])

  const subjectText = (p: Policy) => {
    if (p.subjectKind === 'all') return '全部用户'
    if (p.subjectKind === 'role') return `角色 · ${roleMap.get(p.subjectId ?? '') ?? shortId(p.subjectId)}`
    return `用户 · ${userMap.get(p.subjectId ?? '') ?? shortId(p.subjectId)}`
  }
  const targetText = (p: Policy) => {
    if (p.targetKind === 'all') return '全部设备'
    if (p.targetKind === 'class') return `类型 · ${statusText(p.targetClass)}`
    if (p.targetKind === 'group') return `分组 · ${groupMap.get(p.targetId ?? '') ?? shortId(p.targetId)}`
    return `设备 · ${deviceMap.get(p.targetId ?? '') ?? shortId(p.targetId)}`
  }

  return (
    <>
      <PageHead
        title="策略"
        actions={
          <>
            {can('policies.read') && (
              <button className="btn" onClick={() => setSimulateOpen(true)}>
                试算
              </button>
            )}
            {can('policies.write') && (
              <button className="btn primary" onClick={() => setEditing('new')}>
                新建策略
              </button>
            )}
          </>
        }
      />
      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <div className="table-wrap">
          {policies.length === 0 ? (
            <Empty />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>策略</th>
                  <th>启用</th>
                  <th>优先级</th>
                  <th>主体</th>
                  <th>目标</th>
                  <th>允许 / 拒绝</th>
                  <th>条件</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((p) => (
                  <tr key={p.id} className="clickable" onClick={() => setEditing(p)}>
                    <td>
                      <div className="main-cell">{p.name}</div>
                      {p.description && <div className="sub-cell">{p.description}</div>}
                    </td>
                    <td>{p.enabled ? <Badge tone="ok" dot>启用</Badge> : <Badge tone="muted" dot>停用</Badge>}</td>
                    <td className="num">{p.priority}</td>
                    <td>{subjectText(p)}</td>
                    <td>{targetText(p)}</td>
                    <td>
                      <span className="num">{p.scopes.length}</span>
                      {p.denyScopes.length > 0 && <span className="muted"> / {p.denyScopes.length} 拒绝</span>}
                    </td>
                    <td>
                      <ConditionSummary cond={p.conditions} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {editing && (
        <PolicyEditor
          policy={editing === 'new' ? null : editing}
          me={me}
          lookups={lk}
          onClose={() => setEditing(null)}
          onSaved={(msg) => {
            toast.push(msg, 'ok')
            setEditing(null)
            state.reload()
          }}
        />
      )}
      {simulateOpen && <SimulateDrawer lookups={lk} onClose={() => setSimulateOpen(false)} />}
    </>
  )
}

function ConditionSummary({ cond }: { cond: Partial<PolicyConditions> }) {
  const chips: string[] = []
  if (cond.forceRelay) chips.push('强制中继')
  if (cond.requireHostConsent) chips.push('主机同意')
  if (cond.requireAdminApproval) chips.push('管理员审批')
  if (cond.sessionMaxMinutes) chips.push(`≤${cond.sessionMaxMinutes} 分`)
  if (cond.maxConcurrentSessions) chips.push(`并发 ${cond.maxConcurrentSessions}`)
  if ((cond.sourceCidrs ?? []).length) chips.push(`CIDR ${cond.sourceCidrs!.length}`)
  if ((cond.timeWindows ?? []).length) chips.push(`时段 ${cond.timeWindows!.length}`)
  if ((cond.riskRequiresPermit ?? []).length) chips.push(`风险许可 ${cond.riskRequiresPermit!.length}`)
  if (chips.length === 0) return <span className="muted">—</span>
  return (
    <span className="chips">
      {chips.map((c) => (
        <Chip key={c}>{c}</Chip>
      ))}
    </span>
  )
}

function ScopePicker({
  value,
  onChange,
  disabled = false,
}: {
  value: string[]
  onChange: (v: string[]) => void
  disabled?: boolean
}) {
  const toggle = (name: string) => {
    if (disabled) return
    onChange(value.includes(name) ? value.filter((x) => x !== name) : [...value, name])
  }
  const groups = useMemo(() => {
    const m = new Map<string, typeof SCOPES>()
    for (const s of SCOPES) {
      if (!m.has(s.group)) m.set(s.group, [])
      m.get(s.group)!.push(s)
    }
    return [...m.entries()]
  }, [])
  return (
    <div className="checkbox-grid" style={{ maxHeight: 230 }}>
      {groups.flatMap(([group, items]) =>
        items.map((s, idx) => (
          <label key={s.name} title={s.name} style={{ marginLeft: idx === 0 && group !== '桌面' ? 0 : 0 }}>
            <input type="checkbox" checked={value.includes(s.name)} disabled={disabled} onChange={() => toggle(s.name)} />
            <span>
              {s.label}
              <span className="muted" style={{ fontSize: 10.5, marginLeft: 4 }}>
                {s.name}
              </span>
            </span>
          </label>
        )),
      )}
    </div>
  )
}

function PolicyEditor({
  policy,
  me,
  lookups,
  onClose,
  onSaved,
}: {
  policy: Policy | null
  me: Me
  lookups: Lookups
  onClose: () => void
  onSaved: (msg: string) => void
}) {
  const can = (p: string) => canDo(me, p)
  const readOnly = !can('policies.write')
  const c = policy?.conditions ?? {}
  const [name, setName] = useState(policy?.name ?? '')
  const [description, setDescription] = useState(policy?.description ?? '')
  const [enabled, setEnabled] = useState(policy?.enabled ?? true)
  const [priority, setPriority] = useState(String(policy?.priority ?? 100))
  const [subjectKind, setSubjectKind] = useState(policy?.subjectKind ?? 'all')
  const [subjectId, setSubjectId] = useState(policy?.subjectId ?? '')
  const [targetKind, setTargetKind] = useState(policy?.targetKind ?? 'all')
  const [targetId, setTargetId] = useState(policy?.targetId ?? '')
  const [targetClass, setTargetClass] = useState(policy?.targetClass ?? 'host')
  const [scopes, setScopes] = useState<string[]>(policy?.scopes ?? [])
  const [denyScopes, setDenyScopes] = useState<string[]>(policy?.denyScopes ?? [])
  const [hostConsent, setHostConsent] = useState(c.requireHostConsent ?? false)
  const [adminApproval, setAdminApproval] = useState(c.requireAdminApproval ?? false)
  const [forceRelay, setForceRelay] = useState(c.forceRelay ?? false)
  const [maxMinutes, setMaxMinutes] = useState(c.sessionMaxMinutes != null ? String(c.sessionMaxMinutes) : '')
  const [maxConcurrent, setMaxConcurrent] = useState(c.maxConcurrentSessions != null ? String(c.maxConcurrentSessions) : '')
  const [cidrs, setCidrs] = useState((c.sourceCidrs ?? []).join('\n'))
  const [windows, setWindows] = useState<TimeWindow[]>(
    (c.timeWindows ?? []).map((w) => ({ days: w.days, start: w.start, end: w.end, tz: w.tz })),
  )
  const [riskScopes, setRiskScopes] = useState<string[]>(c.riskRequiresPermit ?? [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)

  const save = async () => {
    if (!name.trim()) {
      setError('请输入策略名称')
      return
    }
    if (scopes.length === 0) {
      setError('至少选择一个允许 scope')
      return
    }
    if ((subjectKind === 'role' || subjectKind === 'user') && !subjectId) {
      setError('请选择主体')
      return
    }
    if ((targetKind === 'group' || targetKind === 'device') && !targetId) {
      setError('请选择目标')
      return
    }
    const conditions: PolicyConditions = {
      requireHostConsent: hostConsent,
      requireAdminApproval: adminApproval,
      forceRelay,
      sessionMaxMinutes: maxMinutes === '' ? null : Number(maxMinutes),
      maxConcurrentSessions: maxConcurrent === '' ? null : Number(maxConcurrent),
      sourceCidrs: cidrs
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
      timeWindows: windows,
      riskRequiresPermit: riskScopes,
    }
    const body = {
      name: name.trim(),
      description,
      enabled,
      priority: Number(priority) || 0,
      subjectKind,
      subjectId: subjectKind === 'all' ? null : subjectId || null,
      targetKind,
      targetId: targetKind === 'group' || targetKind === 'device' ? targetId || null : null,
      targetClass: targetKind === 'class' ? targetClass : null,
      scopes,
      denyScopes,
      conditions,
    }
    setBusy(true)
    setError('')
    try {
      if (policy) {
        await patch(`/api/v1/policies/${policy.id}`, body)
        onSaved('策略已保存')
      } else {
        await post('/api/v1/policies', body)
        onSaved('策略已创建')
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  const addWindow = () => setWindows((ws) => [...ws, { days: [1, 2, 3, 4, 5], start: '09:00', end: '18:00', tz: 'Asia/Shanghai' }])
  const updateWindow = (i: number, patchW: Partial<TimeWindow>) =>
    setWindows((ws) => ws.map((w, idx) => (idx === i ? { ...w, ...patchW } : w)))

  const subjectOptions =
    subjectKind === 'role'
      ? lookups.roles.map((r) => ({ id: r.id, label: `${r.name}` }))
      : subjectKind === 'user'
        ? lookups.users.map((u) => ({ id: u.id, label: `${u.displayName} (${u.email})` }))
        : []
  const targetOptions =
    targetKind === 'group'
      ? lookups.groups.map((g) => ({ id: g.id, label: g.name }))
      : targetKind === 'device'
        ? lookups.devices.map((d) => ({ id: d.id, label: `${d.displayName} · ${statusText(d.deviceClass)}` }))
        : []

  return (
    <Drawer
      title={policy ? policy.name : '新建策略'}
      onClose={onClose}
      footer={
        can('policies.write') ? (
          <>
            {policy && (
              <button className="btn danger" style={{ marginRight: 'auto' }} onClick={() => setConfirmDelete(true)}>
                删除
              </button>
            )}
            <button className="btn ghost" onClick={onClose}>
              取消
            </button>
            <button className="btn primary" onClick={save} disabled={busy || readOnly}>
              {busy ? '保存中…' : '保存'}
            </button>
          </>
        ) : undefined
      }
    >
      <div className="form-grid">
        <Field label="名称" className="span-2">
          <input className="input" autoFocus value={name} disabled={readOnly} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="说明" className="span-2">
          <input className="input" value={description} disabled={readOnly} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Field label="优先级" hint="数字越小越先匹配；默认 100">
          <input className="input" type="number" value={priority} disabled={readOnly} onChange={(e) => setPriority(e.target.value)} />
        </Field>
        <Field label="启用">
          <label className="check" style={{ height: 32 }}>
            <input type="checkbox" checked={enabled} disabled={readOnly} onChange={(e) => setEnabled(e.target.checked)} />
            <span>{enabled ? '启用' : '停用'}</span>
          </label>
        </Field>

        <Field label="主体类型">
          <select className="select" value={subjectKind} disabled={readOnly} onChange={(e) => { setSubjectKind(e.target.value); setSubjectId('') }}>
            <option value="all">全部用户</option>
            <option value="role">按角色</option>
            <option value="user">按用户</option>
          </select>
        </Field>
        <Field label="主体">
          {subjectKind === 'all' ? (
            <input className="input" value="—" disabled />
          ) : subjectOptions.length > 0 ? (
            <select className="select" value={subjectId} disabled={readOnly} onChange={(e) => setSubjectId(e.target.value)}>
              <option value="">请选择</option>
              {subjectOptions.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.label}
                </option>
              ))}
            </select>
          ) : (
            <input className="input mono" placeholder="主体 ID" value={subjectId} disabled={readOnly} onChange={(e) => setSubjectId(e.target.value)} />
          )}
        </Field>

        <Field label="目标类型">
          <select className="select" value={targetKind} disabled={readOnly} onChange={(e) => { setTargetKind(e.target.value); setTargetId('') }}>
            <option value="all">全部设备</option>
            <option value="class">按设备类型</option>
            <option value="group">按设备分组</option>
            <option value="device">按设备</option>
          </select>
        </Field>
        <Field label="目标">
          {targetKind === 'all' ? (
            <input className="input" value="—" disabled />
          ) : targetKind === 'class' ? (
            <select className="select" value={targetClass} disabled={readOnly} onChange={(e) => setTargetClass(e.target.value)}>
              <option value="host">被控端 · host</option>
              <option value="controller">主控端 · controller</option>
              <option value="web">网页端 · web</option>
              <option value="agent">智能体 · agent</option>
            </select>
          ) : targetOptions.length > 0 ? (
            <select className="select" value={targetId} disabled={readOnly} onChange={(e) => setTargetId(e.target.value)}>
              <option value="">请选择</option>
              {targetOptions.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.label}
                </option>
              ))}
            </select>
          ) : (
            <input className="input mono" placeholder="目标 ID" value={targetId} disabled={readOnly} onChange={(e) => setTargetId(e.target.value)} />
          )}
        </Field>
      </div>

      <div className="section">
        <div className="section-title">允许 scope（{scopes.length}）</div>
        <ScopePicker value={scopes} onChange={setScopes} disabled={readOnly} />
      </div>
      <div className="section">
        <div className="section-title">拒绝 scope（{denyScopes.length}）</div>
        <ScopePicker value={denyScopes} onChange={setDenyScopes} disabled={readOnly} />
      </div>

      <div className="section">
        <div className="section-title">条件</div>
        <div className="row wrap" style={{ gap: '8px 18px', marginBottom: 12 }}>
          <label className="check">
            <input type="checkbox" checked={hostConsent} disabled={readOnly} onChange={(e) => setHostConsent(e.target.checked)} />
            需要主机同意
          </label>
          <label className="check">
            <input type="checkbox" checked={adminApproval} disabled={readOnly} onChange={(e) => setAdminApproval(e.target.checked)} />
            需要管理员审批
          </label>
          <label className="check">
            <input type="checkbox" checked={forceRelay} disabled={readOnly} onChange={(e) => setForceRelay(e.target.checked)} />
            强制走中继
          </label>
        </div>
        <div className="form-grid">
          <Field label="会话最长（分钟）" hint="1–720，留空不限">
            <input className="input" type="number" min={1} max={720} value={maxMinutes} disabled={readOnly} onChange={(e) => setMaxMinutes(e.target.value)} />
          </Field>
          <Field label="最大并发会话" hint="1–64，留空不限">
            <input className="input" type="number" min={1} max={64} value={maxConcurrent} disabled={readOnly} onChange={(e) => setMaxConcurrent(e.target.value)} />
          </Field>
          <Field label="来源 CIDR" hint="每行一个，如 10.0.0.0/8" className="span-2">
            <textarea className="textarea mono" rows={2} value={cidrs} disabled={readOnly} onChange={(e) => setCidrs(e.target.value)} />
          </Field>
        </div>

        <div style={{ marginTop: 12 }}>
          <div className="row" style={{ marginBottom: 6 }}>
            <span className="field">
              <label>时间段</label>
            </span>
            <span className="grow" />
            {!readOnly && (
              <button className="btn sm" onClick={addWindow}>
                添加时段
              </button>
            )}
          </div>
          {windows.length === 0 && <div className="muted" style={{ fontSize: 12.5 }}>不限时段</div>}
          {windows.map((w, i) => (
            <div key={i} className="builder-row">
              <div className="day-toggles">
                {WEEKDAYS.map((d) => (
                  <button
                    key={d.d}
                    type="button"
                    className={w.days.includes(d.d) ? 'on' : ''}
                    disabled={readOnly}
                    onClick={() =>
                      updateWindow(i, {
                        days: w.days.includes(d.d) ? w.days.filter((x) => x !== d.d) : [...w.days, d.d].sort((a, b) => a - b),
                      })
                    }
                  >
                    {d.label}
                  </button>
                ))}
              </div>
              <input className="input mono" style={{ width: 64 }} value={w.start} disabled={readOnly} onChange={(e) => updateWindow(i, { start: e.target.value })} />
              <span className="muted">–</span>
              <input className="input mono" style={{ width: 64 }} value={w.end} disabled={readOnly} onChange={(e) => updateWindow(i, { end: e.target.value })} />
              <select className="select select-sm" value={w.tz} disabled={readOnly} onChange={(e) => updateWindow(i, { tz: e.target.value })}>
                {TZ_OPTIONS.map((tz) => (
                  <option key={tz} value={tz}>
                    {tz}
                  </option>
                ))}
              </select>
              {!readOnly && (
                <button className="icon-btn" onClick={() => setWindows((ws) => ws.filter((_, idx) => idx !== i))} aria-label="删除时段">
                  ×
                </button>
              )}
            </div>
          ))}
        </div>

        <div style={{ marginTop: 12 }}>
          <div className="section-title">高风险需许可的 scope</div>
          <div className="chips">
            {SCOPES.map((s) => {
              const on = riskScopes.includes(s.name)
              return (
                <button
                  key={s.name}
                  type="button"
                  className="btn sm"
                  style={{
                    height: 22,
                    padding: '0 7px',
                    fontSize: 11,
                    fontFamily: 'var(--mono)',
                    background: on ? 'var(--warn-soft)' : undefined,
                    borderColor: on ? '#e3c68d' : undefined,
                    color: on ? 'var(--warn)' : undefined,
                  }}
                  disabled={readOnly}
                  onClick={() => setRiskScopes(on ? riskScopes.filter((x) => x !== s.name) : [...riskScopes, s.name])}
                  title={scopeLabel(s.name)}
                >
                  {s.name}
                </button>
              )
            })}
          </div>
        </div>
      </div>
      {error && <div className="form-error">{error}</div>}

      {confirmDelete && policy && (
        <ConfirmDialog
          title="删除策略"
          message={`确认删除策略「${policy.name}」？`}
          confirmLabel="删除"
          danger
          onCancel={() => setConfirmDelete(false)}
          onConfirm={async () => {
            await del(`/api/v1/policies/${policy.id}`)
            onSaved('策略已删除')
          }}
        />
      )}
    </Drawer>
  )
}

function SimulateDrawer({ lookups, onClose }: { lookups: Lookups; onClose: () => void }) {
  const [userId, setUserId] = useState('')
  const [targetDeviceId, setTargetDeviceId] = useState('')
  const [requested, setRequested] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<SimulateResult | null>(null)

  const run = async () => {
    if (!userId || !targetDeviceId) {
      setError('请选择用户和目标设备')
      return
    }
    setBusy(true)
    setError('')
    try {
      const res = await post<SimulateResult>('/api/v1/policies/simulate', {
        userId,
        targetDeviceId,
        requestedScopes: requested,
      })
      setResult(res)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Drawer
      title="策略试算"
      onClose={onClose}
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            关闭
          </button>
          <button className="btn primary" onClick={run} disabled={busy}>
            {busy ? '计算中…' : '试算'}
          </button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="用户">
          <select className="select" value={userId} onChange={(e) => setUserId(e.target.value)}>
            <option value="">请选择</option>
            {lookups.users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.displayName} ({u.email})
              </option>
            ))}
          </select>
        </Field>
        <Field label="目标设备">
          <select className="select" value={targetDeviceId} onChange={(e) => setTargetDeviceId(e.target.value)}>
            <option value="">请选择</option>
            {lookups.devices.map((d) => (
              <option key={d.id} value={d.id}>
                {d.displayName} · {statusText(d.deviceClass)}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <div className="section">
        <div className="section-title">请求 scope（不选则按全部 scope 试算）</div>
        <ScopePicker value={requested} onChange={setRequested} />
      </div>
      {error && <div className="form-error">{error}</div>}
      {result && (
        <div className="section">
          <div className="section-title">结果</div>
          <div className="row wrap" style={{ marginBottom: 8 }}>
            {result.requiresHostConsent && <Chip>主机同意</Chip>}
            {result.requiresAdminApproval && <Chip>管理员审批</Chip>}
            {result.forceRelay && <Chip>强制中继</Chip>}
            {result.maxSessionMinutes != null && <Chip>≤ {result.maxSessionMinutes} 分</Chip>}
            {result.maxConcurrentSessions != null && <Chip>并发 {result.maxConcurrentSessions}</Chip>}
          </div>
          <div style={{ marginBottom: 8 }}>
            <span className="muted" style={{ fontSize: 12 }}>允许</span>
            <div className="chips" style={{ marginTop: 4 }}>
              {result.allowedScopes.length ? result.allowedScopes.map((s) => <Chip key={s}>{s}</Chip>) : <span className="muted">无</span>}
            </div>
          </div>
          <div style={{ marginBottom: 8 }}>
            <span className="muted" style={{ fontSize: 12 }}>拒绝</span>
            <div className="chips" style={{ marginTop: 4 }}>
              {result.deniedScopes.length ? result.deniedScopes.map((s) => <Chip key={s} warn>{s}</Chip>) : <span className="muted">无</span>}
            </div>
            {result.denyReason && <div className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>{result.denyReason}</div>}
          </div>
          <div>
            <span className="muted" style={{ fontSize: 12 }}>命中策略</span>
            {result.matchedPolicies.length === 0 ? (
              <div className="muted" style={{ fontSize: 12.5 }}>无</div>
            ) : (
              <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                {result.matchedPolicies.map((p) => (
                  <li key={p.id}>
                    {p.name} <span className="muted">({p.effect})</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </Drawer>
  )
}
