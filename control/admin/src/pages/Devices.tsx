import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { errorText, get, patch, post } from '../api'
import {
  canDo,
  fmtTime,
  fmtTimeSec,
  relTime,
  shortId,
  splitTags,
  statusText,
} from '../format'
import type { Device, DeviceGroup, ListResponse, Me, SessionItem, SimulateResult, SystemInfo, User } from '../types'
import {
  Badge,
  Chip,
  ConfirmDialog,
  Drawer,
  Empty,
  ErrorNote,
  Field,
  Loading,
  Modal,
  PageHead,
  ReasonDialog,
  Status,
  useAsync,
  useToast,
} from '../ui'

interface Props {
  me: Me
}

export function Devices({ me }: Props) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const [qInput, setQInput] = useState('')
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('')
  const [online, setOnline] = useState('')
  const [deviceClass, setDeviceClass] = useState('')
  const [groupId, setGroupId] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [detailId, setDetailId] = useState<string | null>(null)
  const [remoteDevice, setRemoteDevice] = useState<Device | null>(null)
  const info = useAsync(() => get<SystemInfo>('/api/v1/system/info').catch(() => null), [])
  const consoleCfg = info.data?.console
  const canRemote = can('console.connect') && !!consoleCfg?.enabled

  useEffect(() => {
    const t = window.setTimeout(() => setQ(qInput.trim()), 250)
    return () => window.clearTimeout(t)
  }, [qInput])

  const devicesState = useAsync(
    () =>
      get<ListResponse<Device>>('/api/v1/devices', {
        q: q || undefined,
        status: status || undefined,
        online: online || undefined,
        class: deviceClass || undefined,
        groupId: groupId || undefined,
      }),
    [q, status, online, deviceClass, groupId],
  )
  // 在线状态来自客户端心跳，定时刷新列表让在线/离线保持实时
  useEffect(() => {
    const t = window.setInterval(() => devicesState.reload(), 15_000)
    return () => window.clearInterval(t)
  }, [devicesState.reload])

  const lookups = useAsync(async () => {
    const empty = { items: [] as DeviceGroup[] }
    const [groups, users] = await Promise.all([
      can('groups.read') ? get<ListResponse<DeviceGroup>>('/api/v1/device-groups').catch(() => empty) : Promise.resolve(empty),
      can('users.read') ? get<ListResponse<User>>('/api/v1/users').catch(() => ({ items: [] as User[] })) : Promise.resolve({ items: [] as User[] }),
    ])
    return { groups: groups.items, users: users.items }
  }, [])

  const groups = lookups.data?.groups ?? []
  const users = lookups.data?.users ?? []
  const groupMap = useMemo(() => new Map(groups.map((g) => [g.id, g.name])), [groups])
  const userMap = useMemo(() => new Map(users.map((u) => [u.id, u.displayName || u.email])), [users])

  const items = devicesState.data?.items ?? []
  const canBulk = can('devices.write') || can('devices.revoke')

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const allChecked = items.length > 0 && items.every((d) => selected.has(d.id))
  const toggleAll = () => {
    setSelected(allChecked ? new Set() : new Set(items.map((d) => d.id)))
  }

  const changed = () => {
    devicesState.reload()
    lookups.reload()
  }

  return (
    <>
      <PageHead title="设备" />
      <div className="toolbar">
        <input
          className="input grow"
          placeholder="搜索 6 位 ID、名称、主机名、身份、备注、系统"
          value={qInput}
          onChange={(e) => setQInput(e.target.value)}
        />
        <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">全部状态</option>
          <option value="active">活跃</option>
          <option value="suspended">已暂停</option>
          <option value="revoked">已吊销</option>
        </select>
        <select className="select" value={online} onChange={(e) => setOnline(e.target.value)}>
          <option value="">全部在线状态</option>
          <option value="true">在线</option>
          <option value="false">离线</option>
        </select>
        <select className="select" value={deviceClass} onChange={(e) => setDeviceClass(e.target.value)}>
          <option value="">全部类型</option>
          <option value="host">被控端</option>
          <option value="controller">主控端</option>
          <option value="agent">智能体</option>
        </select>
        <select className="select" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
          <option value="">全部分组</option>
          {groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </div>

      {selected.size > 0 && canBulk && (
        <BulkBar
          ids={[...selected]}
          groups={groups}
          me={me}
          onDone={(msg) => {
            toast.push(msg, 'ok')
            setSelected(new Set())
            changed()
          }}
        />
      )}

      {devicesState.loading && !devicesState.data ? (
        <Loading />
      ) : devicesState.error ? (
        <ErrorNote error={devicesState.error} onRetry={devicesState.reload} />
      ) : (
        <div className="table-wrap">
          {items.length === 0 ? (
            <Empty />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  {canBulk && (
                    <th className="tight">
                      <input type="checkbox" checked={allChecked} onChange={toggleAll} aria-label="全选" />
                    </th>
                  )}
                  <th>6 位 ID</th>
                  <th>设备</th>
                  <th>类型</th>
                  <th>状态</th>
                  <th>在线</th>
                  <th>身份 / 备注</th>
                  <th>分组</th>
                  <th>负责人</th>
                  <th>最后在线</th>
                  {canRemote && <th>操作</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((d) => (
                  <tr
                    key={d.id}
                    className={`clickable${selected.has(d.id) ? ' selected' : ''}`}
                    onClick={() => setDetailId(d.id)}
                  >
                    {canBulk && (
                      <td className="tight" onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" checked={selected.has(d.id)} onChange={() => toggle(d.id)} aria-label="选择设备" />
                      </td>
                    )}
                    <td className="mono">{d.shortCode || <span className="muted">—</span>}</td>
                    <td>
                      <div className="main-cell">{d.displayName}</div>
                      <div className="sub-cell mono">
                        {d.hostname || shortId(d.id)}
                        {d.os ? ` · ${d.os}` : ''}
                      </div>
                    </td>
                    <td>
                      <Badge tone="info">{statusText(d.deviceClass)}</Badge>
                      {d.roleLabel && d.roleLabel !== 'GuestUser' && (
                        <div className="sub-cell">{d.roleLabel}</div>
                      )}
                    </td>
                    <td>
                      <Status value={d.status} />
                    </td>
                    <td>
                      <Badge tone={d.online ? 'ok' : 'muted'} dot>
                        {d.online ? '在线' : '离线'}
                      </Badge>
                    </td>
                    <td>
                      <div>{d.identity || <span className="muted">—</span>}</div>
                      {d.remark && <div className="sub-cell">{d.remark}</div>}
                    </td>
                    <td>{d.groupName || groupMap.get(d.groupId ?? '') || <span className="muted">—</span>}</td>
                    <td>{userMap.get(d.ownerUserId ?? '') ?? (d.ownerUserId ? <span className="mono">{shortId(d.ownerUserId)}</span> : <span className="muted">—</span>)}</td>
                    <td className="nowrap" title={fmtTime(d.lastSeenAt)}>
                      {relTime(d.lastSeenAt)}
                    </td>
                    {canRemote && (
                      <td onClick={(e) => e.stopPropagation()}>
                        <button
                          className="btn sm"
                          disabled={d.status !== 'active' || d.deviceClass === 'web' || d.deviceClass === 'agent'}
                          title={d.status !== 'active' ? '设备不可用' : d.deviceClass === 'host' || d.deviceClass === 'controller' ? '在浏览器中远程控制' : '仅支持被控端/主控端'}
                          onClick={() => setRemoteDevice(d)}
                        >
                          远程控制
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {detailId && (
        <DeviceDrawer
          id={detailId}
          me={me}
          groups={groups}
          users={users}
          onClose={() => setDetailId(null)}
          onChanged={changed}
          consolePath={canRemote ? consoleCfg?.path : undefined}
          onRemote={setRemoteDevice}
        />
      )}

      {remoteDevice && consoleCfg?.enabled && (
        <RemoteControlModal device={remoteDevice} me={me} onClose={() => setRemoteDevice(null)} />
      )}
    </>
  )
}

function RemoteControlModal({ device, me, onClose }: { device: Device; me: Me; onClose: () => void }) {
  const [opened, setOpened] = useState(false)
  const [blocked, setBlocked] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const canSim = canDo(me, 'policies.read')
  const sim = useAsync(
    () =>
      canSim
        ? post<SimulateResult>('/api/v1/policies/simulate', {
            userId: me.user.userId,
            targetDeviceId: device.id,
            requestedScopes: [],
          }).catch(() => null)
        : Promise.resolve(null),
    [device.id],
  )
  const online = device.online ?? (!!device.lastSeenAt && Date.now() - new Date(device.lastSeenAt).getTime() < 120_000)
  const result = sim.data
  const noScopes = result && result.allowedScopes.length === 0

  const open = async () => {
    if (busy) return
    setBusy(true)
    setError('')
    setBlocked(false)
    // 先同步打开窗口（异步请求之后再开会被浏览器当成弹窗拦截），拿到一次性启动入口后再导航
    const win = window.open('about:blank', `airhand-console-${device.id}`, 'popup=yes,width=1360,height=880')
    if (!win) {
      setBlocked(true)
      setBusy(false)
      return
    }
    try {
      const res = await post<{ url: string }>('/api/v1/console/launch', { deviceId: device.id })
      setOpened(true)
      win.location.replace(new URL(res.url, window.location.origin).toString())
    } catch (e) {
      win.close()
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title="远程控制"
      onClose={onClose}
      actions={
        <>
          <button className="btn ghost" onClick={onClose}>
            关闭
          </button>
          <button className="btn primary" onClick={() => void open()} disabled={busy}>
            {busy ? '正在打开…' : '打开控制台'}
          </button>
        </>
      }
    >
      <div>
        <div className="row wrap" style={{ marginBottom: 6 }}>
          <span className="main-cell">{device.displayName}</span>
          <Badge tone={online ? 'ok' : 'muted'} dot>
            {online ? '在线' : '离线'}
          </Badge>
          <Badge tone="info">{statusText(device.deviceClass)}</Badge>
          {device.groupName && <span className="muted">{device.groupName}</span>}
        </div>
        <div className="muted" style={{ fontSize: 12 }}>
          在浏览器中控制这台设备（网页控制台只能从管理端发起，每次打开都会生成一次性启动入口）。
        </div>
      </div>
      {sim.loading && canSim && <div className="muted">正在检查授权…</div>}
      {result && (
        <div className="section" style={{ marginTop: 4 }}>
          <div className="row wrap" style={{ marginBottom: 6 }}>
            {result.requiresAdminApproval && <Chip>需管理员审批</Chip>}
            {result.requiresHostConsent && <Chip>需主机同意</Chip>}
            {result.forceRelay && <Chip>强制中继</Chip>}
            {result.maxSessionMinutes != null && <Chip>≤ {result.maxSessionMinutes} 分</Chip>}
          </div>
          <div className="chips">
            {result.allowedScopes.slice(0, 12).map((s) => (
              <Chip key={s}>{s}</Chip>
            ))}
            {result.allowedScopes.length > 12 && <Chip>+{result.allowedScopes.length - 12}</Chip>}
          </div>
          {noScopes && (
            <div className="banner warn" style={{ marginTop: 8, marginBottom: 0 }}>
              当前账号对这台设备没有可用权限，连接可能被拒绝；请在策略中授权。
            </div>
          )}
        </div>
      )}
      {!online && (
        <div className="banner warn" style={{ marginBottom: 0 }}>
          设备当前离线，控制台会等待它上线后再连接。
        </div>
      )}
      {error && (
        <div className="banner bad" style={{ marginBottom: 0 }}>
          {error}
        </div>
      )}
      {blocked && (
        <div className="banner bad" style={{ marginBottom: 0 }}>
          浏览器阻止了弹窗，请允许本页面打开弹窗后重试。
        </div>
      )}
      {opened && (
        <div className="muted" style={{ fontSize: 12 }}>
          已在新窗口打开控制台。
        </div>
      )}
    </Modal>
  )
}

function BulkBar({
  ids,
  groups,
  me,
  onDone,
}: {
  ids: string[]
  groups: DeviceGroup[]
  me: Me
  onDone: (msg: string) => void
}) {
  const can = (p: string) => canDo(me, p)
  const [dialog, setDialog] = useState<'group' | 'tags' | 'suspend' | 'revoke' | null>(null)
  const [groupVal, setGroupVal] = useState('')
  const [tagsVal, setTagsVal] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const run = async (body: Record<string, unknown>) => {
    setBusy(true)
    setError('')
    try {
      const res = await post<{ results: { deviceId: string; ok: boolean; error?: string | null }[] }>('/api/v1/devices/bulk', {
        deviceIds: ids,
        ...body,
      })
      const failed = res.results.filter((r) => !r.ok).length
      setDialog(null)
      onDone(failed ? `完成 ${res.results.length - failed} 台，失败 ${failed} 台` : `已处理 ${res.results.length} 台`)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  return (
    <div className="banner" style={{ display: 'flex', alignItems: 'center', gap: 8, background: 'var(--accent-soft)', color: 'var(--ink-2)', borderColor: '#cdd8fb' }}>
      <span>已选 {ids.length} 台</span>
      <span className="grow" />
      {can('devices.write') && (
        <>
          <button className="btn sm" onClick={() => setDialog('group')}>
            移动分组
          </button>
          <button className="btn sm" onClick={() => setDialog('tags')}>
            设置标签
          </button>
        </>
      )}
      {can('devices.revoke') && (
        <>
          <button className="btn sm" onClick={() => setDialog('suspend')}>
            暂停
          </button>
          <button className="btn sm danger" onClick={() => setDialog('revoke')}>
            吊销
          </button>
        </>
      )}
      {error && <span className="form-error">{error}</span>}

      {dialog === 'group' && (
        <SimplePrompt
          title={`移动 ${ids.length} 台设备到分组`}
          label="目标分组"
          onCancel={() => setDialog(null)}
          busy={busy}
          onConfirm={() => run({ action: 'move_group', groupId: groupVal || null })}
        >
          <select className="select" value={groupVal} onChange={(e) => setGroupVal(e.target.value)}>
            <option value="">无分组</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </SimplePrompt>
      )}
      {dialog === 'tags' && (
        <SimplePrompt
          title={`设置 ${ids.length} 台设备的标签`}
          label="标签（逗号分隔）"
          onCancel={() => setDialog(null)}
          busy={busy}
          onConfirm={() => run({ action: 'set_tags', tags: splitTags(tagsVal) })}
        >
          <input className="input" value={tagsVal} onChange={(e) => setTagsVal(e.target.value)} />
        </SimplePrompt>
      )}
      {dialog === 'suspend' && (
        <ReasonDialog
          title={`暂停 ${ids.length} 台设备`}
          label="原因"
          confirmLabel="暂停"
          onCancel={() => setDialog(null)}
          onConfirm={async (reason) => {
            await run({ action: 'suspend', reason: reason || undefined })
          }}
        />
      )}
      {dialog === 'revoke' && (
        <ReasonDialog
          title={`吊销 ${ids.length} 台设备`}
          label="原因"
          confirmLabel="吊销"
          danger
          onCancel={() => setDialog(null)}
          onConfirm={async (reason) => {
            await run({ action: 'revoke', reason: reason || undefined })
          }}
        />
      )}
    </div>
  )
}

function SimplePrompt({
  title,
  label,
  children,
  busy,
  onCancel,
  onConfirm,
}: {
  title: string
  label: string
  children: ReactNode
  busy: boolean
  onCancel: () => void
  onConfirm: () => void
}) {
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onCancel()}>
      <div className="modal">
        <div className="modal-title">{title}</div>
        <div className="modal-body">
          <Field label={label}>{children}</Field>
        </div>
        <div className="modal-actions">
          <button className="btn ghost" onClick={onCancel} disabled={busy}>
            取消
          </button>
          <button className="btn primary" onClick={onConfirm} disabled={busy}>
            {busy ? '处理中…' : '确认'}
          </button>
        </div>
      </div>
    </div>
  )
}

function DeviceDrawer({
  id,
  me,
  groups,
  users,
  onClose,
  onChanged,
  consolePath,
  onRemote,
}: {
  id: string
  me: Me
  groups: DeviceGroup[]
  users: User[]
  onClose: () => void
  onChanged: () => void
  consolePath?: string
  onRemote?: (d: Device) => void
}) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const state = useAsync(() => get<Device>(`/api/v1/devices/${id}`), [id])
  const sessionsState = useAsync(
    () => (can('sessions.read') ? get<ListResponse<SessionItem>>(`/api/v1/devices/${id}/sessions`) : Promise.resolve({ items: [] })),
    [id],
  )

  const [displayName, setDisplayName] = useState('')
  const [identity, setIdentity] = useState('')
  const [remark, setRemark] = useState('')
  const [groupId, setGroupId] = useState('')
  const [ownerUserId, setOwnerUserId] = useState('')
  const [tagsText, setTagsText] = useState('')
  const [mode, setMode] = useState('managed')
  const [saving, setSaving] = useState(false)
  const [dialog, setDialog] = useState<'suspend' | 'revoke' | 'disconnect' | 'resume' | null>(null)

  const device = state.data
  useEffect(() => {
    if (!device) return
    setDisplayName(device.displayName)
    setIdentity(device.identity ?? '')
    setRemark(device.remark ?? '')
    setGroupId(device.groupId ?? '')
    setOwnerUserId(device.ownerUserId ?? '')
    setTagsText((device.tags ?? []).join(', '))
    setMode(device.managementMode)
  }, [device])

  const afterAction = (msg: string) => {
    toast.push(msg, 'ok')
    setDialog(null)
    state.reload()
    onChanged()
  }

  const save = async () => {
    setSaving(true)
    try {
      await patch(`/api/v1/devices/${id}`, {
        displayName,
        identity,
        remark,
        groupId: groupId || null,
        ownerUserId: ownerUserId || null,
        tags: splitTags(tagsText),
        managementMode: mode,
      })
      toast.push('已保存', 'ok')
      state.reload()
      onChanged()
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), 'bad')
    } finally {
      setSaving(false)
    }
  }

  const runAction = async <T = unknown,>(path: string, body?: unknown) => {
    return post<T>(`/api/v1/devices/${id}/${path}`, body ?? {})
  }

  const userMap = useMemo(() => new Map(users.map((u) => [u.id, u])), [users])

  return (
    <Drawer
      title={device ? device.displayName : '设备'}
      onClose={onClose}
      footer={
        device && can('devices.write') ? (
          <>
            <button className="btn ghost" onClick={onClose}>
              关闭
            </button>
            <button className="btn primary" onClick={save} disabled={saving}>
              {saving ? '保存中…' : '保存'}
            </button>
          </>
        ) : undefined
      }
    >
      {state.loading && !device ? (
        <Loading />
      ) : state.error || !device ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <>
          <div className="row wrap" style={{ marginBottom: 4 }}>
            <Status value={device.status} />
            <Badge tone={device.online ? 'ok' : 'muted'} dot>
              {device.online ? '在线' : '离线'}
            </Badge>
            <Badge tone="info">{statusText(device.deviceClass)}</Badge>
            <span className="mono muted">{device.id}</span>
          </div>

          {device.status === 'active' && device.deviceClass !== 'web' && device.deviceClass !== 'agent' && (
            <div className="row wrap" style={{ margin: '10px 0 2px' }}>
              {consolePath && onRemote && (
                <button className="btn primary" onClick={() => onRemote(device)}>
                  远程控制
                </button>
              )}
              {device.deviceClass === 'host' && can('agent.use') && (
                <button
                  className="btn"
                  onClick={() => {
                    window.location.href = `/admin/workbench?device=${encodeURIComponent(device.id)}`
                  }}
                >
                  Agent 工作台
                </button>
              )}
            </div>
          )}

          {device.status !== 'revoked' && (can('devices.revoke') || can('sessions.disconnect')) && (
            <div className="row wrap" style={{ margin: '12px 0 4px' }}>
              {can('devices.revoke') && device.status === 'active' && (
                <button className="btn sm" onClick={() => setDialog('suspend')}>
                  暂停
                </button>
              )}
              {can('devices.revoke') && device.status === 'suspended' && (
                <button className="btn sm" onClick={() => setDialog('resume')}>
                  恢复
                </button>
              )}
              {can('devices.revoke') && (
                <button className="btn sm danger" onClick={() => setDialog('revoke')}>
                  吊销
                </button>
              )}
              {can('sessions.disconnect') && device.status === 'active' && (
                <button className="btn sm" onClick={() => setDialog('disconnect')}>
                  断开会话
                </button>
              )}
            </div>
          )}

          <div className="section">
            <div className="section-title">信息</div>
            <dl className="facts">
              <div>
                <dt>6 位 ID</dt>
                <dd className="mono">{device.shortCode || '—'}</dd>
              </div>
              <div>
                <dt>角色 / 租户</dt>
                <dd>{device.roleLabel || 'GuestUser'}{device.tenantName ? ` · ${device.tenantName}` : ''}</dd>
              </div>
              <div>
                <dt>身份</dt>
                <dd>{device.identity || '—'}</dd>
              </div>
              <div>
                <dt>备注</dt>
                <dd>{device.remark || '—'}</dd>
              </div>
              <div>
                <dt>主机名</dt>
                <dd>{device.hostname || '—'}</dd>
              </div>
              <div>
                <dt>系统</dt>
                <dd>{[device.os, device.osVersion].filter(Boolean).join(' ') || '—'}</dd>
              </div>
              {device.windowsBuild && (
                <div>
                  <dt>Windows 版本</dt>
                  <dd>{device.windowsBuild}</dd>
                </div>
              )}
              {(device.network ?? []).length > 0 && (
                <div className="span-2">
                  <dt>网卡地址</dt>
                  <dd>
                    {(device.network ?? []).map((n, i) => (
                      <div key={i} className="mono">
                        {n.name || '网卡'}:{' '}
                        {(n.addresses ?? []).length > 0
                          ? (n.addresses ?? [])
                              .map((a) => `${a.address || '—'}${a.prefixLen != null ? `/${a.prefixLen}` : ''}${a.netmask ? ` (${a.netmask})` : ''}`)
                              .join(', ')
                          : `${n.ip || '—'}${n.prefix != null ? `/${n.prefix}` : ''}${n.mask ? ` (${n.mask})` : ''}`}
                        {n.mac ? ` · MAC ${n.mac}` : ''}
                      </div>
                    ))}
                  </dd>
                </div>
              )}
              {(device.macs ?? []).length > 0 && (
                <div className="span-2">
                  <dt>物理网卡 MAC</dt>
                  <dd className="mono">{(device.macs ?? []).join('  ')}</dd>
                </div>
              )}
              <div>
                <dt>架构 / 客户端</dt>
                <dd>
                  {device.arch || '—'} / {device.clientVersion || '—'}
                </dd>
              </div>
              <div>
                <dt>管理模式</dt>
                <dd>{statusText(device.managementMode)}</dd>
              </div>
              <div>
                <dt>分组</dt>
                <dd>{device.groupName || '—'}</dd>
              </div>
              <div>
                <dt>负责人</dt>
                <dd>
                  {device.ownerUserId
                    ? (() => {
                        const u = userMap.get(device.ownerUserId)
                        return u ? `${u.displayName} (${u.email})` : device.ownerUserId
                      })()
                    : '—'}
                </dd>
              </div>
              <div>
                <dt>最后在线</dt>
                <dd>
                  {fmtTime(device.lastSeenAt)}
                  {device.lastSeenAt && <span className="muted"> · {relTime(device.lastSeenAt)}</span>}
                </dd>
              </div>
              <div>
                <dt>来源 IP</dt>
                <dd className="mono">{device.lastIp || '—'}</dd>
              </div>
              <div className="span-2">
                <dt>标签</dt>
                <dd>
                  {(device.tags ?? []).length ? (
                    <span className="chips">
                      {device.tags.map((t) => (
                        <Chip key={t}>{t}</Chip>
                      ))}
                    </span>
                  ) : (
                    '—'
                  )}
                </dd>
              </div>
              <div>
                <dt>证书序列号</dt>
                <dd className="mono">{device.certSerial || '—'}</dd>
              </div>
              <div>
                <dt>证书到期</dt>
                <dd>{fmtTime(device.certNotAfter)}</dd>
              </div>
              <div className="span-2">
                <dt>证书指纹</dt>
                <dd className="mono">{device.certFingerprint || '—'}</dd>
              </div>
              <div>
                <dt>批准时间</dt>
                <dd>{fmtTime(device.approvedAt)}</dd>
              </div>
              <div>
                <dt>创建时间</dt>
                <dd>{fmtTime(device.createdAt)}</dd>
              </div>
            </dl>
          </div>

          {can('devices.write') && device.status !== 'revoked' && (
            <div className="section">
              <div className="section-title">编辑</div>
              <div className="form-grid">
                <Field label="名称" className="span-2">
                  <input className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
                </Field>
                <Field label="身份">
                  <input className="input" value={identity} onChange={(e) => setIdentity(e.target.value)} />
                </Field>
                <Field label="备注">
                  <input className="input" value={remark} onChange={(e) => setRemark(e.target.value)} />
                </Field>
                <Field label="分组">
                  <select className="select" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                    <option value="">无分组</option>
                    {groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="负责人">
                  <select className="select" value={ownerUserId} onChange={(e) => setOwnerUserId(e.target.value)}>
                    <option value="">无</option>
                    {users.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.displayName} ({u.email})
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="标签" hint="逗号分隔" className="span-2">
                  <input className="input" value={tagsText} onChange={(e) => setTagsText(e.target.value)} />
                </Field>
                <Field label="管理模式">
                  <select className="select" value={mode} onChange={(e) => setMode(e.target.value)}>
                    <option value="managed">受管</option>
                    <option value="byod">自带设备</option>
                  </select>
                </Field>
              </div>
            </div>
          )}

          {can('sessions.read') && (
            <div className="section">
              <div className="section-title">会话</div>
              {sessionsState.loading && !sessionsState.data ? (
                <Loading />
              ) : (sessionsState.data?.items ?? []).length === 0 ? (
                <div className="muted">暂无会话</div>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>开始</th>
                      <th>路由</th>
                      <th>状态</th>
                      <th>结束原因</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessionsState.data!.items.slice(0, 10).map((s) => (
                      <tr key={s.id}>
                        <td className="mono nowrap">{fmtTimeSec(s.startedAt ?? s.createdAt)}</td>
                        <td>
                          <Status value={s.route} />
                        </td>
                        <td>
                          <Status value={s.status} />
                        </td>
                        <td className="muted">{s.endReason || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {dialog === 'suspend' && (
            <ReasonDialog
              title="暂停设备"
              confirmLabel="暂停"
              danger
              onCancel={() => setDialog(null)}
              onConfirm={async (reason) => {
                await runAction('suspend', { reason: reason || undefined })
                afterAction('设备已暂停')
              }}
            />
          )}
          {dialog === 'revoke' && (
            <ReasonDialog
              title="吊销设备"
              label="原因"
              confirmLabel="吊销"
              danger
              onCancel={() => setDialog(null)}
              onConfirm={async (reason) => {
                await runAction('revoke', { reason: reason || undefined })
                afterAction('设备已吊销')
              }}
            />
          )}
          {dialog === 'disconnect' && (
            <ReasonDialog
              title="断开该设备的全部会话"
              label="原因"
              confirmLabel="断开"
              onCancel={() => setDialog(null)}
              onConfirm={async () => {
                const res = await runAction<{ disconnected: number }>('disconnect-sessions')
                afterAction(`已请求断开 ${res.disconnected} 个会话`)
              }}
            />
          )}
          {dialog === 'resume' && (
            <ConfirmDialog
              title="恢复设备"
              message="设备将恢复为活跃状态，可以重新连接。"
              confirmLabel="恢复"
              onCancel={() => setDialog(null)}
              onConfirm={async () => {
                await runAction('resume')
                afterAction('设备已恢复')
              }}
            />
          )}
        </>
      )}
    </Drawer>
  )
}
