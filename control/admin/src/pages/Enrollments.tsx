import { useEffect, useState } from 'react'
import { get, post } from '../api'
import { canDo, fmtTime, relTime, shortId, splitTags, statusText } from '../format'
import type { DeviceGroup, Enrollment, ListResponse, Me, User } from '../types'
import {
  Badge,
  Drawer,
  Empty,
  ErrorNote,
  Field,
  Loading,
  PageHead,
  ReasonDialog,
  Status,
  useAsync,
  useToast,
} from '../ui'

export function Enrollments({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const [status, setStatus] = useState('pending')
  const [qInput, setQInput] = useState('')
  const [q, setQ] = useState('')
  const [detailId, setDetailId] = useState<string | null>(null)

  useEffect(() => {
    const t = window.setTimeout(() => setQ(qInput.trim()), 250)
    return () => window.clearTimeout(t)
  }, [qInput])

  const state = useAsync(
    () => get<ListResponse<Enrollment>>('/api/v1/enrollments', { status: status || undefined, q: q || undefined }),
    [status, q],
  )

  const lookups = useAsync(async () => {
    const [groups, users] = await Promise.all([
      can('groups.read') ? get<ListResponse<DeviceGroup>>('/api/v1/device-groups').catch(() => ({ items: [] as DeviceGroup[] })) : Promise.resolve({ items: [] as DeviceGroup[] }),
      can('users.read') ? get<ListResponse<User>>('/api/v1/users').catch(() => ({ items: [] as User[] })) : Promise.resolve({ items: [] as User[] }),
    ])
    return { groups: groups.items, users: users.items }
  }, [])

  const items = state.data?.items ?? []

  return (
    <>
      <PageHead title="入网审批" />
      <div className="toolbar">
        <input className="input grow" placeholder="搜索名称、主机名、系统" value={qInput} onChange={(e) => setQInput(e.target.value)} />
        <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="pending">待处理</option>
          <option value="">全部状态</option>
          <option value="approved">已批准</option>
          <option value="denied">已拒绝</option>
          <option value="expired">已过期</option>
        </select>
      </div>
      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <div className="table-wrap">
          {items.length === 0 ? (
            <Empty />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>设备</th>
                  <th>类型</th>
                  <th>来源 IP</th>
                  <th>公钥指纹</th>
                  <th>状态</th>
                  <th>申请时间</th>
                </tr>
              </thead>
              <tbody>
                {items.map((e) => (
                  <tr key={e.id} className="clickable" onClick={() => setDetailId(e.id)}>
                    <td>
                      <div className="main-cell">{e.displayName || e.hostname || shortId(e.id)}</div>
                      <div className="sub-cell">
                        {e.hostname || '—'}
                        {e.os ? ` · ${e.os}` : ''}
                      </div>
                    </td>
                    <td>
                      <Badge tone="info">{statusText(e.deviceClass)}</Badge>
                    </td>
                    <td className="mono">{e.sourceIp || '—'}</td>
                    <td className="mono">{e.publicKeyFingerprint}</td>
                    <td>
                      <Status value={e.status} />
                    </td>
                    <td className="nowrap" title={fmtTime(e.createdAt)}>
                      {relTime(e.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {detailId && (
        <EnrollmentDrawer
          id={detailId}
          me={me}
          groups={lookups.data?.groups ?? []}
          users={lookups.data?.users ?? []}
          onClose={() => setDetailId(null)}
          onApproved={() => {
            setDetailId(null)
            state.reload()
          }}
        />
      )}
    </>
  )
}

function EnrollmentDrawer({
  id,
  me,
  groups,
  users,
  onClose,
  onApproved,
}: {
  id: string
  me: Me
  groups: DeviceGroup[]
  users: User[]
  onClose: () => void
  onApproved: (msg?: string) => void
}) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const state = useAsync(() => get<Enrollment>(`/api/v1/enrollments/${id}`), [id])
  const e = state.data

  const [displayName, setDisplayName] = useState('')
  const [deviceClass, setDeviceClass] = useState('host')
  const [groupId, setGroupId] = useState('')
  const [ownerUserId, setOwnerUserId] = useState('')
  const [managementMode, setManagementMode] = useState('managed')
  const [tagsText, setTagsText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [denyOpen, setDenyOpen] = useState(false)

  useEffect(() => {
    if (!e) return
    setDisplayName(e.displayName || e.hostname)
    setDeviceClass(e.deviceClass || 'host')
  }, [e])

  const approve = async () => {
    setBusy(true)
    setError('')
    try {
      const res = await post<{ deviceId: string }>(`/api/v1/enrollments/${id}/approve`, {
        displayName: displayName.trim() || undefined,
        deviceClass,
        groupId: groupId || undefined,
        ownerUserId: ownerUserId || undefined,
        managementMode,
        tags: splitTags(tagsText),
      })
      toast.push(`已批准，设备 ${shortId(res.deviceId)} 已创建`, 'ok')
      onApproved()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
      setBusy(false)
    }
  }

  return (
    <Drawer
      title={e ? e.displayName || e.hostname : '入网申请'}
      onClose={onClose}
      footer={
        e && e.status === 'pending' && can('enrollments.approve') ? (
          <>
            <button className="btn ghost" style={{ marginRight: 'auto', color: 'var(--bad)' }} onClick={() => setDenyOpen(true)}>
              拒绝
            </button>
            <button className="btn ghost" onClick={onClose}>
              取消
            </button>
            <button className="btn primary" onClick={approve} disabled={busy}>
              {busy ? '处理中…' : '批准'}
            </button>
          </>
        ) : undefined
      }
    >
      {state.loading && !e ? (
        <Loading />
      ) : state.error || !e ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <>
          <div className="row wrap" style={{ marginBottom: 4 }}>
            <Status value={e.status} />
            <Badge tone="info">{statusText(e.deviceClass)}</Badge>
            <span className="mono muted">{e.id}</span>
          </div>

          <div className="section">
            <div className="section-title">信息</div>
            <dl className="facts">
              <div>
                <dt>主机名</dt>
                <dd>{e.hostname || '—'}</dd>
              </div>
              <div>
                <dt>系统</dt>
                <dd>{[e.os, e.osVersion].filter(Boolean).join(' ') || '—'}</dd>
              </div>
              <div>
                <dt>架构 / 客户端</dt>
                <dd>
                  {e.arch || '—'} / {e.clientVersion || '—'}
                </dd>
              </div>
              <div>
                <dt>来源 IP</dt>
                <dd className="mono">{e.sourceIp || '—'}</dd>
              </div>
              <div>
                <dt>公钥指纹</dt>
                <dd className="mono">{e.publicKeyFingerprint}</dd>
              </div>
              <div>
                <dt>审计密钥指纹</dt>
                <dd className="mono">{e.auditKeyFingerprint}</dd>
              </div>
              <div>
                <dt>申请时间</dt>
                <dd>{fmtTime(e.createdAt)}</dd>
              </div>
              <div>
                <dt>过期时间</dt>
                <dd>{fmtTime(e.expiresAt)}</dd>
              </div>
              {e.reviewedAt && (
                <>
                  <div>
                    <dt>处理时间</dt>
                    <dd>{fmtTime(e.reviewedAt)}</dd>
                  </div>
                  <div>
                    <dt>原因</dt>
                    <dd>{e.reviewReason || '—'}</dd>
                  </div>
                </>
              )}
              {e.deviceId && (
                <div className="span-2">
                  <dt>设备 ID</dt>
                  <dd className="mono">{e.deviceId}</dd>
                </div>
              )}
            </dl>
          </div>

          {e.status === 'pending' && can('enrollments.approve') && (
            <div className="section">
              <div className="section-title">批准设置</div>
              <div className="form-grid">
                <Field label="名称" className="span-2">
                  <input className="input" value={displayName} onChange={(ev) => setDisplayName(ev.target.value)} />
                </Field>
                <Field label="类型">
                  <select className="select" value={deviceClass} onChange={(ev) => setDeviceClass(ev.target.value)}>
                    <option value="host">被控端</option>
                    <option value="controller">主控端</option>
                    <option value="agent">智能体</option>
                    <option value="web">网页端</option>
                  </select>
                </Field>
                <Field label="管理模式">
                  <select className="select" value={managementMode} onChange={(ev) => setManagementMode(ev.target.value)}>
                    <option value="managed">受管</option>
                    <option value="byod">自带设备</option>
                  </select>
                </Field>
                <Field label="分组">
                  <select className="select" value={groupId} onChange={(ev) => setGroupId(ev.target.value)}>
                    <option value="">无</option>
                    {groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="负责人">
                  <select className="select" value={ownerUserId} onChange={(ev) => setOwnerUserId(ev.target.value)}>
                    <option value="">无</option>
                    {users.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.displayName} ({u.email})
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="标签" hint="逗号分隔" className="span-2">
                  <input className="input" value={tagsText} onChange={(ev) => setTagsText(ev.target.value)} />
                </Field>
              </div>
              {error && <div className="form-error">{error}</div>}
            </div>
          )}

          {denyOpen && (
            <ReasonDialog
              title="拒绝入网申请"
              label="原因"
              confirmLabel="拒绝"
              danger
              onCancel={() => setDenyOpen(false)}
              onConfirm={async (reason) => {
                await post(`/api/v1/enrollments/${id}/deny`, { reason: reason || undefined })
                toast.push('已拒绝', 'ok')
                setDenyOpen(false)
                onApproved()
              }}
            />
          )}
        </>
      )}
    </Drawer>
  )
}
