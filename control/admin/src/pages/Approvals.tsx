import { useMemo, useState } from 'react'
import { get, post } from '../api'
import { canDo, fmtTime, fmtTimeSec, relTime, shortId, statusText } from '../format'
import type { Approval, Device, ListResponse, Me, User } from '../types'
import {
  Badge,
  Chip,
  Drawer,
  Empty,
  ErrorNote,
  Field,
  Loading,
  PageHead,
  Status,
  useAsync,
  useToast,
} from '../ui'

export function Approvals({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const [status, setStatus] = useState('pending')
  const [kind, setKind] = useState('')
  const [detail, setDetail] = useState<Approval | null>(null)

  const state = useAsync(
    () => get<ListResponse<Approval>>('/api/v1/approvals', { status: status || undefined, kind: kind || undefined }),
    [status, kind],
  )
  const lookups = useAsync(async () => {
    const [devices, users] = await Promise.all([
      can('devices.read') ? get<ListResponse<Device>>('/api/v1/devices').catch(() => ({ items: [] as Device[] })) : Promise.resolve({ items: [] as Device[] }),
      can('users.read') ? get<ListResponse<User>>('/api/v1/users').catch(() => ({ items: [] as User[] })) : Promise.resolve({ items: [] as User[] }),
    ])
    return { devices: devices.items, users: users.items }
  }, [])

  const users = lookups.data?.users ?? []
  const devices = lookups.data?.devices ?? []
  const userMap = useMemo(() => new Map(users.map((u) => [u.id, u.displayName || u.email])), [users])
  const deviceMap = useMemo(() => new Map(devices.map((d) => [d.id, d.displayName])), [devices])
  const items = state.data?.items ?? []

  const ref = (map: Map<string, string>, id?: string | null) => (id ? map.get(id) ?? shortId(id) : '—')

  return (
    <>
      <PageHead title="审批" />
      <div className="toolbar">
        <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="pending">待处理</option>
          <option value="">全部状态</option>
          <option value="approved">已批准</option>
          <option value="denied">已拒绝</option>
          <option value="expired">已过期</option>
        </select>
        <select className="select" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">全部类型</option>
          <option value="connect">连接</option>
          <option value="action">动作</option>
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
                  <th>类型</th>
                  <th>状态</th>
                  <th>申请</th>
                  <th>目标</th>
                  <th>请求</th>
                  <th>创建</th>
                  <th>过期</th>
                </tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id} className="clickable" onClick={() => setDetail(a)}>
                    <td>
                      <Badge tone="info">{statusText(a.kind)}</Badge>
                    </td>
                    <td>
                      <Status value={a.status} />
                    </td>
                    <td>
                      <div>{ref(userMap, a.requestedByUserId)}</div>
                      <div className="sub-cell mono">{ref(deviceMap, a.requestedByDeviceId)}</div>
                    </td>
                    <td>{ref(deviceMap, a.targetDeviceId)}</td>
                    <td>
                      {a.kind === 'action' ? (
                        <span className="mono">
                          {a.action?.scope || a.action?.tool || '—'}
                        </span>
                      ) : (
                        <span className="num">{a.requestedScopes.length} 个 scope</span>
                      )}
                    </td>
                    <td className="nowrap" title={fmtTime(a.createdAt)}>
                      {relTime(a.createdAt)}
                    </td>
                    <td className="nowrap" title={fmtTime(a.expiresAt)}>
                      {fmtTimeSec(a.expiresAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {detail && (
        <ApprovalDrawer
          approval={detail}
          me={me}
          userMap={userMap}
          deviceMap={deviceMap}
          onClose={() => setDetail(null)}
          onDecided={(msg) => {
            toast.push(msg, 'ok')
            setDetail(null)
            state.reload()
          }}
        />
      )}
    </>
  )
}

function ApprovalDrawer({
  approval,
  me,
  userMap,
  deviceMap,
  onClose,
  onDecided,
}: {
  approval: Approval
  me: Me
  userMap: Map<string, string>
  deviceMap: Map<string, string>
  onClose: () => void
  onDecided: (msg: string) => void
}) {
  const can = (p: string) => canDo(me, p)
  const state = useAsync(() => get<Approval>(`/api/v1/approvals/${approval.id}`), [approval.id])
  const a = state.data ?? approval
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const pending = a.status === 'pending'

  const decide = async (decision: 'approve' | 'deny') => {
    setBusy(true)
    setError('')
    try {
      await post(`/api/v1/approvals/${a.id}/decide`, { decision, note: note.trim() || undefined })
      onDecided(decision === 'approve' ? '已批准' : '已拒绝')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  const ref = (map: Map<string, string>, id?: string | null) => (id ? map.get(id) ?? id : '—')

  return (
    <Drawer
      title={a.kind === 'action' ? '动作审批' : '连接审批'}
      onClose={onClose}
      footer={
        pending && can('approvals.decide') ? (
          <>
            <button className="btn ghost" style={{ marginRight: 'auto', color: 'var(--bad)' }} onClick={() => decide('deny')} disabled={busy}>
              拒绝
            </button>
            <button className="btn ghost" onClick={onClose}>
              取消
            </button>
            <button className="btn primary" onClick={() => decide('approve')} disabled={busy}>
              {busy ? '处理中…' : '批准'}
            </button>
          </>
        ) : undefined
      }
    >
      <div className="row wrap" style={{ marginBottom: 4 }}>
        <Status value={a.status} />
        <Badge tone="info">{statusText(a.kind)}</Badge>
        <span className="mono muted">{a.id}</span>
      </div>

      <div className="section">
        <div className="section-title">信息</div>
        <dl className="facts">
          <div>
            <dt>申请用户</dt>
            <dd>{ref(userMap, a.requestedByUserId)}</dd>
          </div>
          <div>
            <dt>申请设备</dt>
            <dd>{ref(deviceMap, a.requestedByDeviceId)}</dd>
          </div>
          <div>
            <dt>目标设备</dt>
            <dd>{ref(deviceMap, a.targetDeviceId)}</dd>
          </div>
          <div>
            <dt>会话 ID</dt>
            <dd className="mono">{a.sessionId ?? '—'}</dd>
          </div>
          <div>
            <dt>创建时间</dt>
            <dd>{fmtTime(a.createdAt)}</dd>
          </div>
          <div>
            <dt>过期时间</dt>
            <dd>{fmtTime(a.expiresAt)}</dd>
          </div>
          {a.decidedAt && (
            <>
              <div>
                <dt>处理时间</dt>
                <dd>{fmtTime(a.decidedAt)}</dd>
              </div>
              <div>
                <dt>处理人</dt>
                <dd className="mono">{a.decidedBy || '—'}</dd>
              </div>
              <div className="span-2">
                <dt>备注</dt>
                <dd>{a.decisionNote || '—'}</dd>
              </div>
            </>
          )}
          <div className="span-2">
            <dt>请求 scope（{a.requestedScopes.length}）</dt>
            <dd>
              <div className="chips">
                {a.requestedScopes.map((s) => (
                  <Chip key={s}>{s}</Chip>
                ))}
              </div>
            </dd>
          </div>
          {a.action && (
            <div className="span-2">
              <dt>动作</dt>
              <dd className="mono">
                {a.action.tool} · {a.action.scope} {a.action.argsDigest ? ` · ${a.action.argsDigest}` : ''}
              </dd>
            </div>
          )}
        </dl>
      </div>

      {a.context && Object.keys(a.context).length > 0 && (
        <div className="section">
          <div className="section-title">上下文</div>
          <pre className="code-block">{JSON.stringify(a.context, null, 2)}</pre>
        </div>
      )}

      {pending && can('approvals.decide') && (
        <div className="section">
          <Field label="备注">
            <input className="input" value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
          {error && <div className="form-error">{error}</div>}
        </div>
      )}
    </Drawer>
  )
}
