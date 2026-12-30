import { useMemo, useState } from 'react'
import { get, post } from '../api'
import { canDo, duration, fmtBytes, fmtTime, fmtTimeSec, shortId, statusText } from '../format'
import type { Device, ListResponse, Me, SessionItem, User } from '../types'
import {
  Chip,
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

export function Sessions({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const [status, setStatus] = useState('')
  const [route, setRoute] = useState('')
  const [targetId, setTargetId] = useState('')
  const [detail, setDetail] = useState<SessionItem | null>(null)

  const state = useAsync(
    () =>
      get<ListResponse<SessionItem>>('/api/v1/sessions', {
        status: status || undefined,
        route: route || undefined,
        targetDeviceId: targetId || undefined,
      }),
    [status, route, targetId],
  )
  const lookups = useAsync(async () => {
    const [devices, users] = await Promise.all([
      can('devices.read') ? get<ListResponse<Device>>('/api/v1/devices').catch(() => ({ items: [] as Device[] })) : Promise.resolve({ items: [] as Device[] }),
      can('users.read') ? get<ListResponse<User>>('/api/v1/users').catch(() => ({ items: [] as User[] })) : Promise.resolve({ items: [] as User[] }),
    ])
    return { devices: devices.items, users: users.items }
  }, [])

  const devices = lookups.data?.devices ?? []
  const users = lookups.data?.users ?? []
  const deviceMap = useMemo(() => new Map(devices.map((d) => [d.id, d.displayName])), [devices])
  const userMap = useMemo(() => new Map(users.map((u) => [u.id, u.displayName || u.email])), [users])
  const items = state.data?.items ?? []

  return (
    <>
      <PageHead title="会话" />
      <div className="toolbar">
        <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">全部状态</option>
          <option value="active">活跃</option>
          <option value="pending">等待中</option>
          <option value="closed">已关闭</option>
        </select>
        <select className="select" value={route} onChange={(e) => setRoute(e.target.value)}>
          <option value="">全部路由</option>
          <option value="relay">中继</option>
          <option value="direct">直连</option>
        </select>
        <select className="select" value={targetId} onChange={(e) => setTargetId(e.target.value)}>
          <option value="">全部目标</option>
          {devices.map((d) => (
            <option key={d.id} value={d.id}>
              {d.displayName}
            </option>
          ))}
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
                  <th>会话</th>
                  <th>状态</th>
                  <th>主控</th>
                  <th>目标</th>
                  <th>路由</th>
                  <th>开始</th>
                  <th>时长</th>
                </tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id} className="clickable" onClick={() => setDetail(s)}>
                    <td className="mono" title={String(s.id)}>
                      {String(s.id).slice(0, 10)}
                    </td>
                    <td>
                      <Status value={s.status} />
                    </td>
                    <td>
                      <div>{s.controllerUserId ? userMap.get(s.controllerUserId) ?? shortId(s.controllerUserId) : '—'}</div>
                      <div className="sub-cell mono">{deviceMap.get(s.controllerDeviceId) ?? shortId(s.controllerDeviceId)}</div>
                    </td>
                    <td>{deviceMap.get(s.targetDeviceId) ?? <span className="mono">{shortId(s.targetDeviceId)}</span>}</td>
                    <td>
                      <Status value={s.route} />
                    </td>
                    <td className="nowrap" title={fmtTime(s.createdAt)}>
                      {fmtTimeSec(s.startedAt ?? s.createdAt)}
                    </td>
                    <td className="nowrap">{duration(s.startedAt ?? s.createdAt, s.endedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {detail && (
        <SessionDrawer
          session={detail}
          me={me}
          userMap={userMap}
          deviceMap={deviceMap}
          onClose={() => setDetail(null)}
          onChanged={() => {
            state.reload()
            setDetail(null)
          }}
          onToast={(m) => toast.push(m, 'ok')}
        />
      )}
    </>
  )
}

function SessionDrawer({
  session,
  me,
  userMap,
  deviceMap,
  onClose,
  onChanged,
  onToast,
}: {
  session: SessionItem
  me: Me
  userMap: Map<string, string>
  deviceMap: Map<string, string>
  onClose: () => void
  onChanged: () => void
  onToast: (m: string) => void
}) {
  const canDisconnect = canDo(me, 'sessions.disconnect')
  const live = session.status === 'active' || session.status === 'pending'
  const [disconnectOpen, setDisconnectOpen] = useState(false)

  const nameOf = (map: Map<string, string>, id?: string | null) => (id ? map.get(id) ?? <span className="mono">{id}</span> : '—')

  return (
    <Drawer
      title={`会话 ${String(session.id).slice(0, 12)}`}
      onClose={onClose}
      footer={
        live && canDisconnect ? (
          <button className="btn danger" onClick={() => setDisconnectOpen(true)}>
            强制断开
          </button>
        ) : undefined
      }
    >
      <div className="row wrap" style={{ marginBottom: 4 }}>
        <Status value={session.status} />
        <Status value={session.route} />
        {session.forceRelay && <Chip>强制中继</Chip>}
        <span className="mono muted">{session.id}</span>
      </div>

      <div className="section">
        <div className="section-title">信息</div>
        <dl className="facts">
          <div>
            <dt>主控用户</dt>
            <dd>{nameOf(userMap, session.controllerUserId)}</dd>
          </div>
          <div>
            <dt>主控设备</dt>
            <dd>{nameOf(deviceMap, session.controllerDeviceId)}</dd>
          </div>
          <div>
            <dt>目标设备</dt>
            <dd>{nameOf(deviceMap, session.targetDeviceId)}</dd>
          </div>
          <div>
            <dt>中继节点</dt>
            <dd className="mono">{session.relayNode || '—'}</dd>
          </div>
          <div>
            <dt>主控 IP</dt>
            <dd className="mono">{session.controllerIp || '—'}</dd>
          </div>
          <div>
            <dt>授权 ID</dt>
            <dd className="mono">{session.grantId}</dd>
          </div>
          <div>
            <dt>开始时间</dt>
            <dd>{fmtTime(session.startedAt)}</dd>
          </div>
          <div>
            <dt>结束时间</dt>
            <dd>{fmtTime(session.endedAt)}</dd>
          </div>
          <div>
            <dt>时长</dt>
            <dd>{duration(session.startedAt ?? session.createdAt, session.endedAt)}</dd>
          </div>
          <div>
            <dt>结束原因</dt>
            <dd>{session.endReason || '—'}</dd>
          </div>
          <div>
            <dt>流量（主控→目标）</dt>
            <dd className="num">{fmtBytes(session.bytesFromController)}</dd>
          </div>
          <div>
            <dt>流量（目标→主控）</dt>
            <dd className="num">{fmtBytes(session.bytesFromHost)}</dd>
          </div>
          <div className="span-2">
            <dt>授予 scope（{session.grantedScopes.length}）</dt>
            <dd>
              <div className="chips">
                {session.grantedScopes.map((s) => (
                  <Chip key={s}>{s}</Chip>
                ))}
              </div>
            </dd>
          </div>
          <div className="span-2">
            <dt>请求 scope（{session.requestedScopes.length}）</dt>
            <dd>
              <div className="chips">
                {session.requestedScopes.map((s) => (
                  <Chip key={s}>{s}</Chip>
                ))}
              </div>
            </dd>
          </div>
        </dl>
      </div>

      {disconnectOpen && (
        <ReasonDialog
          title="强制断开该会话"
          label="原因"
          confirmLabel="断开"
          danger
          onCancel={() => setDisconnectOpen(false)}
          onConfirm={async (reason) => {
            await post(`/api/v1/sessions/${session.id}/disconnect`, { reason: reason || undefined })
            onToast('已发送断开指令')
            onChanged()
          }}
        />
      )}
    </Drawer>
  )
}
