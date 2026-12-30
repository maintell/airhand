import { get } from '../api'
import { fmtTimeSec, shortId } from '../format'
import type { AuditEvent, Device, Enrollment, ListResponse, Me, Relay, SessionItem, Approval } from '../types'
import { Empty, ErrorNote, Loading, PageHead, Status, useAsync } from '../ui'

function hasPerm(me: Me, p: string) {
  return me.permissions.includes('*') || me.permissions.includes(p)
}

export function Overview({ me, navigate }: { me: Me; navigate: (key: string) => void }) {
  const can = (p: string) => hasPerm(me, p)
  const state = useAsync(async () => {
    const safe = <T,>(p: Promise<T>, fallback: T): Promise<T> => p.catch(() => fallback)
    const [devices, pendingEnrollments, activeSessions, pendingApprovals, relays, audit] = await Promise.all([
      can('devices.read')
        ? safe(get<ListResponse<Device>>('/api/v1/devices'), { items: [] }).then((r) => r.items)
        : Promise.resolve(null),
      can('enrollments.read')
        ? safe(get<ListResponse<Enrollment>>('/api/v1/enrollments', { status: 'pending' }), { items: [] }).then((r) => r.items)
        : Promise.resolve(null),
      can('sessions.read')
        ? safe(get<ListResponse<SessionItem>>('/api/v1/sessions', { status: 'active' }), { items: [] }).then((r) => r.items)
        : Promise.resolve(null),
      can('approvals.read')
        ? safe(get<ListResponse<Approval>>('/api/v1/approvals', { status: 'pending' }), { items: [] }).then((r) => r.items)
        : Promise.resolve(null),
      can('relays.read') ? safe(get<ListResponse<Relay>>('/api/v1/relays'), { items: [] }).then((r) => r.items) : Promise.resolve(null),
      can('audit.read')
        ? safe(get<ListResponse<AuditEvent>>('/api/v1/audit/events', { limit: 8 }), { items: [] }).then((r) => r.items)
        : Promise.resolve(null),
    ])
    return { devices, pendingEnrollments, activeSessions, pendingApprovals, relays, audit }
  }, [])

  if (state.loading && !state.data) return <Loading />
  if (state.error) return <ErrorNote error={state.error} onRetry={state.reload} />
  const d = state.data!

  const onlineDevices = d.devices ? d.devices.filter((x) => x.lastSeenAt && Date.now() - new Date(x.lastSeenAt).getTime() < 120_000).length : 0
  const onlineRelays = d.relays ? d.relays.filter((r) => r.status === 'online').length : 0

  return (
    <>
      <PageHead title="总览" />
      <div className="stats">
        {d.devices && (
          <div className="stat link" onClick={() => navigate('devices')}>
            <div className="stat-label">设备</div>
            <div className="stat-value">{d.devices.length}</div>
            <div className="stat-sub">在线 {onlineDevices}</div>
          </div>
        )}
        {d.pendingEnrollments && (
          <div className="stat link" onClick={() => navigate('enrollments')}>
            <div className="stat-label">待审批入网</div>
            <div className="stat-value">{d.pendingEnrollments.length}</div>
            <div className="stat-sub">入网申请</div>
          </div>
        )}
        {d.pendingApprovals && (
          <div className="stat link" onClick={() => navigate('approvals')}>
            <div className="stat-label">待审批请求</div>
            <div className="stat-value">{d.pendingApprovals.length}</div>
            <div className="stat-sub">连接与动作</div>
          </div>
        )}
        {d.activeSessions && (
          <div className="stat link" onClick={() => navigate('sessions')}>
            <div className="stat-label">活跃会话</div>
            <div className="stat-value">{d.activeSessions.length}</div>
            <div className="stat-sub">进行中</div>
          </div>
        )}
        {d.relays && (
          <div className="stat link" onClick={() => navigate('relays')}>
            <div className="stat-label">中继</div>
            <div className="stat-value">
              {onlineRelays}
              <span className="muted" style={{ fontSize: 15, fontWeight: 400 }}>
                {' '}
                / {d.relays.length}
              </span>
            </div>
            <div className="stat-sub">在线 / 总数</div>
          </div>
        )}
      </div>

      {d.audit && (
        <>
          <div className="section-title">最近审计</div>
          <div className="table-wrap">
            {d.audit.length === 0 ? (
              <Empty />
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th style={{ width: 128 }}>时间</th>
                    <th>事件</th>
                    <th>主体</th>
                    <th>结果</th>
                  </tr>
                </thead>
                <tbody>
                  {d.audit.map((ev) => (
                    <tr
                      key={ev.id}
                      className={can('audit.read') ? 'clickable' : undefined}
                      onClick={() => can('audit.read') && navigate('audit')}
                    >
                      <td className="mono nowrap">{fmtTimeSec(ev.ts)}</td>
                      <td>
                        <span className="main-cell">{ev.eventType}</span>
                        {ev.resource && <div className="sub-cell mono">{ev.resource}</div>}
                      </td>
                      <td className="mono">{shortId(ev.actorUserId ?? ev.actorDeviceId)}</td>
                      <td>
                        <Status value={ev.result} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </>
  )
}
