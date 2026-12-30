import { useState } from 'react'
import { get, post } from '../api'
import { canDo, fmtTime, relTime, shortId } from '../format'
import type { AgentSummary, Approval, AuditEvent, Device, ListResponse, Me } from '../types'
import { Badge, Empty, ErrorNote, Loading, PageHead, Status, useAsync, useToast } from '../ui'

export function Agent({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const [busyId, setBusyId] = useState('')

  const summary = useAsync(() => get<AgentSummary>('/api/v1/agent/summary'), [])
  const devices = useAsync(
    () => get<ListResponse<Device>>('/api/v1/devices').catch(() => ({ items: [] as Device[] })),
    [],
  )
  const events = useAsync(
    () =>
      can('audit.read')
        ? get<ListResponse<AuditEvent>>('/api/v1/audit/events', { category: 'agent', limit: 30 }).catch(() => ({
            items: [] as AuditEvent[],
          }))
        : Promise.resolve({ items: [] as AuditEvent[] }),
    [],
  )
  const approvals = useAsync(
    () =>
      can('approvals.read')
        ? get<ListResponse<Approval>>('/api/v1/approvals', { status: 'pending', kind: 'action' }).catch(() => ({
            items: [] as Approval[],
          }))
        : Promise.resolve({ items: [] as Approval[] }),
    [],
  )

  const decide = async (id: string, decision: 'approve' | 'deny') => {
    setBusyId(id + decision)
    try {
      await post(`/api/v1/approvals/${id}/decide`, { decision })
      toast.push(decision === 'approve' ? '已批准' : '已拒绝', 'ok')
      approvals.reload()
      summary.reload()
      events.reload()
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), 'bad')
    } finally {
      setBusyId('')
    }
  }

  const agentDevices = (devices.data?.items ?? []).filter((d) => d.deviceClass === 'agent')
  const pending = approvals.data?.items ?? []
  const rows = events.data?.items ?? []
  const sum = summary.data

  return (
    <>
      <PageHead title="Agent" sub="Agent 设备、工具调用审计与动作许可" />
      {summary.error && <ErrorNote error={summary.error} onRetry={summary.reload} />}
      <div className="stats">
        <div className="stat">
          <div className="stat-label">Agent 设备</div>
          <div className="stat-value">{sum ? sum.agentDevices : '—'}</div>
          <div className="stat-sub">在线 {sum ? sum.agentDevicesOnline : '—'}</div>
        </div>
        <div className="stat">
          <div className="stat-label">近 24h 工具调用</div>
          <div className="stat-value">{sum ? sum.auditCalls24h : '—'}</div>
          <div className="stat-sub">agent 审计事件</div>
        </div>
        <div className="stat">
          <div className="stat-label">待处理动作许可</div>
          <div className="stat-value">{sum ? sum.pendingApprovals : '—'}</div>
          <div className="stat-sub">审批单</div>
        </div>
        <div className="stat">
          <div className="stat-label">待确认助手动作</div>
          <div className="stat-value">{sum ? sum.pendingActions : '—'}</div>
          <div className="stat-sub">管理助手草稿</div>
        </div>
      </div>

      <div className="section">
        <div className="section-title">待处理动作许可</div>
        <div className="table-wrap">
          {approvals.loading && !approvals.data ? (
            <Loading />
          ) : pending.length === 0 ? (
            <Empty text="暂无待处理动作许可" />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>工具 / Scope</th>
                  <th>状态</th>
                  <th>目标设备</th>
                  <th>创建</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {pending.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <div className="mono">{a.action?.tool || a.action?.scope || '—'}</div>
                      <div className="sub-cell mono">{a.id}</div>
                    </td>
                    <td>
                      <Status value={a.status} />
                    </td>
                    <td className="mono">{a.targetDeviceId ? shortId(a.targetDeviceId) : '—'}</td>
                    <td className="nowrap" title={fmtTime(a.createdAt)}>
                      {relTime(a.createdAt)}
                    </td>
                    <td>
                      {can('approvals.decide') ? (
                        <div className="row">
                          <button
                            className="btn sm primary"
                            disabled={!!busyId}
                            onClick={() => decide(a.id, 'approve')}
                          >
                            批准
                          </button>
                          <button
                            className="btn sm ghost"
                            disabled={!!busyId}
                            onClick={() => decide(a.id, 'deny')}
                          >
                            拒绝
                          </button>
                        </div>
                      ) : (
                        <span className="muted">只读</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="section">
        <div className="section-title">Agent 设备</div>
        <div className="table-wrap">
          {devices.loading && !devices.data ? (
            <Loading />
          ) : agentDevices.length === 0 ? (
            <Empty text="暂无 agent 类型设备" />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>名称</th>
                  <th>状态</th>
                  <th>类型</th>
                  <th>系统</th>
                  <th>最近在线</th>
                  <th>ID</th>
                </tr>
              </thead>
              <tbody>
                {agentDevices.map((d) => (
                  <tr key={d.id}>
                    <td className="main-cell">{d.displayName}</td>
                    <td>
                      <Status value={d.status} />
                    </td>
                    <td>
                      <Badge tone="info">{d.deviceClass}</Badge>
                    </td>
                    <td>{d.os || '—'}</td>
                    <td className="nowrap">{d.lastSeenAt ? relTime(d.lastSeenAt) : '—'}</td>
                    <td className="mono sub-cell">{d.id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="section">
        <div className="section-title">工具调用时间线</div>
        <div className="table-wrap">
          {events.loading && !events.data ? (
            <Loading />
          ) : rows.length === 0 ? (
            <Empty text="暂无 agent 审计事件" />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>事件</th>
                  <th>Agent</th>
                  <th>目标设备</th>
                  <th>结果 / 风险</th>
                  <th>会话</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((ev) => (
                  <tr key={ev.id}>
                    <td className="nowrap" title={fmtTime(ev.ts)}>
                      {relTime(ev.ts)}
                    </td>
                    <td className="mono">{ev.eventType}</td>
                    <td className="mono">{ev.agentId || '—'}</td>
                    <td className="mono">{ev.targetDeviceId ? shortId(ev.targetDeviceId) : '—'}</td>
                    <td>
                      <Badge tone={ev.result === 'success' ? 'ok' : ev.result === 'denied' || ev.result === 'failed' ? 'bad' : 'muted'}>
                        {ev.result}
                      </Badge>{' '}
                      <span className="muted">{ev.risk}</span>
                    </td>
                    <td className="mono">{ev.sessionId ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  )
}
