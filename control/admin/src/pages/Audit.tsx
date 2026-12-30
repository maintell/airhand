import { useEffect, useMemo, useState } from 'react'
import { del, get, patch, post } from '../api'
import {
  canDo,
  datetimeLocalValue,
  fmtBytes,
  fmtTime,
  fmtTimeSec,
  shortHash,
  toRFC3339,
} from '../format'
import type { AuditAnchor, AuditEvent, AuditSink, ExportResult, ListResponse, Me } from '../types'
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
  Status,
  useAsync,
  useToast,
} from '../ui'

type Tab = 'events' | 'anchors' | 'sinks'

const RANGES: { label: string; ms: number }[] = [
  { label: '1 小时', ms: 3600 * 1000 },
  { label: '24 小时', ms: 24 * 3600 * 1000 },
  { label: '7 天', ms: 7 * 24 * 3600 * 1000 },
  { label: '30 天', ms: 30 * 24 * 3600 * 1000 },
  { label: '90 天', ms: 90 * 24 * 3600 * 1000 },
]

export function Audit({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const [tab, setTab] = useState<Tab>('events')

  return (
    <>
      <PageHead title="审计" />
      <div className="tabs">
        <button className={`tab${tab === 'events' ? ' active' : ''}`} onClick={() => setTab('events')}>
          事件
        </button>
        <button className={`tab${tab === 'sinks' ? ' active' : ''}`} onClick={() => setTab('sinks')}>
          SIEM 出口
        </button>
        <button className={`tab${tab === 'anchors' ? ' active' : ''}`} onClick={() => setTab('anchors')}>
          锚点
        </button>
      </div>
      {tab === 'events' && <EventsTab me={me} />}
      {tab === 'sinks' && <SinksTab me={me} canManage={can('audit.sinks.manage')} />}
      {tab === 'anchors' && <AnchorsTab />}
    </>
  )
}

function EventsTab({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const [rangeIdx, setRangeIdx] = useState(1)
  const [category, setCategory] = useState('')
  const [result, setResult] = useState('')
  const [risk, setRisk] = useState('')
  const [qInput, setQInput] = useState('')
  const [q, setQ] = useState('')
  const [detail, setDetail] = useState<AuditEvent | null>(null)
  const [verify, setVerify] = useState<{ valid: boolean; checkedEvents: number; brokenAtSeq?: number | null } | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)

  useEffect(() => {
    const t = window.setTimeout(() => setQ(qInput.trim()), 250)
    return () => window.clearTimeout(t)
  }, [qInput])

  const now = useMemo(() => Date.now(), [rangeIdx, category, result, risk, q])
  const range = RANGES[rangeIdx]

  const state = useAsync(
    () =>
      get<ListResponse<AuditEvent>>('/api/v1/audit/events', {
        from: new Date(now - range.ms).toISOString(),
        to: new Date(now + 1000).toISOString(),
        category: category || undefined,
        result: result || undefined,
        risk: risk || undefined,
        q: q || undefined,
        limit: 200,
      }),
    [now, range.ms, category, result, risk, q],
  )

  const items = state.data?.items ?? []
  const fromIso = new Date(now - range.ms).toISOString()
  const toIso = new Date(now + 1000).toISOString()

  const runVerify = async () => {
    setVerifying(true)
    try {
      const res = await post<{ valid: boolean; checkedEvents: number; brokenAtSeq?: number | null }>('/api/v1/audit/verify', {})
      setVerify(res)
    } catch (e) {
      toast.push(e instanceof Error ? e.message : String(e), 'bad')
    } finally {
      setVerifying(false)
    }
  }

  return (
    <>
      <div className="toolbar">
        <select className="select" value={rangeIdx} onChange={(e) => setRangeIdx(Number(e.target.value))}>
          {RANGES.map((r, i) => (
            <option key={r.label} value={i}>
              最近 {r.label}
            </option>
          ))}
        </select>
        <select className="select" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">全部分类</option>
          <option value="admin">admin</option>
          <option value="auth">auth</option>
          <option value="connection">connection</option>
          <option value="session">session</option>
          <option value="device">device</option>
          <option value="agent">agent</option>
        </select>
        <select className="select" value={result} onChange={(e) => setResult(e.target.value)}>
          <option value="">全部结果</option>
          <option value="success">成功</option>
          <option value="denied">拒绝</option>
          <option value="failure">失败</option>
        </select>
        <select className="select" value={risk} onChange={(e) => setRisk(e.target.value)}>
          <option value="">全部风险</option>
          <option value="low">低</option>
          <option value="medium">中</option>
          <option value="high">高</option>
          <option value="critical">严重</option>
        </select>
        <input className="input grow" placeholder="搜索内容" value={qInput} onChange={(e) => setQInput(e.target.value)} />
        <button className="btn" onClick={runVerify} disabled={verifying}>
          {verifying ? '校验中…' : '校验链'}
        </button>
        {can('audit.export') && (
          <button className="btn" onClick={() => setExportOpen(true)}>
            导出
          </button>
        )}
      </div>

      {verify && (
        <div className={`banner ${verify.valid ? 'ok' : 'bad'}`}>
          {verify.valid
            ? `校验通过 · ${verify.checkedEvents} 条`
            : `校验失败 · seq ${verify.brokenAtSeq ?? '?'} · 已检查 ${verify.checkedEvents} 条`}
        </div>
      )}

      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <>
          <div className="table-wrap">
            {items.length === 0 ? (
              <Empty />
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>时间</th>
                    <th>分类</th>
                    <th>事件</th>
                    <th>主体</th>
                    <th>动作 / 资源</th>
                    <th>结果</th>
                    <th>风险</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((ev) => (
                    <tr key={ev.id} className="clickable" onClick={() => setDetail(ev)}>
                      <td className="mono nowrap">{fmtTimeSec(ev.ts)}</td>
                      <td>{ev.category}</td>
                      <td>
                        <div className="main-cell">{ev.eventType}</div>
                        {ev.scope && <div className="sub-cell mono">{ev.scope}</div>}
                      </td>
                      <td className="mono">{shortHash(ev.actorUserId ?? ev.actorDeviceId ?? ev.actorType)}</td>
                      <td>
                        <span>{ev.action || '—'}</span>
                        {ev.resource && <div className="sub-cell mono">{ev.resource}</div>}
                      </td>
                      <td>
                        <Status value={ev.result} />
                      </td>
                      <td>
                        <Badge tone={ev.risk === 'high' || ev.risk === 'critical' ? 'bad' : ev.risk === 'medium' ? 'warn' : 'muted'}>
                          {ev.risk === 'low' ? '低' : ev.risk === 'medium' ? '中' : ev.risk === 'high' ? '高' : ev.risk === 'critical' ? '严重' : ev.risk}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          {state.data?.nextCursor && (
            <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
              仅显示最近 {items.length} 条，缩小时间范围或筛选条件查看更多
            </div>
          )}
        </>
      )}

      {detail && <EventDrawer event={detail} onClose={() => setDetail(null)} />}
      {exportOpen && (
        <ExportDrawer
          from={fromIso}
          to={toIso}
          onClose={() => setExportOpen(false)}
          onExported={() => toast.push('导出已生成', 'ok')}
        />
      )}
    </>
  )
}

function EventDrawer({ event, onClose }: { event: AuditEvent; onClose: () => void }) {
  return (
    <Drawer title={event.eventType} onClose={onClose}>
      <div className="row wrap" style={{ marginBottom: 4 }}>
        <Status value={event.result} />
        <Badge tone="muted">{event.category}</Badge>
        {event.abnormal && <Badge tone="bad">异常</Badge>}
        <span className="mono muted">{event.id}</span>
      </div>
      <dl className="facts" style={{ marginTop: 12 }}>
        <div>
          <dt>发生时间</dt>
          <dd>{fmtTime(event.ts)}</dd>
        </div>
        <div>
          <dt>接收时间</dt>
          <dd>{fmtTime(event.receivedAt)}</dd>
        </div>
        <div>
          <dt>主体类型</dt>
          <dd>{event.actorType}</dd>
        </div>
        <div>
          <dt>风险</dt>
          <dd>{event.risk}</dd>
        </div>
        <div className="span-2">
          <dt>主体用户</dt>
          <dd className="mono">{event.actorUserId || '—'}</dd>
        </div>
        <div className="span-2">
          <dt>主体设备</dt>
          <dd className="mono">{event.actorDeviceId || '—'}</dd>
        </div>
        <div className="span-2">
          <dt>目标设备</dt>
          <dd className="mono">{event.targetDeviceId || '—'}</dd>
        </div>
        <div>
          <dt>会话</dt>
          <dd className="mono">{event.sessionId ?? '—'}</dd>
        </div>
        <div>
          <dt>授权</dt>
          <dd className="mono">{event.grantId || '—'}</dd>
        </div>
        <div>
          <dt>Scope</dt>
          <dd className="mono">{event.scope || '—'}</dd>
        </div>
        <div>
          <dt>动作</dt>
          <dd>{event.action || '—'}</dd>
        </div>
        <div className="span-2">
          <dt>资源</dt>
          <dd className="mono">{event.resource || '—'}</dd>
        </div>
        {event.agentId && (
          <div className="span-2">
            <dt>Agent</dt>
            <dd className="mono">{event.agentId}</dd>
          </div>
        )}
        <div>
          <dt>来源 IP</dt>
          <dd className="mono">{event.sourceIp || '—'}</dd>
        </div>
        <div>
          <dt>原因码</dt>
          <dd className="mono">{event.reasonCode || '—'}</dd>
        </div>
        <div>
          <dt>设备序号</dt>
          <dd className="num">{event.deviceSeq ?? '—'}</dd>
        </div>
        <div>
          <dt>签名设备</dt>
          <dd className="mono">{event.signerDeviceId || '—'}</dd>
        </div>
        <div className="span-2">
          <dt>Hash</dt>
          <dd className="mono">{event.hash || '—'}</dd>
        </div>
        <div className="span-2">
          <dt>Prev Hash</dt>
          <dd className="mono">{event.prevHash || '—'}</dd>
        </div>
        <div className="span-2">
          <dt>Signature</dt>
          <dd className="mono">{event.signature || '—'}</dd>
        </div>
      </dl>
      {event.detail != null && (
        <div className="section">
          <div className="section-title">详情</div>
          <pre className="code-block">{JSON.stringify(event.detail, null, 2)}</pre>
        </div>
      )}
    </Drawer>
  )
}

function ExportDrawer({
  from,
  to,
  onClose,
  onExported,
}: {
  from: string
  to: string
  onClose: () => void
  onExported: () => void
}) {
  const [format, setFormat] = useState('jsonl')
  const [fromLocal, setFromLocal] = useState(datetimeLocalValue(new Date(from).getTime()))
  const [toLocal, setToLocal] = useState(datetimeLocalValue(new Date(to).getTime()))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<ExportResult | null>(null)

  const create = async () => {
    setBusy(true)
    setError('')
    try {
      const res = await post<ExportResult>('/api/v1/audit/exports', {
        from: toRFC3339(fromLocal),
        to: toRFC3339(toLocal),
        format,
      })
      setResult(res)
      onExported()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Drawer
      title="导出审计"
      onClose={onClose}
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            关闭
          </button>
          <button className="btn primary" onClick={create} disabled={busy}>
            {busy ? '生成中…' : result ? '重新生成' : '生成导出'}
          </button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="开始时间">
          <input className="input" type="datetime-local" value={fromLocal} onChange={(e) => setFromLocal(e.target.value)} />
        </Field>
        <Field label="结束时间">
          <input className="input" type="datetime-local" value={toLocal} onChange={(e) => setToLocal(e.target.value)} />
        </Field>
        <Field label="格式">
          <select className="select" value={format} onChange={(e) => setFormat(e.target.value)}>
            <option value="jsonl">JSONL</option>
            <option value="csv">CSV</option>
          </select>
        </Field>
      </div>
      {error && <div className="form-error">{error}</div>}
      {result && (
        <div className="section">
          <div className="section-title">导出结果</div>
          <dl className="facts">
            <div>
              <dt>大小</dt>
              <dd>{fmtBytes(result.sizeBytes)}</dd>
            </div>
            <div>
              <dt>格式</dt>
              <dd>{result.format}</dd>
            </div>
            <div className="span-2">
              <dt>SHA-256</dt>
              <dd className="mono">{result.sha256}</dd>
            </div>
          </dl>
          <div style={{ marginTop: 12 }}>
            <a className="btn primary" href={result.downloadUrl} download>
              下载文件
            </a>
          </div>
        </div>
      )}
    </Drawer>
  )
}

function SinksTab({ me, canManage }: { me: Me; canManage: boolean }) {
  void me
  const toast = useToast()
  const state = useAsync(() => get<ListResponse<AuditSink>>('/api/v1/audit/sinks'), [])
  const [editing, setEditing] = useState<AuditSink | 'new' | null>(null)
  const items = state.data?.items ?? []

  return (
    <>
      <div className="toolbar">
        <span className="muted" style={{ fontSize: 12.5 }}>未接入定时推送，仅保存配置</span>
        <span className="grow" />
        {canManage && (
          <button className="btn primary" onClick={() => setEditing('new')}>
            新建出口
          </button>
        )}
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
                  <th>名称</th>
                  <th>类型</th>
                  <th>地址</th>
                  <th>状态</th>
                  <th>最近成功</th>
                  <th>最近错误</th>
                </tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id} className={canManage ? 'clickable' : undefined} onClick={() => canManage && setEditing(s)}>
                    <td className="main-cell">{s.name}</td>
                    <td className="mono">{s.kind}</td>
                    <td className="mono">{s.endpoint}</td>
                    <td>{s.enabled ? <Badge tone="ok" dot>启用</Badge> : <Badge tone="muted" dot>停用</Badge>}</td>
                    <td className="nowrap">{s.lastSuccessAt ? fmtTime(s.lastSuccessAt) : <span className="muted">—</span>}</td>
                    <td>{s.lastError ? <span style={{ color: 'var(--bad)' }}>{s.lastError}</span> : <span className="muted">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
      {editing && (
        <SinkDrawer
          sink={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(msg) => {
            toast.push(msg, 'ok')
            setEditing(null)
            state.reload()
          }}
        />
      )}
    </>
  )
}

function SinkDrawer({ sink, onClose, onSaved }: { sink: AuditSink | null; onClose: () => void; onSaved: (msg: string) => void }) {
  const [name, setName] = useState(sink?.name ?? '')
  const [kind, setKind] = useState(sink?.kind ?? 'webhook')
  const [endpoint, setEndpoint] = useState(sink?.endpoint ?? '')
  const [secret, setSecret] = useState('')
  const [filterText, setFilterText] = useState(sink?.filter ? JSON.stringify(sink.filter, null, 2) : '')
  const [enabled, setEnabled] = useState(sink?.enabled ?? true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)

  const save = async () => {
    if (!name.trim() || !endpoint.trim()) {
      setError('请填写名称和地址')
      return
    }
    let filter: unknown = undefined
    if (filterText.trim()) {
      try {
        filter = JSON.parse(filterText)
      } catch {
        setError('过滤条件不是合法 JSON')
        return
      }
    }
    setBusy(true)
    setError('')
    try {
      if (sink) {
        await patch(`/api/v1/audit/sinks/${sink.id}`, {
          name: name.trim(),
          endpoint: endpoint.trim(),
          enabled,
          filter,
          secret: secret || undefined,
        })
        onSaved('已保存')
      } else {
        await post('/api/v1/audit/sinks', {
          name: name.trim(),
          kind,
          endpoint: endpoint.trim(),
          enabled,
          filter,
          secret: secret || undefined,
        })
        onSaved('出口已创建')
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  return (
    <Drawer
      title={sink ? sink.name : '新建出口'}
      onClose={onClose}
      footer={
        <>
          {sink && (
            <button className="btn danger" style={{ marginRight: 'auto' }} onClick={() => setConfirmDelete(true)}>
              删除
            </button>
          )}
          <button className="btn ghost" onClick={onClose}>
            取消
          </button>
          <button className="btn primary" onClick={save} disabled={busy}>
            {busy ? '保存中…' : '保存'}
          </button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="名称">
          <input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="类型">
          <select className="select" value={kind} disabled={!!sink} onChange={(e) => setKind(e.target.value)}>
            <option value="webhook">webhook</option>
            <option value="syslog">syslog</option>
            <option value="otlp">otlp</option>
          </select>
        </Field>
        <Field label="地址" className="span-2">
          <input className="input mono" value={endpoint} placeholder="https://…" onChange={(e) => setEndpoint(e.target.value)} />
        </Field>
        <Field label="密钥" hint="留空则不修改" className="span-2">
          <input className="input" type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} />
        </Field>
        <Field label="过滤条件" hint="JSON，可留空" className="span-2">
          <textarea className="textarea mono" rows={3} value={filterText} onChange={(e) => setFilterText(e.target.value)} />
        </Field>
        <Field label="启用">
          <label className="check" style={{ height: 32 }}>
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            <span>{enabled ? '启用' : '停用'}</span>
          </label>
        </Field>
      </div>
      {error && <div className="form-error">{error}</div>}
      {confirmDelete && sink && (
        <ConfirmDialog
          title="删除出口"
          message={`确认删除出口「${sink.name}」？`}
          confirmLabel="删除"
          danger
          onCancel={() => setConfirmDelete(false)}
          onConfirm={async () => {
            await del(`/api/v1/audit/sinks/${sink.id}`)
            onSaved('出口已删除')
          }}
        />
      )}
    </Drawer>
  )
}

function AnchorsTab() {
  const state = useAsync(() => get<ListResponse<AuditAnchor>>('/api/v1/audit/anchors'), [])
  const items = state.data?.items ?? []
  return state.loading && !state.data ? (
    <Loading />
  ) : state.error ? (
    <ErrorNote error={state.error} onRetry={state.reload} />
  ) : (
    <div className="table-wrap">
      {items.length === 0 ? (
        <Empty text="暂无锚点" />
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>周期开始</th>
              <th>周期结束</th>
              <th>序号范围</th>
              <th>签名者</th>
              <th>Merkle Root</th>
              <th>创建时间</th>
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id}>
                <td className="mono nowrap">{fmtTimeSec(a.periodStart)}</td>
                <td className="mono nowrap">{fmtTimeSec(a.periodEnd)}</td>
                <td className="mono">
                  {a.firstSeq} – {a.lastSeq}
                </td>
                <td className="mono">{a.signerKeyId}</td>
                <td className="mono" title={a.merkleRoot}>
                  {shortHash(a.merkleRoot)}
                </td>
                <td className="nowrap">{fmtTime(a.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
