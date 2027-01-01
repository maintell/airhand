import { useEffect, useRef, useState } from 'react'
import { errorText, get, getCsrfToken, post } from '../api'
import { canDo, relTime, shortId } from '../format'
import type {
  AgentConfig,
  AgentTask,
  AgentTaskDetail,
  Approval,
  Device,
  ListResponse,
  Me,
} from '../types'
import { Badge, Empty, ErrorNote, Loading, PageHead, Status, useAsync, useToast } from '../ui'

interface WbEvent {
  type: string
  text?: string
  id?: string
  name?: string
  arguments?: unknown
  ok?: boolean
  approved?: boolean
  result?: Record<string, unknown>
  status?: string
  error?: string
  message?: string
  taskId?: string
  deviceId?: string
  mode?: string
  tokensUsed?: number
}

function stepToEvent(kind: string, payload: Record<string, unknown>): WbEvent {
  switch (kind) {
    case 'user':
      return { type: 'user', text: String(payload.text ?? '') }
    case 'assistant':
      return { type: 'assistant', text: String(payload.text ?? '') }
    case 'tool_call':
      return {
        type: 'tool_call',
        id: payload.id as string | undefined,
        name: payload.name as string | undefined,
        arguments: payload.arguments,
      }
    case 'tool_result':
      return {
        type: 'tool_result',
        id: payload.id as string | undefined,
        name: payload.name as string | undefined,
        ok: Boolean(payload.ok),
        result: payload,
      }
    case 'tool_confirm':
      return {
        type: 'confirm_required',
        id: payload.id as string | undefined,
        name: payload.name as string | undefined,
        arguments: payload.arguments,
      }
    default:
      return { type: kind, ...(payload as object) }
  }
}

function statusTone(status: string) {
  if (status === 'running') return 'info'
  if (status === 'done') return 'ok'
  if (status === 'failed') return 'bad'
  return 'muted'
}

export function Workbench({ me }: { me: Me }) {
  const toast = useToast()
  const config = useAsync(() => get<AgentConfig>('/api/v1/agent/config'), [])
  const devices = useAsync(
    () => get<ListResponse<Device>>('/api/v1/devices').catch(() => ({ items: [] as Device[] })),
    [],
  )
  const tasks = useAsync(
    () => get<ListResponse<AgentTask>>('/api/v1/agent/workbench/tasks').catch(() => ({ items: [] as AgentTask[] })),
    [],
  )
  const approvals = useAsync(
    () =>
      get<ListResponse<Approval>>('/api/v1/approvals', { kind: 'action', status: 'pending' }).catch(() => ({
        items: [] as Approval[],
      })),
    [],
  )
  const [deviceId, setDeviceId] = useState(() => {
    try {
      return new URLSearchParams(window.location.search).get('device') ?? ''
    } catch {
      return ''
    }
  })
  const [frameUrl, setFrameUrl] = useState('')
  const [frameError, setFrameError] = useState('')
  const [input, setInput] = useState('')
  const [items, setItems] = useState<WbEvent[]>([])
  const [running, setRunning] = useState(false)
  const [following, setFollowing] = useState(false)
  const [taskId, setTaskId] = useState('')
  const [taskStatus, setTaskStatus] = useState('')
  const [paused, setPaused] = useState(false)
  const [mode, setMode] = useState('ask')
  const [pendingConfirm, setPendingConfirm] = useState<{ id: string; name: string; arguments: unknown } | null>(null)
  const [error, setError] = useState('')
  const [historyId, setHistoryId] = useState('')
  const [busyApproval, setBusyApproval] = useState('')
  const [activeTool, setActiveTool] = useState<string | null>(null)
  const timelineRef = useRef<HTMLDivElement>(null)
  const initialTaskId = (() => {
    try {
      return new URLSearchParams(window.location.search).get('task') ?? ''
    } catch {
      return ''
    }
  })()
  const active = running || following

  const setUrlTask = (id: string) => {
    try {
      const url = new URL(window.location.href)
      if (id) url.searchParams.set('task', id)
      else url.searchParams.delete('task')
      window.history.replaceState(null, '', url.toString())
    } catch {
      /* 忽略地址栏更新失败 */
    }
  }

  const applyDetail = (d: AgentTaskDetail) => {
    setTaskId(d.task.id)
    setDeviceId(d.task.deviceId)
    setTaskStatus(d.task.status)
    setPaused(Boolean(d.task.paused))
    if (d.task.mode) setMode(d.task.mode)
    setError(d.task.error ?? '')
    const evs = d.steps.map((s) => stepToEvent(s.kind, s.payload))
    setItems(evs)
    let tool: string | null = null
    for (const ev of evs) {
      if (ev.type === 'tool_call') tool = ev.name || '工具调用'
      else if (ev.type === 'tool_result') tool = null
    }
    setActiveTool(d.task.status === 'running' ? tool : null)
    if (d.task.awaitingConfirm && d.task.pendingConfirm) {
      const p = d.task.pendingConfirm
      setPendingConfirm({ id: String(p.id ?? ''), name: String(p.name ?? ''), arguments: p.arguments })
    } else {
      setPendingConfirm(null)
    }
  }

  useEffect(() => {
    if (!deviceId && devices.data) {
      const host = devices.data.items.find((d) => d.deviceClass === 'host' && d.status === 'active')
      if (host) setDeviceId(host.id)
    }
  }, [devices.data, deviceId])

  // 网页控制台只能从管理端发起：换目标主机时先申请一次性启动入口，再由控制面换取控制台会话
  useEffect(() => {
    if (!deviceId) {
      setFrameUrl('')
      setFrameError('')
      return
    }
    let cancelled = false
    setFrameUrl('')
    setFrameError('')
    post<{ url: string }>('/api/v1/console/launch', { deviceId })
      .then((res) => {
        if (!cancelled) setFrameUrl(res.url)
      })
      .catch((e) => {
        if (!cancelled) setFrameError(errorText(e))
      })
    return () => {
      cancelled = true
    }
  }, [deviceId])

  useEffect(() => {
    if (!running && !following) return
    const timer = window.setInterval(() => {
      approvals.reload()
    }, 3000)
    return () => window.clearInterval(timer)
  }, [running, following])

  // 断线/刷新/多标签打开同一任务：按详情轮询直到任务结束（SSE 流只在发起任务的标签里存在）
  useEffect(() => {
    if (!following || !taskId || running) return
    let cancelled = false
    let timer = 0
    const tick = async () => {
      try {
        const d = await get<AgentTaskDetail>(`/api/v1/agent/workbench/tasks/${taskId}`)
        if (cancelled) return
        applyDetail(d)
        if (d.task.status === 'running') {
          timer = window.setTimeout(tick, 1500)
        } else {
          setFollowing(false)
          approvals.reload()
          tasks.reload()
        }
      } catch {
        if (!cancelled) timer = window.setTimeout(tick, 3000)
      }
    }
    timer = window.setTimeout(tick, 300)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [following, taskId, running])

  useEffect(() => {
    const el = timelineRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [items])

  const handleEvent = (ev: WbEvent) => {
    switch (ev.type) {
      case 'task':
        if (ev.taskId) {
          setTaskId(ev.taskId)
          setUrlTask(ev.taskId)
        }
        break
      case 'tool_call':
        setItems((prev) => [...prev, ev])
        setActiveTool(ev.name || '工具调用')
        approvals.reload()
        break
      case 'tool_result':
        setItems((prev) => [...prev, ev])
        setActiveTool(null)
        approvals.reload()
        break
      case 'assistant':
      case 'error':
        setItems((prev) => [...prev, ev])
        if (ev.type === 'error' && ev.message) setError(ev.message)
        break
      case 'confirm_required':
        setItems((prev) => [...prev, ev])
        setPendingConfirm({ id: ev.id ?? '', name: ev.name ?? '', arguments: ev.arguments })
        break
      case 'confirm_resolved':
        setPendingConfirm(null)
        break
      case 'paused':
        setPaused(true)
        break
      case 'resumed':
        setPaused(false)
        break
      case 'done':
        if (ev.status) setTaskStatus(ev.status)
        if (ev.error) setError(ev.error)
        setPendingConfirm(null)
        setPaused(false)
        setActiveTool(null)
        approvals.reload()
        tasks.reload()
        break
      default:
        break
    }
  }

  const start = async () => {
    const prompt = input.trim()
    if (!prompt || !deviceId || running || following) return
    setRunning(true)
    setFollowing(false)
    setError('')
    setTaskId('')
    setTaskStatus('running')
    setPaused(false)
    setPendingConfirm(null)
    setActiveTool(null)
    setHistoryId('')
    setUrlTask('')
    setItems([{ type: 'user', text: prompt }])
    let createdId = ''
    let gotDone = false
    try {
      const res = await fetch('/api/v1/agent/workbench/tasks', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify({ deviceId, task: prompt, mode }),
      })
      if (!res.ok) {
        const raw = await res.text()
        let msg = `HTTP ${res.status}`
        try {
          msg = JSON.parse(raw)?.error?.message || msg
        } catch {
          /* 非 JSON 错误 */
        }
        throw new Error(msg)
      }
      if (!res.body) throw new Error('浏览器不支持流式响应')
      const reader = res.body.getReader()
      const dec = new TextDecoder()
      let buf = ''
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        buf += dec.decode(value, { stream: true })
        const lines = buf.split('\n')
        buf = lines.pop() ?? ''
        for (const line of lines) {
          if (!line.startsWith('data: ')) continue
          try {
            const ev = JSON.parse(line.slice(6)) as WbEvent
            if (ev.type === 'task' && ev.taskId) createdId = ev.taskId
            if (ev.type === 'done') gotDone = true
            handleEvent(ev)
          } catch {
            /* 忽略坏行 */
          }
        }
      }
      setInput('')
      if (!gotDone && createdId) {
        setError('与工作台的连接中断，正在恢复任务状态…')
        setHistoryId(createdId)
        setFollowing(true)
      }
    } catch (e) {
      if (createdId) {
        // 流中断但任务已在服务端运行：改为轮询详情，避免把仍在执行的任务误标为失败
        setError('与工作台的连接中断，正在恢复任务状态…')
        setHistoryId(createdId)
        setFollowing(true)
      } else {
        setError(errorText(e))
        setTaskStatus('failed')
      }
    } finally {
      setRunning(false)
      approvals.reload()
      tasks.reload()
    }
  }

  const stop = async () => {
    if (!taskId || !active) return
    try {
      await post(`/api/v1/agent/workbench/tasks/${taskId}/cancel`, {})
      setTaskStatus('cancelled')
      setPaused(false)
      setPendingConfirm(null)
      setFollowing(false)
      setActiveTool(null)
      toast.push('已请求停止', 'ok')
    } catch (e) {
      toast.push(errorText(e), 'bad')
    }
  }

  const togglePause = async () => {
    if (!taskId || !active) return
    const next = !paused
    try {
      await post(`/api/v1/agent/workbench/tasks/${taskId}/pause`, { paused: next })
      setPaused(next)
      toast.push(next ? '已暂停' : '已继续', 'ok')
    } catch (e) {
      toast.push(errorText(e), 'bad')
    }
  }

  const decideConfirm = async (decision: 'approve' | 'deny') => {
    if (!taskId) return
    try {
      await post(`/api/v1/agent/workbench/tasks/${taskId}/confirm`, { decision })
      setPendingConfirm(null)
      toast.push(decision === 'approve' ? '已批准执行' : '已拒绝', 'ok')
    } catch (e) {
      toast.push(errorText(e), 'bad')
    }
  }

  const loadHistory = async (id: string) => {
    setHistoryId(id)
    setFollowing(false)
    setUrlTask(id)
    if (!id) return
    try {
      const d = await get<AgentTaskDetail>(`/api/v1/agent/workbench/tasks/${id}`)
      applyDetail(d)
      setInput(d.task.prompt)
      if (d.task.status === 'running') setFollowing(true)
    } catch (e) {
      toast.push(errorText(e), 'bad')
    }
  }

  useEffect(() => {
    if (initialTaskId) void loadHistory(initialTaskId)
    // 只在进入页面时按 ?task= 恢复一次
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const decide = async (id: string, decision: 'approve' | 'deny') => {
    setBusyApproval(id + decision)
    try {
      await post(`/api/v1/approvals/${id}/decide`, { decision })
      toast.push(decision === 'approve' ? '已批准，任务继续执行' : '已拒绝', 'ok')
      approvals.reload()
    } catch (e) {
      toast.push(errorText(e), 'bad')
    } finally {
      setBusyApproval('')
    }
  }

  if (config.loading && !config.data) return <Loading />
  if (config.error) return <ErrorNote error={config.error} onRetry={config.reload} />
  const cfg = config.data!
  if (!cfg.enabled || !cfg.configured) {
    return (
      <>
        <PageHead title="工作台" />
        <div className="table-wrap" style={{ padding: '24px 20px', cursor: 'default' }}>
          <div style={{ marginBottom: 10 }}>
            {!cfg.enabled ? 'AI 助手未启用。' : 'AI 助手尚未配置完整（需要 Base URL、API Key 与模型名）。'}
          </div>
          {canDo(me, 'settings.write') && (
            <button className="btn primary" onClick={() => (window.location.href = '/admin/settings')}>
              去设置
            </button>
          )}
        </div>
      </>
    )
  }

  const hosts = (devices.data?.items ?? []).filter((d) => d.deviceClass === 'host')
  const taskList = tasks.data?.items ?? []
  const pending = approvals.data?.items ?? []
  const selectedDevice = hosts.find((d) => d.id === deviceId)

  return (
    <>
      <PageHead title="工作台" sub="Agent 远程操作：左侧实时画面可人工接管，右侧时间线与许可审批" />
      <div className="wb-grid">
        <div className="wb-left">
          <div className="wb-toolbar">
            <select
              className="select"
              value={deviceId}
              onChange={(e) => setDeviceId(e.target.value)}
              disabled={active}
            >
              <option value="">选择目标主机</option>
              {hosts.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.displayName}（{d.status}）
                </option>
              ))}
            </select>
            <span className="muted mono" title={deviceId}>
              {selectedDevice ? selectedDevice.os || shortId(selectedDevice.id) : '未选择主机'}
            </span>
          </div>
          {deviceId ? (
            <div className={`wb-screen ${activeTool ? 'tool-active' : ''}`}>
              {frameUrl ? (
                <iframe
                  key={frameUrl}
                  className="wb-frame"
                  title="实时画面"
                  src={frameUrl}
                  allow="clipboard-read; clipboard-write; fullscreen"
                />
              ) : (
                <div className="muted" style={{ padding: 24 }}>
                  {frameError ? `无法打开实时画面：${frameError}` : '正在打开实时画面…'}
                </div>
              )}
              {activeTool && (
                <div className="wb-screen-badge" role="status">
                  <span className="dot" />
                  执行中 · {activeTool}
                </div>
              )}
            </div>
          ) : (
            <div className="table-wrap" style={{ padding: 30, cursor: 'default' }}>
              <Empty text="选择目标主机后打开实时画面" />
            </div>
          )}
        </div>

        <div className="wb-right">
          <div className="wb-task-head">
            <div className="row">
              <b>任务</b>
              {taskStatus && <Badge tone={statusTone(taskStatus)}>{taskStatus}</Badge>}
              {paused && <Badge tone="warn">暂停中</Badge>}
              {pendingConfirm && <Badge tone="warn">等待确认</Badge>}
              {taskId && <span className="muted mono">{shortId(taskId)}</span>}
            </div>
            <select
              className="select"
              style={{ maxWidth: 180 }}
              value={historyId}
              onChange={(e) => void loadHistory(e.target.value)}
              disabled={active}
            >
              <option value="">历史任务</option>
              {taskList.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.status} · {t.deviceName || shortId(t.deviceId)} · {relTime(t.createdAt)}
                </option>
              ))}
            </select>
          </div>

          {pending.length > 0 && (
            <div className="wb-approvals">
              <div className="section-title">待处理动作许可</div>
              {pending.map((a) => (
                <div key={a.id} className="wb-approval">
                  <div className="grow">
                    <div className="mono">{a.action?.tool || a.action?.scope || '许可'}</div>
                    <div className="muted" style={{ fontSize: 12 }}>
                      {a.targetDeviceId ? shortId(a.targetDeviceId) : '—'} · {relTime(a.createdAt)}
                    </div>
                  </div>
                  {canDo(me, 'approvals.decide') ? (
                    <div className="row">
                      <button
                        className="btn sm primary"
                        disabled={!!busyApproval}
                        onClick={() => void decide(a.id, 'approve')}
                      >
                        批准
                      </button>
                      <button
                        className="btn sm ghost"
                        disabled={!!busyApproval}
                        onClick={() => void decide(a.id, 'deny')}
                      >
                        拒绝
                      </button>
                    </div>
                  ) : (
                    <Status value="pending" />
                  )}
                </div>
              ))}
            </div>
          )}

          {pendingConfirm && (
            <div className="wb-approvals">
              <div className="section-title">等待确认：{pendingConfirm.name}</div>
              <pre className="code-block" style={{ margin: '4px 0 8px', maxHeight: 140, overflow: 'auto' }}>
                {JSON.stringify(pendingConfirm.arguments ?? {}, null, 2)}
              </pre>
              <div className="row">
                <button className="btn sm primary" onClick={() => void decideConfirm('approve')}>
                  批准执行
                </button>
                <button className="btn sm ghost" onClick={() => void decideConfirm('deny')}>
                  拒绝
                </button>
              </div>
            </div>
          )}

          <div className="wb-timeline" ref={timelineRef}>
            {items.length === 0 && <Empty text="输入任务，让 Agent 观察并操作所选主机" />}
            {items.map((ev, i) => (
              <TimelineItem key={i} ev={ev} />
            ))}
          </div>

          {error && (
            <div className="banner bad" style={{ marginBottom: 8 }}>
              {error}
            </div>
          )}

          <div className="wb-compose">
            <textarea
              className="textarea"
              rows={2}
              placeholder="例如：截图看一下桌面，然后打开记事本输入 hello"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={active}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) void start()
              }}
            />
            <div className="row wrap" style={{ marginTop: 8 }}>
              <select
                className="select"
                style={{ maxWidth: 190 }}
                value={mode}
                onChange={(e) => setMode(e.target.value)}
                disabled={active}
                title="授权模式"
              >
                <option value="observe">仅观察（只读工具）</option>
                <option value="ask">操作需确认</option>
                <option value="auto">自动执行</option>
              </select>
              <button
                className="btn primary"
                disabled={active || !input.trim() || !deviceId}
                onClick={() => void start()}
              >
                {running ? '执行中…' : following ? '同步中…' : '开始任务'}
              </button>
              {active && taskId && (
                <button className="btn ghost" onClick={() => void togglePause()}>
                  {paused ? '继续' : '暂停'}
                </button>
              )}
              {active && taskId && (
                <button className="btn ghost" onClick={() => void stop()}>
                  停止
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </>
  )
}

function TimelineItem({ ev }: { ev: WbEvent }) {
  if (ev.type === 'user') {
    return (
      <div className="wb-item user">
        <div className="wb-role">任务</div>
        <div style={{ whiteSpace: 'pre-wrap' }}>{ev.text}</div>
      </div>
    )
  }
  if (ev.type === 'assistant') {
    return (
      <div className="wb-item assistant">
        <div className="wb-role">Agent</div>
        <div style={{ whiteSpace: 'pre-wrap' }}>{ev.text}</div>
      </div>
    )
  }
  if (ev.type === 'tool_call') {
    return (
      <div className="wb-item">
        <div className="row">
          <Badge tone="info">工具调用</Badge>
          <span className="mono">{ev.name}</span>
        </div>
        <details>
          <summary className="muted" style={{ cursor: 'pointer', fontSize: 12 }}>
            参数
          </summary>
          <pre className="code-block" style={{ margin: '4px 0 0', maxHeight: 180, overflow: 'auto' }}>
            {JSON.stringify(ev.arguments ?? {}, null, 2)}
          </pre>
        </details>
      </div>
    )
  }
  if (ev.type === 'tool_result') {
    const res = ev.result ?? {}
    const ok = ev.ok ?? Boolean(res.ok)
    const kind = String(res.kind ?? '')
    const imageUrl = typeof res.imageUrl === 'string' && res.imageUrl ? res.imageUrl : ''
    const errText = typeof res.error === 'string' ? res.error : ''
    const plain = kind === 'json' && 'result' in res ? res.result : res
    return (
      <div className="wb-item">
        <div className="row">
          <Badge tone={ok ? 'ok' : 'bad'}>{ok ? '完成' : '失败'}</Badge>
          <span className="mono">{ev.name}</span>
          {typeof res.code === 'string' && <span className="muted mono">{res.code}</span>}
        </div>
        {!ok && errText && <div className="muted" style={{ color: 'var(--bad)' }}>{errText}</div>}
        {ok && kind === 'image' && imageUrl && (
          <img
            src={imageUrl}
            alt="screenshot"
            style={{ maxWidth: '100%', borderRadius: 4, border: '1px solid var(--line-2)', marginTop: 6 }}
          />
        )}
        {ok && kind !== 'image' && (
          <pre className="code-block" style={{ margin: '6px 0 0', maxHeight: 220, overflow: 'auto' }}>
            {JSON.stringify(plain, null, 2)}
          </pre>
        )}
      </div>
    )
  }
  if (ev.type === 'confirm_required') {
    return (
      <div className="wb-item">
        <div className="row">
          <Badge tone="warn">等待确认</Badge>
          <span className="mono">{ev.name}</span>
        </div>
        <details>
          <summary className="muted" style={{ cursor: 'pointer', fontSize: 12 }}>
            参数
          </summary>
          <pre className="code-block" style={{ margin: '4px 0 0', maxHeight: 160, overflow: 'auto' }}>
            {JSON.stringify(ev.arguments ?? {}, null, 2)}
          </pre>
        </details>
      </div>
    )
  }
  if (ev.type === 'error') {
    return <div className="banner bad">{ev.message}</div>
  }
  return null
}
