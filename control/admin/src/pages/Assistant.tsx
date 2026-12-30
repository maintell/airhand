import { useEffect, useState } from 'react'
import { del, errorText, get, getCsrfToken, post } from '../api'
import { canDo, relTime } from '../format'
import type {
  AgentAction,
  AgentConfig,
  AgentConversation,
  AgentConversationDetail,
  ListResponse,
  Me,
} from '../types'
import { Badge, Empty, ErrorNote, Loading, PageHead, Status, useAsync, useToast } from '../ui'

const EXAMPLES = [
  '总结今天的高风险审计事件',
  '列出当前在线的设备',
  '为什么这个用户连不上目标设备？',
  '为运维角色生成一条只允许屏幕查看的策略草稿',
]

export function Assistant({ me }: { me: Me }) {
  const toast = useToast()
  const config = useAsync(() => get<AgentConfig>('/api/v1/agent/config'), [])
  const convs = useAsync(() => get<ListResponse<AgentConversation>>('/api/v1/agent/conversations'), [])
  const [activeId, setActiveId] = useState<string | null>(null)
  const [detail, setDetail] = useState<AgentConversationDetail | null>(null)
  const [input, setInput] = useState('')
  const [sending, setSending] = useState(false)
  const [busyAction, setBusyAction] = useState('')
  const [error, setError] = useState('')
  const [streamText, setStreamText] = useState('')

  const loadDetail = async (id: string) => {
    try {
      const d = await get<AgentConversationDetail>(`/api/v1/agent/conversations/${id}`)
      setDetail(d)
    } catch (e) {
      setError(errorText(e))
    }
  }

  useEffect(() => {
    setDetail(null)
    if (activeId) void loadDetail(activeId)
  }, [activeId])

  const createConversation = async () => {
    try {
      const c = await post<AgentConversation>('/api/v1/agent/conversations', {})
      convs.reload()
      setActiveId(c.id)
      return c.id
    } catch (e) {
      setError(errorText(e))
      return null
    }
  }

  const send = async (preset?: string) => {
    const content = (preset ?? input).trim()
    if (!content || sending) return
    setSending(true)
    setError('')
    setStreamText('')
    try {
      let cid = activeId
      if (!cid) {
        cid = await createConversation()
        if (!cid) return
      }
      const res = await fetch(`/api/v1/agent/conversations/${cid}/messages`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
        body: JSON.stringify({ content }),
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
      let evError = ''
      const handleLine = (line: string) => {
        if (!line.startsWith('data: ')) return
        try {
          const ev = JSON.parse(line.slice(6)) as { type?: string; text?: string; message?: string }
          if (ev.type === 'delta' && ev.text) {
            const chunk = ev.text
            setStreamText((prev) => prev + chunk)
          } else if (ev.type === 'error' && ev.message) {
            evError = ev.message
          }
        } catch {
          /* 忽略坏行 */
        }
      }
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        buf += dec.decode(value, { stream: true })
        const lines = buf.split('\n')
        buf = lines.pop() ?? ''
        for (const line of lines) handleLine(line)
      }
      buf += dec.decode()
      if (buf) handleLine(buf)
      setInput('')
      await loadDetail(cid)
      convs.reload()
      if (evError) setError(evError)
    } catch (e) {
      setError(errorText(e))
    } finally {
      setSending(false)
      setStreamText('')
    }
  }

  const act = async (id: string, kind: 'confirm' | 'cancel') => {
    setBusyAction(id + kind)
    try {
      await post(`/api/v1/agent/actions/${id}/${kind}`, {})
      toast.push(kind === 'confirm' ? '已确认执行' : '已取消', 'ok')
    } catch (e) {
      toast.push(errorText(e), 'bad')
    } finally {
      setBusyAction('')
      if (activeId) await loadDetail(activeId)
    }
  }

  const removeConversation = async (id: string) => {
    try {
      await del(`/api/v1/agent/conversations/${id}`)
      if (activeId === id) {
        setActiveId(null)
        setDetail(null)
      }
      convs.reload()
    } catch (e) {
      toast.push(errorText(e), 'bad')
    }
  }

  if (config.loading && !config.data) return <Loading />
  if (config.error) return <ErrorNote error={config.error} onRetry={config.reload} />
  const cfg = config.data!
  if (!cfg.enabled || !cfg.configured) {
    return (
      <>
        <PageHead title="助手" />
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

  const conversations = convs.data?.items ?? []
  const messages = detail?.messages ?? []
  const actions = detail?.actions ?? []

  return (
    <>
      <PageHead title="助手" sub="工具调用受当前账号权限约束；写操作需确认后执行" />
      <div style={{ display: 'grid', gridTemplateColumns: '240px minmax(0, 1fr)', gap: 14, alignItems: 'start' }}>
        <div className="table-wrap" style={{ padding: 10, cursor: 'default' }}>
          <button className="btn primary" style={{ width: '100%', marginBottom: 8 }} onClick={() => void createConversation()}>
            新建会话
          </button>
          {convs.loading && !convs.data ? (
            <Loading />
          ) : conversations.length === 0 ? (
            <div className="muted" style={{ fontSize: 12, padding: '6px 2px' }}>
              还没有会话
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              {conversations.map((c) => (
                <div
                  key={c.id}
                  className={`nav-item${activeId === c.id ? ' active' : ''}`}
                  style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 4 }}
                  onClick={() => setActiveId(c.id)}
                  role="link"
                  tabIndex={0}
                  onKeyDown={(e) => e.key === 'Enter' && setActiveId(c.id)}
                >
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: 12 }}>
                    {c.title || '新会话'}
                  </span>
                  <button
                    className="btn link"
                    title="删除会话"
                    onClick={(e) => {
                      e.stopPropagation()
                      void removeConversation(c.id)
                    }}
                  >
                    ×
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="table-wrap" style={{ padding: 14, cursor: 'default', minHeight: 420 }}>
          {!activeId ? (
            <div>
              <div className="muted" style={{ marginBottom: 10 }}>
                开始新的对话，或从左侧选择会话：
              </div>
              <div className="row wrap">
                {EXAMPLES.map((ex) => (
                  <button key={ex} className="chip" style={{ cursor: 'pointer', fontFamily: 'inherit' }} onClick={() => void send(ex)}>
                    {ex}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 420, overflowY: 'auto', marginBottom: 12 }}>
                {messages.length === 0 && !sending && <Empty text="发送消息开始对话" />}
                {messages.map((m) => {
                  const text = typeof m.content?.content === 'string' ? m.content.content : ''
                  if (m.role === 'tool') {
                    return (
                      <div key={m.id} style={{ fontSize: 12 }}>
                        <div className="muted" style={{ marginBottom: 2 }}>
                          工具结果 {m.content?.name ? `· ${m.content.name}` : ''}
                        </div>
                        <pre className="code-block" style={{ margin: 0, maxHeight: 140, overflow: 'auto' }}>
                          {text}
                        </pre>
                      </div>
                    )
                  }
                  const isUser = m.role === 'user'
                  return (
                    <div
                      key={m.id}
                      style={{
                        alignSelf: isUser ? 'flex-end' : 'flex-start',
                        maxWidth: '88%',
                        background: isUser ? 'var(--accent-soft)' : 'var(--surface-2)',
                        border: '1px solid var(--line-2)',
                        borderRadius: 'var(--radius)',
                        padding: '8px 10px',
                        whiteSpace: 'pre-wrap',
                      }}
                    >
                      {text || (m.content?.tool_calls?.length ? '（调用工具）' : '')}
                      {!isUser && !!m.content?.tool_calls?.length && (
                        <div className="row wrap" style={{ marginTop: 6 }}>
                          {m.content.tool_calls.map((c, i) => (
                            <Badge key={i} tone="info">
                              {c.function?.name || 'tool'}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>
                  )
                })}
                {sending && streamText && (
                  <div
                    style={{
                      alignSelf: 'flex-start',
                      maxWidth: '88%',
                      background: 'var(--surface-2)',
                      border: '1px solid var(--line-2)',
                      borderRadius: 'var(--radius)',
                      padding: '8px 10px',
                      whiteSpace: 'pre-wrap',
                    }}
                  >
                    {streamText}
                  </div>
                )}
                {sending && !streamText && <div className="muted">思考中…</div>}
              </div>

              {actions.length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <div className="section-title">待确认动作</div>
                  {actions.map((a: AgentAction) => (
                    <div
                      key={a.id}
                      style={{ border: '1px solid var(--line)', borderRadius: 'var(--radius)', padding: '8px 10px', marginBottom: 8 }}
                    >
                      <div className="row wrap" style={{ marginBottom: 4 }}>
                        <span className="mono">{a.tool}</span>
                        <Status value={a.status} />
                        <span className="muted" style={{ fontSize: 12 }}>
                          {relTime(a.createdAt)}
                        </span>
                      </div>
                      <pre className="code-block" style={{ margin: '4px 0', maxHeight: 120, overflow: 'auto' }}>
                        {JSON.stringify(a.args, null, 2)}
                      </pre>
                      {a.result != null && (
                        <pre className="code-block" style={{ margin: '4px 0', maxHeight: 120, overflow: 'auto' }}>
                          {JSON.stringify(a.result, null, 2)}
                        </pre>
                      )}
                      {a.status === 'pending' && (
                        <div className="row">
                          <button
                            className="btn sm primary"
                            disabled={!!busyAction}
                            onClick={() => void act(a.id, 'confirm')}
                          >
                            确认执行
                          </button>
                          <button className="btn sm ghost" disabled={!!busyAction} onClick={() => void act(a.id, 'cancel')}>
                            取消
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {error && <div className="form-error">{error}</div>}
              <div className="row" style={{ alignItems: 'flex-end' }}>
                <textarea
                  className="textarea"
                  rows={2}
                  style={{ flex: 1 }}
                  placeholder="输入消息…"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault()
                      void send()
                    }
                  }}
                />
                <button className="btn primary" disabled={sending || !input.trim()} onClick={() => void send()}>
                  {sending ? '发送中…' : '发送'}
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </>
  )
}
