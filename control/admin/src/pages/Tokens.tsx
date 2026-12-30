import { useState } from 'react'
import { errorText, get, post } from '../api'
import type { ApiToken, ListResponse, Me } from '../types'
import { Badge, Empty, ErrorNote, Field, Loading, Modal, PageHead, Status, useAsync, useToast } from '../ui'

const ROLE_OPTIONS = [
  { value: 'tenant_user', label: 'TenantUser（仅受控，显示身份/备注）' },
  { value: 'tenant_manager', label: 'TenantManager（当前租户全部客户端）' },
  { value: 'agent_user', label: 'AgentUser（授权租户的客户端）' },
  { value: 'service_user', label: 'ServiceUser（所有租户，含 AI Agent；不能控制 ServiceUser 自身）' },
  { value: 'system_admin', label: 'SystemAdmin（所有角色客户端）' },
]

export function Tokens({ me }: { me: Me }) {
  const toast = useToast()
  const state = useAsync(() => get<ListResponse<ApiToken>>('/api/v1/tokens'), [])
  const [createOpen, setCreateOpen] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState('tenant_user')
  const [identity, setIdentity] = useState('')
  const [remark, setRemark] = useState('')
  const [tenantIds, setTenantIds] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [issued, setIssued] = useState<{ token: string; item: ApiToken } | null>(null)
  const superAdmin = me.permissions.includes('*')

  const create = async () => {
    if (!name.trim()) return
    setBusy(true)
    setError('')
    try {
      const res = await post<{ token: string; item: ApiToken }>('/api/v1/tokens', {
        name: name.trim(),
        role,
        identity: identity.trim(),
        remark: remark.trim(),
        tenantIds: tenantIds
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      })
      setIssued(res)
      setCreateOpen(false)
      setName('')
      setIdentity('')
      setRemark('')
      setTenantIds('')
      state.reload()
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  const revoke = async (t: ApiToken) => {
    if (!window.confirm(`吊销 token「${t.name}」？已绑定的 ${t.boundDeviceCount} 台设备会立即回到 GuestUser。`)) return
    try {
      await post(`/api/v1/tokens/${t.id}/revoke`, {})
      toast.push('已吊销，绑定设备已回到 GuestUser', 'ok')
      state.reload()
    } catch (e) {
      toast.push(errorText(e), 'bad')
    }
  }

  const items = state.data?.items ?? []
  return (
    <>
      <PageHead
        title="租户令牌"
        sub="同一 token 可绑定多台客户端，按 token 角色决定可见/可控范围；每台设备分别列出并拥有独立 6 位 ID"
        actions={
          <button className="btn primary" onClick={() => setCreateOpen(true)}>
            新建令牌
          </button>
        }
      />

      {issued && (
        <div className="banner warn" style={{ display: 'block', marginBottom: 12 }}>
          <div style={{ fontWeight: 600, marginBottom: 6 }}>
            请立即保存新令牌「{issued.item.name}」（{issued.item.roleLabel}）——明文只显示这一次：
          </div>
          <div className="row">
            <code className="mono" style={{ wordBreak: 'break-all', flex: 1 }}>{issued.token}</code>
            <button
              className="btn sm"
              onClick={() => {
                void navigator.clipboard?.writeText(issued.token)
                toast.push('已复制', 'ok')
              }}
            >
              复制
            </button>
            <button className="btn sm ghost" onClick={() => setIssued(null)}>
              我已保存
            </button>
          </div>
        </div>
      )}

      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <div className="table-wrap">
          {items.length === 0 ? (
            <Empty text="还没有租户令牌" />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>名称</th>
                  <th>角色</th>
                  <th>身份 / 备注</th>
                  <th>前缀</th>
                  <th>绑定设备</th>
                  <th>状态</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {items.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <div className="main-cell">{t.name}</div>
                      <div className="sub-cell mono">{t.id}</div>
                    </td>
                    <td>
                      <Badge tone="info">{t.roleLabel || t.role}</Badge>
                    </td>
                    <td>
                      <div>{t.identity || <span className="muted">—</span>}</div>
                      {t.remark && <div className="sub-cell">{t.remark}</div>}
                    </td>
                    <td className="mono">{t.tokenPrefix || '—'}</td>
                    <td>
                      <div style={{ marginBottom: 4 }}>
                        <Badge tone={t.boundDeviceCount > 0 ? 'ok' : 'muted'}>{t.boundDeviceCount} 台</Badge>
                      </div>
                      {(t.devices ?? []).length > 0 && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 2, fontSize: 12 }}>
                          {(t.devices ?? []).map((d) => (
                            <span key={d.deviceId}>
                              <span className="mono">{d.shortCode || d.deviceId.slice(0, 8)}</span>{' '}
                              {d.displayName || d.hostname || '—'} <span className="muted">· {d.os || '未知系统'}</span>
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td>
                      {t.revokedAt ? <Status value="revoked" /> : <Status value="active" />}
                    </td>
                    <td>
                      {!t.revokedAt ? (
                        <button className="btn sm danger" onClick={() => void revoke(t)}>
                          吊销
                        </button>
                      ) : (
                        <span className="muted">已吊销</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {createOpen && (
        <Modal
          title="新建租户令牌"
          onClose={() => setCreateOpen(false)}
          actions={
            <>
              <button className="btn ghost" onClick={() => setCreateOpen(false)}>
                取消
              </button>
              <button className="btn primary" disabled={busy || !name.trim()} onClick={() => void create()}>
                {busy ? '创建中…' : '创建'}
              </button>
            </>
          }
        >
          {error && <div className="form-error">{error}</div>}
          <div className="form-grid">
            <Field label="名称" className="span-2">
              <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：运维团队 / 财务部" />
            </Field>
            <Field label="角色" className="span-2">
              <select className="select" value={role} onChange={(e) => setRole(e.target.value)}>
                {ROLE_OPTIONS.filter((r) => superAdmin || (r.value !== 'service_user' && r.value !== 'system_admin')).map((r) => (
                  <option key={r.value} value={r.value}>
                    {r.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="身份（显示在客户端与列表）">
              <input className="input" value={identity} onChange={(e) => setIdentity(e.target.value)} />
            </Field>
            <Field label="备注">
              <input className="input" value={remark} onChange={(e) => setRemark(e.target.value)} />
            </Field>
            {role === 'agent_user' && (
              <Field label="授权租户 ID" hint="逗号分隔；留空为当前租户" className="span-2">
                <input className="input mono" value={tenantIds} onChange={(e) => setTenantIds(e.target.value)} />
              </Field>
            )}
          </div>
        </Modal>
      )}
    </>
  )
}
