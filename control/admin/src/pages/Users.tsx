import { useEffect, useState } from 'react'
import { del, get, patch, post, put } from '../api'
import { canDo, fmtTime, relTime, roleLabel } from '../format'
import type { ListResponse, Me, Role, User } from '../types'
import {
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

export function Users({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const [qInput, setQInput] = useState('')
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('')
  const [editing, setEditing] = useState<User | 'new' | null>(null)

  useEffect(() => {
    const t = window.setTimeout(() => setQ(qInput.trim()), 250)
    return () => window.clearTimeout(t)
  }, [qInput])

  const state = useAsync(
    () => get<ListResponse<User>>('/api/v1/users', { q: q || undefined, status: status || undefined }),
    [q, status],
  )
  const rolesState = useAsync(
    () => (can('roles.read') ? get<ListResponse<Role>>('/api/v1/roles').catch(() => ({ items: [] as Role[] })) : Promise.resolve({ items: [] as Role[] })),
    [],
  )
  const roles = rolesState.data?.items ?? []
  const items = state.data?.items ?? []

  return (
    <>
      <PageHead
        title="用户"
        actions={
          can('users.write') ? (
            <button className="btn primary" onClick={() => setEditing('new')}>
              新建用户
            </button>
          ) : undefined
        }
      />
      <div className="toolbar">
        <input className="input grow" placeholder="搜索姓名、邮箱" value={qInput} onChange={(e) => setQInput(e.target.value)} />
        <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">全部状态</option>
          <option value="active">活跃</option>
          <option value="disabled">已禁用</option>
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
                  <th>用户</th>
                  <th>角色</th>
                  <th>状态</th>
                  <th>最近登录</th>
                  <th>创建时间</th>
                </tr>
              </thead>
              <tbody>
                {items.map((u) => (
                  <tr key={u.id} className="clickable" onClick={() => setEditing(u)}>
                    <td>
                      <div className="main-cell">{u.displayName}</div>
                      <div className="sub-cell">{u.email}</div>
                    </td>
                    <td>
                      <div className="chips">
                        {(u.roles ?? []).map((r) => (
                          <Chip key={r.id}>{roleLabel(r.name)}</Chip>
                        ))}
                      </div>
                    </td>
                    <td>
                      <Status value={u.status} />
                    </td>
                    <td className="nowrap" title={fmtTime(u.lastLoginAt)}>
                      {relTime(u.lastLoginAt)}
                    </td>
                    <td className="nowrap">{fmtTime(u.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {editing && (
        <UserDrawer
          user={editing === 'new' ? null : editing}
          roles={roles}
          me={me}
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

function UserDrawer({
  user,
  roles,
  me,
  onClose,
  onSaved,
}: {
  user: User | null
  roles: Role[]
  me: Me
  onClose: () => void
  onSaved: (msg: string) => void
}) {
  const can = (p: string) => canDo(me, p)
  const readonly = !can('users.write')
  const isSelf = user?.id === me.user.userId

  const [email, setEmail] = useState(user?.email ?? '')
  const [displayName, setDisplayName] = useState(user?.displayName ?? '')
  const [password, setPassword] = useState('')
  const [roleIds, setRoleIds] = useState<string[]>(user?.roles?.map((r) => r.id) ?? [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [confirmDisable, setConfirmDisable] = useState(false)

  const toggleRole = (id: string) => {
    setRoleIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const create = async () => {
    if (!email.trim() || !displayName.trim()) {
      setError('请填写邮箱和姓名')
      return
    }
    setBusy(true)
    setError('')
    try {
      await post('/api/v1/users', {
        email: email.trim(),
        displayName: displayName.trim(),
        password: password || undefined,
        roleIds,
      })
      onSaved('用户已创建')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  const saveProfile = async () => {
    if (!user) return
    setBusy(true)
    setError('')
    try {
      await patch(`/api/v1/users/${user.id}`, { displayName: displayName.trim(), email: email.trim() })
      if (password) await patch(`/api/v1/users/${user.id}`, { password })
      setPassword('')
      onSaved('已保存')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  const saveRoles = async () => {
    if (!user) return
    setBusy(true)
    setError('')
    try {
      await put(`/api/v1/users/${user.id}/roles`, { roleIds })
      onSaved('角色已更新')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  const roleChecks = (
    <div className="checkbox-grid" style={{ gridTemplateColumns: '1fr' }}>
      {roles.map((r) => (
        <label key={r.id}>
          <input type="checkbox" checked={roleIds.includes(r.id)} onChange={() => toggleRole(r.id)} />
          <span>
            {roleLabel(r.name)} <span className="muted mono">{r.name}</span>
          </span>
        </label>
      ))}
    </div>
  )

  return (
    <Drawer
      title={user ? user.displayName : '新建用户'}
      onClose={onClose}
      footer={
        !readonly ? (
          user ? (
            <>
              {!isSelf && user.status === 'active' && (
                <button className="btn danger" style={{ marginRight: 'auto' }} onClick={() => setConfirmDisable(true)}>
                  禁用
                </button>
              )}
              <button className="btn ghost" onClick={onClose}>
                取消
              </button>
              <button className="btn primary" onClick={saveProfile} disabled={busy}>
                {busy ? '保存中…' : '保存'}
              </button>
            </>
          ) : (
            <>
              <button className="btn ghost" onClick={onClose}>
                取消
              </button>
              <button className="btn primary" onClick={create} disabled={busy}>
                {busy ? '创建中…' : '创建'}
              </button>
            </>
          )
        ) : undefined
      }
    >
      {user && (
        <div className="row wrap" style={{ marginBottom: 10 }}>
          <Status value={user.status} />
          <span className="mono muted">{user.id}</span>
        </div>
      )}

      <div className="form-grid">
        <Field label="姓名">
          <input className="input" value={displayName} disabled={readonly} onChange={(e) => setDisplayName(e.target.value)} />
        </Field>
        <Field label="邮箱">
          <input className="input" value={email} disabled={readonly} onChange={(e) => setEmail(e.target.value)} />
        </Field>
        <Field label={user ? '重置密码' : '密码'} hint={user ? '留空则不修改' : '可选，用于本地登录'} className="span-2">
          <input
            className="input"
            type="password"
            autoComplete="new-password"
            disabled={readonly}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
      </div>
      {error && <div className="form-error">{error}</div>}

      <div className="section">
        <div className="row" style={{ marginBottom: 8 }}>
          <div className="section-title" style={{ margin: 0 }}>
            角色
          </div>
          <span className="grow" />
          {user && !readonly && can('users.write') && (
            <button className="btn sm" onClick={saveRoles} disabled={busy}>
              保存角色
            </button>
          )}
        </div>
        {roles.length === 0 ? <div className="muted">—</div> : roleChecks}
        {user && (
          <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>
            修改角色需要重新验证身份
          </div>
        )}
      </div>

      {user && (
        <div className="section">
          <div className="section-title">记录</div>
          <dl className="facts">
            <div>
              <dt>创建时间</dt>
              <dd>{fmtTime(user.createdAt)}</dd>
            </div>
            <div>
              <dt>最近登录</dt>
              <dd>{fmtTime(user.lastLoginAt)}</dd>
            </div>
            <div className="span-2">
              <dt>SSO 主体</dt>
              <dd className="mono">{user.idpSubject || '—'}</dd>
            </div>
          </dl>
        </div>
      )}

      {confirmDisable && user && (
        <ConfirmDialog
          title="禁用用户"
          message={`禁用「${user.displayName}」后将立即撤销其全部会话。`}
          confirmLabel="禁用"
          danger
          onCancel={() => setConfirmDisable(false)}
          onConfirm={async () => {
            await del(`/api/v1/users/${user.id}`)
            onSaved('用户已禁用')
          }}
        />
      )}
    </Drawer>
  )
}
