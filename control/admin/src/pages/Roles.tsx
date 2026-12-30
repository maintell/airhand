import { useMemo, useState } from 'react'
import { del, get, patch, post } from '../api'
import { canDo, fmtTime, PERMISSIONS, permissionLabel, roleLabel, ROLE_LABELS_DESC } from '../format'
import type { ListResponse, Me, Role } from '../types'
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
  useAsync,
  useToast,
} from '../ui'

interface PermCatalog {
  permissions: string[]
  wildcard: string[]
}

function usePermissionGroups(catalog: string[] | null) {
  return useMemo(() => {
    const known = new Set(PERMISSIONS.map((p) => p.name))
    const extras = (catalog ?? []).filter((p) => !known.has(p) && p !== '*')
    const all = [...PERMISSIONS.map((p) => ({ name: p.name, label: p.label, group: p.group })), ...extras.map((name) => ({ name, label: name, group: '其他' }))]
    const groups = new Map<string, typeof all>()
    for (const p of all) {
      if (!groups.has(p.group)) groups.set(p.group, [])
      groups.get(p.group)!.push(p)
    }
    return [...groups.entries()]
  }, [catalog])
}

export function Roles({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const state = useAsync(() => get<ListResponse<Role>>('/api/v1/roles'), [])
  const permState = useAsync(
    () => get<PermCatalog>('/api/v1/permissions').catch(() => ({ permissions: [], wildcard: ['*'] })),
    [],
  )
  const groups = usePermissionGroups(permState.data?.permissions ?? null)
  const roles = state.data?.items ?? []
  const [editing, setEditing] = useState<Role | 'new' | null>(null)

  return (
    <>
      <PageHead
        title="角色"
        actions={
          can('roles.write') ? (
            <button className="btn primary" onClick={() => setEditing('new')}>
              新建角色
            </button>
          ) : undefined
        }
      />
      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <div className="table-wrap">
          {roles.length === 0 ? (
            <Empty />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>角色</th>
                  <th>说明</th>
                  <th>权限</th>
                  <th>类型</th>
                  <th>创建时间</th>
                </tr>
              </thead>
              <tbody>
                {roles.map((r) => (
                  <tr key={r.id} className="clickable" onClick={() => setEditing(r)}>
                    <td>
                      <div className="main-cell">{roleLabel(r.name)}</div>
                      <div className="sub-cell mono">{r.name}</div>
                    </td>
                    <td>{r.description || <span className="muted">—</span>}</td>
                    <td>
                      {r.permissions.includes('*') ? (
                        <Badge tone="info">全部</Badge>
                      ) : (
                        <span className="num">{r.permissions.length}</span>
                      )}
                    </td>
                    <td>{r.isSystem ? <Badge tone="muted">系统</Badge> : <Badge tone="ok">自定义</Badge>}</td>
                    <td className="nowrap">{fmtTime(r.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {editing && (
        <RoleDrawer
          role={editing === 'new' ? null : editing}
          me={me}
          groups={groups}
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

function RoleDrawer({
  role,
  me,
  groups,
  onClose,
  onSaved,
}: {
  role: Role | null
  me: Me
  groups: [string, { name: string; label: string; group: string }[]][]
  onClose: () => void
  onSaved: (msg: string) => void
}) {
  const can = (p: string) => canDo(me, p)
  const canWrite = can('roles.write')
  const [name, setName] = useState(role?.name ?? '')
  const [description, setDescription] = useState(role?.description ?? '')
  const [perms, setPerms] = useState<string[]>(role ? role.permissions.filter((p) => p !== '*') : [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)

  const toggle = (p: string) => setPerms((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]))

  const save = async () => {
    setBusy(true)
    setError('')
    try {
      if (role) {
        if (role.isSystem) {
          await patch(`/api/v1/roles/${role.id}`, { description })
        } else {
          await patch(`/api/v1/roles/${role.id}`, { description, permissions: perms })
        }
        onSaved('已保存')
      } else {
        if (!name.trim()) {
          setError('请输入角色名')
          setBusy(false)
          return
        }
        await post('/api/v1/roles', { name: name.trim(), description, permissions: perms })
        onSaved('角色已创建')
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  const isSystem = role?.isSystem ?? false
  const allPerms = role?.permissions.includes('*')
  const editable = canWrite && (!isSystem || role === null)

  return (
    <Drawer
      title={role ? `${roleLabel(role.name)}` : '新建角色'}
      onClose={onClose}
      footer={
        canWrite ? (
          <>
            {role && !role.isSystem && (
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
        ) : undefined
      }
    >
      <div className="form-grid">
        {role ? (
          <Field label="标识">
            <input className="input mono" value={role.name} disabled />
          </Field>
        ) : (
          <Field label="标识">
            <input className="input mono" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="如 support_ops" />
          </Field>
        )}
        <Field label="说明">
          <input className="input" value={description} disabled={!canWrite} onChange={(e) => setDescription(e.target.value)} />
        </Field>
      </div>
      {role && ROLE_LABELS_DESC[role.name] && <div className="hint muted" style={{ fontSize: 12, marginTop: 4 }}>{ROLE_LABELS_DESC[role.name]}</div>}
      {error && <div className="form-error">{error}</div>}

      <div className="section">
        <div className="section-title">权限</div>
        {allPerms ? (
          <div className="chips">
            <Chip warn>全部权限（系统内置）</Chip>
          </div>
        ) : (
          <>
            {!editable && (
              <div className="chips" style={{ marginBottom: 8 }}>
                {(role?.permissions ?? []).map((p) => (
                  <Chip key={p}>{permissionLabel(p)}</Chip>
                ))}
                {role?.permissions.length === 0 && <span className="muted">无</span>}
              </div>
            )}
            {editable && (
              <>
                {groups.map(([group, items]) => (
                  <div key={group} style={{ marginBottom: 10 }}>
                    <div className="hint muted" style={{ fontSize: 11.5, marginBottom: 3 }}>
                      {group}
                    </div>
                    <div className="checkbox-grid">
                      {items.map((p) => (
                        <label key={p.name}>
                          <input type="checkbox" checked={perms.includes(p.name)} onChange={() => toggle(p.name)} />
                          <span title={p.name}>{p.label}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                ))}
              </>
            )}
          </>
        )}
        {isSystem && <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>系统角色的权限不可修改</div>}
      </div>

      {confirmDelete && role && (
        <ConfirmDialog
          title="删除角色"
          message={`确认删除角色「${roleLabel(role.name)}」？`}
          confirmLabel="删除"
          danger
          onCancel={() => setConfirmDelete(false)}
          onConfirm={async () => {
            await del(`/api/v1/roles/${role.id}`)
            onSaved('角色已删除')
          }}
        />
      )}
    </Drawer>
  )
}
