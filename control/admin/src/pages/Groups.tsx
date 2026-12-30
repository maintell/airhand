import { useMemo, useState } from 'react'
import { del, get, patch, post } from '../api'
import { canDo, fmtTime, shortId } from '../format'
import type { DeviceGroup, ListResponse, Me } from '../types'
import {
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

export function Groups({ me }: { me: Me }) {
  const can = (p: string) => canDo(me, p)
  const toast = useToast()
  const state = useAsync(() => get<ListResponse<DeviceGroup>>('/api/v1/device-groups'), [])
  const groups = state.data?.items ?? []
  const nameMap = useMemo(() => new Map(groups.map((g) => [g.id, g.name])), [groups])

  const [editing, setEditing] = useState<DeviceGroup | 'new' | null>(null)

  return (
    <>
      <PageHead
        title="分组"
        actions={
          can('groups.write') ? (
            <button className="btn primary" onClick={() => setEditing('new')}>
              新建分组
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
          {groups.length === 0 ? (
            <Empty />
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>名称</th>
                  <th>上级分组</th>
                  <th>描述</th>
                  <th>设备数</th>
                  <th>创建时间</th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.id} className={can('groups.write') ? 'clickable' : undefined} onClick={() => can('groups.write') && setEditing(g)}>
                    <td className="main-cell">{g.name}</td>
                    <td>{g.parentId ? nameMap.get(g.parentId) ?? <span className="mono muted">{shortId(g.parentId)}</span> : <span className="muted">—</span>}</td>
                    <td>{g.description || <span className="muted">—</span>}</td>
                    <td className="num">{g.deviceCount}</td>
                    <td className="nowrap">{fmtTime(g.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {editing && (
        <GroupDrawer
          group={editing === 'new' ? null : editing}
          groups={groups}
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

function GroupDrawer({
  group,
  groups,
  me,
  onClose,
  onSaved,
}: {
  group: DeviceGroup | null
  groups: DeviceGroup[]
  me: Me
  onClose: () => void
  onSaved: (msg: string) => void
}) {
  const can = (p: string) => canDo(me, p)
  const [name, setName] = useState(group?.name ?? '')
  const [parentId, setParentId] = useState(group?.parentId ?? '')
  const [description, setDescription] = useState(group?.description ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)

  const save = async () => {
    if (!name.trim()) {
      setError('请输入名称')
      return
    }
    setBusy(true)
    setError('')
    try {
      if (group) {
        await patch(`/api/v1/device-groups/${group.id}`, { name: name.trim(), parentId: parentId || null, description })
        onSaved('已保存')
      } else {
        await post('/api/v1/device-groups', { name: name.trim(), parentId: parentId || undefined, description })
        onSaved('已创建')
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setBusy(false)
    }
  }

  return (
    <Drawer
      title={group ? group.name : '新建分组'}
      onClose={onClose}
      footer={
        can('groups.write') ? (
          <>
            {group && (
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
        <Field label="名称" className="span-2">
          <input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="上级分组" className="span-2">
          <select className="select" value={parentId} onChange={(e) => setParentId(e.target.value)}>
            <option value="">无</option>
            {groups
              .filter((g) => g.id !== group?.id)
              .map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
          </select>
        </Field>
        <Field label="描述" className="span-2">
          <textarea className="textarea" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
      </div>
      {group && (
        <div className="section muted mono">
          {group.id} · 设备 {group.deviceCount} 台
        </div>
      )}
      {error && <div className="form-error">{error}</div>}

      {confirmDelete && group && (
        <ConfirmDialog
          title="删除分组"
          message={`确认删除分组「${group.name}」？只有空分组可以删除。`}
          confirmLabel="删除"
          danger
          onCancel={() => setConfirmDelete(false)}
          onConfirm={async () => {
            await del(`/api/v1/device-groups/${group.id}`)
            onSaved('分组已删除')
          }}
        />
      )}
    </Drawer>
  )
}
