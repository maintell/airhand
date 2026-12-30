import { useCallback, useEffect, useRef, useState } from 'react'
import {
  ApiError,
  errorText,
  get,
  patch,
  post,
  setCsrfToken,
  setStepUpHandler,
  setUnauthorizedHandler,
} from './api'
import type { Me } from './types'
import { BrandMark, Field, Modal, ToastProvider, useToast } from './ui'
import { Login, loginReturnPath } from './pages/Login'
import { Overview } from './pages/Overview'
import { Devices } from './pages/Devices'
import { Groups } from './pages/Groups'
import { Enrollments } from './pages/Enrollments'
import { Users } from './pages/Users'
import { Roles } from './pages/Roles'
import { Tokens } from './pages/Tokens'
import { Policies } from './pages/Policies'
import { Sessions } from './pages/Sessions'
import { Approvals } from './pages/Approvals'
import { Audit } from './pages/Audit'
import { Relays } from './pages/Relays'
import { Settings } from './pages/Settings'
import { Agent } from './pages/Agent'
import { Assistant } from './pages/Assistant'
import { Workbench } from './pages/Workbench'

interface NavDef {
  key: string
  label: string
  perm?: string
  section?: string
}

const NAV: NavDef[] = [
  { key: '', label: '总览' },
  { key: 'devices', label: '设备', perm: 'devices.read', section: '设备' },
  { key: 'groups', label: '分组', perm: 'groups.read', section: '设备' },
  { key: 'enrollments', label: '入网审批', perm: 'enrollments.read', section: '设备' },
  { key: 'policies', label: '策略', perm: 'policies.read', section: '访问控制' },
  { key: 'sessions', label: '会话', perm: 'sessions.read', section: '访问控制' },
  { key: 'approvals', label: '审批', perm: 'approvals.read', section: '访问控制' },
  { key: 'users', label: '用户', perm: 'users.read', section: '身份' },
  { key: 'roles', label: '角色', perm: 'roles.read', section: '身份' },
  { key: 'tokens', label: '租户令牌', perm: 'tokens.read', section: '身份' },
  { key: 'audit', label: '审计', perm: 'audit.read', section: '系统' },
  { key: 'relays', label: '中继', perm: 'relays.read', section: '系统' },
  { key: 'agent', label: 'Agent', perm: 'agent.use', section: '智能' },
  { key: 'assistant', label: '助手', perm: 'agent.use', section: '智能' },
  { key: 'workbench', label: '工作台', perm: 'agent.use', section: '智能' },
  { key: 'settings', label: '设置', perm: 'settings.read', section: '系统' },
]

function hasPerm(me: Me, p: string) {
  return me.permissions.includes('*') || me.permissions.includes(p)
}

function currentRoute(): string {
  return window.location.pathname.replace(/^\/admin\/?/, '').replace(/\/+$/, '')
}

export function App() {
  return (
    <ToastProvider>
      <Root />
    </ToastProvider>
  )
}

function Root() {
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const [route, setRoute] = useState(currentRoute())
  const [stepUp, setStepUp] = useState<{ resolve: (ok: boolean) => void } | null>(null)

  const loadMe = useCallback(async () => {
    try {
      const data = await get<Me>('/api/v1/me')
      setCsrfToken(data.csrfToken)
      setMe(data)
    } catch {
      setMe(null)
    }
  }, [])

  useEffect(() => {
    loadMe()
    setUnauthorizedHandler(() => setMe(null))
    setStepUpHandler(
      () =>
        new Promise<boolean>((resolve) => {
          setStepUp({ resolve })
        }),
    )
    const onPop = () => setRoute(currentRoute())
    window.addEventListener('popstate', onPop)
    return () => {
      window.removeEventListener('popstate', onPop)
      setUnauthorizedHandler(null)
      setStepUpHandler(null)
    }
  }, [loadMe])

  // 已登录用户带着 next 打开后台登录入口时，直接回到原控制台页面
  useEffect(() => {
    if (!me) return
    const next = loginReturnPath()
    if (next) window.location.replace(next)
  }, [me])

  const navigate = useCallback((key: string) => {
    window.history.pushState({}, '', key ? `/admin/${key}` : '/admin/')
    setRoute(key)
    window.scrollTo(0, 0)
  }, [])

  const finishStepUp = (ok: boolean, until?: string) => {
    const pending = stepUp
    setStepUp(null)
    if (ok && until) {
      setMe((prev) => (prev ? { ...prev, stepUpExpiresAt: until } : prev))
    }
    pending?.resolve(ok)
  }

  if (me === undefined) {
    return <div className="loading" style={{ padding: 40 }}>加载中…</div>
  }
  if (me === null) {
    return <Login onLoggedIn={loadMe} />
  }

  const allowed = NAV.filter((n) => !n.perm || hasPerm(me, n.perm))
  const active = allowed.find((n) => n.key === route) ?? allowed[0]

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <BrandMark size={22} />
          <div>Airhand 控制台</div>
        </div>
        <nav className="nav">
          {allowed.map((n, i) => {
            const prev = allowed[i - 1]
            const showTitle = n.section && n.section !== prev?.section
            return (
              <div key={n.key || 'overview'}>
                {showTitle && <div className="nav-title">{n.section}</div>}
                <div
                  className={`nav-item${n.key === active.key ? ' active' : ''}`}
                  onClick={() => navigate(n.key)}
                  role="link"
                  tabIndex={0}
                  onKeyDown={(e) => e.key === 'Enter' && navigate(n.key)}
                >
                  <span>{n.label}</span>
                </div>
              </div>
            )
          })}
        </nav>
      </aside>
      <div className="main">
        <Topbar me={me} crumb={active.label} onLogout={async () => {
          try {
            await post('/api/v1/auth/logout')
          } catch {
            /* 会话已失效时忽略 */
          }
          setMe(null)
        }} />
        <main className="content">
          <Page me={me} page={active.key} navigate={navigate} />
        </main>
      </div>
      {stepUp && <StepUpModal onDone={finishStepUp} />}
    </div>
  )
}

function Page({ me, page, navigate }: { me: Me; page: string; navigate: (key: string) => void }) {
  switch (page) {
    case 'devices':
      return <Devices me={me} />
    case 'groups':
      return <Groups me={me} />
    case 'enrollments':
      return <Enrollments me={me} />
    case 'users':
      return <Users me={me} />
    case 'roles':
      return <Roles me={me} />
    case 'tokens':
      return <Tokens me={me} />
    case 'policies':
      return <Policies me={me} />
    case 'sessions':
      return <Sessions me={me} />
    case 'approvals':
      return <Approvals me={me} />
    case 'audit':
      return <Audit me={me} />
    case 'relays':
      return <Relays me={me} />
    case 'agent':
      return <Agent me={me} />
    case 'assistant':
      return <Assistant me={me} />
    case 'workbench':
      return <Workbench me={me} />
    case 'settings':
      return <Settings me={me} />
    default:
      return <Overview me={me} navigate={navigate} />
  }
}

function Topbar({ me, crumb, onLogout }: { me: Me; crumb: string; onLogout: () => Promise<void> | void }) {
  const [menuOpen, setMenuOpen] = useState(false)
  const [pwOpen, setPwOpen] = useState(false)
  const toast = useToast()
  const initial = (me.user.displayName || me.user.email || '?').trim().charAt(0).toUpperCase()

  return (
    <header className="topbar">
      <div className="crumb">
        控制台 <span>/</span> <b>{crumb}</b>
      </div>
      <div className="topbar-right">
        <button className="user-btn" onClick={() => setMenuOpen((v) => !v)}>
          <span className="avatar">{initial}</span>
          <span>{me.user.displayName || me.user.email}</span>
        </button>
        {menuOpen && (
          <>
            <div style={{ position: 'fixed', inset: 0, zIndex: 25 }} onClick={() => setMenuOpen(false)} />
            <div className="user-menu" style={{ top: 38 }}>
              {hasPerm(me, 'users.write') && (
                <button
                  onClick={() => {
                    setMenuOpen(false)
                    setPwOpen(true)
                  }}
                >
                  修改密码
                </button>
              )}
              <button
                className="danger"
                onClick={() => {
                  setMenuOpen(false)
                  onLogout()
                }}
              >
                退出登录
              </button>
            </div>
          </>
        )}
      </div>
      {pwOpen && (
        <PasswordModal
          userId={me.user.userId}
          onClose={() => setPwOpen(false)}
          onSaved={() => {
            setPwOpen(false)
            toast.push('密码已修改', 'ok')
          }}
        />
      )}
    </header>
  )
}

function PasswordModal({ userId, onClose, onSaved }: { userId: string; onClose: () => void; onSaved: () => void }) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const submit = async () => {
    if (!password) {
      setError('请输入新密码')
      return
    }
    if (password !== confirm) {
      setError('两次输入不一致')
      return
    }
    setBusy(true)
    setError('')
    try {
      await patch(`/api/v1/users/${userId}`, { password })
      onSaved()
    } catch (e) {
      setError(errorText(e))
      setBusy(false)
    }
  }
  return (
    <Modal
      title="修改密码"
      onClose={onClose}
      actions={
        <>
          <button className="btn ghost" onClick={onClose} disabled={busy}>
            取消
          </button>
          <button className="btn primary" onClick={submit} disabled={busy}>
            {busy ? '保存中…' : '保存'}
          </button>
        </>
      }
    >
      <Field label="新密码">
        <input className="input" type="password" autoFocus autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </Field>
      <Field label="确认新密码">
        <input className="input" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
      </Field>
      {error && <div className="form-error">{error}</div>}
    </Modal>
  )
}

function StepUpModal({ onDone }: { onDone: (ok: boolean, until?: string) => void }) {
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const ref = useRef<HTMLInputElement>(null)
  useEffect(() => ref.current?.focus(), [])

  const submit = async () => {
    if (!password) {
      setError('请输入密码')
      return
    }
    setBusy(true)
    setError('')
    try {
      const res = await post<{ stepUpExpiresAt: string }>('/api/v1/me/step-up', { password })
      onDone(true, res.stepUpExpiresAt)
    } catch (e) {
      setError(e instanceof ApiError && e.status === 401 ? '密码错误' : errorText(e))
      setBusy(false)
    }
  }

  return (
    <Modal
      title="重新验证身份"
      onClose={() => onDone(false)}
      actions={
        <>
          <button className="btn ghost" onClick={() => onDone(false)} disabled={busy}>
            取消
          </button>
          <button className="btn primary" onClick={submit} disabled={busy}>
            {busy ? '验证中…' : '验证'}
          </button>
        </>
      }
    >
      <Field label="当前账号密码">
        <input
          ref={ref}
          className="input"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && submit()}
        />
      </Field>
      {error && <div className="form-error">{error}</div>}
    </Modal>
  )
}
