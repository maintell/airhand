import { useEffect, useState, type FormEvent } from 'react'
import { ApiError, errorText, get, post } from '../api'
import type { AuthConfig } from '../types'
import { BrandMark, Field } from '../ui'

/** 从 `/admin/?next=/console/...` 读取登录后要回到的同源控制台地址（只接受 /console 路径） */
export function loginReturnPath(): string | null {
  const next = new URLSearchParams(window.location.search).get('next')
  if (!next || !/^\/console(?:[/?#]|$)/.test(next)) return null
  return next
}

export function Login({ onLoggedIn }: { onLoggedIn: () => Promise<void> }) {
  const [config, setConfig] = useState<AuthConfig | null>(null)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    get<AuthConfig>('/api/v1/auth/config')
      .then(setConfig)
      .catch(() => {})
  }, [])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!email.trim() || !password) {
      setError('请输入邮箱和密码')
      return
    }
    setBusy(true)
    setError('')
    try {
      await post('/api/v1/auth/login', { email: email.trim(), password })
      const next = loginReturnPath()
      if (next) {
        window.location.assign(next)
        return
      }
      await onLoggedIn()
    } catch (err) {
      setError(err instanceof ApiError && err.status === 401 ? '邮箱或密码错误' : errorText(err))
      setBusy(false)
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-card">
        <div className="login-brand">
          <BrandMark size={26} />
          <div>
            Airhand 控制台
            {config?.controlPlaneName && <small>{config.controlPlaneName}</small>}
          </div>
        </div>
        <div className="login-title">登录</div>
        <form onSubmit={submit}>
          <Field label="邮箱">
            <input
              className="input"
              type="email"
              autoComplete="username"
              autoFocus
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </Field>
          <Field label="密码">
            <input
              className="input"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
          {error && <div className="form-error">{error}</div>}
          <button className="btn primary" type="submit" disabled={busy}>
            {busy ? '登录中…' : '登录'}
          </button>
        </form>
      </div>
    </div>
  )
}
