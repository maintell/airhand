import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type DependencyList,
  type ReactNode,
} from 'react'
import { errorText } from './api'
import { statusText, statusTone } from './format'

// ───────────── 基础展示组件 ─────────────

export function BrandMark({ size = 24 }: { size?: number }) {
  return (
    <span className="brand-mark" style={{ width: size, height: size }}>
      <svg width={size * 0.6} height={size * 0.6} viewBox="0 0 14 14" fill="none" aria-hidden="true">
        <rect x="1" y="1" width="5" height="5" rx="1" fill="#fff" />
        <rect x="8" y="8" width="5" height="5" rx="1" fill="#fff" fillOpacity="0.82" />
        <rect x="8" y="1" width="5" height="5" rx="1" fill="#fff" fillOpacity="0.38" />
        <rect x="1" y="8" width="5" height="5" rx="1" fill="#fff" fillOpacity="0.38" />
      </svg>
    </span>
  )
}

export function Badge({ tone = 'muted', dot = false, children }: { tone?: string; dot?: boolean; children: ReactNode }) {
  return (
    <span className={`badge ${tone}`}>
      {dot && <span className="dot" />}
      {children}
    </span>
  )
}

export function Status({ value, dot = true }: { value?: string | null; dot?: boolean }) {
  return (
    <Badge tone={statusTone(value)} dot={dot}>
      {statusText(value)}
    </Badge>
  )
}

export function Chip({ children, warn = false }: { children: ReactNode; warn?: boolean }) {
  return <span className={`chip${warn ? ' warn' : ''}`}>{children}</span>
}

export function PageHead({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h1 className="page-title">{title}</h1>
        {sub && <div className="page-sub">{sub}</div>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  )
}

export function Field({
  label,
  hint,
  className,
  children,
}: {
  label: ReactNode
  hint?: ReactNode
  className?: string
  children: ReactNode
}) {
  return (
    <div className={`field${className ? ` ${className}` : ''}`}>
      <label>{label}</label>
      {children}
      {hint && <span className="hint">{hint}</span>}
    </div>
  )
}

export function Loading({ text = '加载中…' }: { text?: string }) {
  return <div className="loading">{text}</div>
}

export function ErrorNote({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div className="error-note">
      {errorText(error)}
      {onRetry && (
        <>
          {' '}
          <button className="btn link" onClick={onRetry}>
            重试
          </button>
        </>
      )}
    </div>
  )
}

export function Empty({ text = '暂无数据' }: { text?: string }) {
  return <div className="empty">{text}</div>
}

// ───────────── 数据加载 ─────────────

export interface AsyncState<T> {
  data: T | null
  error: unknown
  loading: boolean
  reload: () => void
  setData: (v: T | null) => void
}

export function useAsync<T>(loader: () => Promise<T>, deps: DependencyList): AsyncState<T> {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [loading, setLoading] = useState(true)
  const seq = useRef(0)

  const load = useCallback(() => {
    const id = ++seq.current
    setLoading(true)
    setError(null)
    loader().then(
      (v) => {
        if (seq.current === id) {
          setData(v)
          setLoading(false)
        }
      },
      (e) => {
        if (seq.current === id) {
          setError(e)
          setLoading(false)
        }
      },
    )
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  useEffect(() => {
    load()
  }, [load])

  return { data, error, loading, reload: load, setData }
}

// ───────────── 抽屉 / 弹窗 ─────────────

export function Drawer({
  title,
  onClose,
  footer,
  children,
}: {
  title: ReactNode
  onClose: () => void
  footer?: ReactNode
  children: ReactNode
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside className="drawer" role="dialog" aria-modal="true">
        <div className="drawer-head">
          <div className="drawer-title">{title}</div>
          <button className="icon-btn" onClick={onClose} aria-label="关闭">
            ×
          </button>
        </div>
        <div className="drawer-body">{children}</div>
        {footer && <div className="drawer-foot">{footer}</div>}
      </aside>
    </div>
  )
}

export function Modal({
  title,
  onClose,
  children,
  actions,
}: {
  title: ReactNode
  onClose: () => void
  children: ReactNode
  actions?: ReactNode
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modal-title">{title}</div>
        <div className="modal-body">{children}</div>
        {actions && <div className="modal-actions">{actions}</div>}
      </div>
    </div>
  )
}

export function ReasonDialog({
  title,
  label = '原因',
  placeholder,
  confirmLabel = '确认',
  danger = false,
  onCancel,
  onConfirm,
}: {
  title: string
  label?: string
  placeholder?: string
  confirmLabel?: string
  danger?: boolean
  onCancel: () => void
  onConfirm: (reason: string) => Promise<void> | void
}) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const submit = async () => {
    setBusy(true)
    setError('')
    try {
      await onConfirm(reason.trim())
    } catch (e) {
      setError(errorText(e))
      setBusy(false)
    }
  }
  return (
    <Modal
      title={title}
      onClose={onCancel}
      actions={
        <>
          <button className="btn ghost" onClick={onCancel} disabled={busy}>
            取消
          </button>
          <button className={`btn ${danger ? 'danger' : 'primary'}`} onClick={submit} disabled={busy}>
            {busy ? '处理中…' : confirmLabel}
          </button>
        </>
      }
    >
      <Field label={label}>
        <input
          className="input"
          autoFocus
          value={reason}
          placeholder={placeholder}
          onChange={(e) => setReason(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && submit()}
        />
      </Field>
      {error && <div className="form-error">{error}</div>}
    </Modal>
  )
}

export function ConfirmDialog({
  title,
  message,
  confirmLabel = '确认',
  danger = false,
  onCancel,
  onConfirm,
}: {
  title: string
  message: ReactNode
  confirmLabel?: string
  danger?: boolean
  onCancel: () => void
  onConfirm: () => Promise<void> | void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const submit = async () => {
    setBusy(true)
    setError('')
    try {
      await onConfirm()
    } catch (e) {
      setError(errorText(e))
      setBusy(false)
    }
  }
  return (
    <Modal
      title={title}
      onClose={onCancel}
      actions={
        <>
          <button className="btn ghost" onClick={onCancel} disabled={busy}>
            取消
          </button>
          <button className={`btn ${danger ? 'danger' : 'primary'}`} onClick={submit} disabled={busy}>
            {busy ? '处理中…' : confirmLabel}
          </button>
        </>
      }
    >
      <div>{message}</div>
      {error && <div className="form-error">{error}</div>}
    </Modal>
  )
}

// ───────────── Toast ─────────────

interface ToastItem {
  id: number
  text: string
  tone: 'default' | 'ok' | 'bad'
}

const ToastCtx = createContext<{ push: (text: string, tone?: ToastItem['tone']) => void }>({ push: () => {} })

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([])
  const idRef = useRef(1)
  const push = useCallback((text: string, tone: ToastItem['tone'] = 'default') => {
    const id = idRef.current++
    setItems((list) => [...list, { id, text, tone }])
    window.setTimeout(() => {
      setItems((list) => list.filter((t) => t.id !== id))
    }, 3200)
  }, [])
  return (
    <ToastCtx.Provider value={{ push }}>
      {children}
      <div className="toasts">
        {items.map((t) => (
          <div key={t.id} className={`toast ${t.tone}`}>
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  )
}

export function useToast() {
  return useContext(ToastCtx)
}

// ───────────── 选择器辅助 ─────────────

export function ToggleChips<T extends string>({
  options,
  value,
  onChange,
  render,
}: {
  options: T[]
  value: T[]
  onChange: (next: T[]) => void
  render?: (v: T) => ReactNode
}) {
  return (
    <div className="chips">
      {options.map((opt) => {
        const on = value.includes(opt)
        return (
          <button
            key={opt}
            type="button"
            className={`chip${on ? ' warn' : ''}`}
            style={{ cursor: 'pointer', fontFamily: 'inherit' }}
            onClick={() => onChange(on ? value.filter((v) => v !== opt) : [...value, opt])}
          >
            {render ? render(opt) : opt}
          </button>
        )
      })}
    </div>
  )
}
