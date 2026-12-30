// 同一份 API 客户端：Cookie 会话 + X-CSRF-Token + 自动 step-up 重试。

export class ApiError extends Error {
  status: number
  code: string
  details?: unknown

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message)
    this.status = status
    this.code = code
    this.details = details
  }
}

let csrfToken = ''
let stepUpHandler: (() => Promise<boolean>) | null = null
let unauthorizedHandler: (() => void) | null = null

export function setCsrfToken(token: string) {
  csrfToken = token
}

export function getCsrfToken() {
  return csrfToken
}

export function setStepUpHandler(fn: (() => Promise<boolean>) | null) {
  stepUpHandler = fn
}

export function setUnauthorizedHandler(fn: (() => void) | null) {
  unauthorizedHandler = fn
}

export function errorText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.code === 'step_up_required') return '需要重新验证身份'
    if (err.code === 'precondition_failed') return '页面凭据已失效，请刷新重试'
    return err.message || err.code
  }
  if (err instanceof Error) return err.message
  return String(err)
}

export interface Query {
  [key: string]: string | number | boolean | undefined | null
}

interface RequestOptions {
  method?: string
  body?: unknown
  query?: Query
}

async function request<T>(path: string, opts: RequestOptions): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase()
  const url = new URL(path, window.location.origin)
  if (opts.query) {
    for (const [k, v] of Object.entries(opts.query)) {
      if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v))
    }
  }
  const headers: Record<string, string> = {}
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && method !== 'HEAD') headers['X-CSRF-Token'] = csrfToken
  let res: Response
  try {
    res = await fetch(url, {
      method,
      credentials: 'same-origin',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    })
  } catch (e) {
    throw new ApiError(0, 'network_error', `无法连接控制面：${e instanceof Error ? e.message : e}`)
  }
  if (res.status === 204) return undefined as T
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (!res.ok) {
    const envelope = data && typeof data === 'object' ? (data as { error?: { code?: string; message?: string; details?: unknown } }).error : undefined
    throw new ApiError(res.status, envelope?.code ?? 'http_error', envelope?.message ?? `HTTP ${res.status}`, envelope?.details)
  }
  return data as T
}

export async function api<T = unknown>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase()
  try {
    return await request<T>(path, opts)
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.code === 'step_up_required' && stepUpHandler) {
        const ok = await stepUpHandler()
        if (ok) return await request<T>(path, opts)
      }
      const noLogoutTrigger = path.startsWith('/api/v1/auth/') || path === '/api/v1/me/step-up'
      if (err.status === 401 && !noLogoutTrigger && unauthorizedHandler) {
        unauthorizedHandler()
      }
    }
    throw err
  }
}

export const get = <T,>(path: string, query?: Query) => api<T>(path, { query })
export const post = <T,>(path: string, body?: unknown, query?: Query) => api<T>(path, { method: 'POST', body: body ?? {}, query })
export const patch = <T,>(path: string, body: unknown) => api<T>(path, { method: 'PATCH', body })
export const put = <T,>(path: string, body: unknown) => api<T>(path, { method: 'PUT', body })
export const del = <T,>(path: string) => api<T>(path, { method: 'DELETE' })
