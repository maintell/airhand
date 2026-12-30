import { useEffect, useState } from 'react'
import { errorText, get, patch, post } from '../api'
import { canDo } from '../format'
import type { AgentConfig, Me, SystemInfo, SystemSettings } from '../types'
import { ErrorNote, Field, Loading, PageHead, useAsync, useToast } from '../ui'

const KNOWN_KEYS = [
  'userTokenTtlSeconds',
  'grantConnectDeadlineSeconds',
  'grantDefaultSessionMinutes',
  'grantMaxSessionMinutes',
  'auditRetentionDays',
  'auditMaxLevel',
  'allowDirect',
  'forceRelayDefault',
  'enrollmentAutoApprove',
  'oidc',
]

type Settings = Record<string, unknown>

export function Settings({ me }: { me: Me }) {
  const canWrite = canDo(me, 'settings.write')
  const toast = useToast()
  const state = useAsync(() => get<Settings>('/api/v1/settings'), [])
  const info = useAsync(() => get<SystemInfo>('/api/v1/system/info'), [])

  const [num, setNum] = useState<Record<string, string>>({})
  const [bools, setBools] = useState<Record<string, boolean>>({})
  const [maxLevel, setMaxLevel] = useState('')
  const [oidcText, setOidcText] = useState('')
  const [oidcInit, setOidcInit] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const s = state.data
  useEffect(() => {
    if (!s) return
    const n: Record<string, string> = {}
    for (const k of ['userTokenTtlSeconds', 'grantConnectDeadlineSeconds', 'grantDefaultSessionMinutes', 'grantMaxSessionMinutes', 'auditRetentionDays']) {
      const v = s[k]
      n[k] = typeof v === 'number' ? String(v) : ''
    }
    setNum(n)
    setBools({
      allowDirect: s.allowDirect === true,
      forceRelayDefault: s.forceRelayDefault === true,
      enrollmentAutoApprove: s.enrollmentAutoApprove === true,
    })
    setMaxLevel(typeof s.auditMaxLevel === 'string' ? s.auditMaxLevel : '')
    const oidc = typeof s.oidc === 'string' ? s.oidc : s.oidc && typeof s.oidc === 'object' ? JSON.stringify(s.oidc, null, 2) : ''
    setOidcText(oidc)
    setOidcInit(oidc)
  }, [s])

  const save = async () => {
    if (!s) return
    const body: Settings = {}
    for (const k of Object.keys(num)) {
      const raw = num[k].trim()
      if (!raw) continue
      const value = Number(raw)
      if (!Number.isFinite(value)) {
        setError(`${k} 需要数字`)
        return
      }
      if (s[k] !== value) body[k] = value
    }
    for (const [k, v] of Object.entries(bools)) {
      if ((s[k] === true) !== v) body[k] = v
    }
    if (maxLevel.trim() !== (typeof s.auditMaxLevel === 'string' ? s.auditMaxLevel : '')) {
      body.auditMaxLevel = maxLevel.trim() || null
    }
    if (oidcText.trim() !== oidcInit.trim()) {
      if (oidcText.trim()) {
        try {
          body.oidc = JSON.parse(oidcText)
        } catch {
          setError('OIDC 配置不是合法 JSON')
          return
        }
      } else {
        body.oidc = null
      }
    }
    if (Object.keys(body).length === 0) {
      toast.push('没有修改')
      return
    }
    setBusy(true)
    setError('')
    try {
      const merged = await patch<Settings>('/api/v1/settings', body)
      state.setData(merged)
      toast.push('设置已保存', 'ok')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const unknownKeys = s ? Object.keys(s).filter((k) => !KNOWN_KEYS.includes(k)) : []

  return (
    <>
      <PageHead
        title="设置"
        actions={
          canWrite ? (
            <button className="btn primary" onClick={save} disabled={busy || !s}>
              {busy ? '保存中…' : '保存'}
            </button>
          ) : undefined
        }
      />

      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <div className="table-wrap" style={{ padding: '18px 20px', cursor: 'default' }}>
          <div className="form-grid">
            <Field label="访问令牌有效期（秒）" hint="60–3600">
              <input
                className="input"
                type="number"
                min={60}
                max={3600}
                disabled={!canWrite}
                value={num.userTokenTtlSeconds ?? ''}
                onChange={(e) => setNum((v) => ({ ...v, userTokenTtlSeconds: e.target.value }))}
              />
            </Field>
            <Field label="连接授权时限（秒）" hint="从授权到连接建立的最长时间">
              <input
                className="input"
                type="number"
                disabled={!canWrite}
                value={num.grantConnectDeadlineSeconds ?? ''}
                onChange={(e) => setNum((v) => ({ ...v, grantConnectDeadlineSeconds: e.target.value }))}
              />
            </Field>
            <Field label="默认会话时长（分钟）">
              <input
                className="input"
                type="number"
                disabled={!canWrite}
                value={num.grantDefaultSessionMinutes ?? ''}
                onChange={(e) => setNum((v) => ({ ...v, grantDefaultSessionMinutes: e.target.value }))}
              />
            </Field>
            <Field label="最长会话时长（分钟）">
              <input
                className="input"
                type="number"
                disabled={!canWrite}
                value={num.grantMaxSessionMinutes ?? ''}
                onChange={(e) => setNum((v) => ({ ...v, grantMaxSessionMinutes: e.target.value }))}
              />
            </Field>
            <Field label="审计保留天数" hint="30–1095">
              <input
                className="input"
                type="number"
                min={30}
                max={1095}
                disabled={!canWrite}
                value={num.auditRetentionDays ?? ''}
                onChange={(e) => setNum((v) => ({ ...v, auditRetentionDays: e.target.value }))}
              />
            </Field>
            <Field label="审计记录级别">
              <input className="input" disabled={!canWrite} value={maxLevel} onChange={(e) => setMaxLevel(e.target.value)} />
            </Field>
          </div>

          <div className="section">
            <div className="section-title">开关</div>
            <div className="row wrap" style={{ gap: '10px 22px' }}>
              <label className="check">
                <input
                  type="checkbox"
                  disabled={!canWrite}
                  checked={bools.allowDirect ?? false}
                  onChange={(e) => setBools((b) => ({ ...b, allowDirect: e.target.checked }))}
                />
                允许直连
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  disabled={!canWrite}
                  checked={bools.forceRelayDefault ?? false}
                  onChange={(e) => setBools((b) => ({ ...b, forceRelayDefault: e.target.checked }))}
                />
                默认强制中继
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  disabled={!canWrite}
                  checked={bools.enrollmentAutoApprove ?? false}
                  onChange={(e) => setBools((b) => ({ ...b, enrollmentAutoApprove: e.target.checked }))}
                />
                入网自动批准
              </label>
            </div>
          </div>

          <div className="section">
            <div className="section-title">OIDC 配置</div>
            <textarea
              className="textarea mono"
              rows={4}
              style={{ width: '100%' }}
              disabled={!canWrite}
              placeholder="{}"
              value={oidcText}
              onChange={(e) => setOidcText(e.target.value)}
            />
          </div>

          {unknownKeys.length > 0 && (
            <div className="section">
              <div className="section-title">其他键</div>
              <pre className="code-block">{JSON.stringify(Object.fromEntries(unknownKeys.map((k) => [k, s![k]])), null, 2)}</pre>
            </div>
          )}
          {error && <div className="form-error">{error}</div>}
          {!canWrite && <div className="muted" style={{ fontSize: 12, marginTop: 10 }}>只读</div>}
        </div>
      )}

      <SystemSettingsSection canWrite={canWrite} />
      <AgentConfigSection canWrite={canWrite} />

      <div className="section">
        <div className="section-title">系统信息</div>
        {info.error ? (
          <ErrorNote error={info.error} />
        ) : !info.data ? (
          <Loading />
        ) : (
          <div className="table-wrap" style={{ padding: '16px 20px', cursor: 'default' }}>
            <dl className="facts">
              <div>
                <dt>版本</dt>
                <dd className="mono">{info.data.version}</dd>
              </div>
              <div>
                <dt>名称</dt>
                <dd>{info.data.controlPlaneName}</dd>
              </div>
              <div>
                <dt>公开监听</dt>
                <dd className="mono">{info.data.endpoints.publicListen}</dd>
              </div>
              <div>
                <dt>内部监听</dt>
                <dd className="mono">{info.data.endpoints.internalListen}</dd>
              </div>
              <div className="span-2">
                <dt>Device CA 指纹</dt>
                <dd className="mono">{info.data.deviceCaFingerprint}</dd>
              </div>
              <div className="span-2">
                <dt>Service CA 指纹</dt>
                <dd className="mono">{info.data.serviceCaFingerprint}</dd>
              </div>
              <div className="span-2">
                <dt>令牌密钥</dt>
                <dd className="mono">{(info.data.tokenKeyIds ?? [info.data.tokenKeyId]).join(', ')}</dd>
              </div>
            </dl>
          </div>
        )}
      </div>
    </>
  )
}

function SystemSettingsSection({ canWrite }: { canWrite: boolean }) {
  const toast = useToast()
  const state = useAsync(() => get<SystemSettings>('/api/v1/system/settings'), [])
  const [name, setName] = useState('')
  const [certNames, setCertNames] = useState('')
  const [endpoint, setEndpoint] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  const [consoleEnabled, setConsoleEnabled] = useState(false)
  const [consolePath, setConsolePath] = useState('/console/')
  const [consoleUpstream, setConsoleUpstream] = useState('')
  const [consoleOrigins, setConsoleOrigins] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [loaded, setLoaded] = useState(false)

  const s = state.data
  useEffect(() => {
    if (!s) return
    setName(s.controlPlaneName)
    setCertNames(s.certNames.join(', '))
    setEndpoint(s.relay.endpoint)
    setFingerprint(s.relay.fingerprint)
    setConsoleEnabled(s.console.enabled)
    setConsolePath(s.console.path)
    setConsoleUpstream(s.console.upstreamUrl)
    setConsoleOrigins(s.console.allowedOrigins.join(', '))
    setLoaded(true)
  }, [s])

  const save = async () => {
    if (!s) return
    const body: Record<string, unknown> = {}
    if (name.trim() !== s.controlPlaneName) body.controlPlaneName = name.trim()
    const names = certNames.split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean)
    if (names.join(',') !== s.certNames.join(',')) body.certNames = names
    if (endpoint.trim() !== s.relay.endpoint || fingerprint.trim().toLowerCase() !== s.relay.fingerprint) {
      body.relay = { endpoint: endpoint.trim(), fingerprint: fingerprint.trim() }
    }
    const origins = consoleOrigins.split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean)
    if (
      consoleEnabled !== s.console.enabled ||
      consolePath.trim() !== s.console.path ||
      consoleUpstream.trim() !== s.console.upstreamUrl ||
      origins.join(',') !== s.console.allowedOrigins.join(',')
    ) {
      body.console = {
        enabled: consoleEnabled,
        path: consolePath.trim(),
        upstreamUrl: consoleUpstream.trim(),
        allowedOrigins: origins,
      }
    }
    if (Object.keys(body).length === 0) {
      toast.push('没有修改')
      return
    }
    setBusy(true)
    setError('')
    try {
      const merged = await patch<SystemSettings>('/api/v1/system/settings', body)
      state.setData(merged)
      toast.push('系统设置已保存', 'ok')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="section">
      <div className="section-title">系统设置（全局）</div>
      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <div className="table-wrap" style={{ padding: '18px 20px', cursor: 'default' }}>
          <div className="form-grid">
            <Field label="控制面名称" className="span-2">
              <input className="input" disabled={!canWrite} value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="证书域名 / IP" hint="逗号分隔；首次启动后生效，修改需重启并重签服务端证书" className="span-2">
              <input className="input mono" disabled={!canWrite} value={certNames} onChange={(e) => setCertNames(e.target.value)} />
            </Field>
            <Field label="中继地址" hint="host:port（UDP）">
              <input className="input mono" disabled={!canWrite} placeholder="47.100.42.54:34434" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
            </Field>
            <Field label="中继指纹" hint="64 位十六进制 SHA-256">
              <input className="input mono" disabled={!canWrite} value={fingerprint} onChange={(e) => setFingerprint(e.target.value)} />
            </Field>
            <Field label="网页控制台路径">
              <input className="input mono" disabled={!canWrite} value={consolePath} onChange={(e) => setConsolePath(e.target.value)} />
            </Field>
            <Field label="网页控制台上游地址" hint="控制面反代目标（内网）">
              <input className="input mono" disabled={!canWrite} placeholder="http://airhand-web-v11:8080" value={consoleUpstream} onChange={(e) => setConsoleUpstream(e.target.value)} />
            </Field>
            <Field label="允许的来源（Origin）" hint="逗号分隔，可选；留空只接受同源" className="span-2">
              <input className="input mono" disabled={!canWrite} value={consoleOrigins} onChange={(e) => setConsoleOrigins(e.target.value)} />
            </Field>
            <div className="span-2">
              <label className="check">
                <input type="checkbox" disabled={!canWrite} checked={consoleEnabled} onChange={(e) => setConsoleEnabled(e.target.checked)} />
                启用网页控制台入口与 /console 反向代理
              </label>
            </div>
          </div>
          <div className="row" style={{ marginTop: 14 }}>
            <button className="btn primary" onClick={save} disabled={!canWrite || busy || !loaded}>
              {busy ? '保存中…' : '保存系统设置'}
            </button>
            {!canWrite && <span className="muted" style={{ fontSize: 12 }}>只读</span>}
            {error && <span className="form-error">{error}</span>}
          </div>
        </div>
      )}
    </div>
  )
}

function AgentConfigSection({ canWrite }: { canWrite: boolean }) {
  const toast = useToast()
  const state = useAsync(() => get<AgentConfig>('/api/v1/agent/config'), [])
  const [enabled, setEnabled] = useState(false)
  const [baseUrl, setBaseUrl] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [clearKey, setClearKey] = useState(false)
  const [model, setModel] = useState('')
  const [maxOutputTokens, setMaxOutputTokens] = useState('2048')
  const [timeoutSeconds, setTimeoutSeconds] = useState('60')
  const [maxSteps, setMaxSteps] = useState('8')
  const [allowedHosts, setAllowedHosts] = useState('')
  const [busy, setBusy] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState('')
  const [error, setError] = useState('')
  const [loaded, setLoaded] = useState(false)

  const cfg = state.data
  useEffect(() => {
    if (!cfg) return
    setEnabled(cfg.enabled)
    setBaseUrl(cfg.baseUrl)
    setModel(cfg.model)
    setMaxOutputTokens(String(cfg.maxOutputTokens))
    setTimeoutSeconds(String(cfg.timeoutSeconds))
    setMaxSteps(String(cfg.maxSteps))
    setAllowedHosts(cfg.allowedHosts.join(', '))
    setLoaded(true)
  }, [cfg])

  const save = async () => {
    if (!cfg) return
    const body: Record<string, unknown> = {
      enabled,
      baseUrl: baseUrl.trim(),
      model: model.trim(),
      maxOutputTokens: Number(maxOutputTokens),
      timeoutSeconds: Number(timeoutSeconds),
      maxSteps: Number(maxSteps),
      allowedHosts: allowedHosts
        .split(/[,，\s]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    }
    if (clearKey) body.clearApiKey = true
    else if (apiKey.trim()) body.apiKey = apiKey.trim()
    setBusy(true)
    setError('')
    try {
      const next = await patch<AgentConfig>('/api/v1/agent/config', body)
      state.setData(next)
      setApiKey('')
      setClearKey(false)
      setTestResult('')
      toast.push('AI 助手配置已保存', 'ok')
    } catch (e) {
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  const test = async () => {
    setTesting(true)
    setTestResult('')
    try {
      const r = await post<{ ok: boolean; latencyMs?: number; error?: string }>('/api/v1/agent/test', {})
      setTestResult(r.ok ? `连接成功（${r.latencyMs ?? 0}ms）` : `连接失败：${r.error || '未知错误'}`)
    } catch (e) {
      setTestResult(`连接失败：${errorText(e)}`)
    } finally {
      setTesting(false)
    }
  }

  return (
    <div className="section">
      <div className="section-title">AI 助手</div>
      {state.loading && !state.data ? (
        <Loading />
      ) : state.error ? (
        <ErrorNote error={state.error} onRetry={state.reload} />
      ) : (
        <div className="table-wrap" style={{ padding: '18px 20px', cursor: 'default' }}>
          <div className="form-grid">
            <Field label="Base URL" hint="OpenAI 兼容网关，如 https://api.deepseek.com/v1" className="span-2">
              <input
                className="input mono"
                disabled={!canWrite}
                placeholder="https://api.example.com/v1"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
              />
            </Field>
            <Field
              label="API Key"
              hint={cfg?.apiKeySet ? `已设置（尾号 ${cfg.apiKeyLast4}），留空不修改` : '未设置'}
              className="span-2"
            >
              <input
                className="input mono"
                type="password"
                autoComplete="off"
                disabled={!canWrite || clearKey}
                placeholder={cfg?.apiKeySet ? '已设置，留空不修改' : 'sk-...'}
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
              />
            </Field>
            {cfg?.apiKeySet && (
              <div className="span-2">
                <label className="check">
                  <input type="checkbox" disabled={!canWrite} checked={clearKey} onChange={(e) => setClearKey(e.target.checked)} />
                  清除已保存的 API Key
                </label>
              </div>
            )}
            <Field label="模型">
              <input className="input mono" disabled={!canWrite} value={model} onChange={(e) => setModel(e.target.value)} />
            </Field>
            <Field label="出站允许 host" hint="逗号分隔，最多 16 项；http 仅允许 localhost 或此列表">
              <input
                className="input mono"
                disabled={!canWrite}
                value={allowedHosts}
                onChange={(e) => setAllowedHosts(e.target.value)}
              />
            </Field>
            <Field label="最大输出 tokens" hint="256–32768">
              <input
                className="input"
                type="number"
                disabled={!canWrite}
                value={maxOutputTokens}
                onChange={(e) => setMaxOutputTokens(e.target.value)}
              />
            </Field>
            <Field label="超时（秒）" hint="5–300">
              <input
                className="input"
                type="number"
                disabled={!canWrite}
                value={timeoutSeconds}
                onChange={(e) => setTimeoutSeconds(e.target.value)}
              />
            </Field>
            <Field label="最大步数" hint="1–20">
              <input className="input" type="number" disabled={!canWrite} value={maxSteps} onChange={(e) => setMaxSteps(e.target.value)} />
            </Field>
            <div className="span-2">
              <label className="check">
                <input type="checkbox" disabled={!canWrite} checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                启用 AI 助手
              </label>
            </div>
          </div>
          <div className="row wrap" style={{ marginTop: 14 }}>
            <button className="btn primary" onClick={save} disabled={!canWrite || busy || !loaded}>
              {busy ? '保存中…' : '保存 AI 配置'}
            </button>
            <button className="btn ghost" onClick={test} disabled={!canWrite || testing || !cfg?.configured}>
              {testing ? '测试中…' : '测试连接'}
            </button>
            {testResult && <span className="muted">{testResult}</span>}
            {error && <span className="form-error">{error}</span>}
            {!canWrite && <span className="muted" style={{ fontSize: 12 }}>只读</span>}
          </div>
        </div>
      )}
    </div>
  )
}
