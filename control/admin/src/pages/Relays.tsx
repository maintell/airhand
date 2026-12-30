import { get } from '../api'
import { fmtTime, relTime } from '../format'
import type { ListResponse, Me, Relay } from '../types'
import { Empty, ErrorNote, Loading, PageHead, Status, useAsync } from '../ui'

export function Relays({ me }: { me: Me }) {
  void me
  const state = useAsync(() => get<ListResponse<Relay>>('/api/v1/relays'), [])
  const items = state.data?.items ?? []

  return (
    <>
      <PageHead title="中继" />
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
                  <th>名称</th>
                  <th>ID</th>
                  <th>地址</th>
                  <th>版本</th>
                  <th>状态</th>
                  <th>最后心跳</th>
                  <th>注册时间</th>
                </tr>
              </thead>
              <tbody>
                {items.map((r) => (
                  <tr key={r.id}>
                    <td className="main-cell">{r.name}</td>
                    <td className="mono">{r.id}</td>
                    <td className="mono">{r.endpoint}</td>
                    <td className="mono">{r.version || '—'}</td>
                    <td>
                      <Status value={r.status} />
                    </td>
                    <td className="nowrap" title={fmtTime(r.lastHeartbeatAt)}>
                      {relTime(r.lastHeartbeatAt)}
                    </td>
                    <td className="nowrap">{fmtTime(r.registeredAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </>
  )
}
