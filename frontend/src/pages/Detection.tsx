import { ArrowRight, Search, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Card, ErrorState, Loading, Meter, Segmented, StatusBadge } from '../components/ui'
import { api, useAsync } from '../lib/api'
import { dec, int, longDate, STATUS_LABEL, STATUS_ORDER, STATUS_TONE } from '../lib/format'
import type { Status } from '../lib/types'

type Filter = Status | 'all'

export default function Detection() {
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [q, setQ] = useState('')

  const filter = (params.get('status') as Filter | null) ?? 'all'
  const setFilter = (f: Filter) => {
    if (f === 'all') params.delete('status')
    else params.set('status', f)
    setParams(params, { replace: true })
  }

  const { data, error, loading, reload } = useAsync(() => api.roster({ limit: 400 }), [])

  const rows = useMemo(() => {
    const all = data?.items ?? []
    const needle = q.trim().toLowerCase()
    return all.filter((r) =>
      (filter === 'all' || r.status === filter)
      && (!needle || r.user.toLowerCase().includes(needle)
        || r.signals.some((s) => s.label.toLowerCase().includes(needle))))
  }, [data, filter, q])

  if (loading) return <Loading label="Scoring every monitored account…" tall />
  if (error || !data) return <ErrorState message={error?.message ?? 'No data'} onRetry={reload} />

  const counts = data.status_counts

  return (
    <div className="stack">
      <div className="toolbar">
        <div className="search">
          <Search size={15} aria-hidden />
          <input className="search-input" value={q} placeholder="Search account or signal…"
            onChange={(e) => setQ(e.target.value)} aria-label="Search accounts" />
          {q && (
            <button className="btn btn-ghost btn-icon" onClick={() => setQ('')} aria-label="Clear search">
              <X size={14} aria-hidden />
            </button>
          )}
        </div>
        <Segmented<Filter> value={filter} onChange={setFilter}
          options={[
            { value: 'all', label: 'All', count: data.total_users },
            ...STATUS_ORDER.map((s) => ({
              value: s as Filter, label: STATUS_LABEL[s], count: counts[s],
            })),
          ]} />
      </div>

      <Card
        title={filter === 'all' ? 'All monitored accounts' : STATUS_LABEL[filter as Status]}
        subtitle={filter === 'all'
          ? `${int(rows.length)} of ${int(data.total_users)} accounts · alert line ${dec(data.threshold, 3)}`
          : data.status_meta[filter as Status]?.meaning}
        flush>
        <div className="table-wrap table-scroll">
          <table className="data">
            <thead>
              <tr>
                <th>Account</th>
                <th>Status</th>
                <th>What we saw</th>
                <th className="num">Flagged days</th>
                <th className="num">Peak score</th>
                <th>Last activity</th>
                <th aria-label="Open" />
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.user} className="clickable"
                  onClick={() => navigate(`/user-risk/${r.user}`)}>
                  <td>
                    <span className="bold">{r.user}</span>
                    {r.protections_applied > 0 && (
                      <span className="tiny text-muted" style={{ display: 'block' }}>
                        {r.protections_applied} protection{r.protections_applied === 1 ? '' : 's'} applied
                      </span>
                    )}
                  </td>
                  <td><StatusBadge status={r.status} size="sm" /></td>
                  <td>
                    {r.signals.length === 0
                      ? <span className="text-muted small">Within baseline</span>
                      : (
                        <span className="signal-chips">
                          {r.signals.slice(0, 2).map((s) => (
                            <span className="signal-chip" key={s.feature}>{s.label}</span>
                          ))}
                          {r.signals.length > 2 && (
                            <span className="signal-chip more">+{r.signals.length - 2}</span>
                          )}
                        </span>
                      )}
                  </td>
                  <td className="num">{r.days_flagged || '—'}</td>
                  <td className="num">
                    <div className="row" style={{ gap: 8, justifyContent: 'flex-end' }}>
                      <Meter value={r.max_probability} tone={STATUS_TONE[r.status]} width={46} />
                      <span className="tnum" style={{ minWidth: 38 }}>{dec(r.max_probability, 3)}</span>
                    </div>
                  </td>
                  <td className="small text-sec">{longDate(r.last_flagged ?? r.peak_day)}</td>
                  <td className="row-go"><ArrowRight size={15} aria-hidden /></td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={7}>
                    <p className="empty-inline">No account matches this filter.</p>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  )
}
