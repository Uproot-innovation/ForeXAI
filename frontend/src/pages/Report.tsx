import {
  ChevronDown, Download, FileText, ShieldAlert, ShieldCheck, Eye, Activity,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { Card, ErrorState, Loading, Segmented, Stat } from '../components/ui'
import { api, useAsync } from '../lib/api'
import { amount, dec, downloadJson, int, longDate, scenarioLabel, timestamp } from '../lib/format'
import type { EventType, HistoryEvent } from '../lib/types'

type Filter = EventType | 'all'

const EVENT_ICON = {
  detection: ShieldAlert,
  protection: ShieldCheck,
  acknowledgement: Eye,
} as const

const EVENT_TONE: Record<string, string> = {
  critical: 'critical', high: 'high', medium: 'medium',
  low: 'low', info: 'neutral', resolved: 'good',
}

export default function Report() {
  const [filter, setFilter] = useState<Filter>('all')
  const [openCase, setOpenCase] = useState<string | null>(null)

  const history = useAsync(() => api.history(400), [])
  const report = useAsync(() => api.report().catch(() => null), [])

  const events = useMemo(() => {
    const all = history.data?.events ?? []
    return filter === 'all' ? all : all.filter((e) => e.type === filter)
  }, [history.data, filter])

  /* One heading per day keeps a long feed readable. */
  const byDay = useMemo(() => {
    const out: { day: string; items: HistoryEvent[] }[] = []
    for (const e of events) {
      const last = out[out.length - 1]
      if (last && last.day === e.at) last.items.push(e)
      else out.push({ day: e.at, items: [e] })
    }
    return out
  }, [events])

  if (history.loading) return <Loading label="Assembling the report…" tall />
  if (history.error || !history.data) {
    return <ErrorState message={history.error?.message ?? 'No data'} onRetry={history.reload} />
  }

  const h = history.data
  const cases = report.data?.cases ?? []
  const accounts = new Set(h.events.map((e) => e.user)).size

  return (
    <div className="stack">
      <div className="grid grid-4">
        <Stat label="Events recorded" icon={<Activity size={13} aria-hidden />}
          value={int(h.total)} foot={`Showing the most recent ${int(h.events.length)}`} />
        <Stat label="Detections" icon={<ShieldAlert size={13} aria-hidden />}
          tone="critical" value={int(h.counts.detection)}
          foot={`across ${int(accounts)} accounts`} delay={0.04} />
        <Stat label="Protections applied" icon={<ShieldCheck size={13} aria-hidden />}
          tone={h.counts.protection ? 'low' : undefined} value={int(h.counts.protection)}
          foot={`${int(h.counts.acknowledgement)} alerts reviewed`} delay={0.08} />
        <Stat label="Case files" icon={<FileText size={13} aria-hidden />}
          value={int(report.data?.summary.cases_documented ?? 0)}
          foot={report.data
            ? `${int(report.data.summary.confirmed_by_ground_truth)} confirmed insiders`
            : 'No case file yet'}
          delay={0.12} />
      </div>

      <Card title="History" subtitle="Everything the system observed and everything you did about it"
        actions={
          <div className="row" style={{ gap: 8 }}>
            <Segmented<Filter> value={filter} onChange={setFilter}
              options={[
                { value: 'all', label: 'All', count: h.total },
                { value: 'detection', label: 'Detections', count: h.counts.detection },
                { value: 'protection', label: 'Protections', count: h.counts.protection },
                { value: 'acknowledgement', label: 'Reviews', count: h.counts.acknowledgement },
              ]} />
            <button className="btn btn-sm" onClick={() => downloadJson('forexai-history.json', h)}>
              <Download size={14} aria-hidden /> Export
            </button>
          </div>
        }>
        {byDay.length === 0 && <p className="empty-inline">Nothing recorded for this filter.</p>}
        <div className="feed">
          {byDay.map((group) => (
            <div className="feed-day" key={group.day}>
              <div className="feed-date">{longDate(group.day)}</div>
              <div className="feed-items">
                {group.items.map((e) => {
                  const Icon = EVENT_ICON[e.type]
                  return (
                    <div className="feed-item" key={e.id}>
                      <span className={`feed-icon tone-${EVENT_TONE[e.severity] ?? 'neutral'}`}>
                        <Icon size={13} aria-hidden />
                      </span>
                      <div className="feed-text">
                        <div className="feed-title">{e.title}</div>
                        <p className="feed-detail">{e.detail}</p>
                      </div>
                      {e.probability !== undefined && (
                        <span className="feed-score tnum">{dec(e.probability, 3)}</span>
                      )}
                      {e.at_full && <span className="feed-time">{timestamp(e.at_full)}</span>}
                    </div>
                  )
                })}
              </div>
            </div>
          ))}
        </div>
      </Card>

      {cases.length > 0 && report.data && (
        <Card title="Case files"
          subtitle={`${int(report.data.summary.cases_documented)} documented investigations with the evidence behind each verdict`}
          actions={
            <a className="btn btn-sm" href={api.reportDownloadUrl} download>
              <Download size={14} aria-hidden /> Full report
            </a>
          }>
          <div className="cases">
            {cases.map((c) => {
              const open = openCase === c.case_id
              return (
                <div className={`case${open ? ' open' : ''}`} key={c.case_id}>
                  <button className="case-head"
                    onClick={() => setOpenCase(open ? null : c.case_id)}
                    aria-expanded={open}>
                    <span className="case-id">{c.case_id}</span>
                    <span className="case-user">{c.subject_user}</span>
                    <span className="case-date">{longDate(c.activity_date)}</span>
                    <span className="case-scen">
                      {c.ground_truth_label ? scenarioLabel(c.ground_truth_scenario) : 'Under review'}
                    </span>
                    <span className="case-score tnum">{dec(c.prediction_confidence, 3)}</span>
                    <ChevronDown size={15} className="case-chevron" aria-hidden />
                  </button>
                  {open && (
                    <div className="case-body">
                      <p className="case-verdict">{c.verdict_statement}</p>
                      <p className="case-narrative">{c.narrative}</p>
                      <div className="table-wrap">
                        <table className="data compact">
                          <thead>
                            <tr>
                              <th>Evidence</th>
                              <th className="num">Observed</th>
                              <th>Effect</th>
                              <th>Why it matters</th>
                            </tr>
                          </thead>
                          <tbody>
                            {c.evidence.slice(0, 6).map((ev) => (
                              <tr key={ev.feature}>
                                <td className="bold">{ev.label}</td>
                                <td className="num">{amount(ev.observed_value)}</td>
                                <td className="small">
                                  {ev.direction}
                                  {ev.corroborated_by_both_methods && (
                                    <span className="badge badge-good badge-sm" style={{ marginLeft: 6 }}>
                                      corroborated
                                    </span>
                                  )}
                                </td>
                                <td className="small text-sec">{ev.forensic_meaning}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <p className="tiny text-muted case-custody">
                        Evidence hash {c.chain_of_custody.evidence_sha256.slice(0, 24)}… ·
                        source {c.chain_of_custody.data_source} ·
                        generated {timestamp(c.chain_of_custody.generated_at)}
                      </p>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
          <p className="note" style={{ marginTop: 14 }}>{report.data.admissibility_note}</p>
        </Card>
      )}
    </div>
  )
}
