import {
  Check, CheckCircle2, Mail, HardDrive, KeyRound, FileLock2, Globe, ClipboardCheck,
  Search, ShieldCheck, X,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { UserTrend } from '../components/charts'
import {
  AllClear, Card, ErrorState, Loading, Meter, PriorityBadge, StatusBadge,
} from '../components/ui'
import { api, useAsync } from '../lib/api'
import { useAlerts } from '../lib/alerts'
import { amount, dec, int, longDate, pct, scenarioLabel, times, timestamp } from '../lib/format'
import type { Action } from '../lib/types'

const CATEGORY_ICON: Record<string, typeof Mail> = {
  'Email protection': Mail,
  'Endpoint control': HardDrive,
  'Account security': KeyRound,
  'Data protection': FileLock2,
  'Network control': Globe,
  'Process': ClipboardCheck,
}

export default function UserRisk() {
  const { userId } = useParams()
  const navigate = useNavigate()
  const { feed, refresh } = useAlerts()
  const [q, setQ] = useState('')
  const [busy, setBusy] = useState<string | null>(null)

  const alerts = useMemo(() => feed?.alerts ?? [], [feed])
  const selected = userId ?? alerts[0]?.user

  const list = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return alerts.filter((a) => !needle || a.user.toLowerCase().includes(needle))
  }, [alerts, q])

  /* Land on the account that most needs attention. */
  useEffect(() => {
    if (!userId && alerts.length) navigate(`/user-risk/${alerts[0].user}`, { replace: true })
  }, [userId, alerts, navigate])

  const { data, error, loading, reload } = useAsync(
    () => (selected ? api.risk(selected) : Promise.reject(new Error('none'))), [selected])

  const apply = async (actionId: string, applied: boolean) => {
    if (!selected) return
    setBusy(actionId)
    try {
      await api.setProtection(selected, actionId, applied)
      reload()
      await refresh()
    } finally {
      setBusy(null)
    }
  }

  const acknowledge = async () => {
    if (!selected) return
    setBusy('ack')
    try {
      await api.acknowledge(selected, 'Reviewed from the User Risk console')
      reload()
      await refresh()
    } finally {
      setBusy(null)
    }
  }

  /* Steps read better grouped by the control they belong to. */
  const grouped = useMemo(() => {
    const out: Record<string, Action[]> = {}
    for (const a of data?.actions ?? []) (out[a.category] ??= []).push(a)
    return Object.entries(out)
  }, [data])

  if (feed && alerts.length === 0) {
    return (
      <Card>
        <AllClear title="No account is at risk">
          Nothing has crossed the alert line. When a detection lands it will appear here with
          the exact steps to protect that account.
        </AllClear>
      </Card>
    )
  }

  return (
    <div className="grid split-narrow">
      {/* ---- accounts needing attention ---------------------------------- */}
      <Card title="At-risk accounts" subtitle={`${int(alerts.length)} with an open detection`} flush>
        <div className="search inset">
          <Search size={14} aria-hidden />
          <input className="search-input" value={q} placeholder="Find an account…"
            onChange={(e) => setQ(e.target.value)} aria-label="Find an account" />
          {q && (
            <button className="btn btn-ghost btn-icon" onClick={() => setQ('')} aria-label="Clear">
              <X size={13} aria-hidden />
            </button>
          )}
        </div>
        <div className="pick-list">
          {list.map((a) => (
            <button key={a.alert_id}
              className={`pick${a.user === selected ? ' active' : ''}`}
              onClick={() => navigate(`/user-risk/${a.user}`)}>
              <span className={`pick-dot tone-${a.severity === 'critical' ? 'critical' : a.severity === 'high' ? 'high' : 'medium'}`} aria-hidden />
              <span className="pick-text">
                <span className="pick-name">{a.user}</span>
                <span className="pick-sub">
                  {a.actions_outstanding
                    ? `${a.actions_outstanding} step${a.actions_outstanding === 1 ? '' : 's'} outstanding`
                    : 'Protected'}
                </span>
              </span>
              {a.actions_outstanding === 0 && <Check size={14} className="pick-done" aria-hidden />}
            </button>
          ))}
          {list.length === 0 && <p className="empty-inline">No match.</p>}
        </div>
      </Card>

      {/* ---- the selected account ---------------------------------------- */}
      <div className="stack">
        {loading && <Card><Loading label="Building the risk picture…" /></Card>}
        {!loading && (error || !data) && (
          <Card><ErrorState message={error?.message ?? 'No data'} onRetry={reload} /></Card>
        )}

        {!loading && data && (
          <>
            <Card>
              <div className="risk-head">
                <div>
                  <div className="row" style={{ gap: 10 }}>
                    <h1>{data.user.user}</h1>
                    <StatusBadge status={data.user.status} />
                    {data.user.scenario && (
                      <span className="badge badge-neutral">{scenarioLabel(data.user.scenario)}</span>
                    )}
                  </div>
                  <p className="risk-headline">{data.user.headline}</p>
                  <p className="small text-muted">{data.user.status_meaning}</p>
                </div>
                <button className="btn" onClick={acknowledge} disabled={busy !== null || data.acknowledged}>
                  {data.acknowledged
                    ? <><CheckCircle2 size={15} aria-hidden /> Reviewed</>
                    : 'Mark as reviewed'}
                </button>
              </div>

              <div className="risk-facts">
                <div><span>Peak threat score</span><strong>{dec(data.user.max_probability, 3)}</strong></div>
                <div><span>Days flagged</span><strong>{int(data.user.days_flagged)} of {int(data.user.active_days)}</strong></div>
                <div><span>First seen</span><strong>{longDate(data.user.first_flagged ?? data.user.peak_day)}</strong></div>
                <div><span>Most recent</span><strong>{longDate(data.user.last_flagged ?? data.user.peak_day)}</strong></div>
              </div>

              <div className="protect-bar">
                <div className="row" style={{ gap: 10 }}>
                  <ShieldCheck size={15} aria-hidden
                    className={data.actions_outstanding ? 'text-muted' : 'text-good'} />
                  <span className="bold small">
                    {data.actions.length - data.actions_outstanding} of {data.actions.length} protections applied
                  </span>
                  <span className="spacer" />
                  <span className="small text-muted">{pct(data.protection_score)}</span>
                </div>
                <Meter value={data.protection_score}
                  tone={data.protection_score === 1 ? 'low' : 'medium'} />
                {data.acknowledged && (
                  <p className="tiny text-muted" style={{ marginTop: 8 }}>
                    Reviewed {timestamp(data.acknowledged_at)}
                  </p>
                )}
              </div>
            </Card>

            <div className="grid split-wide">
              <Card title="What we saw"
                subtitle="Behaviour on the flagged days, against everyone else's normal">
                <div className="signal-list">
                  {data.user.signals.map((s) => (
                    <div className="signal" key={s.feature}>
                      <div className="signal-top">
                        <span className="signal-name">{s.label}</span>
                        <span className="signal-ratio">{times(s.ratio)}</span>
                      </div>
                      <p className="signal-plain">This account {s.plain}.</p>
                      <div className="signal-bars">
                        <div className="signal-bar">
                          <span className="signal-key">This account</span>
                          <Meter value={1} tone="critical" />
                          <span className="tnum signal-num">{amount(s.observed)}</span>
                        </div>
                        <div className="signal-bar">
                          <span className="signal-key">Everyone else</span>
                          <Meter value={s.observed > 0 ? Math.min(1, s.baseline / s.observed) : 0} tone="low" />
                          <span className="tnum signal-num">{amount(s.baseline)}</span>
                        </div>
                      </div>
                      <p className="tiny text-muted">{s.forensic}</p>
                    </div>
                  ))}
                  {data.user.signals.length === 0 && (
                    <p className="empty-inline">No individual signal stood out — the score came
                      from the combination of behaviours.</p>
                  )}
                </div>
              </Card>

              <Card title="Threat score over time"
                subtitle={`Alert line at ${dec(data.threshold, 3)}`}>
                <UserTrend days={data.user.trend} threshold={data.threshold} />
                {data.user.flagged_days.length > 0 && (
                  <div className="day-chips">
                    {data.user.flagged_days.slice(0, 8).map((d) => (
                      <span className="day-chip" key={d.day}>
                        {longDate(d.day)}<b>{dec(d.probability, 3)}</b>
                      </span>
                    ))}
                  </div>
                )}
              </Card>
            </div>

            <Card title="Steps to protect this account"
              subtitle="Applying a step records it in the report and closes it on the alert">
              <div className="action-groups">
                {grouped.map(([category, actions]) => {
                  const Icon = CATEGORY_ICON[category] ?? ShieldCheck
                  return (
                    <div className="action-group" key={category}>
                      <div className="action-group-head">
                        <Icon size={15} aria-hidden />
                        {category}
                      </div>
                      {actions.map((a) => (
                        <div className={`action${a.applied ? ' applied' : ''}`} key={a.id}>
                          <div className="action-main">
                            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                              <span className="action-title">{a.title}</span>
                              {!a.applied && <PriorityBadge priority={a.priority} />}
                              {a.applied && (
                                <span className="badge badge-good badge-sm">
                                  <Check size={11} strokeWidth={3} aria-hidden /> Applied
                                </span>
                              )}
                            </div>
                            <p className="action-detail">{a.detail}</p>
                            {a.because.length > 0 && (
                              <p className="tiny text-muted">Because: {a.because.join(' · ')}</p>
                            )}
                          </div>
                          <button
                            className={`btn btn-sm${a.applied ? '' : ' btn-primary'}`}
                            disabled={busy !== null}
                            onClick={() => apply(a.id, !a.applied)}>
                            {a.applied ? 'Undo' : 'Apply'}
                          </button>
                        </div>
                      ))}
                    </div>
                  )
                })}
              </div>
            </Card>
          </>
        )}
      </div>
    </div>
  )
}
