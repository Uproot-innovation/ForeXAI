import { ArrowRight, Activity, ShieldAlert, ShieldCheck, Users } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { ActivityChart, StatusBar } from '../components/charts'
import { AllClear, Card, ErrorState, Loading, SeverityBadge, Stat } from '../components/ui'
import { api, useAsync } from '../lib/api'
import { useAlerts } from '../lib/alerts'
import { int, longDate, pct } from '../lib/format'

export default function Dashboard() {
  const navigate = useNavigate()
  const { feed } = useAlerts()
  const { data, error, loading, reload } = useAsync(() => api.summary(), [])

  if (loading) return <Loading label="Loading monitoring overview…" tall />
  if (error || !data) return <ErrorState message={error?.message ?? 'No data'} onRetry={reload} />

  const alerts = feed?.counts ?? data.alerts.counts
  const top = feed?.alerts ?? data.alerts.top
  const m = data.monitoring
  const needsAction = data.status_counts.action_required

  return (
    <div className="stack">
      {/* The one thing an operator must know on arrival. */}
      {alerts.unprotected > 0 ? (
        <div className="banner crit">
          <span className="banner-icon"><ShieldAlert size={18} aria-hidden /></span>
          <div className="banner-text">
            <strong>
              {int(alerts.unprotected)} account{alerts.unprotected === 1 ? '' : 's'} still need protective action
            </strong>
            <span>
              {int(alerts.critical)} critical · {int(alerts.high)} high · {int(alerts.medium)} medium.
              Applying the recommended steps closes each alert.
            </span>
          </div>
          <Link to="/user-risk" className="btn btn-primary">
            Protect accounts <ArrowRight size={15} aria-hidden />
          </Link>
        </div>
      ) : (
        <div className="banner ok">
          <span className="banner-icon"><ShieldCheck size={18} aria-hidden /></span>
          <div className="banner-text">
            <strong>All detected accounts are protected</strong>
            <span>Every recommended step has been applied. Monitoring continues.</span>
          </div>
        </div>
      )}

      <div className="grid grid-4">
        <Stat label="Accounts monitored" icon={<Users size={13} aria-hidden />}
          value={int(m.users)} foot={`${int(m.user_days)} account-days analysed`} delay={0} />
        <Stat label="Need action now" icon={<ShieldAlert size={13} aria-hidden />}
          tone={needsAction ? 'critical' : 'low'} value={int(needsAction)}
          foot={`${int(data.status_counts.elevated)} more under review`} delay={0.04} />
        <Stat label="Detections" icon={<Activity size={13} aria-hidden />}
          value={int(m.flagged_user_days)}
          foot={`across ${int(alerts.total)} accounts`} delay={0.08} />
        <Stat label="Protections applied" icon={<ShieldCheck size={13} aria-hidden />}
          tone={data.protections_applied ? 'low' : undefined}
          value={int(data.protections_applied)}
          foot={alerts.unprotected ? `${int(alerts.unprotected)} accounts outstanding` : 'Nothing outstanding'}
          delay={0.12} />
      </div>

      <div className="grid split-wide">
        <Card title="Detection activity"
          subtitle={`Accounts flagged per day · ${longDate(m.date_start)} – ${longDate(m.date_end)}`}>
          <ActivityChart data={data.timeline} />
        </Card>

        <Card title="Account status"
          subtitle="Every monitored account, by what it needs from you">
          <StatusBar counts={data.status_counts}
            onSelect={(s) => navigate(`/detection?status=${s}`)} />
          <p className="tiny text-muted" style={{ marginTop: 14 }}>
            Select a band to open it in Detection.
          </p>
        </Card>
      </div>

      <Card title="Needs attention first"
        subtitle="Highest-confidence accounts with steps still outstanding"
        actions={<Link to="/user-risk" className="btn btn-sm">View all</Link>}>
        {top.length === 0 ? (
          <AllClear>No account has crossed the alert line.</AllClear>
        ) : (
          <div className="alert-list">
            {top.slice(0, 5).map((a) => (
              <Link key={a.alert_id} to={`/user-risk/${a.user}`} className="alert-row">
                <span className="alert-user">{a.user}</span>
                <SeverityBadge severity={a.severity} />
                <span className="alert-headline">{a.headline}</span>
                <span className="alert-meta">
                  {a.days_flagged} flagged day{a.days_flagged === 1 ? '' : 's'}
                </span>
                <span className={`alert-todo${a.actions_outstanding ? '' : ' done'}`}>
                  {a.actions_outstanding
                    ? `${a.actions_outstanding} step${a.actions_outstanding === 1 ? '' : 's'} to apply`
                    : 'Protected'}
                  <ArrowRight size={14} aria-hidden />
                </span>
              </Link>
            ))}
          </div>
        )}
      </Card>

      <div className="foot-note">
        <span>
          Detector quality on held-out data — precision {pct(data.detection_quality.precision)},
          recall {pct(data.detection_quality.recall)}, ROC-AUC {data.detection_quality.roc_auc.toFixed(3)}.
        </span>
        <span className="text-muted">
          {m.source === 'cert' ? 'CERT insider-threat logs' : 'CERT-like synthetic logs'} ·
          alert line at {data.threshold.toFixed(3)}
        </span>
      </div>
    </div>
  )
}
