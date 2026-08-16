import { useEffect, useMemo, useState } from 'react'
import { Monitor, Radio, Smartphone, Sparkles, Trash2 } from 'lucide-react'
import { LiveTrend } from '../components/charts'
import { AllClear, Badge, Card, Empty, ErrorState, Loading, Meter } from '../components/ui'
import { api, useAsync, usePolling } from '../lib/api'
import { amount, dec, pct, timestamp } from '../lib/format'
import type { DeviceKind, LiveDevice, LiveExplainResponse } from '../lib/types'

const KIND_ICON: Record<DeviceKind, typeof Monitor> = { desktop: Monitor, phone: Smartphone, other: Radio }
const KIND_LABEL: Record<DeviceKind, string> = { desktop: 'Desktop', phone: 'Phone', other: 'Device' }

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

// Redundant alongside their parent signal in this view (e.g. "After-hours
// logons" vs "Logon events") — dropped to keep the baseline comparison to
// one row per behaviour instead of a base count plus its off-hours slice.
// Applies to every device, desktop included.
const HIDDEN_FEATURES = new Set([
  'after_hours_logon_count', 'weekend_logon_count', 'after_hours_device_count',
  'external_email_count',
])

// Desktop-only concepts that never apply to a phone — no removable-drive
// slot, and email is tracked once at the account level by the desktop
// agent, not per device. Desktop devices are unaffected by this list.
const PHONE_ONLY_HIDDEN = new Set([
  'device_connect_count', 'file_to_removable_count', 'email_sent_count', 'email_attachment_mb',
])

// On a phone these two carry real signal, just not the desktop's meaning —
// see agent_android.py's foreground-app tracking (no root, no browser
// history access, so app-switching is the closest honest equivalent of
// "activity volume" and "visited somewhere suspicious").
const PHONE_RELABEL: Record<string, { label: string; category: string }> = {
  http_request_count: { label: 'Apps opened', category: 'App activity' },
  suspicious_site_visits: { label: 'Suspicious app opens', category: 'App activity' },
}

function DeviceCard({ device, active, onSelect }: {
  device: LiveDevice
  active: boolean
  onSelect: () => void
}) {
  const Icon = KIND_ICON[device.kind] ?? Radio
  return (
    <button className={`device-card${active ? ' active' : ''}`} onClick={onSelect} aria-pressed={active}>
      <div className="device-card-top">
        <span className="device-card-icon"><Icon size={15} aria-hidden /></span>
        <span className="device-card-name">{device.device_name}</span>
        <span className="dot" style={{ background: device.online ? 'var(--status-good)' : 'var(--text-muted)' }} aria-hidden />
      </div>
      <div className="device-card-prob tnum">{dec(device.probability, 3)}</div>
      <Meter value={device.probability} tone={device.risk_band} />
      <div className="device-card-foot">
        <Badge tone={device.risk_band}>{cap(device.risk_band)}</Badge>
        <span className="tiny text-muted">
          {device.online ? 'Online' : `Last seen ${timestamp(device.last_seen)}`}
        </span>
      </div>
    </button>
  )
}

export default function Live() {
  const { data: devicesData, error: devicesError, refresh: refreshDevices } =
    usePolling(() => api.liveDevices(), 4000)
  const { data: featuresMeta } = useAsync(() => api.features(), [])
  const { data: baseline } = useAsync(() => api.liveBaseline().catch(() => null), [])

  const devices = devicesData?.devices ?? []
  const loading = devicesData === null && devicesError === null

  const [selected, setSelected] = useState<string | null>(null)
  useEffect(() => {
    if (!devices.length) return
    if (!selected || !devices.some((d) => d.device_id === selected)) {
      setSelected(devices[0].device_id)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [devices])

  const { data: detail, refresh: refreshDetail } = usePolling(
    () => (selected ? api.liveDevice(selected) : Promise.resolve(null)), 4000)
  useEffect(() => { void refreshDetail() }, [selected, refreshDetail])

  const [explainData, setExplainData] = useState<LiveExplainResponse | null>(null)
  const [explaining, setExplaining] = useState(false)
  const [explainError, setExplainError] = useState<string | null>(null)
  useEffect(() => { setExplainData(null); setExplainError(null) }, [selected])

  const runExplain = () => {
    if (!selected) return
    setExplaining(true)
    setExplainError(null)
    api.liveExplain(selected)
      .then(setExplainData)
      .catch((e) => setExplainError(e instanceof Error ? e.message : String(e)))
      .finally(() => setExplaining(false))
  }

  const isPhone = detail?.kind === 'phone'

  const visibleDrivers = useMemo(() => {
    if (!explainData) return []
    return explainData.drivers
      .filter((d) => !(isPhone && PHONE_ONLY_HIDDEN.has(d.feature)))
      .map((d) => {
        const relabel = isPhone ? PHONE_RELABEL[d.feature] : undefined
        return relabel ? { ...d, label: relabel.label } : d
      })
      .slice(0, 8)
  }, [explainData, isPhone])

  const forget = () => {
    if (!selected) return
    const id = selected
    setSelected(null)
    setExplainData(null)
    void api.liveForget(id).then(() => refreshDevices())
  }

  const rows = useMemo(() => {
    if (!detail || !featuresMeta) return []
    const pop = baseline?.population_mean ?? {}
    return featuresMeta.features
      .filter((f) => !HIDDEN_FEATURES.has(f.name))
      .filter((f) => !(isPhone && PHONE_ONLY_HIDDEN.has(f.name)))
      .map((f) => {
        const relabel = isPhone ? PHONE_RELABEL[f.name] : undefined
        return {
          ...f,
          label: relabel?.label ?? f.label,
          category: relabel?.category ?? f.category,
          observed: detail.features[f.name] ?? 0,
          base: pop[f.name] ?? 0,
        }
      })
      .sort((a, b) => b.observed - a.observed)
  }, [detail, featuresMeta, baseline, isPhone])

  if (devicesData === null && devicesError) {
    return <ErrorState message={devicesError.message} onRetry={refreshDevices} />
  }
  if (loading) return <Loading label="Looking for connected devices…" tall />

  return (
    <div className="stack">
      <p className="note">
        Real-time telemetry from devices you actually connect — not the CERT/synthetic
        training data used everywhere else in this app. Scored by the same trained model, live.
      </p>

      {devices.length === 0 ? (
        <Card title="Live devices" subtitle="Connect a real device to start scoring it">
          <Empty title="No device connected yet">
            Run the desktop agent, or open the check-in page on your phone — both start
            reporting within a few seconds.
          </Empty>
          <div className="stack" style={{ gap: 12 }}>
            <div>
              <div className="tiny text-muted" style={{ marginBottom: 4 }}>On this PC, in a new terminal:</div>
              <code className="code-block">cd backend &amp;&amp; .venv\Scripts\python live_agent\agent.py</code>
            </div>
            <div>
              <div className="tiny text-muted" style={{ marginBottom: 4 }}>
                On your phone, on the same Wi-Fi as this PC:
              </div>
              <code className="code-block">http://&lt;this-PC-LAN-IP&gt;:8000/live/checkin</code>
            </div>
          </div>
        </Card>
      ) : (
        <>
          <div className="device-grid">
            {devices.map((d) => (
              <DeviceCard key={d.device_id} device={d} active={d.device_id === selected}
                onSelect={() => setSelected(d.device_id)} />
            ))}
          </div>

          {detail && (
            <>
              <div className="grid split-wide">
                <Card title={detail.device_name}
                  subtitle={`${KIND_LABEL[detail.kind]} · ${detail.online ? 'online now' : `last seen ${timestamp(detail.last_seen)}`}`}
                  actions={
                    <button className="btn btn-ghost btn-sm" onClick={forget}>
                      <Trash2 size={13} aria-hidden /> Forget device
                    </button>
                  }>
                  <LiveTrend points={detail.history} threshold={detail.threshold} />
                  {detail.history.length < 2 && (
                    <p className="tiny text-muted" style={{ marginTop: 8 }}>
                      Score history will chart here after a couple more check-ins.
                    </p>
                  )}
                </Card>

                <Card title="This device vs. trained baseline"
                  subtitle={`${rows.length} signal${rows.length === 1 ? '' : 's'} that apply to this device`}>
                  <div className="signal-list">
                    {rows.map((r) => (
                      <div className="signal" key={r.name}>
                        <div className="signal-top">
                          <span className="signal-name">{r.label}</span>
                          <span className="tiny text-muted">{r.category}</span>
                        </div>
                        <div className="signal-bars">
                          <div className="signal-bar">
                            <span className="signal-key">This device</span>
                            <Meter value={r.observed > 0 ? 1 : 0} tone="accent" />
                            <span className="tnum signal-num">{amount(r.observed)}</span>
                          </div>
                          <div className="signal-bar">
                            <span className="signal-key">Trained baseline</span>
                            <Meter value={r.observed > 0 ? Math.min(1, r.base / r.observed) : 0} tone="low" />
                            <span className="tnum signal-num">{amount(r.base)}</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                  <p className="tiny text-muted" style={{ marginTop: 10 }}>
                    A device only reports what its own sensors observe — a zero here can mean
                    "none observed today" or "not collected by this device."
                    {!baseline && ' Baseline comparison needs the pipeline to have run at least once.'}
                    {isPhone && ' "Apps opened" and "Suspicious app opens" reuse the same model slots ' +
                      'as web activity — the closest honest equivalent available without root — so the ' +
                      'trained-baseline number is a rough scale reference, not a literal comparison.'}
                  </p>
                </Card>
              </div>

              <Card title="Explain this score"
                subtitle="Fresh dual SHAP/LIME attribution for this device's current snapshot"
                actions={
                  <button className="btn btn-primary btn-sm" onClick={runExplain} disabled={explaining}>
                    <Sparkles size={13} aria-hidden /> {explaining ? 'Explaining…' : 'Explain this score'}
                  </button>
                }>
                {explainError && <p className="text-muted small">{explainError}</p>}
                {!explainData && !explainError && (
                  <AllClear title="No explanation computed yet">
                    Click "Explain this score" to see which signals are driving it.
                  </AllClear>
                )}
                {explainData && (
                  <div>
                    <p className="case-narrative">{explainData.narrative}</p>
                    <div className="table-wrap">
                      <table className="data compact">
                        <thead>
                          <tr>
                            <th>Signal</th>
                            <th className="num">Observed</th>
                            <th>Effect</th>
                            <th>Why it matters</th>
                          </tr>
                        </thead>
                        <tbody>
                          {visibleDrivers.map((dr) => (
                            <tr key={dr.feature}>
                              <td className="bold">{dr.label}</td>
                              <td className="num">{dr.observed_value === null ? '—' : amount(dr.observed_value)}</td>
                              <td className="small">
                                {dr.direction}
                                {dr.corroborated && (
                                  <span className="badge badge-good badge-sm" style={{ marginLeft: 6 }}>
                                    corroborated
                                  </span>
                                )}
                              </td>
                              <td className="small text-sec">{dr.forensic_meaning}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <p className="tiny text-muted" style={{ marginTop: 10 }}>
                      Cross-method agreement {pct(explainData.agreement.score)} ({explainData.agreement.verdict}).
                    </p>
                  </div>
                )}
              </Card>
            </>
          )}
        </>
      )}
    </div>
  )
}
