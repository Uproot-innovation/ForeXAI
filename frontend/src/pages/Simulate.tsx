import { useEffect, useMemo, useRef, useState } from 'react'
import { RotateCcw } from 'lucide-react'
import { Badge, Card, Loading, Meter } from '../components/ui'
import { api, useAsync } from '../lib/api'
import { amount, dec, pct } from '../lib/format'
import type { FeatureMeta, ScoreResponse } from '../lib/types'

// Real rows pulled straight from the trained dataset's own labeled malicious
// cases (backend/artifacts/user_days.csv) — not invented numbers. "Typical
// day" is filled in at runtime from the population mean.
const PRESETS: { label: string; hint: string; values: Record<string, number> }[] = [
  { label: 'Typical day', hint: 'The population average — everyone, every day', values: {} },
  {
    label: 'Mild insider',
    hint: 'A real flagged "disgruntled" day from the training data — scored 96.3%',
    values: {
      logon_count: 3, after_hours_logon_count: 1, weekend_logon_count: 3, distinct_pcs_used: 1,
      file_event_count: 5, sensitive_file_count: 5, http_request_count: 57, suspicious_site_visits: 3,
      email_sent_count: 7, external_email_count: 1, email_attachment_mb: 0.2955646514892578,
    },
  },
  {
    label: 'Severe insider',
    hint: 'A real flagged "ip-theft-email" day from the training data — scored 100%',
    values: {
      logon_count: 4, after_hours_logon_count: 2, weekend_logon_count: 4, distinct_pcs_used: 3,
      device_connect_count: 1, file_event_count: 33, file_to_removable_count: 1, sensitive_file_count: 30,
      http_request_count: 46, email_sent_count: 4, external_email_count: 2, email_attachment_mb: 18.58441925048828,
    },
  },
]

function zeroed(features: FeatureMeta[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const f of features) out[f.name] = 0
  return out
}

export default function Simulate() {
  const { data: featuresMeta, loading } = useAsync(() => api.features(), [])
  const { data: baseline } = useAsync(() => api.liveBaseline().catch(() => null), [])
  const [values, setValues] = useState<Record<string, number>>({})
  const [result, setResult] = useState<ScoreResponse | null>(null)
  const [scoring, setScoring] = useState(false)
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const scoreSequence = useRef(0)

  // Seed to all-zero once the feature contract has loaded.
  useEffect(() => {
    if (featuresMeta && Object.keys(values).length === 0) setValues(zeroed(featuresMeta.features))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [featuresMeta])

  // Debounced score — fires ~350ms after the last edit, not on every keystroke.
  useEffect(() => {
    if (!featuresMeta || Object.keys(values).length === 0) return
    if (debounceRef.current) clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(() => {
      const sequence = ++scoreSequence.current
      setScoring(true)
      api.score(values)
        .then((next) => {
          if (sequence === scoreSequence.current) setResult(next)
        })
        .catch(() => {
          // Keep the previous successful result visible while a later edit is pending.
        })
        .finally(() => {
          if (sequence === scoreSequence.current) setScoring(false)
        })
    }, 350)
    return () => { if (debounceRef.current) clearTimeout(debounceRef.current) }
  }, [values, featuresMeta])

  const applyPreset = (preset: (typeof PRESETS)[number]) => {
    if (!featuresMeta) return
    const source = preset.label === 'Typical day' && baseline ? baseline.population_mean : preset.values
    const next = zeroed(featuresMeta.features)
    for (const [k, v] of Object.entries(source)) {
      if (k in next) next[k] = Math.round(v * 100) / 100
    }
    setValues(next)
  }

  const reset = () => featuresMeta && setValues(zeroed(featuresMeta.features))

  const grouped = useMemo(() => {
    if (!featuresMeta) return [] as [string, FeatureMeta[]][]
    const byCategory = new Map<string, FeatureMeta[]>()
    for (const f of featuresMeta.features) {
      if (!byCategory.has(f.category)) byCategory.set(f.category, [])
      byCategory.get(f.category)!.push(f)
    }
    return [...byCategory.entries()]
  }, [featuresMeta])

  if (loading || !featuresMeta) return <Loading label="Loading the feature contract…" tall />

  return (
    <div className="stack">
      <p className="note">
        A hypothetical scenario, not a real device — type values or pick a preset below, and the
        model scores it exactly the way it scores everything else. This is how to see the model's
        full range on demand, rather than waiting for a connected device to happen to do something
        dramatic.
      </p>

      <Card title="Scenario" subtitle="The same 14-signal contract the model was trained on"
        actions={
          <button className="btn btn-ghost btn-sm" onClick={reset}>
            <RotateCcw size={13} aria-hidden /> Reset
          </button>
        }>
        <div className="row" style={{ gap: 8, marginBottom: 18, flexWrap: 'wrap' }}>
          {PRESETS.map((p) => (
            <button key={p.label} className="btn btn-sm" title={p.hint} onClick={() => applyPreset(p)}>
              {p.label}
            </button>
          ))}
        </div>

        {grouped.map(([category, feats]) => (
          <div key={category} style={{ marginBottom: 18 }}>
            <div className="tiny text-muted"
              style={{ marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              {category}
            </div>
            <div className="grid grid-2">
              {feats.map((f) => (
                <label key={f.name} className="sim-field">
                  <span className="sim-field-label">{f.label}</span>
                  <input type="number" min={0} step={f.name === 'email_attachment_mb' ? 0.1 : 1}
                    value={values[f.name] ?? 0}
                    onChange={(e) => {
                      const n = Math.max(0, Number(e.target.value) || 0)
                      setValues((v) => ({ ...v, [f.name]: n }))
                    }} />
                </label>
              ))}
            </div>
          </div>
        ))}
      </Card>

      {result && (
        <div className="grid split-narrow">
          <Card title="Score">
            <div className="tnum" style={{ fontSize: 42, fontWeight: 800, letterSpacing: '-0.01em' }}>
              {dec(result.probability, 3)}
            </div>
            <Meter value={result.probability} tone={result.risk_band} />
            <div className="row" style={{ gap: 8, marginTop: 10 }}>
              <Badge tone={result.risk_band}>
                {result.risk_band.charAt(0).toUpperCase() + result.risk_band.slice(1)}
              </Badge>
              {result.would_escalate && <Badge tone="critical">Would escalate</Badge>}
            </div>
            <p className="tiny text-muted" style={{ marginTop: 10 }}>
              Alert threshold {dec(result.threshold, 3)}{scoring ? ' · scoring…' : ''}
            </p>
          </Card>

          <Card title="Why" subtitle="Fresh dual SHAP/LIME attribution for this exact scenario">
            {result.narrative && <p className="case-narrative">{result.narrative}</p>}
            {result.drivers && result.drivers.length > 0 && (
              <div className="table-wrap">
                <table className="data compact">
                  <thead>
                    <tr><th>Signal</th><th className="num">Value</th><th>Effect</th></tr>
                  </thead>
                  <tbody>
                    {result.drivers.slice(0, 8).map((dr) => (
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
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {result.agreement && (
              <p className="tiny text-muted" style={{ marginTop: 10 }}>
                Cross-method agreement {pct(result.agreement.score)} ({result.agreement.verdict}).
              </p>
            )}
          </Card>
        </div>
      )}
    </div>
  )
}
