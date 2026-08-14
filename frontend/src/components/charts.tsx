import {
  Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import type { ReactNode } from 'react'
import { CHART, dec, int, shortDate } from '../lib/format'
import type { Status, TimelinePoint } from '../lib/types'
import { STATUS_COLOR, STATUS_LABEL, STATUS_ORDER } from '../lib/format'

/* Axis/grid chrome is recessive everywhere: hairline, solid, one step off surface. */
const AXIS = {
  stroke: CHART.axis,
  tick: { fill: CHART.muted, fontSize: 11 },
  tickLine: false,
} as const

const GRID = <CartesianGrid stroke={CHART.grid} strokeWidth={1} vertical={false} />

interface TipRow { color?: string; label: ReactNode; value: ReactNode }

function Tip({ title, rows }: { title?: ReactNode; rows: TipRow[] }) {
  return (
    <div className="chart-tooltip">
      {title && <div className="chart-tooltip-title">{title}</div>}
      {rows.map((r, i) => (
        <div className="chart-tooltip-row" key={i}>
          <span className="k">
            {r.color && <span className="legend-key" style={{ background: r.color }} aria-hidden />}
            {r.label}
          </span>
          <span className="v">{r.value}</span>
        </div>
      ))}
    </div>
  )
}

type TipProps = { active?: boolean; payload?: any[]; label?: any }

/* -------------------------------------------------------------------------- */
/* Detection activity over the monitored window                                */
/* -------------------------------------------------------------------------- */
export function ActivityChart({ data, height = 200 }: {
  data: TimelinePoint[]
  height?: number
}) {
  const Content = ({ active, payload, label }: TipProps) => {
    if (!active || !payload?.length) return null
    const d = payload[0].payload as TimelinePoint
    return (
      <Tip title={label} rows={[
        { color: 'var(--series-1)', label: 'Accounts flagged', value: int(d.flagged) },
        { label: 'Accounts active', value: int(d.user_days) },
        { label: 'Peak threat score', value: dec(d.max_probability, 3) },
      ]} />
    )
  }
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -20 }}>
        <defs>
          <linearGradient id="flagFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--series-1)" stopOpacity={0.22} />
            <stop offset="100%" stopColor="var(--series-1)" stopOpacity={0.01} />
          </linearGradient>
        </defs>
        {GRID}
        <XAxis dataKey="day" {...AXIS} tickFormatter={shortDate} minTickGap={44} />
        <YAxis {...AXIS} allowDecimals={false} width={38} />
        <Tooltip content={<Content />} cursor={{ stroke: CHART.axis, strokeWidth: 1 }} />
        <Area type="monotone" dataKey="flagged" stroke="var(--series-1)" strokeWidth={2}
          fill="url(#flagFill)" dot={false}
          activeDot={{ r: 4, strokeWidth: 2, stroke: CHART.surface }} />
      </AreaChart>
    </ResponsiveContainer>
  )
}

/* -------------------------------------------------------------------------- */
/* One account's threat score over time                                        */
/* -------------------------------------------------------------------------- */
export function UserTrend({ days, threshold, height = 170 }: {
  days: { day: string; probability: number }[]
  threshold: number
  height?: number
}) {
  const Content = ({ active, payload, label }: TipProps) => {
    if (!active || !payload?.length) return null
    const d = payload[0].payload
    return <Tip title={label} rows={[
      { color: 'var(--series-1)', label: 'Threat score', value: dec(d.probability, 3) },
      { label: 'Status', value: d.probability >= threshold ? 'Flagged' : 'Within baseline' },
    ]} />
  }
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={days} margin={{ top: 8, right: 8, bottom: 0, left: -22 }}>
        <defs>
          <linearGradient id="userFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--series-1)" stopOpacity={0.2} />
            <stop offset="100%" stopColor="var(--series-1)" stopOpacity={0.01} />
          </linearGradient>
        </defs>
        {GRID}
        <XAxis dataKey="day" {...AXIS} tickFormatter={shortDate} minTickGap={44} />
        <YAxis {...AXIS} domain={[0, 1]} width={34} tickFormatter={(v: number) => dec(v, 1)} />
        <Tooltip content={<Content />} cursor={{ stroke: CHART.axis, strokeWidth: 1 }} />
        <ReferenceLine y={threshold} stroke={CHART.axis} strokeWidth={1} strokeDasharray="3 3"
          label={{ value: 'alert line', position: 'insideTopRight', fill: CHART.muted, fontSize: 10 }} />
        <Area type="monotone" dataKey="probability" stroke="var(--series-1)" strokeWidth={2}
          fill="url(#userFill)" dot={false}
          activeDot={{ r: 4, strokeWidth: 2, stroke: CHART.surface }} />
      </AreaChart>
    </ResponsiveContainer>
  )
}

/* -------------------------------------------------------------------------- */
/* Status mix — one bar, four reserved status tokens, always with a legend     */
/* -------------------------------------------------------------------------- */
export function StatusBar({ counts, onSelect }: {
  counts: Record<Status, number>
  onSelect?: (s: Status) => void
}) {
  const total = STATUS_ORDER.reduce((s, k) => s + (counts[k] ?? 0), 0) || 1
  return (
    <div>
      <div className="status-bar">
        {STATUS_ORDER.map((s) => {
          const n = counts[s] ?? 0
          if (!n) return null
          return (
            <button key={s} className="status-seg" onClick={() => onSelect?.(s)}
              style={{ width: `${(n / total) * 100}%`, background: STATUS_COLOR[s] }}
              title={`${STATUS_LABEL[s]}: ${int(n)} accounts`}
              aria-label={`${STATUS_LABEL[s]}: ${int(n)} accounts`} />
          )
        })}
      </div>
      <div className="legend" style={{ marginTop: 12 }}>
        {STATUS_ORDER.map((s) => (
          <button key={s} className="legend-item legend-btn" onClick={() => onSelect?.(s)}>
            <span className="legend-key" style={{ background: STATUS_COLOR[s] }} aria-hidden />
            {STATUS_LABEL[s]}
            <span className="legend-val">{int(counts[s] ?? 0)}</span>
          </button>
        ))}
      </div>
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* Live device score over time — intraday, unlike UserTrend's daily grain      */
/* -------------------------------------------------------------------------- */
function hhmm(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

export function LiveTrend({ points, threshold, height = 170 }: {
  points: { at: string; probability: number }[]
  threshold: number
  height?: number
}) {
  const Content = ({ active, payload }: TipProps) => {
    if (!active || !payload?.length) return null
    const d = payload[0].payload as { at: string; probability: number }
    return <Tip title={hhmm(d.at)} rows={[
      { color: 'var(--series-1)', label: 'Threat score', value: dec(d.probability, 3) },
      { label: 'Status', value: d.probability >= threshold ? 'Would escalate' : 'Within baseline' },
    ]} />
  }
  if (points.length < 2) return null
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={points} margin={{ top: 8, right: 8, bottom: 0, left: -22 }}>
        <defs>
          <linearGradient id="liveFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--series-1)" stopOpacity={0.2} />
            <stop offset="100%" stopColor="var(--series-1)" stopOpacity={0.01} />
          </linearGradient>
        </defs>
        {GRID}
        <XAxis dataKey="at" {...AXIS} tickFormatter={hhmm} minTickGap={44} />
        <YAxis {...AXIS} domain={[0, 1]} width={34} tickFormatter={(v: number) => dec(v, 1)} />
        <Tooltip content={<Content />} cursor={{ stroke: CHART.axis, strokeWidth: 1 }} />
        <ReferenceLine y={threshold} stroke={CHART.axis} strokeWidth={1} strokeDasharray="3 3"
          label={{ value: 'alert line', position: 'insideTopRight', fill: CHART.muted, fontSize: 10 }} />
        <Area type="monotone" dataKey="probability" stroke="var(--series-1)" strokeWidth={2}
          fill="url(#liveFill)" dot={false}
          activeDot={{ r: 4, strokeWidth: 2, stroke: CHART.surface }} />
      </AreaChart>
    </ResponsiveContainer>
  )
}

/* -------------------------------------------------------------------------- */
/* Sparkline — inline trend for a roster row                                   */
/* -------------------------------------------------------------------------- */
export function Sparkline({ values, tone = 'var(--series-1)', width = 72, height = 22 }: {
  values: number[]
  tone?: string
  width?: number
  height?: number
}) {
  if (values.length < 2) return null
  const max = Math.max(...values, 0.001)
  const step = width / (values.length - 1)
  const d = values
    .map((v, i) => `${i === 0 ? 'M' : 'L'}${(i * step).toFixed(1)},${(height - (v / max) * (height - 2) - 1).toFixed(1)}`)
    .join(' ')
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden
      style={{ display: 'block', overflow: 'visible' }}>
      <path d={d} fill="none" stroke={tone} strokeWidth={1.5}
        strokeLinecap="round" strokeLinejoin="round" opacity={0.9} />
    </svg>
  )
}
