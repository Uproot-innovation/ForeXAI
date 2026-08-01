import type { Priority, RiskBand, Severity, Status } from './types'

/** Compact figure for stat tiles: 1,284 / 12.9K / 4.2M. */
export function compact(n: number | null | undefined, digits = 1): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  const abs = Math.abs(n)
  if (abs >= 1_000_000) return `${(n / 1_000_000).toFixed(digits)}M`
  if (abs >= 10_000) return `${(n / 1_000).toFixed(digits)}K`
  return n.toLocaleString('en-US', { maximumFractionDigits: 0 })
}

export function int(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  return Math.round(n).toLocaleString('en-US')
}

export function pct(n: number | null | undefined, digits = 0): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  return `${(n * 100).toFixed(digits)}%`
}

export function dec(n: number | null | undefined, digits = 3): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  return n.toFixed(digits)
}

/** Feature values: integers stay integers, fractions get 1dp. */
export function amount(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  if (Number.isInteger(n)) return n.toLocaleString('en-US')
  return n.toLocaleString('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 })
}

/** "12×" — how far above the population a signal sits. */
export function times(ratio: number | null): string {
  if (ratio === null) return 'unique to this account'
  if (ratio >= 100) return '100×+ normal'
  return `${ratio >= 10 ? Math.round(ratio) : ratio.toFixed(1)}× normal`
}

export function shortDate(iso: string): string {
  const d = new Date(`${iso}T00:00:00`)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
}

export function longDate(iso: string): string {
  const d = new Date(`${iso}T00:00:00`)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' })
}

export function timestamp(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('en-US', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  })
}

/* -------------------------------------------------------------------------- */
/* Status vocabulary — mirrors advisory.STATUS_META on the backend             */
/* -------------------------------------------------------------------------- */
export const STATUS_ORDER: Status[] = ['action_required', 'elevated', 'watch', 'normal']

export const STATUS_LABEL: Record<Status, string> = {
  action_required: 'Action required',
  elevated: 'Elevated',
  watch: 'Watch',
  normal: 'Normal',
}

/** Status tokens — reserved for state, never reused as a series colour. */
export const STATUS_TONE: Record<Status, RiskBand> = {
  action_required: 'critical',
  elevated: 'high',
  watch: 'medium',
  normal: 'low',
}

export const STATUS_COLOR: Record<Status, string> = {
  action_required: 'var(--status-critical)',
  elevated: 'var(--status-serious)',
  watch: 'var(--status-warning)',
  normal: 'var(--status-good)',
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
}

export const SEVERITY_TONE: Record<Severity, RiskBand> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
}

export const PRIORITY_LABEL: Record<Priority, string> = {
  immediate: 'Do now',
  high: 'Soon',
  routine: 'Follow-up',
}

export const SCENARIO_LABEL: Record<string, string> = {
  'exfil-removable': 'Data exfiltration via removable media',
  'disgruntled': 'Disgruntled employee / sabotage',
  'ip-theft-email': 'IP theft via external email',
}

export function scenarioLabel(s: string): string {
  return SCENARIO_LABEL[s] ?? (s || 'Unclassified')
}

export const CHART = {
  grid: 'var(--gridline)',
  axis: 'var(--baseline)',
  muted: 'var(--text-muted)',
  surface: 'var(--surface-1)',
} as const

export function downloadJson(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}
