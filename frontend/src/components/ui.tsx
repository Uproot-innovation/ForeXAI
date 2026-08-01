import { motion } from 'framer-motion'
import { AlertTriangle, Check, Inbox, Loader2, ShieldAlert, ShieldCheck, Eye, Shield } from 'lucide-react'
import type { ReactNode } from 'react'
import { PRIORITY_LABEL, SEVERITY_LABEL, SEVERITY_TONE, STATUS_LABEL, STATUS_TONE } from '../lib/format'
import type { Priority, RiskBand, Severity, Status } from '../lib/types'

/* -------------------------------------------------------------------------- */
/* Card                                                                        */
/* -------------------------------------------------------------------------- */
export function Card({ title, subtitle, actions, children, flush, className = '', style }: {
  title?: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
  children: ReactNode
  flush?: boolean
  className?: string
  style?: React.CSSProperties
}) {
  return (
    <section className={`card ${className}`} style={style}>
      {(title || actions) && (
        <header className="card-head">
          <div className="card-head-text">
            {title && <h2 className="card-title">{title}</h2>}
            {subtitle && <p className="card-sub">{subtitle}</p>}
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      <div className={`card-body${flush ? ' flush' : ''}`}>{children}</div>
    </section>
  )
}

/* -------------------------------------------------------------------------- */
/* Stat tile                                                                   */
/* -------------------------------------------------------------------------- */
export function Stat({ label, value, foot, icon, tone, delay = 0 }: {
  label: ReactNode
  value: ReactNode
  foot?: ReactNode
  icon?: ReactNode
  tone?: RiskBand
  delay?: number
}) {
  return (
    <motion.div
      className={`stat${tone ? ` stat-${tone}` : ''}`}
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.34, delay, ease: [0.22, 1, 0.36, 1] }}
    >
      <span className="stat-label">{icon}{label}</span>
      <span className="stat-value">{value}</span>
      {foot && <span className="stat-foot">{foot}</span>}
    </motion.div>
  )
}

/* -------------------------------------------------------------------------- */
/* Status & severity badges — colour always paired with an icon + label        */
/* -------------------------------------------------------------------------- */
const STATUS_ICON: Record<Status, typeof Shield> = {
  action_required: ShieldAlert,
  elevated: AlertTriangle,
  watch: Eye,
  normal: ShieldCheck,
}

export function StatusBadge({ status, size = 'md' }: { status: Status; size?: 'sm' | 'md' }) {
  const Icon = STATUS_ICON[status]
  return (
    <span className={`badge badge-${STATUS_TONE[status]}${size === 'sm' ? ' badge-sm' : ''}`}>
      <Icon size={size === 'sm' ? 11 : 12} strokeWidth={2.4} aria-hidden />
      {STATUS_LABEL[status]}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`badge badge-${SEVERITY_TONE[severity]}`}>
      <span className="dot" style={{ background: 'currentColor', width: 6, height: 6 }} aria-hidden />
      {SEVERITY_LABEL[severity]}
    </span>
  )
}

export function PriorityBadge({ priority }: { priority: Priority }) {
  const tone = priority === 'immediate' ? 'critical' : priority === 'high' ? 'medium' : 'neutral'
  return <span className={`badge badge-${tone} badge-sm`}>{PRIORITY_LABEL[priority]}</span>
}

export function Badge({ tone = 'neutral', children }: {
  tone?: 'neutral' | 'accent' | 'good' | RiskBand
  children: ReactNode
}) {
  return <span className={`badge badge-${tone}`}>{children}</span>
}

export function Chip({ k, v }: { k: ReactNode; v: ReactNode }) {
  return <span className="chip"><span className="chip-key">{k}</span><span className="chip-val">{v}</span></span>
}

/* -------------------------------------------------------------------------- */
/* Meter — proportional fill carrying a status tone                            */
/* -------------------------------------------------------------------------- */
export function Meter({ value, tone = 'accent', width }: {
  value: number
  tone?: RiskBand | 'accent'
  width?: number
}) {
  return (
    <div className="meter" style={width ? { width } : undefined} role="presentation">
      <div className={`meter-fill ${tone}`}
        style={{ width: `${Math.max(0, Math.min(1, value)) * 100}%` }} />
    </div>
  )
}

/* -------------------------------------------------------------------------- */
/* States                                                                      */
/* -------------------------------------------------------------------------- */
export function Loading({ label = 'Loading…', tall }: { label?: string; tall?: boolean }) {
  return (
    <div className="empty" style={tall ? { padding: '76px 24px' } : undefined}>
      <Loader2 size={22} className="spin" aria-hidden />
      <p>{label}</p>
    </div>
  )
}

export function Empty({ icon, title, children, action }: {
  icon?: ReactNode
  title: string
  children?: ReactNode
  action?: ReactNode
}) {
  return (
    <div className="empty">
      <div className="empty-icon">{icon ?? <Inbox size={22} aria-hidden />}</div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  )
}

export function AllClear({ title = 'Nothing needs attention', children }: {
  title?: string
  children?: ReactNode
}) {
  return (
    <div className="empty">
      <div className="empty-icon good"><Check size={22} aria-hidden /></div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  const missing = /run the pipeline|not available yet|missing/i.test(message)
  return (
    <Empty
      icon={<AlertTriangle size={22} aria-hidden />}
      title={missing ? 'No monitoring data yet' : 'Something went wrong'}
      action={onRetry && <button className="btn" onClick={onRetry}>Retry</button>}
    >
      {message}
    </Empty>
  )
}

/* -------------------------------------------------------------------------- */
/* Segmented control                                                           */
/* -------------------------------------------------------------------------- */
export function Segmented<T extends string>({ value, options, onChange }: {
  value: T
  options: { value: T; label: ReactNode; count?: number }[]
  onChange: (v: T) => void
}) {
  return (
    <div className="segmented" role="group">
      {options.map((o) => (
        <button key={o.value} className={value === o.value ? 'active' : ''}
          aria-pressed={value === o.value} onClick={() => onChange(o.value)}>
          {o.label}
          {o.count !== undefined && <span className="seg-count">{o.count}</span>}
        </button>
      ))}
    </div>
  )
}
