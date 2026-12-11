import { AnimatePresence, motion } from 'framer-motion'
import {
  Bell, FileText, FlaskConical, LayoutDashboard, Menu, Moon, Radio, ScanSearch, ShieldAlert,
  ShieldCheck, Sun, X,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { api, usePolling } from '../lib/api'
import { AlertsContext } from '../lib/alerts'
import { int, SEVERITY_TONE } from '../lib/format'
import type { Alert } from '../lib/types'

const NAV = [
  { to: '/', icon: LayoutDashboard, label: 'Dashboard', end: true, sub: 'At a glance' },
  { to: '/live', icon: Radio, label: 'Live', sub: 'Real-time device test' },
  { to: '/simulate', icon: FlaskConical, label: 'Simulate', sub: 'What-if sandbox' },
  { to: '/detection', icon: ScanSearch, label: 'Detection', badge: 'alerts',
    sub: 'Accounts and status' },
  { to: '/user-risk', icon: ShieldAlert, label: 'User Risk', badge: 'todo',
    sub: 'Protect an account' },
  { to: '/report', icon: FileText, label: 'Report', sub: 'History and cases' },
] as const

const TITLES: Record<string, string> = {
  '/': 'Dashboard',
  '/live': 'Live',
  '/simulate': 'Simulate',
  '/detection': 'Detection',
  '/user-risk': 'User Risk',
  '/report': 'Report',
}

type Theme = 'light' | 'dark'

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem('forexai-theme') as Theme | null
    if (saved) return saved
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  })
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    localStorage.setItem('forexai-theme', theme)
  }, [theme])
  return [theme, () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))]
}

/** Alerts already surfaced as a toast — so a refresh doesn't re-announce them. */
function loadSeen(): Set<string> {
  try {
    return new Set(JSON.parse(sessionStorage.getItem('forexai-seen') ?? '[]') as string[])
  } catch {
    return new Set()
  }
}

export default function Layout() {
  const location = useLocation()
  const navigate = useNavigate()
  const [theme, toggleTheme] = useTheme()
  const [navOpen, setNavOpen] = useState(false)
  const [bellOpen, setBellOpen] = useState(false)
  const [toast, setToast] = useState<{ lead: Alert; extra: number } | null>(null)
  const seen = useRef(loadSeen())
  const bellRef = useRef<HTMLDivElement>(null)

  const { data: health } = usePolling(() => api.health().catch(() => null), 20000)
  const { data: feed, refresh } = usePolling(() => api.alerts().catch(() => null), 15000)

  const counts = feed?.counts
  const pending = useMemo(
    () => (feed?.alerts ?? []).filter((a) => !a.acknowledged || a.actions_outstanding > 0),
    [feed],
  )

  /* Announce what is new — one notification, however many arrived together, so
     a burst of detections never buries the page it is reporting on. */
  useEffect(() => {
    if (!feed) return
    const fresh = feed.alerts
      .filter((a) => !a.acknowledged && a.actions_outstanding > 0 && !seen.current.has(a.alert_id))
    if (!fresh.length) return
    fresh.forEach((a) => seen.current.add(a.alert_id))
    sessionStorage.setItem('forexai-seen', JSON.stringify([...seen.current]))
    setToast({ lead: fresh[0], extra: fresh.length - 1 })
  }, [feed])

  const dismissToast = useCallback(() => setToast(null), [])

  useEffect(() => {
    if (!toast) return
    const timer = setTimeout(() => setToast(null), 14000)
    return () => clearTimeout(timer)
  }, [toast])

  useEffect(() => { setNavOpen(false); setBellOpen(false) }, [location.pathname])

  /* Dismiss the notification panel on an outside click. */
  useEffect(() => {
    if (!bellOpen) return
    const onDown = (e: MouseEvent) => {
      if (!bellRef.current?.contains(e.target as Node)) setBellOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    return () => document.removeEventListener('mousedown', onDown)
  }, [bellOpen])

  const badges: Record<string, number | undefined> = {
    alerts: counts?.total || undefined,
    todo: counts?.unprotected || undefined,
  }

  const title = TITLES[location.pathname]
    ?? (location.pathname.startsWith('/user-risk') ? 'User Risk' : 'ForeXAI')

  const goProtect = (user: string) => {
    dismissToast()
    setBellOpen(false)
    navigate(`/user-risk/${user}`)
  }

  return (
    <AlertsContext.Provider value={{ feed, refresh }}>
      <div className="app">
        <aside className={`sidebar${navOpen ? ' open' : ''}`}>
          <div className="brand">
            <span className="brand-mark"><ShieldCheck size={17} strokeWidth={2.4} aria-hidden /></span>
            <span className="brand-text">
              <span className="brand-name">ForeXAI</span>
              <span className="brand-sub">Insider threat monitor</span>
            </span>
            <button className="btn btn-ghost btn-icon" style={{ marginLeft: 'auto' }}
              onClick={() => setNavOpen(false)} aria-label="Close navigation" data-mobile-only>
              <X size={16} aria-hidden />
            </button>
          </div>

          <nav className="nav">
            {NAV.map((item) => (
              <NavLink key={item.to} to={item.to} end={'end' in item ? item.end : false}
                className={({ isActive }: { isActive: boolean }) => `nav-item${isActive ? ' active' : ''}`}>
                <item.icon size={17} strokeWidth={2} aria-hidden />
                <span className="nav-text">
                  <span className="nav-label">{item.label}</span>
                  <span className="nav-sub">{item.sub}</span>
                </span>
                {'badge' in item && badges[item.badge] !== undefined && (
                  <span className="nav-count">{int(badges[item.badge]!)}</span>
                )}
              </NavLink>
            ))}
          </nav>

          <div className="sidebar-foot">
            <span className="row" style={{ gap: 7 }}>
              <span className="dot" style={{
                background: health ? 'var(--status-good)' : 'var(--status-critical)',
              }} aria-hidden />
              {health ? 'Monitoring active' : 'Backend offline'}
            </span>
          </div>
        </aside>

        <div className="main">
          <header className="topbar">
            <button className="btn btn-ghost btn-icon" onClick={() => setNavOpen((o) => !o)}
              aria-label="Toggle navigation" data-mobile-only>
              <Menu size={18} aria-hidden />
            </button>
            <div className="topbar-title">{title}</div>

            <div className="topbar-actions">
              <div className="bell-wrap" ref={bellRef}>
                <button className={`btn btn-ghost btn-icon${pending.length ? ' has-alerts' : ''}`}
                  onClick={() => setBellOpen((o) => !o)}
                  aria-label={`Notifications: ${pending.length} needing action`}>
                  <Bell size={17} aria-hidden />
                  {pending.length > 0 && (
                    <span className="bell-badge">{pending.length > 99 ? '99+' : pending.length}</span>
                  )}
                </button>

                <AnimatePresence>
                  {bellOpen && (
                    <motion.div className="panel"
                      initial={{ opacity: 0, y: -6, scale: 0.98 }}
                      animate={{ opacity: 1, y: 0, scale: 1 }}
                      exit={{ opacity: 0, y: -6, scale: 0.98 }}
                      transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}>
                      <div className="panel-head">
                        <span>Notifications</span>
                        <span className="text-muted small">{pending.length} need action</span>
                      </div>
                      <div className="panel-body">
                        {pending.length === 0 && (
                          <div className="panel-empty">
                            <ShieldCheck size={18} aria-hidden />
                            No account needs action right now.
                          </div>
                        )}
                        {pending.slice(0, 6).map((a) => (
                          <button key={a.alert_id} className="panel-item"
                            onClick={() => goProtect(a.user)}>
                            <span className={`panel-dot tone-${SEVERITY_TONE[a.severity]}`} aria-hidden />
                            <span className="panel-item-text">
                              <span className="panel-item-title">{a.user}</span>
                              <span className="panel-item-sub">{a.headline}</span>
                              <span className="panel-item-meta">
                                {a.actions_outstanding} protection{a.actions_outstanding === 1 ? '' : 's'} to apply
                              </span>
                            </span>
                          </button>
                        ))}
                      </div>
                      {pending.length > 0 && (
                        <button className="panel-foot" onClick={() => { setBellOpen(false); navigate('/user-risk') }}>
                          Review all accounts at risk
                        </button>
                      )}
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>

              <button className="btn btn-ghost btn-icon" onClick={toggleTheme}
                aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>
                {theme === 'dark' ? <Sun size={17} aria-hidden /> : <Moon size={17} aria-hidden />}
              </button>
            </div>
          </header>

          <main className="content">
            <motion.div className="content-inner" key={location.pathname}
              initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}>
              <Outlet />
            </motion.div>
          </main>
        </div>

        {/* Detection notification — always carries the action it wants taken. */}
        <div className="toast-host">
          <AnimatePresence>
            {toast && (
              <motion.div className={`toast tone-${SEVERITY_TONE[toast.lead.severity]}`}
                role="status"
                initial={{ opacity: 0, x: 24, scale: 0.98 }}
                animate={{ opacity: 1, x: 0, scale: 1 }}
                exit={{ opacity: 0, x: 24, scale: 0.98 }}
                transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}>
                <span className="toast-icon"><ShieldAlert size={16} aria-hidden /></span>
                <div className="toast-body">
                  <div className="toast-title">
                    {toast.extra > 0
                      ? `${toast.extra + 1} accounts need protective action`
                      : `Threat detected — ${toast.lead.user}`}
                  </div>
                  <p className="toast-text">
                    {toast.lead.headline}
                    {toast.extra > 0 && ` And ${int(toast.extra)} more.`}
                  </p>
                  {toast.lead.next_action && (
                    <p className="toast-next">Next step: {toast.lead.next_action.title}</p>
                  )}
                  <div className="row" style={{ gap: 8, marginTop: 9 }}>
                    <button className="btn btn-primary btn-sm"
                      onClick={() => (toast.extra > 0
                        ? (dismissToast(), navigate('/user-risk'))
                        : goProtect(toast.lead.user))}>
                      {toast.extra > 0 ? 'Review accounts' : 'Take action'}
                    </button>
                    <button className="btn btn-ghost btn-sm" onClick={dismissToast}>Later</button>
                  </div>
                </div>
                <button className="btn btn-ghost btn-icon toast-close"
                  onClick={dismissToast} aria-label="Dismiss notification">
                  <X size={14} aria-hidden />
                </button>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </div>
    </AlertsContext.Provider>
  )
}
