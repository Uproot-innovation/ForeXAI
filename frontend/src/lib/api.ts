import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  AlertFeed, FeaturesResponse, ForensicReport, Health, History, LiveBaseline, LiveDeviceDetail,
  LiveDevicesResponse, LiveExplainResponse, RosterPage, ScoreResponse, Status, Summary, UserRisk,
} from './types'

/** Thrown for any non-2xx response; `status` lets callers detect "not run yet". */
export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }

  /** 409 = artifacts missing, i.e. the pipeline has never been run. */
  get needsPipeline() { return this.status === 409 }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, {
      ...init,
      headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    })
  } catch {
    throw new ApiError(0, 'Cannot reach the ForeXAI API. Is the backend running on port 8000?')
  }
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      detail = body?.detail ?? detail
    } catch { /* keep statusText */ }
    throw new ApiError(res.status, typeof detail === 'string' ? detail : JSON.stringify(detail))
  }
  return res.json() as Promise<T>
}

const post = <T,>(path: string, body?: unknown) =>
  request<T>(path, { method: 'POST', body: body === undefined ? '{}' : JSON.stringify(body) })

export const api = {
  health: () => request<Health>('/api/health'),
  summary: () => request<Summary>('/api/summary'),
  alerts: () => request<AlertFeed>('/api/alerts'),
  history: (limit = 300) => request<History>(`/api/history?limit=${limit}`),
  report: () => request<ForensicReport>('/api/report'),
  risk: (user: string) => request<UserRisk>(`/api/risk/${encodeURIComponent(user)}`),
  features: () => request<FeaturesResponse>('/api/features'),

  roster: (q: { q?: string; status?: Status | ''; limit?: number } = {}) => {
    const p = new URLSearchParams()
    Object.entries(q).forEach(([k, v]) => {
      if (v !== undefined && v !== '') p.set(k, String(v))
    })
    return request<RosterPage>(`/api/roster?${p}`)
  },

  setProtection: (user: string, actionId: string, applied: boolean) =>
    post<{ user: string; applied: Record<string, { at: string }> }>(
      `/api/protections/${encodeURIComponent(user)}/${actionId}`, { applied }),

  acknowledge: (user: string, note = '') =>
    post<{ user: string }>(`/api/alerts/${encodeURIComponent(user)}/acknowledge`, { note }),

  resetProtections: () => post<{ reset: boolean }>('/api/protections/reset'),

  reportDownloadUrl: '/api/report/download',

  /* Live device telemetry — real desktop/phone agents reporting in real time. */
  liveDevices: () => request<LiveDevicesResponse>('/api/live/devices'),
  liveDevice: (id: string) => request<LiveDeviceDetail>(`/api/live/devices/${encodeURIComponent(id)}`),
  liveExplain: (id: string) =>
    post<LiveExplainResponse>(`/api/live/devices/${encodeURIComponent(id)}/explain`),
  liveForget: (id: string) => request<{ device_id: string; forgotten: boolean }>(
    `/api/live/devices/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  liveBaseline: () => request<LiveBaseline>('/api/live/baseline'),

  /* What-if sandbox — score a hypothetical feature vector, not a real device. */
  score: (features: Record<string, number>) =>
    post<ScoreResponse>('/api/score', { features, explain: true }),
}

/* -------------------------------------------------------------------------- */
/* Hooks                                                                       */
/* -------------------------------------------------------------------------- */

export interface AsyncState<T> {
  data: T | null
  error: ApiError | null
  loading: boolean
  /** True while re-fetching with data already on screen — hold the old render. */
  refetching: boolean
  reload: () => void
}

/** Fetch once (plus on `deps` change), exposing loading/refetching separately. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = []): AsyncState<T> {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<ApiError | null>(null)
  const [loading, setLoading] = useState(true)
  const [refetching, setRefetching] = useState(false)
  const [nonce, setNonce] = useState(0)
  const alive = useRef(true)
  const hasData = useRef(false)
  const fnRef = useRef(fn)
  fnRef.current = fn

  useEffect(() => {
    alive.current = true
    if (hasData.current) setRefetching(true)
    else setLoading(true)

    fnRef.current()
      .then((d) => {
        if (!alive.current) return
        setData(d)
        setError(null)
        hasData.current = true
      })
      .catch((e) => {
        if (!alive.current) return
        setError(e instanceof ApiError ? e : new ApiError(0, String(e)))
      })
      .finally(() => {
        if (!alive.current) return
        setLoading(false)
        setRefetching(false)
      })

    return () => { alive.current = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce])

  const reload = useCallback(() => setNonce((n) => n + 1), [])
  return { data, error, loading, refetching, reload }
}

/** Poll an endpoint on an interval. Used for the live alert badge. */
export function usePolling<T>(fn: () => Promise<T>, intervalMs: number) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<ApiError | null>(null)
  const fnRef = useRef(fn)
  const inFlight = useRef(false)
  const alive = useRef(true)
  fnRef.current = fn

  const tick = useCallback(async () => {
    if (inFlight.current) return
    inFlight.current = true
    try {
      const next = await fnRef.current()
      if (alive.current) {
        setData(next)
        setError(null)
      }
    } catch (e) {
      if (alive.current) {
        setError(e instanceof ApiError ? e : new ApiError(0, String(e)))
      }
    } finally {
      inFlight.current = false
    }
  }, [])

  useEffect(() => {
    alive.current = true
    void tick()
    const id = setInterval(() => { void tick() }, intervalMs)
    return () => {
      alive.current = false
      clearInterval(id)
    }
  }, [intervalMs, tick])

  return { data, error, refresh: tick }
}
