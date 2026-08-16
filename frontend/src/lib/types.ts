/* Shared types mirroring the ForeXAI API payloads. */

export type RiskBand = 'critical' | 'high' | 'medium' | 'low'
export type Status = 'action_required' | 'elevated' | 'watch' | 'normal'
export type Severity = 'critical' | 'high' | 'medium'
export type Priority = 'immediate' | 'high' | 'routine'

export interface StatusMeta {
  label: string
  tone: RiskBand
  meaning: string
}

export interface Signal {
  feature: string
  label: string
  category: string
  observed: number
  baseline: number
  /** null when the population baseline is zero — i.e. behaviour nobody else shows. */
  ratio: number | null
  plain: string
  forensic: string
}

export interface Action {
  id: string
  title: string
  detail: string
  category: string
  priority: Priority
  because: string[]
  applied: boolean
  applied_at: string | null
}

export interface RosterEntry {
  user: string
  status: Status
  status_label: string
  risk_band: RiskBand
  max_probability: number
  mean_probability: number
  active_days: number
  days_flagged: number
  peak_day: string
  first_flagged: string | null
  last_flagged: string | null
  true_insider: boolean
  scenario: string
  signals: Signal[]
  headline: string
  protections_applied: number
  acknowledged: boolean
}

export interface RosterPage {
  threshold: number
  generated_at: string
  total_users: number
  matched: number
  offset: number
  limit: number
  status_counts: Record<Status, number>
  status_meta: Record<Status, StatusMeta>
  items: RosterEntry[]
}

export interface Alert {
  alert_id: string
  user: string
  severity: Severity
  status: Status
  status_label: string
  headline: string
  risk_band: RiskBand
  peak_probability: number
  days_flagged: number
  first_seen: string
  last_seen: string
  peak_day: string
  scenario: string
  confirmed: boolean
  signals: Signal[]
  actions: Action[]
  actions_total: number
  actions_outstanding: number
  next_action: Action | null
  acknowledged: boolean
  acknowledged_at: string | null
  protected: boolean
}

export interface AlertCounts {
  total: number
  critical: number
  high: number
  medium: number
  unacknowledged: number
  unprotected: number
}

export interface AlertFeed {
  generated_at: string
  threshold: number
  counts: AlertCounts
  alerts: Alert[]
}

export interface TimelinePoint {
  day: string
  user_days: number
  flagged: number
  true_insider_days: number
  max_probability: number
  mean_probability: number
}

export interface Summary {
  generated_at: string
  threshold: number
  monitoring: {
    users: number
    user_days: number
    flagged_user_days: number
    date_start: string
    date_end: string
    source: 'cert' | 'synthetic'
  }
  status_counts: Record<Status, number>
  status_meta: Record<Status, StatusMeta>
  alerts: { counts: AlertCounts; top: Alert[] }
  detection_quality: { precision: number; recall: number; roc_auc: number; f1: number }
  timeline: TimelinePoint[]
  risk_bands: Record<RiskBand, number>
  confirmed_insiders: number
  protections_applied: number
  report_available: boolean
}

export interface UserRisk {
  threshold: number
  population_mean: Record<string, number>
  user: RosterEntry & {
    status_meaning: string
    flagged_days: { day: string; probability: number; risk_band: RiskBand }[]
    trend: { day: string; probability: number }[]
  }
  actions: Action[]
  actions_outstanding: number
  protection_score: number
  acknowledged: boolean
  acknowledged_at: string | null
}

export type EventType = 'detection' | 'acknowledgement' | 'protection'

export interface HistoryEvent {
  id: string
  type: EventType
  at: string
  at_full?: string
  user: string
  severity: string
  title: string
  detail: string
  probability?: number
}

export interface History {
  generated_at: string
  total: number
  counts: Record<EventType, number>
  events: HistoryEvent[]
}

export interface Health {
  status: string
  version: string
  server_time: string
  pipeline_running: boolean
  real_cert_data_present: boolean
  artifacts: Record<string, boolean>
  last_error: string | null
}

/* -------------------------------------------------------------------------- */
/* Forensic report — the evidence appendix shown on the Report page            */
/* -------------------------------------------------------------------------- */
export interface ForensicCase {
  case_id: string
  instance_id: string
  subject_user: string
  activity_date: string
  prediction_confidence: number
  risk_band: RiskBand
  ground_truth_label: number
  ground_truth_scenario: string
  verdict_statement: string
  narrative: string
  evidence: {
    feature: string
    label: string
    category: string
    observed_value: number | null
    direction: string
    corroborated_by_both_methods: boolean
    forensic_meaning: string
  }[]
  chain_of_custody: {
    evidence_sha256: string
    data_source: string
    generated_at: string
  }
}

export interface ForensicReport {
  report_id: string
  title: string
  generated_at: string
  summary: {
    cases_documented: number
    critical_cases: number
    confirmed_by_ground_truth: number
    mean_cross_method_agreement: number
    corroborated_evidence_items: number
    scenarios_observed: string[]
  }
  admissibility_note: string
  cases: ForensicCase[]
}

/* -------------------------------------------------------------------------- */
/* Feature contract — /api/features                                           */
/* -------------------------------------------------------------------------- */
export interface FeatureMeta {
  name: string
  index: number
  label: string
  category: string
  forensic: string
}

export interface FeaturesResponse {
  count: number
  features: FeatureMeta[]
  business_hours: { start: number; end: number }
  sensitive_extensions: string[]
  suspicious_domains: string[]
}

/* -------------------------------------------------------------------------- */
/* Live device telemetry — real desktop/phone agents, not the offline dataset */
/* -------------------------------------------------------------------------- */
export type DeviceKind = 'desktop' | 'phone' | 'other'

export interface LiveDevice {
  device_id: string
  device_name: string
  kind: DeviceKind
  first_seen: string
  last_seen: string
  day: string
  features: Record<string, number>
  probability: number
  risk_band: RiskBand
  online: boolean
  threshold: number
}

export interface LiveDevicesResponse {
  devices: LiveDevice[]
}

export interface LiveDeviceDetail extends LiveDevice {
  history: { at: string; probability: number }[]
}

export interface LiveBaseline {
  population_mean: Record<string, number>
  threshold: number
}

export interface LiveDriver {
  feature: string
  label: string
  category: string
  forensic_meaning: string
  observed_value: number | null
  shap_value: number
  lime_weight: number
  shap_rank: number
  lime_rank: number
  direction: string
  corroborated: boolean
  combined_magnitude: number
}

export interface LiveExplainResponse {
  device_id: string
  device_name: string
  risk_band: RiskBand
  prediction: number
  shap: { base_value: number; prediction: number; sum_check: number; values: Record<string, number> }
  lime: {
    intercept: number
    local_r2: number
    local_prediction: number
    units: string
    values: Record<string, number>
    conditions: { condition: string; readable: string; weight: number }[]
  }
  agreement: {
    score: number
    verdict: string
    interpretation: string
    top_k: number
    top_k_overlap: number
    sign_agreement: number
    rank_correlation: number
    shared_features: string[]
    shap_only: string[]
    lime_only: string[]
  }
  drivers: LiveDriver[]
  narrative: string
}

/* -------------------------------------------------------------------------- */
/* What-if sandbox — /api/score, a hypothetical feature vector, not a device  */
/* -------------------------------------------------------------------------- */
export interface ScoreResponse {
  probability: number
  risk_band: RiskBand
  threshold: number
  would_escalate: boolean
  features: Record<string, number>
  shap?: LiveExplainResponse['shap']
  lime?: LiveExplainResponse['lime']
  agreement?: LiveExplainResponse['agreement']
  drivers?: LiveDriver[]
  narrative?: string
}
