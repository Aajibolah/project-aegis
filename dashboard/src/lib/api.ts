export type Tier = "clean" | "shadow_quarantine" | "transport_wrap" | "lockdown"
export type Mode = "dry_run" | "enforce"
export type IncidentStatus = "observed" | "alert" | "contained" | "failed" | "released"

export interface Warmup {
  learned: number
  needed: number
}

export interface Status {
  version: string
  platform: string
  machine_id: string
  mode: Mode
  simulated: boolean
  sensors: string[]
  uptime_secs: number
  events_total: number
  events_dropped: number
  open_incidents: number
  warmup: { filesystem: Warmup; network: Warmup }
}

export interface Incident {
  id: string
  process: { pid: number; start_time: number }
  binary: string
  tier: Tier
  status: IncidentStatus
  score: number
  opened_at: number
  updated_at: number
  log: string[]
}

export interface Process {
  pid: number
  binary: string
  score: number
  streak: number
  tier: Tier
  events: number
  last_seen_ms: number
}

export interface EventRecord {
  seq: number
  timestamp_ms: number
  pid: number
  binary: string
  kind: string
  target: string
  scores: { trees: number; variance: number; composite: number; warming_up: boolean }
  risky: boolean
  streak: number
  tier: Tier
  fast_path: boolean
  incident: string | null
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

export async function request<T>(token: string, path: string, body?: unknown, method = "GET"): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok) throw new ApiError(response.status, data?.error ?? `Request failed (${response.status})`)
  return data as T
}
