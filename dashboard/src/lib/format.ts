import type { IncidentStatus, Tier } from "./api"

export const tiers: Record<Tier, { label: string; text: string; bg: string }> = {
  clean: { label: "Clean", text: "text-signal", bg: "bg-signal" },
  alert: { label: "Alert", text: "text-tier1", bg: "bg-tier1" },
  network_block: { label: "Network block", text: "text-tier2", bg: "bg-tier2" },
  suspend: { label: "Suspend", text: "text-tier3", bg: "bg-tier3" },
}

export const statusText: Record<IncidentStatus, string> = {
  observed: "Dry run: nothing changed",
  alert: "Alert only",
  contained: "Contained",
  failed: "Containment failed",
  released: "Released",
}

export const baseName = (path: string) => path.split(/[\\/]/).filter(Boolean).pop() ?? path

export const clock = (ms: number) => new Date(ms).toLocaleTimeString([], { hour12: false })

export function duration(secs: number) {
  const h = Math.floor(secs / 3600)
  const m = Math.floor((secs % 3600) / 60)
  return h ? `${h}h ${m}m` : m ? `${m}m ${secs % 60}s` : `${secs}s`
}

/** Reads `#token=…` from a dashboard link. */
export function tokenFromHash(hash: string): string | null {
  return new URLSearchParams(hash.replace(/^#/, "")).get("token")?.trim() || null
}

/** Accepts the JSON printed by `aegisd sign-unlock`. */
export function parseUnlockToken(text: string, incidentId: string, tool = "sign-unlock"): { payload: string; signature: string } {
  let token: { payload?: unknown; signature?: unknown }
  let payload: { incident_id?: unknown }
  try {
    token = JSON.parse(text)
    payload = JSON.parse(token.payload as string)
  } catch {
    throw new Error(`That is not an Aegis token. Paste the whole line printed by ${tool}.`)
  }
  if (typeof token.signature !== "string") throw new Error("The token has no signature.")
  if (payload.incident_id !== incidentId) throw new Error(`This token is for ${String(payload.incident_id)}, not ${incidentId}.`)
  return { payload: token.payload as string, signature: token.signature }
}

export function signCommand(incidentId: string, machineId: string) {
  return `aegisd sign-unlock --key operator.key --incident-id ${incidentId} --machine-id ${machineId}`
}

export function signExemptCommand(incidentId: string, machineId: string) {
  return `aegisd sign-exempt --key operator.key --incident-id ${incidentId} --machine-id ${machineId}`
}
