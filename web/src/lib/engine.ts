/**
 * Decision logic used by the landing page walkthrough. Scores are illustrative
 * inputs; the thresholds and streak rules follow the Aegis design.
 */
export const BENIGN_BELOW = 0.35
export const ANOMALY_FROM = 0.5
export const STREAK_TO_CONTAIN = 3

export type Tier = 0 | 1 | 2 | 3

export function tierFor(score: number): Tier {
  if (score >= 0.9) return 3
  if (score >= 0.75) return 2
  if (score >= ANOMALY_FROM) return 1
  return 0
}

export interface ProcessState {
  streak: number
  tier: Tier
}

export type Outcome = "learn" | "observe" | "count" | "contain" | "escalate" | "hold"

export interface Decision {
  state: ProcessState
  score: number
  /** True when the process already had a cached policy as the event arrived. */
  fastPath: boolean
  outcome: Outcome
}

export function decide(prev: ProcessState, hst: number, welford: number): Decision {
  const score = Math.max(hst, welford)
  const fastPath = prev.tier > 0
  let streak = prev.streak
  if (score < BENIGN_BELOW) streak = 0
  else if (score >= ANOMALY_FROM) streak += 1

  let tier = prev.tier
  if (streak >= STREAK_TO_CONTAIN && score >= ANOMALY_FROM) {
    // Containment only ratchets up; releasing it takes a signed unlock.
    tier = Math.max(prev.tier, tierFor(score)) as Tier
  }

  let outcome: Outcome
  if (tier > prev.tier) outcome = prev.tier === 0 ? "contain" : "escalate"
  else if (fastPath) outcome = "hold"
  else if (score < BENIGN_BELOW) outcome = "learn"
  else if (score >= ANOMALY_FROM) outcome = "count"
  else outcome = "observe"

  return { state: { streak, tier }, score, fastPath, outcome }
}
