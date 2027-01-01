/**
 * Geometry and timing for the animation under the hero. Everything is a pure
 * function of time, so a paused or reduced-motion view is just one fixed frame.
 * The rules shown match the daemon: low scores teach the baseline, and only the
 * third anomalous event from a process brings a response.
 */
import { STREAK_TO_CONTAIN, type Tier } from "./engine"

export type Point = readonly [number, number]
export type Tone = "raw" | Tier

export const SOURCES = ["files", "programs", "network", "DNS", "logins", "commands"]
export const EXITS = ["pass", "alert", "block", "freeze"]

/** Seconds between incidents, between one process's events, and between ordinary events. */
const INCIDENT_EVERY = 11
const INCIDENT_GAP = 1.1
const CLEAN_EVERY = 0.5
const HOLD = 4.5
const FADE = 0.5

/** A moment with a frozen program in view: the opening frame, and the still one. */
export const START = 35.5

const STRANDS = [-26, 0, 26]
const SAMPLES = 24

interface Route {
  d: string
  points: Point[]
  /** Distance travelled at each sampled point. */
  at: number[]
  length: number
  score: number
  decide: number
  gate: number
}

type Cubic = [Point, Point, Point, Point]

export interface Flow {
  vertical: boolean
  width: number
  height: number
  speed: number
  nodes: Record<"watch" | "learn" | "score" | "decide", Point>
  sourceLabels: Point[]
  gates: Point[]
  lines: { sources: string[]; strands: string[]; exits: string[]; learn: string }
  /** routes[source][strand][exit]; exit 4 is the way back to the baseline. */
  routes: Route[][][]
}

const BACK = 4

const toPath = (cs: Cubic[]) => `M${cs[0][0].join(" ")}` + cs.map(([, a, b, c]) => `C${a.join(" ")} ${b.join(" ")} ${c.join(" ")}`).join("")

function measure(cs: Cubic[], marks: { score: number; decide: number; gate: number }): Route {
  const points: Point[] = [cs[0][0]]
  const at = [0]
  for (const [a, b, c, d] of cs) {
    for (let i = 1; i <= SAMPLES; i++) {
      const t = i / SAMPLES
      const u = 1 - t
      const mix = (k: 0 | 1) => u * u * u * a[k] + 3 * u * u * t * b[k] + 3 * u * t * t * c[k] + t * t * t * d[k]
      const p: Point = [mix(0), mix(1)]
      const last = points[points.length - 1]
      at.push(at[at.length - 1] + Math.hypot(p[0] - last[0], p[1] - last[1]))
      points.push(p)
    }
  }
  const mark = (curves: number) => at[curves * SAMPLES]
  return { d: toPath(cs), points, at, length: at[at.length - 1], score: mark(marks.score), decide: mark(marks.decide), gate: mark(marks.gate) }
}

export function buildFlow(vertical: boolean): Flow {
  // m runs along the flow, c across it. The tall layout swaps the two axes.
  const m = vertical
    ? { start: 26, bend: 40, watch: 120, learn: 215, score: 310, decide: 405, fan: 480, gate: 510, end: 640 }
    : { start: -420, bend: 70, watch: 230, learn: 420, score: 610, decide: 800, fan: 960, gate: 1020, end: 1620 }
  const mid = 180
  const back = vertical ? -20 : 385
  const sources = [40, 96, 152, 208, 264, 320]
  const exits = [60, 140, 220, 300]
  const pt = (along: number, across: number): Point => (vertical ? [across, along] : [along, across])
  const curve = (m1: number, c1: number, m2: number, c2: number): Cubic => {
    const half = (m1 + m2) / 2
    return [pt(m1, c1), pt(half, c1), pt(half, c2), pt(m2, c2)]
  }

  const source = sources.map((c) => [curve(m.start, c, m.bend, c), curve(m.bend, c, m.watch, mid)])
  const between = (a: number, b: number, offset: number) => [curve(a, mid, (a + b) / 2, mid + offset), curve((a + b) / 2, mid + offset, b, mid)]
  const strand = STRANDS.map((o) => [...between(m.watch, m.learn, o), ...between(m.learn, m.score, -o), ...between(m.score, m.decide, o)])
  const exit = exits.map((c, i) => [
    curve(m.decide, mid, m.fan, c),
    curve(m.fan, c, m.gate, c),
    // Blocked and frozen lines stop at their gate.
    ...(i < 2 ? [curve(m.gate, c, m.end, c)] : []),
  ])
  const learn: Cubic[] = [[pt(m.decide, mid), pt(m.decide, back), pt(m.learn, back), pt(m.learn, mid)]]

  return {
    vertical,
    width: vertical ? 360 : 1200,
    height: vertical ? 610 : 360,
    speed: vertical ? 75 : 150,
    nodes: { watch: pt(m.watch, mid), learn: pt(m.learn, mid), score: pt(m.score, mid), decide: pt(m.decide, mid) },
    sourceLabels: sources.map((c) => (vertical ? [c, 14] : [36, c - 8])),
    gates: exits.map((c) => pt(m.gate, c)),
    lines: { sources: source.map(toPath), strands: strand.map(toPath), exits: exit.map(toPath), learn: toPath(learn) },
    routes: source.map((s) =>
      strand.map((st) =>
        [...exit, learn].map((e, i) => measure([...s, ...st, ...e], { score: 6, decide: 8, gate: i === BACK ? 9 : 10 })),
      ),
    ),
  }
}

export function pointAt(route: Route, distance: number): Point {
  const s = Math.min(Math.max(distance, 0), route.length)
  let lo = 0
  let hi = route.at.length - 1
  while (hi - lo > 1) {
    const half = (lo + hi) >> 1
    if (route.at[half] <= s) lo = half
    else hi = half
  }
  const k = (s - route.at[lo]) / (route.at[hi] - route.at[lo] || 1)
  const [a, b] = [route.points[lo], route.points[hi]]
  return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k]
}

export interface Dot {
  head: Point
  tail: Point
  tone: Tone
  opacity: number
}

export interface Snapshot {
  dots: Dot[]
  /** Anomalous events counted so far for the process in view, 0 to 3. */
  streak: number
  /** Tone of the event scored most recently. */
  scored: Tier
  /** The response in force, or 0. */
  response: Tier
}

const clamp01 = (n: number) => Math.min(1, Math.max(0, n))
/** Small repeatable scatter, so ordinary events do not look like a pattern. */
const scatter = (i: number, salt: number, size: number) => {
  const x = Math.sin(i * 12.9898 + salt * 78.233) * 43758.5453
  return Math.floor((x - Math.floor(x)) * size)
}

export function snapshot(flow: Flow, time: number): Snapshot {
  const dots: Dot[] = []
  let scored: Tier = 0
  let scoredAge = Infinity

  const add = (route: Route, age: number, tier: Tier, hold: number) => {
    const s = age * flow.speed
    const end = route.length / flow.speed
    const sinceScore = age - route.score / flow.speed
    if (sinceScore >= 0 && sinceScore < scoredAge) {
      scoredAge = sinceScore
      scored = tier
    }
    if (age < 0 || age > end + hold + FADE) return
    dots.push({
      head: pointAt(route, s),
      tail: pointAt(route, Math.min(s, route.length) - (s >= route.length ? 0 : 16)),
      tone: s < route.score ? "raw" : tier,
      opacity: clamp01(age / FADE) * clamp01((end + hold + FADE - age) / FADE),
    })
  }

  const longest = (flow.routes[0][0][0].length / flow.speed) * 1.2 + HOLD
  for (let i = Math.floor(time / CLEAN_EVERY); i * CLEAN_EVERY > time - longest; i--) {
    const exit = scatter(i, 3, 5) < 2 ? BACK : 0
    add(flow.routes[scatter(i, 1, SOURCES.length)][scatter(i, 2, 3)][exit], time - i * CLEAN_EVERY, 0, 0)
  }

  let streak = 0
  let response: Tier = 0
  for (let n = Math.floor(time / INCIDENT_EVERY); n * INCIDENT_EVERY > time - longest - INCIDENT_EVERY; n--) {
    const tier = ((((n % 3) + 3) % 3) + 1) as Tier
    const lane = flow.routes[scatter(n, 5, SOURCES.length)][scatter(n, 6, 3)]
    for (let k = 0; k < STREAK_TO_CONTAIN; k++) {
      const last = k === STREAK_TO_CONTAIN - 1
      const route = lane[last ? tier : 0]
      const age = time - n * INCIDENT_EVERY - k * INCIDENT_GAP
      const held = last && tier > 1
      add(route, age, last ? tier : 1, held ? HOLD : 0)
      const sinceDecide = age - route.decide / flow.speed
      // The count belongs to one process, so it clears before the next one arrives.
      if (sinceDecide >= 0 && sinceDecide < 8 - k * INCIDENT_GAP) streak = Math.max(streak, k + 1)
      const sinceGate = age - route.gate / flow.speed
      if (last && sinceGate >= 0 && sinceGate < (held ? HOLD : 2)) response = tier
    }
  }
  return { dots, streak, scored, response }
}
