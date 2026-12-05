import { Cpu, Database, GitBranch, Pause, Play, Radar, RotateCcw, ShieldAlert, SkipForward, Waypoints } from "lucide-react"
import { useEffect, useMemo, useState } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ANOMALY_FROM, BENIGN_BELOW, STREAK_TO_CONTAIN, type Tier } from "@/lib/engine"
import { useInView, useReducedMotion } from "@/lib/hooks"
import { runScenario, scenarios, type Frame } from "@/lib/scenarios"
import { cn } from "@/lib/utils"

const stages = [
  { name: "Kernel sensor", hint: "Traps the syscall", icon: Cpu },
  { name: "Policy cache", hint: "Known process?", icon: Database },
  { name: "Features", hint: "8-value vector", icon: Waypoints },
  { name: "Detectors", hint: "Trees + variance", icon: Radar },
  { name: "Policy engine", hint: "Streak and tier", icon: GitBranch },
  { name: "Enforcement", hint: "Graduated response", icon: ShieldAlert },
]
const LAST = stages.length - 1

/** A process with a cached policy skips analysis and goes straight to enforcement. */
const routeFor = (f: Frame) => (f.fastPath ? [0, 1, LAST] : [0, 1, 2, 3, 4, LAST])

const tierText: Record<Tier, { name: string; color: string }> = {
  0: { name: "Clean", color: "text-signal" },
  1: { name: "Tier 1: shadow quarantine", color: "text-tier1" },
  2: { name: "Tier 2: transport wrap", color: "text-tier2" },
  3: { name: "Tier 3: lockdown", color: "text-tier3" },
}
const tierBg = ["bg-signal", "bg-tier1", "bg-tier2", "bg-tier3"]

function narrate(f: Frame, stage: number): string {
  const s = f.score.toFixed(2)
  switch (stage) {
    case 0:
      return `The sensor catches ${f.event.syscall}: the process ${f.event.detail}.`
    case 1:
      return f.fastPath
        ? "Cache hit. This process already has a policy, so it applies inline without waiting for analysis."
        : "Cache miss. No policy for this process yet, so the event goes on to analysis."
    case 2:
      return "The event becomes eight normalized numbers, such as entropy, operation rate and burst ratio."
    case 3:
      return `Two detectors score it, and the higher score wins: ${s}.`
    case 4:
      if (f.score < BENIGN_BELOW) return `${s} is benign. The streak resets and the baseline learns from it.`
      if (f.score < ANOMALY_FROM) return `${s} is in the observation band. Nothing is learned and the streak holds.`
      return `${s} is anomalous. Streak ${Math.min(f.state.streak, STREAK_TO_CONTAIN)} of ${STREAK_TO_CONTAIN}.`
    default:
      if (f.outcome === "contain") return `Containment starts. ${tierText[f.state.tier].name} is written to the policy cache.`
      if (f.outcome === "escalate") return `Escalated to ${tierText[f.state.tier].name}.`
      if (f.fastPath) return `${tierText[f.state.tier].name} applies to this call.`
      return "The syscall proceeds untouched."
  }
}

function Meter({ label, value, shown, strong }: { label: string; value: number; shown: boolean; strong?: boolean }) {
  const v = shown ? value : 0
  const color = v >= 0.9 ? "bg-tier3" : v >= 0.75 ? "bg-tier2" : v >= ANOMALY_FROM ? "bg-tier1" : "bg-signal"
  return (
    <div>
      <div className="mb-1.5 flex justify-between text-xs">
        <span className={strong ? "font-medium" : "text-muted-foreground"}>{label}</span>
        <span className="font-mono tabular-nums">{shown ? value.toFixed(2) : "–"}</span>
      </div>
      <div className="relative h-1.5 overflow-hidden rounded-full bg-muted">
        <div className={cn("travel h-full origin-left transition-[transform,background-color] duration-500 ease-out", color)} style={{ transform: `scaleX(${v})` }} />
        {[BENIGN_BELOW, ANOMALY_FROM, 0.75, 0.9].map((t) => (
          <span key={t} className="absolute inset-y-0 w-px bg-background" style={{ left: `${t * 100}%` }} />
        ))}
      </div>
    </div>
  )
}

export function Workflow() {
  const [scenarioId, setScenarioId] = useState(scenarios[0].id)
  const scenario = scenarios.find((s) => s.id === scenarioId)!
  const frames = useMemo(() => runScenario(scenario), [scenario])
  const [pos, setPos] = useState({ event: 0, step: 0 })
  const reduced = useReducedMotion()
  const [wantsPlay, setWantsPlay] = useState<boolean | null>(null)
  const playing = wantsPlay ?? !reduced
  const [ref, inView] = useInView<HTMLDivElement>()

  const frame = frames[pos.event]
  const route = routeFor(frame)
  const stage = route[pos.step]
  const atEventEnd = pos.step === route.length - 1
  const done = atEventEnd && pos.event === frames.length - 1

  const advance = () =>
    setPos((p) => {
      if (p.step < routeFor(frames[p.event]).length - 1) return { ...p, step: p.step + 1 }
      if (p.event < frames.length - 1) return { event: p.event + 1, step: 0 }
      return p
    })

  useEffect(() => {
    if (!playing || !inView || done) return
    const id = window.setTimeout(advance, atEventEnd ? 2200 : 1300)
    return () => window.clearTimeout(id)
  }, [playing, inView, done, atEventEnd, pos, frames])

  const restart = () => setPos({ event: 0, step: 0 })
  const select = (id: string) => {
    setScenarioId(id)
    restart()
  }
  const toggle = () => {
    if (done) {
      restart()
      setWantsPlay(true)
    } else setWantsPlay(!playing)
  }
  const stepOnce = () => {
    setWantsPlay(false)
    advance()
  }

  const scored = !frame.fastPath && stage >= 3
  const before = pos.event > 0 ? frames[pos.event - 1].state : { streak: 0, tier: 0 as Tier }
  const streak = stage >= 4 ? frame.state.streak : before.streak
  const tier = stage === LAST ? frame.state.tier : before.tier
  const log = frames
    .slice(0, pos.event + (stage === LAST ? 1 : 0))
    .map((f, i) => ({ f, i }))
    .reverse()

  return (
    <div ref={ref}>
      <Tabs value={scenarioId} onValueChange={select}>
        <TabsList className="grid h-auto! w-full grid-cols-2 sm:flex sm:w-fit">
          {scenarios.map((s) => (
            <TabsTrigger key={s.id} value={s.id} className="h-8 px-3">
              {s.label}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>

      <Card className="mt-4 gap-0 overflow-hidden py-0">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-4">
          <div>
            <p className="font-mono text-sm">
              {scenario.process} <span className="text-muted-foreground">pid {scenario.pid}</span>
            </p>
            <p className="mt-0.5 text-sm text-muted-foreground">{scenario.summary}</p>
          </div>
          <div className="flex gap-1.5">
            <Button size="sm" variant="secondary" className="w-24" onClick={toggle}>
              {done ? <RotateCcw /> : playing ? <Pause /> : <Play />}
              {done ? "Replay" : playing ? "Pause" : "Play"}
            </Button>
            <Button size="icon-sm" variant="outline" aria-label="Next step" disabled={done} onClick={stepOnce}>
              <SkipForward />
            </Button>
            <Button size="icon-sm" variant="outline" aria-label="Restart" onClick={restart}>
              <RotateCcw />
            </Button>
          </div>
        </div>

        <div className="px-5 pt-5 pb-5">
          <div className="mb-3 flex items-center justify-between">
            <span className="font-mono text-xs text-muted-foreground">
              event {pos.event + 1}/{frames.length}
            </span>
            <Badge key={String(frame.fastPath)} variant="outline" className={cn("swap font-mono", frame.fastPath && "border-tier2/50 text-tier2")}>
              {frame.fastPath ? "fast path: inline" : "slow path: analysis"}
            </Badge>
          </div>

          {/* Rail with the travelling event (wide screens). Moves with transform only. */}
          <div className="relative mb-3 hidden h-3 lg:block" aria-hidden>
            <div className="absolute inset-x-[8.33%] top-1/2 h-px bg-input" />
            <div className="travel absolute inset-0 transition-transform duration-700 ease-in-out" style={{ transform: `translateX(${((stage + 0.5) / stages.length) * 100}%)` }}>
              <span className={cn("absolute top-0 -left-1.5 size-3 rounded-full ring-4 ring-card transition-colors duration-300", tierBg[tier])} />
            </div>
          </div>

          <ol className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
            {stages.map((s, i) => {
              const active = i === stage
              const skipped = !route.includes(i)
              return (
                <li
                  key={s.name}
                  aria-current={active ? "step" : undefined}
                  className={cn(
                    "rounded-lg border p-3 transition-[opacity,translate,border-color,background-color] duration-300 ease-out",
                    active ? "border-signal/60 bg-accent motion-safe:-translate-y-0.5" : "bg-background/40",
                    !skipped && i < stage && "border-input",
                    skipped && "opacity-35",
                  )}
                >
                  <s.icon className={cn("size-4 transition-colors duration-300", active ? "text-signal" : "text-muted-foreground")} />
                  <p className="mt-2 text-sm font-medium">{s.name}</p>
                  <p className="text-xs text-muted-foreground">{skipped ? "Skipped" : s.hint}</p>
                </li>
              )
            })}
          </ol>

          <div className="mt-4 min-h-16 rounded-lg bg-muted/50 px-4 py-3 text-sm sm:min-h-12" aria-live={playing ? "off" : "polite"}>
            <p key={`${scenarioId}-${pos.event}-${pos.step}`} className="swap">
              {narrate(frame, stage)}
            </p>
          </div>
        </div>

        <div className="grid border-t md:grid-cols-2">
          <div className="space-y-4 border-b p-5 md:border-r md:border-b-0">
            <Meter label="Half-space trees" value={frame.event.hst} shown={scored} />
            <Meter label="Welford variance" value={frame.event.welford} shown={scored} />
            <Meter label="Composite (highest)" value={frame.score} shown={scored} strong />
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex items-center gap-2" role="img" aria-label={`Streak ${Math.min(streak, STREAK_TO_CONTAIN)} of ${STREAK_TO_CONTAIN}`}>
                <span className="text-xs text-muted-foreground">Streak</span>
                {Array.from({ length: STREAK_TO_CONTAIN }, (_, i) => (
                  <span key={i} className="relative size-2.5 rounded-full bg-muted">
                    <span className={cn("absolute inset-0 rounded-full bg-tier1 transition-[opacity,scale] duration-300 ease-out", streak > i ? "scale-100 opacity-100" : "scale-50 opacity-0")} />
                  </span>
                ))}
              </div>
              <span key={tier} className={cn("swap text-sm font-medium", tierText[tier].color)}>
                {tierText[tier].name}
              </span>
            </div>
          </div>
          <div className="min-w-0 p-5">
            <p className="mb-2 text-xs text-muted-foreground">Audit stream</p>
            <ul className="h-32 space-y-1.5 overflow-hidden font-mono text-xs">
              {log.map(({ f, i }) => (
                <li key={`${scenarioId}-${i}`} className="log-row flex gap-3">
                  <span className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", tierBg[f.state.tier])} />
                  <span className="w-20 shrink-0">{f.event.syscall}</span>
                  <span className="truncate text-muted-foreground">{f.event.detail}</span>
                  <span className="ml-auto shrink-0 tabular-nums">{f.fastPath ? "inline" : f.score.toFixed(2)}</span>
                </li>
              ))}
              {log.length === 0 && <li className="text-muted-foreground">Waiting for the first event to finish…</li>}
            </ul>
          </div>
        </div>
      </Card>
      <p className="mt-3 text-xs text-muted-foreground">
        An illustration of the designed behaviour. Scores are hand-picked sample values, not measurements from a running daemon.
      </p>
    </div>
  )
}
