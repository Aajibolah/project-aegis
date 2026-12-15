import { Check } from "lucide-react"
import type { CSSProperties } from "react"
import { useInView } from "@/lib/hooks"
import { cn } from "@/lib/utils"

type Stage = "passed" | "current" | "upcoming"

interface Milestone {
  stage: Stage
  tag: string
  date: string
  title: string
  points: string[]
}

const milestones: Milestone[] = [
  {
    stage: "passed",
    tag: "0.1.0",
    date: "Dec 5, 2026",
    title: "First preview",
    points: ["Linux file and network watching", "Scoring, optional containment, signed release", "Local dashboard and simulate mode"],
  },
  {
    stage: "passed",
    tag: "0.2.0",
    date: "Dec 14, 2026",
    title: "Fixes from the first review",
    points: ["Full-path exemptions and beacons on port 443", "Freezing a program cannot be undone by a signal", "Keys made off the protected machine"],
  },
  {
    stage: "passed",
    tag: "0.2.1",
    date: "Dec 15, 2026",
    title: "False-alarm tools",
    points: ["Approve program button, pinned by hash", "Folder exceptions"],
  },
  {
    stage: "passed",
    tag: "0.3.0",
    date: "Dec 15, 2026",
    title: "Acts before damage",
    points: ["Inline guard and vault of safe copies", "Signed saved state", "Documentation site"],
  },
  {
    stage: "current",
    tag: "0.4.0",
    date: "Dec 2026",
    title: "Wider detection, many machines",
    points: ["Decoy files and other warning signs", "Egress lists and DNS watch", "Alerts, audit log, hardware keys", "Fleet server with signed policy", "Test harness, Windows detection agent"],
  },
  {
    stage: "upcoming",
    tag: "Next",
    date: "0.5.0",
    title: "Quiet watching",
    points: ["Week-long runs on real machines, then fixes", "Opt-in telemetry (built): off by default, counters only", "Risky command lines on Linux (built)", "Fleet web page (built)"],
  },
  {
    stage: "upcoming",
    tag: "Then",
    date: "After that",
    title: "Proven and deeper",
    points: ["Tests against realistic attacks", "eBPF sensors, copy-on-write snapshots", "TPM sealing tried on real hardware", "TLS fingerprints, built-in OIDC sign-in"],
  },
  {
    stage: "upcoming",
    tag: "Later",
    date: "Needs outside help",
    title: "Reach and trust",
    points: ["Stopping programs on Windows and macOS", "Package repositories", "An outside security audit"],
  },
]

function Node({ stage }: { stage: Stage }) {
  return (
    <span className="relative grid size-7 shrink-0 place-items-center">
      {stage === "current" && <span className="tl-ping absolute inset-0 rounded-full bg-signal/40" />}
      <span
        className={cn(
          "relative grid size-7 place-items-center rounded-full border-2 bg-background",
          stage === "passed" && "border-signal bg-signal text-background",
          stage === "current" && "border-signal text-signal",
          stage === "upcoming" && "border-dashed border-muted-foreground/50",
        )}
      >
        {stage === "passed" && <Check className="size-4" strokeWidth={3} />}
        {stage === "current" && <span className="size-2.5 rounded-full bg-signal" />}
      </span>
    </span>
  )
}

function Item({ m, index }: { m: Milestone; index: number }) {
  const [ref, shown] = useInView<HTMLLIElement>({ once: true, threshold: 0.2 })
  return (
    <li ref={ref} data-shown={shown} className="tl-item relative flex gap-4 pb-8 last:pb-0" style={{ "--delay": `${Math.min(index, 3) * 70}ms` } as CSSProperties}>
      <div className="relative z-10 pt-0.5">
        <Node stage={m.stage} />
      </div>
      <div className={cn("min-w-0 flex-1 rounded-xl border px-4 py-3.5", m.stage === "upcoming" && "border-dashed bg-transparent", m.stage === "current" && "border-signal/60", m.stage === "passed" && "bg-card/60")}>
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
          <span className={cn("font-mono text-sm font-medium", m.stage !== "upcoming" && "text-signal")}>{m.tag}</span>
          <span className="font-mono text-xs text-muted-foreground">{m.date}</span>
          {m.stage === "current" && <span className="rounded-full border border-signal/50 px-2 py-0.5 font-mono text-[11px] text-signal">current</span>}
        </div>
        <h3 className="mt-1 font-medium">{m.title}</h3>
        <ul className="mt-1.5 space-y-0.5 text-sm text-muted-foreground">
          {m.points.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      </div>
    </li>
  )
}

/** A timeline of what has shipped and what is next. The rail fills in as it scrolls into view. */
export function Roadmap() {
  const [ref, shown] = useInView<HTMLDivElement>({ once: true, threshold: 0.08 })
  const passed = milestones.filter((m) => m.stage === "passed").length + 1
  return (
    <div ref={ref} data-shown={shown} className="tl max-w-2xl">
      <p className="tl-count mb-6 text-sm text-muted-foreground">
        <span className="font-mono text-foreground">{passed}</span> releases shipped. The line below fills as you go from the first preview to what is still ahead.
      </p>
      <div className="relative">
        <span aria-hidden className="absolute top-3 bottom-3 left-[13px] w-0.5 bg-border" />
        <span aria-hidden className="tl-fill absolute top-3 bottom-3 left-[13px] w-0.5 bg-signal" />
        <ol>
          {milestones.map((m, i) => (
            <Item key={m.tag} m={m} index={i} />
          ))}
        </ol>
      </div>
    </div>
  )
}
