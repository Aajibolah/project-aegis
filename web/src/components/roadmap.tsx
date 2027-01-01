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
    title: "Initial preview",
    points: ["Linux file and network sensors", "Behavioural scoring with optional containment", "Signed release, local dashboard, simulation mode"],
  },
  {
    stage: "passed",
    tag: "0.2.0",
    date: "Dec 14, 2026",
    title: "Detection and containment hardening",
    points: ["Full-path exemptions and HTTPS beacon detection", "Signal-resistant process freezing", "Off-host operator keys"],
  },
  {
    stage: "passed",
    tag: "0.2.1",
    date: "Dec 15, 2026",
    title: "False positive handling",
    points: ["Hash-pinned program approval", "Folder exceptions"],
  },
  {
    stage: "passed",
    tag: "0.3.0",
    date: "Dec 15, 2026",
    title: "Inline protection",
    points: ["Inline guard with a recovery vault", "Signed persistent state", "Documentation site"],
  },
  {
    stage: "passed",
    tag: "0.4.0",
    date: "Dec 15, 2026",
    title: "Broader detection and fleet management",
    points: ["Decoy, lineage, backup and persistence signals", "Egress policies and DNS analysis", "Alerting, audit log, hardware-backed signing", "Fleet server with operator-signed policy", "Evaluation harness and Windows detection agent"],
  },
  {
    stage: "passed",
    tag: "0.5.0",
    date: "Dec 16, 2026",
    title: "Host visibility and operations",
    points: ["Command-line and SSH authentication monitoring", "Fleet web console", "Volume snapshots at containment", "Opt-in, aggregate-only telemetry"],
  },
  {
    stage: "passed",
    tag: "0.6.0",
    date: "Dec 17, 2026",
    title: "Network identification and recovery points",
    points: ["TLS client fingerprints (JA4)", "LVM snapshots at containment"],
  },
  {
    stage: "passed",
    tag: "0.7.0",
    date: "Dec 17, 2026",
    title: "Sign-in and learned network habits",
    points: ["Fleet sign-in with OpenID Connect", "Per-program TLS fingerprint allow list"],
  },
  {
    stage: "current",
    tag: "0.8.0",
    date: "Jan 1, 2027",
    title: "Incidents in plain words",
    points: ["aegisd explain describes what happened", "Optional explanation from a model on the same machine"],
  },
  {
    stage: "upcoming",
    tag: "Next",
    date: "Validation",
    title: "Production validation",
    points: ["Dry-run operation on production hosts", "False-positive tuning"],
  },
  {
    stage: "upcoming",
    tag: "Planned",
    date: "Not yet scheduled",
    title: "Depth and validation",
    points: ["Testing against real-world attack samples", "eBPF sensors and copy-on-write snapshots", "TPM-sealed keys"],
  },
  {
    stage: "upcoming",
    tag: "Under evaluation",
    date: "Requires external support",
    title: "Platform reach and assurance",
    points: ["Containment on Windows and macOS", "Distribution package repositories", "Independent security audit"],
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
          {m.stage === "current" && <span className="rounded-full border border-signal/50 px-2 py-0.5 font-mono text-[11px] text-signal">latest release</span>}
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
  return (
    <div ref={ref} data-shown={shown} className="tl max-w-2xl">
      <p className="mb-6 text-sm text-muted-foreground">Released versions, work in development and planned capabilities.</p>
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
