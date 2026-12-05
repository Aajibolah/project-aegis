import { decide, type Decision, type ProcessState } from "./engine"

export interface SimEvent {
  syscall: string
  detail: string
  hst: number
  welford: number
}

export interface Scenario {
  id: string
  label: string
  process: string
  pid: number
  summary: string
  events: SimEvent[]
}

const ev = (syscall: string, detail: string, hst: number, welford: number): SimEvent => ({ syscall, detail, hst, welford })

export const scenarios: Scenario[] = [
  {
    id: "ransomware",
    label: "Ransomware sweep",
    process: "invoice_viewer",
    pid: 4471,
    summary: "A process starts rewriting documents with high-entropy bytes.",
    events: [
      ev("openat", "reads Q3-report.docx", 0.18, 0.22),
      ev("vfs_write", "overwrites it with random-looking bytes", 0.51, 0.58),
      ev("rename", "adds a .locked extension", 0.81, 0.77),
      ev("vfs_write", "repeats the pattern on the next file", 0.88, 0.93),
      ev("vfs_unlink", "has a backup delete already in flight", 0.9, 0.95),
    ],
  },
  {
    id: "beacon",
    label: "Reverse-shell beacon",
    process: "update-helper",
    pid: 2093,
    summary: "A background helper begins calling out on a fixed rhythm.",
    events: [
      ev("execve", "starts from a temp folder", 0.27, 0.12),
      ev("tcp_connect", "connects to an unfamiliar host", 0.55, 0.2),
      ev("tcp_connect", "returns to it on a regular interval", 0.68, 0.31),
      ev("tcp_connect", "sends a sudden burst", 0.79, 0.33),
      ev("tcp_connect", "tries to connect again", 0.82, 0.3),
    ],
  },
  {
    id: "spike",
    label: "False alarm",
    process: "backup-agent",
    pid: 880,
    summary: "One odd burst from a legitimate tool. The streak rule absorbs it.",
    events: [
      ev("openat", "reads a project folder", 0.14, 0.2),
      ev("vfs_write", "writes one compressed archive", 0.4, 0.71),
      ev("vfs_write", "flushes the remainder", 0.38, 0.44),
      ev("close", "goes back to normal", 0.15, 0.18),
    ],
  },
  {
    id: "benign",
    label: "Normal build",
    process: "cargo",
    pid: 6120,
    summary: "Everyday work. Aegis learns from it and stays out of the way.",
    events: [
      ev("openat", "reads source files", 0.09, 0.12),
      ev("vfs_write", "emits object files", 0.21, 0.19),
      ev("tcp_connect", "fetches a dependency", 0.24, 0.1),
      ev("vfs_write", "links the binary", 0.17, 0.2),
    ],
  },
]

export interface Frame extends Decision {
  event: SimEvent
}

export function runScenario(s: Scenario): Frame[] {
  let state: ProcessState = { streak: 0, tier: 0 }
  return s.events.map((event) => {
    const d = decide(state, event.hst, event.welford)
    state = d.state
    return { ...d, event }
  })
}
