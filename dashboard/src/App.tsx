import { LogOut } from "lucide-react"
import { useState, type FormEvent, type ReactNode } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { request, type Status, type Warmup } from "@/lib/api"
import { duration, tokenFromHash } from "@/lib/format"
import { useDaemon } from "@/lib/useDaemon"
import { cn } from "@/lib/utils"
import { Events, Processes } from "@/sections/activity"
import { Approved, Incidents } from "@/sections/incidents"

const KEY = "aegis-token"

function initialToken() {
  const fromLink = tokenFromHash(window.location.hash)
  if (fromLink) {
    sessionStorage.setItem(KEY, fromLink)
    // Keep the secret out of the address bar and history.
    history.replaceState(null, "", window.location.pathname)
  }
  return sessionStorage.getItem(KEY)
}

function Brand() {
  return (
    <span className="flex items-center gap-2 font-medium">
      <img src="/favicon.svg" alt="" className="size-6" /> Aegis
    </span>
  )
}

function SignIn({ rejected, onToken }: { rejected: boolean; onToken: (t: string) => void }) {
  const [value, setValue] = useState("")
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (value.trim()) onToken(value.trim())
  }
  return (
    <main className="grid min-h-dvh place-items-center px-5">
      <Card className="swap w-full max-w-sm gap-4 px-6">
        <Brand />
        <p className="text-sm text-muted-foreground">
          Enter the API token, or open the link printed by <code className="font-mono">aegisd dashboard</code>.
        </p>
        <form onSubmit={submit} className="grid gap-3">
          <Input type="password" aria-label="API token" autoFocus value={value} onChange={(e) => setValue(e.target.value)} />
          {rejected && (
            <p role="alert" className="text-sm text-destructive">
              The daemon rejected that token.
            </p>
          )}
          <Button type="submit">Connect</Button>
        </form>
      </Card>
    </main>
  )
}

function Stat({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) {
  return (
    <Card className="gap-1 px-5 py-4">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={cn("text-2xl font-semibold tabular-nums", tone)}>{value}</p>
    </Card>
  )
}

function Learning({ label, warmup }: { label: string; warmup: Warmup }) {
  return (
    <div>
      <div className="mb-1.5 flex justify-between text-xs">
        <span>{label}</span>
        <span className="font-mono tabular-nums">
          {warmup.learned} / {warmup.needed}
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-muted">
        <div className="h-full origin-left bg-signal transition-transform duration-500 ease-out" style={{ transform: `scaleX(${warmup.learned / warmup.needed})` }} />
      </div>
    </div>
  )
}

function Simulator({ token }: { token: string }) {
  const [message, setMessage] = useState<string | null>(null)
  const run = async (name: string) => {
    try {
      await request(token, `/simulate/${name}`, undefined, "POST")
      setMessage(`Sending a synthetic ${name} sequence.`)
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Could not start.")
    }
  }
  return (
    <Card className="gap-3 px-5 py-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="mr-auto text-sm">Simulate</span>
        {[
          ["ransomware", "Ransomware sweep"],
          ["renamer", "Rename sweep"],
          ["beacon", "Reverse-shell beacon"],
          ["spike", "False alarm"],
          ["decoy", "Touch a decoy"],
          ["lineage", "Browser starts a shell"],
          ["backup-wipe", "Backups deleted"],
          ["persistence", "Planted a cron job"],
          ["egress", "Broke its egress list"],
          ["command", "Risky command run"],
          ["dns-tunnel", "DNS tunnelling"],
          ["ssh-guessing", "SSH password guessing"],
          ["tls-fingerprint", "Blocked TLS client"],
        ].map(([id, label]) => (
          <Button key={id} size="sm" variant="secondary" onClick={() => run(id)}>
            {label}
          </Button>
        ))}
      </div>
      <p className="text-xs text-muted-foreground" role="status">
        {message ?? "Synthetic events only. No files, sockets or processes are touched."}
      </p>
    </Card>
  )
}

function ModeBadge({ status }: { status: Status }) {
  const [label, tone] = status.simulated
    ? ["Simulation", "text-tier1"]
    : status.mode === "enforce"
      ? ["Enforcing", "text-tier3"]
      : ["Dry run", "text-signal"]
  return (
    <Badge variant="outline" className={tone}>
      {label}
    </Badge>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="min-w-0">
      <h2 className="mb-3 text-sm font-medium">{title}</h2>
      {children}
    </section>
  )
}

function Dashboard({ token, onSignOut }: { token: string; onSignOut: (rejected: boolean) => void }) {
  const { data, error, refresh } = useDaemon(token, () => onSignOut(true))
  const status = data?.status
  const learning = status && [status.warmup.filesystem, status.warmup.network].some((w) => w.learned < w.needed)

  return (
    <>
      <header className="sticky top-0 z-10 border-b bg-background/80 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-5xl items-center gap-3 px-5">
          <Brand />
          {status && <ModeBadge status={status} />}
          <span className="ml-auto flex items-center gap-2 text-xs text-muted-foreground">
            <span className={cn("size-2 rounded-full transition-colors duration-200", error ? "bg-tier3" : data ? "bg-signal" : "bg-muted")} />
            <span className="hidden sm:inline">{error ? "Disconnected" : status ? `up ${duration(status.uptime_secs)}` : "Connecting"}</span>
          </span>
          <Button size="icon-sm" variant="ghost" aria-label="Sign out" onClick={() => onSignOut(false)}>
            <LogOut />
          </Button>
        </div>
      </header>

      <main className="mx-auto grid max-w-5xl gap-8 px-5 py-8">
        {error && (
          <p role="alert" className="swap rounded-lg border border-destructive/40 px-4 py-3 text-sm">
            {error} {data && "Showing the last known state."}
          </p>
        )}
        {data && status && (
          <>
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <Stat label="Open incidents" value={status.open_incidents} tone={status.open_incidents ? "text-tier3" : undefined} />
              <Stat label="Events processed" value={status.events_total.toLocaleString()} />
              <Stat label="Events dropped" value={status.events_dropped.toLocaleString()} tone={status.events_dropped ? "text-tier1" : undefined} />
              <Stat label="Processes tracked" value={data.processes.length === 50 ? "50+" : data.processes.length} />
            </div>

            {learning && (
              <Card className="gap-3 px-5 py-4">
                <p className="text-sm">Learning what is normal. Nothing can be contained by a model until it finishes.</p>
                <Learning label="File activity" warmup={status.warmup.filesystem} />
                <Learning label="Network activity" warmup={status.warmup.network} />
              </Card>
            )}

            {status.simulated && <Simulator token={token} />}

            <Section title="Incidents">
              <Incidents incidents={data.incidents} approved={data.approved} token={token} machineId={status.machine_id} onChanged={refresh} />
            </Section>
            {data.approved.length > 0 && (
              <Section title="Approved programs">
                <Approved approved={data.approved} token={token} onChanged={refresh} />
              </Section>
            )}
            <Section title="Processes">
              <Processes processes={data.processes} />
            </Section>
            <Section title="Audit stream">
              <Events events={data.events} />
            </Section>

            <p className="font-mono text-xs break-all text-muted-foreground">
              aegisd {status.version} · {status.platform} · machine {status.machine_id} · {status.sensors.join(" · ")}
            </p>
          </>
        )}
      </main>
    </>
  )
}

export default function App() {
  const [session, setSession] = useState(() => ({ token: initialToken(), rejected: false }))
  const signOut = (rejected: boolean) => {
    sessionStorage.removeItem(KEY)
    setSession({ token: null, rejected })
  }
  if (!session.token) {
    return (
      <SignIn
        rejected={session.rejected}
        onToken={(token) => {
          sessionStorage.setItem(KEY, token)
          setSession({ token, rejected: false })
        }}
      />
    )
  }
  return <Dashboard token={session.token} onSignOut={signOut} />
}
