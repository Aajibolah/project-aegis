import { BadgeCheck, Check, Copy, History, LockOpen, ShieldCheck, Undo2 } from "lucide-react"
import { useEffect, useState, type FormEvent, type ReactNode } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Textarea } from "@/components/ui/textarea"
import { request, type Approval, type Incident } from "@/lib/api"
import { baseName, clock, parseUnlockToken, signCommand, signExemptCommand, statusText, tiers } from "@/lib/format"
import { cn } from "@/lib/utils"

interface Props {
  incidents: Incident[]
  approved: Approval[]
  token: string
  machineId: string
  onChanged: () => void
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <Button
      type="button"
      variant="outline"
      size="icon-sm"
      aria-label="Copy command"
      onClick={async () => {
        await navigator.clipboard.writeText(text)
        setCopied(true)
        window.setTimeout(() => setCopied(false), 1500)
      }}
    >
      {copied ? <Check key="done" className="swap text-signal" /> : <Copy key="copy" className="swap" />}
    </Button>
  )
}

interface SignedProps {
  incident: Incident
  token: string
  onChanged: () => void
  trigger: ReactNode
  title: string
  description: ReactNode
  command: string
  tool: string
  endpoint: string
  submit: string
  working: string
}

/** A dialog that takes a token signed off this machine and sends it to the daemon. */
function Signed({ incident, token, onChanged, trigger, title, description, command, tool, endpoint, submit, working }: SignedProps) {
  const [open, setOpen] = useState(false)
  const [text, setText] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const send = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await request(token, endpoint, parseUnlockToken(text, incident.id, tool), "POST")
      setOpen(false)
      setText("")
      onChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : "That did not work.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="flex min-w-0 items-start gap-2">
          <code className="min-w-0 flex-1 rounded-md bg-muted p-2.5 font-mono text-xs break-all">{command}</code>
          <CopyButton text={command} />
        </div>
        <form onSubmit={send} className="grid min-w-0 gap-3">
          <Textarea
            aria-label="Signed token"
            placeholder='{"payload":"…","signature":"…"}'
            className="h-28 font-mono text-xs break-all [field-sizing:fixed]"
            value={text}
            onChange={(e) => {
              setText(e.target.value)
              setError(null)
            }}
            spellCheck={false}
          />
          {error && (
            <p role="alert" className="swap text-sm text-destructive">
              {error}
            </p>
          )}
          <Button type="submit" disabled={busy || !text.trim()}>
            {busy ? working : submit}
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  )
}

type Common = Omit<Props, "incidents" | "approved">

function Release({ incident, machineId, ...rest }: { incident: Incident } & Common) {
  return (
    <Signed
      {...rest}
      incident={incident}
      trigger={
        <Button size="sm" variant="outline">
          <LockOpen /> Release
        </Button>
      }
      title={`Release ${incident.id}`}
      description="Sign a token where your operator key is kept, then paste the result. The key never goes into this page."
      command={signCommand(incident.id, machineId)}
      tool="sign-unlock"
      endpoint={`/incidents/${incident.id}/unlock`}
      submit="Release containment"
      working="Releasing…"
    />
  )
}

/** "This program is fine": a false alarm that should not come back. */
function Approve({ incident, machineId, ...rest }: { incident: Incident } & Common) {
  return (
    <Signed
      {...rest}
      incident={incident}
      trigger={
        <Button size="sm" variant="ghost">
          <BadgeCheck /> Approve program
        </Button>
      }
      title={`Approve ${baseName(incident.binary)}`}
      description={
        <>
          Aegis will stop watching <span className="font-mono break-all text-foreground">{incident.binary}</span>, pinned to the exact file it is now. If the
          file changes, it is watched again. Only approve a program you recognise. Anything it starts or runs for someone else is not watched either, so
          shells and scripting languages are refused. Sign the approval where your operator key is kept, then paste the result.
        </>
      }
      command={signExemptCommand(incident.id, machineId)}
      tool="sign-exempt"
      endpoint={`/incidents/${incident.id}/approve`}
      submit="Approve this program"
      working="Approving…"
    />
  )
}

export function Approved({ approved, token, onChanged }: { approved: Approval[]; token: string; onChanged: () => void }) {
  const [error, setError] = useState<string | null>(null)
  const revoke = async (path: string) => {
    try {
      await request(token, "/exemptions/revoke", { path }, "POST")
      setError(null)
      onChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not withdraw the approval.")
    }
  }
  return (
    <Card className="gap-0 divide-y px-0 py-0">
      {approved.map((a) => (
        <div key={a.path} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-5 py-3">
          <div className="min-w-0 flex-1">
            <p className="font-mono text-sm break-all">{a.path}</p>
            <p className="font-mono text-xs break-all text-muted-foreground">
              {a.sha256 ? `sha256 ${a.sha256.slice(0, 16)}…` : "not pinned"} · from {a.incident_id} · {clock(a.approved_at * 1000)}
            </p>
          </div>
          <Button size="sm" variant="outline" onClick={() => revoke(a.path)}>
            <Undo2 /> Watch again
          </Button>
        </div>
      ))}
      {error && (
        <p role="alert" className="swap px-5 py-3 text-sm text-destructive">
          {error}
        </p>
      )}
    </Card>
  )
}

/** Shows only when the guard saved copies before this program was stopped. */
function RestoreCopies({ incident, token }: { incident: Incident; token: string }) {
  const [files, setFiles] = useState(0)
  const [note, setNote] = useState<string | null>(null)
  useEffect(() => {
    request<{ files: number }>(token, `/incidents/${incident.id}/vault`)
      .then((v) => setFiles(v.files))
      .catch(() => setFiles(0))
  }, [incident.id, incident.updated_at, token])
  if (!files && !note) return null
  const restore = async () => {
    try {
      const r = await request<{ restored: number; folder: string }>(token, `/incidents/${incident.id}/restore`, undefined, "POST")
      setNote(`Copied ${r.restored} file(s) to ${r.folder}. Look them over, then copy back what you want.`)
    } catch (e) {
      setNote(e instanceof Error ? e.message : "Could not restore.")
    }
  }
  return (
    <>
      <Button size="sm" variant="outline" onClick={restore}>
        <History /> Restore {files} saved file{files === 1 ? "" : "s"}
      </Button>
      {note && <p className="basis-full font-mono text-xs break-all text-muted-foreground">{note}</p>}
    </>
  )
}

export function Incidents({ incidents, approved, ...rest }: Props) {
  if (!incidents.length) {
    return (
      <Card className="items-center gap-2 px-6 py-10 text-center">
        <ShieldCheck className="size-6 text-signal" />
        <p className="text-sm text-muted-foreground">No incidents.</p>
      </Card>
    )
  }
  return (
    <ul className="space-y-3">
      {incidents.map((i) => (
        <li key={i.id} className="log-row">
          <Card className={cn("gap-3 px-5 py-4 transition-opacity duration-200", i.status === "released" && "opacity-55")}>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <span className={cn("size-2 rounded-full", tiers[i.tier].bg)} />
              <span className="font-mono text-sm">{i.kind === "sensor_blind" ? "Sensors dropped events" : i.kind === "integrity" ? "Saved state failed its check" : i.kind === "dns" ? "Suspicious DNS lookups" : i.kind === "ssh" ? "SSH password guessing" : i.kind === "tls" ? "Blocked TLS client" : baseName(i.binary)}</span>
              {i.kind === "process" && <span className="font-mono text-xs text-muted-foreground">pid {i.process.pid}</span>}
              {i.identity?.uid != null && <span className="font-mono text-xs text-muted-foreground">uid {i.identity.uid}</span>}
              {i.identity?.container && <span className="font-mono text-xs text-muted-foreground">container {i.identity.container.slice(0, 12)}</span>}
              <Badge variant="outline" className={tiers[i.tier].text}>
                {tiers[i.tier].label}
              </Badge>
              <Badge variant="secondary" className={cn(i.status === "failed" && "text-destructive")}>
                {statusText[i.status]}
              </Badge>
              <span className="ml-auto font-mono text-xs text-muted-foreground">score {i.score.toFixed(2)}</span>
              {i.kind === "process" && !approved.some((a) => a.path === i.binary) && <Approve incident={i} {...rest} />}
              {i.kind === "process" && <RestoreCopies incident={i} token={rest.token} />}
              {i.status !== "released" && <Release incident={i} {...rest} />}
            </div>
            <p className="font-mono text-xs break-all text-muted-foreground">
              {i.id} · {clock(i.updated_at * 1000)} · {i.log[i.log.length - 1]}
            </p>
          </Card>
        </li>
      ))}
    </ul>
  )
}
