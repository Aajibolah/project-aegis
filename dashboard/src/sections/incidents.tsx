import { Check, Copy, LockOpen, ShieldCheck } from "lucide-react"
import { useState, type FormEvent } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Textarea } from "@/components/ui/textarea"
import { request, type Incident } from "@/lib/api"
import { baseName, clock, parseUnlockToken, signCommand, statusText, tiers } from "@/lib/format"
import { cn } from "@/lib/utils"

interface Props {
  incidents: Incident[]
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

function Release({ incident, token, machineId, onChanged }: { incident: Incident } & Omit<Props, "incidents">) {
  const [open, setOpen] = useState(false)
  const [text, setText] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const command = signCommand(incident.id, machineId)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await request(token, `/incidents/${incident.id}/unlock`, parseUnlockToken(text, incident.id), "POST")
      setOpen(false)
      setText("")
      onChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : "Release failed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline">
          <LockOpen /> Release
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Release {incident.id}</DialogTitle>
          <DialogDescription>
            Sign a token where your operator key is kept, then paste the result. The key never goes into this page.
          </DialogDescription>
        </DialogHeader>
        <div className="flex min-w-0 items-start gap-2">
          <code className="min-w-0 flex-1 rounded-md bg-muted p-2.5 font-mono text-xs break-all">{command}</code>
          <CopyButton text={command} />
        </div>
        <form onSubmit={submit} className="grid min-w-0 gap-3">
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
            {busy ? "Releasing…" : "Release containment"}
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function Incidents({ incidents, ...rest }: Props) {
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
              <span className="font-mono text-sm">{i.kind === "sensor_blind" ? "Sensors dropped events" : baseName(i.binary)}</span>
              {i.kind !== "sensor_blind" && <span className="font-mono text-xs text-muted-foreground">pid {i.process.pid}</span>}
              {i.identity?.uid != null && <span className="font-mono text-xs text-muted-foreground">uid {i.identity.uid}</span>}
              {i.identity?.container && <span className="font-mono text-xs text-muted-foreground">container {i.identity.container.slice(0, 12)}</span>}
              <Badge variant="outline" className={tiers[i.tier].text}>
                {tiers[i.tier].label}
              </Badge>
              <Badge variant="secondary" className={cn(i.status === "failed" && "text-destructive")}>
                {statusText[i.status]}
              </Badge>
              <span className="ml-auto font-mono text-xs text-muted-foreground">score {i.score.toFixed(2)}</span>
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
