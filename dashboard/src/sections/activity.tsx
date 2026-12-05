import { useState } from "react"
import { Card } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import type { EventRecord, Process } from "@/lib/api"
import { baseName, clock, tiers } from "@/lib/format"
import { cn } from "@/lib/utils"

// Live values update every second, so nothing here animates on entry.

function Score({ value }: { value: number }) {
  const color = value >= 0.9 ? "bg-tier3" : value >= 0.75 ? "bg-tier2" : value >= 0.5 ? "bg-tier1" : "bg-signal"
  return (
    <span className="flex items-center gap-2">
      <span className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
        <span className={cn("block h-full origin-left transition-transform duration-200 ease-out", color)} style={{ transform: `scaleX(${value})` }} />
      </span>
      <span className="font-mono text-xs tabular-nums">{value.toFixed(2)}</span>
    </span>
  )
}

export function Processes({ processes }: { processes: Process[] }) {
  return (
    <Card className="gap-0 overflow-hidden py-0">
      <div className="max-h-80 overflow-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="pl-5">Process</TableHead>
              <TableHead>Score</TableHead>
              <TableHead>Streak</TableHead>
              <TableHead>State</TableHead>
              <TableHead className="pr-5 text-right">Events</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {processes.slice(0, 15).map((p) => (
              <TableRow key={`${p.pid}-${p.binary}`}>
                <TableCell className="pl-5 font-mono text-xs" title={p.binary}>
                  {baseName(p.binary)} <span className="text-muted-foreground">{p.pid}</span>
                </TableCell>
                <TableCell>
                  <Score value={p.score} />
                </TableCell>
                <TableCell className="font-mono text-xs tabular-nums">{p.streak}</TableCell>
                <TableCell className={cn("text-xs", tiers[p.tier].text)}>{tiers[p.tier].label}</TableCell>
                <TableCell className="pr-5 text-right font-mono text-xs tabular-nums">{p.events}</TableCell>
              </TableRow>
            ))}
            {!processes.length && (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                  No processes seen yet.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
    </Card>
  )
}

export function Events({ events }: { events: EventRecord[] }) {
  const [filter, setFilter] = useState("all")
  const shown = filter === "all" ? events : events.filter((e) => e.risky || e.fast_path || e.scores.composite >= 0.35)
  return (
    <>
      <Tabs value={filter} onValueChange={setFilter} className="mb-3">
        <TabsList>
          <TabsTrigger value="all">All</TabsTrigger>
          <TabsTrigger value="notable">Notable</TabsTrigger>
        </TabsList>
      </Tabs>
      <Card className="gap-0 py-0">
        <ul className="h-80 overflow-auto px-5 py-3 font-mono text-xs leading-6">
          {shown.map((e) => (
            <li key={e.seq} className="flex items-center gap-3">
              <span className={cn("size-1.5 shrink-0 rounded-full", tiers[e.tier].bg)} />
              <span className="shrink-0 text-muted-foreground tabular-nums">{clock(e.timestamp_ms)}</span>
              <span className="hidden w-28 shrink-0 truncate sm:block">{baseName(e.binary)}</span>
              <span className="hidden w-24 shrink-0 md:block">{e.kind}</span>
              <span className="min-w-0 truncate text-muted-foreground" title={e.target}>
                {e.target}
              </span>
              <span className="ml-auto shrink-0 tabular-nums">
                {e.fast_path ? "cached · " : ""}
                {e.scores.warming_up ? "learning" : e.scores.composite.toFixed(2)}
              </span>
            </li>
          ))}
          {!shown.length && <li className="text-muted-foreground">Nothing to show.</li>}
        </ul>
      </Card>
    </>
  )
}
