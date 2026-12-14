import { ArrowDown, BookOpen, Download, GitFork, Server } from "lucide-react"
import type { ReactNode } from "react"
import { Reveal } from "@/components/reveal"
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { cn } from "@/lib/utils"
import { Workflow } from "@/sections/workflow"

const REPO = "https://github.com/Aajibolah/project-aegis"

const tiers = [
  { range: "0.50 – 0.74", name: "Alert", color: "bg-tier1", body: "Alerts you, or optionally blocks new connections. Copy-on-write quarantine is planned and not built yet." },
  { range: "0.75 – 0.89", name: "Network block", color: "bg-tier2", body: "New connections from the process tree are dropped, cutting off a command server. Existing ones are not touched." },
  { range: "0.90 – 1.00", name: "Suspend", color: "bg-tier3", body: "The process tree is frozen with the cgroup freezer until you release it with a signed token. A SIGCONT cannot undo it." },
]

const guardrails = [
  ["Three strikes", "One odd event never triggers containment. It takes a streak from the same process."],
  ["Poisoning gate", "Only low-scoring events update the baseline, which makes it harder for an attack to teach itself as normal."],
  ["Protected paths", "System directories and lock files can never be sealed, and core system processes are never contained."],
  ["Dry run first", "Dry run is the default. It records what Aegis would have done without changing anything."],
  ["Signed unlock", "Releasing containment takes an Ed25519 signature from your operator key."],
]

const roadmap = [
  ["Done", "Preview", "Anomaly engine, dashboard, and on Linux: write, rename, delete and network monitoring with suspension, signed unlock and a one-script service install."],
  ["Next", "Quiet watching", "Week-long watch-only runs on real machines, then fixes for false alarms."],
  ["Then", "Proven and deeper", "Tuning, tests against realistic attacks, eBPF inline blocking, quarantine and TPM-backed keys."],
  ["Later", "Windows and macOS", "Depends on driver signing and Apple's Endpoint Security entitlement."],
]

const faq = [
  ["Can I run it today?", "As an early preview. Try simulate mode anywhere, or run it in dry run on Linux. It has not been proven against real malware, so do not rely on it for protection."],
  ["Do you host anything?", "No. The daemon runs and decides on your own machine. There is no Aegis cloud, account or telemetry endpoint."],
  ["Who holds the keys?", "You do. Keys are generated at setup. Move the secret halves off the protected machine."],
  ["Does it replace antivirus or EDR?", "No. It is meant as an extra containment layer for behaviour that looks like an attack in progress."],
]

function Section({ id, title, lead, children }: { id?: string; title: string; lead?: string; children: ReactNode }) {
  return (
    <section id={id} className="scroll-mt-14 border-t py-20 sm:py-24">
      <div className="mx-auto max-w-5xl px-5">
        <Reveal>
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">{title}</h2>
          {lead && <p className="mt-3 max-w-2xl text-muted-foreground">{lead}</p>}
        </Reveal>
        <div className="mt-10">{children}</div>
      </div>
    </section>
  )
}

export default function App() {
  return (
    <>
      <header className="sticky top-0 z-10 border-b bg-background/80 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-5">
          <a href="#top" className="flex items-center gap-2 font-medium">
            <img src="./favicon.svg" alt="" className="size-6" /> Aegis
          </a>
          <nav className="flex items-center gap-1">
            <Button asChild variant="ghost" size="sm" className="hidden sm:inline-flex"><a href="#workflow">Workflow</a></Button>
            <Button asChild variant="ghost" size="sm" className="hidden sm:inline-flex"><a href="#self-host">Self-hosting</a></Button>
            <Button asChild variant="outline" size="sm"><a href={REPO}><GitFork /> GitHub</a></Button>
          </nav>
        </div>
      </header>

      <main id="top">
        <div className="mx-auto max-w-5xl px-5 pt-24 pb-20 sm:pt-32">
          <Reveal>
            <Badge variant="outline" className="gap-2 py-1">
              <span className="size-1.5 rounded-full bg-tier1" /> Early preview · open source
            </Badge>
          </Reveal>
          <Reveal delay={60}>
            <h1 className="mt-6 max-w-3xl text-4xl font-semibold tracking-tight sm:text-6xl">Contain the attack while it is still happening.</h1>
          </Reveal>
          <Reveal delay={120}>
            <p className="mt-6 max-w-2xl text-lg text-muted-foreground">
              Project Aegis is a security daemon, written in Rust, that watches file and network activity, learns what normal looks like, and answers suspicious behaviour with graduated containment, entirely on your own machines.
            </p>
          </Reveal>
          <Reveal delay={180} className="mt-8 flex flex-wrap gap-3">
            <Button asChild size="lg"><a href="#workflow">See how it works <ArrowDown /></a></Button>
            <Button asChild size="lg" variant="outline"><a href={`${REPO}/releases`}><Download /> Download preview</a></Button>
            <Button asChild size="lg" variant="ghost"><a href={`${REPO}/blob/main/docs/SCOPE.md`}><BookOpen /> Read the scope</a></Button>
          </Reveal>
        </div>

        <Section id="workflow" title="Follow one event through the daemon" lead="Analysis happens off to the side. Once a process earns a policy, its later events skip analysis because the policy is already in force. Calls are not blocked inside the kernel yet.">
          <Workflow />
        </Section>

        <Section title="Responses that scale with confidence" lead="The score picks the tier, and only after the same process has been anomalous three times.">
          <div className="grid gap-4 md:grid-cols-3">
            {tiers.map((t, i) => (
              <Reveal key={t.name} delay={i * 60}>
                <Card className="h-full gap-3 px-6">
                  <div className="flex items-center gap-2 font-mono text-xs text-muted-foreground">
                    <span className={cn("size-2 rounded-full", t.color)} /> Tier {i + 1} · {t.range}
                  </div>
                  <h3 className="text-lg font-medium">{t.name}</h3>
                  <p className="text-sm text-muted-foreground">{t.body}</p>
                </Card>
              </Reveal>
            ))}
          </div>
        </Section>

        <Section title="Built to avoid hurting you" lead="A tool that can freeze processes and encrypt files needs firm limits.">
          <dl className="grid gap-x-10 gap-y-8 sm:grid-cols-2 lg:grid-cols-3">
            {guardrails.map(([name, body], i) => (
              <Reveal key={name} delay={(i % 3) * 60}>
                <dt className="font-medium">{name}</dt>
                <dd className="mt-1.5 text-sm text-muted-foreground">{body}</dd>
              </Reveal>
            ))}
          </dl>
        </Section>

        <Section id="self-host" title="Self-hosted by design" lead="Nothing of ours sits in the loop. Detection, decisions and keys stay on the machine being protected.">
          <Reveal>
            <Card className="gap-4 px-6 sm:flex-row sm:items-start">
              <Server className="size-5 shrink-0 text-signal" />
              <div className="min-w-0 text-sm">
                <p className="font-medium">Try it with synthetic events</p>
                <pre className="mt-3 overflow-x-auto rounded-lg bg-background p-4 font-mono text-xs leading-6">{`git clone ${REPO}
cd project-aegis/dashboard && npm ci && npm run build
cd .. && cargo run --release -- daemon --simulate`}</pre>
                <p className="mt-3 text-muted-foreground">Needs Rust and Node. Simulate mode runs on any OS; live monitoring and enforcement are Linux only.</p>
              </div>
            </Card>
          </Reveal>
        </Section>

        <Section title="Roadmap">
          <ol className="grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
            {roadmap.map(([phase, name, body], i) => (
              <li key={phase}>
                <Reveal delay={i * 60} className="border-t-2 pt-4">
                  <p className="font-mono text-xs text-muted-foreground">{phase}</p>
                  <h3 className="mt-1 font-medium">{name}</h3>
                  <p className="mt-1.5 text-sm text-muted-foreground">{body}</p>
                </Reveal>
              </li>
            ))}
          </ol>
        </Section>

        <Section title="Questions">
          <Accordion type="single" collapsible className="max-w-2xl">
            {faq.map(([q, a]) => (
              <AccordionItem key={q} value={q}>
                <AccordionTrigger>{q}</AccordionTrigger>
                <AccordionContent className="text-muted-foreground">{a}</AccordionContent>
              </AccordionItem>
            ))}
          </Accordion>
        </Section>
      </main>

      <footer className="border-t py-8">
        <div className="mx-auto flex max-w-5xl flex-wrap justify-between gap-2 px-5 text-sm text-muted-foreground">
          <span>Project Aegis · Apache-2.0 or MIT</span>
          <a href={REPO} className="transition-colors duration-150 hover:text-foreground">Contribute on GitHub</a>
        </div>
      </footer>
    </>
  )
}
