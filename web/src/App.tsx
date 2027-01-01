import { ArrowDown, BookOpen, Download, GitFork, Server } from "lucide-react"
import type { ReactNode } from "react"
import { Roadmap } from "@/components/roadmap"
import { Reveal } from "@/components/reveal"
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { DOWNLOAD, REPO, VERSION } from "@/lib/site"
import { cn } from "@/lib/utils"
import { HeroFlow } from "@/sections/hero-flow"
import { Workflow } from "@/sections/workflow"


const tiers = [
  { range: "0.50 – 0.74", name: "Alert", color: "bg-tier1", body: "Alerts you, or optionally blocks new connections. With the optional inline guard, the program is also copied from before it opens each file, so damage can be undone." },
  { range: "0.75 – 0.89", name: "Network block", color: "bg-tier2", body: "New connections from the process tree are dropped, cutting off a command server. Existing ones are not touched." },
  { range: "0.90 – 1.00", name: "Suspend", color: "bg-tier3", body: "The process tree is frozen with the cgroup freezer until you release it with a signed token. A SIGCONT cannot undo it. With the guard on, its file opens are refused too." },
]

const about = [
  ["Sensors", "Watch files, programs, connections, DNS, SSH logins and commands as the system does them."],
  ["Baseline", "Learns what normal looks like on this machine, so unusual things stand out."],
  ["Scoring", "Turns many small signs into one score. One odd event is ignored; a streak is not."],
  ["Containment", "Answers in steps: alert, block new connections, freeze the program. You can release it."],
  ["Evidence", "A tamper-evident audit log, plus snapshots and a vault of file copies if you turn them on."],
  ["Keys", "You make them on your own computer, and only you can release a frozen program."],
  ["Why it exists", "Ransomware works in minutes, and many tools send your activity to someone else's cloud to judge it. Aegis watches, decides and acts on your own machine, in code you can read, and starts in watch-only mode."],
  ["What it is not", "Not antivirus and not a replacement for backups. It watches behaviour, and so far it has only met imitation attacks."],
]

const guardrails = [
  ["Three strikes", "One odd event never triggers containment. It takes a streak from the same process."],
  ["Poisoning gate", "Only low-scoring events update the baseline, which makes it harder for an attack to teach itself as normal."],
  ["Protected paths", "System directories and lock files can never be sealed."],
  ["Exemptions by full path", "A program is skipped only by its full path, only while root owns it and nobody else can replace it, and optionally only while its hash matches. A fake \"sshd\" in a user folder gets no pass."],
  ["Keys stay with you", "Secret keys are made on your own computer. The protected machine only holds the public halves, so an intruder cannot sign their own unlock."],
  ["Dry run first", "Dry run is the default. It records what Aegis would have done without changing anything."],
  ["Signed unlock and approval", "Releasing containment, or approving a program as a false alarm, takes an Ed25519 signature from your operator key. A release token cannot be used as an approval."],
  ["Signed saved state", "What Aegis learned and the programs you approved are saved with a checksum. A file that fails it is discarded and raises an alert. The key can be sealed to the machine's TPM."],
]


const faq = [
  ["Can I run it today?", "As an early preview, version 0.8.0. Try simulate mode anywhere, or run it in dry run on Linux. It has not been proven against real malware, so do not rely on it for protection."],
  ["Do you host anything?", "No. The daemon runs and decides on your own machine. There is no Aegis cloud, account or telemetry endpoint. It only sends something out if you set up alerts or a fleet server yourself. Opt-in telemetry is available from 0.5.0: off by default, counters only, and `aegisd telemetry show` prints exactly what it would send."],
  ["Who holds the keys?", "You do. Make them on your own computer with aegisd keygen and copy only the two public files to the protected machine."],
  ["Upgrading from 0.1.0?", "Read the migration notes first. New keys are made off the machine, exemptions now use full paths, and the learned baseline starts again. Upgrading from 0.2.x or later needs nothing."],
  ["Does it work on Windows and macOS?", "On Windows as a detection-only agent: it sees file changes but not which program made them, and cannot stop anything. The macOS version is not verified yet. Linux is the only platform with real enforcement."],
  ["Can I use a YubiKey?", "Yes. Unlock and approval tokens can be signed with an OpenSSH key, including the FIDO2 kind. The ordinary key path is tested against real OpenSSH; the FIDO2 path has not yet met a physical key."],
  ["Will I hear about an incident?", "If you set it up: alerts can go to chat, mail, syslog or a webhook, and a fleet server can collect them from many machines. See the docs."],
  ["Can I see what the dashboard looks like?", "Yes: the docs have a dashboard tour and a walkthrough with screenshots."],
  ["Where are the instructions?", "In the docs: install steps, every setting and command, how the detection works, and what to do about false alarms."],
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
            <Button asChild variant="ghost" size="sm"><a href="#/docs">Docs</a></Button>
            <Button asChild variant="ghost" size="sm" className="hidden sm:inline-flex"><a href="#self-host">Self-hosting</a></Button>
            <Button asChild variant="outline" size="sm"><a href={REPO}><GitFork /> GitHub</a></Button>
          </nav>
        </div>
      </header>

      <main id="top">
        <div className="mx-auto max-w-5xl px-5 pt-24 pb-12 sm:pt-32">
          <Reveal>
            <Badge variant="outline" className="gap-2 py-1">
              <span className="size-1.5 rounded-full bg-tier1" /> Early preview · version {VERSION} · open source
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
            <Button asChild size="lg" variant="outline"><a href={`${REPO}/releases/tag/v${VERSION}`}><Download /> Download {VERSION}</a></Button>
            <Button asChild size="lg" variant="ghost"><a href="#/docs"><BookOpen /> Read the docs</a></Button>
          </Reveal>
        </div>

        <HeroFlow />

        <Section id="about" title="What Aegis means" lead="In Greek myth the aegis was the shield of Zeus and Athena. It did not attack. It stood between the god and whatever was coming.">
          <div className="grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-8 sm:grid-cols-2">
            {about.map(([name, body], i) => (
              <Reveal key={name} delay={(i % 2) * 60}>
                <h3 className="font-medium">{name}</h3>
                <p className="mt-1.5 text-sm text-muted-foreground">{body}</p>
              </Reveal>
            ))}
          </div>
          <p className="mt-10 text-sm"><a className="underline underline-offset-4" href="#/docs/what-is-aegis">Read the full explanation</a></p>
        </Section>

        <Section id="workflow" title="Follow one event through the daemon" lead="Analysis happens off to the side. Once a process earns a policy, its later events skip analysis because the policy is already in force. The optional inline guard can refuse a flagged process's file opens before they happen; blocking everything inside the kernel with eBPF is still ahead.">
          <Workflow />
        </Section>

        <Section title="Responses that scale with confidence" lead="The score picks the tier, and only after the same process has been anomalous three times.">
          <div className="grid grid-cols-[minmax(0,1fr)] gap-4 md:grid-cols-3">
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
          <dl className="grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-8 sm:grid-cols-2 lg:grid-cols-3">
            {guardrails.map(([name, body], i) => (
              <Reveal key={name} delay={(i % 3) * 60}>
                <dt className="font-medium">{name}</dt>
                <dd className="mt-1.5 text-sm text-muted-foreground">{body}</dd>
              </Reveal>
            ))}
          </dl>
        </Section>

        <Section id="self-host" title="Self-hosted by design" lead="Nothing of ours sits in the loop. Detection and decisions happen on the machine being protected, and the secret keys stay with you.">
          <div className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-2">
            <Reveal>
              <Card className="h-full gap-4 px-6 sm:flex-row sm:items-start">
                <Server className="size-5 shrink-0 text-signal" />
                <div className="min-w-0 text-sm">
                  <p className="font-medium">Install on Linux, watch-only</p>
                  <pre className="mt-3 overflow-x-auto rounded-lg bg-background p-4 font-mono text-xs leading-6">{`# your own computer: make the keys
./aegisd keygen --out aegis-keys

# the protected machine: copy only the .pub files
curl -LO ${DOWNLOAD}/aegisd-v${VERSION}-x86_64-unknown-linux-gnu.tar.gz
mkdir aegis && tar -xzf aegisd-v${VERSION}-*.tar.gz -C aegis
sudo ./aegis/install.sh \\
  --operator-pub operator.pub \\
  --recovery-pub recovery.pub --watch /home`}</pre>
                  <p className="mt-3 text-muted-foreground">Needs systemd and kernel 5.17 or later. <a className="underline underline-offset-4" href={`${REPO}/releases/tag/v${VERSION}`}>Full steps and checksums</a>.</p>
                </div>
              </Card>
            </Reveal>
            <Reveal delay={60}>
              <Card className="h-full gap-4 px-6 sm:flex-row sm:items-start">
                <Download className="size-5 shrink-0 text-signal" />
                <div className="min-w-0 text-sm">
                  <p className="font-medium">Try it with pretend events, anywhere</p>
                  <pre className="mt-3 overflow-x-auto rounded-lg bg-background p-4 font-mono text-xs leading-6">{`# unpack the file for your system, then
./aegisd daemon --simulate`}</pre>
                  <p className="mt-3 text-muted-foreground">Touches nothing. Works on Linux and Windows; live monitoring and enforcement are Linux only. macOS downloads are paused for now. The Windows program is not code-signed, so your system may warn you.</p>
                </div>
              </Card>
            </Reveal>
          </div>
        </Section>

        <Section title="Roadmap">
          <Roadmap />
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
