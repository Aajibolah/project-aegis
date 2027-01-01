import { Pause, Play } from "lucide-react"
import { useEffect, useMemo, useRef, useState } from "react"
import { Button } from "@/components/ui/button"
import { buildFlow, EXITS, snapshot, SOURCES, START, type Tone } from "@/lib/flow"
import { useInView, useMediaQuery, useReducedMotion } from "@/lib/hooks"
import { cn } from "@/lib/utils"

const stages = [
  { name: "Watch", body: "Files, programs, connections, DNS, SSH logins and commands are followed as they happen." },
  { name: "Learn", body: "Low-scoring activity loops back and teaches Aegis what normal looks like here. Anything suspicious is kept out." },
  { name: "Score", body: "Each event gets a score from 0 to 1. Green is ordinary. Amber and red are not." },
  { name: "Decide", body: "One odd event is let through. Three from the same process bring a response." },
  { name: "Contain", body: "The score picks the answer: raise an alert, block new connections, or freeze the program until you release it." },
]

const STAGE_MS = 5500
const POOL = 56
const toneVar: Record<Tone, string> = { raw: "var(--muted-foreground)", 0: "var(--signal)", 1: "var(--tier1)", 2: "var(--tier2)", 3: "var(--tier3)" }
const responseVars = [toneVar[0], toneVar[1], toneVar[2], toneVar[3]]

export function HeroFlow() {
  const vertical = useMediaQuery("(max-width: 767px)")
  const flow = useMemo(() => buildFlow(vertical), [vertical])
  const reduced = useReducedMotion()
  const [wantsPlay, setWantsPlay] = useState<boolean | null>(null)
  const playing = wantsPlay ?? !reduced
  const [touring, setTouring] = useState(true)
  const [stage, setStage] = useState(0)
  const [ref, inView] = useInView<HTMLDivElement>({ threshold: 0.1 })
  const svg = useRef<SVGSVGElement>(null)
  const clock = useRef(START)

  useEffect(() => {
    const root = svg.current
    if (!root) return
    const dots = [...root.querySelectorAll<SVGGElement>("[data-dot]")]
    const pips = [...root.querySelectorAll<SVGElement>("[data-pip]")]
    const ticks = [...root.querySelectorAll<SVGElement>("[data-tick]")]
    const gates = [...root.querySelectorAll<SVGElement>("[data-gate]")]

    const draw = () => {
      const s = snapshot(flow, clock.current)
      dots.forEach((g, i) => {
        const dot = s.dots[i]
        g.style.opacity = dot ? String(dot.opacity) : "0"
        if (!dot) return
        g.style.color = toneVar[dot.tone]
        const [line, circle] = g.children
        line.setAttribute("d", `M${dot.tail[0]} ${dot.tail[1]}L${dot.head[0]} ${dot.head[1]}`)
        circle.setAttribute("cx", String(dot.head[0]))
        circle.setAttribute("cy", String(dot.head[1]))
      })
      pips.forEach((p, i) => p.setAttribute("data-on", String(i < s.streak)))
      ticks.forEach((t, i) => t.setAttribute("data-on", String(i <= s.scored)))
      gates.forEach((g, i) => g.setAttribute("data-on", String(i + 1 === s.response)))
    }

    draw()
    if (!playing || !inView) return
    let id = 0
    let last = performance.now()
    const loop = (now: number) => {
      // A background tab can pause for minutes; do not jump ahead afterwards.
      clock.current += Math.min((now - last) / 1000, 0.1)
      last = now
      draw()
      id = requestAnimationFrame(loop)
    }
    id = requestAnimationFrame(loop)
    return () => cancelAnimationFrame(id)
  }, [flow, playing, inView])

  useEffect(() => {
    if (!playing || !inView || !touring) return
    const id = window.setTimeout(() => setStage((s) => (s + 1) % stages.length), STAGE_MS)
    return () => window.clearTimeout(id)
  }, [playing, inView, touring, stage])

  const { nodes, lines } = flow
  const zone = (...on: number[]) => cn("flow-zone", on.includes(stage) && "flow-zone-on")
  const nodeList = [nodes.watch, nodes.learn, nodes.score, nodes.decide]
  const labelAt = (i: number) => {
    const [x, y] = nodeList[i] ?? (vertical ? [214, 566] : [1020, 0])
    return vertical
      ? { left: `${((i < 4 ? x + 42 : x) / flow.width) * 100}%`, top: `${(y / flow.height) * 100}%`, transform: "translateY(-50%)" }
      : { left: `${(x / flow.width) * 100}%`, top: "4%", transform: "translate(-50%, -50%)" }
  }

  return (
    <div ref={ref} role="group" aria-label="How Aegis handles an event, stage by stage" className="flow overflow-hidden pt-4 pb-16">
      <div className="flow-fade">
        <div className="relative mx-auto w-full max-w-[420px] md:max-w-[1200px]" style={{ aspectRatio: `${flow.width} / ${flow.height}` }}>
          <svg ref={svg} viewBox={`0 0 ${flow.width} ${flow.height}`} className="absolute inset-0 size-full overflow-visible" fill="none" aria-hidden>
            <g className={zone(0)}>
              {lines.sources.map((d) => <path key={d} d={d} className="flow-line" />)}
              {flow.sourceLabels.map(([x, y], i) => (
                <text key={SOURCES[i]} x={x} y={y} textAnchor={vertical ? "middle" : "start"} className="flow-text">{SOURCES[i]}</text>
              ))}
            </g>
            <g className={zone(1, 2, 3)}>{lines.strands.map((d) => <path key={d} d={d} className="flow-line" />)}</g>
            <g className={zone(1)}><path d={lines.learn} className="flow-line" strokeDasharray="3 5" /></g>
            <g className={zone(4)}>{lines.exits.map((d) => <path key={d} d={d} className="flow-line" />)}</g>

            {Array.from({ length: POOL }, (_, i) => (
              <g key={i} data-dot="" style={{ opacity: 0 }}>
                <path stroke="currentColor" strokeWidth={2} strokeLinecap="round" opacity={0.35} />
                <circle r={3.2} fill="currentColor" />
              </g>
            ))}

            {nodeList.map(([x, y], i) => (
              <g key={i} transform={`translate(${x} ${y})`} className={cn("flow-node", stage === i && "flow-node-on")}>
                <circle r={20} />
                {i === 0 && <><path d="M-10 0Q0 -10 10 0Q0 10 -10 0Z" className="flow-glyph" /><circle r={2.5} className="flow-solid" /></>}
                {i === 1 && <><circle r={10} className="flow-glyph" strokeDasharray="12 4" /><circle r={2.5} className="flow-solid" /></>}
                {i === 2 && responseVars.map((color, k) => (
                  <rect key={k} data-tick="" x={-10 + k * 5.5} y={4 - k * 4} width={3.5} height={4 + k * 4} rx={1} style={{ fill: color }} className="flow-lamp" />
                ))}
                {i === 3 && [-8, 0, 8].map((dx) => <circle key={dx} data-pip="" cx={dx} r={2.8} style={{ fill: toneVar[1], stroke: "none" }} className="flow-lamp" />)}
              </g>
            ))}

            <g className={zone(4)}>
              {flow.gates.map(([x, y], i) => (
                <g key={EXITS[i]} transform={`translate(${x} ${y})`}>
                  {i > 0 && (
                    <g data-gate="" className="flow-gate" style={{ color: responseVars[i] }}>
                      {i === 1 && <circle r={10} />}
                      {i === 2 && <path d={vertical ? "M-13 9H13" : "M9 -13V13"} strokeWidth={3} strokeLinecap="round" />}
                      {i === 3 && <rect x={-10} y={-10} width={20} height={20} rx={5} />}
                    </g>
                  )}
                  <text
                    x={vertical ? (i < 2 ? -8 : 0) : i < 2 ? 18 : 22}
                    y={vertical ? 28 : i < 2 ? -9 : 4}
                    textAnchor={vertical ? (i < 2 ? "end" : "middle") : "start"}
                    className="flow-text"
                  >
                    {EXITS[i]}
                  </text>
                </g>
              ))}
            </g>
          </svg>

          {stages.map((s, i) => (
            <button
              key={s.name}
              type="button"
              aria-pressed={stage === i}
              onClick={() => {
                setStage(i)
                setTouring(false)
              }}
              style={labelAt(i)}
              className={cn(
                "absolute flex h-8 items-center gap-1.5 rounded-md px-2.5 text-sm font-medium whitespace-nowrap transition-colors duration-300 outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
                stage === i ? "text-foreground" : "text-muted-foreground",
              )}
            >
              <span className={cn("font-mono text-xs transition-colors duration-300", stage === i && "text-signal")}>{i + 1}</span>
              {s.name}
            </button>
          ))}
        </div>
      </div>

      <div className="mx-auto mt-6 flex max-w-5xl items-start justify-between gap-4 px-5">
        <p key={stage} className="swap min-h-18 max-w-xl text-sm text-muted-foreground sm:min-h-10">
          <span className="font-medium text-foreground">{stages[stage].name}.</span> {stages[stage].body}
        </p>
        <Button
          size="icon-sm"
          variant="outline"
          aria-label={playing ? "Pause animation" : "Play animation"}
          onClick={() => {
            setWantsPlay(!playing)
            if (!playing) setTouring(true)
          }}
        >
          {playing ? <Pause /> : <Play />}
        </Button>
      </div>
    </div>
  )
}
