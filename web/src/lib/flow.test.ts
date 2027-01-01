import { describe, expect, it } from "vitest"
import { buildFlow, pointAt, snapshot, START } from "./flow"

describe.each([["wide", false], ["tall", true]])("%s hero flow", (_, vertical) => {
  const flow = buildFlow(vertical)
  const times = Array.from({ length: 1200 }, (_, i) => 60 + i * 0.05)
  const shots = times.map((t) => snapshot(flow, t))

  it("joins every route from a source to its gate", () => {
    for (const route of flow.routes.flat(2)) {
      expect(route.score).toBeLessThan(route.decide)
      expect(route.decide).toBeLessThan(route.gate)
      const [x, y] = pointAt(route, route.decide)
      expect(x).toBeCloseTo(flow.nodes.decide[0])
      expect(y).toBeCloseTo(flow.nodes.decide[1])
    }
  })

  it("responds only once three anomalous events are counted", () => {
    shots.forEach((s, i) => {
      if (s.response > 0 && !shots[i - 1]?.response && i > 0) expect(s.streak).toBe(3)
    })
  })

  it("shows every response and a cleared streak within a minute", () => {
    expect(new Set(shots.map((s) => s.response))).toEqual(new Set([0, 1, 2, 3]))
    expect(new Set(shots.map((s) => s.streak))).toEqual(new Set([0, 1, 2, 3]))
  })

  it("opens on a frozen program", () => {
    expect(snapshot(flow, START)).toMatchObject({ response: 3, streak: 3 })
  })

  it("stays within the pool of drawn dots", () => {
    expect(Math.max(...shots.map((s) => s.dots.length))).toBeLessThanOrEqual(56)
  })
})
