import { describe, expect, it } from "vitest"
import { decide, tierFor } from "./engine"
import { runScenario, scenarios } from "./scenarios"

const run = (id: string) => runScenario(scenarios.find((s) => s.id === id)!)

describe("tierFor", () => {
  it("maps the design thresholds", () => {
    expect([0.49, 0.5, 0.74, 0.75, 0.89, 0.9].map(tierFor)).toEqual([0, 1, 1, 2, 2, 3])
  })
})

describe("decide", () => {
  it("needs three anomalous events before containing", () => {
    let d = decide({ streak: 0, tier: 0 }, 0.95, 0)
    d = decide(d.state, 0.95, 0)
    expect(d.state.tier).toBe(0)
    expect(decide(d.state, 0.95, 0).outcome).toBe("contain")
  })
  it("holds the streak in the observation band and clears it when benign", () => {
    expect(decide({ streak: 2, tier: 0 }, 0.4, 0).state.streak).toBe(2)
    expect(decide({ streak: 2, tier: 0 }, 0.2, 0).state.streak).toBe(0)
  })
  it("never lowers an active tier", () => {
    expect(decide({ streak: 3, tier: 3 }, 0.1, 0).state.tier).toBe(3)
  })
})

describe("scenarios", () => {
  it.each([
    ["ransomware", 3],
    ["beacon", 2],
    ["spike", 0],
    ["benign", 0],
  ] as const)("%s ends at tier %i", (id, tier) => {
    expect(run(id).at(-1)!.state.tier).toBe(tier)
  })
  it("sends events after containment down the fast path", () => {
    expect(run("ransomware").at(-1)!.fastPath).toBe(true)
  })
})
