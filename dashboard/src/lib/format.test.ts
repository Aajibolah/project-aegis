import { describe, expect, it } from "vitest"
import { baseName, duration, parseUnlockToken, tokenFromHash } from "./format"

describe("format helpers", () => {
  it("reads the token from a dashboard link", () => {
    expect(tokenFromHash("#token=abc123")).toBe("abc123")
    expect(tokenFromHash("#workflow")).toBeNull()
    expect(tokenFromHash("")).toBeNull()
  })

  it("accepts only a token for the chosen incident", () => {
    const token = JSON.stringify({ payload: JSON.stringify({ incident_id: "inc-1" }), signature: "ab" })
    expect(parseUnlockToken(token, "inc-1").signature).toBe("ab")
    expect(() => parseUnlockToken(token, "inc-2")).toThrow(/inc-1/)
    expect(() => parseUnlockToken("nope", "inc-1")).toThrow(/not an Aegis/)
  })

  it("shortens paths and durations", () => {
    expect(baseName("/usr/bin/cargo")).toBe("cargo")
    expect(baseName("C:\\tools\\a.exe")).toBe("a.exe")
    expect([5, 65, 3700].map(duration)).toEqual(["5s", "1m 5s", "1h 1m"])
  })
})

describe("approving a program", () => {
  it("names the matching signing command and tool in its errors", async () => {
    const { signExemptCommand } = await import("./format")
    expect(signExemptCommand("inc-1", "m1")).toBe("aegisd sign-exempt --key operator.key --incident-id inc-1 --machine-id m1")
    expect(() => parseUnlockToken("nope", "inc-1", "sign-exempt")).toThrow(/sign-exempt/)
  })
})
