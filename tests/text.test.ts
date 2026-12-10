import { describe, expect, it } from "vitest"

import { restAfterWhitespace, trimTrailing } from "../src/utils/text"

// Seeded, so a failure names an input that reproduces.
function generator(seed: number) {
  let state = seed >>> 0
  const next = (n: number) => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) % n
  }
  return (tokens: readonly string[], maxTokens: number) => {
    let s = ""
    for (let i = next(maxTokens); i > 0; i--) s += tokens[next(tokens.length)]
    return s
  }
}

const SPACES = [" ", "\t", "\v", "\f", " ", "﻿"]
const LINE_BREAKS = ["\n", "\r", " ", " "]

describe("text helpers match the regexes they replace", () => {
  it("trimTrailing", () => {
    const gen = generator(1)
    for (let i = 0; i < 20_000; i++) {
      const s = gen(["\\", "/", "a", " ", "\\\\", "//"], 10)
      expect(trimTrailing(s, "\\"), JSON.stringify(s)).toBe(s.replace(/\\+$/, ""))
      expect(trimTrailing(s, "/"), JSON.stringify(s)).toBe(s.replace(/\/+$/, ""))
    }
  })

  it("restAfterWhitespace", () => {
    const gen = generator(2)
    for (let i = 0; i < 20_000; i++) {
      const s = gen(["=", "x", "-", '"', ...SPACES, ...LINE_BREAKS], 10)
      expect(restAfterWhitespace(s, 0, false), JSON.stringify(s)).toBe(s.match(/^\s*(.+)$/)?.[1] ?? null)
      expect(restAfterWhitespace(s, 0, true), JSON.stringify(s)).toBe(s.match(/^\s*(.*)$/)?.[1] ?? null)
    }
  })

  it("runs in linear time on long runs", () => {
    const start = Date.now()
    expect(trimTrailing(`${"\\".repeat(200_000)}a`, "\\")).toHaveLength(200_001)
    expect(trimTrailing(`a${"/".repeat(200_000)}b`, "/")).toHaveLength(200_002)
    expect(restAfterWhitespace(`${" ".repeat(200_000)}x y`, 0, false)).toBeNull()
    expect(Date.now() - start).toBeLessThan(5000)
  })
})
