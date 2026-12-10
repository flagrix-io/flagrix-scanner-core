import { describe, expect, it } from "vitest"

import { quoteForDisplay, restAfterWhitespace, sliceWhole, trimTrailing } from "../src/utils/text"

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

describe("sliceWhole", () => {
  it("cuts at the limit, one earlier when that would split a surrogate pair", () => {
    expect(sliceWhole("abc", 5)).toBe("abc")
    expect(sliceWhole("abcdef", 3)).toBe("abc")
    // U+1F600 is two UTF-16 units: a cut between them drops both.
    expect(sliceWhole("ab\u{1F600}c", 3)).toBe("ab")
    expect(sliceWhole("ab\u{1F600}c", 4)).toBe("ab\u{1F600}")
    // A lone surrogate isn't half of a pair, so it's kept.
    expect(sliceWhole("ab\ud83dc", 3)).toBe("ab\ud83d")
    expect(sliceWhole("ab\ude00c", 3)).toBe("ab\ude00")
  })
})

describe("quoteForDisplay", () => {
  it("quotes text as JSON, with controls, separators and format characters as \\uXXXX", () => {
    expect(quoteForDisplay("src/a b.js")).toBe('"src/a b.js"')
    expect(quoteForDisplay('a\\b"c')).toBe(String.raw`"a\\b\"c"`)
    expect(quoteForDisplay("\u001b[2J\n\t")).toBe(String.raw`"\u001b[2J\n\t"`)
    expect(quoteForDisplay("\u007f\u0085\u009b")).toBe(String.raw`"\u007f\u0085\u009b"`)
    expect(quoteForDisplay("a\u2028b\u2029c")).toBe(String.raw`"a\u2028b\u2029c"`)
    // Bidi override, zero-width space, soft hyphen, BOM and a Unicode tag.
    expect(quoteForDisplay("\u202eexe.txt\u200b\u00ad\ufeff\u{E0041}")).toBe(
      String.raw`"\u202eexe.txt\u200b\u00ad\ufeff\udb40\udc41"`
    )
    // Other non-ASCII text stays readable.
    expect(quoteForDisplay("café/\u{1F600}")).toBe('"café/\u{1F600}"')
  })
})
