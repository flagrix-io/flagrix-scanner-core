import { describe, expect, it } from "vitest"

import {
  delimitedBlocks,
  firstEnclosed,
  matchFollowedBy,
  matchFollowedWithin,
  quoteForDisplay,
  restAfterWhitespace,
  sliceWhole,
  splitOnOr,
  stripDelimiters,
  trimTrailing,
} from "../src/utils/text"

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

describe("content-check helpers match the regexes they replace", () => {
  it("splitOnOr", () => {
    const gen = generator(3)
    for (let i = 0; i < 20_000; i++) {
      const s = gen(["||", "|", " ", "\t", "1.0.0", "^2", "x", ...SPACES], 10)
      expect(splitOnOr(s), JSON.stringify(s)).toEqual(s.split(/\s*\|\|\s*/))
    }
  })

  it("matchFollowedBy", () => {
    const gen = generator(4)
    const pairs: Array<[RegExp, RegExp, RegExp, boolean]> = [
      [/(?:curl|wget|fetch)[\s\S]*\.(?:exe|sh|py|bin|dmg|pkg|msi|dll)/i, /(?:curl|wget|fetch)/gi, /\.(?:exe|sh|py|bin|dmg|pkg|msi|dll)/i, false],
      [/(?:cd|pushd)[\s\S]*node_modules/i, /(?:cd|pushd)/gi, /node_modules/i, false],
      [/(?:>|>>|tee)[\s\S]*(?:package\.json|index\.js|\.\.\/)/i, /(?:>|>>|tee)/gi, /(?:package\.json|index\.js|\.\.\/)/i, false],
      [/raw\.githubusercontent\.com.*\.(exe|bat|ps1|sh)/i, /raw\.githubusercontent\.com/gi, /\.(exe|bat|ps1|sh)/i, true],
    ]
    const tokens = ["curl", "WGET", "fetch", "cd", "pushd", ">", ">>", "tee", ".sh", ".EXE", "node_modules", "package.json",
      "index.js", "../", "raw.githubusercontent.com", ".bat", "x", " ", ...LINE_BREAKS]
    for (let i = 0; i < 20_000; i++) {
      const s = gen(tokens, 8)
      for (const [original, first, then, sameLine] of pairs) {
        expect(matchFollowedBy(s, first, then, sameLine), `${original} ${JSON.stringify(s)}`).toBe(original.test(s))
      }
    }
  })

  it("matchFollowedWithin", () => {
    const gen = generator(5)
    const pairs: Array<[RegExp, RegExp, RegExp]> = [
      [/(?:disable|turn off|bypass)[\s\w]*(?:antivirus|firewall|security|protection)/i, /(?:disable|turn off|bypass)/gi, /(?:antivirus|firewall|security|protection)/gi],
      [/(?:admin|root|sudo)[\s\w]*(?:rights|privileges|access|permission)/i, /(?:admin|root|sudo)/gi, /(?:rights|privileges|access|permission)/gi],
      [/(?:100%|totally|completely|absolutely)[\s\w]*(?:safe|secure|trusted|legit)/i, /(?:100%|totally|completely|absolutely)/gi, /(?:safe|secure|trusted|legit)/gi],
      [/(?:millions?|thousands?)[\s\w]*(?:downloads?|users?|stars?)/i, /(?:million|thousand)/gi, /(?:downloads?|users?|stars?)/gi],
    ]
    const tokens = ["disable", "turn off", "bypass", "antivirus", "admin", "root", "rights", "access", "100%", "totally",
      "safe", "trusted", "millions", "million", "thousand", "stars", "star", "users", "s", "a", "1", " ", ".", "-", "%", ...LINE_BREAKS]
    for (let i = 0; i < 20_000; i++) {
      const s = gen(tokens, 8)
      for (const [original, first, then] of pairs) {
        expect(matchFollowedWithin(s, first, /[^\s\w]/g, then), `${original} ${JSON.stringify(s)}`).toBe(original.test(s))
      }
    }
  })

  it("firstEnclosed", () => {
    const gen = generator(6)
    const tokens = ["install_requires", " ", "=", "[", "]", "/Producer", "(", ")", "12", "0", " path=", "\n", "x", "'a'"]
    for (let i = 0; i < 20_000; i++) {
      const s = gen(tokens, 10)
      const at = JSON.stringify(s)
      expect(firstEnclosed(s, /install_requires\s*=\s*\[/g, "]", 0, 3), at).toBe(
        s.match(/install_requires\s*=\s*\[([^\]]{0,3})\]/)?.[1] ?? null
      )
      expect(firstEnclosed(s, /\/Producer\s*\(/gi, ")", 1), at).toBe(s.match(/\/Producer\s*\(([^)]+)\)/i)?.[1] ?? null)
      expect(firstEnclosed(s, /(?<!\d)\d+ path=/g, "\n"), at).toBe(s.match(/\d+ path=([^\n]*)\n/)?.[1] ?? null)
    }
  })

  it("delimitedBlocks and stripDelimiters", () => {
    const gen = generator(7)
    const delimiters: Array<[string, string, RegExp, RegExp]> = [
      ["/*", "*/", /\/\*[\s\S]*?\*\//g, /^\/\*\s*|\s*\*\/$/g],
      ["<#", "#>", /<#[\s\S]*?#>/g, /^<#\s*|\s*#>$/g],
      ['"""', '"""', /"""[\s\S]*?"""/g, /^"""\s*|\s*"""$/g],
      ["'''", "'''", /'''[\s\S]*?'''/g, /^'''\s*|\s*'''$/g],
    ]
    const tokens = ["/*", "*/", "*", "/", "<#", "#>", "#", "<", '"', "'", '"""', "'''", "a", ...SPACES, ...LINE_BREAKS]
    for (let i = 0; i < 20_000; i++) {
      const s = gen(tokens, 8)
      for (const [open, close, block, strip] of delimiters) {
        expect(delimitedBlocks(s, open, close), `${open} ${JSON.stringify(s)}`).toEqual(s.match(block) ?? [])
        expect(stripDelimiters(s, open, close), `${open} ${JSON.stringify(s)}`).toBe(s.replace(strip, ""))
      }
    }
  })

  it("runs in linear time on crafted input", () => {
    // Each of these took seconds through the regex it replaces.
    const start = Date.now()
    expect(splitOnOr(`1${" ".repeat(200_000)}x`)).toHaveLength(1)
    expect(matchFollowedBy("cd".repeat(200_000), /(?:cd|pushd)/gi, /node_modules/i)).toBe(false)
    expect(matchFollowedBy(">".repeat(200_000), /(?:>|>>|tee)/gi, /(?:package\.json|index\.js|\.\.\/)/i)).toBe(false)
    expect(matchFollowedBy("wget".repeat(100_000), /(?:curl|wget|fetch)/gi, /\.(?:exe|sh)/i)).toBe(false)
    expect(matchFollowedWithin("admin ".repeat(100_000), /(?:admin|root|sudo)/gi, /[^\s\w]/g, /rights/gi)).toBe(false)
    expect(firstEnclosed("install_requires=[".repeat(50_000), /install_requires\s*=\s*\[/g, "]", 0, 20_000)).toBeNull()
    expect(firstEnclosed(`${"0".repeat(200_000)}\n`, /(?<!\d)\d+ path=/g, "\n")).toBeNull()
    expect(delimitedBlocks("/*a".repeat(200_000), "/*", "*/")).toEqual([])
    expect(stripDelimiters(`/* a${" ".repeat(200_000)}a */`, "/*", "*/")).toHaveLength(200_002)
    expect(Date.now() - start).toBeLessThan(5000)
  })
})
