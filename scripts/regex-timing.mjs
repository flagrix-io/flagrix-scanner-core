#!/usr/bin/env node
/**
 * Times every regex the scanner can run against adversarial inputs, to catch
 * patterns that go super-linear on a crafted line.
 *
 *   npm run build && node scripts/regex-timing.mjs [--rules signatures.json]... [--json out.json]
 *
 * Patterns come from four places:
 * - every regex literal in src/ (read with the TypeScript parser),
 * - every regex src/ builds at runtime (`new RegExp`, caught while dist/
 *   loads and while it scans a small tree),
 * - the `pattern` of each rule in tests/ (the self-contained signature set),
 * - the `yaraRules` of any signature file passed with --rules.
 *
 * Inputs are built from each pattern's own structure: a prefix the pattern
 * can match, then one piece of it (a literal run, a character a class allows,
 * one branch of an alternation) repeated, with no ending, so the match fails
 * at the end. The repeated prefixes, alternating separators and near-matches
 * that trip backtracking regexes all have this shape. Prefixes come from one
 * string the pattern could match per branch of each alternation, so a slow
 * second branch, like `unlink(` repeated in `rm -rf …|unlink\(…`, is tried
 * too.
 *
 * Each pattern runs in its own child process, killed after 60 s. Every shape
 * runs at 8k characters; the slowest are rerun at 16k and 100k, and the
 * slowest of those at 1M, unless the growth seen so far says that run would
 * pass the guard. Patterns are flagged when time grows clearly faster than
 * the input (over 4x per doubling, or 25x from 8k to 100k) and the run takes
 * over 50 ms.
 *
 * Exits 1 when a pattern from src/ is flagged, unless BOUNDED_INPUT lists it
 * with the reason its input can't grow. Flagged rule patterns are listed but
 * don't fail the run: they belong to flagrix-detection-rules. It takes a few
 * minutes; --only <regex> times just the patterns whose source matches.
 */
import { fork } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const GUARD_MS = 60_000
const PROBE = 8_000
const SIZES = [16_000, 100_000, 1_000_000]
const MAX_SHAPES = 4000
const MAX_BRANCH_SKELETONS = 40

/**
 * Super-linear on their own, but only ever run on input of bounded length,
 * so they can't stall a scan. Each says why.
 */
const BOUNDED_INPUT = new Map([
  [
    String.raw`\b(?:send|post|emit|upload|transmit|report|collect|capture|record|store|save)\w*\s*\([^)]*\b[A-Za-z_$][\w$]*\.(?:key|code|keyCode|which)\b`,
    "keyboard sink: run only on one listener's handler, at most 2,000 characters (MAX_KEYBOARD_HANDLER_CHARS)",
  ],
  [
    String.raw`"((?:[^"\\]|\\.)*)"`,
    "MCP args: run only on the text inside one `\"args\": [...]`, at most 500 characters (RUNTIME_ARGS_FORM)",
  ],
])

// ─── Child: time one pattern ─────────────────────────────────────────────────

if (process.argv[2] === "--child") {
  process.on("message", ({ source, flags }) => {
    const send = (msg) => process.send(msg)
    let shapes
    try {
      shapes = buildShapes(source, flags)
    } catch (error) {
      send({ kind: "error", message: String(error) })
      process.exit(0)
    }
    const timeOne = (shape, n) => {
      const input = makeInput(shape, n)
      const re = new RegExp(source, flags)
      const start = performance.now()
      run(re, input)
      return performance.now() - start
    }
    // Probe every shape at 8k, keeping total probe time bounded.
    const probed = []
    let spent = 0
    for (const shape of shapes) {
      const ms = timeOne(shape, PROBE)
      probed.push({ shape, ms })
      spent += ms
      if (spent > 15_000) break
    }
    probed.sort((a, b) => b.ms - a.ms)
    send({ kind: "probe", shapes: shapes.length, probed: probed.length, worst: describe(probed[0]?.shape), ms: probed[0]?.ms ?? 0 })
    for (const { shape, ms: base } of probed.slice(0, 5)) {
      // Until two sizes have run, assume a slow probe is cubic.
      let last = { n: PROBE, ms: base, growth: base > 50 ? 3 : 1 }
      for (const n of SIZES) {
        // Predict from the growth so far, assuming at least linear, and skip
        // a run that would likely pass the guard.
        const exponent = Math.max(1, last.growth)
        const predicted = last.ms * Math.pow(n / last.n, exponent)
        if (predicted > GUARD_MS / 2) {
          send({ kind: "skip", shape: describe(shape), n, predicted })
          break
        }
        send({ kind: "start", shape: describe(shape), n })
        // A run in this range is retimed once and the faster kept, so a
        // garbage-collection pause doesn't read as growth.
        let ms = timeOne(shape, n)
        if (ms > 20 && ms < 2000) ms = Math.min(ms, timeOne(shape, n))
        const growth = last.ms > 1 ? Math.log(ms / last.ms) / Math.log(n / last.n) : 1
        send({ kind: "time", shape: describe(shape), n, ms })
        last = { n, ms, growth }
      }
    }
    send({ kind: "done" })
    process.exit(0)
  })
} else if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  await main()
}

function run(re, input) {
  if (!re.global && !re.sticky) return re.test(input)
  let count = 0
  re.lastIndex = 0
  let m
  while ((m = re.exec(input)) !== null) {
    count++
    if (m[0] === "") re.lastIndex++
  }
  return count
}

function makeInput({ prefix, pump, suffix }, n) {
  const room = Math.max(0, n - prefix.length - suffix.length)
  const body = pump.repeat(Math.ceil(room / pump.length)).slice(0, room)
  return prefix + body + suffix
}

function describe(shape) {
  if (!shape) return ""
  const show = (s) => JSON.stringify(s.length > 40 ? `${s.slice(0, 40)}…` : s)
  return `${show(shape.prefix)} + ${show(shape.pump)}×n${shape.suffix ? ` + ${show(shape.suffix)}` : ""}`
}

// ─── Shapes from a pattern's structure ──────────────────────────────────────

/** Characters tried against every class, `.` and escape in a pattern. */
const POOL = [
  "a", "A", "z", "0", "1", "_", " ", "\t", "\n", "\r", "-", ".", "/", "\\", ":", ";", ",", "\"", "'", "`",
  "=", "@", "(", ")", "[", "]", "{", "}", "<", ">", "$", "#", "!", "?", "*", "+", "%", "&", "|", "~", "^",
  "x", "é", " ", " ",
]

function parse(src) {
  let i = 0
  const peek = () => src[i]
  const atomText = () => {
    // One atom's source text, for testing which POOL characters it accepts.
    const start = i
    if (src[i] === "\\") {
      i += 2
      if (src[i - 1] === "u" && src[i] === "{") while (src[i] !== "}") i++, i === src.length && (i = src.length)
      else if (src[i - 1] === "u") i += 4
      else if (src[i - 1] === "x") i += 2
      else if (src[i - 1] === "c") i += 1
      else if (/[pP]/.test(src[i - 1]) && src[i] === "{") { while (src[i] !== "}") i++; i++ }
      return src.slice(start, i)
    }
    if (src[i] === "[") {
      i++
      if (src[i] === "^") i++
      if (src[i] === "]") i++
      while (i < src.length && src[i] !== "]") i += src[i] === "\\" ? 2 : 1
      i++
      return src.slice(start, i)
    }
    i++
    return src.slice(start, i)
  }
  const parseAlt = () => {
    const alts = [parseSeq()]
    while (peek() === "|") {
      i++
      alts.push(parseSeq())
    }
    return alts.length === 1 ? alts[0] : { t: "alt", alts }
  }
  const parseSeq = () => {
    const items = []
    while (i < src.length && peek() !== "|" && peek() !== ")") {
      let node
      const c = peek()
      if (c === "(") {
        i++
        let look = false
        if (src.startsWith("?:", i)) i += 2
        else if (src.startsWith("?=", i) || src.startsWith("?!", i)) { i += 2; look = true }
        else if (src.startsWith("?<=", i) || src.startsWith("?<!", i)) { i += 3; look = true }
        else if (src.startsWith("?<", i)) { i = src.indexOf(">", i) + 1 }
        const child = parseAlt()
        i++ // ")"
        node = look ? { t: "look" } : { t: "group", child }
      } else if (c === "^" || c === "$") {
        i++
        node = { t: "look" }
      } else if (c === "\\" && /[bB]/.test(src[i + 1])) {
        i += 2
        node = { t: "look" }
      } else if (c === "\\" && /[1-9]/.test(src[i + 1])) {
        i += 2
        while (/[0-9]/.test(src[i] ?? "")) i++
        node = { t: "look" }
      } else {
        node = { t: "atom", text: atomText() }
      }
      // Quantifier
      let min = 1
      let max = 1
      const q = peek()
      if (q === "*" || q === "+" || q === "?") {
        i++
        min = q === "+" ? 1 : 0
        max = q === "?" ? 1 : Infinity
      } else if (q === "{" && /^\{\d+(,\d*)?\}/.test(src.slice(i))) {
        const m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i))
        i += m[0].length
        min = Number(m[1])
        max = m[2] === undefined ? min : m[3] === "" ? Infinity : Number(m[3])
      }
      if (min !== 1 || max !== 1) {
        if (peek() === "?") i++
        node = { t: "q", child: node, min, max }
      }
      items.push(node)
    }
    return { t: "seq", items }
  }
  return parseAlt()
}

function samplesOf(text, flags) {
  if (!/^[\\[.]/.test(text)) return [text]
  try {
    const re = new RegExp(`^${text}$`, flags.replace(/[gy]/g, ""))
    return POOL.filter((c) => re.test(c))
  } catch {
    return ["a"]
  }
}

export function buildShapes(source, flags) {
  const tree = parse(source)
  const pieces = new Set()
  // Skeleton: one string the pattern could match, taking the first branch of
  // each alternation and, for each repeat, its smallest count ("min") or its
  // smallest non-zero one ("one"). Cuts mark where each node starts and ends.
  // `choice` picks another branch at one alternation: [node, branch index].
  const skeletonOf = (mode, choice = null) => {
    const bounds = new Set([0])
    let skeleton = ""
    const walk = (node) => {
      bounds.add(skeleton.length)
      if (node.t === "atom") {
        const samples = samplesOf(node.text, flags)
        skeleton += samples[0] ?? "a"
        for (const s of samples.slice(0, 12)) pieces.add(s)
      } else if (node.t === "seq") {
        for (const item of node.items) walk(item)
      } else if (node.t === "group") {
        walk(node.child)
      } else if (node.t === "alt") {
        const start = skeleton.length
        walk(choice && choice[0] === node ? node.alts[choice[1]] : node.alts[0])
        pieces.add(skeleton.slice(start))
        for (const alt of node.alts.slice(1, 30)) {
          const save = skeleton
          walk(alt)
          pieces.add(skeleton.slice(save.length))
          skeleton = save
        }
      } else if (node.t === "q") {
        const count = Math.min(mode === "min" ? node.min : Math.max(node.min, 1), 3)
        for (let k = 0; k < count; k++) walk(node.child)
      }
      bounds.add(skeleton.length)
    }
    walk(tree)
    return { skeleton, cuts: [...bounds].sort((a, b) => a - b) }
  }
  // Every alternation, found before any skeleton is built.
  const alternations = []
  const collect = (node) => {
    if (node.t === "alt") {
      alternations.push(node)
      node.alts.forEach(collect)
    } else if (node.t === "seq") node.items.forEach(collect)
    else if (node.t === "group" || node.t === "q") collect(node.child)
  }
  collect(tree)
  const skeletons = [skeletonOf("one"), skeletonOf("min")]
  // Then one skeleton per other branch, in pattern order, up to a cap so a
  // rule with many alternatives stays within MAX_SHAPES.
  for (const alt of alternations) {
    for (let k = 1; k < Math.min(alt.alts.length, 30) && skeletons.length < MAX_BRANCH_SKELETONS; k++) {
      skeletons.push(skeletonOf("one", [alt, k]))
    }
  }
  const prefixes = new Set()
  for (const { skeleton, cuts } of skeletons) {
    for (let a = 0; a < cuts.length; a++) {
      prefixes.add(skeleton.slice(0, cuts[a]))
      for (let b = a + 1; b < Math.min(cuts.length, a + 5); b++) {
        const piece = skeleton.slice(cuts[a], cuts[b])
        if (piece.length > 0 && piece.length <= 48) pieces.add(piece)
      }
    }
  }
  const pumpList = [...pieces].filter((p) => p.length > 0)
  const shapes = []
  const seen = new Set()
  const add = (prefix, pump, suffix = "") => {
    const key = `${prefix}\0${pump}\0${suffix}`
    if (!pump || seen.has(key) || shapes.length >= MAX_SHAPES) return
    seen.add(key)
    shapes.push({ prefix, pump, suffix })
  }
  for (const { skeleton, cuts } of skeletons) {
    // Natural continuations: the piece that follows each prefix.
    for (let a = 0; a < cuts.length; a++) {
      for (let b = a + 1; b < Math.min(cuts.length, a + 5); b++) {
        add(skeleton.slice(0, cuts[a]), skeleton.slice(cuts[a], cuts[b]))
      }
    }
    // Repeated prefixes, the whole skeleton, and the skeleton one short.
    for (const c of cuts) add("", skeleton.slice(0, c))
    add("", skeleton.slice(0, -1))
    add("", `${skeleton.slice(0, -1)}\n`)
  }
  for (const pump of pumpList) add("", pump)
  for (const prefix of prefixes) for (const pump of pumpList) add(prefix, pump)
  return shapes
}

// ─── Parent: collect patterns, run them, report ─────────────────────────────

async function main() {
  const args = process.argv.slice(2)
  const rulesFiles = []
  let jsonOut = null
  let only = null
  for (let k = 0; k < args.length; k++) {
    if (args[k] === "--rules") rulesFiles.push(args[++k])
    else if (args[k] === "--json") jsonOut = args[++k]
    else if (args[k] === "--only") only = new RegExp(args[++k])
  }

  const patterns = new Map()
  const record = (source, flags, where) => {
    const key = `/${source}/${flags}`
    const entry = patterns.get(key)
    if (entry) {
      if (!entry.where.includes(where) && entry.where.length < 6) entry.where.push(where)
    } else {
      patterns.set(key, { source, flags, where: [where] })
    }
  }

  const ts = (await import("typescript")).default
  const files = (dir) =>
    fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
      e.isDirectory() ? files(path.join(dir, e.name)) : e.name.endsWith(".ts") ? [path.join(dir, e.name)] : []
    )
  for (const file of files(path.join(ROOT, "src"))) {
    const sf = ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true)
    const visit = (node) => {
      if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) {
        const text = node.getText()
        const slash = text.lastIndexOf("/")
        const where = `${path.relative(ROOT, file)}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1}`
        record(text.slice(1, slash), text.slice(slash + 1), where)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }

  // Rule patterns in tests: the `pattern` of an object that also has an `id`.
  const testRules = []
  for (const file of files(path.join(ROOT, "tests"))) {
    const sf = ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true)
    const visit = (node) => {
      if (ts.isObjectLiteralExpression(node)) {
        const props = new Map(
          node.properties.filter(ts.isPropertyAssignment).map((p) => [p.name.getText(), p.initializer])
        )
        const init = props.get("pattern")
        const id = props.get("id")
        let value = null
        if (init && ts.isStringLiteral(init)) value = init.text
        else if (init && ts.isTaggedTemplateExpression(init) && ts.isNoSubstitutionTemplateLiteral(init.template)) {
          value = init.template.rawText
        }
        if (value !== null && id && ts.isStringLiteral(id)) {
          const where = `${path.relative(ROOT, file)}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1} (${id.text})`
          record(value, "gi", where)
          testRules.push({ id: id.text, pattern: value })
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }

  for (const file of rulesFiles) {
    const db = JSON.parse(fs.readFileSync(file, "utf8"))
    for (const rule of db.yaraRules ?? []) record(rule.pattern, "gi", `${path.basename(file)} (${rule.id})`)
  }

  // Regexes src/ builds at runtime, caught while dist/ loads and scans.
  const RealRegExp = globalThis.RegExp
  const caught = []
  globalThis.RegExp = new Proxy(RealRegExp, {
    construct(target, argList, newTarget) {
      const re = Reflect.construct(target, argList, newTarget === globalThis.RegExp ? target : newTarget)
      caught.push(re)
      return re
    },
    apply(target, thisArg, argList) {
      const re = Reflect.apply(target, thisArg, argList)
      caught.push(re)
      return re
    },
  })
  const dist = await import(pathToFileURL(path.join(ROOT, "dist", "index.js")).href)
  const tree = {
    "package.json": JSON.stringify({ name: "x", scripts: { postinstall: "node scripts/setup.js", prepare: "husky" } }),
    "scripts/setup.js": "const { exec } = require('child_process')\nfunction onKey(e) { return e }\ndocument.addEventListener('keydown', onKey)\n",
    ".husky/pre-commit": "npm run lint\n./scripts/check.sh\n",
    "scripts/check.sh": "echo ok\n",
    ".git/config": "[core]\n\thooksPath = tools/hooks\n\tfsmonitor = ./x\n",
    "tools/hooks/pre-push": "node scripts/setup.js\n",
    ".mcp.json": JSON.stringify({ mcpServers: { a: { command: "node", args: ["./scripts/setup.js"] } } }),
    "README.md": "# x\n",
    "src/index.ts": "export const a = 1\n",
  }
  await dist.scanFileTree(
    Object.entries(tree).map(([p, v]) => ({ path: p, size: v.length })),
    (entry) => tree[entry.path] ?? null,
    {
      signatures: {
        version: "timing",
        lastUpdated: new Date(0),
        maliciousPackages: [],
        knownBadHashes: [],
        yaraRules: [
          ...testRules,
          { id: "EXFIL_KEYLOGGER", pattern: "keydown", context: "keyboard-capture" },
        ].map((r) => ({ name: r.id, description: r.id, tags: [], severity: "low", ...r })),
      },
    }
  )
  globalThis.RegExp = RealRegExp
  for (const re of caught) record(re.source, re.flags, "runtime (dist)")

  const ruleSources = new Set(
    [...patterns.values()].filter((p) => p.where.some((w) => w.startsWith("tests/") || w.includes(".json ("))).map((p) => p.source)
  )
  let list = [...patterns.values()]
  if (only) list = list.filter((p) => only.test(p.source))
  console.error(`${list.length} distinct patterns; timing with a ${GUARD_MS / 1000} s guard each…`)

  const results = []
  const workers = Math.max(1, Math.min(4, os.cpus().length - 2))
  let next = 0
  let finished = 0
  const runOne = (p) =>
    new Promise((resolve) => {
      const child = fork(fileURLToPath(import.meta.url), ["--child"], { stdio: ["ignore", "ignore", "inherit", "ipc"] })
      const result = { ...p, times: [], skips: [], probe: null, guard: null, error: null }
      let current = null
      const timer = setTimeout(() => {
        result.guard = current ?? { n: PROBE, shape: "probe" }
        child.kill("SIGKILL")
      }, GUARD_MS)
      child.on("message", (msg) => {
        if (msg.kind === "probe") result.probe = msg
        else if (msg.kind === "start") current = msg
        else if (msg.kind === "time") { result.times.push(msg); current = null }
        else if (msg.kind === "skip") result.skips.push(msg)
        else if (msg.kind === "error") result.error = msg.message
      })
      child.on("exit", () => {
        clearTimeout(timer)
        resolve(result)
      })
      child.send({ source: p.source, flags: p.flags })
    })
  await Promise.all(
    Array.from({ length: workers }, async () => {
      while (next < list.length) {
        const p = list[next++]
        const r = await runOne(p)
        results.push(r)
        finished++
        if (r.guard || r.skips.length > 0) console.error(`  [${finished}/${list.length}] slow: /${p.source.slice(0, 80)}/`)
      }
    })
  )

  for (const r of results) {
    const at = (n) => Math.max(0, ...r.times.filter((t) => t.n === n).map((t) => t.ms))
    r.ms8k = r.probe?.ms ?? 0
    r.ms16k = at(16_000)
    r.ms100k = at(100_000)
    r.ms1m = at(1_000_000)
    const worst = [...r.times].sort((a, b) => b.ms - a.ms)[0]
    r.worstShape = worst?.shape ?? r.probe?.worst ?? ""
    const superLinear =
      r.guard !== null ||
      r.skips.length > 0 ||
      (r.ms16k > 50 && r.ms16k > 4 * r.ms8k) ||
      (r.ms100k > 50 && r.ms100k > 25 * Math.max(r.ms8k, 0.05)) ||
      (r.ms1m > 50 && r.ms1m > 25 * Math.max(r.ms100k, 0.05))
    r.verdict = r.error ? "error" : superLinear ? "SUPER-LINEAR" : "ok"
    // Patterns from src/ are the scanner's own; the rest are rules it
    // compiles at runtime (tests' signature set, --rules files), including
    // the copies with other flags it makes of them for evidence.
    r.origin =
      ruleSources.has(r.source) || r.where.some((w) => w.startsWith("tests/") || w.includes(".json (")) ? "rules" : "src"
    r.bounded = BOUNDED_INPUT.get(r.source) ?? null
  }
  results.sort((a, b) => (a.verdict === b.verdict ? b.ms100k - a.ms100k : a.verdict === "SUPER-LINEAR" ? -1 : 1))

  const fmt = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms.toFixed(1)} ms`)
  const slow = results.filter((r) => r.verdict === "SUPER-LINEAR")
  const failing = slow.filter((r) => r.origin === "src" && !r.bounded)
  console.log(
    `${results.length} patterns timed, ${slow.length} super-linear: ${failing.length} in src/, ` +
      `${slow.filter((r) => r.bounded).length} in src/ on bounded input, ` +
      `${slow.filter((r) => r.origin === "rules").length} in rules. ${results.filter((r) => r.error).length} errors.\n`
  )
  for (const r of slow) {
    const label = r.origin === "rules" ? "SUPER-LINEAR (rule)" : r.bounded ? "SUPER-LINEAR (bounded input)" : "SUPER-LINEAR"
    console.log(`${label} /${r.source.length > 120 ? `${r.source.slice(0, 120)}…` : r.source}/${r.flags}`)
    console.log(`  at ${r.where.join(", ")}`)
    if (r.bounded) console.log(`  ${r.bounded}`)
    console.log(`  worst shape ${r.worstShape}`)
    console.log(`  8k ${fmt(r.ms8k)} · 16k ${fmt(r.ms16k)} · 100k ${fmt(r.ms100k)} · 1M ${r.ms1m ? fmt(r.ms1m) : "not run"}`)
    if (r.guard) console.log(`  killed by the ${GUARD_MS / 1000} s guard at ${r.guard.n} chars on ${r.guard.shape}`)
    for (const s of r.skips) console.log(`  skipped ${s.n} chars on ${s.shape}: predicted ${fmt(s.predicted)}`)
  }
  const top = results.filter((r) => r.verdict !== "SUPER-LINEAR").sort((a, b) => b.ms1m - a.ms1m).slice(0, 10)
  console.log(`\nSlowest of the rest at 1M characters:`)
  for (const r of top) console.log(`  ${fmt(r.ms1m).padStart(9)}  /${r.source.slice(0, 90)}/${r.flags}  (${r.where[0]})`)
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2))
  process.exitCode = failing.length > 0 ? 1 : 0
}
