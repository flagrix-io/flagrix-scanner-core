/**
 * Which folder an install has to run in for a package.json's install scripts
 * to run. No Node imports, so it runs in the browser too.
 *
 * `npm install` (and yarn, pnpm and bun) at a folder runs the install scripts
 * of that folder's package.json and of every workspace package it declares.
 * A package.json further down that is not a workspace runs its own scripts
 * only when someone runs the install in its folder, the way a README's
 * `cd server && npm install` does.
 *
 * Everything here reads untrusted text, so it is bounded: patterns per
 * folder, segments per pattern, and a per-scan budget of matching steps.
 * Past the budget a folder is "unknown" and its findings keep their text.
 * No pattern becomes a regex.
 */

import { canonicalizePathSegment } from "./git-paths.js"

export type PackageManager = "npm" | "yarn" | "pnpm" | "bun"

/** Workspace patterns kept per folder. */
const MAX_WORKSPACE_PATTERNS = 200
/** Characters in one pattern. */
const MAX_PATTERN_LENGTH = 512
/** Segments in one pattern, after runs of `**` are collapsed. */
const MAX_PATTERN_SEGMENTS = 32
/** Matching steps per scan before folders turn "unknown". */
export const WORKSPACE_MATCH_BUDGET = 4_000_000

/** Matching steps left. Shared by every lookup in one scan. */
export interface MatchBudget {
  remaining: number
}

export function createMatchBudget(steps = WORKSPACE_MATCH_BUDGET): MatchBudget {
  return { remaining: steps }
}

class BudgetSpent extends Error {}

function spend(budget: MatchBudget, steps: number): void {
  budget.remaining -= steps
  if (budget.remaining < 0) throw new BudgetSpent("workspace match budget spent")
}

/** `workspaces` as npm, yarn and bun read it: an array, or yarn's `{ packages }`. */
export function workspacePatternsFromManifest(pkg: unknown): string[] {
  if (!pkg || typeof pkg !== "object") return []
  const declared = (pkg as { workspaces?: unknown }).workspaces
  const list = Array.isArray(declared)
    ? declared
    : declared && typeof declared === "object" && Array.isArray((declared as { packages?: unknown }).packages)
      ? ((declared as { packages: unknown[] }).packages)
      : []
  const kept: string[] = []
  for (let i = 0; i < list.length && kept.length < MAX_WORKSPACE_PATTERNS; i++) {
    const item = list[i]
    if (typeof item === "string") keepPattern(kept, item)
  }
  return kept
}

/**
 * The `packages` list of a pnpm-workspace.yaml: block items (`- "apps/*"`)
 * or a flow list (`packages: [apps/*, libs/*]`, on one line or several). The
 * key may be quoted. Other keys are ignored. One pass over the text, at most
 * MAX_WORKSPACE_PATTERNS items, and it never throws.
 */
export function workspacePatternsFromPnpmYaml(text: string): string[] {
  const found: string[] = []
  try {
    let lineStart = 0
    let inBlock = false
    while (lineStart < text.length && found.length < MAX_WORKSPACE_PATTERNS) {
      let lineEnd = text.indexOf("\n", lineStart)
      if (lineEnd === -1) lineEnd = text.length
      const line = withoutComment(text.slice(lineStart, lineEnd).replace(/\r$/, ""))
      const next = lineEnd + 1
      const trimmed = line.trim()
      if (trimmed === "") {
        lineStart = next
        continue
      }
      const indented = line[0] === " " || line[0] === "\t"
      if (!indented && line[0] !== "-") {
        inBlock = false
        const value = packagesKeyValue(trimmed)
        if (value === undefined) {
          lineStart = next
          continue
        }
        if (value === "") {
          inBlock = true
          lineStart = next
          continue
        }
        if (value[0] === "[") {
          // The flow list may run over several lines: read on from the `[`.
          const open = lineStart + text.slice(lineStart, lineEnd).indexOf("[")
          lineStart = readFlowList(text, open + 1, found)
          continue
        }
        lineStart = next
        continue
      }
      if (inBlock && trimmed[0] === "-") keepPattern(found, unquote(trimmed.slice(1).trim()))
      lineStart = next
    }
  } catch {
    // Malformed text: whatever was read so far.
  }
  return found
}

/** What follows `packages:` (or a quoted `"packages":`) at the start of a top-level line. */
function packagesKeyValue(trimmed: string): string | undefined {
  let rest: string
  if (trimmed.startsWith("packages")) rest = trimmed.slice("packages".length)
  else if (trimmed.startsWith('"packages"') || trimmed.startsWith("'packages'")) rest = trimmed.slice(10)
  else return undefined
  rest = rest.trimStart()
  return rest[0] === ":" ? rest.slice(1).trim() : undefined
}

/** Items of a flow list from just after its `[`; returns where reading stopped. */
function readFlowList(text: string, from: number, found: string[]): number {
  let quote = ""
  let itemStart = from
  let i = from
  for (; i < text.length; i++) {
    const char = text[i]!
    if (quote) {
      if (char === quote) quote = ""
      continue
    }
    if (char === '"' || char === "'") {
      quote = char
    } else if (char === "#" && (text[i - 1] === " " || text[i - 1] === "\t" || text[i - 1] === "\n")) {
      // A comment runs to the end of its line; the item ends before it.
      const end = text.indexOf("\n", i)
      keepPattern(found, unquote(text.slice(itemStart, i).trim()))
      if (found.length >= MAX_WORKSPACE_PATTERNS) return text.length
      i = end === -1 ? text.length : end
      itemStart = i + 1
    } else if (char === "," || char === "]") {
      keepPattern(found, unquote(text.slice(itemStart, i).trim()))
      if (char === "]" || found.length >= MAX_WORKSPACE_PATTERNS) return char === "]" ? i + 1 : text.length
      itemStart = i + 1
    }
  }
  return i
}

function keepPattern(kept: string[], item: string): void {
  const pattern = item.trim()
  if (pattern !== "" && pattern.length <= MAX_PATTERN_LENGTH && kept.length < MAX_WORKSPACE_PATTERNS) kept.push(pattern)
}

/** `"name@version"` in a package.json `packageManager` field. */
export function packageManagerFromField(value: unknown): PackageManager | undefined {
  if (typeof value !== "string") return undefined
  const at = value.indexOf("@")
  const name = (at === -1 ? value : value.slice(0, at)).trim()
  return name === "npm" || name === "yarn" || name === "pnpm" || name === "bun" ? name : undefined
}

/** Lockfile names and the package manager that writes each, in the order they are preferred. */
export const LOCKFILE_PACKAGE_MANAGERS: ReadonlyArray<readonly [string, PackageManager]> = [
  ["pnpm-lock.yaml", "pnpm"],
  ["yarn.lock", "yarn"],
  ["bun.lock", "bun"],
  ["bun.lockb", "bun"],
  ["package-lock.json", "npm"],
  ["npm-shrinkwrap.json", "npm"],
]

/** A workspace pattern ready to match. */
export interface WorkspacePattern {
  negated: boolean
  segments: string[]
  /** Segments that aren't `**`: a path needs at least this many. */
  fixed: number
}

/**
 * Patterns as npm reads them: an odd number of leading `!` negates (`!!x`
 * is `x`), `\` is `/`, a leading `./` or `/` goes, `.` segments go and `..`
 * steps back (a pattern that leaves the folder is dropped), and a run of
 * `**` is one. Duplicates and patterns over MAX_PATTERN_SEGMENTS are
 * dropped. Case-insensitive patterns are lowercased to match canonical
 * folder keys.
 */
export function compileWorkspacePatterns(raw: readonly string[], caseInsensitive = false): WorkspacePattern[] {
  const compiled: WorkspacePattern[] = []
  const lastSeenAt = new Map<string, number>()
  let lastPosIndex = -1
  let lastNegIndex = -1
  for (let i = 0; i < raw.length && compiled.length < MAX_WORKSPACE_PATTERNS; i++) {
    let text = raw[i]!.trim()
    if (text === "" || text.length > MAX_PATTERN_LENGTH) continue
    let bangs = 0
    while (text[bangs] === "!") bangs++
    text = text.slice(bangs).replace(/\\/g, "/")
    if (caseInsensitive) text = text.normalize("NFC").toLowerCase()
    const segments: string[] = []
    let valid = true
    for (const segment of text.split("/")) {
      if (segment === "" || segment === ".") continue
      if (segment === "..") {
        if (segments.length === 0) {
          valid = false
          break
        }
        segments.pop()
        continue
      }
      if (segment === "**" && segments[segments.length - 1] === "**") continue
      segments.push(segment)
    }
    if (!valid || segments.length === 0 || segments.length > MAX_PATTERN_SEGMENTS) continue
    const negated = bangs % 2 === 1
    const key = `${negated ? "!" : ""}${segments.join("/")}`
    // Deduplicate only when no opposite-sign pattern appeared in between, so
    // order-significant re-inclusions (`["packages/b", "!packages/b", "packages/b"]`)
    // stay intact while repeated copies collapse.
    const prev = lastSeenAt.get(key)
    const boundary = negated ? lastPosIndex : lastNegIndex
    if (prev !== undefined && prev > boundary) continue
    const idx = compiled.length
    lastSeenAt.set(key, idx)
    if (negated) lastNegIndex = idx
    else lastPosIndex = idx
    compiled.push({ negated, segments, fixed: segments.filter((segment) => segment !== "**").length })
  }
  return compiled
}

/**
 * Whether folder segments (below the folder that declares the patterns) are
 * a workspace. Under npm (`excludeAlwaysWins: false`), a later positive
 * pattern whose own text matches an earlier negation overrides it
 * (`["a/*", "!a/b", "a/b"]` keeps `a/b`). Under pnpm (`excludeAlwaysWins: true`),
 * any `!` exclusion always excludes regardless of order. `*` and `**` don't
 * match a name starting with `.`. Throws BudgetSpent once `budget` runs out.
 */
function matchesWorkspace(
  patterns: readonly WorkspacePattern[],
  path: readonly string[],
  budget: MatchBudget,
  excludeAlwaysWins = false
): boolean {
  if (path.length === 0) return false
  let negations: WorkspacePattern[] = []
  let included = false
  for (const pattern of patterns) {
    if (pattern.negated) {
      negations.push(pattern)
      continue
    }
    if (!excludeAlwaysWins && negations.length > 0) {
      negations = negations.filter((negation) => !matchSegments(negation, pattern.segments, budget))
    }
    if (!included && matchSegments(pattern, path, budget)) included = true
  }
  return included && !negations.some((negation) => matchSegments(negation, path, budget))
}

/** Pattern segments against path segments, `**` for any number of folders. */
function matchSegments(pattern: WorkspacePattern, path: readonly string[], budget: MatchBudget): boolean {
  const segments = pattern.segments
  if (pattern.fixed === segments.length) {
    if (segments.length !== path.length) return false
    for (let i = 0; i < segments.length; i++) if (!matchSegment(segments[i]!, path[i]!, budget)) return false
    return true
  }
  if (pattern.fixed > path.length) return false
  spend(budget, (segments.length + 1) * (path.length + 1))
  // next[j]: segments[i + 1..] match path[j..]; filled from the end.
  let next: boolean[] = new Array(path.length + 1).fill(false)
  next[path.length] = true
  for (let i = segments.length - 1; i >= 0; i--) {
    const current: boolean[] = new Array(path.length + 1).fill(false)
    const segment = segments[i]!
    for (let j = path.length; j >= 0; j--) {
      current[j] =
        segment === "**"
          ? next[j]! || (j < path.length && path[j]![0] !== "." && current[j + 1]!)
          : j < path.length && next[j + 1]! && matchSegment(segment, path[j]!, budget)
    }
    next = current
  }
  return next[0]!
}

/** One folder name against `*` and `?`, with last-star backtracking; every step is charged. */
function matchSegment(pattern: string, name: string, budget: MatchBudget): boolean {
  if (name[0] === "." && pattern[0] !== ".") return false
  let p = 0
  let n = 0
  let star = -1
  let resume = 0
  let steps = 0
  while (n < name.length) {
    steps++
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === name[n])) {
      p++
      n++
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p++
      resume = n
    } else if (star !== -1) {
      p = star + 1
      n = ++resume
    } else {
      break
    }
  }
  spend(budget, steps + 1)
  if (n < name.length) return false
  while (p < pattern.length && pattern[p] === "*") p++
  return p === pattern.length
}

/**
 * The key a folder's workspace patterns are stored under: the folder as
 * written, or segment by segment canonical (case, Unicode, trailing dots
 * and spaces) when paths match without case.
 */
export function workspaceFolderKey(dir: string, caseInsensitive = false): string {
  return caseInsensitive ? dir.split("/").map(canonicalizePathSegment).join("/") : dir
}

export interface WorkspaceRuleSet {
  patterns: readonly WorkspacePattern[]
  /** When true (pnpm-workspace.yaml), any `!` exclusion overrides later inclusions. */
  excludeAlwaysWins?: boolean
}

export interface InstallFolderOptions {
  /** The top of the tree or a scanned project root: installing the repository runs its scripts. */
  isRepoRoot: (dir: string) => boolean
  /** Lengths of the keys (see `workspaceFolderKey`) of folders that declare workspaces. */
  rootKeyLengths: ReadonlySet<number>
  /** The compiled patterns of the folder `dir` (key `key`), as its package manager reads them. */
  workspacePatterns: (
    key: string,
    dir: string
  ) => readonly WorkspacePattern[] | WorkspaceRuleSet | undefined
  caseInsensitive?: boolean
  budget: MatchBudget
}

/**
 * The folder someone has to run the install in for `dir`'s package.json
 * install scripts to run, spelled as in `dir`: `null` when installing the
 * repository runs them (`dir` is the root, or a workspace of a root), and
 * `undefined` when that can't be told within the budget.
 *
 * Only the folder that declares a workspace installs it: npm and pnpm don't
 * follow a workspace's own `workspaces` from the root.
 */
export function installFolder(dir: string, options: InstallFolderOptions): string | null | undefined {
  try {
    if (options.isRepoRoot(dir)) return null
    const raw = dir.split("/")
    const keySegments = options.caseInsensitive ? raw.map(canonicalizePathSegment) : raw
    const key = keySegments.join("/")
    // Key length of each ancestor (the first k segments), built once.
    const lengths: number[] = [0]
    for (let k = 1; k < keySegments.length; k++) lengths.push(lengths[k - 1]! + (k > 1 ? 1 : 0) + keySegments[k - 1]!.length)
    let nearest: string | undefined
    for (let k = keySegments.length - 1; k >= 0; k--) {
      // Only folders whose key is as long as a declaring folder's are looked up.
      if (!options.rootKeyLengths.has(lengths[k]!)) continue
      spend(options.budget, lengths[k]! + 1)
      const ancestor = raw.slice(0, k).join("/")
      const entry = options.workspacePatterns(key.slice(0, lengths[k]!), ancestor)
      if (!entry) continue
      const patterns = Array.isArray(entry) ? entry : (entry as WorkspaceRuleSet).patterns
      const excludeAlwaysWins = Array.isArray(entry)
        ? false
        : Boolean((entry as WorkspaceRuleSet).excludeAlwaysWins)
      if (patterns.length === 0) continue
      if (!matchesWorkspace(patterns, keySegments.slice(k), options.budget, excludeAlwaysWins)) continue
      if (options.isRepoRoot(ancestor)) return null
      nearest ??= ancestor
    }
    return nearest ?? dir
  } catch {
    return undefined
  }
}

/** Whether `relDir` is one of `patterns`' workspaces (raw patterns, compiled here). */
export function isWorkspaceFolder(
  patterns: readonly string[],
  relDir: string,
  caseInsensitive = false,
  budget: MatchBudget = createMatchBudget(),
  excludeAlwaysWins = false
): boolean {
  const path = workspaceFolderKey(relDir.replace(/\\/g, "/"), caseInsensitive).split("/").filter((segment) => segment !== "")
  return matchesWorkspace(compileWorkspacePatterns(patterns, caseInsensitive), path, budget, excludeAlwaysWins)
}

/** A YAML line without its `#` comment (a `#` at the start or after a space, outside quotes). */
function withoutComment(line: string): string {
  let quote = ""
  for (let i = 0; i < line.length; i++) {
    const char = line[i]!
    if (quote) {
      if (char === quote) quote = ""
    } else if (char === '"' || char === "'") {
      quote = char
    } else if (char === "#" && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      return line.slice(0, i)
    }
  }
  return line
}

function unquote(value: string): string {
  if (value.length >= 2 && (value[0] === '"' || value[0] === "'") && value[value.length - 1] === value[0]) {
    return value.slice(1, -1)
  }
  return value
}
