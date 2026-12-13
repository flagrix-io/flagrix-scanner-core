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
 * Patterns are matched segment by segment with `*`, `?` and `**`, in time
 * proportional to the pattern times the path: no pattern becomes a regex.
 */

export type PackageManager = "npm" | "yarn" | "pnpm" | "bun"

/** Workspace patterns kept per folder, and the length of each. */
const MAX_WORKSPACE_PATTERNS = 200
const MAX_PATTERN_LENGTH = 512

/** `workspaces` as npm, yarn and bun read it: an array, or yarn's `{ packages }`. */
export function workspacePatternsFromManifest(pkg: unknown): string[] {
  if (!pkg || typeof pkg !== "object") return []
  const declared = (pkg as { workspaces?: unknown }).workspaces
  const list = Array.isArray(declared)
    ? declared
    : declared && typeof declared === "object" && Array.isArray((declared as { packages?: unknown }).packages)
      ? ((declared as { packages: unknown[] }).packages)
      : []
  return keepPatterns(list)
}

/**
 * The `packages` list of a pnpm-workspace.yaml: block items (`- "apps/*"`)
 * or a one-line flow list (`packages: [apps/*, libs/*]`). Other keys are
 * ignored.
 */
export function workspacePatternsFromPnpmYaml(text: string): string[] {
  const found: string[] = []
  let inPackages = false
  for (const rawLine of text.split("\n")) {
    const line = withoutComment(rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine)
    const trimmed = line.trim()
    if (trimmed === "") continue
    if (line[0] !== " " && line[0] !== "\t" && line[0] !== "-") {
      inPackages = false
      if (!trimmed.startsWith("packages")) continue
      const rest = trimmed.slice("packages".length).trimStart()
      if (!rest.startsWith(":")) continue
      const value = rest.slice(1).trim()
      if (value === "") {
        inPackages = true
      } else if (value.startsWith("[")) {
        const close = value.lastIndexOf("]")
        const inner = value.slice(1, close === -1 ? value.length : close)
        found.push(...inner.split(",").map((item) => unquote(item.trim())))
      }
      continue
    }
    if (!inPackages || !trimmed.startsWith("-")) continue
    found.push(unquote(trimmed.slice(1).trim()))
    if (found.length >= MAX_WORKSPACE_PATTERNS) break
  }
  return keepPatterns(found)
}

/** `"name@version"` in a package.json `packageManager` field. */
export function packageManagerFromField(value: unknown): PackageManager | undefined {
  if (typeof value !== "string") return undefined
  const name = value.slice(0, value.indexOf("@") === -1 ? value.length : value.indexOf("@")).trim()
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

/** Whether `relDir` (below the folder that declares them) is one of `patterns`' workspaces. */
export function isWorkspaceFolder(
  patterns: readonly string[],
  relDir: string,
  caseInsensitive = false
): boolean {
  const path = (caseInsensitive ? relDir.toLowerCase() : relDir).split("/").filter((seg) => seg !== "")
  if (path.length === 0) return false
  // Included by any pattern and excluded by no `!pattern`.
  let included = false
  for (const raw of patterns) {
    const negated = raw.startsWith("!")
    if (!negated && included) continue
    const segments = patternSegments(negated ? raw.slice(1) : raw, caseInsensitive)
    if (segments === null || !matchSegments(segments, path)) continue
    if (negated) return false
    included = true
  }
  return included
}

export interface InstallFolderOptions {
  /** The top of the tree or a scanned project root: installing the repository runs its scripts. */
  isRepoRoot: (dir: string) => boolean
  /** Workspace patterns that a package.json or pnpm-workspace.yaml in `dir` declares. */
  workspacePatterns: (dir: string) => readonly string[] | undefined
  caseInsensitive?: boolean
  memo?: Map<string, string | null>
}

/**
 * The folder someone has to run the install in for `dir`'s package.json
 * install scripts to run, spelled as in `dir`, or `null` when installing the
 * repository runs them: `dir` is the root, or a workspace of a folder that
 * is (through any number of workspace roots).
 */
export function installFolder(dir: string, options: InstallFolderOptions): string | null {
  const memo = options.memo
  const cached = memo?.get(dir)
  if (cached !== undefined) return cached
  let result: string | null = dir
  if (options.isRepoRoot(dir)) {
    result = null
  } else {
    const segments = dir.split("/")
    // The nearest folder above that lists `dir` as a workspace installs it.
    for (let depth = segments.length - 1; depth >= 0; depth--) {
      const ancestor = segments.slice(0, depth).join("/")
      const patterns = options.workspacePatterns(ancestor)
      if (!patterns || patterns.length === 0) continue
      if (isWorkspaceFolder(patterns, segments.slice(depth).join("/"), options.caseInsensitive)) {
        result = installFolder(ancestor, options)
        break
      }
    }
  }
  memo?.set(dir, result)
  return result
}

function keepPatterns(list: readonly unknown[]): string[] {
  const kept: string[] = []
  for (const item of list) {
    if (kept.length >= MAX_WORKSPACE_PATTERNS) break
    if (typeof item === "string" && item.trim() !== "" && item.length <= MAX_PATTERN_LENGTH) kept.push(item.trim())
  }
  return kept
}

/** Pattern segments, or `null` for a pattern that can't name a folder below its root. */
function patternSegments(pattern: string, caseInsensitive: boolean): string[] | null {
  const text = caseInsensitive ? pattern.toLowerCase() : pattern
  if (text.startsWith("/") || text.includes("\\")) return null
  const segments = text.split("/").filter((seg) => seg !== "" && seg !== ".")
  if (segments.length === 0 || segments.includes("..")) return null
  return segments
}

/** Whether pattern segments (`**` any number of folders) match path segments. */
function matchSegments(pattern: readonly string[], path: readonly string[]): boolean {
  // next[j]: pattern[i + 1..] matches path[j..]; filled from the end.
  let next: boolean[] = new Array(path.length + 1).fill(false)
  next[path.length] = true
  for (let i = pattern.length - 1; i >= 0; i--) {
    const current: boolean[] = new Array(path.length + 1).fill(false)
    const segment = pattern[i]!
    for (let j = path.length; j >= 0; j--) {
      current[j] =
        segment === "**"
          ? next[j]! || (j < path.length && current[j + 1]!)
          : j < path.length && next[j + 1]! && matchSegment(segment, path[j]!)
    }
    next = current
  }
  return next[0]!
}

/** One folder name against `*` and `?`, with the usual last-star backtracking (linear in practice, at most name × pattern). */
function matchSegment(pattern: string, name: string): boolean {
  let p = 0
  let n = 0
  let star = -1
  let resume = 0
  while (n < name.length) {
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
      return false
    }
  }
  while (p < pattern.length && pattern[p] === "*") p++
  return p === pattern.length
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
