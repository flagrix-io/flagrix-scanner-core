/**
 * Match root-only checks inside a scanned subfolder while keeping the original
 * file paths.
 */

import { canonicalizePathSegment, canonicalizeRelPath } from "./git-paths.js"
import { trimTrailing } from "./text.js"

export interface ProjectRootMatchOptions {
  /** Keep literal backslashes in root names (for POSIX local/GitHub paths). */
  preserveExactPaths?: boolean
  /**
   * Match root prefixes ignoring case and Windows trailing dots/spaces (for
   * archives, where `Proj/` and `proj/` unpack into one folder on macOS/Windows).
   */
  caseInsensitiveRoots?: boolean
}

export interface ProjectRootIndex {
  /** Normalized roots (the top of the tree `""` is always implicit). */
  readonly roots: readonly string[]
  /** Root keys grouped by segment depth (1 = top-level dir, 2 = two segments, …). */
  readonly byDepth: ReadonlyMap<number, ReadonlySet<string>>
  /** Distinct depths sorted deepest-first so nested roots match innermost first. */
  readonly depthsDesc: readonly number[]
  readonly caseInsensitive: boolean
  readonly preserveExactPaths: boolean
}

/** Normalize an entry path to match `index` (converts `\` and strips leading `./` unless exact paths are preserved). */
export function normalizePathForIndex(path: string, index: ProjectRootIndex): string {
  if (index.preserveExactPaths) return path
  return path.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "")
}

/**
 * Normalize one project root folder path (e.g. `"./proj/"` -> `"proj"`).
 * Root paths use `/` separators. Returns `null` for the tree root itself
 * (`""`, `"."`) or invalid/escaping paths (absolute paths, drive letters, `..`).
 */
export function normalizeProjectRoot(
  raw: string,
  preserveExactPaths = false
): string | null {
  let path = preserveExactPaths ? raw : raw.replace(/\\/g, "/")
  if (!path || path.startsWith("/") || /^[A-Za-z]:[\\/]/.test(path)) return null
  while (path.startsWith("./")) path = path.slice(2)
  path = trimTrailing(path, "/")
  if (!path || path === ".") return null

  const segs: string[] = []
  for (const seg of path.split("/")) {
    if (!seg || seg === ".") continue
    if (seg === "..") return null
    segs.push(seg)
  }
  return segs.length > 0 ? segs.join("/") : null
}

/**
 * Normalize, deduplicate, and order project roots longest-first. The top of
 * the tree `""` is always implicit and excluded from the returned list.
 */
export function normalizeProjectRoots(
  roots?: readonly string[],
  preserveExactPaths = false
): string[] {
  if (!roots || roots.length === 0) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const raw of roots) {
    const norm = normalizeProjectRoot(raw, preserveExactPaths)
    if (!norm || seen.has(norm)) continue
    seen.add(norm)
    out.push(norm)
  }
  out.sort((a, b) => b.length - a.length)
  return out
}

function prefixKey(prefix: string, depth: number, caseInsensitive: boolean): string {
  if (!caseInsensitive) return prefix
  return depth === 1 ? canonicalizePathSegment(prefix) : canonicalizeRelPath(prefix)
}

/**
 * Build an O(1)-per-depth lookup index for project roots. Even if an archive
 * contains thousands of case variants of a folder name, lookup stays O(depths).
 */
export function createProjectRootIndex(
  roots?: readonly string[],
  options: ProjectRootMatchOptions = {}
): ProjectRootIndex {
  const caseInsensitive = options.caseInsensitiveRoots ?? false
  const preserveExactPaths = options.preserveExactPaths ?? false
  const normalized = normalizeProjectRoots(roots, preserveExactPaths)
  if (normalized.length === 0) {
    return {
      roots: [],
      byDepth: new Map(),
      depthsDesc: [],
      caseInsensitive,
      preserveExactPaths,
    }
  }
  const byDepth = new Map<number, Set<string>>()
  for (const root of normalized) {
    const depth = root.split("/").length
    let bucket = byDepth.get(depth)
    if (!bucket) {
      bucket = new Set<string>()
      byDepth.set(depth, bucket)
    }
    bucket.add(prefixKey(root, depth, caseInsensitive))
  }
  const depthsDesc = [...byDepth.keys()].sort((a, b) => b - a)
  return {
    roots: normalized,
    byDepth,
    depthsDesc,
    caseInsensitive,
    preserveExactPaths,
  }
}

export const EMPTY_PROJECT_ROOT_INDEX: ProjectRootIndex = createProjectRootIndex()

function nthSlash(path: string, depth: number): number {
  let pos = -1
  for (let i = 0; i < depth; i++) {
    pos = path.indexOf("/", pos + 1)
    if (pos === -1) return -1
  }
  return pos
}

/**
 * Strip the deepest matching project root from `path`, or return `path` itself
 * when it sits outside every given root.
 */
export function relativePathUnderRoots(
  rawPath: string,
  index: ProjectRootIndex
): string {
  const path = normalizePathForIndex(rawPath, index)
  for (const depth of index.depthsDesc) {
    const slash = nthSlash(path, depth)
    if (slash === -1) continue
    const prefix = path.slice(0, slash)
    if (index.byDepth.get(depth)!.has(prefixKey(prefix, depth, index.caseInsensitive))) {
      return path.slice(slash + 1)
    }
  }
  return path
}

/**
 * Return the deepest matching project root prefix (using `path`'s own spelling)
 * that encloses `path`, or `null` when `path` is outside every given root.
 */
export function enclosingProjectRoot(
  rawPath: string,
  index: ProjectRootIndex
): string | null {
  const path = normalizePathForIndex(rawPath, index)
  for (const depth of index.depthsDesc) {
    const slash = nthSlash(path, depth)
    if (slash === -1) continue
    const prefix = path.slice(0, slash)
    if (index.byDepth.get(depth)!.has(prefixKey(prefix, depth, index.caseInsensitive))) {
      return prefix
    }
  }
  return null
}

/**
 * Whether `pattern` matches `path` at the top of the tree `""` or relative to
 * any given project root.
 */
export function matchesAtProjectRoot(
  rawPath: string,
  pattern: RegExp,
  index: ProjectRootIndex
): boolean {
  const path = normalizePathForIndex(rawPath, index)
  if (pattern.test(path)) return true
  for (const depth of index.depthsDesc) {
    const slash = nthSlash(path, depth)
    if (slash === -1) continue
    const prefix = path.slice(0, slash)
    if (
      index.byDepth.get(depth)!.has(prefixKey(prefix, depth, index.caseInsensitive)) &&
      pattern.test(path.slice(slash + 1))
    ) {
      return true
    }
  }
  return false
}

/**
 * Whether `path` sits directly inside the top of the tree `""` or directly
 * inside any given project root (no further subdirectory).
 */
export function isDirectChildOfProjectRoot(
  rawPath: string,
  index: ProjectRootIndex
): boolean {
  const path = normalizePathForIndex(rawPath, index)
  if (!path.includes("/")) return true
  for (const depth of index.depthsDesc) {
    const slash = nthSlash(path, depth)
    if (slash === -1) continue
    if (path.indexOf("/", slash + 1) !== -1) continue
    const prefix = path.slice(0, slash)
    if (index.byDepth.get(depth)!.has(prefixKey(prefix, depth, index.caseInsensitive))) {
      return true
    }
  }
  return false
}

/**
 * If `path` is a root `package.json` (`"package.json"` or `"<root>/package.json"`
 * matching `index`), return that manifest's directory (`""` or the matched
 * prefix spelling in `path`); otherwise `null`.
 */
export function packageJsonProjectRoot(
  rawPath: string,
  index: ProjectRootIndex
): string | null {
  const path = normalizePathForIndex(rawPath, index)
  const isPkgLeaf = (leaf: string) =>
    index.caseInsensitive ? canonicalizePathSegment(leaf) === "package.json" : leaf === "package.json"
  if (!path.includes("/")) return isPkgLeaf(path) ? "" : null
  for (const depth of index.depthsDesc) {
    const slash = nthSlash(path, depth)
    if (slash === -1) continue
    const tail = path.slice(slash + 1)
    if (tail.includes("/") || !isPkgLeaf(tail)) continue
    const prefix = path.slice(0, slash)
    if (index.byDepth.get(depth)!.has(prefixKey(prefix, depth, index.caseInsensitive))) {
      return prefix
    }
  }
  return null
}
