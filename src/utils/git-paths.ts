/**
 * Case-insensitive and Windows-canonicalized Git metadata path helpers.
 *
 * No Node imports, so it runs in the browser too.
 *
 * On macOS (case-insensitive APFS/HFS+) and Windows (NTFS strips trailing dots
 * and spaces from path components and creates 8.3 short names such as `GIT~1`),
 * paths like `.GIT/CONFIG`, `.git./config`, `.git /hooks/pre-commit`, or
 * `.git/config.worktree` resolve to Git's live configuration and hook files.
 */

export const GIT_HOOK_NAMES = [
  "applypatch-msg", "pre-applypatch", "post-applypatch",
  "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg", "post-commit",
  "pre-rebase", "post-checkout", "post-merge", "pre-push", "post-rewrite",
  "pre-receive", "update", "proc-receive", "post-receive", "post-update",
  "reference-transaction", "push-to-checkout", "pre-auto-gc", "sendemail-validate",
  "fsmonitor-watchman", "post-index-change",
  "p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
] as const

export const GIT_HOOK_NAME_CI = new RegExp(`^(?:${GIT_HOOK_NAMES.join("|")})$`, "i")

/**
 * Canonicalize a single path segment for NFC Unicode, case-insensitive, and
 * Win32 trailing-dot/space matching (e.g. `.GIT.` -> `.git`, `Config ` -> `config`).
 */
export function canonicalizePathSegment(segment: string): string {
  const nfc = segment.normalize("NFC")
  let end = nfc.length
  while (end > 0) {
    const code = nfc.charCodeAt(end - 1)
    if (code === 0x2e || code === 0x20) end--
    else break
  }
  return (end === nfc.length ? nfc : nfc.slice(0, end)).toLowerCase()
}

/**
 * Canonicalize a full relative path (separators, case, trailing dots/spaces per
 * segment) for collision detection and canonical lookup.
 */
export function canonicalizeRelPath(rawPath: string): string {
  return rawPath
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .split("/")
    .map(canonicalizePathSegment)
    .filter(Boolean)
    .join("/")
}

/** Whether a single path segment resolves to a `.git` directory on Unix/macOS/Windows. */
export function isGitDirSegment(segment: string): boolean {
  const canon = canonicalizePathSegment(segment)
  return canon === ".git" || /^git~\d+$/.test(canon)
}

function splitCanonicalSegments(path: string): string[] {
  return path.replace(/\\/g, "/").split("/").map(canonicalizePathSegment)
}

function isConfigLeaf(segment: string): boolean {
  return segment === "config" || segment === "config.worktree"
}

/**
 * Whether `path` is a Git configuration file that Git can load directly:
 * - `.git/config` or `<subdir>/.git/config`
 * - `.git/config.worktree` or `<subdir>/.git/config.worktree`
 * - `.git/modules/<...>/config(.worktree)`
 * - `.git/worktrees/<name>/config(.worktree)`
 *
 * Case-insensitive and tolerant of Win32 trailing dots/spaces (`GIT~1`, `.git.`).
 */
export function isGitConfigFilePath(path: string): boolean {
  const segs = splitCanonicalSegments(path)
  if (segs.length < 2) return false
  const last = segs[segs.length - 1]!
  if (!isConfigLeaf(last)) return false

  // Direct `<prefix?>/.git/config(.worktree)`
  if (isGitDirSegment(segs[segs.length - 2]!)) return true

  // Submodule `<prefix?>/.git/modules/<...>/config(.worktree)` or
  // worktree `<prefix?>/.git/worktrees/<name>/config(.worktree)`
  for (let i = 0; i <= segs.length - 4; i++) {
    if (!isGitDirSegment(segs[i]!)) continue
    const sub = segs[i + 1]
    if (sub === "modules" && i + 2 <= segs.length - 2) return true
    if (sub === "worktrees" && i + 3 === segs.length - 1) return true
  }
  return false
}

/**
 * Whether `path` is a `.git/commondir` (or worktree/submodule `commondir`)
 * file that redirects Git's shared config and hooks directory.
 */
export function isGitCommonDirFilePath(path: string): boolean {
  const segs = splitCanonicalSegments(path)
  if (segs.length < 2) return false
  if (segs[segs.length - 1] !== "commondir") return false
  if (isGitDirSegment(segs[segs.length - 2]!)) return true
  for (let i = 0; i <= segs.length - 4; i++) {
    if (!isGitDirSegment(segs[i]!)) continue
    const sub = segs[i + 1]
    if (sub === "modules" && i + 2 <= segs.length - 2) return true
    if (sub === "worktrees" && i + 3 === segs.length - 1) return true
  }
  return false
}

/**
 * Whether `path` is a regular file named `.git` (a Git "gitfile" containing
 * `gitdir: <path>`). Directories are excluded before this check.
 */
export function isGitFilePath(path: string): boolean {
  const segs = splitCanonicalSegments(path)
  if (segs.length === 0) return false
  return isGitDirSegment(segs[segs.length - 1]!)
}

/**
 * Whether `path` is a Git hook inside `.git/hooks/`, `.git/modules/.../hooks/`,
 * `.githooks/`, or `.husky/` (case-insensitive, Windows-canonicalized).
 */
export function isGitHookFilePath(path: string): boolean {
  const segs = splitCanonicalSegments(path)
  if (segs.length < 2) return false
  const last = segs[segs.length - 1]!
  if (!GIT_HOOK_NAME_CI.test(last)) return false

  const parent = segs[segs.length - 2]!
  if (parent === ".githooks" || parent === ".husky") return true

  if (parent === "hooks" && segs.length >= 3) {
    if (isGitDirSegment(segs[segs.length - 3]!)) return true
    for (let i = 0; i <= segs.length - 5; i++) {
      if (isGitDirSegment(segs[i]!) && segs[i + 1] === "modules") return true
    }
  }
  return false
}

/**
 * Derive the repository working-tree root directory for a Git config file path
 * so relative `core.hooksPath` and command targets resolve against the repo root.
 *
 * Examples:
 * - `.git/config` -> `""`
 * - `sub/.git/config.worktree` -> `"sub"`
 * - `.git/modules/foo/config` -> `""`
 * - `bare.git/config` -> `"bare.git"`
 */
export function gitConfigRepoRoot(configPath: string): string {
  const rawSegs = configPath.replace(/\\/g, "/").split("/")
  const canonSegs = rawSegs.map(canonicalizePathSegment)
  for (let i = canonSegs.length - 1; i >= 0; i--) {
    const seg = canonSegs[i]!
    if (isGitDirSegment(seg) || seg === ".githooks" || seg === ".husky") {
      return rawSegs.slice(0, i).join("/")
    }
  }
  return rawSegs.length > 1 ? rawSegs.slice(0, -1).join("/") : ""
}
