/**
 * GitHub Repository Scanner
 *
 * Thin GitHub adapter over the source-agnostic `scanFileTree` engine.
 * Resolves the branch to a pinned commit SHA, fetches the git tree (and
 * optionally downloads the commit tarball in one request), collects GitHub
 * push-history signals in parallel, and delegates all file analysis and risk
 * scoring to `scanFileTree`.
 */

import type {
  FileTreeEntry,
  FileTreeReader,
  GitHubRepoInfo,
  GitHubScanResult,
  RepoScanOptions,
} from "../types/index.js"
import {
  decodeUtf8,
  hasFontScriptText,
  isFontFile,
  MAX_SNAPSHOT_SUSPECT_FONT_BYTES,
  planTreeSelection,
  scanFileTree,
} from "../tree/file-tree-scanner.js"
import {
  githubApiError,
  githubNotFoundError,
  isRateLimitResponse,
} from "./api-error.js"
import { fetchHistorySignals } from "./history-signals.js"
import {
  MAX_TARBALL_TREE_BYTES,
  readRepoTarball,
  type TarballFallbackReason,
  type TarballKeep,
} from "./tarball.js"

interface GitHubTreeItem {
  path: string
  type: "blob" | "tree"
  sha: string
  size?: number
  url: string
}

interface GitHubTreeResponse {
  sha: string
  tree: GitHubTreeItem[]
  truncated: boolean
}

function encodeGitHubPath(path: string): string {
  return path.split("/").map(encodeURIComponent).join("/")
}

export async function scanGitHubRepo(
  repo: GitHubRepoInfo,
  options: RepoScanOptions
): Promise<GitHubScanResult> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github.v3+json",
    "User-Agent": "Flagrix-Extension",
  }

  if (options.githubToken) {
    headers["Authorization"] = `Bearer ${options.githubToken}`
  }

  const encodedOwner = encodeURIComponent(repo.owner)
  const encodedRepo = encodeURIComponent(repo.repo)

  let branch = repo.branch
  let repoIsPrivate: boolean | undefined
  if (!branch) {
    const repoResponse = await fetch(
      `https://api.github.com/repos/${encodedOwner}/${encodedRepo}`,
      { headers }
    )
    if (repoResponse.status === 404) {
      throw githubNotFoundError(Boolean(options.githubToken))
    }
    if (!repoResponse.ok) {
      throw await githubApiError(repoResponse)
    }
    const repoData = await repoResponse.json()
    branch = repoData.default_branch || "main"
    if (typeof repoData.private === "boolean") {
      repoIsPrivate = repoData.private
    }
  }

  // Pin the scan to the branch's current commit so the whole read — tree
  // and every file — is one immutable snapshot. Without this, the repo can
  // change between requests (or between scan and clone) while the verdict
  // silently keeps referring to content nobody can see anymore (TOCTOU).
  const commitResponse = await fetch(
    `https://api.github.com/repos/${encodedOwner}/${encodedRepo}/commits/${encodeURIComponent(branch)}`,
    { headers }
  )
  if (commitResponse.status === 404) {
    throw githubNotFoundError(Boolean(options.githubToken))
  }
  if (!commitResponse.ok) {
    throw await githubApiError(commitResponse)
  }
  const commitSha: string = (await commitResponse.json()).sha

  const treeUrl = `https://api.github.com/repos/${encodedOwner}/${encodedRepo}/git/trees/${commitSha}?recursive=1`
  const treeResponse = await fetch(treeUrl, { headers })

  if (treeResponse.status === 404) {
    throw githubNotFoundError(Boolean(options.githubToken))
  }
  if (!treeResponse.ok) {
    throw await githubApiError(treeResponse)
  }

  const tree: GitHubTreeResponse = await treeResponse.json()
  const entries: FileTreeEntry[] = tree.tree.map((item) => ({
    path: item.path,
    size: item.size,
    type: item.type,
  }))

  // History signals need only the branch and commit, both known already,
  // so start their two requests now and collect them after the files are
  // read instead of paying for them at the end. Failure yields no signal
  // (it never rejects), so nothing here can fail the scan.
  const historySignals = fetchHistorySignals(
    `${repo.owner}/${repo.repo}`,
    branch,
    commitSha,
    headers
  )

  // Reading the repo as one tarball is opt-in: in the extension it needs an
  // optional host permission for codeload.github.com, and asking without
  // one costs a round trip before it fails. The caller decides; this only
  // tries, and records how it went so the verdict can say which coverage it
  // rests on.
  let readMode: "tarball" | "per-file" = "per-file"
  let readFallbackReason: TarballFallbackReason | undefined
  let tarballFiles: Map<string, Uint8Array> | null = null
  const overBudgetFonts = new Set<string>()

  if (options.tarball) {
    const treeBytes = tree.tree.reduce(
      (total, item) => total + (item.type === "blob" ? item.size ?? 0 : 0),
      0
    )
    if (treeBytes > MAX_TARBALL_TREE_BYTES) {
      readFallbackReason = "too-large"
    } else {
      const candidate = planTreeSelection(entries, "snapshot", true)
      const fontPaths = new Set(candidate.fonts.map((item) => item.path))
      // Every font is checked, but only the ones with script text in them
      // are held whole: a font with none is settled here, and an empty body
      // is what the masquerade check then reads for it. The suspects share
      // a byte budget, so a repo stuffed with them cannot hold the archive
      // in memory.
      let suspectFontBytes = 0
      const keepFromArchive: TarballKeep = (path, body) => {
        if (!fontPaths.has(path)) return body
        if (!hasFontScriptText(body)) return new Uint8Array(0)
        suspectFontBytes += body.byteLength
        if (suspectFontBytes > MAX_SNAPSHOT_SUSPECT_FONT_BYTES) {
          overBudgetFonts.add(path)
          return null
        }
        return body
      }
      // Hook-named files ride along too, so a hooks folder that a manifest
      // turns out to name costs no request of its own. They are small and
      // few; one that no manifest names is simply never read.
      const wanted = new Set(
        [...candidate.configs, ...candidate.fonts, ...candidate.sources, ...candidate.hookNamed]
          .map((item) => item.path)
      )
      const read = await readRepoTarball(
        repo.owner,
        repo.repo,
        commitSha,
        wanted,
        headers,
        fetch,
        keepFromArchive
      )
      if (read.ok) {
        readMode = "tarball"
        tarballFiles = read.files
      } else {
        readFallbackReason = read.reason
      }
    }
  }

  // Once GitHub starts refusing on budget, every remaining request would be
  // refused too: abandon queued requests that have not started yet while
  // letting in-flight ones finish.
  let apiRateLimited = false
  let rawRateLimited = false
  // Private repos cannot be fetched from raw.githubusercontent.com in a
  // browser (GitHub rejects CORS preflight with Authorization on that host),
  // so authenticated private repos read through the Contents API directly.
  let useApiContents = !options.rawContent || (Boolean(options.githubToken) && repoIsPrivate === true)

  const readFile: FileTreeReader = async (entry) => {
    const fromTarball = tarballFiles?.get(entry.path)
    if (fromTarball) {
      tarballFiles!.delete(entry.path)
      return { state: "read", content: fromTarball }
    }

    const encodedPath = encodeGitHubPath(entry.path)

    if (!useApiContents) {
      if (rawRateLimited) return { state: "rate-limited" }

      // No custom headers: keeps this a CORS-simple GET on raw.githubusercontent.com
      // (zero preflight, zero REST API rate-limit usage).
      const rawUrl = `https://raw.githubusercontent.com/${encodedOwner}/${encodedRepo}/${commitSha}/${encodedPath}`
      const rawResponse = await fetch(rawUrl)

      if (rawResponse.ok) {
        const bytes = new Uint8Array(await rawResponse.arrayBuffer())
        return { state: "read", content: bytes }
      }

      // When a branch was supplied explicitly, `/repos/{owner}/{repo}` was
      // skipped so `repoIsPrivate` is unknown. A 404 from raw while carrying a
      // token usually means a private repo — flip to the Contents API and
      // retry this file immediately.
      if (rawResponse.status === 404 && options.githubToken && repoIsPrivate !== false) {
        useApiContents = true
      } else if (rawResponse.status === 429 || isRateLimitResponse(rawResponse)) {
        rawRateLimited = true
        return { state: "rate-limited" }
      } else {
        return { state: "failed" }
      }
    }

    if (apiRateLimited) return { state: "rate-limited" }

    const contentUrl = `https://api.github.com/repos/${encodedOwner}/${encodedRepo}/contents/${encodedPath}?ref=${commitSha}`
    const contentResponse = await fetch(contentUrl, { headers })

    if (!contentResponse.ok) {
      if (isRateLimitResponse(contentResponse)) {
        apiRateLimited = true
        return { state: "rate-limited" }
      }
      return { state: "failed" }
    }

    const fileData = await contentResponse.json()
    // atob() yields one Latin-1 char per byte. Decode text as UTF-8 so
    // non-ASCII detectors (invisible-Unicode payloads, bidi controls,
    // non-English comments) see real code points instead of mojibake.
    // Fonts stay byte strings for the masquerade check.
    const binary = atob(fileData.content || "")
    return {
      state: "read",
      content: isFontFile(entry.path) ? binary : decodeUtf8(binary),
    }
  }

  const treeResult = await scanFileTree(entries, readFile, {
    signatures: options.signatures,
    osvFeed: options.osvFeed,
    offline: false,
    budgetMode: readMode === "tarball" ? "snapshot" : "per-file",
    readMode,
    readFallbackReason,
    treeTruncated: tree.truncated,
    commitSha,
    source: {
      kind: "github",
      label: `${repo.owner}/${repo.repo}`,
      location: repo.url,
      ref: branch,
    },
    preSkippedOverLimit: readMode === "tarball" ? overBudgetFonts : undefined,
    extraFindings: historySignals,
  })

  const { source: _source, scanSummary, ...rest } = treeResult
  return {
    ...rest,
    repo,
    commitSha,
    scanSummary: {
      ...scanSummary,
      readMode,
    },
  }
}

// Re-export shared scanner helpers for backwards compatibility with existing callers/tests.
export {
  FETCH_CONCURRENCY,
  isConfigFile,
  extractCommandTargets,
  extractNpmExtensionFiles,
  extractPackageAllowScripts,
  extractNpmrcAllowScripts,
  extractHooksPaths,
  extractGitConfigHooksPaths,
  extractGitConfigCommandTargets,
  readInstallHooks,
  localScriptClosure,
  installHookClosure,
  installHookCapabilities,
  applyInstallHookCapabilities,
  evaluateGitHookCapabilities,
  evaluateGitConfigCapabilities,
  evaluateNpmExtensionCapabilities,
  evaluateMcpAndAgentCombos,
  extractSuspiciousPackageDeps,
  evaluateAllowScriptsPolicies,
  detectMasqueradedScript,
  isPlaceholderPassword,
  hasCrossOriginSink,
  checkTyposquat,
  detectObfuscation,
  isTestFile,
  type AllowScriptsPolicy,
  type InstallHook,
  type LocalScriptEntry,
} from "../tree/file-tree-scanner.js"
