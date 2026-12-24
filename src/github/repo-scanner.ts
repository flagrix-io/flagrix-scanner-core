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
  GitHubRateLimit,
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
  type GitHubApiError,
  githubApiError,
  githubNotFoundError,
  tokenRejectedAndLimited,
} from "./api-error.js"
import { fetchHistorySignals } from "./history-signals.js"
import {
  MAX_TARBALL_TREE_BYTES,
  readRepoTarball,
  type TarballFallbackReason,
  type TarballKeep,
} from "./tarball.js"
import { isRateLimitResponse, QuotaTracker, readErrorMessage, readRateLimit } from "./rate-limit.js"

interface GitHubTreeItem {
  path: string
  mode?: string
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

const VALID_COMMIT_SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i

/**
 * URL-encode each path segment and reject empty or dot segments (`.`, `..`)
 * so a crafted path cannot climb outside `/{owner}/{repo}/{sha}/`.
 */
function encodeGitHubPath(path: string): string | null {
  const segments = path.split("/")
  const encoded: string[] = []
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") return null
    encoded.push(encodeURIComponent(seg))
  }
  return encoded.join("/")
}

export async function scanGitHubRepo(
  repo: GitHubRepoInfo,
  options: RepoScanOptions
): Promise<GitHubScanResult> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github.v3+json",
  }
  // In browsers/workers, User-Agent triggers an extra CORS preflight per URL
  // on Firefox while Chrome strips it; keep it only in non-browser runtimes.
  if (typeof self === "undefined") {
    headers["User-Agent"] = "Flagrix-Extension"
  }

  const token = options.githubToken?.trim()
  let hasValidToken = Boolean(token)
  let tokenRejected = false
  let tokenRejectedError: GitHubApiError | null = null
  const quota = new QuotaTracker()

  // Every GitHub API request goes through here, so the quota stays current.
  const fetchCounted: typeof fetch = async (input, init) => {
    const response = await fetch(input, init)
    quota.note(response, "Authorization" in ((init?.headers ?? {}) as Record<string, string>))
    return response
  }

  if (token) {
    headers["Authorization"] = `Bearer ${token}`
  }

  // GitHub returns 401 even for public repos when Authorization holds an
  // expired or revoked token. Drop the header and retry without it so public
  // repos still scan while within anonymous limits; keep the 401 error so
  // private repos or a spent anonymous quota still report the bad token
  // instead of telling the user to add one.
  async function fetchGitHubApi(url: string): Promise<{ response: Response; retriedUnauth: boolean }> {
    const reqHeaders = { ...headers }
    const response = await fetchCounted(url, { headers: reqHeaders })
    if (response.status === 401 && "Authorization" in reqHeaders) {
      tokenRejectedError ??= await githubApiError(response)
      hasValidToken = false
      tokenRejected = true
      delete headers["Authorization"]
      return { response: await fetchCounted(url, { headers: { ...headers } }), retriedUnauth: true }
    }
    return { response, retriedUnauth: false }
  }

  async function throwApiFailure(response: Response, retriedUnauth: boolean): Promise<never> {
    if (response.status === 404) {
      await response.body?.cancel().catch(() => {})
      if (tokenRejected && repoIsPrivate === false) {
        throw new Error("Branch or commit not found (404).")
      }
      if (retriedUnauth && tokenRejectedError) throw tokenRejectedError
      throw githubNotFoundError(hasValidToken)
    }
    const error = await githubApiError(response, undefined, hasValidToken)
    if (tokenRejected && tokenRejectedError && error.kind === "rate-limit") {
      throw tokenRejectedAndLimited(tokenRejectedError, error.rateLimit)
    }
    throw error
  }

  let canonicalOwner = repo.owner
  let canonicalRepo = repo.repo
  let encodedOwner = encodeURIComponent(canonicalOwner)
  let encodedRepo = encodeURIComponent(canonicalRepo)

  // Follow renamed/transferred repos so raw.githubusercontent.com reads the
  // canonical owner/repo path.
  function adoptFullName(fullName: unknown): void {
    if (typeof fullName !== "string") return
    const parts = fullName.split("/")
    if (parts.length === 2 && parts[0] && parts[1]) {
      canonicalOwner = parts[0]
      canonicalRepo = parts[1]
      encodedOwner = encodeURIComponent(canonicalOwner)
      encodedRepo = encodeURIComponent(canonicalRepo)
    }
  }

  let branch = repo.branch
  let repoIsPrivate: boolean | undefined
  // Fetch repo metadata when the default branch is unknown, or when using
  // rawContent with a token so `private` and canonical `full_name` are known
  // upfront (1 authenticated call out of 5,000/hr) instead of guessing on 404.
  // A caller that has just looked the repo up can pass what it learned.
  const known = hasValidToken ? undefined : options.knownRepo
  if (known) {
    branch ||= known.defaultBranch || "main"
    repoIsPrivate = known.private
    adoptFullName(known.fullName)
  } else if (!branch || (options.rawContent && hasValidToken)) {
    const { response: repoResponse, retriedUnauth } = await fetchGitHubApi(
      `https://api.github.com/repos/${encodedOwner}/${encodedRepo}`
    )
    if (!repoResponse.ok) {
      await throwApiFailure(repoResponse, retriedUnauth)
    }
    const repoData = await repoResponse.json()
    if (!branch) {
      branch = repoData.default_branch || "main"
    }
    if (typeof repoData.private === "boolean") {
      repoIsPrivate = repoData.private
    }
    adoptFullName(repoData.full_name)
  }

  // Pin the scan to the branch's current commit so the whole read — tree
  // and every file — is one immutable snapshot. Without this, the repo can
  // change between requests (or between scan and clone) while the verdict
  // silently keeps referring to content nobody can see anymore (TOCTOU).
  const { response: commitResponse, retriedUnauth: commitRetriedUnauth } = await fetchGitHubApi(
    `https://api.github.com/repos/${encodedOwner}/${encodedRepo}/commits/${encodeURIComponent(branch)}`
  )
  if (!commitResponse.ok) {
    await throwApiFailure(commitResponse, commitRetriedUnauth)
  }
  const commitBody = (await commitResponse.json()) as { sha?: unknown }
  const commitSha = typeof commitBody?.sha === "string" ? commitBody.sha : ""
  if (!VALID_COMMIT_SHA_RE.test(commitSha)) {
    throw new Error("GitHub API returned an invalid commit SHA.")
  }

  const treeUrl = `https://api.github.com/repos/${encodedOwner}/${encodedRepo}/git/trees/${commitSha}?recursive=1`
  const { response: treeResponse, retriedUnauth: treeRetriedUnauth } = await fetchGitHubApi(treeUrl)

  if (!treeResponse.ok) {
    await throwApiFailure(treeResponse, treeRetriedUnauth)
  }

  const tree: GitHubTreeResponse = await treeResponse.json()
  const symlinkPaths = new Set<string>()
  const entries: FileTreeEntry[] = tree.tree.map((item) => {
    if (item.mode === "120000") symlinkPaths.add(item.path)
    return {
      path: item.path,
      size: item.size,
      type: item.type,
    }
  })

  // History signals need only the branch and commit, both known already,
  // so start their two requests now and collect them after the files are
  // read instead of paying for them at the end. Failure yields no signal
  // (it never rejects), so nothing here can fail the scan.
  const historySignals = fetchHistorySignals(
    `${encodedOwner}/${encodedRepo}`,
    branch,
    commitSha,
    { ...headers },
    fetchCounted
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

  const treeBytes = tree.tree.reduce(
    (total, item) => total + (item.type === "blob" ? item.size ?? 0 : 0),
    0
  )
  if (options.tarball) {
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
      const tarballFetch: typeof fetch = async (input, init) => {
        const reqHeaders = { ...headers }
        const res = await fetchCounted(input, { ...init, headers: reqHeaders })
        if (res.status === 401 && "Authorization" in reqHeaders) {
          await res.body?.cancel().catch(() => {})
          hasValidToken = false
          tokenRejected = true
          delete headers["Authorization"]
          return fetchCounted(input, { ...init, headers: { ...headers } })
        }
        return res
      }
      const read = await readRepoTarball(
        canonicalOwner,
        canonicalRepo,
        commitSha,
        wanted,
        { ...headers },
        tarballFetch,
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
  let rateLimit: GitHubRateLimit | undefined
  let readViaRaw = false
  let readViaApi = false
  // Private repos cannot be fetched from raw.githubusercontent.com in a
  // browser (GitHub rejects CORS preflight with Authorization on that host),
  // so authenticated private repos read through the Contents API directly.
  let useApiContents = !options.rawContent || (hasValidToken && repoIsPrivate === true)

  const readFile: FileTreeReader = async (entry) => {
    const fromTarball = tarballFiles?.get(entry.path)
    if (fromTarball) {
      tarballFiles!.delete(entry.path)
      return { state: "read", content: fromTarball }
    }

    const encodedPath = encodeGitHubPath(entry.path)
    if (!encodedPath) return { state: "failed" }

    if (!useApiContents) {
      if (rawRateLimited) return { state: "rate-limited" }

      // No custom headers: keeps this a CORS-simple GET on raw.githubusercontent.com
      // (zero preflight, zero REST API rate-limit usage). Note that raw sends no
      // Access-Control-Expose-Headers, so browsers cannot inspect Retry-After on 403;
      // the explicit 429 check handles standard throttling.
      const rawUrl = `https://raw.githubusercontent.com/${encodedOwner}/${encodedRepo}/${commitSha}/${encodedPath}`
      let rawResponse: Response | null = null
      try {
        rawResponse = await fetch(rawUrl)
      } catch {
        // Network/CORS/CSP/proxy block on raw.githubusercontent.com: switch to
        // the Contents API circuit-breaker so queued files don't keep failing
        // against an unreachable host.
        useApiContents = true
      }

      if (rawResponse) {
        if (rawResponse.ok) {
          readViaRaw = true
          const bytes = new Uint8Array(await rawResponse.arrayBuffer())
          return { state: "read", content: bytes }
        }

        await rawResponse.body?.cancel().catch(() => {})

        // Broken or directory symlinks (mode 120000) can 404 on raw while
        // Contents API returns an empty symlink object; treat as empty read
        // so public repos with symlinks don't become incomplete.
        if (rawResponse.status === 404 && symlinkPaths.has(entry.path)) {
          readViaRaw = true
          return { state: "read", content: "" }
        }

        // If `repoIsPrivate` was not reported (e.g. partial API mock or skipped
        // metadata) and a valid token is available, a 404 from raw likely
        // indicates a private repo — flip to the Contents API and retry immediately.
        if (rawResponse.status === 404 && hasValidToken && repoIsPrivate !== false) {
          useApiContents = true
        } else if (rawResponse.status === 429 || isRateLimitResponse(rawResponse)) {
          if (hasValidToken) {
            // Fall back to the 5,000 req/hr authenticated Contents API.
            useApiContents = true
          } else {
            rawRateLimited = true
            // This host counts downloads apart from the API and sends no reset.
            rateLimit ??= readRateLimit(rawResponse, false) ?? undefined
            return { state: "rate-limited" }
          }
        } else {
          return { state: "failed" }
        }
      }
    }

    if (apiRateLimited) return { state: "rate-limited" }

    const contentUrl = `https://api.github.com/repos/${encodedOwner}/${encodedRepo}/contents/${encodedPath}?ref=${commitSha}`
    const reqHeaders = { ...headers }
    let contentResponse = await fetchCounted(contentUrl, { headers: reqHeaders })
    if (contentResponse.status === 401 && "Authorization" in reqHeaders) {
      await contentResponse.body?.cancel().catch(() => {})
      hasValidToken = false
      tokenRejected = true
      delete headers["Authorization"]
      contentResponse = await fetchCounted(contentUrl, { headers: { ...headers } })
    }

    if (!contentResponse.ok) {
      // A secondary limit can say so only in the message, so a 403 is worth
      // reading. Other failures aren't.
      const refused = contentResponse.status === 403 || contentResponse.status === 429
      const message = refused ? await readErrorMessage(contentResponse) : ""
      if (!refused) await contentResponse.body?.cancel().catch(() => {})
      const limit = readRateLimit(contentResponse, hasValidToken, message)
      if (limit) {
        apiRateLimited = true
        rateLimit ??= limit
        return { state: "rate-limited" }
      }
      return { state: "failed" }
    }

    readViaApi = true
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
      label: `${canonicalOwner}/${canonicalRepo}`,
      location: repo.url,
      ref: branch,
    },
    preSkippedOverLimit: readMode === "tarball" ? overBudgetFonts : undefined,
    extraFindings: historySignals,
  })

  const contentSource: "raw" | "contents-api" | "mixed" | undefined =
    readMode === "tarball"
      ? undefined
      : readViaRaw && readViaApi
        ? "mixed"
        : readViaRaw
          ? "raw"
          : readViaApi
            ? "contents-api"
            : options.rawContent && !useApiContents
              ? "raw"
              : "contents-api"

  const { source: _source, scanSummary, ...rest } = treeResult
  return {
    ...rest,
    repo,
    commitSha,
    ...(tokenRejected ? { tokenRejected: true } : {}),
    ...(rateLimit && scanSummary.incompleteReason === "rate-limit" ? { rateLimit } : {}),
    ...(quota.current ? { quota: quota.current } : {}),
    scanSummary: {
      ...scanSummary,
      listedEntries: tree.tree.length,
      ...(tree.tree.every(item => item.type !== "blob" || item.size !== undefined)
        ? { listedBytes: treeBytes } : {}),
      readMode,
      ...(contentSource ? { contentSource } : {}),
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
