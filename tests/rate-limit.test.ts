import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { githubApiError, GitHubApiError } from "../src/github/api-error.js"
import { QuotaTracker, readRateLimit } from "../src/github/rate-limit.js"
import { scanGitHubRepo } from "../src/github/repo-scanner.js"
import { scanGitHubUser } from "../src/github/user-scanner.js"
import type { RepoScanOptions, SignatureDatabase } from "../src/types/index.js"

const NOW = Date.parse("2026-12-24T12:00:00Z")
const inMinutes = (minutes: number) => String(NOW / 1000 + minutes * 60)
const iso = (minutes: number) => new Date(NOW + minutes * 60_000).toISOString()

const originalFetch = global.fetch
beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] })
})
afterEach(() => {
  global.fetch = originalFetch
  vi.useRealTimers()
})

const reply = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers })
const spent = (reset = inMinutes(23)) => ({
  "x-ratelimit-limit": "60",
  "x-ratelimit-remaining": "0",
  "x-ratelimit-reset": reset,
})

describe("readRateLimit", () => {
  const read = (status: number, headers: Record<string, string>, message = "") =>
    readRateLimit(new Response(null, { status, headers }), false, message)

  it.each([
    ["the hourly budget", 403, spent(), "API rate limit exceeded for 1.2.3.4.", "primary", iso(23)],
    ["the hourly budget as a 429", 429, spent(), "", "primary", iso(23)],
    ["a secondary limit with retry-after", 403, { "retry-after": "60", "x-ratelimit-remaining": "41", "x-ratelimit-reset": inMinutes(50) }, "You have exceeded a secondary rate limit.", "secondary", iso(1)],
    ["a secondary limit named only in the message", 403, { "x-ratelimit-remaining": "41", "x-ratelimit-reset": inMinutes(50) }, "You have exceeded a secondary rate limit.", "secondary", undefined],
    ["a 429 without headers", 429, {}, "", "secondary", undefined],
    ["the hourly budget without headers", 403, {}, "API rate limit exceeded", "primary", undefined],
    ["both limits at once, waiting for the later", 403, { ...spent(), "retry-after": "60" }, "You have exceeded a secondary rate limit.", "secondary", iso(23)],
    ["a reset days away, from a wrong clock", 403, spent(inMinutes(3000)), "API rate limit exceeded", "primary", undefined],
    ["a reset long past, from a wrong clock", 403, spent(inMinutes(-90)), "API rate limit exceeded", "primary", undefined],
    ["the hourly budget as a 429, named only in the message", 429, {}, "API rate limit exceeded", "primary", undefined],
    ["the reset when only the remaining count is missing", 403, { "x-ratelimit-reset": inMinutes(23) }, "API rate limit exceeded", "primary", iso(23)],
    ["a limit with hourly budget left", 403, { "x-ratelimit-remaining": "41", "x-ratelimit-reset": inMinutes(50) }, "Rate limit hit, slow down", "secondary", undefined],
    ["an absurd retry-after", 403, { "retry-after": "99999999999999" }, "", "secondary", undefined],
    ["a malformed reset", 403, spent("soon"), "API rate limit exceeded", "primary", undefined],
  ])("reads %s", (_, status, headers, message, kind, retryAt) => {
    expect(read(status, headers as Record<string, string>, message)).toEqual({
      kind,
      authenticated: false,
      ...(retryAt ? { retryAt } : {}),
    })
  })

  it.each([
    ["a permission failure on the last request of the hour", 403, spent(), "Resource not accessible by personal access token"],
    ["a plain 403", 403, { "x-ratelimit-remaining": "12" }, "Forbidden"],
    ["a server error", 500, spent(), ""],
  ])("does not mistake %s for a limit", (_, status, headers, message) => {
    expect(read(status, headers, message)).toBeNull()
  })
})

describe("GitHubApiError kinds", () => {
  it.each([
    ["rate-limit", 403, "API rate limit exceeded", spent()],
    ["rate-limit", 429, "", {}],
    ["token-rejected", 401, "Bad credentials", {}],
    ["token-permission", 403, "Resource not accessible by personal access token", spent()],
    ["token-policy", 403, "`acme` forbids access via a personal access token (classic).", {}],
    ["sso", 403, "Resource protected by organization SAML enforcement.", {}],
    ["not-found", 404, "Not Found", {}],
    ["other", 403, "Repository access blocked by its associated owner", {}],
    ["other", 500, "", {}],
  ])("%s for a %i saying %j", async (kind, status, message, headers) => {
    const error = await githubApiError(reply({ message }, status, headers as Record<string, string>))
    expect(error).toBeInstanceOf(GitHubApiError)
    expect(error).toMatchObject({ kind, status })
    expect(Boolean(error.rateLimit)).toBe(kind === "rate-limit")
  })

  it("no longer tells everyone to add a token", async () => {
    const error = await githubApiError(reply({ message: "API rate limit exceeded" }, 403, spent()), undefined, true)
    expect(error.message).toBe("GitHub API rate limit reached (403).")
    expect(error.rateLimit).toEqual({ kind: "primary", authenticated: true, retryAt: iso(23) })
  })
})

describe("QuotaTracker", () => {
  const headers = (remaining: number, extra: Record<string, string> = {}) =>
    new Response(null, {
      headers: {
        "x-ratelimit-limit": "60",
        "x-ratelimit-remaining": String(remaining),
        "x-ratelimit-reset": inMinutes(30),
        ...extra,
      },
    })

  it("keeps the lowest count of the window when responses arrive out of order", () => {
    const quota = new QuotaTracker()
    for (const n of [40, 38, 39]) quota.note(headers(n), false)
    expect(quota.current).toEqual({ limit: 60, remaining: 38, resetAt: iso(30), authenticated: false })
    quota.note(headers(59, { "x-ratelimit-reset": inMinutes(60) }), false)
    expect(quota.current?.remaining).toBe(59)
  })

  it("ignores other budgets and responses without headers", () => {
    const quota = new QuotaTracker()
    quota.note(new Response(null), false)
    quota.note(headers(3, { "x-ratelimit-resource": "search" }), false)
    expect(quota.current).toBeUndefined()
  })

  it("ignores the anonymous headers of a rejected token", () => {
    const quota = new QuotaTracker()
    const { headers: h } = headers(12)
    quota.note(new Response(null, { status: 401, headers: h }), true)
    expect(quota.current).toBeUndefined()
  })

  it("moves to the anonymous budget when the token is dropped, and stays there", () => {
    const quota = new QuotaTracker()
    quota.note(headers(4000, { "x-ratelimit-limit": "5000" }), true)
    quota.note(headers(50), false)
    quota.note(headers(3999, { "x-ratelimit-limit": "5000" }), true)
    expect(quota.current).toMatchObject({ limit: 60, remaining: 50, authenticated: false })
  })
})

const SHA = "a".repeat(40)
const signatures: SignatureDatabase = {
  version: "t", lastUpdated: new Date(NOW), maliciousPackages: [], yaraRules: [], knownBadHashes: [],
}

/** A repo of three files that counts down from `budget`, like GitHub does. */
function mockGitHub(budget = 60, options: { rejectToken?: boolean; rawStatus?: number; refusal?: () => Response } = {}) {
  const api: string[] = []
  const raw: string[] = []
  let left = budget
  global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input))
    const authenticated = "Authorization" in ((init?.headers ?? {}) as Record<string, string>)
    if (url.host === "raw.githubusercontent.com") {
      raw.push(url.pathname)
      return new Response("export const a = 1\n", { status: options.rawStatus ?? 200 })
    }
    api.push(url.pathname)
    if (authenticated && options.rejectToken) return reply({ message: "Bad credentials" }, 401)
    if (left <= 0) return options.refusal?.() ?? reply({ message: "API rate limit exceeded" }, 403, spent())
    left--
    const headers = { "x-ratelimit-limit": "60", "x-ratelimit-remaining": String(left), "x-ratelimit-reset": inMinutes(23) }
    const path = url.pathname
    if (path.endsWith("/activity") || path.endsWith("/commits") || path.endsWith("/events/public")) return reply([], 200, headers)
    if (path.includes("/commits/")) return reply({ sha: SHA }, 200, headers)
    if (path.includes("/git/trees/"))
      return reply({ sha: SHA, truncated: false, tree: ["a", "b", "c"].map((n) => ({ path: `src/${n}.js`, type: "blob", sha: n, size: 19, url: "" })) }, 200, headers)
    if (path.includes("/contents/")) return reply({ content: btoa("export const a = 1\n") }, 200, headers)
    if (path.includes("/tarball/")) return reply({}, 404, headers)
    if (path.startsWith("/users/") && path.endsWith("/repos")) return reply([], 200, headers)
    if (path.startsWith("/users/"))
      return reply({ login: "dev", type: "User", avatar_url: "", name: null, company: null, location: null, bio: null, public_repos: 0, followers: 0, following: 0, created_at: "2020-01-01T00:00:00Z" }, 200, headers)
    return reply({ default_branch: "main", private: false, full_name: "acme/app" }, 200, headers)
  }) as unknown as typeof fetch
  return { api, raw }
}

const repo = { owner: "acme", repo: "app", branch: "", url: "https://github.com/acme/app" }
const scan = (options: Partial<RepoScanOptions> = {}, branch = "") =>
  scanGitHubRepo({ ...repo, branch }, { signatures, ...options })

describe("scan request counts", () => {
  it("spends five requests on a public repo read from the raw host", async () => {
    const { api, raw } = mockGitHub()
    const result = await scan({ rawContent: true })
    expect(api).toHaveLength(5)
    expect(raw).toHaveLength(3)
    expect(result.quota).toEqual({ limit: 60, remaining: 55, resetAt: iso(23), authenticated: false })
    expect(result.rateLimit).toBeUndefined()
  })

  it("saves the lookup the caller already made, and follows its rename", async () => {
    const { api } = mockGitHub()
    const result = await scan({
      rawContent: true,
      knownRepo: { defaultBranch: "main", private: false, fullName: "acme/renamed" },
    })
    expect(api).toHaveLength(4)
    expect(api[0]).toBe("/repos/acme/renamed/commits/main")
    expect(result.scanSummary).toMatchObject({ complete: true, filesScanned: 3 })
  })

  it("keeps the caller's branch over the known default", async () => {
    const { api } = mockGitHub()
    await scan({ rawContent: true, knownRepo: { defaultBranch: "main", private: false, fullName: "acme/app" } }, "dev")
    expect(api[0]).toBe("/repos/acme/app/commits/dev")
  })

  it("asks for itself when there is a token, which also checks the token", async () => {
    const { api } = mockGitHub()
    await scan({ rawContent: true, githubToken: "t", knownRepo: { defaultBranch: "main", private: false, fullName: "acme/app" } })
    expect(api[0]).toBe("/repos/acme/app")
  })

  it("spends one request per file through the Contents API", async () => {
    const { api } = mockGitHub()
    await scan()
    expect(api).toHaveLength(8)
  })

  it("spends three requests on a profile", async () => {
    const { api } = mockGitHub()
    const result = await scanGitHubUser("dev")
    expect(api).toHaveLength(3)
    expect(result.quota?.remaining).toBe(57)
  })
})

describe("rate limits in scans", () => {
  it("keeps the token's quota when only the events feed refuses the token", async () => {
    mockGitHub()
    const api = global.fetch
    global.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const token = "Authorization" in ((init?.headers ?? {}) as Record<string, string>)
      if (token && String(input).includes("/events"))
        return reply({ message: "Resource not accessible by personal access token" }, 403)
      const response = await api(input, init)
      if (token) {
        response.headers.set("x-ratelimit-limit", "5000")
        response.headers.set("x-ratelimit-remaining", "4000")
      }
      return response
    }) as typeof fetch
    const result = await scanGitHubUser("dev", { githubToken: "t" })
    expect(result.activity.status).not.toBe("unknown")
    expect(result.quota).toMatchObject({ limit: 5000, remaining: 4000, authenticated: true })
  })

  it("throws the reset time when the scan can't start", async () => {
    mockGitHub(0)
    await expect(scan()).rejects.toMatchObject({
      kind: "rate-limit",
      rateLimit: { kind: "primary", authenticated: false, retryAt: iso(23) },
    })
    await expect(scanGitHubUser("dev")).rejects.toMatchObject({ kind: "rate-limit", rateLimit: { retryAt: iso(23) } })
  })

  it("reports the reset time when the budget runs out part-way", async () => {
    mockGitHub(6)
    const result = await scan()
    expect(result.scanSummary.incompleteReason).toBe("rate-limit")
    expect(result.rateLimit).toEqual({ kind: "primary", authenticated: false, retryAt: iso(23) })
    expect(result.quota?.remaining).toBe(0)
  })

  it("sees a secondary limit that only the message names", async () => {
    mockGitHub(5, {
      refusal: () => reply({ message: "You have exceeded a secondary rate limit." }, 403, { "x-ratelimit-remaining": "41" }),
    })
    const result = await scan()
    expect(result.scanSummary.incompleteReason).toBe("rate-limit")
    expect(result.rateLimit).toEqual({ kind: "secondary", authenticated: false })
  })

  it("keeps a permission failure apart from a limit", async () => {
    mockGitHub(5, {
      refusal: () => reply({ message: "Resource not accessible by personal access token" }, 403, spent()),
    })
    const result = await scan()
    expect(result.scanSummary.incompleteReason).toBe("fetch-errors")
    expect(result.rateLimit).toBeUndefined()
  })

  it("claims no reset time for the raw host, which has its own limit", async () => {
    mockGitHub(60, { rawStatus: 429 })
    const result = await scan({ rawContent: true })
    expect(result.rateLimit).toEqual({ kind: "secondary", authenticated: false })
    expect(result.quota?.remaining).toBe(55)
  })

  it("blames a rejected token first, but says when the public limit resets", async () => {
    mockGitHub(0, { rejectToken: true })
    for (const run of [scan({ githubToken: "old" }), scanGitHubUser("dev", { githubToken: "old" })])
      await expect(run).rejects.toMatchObject({
        kind: "token-rejected",
        rateLimit: { kind: "primary", authenticated: false, retryAt: iso(23) },
      })
  })
})
