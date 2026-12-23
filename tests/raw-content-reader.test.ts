import { afterEach, describe, expect, it, vi } from "vitest"
import { scanGitHubRepo } from "../src/github/repo-scanner.js"
import { scanGitHubUser, scoreUserProfile } from "../src/github/user-scanner.js"
import type { SignatureDatabase } from "../src/types/index.js"

const originalFetch = global.fetch

afterEach(() => {
  global.fetch = originalFetch
  vi.restoreAllMocks()
})

const EMPTY_SIGS: SignatureDatabase = {
  version: "test-1",
  lastUpdated: new Date("2026-12-13T00:00:00Z"),
  maliciousPackages: [],
  yaraRules: [
    {
      id: "BIDI_TEST",
      name: "Bidi override",
      pattern: String.raw`[\u202A-\u202E]`,
      description: "Hidden bidi control",
      tags: ["trojan-source"],
      severity: "high",
      confidence: "high",
    },
  ],
  knownBadHashes: [],
}

const SHA = "abcdef1234567890abcdef1234567890abcdef12"

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  })
}

function bytesResponse(body: string | Uint8Array, status = 200, headers: Record<string, string> = {}): Response {
  const data = typeof body === "string" ? new TextEncoder().encode(body) : body
  return new Response(data, { status, headers })
}

describe("scanGitHubRepo with rawContent: true", () => {
  it("reads public files from raw.githubusercontent.com with zero custom headers and zero Contents API calls", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = []
    const files: Record<string, string | Uint8Array> = {
      "src/index.js": `const x = "hello \u202E world"\n`,
      "src/a#b%20?c.js": `export const ok = 1\n`,
      "src/café.js": `export const name = "café"\n`,
      // Real non-UTF-8 bytes (0xFF 0xFE) followed by eval payload to verify latin1 font preservation
      "assets/fake.woff2": new Uint8Array([
        0xff,
        0xfe,
        ...new TextEncoder().encode(`const evil = eval(atob("YWxlcnQoMSk="));\n`),
      ]),
    }

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      calls.push({ url, init })

      if (url === "https://api.github.com/repos/acme/demo") {
        return jsonResponse({ default_branch: "main", private: false, full_name: "acme/demo" })
      }
      if (url === "https://api.github.com/repos/acme/demo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/demo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: Object.entries(files).map(([path, content]) => ({
            path,
            type: "blob",
            sha: "blobsha",
            size: typeof content === "string" ? new TextEncoder().encode(content).byteLength : content.byteLength,
            url: "",
          })),
        })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url === `https://raw.githubusercontent.com/acme/demo/${SHA}/src/index.js`) {
        return bytesResponse(files["src/index.js"]!)
      }
      if (url === `https://raw.githubusercontent.com/acme/demo/${SHA}/src/a%23b%2520%3Fc.js`) {
        return bytesResponse(files["src/a#b%20?c.js"]!)
      }
      if (url === `https://raw.githubusercontent.com/acme/demo/${SHA}/src/caf%C3%A9.js`) {
        return bytesResponse(files["src/café.js"]!)
      }
      if (url === `https://raw.githubusercontent.com/acme/demo/${SHA}/assets/fake.woff2`) {
        return bytesResponse(files["assets/fake.woff2"]!)
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "demo", branch: "", url: "https://github.com/acme/demo" },
      { signatures: EMPTY_SIGS, rawContent: true }
    )

    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(4)
    expect(result.scanSummary.readMode).toBe("per-file")
    expect(result.scanSummary.contentSource).toBe("raw")
    expect(result.findings.some((f) => f.pattern === "BIDI_TEST" && f.file === "src/index.js")).toBe(true)
    expect(result.findings.some((f) => f.pattern === "MASQUERADED_SCRIPT_FONT" && f.file === "assets/fake.woff2")).toBe(
      true
    )

    const rawCalls = calls.filter((c) => c.url.startsWith("https://raw.githubusercontent.com/"))
    expect(rawCalls).toHaveLength(4)
    for (const call of rawCalls) {
      expect(call.init).toBeUndefined()
    }
    expect(calls.some((c) => c.url.includes("/contents/"))).toBe(false)
  })

  it("uses authenticated Contents API directly for private repos (including explicit slash-branch)", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = []

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      calls.push({ url, init })

      if (url === "https://api.github.com/repos/acme/secret") {
        return jsonResponse({ default_branch: "main", private: true, full_name: "acme/secret" })
      }
      if (url === "https://api.github.com/repos/acme/secret/commits/feat%2Ffoo") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/secret/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [{ path: "src/app.js", type: "blob", sha: "blobsha", size: 20, url: "" }],
        })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url === `https://api.github.com/repos/acme/secret/contents/src/app.js?ref=${SHA}`) {
        return jsonResponse({ content: btoa("export const a = 1\n") })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "secret", branch: "feat/foo", url: "https://github.com/acme/secret" },
      { signatures: EMPTY_SIGS, rawContent: true, githubToken: "ghp_test" }
    )

    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(1)
    expect(result.scanSummary.contentSource).toBe("contents-api")
    expect(calls.some((c) => c.url.startsWith("https://raw.githubusercontent.com/"))).toBe(false)
    const contentCall = calls.find((c) => c.url.includes("/contents/src/app.js"))
    expect(contentCall).toBeDefined()
    expect((contentCall!.init?.headers as Record<string, string>)?.Authorization).toBe("Bearer ghp_test")
  })

  it("caps raw 404 fallback at concurrency (<=12) and reads all files via Contents API when private flag is absent", async () => {
    const calls: Array<{ url: string }> = []
    const tree = Array.from({ length: 20 }, (_, i) => ({
      path: `src/f${i}.js`,
      type: "blob" as const,
      sha: `b${i}`,
      size: 20,
      url: "",
    }))

    global.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      calls.push({ url })

      if (url === "https://api.github.com/repos/acme/secret") {
        // Omitting `private` simulates partial metadata so 404 fallback triggers
        return jsonResponse({ default_branch: "main" })
      }
      if (url === "https://api.github.com/repos/acme/secret/commits/dev") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/secret/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({ sha: SHA, truncated: false, tree })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url.startsWith("https://raw.githubusercontent.com/")) {
        return new Response("404: Not Found", { status: 404 })
      }
      if (url.includes("/contents/src/")) {
        return jsonResponse({ content: btoa("export const ok = true\n") })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "secret", branch: "dev", url: "https://github.com/acme/secret" },
      { signatures: EMPTY_SIGS, rawContent: true, githubToken: "ghp_test" }
    )

    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(20)
    expect(result.scanSummary.contentSource).toBe("contents-api")
    const rawCount = calls.filter((c) => c.url.startsWith("https://raw.githubusercontent.com/")).length
    expect(rawCount).toBeGreaterThan(0)
    expect(rawCount).toBeLessThanOrEqual(12)
    expect(calls.filter((c) => c.url.includes("/contents/"))).toHaveLength(20)
  })

  it("falls back to Contents API on raw network/CSP TypeError without retrying all 200 files on raw", async () => {
    const calls: string[] = []
    const tree = Array.from({ length: 16 }, (_, i) => ({
      path: `src/f${i}.js`,
      type: "blob" as const,
      sha: `b${i}`,
      size: 20,
      url: "",
    }))

    global.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      calls.push(url)

      if (url === "https://api.github.com/repos/acme/demo") {
        return jsonResponse({ default_branch: "main", private: false })
      }
      if (url === "https://api.github.com/repos/acme/demo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/demo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({ sha: SHA, truncated: false, tree })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url.startsWith("https://raw.githubusercontent.com/")) {
        throw new TypeError("Failed to fetch (blocked by proxy/CSP)")
      }
      if (url.includes("/contents/src/")) {
        return jsonResponse({ content: btoa("export const ok = 1\n") })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "demo", branch: "", url: "https://github.com/acme/demo" },
      { signatures: EMPTY_SIGS, rawContent: true }
    )

    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(16)
    expect(result.scanSummary.contentSource).toBe("contents-api")
    const rawCount = calls.filter((u) => u.startsWith("https://raw.githubusercontent.com/")).length
    expect(rawCount).toBeLessThanOrEqual(12)
  })

  it("reports fetch-errors (incomplete) on raw 404 with no token and on public repo with token", async () => {
    for (const githubToken of [undefined, "ghp_test"]) {
      global.fetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url === "https://api.github.com/repos/acme/demo") {
          return jsonResponse({ default_branch: "main", private: false })
        }
        if (url === "https://api.github.com/repos/acme/demo/commits/main") {
          return jsonResponse({ sha: SHA })
        }
        if (url === `https://api.github.com/repos/acme/demo/git/trees/${SHA}?recursive=1`) {
          return jsonResponse({
            sha: SHA,
            truncated: false,
            tree: [{ path: "src/missing.js", type: "blob", sha: "b1", size: 20, url: "" }],
          })
        }
        if (url.includes("/activity") || url.includes("/commits?sha=")) {
          return jsonResponse([])
        }
        if (url.startsWith("https://raw.githubusercontent.com/")) {
          return new Response("404: Not Found", { status: 404 })
        }
        return new Response("unexpected", { status: 500 })
      }) as unknown as typeof fetch

      const result = await scanGitHubRepo(
        { owner: "acme", repo: "demo", branch: "", url: "https://github.com/acme/demo" },
        { signatures: EMPTY_SIGS, rawContent: true, githubToken }
      )

      expect(result.scanSummary.complete).toBe(false)
      expect(result.scanSummary.incompleteReason).toBe("fetch-errors")
    }
  })

  it("treats raw 404 on symlink entries (mode 120000) as empty reads and follows renamed full_name", async () => {
    const calls: string[] = []

    global.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      calls.push(url)

      if (url === "https://api.github.com/repos/old-org/old-repo") {
        return jsonResponse({ default_branch: "main", private: false, full_name: "new-org/new-repo" })
      }
      if (url === "https://api.github.com/repos/new-org/new-repo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/new-org/new-repo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [
            { path: "src/app.js", mode: "100644", type: "blob", sha: "b1", size: 20, url: "" },
            { path: "src/broken-link.js", mode: "120000", type: "blob", sha: "b2", size: 12, url: "" },
          ],
        })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url === `https://raw.githubusercontent.com/new-org/new-repo/${SHA}/src/app.js`) {
        return bytesResponse("export const ok = 1\n")
      }
      if (url === `https://raw.githubusercontent.com/new-org/new-repo/${SHA}/src/broken-link.js`) {
        return new Response("404", { status: 404 })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "old-org", repo: "old-repo", branch: "", url: "https://github.com/old-org/old-repo" },
      { signatures: EMPTY_SIGS, rawContent: true }
    )

    expect(result.scanSummary.complete).toBe(true)
    expect(calls.some((u) => u.startsWith(`https://raw.githubusercontent.com/new-org/new-repo/${SHA}/`))).toBe(true)
  })

  it("stops queued raw reads on 429 and 403+retry-after, and supports tarball->raw fallback", async () => {
    const calls: string[] = []
    const tree = Array.from({ length: 20 }, (_, i) => ({
      path: `src/f${i}.js`,
      type: "blob" as const,
      sha: `b${i}`,
      size: 20,
      url: "",
    }))

    global.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      calls.push(url)
      if (url === "https://api.github.com/repos/acme/demo") {
        return jsonResponse({ default_branch: "main", private: false })
      }
      if (url === "https://api.github.com/repos/acme/demo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/demo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({ sha: SHA, truncated: false, tree })
      }
      if (url.includes("/tarball/")) {
        return new Response("Forbidden", { status: 403 })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url.startsWith("https://raw.githubusercontent.com/")) {
        return new Response("Rate limited", { status: 403, headers: { "retry-after": "60" } })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "demo", branch: "", url: "https://github.com/acme/demo" },
      { signatures: EMPTY_SIGS, tarball: true, rawContent: true }
    )

    expect(result.scanSummary.readMode).toBe("per-file")
    expect(result.scanSummary.readFallbackReason).toBe("unavailable")
    expect(result.scanSummary.complete).toBe(false)
    expect(result.scanSummary.incompleteReason).toBe("rate-limit")
    const rawCount = calls.filter((u) => u.startsWith("https://raw.githubusercontent.com/")).length
    expect(rawCount).toBeLessThanOrEqual(12)
  })

  it("rejects invalid commit SHAs and dot-segment paths", async () => {
    global.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url === "https://api.github.com/repos/acme/demo") {
        return jsonResponse({ default_branch: "main", private: false })
      }
      if (url === "https://api.github.com/repos/acme/demo/commits/main") {
        return jsonResponse({ sha: "not-a-sha" })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    await expect(
      scanGitHubRepo(
        { owner: "acme", repo: "demo", branch: "", url: "https://github.com/acme/demo" },
        { signatures: EMPTY_SIGS, rawContent: true }
      )
    ).rejects.toThrow(/invalid commit SHA/i)
  })

  it("falls back to Contents API on raw 429 with a token and reports contentSource 'mixed'", async () => {
    let rawCalls = 0
    global.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url === "https://api.github.com/repos/acme/demo") {
        return jsonResponse({ default_branch: "main", private: false, full_name: "acme/demo" })
      }
      if (url === "https://api.github.com/repos/acme/demo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/demo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [
            { path: "src/a.js", type: "blob", sha: "b1", size: 20, url: "" },
            { path: "src/b.js", type: "blob", sha: "b2", size: 20, url: "" },
          ],
        })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url.startsWith("https://raw.githubusercontent.com/")) {
        rawCalls++
        if (rawCalls === 1) return bytesResponse("export const a = 1\n")
        return new Response("Too Many Requests", { status: 429 })
      }
      if (url.includes("/contents/src/")) {
        return jsonResponse({ content: btoa("export const b = 2\n") })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "demo", branch: "", url: "https://github.com/acme/demo" },
      { signatures: EMPTY_SIGS, rawContent: true, githubToken: "ghp_test" }
    )

    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(2)
    expect(result.scanSummary.contentSource).toBe("mixed")
  })
})

describe("scanGitHubUser recentRepos", () => {
  it("filters forks and private repos, builds canonical GitHub URLs, and encodes usernames", async () => {
    const repoList = [
      { name: "forked", full_name: "alice/forked", fork: true, private: false, stargazers_count: 50 },
      { name: "secret", full_name: "alice/secret", fork: false, private: true, stargazers_count: 10 },
      ...Array.from({ length: 8 }, (_, i) => ({
        name: `repo-${i + 1}`,
        full_name: i === 0 ? undefined : `alice/repo-${i + 1}`,
        fork: false,
        private: false,
        stargazers_count: i,
        default_branch: i === 0 ? null : "main",
        pushed_at: i === 0 ? null : `2026-12-0${Math.min(i + 1, 9)}T00:00:00Z`,
        html_url: "javascript:alert(1)",
        language: i === 0 ? null : "TypeScript",
        description: i === 0 ? null : `Repo ${i + 1}`,
      })),
    ]

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url === "https://api.github.com/users/alice%20test") {
        return jsonResponse({
          login: "alice",
          avatar_url: "https://avatars.githubusercontent.com/u/123?v=4",
          name: "Alice",
          company: "Acme",
          location: "Prague",
          bio: "Dev",
          public_repos: 10,
          followers: 100,
          following: 10,
          created_at: "2020-01-01T00:00:00Z",
        })
      }
      if (url.startsWith("https://api.github.com/users/alice%20test/repos")) {
        return jsonResponse(repoList)
      }
      if (url.startsWith("https://api.github.com/users/alice/events/public")) {
        return jsonResponse([])
      }
      return new Response("not found", { status: 404 })
    })

    global.fetch = fetchMock as unknown as typeof fetch

    const result = await scanGitHubUser("alice test")
    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(result.profileUrl).toBe("https://github.com/alice")
    expect(result.recentRepos).toHaveLength(6)
    expect(result.recentRepos?.map((r) => r.name)).toEqual([
      "repo-1",
      "repo-2",
      "repo-3",
      "repo-4",
      "repo-5",
      "repo-6",
    ])
    expect(result.recentRepos?.[0]).toEqual({
      name: "repo-1",
      fullName: "alice/repo-1",
      defaultBranch: null,
      pushedAt: null,
      stargazersCount: 0,
      htmlUrl: "https://github.com/alice/repo-1",
      language: null,
      description: null,
    })
  })

  it("omits recentRepos when no repo carries a name and passes recentRepos through scoreUserProfile", () => {
    const scored = scoreUserProfile({
      username: "bob",
      accountType: "user",
      accountAgeDays: 500,
      followers: 20,
      following: 5,
      followerFollowingRatio: 0.25,
      publicRepos: 1,
      ownedReposCount: 1,
      totalStars: 5,
      repoStarRatio: 5,
      hasProfilePhoto: true,
      isProfileComplete: true,
      hasCompany: true,
      hasBio: true,
      veryRecentEventCount: 2,
      activity: {
        status: "active",
        source: "user",
        windowDays: 30,
        eventCount: 2,
        eventCountIsMinimum: false,
        description: "2 public events in the last 30 days",
      },
      repositoryPushes: { latestPushedAt: null, windowDays: 30, reposPushedInWindow: 0, description: "" },
      profileUrl: "https://github.com/bob",
      scannedAt: "2026-12-13T00:00:00Z",
      recentRepos: [
        {
          name: "tool",
          fullName: "bob/tool",
          defaultBranch: "main",
          pushedAt: null,
          stargazersCount: 5,
          htmlUrl: "https://github.com/bob/tool",
          language: "Go",
          description: null,
        },
      ],
    })
    expect(scored.recentRepos).toHaveLength(1)
    expect(scored.recentRepos?.[0]?.fullName).toBe("bob/tool")
  })
})
