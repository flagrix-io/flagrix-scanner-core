import { afterEach, describe, expect, it, vi } from "vitest"
import { scanGitHubRepo } from "../src/github/repo-scanner.js"
import { scanGitHubUser } from "../src/github/user-scanner.js"
import type { SignatureDatabase } from "../src/types/index.js"

const originalFetch = global.fetch

afterEach(() => {
  global.fetch = originalFetch
  vi.restoreAllMocks()
})

const EMPTY_SIGS: SignatureDatabase = {
  version: "test-1",
  lastUpdated: new Date("2026-12-15T00:00:00Z"),
  maliciousPackages: [],
  yaraRules: [],
  knownBadHashes: [],
}

const SHA = "abcdef1234567890abcdef1234567890abcdef12"

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  })
}

function hasAuth(init?: RequestInit): boolean {
  const h = init?.headers as Record<string, string> | undefined
  return Boolean(h?.Authorization || h?.authorization)
}

describe("expired GitHub token fallback to unauthenticated public scans", () => {
  it("falls back to unauthenticated scan for a public repo when /repos returns 401", async () => {
    const calls: Array<{ url: string; authed: boolean }> = []

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const authed = hasAuth(init)
      calls.push({ url, authed })

      if (authed) {
        return jsonResponse({ message: "Bad credentials" }, 401)
      }
      if (url === "https://api.github.com/repos/acme/public-repo") {
        return jsonResponse({ default_branch: "main", private: false, full_name: "acme/public-repo" })
      }
      if (url === "https://api.github.com/repos/acme/public-repo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/public-repo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [{ path: "src/index.js", type: "blob", sha: "blob1", size: 20, url: "" }],
        })
      }
      if (url === `https://api.github.com/repos/acme/public-repo/contents/src/index.js?ref=${SHA}`) {
        return jsonResponse({ content: Buffer.from("export const ok = 1\n").toString("base64") })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      return jsonResponse({ message: "Not Found" }, 404)
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "public-repo", branch: "", url: "https://github.com/acme/public-repo" },
      { signatures: EMPTY_SIGS, githubToken: "ghp_expired_token" }
    )

    expect(result.tokenRejected).toBe(true)
    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(1)
    expect(result.riskLevel).toBe("low")
    // Only the very first request carried the expired token; everything after ran unauthenticated.
    expect(calls.filter((c) => c.authed)).toHaveLength(1)
    expect(calls[0]!.url).toBe("https://api.github.com/repos/acme/public-repo")
  })

  it("falls back when branch is already known and /commits returns 401 first", async () => {
    const calls: Array<{ url: string; authed: boolean }> = []

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const authed = hasAuth(init)
      calls.push({ url, authed })

      if (authed) {
        return jsonResponse({ message: "Bad credentials" }, 401)
      }
      if (url === "https://api.github.com/repos/acme/public-repo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/public-repo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [{ path: "src/index.js", type: "blob", sha: "blob1", size: 20, url: "" }],
        })
      }
      if (url === `https://api.github.com/repos/acme/public-repo/contents/src/index.js?ref=${SHA}`) {
        return jsonResponse({ content: Buffer.from("export const ok = 1\n").toString("base64") })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      return jsonResponse({ message: "Not Found" }, 404)
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "public-repo", branch: "main", url: "https://github.com/acme/public-repo" },
      { signatures: EMPTY_SIGS, githubToken: "ghp_expired_token" }
    )

    expect(result.tokenRejected).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(1)
    expect(calls.filter((c) => c.authed)).toHaveLength(1)
    expect(calls[0]!.url).toBe("https://api.github.com/repos/acme/public-repo/commits/main")
  })

  it("falls back to raw.githubusercontent.com for a public repo with rawContent: true and an expired token", async () => {
    const calls: Array<{ url: string; authed: boolean }> = []

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const authed = hasAuth(init)
      calls.push({ url, authed })

      if (authed) {
        return jsonResponse({ message: "Bad credentials" }, 401)
      }
      if (url === "https://api.github.com/repos/acme/public-repo") {
        return jsonResponse({ default_branch: "main", private: false, full_name: "acme/public-repo" })
      }
      if (url === "https://api.github.com/repos/acme/public-repo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/public-repo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [{ path: "src/index.js", type: "blob", sha: "blob1", size: 20, url: "" }],
        })
      }
      if (url === `https://raw.githubusercontent.com/acme/public-repo/${SHA}/src/index.js`) {
        return new Response("export const ok = 1\n", { status: 200 })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      return jsonResponse({ message: "Not Found" }, 404)
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "public-repo", branch: "main", url: "https://github.com/acme/public-repo" },
      { signatures: EMPTY_SIGS, githubToken: "ghp_expired_token", rawContent: true }
    )

    expect(result.tokenRejected).toBe(true)
    expect(result.scanSummary.contentSource).toBe("raw")
    expect(result.scanSummary.filesScanned).toBe(1)
    expect(calls.some((c) => c.url.includes("/contents/"))).toBe(false)
  })

  it("reports the 401 expired-token error for a private repo when unauthenticated retry gets 404", async () => {
    global.fetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (hasAuth(init)) return jsonResponse({ message: "Bad credentials" }, 401)
      return jsonResponse({ message: "Not Found" }, 404)
    }) as unknown as typeof fetch

    await expect(
      scanGitHubRepo(
        { owner: "acme", repo: "private-repo", branch: "", url: "https://github.com/acme/private-repo" },
        { signatures: EMPTY_SIGS, githubToken: "ghp_expired_token" }
      )
    ).rejects.toThrow(/invalid or expired.*401/i)
  })

  it("reports branch/commit not found (404) rather than private repo when a public repo's branch is missing after 401 fallback", async () => {
    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (hasAuth(init)) return jsonResponse({ message: "Bad credentials" }, 401)
      if (url === "https://api.github.com/repos/acme/public-repo") {
        return jsonResponse({ default_branch: "main", private: false, full_name: "acme/public-repo" })
      }
      return jsonResponse({ message: "Not Found" }, 404)
    }) as unknown as typeof fetch

    await expect(
      scanGitHubRepo(
        { owner: "acme", repo: "public-repo", branch: "deleted-branch", url: "https://github.com/acme/public-repo" },
        { signatures: EMPTY_SIGS, githubToken: "ghp_expired_token", rawContent: true }
      )
    ).rejects.toThrow(/branch or commit not found.*404/i)
  })

  it("reports the 401 expired-token error when unauthenticated fallback hits the rate limit", async () => {
    global.fetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (hasAuth(init)) return jsonResponse({ message: "Bad credentials" }, 401)
      return jsonResponse(
        { message: "API rate limit exceeded" },
        403,
        { "x-ratelimit-remaining": "0" }
      )
    }) as unknown as typeof fetch

    await expect(
      scanGitHubRepo(
        { owner: "acme", repo: "public-repo", branch: "", url: "https://github.com/acme/public-repo" },
        { signatures: EMPTY_SIGS, githubToken: "ghp_expired_token" }
      )
    ).rejects.toThrow(/invalid or expired.*401/i)
  })

  it("retries Contents API file reads unauthenticated if the token is revoked mid-scan", async () => {
    let authedContentsSeen = 0

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const authed = hasAuth(init)

      if (url === "https://api.github.com/repos/acme/public-repo/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/public-repo/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [{ path: "src/index.js", type: "blob", sha: "blob1", size: 20, url: "" }],
        })
      }
      if (url === `https://api.github.com/repos/acme/public-repo/contents/src/index.js?ref=${SHA}`) {
        if (authed) {
          authedContentsSeen++
          return jsonResponse({ message: "Bad credentials" }, 401)
        }
        return jsonResponse({ content: Buffer.from("export const ok = 1\n").toString("base64") })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      return jsonResponse({ message: "Not Found" }, 404)
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "public-repo", branch: "main", url: "https://github.com/acme/public-repo" },
      { signatures: EMPTY_SIGS, githubToken: "ghp_revoked_midscan" }
    )

    expect(authedContentsSeen).toBe(1)
    expect(result.tokenRejected).toBe(true)
    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(1)
  })

  it("falls back to unauthenticated profile scan in scanGitHubUser when token returns 401", async () => {
    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (hasAuth(init)) return jsonResponse({ message: "Bad credentials" }, 401)

      if (url === "https://api.github.com/users/octocat") {
        return jsonResponse({
          login: "octocat",
          name: "The Octocat",
          bio: "Mascot",
          company: "GitHub",
          location: "SF",
          avatar_url: "https://avatars.githubusercontent.com/u/583231",
          followers: 100,
          following: 5,
          public_repos: 8,
          created_at: "2011-01-25T18:44:36Z",
          html_url: "https://github.com/octocat",
        })
      }
      if (url.includes("/users/octocat/repos")) {
        return jsonResponse([
          {
            name: "hello-world",
            full_name: "octocat/hello-world",
            fork: false,
            private: false,
            stargazers_count: 50,
            default_branch: "main",
            pushed_at: "2026-12-01T00:00:00Z",
            language: "TypeScript",
            description: "Demo",
          },
        ])
      }
      if (url.includes("/users/octocat/events/public")) {
        return jsonResponse([])
      }
      return jsonResponse({ message: "Not Found" }, 404)
    }) as unknown as typeof fetch

    const result = await scanGitHubUser("octocat", { githubToken: "ghp_expired_token" })

    expect(result.tokenRejected).toBe(true)
    expect(result.username).toBe("octocat")
    expect(result.publicRepos).toBe(8)
  })

  it("reports the 401 expired-token error in scanGitHubUser when unauthenticated fallback is rate-limited", async () => {
    global.fetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (hasAuth(init)) return jsonResponse({ message: "Bad credentials" }, 401)
      return jsonResponse(
        { message: "API rate limit exceeded" },
        403,
        { "x-ratelimit-remaining": "0" }
      )
    }) as unknown as typeof fetch

    await expect(
      scanGitHubUser("octocat", { githubToken: "ghp_expired_token" })
    ).rejects.toThrow(/invalid or expired.*401/i)
  })
})
