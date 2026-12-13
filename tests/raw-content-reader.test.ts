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
      "src/a#b c.js": `export const ok = 1\n`,
      "assets/fake.woff2": `const evil = eval(atob("YWxlcnQoMSk="));\n`,
    }

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      calls.push({ url, init })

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
      if (url === `https://raw.githubusercontent.com/acme/demo/${SHA}/src/a%23b%20c.js`) {
        return bytesResponse(files["src/a#b c.js"]!)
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
    expect(result.scanSummary.filesScanned).toBe(3)
    expect(result.scanSummary.readMode).toBe("per-file")
    expect(result.findings.some((f) => f.pattern === "BIDI_TEST" && f.file === "src/index.js")).toBe(true)
    expect(result.findings.some((f) => f.pattern === "MASQUERADED_SCRIPT_FONT" && f.file === "assets/fake.woff2")).toBe(
      true
    )

    const rawCalls = calls.filter((c) => c.url.startsWith("https://raw.githubusercontent.com/"))
    expect(rawCalls).toHaveLength(3)
    for (const call of rawCalls) {
      expect(call.init).toBeUndefined()
    }
    expect(calls.some((c) => c.url.includes("/contents/"))).toBe(false)
  })

  it("uses authenticated Contents API directly for private repos when metadata reports private: true", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = []

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      calls.push({ url, init })

      if (url === "https://api.github.com/repos/acme/secret") {
        return jsonResponse({ default_branch: "main", private: true })
      }
      if (url === "https://api.github.com/repos/acme/secret/commits/main") {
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
      { owner: "acme", repo: "secret", branch: "", url: "https://github.com/acme/secret" },
      { signatures: EMPTY_SIGS, rawContent: true, githubToken: "ghp_test" }
    )

    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.filesScanned).toBe(1)
    expect(calls.some((c) => c.url.startsWith("https://raw.githubusercontent.com/"))).toBe(false)
    const contentCall = calls.find((c) => c.url.includes("/contents/src/app.js"))
    expect(contentCall).toBeDefined()
    expect((contentCall!.init?.headers as Record<string, string>)?.Authorization).toBe("Bearer ghp_test")
  })

  it("falls back to authenticated Contents API when explicit branch skips repo metadata and raw returns 404", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = []

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      calls.push({ url, init })

      if (url === "https://api.github.com/repos/acme/secret/commits/dev") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/secret/git/trees/${SHA}?recursive=1`) {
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
    expect(result.scanSummary.filesScanned).toBe(2)
    expect(calls.filter((c) => c.url.includes("/contents/"))).toHaveLength(2)
  })

  it("still reads public repos via raw.githubusercontent.com without Authorization even when a token is set", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = []

    global.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      calls.push({ url, init })

      if (url === "https://api.github.com/repos/acme/public") {
        return jsonResponse({ default_branch: "main", private: false })
      }
      if (url === "https://api.github.com/repos/acme/public/commits/main") {
        return jsonResponse({ sha: SHA })
      }
      if (url === `https://api.github.com/repos/acme/public/git/trees/${SHA}?recursive=1`) {
        return jsonResponse({
          sha: SHA,
          truncated: false,
          tree: [{ path: "src/app.js", type: "blob", sha: "b1", size: 20, url: "" }],
        })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url === `https://raw.githubusercontent.com/acme/public/${SHA}/src/app.js`) {
        return bytesResponse("export const ok = true\n")
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "public", branch: "", url: "https://github.com/acme/public" },
      { signatures: EMPTY_SIGS, rawContent: true, githubToken: "ghp_test" }
    )

    expect(result.scanSummary.complete).toBe(true)
    const rawCall = calls.find((c) => c.url.startsWith("https://raw.githubusercontent.com/"))
    expect(rawCall).toBeDefined()
    expect(rawCall!.init).toBeUndefined()
    expect(calls.some((c) => c.url.includes("/contents/"))).toBe(false)
  })

  it("marks scan incomplete on raw.githubusercontent.com 429 rate-limit responses", async () => {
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
          tree: [{ path: "src/app.js", type: "blob", sha: "b1", size: 20, url: "" }],
        })
      }
      if (url.includes("/activity") || url.includes("/commits?sha=")) {
        return jsonResponse([])
      }
      if (url.startsWith("https://raw.githubusercontent.com/")) {
        return new Response("Too Many Requests", { status: 429 })
      }
      return new Response("not found", { status: 404 })
    }) as unknown as typeof fetch

    const result = await scanGitHubRepo(
      { owner: "acme", repo: "demo", branch: "", url: "https://github.com/acme/demo" },
      { signatures: EMPTY_SIGS, rawContent: true }
    )

    expect(result.scanSummary.complete).toBe(false)
    expect(result.scanSummary.incompleteReason).toBe("rate-limit")
  })
})

describe("scanGitHubUser recentRepos", () => {
  it("returns up to 6 non-fork owned repos from the existing repos request", async () => {
    const repoList = [
      { name: "forked", full_name: "alice/forked", fork: true, stargazers_count: 50, default_branch: "main" },
      ...Array.from({ length: 8 }, (_, i) => ({
        name: `repo-${i + 1}`,
        full_name: `alice/repo-${i + 1}`,
        fork: false,
        stargazers_count: i,
        default_branch: "main",
        pushed_at: `2026-12-0${Math.min(i + 1, 9)}T00:00:00Z`,
        html_url: `https://github.com/alice/repo-${i + 1}`,
        language: "TypeScript",
        description: `Repo ${i + 1}`,
      })),
    ]

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url === "https://api.github.com/users/alice") {
        return jsonResponse({
          login: "alice",
          avatar_url: "https://avatars.githubusercontent.com/u/123?v=4",
          name: "Alice",
          company: "Acme",
          location: "Prague",
          bio: "Dev",
          public_repos: 9,
          followers: 100,
          following: 10,
          created_at: "2020-01-01T00:00:00Z",
        })
      }
      if (url.startsWith("https://api.github.com/users/alice/repos")) {
        return jsonResponse(repoList)
      }
      if (url.startsWith("https://api.github.com/users/alice/events/public")) {
        return jsonResponse([])
      }
      return new Response("not found", { status: 404 })
    })

    global.fetch = fetchMock as unknown as typeof fetch

    const result = await scanGitHubUser("alice")
    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(result.recentRepos).toHaveLength(6)
    expect(result.recentRepos?.map((r) => r.name)).toEqual([
      "repo-1",
      "repo-2",
      "repo-3",
      "repo-4",
      "repo-5",
      "repo-6",
    ])
  })
})
