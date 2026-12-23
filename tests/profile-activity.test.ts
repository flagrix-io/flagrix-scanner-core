import { afterEach, describe, expect, it, vi } from "vitest"
import { scanGitHubUser } from "../src/github/user-scanner"
import { DEFAULT_USER_PROFILE_RULES } from "../src/github/user-profile-ruleset"
import type { UserProfileRuleset } from "../src/types/index"

const API = "https://api.github.com"
const daysAgo = (days: number) => new Date(Date.now() - days * 86400000).toISOString()
const events = (count: number, days = 1) =>
  Array.from({ length: count }, () => ({ type: "PushEvent", created_at: daysAgo(days) }))
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers })
const repo = (name: string, pushedDaysAgo: number | null, extra: object = {}) => ({
  name,
  fork: false,
  stargazers_count: 0,
  pushed_at: pushedDaysAgo === null ? null : daysAgo(pushedDaysAgo),
  ...extra
})

const ORG = {
  login: "acme",
  type: "Organization",
  avatar_url: "https://avatars.githubusercontent.com/u/1",
  name: "Acme",
  company: null,
  location: null,
  bio: null,
  public_repos: 60,
  followers: 0,
  following: 0,
  created_at: daysAgo(2000)
}
const USER = { ...ORG, login: "sam", type: "User", name: null, public_repos: 2, created_at: daysAgo(500) }

type Reply = () => Response | Promise<Response>

function mockGitHub(account: typeof ORG, repos: unknown[], feeds: Record<string, Reply>) {
  const calls: Array<{ url: string; authed: boolean }> = []
  vi.stubGlobal("fetch", async (input: string, init?: RequestInit) => {
    const authed = new Headers(init?.headers).has("Authorization")
    calls.push({ url: input, authed })
    const path = input.slice(API.length).replace(/\?.*$/, "")
    if (path === `/users/${account.login}`) return json(account)
    if (path === `/users/${account.login}/repos`) return json(repos)
    const feed = feeds[path]
    if (!feed) throw new Error(`Unexpected request: ${input}`)
    return feed()
  })
  return calls
}

afterEach(() => vi.unstubAllGlobals())

const ids = (list: Array<{ factor: string }>) => list.map((f) => f.factor)

describe("organizations", () => {
  const busy = Array.from({ length: 60 }, (_, i) => repo(`r${i}`, i))

  it("reads the organization feed, never the empty user feed", async () => {
    const calls = mockGitHub(ORG, busy, {
      "/orgs/acme/events": () => json(events(30)),
      "/users/acme/events/public": () => json([])
    })
    const result = await scanGitHubUser("acme")

    expect(calls.map((c) => c.url)).toContain(`${API}/orgs/acme/events?per_page=30`)
    expect(calls.some((c) => c.url.includes("/users/acme/events"))).toBe(false)
    expect(calls).toHaveLength(3)
    expect(result.accountType).toBe("organization")
    expect(result.activity).toMatchObject({
      status: "active",
      source: "organization",
      eventCount: 30,
      eventCountIsMinimum: true,
      description: "30+ public events in the last 30 days across the organization's repositories."
    })
    expect(result.riskFactors).toEqual([])
    expect(result.trustSignals.find((t) => t.factor === "CONSISTENT_ACTIVITY")?.description).toBe(
      "Public events in the last 30 days: 30+"
    )
  })

  it("skips the checks that describe a person", async () => {
    const popular = { ...ORG, followers: 5000 }
    mockGitHub(popular, busy, { "/orgs/acme/events": () => json(events(3)) })
    const result = await scanGitHubUser("acme")
    expect(ids(result.trustSignals)).toEqual(["VERY_ESTABLISHED", "CONSISTENT_ACTIVITY"])

    // Zero followers and an incomplete profile would add 30% to a person.
    const fresh = { ...ORG, created_at: daysAgo(5), public_repos: 0 }
    mockGitHub(fresh, [], { "/orgs/acme/events": () => json([]) })
    const young = await scanGitHubUser("acme")
    expect(ids(young.riskFactors)).toEqual(["VERY_NEW_ACCOUNT", "NO_REPOS", "NO_RECENT_ACTIVITY"])
  })

  it("gives a days-old organization no credit for the push that seeded it", async () => {
    const throwaway = { ...ORG, created_at: daysAgo(1), public_repos: 1 }
    mockGitHub(throwaway, [repo("assignment", 0)], { "/orgs/acme/events": () => json(events(2, 0)) })
    const result = await scanGitHubUser("acme")
    expect(ids(result.riskFactors)).toEqual(["VERY_NEW_ACCOUNT", "SINGLE_REPO_CONTRIBUTOR"])
    expect(result.trustSignals).toEqual([])
    expect(result.riskLevel).toBe("medium")
  })

  it("asks a renamed organization's feed by its current login", async () => {
    const calls: string[] = []
    vi.stubGlobal("fetch", async (url: string) => {
      calls.push(url)
      if (url.includes("/events")) return json(events(1))
      return json(url.includes("/repos?") ? [] : ORG)
    })
    await scanGitHubUser("old-name")
    expect(calls[2]).toBe(`${API}/orgs/acme/events?per_page=30`)
  })

  it("treats an empty feed beside recent pushes as unknown", async () => {
    mockGitHub(ORG, busy, { "/orgs/acme/events": () => json([]) })
    const result = await scanGitHubUser("acme")
    expect(result.activity).toMatchObject({ status: "unknown", eventCount: null })
    expect(ids(result.riskFactors)).not.toContain("NO_RECENT_ACTIVITY")
    expect(result.signalSummary).toBe("No risk signals found, recent activity unknown")
  })
})

describe("individuals", () => {
  it("keeps a sparse profile's claims inside the 30-day window", async () => {
    const calls = mockGitHub(USER, [repo("a", 200), repo("b", 300)], {
      "/users/sam/events/public": () => json([])
    })
    const result = await scanGitHubUser("sam")
    expect(calls.some((c) => c.url.includes("/orgs/"))).toBe(false)
    expect(ids(result.riskFactors)).toEqual(["NO_FOLLOWERS", "INCOMPLETE_PROFILE", "NO_RECENT_ACTIVITY"])
    expect(result.activity).toMatchObject({ status: "none", source: "user", eventCount: 0 })
    expect(result.activity.description).toBe("No public events in the last 30 days.")
    expect(result.repositoryPushes.description).toBe(
      `No pushes to public non-fork repositories in the last 30 days, latest ${daysAgo(200).slice(0, 10)}.`
    )
    expect(JSON.stringify(result)).not.toMatch(/90 days/)
  })

  it("reports repository pushes without counting them as the person's activity", async () => {
    mockGitHub(
      USER,
      [
        repo("a", 3),
        repo("b", 45),
        repo("fork", 1, { fork: true }),
        repo("secret", 1, { private: true }),
        repo("empty", null)
      ],
      { "/users/sam/events/public": () => json([]) }
    )
    const result = await scanGitHubUser("sam")
    expect(result.repositoryPushes.reposPushedInWindow).toBe(1)
    expect(result.repositoryPushes.latestPushedAt!.slice(0, 10)).toBe(daysAgo(3).slice(0, 10))
    expect(result.repositoryPushes.description).toBe(
      `1 public non-fork repository received pushes in the last 30 days, latest ${daysAgo(3).slice(0, 10)}. Collaborators can push too.`
    )
    expect(result.activity.status).toBe("none")
    expect(ids(result.riskFactors)).toContain("NO_RECENT_ACTIVITY")
  })

  it("says at least when a full page of repositories ends inside the window", async () => {
    const page = Array.from({ length: 100 }, (_, i) => repo(`r${i}`, 1, { fork: i % 2 === 1 }))
    mockGitHub(USER, page, { "/users/sam/events/public": () => json([]) })
    const result = await scanGitHubUser("sam")
    expect(result.repositoryPushes.description).toMatch(/^At least 50 public non-fork repositories received pushes/)
  })

  it("does not claim there were no pushes when only forks were listed", async () => {
    mockGitHub(USER, Array.from({ length: 100 }, (_, i) => repo(`f${i}`, 1, { fork: true })), {
      "/users/sam/events/public": () => json([])
    })
    const result = await scanGitHubUser("sam")
    expect(result.repositoryPushes.description).toMatch(/^Recent pushes unknown/)
  })

  it("ignores events older than the window", async () => {
    mockGitHub(USER, [], { "/users/sam/events/public": () => json([...events(2, 45), ...events(1, 29)]) })
    const result = await scanGitHubUser("sam")
    expect(result.activity).toMatchObject({
      eventCount: 1,
      eventCountIsMinimum: false,
      description: "1 public event in the last 30 days."
    })
  })
})

describe("signal summary", () => {
  it("counts the signals a low verdict still carries", async () => {
    mockGitHub({ ...USER, created_at: daysAgo(2000) }, [repo("a", 3), repo("b", 9)], {
      "/users/sam/events/public": () => json(events(4))
    })
    const result = await scanGitHubUser("sam")
    expect(result.riskLevel).toBe("low")
    expect(ids(result.riskFactors)).toEqual(["NO_FOLLOWERS", "INCOMPLETE_PROFILE"])
    expect(result.signalSummary).toBe("2 risk signals found")
  })

  it("uses the singular, and says when there are none", async () => {
    const known = { ...USER, name: "Sam", bio: "Dev", location: "Brno" }
    const feeds = { "/users/sam/events/public": () => json(events(4)) }
    mockGitHub(known, [repo("a", 3), repo("b", 9)], feeds)
    expect((await scanGitHubUser("sam")).signalSummary).toBe("1 risk signal found")
    mockGitHub({ ...known, followers: 5 }, [repo("a", 3), repo("b", 9)], feeds)
    expect((await scanGitHubUser("sam")).signalSummary).toBe("No risk signals found")
  })
})

describe("unavailable activity", () => {
  it.each<[string, Reply]>([
    ["a server error", () => json({}, 500)],
    ["a missing feed", () => json({}, 404)],
    ["a spent rate limit", () => json({}, 403, { "x-ratelimit-remaining": "0" })],
    ["a network failure", () => { throw new TypeError("failed") }],
    ["a body that is not JSON", () => new Response("<html>")],
    ["a body that is not a list", () => json({ message: "?" })],
    ["events without usable dates", () => json([{ created_at: "?" }, null])]
  ])("is unknown after %s, and neither adds nor removes risk", async (_, reply) => {
    mockGitHub(USER, [repo("a", 3)], { "/users/sam/events/public": reply })
    const result = await scanGitHubUser("sam")
    expect(result.activity).toMatchObject({ status: "unknown", eventCount: null })
    expect(result.activity.description).toMatch(/^Recent activity unknown/)
    const all = ids([...result.riskFactors, ...result.trustSignals])
    expect(all).not.toContain("NO_RECENT_ACTIVITY")
    expect(all).not.toContain("CONSISTENT_ACTIVITY")
  })

  it.each([
    [401, true],
    [403, undefined]
  ])("asks once without a token the feed refuses with %s", async (status, tokenRejected) => {
    let first = true
    const calls = mockGitHub(ORG, [], {
      "/orgs/acme/events": () => {
        if (!first) return json(events(2))
        first = false
        return json({ message: "Token refused" }, status)
      }
    })
    const result = await scanGitHubUser("acme", { githubToken: "fake" })
    expect(calls.slice(2).map((c) => c.authed)).toEqual([true, false])
    expect(result.activity.eventCount).toBe(2)
    expect(result.tokenRejected).toBe(tokenRejected)
  })

  it.each<[string, Reply]>([
    ["named by a header", () => json({}, 403, { "retry-after": "60" })],
    [
      "named only in the message",
      () => json({ message: "You have exceeded a secondary rate limit." }, 403, { "x-ratelimit-remaining": "42" })
    ]
  ])("does not spend a second request on a rate limit %s", async (_, reply) => {
    const calls = mockGitHub(ORG, [], { "/orgs/acme/events": reply })
    await scanGitHubUser("acme", { githubToken: "fake" })
    expect(calls).toHaveLength(3)
  })
})

describe("rule sets cached before the 30-day fix", () => {
  const legacy = structuredClone(DEFAULT_USER_PROFILE_RULES) as UserProfileRuleset
  const rule = legacy.riskFactors.find((r) => r.id === "NO_RECENT_ACTIVITY")!
  rule.description = "No activity in last 90 days"
  rule.condition = { field: "recentEventCount" as never, operator: "eq", value: 0 }
  legacy.riskLevels.recommendations.low =
    "Profile appears legitimate. Standard caution advised for any collaboration requests."

  it("never vouch for a low-risk account", async () => {
    mockGitHub({ ...USER, created_at: daysAgo(2000) }, [repo("a", 3), repo("b", 9)], {
      "/users/sam/events/public": () => json(events(4))
    })
    const result = await scanGitHubUser("sam", { userProfileRules: legacy })
    expect(result).toMatchObject({ riskLevel: "low", signalSummary: "2 risk signals found" })
    expect(result.recommendation).toBe(DEFAULT_USER_PROFILE_RULES.riskLevels.recommendations.low)
  })

  it("never repeat the 90-day claim, and score the same", async () => {
    mockGitHub(USER, [], { "/users/sam/events/public": () => json([]) })
    const old = await scanGitHubUser("sam", { userProfileRules: legacy })
    const current = await scanGitHubUser("sam")
    expect(old.riskFactors).toEqual(current.riskFactors)
    expect(old.riskScore).toBe(current.riskScore)
    expect(JSON.stringify(old)).not.toContain("90 days")
  })

  it("stay silent when activity is unknown", async () => {
    mockGitHub(USER, [], { "/users/sam/events/public": () => json({}, 500) })
    const result = await scanGitHubUser("sam", { userProfileRules: legacy })
    expect(ids(result.riskFactors)).not.toContain("NO_RECENT_ACTIVITY")
  })
})
