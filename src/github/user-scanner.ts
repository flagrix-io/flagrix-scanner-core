/**
 * GitHub User Profile Scanner
 *
 * Analyzes GitHub user profiles for suspicious patterns and risk indicators.
 * No chrome.storage dependency — token is passed as an option.
 */

import type {
  GitHubAccountActivity,
  GitHubAccountType,
  GitHubQuota,
  GitHubRepositoryPushes,
  GitHubUserFeatures,
  GitHubUserRepoSummary,
  GitHubUserScanResult,
  ProfileCondition,
  ProfileRiskRule,
  RiskFactor,
  UserProfileRuleset,
  UserScanOptions
} from "../types/index.js"
import { GitHubApiError, githubApiError, tokenRejectedAndLimited } from "./api-error.js"
import { QuotaTracker, readErrorMessage, readRateLimit } from "./rate-limit.js"
import { DEFAULT_USER_PROFILE_RULES } from "./user-profile-ruleset.js"

interface GitHubAPIUser {
  login: string
  type?: string
  avatar_url: string
  name: string | null
  company: string | null
  location: string | null
  bio: string | null
  public_repos: number
  followers: number
  following: number
  created_at: string
}

interface GitHubAPIRepo {
  name?: string
  full_name?: string
  default_branch?: string | null
  pushed_at?: string | null
  html_url?: string
  language?: string | null
  description?: string | null
  private?: boolean
  stargazers_count: number
  fork: boolean
}

const MAX_RECENT_REPOS = 6

/** GitHub's events feeds hold the last 30 days and nothing older. */
const ACTIVITY_WINDOW_DAYS = 30
const EVENTS_PER_PAGE = 30
const REPOS_PER_PAGE = 100
const DAY_MS = 86400000

export async function scanGitHubUser(
  username: string,
  options: UserScanOptions = {}
): Promise<GitHubUserScanResult> {
  const { features, tokenRejected, quota } = await fetchUserFeatures(username, options.githubToken)
  const scored = scoreUserProfile(features, options.userProfileRules)
  return {
    ...scored,
    ...(tokenRejected ? { tokenRejected: true } : {}),
    ...(quota ? { quota } : {}),
  }
}

async function fetchUserFeatures(
  username: string,
  githubToken?: string
): Promise<{ features: GitHubUserFeatures; tokenRejected: boolean; quota?: GitHubQuota }> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github.v3+json",
  }
  // In browsers/workers, User-Agent triggers an extra CORS preflight per URL
  // on Firefox while Chrome strips it; keep it only in non-browser runtimes.
  if (typeof self === "undefined") {
    headers["User-Agent"] = "Flagrix-Extension"
  }

  const token = githubToken?.trim()
  if (token) {
    headers["Authorization"] = `Bearer ${token}`
  }

  // The account and its repos go out together. The events feed waits for them:
  // users and organizations have different feeds, and only the account lookup
  // says which one this is. Errors are reported account first, so a missing
  // account reads as "not found" rather than as a repo failure.
  const encodedUser = encodeURIComponent(username)
  const urls = [
    `https://api.github.com/users/${encodedUser}`,
    `https://api.github.com/users/${encodedUser}/repos?per_page=${REPOS_PER_PAGE}&sort=pushed`,
  ] as const

  const quota = new QuotaTracker()
  const fetchCounted: typeof fetch = async (input, init) => {
    const response = await fetch(input, init)
    quota.note(response, "Authorization" in ((init?.headers ?? {}) as Record<string, string>))
    return response
  }
  const fetchAll = (reqHeaders: Record<string, string>) =>
    Promise.all([
      fetchCounted(urls[0], { headers: reqHeaders }),
      fetchCounted(urls[1], { headers: reqHeaders }),
    ])

  let responses = await fetchAll({ ...headers })
  let tokenRejected = false
  let tokenRejectedError: GitHubApiError | null = null

  if (token && responses.some((r) => r.status === 401)) {
    const first401 = responses.find((r) => r.status === 401)!
    tokenRejectedError = await githubApiError(first401)
    await Promise.all(
      responses.filter((r) => r !== first401).map((r) => r.body?.cancel().catch(() => {}))
    )
    delete headers["Authorization"]
    tokenRejected = true
    responses = await fetchAll({ ...headers })
  }

  const [userResponse, reposResponse] = responses

  const checkFailure = async (response: Response, fallback?: string): Promise<void> => {
    if (response.ok) return
    const error = await githubApiError(response, fallback, "Authorization" in headers)
    if (tokenRejectedError && error.kind === "rate-limit") {
      throw tokenRejectedAndLimited(tokenRejectedError, error.rateLimit)
    }
    throw error
  }

  if (!userResponse.ok) {
    if (userResponse.status === 404) {
      throw new GitHubApiError(`User "${username}" not found`, { kind: "not-found", status: 404 })
    }
    await checkFailure(userResponse)
  }
  await checkFailure(reposResponse, "Failed to fetch repositories")

  const [user, repos]: [GitHubAPIUser, GitHubAPIRepo[]] = await Promise.all([
    userResponse.json(),
    reposResponse.json(),
  ])

  const accountType: GitHubAccountType = user.type === "Organization" ? "organization" : "user"
  const feed = await fetchPublicEvents(encodeURIComponent(user.login), accountType, headers, fetchCounted)
  if (feed.tokenRejected) tokenRejected = true

  const now = Date.now()
  const accountAgeDays = Math.floor((now - new Date(user.created_at).getTime()) / 86400000)

  const followerFollowingRatio =
    user.followers === 0 ? (user.following > 0 ? Infinity : 0) : user.following / user.followers

  const ownedRepos = repos.filter((r) => !r.fork)
  const totalStars = repos.reduce((sum, r) => sum + r.stargazers_count, 0)
  const repoStarRatio = ownedRepos.length === 0 ? 0 : totalStars / ownedRepos.length

  const recentRepos: GitHubUserRepoSummary[] = ownedRepos
    .filter(
      (r): r is GitHubAPIRepo & { name: string } =>
        r.private !== true && typeof r.name === "string" && r.name.length > 0
    )
    .slice(0, MAX_RECENT_REPOS)
    .map((r) => {
      const encodedLogin = encodeURIComponent(user.login)
      const encodedName = encodeURIComponent(r.name)
      return {
        name: r.name,
        fullName: r.full_name || `${user.login}/${r.name}`,
        defaultBranch: r.default_branch ?? null,
        pushedAt: r.pushed_at ?? null,
        stargazersCount: r.stargazers_count ?? 0,
        // Build the canonical GitHub URL directly rather than trusting raw API html_url.
        htmlUrl: `https://github.com/${encodedLogin}/${encodedName}`,
        language: r.language ?? null,
        description: r.description ?? null,
      }
    })

  const repositoryPushes = summarizePushes(repos, now)
  const activity = summarizeActivity(feed.events, accountType, repositoryPushes, now)

  return {
    features: {
      username: user.login,
      accountType,
      accountAgeDays,
      followers: user.followers,
      following: user.following,
      followerFollowingRatio,
      publicRepos: user.public_repos,
      ownedReposCount: ownedRepos.length,
      totalStars,
      repoStarRatio,
      hasProfilePhoto: !user.avatar_url.includes("avatars/u/"),
      isProfileComplete: !!(user.name && user.bio && user.location),
      hasCompany: !!user.company,
      hasBio: !!user.bio,
      ...(activity.eventCount === null ? {} : { veryRecentEventCount: activity.eventCount }),
      activity,
      repositoryPushes,
      profileUrl: `https://github.com/${encodeURIComponent(user.login || username)}`,
      scannedAt: new Date().toISOString(),
      ...(recentRepos.length > 0 ? { recentRepos } : {}),
    },
    tokenRejected,
    quota: quota.current,
  }
}

// ─── Activity ────────────────────────────────────────────────────────────────

/**
 * Read the first page of public events. Organizations need their own feed:
 * `/users/{org}/events/public` answers 200 with an empty list.
 *
 * A failure gives `events: null` instead of failing the scan. The data is
 * public, so a refused token gets one retry without it.
 */
async function fetchPublicEvents(
  encodedLogin: string,
  accountType: GitHubAccountType,
  headers: Record<string, string>,
  fetchImpl: typeof fetch
): Promise<{ events: unknown[] | null; tokenRejected: boolean }> {
  const path =
    accountType === "organization"
      ? `orgs/${encodedLogin}/events`
      : `users/${encodedLogin}/events/public`
  const url = `https://api.github.com/${path}?per_page=${EVENTS_PER_PAGE}`
  let tokenRejected = false

  try {
    let response = await fetchImpl(url, { headers })
    if (headers["Authorization"] && (await refusesToken(response))) {
      tokenRejected = response.status === 401
      await response.body?.cancel().catch(() => {})
      const { Authorization: _, ...anonymous } = headers
      // A token that is only refused here still sets the scan's quota, so don't
      // count this retry against the anonymous one.
      response = await (tokenRejected ? fetchImpl : fetch)(url, { headers: anonymous })
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => {})
      return { events: null, tokenRejected }
    }
    const events: unknown = await response.json()
    return { events: Array.isArray(events) ? events : null, tokenRejected }
  } catch {
    return { events: null, tokenRejected }
  }
}

/** A secondary rate limit can answer 403 with only the message to say so. */
async function refusesToken(response: Response): Promise<boolean> {
  if (response.status === 401) return true
  if (response.status !== 403) return false
  return !readRateLimit(response, true, await readErrorMessage(response.clone()))
}

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`

function summarizeActivity(
  events: unknown[] | null,
  source: GitHubAccountType,
  pushes: GitHubRepositoryPushes,
  now: number
): GitHubAccountActivity {
  const base = { source, windowDays: ACTIVITY_WINDOW_DAYS }
  const unknown = (reason: string): GitHubAccountActivity => ({
    ...base,
    status: "unknown",
    eventCount: null,
    eventCountIsMinimum: false,
    description: `Recent activity unknown: ${reason}.`,
  })

  if (!events) return unknown("GitHub's public events feed was unavailable")

  const times = events
    .map((event) => Date.parse(String((event as { created_at?: unknown } | null)?.created_at)))
    .filter((time) => !Number.isNaN(time))
  if (events.length > 0 && times.length === 0) {
    return unknown("GitHub's public events feed could not be read")
  }

  const eventCount = times.filter((time) => now - time <= ACTIVITY_WINDOW_DAYS * DAY_MS).length
  // Any push to an organization's repository belongs in its feed, so an empty
  // feed beside a recent push means the feed is behind. A user's feed can be
  // empty then, because someone else may have pushed.
  if (eventCount === 0 && source === "organization" && pushes.reposPushedInWindow > 0) {
    return unknown("GitHub's events feed shows none, but repositories received recent pushes")
  }

  const eventCountIsMinimum = eventCount >= EVENTS_PER_PAGE
  const where = source === "organization" ? " across the organization's repositories" : ""
  return {
    ...base,
    status: eventCount > 0 ? "active" : "none",
    eventCount,
    eventCountIsMinimum,
    description:
      eventCount === 0
        ? `No public events in the last ${ACTIVITY_WINDOW_DAYS} days.`
        : `${eventCountIsMinimum ? `${eventCount}+ public events` : plural(eventCount, "public event")} in the last ${ACTIVITY_WINDOW_DAYS} days${where}.`,
  }
}

/**
 * Forks stay out: a new fork carries its upstream's push date, so the date
 * doesn't show that anyone pushed to the fork.
 */
function summarizePushes(repos: GitHubAPIRepo[], now: number): GitHubRepositoryPushes {
  const times = repos
    .filter((repo) => !repo.fork && repo.private !== true)
    .map((repo) => Date.parse(repo.pushed_at ?? ""))
    .filter((time) => !Number.isNaN(time))
  const latestPushedAt = times.length > 0 ? new Date(Math.max(...times)).toISOString() : null
  const reposPushedInWindow = times.filter(
    (time) => now - time <= ACTIVITY_WINDOW_DAYS * DAY_MS
  ).length
  // The list is sorted by push date, so a full page that ends inside the window
  // may have left out more repositories with recent pushes.
  const lastPush = Date.parse(repos[REPOS_PER_PAGE - 1]?.pushed_at ?? "")
  const cutShort = now - lastPush <= ACTIVITY_WINDOW_DAYS * DAY_MS
  const latest = latestPushedAt ? `, latest ${latestPushedAt.slice(0, 10)}` : ""
  const repositories = reposPushedInWindow === 1 ? "public non-fork repository" : "public non-fork repositories"
  return {
    latestPushedAt,
    windowDays: ACTIVITY_WINDOW_DAYS,
    reposPushedInWindow,
    description:
      reposPushedInWindow > 0
        ? `${cutShort ? "At least " : ""}${reposPushedInWindow} ${repositories} received pushes in the last ${ACTIVITY_WINDOW_DAYS} days${latest}. Collaborators can push too.`
        : cutShort
          ? `Recent pushes unknown: the ${REPOS_PER_PAGE} repositories checked are forks.`
          : latestPushedAt
            ? `No pushes to public non-fork repositories in the last ${ACTIVITY_WINDOW_DAYS} days${latest}.`
            : "No pushes to public non-fork repositories found.",
  }
}

// ─── Data-driven profile scoring ─────────────────────────────────────────────

/** Fill `{fieldName}` tokens in a rule description from the scanned features. */
function interpolate(description: string, features: GitHubUserFeatures): string {
  return description.replace(/\{(\w+)\}/g, (_, key: string) => {
    if (key === "veryRecentEventCount" && features.activity.eventCountIsMinimum) {
      return `${features.veryRecentEventCount}+`
    }
    const value = (features as unknown as Record<string, unknown>)[key]
    return value === undefined ? `{${key}}` : String(value)
  })
}

function compare(
  a: number | boolean,
  operator: string,
  b: number | boolean
): boolean {
  if (operator === "eq") return a === b
  const x = Number(a)
  const y = Number(b)
  switch (operator) {
    case "lt":
      return x < y
    case "lte":
      return x <= y
    case "gt":
      return x > y
    case "gte":
      return x >= y
    default:
      return false // unknown operator → never match (fail safe)
  }
}

/** Fields that describe a person. An organization is never scored on them. */
const PERSONAL_FIELDS: ReadonlySet<string> = new Set([
  "followers",
  "following",
  "followerFollowingRatio",
  "hasProfilePhoto",
  "isProfileComplete",
])

/** Rules about a person's output that test a field organizations share. */
const PERSONAL_RULES: ReadonlySet<string> = new Set(["PROLIFIC_DEVELOPER", "ACTIVE_CONTRIBUTOR"])

function skippedForOrganization(ruleId: string, matched: ReadonlySet<string>): boolean {
  if (PERSONAL_RULES.has(ruleId)) return true
  // The push that seeds a days-old organization lands in its own feed. It isn't
  // consistent activity, and must not offset the risk of a throwaway account.
  return ruleId === "CONSISTENT_ACTIVITY" && matched.has("VERY_NEW_ACCOUNT")
}

/** Whether a rule tests the 90-day event count that rules used up to 2026.12.15.001. */
function testsLegacyEventWindow(condition: ProfileCondition): boolean {
  if ("all" in condition) return condition.all.some(testsLegacyEventWindow)
  return (condition.field as string) === "recentEventCount"
}

/** Swap the retired 90-day rule in a cached rule set for the built-in 30-day one. */
function supportedRule(rule: ProfileRiskRule): ProfileRiskRule | undefined {
  if (!testsLegacyEventWindow(rule.condition)) return rule
  return DEFAULT_USER_PROFILE_RULES.riskFactors.find((r) => r.id === rule.id)
}

/** The low recommendation in rule sets up to 2026.12.15.001 vouched for the account. */
const RETIRED_LOW_RECOMMENDATION = /^Profile appears legitimate\./

function matches(features: GitHubUserFeatures, condition: ProfileCondition): boolean {
  if ("all" in condition) {
    return condition.all.every((c) => matches(features, c))
  }
  if (features.accountType === "organization" && PERSONAL_FIELDS.has(condition.field)) return false
  const actual = (features as unknown as Record<string, unknown>)[condition.field]
  if (typeof actual !== "number" && typeof actual !== "boolean") return false
  return compare(actual, condition.operator, condition.value)
}

function summarizeSignals(count: number, activity: GitHubAccountActivity): string {
  if (count > 0) return `${plural(count, "risk signal")} found`
  return activity.status === "unknown"
    ? "No risk signals found, recent activity unknown"
    : "No risk signals found"
}

function scoreUserProfile(
  features: GitHubUserFeatures,
  ruleset: UserProfileRuleset = DEFAULT_USER_PROFILE_RULES
): GitHubUserScanResult {
  const riskFactors: RiskFactor[] = []
  const trustSignals: RiskFactor[] = []
  const matched = new Set<string>()
  let riskScore = 0

  const applyRules = (rules: ProfileRiskRule[], bucket: RiskFactor[]) => {
    for (const candidate of rules) {
      const rule = supportedRule(candidate)
      if (!rule) continue
      if (features.accountType === "organization" && skippedForOrganization(rule.id, matched)) continue
      // Skip rules superseded by a more specific one that already matched.
      if (rule.exclusiveWith && matched.has(rule.exclusiveWith)) continue
      if (!matches(features, rule.condition)) continue
      matched.add(rule.id)
      bucket.push({
        factor: rule.id,
        weight: rule.weight,
        description: interpolate(rule.description, features)
      })
      riskScore += rule.weight
    }
  }

  applyRules(ruleset.riskFactors, riskFactors)
  applyRules(ruleset.trustSignals, trustSignals)

  riskScore = Math.max(0, Math.min(1, riskScore))

  const { mediumMinScore, highMinScore, recommendations } = ruleset.riskLevels
  const riskLevel: "low" | "medium" | "high" =
    riskScore >= highMinScore ? "high" : riskScore >= mediumMinScore ? "medium" : "low"

  return {
    username: features.username,
    riskLevel,
    riskScore,
    riskFactors,
    trustSignals,
    signalSummary: summarizeSignals(riskFactors.length, features.activity),
    recommendation:
      riskLevel === "low" && RETIRED_LOW_RECOMMENDATION.test(recommendations.low)
        ? DEFAULT_USER_PROFILE_RULES.riskLevels.recommendations.low
        : recommendations[riskLevel],
    profileUrl: features.profileUrl,
    accountAgeDays: features.accountAgeDays,
    followers: features.followers,
    publicRepos: features.publicRepos,
    scannedAt: features.scannedAt,
    accountType: features.accountType,
    activity: features.activity,
    repositoryPushes: features.repositoryPushes,
    ...(features.recentRepos ? { recentRepos: features.recentRepos } : {}),
  }
}

// Export for testing
export { scoreUserProfile, fetchUserFeatures }
