/**
 * GitHub User Profile Scanner
 *
 * Analyzes GitHub user profiles for suspicious patterns and risk indicators.
 * No chrome.storage dependency — token is passed as an option.
 */

import type {
  GitHubUserFeatures,
  GitHubUserRepoSummary,
  GitHubUserScanResult,
  ProfileCondition,
  ProfileRiskRule,
  RiskFactor,
  UserProfileRuleset,
  UserScanOptions
} from "../types/index.js"
import { githubApiError } from "./api-error.js"
import { DEFAULT_USER_PROFILE_RULES } from "./user-profile-ruleset.js"

interface GitHubAPIUser {
  login: string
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

interface GitHubAPIEvent {
  created_at: string
}

export async function scanGitHubUser(
  username: string,
  options: UserScanOptions = {}
): Promise<GitHubUserScanResult> {
  const features = await fetchUserFeatures(username, options.githubToken)
  return scoreUserProfile(features, options.userProfileRules)
}

async function fetchUserFeatures(
  username: string,
  githubToken?: string
): Promise<GitHubUserFeatures> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github.v3+json",
  }
  // In browsers/workers, User-Agent triggers an extra CORS preflight per URL
  // on Firefox while Chrome strips it; keep it only in non-browser runtimes.
  if (typeof self === "undefined") {
    headers["User-Agent"] = "Flagrix-Extension"
  }

  if (githubToken) {
    headers["Authorization"] = `Bearer ${githubToken}`
  }

  // None of the three depends on another, so they go out together: three
  // round trips in sequence was the whole cost of a profile scan. Errors are
  // still reported in the original order — the user lookup first, so a
  // missing account reads as "not found" rather than as a repo failure.
  const encodedUser = encodeURIComponent(username)
  const [userResponse, reposResponse, eventsResponse] = await Promise.all([
    fetch(`https://api.github.com/users/${encodedUser}`, { headers }),
    fetch(
      `https://api.github.com/users/${encodedUser}/repos?per_page=100&sort=updated`,
      { headers }
    ),
    fetch(
      `https://api.github.com/users/${encodedUser}/events/public?per_page=30`,
      { headers }
    ),
  ])

  if (!userResponse.ok) {
    if (userResponse.status === 404) throw new Error(`User "${username}" not found`)
    throw await githubApiError(userResponse)
  }
  if (!reposResponse.ok) throw await githubApiError(reposResponse, "Failed to fetch repositories")
  if (!eventsResponse.ok) throw await githubApiError(eventsResponse, "Failed to fetch events")

  const [user, repos, events]: [GitHubAPIUser, GitHubAPIRepo[], GitHubAPIEvent[]] =
    await Promise.all([userResponse.json(), reposResponse.json(), eventsResponse.json()])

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

  const recentEvents = events.filter(
    (e) => (now - new Date(e.created_at).getTime()) / 86400000 <= 90
  )
  const veryRecentEvents = events.filter(
    (e) => (now - new Date(e.created_at).getTime()) / 86400000 <= 30
  )

  return {
    username: user.login,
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
    recentEventCount: recentEvents.length,
    veryRecentEventCount: veryRecentEvents.length,
    profileUrl: `https://github.com/${encodeURIComponent(user.login || username)}`,
    scannedAt: new Date().toISOString(),
    ...(recentRepos.length > 0 ? { recentRepos } : {}),
  }
}

// ─── Data-driven profile scoring ─────────────────────────────────────────────

/** Fill `{fieldName}` tokens in a rule description from the scanned features. */
function interpolate(description: string, features: GitHubUserFeatures): string {
  return description.replace(/\{(\w+)\}/g, (_, key: string) => {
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

function matches(features: GitHubUserFeatures, condition: ProfileCondition): boolean {
  if ("all" in condition) {
    return condition.all.every((c) => matches(features, c))
  }
  const actual = (features as unknown as Record<string, unknown>)[condition.field]
  if (typeof actual !== "number" && typeof actual !== "boolean") return false
  return compare(actual, condition.operator, condition.value)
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
    for (const rule of rules) {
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
    recommendation: recommendations[riskLevel],
    profileUrl: features.profileUrl,
    accountAgeDays: features.accountAgeDays,
    followers: features.followers,
    publicRepos: features.publicRepos,
    scannedAt: features.scannedAt,
    ...(features.recentRepos ? { recentRepos: features.recentRepos } : {}),
  }
}

// Export for testing
export { scoreUserProfile, fetchUserFeatures }
