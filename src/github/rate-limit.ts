import type { GitHubQuota, GitHubRateLimit } from "../types/index.js"

/** GitHub's hourly window, plus slack for a clock that runs a little off. */
const MAX_RESET_AHEAD_MS = 65 * 60_000
const MAX_RESET_BEHIND_MS = 5 * 60_000

const LIMIT_MESSAGE_RE = /\brate limit|abuse detection/i
const SECONDARY_MESSAGE_RE = /secondary rate limit|abuse detection/i

function numberHeader(response: Response, name: string): number | undefined {
  const raw = response.headers?.get(name)
  if (!raw || !/^\d+$/.test(raw.trim())) return undefined
  return Number(raw)
}

/**
 * `x-ratelimit-reset` as a time, or undefined when it can't be right. It is
 * GitHub's clock compared with the user's: a computer whose clock is wrong
 * would otherwise show a wait of days, or one that ended long ago.
 */
function resetTime(response: Response, now: number): number | undefined {
  const seconds = numberHeader(response, "x-ratelimit-reset")
  if (seconds === undefined) return undefined
  const ahead = seconds * 1000 - now
  return ahead <= MAX_RESET_AHEAD_MS && ahead >= -MAX_RESET_BEHIND_MS ? seconds * 1000 : undefined
}

/**
 * Whether the headers of a failed response say GitHub is refusing because the
 * request budget is spent: the hourly limit (`x-ratelimit-remaining: 0`), a
 * secondary limit (`retry-after`), or any 429.
 */
export function isRateLimitResponse(response: Response): boolean {
  if (response.status === 429) return true
  if (response.status !== 403) return false
  return (
    response.headers?.get("x-ratelimit-remaining") === "0" ||
    (response.headers?.get("retry-after") ?? null) !== null
  )
}

/**
 * Read a refused response as a rate limit, or null when it is something else.
 *
 * GitHub also answers 403 for permissions, and the last request of the hour
 * can fail on a permission with nothing remaining. So an empty budget counts
 * only when the body has no message that says otherwise. `retry-after` always
 * means throttling.
 */
export function readRateLimit(
  response: Response,
  authenticated: boolean,
  message = "",
  now = Date.now()
): GitHubRateLimit | null {
  if (response.status !== 403 && response.status !== 429) return null
  const limited =
    response.status === 429 ||
    LIMIT_MESSAGE_RE.test(message) ||
    (response.headers?.get("retry-after") ?? null) !== null ||
    (!message && isRateLimitResponse(response))
  if (!limited) return null

  const remaining = response.headers?.get("x-ratelimit-remaining") ?? null
  const spent = remaining === "0"
  const primary =
    !SECONDARY_MESSAGE_RE.test(message) &&
    (spent || (remaining === null && LIMIT_MESSAGE_RE.test(message)))

  // GitHub's own order: wait for retry-after when it is there, and for the
  // reset only when the hourly budget is what ran out.
  const retryAfter = numberHeader(response, "retry-after")
  const waits = [
    retryAfter === undefined || retryAfter * 1000 > MAX_RESET_AHEAD_MS ? undefined : now + retryAfter * 1000,
    primary || spent ? resetTime(response, now) : undefined,
  ].filter((time): time is number => time !== undefined)

  return {
    kind: primary ? "primary" : "secondary",
    authenticated,
    ...(waits.length > 0 ? { retryAt: new Date(Math.max(...waits)).toISOString() } : {}),
  }
}

/** The `message` of a GitHub error body, or "" when there is none. Uses up the body. */
export async function readErrorMessage(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { message?: unknown } | null
    return typeof body?.message === "string" ? body.message : ""
  } catch {
    return ""
  }
}

/** The hourly budget a response reports, or null without usable headers. */
export function readQuota(response: Response, authenticated: boolean, now = Date.now()): GitHubQuota | null {
  const limit = numberHeader(response, "x-ratelimit-limit")
  const remaining = numberHeader(response, "x-ratelimit-remaining")
  const reset = resetTime(response, now)
  const resource = response.headers?.get("x-ratelimit-resource") ?? "core"
  if (!limit || remaining === undefined || reset === undefined || resource !== "core") return null
  return {
    limit,
    remaining: Math.min(remaining, limit),
    resetAt: new Date(reset).toISOString(),
    authenticated,
  }
}

/**
 * Follows the hourly budget across a scan's responses.
 *
 * Requests run in parallel, so responses arrive out of order: within one
 * window the lowest `remaining` is the newest. Responses without the headers
 * (raw file hosts, archives) and those for other budgets are ignored.
 */
export class QuotaTracker {
  private quota: GitHubQuota | undefined

  note(response: Response, authenticated: boolean): void {
    // A rejected token has no budget: the headers describe the anonymous one.
    const next = response.status === 401 ? null : readQuota(response, authenticated)
    if (!next) return
    const last = this.quota
    // A rejected token drops the scan to the anonymous budget, which is then
    // the one that matters. Never go back.
    if (last && last.authenticated !== authenticated && authenticated) return
    if (
      last &&
      last.authenticated === authenticated &&
      (next.resetAt < last.resetAt ||
        (next.resetAt === last.resetAt && next.remaining >= last.remaining))
    ) {
      return
    }
    this.quota = next
  }

  get current(): GitHubQuota | undefined {
    return this.quota
  }
}
