import type { GitHubApiErrorKind, GitHubRateLimit } from "../types/index.js"
import { readErrorMessage, readRateLimit } from "./rate-limit.js"

/**
 * A failed GitHub request. `kind` says what went wrong, so a caller can choose
 * its own words and next step without matching on `message`.
 */
export class GitHubApiError extends Error {
  readonly kind: GitHubApiErrorKind
  readonly status: number
  /**
   * Set when GitHub's request limit is in the way: always for `rate-limit`,
   * and for `token-rejected` when the retry without the token hit the limit.
   */
  readonly rateLimit?: GitHubRateLimit

  constructor(
    message: string,
    details: { kind: GitHubApiErrorKind; status: number; rateLimit?: GitHubRateLimit | null }
  ) {
    super(message)
    this.name = "GitHubApiError"
    this.kind = details.kind
    this.status = details.status
    if (details.rateLimit) this.rateLimit = details.rateLimit
  }
}

/**
 * What a 404 means depends on whether we were carrying a token.
 *
 * GitHub answers 404 rather than 403 for a repository the caller may not see,
 * so "not found" is really "not visible to you". Without a token that is
 * almost always a private repo. With one it is the harder case to diagnose and
 * the one users hit later: the token expired, or it is a fine-grained token
 * whose repository access does not cover this repo. Reporting both as the same
 * "add a token" message sends someone who already has a token nowhere.
 */
export function githubNotFoundError(hasToken: boolean): GitHubApiError {
  return new GitHubApiError(
    hasToken
      ? "Your GitHub token can't see this repository — it may have expired, or it may not include this repo. Check it in Flagrix settings (404)."
      : "This appears to be a private repository. To scan private repos, add a GitHub personal access token in Flagrix settings.",
    { kind: "not-found", status: 404 }
  )
}

/**
 * The error for a rejected token when the retry without it also failed on the
 * request limit. The token is the thing to fix, but waiting works too.
 */
export function tokenRejectedAndLimited(
  rejected: GitHubApiError,
  rateLimit: GitHubRateLimit | undefined
): GitHubApiError {
  return new GitHubApiError(rejected.message, { kind: rejected.kind, status: rejected.status, rateLimit })
}

/**
 * Turns a failed GitHub API response into an actionable error.
 *
 * GitHub uses 403 for several unrelated conditions (SAML/SSO enforcement,
 * disabled classic PATs, missing permissions, rate limiting) and explains
 * which one in the JSON body — so surface that instead of a bare status code.
 */
export async function githubApiError(
  response: Response,
  fallback = "GitHub API error",
  authenticated = false
): Promise<GitHubApiError> {
  const { status } = response
  const apiMessage = await readErrorMessage(response)
  const error = (kind: GitHubApiErrorKind, message: string) =>
    new GitHubApiError(message, { kind, status })

  if (status === 401) {
    return error(
      "token-rejected",
      "GitHub token is invalid or expired — update it in Flagrix settings (401)."
    )
  }

  if (status === 403 && (/\b(saml|sso)\b/i.test(apiMessage) || response.headers?.get("x-github-sso"))) {
    return error(
      "sso",
      "This organization requires SSO authorization for your token. Open github.com/settings/tokens and use 'Configure SSO' on your token to authorize it for the organization (403)."
    )
  }

  const rateLimit = readRateLimit(response, authenticated, apiMessage)
  if (rateLimit) {
    return new GitHubApiError(
      rateLimit.kind === "primary"
        ? `GitHub API rate limit reached (${status}).`
        : `GitHub is temporarily limiting requests — secondary rate limit (${status}).`,
      { kind: "rate-limit", status, rateLimit }
    )
  }

  if (status === 403 && /resource not accessible by personal access token/i.test(apiMessage)) {
    return error(
      "token-permission",
      "Your GitHub token can't read this. For a private repo it needs Contents: Read-only (403)."
    )
  }
  if (status === 403 && /personal access token/i.test(apiMessage)) {
    return error(
      "token-policy",
      `This organization restricts personal access tokens — ${apiMessage} (403).`
    )
  }

  return error(
    status === 404 ? "not-found" : "other",
    apiMessage ? `${fallback}: ${status} — ${apiMessage}` : `${fallback}: ${status}`
  )
}
