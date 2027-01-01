/**
 * Core type definitions for @flagrix/scanner-core
 * Shared across GitHub, LinkedIn, and PDF scanners.
 */

// ─── Risk primitives ────────────────────────────────────────────────────────

export type RiskLevel = "low" | "medium" | "high"

export interface RiskFactor {
  factor: string
  pattern?: string
  weight: number
  description: string
}

export interface RiskAssessment {
  riskScore: number // 0–1 scale
  riskLevel: RiskLevel
  factors: RiskFactor[]
  disclaimer: string
}

// ─── LinkedIn ────────────────────────────────────────────────────────────────

export interface LinkedInProfileFeatures {
  profileUrl: string
  accountAgeDays: number | null
  connectionCount: number | null
  followerCount: number | null
  hasProfilePhoto: boolean
  workHistoryCount: number
  educationCount: number
  endorsementCount: number
  postCount: number
  mutualConnections: number
  profileCompleteness: number // 0–1 scale
  name: string | null
  headline: string | null
  location: string | null
  isVerified: boolean
  isTopVoice: boolean
  hasJobPostings: boolean
  hasOpenToWork: boolean
}

export interface LinkedInScanResult extends RiskAssessment {
  profile: LinkedInProfileFeatures
  scannedAt: Date
}

// ─── GitHub repo ─────────────────────────────────────────────────────────────

export type ScanDepth = "quick" | "standard" | "deep"

export interface GitHubRepoInfo {
  owner: string
  repo: string
  branch: string
  url: string
}

export interface GitHubFinding {
  severity: "critical" | "high" | "medium" | "low" | "info"
  /**
   * Confidence that the matched code represents the behavior described by
   * the finding. Severity describes impact; confidence describes certainty.
   * Older/custom findings omit this and retain the historical high-confidence
   * scoring behavior.
   */
  confidence?: "high" | "medium" | "low"
  /**
   * Whether this finding should contribute to the "safe to clone" verdict.
   * Runtime/deployment configuration warnings can be important without making
   * the repository contents unsafe to inspect locally.
   */
  cloneBlocking?: boolean
  type:
    | "MALWARE_SIGNATURE"
    | "OBFUSCATED_CODE"
    | "SUSPICIOUS_DEPENDENCY"
    | "POSTINSTALL_SCRIPT"
    | "TYPOSQUAT_PACKAGE"
    | "HIDDEN_FILE"
    | "SUSPICIOUS_URL"
    | "NON_ENGLISH_COMMENTS"
    | "SUSPICIOUS_PACKAGE_NAME"
    | "HARDCODED_SECRETS"
    | "NETWORK_COMMUNICATION"
    | "CRYPTO_MINER"
    | "DATA_EXFILTRATION"
    | "BACKDOOR"
    | "SUPPLY_CHAIN_RISK"
    | "SUSPICIOUS_FILE_ACCESS"
    | "CODE_INTEGRITY_ISSUE"
    | "SOCIAL_ENGINEERING"
    | "INSECURE_CONFIGURATION"
    | "GIT_HISTORY_TAMPERING"
  file?: string
  line?: number
  pattern?: string
  package?: string
  description: string
  files?: string[]
  codeSnippet?: string
  codeExplanation?: string
  /** Matched source lines in `file`, for display and `#L<n>` deep links. */
  evidence?: FindingEvidence[]
}

export interface FindingEvidence {
  /** 1-based line number in the finding's `file`. */
  line: number
  /** The trimmed source line (length-capped). */
  code: string
}

/** Why a file in the repo tree was not content-scanned. */
export type SkipReason =
  | "unsupported-type" // not a code/manifest file type the scanner reads
  | "over-file-limit" // eligible, but past the per-scan file cap
  | "too-large" // eligible, but blob exceeds the size limit
  | "fetch-failed" // selected, but the contents API request failed
  | "rate-limited" // selected, but the GitHub request budget ran out first
  | "path-too-long" // archive/tree/local path over MAX_TREE_PATH_LENGTH or MAX_TREE_PATH_SEGMENT_LENGTH; listed shortened

/**
 * Why a scan's coverage fell short. `"executed-file-too-large"`: a hook,
 * Git config, executed config or install-hook target was over the size
 * limit, so it was never read. When there are several reasons, the first
 * of rate limit, fetch errors and executed file is given.
 */
export type IncompleteReason = "rate-limit" | "fetch-errors" | "executed-file-too-large"

export interface SkippedFile {
  path: string
  reason: SkipReason
}

export interface ExecutedConfigFloor {
  /** Executed-config paths whose strong findings raised a low score to medium. */
  files: string[]
}

// ─── Source-agnostic file tree scanning ──────────────────────────────────────

export type ScanSourceKind = "github" | "local" | "archive" | "tree"

export interface ScanSource {
  kind: ScanSourceKind
  /** Human-readable label for the scanned target (e.g. "owner/repo", "./dir", "fixture.zip"). */
  label: string
  /** Optional URI or filesystem path for provenance. */
  location?: string
  /** Optional ref, branch, or tag name. */
  ref?: string
}

export type ScanReadMode = "tarball" | "per-file" | "local" | "archive" | "tree"

export interface FileTreeEntry {
  /** Forward-slash relative path within the tree (e.g. "src/index.ts", ".git/config"). */
  path: string
  /** Size in bytes when known (used for per-file caps and snapshot byte budgets). */
  size?: number
  /** Entry kind; defaults to "file". Directory entries ("dir" | "tree") are used for bare-repo detection and skipped during file reads. */
  type?: "file" | "blob" | "dir" | "tree"
}

export type FileTreeReadResult =
  | string
  | Uint8Array
  | { state: "read"; content: string | Uint8Array }
  | { state: "rate-limited" }
  | { state: "failed"; reason?: "over-file-limit" }
  | null
  | undefined

export type FileTreeReader = (
  entry: FileTreeEntry
) => Promise<FileTreeReadResult> | FileTreeReadResult

export interface FileTreeScanSummary {
  filesScanned: number
  patternsMatched: number
  dependenciesChecked: number
  /** Paths whose contents were actually scanned. */
  scannedFiles: string[]
  /**
   * Files in the tree that were not content-scanned, with the reason.
   * List is capped (see MAX_SKIPPED_FILES_LISTED); `skippedCount` is the
   * true total.
   */
  skippedFiles: SkippedFile[]
  skippedCount: number
  /** Exact totals before the path lists are capped. Absent on older scans. */
  skipCounts?: Partial<Record<SkipReason, number>>
  /** Number of oversized executable files, including those beyond the path list. */
  unreadExecutedCount?: number
  /** True when the caller's tree listing was partial/truncated. */
  treeTruncated: boolean
  /** How the tree's contents were read (which also reflects the budget applied). */
  readMode: ScanReadMode
  /** Why a preferred whole-snapshot read was not used, when applicable. */
  readFallbackReason?: "too-large" | "unavailable" | "unreadable"
  /**
   * Whether every file the scan selected was actually read, and every file
   * that runs on clone, install, commit or agent start (hooks, Git configs,
   * executed configs, install-hook targets and the files they import or
   * require) was under the size limit, test folders included when something
   * outside them runs the file.
   */
  complete: boolean
  /** Why coverage fell short, when `complete` is false. */
  incompleteReason?: IncompleteReason
  /**
   * Files that run on clone, install, commit or agent start but were over
   * the size limit, so never read (capped list). Any of them makes
   * `complete` false. They are also in `skippedFiles`.
   */
  unreadExecutedFiles?: string[]
}

export interface FileTreeScanResult extends RiskAssessment {
  source: ScanSource
  /** Optional immutable identifier (e.g. GitHub commit SHA). */
  commitSha?: string
  rawRiskScore: number
  executedConfigFloor?: ExecutedConfigFloor
  scanSummary: FileTreeScanSummary
  findings: GitHubFinding[]
  safeToClone: boolean
  scannedAt: Date
}

export interface FileTreeScanOptions {
  signatures: SignatureDatabase
  osvFeed?: OsvMaliciousFeed
  /** Target metadata included in the result (defaults to `{ kind: "tree", label: "file-tree" }`). */
  source?: ScanSource
  /** Optional immutable identifier (e.g. GitHub commit SHA). */
  commitSha?: string
  /**
   * Budget strategy:
   * - `"snapshot"` (default): byte budgets (16 MB source, 4 MB / 2,000 configs, 2,000 fonts / 8 MB suspect fonts)
   * - `"per-file"`: request-count caps (200 source files, 25 configs, 10 fonts)
   */
  budgetMode?: "snapshot" | "per-file"
  /** Reader label recorded in `scanSummary.readMode` (defaults to `"tree"`). */
  readMode?: ScanReadMode
  /** Why a preferred reader was not used (e.g. GitHub tarball fallback). */
  readFallbackReason?: "too-large" | "unavailable" | "unreadable"
  /** True when the input tree listing was truncated. */
  treeTruncated?: boolean
  /**
   * When true (default for `scanFileTree`), makes zero network requests
   * (skips npm weekly-download typosquat lookups; curated and OSV lists still
   * run locally). `scanGitHubRepo` passes `false`.
   */
  offline?: boolean
  /** Max concurrent `readFile` calls per queue generation (default 12). */
  concurrency?: number
  /**
   * Paths already excluded as over-budget by a streaming archive pre-filter
   * (e.g. suspect fonts past the 8 MB snapshot cap in GitHub tarball mode).
   */
  preSkippedOverLimit?: ReadonlySet<string>
  /**
   * Optional adapter-supplied findings (e.g. GitHub push-history signals)
   * merged before scoring and factor aggregation.
   */
  extraFindings?: GitHubFinding[] | Promise<GitHubFinding[]>
  /**
   * Optional map of symlink paths inside the tree to their resolved in-tree
   * relative target (or `null` when the link points outside the tree). Used
   * to resolve `core.hooksPath`, `[include]`, and command targets safely
   * without following symlinks on disk.
   */
  symlinks?: ReadonlyMap<string, string | null>
  /**
   * Optional subfolder paths (using `/` separators) where root-only checks
   * also apply (`.npm-extension.{mjs,cjs}`, root `package.json` scripts run by
   * git hooks, `.github/` configs, read priority, root `.git` redirects, and
   * `isExecutedConfig`). Entry paths keep their real locations so relative
   * `../` references still resolve. The top of the tree still counts as a root.
   */
  projectRoots?: readonly string[]
}

/** What a failed GitHub request ran into. */
export type GitHubApiErrorKind =
  | "rate-limit"
  | "token-rejected" // 401: invalid, expired or revoked
  | "token-permission" // the token lacks a permission, such as Contents: read
  | "token-policy" // the organization restricts this kind of token
  | "sso" // the organization requires SSO authorization
  | "not-found" // 404: missing, or not visible to the caller
  | "other"

/** GitHub refused a request because of a request limit. */
export interface GitHubRateLimit {
  /**
   * `primary` is the hourly budget. `secondary` is short-term throttling,
   * which a token doesn't prevent.
   */
  kind: "primary" | "secondary"
  /** Whether the refused request carried a token. Without one the budget is shared by IP address. */
  authenticated: boolean
  /**
   * When to try again (ISO). Absent when GitHub didn't say. GitHub then asks
   * for a wait of at least a minute.
   */
  retryAt?: string
}

/** The hourly GitHub API budget as of the scan's last response. */
export interface GitHubQuota {
  limit: number
  remaining: number
  /** When the budget is full again (ISO). */
  resetAt: string
  authenticated: boolean
}

export interface GitHubScanResult extends RiskAssessment {
  repo: GitHubRepoInfo
  /**
   * The commit the verdict applies to. Every file read during the scan is
   * pinned to this SHA, so the assessment can't straddle a push (TOCTOU) —
   * and consumers should surface it: a verdict is a statement about this
   * commit, not about whatever the branch points to later.
   */
  commitSha?: string
  /**
   * Sum of finding weights before the 1.0 clamp. When this exceeds 1,
   * per-finding deductions add up to more than the displayed score —
   * consumers can use it to label the score as "capped".
   */
  rawRiskScore: number
  /**
   * Present when the verdict was raised from low to medium by a strong finding
   * in a file a tool executes as code (build/lint configs, committed git hooks,
   * root npm 12 `.npm-extension.{mjs,cjs}` / `.npmrc` `extension-file` targets,
   * `.envrc`, `.claude/settings*.json`, and MCP configs).
   */
  executedConfigFloor?: ExecutedConfigFloor
  scanSummary: {
    filesScanned: number
    patternsMatched: number
    dependenciesChecked: number
    /** Paths whose contents were actually scanned. */
    scannedFiles: string[]
    /**
     * Files in the tree that were not content-scanned, with the reason.
     * List is capped (see MAX_SKIPPED_FILES_LISTED); `skippedCount` is the
     * true total.
     */
    skippedFiles: SkippedFile[]
    skippedCount: number
    /** Exact totals before the path lists are capped. Absent on older scans. */
    skipCounts?: Partial<Record<SkipReason, number>>
    /** Number of oversized executable files, including those beyond the path list. */
    unreadExecutedCount?: number
    /** Returned GitHub entries (including directories) and known blob bytes. Partial when treeTruncated. */
    listedEntries?: number
    listedBytes?: number
    /** GitHub returned a partial tree (repo too large for one tree call). */
    treeTruncated: boolean
    /**
     * How the repo's contents were read, which decides how much of it was
     * read. `"tarball"` is one request for the whole commit, so the budget is
     * a byte cap and coverage runs to thousands of files; `"per-file"` is one
     * request per file, so the budget is 200 files whatever the repo's size.
     *
     * Consumers must surface this. Two people can get different scores for
     * the same commit depending on which reader ran — the extension's tarball
     * read is behind an optional host permission — and for a security tool a
     * verdict that varies silently is worse than one that is slow.
     */
    readMode: "tarball" | "per-file"
    /**
     * When `readMode` is `"per-file"`, records where file bodies actually came
     * from: `"raw"` (`raw.githubusercontent.com`), `"contents-api"` (GitHub
     * Contents API), or `"mixed"` (switched mid-scan on fallback).
     */
    contentSource?: "raw" | "contents-api" | "mixed"
    /**
     * Why the tarball read was not used, when the caller asked for one.
     * Absent on a `"tarball"` read and when the caller never asked.
     */
    readFallbackReason?: "too-large" | "unavailable" | "unreadable"
    /**
     * Whether every file the scan selected was actually read. False means the
     * verdict rests on partial evidence — unread files cannot clear a repo, so
     * a "no findings" result is only as strong as its coverage. Consumers must
     * qualify the verdict when this is false rather than presenting it as a
     * clean bill of health. A hook, Git config, executed config or
     * install-hook target over the size limit also makes it false.
     */
    complete: boolean
    /** Why coverage fell short, when `complete` is false. */
    incompleteReason?: IncompleteReason
    /** Files that run on clone, install, commit or agent start, left unread for their size (capped list). */
    unreadExecutedFiles?: string[]
  }
  findings: GitHubFinding[]
  safeToClone: boolean
  scannedAt: Date
  /** The limit that cut the scan short, when `incompleteReason` is `rate-limit`. */
  rateLimit?: GitHubRateLimit
  /** Absent when GitHub sent no quota headers. */
  quota?: GitHubQuota
  /**
   * True when a GitHub token was supplied, GitHub rejected it with 401, and
   * the scan succeeded by retrying unauthenticated against the public repo.
   */
  tokenRejected?: boolean
}

// ─── GitHub user ─────────────────────────────────────────────────────────────

export interface GitHubUserRepoSummary {
  name: string
  fullName: string
  defaultBranch: string | null
  pushedAt: string | null
  stargazersCount: number
  htmlUrl: string
  language: string | null
  description: string | null
}

export type GitHubAccountType = "user" | "organization"

/**
 * Public events GitHub reports for the account. The feed holds the last 30
 * days at most, so it can't support a claim about anything older.
 */
export interface GitHubAccountActivity {
  /** `unknown` when the feed could not be read. Never treat it as inactive. */
  status: "active" | "none" | "unknown"
  /**
   * `user` counts events the account performed itself. `organization` counts
   * public events across the organization's repositories, by anyone.
   */
  source: GitHubAccountType
  windowDays: number
  /** Null when `status` is `unknown`. */
  eventCount: number | null
  /** True when only the first page was read, so `eventCount` is a minimum. */
  eventCountIsMinimum: boolean
  /** Plain-text summary, ready to show. */
  description: string
}

/**
 * Pushes to the account's own public, non-fork repositories. Kept apart from
 * `GitHubAccountActivity`: collaborators and bots can push too, so a push says
 * nothing about who made it. Informational, never scored.
 */
export interface GitHubRepositoryPushes {
  latestPushedAt: string | null
  windowDays: number
  /** Repositories pushed to inside the window, out of the 100 last pushed to. */
  reposPushedInWindow: number
  /** Plain-text summary, ready to show. */
  description: string
}

export interface GitHubUserFeatures {
  username: string
  accountType: GitHubAccountType
  accountAgeDays: number
  followers: number
  following: number
  followerFollowingRatio: number
  publicRepos: number
  ownedReposCount: number
  totalStars: number
  repoStarRatio: number
  hasProfilePhoto: boolean
  isProfileComplete: boolean
  hasCompany: boolean
  hasBio: boolean
  /** Public events in the last 30 days. Absent when the feed was unavailable. */
  veryRecentEventCount?: number
  activity: GitHubAccountActivity
  repositoryPushes: GitHubRepositoryPushes
  profileUrl: string
  scannedAt: string
  /** Most recently pushed owned non-fork public repos (capped at 6). */
  recentRepos?: GitHubUserRepoSummary[]
}

export interface GitHubUserScanResult {
  username: string
  riskLevel: RiskLevel
  riskScore: number
  riskFactors: RiskFactor[]
  trustSignals: RiskFactor[]
  /**
   * How many risk signals remain, ready to show beside the verdict: a low
   * verdict can still carry some. Names unknown activity when none were found.
   */
  signalSummary: string
  recommendation: string
  profileUrl: string
  accountAgeDays: number
  followers: number
  publicRepos: number
  scannedAt: string
  accountType: GitHubAccountType
  activity: GitHubAccountActivity
  repositoryPushes: GitHubRepositoryPushes
  /** Most recently pushed owned non-fork public repos (capped at 6). */
  recentRepos?: GitHubUserRepoSummary[]
  /**
   * True when a GitHub token was supplied, GitHub rejected it with 401, and
   * the scan succeeded by retrying unauthenticated against the public profile.
   */
  tokenRejected?: boolean
  /** Absent when GitHub sent no quota headers. */
  quota?: GitHubQuota
}

// ─── PDF / Document ──────────────────────────────────────────────────────────

export interface DocumentMetadata {
  type: string
  sizeBytes: number
  pages?: number
  hash: string
}

export interface StaticAnalysisResult {
  hasJavaScript: boolean
  hasEmbeddedFiles: boolean
  hasLaunchAction: boolean
  hasSuspiciousUrls: boolean
  suspiciousUrls?: string[]
}

export interface VirusTotalResult {
  detected: boolean
  enginesChecked: number
  detections: number
  scanId?: string
}

export interface DocumentScanResult extends RiskAssessment {
  metadata: DocumentMetadata
  staticAnalysis: StaticAnalysisResult
  virusTotal?: VirusTotalResult
  safeToOpen: boolean
  scannedAt: Date
}

// ─── Signature database ──────────────────────────────────────────────────────

export interface MaliciousPackage {
  name: string
  version?: string
  versions?: string[]
  severity: "critical" | "high" | "medium"
  source: string
  description?: string
}

export interface YaraRule {
  id: string
  name: string
  pattern: string
  description: string
  tags: string[]
  severity: "critical" | "high" | "medium" | "low"
  /** Confidence in the rule after its optional context check succeeds. */
  confidence?: "high" | "medium" | "low"
  /** Optional behavioral context required in addition to the primary regex. */
  context?: "keyboard-capture"
  /** Minimum regex matches in one file before the rule fires (default 1). */
  minMatches?: number
  /** Restrict the rule to files with these extensions (default: all scanned files). */
  fileExtensions?: string[]
  /** Restrict the rule to exact file basenames (default: all scanned files). */
  fileNames?: string[]
}

export interface KnownBadHash {
  sha256: string
  type: "pdf" | "js" | "binary"
  malwareFamily?: string
  source: string
}

export interface SignatureDatabase {
  version: string
  lastUpdated: Date
  maliciousPackages: MaliciousPackage[]
  yaraRules: YaraRule[]
  knownBadHashes: KnownBadHash[]
  /** GitHub user-profile scoring ruleset. Optional — falls back to the
   *  scanner's built-in DEFAULT_USER_PROFILE_RULES when absent. */
  userProfileRules?: UserProfileRuleset
}

// ─── GitHub user-profile scoring ruleset ─────────────────────────────────────

/** Feature fields on GitHubUserFeatures that a profile condition may test. */
export type ProfileFeatureField =
  | "accountAgeDays"
  | "followers"
  | "following"
  | "followerFollowingRatio"
  | "ownedReposCount"
  | "totalStars"
  | "veryRecentEventCount"
  | "hasProfilePhoto"
  | "isProfileComplete"

export type ProfileOperator = "lt" | "lte" | "gt" | "gte" | "eq"

export interface ProfileSimpleCondition {
  field: ProfileFeatureField
  operator: ProfileOperator
  value: number | boolean
}

/** Compound condition — matches only when every sub-condition matches. */
export interface ProfileCompoundCondition {
  all: ProfileSimpleCondition[]
}

export type ProfileCondition = ProfileSimpleCondition | ProfileCompoundCondition

export interface ProfileRiskRule {
  id: string
  name: string
  /** Supports `{fieldName}` tokens, interpolated from the scanned features. */
  description: string
  weight: number
  condition: ProfileCondition
  /** If the referenced rule id already matched, this rule is skipped. */
  exclusiveWith?: string
}

export interface ProfileRiskLevels {
  /** score ≥ this ⇒ at least medium risk */
  mediumMinScore: number
  /** score ≥ this ⇒ high risk */
  highMinScore: number
  recommendations: { low: string; medium: string; high: string }
}

export interface UserProfileRuleset {
  riskFactors: ProfileRiskRule[]
  trustSignals: ProfileRiskRule[]
  riskLevels: ProfileRiskLevels
}

// ─── Scanner options ─────────────────────────────────────────────────────────

export interface RepoScanOptions {
  githubToken?: string
  signatures: SignatureDatabase
  /**
   * osv-malicious.json from flagrix-detection-rules: every confirmed-malicious
   * npm/PyPI package (OSV MAL-* records). Matched locally against declared
   * dependencies; omit to check only the curated list in `signatures`.
   */
  osvFeed?: OsvMaliciousFeed
  /**
   * Read the whole commit in one request (`/tarball/{sha}`) instead of one
   * request per file. It is faster and reads far more of the repo — react
   * goes from 226 files in 16.5s to 4,565 in 6.7s — and it costs one
   * rate-limit unit instead of hundreds, which is what makes a scan without a
   * token viable at all against the anonymous 60-requests-an-hour limit.
   *
   * Off by default, because asking is not free: the endpoint redirects to
   * codeload.github.com, so a browser extension needs that origin granted,
   * and a request made without it costs a round trip before it fails. Turn it
   * on wherever that host is reachable. Every failure falls back to the
   * per-file path, and `scanSummary.readMode` reports which one ran.
   */
  tarball?: boolean
  /**
   * Fetch file contents from `raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}`
   * instead of `api.github.com/repos/.../contents/...` when not reading a tarball.
   *
   * Built for browser origins (such as `flagrix.io/scan`) where `codeload.github.com`
   * does not send `Access-Control-Allow-Origin: *`, while `raw.githubusercontent.com`
   * serves public files with CORS `*` and does not count against GitHub's 60 req/hr
   * unauthenticated REST API quota. Sends no custom headers so browsers skip CORS
   * preflight; when `githubToken` is set and the repo is private (or raw returns 404),
   * reads transparently fall back to the authenticated Contents API.
   */
  rawContent?: boolean
  /**
   * What the caller already knows about the repo from its own recent
   * `GET /repos/{owner}/{repo}`, to save the scan that request. Used only
   * without a working token: with one, the scan asks for itself, which also
   * checks the token.
   */
  knownRepo?: { defaultBranch: string; private: boolean; fullName: string }
}

/** Packages malicious in every version (`all`) or in the listed `versions`. */
export interface OsvEcosystemFeed {
  all: string[]
  versions: Record<string, string[]>
}

export interface OsvMaliciousFeed {
  schemaVersion: number
  source?: string
  /** Newest record's modified date. */
  updated?: string
  counts?: { npm: number; pypi: number }
  npm: OsvEcosystemFeed
  /** Names are PEP 503-normalised (lowercase, runs of -_. → -). */
  pypi: OsvEcosystemFeed
}

export interface UserScanOptions {
  githubToken?: string
  /** Profile-scoring ruleset (typically from the fetched SignatureDatabase).
   *  Falls back to DEFAULT_USER_PROFILE_RULES when omitted. */
  userProfileRules?: UserProfileRuleset
}

// ─── Constants ───────────────────────────────────────────────────────────────

/**
 * Score boundaries used by `getRiskLevel` (repo scans) and the LinkedIn profile
 * scorer: a score below `low` is low risk, below `high` is medium risk, and at
 * or above `high` is high risk. The GitHub user scanner applies its own tuned
 * thresholds because profile signals distribute differently from code findings.
 */
export const RISK_THRESHOLDS = {
  low: 0.3,
  high: 0.6,
} as const

export const DEFAULT_DISCLAIMER =
  "Risk assessment only. Not a definitive fraud determination. Always verify through official channels."
