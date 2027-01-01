// Types
export type {
  RiskLevel,
  RiskFactor,
  RiskAssessment,
  LinkedInProfileFeatures,
  LinkedInScanResult,
  ScanDepth,
  GitHubRepoInfo,
  GitHubFinding,
  GitHubApiErrorKind,
  GitHubQuota,
  GitHubRateLimit,
  FindingEvidence,
  ExecutedConfigFloor,
  ScanSourceKind,
  ScanSource,
  ScanReadMode,
  FileTreeEntry,
  FileTreeReadResult,
  FileTreeReader,
  FileTreeScanOptions,
  FileTreeScanSummary,
  FileTreeScanResult,
  GitHubScanResult,
  SkipReason,
  SkippedFile,
  IncompleteReason,
  GitHubAccountActivity,
  GitHubAccountType,
  GitHubRepositoryPushes,
  GitHubUserFeatures,
  GitHubUserRepoSummary,
  GitHubUserScanResult,
  DocumentMetadata,
  StaticAnalysisResult,
  VirusTotalResult,
  DocumentScanResult,
  MaliciousPackage,
  YaraRule,
  KnownBadHash,
  SignatureDatabase,
  RepoScanOptions,
  OsvMaliciousFeed,
  OsvEcosystemFeed,
  UserScanOptions,
  UserProfileRuleset,
  ProfileRiskRule,
  ProfileCondition,
  ProfileSimpleCondition,
  ProfileCompoundCondition,
  ProfileFeatureField,
  ProfileOperator,
  ProfileRiskLevels,
} from "./types/index.js"

export { RISK_THRESHOLDS, DEFAULT_DISCLAIMER } from "./types/index.js"

// Source-agnostic file tree scanner
export {
  scanFileTree,
  planTreeSelection,
  isConfigFile,
  hasFontScriptText,
  extractGitConfigHooksPaths,
  extractGitConfigCommandTargets,
  extractGitConfigIncludes,
  extractGitFileTarget,
  MAX_TREE_PATH_LENGTH,
  MAX_TREE_PATH_SEGMENT_LENGTH,
} from "./tree/file-tree-scanner.js"
export type { PlannedTreeSelection, PlanTreeSelectionOptions } from "./tree/file-tree-scanner.js"
export { createProjectRootIndex } from "./utils/project-roots.js"
export type { ProjectRootIndex, ProjectRootMatchOptions } from "./utils/project-roots.js"
export {
  canonicalizePathSegment,
  canonicalizeRelPath,
  isGitDirSegment,
  isGitConfigFilePath,
  isGitCommonDirFilePath,
  isGitFilePath,
  isGitHookFilePath,
  gitConfigRepoRoot,
} from "./utils/git-paths.js"

// GitHub scanners
export { scanGitHubRepo } from "./github/repo-scanner.js"
export { GitHubApiError } from "./github/api-error.js"
export { readQuota, readRateLimit } from "./github/rate-limit.js"
export { detectHistoryTampering } from "./github/history-signals.js"
export { matchOsvFeed, normalizePypiName } from "./github/osv-feed.js"
export { scanGitHubUser } from "./github/user-scanner.js"
export { readRepoTarball } from "./github/tarball.js"
export type { TarballRead, TarballFallbackReason, TarballKeep } from "./github/tarball.js"
export { DEFAULT_USER_PROFILE_RULES } from "./github/user-profile-ruleset.js"

// LinkedIn scorer
export { scoreLinkedInProfile } from "./linkedin/profile-scorer.js"

// PDF scanner
export { scanPdfBytes, scanPdfFromUrl } from "./pdf/pdf-scanner.js"
export type { PdfScanResult } from "./pdf/pdf-scanner.js"

// Utilities
export {
  calculateRawRiskScore,
  calculateRiskScore,
  calculateSignalContributions,
  getSeverityWeight,
  getRiskLevel,
  getExecutedConfigFloor,
  raisesExecutedConfigFloor,
  raisesTargetedMediumFloor,
  isExecutedConfig,
  isExecutedConfigWithIndex,
} from "./utils/risk-calculator.js"
export type { SignalContribution } from "./utils/risk-calculator.js"
export {
  SYNTHETIC_RULE_TITLES,
  getSyntheticRuleTitle,
} from "./rules/synthetic-titles.js"
export type { SyntheticRuleId } from "./rules/synthetic-titles.js"
export {
  applyYaraRules,
  isObviousPlaceholderSecret,
  isTestFile,
} from "./rules/rule-matcher.js"
