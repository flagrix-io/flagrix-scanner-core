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
  FindingEvidence,
  ExecutedConfigFloor,
  GitHubScanResult,
  SkipReason,
  SkippedFile,
  GitHubUserFeatures,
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

// GitHub scanners
export { scanGitHubRepo } from "./github/repo-scanner.js"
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
  isExecutedConfig,
} from "./utils/risk-calculator.js"
export type { SignalContribution } from "./utils/risk-calculator.js"
export {
  applyYaraRules,
  isObviousPlaceholderSecret,
  isTestFile,
} from "./rules/rule-matcher.js"
