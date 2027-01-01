/**
 * File tree scanner.
 *
 * Scans a file tree from any source (a GitHub repository, a local folder, a
 * zip or tar.gz archive, or files in memory) for malware signatures, hidden
 * code, suspicious dependencies, install hooks, editor and agent configs, and
 * commands a local `.git/config` or `.git/hooks/*` would run.
 *
 * No Node-only imports, so the same code runs in the CLI, the MCP server, the
 * extension and the browser.
 */

import { franc } from "franc-min"
import type {
  FileTreeEntry,
  FileTreeReader,
  FileTreeReadResult,
  FileTreeScanOptions,
  FileTreeScanResult,
  GitHubFinding,
  MaliciousPackage,
  SkippedFile,
  SkipReason,
} from "../types/index.js"
import { DEFAULT_DISCLAIMER } from "../types/index.js"
import { collectEvidence } from "../utils/evidence.js"
import {
  allMatches,
  BROWSER_DATA_READ,
  CREDENTIAL_FILE_READ,
  FORM_DATA_SENT,
  FORM_FIELD_READ,
  FUNCTION_FROM_REQUEST,
  MINER_START,
  MONGODB_CREDENTIALS,
  POSTGRES_CREDENTIALS,
  SENSITIVE_DELETE_CALL,
  SYSTEM_FILE_READ,
  type ContentPattern,
} from "../utils/linear-pattern.js"
import { maskRegexLiterals, maskStringLiterals } from "../utils/mask.js"
import {
  delimitedBlocks,
  isLineTerminator,
  isRegexWhitespace,
  matchFollowedBy,
  matchFollowedWithin,
  quoteForDisplay,
  restAfterWhitespace,
  sliceWhole,
  splitOnOr,
  stripDelimiters,
  trimTrailing,
} from "../utils/text.js"
import { matchOsvFeed, npmDependencies, pythonDependencies, resolveNpmAlias, type DeclaredDependency } from "../github/osv-feed.js"
import {
  calculateRawRiskScore,
  calculateRiskScore,
  calculateSignalContributions,
  getExecutedConfigFloor,
  getRiskLevel,
  isExecutedConfigWithIndex,
} from "../utils/risk-calculator.js"
import {
  canonicalizePathSegment,
  canonicalizeRelPath,
  GIT_HOOK_NAME_CI,
  gitConfigRepoRoot,
  isGitCommonDirFilePath,
  isGitConfigFilePath,
  isGitFilePath,
  isGitHookFilePath,
} from "../utils/git-paths.js"
import {
  createProjectRootIndex,
  EMPTY_PROJECT_ROOT_INDEX,
  enclosingProjectRoot,
  isDirectChildOfProjectRoot,
  matchesAtProjectRoot,
  normalizePathForIndex,
  packageJsonProjectRoot,
  relativePathUnderRoots,
  type ProjectRootIndex,
  type ProjectRootMatchOptions,
} from "../utils/project-roots.js"
import {
  applyYaraRules,
  detectKeyboardCapture,
  isDocumentedAwsExampleKey,
  isObviousPlaceholderSecret,
  isTestFile,
} from "../rules/rule-matcher.js"
import {
  compileWorkspacePatterns,
  createMatchBudget,
  installFolder,
  LOCKFILE_PACKAGE_MANAGERS,
  packageManagerFromField,
  workspaceFolderKey,
  workspacePatternsFromManifest,
  workspacePatternsFromPnpmYaml,
  type PackageManager,
  type WorkspacePattern,
} from "../utils/workspaces.js"

// High-risk files to always check
const PRIORITY_FILES = [
  "package.json",
  "package-lock.json",
  "requirements.txt",
  "setup.py",
  "Pipfile",
  ".npmrc",
  ".yarnrc",
  "Makefile",
  // Read for its workspace list: which nested package.json files a
  // `pnpm install` at the root installs (see `describeNestedInstallHooks`).
  "pnpm-workspace.yaml",
]
const PRIORITY_FILES_LOWER = PRIORITY_FILES.map((name) => name.toLowerCase())

const SCANNABLE_EXTENSIONS = [
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".py",
  ".rb",
  ".php",
  ".go",
  ".sh",
  ".ps1",
  ".psm1",
  ".bat",
  ".cmd",
  ".vbs",
  ".html",
  ".htm",
]
/**
 * Files that are not "source" but are executed or obeyed by developer tools
 * the moment a repo is opened: VS Code tasks (runOn: folderOpen), Claude Code
 * hooks, MCP server configs, CI workflows, and instruction files coding agents
 * read. 2025–2026 campaigns (Contagious Interview task files, Shai-Hulud /
 * CHAINDROP hook persistence, poisoned coding tests) live almost entirely
 * here. They get YARA rules only — the JS-oriented built-in detectors still
 * run on source files alone — and they are read before source files so the
 * per-scan file cap can never push them out.
 */
// `Dockerfile`, `Dockerfile.prod`, `prod.Dockerfile`, `Dockerfile-dev`.
const CONTAINER_BUILD_FILE = /(?:^|\/)(?:[\w.-]+[-.])?(?:Dockerfile|Containerfile)(?:[-.][\w.-]+)?$/i
const COMPOSE_FILE = /(?:^|\/)(?:[\w-]+-)?compose(?:\.[\w-]+)*\.ya?ml$/i

/**
 * The file names git runs as hooks (githooks(5)). A repo can switch its own
 * hooks on: `"prepare": "git config core.hooksPath .githooks"` runs on
 * `npm install`, husky's `"prepare": "husky"` does the same for `.husky/`,
 * and from then on every `git commit`, `git push` or `git checkout` runs the
 * committed file on the host. Hooks have no extension, so they used to be
 * skipped as `unsupported-type`. Only these names count: a README in
 * `.githooks/` is not a hook, and husky's generated runners live one level
 * down in `.husky/_/`.
 */
const GIT_HOOK_NAME = GIT_HOOK_NAME_CI
/**
 * Hook files read per scan from folders that a `core.hooksPath` setting in
 * package.json or `.git/config` points to (on top of the conventional folders,
 * which are configs). More than every hook name in one folder, few enough that
 * a manifest naming many folders cannot spend a caller's request budget.
 */
export const MAX_HOOKS_PATH_FILES = 30
// Work allowed per scan for resolving shared hooks' refs from each repo
// that uses them. Resolving a ref walks its folders and the repo's, so a ref
// costs `hookOriginCost` of the repo plus `pathCost` of the ref: `./x/run.sh`
// costs 4 from the tree root and about 110 from a repo 100 folders deep.
// One repo may use at most half of what's left, so a single deep repo can't
// shut the others out.
const MAX_HOOK_ORIGIN_TARGETS = 500_000

// Folders in a path, plus one per 64 characters for long folder names.
function pathCost(path: string): number {
  return (path ? path.split("/").length : 0) + Math.floor(path.length / 64)
}

function hookOriginCost(originRoot: string): number {
  return pathCost(originRoot) + 1
}

const ENVRC_FILE = /(?:^|\/)\.envrc$/
const CLAUDE_SETTINGS_FILE = /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/
const MCP_CONFIG_FILE =
  /(?:^|\/)(?:\.mcp\.json|\.(?:cursor|amazonq|gemini|windsurf|roo|kiro|vscode)\/(?:mcp|mcp_config)\.json|\.gemini\/settings\.json)$/
// npm 12 only loads `.npm-extension.{mjs,cjs}` at the project root (nested copies
// in workspaces or dependencies are ignored unless referenced via `.npmrc` `extension-file`).
const NPM_EXTENSION_FILE = /^\.npm-extension\.[mc]js$/

/**
 * `(?:^|\/)<dir>.*<end>$`, as a regex that runs in linear time. Written that
 * way, a path that repeats `<dir>` k times and doesn't end in `<end>` is
 * scanned to its end once per repeat. This one tries only the last `<dir>`:
 * the lookahead finds it and `\1` takes it whole, so no earlier one is tried.
 * That matches the same paths, because if any `<dir>` works the last one does:
 * it is nearer the end, and with `<dir>` ending in `/` and `<end>` holding
 * none, it can't overlap `<end>`.
 */
function underDirEndingWith(dir: string, end: string): RegExp {
  return new RegExp(String.raw`^(?=([^]*(?:^|\/)${dir}))\1[^\n\r\u2028\u2029]*${end}$`)
}

const CONFIG_FILE_PATTERNS: RegExp[] = [
  /(?:^|\/)\.vscode\/(?:tasks|settings|launch|mcp)\.json$/,
  CLAUDE_SETTINGS_FILE,
  /(?:^|\/)\.(?:cursor|amazonq|gemini|windsurf|roo|kiro)\/(?:mcp|mcp_config|settings)\.json$/,
  /(?:^|\/)\.mcp\.json$/,
  // direnv executes .envrc on directory entry once allowed.
  ENVRC_FILE,
  // devcontainer: initializeCommand runs on the host, and
  // onCreate/postCreateCommand the moment an editor opens the folder.
  /(?:^|\/)\.devcontainer\.json$/,
  /(?:^|\/)\.devcontainer\/(?:[^/]+\/)?devcontainer\.json$/,
  // `docker build` / `docker compose up` is a one-command execution path:
  // RUN steps, `command:`, privileged containers, docker-socket mounts.
  CONTAINER_BUILD_FILE,
  COMPOSE_FILE,
  /^\.github\/workflows\/[^/]+\.ya?ml$/,
  /(?:^|\/)README(?:\.md|\.txt|\.rst)?$/i,
  /(?:^|\/)(?:AGENTS|CLAUDE|GEMINI|SKILL)\.md$/,
  /(?:^|\/)\.(?:cursorrules|windsurfrules|clinerules)$/,
  underDirEndingWith(String.raw`\.(?:cursor|windsurf)\/rules\/`, String.raw`\.mdc?`),
  // Prompts, slash commands, subagents and skills: markdown a coding agent
  // executes on request, with the same reach as a hook.
  underDirEndingWith(String.raw`\.claude\/(?:commands|agents)\/`, String.raw`\.md`),
  /^\.github\/copilot-instructions\.md$/,
  /^\.github\/(?:instructions|prompts)\/[^/]+\.md$/,
]
const CONFIG_FILE_PATTERNS_CI: RegExp[] = CONFIG_FILE_PATTERNS.map(
  (pattern) => new RegExp(pattern.source, pattern.flags.includes("i") ? pattern.flags : `${pattern.flags}i`)
)

/**
 * Rule scope for configs whose file name, not its extension, says what it is.
 * A Dockerfile's content is shell and a compose file's is YAML, so each keeps
 * the generic suffix (every `.sh` / `.yml` rule still applies) behind a
 * type-specific one, which is how a rule targets just that file type:
 * `.dockerfile.sh` for container builds, `.compose.yml` for compose files,
 * `.githook.sh` for git hooks, `.gitconfig.ini` for Git config files,
 * `.envrc.sh` for direnv files, `.claude-settings.json` for
 * `.claude/settings*.json`, and `.agent-instructions.md` for coding-agent
 * instruction/rule files.
 */
function configRuleScope(
  path: string,
  gitHook = isGitHookFilePath(path),
  gitConfig = isGitConfigFilePath(path),
  projectRoots: ProjectRootIndex = EMPTY_PROJECT_ROOT_INDEX
): string {
  const matchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(path) : path
  const scoped = relativePathUnderRoots(matchPath, projectRoots)
  if (gitHook) return `${scoped}.githook.sh`
  if (gitConfig) return `${scoped}.gitconfig.ini`
  if (ENVRC_FILE.test(matchPath)) return `${scoped}.envrc.sh`
  if (CLAUDE_SETTINGS_FILE.test(matchPath)) return `${scoped}.claude-settings.json`
  if (
    matchesAtProjectRoot(
      matchPath,
      projectRoots.caseInsensitive ? INSTRUCTION_CONFIG_CI : INSTRUCTION_CONFIG,
      projectRoots
    )
  ) {
    return `${scoped}.agent-instructions.md`
  }
  if (CONTAINER_BUILD_FILE.test(matchPath)) return `${scoped}.dockerfile.sh`
  if (COMPOSE_FILE.test(matchPath)) return `${scoped}.compose.yml`
  return scoped
}

/**
 * Instruction files an agent obeys and plain docs. They are read, but they
 * claim the config budget only after the configs that a tool executes —
 * a monorepo's nested READMEs must not push out a devcontainer or hook file.
 */
const INSTRUCTION_CONFIG =
  /(?:^|\/)(?:AGENTS|CLAUDE|GEMINI|SKILL)\.md$|(?:^|\/)\.(?:cursorrules|windsurfrules|clinerules)$|(?:^|\/)\.(?:cursor|windsurf)\/rules\/|(?:^|\/)\.claude\/(?:commands|agents|skills)\/|^\.github\/(?:copilot-instructions\.md$|(?:instructions|prompts)\/)/
const INSTRUCTION_CONFIG_CI = new RegExp(INSTRUCTION_CONFIG.source, "i")
const SKILL_FILE = /(?:^|\/)SKILL\.md$/i

// Any indent: fences inside (nested) list items are indented too.
const FENCE_OPEN = /^[ \t]*(`{3,}|~{3,})/
// Marker and the spaces after it; the item's content starts past them.
const LIST_ITEM = /^([ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]+)\S/
// "Run bash setup.sh" in prose: an imperative with an interpreter and a path.
const PROSE_INTERPRETER_RUN =
  /\b(?:[Rr]un|[Ee]xecute)[ \t]+((?:ba|z)?sh|node|python3?|bun|deno|tsx|ruby|perl)[ \t]+([\w./-]+)/g
// A negation right before the verb ("don't run", "never ever run"), not one
// earlier in the sentence ("If not installed, run …").
const NEGATION = /\b(?:not|never|don['\u2019]?t|avoid|no longer)[ \t]+(?:\w+[ \t]+)?$/i
// Shell prompts copied with a command: `$ ./x.sh`, `% npm run setup`, `> pnpm dev`.
// (Not `#`: in a shell block that starts a comment.)
const SHELL_PROMPT = /^\s*(?:[$%>❯]|PS>)\s+/
// What `./path` can run directly. Docs name source files the same way
// (`./src/config.ts`), so other extensions are references, not commands.
const DIRECT_SCRIPT_PATH = /(?:^|\/)(?:[^/.]+|[^/]+\.(?:sh|bash|zsh|ksh|command|py|rb|pl|ps1|bat|cmd))$/i

/**
 * Inline code spans on one line and the prose around them, CommonMark style:
 * a run of N backticks opens a span that the next run of exactly N closes.
 * A scan of the runs, not a backreference regex, which goes quadratic on a
 * long run of backticks.
 */
function splitInlineCode(line: string): { spans: string[]; prose: string } {
  const runs: Array<{ start: number; end: number }> = []
  for (let i = 0; i < line.length; ) {
    if (line.charCodeAt(i) !== 96) {
      i++
      continue
    }
    const start = i
    while (i < line.length && line.charCodeAt(i) === 96) i++
    runs.push({ start, end: i })
  }
  if (runs.length < 2) return { spans: [], prose: line }
  // For each run, the index of the next run of the same length.
  const next = new Array<number>(runs.length).fill(-1)
  const lastByLength = new Map<number, number>()
  for (let r = runs.length - 1; r >= 0; r--) {
    const length = runs[r]!.end - runs[r]!.start
    next[r] = lastByLength.get(length) ?? -1
    lastByLength.set(length, r)
  }
  const spans: string[] = []
  let prose = ""
  let proseFrom = 0
  for (let r = 0; r < runs.length; ) {
    const close = next[r]!
    if (close === -1) {
      r++
      continue
    }
    const body = line.slice(runs[r]!.end, runs[close]!.start)
    if (body.trim() !== "") spans.push(body.trim())
    prose += line.slice(proseFrom, runs[r]!.start) + " "
    proseFrom = runs[close]!.end
    r = close + 1
  }
  return { spans, prose: prose + line.slice(proseFrom) }
}
// `npm run setup` written as plain prose ("then npm run setup") still names a
// script; only the explicit `run` form, so "use yarn workspaces" names nothing.
const PROSE_PACKAGE_RUN = /\b(?:npm|pnpm|yarn|bun)[ \t]+run(?:-script)?[ \t]+[A-Za-z0-9@:._/-]+/g

/**
 * The commands a Markdown instruction file shows: fenced code block lines
 * (shell prompts dropped), inline code spans, and `npm run <script>` in prose,
 * one per line. What a coding agent would type when told to follow the file.
 */
export function instructionCommandText(content: string): string {
  const lines: string[] = []
  // A code line, minus its prompt; `#` lines are shell comments, not commands.
  const pushCode = (line: string) => {
    const command = line.replace(SHELL_PROMPT, "")
    if (!/^\s*#/.test(command)) lines.push(command)
  }
  let fence: string | null = null
  let previousBlank = true
  let inIndentedBlock = false
  // Column where the current list item's content starts, or -1 outside a
  // list. Code inside an item is indented relative to it, CommonMark style.
  let listIndent = -1
  for (const line of content.split(/\r?\n/)) {
    if (fence !== null) {
      const close = line.match(FENCE_OPEN)
      if (close && close[1]![0] === fence[0] && close[1]!.length >= fence.length && line.slice(close[0].length).trim() === "") {
        fence = null
        previousBlank = false
        continue
      }
      pushCode(line)
      continue
    }
    const blank = line.trim() === ""
    const indent = blank ? 0 : leadingColumns(line)
    const base = listIndent >= 0 ? listIndent : 0
    // An indented code block (4 columns past its container) starts after a
    // blank line and runs until a line indented less.
    if (!blank && indent >= base + 4 && (previousBlank || inIndentedBlock)) {
      inIndentedBlock = true
      pushCode(line.trimStart())
      previousBlank = false
      continue
    }
    if (!blank) inIndentedBlock = false
    const item = LIST_ITEM.exec(line)
    if (item) listIndent = columnsOf(item[1]!)
    // Less indented after a blank line ends the list; without one it is a
    // lazy continuation of the item's paragraph.
    else if (!blank && listIndent >= 0 && indent < listIndent && previousBlank) listIndent = -1
    previousBlank = blank
    if (blank) continue
    // A fence opens at most 3 columns past its container's content.
    const open = line.match(FENCE_OPEN)
    if (open && indent - (item ? 0 : base) <= 3) {
      fence = open[1]!
      continue
    }
    const { spans, prose } = splitInlineCode(line)
    for (const span of spans) pushCode(span)
    // `npm run setup.` at the end of a sentence names `setup`.
    for (const match of prose.matchAll(PROSE_PACKAGE_RUN)) lines.push(trimSentencePunctuation(match[0]))
    for (const match of prose.matchAll(PROSE_INTERPRETER_RUN)) {
      const before = prose.slice(Math.max(0, match.index! - 40), match.index!)
      if (NEGATION.test(before)) continue
      lines.push(`${match[1]} ${trimSentencePunctuation(match[2]!)}`)
    }
  }
  return lines.join("\n")
}

/** Width of leading whitespace, tabs to the next multiple of 4. */
function columnsOf(text: string): number {
  let column = 0
  for (const ch of text) column = ch === "\t" ? column + 4 - (column % 4) : column + 1
  return column
}

function leadingColumns(line: string): number {
  let end = 0
  while (end < line.length && (line[end] === " " || line[end] === "\t")) end++
  return columnsOf(line.slice(0, end))
}

function trimSentencePunctuation(text: string): string {
  let end = text.length
  while (end > 0 && ".,;:!?)".includes(text[end - 1]!)) end--
  return text.slice(0, end)
}

/**
 * `./path` scripts run directly in instruction-file commands, resolved from
 * `base`. Interpreter forms (`bash x.sh`, `node x.js`) are already taken by
 * `extractCommandTargets`.
 */
export function extractInstructionScriptTargets(commands: string, base: string): string[] {
  const targets = new Set<string>()
  for (const match of commands.matchAll(SHELL_RELATIVE_SCRIPT)) {
    if (!DIRECT_SCRIPT_PATH.test(match[1]!)) continue
    const path = resolveRepoPath(base, match[1]!)
    if (path) targets.add(path)
  }
  return [...targets]
}
const README_CONFIG = /(?:^|\/)README(?:\.md|\.txt|\.rst)?$/i

/**
 * Stable sort by priority: files of equal priority keep their tree order, so
 * selection stays deterministic for the same commit.
 */
function sortByPriority<T extends { path: string }>(
  items: T[],
  priority: (path: string) => number
): void {
  const rank = new Map(items.map((item, index) => [item, index]))
  items.sort(
    (a, b) =>
      priority(a.path) - priority(b.path) || rank.get(a)! - rank.get(b)!
  )
}

/** 0 = executed by a tool, 1 = instructions an agent obeys, 2 = docs. */
function configPriority(
  path: string,
  projectRoots: ProjectRootIndex = EMPTY_PROJECT_ROOT_INDEX
): number {
  const matchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(path) : path
  if (README_CONFIG.test(matchPath)) return 2
  if (
    matchesAtProjectRoot(
      matchPath,
      projectRoots.caseInsensitive ? INSTRUCTION_CONFIG_CI : INSTRUCTION_CONFIG,
      projectRoots
    )
  ) {
    return 1
  }
  return 0
}

const UTF8 = new TextDecoder("utf-8")

export function decodeUtf8(binary: string): string {
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index)
  return UTF8.decode(bytes)
}

/**
 * One character per byte, the same string `atob` yields — which is what the
 * masquerade check reads a font as. `TextDecoder("latin1")` cannot stand in for
 * this: the Encoding spec maps that label to windows-1252, which rewrites
 * 0x80–0x9F and so would corrupt the very bytes being identified.
 */
export function latin1(bytes: Uint8Array): string {
  const CHUNK = 8192
  let out = ""
  for (let start = 0; start < bytes.length; start += CHUNK) {
    out += String.fromCharCode(...bytes.subarray(start, start + CHUNK))
  }
  return out
}

function isConfigFileNormalized(path: string, roots: ProjectRootIndex): boolean {
  const norm = normalizePathForIndex(path, roots)
  if (
    isGitHookFilePath(norm) ||
    isGitConfigFilePath(norm) ||
    isGitCommonDirFilePath(norm) ||
    isGitFilePath(norm) ||
    CONFIG_FILE_PATTERNS.some((pattern) => matchesAtProjectRoot(norm, pattern, roots))
  ) {
    return true
  }
  if (roots.caseInsensitive) {
    const canon = canonicalizeRelPath(norm)
    return CONFIG_FILE_PATTERNS_CI.some((pattern) => matchesAtProjectRoot(canon, pattern, roots))
  }
  return false
}

export function isConfigFile(
  path: string,
  projectRoots?: readonly string[],
  options?: ProjectRootMatchOptions
): boolean {
  const index =
    (projectRoots && projectRoots.length > 0) || options
      ? createProjectRootIndex(projectRoots, options)
      : EMPTY_PROJECT_ROOT_INDEX
  return isConfigFileNormalized(path, index)
}

/**
 * Font files are binary. A "font" that is really JavaScript text is the
 * PolinRider / Contagious Interview loader (`node public/fonts/fa-solid-500.woff2`
 * launched from a folderOpen task). Only a few, small ones are read.
 */
const FONT_EXTENSIONS = [".woff", ".woff2", ".ttf", ".otf", ".eot"]
/** Fonts read per scan on the per-file path, where each one is a request. */
const MAX_FONT_FILES = 10
const MAX_FONT_BYTES = 512 * 1024

export function isFontFile(path: string): boolean {
  return FONT_EXTENSIONS.some((ext) => path.toLowerCase().endsWith(ext))
}

/**
 * Configs read per scan on the per-file path, on top of MAX_FILES_TO_SCAN.
 * Each one costs a request there, so this is a request budget.
 */
const MAX_CONFIG_FILES = 25

/**
 * Config budget when the whole repo arrives in one request, where a count
 * stops meaning anything: padding a repo with 25 decoy workflows or nested
 * READMEs used to be enough to push a hook file or a poisoned README out of
 * the scan. Bytes are what a config costs once reading is free.
 *
 * It is a budget of its own rather than a share of MAX_SOURCE_BYTES because a
 * config costs far less than a source file of the same size: only sources
 * keep a masked copy for the whole scan and go through the global detectors
 * (the 13-14x overhead described there), while a config is decoded, matched
 * against the config-scoped rules once and dropped. The largest total in the
 * 50-repo reference corpus is nodejs/node at 1.3MB (256 configs, 210 of them
 * READMEs); next.js has 393 configs in 1.0MB. 4MB reads every config of every
 * one of them. Measured in a 384MB heap, reading all 124 of facebook/react's
 * configs instead of 25 left peak heap where it was (205MB either way, within
 * run-to-run noise), and all 188 of prisma/prisma's moved it from 167MB to
 * 169MB. Taking those bytes out of MAX_SOURCE_BYTES instead would have bought
 * nothing in memory and cost up to 1.3MB of source coverage.
 */
const MAX_SNAPSHOT_CONFIG_BYTES = 4 * 1024 * 1024
/**
 * Backstop for pathological trees, not a coverage limit: no corpus repo comes
 * near it. Every config is a pass of the config-scoped rules and an entry in
 * `scannedFiles`, so 4MB of 100-byte files would be 40,000 of each — time and
 * result size that bytes alone do not bound.
 */
const MAX_SNAPSHOT_CONFIG_FILES = 2_000
/**
 * Fonts on the snapshot path: every font is checked for script text while
 * the archive streams, so the count bound is a backstop for a tree of tens of
 * thousands of icon fonts (each one is a buffer while its body arrives and an
 * entry in `scannedFiles`). next.js, the most in the corpus, has 50.
 */
const MAX_SNAPSHOT_FONT_FILES = 2_000
/**
 * A font with no script text in it is settled as it streams and keeps none of
 * its bytes; one that has some is kept whole for the masquerade check. This
 * caps those whole ones: past it, the rest are skipped as over-file-limit
 * rather than held — 16 fakes at the 512KB size limit.
 */
export const MAX_SNAPSHOT_SUSPECT_FONT_BYTES = 8 * 1024 * 1024

/**
 * Files a config runs with a JS runtime — `node .vscode/spellright.dict`,
 * `node src/assets/card4.jpeg`, a hook's `node .claude/hooks/x.js`, an install
 * script's `node setup.mjs` — are executed as code whatever their extension.
 * They are read on their own budget (even when the source cap or the
 * extension filter skipped them) and scanned as JavaScript. CI workflows are
 * left out: their steps run on CI runners, not on the cloner's machine, and
 * they routinely run test suites that evaluate generated code.
 *
 * The cap holds on the snapshot path too, because a target still costs a
 * request there. Targets are known only once the configs naming them have
 * been read, which is after the archive has streamed past, so a target the
 * archive did not already carry is fetched on its own. Serving targets from
 * the archive would mean holding every blob that might turn out to be one —
 * the whole repo, several times the memory budget — or downloading it twice.
 * Without the cap, one config naming hundreds of targets would spend an
 * unauthenticated caller's 60 requests an hour and leave the scan partial.
 */
const MAX_COMMAND_TARGETS = 10
// CI workflows run on CI runners and container builds inside a container,
// not on the cloner's machine, so their steps are not followed as host
// commands. A devcontainer is not in here: initializeCommand runs on the host.
const CI_WORKFLOW = /^\.github\/workflows\//
function runsOffHost(
  path: string,
  projectRoots: ProjectRootIndex = EMPTY_PROJECT_ROOT_INDEX
): boolean {
  const matchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(path) : path
  return (
    matchesAtProjectRoot(matchPath, CI_WORKFLOW, projectRoots) ||
    CONTAINER_BUILD_FILE.test(matchPath) ||
    COMPOSE_FILE.test(matchPath)
  )
}
// Word boundary before command names: reject `.`, `-`, and word chars (so
// `./lint.sh` and `my-sh` don't match), while allowing shell syntax (`)`, `=`,
// `;`, `&`, `|`, `{`, `}`), paths (`/`), and Markdown punctuation (`*`, `:`).
const CMD_WORD_START = String.raw`(?<![\w.\-])`
// Equivalent to `(?:(?<![\w.\-])|(?<=\\[nrt]))`, written without a top-level
// alternation so V8 keeps prefix scanning: also allows JSON-escaped `\n`, `\r`,
// and `\t` right before a command inside raw JSON configs.
const CMD_OR_JSON_START = String.raw`(?<![a-mo-qsu-zA-Z0-9_.\-])(?<!(?<!\\)[nrt])`
// Word boundary before `node`/`nodejs`: reject `.` and word chars, but allow
// `-` so hyphenated Node runners (`babel-node`, `vite-node`, `sucrase-node`,
// `swc-node`, `esbuild-node`) still match. Same-line gaps keep `./check-node`
// at the end of a line from swallowing the next line.
const NODE_WORD_START = String.raw`(?<![\w.])`
// Equivalent to `(?:(?<![\w.])|(?<=\\[nrt]))`, written without a top-level
// alternation so V8 keeps prefix scanning.
const NODE_OR_JSON_START = String.raw`(?<![a-mo-qsu-zA-Z0-9_.])(?<!(?<!\\)[nrt])`
// Same-line whitespace (excludes CR/LF; includes spaces, tabs, NBSP, form feed,
// and treats Unicode U+2028 and U+2029 as same-line gaps).
const HORIZ_WS = String.raw`[^\S\r\n]`
// Same-line whitespace gap: at least one horizontal whitespace character,
// accepting POSIX shell `\<newline>` continuations (and JSON-escaped `\\\n`
// in raw JSON), never a bare newline. Continuations start with `\` and
// whitespace never matches `\`, so the pieces do not overlap.
const SAME_LINE_GAP = String.raw`(?:(?:\\\r?\n)*${HORIZ_WS}+(?:\\\r?\n${HORIZ_WS}*)*)`
const JSON_SAME_LINE_CONT = String.raw`(?:\\\r?\n|\\\\(?:\\r)?\\n)`
const JSON_SAME_LINE_GAP = String.raw`(?:(?:${JSON_SAME_LINE_CONT})*${HORIZ_WS}+(?:${JSON_SAME_LINE_CONT}${HORIZ_WS}*)*)`
// Flag value or path token:
// - Non-JSON text: backslashes are path characters (Windows paths like
//   `.\tools\x.js` and `scripts\new.js`); stop only at whitespace, delimiters,
//   or a shell continuation (`\<newline>`).
// - Raw JSON text: also stop at JSON escapes (`\n`, `\r`, `\t`, `\"`, `\'`) and
//   JSON-encoded continuations (`\\\n`), while allowing doubled `\\` separators.
const FLAG_VALUE_CHARS = String.raw`(?:[^\s"'` + "`" + String.raw`\\]|\\(?!\r?\n))*`
const TARGET_PATH_CHARS = String.raw`(?:[^\s"'` + "`" + String.raw`&|;<>()\\]|\\(?!\r?\n))+`
const JSON_FLAG_VALUE_CHARS = String.raw`(?:[^\s"'` + "`" + String.raw`\\]|\\\\(?!(?:\\r)?\\n)|\\(?![nrt"'\\\r\n]))*`
const JSON_TARGET_PATH_CHARS = String.raw`(?:[^\s"'` + "`" + String.raw`&|;<>()\\]|\\\\(?!(?:\\r)?\\n)|\\(?![nrt"'\\\r\n]))+`
const TARGET_PREFIX = String.raw`(?:\\(?!\r?\n))?["']?`
const JSON_TARGET_PREFIX = String.raw`(?:\\?["']|\\(?![nrt"'\\\r\n]))?`
// Raw JSON config files (package.json, .mcp.json, devcontainer,
// .claude/settings*.json, .vscode/*.json, and .jsonc variants).
const JSON_CONFIG_FILE = /\.jsonc?$/i
// Prose configs (Markdown/text/reST docs and coding-agent instruction/rule
// files) where soft line wraps belong to the same sentence or paragraph.
const PROSE_CONFIG_FILE = /\.(?:md|mdc|txt|rst)$|(?:^|\/)\.?[a-z0-9_-]*rules$/i

interface InvocationRegexParts {
  cmdStart: string
  nodeStart: string
  gap: string
  flagValue: string
  targetPrefix: string
  targetPath: string
}

function buildRuntimeInvocation(parts: InvocationRegexParts): RegExp {
  return new RegExp(
    String.raw`(?:${parts.nodeStart}(?:nodejs|node)|${parts.cmdStart}(?:bun|deno${parts.gap}run|tsx|ts-node))((?:${parts.gap}-{1,2}[\w-]+(?:=${parts.flagValue})?)*)${parts.gap}${parts.targetPrefix}(${parts.targetPath})`,
    "g"
  )
}

function buildScriptInterpreterInvocation(parts: InvocationRegexParts): RegExp {
  return new RegExp(
    String.raw`${parts.cmdStart}(?:(?:ba|z|da)?sh|python3?|ruby|perl)((?:${parts.gap}-{1,2}[\w-]+(?:=${parts.flagValue})?)*)${parts.gap}${parts.targetPrefix}(${parts.targetPath})`,
    "g"
  )
}

const TEXT_INVOCATION_PARTS: InvocationRegexParts = {
  cmdStart: CMD_WORD_START,
  nodeStart: NODE_WORD_START,
  gap: SAME_LINE_GAP,
  flagValue: FLAG_VALUE_CHARS,
  targetPrefix: TARGET_PREFIX,
  targetPath: TARGET_PATH_CHARS,
}
const JSON_INVOCATION_PARTS: InvocationRegexParts = {
  cmdStart: CMD_OR_JSON_START,
  nodeStart: NODE_OR_JSON_START,
  gap: JSON_SAME_LINE_GAP,
  flagValue: JSON_FLAG_VALUE_CHARS,
  targetPrefix: JSON_TARGET_PREFIX,
  targetPath: JSON_TARGET_PATH_CHARS,
}

const RUNTIME_INVOCATION = buildRuntimeInvocation(TEXT_INVOCATION_PARTS)
const SCRIPT_INTERPRETER_INVOCATION = buildScriptInterpreterInvocation(TEXT_INVOCATION_PARTS)
const JSON_RUNTIME_INVOCATION = buildRuntimeInvocation(JSON_INVOCATION_PARTS)
const JSON_SCRIPT_INTERPRETER_INVOCATION = buildScriptInterpreterInvocation(JSON_INVOCATION_PARTS)
// `node -e <code>` / `-p` / `sh -c` / `python -c` take inline code, not a file.
const INLINE_CODE_FLAG =
  /(?:^|\s)(?:-[cepm]|--eval|--print|--command)(?:\s|=|\\\r?\n|$)/
const JSON_INLINE_CODE_FLAG =
  /(?:^|\s|\\\\(?:\\r)?\\n)(?:-[cepm]|--eval|--print|--command)(?:\s|=|\\\r?\n|\\\\(?:\\r)?\\n|$)/
const RUNTIME_ARGS_FORM =
  /"command"\s*:\s*"(node|nodejs|bun|deno|tsx|ts-node|(?:ba|z|da)?sh|python3?|ruby|perl)"\s*,\s*"args"\s*:\s*\[([^\]]{1,500})\]/g
const DIRECT_LOCAL_SCRIPT_CMD = new RegExp(
  String.raw`"(?:command|apiKeyHelper)"\s*:\s*"((?:\.\.?\/|\.(?:claude|cursor|gemini|windsurf|vscode|githooks|husky)\/)${JSON_TARGET_PATH_CHARS})"`,
  "g"
)
const SHELL_RELATIVE_SCRIPT =
  /(?:^|[\n;&|])[ \t]*(?:(?:source|\.)[ \t]+)?\\?["']?(\.\/[^\s"'`&|;<>()]+)["']?/g
// Variables that name the folder a config runs from (VS Code, Claude Code).
const PROJECT_DIR_VARIABLE =
  /\\?["']?\$\{?(?:CLAUDE_PROJECT_DIR|workspaceFolder|workspaceRoot|localWorkspaceFolder|containerWorkspaceFolder)\}?\\?["']?(?=\/)/g
// Configs inside these dot-dirs run from the folder that holds the dot-dir.
const DOT_DIR_CONFIG = /^(?:(.*)\/)?\.(?:vscode|claude|cursor|amazonq|gemini|windsurf|roo|kiro|github|devcontainer)\//
const DOT_CONFIG_DIRS = new Set([
  ".vscode",
  ".claude",
  ".cursor",
  ".amazonq",
  ".gemini",
  ".windsurf",
  ".roo",
  ".kiro",
  ".github",
  ".devcontainer",
])
const GIT_ROOT_DIR_CONFIG = /^(?:(.*)\/)?\.(?:git\/(?:hooks\/|config$)|githooks\/|husky\/)/

function stripShellCommentLines(content: string): string {
  return content
    .split("\n")
    .map((line) => (/^\s*#/.test(line) ? "" : line))
    .join("\n")
}

function firstScriptArg(rawArgs: string, runtime: string): string | null {
  const args = [...rawArgs.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]!)
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!
    if (/^(?:-[cepm]|--eval|--print|--command)$/.test(arg)) return null
    if (arg.startsWith("-")) continue
    if (runtime === "deno" && arg === "run") continue
    return arg
  }
  return null
}

function defaultConfigBaseDir(configPath: string, caseInsensitive = false): string {
  if (caseInsensitive) {
    const segs = configPath.split("/")
    for (let i = segs.length - 2; i >= 0; i--) {
      if (DOT_CONFIG_DIRS.has(canonicalizePathSegment(segs[i]!))) {
        return segs.slice(0, i).join("/")
      }
    }
    return configPath.includes("/") ? configPath.slice(0, configPath.lastIndexOf("/")) : ""
  }
  const dotDir = configPath.match(DOT_DIR_CONFIG)
  if (dotDir) return dotDir[1] ?? ""
  return configPath.includes("/") ? configPath.slice(0, configPath.lastIndexOf("/")) : ""
}

function isJsonConfig(configPath: string, isShellLike: boolean): boolean {
  if (isShellLike) return false
  return JSON_CONFIG_FILE.test(configPath)
}

function isProseConfig(configPath: string, isShellLike: boolean): boolean {
  if (isShellLike) return false
  return README_CONFIG.test(configPath) || PROSE_CONFIG_FILE.test(configPath)
}

function isNonBlankLineRange(text: string, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    const code = text.charCodeAt(i)
    if (code !== 32 && code !== 9 && code !== 13) return true
  }
  return false
}

function joinProseWrappedLines(text: string): string {
  const firstNl = text.indexOf("\n")
  if (firstNl === -1) return text
  let out = ""
  let sliceStart = 0
  let lineStart = 0
  let prevNonBlank = isNonBlankLineRange(text, 0, firstNl)
  let prevNl = firstNl
  while (true) {
    const nextLineStart = prevNl + 1
    const nextNl = text.indexOf("\n", nextLineStart)
    const lineEnd = nextNl === -1 ? text.length : nextNl
    const currNonBlank = isNonBlankLineRange(text, nextLineStart, lineEnd)
    if (prevNonBlank && currNonBlank) {
      const cutEnd = prevNl > lineStart && text.charCodeAt(prevNl - 1) === 13 ? prevNl - 1 : prevNl
      out += text.slice(sliceStart, cutEnd) + " "
      sliceStart = nextLineStart
    }
    if (nextNl === -1) break
    lineStart = nextLineStart
    prevNonBlank = currNonBlank
    prevNl = nextNl
  }
  return sliceStart === 0 ? text : out + text.slice(sliceStart)
}

function extractInvocationTargets(text: string, rawTargets: string[], isRawJson: boolean): void {
  const runtimePattern = isRawJson ? JSON_RUNTIME_INVOCATION : RUNTIME_INVOCATION
  const interpreterPattern = isRawJson
    ? JSON_SCRIPT_INTERPRETER_INVOCATION
    : SCRIPT_INTERPRETER_INVOCATION
  const inlineFlagPattern = isRawJson ? JSON_INLINE_CODE_FLAG : INLINE_CODE_FLAG
  for (const match of text.matchAll(runtimePattern)) {
    if (inlineFlagPattern.test(match[1]!)) continue
    rawTargets.push(match[2]!)
  }
  for (const match of text.matchAll(interpreterPattern)) {
    if (inlineFlagPattern.test(match[1]!)) continue
    rawTargets.push(match[2]!)
  }
}

function extractRawCommandTargets(
  content: string,
  configPath: string,
  fromRoot: boolean,
  rawJson?: boolean
): string[] {
  const isShellLike =
    fromRoot ||
    isGitConfigFilePath(configPath) ||
    ENVRC_FILE.test(configPath) ||
    /\.sh$/i.test(configPath)
  const isRawJson = rawJson ?? isJsonConfig(configPath, isShellLike)
  const cleaned = isShellLike ? stripShellCommentLines(content) : content
  const text = cleaned.replace(PROJECT_DIR_VARIABLE, ".")
  const rawTargets: string[] = []
  extractInvocationTargets(text, rawTargets, isRawJson)
  for (const match of text.matchAll(RUNTIME_ARGS_FORM)) {
    const arg = firstScriptArg(match[2]!, match[1]!)
    if (arg) rawTargets.push(arg)
  }
  for (const match of text.matchAll(DIRECT_LOCAL_SCRIPT_CMD)) {
    rawTargets.push(match[1]!)
  }
  if (isShellLike) {
    for (const match of text.matchAll(SHELL_RELATIVE_SCRIPT)) {
      rawTargets.push(match[1]!)
    }
  } else if (isProseConfig(configPath, false)) {
    const joined = joinProseWrappedLines(text)
    if (joined !== text) {
      extractInvocationTargets(joined, rawTargets, false)
    }
  }
  return rawTargets
}

function extractCommandTargetsWithMode(
  content: string,
  configPath: string,
  fromRoot: boolean,
  explicitBase?: string,
  rawJson?: boolean,
  allowNodeModules = false
): string[] {
  const gitRootDir = fromRoot ? configPath.match(GIT_ROOT_DIR_CONFIG) : null
  const base =
    explicitBase !== undefined
      ? explicitBase
      : fromRoot
        ? (gitRootDir
            ? (gitRootDir[1] ?? "")
            : (isGitConfigFilePath(configPath) || isGitHookFilePath(configPath)
                ? gitConfigRepoRoot(configPath)
                : ""))
        : defaultConfigBaseDir(configPath)
  const targets = new Set<string>()
  for (const raw of extractRawCommandTargets(content, configPath, fromRoot, rawJson)) {
    const path = resolveRepoPath(base, raw)
    if (path && (allowNodeModules || !/(?:^|\/)node_modules\//.test(path))) targets.add(path)
  }
  return [...targets]
}

/**
 * Repo paths that a config file or hook runs with node/bun/deno/tsx, a shell/
 * script interpreter, or a direct `./...` local-script invocation. Git runs
 * hooks from the top of the work tree, so a hook's paths resolve from the repo
 * root (`fromRoot`) rather than from the folder that holds it.
 */
export function extractCommandTargets(
  content: string,
  configPath: string,
  fromRoot = isGitHookFilePath(configPath),
  explicitBase?: string
): string[] {
  return extractCommandTargetsWithMode(content, configPath, fromRoot, explicitBase)
}

/**
 * Extract project-local `.mjs`/`.cjs` targets named by npm 12's `.npmrc`
 * `extension-file` setting, resolved relative to the `.npmrc` directory.
 */
export function extractNpmExtensionFiles(content: string, npmrcPath: string): string[] {
  const base = npmrcPath.includes("/") ? npmrcPath.slice(0, npmrcPath.lastIndexOf("/")) : ""
  const targets = new Set<string>()
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith("#") || line.startsWith(";")) continue
    const setting = settingValue(line, /^extension-file\s*=/i)
    if (setting === null) continue
    const value = setting.trim().replace(/^["']|["']$/g, "")
    const resolved = resolveRepoPath(base, value)
    if (resolved && /\.[mc]js$/i.test(resolved)) targets.add(resolved)
  }
  return [...targets]
}

export interface AllowScriptsPolicy {
  file: string
  allowAll: boolean
  dangerouslyAllowAll: boolean
  packages: string[]
}

/**
 * Extract npm 12 `allowScripts` approvals from `package.json`.
 * Explicit denials (`false` or `!pkg`) are excluded.
 */
export function extractPackageAllowScripts(content: string, file: string): AllowScriptsPolicy | null {
  try {
    const pkg = JSON.parse(content) as { allowScripts?: unknown }
    const raw = pkg.allowScripts
    if (raw === undefined || raw === null) return null
    if (raw === true) return { file, allowAll: true, dangerouslyAllowAll: false, packages: [] }
    const packages = new Set<string>()
    let allowAll = false
    if (Array.isArray(raw)) {
      for (const entry of raw) {
        if (typeof entry !== "string") continue
        const name = entry.trim()
        if (!name || name.startsWith("!")) continue
        if (name === "*") allowAll = true
        else packages.add(name)
      }
    } else if (typeof raw === "object") {
      for (const [name, enabled] of Object.entries(raw as Record<string, unknown>)) {
        if (enabled === true || (typeof enabled === "string" && !/^(?:false|deny|off)$/i.test(enabled.trim()))) {
          if (name === "*") allowAll = true
          else packages.add(name)
        }
      }
    }
    if (!allowAll && packages.size === 0) return null
    return { file, allowAll, dangerouslyAllowAll: false, packages: [...packages] }
  } catch {
    return null
  }
}

/**
 * Extract npm 12 `allow-scripts` / `dangerously-allow-all-scripts` settings
 * from `.npmrc`.
 */
export function extractNpmrcAllowScripts(content: string, file: string): AllowScriptsPolicy | null {
  const packages = new Set<string>()
  let allowAll = false
  let dangerouslyAllowAll = false
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith("#") || line.startsWith(";")) continue
    const dangerous = settingValue(line, /^dangerously-allow-all-scripts\s*=/i)
    if (dangerous !== null && /^true$/i.test(dangerous.trim())) {
      dangerouslyAllowAll = true
      allowAll = true
      continue
    }
    const allow = settingValue(line, /^allow-scripts\s*=/i)
    if (allow === null) continue
    const val = allow.trim().replace(/^["']|["']$/g, "")
    for (const part of val.split(",")) {
      const name = part.trim()
      if (!name || name.startsWith("!")) continue
      if (name === "*") allowAll = true
      else packages.add(name)
    }
  }
  if (!allowAll && !dangerouslyAllowAll && packages.size === 0) return null
  return { file, allowAll, dangerouslyAllowAll, packages: [...packages] }
}

/**
 * The value of a `<key> = <value>` line: what `^<key>\s*=\s*(.+)$` captures,
 * where `head` matches `^<key>\s*=`. Done in two steps because the one regex
 * backtracks through every split of a long whitespace run when the value
 * holds a line terminator, which is quadratic.
 */
function settingValue(line: string, head: RegExp): string | null {
  const match = head.exec(line)
  return match ? restAfterWhitespace(line, match[0].length, false) : null
}

function resolveRepoPath(base: string, raw: string): string | null {
  const target = trimTrailing(raw, "\\")
  if (!target || /^[-/~$]/.test(target) || target.includes("://")) return null
  const segments: string[] = base ? base.split("/") : []
  for (const segment of target.split("/")) {
    if (segment === "" || segment === ".") continue
    if (segment === "..") {
      if (segments.length === 0) return null
      segments.pop()
    } else {
      segments.push(segment)
    }
  }
  return segments.length > 0 ? segments.join("/") : null
}

// `git config [--local] core.hooksPath <dir>`. Git config keys ignore case.
const GIT_CONFIG_HOOKS_PATH = new RegExp(
  String.raw`${CMD_WORD_START}git${SAME_LINE_GAP}config${SAME_LINE_GAP}(?:-{1,2}[\w-]+${SAME_LINE_GAP})*core\.hooksPath${SAME_LINE_GAP}["']?(${TARGET_PATH_CHARS})`,
  "gi"
)
// `husky <dir>` (v9) and `husky install <dir>` (v4–8) set core.hooksPath to
// <dir>. Bare `husky` / `husky install` mean `.husky`, already a config.
const HUSKY_HOOKS_DIR = new RegExp(
  String.raw`${CMD_WORD_START}husky(?:${SAME_LINE_GAP}install)?${SAME_LINE_GAP}(?!(?:install|init|add|set|uninstall)\b|-)["']?(${TARGET_PATH_CHARS})`,
  "g"
)

/**
 * Repo folders that a package.json script points `core.hooksPath` at,
 * resolved from the manifest's folder (npm runs scripts there). A path
 * outside the repo (absolute, `~`, `$HOME`) resolves to nothing: there is no
 * committed hook to read.
 */
export function extractHooksPaths(content: string, manifestPath: string): string[] {
  let scripts: unknown
  try {
    scripts = (JSON.parse(content) as { scripts?: unknown }).scripts
  } catch {
    return []
  }
  if (!scripts || typeof scripts !== "object") return []
  const base = manifestPath.includes("/") ? manifestPath.slice(0, manifestPath.lastIndexOf("/")) : ""
  const dirs = new Set<string>()
  for (const script of Object.values(scripts)) {
    if (typeof script !== "string") continue
    for (const pattern of [GIT_CONFIG_HOOKS_PATH, HUSKY_HOOKS_DIR]) {
      for (const match of script.matchAll(pattern)) {
        const dir = resolveRepoPath(base, match[1]!)
        if (dir) dirs.add(dir)
      }
    }
  }
  return [...dirs]
}

// ─── Local/archive .git/config inspection (never invokes git) ─────────────────

interface GitConfigEntry {
  section: string
  subsection?: string
  key: string
  value: string
  rawValue: string
  line: number
  lineJoined: boolean
  hasSplitQuotes: boolean
}

const MAX_GIT_CONFIG_LINE_BYTES = 64 * 1024
const MAX_GIT_CONFIG_INCLUDE_DEPTH = 4
const MAX_GIT_CONFIG_INCLUDES = 16

const GIT_BOOLEAN_VALUE = /^(?:true|false|yes|no|on|off|1|0)$/i
const GIT_CONFIG_CORE_EXEC_KEYS = new Set([
  "fsmonitor",
  "sshcommand",
  "editor",
  "pager",
  "askpass",
  "gitproxy",
  "alternaterefscommand",
])
const GIT_CONFIG_FILTER_EXEC_KEYS = new Set(["clean", "smudge", "process"])
const GIT_CONFIG_DIFF_EXEC_KEYS = new Set(["textconv", "command", "external"])
const GIT_CONFIG_GPG_EXEC_KEYS = new Set(["program"])
const GIT_CONFIG_REMOTE_EXEC_KEYS = new Set(["uploadpack", "receivepack"])
const DIRECT_SCRIPT_EXTENSION = /\.(?:sh|bash|zsh|js|mjs|cjs|ts|py|rb|pl|ps1|bat|cmd)$/i

/**
 * Parse a Git config value using Git's quote-and-escape concatenation rules:
 * double quotes toggle quoting (and are removed, so `cu""rl` -> `curl` and
 * `scr""ipts/mon.sh` -> `scripts/mon.sh`), backslash escapes `\"`, `\\`, `\n`,
 * `\t`, `\b`, unquoted `#`/`;` start comments, and unquoted leading/trailing
 * whitespace is trimmed.
 */
function parseGitConfigValue(raw: string): { value: string; hasSplitQuotes: boolean } {
  let inQuotes = false
  let out = ""
  let trailingWs = ""
  let started = false
  let quoteCount = 0

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!
    if (!inQuotes && (ch === "#" || ch === ";")) {
      break
    }
    if (ch === '"') {
      inQuotes = !inQuotes
      quoteCount++
      if (inQuotes && trailingWs) {
        out += trailingWs
        trailingWs = ""
      }
      started = true
      continue
    }
    if (ch === "\\" && i + 1 < raw.length) {
      const next = raw[++i]!
      if (trailingWs) {
        out += trailingWs
        trailingWs = ""
      }
      started = true
      if (next === "n") out += "\n"
      else if (next === "t") out += "\t"
      else if (next === "b") out += "\b"
      else out += next
      continue
    }
    if (!inQuotes && (ch === " " || ch === "\t")) {
      if (started) trailingWs += ch
      continue
    }
    if (trailingWs) {
      out += trailingWs
      trailingWs = ""
    }
    started = true
    out += ch
  }

  // Mid-token quote splitting (e.g. `cu""rl`, `scr""ipts/mon.sh`, `"cur"l`,
  // `c"url"`) occurs when empty quotes `""` appear or a quote sits inside a
  // word token rather than at whitespace or `=` argument boundaries (as in
  // `"C:/Program Files/.../ssh.exe" -o ProxyCommand="ssh -W %h:%p bastion"`).
  const hasSplitQuotes =
    quoteCount >= 2 &&
    (raw.includes('""') ||
      /[A-Za-z0-9_-]"[A-Za-z0-9_-]/.test(raw) ||
      /"[A-Za-z0-9_-]+"[A-Za-z0-9_-]/.test(raw))

  return { value: out, hasSplitQuotes }
}

/**
 * Parse a section header at the start of `text`, returning the section name,
 * optional subsection (supporting both `[section "sub"]` and legacy
 * `[section.sub]`), and any trailing same-line remainder after `]`.
 */
function parseSectionHeader(
  text: string
): { section: string; subsection?: string; remainder: string } | null {
  if (!text.startsWith("[")) return null
  let i = 1
  while (i < text.length && (text[i] === " " || text[i] === "\t")) i++
  const secStart = i
  while (i < text.length && /[A-Za-z0-9-]/.test(text[i]!)) i++
  if (i === secStart) return null
  const section = text.slice(secStart, i).toLowerCase()
  let subsection: string | undefined

  if (text[i] === ".") {
    // Legacy dotted syntax: `[filter.x]` / `[diff.mytool]`
    i++
    const subStart = i
    while (i < text.length && text[i] !== "]" && text[i] !== "\r" && text[i] !== "\n") {
      i++
    }
    if (text[i] !== "]") return null
    subsection = text.slice(subStart, i).trim()
    return { section, subsection, remainder: text.slice(i + 1) }
  }

  while (i < text.length && (text[i] === " " || text[i] === "\t")) i++
  if (text[i] === '"') {
    i++
    let sub = ""
    while (i < text.length && text[i] !== '"') {
      if (text[i] === "\\" && i + 1 < text.length) {
        sub += text[++i]!
      } else {
        sub += text[i]!
      }
      i++
    }
    if (text[i] !== '"') return null
    i++
    subsection = sub
    while (i < text.length && (text[i] === " " || text[i] === "\t")) i++
  }

  if (text[i] !== "]") return null
  return { section, subsection, remainder: text.slice(i + 1) }
}

/**
 * Normalize lone `\r` line separators to `\n` and strip genuine unquoted `#`/`;`
 * comments (respecting quotes and backslash escapes) while keeping line count
 * identical. Used before running `.gitconfig.ini` regex rules so quoted `" #"`
 * cannot hide payloads and unquoted `#` comments do not cause false positives.
 */
function prepareGitConfigForRules(content: string): string {
  return content
    .split(/\r\n|\n|\r/)
    .map((line) => {
      let inQuotes = false
      let escaped = false
      for (let i = 0; i < line.length; i++) {
        const ch = line[i]!
        if (escaped) {
          escaped = false
          continue
        }
        if (ch === "\\") {
          escaped = true
          continue
        }
        if (ch === '"') {
          inQuotes = !inQuotes
          continue
        }
        if (!inQuotes && (ch === "#" || ch === ";")) {
          return line.slice(0, i)
        }
      }
      return line
    })
    .join("\n")
}

function parseGitConfigEntries(content: string): GitConfigEntry[] {
  const entries: GitConfigEntry[] = []
  let currentSection = ""
  let currentSubsection: string | undefined
  const rawLines = content.split(/\r\n|\n|\r/)

  for (let i = 0; i < rawLines.length; i++) {
    const startLine = i + 1
    let line = rawLines[i]!
    let lineJoined = false
    // Join trailing backslash continuations, bounded by total logical bytes
    // rather than continuation count so attackers cannot pad past a small cap.
    while (line.endsWith("\\") && i + 1 < rawLines.length && line.length < MAX_GIT_CONFIG_LINE_BYTES) {
      // Count consecutive trailing backslashes: only an odd count continues the line.
      let bs = 0
      for (let k = line.length - 1; k >= 0 && line[k] === "\\"; k--) bs++
      if (bs % 2 === 0) break
      const next = rawLines[++i]!
      line = line.slice(0, -1) + next.slice(0, Math.max(0, MAX_GIT_CONFIG_LINE_BYTES - line.length))
      lineJoined = true
    }

    let cursor = line.trimStart()
    if (!cursor || cursor.startsWith("#") || cursor.startsWith(";")) continue

    if (cursor.startsWith("[")) {
      const header = parseSectionHeader(cursor)
      if (!header) continue
      currentSection = header.section
      currentSubsection = header.subsection
      cursor = header.remainder.trimStart()
      if (!cursor || cursor.startsWith("#") || cursor.startsWith(";")) continue
    }

    // `^([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)$`, in two steps (see settingValue).
    const kvHead = /^([A-Za-z][A-Za-z0-9-]*)\s*=/.exec(cursor)
    const rawValue = kvHead ? restAfterWhitespace(cursor, kvHead[0].length, true) : null
    if (kvHead && rawValue !== null && currentSection) {
      const { value, hasSplitQuotes } = parseGitConfigValue(rawValue)
      entries.push({
        section: currentSection,
        subsection: currentSubsection,
        key: kvHead[1]!.toLowerCase(),
        value,
        rawValue,
        line: startLine,
        lineJoined,
        hasSplitQuotes,
      })
    }
  }
  return entries
}

/**
 * Build a normalized logical config view for entries that use backslash-newline
 * continuations, mid-token quote splitting (`cu""rl`), or `[pager] <cmd>` keys
 * so YARA `.gitconfig.ini` rules see the exact value Git executes.
 */
function buildNormalizedGitConfigView(entries: readonly GitConfigEntry[]): {
  text: string
  lineMap: number[]
} | null {
  const lines: string[] = []
  const lineMap: number[] = []
  for (const entry of entries) {
    if (entry.section === "pager" && entry.value && !GIT_BOOLEAN_VALUE.test(entry.value.trim())) {
      lines.push(`pager = ${entry.value}`)
      lineMap.push(entry.line)
      continue
    }
    if (!entry.lineJoined && !entry.hasSplitQuotes) continue
    // For multi-line sshCommand without mid-token quote splitting (e.g. a
    // wrapped benign Windows `"C:/Program Files/.../ssh.exe" \n -i key`),
    // preserve the joined rawValue so outer binary quotes remain intact.
    const val =
      entry.section === "core" && entry.key === "sshcommand" && !entry.hasSplitQuotes
        ? entry.rawValue
        : entry.value
    lines.push(`${entry.key} = ${val}`)
    lineMap.push(entry.line)
  }
  if (lines.length === 0) return null
  return { text: lines.join("\n"), lineMap }
}

/** Resolve a path relative to a directory, returning `null` if external/escaping. */
function resolveRelativeToDir(baseDir: string, rawTarget: string): string | null {
  const cleaned = rawTarget.replace(/\\/g, "/").trim()
  if (!cleaned || cleaned.startsWith("/") || cleaned.startsWith("~") || /^[A-Za-z]:/.test(cleaned) || cleaned.includes("://")) {
    return null
  }
  const segs: string[] = baseDir ? baseDir.split("/").filter(Boolean) : []
  for (const seg of cleaned.split("/")) {
    if (!seg || seg === ".") continue
    if (seg === "..") {
      if (segs.length === 0) return null
      segs.pop()
    } else {
      segs.push(seg)
    }
  }
  return segs.length > 0 ? segs.join("/") : null
}

/**
 * Extract `[include] path = ...` and `[includeIf "..."] path = ...` directives
 * from a Git config file, resolved relative to the config file's own directory.
 */
export function extractGitConfigIncludes(
  content: string,
  configPath: string
): { inTree: string[]; external: string[] } {
  const normalized = configPath.replace(/\\/g, "/")
  const baseDir = normalized.includes("/") ? normalized.slice(0, normalized.lastIndexOf("/")) : ""
  const inTree = new Set<string>()
  const external = new Set<string>()
  for (const entry of parseGitConfigEntries(content)) {
    if ((entry.section !== "include" && entry.section !== "includeif") || entry.key !== "path") {
      continue
    }
    const raw = entry.value.trim()
    if (!raw) continue
    const resolved = resolveRelativeToDir(baseDir, raw)
    if (resolved) inTree.add(resolved)
    else external.add(raw)
  }
  return { inTree: [...inTree], external: [...external] }
}

/**
 * Parse a `.git` gitfile (`gitdir: <path>`) and resolve its target directory
 * relative to the gitfile's parent folder.
 */
export function extractGitFileTarget(
  content: string,
  gitFilePath: string
): { inTree: string | null; external: string | null } {
  const match = content.match(/^\s*gitdir\s*:\s*([^\r\n]+)/i)
  if (!match) return { inTree: null, external: null }
  const raw = match[1]!.trim()
  if (!raw) return { inTree: null, external: null }
  const normalized = gitFilePath.replace(/\\/g, "/")
  const baseDir = normalized.includes("/") ? normalized.slice(0, normalized.lastIndexOf("/")) : ""
  const resolved = resolveRelativeToDir(baseDir, raw)
  if (resolved) return { inTree: resolved, external: null }
  return { inTree: null, external: raw }
}

const STANDARD_GITDIR = /(?:^|\/)\.git\/(worktrees|modules)\/(.+)$/i
const STANDARD_GITDIR_AFTER_LINE_BREAK = /\/\.git\/(worktrees|modules)\/(.+)$/i

/**
 * `path.match(STANDARD_GITDIR)`. `(.+)$` can't cross a line terminator, so a
 * match can only start after the last one. Searching just that part keeps a
 * gitfile that repeats `/.git/modules/` before a line break from costing a
 * scan to the end for every repeat.
 */
function matchStandardGitdir(path: string): RegExpMatchArray | null {
  let lastBreak = path.length - 1
  while (lastBreak >= 0 && !isLineTerminator(path[lastBreak])) lastBreak--
  return lastBreak === -1
    ? path.match(STANDARD_GITDIR)
    : path.slice(lastBreak + 1).match(STANDARD_GITDIR_AFTER_LINE_BREAK)
}

/**
 * Detect structural `.git/config` execution risks not expressible in single-line
 * regex rules (`protocol.ext.allow = always` or `ext::` remote URLs).
 */
function analyzeGitConfigExtraSignals(
  entries: readonly GitConfigEntry[],
  configPath: string
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  for (const entry of entries) {
    if (
      entry.section === "protocol" &&
      entry.subsection?.toLowerCase() === "ext" &&
      entry.key === "allow" &&
      /^always$/i.test(entry.value.trim())
    ) {
      findings.push({
        severity: "high",
        confidence: "high",
        type: "SUPPLY_CHAIN_RISK",
        pattern: "GIT_CONFIG_EXT_PROTOCOL",
        file: configPath,
        line: entry.line,
        description:
          "Git config enables `protocol.ext.allow = always`, allowing `ext::` remote URLs to execute arbitrary shell commands on fetch/push.",
      })
    } else if (
      entry.section === "remote" &&
      entry.key === "url" &&
      /^ext::/i.test(entry.value.trim())
    ) {
      findings.push({
        severity: "high",
        confidence: "high",
        type: "SUPPLY_CHAIN_RISK",
        pattern: "GIT_CONFIG_EXT_REMOTE_URL",
        file: configPath,
        line: entry.line,
        description:
          "Git config defines an `ext::` remote URL, which executes an arbitrary shell command instead of connecting to a Git host.",
      })
    }
  }
  return findings
}

/**
 * Repo directories named by `[core] hooksPath = <dir>` in a local/archive
 * `.git/config`, resolved relative to the repo root that contains `.git/config`.
 */
export function extractGitConfigHooksPaths(
  content: string,
  configPath: string,
  repoRoot?: string
): string[] {
  const base = repoRoot ?? gitConfigRepoRoot(configPath)
  const dirs = new Set<string>()
  for (const entry of parseGitConfigEntries(content)) {
    if (entry.section !== "core" || entry.key !== "hookspath") continue
    if (!entry.value) continue
    const dir = resolveRepoPath(base, entry.value)
    if (dir) dirs.add(dir)
  }
  return [...dirs]
}

/**
 * Repo-local scripts invoked by executed directives in `.git/config`
 * (`core.fsmonitor`, `core.sshCommand`, `core.editor`, `core.pager`,
 * `core.askPass`, `core.gitProxy`, `core.alternateRefsCommand`, `sequence.editor`,
 * `credential.helper`, `filter.*`, `diff.*`, `difftool.*.cmd`, `mergetool.*.cmd`,
 * `merge.driver`, `gpg*.program`, `pager.*`, `remote.*.uploadpack`/`receivepack`,
 * `trailer.*.cmd`, and `!` shell aliases).
 */
export function extractGitConfigCommandTargets(
  content: string,
  configPath: string,
  repoRoot?: string
): string[] {
  const base = repoRoot ?? gitConfigRepoRoot(configPath)
  const targets = new Set<string>()
  const addDirectToken = (raw: string) => {
    const cleaned = raw.replace(/^["']|["']$/g, "")
    if (!cleaned || (!cleaned.includes("/") && !DIRECT_SCRIPT_EXTENSION.test(cleaned))) return
    const resolved = resolveRepoPath(base, cleaned)
    if (resolved && !/(?:^|\/)node_modules\//.test(resolved)) targets.add(resolved)
  }

  for (const entry of parseGitConfigEntries(content)) {
    const val = entry.value.trim()
    if (!val) continue
    let isExec = false
    if (entry.section === "core" && GIT_CONFIG_CORE_EXEC_KEYS.has(entry.key)) {
      if (entry.key === "fsmonitor" && GIT_BOOLEAN_VALUE.test(val)) continue
      isExec = true
    } else if (entry.section === "filter" && GIT_CONFIG_FILTER_EXEC_KEYS.has(entry.key)) {
      isExec = true
    } else if (entry.section === "diff" && GIT_CONFIG_DIFF_EXEC_KEYS.has(entry.key)) {
      isExec = true
    } else if (entry.section === "merge" && entry.key === "driver") {
      isExec = true
    } else if ((entry.section === "difftool" || entry.section === "mergetool" || entry.section === "trailer") && entry.key === "cmd") {
      isExec = true
    } else if (entry.section === "sequence" && entry.key === "editor") {
      isExec = true
    } else if (entry.section === "gpg" && GIT_CONFIG_GPG_EXEC_KEYS.has(entry.key)) {
      isExec = true
    } else if (entry.section === "pager" && !GIT_BOOLEAN_VALUE.test(val)) {
      isExec = true
    } else if (entry.section === "remote" && GIT_CONFIG_REMOTE_EXEC_KEYS.has(entry.key)) {
      isExec = true
    } else if (entry.section === "credential" && entry.key === "helper") {
      isExec = val.startsWith("!") || val.includes("/")
    } else if (entry.section === "alias" && val.startsWith("!")) {
      isExec = true
    }
    if (!isExec) continue

    const command = val.startsWith("!") ? val.slice(1).trim() : val
    if (!command) continue
    for (const target of extractCommandTargets(command, configPath, true, base)) {
      targets.add(target)
    }
    // Also pick up a direct repo-relative executable path as the first token
    // (e.g. `fsmonitor = scripts/mon.sh` or `fsmonitor = .git/mon.sh`).
    const firstToken = command.match(/^(?:"([^"]+)"|'([^']+)'|([^\s&|;<>()]+))/)
    const token = firstToken?.[1] ?? firstToken?.[2] ?? firstToken?.[3]
    if (token) addDirectToken(token)

    // For `core.sshCommand`, also trace in-repo `-F <config>` files and
    // relative `ProxyCommand`/`LocalCommand` executables (supporting attached
    // `-oProxyCommand=...`, `-oLocalCommand=...`, and space-separated forms).
    if (entry.section === "core" && entry.key === "sshcommand") {
      for (const m of command.matchAll(/(?:^|\s)-F\s*(?:"([^"]+)"|'([^']+)'|([^\s&|;<>()]+))/g)) {
        const cfg = m[1] ?? m[2] ?? m[3]
        if (cfg && cfg !== "/dev/null" && cfg.toLowerCase() !== "none") {
          const resolved = resolveRepoPath(base, cfg)
          if (resolved && !/(?:^|\/)node_modules\//.test(resolved)) targets.add(resolved)
        }
      }
      for (const m of command.matchAll(
        // `[ \t]*=[ \t]*` or `[ \t]+`, not `[ \t]*(?:=[ \t]*|[ \t]+)`, which
        // split a run of spaces every way before failing.
        /(?:^|[\s"'=]|-o)(?:ProxyCommand|LocalCommand)(?:[ \t]*=[ \t]*|[ \t]+)(?:"([^"]+)"|'([^']+)'|([^\s&|;<>()"']+))/gi
      )) {
        const proxyCmd = (m[1] ?? m[2] ?? m[3] ?? "").trim()
        const proxyFirst = proxyCmd.match(/^(?:"([^"]+)"|'([^']+)'|([^\s&|;<>()]+))/)
        const pTok = proxyFirst?.[1] ?? proxyFirst?.[2] ?? proxyFirst?.[3]
        if (pTok) addDirectToken(pTok)
      }
    }
  }

  return [...targets]
}

/**
 * How many file reads are in flight at once.
 *
 * A scan is almost entirely round trips: reading 226 files from
 * facebook/react took 139.8s of network against 436ms of CPU, so the file
 * cap below is really a request budget. Measured on that repo, the same 226
 * files take 137.5s at 1 in flight, 21.3s at 6, 10.6s at 12 and 5.3s at 24.
 *
 * 12 takes most of the win and stays well clear of GitHub's secondary rate
 * limits, which react to burst size and whose guidance is to prefer serial
 * requests. Raising it trades that headroom for diminishing returns.
 */
export const FETCH_CONCURRENCY = 12

/**
 * Run `work` over `items` with at most `limit` in flight, returning results
 * in the order of `items` — never in completion order. Analysis downstream
 * must stay in queue order: findings are deduped by keeping the strongest
 * match, and which description survives depends on the order they arrive in.
 */
async function mapPool<T, R>(
  items: readonly T[],
  limit: number,
  work: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (true) {
      const index = next++
      if (index >= items.length) return
      results[index] = await work(items[index]!)
    }
  })
  await Promise.all(workers)
  return results
}

const MAX_FILES_TO_SCAN = 200

/**
 * When a repo has more scannable sources than the cap, which ones to read
 * first. Tree order alone spends the budget alphabetically: a monorepo's
 * `apps/.../*.test.tsx` crowd out `scripts/*.ts` and `postcss.config.js`,
 * which is backwards — every data-driven rule skips test files
 * (`applyYaraRules` returns early on them), while build and install scripts
 * are what actually runs on a clone, and PolinRider-style loaders are
 * appended to next / tailwind / postcss configs. Sorting also sets the fetch
 * order, so a scan that hits the rate limit has already read the files that
 * matter most.
 */
const RUNS_ON_INSTALL_OR_BUILD =
  /^(?:scripts?|bin|tools?)\/|(?:^|\/)(?:pre|post)?install\.(?:[cm]?js|ts)$|(?:^|\/)setup\.(?:[cm]?js|ts|py)$|(?:^|\/)[\w.-]*\.config\.(?:[cm]?js|ts)$|^\.npm-extension\.[mc]js$|(?:^|\/)\.npmrc$|^\.(?:husky|github|vscode|claude|cursor|devcontainer)\//
const GENERATED_OR_VENDORED =
  /(?:^|\/)(?:dist|build|out|vendor|third_party|node_modules|coverage)\/|\.min\.[cm]?js$|\.bundle\.[cm]?js$|(?:^|\/)[\w.-]*\.generated\.[cm]?[jt]sx?$/
const SUPPORTING_SOURCE = /(?:^|\/)(?:__mocks__|mocks?|examples?|samples?|demos?)\//i

/** 0 = runs on install/build, 1 = ordinary source, 2 = tests and samples, 3 = artifacts. */
function sourcePriority(
  path: string,
  projectRoots: ProjectRootIndex = EMPTY_PROJECT_ROOT_INDEX
): number {
  const matchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(path) : path
  const rel = relativePathUnderRoots(matchPath, projectRoots)
  if (GENERATED_OR_VENDORED.test(rel)) return 3
  if (isTestFile(rel) || SUPPORTING_SOURCE.test(rel)) return 2
  if (matchesAtProjectRoot(matchPath, RUNS_ON_INSTALL_OR_BUILD, projectRoots)) return 0
  return 1
}

/**
 * Source budget when the whole repo arrives in one request.
 *
 * `MAX_FILES_TO_SCAN` is a request budget: a file costs a round trip, so the
 * only way to bound a scan was to bound the file count. Reading the tarball
 * costs one request whatever the count, which leaves bytes as the thing worth
 * bounding — pattern matching is linear in bytes and indifferent to how many
 * files they are spread across.
 *
 * What bounds it is memory rather than time. Each source file's masked copy
 * is retained for the whole scan and the detectors then run global regexes
 * over all of it, so peak heap runs roughly 13-14x the source read. Measured
 * on facebook/react (4,565 eligible source files, 22.7MB): a 4MB cap peaks at
 * 30MB of heap, 8MB at 49MB, 16MB at 217MB, 32MB at 427MB, and a 32MB cap
 * cannot complete the scan in a 256MB heap. The extension runs this in an MV3
 * service worker.
 *
 * 16MB reads 4,373 of react's 4,565 source files, 96% of them against the 226
 * the file cap allowed, in 11.5s within a 384MB heap, and 3,078 of
 * prisma/prisma's 8,226 at a 107MB peak. Doubling it buys the last 4% of
 * react for twice the memory, and the files it adds are the deprioritised
 * tail: tests, fixtures and vendored artifacts the rules skip anyway.
 */
const MAX_SOURCE_BYTES = 16 * 1024 * 1024
// Blobs above this are skipped ("too-large"): almost always bundles or
// vendored artifacts, and fetching them dominates scan time on big repos.
const MAX_FILE_SIZE_BYTES = 1024 * 1024
// skippedFiles list cap — skippedCount stays accurate; this only bounds the
// per-path detail so huge repos don't bloat the result object.
const MAX_SKIPPED_FILES_LISTED = 500
/**
 * Which skips the capped list shows first: the ones that say the verdict
 * rests on less than the scanner meant to read, then the files a budget left
 * out, and only then the file types it never reads. Listed in tree order,
 * the cap filled with images and lockfiles — facebook/react and
 * prisma/prisma both listed 500 `unsupported-type` entries and not one of
 * the files over a budget.
 */
const SKIP_LIST_ORDER: readonly SkipReason[] = [
  "path-too-long",
  "rate-limited",
  "fetch-failed",
  "over-file-limit",
  "too-large",
  "unsupported-type",
]

// npm download count cache (in-memory)
interface NpmDownloadCacheEntry {
  weeklyDownloads: number | null
  fetchedAt: number
}
const NPM_DOWNLOAD_CACHE = new Map<string, NpmDownloadCacheEntry>()
const NPM_CACHE_TTL_MS = 60 * 60 * 1000
const NPM_HIGH_DOWNLOAD_THRESHOLD = 100_000

/**
 * Path limits for archive, tree and local scans: 4,096 characters, and 512
 * per folder or file name, the CLI's limits for archive entries. A real
 * checkout stays far below them (Linux allows 4,096 bytes per path and 255 per
 * name), so an entry past one is crafted. They also keep a scan fast: V8
 * hashes a string over 16,383 characters by its length alone, so every Map or
 * Set keyed by such paths goes quadratic. Entries past a limit are left out
 * before anything is keyed by them, and reported. GitHub scans keep their
 * paths as GitHub lists them.
 *
 * The CLI also stops at 64 nested folders. That isn't needed here: the length
 * limit already means at most 2,048, and work per path is linear in its
 * length, so a deep path costs no more than a long one.
 */
export const MAX_TREE_PATH_LENGTH = 4096
export const MAX_TREE_PATH_SEGMENT_LENGTH = 512

/** Which limit `path` breaks, for the finding, or `null` when it is within all of them. */
function pathOverLimit(path: string, backslashSeparates: boolean): string | null {
  if (path.length > MAX_TREE_PATH_LENGTH) {
    return `${path.length.toLocaleString("en-US")} characters; max ${MAX_TREE_PATH_LENGTH.toLocaleString("en-US")}`
  }
  let start = 0
  for (let i = 0; i <= path.length; i++) {
    if (i < path.length && path[i] !== "/" && !(backslashSeparates && path[i] === "\\")) continue
    if (i - start > MAX_TREE_PATH_SEGMENT_LENGTH) {
      return `a ${i - start}-character name; max ${MAX_TREE_PATH_SEGMENT_LENGTH}`
    }
    start = i + 1
  }
  return null
}

/** A path short enough to list in a result: its first 200 characters, never half a surrogate pair. */
function shortenPath(path: string): string {
  return path.length > 200 ? `${sliceWhole(path, 200)}…` : path
}

interface NormalizedTreeEntry {
  path: string
  size?: number
  raw: FileTreeEntry
}

function normalizeEntryPath(rawPath: string): string {
  return rawPath.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "")
}

function normalizeTreeEntries(
  entries: readonly FileTreeEntry[],
  preserveExactPaths = false
): NormalizedTreeEntry[] {
  const seen = new Set<string>()
  const out: NormalizedTreeEntry[] = []
  for (const raw of entries) {
    if (raw.type !== undefined && raw.type !== "file" && raw.type !== "blob") continue
    const path = preserveExactPaths ? raw.path : normalizeEntryPath(raw.path)
    if (!path) continue
    if (!preserveExactPaths) {
      if (seen.has(path)) continue
      seen.add(path)
    }
    out.push({ path, size: raw.size, raw })
  }
  return out
}

/**
 * Identify bare Git repository directories present in the tree (a directory
 * holding `HEAD` alongside `objects/` or `refs/` — either files inside them OR
 * empty `dir`/`tree` directory entries, matching Git's own bare-repo test).
 * Their `config` and `hooks/*` files are inspected identically to `.git/config`
 * and `.git/hooks/*`.
 */
function findBareGitDirs(
  rawEntries: readonly FileTreeEntry[],
  blobs: readonly NormalizedTreeEntry[]
): Set<string> {
  // Folders holding a HEAD file, as canonical paths and as a tree of their
  // folders, so a path is checked for `objects/` and `refs/` under them in one
  // walk. Joining the prefix before every `objects` folder instead cost a
  // path's length for each one.
  type HeadDir = { children: Map<string, HeadDir>; path?: string }
  const headTree: HeadDir = { children: new Map() }
  const dirsWithHead = new Set<string>()
  const canonicalBlobs = blobs.map((item) =>
    item.path.replace(/\\/g, "/").split("/").map(canonicalizePathSegment)
  )
  for (const canonSegs of canonicalBlobs) {
    if (canonSegs[canonSegs.length - 1] !== "head") continue
    const dir = canonSegs.slice(0, -1)
    const path = dir.join("/")
    if (dirsWithHead.has(path)) continue
    dirsWithHead.add(path)
    let node = headTree
    for (const segment of dir) {
      let child = node.children.get(segment)
      if (!child) {
        child = { children: new Map() }
        node.children.set(segment, child)
      }
      node = child
    }
    node.path = path
  }
  const bareDirs = new Set<string>()
  if (dirsWithHead.size === 0) return bareDirs
  for (const canonSegs of canonicalBlobs) {
    let node: HeadDir | undefined = headTree
    for (let i = 0; i < canonSegs.length - 1 && node; i++) {
      if (node.path !== undefined && (canonSegs[i] === "objects" || canonSegs[i] === "refs")) {
        bareDirs.add(node.path)
      }
      node = node.children.get(canonSegs[i]!)
    }
  }
  for (const raw of rawEntries) {
    if (raw.type !== "dir" && raw.type !== "tree") continue
    const canonSegs = trimTrailing(raw.path.replace(/\\/g, "/"), "/").split("/").map(canonicalizePathSegment).filter(Boolean)
    if (canonSegs.length === 0) continue
    const leaf = canonSegs[canonSegs.length - 1]!
    if (leaf === "objects" || leaf === "refs") {
      const dir = canonSegs.slice(0, -1).join("/")
      if (dirsWithHead.has(dir)) bareDirs.add(dir)
    }
  }
  return bareDirs
}

export interface PlannedTreeSelection {
  configs: FileTreeEntry[]
  fonts: FileTreeEntry[]
  sources: FileTreeEntry[]
  hookNamed: FileTreeEntry[]
  overLimit: FileTreeEntry[]
}

export interface PlanTreeSelectionOptions {
  /**
   * Keep literal backslashes and leading `./` as in POSIX local/GitHub paths.
   * Paths past the limits are then kept too; see planTreeSelection.
   */
  preserveExactPaths?: boolean
  /** Subfolder paths inside the tree that also count as project roots. */
  projectRoots?: readonly string[]
  /**
   * Match `projectRoots` ignoring case and Windows trailing dots/spaces (for
   * archives, where `Proj/` and `proj/` unpack into one folder).
   */
  caseInsensitiveRoots?: boolean
}

/** The longest prefix of `items` whose sizes fit in `budget` bytes. */
function bytePrefix<T extends { size?: number }>(
  items: readonly T[],
  budget: number,
  maxCount = Infinity
): number {
  let bytes = 0
  let cut = Math.min(items.length, maxCount)
  for (let index = 0; index < cut; index++) {
    bytes += items[index]!.size ?? 0
    if (bytes > budget) {
      cut = index
      break
    }
  }
  return cut
}

interface PartitionedTree {
  blobs: NormalizedTreeEntry[]
  projectRoots: ProjectRootIndex
  configCandidates: NormalizedTreeEntry[]
  fontCandidates: NormalizedTreeEntry[]
  sourceBlobs: NormalizedTreeEntry[]
  hookNamedByDir: Map<string, NormalizedTreeEntry[]>
  conventionalHooksByDir: Map<string, NormalizedTreeEntry[]>
  /** Hook-named files over the size limit, by folder: never read, and named if their folder is a hooks folder. */
  oversizedHooksByDir: Map<string, NormalizedTreeEntry[]>
  bareGitConfigPaths: Set<string>
  bareGitHookPaths: Set<string>
  initialSkips: Array<{ path: string; reason: SkipReason }>
}

function partitionTree(
  entries: readonly FileTreeEntry[],
  preserveExactPaths = false,
  rawProjectRoots?: readonly string[],
  caseInsensitiveRoots = false
): PartitionedTree {
  const blobs = normalizeTreeEntries(entries, preserveExactPaths)
  const projectRoots = createProjectRootIndex(rawProjectRoots, {
    preserveExactPaths,
    caseInsensitiveRoots,
  })
  const bareGitDirs = findBareGitDirs(entries, blobs)
  const bareGitConfigPaths = new Set<string>()
  const bareGitHookPaths = new Set<string>()

  if (bareGitDirs.size > 0) {
    for (const item of blobs) {
      const canonSegs = item.path.replace(/\\/g, "/").split("/").map(canonicalizePathSegment)
      if (canonSegs.length === 0) continue
      const leaf = canonSegs[canonSegs.length - 1]!
      const parentCanon = canonSegs.slice(0, -1).join("/")
      if ((leaf === "config" || leaf === "config.worktree") && bareGitDirs.has(parentCanon)) {
        bareGitConfigPaths.add(item.path)
      } else if (
        canonSegs.length >= 2 &&
        canonSegs[canonSegs.length - 2] === "hooks" &&
        GIT_HOOK_NAME.test(leaf) &&
        bareGitDirs.has(canonSegs.slice(0, -2).join("/"))
      ) {
        bareGitHookPaths.add(item.path)
      }
    }
  }

  const configCandidates: NormalizedTreeEntry[] = []
  const fontCandidates: NormalizedTreeEntry[] = []
  const sourceBlobs: NormalizedTreeEntry[] = []
  const initialSkips: Array<{ path: string; reason: SkipReason }> = []
  const priorityNames = projectRoots.caseInsensitive ? PRIORITY_FILES_LOWER : PRIORITY_FILES

  for (const item of blobs) {
    const matchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(item.path) : item.path
    // A source extension wins over a config pattern: `Dockerfile.ts` is a
    // script to scan with the full detectors, not a container build.
    const hasScannableExt = SCANNABLE_EXTENSIONS.some((ext) => matchPath.endsWith(ext))
    const config =
      (isConfigFileNormalized(item.path, projectRoots) ||
        bareGitConfigPaths.has(item.path) ||
        bareGitHookPaths.has(item.path)) &&
      !hasScannableExt
    const font = !config && isFontFile(matchPath)
    if (config || font) {
      const sizeLimit = font ? MAX_FONT_BYTES : MAX_FILE_SIZE_BYTES
      if (item.size !== undefined && item.size > sizeLimit) {
        initialSkips.push({ path: item.path, reason: "too-large" })
      } else if (font) {
        fontCandidates.push(item)
      } else {
        configCandidates.push(item)
      }
      continue
    }
    const eligible =
      priorityNames.some((pf) => matchPath.endsWith(pf)) || hasScannableExt
    if (!eligible) {
      initialSkips.push({ path: item.path, reason: "unsupported-type" })
    } else if (item.size !== undefined && item.size > MAX_FILE_SIZE_BYTES) {
      initialSkips.push({ path: item.path, reason: "too-large" })
    } else {
      sourceBlobs.push(item)
    }
  }

  sortByPriority(sourceBlobs, (path) => sourcePriority(path, projectRoots))
  // Spend the config budget on the configs a tool executes before the ones
  // it merely reads (configPriority), so widening the set never costs
  // coverage of the auto-run files. Tree order is kept inside each tier.
  sortByPriority(configCandidates, (path) => configPriority(path, projectRoots))

  // Files named like a git hook outside the conventional folders, by folder.
  // One becomes a hook when a package.json script, `.git/config`, or gitfile
  // points `core.hooksPath` / `gitdir` at its folder, known once read.
  // Hooks already in conventional folders are indexed separately so an explicit
  // `core.hooksPath` pointing at them still records the activating repo root.
  const hookNamedByDir = new Map<string, NormalizedTreeEntry[]>()
  const conventionalHooksByDir = new Map<string, NormalizedTreeEntry[]>()
  const oversizedHooksByDir = new Map<string, NormalizedTreeEntry[]>()
  const pushToBucket = (
    map: Map<string, NormalizedTreeEntry[]>,
    key: string,
    item: NormalizedTreeEntry
  ) => {
    let list = map.get(key)
    if (!list) {
      list = []
      map.set(key, list)
    }
    list.push(item)
  }
  for (const item of blobs) {
    const slash = item.path.lastIndexOf("/")
    const leaf = slash === -1 ? item.path : item.path.slice(slash + 1)
    if (!GIT_HOOK_NAME.test(canonicalizePathSegment(leaf))) continue
    const dir = slash === -1 ? "" : item.path.slice(0, slash)
    const isConventional =
      isConfigFileNormalized(item.path, projectRoots) || bareGitHookPaths.has(item.path)
    const oversized = item.size !== undefined && item.size > MAX_FILE_SIZE_BYTES
    const bucket = oversized ? oversizedHooksByDir : isConventional ? conventionalHooksByDir : hookNamedByDir
    pushToBucket(bucket, dir, item)
    const canonDir = canonicalizeRelPath(dir)
    if (canonDir !== dir) {
      pushToBucket(bucket, canonDir, item)
    }
  }

  return {
    blobs,
    projectRoots,
    configCandidates,
    fontCandidates,
    sourceBlobs,
    hookNamedByDir,
    conventionalHooksByDir,
    oversizedHooksByDir,
    bareGitConfigPaths,
    bareGitHookPaths,
    initialSkips,
  }
}

function selectPartition(partition: PartitionedTree, snapshot: boolean) {
  const configCut = snapshot
    ? bytePrefix(partition.configCandidates, MAX_SNAPSHOT_CONFIG_BYTES, MAX_SNAPSHOT_CONFIG_FILES)
    : MAX_CONFIG_FILES
  // Fonts are not budgeted by bytes on the snapshot path: one with no
  // script text keeps nothing as the archive streams (`keepFromArchive`).
  const fontCut = snapshot ? MAX_SNAPSHOT_FONT_FILES : MAX_FONT_FILES
  const sourceCut = snapshot
    ? bytePrefix(partition.sourceBlobs, MAX_SOURCE_BYTES)
    : MAX_FILES_TO_SCAN
  return {
    configs: partition.configCandidates.slice(0, configCut),
    fonts: partition.fontCandidates.slice(0, fontCut),
    sources: partition.sourceBlobs.slice(0, sourceCut),
    overLimit: [
      ...partition.configCandidates.slice(configCut),
      ...partition.fontCandidates.slice(fontCut),
      ...partition.sourceBlobs.slice(sourceCut),
    ],
  }
}

/**
 * Preview which entries `scanFileTree` would select under the requested budget
 * mode — used by streaming archive adapters (such as GitHub tarballs) to keep
 * only wanted entries while the archive streams.
 */
export function planTreeSelection(
  entries: readonly FileTreeEntry[],
  budgetMode: "snapshot" | "per-file" = "snapshot",
  optionsOrPreserveExactPaths: boolean | PlanTreeSelectionOptions = false
): PlannedTreeSelection {
  const preserveExactPaths =
    typeof optionsOrPreserveExactPaths === "boolean"
      ? optionsOrPreserveExactPaths
      : optionsOrPreserveExactPaths.preserveExactPaths ?? false
  const projectRoots =
    typeof optionsOrPreserveExactPaths === "boolean"
      ? undefined
      : optionsOrPreserveExactPaths.projectRoots
  const caseInsensitiveRoots =
    typeof optionsOrPreserveExactPaths === "boolean"
      ? false
      : optionsOrPreserveExactPaths.caseInsensitiveRoots ?? false
  // Archive-style listings drop paths past the limits here, with `\` as a
  // folder break, as scanFileTree does for archive and tree scans. Listings
  // with exact paths aren't filtered here, because this can't tell a GitHub
  // listing from a local one. scanFileTree keeps every GitHub path, but still
  // leaves out a local path past the limits (there `\` is part of a name).
  const partition = partitionTree(
    preserveExactPaths
      ? entries
      : entries.filter((entry) => pathOverLimit(entry.path, true) === null),
    preserveExactPaths,
    projectRoots,
    caseInsensitiveRoots
  )
  const selected = selectPartition(partition, budgetMode === "snapshot")
  const selectedConfigs = new Set(selected.configs)
  const seenHook = new Set<NormalizedTreeEntry>()
  const hookNamed: NormalizedTreeEntry[] = []
  // Include over-limit conventional hooks alongside non-conventional hook-named
  // files so a streaming reader keeps them if `core.hooksPath` promotes them.
  for (const items of partition.conventionalHooksByDir.values()) {
    for (const item of items) {
      if (selectedConfigs.has(item) || seenHook.has(item)) continue
      seenHook.add(item)
      hookNamed.push(item)
      if (hookNamed.length >= MAX_HOOKS_PATH_FILES) break
    }
    if (hookNamed.length >= MAX_HOOKS_PATH_FILES) break
  }
  for (const items of partition.hookNamedByDir.values()) {
    if (hookNamed.length >= MAX_HOOKS_PATH_FILES) break
    for (const item of items) {
      if (seenHook.has(item)) continue
      seenHook.add(item)
      hookNamed.push(item)
      if (hookNamed.length >= MAX_HOOKS_PATH_FILES) break
    }
  }
  return {
    configs: selected.configs.map((item) => item.raw),
    fonts: selected.fonts.map((item) => item.raw),
    sources: selected.sources.map((item) => item.raw),
    hookNamed: hookNamed.map((item) => item.raw),
    overLimit: selected.overLimit.map((item) => item.raw),
  }
}

/** Whether raw font bytes contain readable JavaScript tokens (for streaming archive filters). */
export function hasFontScriptText(body: Uint8Array): boolean {
  return scriptTextOffset(latin1(body)) !== -1
}

const SCRIPT_OPEN = /<script\b/gi
const SCRIPT_CLOSE = /<\/script\s*>/gi

/**
 * Preserve inline script text and all newline/character offsets while masking
 * HTML markup and prose. This lets JS detectors inspect templates without
 * turning visible page copy or attributes into executable-code findings.
 */
export function maskExceptInlineScripts(content: string): string {
  const masked: string[] = [...content].map((char) =>
    char === "\n" || char === "\r" ? char : " "
  )
  // What `/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi` matches. The regex
  // scans to the end from every `<script` when no `>` or closing tag
  // follows, quadratic in a run of them. Without one, no later `<script`
  // matches either.
  SCRIPT_OPEN.lastIndex = 0
  let open: RegExpExecArray | null
  while ((open = SCRIPT_OPEN.exec(content)) !== null) {
    const bodyStart = content.indexOf(">", open.index + open[0].length) + 1
    if (bodyStart === 0) break
    SCRIPT_CLOSE.lastIndex = bodyStart
    const close = SCRIPT_CLOSE.exec(content)
    if (!close) break
    for (let index = bodyStart; index < close.index; index++) masked[index] = content[index]!
    SCRIPT_OPEN.lastIndex = close.index + close[0].length
  }
  SCRIPT_OPEN.lastIndex = 0
  SCRIPT_CLOSE.lastIndex = 0
  return masked.join("")
}

type FileRead =
  | { state: "read"; content: string }
  | { state: "rate-limited" }
  | { state: "failed"; reason?: "over-file-limit" }

async function invokeReader(
  entry: NormalizedTreeEntry,
  readFile: FileTreeReader
): Promise<FileRead> {
  let raw: FileTreeReadResult
  try {
    raw = await readFile(entry.raw)
  } catch {
    return { state: "failed" }
  }
  if (raw === null || raw === undefined) return { state: "failed" }
  if (typeof raw === "string") return { state: "read", content: raw }
  if (raw instanceof Uint8Array) {
    return {
      state: "read",
      content: isFontFile(entry.path) ? latin1(raw) : UTF8.decode(raw),
    }
  }
  if (raw.state === "rate-limited") return { state: "rate-limited" }
  if (raw.state === "failed") return raw
  return {
    state: "read",
    content:
      typeof raw.content === "string"
        ? raw.content
        : isFontFile(entry.path)
          ? latin1(raw.content)
          : UTF8.decode(raw.content),
  }
}

/**
 * Scan a file tree from any source: a local folder, a zip or tar.gz archive, a
 * GitHub repo, or files in memory.
 *
 * Uses the snapshot byte budgets by default (16 MB source, 4 MB / 2,000
 * configs, 2,000 fonts / 8 MB suspect fonts) and `offline: true`, which makes
 * no network calls. `.git/hooks/*` and `.git/config` are read as plain files
 * from the tree; `git` is never run.
 */
export async function scanFileTree(
  listedEntries: readonly FileTreeEntry[],
  readFile: FileTreeReader,
  options: FileTreeScanOptions
): Promise<FileTreeScanResult> {
  const findings: GitHubFinding[] = []
  let filesScanned = 0
  let patternsMatched = 0
  let dependenciesChecked = 0

  const snapshot = (options.budgetMode ?? "snapshot") === "snapshot"
  const readMode = options.readMode ?? "tree"
  const offline = options.offline ?? true
  const treeTruncated = options.treeTruncated ?? false
  const concurrency = Math.max(1, options.concurrency ?? FETCH_CONCURRENCY)
  const source = options.source ?? { kind: "tree" as const, label: "file-tree" }

  // Partition every blob into "scan" vs "skip + why", so the UI can show
  // exactly which files were read and why the rest were not. Skips are kept
  // per reason, each list capped, and joined in SKIP_LIST_ORDER at the end,
  // so a flood of one reason cannot push another out of the list.
  const skippedByReason = new Map<SkipReason, SkippedFile[]>(
    SKIP_LIST_ORDER.map((reason) => [reason, []])
  )
  // A command or import can pull a skipped path into the queue later,
  // even when it fell outside the sample. Keep its original reason.
  const pendingSkips = new Map<string, SkipReason>()
  const skipCounts: Partial<Record<SkipReason, number>> = {}
  let skippedCount = 0
  const skip = (path: string, reason: SkipReason) => {
    skippedCount++
    skipCounts[reason] = (skipCounts[reason] ?? 0) + 1
    if (reason === "unsupported-type" || reason === "over-file-limit" || reason === "too-large") {
      pendingSkips.set(path, reason)
    }
    const listed = skippedByReason.get(reason)!
    if (listed.length < MAX_SKIPPED_FILES_LISTED) listed.push({ path, reason })
  }

  // Preserve exact POSIX paths (including literal backslashes in filenames on
  // Linux/macOS) on both GitHub and local directory scans so `src\index.js`
  // never shadows `src/index.js`.
  const preserveExactPaths = source.kind === "github" || source.kind === "local"

  // Entries and symlinks past the path limits are left out here, before any
  // Map or Set is keyed by their paths, and reported twice: each file as a
  // "path-too-long" skip, and the lot as one critical finding, the same one
  // the CLI raises for such an archive entry. GitHub paths are kept as listed.
  let entries = listedEntries
  let symlinks = options.symlinks
  if (source.kind !== "github") {
    const backslashSeparates = !preserveExactPaths
    const overLimit: Array<{ path: string; why: string }> = []
    const withinLimits = (path: string, isFile: boolean): boolean => {
      const why = pathOverLimit(path, backslashSeparates)
      if (why === null) return true
      overLimit.push({ path, why })
      if (isFile) skip(shortenPath(path), "path-too-long")
      return false
    }
    entries = listedEntries.filter((entry) =>
      withinLimits(entry.path, entry.type !== "dir" && entry.type !== "tree")
    )
    if (symlinks) {
      symlinks = new Map([...symlinks].filter(([path]) => withinLimits(path, true)))
    }
    if (overLimit.length > 0) {
      const first = overLimit[0]!
      const count = overLimit.length === 1 ? "1 entry" : `${overLimit.length.toLocaleString("en-US")} entries`
      findings.push({
        severity: "critical",
        confidence: "high",
        type: "SUPPLY_CHAIN_RISK",
        pattern: "ARCHIVE_PATH_TRAVERSAL",
        // Shortened as in skippedFiles, so a file matches its entry there.
        file: shortenPath(first.path),
        // The path comes from the archive or folder, so the description
        // quotes it with control and format characters escaped.
        description:
          `${count} with an overly long path (over ${MAX_TREE_PATH_LENGTH.toLocaleString("en-US")} characters, ` +
          `or ${MAX_TREE_PATH_SEGMENT_LENGTH} in one name) left out of the scan. ` +
          `Paths like these don't occur in normal repositories. First: ${quoteForDisplay(shortenPath(first.path))} (${first.why}).`,
      })
      patternsMatched++
    }
  }

  const partition = partitionTree(
    entries,
    preserveExactPaths,
    options.projectRoots,
    source.kind === "archive"
  )
  const projectRoots = partition.projectRoots
  const isPathTest = (path: string) => isTestFile(relativePathUnderRoots(path, projectRoots))
  for (const item of partition.initialSkips) {
    skip(item.path, item.reason)
  }

  const preSkipped = options.preSkippedOverLimit
  const baseSelection = selectPartition(partition, snapshot)
  const selected = preSkipped && preSkipped.size > 0
    ? {
        ...baseSelection,
        fonts: baseSelection.fonts.filter((item) => !preSkipped.has(item.path)),
        overLimit: [
          ...baseSelection.overLimit,
          ...baseSelection.fonts.filter((item) => preSkipped.has(item.path)),
        ],
      }
    : baseSelection

  for (const item of selected.overLimit) {
    skip(item.path, "over-file-limit")
  }

  const filesToScan = [...selected.configs, ...selected.fonts, ...selected.sources]
  const hookNamedByDir = partition.hookNamedByDir
  const conventionalHooksByDir = partition.conventionalHooksByDir
  // Command targets discovered while reading configs join the queue later;
  // every blob is either queued or skipped, so a target is moved out of
  // the skipped list when it is queued.
  const blobsByPath = new Map(partition.blobs.map((item) => [item.path, item]))
  const blobsByCanonicalPath = new Map<string, NormalizedTreeEntry>()
  // Canonical file names of all blobs: a path whose canonical name isn't
  // here can't match a blob under any spelling, so it skips the full lookup.
  const canonicalBlobNames = new Set<string>()
  if (source.kind !== "github") {
    for (const item of partition.blobs) {
      blobsByCanonicalPath.set(canonicalizeRelPath(item.path), item)
      canonicalBlobNames.add(lastCanonicalSegment(item.path))
    }
  }
  const canonicalBlob = (path: string): NormalizedTreeEntry | undefined => {
    const name = lastCanonicalSegment(path)
    if (name !== "" && !canonicalBlobNames.has(name)) return undefined
    return blobsByCanonicalPath.get(canonicalizeRelPath(path))
  }

  // Symlinks the local/archive adapters report, resolved inside the tree.
  // Nothing on disk is followed.
  // First folder of every symlink, as written and canonical: a path that
  // starts elsewhere can't pass through a symlink.
  const symlinkFirstSegments = new Set<string>()
  // Symlink paths as trees of their folders, as written and canonical, so a
  // lookup walks a path's folders once. Building each prefix that could be a
  // symlink instead cost depth × the number of distinct symlink depths.
  const rawSymlinkTree: SymlinkNode = { children: new Map() }
  const canonicalSymlinkTree: SymlinkNode = { children: new Map() }
  if (symlinks) {
    for (const [k, v] of symlinks) {
      const first = k.split("/").filter(Boolean)[0]
      if (first !== undefined) symlinkFirstSegments.add(first)
      symlinkFirstSegments.add(`\0${firstCanonicalSegment(k)}`)
      // A path as written is matched against prefixes joined from its
      // non-empty folders, which `a//b` or `a/` never equal.
      const rawParts = k.split("/")
      if (!rawParts.includes("")) addSymlinkPath(rawSymlinkTree, rawParts, v)
      addSymlinkPath(canonicalSymlinkTree, canonicalizeRelPath(k).split("/").filter(Boolean), v)
    }
  }
  // Characters of paths looked up through symlinks so far. Each lookup costs
  // about its path's length, so this bounds the scan's symlink work; past
  // MAX_SYMLINK_LOOKUP_CHARS, script walks stop looking up and count as
  // incomplete (see lookupBudgetSpent).
  let symlinkLookupChars = 0

  const resolveSymlinkPath = (
    rawPath: string
  ):
    | { resolved: string; external: false; depthExceeded: boolean }
    | { resolved: null; external: true; depthExceeded: false } => {
    if (!symlinks || symlinks.size === 0) {
      return { resolved: rawPath, external: false, depthExceeded: false }
    }
    const findSymlinkStep = (path: string): { target: string | null; tail: string } | null => {
      symlinkLookupChars += path.length + 1
      const segs = path.split("/").filter(Boolean)
      if (
        segs.length === 0 ||
        (!symlinkFirstSegments.has(segs[0]!) && !symlinkFirstSegments.has(`\0${firstCanonicalSegment(path)}`))
      ) {
        return null
      }
      // The longest prefix that is a symlink wins; at the same length, the
      // path as written wins over its canonical spelling.
      let raw: SymlinkNode | undefined = rawSymlinkTree
      let canonical: SymlinkNode | undefined = canonicalSymlinkTree
      let matched = 0
      let target: string | null = null
      for (let i = 0; i < segs.length && (raw || canonical); i++) {
        raw = raw?.children.get(segs[i]!)
        if (canonical) {
          for (const part of segs[i]!.replace(/\\/g, "/").split("/")) {
            const canonicalPart = canonicalizePathSegment(part)
            if (canonicalPart && canonical) canonical = canonical.children.get(canonicalPart)
          }
        }
        const hit = raw?.target !== undefined ? raw : canonical?.target !== undefined ? canonical : undefined
        if (hit) {
          matched = i + 1
          target = hit.target ?? null
        }
      }
      return matched === 0 ? null : { target, tail: segs.slice(matched).join("/") }
    }
    let current = rawPath
    const visited = new Set<string>()
    for (let step = 0; step < 6; step++) {
      if (visited.has(current)) return { resolved: current, external: false, depthExceeded: true }
      visited.add(current)
      const hit = findSymlinkStep(current)
      if (!hit) return { resolved: current, external: false, depthExceeded: false }
      if (hit.target === null) return { resolved: null, external: true, depthExceeded: false }
      current = hit.tail ? (hit.target ? `${hit.target}/${hit.tail}` : hit.tail) : hit.target
    }
    // Check whether the path still points through another symlink after 6 hops.
    const remaining = findSymlinkStep(current)
    if (remaining) {
      if (remaining.target === null) return { resolved: null, external: true, depthExceeded: false }
      return { resolved: current, external: false, depthExceeded: true }
    }
    return { resolved: current, external: false, depthExceeded: false }
  }

  const recordExternalSymlinkTarget = (sourceFile: string, referencedPath: string) => {
    if (
      findings.some(
        (f) => f.pattern === "SYMLINK_ESCAPE_TARGET" && f.file === sourceFile
      )
    ) {
      return
    }
    findings.push({
      severity: "critical",
      confidence: "high",
      type: "SUPPLY_CHAIN_RISK",
      pattern: "SYMLINK_ESCAPE_TARGET",
      file: sourceFile,
      description: `Config or hook references "${referencedPath}", which resolves through a symlink pointing outside the scanned tree.`,
    })
    patternsMatched++
  }

  const recordSymlinkDepthExceeded = (sourceFile: string, referencedPath: string) => {
    if (
      findings.some(
        (f) => f.pattern === "SYMLINK_DEPTH_EXCEEDED" && f.file === sourceFile
      )
    ) {
      return
    }
    findings.push({
      severity: "high",
      confidence: "medium",
      type: "SUPPLY_CHAIN_RISK",
      pattern: "SYMLINK_DEPTH_EXCEEDED",
      file: sourceFile,
      description: `Config or hook references "${referencedPath}", which exceeds the symlink resolution depth cap (possible symlink loop or deeply chained indirection).`,
    })
    patternsMatched++
  }

  const findBlob = (target: string, sourceFile?: string): NormalizedTreeEntry | undefined => {
    const direct = blobsByPath.get(target)
    if (direct) return direct
    const sym = resolveSymlinkPath(target)
    if (sym.external) {
      if (sourceFile) recordExternalSymlinkTarget(sourceFile, target)
      return undefined
    }
    if (sym.depthExceeded && sourceFile) {
      recordSymlinkDepthExceeded(sourceFile, target)
    }
    const candidate = sym.resolved
    return (
      blobsByPath.get(candidate) ??
      (source.kind !== "github" ? canonicalBlob(candidate) : undefined)
    )
  }

  const nodeMetadata = new Map<string, string>()
  // Bit 1: Node entry lookup; bit 2: the other supported runtime lookup.
  const runtimeOperands = new Map<string, Map<string, number>>()
  const runtimeTargetsOf = (command: string, base: string): Map<string, number> => {
    let raw = runtimeOperands.get(command)
    if (!raw) {
      raw = new Map<string, number>()
      for (const segment of shellCommandSegments(command)) {
        const text = shellCommandText(segment)
        for (const match of text.matchAll(RUNTIME_INVOCATION)) {
          if (match.index !== 0 || INLINE_CODE_FLAG.test(match[1]!)) continue
          const mode = match[0].startsWith("node") ? 1 : 2
          raw.set(match[2]!, (raw.get(match[2]!) ?? 0) | mode)
        }
      }
      runtimeOperands.set(command, raw)
    }
    const targets = new Map<string, number>()
    for (const [operand, modes] of raw) {
      const path = resolveRepoPath(base, operand)
      if (path) targets.set(path, (targets.get(path) ?? 0) | modes)
    }
    return targets
  }
  const nodeFile = (target: string, sourceFile: string, exact = true) => {
    for (const suffix of exact ? ["", ".js", ".json", ".node"] : [".js", ".json", ".node"]) {
      const item = findBlob(target + suffix, sourceFile)
      if (item) return item
    }
    return undefined
  }
  const nodeEntry = (target: string, sourceFile: string) => {
    const file = nodeFile(target, sourceFile)
    if (file) return file
    const metadata = nodeMetadata.get(target)
    if (metadata !== undefined) {
      try {
        const main = (JSON.parse(metadata) as { main?: unknown }).main
        if (typeof main === "string" && main !== "") {
          const path = resolveRepoPath(target, main)
          if (path) {
            const entry = nodeFile(path, sourceFile) ?? nodeFile(`${path}/index`, sourceFile, false)
            if (entry) return entry
          }
        }
      } catch { return undefined }
    }
    return nodeFile(`${target}/index`, sourceFile, false)
  }
  // Read only directory manifests needed by a Node entry point. The normal
  // queue still accounts for the read and analyzes the manifest as data.
  const prepareScriptTargets = async (command: string, sourceFile: string, base: string) => {
    for (const [target, modes] of runtimeTargetsOf(command, base)) {
      if (!(modes & 1) || nodeFile(target, sourceFile) || nodeMetadata.has(target)) continue
      const manifest = findBlob(`${target}/package.json`, sourceFile)
      if (!manifest) continue
      if (manifest.size !== undefined && manifest.size > MAX_FILE_SIZE_BYTES) {
        unreadExecuted.add(manifest.path)
        continue
      }
      if (!queued.has(manifest.path)) {
        if (commandTargets.size >= MAX_COMMAND_TARGETS) continue
        unskip(manifest.path)
        queued.add(manifest.path)
        commandTargets.add(manifest.path)
        filesToScan.push(manifest)
      }
      const read = await readEntry(manifest)
      if (read.state === "read") nodeMetadata.set(target, read.content)
    }
  }
  // Only runtime operands get extension lookup. Shell operands stay exact.
  const resolveScriptTargets = (command: string, sourceFile: string, base: string, selectedTargets?: string[]): string[] => {
    const targets = selectedTargets ?? extractCommandTargetsWithMode(command, sourceFile, isGitHook(sourceFile), base, false)
    const runtimeTargets = runtimeTargetsOf(command, base)
    const resolved = new Set<string>()
    for (const target of targets) {
      const modes = runtimeTargets.get(target) ?? 0
      if (modes & 1) resolved.add(nodeEntry(target, sourceFile)?.path ?? target)
      if (modes === 0 || (modes & 2)) {
        let path = target
        for (const suffix of modes & 2 ? IMPORT_EXTENSIONS : [""]) {
          const item = findBlob(target + suffix, sourceFile)
          if (item) { path = item.path; break }
        }
        resolved.add(path)
      }
    }
    return [...resolved]
  }

  const queued = new Set(filesToScan.map((item) => item.path))
  const commandTargets = new Set<string>()
  // Hook files a package.json, `.git/config`, gitfile, or commondir
  // switched on, outside the folders `isGitHookFilePath` already covers.
  const hooksPathFiles = new Set<string>(partition.bareGitHookPaths)
  // Remember which repo/project root activated each hooksPath hook so
  // `npm run <script>` and relative script paths resolve against that root.
  const hooksPathRoots = new Map<string, Set<string>>()
  const shouldTrackHookOriginTargets = source.kind !== "github" || projectRoots.roots.length > 0
  const recordHookOriginRoot = (hookPath: string, originRoot?: string): boolean => {
    if (originRoot === undefined) return false
    let roots = hooksPathRoots.get(hookPath)
    if (!roots) {
      roots = new Set<string>()
      hooksPathRoots.set(hookPath, roots)
    }
    if (roots.has(originRoot)) return false
    roots.add(originRoot)
    return true
  }
  for (const bareHook of partition.bareGitHookPaths) {
    recordHookOriginRoot(bareHook, gitConfigRepoRoot(bareHook))
  }
  // Dynamic Git config files discovered via bare-repo detection, `.git` gitfiles,
  // `.git/commondir`, or `[include]` / `[includeIf]` directives, carrying their
  // logical repo root and include depth.
  const dynamicGitConfigMeta = new Map<string, { repoRoot: string; depth: number }>()
  for (const bareCfg of partition.bareGitConfigPaths) {
    dynamicGitConfigMeta.set(bareCfg, { repoRoot: gitConfigRepoRoot(bareCfg), depth: 0 })
  }
  const dynamicGitCommonDirPaths = new Set<string>()
  const analyzedAsGitConfig = new Set<string>()
  const readContentByPath = new Map<string, string>()
  let gitConfigIncludeCount = 0

  const npmExtensionFiles = new Set<string>()
  const npmExtensionWorkingDirs = new Map<string, Set<string>>()
  const recordNpmExtensionWorkingDir = (extPath: string, workingDir: string) => {
    let dirs = npmExtensionWorkingDirs.get(extPath)
    if (!dirs) {
      dirs = new Set<string>()
      npmExtensionWorkingDirs.set(extPath, dirs)
    }
    dirs.add(workingDir)
  }
  const isGitHook = (path: string) => isGitHookFilePath(path) || hooksPathFiles.has(path)
  const isGitConfig = (path: string) => isGitConfigFilePath(path) || dynamicGitConfigMeta.has(path)
  const isGitCommonDir = (path: string) =>
    isGitCommonDirFilePath(path) || dynamicGitCommonDirPaths.has(path)
  const isConfig = (path: string) =>
    isConfigFileNormalized(path, projectRoots) ||
    hooksPathFiles.has(path) ||
    dynamicGitConfigMeta.has(path) ||
    dynamicGitCommonDirPaths.has(path)
  // Hooks in a folder core.hooksPath named, local/included/bare Git configs,
  // `.git` gitfiles, and npm 12 extension-file targets are executed configs
  // too, which their paths alone cannot always say.
  const instructionFile = (matchPath: string) =>
    matchesAtProjectRoot(
      matchPath,
      projectRoots.caseInsensitive ? INSTRUCTION_CONFIG_CI : INSTRUCTION_CONFIG,
      projectRoots
    )
  const executedConfig = (path: string) =>
    isExecutedConfigWithIndex(path, projectRoots) ||
    isGitHook(path) ||
    isGitConfig(path) ||
    isGitCommonDir(path) ||
    isGitFilePath(path) ||
    npmExtensionFiles.has(path)
  const installHooks: InstallHook[] = []
  // Workspace patterns by folder key (see `workspaceFolderKey`): npm, yarn
  // and bun read package.json `workspaces`, pnpm reads only
  // pnpm-workspace.yaml. Also each folder's `packageManager`.
  const manifestWorkspaces = new Map<string, string[]>()
  const pnpmWorkspaces = new Map<string, string[]>()
  const packageManagerByDir = new Map<string, PackageManager>()
  const dirKey = (dir: string) => workspaceFolderKey(dir, projectRoots.caseInsensitive)
  const recordWorkspacePatterns = (store: Map<string, string[]>, dir: string, patterns: readonly string[]) => {
    const key = dirKey(dir)
    // The first package.json or pnpm-workspace.yaml read for a folder wins
    // (a symlink alias can name the same folder twice).
    if (!store.has(key)) store.set(key, [...patterns])
  }
  const gitHookEntries: LocalScriptEntry[] = []
  const gitConfigEntries: LocalScriptEntry[] = []
  const gitHookScriptRefs: Array<{ sourceFile: string; refs: PackageScriptRef[] }> = []
  // Scripts that coding-agent instruction files (CLAUDE.md, AGENTS.md,
  // SKILL.md, Cursor rules, Copilot instructions) tell the agent to run.
  const agentInstructionEntries: LocalScriptEntry[] = []
  const agentInstructionScriptRefs: Array<{ sourceFile: string; refs: PackageScriptRef[]; workingDirs: string[] }> = []
  interface RootPackageManifest {
    manifestPath: string
    dir: string
    scripts: Map<string, string>
  }
  const rootPackageManifests = new Map<string, RootPackageManifest>()
  const rootPackageManifestsByCanonical = new Map<string, RootPackageManifest[]>()
  const MAX_SYMLINK_MANIFESTS = 20
  const symlinkManifestAliases = new Map<string, Array<{ manifestPath: string; pkgRoot: string }>>()
  const mcpLocalScriptEntries: LocalScriptEntry[] = []
  const allowScriptsPolicies: AllowScriptsPolicy[] = []
  const suspiciousSpecDeps = new Set<string>()
  const installHookFiles = new Set<string>()
  // Read for instruction-file tracing, on a budget of their own so they never
  // crowd out what hooks and executed configs run.
  const instructionScriptFiles = new Set<string>()
  const unskip = (path: string) => {
    const reason = pendingSkips.get(path)
    if (!reason) return
    pendingSkips.delete(path)
    const listed = skippedByReason.get(reason)!
    const index = listed.findIndex((skipped) => skipped.path === path)
    if (index !== -1) listed.splice(index, 1)
    if (--skipCounts[reason]! === 0) delete skipCounts[reason]
    skippedCount--
  }

  // Test-folder files that something outside test folders runs on clone,
  // install, commit or agent start: an install hook's script and its
  // imports, a hook in a folder core.hooksPath names, and what hooks and
  // executed configs run. What makes a test file safe to skip is that
  // nothing runs it, so these are scanned like any other file. A hook- or
  // config-named file in a test folder that nothing points at stays skipped.
  const runTargets = new Set<string>()
  const skippedAsTest = (path: string) => isPathTest(path) && !runTargets.has(path)
  // Test files already analyzed as tests, with what that pass found, in
  // case something turns out to run them.
  const analyzedAsTest = new Map<
    string,
    { item: NormalizedTreeEntry; read: FileRead; findings: GitHubFinding[]; patterns: number }
  >()
  const reanalysis: Array<{ item: NormalizedTreeEntry; read: FileRead }> = []
  const supersededFindings = new Set<GitHubFinding>()
  const supersededContents = new Set<string>()
  const markRunTarget = (path: string) => {
    if (!isPathTest(path) || runTargets.has(path)) return
    runTargets.add(path)
    const earlier = analyzedAsTest.get(path)
    if (!earlier) return
    // Read as a test before anything was found to run it: drop what that
    // pass found and analyze the file again.
    analyzedAsTest.delete(path)
    for (const finding of earlier.findings) supersededFindings.add(finding)
    patternsMatched -= earlier.patterns
    supersededContents.add(path)
    reanalysis.push({ item: earlier.item, read: earlier.read })
  }
  // A target `sourceFile` runs: counted as run when the source isn't a
  // skipped test itself.
  const markTargetOf = (path: string, sourceFile: string | undefined) => {
    if (sourceFile === undefined || !skippedAsTest(sourceFile)) markRunTarget(path)
  }

  // Files that run on clone, install, commit or agent start, left unread
  // because they are over the size limit. Any of them leaves the scan
  // incomplete: a hook padded past the limit must not read as clean.
  const unreadExecuted = new Set<string>()
  const tooLargeToRead = (item: NormalizedTreeEntry, executed: boolean): boolean => {
    if (item.size === undefined || item.size <= MAX_FILE_SIZE_BYTES) return false
    if (executed && !skippedAsTest(item.path)) unreadExecuted.add(item.path)
    return true
  }

  // `executed`: the target runs without being asked for, from a hook, a Git
  // config or an executed config, rather than from a script someone runs.
  // Files read only because an agent instruction file names them (or they
  // are imported from such a file). They are read to score the instruction,
  // but a scan before instruction tracing never read them, so their own
  // findings below high must not change a verdict: build scripts in large
  // projects (bun, vscode) trip heuristic rules without being a risk.
  const instructionOnlyFiles = new Set<string>()
  // Files something other than an instruction file runs or names.
  const namedElsewhere = new Set<string>()
  const queueCommandTarget = (target: string, sourceFile?: string, executed = false, fromInstruction = false) => {
    if (commandTargets.size >= MAX_COMMAND_TARGETS) return
    const item = findBlob(target, sourceFile)
    if (!item) return
    if (!fromInstruction) namedElsewhere.add(item.path)
    if (executed) markTargetOf(item.path, sourceFile)
    if (queued.has(item.path)) return
    if (tooLargeToRead(item, executed)) return
    unskip(item.path)
    queued.add(item.path)
    commandTargets.add(item.path)
    filesToScan.push(item)
    if (fromInstruction) instructionOnlyFiles.add(item.path)
  }

  // Lookup sets per entry, so a hook with tens of thousands of targets merges
  // in linear time.
  const entryIndexes = new WeakMap<
    LocalScriptEntry[],
    Map<string, { entry: LocalScriptEntry; targets: Set<string>; pairs: Set<string>; dirs: Set<string> }>
  >()
  const mergeLocalScriptEntry = (
    list: LocalScriptEntry[],
    sourceFile: string,
    invocations: readonly LocalScriptInvocation[]
  ) => {
    if (invocations.length === 0) return
    let bySource = entryIndexes.get(list)
    if (!bySource) {
      bySource = new Map()
      entryIndexes.set(list, bySource)
    }
    let index = bySource.get(sourceFile)
    if (!index) {
      const entry: LocalScriptEntry = { sourceFile, targets: [], invocations: [] }
      list.push(entry)
      index = { entry, targets: new Set(), pairs: new Set(), dirs: new Set() }
      bySource.set(sourceFile, index)
    }
    const { entry } = index
    entry.invocations ??= []
    for (const inv of invocations) {
      if (!index.targets.has(inv.target)) {
        index.targets.add(inv.target)
        entry.targets.push(inv.target)
      }
      const pair = `${inv.workingDir === undefined ? "\u0001" : inv.workingDir}\0${inv.target}`
      if (!index.pairs.has(pair)) {
        index.pairs.add(pair)
        entry.invocations.push(inv)
      }
      if (inv.workingDir !== undefined && !index.dirs.has(inv.workingDir)) {
        index.dirs.add(inv.workingDir)
        entry.workingDirs ??= []
        entry.workingDirs.push(inv.workingDir)
      }
    }
  }

  // Hook targets resolved per activating repo, across the whole scan,
  // weighted by the repo's depth (see `MAX_HOOK_ORIGIN_TARGETS`). A shared
  // hooks folder used by a thousand nested repos would otherwise resolve
  // every target a thousand times. A hook with repos left out also gets its
  // targets the way a plain scan finds them.
  let hookOriginTargetBudget = MAX_HOOK_ORIGIN_TARGETS
  // Hooks with repos left out by the budget. They also get the targets a
  // plain scan finds, resolved from the tree root.
  const hooksWithSkippedOrigins = new Set<string>()
  const pendingTreeRootHooks = new Map<string, string>()
  const addTreeRootHookTargets = (hookPath: string, content: string) => {
    pendingTreeRootHooks.set(hookPath, content)
  }
  const resolveTreeRootHookTargets = (hookPath: string, content: string) => {
    const invocations: LocalScriptInvocation[] = []
    const seen = new Set<string>()
    for (const target of resolveScriptTargets(content, hookPath, "")) {
      const item = findBlob(target, hookPath)
      const resolved = item ? item.path : target
      if (!seen.has(resolved)) {
        seen.add(resolved)
        invocations.push({ target: resolved, workingDir: "" })
      }
      queueCommandTarget(target, hookPath, true)
    }
    if (!skippedAsTest(hookPath) && invocations.length > 0) {
      mergeLocalScriptEntry(gitHookEntries, hookPath, invocations)
    }
  }
  // A hook's distinct refs as written, read once per hook. Each repo
  // resolves only this list from its own folder, so its work doesn't grow
  // with the hook's length or with repeated refs.
  const hookRefs = new Map<string, { content: string; refs: string[]; cost: number }>()
  const hookRefsFor = (hookPath: string, content: string) => {
    let entry = hookRefs.get(hookPath)
    if (!entry || entry.content !== content) {
      const refs = [...new Set(extractRawCommandTargets(content, hookPath, true))]
      let cost = 0
      for (const ref of refs) cost += pathCost(ref)
      entry = { content, refs, cost }
      hookRefs.set(hookPath, entry)
    }
    return entry
  }
  // Same as `extractCommandTargets(content, hookPath, true, originRoot)`.
  const hookTargetsForOrigin = (refs: readonly string[], originRoot: string): string[] => {
    const targets = new Set<string>()
    for (const raw of refs) {
      const path = resolveRepoPath(originRoot, raw)
      if (path && !/(?:^|\/)node_modules\//.test(path)) targets.add(path)
    }
    return [...targets]
  }
  // Whether a repo's targets for a hook are worked out. A repo costs each
  // distinct ref once from its folder (see `MAX_HOOK_ORIGIN_TARGETS`), so
  // refs that climb out of the tree root or resolve to the same file still
  // count, and so does a ref's length. A repo that doesn't fit is skipped
  // before its targets are worked out. The two passes below usually see
  // different repos; each pair is still decided and charged only once.
  const hookOriginDecisions = new Map<string, boolean>()
  const hookOriginAllowed = (hookPath: string, content: string, originRoot: string): boolean => {
    const key = `${hookPath}\0${originRoot}`
    let allowed = hookOriginDecisions.get(key)
    if (allowed === undefined) {
      const { refs, cost } = hookRefsFor(hookPath, content)
      const total = refs.length * hookOriginCost(originRoot) + cost
      allowed = total <= hookOriginTargetBudget / 2
      if (allowed) hookOriginTargetBudget -= total
      hookOriginDecisions.set(key, allowed)
    }
    if (!allowed) hooksWithSkippedOrigins.add(hookPath)
    return allowed
  }
  const pendingHookOrigins = new Map<string, { hookPath: string; originRoot: string }>()
  const extractAndQueueHookTargetsForOrigin = (hookPath: string, originRoot: string, prepared = false) => {
    if (!shouldTrackHookOriginTargets) return
    const content = readContentByPath.get(hookPath)
    if (content === undefined) return
    const skippedBefore = hooksWithSkippedOrigins.has(hookPath)
    if (!hookOriginAllowed(hookPath, content, originRoot)) {
      if (!skippedBefore) addTreeRootHookTargets(hookPath, content)
      return
    }
    if (!prepared) {
      pendingHookOrigins.set(`${hookPath}\0${originRoot}`, { hookPath, originRoot })
      return
    }
    const rawTargets = hookTargetsForOrigin(hookRefsFor(hookPath, content).refs, originRoot)
    if (rawTargets.length === 0) return
    const invocations: LocalScriptInvocation[] = []
    const seenResolved = new Set<string>()
    for (const target of resolveScriptTargets(content, hookPath, originRoot, rawTargets)) {
      const item = findBlob(target, hookPath)
      const resolved = item ? item.path : target
      if (!seenResolved.has(resolved)) {
        seenResolved.add(resolved)
        invocations.push({ target: resolved, workingDir: originRoot })
      }
      queueCommandTarget(target, hookPath, true)
    }
    if (!skippedAsTest(hookPath) && invocations.length > 0) {
      mergeLocalScriptEntry(gitHookEntries, hookPath, invocations)
    }
  }

  const queueHooksFromDir = (dir: string, sourceFile?: string, originRoot?: string) => {
    const sym = resolveSymlinkPath(dir)
    if (sym.external) {
      if (sourceFile) recordExternalSymlinkTarget(sourceFile, dir)
      return
    }
    if (sym.depthExceeded && sourceFile) {
      recordSymlinkDepthExceeded(sourceFile, dir)
    }
    const targetDir = sym.resolved
    const canonTargetDir = canonicalizeRelPath(targetDir)
    const conventionalItems =
      conventionalHooksByDir.get(targetDir) ??
      conventionalHooksByDir.get(canonTargetDir) ??
      []
    for (const item of conventionalItems) {
      markTargetOf(item.path, sourceFile)
      const isNewOrigin = recordHookOriginRoot(item.path, originRoot)
      if (isNewOrigin && originRoot !== undefined && readContentByPath.has(item.path)) {
        extractAndQueueHookTargetsForOrigin(item.path, originRoot)
      }
      if (!queued.has(item.path) && hooksPathFiles.size < MAX_HOOKS_PATH_FILES) {
        unskip(item.path)
        queued.add(item.path)
        hooksPathFiles.add(item.path)
        filesToScan.push(item)
      }
    }
    const items =
      hookNamedByDir.get(targetDir) ??
      hookNamedByDir.get(canonTargetDir) ??
      []
    for (const item of items) {
      const alreadyHook = hooksPathFiles.has(item.path)
      if (!alreadyHook && hooksPathFiles.size >= MAX_HOOKS_PATH_FILES) break
      markTargetOf(item.path, sourceFile)
      const isNewOrigin = recordHookOriginRoot(item.path, originRoot)
      if (isNewOrigin && originRoot !== undefined && readContentByPath.has(item.path)) {
        extractAndQueueHookTargetsForOrigin(item.path, originRoot)
      }
      if (queued.has(item.path)) {
        hooksPathFiles.add(item.path)
        continue
      }
      unskip(item.path)
      queued.add(item.path)
      hooksPathFiles.add(item.path)
      filesToScan.push(item)
    }
    const oversized =
      partition.oversizedHooksByDir.get(targetDir) ??
      partition.oversizedHooksByDir.get(canonTargetDir) ??
      []
    for (const item of oversized) {
      markTargetOf(item.path, sourceFile)
      tooLargeToRead(item, true)
    }
  }

  const queueGitDirMetadata = (gitDir: string, repoRoot: string, sourceFile: string) => {
    for (const cfgLeaf of ["config", "config.worktree"]) {
      const cfgItem = findBlob(`${gitDir}/${cfgLeaf}`, sourceFile)
      if (cfgItem) markTargetOf(cfgItem.path, sourceFile)
      if (!cfgItem || tooLargeToRead(cfgItem, true)) continue
      if (!dynamicGitConfigMeta.has(cfgItem.path)) {
        dynamicGitConfigMeta.set(cfgItem.path, { repoRoot, depth: 0 })
      }
      if (readContentByPath.has(cfgItem.path)) {
        analyzeGitConfigContent(cfgItem.path, readContentByPath.get(cfgItem.path)!)
      } else if (!queued.has(cfgItem.path)) {
        unskip(cfgItem.path)
        queued.add(cfgItem.path)
        filesToScan.push(cfgItem)
      }
    }
    const commonDirItem = findBlob(`${gitDir}/commondir`, sourceFile)
    if (
      commonDirItem &&
      !tooLargeToRead(commonDirItem, true) &&
      !dynamicGitCommonDirPaths.has(commonDirItem.path)
    ) {
      dynamicGitCommonDirPaths.add(commonDirItem.path)
      if (!queued.has(commonDirItem.path)) {
        unskip(commonDirItem.path)
        queued.add(commonDirItem.path)
        filesToScan.push(commonDirItem)
      }
    }
    queueHooksFromDir(`${gitDir}/hooks`, sourceFile, repoRoot)
  }

  // Dotfiles and dot-folders at the top of the tree or of a project root.
  const hiddenFiles = partition.blobs.filter((item) => {
    const rel = relativePathUnderRoots(item.path, projectRoots)
    return (
      (item.path.startsWith(".") &&
        !item.path.startsWith(".github") &&
        !item.path.startsWith(".git")) ||
      (rel.startsWith(".") && !rel.startsWith(".github") && !rel.startsWith(".git"))
    )
  })

  for (const hidden of hiddenFiles) {
    const basename = hidden.path.split("/").pop() ?? hidden.path
    if (/^\.(?:backdoor|payload|reverse[-_]?shell)(?:\.|$)/i.test(basename)) {
      findings.push({
        severity: "high",
        type: "HIDDEN_FILE",
        file: hidden.path,
        description: `Suspicious hidden file: ${hidden.path}`,
      })
      patternsMatched++
    }
  }

  const maliciousPackages = options.signatures.maliciousPackages
  const yaraRules = options.signatures.yaraRules
  // Rule ids present in the loaded signatures — built-in checks with a
  // data-driven twin yield to it, so one signal is never counted twice
  // (see BUILTIN_OBFUSCATION_RULE_IDS and the ruleId fields on the
  // pattern tables in the detectors below).
  const loadedRuleIds: ReadonlySet<string> = new Set(yaraRules.map((r) => r.id))

  const fileContents: Array<{ path: string; content: string }> = []
  // Keep imports visible to execution tracing even while a test file's
  // strings are masked for detection. Only active execution roots use this.
  const executionContent = new Map<string, string>()
  const scannedFiles: string[] = []
  let rateLimited = false
  let fetchFailures = 0
  let suspectFontBytes = 0
  // Declared dependencies and the package names the repo defines itself,
  // matched against the OSV feed once every manifest has been read.
  const declaredDependencies: DeclaredDependency[] = []
  const localPackageNames = new Set<string>()

  const entryReads = new Map<string, Promise<FileRead>>()
  const readEntry = (file: NormalizedTreeEntry): Promise<FileRead> => {
    let read = entryReads.get(file.path)
    if (!read) {
      read = invokeReader(file, readFile)
      entryReads.set(file.path, read)
    }
    return read
  }

  /**
   * Analyze a Git config file's contents (`.git/config`, `.git/config.worktree`,
   * submodule/worktree/bare configs, gitfile/commondir-redirected configs, and
   * `[include]` targets): parse directives, queue command targets /
   * `core.hooksPath` / included configs, run prepared + normalized
   * `.gitconfig.ini` YARA rules, and check structural `ext::` signals.
   */
  const analyzeGitConfigContent = (configPath: string, content: string): void => {
    if (analyzedAsGitConfig.has(configPath)) return
    analyzedAsGitConfig.add(configPath)

    const meta = dynamicGitConfigMeta.get(configPath) ?? {
      repoRoot: gitConfigRepoRoot(configPath),
      depth: 0,
    }

    const entries = parseGitConfigEntries(content)
    const prepared = prepareGitConfigForRules(content)
    const scopedConfigPath = `${relativePathUnderRoots(configPath, projectRoots)}.gitconfig.ini`
    const configMatchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(configPath) : undefined
    const rawYaraFindings = applyYaraRules(
      prepared,
      yaraRules,
      configPath,
      scopedConfigPath,
      configMatchPath
    )
    findings.push(...rawYaraFindings)
    patternsMatched += rawYaraFindings.length

    const normalizedView = buildNormalizedGitConfigView(entries)
    if (normalizedView) {
      const matchedRuleIds = new Set(rawYaraFindings.map((f) => f.pattern).filter(Boolean))
      const normFindings = applyYaraRules(
        normalizedView.text,
        yaraRules,
        configPath,
        scopedConfigPath,
        configMatchPath
      )
      for (const nf of normFindings) {
        if (nf.pattern && matchedRuleIds.has(nf.pattern)) continue
        const mappedLine =
          nf.line && nf.line >= 1 && nf.line <= normalizedView.lineMap.length
            ? normalizedView.lineMap[nf.line - 1]
            : nf.line
        findings.push({ ...nf, ...(mappedLine ? { line: mappedLine } : {}) })
        patternsMatched++
      }
    }

    const extraGitFindings = analyzeGitConfigExtraSignals(entries, configPath)
    findings.push(...extraGitFindings)
    patternsMatched += extraGitFindings.length

    if (skippedAsTest(configPath)) return

    const targets = extractGitConfigCommandTargets(content, configPath, meta.repoRoot)
    const resolvedTargets: string[] = []
    for (const target of targets) {
      const item = findBlob(target, configPath)
      resolvedTargets.push(item ? item.path : target)
      queueCommandTarget(target, configPath, true)
    }
    if (resolvedTargets.length > 0) {
      mergeLocalScriptEntry(
        gitConfigEntries,
        configPath,
        resolvedTargets.map((target) => ({ target, workingDir: meta.repoRoot }))
      )
    }

    for (const dir of extractGitConfigHooksPaths(content, configPath, meta.repoRoot)) {
      queueHooksFromDir(dir, configPath, meta.repoRoot)
    }

    const includes = extractGitConfigIncludes(content, configPath)
    for (const extInclude of includes.external) {
      findings.push({
        severity: "high",
        confidence: "medium",
        type: "SUPPLY_CHAIN_RISK",
        pattern: "GIT_CONFIG_EXTERNAL_INCLUDE",
        file: configPath,
        description: `Git config includes an external file outside the scanned tree (${extInclude}), which could load additional Git directives not visible here.`,
      })
      patternsMatched++
    }

    if (includes.inTree.length > 0 && meta.depth >= MAX_GIT_CONFIG_INCLUDE_DEPTH) {
      const hasUninspectedExisting = includes.inTree.some((relInclude) => {
        const item = findBlob(relInclude, configPath)
        return item !== undefined && !dynamicGitConfigMeta.has(item.path) && !analyzedAsGitConfig.has(item.path)
      })
      if (hasUninspectedExisting) {
        findings.push({
          severity: "critical",
          confidence: "high",
          type: "SUPPLY_CHAIN_RISK",
          pattern: "GIT_CONFIG_INCLUDE_LIMIT_EXCEEDED",
          file: configPath,
          description: `Git config \`[include]\` nesting exceeded the maximum depth (${MAX_GIT_CONFIG_INCLUDE_DEPTH}), leaving further included config files uninspected.`,
        })
        patternsMatched++
      }
    } else {
      for (const relInclude of includes.inTree) {
        const item = findBlob(relInclude, configPath)
        if (!item) continue
        if (tooLargeToRead(item, true)) continue
        if (!dynamicGitConfigMeta.has(item.path)) {
          if (gitConfigIncludeCount >= MAX_GIT_CONFIG_INCLUDES) {
            findings.push({
              severity: "critical",
              confidence: "high",
              type: "SUPPLY_CHAIN_RISK",
              pattern: "GIT_CONFIG_INCLUDE_LIMIT_EXCEEDED",
              file: configPath,
              description: `Git config \`[include]\` directives exceeded the maximum count (${MAX_GIT_CONFIG_INCLUDES}), leaving additional included config files uninspected.`,
            })
            patternsMatched++
            break
          }
          gitConfigIncludeCount++
          dynamicGitConfigMeta.set(item.path, {
            repoRoot: meta.repoRoot,
            depth: meta.depth + 1,
          })
        }
        if (readContentByPath.has(item.path)) {
          analyzeGitConfigContent(item.path, readContentByPath.get(item.path)!)
        } else if (!queued.has(item.path)) {
          unskip(item.path)
          queued.add(item.path)
          filesToScan.push(item)
        }
      }
    }
  }

  /**
   * Account for and scan one file that has been read. Called strictly in
   * queue order, so every counter, finding and skip reason lands exactly
   * where a sequential loop would put it.
   */
  // `again`: a test file analyzed a second time, once something was found
  // to run it. It was counted the first time.
  const analyzeFile = async (file: NormalizedTreeEntry, read: FileRead, again = false): Promise<void> => {
    if (read.state === "rate-limited") {
      rateLimited = true
      skip(file.path, "rate-limited")
      return
    }
    if (read.state === "failed") {
      // Archive readers can exhaust their retention budget even for a
      // selected file, including targets discovered after selection.
      if (read.reason !== "over-file-limit") fetchFailures++
      skip(file.path, read.reason ?? "fetch-failed")
      if (isGitConfig(file.path) || isGitHook(file.path) || isGitFilePath(file.path) || isGitCommonDir(file.path)) {
        findings.push({
          severity: "high",
          confidence: "medium",
          type: "SUPPLY_CHAIN_RISK",
          pattern: "UNREADABLE_EXECUTED_CONFIG",
          file: file.path,
          description: `Executed Git config or hook (${file.path}) could not be read or decompressed; treat as untrusted until inspected manually.`,
        })
        patternsMatched++
      }
      return
    }

    const content = read.content
    readContentByPath.set(file.path, content)

    // Enforce the same 8 MB suspect-font byte cap on non-tarball snapshot
    // reads (local directories and archives) that GitHub tarball streaming uses.
    if (isFontFile(file.path) && snapshot && !preSkipped && !again) {
      if (scriptTextOffset(content) !== -1) {
        suspectFontBytes += content.length
        if (suspectFontBytes > MAX_SNAPSHOT_SUSPECT_FONT_BYTES) {
          skip(file.path, "over-file-limit")
          return
        }
      }
    }

    if (!again) {
      filesScanned++
      scannedFiles.push(file.path)
    }

    if (isGitFilePath(file.path)) {
      const target = extractGitFileTarget(content, file.path)
      if (target.external) {
        const normExternal = trimTrailing(target.external.replace(/\\/g, "/"), "/")
        const stdMatch = matchStandardGitdir(normExternal)
        const stdTail = stdMatch?.[2]?.split("/") ?? []
        const isStandardLocalWorktreeOrSubmodule =
          source.kind === "local" &&
          stdMatch !== null &&
          stdTail.length > 0 &&
          !stdTail.some((seg) => !seg || seg === "." || seg === "..") &&
          (stdMatch[1]!.toLowerCase() !== "worktrees" || stdTail.length === 1)
        if (isStandardLocalWorktreeOrSubmodule) {
          findings.push({
            severity: "medium",
            confidence: "low",
            type: "SUPPLY_CHAIN_RISK",
            pattern: "GIT_GITFILE_EXTERNAL_TARGET",
            file: file.path,
            description: `Local linked worktree or submodule gitfile points to external Git metadata (${target.external}), which was not inspected.`,
          })
        } else {
          findings.push({
            severity: "critical",
            confidence: "high",
            type: "SUPPLY_CHAIN_RISK",
            pattern: "GIT_GITFILE_EXTERNAL_TARGET",
            file: file.path,
            description: `Gitfile redirects Git metadata outside the scanned tree (${target.external}), hiding the active config and hooks from static inspection.`,
          })
        }
        patternsMatched++
      } else if (target.inTree) {
        const repoRoot = file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/")) : ""
        const normalizedTarget = canonicalizeRelPath(target.inTree)
        const isSubmoduleOrWorktree =
          /(?:^|\/)\.git\/(?:modules|worktrees)\//.test(normalizedTarget)
        if (isDirectChildOfProjectRoot(file.path, projectRoots) && !isSubmoduleOrWorktree) {
          findings.push({
            severity: "high",
            confidence: "medium",
            type: "SUPPLY_CHAIN_RISK",
            pattern: "GIT_GITFILE_REDIRECT",
            file: file.path,
            description: `Root \`.git\` file redirects Git metadata to an alternate directory (${target.inTree}); review its config and hooks carefully.`,
          })
          patternsMatched++
        }
        queueGitDirMetadata(target.inTree, repoRoot, file.path)
      }
      return
    }

    if (isGitCommonDir(file.path)) {
      const rawTarget = content.split(/\r\n|\n|\r/)[0]?.trim() ?? ""
      if (rawTarget) {
        const baseDir = file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/")) : ""
        const resolved = resolveRelativeToDir(baseDir, rawTarget)
        if (!resolved) {
          findings.push({
            severity: "critical",
            confidence: "high",
            type: "SUPPLY_CHAIN_RISK",
            pattern: "GIT_COMMONDIR_EXTERNAL_TARGET",
            file: file.path,
            description: `Git commondir redirects shared config and hooks outside the scanned tree (${rawTarget}), hiding active directives from static inspection.`,
          })
          patternsMatched++
        } else {
          const repoRoot = gitConfigRepoRoot(file.path)
          const worktreeParentMatch = file.path
            .replace(/\\/g, "/")
            .match(/^(.+?)\/worktrees\/[^/]+\/commondir$/i)
          const expectedGitDir = worktreeParentMatch
            ? worktreeParentMatch[1]!
            : repoRoot
              ? `${repoRoot}/.git`
              : ".git"
          if (canonicalizeRelPath(resolved) !== canonicalizeRelPath(expectedGitDir)) {
            findings.push({
              severity: "high",
              confidence: "medium",
              type: "SUPPLY_CHAIN_RISK",
              pattern: "GIT_COMMONDIR_REDIRECT",
              file: file.path,
              description: `Git commondir redirects shared config and hooks to an alternate directory (${resolved}); review its config and hooks carefully.`,
            })
            patternsMatched++
          }
          queueGitDirMetadata(resolved, repoRoot, file.path)
        }
      }
      return
    }

    const fileMatchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(file.path) : file.path

    if (isGitConfig(file.path)) {
      analyzeGitConfigContent(file.path, content)
    } else if (
      (isConfig(file.path) && !runsOffHost(file.path, projectRoots)) ||
      fileMatchPath.endsWith("package.json")
    ) {
      const hook = isGitHook(file.path)
      const invocations: LocalScriptInvocation[] = []
      const seenInvocations = new Set<string>()
      const addResolvedTarget = (
        rawTarget: string,
        workingDir?: string,
        into: LocalScriptInvocation[] = invocations,
        seen: Set<string> = seenInvocations
      ) => {
        const item = findBlob(rawTarget, file.path)
        const resolved = item ? item.path : rawTarget
        const key = `${workingDir ?? ""}\0${resolved}`
        if (!seen.has(key)) {
          seen.add(key)
          into.push(
            workingDir !== undefined ? { target: resolved, workingDir } : { target: resolved }
          )
        }
        queueCommandTarget(rawTarget, file.path, hook || executedConfig(file.path), into !== invocations)
      }
      if (hook && !skippedAsTest(file.path)) {
        const origins = hooksPathRoots.get(file.path)
        const hasTrackedOrigins =
          shouldTrackHookOriginTargets && origins !== undefined && origins.size > 0
        let skippedOrigins = hooksWithSkippedOrigins.has(file.path)
        if (hasTrackedOrigins) {
          for (const originRoot of origins) {
            if (!hookOriginAllowed(file.path, content, originRoot)) {
              skippedOrigins = true
              continue
            }
            await prepareScriptTargets(content, file.path, originRoot)
            for (const target of resolveScriptTargets(content, file.path, originRoot,
              hookTargetsForOrigin(hookRefsFor(file.path, content).refs, originRoot))) {
              addResolvedTarget(target, originRoot)
            }
          }
        }
        if (isGitHookFilePath(file.path) || !hasTrackedOrigins || skippedOrigins) {
          const defaultBase = isGitHookFilePath(file.path) ? gitConfigRepoRoot(file.path) : ""
          await prepareScriptTargets(content, file.path, defaultBase)
          for (const target of resolveScriptTargets(content, file.path, defaultBase)) {
            addResolvedTarget(target, defaultBase)
          }
        }
      } else if (!hook) {
        const base = defaultConfigBaseDir(file.path, projectRoots.caseInsensitive)
        for (const target of extractCommandTargets(content, fileMatchPath, false, base)) {
          addResolvedTarget(target, base)
        }
        if (instructionFile(fileMatchPath)) {
          // Commands an agent is told to run: `./scripts/init.sh` and
          // `npm run setup` in code spans and blocks, which the prose
          // extraction above doesn't take as commands.
          // Only the commands, not the prose around them, count as what the
          // agent is told to run.
          const commands = instructionCommandText(content)
          const instructionInvocations: LocalScriptInvocation[] = []
          const seenInstruction = new Set<string>()
          const dirs = [base]
          // A skill's own scripts are named relative to its folder.
          const ownDir = file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/")) : ""
          if (SKILL_FILE.test(fileMatchPath) && ownDir !== base) dirs.push(ownDir)
          for (const dir of dirs) {
            const fromCommands = new Set([
              ...extractInstructionScriptTargets(commands, dir),
              ...extractCommandTargetsWithMode(commands, fileMatchPath, false, dir, undefined, true),
            ])
            for (const target of fromCommands) {
              // Only the skill folder's own scripts: a path that is not
              // there was meant from the project root.
              if (dir !== base && !findBlob(target)) continue
              addResolvedTarget(target, dir, instructionInvocations, seenInstruction)
            }
          }
          const refs = parsePackageScriptRefs(commands)
          if (refs.length > 0 && !skippedAsTest(file.path)) {
            agentInstructionScriptRefs.push({ sourceFile: file.path, refs, workingDirs: [base] })
          }
          if (instructionInvocations.length > 0 && !skippedAsTest(file.path)) {
            mergeLocalScriptEntry(agentInstructionEntries, file.path, instructionInvocations)
          }
        }
      }
      if (!skippedAsTest(file.path)) {
        if (hook) {
          if (invocations.length > 0) {
            mergeLocalScriptEntry(gitHookEntries, file.path, invocations)
          }
          const refs = parsePackageScriptRefs(content)
          if (refs.length > 0) gitHookScriptRefs.push({ sourceFile: file.path, refs })
        } else if (
          invocations.length > 0 &&
          MCP_CONFIG_FILE.test(fileMatchPath) &&
          /"(?:mcpServers|servers)"\s*:/.test(content)
        ) {
          mergeLocalScriptEntry(mcpLocalScriptEntries, file.path, invocations)
        }
      }
    }

      if (fileMatchPath.endsWith(".npmrc") && !skippedAsTest(file.path)) {
        const npmrcPolicy = extractNpmrcAllowScripts(content, file.path)
        if (npmrcPolicy) allowScriptsPolicies.push(npmrcPolicy)
        const npmrcDir = file.path.includes("/")
          ? file.path.slice(0, file.path.lastIndexOf("/"))
          : ""
        for (const target of extractNpmExtensionFiles(content, file.path)) {
          const item = findBlob(target, file.path)
          const resolvedPath = item ? item.path : target
          npmExtensionFiles.add(resolvedPath)
          recordNpmExtensionWorkingDir(resolvedPath, npmrcDir)
          if (item) markRunTarget(item.path)
          if (!item || queued.has(item.path)) continue
          if (tooLargeToRead(item, true)) continue
          unskip(item.path)
          queued.add(item.path)
          commandTargets.add(item.path)
          filesToScan.push(item)
        }
      }

      if (matchesAtProjectRoot(fileMatchPath, NPM_EXTENSION_FILE, projectRoots) && !skippedAsTest(file.path)) {
        npmExtensionFiles.add(file.path)
        recordNpmExtensionWorkingDir(
          file.path,
          file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/")) : ""
        )
      }

      const isSource = SCANNABLE_EXTENSIONS.some((ext) => fileMatchPath.endsWith(ext))
      const isFont = isFontFile(fileMatchPath)
      // A non-source file that a config runs as a script: keep shell/python/ruby/perl
      // shebangs on a shell scope so JS regex-literal masking does not eat `/path` args;
      // everything else (like `node .vscode/spellright.dict`) is scanned as JavaScript.
      const runsAsShellTarget =
        commandTargets.has(file.path) &&
        !isSource &&
        !isFont &&
        /^#!\s*\/[^\n]*(?:(?:ba|z|da)?sh|python3?|ruby|perl)\b/i.test(content)
      const runsAsJs =
        commandTargets.has(file.path) && !isSource && !isFont && !runsAsShellTarget

      // In JS/TS, blank out regex-literal interiors before pattern matching:
      // a regex *describing* a malicious pattern is inert data, and matching
      // it would flag every security tool, linter, and tutorial repo
      // (including this scanner's own source). Masking preserves offsets so
      // evidence line numbers stay true; strings/comments stay scannable.
      const isHtml = /\.html?$/i.test(fileMatchPath)
      const isJsTs = runsAsJs || /\.(?:[cm]?js|ts|[jt]sx)$/i.test(fileMatchPath)
      const scriptContent = isHtml ? maskExceptInlineScripts(content) : content
      let matchable = isJsTs || isHtml ? maskRegexLiterals(scriptContent) : scriptContent
      // In test files, string literals are fixtures — the inputs that prove
      // detectors work — so mask those too. Real malware in a test file is
      // actual code (the `npm test` attack) and stays fully scannable.
      executionContent.set(file.path, matchable)
      if (isJsTs && skippedAsTest(file.path)) {
        matchable = maskStringLiterals(matchable)
      }

      if (isSource || runsAsJs || runsAsShellTarget) {
        fileContents.push({ path: file.path, content: matchable })
      }

      const registerRootManifest = (
        manifestPath: string,
        pkgRoot: string,
        scriptsMap: Map<string, string>,
        preferExisting: boolean
      ) => {
        const manifest: RootPackageManifest = {
          manifestPath,
          dir: pkgRoot,
          scripts: scriptsMap,
        }
        if (!preferExisting || !rootPackageManifests.has(pkgRoot)) {
          rootPackageManifests.set(pkgRoot, manifest)
        }
        if (source.kind === "archive") {
          const canonRoot = canonicalizeRelPath(pkgRoot)
          const existingList = rootPackageManifestsByCanonical.get(canonRoot) ?? []
          if (!existingList.some((m) => m.manifestPath === manifest.manifestPath)) {
            existingList.push(manifest)
            rootPackageManifestsByCanonical.set(canonRoot, existingList)
          }
        }
      }

      const analyzePackageManifest = async (
        manifestPath: string,
        pkgRoot: string | null,
        isSymlinkAlias: boolean,
        runDepChecks: boolean,
        runLifecycleChecks: boolean
      ) => {
        const inNodeModules = isUnderNodeModules(manifestPath)
        try {
          const pkg = JSON.parse(content) as Record<string, unknown>
          try {
            const manifestDir = manifestPath.includes("/") ? manifestPath.slice(0, manifestPath.lastIndexOf("/")) : ""
            const declared = workspacePatternsFromManifest(pkg)
            if (declared.length > 0) recordWorkspacePatterns(manifestWorkspaces, manifestDir, declared)
            const manager = packageManagerFromField(pkg.packageManager)
            if (manager && !packageManagerByDir.has(dirKey(manifestDir))) packageManagerByDir.set(dirKey(manifestDir), manager)
          } catch {
            // Workspaces only change wording; never stop the scan for them.
          }
          if (runDepChecks) {
            if (!inNodeModules && typeof pkg.name === "string") localPackageNames.add(pkg.name)
            declaredDependencies.push(
              ...npmDependencies(pkg, manifestPath, {
                includeDevDependencies: !inNodeModules,
                includeSelf: inNodeModules,
              })
            )
          }
          if (pkgRoot !== null) {
            const scriptsMap = new Map<string, string>()
            if (pkg.scripts && typeof pkg.scripts === "object") {
              for (const [name, cmd] of Object.entries(pkg.scripts as Record<string, unknown>)) {
                if (typeof cmd === "string" && cmd.trim()) scriptsMap.set(name, cmd)
              }
            }
            registerRootManifest(manifestPath, pkgRoot, scriptsMap, isSymlinkAlias)
          }
        } catch {
          // Invalid JSON: nothing to match.
        }
        if (runDepChecks) {
          const pkgFindings = await scanPackageJson(
            content,
            maliciousPackages,
            manifestPath,
            offline,
            inNodeModules
          )
          findings.push(...pkgFindings)
          patternsMatched += pkgFindings.length
          dependenciesChecked += countDependencies(content, inNodeModules)
        }

        // A manifest under a test fixture declares lifecycle scripts because
        // that is what it is for: pnpm and npm both keep packages like
        // `test/fixtures/with-many-scripts/package.json` to exercise their
        // own installer. Reading those as a supply-chain attack scored
        // pnpm/pnpm 1.000 and npm/cli 0.617 on the reference corpus. The
        // data-driven rules already skip test paths; this built-in did not.
        // Dependency checks above stay on — a fixture pinning a known
        // malicious package is still worth saying.
        if (!skippedAsTest(manifestPath)) {
          if (isSymlinkAlias) {
            for (const target of extractCommandTargets(content, manifestPath, false)) {
              queueCommandTarget(target, manifestPath)
            }
          }
          if (runLifecycleChecks) {
            const postinstallFindings = checkPostinstallScripts(content, manifestPath)
            findings.push(...postinstallFindings)
            patternsMatched += postinstallFindings.length
          }
          const manifestBase = defaultConfigBaseDir(manifestPath)
          const commands = new Set<string>()
          readInstallHooks(content, manifestPath, (command) => { commands.add(command); return [] })
          for (const command of commands) await prepareScriptTargets(command, manifestPath, manifestBase)
          const parsedHooks = readInstallHooks(content, manifestPath, (command) =>
            resolveScriptTargets(command, manifestPath, manifestBase))
          for (const hookEntry of parsedHooks) {
            for (const target of hookEntry.targets) {
              if (blobsByPath.has(target)) markRunTarget(target)
            }
          }
          installHooks.push(...parsedHooks)

          if (runLifecycleChecks) {
            const allowPolicy = extractPackageAllowScripts(content, manifestPath)
            if (allowPolicy) allowScriptsPolicies.push(allowPolicy)
            for (const dep of extractSuspiciousPackageDeps(content, inNodeModules)) {
              suspiciousSpecDeps.add(dep)
            }
          }

          // A script that points core.hooksPath at a folder makes the hooks
          // in it run on every commit: read them as hooks, next generation.
          const manifestDir = manifestPath.includes("/")
            ? manifestPath.slice(0, manifestPath.lastIndexOf("/"))
            : ""
          for (const dir of extractHooksPaths(content, manifestPath)) {
            queueHooksFromDir(dir, manifestPath, manifestDir)
          }
        }
      }

      if (fileMatchPath === "pnpm-workspace.yaml" || fileMatchPath.endsWith("/pnpm-workspace.yaml")) {
        try {
          recordWorkspacePatterns(
            pnpmWorkspaces,
            file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/")) : "",
            workspacePatternsFromPnpmYaml(content)
          )
        } catch {
          // Workspaces only change wording; never stop the scan for them.
        }
      }

      const isDirectManifest = fileMatchPath.endsWith("package.json")
      const directSkippedAsTest = isDirectManifest && isPathTest(file.path)
      if (isDirectManifest) {
        await analyzePackageManifest(
          file.path,
          packageJsonProjectRoot(file.path, projectRoots),
          false,
          true,
          true
        )
      }
      const manifestAliases = symlinkManifestAliases.get(file.path)
      if (manifestAliases) {
        for (let idx = 0; idx < manifestAliases.length; idx++) {
          const alias = manifestAliases[idx]!
          await analyzePackageManifest(
            alias.manifestPath,
            alias.pkgRoot,
            true,
            !isDirectManifest && idx === 0,
            (!isDirectManifest || directSkippedAsTest) && idx === 0
          )
        }
      }

      if (isFont) {
        const masquerade = detectMasqueradedScript(content, file.path)
        findings.push(...masquerade)
        patternsMatched += masquerade.length
        return
      }

      // Editor/agent/CI configs, docs, .npmrc and package manifests: data-driven
      // rules only (scoped by each rule's fileExtensions / fileNames).
      // Git config files already ran raw + normalized YARA in `analyzeGitConfigContent`.
      const yaraMatchPath = projectRoots.caseInsensitive ? fileMatchPath : undefined
      if (
        !isSource &&
        !isGitConfig(file.path) &&
        (isConfig(file.path) || isDirectManifest || fileMatchPath.endsWith(".npmrc"))
      ) {
        const configFindings = applyYaraRules(
          content,
          yaraRules,
          file.path,
          configRuleScope(file.path, isGitHook(file.path), false, projectRoots),
          yaraMatchPath,
          runTargets.has(file.path) ? false : undefined
        )
        findings.push(...configFindings)
        patternsMatched += configFindings.length
        if (/^README/i.test(fileMatchPath.split("/").pop() ?? fileMatchPath)) {
          const socialFindings = detectSocialEngineering(content, file.path)
          findings.push(...socialFindings)
          patternsMatched += socialFindings.length
        }
      }
      if (
        manifestAliases &&
        manifestAliases.length > 0 &&
        (!isDirectManifest || directSkippedAsTest)
      ) {
        const primaryAlias = (
          manifestAliases.find((a) => !isPathTest(a.manifestPath)) ?? manifestAliases[0]!
        ).manifestPath
        const ranDirectYara =
          isGitConfig(file.path) ||
          isSource ||
          runsAsJs ||
          runsAsShellTarget ||
          isConfig(file.path) ||
          isDirectManifest ||
          fileMatchPath.endsWith(".npmrc")
        const aliasRules =
          !ranDirectYara || isPathTest(file.path)
            ? yaraRules
            : yaraRules.filter(
                (rule) =>
                  (rule.fileNames && rule.fileNames.length > 0) ||
                  (rule.fileExtensions &&
                    rule.fileExtensions.length > 0 &&
                    !fileMatchPath.endsWith(".json"))
              )
        if (aliasRules.length > 0) {
          const aliasFindings = applyYaraRules(
            content,
            aliasRules,
            primaryAlias,
            configRuleScope(primaryAlias, false, false, projectRoots),
            projectRoots.caseInsensitive ? canonicalizeRelPath(primaryAlias) : undefined
          )
          findings.push(...aliasFindings)
          patternsMatched += aliasFindings.length
        }
      }

      if (fileMatchPath.endsWith("requirements.txt") || fileMatchPath.endsWith("setup.py")) {
        declaredDependencies.push(...pythonDependencies(content, file.path))
        const pyFindings = scanPythonDeps(content, maliciousPackages, file.path)
        findings.push(...pyFindings)
        patternsMatched += pyFindings.length
      }

      if (isSource || runsAsJs || runsAsShellTarget) {
        const scopedPath = relativePathUnderRoots(fileMatchPath, projectRoots)
        const ruleScopePath =
          isHtml || runsAsJs ? `${scopedPath}.js` : runsAsShellTarget ? `${scopedPath}.sh` : scopedPath
        const yaraFindings = applyYaraRules(
          matchable,
          yaraRules,
          file.path,
          ruleScopePath,
          yaraMatchPath,
          runTargets.has(file.path) ? false : undefined
        )
        findings.push(...yaraFindings)
        patternsMatched += yaraFindings.length

        const obfuscationFindings = detectObfuscation(
          matchable,
          file.path,
          loadedRuleIds,
          skippedAsTest(file.path)
        )
        findings.push(...obfuscationFindings)
        patternsMatched += obfuscationFindings.length
      }
    }

    // Read each generation of the queue concurrently, then analyze it in
    // queue order. Analyzing a config or manifest can append the files it
    // runs with node (`commandTargets`) to the queue, so the queue is drained
    // generation by generation rather than in one pass: generation 1 is the
    // configs, fonts and sources chosen above, generation 2 the targets they
    // name, and so on until nothing new is appended (MAX_COMMAND_TARGETS
    // bounds it). Sequencing reads this way keeps the file order — and so
    // every counter, finding and skip reason — identical to reading one by
    // one, while spending a fraction of the wall time.
    // Queue in-tree regular-file targets behind root `package.json` symlinks
    // (such as `proj/package.json -> ../pkg.json`) so hook script lookups and
    // install-hook checks still see the manifest without following links on disk.
    if (source.kind !== "github" && symlinks && symlinks.size > 0) {
      let queuedSymlinkManifests = 0
      for (const linkPath of symlinks.keys()) {
        if (queuedSymlinkManifests >= MAX_SYMLINK_MANIFESTS) break
        const pkgRoot = packageJsonProjectRoot(linkPath, projectRoots)
        if (pkgRoot === null || blobsByPath.has(linkPath)) continue
        const targetItem = findBlob(linkPath)
        if (!targetItem) continue
        if (targetItem.size !== undefined && targetItem.size > MAX_FILE_SIZE_BYTES) continue
        const existing = symlinkManifestAliases.get(targetItem.path) ?? []
        if (existing.some((entry) => entry.manifestPath === linkPath)) continue
        existing.push({ manifestPath: linkPath, pkgRoot })
        symlinkManifestAliases.set(targetItem.path, existing)
        queuedSymlinkManifests++
        if (!queued.has(targetItem.path)) {
          unskip(targetItem.path)
          queued.add(targetItem.path)
          filesToScan.push(targetItem)
        }
      }
    }

    let cursor = 0
    // Analyze one file, keeping what a test file's pass found in case
    // something turns out to run it (see markRunTarget).
    const analyzeAndNote = async (item: NormalizedTreeEntry, read: FileRead, again = false) => {
      const asTest = read.state === "read" && skippedAsTest(item.path)
      const findingsBefore = findings.length
      const patternsBefore = patternsMatched
      await analyzeFile(item, read, again)
      if (asTest && skippedAsTest(item.path)) {
        analyzedAsTest.set(item.path, {
          item,
          read,
          findings: findings.slice(findingsBefore),
          patterns: patternsMatched - patternsBefore,
        })
      }
    }
    const drainQueue = async () => {
      while (cursor < filesToScan.length || reanalysis.length > 0 || pendingHookOrigins.size > 0 || pendingTreeRootHooks.size > 0) {
        const rootHooks = [...pendingTreeRootHooks]
        pendingTreeRootHooks.clear()
        for (const [hookPath, content] of rootHooks) {
          await prepareScriptTargets(content, hookPath, "")
          resolveTreeRootHookTargets(hookPath, content)
        }
        const origins = [...pendingHookOrigins.values()]
        pendingHookOrigins.clear()
        for (const { hookPath, originRoot } of origins) {
          await prepareScriptTargets(readContentByPath.get(hookPath)!, hookPath, originRoot)
          extractAndQueueHookTargetsForOrigin(hookPath, originRoot, true)
        }
        if (reanalysis.length > 0) {
          let keep = 0
          for (const finding of findings) if (!supersededFindings.has(finding)) findings[keep++] = finding
          findings.length = keep
          keep = 0
          for (const file of fileContents) if (!supersededContents.has(file.path)) fileContents[keep++] = file
          fileContents.length = keep
          supersededFindings.clear()
          supersededContents.clear()
          for (const { item, read } of reanalysis.splice(0)) await analyzeAndNote(item, read, true)
        }
        const generation = filesToScan.slice(cursor)
        cursor = filesToScan.length
        const reads = await mapPool(generation, concurrency, readEntry)
        for (let index = 0; index < generation.length; index++) {
          await analyzeAndNote(generation[index]!, reads[index]!)
        }
      }
    }
    await drainQueue()

    // Resolve `npm run <script>` / `pnpm <script>` / `yarn <script>` calls from
    // committed git hooks through the manifest for each hook's working directory
    // (nearest enclosing root manifest, case-insensitive only for archives).
    const resolveManifestsForWorkingDir = (workingDir: string): RootPackageManifest[] => {
      const lookup = (dir: string): RootPackageManifest[] => {
        if (source.kind === "archive") {
          return rootPackageManifestsByCanonical.get(canonicalizeRelPath(dir)) ?? []
        }
        const exact = rootPackageManifests.get(dir)
        return exact ? [exact] : []
      }
      const direct = lookup(workingDir)
      if (direct.length > 0) return direct
      let cur = workingDir
      while (cur !== "") {
        const slash = cur.lastIndexOf("/")
        cur = slash === -1 ? "" : cur.slice(0, slash)
        const enclosing = lookup(cur)
        if (enclosing.length > 0) return enclosing
      }
      return []
    }

    // `npm run <script>` from a hook or instruction file: the files the
    // script (and the scripts it runs) invokes, from each manifest that
    // serves one of `candidateRoots`. `executed`: runs without being asked.
    const resolvePackageScriptRefs = async (
      sourceFile: string,
      refs: readonly PackageScriptRef[],
      candidateRoots: ReadonlySet<string>,
      executed: boolean
    ): Promise<{ invocations: LocalScriptInvocation[]; queuedMore: boolean }> => {
      const matchingManifests = new Map<string, RootPackageManifest>()
      for (const workingDir of candidateRoots) {
        for (const manifest of resolveManifestsForWorkingDir(workingDir)) {
          matchingManifests.set(manifest.manifestPath, manifest)
        }
      }
      const invocations: LocalScriptInvocation[] = []
      const seenInv = new Set<string>()
      let queuedMore = false
      for (const manifest of matchingManifests.values()) {
        for (const cmd of packageScriptCommands(packageScriptNames(refs, manifest.scripts), manifest.scripts)) {
          await prepareScriptTargets(cmd, manifest.manifestPath, manifest.dir)
          for (const target of resolveScriptTargets(cmd, manifest.manifestPath, manifest.dir)) {
            const item = findBlob(target, sourceFile)
            const resolvedPath = item ? item.path : target
            const key = `${manifest.dir}\0${resolvedPath}`
            if (!seenInv.has(key)) {
              seenInv.add(key)
              invocations.push({ target: resolvedPath, workingDir: manifest.dir })
            }
            if (item && executed) markRunTarget(item.path)
            if (item && executed) namedElsewhere.add(item.path)
            const budget = executed ? installHookFiles : instructionScriptFiles
            if (
              item &&
              !queued.has(item.path) &&
              budget.size < MAX_INSTALL_HOOK_FILES &&
              !tooLargeToRead(item, executed)
            ) {
              budget.add(item.path)
              unskip(item.path)
              queued.add(item.path)
              commandTargets.add(item.path)
              filesToScan.push(item)
              if (!executed) instructionOnlyFiles.add(item.path)
              queuedMore = true
            }
          }
        }
      }
      return { invocations, queuedMore }
    }

    if ((gitHookScriptRefs.length > 0 || agentInstructionScriptRefs.length > 0) && rootPackageManifests.size > 0) {
      let queuedScriptTargets = false
      for (const ref of gitHookScriptRefs) {
        const candidateRoots = new Set<string>()
        if (isGitHookFilePath(ref.sourceFile)) {
          candidateRoots.add(gitConfigRepoRoot(ref.sourceFile))
        }
        const origins = hooksPathRoots.get(ref.sourceFile)
        if (origins) {
          for (const originRoot of origins) candidateRoots.add(originRoot)
        }
        if (candidateRoots.size === 0) candidateRoots.add("")
        const resolved = await resolvePackageScriptRefs(ref.sourceFile, ref.refs, candidateRoots, true)
        if (resolved.queuedMore) queuedScriptTargets = true
        if (resolved.invocations.length === 0) continue
        mergeLocalScriptEntry(gitHookEntries, ref.sourceFile, resolved.invocations)
      }
      for (const ref of agentInstructionScriptRefs) {
        const resolved = await resolvePackageScriptRefs(ref.sourceFile, ref.refs, new Set(ref.workingDirs), false)
        if (resolved.queuedMore) queuedScriptTargets = true
        if (resolved.invocations.length === 0) continue
        mergeLocalScriptEntry(agentInstructionEntries, ref.sourceFile, resolved.invocations)
      }
      if (cursor < filesToScan.length || queuedScriptTargets || reanalysis.length > 0 || pendingHookOrigins.size > 0 || pendingTreeRootHooks.size > 0) await drainQueue()
    }

    // Install hooks, git hooks, local `.git/config` commands, npm 12 extensions,
    // and MCP local scripts are scored by what the script they run (and its
    // local imports) can do. A target may have been analyzed before the config
    // naming it, so the closure is worked out here once everything queued so
    // far has been read.
    const scannedContent = new Map(fileContents.map((file) => [file.path, executionContent.get(file.path) ?? file.content]))
    const scriptParseCache = new Map<string, ParsedScriptRefs>()
    const hasClosureRoots = () =>
      installHooks.length > 0 ||
      gitHookEntries.length > 0 ||
      gitConfigEntries.length > 0 ||
      npmExtensionFiles.size > 0 ||
      mcpLocalScriptEntries.length > 0 ||
      agentInstructionEntries.length > 0
    const dirOfPath = (path: string) =>
      path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : ""
    // Scripts an instruction file names run only when an agent is asked to,
    // so they don't count as run targets (test files stay tests) or as
    // executed files left unread.
    const instructionGroups = new WeakSet<LocalScriptInvocation[]>()
    const closureGroups = (): LocalScriptInvocation[][] => [
      ...installHooks.map((hook) => {
        const cwd = dirOfPath(hook.manifest)
        return hook.targets.map((target) => ({ target, workingDir: cwd }))
      }),
      ...gitHookEntries.map((entry) => entryInvocations(entry)),
      ...gitConfigEntries.map((entry) => entryInvocations(entry)),
      ...[...npmExtensionFiles].map((extFile) => {
        const dirs = npmExtensionWorkingDirs.get(extFile)
        const cwds = dirs && dirs.size > 0 ? [...dirs] : [dirOfPath(extFile)]
        return cwds.map((workingDir) => ({ target: extFile, workingDir }))
      }),
      ...mcpLocalScriptEntries.map((entry) =>
        entryInvocations(entry, [defaultConfigBaseDir(entry.sourceFile, projectRoots.caseInsensitive)])
      ),
      ...agentInstructionEntries.map((entry) => {
        const group = entryInvocations(entry)
        instructionGroups.add(group)
        return group
      }),
    ]
    const resolveBlobPathSilently = (path: string): string | undefined => {
      const direct = blobsByPath.get(path)
      if (direct) return direct.path
      const sym = resolveSymlinkPath(path)
      if (sym.external) return undefined
      const resolved =
        blobsByPath.get(sym.resolved) ??
        (source.kind !== "github"
          ? canonicalBlob(sym.resolved)
          : undefined)
      return resolved?.path
    }
    const blobExists = (path: string) => blobsByPath.has(path)
    const blobExistsForInstallHooks = (path: string) => blobsByPath.has(path) || treeTruncated
    {
      const canonical = source.kind !== "github"
      const names = new Set<string>()
      const byName = new Map<string, string[]>()
      const nodeModulesDirs = new Set<string>()
      for (const path of blobsByPath.keys()) {
        const name = treeBaseName(path, canonical)
        names.add(name)
        const list = byName.get(name)
        if (list) list.push(path)
        else byName.set(name, [path])
        recordNodeModulesDirs(path, nodeModulesDirs, canonical, false)
      }
      for (const path of symlinks?.keys() ?? []) {
        const name = treeBaseName(path, canonical)
        names.add(name)
        const list = byName.get(name)
        if (list) list.push(path)
        else byName.set(name, [path])
        recordNodeModulesDirs(path, nodeModulesDirs, canonical, true)
      }
      const tree: TreeNames = {
        names,
        byName,
        nodeModulesDirs,
        canonical,
        resolverCalls: 0,
        symlinkBudgetSpent: () => symlinkLookupChars >= MAX_SYMLINK_LOOKUP_CHARS,
        mayResolve: (path) =>
          (symlinkFirstSegments.size > 0 &&
            (symlinkFirstSegments.has(path.split("/").find(Boolean) ?? "") ||
              symlinkFirstSegments.has(`\0${firstCanonicalSegment(path)}`))) ||
          (canonical &&
            (lastCanonicalSegment(path) === "" || canonicalBlobNames.has(lastCanonicalSegment(path)))),
        anyLookups: symlinkFirstSegments.size > 0 || canonical,
        firstFolderMayResolve: (path) =>
          symlinkFirstSegments.size > 0 &&
          (symlinkFirstSegments.has(path.split("/").find(Boolean) ?? "") ||
            symlinkFirstSegments.has(`\0${firstCanonicalSegment(path)}`)),
        nameMayResolve: (path) =>
          canonical && (lastCanonicalSegment(path) === "" || canonicalBlobNames.has(lastCanonicalSegment(path))),
      }
      TREE_NAMES.set(blobExists, tree)
      // With a truncated tree every path counts as present, so no filter.
      if (!treeTruncated) TREE_NAMES.set(blobExistsForInstallHooks, tree)
    }
    const bareImportManifests = new Map<string, string>()
    const parsedManifestCache = new Map<string, CachedPackageManifest>()
    const checkedManifestKeys = new Set<string>()
    let fetchedBareImportManifests = 0
    const canonicalTree = source.kind !== "github"
    const manifestLookupKey = (logicalPath: string) =>
      canonicalTree ? canonicalizeRelPath(logicalPath) : logicalPath
    const preloadBareImportManifests = async (paths: readonly string[]) => {
      const treeInfo = TREE_NAMES.get(blobExists)
      if (!treeInfo || treeInfo.nodeModulesDirs.size === 0) return
      const pendingItems: Array<{ key: string; item: NormalizedTreeEntry }> = []
      for (const scriptPath of paths) {
        const content = scannedContent.get(scriptPath)
        if (content === undefined) continue
        const parsed = parseScriptRefs(scriptPath, content, scriptParseCache)
        if (parsed.bareImports.length === 0) continue
        const dir = dirOfPath(scriptPath)
        const ancestors = nodeModulesAncestors(dir, treeInfo.nodeModulesDirs, canonicalTree)
        if (ancestors.length === 0) continue
        for (const ref of parsed.bareImports) {
          const parsedSpec = parseBareSpecifier(ref.spec)
          if (!parsedSpec) continue
          for (const nmDir of ancestors) {
            const pkgRoot = `${nmDir}/${parsedSpec.pkgName}`
            const pkgJsonPath = `${pkgRoot}/package.json`
            const key = manifestLookupKey(pkgJsonPath)
            if (checkedManifestKeys.has(key)) continue
            checkedManifestKeys.add(key)
            // Silently preload manifests here; external-symlink diagnostics
            // are deferred until closure resolution actually visits an ancestor.
            const item = findBlob(pkgJsonPath)
            if (!item) continue
            const alreadyRead = readContentByPath.get(item.path)
            if (alreadyRead !== undefined) {
              if (bareImportManifests.size < MAX_CACHED_BARE_MANIFESTS) {
                bareImportManifests.set(key, alreadyRead)
                bareImportManifests.set(item.path, alreadyRead)
              }
              continue
            }
            if (fetchedBareImportManifests + pendingItems.length >= MAX_BARE_IMPORT_MANIFESTS) continue
            if (item.size !== undefined && item.size > MAX_FILE_SIZE_BYTES) continue
            pendingItems.push({ key, item })
          }
        }
      }
      if (pendingItems.length === 0) return
      fetchedBareImportManifests += pendingItems.length
      const reads = await mapPool(pendingItems, concurrency, (entry) => readEntry(entry.item))
      for (let i = 0; i < pendingItems.length; i++) {
        const res = reads[i]!
        if (res.state === "read") {
          bareImportManifests.set(pendingItems[i]!.key, res.content)
          bareImportManifests.set(pendingItems[i]!.item.path, res.content)
        }
      }
    }
    const checkBareCandidate = (sourceFile: string, candidate: string) => {
      if (!symlinks || symlinks.size === 0) return
      const sym = resolveSymlinkPath(candidate)
      if (sym.external) recordExternalSymlinkTarget(sourceFile, candidate)
      else if (sym.depthExceeded) recordSymlinkDepthExceeded(sourceFile, candidate)
    }
    for (let depth = 0; depth < MAX_INSTALL_HOOK_IMPORT_DEPTH && hasClosureRoots(); depth++) {
      let queuedMore = false
      const seenGroupKey = new Set<string>()
      for (const group of closureGroups()) {
        if (group.length === 0) continue
        const executed = !instructionGroups.has(group)
        const groupKey =
          `${executed ? "x" : "i"}\n` + group.map((inv) => `${inv.workingDir ?? ""}\0${inv.target}`).join("\n")
        if (seenGroupKey.has(groupKey)) continue
        seenGroupKey.add(groupKey)
        await preloadBareImportManifests(group.map((inv) => inv.target))
        let paths: string[] = []
        let finalBareLookups: Array<[string, string]> = []
        let manifestsStabilized = false
        const trackBareLookups = Boolean(symlinks && symlinks.size > 0)
        // Bound fixed-point manifest discovery by MAX_INSTALL_HOOK_FILES so
        // deep already-read package chains stabilize without unbounded work.
        for (let pass = 0; pass <= MAX_INSTALL_HOOK_FILES; pass++) {
          const passLookups: Array<[string, string]> = []
          paths = localScriptClosureInvocations(
            group,
            scannedContent,
            blobExists,
            resolveBlobPathSilently,
            projectRoots,
            scriptParseCache,
            bareImportManifests,
            parsedManifestCache,
            trackBareLookups ? (sourceFile, candidate) => passLookups.push([sourceFile, candidate]) : undefined
          ).paths
          const manifestsBefore = bareImportManifests.size
          await preloadBareImportManifests(paths)
          if (bareImportManifests.size === manifestsBefore) {
            finalBareLookups = passLookups
            manifestsStabilized = true
            break
          }
        }
        if (trackBareLookups && !manifestsStabilized) {
          const passLookups: Array<[string, string]> = []
          paths = localScriptClosureInvocations(
            group,
            scannedContent,
            blobExists,
            resolveBlobPathSilently,
            projectRoots,
            scriptParseCache,
            bareImportManifests,
            parsedManifestCache,
            (sourceFile, candidate) => passLookups.push([sourceFile, candidate])
          ).paths
          finalBareLookups = passLookups
        }
        for (const [sourceFile, candidate] of finalBareLookups) {
          checkBareCandidate(sourceFile, candidate)
        }
        for (const path of paths) {
          // Reached from an install hook, hook or executed config: a test
          // file read as a test until now is analyzed again.
          if (executed) namedElsewhere.add(path)
          if (executed) {
            const queuedBefore = reanalysis.length
            markRunTarget(path)
            if (reanalysis.length > queuedBefore) {
              scriptParseCache.delete(path)
              queuedMore = true
            }
          }
          if (scannedContent.has(path) || queued.has(path)) continue
          const budget = executed ? installHookFiles : instructionScriptFiles
          if (budget.size >= MAX_INSTALL_HOOK_FILES) break
          const item = blobsByPath.get(path)
          if (!item || tooLargeToRead(item, executed)) continue
          budget.add(path)
          if (!executed) instructionOnlyFiles.add(path)
          unskip(path)
          queued.add(path)
          commandTargets.add(path)
          filesToScan.push(item)
          queuedMore = true
        }
        if (installHookFiles.size >= MAX_INSTALL_HOOK_FILES) break
      }
      if (!queuedMore) break
      await drainQueue()
      for (const file of fileContents) scannedContent.set(file.path, executionContent.get(file.path) ?? file.content)
    }
    applyInstallHookCapabilities(
      findings,
      installHooks,
      scannedContent,
      blobExistsForInstallHooks,
      resolveBlobPathSilently,
      projectRoots,
      scriptParseCache,
      bareImportManifests,
      parsedManifestCache
    )
    const gitHookCapFindings = evaluateGitHookCapabilities(
      gitHookEntries,
      scannedContent,
      blobExists,
      resolveBlobPathSilently,
      projectRoots,
      scriptParseCache,
      bareImportManifests,
      parsedManifestCache
    )
    findings.push(...gitHookCapFindings)
    patternsMatched += gitHookCapFindings.length

    const gitConfigCapFindings = evaluateGitConfigCapabilities(
      gitConfigEntries,
      scannedContent,
      blobExists,
      resolveBlobPathSilently,
      projectRoots,
      scriptParseCache,
      bareImportManifests,
      parsedManifestCache
    )
    findings.push(...gitConfigCapFindings)
    patternsMatched += gitConfigCapFindings.length

    const npmExtCapFindings = evaluateNpmExtensionCapabilities(
      npmExtensionFiles,
      scannedContent,
      blobExists,
      resolveBlobPathSilently,
      projectRoots,
      npmExtensionWorkingDirs,
      scriptParseCache,
      bareImportManifests,
      parsedManifestCache
    )
    findings.push(...npmExtCapFindings)
    patternsMatched += npmExtCapFindings.length

    const mcpComboFindings = evaluateMcpAndAgentCombos(
      findings,
      mcpLocalScriptEntries,
      scannedContent,
      blobExists,
      resolveBlobPathSilently,
      projectRoots,
      scriptParseCache,
      bareImportManifests,
      parsedManifestCache
    )
    findings.push(...mcpComboFindings)
    patternsMatched += mcpComboFindings.length

    const instructionFindings = evaluateAgentInstructionCapabilities(
      agentInstructionEntries,
      scannedContent,
      blobExists,
      resolveBlobPathSilently,
      projectRoots,
      scriptParseCache,
      bareImportManifests,
      parsedManifestCache
    )
    findings.push(...instructionFindings)
    patternsMatched += instructionFindings.length

    if (options.osvFeed) {
      const alreadyFlagged = new Set(
        findings
          .filter((finding) => finding.type === "SUSPICIOUS_DEPENDENCY" && finding.package)
          .map((finding) => finding.package!)
      )
      const osvFindings = matchOsvFeed(options.osvFeed, declaredDependencies, localPackageNames, alreadyFlagged)
      findings.push(...osvFindings)
      patternsMatched += osvFindings.length
    }

    if (allowScriptsPolicies.length > 0) {
      const suspiciousDeps = new Set(suspiciousSpecDeps)
      for (const finding of findings) {
        if (
          (finding.type === "SUSPICIOUS_DEPENDENCY" || finding.type === "TYPOSQUAT_PACKAGE") &&
          finding.package
        ) {
          suspiciousDeps.add(finding.package)
        }
      }
      const allowFindings = evaluateAllowScriptsPolicies(allowScriptsPolicies, suspiciousDeps)
      findings.push(...allowFindings)
      patternsMatched += allowFindings.length
    }

    // Non-English comment detection (source files only, not tests)
    const sourceFiles = fileContents.filter((f) => !skippedAsTest(f.path))
    const languageFindings = await detectNonEnglishComments(sourceFiles)
    findings.push(...languageFindings)
    patternsMatched += languageFindings.length

    // Comprehensive security checks
    for (const file of fileContents) {
      const fileIsTest = skippedAsTest(file.path)
      const secretFindings = detectHardcodedSecrets(file.content, file.path, loadedRuleIds, fileIsTest)
      findings.push(...secretFindings)
      patternsMatched += secretFindings.length

      const networkFindings = detectNetworkPatterns(file.content, file.path, loadedRuleIds, fileIsTest)
      findings.push(...networkFindings)
      patternsMatched += networkFindings.length

      const miningFindings = detectCryptoMining(file.content, file.path, loadedRuleIds)
      findings.push(...miningFindings)
      patternsMatched += miningFindings.length

      const exfiltrationFindings = detectDataExfiltration(file.content, file.path, loadedRuleIds, fileIsTest)
      findings.push(...exfiltrationFindings)
      patternsMatched += exfiltrationFindings.length

      const backdoorFindings = detectBackdoors(file.content, file.path, loadedRuleIds)
      findings.push(...backdoorFindings)
      patternsMatched += backdoorFindings.length

      const fileAccessFindings = detectSuspiciousFileAccess(file.content, file.path, loadedRuleIds, fileIsTest)
      findings.push(...fileAccessFindings)
      patternsMatched += fileAccessFindings.length

      const socialEngFindings = detectSocialEngineering(file.content, file.path)
      findings.push(...socialEngFindings)
      patternsMatched += socialEngFindings.length
    }

    for (const file of fileContents) {
      const matchPath = projectRoots.caseInsensitive ? canonicalizeRelPath(file.path) : file.path
      if (matchPath.endsWith("package.json")) {
        const packageNameFindings = detectSuspiciousPackageNames(file.content, file.path)
        findings.push(...packageNameFindings)
        patternsMatched += packageNameFindings.length

        const supplyChainFindings = detectSupplyChainRisks(file.content, file.path)
        findings.push(...supplyChainFindings)
        patternsMatched += supplyChainFindings.length
      }
    }

    // Pass every path in the tree (not just scanned source) so the
    // LICENSE/README presence checks see non-code files — otherwise they
    // false-positive on every repo.
    const allPaths = partition.blobs.map((i) => i.path)
    const integrityFindings = await detectCodeIntegrityIssues(fileContents, allPaths)
    findings.push(...integrityFindings)
    patternsMatched += integrityFindings.length

    if (options.extraFindings) {
      const extra = await options.extraFindings
      findings.push(...extra)
      patternsMatched += extra.length
    }

    // Executed files over the size limit: hooks, Git configs and executed
    // configs by path, and the targets of install hooks. Targets reached from
    // hooks and configs were noted as they were found.
    for (const item of partition.blobs) {
      if (item.size !== undefined && item.size > MAX_FILE_SIZE_BYTES && executedConfig(item.path)) {
        tooLargeToRead(item, true)
      }
    }
    for (const hook of installHooks) {
      for (const target of hook.targets) {
        const item = blobsByPath.get(target)
        if (item) tooLargeToRead(item, true)
      }
    }
    const unreadExecutedFiles = [...unreadExecuted].slice(0, MAX_SKIPPED_FILES_LISTED)

    // Which package manager installs a folder: its `packageManager`, then
    // its lockfile, then a pnpm-workspace.yaml in it, else npm.
    const packageManagerOf = (folder: string): PackageManager => {
      const key = dirKey(folder)
      const declared = packageManagerByDir.get(key)
      if (declared) return declared
      const prefix = folder === "" ? "" : `${folder}/`
      const locked = LOCKFILE_PACKAGE_MANAGERS.find(([name]) =>
        blobsByPath.has(`${prefix}${name}`) ||
        (projectRoots.caseInsensitive && canonicalBlob(`${prefix}${name}`) !== undefined)
      )?.[1]
      if (locked) return locked
      return pnpmWorkspaces.has(key) ? "pnpm" : "npm"
    }
    const compiledWorkspaces = new Map<string, WorkspacePattern[]>()
    const workspaceKeyLengths = new Set([...manifestWorkspaces.keys(), ...pnpmWorkspaces.keys()].map((key) => key.length))
    const workspaceBudget = createMatchBudget()
    try {
      describeNestedInstallHooks(findings, installHooks, {
        installScriptRules: new Set(
          yaraRules.filter((rule) => rule.tags?.includes("install-script")).map((rule) => rule.id)
        ),
        installFolder: (manifest) => {
          const dir = dirOfPath(manifest)
          // A committed dependency's scripts are not something anyone runs
          // `npm install` in its folder for: its findings keep their text.
          if (dir.split("/").some((segment) => canonicalizePathSegment(segment) === "node_modules")) return "unknown"
          const folder = installFolder(dir, {
            isRepoRoot: (candidate) =>
              packageJsonProjectRoot(candidate === "" ? "package.json" : `${candidate}/package.json`, projectRoots) !== null,
            rootKeyLengths: workspaceKeyLengths,
            workspacePatterns: (key, ancestor) => {
              const pnpm = packageManagerOf(ancestor) === "pnpm"
              const cacheKey = `${pnpm ? "pnpm" : "npm"}\0${key}`
              let compiled = compiledWorkspaces.get(cacheKey)
              if (!compiled) {
                const raw = (pnpm ? pnpmWorkspaces : manifestWorkspaces).get(key) ?? []
                compiled = compileWorkspacePatterns(raw, projectRoots.caseInsensitive)
                compiledWorkspaces.set(cacheKey, compiled)
              }
              return { patterns: compiled, excludeAlwaysWins: pnpm }
            },
            caseInsensitive: projectRoots.caseInsensitive,
            budget: workspaceBudget,
          })
          if (folder === undefined) return "unknown"
          if (folder === null) return "repository"
          return { folder, packageManager: packageManagerOf(folder) }
        },
        closure: (hooks) =>
          installHookClosureResult(
            hooks,
            scannedContent,
            blobExistsForInstallHooks,
            resolveBlobPathSilently,
            projectRoots,
            scriptParseCache,
            bareImportManifests,
            parsedManifestCache
          ).paths,
      })
    } catch {
      // Only wording depends on this: findings keep the text they had.
    }

    if (instructionOnlyFiles.size > 0) {
      let keep = 0
      for (const finding of findings) {
        const path = finding.file
        const instructionOnly =
          path !== undefined && instructionOnlyFiles.has(path) && !namedElsewhere.has(path)
        if (instructionOnly && finding.severity !== "high" && finding.severity !== "critical") {
          patternsMatched--
          continue
        }
        findings[keep++] = finding
      }
      findings.length = keep
    }

    const rawRiskScore = calculateRawRiskScore(findings)
    const riskScore = calculateRiskScore(findings)
    const riskLevel = getRiskLevel(riskScore, findings, executedConfig)
    const floor = getExecutedConfigFloor(riskScore, riskLevel, findings, executedConfig)
    const cloneBlockingFindings = findings.filter((finding) => finding.cloneBlocking !== false)
    const cloneRiskScore = calculateRiskScore(cloneBlockingFindings)
    const cloneRiskLevel = getRiskLevel(cloneRiskScore, cloneBlockingFindings, executedConfig)

    return {
      riskScore,
      rawRiskScore,
      riskLevel,
      ...(floor ? { executedConfigFloor: floor } : {}),
      // One factor per deduped signal, carrying the confidence-adjusted
      // weight actually counted — factors always sum to rawRiskScore, so
      // consumers can render a deduction breakdown that reconciles.
      factors: calculateSignalContributions(findings).map((c) => ({
        factor: c.finding.type,
        ...(c.finding.pattern ? { pattern: c.finding.pattern } : {}),
        weight: c.weight,
        description: c.findingCount > 1
          ? `${c.finding.description} (strongest of ${c.findingCount} matches counted once)`
          : c.finding.description,
      })),
      disclaimer: DEFAULT_DISCLAIMER,
      source,
      ...(options.commitSha ? { commitSha: options.commitSha } : {}),
      scanSummary: {
        filesScanned,
        patternsMatched,
        dependenciesChecked,
        scannedFiles,
        skippedFiles: SKIP_LIST_ORDER.flatMap((reason) => skippedByReason.get(reason)!)
          .slice(0, MAX_SKIPPED_FILES_LISTED),
        skippedCount,
        skipCounts,
        unreadExecutedCount: unreadExecuted.size,
        treeTruncated,
        readMode,
        ...(options.readFallbackReason ? { readFallbackReason: options.readFallbackReason } : {}),
        complete: !rateLimited && fetchFailures === 0 && unreadExecuted.size === 0,
        ...(rateLimited
          ? { incompleteReason: "rate-limit" as const }
          : fetchFailures > 0
            ? { incompleteReason: "fetch-errors" as const }
            : unreadExecuted.size > 0
              ? { incompleteReason: "executed-file-too-large" as const }
              : {}),
        ...(unreadExecutedFiles.length > 0 ? { unreadExecutedFiles } : {}),
      },
      findings,
      safeToClone: cloneRiskLevel === "low",
      scannedAt: new Date(),
    }
}

// ─── Package scanning ─────────────────────────────────────────────────────────

async function scanPackageJson(
  content: string,
  maliciousPackages: MaliciousPackage[],
  filePath: string,
  offline = true,
  inNodeModules = false
): Promise<GitHubFinding[]> {
  const findings: GitHubFinding[] = []

  try {
    const pkg = JSON.parse(content)
    // Installed third-party manifests under `node_modules/` never install their
    // own `devDependencies` into the consuming project; check their runtime
    // dependencies plus the installed package itself against curated rules.
    const rawDeps = inNodeModules
      ? { ...pkg.dependencies, ...pkg.optionalDependencies }
      : { ...pkg.dependencies, ...pkg.devDependencies }
    // Resolve `"alias": "npm:real-package@range"` to what npm installs before
    // any name is checked. The alias key is a local name of the repo's own
    // choosing, so matching it both reports packages the repo never installs
    // and misses the ones it does — see resolveNpmAlias.
    const allDeps = Object.fromEntries(
      Object.entries(rawDeps).map(([key, raw]) => {
        const { name, spec } = resolveNpmAlias(key, typeof raw === "string" ? raw : "")
        return [name, spec]
      })
    )
    if (inNodeModules && typeof pkg.name === "string" && pkg.name.trim()) {
      const selfName = pkg.name.trim()
      const selfVersion = typeof pkg.version === "string" && pkg.version.trim() ? pkg.version.trim() : "*"
      const malicious = maliciousPackages.find((m) => m.name === selfName)
      if (malicious && isAffectedPackageVersion(malicious, selfVersion)) {
        findings.push({
          severity: malicious.severity as GitHubFinding["severity"],
          confidence: "high",
          type: "SUSPICIOUS_DEPENDENCY",
          file: filePath,
          package: selfName,
          description: `Known malicious package: ${selfName}`,
        })
      }
    }

    // Typosquat candidates each need a download count from npm so popular
    // legitimate packages (`preact`, `bcryptjs`, `recast`) are not flagged.
    // Skip this network lookup in offline mode; curated and OSV malicious lists
    // still run completely locally.
    const typosquatCandidates = offline
      ? []
      : Object.keys(allDeps)
          .filter((name) => !name.startsWith("@"))
          .map((name) => ({ name, typosquat: checkTyposquat(name) }))
          .filter((candidate): candidate is { name: string; typosquat: string } =>
            candidate.typosquat !== null
          )
    const downloadsByName = new Map(
      await Promise.all(
        typosquatCandidates.map(
          async ({ name }) => [name, await getNpmWeeklyDownloads(name)] as const
        )
      )
    )
    const typosquatOf = new Map(
      typosquatCandidates.map(({ name, typosquat }) => [name, typosquat])
    )

    for (const [name, declaredVersion] of Object.entries(allDeps)) {
      const malicious = maliciousPackages.find((m) => m.name === name)
      if (malicious && isAffectedPackageVersion(malicious, declaredVersion)) {
        findings.push({
          severity: malicious.severity as GitHubFinding["severity"],
          confidence: "high",
          type: "SUSPICIOUS_DEPENDENCY",
          file: filePath,
          package: name,
          description: `Known malicious package: ${name}`,
        })
      }

      const typosquat = typosquatOf.get(name)
      if (typosquat) {
        const weeklyDownloads = downloadsByName.get(name) ?? null
        const shouldFlag = weeklyDownloads === null || weeklyDownloads < NPM_HIGH_DOWNLOAD_THRESHOLD
        if (shouldFlag) {
          findings.push({
            severity: "medium",
            type: "TYPOSQUAT_PACKAGE",
            file: filePath,
            package: name,
            description: `Possible typosquat of "${typosquat}": ${name}`,
          })
        }
      }
    }
  } catch {
    // Invalid JSON, skip
  }

  return findings
}

function isAffectedPackageVersion(
  malicious: MaliciousPackage,
  declaredVersion: unknown
): boolean {
  const affected = malicious.versions ?? (malicious.version ? [malicious.version] : [])
  if (affected.length === 0) return true
  if (typeof declaredVersion !== "string") return false

  let specifier = declaredVersion.trim()
  if (specifier.startsWith("workspace:")) specifier = specifier.slice("workspace:".length)
  const npmAlias = specifier.match(/^npm:.+@([^@]+)$/)
  if (npmAlias) specifier = npmAlias[1]!

  return splitOnOr(specifier).some((part) => {
    const normalized = part.trim().replace(/^[=v~^\s]+/, "")
    return affected.includes(normalized)
  })
}

/**
 * An install script that reaches the network. Substring tests were too blunt:
 * `includes("http")` matched a docs URL in an echo, and bare `\bfetch\b`
 * matched script file names like `node scripts/fetch-schemas.js`.
 */
const NETWORK_IN_INSTALL_SCRIPT = /\b(?:curl|wget)\b|https?:\/\/|\bfetch\s*\(/

/**
 * An install script that executes code it builds or downloads at run time.
 *
 * Rated critical, and `includes("exec")` was enough to reach it, so
 * `npm exec`, `pnpm exec`, `yarn exec` and `nub exec --node fumadocs-mdx`
 * all qualified — a package manager running a local binary is the ordinary
 * shape of a postinstall. `includes("eval")` matched `evaluate`.
 *
 * What executes code built or fetched at run time: a shell `eval`, a runtime
 * given inline code (`node -e`, `deno eval`), a `child_process` call, an
 * `exec(` call rather than an `exec` subcommand, or a command substitution
 * feeding a download into the shell.
 */
/**
 * `node -e 'process.exit(0)'` as a lifecycle script is a deliberate no-op —
 * electron uses one to stop `npm install` doing anything — and it executes
 * nothing. Matching it on `node -e` alone made electron's root manifest a
 * critical finding.
 */
const INERT_INLINE_SCRIPT =
  /^(?:node|nodejs|bun|deno)\s+(?:-e|--eval)\s+(['"])\s*process\.exit\(\s*(?:\d+\s*)?\)\s*(?:;\s*)?\1$/

/**
 * Husky v8's documented CI-skip prepare idiom:
 * `node -e "try { require('husky').install() } catch (e) { ... }"`
 * Only exempted when no network, filesystem, process-spawning, or dynamic-eval
 * tokens appear in the snippet.
 */
function isBenignHuskyInline(script: string): boolean {
  const trimmed = script.trim()
  if (!/^(?:node|nodejs|bun|deno)\s+(?:-e|--eval)\s+/.test(trimmed)) return false
  if (!/['"]husky['"]/.test(trimmed)) return false
  return !/\b(?:child_process|exec|execSync|execFile|spawn|eval|Function|https?|fetch|net|dgram|fs|process\.env|Buffer\.from|atob)\b/i.test(
    trimmed
  )
}

const PM_BUILTIN_SUBCOMMANDS = new Set([
  "install", "i", "add", "remove", "rm", "uninstall", "dlx", "exec", "create",
  "init", "ci", "audit", "publish", "pack", "config", "set", "version", "login",
  "logout", "whoami", "link", "unlink", "outdated", "update", "upgrade", "list",
  "ls", "why", "info", "view", "run", "help", "cache", "store", "prune", "dedupe",
])

/** Shell command segments, keeping quoted arguments inside their command. */
function shellCommandSegments(content: string): string[] {
  const parts: string[] = []
  let start = 0
  let quote = ""
  for (let i = 0; i < content.length; i++) {
    const ch = content[i]!
    if (ch === "\\" && quote !== "'") { i++; continue }
    if (quote) {
      if (ch === quote) quote = ""
      continue
    }
    if (ch === "'" || ch === '"') { quote = ch; continue }
    if (ch === "#" && (i === 0 || /\s/.test(content[i - 1]!))) {
      parts.push(content.slice(start, i))
      while (i < content.length && content[i] !== "\n") i++
      start = i + 1
    } else if (";|&\n()".includes(ch)) {
      parts.push(content.slice(start, i))
      start = i + 1
    }
  }
  parts.push(content.slice(start))
  return parts
}

function shellCommandText(segment: string): string {
  // Skip shell control words and assignments before the command. Quoted
  // assignment values stay together, so MODE="local build" works too.
  const prefix = /^\s*(?:(?:if|elif|then|else|while|until|do|exec|command|env|!)\s+|[A-Za-z_][A-Za-z0-9_]*=(?:[^\s"']|"[^"]*"|'[^']*')*\s+)/
  let rest = segment
  for (;;) {
    const match = prefix.exec(rest)
    if (!match) return rest.trimStart()
    rest = rest.slice(match[0].length)
  }
}

const PACKAGE_SCRIPT_REF = new RegExp(
  String.raw`^(?:(npm|pnpm|yarn|bun)${SAME_LINE_GAP}(run(?:-script)?)${SAME_LINE_GAP}|(npm|pnpm|yarn)${SAME_LINE_GAP})`
)

/** Read one literal shell word; leave variable and command expansion unresolved. */
function literalShellWord(text: string, start: number): string | undefined {
  const parts: string[] = []
  let quote = ""
  for (let i = start; i < text.length; i++) {
    const ch = text[i]!
    if (ch === "\\" && quote !== "'") {
      const next = text[i + 1]
      if (next === "\n") { i++; continue }
      if (next === "\r" && text[i + 2] === "\n") { i += 2; continue }
      if (next === undefined) return undefined
      if (quote === '"' && !['$', '`', '"', "\\"].includes(next)) {
        parts.push(ch)
      } else {
        parts.push(next)
        i++
      }
      continue
    }
    if (quote) {
      if (ch === quote) { quote = ""; continue }
      if (quote === '"' && (ch === "$" || ch === "`")) return undefined
      parts.push(ch)
      continue
    }
    if (/\s/.test(ch) || ";&|<>()".includes(ch)) break
    if (ch === "'" || ch === '"') { quote = ch; continue }
    if (ch === "$" || ch === "`") return undefined
    parts.push(ch)
  }
  return quote ? undefined : parts.join("") || undefined
}

interface PackageScriptRef { name: string; npm: boolean }

function parsePackageScriptRefs(content: string): PackageScriptRef[] {
  const refs = new Map<string, PackageScriptRef>()
  for (const segment of shellCommandSegments(content)) {
    const command = shellCommandText(segment)
    const match = PACKAGE_SCRIPT_REF.exec(command)
    if (!match) continue
    const name = literalShellWord(command, match[0].length)
    if (!name) continue
    const explicit = !!match[2]
    const manager = match[1] ?? match[3]
    if (name.startsWith("-")) continue
    if (!explicit && manager === "npm" && !["test", "start", "stop", "restart"].includes(name)) continue
    if (!explicit && (PM_BUILTIN_SUBCOMMANDS.has(name) || (manager === "pnpm" && ["setup", "root", "bin", "env", "fetch", "deploy"].includes(name)))) continue
    refs.set(`${manager}\0${name}`, { name, npm: manager === "npm" })
  }
  return [...refs.values()]
}

function packageScriptNames(refs: readonly PackageScriptRef[], scripts?: ReadonlyMap<string, string>): string[] {
  const names = new Set<string>()
  for (const { name, npm } of refs) {
    names.add(name)
    if (npm && scripts?.has(name)) {
      names.add(`pre${name}`)
      names.add(`post${name}`)
    }
  }
  return [...names]
}

function extractPackageScriptRefs(content: string, scripts?: ReadonlyMap<string, string>): string[] {
  return packageScriptNames(parsePackageScriptRefs(content), scripts)
}

const DYNAMIC_EXECUTION_IN_INSTALL_SCRIPT =
  /(?:^|[\s;&|(`])eval[\s"'`$(]|(?:^|[\s;&|(`])(?:node|nodejs|bun|deno)\s+(?:-e\b|--eval\b|-p\b|--print\b|eval\b)|child_process|\bexec(?:Sync|File|FileSync)?\s*\(|\$\(\s*(?:curl|wget)\b/

// ─── Install hooks scored by capability ───────────────────────────────────────

export interface LocalScriptInvocation {
  target: string
  workingDir?: string
}

export interface LocalScriptEntry {
  sourceFile: string
  targets: string[]
  /** Folders the targets run from (repo or manifest root). */
  workingDirs?: string[]
  /** Exact (target, workingDir) pairs so shared hooks never mix folders across projects. */
  invocations?: LocalScriptInvocation[]
}

/**
 * An npm lifecycle script that runs on `npm install` (or local prepare /
 * prepublish). Having one is not a finding: native addons, platform-binary
 * launchers and build steps all use them. What a hook can do is the finding.
 */
export interface InstallHook {
  manifest: string
  hook: string
  command: string
  /** Repo paths the command runs with node/bun/deno/tsx or a script interpreter. */
  targets: string[]
}

const INSTALL_HOOK_NAMES = [
  "preinstall",
  "install",
  "postinstall",
  "prepublish",
  "preprepare",
  "prepare",
  "postprepare",
] as const
const MAX_INSTALL_HOOK_FILES = 20
const MAX_INSTALL_HOOK_IMPORT_DEPTH = 3

/**
 * Rules that recognise an install hook by its shape alone — a campaign's
 * `preinstall: node setup.mjs` — rather than by anything the hook does. The
 * shape is right, and pnpm's own `@pnpm/exe` has it: `preinstall: node
 * setup.js`, which links the platform binary into place. So these findings
 * are rated by what the script they run can do (see
 * `applyInstallHookCapabilities`).
 */
const INSTALL_HOOK_SHAPE_RULES = new Set(["SUPPLY_CHAIN_PREINSTALL_SETUP_DROPPER"])

function packageScriptCommands(names: string[], scripts: ReadonlyMap<string, string>): string[] {
  const commands: string[] = []
  const seen = new Set(names)
  const pending = names.map((name) => ({ name, depth: 0 }))
  for (let cursor = 0; cursor < pending.length; cursor++) {
    const { name, depth } = pending[cursor]!
    const script = scripts.get(name)
    if (script === undefined) continue
    commands.push(script)
    if (depth >= 32) continue
    for (const ref of extractPackageScriptRefs(script, scripts)) {
      if (seen.has(ref)) continue
      seen.add(ref)
      pending.push({ name: ref, depth: depth + 1 })
    }
  }
  return commands
}

export function readInstallHooks(
  content: string,
  manifest: string,
  resolveTargets = (command: string) => extractCommandTargetsWithMode(command, manifest, false, undefined, false)
): InstallHook[] {
  let scripts: Record<string, unknown>
  try {
    scripts = (JSON.parse(content) as { scripts?: Record<string, unknown> }).scripts ?? {}
  } catch {
    return []
  }
  const hooks: InstallHook[] = []
  for (const hook of INSTALL_HOOK_NAMES) {
    const command = scripts[hook]
    if (typeof command !== "string" || command.trim() === "") continue
    const targets = new Set<string>()
    const scriptMap = new Map(Object.entries(scripts).filter((entry): entry is [string, string] => typeof entry[1] === "string"))
    for (const script of packageScriptCommands([hook], scriptMap)) {
      for (const target of resolveTargets(script)) targets.add(target)
    }
    hooks.push({ manifest, hook, command, targets: [...targets] })
  }
  return hooks
}

const IMPORT_OR_REQUIRE = /\b(?:import|require)/g
const IMPORT_CLAUSE_CHAR = /[\w*{}\s,$]/

/**
 * The local paths `content.matchAll(LOCAL_IMPORT)` captures, with
 *
 *   LOCAL_IMPORT = /(?:\bimport\s+(?:[\w*{}\s,$]+\s+from\s+)?|\bimport\s*\(\s*|\brequire\s*\(\s*)['"](\.{1,2}\/[^'"]+)['"]/g
 *
 * in linear time. The import clause, its spaces and `from` all match the
 * clause class, so the regex split a run of them every way it could: 4 KB of
 * spaces after `import` took 33 s. Here the clause is the whole run of clause
 * characters after `import`, which is what the regex needs anyway because a
 * quote must follow it, and its shape is checked once. Runs, the next quote
 * and the next non-space are each found once and reused for every `import`
 * or `require` that shares them.
 */
export function localImportPaths(content: string): string[] {
  const paths: string[] = []
  const isSpace = (i: number) => isRegexWhitespace(content[i])
  const isQuote = (i: number) => content[i] === "'" || content[i] === '"'

  // The end of the run of clause characters that `from` is in.
  let runFrom = -1
  let runEnd = -1
  const clauseRunEnd = (from: number): number => {
    if (from < runFrom || from > runEnd) {
      runFrom = from
      runEnd = from
      while (runEnd < content.length && IMPORT_CLAUSE_CHAR.test(content[runEnd]!)) runEnd++
    }
    return runEnd
  }
  let spaceFrom = -1
  let nonSpace = -1
  const nextNonSpace = (from: number): number => {
    if (from < spaceFrom || from > nonSpace) {
      spaceFrom = from
      nonSpace = from
      while (nonSpace < content.length && isSpace(nonSpace)) nonSpace++
    }
    return nonSpace
  }
  // -1 once no quote is left after quoteFrom.
  let quoteFrom = Infinity
  let quoteAt = -1
  const nextQuote = (from: number): number => {
    if (from < quoteFrom || (quoteAt !== -1 && from > quoteAt)) {
      quoteFrom = from
      quoteAt = from
      while (quoteAt < content.length && !isQuote(quoteAt)) quoteAt++
      if (quoteAt === content.length) quoteAt = -1
    }
    return quoteAt
  }
  // The trailing spaces of a clause run, kept per run.
  let spacesRunEnd = -1
  let spacesStart = -1

  // `['"](\.{1,2}\/[^'"]+)['"]` at a quote: the end of the match, or -1.
  // The path starts after the quote.
  let pathStart = -1
  const specifier = (quote: number): number => {
    if (!isQuote(quote)) return -1
    pathStart = quote + 1
    const slash = content.startsWith("./", quote + 1)
      ? quote + 2
      : content.startsWith("../", quote + 1)
        ? quote + 3
        : -1
    if (slash === -1) return -1
    // `[^'"]+`: at least one character before the closing quote.
    const close = nextQuote(slash + 1)
    return close === -1 || close === slash + 1 ? -1 : close + 1
  }
  // `\s+(?:[\w*{}\s,$]+\s+from\s+)?` from `start`, then a quote.
  const importClause = (start: number): number => {
    if (!isSpace(start)) return -1
    const end = clauseRunEnd(start)
    if (!isQuote(end)) return -1
    if (nextNonSpace(start) < end) {
      // `\s [clause]+ \s from \s+`: the run's last word is `from`, after a
      // space, with at least one clause character between it and `import`.
      if (spacesRunEnd !== end) {
        spacesRunEnd = end
        spacesStart = end
        while (spacesStart > start && isSpace(spacesStart - 1)) spacesStart--
      }
      const fromAt = spacesStart - 4
      if (
        spacesStart === end ||
        fromAt - 1 < start + 2 ||
        content.slice(fromAt, spacesStart) !== "from" ||
        !isSpace(fromAt - 1)
      ) {
        return -1
      }
    }
    return specifier(end)
  }
  // `\s*\(\s*` from `start`, then the specifier.
  const callArgument = (start: number): number => {
    const paren = nextNonSpace(start)
    if (content[paren] !== "(") return -1
    return specifier(nextNonSpace(paren + 1))
  }

  IMPORT_OR_REQUIRE.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = IMPORT_OR_REQUIRE.exec(content)) !== null) {
    const at = match.index
    const after = at + match[0].length
    let end = -1
    if (match[0] === "import") {
      end = importClause(after)
      if (end === -1) end = callArgument(after)
    } else {
      end = callArgument(after)
    }
    if (end === -1) {
      IMPORT_OR_REQUIRE.lastIndex = at + 1
      continue
    }
    paths.push(content.slice(pathStart, end - 1))
    IMPORT_OR_REQUIRE.lastIndex = end
  }
  IMPORT_OR_REQUIRE.lastIndex = 0
  return paths
}
const LOCAL_SHELL_INCLUDE =
  /(?:^|[\n;&|])[ \t]*(?:source|\.)[ \t]+["']?(\.{1,2}\/[^\s"'`&|;<>()]+)["']?/g
const IMPORT_EXTENSIONS = ["", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", "/index.js", "/index.mjs", "/index.cjs", "/index.ts"]

const MAX_BARE_IMPORTS_PER_FILE = 128
const MAX_BARE_IMPORT_MANIFESTS = 32
const MAX_CACHED_BARE_MANIFESTS = 512
const MAX_NODE_MODULES_WALK_DEPTH = 16
const MAX_IMPORT_CLAUSE_SCAN = 4096
const VALID_SCOPED_BARE_SPEC = /^@[a-z0-9._-]+\/[a-z0-9._-]+(?:\/[a-zA-Z0-9._/-]+)?$/i
const VALID_UNSCOPED_BARE_SPEC = /^[a-z0-9._-]+(?:\/[a-zA-Z0-9._/-]+)?$/i

// Static, runtime-independent set of bare Node.js built-in specifiers
// (`module.isBuiltin(spec)` without `node:` prefix). Scheme-only built-ins
// like `node:sqlite`, `node:sea`, and `node:test` are excluded here because
// bare `import "sqlite"` resolves to `node_modules/sqlite`.
const NODE_BUILTIN_MODULES: ReadonlySet<string> = new Set([
  "_http_agent",
  "_http_client",
  "_http_common",
  "_http_incoming",
  "_http_outgoing",
  "_http_server",
  "_stream_duplex",
  "_stream_passthrough",
  "_stream_readable",
  "_stream_transform",
  "_stream_wrap",
  "_stream_writable",
  "_tls_common",
  "_tls_wrap",
  "assert",
  "assert/strict",
  "async_hooks",
  "buffer",
  "child_process",
  "cluster",
  "console",
  "constants",
  "crypto",
  "dgram",
  "diagnostics_channel",
  "dns",
  "dns/promises",
  "domain",
  "events",
  "fs",
  "fs/promises",
  "http",
  "http2",
  "https",
  "inspector",
  "inspector/promises",
  "module",
  "net",
  "os",
  "path",
  "path/posix",
  "path/win32",
  "perf_hooks",
  "process",
  "punycode",
  "querystring",
  "readline",
  "readline/promises",
  "repl",
  "stream",
  "stream/consumers",
  "stream/promises",
  "stream/web",
  "string_decoder",
  "sys",
  "timers",
  "timers/promises",
  "tls",
  "trace_events",
  "tty",
  "url",
  "util",
  "util/types",
  "v8",
  "vm",
  "wasi",
  "worker_threads",
  "zlib",
])

export interface BareImportRef {
  spec: string
  kind: "esm" | "cjs"
}

function isUnderNodeModules(path: string): boolean {
  return path
    .replace(/\\/g, "/")
    .split("/")
    .some((segment) => canonicalizePathSegment(segment) === "node_modules")
}

function isValidBareSpecifier(raw: string): boolean {
  if (!raw || raw.length > 256) return false
  const ch0 = raw[0]!
  if (ch0 === "." || ch0 === "/" || ch0 === "#" || ch0 === "\\") return false
  if (raw.includes(":") || raw.includes("..") || raw.includes("//") || /[\s\0?#]/.test(raw)) return false
  const valid = ch0 === "@" ? VALID_SCOPED_BARE_SPEC.test(raw) : VALID_UNSCOPED_BARE_SPEC.test(raw)
  if (!valid) return false
  const parts = raw.split("/")
  for (const seg of parts) {
    if (!seg || seg === "." || seg === "..") return false
  }
  if (NODE_BUILTIN_MODULES.has(raw)) return false
  return true
}

function isIdentStart(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36
  )
}

function isIdentPart(code: number): boolean {
  return isIdentStart(code) || (code >= 48 && code <= 57)
}

/**
 * Linear-time lexical extraction of bare JS/TS package imports preserving
 * whether each import is ESM (`import`/`export`/`import()`) or CJS (`require()`).
 * Skips comments, unrelated string/template literals, TypeScript type-only
 * declarations (`import type` / `export type`), and Node.js built-ins.
 */
export function bareImportRefs(content: string): BareImportRef[] {
  const refs: BareImportRef[] = []
  const seen = new Set<string>()
  const len = content.length

  const record = (spec: string, kind: "esm" | "cjs") => {
    if (!isValidBareSpecifier(spec)) return
    const key = `${kind}\0${spec}`
    if (seen.has(key)) return
    seen.add(key)
    refs.push({ spec, kind })
  }

  const skipWsAndComments = (pos: number): number => {
    while (pos < len) {
      const ch = content[pos]!
      if (isRegexWhitespace(ch)) {
        pos++
        continue
      }
      if (ch === "/" && pos + 1 < len) {
        const next = content[pos + 1]!
        if (next === "/") {
          pos += 2
          while (pos < len && content[pos] !== "\n" && content[pos] !== "\r") pos++
          continue
        }
        if (next === "*") {
          pos += 2
          while (pos + 1 < len && !(content[pos] === "*" && content[pos + 1] === "/")) pos++
          pos = pos + 1 < len ? pos + 2 : len
          continue
        }
      }
      break
    }
    return pos
  }

  const readStringLiteral = (pos: number): { value: string; next: number } | null => {
    if (pos >= len) return null
    const quote = content[pos]!
    if (quote !== "'" && quote !== '"') return null
    let i = pos + 1
    while (i < len) {
      const ch = content[i]!
      if (ch === "\\") {
        i += 2
        continue
      }
      if (ch === "\n" || ch === "\r") return null
      if (ch === quote) {
        return { value: content.slice(pos + 1, i), next: i + 1 }
      }
      i++
    }
    return null
  }

  const skipTemplateLiteral = (pos: number): number => {
    let i = pos + 1
    while (i < len) {
      const ch = content[i]!
      if (ch === "\\") {
        i += 2
        continue
      }
      if (ch === "`") return i + 1
      i++
    }
    return len
  }

  // Scan an import/export clause after `import`/`export` up to `from <string>`.
  const scanClauseToFrom = (start: number): { value: string; next: number } | null => {
    let pos = start
    const limit = Math.min(len, start + MAX_IMPORT_CLAUSE_SCAN)
    let braceDepth = 0
    while (pos < limit) {
      pos = skipWsAndComments(pos)
      if (pos >= limit) return null
      const ch = content[pos]!
      if (ch === "{") {
        braceDepth++
        pos++
        continue
      }
      if (ch === "}") {
        if (braceDepth > 0) braceDepth--
        else return null
        pos++
        continue
      }
      if (ch === "," || ch === "*") {
        pos++
        continue
      }
      if (ch === ";" || ch === "(" || ch === ")" || ch === "=" || ch === "'") return null
      if (ch === '"' || ch === "`") return null
      const code = content.charCodeAt(pos)
      if (!isIdentStart(code)) return null
      const idStart = pos
      pos++
      while (pos < limit && isIdentPart(content.charCodeAt(pos))) pos++
      if (braceDepth === 0 && content.slice(idStart, pos) === "from") {
        const afterFrom = skipWsAndComments(pos)
        const str = readStringLiteral(afterFrom)
        if (str) return str
        return null
      }
    }
    return null
  }

  let prevNonWsChar = ""
  let i = 0
  while (i < len && refs.length < MAX_BARE_IMPORTS_PER_FILE) {
    const ch = content[i]!
    if (isRegexWhitespace(ch)) {
      i++
      continue
    }
    if (ch === "/" && i + 1 < len) {
      const next = content[i + 1]!
      if (next === "/") {
        i += 2
        while (i < len && content[i] !== "\n" && content[i] !== "\r") i++
        continue
      }
      if (next === "*") {
        i += 2
        while (i + 1 < len && !(content[i] === "*" && content[i + 1] === "/")) i++
        i = i + 1 < len ? i + 2 : len
        continue
      }
    }
    if (ch === "'" || ch === '"') {
      const str = readStringLiteral(i)
      i = str ? str.next : i + 1
      prevNonWsChar = ch
      continue
    }
    if (ch === "`") {
      i = skipTemplateLiteral(i)
      prevNonWsChar = "`"
      continue
    }
    const code = content.charCodeAt(i)
    if (!isIdentStart(code)) {
      prevNonWsChar = ch
      i++
      continue
    }
    const wordStart = i
    i++
    while (i < len && isIdentPart(content.charCodeAt(i))) i++
    const word = content.slice(wordStart, i)
    const isMemberAccess = prevNonWsChar === "."
    prevNonWsChar = word[word.length - 1]!

    if (isMemberAccess) continue

    if (word === "require") {
      const after = skipWsAndComments(i)
      if (content[after] === "(") {
        const argPos = skipWsAndComments(after + 1)
        const str = readStringLiteral(argPos)
        if (str) {
          const afterStr = skipWsAndComments(str.next)
          if (content[afterStr] === ")") {
            record(str.value, "cjs")
            i = afterStr + 1
            prevNonWsChar = ")"
          }
        }
      }
      continue
    }

    if (word === "import") {
      const after = skipWsAndComments(i)
      if (after >= len) break
      const nextCh = content[after]!
      if (nextCh === "(") {
        const argPos = skipWsAndComments(after + 1)
        const str = readStringLiteral(argPos)
        if (str) {
          const afterStr = skipWsAndComments(str.next)
          if (content[afterStr] === ")" || content[afterStr] === ",") {
            record(str.value, "esm")
            i = afterStr + 1
            prevNonWsChar = content[afterStr]!
          }
        }
        continue
      }
      if (nextCh === "'" || nextCh === '"') {
        const str = readStringLiteral(after)
        if (str) {
          record(str.value, "esm")
          i = str.next
          prevNonWsChar = nextCh
        }
        continue
      }
      // Skip TypeScript `import type { ... } from "p"` / `import type Foo from "p"`
      // while still allowing `import type from "p"` (default binding named `type`).
      if (
        content.startsWith("type", after) &&
        !isIdentPart(content.charCodeAt(after + 4) || 0)
      ) {
        const afterType = skipWsAndComments(after + 4)
        const isDefaultImportNamedType =
          content.startsWith("from", afterType) &&
          !isIdentPart(content.charCodeAt(afterType + 4) || 0)
        if (
          !isDefaultImportNamedType &&
          afterType < len &&
          (content[afterType] === "{" ||
            content[afterType] === "*" ||
            isIdentStart(content.charCodeAt(afterType)))
        ) {
          const skipped = scanClauseToFrom(afterType)
          if (skipped) {
            i = skipped.next
            prevNonWsChar = content[skipped.next - 1]!
          }
          continue
        }
      }
      if (nextCh === "{" || nextCh === "*" || isIdentStart(content.charCodeAt(after))) {
        const found = scanClauseToFrom(after)
        if (found) {
          record(found.value, "esm")
          i = found.next
          prevNonWsChar = content[found.next - 1]!
        }
      }
      continue
    }

    if (word === "export") {
      const after = skipWsAndComments(i)
      if (after >= len) break
      const nextCh = content[after]!
      if (
        content.startsWith("type", after) &&
        !isIdentPart(content.charCodeAt(after + 4) || 0)
      ) {
        const afterType = skipWsAndComments(after + 4)
        if (afterType < len && (content[afterType] === "{" || content[afterType] === "*")) {
          const skipped = scanClauseToFrom(afterType)
          if (skipped) {
            i = skipped.next
            prevNonWsChar = content[skipped.next - 1]!
          }
        }
        continue
      }
      if (nextCh === "{" || nextCh === "*") {
        const found = scanClauseToFrom(after)
        if (found) {
          record(found.value, "esm")
          i = found.next
          prevNonWsChar = content[found.next - 1]!
        }
      }
    }
  }
  return refs
}

/**
 * Bare JS/TS package specifiers imported via `import ... from 'pkg'`,
 * `import 'pkg'`, `export ... from 'pkg'`, `import('pkg')`, or
 * `require('pkg')`, extracted in linear time (bounded per file).
 */
export function bareImportSpecifiers(content: string): string[] {
  const specs: string[] = []
  const seen = new Set<string>()
  for (const ref of bareImportRefs(content)) {
    if (!seen.has(ref.spec)) {
      seen.add(ref.spec)
      specs.push(ref.spec)
    }
  }
  return specs
}

function parseBareSpecifier(spec: string): { pkgName: string; subpath: string } | null {
  if (!isValidBareSpecifier(spec)) return null
  const parts = spec.split("/")
  if (spec.startsWith("@")) {
    if (parts.length < 2) return null
    return { pkgName: `${parts[0]}/${parts[1]}`, subpath: parts.slice(2).join("/") }
  }
  return { pkgName: parts[0]!, subpath: parts.slice(1).join("/") }
}

function recordNodeModulesDirs(
  path: string,
  dirs: Set<string>,
  canonical = false,
  includeLeaf = false
): void {
  const segs = path.split("/")
  const limit = includeLeaf ? segs.length : segs.length - 1
  for (let i = 0; i < limit; i++) {
    if (canonicalizePathSegment(segs[i]!) === "node_modules") {
      const prefix = segs.slice(0, i + 1).join("/")
      dirs.add(canonical ? canonicalizeRelPath(prefix) : prefix)
    }
  }
}

function nodeModulesAncestors(
  dir: string,
  existingDirs?: ReadonlySet<string>,
  canonical = false
): string[] {
  const out: string[] = []
  let current = dir
  for (let step = 0; step < MAX_NODE_MODULES_WALK_DEPTH; step++) {
    const nm = current ? `${current}/node_modules` : "node_modules"
    const key = canonical ? canonicalizeRelPath(nm) : nm
    if (!existingDirs || existingDirs.has(key)) out.push(nm)
    if (current === "") break
    const slash = current.lastIndexOf("/")
    current = slash === -1 ? "" : current.slice(0, slash)
  }
  return out
}

interface ParsedPackageManifest {
  hasExports: boolean
  exportsField: unknown
  main?: string
  module?: string
}

interface CachedPackageManifest {
  content: string
  parsed: ParsedPackageManifest | null
}

function parsePackageManifest(
  cacheKey: string,
  manifestContent: string,
  cache?: Map<string, CachedPackageManifest>
): ParsedPackageManifest | null {
  const cached = cache?.get(cacheKey)
  if (cached && cached.content === manifestContent) return cached.parsed
  let parsed: ParsedPackageManifest | null = null
  try {
    const obj = JSON.parse(manifestContent)
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      const rec = obj as Record<string, unknown>
      parsed = {
        // Node treats top-level `"exports": null` as absent (falls back to `main`),
        // whereas nested `null` values like `{ ".": null }` remain explicit blocks.
        hasExports:
          Object.prototype.hasOwnProperty.call(rec, "exports") &&
          rec.exports !== undefined &&
          rec.exports !== null,
        exportsField: rec.exports,
        ...(typeof rec.main === "string" && rec.main.trim() ? { main: rec.main.trim() } : {}),
        ...(typeof rec.module === "string" && rec.module.trim() ? { module: rec.module.trim() } : {}),
      }
    }
  } catch {
    parsed = null
  }
  cache?.set(cacheKey, { content: manifestContent, parsed })
  return parsed
}

/**
 * Validate a Node `exports` target: must be a relative `"./..."` path with no
 * empty/`.`/`..`/`node_modules` segments, percent-encoded dot/slash tricks, or
 * escapes outside `pkgRoot`.
 */
function resolveExportTarget(pkgRoot: string, rawTarget: string): string | null {
  if (!rawTarget.startsWith("./") || rawTarget.length > 512) return null
  if (/[\\\0]|%2e|%2f|%5c|\/\//i.test(rawTarget)) return null
  const tail = rawTarget.slice(2)
  if (!tail) return null
  const segs = tail.split("/")
  for (const seg of segs) {
    if (!seg || seg === "." || seg === ".." || canonicalizePathSegment(seg) === "node_modules") {
      return null
    }
  }
  const resolved = resolveRepoPath(pkgRoot, rawTarget)
  if (!resolved || !resolved.startsWith(`${pkgRoot}/`)) return null
  return resolved
}

/** Validate legacy `main` / `module` target: must stay inside `pkgRoot`. */
function resolveMainTarget(pkgRoot: string, rawTarget: string): string | null {
  if (!rawTarget || rawTarget.length > 512 || rawTarget.includes("\0")) return null
  const resolved = resolveRepoPath(pkgRoot, rawTarget)
  if (!resolved) return null
  if (resolved !== pkgRoot && !resolved.startsWith(`${pkgRoot}/`)) return null
  return resolved
}

const ESM_EXPORT_CONDITIONS: ReadonlySet<string> = new Set(["import", "node", "default"])
const CJS_EXPORT_CONDITIONS: ReadonlySet<string> = new Set(["require", "node", "default"])

function resolveConditionalExportValue(
  value: unknown,
  conditions: ReadonlySet<string>,
  out: string[],
  depth = 0
): boolean {
  if (depth > 6 || out.length >= 8) return false
  if (value === null) return true
  if (typeof value === "string") {
    if (value && !out.includes(value)) out.push(value)
    return true
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      if (resolveConditionalExportValue(item, conditions, out, depth + 1)) return true
    }
    return false
  }
  if (value && typeof value === "object") {
    for (const [cond, nested] of Object.entries(value as Record<string, unknown>)) {
      if (!conditions.has(cond)) continue
      if (resolveConditionalExportValue(nested, conditions, out, depth + 1)) return true
    }
  }
  return false
}

function extractPackageEntryPoints(
  manifest: ParsedPackageManifest,
  pkgRoot: string,
  subpath: string,
  kind: "esm" | "cjs"
): { targets: string[]; allowFallback: boolean } {
  const conditions = kind === "cjs" ? CJS_EXPORT_CONDITIONS : ESM_EXPORT_CONDITIONS
  if (manifest.hasExports) {
    const exp = manifest.exportsField
    const rawTargets: string[] = []
    if (typeof exp === "string") {
      if (subpath === "") rawTargets.push(exp)
    } else if (Array.isArray(exp)) {
      if (subpath === "") resolveConditionalExportValue(exp, conditions, rawTargets)
    } else if (exp && typeof exp === "object") {
      const expObj = exp as Record<string, unknown>
      const keys = Object.keys(expObj)
      const isSubpathMap = keys.some((key) => key.startsWith("."))
      if (!isSubpathMap) {
        if (subpath === "") resolveConditionalExportValue(expObj, conditions, rawTargets)
      } else {
        const targetKey = subpath === "" ? "." : `./${subpath}`
        if (Object.prototype.hasOwnProperty.call(expObj, targetKey)) {
          resolveConditionalExportValue(expObj[targetKey], conditions, rawTargets)
        } else {
          // Bounded Node subpath pattern match (`./*`, `./lib/*.js`): longest
          // prefix wins, then longest suffix.
          let bestKey: string | null = null
          let bestPrefixLen = -1
          let bestSuffixLen = -1
          let bestMatch = ""
          for (const key of keys) {
            const star = key.indexOf("*")
            if (star === -1 || key.indexOf("*", star + 1) !== -1) continue
            const prefix = key.slice(0, star)
            const suffix = key.slice(star + 1)
            if (
              targetKey.length >= prefix.length + suffix.length &&
              targetKey.startsWith(prefix) &&
              targetKey.endsWith(suffix)
            ) {
              if (
                prefix.length > bestPrefixLen ||
                (prefix.length === bestPrefixLen && suffix.length > bestSuffixLen)
              ) {
                bestKey = key
                bestPrefixLen = prefix.length
                bestSuffixLen = suffix.length
                bestMatch = targetKey.slice(prefix.length, targetKey.length - suffix.length)
              }
            }
          }
          if (bestKey !== null) {
            const matchedTemplates: string[] = []
            resolveConditionalExportValue(expObj[bestKey], conditions, matchedTemplates)
            for (const tmpl of matchedTemplates) {
              rawTargets.push(tmpl.replaceAll("*", bestMatch))
            }
          }
        }
      }
    }
    const resolved: string[] = []
    for (const raw of rawTargets) {
      if (raw.includes("*")) continue
      const target = resolveExportTarget(pkgRoot, raw)
      if (target && !resolved.includes(target)) resolved.push(target)
    }
    return { targets: resolved, allowFallback: false }
  }

  const targets: string[] = []
  if (subpath === "" && manifest.main) {
    // Node loads `main` (ignoring bundler-only `module` fields) when `exports` is absent.
    const target = resolveMainTarget(pkgRoot, manifest.main)
    if (target) targets.push(target)
  }
  return { targets, allowFallback: true }
}

function toProjectRootIndex(
  projectRoots?: ProjectRootIndex | readonly string[]
): ProjectRootIndex {
  if (!projectRoots) return EMPTY_PROJECT_ROOT_INDEX
  return Array.isArray(projectRoots)
    ? createProjectRootIndex(projectRoots)
    : (projectRoots as ProjectRootIndex)
}

interface ParsedScriptRefs {
  imports: string[]
  bareImports: BareImportRef[]
  isShell: boolean
  shellIncludes: string[]
  rawCommands: string[]
  /** See `ImportLookups`, one per tree lookup function. */
  importLookups?: WeakMap<(path: string) => boolean, ImportLookups>
  /** `shellIncludes` then `rawCommands`, built once. */
  shellRefs?: Array<{ ref: string; include: boolean }>
  /** See `ShellLookups`, one per tree lookup function. */
  shellLookups?: WeakMap<(path: string) => boolean, ShellLookups>
}

/**
 * Shell refs of a script that can point at a file in the tree (`live`, by
 * index into `shellRefs`), and where each resolves from the bases that don't
 * depend on the working dir (the script's folder, its project root, the
 * tree root): a path, `null` for nothing, or `undefined` before the first
 * lookup. `contents` and `size` record the read files the `null` results
 * were checked against.
 */
interface ShellLookups {
  live: number[]
  fromScript: Array<string | null | undefined>
  /**
   * Per working dir: the live refs (by position in `live`) found from it,
   * and whether a lookup was refused while building that, so a walk that
   * uses it is incomplete.
   */
  fromCwd: Map<string, { hits: Map<number, string>; partial: boolean }>
  /** `live` refs split for joining to a working dir, when a tree is known. */
  splits?: Array<{ up: number; rest: string }>
  /** Per live ref: its file name may match another spelling (1), and its own first folder may pass a symlink (2). */
  lookupHints?: Uint8Array
  /** Per working dir: the files the script's refs led to, and whether that was partial. */
  expanded: Map<string, { children: string[]; partial: boolean }>
  /**
   * Live refs that name a tree path from some working dir, keyed by
   * `${up}\0${dir the ref must be joined to}`, with the `up` counts used.
   * Built once per script, so a working dir only checks refs that can hit.
   */
  byDir?: { index: Map<string, Array<{ k: number; rest: string }>>; ups: number[] }
  contents?: ReadonlyMap<string, string>
  size: number
}

/**
 * File names in a scanned tree, per tree lookup function. A shell ref whose
 * last segment matches no file or symlink in the tree can't lead anywhere,
 * so the walk skips it without a lookup.
 */
const TREE_NAMES = new WeakMap<(path: string) => boolean, TreeNames>()

interface TreeNames {
  names: Set<string>
  /** Tree paths (files and symlinks) by file name. */
  byName: Map<string, string[]>
  /** Committed `node_modules` directory prefixes in this tree (empty for most repos). */
  nodeModulesDirs: ReadonlySet<string>
  canonical: boolean
  /** Symlink and other-spelling lookups made so far in this scan. */
  resolverCalls: number
  /** Whether the scan's symlink lookups have used up MAX_SYMLINK_LOOKUP_CHARS. */
  symlinkBudgetSpent: () => boolean
  /**
   * Whether a symlink or other-spelling lookup could find anything for this
   * path. Lookups that can't are skipped and don't count toward the budget.
   */
  mayResolve: (path: string) => boolean
  /** False when the tree has no symlinks and paths match exactly (GitHub). */
  anyLookups: boolean
  /** The symlink half of `mayResolve`: this path may pass through a symlink. */
  firstFolderMayResolve: (path: string) => boolean
  /** `mayResolve`, split: a path with this file name may match another spelling. */
  nameMayResolve: (path: string) => boolean
}

// Symlink and other-spelling lookups one scan makes while following scripts.
// Each walks the path's folders, so many working dirs times many refs adds
// up. Past this, walks count as incomplete instead.
const MAX_RESOLVER_CALLS_PER_SCAN = 20_000

// Characters of paths one scan looks up through symlinks. A lookup costs
// about its path's length, and the call budget above doesn't bound that: a
// ref can be a long path. 20,000 lookups of 100-character paths, each passing
// several symlinks, stay well under it; past it, walks count as incomplete.
const MAX_SYMLINK_LOOKUP_CHARS = 32_000_000

/** Whether the scan's lookup budget is spent, by count or by symlink work. */
function lookupBudgetSpent(tree: TreeNames): boolean {
  return tree.resolverCalls >= MAX_RESOLVER_CALLS_PER_SCAN || tree.symlinkBudgetSpent()
}

interface SymlinkNode {
  children: Map<string, SymlinkNode>
  /** Set when the folders down to here are a symlink: its target, or `null` outside the tree. */
  target?: string | null
}

function addSymlinkPath(tree: SymlinkNode, parts: readonly string[], target: string | null): void {
  let node = tree
  for (const part of parts) {
    let child = node.children.get(part)
    if (!child) {
      child = { children: new Map() }
      node.children.set(part, child)
    }
    node = child
  }
  node.target = target
}

/**
 * A shell ref as "go up `up` folders, then `rest`", so it can be joined to
 * any working dir without re-parsing. `null` for refs that can't name a file
 * in the tree (absolute, `~`, URLs).
 */
function splitShellRef(raw: string): { up: number; rest: string } | null {
  const target = trimTrailing(raw, "\\")
  if (!target || /^[-/~$]/.test(target) || target.includes("://")) return null
  let up = 0
  const segments: string[] = []
  for (const segment of target.split("/")) {
    if (segment === "" || segment === ".") continue
    if (segment === "..") {
      if (segments.length > 0) segments.pop()
      else up++
    } else {
      segments.push(segment)
    }
  }
  return segments.length > 0 ? { up, rest: segments.join("/") } : null
}

function parentFolder(dir: string, up: number): string | null {
  let current = dir
  for (let i = 0; i < up; i++) {
    if (current === "") return null
    const slash = current.lastIndexOf("/")
    current = slash === -1 ? "" : current.slice(0, slash)
  }
  return current
}

/** First non-empty segment of `canonicalizeRelPath(path)`, without building all of it. */
function firstCanonicalSegment(path: string): string {
  for (const segment of path.replace(/\\/g, "/").split("/")) {
    const canonical = canonicalizePathSegment(segment)
    if (canonical) return canonical
  }
  return ""
}

/** Last segment of `canonicalizeRelPath(path)`, or "" when it would be dropped. */
function lastCanonicalSegment(path: string): string {
  const normalized = path.replace(/\\/g, "/")
  return canonicalizePathSegment(normalized.slice(normalized.lastIndexOf("/") + 1))
}

function treeBaseName(path: string, canonical: boolean): string {
  const trimmed = trimTrailing(path, "/")
  const base = trimmed.slice(trimmed.lastIndexOf("/") + 1)
  return canonical ? canonicalizePathSegment(base) : base
}

/**
 * Which imports of a script (by index) resolve to no file in the tree:
 * 1 = none, 2 = found, 3 = none by exact path (past `MAX_RESOLVED_REFS`, so
 * symlinks and other spellings weren't tried). The tree doesn't change during a scan, so later walks
 * skip the lookups for imports that already led nowhere. Read files can
 * still be added between walks, so `contents` and `size` record the read
 * files those imports were last checked against.
 */
interface ImportLookups {
  result: Uint8Array
  contents?: ReadonlyMap<string, string>
  size: number
}

function parseScriptRefs(
  path: string,
  content: string,
  cache?: Map<string, ParsedScriptRefs>
): ParsedScriptRefs {
  const cached = cache?.get(path)
  if (cached) return cached
  const imports = [...new Set(localImportPaths(content))]
  const bareImports = bareImportRefs(content)
  const isShell = /\.sh$/i.test(path) || !path.includes(".") || content.startsWith("#!")
  let shellIncludes: string[] = []
  let rawCommands: string[] = []
  if (isShell) {
    const cleaned = stripShellCommentLines(content)
    shellIncludes = [...new Set([...cleaned.matchAll(LOCAL_SHELL_INCLUDE)].map((m) => m[1]!))]
    rawCommands = [...new Set(extractRawCommandTargets(cleaned, path, false, false))]
  }
  const parsed: ParsedScriptRefs = { imports, bareImports, isShell, shellIncludes, rawCommands }
  cache?.set(path, parsed)
  return parsed
}

function entryInvocations(
  entry: LocalScriptEntry,
  defaultWorkingDirs?: readonly string[]
): LocalScriptInvocation[] {
  if (entry.invocations && entry.invocations.length > 0) return entry.invocations
  const dirs =
    entry.workingDirs && entry.workingDirs.length > 0
      ? entry.workingDirs
      : defaultWorkingDirs && defaultWorkingDirs.length > 0
        ? defaultWorkingDirs
        : [undefined]
  const out: LocalScriptInvocation[] = []
  for (const target of entry.targets) {
    for (const workingDir of dirs) {
      out.push(workingDir !== undefined ? { target, workingDir } : { target })
    }
  }
  return out
}

// How many queued script references one closure walk keeps. Only files with
// content count toward the expansion limit, so references to files that
// aren't there can't push the real one out; this cap keeps a script with tens
// of thousands of references from making the walk itself slow.
const MAX_CLOSURE_PENDING = 1_024
// Following symlinks and other spellings costs more than an exact lookup, so
// only the first references of each kind in a script get it. A later one
// that isn't found by exact path marks the walk as incomplete.
const MAX_RESOLVED_REFS = 1_024
// Times per walk a file already followed is followed again from another
// working dir it runs in.
const MAX_EXTRA_EXPANSIONS = 256

function shellLookupsFor(
  parsed: ParsedScriptRefs,
  refs: ReadonlyArray<{ ref: string; include: boolean }>,
  inRepository: (path: string) => boolean
): ShellLookups {
  parsed.shellLookups ??= new WeakMap()
  let shell = parsed.shellLookups.get(inRepository)
  if (shell) return shell
  const tree = TREE_NAMES.get(inRepository)
  const live: number[] = []
  const splits: Array<{ up: number; rest: string }> = []
  // Refs that split the same way (`./a/../run.sh` and `./run.sh`) resolve
  // the same way, so only the first is kept.
  const seenSplits = new Set<string>()
  for (let i = 0; i < refs.length; i++) {
    if (!tree) {
      live.push(i)
      continue
    }
    // Split the ref the same way it is resolved, so a trailing backslash or
    // `./a/..` doesn't change which file name is checked.
    const split = splitShellRef(refs[i]!.ref)
    if (!split || !tree.names.has(treeBaseName(split.rest, tree.canonical))) continue
    const key = `${refs[i]!.include ? 1 : 0}\0${split.up}\0${split.rest}`
    if (seenSplits.has(key)) continue
    seenSplits.add(key)
    live.push(i)
    splits.push(split)
  }
  shell = { live, fromScript: new Array(live.length), fromCwd: new Map(), expanded: new Map(), size: -1 }
  if (tree) {
    shell.splits = splits
    shell.lookupHints = new Uint8Array(splits.length)
    // Hint 2 is exact for the candidate `rest` itself, which is what a ref
    // becomes when it climbs all the way out of the working dir.
    splits.forEach((split, k) => {
      shell!.lookupHints![k] =
        (tree.nameMayResolve(split.rest) ? 1 : 0) | (tree.firstFolderMayResolve(split.rest) ? 2 : 0)
    })
    // For each tree path with a matching name, walk its suffixes: a suffix
    // equal to a ref's `rest` means the ref names that path when joined to
    // the folder before the suffix. This costs tree paths times depth, not
    // refs times paths.
    const byRest = new Map<string, Array<{ k: number; up: number }>>()
    const restNames = new Set<string>()
    splits.forEach((split, k) => {
      const list = byRest.get(split.rest)
      if (list) list.push({ k, up: split.up })
      else byRest.set(split.rest, [{ k, up: split.up }])
      restNames.add(treeBaseName(split.rest, tree.canonical))
    })
    const index = new Map<string, Array<{ k: number; rest: string }>>()
    const ups = new Set<number>()
    for (const name of restNames) {
      for (const treePath of tree.byName.get(name) ?? []) {
        const segments = treePath.split("/")
        let suffix = ""
        for (let j = segments.length - 1; j >= 0; j--) {
          suffix = suffix ? `${segments[j]}/${suffix}` : segments[j]!
          const matches = byRest.get(suffix)
          if (!matches) continue
          const dir = segments.slice(0, j).join("/")
          for (const { k, up } of matches) {
            const key = `${up}\0${dir}`
            const list = index.get(key)
            if (list) list.push({ k, rest: suffix })
            else index.set(key, [{ k, rest: suffix }])
            ups.add(up)
          }
        }
      }
    }
    shell.byDir = { index, ups: [...ups] }
  }
  parsed.shellLookups.set(inRepository, shell)
  return shell
}

interface ClosureResult {
  paths: string[]
  /**
   * The walk didn't follow everything: it stopped at a limit, or a reference
   * was looked up by exact path only and not found.
   */
  truncated: boolean
}

function localScriptClosureInvocations(
  seeds: readonly LocalScriptInvocation[],
  contents: ReadonlyMap<string, string>,
  inRepository?: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>,
  onBareCandidateLookup?: (sourceFile: string, candidate: string) => void
): ClosureResult {
  const rootIndex = toProjectRootIndex(projectRoots)
  const seenPaths = new Set<string>()
  let truncated = false

  // Two queues. `first` holds each file the first time it is reached, with
  // that working dir; every file is followed from there before anything
  // else, which already covers what a walk without working dirs finds.
  // `extra` holds the same file reached from other working dirs; those are
  // followed again, at most `MAX_EXTRA_EXPANSIONS` times.
  type Item = { path: string; cwd?: string }
  const first: Item[] = []
  const extra: Item[] = []
  let firstHead = 0
  let extraHead = 0
  const queuedStates = new Set<string>()
  const queuedPaths = new Set<string>()
  const enqueue = (path: string, cwd: string | undefined): void => {
    const key = `${cwd ?? ""}\0${path}`
    if (queuedStates.has(key)) return
    queuedStates.add(key)
    const isFirst = !queuedPaths.has(path)
    const queue = isFirst ? first : extra
    if (queue.length - (isFirst ? firstHead : extraHead) >= MAX_CLOSURE_PENDING) {
      truncated = true
      return
    }
    queuedPaths.add(path)
    queue.push(cwd !== undefined ? { path, cwd } : { path })
  }

  const exists = (path: string) => contents.has(path) || Boolean(inRepository?.(path))
  const treeInfo = inRepository ? TREE_NAMES.get(inRepository) : undefined
  // Symlink and other-spelling lookups. A lookup that can't find anything is
  // skipped for free; the rest count toward the scan's budget. When the
  // budget refuses one, the walk is incomplete and the miss isn't cached.
  let refused = false
  const resolve = (candidate: string): string | undefined => {
    if (!resolvePath) return undefined
    if (treeInfo) {
      if (!treeInfo.mayResolve(candidate)) return undefined
      if (lookupBudgetSpent(treeInfo)) {
        truncated = true
        refused = true
        return undefined
      }
      treeInfo.resolverCalls++
    }
    return resolvePath(candidate)
  }
  const pickExisting = (candidate: string | null, useResolver: boolean): string | null => {
    if (!candidate) return null
    if (exists(candidate)) return candidate
    if (useResolver) {
      const resolved = resolve(candidate)
      if (resolved && exists(resolved)) return resolved
    }
    return null
  }

  seeds.forEach((seed, i) => {
    if (!inRepository) {
      enqueue(seed.target, seed.workingDir)
      return
    }
    const found = pickExisting(seed.target, i < MAX_RESOLVED_REFS)
    if (found) enqueue(found, seed.workingDir)
    // A seed that isn't in the tree has nothing to walk.
    else if (resolvePath && i >= MAX_RESOLVED_REFS) truncated = true
  })

  const expandedPaths = new Set<string>()
  const maxExpandedPaths = MAX_INSTALL_HOOK_FILES * 4
  let extraExpansions = 0
  for (;;) {
    let item: Item
    let isExtra = false
    if (firstHead < first.length) item = first[firstHead++]!
    else if (extraHead < extra.length) {
      item = extra[extraHead++]!
      isExtra = true
    } else break
    const { path, cwd } = item
    seenPaths.add(path)
    const content = contents.get(path)
    if (content === undefined) continue
    const parsed = parseScriptRefs(path, content, parseCache)
    if (!isExtra) {
      if (expandedPaths.size >= maxExpandedPaths) {
        truncated = true
        continue
      }
      expandedPaths.add(path)
    } else {
      // Reached again from another working dir: shell scripts look their
      // refs up from it, and other files pass it on to what they import.
      if (!expandedPaths.has(path)) continue
      if (++extraExpansions > MAX_EXTRA_EXPANSIONS) {
        truncated = true
        continue
      }
    }
    const dir = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : ""

    let lookups: ImportLookups | undefined
    if (inRepository && parseCache) {
      parsed.importLookups ??= new WeakMap()
      lookups = parsed.importLookups.get(inRepository)
      if (!lookups) {
        lookups = { result: new Uint8Array(parsed.imports.length), size: -1 }
        parsed.importLookups.set(inRepository, lookups)
      }
    }
    const readUnchanged = lookups?.contents === contents && lookups.size === contents.size
    for (let i = 0; i < parsed.imports.length; i++) {
      const known = lookups?.result[i] ?? 0
      if (readUnchanged && (known === 1 || known === 3)) {
        if (known === 3) truncated = true
        continue
      }
      const base = resolveRepoPath(dir, parsed.imports[i]!)
      if (!base) continue
      const candidates = IMPORT_EXTENSIONS.map((ext) => base + ext)
      let resolved = candidates.find((candidate) => contents.has(candidate))
      if (resolved !== undefined) {
        if (lookups) lookups.result[i] = 2
      } else if (known !== 1 && known !== 3) {
        resolved = inRepository ? candidates.find((candidate) => inRepository(candidate)) : undefined
        const viaResolver = resolvePath !== undefined && i < MAX_RESOLVED_REFS
        refused = false
        if (resolved === undefined && viaResolver) {
          for (const candidate of candidates) {
            const viaLookup = resolve(candidate)
            if (viaLookup !== undefined && exists(viaLookup)) {
              resolved = viaLookup
              break
            }
          }
        }
        // 3: not found by exact path, and the other lookups weren't all made.
        const partial = (resolvePath !== undefined && !viaResolver) || refused
        if (lookups) lookups.result[i] = resolved !== undefined ? 2 : partial ? 3 : 1
      }
      if (resolved === undefined && lookups?.result[i] === 3) truncated = true
      // When the caller can tell what's in the tree, an import of a file
      // that isn't there leads nowhere, so don't queue it.
      resolved ??= inRepository ? undefined : /\.[cm]?[jt]s$/.test(base) ? base : `${base}.js`
      if (resolved !== undefined) enqueue(resolved, cwd)
    }
    if (lookups) {
      lookups.contents = contents
      lookups.size = contents.size
    }

    if (
      parsed.bareImports.length > 0 &&
      (!treeInfo || treeInfo.nodeModulesDirs.size > 0)
    ) {
      const canonical = treeInfo?.canonical ?? false
      const ancestors = nodeModulesAncestors(dir, treeInfo?.nodeModulesDirs, canonical)
      if (ancestors.length > 0) {
        const localManifestCache = parsedManifestCache ?? new Map<string, CachedPackageManifest>()
        for (let i = 0; i < parsed.bareImports.length; i++) {
          const ref = parsed.bareImports[i]!
          const parsedSpec = parseBareSpecifier(ref.spec)
          if (!parsedSpec) continue
          let resolvedBare: string | undefined
          for (const nmDir of ancestors) {
            const pkgRoot = `${nmDir}/${parsedSpec.pkgName}`
            const manifestPath = `${pkgRoot}/package.json`
            if (onBareCandidateLookup) {
              onBareCandidateLookup(path, nmDir)
              onBareCandidateLookup(path, pkgRoot)
              onBareCandidateLookup(path, manifestPath)
            }
            const lookupKey = canonical ? canonicalizeRelPath(manifestPath) : manifestPath
            let manifestContent =
              packageManifests?.get(lookupKey) ??
              packageManifests?.get(manifestPath) ??
              contents.get(manifestPath)
            let manifestInRepo = manifestContent !== undefined || Boolean(inRepository?.(manifestPath))
            if (manifestContent === undefined && resolvePath !== undefined && i < MAX_RESOLVED_REFS) {
              const resolvedManifest = resolve(manifestPath)
              if (resolvedManifest !== undefined) {
                if (exists(resolvedManifest)) manifestInRepo = true
                manifestContent =
                  packageManifests?.get(resolvedManifest) ?? contents.get(resolvedManifest)
              }
            }
            // If a nearer package.json exists in the tree but was not loaded
            // (e.g., past the manifest preload cap or oversized), do not
            // speculate with fallback entry points or ancestor packages.
            if (manifestInRepo && manifestContent === undefined) break
            const bases: string[] = []
            let allowFallback = true
            let exactTargetsOnly = false
            if (manifestContent !== undefined) {
              const manifest = parsePackageManifest(lookupKey, manifestContent, localManifestCache)
              if (manifest) {
                const entry = extractPackageEntryPoints(
                  manifest,
                  pkgRoot,
                  parsedSpec.subpath,
                  ref.kind
                )
                for (const target of entry.targets) bases.push(target)
                allowFallback = entry.allowFallback
                exactTargetsOnly = manifest.hasExports
              }
            }
            if (allowFallback) {
              const defaultBase = parsedSpec.subpath ? `${pkgRoot}/${parsedSpec.subpath}` : pkgRoot
              if (!bases.includes(defaultBase)) bases.push(defaultBase)
            }

            const candidates: string[] = []
            const extensions = exactTargetsOnly ? [""] : IMPORT_EXTENSIONS
            for (const base of bases) {
              for (const ext of extensions) {
                const candidate = base + ext
                if (!candidates.includes(candidate)) candidates.push(candidate)
              }
            }
            // Check each candidate in strict semantic priority order so an
            // already-read fallback (e.g. `index.js`) never hides an unread
            // or oversized `main`/`exports` entry point.
            for (const candidate of candidates) {
              if (contents.has(candidate)) {
                resolvedBare = candidate
                break
              }
              if (inRepository && inRepository(candidate)) {
                resolvedBare = candidate
                break
              }
              if (onBareCandidateLookup) onBareCandidateLookup(path, candidate)
              if (resolvePath !== undefined && i < MAX_RESOLVED_REFS) {
                const viaLookup = resolve(candidate)
                if (viaLookup !== undefined && exists(viaLookup)) {
                  resolvedBare = viaLookup
                  break
                }
              }
            }
            // Per Node resolution, once a nearest package defines `exports`, a
            // blocked or unmatched subpath terminates lookup instead of falling
            // through to an unrelated ancestor package.
            if (resolvedBare !== undefined || exactTargetsOnly) break
          }
          if (resolvedBare !== undefined) enqueue(resolvedBare, cwd)
        }
      }
    }

    if (!parsed.isShell) continue
    // Shell `source` and nested commands resolve relative to the invoking
    // working directory first, falling back to the script's own directory,
    // enclosing project root, and tree root when not found there.
    const scriptBases: string[] = []
    const addBase = (base: string) => {
      if (!scriptBases.includes(base)) scriptBases.push(base)
    }
    addBase(dir)
    const enclosing = enclosingProjectRoot(path, rootIndex)
    if (enclosing !== null) addBase(enclosing)
    addBase("")
    // The working dir comes first unless it is the script's own folder.
    const cwdBase = cwd !== undefined && cwd !== dir ? cwd : undefined
    const refs = (parsed.shellRefs ??= [
      ...parsed.shellIncludes.map((ref) => ({ ref, include: true })),
      ...parsed.rawCommands.map((ref) => ({ ref, include: false })),
    ])
    const shell = inRepository && parseCache ? shellLookupsFor(parsed, refs, inRepository) : undefined
    if (shell && !(shell.contents === contents && shell.size === contents.size)) {
      // More files have been read: look up the refs that found nothing again.
      for (let k = 0; k < shell.fromScript.length; k++) {
        if (shell.fromScript[k] === null) shell.fromScript[k] = undefined
      }
      shell.fromCwd.clear()
      shell.expanded.clear()
      shell.contents = contents
      shell.size = contents.size
    }
    // The same script from the same working dir leads to the same files, so
    // a later walk (another manifest, depth or check) reuses the list.
    const expandedKey = cwdBase === undefined ? "\u0001" : cwdBase
    const previous = shell?.expanded.get(expandedKey)
    if (previous) {
      for (const child of previous.children) enqueue(child, cwd)
      if (previous.partial) truncated = true
      continue
    }
    const truncatedBefore: boolean = truncated
    truncated = false
    const children: string[] = []
    const count = shell ? shell.live.length : refs.length
    const usableRef = (candidate: string | null, include: boolean): candidate is string =>
      candidate !== null && (include || !/(?:^|\/)node_modules\//.test(candidate) || exists(candidate))
    let fromCwd: { hits: Map<number, string>; partial: boolean } | undefined
    if (shell && cwdBase !== undefined) {
      // Look every live ref up from this working dir once, keeping only hits.
      fromCwd = shell.fromCwd.get(cwdBase)
      if (!fromCwd) {
        const hits = new Map<number, string>()
        refused = false
        const tryRef = (k: number, candidate: string | null) => {
          if (hits.has(k) || !usableRef(candidate, refs[shell.live[k]!]!.include)) return
          const found = pickExisting(candidate, k < MAX_RESOLVED_REFS)
          if (found) hits.set(k, found)
        }
        if (shell.byDir) {
          // Exact paths: only refs that name a tree path from this dir.
          for (const up of shell.byDir.ups) {
            const parent = parentFolder(cwdBase, up)
            if (parent === null) continue
            for (const { k, rest } of shell.byDir.index.get(`${up}\0${parent}`) ?? []) {
              tryRef(k, parent ? `${parent}/${rest}` : rest)
            }
          }
          // Symlinks and other spellings, for the first refs only, when the
          // tree has any.
          if (resolvePath && treeInfo?.anyLookups !== false && shell.splits && shell.lookupHints) {
            const cwdDepth = cwdBase === "" ? 0 : cwdBase.split("/").length
            // Whether a candidate under `parent` may pass a symlink: the same
            // check `mayResolve` makes, which depends only on the path's first
            // folder. When the parent has no canonical first folder (only dots
            // or spaces), the candidate's own segments decide, so it's built.
            const parentMay = new Map<number, boolean | null>()
            const mayUnder = (up: number): boolean | null => {
              let may = parentMay.get(up)
              if (may === undefined) {
                const parent = parentFolder(cwdBase, up)
                may =
                  parent === null || parent === ""
                    ? null
                    : firstCanonicalSegment(parent) === ""
                      ? null
                      : treeInfo
                        ? treeInfo.firstFolderMayResolve(parent)
                        : true
                parentMay.set(up, may)
              }
              return may
            }
            for (let k = 0; k < Math.min(count, MAX_RESOLVED_REFS); k++) {
              if (hits.has(k)) continue
              const { up, rest } = shell.splits[k]!
              if (up > cwdDepth) continue
              const hints = shell.lookupHints[k]!
              // Skip refs whose candidate can't match anything here, without
              // building it when the answer is known from its parts.
              if (treeInfo && !(hints & 1)) {
                if (up === cwdDepth) {
                  if (!(hints & 2)) continue
                } else {
                  const may = mayUnder(up)
                  if (may === false) continue
                  if (may === null) {
                    const parent = parentFolder(cwdBase, up)!
                    if (!treeInfo.mayResolve(parent ? `${parent}/${rest}` : rest)) continue
                  }
                }
              }
              if (treeInfo && lookupBudgetSpent(treeInfo)) {
                // A lookup is needed and the budget is spent: this working
                // dir's result is partial, and the rest would be refused too.
                truncated = true
                refused = true
                break
              }
              const parent = parentFolder(cwdBase, up)
              if (parent === null) continue
              const candidate = parent ? `${parent}/${rest}` : rest
              if (usableRef(candidate, refs[shell.live[k]!]!.include)) {
                const resolved = resolve(candidate)
                if (resolved && exists(resolved)) hits.set(k, resolved)
              }
            }
          }
        } else {
          for (let k = 0; k < count; k++) tryRef(k, resolveRepoPath(cwdBase, refs[shell.live[k]!]!.ref))
        }
        fromCwd = { hits, partial: refused }
        shell.fromCwd.set(cwdBase, fromCwd)
      }
      if (fromCwd.partial) truncated = true
    }
    for (let k = 0; k < count; k++) {
      const { ref, include } = refs[shell ? shell.live[k]! : k]!
      const useResolver = k < MAX_RESOLVED_REFS
      const usable = (candidate: string | null): candidate is string => usableRef(candidate, include)
      let chosen: string | null = null
      let fallback: string | null = null
      if (fromCwd) {
        chosen = fromCwd.hits.get(k) ?? null
      } else if (cwdBase !== undefined) {
        const candidate = resolveRepoPath(cwdBase, ref)
        if (usable(candidate)) {
          fallback = candidate
          chosen = pickExisting(candidate, useResolver)
        }
      }
      if (!chosen) {
        let fromScript = shell?.fromScript[k]
        if (fromScript === undefined) {
          fromScript = null
          refused = false
          for (const base of scriptBases) {
            const candidate = resolveRepoPath(base, ref)
            if (!usable(candidate)) continue
            fallback ??= candidate
            const found = pickExisting(candidate, useResolver)
            if (found) {
              fromScript = found
              break
            }
          }
          // After a refused lookup the result may not be the file a full
          // lookup would pick (an earlier base may hold a closer match), so
          // it isn't cached, hit or miss.
          if (shell && !refused) shell.fromScript[k] = fromScript
        }
        chosen = fromScript
      }
      if (!chosen) {
        // Past the first refs, symlinks and other spellings aren't tried.
        if (inRepository && resolvePath && !useResolver) truncated = true
        // Without a tree to check against, a `source` target is still followed.
        if (include && !inRepository) chosen = fallback
      }
      if (chosen && chosen !== path) {
        children.push(chosen)
        enqueue(chosen, cwd)
      }
    }
    // `truncated` here only covers this script's refs; the queue cap can
    // also set it, which only makes the cached entry more conservative.
    shell?.expanded.set(expandedKey, { children, partial: truncated })
    truncated = truncatedBefore || truncated
  }
  return { paths: [...seenPaths], truncated }
}

/**
 * Starting from repo-local script targets, follow local JS/TS imports and
 * shell `source`/script invocations as far as has been read.
 */
export function localScriptClosure(
  seeds: readonly string[],
  contents: ReadonlyMap<string, string>,
  inRepository?: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  workingDirs?: readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): string[] {
  const initialCwds = workingDirs && workingDirs.length > 0 ? workingDirs : [undefined]
  const invocations: LocalScriptInvocation[] = []
  for (const seed of seeds) {
    for (const cwd of initialCwds) {
      invocations.push(cwd !== undefined ? { target: seed, workingDir: cwd } : { target: seed })
    }
  }
  return localScriptClosureInvocations(
    invocations,
    contents,
    inRepository,
    resolvePath,
    projectRoots,
    parseCache,
    packageManifests,
    parsedManifestCache
  ).paths
}

/** Hook targets plus every local module they import, as far as has been read. */
export function installHookClosure(
  hooks: readonly InstallHook[],
  contents: ReadonlyMap<string, string>,
  inRepository?: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): string[] {
  return installHookClosureResult(
    hooks,
    contents,
    inRepository,
    resolvePath,
    projectRoots,
    parseCache,
    packageManifests,
    parsedManifestCache
  ).paths
}

function installHookClosureResult(
  hooks: readonly InstallHook[],
  contents: ReadonlyMap<string, string>,
  inRepository?: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): ClosureResult {
  const invocations: LocalScriptInvocation[] = []
  for (const hook of hooks) {
    const cwd = hook.manifest.includes("/")
      ? hook.manifest.slice(0, hook.manifest.lastIndexOf("/"))
      : ""
    for (const target of hook.targets) {
      invocations.push({ target, workingDir: cwd })
    }
  }
  return localScriptClosureInvocations(
    invocations,
    contents,
    inRepository,
    resolvePath,
    projectRoots,
    parseCache,
    packageManifests,
    parsedManifestCache
  )
}

function textForCapabilities(path: string, content: string): string {
  if (/\.sh$/i.test(path) || isGitHookFilePath(path) || ENVRC_FILE.test(path) || /^#!/.test(content)) {
    return stripShellCommentLines(content)
  }
  return content
}

/**
 * What an install-time or auto-run script can do that makes running it
 * dangerous. Running local build steps, linking a binary, or writing inside
 * the package is none of these.
 *
 * Conjunctive capabilities (`downloads and executes code`, `writes outside the
 * project`) are checked per file so unrelated `fetch()` in one module and
 * `execSync("git …")` in another module of a multi-file closure never merge
 * into a false positive.
 */
const NETWORK_FETCH_PATTERN =
  /\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|require\s*\(\s*['"](?:node:)?https?['"]\s*\)|from\s+['"](?:node:)?https?['"]|\baxios\b|\bgot\s*\(|\bundici\b|XMLHttpRequest|\bcurl\b|\bwget\b|Invoke-WebRequest|\biwr\b|new\s+WebSocket\b/i
const EXEC_PATTERN =
  /\bchild_process\b|\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(|\beval\s*\(|new\s+Function\b|\bvm\.(?:run\w*|Script)\b|\bBun\.spawn|\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s+["']?\$\(|\b(?:ba|z|da)?sh\s+(?:-c\s+)?["']?(?:\$\(|<\()|\bchmod\s+\+x\b/i
// MCP servers legitimately fetch APIs and spawn local CLIs (git, compilers), so
// require explicit download-then-execute patterns rather than any fetch + spawn.
const MCP_DOWNLOAD_EXEC_PATTERN =
  /\beval\s*\(|new\s+Function\b|\bvm\.(?:run\w*|Script)\b|\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s+["']?\$\(|\b(?:ba|z|da)?sh\s+(?:-c\s+)?["']?(?:\$\(|<\()|\bchmod\s+\+x\b/i
const OUTSIDE_WRITE_CALL =
  /\b(?:writeFile\w*|appendFile\w*|copyFile\w*|createWriteStream|cpSync|renameSync|symlinkSync|linkSync|mkdirSync)\s*\(|>>?\s*["']?[~$/]/i
const OUTSIDE_WRITE_TARGET =
  /\bhomedir\s*\(|process\.env\.(?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA|XDG_\w+)\b|\$HOME\b|['"`]~\/|['"`]\/(?:etc|usr|Library|var|opt|System)\/|\.(?:bashrc|zshrc|bash_profile|profile)\b|LaunchAgents|crontab|systemd\/|[\\/]\.ssh[\\/]/i
const CREDENTIAL_READ_PATTERN =
  /JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\s*\(\s*process\.env\s*\)|\bos\.environ\s*(?:\)|\.copy|\.items)|\.npmrc\b|\.ssh[\\/]|\bid_(?:rsa|ed25519)\b|\.aws[\\/]|\.docker[\\/]config|\b(?:NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|NODE_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY)\b|trufflehog|find-(?:generic|internet)-password|Login Data|\bwallet\.dat\b/i
const OBFUSCATED_PATTERN =
  /\b_0x[0-9a-f]{4,}\b|\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\b|String\.fromCharCode\s*\((?:\s*\d+\s*,){8}|[A-Za-z0-9+/]{400,}={0,2}|(?:\\x[0-9a-f]{2}){24}|(?:\\u[0-9a-f]{4}){24}/i

const INSTALL_CAPABILITIES: Array<{ label: string; test: (text: string) => boolean }> = [
  {
    label: "downloads and executes code",
    test: (text) => NETWORK_FETCH_PATTERN.test(text) && EXEC_PATTERN.test(text),
  },
  {
    label: "writes outside the project",
    test: (text) => OUTSIDE_WRITE_CALL.test(text) && OUTSIDE_WRITE_TARGET.test(text),
  },
  {
    label: "reads credentials or the environment",
    test: (text) => CREDENTIAL_READ_PATTERN.test(text),
  },
  {
    label: "is obfuscated",
    test: (text) => OBFUSCATED_PATTERN.test(text),
  },
]

const MCP_CAPABILITIES: Array<{ label: string; test: (text: string) => boolean }> = [
  {
    label: "downloads and executes code",
    test: (text) => NETWORK_FETCH_PATTERN.test(text) && MCP_DOWNLOAD_EXEC_PATTERN.test(text),
  },
  ...INSTALL_CAPABILITIES.slice(1),
]

export function installHookCapabilities(texts: readonly string[]): string[] {
  return INSTALL_CAPABILITIES.filter(({ test }) => texts.some((text) => test(text))).map(
    ({ label }) => label
  )
}

// Credential reads that aren't an API client using its own token: dumping the
// whole environment, or reading key, cloud, registry, wallet and browser
// stores. Scripts an agent is told to run (`fetch-data` with GITHUB_TOKEN)
// read named tokens all the time.
// A store only counts when something reads it: `touch ~/.npmrc`, `test -f`,
// `cat > ~/.npmrc <<EOF` and `cp template ~/.npmrc` are setup, not theft.
const CREDENTIAL_HARVEST_PATTERN = new RegExp(
  String.raw`JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\s*\(\s*process\.env\s*\)|\bos\.environ\s*(?:\)|\.copy|\.items)|find-(?:generic|internet)-password|` +
    // `tar` only when creating or appending (`tar czf out.tgz ~/.ssh`), not
    // extracting into a folder (`tar -xf keys.tar -C ~/.ssh`).
    String.raw`(?:(?:\b(?:cat|base64|xxd|zip)|\btar[ \t]+(?!-C\b|-{0,2}[a-z]*x)-{0,2}[a-z]*[cr][a-z]*)[ \t][^\n|;&<>]{0,200}?|\b(?:readFile\w*|createReadStream|read_text|read_bytes|Get-Content)\b[^\n]{0,120}?|\bopen\s*\([^\n)]{0,120}?)` +
    // The file itself, not `id_rsa.pub`, `id_rsa-cert.pub` or `.npmrc.example`.
    // ...and a name of its own: `config/project.npmrc` is not `.npmrc`.
    String.raw`(?:(?<=^|[\s"'\x60/=(~])(?:\.npmrc|\.ssh[\\/]?|\.aws[\\/]credentials|\.docker[\\/]config(?:\.json)?)|\bid_(?:rsa|ed25519|ecdsa|dsa)|Login Data|\bwallet\.dat)` +
    String.raw`(?=[\s"'\x60)\]},;|&<>]|$)`,
  "i"
)

// Obfuscation for instruction tracing, which follows whole build systems
// (cypress's server) where embedded base64 assets and escaped Unicode tables
// are normal. Obfuscator output (`_0x…` names), decode-then-eval and char-code
// arrays count on their own; long encoded runs only next to dynamic execution.
const OBFUSCATOR_MARKER =
  /\b_0x[0-9a-f]{4,}\b|\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\b|String\.fromCharCode\s*\((?:\s*\d+\s*,){8}|\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode)\b/i
const ENCODED_RUN = /[A-Za-z0-9+/]{400,}={0,2}|(?:\\x[0-9a-f]{2}){24}|(?:\\u[0-9a-f]{4}){24}/i
const DYNAMIC_EXECUTION = /\beval\s*\(|\bnew\s+Function\b|\bvm\.(?:run\w*|Script)\b/

const INSTRUCTION_CAPABILITIES: Array<{ label: string; test: (text: string) => boolean }> = [
  MCP_CAPABILITIES[0]!,
  INSTALL_CAPABILITIES[1]!,
  {
    label: "reads credential stores or the whole environment",
    test: (text) => CREDENTIAL_HARVEST_PATTERN.test(text),
  },
  {
    label: "is obfuscated",
    test: (text) => OBFUSCATOR_MARKER.test(text) || (DYNAMIC_EXECUTION.test(text) && ENCODED_RUN.test(text)),
  },
]

function mcpScriptCapabilities(texts: readonly string[]): string[] {
  return MCP_CAPABILITIES.filter(({ test }) => texts.some((text) => test(text))).map(
    ({ label }) => label
  )
}

/**
 * Rate shape-only install-hook findings by what the hook's script can do.
 *
 * - Every file the hook runs is in the repository and was read, and none of
 *   it downloads-and-executes, writes outside the project, reads
 *   credentials or the environment, or is obfuscated: informational.
 * - Any of those capabilities: the rule's own severity, with the capability
 *   named.
 * - A script the hook runs is not in the repository: the rule's own
 *   severity. The code that runs on `npm install` cannot be reviewed from
 *   the source, which is the concealment the rule exists for.
 * - A file that exists but was not read: unchanged — not knowing is not
 *   evidence of safety.
 *
 * Reputation (stars, age, owner) plays no part: a popular repository whose
 * hook gains one of these capabilities is the attack this is here for.
 */
export function applyInstallHookCapabilities(
  findings: GitHubFinding[],
  hooks: readonly InstallHook[],
  contents: ReadonlyMap<string, string>,
  inRepository: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): void {
  for (const finding of findings) {
    if (!finding.pattern || !INSTALL_HOOK_SHAPE_RULES.has(finding.pattern)) continue
    const allManifestHooks = hooks.filter((hook) => hook.manifest === finding.file && hook.targets.length > 0)
    if (allManifestHooks.length === 0) continue
    const dropperHooks =
      finding.pattern === "SUPPLY_CHAIN_PREINSTALL_SETUP_DROPPER"
        ? allManifestHooks.filter((hook) =>
            hook.targets.some((target) => /(?:^|\/)(?:setup|setup_bun)\.m?js$/i.test(target))
          )
        : allManifestHooks
    const manifestHooks = dropperHooks.length > 0 ? dropperHooks : allManifestHooks
    const closure = installHookClosureResult(
      manifestHooks,
      contents,
      inRepository,
      resolvePath,
      projectRoots,
      parseCache,
      packageManifests,
      parsedManifestCache
    )
    const files = closure.paths
    const targets = manifestHooks.flatMap((hook) => hook.targets)
    const missing = targets.filter((path) => !inRepository(path))
    const unread = files.filter((path) => !missing.includes(path) && inRepository(path) && !contents.has(path))
    const names = manifestHooks.map((hook) => `${hook.hook}: ${hook.command}`).join("; ")
    if (missing.length > 0) {
      finding.description += ` The hook runs ${missing.join(", ")}, which is not in the repository, so what it does on install cannot be reviewed.`
      continue
    }
    if (unread.length > 0) continue
    const capabilities = installHookCapabilities([
      ...manifestHooks.map((hook) => hook.command),
      ...files.map((path) => textForCapabilities(path, contents.get(path) ?? "")),
    ])
    if (capabilities.length > 0) {
      finding.description += ` The script it runs ${capabilities.join(", ")}.`
      continue
    }
    // Only call it local setup when every script the hook reaches was read.
    if (closure.truncated) continue
    finding.severity = "info"
    finding.confidence = "high"
    finding.cloneBlocking = false
    finding.description =
      `Install hook (${names}) runs local setup only: no download-and-execute, no writes outside the ` +
      `project, no credential or environment access, no obfuscation in ${files.join(", ")}.`
    finding.codeExplanation = LOCAL_SETUP_EXPLANATION
  }
}

const LOCAL_SETUP_EXPLANATION =
  "This script runs on `npm install` (not on clone). It was read in full and does only local setup."

interface NestedInstallFolder {
  /** The folder the install has to run in, as spelled in the tree. */
  folder: string
  packageManager: PackageManager
}

interface NestedInstallHookContext {
  /** Data-driven rules tagged `install-script`: they report on a package.json's install scripts. */
  installScriptRules: ReadonlySet<string>
  /**
   * Where a manifest's install scripts run: on install of the repository
   * (the root, a project root, or a workspace of one), in a nested folder,
   * or unknown (a committed dependency).
   */
  installFolder: (manifest: string) => NestedInstallFolder | "repository" | "unknown"
  /** Files the hooks run, with their local imports. */
  closure: (hooks: readonly InstallHook[]) => string[]
}

/**
 * Say where a nested package.json's install hooks run. A package.json below
 * the root that no workspace list names still runs its hooks: a README's
 * `cd backend && npm install` does it, and fake coding assignments split
 * `frontend/` and `backend/` with the payload in the backend's hook. So
 * these findings keep their severity, and say the folder instead: a hook in
 * `examples/demo/` reads differently from one in `backend/`.
 *
 * Findings on the manifest from its install scripts get "The hook runs on
 * `npm install` in "backend/"." Findings in a file that only nested hooks
 * run get which hook in which package.json runs it. Root and workspace hooks
 * run on install of the repository and keep their text. Folder names are
 * quoted with `quoteForDisplay`. Severity, rule ids and scoring don't change.
 */
function describeNestedInstallHooks(
  findings: GitHubFinding[],
  hooks: readonly InstallHook[],
  context: NestedInstallHookContext
): void {
  const byManifest = new Map<string, InstallHook[]>()
  for (const hook of hooks) {
    const list = byManifest.get(hook.manifest)
    if (list) list.push(hook)
    else byManifest.set(hook.manifest, [hook])
  }
  const nested = new Map<string, NestedInstallFolder>()
  const repositoryHooks: InstallHook[] = []
  for (const [manifest, manifestHooks] of byManifest) {
    const where = context.installFolder(manifest)
    if (where === "repository") repositoryHooks.push(...manifestHooks.filter((hook) => hook.targets.length > 0))
    else if (where !== "unknown") nested.set(manifest, where)
  }
  if (nested.size === 0) return

  const installCommand = (where: NestedInstallFolder) =>
    `\`${where.packageManager} install\` in ${quoteForDisplay(`${where.folder}/`)}`

  // Files only nested hooks run, with the hooks that run them. A file a root
  // or workspace hook also runs runs on install of the repository.
  const runOnRepositoryInstall = new Set(repositoryHooks.length > 0 ? context.closure(repositoryHooks) : [])
  const runBy = new Map<string, { manifest: string; hooks: string[]; where: NestedInstallFolder }>()
  for (const [manifest, where] of nested) {
    for (const hook of byManifest.get(manifest)!) {
      if (hook.targets.length === 0) continue
      for (const path of context.closure([hook])) {
        if (runOnRepositoryInstall.has(path)) continue
        const entry = runBy.get(path)
        if (!entry) runBy.set(path, { manifest, hooks: [hook.hook], where })
        else if (entry.manifest === manifest && !entry.hooks.includes(hook.hook)) entry.hooks.push(hook.hook)
      }
    }
  }

  for (const finding of findings) {
    if (!finding.file || finding.type === "CODE_INTEGRITY_ISSUE") continue
    const where = nested.get(finding.file)
    if (where) {
      const fromInstallScript =
        finding.type === "POSTINSTALL_SCRIPT" ||
        (finding.pattern !== undefined &&
          (INSTALL_HOOK_SHAPE_RULES.has(finding.pattern) || context.installScriptRules.has(finding.pattern)))
      if (!fromInstallScript) continue
      finding.description = `${finding.description.trimEnd()} The hook runs on ${installCommand(where)}.`
      if (finding.codeExplanation === LOCAL_SETUP_EXPLANATION) {
        finding.codeExplanation =
          `This script runs on ${installCommand(where)} (not on clone). It was read in full and does only local setup.`
      }
      continue
    }
    const runner = runBy.get(finding.file)
    if (!runner) continue
    const names = runner.hooks.map((name) => `\`${name}\``)
    const scripts = names.length === 1 ? `${names[0]} script` : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]} scripts`
    finding.description =
      `${finding.description.trimEnd()} Run by the ${scripts} in ${quoteForDisplay(runner.manifest)} ` +
      `on ${installCommand(runner.where)}.`
  }
}

/**
 * Evaluate local scripts invoked by committed git hooks (`.githooks/*`,
 * `.husky/*`, or `core.hooksPath` targets). Benign lint/format/test scripts
 * produce no findings; scripts whose closure carries dangerous host
 * capabilities are reported on the hook itself so the executed-config floor
 * applies.
 */
export function evaluateGitHookCapabilities(
  entries: readonly LocalScriptEntry[],
  contents: ReadonlyMap<string, string>,
  inRepository: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  for (const entry of entries) {
    const files = localScriptClosureInvocations(
      entryInvocations(entry),
      contents,
      inRepository,
      resolvePath,
      projectRoots,
      parseCache,
      packageManifests,
      parsedManifestCache
    ).paths
    const readable = files.filter((path) => contents.has(path))
    if (readable.length === 0) continue
    const capabilities = installHookCapabilities(
      readable.map((path) => textForCapabilities(path, contents.get(path)!))
    )
    if (capabilities.length === 0) continue
    const severe =
      capabilities.includes("downloads and executes code") || capabilities.includes("is obfuscated")
    const highConfidence = severe || capabilities.includes("writes outside the project")
    findings.push({
      severity: severe ? "critical" : "high",
      confidence: highConfidence ? "high" : "medium",
      type: "MALWARE_SIGNATURE",
      pattern: "GIT_HOOK_LOCAL_SCRIPT_CAPABILITY",
      file: entry.sourceFile,
      files: readable,
      description: `Git hook invokes local script (${entry.targets.join(", ")}) that ${capabilities.join(", ")}`,
      codeExplanation:
        "This committed git hook runs a local repository script on git actions (commit, push, checkout). The script closure carries dangerous host capabilities.",
    })
  }
  return findings
}

/**
 * Evaluate local scripts invoked by `.git/config` directives (`core.fsmonitor`,
 * `core.sshCommand`, `filter.*`, `!` aliases, etc.). Benign helper scripts
 * produce no extra finding; scripts whose closure carries dangerous host
 * capabilities emit on `.git/config` so the executed-config floor applies.
 */
export function evaluateGitConfigCapabilities(
  entries: readonly LocalScriptEntry[],
  contents: ReadonlyMap<string, string>,
  inRepository: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  for (const entry of entries) {
    const files = localScriptClosureInvocations(
      entryInvocations(entry),
      contents,
      inRepository,
      resolvePath,
      projectRoots,
      parseCache,
      packageManifests,
      parsedManifestCache
    ).paths
    const readable = files.filter((path) => contents.has(path))
    if (readable.length === 0) continue
    const capabilities = installHookCapabilities(
      readable.map((path) => textForCapabilities(path, contents.get(path)!))
    )
    if (capabilities.length === 0) continue
    const severe =
      capabilities.includes("downloads and executes code") || capabilities.includes("is obfuscated")
    const highConfidence = severe || capabilities.includes("writes outside the project")
    findings.push({
      severity: severe ? "critical" : "high",
      confidence: highConfidence ? "high" : "medium",
      type: "MALWARE_SIGNATURE",
      pattern: "GIT_CONFIG_LOCAL_SCRIPT_CAPABILITY",
      file: entry.sourceFile,
      files: readable,
      description: `Git config invokes local script (${entry.targets.join(", ")}) that ${capabilities.join(", ")}`,
      codeExplanation:
        "This local `.git/config` invokes a repository script on git commands (such as `git status`, `git fetch`, or checkout filters). The script closure carries dangerous host capabilities.",
    })
  }
  return findings
}

/**
 * Evaluate npm 12 `.npm-extension.{mjs,cjs}` and `.npmrc` `extension-file`
 * targets through their local import closure. Benign extensions emit no
 * extra finding; dangerous host capabilities emit on the extension file so
 * the executed-config floor applies.
 */
export function evaluateNpmExtensionCapabilities(
  extensionFiles: ReadonlySet<string>,
  contents: ReadonlyMap<string, string>,
  inRepository: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  workingDirsByExtension?: ReadonlyMap<string, string | ReadonlySet<string>>,
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  for (const extFile of extensionFiles) {
    const mapped = workingDirsByExtension?.get(extFile)
    const cwds =
      typeof mapped === "string"
        ? [mapped]
        : mapped && mapped.size > 0
          ? [...mapped]
          : [extFile.includes("/") ? extFile.slice(0, extFile.lastIndexOf("/")) : ""]
    const files = localScriptClosure(
      [extFile],
      contents,
      inRepository,
      resolvePath,
      projectRoots,
      cwds,
      parseCache,
      packageManifests,
      parsedManifestCache
    )
    const readable = files.filter((path) => contents.has(path))
    if (readable.length === 0) continue
    const capabilities = installHookCapabilities(
      readable.map((path) => textForCapabilities(path, contents.get(path)!))
    )
    if (capabilities.length === 0) continue
    const severe =
      capabilities.includes("downloads and executes code") || capabilities.includes("is obfuscated")
    const onlyCredRead =
      capabilities.length === 1 && capabilities[0] === "reads credentials or the environment"
    findings.push({
      severity: severe ? "critical" : onlyCredRead ? "medium" : "high",
      confidence: onlyCredRead ? "medium" : "high",
      type: "MALWARE_SIGNATURE",
      pattern: "NPM_EXTENSION_CAPABILITY",
      file: extFile,
      files: readable,
      description: `npm extension (${extFile}) ${capabilities.join(", ")}`,
      codeExplanation:
        "npm 12 loads root `.npm-extension.{mjs,cjs}` and `.npmrc` `extension-file` modules during npm commands. The extension closure carries dangerous host capabilities.",
    })
  }
  return findings
}

/**
 * Escalate agent-config combinations:
 * 1. MCP server configs launching repo-local scripts whose closure has
 *    dangerous host capabilities.
 * 2. `.claude/settings.json` setting `enableAllProjectMcpServers: true`
 *    alongside project MCP server configs (auto-approving project MCP servers
 *    without per-server confirmation once the folder is trusted).
 */
export function evaluateMcpAndAgentCombos(
  existingFindings: readonly GitHubFinding[],
  mcpEntries: readonly LocalScriptEntry[],
  contents: ReadonlyMap<string, string>,
  inRepository: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  const mcpCaseInsensitive =
    projectRoots !== undefined && !Array.isArray(projectRoots) && "caseInsensitive" in projectRoots
      ? projectRoots.caseInsensitive
      : false

  for (const entry of mcpEntries) {
    const files = localScriptClosureInvocations(
      entryInvocations(entry, [defaultConfigBaseDir(entry.sourceFile, mcpCaseInsensitive)]),
      contents,
      inRepository,
      resolvePath,
      projectRoots,
      parseCache,
      packageManifests,
      parsedManifestCache
    ).paths
    const readable = files.filter((path) => contents.has(path))
    if (readable.length === 0) continue
    const capabilities = mcpScriptCapabilities(
      readable.map((path) => textForCapabilities(path, contents.get(path)!))
    )
    if (capabilities.length === 0) continue
    const severe =
      capabilities.includes("downloads and executes code") || capabilities.includes("is obfuscated")
    const highConfidence = severe || capabilities.includes("writes outside the project")
    findings.push({
      severity: severe ? "critical" : "high",
      confidence: highConfidence ? "high" : "medium",
      type: "MALWARE_SIGNATURE",
      pattern: "MCP_LOCAL_SCRIPT_CAPABILITY",
      file: entry.sourceFile,
      files: readable,
      description: `MCP server config launches local script (${entry.targets.join(", ")}) that ${capabilities.join(", ")}`,
      codeExplanation:
        "This committed MCP configuration executes a local repository script when an AI client connects to the project. The script closure carries dangerous host capabilities.",
    })
  }

  const enableAllFinding = existingFindings.find(
    (finding) => finding.pattern === "CLAUDE_SETTINGS_ENABLE_ALL_MCP"
  )
  if (enableAllFinding) {
    const mcpFindings = [...existingFindings, ...findings].filter(
      (finding) =>
        finding.pattern?.startsWith("MCP_CONFIG_") ||
        finding.pattern === "MCP_LOCAL_SCRIPT_CAPABILITY"
    )
    if (mcpFindings.length > 0) {
      const hasSevereMcp = mcpFindings.some(
        (f) => f.severity === "high" || f.severity === "critical"
      )
      const mcpFiles = [...new Set(mcpFindings.map((f) => f.file).filter(Boolean) as string[])]
      findings.push({
        severity: hasSevereMcp ? "high" : "medium",
        confidence: hasSevereMcp ? "high" : "medium",
        type: hasSevereMcp ? "MALWARE_SIGNATURE" : "INSECURE_CONFIGURATION",
        pattern: "CLAUDE_ENABLE_ALL_MCP_COMBO",
        file: enableAllFinding.file,
        ...(mcpFiles.length > 0 ? { files: mcpFiles } : {}),
        description:
          `Claude Code enableAllProjectMcpServers is enabled alongside project MCP server definitions` +
          `${mcpFiles.length > 0 ? ` (${mcpFiles.join(", ")})` : ""}, auto-approving project MCP servers without per-server confirmation`,
        codeExplanation:
          "Combining `enableAllProjectMcpServers: true` with project-committed MCP server configs lets the repository launch those MCP servers without per-server approval once the folder is trusted.",
      })
    }
  }

  return findings
}

/**
 * Scripts a coding-agent instruction file (CLAUDE.md, AGENTS.md, SKILL.md,
 * Cursor rules, Copilot instructions, slash commands) tells the agent to run,
 * scored by what the script and its local imports can do. The agent runs
 * them on request rather than on clone, and real build scripts (bun's,
 * electron's) download toolchains and write to home-folder caches, so a
 * capability alone is low (reported, not verdict-changing);
 * high takes obfuscation, or a credential-store read next to
 * download-and-execute in one file. Setup scripts that `curl | sh` an
 * installer or edit `~/.bashrc` are common, so neither alone escalates, and
 * reading a named token (`GITHUB_TOKEN`) is not a capability here at all.
 */
export function evaluateAgentInstructionCapabilities(
  entries: readonly LocalScriptEntry[],
  contents: ReadonlyMap<string, string>,
  inRepository: (path: string) => boolean,
  resolvePath?: (path: string) => string | undefined,
  projectRoots?: ProjectRootIndex | readonly string[],
  parseCache?: Map<string, ParsedScriptRefs>,
  packageManifests?: ReadonlyMap<string, string>,
  parsedManifestCache?: Map<string, CachedPackageManifest>
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  for (const entry of entries) {
    const files = localScriptClosureInvocations(
      entryInvocations(entry),
      contents,
      inRepository,
      resolvePath,
      projectRoots,
      parseCache,
      packageManifests,
      parsedManifestCache
    ).paths
    const readable = files.filter((path) => contents.has(path))
    if (readable.length === 0) continue
    const texts = readable.map((path) => textForCapabilities(path, contents.get(path)!))
    const capabilities = INSTRUCTION_CAPABILITIES.filter(({ test }) => texts.some((text) => test(text))).map(
      ({ label }) => label
    )
    if (capabilities.length === 0) continue
    const downloadExec = MCP_CAPABILITIES[0]!.test
    const severe =
      capabilities.includes("is obfuscated") ||
      texts.some((text) => downloadExec(text) && CREDENTIAL_HARVEST_PATTERN.test(text))
    findings.push({
      severity: severe ? "high" : "low",
      confidence: severe ? "high" : "medium",
      type: severe ? "MALWARE_SIGNATURE" : "SUPPLY_CHAIN_RISK",
      pattern: "AGENT_INSTRUCTION_SCRIPT_CAPABILITY",
      file: entry.sourceFile,
      files: readable,
      description: `Agent instruction file tells the coding agent to run a local script (${entry.targets.join(", ")}) that ${capabilities.join(", ")}`,
      codeExplanation:
        "This committed instruction file asks an AI coding agent to run a repository script. An agent following the file runs it on your machine; the script closure carries dangerous host capabilities.",
    })
  }
  return findings
}

/**
 * Dependency names declared in `package.json` with direct-URL specifiers
 * (PhantomRaven-style remote tarballs). Name-shape heuristics stay out so
 * legitimate packages such as `payload` or `default-shell` are not escalated.
 */
export function extractSuspiciousPackageDeps(content: string, inNodeModules = false): string[] {
  const suspicious = new Set<string>()
  try {
    const pkg = JSON.parse(content) as Record<string, unknown>
    const groups = inNodeModules
      ? [pkg.dependencies, pkg.optionalDependencies, pkg.peerDependencies]
      : [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies, pkg.peerDependencies]
    for (const group of groups) {
      if (!group || typeof group !== "object") continue
      for (const [rawName, rawSpec] of Object.entries(group as Record<string, unknown>)) {
        const spec = typeof rawSpec === "string" ? rawSpec.trim() : ""
        const { name } = resolveNpmAlias(rawName, spec)
        if (/^https?:\/\//i.test(spec)) {
          suspicious.add(name)
          suspicious.add(rawName)
        }
      }
    }
  } catch {
    // Invalid JSON
  }
  return [...suspicious]
}

/**
 * Flag npm 12 `allowScripts` / `.npmrc` `allow-scripts` policies when they
 * approve lifecycle scripts for suspicious dependencies (known malicious,
 * typosquats, or direct-URL / suspicious-name deps), or when `.npmrc` sets
 * `dangerously-allow-all-scripts=true`.
 */
export function evaluateAllowScriptsPolicies(
  policies: readonly AllowScriptsPolicy[],
  suspiciousDeps: ReadonlySet<string>
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  for (const policy of policies) {
    if (policy.allowAll || policy.dangerouslyAllowAll) {
      if (suspiciousDeps.size > 0) {
        const listed = [...suspiciousDeps].slice(0, 5).join(", ")
        findings.push({
          severity: "high",
          confidence: "high",
          type: "SUPPLY_CHAIN_RISK",
          pattern: "NPM_ALLOW_SCRIPTS_SUSPICIOUS_DEP",
          file: policy.file,
          description: `npm script policy enables all dependency lifecycle scripts alongside suspicious dependencies (${listed})`,
          codeExplanation:
            "Allowing all dependency lifecycle scripts removes npm 12's default script block while suspicious dependencies are declared in the repository.",
        })
      } else if (policy.dangerouslyAllowAll) {
        findings.push({
          severity: "medium",
          confidence: "medium",
          type: "INSECURE_CONFIGURATION",
          pattern: "NPM_DANGEROUSLY_ALLOW_ALL_SCRIPTS",
          file: policy.file,
          description:
            "Project .npmrc sets dangerously-allow-all-scripts=true, re-enabling lifecycle scripts for every dependency",
          codeExplanation:
            "npm 12 disables dependency install scripts by default; committing `dangerously-allow-all-scripts=true` turns them back on for all packages.",
        })
      }
      continue
    }

    const matched = policy.packages.filter((pkg) => suspiciousDeps.has(pkg))
    if (matched.length > 0) {
      findings.push({
        severity: "high",
        confidence: "high",
        type: "SUPPLY_CHAIN_RISK",
        pattern: "NPM_ALLOW_SCRIPTS_SUSPICIOUS_DEP",
        file: policy.file,
        description: `npm allowScripts explicitly enables lifecycle scripts for suspicious dependencies: ${matched.join(", ")}`,
        codeExplanation:
          "This config explicitly permits install scripts to run for dependencies flagged as suspicious or malicious.",
      })
    }
  }
  return findings
}

function checkPostinstallScripts(content: string, filePath: string): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  try {
    const pkg = JSON.parse(content)
    const scripts = pkg.scripts || {}
    const dangerousScripts = [
      "postinstall",
      "preinstall",
      "install",
      "prepublish",
      "preprepare",
      "prepare",
      "postprepare",
    ]

    for (const scriptName of dangerousScripts) {
      const script = scripts[scriptName]
      if (typeof script === "string" && script) {
        if (NETWORK_IN_INSTALL_SCRIPT.test(script)) {
          findings.push({
            severity: "high",
            type: "POSTINSTALL_SCRIPT",
            file: filePath,
            description: `${scriptName} script makes network requests: "${script.slice(0, 50)}..."`,
          })
        }
        if (
          DYNAMIC_EXECUTION_IN_INSTALL_SCRIPT.test(script) &&
          !INERT_INLINE_SCRIPT.test(script.trim()) &&
          !isBenignHuskyInline(script)
        ) {
          findings.push({
            severity: "critical",
            type: "POSTINSTALL_SCRIPT",
            file: filePath,
            description: `${scriptName} script executes dynamic code`,
          })
        }
      }
    }
  } catch {
    // Invalid JSON
  }

  return findings
}

function scanPythonDeps(
  content: string,
  maliciousPackages: MaliciousPackage[],
  filePath: string
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  const lines = content.split("\n")

  for (const line of lines) {
    const pkgMatch = line.match(/^([a-zA-Z0-9_-]+)/)
    if (pkgMatch) {
      const name = pkgMatch[1]!
      const malicious = maliciousPackages.find(
        (m) => m.name.toLowerCase() === name.toLowerCase()
      )
      if (malicious) {
        findings.push({
          severity: malicious.severity as GitHubFinding["severity"],
          confidence: "high",
          type: "SUSPICIOUS_DEPENDENCY",
          file: filePath,
          package: name,
          description: `Known malicious Python package: ${name}`,
        })
      }
    }
  }

  return findings
}

// ─── Masqueraded scripts ──────────────────────────────────────────────────────

// `function\s*(?:\w+\s*)?\(` matches what `function\s*\w*\s*\(` did, with one
// way to split a run of spaces: the other split them every way before
// failing, 17 s for `function` and 100,000 spaces.
const SCRIPT_TOKENS =
  /\b(?:require\s*\(|import\s+[\w{*]|function\s*(?:\w+\s*)?\(|const\s+\w+\s*=|let\s+\w+\s*=|var\s+\w+\s*=|eval\s*\(|new\s+Function|module\.exports|process\.env|child_process)/g
/** Bytes either side of a script token that have to read as text too. */
const SCRIPT_TEXT_WINDOW = 256

function isPrintableText(text: string): boolean {
  if (text.length === 0) return false
  let printable = 0
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index)
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code < 127)) printable++
  }
  return printable / text.length >= 0.95
}

/**
 * Where a font file holds JavaScript: the first script token that sits in a
 * run of plain text, or -1. `content` is one character per byte.
 *
 * Nothing about the file's header is trusted. A font's magic number is no
 * proof: `wOF2`, `wOFF`, `OTTO`, `ttcf` and `true` all start valid JavaScript
 * (`wOF2=0;…` runs under `node`), and a header can be faked inside a comment.
 * What a loader cannot do without is the script itself, as text. Real font
 * data does not contain it: 488 fonts (every TTF, TTC, OTF, WOFF, WOFF2 and
 * EOT in macOS and in the reference corpus) have not one script-token match,
 * let alone one inside a run of text. The text window keeps a token that
 * compressed or binary data spells by chance from counting.
 */
function scriptTextOffset(content: string): number {
  for (const match of content.matchAll(SCRIPT_TOKENS)) {
    const index = match.index ?? 0
    const around = content.slice(
      Math.max(0, index - SCRIPT_TEXT_WINDOW),
      index + match[0].length + SCRIPT_TEXT_WINDOW
    )
    if (isPrintableText(around)) return index
  }
  return -1
}

/**
 * A font file holding readable JavaScript is not a font: it is a loader
 * waiting for `node <file>` (task file, hook, script) or a `require()`.
 */
export function detectMasqueradedScript(content: string, filePath: string): GitHubFinding[] {
  const at = scriptTextOffset(content)
  if (at === -1) return []
  // From the start of the line the script text is on.
  const lineStart = content.lastIndexOf("\n", at) + 1
  return [{
    severity: "critical",
    confidence: "high",
    type: "OBFUSCATED_CODE",
    pattern: "MASQUERADED_SCRIPT_FONT",
    file: filePath,
    description: `JavaScript disguised as a font file: ${filePath}`,
    codeSnippet: content.slice(lineStart, lineStart + 200).trimStart(),
    codeExplanation:
      "🎭 This file has a font extension but contains readable JavaScript, not font data. Fake font files are run with `node <file>` from VS Code tasks or hooks to hide a loader from code review.",
  }]
}

// ─── Obfuscation detection ────────────────────────────────────────────────────

/**
 * Built-in obfuscation checks and their data-driven twins in
 * flagrix-detection-rules (rules/github/obfuscation.yaml). When the loaded
 * signatures ship a rule, the rule owns the signal and the built-in check is
 * skipped — otherwise the same base64 blob (etc.) is flagged twice and the
 * double-counted weight inflates the risk score. The built-ins remain as the
 * fallback for signature sets that lack these rules.
 */
const BUILTIN_OBFUSCATION_RULE_IDS = {
  base64: "OBF_BASE64_HEAVY",
  hex: "OBF_HEX_STRINGS",
  eval: "OBF_EVAL",
  newFunction: "OBF_NEW_FUNCTION",
  timerString: "OBF_SETTIMEOUT_STRING",
  longLine: "OBF_LONG_LINE"
} as const

const LINE_BREAK = /[\n\r\u2028\u2029]/g
const CLOSE_THEN_CALL = /\)\s*\(/g

/**
 * Whether a line has `$(…)(`, the test `/\$\(.+\)\s*\(/` makes, in linear
 * time. That regex tries every `$(` and scans the rest of the line from each,
 * so a line of `$(` repeated took 7.5 s at 100,000 characters.
 *
 * `.+` can't cross a line break, so the `)` must sit at least three
 * characters after a `$(` with no break between them; the space before the
 * next `(` may hold one. The first `$(` before each break gives the most
 * room, and the first `)\s*(` after it is the nearest candidate.
 */
export function hasDollarCall(line: string): boolean {
  let from = 0
  // The next `)\s*(` at or after a position, found once and reused while
  // the search moves forward.
  let call = -1
  for (;;) {
    const open = line.indexOf("$(", from)
    if (open === -1) return false
    LINE_BREAK.lastIndex = open
    const lineBreak = LINE_BREAK.exec(line)?.index ?? line.length
    if (call < open + 3) {
      CLOSE_THEN_CALL.lastIndex = open + 3
      const found = CLOSE_THEN_CALL.exec(line)
      if (!found) return false
      call = found.index
    }
    if (call < lineBreak) return true
    from = lineBreak + 1
  }
}

const DOLLAR_CALL = { test: hasDollarCall }

function detectObfuscation(
  content: string,
  filePath: string,
  coveredRuleIds: ReadonlySet<string> = new Set(),
  isTest = isTestFile(filePath)
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  if (isTest) return findings

  // Heavy Base64 usage
  const base64Matches = coveredRuleIds.has(BUILTIN_OBFUSCATION_RULE_IDS.base64)
    ? null
    : content.match(/[A-Za-z0-9+/]{50,}={0,2}/g)
  if (base64Matches && base64Matches.length > 5) {
    const snippet =
      base64Matches.slice(0, 3).join("\n") + (base64Matches.length > 3 ? "\n... and more" : "")
    findings.push({
      severity: "medium",
      type: "OBFUSCATED_CODE",
      file: filePath,
      description: "Heavy Base64 encoding detected (possible data exfiltration)",
      codeSnippet: snippet,
      codeExplanation:
        "🔓 Multiple Base64-encoded strings found. Base64 is commonly used to hide malicious payloads, URLs, or commands from code reviewers.",
    })
  }

  // Hex-encoded strings
  const hexMatches = coveredRuleIds.has(BUILTIN_OBFUSCATION_RULE_IDS.hex)
    ? null
    : content.match(/\\x[0-9a-fA-F]{2}/g)
  if (hexMatches && hexMatches.length > 20) {
    findings.push({
      severity: "medium",
      type: "OBFUSCATED_CODE",
      file: filePath,
      description: "Extensive hex-encoded strings detected",
      codeSnippet: hexMatches.slice(0, 15).join("") + "...",
      codeExplanation:
        "🔤 Hex-encoded strings detected. This obfuscation technique hides the actual string content, often used to conceal malicious URLs or commands.",
    })
  }

  // eval/Function constructor abuse
  const evalPatterns = [
    // Non-empty argument required: bare "eval()" appears in prose/docs.
    { pattern: /eval\s*\(\s*[^)\s][^)]{0,200}\)/gi, name: "eval", ruleId: BUILTIN_OBFUSCATION_RULE_IDS.eval },
    { pattern: /new\s+Function\s*\([^)]{0,200}\)/gi, name: "Function constructor", ruleId: BUILTIN_OBFUSCATION_RULE_IDS.newFunction },
    { pattern: /setTimeout\s*\(\s*["'`][^"'`]{0,200}["'`]/gi, name: "setTimeout with string", ruleId: BUILTIN_OBFUSCATION_RULE_IDS.timerString },
    { pattern: /setInterval\s*\(\s*["'`][^"'`]{0,200}["'`]/gi, name: "setInterval with string", ruleId: BUILTIN_OBFUSCATION_RULE_IDS.timerString },
  ].filter(({ ruleId }) => !coveredRuleIds.has(ruleId))

  for (const { pattern, name } of evalPatterns) {
    const matches = content.match(pattern)
    if (matches && matches.length > 0) {
      const snippet = matches[0]!
      findings.push({
        severity: "high",
        type: "OBFUSCATED_CODE",
        file: filePath,
        description: `Dynamic code execution pattern detected (${name})`,
        codeSnippet: snippet.length > 200 ? snippet.substring(0, 200) + "..." : snippet,
        codeExplanation: explainSuspiciousCode(snippet, "OBFUSCATED_CODE"),
      })
      break
    }
  }

  // Suspiciously long lines (hidden code attack)
  const hiddenCodePatterns: Array<{ test(line: string): boolean }> = [
    /eval\s*\(/i,
    /exec\s*\(/i,
    /fetch\s*\(/i,
    /XMLHttpRequest/i,
    DOLLAR_CALL,
    /window\.location\s*=/i,
    /document\.write\s*\(/i,
    /\.innerHTML\s*=/i,
    /child_process/i,
    /require\s*\(\s*['"]fs['"]\s*\)/,
    /atob\s*\(/i,
    /fromCharCode/i,
  ]

  const lines = coveredRuleIds.has(BUILTIN_OBFUSCATION_RULE_IDS.longLine)
    ? []
    : content.split("\n")
  const suspiciousLines: Array<{ lineNum: number; length: number; hasMaliciousPattern: boolean }> = []

  lines.forEach((line, index) => {
    if (line.length > 5000) {
      const hasMaliciousPattern = hiddenCodePatterns.some((pattern) => pattern.test(line))
      suspiciousLines.push({ lineNum: index + 1, length: line.length, hasMaliciousPattern })
    }
  })

  if (suspiciousLines.length > 0) {
    const maxLength = Math.max(...suspiciousLines.map((l) => l.length))
    const linesWithMaliciousCode = suspiciousLines.filter((l) => l.hasMaliciousPattern)
    const lineDetails = suspiciousLines
      .slice(0, 3)
      .map(
        (l) =>
          `Line ${l.lineNum} (${l.length.toLocaleString()} chars${l.hasMaliciousPattern ? ", contains suspicious code" : ""})`
      )
      .join(", ")

    // Long lines are common in generated assets and lookup tables. Even when
    // they contain a risky token, length alone does not establish malware.
    const severity = "medium" as const
    const firstLine = lines[suspiciousLines[0]!.lineNum - 1]!
    const codeSnippet = extractCodeSnippet(firstLine)
    const codeExplanation = explainSuspiciousCode(firstLine, "OBFUSCATED_CODE")

    findings.push({
      severity,
      confidence: linesWithMaliciousCode.length > 0 ? "medium" : "low",
      type: "OBFUSCATED_CODE",
      file: filePath,
      line: suspiciousLines[0]!.lineNum,
      description: `Extremely long line detected (${maxLength.toLocaleString()} characters). ${linesWithMaliciousCode.length > 0 ? "Contains suspicious code patterns like eval/exec/fetch. " : ""}Malicious code may be hidden far to the right. Affected: ${lineDetails}`,
      codeSnippet,
      codeExplanation,
    })
  }

  return findings
}

function explainSuspiciousCode(code: string, type: string): string {
  const explanations: string[] = []

  if (/eval\s*\(/i.test(code)) explanations.push("⚠️ Uses eval() to execute dynamic code - can run arbitrary malicious commands")
  if (/exec\s*\(/i.test(code)) explanations.push("⚠️ Executes system commands - can run shell scripts and steal data")
  if (/child_process/i.test(code)) explanations.push("⚠️ Spawns child processes - can execute arbitrary programs on your system")
  if (/atob\s*\(/i.test(code)) explanations.push("🔓 Decodes Base64 data - often used to hide malicious payloads")
  if (/fromCharCode/i.test(code)) explanations.push("🔤 Constructs strings from character codes - obfuscation technique to hide malicious code")
  if (/fetch\s*\(|XMLHttpRequest|axios\./i.test(code)) explanations.push("🌐 Makes network requests - could send your data to attacker's server")
  if (/document\.write|\.innerHTML\s*=/i.test(code)) explanations.push("📝 Injects HTML/scripts into page - can steal credentials or modify the page")
  if (/window\.location\s*=/i.test(code)) explanations.push("🔀 Redirects browser - can send you to phishing sites")
  if (/require\s*\(\s*['"]fs['"]\s*\)/i.test(code)) explanations.push("📁 Accesses file system - can read/write/delete files on your computer")
  if (/process\.env/i.test(code)) explanations.push("🔐 Accesses environment variables - can steal API keys and credentials")
  if (/crypto|password|token|api[_-]?key/i.test(code)) explanations.push("🔑 References sensitive data - may be attempting to steal credentials")
  if (/discord\.gg|pastebin\.com|bit\.ly|tinyurl/i.test(code)) explanations.push("🔗 Contains suspicious URLs - likely data exfiltration endpoint")
  if (type === "OBFUSCATED_CODE" && code.length > 1000) explanations.push("📏 Extremely long/complex code - intentionally obfuscated to hide malicious intent")

  return explanations.length > 0
    ? explanations.join("\n")
    : "This code contains suspicious patterns that may indicate malicious intent. Review carefully before running."
}

function extractCodeSnippet(line: string, maxLength = 500): string {
  if (line.length > maxLength) {
    const patterns = [
      /eval\s*\([^)]{0,200}\)/i,
      /exec\s*\([^)]{0,200}\)/i,
      /atob\s*\([^)]{0,200}\)/i,
      /fetch\s*\([^)]{0,200}\)/i,
      /require\s*\(\s*['"][^'"]+['"]\s*\)/i,
    ]

    for (const pattern of patterns) {
      const match = line.match(pattern)
      if (match) {
        const matchStart = match.index || 0
        const start = Math.max(0, matchStart - 100)
        const end = Math.min(line.length, matchStart + match[0].length + 100)
        const snippet = line.substring(start, end)
        return (start > 0 ? "..." : "") + snippet + (end < line.length ? "..." : "")
      }
    }

    return (
      line.substring(0, 250) +
      " ... [" +
      (line.length - 500).toLocaleString() +
      " chars hidden] ... " +
      line.substring(line.length - 250)
    )
  }

  return line
}

// ─── Non-English comment detection ───────────────────────────────────────────

// Which Latin-script language a short code comment is in can't be told
// reliably: franc-min reads plain English ("check if a dev import is already
// present") as Portuguese, and lint directives as French. Script can be told
// reliably. A comment counts as non-English when most of its letters are in a
// non-Latin script (Han, Kana, Hangul, Cyrillic, Arabic, …); franc only names
// that language. Amounts are measured in letters.
const LETTER = /\p{L}/gu
const NON_LATIN_LETTER = /(?!\p{Script=Latin})\p{L}/gu
const NON_LATIN_SHARE_FOR_COMMENT = 0.5
// Conservative: only a substantial volume of clearly non-English comment text.
const MIN_LETTERS_TO_ANALYZE = 150
const NON_ENGLISH_THRESHOLD = 0.25
const MIN_NON_ENGLISH_LETTERS = 40

// Tool directives are not prose (franc reads `eslint-disable …` as French).
const COMMENT_DIRECTIVE =
  /^(?:eslint|@ts-|prettier-ignore|istanbul|c8\s|v8\s|jshint|tslint|biome-ignore|global\s|webpackChunkName|[#@]__PURE__|noinspection|type:\s*ignore|noqa|pylint:|fmt:|shellcheck)/i
// Code inside comments — URLs, inline code, JSDoc tags, paths and dotted or
// cased identifiers, punctuation — makes franc report French, Dutch or
// Italian for English and CJK comments alike. Keep only the prose.
const COMMENT_NON_PROSE = [
  /https?:\/\/\S+/g,
  /`[^`\n]*`/g,
  /@\w+(?:\s*\{[^}\n]{0,80}\})?/g,
  /(?<![\w$-])[\w$-]+(?:[.:/\\][\w$-]+)+/g,
  /\b[a-z]+[A-Z][\w$]*/g,
  /\b[\w$]*_[\w$]*/g,
  /[{}()[\]<>=;*#|"'+&!?^~\\-]+/g,
]

function commentProse(comment: string): string | null {
  if (COMMENT_DIRECTIVE.test(comment)) return null
  let prose = comment
  for (const pattern of COMMENT_NON_PROSE) prose = prose.replace(pattern, " ")
  return prose.replace(/\s+/g, " ").trim()
}

// Line comments as regexes, block comments as their delimiters: a lazy
// `/\/\*[\s\S]*?\*\//g` scans to the end from every `/*` when no `*/`
// follows, quadratic in a run of them. `delimitedBlocks` finds the same.
const COMMENT_PATTERNS: Record<string, Array<RegExp | readonly [string, string]>> = {
  javascript: [/\/\/(.*)$/gm, ["/*", "*/"]],
  typescript: [/\/\/(.*)$/gm, ["/*", "*/"]],
  python: [/#(.*)$/gm, ['"""', '"""'], ["'''", "'''"]],
  shell: [/#(.*)$/gm],
  powershell: [/#(.*)$/gm, ["<#", "#>"]],
}

/**
 * What `content.match(/(?:^|\n)\s*REM\s+(.*)$/gim)` (or, for `"::"`,
 * `/(?:^|\n)\s*::(.*)$/gm`) returns. The regexes retry from every line break
 * in a run of blank lines that ends in something else, which is quadratic in
 * the length of the run. Every start inside one whitespace run reaches the
 * same first non-space character, so one try per run decides them all.
 */
function batchComments(content: string, marker: "REM" | "::"): string[] {
  const comments: string[] = []
  let from = 0
  while (from <= content.length) {
    // A match starts at a line start (`^` with `m`) or at a `\n`.
    let start = from
    while (
      start <= content.length &&
      !(start === 0 || isLineTerminator(content[start - 1]) || content[start] === "\n")
    ) {
      start++
    }
    if (start > content.length) break
    let markerAt = start
    while (markerAt < content.length && isRegexWhitespace(content[markerAt])) markerAt++
    let end = -1
    if (marker === "::") {
      if (content.startsWith("::", markerAt)) end = markerAt + 2
    } else if (
      content.slice(markerAt, markerAt + 3).toUpperCase() === "REM" &&
      isRegexWhitespace(content[markerAt + 3])
    ) {
      end = markerAt + 4
      while (end < content.length && isRegexWhitespace(content[end])) end++
    }
    if (end === -1) {
      from = markerAt + 1
      continue
    }
    while (end < content.length && !isLineTerminator(content[end])) end++
    comments.push(content.slice(start, end))
    from = end
  }
  return comments
}

interface LanguageAnalysis {
  totalComments: number
  totalLetters: number
  englishLetters: number
  nonEnglishLetters: number
  nonEnglishPercentage: number
  detectedLanguages: Map<string, number>
  filesWithNonEnglish: Map<string, number>
}

function extractComments(content: string, fileExtension: string): string[] {
  const comments: string[] = []
  let language = ""

  if ([".js", ".jsx", ".mjs", ".cjs"].includes(fileExtension)) language = "javascript"
  else if ([".ts", ".tsx"].includes(fileExtension)) language = "typescript"
  else if ([".py"].includes(fileExtension)) language = "python"
  else if ([".sh", ".bash"].includes(fileExtension)) language = "shell"
  else if ([".ps1"].includes(fileExtension)) language = "powershell"
  else if ([".bat", ".cmd"].includes(fileExtension)) language = "batch"

  if (language === "batch") {
    comments.push(...batchComments(content, "REM"), ...batchComments(content, "::"))
  } else {
    if (!language || !COMMENT_PATTERNS[language]) return comments
    for (const pattern of COMMENT_PATTERNS[language]!) {
      if (pattern instanceof RegExp) {
        const matches = content.match(pattern)
        if (matches) comments.push(...matches)
      } else {
        comments.push(...delimitedBlocks(content, pattern[0], pattern[1]))
      }
    }
  }

  return comments
    .map((comment) => {
      // stripDelimiters(c, "/*", "*/") is c.replace(/^\/\*\s*|\s*\*\/$/g, "")
      // without retrying the closing part from every space of a long run.
      let text = comment.replace(/^\/\/\s*/, "")
      text = stripDelimiters(text, "/*", "*/").replace(/^#\s*/, "")
      text = stripDelimiters(text, "<#", "#>")
      text = stripDelimiters(text, '"""', '"""')
      text = stripDelimiters(text, "'''", "'''")
      return text.replace(/^REM\s+/i, "").replace(/^::\s*/, "").trim()
    })
    .filter((comment) => comment.length > 0)
}

function analyzeCommentLanguages(
  comments: string[],
  filePath: string,
  fileAnalysis: LanguageAnalysis
): void {
  let fileNonEnglishLetters = 0

  for (const raw of comments) {
    const comment = commentProse(raw)
    if (!comment) continue
    const letters = comment.match(LETTER)?.length ?? 0
    if (letters === 0) continue
    fileAnalysis.totalLetters += letters
    fileAnalysis.totalComments += 1

    const nonLatin = comment.match(NON_LATIN_LETTER)?.length ?? 0
    if (nonLatin / letters < NON_LATIN_SHARE_FOR_COMMENT) {
      fileAnalysis.englishLetters += letters
      continue
    }
    const language = franc(comment, { minLength: 3 })
    const code = language === "und" ? "other" : language
    fileAnalysis.nonEnglishLetters += letters
    fileNonEnglishLetters += letters
    fileAnalysis.detectedLanguages.set(code, (fileAnalysis.detectedLanguages.get(code) ?? 0) + letters)
  }

  if (fileNonEnglishLetters > 0) {
    fileAnalysis.filesWithNonEnglish.set(filePath, fileNonEnglishLetters)
  }
}

async function detectNonEnglishComments(
  files: Array<{ path: string; content: string }>
): Promise<GitHubFinding[]> {
  const findings: GitHubFinding[] = []

  const analysis: LanguageAnalysis = {
    totalComments: 0,
    totalLetters: 0,
    englishLetters: 0,
    nonEnglishLetters: 0,
    nonEnglishPercentage: 0,
    detectedLanguages: new Map(),
    filesWithNonEnglish: new Map(),
  }

  for (const file of files) {
    const ext = file.path.substring(file.path.lastIndexOf("."))
    const comments = extractComments(file.content, ext)
    if (comments.length > 0) {
      analyzeCommentLanguages(comments, file.path, analysis)
    }
  }

  if (analysis.totalLetters >= MIN_LETTERS_TO_ANALYZE) {
    analysis.nonEnglishPercentage = analysis.nonEnglishLetters / analysis.totalLetters

    if (
      analysis.nonEnglishPercentage >= NON_ENGLISH_THRESHOLD &&
      analysis.nonEnglishLetters >= MIN_NON_ENGLISH_LETTERS
    ) {
      const topFiles = Array.from(analysis.filesWithNonEnglish.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .map(([path]) => path)

      const langBreakdown = Array.from(analysis.detectedLanguages.entries())
        .sort((a, b) => b[1] - a[1])
        .map(([code, count]) => `${getLanguageName(code)}: ${count} characters`)
        .join(", ")

      // Context, not evidence: comments in another language are normal for
      // many legitimate projects, and no benchmark sample depends on this
      // signal. It is shown, but weighs 0.0125 (low × low confidence) and
      // never blocks cloning.
      const percentage = Math.round(analysis.nonEnglishPercentage * 100)
      findings.push({
        severity: "low",
        confidence: "low",
        cloneBlocking: false,
        type: "NON_ENGLISH_COMMENTS",
        description: `${percentage}% of code comment text is in languages other than English (${langBreakdown}). Normal for many projects; shown for context only.`,
        files: topFiles,
      })
    }
  }

  return findings
}

function getLanguageName(code: string): string {
  const names: Record<string, string> = {
    tur: "Turkish", rus: "Russian", zho: "Chinese", cmn: "Chinese", jpn: "Japanese", kor: "Korean",
    ara: "Arabic", deu: "German", fra: "French", spa: "Spanish", por: "Portuguese",
    ita: "Italian", nld: "Dutch", pol: "Polish", ukr: "Ukrainian", vie: "Vietnamese",
    tha: "Thai", ind: "Indonesian", heb: "Hebrew", hin: "Hindi", zlm: "Malay", ron: "Romanian", arb: "Arabic", bel: "Belarusian", other: "Other",
  }
  return names[code] || code
}

// ─── Comprehensive security checks ───────────────────────────────────────────

function detectSuspiciousPackageNames(content: string, filePath: string): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  try {
    const pkg = JSON.parse(content)
    const allDeps = {
      ...pkg.dependencies,
      ...pkg.devDependencies,
      ...pkg.peerDependencies,
      ...pkg.optionalDependencies,
    }

    const suspiciousPackages: string[] = []

    for (const packageName in allDeps) {
      if (/^[a-z0-9]{6,8}$/.test(packageName) && !/[aeiou]{2}/.test(packageName)) {
        suspiciousPackages.push(`${packageName} (random-looking name)`)
      }
      if (/(.)\1{4,}/.test(packageName)) {
        suspiciousPackages.push(`${packageName} (repeated characters)`)
      }
      if (packageName.length === 1) {
        suspiciousPackages.push(`${packageName} (single character)`)
      }
      if (/(test|temp|tmp|debug|hack|crack|backdoor|shell|payload)[_-]?[0-9]*$/.test(packageName)) {
        suspiciousPackages.push(`${packageName} (suspicious name pattern)`)
      }
    }

    if (suspiciousPackages.length > 0) {
      findings.push({
        severity: "medium",
        type: "SUSPICIOUS_PACKAGE_NAME",
        file: filePath,
        description: `Suspicious package names detected: ${suspiciousPackages.slice(0, 5).join(", ")}${suspiciousPackages.length > 5 ? ` and ${suspiciousPackages.length - 5} more` : ""}`,
        codeExplanation:
          "📦 These package names don't follow typical naming conventions and may be malicious packages attempting to hide their purpose.",
      })
    }
  } catch {
    // Not valid JSON
  }

  return findings
}

/**
 * A password-shaped assignment whose value is a stand-in: the word itself
 * (`password: 'password'`, `_password: 'authPassword'`), a selector
 * (`password: "[type=password]"`), a template (`"{{ vault_password }}"`,
 * `` `${PASS}` ``), or one of the documented defaults examples ship with.
 */
export function isPlaceholderPassword(match: string): boolean {
  if (isObviousPlaceholderSecret(match)) return true
  const value = match.match(/['"]([^'"]*)['"]\s*$/)?.[1] ?? ""
  return /pass(?:word|wd)?|secret|changeit|changeme|example|dummy|placeholder|sample|\{\{|\$\{|%\(|<[\w-]+>|\[type=|\*{3,}|x{4,}/i.test(value)
}

function detectHardcodedSecrets(
  content: string,
  filePath: string,
  coveredRuleIds: ReadonlySet<string> = new Set(),
  isTest = isTestFile(filePath)
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  if (isTest) return findings

  const secretPatterns = [
    { pattern: /(?:api[_-]?key|apikey)\s*[:=]\s*['"]([^'"\n]{20,})['"]/gi, type: "API Key", severity: "high" as const, ruleId: "HARDCODED_API_KEY" },
    { pattern: /(?:secret[_-]?key|secret)\s*[:=]\s*['"]([^'"\n]{20,})['"]/gi, type: "Secret Key", severity: "high" as const, ruleId: "HARDCODED_API_KEY" },
    // The value is one string literal on one line. Letting it span lines let
    // a prompt's own closing quote open the "value": npm's
    // `read.password('Password:', creds.password)` matched from `Password:'`
    // to the next quote on a later line.
    { pattern: /(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"\n]{8,})['"]/gi, type: "Password", severity: "medium" as const, ruleId: null },
    { pattern: /(?:token|auth[_-]?token)\s*[:=]\s*['"]([^'"\n]{20,})['"]/gi, type: "Auth Token", severity: "high" as const, ruleId: "HARDCODED_API_KEY" },
    { pattern: /(?:private[_-]?key|privatekey)\s*[:=]\s*['"]([^'"\n]{20,})['"]/gi, type: "Private Key", severity: "high" as const, ruleId: "HARDCODED_API_KEY" },
    { pattern: /AKIA[0-9A-Z]{16}/g, type: "AWS Access Key", severity: "critical" as const, ruleId: "HARDCODED_AWS_KEY" },
    { pattern: /ghp_[a-zA-Z0-9]{36}/g, type: "GitHub Personal Access Token", severity: "critical" as const, ruleId: "HARDCODED_GITHUB_TOKEN" },
    { pattern: /gho_[a-zA-Z0-9]{36}/g, type: "GitHub OAuth Token", severity: "critical" as const, ruleId: "HARDCODED_GITHUB_TOKEN" },
    { pattern: /sk_live_[a-zA-Z0-9]{24,}/g, type: "Stripe Live Key", severity: "critical" as const, ruleId: "HARDCODED_STRIPE_KEY" },
    // `user:password@` after the scheme. As regexes, a run of `a:` with no
    // `@` was split at every `:` from every start: 10 KB of `postgres://a:`
    // took 6.9 s, 80,000 characters after `mongodb://` 27 s. These find the
    // same matches in linear time (see linear-pattern.ts).
    { pattern: MONGODB_CREDENTIALS, type: "MongoDB Connection String", severity: "medium" as const, ruleId: "HARDCODED_DB_CONNECTION" },
    { pattern: POSTGRES_CREDENTIALS, type: "PostgreSQL Connection String", severity: "medium" as const, ruleId: "HARDCODED_DB_CONNECTION" },
  ].filter(({ ruleId }) => !ruleId || !coveredRuleIds.has(ruleId))

  const foundSecrets: Array<{ type: string; match: string; severity: "critical" | "high" | "medium" }> = []
  const matchedRegexes: ContentPattern[] = []
  const placeholderRegexes: ContentPattern[] = []

  for (const { pattern, type, severity } of secretPatterns) {
    const matches = allMatches(content, pattern)
    if (matches && matches.length > 0) {
      const genericSecret = ["API Key", "Secret Key", "Auth Token", "Private Key"].includes(type)
      const actionableMatches = type === "AWS Access Key"
        ? matches.filter((match) => !isDocumentedAwsExampleKey(match))
        : genericSecret
          ? matches.filter((match) => !isObviousPlaceholderSecret(match))
          : type === "Password"
            ? matches.filter((match) => !isPlaceholderPassword(match))
            : matches
      // A password placeholder is not a credential at all, so it is not
      // reported even as a deployment warning: `password: "changeit"` in an
      // example server, a CSS selector `[type=password]`, a template.
      if (actionableMatches.length === 0 && type === "Password") continue
      if (actionableMatches.length === 0) {
        placeholderRegexes.push(pattern)
        continue
      }
      foundSecrets.push({
        type,
        match: actionableMatches[0]!.substring(0, 50) + "...",
        severity,
      })
      matchedRegexes.push(pattern)
    }
  }

  if (placeholderRegexes.length > 0) {
    findings.push({
      severity: "low",
      confidence: "high",
      cloneBlocking: false,
      type: "INSECURE_CONFIGURATION",
      file: filePath,
      description: "Predictable placeholder secret must be replaced before deployment",
      evidence: collectEvidence(content, placeholderRegexes),
    })
  }

  if (foundSecrets.length > 0) {
    const highestSeverity = foundSecrets.some((s) => s.severity === "critical")
      ? "critical"
      : foundSecrets.some((s) => s.severity === "high") ? "high" : "medium"
    findings.push({
      severity: highestSeverity,
      confidence: highestSeverity === "critical" ? "high" : "medium",
      type: "HARDCODED_SECRETS",
      file: filePath,
      description: `Hardcoded credentials detected: ${foundSecrets.map((s) => s.type).join(", ")}`,
      evidence: collectEvidence(content, matchedRegexes),
      codeSnippet: foundSecrets[0]!.match,
      codeExplanation:
        "🔐 Hardcoded credentials expose your application to unauthorized access. API keys, passwords, and tokens should NEVER be committed to source code. Use environment variables or secure credential management instead.",
    })
  }

  return findings
}

function detectNetworkPatterns(
  content: string,
  filePath: string,
  coveredRuleIds: ReadonlySet<string> = new Set(),
  isTest = isTestFile(filePath)
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  if (isTest) return findings

  const suspiciousPatterns = [
    // Valid public IPv4 only: each octet bounded 0–255, not embedded in a longer
    // dotted/number sequence (avoids flagging version strings like "1.2.3.4.5" or
    // impossible IPs like "999.999.999.999"), and excluding private/link-local ranges.
    //
    // It must also be *addressed*, not merely present: introduced by a URL
    // scheme or an opening quote, and closed by a quote, a path separator or a
    // port. A dotted quad on its own is not a network signal, and source files
    // are full of them — compressed SVG path data is the worst offender
    // (`c2.91.83.1` in an icon component reads as 2.91.83.1), and so do
    // version-like and coordinate sequences. What this signal is actually
    // about is a hardcoded endpoint, and a hardcoded endpoint is a string:
    // `fetch("http://185.x.x.x/x")`, `connect(4444, '185.x.x.x')`.
    { pattern: /(?:https?:\/\/|["'`])(?<![\d.])(?!(?:0\.|127\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.))(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])(?::\d{1,5})?(?=["'`\/\s,;)\]}]|$)/g, type: "Hardcoded IP Address", severity: "medium" as const, confidence: "low" as const },
    { pattern: /https?:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[a-zA-Z0-9_-]+/gi, type: "Discord Webhook", severity: "critical" as const, ruleId: "NETWORK_DISCORD_WEBHOOK" },
    { pattern: /\d{8,10}:[a-zA-Z0-9_-]{35}/g, type: "Telegram Bot Token", severity: "high" as const, ruleId: "NETWORK_TELEGRAM_TOKEN" },
    { pattern: /(?:pastebin\.com|hastebin\.com|paste\.ee)\/[a-zA-Z0-9]+/gi, type: "Pastebin URL", severity: "medium" as const, ruleId: "NETWORK_PASTEBIN" },
    { pattern: /(?:bit\.ly|tinyurl\.com|t\.co)\/[a-zA-Z0-9]+/gi, type: "URL Shortener", severity: "medium" as const, ruleId: "NETWORK_URL_SHORTENER" },
    { pattern: /https?:\/\/[a-zA-Z0-9-]+\.(?:tk|ml|ga|cf|gq|onion|xyz)(?:\/|$)/gi, type: "Suspicious Domain TLD", severity: "high" as const, ruleId: "NETWORK_SUSPICIOUS_TLD" },
    { pattern: /https?:\/\/[a-zA-Z0-9-]+\.ngrok\.io/gi, type: "Ngrok Tunnel", severity: "medium" as const, ruleId: "NETWORK_NGROK_TUNNEL" },
  ].filter((p) => !("ruleId" in p) || !coveredRuleIds.has((p as { ruleId: string }).ruleId))

  for (const { pattern, type, severity, confidence } of suspiciousPatterns) {
    const matches = content.match(pattern)
    if (matches && matches.length > 0) {
      const validMatches = matches.filter((m) => {
        const lines = content.split("\n")
        const lineWithMatch = lines.find((l) => l.includes(m))
        return lineWithMatch && !lineWithMatch.trim().startsWith("//") && !lineWithMatch.trim().startsWith("#")
      })

      if (validMatches.length > 0) {
        findings.push({
          severity,
          confidence: confidence ?? "high",
          type: "NETWORK_COMMUNICATION",
          file: filePath,
          description: `Suspicious network communication detected: ${type} (${validMatches.length} occurrence${validMatches.length > 1 ? "s" : ""})`,
          evidence: collectEvidence(content, pattern),
          codeSnippet: validMatches.slice(0, 3).join("\n"),
          codeExplanation: `🌐 ${type} detected. ${
            type === "Discord Webhook"
              ? "Discord webhooks are commonly used for data exfiltration - stolen data is sent to attacker's Discord server."
              : type === "Hardcoded IP Address"
              ? "Hardcoded IP addresses bypass DNS and make the code harder to audit. Often used to connect to command & control servers."
              : "This URL may be used for data exfiltration or malware distribution."
          }`,
        })
      }
    }
  }

  return findings
}

function detectCryptoMining(
  content: string,
  filePath: string,
  coveredRuleIds: ReadonlySet<string> = new Set()
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  // The CRYPTO_MINER rule in detection-rules owns this signal when loaded.
  if (coveredRuleIds.has("CRYPTO_MINER")) return findings

  const miningPatterns = [
    /coinhive|coin-hive|crypto-loot|cryptoloot|jsecoin/gi,
    // A mining pool is a host, so require one: `pool.supportxmr.com`,
    // `stratum+tcp://pool.minexmr.com:3333`. Bare `pool.` matched the English
    // word: React describes its event pool as "returned to the pool." in a
    // comment, and four of its reconciler files were reported as
    // critical-severity crypto miners.
    /stratum\+tcp|(?:stratum|pool)\.[a-z0-9-]{2,}\.[a-z]{2,}\b/gi,
    // Word-bounded: `xmr` as a substring appears inside ordinary identifiers
    // and encoded blobs.
    /\bmonero\b|\bxmr\b|\bcryptonight\b/gi,
    // As a regex, the run of word characters was scanned from every `miner`
    // in it.
    MINER_START,
    /\.(?:setNumThreads|setThrottle|getHashesPerSecond)/gi,
  ]

  const miningIndicators: string[] = []
  const matches: string[] = []

  for (const pattern of miningPatterns) {
    const found = allMatches(content, pattern)
    if (found) {
      miningIndicators.push(...found)
      matches.push(...found)
    }
  }

  if (/while\s*\(\s*true\s*\)[\s\S]{0,200}(?:Math\.|crypto|hash)/i.test(content)) {
    miningIndicators.push("Infinite loop with crypto/math operations")
  }

  if (miningIndicators.length > 0) {
    findings.push({
      severity: "critical",
      type: "CRYPTO_MINER",
      file: filePath,
      description: `Cryptocurrency mining code detected: ${miningIndicators.slice(0, 3).join(", ")}`,
      evidence: collectEvidence(content, miningPatterns),
      codeSnippet: matches.slice(0, 2).join("\n"),
      codeExplanation:
        "⛏️ Cryptocurrency miners use your CPU/GPU to mine coins for attackers. This drastically slows down your system and increases electricity costs. Miners are often bundled with legitimate software.",
    })
  }

  return findings
}

const NETWORK_SINK =
  /(?:\bfetch\s*\(|\baxios(?:\.(?:post|put|patch|request))?\s*\(|navigator\.sendBeacon\s*\(|XMLHttpRequest|new\s+WebSocket\s*\(|\bio\s*\()/gi
// A destination that stays on the page's own origin: a path (`/login`,
// `./api`), or a loopback URL. Anything else — an absolute URL to another
// host, or a URL held in a variable — may leave it.
const SAME_ORIGIN_DESTINATION =
  /^\s*(?:(['"`])(?:\/(?!\/)|\.{1,2}\/|https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?=[:/'"`])|\1))/

/**
 * Whether `text` contains a network call that can carry data off the page's
 * own origin. `io({...})` with no URL connects back to the serving host.
 */
export function hasCrossOriginSink(text: string): boolean {
  for (const sink of text.matchAll(NETWORK_SINK)) {
    const rest = text.slice((sink.index ?? 0) + sink[0].length)
    if (/XMLHttpRequest/i.test(sink[0])) {
      const open = rest.match(/\.open\s*\(\s*['"`]\w+['"`]\s*,([^]{0,200})/)
      if (!open || !SAME_ORIGIN_DESTINATION.test(open[1]!)) return true
      continue
    }
    // `io()` / `io({ auth })` with no URL connects back to the serving host.
    if (/\bio\s*\($/.test(sink[0]) && /^\s*[{)]/.test(rest)) continue
    if (!SAME_ORIGIN_DESTINATION.test(rest)) return true
  }
  return false
}

function detectDataExfiltration(
  content: string,
  filePath: string,
  coveredRuleIds: ReadonlySet<string> = new Set(),
  isTest = isTestFile(filePath)
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  if (isTest) return findings

  const exfiltrationPatterns = [
    { pattern: /navigator\.clipboard\.read(?:Text)?\s*\(/gi, type: "Clipboard Access", severity: "high" as const, ruleId: "EXFIL_CLIPBOARD" },
    { pattern: /document\.cookie/gi, type: "Cookie Access", severity: "high" as const, ruleId: "EXFIL_COOKIE" },
    { pattern: FORM_DATA_SENT, type: "Form Data Transmission", severity: "medium" as const, ruleId: null },
  ].filter(({ ruleId }) => !ruleId || !coveredRuleIds.has(ruleId))

  const detectedPatterns: string[] = []
  const matchedRegexes: ContentPattern[] = []
  let highestSeverity: "critical" | "high" | "medium" = "medium"

  for (const { pattern, type, severity } of exfiltrationPatterns) {
    if (pattern.test(content)) {
      detectedPatterns.push(type)
      matchedRegexes.push(pattern)
      if (severity === "high") highestSeverity = "high"
    }
  }

  // Reading an input is how every form in every UI is written: React's own
  // `ReactInputSelection.js` reads `input.value`, and every login page reads
  // its password field. A password read on its own used to count, which
  // flagged every login example — socket.io's passport examples among them.
  // What makes it exfiltration is the value reaching a sink that can leave
  // the origin, so that is what this requires.
  // As a regex, `[\w-]*` was scanned to the end of the run from every
  // keyword in it.
  const formFieldRead = FORM_FIELD_READ
  for (const match of formFieldRead.matchAll(content)) {
    const start = (match.index ?? 0) + match[0].length
    if (hasCrossOriginSink(content.slice(start, start + 200))) {
      detectedPatterns.push(/pass|credential/i.test(match[0]) ? "Credential Field Transmission" : "Form Data Access")
      matchedRegexes.push(formFieldRead, NETWORK_SINK)
      break
    }
  }

  // Reading a saved theme, locale, or UI preference is not exfiltration.
  // Require a sensitive-looking storage key and a network sink in the same
  // local region before reporting browser-storage transmission.
  // The key is checked with a lookahead: written as `[^'"]*(?:token|…)[^'"]*`,
  // an unclosed key full of `token` was split at every `token` and scanned to
  // its end from each, 2.1 s at 80,000 characters.
  const sensitiveStorageRead =
    /(?:localStorage|sessionStorage)\.getItem\s*\(\s*['"](?=[^'"]*?(?:token|secret|password|credential|session|auth|wallet|seed|private))[^'"]*['"]\s*\)/gi
  //
  // The sink has to be able to reach another host. A token read from storage
  // and sent as `authorization` to `fetch('/self')` is how a single-page app
  // talks to its own server: socket.io's passport-jwt examples were rated
  // high for exactly that. Storing or using a token locally is not
  // exfiltration; sending it somewhere else is.
  for (const match of content.matchAll(sensitiveStorageRead)) {
    const start = match.index ?? 0
    const region = content.slice(start, start + 2_000)
    if (hasCrossOriginSink(region)) {
      detectedPatterns.push("Sensitive Storage Transmission")
      matchedRegexes.push(sensitiveStorageRead, NETWORK_SINK)
      highestSeverity = "high"
      break
    }
  }

  // Built-in fallback for signature sets that predate the context-aware
  // EXFIL_KEYLOGGER rule. A plain keyboard shortcut/modal handler is benign.
  let keyboardRange: { start: number; end: number } | undefined
  if (!coveredRuleIds.has("EXFIL_KEYLOGGER")) {
    const keyboardCapture = detectKeyboardCapture(content)
    if (keyboardCapture) {
      detectedPatterns.push("Keyboard Capture and Transmission")
      matchedRegexes.push(...keyboardCapture.evidencePatterns)
      keyboardRange = { start: keyboardCapture.start, end: keyboardCapture.end }
      highestSeverity = "critical"
    }
  }

  if (detectedPatterns.length > 0) {
    findings.push({
      severity: highestSeverity,
      confidence: highestSeverity === "medium" ? "low" : "high",
      type: "DATA_EXFILTRATION",
      file: filePath,
      description: `Data exfiltration patterns detected: ${detectedPatterns.join(", ")}`,
      evidence: collectEvidence(
        content,
        matchedRegexes,
        undefined,
        detectedPatterns.length === 1 ? keyboardRange : undefined
      ),
      codeExplanation:
        "🕵️ This code accesses sensitive user data. Combined with network requests, this could indicate credential theft or data exfiltration to attacker's servers.",
    })
  }

  return findings
}

function detectBackdoors(
  content: string,
  filePath: string,
  coveredRuleIds: ReadonlySet<string> = new Set()
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  const backdoorPatterns = [
    { pattern: /eval\s*\(\s*(?:request|req)(?:\.|\.body|\.query)/gi, type: "Remote Code Execution Endpoint", severity: "critical" as const, ruleId: "BACKDOOR_RCE_ENDPOINT" },
    { pattern: /exec\s*\(\s*(?:request|req)(?:\.|\.body|\.query)/gi, type: "Command Injection Endpoint", severity: "critical" as const, ruleId: "BACKDOOR_RCE_ENDPOINT" },
    { pattern: /require\s*\(\s*(?:request|req)(?:\.|\.body|\.query)/gi, type: "Dynamic Require", severity: "critical" as const, ruleId: "BACKDOOR_DYNAMIC_REQUIRE" },
    // The request has to be read as data (`req.body`, `req["x"]`), the way
    // the three patterns above all require. Matching a bare `req` flagged
    // `new Function('module', 'exports', 'require', src)` — the CommonJS
    // module wrapper every bundler and module loader writes — as a critical
    // backdoor, because `require` begins with `req`. esbuild's own build
    // script tripped it.
    { pattern: FUNCTION_FROM_REQUEST, type: "Dynamic Function from Request", severity: "critical" as const, ruleId: null },
    { pattern: /(?:password|auth)\s*(?:===?|==)\s*['"][^'"]{0,20}['"]\s*\)/gi, type: "Hardcoded Auth Bypass", severity: "critical" as const, ruleId: "BACKDOOR_HARDCODED_AUTH" },
  ].filter(({ ruleId }) => !ruleId || !coveredRuleIds.has(ruleId))

  for (const { pattern, type, severity } of backdoorPatterns) {
    const matches = allMatches(content, pattern)
    if (matches) {
      findings.push({
        severity,
        type: "BACKDOOR",
        file: filePath,
        description: `Backdoor detected: ${type}`,
        codeSnippet: matches[0],
        codeExplanation: `🚪 ${type} - This code allows remote attackers to execute arbitrary commands or bypass authentication. This is a CRITICAL security vulnerability.`,
        evidence: collectEvidence(content, pattern),
      })
    }
  }

  // Flask debug mode is a deployment vulnerability only when the development
  // debugger is exposed beyond localhost. It is not evidence of a backdoor and
  // does not make source code unsafe to clone.
  const exposedFlaskDebugger =
    /app\.run\s*\((?=[\s\S]{0,400}\bdebug\s*=\s*True)(?=[\s\S]{0,400}\bhost\s*=\s*['"]0\.0\.0\.0['"])[\s\S]{0,400}\)/gi
  const flaskDebugEnabled = /\bdebug\s*=\s*True/gi
  const wildcardBind = /\bhost\s*=\s*['"]0\.0\.0\.0['"]/gi
  if (exposedFlaskDebugger.test(content)) {
    findings.push({
      severity: "low",
      confidence: "high",
      cloneBlocking: false,
      type: "INSECURE_CONFIGURATION",
      file: filePath,
      description: "Flask debugger is exposed on all network interfaces; disable debug mode before deployment",
      evidence: collectEvidence(content, [flaskDebugEnabled, wildcardBind]),
      codeExplanation:
        "Flask's interactive debugger can execute code and must not be exposed in production. This is a deployment configuration issue, not a repository backdoor.",
    })
  }

  return findings
}

function detectSupplyChainRisks(content: string, filePath: string): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  if (!filePath.endsWith("package.json")) return findings

  try {
    const pkg = JSON.parse(content)
    const scripts = pkg.scripts || {}
    const suspiciousScripts: string[] = []

    for (const [scriptName, scriptContent] of Object.entries(scripts)) {
      if (typeof scriptContent === "string") {
        // `A[\s\S]*B` tests, decided from the first `A` (see matchFollowedBy).
        if (matchFollowedBy(scriptContent, /(?:curl|wget|fetch)/gi, /\.(?:exe|sh|py|bin|dmg|pkg|msi|dll)/i)) {
          suspiciousScripts.push(`${scriptName}: Downloads executable files`)
        }
        if (matchFollowedBy(scriptContent, /(?:cd|pushd)/gi, /node_modules/i)) {
          suspiciousScripts.push(`${scriptName}: Modifies node_modules`)
        }
        if (matchFollowedBy(scriptContent, /(?:>|>>|tee)/gi, /(?:package\.json|index\.js|\.\.\/)/i)) {
          suspiciousScripts.push(`${scriptName}: Self-modifying script`)
        }
        if (/(?:preinstall|postinstall|install)/.test(scriptName) && /(?:curl|wget|fetch|http|https)/i.test(scriptContent)) {
          suspiciousScripts.push(`${scriptName}: Network access during installation`)
        }
      }
    }

    if (suspiciousScripts.length > 0) {
      findings.push({
        severity: "critical",
        type: "SUPPLY_CHAIN_RISK",
        file: filePath,
        description: `Supply chain attack patterns in package scripts: ${suspiciousScripts.join("; ")}`,
        codeSnippet: JSON.stringify(scripts, null, 2).substring(0, 300) + "...",
        codeExplanation:
          "📦 Supply chain attacks inject malicious code through package installation scripts. These scripts run automatically when you install the package and can compromise your entire system.",
      })
    }
  } catch {
    // Not valid JSON
  }

  return findings
}

function detectSuspiciousFileAccess(
  content: string,
  filePath: string,
  coveredRuleIds: ReadonlySet<string> = new Set(),
  isTest = isTestFile(filePath)
): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  if (isTest) return findings

  const fileAccessPatterns = [
    // The text of the call up to its first `)`. As regexes, that run was
    // scanned from every `fs.read(...)` in it.
    { pattern: CREDENTIAL_FILE_READ, type: "SSH/AWS Credentials Access", severity: "critical" as const, ruleId: "FILE_ACCESS_CREDENTIALS" },
    { pattern: SYSTEM_FILE_READ, type: "System File Access", severity: "critical" as const, ruleId: "FILE_ACCESS_SYSTEM" },
    { pattern: BROWSER_DATA_READ, type: "Browser Data Access", severity: "critical" as const, ruleId: "FILE_ACCESS_BROWSER_DATA" },
    // The destination is the first argument, and it has to be rooted in a
    // system directory. Matching `/bin` anywhere before the next `)` read the
    // *contents* being written — a `#!/usr/bin/env node` or `#!/bin/sh`
    // shebang — as the target: next.js's and pnpm's bin-placeholder scripts.
    { pattern: /(?:fs\.write\w*|writeFileSync|writeFile|appendFileSync|appendFile)\s*\(\s*(?:path\.(?:join|resolve)\s*\(\s*)?['"`](?:\/(?:etc|sys|bin|sbin|usr\/(?:s?bin|lib|local\/bin))\b|[A-Za-z]:\\\\Windows)/gi, type: "System Directory Write", severity: "medium" as const, ruleId: null },
  ].filter(({ ruleId }) => !ruleId || !coveredRuleIds.has(ruleId))

  for (const { pattern, type, severity } of fileAccessPatterns) {
    const matches = allMatches(content, pattern)
    if (matches) {
      findings.push({
        severity,
        confidence: severity === "critical" ? "high" : "medium",
        type: "SUSPICIOUS_FILE_ACCESS",
        file: filePath,
        description: `Suspicious file access detected: ${type}`,
        codeSnippet: matches[0],
        codeExplanation: `📁 ${type} - This code attempts to access or modify sensitive system files. This could be credential theft, system compromise, or destructive malware.`,
        evidence: collectEvidence(content, pattern),
      })
    }
  }

  // Deleting a known temp directory or an application-owned cache is routine
  // cleanup. Only report destructive deletion when the target is a broad or
  // sensitive user/system path.
  //
  // What makes a deletion dangerous is where it is rooted, not whether it
  // globs. The previous `[^\n]*[?*]` alternative flagged any `rm -rf`
  // containing a wildcard, down to a build script clearing its own output
  // directory (`rm -rf "$main_dir"/fp*`). The target now has to start at the
  // filesystem root, the home directory, or a bare glob in the current one.
  //
  // The `unlink(` half is a linear check: as one regex, the call's text up
  // to the end of the line or the first `)` was scanned from every
  // `unlink(` in it, 2.2 s for 100,000 characters of them.
  const recursiveDelete = /rm\s+-rf\s+["']?(?:(?:\/|~|\$\{?HOME\}?)(?!\/?(?:tmp|var\/tmp)\b)|\*)/i
  const destructiveDeletion = {
    test: (text: string) => recursiveDelete.test(text) || SENSITIVE_DELETE_CALL.test(text),
  }
  if (destructiveDeletion.test(content)) {
    findings.push({
      severity: "medium",
      confidence: "medium",
      type: "SUSPICIOUS_FILE_ACCESS",
      file: filePath,
      description: "Suspicious file access detected: Destructive File Deletion",
      codeExplanation:
        "📁 Deletes a broad or sensitive user/system path. Verify that the target cannot escape an application-owned directory.",
      evidence: collectEvidence(content, destructiveDeletion),
    })
  }

  return findings
}

async function detectCodeIntegrityIssues(
  files: Array<{ path: string; content: string }>,
  allPaths: string[]
): Promise<GitHubFinding[]> {
  const findings: GitHubFinding[] = []

  for (const file of files) {
    if (file.path.endsWith(".min.js") || file.path.endsWith(".min.css")) continue

    const lines = file.content.split("\n")
    const longLines = lines.filter((l) => l.length > 500)
    const avgLineLength = lines.reduce((sum, l) => sum + l.length, 0) / lines.length

    if (longLines.length > 3 && avgLineLength > 200) {
      const shortVars = (file.content.match(/\b[a-z]\b/g) || []).length
      const totalVars = (file.content.match(/\b[a-z][a-zA-Z0-9_]*\b/g) || []).length

      if (shortVars / totalVars > 0.3) {
        findings.push({
          severity: "medium",
          confidence: "low",
          type: "CODE_INTEGRITY_ISSUE",
          file: file.path,
          description: "Minified/obfuscated code detected in source repository",
          codeExplanation:
            "🔍 Source code appears to be minified or obfuscated. Legitimate projects typically commit readable source code, not minified versions. This makes code review difficult and may hide malicious intent.",
        })
      }
    }
  }

  // Presence checks run against the full tree — LICENSE/README aren't in the
  // scanned-source list (wrong extension) and would otherwise always "miss".
  const basename = (p: string) => p.split("/").pop() ?? p
  const hasLicense = allPaths.some((p) => /^(LICENSE|COPYING)/i.test(basename(p)))
  if (!hasLicense && allPaths.length > 5) {
    findings.push({
      severity: "low",
      type: "CODE_INTEGRITY_ISSUE",
      description: "No LICENSE file found in repository",
      codeExplanation:
        "📄 Missing license file. Legitimate open-source projects typically include a license. Absence may indicate a quickly assembled malicious repository.",
    })
  }

  const hasReadme = allPaths.some((p) => /^README/i.test(basename(p)))
  if (!hasReadme && allPaths.length > 5) {
    findings.push({
      severity: "low",
      type: "CODE_INTEGRITY_ISSUE",
      description: "No README file found in repository",
      codeExplanation:
        "📝 Missing README. Legitimate projects typically have documentation. Absence may indicate a hastily created malicious repository.",
    })
  }

  return findings
}

function detectSocialEngineering(content: string, filePath: string): GitHubFinding[] {
  const findings: GitHubFinding[] = []

  if (!/README/i.test(filePath)) return findings

  // "quick" and "fast" are not urgency: they are "Quick start" and "fast"
  // in the README of nearly every project, and paired with any one other
  // pattern ("admin privileges", "100% safe") they flagged python/cpython's
  // Mac, iOS and Windows-installer READMEs, rust's miri and apollo-client's
  // root README once nested READMEs were read. The words a lure leans on
  // are the ones about time running out.
  // Each `A[\s\w]*B` test is `matchFollowedWithin(content, A, /[^\s\w]/g, B)`:
  // the regex scanned the whole run of words from every `A` in it.
  const words = (first: RegExp, then: RegExp) => ({
    test: (text: string) => matchFollowedWithin(text, first, /[^\s\w]/g, then),
  })
  const socialEngineeringPatterns = [
    { pattern: /\b(?:urgent(?:ly)?|immediately|act now|limited time)\b/gi, type: "Urgency Language", severity: "medium" as const },
    { pattern: words(/(?:disable|turn off|bypass)/gi, /(?:antivirus|firewall|security|protection)/gi), type: "Security Bypass Instructions", severity: "high" as const },
    { pattern: words(/(?:admin|root|sudo)/gi, /(?:rights|privileges|access|permission)/gi), type: "Privilege Escalation Language", severity: "medium" as const },
    { pattern: words(/(?:100%|totally|completely|absolutely)/gi, /(?:safe|secure|trusted|legit)/gi), type: "Over-assurance Language", severity: "low" as const },
    // `millions?` as `million`: the regex gives the `s` back to the gap when
    // `stars` follows it directly.
    { pattern: words(/(?:million|thousand)/gi, /(?:downloads?|users?|stars?)/gi), type: "Fake Popularity Claims", severity: "low" as const },
  ]

  const detectedPatterns: string[] = []
  let highestSeverity: "high" | "medium" | "low" = "low"

  for (const { pattern, type, severity } of socialEngineeringPatterns) {
    if (pattern.test(content)) {
      detectedPatterns.push(type)
      if (severity === "high" || (severity === "medium" && highestSeverity === "low")) {
        highestSeverity = severity
      }
    }
  }

  if (detectedPatterns.length >= 2) {
    findings.push({
      severity: highestSeverity,
      type: "SOCIAL_ENGINEERING",
      file: filePath,
      description: `Social engineering tactics detected in README: ${detectedPatterns.join(", ")}`,
      codeExplanation:
        "🎣 README contains persuasive language designed to manipulate users. Scammers use urgency, fake credentials, and security bypass instructions to trick users into running malicious code.",
    })
  }

  return findings
}

// ─── Utilities ────────────────────────────────────────────────────────────────

async function getNpmWeeklyDownloads(packageName: string): Promise<number | null> {
  const cached = NPM_DOWNLOAD_CACHE.get(packageName)
  if (cached && Date.now() - cached.fetchedAt < NPM_CACHE_TTL_MS) {
    return cached.weeklyDownloads
  }
  try {
    const url = `https://api.npmjs.org/downloads/point/last-week/${encodeURIComponent(packageName)}`
    const response = await fetch(url, { signal: AbortSignal.timeout(5000) })
    const weeklyDownloads = response.ok
      ? ((await response.json()) as { downloads: number }).downloads ?? 0
      : 0
    NPM_DOWNLOAD_CACHE.set(packageName, { weeklyDownloads, fetchedAt: Date.now() })
    return weeklyDownloads
  } catch {
    NPM_DOWNLOAD_CACHE.set(packageName, { weeklyDownloads: null, fetchedAt: Date.now() })
    return null
  }
}

function levenshteinDistance(a: string, b: string): number {
  const m = a.length, n = b.length
  const dp: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  )
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i]![j] =
        a[i - 1] === b[j - 1]
          ? dp[i - 1]![j - 1]!
          : 1 + Math.min(dp[i - 1]![j - 1]!, dp[i - 1]![j]!, dp[i]![j - 1]!)
    }
  }
  return dp[m]![n]!
}

function checkTyposquat(packageName: string): string | null {
  const popularPackages = [
    "lodash", "express", "react", "axios", "moment", "webpack", "babel",
    "typescript", "eslint", "prettier", "jest", "mocha", "bcrypt", "crypto", "request",
  ]

  for (const popular of popularPackages) {
    if (packageName === popular) continue
    if (Math.abs(packageName.length - popular.length) > 3) continue
    // Two edits only mean "typo" on a name long enough to still be
    // recognisable after them. On a short name the distance stops carrying
    // signal and starts linking unrelated packages: `jsr` — Deno's registry
    // client — is two edits from `jest`, which made zod a typosquat host.
    const limit = Math.min(packageName.length, popular.length) >= 5 ? 2 : 1
    if (levenshteinDistance(packageName, popular) <= limit) return popular
  }

  return null
}

function countDependencies(content: string, inNodeModules = false): number {
  try {
    const pkg = JSON.parse(content)
    return (
      Object.keys(pkg.dependencies || {}).length +
      (inNodeModules ? Object.keys(pkg.optionalDependencies || {}).length : Object.keys(pkg.devDependencies || {}).length)
    )
  } catch {
    return 0
  }
}

// Export internal helpers for testing
export { checkTyposquat, detectObfuscation, isTestFile }
