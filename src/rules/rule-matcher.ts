import type { GitHubFinding, YaraRule } from "../types/index.js"
import { collectEvidence } from "../utils/evidence.js"
import { canonicalizePathSegment } from "../utils/git-paths.js"
import { maskComments } from "../utils/mask.js"

// Test file patterns — skip or reduce severity for these paths
const TEST_FILE_PATTERNS = [
  /(?:^|\/)__tests__\//i,
  /(?:^|\/)tests?\//i,
  /(?:^|\/)spec\//i,
  /(?:^|\/)benchmarks?\//i,
  /\.test\.[jt]sx?$/i,
  /\.spec\.[jt]sx?$/i,
  /_test\.[jt]sx?$/i,
  // A suite named by its basename rather than by a `tests/` folder or a
  // `.test.` infix: `js-api-tests.js`, `end-to-end-tests.js`, `parser-test.ts`.
  // esbuild keeps its suite in `scripts/*-tests.js`, which every pattern above
  // misses, so those files were read as build scripts with their string
  // literals unmasked — and the `eval`, `new Function` and `fromCharCode`
  // cases a bundler's own tests must contain matched as malware at critical
  // severity. The separator class is what keeps this narrow: `latest.js` and
  // `contest.js` have no separator before `test`, so they are untouched.
  /(?:^|[/\-_.])tests?\.[cm]?[jt]sx?$/i,
  /\.mock\.[jt]sx?$/i,
  /fixtures?\//i,
  /cypress\.config\.[jt]sx?$/i,
  /jest\.config\.[jt]sx?$/i,
  /vitest\.config\.[jt]sx?$/i,
  /playwright\.config\.[jt]sx?$/i,
  /\/cypress\//i,
  /\/e2e\//i,
]

export function isTestFile(filePath: string): boolean {
  return TEST_FILE_PATTERNS.some((pattern) => pattern.test(filePath))
}

const KEYBOARD_LISTENER =
  /(?:addEventListener\s*\(\s*['"](?:keydown|keypress|keyup)['"]|\.on(?:keydown|keypress|keyup)\s*=)/gi
const KEY_VALUE = /\b[A-Za-z_$][\w$]*\.(?:key|code|keyCode|which)\b/gi
const KEYBOARD_SINKS = [
  /(?:fetch|axios\.(?:post|put|patch)|navigator\.sendBeacon|XMLHttpRequest|WebSocket)\b/gi,
  /(?:localStorage|sessionStorage)\.setItem\s*\(/gi,
  /(?:writeFile|writeFileSync|appendFile|appendFileSync)\s*\(/gi,
  /\b(?:send|post|emit|upload|transmit|report|collect|capture|record|store|save)\w*\s*\([^)]*\b[A-Za-z_$][\w$]*\.(?:key|code|keyCode|which)\b/gi,
  /(?:\+=|\.push\s*\()\s*\b[A-Za-z_$][\w$]*\.(?:key|code|keyCode|which)\b/gi,
]

export interface KeyboardCaptureContext {
  evidencePatterns: RegExp[]
  /** Half-open character range `[start, end)` of the matched handler in `content`. */
  start: number
  end: number
}

const PLACEHOLDER_SECRET_WORDS =
  /(?:^|[-_.\s])(?:your|change|replace|example|dummy|placeholder|development|dev|test|sample|not[-_]?secret|changeme)(?:$|[-_.\s])/i

export function isObviousPlaceholderSecret(match: string): boolean {
  const quotedValue = match.match(/['"]([^'"]+)['"]\s*$/)?.[1]
  if (!quotedValue) return false
  return PLACEHOLDER_SECRET_WORDS.test(quotedValue)
}

export function isDocumentedAwsExampleKey(match: string): boolean {
  return /\bAKIAIOSFODNN7EXAMPLE\b/.test(match)
}

const CASE_SENSITIVE_RULE_IDS = new Set([
  "HARDCODED_AWS_KEY",
  "HARDCODED_GITHUB_TOKEN",
  "HARDCODED_STRIPE_KEY",
  "NETWORK_TELEGRAM_TOKEN",
])

/**
 * Rules whose whole subject is executable syntax, matched against the file
 * with its comments masked.
 *
 * A comment that names an attack cannot carry it out. `stratum+tcp://` in a
 * comment is documentation; in a string it is where the miner sends its
 * work. This scanner's own source explains every narrowed pattern in a
 * comment beside it, so it scanned itself as a critical-severity crypto
 * miner (`pool.supportxmr.com`, `new Function('module', 'exports',
 * 'require', src)`) — as would any security tool, IOC list or tutorial.
 *
 * A rule belongs here only when a mention in prose proves nothing and the
 * real thing is always code: each of these matches a construct a program has
 * to execute. Rules that exist to read comments (invisible Unicode, bidi
 * controls, hidden agent instructions, non-English comments) must never be
 * added — a payload parked in a comment is exactly what they are for.
 */
const COMMENT_EXEMPT_RULE_IDS = new Set([
  "CRYPTO_MINER",
  "OBF_NEW_FUNCTION",
  "FILE_ACCESS_CREDENTIALS",
  "FILE_ACCESS_SYSTEM",
  "FILE_ACCESS_BROWSER_DATA",
])

/**
 * Comment masking is JavaScript's lexer, so it is applied to JS/TS only.
 * `//` opens no comment in Python, Ruby or a shell script, where it is the
 * middle of a URL, and `#` — which does — appears in too much ordinary shell
 * code (`${#array}`, `$#`) to blank out by regex.
 */
const JS_TS_SCOPE = /\.(?:[cm]?js|ts|[jt]sx)$/i

const MAX_KEYBOARD_HANDLER_CHARS = 2_000

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return", "case", "throw", "typeof", "void", "delete",
  "in", "instanceof", "new", "of", "await", "yield", "else",
])

function canStartRegexLiteral(content: string, index: number): boolean {
  let i = index - 1
  while (i >= 0 && (content[i] === " " || content[i] === "\t" || content[i] === "\r")) i--
  if (i < 0) return true
  const ch = content[i]!
  if ("(,=:[!&|?{};~^+-*%<>\n".includes(ch)) return true
  if (/[A-Za-z0-9_$]/.test(ch)) {
    let start = i
    while (start > 0 && /[A-Za-z0-9_$]/.test(content[start - 1]!)) start--
    return REGEX_PRECEDING_KEYWORDS.has(content.slice(start, i + 1))
  }
  return false
}

/**
 * Skip a JS/TS string literal, template literal (including nested `${...}`
 * expressions), regex literal, or comment starting at `index`. Returns the
 * next index after the token, or -1 if `content[index]` does not open one.
 */
function skipJsLiteralOrComment(content: string, index: number, limit: number): number {
  const ch = content[index]
  if (ch === "'" || ch === '"') {
    let i = index + 1
    while (i < limit) {
      if (content[i] === "\\") {
        i += 2
        continue
      }
      if (content[i] === ch) return i + 1
      if (content[i] === "\n") return i
      i++
    }
    return limit
  }
  if (ch === "`") {
    let i = index + 1
    while (i < limit) {
      if (content[i] === "\\") {
        i += 2
        continue
      }
      if (content[i] === "`") return i + 1
      if (content[i] === "$" && content[i + 1] === "{") {
        let braceDepth = 1
        i += 2
        while (i < limit && braceDepth > 0) {
          const nested = skipJsLiteralOrComment(content, i, limit)
          if (nested !== -1) {
            i = nested
            continue
          }
          if (content[i] === "{") braceDepth++
          else if (content[i] === "}") braceDepth--
          i++
        }
        continue
      }
      i++
    }
    return limit
  }
  if (ch === "/" && content[index + 1] === "/") {
    const nl = content.indexOf("\n", index + 2)
    return nl === -1 || nl > limit ? limit : nl
  }
  if (ch === "/" && content[index + 1] === "*") {
    const close = content.indexOf("*/", index + 2)
    return close === -1 || close + 2 > limit ? limit : close + 2
  }
  if (
    ch === "/" &&
    content[index + 1] !== "/" &&
    content[index + 1] !== "*" &&
    content[index + 1] !== "=" &&
    canStartRegexLiteral(content, index)
  ) {
    let i = index + 1
    let inCharClass = false
    while (i < limit) {
      const c = content[i]!
      if (c === "\\") {
        i += 2
        continue
      }
      if (c === "\n") return -1
      if (c === "[") inCharClass = true
      else if (c === "]") inCharClass = false
      else if (c === "/" && !inCharClass) {
        i++
        while (i < limit && /[a-z]/i.test(content[i]!)) i++
        return i
      }
      i++
    }
    return -1
  }
  return -1
}

/**
 * Walk a function expression, arrow function, or statement starting at
 * `exprStart` and return the end offset of its body (capped at `limit`).
 */
function walkFunctionOrStatementEnd(content: string, exprStart: number, limit: number): number {
  let i = exprStart
  while (i < limit) {
    if (/\s/.test(content[i]!)) {
      i++
      continue
    }
    const skipped = skipJsLiteralOrComment(content, i, limit)
    if (skipped !== -1) {
      i = skipped
      continue
    }
    break
  }

  const isFunction = /^(?:async\s+)?function\b/.test(content.slice(i, Math.min(limit, i + 32)))
  let parenDepth = 0
  let braceDepth = 0
  let bracketDepth = 0
  let seenArrow = false
  let awaitingArrowBody = false
  let inBlockBody = false

  while (i < limit) {
    const skipped = skipJsLiteralOrComment(content, i, limit)
    if (skipped !== -1) {
      i = skipped
      continue
    }
    const ch = content[i]!

    if (awaitingArrowBody) {
      if (/\s/.test(ch)) {
        i++
        continue
      }
      awaitingArrowBody = false
      if (ch === "{") {
        inBlockBody = true
        braceDepth = 1
        i++
        continue
      }
    }

    if (inBlockBody) {
      if (ch === "{") braceDepth++
      else if (ch === "}") {
        braceDepth--
        if (braceDepth === 0) return i + 1
      }
      i++
      continue
    }

    if (parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      if (ch === "=" && content[i + 1] === ">") {
        seenArrow = true
        awaitingArrowBody = true
        i += 2
        continue
      }
      if (isFunction && ch === "{") {
        inBlockBody = true
        braceDepth = 1
        i++
        continue
      }
      if (ch === ";") return i + 1
      if (!isFunction && (ch === "\n" || ch === "," || ch === ")" || ch === "}")) {
        return i
      }
      if (seenArrow && (ch === "\n" || ch === "," || ch === ")" || ch === "}")) {
        return i
      }
    }

    if (ch === "(") parenDepth++
    else if (ch === ")" && parenDepth > 0) parenDepth--
    else if (ch === "{") braceDepth++
    else if (ch === "}" && braceDepth > 0) braceDepth--
    else if (ch === "[") bracketDepth++
    else if (ch === "]" && bracketDepth > 0) bracketDepth--
    i++
  }

  return limit
}

/**
 * Scope a keyboard-listener match to its own callback body rather than a flat
 * character window. A fixed 2,000-char slice crossed from a benign `Escape`
 * handler (`confirmBox.addEventListener("keydown", …)`) into an unrelated
 * `localStorage.setItem` in a later function (`daverage/tonesearch@bbab9f2`).
 */
export function extractKeyboardHandlerRange(
  content: string,
  matchStart: number,
  matchText: string
): { start: number; end: number } {
  const limit = Math.min(content.length, matchStart + MAX_KEYBOARD_HANDLER_CHARS)

  // `addEventListener("keydown", <callback>[, options])`: the enclosing
  // call's balanced parentheses bound the entire callback cleanly (block
  // arrows, expression arrows, and `function` expressions alike).
  if (/^addEventListener\b/i.test(matchText)) {
    const openParen = content.indexOf("(", matchStart)
    if (openParen === -1 || openParen >= limit) return { start: matchStart, end: limit }
    let depth = 1
    let i = openParen + 1
    while (i < limit) {
      const skipped = skipJsLiteralOrComment(content, i, limit)
      if (skipped !== -1) {
        i = skipped
        continue
      }
      const ch = content[i]
      if (ch === "(") depth++
      else if (ch === ")") {
        depth--
        if (depth === 0) return { start: matchStart, end: i + 1 }
      }
      i++
    }
    return { start: matchStart, end: limit }
  }

  // `.onkeydown = <handler>`: walk the assigned function/arrow body and stop
  // at its closing `}` (for block bodies) or statement boundary (for
  // expression arrows / identifier assignments).
  return {
    start: matchStart,
    end: walkFunctionOrStatementEnd(content, matchStart + matchText.length, limit),
  }
}

const NON_HANDLER_IDENTIFIERS = new Set(["function", "async", "null", "undefined", "true", "false"])

function extractNamedHandlerIdentifier(region: string, matchText: string): string | null {
  const match = /^addEventListener\b/i.test(matchText)
    ? region.match(
        /^addEventListener\s*\(\s*['"](?:keydown|keypress|keyup)['"]\s*,\s*(?:this\.)?([A-Za-z_$][\w$]*)\s*[,)]/i
      )
    : region.match(
        /^\.on(?:keydown|keypress|keyup)\s*=\s*(?:this\.)?([A-Za-z_$][\w$]*)\s*(?:[;,\n\r})]|$)/i
      )
  const name = match?.[1]
  if (!name || NON_HANDLER_IDENTIFIERS.has(name)) return null
  return name
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

/**
 * The first match of `/(?:^|\n)[ \t]*(?:async\s+)?<name>\s*\([^)]*\)\s*\{/`,
 * a method or function body named `name`, in linear time. The regex scanned
 * to the next `)` from every line that starts with `name(`, quadratic in a
 * file of them with no `)`. Here the next `)` is found once and shared by
 * every header before it. The match is given up to its `{`.
 */
function methodDefinition(escapedName: string) {
  const header = new RegExp(`(?:^|\\n)[ \\t]*(?:async\\s+)?${escapedName}\\s*\\(`, "g")
  const body = /\s*\{/y
  return {
    exec(text: string): { index: number; 0: string } | null {
      let close = -1
      let opensBody = false
      header.lastIndex = 0
      let match: RegExpExecArray | null
      while ((match = header.exec(text)) !== null) {
        const argsStart = match.index + match[0].length
        if (close < argsStart) {
          close = text.indexOf(")", argsStart)
          if (close === -1) return null
          body.lastIndex = close + 1
          opensBody = body.test(text)
        }
        if (opensBody) return { index: match.index, 0: text.slice(match.index, body.lastIndex) }
      }
      return null
    },
  }
}

function findNamedHandlerRange(
  content: string,
  name: string
): { start: number; end: number } | null {
  const escaped = escapeRegExp(name)
  const defPatterns: Array<{ exec(text: string): { index: number; 0: string } | null }> = [
    new RegExp(`\\b(?:async\\s+)?function\\s+${escaped}\\s*\\(`),
    new RegExp(`\\b(?:const|let|var)\\s+${escaped}\\s*=`),
    methodDefinition(escaped),
  ]
  for (const pattern of defPatterns) {
    const match = pattern.exec(content)
    if (!match) continue
    const start = match.index + (match[0].startsWith("\n") ? 1 : 0)
    const limit = Math.min(content.length, start + MAX_KEYBOARD_HANDLER_CHARS)
    if (match[0].includes("{")) {
      const openBrace = content.indexOf("{", start)
      if (openBrace !== -1 && openBrace < limit) {
        let braceDepth = 1
        let i = openBrace + 1
        while (i < limit) {
          const skipped = skipJsLiteralOrComment(content, i, limit)
          if (skipped !== -1) {
            i = skipped
            continue
          }
          if (content[i] === "{") braceDepth++
          else if (content[i] === "}") {
            braceDepth--
            if (braceDepth === 0) return { start, end: i + 1 }
          }
          i++
        }
      }
      return { start, end: limit }
    }
    const eqIndex = match[0].includes("=") ? content.indexOf("=", start) : -1
    const walkFrom = eqIndex !== -1 ? eqIndex + 1 : start
    return { start, end: walkFunctionOrStatementEnd(content, walkFrom, limit) }
  }
  return null
}

/**
 * Return true when `region` reads a pressed-key property (`e.key`, `e.code`,
 * `e.keyCode`, `e.which`) as data rather than solely comparing it against a
 * shortcut key (`if (event.key === "Escape")`, `switch (e.key)`). Prevents UI
 * shortcut handlers that also persist state (e.g. Django's admin sidebar filter
 * checking `event.key === "Escape"` and writing the filter value to
 * `sessionStorage`) from firing as keyloggers.
 */
function hasCapturedKeyValue(region: string): boolean {
  KEY_VALUE.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = KEY_VALUE.exec(region)) !== null) {
    const before = region.slice(Math.max(0, match.index - 24), match.index)
    const after = region.slice(match.index + match[0].length, match.index + match[0].length + 24)
    const isComparison =
      /^\s*(?:===|!==|==|!=)/.test(after) ||
      /(?:===|!==|==|!=)\s*$/.test(before) ||
      /\bswitch\s*\(\s*$/.test(before)
    if (!isComparison) {
      KEY_VALUE.lastIndex = 0
      return true
    }
  }
  KEY_VALUE.lastIndex = 0
  return false
}

/**
 * A keyboard listener is normal UI code. Treat it as keylogging only when the
 * listener's own callback body (or the named handler function it registers)
 * both reads the pressed key as data and stores or transmits it.
 */
export function detectKeyboardCapture(content: string): KeyboardCaptureContext | null {
  const listeners = [...content.matchAll(KEYBOARD_LISTENER)]
  for (const listener of listeners) {
    const matchStart = listener.index ?? 0
    const inlineRange = extractKeyboardHandlerRange(content, matchStart, listener[0])
    const inlineRegion = content.slice(inlineRange.start, inlineRange.end)

    const candidates: Array<{ range: { start: number; end: number }; includeListener: boolean }> = [
      { range: inlineRange, includeListener: true },
    ]
    const namedId = extractNamedHandlerIdentifier(inlineRegion, listener[0])
    if (namedId) {
      const namedRange = findNamedHandlerRange(content, namedId)
      if (namedRange) candidates.push({ range: namedRange, includeListener: false })
    }

    for (const { range, includeListener } of candidates) {
      const region = content.slice(range.start, range.end)
      if (!hasCapturedKeyValue(region)) continue

      const sink = KEYBOARD_SINKS.find((pattern) => {
        pattern.lastIndex = 0
        return pattern.test(region)
      })
      if (sink) {
        KEYBOARD_LISTENER.lastIndex = 0
        KEY_VALUE.lastIndex = 0
        sink.lastIndex = 0
        return {
          evidencePatterns: includeListener
            ? [KEYBOARD_LISTENER, KEY_VALUE, sink]
            : [KEY_VALUE, sink],
          start: range.start,
          end: range.end,
        }
      }
    }
  }
  KEYBOARD_LISTENER.lastIndex = 0
  KEY_VALUE.lastIndex = 0
  return null
}

export function applyYaraRules(
  content: string,
  rules: YaraRule[],
  filePath: string,
  scopePath = filePath,
  matchFilePath?: string,
  // False for a file in a test folder that something runs on install,
  // commit or agent start: it's read like any other.
  isTest = isTestFile(scopePath)
): GitHubFinding[] {
  const findings: GitHubFinding[] = []
  const rawBaseName = filePath.split("/").pop() ?? filePath
  const canonicalMatchBaseName =
    matchFilePath !== undefined
      ? canonicalizePathSegment(matchFilePath.split("/").pop() ?? matchFilePath)
      : null
  // Masked once per file, and only if a rule in this set is reached.
  const commentMaskable = JS_TS_SCOPE.test(scopePath)
  let codeOnly: string | null = null
  const subjectFor = (rule: YaraRule): string => {
    if (!commentMaskable || !COMMENT_EXEMPT_RULE_IDS.has(rule.id)) return content
    codeOnly ??= maskComments(content)
    return codeOnly
  }

  for (const rule of rules) {
    try {
      // Test and benchmark sources intentionally contain attack-shaped inputs
      // and dynamic execution. Dependency metadata is still scanned separately.
      if (isTest) continue

      // Honor the rule's file-extension scope (default: all scanned files).
      if (
        rule.fileExtensions &&
        rule.fileExtensions.length > 0 &&
        !rule.fileExtensions.some((ext) => scopePath.endsWith(ext))
      ) {
        continue
      }
      // Name gates read the real path: scopePath says how to *read* a file
      // (an HTML template or a Dockerfile scanned as script), not what it is.
      // Archive scans pass a canonical `matchFilePath` so `PACKAGE.JSON` still
      // matches `fileNames: ["package.json"]` while findings report `filePath`.
      if (rule.fileNames && rule.fileNames.length > 0) {
        const nameMatched =
          canonicalMatchBaseName !== null
            ? rule.fileNames.some((name) => canonicalizePathSegment(name) === canonicalMatchBaseName)
            : rule.fileNames.includes(rawBaseName)
        if (!nameMatched) continue
      }

      const regex = new RegExp(
        rule.pattern,
        CASE_SENSITIVE_RULE_IDS.has(rule.id) ? "g" : "gi"
      )
      const subject = subjectFor(rule)
      const matches = subject.match(regex)
      // Honor the rule's match threshold (e.g. "6+ base64 strings" — a single
      // occurrence of a legitimate encoding is not a signal).
      const required = rule.minMatches && rule.minMatches > 1 ? rule.minMatches : 1
      if (matches && matches.length >= required) {
        if (rule.id === "HARDCODED_AWS_KEY" && matches.every(isDocumentedAwsExampleKey)) {
          continue
        }
        // A documented placeholder is not a stolen credential or malware.
        // Keep the deployment warning, but don't let it block cloning.
        if (
          rule.id === "HARDCODED_API_KEY" &&
          matches.every(isObviousPlaceholderSecret)
        ) {
          findings.push({
            severity: "low",
            confidence: "high",
            cloneBlocking: false,
            type: "INSECURE_CONFIGURATION",
            file: filePath,
            pattern: rule.id,
            description: "Predictable placeholder secret must be replaced before deployment",
            evidence: collectEvidence(subject, regex),
          })
          continue
        }

        // Treat legacy cached EXFIL_KEYLOGGER rules as context-aware too, so
        // clients are protected before their next signature refresh.
        const contextName =
          rule.context ?? (rule.id === "EXFIL_KEYLOGGER" ? "keyboard-capture" : undefined)
        const context =
          contextName === "keyboard-capture" ? detectKeyboardCapture(subject) : null
        if (contextName && !context) continue
        findings.push({
          severity: rule.severity as GitHubFinding["severity"],
          confidence: rule.confidence ?? "high",
          type: "MALWARE_SIGNATURE",
          file: filePath,
          pattern: rule.id,
          description: rule.description,
          evidence: collectEvidence(
            subject,
            context?.evidencePatterns ?? regex,
            undefined,
            context ? { start: context.start, end: context.end } : undefined
          ),
        })
      }
    } catch {
      // Invalid regex, skip
    }
  }

  return findings
}
