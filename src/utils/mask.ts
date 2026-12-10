/**
 * Masks the contents of JavaScript/TypeScript regex literals with spaces so
 * pattern detectors don't fire on them. A regex literal *describing* a
 * keylogger is inert data, not a keylogger — without this, any security
 * tool, linter, or tutorial repo scans as malicious (including this one).
 *
 * Masking (not stripping) preserves line/column positions, so evidence line
 * numbers stay correct. String literals and comments are left untouched here:
 * strings can hold real payloads (base64 blobs, URLs) that must stay
 * scannable, and hiding behavior in a regex literal isn't possible — a regex
 * never executes anything. Comments are masked only for the few rules that
 * are purely about executable syntax (`maskComments`, below) and stay
 * scannable for everything else.
 */

/**
 * What masked content is replaced with, one character per character so line
 * and column positions survive.
 *
 * Not a space. Masking with spaces manufactures the very artifact some rules
 * hunt for: a 7,978-character Unicode character class in next.js's bundled
 * `comment-json` became a 7,978-space run, which read as code pushed
 * off-screen by whitespace padding and scored high. Any file with a long
 * regex literal — a parser, a tokenizer, a validator — could do the same.
 *
 * `~` is not whitespace, not a base64 or hex character, and not valid in an
 * identifier, so a run of it cannot look like padding, an encoded payload or
 * a name.
 */
const MASK_FILL = "~"

const REGEX_ALLOWED_AFTER_CHAR = new Set([..."=(:,[!&|?{};+*%^<>~"])
const REGEX_ALLOWED_AFTER_WORD = new Set(["return", "case", "typeof", "in", "of", "do", "void", "delete"])

export function maskRegexLiterals(content: string): string {
  return content.split("\n").map(maskLine).join("\n")
}

function maskLine(line: string): string {
  let out = ""
  let i = 0

  while (i < line.length) {
    const ch = line[i]!

    // String literals pass through verbatim — real payloads live in strings.
    if (ch === '"' || ch === "'" || ch === "`") {
      const end = stringEnd(line, i)
      out += line.slice(i, end)
      i = end
      continue
    }

    if (ch === "/" && line[i + 1] === "/") {
      out += line.slice(i) // line comment — keep (comment heuristics elsewhere)
      break
    }

    if (ch === "/" && regexCanStartAfter(out)) {
      const end = regexEnd(line, i)
      if (end !== -1) {
        out += MASK_FILL.repeat(end - i)
        i = end
        continue
      }
    }

    out += ch
    i++
  }

  return out
}

/** A `/` starts a regex literal only in expression position (not division). */
function regexCanStartAfter(before: string): boolean {
  const trimmed = before.trimEnd()
  if (trimmed === "") return true
  if (REGEX_ALLOWED_AFTER_CHAR.has(trimmed.slice(-1)!)) return true
  const word = trailingWord(trimmed)
  return word !== undefined && REGEX_ALLOWED_AFTER_WORD.has(word)
}

const WORD_CHAR = /[A-Za-z0-9_$]/
const DIGIT = /[0-9]/

/**
 * What `/[A-Za-z_$][A-Za-z0-9_$]*$/` matches at the end of `text`. The regex is
 * tried again from every character of a long identifier run that doesn't
 * reach the end (`aaaa…a)`), which is quadratic; this walks the run once.
 */
function trailingWord(text: string): string | undefined {
  let start = text.length
  while (start > 0 && WORD_CHAR.test(text[start - 1]!)) start--
  while (start < text.length && DIGIT.test(text[start]!)) start++
  return start < text.length ? text.slice(start) : undefined
}

/** End index (exclusive, incl. flags) of a regex literal starting at `start`, or -1. */
function regexEnd(line: string, start: number): number {
  let i = start + 1
  let inClass = false
  let body = 0

  for (; i < line.length; i++) {
    const ch = line[i]!
    if (ch === "\\") {
      i++
      body++
      continue
    }
    if (inClass) {
      if (ch === "]") inClass = false
    } else if (ch === "[") {
      inClass = true
    } else if (ch === "/") {
      if (body === 0) return -1 // `//` handled as comment; empty regex isn't one
      let end = i + 1
      while (end < line.length && /[a-z]/i.test(line[end]!)) end++
      return end
    }
    body++
  }
  return -1 // unterminated — treat as division/other, don't mask
}

function stringEnd(line: string, start: number): number {
  const quote = line[start]!
  let i = start + 1
  for (; i < line.length; i++) {
    if (line[i] === "\\") {
      i++
      continue
    }
    if (line[i] === quote) return i + 1
  }
  return line.length
}

/**
 * Masks the interiors of string literals (including multi-line template
 * literals) with spaces. Used for TEST FILES only: there, attack-shaped text
 * lives in fixture strings — inputs that *prove* detectors work — while real
 * malware in a test file is actual code, which stays fully scannable.
 *
 * Run AFTER maskRegexLiterals: a regex literal containing a quote (e.g.
 * /['"]/) would otherwise poison the quote-tracking state. Comments are
 * copied verbatim for the same reason (apostrophes in prose).
 */
export function maskStringLiterals(content: string): string {
  let out = ""
  let i = 0
  let quote: string | null = null

  while (i < content.length) {
    const ch = content[i]!

    if (quote) {
      if (ch === "\\") {
        out += MASK_FILL.repeat(2) // escape pairs, length preserved
        i += 2
        continue
      }
      if (ch === quote) {
        quote = null
        out += ch
      } else {
        out += ch === "\n" ? "\n" : MASK_FILL
      }
      i++
      continue
    }

    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch
      out += ch
      i++
      continue
    }

    if (ch === "/" && content[i + 1] === "/") {
      let j = content.indexOf("\n", i)
      if (j === -1) j = content.length
      out += content.slice(i, j)
      i = j
      continue
    }
    if (ch === "/" && content[i + 1] === "*") {
      const close = content.indexOf("*/", i + 2)
      const j = close === -1 ? content.length : close + 2
      out += content.slice(i, j)
      i = j
      continue
    }

    out += ch
    i++
  }

  return out
}

/**
 * Masks the interiors of comments (`// …`, `/* … *\/`) with MASK_FILL,
 * leaving the delimiters and every string literal untouched.
 *
 * For rules about executable syntax only. A comment that *names* an attack
 * cannot run: `stratum+tcp://pool.minexmr.com:3333` written in a comment is
 * documentation, and this scanner's own source — where every narrowed
 * pattern is explained in a comment beside it — scanned as a
 * critical-severity crypto miner because of it. Security tools, IOC lists
 * and tutorials all read that way.
 *
 * NOT for the checks that exist to read comments: invisible Unicode and bidi
 * payloads, hidden agent instructions and non-English comments are all about
 * what a comment holds, and a base64 blob parked in one is worth saying. Only
 * rules that opt in (see COMMENT_EXEMPT_RULE_IDS) match against this.
 *
 * Run AFTER maskRegexLiterals, for the reason maskStringLiterals gives: a
 * regex literal holding a quote or a `//` would otherwise poison the state.
 * Length and newlines are preserved, so evidence line numbers stay true.
 */
export function maskComments(content: string): string {
  let out = ""
  let i = 0
  let quote: string | null = null

  while (i < content.length) {
    const ch = content[i]!

    if (quote) {
      if (ch === "\\") {
        out += content.slice(i, i + 2)
        i += 2
        continue
      }
      if (ch === quote) quote = null
      out += ch
      i++
      continue
    }

    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch
      out += ch
      i++
      continue
    }

    if (ch === "/" && content[i + 1] === "/") {
      let end = content.indexOf("\n", i)
      if (end === -1) end = content.length
      out += "//" + MASK_FILL.repeat(end - i - 2)
      i = end
      continue
    }

    if (ch === "/" && content[i + 1] === "*") {
      const close = content.indexOf("*/", i + 2)
      const end = close === -1 ? content.length : close + 2
      const body = content.slice(i + 2, close === -1 ? end : close)
      out +=
        "/*" +
        [...body].map((c) => (c === "\n" ? "\n" : MASK_FILL)).join("") +
        (close === -1 ? "" : "*/")
      i = end
      continue
    }

    out += ch
    i++
  }

  return out
}
