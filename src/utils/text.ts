/**
 * String helpers for untrusted text. No Node imports, so it runs in the
 * browser too.
 *
 * An end-anchored regex with a quantifier, like `/\\+$/` or `/\/+$/`, is
 * tried again from every position of a long run that doesn't reach the end,
 * so `"\\".repeat(n) + "a"` costs n² steps. These loops cost n.
 */

/** `text` without any trailing `char` characters (`char` is one UTF-16 unit). */
export function trimTrailing(text: string, char: string): string {
  let end = text.length
  while (end > 0 && text[end - 1] === char) end--
  return end === text.length ? text : text.slice(0, end)
}

/** Characters that end a line for `.`, `^` and `$` in a JavaScript regex. */
export function isLineTerminator(char: string | undefined): boolean {
  return char === "\n" || char === "\r" || char === " " || char === " "
}

const WHITESPACE = /\s/

/** Whether `char` matches `\s` in a JavaScript regex. */
export function isRegexWhitespace(char: string | undefined): boolean {
  return char !== undefined && WHITESPACE.test(char)
}

/**
 * What `\s*(.+)$` (or `\s*(.*)$` when `allowEmpty`) captures in `text` from
 * `start`, with no `m` flag, or `null` when it doesn't match. The regex
 * backtracks through the whitespace for every split when a line terminator
 * follows it, which is quadratic in the length of the whitespace run.
 */
export function restAfterWhitespace(text: string, start: number, allowEmpty: boolean): string | null {
  let valueStart = start
  while (valueStart < text.length && isRegexWhitespace(text[valueStart])) valueStart++
  for (let i = valueStart; i < text.length; i++) {
    if (isLineTerminator(text[i])) return null
  }
  if (valueStart < text.length || allowEmpty) return text.slice(valueStart)
  // `(.+)` takes back the last whitespace character when nothing follows it.
  if (valueStart > start && !isLineTerminator(text[valueStart - 1])) return text.slice(valueStart - 1)
  return null
}

/**
 * The first `max` UTF-16 units of `text`, or one fewer when the cut would
 * split a surrogate pair, so the result never ends in half a character.
 */
export function sliceWhole(text: string, max: number): string {
  if (text.length <= max) return text
  const last = text.charCodeAt(max - 1)
  const next = text.charCodeAt(max)
  const splitsPair = last >= 0xd800 && last <= 0xdbff && next >= 0xdc00 && next <= 0xdfff
  return text.slice(0, splitsPair ? max - 1 : max)
}

// What JSON.stringify leaves as it is but a terminal or page shouldn't get
// raw: DEL, C1 controls, line and paragraph separators, and every Unicode
// format character (`\p{Cf}`: soft hyphen, bidi overrides and isolates,
// zero-width characters, tags). C0 controls are already escaped by JSON.
const UNSAFE_DISPLAY_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/gu

/**
 * `text` in double quotes, safe to show in a finding: JSON-quoted, with the
 * characters above written as `\uXXXX`. A literal backslash stays `\\`, so
 * the two can't be confused. The Flagrix CLI quotes folder names this way.
 */
export function quoteForDisplay(text: string): string {
  return JSON.stringify(text).replace(UNSAFE_DISPLAY_CHARS, (match) => {
    let out = ""
    for (let i = 0; i < match.length; i++) out += `\\u${match.charCodeAt(i).toString(16).padStart(4, "0")}`
    return out
  })
}

/**
 * What splitting on `\s*\|\|\s*` gives. The regex starts again at every
 * space of a long run without `||`, which is quadratic in the run's length.
 */
export function splitOnOr(text: string): string[] {
  const parts = text.split("||")
  const last = parts.length - 1
  return parts.map((part, i) => {
    const trimmed = i > 0 ? part.trimStart() : part
    return i < last ? trimmed.trimEnd() : trimmed
  })
}

const LINE_TERMINATOR = /[\n\r\u2028\u2029]/g

/**
 * What `/A[\s\S]*B/.test(text)` decides, or `/A.*B/` when `sameLine`: whether
 * `then` matches after a match of `first`. The regex tries every `A` and
 * scans the rest of the text from each, quadratic when `B` isn't there. The
 * first `A` (on each line, when `sameLine`) leaves the most text after it, so
 * it alone decides. `first` needs the `g` flag; `then` must not have it.
 */
export function matchFollowedBy(text: string, first: RegExp, then: RegExp, sameLine = false): boolean {
  first.lastIndex = 0
  let match: RegExpExecArray | null
  while ((match = first.exec(text)) !== null) {
    const end = match.index + match[0].length
    let stop = text.length
    if (sameLine) {
      LINE_TERMINATOR.lastIndex = end
      stop = LINE_TERMINATOR.exec(text)?.index ?? text.length
    }
    if (then.test(text.slice(end, stop))) {
      first.lastIndex = 0
      return true
    }
    if (stop === text.length) break
    first.lastIndex = stop + 1
  }
  first.lastIndex = 0
  return false
}

/**
 * What `/A[\s\w]*B/.test(text)` decides, with `gap` the class between them
 * negated and global (`/[^\s\w]/g`): whether a match of `then` starts after a
 * match of `first`, with only gap characters between. The regex scans the
 * whole run of gap characters from every `A` in it. Here the end of the run
 * and the next `B` are found once and reused by every `A` that shares them.
 * `first` and `then` need the `g` flag. `first` must match a fixed length at
 * any one place: write `millions?` as `million`, and let the gap take the `s`.
 */
export function matchFollowedWithin(text: string, first: RegExp, gap: RegExp, then: RegExp): boolean {
  first.lastIndex = 0
  // The end of the run of gap characters from runFrom, and the first `B` at
  // or after thenFrom, kept while positions grow.
  let runFrom = Infinity
  let runEnd = -1
  let thenFrom = Infinity
  let thenAt = -1
  let match: RegExpExecArray | null
  let found = false
  while ((match = first.exec(text)) !== null) {
    const end = match.index + match[0].length
    if (end < runFrom || end > runEnd) {
      gap.lastIndex = end
      runFrom = end
      runEnd = gap.exec(text)?.index ?? text.length
    }
    if (end < thenFrom || (thenAt !== -1 && end > thenAt)) {
      then.lastIndex = end
      thenFrom = end
      thenAt = then.exec(text)?.index ?? -1
    }
    if (thenAt === -1) break
    if (thenAt <= runEnd) {
      found = true
      break
    }
    if (match[0] === "") first.lastIndex++
  }
  first.lastIndex = 0
  gap.lastIndex = 0
  then.lastIndex = 0
  return found
}

/**
 * What group 1 of `/<opener>([^<close>]{min,max})<close>/` captures, with
 * `opener` given as a global regex: the text from the end of the first
 * opener match to the next `close` character, when its length is within
 * bounds. The regex scans to the next `close` from every opener, quadratic
 * when there is none.
 */
export function firstEnclosed(
  text: string,
  opener: RegExp,
  close: string,
  min = 0,
  max = Infinity
): string | null {
  let closeAt = -1
  for (const match of text.matchAll(opener)) {
    const from = match.index + match[0].length
    if (closeAt < from) {
      closeAt = text.indexOf(close, from)
      if (closeAt === -1) return null
    }
    const length = closeAt - from
    if (length >= min && length <= max) return text.slice(from, closeAt)
  }
  return null
}

/**
 * What `text.match(/<open>[\s\S]*?<close>/g)` returns, for literal `open` and
 * `close`. The regex scans to the end of the text from every `open` when no
 * `close` follows, which is quadratic.
 */
export function delimitedBlocks(text: string, open: string, close: string): string[] {
  const blocks: string[] = []
  let from = 0
  for (;;) {
    const start = text.indexOf(open, from)
    if (start === -1) break
    const end = text.indexOf(close, start + open.length)
    if (end === -1) break
    from = end + close.length
    blocks.push(text.slice(start, from))
  }
  return blocks
}

/**
 * `text.replace(/^<open>\s*|\s*<close>$/g, "")` for literal `open` and
 * `close`. The regex tries the closing part from every space of a long run
 * that doesn't end the text, which is quadratic.
 */
export function stripDelimiters(text: string, open: string, close: string): string {
  let start = 0
  if (text.startsWith(open)) {
    start = open.length
    while (start < text.length && isRegexWhitespace(text[start])) start++
  }
  let end = text.length
  if (end - start >= close.length && text.endsWith(close)) {
    end -= close.length
    while (end > start && isRegexWhitespace(text[end - 1])) end--
  }
  return start === 0 && end === text.length ? text : text.slice(start, end)
}
