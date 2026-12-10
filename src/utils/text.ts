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
