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
