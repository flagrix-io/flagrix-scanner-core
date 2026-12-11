import type { FindingEvidence } from "../types/index.js"

const MAX_EVIDENCE_LINES = 3

/**
 * A regex, or a check that stands in for one with a stateless `test`, such
 * as a `LinearPattern`.
 */
export type LineTest = RegExp | { test(text: string): boolean }
const MAX_LINE_LENGTH = 160

/**
 * Locate the source lines a pattern matched, with 1-based line numbers, so
 * findings can show *where* the evidence lives (and consumers can deep-link
 * `#L<n>`). Best-effort: patterns that only match across line boundaries
 * yield no evidence — callers keep their `codeSnippet` as the fallback.
 *
 * When `range` (`[start, end)` character offsets into `content`) is supplied,
 * only lines intersecting that slice are inspected, while preserving true
 * 1-based line numbers from the full file.
 */
export function collectEvidence(
  content: string,
  patterns: LineTest | LineTest[],
  max = MAX_EVIDENCE_LINES,
  range?: { start: number; end: number }
): FindingEvidence[] {
  const list = (Array.isArray(patterns) ? patterns : [patterns]).map(
    // Fresh non-global copies: per-line .test() with a shared /g regex would
    // carry lastIndex across calls and silently skip matches.
    (p) => (p instanceof RegExp ? new RegExp(p.source, p.flags.replace(/g/g, "")) : p)
  )

  const evidence: FindingEvidence[] = []
  const lines = content.split("\n")
  let offset = 0
  for (let i = 0; i < lines.length && evidence.length < max; i++) {
    const raw = lines[i]!
    const lineStart = offset
    const lineEnd = offset + raw.length
    offset = lineEnd + 1 // account for '\n'

    if (range) {
      if (lineEnd <= range.start) continue
      if (lineStart >= range.end) break
    }

    const slice = range
      ? raw.slice(
          Math.max(0, range.start - lineStart),
          Math.min(raw.length, range.end - lineStart)
        )
      : raw
    if (!list.some((re) => re.test(slice))) continue
    const code = raw.trim()
    evidence.push({
      line: i + 1,
      code: code.length > MAX_LINE_LENGTH ? code.slice(0, MAX_LINE_LENGTH) + "…" : code
    })
  }
  return evidence
}
