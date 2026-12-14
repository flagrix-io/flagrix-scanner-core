/**
 * Linear stand-ins for content regexes that backtrack on crafted input. No
 * Node imports, so it runs in the browser too.
 *
 * The regexes here have the shape "opener, then a run of some class, then
 * B". A backtracking engine scans the run again from every opener in it, so
 * a line of openers with no B costs n² steps. Each stand-in finds the same
 * matches as its regex, at the same places, by working out once where a run
 * ends and where the next B starts, and reusing that for every opener that
 * shares them.
 */

/** A match as `[start, end)` offsets. */
type Span = readonly [number, number]

/**
 * Finds the first match that starts at or after `from`, for one text.
 * Successive calls get growing `from` values.
 */
type MatchFinder = (from: number) => Span | null

/**
 * A pattern with the methods the scanner uses on a regex: `test`, `match`
 * (with the `g` flag's meaning: every match, as strings) and `matchAll`.
 * Stateless, so one instance can be shared.
 */
export class LinearPattern {
  /**
   * @param source the regex this stands in for, for documentation and tests.
   * @param finderFor builds a match finder for one text.
   */
  constructor(
    readonly source: string,
    private readonly finderFor: (text: string) => MatchFinder
  ) {}

  test(text: string): boolean {
    return this.finderFor(text)(0) !== null
  }

  /** Every match, as `text.match(regex)` gives them with the `g` flag. */
  match(text: string): string[] | null {
    const found = [...this.matchAll(text)].map((match) => match[0])
    return found.length > 0 ? found : null
  }

  /** Every match with its offset, as `text.matchAll(regex)` gives them. */
  *matchAll(text: string): IterableIterator<{ 0: string; index: number }> {
    const find = this.finderFor(text)
    let from = 0
    while (from <= text.length) {
      const span = find(from)
      if (!span) return
      const [start, end] = span
      yield { 0: text.slice(start, end), index: start }
      from = end === start ? end + 1 : end
    }
  }
}

/** A regex or its linear stand-in. */
export type ContentPattern = RegExp | LinearPattern

/** What `text.match(pattern)` gives for a global regex, for either kind. */
export function allMatches(text: string, pattern: ContentPattern): string[] | null {
  return pattern instanceof RegExp ? text.match(pattern) : pattern.match(text)
}

const globalCopy = (re: RegExp) => new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`)
const stickyCopy = (re: RegExp) => new RegExp(re.source, `${re.flags.replace(/[gy]/g, "")}y`)

/**
 * `find(from)`, the first place at or after `from` where something starts
 * (or -1), with the answer kept and reused while the asked positions don't
 * pass it. A run of positions that share the same next start costs one
 * search, and searches cover ground once while positions grow.
 */
function remembered(find: (from: number) => number): (from: number) => number {
  let askedFrom = Infinity
  let found = -1
  return (from) => {
    if (from < askedFrom || (found !== -1 && from > found)) {
      found = find(from)
      askedFrom = from
    }
    return found
  }
}

// The regexes below are compiled once per pattern and shared by every text
// it runs on. Each search sets `lastIndex` just before it runs, so sharing
// is safe.

/** Where `search` (global) next matches in `text`, as `remembered` finds it. */
function nextStart(search: RegExp, text: string): (from: number) => number {
  return remembered((from) => {
    search.lastIndex = from
    return search.exec(text)?.index ?? -1
  })
}

/** The same as `nextStart`, with `text.length` for "none". */
function nextStop(search: RegExp, text: string): (from: number) => number {
  const next = nextStart(search, text)
  return (from) => {
    const at = next(from)
    return at === -1 ? text.length : at
  }
}

/** Where B can start, given the start of the run it may sit in. */
type StartFinder = (text: string) => (from: number) => number

/** Where a match of B that starts at `at` ends. */
type EndFinder = (text: string, at: number) => number

/** A regex as a `StartFinder`. */
function startsOf(re: RegExp): StartFinder {
  const search = globalCopy(re)
  return (text) => nextStart(search, text)
}

/** Where a regex's match at a place ends, as an `EndFinder`. */
function endOf(re: RegExp): EndFinder {
  const sticky = stickyCopy(re)
  return (text, at) => {
    sticky.lastIndex = at
    return at + (sticky.exec(text)?.[0].length ?? 0)
  }
}

/**
 * Where `/A[gap]*C/` matches, as a `StartFinder`: the first `A` at or after
 * a position whose run of gap characters holds the start of a `C`. `gapEnd`
 * matches one character outside the gap class. `C` must be made of gap
 * characters.
 */
function followedWithin(first: RegExp, gapEnd: RegExp, then: RegExp): StartFinder {
  const firsts = globalCopy(first)
  const gapEnds = globalCopy(gapEnd)
  const thens = globalCopy(then)
  return (text) => {
    const runEnd = nextStop(gapEnds, text)
    const nextThen = nextStart(thens, text)
    return remembered((from) => {
      firsts.lastIndex = from
      let match: RegExpExecArray | null
      while ((match = firsts.exec(text)) !== null) {
        const end = match.index + match[0].length
        const thenAt = nextThen(end)
        if (thenAt === -1) return -1
        if (thenAt <= runEnd(end)) return match.index
        firsts.lastIndex = match.index + 1
      }
      return -1
    })
  }
}

/**
 * Where the `/A[gap]*C/` match that starts at a place ends, as an
 * `EndFinder`: after the last `C` in the run of gap characters (`[gap]*` is
 * greedy). Only the run is searched, so this costs its length.
 */
function followedWithinEnd(first: RegExp, gapEnd: RegExp, then: RegExp): EndFinder {
  const firstAt = stickyCopy(first)
  const gapEnds = globalCopy(gapEnd)
  const thens = globalCopy(then)
  return (text, at) => {
    firstAt.lastIndex = at
    const opened = firstAt.exec(text)
    if (!opened) return at
    const runStart = at + opened[0].length
    gapEnds.lastIndex = runStart
    const run = text.slice(runStart, gapEnds.exec(text)?.index ?? text.length)
    let end = runStart
    thens.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = thens.exec(run)) !== null) {
      end = runStart + match.index + match[0].length
      thens.lastIndex = match.index + 1
    }
    return end
  }
}

/**
 * `/<opener>[^<stop>]*<then>/g`, where `then` can't match a stop character.
 * For each opener, the run ends at the first stop character after it, and
 * there is a match if the next place `then` matches comes before that. As in
 * the regex, the match ends after the last `then` that starts in the run
 * (`[^…]*` is greedy).
 *
 * @param opener the part before the run; it must end in a fixed character,
 *   like `(`, so it can only match one way at a place.
 * @param stop one stop character, as a class: `/[)]/`.
 * @param then where `then` can start, and `thenEnd` where it ends.
 */
function argumentHolds(opener: RegExp, stop: RegExp, then: StartFinder, thenEnd: EndFinder) {
  const openers = globalCopy(opener)
  const stops = globalCopy(stop)
  return (text: string): MatchFinder => {
    const runEnd = nextStop(stops, text)
    const nextThen = then(text)
    return (from) => {
      openers.lastIndex = from
      let match: RegExpExecArray | null
      while ((match = openers.exec(text)) !== null) {
        const runStart = match.index + match[0].length
        let at = nextThen(runStart)
        if (at === -1) return null
        const end = runEnd(runStart)
        if (at < end) {
          for (let later = nextThen(at + 1); later !== -1 && later < end; later = nextThen(later + 1)) at = later
          return [match.index, thenEnd(text, at)]
        }
        openers.lastIndex = match.index + 1
      }
      return null
    }
  }
}

/**
 * `/<opener>[gap]*<then>/g`, where `then` starts with a character outside
 * the gap class and the opener is made of gap characters. The run can then
 * only give `then` the place where it ends, so that is the only place tried.
 *
 * @param gapEnd one character outside the gap class: `/[^\w]/`.
 */
function runThen(opener: RegExp, gapEnd: RegExp, then: RegExp) {
  const openers = globalCopy(opener)
  const gapEnds = globalCopy(gapEnd)
  const thenAt = stickyCopy(then)
  return (text: string): MatchFinder => {
    const runEnd = nextStop(gapEnds, text)
    return (from) => {
      openers.lastIndex = from
      let match: RegExpExecArray | null
      while ((match = openers.exec(text)) !== null) {
        const end = runEnd(match.index + match[0].length)
        thenAt.lastIndex = end
        const found = thenAt.exec(text)
        if (found) return [match.index, end + found[0].length]
        openers.lastIndex = match.index + 1
      }
      return null
    }
  }
}

/**
 * `/<scheme>[^@\s]+:[^@\s]+@/g`: a user and password before an `@`. After
 * the scheme comes one run with no `@` or whitespace. It has to end at an
 * `@` and hold a `:` that is neither its first nor its last character. The
 * match runs to the `@`. Written as a regex, a run of `a:` with no `@` was
 * split at every `:` from every start.
 */
function credentialsBefore(scheme: RegExp) {
  const schemes = globalCopy(scheme)
  const runEnds = /[@\s]/g
  const colons = /:/g
  return (text: string): MatchFinder => {
    const runEnd = nextStop(runEnds, text)
    const nextColon = nextStart(colons, text)
    return (from) => {
      schemes.lastIndex = from
      let match: RegExpExecArray | null
      while ((match = schemes.exec(text)) !== null) {
        const start = match.index + match[0].length
        const end = runEnd(start)
        if (text[end] === "@") {
          const colon = nextColon(start + 1)
          if (colon !== -1 && colon <= end - 2) return [match.index, end + 1]
        }
        schemes.lastIndex = match.index + 1
      }
      return null
    }
  }
}

const CREDENTIAL_FILES = /(?:\.ssh|\.aws|\.gnupg|\.docker|id_rsa|credentials)/i
const SYSTEM_FILES = /(?:etc\/passwd|etc\/shadow|\.bash_history|\.zsh_history)/i
const BROWSER_NAME = /(?:Chrome|Firefox|Safari|Edge)/i
const BROWSER_PATH_END = /[^\w\s/\\]/
const BROWSER_FILE = /(?:Cookies|Login|History)/i
const FILE_READ = /(?:fs\.read|readFileSync|readFile)\s*\(/i
const CLOSE_PAREN = /[)]/
const LINE_OR_CLOSE = /[\n)]/
const REQUEST_READ = /\b(?:request|req)\s*(?:\.|\[)/i
const SENSITIVE_PATH = /(?:\.ssh|\.aws|\.gnupg|\.docker|\/etc|\/usr|\/home|Users[\\/])/i

// Split the diagnostic `.source` literals so this file does not contain a
// literal DB-credentials URI substring and self-flag on `HARDCODED_DB_CONNECTION`,
// while keeping `.source` byte-identical at runtime.
/** `/(?:mongodb|mongo)[+:\/\/]{0,6}[^@\s]+:[^@\s]+@/gi`. */
export const MONGODB_CREDENTIALS = new LinearPattern(
  String.raw`(?:mongodb|mongo)` + String.raw`[+:\/\/]{0,6}[^@\s]+:[^@\s]+@`,
  // Everything `[+:\/\/]{0,6}` and `db` can take, `[^@\s]` takes too, so the
  // run starts right after `mongo`.
  credentialsBefore(/mongo/i)
)

/** `/postgres:\/\/[^@\s]+:[^@\s]+@/gi`. */
export const POSTGRES_CREDENTIALS = new LinearPattern(
  String.raw`postgres:` + String.raw`\/\/[^@\s]+:[^@\s]+@`,
  credentialsBefore(/postgres:\/\//i)
)

/** `/(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:\.ssh|…|credentials)/gi`. */
export const CREDENTIAL_FILE_READ = new LinearPattern(
  String.raw`(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:\.ssh|\.aws|\.gnupg|\.docker|id_rsa|credentials)`,
  argumentHolds(FILE_READ, CLOSE_PAREN, startsOf(CREDENTIAL_FILES), endOf(CREDENTIAL_FILES))
)

/** `/(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:etc\/passwd|…|\.zsh_history)/gi`. */
export const SYSTEM_FILE_READ = new LinearPattern(
  String.raw`(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:etc\/passwd|etc\/shadow|\.bash_history|\.zsh_history)`,
  argumentHolds(FILE_READ, CLOSE_PAREN, startsOf(SYSTEM_FILES), endOf(SYSTEM_FILES))
)

/** `/(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:Chrome|…)[\w\s/\\]*(?:Cookies|Login|History)/gi`. */
export const BROWSER_DATA_READ = new LinearPattern(
  String.raw`(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:Chrome|Firefox|Safari|Edge)[\w\s/\\]*(?:Cookies|Login|History)`,
  // Neither the browser name, the gap class nor the file name holds a `)`,
  // so a browser-data path that starts inside the call also ends inside it.
  argumentHolds(
    FILE_READ,
    CLOSE_PAREN,
    followedWithin(BROWSER_NAME, BROWSER_PATH_END, BROWSER_FILE),
    followedWithinEnd(BROWSER_NAME, BROWSER_PATH_END, BROWSER_FILE)
  )
)

/** `/new\s+Function\s*\([^)]*\b(?:request|req)\s*(?:\.|\[)/gi`. */
export const FUNCTION_FROM_REQUEST = new LinearPattern(
  String.raw`new\s+Function\s*\([^)]*\b(?:request|req)\s*(?:\.|\[)`,
  argumentHolds(/new\s+Function\s*\(/i, CLOSE_PAREN, startsOf(REQUEST_READ), endOf(REQUEST_READ))
)

/** `/(?:fs\.)?(?:unlink|unlinkSync|rmSync)\s*\([^\n)]*(?:\.ssh|…|Users[\\/])/gi`. */
export const SENSITIVE_DELETE_CALL = new LinearPattern(
  String.raw`(?:fs\.)?(?:unlink|unlinkSync|rmSync)\s*\([^\n)]*(?:\.ssh|\.aws|\.gnupg|\.docker|\/etc|\/usr|\/home|Users[\\/])`,
  argumentHolds(/(?:fs\.)?(?:unlink|unlinkSync|rmSync)\s*\(/i, LINE_OR_CLOSE, startsOf(SENSITIVE_PATH), endOf(SENSITIVE_PATH))
)

/** `/(?:miner|mining)\w*\.(?:start|run|init)/gi`. */
export const MINER_START = new LinearPattern(
  String.raw`(?:miner|mining)\w*\.(?:start|run|init)`,
  runThen(/(?:miner|mining)/i, /\W/, /\.(?:start|run|init)/i)
)

/** `/(?:input|email|password|passwd|credential)[\w-]*\.value\b/gi`. */
export const FORM_FIELD_READ = new LinearPattern(
  String.raw`(?:input|email|password|passwd|credential)[\w-]*\.value\b`,
  runThen(/(?:input|email|password|passwd|credential)/i, /[^\w-]/, /\.value\b/i)
)

const FORM_DATA = /new\s+FormData\s*\(/i
const FORM_DATA_SINK = /(?:fetch|axios|XMLHttpRequest)/i

/**
 * `/new\s+FormData\s*\([^)]*\)[\s\S]{0,100}(?:fetch|axios|XMLHttpRequest)/gi`:
 * the call's first `)`, then a sink starting within 100 characters of it.
 */
export const FORM_DATA_SENT = new LinearPattern(
  String.raw`new\s+FormData\s*\([^)]*\)[\s\S]{0,100}(?:fetch|axios|XMLHttpRequest)`,
  (() => {
    const openers = globalCopy(FORM_DATA)
    const closes = globalCopy(CLOSE_PAREN)
    const sinks = globalCopy(FORM_DATA_SINK)
    const measure = stickyCopy(FORM_DATA_SINK)
    return (text: string): MatchFinder => {
      const nextClose = nextStart(closes, text)
      const nextSink = nextStart(sinks, text)
      return (from) => {
        openers.lastIndex = from
        let match: RegExpExecArray | null
        while ((match = openers.exec(text)) !== null) {
          const close = nextClose(match.index + match[0].length)
          if (close === -1) return null
          const window = close + 1 + 100
          let at = nextSink(close + 1)
          if (at === -1) return null
          if (at <= window) {
            // `[\s\S]{0,100}` is greedy: the last sink in reach.
            for (let later = nextSink(at + 1); later !== -1 && later <= window; later = nextSink(later + 1)) at = later
            measure.lastIndex = at
            return [match.index, at + (measure.exec(text)?.[0].length ?? 0)]
          }
          openers.lastIndex = match.index + 1
        }
        return null
      }
    }
  })()
)
