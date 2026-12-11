import { describe, expect, it } from "vitest"

import {
  BROWSER_DATA_READ,
  CREDENTIAL_FILE_READ,
  FORM_DATA_SENT,
  FORM_FIELD_READ,
  FUNCTION_FROM_REQUEST,
  type LinearPattern,
  MINER_START,
  MONGODB_CREDENTIALS,
  POSTGRES_CREDENTIALS,
  SENSITIVE_DELETE_CALL,
  SYSTEM_FILE_READ,
} from "../src/utils/linear-pattern"

// Each stand-in, the regex it replaces, and pieces to build test strings
// from: its openers, its terms, near misses and the characters that end runs.
const PATTERNS: Array<[string, LinearPattern, RegExp, string[]]> = [
  ["MongoDB credentials", MONGODB_CREDENTIALS, /(?:mongodb|mongo)[+:\/\/]{0,6}[^@\s]+:[^@\s]+@/gi,
    ["mongodb://", "mongo", "MONGO", "mongodb+srv://", "+", ":", "/", "@", " ", "a", "\t", "db", "\n", "u:p@"]],
  ["PostgreSQL credentials", POSTGRES_CREDENTIALS, /postgres:\/\/[^@\s]+:[^@\s]+@/gi,
    ["postgres://", "POSTGRES://", ":", "@", " ", "a", "\n", "/", "postgres:", "u:p@"]],
  ["credential file read", CREDENTIAL_FILE_READ,
    /(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:\.ssh|\.aws|\.gnupg|\.docker|id_rsa|credentials)/gi,
    ["fs.read(", "fs.readFile(", "readFileSync (", "readFile(", "fs.read", ".ssh", "id_rsa", ".aws", "credentials", ")", "(", " ", "a", "/", "\n", "ssh"]],
  ["system file read", SYSTEM_FILE_READ,
    /(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:etc\/passwd|etc\/shadow|\.bash_history|\.zsh_history)/gi,
    ["fs.read(", "readFileSync(", "readFile (", "etc/passwd", "etc/shadow", ".bash_history", ".zsh_history", "etc/", ")", "(", " ", "a", "/", "\n"]],
  ["browser data read", BROWSER_DATA_READ,
    /(?:fs\.read|readFileSync|readFile)\s*\([^)]*(?:Chrome|Firefox|Safari|Edge)[\w\s/\\]*(?:Cookies|Login|History)/gi,
    ["fs.read(", "readFile(", "readFileSync (", "Chrome", "Edge", "Safari", "firefox", "Cookies", "Login", "history", "/", "\\", " ", "a", ")", "(", ".", "-", "\n"]],
  ["function from a request", FUNCTION_FROM_REQUEST, /new\s+Function\s*\([^)]*\b(?:request|req)\s*(?:\.|\[)/gi,
    ["new Function(", "new  Function (", "new\nFunction(", "req.", "request[", "req", "request", ".", "[", ")", "(", " ", "a", "\n", "_"]],
  ["sensitive delete call", SENSITIVE_DELETE_CALL,
    /(?:fs\.)?(?:unlink|unlinkSync|rmSync)\s*\([^\n)]*(?:\.ssh|\.aws|\.gnupg|\.docker|\/etc|\/usr|\/home|Users[\\/])/gi,
    ["fs.", "unlink(", "unlinkSync (", "rmSync(", "unlink", ".ssh", "/etc", "/usr", "/home", "Users/", "Users\\", ")", "(", " ", "a", "\n", "\r"]],
  ["miner start", MINER_START, /(?:miner|mining)\w*\.(?:start|run|init)/gi,
    ["miner", "mining", "MINER", "min", "er", ".start", ".run", ".init", ".", "a", "_", "1", " ", "-", "\n"]],
  ["form field read", FORM_FIELD_READ, /(?:input|email|password|passwd|credential)[\w-]*\.value\b/gi,
    ["input", "email", "password", "passwd", "credential", "pass", ".value", ".values", "-", "_", "a", " ", ".", "\n"]],
  ["form data sent", FORM_DATA_SENT, /new\s+FormData\s*\([^)]*\)[\s\S]{0,100}(?:fetch|axios|XMLHttpRequest)/gi,
    ["new FormData(", "new  FormData (", ")", "(", "fetch", "axios", "XMLHttpRequest", "a", " ", "\n", "x".repeat(30), "y".repeat(45)]],
]

const matchList = (matches: Iterable<{ 0: string; index?: number }>) =>
  [...matches].map((m) => `${m.index}:${m[0]}`)

describe("linear content checks", () => {
  for (const [name, linear, original, pieces] of PATTERNS) {
    it(`finds the same ${name} matches as the original regex`, () => {
      let seed = 12345
      const random = (n: number) => {
        seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff
        return seed % n
      }
      for (let i = 0; i < 5000; i++) {
        let text = ""
        const count = 1 + random(30)
        for (let j = 0; j < count; j++) text += pieces[random(pieces.length)]
        expect(matchList(linear.matchAll(text)), JSON.stringify(text)).toEqual(matchList(text.matchAll(original)))
        expect(linear.match(text), JSON.stringify(text)).toEqual(text.match(original))
        expect(linear.test(text), JSON.stringify(text)).toBe(new RegExp(original.source, "i").test(text))
      }
    })
  }

  it("matches after an argument of any length", () => {
    const pad = "a".repeat(5000)
    const cases: Array<[LinearPattern, string]> = [
      [FUNCTION_FROM_REQUEST, `new Function('a', '${pad}' + req.body)`],
      [CREDENTIAL_FILE_READ, `fs.readFileSync(\`\${h}/${"x/".repeat(3000)}.ssh/id_rsa\`)`],
      [SYSTEM_FILE_READ, `readFile(root + "${pad}/etc/passwd")`],
      [BROWSER_DATA_READ, `readFile(base + "${pad}/Chrome/${"Default/".repeat(500)}Cookies")`],
      [POSTGRES_CREDENTIALS, `postgres://u:${pad}@db.invalid`],
      [MONGODB_CREDENTIALS, `mongodb://${pad}:p@db.invalid`],
      [MINER_START, `miner${pad}.start()`],
      [FORM_FIELD_READ, `password${pad}.value`],
      [FORM_DATA_SENT, `new FormData(f["${pad}"]) ; fetch(u)`],
      [SENSITIVE_DELETE_CALL, `fs.rmSync(home + "${pad}/.ssh")`],
    ]
    for (const [pattern, text] of cases) expect(pattern.test(text), pattern.source).toBe(true)
  })

  it("stays linear on long runs of openers", () => {
    const inputs: Array<[LinearPattern, string]> = [
      [MONGODB_CREDENTIALS, `mongodb://${"a:".repeat(500_000)}`],
      [POSTGRES_CREDENTIALS, "postgres://a:".repeat(80_000)],
      [CREDENTIAL_FILE_READ, "fs.read(".repeat(125_000)],
      [BROWSER_DATA_READ, `fs.read(Chrome Cookies${" Chrome x".repeat(110_000)}`],
      [FUNCTION_FROM_REQUEST, "new Function(req ".repeat(60_000)],
      [SENSITIVE_DELETE_CALL, "unlink(".repeat(140_000)],
      [MINER_START, "miner".repeat(200_000)],
      [FORM_FIELD_READ, "input".repeat(200_000)],
      [FORM_DATA_SENT, "new FormData(".repeat(77_000)],
    ]
    for (const [pattern, text] of inputs) {
      const start = performance.now()
      pattern.match(text)
      // About 1M characters each; a few ms here, minutes as regexes.
      expect(performance.now() - start, pattern.source).toBeLessThan(500)
    }
  })
})
