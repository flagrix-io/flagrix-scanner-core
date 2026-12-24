# @flagrix/scanner-core

Open-source scanning engine behind [Flagrix](https://flagrix.io) — detects malware, backdoors, and supply-chain attacks in GitHub repositories and GitHub profiles.

Built after real-world fake-recruiter campaigns ("coding assignment" repos that steal wallets, SSH keys, and browser sessions) started targeting developers. Flagrix scans before you clone.

## What it detects

- Known malicious npm packages (active campaign IOCs, typosquats)
- Obfuscated JavaScript (hex arrays, eval chains, base64 droppers)
- Supply-chain attacks (dependency confusion, install-time scripts)
- Backdoors, reverse shells, and data-exfiltration patterns
- Crypto miners and credential/wallet stealers
- Suspicious install hooks (postinstall, curl-pipe-bash)
- Social-engineering markers and repository anomalies

Signature data lives in the sibling repo [flagrix-detection-rules](https://github.com/flagrix-io/flagrix-detection-rules).

## Privacy — everything runs locally

All analysis happens on the caller's device — there is no Flagrix backend and no telemetry. The library's only network calls are to `api.github.com` (file contents and profile data), `codeload.github.com` (the commit tarball, when `tarball: true` is passed) and `api.npmjs.org` (package download counts for typosquat checks). Nothing that gets scanned — file contents, repo names, results — is sent to Flagrix or any third-party server. The optional `githubToken` is used exclusively as an `Authorization` header on GitHub API requests; it is never transmitted anywhere else.

## What gets scanned

A repo scan reads code files (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.py`, `.rb`, `.php`, `.go`, `.sh`, `.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs`) plus dependency manifests (`package.json`, lockfiles, `requirements.txt`, `setup.py`, `pnpm-workspace.yaml`, and similar), capped at **200 files** and **1 MB per file** per scan.

When more source files are eligible than the cap allows, they are read in priority order: build and install scripts first (`scripts/`, `bin/`, `*.config.js`, `(pre|post)install.*`, dot-dir scripts), then ordinary source, then tests and samples, then generated or vendored artifacts (`dist/`, `*.min.js`) — every data-driven rule skips test files anyway, so spending the budget on them crowds out the code that actually runs on a clone. Files of equal priority keep tree order, and the order is also the fetch order, so a scan cut short by the rate limit has already read what matters most.

On top of that cap, it also reads up to **25 editor, agent and CI config files** (a byte budget instead when the repo is read as one snapshot, below), which developer tools execute or obey as soon as a repo is opened: `.vscode/{tasks,settings,launch,mcp}.json`, `.claude/settings(.local).json`, MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.amazonq/mcp.json`, …), `.devcontainer/devcontainer.json`, `Dockerfile`/`Containerfile`, `docker-compose.yml` and other compose files, `.github/workflows/*.yml`, every `README` in the tree, and agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/**/*.mdc`, `.claude/commands/*.md`, `.claude/agents/*.md`, `.claude/skills/*/SKILL.md`, `.github/{instructions,prompts}/*.md`, …). When more config files match than the budget allows, the ones a tool executes are read first, then agent instruction files, then READMEs. A container build is scanned under the rule scope `.dockerfile.sh` and a compose file under `.compose.yml`, so every generic `.sh` / `.yml` rule still applies while a rule can also target just that file type — which a `fileNames` list cannot do, since `Dockerfile.prod` and `prod.Dockerfile` are the same type under different names. These files and `package.json` get the data-driven rules only, scoped by each rule's `fileExtensions` / `fileNames`. It also reads up to **10 font files** (≤ 512 KB each; every one on the snapshot path) and flags any that hold JavaScript (`MASQUERADED_SCRIPT_FONT`), whatever their header says. Files that those configs (except CI workflows and container builds, whose steps run on a CI runner or inside a container rather than on your machine) or `package.json` scripts run with `node`/`bun`/`deno`/`tsx` (for example `node .vscode/spellright.dict` or a `preinstall: node setup.mjs`) are read as well, up to **10** per scan and whatever their extension or position in the source cap, and are scanned as JavaScript. Text files are decoded as UTF-8, so rules for invisible Unicode and bidi controls see real code points.

Agent instruction files are also traced into the scripts they tell an agent to run (`AGENT_INSTRUCTION_SCRIPT_CAPABILITY`). Commands are taken from fenced and indented code blocks (shell prompts dropped, `#` comment lines ignored; indented paragraphs inside list items are prose), inline code spans, and in prose `npm run <script>` and imperative interpreter commands such as "run bash setup.sh" (not negated ones like "don't run …"): `./path` scripts with a shell, Python, Ruby, Perl, PowerShell or batch extension (or none, like `./bin/dev`), interpreter forms such as `bash scripts/x.sh` or `node scripts/x.js`, and `npm`/`pnpm`/`yarn`/`bun run <script>` resolved through the nearest `package.json` (with `pre`/`post` scripts and the scripts those call). A `SKILL.md` also resolves scripts from its own folder. The scripts and their local imports are scored by what they can do: download and execute code, write outside the project, read credential stores or dump the whole environment (a read of `~/.npmrc`, a private SSH key or the `~/.ssh` folder, `~/.aws/credentials`, Docker config, browser logins or wallets; creating, checking or copying into those files, public keys, and reading one named token such as `GITHUB_TOKEN` do not count), or carry obfuscation. An agent runs these on request rather than on clone, and real build systems (bun's, electron's) download toolchains and write to home-folder caches, so one capability is `low`: reported, but it doesn't move the verdict. Obfuscation (obfuscator `_0x…` names, decode-then-eval, char-code arrays, or long encoded runs next to `eval`/`new Function`; embedded base64 assets alone don't count), or a credential-store read next to download-and-execute in the same file, is `high`. Files read only because an instruction file names them are scored for the instruction, but their own findings below `high` are dropped: no scan before instruction tracing read them, so they must not change a verdict. `README` files are not instruction files and are not traced.

Everything else (other docs, images, data files, oversized blobs) is skipped, and the result says so: `scanSummary.scannedFiles` lists every file that was read, and `scanSummary.skippedFiles` lists what was skipped with a per-file reason (`path-too-long`, `unsupported-type`, `over-file-limit`, `too-large`, `fetch-failed`, `rate-limited`). The list is capped at 500 entries (`skippedCount` is the true total and `skipCounts` gives uncapped totals by reason) and ordered by reason, most telling first — `path-too-long`, `rate-limited`, `fetch-failed`, `over-file-limit`, `too-large`, then `unsupported-type` — so the files a budget left out are never crowded off the list by images and lockfiles.

### How much gets read depends on how it is read

The 200-file cap above is a *request* budget, not a work budget: on the default
path each file costs its own round trip, so bounding the scan means bounding the
file count. Pass `tarball: true` and the whole commit arrives in one request
(`/repos/{owner}/{repo}/tarball/{sha}`), file count stops costing anything, and
the source budget becomes **16 MB of decoded source** instead. The 1 MB-per-file
limit is unchanged.

The config and font counts go too, since a count is exactly what padding a repo
with decoys defeats: 25 throwaway workflows or nested READMEs used to be enough
to push a hook file or a poisoned README out of the scan. On the snapshot path
configs get a **4 MB** budget of their own, still spent in the same order
(executed configs, then agent instructions, then READMEs) — the largest total in
the reference corpus is nodejs/node's 1.3 MB across 256 configs. Fonts are not
budgeted at all: every one is checked for script text as the archive streams,
a font without any keeps none of its bytes, and only one that has some is held
whole for the masquerade check (up to 8 MB of those). Counts of
2,000 configs and 2,000 fonts remain as backstops against pathological trees.

`node <path>` targets keep their cap of 10 on both paths: they are known only
once the configs naming them have been read, after the archive has streamed
past, so each one the archive did not already carry is its own request.

```ts
await scanGitHubRepo(repo, { signatures, tarball: true })
```

Measured on `facebook/react`: 226 files in 16.5 s on the per-file path, against
**4,373 files in 11.5 s** via the tarball — and one rate-limit unit instead of
231. What bounds the byte budget is memory, not time: the detectors retain every
file's masked copy for the whole scan, so peak heap runs about 13–14x the source
read, and 16 MB peaks around 217 MB. That is why the budget is not simply raised
to cover every repo whole.

It is **off by default**, because asking is not free. The endpoint redirects to
`codeload.github.com`, so a browser extension needs that origin granted — as an
*optional* host permission, since a required one is scored as a privilege
increase and disables the extension until every existing user re-approves it —
and a request made without it costs a round trip before it fails.

Every failure falls back to the per-file path rather than failing the scan: an
archive larger than the repo's tree says it should be (decided before any
request, so nothing is downloaded and abandoned), a refused or unreachable
endpoint, a body that is not a readable tarball. Files the archive did not carry
— a symlink, or a config's `node <path>` target found only after the configs
were read — are fetched individually.

`scanSummary.readMode` reports which reader ran (`"tarball"` or `"per-file"`),
and `scanSummary.readFallbackReason` why a requested tarball was not used
(`"too-large"`, `"unavailable"`, `"unreadable"`).

**Consumers must surface `readMode`.** Coverage decides the verdict, so two
people can get different scores for the same commit depending on which reader
ran — and for a security tool a verdict that varies silently is worse than one
that is slow.

The scan also makes two read-only calls for git-history signals: the branch's push activity and its last 100 commits. A commit pushed 30 or more days after its own date is flagged as `GIT_HISTORY_TAMPERING` / `BACKDATED_PUSH` (medium, or high for a force push). Account-takeover campaigns such as PolinRider backdate loader commits this way. Signed commits, branch creation and pushes onto an empty ref are exempt. A bare force push in the last 90 days is reported as low, non-blocking information. If either call fails, the scan continues without these signals.

## Usage

```ts
import { scanGitHubRepo, type SignatureDatabase } from "@flagrix/scanner-core"

const result = await scanGitHubRepo(
  { owner: "some-org", repo: "some-repo", branch: "main", url: "https://github.com/some-org/some-repo" },
  { signatures, githubToken } // token optional — raises rate limits, enables private repos
)

console.log(result.riskLevel) // "low" | "medium" | "high"
console.log(result.findings)  // detailed findings with severity + evidence
console.log(result.commitSha) // the exact commit the verdict applies to
```

To check dependencies against every package the OpenSSF malicious-packages project has confirmed malicious (OSV `MAL-*` records: about 220k npm and 12k PyPI names), also pass the `osv-malicious.json` feed that flagrix-detection-rules publishes next to `signatures.json`:

```ts
const osvFeed = await (await fetch("https://raw.githubusercontent.com/flagrix-io/flagrix-detection-rules/main/osv-malicious.json")).json()
await scanGitHubRepo(repo, { signatures, osvFeed })
```

The feed is matched locally: dependency names never leave the device. A hit is a critical `SUSPICIOUS_DEPENDENCY` / `OSV_MALICIOUS_PACKAGE` finding, with high confidence when every version is malicious or the exact affected version is pinned, and medium when a range such as `^1.2.0` merely starts inside an affected range. Packages the repo defines itself and `workspace:`/`file:`/`link:` specifiers are skipped.

Scans are pinned: the branch is resolved to a commit SHA up front and every file is read at that SHA, so a push mid-scan (or between scan and clone) can't invalidate the verdict silently — compare `commitSha` against the head you actually check out.

Also exported: `scanFileTree` (the scanner `scanGitHubRepo` runs on, for any file tree, offline by default), `scanGitHubUser` (profile authenticity scoring, see [Profile activity](#profile-activity)), and the shared risk-calculation utilities. See [src/index.ts](src/index.ts) for the full API.

### Scanning arbitrary file trees (`scanFileTree`)

`scanFileTree(entries, readFile, options)` is what `scanGitHubRepo` runs underneath: the same file budgets, capability closures, YARA rules, executed-config verdict floor and OSV matching, over any file tree (a local folder, an unpacked `.zip`/`.tar.gz`, or files in memory). It makes no GitHub calls and has no Node-only imports, and with the default `offline: true` it makes no network requests at all:

```ts
import { scanFileTree, type FileTreeEntry } from "@flagrix/scanner-core"

const result = await scanFileTree(entries, readFile, {
  signatures,
  osvFeed, // optional
  source: { kind: "local", label: "./my-project" },
  readMode: "local",
})
```

In a local folder or a hand-built archive it also reads `.git/hooks/*`, `.git/config`, `.git/config.worktree`, `.git/modules/**/config`, `.git/worktrees/*/config.worktree`, bare repo configs, `.git` gitfiles and in-tree `[include]`/`[includeIf]` targets as plain files; `git` is never run. `git clone` creates a fresh `.git/` and never copies the remote's hooks or config, and GitHub's Download ZIP has no `.git/` at all, so this is for zips passed around on Dropbox, Drive or email, and for folders someone already unpacked.

Archive, tree and local scans leave out any entry or symlink whose path is over 4,096 characters, or has a folder or file name over 512 (`MAX_TREE_PATH_LENGTH`, `MAX_TREE_PATH_SEGMENT_LENGTH`; in archives and trees a `\` counts as a folder break, in local scans it is part of the name). Real repositories don't have such paths, and they would slow the scan down. Each file left out is listed as `path-too-long` (its path cut to 200 characters), and the scan raises one critical `ARCHIVE_PATH_TRAVERSAL` finding. The Flagrix CLI uses that name for such an archive entry; here it also appears on local and tree scans. The finding's `file` is the first path left out, cut the same way, and its description quotes that path with control, separator and format characters written as `\uXXXX`. `planTreeSelection` drops the same entries from archive-style listings. With `preserveExactPaths` it keeps them, since it can't tell a GitHub listing from a local one, and `scanFileTree` still leaves out the local ones. GitHub scans keep every path GitHub lists.

When a project sits inside a subfolder (such as an archive with a loose `README.md` next to `proj/`, or an unpacked parent directory), pass `projectRoots: ["proj"]` using `/` separators. Root-only checks — npm 12 `.npm-extension.{mjs,cjs}`, root `package.json` scripts run by git hooks, `.github/` configs, read priority, root `.git` redirects, and `isExecutedConfig` — then also apply under that folder. Every path keeps its real location, so relative `../` references still resolve. Archive scans (`source.kind: "archive"`) ignore case and Windows trailing dots/spaces in each root and leaf name. `planTreeSelection(entries, mode, { projectRoots, caseInsensitiveRoots })`, `isConfigFile(path, projectRoots, options)`, and `isExecutedConfig(path, projectRoots, options)` accept the same matching options.

The package also ships standalone `scoreLinkedInProfile` and `scanPdfBytes` / `scanPdfFromUrl` scanners. These aren't wired into the current Flagrix extension (which is GitHub-only) or backed by rules in flagrix-detection-rules — they're available for anyone building on the library, but should be treated as unmaintained until that changes.

### Profile activity

`scanGitHubUser` makes three requests: the account, its repositories and its public events. Organizations have their own events feed (`/orgs/{org}/events`), and skip the checks that describe a person: followers, profile photo, profile completeness and personal repository output.

- `activity` covers public events from the last 30 days, which is all [GitHub's feed](https://docs.github.com/en/rest/activity/events) holds. If the feed can't be read, `status` is `unknown` and activity neither adds nor removes risk.
- `repositoryPushes` reports pushes to the account's own public repositories. It isn't scored, because collaborators can push too.
- `signalSummary` counts the risk signals. Show it beside a low verdict, which can still carry some.

## GitHub API rate limits

`scanGitHubRepo` and `scanGitHubUser` call the GitHub REST API directly. A single repo scan issues a few requests plus one for each file it reads, which can be over 200 (most repos need far fewer) — or, with `tarball: true`, one tree request plus **one** archive request whatever the file count, which is what makes a scan viable without a token at all. Unauthenticated, GitHub allows **60 requests/hour** — enough for scans of small repos. Pass a `githubToken` in the options (a fine-grained token needs no permissions for public repos and Contents: read for private ones) to raise this to **5,000 requests/hour** and to scan private repositories:

```ts
await scanGitHubRepo(repo, { signatures, githubToken })
```

A scan that runs out of budget part-way through does **not** quietly return a
clean verdict. The first refusal (`x-ratelimit-remaining: 0`, or a secondary
limit's `retry-after`) stops the read — there is no point spending the next 150
requests on certain refusals — and every file that went unread is recorded as
`rate-limited`. The result then carries `scanSummary.complete: false` and
`scanSummary.incompleteReason: "rate-limit"`.

`rateLimit` on that result says what to do next. `kind` is `primary` for the
hourly budget and `secondary` for short-term throttling, which a token doesn't
prevent. `retryAt` is when to try again. It is absent when GitHub didn't say, or
sent a time that can't be right, and GitHub then asks for at least a minute.
`authenticated` is false when the refused request carried no token, so the
budget was shared by everyone on the same IP address.

A scan that can't start throws a `GitHubApiError`. Its `kind` separates
`rate-limit` from `token-rejected`, `token-permission`, `token-policy`, `sso` and
`not-found`, and `rateLimit` carries the same details. A `token-rejected` error
has it too when the retry without the token hit the limit.

```ts
try {
  const { quota } = await scanGitHubRepo(repo, { signatures })
  if (quota && quota.remaining <= quota.limit / 2) {
    console.log(`${quota.remaining} of ${quota.limit} left until ${quota.resetAt}`)
  }
} catch (error) {
  if (error instanceof GitHubApiError && error.kind === "rate-limit") {
    console.log(error.rateLimit?.retryAt ?? "wait a minute")
  }
}
```

Both scanners return `quota` when GitHub sends its headers. If you have just
called `GET /repos/{owner}/{repo}` yourself, pass the answer as `knownRepo` and a
scan without a token skips that request. `readRateLimit` and `readQuota` read the
same details from a response of your own.

**Qualify the verdict when coverage is limited.** `complete` describes
selected reads and oversized executable files. A scan can read every selected
file and still reach its selection budget. Keep medium and high findings
visible. Withhold a low-risk score when coverage falls short.

```ts
const result = await scanGitHubRepo(repo, { signatures })
const s = result.scanSummary
if (!s.complete || s.treeTruncated || s.skipCounts?.["over-file-limit"] || !s.filesScanned) {
  const scope = s.treeTruncated
    ? `${s.filesScanned} files checked, listing truncated`
    : `${s.filesScanned} of ${s.filesScanned + s.skippedCount} files checked`
  console.warn("Limited coverage", scope, s.skipCounts)
}
```

`skipCounts` omits zero counts. `unreadExecutedCount` counts all oversized
executable files even when their names are capped. GitHub results include
`listedEntries` (including directories) and `listedBytes` when all blob sizes
are known. Both describe the returned tree. The compressed ZIP size is unknown.

`incompleteReason` is `"fetch-errors"` when individual reads failed for some
other reason; those do not stop the scan, since one bad response says nothing
about the next file.

It is `"executed-file-too-large"` when a file that runs on clone, install,
commit or agent start was over the 1 MB read limit: a Git hook (including one in
a `core.hooksPath` folder), a Git config, an MCP or agent config, another
executed config such as `tailwind.config.js` or `.npm-extension.mjs`, an
install-hook script or a script a hook or config runs, and any file those
scripts `import` or `require`. Padding one past the limit would otherwise leave
it unread and the scan clean. `scanSummary.unreadExecutedFiles` lists them.

A data file such as `data.json` that an install script requires counts too. The
scanner reads a required file and matches it like the script, because a payload
can sit in data the script decodes and runs, so an unread one is a gap in what
runs on install. Other files over the limit, such as a bundle, a data file
nothing that runs requires, or a script only `build` or `test` runs, are skipped
as `too-large` without affecting `complete`.

Test folders and test-named files (`test/`, `__tests__/`, `*.test.js`,
`*-test.js`, fixtures and so on) are read as test code: their string literals
are fixtures, and most checks skip them. That changes when something outside a
test folder runs the file on clone, install, commit or agent start, such as
`"postinstall": "node test/setup.js"`, a Husky hook running `node test/hook.js`,
`core.hooksPath tests/hooks`, or an MCP server at `tests/server.js`. Then it is
scanned like any other file, its imports too, and counts as executed if it is
too large to read. A hook- or config-named file inside a test folder that
nothing points at, like `test/fixtures/repo/.husky/pre-commit`, stays skipped.

Install hooks in a package.json below the root count as install hooks too, with
the same severity, even when no workspace list names the folder. A README that
says `cd server && npm install` runs them, and fake coding assignments split
`frontend/` and `backend/` with the payload in the backend's hook. What changes
is the text: a finding from such a hook ends with where it runs, like
``The hook runs on `npm install` in "backend/".``, and a finding in a file only
such a hook runs says which hook runs it. The package manager comes from the
folder's `packageManager` field, then its lockfile, else npm. Hooks at the root,
and in workspaces declared by that root in `workspaces` or `pnpm-workspace.yaml`
(matching npm and pnpm — a member's own nested `workspaces` don't chain from the
root, and brace or character-class globs fall back to the nested wording), run
on install of the repository and keep their text, as do findings in a committed
`node_modules/`.

## What a 404 means

GitHub answers `404` rather than `403` for a repository the caller may not see, so "not found" really means "not visible to you". `githubNotFoundError(hasToken)` splits the two cases, because they have different fixes:

| `githubToken` | Message |
|---|---|
| absent | The repo is private; add a token. |
| present | The token expired, or it's a fine-grained token whose repository access doesn't cover this repo. |

Reporting both as "add a token" sends someone who already has one nowhere.

## Risk scoring

Findings are weighted by severity (`critical` 0.4, `high` 0.25, `medium` 0.15, `low` 0.05, `info` 0.01), summed, and capped at 1.0. The pre-cap sum is also returned as `rawRiskScore`, and `factors[]` carries one entry per deduped signal with the confidence-adjusted weight actually counted — factor weights always sum to `rawRiskScore`, so a consumer-rendered deduction breakdown reconciles with the score. `getRiskLevel` maps the score to a level using the shared `RISK_THRESHOLDS` (`< 0.3` low, `< 0.6` medium, otherwise high) — with one override: a single `critical` finding always forces `high`, since a lone backdoor or keylogger shouldn't average down to "review before cloning" just because nothing else in the repo was flagged. Pass `findings` as the scanner does (`getRiskLevel(score, findings)`) to get this floor; omit it to fall back to threshold-only scoring. The GitHub **user** scanner uses its own tuned thresholds because profile signals (account age, follower ratios) distribute differently from code findings.

## Development

```bash
npm install
npm run build   # tsc → dist/
npm test        # vitest
```

Pure TypeScript with a single runtime dependency (`franc-min` for language detection). Callers inject network and storage — the primary consumer is the Flagrix Chrome extension, which currently uses the GitHub repo and profile scanners and supplies `fetch` results and signature data. See [CONTRIBUTING.md](CONTRIBUTING.md) to add a detector or report a false positive.

## Disclaimer

Risk assessments are informational, not definitive malware or fraud determinations. Always verify through official channels.

## AI Disclosure

This project leverages Claude AI for boilerplate generation, test-suite expansion, and optimization. All AI-generated code is strictly reviewed, refactored, and verified by human maintainers before merging.

## License

MIT — see [LICENSE](LICENSE).

---

*Part of the [Flagrix](https://flagrix.io) open-core security platform.*
