# Architecture & Logic

This document explains how every part of the App Security Dashboard works — the
data flow, each module's responsibilities, and the reasoning behind the design.

## Big picture

```
Browser (public/)  ──HTTP/JSON──►  Express server (server.js)
                                        │
                                        ├── lib/store.js    → data/db.json   (apps, reports, keys)
                                        ├── lib/scanner.js  → static rules + `npm audit`
                                        └── lib/ai.js       → Claude / OpenAI / Gemini
                                        │
                              git clone / pull ──► repos/<appId>   (for git-connected apps)
```

The app is a single Node/Express process with a vanilla-JS single-page frontend.
There is no build step and no database — state lives in one JSON file so the
whole thing runs with `npm install && npm start`. A scan is kicked off by an
HTTP request, runs **asynchronously in the background**, and the frontend polls
for status until it finishes.

---

## `server.js` — HTTP API and scan orchestration

The server owns the request routing, the in-memory copy of the database, and the
scan lifecycle.

### State and helpers
- `db = store.load()` loads the JSON store once at boot into memory; `persist()`
  writes it back to disk. Every mutation (add app, change status, save report)
  updates the in-memory object and then calls `persist()`, so a crash never loses
  more than the current request.
- `SEV_WEIGHT` maps severity → penalty points. `scoreFromFindings()` starts every
  app at 100 and subtracts the summed penalty (capped at 100), so a clean app
  scores 100 and a badly compromised one trends toward 0. This is a deliberately
  simple, explainable heuristic rather than a calibrated CVSS roll-up.
- `severityCounts()` tallies findings per severity for the card badges.
- `publicApp()` strips the heavy `report.findings` body out of list responses —
  the list endpoint returns only the score, counts, and last-scan time so the
  grid stays small; the full report is fetched on demand.
- `resolveAppRoot()` decides where an app's code lives: a local app points at the
  user's own folder; a git app points at `repos/<appId>` where we clone it.

### App CRUD
- `POST /api/apps` validates input and normalizes the source. A **local** app
  must resolve to an existing directory (with `~` expanded to `$HOME`); a **git**
  app must match a URL/`git@` shape. Each app gets a random 6-byte hex id. Rejecting
  bad paths/URLs here means the scan step can assume a usable source.
- `DELETE /api/apps/:id` removes the app and, if it was a git app, deletes its
  clone under `repos/` so we don't leak disk.

### Scan lifecycle (`performScan`)
This is the heart of the server and runs **without blocking the HTTP response** —
`POST /api/apps/:id/scan` sets status to `scanning`, calls `performScan(...)`
without `await`, and immediately returns `{ok:true}`. The frontend then polls.

`performScan` steps:
1. **Get the code locally.** For git apps: if a clone already exists, `git pull
   --ff-only`; otherwise `git clone --depth 1`. Failures on pull are tolerated
   (we keep the existing clone) but a failed initial clone aborts the scan. Local
   apps skip this entirely.
2. **Static scan** via `runStaticScan(root)` — always runs, always free.
3. **AI audit** via `runAiAudit(...)`, only when `useAI` is set (the "Full Audit"
   button). Any AI failure is caught and downgraded to a skipped-with-reason
   result so the static findings are never lost.
4. **Merge + sort** static, dependency, and AI findings, ordered
   critical → high → medium → low.
5. **Persist the report** (findings, counts, score, stack, AI metadata) and set
   status to `done`. Any thrown error sets status to `error` with the message.

`setStatus()` writes intermediate progress strings ("Cloning repository…",
"Running AI audit via anthropic…") that the frontend shows live, so a long scan
isn't a silent spinner.

### Settings
- `GET /api/settings` returns provider/model choices and, for each key, only
  whether it is set plus a masked preview (`mask()` shows first 7 + last 4 chars).
  **Raw keys are never sent back to the browser.**
- `POST /api/settings` updates provider and model strings, and only overwrites a
  key when a non-empty value is supplied — so re-saving settings without
  re-typing a key preserves it. Explicit `clearX` flags allow wiping a key.

---

## `lib/store.js` — persistence

A deliberately tiny JSON-file store. `load()` reads `data/db.json`, merging saved
settings over `DEFAULTS` (so new default fields appear for existing installs) and
falling back to a fresh default object if the file is missing or corrupt. `save()`
ensures the `data/` directory exists and writes pretty-printed JSON. Defaults
include the provider choice and the default model IDs (Claude `claude-opus-4-8`,
OpenAI `gpt-5`, Gemini `gemini-2.5-pro`). Keys start empty.

Trade-off: no locking and full-file rewrites. Fine for a single-user local tool;
it would need a real datastore for concurrent multi-user use.

---

## `lib/scanner.js` — static analysis

Walks a repository and applies regex rules plus a dependency audit. Everything
here is local and free — no network, no API key.

### Traversal (`walk`)
Recursively descends from the repo root, **skipping** noise directories
(`node_modules`, `.git`, `dist`, build outputs, virtualenvs, etc. in `SKIP_DIRS`)
and symlinks (to avoid loops and escaping the repo). It collects only files with a
code/config extension in `CODE_EXTS` (plus `.env*` and `Dockerfile`). Two safety
caps: at most `MAX_FILES` (5000) files, and per file `MAX_FILE_BYTES` (1 MB) —
large/binary files are skipped so a scan can't hang or blow memory. Hitting the
file cap records a warning shown in the report.

### Pattern rules (`RULES` + `scanFile`)
Each rule is `{id, severity, title, regex, fix, remediationPath}` and optionally
restricts to certain extensions. `scanFile` reads the file, precomputes line-start
offsets, and for each rule runs the regex (capped at 10 matches/rule/file to avoid
pathological output). For each match it:
- Uses a binary search (`lineOf`) over the precomputed offsets to turn a character
  index into a line number cheaply.
- Extracts the matching line as the snippet.
- For secret rules, **suppresses obvious placeholders** (`example`, `changeme`,
  `<...>`, `your_key`, `test_key`, …) to cut false positives on template/`.env.example`
  files.

The rule set covers: committed AWS/private/API/AI-provider keys, hardcoded
passwords, `eval`/`Function`, shell-command injection, SQL built by concatenation,
`innerHTML`/`dangerouslySetInnerHTML`/`document.write` XSS sinks, weak hashes
(MD5/SHA-1), disabled TLS verification, plain-HTTP request URLs, wildcard CORS,
debug mode, JWT `alg:none`/unverified decode, and unsafe deserialization
(`pickle`/`yaml.load`/`unserialize`). Each finding carries a concrete `fix` and a
step-by-step `remediationPath` (immediate mitigation → proper fix → prevention).

Regex-based scanning is intentionally shallow — it finds patterns, not data flow.
That's why the AI layer exists: to catch the logic-level issues regex can't.

### Dependency audit (`npmAudit`)
If a `package-lock.json` exists, runs `npm audit --json`. `npm audit` exits
non-zero when vulnerabilities are present, so the JSON is read from `e.stdout` in
the catch branch — a normal, expected code path, not an error. Each advisory maps
to a finding, translating npm severities (`moderate`→`medium`) and turning
`fixAvailable` into actionable text (`npm audit fix`, or a flagged major bump).

### Stack detection (`detectStack`)
Sniffs manifest files (`package.json`, `requirements.txt`, `Gemfile`, `go.mod`,
`pom.xml`, `Package.swift`, `pubspec.yaml`, `Dockerfile`, …) to label the app's
tech stack. Purely informational — shown in the report header and passed to the
AI prompt for context.

`runStaticScan` ties these together and returns files scanned, detected stack,
whether npm audit ran, warnings, and the finding list.

---

## `lib/ai.js` — AI-powered audit

Sends the most security-relevant files to a chosen LLM for a deep review of
issues static analysis can't see (broken auth, IDOR, missing authorization, logic
flaws).

### File selection (`pickFiles`)
The whole repo won't fit in a prompt, so we **rank and budget**:
- Files that already produced a static finding score highest (+100) — we want the
  model to verify or refute them.
- Known entry points (`server.js`, `app.py`, `manage.py`, …) score +50.
- Security-adjacent names (auth, login, session, payment, config, db, …) each add
  +10; manifests add +20; low-signal config formats are slightly deprioritized.
- Files are taken in score order up to `MAX_AI_FILES` (12) and a total character
  budget (`MAX_TOTAL_CHARS`, ~90 KB), each individually clipped to
  `MAX_FILE_CHARS` (12 KB). This keeps the request bounded and cheap while
  focusing the model's attention where it matters.

### Prompt (`buildPrompt`)
Frames the model as a senior appsec engineer, hands it the static-finding summary
(asking it to verify/refute and focus on what regex can't catch), embeds the
selected files in `<file path>` blocks, and demands a **strict JSON schema**
(summary + findings with severity, confidence, file, line, description, fix,
remediationPath). Asking for confidence lets low-confidence findings be triaged
rather than dropped.

### Providers
Three callers, each returning `{text, model}`:
- **`callAnthropic`** uses the official `@anthropic-ai/sdk`. It **streams**
  (`messages.stream` + `finalMessage()`) because a large `max_tokens` on a
  non-streaming call risks HTTP timeouts, and uses **adaptive thinking**
  (`thinking: {type:'adaptive'}`) — the correct mode for current Claude models
  (`claude-opus-4-8` and newer), where a fixed `budget_tokens` is rejected. The
  system prompt pins it to JSON-only output.
- **`callOpenAI`** posts to the Chat Completions API with
  `response_format: {type:'json_object'}`.
- **`callGoogle`** posts to the Gemini `generateContent` API with
  `responseMimeType: 'application/json'`.

All three ask for JSON directly, but models sometimes wrap it — `extractJson()`
strips markdown fences and, failing that, slices from the first `{` to the last
`}`, then `JSON.parse`s. This tolerates the common ways a model deviates from
"JSON only".

### Orchestration (`runAiAudit`)
Guards on a configured key for the chosen provider (returns `skipped` with a
reason otherwise, so the UI can explain what to do), selects files, builds the
prompt, calls the provider, parses the response, and normalizes every finding
into the same shape the static findings use (clamping severity to the known set,
defaulting confidence, coercing `line` to an int or null). The normalized shape is
what lets the server merge AI and static findings into one sorted list.

---

## `public/` — frontend

A dependency-free SPA. `index.html` is the shell (grid, empty state, report
panel, add-app modal, settings modal). `app.css` is a dark GitHub-style theme with
severity-colored badges and a score ring. `app.js` holds the logic:
- `api()` wraps `fetch` with JSON headers and error unwrapping.
- `refresh()` loads apps and renders them; if any app is `scanning`, it starts a
  2-second **poll** that re-renders and auto-refreshes the open report when a scan
  finishes, then stops polling once nothing is scanning. This is how a
  background scan surfaces progress without websockets.
- `renderApps()` builds each card: source, score ring (green/amber/red via
  `scoreClass`), severity badges (or "clean"/"not scanned"), live status line
  (spinner + detail while scanning, red text on error), and action buttons.
- `startScan(id, useAI)` — "Full Audit" passes `useAI:true`, "Quick Scan" passes
  `false`.
- `showReport(id)` fetches the full report and renders the AI summary block plus
  collapsible findings, each showing description, flagged code, confidence, fix,
  and remediation path, tagged by source (🤖 AI / 📦 deps / 🔍 static).
- The add-app modal toggles between local-folder and git-URL modes; the settings
  modal shows masked key state and only sends keys you actually type.
- **All server-provided strings are HTML-escaped** (`esc`) before insertion to
  avoid the dashboard itself becoming an XSS vector when it displays code
  snippets from scanned repos.

---

## Design trade-offs, in brief
- **JSON file over a database:** zero-setup, single-user. Not safe for concurrent
  writers.
- **Regex static rules:** fast and dependency-free, but pattern-level only — the
  AI layer covers depth.
- **Background scan + polling:** simple and robust vs. websockets/queues; fine for
  a local tool where scans are infrequent.
- **Keys in `data/db.json`:** convenient for local use and gitignored. This is the
  main reason the app is built to run **locally**, not as a shared public service —
  it has no authentication and stores provider keys on disk.
