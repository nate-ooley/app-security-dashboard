# App Security Dashboard

A local dashboard for auditing the security of every app you've built. Register apps from a local folder or any git URL, then run scans that combine:

1. **Static analysis** — built-in rules for hardcoded secrets/API keys, SQL & command injection, XSS sinks, weak crypto, disabled TLS verification, unsafe deserialization, permissive CORS, debug mode, and more.
2. **Dependency audit** — runs `npm audit` automatically for Node projects with a lockfile.
3. **AI audit** — sends the most security-relevant files to **Claude (Anthropic)**, **OpenAI**, or **Google Gemini** for a deep review of logic-level issues (broken auth, IDOR, missing validation) that pattern matching can't catch.

Every finding includes severity, confidence, the flagged file/line, a suggested fix, and a step-by-step remediation path. Each app gets a 0–100 security score.

## Run it

```bash
npm install
npm start
# open the sign-in link printed in the terminal
```

The listener binds only to `127.0.0.1`. Each start prints a sign-in URL with a
random launch token in its fragment. The page removes the fragment from browser
history, exchanges it for an HttpOnly same-site session, then loads app data.
Sessions expire after eight hours or when the process restarts. Treat the printed
link like a password. An optional `DASHBOARD_ACCESS_TOKEN` must be at least 32
characters; keep it in a server environment/secret store, never in source.

Allow local source folders explicitly before starting, for example:

```bash
DASHBOARD_ALLOWED_ROOTS="/Users/you/Projects:/Users/you/OtherApps" npm start
```

Use the platform path-list separator (`:` on macOS/Linux). Every configured root
must exist and be a directory. With no roots configured, local-folder scans are
disabled; Git repo scans still work after sign-in. Local registration and every
later scan resolve real paths and reject traversal, sibling-prefix matches, and
symlinks outside the allowlist. Existing registered folders must also be allowed.

The service refuses nonlocal sockets, unknown Host headers, foreign Origins and
cross-origin browser requests. Changing `PORT` is supported; exposing the service
through a reverse proxy or binding to a public interface is not supported.
All app/report/settings/scan APIs require the session. Mutation requests also
require an exact same-origin Origin header. Run `npm test` for isolated access
regressions; the tests open no listener or provider connection.

## Setup

1. Click **⚙ Settings** and paste an API key for at least one provider:
   - Anthropic (default model: `claude-opus-4-8`)
   - OpenAI
   - Google Gemini
2. Click **+ Add App**:
   - **Local folder** — absolute path to any project on this machine (`~` works)
   - **Git repository** — any public git URL; private repos work if your local git credentials can clone them
3. Run **Full Audit** (static + AI) or **Quick Scan** (static only, free, no API key needed).

## Where data lives

- `data/db.json` — apps, reports, settings, and API keys (local only, never leaves this machine except calls to the AI provider you choose). Don't commit this file.
- `repos/` — shallow clones of git-connected apps (re-pulled on each scan).

## Notes

- The AI audit sends up to ~12 of the most security-relevant source files (entry points, auth/config/db code, files with static findings) per scan, capped at ~90 KB total.
- Scan scores: 100 = clean; criticals cost 25 points each, highs 12, mediums 5, lows 1.
