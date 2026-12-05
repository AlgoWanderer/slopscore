# SlopScore

Solo project by Arnav M. Paste a public GitHub repo link and get a 1-100 score of how sloppy the code is,
with every lost point tied to a file and line.

## Rules
- REVIEW, never RUN: repository code is downloaded as a tarball, unpacked in memory and only read.
  Never execute, install, import or build anything from a scanned repo.
- Score honestly: judge measurable problems, never claim to detect AI-written code. No LLM in the score.
- Every penalty must be explainable (rule, file, line, points). Calibrate rule changes against real repos
  (NestJS ~97, Express ~99, ky ~98, Flask ~97, NodeGoat ~51, DVNA 39) and `npm run bench` (keep 8/8, 27/27) before committing.
- Files under ~300 lines. No secrets in the repo. Commits are authored by Arnav only, no co-author lines.
- After `npm i -w <workspace>`, check that workspace's package.json actually lists the new dependency.

## Layout
- `core/review/` the reviewer: fetchRepo (GitHub tarball, limits), ast (parse/walk), source (file
  classes, parsing), hygiene, quality, duplication, osv (dependency vulnerabilities), rubric (points,
  caps, gates, labels), review (orchestrates), cli.
- `core/review/security/` security review. JS/TS: requests (request-data tracking), secrets, injection
  (SQL, NoSQL, shell, deserialize, code eval, XXE, open redirect) and jsflows (SSRF, path traversal,
  prototype pollution, RegExp from request, mass assignment), sqlLinks (any language: SQL glued inside
  a helper becomes critical when a caller in any file passes request data in), routes (collected per file, resolved once all
  files are read), guards (login checks judged by their code, across files), idor. Python and Go:
  statements (line-based statement splitter), stringSql (SQL built by formatting, through text()/
  sql.SQL(), or a whole query from the request), fixedSql (names, helpers and Go package constants
  that hold only fixed SQL text, so builders with placeholders are not flagged), python (SQL, shell,
  Flask/FastAPI/Django/GraphQL handler parameters as request data via handlerParams), pyflows (eval/exec, pickle/yaml, SSRF,
  subprocess shell=True, template injection, reflected XSS), go (SQL, shell, template.HTML);
  secrets.findNamedSecrets checks Python/Go strings under secret names. Every language and
  template: patterns (weak password hashes, autoescape off, raw template output, readable cookies,
  unverified JWTs, signing keys and in-code fallbacks, Python XXE, ReDoS, Flask debug); passwords
  (repo-wide: password stored and nothing hashes). Tests in `core/test/security.test.js`,
  `guards.test.js`, `python-go.test.js`, `pyflows-more.test.js` and `patterns.test.js`; false alarms
  found on real apps are pinned in `realworld.test.js` and `realworld2.test.js`.
- "Worth a look" (`isLead` in rubric.js): findings with no sign of user data (eval medium/low, xss low,
  redos low, pickle.load low, key fallbacks, mass assignment) are listed at 0 points. Add a rule there
  rather than shipping a noisy rule that costs points.
- `bench/` detection benchmark: `cases.json` labels known vulnerabilities (file, lines, type) in pinned
  vulnerable apps and lists pinned clean repos; `run.js` reports found/missed per type and the clean
  repos' scores against `baseline.json`. Run it before and after every rule change.
- `api/` Express 5 + Mongoose; each scan runs in a worker thread (`reviewWorker.js` -> `work.js`).
  Scans expire after 24h (TTL); `RepoScore` (name/score/date, 90 days, default branch only) feeds
  `repoRoutes.js`: /api/repos, /api/leaderboard, /api/badge (SVG, `badge.js`), /api/og (PNG, `og.js`).
  Pages get Open Graph tags injected server-side (`pageMeta` + `withMeta`).
- `app/` React 19 + Vite + Tailwind 4; the rubric page imports `core/review/rubric.js`.

## Commands
- `npm test` (core + api), `npm run build`, `npm start` (API + built app on :3002)
- `npm run dev:api` + `npm run dev:app` (Vite on :5174, proxies /api)
- `node core/review/cli.js <github-url> [--json]` (set GITHUB_TOKEN for higher rate limits)
- `GITHUB_TOKEN=$(gh auth token) npm run bench [-- --save]` (detection benchmark, ~40s)

## Stack
Node 24, ESM, Express, MongoDB/Mongoose, React + Vite + TS + Tailwind, vitest. Windows + Git Bash.
Design: content-first, no purple gradients or glassy "crypto" look.
