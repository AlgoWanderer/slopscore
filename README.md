# SlopScore

[![SlopScore](https://slopscore.onrender.com/api/badge/AlgoWanderer/slopscore.svg)](https://slopscore.onrender.com/r/AlgoWanderer/slopscore)
[![CI](https://github.com/AlgoWanderer/slopscore/actions/workflows/ci.yml/badge.svg)](https://github.com/AlgoWanderer/slopscore/actions/workflows/ci.yml)

**Paste a public GitHub repo, get a 1–100 score of how sloppy its code is. Every point it takes away links to the exact file and line.**

**Live:** https://slopscore.onrender.com (free hosting: the first visit after a quiet spell takes about a minute to wake up)

![Scoring a repository on SlopScore](docs/screenshots/demo.gif)

SlopScore reads code like a reviewer would. It never installs, builds or runs anything from the repository. It doesn't try to guess whether an AI wrote the code; it looks for concrete problems: leaked keys, injection holes, routes anyone can call, errors swallowed in silence, copy-paste, giant files and messy repository habits.

## Features

- **A report you can check:** every lost point names the rule, the file and the line, and links straight to that line on GitHub at the exact commit that was reviewed.
- **README badges:** add your repository's score to its README. A badge only ever shows a finished scan of the default branch, so a cleaner side branch can't stand in for the real code, and it rescans the repository on its own once the score is a week old.
- **Leaderboard:** a hall of fame (90 and up) and a hall of slop (under 70). Repositories under 300 lines are left out, because their scores say little.
- **Link previews:** share a report on LinkedIn, Discord, WhatsApp or X and it shows a card with the score.
- **Keeps almost nothing:** full reports are deleted after 24 hours. After that only the repository's name, score and date remain, for 90 days after its last scan. No code is ever stored.

| Report | Leaderboard |
|---|---|
| ![A SlopScore report](docs/screenshots/report.png) | ![The SlopScore leaderboard](docs/screenshots/leaderboard.png) |

## How the score works

Every repository starts at 100 and loses points for each finding, across five categories:

| Category | Max penalty | What it looks for |
|---|---|---|
| Security | 40 | hard-coded keys, SQL/NoSQL injection, shell commands built from user input, `eval` of user input, unsafe deserialization, XXE, XSS sinks, open redirects, routes without a login check, records loaded without an ownership check |
| Reliability | 20 | empty `catch`/`except` blocks, errors logged and then ignored |
| Maintainability | 20 | copy-pasted blocks, 1,000-line files, 80+ line functions, deep nesting, piles of TODOs |
| Repo hygiene | 10 | committed `.env` files or `node_modules`, no tests, no README, no lockfile |
| Dependencies | 10 | packages with known vulnerabilities, checked against [OSV.dev](https://osv.dev) |

To keep it fair:

- Each rule and each category has a cap, so a hundred copies of one mistake can't sink a score on their own.
- Reliability and maintainability are judged by density (problems per 5,000 lines), so big codebases aren't punished for being big.
- Tests, examples and fixtures aren't judged for code quality, and obviously fake keys in them (`sk_test_1234567890abcdef`) don't count. Real-looking keys still do.
- Serious security problems cap the score: 2 or more serious issues (or any critical one) → at most 59; 5 or more → at most 39.

The full rubric lives in [`core/review/rubric.js`](core/review/rubric.js), and the site's "How scoring works" page is generated from the same file.

### Calibration

Rule changes are checked against real repositories before they ship:

| Repository | Score |
|---|---|
| nestjs/nest (260k lines) | 97 Clean |
| expressjs/express | 99 Clean |
| sindresorhus/ky | 98 Clean |
| pallets/flask | 97 Clean |
| OWASP/NodeGoat (deliberately vulnerable) | 51 Sloppy |
| appsecco/dvna (deliberately vulnerable) | 39 Pure slop |

### Detection benchmark

`bench/` measures how many real vulnerabilities SlopScore catches. Eight deliberately vulnerable apps (DVNA, NodeGoat, vulnerable-node, dvpwa, Vulnerable-Flask-App, VAmPI, PyGoat, GoVWA) have their known vulnerabilities labelled by file, line and type in [`bench/cases.json`](bench/cases.json), and 27 clean, well-kept repositories in JavaScript, TypeScript, Python and Go show what each rule costs code that has none. Every repository is pinned to a commit, and benchmark scores leave out the dependency check (it asks OSV over the network, which made runs differ), so two runs of the same code give the same result.

```bash
GITHUB_TOKEN=$(gh auth token) npm run bench          # compare with bench/baseline.json
GITHUB_TOKEN=$(gh auth token) npm run bench -- --save # make this run the new baseline
```

It currently finds 66 of the 76 labelled vulnerabilities (87%); 4 of those only as "worth a look" findings, which cost no points, and the report says how many. The ones it misses need an understanding of the app's intent: who may read or edit which record, and which pages are admin-only.

It also checks the scores themselves: every deliberately vulnerable app should land under 70 and every clean repository at 90 or more. Currently 8 of 8 and 27 of 27 do, with 33 points between the highest vulnerable score and the lowest clean one. Against 12 repositories the rules were never tuned on, the five vulnerable apps scored 36 to 59 and the seven clean ones 92 to 98.

Two more batches of real-world apps found where it still went wrong, and the rules were fixed against them, so these numbers are no longer held-out. Of 18 more vulnerable apps, 16 now score under 70. The two misses are go-test-bench, which routes every input through a dispatch table that static review cannot follow, and Checkmarx's c{api}tal, whose flaws are mostly about who may do what. Of 39 well-kept apps (Django, Flask, FastAPI, Go, Node), 22 score 90 or more and all but one score 70 or more; when these batches were first run, at least 12 of them were capped at 59 or below.

## How it works

1. **Download.** The API fetches the repository from GitHub as one compressed archive and unpacks it in memory, with limits on size, file count and time. Nothing touches the disk.
2. **Review.** A worker thread runs the checks so a big repository never blocks the server:
   - **Security** (JavaScript/TypeScript): parses every file into a syntax tree, tracks which values come from the HTTP request (`req.body`, `req.query`, …) and follows them into database queries, shell commands, `eval`, XML parsers, redirects, outgoing HTTP requests (SSRF), file paths, deep merges (prototype pollution) and `new RegExp`. SQL glued together from values that arrive from elsewhere (a route calling a database helper) is reported too, at medium. It maps Express routes and works out which ones sit behind a login check, including routers mounted behind auth in another file. Middleware counts as a login check by what its code does, wherever it is defined in the repository; only middleware from installed packages, which cannot be read, is judged by its name.
   - **Security** (Python and Go): reads each file statement by statement. It flags SQL built by string formatting that reaches a query (critical when request data is visible in it), request data reaching a shell, an outgoing HTTP request (SSRF) or, in Python, a template's source (template injection). For Flask and FastAPI it also checks routes for a login check, following decorators, `before_request` hooks and FastAPI dependencies to the code that checks the user. Other languages only get the leaked-secret check, and a report says so when that covers a large share of the code.
   - **Secrets** in every language and config file: known key formats plus suspicious values stored under names like `password` or `apiKey`, with fake and placeholder values filtered out.
   - **Patterns** in every language and in templates: passwords hashed with MD5 or SHA-1, template escaping turned off or bypassed (`<%- %>`, `|safe`, `template.HTML`), session cookies readable by scripts, JWTs decoded without a signature check, session and token keys written into the code, XML parsers that load external entities, regexes that can hang on crafted input (ReDoS) and Flask's debug mode. Across the whole repository: passwords stored as typed, when a password field is saved and nothing in the code hashes passwords.
   - **Worth a look**: risky constructs with no sign that user data reaches them (eval of a string the program built, unescaped output of a value that does not look like user text, a key with an in-code fallback, the whole request body saved to a record) are listed for a reader to check but cost no points.
   - **Quality**: empty catches, long functions, deep nesting and leftover debug prints for JS/TS; idioms like bare `except:` and `shell=True` for Python.
   - **Duplication**: hashes 8-line windows to find copy-pasted blocks.
   - **Dependencies**: production packages are checked against OSV.dev.
3. **Score.** The rubric turns findings into a score, and the report links each lost point to its file and line. Results are cached for an hour. MongoDB deletes full reports after 24 hours on its own (a TTL index); a small per-repository record (name, score, date) feeds badges and the leaderboard.
4. **Share.** Badges are SVGs, and link-preview cards are drawn as SVG and rendered to PNG on the server with resvg.

## Tech stack

- **Reviewer:** Node.js 24, Acorn and Babel parsers, tar-stream, OSV.dev API
- **API:** Express 5, MongoDB with Mongoose (TTL indexes), worker threads, helmet, rate limiting, resvg for preview images
- **Front end:** React 19, TypeScript, Vite, Tailwind CSS 4, React Router
- **Tests:** Vitest
- **Hosting:** Render (web service) and MongoDB Atlas

## Run it locally

Requires Node 24+.

```sh
npm install
npm run build            # builds the React app into app/dist
npm start                # API + app on http://localhost:3002
```

Without `MONGODB_URI` the API uses a temporary in-memory MongoDB, so scans disappear on restart. Set `MONGODB_URI` to keep them, and `GITHUB_TOKEN` to raise GitHub's rate limit from 60 to 5,000 requests an hour.

For development, run `npm run dev:api` and `npm run dev:app` (Vite on port 5174, proxying `/api`).

Score a repo from the terminal:

```sh
node core/review/cli.js https://github.com/owner/repo
```

Run the tests with `npm test`.

## Deploy

The repository includes a [Render](https://render.com) blueprint (`render.yaml`) for the free plan:

1. Create a free MongoDB Atlas cluster and a database user, and allow access from anywhere (`0.0.0.0/0`), since Render's free plan has no fixed IP. Copy the connection string.
2. Create a fine-grained GitHub token with read-only access to public repositories. Render's free servers share IP addresses, so without a token GitHub's anonymous limit runs out quickly.
3. In Render: **New → Blueprint**, pick this repository, and paste the connection string as `MONGODB_URI` and the token as `GITHUB_TOKEN`.

The blueprint keeps each scan inside the free plan's 512 MB of memory (`WORKER_MEMORY_MB=300`, `MAX_TEXT_MB=25`).

## Project layout

| Folder | What it is |
|---|---|
| `core/review/` | the reviewer: GitHub download, file classification, quality and duplication checks, OSV audit, rubric, CLI |
| `core/review/security/` | the security review: request tracking, secrets, injection, routes and login checks, IDOR |
| `api/` | Express + MongoDB API: scan queue, worker threads, caching, rate limits, badges, leaderboard, link previews |
| `app/` | React + TypeScript front end |

## Author

Built by [Arnav M](https://github.com/AlgoWanderer).
