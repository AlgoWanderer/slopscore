// The security review: secrets, injection, unguarded routes and IDOR for JavaScript and TypeScript,
// SQL, shell and routes for Python (python.js), SQL and shell for Go (go.js).
// Read-only: it parses the code and never runs it.
import { parseSource } from '../source.js';
import { requestVariables } from './requests.js';
import { findSecrets, findKeysInText } from './secrets.js';
import { findInjections } from './injection.js';
import { collectRoutes, resolveRoutes, routeFindings, MUTATING } from './routes.js';
import { guardDefinitions } from './guards.js';
import { findIdor } from './idor.js';
import { collectPython, resolvePythonRoutes } from './python.js';
import { findGoIssues } from './go.js';
import { statements } from './statements.js';
import { fixedSql } from './fixedSql.js';

const JS_LIKE = /\.(?:c|m)?[jt]sx?$/i;

/** Per Go package (folder): helpers in it that return only fixed SQL text, like an IN (?, ?) builder. */
function goFixedHelpers(sources) {
  const byDir = new Map();
  for (const { path, content } of sources) {
    if (!/\.go$/i.test(path) || !/\bfunc\b/.test(content)) continue;
    const dir = path.replace(/[^/]*$/, '');
    const set = byDir.get(dir) ?? byDir.set(dir, new Set()).get(dir);
    for (const fn of fixedSql(statements(content, 'go'), 'go').functions) set.add(fn);
  }
  return byDir;
}

/**
 * @param {{path:string, content:string}[]} sources the repository's own source files
 * @returns {{ruleId,category,severity,file,line,message,snippet}[]}
 */
export function findSecurityIssues(sources) {
  const findings = [];
  // Routes are judged after every file is read: a login check is often defined in another file.
  const jsRoutes = [];
  const jsGuards = new Map();
  const pyRoutes = [];
  const pyGuards = new Map();
  const goShared = goFixedHelpers(sources);

  for (const { path, content } of sources) {
    if (/\.py$/i.test(path)) {
      const collected = collectPython(path, content);
      findings.push(...collected.findings);
      pyGuards.set(path, collected.guards);
      if (collected.routes.length) pyRoutes.push({ path, content, collected });
      continue;
    }
    if (/\.go$/i.test(path)) {
      findings.push(...findGoIssues(path, content, goShared.get(path.replace(/[^/]*$/, ''))));
      continue;
    }
    if (!JS_LIKE.test(path)) continue;
    const parsed = parseSource(path, content);
    if (!parsed) {
      findings.push(...findKeysInText(path, content));
      continue;
    }
    const lines = content.split(/\r?\n/);
    const flow = requestVariables(parsed.ast);
    findings.push(...findSecrets(path, parsed, lines), ...findInjections(path, parsed, lines, flow), ...findIdor(path, parsed, lines, flow));
    jsGuards.set(path, guardDefinitions(parsed));
    const collected = collectRoutes(path, parsed);
    if (collected.routes.length || collected.uses.length) jsRoutes.push({ path, lines, collected });
  }

  const routeFiles = [];
  const guardedFiles = new Set();
  for (const { path, lines, collected } of jsRoutes) {
    const { routes, guardedModules } = resolveRoutes(path, collected, jsGuards);
    if (routes.length) routeFiles.push({ path, lines, routes });
    for (const f of guardedModules) guardedFiles.add(f);
  }
  for (const { path, content, collected } of pyRoutes) {
    routeFiles.push({ path, lines: content.split(/\r?\n/), routes: resolvePythonRoutes(path, collected, pyGuards) });
  }

  // An app with logins somewhere makes an unguarded read suspicious; an app with no user accounts
  // at all is public by design, so only its data-changing routes are reported.
  const hasLogins = guardedFiles.size > 0 || routeFiles.some((f) => f.routes.some((r) => r.guarded));
  // Routers mounted behind a login check in another file are guarded too.
  for (const { path, lines, routes } of routeFiles) {
    if (guardedFiles.has(path)) continue;
    findings.push(...routeFindings(path, lines, hasLogins ? routes : routes.filter((r) => MUTATING.has(r.verb))));
  }
  return findings;
}
