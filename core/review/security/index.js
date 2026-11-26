// The security review for JavaScript and TypeScript: secrets, injection, unguarded routes, IDOR.
// Read-only: it parses the code and never runs it.
import { parseSource } from '../source.js';
import { requestVariables } from './requests.js';
import { findSecrets, findKeysInText } from './secrets.js';
import { findInjections } from './injection.js';
import { findRoutes, routeFindings, MUTATING } from './routes.js';
import { findIdor } from './idor.js';

const JS_LIKE = /\.(?:c|m)?[jt]sx?$/i;

/**
 * @param {{path:string, content:string}[]} sources the repository's own source files
 * @returns {{ruleId,category,severity,file,line,message,snippet}[]}
 */
export function findSecurityIssues(sources) {
  const findings = [];
  const routeFiles = [];
  const guardedFiles = new Set();

  for (const { path, content } of sources) {
    if (!JS_LIKE.test(path)) continue;
    const lines = content.split(/\r?\n/);
    const parsed = parseSource(path, content);
    if (!parsed) {
      findings.push(...findKeysInText(path, content));
      continue;
    }
    const flow = requestVariables(parsed.ast);
    findings.push(...findSecrets(path, parsed, lines), ...findInjections(path, parsed, lines, flow), ...findIdor(path, parsed, lines, flow));
    const { routes, guardedModules } = findRoutes(path, parsed);
    if (routes.length) routeFiles.push({ path, lines, routes });
    for (const f of guardedModules) guardedFiles.add(f);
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
