// The SlopScore rubric. Start at 100; each finding costs points, limited per rule and per category.
// Reliability and maintainability points shrink for big codebases (more code => more findings).

export const CATEGORIES = Object.freeze([
  { id: 'security', name: 'Security', max: 40, scaled: false },
  { id: 'reliability', name: 'Reliability', max: 20, scaled: true },
  { id: 'maintainability', name: 'Maintainability', max: 20, scaled: true },
  { id: 'hygiene', name: 'Repo hygiene', max: 10, scaled: false },
  { id: 'dependencies', name: 'Dependencies', max: 10, scaled: false },
]);

/** points: per finding (a number, or by severity); cap: most this rule can cost in total. */
export const RULES = Object.freeze({
  // security
  'secret-hardcoded': { title: 'Hard-coded secret', points: 12, cap: 30 },
  'secret-possible': { title: 'Possible hard-coded secret', points: 3, cap: 9 },
  'nosql-injection': { title: 'NoSQL injection', points: { critical: 10, high: 6, medium: 3, low: 1 }, cap: 25 },
  // medium = SQL glued from values with no sign of user data: a suspicion, so together they cost at most 9.
  'sql-injection': { title: 'SQL injection', points: { critical: 10, high: 6, medium: 3, low: 1 }, cap: 25, severityCap: { medium: 9 } },
  'route-no-auth': { title: 'Route without a login check', points: 3, cap: 12 },
  'idor-suspect': { title: 'Possible access to other users’ data', points: 2, cap: 8 },
  'eval-call': { title: 'Runs strings as code', points: { critical: 10, high: 6, medium: 2, low: 1 }, cap: 20 },
  'shell-injection': { title: 'Shell command injection risk', points: 6, cap: 12 },
  'unsafe-html': { title: 'Raw HTML injection (XSS) risk', points: 3, cap: 9 },
  'unsafe-deserialize': { title: 'Unsafe deserialization', points: { critical: 8, high: 5, medium: 3, low: 1 }, cap: 8 },
  xxe: { title: 'XML external entities (XXE)', points: { critical: 8, high: 5, medium: 2, low: 1 }, cap: 12 },
  'open-redirect': { title: 'Open redirect', points: 2, cap: 4 },
  ssrf: { title: 'Server-side request forgery (SSRF)', points: { critical: 8, high: 6, medium: 3, low: 1 }, cap: 12 },
  'template-injection': { title: 'Server-side template injection', points: { critical: 10, high: 6, medium: 3, low: 1 }, cap: 20 },
  xss: { title: 'Cross-site scripting (XSS) risk', points: { critical: 8, high: 5, medium: 3, low: 1 }, cap: 9 },
  'weak-password-hash': { title: 'Weak password hashing', points: 6, cap: 12 },
  'plaintext-password': { title: 'Passwords stored as typed', points: 8, cap: 8 },
  'mass-assignment': { title: 'Whole request saved to the database', points: { high: 4, medium: 3, low: 1 }, cap: 6 },
  'jwt-unverified': { title: 'JWT accepted without a signature check', points: 8, cap: 8 },
  'signing-key-hardcoded': { title: 'Hard-coded session or token key', points: 6, cap: 12 },
  'insecure-cookie': { title: 'Cookie readable by scripts', points: 2, cap: 4 },
  redos: { title: 'Regex that can hang (ReDoS)', points: { high: 4, medium: 3, low: 1 }, cap: 6 },
  'path-traversal': { title: 'Path traversal', points: { critical: 8, high: 6, medium: 3, low: 1 }, cap: 12 },
  'prototype-pollution': { title: 'Prototype pollution', points: 4, cap: 8 },
  'debug-mode': { title: 'Debug mode left on', points: 4, cap: 4 },
  // reliability
  'empty-catch': { title: 'Errors silently ignored', points: 2, cap: 12 },
  'swallowed-error': { title: 'Errors logged and forgotten', points: 1, cap: 6 },
  'bare-except': { title: 'Catch-all except', points: 1, cap: 4 },
  // maintainability
  duplication: { title: 'Copy-pasted code', points: 0, cap: 12 },
  'huge-file': { title: 'Huge file', points: 2, cap: 8 },
  'long-file': { title: 'Long file', points: 1, cap: 5 },
  'long-function': { title: 'Long function', points: 1, cap: 6 },
  'deep-nesting': { title: 'Deeply nested code', points: 0.5, cap: 4 },
  'todo-pile': { title: 'Pile of TODOs', points: 1, cap: 3 },
  'debug-leftovers': { title: 'Leftover debug prints', points: 1, cap: 3 },
  'ts-suppressed': { title: 'Silenced type errors', points: 1, cap: 2 },
  'any-overuse': { title: 'Too much "any"', points: 1, cap: 3 },
  // hygiene
  'env-committed': { title: '.env file committed', points: { high: 6, low: 1 }, cap: 10 },
  'deps-committed': { title: 'Installed packages committed', points: 4, cap: 6 },
  'large-binary': { title: 'Large binary committed', points: 1, cap: 3 },
  'no-gitignore': { title: 'No .gitignore', points: 2, cap: 2 },
  'no-readme': { title: 'No README', points: 2, cap: 2 },
  'thin-readme': { title: 'Nearly empty README', points: 1, cap: 1 },
  'no-tests': { title: 'No tests', points: 3, cap: 3 },
  'no-lockfile': { title: 'No lockfile', points: 1, cap: 2 },
  // dependencies
  'dep-vuln': { title: 'Vulnerable dependency', points: { critical: 5, high: 3, medium: 2, low: 1 }, cap: 10 },
});

/** Which category each rule's findings land in (shown on the public "How scoring works" page). */
export const RULES_BY_CATEGORY = Object.freeze({
  security: ['secret-hardcoded', 'secret-possible', 'nosql-injection', 'sql-injection', 'eval-call', 'shell-injection', 'unsafe-deserialize', 'xxe', 'ssrf', 'template-injection', 'unsafe-html', 'xss', 'weak-password-hash', 'jwt-unverified', 'signing-key-hardcoded', 'plaintext-password', 'insecure-cookie', 'redos', 'path-traversal', 'prototype-pollution', 'mass-assignment', 'debug-mode', 'open-redirect', 'route-no-auth', 'idor-suspect'],
  reliability: ['empty-catch', 'swallowed-error', 'bare-except'],
  maintainability: ['duplication', 'huge-file', 'long-file', 'long-function', 'deep-nesting', 'todo-pile', 'debug-leftovers', 'ts-suppressed', 'any-overuse'],
  hygiene: ['env-committed', 'deps-committed', 'no-tests', 'no-gitignore', 'no-readme', 'thin-readme', 'no-lockfile', 'large-binary'],
  dependencies: ['dep-vuln'],
});

/** Duplication costs points by the share of duplicated lines. */
export function duplicationPoints(ratio) {
  if (ratio >= 0.25) return 12;
  if (ratio >= 0.15) return 9;
  if (ratio >= 0.08) return 6;
  if (ratio >= 0.03) return 3;
  return 0;
}

export const LABELS = Object.freeze([
  { min: 90, label: 'Clean', blurb: 'Little to no slop. Someone cared about this code.' },
  { min: 70, label: 'Some slop', blurb: 'Mostly fine, with a few things worth fixing.' },
  { min: 40, label: 'Sloppy', blurb: 'Real problems that will bite. Fix the security items first.' },
  { min: 0, label: 'Pure slop', blurb: 'Serious issues across the board. Do not ship this as it is.' },
]);

/** Checked in order; the first gate that applies wins. "Serious" = critical, or high and exploitable. */
export const GATES = Object.freeze([
  { serious: 5, max: 39 },
  { serious: 2, max: 59 },
  { criticals: 1, max: 59 },
]);
const EXPLOITABLE = new Set(['secret-hardcoded', 'nosql-injection', 'sql-injection', 'eval-call', 'shell-injection', 'xxe', 'ssrf', 'template-injection', 'jwt-unverified', 'path-traversal']);

export const labelFor = (score) => LABELS.find((l) => score >= l.min);

/**
 * Reliability and maintainability are judged by density: points per finding are divided by the
 * codebase size in units of 5,000 lines, so 10 long functions in 50,000 lines cost what 1 does in 5,000.
 */
export const sizeFactor = (sourceLines) => Math.max(1, sourceLines / 5000);

/**
 * "Worth a look": findings that show a risky construct but no sign that user data reaches it, such as
 * eval of a string the program built itself, raw template output of a value that does not look like
 * user text, or a regex that could hang. They are listed so a reader can check them, but cost nothing:
 * points are kept for problems the review can show.
 */
const LEADS = Object.freeze({ 'eval-call': ['medium', 'low'], 'shell-injection': ['low'], xss: ['low'], redos: ['low'], 'unsafe-deserialize': ['low'], 'signing-key-hardcoded': ['low'], 'mass-assignment': ['low'], 'route-no-auth': ['low'], 'unsafe-html': ['low'] });
export const isLead = (finding) => Boolean(LEADS[finding.ruleId]?.includes(finding.severity));

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const round1 = (n) => Math.round(n * 10) / 10;

/**
 * @param {{ruleId,category,severity,file,line,message,points?}[]} findings
 * @param {{sourceLines:number}} stats
 */
export function scoreFindings(findings, { sourceLines }) {
  const factor = sizeFactor(sourceLines);
  const ruleSpent = new Map();
  const categories = CATEGORIES.map((c) => ({ ...c, penalty: 0, findings: [] }));
  const byId = new Map(categories.map((c) => [c.id, c]));

  // Worst first, so the points (and caps) go to the most serious findings.
  const ordered = [...findings].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  for (const finding of ordered) {
    const rule = RULES[finding.ruleId];
    const cat = byId.get(finding.category);
    if (!rule || !cat) continue;
    if (isLead(finding)) {
      cat.findings.push({ ...finding, title: rule.title, points: 0, lead: true });
      continue;
    }
    let pts = finding.points ?? (typeof rule.points === 'number' ? rule.points : (rule.points[finding.severity] ?? 0));
    if (cat.scaled) pts /= factor;
    const spent = ruleSpent.get(finding.ruleId) ?? 0;
    const bySeverity = `${finding.ruleId}:${finding.severity}`;
    const severityLeft = (rule.severityCap?.[finding.severity] ?? Infinity) - (ruleSpent.get(bySeverity) ?? 0);
    pts = Math.max(0, Math.min(pts, rule.cap - spent, cat.max - cat.penalty, severityLeft));
    ruleSpent.set(finding.ruleId, spent + pts);
    ruleSpent.set(bySeverity, (ruleSpent.get(bySeverity) ?? 0) + pts);
    cat.penalty += pts;
    cat.findings.push({ ...finding, title: rule.title, points: round1(pts) });
  }

  const total = categories.reduce((s, c) => s + c.penalty, 0);
  let score = Math.min(100, Math.max(1, Math.round(100 - total)));

  // Severity gates: critical security problems cap the score however tidy the rest is.
  const sec = categories.find((c) => c.id === 'security').findings;
  const criticals = sec.filter((f) => f.severity === 'critical').length;
  const serious = sec.filter((f) => f.severity === 'critical' || (f.severity === 'high' && EXPLOITABLE.has(f.ruleId))).length;
  let gate = null;
  for (const g of GATES) {
    const hit = g.serious !== undefined ? serious >= g.serious : criticals >= g.criticals;
    if (!hit) continue;
    if (score > g.max) {
      score = g.max;
      gate = { max: g.max, serious, reason: `Capped at ${g.max} because of ${serious} serious security issue${serious === 1 ? '' : 's'}.` };
    }
    break;
  }
  for (const c of categories) {
    c.penalty = round1(c.penalty);
    c.findings.sort((a, b) => b.points - a.points || (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  }
  return { score, ...labelFor(score), gate, rawScore: Math.max(1, Math.round(100 - total)), sizeFactor: round1(factor), categories };
}
