// Runs every check over an unpacked repository and scores it. Read-only: no repository code runs.
import { findSecurityIssues } from './security/index.js';
import { findPatternIssues } from './security/patterns.js';
import { linkSqlToRequests } from './security/sqlLinks.js';
import { findKeysInText, KEY_FORMATS, entropy } from './security/secrets.js';
import { languageOf, isOwnSource, isTestFile, isNonProduction, EXAMPLE, looksGenerated, VENDORED, LOCKFILE, MINIFIED } from './source.js';
const QUOTED = /(['"`])((?:\\.|(?!\1).){4,})\1/g;

/**
 * The engine also flags strings assigned to secret-looking names. On real code most of those are
 * fake test values, so they are split by confidence:
 *   confirmed: the line matches a real key format -> full penalty, even in tests
 *   possible:  only the name looks secret -> medium, dropped in non-production code or when the
 *              value is short or low-entropy (e.g. 'foobar', 'changeme123')
 * @returns {object|null} the adjusted finding, or null to drop it
 */
const PLACEHOLDER_TEXT = /<[^>]+>|\$\{|\{\{|%s|x{4,}|\*{3,}|your[-_]|example|changeme|replace[-_]?me/i;
const URI_CREDS = /:\/\/([^\s:/@]*):([^\s@/]+)@/;
const FAKE_PASSWORD = /^(?:pass(?:word)?|pwd|secret|example|test|changeme|admin|root|user(?:name)?|db_?pass(?:word)?)$/i;

const URI_SHAPES = new Set(['MONGODB_URI', 'DATABASE_URL', 'REDIS_URL']);
// localhost, loopback, or a bare Docker service name like "db" or "mongo"
const LOCAL_HOST = /@(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|[a-z][\w-]*)(?=[:/?\s'"`]|$)/i;
const DOC_FILE = /\.(?:md|mdx|rst|txt|adoc)$/i;

// Test values typed by hand: "1234567890abcdef", "ABCDEFGHIJ", "mock", or too short to be a real key.
const KEY_PREFIX = /^(?:(?:sk|rk)_(?:live|test)_|sk-(?:proj-|ant-)?|gh[pousr]_|xox[abprs]-|AIza|AKIA|ASIA)/;
const MIN_KEY_BODY = { STRIPE_SECRET_KEY: 24, OPENAI_API_KEY: 32 };
const FAKE_WORD = /fake|mock|dummy|sample|qwerty/i;

/** True for 4+ ascending characters in a row ("1234", "abcd") or one character 4+ times ("0000"). */
function hasSequence(s) {
  let up = 1;
  let same = 1;
  for (let i = 1; i < s.length; i++) {
    const d = s.charCodeAt(i) - s.charCodeAt(i - 1);
    up = d === 1 ? up + 1 : 1;
    same = d === 0 ? same + 1 : 1;
    if (up >= 4 || same >= 4) return true;
  }
  return false;
}

/**
 * True when a private-key header has real key data after it: on the same line (a string with \n
 * escapes) or on the next few lines (a PEM block). A lone "-----BEGIN ... PRIVATE KEY-----", as in a
 * secret scanner's own tests or docs, is not a key.
 */
function hasKeyBody(lineText, nextLines) {
  const text = `${lineText}\n${nextLines}`;
  const start = text.search(/-----BEGIN[^-]*PRIVATE KEY-----/);
  if (start < 0) return false;
  const after = text.slice(start).replace(/^-----BEGIN[^-]*PRIVATE KEY-----/, '');
  const body = after.split(/-----END/)[0].slice(0, 4000).replace(/\\[nr]|["'`+,;\s]/g, '');
  return /[A-Za-z0-9+/=]{40,}/.test(body);
}

/** Used only for tests, samples, fixtures and docs: a real-looking key found there still counts. */
function looksFakeKey(lineText, match, shape) {
  if (shape.kind === 'PRIVATE_KEY') {
    const body = lineText.match(/-----BEGIN[^-]*-----([\s\S]*?)-----END/)?.[1];
    return body !== undefined && body.length < 100;
  }
  if (URI_SHAPES.has(shape.kind)) return false;
  const body = match.replace(KEY_PREFIX, '');
  return FAKE_WORD.test(body) || hasSequence(body.toLowerCase()) || body.length < (MIN_KEY_BODY[shape.kind] ?? 0);
}

/**
 * True when the key-shaped text on this line is not a real leak: a documentation placeholder,
 * or a password for a database on the developer's own machine, which protects nothing.
 * In docs, samples and tests, database URLs never count; only real API key formats do.
 */
export function isPlaceholderSecret(lineText, file = '', nextLines = null) {
  const shape = KEY_FORMATS.find((s) => s.re.test(lineText));
  if (!shape) return false;
  if (shape.kind === 'PRIVATE_KEY' && nextLines !== null && !hasKeyBody(lineText, nextLines)) return true;
  // Tests sign and verify with keys made for the test (certificates for a fake server, JWT tests).
  if (shape.kind === 'PRIVATE_KEY' && isNonProduction(file)) return true;
  // An access key id in a URL (a presigned S3 link, an Amazon product link) is public by design:
  // without its secret half it opens nothing.
  if (shape.kind === 'AWS_ACCESS_KEY_ID' && /[?&][\w-]+=(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(lineText)) return true;
  const match = lineText.match(new RegExp(`${shape.re.source}[^\\s'"\`]*`))?.[0] ?? '';
  if (PLACEHOLDER_TEXT.test(match)) return true;
  if ((isNonProduction(file) || DOC_FILE.test(file)) && looksFakeKey(lineText, match, shape)) return true;
  if (!URI_SHAPES.has(shape.kind)) return false;
  if (DOC_FILE.test(file) || isNonProduction(file) || LOCAL_HOST.test(match)) return true;
  const creds = URI_CREDS.exec(match);
  // mysql://shiori:shiori@db: a password equal to the user name is a compose-file default.
  // redis://:{REDIS_PASSWORD}@host, ${DB_PASS}, %(password)s, %s: filled in from settings, not written here.
  const filledIn = (text) => /^(?:\$?\{[^}]*\}?|%(?:\([^)]*\))?s|\$\w+|<[^>]*>?)$/.test(text);
  return Boolean(creds && (FAKE_PASSWORD.test(creds[2]) || creds[2] === creds[1] || filledIn(creds[2])));
}

/**
 * Google Maps and Firebase keys ship to every browser by design: they are protected by restricting
 * them, not by hiding them. Other Google keys (Gemini, Cloud) are real secrets and keep full weight.
 */
function browserKey(finding, lineText, nextLines) {
  if (!/\bAIza[\w-]{35}/.test(lineText) || !/maps?\b|maps?_|firebase|places|recaptcha|youtube|authDomain/i.test(`${lineText}\n${nextLines}`)) return finding;
  return { ...finding, ruleId: 'secret-possible', severity: 'medium', message: 'A Google Maps or Firebase key is in the code. These are public by design, but make sure it is restricted to your site and the APIs it needs.' };
}

function classifySecret(finding, lineText, nextLines) {
  if (KEY_FORMATS.some((s) => s.re.test(lineText))) {
    if (isPlaceholderSecret(lineText, finding.file, nextLines)) return null;
    return browserKey(finding, lineText, nextLines);
  }
  if (isNonProduction(finding.file)) return null;
  const values = [...lineText.matchAll(QUOTED)].map((m) => m[2]);
  const best = values.sort((a, b) => entropy(b) - entropy(a))[0] ?? '';
  if (best.length < 12 || entropy(best) < 3.2) return null;
  // A bcrypt or Argon2 hash is what a password becomes, not a password.
  if (/^\$(?:2[abxy]?|argon2\w*|scrypt|pbkdf2[\w-]*)\$/.test(best)) return null;
  // 'test-release-credential', 'dummy-password-123': values that say they are not real.
  if (/(?:^|[-_.\s])(?:test|fake|dummy|mock|sample|example|placeholder|changeme)(?:$|[-_.\s\d])/i.test(best)) return null;
  // A regex pattern ('[A-Za-z0-9._~+/-]+=*') describes what a token looks like; it is not one.
  if (/^\^?\[[^\]]+\][+*?{]|\\[dws]|\(\?[:=!]/.test(best)) return null;
  // '/api/users/forgot-password' is a path, 'label.change-password' a translation key, and
  // 'password-with-at-least-32-characters' says what belongs there.
  if (/^\//.test(best) || /^[a-z][\w-]*(?:\.[a-z][\w-]*)+$/i.test(best)) return null;
  if (/(?:^|[-_ ])(?:with|least|characters|must|your)(?:$|[-_ ])/i.test(best)) return null;
  // 'ME_CONFIG_BASICAUTH_PASSWORD' is the name of the environment variable that holds the secret.
  if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(best) && /[A-Z]{3}/.test(best)) return null;
  return { ...finding, ruleId: 'secret-possible', severity: 'medium', message: 'A secret-looking value is written directly in the code. If it is real, move it to an environment variable and rotate it.' };
}
import { checkHygiene } from './hygiene.js';
import { checkQuality } from './quality.js';
import { findDuplication } from './duplication.js';
import { scoreFindings, duplicationPoints } from './rubric.js';

const TEXT_CONFIG = /\.(?:env(?:\.[\w-]+)?|ya?ml|toml|ini|cfg|conf|properties|json|xml|sh|ps1|txt|md)$|(?:^|\/)(?:\.env[\w.-]*|Dockerfile|docker-compose[\w.-]*)$/i;

/** The JS/TS security review, adjusted for where each finding is. */
function securityFindings(sources) {
  const byPath = new Map(sources.map((s) => [s.path, s.content]));
  return findSecurityIssues(sources).flatMap((raw) => {
    // Tests and examples contain fake routes and queries; only leaked secrets there still matter.
    if (isNonProduction(raw.file) && raw.ruleId !== 'secret-hardcoded') return [];
    // Unguarded GET routes are often public on purpose, so they cost a single point.
    if (raw.ruleId === 'route-no-auth' && raw.severity === 'low') return [{ ...raw, points: 1 }];
    if (raw.ruleId !== 'secret-hardcoded') return [raw];
    const lines = (byPath.get(raw.file) ?? '').split(/\r?\n/);
    const finding = classifySecret(raw, lines[raw.line - 1] ?? '', lines.slice(raw.line, raw.line + 3).join('\n'));
    return finding ? [finding] : [];
  });
}

/** Secrets in config files and in languages the JS engine does not read. */
function textSecretFindings(files) {
  const out = [];
  for (const f of files) {
    if (VENDORED.test(f.path) || LOCKFILE.test(f.path) || MINIFIED.test(f.path)) continue;
    const lang = languageOf(f.path);
    const jsLike = lang === 'JavaScript' || lang === 'TypeScript';
    if (jsLike) continue; // covered by the JS/TS review
    if (!lang && !TEXT_CONFIG.test(f.path)) continue;
    const lines = f.content.split(/\r?\n/);
    for (const raw of findKeysInText(f.path, f.content)) {
      const next = lines.slice(raw.line, raw.line + 3).join('\n');
      if (isPlaceholderSecret(lines[raw.line - 1] ?? '', f.path, next)) continue;
      out.push(browserKey({ ruleId: raw.ruleId, category: 'security', severity: raw.severity, file: f.path, line: raw.line, message: raw.message, snippet: raw.snippet }, lines[raw.line - 1] ?? '', next));
    }
  }
  return out;
}

function languageStats(sources) {
  const lines = {};
  for (const s of sources) {
    const lang = languageOf(s.path);
    lines[lang] = (lines[lang] ?? 0) + s.content.split('\n').length;
  }
  const total = Object.values(lines).reduce((a, b) => a + b, 0);
  return Object.entries(lines)
    .sort((a, b) => b[1] - a[1])
    .map(([name, n]) => ({ name, lines: n, share: total ? Math.round((n / total) * 1000) / 10 : 0 }));
}

// How deep the security review goes per language (security/index.js): JavaScript and TypeScript
// get every check, Python and Go the injection checks (and routes for Python), the rest only the
// leaked-secret check. Markup and styles hold no logic to review, so they are left out.
const SECURITY_DEPTH = { JavaScript: 'full', TypeScript: 'full', Python: 'partial', Go: 'partial' };
const NOT_LOGIC = new Set(['HTML', 'CSS']);
const COVERAGE_NOTE_SHARE = 25;

/**
 * The share of the code the security review covers fully, partly, or only for leaked secrets,
 * with a note when the secrets-only share is large enough to make the security score too kind.
 * @param {{name:string, lines:number}[]} languages
 */
export function securityCoverage(languages) {
  const counted = languages.filter((l) => !NOT_LOGIC.has(l.name));
  const total = counted.reduce((n, l) => n + l.lines, 0);
  const depthOf = (l) => SECURITY_DEPTH[l.name] ?? 'secrets';
  const share = (depth) => (total ? Math.round((counted.filter((l) => depthOf(l) === depth).reduce((n, l) => n + l.lines, 0) / total) * 1000) / 10 : 0);
  const secretsOnly = share('secrets');
  const names = counted.filter((l) => depthOf(l) === 'secrets').slice(0, 3).map((l) => l.name);
  return {
    full: share('full'),
    partial: share('partial'),
    secretsOnly,
    note:
      secretsOnly >= COVERAGE_NOTE_SHARE
        ? `The security checks for ${names.join(', ')} (${secretsOnly}% of the code) only look for leaked secrets, so the security part of this score may be too generous.`
        : null,
  };
}

/**
 * @param {{files:{path,content}[], entries:{path,size,binary,read}[]}} repo
 * @param {{dependencies?:{findings:object[], checked:number, limited:string|null}}} [options]
 *   dependencies: the result of auditDependencies(). When OSV could not be reached the report
 *   says dependencies were not checked.
 */
export function reviewRepo({ files, entries }, { dependencies } = {}) {
  const sources = files.filter((f) => isOwnSource(f.path) && !looksGenerated(f.content, f.path));
  // Example and demo code is reviewed for secrets only; it does not count toward size or quality.
  const production = sources.filter((s) => !EXAMPLE.test(s.path));
  const sourceLines = production.reduce((n, s) => n + s.content.split('\n').length, 0);

  const checked = Boolean(dependencies && !dependencies.limited);
  const findings = [...securityFindings(sources), ...textSecretFindings(files), ...findPatternIssues(files), ...checkHygiene(entries, files)];
  linkSqlToRequests(findings, sources, files);
  if (checked) findings.push(...dependencies.findings);
  for (const s of production) {
    // Two checks can flag the same line for the same rule (a data-flow check and a pattern); the
    // first, from the security review, is the more specific one.
    for (const q of checkQuality(s.path, s.content, languageOf(s.path))) {
      if (!findings.some((f) => f.ruleId === q.ruleId && f.file === q.file && f.line === q.line)) findings.push(q);
    }
  }

  const dup = findDuplication(production);
  const dupPts = duplicationPoints(dup.ratio);
  if (dupPts > 0) {
    const top = dup.blocks[0];
    findings.push({
      ruleId: 'duplication',
      category: 'maintainability',
      severity: dupPts >= 9 ? 'medium' : 'low',
      file: top?.b.file ?? '(repository)',
      line: top?.b.line ?? 1,
      points: dupPts,
      message: `${(dup.ratio * 100).toFixed(1)}% of meaningful lines are copy-pasted.${top ? ` Largest block: ${top.lines}+ lines in ${top.a.file}:${top.a.line} and ${top.b.file}:${top.b.line}.` : ''}`,
    });
  }

  const result = scoreFindings(findings, { sourceLines });
  const languages = languageStats(production);
  return {
    ...result,
    // A handful of lines cannot show much slop either way, so the score says little.
    lowConfidence: sourceLines < 300 ? `Only ${sourceLines} lines of source code were found, so this score is not very meaningful.` : null,
    stats: {
      files: entries.length,
      sourceFiles: production.length,
      sourceLines,
      testFiles: production.filter((s) => isTestFile(s.path)).length,
      languages,
      securityCoverage: securityCoverage(languages),
      duplication: { ratio: Math.round(dup.ratio * 1000) / 10, blocks: dup.blocks.slice(0, 10) },
      dependencies: {
        source: checked ? 'osv' : 'none',
        checked: dependencies?.checked ?? 0,
        note: dependencies?.limited ? `${dependencies.limited} Dependencies were not checked for known vulnerabilities this time.` : null,
      },
    },
  };
}
