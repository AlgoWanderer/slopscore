// Line-level security checks that need no data flow, so they run on every language and on
// templates: weak password hashing, template escaping turned off or bypassed, readable session
// cookies, JWTs decoded without checking the signature, signing keys written into the code, XML
// parsers that load external entities (Python) and regexes that can hang on crafted input (ReDoS).
// Each pattern is narrow on purpose: it has to name the risky thing outright.
import { languageOf, VENDORED, MINIFIED, isNonProduction } from '../source.js';
import { statements } from './statements.js';
import { findPlaintextPasswords } from './passwords.js';

const TEMPLATE = /\.(?:ejs|html?|jinja2?|j2|njk|hbs|handlebars|mustache|twig|liquid)$|\.blade\.php$/i;
const C_LIKE = new Set(['JavaScript', 'TypeScript', 'Go', 'Java', 'Kotlin', 'C#', 'PHP', 'Rust', 'Swift', 'Dart', 'C/C++']);

// md5/sha1 over a password: hashlib.md5(password), createHash('md5').update(pwd), Md5Sum(r.FormValue("password")).
const WEAK_HASH = /\b(?:hashlib\.)?(?:md5|sha1)\s*\(|createHash\(\s*['"`](?:md5|sha1)['"`]|\b(?:md5|sha1)\.(?:New|Sum)\s*\(|\b\w*(?:Md5|MD5|Sha1|SHA1)\w*\s*\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"/;
const PASSWORD = /pass(?:word|wd)|\bpwd\b|\bpass\b/i;
// Checking a password against a breach list (k-anonymity) is a legitimate use of sha1.
const NOT_STORAGE = /pwned|hibp|breach|gravatar|etag|checksum/i;
// Plain-text bodies and subject lines of emails: no browser renders them, so raw output is right.
// Django's registration/password_reset_email.html is sent as plain text too.
const PLAIN_TEXT_TEMPLATE = /(?:^|[/_.-])(?:text|txt|subject|plain)(?:[/_.-][^/]*)?\.\w+$|(?:^|\/)registration\/[\w-]*_email\.html$/i;
const AUTOESCAPE_OFF =/\bautoescape\s*[=:]\s*(?:False|false)\b|\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}/;
// Template output that skips escaping: EJS <%- x %>, Jinja/Django {{ x|safe }}, Handlebars {{{ x }}}, Blade {!! x !!}.
const RAW_OUTPUT = [/<%-\s*([^%]+?)\s*-?%>/g, /\{\{\s*([^}]*?)\|\s*safe\b[^}]*\}\}/g, /\{\{\{\s*([^}>][^}]*?)\s*\}\}\}/g, /\{!!\s*(.+?)\s*!!\}/g];
// Layout slots and partials hold the app's own HTML, not user input.
const TRUSTED_OUTPUT = /^(?:include\b|body$|content$|script$|style$|block\b|defineContent|partial\b|>)/;
const USER_TEXT = /query|search|term|input|comment|message|\bq\b|param|user(?:name)?\b|\bname\b/i;
const COOKIE_READABLE = /\bhttp[Oo]nly\s*[:=]\s*false\b|\bHttpOnly\s*:\s*false\b|\bhttponly\s*=\s*False\b|\bSESSION_COOKIE_HTTPONLY\s*=\s*False\b/;
const JWT_UNVERIFIED = /\bjwt\.decode\([^)]*\bverify\s*=\s*False|['"]verify_signature['"]\s*:\s*False|\balgorithms\s*[:=]\s*\[\s*['"]none['"]/i;
const PY_XXE = /setFeature\(\s*(?:feature_external_ges|feature_external_pes)\s*,\s*True|\bresolve_entities\s*=\s*True|\bload_dtd\s*=\s*True/;
// Keys that sign sessions or tokens. Whoever reads the code can forge a logged-in session with them.
const PY_SIGNING_KEY = /^\s*(?:[\w.]*\bsecret_key|(?:[\w.]*\.)?config\[\s*['"](\w*SECRET\w*)['"]\s*\]|(?:SECRET_KEY|JWT_SECRET(?:_KEY)?|SESSION_SECRET)\w*)\s*(?::\s*[\w[\]]+\s*)?=\s*(['"])([^'"]+)\2\s*(?:#.*)?$/;
// A key read from the environment with a value to fall back on: anyone who deploys without setting
// the variable signs sessions with the key in the code. Shown as a lead (low), not charged.
const KEY_FALLBACK = [
  /\b\w*(?:secret|Secret|SECRET)\w*['"]?\s*[:=]\s*process\.env\.\w+\s*(?:\|\||\?\?)\s*(['"`])([^'"`$]+)\1/,
  /\b\w*SECRET\w*['"\]]*\s*(?::\s*\w+\s*)?=\s*os\.(?:environ\.get|getenv)\(\s*['"]\w+['"]\s*,\s*(['"])([^'"]+)\1/,
];
const JS_SIGNING_KEY = [/\bsecret\s*:\s*(['"`])([^'"`$]+)\1/, /\bcookieParser\(\s*(['"`])([^'"`$]+)\1/, /\bjwt\.sign\([^,]+,\s*(['"`])([^'"`$]+)\1/];
const JS_SESSION_USE = /express-session|cookie-session|cookieSession\(|\bsession\(\s*\{|jsonwebtoken/;
// Values that announce they must be replaced are a setup step, not a key in use.
// "AAAAAAAAAAAAAAAAAAAA" (one character repeated) is a stand-in too, typically in a test config.
const ANNOUNCED_PLACEHOLDER = /^(?:change|replace|your[-_ ]|<|xxx|todo|set[-_ ]?me|\*+$|(.)\1{7,}$)/i;
// A repeated group made only of character classes, at least one of them repeated, so a string can
// be split between the repeats in exponentially many ways: ([0-9]+)+, (\w+\s?)*, ([-.\w]*[a-z])*.
// A fixed separator inside the group, as in (?:-[a-z0-9]+)* or (\s*,\s*)+, leaves one way and is safe.
const CLASS = String.raw`(?:\[(?:\\.|[^\]\\])*\]|\\[wWdDsS]|\.)`;
const QUANT = String.raw`(?:[+*?]|\{\d*,?\d*\})\??`;
const BODY = String.raw`(?:${CLASS}(?:${QUANT})?)*${CLASS}[+*]\??(?:${CLASS}(?:${QUANT})?)*|\w[+*]`;
const NESTED_QUANTIFIER = new RegExp(String.raw`\((?:\?:)?(?:${BODY})\)(?:[+*]|\{\d*,\d*\})`);
const PY_REGEX = /\bre\.(?:compile|search|match|fullmatch|findall|finditer|sub|subn|split)\(\s*'((?:[^'\\]|\\.)*)'/;
// Flask's debugger lets anyone who can reach an error page run Python on the server.
const FLASK_DEBUG = /\.run\([^)]*\bdebug\s*=\s*True\b/;
const REGEX_LITERAL = /(?:^|[=(,:!&|?{};]|return)\s*\/((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+)\/[dgimsuy]*/g;

const make = (ruleId, severity, file, line, text, message) => ({ ruleId, category: 'security', severity, file, line, snippet: text.trim().slice(0, 300), message });

/**
 * Python as one line per statement, at the statement's first line, with comments, docstrings and
 * other bare strings dropped: examples in a docstring are not code.
 */
function pythonLines(content) {
  const lines = new Array(content.split(/\r?\n/).length).fill('');
  for (const s of statements(content, 'python')) {
    if (/^\s*\$[SF]\d+\s*$/.test(s.code)) continue;
    // Multi-line strings are flattened, or every later line number would shift.
    lines[s.line - 1] = s.code.replace(/\$[SF](\d+)/g, (_, i) => `'${(s.strings[Number(i)]?.text ?? '').replace(/\s*\n\s*/g, ' ')}'`);
  }
  return lines;
}

/** Blanks comments while keeping line numbers, so commented-out code is never reported. */
function withoutComments(content, lang) {
  if (lang === 'Python') return pythonLines(content).join('\n');
  if (!C_LIKE.has(lang)) return content;
  // A block comment only starts at the beginning of a line, so "src/**/*.js" in a string is safe.
  return content.replace(/^[ \t]*\/\*[\s\S]*?\*\//gm, (m) => m.replace(/[^\n]/g, '')).replace(/(^|\s)\/\/.*$/gm, '$1');
}

/** `raw` is the line with its comments, which may say why the hash is there ("HIBP range query"). */
function weakHash(line, raw) {
  const m = WEAK_HASH.exec(line);
  return Boolean(m && PASSWORD.test(line.slice(m.index)) && !NOT_STORAGE.test(raw));
}

function signingKey(line, lang, content) {
  const hits = lang === 'Python' ? [PY_SIGNING_KEY.exec(line)?.[3]] : JS_SESSION_USE.test(content) ? JS_SIGNING_KEY.map((re) => re.exec(line)?.[2]) : [];
  return hits.find((v) => v && v.trim().length > 0 && !ANNOUNCED_PLACEHOLDER.test(v.trim())) ?? null;
}

function codeFindings(file, lang, lines, content) {
  const out = [];
  const raw = content.split(/\r?\n/);
  const jsLike = lang === 'JavaScript' || lang === 'TypeScript';
  lines.forEach((text, i) => {
    const line = i + 1;
    if (!text.trim()) return;
    if (weakHash(text, raw[i] ?? text)) out.push(make('weak-password-hash', 'high', file, line, text, 'A password is hashed with MD5 or SHA-1. These are fast, unsalted hashes, so a leaked database gives the passwords away; use bcrypt, scrypt or Argon2.'));
    // Templates for file names, prompts or plain text are not HTML; escaping them would be wrong.
    const textTemplate = lang === 'Python' && /\b(?:Environment|Template)\(/.test(text) && !/html/i.test(content);
    if (AUTOESCAPE_OFF.test(text)) out.push(make('xss', textTemplate ? 'low' : 'medium', file, line, text, 'Template auto-escaping is turned off, so any user text a template shows can carry a script (XSS). Leave autoescape on and mark only trusted HTML as safe.'));
    if (COOKIE_READABLE.test(text)) out.push(make('insecure-cookie', 'medium', file, line, text, 'A cookie is set with httpOnly turned off, so any script on the page (including injected ones) can read and steal it.'));
    if (lang === 'Python' && JWT_UNVERIFIED.test(text)) out.push(make('jwt-unverified', 'high', file, line, text, 'A JWT is decoded without checking its signature, so anyone can write their own token and be trusted. Verify it with the key and a fixed algorithm.'));
    if (jsLike && /algorithms\s*:\s*\[\s*['"]none['"]/i.test(text)) out.push(make('jwt-unverified', 'high', file, line, text, 'JWTs with the "none" algorithm are accepted, so tokens need no signature at all.'));
    if (lang === 'Python' && PY_XXE.test(text)) out.push(make('xxe', 'high', file, line, text, 'The XML parser is told to load external entities, so a crafted document can read files from the server. Use defusedxml.'));
    if (lang === 'Python' || jsLike) {
      const key = signingKey(text, lang, content);
      if (key) out.push(make('signing-key-hardcoded', 'high', file, line, text, 'The key that signs sessions or tokens is written in the code. Anyone who reads it can forge a logged-in session; load it from the environment.'));
      const fallback = KEY_FALLBACK.map((re) => re.exec(text)?.[2]).find((v) => v && !ANNOUNCED_PLACEHOLDER.test(v.trim()));
      if (!key && fallback) out.push(make('signing-key-hardcoded', 'low', file, line, text, 'A secret is read from the environment but falls back to a value in the code. A deployment that forgets to set it signs with a key everyone can read; fail at startup instead.'));
    }
    if (lang === 'Python' && FLASK_DEBUG.test(text)) out.push(make('debug-mode', 'medium', file, line, text, 'The app runs with debug=True. Flask\'s debugger lets anyone who can trigger an error run Python on the server; turn it off outside your own machine.'));
    const patterns = jsLike ? [...text.matchAll(REGEX_LITERAL)].map((m) => m[1]) : lang === 'Python' ? [PY_REGEX.exec(text)?.[1]].filter(Boolean) : [];
    if (patterns.some((p) => NESTED_QUANTIFIER.test(p))) out.push(make('redos', 'low', file, line, text, 'This regex repeats a group that itself repeats, so a crafted string can make it run for minutes and block the server (ReDoS).'));
  });
  return out;
}

function templateFindings(file, lines) {
  const out = [];
  lines.forEach((text, i) => {
    if (AUTOESCAPE_OFF.test(text)) out.push(make('xss', 'medium', file, i + 1, text, 'Auto-escaping is switched off in this template, so user text in it can carry a script (XSS).'));
    for (const re of RAW_OUTPUT) {
      const m = [...text.matchAll(re)].find((x) => !TRUSTED_OUTPUT.test(x[1].trim()));
      if (!m) continue;
      const severity = USER_TEXT.test(m[1]) ? 'medium' : 'low';
      out.push(make('xss', severity, file, i + 1, text, `"${m[1].trim().slice(0, 60)}" is written into the page without escaping. If it can hold user text, it can carry a script (XSS).`));
      break;
    }
  });
  return out;
}

/**
 * @param {{path:string, content:string}[]} files every file of the repository
 * @returns {object[]} findings, outside tests, examples and vendored code
 */
export function findPatternIssues(files) {
  const out = [];
  for (const { path, content } of files) {
    if (VENDORED.test(path) || MINIFIED.test(path) || isNonProduction(path)) continue;
    const lang = languageOf(path);
    if (TEMPLATE.test(path) && !PLAIN_TEXT_TEMPLATE.test(path)) out.push(...templateFindings(path, content.split(/\r?\n/)));
    if (lang && lang !== 'HTML' && lang !== 'CSS') out.push(...codeFindings(path, lang, withoutComments(content, lang).split(/\r?\n/), content));
  }
  return [...out, ...findPlaintextPasswords(files)];
}
