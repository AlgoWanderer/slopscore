// Hard-coded secrets: values in well-known key formats, and string literals stored under
// secret-sounding names. review.js later decides how sure each one is (real format, fake test
// value, placeholder) and what it costs.
import { walk, keyName, memberPath, calleeName, stringValue } from '../ast.js';

const keyMessage = (what) => `Hard-coded ${what}. Anyone who can read the code can use it; move it to an environment variable and rotate it.`;
const uriMessage = 'Connection string with a password in it. Move it to an environment variable and change the password.';

/** Formats real credentials are issued in. `kind` names the environment variable it belongs in. */
export const KEY_FORMATS = Object.freeze([
  { kind: 'AWS_ACCESS_KEY_ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, message: keyMessage('AWS access key') },
  // Test-mode keys (sk_test_) cannot move money and appear in Stripe's own docs; only live keys count.
  { kind: 'STRIPE_SECRET_KEY', re: /\b[rs]k_live_[0-9A-Za-z]{10,}/, message: keyMessage('Stripe key') },
  { kind: 'ANTHROPIC_API_KEY', re: /\bsk-ant-[\w-]{20,}/, message: keyMessage('Anthropic API key') },
  { kind: 'OPENAI_API_KEY', re: /\bsk-(?:proj-)?[\w-]{20,}/, message: keyMessage('OpenAI API key') },
  { kind: 'GITHUB_TOKEN', re: /\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_\w{40,})/, message: keyMessage('GitHub token') },
  { kind: 'SLACK_TOKEN', re: /\bxox[abprs]-[0-9A-Za-z-]{10,}/, message: keyMessage('Slack token') },
  { kind: 'GOOGLE_API_KEY', re: /\bAIza[\w-]{35}/, message: keyMessage('Google API key') },
  { kind: 'SENDGRID_API_KEY', re: /\bSG\.[\w-]{16,}\.[\w-]{16,}/, message: keyMessage('SendGrid API key') },
  { kind: 'PRIVATE_KEY', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/, message: keyMessage('private key') },
  { kind: 'MONGODB_URI', re: /\bmongodb(?:\+srv)?:\/\/[^\s:/@]+:[^\s@/]+@/, message: uriMessage },
  { kind: 'DATABASE_URL', re: /\b(?:postgres(?:ql)?|mysql|mariadb|mssql):\/\/[^\s:/@]+:[^\s@/]+@/, message: uriMessage },
  { kind: 'REDIS_URL', re: /\b(?:rediss?|amqps?):\/\/[^\s:/@]*:[^\s@/]+@/, message: uriMessage },
]);

export const findKeyFormat = (text) => KEY_FORMATS.find((f) => f.re.test(text)) ?? null;

/** Shannon entropy in bits per character: random keys score high, words and repeats low. */
export function entropy(text) {
  const counts = new Map();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / text.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** Hides a secret in a snippet, keeping a short prefix so people can recognise it. */
export function redact(text, secret) {
  if (!secret || secret.length < 4) return text;
  const keep = Math.min(6, Math.floor(secret.length / 4));
  return text.split(secret).join(`${secret.slice(0, keep)}…[redacted]`);
}

const finding = (file, line, message, snippet) => ({ ruleId: 'secret-hardcoded', category: 'security', severity: 'critical', file, line, message, snippet: snippet.trim().slice(0, 300) });

/** Key formats in any text file, one finding per line. Used for config files and unparsable code. */
export function findKeysInText(file, text) {
  const out = [];
  text.split(/\r?\n/).forEach((lineText, i) => {
    const format = findKeyFormat(lineText);
    if (!format) return;
    const value = lineText.match(new RegExp(`${format.re.source}[^\\s'"\`]*`))?.[0];
    out.push(finding(file, i + 1, format.message, redact(lineText, value)));
  });
  return out;
}

const STRONG_NAME = /secret|passw(?:or)?d|passwd|pwd|private[-_]?key/i;
const WEAK_NAME = /api[-_]?key|apikey|access[-_]?key|auth[-_]?key|token|credential/i;
const NOT_A_SECRET_NAME = /public|publishable|placeholder|label|field|header|name$|path|url$|type|length|prefix|suffix|expir|ttl|timeout|event|cookie[-_]?name|storage|regex|pattern|hint|message|error|policy|confirm|identifier/i;
const PLACEHOLDER_VALUE = /^(?:x+|\*+|\.+|-+|null|undefined|none|true|false|redacted|todo|tbd)$|change[-_ ]?me|your[-_ ]|example|placeholder|dummy|<[^>]*>|\$\{|^process\.env/i;

/** Whether a string stored under `name` looks like a real secret value. */
function secretUnderName(name, value) {
  // A key like 'POST /api/me/password' names a route, not a setting.
  if (!name || NOT_A_SECRET_NAME.test(name) || /[\s/]/.test(name)) return false;
  if (/\s/.test(value) || value.length < 6 || PLACEHOLDER_VALUE.test(value) || /^\w+:\/\//.test(value)) return false;
  if (STRONG_NAME.test(name)) return true;
  return WEAK_NAME.test(name) && value.length >= 16 && entropy(value) >= 3.5;
}

// name = "...", name: str = "...", name := "...", Name: "..." (Go struct field), "name": "..."
// (dict entry) and name="..." (keyword argument), on statement code where strings are $S0, $S1...
const NAMED_STRING = /(?:^|[\s,({])(?:([A-Za-z_]\w*)(?:\s*:\s*[\w[\]., |]+?(?=\s*=))?|\$S(\d+))\s*(?::=|=|:)\s*\$S(\d+)\s*(?=$|[,)}\s;])/g;
// Session-signing keys are reported by patterns.js (signing-key-hardcoded), with their own advice.
const SIGNING_KEY_NAME = /^(?:\w*\.)?(?:SECRET_KEY|secret_key|JWT_SECRET\w*|SESSION_SECRET\w*)$/;

/**
 * Strings stored under secret-sounding names in Python and Go, read from statements
 * (statements.js). review.js decides, as for JavaScript, how sure each one is.
 * @param {{line:number, code:string, strings:{text:string}[]}[]} stmts
 */
export function findNamedSecrets(file, stmts, lines) {
  const out = [];
  for (const s of stmts) {
    for (const m of s.code.matchAll(NAMED_STRING)) {
      const name = m[1] ?? s.strings[Number(m[2])]?.text;
      const value = s.strings[Number(m[3])]?.text ?? '';
      if (!name || SIGNING_KEY_NAME.test(name) || findKeyFormat(value) || !secretUnderName(name, value)) continue;
      out.push(finding(file, s.line, `"${name}" is set to a hard-coded secret. Move it to an environment variable.`, redact(lines[s.line - 1] ?? '', value)));
      break;
    }
  }
  return out;
}

/** The name a string literal is stored under, from the node just above it. */
function storedUnder(literal, parent) {
  switch (parent?.type) {
    case 'VariableDeclarator':
      return parent.init === literal ? keyName(parent.id) : null;
    case 'Property':
      return parent.value === literal ? keyName(parent.key, parent.computed) : null;
    case 'AssignmentExpression':
      return parent.right === literal ? (memberPath(parent.left)?.at(-1) ?? null) : null;
    case 'AssignmentPattern':
      return parent.right === literal ? keyName(parent.left) : null;
    case 'LogicalExpression': {
      // `process.env.JWT_SECRET || 'fallback'`: the fallback is the secret.
      const env = memberPath(parent.left);
      if (parent.right === literal && env?.[0] === 'process' && env[1] === 'env') return env[2] ?? null;
      return null;
    }
    case 'CallExpression': {
      const callee = calleeName(parent) ?? '';
      if (/(?:^|\.)(?:sign|verify)$/.test(callee) && /jwt|jsonwebtoken|jose/i.test(callee) && parent.arguments[1] === literal) return 'jwtSecret';
      return null;
    }
    default:
      return null;
  }
}

/** Secrets in a parsed JavaScript or TypeScript file. */
export function findSecrets(file, parsed, lines) {
  const out = [];
  const seen = new Set();
  const report = (node, message, value) => {
    const line = node.loc?.start.line ?? 1;
    if (seen.has(line)) return;
    seen.add(line);
    out.push(finding(file, line, message, redact(lines[line - 1] ?? '', value)));
  };
  walk(parsed.ast, (node, ancestors) => {
    if (node.type === 'ImportDeclaration' || node.type === 'ImportExpression') return false;
    const parent = ancestors.at(-1);
    if (node.type === 'TemplateLiteral' && node.expressions.length > 0) {
      const text = node.quasis.map((q) => q.value.cooked ?? '').join('');
      const format = findKeyFormat(text);
      if (format) report(node, format.message, text.match(format.re)?.[0]);
      return;
    }
    const value = stringValue(node);
    if (value === null) return;
    if (parent?.type === 'CallExpression' && calleeName(parent) === 'require') return;
    if (parent?.type === 'Property' && parent.key === node) return;
    const format = findKeyFormat(value);
    if (format) return report(node, format.message, value);
    const name = storedUnder(node, parent);
    if (secretUnderName(name, value)) report(node, `"${name}" is set to a hard-coded secret. Move it to an environment variable.`, value);
  });
  return out;
}
