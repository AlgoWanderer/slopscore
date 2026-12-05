// Request data reaching an outgoing HTTP request (SSRF), a file path, a deep merge, a regex
// or a whole-record write, in JavaScript and TypeScript. Split from injection.js, which calls these
// for every call expression; same request tracking (requests.js).
import { memberPath, keyName, stringValue } from '../ast.js';
import { taintOf, requestPart } from './requests.js';

export const finding = (ruleId, severity, file, node, lines, message) => {
  const line = node.loc?.start.line ?? 1;
  return { ruleId, category: 'security', severity, file, line, message, snippet: (lines[line - 1] ?? '').trim().slice(0, 300) };
};

/** Request data that can carry a MongoDB operator object ({ "$ne": null }): body and query, not URL params. */
export const canCarryObject = (part) => part === 'body' || part === 'query' || part === 'cookies';

// HTTP clients whose first argument is the URL to fetch.
const HTTP_CLIENT = /^(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.(?:get|post|put|patch|delete|head|stream))?|needle(?:\.(?:get|post|put|patch|delete|head|request))?|request(?:\.(?:get|post))?|superagent\.(?:get|post)|https?\.(?:get|request))$/;
// A URL whose scheme and host are fixed text: request data can only reach its path or query.
const FIXED_HOST = /^https?:\/\/[^/$]+\//i;

/** The fixed text a URL expression starts with, following variables to their first value. */
function leadingText(node, inits, depth = 0) {
  if (!node || depth > 3) return '';
  const s = stringValue(node);
  if (s !== null) return s;
  if (node.type === 'TemplateLiteral') return node.quasis[0]?.value.cooked ?? '';
  if (node.type === 'BinaryExpression' && node.operator === '+') return leadingText(node.left, inits, depth + 1);
  if (node.type === 'Identifier' && inits.has(node.name)) return leadingText(inits.get(node.name), inits, depth + 1);
  return '';
}

export function checkSsrf(call, ctx) {
  const name = memberPath(call.callee)?.join('.') ?? '';
  if (!HTTP_CLIENT.test(name)) return null;
  const url = call.arguments[0];
  if (!url || url.type === 'ObjectExpression' || FIXED_HOST.test(leadingText(url, ctx.inits))) return null;
  const part = taintOf(url, ctx.vars);
  if (!part) return null;
  return finding('ssrf', 'high', ctx.file, call, ctx.lines, `The server fetches a URL built from req.${part}. A user can point it at internal services or cloud metadata; allow only known hosts.`);
}

// File system calls that take a path, and Express responses that send a file.
const FS_CALL = /^(?:fs|fsp|fs\.promises|promises|fse)\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|open|openSync)$|^(?:res|response)\.(?:sendFile|download)$/;
const PATH_BUILDERS = /^path\.(?:join|resolve|normalize)$/;

/** Request data in a path, looking inside path.join/resolve and through variables. */
function pathTaint(node, ctx, depth = 0) {
  if (!node || depth > 3) return null;
  if (node.type === 'Identifier' && ctx.inits.has(node.name)) return pathTaint(ctx.inits.get(node.name), ctx, depth + 1) ?? taintOf(node, ctx.vars, /^basename$/);
  if (node.type === 'CallExpression' && PATH_BUILDERS.test(memberPath(node.callee)?.join('.') ?? '')) {
    for (const a of node.arguments) {
      const t = pathTaint(a, ctx, depth + 1);
      if (t) return t;
    }
    return null;
  }
  return taintOf(node, ctx.vars, /^basename$/);
}

/**
 * A request value checked against a whole-string pattern before use, with an early way out:
 * `const name = req.params.name; if (!/^[0-9a-f]{16}$/.test(name)) return res.status(404)...`.
 * A pattern anchored at both ends without "." or "/" cannot let ../ through.
 */
function allowListed(call, lines) {
  const at = (call.loc?.start.line ?? 1) - 1;
  const before = lines.slice(Math.max(0, at - 80), at).join('\n');
  const SAFE = /^\/\^[^/\n.]*\$\/\w*$/;
  const patterns = new Map([...before.matchAll(/(\w+)\s*=\s*(\/\^[^\n]*?\$\/\w*)\s*;?$/gm)].map((m) => [m[1], m[2]]));
  for (const m of before.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*req\.(?:params|query|body)\.\w+/g)) {
    const checks = before.matchAll(new RegExp(`!\\s*(\\/\\^[^\\n]*?\\$\\/\\w*|\\w+)\\.test\\(\\s*${m[1]}\\s*\\)\\s*\\)\\s*\\{?\\s*return\\b`, 'g'));
    for (const c of checks) if (SAFE.test(patterns.get(c[1]) ?? c[1])) return true;
    // A list of known names: `if (!files.includes(`${pkg}/${name}`)) return res.status(404)`.
    const listed = new RegExp(`if\\s*\\([^\\n]*!\\s*[\\w.$]+(?:\\([^()]*\\))?\\.(?:includes|has)\\([^\\n]*\\b${m[1]}\\b[^\\n]*\\)\\s*\\{?\\s*return\\b`);
    if (listed.test(before)) return true;
  }
  return false;
}

export function checkPath(call, ctx) {
  const name = memberPath(call.callee)?.join('.') ?? '';
  if (!FS_CALL.test(name)) return null;
  // res.sendFile(name, { root }) refuses paths that leave root.
  if (/sendFile$/.test(name) && call.arguments[1]?.type === 'ObjectExpression' && call.arguments[1].properties.some((p) => p.type === 'Property' && keyName(p.key, p.computed) === 'root')) return null;
  const part = pathTaint(call.arguments[0], ctx);
  if (!part || allowListed(call, ctx.lines)) return null;
  return finding('path-traversal', 'high', ctx.file, call, ctx.lines, `A file path is built from req.${part}. With ../ a user can reach any file the server can read; use path.basename or check the resolved path stays in its folder.`);
}

// Deep merges that copy every key, __proto__ included, from their sources.
const DEEP_MERGE = /^(?:_\.|lodash\.|\$\.|jQuery\.)?(?:merge|mergeWith|deepMerge|mergeDeep|defaultsDeep|deepExtend|extend)$/;

export function checkPrototypePollution(call, ctx) {
  const name = memberPath(call.callee)?.join('.') ?? '';
  if (!DEEP_MERGE.test(name)) return null;
  const part = call.arguments.slice(1).map((a) => taintOf(a, ctx.vars)).find(Boolean);
  if (!part || !canCarryObject(part)) return null;
  return finding('prototype-pollution', 'medium', ctx.file, call, ctx.lines, `req.${part} is deep-merged into an object. A key like "__proto__" then changes every object in the app; copy only known fields, or skip __proto__ and constructor.`);
}

// Calls that create or update a record (or copy onto one) from an object.
const RECORD_WRITE = /^(?:create|update|insert|insertOne|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|upsert|build|assign|save|(?:create|update|insert|save)[A-Z]\w*)$/;

/**
 * The whole request body handed to a create/update: a user can add fields like "role" or
 * "isAdmin". Validation middleware often strips unknown fields first, which this cannot see,
 * so it is a lead (low, no points).
 */
export function checkMassAssignment(call, ctx) {
  const name = memberPath(call.callee)?.at(-1) ?? '';
  if (!RECORD_WRITE.test(name)) return null;
  const whole = call.arguments.some((a) => (requestPart(a) === 'body' && memberPath(a)?.length === 2) || (a.type === 'Identifier' && ctx.wholeObjects.has(a.name) && ctx.vars.get(a.name) === 'body'));
  if (!whole) return null;
  return finding('mass-assignment', 'low', ctx.file, call, ctx.lines, 'The whole request body is saved to a record. Unless it is validated first, a user can add fields like "role" or "isAdmin"; pick the fields you expect.');
}

/** `new RegExp(req.body.pattern)`: the user writes the regex, so one request can hang the server. */
export function regexFromRequest(node, ctx) {
  if (node.type !== 'NewExpression' && node.type !== 'CallExpression') return null;
  if (node.callee.type !== 'Identifier' || node.callee.name !== 'RegExp') return null;
  const part = taintOf(node.arguments[0], ctx.vars, /escape/i);
  if (!part) return null;
  return finding('redos', 'medium', ctx.file, node, ctx.lines, `A regex is built from req.${part}. A user can send one that takes minutes to run and blocks the server (ReDoS); escape the text or use a fixed pattern.`);
}
