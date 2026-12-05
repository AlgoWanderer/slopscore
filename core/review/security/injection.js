// Request data reaching a database query, a shell command, a deserializer, a code evaluator,
// an XML parser or a redirect unchecked.
import { walk, memberPath, methodName, keyName, stringValue } from '../ast.js';
import { taintOf, requestPart } from './requests.js';

// Calls that make a value safe for each kind of sink.
const SQL_CLEANERS = /^(?:escape|escapeId|format|Number|parseInt|parseFloat|toNumber|sqlstring)$/i;
const NOSQL_CLEANERS = /^(?:String|Number|parseInt|parseFloat|Boolean|ObjectId|isValidObjectId|sanitize\w*|escape\w*|toString)$/;
const SHELL_CLEANERS = /^(?:quote|escape\w*|shellEscape|shellQuote|Number|parseInt|parseFloat)$/i;

const SQL_METHODS = new Set(['query', 'execute', 'raw', 'unsafe', '$queryRawUnsafe', '$executeRawUnsafe', 'all', 'run', 'get', 'prepare']);
export const SQL_TEXT = /\b(?:select\s[\s\S]*\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|where\s)/i;
const MONGO_METHODS = new Set([
  'find', 'findOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndRemove', 'findOneAndReplace',
  'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'replaceOne', 'countDocuments', 'count', 'exists', 'distinct', 'where', 'remove',
]);
// Object keys that mean an ORM query (Sequelize, TypeORM, Prisma), where values are parameterized.
const ORM_KEYS = new Set(['where', 'include', 'attributes', 'select', 'relations', 'order', 'limit', 'data']);

const finding = (ruleId, severity, file, node, lines, message) => {
  const line = node.loc?.start.line ?? 1;
  return { ruleId, category: 'security', severity, file, line, message, snippet: (lines[line - 1] ?? '').trim().slice(0, 300) };
};

/** The literal text parts of a string-building expression. */
function literalText(node, inits, depth = 0) {
  if (!node || depth > 3) return '';
  const s = stringValue(node);
  if (s !== null) return s;
  if (node.type === 'TemplateLiteral') return node.quasis.map((q) => q.value.cooked ?? '').join(' ');
  if (node.type === 'BinaryExpression') return `${literalText(node.left, inits, depth + 1)} ${literalText(node.right, inits, depth + 1)}`;
  if (node.type === 'Identifier' && inits.has(node.name)) return literalText(inits.get(node.name), inits, depth + 1);
  return '';
}

const isStringBuilt = (node) => node?.type === 'TemplateLiteral' || (node?.type === 'BinaryExpression' && node.operator === '+');

function checkSql(call, ctx) {
  const name = methodName(call);
  if (!SQL_METHODS.has(name)) return null;
  const arg = call.arguments[0];
  if (!arg) return null;
  const built = isStringBuilt(arg) || (arg.type === 'Identifier' && isStringBuilt(ctx.inits.get(arg.name)));
  if (!built || !SQL_TEXT.test(literalText(arg, ctx.inits))) return null;
  const part = taintOf(arg, ctx.vars, SQL_CLEANERS);
  if (!part) return null;
  return finding('sql-injection', 'critical', ctx.file, call, ctx.lines, `SQL text is glued together with request data (req.${part}). Anyone can rewrite the query; pass values as parameters instead.`);
}

/** Request data that can carry a MongoDB operator object ({ "$ne": null }): body and query, not URL params. */
const canCarryObject = (part) => part === 'body' || part === 'query' || part === 'cookies';

function checkNoSql(call, ctx) {
  if (!MONGO_METHODS.has(methodName(call)) || call.callee.type !== 'MemberExpression') return null;
  const filter = call.arguments[0];
  if (!filter) return null;
  const whole = requestPart(filter) ?? (filter.type === 'Identifier' ? ctx.vars.get(filter.name) : null);
  if (whole && canCarryObject(whole) && (requestPart(filter) || ctx.wholeObjects.has(filter.name))) {
    return finding('nosql-injection', 'high', ctx.file, call, ctx.lines, `The request ${whole} is used as the whole database filter, so a user can send query operators and read or change other records.`);
  }
  if (filter.type !== 'ObjectExpression') return null;
  if (filter.properties.some((p) => p.type === 'Property' && ORM_KEYS.has(keyName(p.key, p.computed)))) return null;
  for (const prop of filter.properties) {
    if (prop.type !== 'Property') continue;
    const key = keyName(prop.key, prop.computed) ?? '';
    const part = taintOf(prop.value, ctx.vars, NOSQL_CLEANERS);
    if (!part) continue;
    if (key === '$where') return finding('nosql-injection', 'critical', ctx.file, call, ctx.lines, `$where runs JavaScript inside the database, and here it includes request data (req.${part}).`);
    if (canCarryObject(part) && !key.startsWith('$')) {
      return finding('nosql-injection', 'high', ctx.file, call, ctx.lines, `"${key}" comes straight from req.${part}. A user can send an object like {"$ne": null} instead of a value and bypass the check. Convert it with String() or validate it first.`);
    }
  }
  return null;
}

function checkShell(call, ctx) {
  const path = memberPath(call.callee) ?? [];
  const name = path.at(-1);
  if (name !== 'exec' && name !== 'execSync') return null;
  const fromChildProcess = path.length === 1 ? ctx.childProcess.functions.has(name) : ctx.childProcess.modules.has(path[0]);
  if (!fromChildProcess) return null;
  const part = taintOf(call.arguments[0], ctx.vars, SHELL_CLEANERS);
  if (!part) return null;
  return finding('shell-injection', 'high', ctx.file, call, ctx.lines, `A shell command is built from request data (req.${part}). Characters like ; or && let a user run any command; use execFile with an argument list.`);
}

function checkDeserialize(call, ctx) {
  const path = memberPath(call.callee) ?? [];
  if (path.at(-1) !== 'unserialize' || !ctx.usesNodeSerialize) return null;
  const part = taintOf(call.arguments[0], ctx.vars);
  return finding('unsafe-deserialize', part ? 'critical' : 'high', ctx.file, call, ctx.lines, `node-serialize can run code hidden in the data it reads${part ? `, and this data comes from req.${part}` : ''}. Use JSON.parse for anything a user could send.`);
}

// Libraries that evaluate a string as code: math.js's evaluate and Node's vm module.
const CODE_EVAL = /^(?:math|mathjs)\.(?:eval|evaluate)$|^vm\.(?:runInNewContext|runInThisContext|runInContext)$/;

function checkCodeEval(call, ctx) {
  const name = memberPath(call.callee)?.join('.') ?? '';
  if (!CODE_EVAL.test(name)) return null;
  const part = taintOf(call.arguments[0], ctx.vars);
  if (!part) return null;
  return finding('eval-call', 'critical', ctx.file, call, ctx.lines, `${name}() evaluates request data (req.${part}) as code, which can let a user run code on the server.`);
}

function checkXxe(call, ctx) {
  if (!/^parseXml(?:String)?$|^parseXML$/.test(methodName(call) ?? '')) return null;
  const options = call.arguments.find((a) => a.type === 'ObjectExpression');
  const noent = options?.properties.some((p) => p.type === 'Property' && keyName(p.key, p.computed) === 'noent' && p.value.type === 'Literal' && p.value.value === true);
  if (!noent) return null;
  const part = taintOf(call.arguments[0], ctx.vars);
  return finding('xxe', part ? 'critical' : 'high', ctx.file, call, ctx.lines, `XML is parsed with external entities on (noent: true)${part ? ` from req.${part}` : ''}. A crafted file can read server files; turn noent off.`);
}

function checkRedirect(call, ctx) {
  const path = memberPath(call.callee) ?? [];
  if (path.at(-1) !== 'redirect' || !['res', 'response', 'ctx'].includes(path[0])) return null;
  const target = call.arguments.at(-1);
  if (target?.type === 'TemplateLiteral' || target?.type === 'BinaryExpression') return null; // a fixed prefix keeps it on-site
  const part = taintOf(target, ctx.vars);
  if (!part) return null;
  return finding('open-redirect', 'medium', ctx.file, call, ctx.lines, `Redirects to an address taken from req.${part}. Attackers can use your domain to send people to phishing sites; only allow known paths.`);
}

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

function checkSsrf(call, ctx) {
  const name = memberPath(call.callee)?.join('.') ?? '';
  if (!HTTP_CLIENT.test(name)) return null;
  const url = call.arguments[0];
  if (!url || url.type === 'ObjectExpression' || FIXED_HOST.test(leadingText(url, ctx.inits))) return null;
  const part = taintOf(url, ctx.vars);
  if (!part) return null;
  return finding('ssrf', 'high', ctx.file, call, ctx.lines, `The server fetches a URL built from req.${part}. A user can point it at internal services or cloud metadata; allow only known hosts.`);
}

/** `{ $where: \`this.a == ${x}\` }`: JavaScript for the database, glued together from values. */
function builtWhere(node, ctx) {
  if (node.type !== 'Property' || keyName(node.key, node.computed) !== '$where') return null;
  const v = node.value;
  const built = (v.type === 'TemplateLiteral' && v.expressions.length > 0) || (v.type === 'BinaryExpression' && v.operator === '+');
  if (!built) return null;
  return finding('nosql-injection', 'medium', ctx.file, node, ctx.lines, '$where runs JavaScript inside the database, and this code is glued together from values. If any of them comes from a user, they can run their own code there; use normal query operators.');
}

/** What the file imports from child_process, and whether it uses node-serialize. */
function moduleUse(ast) {
  const childProcess = { modules: new Set(), functions: new Set() };
  let usesNodeSerialize = false;
  const note = (source, target) => {
    if (source === 'node-serialize') usesNodeSerialize = true;
    if (source !== 'child_process' && source !== 'node:child_process') return;
    if (target?.type === 'Identifier') childProcess.modules.add(target.name);
    if (target?.type === 'ObjectPattern') for (const p of target.properties) if (p.value?.type === 'Identifier') childProcess.functions.add(p.value.name);
  };
  walk(ast, (node) => {
    if (node.type === 'ImportDeclaration') {
      for (const s of node.specifiers) {
        if (s.type === 'ImportSpecifier') note(node.source.value, { type: 'ObjectPattern', properties: [{ value: s.local }] });
        else note(node.source.value, s.local);
      }
      if (node.specifiers.length === 0) note(node.source.value, null);
    }
    if (node.type === 'VariableDeclarator' && node.init) {
      const init = node.init.type === 'MemberExpression' ? node.init.object : node.init;
      if (init.type === 'CallExpression' && init.callee.type === 'Identifier' && init.callee.name === 'require') {
        const source = stringValue(init.arguments[0]);
        // `const exec = require('child_process').exec`
        if (node.init.type === 'MemberExpression' && node.id.type === 'Identifier') note(source, { type: 'ObjectPattern', properties: [{ value: node.id }] });
        else note(source, node.id);
      }
    }
  });
  return { childProcess, usesNodeSerialize };
}

/** Injection findings in one parsed file. */
export function findInjections(file, parsed, lines, { vars, inits }) {
  // Variables that hold a whole request object (`const filter = req.query`), not one field of it.
  const wholeObjects = new Set();
  for (const [name, init] of inits) {
    const path = memberPath(init);
    if (path && requestPart(init) && path.length === (path[0] === 'ctx' ? 3 : 2)) wholeObjects.add(name);
  }
  const ctx = { file, lines, vars, inits, wholeObjects, ...moduleUse(parsed.ast) };
  const out = [];
  const seen = new Set();
  walk(parsed.ast, (node) => {
    if (node.type !== 'CallExpression') {
      const where = builtWhere(node, ctx);
      // A tainted $where is reported at its query call, more precisely; this one only adds the rest.
      if (where && !out.some((f) => f.ruleId === 'nosql-injection' && Math.abs(f.line - where.line) <= 3)) out.push(where);
      return;
    }
    const found = checkSql(node, ctx) ?? checkNoSql(node, ctx) ?? checkShell(node, ctx) ?? checkDeserialize(node, ctx) ?? checkCodeEval(node, ctx) ?? checkXxe(node, ctx) ?? checkRedirect(node, ctx) ?? checkSsrf(node, ctx);
    if (found && !seen.has(`${found.ruleId}:${found.line}`)) {
      seen.add(`${found.ruleId}:${found.line}`);
      out.push(found);
    }
  });
  return out;
}
