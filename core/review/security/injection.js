// Request data reaching a database query, a shell command, a deserializer, a code evaluator, an
// XML parser, a redirect, an outgoing request (SSRF), a file path, a deep merge or a regex unchecked.
import { walk, memberPath, methodName, keyName, stringValue } from '../ast.js';
import { taintOf, requestPart } from './requests.js';
import { finding, canCarryObject, checkSsrf, checkPath, checkPrototypePollution, checkMassAssignment, regexFromRequest } from './jsflows.js';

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

/** The literal text parts of a string-building expression. */
function literalText(node, inits, depth = 0) {
  if (!node || depth > 3) return '';
  const s = stringValue(node);
  if (s !== null) return s;
  if (node.type === 'TemplateLiteral') return node.quasis.map((q) => q.value.cooked ?? '').join(' ');
  // A long "a" + x + "b" + y chain is one string, not nesting: only following a variable counts as a level.
  if (node.type === 'BinaryExpression') return `${literalText(node.left, inits, depth)} ${literalText(node.right, inits, depth)}`;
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
  if (part) return finding('sql-injection', 'critical', ctx.file, call, ctx.lines, `SQL text is glued together with request data (req.${part}). Anyone can rewrite the query; pass values as parameters instead.`);
  // Built from values that arrive from elsewhere, usually a route calling a database helper: as in
  // Python and Go (stringSql.js), this is reported at medium. Constants (TABLE, this.table) are fixed text.
  if (!builtFromValues(arg.type === 'Identifier' ? ctx.inits.get(arg.name) : arg)) return null;
  return finding('sql-injection', 'medium', ctx.file, call, ctx.lines, 'SQL text is glued together from values. If any of them can come from a user, they can rewrite the query; pass them as parameters instead.');
}

/** True when a string-building expression puts in something other than constants or `this.` fields. */
function builtFromValues(node) {
  const parts = node?.type === 'TemplateLiteral' ? node.expressions : [];
  if (node?.type === 'BinaryExpression') {
    const collect = (n) => (n.type === 'BinaryExpression' && n.operator === '+' ? [...collect(n.left), ...collect(n.right)] : [n]);
    parts.push(...collect(node).filter((n) => stringValue(n) === null && n.type !== 'TemplateLiteral'));
  }
  const constant = (n) =>
    (n.type === 'Identifier' && /^[A-Z][A-Z0-9_]*$/.test(n.name)) ||
    (n.type === 'MemberExpression' && n.object.type === 'ThisExpression') ||
    n.type === 'Literal' ||
    (n.type === 'CallExpression' && SQL_CLEANERS.test(methodName(n) ?? '')); // Number(x), escape(x)
  return parts.some((n) => !constant(n));
}

function checkNoSql(call, ctx) {
  if (!MONGO_METHODS.has(methodName(call)) || call.callee.type !== 'MemberExpression') return null;
  // knex('users').where({ name }) is SQL: values are bound as parameters, and an object cannot add operators.
  const callLine = ctx.lines[(call.loc?.start.line ?? 1) - 1] ?? '';
  if (methodName(call) === 'where' && /\bknex\b|\b\w+\(\s*['"`][\w.]+['"`]\s*\)\s*\.where\b|\.(?:from|table|into)\(/.test(callLine)) return null;
  const arg = call.arguments[0];
  if (!arg) return null;
  const whole = requestPart(arg) ?? (arg.type === 'Identifier' ? ctx.vars.get(arg.name) : null);
  if (whole && canCarryObject(whole) && (requestPart(arg) || ctx.wholeObjects.has(arg.name))) {
    return finding('nosql-injection', 'high', ctx.file, call, ctx.lines, `The request ${whole} is used as the whole database filter, so a user can send query operators and read or change other records.`);
  }
  // `const filter = { origin: req.body.tags }; col.find(filter)` is read like the literal itself.
  let filter = arg.type === 'Identifier' && ctx.inits.get(arg.name)?.type === 'ObjectExpression' ? ctx.inits.get(arg.name) : arg;
  if (filter.type !== 'ObjectExpression') return null;
  // Fields added later (`query.origin = req.query.origin`) count as properties too.
  const added = arg.type === 'Identifier' ? (ctx.fieldSets.get(arg.name) ?? []) : [];
  if (added.length) filter = { ...filter, properties: [...filter.properties, ...added] };
  if (filter.properties.some((p) => p.type === 'Property' && ORM_KEYS.has(keyName(p.key, p.computed)))) return null;
  for (const prop of filter.properties) {
    if (prop.type !== 'Property') continue;
    const key = keyName(prop.key, prop.computed) ?? '';
    const part = taintOf(prop.value, ctx.vars, NOSQL_CLEANERS);
    if (!part) continue;
    if (key === '$where') return finding('nosql-injection', 'critical', ctx.file, call, ctx.lines, `$where runs JavaScript inside the database, and here it includes request data (req.${part}).`);
    // { email: { $eq: req.body.email } } compares the value literally: the usual fix, not a hole.
    const operatorValue = prop.value.type === 'ObjectExpression' && prop.value.properties.length > 0;
    if (canCarryObject(part) && !key.startsWith('$') && !operatorValue) {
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
  // `obj.key = value` assignments, read as properties of obj: name -> [{ key, value }]
  const fieldSets = new Map();
  walk(parsed.ast, (node) => {
    if (node.type !== 'AssignmentExpression' || node.left.type !== 'MemberExpression' || node.left.object.type !== 'Identifier' || node.left.computed) return;
    const list = fieldSets.get(node.left.object.name) ?? [];
    list.push({ type: 'Property', key: node.left.property, computed: false, value: node.right });
    fieldSets.set(node.left.object.name, list);
  });
  const ctx = { file, lines, vars, inits, wholeObjects, fieldSets, ...moduleUse(parsed.ast) };
  const out = [];
  const seen = new Set();
  walk(parsed.ast, (node) => {
    const regex = regexFromRequest(node, ctx);
    if (regex) out.push(regex);
    if (node.type !== 'CallExpression') {
      const where = builtWhere(node, ctx);
      // A tainted $where is reported at its query call, more precisely; this one only adds the rest.
      if (where && !out.some((f) => f.ruleId === 'nosql-injection' && Math.abs(f.line - where.line) <= 3)) out.push(where);
      return;
    }
    const found = checkSql(node, ctx) ?? checkNoSql(node, ctx) ?? checkShell(node, ctx) ?? checkDeserialize(node, ctx) ?? checkCodeEval(node, ctx) ?? checkXxe(node, ctx) ?? checkRedirect(node, ctx) ?? checkSsrf(node, ctx) ?? checkPath(node, ctx) ?? checkPrototypePollution(node, ctx) ?? checkMassAssignment(node, ctx);
    if (found && !seen.has(`${found.ruleId}:${found.line}`)) {
      seen.add(`${found.ruleId}:${found.line}`);
      out.push(found);
    }
  });
  return out;
}
