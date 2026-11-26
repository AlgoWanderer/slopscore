// Tracks which values in a file come from an HTTP request (Express, Koa and similar).
// It is a quick, file-wide approximation, not full data-flow analysis: a variable counts as
// request data if any assignment to it in the file uses request data.
import { walk, memberPath, methodName } from '../ast.js';

const REQUEST_OBJECTS = new Set(['req', 'request']);
const INPUT_PARTS = new Set(['body', 'query', 'params', 'cookies', 'headers', 'files', 'file']);

/**
 * Where a member expression reads request data from: `req.body.name` -> "body",
 * `ctx.request.query.q` -> "query"; null when it is not request data.
 */
export function requestPart(node) {
  const path = memberPath(node);
  if (!path || path.length < 2) return null;
  if (REQUEST_OBJECTS.has(path[0]) && INPUT_PARTS.has(path[1])) return path[1];
  if (path[0] === 'ctx' && path[1] === 'request' && INPUT_PARTS.has(path[2])) return path[2];
  if (path[0] === 'ctx' && (path[1] === 'query' || path[1] === 'params')) return path[1];
  return null;
}

/** Names bound by a declaration pattern: `{ a, b: c, ...d }` -> a, c, d. */
function boundNames(pattern, out = []) {
  if (!pattern) return out;
  if (pattern.type === 'Identifier') out.push(pattern.name);
  else if (pattern.type === 'ObjectPattern') for (const p of pattern.properties) boundNames(p.type === 'RestElement' ? p.argument : p.value, out);
  else if (pattern.type === 'ArrayPattern') for (const p of pattern.elements) boundNames(p, out);
  else if (pattern.type === 'AssignmentPattern') boundNames(pattern.left, out);
  else if (pattern.type === 'RestElement') boundNames(pattern.argument, out);
  return out;
}

/**
 * Finds the request part an expression carries, or null.
 * @param {object} node the expression
 * @param {Map<string,string>} vars request-derived variables (name -> part)
 * @param {RegExp} [cleaners] calls whose result is safe for the sink being checked
 */
export function taintOf(node, vars, cleaners) {
  if (!node) return null;
  const direct = requestPart(node);
  if (direct) return direct;
  switch (node.type) {
    case 'Identifier':
      return vars.get(node.name) ?? null;
    case 'MemberExpression':
      return taintOf(node.object, vars, cleaners);
    case 'ChainExpression':
    case 'AwaitExpression':
    case 'TSAsExpression':
    case 'TSNonNullExpression':
      return taintOf(node.expression ?? node.argument, vars, cleaners);
    case 'CallExpression': {
      const name = methodName(node);
      if (cleaners && name && cleaners.test(name)) return null;
      // Methods called on request data (`req.body.name.trim()`) keep it; other calls are opaque.
      return node.callee.type === 'MemberExpression' ? taintOf(node.callee.object, vars, cleaners) : null;
    }
    case 'BinaryExpression':
    case 'LogicalExpression':
      return taintOf(node.left, vars, cleaners) ?? taintOf(node.right, vars, cleaners);
    case 'ConditionalExpression':
      return taintOf(node.consequent, vars, cleaners) ?? taintOf(node.alternate, vars, cleaners);
    case 'TemplateLiteral':
      for (const e of node.expressions) {
        const t = taintOf(e, vars, cleaners);
        if (t) return t;
      }
      return null;
    case 'ObjectExpression':
      for (const p of node.properties) {
        const t = taintOf(p.type === 'SpreadElement' ? p.argument : p.value, vars, cleaners);
        if (t) return t;
      }
      return null;
    case 'ArrayExpression':
      for (const e of node.elements) {
        const t = taintOf(e?.type === 'SpreadElement' ? e.argument : e, vars, cleaners);
        if (t) return t;
      }
      return null;
    default:
      return null;
  }
}

/**
 * Variables assigned from request data anywhere in the file, plus the expression each was
 * last built from (used to tell whether a variable holds SQL text).
 * @returns {{vars:Map<string,string>, inits:Map<string,object>}}
 */
export function requestVariables(ast) {
  const vars = new Map();
  const inits = new Map();
  const assignments = [];
  walk(ast, (node) => {
    if (node.type === 'VariableDeclarator' && node.init) assignments.push([node.id, node.init]);
    if (node.type === 'AssignmentExpression' && node.left.type === 'Identifier') assignments.push([node.left, node.right]);
  });
  for (const [target, value] of assignments) if (target.type === 'Identifier') inits.set(target.name, value);
  // A second pass lets taint flow through one level of copies (`const q = 'x' + name`).
  for (let pass = 0; pass < 2; pass++) {
    for (const [target, value] of assignments) {
      const part = taintOf(value, vars);
      if (!part) continue;
      for (const name of boundNames(target)) vars.set(name, part);
    }
  }
  return { vars, inits };
}
