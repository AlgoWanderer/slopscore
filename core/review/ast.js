// Parsing and walking JavaScript / TypeScript syntax trees (ESTree shape, with line numbers).
// Acorn is fast and strict; Babel reads JSX, TypeScript and the odd syntax Acorn refuses.
import { Parser } from 'acorn';
import { parse as babelParse } from '@babel/parser';

const ACORN_OPTIONS = {
  ecmaVersion: 'latest',
  locations: true,
  allowHashBang: true,
  allowAwaitOutsideFunction: true,
  allowReturnOutsideFunction: true,
  allowImportExportEverywhere: true,
};

/**
 * @param {string} code
 * @param {{jsx?:boolean, ts?:boolean}} [options] which extra syntax Babel may accept
 * @returns {{ast:object, esm:boolean}|null} null when the code cannot be read at all
 */
export function parse(code, { jsx = false, ts = false } = {}) {
  if (!ts) {
    for (const sourceType of ['module', 'script']) {
      try {
        return { ast: Parser.parse(code, { ...ACORN_OPTIONS, sourceType }), esm: sourceType === 'module' };
      } catch {
        // not valid in this mode: try the next one, then Babel
      }
    }
  }
  const plugins = ['estree', 'decorators-legacy'];
  if (jsx) plugins.push('jsx');
  if (ts) plugins.push('typescript');
  try {
    const file = babelParse(code, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true,
      allowImportExportEverywhere: true,
      plugins,
    });
    return { ast: file.program, esm: file.program.sourceType === 'module' };
  } catch {
    return null;
  }
}

// Position data, comments and type annotations hold no code worth visiting.
const SKIP_KEYS = new Set(['loc', 'range', 'start', 'end', 'extra', 'comments', 'leadingComments', 'trailingComments', 'innerComments', 'tokens', 'typeAnnotation', 'returnType', 'typeParameters']);

/**
 * Visits every node depth-first. `ancestors` lists the nodes above the current one (outermost
 * first, not including it). Returning false from `visit` skips that node's children.
 */
export function walk(root, visit) {
  const ancestors = [];
  const visitNode = (node) => {
    if (visit(node, ancestors) === false) return;
    ancestors.push(node);
    for (const key of Object.keys(node)) {
      if (SKIP_KEYS.has(key)) continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) if (item && typeof item.type === 'string') visitNode(item);
      } else if (child && typeof child.type === 'string') {
        visitNode(child);
      }
    }
    ancestors.pop();
  };
  visitNode(root);
}

export const isFunction = (node) => node?.type === 'FunctionDeclaration' || node?.type === 'FunctionExpression' || node?.type === 'ArrowFunctionExpression';

/** The name of a property key or member property: `a.b` -> "b", `a['b']` -> "b". */
export function keyName(node, computed = false) {
  if (!node) return null;
  if (node.type === 'Identifier' && !computed) return node.name;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis[0].value.cooked;
  return null;
}

/** `req.body.user.name` -> ['req', 'body', 'user', 'name']; null when any step is not a plain name. */
export function memberPath(node) {
  if (node?.type === 'ChainExpression') return memberPath(node.expression);
  if (node?.type === 'Identifier') return [node.name];
  if (node?.type === 'ThisExpression') return ['this'];
  if (node?.type !== 'MemberExpression') return null;
  const head = memberPath(node.object);
  const prop = keyName(node.property, node.computed);
  return head && prop !== null ? [...head, prop] : null;
}

/** The called function's dotted name: `db.users.find(...)` -> "db.users.find". */
export function calleeName(call) {
  return memberPath(call?.callee)?.join('.') ?? null;
}

/** The last part of the called name: `db.users.find(...)` -> "find". */
export function methodName(call) {
  const callee = call?.callee?.type === 'ChainExpression' ? call.callee.expression : call?.callee;
  if (callee?.type === 'Identifier') return callee.name;
  if (callee?.type === 'MemberExpression') return keyName(callee.property, callee.computed);
  return null;
}

/** The value of a string literal or a template without `${}` parts, else null. */
export function stringValue(node) {
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node?.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis[0].value.cooked;
  return null;
}

/** The source text of a node. */
export const textOf = (code, node) => code.slice(node.start, node.end);
