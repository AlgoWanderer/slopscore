// Which middleware is a login check. Code the review can read decides by what it does: a function
// written inline, defined in the same file or imported from another file of the repository counts
// only if its body checks the user. Middleware from packages (passport.authenticate, express-jwt...)
// cannot be read, so for those, and only those, the name decides.
import { walk, isFunction, memberPath, calleeName, keyName, stringValue, textOf } from '../ast.js';

// Names that mean "only logged-in users get past here". Used only for code the review cannot read.
export const AUTH_NAME = /auth|login|logged|protect|guard|verify|jwt|token|passport\.authenticate|ensure|require[A-Z_]\w*|isAdmin|admin|permission|role|\bacl\b|restrict|private|secure|check(?:User|Auth|Login|Token|Role)/i;
// Common middleware whose names look like auth but is not.
export const NOT_AUTH_NAME = /^(?:session|cookieSession|expressSession|passport\.initialize|passport\.session|csrf\w*|csurf|\w*[Cc]srf\w*)$/;
// Inside a handler: reading the logged-in user, or refusing with 401/403 / a redirect to login.
export const INLINE_AUTH = /\breq\.(?:user\b|isAuthenticated|session\.\w*user)|res\.locals\.user|ctx\.state\.user|\.status\(\s*40[13]\s*\)|sendStatus\(\s*40[13]\s*\)|redirect\(\s*['"`][^'"`]*log-?in/i;
// Inside a middleware function: the checks above, or verifying a token, reading the Authorization
// header, or answering 401/403 in any other way.
const GUARD_BODY = new RegExp(`${INLINE_AUTH.source}|jwt\\.verify\\(|verify\\w*Token\\(|getServerSession\\(|authorization|\\bUnauthori[sz]ed|\\bForbidden\\b|\\b40[13]\\b`, 'i');

/** True when a function's body checks the logged-in user. */
const guardsBody = (code, fn) => GUARD_BODY.test(textOf(code, fn.body ?? fn));

/**
 * The functions a file defines and which of them are login checks. Small and plain, so it can be
 * kept for every file of a repository without keeping the syntax trees.
 * @returns {{functions:Map<string,boolean>, aliases:Map<string,string>, defaultName:string|null, defaultGuard:boolean|null}}
 *   aliases: names bound to a call of a local function (`const adminOnly = requireRole('admin')`)
 */
export function guardDefinitions({ ast, code }) {
  const functions = new Map();
  const aliases = new Map();
  let defaultName = null;
  let defaultGuard = null;
  const add = (name, fn) => {
    if (name) functions.set(name, functions.get(name) === true || guardsBody(code, fn));
  };
  const setDefault = (value) => {
    if (isFunction(value)) defaultGuard = guardsBody(code, value);
    else if (value?.type === 'Identifier') defaultName = value.name;
  };
  walk(ast, (node) => {
    if (node.type === 'FunctionDeclaration') add(node.id?.name, node);
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier') {
      if (isFunction(node.init)) add(node.id.name, node.init);
      else if (node.init?.type === 'CallExpression' && node.init.callee.type === 'Identifier') aliases.set(node.id.name, node.init.callee.name);
    }
    // exports.requireLogin = function..., this.isLoggedIn = (req, res, next) => ...
    if (node.type === 'AssignmentExpression' && isFunction(node.right)) add(memberPath(node.left)?.at(-1), node.right);
    // module.exports = { requireLogin(req, res, next) {...} } and class methods
    if ((node.type === 'Property' || node.type === 'MethodDefinition') && isFunction(node.value)) add(keyName(node.key, node.computed), node.value);
    const target = node.type === 'AssignmentExpression' ? memberPath(node.left)?.join('.') : null;
    if (target === 'module.exports') setDefault(node.right);
    if (node.type === 'ExportDefaultDeclaration') setDefault(node.declaration);
  });
  if (defaultName !== null && defaultGuard === null && functions.has(defaultName)) defaultGuard = functions.get(defaultName);
  return { functions, aliases, defaultName, defaultGuard };
}

/**
 * Imports from other files of the repository: local name -> { spec, name }, where name is the
 * exported name, 'default', or '*' for a whole module (`import * as auth`, `const auth = require(...)`).
 */
export function relativeImports(ast) {
  const imports = new Map();
  walk(ast, (node) => {
    if (node.type === 'ImportDeclaration' && String(node.source.value).startsWith('.')) {
      for (const s of node.specifiers) {
        const name = s.type === 'ImportSpecifier' ? keyName(s.imported) : s.type === 'ImportNamespaceSpecifier' ? '*' : 'default';
        imports.set(s.local.name, { spec: node.source.value, name });
      }
    }
    if (node.type !== 'VariableDeclarator' || node.init?.type !== 'CallExpression' || calleeName(node.init) !== 'require') return;
    const spec = stringValue(node.init.arguments[0]);
    if (!spec?.startsWith('.')) return;
    if (node.id.type === 'Identifier') imports.set(node.id.name, { spec, name: '*' });
    if (node.id.type === 'ObjectPattern') {
      for (const p of node.id.properties) if (p.type === 'Property' && p.value.type === 'Identifier') imports.set(p.value.name, { spec, name: keyName(p.key, p.computed) });
    }
  });
  return imports;
}

/**
 * What a middleware argument is, without keeping its syntax tree: { guard } when it can be judged
 * here (inline functions, session and CSRF middleware, mounted routers), else { name }.
 */
export function describeMiddleware(node, code) {
  if (isFunction(node)) return { guard: INLINE_AUTH.test(textOf(code, node.body)) };
  const name = node.type === 'CallExpression' ? calleeName(node) : memberPath(node)?.join('.');
  // A mounted router (`authRouter`, `loginRoutes`) holds the login pages; it does not guard anything.
  if (!name || NOT_AUTH_NAME.test(name) || /(?:router|routes)$/i.test(name)) return { guard: false };
  return { name };
}

/**
 * Decides whether described middleware in `file` is a login check.
 * @param {(spec:string) => string[]} filesFor the repository files a relative import may point at
 * @param {Map<string, ReturnType<typeof guardDefinitions>>} index definitions of every parsed file
 */
export function guardResolver(file, imports, index, filesFor) {
  const own = index.get(file);
  // Looks a name up in another file; undefined when that file or name is not in the repository.
  const exported = (spec, name) => {
    for (const f of filesFor(spec)) {
      const defs = index.get(f);
      if (!defs) continue;
      if (name === 'default' || name === '*') return defs.defaultGuard ?? undefined;
      return defs.functions.get(name);
    }
    return undefined;
  };
  const byName = (name, seen = new Set()) => {
    if (seen.has(name)) return undefined;
    seen.add(name);
    if (own?.functions.has(name)) return own.functions.get(name);
    if (own?.aliases.has(name)) return byName(own.aliases.get(name), seen);
    const imp = imports.get(name);
    return imp ? exported(imp.spec, imp.name) : undefined;
  };
  return (ref) => {
    if (ref.guard !== undefined) return ref.guard;
    const parts = ref.name.split('.');
    let known;
    if (parts.length === 1) known = byName(ref.name);
    else if (parts.length === 2 && ['*', 'default'].includes(imports.get(parts[0])?.name)) known = exported(imports.get(parts[0]).spec, parts[1]);
    return known ?? AUTH_NAME.test(ref.name);
  };
}
