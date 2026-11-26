// Express-style routes and whether a login check guards them: route middleware, an earlier
// `router.use(auth)`, a check inside the handler, or (across files) a router mounted behind auth.
import { posix } from 'node:path';
import { walk, isFunction, memberPath, methodName, calleeName, stringValue, textOf } from '../ast.js';

const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'all']);
export const MUTATING = new Set(['post', 'put', 'patch', 'delete', 'del']);
const ROUTER_OBJECT = /^(?:app|api|server|routes?|r|\w*[Rr]outer|\w*[Rr]outes|\w*[Aa]pp)$/;

// Middleware names that mean "only logged-in users get past here".
const AUTH_NAME = /auth|login|logged|protect|guard|verify|jwt|token|passport\.authenticate|ensure|require[A-Z_]\w*|isAdmin|admin|permission|role|\bacl\b|restrict|private|secure|check(?:User|Auth|Login|Token|Role)/i;
// Common middleware whose names look like auth but is not.
const NOT_AUTH_NAME = /^(?:session|cookieSession|expressSession|passport\.initialize|passport\.session|csrf\w*|csurf|\w*[Cc]srf\w*)$/;
// Inside a handler: reading the logged-in user, or refusing with 401/403 / a redirect to login.
const INLINE_AUTH = /\breq\.(?:user\b|isAuthenticated|session\.\w*user)|res\.locals\.user|ctx\.state\.user|\.status\(\s*40[13]\s*\)|sendStatus\(\s*40[13]\s*\)|redirect\(\s*['"`][^'"`]*log-?in/i;
// Paths that are public on purpose.
const PUBLIC_PATH = /(?:^|\/)(?:log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|forgot\w*|reset\w*|password|verify\w*|confirm\w*|activate|callback|oauth\w*|auth|health\w*|status|ping|webhooks?|public|static|assets|favicon\S*|robots\.txt|sitemap\S*|docs?|swagger\S*|metrics|csrf\S*|captcha|contact|subscribe|newsletter|session|token)(?:$|[/.?:-])/i;

// Catch-all routes ('*', '/*', '*splat', Express 5's '/{*splat}') are 404 or framework fallbacks, not features.
export const isPublicPath = (path, verb) => PUBLIC_PATH.test(path) || /^\/?\{?\*/.test(path) || (verb === 'get' && path === '/');

/** Functions declared in the file that act as a login check (`function mustLogin(req, res, next) {...}`). */
function authFunctions(ast, code) {
  const names = new Set();
  walk(ast, (node) => {
    const fn = node.type === 'FunctionDeclaration' ? node : node.type === 'VariableDeclarator' && isFunction(node.init) ? node.init : null;
    if (!fn || fn.params.length < 3) return;
    const name = node.id?.name;
    if (name && INLINE_AUTH.test(textOf(code, fn.body))) names.add(name);
  });
  return names;
}

function isAuthArg(node, code, authFns) {
  if (isFunction(node)) return INLINE_AUTH.test(textOf(code, node.body));
  const name = node.type === 'CallExpression' ? calleeName(node) : memberPath(node)?.join('.');
  // A mounted router (`authRouter`, `loginRoutes`) holds the login pages; it does not guard anything.
  if (!name || NOT_AUTH_NAME.test(name) || /(?:router|routes)$/i.test(name)) return false;
  return authFns.has(name) || AUTH_NAME.test(name);
}

/** Relative imports in the file: local name -> module path ('./routes/admin'). */
function localModules(ast) {
  const modules = new Map();
  walk(ast, (node) => {
    if (node.type === 'ImportDeclaration' && String(node.source.value).startsWith('.')) {
      for (const s of node.specifiers) if (s.type !== 'ImportSpecifier') modules.set(s.local.name, node.source.value);
    }
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init?.type === 'CallExpression' && calleeName(node.init) === 'require') {
      const spec = stringValue(node.init.arguments[0]);
      if (spec?.startsWith('.')) modules.set(node.id.name, spec);
    }
  });
  return modules;
}

/** The files a relative module path may point at. */
export function moduleFiles(fromFile, spec) {
  const base = posix.normalize(posix.join(posix.dirname(fromFile), spec)).replace(/\.(?:c|m)?[jt]s$/, '');
  return ['.js', '.ts', '.mjs', '.cjs', '/index.js', '/index.ts'].map((ext) => base + ext);
}

/**
 * @returns {{routes:{verb,path,line,guarded}[], guardedModules:string[]}}
 *   guardedModules: files of routers this file mounts behind a login check
 */
export function findRoutes(file, parsed) {
  const { ast, code } = parsed;
  const authFns = authFunctions(ast, code);
  const modules = localModules(ast);
  const uses = []; // { object, path, line, guarded }
  const routes = [];
  const guardedModules = [];

  walk(ast, (node) => {
    if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return;
    const method = methodName(node);
    const target = node.callee.object;
    const line = node.loc?.start.line ?? 1;

    if (method === 'use' && target.type === 'Identifier' && ROUTER_OBJECT.test(target.name)) {
      const args = node.arguments;
      const path = stringValue(args[0]);
      const handlers = path === null ? args : args.slice(1);
      const ownGuard = handlers.slice(0, -1).some((a) => isAuthArg(a, code, authFns)) || (handlers.length === 1 && isAuthArg(handlers[0], code, authFns));
      const guarded = ownGuard || uses.some((u) => u.guarded && u.object === target.name && covers(u.path, path ?? '/'));
      uses.push({ object: target.name, path, line, guarded: ownGuard });
      const mounted = handlers.at(-1);
      if (guarded && handlers.length > 0) {
        const spec = mounted?.type === 'Identifier' ? modules.get(mounted.name) : mounted?.type === 'CallExpression' && calleeName(mounted) === 'require' ? stringValue(mounted.arguments[0]) : null;
        if (spec?.startsWith('.')) guardedModules.push(...moduleFiles(file, spec));
      }
      return;
    }

    if (!VERBS.has(method)) return;
    let path;
    let handlers;
    let object;
    if (target.type === 'Identifier' && ROUTER_OBJECT.test(target.name) && node.arguments.length >= 2) {
      path = stringValue(node.arguments[0]);
      handlers = node.arguments.slice(1);
      object = target.name;
    } else if (target.type === 'CallExpression' && methodName(target) === 'route' && target.callee.object?.type === 'Identifier') {
      path = stringValue(target.arguments[0]); // router.route('/x').post(...)
      handlers = node.arguments;
      object = target.callee.object.name;
    }
    if (!path || !/^[/*]/.test(path) || !handlers?.length) return;
    const verb = method === 'del' ? 'delete' : method;
    if (isPublicPath(path, verb)) return;
    const guarded =
      handlers.some((h) => isAuthArg(h, code, authFns)) ||
      uses.some((u) => u.guarded && u.object === object && u.line < line && covers(u.path, path));
    routes.push({ verb, path, line, guarded });
  });
  return { routes, guardedModules };
}

/** Whether middleware mounted at `usePath` runs for requests to `routePath`. */
function covers(usePath, routePath) {
  if (!usePath || usePath === '/' || usePath === '*') return true;
  return routePath === usePath || routePath.startsWith(usePath.endsWith('/') ? usePath : `${usePath}/`);
}

/** Findings for unguarded routes. The message starts with the HTTP verb (review.js relies on it). */
export function routeFindings(file, lines, routes) {
  return routes
    .filter((r) => !r.guarded)
    .map((r) => {
      const verb = r.verb.toUpperCase();
      const changes = MUTATING.has(r.verb);
      return {
        ruleId: 'route-no-auth',
        category: 'security',
        severity: changes ? 'high' : 'low',
        file,
        line: r.line,
        message: changes ? `${verb} ${r.path} changes data but nothing checks that the caller is logged in.` : `${verb} ${r.path} returns data without a login check. Fine if it is meant to be public.`,
        snippet: (lines[r.line - 1] ?? '').trim().slice(0, 300),
      };
    });
}
