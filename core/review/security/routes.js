// Express-style routes and whether a login check guards them: route middleware, an earlier
// `router.use(auth)`, a check inside the handler, or (across files) a router mounted behind auth.
// Routes are collected per file first and resolved once every file has been read, because a
// login check is often defined in another file (see guards.js).
import { posix } from 'node:path';
import { walk, methodName, calleeName, stringValue } from '../ast.js';
import { describeMiddleware, relativeImports, guardResolver } from './guards.js';

const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'all']);
export const MUTATING = new Set(['post', 'put', 'patch', 'delete', 'del']);
const ROUTER_OBJECT = /^(?:app|api|server|routes?|r|\w*[Rr]outer|\w*[Rr]outes|\w*[Aa]pp)$/;

// Paths that are public on purpose.
const PUBLIC_PATH = /(?:^|\/)(?:log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|forgot\w*|reset\w*|password|verify\w*|confirm\w*|activate|callback|oauth\w*|auth|health\w*|status|ping|webhooks?|public|static|assets|favicon\S*|robots\.txt|sitemap\S*|docs?|swagger\S*|metrics|csrf\S*|captcha|contact|subscribe|newsletter|session|token|setup[\w-]*|install)(?:$|[/.?:-])/i;
// An if-condition that holds only while developing or testing.
const DEV_ONLY = /\b(?:is)?Dev(?:elopment)?(?:Env|Mode)?\b|\bdevelopment\b|NODE_ENV\s*!==?\s*['"`]production|\bisTest(?:Env)?\b|NODE_ENV\s*===?\s*['"`](?:development|test)/i;

// Catch-all routes ('*', '/*', '*splat', Express 5's '/{*splat}') are 404 or framework fallbacks, not features.
export const isPublicPath = (path, verb) => PUBLIC_PATH.test(path) || /^\/?\{?\*/.test(path) || (verb === 'get' && path === '/');

/** The files a relative module path may point at. */
export function moduleFiles(fromFile, spec) {
  const base = posix.normalize(posix.join(posix.dirname(fromFile), spec)).replace(/\.(?:c|m)?[jt]s$/, '');
  return ['.js', '.ts', '.mjs', '.cjs', '/index.js', '/index.ts'].map((ext) => base + ext);
}

/** The relative module a mounted router comes from: `app.use('/admin', admin)` or `require('./admin')`. */
function mountedSpec(node, imports) {
  if (node?.type === 'Identifier') return imports.get(node.name)?.spec ?? null;
  if (node?.type === 'CallExpression' && calleeName(node) === 'require') return stringValue(node.arguments[0]);
  return null;
}

/**
 * The routes and `use` calls of one file, with their middleware described but not yet judged.
 * @returns {{imports:Map, uses:{object,path,line,refs,mounted}[], routes:{verb,path,line,object,refs}[]}}
 */
export function collectRoutes(file, { ast, code }) {
  const imports = relativeImports(ast);
  const uses = [];
  const routes = [];
  const describe = (n) => describeMiddleware(n, code);

  walk(ast, (node, ancestors = []) => {
    if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return;
    // Routes added only in development (`if (isDevEnv()) app.post('/test-webhook', ...)`) never reach users.
    if (ancestors.some((a) => a.type === 'IfStatement' && a.consequent && DEV_ONLY.test(code.slice(a.test.start, a.test.end)) && a.consequent.start <= node.start && node.end <= a.consequent.end)) return;
    const method = methodName(node);
    const target = node.callee.object;
    const line = node.loc?.start.line ?? 1;

    if (method === 'use' && target.type === 'Identifier' && ROUTER_OBJECT.test(target.name)) {
      const path = stringValue(node.arguments[0]);
      const handlers = path === null ? node.arguments : node.arguments.slice(1);
      // The last argument is what gets mounted; a single argument is middleware for everything after it.
      const guards = handlers.length === 1 ? handlers : handlers.slice(0, -1);
      uses.push({ object: target.name, path, line, refs: guards.map(describe), mounted: handlers.length > 0 ? mountedSpec(handlers.at(-1), imports) : null });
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
    routes.push({ verb, path, line, object, refs: handlers.map(describe) });
  });
  return { imports, uses, routes };
}

/**
 * Judges a file's collected routes once every file's definitions are known.
 * @param {Map} index guard definitions per file (guards.js guardDefinitions)
 * @returns {{routes:{verb,path,line,guarded}[], guardedModules:string[]}}
 *   guardedModules: files of routers this file mounts behind a login check
 */
export function resolveRoutes(file, { imports, uses, routes }, index) {
  const isGuard = guardResolver(file, imports, index, (spec) => moduleFiles(file, spec));
  const judged = [];
  const guardedModules = [];
  for (const u of uses) {
    const ownGuard = u.refs.some(isGuard);
    const guarded = ownGuard || judged.some((j) => j.guarded && j.object === u.object && covers(j.path, u.path ?? '/'));
    judged.push({ object: u.object, path: u.path, line: u.line, guarded: ownGuard });
    if (guarded && u.mounted?.startsWith('.')) guardedModules.push(...moduleFiles(file, u.mounted));
  }
  return {
    routes: routes.map((r) => ({
      verb: r.verb,
      path: r.path,
      line: r.line,
      guarded: r.refs.some(isGuard) || judged.some((j) => j.guarded && j.object === r.object && j.line < r.line && covers(j.path, r.path)),
    })),
    guardedModules,
  };
}

/** Whether middleware mounted at `usePath` runs for requests to `routePath`. */
function covers(usePath, routePath) {
  if (!usePath || usePath === '/' || usePath === '*') return true;
  return routePath === usePath || routePath.startsWith(usePath.endsWith('/') ? usePath : `${usePath}/`);
}

// Sign-up is public by design: `POST /users` whose handler (the next lines) takes a password or
// calls a sign-up function.
const ACCOUNT_COLLECTION = /\/(?:users|accounts|members)\/?$/i;
const SIGN_UP_CODE = /password|\b(?:create|register|signUp|signup)_?(?:User|Account|Member)\b/i;
const HANDLER_LINES = 25;
function isSignUp(route, lines) {
  if (route.verb !== 'post' || !ACCOUNT_COLLECTION.test(route.path)) return false;
  return SIGN_UP_CODE.test(lines.slice(route.line - 1, route.line - 1 + HANDLER_LINES).join('\n'));
}

/** Findings for unguarded routes, from JavaScript or Python route lists. */
export function routeFindings(file, lines, routes) {
  return routes
    .filter((r) => !r.guarded && !isSignUp(r, lines))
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
