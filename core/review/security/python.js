// The Python security review: SQL built by string formatting reaching a query, request data
// reaching a shell, and Flask / FastAPI routes without a login check. It reads statements,
// decorators and indentation (statements.js), not a full syntax tree. Like routes.js, routes are
// collected per file and judged once every file is read, because login decorators and FastAPI
// dependencies are usually defined in another module.
import { posix } from 'node:path';
import { statements, callArgs, stringsIn, namesPattern } from './statements.js';
import { builtSqlCalls, builtSqlFinding, requestTaint } from './stringSql.js';
import { AUTH_NAME } from './guards.js';
import { findPythonFlows } from './pyflows.js';
import { isPublicPath, MUTATING } from './routes.js';
import { findNamedSecrets } from './secrets.js';

// Request data in Flask, Django, FastAPI/Starlette and aiohttp handlers.
const REQUEST = /\brequest\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|FILES|COOKIES|query_params|path_params|match_info|query|body|get_json|post|stream|url|full_path|referrer)\b/;
// Query calls, and SQLAlchemy's text() wherever it is used (`.filter(text(...))`).
const SQL_SINK = /\.(?:execute|executemany|executescript|mogrify|raw)\s*\(|(?<![\w.])(?:sa\.|sqlalchemy\.)?text\s*\(/g;
const SHELL_SINK = /\bos\.(?:system|popen)\s*\(/g;
// @app.route('/x'), @bp.post('/x'), @router.get('/x')
const ROUTE = /^@(\w+)\.(route|api_route|get|post|put|patch|delete)\s*\(\s*\$S(\d+)/;
const BEFORE_REQUEST = /^@(\w+)\.before_(?:app_)?request\b/;
const DEF = /^(?:async\s+)?def\s+(\w+)\s*\(([^)]*)/;
// FastAPI dependencies: Depends(get_current_user), Security(...); and aliases of them:
// CurrentUser = Annotated[User, Depends(get_current_user)]
const DEPENDS = /\b(?:Depends|Security)\(\s*([\w.]+)/g;
const ALIAS = /^(\w+)\s*=\s*Annotated\[.*\b(?:Depends|Security)\(\s*([\w.]+)/;
// Names of dependencies from packages, which cannot be read (fastapi-users' current_user...).
const DEPENDENCY_NAME = new RegExp(`${AUTH_NAME.source}|current_\\w*user|get_\\w*user`, 'i');
// In a view: the logged-in user, the Authorization header, or refusing with 401/403 (abort(401),
// `return ..., 403`, status=403). Read from the source text, strings included.
const INLINE_AUTH = /current_user\.is_(?:authenticated|anonymous)|\babort\(\s*40[13]\b|,\s*40[13]\s*(?:$|\n|\))|\bstatus(?:_code)?\s*=\s*40[13]\b|request\.headers(?:\.get\(|\[)\s*['"]authorization|session\[\s*['"]\w*user|session\.get\(\s*['"]\w*user|\bg\.user\b|request\.user\.is_authenticated|verify_jwt_in_request\(|get_jwt_identity\(|HTTP_40[13]|\bUnauthori[sz]ed\b|\bForbidden\b/i;
// In a decorator, dependency or before_request hook: the checks above, a token check, or a redirect to login.
const GUARD_BODY = new RegExp(`${INLINE_AUTH.source}|jwt\\.decode\\(|verify_\\w*token|authorization|\\b40[13]\\b|redirect\\([^)]*login`, 'i');

/**
 * Functions with their decorators, parameter types and source text. Body = the following, more
 * indented statements; `text` runs from the first decorator to the end of the body.
 */
function functionsOf(stmts, lines) {
  const out = [];
  stmts.forEach((s, k) => {
    const def = DEF.exec(s.code);
    if (!def) return;
    let end = k + 1;
    while (end < stmts.length && stmts[end].indent > s.indent) end++;
    const lastLine = end < stmts.length ? stmts[end].line - 1 : lines.length;
    const decorators = [];
    for (let d = k - 1; d >= 0 && stmts[d].indent === s.indent && stmts[d].code.startsWith('@'); d--) decorators.unshift(stmts[d]);
    const firstLine = decorators[0]?.line ?? s.line;
    // `current_user: CurrentUser` -> CurrentUser
    const types = [...def[2].matchAll(/\w+\s*:\s*([\w.]+)/g)].map((m) => m[1]);
    out.push({ name: def[1], line: s.line, decorators, types, body: lines.slice(s.line - 1, lastLine).join('\n'), text: lines.slice(firstLine - 1, lastLine).join('\n') });
  });
  return out;
}

// Handler parameters the framework fills with something other than request data.
const NOT_FROM_REQUEST = /^(?:self|cls|request|req|db|session|conn|background_tasks|response|websocket)$/;
const NOT_FROM_REQUEST_TYPE = /\b(?:Request|Response|Session|AsyncSession|BackgroundTasks|WebSocket|Connection)\b|\b(?:Depends|Security)\(/;

/**
 * Parameters of route handlers: FastAPI fills them from the query string, path and body, Flask
 * from the path (`/<name>`). Each is request data, but only inside its own function.
 * @returns {{from:number, to:number, re:RegExp}[]}
 */
function handlerParams(stmts, django = false) {
  const out = [];
  stmts.forEach((s, k) => {
    if (!DEF.test(s.code)) return;
    let d = k - 1;
    let route = false;
    for (; d >= 0 && stmts[d].indent === s.indent && stmts[d].code.startsWith('@'); d--) route ||= ROUTE.test(stmts[d].code);
    let list = callArgs(s.code, s.code.indexOf('('));
    // GraphQL resolvers (graphene, strawberry): every argument after `info` comes from the query.
    const info = list.findIndex((p) => /^info\b/.test(p));
    if (!route && info >= 0 && /^(?:resolve_\w+|mutate)$/.test(DEF.exec(s.code)[1])) {
      route = true;
      list = list.slice(info + 1);
    }
    // Django views, def detail(request, question_id): the URL pattern fills what follows `request`.
    const req = list.findIndex((p) => /^request\b/.test(p));
    if (!route && django && req >= 0 && req <= 1 && list.length > req + 1) {
      route = true;
      list = list.slice(req + 1);
    }
    if (!route) return;
    const names = new Set();
    for (const p of list) {
      const name = /^\*{0,2}(\w+)/.exec(p)?.[1];
      if (name && !NOT_FROM_REQUEST.test(name) && !NOT_FROM_REQUEST_TYPE.test(p)) names.add(name);
    }
    let end = k + 1;
    while (end < stmts.length && stmts[end].indent > s.indent) end++;
    const re = namesPattern(names);
    out.push({ from: s.line, to: end < stmts.length ? stmts[end].line - 1 : Infinity, re });
  });
  return out;
}

/**
 * Classes with their base classes and the dependencies their class-level attributes declare
 * (`user: PrivateUser = Depends(get_admin_user)`), which FastAPI class-based views apply to every
 * route method.
 */
function classesOf(stmts) {
  const classes = new Map();
  stmts.forEach((s, k) => {
    const m = /^class\s+(\w+)\s*(?:\(([^)]*)\))?\s*:/.exec(s.code);
    if (!m) return;
    const bases = (m[2] ?? '').split(',').map((b) => b.trim()).filter((b) => /^[\w.]+$/.test(b));
    const deps = [];
    for (let j = k + 1; j < stmts.length && stmts[j].indent > s.indent; j++) {
      const t = stmts[j];
      if (t.indent !== stmts[k + 1].indent || /^(?:@|(?:async\s+)?def\s)/.test(t.code)) continue;
      for (const d of t.code.matchAll(DEPENDS)) deps.push(d[1]);
    }
    classes.set(m[1], { bases, deps, line: s.line, indent: s.indent });
  });
  return classes;
}

/** `from .auth import login_required as lr` and `import auth`: local name -> { module, name }. */
function importsOf(stmts) {
  const imports = new Map();
  for (const { code } of stmts) {
    const from = /^from\s+(\.*[\w.]*)\s+import\s+\(?([^)]*)\)?$/.exec(code);
    if (from) {
      for (const part of from[2].split(',')) {
        const [name, alias] = part.trim().split(/\s+as\s+/);
        if (name && name !== '*') imports.set(alias ?? name, { module: from[1], name });
        // `from .base import *`: kept under a key no Python name can have, for classGuarded.
        if (name === '*') imports.set(`*${from[1]}`, { module: from[1], name: '*' });
      }
    }
    const plain = /^import\s+([\w.]+)(?:\s+as\s+(\w+))?$/.exec(code);
    if (plain) imports.set(plain[2] ?? plain[1], { module: plain[1], name: '*' });
  }
  return imports;
}

/** The HTTP verb a route decorator answers; a route that accepts any data-changing method counts as that. */
function routeVerb(kind, decorator) {
  if (kind !== 'route' && kind !== 'api_route') return kind;
  const methods = stringsIn(decorator.code, decorator.strings).map((t) => t.toLowerCase());
  return methods.find((m) => MUTATING.has(m)) ?? 'get';
}

/**
 * SQL and shell findings for one Python file, plus what its routes need to be judged later.
 * @returns {{findings:object[], routes:object[], guards:{defs:Map<string,boolean>, aliases:Map<string,string>, imports:Map}}}
 *   guards.defs: function name -> whether its body checks the user; guards.aliases: FastAPI
 *   dependency aliases -> the function they depend on
 */
export function collectPython(file, content) {
  const lines = content.split(/\r?\n/);
  const stmts = statements(content, 'python');
  const snippet = (line) => (lines[line - 1] ?? '').trim().slice(0, 300);
  const params = handlerParams(stmts, /(?:^|\/)views(?:\.py$|\/)/.test(file));
  const findings = builtSqlCalls(stmts, { lang: 'python', request: REQUEST, sink: SQL_SINK, params }).map((hit) => builtSqlFinding(file, hit, snippet(hit.line)));

  const taints = requestTaint(stmts, { lang: 'python', request: REQUEST, params });
  for (const s of stmts) {
    const args = [...s.code.matchAll(SHELL_SINK)].map((m) => callArgs(s.code, m.index + m[0].length - 1)[0] ?? '');
    if (args.some((a) => taints(a, s.strings, s.line))) {
      findings.push({ ruleId: 'shell-injection', category: 'security', severity: 'high', file, line: s.line, snippet: snippet(s.line), message: 'A shell command is built from request data. Characters like ; or && let a user run any command; use subprocess.run with an argument list.' });
    } else if (args.some((a) => /[A-Za-z_]/.test(a.replace(/\$S\d+/g, '')))) {
      // A command from a value passed in (`def run_cmd(cmd): os.popen(cmd)`): worth a look, and
      // sqlLinks.js raises it when a caller passes request data.
      findings.push({ ruleId: 'shell-injection', category: 'security', severity: 'low', file, line: s.line, snippet: snippet(s.line), message: 'A shell command is built from a value that is not fixed text. If any part of it can come from a user, they can run any command; use subprocess.run with an argument list.' });
    }
  }
  findings.push(...findPythonFlows(file, content, stmts, taints, snippet, (line) => params.some((p) => line >= p.from && line <= p.to)), ...findNamedSecrets(file, stmts, lines));

  const functions = functionsOf(stmts, lines);
  const defs = new Map(functions.map((f) => [f.name, GUARD_BODY.test(f.body)]));
  const aliases = new Map(stmts.map((s) => ALIAS.exec(s.code)).filter(Boolean).map((m) => [m[1], m[2]]));
  // `@bp.before_request` that checks the user guards every route of that blueprint or app.
  const guardedObjects = new Set();
  for (const f of functions) {
    const hook = f.decorators.map((d) => BEFORE_REQUEST.exec(d.code)?.[1]).find(Boolean);
    if (hook && GUARD_BODY.test(f.body)) guardedObjects.add(hook);
  }

  const classes = classesOf(stmts);
  const classAt = (line, indent) => [...classes].filter(([, c]) => c.line < line && c.indent < indent).sort((a, b) => b[1].line - a[1].line)[0]?.[0];
  const routes = [];
  for (const f of functions) {
    const def = stmts.find((s) => s.line === f.line);
    const decorators = f.decorators.filter((d) => !ROUTE.test(d.code)).map((d) => /^@([\w.]+)/.exec(d.code)?.[1]).filter(Boolean);
    const dependencies = [...f.text.matchAll(DEPENDS)].map((m) => m[1]);
    for (const d of f.decorators) {
      const m = ROUTE.exec(d.code);
      const path = m && d.strings[Number(m[3])]?.text;
      if (!path?.startsWith('/')) continue;
      const verb = routeVerb(m[2], d);
      if (isPublicPath(path, verb)) continue;
      routes.push({ verb, path, line: d.line, decorators, dependencies, types: f.types, cls: def.indent > 0 ? classAt(f.line, def.indent) : undefined, inline: guardedObjects.has(m[1]) || INLINE_AUTH.test(f.body) });
    }
  }
  return { findings, routes, guards: { defs, aliases, classes, imports: importsOf(stmts) } };
}

/** The repository file a Python module name points at, among the files that were read. */
function moduleFile(fromFile, module, files) {
  const dots = /^\.*/.exec(module)[0].length;
  const rest = module.slice(dots).replace(/\./g, '/');
  if (dots > 0) {
    let dir = posix.dirname(fromFile);
    for (let i = 1; i < dots; i++) dir = posix.dirname(dir);
    const base = posix.join(dir, rest);
    return [`${base}.py`, `${base}/__init__.py`].find((p) => files.has(p)) ?? null;
  }
  const candidates = [`${rest}.py`, `${rest}/__init__.py`];
  for (const f of files.keys()) if (candidates.some((c) => f === c || f.endsWith(`/${c}`))) return f;
  return null;
}

/**
 * Judges a file's routes once every Python file is known. A decorator or dependency defined in the
 * repository counts only if its body checks the user, following imports and FastAPI aliases;
 * one from a package (flask_login's login_required, flask_jwt_extended's jwt_required...) cannot
 * be read, so its name decides.
 * @param {Map<string, {defs, aliases, imports}>} index guards per Python file (collectPython)
 * @returns {{verb,path,line,guarded}[]}
 */
export function resolvePythonRoutes(file, { routes }, index) {
  // true/false when the name leads to a function in the repository, undefined when it does not.
  const known = (path, name, depth = 0) => {
    const entry = index.get(path);
    if (!entry || depth > 4) return undefined;
    const [head, ...rest] = name.split('.');
    const imp = entry.imports.get(head);
    const follow = (module, target) => {
      const next = moduleFile(path, module, index);
      return next ? known(next, target, depth + 1) : undefined;
    };
    if (rest.length > 0) return imp?.name === '*' ? follow(imp.module, rest.at(-1)) : undefined;
    if (entry.defs.has(name)) return entry.defs.get(name);
    if (entry.aliases.has(name)) return known(path, entry.aliases.get(name), depth + 1);
    return imp && imp.name !== '*' ? follow(imp.module, imp.name) : undefined;
  };
  // A class-based view is guarded when its class or a base class declares a login dependency.
  const classGuarded = (path, name, depth = 0) => {
    const entry = index.get(path);
    if (!entry || depth > 12) return false;
    const [head, ...rest] = name.split('.');
    const c = rest.length === 0 ? entry.classes?.get(name) : undefined;
    if (c) return c.deps.some((d) => known(path, d) ?? DEPENDENCY_NAME.test(d)) || c.bases.some((b) => classGuarded(path, b, depth + 1));
    const imp = entry.imports.get(head);
    if (!imp && rest.length === 0) {
      // Maybe it comes in through `from .base import *`.
      const stars = [...entry.imports.keys()].filter((k) => k.startsWith('*')).map((k) => moduleFile(path, k.slice(1), index));
      return stars.some((next) => next && classGuarded(next, name, depth + 1));
    }
    const next = imp && moduleFile(path, imp.module, index);
    return next ? classGuarded(next, imp.name === '*' ? rest.at(-1) : imp.name, depth + 1) : false;
  };
  return routes.map((r) => ({
    verb: r.verb,
    path: r.path,
    line: r.line,
    guarded:
      r.inline ||
      r.decorators.some((d) => known(file, d) ?? AUTH_NAME.test(d)) ||
      r.dependencies.some((d) => known(file, d) ?? DEPENDENCY_NAME.test(d)) ||
      // A parameter typed with a dependency alias (current_user: CurrentUser) counts only when it leads to a check.
      r.types.some((t) => known(file, t) === true) ||
      (r.cls !== undefined && classGuarded(file, r.cls)),
  }));
}
