// SQL glued together inside a helper (`def get_user(username): ... f"... '{username}'"`) is reported
// at medium: the helper alone cannot show where its values come from. This follows the helper's
// callers, in any file, and raises the finding to critical when a caller passes request data into a
// parameter the SQL uses. Line-based, for JavaScript/TypeScript, Python and Go.

// Request data in an expression. Route parameters are added per caller (see routeParams).
const REQUEST = /\breq\.(?:body|query|params|cookies|headers)\b|\brequest\.(?:args|form|json|values|files|cookies|headers|match_info|query|query_params|path_params|get_json|data|POST|GET|rel_url|post\(|text\()|\br\.(?:FormValue|PostFormValue|URL\.Query|Form\b|PostForm)|\bmux\.Vars\(|\b(?:c|ctx)\.(?:Param|Query|PostForm|FormValue|DefaultQuery|QueryParam|Params)\(/;
// A value passed through one of these is a number or an id, not SQL text.
const CLEANED = /^\s*(?:await\s+)?(?:int|float|bool|Number|parseInt|parseFloat|strconv\.(?:Atoi|ParseInt|ParseFloat|ParseBool)|uuid\.UUID|UUID)\s*\(/;
const DEFINITION = [
  /^\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)/, // Python
  /^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(([^)]*)/, // Go
  /\bfunction\s+(\w+)\s*\(([^)]*)/, // JS function
  /\b(\w+)\s*[:=]\s*(?:async\s+)?(?:function\s*)?\(([^)]*)\)\s*(?:=>|\{)/, // JS arrow or method property
  /^\s*(?:static\s+)?(?:async\s+)?(\w+)\s*\(([^)]*)\)\s*\{/, // JS class method
];
const NOT_A_NAME = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'with']);
// Names shared by countless objects: a call only counts when its receiver names the helper's class or file.
const COMMON = new Set(['get', 'find', 'all', 'one', 'first', 'create', 'update', 'delete', 'remove', 'insert', 'save', 'add', 'set', 'query', 'run', 'execute', 'exec', 'list', 'search', 'count', 'load', 'fetch', 'post', 'put', 'handle']);
const RECEIVER_PARAMS = new Set(['self', 'cls', 'this']);
const SEARCH_LINES = 150;

/** The function a line sits in: { name, params, line } or null. */
function enclosing(lines, index) {
  for (let i = index; i >= 0 && i > index - SEARCH_LINES; i--) {
    for (const re of DEFINITION) {
      const m = lines[i].match(re);
      if (m && !NOT_A_NAME.has(m[1])) return { name: m[1], params: paramNames(m[2]), line: i };
    }
  }
  return null;
}

// FastAPI fills `user = Depends(current_user)` itself, not from the request.
const paramNames = (text) => text.split(',').filter((p) => !/\b(?:Depends|Security)\(/.test(p)).map((p) => p.trim().replace(/^\*+|^\.\.\./, '').split(/[\s:=]/)[0]).filter(Boolean);

/** The class a Python or JS method belongs to, or null. */
function className(lines, defLine) {
  const indent = lines[defLine].match(/^\s*/)[0].length;
  if (!indent) return null;
  for (let i = defLine - 1; i >= 0; i--) {
    const m = lines[i].match(/^(\s*)(?:export\s+)?class\s+(\w+)/);
    if (m && m[1].length < indent) return m[2];
  }
  return null;
}

/** The text inside a call's parentheses, starting at `open` (the index of "("), over a few lines. */
function callArgs(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return text.slice(open + 1, i);
  }
  return null;
}

/**
 * The query line up to the end of the SQL argument: in `db.QueryRow("... WHERE "+condition, value)`
 * the value after the comma is a bound parameter, not part of the SQL.
 */
function sqlPart(text) {
  const start = text.search(/["'`]/);
  if (start < 0) return text;
  let depth = 0;
  let quote = null;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (--depth < 0) return text.slice(0, i);
    } else if (ch === ',' && depth === 0) return text.slice(0, i);
  }
  return text;
}

function splitArgs(args) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < args.length; i++) {
    const ch = args[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (ch === ',' && depth === 0) {
      out.push(args.slice(start, i).trim());
      start = i + 1;
    }
  }
  if (args.trim()) out.push(args.slice(start).trim());
  return out;
}

const wordIn = (name, text) => new RegExp(`(?<![\\w.$])${name.replace(/\$/g, '\\$')}(?![\\w$])`).test(text);

/** Names holding request data inside the caller, up to the call: assignments, followed in order. */
function taintedNames(lines, from, to, seeds) {
  const tainted = new Set(seeds);
  for (let i = from; i < to; i++) {
    const m = lines[i].match(/^\s*(?:(?:const|let|var)\s+)?([\w$,\s{}[\]]+?)\s*:?=(?!=)\s*(.+)$/);
    if (!m) continue;
    const rhs = m[2];
    if (CLEANED.test(rhs)) continue;
    if (REQUEST.test(rhs) || [...tainted].some((t) => wordIn(t, rhs))) {
      for (const t of m[1].split(/[\s,{}[\]]+/)) if (/^[A-Za-z_$][\w$]*$/.test(t) && t !== 'err' && t !== '_') tainted.add(t);
    }
  }
  return tainted;
}

/** Parameters that are request data by declaration: route path params and OpenAPI operations. */
function routeParams(lines, def, operations) {
  if (operations.has(def.name)) return def.params;
  // GraphQL resolvers (graphene, strawberry): every argument after `info` comes from the query.
  const info = def.params.indexOf('info');
  if (info >= 0 && /^(?:resolve_\w+|mutate)$/.test(def.name)) return def.params.slice(info + 1);
  const decorators = lines.slice(Math.max(0, def.line - 6), def.line).join('\n');
  const names = [...decorators.matchAll(/<(?:\w+:)?(\w+)>|\{(\w+)\}/g)].map((m) => m[1] ?? m[2]);
  if (!/route\(|\.(?:get|post|put|patch|delete)\(/.test(decorators)) return [];
  // A Python handler's parameters are filled from the request (FastAPI: query and body as well as the path).
  const python = /^\s*(?:async\s+)?def\s/.test(lines[def.line]);
  return python ? def.params.filter((p) => !/^(?:self|cls|request|req|db|session|response|background_tasks)$/.test(p)) : names;
}

/**
 * Raises medium SQL findings to critical when a caller passes request data into the helper.
 * @param {object[]} findings all findings so far; changed in place
 * @param {{path:string, content:string}[]} sources own source files
 * @param {{path:string, content:string}[]} files every file (OpenAPI specs name route handlers)
 */
export function linkSqlToRequests(findings, sources, files) {
  const weak = findings.filter((f) => (f.ruleId === 'sql-injection' && f.severity === 'medium') || (f.ruleId === 'shell-injection' && f.severity === 'low'));
  if (!weak.length) return;
  const linesOf = new Map(sources.map((s) => [s.path, s.content.split(/\r?\n/)]));
  const operations = new Set();
  for (const f of files) {
    if (!/\.(?:ya?ml|json)$/i.test(f.path)) continue;
    for (const m of f.content.matchAll(/operationId["']?\s*:\s*["']?([\w.]+)/g)) operations.add(m[1].split('.').at(-1));
  }

  for (const finding of weak) {
    const lines = linesOf.get(finding.file);
    if (!lines) continue;
    const helper = enclosing(lines, finding.line - 1);
    if (!helper) continue;
    const params = helper.params.filter((p) => !RECEIVER_PARAMS.has(p));
    // Parameters the SQL is built from: named between the definition and the query.
    const body = `${lines.slice(helper.line + 1, finding.line - 1).join('\n')}\n${sqlPart(lines[finding.line - 1] ?? '')}`;
    const used = new Set(params.filter((p) => wordIn(p, body)));
    if (!used.size) continue;
    const owner = className(lines, helper.line);
    const fileStem = finding.file.split('/').at(-1).replace(/\.\w+$/, '');
    const link = findCaller({ helper, params, used, owner, fileStem, linesOf, operations });
    if (!link) continue;
    if (finding.ruleId === 'shell-injection') {
      finding.severity = 'high';
      finding.message = `A shell command is built from "${link.param}", and ${link.file}:${link.line} passes request data into it. Characters like ; or && let anyone run any command; use subprocess.run with an argument list.`;
      continue;
    }
    finding.severity = 'critical';
    finding.message = `SQL text is glued together from "${link.param}", and ${link.file}:${link.line} passes request data into it. Anyone can rewrite the query; pass values as query parameters instead.`;
  }
}

function findCaller({ helper, params, used, owner, fileStem, linesOf, operations }) {
  const call = new RegExp(`(?:([\\w$.]+)\\.)?(?<![\\w$])${helper.name}\\s*\\(`, 'g');
  for (const [path, lines] of linesOf) {
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].includes(helper.name)) continue;
      for (const m of lines[i].matchAll(call)) {
        if (DEFINITION.some((re) => re.test(lines[i]))) break;
        const receiver = m[1]?.split('.').at(-1);
        if (COMMON.has(helper.name) && !(receiver && (receiver === owner || receiver === fileStem || receiver === 'self' || receiver === 'this'))) continue;
        const args = callArgs(lines.slice(i, i + 4).join('\n'), lines[i].indexOf('(', m.index + m[0].length - 1));
        if (args === null) continue;
        const caller = enclosing(lines, i - 1);
        const from = caller ? caller.line : Math.max(0, i - 60);
        const tainted = taintedNames(lines, from, i, caller ? routeParams(lines, caller, operations) : []);
        const parts = splitArgs(args);
        for (const [pos, arg] of parts.entries()) {
          const keyword = arg.match(/^(\w+)\s*=(?!=)\s*([\s\S]+)$/);
          const param = keyword ? keyword[1] : params[pos];
          const value = keyword ? keyword[2] : arg;
          if (!param || !used.has(param) || CLEANED.test(value)) continue;
          if (REQUEST.test(value) || [...tainted].some((t) => wordIn(t, value))) return { param, file: path, line: i + 1 };
        }
      }
    }
  }
  return null;
}
