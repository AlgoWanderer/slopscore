// Python checks that follow request data (or formatted text) into a risky call: eval/exec,
// pickle-style deserializers, server-side request forgery, shell commands run through subprocess
// with shell=True, and server-side template injection. Line-based, on the statements of statements.js; `taints` comes from
// requestTaint, so a variable counts as request data when any assignment to it uses some.
import { callArgs, stringsIn } from './statements.js';

const HTTP_SINK = /\b(?:requests|httpx|session|urllib\.request|urllib2|urllib3)\.(?:get|post|put|patch|delete|head|request|urlopen)\s*\(|(?<![.\w])urlopen\s*\(/g;
const SUBPROCESS = /\bsubprocess\.(?:Popen|run|call|check_output|check_call|getoutput|getstatusoutput)\s*\(/g;
const ALWAYS_SHELL = /getoutput|getstatusoutput/;
// A URL whose scheme and host are fixed text: request data can only reach its path or query.
const FIXED_HOST = /^https?:\/\/[^/{}%]+\//i;
// Template engines that compile a string: Flask's render_template_string, Jinja2 and Django Template().
const TEMPLATE_SINK = /\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\.from_string\s*\(|(?<![.\w])Template\s*\(/g;
const IMPORTS_TEMPLATE = /^\s*from\s+(?:jinja2|django\.template)\s+import\s+[^\n]*\bTemplate\b/m;
// Text built by formatting: '...' % x, '...'.format(x), f'...{x}', or '...' + x.
const FORMATTED = /\$S\d+\s*%|\.format\s*\(|\$F\d+|\$S\d+\s*\+\s*[\w(]|[\w)]\s*\+\s*\$S\d+/;
const ONLY_LITERAL = /^\s*\$S\d+\s*$/;

const CODE_EVAL = /(?<![.\w])(?:eval|exec)\s*\(/g;
// Loaders that can run code hidden in the data: pickle, marshal, and yaml.load without a safe loader.
const DESERIALIZE = /\b(?:pickle|cPickle|dill|marshal)\.loads?\s*\(|\byaml\.(?:load|load_all|unsafe_load)\s*\(/g;
const SAFE_YAML = /Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe|Base)Loader/;

const make = (ruleId, severity, file, s, snippet, message) => ({ ruleId, category: 'security', severity, file, line: s.line, snippet: snippet(s.line), message });

/** The right-hand side of the last plain assignment to `name` before statement `k`. */
function assignedBefore(stmts, k, name) {
  const re = new RegExp(`^${name}\\s*=\\s*([\\s\\S]+)$`);
  for (let i = k - 1; i >= 0; i--) {
    const m = re.exec(stmts[i].code);
    if (m) return { rhs: m[1], strings: stmts[i].strings, line: stmts[i].line };
  }
  return null;
}

function ssrf(s, taints, dbSession) {
  return [...s.code.matchAll(HTTP_SINK)].some((m) => {
    // session.get(Item, id) / session.delete(item) on a SQLAlchemy or SQLModel session is a database call.
    if (dbSession && /^session\./.test(m[0])) return false;
    const url = callArgs(s.code, m.index + m[0].length - 1)[0] ?? '';
    if (/^\s*\$[SF]\d+/.test(url) && FIXED_HOST.test(stringsIn(url, s.strings)[0] ?? '')) return false;
    return taints(url, s.strings, s.line);
  });
}

/** True when a call matched by `re` gets request data as its first argument. */
const firstArgTainted = (s, re, taints) => [...s.code.matchAll(re)].some((m) => taints(callArgs(s.code, m.index + m[0].length - 1)[0] ?? '', s.strings, s.line));

function subprocessShell(s, taints) {
  return [...s.code.matchAll(SUBPROCESS)].some((m) => {
    const args = callArgs(s.code, m.index + m[0].length - 1);
    const viaShell = ALWAYS_SHELL.test(m[0]) || args.some((a) => /^\s*shell\s*=\s*True\b/.test(a));
    return viaShell && taints(args[0] ?? '', s.strings, s.line);
  });
}

/** 'critical' when request data reaches the template text, 'high' when it is built by formatting, else null. */
function templateSource(stmts, k, taints, usesTemplateClass) {
  const s = stmts[k];
  let worst = null;
  for (const m of s.code.matchAll(TEMPLATE_SINK)) {
    if (/^Template/.test(m[0]) && !usesTemplateClass) continue;
    const arg = callArgs(s.code, m.index + m[0].length - 1)[0] ?? '';
    if (!arg.trim() || ONLY_LITERAL.test(arg)) continue;
    const name = /^\s*(\w+)\s*$/.exec(arg)?.[1];
    const source = name ? assignedBefore(stmts, k, name) : { rhs: arg, strings: s.strings };
    // open(path).read() is a file's text, even when the request picked which file.
    if (source && /^\s*open\s*\([\s\S]*\)\s*\.read\(\s*\)\s*$|\.read_text\(\s*\)\s*$/.test(source.rhs)) continue;
    if (taints(arg, s.strings, s.line)) return 'critical';
    if (source && taints(source.rhs, source.strings, source.line ?? s.line)) return 'critical';
    if (source && FORMATTED.test(source.rhs)) worst = 'high';
  }
  return worst;
}

/**
 * @param {string} file
 * @param {string} content
 * @param {ReturnType<import('./statements.js').statements>} stmts
 * @param {(code:string, strings:object[]) => boolean} taints
 * @param {(line:number) => string} snippet
 */
export function findPythonFlows(file, content, stmts, taints, snippet, inRoute = () => false) {
  const out = [];
  const usesTemplateClass = IMPORTS_TEMPLATE.test(content);
  const flask = /^\s*(?:from\s+flask\s+import|import\s+flask)\b/m.test(content);
  const dbSession = /\b(?:sqlalchemy|sqlmodel)\b|\bsession\.(?:add|commit|exec|execute|query|flush|refresh|rollback)\(/.test(content);
  stmts.forEach((s, k) => {
    if (ssrf(s, taints, dbSession)) out.push(make('ssrf', 'high', file, s, snippet, 'The server fetches a URL taken from the request. A user can point it at internal services or cloud metadata; allow only known hosts.'));
    if (!/^\s*(?:async\s+)?def\s/.test(s.code) && firstArgTainted(s, CODE_EVAL, taints)) out.push(make('eval-call', 'critical', file, s, snippet, 'eval()/exec() runs request data as code: anyone can run any code on the server.'));
    if (!SAFE_YAML.test(s.code) && firstArgTainted(s, DESERIALIZE, taints)) out.push(make('unsafe-deserialize', 'critical', file, s, snippet, 'Request data is loaded with a deserializer that can run code hidden in it (pickle, marshal or yaml.load). Use JSON, or yaml.safe_load.'));
    if (subprocessShell(s, taints)) out.push(make('shell-injection', 'high', file, s, snippet, 'A command built from request data runs through the shell (shell=True). Characters like ; or && let a user run any command; pass an argument list without shell=True.'));
    const tpl = templateSource(stmts, k, taints, usesTemplateClass);
    if (tpl === 'critical') out.push(make('template-injection', 'critical', file, s, snippet, 'Request data becomes part of a template\'s source. Template syntax like {{ ... }} then runs on the server; pass user text as a template variable instead.'));
    if (tpl === 'high') out.push(make('template-injection', 'high', file, s, snippet, 'A template\'s source is built by string formatting. Any user text in it is run as template code; keep the template fixed and pass values as variables.'));
    if (!tpl && reflected(s, taints, flask && inRoute(s.line))) out.push(make('xss', 'medium', file, s, snippet, 'Request data is formatted straight into an HTML response, so it can carry a script (XSS). Render it with a template, which escapes it, or escape it first.'));
  });
  return out;
}

// HttpResponse(...) and make_response(...) send HTML; so does a string a Flask view returns.
const HTML_RESPONSE = /\b(?:HttpResponse|make_response)\s*\(/g;
const ESCAPED = /\b(?:escape|html\.escape|markupsafe\.escape|jsonify|json\.dumps|format_html)\s*\(/;

/** Request data formatted (%, .format, f-string, +) into a response body. */
function reflected(s, taints, flask) {
  const bodies = [...s.code.matchAll(HTML_RESPONSE)].map((m) => callArgs(s.code, m.index + m[0].length - 1)[0] ?? '');
  // A returned string: `return f"<p>{name}</p>"` or `return "<p>%s</p>" % name` (not send_file(...)).
  if (flask && /^return\s+\(?\s*\$[SF]\d+/.test(s.code)) bodies.push(s.code.replace(/^return\s+/, '').split(/,\s*\d{3}\b/)[0]);
  return bodies.some((b) => /\$F\d+|%|\.format\s*\(|\+/.test(b) && !ESCAPED.test(b) && taints(b, s.strings, s.line));
}
