// Reliability, maintainability and language-level security checks.
// JS/TS get AST checks; every language gets line-based checks.
import { walk, isFunction } from './ast.js';
import { parseSource, isTestFile } from './source.js';

const LONG_FILE = 500;
const HUGE_FILE = 1000;
const LONG_FUNCTION = 80;
const LONG_COMPONENT = 150;
const DEEP_NESTING = 5;

const f = (ruleId, category, severity, file, line, message) => ({ ruleId, category, severity, file, line, message });
const NESTING = new Set(['IfStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement', 'SwitchStatement', 'TryStatement']);

const isConsoleCall = (s) =>
  s?.type === 'ExpressionStatement' && s.expression?.type === 'CallExpression' && s.expression.callee?.type === 'MemberExpression' && s.expression.callee.object?.name === 'console';

function functionName(node, ancestors) {
  if (node.id?.name) return node.id.name;
  const parent = ancestors[ancestors.length - 1];
  if (parent?.type === 'VariableDeclarator' && parent.id?.name) return parent.id.name;
  if ((parent?.type === 'Property' || parent?.type === 'MethodDefinition') && parent.key?.name) return parent.key.name;
  return 'anonymous function';
}

function astChecks(file, parsed) {
  const out = [];
  const test = isTestFile(file);
  // React components are mostly markup, so they get a longer allowance.
  const component = /\.[jt]sx$/i.test(file);
  walk(parsed.ast, (node, ancestors) => {
    const line = node.loc?.start.line ?? 1;
    if (node.type === 'CatchClause') {
      const body = node.body?.body ?? [];
      // A comment inside the block ("storage can be blocked, ignore") means the author chose this.
      const explained = /\/\/|\/\*/.test(parsed.code.slice(node.body.start, node.body.end));
      if (body.length === 0 && !test && !explained) out.push(f('empty-catch', 'reliability', 'medium', file, line, 'Empty catch block: errors here vanish silently, which makes bugs very hard to find.'));
      else if (!test && body.length > 0 && body.every(isConsoleCall)) out.push(f('swallowed-error', 'reliability', 'low', file, line, 'This catch only logs the error and carries on, so callers never learn the operation failed.'));
    }
    if (node.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'eval' && !test) {
      const input = USER_INPUT.test(parsed.code.slice(node.start, node.end));
      out.push(
        input
          ? f('eval-call', 'security', 'critical', file, line, 'eval() runs user input as code: anyone can run any code on your server or page.')
          : f('eval-call', 'security', 'medium', file, line, 'eval() runs a string as code. If any part of it ever comes from a user, they can run anything.'),
      );
    }
    if (node.type === 'NewExpression' && node.callee?.name === 'Function' && !test) {
      out.push(f('eval-call', 'security', 'medium', file, line, 'new Function() turns a string into code, with the same risks as eval().'));
    }
    if (node.type === 'AssignmentExpression' && node.left?.type === 'MemberExpression' && ['innerHTML', 'outerHTML'].includes(node.left.property?.name) && node.right?.type !== 'Literal' && !test) {
      out.push(f('unsafe-html', 'security', 'medium', file, line, `Setting ${node.left.property.name} from a variable can let attackers inject scripts (XSS). Use textContent or sanitize first.`));
    }
    if (isFunction(node) && node.loc && !test) {
      const lines = node.loc.end.line - node.loc.start.line + 1;
      if (lines > (component ? LONG_COMPONENT : LONG_FUNCTION)) out.push(f('long-function', 'maintainability', 'low', file, line, `${functionName(node, ancestors)} is ${lines} lines long. Functions this size are hard to read and test; split it up.`));
    }
    if (NESTING.has(node.type) && !test) {
      const depth = ancestors.filter((a) => NESTING.has(a.type)).length + 1;
      const parent = ancestors[ancestors.length - 1];
      const elseIf = node.type === 'IfStatement' && parent?.type === 'IfStatement' && parent.alternate === node;
      if (depth === DEEP_NESTING + 1 && !elseIf) out.push(f('deep-nesting', 'maintainability', 'low', file, line, `Code nested ${depth} levels deep. Early returns or helper functions would flatten it.`));
    }
  });
  return out;
}

const PY_BARE_EXCEPT = /^\s*except\s*:/;
// Optional imports and iterator ends are routinely ignored on purpose.
const PY_IDIOM_EXCEPT = /^\s*except\s*\(?\s*(?:ImportError|ModuleNotFoundError|StopIteration|KeyboardInterrupt|FileNotFoundError)\b/;
const PY_USER_INPUT = /\brequest\.|\binput\(|sys\.argv|\bform\[|\bargs\.get\(|\bparams\b/;
const USER_INPUT = /\breq(?:uest)?\.(?:body|query|params|headers|cookies)|location\.(?:hash|search)|\bprompt\(/;
const PY_PASS_EXCEPT = /^\s*except(?:\s+[\w.(), ]+)?(?:\s+as\s+\w+)?\s*:\s*(?:pass|\.\.\.)\s*$/;

function lineChecks(file, content, lang) {
  const out = [];
  const lines = content.split(/\r?\n/);
  const test = isTestFile(file);
  let todos = 0;
  let debug = 0;
  let tsSuppress = 0;
  let anyCount = 0;
  lines.forEach((text, i) => {
    const line = i + 1;
    if (/\b(?:TODO|FIXME|HACK|XXX)\b/.test(text)) todos++;
    if (lang === 'Python') {
      const next = lines[i + 1] ?? '';
      // "pass  # reason" or a comment line in the block means the author chose to ignore it.
      const explained = /#/.test(text.replace(/^[^#]*:/, '')) || /#/.test(next) || /^\s*#/.test(lines[i + 1] ?? '');
      const swallowed = !explained && (PY_PASS_EXCEPT.test(text) || (/^\s*except\b[^:]*:\s*$/.test(text) && /^\s*pass\s*$/.test(next)));
      if (!test && swallowed && !PY_IDIOM_EXCEPT.test(text)) {
        out.push(f('empty-catch', 'reliability', 'medium', file, line, 'This except block does nothing, so errors disappear silently.'));
      } else if (!test && !swallowed && PY_BARE_EXCEPT.test(text)) {
        out.push(f('bare-except', 'reliability', 'low', file, line, 'A bare "except:" also catches Ctrl+C and system exits. Catch a specific exception.'));
      }
      if (!test && /(?<![\w.])(?:eval|exec)\s*\(/.test(text) && !/^\s*#/.test(text)) {
        out.push(
          PY_USER_INPUT.test(text)
            ? f('eval-call', 'security', 'critical', file, line, 'eval()/exec() runs user input as code: anyone can run any code.')
            : f('eval-call', 'security', 'medium', file, line, 'eval()/exec() runs a string as code. If any part of it ever comes from a user, they can run anything.'),
        );
      }
      if (/subprocess\.\w+\([^)]*shell\s*=\s*True/.test(text)) out.push(f('shell-injection', 'security', 'high', file, line, 'shell=True passes the command through a shell; any user input in it can run extra commands.'));
      if (/\bpickle\.loads?\(|\byaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)/.test(text)) out.push(f('unsafe-deserialize', 'security', 'medium', file, line, 'Loading pickle or unsafe YAML from untrusted data can run arbitrary code.'));
      if (!test && /^\s*print\(/.test(text)) debug++;
    }
    if (lang === 'JavaScript' || lang === 'TypeScript') {
      if (!test && /^\s*console\.(?:log|debug)\(/.test(text)) debug++;
      if (/\/\/\s*@ts-(?:ignore|nocheck)/.test(text)) tsSuppress++;
      if (lang === 'TypeScript') anyCount += (text.match(/:\s*any\b|\bas\s+any\b|<any>/g) ?? []).length;
      if (!test && /\bdangerouslySetInnerHTML\s*[=:]/.test(text)) out.push(f('unsafe-html', 'security', 'medium', file, line, 'dangerouslySetInnerHTML renders raw HTML; unsanitized input here allows script injection (XSS).'));
    }
  });

  if (!test && lines.length > LONG_FILE) {
    const huge = lines.length > HUGE_FILE;
    out.push(f(huge ? 'huge-file' : 'long-file', 'maintainability', huge ? 'medium' : 'low', file, 1, `${lines.length} lines in one file. Files this long usually mix several jobs; split them by responsibility.`));
  }
  if (todos >= 5) out.push(f('todo-pile', 'maintainability', 'low', file, 1, `${todos} TODO/FIXME/HACK notes in one file: unfinished work that was shipped anyway.`));
  // A command-line tool prints on purpose: console output is its interface.
  const cli = /(?:^|\/)(?:cli\.[cm]?[jt]s|bin\/[^/]+)$/i.test(file) || content.startsWith('#!');
  if (debug >= 5 && !cli) out.push(f('debug-leftovers', 'maintainability', 'low', file, 1, `${debug} leftover debug prints (console.log / print). Use a logger or remove them.`));
  if (tsSuppress >= 3) out.push(f('ts-suppressed', 'maintainability', 'low', file, 1, `${tsSuppress} @ts-ignore/@ts-nocheck comments: type errors are being silenced instead of fixed.`));
  if (!test && anyCount >= 10) out.push(f('any-overuse', 'maintainability', 'low', file, 1, `"any" used ${anyCount} times, which switches off TypeScript's checks for those values.`));
  return out;
}

/** Runs every quality check on one source file. */
export function checkQuality(file, content, lang) {
  const out = lineChecks(file, content, lang);
  const parsed = parseSource(file, content);
  if (parsed) out.push(...astChecks(file, parsed));
  return out;
}
