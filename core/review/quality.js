// Reliability, maintainability and language-level security checks.
// JS/TS get AST checks; every language gets line-based checks.
import { walk, isFunction } from './ast.js';
import { parseSource, isTestFile } from './source.js';
import { statements } from './security/statements.js';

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

// Functions whose output is safe to put into HTML: escapeHtml, sanitize, encodeURIComponent, DOMPurify...
const HTML_SAFE_CALL = /escape|sanitize|encode|purify/i;

/**
 * Whether HTML built by this expression is safe: only fixed text, with every changing part passed
 * through an escaping or sanitizing function. `'<b>' + escapeHtml(name) + '</b>'` and
 * `['<div>', '</div>'].join('')` are safe; `'<b>' + name + '</b>'` is not.
 */
export function isSafeHtml(node) {
  switch (node?.type) {
    case 'Literal':
      return true;
    case 'TemplateLiteral':
      return node.expressions.every(isSafeHtml);
    case 'BinaryExpression':
      return node.operator === '+' && isSafeHtml(node.left) && isSafeHtml(node.right);
    case 'ConditionalExpression':
      return isSafeHtml(node.consequent) && isSafeHtml(node.alternate);
    case 'CallExpression': {
      const callee = node.callee;
      const name = callee?.type === 'Identifier' ? callee.name : callee?.type === 'MemberExpression' ? (callee.property?.name ?? '') : '';
      const owner = callee?.type === 'MemberExpression' && callee.object?.type === 'Identifier' ? callee.object.name : '';
      if (HTML_SAFE_CALL.test(name) || HTML_SAFE_CALL.test(owner)) return true;
      // ['<li>', '</li>'].join('')
      if (name === 'join' && callee.object?.type === 'ArrayExpression') return callee.object.elements.every(isSafeHtml) && node.arguments.every(isSafeHtml);
      return false;
    }
    default:
      return false;
  }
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
    if (node.type === 'AssignmentExpression' && node.left?.type === 'MemberExpression' && ['innerHTML', 'outerHTML'].includes(node.left.property?.name) && !isSafeHtml(node.right) && !test) {
      const fromUser = USER_INPUT.test(parsed.code.slice(node.right.start, node.right.end));
      out.push(f('unsafe-html', 'security', fromUser ? 'medium' : 'low', file, line, `Setting ${node.left.property.name} from ${fromUser ? 'user input' : 'a variable'} can let attackers inject scripts (XSS)${fromUser ? '' : ' if the value ever holds user text'}. Use textContent or sanitize first.`));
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
// Ignoring one named exception (`except KeyError: pass`) is a decision; ignoring every error is not.
const PY_BROAD_EXCEPT = /^\s*except\s*(?::|\(?\s*(?:Exception|BaseException)\s*(?:\)|:|\s+as\b))/;
const PY_USER_INPUT = /\brequest\.|\binput\(|sys\.argv|\bform\[|\bargs\.get\(|\bparams\b/;
const USER_INPUT = /\breq(?:uest)?\.(?:body|query|params|headers|cookies)|location\.(?:hash|search)|\bprompt\(/;
const PY_PASS_EXCEPT = /^\s*except(?:\s+[\w.(), ]+)?(?:\s+as\s+\w+)?\s*:\s*(?:pass|\.\.\.)\s*$/;

/**
 * pickle and unsafe YAML loaders run code hidden in the data. Loading a file the program opens
 * (usually its own cache) is low risk; loading bytes from elsewhere (pickle.loads) is not.
 * yaml.load with SafeLoader, CSafeLoader, BaseLoader or FullLoader (safe since PyYAML 5.4) is fine.
 */
export function pythonDeserialize(text, next = '') {
  // A call is often split over two lines: yaml.load(f,\n    Loader=yaml.SafeLoader)
  const call = `${text} ${next}`;
  if (/\byaml\.unsafe_load\(|\byaml\.load\([^)]*Loader\s*=\s*yaml\.(?:Unsafe)?Loader\b/.test(call)) {
    return { severity: 'medium', message: 'This YAML loader can build any Python object, so a crafted file can run code. Use yaml.safe_load.' };
  }
  if (/\byaml\.load\(/.test(text) && !/(?:Safe|CSafe|Base|Full)Loader/.test(call)) {
    return { severity: 'medium', message: 'yaml.load without a safe Loader can build any Python object from the file. Use yaml.safe_load.' };
  }
  if (/\bpickle\.loads\(/.test(text)) return { severity: 'medium', message: 'pickle.loads runs code hidden in the data it reads. Never use it on data from users or the network; use JSON.' };
  if (/\bpickle\.load\(/.test(text)) return { severity: 'low', message: 'pickle.load runs code hidden in the file it reads. Fine for files your program wrote itself; never for uploaded or downloaded files.' };
  return null;
}

function lineChecks(file, content, lang) {
  const out = [];
  const lines = content.split(/\r?\n/);
  const test = isTestFile(file);
  let todos = 0;
  let debug = 0;
  let tsSuppress = 0;
  let anyCount = 0;
  // Python lines whose code (not a docstring, comment or string) calls eval/exec; `def exec(self)` defines a method.
  const evalLines = new Set();
  if (lang === 'Python') {
    for (const s of statements(content, 'python')) {
      if (/(?<![\w.])(?:eval|exec)\s*\(/.test(s.code) && !/^\s*(?:async\s+)?def\s/.test(s.code)) evalLines.add(s.line);
    }
  }
  lines.forEach((text, i) => {
    const line = i + 1;
    if (/\b(?:TODO|FIXME|HACK|XXX)\b/.test(text)) todos++;
    if (lang === 'Python') {
      const next = lines[i + 1] ?? '';
      // "pass  # reason" or a comment line in the block means the author chose to ignore it.
      const explained = /#/.test(text.replace(/^[^#]*:/, '')) || /#/.test(next) || /^\s*#/.test(lines[i + 1] ?? '');
      const swallowed = !explained && (PY_PASS_EXCEPT.test(text) || (/^\s*except\b[^:]*:\s*$/.test(text) && /^\s*pass\s*$/.test(next)));
      if (!test && swallowed && PY_BROAD_EXCEPT.test(text)) {
        out.push(f('empty-catch', 'reliability', 'medium', file, line, 'This except block does nothing, so errors disappear silently.'));
      } else if (!test && !swallowed && PY_BARE_EXCEPT.test(text)) {
        out.push(f('bare-except', 'reliability', 'low', file, line, 'A bare "except:" also catches Ctrl+C and system exits. Catch a specific exception.'));
      }
      // exec(compile(<syntax tree>)) runs code the program parsed itself, not a string.
      const compiledTree = /(?:eval|exec)\s*\(\s*compile\s*\(\s*ast\./.test(text);
      if (!test && !compiledTree && evalLines.has(line)) {
        out.push(
          PY_USER_INPUT.test(text)
            ? f('eval-call', 'security', 'critical', file, line, 'eval()/exec() runs user input as code: anyone can run any code.')
            : f('eval-call', 'security', 'medium', file, line, 'eval()/exec() runs a string as code. If any part of it ever comes from a user, they can run anything. To read data, use ast.literal_eval or json.'),
        );
      }
      // Tests pickle and shell out on purpose, with their own data.
      if (!test && /subprocess\.\w+\([^)]*shell\s*=\s*True/.test(text)) out.push(f('shell-injection', 'security', 'high', file, line, 'shell=True passes the command through a shell; any user input in it can run extra commands.'));
      const deserialize = !test && pythonDeserialize(text, next);
      // Data whose signature was checked first (verify_signed, itsdangerous, django.core.signing)
      // can only have been written by the program itself.
      const signed = deserialize && /pickle/.test(text) && /\bverify_\w*sign|\bunsign\(|\bsigning\.loads|hmac\.compare_digest/.test(content);
      if (deserialize) out.push(f('unsafe-deserialize', 'security', signed ? 'low' : deserialize.severity, file, line, signed ? 'pickle loads data whose signature the program checks first. Safe while the signing key stays secret.' : deserialize.message));
      if (!test && /^\s*print\(/.test(text)) debug++;
    }
    if (lang === 'JavaScript' || lang === 'TypeScript') {
      if (!test && /^\s*console\.(?:log|debug)\(/.test(text)) debug++;
      if (/\/\/\s*@ts-(?:ignore|nocheck)/.test(text)) tsSuppress++;
      if (lang === 'TypeScript') anyCount += (text.match(/:\s*any\b|\bas\s+any\b|<any>/g) ?? []).length;
      if (!test && /\bdangerouslySetInnerHTML\s*[=:]/.test(text)) {
        // Like innerHTML: worth a look (low) unless user input is visible in it.
        const fromUser = USER_INPUT.test(text);
        out.push(f('unsafe-html', 'security', fromUser ? 'medium' : 'low', file, line, `dangerouslySetInnerHTML renders raw HTML${fromUser ? ' from user input' : ''}; unsanitized input here allows script injection (XSS).`));
      }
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
