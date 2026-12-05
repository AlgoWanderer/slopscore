// SQL text built by string formatting in Python and Go, and request data flowing into it.
// Like requests.js for JavaScript, this is a quick file-wide approximation: a variable counts as
// request data if any assignment to it in the file uses request data. Building SQL by formatting
// is flagged even when no request data is visible in the file, because the values usually arrive
// from another file (a view calling a database helper); it then costs less (medium, not critical).
import { SQL_TEXT } from './injection.js';
import { callArgs, namesPattern, stringsIn } from './statements.js';
import { fixedSql } from './fixedSql.js';

// Ways of putting a value into a string, per language. $S/$F are string placeholders (statements.js).
const FORMATTING = {
  python: [/\$F\d+/, /\$S\d+\s*%\s*[\w({[]/, /\$S\d+\s*\.format\s*\(/, /\$S\d+\s*\+\s*[A-Za-z_(]/, /[\w)\]]\s*\+\s*\$S\d+/],
  go: [/\bfmt\.Sprintf\s*\(/, /\$S\d+\s*\+\s*[A-Za-z_(]/, /[\w)\]]\s*\+\s*\$S\d+/],
};
const ASSIGNMENT = {
  // name = ..., a, b = ..., name: str = ..., name += ...
  python: /^\(?([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\)?\s*(?::[^=]*)?(\+=|=)(?!=)\s*(.*)$/,
  // name := ..., a, b := ..., var name string = ..., name += ...
  go: /^(?:var\s+)?([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)(?:\s+[\w.*[\]]+)?\s*(:=|\+=|=)(?!=)\s*(.*)$/,
};
const FUNCTION_START = { python: /^(?:async\s+)?def\s/, go: /^func\b/ };
// An existing variable being formatted: q % args, q.format(...), q + name (not q + " LIMIT 10")
const VAR_THEN = /^([A-Za-z_]\w*)\s*(%|\.format\s*\(|\+)([\s\S]*)$/;
function formattedVar(expr) {
  const m = VAR_THEN.exec(expr);
  if (!m) return null;
  const addsValue = m[2] !== '+' || /[A-Za-z_]/.test(m[3].replace(/\$[SF]\d+/g, ''));
  return addsValue ? m[1] : null;
}

/** Statement code plus the text of its f-strings, whose {} parts hold the values. */
const withInterpolations = (code, strings) => `${code} ${[...code.matchAll(/\$F(\d+)/g)].map((m) => strings[Number(m[1])].text).join(' ')}`;

/** Whether an expression puts a changing value into a string (not just joins fixed text). */
function formats(expr, lang) {
  if (!FORMATTING[lang].some((re) => re.test(expr))) return false;
  if (/\$F\d+/.test(expr)) return true;
  return /[A-Za-z_]/.test(expr.replace(/\$[SF]\d+/g, '').replace(/\bfmt\.Sprintf\b|\.format\b/g, ''));
}

const sqlTextIn = (expr, strings) => stringsIn(expr, strings).some((t) => SQL_TEXT.test(t));

/** The file's simple assignments: targets, operator and right-hand side. */
function assignmentsOf(stmts, lang) {
  const out = [];
  for (const s of stmts) {
    const m = ASSIGNMENT[lang].exec(s.code);
    if (m) out.push({ stmt: s, targets: m[1].split(',').map((t) => t.trim()), op: m[2], rhs: m[3], strings: s.strings });
  }
  return out;
}

/**
 * Request data in a file, followed through two levels of copies (`data = request.form`,
 * `name = data[...]`).
 * @returns {(code:string, strings:object[]) => boolean} whether a piece of statement code carries it
 */
export function requestTaint(stmts, { lang, request }, assignments = assignmentsOf(stmts, lang)) {
  const tainted = new Set();
  let pattern = null;
  const taints = (code, strings) => {
    const text = withInterpolations(code, strings);
    return request.test(text) || Boolean(pattern?.test(text));
  };
  for (let pass = 0; pass < 2; pass++) {
    for (const a of assignments) if (taints(a.rhs, a.strings)) a.targets.forEach((t) => tainted.add(t));
    pattern = namesPattern(tainted);
  }
  return taints;
}

/** A finding for SQL built by string formatting, critical when request data is visible in it. */
export const builtSqlFinding = (file, { line, tainted }, snippet) => ({
  ruleId: 'sql-injection',
  category: 'security',
  severity: tainted ? 'critical' : 'medium',
  file,
  line,
  message: tainted
    ? 'SQL text is built from request data with string formatting. Anyone can rewrite the query; pass values as query parameters instead.'
    : 'SQL text is built with string formatting. If any of these values can come from a user, they can rewrite the query; pass them as query parameters instead.',
  snippet,
});

// Wrappers that mark text as SQL without parameterizing it: SQLAlchemy's text(q), psycopg's sql.SQL(q).
const SQL_WRAPPER = /^\s*(?:(?:sa|sqlalchemy|sql)\.)?(?:text|SQL)\s*\(([\s\S]*)\)\s*$/;
const unwrapSql = (arg) => SQL_WRAPPER.exec(arg)?.[1].trim() ?? arg;

/**
 * Finds SQL built by string formatting that reaches a query call.
 * @param {ReturnType<import('./statements.js').statements>} stmts
 * @param {{lang:'python'|'go', request:RegExp, sink:RegExp}} options
 *   request: request data in statement code; sink: query calls (global regex) ending at their "("
 * @returns {{line:number, tainted:boolean}[]} one per statement; tainted when request data is visible
 */
export function builtSqlCalls(stmts, { lang, request, sink, shared }) {
  const assignments = assignmentsOf(stmts, lang);
  const taints = requestTaint(stmts, { lang, request }, assignments);
  const isFixed = fixedSql(stmts, lang, shared);

  const assignmentAt = new Map(assignments.map((a) => [a.stmt, a]));

  // Variables that hold SQL text, and whether an assignment so far built it from values. Read in
  // order and forgotten at each new function, so `q` in one function says nothing about `q` in another.
  const sqlVars = new Map();
  const track = (a) => {
    if (a.targets.length !== 1) return;
    const name = a.targets[0];
    const known = sqlVars.get(name);
    if (a.op === '+=') {
      if (!known) return;
      known.built ||= (formats(a.rhs, lang) || /^[A-Za-z_]/.test(a.rhs)) && !isFixed(a.rhs, a.strings, a.stmt.line);
      known.tainted ||= taints(a.rhs, a.strings);
    } else if (sqlTextIn(a.rhs, a.strings)) {
      sqlVars.set(name, { built: formats(a.rhs, lang) && !isFixed(a.rhs, a.strings, a.stmt.line), tainted: taints(a.rhs, a.strings) });
    } else if (sqlVars.has(formattedVar(a.rhs))) {
      sqlVars.set(name, { built: sqlVars.get(formattedVar(a.rhs)).built || !isFixed(a.rhs, a.strings, a.stmt.line), tainted: sqlVars.get(formattedVar(a.rhs)).tainted || taints(a.rhs, a.strings) });
    } else {
      sqlVars.delete(name); // reassigned to something that is not SQL
    }
  };

  const out = [];
  for (const s of stmts) {
    if (FUNCTION_START[lang].test(s.code)) sqlVars.clear();
    const hit = [...s.code.matchAll(sink)].flatMap((m) => callArgs(s.code, m.index + m[0].length - 1).map(unwrapSql)).find((arg) => {
      if (sqlTextIn(arg, s.strings) && formats(arg, lang)) return !isFixed(arg, s.strings, s.line);
      if (sqlVars.get(arg)?.built) return true;
      return sqlVars.has(formattedVar(arg)) && (sqlVars.get(formattedVar(arg)).built || !isFixed(arg, s.strings, s.line));
    });
    if (hit !== undefined) {
      const varName = sqlVars.has(hit) ? hit : formattedVar(hit);
      out.push({ line: s.line, tainted: taints(hit, s.strings) || Boolean(sqlVars.get(varName)?.tainted) });
    }
    if (assignmentAt.has(s)) track(assignmentAt.get(s));
  }
  return out;
}
