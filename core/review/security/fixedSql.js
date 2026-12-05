// SQL pieces that hold only fixed text. Query builders collect conditions with placeholders
// (`where = append(where, "id = $"+strconv.Itoa(len(args)+1))`, `conds.append("id = %s")`) and
// glue them in with strings.Join / " AND ".join. Gluing those in is safe: the values travel
// separately as query parameters. This finds such lists in a file, so stringSql.js can tell them
// apart from SQL glued together from values. Plain names are tracked per function, fields
// (`b.conditions`) across the file, since builder methods fill them in one by one.
import { callArgs, stringsIn } from './statements.js';

// Calls that give back a number, a placeholder like "$3"/"?", or an escaped name.
const SAFE_CALL = /\b(?:strconv\.(?:Itoa|FormatInt|FormatUint|Quote)|len|int|str\s*\(\s*len|\w*[pP]laceholders?\w*|\w*[bB]ind[vV]ars?|pq\.QuoteIdentifier|quote_ident|sql\.Identifier)\s*\(/g;
const WORDS = new Set(['append', 'make', 'nil', 'true', 'false', 'None', 'True', 'False', 'len', 'range', 'if', 'else', 'for', 'in', 'and', 'or', 'not', 'string', 'any', 'interface']);
const REQUEST_LIKE = /\b(?:request|req|r|c|ctx|context|params?|query|form|args|body|headers?|cookies?|input|os|environ|session|g|mux|chi)\b|(?:Get|Param|Params|Query|Form|FormValue|Header|Cookie|Value|Vars|URLParam|getenv)\s*\($/i;
const FUNCTION = { go: /^func\s+(?:\([^)]*\)\s*)?(\w+)/, python: /^(?:async\s+)?def\s+(\w+)/ };

/** Splits an expression at commas outside brackets. */
export function splitTop(expr) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (ch === ',' && depth === 0) {
      out.push(expr.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(expr.slice(start).trim());
  return out.filter(Boolean);
}

/** Replaces `name(...)` calls matched by `re`, arguments included, with 0 (unless `keep` says no). */
function dropCalls(code, re, keep = () => false) {
  let out = code;
  for (let guard = 0; guard < 50; guard++) {
    const m = [...out.matchAll(re)].find((x) => !keep(x, out));
    if (!m) break;
    let depth = 0;
    let end = m.index + m[0].length - 1;
    for (; end < out.length; end++) {
      if (out[end] === '(') depth++;
      else if (out[end] === ')' && --depth === 0) break;
    }
    out = `${out.slice(0, m.index)} 0 ${out.slice(end + 1)}`;
  }
  return out;
}

const bare = (path) => path.trim().replace(/^\*|\[[^\]]*\]$|\(\)$/g, '');
/** The key a name is tracked under: fields file-wide, plain names within their function. */
const keyOf = (path, scope) => {
  const parts = bare(path).split('.');
  return parts.length > 1 ? `.${parts.at(-1)}` : `${scope}:${parts[0]}`;
};

/**
 * @param {ReturnType<import('./statements.js').statements>} stmts
 * @param {'python'|'go'} lang
 * @param {Set<string>} [shared] helpers known to return fixed text, from other files of the package
 * @returns {((expr:string, strings:object[], line:number) => boolean) & {functions:Set<string>}}
 *   whether an expression at a line holds only fixed SQL text, and this file's fixed helpers
 */
export function fixedSql(stmts, lang, shared = new Set()) {
  const fixed = new Set(shared);
  const loose = new Set();
  const starts = []; // [line, scope] of each function, in order

  const scopeAt = (line) => {
    let scope = 0;
    for (const [l, i] of starts) if (l <= line) scope = i;
    return scope;
  };

  const isFixed = (expr, strings, scope) => {
    const has = (path) => {
      const key = keyOf(path, scope);
      if (fixed.has(key) || key.startsWith('.') || given.has(key)) return fixed.has(key);
      // Not set in this function: a module-level name, or an imported CONSTANT the developers wrote.
      const name = key.slice(key.indexOf(':') + 1);
      // (shared: constants from other files of the Go package arrive as `0:name`.)
      return given.has(`0:${name}`) || fixed.has(`0:${name}`) ? fixed.has(`0:${name}`) : /^[A-Z][A-Z0-9_]{2,}$/.test(name);
    };
    // A Python f-string is fixed only when its {} parts are.
    for (const m of expr.matchAll(/\$F(\d+)/g)) {
      const parts = [...(strings[Number(m[1])]?.text ?? '').matchAll(/\{([^{}]+)\}/g)].map((p) => p[1]);
      if (!parts.every((p) => isFixed(p, strings, scope))) return false;
    }
    // fmt.Sprintf("x = $%d", n) puts in only numbers; fmt.Sprintf("id IN (%s)", fixedList) only fixed text.
    let code = dropCalls(expr, /\bfmt\.Sprintf\s*\(/g, (m, src) => {
      const [first, ...rest] = callArgs(src, m.index + m[0].length - 1);
      const format = stringsIn(first ?? '', strings)[0];
      if (format === undefined) return true;
      return /%[^d%]/.test(format.replace(/%%/g, '')) && !rest.every((a) => isFixed(a, strings, scope));
    });
    code = dropCalls(code.replace(/\$[SF]\d+/g, ' 0 '), SAFE_CALL);
    // A call given only fixed values returns fixed text: db.dateSub(3, "HOUR"), db.upsert("id").
    // Not calls that read the request or the environment, whatever their arguments: request.args.get("q").
    code = dropCalls(code, /\b[A-Za-z_][\w.]*\s*\(/g, (m, src) => {
      if (REQUEST_LIKE.test(m[0])) return true;
      const args = callArgs(src, m.index + m[0].length - 1);
      return args.length === 0 || !args.every((a) => /^[\s\d.+\-*/0]*$/.test(a));
    });
    // strings.Join(list, " AND "), " AND ".join(list), and fixed helpers like e.buildCondition()
    code = code.replace(/\bstrings\.Join\s*\(\s*([\w.]+)\s*,\s*0\s*\)/g, (all, list) => (has(list) ? ' 0 ' : all));
    code = code.replace(/0\s*\.join\s*\(\s*([\w.]+)\s*\)/g, (all, list) => (has(list) ? ' 0 ' : all));
    code = code.replace(/\b([\w.]+)\(\s*\)/g, (all, fn) => (fixed.has(`${bare(fn).split('.').at(-1)}()`) ? ' 0 ' : all));
    // A lookup in a fixed table (propSelects[property]) gives one of its fixed values, or nothing.
    code = code.replace(/\bmap\[\w+\]\w*|\[\]\w+/g, ' ').replace(/\b([\w.]+)\s*\[[^[\]]*\]/g, (all, table) => (has(table) ? ' 0 ' : all));
    const names = code.replace(/\.\.\./g, ' ').match(/[A-Za-z_][\w.]*/g) ?? [];
    // Table names the ORM defines in code: Model.__tablename__, Model._meta.db_table.
    return names.every((n) => WORDS.has(n) || has(n) || /(?:__tablename__|_meta\.db_table|__table__\.name)$/.test(n));
  };

  // Every value given to each name (assignments, appends, list literals) and returned by each function.
  const given = new Map();
  const give = (key, value) => (given.get(key) ?? given.set(key, []).get(key)).push(value);
  let fn = null;
  let scope = 0;
  for (const s of stmts) {
    const code = s.code;
    const def = FUNCTION[lang].exec(code);
    if (def) {
      fn = def[1];
      scope = starts.length + 1;
      starts.push([s.line, scope]);
    } else if (s.indent === 0 && scope !== 0) {
      // Back at the top level, after a function: package or module code again.
      fn = null;
      scope = 0;
      starts.push([s.line, 0]);
    }
    const value = (expr) => ({ expr, strings: s.strings, scope });
    // Go `const ( postCols = "id, slug" ... )` blocks: each name holds its text.
    if (/^(?:const|var)\s*\(/.test(code)) {
      for (const c of code.matchAll(/(\w+)(?:\s+[\w.]+)?\s*=\s*(\$S\d+(?:\s*\+\s*\$S\d+)*)/g)) give(keyOf(c[1], scope), value(c[2]));
      continue;
    }
    const ret = /^return\s+(.+)$/.exec(code);
    if (ret && fn) {
      give(`${fn}()`, value(ret[1]));
      splitTop(ret[1]).forEach((v, i) => give(`${fn}__r${i}()`, value(v)));
    }
    // for i, column := range columns / for column in columns: the name holds the list's items.
    const loop = lang === 'go' ? /^for\s+(?:\w+\s*,\s*)?(\w+)\s*:=\s*range\s+([\w.]+)\s*\{?$/.exec(code) : /^(?:async\s+)?for\s+(\w+)\s+in\s+([\w.]+)\s*:$/.exec(code);
    if (loop) give(keyOf(loop[1], scope), value(loop[2]));
    const pyAppend = /^([\w.]+)\.(append|extend)\s*\(([\s\S]*)\)$/.exec(code);
    if (lang === 'python' && pyAppend) {
      give(keyOf(pyAppend[1], scope), value(pyAppend[3].replace(/^\[([\s\S]*)\]$/, '($1)')));
      continue;
    }
    const m = /^(?:(?:var|const)\s+)?([\w.*]+(?:\[[^\]]*\])?(?:\s*,\s*[\w.*]+(?:\[[^\]]*\])?)*)\s*(?::=|\+=|=)(?!=)\s*([\s\S]+)$/.exec(code);
    if (!m) continue;
    const targets = m[1].split(',');
    const values = targets.length > 1 ? splitTop(m[2]) : [m[2]];
    // where, args := buildWhere(f): each name gets the matching value of buildWhere's returns.
    const call = targets.length > 1 && values.length === 1 && /^([\w.]+)\s*\(/.exec(values[0]);
    targets.forEach((t, i) => {
      const key = keyOf(t, scope);
      if (call) return give(key, value(`${bare(call[1]).split('.').at(-1)}__r${i}()`));
      if (values[i] === undefined) return loose.add(key);
      const v = values[i].replace(/^append\s*\(\s*[\w.*]+\s*,?/, '(').replace(/^\[\]\w+\s*\{([\s\S]*)\}$|^\[([\s\S]*)\]$/, '($1$2)');
      give(key, value(v));
    });
  }

  // Assume every name fixed, then drop those given a value that is not, until nothing changes.
  for (const key of given.keys()) if (!loose.has(key)) fixed.add(key);
  for (let changed = true, pass = 0; changed && pass < 10; pass++) {
    changed = false;
    for (const [key, values] of given) {
      if (!fixed.has(key) || values.every((v) => isFixed(v.expr, v.strings, v.scope))) continue;
      fixed.delete(key);
      changed = true;
    }
  }
  const check = (expr, strings, line) => isFixed(expr, strings, scopeAt(line));
  // This file's fixed helpers and package-level names, for the other files of its package.
  check.functions = new Set([...fixed].filter((k) => given.has(k) && (k.endsWith('()') || k.startsWith('0:'))));
  return check;
}
