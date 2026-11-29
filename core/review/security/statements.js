// Splits Python and Go source into statements for the line-based security checks. Each statement
// is joined onto one line (brackets and backslashes continue a statement), comments are dropped,
// and every string literal is replaced by a placeholder ($S0, $S1... or $F0... for a Python
// f-string with {} parts), so patterns never match text inside strings and the strings can
// still be inspected. `$` cannot start a name in either language, so placeholders never clash.

const PY_PREFIX = /^([rRbBuUfF]{1,2})?('''|"""|'|")/;

/** Reads a string literal starting at `i`; returns its text, where it ends and how many lines it spans. */
function readString(src, i, quote) {
  // Only triple-quoted Python strings and Go raw strings (`...`) may span lines, and Go raw
  // strings are the only ones where a backslash does not escape the next character.
  const goRaw = quote === '`';
  const multiline = goRaw || quote.length === 3;
  let j = i + quote.length;
  let text = '';
  let newlines = 0;
  while (j < src.length) {
    if (src.startsWith(quote, j)) return { text, end: j + quote.length, newlines };
    const ch = src[j];
    if (ch === '\n') {
      if (!multiline) return { text, end: j, newlines };
      newlines++;
    }
    if (ch === '\\' && !goRaw && j + 1 < src.length) {
      text += src.slice(j, j + 2);
      if (src[j + 1] === '\n') newlines++;
      j += 2;
      continue;
    }
    text += ch;
    j++;
  }
  return { text, end: j, newlines };
}

/**
 * @param {string} content source code
 * @param {'python'|'go'} lang
 * @returns {{line:number, indent:number, code:string, strings:{text:string}[]}[]}
 *   line: where the statement starts (1-based); indent: columns before its first character
 */
export function statements(content, lang) {
  const py = lang === 'python';
  const out = [];
  let code = '';
  let strings = [];
  let depth = 0;
  let line = 1;
  let lineStart = 0;
  let start = 0;
  let indent = 0;
  const flush = () => {
    const trimmed = code.trim();
    if (trimmed) out.push({ line: start, indent, code: trimmed, strings });
    code = '';
    strings = [];
    start = 0;
  };

  let i = 0;
  while (i < content.length) {
    const ch = content[i];
    if (ch === '\n') {
      line++;
      lineStart = i + 1;
      i++;
      if (code.endsWith('\\')) code = `${code.slice(0, -1)} `;
      else if (depth === 0) flush();
      else code += ' ';
      continue;
    }
    if (ch === '\r') {
      i++;
      continue;
    }
    if (!start && !/\s/.test(ch)) {
      start = line;
      indent = i - lineStart;
    }
    // Comments
    if ((py && ch === '#') || (!py && content.startsWith('//', i))) {
      while (i < content.length && content[i] !== '\n') i++;
      continue;
    }
    if (!py && content.startsWith('/*', i)) {
      const end = content.indexOf('*/', i + 2);
      const stop = end < 0 ? content.length : end + 2;
      for (let k = i; k < stop; k++) if (content[k] === '\n') line++;
      i = stop;
      code += ' ';
      continue;
    }
    // Strings
    const prev = content[i - 1] ?? '';
    const pyString = py && !/\w/.test(prev) ? PY_PREFIX.exec(content.slice(i, i + 5)) : null;
    const goQuote = !py && (ch === '"' || ch === '`' || ch === "'") ? ch : null;
    if (pyString || goQuote) {
      const prefix = pyString?.[1] ?? '';
      const quote = pyString ? pyString[2] : goQuote;
      const s = readString(content, i + prefix.length, quote);
      // An f-string with a {} part is built from values; {{ is a literal brace.
      const interpolated = /f/i.test(prefix) && /\{(?!\{)/.test(s.text.replace(/\{\{/g, ''));
      code += `$${interpolated ? 'F' : 'S'}${strings.length}`;
      strings.push({ text: s.text });
      line += s.newlines;
      i = s.end;
      continue;
    }
    if (ch === '(' || ch === '[' || (py && ch === '{')) depth++;
    if (ch === ')' || ch === ']' || (py && ch === '}')) depth = Math.max(0, depth - 1);
    code += ch;
    i++;
  }
  flush();
  return out;
}

/** The arguments of the call whose opening parenthesis is at `open` in `code`, split at top-level commas. */
export function callArgs(code, open) {
  const args = [];
  let depth = 0;
  let current = '';
  for (let i = open + 1; i < code.length; i++) {
    const ch = code[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) break;
      depth--;
    }
    if (ch === ',' && depth === 0) {
      args.push(current.trim());
      current = '';
    } else current += ch;
  }
  if (current.trim()) args.push(current.trim());
  return args;
}

/** A regex that matches any of `names` as a whole word, or null when there are none. */
export function namesPattern(names) {
  if (names.size === 0) return null;
  const escaped = [...names].map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(`(?<![\\w.])(?:${escaped.join('|')})\\b`);
}

/** The text of the string placeholders ($S0, $F1...) in a piece of statement code. */
export const stringsIn = (code, strings) => [...code.matchAll(/\$[SF](\d+)/g)].map((m) => strings[Number(m[1])]?.text ?? '');
