// The Go security review: SQL built with fmt.Sprintf or + reaching a query, shell commands
// (sh -c) built from request data, and values marked as trusted HTML (template.HTML). Line-based (statements.js); routes are not checked for Go.
import { statements, callArgs, stringsIn } from './statements.js';
import { builtSqlCalls, builtSqlFinding, requestTaint } from './stringSql.js';
import { findNamedSecrets } from './secrets.js';

// Request data in net/http, gorilla/mux, chi, gin, echo and fiber handlers.
const REQUEST = /\b\w+\.(?:URL\.Query\(\)|FormValue\(|PostFormValue\(|Form\.Get\(|PostForm\.Get\(|Header\.Get\()|\bmux\.Vars\(|\bchi\.URLParam\(|\b(?:c|ctx)\.(?:Param|Params|Query|QueryParam|DefaultQuery|PostForm|FormValue|GetHeader|Cookies?)\(/;
// database/sql, sqlx and gorm calls that take SQL text.
const SQL_SINK = /\.(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|MustExec|Queryx|QueryRowx|Raw|Select|Get|NamedExec|Prepare|PrepareContext)\s*\(/g;
const COMMAND = /\bexec\.Command(?:Context)?\s*\(/g;
// Marks text as safe HTML/JS so html/template stops escaping it.
const TRUSTED_TYPE = /\btemplate\.(?:HTML|JS|HTMLAttr|URL|CSS)\s*\(/g;
const SHELL = /^(?:(?:\/usr)?\/bin\/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell)$/i;

/** Findings for one Go file. */
export function findGoIssues(file, content, shared) {
  const lines = content.split(/\r?\n/);
  const stmts = statements(content, 'go');
  const snippet = (line) => (lines[line - 1] ?? '').trim().slice(0, 300);
  const findings = builtSqlCalls(stmts, { lang: 'go', request: REQUEST, sink: SQL_SINK, shared }).map((hit) => builtSqlFinding(file, hit, snippet(hit.line)));

  const taints = requestTaint(stmts, { lang: 'go', request: REQUEST });
  for (const s of stmts) {
    const shell = [...s.code.matchAll(COMMAND)].some((m) => {
      const args = callArgs(s.code, m.index + m[0].length - 1);
      // exec.CommandContext(ctx, ...) takes the context first.
      const command = m[0].includes('Context') ? args.slice(1) : args;
      const fixed = command.map((a) => (/^\$S\d+$/.test(a) ? stringsIn(a, s.strings)[0] : null));
      const viaShell = SHELL.test(fixed[0] ?? '') && /^[-/]c$/i.test(fixed[1] ?? '');
      return viaShell && command.slice(2).some((a) => taints(a, s.strings));
    });
    if (shell) findings.push({ ruleId: 'shell-injection', category: 'security', severity: 'high', file, line: s.line, snippet: snippet(s.line), message: 'A shell command is built from request data. Characters like ; or && let a user run any command; run the program directly with exec.Command and separate arguments.' });
    for (const m of s.code.matchAll(TRUSTED_TYPE)) {
      const arg = callArgs(s.code, m.index + m[0].length - 1)[0] ?? '';
      if (!arg.trim() || /^\s*\$S\d+\s*$/.test(arg)) continue;
      const tainted = taints(arg, s.strings);
      findings.push({ ruleId: 'xss', category: 'security', severity: tainted ? 'medium' : 'low', file, line: s.line, snippet: snippet(s.line), message: tainted ? 'Request data is marked as trusted HTML with template.HTML, so html/template will not escape it and it can carry a script (XSS).' : 'template.HTML turns off escaping for this value. If it can ever hold user text, it can carry a script (XSS).' });
      break;
    }
  }
  return [...findings, ...findNamedSecrets(file, stmts, lines)];
}
