// Classifies repository files and prepares source for analysis.
import { stripTypeScriptTypes } from 'node:module';
import { parse } from './ast.js';

/** Paths that are never the author's own code. */
export const VENDORED = /(?:^|\/)(?:node_modules|bower_components|vendor|third_party|\.git|dist|build|out|coverage|\.next|\.nuxt|\.svelte-kit|\.output|target|__pycache__|\.venv|venv)\//;
export const MINIFIED = /(?:\.min\.(?:js|css)|[.-]bundle\.js|\.map)$/i;
export const LOCKFILE = /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock)$/;

const LANGUAGES = [
  ['TypeScript', /\.(?:c|m)?tsx?$/i],
  ['JavaScript', /\.(?:c|m)?jsx?$/i],
  ['Python', /\.py$/i],
  ['Java', /\.java$/i],
  ['Kotlin', /\.kts?$/i],
  ['Go', /\.go$/i],
  ['Rust', /\.rs$/i],
  ['C/C++', /\.(?:c|cc|cpp|cxx|h|hpp)$/i],
  ['C#', /\.cs$/i],
  ['PHP', /\.php$/i],
  ['Ruby', /\.rb$/i],
  ['Swift', /\.swift$/i],
  ['Dart', /\.dart$/i],
  ['HTML', /\.html?$/i],
  ['CSS', /\.(?:css|scss|sass|less)$/i],
  ['Vue', /\.vue$/i],
  ['Svelte', /\.svelte$/i],
];

/** @returns {string|null} the language of a source file, or null for non-source files. */
export function languageOf(path) {
  for (const [name, re] of LANGUAGES) if (re.test(path)) return name;
  return null;
}

/** The author's own source code: a known language, not vendored, not minified. */
export function isOwnSource(path) {
  return languageOf(path) !== null && !VENDORED.test(path) && !MINIFIED.test(path);
}

// Test folders (tests/, app-tests/, e2e/), test files, test-runner configs, and settings modules
// used only by the test suite or CI (settings/test.py, config/ci.py).
export const isTestFile = (path) =>
  /(?:^|\/)(?:__tests__|(?:[\w-]*[-_])?tests?|spec|specs|e2e|integration|cypress|playwright)\/|[._-](?:test|spec)\.[a-z]+$|(?:^|\/)test_[^/]+\.py$|(?:^|\/)tests\.py$|_test\.(?:go|py)$|(?:^|\/)(?:playwright|cypress|jest|vitest|karma)\.config\.[cm]?[jt]s$|(?:^|\/)(?:settings|config)\/(?:test|tests|testing|ci)\.py$/i.test(path);

/** Example, demo and documentation code: not what ships, so only real leaked secrets count there. */
export const EXAMPLE = /(?:^|\/)(?:examples?|demos?|samples?|fixtures?|__fixtures__|testdata|test-data|corpus|docs?|docs_src|benchmarks?|playground|__mocks__|\.semgrep)\//i;
// Database migrations run SQL the developers wrote, once, from the command line: never with user input.
export const MIGRATION = /(?:^|\/)(?:migrations?|alembic)\//i;
export const isNonProduction = (path) => isTestFile(path) || EXAMPLE.test(path) || MIGRATION.test(path);

/** Well-known third-party libraries that projects copy into their own folders. */
const THIRD_PARTY = /(?:^|\/)(?:font-?awesome|fa|bootstrap|jquery|normalize|animate|popper|lodash|moment|chart|highlight|prism|codemirror|ace|tinymce|ckeditor)(?:[.-][\w.-]*)?(?:\/|\.(?:js|css|less|scss)$)/i;

/** A file that was generated or copied in rather than written: license banners, bundler output. */
export function looksGenerated(content, path = '') {
  if (THIRD_PARTY.test(path)) return true;
  const head = content.slice(0, 600);
  if (/@generated|auto-?generated|do not edit/i.test(head)) return true;
  // Bundler output committed next to the source (webpack's runtime, or its "eval" devtool).
  if (/webpackBootstrap|__webpack_require__|ATTENTION: An? "eval/.test(head)) return true;
  // A license banner means a copied-in library only inside asset folders; many projects
  // (Express among them) put the same banner on their own source files.
  const assets = /(?:^|\/)(?:public|static|assets|wwwroot|www)\//i.test(path);
  if (assets && (/^\s*\/\*!/.test(head) || /@license\b/.test(head.slice(0, 300)))) return true;
  const lines = content.split('\n');
  return lines.length > 0 && lines.length < 20 && content.length > 20000;
}

/**
 * Parses JS or TS into an acorn AST. TypeScript is reduced to JavaScript with Node's built-in
 * type stripper, which swaps types for spaces so line numbers stay correct.
 * @returns {{ast:any, esm:boolean, code:string}|null}
 */
export function parseSource(path, content) {
  if (/\.(?:c|m)?ts$/i.test(path)) {
    try {
      const code = stripTypeScriptTypes(content, { mode: 'strip' });
      const parsed = parse(code);
      if (parsed) return { ...parsed, code };
    } catch {
      /* enums, namespaces and the like: Babel below reads them */
    }
    const parsed = parse(content, { ts: true });
    return parsed ? { ...parsed, code: content } : null;
  }
  const tsx = /\.tsx$/i.test(path);
  if (!tsx && !/\.(?:c|m)?jsx?$/i.test(path)) return null;
  const parsed = parse(content, { jsx: true, ts: tsx });
  return parsed ? { ...parsed, code: content } : null;
}
