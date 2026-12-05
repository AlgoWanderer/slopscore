import { describe, it, expect } from 'vitest';
import { Readable } from 'node:stream';
import { gzipSync } from 'node:zlib';
import tar from 'tar-stream';
import { parseGitHubUrl, unpackTarball, LIMITS, FetchError } from '../review/fetchRepo.js';
import { reviewRepo, isPlaceholderSecret } from '../review/review.js';
import { scoreFindings, duplicationPoints, sizeFactor, RULES, RULES_BY_CATEGORY, CATEGORIES } from '../review/rubric.js';
import { checkHygiene } from '../review/hygiene.js';
import { checkQuality, pythonDeserialize } from '../review/quality.js';
import { findDuplication } from '../review/duplication.js';
import { isNonProduction } from '../review/source.js';

/** Builds a GitHub-style tarball (everything inside "owner-repo-sha/") in memory. */
async function tarball(entries) {
  const pack = tar.pack();
  for (const e of entries) {
    if (e.type === 'symlink') pack.entry({ name: `o-r-abc123/${e.name}`, type: 'symlink', linkname: e.target });
    else pack.entry({ name: `o-r-abc123/${e.name}` }, e.content);
  }
  pack.finalize();
  const chunks = [];
  for await (const c of pack) chunks.push(c);
  return Readable.from([gzipSync(Buffer.concat(chunks))]);
}

const repo = (files) => ({ files, entries: files.map((f) => ({ path: f.path, size: f.content.length, binary: false, read: true })) });

describe('parseGitHubUrl', () => {
  it('accepts the usual link shapes', () => {
    expect(parseGitHubUrl('https://github.com/expressjs/express')).toEqual({ owner: 'expressjs', repo: 'express', ref: null });
    expect(parseGitHubUrl('github.com/a/b.git')).toEqual({ owner: 'a', repo: 'b', ref: null });
    expect(parseGitHubUrl('a/b')).toEqual({ owner: 'a', repo: 'b', ref: null });
    expect(parseGitHubUrl('https://github.com/a/b/tree/feat/x')).toEqual({ owner: 'a', repo: 'b', ref: 'feat/x' });
    expect(parseGitHubUrl('git@github.com:a/b.git')).toEqual({ owner: 'a', repo: 'b', ref: null });
  });

  it('rejects other hosts and malformed links', () => {
    expect(() => parseGitHubUrl('https://gitlab.com/a/b')).toThrow(FetchError);
    expect(() => parseGitHubUrl('https://github.com/onlyowner')).toThrow(/owner and a repository/);
    expect(() => parseGitHubUrl('')).toThrow(FetchError);
  });
});

describe('unpackTarball', () => {
  it('strips the top folder, reads text, skips binaries and never follows symlinks', async () => {
    const out = await unpackTarball(
      await tarball([
        { name: 'src/a.js', content: 'const a = 1;\n' },
        { name: 'img.png', content: Buffer.from([137, 80, 78, 71, 0, 0, 1]) },
        { name: 'evil', type: 'symlink', target: '/etc/passwd' },
      ]),
    );
    expect(out.commit).toBe('abc123');
    expect(out.files).toEqual([{ path: 'src/a.js', content: 'const a = 1;\n' }]);
    expect(out.entries.map((e) => e.path)).toEqual(['src/a.js', 'img.png']);
    expect(out.entries[1].binary).toBe(true);
  });

  it('stops when the unpacked size passes the limit (gzip bomb guard)', async () => {
    const big = Buffer.alloc(2048, 'a');
    const stream = await tarball([{ name: 'a.txt', content: big }, { name: 'b.txt', content: big }]);
    await expect(unpackTarball(stream, { ...LIMITS, maxUnpackedBytes: 3000 })).rejects.toThrow(/too large/);
  });
});

describe('secrets', () => {
  // Built at runtime so this file does not itself contain a real-looking key.
  const AWS = 'AKIA' + 'IOSFODNN7EXAMPLQ';

  it('drops documentation placeholders but keeps real-looking keys', () => {
    expect(isPlaceholderSecret('mongodb://<username>:<password>@<cluster>/db')).toBe(true);
    expect(isPlaceholderSecret('DATABASE_URL=postgres://user:password@localhost/db')).toBe(true);
    expect(isPlaceholderSecret('const uri = "mongodb://admin:Xk93vLq2pZ@cluster0.mongodb.net/app"')).toBe(false);
  });

  it('ignores database passwords for local databases and in docs, but not real API keys', () => {
    expect(isPlaceholderSecret('url: "postgres://app:Xk93vLq2pZ@localhost:5432/app"', 'src/db.js')).toBe(true);
    expect(isPlaceholderSecret('MONGO=mongodb://root:Xk93vLq2pZ@mongo:27017', 'docker-compose.yml')).toBe(true);
    expect(isPlaceholderSecret('DATABASE_URL=postgres://u:Xk93vLq2pZ@db.example-corp.com/x', 'docs/setup.md')).toBe(true);
    expect(isPlaceholderSecret(`key = "${AWS}"`, 'README.md')).toBe(false);
  });

  it('drops low-entropy name-only secrets and keeps confirmed key shapes even in tests', () => {
    const files = [
      { path: 'src/config.js', content: "const password = 'foobar';\nmodule.exports = { password };\n" },
      { path: 'test/api.test.js', content: `const key = '${AWS}';\n` },
    ];
    const report = reviewRepo(repo(files));
    const secrets = report.categories[0].findings.filter((f) => f.ruleId.startsWith('secret'));
    expect(secrets.map((f) => [f.ruleId, f.file])).toEqual([['secret-hardcoded', 'test/api.test.js']]);
  });

  it('drops hand-typed fake keys in tests and fixtures, but not in production code', () => {
    const fakes = ['rk_' + 'live_51Abcdef1234567890abcdef123456','sk_' + 'live_51PqR7sKx9TmW2vYc', 'sk-' + 'test-mock-openai-key-999888777666', 'AKIA' + 'ABCDEFGHIJKLMNOP'];
    for (const key of fakes) {
      expect(isPlaceholderSecret(`const k = "${key}";`, 'test/pay.test.js')).toBe(true);
      expect(isPlaceholderSecret(`const k = "${key}";`, 'src/pay.js')).toBe(false);
    }
    expect(isPlaceholderSecret('Example: `sk_' + 'live_1234567890abcdef`', 'README.md')).toBe(true);
    expect(isPlaceholderSecret('const k = `-----BEGIN PRIVATE KEY-----\nMIIEv\n-----END PRIVATE KEY-----`;', 'test/a.test.js')).toBe(true);
    expect(isPlaceholderSecret(`const k = "${AWS}";`, 'test/a.test.js')).toBe(false);
  });

  it('only counts a private key when key data follows the header', () => {
    const header = '-----BEGIN OPENSSH ' + 'PRIVATE KEY-----';
    const body = 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW';
    // A scanner's own test, or docs naming the format: just the header, nowhere near a key.
    expect(isPlaceholderSecret(`expect(findSecrets("${header}")).toContain("Private key");`, 'hub/test/unit.test.ts', '});')).toBe(true);
    expect(isPlaceholderSecret(`const re = /${header}/;`, 'src/scan.js', '')).toBe(true);
    // Real keys: a PEM block over several lines, or one string with \n escapes, in any file.
    expect(isPlaceholderSecret(header, 'deploy/id_ed25519', `${body}\n${body}`)).toBe(false);
    expect(isPlaceholderSecret(`const k = "${header}\\n${body}\\n";`, 'src/ssh.js', '')).toBe(false);
    expect(isPlaceholderSecret(`const k = "${header}\\n" +`, 'src/ssh.js', `  "${body}\\n" +`)).toBe(false);
    // Tests sign and verify with keys made for the test.
    expect(isPlaceholderSecret(`const k = "${header}\\n" +`, 'test/ssh.test.js', `  "${body}\\n" +`)).toBe(true);
  });

  it('treats corpus/, testdata/ and __fixtures__/ as test data', () => {
    for (const p of ['corpus/apps/a/index.js', 'pkg/testdata/x.go', 'src/__fixtures__/a.js']) expect(isNonProduction(p)).toBe(true);
  });
});

describe('command-line tools', () => {
  it('does not count console output in a CLI as debug leftovers', () => {
    const prints = Array.from({ length: 6 }, (_, i) => `console.log('line ${i}');`).join('\n');
    const rules = (file, content) => checkQuality(file, content, 'JavaScript').map((f) => f.ruleId);
    expect(rules('src/server.js', prints)).toContain('debug-leftovers');
    expect(rules('src/cli.js', prints)).not.toContain('debug-leftovers');
    expect(rules('bin/tool', `#!/usr/bin/env node\n${prints}`)).not.toContain('debug-leftovers');
  });
});

describe('hygiene', () => {
  const entries = (paths) => paths.map((path) => ({ path, size: 10, binary: false }));

  it('flags committed .env and node_modules, but not templates or test fixtures', () => {
    const out = checkHygiene(entries(['.env', '.env.example', 'tests/app/.env', 'node_modules/x/index.js', '.gitignore', 'README.md']), [{ path: 'README.md', content: 'x'.repeat(200) }]);
    expect(out.map((f) => [f.ruleId, f.file])).toEqual([
      ['env-committed', '.env'],
      ['deps-committed', 'node_modules'],
    ]);
  });

  it('wants a lockfile for apps but not for libraries', () => {
    const app = checkHygiene(entries(['package.json', '.gitignore']), [{ path: 'package.json', content: '{"private":true}' }]);
    const lib = checkHygiene(entries(['package.json', '.gitignore']), [{ path: 'package.json', content: '{"name":"lib","exports":"./index.js"}' }]);
    expect(app.some((f) => f.ruleId === 'no-lockfile')).toBe(true);
    expect(lib.some((f) => f.ruleId === 'no-lockfile')).toBe(false);
  });
});

describe('quality', () => {
  it('rates eval by whether user input reaches it', () => {
    const [risky] = checkQuality('app.js', 'const x = eval(req.body.expr);\n', 'JavaScript');
    const [smell] = checkQuality('app.js', 'const x = eval(code);\n', 'JavaScript');
    expect(risky.severity).toBe('critical');
    expect(smell.severity).toBe('medium');
  });

  it('allows idiomatic Python excepts and ignores tests', () => {
    const py = 'try:\n    import ujson\nexcept ImportError:\n    pass\ntry:\n    run()\nexcept Exception:\n    pass\n';
    expect(checkQuality('app.py', py, 'Python').map((f) => [f.ruleId, f.line])).toEqual([['empty-catch', 7]]);
    expect(checkQuality('tests/test_app.py', py, 'Python')).toEqual([]);
  });

  it('parses React components (JSX and TSX)', () => {
    const tsx = 'export function Card({ id }: { id: string }) {\n  try { load(id); } catch {}\n  return <div className="card">{id}</div>;\n}\n';
    const jsx = 'export const App = () => {\n  const html = eval(location.hash.slice(1));\n  return <p>{html}</p>;\n};\n';
    expect(checkQuality('src/Card.tsx', tsx, 'TypeScript').map((f) => [f.ruleId, f.line])).toEqual([['empty-catch', 2]]);
    expect(checkQuality('src/App.jsx', jsx, 'JavaScript').map((f) => [f.ruleId, f.severity, f.line])).toEqual([['eval-call', 'critical', 2]]);
  });

  it('accepts empty catch blocks that explain themselves', () => {
    const js = 'try { save(); } catch {\n  // storage blocked in private mode: fine\n}\ntry { save(); } catch {}\n';
    expect(checkQuality('src/a.js', js, 'JavaScript').map((f) => [f.ruleId, f.line])).toEqual([['empty-catch', 4]]);
    const py = 'try:\n    save()\nexcept OSError:\n    pass  # read-only disk is fine\n';
    expect(checkQuality('a.py', py, 'Python')).toEqual([]);
  });

  it('gives React components a longer length allowance', () => {
    const body = Array.from({ length: 100 }, (_, i) => `      <li key={${i}}>item {${i}}</li>`).join('\n');
    const src = `export function List() {\n  return (\n    <ul>\n${body}\n    </ul>\n  );\n}\n`;
    expect(checkQuality('src/List.tsx', src, 'TypeScript').filter((f) => f.ruleId === 'long-function')).toEqual([]);
    const plain = `export function build() {\n${Array.from({ length: 100 }, (_, i) => `  step(${i});`).join('\n')}\n}\n`;
    expect(checkQuality('src/build.js', plain, 'JavaScript').some((f) => f.ruleId === 'long-function')).toBe(true);
  });

  it('parses TypeScript the type stripper rejects (enums)', () => {
    const ts = 'enum Role { Admin, User }\nexport function f() {\n  try { run(Role.Admin); } catch {}\n}\n';
    expect(checkQuality('src/roles.ts', ts, 'TypeScript').map((f) => [f.ruleId, f.line])).toEqual([['empty-catch', 3]]);
  });

  it('runs the security engine on React files', () => {
    const files = [{ path: 'src/api.tsx', content: "const client = new Api({ secret: 'k8Qz2Lm9Xv4Rt7Wp1Ns6' });\nexport const View = () => <div />;\n" }];
    const secrets = reviewRepo(repo(files)).categories[0].findings;
    expect(secrets.map((f) => [f.ruleId, f.file, f.line])).toEqual([['secret-possible', 'src/api.tsx', 1]]);
  });

  it('does not take a regex describing tokens for a token', () => {
    const files = [{ path: 'src/bearer.ts', content: "const TOKEN_STRINGS = '[A-Za-z0-9._~+/-]+=*';\nexport const re = new RegExp(TOKEN_STRINGS);\n" }];
    expect(reviewRepo(repo(files)).categories[0].findings).toEqual([]);
  });

  it('parses TypeScript by stripping types, keeping line numbers', () => {
    const ts = 'type A = { a: number };\nfunction f(x: A): void {\n  try { g(x); } catch {}\n}\n';
    expect(checkQuality('src/a.ts', ts, 'TypeScript').map((f) => [f.ruleId, f.line])).toEqual([['empty-catch', 3]]);
  });
});

describe('duplication', () => {
  it('finds a block copied between two files', () => {
    const block = Array.from({ length: 10 }, (_, i) => `const value${i} = compute(input, ${i}) + offset;`).join('\n');
    const dup = findDuplication([
      { path: 'a.js', content: block },
      { path: 'b.js', content: `// copy\n${block}` },
    ]);
    expect(dup.blocks[0]).toMatchObject({ a: { file: 'a.js', line: 1 }, b: { file: 'b.js', line: 2 } });
    expect(dup.ratio).toBeCloseTo(0.5, 1);
    expect(duplicationPoints(0.5)).toBe(12);
  });
});

describe('rubric', () => {
  it('lists every rule under exactly one category', () => {
    const listed = Object.values(RULES_BY_CATEGORY).flat();
    expect([...listed].sort()).toEqual(Object.keys(RULES).sort());
    expect(Object.keys(RULES_BY_CATEGORY).sort()).toEqual(CATEGORIES.map((c) => c.id).sort());
  });
});

describe('scoreFindings', () => {
  const sec = (ruleId, severity) => ({ ruleId, category: 'security', severity, file: 'a.js', line: 1, message: '' });

  it('caps each rule and each category', () => {
    const many = Array.from({ length: 10 }, () => sec('secret-hardcoded', 'critical'));
    const r = scoreFindings(many, { sourceLines: 1000 });
    expect(r.categories[0].penalty).toBe(30); // rule cap
    expect(r.categories[0].findings.filter((f) => f.points > 0)).toHaveLength(3);
  });

  it('gates the score on serious security issues', () => {
    expect(scoreFindings([sec('sql-injection', 'critical')], { sourceLines: 1000 })).toMatchObject({ score: 59, gate: { max: 59 } });
    const five = Array.from({ length: 5 }, () => sec('nosql-injection', 'high'));
    expect(scoreFindings(five, { sourceLines: 1000 }).score).toBe(39);
    expect(scoreFindings([sec('route-no-auth', 'high')], { sourceLines: 1000 })).toMatchObject({ score: 97, gate: null });
  });

  it('judges quality by density: points shrink in proportion to codebase size', () => {
    expect(sizeFactor(1000)).toBe(1);
    expect(sizeFactor(20000)).toBe(4);
    const rel = { ruleId: 'empty-catch', category: 'reliability', severity: 'medium', file: 'a.js', line: 1, message: '' };
    expect(scoreFindings([rel], { sourceLines: 20000 }).categories[1].penalty).toBe(0.5);
  });
});

describe('false positives from a real Python + Electron repository', () => {
  const security = (file, content, lang) => checkQuality(file, content, lang).filter((f) => f.category === 'security').map((f) => `${f.ruleId}:${f.severity}:${f.line}`);

  it('accepts HTML made of fixed text, or with every changing part escaped', () => {
    const js = [
      "el.innerHTML = ['<button>', '<span>Send</span>', '</button>'].join('');",
      "el.innerHTML = '<strong>AMADEUS</strong>' + '<span></span>';",
      'el.innerHTML = "<b>Locked: " + escapeHtml(lock.name) + "</b>";',
      'el.innerHTML = `<p>${DOMPurify.sanitize(body)}</p>`;',
      'el.innerHTML = "<b>" + name + "</b>";',
      'el.innerHTML = html;',
      'el.innerHTML = location.hash.slice(1);',
    ].join('\n');
    // A plain variable is worth a look (low, no points); visible user input is medium.
    expect(security('ui.js', js, 'JavaScript')).toEqual(['unsafe-html:low:5', 'unsafe-html:low:6', 'unsafe-html:medium:7']);
  });

  it('knows which YAML loaders and pickle uses are risky', () => {
    expect(pythonDeserialize('cfg = yaml.load(f, Loader=yaml.FullLoader)')).toBeNull();
    expect(pythonDeserialize('cfg = yaml.load(f,', '    Loader=yaml.SafeLoader)')).toBeNull();
    expect(pythonDeserialize('cfg = yaml.load(f)')?.severity).toBe('medium');
    expect(pythonDeserialize('cfg = yaml.load(f, Loader=yaml.Loader)')?.severity).toBe('medium');
    expect(pythonDeserialize('d = pickle.load(cache_file)')?.severity).toBe('low');
    expect(pythonDeserialize('d = pickle.loads(request.data)')?.severity).toBe('medium');
  });

  it('does not treat exec(compile(<syntax tree>)) as running a string', () => {
    const py = 'exec(compile(ast.Module(body=[fn], type_ignores=[]), "x", "exec"), scope)\nvalue = eval(value_str.strip())\n';
    expect(security('tools/probe.py', py, 'Python')).toEqual(['eval-call:medium:2']);
  });

  it('ignores secret-named values that say they are fake', () => {
    const report = reviewRepo(repo([{ path: 'scripts/smoke.cjs', content: "const secret = 'test-release-upgrade-credential';\nconst apiKey = 'Zq8xLm2Pw9Rt4Vb7';\n" }]));
    const secrets = report.categories[0].findings.filter((f) => f.ruleId.startsWith('secret'));
    expect(secrets.map((f) => f.line)).toEqual([2]);
  });
});
