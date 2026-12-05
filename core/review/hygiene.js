// Repository hygiene: things that should not be committed, and things every project should have.
import { VENDORED, LOCKFILE, isOwnSource, isTestFile, isNonProduction } from './source.js';

const ENV_FILE = /(?:^|\/)\.env(?:\.[\w-]+)?$/;
const ENV_TEMPLATE = /\.(?:example|sample|template|dist|defaults?)$/i;
const BIG_BINARY = 5 * 1024 * 1024;

// A .env setting that holds a secret, and values that are only stand-ins for one.
const SECRET_SETTING = /^\s*(?:export\s+)?[\w.]*(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|AUTH)[\w.]*\s*=\s*(.*)$/i;
const STAND_IN = /^["']?(?:|change[\s_-]?(?:this|me|it)\w*|your[\w-]*|x{3,}|\*+|<[^>]*>|\$\{[^}]*\}|placeholder|example\w*|dummy|test|dev|secret|password|none|null|todo)["']?\s*(?:#.*)?$/i;
// A link (to docs, or a local server) holds no secret unless it carries user:password@.
const PLAIN_URL = /^["']?(?:https?:\/\/[^\s@"']*|\.{0,2}\/[^\s@"']*)["']?\s*(?:#.*)?$/i;
const secretLines = (content) => content.split(/\r?\n/).filter((line) => !line.trim().startsWith('#')).map((line) => line.match(SECRET_SETTING)?.[1].trim()).filter((v) => v !== undefined && !PLAIN_URL.test(v));
const hasRealSecret = (content) => secretLines(content).some((v) => !STAND_IN.test(v));

const finding = (ruleId, severity, file, message, line = 1) => ({ ruleId, category: 'hygiene', severity, file, line, message });

/**
 * @param {{path:string,size:number,binary:boolean}[]} entries every file in the repository
 * @param {{path:string,content:string}[]} files files whose text was read
 */
export function checkHygiene(entries, files) {
  const out = [];
  const paths = entries.map((e) => e.path);
  const has = (re) => paths.some((p) => re.test(p));

  for (const p of paths) {
    if (ENV_FILE.test(p) && !ENV_TEMPLATE.test(p) && !VENDORED.test(p) && !isNonProduction(p)) {
      const content = files.find((f) => f.path === p)?.content;
      // Only settings like COMPOSE_PROJECT_NAME or PUBLIC_API_URL: plain configuration, nothing to leak.
      if (content !== undefined && secretLines(content).length === 0) continue;
      out.push(
        content !== undefined && !hasRealSecret(content)
          ? finding('env-committed', 'low', p, 'A .env file is committed, though its secrets are only placeholders ("changethis"). Fine as a template, but name it .env.example so real values never end up committed.')
          : finding('env-committed', 'high', p, 'A .env file is committed. These usually hold passwords and API keys; add it to .gitignore and rotate anything in it.'),
      );
    }
  }

  const committedDeps = new Set();
  for (const p of paths) {
    const m = /^(.*?(?:^|\/))(node_modules|bower_components|\.venv|venv|__pycache__)\//.exec(p);
    if (m) committedDeps.add(m[1] + m[2]);
  }
  for (const dir of committedDeps) {
    out.push(finding('deps-committed', 'medium', dir, `"${dir}" is committed. Installed packages and caches belong in .gitignore, not in the repository.`));
  }

  for (const e of entries) {
    if (e.binary && e.size > BIG_BINARY && !VENDORED.test(e.path)) {
      out.push(finding('large-binary', 'low', e.path, `Binary file of ${(e.size / 1024 / 1024).toFixed(1)} MB committed. Large binaries bloat every clone; use Git LFS or a release asset.`));
    }
  }

  if (!has(/^\.gitignore$/)) out.push(finding('no-gitignore', 'low', '.gitignore', 'No .gitignore at the root, so build output, secrets and installed packages are easy to commit by mistake.'));

  const readme = files.find((f) => /^readme(?:\.[a-z]+)?$/i.test(f.path));
  if (!readme && !has(/^readme(?:\.[a-z]+)?$/i)) out.push(finding('no-readme', 'low', 'README.md', 'No README. Nobody can tell what this project does or how to run it.'));
  else if (readme && readme.content.trim().length < 150) out.push(finding('thin-readme', 'low', readme.path, 'The README is almost empty. Say what the project does and how to run it.'));

  const sources = paths.filter(isOwnSource);
  const tests = sources.filter(isTestFile);
  if (sources.length >= 5 && tests.length === 0) out.push(finding('no-tests', 'medium', '(repository)', `No test files found across ${sources.length} source files.`));

  const manifests = paths.filter((p) => /(?:^|\/)package\.json$/.test(p) && !VENDORED.test(p));
  const lockfiles = paths.filter((p) => LOCKFILE.test(p) && !VENDORED.test(p));
  for (const m of manifests) {
    // Libraries deliberately skip lockfiles; apps (private, or with a start/dev script) should have one.
    let pkg = {};
    try {
      pkg = JSON.parse(files.find((f) => f.path === m)?.content ?? '{}');
    } catch {
      /* unreadable package.json: treat as an app */
    }
    const isApp = pkg.private === true || Boolean(pkg.scripts?.start || pkg.scripts?.dev) || !(pkg.main || pkg.exports || pkg.module || pkg.files || pkg.bin);
    if (!isApp) continue;
    const dir = m.slice(0, m.length - 'package.json'.length);
    // A lockfile in the same folder, or one at the root (workspaces share it), covers this manifest.
    const covered = lockfiles.some((l) => !l.includes('/') || (l.startsWith(dir) && !l.slice(dir.length).includes('/')));
    if (!covered) {
      out.push(finding('no-lockfile', 'low', m, 'No lockfile next to package.json, so every install can pull different dependency versions.'));
    }
  }

  return out;
}
