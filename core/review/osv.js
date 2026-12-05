// Known-vulnerability lookup for a repository's production dependencies via OSV.dev
// (free, no key). Only public package names and versions are sent.
import { VENDORED, isNonProduction } from './source.js';

const BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const VULN_URL = 'https://api.osv.dev/v1/vulns/';
const MAX_PACKAGES = 400;
const MAX_DETAILS = 60;
const SEVERITY = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

/** "^4.17.1" -> "4.17.1"; returns null for tags, URLs and wildcards. */
export function minVersion(range) {
  const m = /^\s*(?:[~^]|>=|=)?\s*v?(\d+\.\d+\.\d+(?:-[\w.]+)?)/.exec(String(range ?? ''));
  return m ? m[1] : null;
}

const parts = (v) => String(v).split(/[.+-]/).slice(0, 3).map((n) => Number.parseInt(n, 10) || 0);

/**
 * Whether a fresh install of `range` can already get `fixed`: "^6.16.0" reaches 6.16.1, "~1.2.0"
 * reaches 1.2.9 but not 1.3.0. Then the vulnerable minimum is not what users actually get.
 */
export function rangeAllows(range, fixed) {
  const m = /^\s*([~^])\s*v?(\d+\.\d+\.\d+)/.exec(String(range ?? ''));
  if (!m || !fixed) return false;
  const [lo, fx] = [parts(m[2]), parts(fixed)];
  const notBelow = fx[0] > lo[0] || (fx[0] === lo[0] && (fx[1] > lo[1] || (fx[1] === lo[1] && fx[2] >= lo[2])));
  if (!notBelow) return false;
  if (m[1] === '~') return fx[0] === lo[0] && fx[1] === lo[1];
  // caret: same major, or same minor for 0.x
  return lo[0] > 0 ? fx[0] === lo[0] : fx[0] === 0 && fx[1] === lo[1];
}

const lineOf = (content, needle) => {
  const i = content.indexOf(needle);
  return i < 0 ? 1 : content.slice(0, i).split('\n').length;
};

/**
 * Production dependencies with the most exact version available.
 * @returns {{ecosystem:'npm'|'PyPI', name:string, version:string, exact:boolean, file:string, line:number}[]}
 */
const pyName = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');

/** Runtime dependencies a Python package declares (pyproject.toml, setup.py), or null if it declares none. */
function declaredPythonDeps(byPath, dir) {
  const text = [`${dir}pyproject.toml`, 'pyproject.toml', `${dir}setup.py`, 'setup.py'].map((p) => byPath.get(p) ?? '').join('\n');
  const lists = [...text.matchAll(/(?:^|\n)\s*(?:dependencies|install_requires)\s*=\s*\[([\s\S]*?)\]/g)].map((m) => m[1]);
  const poetry = text.match(/\[tool\.poetry\.dependencies\]([\s\S]*?)(?:\n\[|$)/)?.[1];
  if (!lists.length && !poetry) return null;
  const names = new Set();
  for (const list of lists) for (const m of list.matchAll(/["']\s*([A-Za-z0-9][\w.-]*)/g)) names.add(pyName(m[1]));
  if (poetry) for (const m of poetry.matchAll(/^\s*([A-Za-z0-9][\w.-]*)\s*=/gm)) names.add(pyName(m[1]));
  return names;
}

export function collectDependencies(files) {
  const byPath = new Map(files.map((f) => [f.path, f.content]));
  const out = [];
  for (const f of files) {
    if (VENDORED.test(f.path) || isNonProduction(f.path)) continue; // examples and tests do not ship
    if (/(?:^|\/)package\.json$/.test(f.path)) {
      let pkg;
      try {
        pkg = JSON.parse(f.content);
      } catch {
        continue;
      }
      const dir = f.path.slice(0, -'package.json'.length);
      let lock = null;
      try {
        lock = JSON.parse(byPath.get(`${dir}package-lock.json`) ?? byPath.get('package-lock.json') ?? 'null');
      } catch {
        /* unreadable lockfile: use ranges */
      }
      for (const [name, range] of Object.entries(pkg.dependencies ?? {})) {
        const locked = lock?.packages?.[`node_modules/${name}`]?.version ?? lock?.dependencies?.[name]?.version;
        const version = locked ?? minVersion(range);
        if (version) out.push({ ecosystem: 'npm', name, version, range, exact: Boolean(locked), file: f.path, line: lineOf(f.content, `"${name}"`) });
      }
    } else if (/(?:^|\/)requirements[\w.-]*\.txt$/i.test(f.path) && !/dev|test/i.test(f.path)) {
      // A package that declares its dependencies in pyproject.toml or setup.py ships those; a
      // requirements.txt next to it pins tools for its own tests and docs.
      const runtime = declaredPythonDeps(byPath, f.path.slice(0, f.path.lastIndexOf('/') + 1));
      f.content.split(/\r?\n/).forEach((text, i) => {
        const m = /^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.]+)/.exec(text);
        if (m && runtime && !runtime.has(pyName(m[1]))) return;
        if (m) out.push({ ecosystem: 'PyPI', name: m[1], version: m[2], exact: true, file: f.path, line: i + 1 });
      });
    }
  }
  // The same package listed twice (e.g. in a workspace) is looked up once.
  const seen = new Set();
  return out.filter((d) => {
    const k = `${d.ecosystem}:${d.name}@${d.version}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function fixedVersion(vuln, name) {
  for (const a of vuln.affected ?? []) {
    if (a.package?.name !== name) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) return e.fixed;
  }
  return null;
}

async function postJson(fetchImpl, url, body, signal) {
  const res = await fetchImpl(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal });
  if (!res.ok) throw new Error(`OSV returned ${res.status}`);
  return res.json();
}

/**
 * @returns {Promise<{findings:object[], checked:number, limited:string|null}>}
 *   limited is set when OSV could not be reached (the report then says dependencies were not checked).
 */
export async function auditDependencies(files, { fetchImpl = fetch, timeoutMs = 15000 } = {}) {
  const deps = collectDependencies(files).slice(0, MAX_PACKAGES);
  if (deps.length === 0) return { findings: [], checked: 0, limited: null };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const batch = await postJson(fetchImpl, BATCH_URL, { queries: deps.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })) }, controller.signal);
    const hits = [];
    batch.results?.forEach((r, i) => {
      for (const v of r?.vulns ?? []) hits.push({ dep: deps[i], id: v.id });
    });

    // Details (severity, fix) for the first MAX_DETAILS hits, a few at a time.
    const details = new Map();
    const ids = [...new Set(hits.map((h) => h.id))].slice(0, MAX_DETAILS);
    for (let i = 0; i < ids.length; i += 8) {
      await Promise.all(
        ids.slice(i, i + 8).map(async (id) => {
          const res = await fetchImpl(VULN_URL + encodeURIComponent(id), { signal: controller.signal });
          if (res.ok) details.set(id, await res.json());
        }),
      );
    }

    const findings = hits.flatMap(({ dep, id }) => {
      const v = details.get(id);
      const severity = SEVERITY[String(v?.database_specific?.severity ?? '').toUpperCase()] ?? 'medium';
      const fixed = v ? fixedVersion(v, dep.name) : null;
      // No lockfile and the allowed range already includes the fix: installs get the safe version.
      if (!dep.exact && rangeAllows(dep.range, fixed)) return [];
      const summary = v?.summary ? `: ${v.summary}` : '';
      const where = dep.exact ? dep.version : `${dep.version} or later (no lockfile, so the exact version is unknown)`;
      return [{
        ruleId: 'dep-vuln',
        category: 'dependencies',
        severity,
        file: dep.file,
        line: dep.line,
        message: `${dep.name} ${where} has a known vulnerability (${id})${summary}.${fixed ? ` Fixed in ${fixed}.` : ''}`,
      }];
    });
    return { findings: onePerPackage(findings), checked: deps.length, limited: null };
  } catch (err) {
    return { findings: [], checked: 0, limited: err?.name === 'AbortError' ? 'The vulnerability database did not answer in time.' : 'The vulnerability database could not be reached.' };
  } finally {
    clearTimeout(timer);
  }
}

const RANK = { critical: 0, high: 1, medium: 2, low: 3 };

/** One finding per package: its worst advisory, with the others counted. One upgrade fixes them all. */
function onePerPackage(findings) {
  const byPackage = new Map();
  for (const f of findings) {
    const key = `${f.file}:${f.line}`;
    byPackage.set(key, [...(byPackage.get(key) ?? []), f]);
  }
  return [...byPackage.values()].map((list) => {
    const worst = [...list].sort((a, b) => RANK[a.severity] - RANK[b.severity])[0];
    const more = list.length - 1;
    return more ? { ...worst, message: `${worst.message} ${more} more known vulnerabilit${more === 1 ? 'y' : 'ies'} in the same version.` } : worst;
  });
}
