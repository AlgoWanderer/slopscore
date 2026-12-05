import { describe, it, expect } from 'vitest';
import { collectDependencies, auditDependencies, minVersion, rangeAllows } from '../review/osv.js';
import { reviewRepo } from '../review/review.js';

const pkg = (deps, extra = {}) => ({ path: 'package.json', content: JSON.stringify({ name: 'app', dependencies: deps, devDependencies: { vitest: '^1.0.0' }, ...extra }, null, 2) });

/** A fake OSV that knows one vulnerability in lodash 4.17.15. */
function fakeOsv({ fail = false } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push(url);
    if (fail) throw new TypeError('fetch failed');
    if (url.endsWith('/querybatch')) {
      const { queries } = JSON.parse(init.body);
      return Response.json({ results: queries.map((q) => (q.package.name === 'lodash' && q.version === '4.17.15' ? { vulns: [{ id: 'GHSA-test' }] } : {})) });
    }
    return Response.json({
      id: 'GHSA-test',
      summary: 'Prototype pollution',
      database_specific: { severity: 'HIGH' },
      affected: [{ package: { name: 'lodash' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.19' }] }] }],
    });
  };
  return { fetchImpl, calls };
}

describe('collectDependencies', () => {
  it('prefers lockfile versions, falls back to range minimums, skips dev dependencies', () => {
    const lock = { path: 'package-lock.json', content: JSON.stringify({ packages: { 'node_modules/lodash': { version: '4.17.15' } } }) };
    const deps = collectDependencies([pkg({ lodash: '^4.17.0', express: '~4.18.2', local: 'file:../x' }), lock]);
    expect(deps.map((d) => [d.name, d.version, d.exact])).toEqual([
      ['lodash', '4.17.15', true],
      ['express', '4.18.2', false],
    ]);
  });

  it('reads pinned Python requirements', () => {
    const req = { path: 'requirements.txt', content: 'flask==2.0.1\nrequests>=2\n# comment\nDjango[argon2]==3.2.0\n' };
    expect(collectDependencies([req]).map((d) => [d.ecosystem, d.name, d.version, d.line])).toEqual([
      ['PyPI', 'flask', '2.0.1', 1],
      ['PyPI', 'Django', '3.2.0', 4],
    ]);
  });

  it('knows when a version range already reaches the fix', () => {
    expect(rangeAllows('^6.16.0', '6.16.1')).toBe(true);
    expect(rangeAllows('^4.0.0', '5.0.0')).toBe(false);
    expect(rangeAllows('~1.2.0', '1.2.9')).toBe(true);
    expect(rangeAllows('~1.2.0', '1.3.0')).toBe(false);
    expect(rangeAllows('^0.3.1', '0.3.4')).toBe(true);
    expect(rangeAllows('^0.3.1', '0.4.0')).toBe(false);
    expect(rangeAllows('4.17.15', '4.17.19')).toBe(false); // pinned
  });

  it('skips requirements.txt pins that a package does not declare as its own dependencies', () => {
    const pyproject = { path: 'pyproject.toml', content: '[project]\nname = "x"\ndependencies = [\n  "certifi",\n  "httpcore==1.*",\n]\n' };
    const req = { path: 'requirements.txt', content: 'cryptography==45.0.7\nhttpcore==1.0.0\n' };
    expect(collectDependencies([pyproject, req]).map((d) => d.name)).toEqual(['httpcore']);
    expect(collectDependencies([req]).map((d) => d.name)).toEqual(['cryptography', 'httpcore']);
  });

  it('skips dependencies of examples and tests', () => {
    expect(collectDependencies([{ path: 'examples/celery/requirements.txt', content: 'celery==4.0.0\n' }])).toEqual([]);
  });

  it('parses range minimums', () => {
    expect(minVersion('^1.2.3')).toBe('1.2.3');
    expect(minVersion('>=2.0.0-beta.1')).toBe('2.0.0-beta.1');
    expect(minVersion('latest')).toBeNull();
  });
});

describe('auditDependencies', () => {
  it('turns OSV hits into findings with severity and fix version', async () => {
    const { fetchImpl } = fakeOsv();
    const lock = { path: 'package-lock.json', content: JSON.stringify({ packages: { 'node_modules/lodash': { version: '4.17.15' } } }) };
    const result = await auditDependencies([pkg({ lodash: '^4.17.0' }), lock], { fetchImpl });
    expect(result.limited).toBeNull();
    expect(result.findings).toEqual([
      expect.objectContaining({ ruleId: 'dep-vuln', severity: 'high', file: 'package.json', message: expect.stringContaining('Fixed in 4.17.19') }),
    ]);
  });

  it('reports a package with several advisories once, at its worst', async () => {
    const fetchImpl = async (url, init) => {
      if (url.endsWith('/querybatch')) return Response.json({ results: JSON.parse(init.body).queries.map(() => ({ vulns: [{ id: 'A' }, { id: 'B' }, { id: 'C' }] })) });
      const id = url.split('/').at(-1);
      return Response.json({ id, database_specific: { severity: id === 'B' ? 'CRITICAL' : 'MODERATE' }, affected: [] });
    };
    const result = await auditDependencies([{ path: 'requirements.txt', content: 'pyyaml==5.1\n' }], { fetchImpl });
    expect(result.findings).toEqual([expect.objectContaining({ severity: 'critical', message: expect.stringContaining('2 more known vulnerabilities') })]);
  });

  it('reports a limited check instead of failing when OSV is unreachable', async () => {
    const { fetchImpl } = fakeOsv({ fail: true });
    const result = await auditDependencies([pkg({ lodash: '4.17.15' })], { fetchImpl });
    expect(result).toMatchObject({ findings: [], limited: expect.stringContaining('could not be reached') });
  });

  it('makes no request when there are no dependencies', async () => {
    const { fetchImpl, calls } = fakeOsv();
    expect(await auditDependencies([{ path: 'a.py', content: 'print(1)' }], { fetchImpl })).toMatchObject({ checked: 0 });
    expect(calls).toEqual([]);
  });
});

describe('reviewRepo with OSV results', () => {
  const files = [pkg({ lodash: '4.17.15' }), { path: 'index.js', content: 'module.exports = 1;\n' }];
  const entries = files.map((f) => ({ path: f.path, size: f.content.length, binary: false, read: true }));

  it('uses OSV findings, and says so when dependencies could not be checked', async () => {
    const ok = reviewRepo({ files, entries }, { dependencies: await auditDependencies(files, fakeOsv()) });
    expect(ok.categories.find((c) => c.id === 'dependencies').findings).toHaveLength(1);
    expect(ok.stats.dependencies).toMatchObject({ source: 'osv', checked: 1, note: null });

    const down = reviewRepo({ files, entries }, { dependencies: await auditDependencies(files, fakeOsv({ fail: true })) });
    expect(down.stats.dependencies.source).toBe('none');
    expect(down.stats.dependencies.note).toMatch(/not checked/);
  });
});
