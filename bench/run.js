#!/usr/bin/env node
// Detection benchmark. Scans deliberately vulnerable apps whose known vulnerabilities are labelled
// in cases.json (file, lines, type) and reports which ones SlopScore finds, then scans clean,
// well-kept repositories to show what any rule change costs them. Every repo is pinned to a commit.
//
// Usage: GITHUB_TOKEN=$(gh auth token) node bench/run.js [--save] [--only <repo-substring>]
//   --save  writes the results to bench/baseline.json; later runs print the change against it.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { fetchRepo } from '../core/review/fetchRepo.js';
import { reviewRepo } from '../core/review/review.js';
import { auditDependencies } from '../core/review/osv.js';

const here = new URL('.', import.meta.url);
const cases = JSON.parse(readFileSync(new URL('cases.json', here), 'utf8'));
const baselineUrl = new URL('baseline.json', here);
const baseline = existsSync(baselineUrl) ? JSON.parse(readFileSync(baselineUrl, 'utf8')) : null;
const args = process.argv.slice(2);
const only = args.includes('--only') ? args[args.indexOf('--only') + 1] : null;
const LINE_SLACK = 2;

async function scan({ repo, commit }) {
  const fetched = await fetchRepo(`https://github.com/${repo}/tree/${commit}`);
  const dependencies = await auditDependencies(fetched.files);
  const report = reviewRepo(fetched, { dependencies });
  const security = report.categories.find((c) => c.key === 'security' || /secur/i.test(c.name))?.findings ?? [];
  return { score: report.score, security };
}

/** A label is found when a finding of one of its type's rules sits in its file, within its lines (with slack). */
function matches(label, finding) {
  const rules = cases.types[label.type] ?? [];
  const [from, to] = label.lines;
  return rules.includes(finding.ruleId) && finding.file === label.file && finding.line >= from - LINE_SLACK && finding.line <= to + LINE_SLACK;
}

async function pool(items, size, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      try {
        out[i] = await fn(items[i]);
      } catch (err) {
        out[i] = { error: String(err?.message ?? err) };
      }
    }
  };
  await Promise.all(Array.from({ length: size }, worker));
  return out;
}

const pick = (list) => list.filter((c) => !only || c.repo.includes(only));
const vulnerable = pick(cases.vulnerable);
const clean = pick(cases.clean);
const t0 = Date.now();
const [vulnResults, cleanResults] = await Promise.all([pool(vulnerable, 3, scan), pool(clean, 3, scan)]);

const results = { vulnerable: {}, clean: {}, byType: {} };
const missed = [];
for (const [i, app] of vulnerable.entries()) {
  const r = vulnResults[i];
  if (r.error) {
    results.vulnerable[app.repo] = { error: r.error };
    continue;
  }
  let found = 0;
  for (const label of app.labels) {
    const hit = r.security.find((f) => matches(label, f));
    const t = (results.byType[label.type] ??= { found: 0, total: 0 });
    t.total++;
    if (hit) {
      found++;
      t.found++;
    } else missed.push(`${app.repo} ${label.type} ${label.file}:${label.lines.join('-')}${label.note ? `  (${label.note})` : ''}`);
  }
  results.vulnerable[app.repo] = { score: r.score, found, total: app.labels.length, findings: r.security.length };
}
for (const [i, c] of clean.entries()) {
  const r = cleanResults[i];
  results.clean[c.repo] = r.error ? { error: r.error } : { score: r.score, security: r.security.length, rules: countRules(r.security) };
}

function countRules(findings) {
  const n = {};
  for (const f of findings) n[f.ruleId] = (n[f.ruleId] ?? 0) + 1;
  return n;
}

const pct = (a, b) => (b ? `${Math.round((a / b) * 100)}%` : '-');
const delta = (now, before) => (before === undefined || before === now ? '' : ` (was ${before})`);

console.log('\nDETECTION BY TYPE');
let found = 0;
let total = 0;
for (const [type, t] of Object.entries(results.byType).sort((a, b) => a[1].found / a[1].total - b[1].found / b[1].total)) {
  found += t.found;
  total += t.total;
  const before = baseline?.byType?.[type];
  console.log(`  ${type.padEnd(24)} ${`${t.found}/${t.total}`.padEnd(6)} ${pct(t.found, t.total).padEnd(5)}${before ? delta(`${t.found}/${t.total}`, `${before.found}/${before.total}`) : ''}`);
}
const beforeAll = baseline ? Object.values(baseline.byType).reduce((s, t) => [s[0] + t.found, s[1] + t.total], [0, 0]) : null;
console.log(`  ${'ALL'.padEnd(24)} ${`${found}/${total}`.padEnd(6)} ${pct(found, total)}${beforeAll ? delta(`${found}/${total}`, `${beforeAll[0]}/${beforeAll[1]}`) : ''}`);

console.log('\nVULNERABLE APPS (lower is right)');
for (const [repo, r] of Object.entries(results.vulnerable)) {
  const b = baseline?.vulnerable?.[repo];
  console.log(r.error ? `  ${repo}: ERROR ${r.error}` : `  ${repo.padEnd(34)} score ${String(r.score).padEnd(3)}${delta(r.score, b?.score)}  found ${r.found}/${r.total}${delta(r.found, b?.found)}`);
}

console.log('\nCLEAN REPOS (security findings here are probably false alarms)');
for (const [repo, r] of Object.entries(results.clean)) {
  const b = baseline?.clean?.[repo];
  const rules = Object.entries(r.rules ?? {}).map(([k, v]) => `${k} x${v}`).join(', ');
  console.log(r.error ? `  ${repo}: ERROR ${r.error}` : `  ${repo.padEnd(46)} score ${String(r.score).padEnd(3)}${delta(r.score, b?.score)}  security ${r.security}${delta(r.security, b?.security)}${rules ? `  [${rules}]` : ''}`);
}

console.log(`\nMISSED (${missed.length})`);
for (const m of missed) console.log(`  ${m}`);
console.log(`\n${Math.round((Date.now() - t0) / 1000)}s`);

if (args.includes('--save')) {
  writeFileSync(baselineUrl, `${JSON.stringify(results, null, 2)}\n`);
  console.log('Saved bench/baseline.json');
}
