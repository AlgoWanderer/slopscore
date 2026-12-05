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

const here = new URL('.', import.meta.url);
const cases = JSON.parse(readFileSync(new URL('cases.json', here), 'utf8'));
const baselineUrl = new URL('baseline.json', here);
const baseline = existsSync(baselineUrl) ? JSON.parse(readFileSync(baselineUrl, 'utf8')) : null;
const args = process.argv.slice(2);
const only = args.includes('--only') ? args[args.indexOf('--only') + 1] : null;
const LINE_SLACK = 2;

// Scores here leave out the dependency check: it asks OSV over the network, and a slow or refused
// answer swung a score by 10 points between runs. The benchmark measures what the code review finds.
async function scan({ repo, commit }) {
  const url = `https://github.com/${repo}/tree/${commit}`;
  // Big downloads sometimes fail on the first try; one retry keeps a run complete.
  const fetched = await fetchRepo(url).catch(() => fetchRepo(url));
  const report = reviewRepo(fetched);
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
  let leadOnly = 0;
  for (const label of app.labels) {
    const hits = r.security.filter((f) => matches(label, f));
    const t = (results.byType[label.type] ??= { found: 0, total: 0, leadOnly: 0 });
    t.total++;
    if (hits.length) {
      found++;
      t.found++;
      // Found only by "worth a look" findings, which cost no points.
      if (hits.every((f) => f.lead)) {
        leadOnly++;
        t.leadOnly = (t.leadOnly ?? 0) + 1;
      }
    } else missed.push(`${app.repo} ${label.type} ${label.file}:${label.lines.join('-')}${label.note ? `  (${label.note})` : ''}`);
  }
  results.vulnerable[app.repo] = { score: r.score, found, leadOnly, total: app.labels.length, findings: r.security.length };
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
let leads = 0;
// "lead only": found, but only by "worth a look" findings that cost no points.
const leadNote = (n) => (n ? `  (${n} lead only)` : '');
for (const [type, t] of Object.entries(results.byType).sort((a, b) => a[1].found / a[1].total - b[1].found / b[1].total)) {
  found += t.found;
  total += t.total;
  leads += t.leadOnly ?? 0;
  const before = baseline?.byType?.[type];
  console.log(`  ${type.padEnd(24)} ${`${t.found}/${t.total}`.padEnd(6)} ${pct(t.found, t.total).padEnd(5)}${before ? delta(`${t.found}/${t.total}`, `${before.found}/${before.total}`) : ''}${leadNote(t.leadOnly)}`);
}
const beforeAll = baseline ? Object.values(baseline.byType).reduce((s, t) => [s[0] + t.found, s[1] + t.total], [0, 0]) : null;
console.log(`  ${'ALL'.padEnd(24)} ${`${found}/${total}`.padEnd(6)} ${pct(found, total)}${beforeAll ? delta(`${found}/${total}`, `${beforeAll[0]}/${beforeAll[1]}`) : ''}${leadNote(leads)}`);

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

// Score accuracy: deliberately vulnerable apps should land under 70 ("Sloppy" or worse), clean
// repositories at 90 or more ("Clean"), and every vulnerable app should score below every clean repo.
const VULNERABLE_MAX = 69;
const CLEAN_MIN = 90;
const vulnScores = Object.values(results.vulnerable).filter((r) => !r.error).map((r) => r.score);
const cleanScores = Object.values(results.clean).filter((r) => !r.error).map((r) => r.score);
const pairs = vulnScores.flatMap((v) => cleanScores.map((c) => (v < c ? 1 : v === c ? 0.5 : 0)));
results.accuracy = {
  vulnerableRight: vulnScores.filter((s) => s <= VULNERABLE_MAX).length,
  cleanRight: cleanScores.filter((s) => s >= CLEAN_MIN).length,
  ordered: pairs.length ? Math.round((pairs.reduce((a, b) => a + b, 0) / pairs.length) * 1000) / 10 : null,
  gap: vulnScores.length && cleanScores.length ? Math.min(...cleanScores) - Math.max(...vulnScores) : null,
};
const acc = results.accuracy;
const accBefore = baseline?.accuracy;
console.log('\nSCORE ACCURACY');
console.log(`  vulnerable apps under 70     ${acc.vulnerableRight}/${vulnScores.length}${accBefore ? delta(acc.vulnerableRight, accBefore.vulnerableRight) : ''}`);
console.log(`  clean repos at 90 or more    ${acc.cleanRight}/${cleanScores.length}${accBefore ? delta(acc.cleanRight, accBefore.cleanRight) : ''}`);
console.log(`  pairs ranked right           ${acc.ordered}%${accBefore ? delta(acc.ordered, accBefore.ordered) : ''}`);
console.log(`  gap (lowest clean - highest vulnerable)  ${acc.gap}${accBefore ? delta(acc.gap, accBefore.gap) : ''}`);

console.log(`\nMISSED (${missed.length})`);
for (const m of missed) console.log(`  ${m}`);
console.log(`\n${Math.round((Date.now() - t0) / 1000)}s`);

const failed = [...Object.values(results.vulnerable), ...Object.values(results.clean)].filter((r) => r.error).length;
if (args.includes('--save') && failed) {
  console.log(`Not saved: ${failed} repositories failed to scan, so this run is incomplete.`);
  process.exitCode = 1;
} else if (args.includes('--save')) {
  writeFileSync(baselineUrl, `${JSON.stringify(results, null, 2)}\n`);
  console.log('Saved bench/baseline.json');
}
