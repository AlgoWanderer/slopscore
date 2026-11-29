#!/usr/bin/env node
// Usage: node core/review/cli.js <github-url> [--json]
import { fetchRepo, FetchError } from './fetchRepo.js';
import { reviewRepo } from './review.js';
import { auditDependencies } from './osv.js';

function printReport(repo, report, timings) {
  const s = report.stats;
  console.log(`\n${repo.owner}/${repo.repo}@${repo.ref} (${repo.commit ?? '?'})${repo.truncated ? '  [TRUNCATED]' : ''}`);
  console.log(`${s.files} files, ${s.sourceFiles} source files, ${s.sourceLines} source lines, ${s.testFiles} test files, size factor ${report.sizeFactor}`);
  console.log(`languages: ${s.languages.slice(0, 4).map((l) => `${l.name} ${l.share}%`).join(', ')}  duplication: ${s.duplication.ratio}%`);
  console.log(`download ${timings.download} ms, dependencies + review ${timings.review} ms`);
  console.log(`dependencies: ${s.dependencies.checked} checked via ${s.dependencies.source}${s.dependencies.note ? ` (${s.dependencies.note})` : ''}`);
  console.log(`\nSCORE ${report.score}/100  ${report.label}: ${report.blurb}`);
  console.log(report.gate ? `(${report.gate.reason} Without the cap: ${report.rawScore}.)` : '');
  if (report.lowConfidence) console.log(`(Low confidence: ${report.lowConfidence})`);
  if (s.securityCoverage?.note) console.log(`(Security coverage: ${s.securityCoverage.note})`);
  console.log('');
  for (const c of report.categories) {
    console.log(`${c.name.padEnd(16)} -${String(c.penalty).padEnd(5)} / ${c.max}   (${c.findings.length} findings)`);
    const byRule = new Map();
    for (const f of c.findings) {
      const r = byRule.get(f.ruleId) ?? { title: f.title, n: 0, pts: 0, first: f };
      r.n++;
      r.pts += f.points;
      byRule.set(f.ruleId, r);
    }
    for (const [id, r] of byRule) console.log(`    ${id.padEnd(18)} x${String(r.n).padEnd(4)} -${(Math.round(r.pts * 10) / 10).toString().padEnd(5)} e.g. ${r.first.file}:${r.first.line}`);
  }
}

/** @returns {Promise<number>} the exit code */
async function main(url, asJson) {
  if (!url) {
    console.error('Usage: node core/review/cli.js <github-url> [--json]');
    return 2;
  }
  const t0 = Date.now();
  let repo;
  try {
    repo = await fetchRepo(url);
  } catch (err) {
    console.error(err instanceof FetchError ? err.message : err);
    return 1;
  }
  const t1 = Date.now();
  const dependencies = await auditDependencies(repo.files);
  const report = reviewRepo(repo, { dependencies });
  const t2 = Date.now();
  if (asJson) console.log(JSON.stringify({ repo: `${repo.owner}/${repo.repo}`, ref: repo.ref, commit: repo.commit, ...report }, null, 2));
  else printReport(repo, report, { download: t1 - t0, review: t2 - t1 });
  return 0;
}

// Setting exitCode (rather than calling process.exit) lets open network handles close cleanly.
process.exitCode = await main(process.argv[2], process.argv.includes('--json'));
