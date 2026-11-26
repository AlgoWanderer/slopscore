// The actual work of one scan: download, dependency audit, review. It runs inside a worker
// thread (reviewWorker.js) so a big repository never blocks the API's event loop.
import { fetchRepo as fetchRepoDefault, LIMITS } from '@slopscore/core/review/fetchRepo';

/** Lower download/text limits for small hosts, set through the environment. */
function hostLimits() {
  const textMb = Number(process.env.MAX_TEXT_MB);
  if (!textMb) return LIMITS;
  return { ...LIMITS, maxTotalTextBytes: textMb * 1024 * 1024, maxArchiveBytes: Math.min(LIMITS.maxArchiveBytes, textMb * 2 * 1024 * 1024) };
}
const fetchRepo = (url) => fetchRepoDefault(url, { limits: hostLimits() });
import { reviewRepo } from '@slopscore/core/review/review';
import { auditDependencies } from '@slopscore/core/review/osv';

const MAX_FINDINGS_STORED = 200; // per category; the counts stay exact

/** Shrinks a report so a huge repository cannot produce a huge document. */
export function compactReport(report, truncated) {
  return {
    ...report,
    truncated,
    categories: report.categories.map(({ scaled, ...c }) => ({
      ...c,
      findingCount: c.findings.length,
      findings: c.findings.slice(0, MAX_FINDINGS_STORED).map((f) => ({ ...f, snippet: f.snippet?.slice(0, 300) })),
    })),
  };
}

/**
 * Builds a work function. The parts are injectable for tests.
 * @returns {(url:string, onStage:(stage:object)=>void) => Promise<{ref, commit, truncated, report}>}
 */
export function makeWork({ fetch = fetchRepo, review = reviewRepo, audit = auditDependencies } = {}) {
  return async (url, onStage = () => {}) => {
    const repo = await fetch(url);
    onStage({ status: 'reviewing', ref: repo.ref, commit: repo.commit });
    const dependencies = await audit(repo.files);
    const report = compactReport(review(repo, { dependencies }), repo.truncated);
    return { ref: repo.ref, commit: repo.commit, truncated: repo.truncated, report };
  };
}
