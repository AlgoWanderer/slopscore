import { useEffect, useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { getScan, ApiError, repoPath, type Scan } from '../api';
import { ScoreBadge } from '../components/score';
import CategoryBars from '../components/CategoryBars';
import FindingGroups from '../components/FindingGroups';
import Stats from '../components/Stats';
import BadgeBox from '../components/BadgeBox';

const STEPS: Record<string, string> = {
  queued: 'Waiting in line…',
  fetching: 'Downloading the repository from GitHub…',
  reviewing: 'Reading the code…',
};

export default function ReportPage() {
  const { id = '' } = useParams();
  return <ReportView id={id} />;
}

/** A full report. Also shown on a repository's own page (/r/owner/repo) while the report exists. */
export function ReportView({ id }: { id: string }) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const s = await getScan(id);
        if (stop) return;
        setScan(s);
        if (s.status !== 'done' && s.status !== 'failed') timer = setTimeout(poll, 1000);
      } catch (err) {
        if (!stop) setError(err instanceof ApiError ? err.message : 'Could not load this scan.');
      }
    };
    poll();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [id]);

  if (error) return <Notice title="This report is gone" body="Full reports are kept for 24 hours. Scan the repository again for a fresh one." />;
  if (!scan) return <p className="text-stone-500">Loading…</p>;
  if (scan.status === 'failed') return <Notice title={`Could not score ${scan.repo}`} body={scan.error?.message ?? 'The scan failed.'} />;
  if (scan.status !== 'done' || !scan.report) {
    return (
      <div className="space-y-3" aria-live="polite">
        <h1 className="font-mono text-xl font-semibold">{scan.repo}</h1>
        <p className="flex items-center gap-3 text-stone-600 dark:text-stone-400">
          <span className="inline-block h-3 w-3 animate-pulse rounded-full bg-stone-400" />
          {STEPS[scan.status]}
        </p>
      </div>
    );
  }

  const r = scan.report;
  return (
    <div className="space-y-10">
      <section className="flex flex-col gap-6 sm:flex-row sm:items-center">
        <ScoreBadge score={r.score} size="lg" />
        <div className="min-w-0 space-y-2">
          <a href={`https://github.com/${scan.repo}`} className="block truncate font-mono text-xl font-semibold hover:underline">
            {scan.repo}
          </a>
          <p className="text-sm text-stone-500">
            {scan.ref}
            {scan.commit && <> @ <span className="font-mono">{scan.commit.slice(0, 7)}</span></>} · scored {new Date(scan.createdAt).toLocaleString()}
          </p>
          <p className="text-lg">
            <span className="font-semibold">{r.label}.</span> {r.blurb}
          </p>
          <button
            onClick={() => {
              // Default-branch scores have a page that outlives the one-day report.
              const link = scan.defaultBranch ? `${window.location.origin}${repoPath(scan.repo)}` : window.location.href;
              navigator.clipboard.writeText(link).then(() => setCopied(true));
            }}
            className="text-sm text-stone-600 underline decoration-stone-300 underline-offset-2 hover:decoration-stone-700 dark:text-stone-400"
          >
            {copied ? 'Link copied' : 'Copy link to this report'}
          </button>
        </div>
      </section>

      {(r.gate || r.lowConfidence || r.truncated || r.stats.securityCoverage?.note) && (
        <section className="space-y-2">
          {r.gate && <Note tone="red">{r.gate.reason} The points alone would give {r.rawScore}.</Note>}
          {r.lowConfidence && <Note>{r.lowConfidence}</Note>}
          {r.truncated && <Note>This repository is very large, so only part of it was reviewed.</Note>}
          {r.stats.securityCoverage?.note && <Note>{r.stats.securityCoverage.note}</Note>}
        </section>
      )}

      <CategoryBars categories={r.categories} />
      <FindingGroups scan={scan} categories={r.categories} />
      <Stats stats={r.stats} />
      {scan.defaultBranch && <BadgeBox repo={scan.repo} />}

      <p className="text-sm text-stone-500">
        Disagree with a point? <Link to="/rubric" className="underline">See exactly how the score is calculated.</Link>
      </p>
    </div>
  );
}

function Note({ children, tone }: { children: ReactNode; tone?: 'red' }) {
  const cls = tone === 'red' ? 'border-red-300 bg-red-50 text-red-900 dark:border-red-900 dark:bg-red-950 dark:text-red-200' : 'border-stone-300 bg-stone-100 text-stone-700 dark:border-stone-700 dark:bg-stone-900 dark:text-stone-300';
  return <p className={`rounded-md border px-4 py-3 text-sm ${cls}`}>{children}</p>;
}

export function Notice({ title, body }: { title: string; body: string }) {
  return (
    <div className="space-y-3">
      <h1 className="text-xl font-semibold">{title}</h1>
      <p className="text-stone-600 dark:text-stone-400">{body}</p>
      <Link to="/" className="inline-block text-sm underline">
        Score another repository
      </Link>
    </div>
  );
}
