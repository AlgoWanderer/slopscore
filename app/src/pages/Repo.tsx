import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { getRepo, startScan, ApiError, type RepoSummary } from '../api';
import { ScoreBadge } from '../components/score';
import { ago } from '../components/RepoList';
import BadgeBox from '../components/BadgeBox';
import { ReportView, Notice } from './Report';

/**
 * A repository's stable page (/r/owner/repo): the shareable link and the badge's target.
 * Shows the full report while it exists (24 hours), then the score with a "scan again" button.
 */
export default function RepoPage() {
  const { owner = '', repo = '' } = useParams();
  const name = `${owner}/${repo}`;
  const [summary, setSummary] = useState<RepoSummary | null>(null);
  const [missing, setMissing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    setSummary(null);
    setMissing(false);
    getRepo(name).then(setSummary, () => setMissing(true));
  }, [name]);

  async function rescan() {
    setBusy(true);
    setError(null);
    try {
      const scan = await startScan(`https://github.com/${name}`);
      navigate(`/scan/${scan.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Something went wrong.');
      setBusy(false);
    }
  }

  const scanButton = (label: string) => (
    <button
      onClick={rescan}
      disabled={busy}
      className="rounded-md bg-stone-900 px-5 py-2.5 text-sm font-semibold text-stone-50 hover:bg-stone-700 disabled:opacity-40 dark:bg-stone-100 dark:text-stone-900 dark:hover:bg-stone-300"
    >
      {busy ? 'Starting…' : label}
    </button>
  );

  if (missing) {
    return (
      <div className="space-y-4">
        <Notice title={`${name} has not been scored yet`} body="Score it now; it takes a few seconds for most repositories." />
        {scanButton('Score it')}
        {error && <p className="text-sm text-red-700 dark:text-red-400">{error}</p>}
      </div>
    );
  }
  if (!summary) return <p className="text-stone-500">Loading…</p>;
  if (summary.scanId) return <ReportView id={summary.scanId} />;

  return (
    <div className="space-y-8">
      <section className="flex flex-col gap-6 sm:flex-row sm:items-center">
        <ScoreBadge score={summary.score} size="lg" />
        <div className="min-w-0 space-y-2">
          <a href={`https://github.com/${summary.repo}`} className="block truncate font-mono text-xl font-semibold hover:underline">
            {summary.repo}
          </a>
          <p className="text-sm text-stone-500">
            Default branch{summary.commit && <> @ <span className="font-mono">{summary.commit.slice(0, 7)}</span></>} · scored {ago(summary.scannedAt)}
          </p>
          <p className="text-lg">
            <span className="font-semibold">{summary.label}.</span>
          </p>
        </div>
      </section>
      <p className="text-stone-600 dark:text-stone-400">
        The full report with every finding is kept for 24 hours and has expired. Scan again to see the details; the score may change if the code has.
      </p>
      <div className="flex items-center gap-4">
        {scanButton('Scan again')}
        <Link to="/leaderboard" className="text-sm underline">
          See the leaderboard
        </Link>
      </div>
      {error && <p className="text-sm text-red-700 dark:text-red-400">{error}</p>}
      <BadgeBox repo={summary.repo} />
    </div>
  );
}
