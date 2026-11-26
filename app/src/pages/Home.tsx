import { useEffect, useState } from 'react';
import { Link } from 'react-router';
import ScanForm from '../components/ScanForm';
import { ScoreBadge } from '../components/score';
import { recentScans, type RecentScan } from '../api';

const ago = (iso: string) => {
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  return hours < 24 ? `${hours} h ago` : `${Math.round(hours / 24)} d ago`;
};

export default function Home() {
  const [recent, setRecent] = useState<RecentScan[] | null>(null);
  useEffect(() => {
    recentScans().then(setRecent, () => setRecent([]));
  }, []);

  return (
    <div className="space-y-14">
      <section className="space-y-5">
        <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">How sloppy is this repo?</h1>
        <p className="max-w-2xl text-stone-600 dark:text-stone-400">
          Paste a public GitHub link. SlopScore reads the code, looks for leaked secrets, injection risks, swallowed errors, copy-paste and messy repo
          habits, and gives it a score from 1 to 100. Every point it takes away links to the exact file and line.
        </p>
        <ScanForm />
      </section>

      <section>
        <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-stone-500">Recently scored</h2>
        {recent === null ? (
          <p className="text-sm text-stone-500">Loading…</p>
        ) : recent.length === 0 ? (
          <p className="text-sm text-stone-500">Nothing yet. Be the first.</p>
        ) : (
          <ul className="divide-y divide-stone-200 rounded-md border border-stone-200 bg-white dark:divide-stone-800 dark:border-stone-800 dark:bg-stone-900">
            {recent.map((s) => (
              <li key={s.id}>
                <Link to={`/scan/${s.id}`} className="flex items-center gap-4 px-4 py-3 hover:bg-stone-50 dark:hover:bg-stone-800">
                  <span className="w-10 text-right">
                    <ScoreBadge score={s.score} />
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-sm">{s.repo}</span>
                  <span className="hidden text-sm text-stone-500 sm:inline">{s.label}</span>
                  <span className="text-xs text-stone-400">{ago(s.createdAt)}</span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
