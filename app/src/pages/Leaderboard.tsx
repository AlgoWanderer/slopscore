import { useEffect, useState } from 'react';
import { getLeaderboard, type Leaderboard } from '../api';
import RepoList from '../components/RepoList';

export default function LeaderboardPage() {
  const [board, setBoard] = useState<Leaderboard | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    getLeaderboard().then(setBoard, () => setFailed(true));
  }, []);

  if (failed) return <p className="text-stone-500">Could not load the leaderboard. Try again in a moment.</p>;
  return (
    <div className="space-y-12">
      <header className="space-y-3">
        <h1 className="text-3xl font-bold tracking-tight">Leaderboard</h1>
        <p className="max-w-2xl text-stone-600 dark:text-stone-400">
          Every public repository scored on SlopScore, by its latest default-branch score. Repositories under 300 lines of code are left out of the
          rankings because their scores say little. Scores are kept for 90 days after a repository was last scanned.
        </p>
      </header>
      <section className="grid gap-10 md:grid-cols-2">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wide text-stone-500">Hall of fame</h2>
          <p className="mb-3 text-xs text-stone-500">Scores of 90 and up</p>
          <RepoList rows={board?.cleanest ?? null} empty="No clean repositories yet." ranked compact />
        </div>
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wide text-stone-500">Hall of slop</h2>
          <p className="mb-3 text-xs text-stone-500">Scores under 70</p>
          <RepoList rows={board?.sloppiest ?? null} empty="No sloppy repositories yet." ranked compact />
        </div>
      </section>
      <section>
        <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-stone-500">Recently scored</h2>
        <RepoList rows={board?.recent ?? null} empty="Nothing yet." />
      </section>
    </div>
  );
}
