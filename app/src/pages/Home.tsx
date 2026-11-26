import { useEffect, useState } from 'react';
import { Link } from 'react-router';
import ScanForm from '../components/ScanForm';
import RepoList from '../components/RepoList';
import { getLeaderboard, type BoardRow } from '../api';

export default function Home() {
  const [recent, setRecent] = useState<BoardRow[] | null>(null);
  useEffect(() => {
    getLeaderboard().then(
      (b) => setRecent(b.recent),
      () => setRecent([]),
    );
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
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-stone-500">Recently scored</h2>
          <Link to="/leaderboard" className="text-sm text-stone-600 underline decoration-stone-300 underline-offset-2 hover:decoration-stone-700 dark:text-stone-400">
            Leaderboard
          </Link>
        </div>
        <RepoList rows={recent} empty="Nothing yet. Be the first." />
      </section>
    </div>
  );
}
