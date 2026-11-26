import { Link, Route, Routes } from 'react-router';
import Home from './pages/Home';
import ReportPage from './pages/Report';
import Rubric from './pages/Rubric';
import LeaderboardPage from './pages/Leaderboard';
import RepoPage from './pages/Repo';

export default function App() {
  return (
    <div className="mx-auto flex min-h-screen max-w-4xl flex-col px-5">
      <header className="flex items-center justify-between border-b border-stone-200 py-4 dark:border-stone-800">
        <Link to="/" className="font-mono text-lg font-bold tracking-tight">
          slop<span className="text-stone-400">/</span>score
        </Link>
        <nav className="flex gap-5 text-sm text-stone-600 dark:text-stone-400">
          <Link to="/leaderboard" className="hover:text-stone-900 dark:hover:text-stone-100">
            Leaderboard
          </Link>
          <Link to="/rubric" className="hover:text-stone-900 dark:hover:text-stone-100">
            How scoring works
          </Link>
          <a href="https://github.com/AlgoWanderer/slopscore" className="hover:text-stone-900 dark:hover:text-stone-100">
            Source
          </a>
        </nav>
      </header>
      <main className="flex-1 py-10">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/scan/:id" element={<ReportPage />} />
          <Route path="/r/:owner/:repo" element={<RepoPage />} />
          <Route path="/leaderboard" element={<LeaderboardPage />} />
          <Route path="/rubric" element={<Rubric />} />
          <Route path="*" element={<p className="text-stone-500">Page not found.</p>} />
        </Routes>
      </main>
      <footer className="border-t border-stone-200 py-6 text-xs text-stone-500 dark:border-stone-800">
        SlopScore reads code; it never runs it. Scores measure concrete problems, not whether an AI wrote the code.
      </footer>
    </div>
  );
}
