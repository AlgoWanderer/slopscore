import { Link } from 'react-router';
import { repoPath, type BoardRow } from '../api';
import { ScoreBadge } from './score';

export function ago(iso: string) {
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  return hours < 24 ? `${hours} h ago` : `${Math.round(hours / 24)} d ago`;
}

/** A list of scored repositories, each linking to its score page. */
export default function RepoList({ rows, empty, ranked = false, compact = false }: { rows: BoardRow[] | null; empty: string; ranked?: boolean; compact?: boolean }) {
  if (rows === null) return <p className="text-sm text-stone-500">Loading…</p>;
  if (rows.length === 0) return <p className="text-sm text-stone-500">{empty}</p>;
  return (
    <ol className="divide-y divide-stone-200 rounded-md border border-stone-200 bg-white dark:divide-stone-800 dark:border-stone-800 dark:bg-stone-900">
      {rows.map((r, i) => (
        <li key={r.repo}>
          <Link to={repoPath(r.repo)} className="flex items-center gap-4 px-4 py-3 hover:bg-stone-50 dark:hover:bg-stone-800">
            {ranked && <span className="w-5 text-right font-mono text-xs text-stone-400">{i + 1}</span>}
            <span className="w-10 text-right">
              <ScoreBadge score={r.score} />
            </span>
            <span className="min-w-0 flex-1 truncate font-mono text-sm">{r.repo}</span>
            {!compact && <span className="hidden text-sm text-stone-500 sm:inline">{r.label}</span>}
            <span className="text-xs text-stone-400">{ago(r.scannedAt)}</span>
          </Link>
        </li>
      ))}
    </ol>
  );
}
