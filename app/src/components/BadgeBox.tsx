import { useState } from 'react';
import { badgeUrl, repoPath } from '../api';

/** The README badge for a repository, with the Markdown to copy. */
export default function BadgeBox({ repo }: { repo: string }) {
  const [copied, setCopied] = useState(false);
  const markdown = `[![SlopScore](${badgeUrl(repo)})](${window.location.origin}${repoPath(repo)})`;
  return (
    <section className="space-y-3 rounded-md border border-stone-200 bg-white p-4 dark:border-stone-800 dark:bg-stone-900">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-stone-500">README badge</h2>
        <img src={badgeUrl(repo)} alt={`SlopScore badge for ${repo}`} height={20} />
      </div>
      <p className="text-sm text-stone-600 dark:text-stone-400">
        Shows the latest score of the default branch. When the score is more than a week old, the badge rescans the repository on its own.
      </p>
      <div className="flex gap-2">
        <code className="min-w-0 flex-1 truncate rounded bg-stone-100 px-3 py-2 font-mono text-xs dark:bg-stone-800">{markdown}</code>
        <button
          onClick={() => navigator.clipboard.writeText(markdown).then(() => setCopied(true))}
          className="shrink-0 rounded-md border border-stone-300 px-3 text-sm hover:bg-stone-100 dark:border-stone-700 dark:hover:bg-stone-800"
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
    </section>
  );
}
