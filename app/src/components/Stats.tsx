import type { Report } from '../api';

export default function Stats({ stats }: { stats: Report['stats'] }) {
  const items = [
    ['Files', stats.files],
    ['Source files', stats.sourceFiles],
    ['Lines of code', stats.sourceLines],
    ['Test files', stats.testFiles],
    ['Copy-pasted', `${stats.duplication.ratio}%`],
  ] as const;
  return (
    <section>
      <h2 className="mb-4 text-sm font-semibold uppercase tracking-wide text-stone-500">About this repository</h2>
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {items.map(([label, value]) => (
          <div key={label} className="rounded-md border border-stone-200 bg-white px-3 py-2 dark:border-stone-800 dark:bg-stone-900">
            <dt className="text-xs text-stone-500">{label}</dt>
            <dd className="font-mono text-lg tabular-nums">{typeof value === 'number' ? value.toLocaleString() : value}</dd>
          </div>
        ))}
      </dl>
      {stats.languages.length > 0 && (
        <div className="mt-4">
          <div className="flex h-2.5 overflow-hidden rounded-full" role="img" aria-label="Languages by lines of code">
            {stats.languages.map((l, i) => (
              <div key={l.name} style={{ width: `${l.share}%` }} className={['bg-stone-800 dark:bg-stone-200', 'bg-stone-500', 'bg-stone-400', 'bg-stone-300', 'bg-stone-200'][Math.min(i, 4)]} />
            ))}
          </div>
          <p className="mt-2 text-xs text-stone-500">{stats.languages.slice(0, 5).map((l) => `${l.name} ${l.share}%`).join(' · ')}</p>
        </div>
      )}
      {stats.dependencies && (
        <p className="mt-3 text-xs text-stone-500">
          {stats.dependencies.source === 'osv' ? (
            <>
              {stats.dependencies.checked} production dependenc{stats.dependencies.checked === 1 ? 'y' : 'ies'} checked against the{' '}
              <a href="https://osv.dev" className="underline">
                OSV vulnerability database
              </a>
              .
            </>
          ) : (
            stats.dependencies.note
          )}
        </p>
      )}
    </section>
  );
}
