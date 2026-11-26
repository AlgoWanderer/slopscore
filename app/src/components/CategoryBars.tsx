import type { Category } from '../api';

/** Points lost per category, drawn against that category's maximum. */
export default function CategoryBars({ categories }: { categories: Category[] }) {
  return (
    <section>
      <h2 className="mb-4 text-sm font-semibold uppercase tracking-wide text-stone-500">Where the points went</h2>
      <div className="space-y-3">
        {categories.map((c) => {
          const share = c.max ? c.penalty / c.max : 0;
          const bar = share === 0 ? 'bg-emerald-600' : share < 0.35 ? 'bg-amber-500' : share < 0.7 ? 'bg-orange-500' : 'bg-red-600';
          return (
            <div key={c.id} className="grid grid-cols-[7.5rem_1fr_auto] items-center gap-3 text-sm sm:grid-cols-[10rem_1fr_auto]">
              <span>{c.name}</span>
              <div className="h-2.5 overflow-hidden rounded-full bg-stone-200 dark:bg-stone-800" role="img" aria-label={`${c.name}: lost ${c.penalty} of ${c.max} points`}>
                <div className={`h-full rounded-full ${bar}`} style={{ width: `${Math.max(share * 100, share > 0 ? 2 : 0)}%` }} />
              </div>
              <span className="w-24 whitespace-nowrap text-right font-mono tabular-nums text-stone-600 dark:text-stone-400">
                {c.penalty === 0 ? '0' : `−${c.penalty}`} <span className="text-stone-400">/ {c.max}</span>
              </span>
            </div>
          );
        })}
      </div>
    </section>
  );
}
