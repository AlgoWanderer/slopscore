import type { Severity } from '../api';

/** One colour scale for every score on the site. */
export function scoreTone(score: number) {
  if (score >= 90) return { text: 'text-emerald-700 dark:text-emerald-400', bar: 'bg-emerald-600', ring: 'border-emerald-600' };
  if (score >= 70) return { text: 'text-amber-600 dark:text-amber-400', bar: 'bg-amber-500', ring: 'border-amber-500' };
  if (score >= 40) return { text: 'text-orange-600 dark:text-orange-400', bar: 'bg-orange-500', ring: 'border-orange-500' };
  return { text: 'text-red-700 dark:text-red-400', bar: 'bg-red-600', ring: 'border-red-600' };
}

export function ScoreBadge({ score, size = 'sm' }: { score: number; size?: 'sm' | 'lg' }) {
  const tone = scoreTone(score);
  if (size === 'lg') {
    return (
      <div className={`flex h-32 w-32 shrink-0 flex-col items-center justify-center rounded-full border-8 ${tone.ring}`}>
        <span className={`font-mono text-5xl font-bold tabular-nums ${tone.text}`}>{score}</span>
        <span className="text-xs text-stone-500">out of 100</span>
      </div>
    );
  }
  return <span className={`font-mono text-lg font-bold tabular-nums ${tone.text}`}>{score}</span>;
}

const SEVERITY: Record<Severity, string> = {
  critical: 'bg-red-700 text-white',
  high: 'bg-orange-600 text-white',
  medium: 'bg-amber-200 text-amber-950 dark:bg-amber-300',
  low: 'bg-stone-200 text-stone-700 dark:bg-stone-700 dark:text-stone-200',
};

export function SeverityTag({ severity }: { severity: Severity }) {
  return <span className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wide ${SEVERITY[severity]}`}>{severity}</span>;
}
