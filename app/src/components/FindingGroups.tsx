import { useState } from 'react';
import { githubLine, type Category, type Finding, type Scan } from '../api';
import { SeverityTag } from './score';

const SHOWN = 5; // findings shown per rule before "show all"

interface Group {
  ruleId: string;
  title: string;
  points: number;
  findings: Finding[];
}

function groupByRule(findings: Finding[]): Group[] {
  const map = new Map<string, Group>();
  for (const f of findings) {
    const g = map.get(f.ruleId) ?? { ruleId: f.ruleId, title: f.title, points: 0, findings: [] };
    g.points += f.points;
    g.findings.push(f);
    map.set(f.ruleId, g);
  }
  return [...map.values()].sort((a, b) => b.points - a.points);
}

const fmt = (n: number) => (Math.round(n * 10) / 10).toString();

export default function FindingGroups({ scan, categories }: { scan: Scan; categories: Category[] }) {
  const withFindings = categories.filter((c) => c.findings.length > 0);
  if (withFindings.length === 0) {
    return <p className="rounded-md border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-900 dark:bg-emerald-950 dark:text-emerald-200">No problems found. Nice.</p>;
  }
  return (
    <section className="space-y-8">
      <h2 className="text-sm font-semibold uppercase tracking-wide text-stone-500">What was found</h2>
      {withFindings.map((c) => (
        <div key={c.id} className="space-y-3">
          <h3 className="font-semibold">
            {c.name} <span className="font-normal text-stone-500">· {c.findingCount} finding{c.findingCount === 1 ? '' : 's'}</span>
          </h3>
          {groupByRule(c.findings).map((g) => (
            <RuleGroup key={g.ruleId} group={g} scan={scan} />
          ))}
          {c.findingCount > c.findings.length && <p className="text-xs text-stone-500">Showing the first {c.findings.length} of {c.findingCount}.</p>}
        </div>
      ))}
    </section>
  );
}

function RuleGroup({ group, scan }: { group: Group; scan: Scan }) {
  const [all, setAll] = useState(false);
  const shown = all ? group.findings : group.findings.slice(0, SHOWN);
  return (
    <div className="rounded-md border border-stone-200 bg-white dark:border-stone-800 dark:bg-stone-900">
      <div className="flex items-baseline justify-between gap-3 border-b border-stone-200 px-4 py-2.5 dark:border-stone-800">
        <span className="font-medium">
          {group.title} <span className="text-sm font-normal text-stone-500">×{group.findings.length}</span>
        </span>
        <span className="shrink-0 font-mono text-sm tabular-nums text-stone-600 dark:text-stone-400">{group.points > 0 ? `−${fmt(group.points)}` : group.findings.every((f) => f.lead) ? 'worth a look' : 'capped'}</span>
      </div>
      <ul className="divide-y divide-stone-100 dark:divide-stone-800">
        {shown.map((f, i) => (
          <li key={`${f.file}:${f.line}:${i}`} className="space-y-1.5 px-4 py-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityTag severity={f.severity} />
              <a href={githubLine(scan, f.file, f.line)} target="_blank" rel="noreferrer" className="break-all font-mono text-xs text-stone-700 underline decoration-stone-300 underline-offset-2 hover:decoration-stone-700 dark:text-stone-300">
                {f.file}
                {f.line > 1 && `:${f.line}`}
              </a>
              <span
                className="ml-auto font-mono text-xs text-stone-500"
                title={f.points > 0 ? undefined : f.lead ? 'Shown for you to check. Costs no points: nothing shows user data reaching it.' : 'This rule already reached its maximum penalty'}
              >
                {f.points > 0 ? `−${fmt(f.points)}` : f.lead ? 'worth a look' : 'capped'}
              </span>
            </div>
            <p className="text-stone-700 dark:text-stone-300">{f.message}</p>
            {f.snippet && <pre className="overflow-x-auto rounded bg-stone-100 px-3 py-2 font-mono text-xs text-stone-800 dark:bg-stone-950 dark:text-stone-300">{f.snippet}</pre>}
          </li>
        ))}
      </ul>
      {group.findings.length > SHOWN && (
        <button onClick={() => setAll(!all)} className="w-full border-t border-stone-200 px-4 py-2 text-left text-sm text-stone-600 hover:bg-stone-50 dark:border-stone-800 dark:text-stone-400 dark:hover:bg-stone-800">
          {all ? 'Show fewer' : `Show all ${group.findings.length}`}
        </button>
      )}
    </div>
  );
}
