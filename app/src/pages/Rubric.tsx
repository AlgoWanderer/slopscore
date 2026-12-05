// Rendered straight from the engine's rubric, so this page always matches how scores are computed.
import { CATEGORIES, RULES, RULES_BY_CATEGORY, GATES, LABELS } from '../../../core/review/rubric.js';
import { scoreTone } from '../components/score';

type Points = number | Record<string, number>;

const describePoints = (p: Points, ruleId: string) => {
  if (ruleId === 'duplication') return '3 to 12 by share of copied lines';
  if (typeof p === 'number') return `${p}`;
  return Object.entries(p)
    .map(([sev, n]) => `${sev} ${n}`)
    .join(' · ');
};

export default function Rubric() {
  return (
    <div className="max-w-3xl space-y-10">
      <section className="space-y-3">
        <h1 className="text-3xl font-bold tracking-tight">How scoring works</h1>
        <p className="text-stone-600 dark:text-stone-400">
          Every repository starts at 100. Each problem found costs points, and every lost point on a report links to the file and line that caused it.
          SlopScore only reads code. It never installs or runs anything from a repository, and it does not try to guess whether an AI wrote the code: it
          measures concrete problems.
        </p>
      </section>

      <section className="space-y-3">
        <h2 className="text-xl font-semibold">The limits that keep it fair</h2>
        <ul className="list-disc space-y-2 pl-5 text-stone-700 dark:text-stone-300">
          <li>Each rule has a cap, so a hundred copies of the same mistake cannot sink a score on their own.</li>
          <li>Each category has a cap too: security can cost at most 40 points, reliability and maintainability 20 each, hygiene and dependencies 10 each.</li>
          <li>
            Reliability and maintainability are judged by density: points per problem are divided by the codebase size in units of 5,000 lines, so ten long
            functions in 50,000 lines cost what one does in 5,000.
          </li>
          <li>Tests, examples and documentation are not judged for quality. Only real leaked secrets count there.</li>
          <li>
            Serious security problems cap the score however tidy the rest is:{' '}
            {GATES.map((g, i) => (
              <span key={i}>
                {i > 0 && '; '}
                {'serious' in g ? `${g.serious}+ serious issues → at most ${g.max}` : `any critical issue → at most ${g.max}`}
              </span>
            ))}
            . "Serious" means critical, or high-severity injection, code execution or a confirmed secret.
          </li>
          <li>Repositories with under 300 lines of code get a low-confidence warning.</li>
          <li>
            Some findings are marked "worth a look" and cost nothing: a risky construct with no sign that user data reaches it, such as eval of a string the
            program built itself, unescaped template output of a value that does not look like user text, a regex that could hang, or pickle loading the
            program's own files. Once user data is visible in them, they cost points like any other finding.
          </li>
          <li>
            Login checks are judged by what their code does, not by their names: middleware or a decorator in the repository counts only if it really checks
            the user. Only code from installed packages, which SlopScore cannot read, is judged by name.
          </li>
          <li>
            Security checks go deepest for JavaScript and TypeScript. Python gets the SQL, shell, SSRF, template-injection and route checks, Go the SQL,
            shell and HTML-escaping checks, and every language gets the pattern checks (weak password hashes, signing keys in code, unverified JWTs,
            readable cookies) plus the leaked-secret check. A report says so when much of its code only got those.
          </li>
        </ul>
      </section>

      <section className="space-y-3">
        <h2 className="text-xl font-semibold">What the scores mean</h2>
        <ul className="space-y-2">
          {LABELS.map((l, i) => {
            const upper = i === 0 ? 100 : LABELS[i - 1].min - 1;
            return (
              <li key={l.label} className="flex gap-4">
                <span className={`w-16 shrink-0 font-mono font-bold ${scoreTone(l.min).text}`}>
                  {l.min}–{upper}
                </span>
                <span>
                  <span className="font-semibold">{l.label}.</span> <span className="text-stone-600 dark:text-stone-400">{l.blurb}</span>
                </span>
              </li>
            );
          })}
        </ul>
      </section>

      {CATEGORIES.map((c) => (
        <section key={c.id} className="space-y-3">
          <h2 className="text-xl font-semibold">
            {c.name} <span className="font-normal text-stone-500">· up to −{c.max}</span>
          </h2>
          <table className="w-full table-fixed text-left text-sm">
            <colgroup>
              <col className="w-[45%]" />
              <col className="w-[40%]" />
              <col className="w-[15%]" />
            </colgroup>
            <thead className="border-b border-stone-300 text-stone-500 dark:border-stone-700">
              <tr>
                <th className="py-2 pr-3 font-medium">Problem</th>
                <th className="py-2 pr-3 font-medium">Points each</th>
                <th className="py-2 font-medium">Rule cap</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-stone-200 dark:divide-stone-800">
              {(RULES_BY_CATEGORY as Record<string, string[]>)[c.id].map((id) => {
                const rule = (RULES as Record<string, { title: string; points: Points; cap: number }>)[id];
                return (
                  <tr key={id}>
                    <td className="py-2 pr-3">{rule.title}</td>
                    <td className="py-2 pr-3 font-mono text-xs">{describePoints(rule.points, id)}</td>
                    <td className="py-2 font-mono text-xs">{rule.cap}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      ))}
    </div>
  );
}
