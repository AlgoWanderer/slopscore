import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router';
import { startScan, ApiError } from '../api';

const EXAMPLES = ['expressjs/express', 'pallets/flask', 'OWASP/NodeGoat'];

export default function ScanForm() {
  const [url, setUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  async function submit(value: string) {
    if (!value.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      const scan = await startScan(value.trim());
      navigate(`/scan/${scan.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Something went wrong.');
      setBusy(false);
    }
  }

  return (
    <div>
      <form
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          submit(url);
        }}
        className="flex flex-col gap-2 sm:flex-row"
      >
        <label htmlFor="repo-url" className="sr-only">
          GitHub repository link
        </label>
        <input
          id="repo-url"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://github.com/owner/repo"
          autoComplete="off"
          spellCheck={false}
          className="min-w-0 flex-1 rounded-md border border-stone-300 bg-white px-4 py-3 font-mono text-sm outline-none focus:border-stone-900 focus:ring-2 focus:ring-stone-900/10 dark:border-stone-700 dark:bg-stone-900 dark:focus:border-stone-300"
        />
        <button
          type="submit"
          disabled={busy || !url.trim()}
          className="rounded-md bg-stone-900 px-6 py-3 text-sm font-semibold text-stone-50 hover:bg-stone-700 disabled:cursor-not-allowed disabled:opacity-40 dark:bg-stone-100 dark:text-stone-900 dark:hover:bg-stone-300"
        >
          {busy ? 'Starting…' : 'Score it'}
        </button>
      </form>
      {error && (
        <p role="alert" className="mt-3 text-sm text-red-700 dark:text-red-400">
          {error}
        </p>
      )}
      <p className="mt-3 text-sm text-stone-500">
        Try:{' '}
        {EXAMPLES.map((ex, i) => (
          <span key={ex}>
            {i > 0 && ', '}
            <button type="button" onClick={() => submit(ex)} className="font-mono text-stone-700 underline decoration-stone-300 underline-offset-2 hover:decoration-stone-700 dark:text-stone-300">
              {ex}
            </button>
          </span>
        ))}
      </p>
    </div>
  );
}
