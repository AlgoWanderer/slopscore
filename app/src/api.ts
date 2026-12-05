export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Finding {
  ruleId: string;
  title: string;
  category: string;
  severity: Severity;
  file: string;
  line: number;
  message: string;
  snippet?: string;
  points: number;
  /** Shown for a reader to check, but costs nothing: no sign that user data reaches it. */
  lead?: boolean;
}

export interface Category {
  id: string;
  name: string;
  max: number;
  penalty: number;
  findingCount: number;
  findings: Finding[];
}

export interface Report {
  score: number;
  rawScore: number;
  label: string;
  blurb: string;
  gate: { max: number; serious: number; reason: string } | null;
  lowConfidence: string | null;
  truncated: boolean;
  sizeFactor: number;
  categories: Category[];
  stats: {
    files: number;
    sourceFiles: number;
    sourceLines: number;
    testFiles: number;
    languages: { name: string; lines: number; share: number }[];
    duplication: { ratio: number; blocks: { a: { file: string; line: number }; b: { file: string; line: number }; lines: number }[] };
    dependencies?: { source: 'osv' | 'none' | 'built-in'; checked: number; note: string | null };
    /** Share of the code each depth of security review covered (absent on reports made before it existed). */
    securityCoverage?: { full: number; partial: number; secretsOnly: number; note: string | null };
  };
}

export type Status = 'queued' | 'fetching' | 'reviewing' | 'done' | 'failed';

export interface Scan {
  id: string;
  repo: string;
  ref: string | null;
  defaultBranch?: boolean;
  commit: string | null;
  status: Status;
  error: { code: string; message: string } | null;
  report: Report | null;
  durationMs: number | null;
  createdAt: string;
  cached?: boolean;
}

/** The latest default-branch score of a repository (kept 90 days; the full report only a day). */
export interface RepoSummary {
  repo: string;
  score: number;
  label: string;
  commit: string | null;
  small: boolean;
  scanId: string | null;
  scannedAt: string;
}

export interface BoardRow {
  repo: string;
  score: number;
  label: string;
  scannedAt: string;
}

export interface Leaderboard {
  cleanest: BoardRow[];
  sloppiest: BoardRow[];
  recent: BoardRow[];
}

export class ApiError extends Error {
  constructor(
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { ...init, headers: { 'content-type': 'application/json', ...init?.headers } });
  } catch {
    throw new ApiError('network', 'Could not reach the server. Check your connection and try again.');
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(body?.error?.code ?? 'http', body?.error?.message ?? `Request failed (${res.status}).`);
  return body as T;
}

export const startScan = (url: string) => call<Scan>('/api/scans', { method: 'POST', body: JSON.stringify({ url }) });
export const getScan = (id: string) => call<Scan>(`/api/scans/${encodeURIComponent(id)}`);
export const getRepo = (repo: string) => call<RepoSummary>(`/api/repos/${repo.split('/').map(encodeURIComponent).join('/')}`);
export const getLeaderboard = () => call<Leaderboard>('/api/leaderboard');

/** The stable page for a repository's score (report links expire after a day). */
export const repoPath = (repo: string) => `/r/${repo}`;
export const badgeUrl = (repo: string) => `${window.location.origin}/api/badge/${repo}.svg`;

/** Link to the exact line on GitHub, pinned to the commit that was reviewed. */
export function githubLine(scan: Pick<Scan, 'repo' | 'commit' | 'ref'>, file: string, line: number) {
  if (file.startsWith('(')) return `https://github.com/${scan.repo}`;
  const at = scan.commit ?? scan.ref ?? 'HEAD';
  const path = file.split('/').map(encodeURIComponent).join('/');
  return `https://github.com/${scan.repo}/blob/${at}/${path}${line > 1 ? `#L${line}` : ''}`;
}
