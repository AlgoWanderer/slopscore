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
  };
}

export type Status = 'queued' | 'fetching' | 'reviewing' | 'done' | 'failed';

export interface Scan {
  id: string;
  repo: string;
  ref: string | null;
  commit: string | null;
  status: Status;
  error: { code: string; message: string } | null;
  report: Report | null;
  durationMs: number | null;
  createdAt: string;
  cached?: boolean;
}

export interface RecentScan {
  id: string;
  repo: string;
  ref: string | null;
  score: number;
  label: string;
  createdAt: string;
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
export const recentScans = () => call<{ scans: RecentScan[] }>('/api/scans?limit=12').then((r) => r.scans);

/** Link to the exact line on GitHub, pinned to the commit that was reviewed. */
export function githubLine(scan: Pick<Scan, 'repo' | 'commit' | 'ref'>, file: string, line: number) {
  if (file.startsWith('(')) return `https://github.com/${scan.repo}`;
  const at = scan.commit ?? scan.ref ?? 'HEAD';
  const path = file.split('/').map(encodeURIComponent).join('/');
  return `https://github.com/${scan.repo}/blob/${at}/${path}${line > 1 ? `#L${line}` : ''}`;
}
