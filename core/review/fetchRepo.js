// Downloads a public GitHub repository as a tarball and unpacks it in memory.
// Nothing is written to disk and nothing from the repository is ever executed.
import { createGunzip } from 'node:zlib';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import tar from 'tar-stream';

export const LIMITS = Object.freeze({
  maxArchiveBytes: 60 * 1024 * 1024, // compressed download
  maxUnpackedBytes: 600 * 1024 * 1024, // guards against gzip bombs
  maxEntries: 30000,
  maxTextFileBytes: 512 * 1024, // larger files are listed but not read
  maxTotalTextBytes: 80 * 1024 * 1024,
  timeoutMs: 60000,
});

export class FetchError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const NAME = /^[A-Za-z0-9_.-]{1,100}$/;

/**
 * Accepts `https://github.com/owner/repo`, `github.com/owner/repo/tree/branch`, `owner/repo` and `.git` URLs.
 * @returns {{owner:string, repo:string, ref:string|null}}
 */
export function parseGitHubUrl(input) {
  let s = String(input ?? '').trim();
  if (!s) throw new FetchError('bad_url', 'Paste a GitHub repository link.');
  s = s.replace(/^git\+/, '').replace(/^git@github\.com:/i, 'https://github.com/');
  if (!/^[a-z]+:\/\//i.test(s)) s = /^(www\.)?github\.com\//i.test(s) ? `https://${s}` : `https://github.com/${s}`;
  let url;
  try {
    url = new URL(s);
  } catch {
    throw new FetchError('bad_url', 'That does not look like a link.');
  }
  if (!/^(www\.)?github\.com$/i.test(url.hostname)) throw new FetchError('not_github', 'Only GitHub repositories are supported for now.');
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length < 2) throw new FetchError('bad_url', 'The link needs both an owner and a repository, like github.com/owner/repo.');
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, '');
  if (!NAME.test(owner) || !NAME.test(repo)) throw new FetchError('bad_url', 'That owner or repository name is not valid.');
  let ref = null;
  if ((parts[2] === 'tree' || parts[2] === 'commit') && parts[3]) ref = decodeURIComponent(parts.slice(3).join('/'));
  return { owner, repo, ref };
}

/** True when the first bytes contain a NUL byte, the usual sign of a binary file. */
export function looksBinary(buf) {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function headers(token) {
  const h = { 'User-Agent': 'slopscore', Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
  if (token) h.Authorization = `Bearer ${token}`;
  return h;
}

/**
 * The commit a branch, tag or the default branch (ref null) points at right now, as a full SHA.
 * One small request. Returns null when GitHub cannot say (rate limit, timeout, unknown ref).
 */
export async function latestCommit({ owner, repo, ref }, { token = process.env.GITHUB_TOKEN, fetchImpl = fetch } = {}) {
  try {
    const res = await fetchImpl(`https://api.github.com/repos/${owner}/${repo}/commits/${encodeURIComponent(ref ?? 'HEAD')}`, {
      headers: { ...headers(token), Accept: 'application/vnd.github.sha' },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return null;
    const sha = (await res.text()).trim();
    return /^[0-9a-f]{40}$/.test(sha) ? sha : null;
  } catch {
    return null;
  }
}

async function getRepoMeta({ owner, repo }, { token, fetchImpl, signal }) {
  const res = await fetchImpl(`https://api.github.com/repos/${owner}/${repo}`, { headers: headers(token), signal });
  if (res.status === 404) throw new FetchError('not_found', 'Repository not found. It may be private or the link may be wrong.');
  if (res.status === 403 || res.status === 429) throw new FetchError('rate_limited', 'GitHub rate limit reached. Try again in a few minutes.');
  if (!res.ok) throw new FetchError('github_error', `GitHub returned ${res.status}.`);
  const meta = await res.json();
  return { defaultBranch: meta.default_branch, private: Boolean(meta.private), sizeKb: meta.size ?? 0, stars: meta.stargazers_count ?? 0, description: meta.description ?? '' };
}

/**
 * Unpacks a .tar.gz stream into memory.
 * @returns {Promise<{files:{path:string,content:string}[], entries:{path:string,size:number,binary:boolean,read:boolean}[], commit:string|null, truncated:boolean}>}
 */
export async function unpackTarball(stream, limits = LIMITS) {
  const files = [];
  const entries = [];
  let unpacked = 0;
  let textBytes = 0;
  let commit = null;
  let truncated = false;
  const extract = tar.extract();

  extract.on('entry', (header, entry, next) => {
    const done = () => {
      entry.resume();
      entry.on('end', next);
    };
    if (entries.length >= limits.maxEntries) {
      truncated = true;
      return done();
    }
    // GitHub tarballs wrap everything in "<owner>-<repo>-<sha>/": strip it.
    const raw = header.name.replace(/\\/g, '/');
    const slash = raw.indexOf('/');
    if (commit === null && slash > 0) commit = raw.slice(0, slash).split('-').pop() || null;
    const path = slash >= 0 ? raw.slice(slash + 1) : raw;
    // Only regular files. Symlinks, hard links and devices are listed nowhere and never followed.
    if (header.type !== 'file' || !path || path.split('/').includes('..')) return done();

    const size = header.size ?? 0;
    unpacked += size;
    if (unpacked > limits.maxUnpackedBytes) {
      truncated = true;
      extract.destroy(new FetchError('too_big', 'The repository is too large to review.'));
      return;
    }
    const record = { path, size, binary: false, read: false };
    entries.push(record);
    if (size > limits.maxTextFileBytes || textBytes + size > limits.maxTotalTextBytes) {
      if (textBytes + size > limits.maxTotalTextBytes) truncated = true;
      return done();
    }
    const chunks = [];
    entry.on('data', (c) => chunks.push(c));
    entry.on('end', () => {
      const buf = Buffer.concat(chunks);
      if (looksBinary(buf)) record.binary = true;
      else {
        record.read = true;
        textBytes += buf.length;
        files.push({ path, content: buf.toString('utf8') });
      }
      next();
    });
  });

  await pipeline(stream, createGunzip(), extract);
  return { files, entries, commit, truncated };
}

/** Counts bytes flowing through and fails once the limit is passed. */
function byteLimit(max) {
  let seen = 0;
  return new Transform({
    transform(chunk, _enc, cb) {
      seen += chunk.length;
      if (seen > max) cb(new FetchError('too_big', 'The repository download is too large to review.'));
      else cb(null, chunk);
    },
  });
}

/**
 * Fetches and unpacks a public GitHub repository.
 * @param {string} url
 * @param {{token?:string, fetchImpl?:typeof fetch, limits?:typeof LIMITS}} [options]
 */
export async function fetchRepo(url, options = {}) {
  const { token = process.env.GITHUB_TOKEN, fetchImpl = fetch, limits = LIMITS } = options;
  const target = parseGitHubUrl(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), limits.timeoutMs);
  try {
    const meta = await getRepoMeta(target, { token, fetchImpl, signal: controller.signal });
    if (meta.private) throw new FetchError('not_found', 'Only public repositories can be reviewed.');
    const ref = target.ref ?? meta.defaultBranch;
    const res = await fetchImpl(`https://api.github.com/repos/${target.owner}/${target.repo}/tarball/${encodeURIComponent(ref)}`, {
      headers: headers(token),
      signal: controller.signal,
      redirect: 'follow',
    });
    if (res.status === 404) throw new FetchError('not_found', `Branch or commit "${ref}" was not found.`);
    if (!res.ok || !res.body) throw new FetchError('github_error', `GitHub returned ${res.status} for the download.`);
    const declared = Number(res.headers.get('content-length'));
    if (declared > limits.maxArchiveBytes) throw new FetchError('too_big', 'The repository download is too large to review.');
    const body = Readable.fromWeb(res.body).pipe(byteLimit(limits.maxArchiveBytes));
    const unpacked = await unpackTarball(body, limits);
    return { ...target, ref, meta, ...unpacked };
  } catch (err) {
    if (err?.name === 'AbortError') throw new FetchError('timeout', 'Downloading the repository took too long.');
    if (err instanceof FetchError) throw err;
    if (err?.code === 'Z_DATA_ERROR') throw new FetchError('github_error', 'The download from GitHub was corrupted.');
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
