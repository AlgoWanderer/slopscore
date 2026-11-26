import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import mongoose from 'mongoose';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { parseGitHubUrl, FetchError, latestCommit as latestCommitDefault } from '@slopscore/core/review/fetchRepo';
import { Scan } from './models/Scan.js';
import { repoRoutes, pageMeta } from './repoRoutes.js';
import { readIndex, withMeta } from './og.js';

const CACHE_MS = 60 * 60 * 1000; // a repo scanned in the last hour is not scanned again
const MAX_QUEUE = 20;
const IN_PROGRESS = ['queued', 'fetching', 'reviewing'];

const hashIp = (ip) => createHash('sha256').update(String(ip)).digest('hex').slice(0, 16);
const notFound = (res) => res.status(404).json({ error: { code: 'not_found', message: 'No scan with that id.' } });

/**
 * POST /api/scans: reuses a running scan, or a recent one if the code has not changed since;
 * otherwise queues a new scan.
 */
function startScan(queue, latestCommit) {
  return async (req, res) => {
    let target;
    try {
      target = parseGitHubUrl(req.body?.url);
    } catch (err) {
      if (err instanceof FetchError) return res.status(400).json({ error: { code: err.code, message: err.message } });
      throw err;
    }
    // GitHub names are case-insensitive, so the cache key is lower-case.
    const key = { owner: target.owner.toLowerCase(), repo: target.repo.toLowerCase(), ref: target.ref };
    const recent = await Scan.findOne({
      ...key,
      $or: [{ status: { $in: IN_PROGRESS } }, { status: 'done', createdAt: { $gt: new Date(Date.now() - CACHE_MS) } }],
    }).sort({ createdAt: -1 });
    // A recent result is only reused if nothing was pushed since. When GitHub cannot say, reuse it.
    const changed = recent?.status === 'done' && recent.commit && (await latestCommit(key))?.startsWith(recent.commit) === false;
    if (recent && !changed) return res.status(200).json({ ...recent.toPublic(), cached: true });

    if (queue.size >= MAX_QUEUE) return res.status(503).json({ error: { code: 'busy', message: 'Lots of scans are running right now. Try again in a minute.' } });

    const scan = await Scan.create({ ...key, displayName: `${target.owner}/${target.repo}`, requesterHash: hashIp(req.ip) });
    queue.push(scan.id);
    res.status(202).json({ ...scan.toPublic(), cached: false });
  };
}

async function getScan(req, res) {
  if (!mongoose.isValidObjectId(req.params.id)) return notFound(res);
  const scan = await Scan.findById(req.params.id);
  if (!scan) return notFound(res);
  res.json(scan.toPublic());
}

/** Serves the built React app. Every page is the same app; the server fills in link-preview tags. */
function serveApp(app, staticDir) {
  app.use(express.static(staticDir, { index: false, maxAge: '1h' }));
  const index = readIndex(staticDir);
  app.get('/{*splat}', async (req, res) => {
    const meta = await pageMeta(req.path, `${req.protocol}://${req.get('host')}`);
    res.set('Cache-Control', 'no-cache').type('html').send(withMeta(index, meta));
  });
}

/**
 * Express 5 passes errors from async handlers to the error handler at the end.
 * @param {{queue:{push(id:string):void, size:number}, staticDir?:string, scanLimit?:number,
 *   latestCommit?:(target:{owner,repo,ref})=>Promise<string|null>}} options
 */
export function createApp({ queue, staticDir, scanLimit = 10, latestCommit = latestCommitDefault }) {
  const app = express();
  app.set('trust proxy', 1);
  app.use(helmet());
  app.use(express.json({ limit: '10kb' }));

  const scanLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: scanLimit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { error: { code: 'rate_limited', message: 'Too many scans from you. Try again in a few minutes.' } },
  });

  // RENDER_GIT_COMMIT is set by Render: it shows which commit is live.
  const version = process.env.RENDER_GIT_COMMIT?.slice(0, 7) ?? 'local';
  app.get('/api/health', (_req, res) => res.json({ ok: true, db: mongoose.connection.readyState === 1, queue: queue.size, version }));
  app.post('/api/scans', scanLimiter, startScan(queue, latestCommit));
  app.get('/api/scans/:id', getScan);
  app.use('/api', repoRoutes({ queue }));
  app.use('/api', (_req, res) => res.status(404).json({ error: { code: 'not_found', message: 'Unknown endpoint.' } }));

  // In production the API also serves the built React app.
  if (staticDir && existsSync(staticDir)) serveApp(app, staticDir);

  app.use((err, _req, res, _next) => {
    console.error(err);
    res.status(500).json({ error: { code: 'internal', message: 'Something went wrong.' } });
  });
  return app;
}
