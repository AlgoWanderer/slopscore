import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import mongoose from 'mongoose';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { parseGitHubUrl, FetchError } from '@slopscore/core/review/fetchRepo';
import { Scan } from './models/Scan.js';

const CACHE_MS = 60 * 60 * 1000; // a repo scanned in the last hour is not scanned again
const MAX_QUEUE = 20;
const IN_PROGRESS = ['queued', 'fetching', 'reviewing'];

const hashIp = (ip) => createHash('sha256').update(String(ip)).digest('hex').slice(0, 16);

/**
 * @param {{queue:{push(id:string):void, size:number}, staticDir?:string, scanLimit?:number}} options
 */
export function createApp({ queue, staticDir, scanLimit = 10 }) {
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

  app.post('/api/scans', scanLimiter, async (req, res, next) => {
    try {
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
      if (recent) return res.status(200).json({ ...recent.toPublic(), cached: true });

      if (queue.size >= MAX_QUEUE) return res.status(503).json({ error: { code: 'busy', message: 'Lots of scans are running right now. Try again in a minute.' } });

      const scan = await Scan.create({ ...key, displayName: `${target.owner}/${target.repo}`, requesterHash: hashIp(req.ip) });
      queue.push(scan.id);
      res.status(202).json({ ...scan.toPublic(), cached: false });
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/scans', async (req, res, next) => {
    try {
      const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 12, 1), 50);
      const scans = await Scan.find({ status: 'done' }, { owner: 1, repo: 1, displayName: 1, resolvedRef: 1, 'report.score': 1, 'report.label': 1, createdAt: 1 })
        .sort({ createdAt: -1 })
        .limit(limit * 3);
      // One row per repository: the newest scan wins.
      const seen = new Set();
      const rows = [];
      for (const s of scans) {
        const name = `${s.owner}/${s.repo}`;
        if (seen.has(name)) continue;
        seen.add(name);
        rows.push({ id: s.id, repo: s.displayName ?? name, ref: s.resolvedRef, score: s.report?.score, label: s.report?.label, createdAt: s.createdAt });
        if (rows.length === limit) break;
      }
      res.json({ scans: rows });
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/scans/:id', async (req, res, next) => {
    try {
      if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: { code: 'not_found', message: 'No scan with that id.' } });
      const scan = await Scan.findById(req.params.id);
      if (!scan) return res.status(404).json({ error: { code: 'not_found', message: 'No scan with that id.' } });
      res.json(scan.toPublic());
    } catch (err) {
      next(err);
    }
  });

  app.use('/api', (_req, res) => res.status(404).json({ error: { code: 'not_found', message: 'Unknown endpoint.' } }));

  // In production the API also serves the built React app.
  if (staticDir && existsSync(staticDir)) {
    app.use(express.static(staticDir, { index: false, maxAge: '1h' }));
    app.get('/{*splat}', (_req, res) => res.sendFile('index.html', { root: staticDir }));
  }

  app.use((err, _req, res, _next) => {
    console.error(err);
    res.status(500).json({ error: { code: 'internal', message: 'Something went wrong.' } });
  });

  return app;
}
