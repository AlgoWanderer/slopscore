// Per-repository endpoints built on the small RepoScore records: summary, leaderboard, README
// badge and link-preview image. None of these start a scan for a repository nobody asked about.
import { Router } from 'express';
import mongoose from 'mongoose';
import { labelFor } from '@slopscore/core/review/rubric';
import { RepoScore } from './models/RepoScore.js';
import { Scan } from './models/Scan.js';
import { badgeSvg } from './badge.js';
import { cardPng } from './og.js';

const NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const REFRESH_AFTER_MS = 7 * 24 * 60 * 60 * 1000;
const LEADERBOARD_SIZE = 10;
// A repository has to earn its place: the hall of fame is for Clean scores, the hall of slop for
// Sloppy and worse. Ranking everything would put a 99 in the hall of slop when few are scored.
const FAME_MIN = 90;
const SLOP_BELOW = 70;

/** "owner/repo" from route params, or null when they cannot be a GitHub repository. */
function repoKey(owner, repo) {
  const name = String(repo ?? '').replace(/\.(?:svg|png)$/i, '');
  if (!NAME.test(owner ?? '') || !NAME.test(name)) return null;
  return `${owner}/${name}`.toLowerCase();
}

const row = (e) => ({ repo: e.name, score: e.score, label: e.label, scannedAt: e.scannedAt });

/**
 * @param {{queue:{push(id:string):void, size:number}}} options
 */
export function repoRoutes({ queue }) {
  const router = Router();
  const refreshing = new Set();

  /**
   * Badges keep themselves current: viewing a badge whose score is over a week old rescans the
   * default branch in the background. Only repositories that were already scored qualify.
   */
  async function refreshIfStale(entry) {
    if (Date.now() - entry.scannedAt.getTime() < REFRESH_AFTER_MS || refreshing.has(entry.key) || queue.size >= 3) return;
    refreshing.add(entry.key);
    try {
      const [owner, repo] = entry.key.split('/');
      const running = await Scan.exists({ owner, repo, ref: null, status: { $in: ['queued', 'fetching', 'reviewing'] } });
      if (!running) {
        const scan = await Scan.create({ owner, repo, ref: null, displayName: entry.name });
        queue.push(scan.id);
      }
    } finally {
      refreshing.delete(entry.key);
    }
  }

  router.get('/repos/:owner/:repo', async (req, res, next) => {
    try {
      const key = repoKey(req.params.owner, req.params.repo);
      const entry = key && (await RepoScore.findOne({ key }));
      if (!entry) return res.status(404).json({ error: { code: 'not_scored', message: 'This repository has not been scored yet.' } });
      // The full report is deleted after a day; say so instead of linking to nothing.
      const scanAlive = entry.scanId && mongoose.isValidObjectId(entry.scanId) && (await Scan.exists({ _id: entry.scanId }));
      res.json({ ...entry.toPublic(), scanId: scanAlive ? entry.scanId : null });
    } catch (err) {
      next(err);
    }
  });

  router.get('/leaderboard', async (_req, res, next) => {
    try {
      const [cleanest, sloppiest, recent] = await Promise.all([
        RepoScore.find({ small: false, score: { $gte: FAME_MIN } }).sort({ score: -1, sourceLines: -1 }).limit(LEADERBOARD_SIZE),
        RepoScore.find({ small: false, score: { $lt: SLOP_BELOW } }).sort({ score: 1, sourceLines: -1 }).limit(LEADERBOARD_SIZE),
        RepoScore.find().sort({ scannedAt: -1 }).limit(LEADERBOARD_SIZE),
      ]);
      res.json({ cleanest: cleanest.map(row), sloppiest: sloppiest.map(row), recent: recent.map(row) });
    } catch (err) {
      next(err);
    }
  });

  router.get('/badge/:owner/:repo', async (req, res, next) => {
    try {
      const key = repoKey(req.params.owner, req.params.repo);
      if (!key) return res.status(404).type('text/plain').send('Not a GitHub repository name.');
      const entry = await RepoScore.findOne({ key });
      if (entry) refreshIfStale(entry).catch((err) => console.error('badge refresh failed:', err));
      res
        .set({ 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=3600', 'Cross-Origin-Resource-Policy': 'cross-origin' })
        .send(badgeSvg(entry, entry?.name ?? key));
    } catch (err) {
      next(err);
    }
  });

  const sendCard = (res, entry) =>
    res.set({ 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=3600', 'Cross-Origin-Resource-Policy': 'cross-origin' }).send(cardPng(entry));

  router.get('/og/default.png', (_req, res) => sendCard(res, null));

  router.get('/og/scan/:id', async (req, res, next) => {
    try {
      const id = String(req.params.id).replace(/\.png$/i, '');
      const scan = mongoose.isValidObjectId(id) ? await Scan.findById(id) : null;
      sendCard(res, scan?.status === 'done' ? { name: scan.displayName ?? `${scan.owner}/${scan.repo}`, score: scan.report.score, label: scan.report.label } : null);
    } catch (err) {
      next(err);
    }
  });

  router.get('/og/:owner/:repo', async (req, res, next) => {
    try {
      const key = repoKey(req.params.owner, req.params.repo);
      const entry = key && (await RepoScore.findOne({ key }));
      sendCard(res, entry ? { name: entry.name, score: entry.score, label: entry.label } : null);
    } catch (err) {
      next(err);
    }
  });

  return router;
}

const SITE = { title: 'SlopScore: how sloppy is this repo?', description: 'Paste a public GitHub repo and get a 1-100 score of how sloppy its code is, with every point explained.' };

/** Title, description and preview image for a page of the site, for link previews. */
export async function pageMeta(path, base) {
  const describe = (name, score, label, image) => ({
    title: `${name} scored ${score}/100 on SlopScore`,
    description: `${label}. ${labelFor(score)?.blurb ?? ''}`.trim(),
    image,
    url: `${base}${path}`,
  });
  const repoPage = path.match(/^\/r\/([^/]+)\/([^/]+)\/?$/);
  if (repoPage) {
    const key = repoKey(repoPage[1], repoPage[2]);
    const entry = key && (await RepoScore.findOne({ key }));
    if (entry) return describe(entry.name, entry.score, entry.label, `${base}/api/og/${encodeURIComponent(repoPage[1])}/${encodeURIComponent(repoPage[2])}.png?s=${entry.score}`);
  }
  const scanPage = path.match(/^\/scan\/([0-9a-f]{24})\/?$/);
  if (scanPage) {
    const scan = await Scan.findById(scanPage[1]);
    if (scan?.status === 'done') return describe(scan.displayName ?? `${scan.owner}/${scan.repo}`, scan.report.score, scan.report.label, `${base}/api/og/scan/${scan.id}.png`);
  }
  return { ...SITE, image: `${base}/api/og/default.png`, url: `${base}${path}` };
}
