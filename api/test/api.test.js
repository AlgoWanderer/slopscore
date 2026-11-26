import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import request from 'supertest';
import mongoose from 'mongoose';
import { MongoMemoryServer } from 'mongodb-memory-server';
import { FetchError } from '@slopscore/core/review/fetchRepo';
import { createApp } from '../src/app.js';
import { createQueue, runScan, compactReport, workInThread } from '../src/scanner.js';
import { makeWork } from '../src/work.js';

const noAudit = async () => ({ findings: [], checked: 0, limited: null });
import { Scan } from '../src/models/Scan.js';
import { RepoScore } from '../src/models/RepoScore.js';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

let mem;
beforeAll(async () => {
  mem = await MongoMemoryServer.create();
  await mongoose.connect(mem.getUri('test'));
});
afterAll(async () => {
  await mongoose.disconnect();
  await mem.stop();
});
beforeEach(() => Promise.all([Scan.deleteMany({}), RepoScore.deleteMany({})]));

const fakeRepo = {
  owner: 'a',
  repo: 'b',
  ref: 'main',
  commit: 'abc123',
  truncated: false,
  files: [{ path: 'src/app.js', content: 'try { run(); } catch (e) {}\n' }],
  entries: [{ path: 'src/app.js', size: 28, binary: false, read: true }],
};

function setup({ scanLimit = 100, staticDir, latestCommit = async () => null } = {}) {
  const pushed = [];
  const queue = { push: (id) => pushed.push(id), size: 0 };
  return { app: createApp({ queue, scanLimit, staticDir, latestCommit }), pushed };
}

const score = (key, score, extra = {}) =>
  RepoScore.create({ key: key.toLowerCase(), name: key, score, label: score >= 90 ? 'Clean' : 'Sloppy', scannedAt: new Date(), ...extra });

describe('POST /api/scans', () => {
  it('queues a scan for a valid link', async () => {
    const { app, pushed } = setup();
    const res = await request(app).post('/api/scans').send({ url: 'https://github.com/Owner/Repo' });
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ repo: 'Owner/Repo', status: 'queued', cached: false });
    expect(pushed).toEqual([res.body.id]);
  });

  it('rejects links that are not GitHub repositories', async () => {
    const { app } = setup();
    const res = await request(app).post('/api/scans').send({ url: 'https://gitlab.com/a/b' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('not_github');
  });

  it('reuses a recent or running scan of the same repository', async () => {
    const { app, pushed } = setup();
    const first = await request(app).post('/api/scans').send({ url: 'github.com/a/b' });
    const second = await request(app).post('/api/scans').send({ url: 'https://github.com/A/B' });
    expect(second.status).toBe(200);
    expect(second.body).toMatchObject({ id: first.body.id, cached: true });
    expect(pushed).toHaveLength(1);
  });

  it('rescans when new code was pushed since a recent result, and reuses it otherwise', async () => {
    const done = await Scan.create({ owner: 'a', repo: 'b', ref: null, status: 'done', commit: 'abc1234', report: { score: 80, label: 'Some slop' } });
    const same = setup({ latestCommit: async () => 'abc1234' + '0'.repeat(33) });
    expect((await request(same.app).post('/api/scans').send({ url: 'a/b' })).body).toMatchObject({ id: done.id, cached: true });
    const unknown = setup({ latestCommit: async () => null });
    expect((await request(unknown.app).post('/api/scans').send({ url: 'a/b' })).body).toMatchObject({ id: done.id, cached: true });
    const pushedSince = setup({ latestCommit: async () => 'f'.repeat(40) });
    const res = await request(pushedSince.app).post('/api/scans').send({ url: 'a/b' });
    expect(res.status).toBe(202);
    expect(pushedSince.pushed).toEqual([res.body.id]);
  });

  it('rate limits each client', async () => {
    const { app } = setup({ scanLimit: 2 });
    await request(app).post('/api/scans').send({ url: 'a/one' });
    await request(app).post('/api/scans').send({ url: 'a/two' });
    const res = await request(app).post('/api/scans').send({ url: 'a/three' });
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('rate_limited');
  });
});

describe('runScan', () => {
  it('stores the report when the review succeeds', async () => {
    const scan = await Scan.create({ owner: 'a', repo: 'b' });
    await runScan(scan.id, { work: makeWork({ fetch: async () => fakeRepo, audit: noAudit }) });
    const { app } = setup();
    const res = await request(app).get(`/api/scans/${scan.id}`);
    expect(res.body.status).toBe('done');
    expect(res.body.commit).toBe('abc123');
    expect(res.body.report.score).toBeGreaterThan(0);
    const reliability = res.body.report.categories.find((c) => c.id === 'reliability');
    expect(reliability.findings[0]).toMatchObject({ ruleId: 'empty-catch', file: 'src/app.js', line: 1 });
  });

  it('stores a readable error when fetching fails', async () => {
    const scan = await Scan.create({ owner: 'a', repo: 'missing' });
    await runScan(scan.id, {
      work: makeWork({
        fetch: async () => {
          throw new FetchError('not_found', 'Repository not found.');
        },
      }),
    });
    const saved = await Scan.findById(scan.id);
    expect(saved.toPublic()).toMatchObject({ status: 'failed', error: { code: 'not_found', message: 'Repository not found.' }, report: null });
  });
});

describe('workInThread', () => {
  it('runs in a worker and passes user-facing errors back as FetchErrors', async () => {
    // A non-GitHub link fails inside the worker before any network request.
    const err = await workInThread('https://gitlab.com/a/b', () => {}).catch((e) => e);
    expect(err).toBeInstanceOf(FetchError);
    expect(err.code).toBe('not_github');
  });
});

describe('reading scans', () => {
  it('returns 404 for unknown or malformed ids', async () => {
    const { app } = setup();
    expect((await request(app).get('/api/scans/nope')).status).toBe(404);
    expect((await request(app).get(`/api/scans/${new mongoose.Types.ObjectId()}`)).status).toBe(404);
  });

});

describe('repository scores', () => {
  const work = makeWork({ fetch: async () => fakeRepo, audit: noAudit });

  it('records default-branch scans only, so a side branch cannot stand in for the badge', async () => {
    const main = await Scan.create({ owner: 'a', repo: 'b', displayName: 'A/b' });
    await runScan(main.id, { work });
    const side = await Scan.create({ owner: 'c', repo: 'd', ref: 'clean-branch' });
    await runScan(side.id, { work });
    const entries = await RepoScore.find();
    expect(entries.map((e) => [e.key, e.name, e.scanId])).toEqual([['a/b', 'A/b', main.id]]);
    expect(entries[0].small).toBe(true); // one line of code
  });

  it('returns a summary, and no report link once the full report has expired', async () => {
    const { app } = setup();
    await score('Owner/Repo', 92, { scanId: new mongoose.Types.ObjectId().toString() });
    const res = await request(app).get('/api/repos/owner/repo');
    expect(res.body).toMatchObject({ repo: 'Owner/Repo', score: 92, label: 'Clean', scanId: null });
    expect((await request(app).get('/api/repos/owner/other')).status).toBe(404);
  });

  it('ranks only big-enough repositories, and only clean ones as fame and sloppy ones as slop', async () => {
    await score('x/clean', 98);
    await score('x/fine', 91);
    await score('x/middling', 80);
    await score('x/messy', 30);
    await score('x/tiny', 100, { small: true });
    const { app } = setup();
    const res = await request(app).get('/api/leaderboard');
    expect(res.body.cleanest.map((r) => r.repo)).toEqual(['x/clean', 'x/fine']);
    expect(res.body.sloppiest.map((r) => r.repo)).toEqual(['x/messy']);
    expect(res.body.recent.map((r) => r.repo)).toContain('x/tiny');
  });
});

describe('badges and previews', () => {
  it('serves an SVG badge any site can embed, with the score or "not scored"', async () => {
    await score('Owner/Repo', 92);
    const { app } = setup();
    const svg = (path) => request(app).get(path).buffer(true).parse((r, done) => {
      let body = '';
      r.on('data', (c) => (body += c));
      r.on('end', () => done(null, body));
    });
    const res = await svg('/api/badge/owner/repo.svg');
    expect(res.headers['content-type']).toMatch(/image\/svg\+xml/);
    expect(res.headers['cross-origin-resource-policy']).toBe('cross-origin');
    expect(res.body).toContain('92 clean');
    expect((await svg('/api/badge/owner/unknown.svg')).body).toContain('not scored');
    expect((await request(app).get('/api/badge/bad%20name/x.svg')).status).toBe(404);
  });

  it('rescans a stale badge in the background, but never a repository nobody scored', async () => {
    await score('old/repo', 80, { scannedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000) });
    const { app, pushed } = setup();
    await request(app).get('/api/badge/old/repo.svg');
    await request(app).get('/api/badge/never/scored.svg');
    await new Promise((r) => setTimeout(r, 50));
    expect(pushed).toHaveLength(1);
    expect(await Scan.findById(pushed[0])).toMatchObject({ owner: 'old', repo: 'repo', ref: null });
  });

  it('renders the preview card as a PNG', async () => {
    await score('Owner/Repo', 41);
    const { app } = setup();
    const res = await request(app).get('/api/og/owner/repo.png').buffer(true);
    expect(res.headers['content-type']).toBe('image/png');
    expect(res.body.subarray(1, 4).toString()).toBe('PNG');
  });

  it('fills in link-preview tags on report pages', async () => {
    await score('Owner/Repo', 92);
    const staticDir = mkdtempSync(join(tmpdir(), 'slopscore-'));
    writeFileSync(join(staticDir, 'index.html'), '<html><head><title>x</title><meta name="description" content="y" /></head><body></body></html>');
    const { app } = setup({ staticDir });
    const page = await request(app).get('/r/owner/repo');
    expect(page.text).toContain('<title>Owner/Repo scored 92/100 on SlopScore</title>');
    expect(page.text).toMatch(/og:image" content="http:\/\/127\.0\.0\.1:\d+\/api\/og\/owner\/repo\.png/);
    const home = await request(app).get('/');
    expect(home.text).toContain('/api/og/default.png');
  });

  it('expires full reports after a day and repository scores after 90 days', () => {
    const ttl = (model) => model.schema.indexes().find(([, o]) => o.expireAfterSeconds)?.[1].expireAfterSeconds;
    expect(ttl(Scan)).toBe(24 * 60 * 60);
    expect(ttl(RepoScore)).toBe(90 * 24 * 60 * 60);
  });
});

describe('helpers', () => {
  it('caps stored findings per category but keeps the true count', () => {
    const findings = Array.from({ length: 250 }, (_, i) => ({ ruleId: 'x', line: i }));
    const out = compactReport({ score: 50, categories: [{ id: 'security', scaled: false, findings }] }, false);
    expect(out.categories[0]).toMatchObject({ findingCount: 250 });
    expect(out.categories[0].findings).toHaveLength(200);
    expect(out.categories[0]).not.toHaveProperty('scaled');
  });

  it('runs queued jobs one at a time', async () => {
    const order = [];
    let release;
    const run = (id) =>
      new Promise((resolve) => {
        order.push(`start ${id}`);
        release = () => {
          order.push(`end ${id}`);
          resolve();
        };
      });
    const queue = createQueue(run, 1);
    queue.push('1');
    queue.push('2');
    expect(order).toEqual(['start 1']);
    release();
    await new Promise((r) => setTimeout(r, 0));
    expect(order).toEqual(['start 1', 'end 1', 'start 2']);
    release();
  });
});
