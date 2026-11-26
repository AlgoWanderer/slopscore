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

let mem;
beforeAll(async () => {
  mem = await MongoMemoryServer.create();
  await mongoose.connect(mem.getUri('test'));
});
afterAll(async () => {
  await mongoose.disconnect();
  await mem.stop();
});
beforeEach(() => Scan.deleteMany({}));

const fakeRepo = {
  owner: 'a',
  repo: 'b',
  ref: 'main',
  commit: 'abc123',
  truncated: false,
  files: [{ path: 'src/app.js', content: 'try { run(); } catch (e) {}\n' }],
  entries: [{ path: 'src/app.js', size: 28, binary: false, read: true }],
};

function setup({ scanLimit = 100 } = {}) {
  const pushed = [];
  const queue = { push: (id) => pushed.push(id), size: 0 };
  return { app: createApp({ queue, scanLimit }), pushed };
}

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

  it('lists recent finished scans, newest per repository', async () => {
    for (const score of [40, 80]) await Scan.create({ owner: 'a', repo: 'b', status: 'done', report: { score, label: 'x' } });
    await Scan.create({ owner: 'c', repo: 'd', status: 'queued' });
    const { app } = setup();
    const res = await request(app).get('/api/scans');
    expect(res.body.scans).toHaveLength(1);
    expect(res.body.scans[0]).toMatchObject({ repo: 'a/b', score: 80 });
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
