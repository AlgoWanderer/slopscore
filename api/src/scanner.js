// Runs scans in the background: one worker thread per scan, one scan at a time.
import { Worker } from 'node:worker_threads';
import { FetchError } from '@slopscore/core/review/fetchRepo';
import { Scan } from './models/Scan.js';
import { recordRepoScore } from './models/RepoScore.js';

export { compactReport } from './work.js';

const WORKER_URL = new URL('./reviewWorker.js', import.meta.url);
const TIME_LIMIT_MS = 120000;
// Small hosts (Render's free tier has 512 MB in total) set a lower limit through the environment.
const MEMORY_LIMIT_MB = Number(process.env.WORKER_MEMORY_MB) || 1024;

/** Runs one scan in a worker thread, with a time and memory limit. */
export function workInThread(url, onStage) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(WORKER_URL, {
      workerData: { url },
      resourceLimits: { maxOldGenerationSizeMb: MEMORY_LIMIT_MB },
      execArgv: ['--disable-warning=ExperimentalWarning'],
    });
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate();
      fn(value);
    };
    const timer = setTimeout(() => finish(reject, new FetchError('timeout', 'Reviewing this repository took too long.')), TIME_LIMIT_MS);
    worker.on('message', (msg) => {
      if (msg.type === 'stage') onStage(msg.stage);
      else if (msg.type === 'done') finish(resolve, msg.result);
      else if (msg.type === 'error') finish(reject, msg.known ? new FetchError(msg.error.code, msg.error.message) : new Error(msg.error.message));
    });
    worker.on('error', (err) => {
      const oom = err?.code === 'ERR_WORKER_OUT_OF_MEMORY';
      finish(reject, oom ? new FetchError('too_big', 'This repository needs too much memory to review.') : err);
    });
    worker.on('exit', (code) => finish(reject, new Error(`Review worker exited with code ${code}.`)));
  });
}

/** Fetches, reviews and stores one scan. Never throws: failures are saved on the scan. */
export async function runScan(scanId, { work = workInThread } = {}) {
  const scan = await Scan.findById(scanId);
  if (!scan) return;
  const started = Date.now();
  try {
    scan.status = 'fetching';
    await scan.save();
    const url = `https://github.com/${scan.owner}/${scan.repo}${scan.ref ? `/tree/${scan.ref}` : ''}`;
    let saving = Promise.resolve();
    const result = await work(url, (stage) => {
      scan.status = stage.status;
      scan.resolvedRef = stage.ref;
      scan.commit = stage.commit;
      saving = scan.save().catch(() => {});
    });
    await saving;
    scan.resolvedRef = result.ref;
    scan.commit = result.commit;
    scan.report = result.report;
    scan.status = 'done';
  } catch (err) {
    scan.status = 'failed';
    scan.error = err instanceof FetchError ? { code: err.code, message: err.message } : { code: 'internal', message: 'Something went wrong while reviewing this repository.' };
    if (!(err instanceof FetchError)) console.error(`scan ${scanId} failed:`, err);
  }
  scan.durationMs = Date.now() - started;
  await scan.save();
  // Only default-branch scans count for badges and rankings, so a cleaner side branch
  // cannot stand in for the real code.
  if (scan.status === 'done' && !scan.ref) await recordRepoScore(scan).catch((err) => console.error('saving repo score failed:', err));
}

/** One scan at a time keeps memory bounded; queued scans wait their turn. */
export function createQueue(run = runScan, concurrency = 1) {
  const waiting = [];
  let active = 0;
  const pump = () => {
    while (active < concurrency && waiting.length) {
      const id = waiting.shift();
      active++;
      Promise.resolve(run(id)).finally(() => {
        active--;
        pump();
      });
    }
  };
  return {
    push(id) {
      waiting.push(id);
      pump();
    },
    get size() {
      return waiting.length + active;
    },
  };
}
