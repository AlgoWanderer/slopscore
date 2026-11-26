// Worker thread entry: runs one scan and reports back. Errors are sent as plain data.
import { parentPort, workerData } from 'node:worker_threads';
import { FetchError } from '@slopscore/core/review/fetchRepo';
import { makeWork } from './work.js';

const work = makeWork();
try {
  const result = await work(workerData.url, (stage) => parentPort.postMessage({ type: 'stage', stage }));
  parentPort.postMessage({ type: 'done', result });
} catch (err) {
  // Only FetchErrors carry messages meant for users; anything else stays internal.
  const known = err instanceof FetchError;
  parentPort.postMessage({ type: 'error', known, error: { code: known ? err.code : 'internal', message: String(err?.message ?? err) } });
}
