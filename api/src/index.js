import mongoose from 'mongoose';
import { fileURLToPath } from 'node:url';
import { createApp } from './app.js';
import { createQueue, runScan } from './scanner.js';
import { Scan } from './models/Scan.js';

const PORT = Number(process.env.PORT) || 3002;

async function connect() {
  let uri = process.env.MONGODB_URI;
  if (!uri && process.env.NODE_ENV === 'production') {
    console.error('MONGODB_URI is not set. In production SlopScore needs a real MongoDB database (for example a free MongoDB Atlas cluster).');
    process.exit(1);
  }
  if (!uri) {
    // No database configured: use a temporary in-memory MongoDB (data is lost on restart).
    const { MongoMemoryServer } = await import('mongodb-memory-server');
    const mem = await MongoMemoryServer.create();
    uri = mem.getUri('slopscore');
    console.warn('MONGODB_URI not set: using a temporary in-memory database. Scans are lost on restart.');
  }
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 15000 });
}

await connect();

// Scans that were running when the server stopped will never finish: mark them failed.
await Scan.updateMany(
  { status: { $in: ['queued', 'fetching', 'reviewing'] } },
  { status: 'failed', error: { code: 'interrupted', message: 'The server restarted during this scan. Scan again.' } },
);

const queue = createQueue(runScan, 1);
const staticDir = fileURLToPath(new URL('../../app/dist', import.meta.url));
const app = createApp({ queue, staticDir });

app.listen(PORT, () => console.log(`SlopScore API on http://localhost:${PORT}`));
