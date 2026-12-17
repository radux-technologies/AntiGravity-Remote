import { resolveCanonicalConfigDir } from '@ag-remote/protocol';
import { LocalHubStore, startLocalHubDaemon } from './index.js';

const MAX_FATAL_LOG_CHARS = 4096;
let fatalExitStarted = false;

function handleFatal(label: string, err: unknown): void {
  if (fatalExitStarted) return;
  fatalExitStarted = true;
  const raw = err instanceof Error ? (err.stack ?? err.message) : String(err);
  const bounded =
    raw.length > MAX_FATAL_LOG_CHARS ? `${raw.slice(0, MAX_FATAL_LOG_CHARS)}...` : raw;
  try {
    process.stderr.write(`[local-hub] ${new Date().toISOString()} ${label}: ${bounded}\n`);
  } catch {
    // ignore stderr write failures during shutdown
  }
  try {
    const { configDir } = resolveCanonicalConfigDir({ argv: process.argv.slice(2) });
    const store = new LocalHubStore(configDir);
    const current = store.readEndpointDescriptor();
    if (current && current.pid === process.pid) {
      store.removeEndpointDescriptor();
    }
  } catch {
    // best-effort stale endpoint descriptor cleanup
  }
  process.exit(1);
}

process.on('uncaughtException', (err) => handleFatal('uncaughtException', err));
process.on('unhandledRejection', (reason) => handleFatal('unhandledRejection', reason));

startLocalHubDaemon().catch((err) => handleFatal('fatal startup error', err));
