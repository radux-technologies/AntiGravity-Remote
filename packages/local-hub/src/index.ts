import { resolveCanonicalConfigDir } from '@ag-remote/protocol';
import { LocalHubService } from './hub-service.js';
import { startHubIpcServer, type RunningHubIpcServer } from './ipc-server.js';
import { LocalHubStore } from './store.js';

export * from './store.js';
export * from './local-attach-client.js';
export * from './swarm-correlator.js';
export * from './hub-service.js';
export * from './ipc-server.js';
export * from './launcher.js';
export * from './setup-engine.js';
export * from './update-engine.js';
export * from './updater-worker.js';

export async function startLocalHubDaemon(
  argv: readonly string[] = process.argv.slice(2),
): Promise<RunningHubIpcServer> {
  const { configDir } = resolveCanonicalConfigDir({ argv });
  const store = new LocalHubStore(configDir);
  const service = new LocalHubService({ store });
  const running = await startHubIpcServer({ service });

  const shutdown = () => {
    void running
      .close()
      .catch(() => {})
      .finally(() => process.exit(0));
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);

  process.stderr.write(
    `[local-hub] listening on ${running.descriptor.pipeOrSocket} (pid=${process.pid}, hostId=${running.descriptor.hostId}, startedAt=${new Date().toISOString()})\n`,
  );
  return running;
}

export * from './fleet-upgrade.js';
