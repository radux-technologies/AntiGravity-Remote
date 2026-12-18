import { spawn } from 'node:child_process';
import { closeSync, existsSync } from 'node:fs';
import { resolveCanonicalConfigDir } from '@ag-remote/protocol';
import { LocalHubService } from './hub-service.js';
import { startHubIpcServer, type RunningHubIpcServer } from './ipc-server.js';
import {
  prepareLocalHubLogFd,
  resolveDefaultHubScript,
  resolveNodeExecutable,
} from './launcher.js';
import { LocalHubStore } from './store.js';

export * from './store.js';
export * from './local-attach-client.js';
export * from './swarm-correlator.js';
export * from './remote-hub-client.js';
export * from './hub-metrics.js';
export * from './hub-sync.js';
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
  let running: RunningHubIpcServer | null = null;
  let lifecycleHandled = false;
  const onLifecycleAction = async (action: 'restart' | 'stop'): Promise<void> => {
    if (lifecycleHandled) return;
    lifecycleHandled = true;
    try {
      await running?.close();
    } catch {
      // best-effort shutdown
    }
    if (action === 'restart') {
      try {
        const scriptPath = resolveDefaultHubScript();
        if (existsSync(scriptPath)) {
          const nodeExec = resolveNodeExecutable();
          const logFd = prepareLocalHubLogFd(configDir);
          const spawnEnv: NodeJS.ProcessEnv = { ...(nodeExec.env ?? process.env) };
          delete spawnEnv['ANTIGRAVITY_SIDECAR_UI_TOKEN'];
          delete spawnEnv['ANTIGRAVITY_SIDECAR_WEB_PORT'];
          try {
            const child = spawn(nodeExec.command, [scriptPath, `--config_dir=${configDir}`], {
              detached: true,
              stdio: logFd !== null ? ['ignore', 'ignore', logFd] : 'ignore',
              windowsHide: true,
              shell: false,
              env: spawnEnv,
            });
            child.unref();
          } finally {
            if (logFd !== null) {
              try {
                closeSync(logFd);
              } catch {
                // ignore
              }
            }
          }
        }
      } catch (err) {
        try {
          process.stderr.write(
            `[local-hub] restart spawn failed: ${err instanceof Error ? err.message : String(err)}\n`,
          );
        } catch {
          // ignore
        }
      }
    }
    process.exit(0);
  };

  running = await startHubIpcServer({ service, onLifecycleAction });

  const shutdown = () => {
    void running
      ?.close()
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
