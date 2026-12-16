import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  connectLocalIpcClient,
  isProcessAlive,
  probeIpcEndpoint,
  type HubEndpointDescriptor,
  type LocalIpcClient,
  type LocalIpcClientKind,
} from '@ag-remote/protocol';
import { getDefaultConfigDir, LocalHubStore } from './store.js';

export const DEFAULT_LOCAL_HUB_VERSION = '4.0.0-canary.3';

export interface EnsureLocalHubOptions {
  readonly configDir?: string | undefined;
  readonly hubScriptPath?: string | undefined;
  readonly timeoutMs?: number | undefined;
  /**
   * When set (or defaulting to `DEFAULT_LOCAL_HUB_VERSION` when `restartOnVersionMismatch` is true),
   * if a running Local Hub reports a different version, cleanly terminate it and respawn the updated script.
   */
  readonly expectedVersion?: string | undefined;
  readonly restartOnVersionMismatch?: boolean | undefined;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function resolveDefaultHubScript(): string {
  const envOverride = process.env['ANTIGRAVITY_REMOTE_HUB_SCRIPT']?.trim();
  if (envOverride && existsSync(envOverride)) return resolve(envOverride);

  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, 'local-hub.mjs'),
    resolve(here, '..', 'plugins', 'antigravity-remote', 'mcp', 'remote_hub', 'local-hub.mjs'),
    join(homedir(), '.gemini', 'config', 'plugins', 'antigravity-remote', 'mcp', 'remote_hub', 'local-hub.mjs'),
    join(here, 'index.js'),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return candidates[0]!;
}

/**
 * Ensures the headless Local Hub Daemon is running (spawning it detached if needed)
 * and returns its authenticated `HubEndpointDescriptor`.
 */
export async function ensureLocalHubRunning(
  opts: EnsureLocalHubOptions = {},
): Promise<HubEndpointDescriptor> {
  const configDir = opts.configDir ?? getDefaultConfigDir();
  const store = new LocalHubStore(configDir);

  const checkLive = async (): Promise<HubEndpointDescriptor | null> => {
    const desc = store.readEndpointDescriptor();
    if (!desc) return null;
    if (!isProcessAlive(desc.pid)) return null;
    const ok = await probeIpcEndpoint(desc.pipeOrSocket, 800);
    return ok ? desc : null;
  };

  const live = await checkLive();
  const expectedVersion = opts.expectedVersion;
  const shouldCheckVersion =
    opts.restartOnVersionMismatch === true || expectedVersion !== undefined;
  const targetVersion = expectedVersion ?? DEFAULT_LOCAL_HUB_VERSION;

  if (live) {
    if (!shouldCheckVersion || live.version === targetVersion) {
      return live;
    }
    // Version mismatch detected (e.g., after an in-plugin update): gracefully stop stale Local Hub
    // and respawn the current bundle cleanly.
    if (live.pid !== process.pid && isProcessAlive(live.pid)) {
      try {
        process.kill(live.pid, 'SIGTERM');
      } catch {
        // ignore if already gone or un-signalable
      }
      const stopDeadline = Date.now() + 4000;
      while (Date.now() < stopDeadline && isProcessAlive(live.pid)) {
        await sleep(100);
      }
      if (isProcessAlive(live.pid)) {
        try {
          process.kill(live.pid, 'SIGKILL');
        } catch {
          // ignore
        }
        await sleep(150);
      }
    }
    const stillUp = await checkLive();
    if (stillUp && stillUp.version === targetVersion) {
      return stillUp;
    }
    store.removeEndpointDescriptor();
  }

  const scriptPath = opts.hubScriptPath ?? resolveDefaultHubScript();
  if (!existsSync(scriptPath)) {
    throw new Error(`Cannot auto-start Local Hub Daemon: script not found at ${scriptPath}`);
  }

  const child = spawn(process.execPath, [scriptPath, `--config_dir=${configDir}`], {
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
  });
  child.unref();

  const deadline = Date.now() + (opts.timeoutMs ?? 8000);
  while (Date.now() < deadline) {
    const ready = await checkLive();
    if (ready) return ready;
    await sleep(150);
  }

  throw new Error(`Timed out waiting for Local Hub Daemon to start (${scriptPath}).`);
}

export async function connectToLocalHub(
  clientKind: LocalIpcClientKind,
  opts: EnsureLocalHubOptions = {},
): Promise<LocalIpcClient> {
  const desc = await ensureLocalHubRunning(opts);
  const selectedToken =
    clientKind === 'mcp_agent' ? (desc.agentBootToken ?? desc.bootToken) : desc.bootToken;
  return connectLocalIpcClient({
    endpointPath: desc.pipeOrSocket,
    bootToken: selectedToken,
    clientKind,
  });
}
