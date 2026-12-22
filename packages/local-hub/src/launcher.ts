import { spawn } from 'node:child_process';
import {
  accessSync,
  closeSync,
  constants,
  existsSync,
  openSync,
  renameSync,
  statSync,
  unlinkSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, posix, resolve, win32 } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  connectLocalIpcClient,
  ensureOwnerOnlyDir,
  isPreTransmissionIpcError,
  isProcessAlive,
  probeIpcEndpoint,
  type HubEndpointDescriptor,
  type LocalIpcClient,
  type LocalIpcClientKind,
} from '@ag-remote/protocol';
import { getDefaultConfigDir, LocalHubStore } from './store.js';

export const DEFAULT_LOCAL_HUB_VERSION = '9.2.0';
export const LOCAL_HUB_LOG_FILENAME = 'local-hub.log';
export const LOCAL_HUB_PREV_LOG_FILENAME = 'local-hub.prev.log';
const MAX_LOCAL_HUB_LOG_BYTES = 256 * 1024; // 256 KiB per rotated log file

export interface ResolvedNodeExecutable {
  readonly command: string;
  readonly env?: NodeJS.ProcessEnv | undefined;
}

export interface ResolveNodeExecutableOptions {
  readonly nodeExecPath?: string | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly platform?: NodeJS.Platform | undefined;
  readonly execPath?: string | undefined;
  readonly versions?: Readonly<Record<string, string | undefined>> | undefined;
  readonly homeDir?: string | undefined;
  readonly pathExists?: ((candidate: string) => boolean) | undefined;
  readonly isExecutableFile?: ((candidate: string) => boolean) | undefined;
}

export interface EnsureLocalHubOptions {
  readonly configDir?: string | undefined;
  readonly hubScriptPath?: string | undefined;
  readonly nodeExecPath?: string | undefined;
  readonly timeoutMs?: number | undefined;
  /**
   * When set (or defaulting to `DEFAULT_LOCAL_HUB_VERSION` when `restartOnVersionMismatch` is true),
   * if a running Local Hub reports a different version, cleanly terminate it and respawn the updated script.
   */
  readonly expectedVersion?: string | undefined;
  readonly restartOnVersionMismatch?: boolean | undefined;
  readonly clientVersion?: string | undefined;
  readonly lsAddress?: string | undefined;
  readonly csrfToken?: string | undefined;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function defaultIsExecutableFile(candidate: string, platform: NodeJS.Platform): boolean {
  try {
    if (!existsSync(candidate) || !statSync(candidate).isFile()) return false;
    if (platform !== 'win32') {
      accessSync(candidate, constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function isPlainNodeBinaryName(execPath: string, platform: NodeJS.Platform): boolean {
  const pathMod = platform === 'win32' ? win32 : posix;
  const leaf = pathMod.basename(execPath).toLowerCase();
  if (platform === 'win32') {
    return leaf === 'node.exe' || leaf === 'node';
  }
  return leaf === 'node' || /^node\d+(?:\.\d+)*$/.test(leaf);
}

/**
 * Resolves a Node.js executable suitable for spawning `local-hub.mjs` with `shell: false`.
 * When invoked from an Electron-hosted process (such as Antigravity's Aux Pane sidecar running
 * under `Antigravity.exe`), prefers a real `node` binary on PATH or standard install locations,
 * and falls back to `execPath` with `ELECTRON_RUN_AS_NODE=1` so it never launches a GUI window.
 */
export function resolveNodeExecutable(
  opts: ResolveNodeExecutableOptions = {},
): ResolvedNodeExecutable {
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const execPath = opts.execPath ?? process.execPath;
  const versions = opts.versions ?? process.versions;
  const home = opts.homeDir ?? homedir();
  const checkFile =
    opts.isExecutableFile ??
    (opts.pathExists
      ? opts.pathExists
      : (candidate: string) => defaultIsExecutableFile(candidate, platform));

  const explicit = opts.nodeExecPath?.trim() || env['ANTIGRAVITY_REMOTE_NODE']?.trim();
  if (explicit) {
    return { command: explicit };
  }

  const isElectronHost =
    Boolean(versions['electron']) || !isPlainNodeBinaryName(execPath, platform);
  if (!isElectronHost) {
    return { command: execPath };
  }

  const pathMod = platform === 'win32' ? win32 : posix;
  const pathRaw = env['PATH'] ?? env['Path'] ?? '';
  const pathDirs = pathRaw.split(pathMod.delimiter).map((s) => s.trim()).filter(Boolean);
  // Only select real executables on Windows (skip .cmd/.bat shims which fail under shell: false).
  const names = platform === 'win32' ? ['node.exe'] : ['node'];
  for (const dir of pathDirs) {
    for (const name of names) {
      const candidate = pathMod.join(dir, name);
      if (checkFile(candidate)) {
        return { command: candidate };
      }
    }
  }

  const fallbacks =
    platform === 'win32'
      ? [
          win32.join(env['ProgramFiles'] || 'C:\\Program Files', 'nodejs', 'node.exe'),
          win32.join(env['LOCALAPPDATA'] || win32.join(home, 'AppData', 'Local'), 'mise', 'shims', 'node.exe'),
        ]
      : ['/opt/homebrew/bin/node', '/usr/local/bin/node', '/usr/bin/node'];
  for (const candidate of fallbacks) {
    if (checkFile(candidate)) {
      return { command: candidate };
    }
  }

  if (versions['electron'] || execPath) {
    return {
      command: execPath,
      env: { ...env, ELECTRON_RUN_AS_NODE: '1' },
    };
  }
  return { command: 'node' };
}

export function resolveDefaultHubScript(hereOverride?: string): string {
  const envOverride = process.env['ANTIGRAVITY_REMOTE_HUB_SCRIPT']?.trim();
  if (envOverride && existsSync(envOverride)) return resolve(envOverride);

  const here = hereOverride ? resolve(hereOverride) : dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, 'local-hub.mjs'),
    resolve(here, '..', '..', 'mcp', 'remote_hub', 'local-hub.mjs'),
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
 * Opens the bounded owner-only `local-hub.log` file in append mode, rotating to
 * `local-hub.prev.log` when it exceeds `maxBytes`. Returns the fd (caller must close)
 * or `null` if logging cannot be opened.
 */
export function prepareLocalHubLogFd(
  configDir: string,
  maxBytes: number = MAX_LOCAL_HUB_LOG_BYTES,
): number | null {
  try {
    ensureOwnerOnlyDir(configDir);
    const logPath = join(configDir, LOCAL_HUB_LOG_FILENAME);
    const prevPath = join(configDir, LOCAL_HUB_PREV_LOG_FILENAME);
    if (existsSync(logPath)) {
      const size = statSync(logPath).size;
      if (size > maxBytes) {
        try {
          if (existsSync(prevPath)) unlinkSync(prevPath);
        } catch {
          // ignore locked previous log
        }
        try {
          renameSync(logPath, prevPath);
        } catch {
          try {
            unlinkSync(logPath);
          } catch {
            // ignore locked active log
          }
        }
      }
    }
    return openSync(logPath, 'a', 0o600);
  } catch {
    return null;
  }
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
  } else {
    const stale = store.readEndpointDescriptor();
    if (stale && !isProcessAlive(stale.pid)) {
      store.removeEndpointDescriptor();
    }
  }

  const scriptPath = opts.hubScriptPath ?? resolveDefaultHubScript();
  if (!existsSync(scriptPath)) {
    throw new Error(`Cannot auto-start Local Hub Daemon: script not found at ${scriptPath}`);
  }

  const nodeExec = resolveNodeExecutable({ nodeExecPath: opts.nodeExecPath });
  const logFd = prepareLocalHubLogFd(configDir);
  const spawnEnv: NodeJS.ProcessEnv = { ...(nodeExec.env ?? process.env) };
  delete spawnEnv['ANTIGRAVITY_SIDECAR_UI_TOKEN'];
  delete spawnEnv['ANTIGRAVITY_SIDECAR_WEB_PORT'];
  let spawnError: Error | null = null;
  try {
    const child = spawn(nodeExec.command, [scriptPath, `--config_dir=${configDir}`], {
      detached: true,
      stdio: logFd !== null ? ['ignore', 'ignore', logFd] : 'ignore',
      windowsHide: true,
      shell: false,
      env: spawnEnv,
    });
    child.once('error', (err) => {
      spawnError = err;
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

  const deadline = Date.now() + (opts.timeoutMs ?? 8000);
  while (Date.now() < deadline) {
    if (spawnError) {
      throw new Error(
        `Cannot auto-start Local Hub Daemon (${nodeExec.command}): ${(spawnError as Error).message}`,
      );
    }
    const ready = await checkLive();
    if (ready) return ready;
    await sleep(150);
  }

  throw new Error(
    `Timed out waiting for Local Hub Daemon to start (${scriptPath}). See ${join(configDir, LOCAL_HUB_LOG_FILENAME)} for stderr.`,
  );
}

export async function connectToLocalHub(
  clientKind: LocalIpcClientKind,
  opts: EnsureLocalHubOptions = {},
): Promise<LocalIpcClient> {
  const dialOnce = async (): Promise<LocalIpcClient> => {
    const desc = await ensureLocalHubRunning(opts);
    const selectedToken =
      clientKind === 'mcp_agent' ? (desc.agentBootToken ?? desc.bootToken) : desc.bootToken;
    return connectLocalIpcClient({
      endpointPath: desc.pipeOrSocket,
      bootToken: selectedToken,
      clientKind,
      ...(opts.clientVersion !== undefined ? { clientVersion: opts.clientVersion } : {}),
      ...(opts.lsAddress !== undefined ? { lsAddress: opts.lsAddress } : {}),
      ...(opts.csrfToken !== undefined ? { csrfToken: opts.csrfToken } : {}),
    });
  };

  try {
    return await dialOnce();
  } catch (err) {
    // Handle the brief race where a hub exited between probeIpcEndpoint() and createConnection().
    if (isPreTransmissionIpcError(err)) {
      return dialOnce();
    }
    throw err;
  }
}
