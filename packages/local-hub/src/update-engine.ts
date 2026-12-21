import { execFile, spawn } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import {
  canonicalJson,
  ensureOwnerOnlyDir,
  isProcessAlive,
  normalizeUpdateChannel,
  sha256Hex,
  timingSafeEqualStrings,
  writeFileAtomic,
  type ApplyUpdateInput,
  type ApplyUpdateResult,
  type AvailableReleaseInfo,
  type EventType,
  type ReleaseAssetInfo,
  type RollbackUpdateResult,
  type UpdateAuthSource,
  type UpdateChannel,
  type UpdateConfig,
  type UpdateConfigPatch,
  type UpdateStateKind,
  type UpdateStatusSnapshot,
} from '@ag-remote/protocol';
import type { LocalHubStore } from './store.js';
import {
  generateDetachedRestartWorkerScript,
  performAtomicPluginSwap,
  restoreRollbackSnapshot,
  snapshotCurrentInstallation,
  walkRegularFilesStrict,
  type StagedBinFile,
} from './updater-worker.js';

export const DEFAULT_UPDATE_REPO = 'radux-technologies/AntiGravity-Remote';
export const DEFAULT_CHECK_INTERVAL_MINUTES = 720;
const MIN_CHECK_INTERVAL_MINUTES = 5;
const MAX_CHECK_INTERVAL_MINUTES = 10_080;
const SHARED_UPDATE_LOCK_STALE_MS = 10 * 60 * 1000;
const MAX_RELEASE_API_BYTES = 4 * 1024 * 1024;
const MAX_ASSET_DOWNLOAD_BYTES = 64 * 1024 * 1024;
const MAX_DOWNLOAD_REDIRECTS = 5;
const ALLOWED_GITHUB_HOSTS = new Set([
  'api.github.com',
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

function assertAllowedGitHubUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid GitHub release URL: "${rawUrl}"`);
  }
  if (parsed.protocol !== 'https:' || !ALLOWED_GITHUB_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`Refusing disallowed release download host "${parsed.hostname}"; only official GitHub HTTPS endpoints are permitted.`);
  }
  return parsed;
}

function assertSafeAssetFileName(name: string): string {
  const base = basename(name);
  if (!base || base !== name || name.includes('..') || /[\\/]/.test(name)) {
    throw new Error(`Unsafe release asset file name rejected: "${name}"`);
  }
  return base;
}

async function readBoundedResponseBytes(res: Response, maxBytes: number, label: string): Promise<Buffer> {
  const contentLengthHeader = res.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error(`${label} exceeds maximum ${maxBytes} byte limit (Content-Length=${declared}).`);
    }
  }
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          throw new Error(`${label} exceeded maximum ${maxBytes} byte download limit.`);
        }
        chunks.push(value);
      }
    } finally {
      try {
        await reader.cancel();
      } catch {
        // ignore cancel cleanup errors
      }
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c)), total);
  }
  const ab = await res.arrayBuffer();
  if (ab.byteLength > maxBytes) {
    throw new Error(`${label} exceeds maximum ${maxBytes} byte limit (${ab.byteLength} bytes).`);
  }
  return Buffer.from(ab);
}

export interface UpdateExecResult {
  readonly ok: boolean;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly notFound?: boolean | undefined;
}

export type UpdateExecFileFn = (
  file: string,
  args: readonly string[],
  opts?: {
    readonly timeoutMs?: number | undefined;
    readonly cwd?: string | undefined;
    readonly env?: NodeJS.ProcessEnv | undefined;
  },
) => Promise<UpdateExecResult>;

export interface UpdateEngineDeps {
  readonly store: LocalHubStore;
  readonly currentVersion: string;
  readonly platform?: NodeJS.Platform | undefined;
  readonly pluginInstallDir?: string | undefined;
  readonly binInstallDir?: string | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly nowMs?: (() => number) | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly execFileImpl?: UpdateExecFileFn | undefined;
  readonly emitEvent?: ((type: EventType, payload: Record<string, unknown>) => void) | undefined;
  /** Optional custom extractor for unit tests (defaults to `tar` / `Expand-Archive`). */
  readonly extractArchiveImpl?: ((archivePath: string, destDir: string) => Promise<void>) | undefined;
  /** Disable spawning detached restart worker in unit tests. */
  readonly spawnRestartWorker?: boolean | undefined;
  /** Optional callback triggered during passive auto-update when `autoRolloutFleet` is enabled. */
  readonly onAutoRolloutFleet?: ((version: string) => Promise<void>) | undefined;
  readonly getLsTargets?:
    | (() => readonly { readonly lsAddress: string; readonly csrfToken: string }[])
    | undefined;
  readonly hasStaleMcpClient?: ((expectedVersion: string) => boolean) | undefined;
}

interface StoredUpdateConfigFile {
  readonly schemaVersion: 1;
  readonly repo: string;
  readonly channel: UpdateChannel;
  readonly autoCheck: boolean;
  readonly autoApply: boolean;
  readonly checkIntervalMinutes: number;
  readonly autoRolloutFleet?: boolean | undefined;
  readonly autoRefreshMcp: boolean;
  readonly autoRestartOnStalePlugin: boolean;
  readonly updatePlugin: boolean;
  readonly updateHostDaemon: boolean;
  readonly updateCli: boolean;
  readonly githubToken?: string | undefined;
}

interface StoredUpdateCheckCache {
  readonly schemaVersion: 1;
  readonly checkedAt: string;
  readonly repo: string;
  readonly channel: UpdateChannel;
  readonly authSource: UpdateAuthSource;
  readonly etag?: string | undefined;
  readonly latestRelease?: AvailableReleaseInfo | undefined;
  readonly lastError?: string | undefined;
}

interface StoredUpdateRuntimeState {
  readonly schemaVersion: 1;
  readonly appliedVersion?: string | undefined;
  readonly lastAppliedAt?: string | undefined;
  readonly rollbackVersion?: string | undefined;
  readonly reloadRequired?: boolean | undefined;
  readonly reloadMessage?: string | undefined;
}

interface GitHubReleaseAssetApi {
  readonly name?: string;
  readonly size?: number;
  readonly url?: string;
  readonly browser_download_url?: string;
  readonly content_type?: string;
}

interface GitHubReleaseApi {
  readonly tag_name?: string;
  readonly name?: string;
  readonly draft?: boolean;
  readonly prerelease?: boolean;
  readonly published_at?: string;
  readonly html_url?: string;
  readonly body?: string;
  readonly assets?: readonly GitHubReleaseAssetApi[];
}

export function isAutoUpdateDisabledByEnv(
  env: NodeJS.ProcessEnv = process.env,
  execArgv: readonly string[] = process.execArgv,
): boolean {
  const flag = (env['ANTIGRAVITY_REMOTE_DISABLE_AUTO_UPDATE'] ?? '').trim().toLowerCase();
  if (flag === '1' || flag === 'true' || flag === 'yes') return true;
  if ((env['NODE_ENV'] ?? '').trim().toLowerCase() === 'test') return true;
  if (env['NODE_TEST_CONTEXT']) return true;
  if (execArgv.includes('--test')) return true;
  return false;
}

export interface ParsedSemver {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly prerelease: readonly string[];
  readonly normalized: string;
}

export function parseSemver(raw: string): ParsedSemver | null {
  const clean = raw.trim().replace(/^v/i, '');
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(clean);
  if (!match) return null;
  const major = Number.parseInt(match[1]!, 10);
  const minor = Number.parseInt(match[2]!, 10);
  const patch = Number.parseInt(match[3]!, 10);
  const pre = match[4] ? match[4].split('.').filter(Boolean) : [];
  return {
    major,
    minor,
    patch,
    prerelease: pre,
    normalized: `${major}.${minor}.${patch}${pre.length ? `-${pre.join('.')}` : ''}`,
  };
}

/**
 * Compares two SemVer 2.0 versions: returns `-1` if `a < b`, `0` if equal, `1` if `a > b`.
 */
export function compareSemver(aRaw: string, bRaw: string): number {
  const a = parseSemver(aRaw);
  const b = parseSemver(bRaw);
  if (!a || !b) return aRaw.localeCompare(bRaw);
  if (a.major !== b.major) return a.major > b.major ? 1 : -1;
  if (a.minor !== b.minor) return a.minor > b.minor ? 1 : -1;
  if (a.patch !== b.patch) return a.patch > b.patch ? 1 : -1;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ai = a.prerelease[i];
    const bi = b.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number.parseInt(ai, 10) - Number.parseInt(bi, 10);
      if (diff !== 0) return diff > 0 ? 1 : -1;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai > bi ? 1 : -1;
    }
  }
  return 0;
}

export function parseSha256Sums(text: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line);
    if (!m) continue;
    const hash = m[1]!.toLowerCase();
    const rawName = m[2]!.trim().replace(/^\.\//, '');
    const baseName = rawName.split(/[\\/]/).pop() ?? rawName;
    if (baseName) {
      map.set(baseName, hash);
    }
  }
  return map;
}

export function isValidGitHubRepoSlug(repo: string): boolean {
  if (!/^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(repo)) return false;
  const [owner, name] = repo.split('/');
  if (!owner || !name) return false;
  if (owner === '.' || owner === '..' || name === '.' || name === '..') return false;
  return true;
}

function defaultExecFile(
  file: string,
  args: readonly string[],
  opts: {
    readonly timeoutMs?: number | undefined;
    readonly cwd?: string | undefined;
    readonly env?: NodeJS.ProcessEnv | undefined;
  } = {},
): Promise<UpdateExecResult> {
  return new Promise((resolvePromise) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        windowsHide: true,
        timeout: opts.timeoutMs ?? 15_000,
        maxBuffer: 1024 * 1024,
        ...(opts.cwd ? { cwd: opts.cwd } : {}),
        ...(opts.env ? { env: { ...process.env, ...opts.env } } : {}),
      },
      (err, stdout, stderr) => {
        if (!err) {
          resolvePromise({
            ok: true,
            exitCode: 0,
            stdout: String(stdout ?? ''),
            stderr: String(stderr ?? ''),
          });
          return;
        }
        const code = (err as NodeJS.ErrnoException).code;
        const exitCode = typeof (err as { code?: unknown }).code === 'number'
          ? Number((err as { code: number }).code)
          : 1;
        resolvePromise({
          ok: false,
          exitCode,
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? err.message ?? ''),
          notFound: code === 'ENOENT',
        });
      },
    );
  });
}

function safeReadJson<T>(filePath: string): T | null {
  if (!existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8')) as T;
  } catch {
    return null;
  }
}

export class UpdateEngine {
  readonly #store: LocalHubStore;
  readonly #currentVersion: string;
  readonly #platform: NodeJS.Platform;
  readonly #pluginInstallDir: string;
  readonly #binInstallDir: string;
  readonly #env: NodeJS.ProcessEnv;
  readonly #nowMs: () => number;
  readonly #fetchImpl: typeof fetch;
  readonly #execFile: UpdateExecFileFn;
  readonly #emitEvent?: ((type: EventType, payload: Record<string, unknown>) => void) | undefined;
  readonly #extractArchiveImpl?: ((archivePath: string, destDir: string) => Promise<void>) | undefined;
  readonly #spawnRestartWorker: boolean;
  readonly #onAutoRolloutFleet?: ((version: string) => Promise<void>) | undefined;
  readonly #getLsTargets?:
    | (() => readonly { readonly lsAddress: string; readonly csrfToken: string }[])
    | undefined;
  readonly #hasStaleMcpClient?: ((expectedVersion: string) => boolean) | undefined;

  readonly #configPath: string;
  readonly #checkCachePath: string;
  readonly #statePath: string;
  readonly #updatesDir: string;
  readonly #stagingRootDir: string;
  readonly #rollbackRootDir: string;
  readonly #lockPath: string;

  #inProgressState: UpdateStateKind | null = null;
  #lastAuthSource: UpdateAuthSource = 'none';
  #lastError: string | undefined;
  #lastRefreshAt: string | undefined;
  #lastRefreshOk: boolean | undefined;
  #lastRefreshMessage: string | undefined;
  #applyLock: Promise<ApplyUpdateResult> | null = null;

  constructor(deps: UpdateEngineDeps) {
    this.#store = deps.store;
    this.#currentVersion = deps.currentVersion;
    this.#platform = deps.platform ?? process.platform;
    this.#pluginInstallDir = resolve(
      deps.pluginInstallDir ??
        join(homedir(), '.gemini', 'config', 'plugins', 'antigravity-remote'),
    );
    this.#binInstallDir = resolve(deps.binInstallDir ?? join(this.#store.configDir, 'bin'));
    this.#env = deps.env ?? process.env;
    this.#nowMs = deps.nowMs ?? (() => Date.now());
    this.#fetchImpl = deps.fetchImpl ?? fetch;
    this.#execFile = deps.execFileImpl ?? defaultExecFile;
    this.#emitEvent = deps.emitEvent;
    this.#extractArchiveImpl = deps.extractArchiveImpl;
    this.#spawnRestartWorker = deps.spawnRestartWorker ?? true;
    this.#onAutoRolloutFleet = deps.onAutoRolloutFleet;
    this.#getLsTargets = deps.getLsTargets;
    this.#hasStaleMcpClient = deps.hasStaleMcpClient;

    this.#configPath = join(this.#store.configDir, 'update-config.json');
    this.#checkCachePath = join(this.#store.configDir, 'update-check.json');
    this.#statePath = join(this.#store.configDir, 'update-state.json');
    this.#updatesDir = join(this.#store.configDir, 'updates');
    this.#stagingRootDir = join(this.#updatesDir, 'staging');
    this.#rollbackRootDir = join(this.#updatesDir, 'rollback');
    this.#lockPath = join(this.#updatesDir, 'update.lock');
  }

  // -------------------------------------------------------------------------
  // Configuration (Owner-Only Storage; PAT Never Echoed Back)
  // -------------------------------------------------------------------------

  #loadStoredConfig(): StoredUpdateConfigFile {
    const raw = safeReadJson<Record<string, unknown>>(this.#configPath);
    const repo =
      typeof raw?.['repo'] === 'string' && isValidGitHubRepoSlug(raw['repo'])
        ? raw['repo']
        : DEFAULT_UPDATE_REPO;
    const channel: UpdateChannel = normalizeUpdateChannel(raw?.['channel']);
    let checkIntervalMinutes = DEFAULT_CHECK_INTERVAL_MINUTES;
    const rawMins = raw?.['checkIntervalMinutes'];
    const legacyHours = raw?.['checkIntervalHours'];
    if (
      typeof rawMins === 'number' &&
      Number.isInteger(rawMins) &&
      rawMins >= MIN_CHECK_INTERVAL_MINUTES &&
      rawMins <= MAX_CHECK_INTERVAL_MINUTES
    ) {
      checkIntervalMinutes = rawMins;
    } else if (
      typeof legacyHours === 'number' &&
      Number.isInteger(legacyHours) &&
      legacyHours >= 1 &&
      legacyHours <= 168
    ) {
      checkIntervalMinutes = legacyHours * 60;
    }
    const rawToken = raw?.['githubToken'];
    const githubToken =
      typeof rawToken === 'string' && rawToken.trim().length > 0
        ? rawToken.trim()
        : undefined;

    return {
      schemaVersion: 1,
      repo,
      channel,
      autoCheck: raw?.['autoCheck'] !== false,
      autoApply: raw?.['autoApply'] === true, // Default OFF: fail-closed until operator opts in
      checkIntervalMinutes,
      autoRolloutFleet: raw?.['autoRolloutFleet'] === true,
      autoRefreshMcp: raw?.['autoRefreshMcp'] !== false,
      autoRestartOnStalePlugin: raw?.['autoRestartOnStalePlugin'] !== false,
      updatePlugin: raw?.['updatePlugin'] !== false,
      updateHostDaemon: raw?.['updateHostDaemon'] !== false,
      updateCli: raw?.['updateCli'] !== false,
      ...(githubToken !== undefined ? { githubToken } : {}),
    };
  }

  getPublicConfig(): UpdateConfig {
    const stored = this.#loadStoredConfig();
    return {
      repo: stored.repo,
      channel: stored.channel,
      autoCheck: stored.autoCheck,
      autoApply: stored.autoApply,
      checkIntervalMinutes: stored.checkIntervalMinutes,
      autoRolloutFleet: stored.autoRolloutFleet === true,
      autoRefreshMcp: stored.autoRefreshMcp !== false,
      autoRestartOnStalePlugin: stored.autoRestartOnStalePlugin !== false,
      updatePlugin: stored.updatePlugin,
      updateHostDaemon: stored.updateHostDaemon,
      updateCli: stored.updateCli,
      hasCustomToken: Boolean(stored.githubToken),
    };
  }

  setConfig(patch: UpdateConfigPatch): UpdateStatusSnapshot {
    this.#store.ensureDirs();
    const prev = this.#loadStoredConfig();
    const nextRepo =
      patch.repo !== undefined
        ? (() => {
            if (!isValidGitHubRepoSlug(patch.repo)) {
              throw new Error(`Invalid GitHub repository slug: "${patch.repo}". Expected "owner/repo".`);
            }
            return patch.repo;
          })()
        : prev.repo;

    const nextChannel: UpdateChannel =
      patch.channel !== undefined ? normalizeUpdateChannel(patch.channel) : prev.channel;

    let nextIntervalMinutes = prev.checkIntervalMinutes;
    if (patch.checkIntervalMinutes !== undefined) {
      if (
        typeof patch.checkIntervalMinutes !== 'number' ||
        !Number.isInteger(patch.checkIntervalMinutes) ||
        patch.checkIntervalMinutes < MIN_CHECK_INTERVAL_MINUTES ||
        patch.checkIntervalMinutes > MAX_CHECK_INTERVAL_MINUTES
      ) {
        throw new Error(
          `Invalid checkIntervalMinutes: "${String(patch.checkIntervalMinutes)}". Expected an integer between ${MIN_CHECK_INTERVAL_MINUTES} and ${MAX_CHECK_INTERVAL_MINUTES}.`,
        );
      }
      nextIntervalMinutes = patch.checkIntervalMinutes;
    }

    let nextToken = prev.githubToken;
    if (patch.githubToken === null) {
      nextToken = undefined;
    } else if (typeof patch.githubToken === 'string') {
      const trimmed = patch.githubToken.trim();
      nextToken = trimmed.length > 0 ? trimmed : undefined;
    }

    const next: StoredUpdateConfigFile = {
      schemaVersion: 1,
      repo: nextRepo,
      channel: nextChannel,
      autoCheck: patch.autoCheck ?? prev.autoCheck,
      autoApply: patch.autoApply ?? prev.autoApply,
      checkIntervalMinutes: nextIntervalMinutes,
      autoRolloutFleet: patch.autoRolloutFleet ?? prev.autoRolloutFleet ?? false,
      autoRefreshMcp: patch.autoRefreshMcp ?? prev.autoRefreshMcp,
      autoRestartOnStalePlugin: patch.autoRestartOnStalePlugin ?? prev.autoRestartOnStalePlugin,
      updatePlugin: patch.updatePlugin ?? prev.updatePlugin,
      updateHostDaemon: patch.updateHostDaemon ?? prev.updateHostDaemon,
      updateCli: patch.updateCli ?? prev.updateCli,
      ...(nextToken !== undefined ? { githubToken: nextToken } : {}),
    };

    if (existsSync(this.#configPath) && canonicalJson(next) === canonicalJson(prev)) {
      return this.getUpdateStatus();
    }

    writeFileAtomic(this.#configPath, JSON.stringify(next, null, 2) + '\n', { ownerOnly: true });
    this.#store.appendAudit({
      hostId: this.#store.loadOrCreateIdentity().hostId,
      event: 'update.config_changed',
      details: {
        repo: next.repo,
        channel: next.channel,
        autoCheck: next.autoCheck,
        autoApply: next.autoApply,
        checkIntervalMinutes: next.checkIntervalMinutes,
        autoRolloutFleet: next.autoRolloutFleet,
        autoRefreshMcp: next.autoRefreshMcp,
        autoRestartOnStalePlugin: next.autoRestartOnStalePlugin,
        hasCustomToken: Boolean(next.githubToken),
      },
    });
    return this.getUpdateStatus();
  }

  getPluginInstallDir(): string {
    return this.#pluginInstallDir;
  }

  getInstalledPluginVersion(): string | undefined {
    const manifestPath = join(this.#pluginInstallDir, 'plugin.json');
    const raw = safeReadJson<{ version?: unknown }>(manifestPath);
    if (typeof raw?.version === 'string' && raw.version.trim().length > 0) {
      return raw.version.trim();
    }
    return undefined;
  }

  getLastRefreshInfo(): {
    readonly lastRefreshAt?: string | undefined;
    readonly lastRefreshOk?: boolean | undefined;
    readonly lastRefreshMessage?: string | undefined;
  } {
    return {
      ...(this.#lastRefreshAt !== undefined ? { lastRefreshAt: this.#lastRefreshAt } : {}),
      ...(this.#lastRefreshOk !== undefined ? { lastRefreshOk: this.#lastRefreshOk } : {}),
      ...(this.#lastRefreshMessage !== undefined
        ? { lastRefreshMessage: this.#lastRefreshMessage }
        : {}),
    };
  }

  clearReloadRequiredIfUpToDate(opts: { readonly emit?: boolean | undefined } = {}): boolean {
    const runtime = this.#loadRuntimeState();
    if (!runtime.reloadRequired || !runtime.appliedVersion) return false;
    if (this.#currentVersion !== runtime.appliedVersion) return false;
    if (this.#hasStaleMcpClient?.(runtime.appliedVersion)) return false;

    this.#saveRuntimeState({
      appliedVersion: runtime.appliedVersion,
      ...(runtime.lastAppliedAt !== undefined ? { lastAppliedAt: runtime.lastAppliedAt } : {}),
      ...(runtime.rollbackVersion !== undefined
        ? { rollbackVersion: runtime.rollbackVersion }
        : {}),
      reloadRequired: false,
      reloadMessage: undefined,
    });
    if (opts.emit !== false) {
      this.#emitEvent?.('update.status', { snapshot: this.getUpdateStatus() });
    }
    return true;
  }

  // -------------------------------------------------------------------------
  // Auth Token Chain (`gh auth token` -> env -> config PAT -> public)
  // -------------------------------------------------------------------------

  async resolveGitHubAuth(): Promise<{
    readonly token?: string | undefined;
    readonly source: UpdateAuthSource;
  }> {
    // 1. `gh auth token`
    const ghRes = await this.#execFile('gh', ['auth', 'token'], { timeoutMs: 3000 });
    if (ghRes.ok && ghRes.stdout.trim().length > 0) {
      return { token: ghRes.stdout.trim(), source: 'gh_cli' };
    }
    // 2. GITHUB_TOKEN / GH_TOKEN env vars
    const envToken = this.#env['GITHUB_TOKEN']?.trim() || this.#env['GH_TOKEN']?.trim();
    if (envToken) {
      return { token: envToken, source: 'env_token' };
    }
    // 3. Stored owner-only PAT in update-config.json
    const stored = this.#loadStoredConfig();
    if (stored.githubToken) {
      return { token: stored.githubToken, source: 'config_pat' };
    }
    // 4. Public unauthenticated API
    return { source: 'public' };
  }

  #buildGitHubHeaders(token: string | undefined, accept = 'application/vnd.github+json'): Record<string, string> {
    return {
      Accept: accept,
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': `AntiGravity-Remote/${this.#currentVersion}`,
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    };
  }

  // -------------------------------------------------------------------------
  // Status & Release Checking
  // -------------------------------------------------------------------------

  #listRollbackVersions(): string[] {
    if (!existsSync(this.#rollbackRootDir)) return [];
    try {
      return readdirSync(this.#rollbackRootDir, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort((a, b) => compareSemver(b, a));
    } catch {
      return [];
    }
  }

  #loadRuntimeState(): StoredUpdateRuntimeState {
    return (
      safeReadJson<StoredUpdateRuntimeState>(this.#statePath) ?? {
        schemaVersion: 1,
      }
    );
  }

  #saveRuntimeState(patch: Partial<StoredUpdateRuntimeState>): void {
    this.#store.ensureDirs();
    const prev = this.#loadRuntimeState();
    const next: StoredUpdateRuntimeState = {
      ...prev,
      ...patch,
      schemaVersion: 1,
    };
    writeFileAtomic(this.#statePath, JSON.stringify(next, null, 2) + '\n', { ownerOnly: true });
  }

  getUpdateStatus(): UpdateStatusSnapshot {
    this.clearReloadRequiredIfUpToDate({ emit: false });
    const config = this.getPublicConfig();
    const cache = safeReadJson<StoredUpdateCheckCache>(this.#checkCachePath);
    const runtime = this.#loadRuntimeState();
    const rollbacks = this.#listRollbackVersions();
    const rollbackVersion =
      runtime.rollbackVersion && rollbacks.includes(runtime.rollbackVersion)
        ? runtime.rollbackVersion
        : rollbacks[0];

    const cacheChannel = cache ? normalizeUpdateChannel(cache.channel) : undefined;
    const cachedIsPrerelease = Boolean(
      cache?.latestRelease &&
        (cache.latestRelease.prerelease ||
          (parseSemver(cache.latestRelease.version)?.prerelease.length ?? 0) > 0),
    );
    const latestRelease =
      cache && cache.repo === config.repo && cacheChannel === config.channel && !cachedIsPrerelease
        ? cache.latestRelease
        : undefined;
    const effectiveCurrent = runtime.appliedVersion && runtime.reloadRequired
      ? runtime.appliedVersion
      : this.#currentVersion;
    const updateAvailable = Boolean(
      latestRelease && compareSemver(latestRelease.version, effectiveCurrent) > 0,
    );

    const lastError = this.#lastError ?? cache?.lastError;
    let state: UpdateStateKind = 'unknown';
    if (this.#inProgressState) {
      state = this.#inProgressState;
    } else if (runtime.reloadRequired && runtime.appliedVersion) {
      state = 'applied_reload_required';
    } else if (lastError && !latestRelease) {
      state = 'error';
    } else if (updateAvailable) {
      state = 'update_available';
    } else if (cache?.checkedAt) {
      state = 'up_to_date';
    }

    const lastCheckedMs = cache?.checkedAt ? Date.parse(cache.checkedAt) : NaN;
    const nextCheckAt =
      Number.isFinite(lastCheckedMs) && config.autoCheck
        ? new Date(lastCheckedMs + config.checkIntervalMinutes * 60_000).toISOString()
        : undefined;

    return {
      currentVersion: this.#currentVersion,
      ...(latestRelease ? { latestVersion: latestRelease.version } : {}),
      updateAvailable,
      state,
      repo: config.repo,
      authSource: cache?.authSource ?? this.#lastAuthSource,
      ...(cache?.checkedAt ? { lastCheckedAt: cache.checkedAt } : {}),
      ...(nextCheckAt ? { nextCheckAt } : {}),
      ...(latestRelease ? { latestRelease } : {}),
      config,
      rollbackAvailable: Boolean(rollbackVersion),
      ...(rollbackVersion ? { rollbackVersion } : {}),
      reloadRequired: Boolean(runtime.reloadRequired),
      ...(runtime.reloadMessage ? { reloadMessage: runtime.reloadMessage } : {}),
      ...(runtime.appliedVersion ? { appliedVersion: runtime.appliedVersion } : {}),
      ...(runtime.lastAppliedAt ? { lastAppliedAt: runtime.lastAppliedAt } : {}),
      ...(lastError ? { lastError } : {}),
      fleetUpgradeCommand: 'antigravity-remote hosts upgrade --all',
    };
  }

  async checkUpdates(opts: { readonly force?: boolean | undefined } = {}): Promise<UpdateStatusSnapshot> {
    const config = this.#loadStoredConfig();
    const cache = safeReadJson<StoredUpdateCheckCache>(this.#checkCachePath);
    const cacheChannel = cache ? normalizeUpdateChannel(cache.channel) : undefined;
    const cachedIsPrerelease = Boolean(
      cache?.latestRelease &&
        (cache.latestRelease.prerelease ||
          (parseSemver(cache.latestRelease.version)?.prerelease.length ?? 0) > 0),
    );
    const cacheReusable =
      Boolean(cache) &&
      cache!.repo === config.repo &&
      cacheChannel === config.channel &&
      !cachedIsPrerelease;
    const now = this.#nowMs();
    const intervalMinutes = config.checkIntervalMinutes;
    const ttlMs = intervalMinutes * 60_000;

    if (
      !opts.force &&
      cache &&
      cacheReusable &&
      Number.isFinite(Date.parse(cache.checkedAt)) &&
      now - Date.parse(cache.checkedAt) < ttlMs
    ) {
      return this.getUpdateStatus();
    }

    const auth = await this.resolveGitHubAuth();
    this.#lastAuthSource = auth.source;
    const url = `https://api.github.com/repos/${config.repo}/releases?per_page=25`;
    const reqHeaders = this.#buildGitHubHeaders(auth.token);
    if (cache && cacheReusable && cache.etag) {
      reqHeaders['If-None-Match'] = cache.etag;
    }

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12_000);
      timer.unref();
      const res = await this.#fetchImpl(url, {
        headers: reqHeaders,
        redirect: 'error',
        signal: controller.signal,
      }).finally(() => clearTimeout(timer));

      if (res.status === 304 && cache && cacheReusable) {
        this.#lastError = undefined;
        this.#writeCheckCache({
          schemaVersion: 1,
          checkedAt: new Date(now).toISOString(),
          repo: config.repo,
          channel: config.channel,
          authSource: auth.source,
          ...(cache.etag ? { etag: cache.etag } : {}),
          ...(cache.latestRelease ? { latestRelease: cache.latestRelease } : {}),
        });
        const snap = this.getUpdateStatus();
        this.#emitEvent?.('update.status', { snapshot: snap });
        return snap;
      }

      if (!res.ok) {
        const msg =
          res.status === 404 || res.status === 401 || res.status === 403
            ? `GitHub Releases returned HTTP ${res.status} for ${config.repo} (auth=${auth.source}). Sign in with \`gh auth login\` or configure a GitHub PAT if the repository is private.`
            : `GitHub Releases check failed with HTTP ${res.status}.`;
        this.#lastError = msg;
        this.#writeCheckCache({
          schemaVersion: 1,
          checkedAt: new Date(now).toISOString(),
          repo: config.repo,
          channel: config.channel,
          authSource: auth.source,
          ...(cache && cacheReusable && cache.etag ? { etag: cache.etag } : {}),
          ...(cache && cacheReusable && cache.latestRelease
            ? { latestRelease: cache.latestRelease }
            : {}),
          lastError: msg,
        });
        const snap = this.getUpdateStatus();
        this.#emitEvent?.('update.status', { snapshot: snap });
        return snap;
      }

      const responseEtag = res.headers?.get?.('etag') ?? undefined;
      const rawJsonBytes = await readBoundedResponseBytes(res, MAX_RELEASE_API_BYTES, 'GitHub Releases API response');
      const rawList = JSON.parse(rawJsonBytes.toString('utf8')) as unknown;
      const releases = Array.isArray(rawList) ? (rawList as GitHubReleaseApi[]) : [];
      const candidates: AvailableReleaseInfo[] = [];

      for (const rel of releases) {
        if (rel.draft) continue;
        const tag = String(rel.tag_name ?? '').trim();
        const parsed = parseSemver(tag);
        if (!parsed) continue;
        const isPre = Boolean(rel.prerelease) || parsed.prerelease.length > 0;
        if (isPre) continue;

        const assets: ReleaseAssetInfo[] = (rel.assets ?? [])
          .filter((a) => typeof a.name === 'string' && (a.url || a.browser_download_url))
          .map((a) => ({
            name: a.name!,
            size: typeof a.size === 'number' ? a.size : 0,
            downloadUrl: a.url || a.browser_download_url!,
            ...(a.content_type ? { contentType: a.content_type } : {}),
          }));

        candidates.push({
          version: parsed.normalized,
          tagName: tag,
          name: (rel.name || tag).trim(),
          prerelease: isPre,
          publishedAt: rel.published_at || new Date(now).toISOString(),
          htmlUrl: rel.html_url || `https://github.com/${config.repo}/releases/tag/${tag}`,
          ...(rel.body ? { releaseNotesPreview: rel.body.slice(0, 600) } : {}),
          assets,
        });
      }

      candidates.sort((a, b) => compareSemver(b.version, a.version));
      const latestRelease = candidates[0];
      this.#lastError = undefined;
      this.#writeCheckCache({
        schemaVersion: 1,
        checkedAt: new Date(now).toISOString(),
        repo: config.repo,
        channel: config.channel,
        authSource: auth.source,
        ...(responseEtag ? { etag: responseEtag } : {}),
        ...(latestRelease ? { latestRelease } : {}),
      });

      const snap = this.getUpdateStatus();
      this.#emitEvent?.('update.status', { snapshot: snap });
      return snap;
    } catch (err) {
      const msg = `GitHub Releases check failed: ${err instanceof Error ? err.message : String(err)}`;
      this.#lastError = msg;
      this.#writeCheckCache({
        schemaVersion: 1,
        checkedAt: new Date(now).toISOString(),
        repo: config.repo,
        channel: config.channel,
        authSource: auth.source,
        ...(cache && cacheReusable && cache.etag ? { etag: cache.etag } : {}),
        ...(cache && cacheReusable && cache.latestRelease
          ? { latestRelease: cache.latestRelease }
          : {}),
        lastError: msg,
      });
      const snap = this.getUpdateStatus();
      this.#emitEvent?.('update.status', { snapshot: snap });
      return snap;
    }
  }

  #writeCheckCache(doc: StoredUpdateCheckCache): void {
    this.#store.ensureDirs();
    writeFileAtomic(this.#checkCachePath, JSON.stringify(doc, null, 2) + '\n', { ownerOnly: true });
  }

  /**
   * Runs one passive background check (and auto-apply if `config.autoApply === true`
   * and an update is available). Strictly suppressed in test environments!
   */
  async runPassiveAutoUpdateTick(): Promise<void> {
    if (isAutoUpdateDisabledByEnv(this.#env)) return;
    const cfg = this.#loadStoredConfig();
    if (!cfg.autoCheck) return;
    const status = await this.checkUpdates({ force: false });
    if (cfg.autoApply && status.updateAvailable && status.latestVersion) {
      try {
        if (cfg.autoRolloutFleet && this.#onAutoRolloutFleet) {
          await this.#onAutoRolloutFleet(status.latestVersion);
        }
        await this.applyUpdate({
          version: status.latestVersion,
          updatePlugin: cfg.updatePlugin,
          updateHostDaemon: cfg.updateHostDaemon,
          updateCli: cfg.updateCli,
        });
      } catch {
        // errors are captured in update status snapshot; never crash Local Hub background timer
      }
    }
  }

  #acquireSharedLock(): boolean {
    ensureOwnerOnlyDir(this.#updatesDir);
    if (existsSync(this.#lockPath)) {
      const raw = safeReadJson<{ pid?: number; startedAt?: string }>(this.#lockPath);
      const ageMs = raw?.startedAt
        ? this.#nowMs() - Date.parse(raw.startedAt)
        : SHARED_UPDATE_LOCK_STALE_MS + 1;
      const alive = typeof raw?.pid === 'number' && raw.pid > 0 && isProcessAlive(raw.pid);
      if (alive && ageMs < SHARED_UPDATE_LOCK_STALE_MS) {
        return false;
      }
      try {
        unlinkSync(this.#lockPath);
      } catch {
        // reclaim stale lock
      }
    }
    writeFileAtomic(
      this.#lockPath,
      JSON.stringify({
        pid: process.pid,
        owner: 'local-hub',
        startedAt: new Date(this.#nowMs()).toISOString(),
      }) + '\n',
      { ownerOnly: true },
    );
    return true;
  }

  #releaseSharedLock(): void {
    try {
      if (existsSync(this.#lockPath)) unlinkSync(this.#lockPath);
    } catch {
      // best-effort cleanup
    }
  }

  // -------------------------------------------------------------------------
  // Verified Staging, SHA-256 Enforcement, Atomic Apply & Auto-Rollback
  // -------------------------------------------------------------------------

  async applyUpdate(input: ApplyUpdateInput = {}): Promise<ApplyUpdateResult> {
    if (this.#applyLock) {
      return this.#applyLock;
    }
    if (!this.#acquireSharedLock()) {
      return {
        ok: false,
        status: 'failed',
        fromVersion: this.#currentVersion,
        toVersion: input.version ?? this.#currentVersion,
        updatedComponents: [],
        reloadRequired: false,
        mcpRefreshed: false,
        message: 'Another local update process (HostDaemon/CLI) currently holds the shared update lock.',
        error: 'UPDATE_LOCK_HELD',
      };
    }
    const task = this.#applyUpdateInternal(input).finally(() => {
      this.#applyLock = null;
      this.#releaseSharedLock();
    });
    this.#applyLock = task;
    return task;
  }

  async #applyUpdateInternal(input: ApplyUpdateInput): Promise<ApplyUpdateResult> {
    const cfg = this.#loadStoredConfig();
    const updatePlugin = input.updatePlugin ?? cfg.updatePlugin;
    const updateHostDaemon = input.updateHostDaemon ?? cfg.updateHostDaemon;
    const updateCli = input.updateCli ?? cfg.updateCli;

    let status = this.getUpdateStatus();
    if (!status.latestRelease || (input.version && status.latestRelease.version !== input.version.replace(/^v/i, ''))) {
      status = await this.checkUpdates({ force: true });
    }

    const release = status.latestRelease;
    if (!release) {
      return {
        ok: false,
        status: 'failed',
        fromVersion: this.#currentVersion,
        toVersion: input.version ?? this.#currentVersion,
        updatedComponents: [],
        reloadRequired: false,
        mcpRefreshed: false,
        message: status.lastError ?? 'No published GitHub Release found for this channel.',
        error: status.lastError ?? 'No published GitHub Release found.',
      };
    }

    if (input.version) {
      const requested = parseSemver(input.version)?.normalized ?? input.version.replace(/^v/i, '');
      if (release.version !== requested) {
        return {
          ok: false,
          status: 'failed',
          fromVersion: this.#currentVersion,
          toVersion: requested,
          updatedComponents: [],
          reloadRequired: false,
          mcpRefreshed: false,
          message: `Requested version v${requested} was not found (latest available: v${release.version}).`,
          error: `Requested version v${requested} not found.`,
        };
      }
    } else if (compareSemver(release.version, this.#currentVersion) <= 0) {
      return {
        ok: true,
        status: 'up_to_date',
        fromVersion: this.#currentVersion,
        toVersion: this.#currentVersion,
        updatedComponents: [],
        reloadRequired: false,
        mcpRefreshed: false,
        message: `Already running latest version v${this.#currentVersion}.`,
      };
    }

    const auth = await this.resolveGitHubAuth();
    this.#inProgressState = 'downloading';
    this.#emitEvent?.('update.status', { snapshot: this.getUpdateStatus() });

    const stagingDir = join(this.#stagingRootDir, release.version);
    const extractedDir = join(stagingDir, 'plugin-extracted');

    try {
      ensureOwnerOnlyDir(this.#updatesDir);
      ensureOwnerOnlyDir(this.#stagingRootDir);
      ensureOwnerOnlyDir(this.#rollbackRootDir);
      if (existsSync(stagingDir)) {
        rmSync(stagingDir, { recursive: true, force: true });
      }
      mkdirSync(stagingDir, { recursive: true });

      // 1. Download & parse mandatory SHA256SUMS.txt (fail closed if missing!)
      const sumsAsset = release.assets.find((a) => a.name === 'SHA256SUMS.txt');
      if (!sumsAsset) {
        throw new Error(`Release v${release.version} is missing mandatory SHA256SUMS.txt checksum manifest.`);
      }
      const sumsBytes = await this.#downloadAssetBytes(sumsAsset.downloadUrl, auth.token);
      writeFileAtomic(join(stagingDir, 'SHA256SUMS.txt'), sumsBytes, { ownerOnly: true });
      const expectedSums = parseSha256Sums(sumsBytes.toString('utf8'));
      if (expectedSums.size === 0) {
        throw new Error('SHA256SUMS.txt is empty or invalid.');
      }

      const verifyAssetBytes = (fileName: string, bytes: Buffer) => {
        const expected = expectedSums.get(fileName);
        if (!expected) {
          throw new Error(`Integrity error: "${fileName}" is missing from SHA256SUMS.txt.`);
        }
        const actual = sha256Hex(bytes);
        if (!timingSafeEqualStrings(actual, expected)) {
          throw new Error(
            `SHA-256 integrity mismatch for "${fileName}" (expected ${expected.slice(0, 12)}..., got ${actual.slice(0, 12)}...).`,
          );
        }
      };

      // 2. Download & verify plugin archive (prefer .tar.gz for zero-shell `tar`, fallback .zip)
      let stagedPluginRoot: string | undefined;
      if (updatePlugin) {
        const pluginAsset =
          release.assets.find((a) => a.name === `antigravity-remote-plugin-v${release.version}.tar.gz`) ??
          release.assets.find((a) => a.name === `antigravity-remote-plugin-v${release.version}.zip`) ??
          release.assets.find((a) => /^antigravity-remote-plugin-.*\.(tar\.gz|zip)$/.test(a.name));
        if (!pluginAsset) {
          throw new Error(`Release v${release.version} is missing plugin archive asset.`);
        }
        const safeAssetName = assertSafeAssetFileName(pluginAsset.name);
        const archiveBytes = await this.#downloadAssetBytes(pluginAsset.downloadUrl, auth.token);
        verifyAssetBytes(safeAssetName, archiveBytes);
        const archivePath = join(stagingDir, safeAssetName);
        writeFileAtomic(archivePath, archiveBytes, { ownerOnly: true });

        mkdirSync(extractedDir, { recursive: true });
        await this.#extractAndValidatePluginArchive(archivePath, extractedDir);
        stagedPluginRoot = this.#locateExtractedPluginRoot(extractedDir);
        await this.#validatePluginDirectory(stagedPluginRoot);
      }

      // 3. Download & verify host-daemon and CLI bundles if requested & published
      const stagedBinFiles: StagedBinFile[] = [];
      const updatedComponents: ('plugin' | 'host_daemon' | 'cli')[] = [];
      if (updatePlugin) updatedComponents.push('plugin');

      if (updateHostDaemon) {
        const hostAsset = release.assets.find((a) => a.name === 'antigravity-remote-host.mjs');
        if (hostAsset) {
          const safeHostName = assertSafeAssetFileName(hostAsset.name);
          const bytes = await this.#downloadAssetBytes(hostAsset.downloadUrl, auth.token);
          verifyAssetBytes(safeHostName, bytes);
          const dest = join(stagingDir, safeHostName);
          writeFileAtomic(dest, bytes, { ownerOnly: true });
          await this.#checkNodeSyntax(dest);
          stagedBinFiles.push({ fileName: safeHostName, sourcePath: dest });
          updatedComponents.push('host_daemon');
        }
      }

      if (updateCli) {
        const cliAsset = release.assets.find((a) => a.name === 'antigravity-remote-cli.mjs');
        if (cliAsset) {
          const safeCliName = assertSafeAssetFileName(cliAsset.name);
          const bytes = await this.#downloadAssetBytes(cliAsset.downloadUrl, auth.token);
          verifyAssetBytes(safeCliName, bytes);
          const dest = join(stagingDir, safeCliName);
          writeFileAtomic(dest, bytes, { ownerOnly: true });
          await this.#checkNodeSyntax(dest);
          stagedBinFiles.push({ fileName: safeCliName, sourcePath: dest });
          updatedComponents.push('cli');
        }
      }

      // 4. Snapshot existing install strictly OUTSIDE `~/.gemini/config/plugins/`
      this.#inProgressState = 'applying';
      this.#emitEvent?.('update.status', { snapshot: this.getUpdateStatus() });

      const rollbackDir = join(this.#rollbackRootDir, this.#currentVersion);
      const rollbackPluginDir = join(rollbackDir, 'plugin');
      const rollbackBinDir = join(rollbackDir, 'bin');
      snapshotCurrentInstallation({
        targetPluginDir: updatePlugin ? this.#pluginInstallDir : undefined,
        targetBinDir: stagedBinFiles.length > 0 ? this.#binInstallDir : undefined,
        rollbackPluginDir,
        rollbackBinDir,
      });
      writeFileAtomic(
        join(rollbackDir, 'rollback-meta.json'),
        JSON.stringify(
          {
            schemaVersion: 1,
            previousVersion: this.#currentVersion,
            upgradedToVersion: release.version,
            createdAt: new Date(this.#nowMs()).toISOString(),
          },
          null,
          2,
        ) + '\n',
        { ownerOnly: true },
      );

      // 5. Perform atomic per-file swap + post-swap validation (auto-rolls back on ANY error!)
      await performAtomicPluginSwap({
        stagedPluginDir: stagedPluginRoot,
        targetPluginDir: updatePlugin ? this.#pluginInstallDir : undefined,
        stagedBinFiles,
        targetBinDir: stagedBinFiles.length > 0 ? this.#binInstallDir : undefined,
        rollbackPluginDir,
        rollbackBinDir,
        validateAfterSwap: updatePlugin
          ? async (targetDir) => this.#validatePluginDirectory(targetDir)
          : undefined,
      });

      // 6. Write detached restart helper for Host Daemon / Hub reload if enabled
      const workerScriptPath = join(this.#updatesDir, 'apply-update.mjs');
      writeFileAtomic(workerScriptPath, generateDetachedRestartWorkerScript(), { ownerOnly: true });
      if (this.#spawnRestartWorker && updateHostDaemon) {
        const hostBundlePath = join(this.#binInstallDir, 'antigravity-remote-host.mjs');
        if (existsSync(hostBundlePath)) {
          const child = spawn(
            process.execPath,
            [
              workerScriptPath,
              `--host-script=${hostBundlePath}`,
              `--config-dir=${this.#store.configDir}`,
            ],
            { detached: true, stdio: 'ignore', windowsHide: true },
          );
          child.unref();
        }
      }

      // 7. Attempt Antigravity MCP server hot reload when env markers are present
      const mcpRefreshed = await this.#tryRefreshAntigravityMcpServer();
      const reloadRequired = !mcpRefreshed;
      const message = mcpRefreshed
        ? `Updated AntiGravity Remote to v${release.version} and refreshed MCP server.`
        : `Updated AntiGravity Remote to v${release.version}. Reload Antigravity window or run /plugin reload to activate.`;

      this.#saveRuntimeState({
        appliedVersion: release.version,
        lastAppliedAt: new Date(this.#nowMs()).toISOString(),
        rollbackVersion: this.#currentVersion,
        reloadRequired,
        reloadMessage: message,
      });
      this.#lastError = undefined;
      this.#inProgressState = null;

      this.#store.appendAudit({
        hostId: this.#store.loadOrCreateIdentity().hostId,
        event: 'update.applied',
        details: {
          fromVersion: this.#currentVersion,
          toVersion: release.version,
          updatedComponents,
          mcpRefreshed,
          reloadRequired,
        },
      });
      this.#emitEvent?.('update.status', { snapshot: this.getUpdateStatus() });

      return {
        ok: true,
        status: 'applied',
        fromVersion: this.#currentVersion,
        toVersion: release.version,
        updatedComponents,
        rollbackVersion: this.#currentVersion,
        reloadRequired,
        mcpRefreshed,
        message,
        ...(input.triggerFleetUpgrade
          ? { fleetUpgradeCommand: 'antigravity-remote hosts upgrade --all' }
          : {}),
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.#lastError = msg;
      this.#inProgressState = null;
      this.#emitEvent?.('update.status', { snapshot: this.getUpdateStatus() });
      return {
        ok: false,
        status: 'failed',
        fromVersion: this.#currentVersion,
        toVersion: release.version,
        updatedComponents: [],
        reloadRequired: false,
        mcpRefreshed: false,
        message: `Update to v${release.version} failed (previous installation preserved): ${msg}`,
        error: msg,
      };
    }
  }

  async rollbackUpdate(opts: { readonly version?: string | undefined } = {}): Promise<RollbackUpdateResult> {
    const rollbacks = this.#listRollbackVersions();
    const targetVer = opts.version ? opts.version.replace(/^v/i, '') : rollbacks[0];
    if (!targetVer || !rollbacks.includes(targetVer)) {
      return {
        ok: false,
        restoredVersion: this.#currentVersion,
        previousVersion: this.#currentVersion,
        reloadRequired: false,
        mcpRefreshed: false,
        message: 'No rollback snapshot is available.',
        error: 'Rollback snapshot not found.',
      };
    }

    const rollbackDir = join(this.#rollbackRootDir, targetVer);
    const rollbackPluginDir = join(rollbackDir, 'plugin');
    const rollbackBinDir = join(rollbackDir, 'bin');

    try {
      restoreRollbackSnapshot({
        rollbackPluginDir,
        rollbackBinDir,
        targetPluginDir: this.#pluginInstallDir,
        targetBinDir: this.#binInstallDir,
      });

      const mcpRefreshed = await this.#tryRefreshAntigravityMcpServer();
      const reloadRequired = !mcpRefreshed;
      const message = mcpRefreshed
        ? `Rolled back AntiGravity Remote to v${targetVer} and refreshed MCP server.`
        : `Rolled back AntiGravity Remote to v${targetVer}. Reload Antigravity window to activate.`;

      this.#saveRuntimeState({
        appliedVersion: targetVer,
        lastAppliedAt: new Date(this.#nowMs()).toISOString(),
        reloadRequired,
        reloadMessage: message,
      });
      this.#lastError = undefined;

      this.#store.appendAudit({
        hostId: this.#store.loadOrCreateIdentity().hostId,
        event: 'update.rolled_back',
        details: { restoredVersion: targetVer, fromVersion: this.#currentVersion, mcpRefreshed },
      });
      this.#emitEvent?.('update.status', { snapshot: this.getUpdateStatus() });

      return {
        ok: true,
        restoredVersion: targetVer,
        previousVersion: this.#currentVersion,
        reloadRequired,
        mcpRefreshed,
        message,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        restoredVersion: this.#currentVersion,
        previousVersion: this.#currentVersion,
        reloadRequired: false,
        mcpRefreshed: false,
        message: `Rollback failed: ${msg}`,
        error: msg,
      };
    }
  }

  async #downloadAssetBytes(downloadUrl: string, token: string | undefined): Promise<Buffer> {
    let currentUrl = assertAllowedGitHubUrl(downloadUrl).toString();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 60_000);
    timer.unref();
    try {
      for (let hop = 0; hop <= MAX_DOWNLOAD_REDIRECTS; hop += 1) {
        const parsed = assertAllowedGitHubUrl(currentUrl);
        const isApiHost = parsed.hostname.toLowerCase() === 'api.github.com';
        const isGitHubApiAsset =
          isApiHost && /^\/repos\/[^/]+\/[^/]+\/releases\/assets\/\d+/.test(parsed.pathname);
        const headers = this.#buildGitHubHeaders(
          isApiHost ? token : undefined,
          isGitHubApiAsset ? 'application/octet-stream' : '*/*',
        );
        const res = await this.#fetchImpl(currentUrl, {
          headers,
          redirect: 'manual',
          signal: controller.signal,
        });
        if (res.status >= 300 && res.status < 400) {
          const location = res.headers.get('location');
          if (!location) {
            throw new Error(`Redirect (HTTP ${res.status}) missing Location header.`);
          }
          currentUrl = assertAllowedGitHubUrl(new URL(location, currentUrl).toString()).toString();
          continue;
        }
        if (!res.ok) {
          throw new Error(`Failed to download release asset (HTTP ${res.status}): ${currentUrl}`);
        }
        return await readBoundedResponseBytes(res, MAX_ASSET_DOWNLOAD_BYTES, `Release asset ${parsed.pathname}`);
      }
      throw new Error(`Too many redirects (${MAX_DOWNLOAD_REDIRECTS}) while downloading release asset.`);
    } finally {
      clearTimeout(timer);
    }
  }

  async #extractAndValidatePluginArchive(archivePath: string, destDir: string): Promise<void> {
    if (this.#extractArchiveImpl) {
      await this.#extractArchiveImpl(archivePath, destDir);
      return;
    }

    const isZip = archivePath.toLowerCase().endsWith('.zip');
    // Inspect entries with `tar -tf` + `tar -tvf` first when available to block zip-slip & symlinks before extracting
    const listRes = await this.#execFile('tar', ['-tf', archivePath], { timeoutMs: 15_000 });
    if (listRes.ok) {
      for (const rawEntry of listRes.stdout.split(/\r?\n/)) {
        const entry = rawEntry.trim();
        if (!entry) continue;
        if (
          entry.startsWith('/') ||
          entry.startsWith('\\') ||
          /^[A-Za-z]:/.test(entry) ||
          entry.split(/[\\/]/).includes('..') ||
          entry.split(/[\\/]/).includes('node_modules')
        ) {
          throw new Error(`Security error: unsafe archive entry rejected: "${entry}"`);
        }
      }
      const verboseRes = await this.#execFile('tar', ['-tvf', archivePath], { timeoutMs: 15_000 });
      if (!verboseRes.ok) {
        throw new Error(`Failed to inspect archive entry modes with tar: ${verboseRes.stderr || verboseRes.stdout}`);
      }
      for (const rawLine of verboseRes.stdout.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        if (/^[lh]/i.test(line)) {
          throw new Error(`Security error: symlink or hardlink archive entry rejected: "${line}"`);
        }
      }
      const extractArgs = isZip ? ['-xf', archivePath, '-C', destDir] : ['-xzf', archivePath, '-C', destDir];
      const extRes = await this.#execFile('tar', extractArgs, { timeoutMs: 30_000 });
      if (!extRes.ok) {
        throw new Error(`Failed to extract archive with tar: ${extRes.stderr || extRes.stdout}`);
      }
      return;
    }

    if (isZip && this.#platform === 'win32') {
      const pwshScript = [
        "$ErrorActionPreference = 'Stop'",
        'Add-Type -AssemblyName System.IO.Compression.FileSystem',
        '$zip = [System.IO.Compression.ZipFile]::OpenRead($env:AG_ARCHIVE_SRC)',
        'try {',
        '  foreach ($entry in $zip.Entries) {',
        '    $name = $entry.FullName',
        '    if ([string]::IsNullOrWhiteSpace($name)) { continue }',
        "    if ($name.StartsWith('/') -or $name.StartsWith('\\') -or $name -match '^[A-Za-z]:') {",
        '      throw "Security error: unsafe archive entry rejected: $name"',
        '    }',
        "    $segs = $name -split '[\\\\/]'",
        "    if (($segs -contains '..') -or ($segs -contains 'node_modules')) {",
        '      throw "Security error: unsafe archive entry rejected: $name"',
        '    }',
        '    if (($entry.ExternalAttributes -band 0xA0000000) -eq 0xA0000000) {',
        '      throw "Security error: symlink archive entry rejected: $name"',
        '    }',
        '  }',
        '} finally {',
        '  $zip.Dispose()',
        '}',
        'Expand-Archive -LiteralPath $env:AG_ARCHIVE_SRC -DestinationPath $env:AG_ARCHIVE_DST -Force',
      ].join('; ');
      const psRes = await this.#execFile('pwsh', ['-NoProfile', '-Command', pwshScript], {
        timeoutMs: 30_000,
        env: {
          ...this.#env,
          AG_ARCHIVE_SRC: archivePath,
          AG_ARCHIVE_DST: destDir,
        },
      });
      if (!psRes.ok) {
        throw new Error(`Failed to extract zip archive: ${psRes.stderr || psRes.stdout}`);
      }
      return;
    }

    throw new Error(`Unable to extract archive "${archivePath}" (tar unavailable).`);
  }

  #locateExtractedPluginRoot(extractedDir: string): string {
    const directManifest = join(extractedDir, 'plugin.json');
    if (existsSync(directManifest)) {
      if (lstatSync(directManifest).isSymbolicLink()) {
        throw new Error('Security error: extracted plugin.json is a symlink.');
      }
      return extractedDir;
    }
    const entries = readdirSync(extractedDir, { withFileTypes: true }).filter((d) => d.isDirectory());
    if (entries.length === 1) {
      const nested = join(extractedDir, entries[0]!.name);
      if (lstatSync(nested).isSymbolicLink()) {
        throw new Error(`Security error: extracted plugin root directory is a symlink: ${nested}`);
      }
      const nestedManifest = join(nested, 'plugin.json');
      if (existsSync(nestedManifest)) {
        if (lstatSync(nestedManifest).isSymbolicLink()) {
          throw new Error('Security error: extracted plugin.json is a symlink.');
        }
        return nested;
      }
    }
    throw new Error('Extracted plugin archive does not contain plugin.json.');
  }

  async #checkNodeSyntax(mjsPath: string): Promise<void> {
    const res = await this.#execFile(process.execPath, ['--check', mjsPath], { timeoutMs: 10_000 });
    if (!res.ok) {
      throw new Error(`JavaScript syntax check failed for ${mjsPath}: ${res.stderr || res.stdout}`);
    }
  }

  async #validatePluginDirectory(pluginDir: string): Promise<void> {
    const files = walkRegularFilesStrict(pluginDir);
    const manifestPath = join(pluginDir, 'plugin.json');
    if (!existsSync(manifestPath)) {
      throw new Error('Staged plugin directory is missing plugin.json.');
    }
    const manifest = safeReadJson<{ name?: string; version?: string }>(manifestPath);
    if (!manifest || manifest.name !== 'antigravity-remote') {
      throw new Error(
        `Invalid plugin.json manifest name (expected "antigravity-remote", got "${String(manifest?.name)}").`,
      );
    }

    for (const rel of files) {
      if (rel.endsWith('.mjs')) {
        await this.#checkNodeSyntax(join(pluginDir, rel));
      }
    }

    // Validate via `agy plugin validate --strict` if `agy` is installed
    const agyRes = await this.#execFile('agy', ['plugin', 'validate', '--strict', pluginDir], {
      timeoutMs: 15_000,
    });
    if (!agyRes.ok && !agyRes.notFound) {
      throw new Error(`agy plugin validate --strict failed: ${agyRes.stderr || agyRes.stdout}`);
    }
  }

  async refreshConnectedMcpServers(): Promise<{
    readonly ok: boolean;
    readonly attempted: number;
    readonly succeeded: number;
    readonly message: string;
  }> {
    const storedCfg = this.#loadStoredConfig();
    if (!storedCfg.autoRefreshMcp) {
      const message = 'Auto-refresh MCP is disabled.';
      this.#lastRefreshAt = new Date(this.#nowMs()).toISOString();
      this.#lastRefreshOk = false;
      this.#lastRefreshMessage = message;
      return { ok: false, attempted: 0, succeeded: 0, message };
    }

    const targetsByOrigin = new Map<string, string>();
    const addTarget = (lsAddressRaw: string | undefined, csrfRaw: string | undefined) => {
      const lsAddr = lsAddressRaw?.trim();
      const csrf = csrfRaw?.trim();
      if (!lsAddr || !csrf) return;
      const rawBase =
        lsAddr.startsWith('http://') || lsAddr.startsWith('https://')
          ? lsAddr.replace(/\/+$/, '')
          : `http://${lsAddr}`;
      try {
        const parsed = new URL(rawBase);
        const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (
          (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
          (host !== '127.0.0.1' && host !== '::1' && host !== 'localhost')
        ) {
          return;
        }
        targetsByOrigin.set(parsed.origin, csrf);
      } catch {
        // ignore invalid loopback LS address
      }
    };

    for (const target of this.#getLsTargets?.() ?? []) {
      addTarget(target.lsAddress, target.csrfToken);
    }
    addTarget(this.#env['ANTIGRAVITY_LS_ADDRESS'], this.#env['ANTIGRAVITY_CSRF_TOKEN']);

    const entries = [...targetsByOrigin.entries()];
    if (entries.length === 0) {
      const message = 'No active Antigravity Language Server bridge is registered.';
      this.#lastRefreshAt = new Date(this.#nowMs()).toISOString();
      this.#lastRefreshOk = false;
      this.#lastRefreshMessage = message;
      return { ok: false, attempted: 0, succeeded: 0, message };
    }

    const results = await Promise.allSettled(
      entries.map(async ([base, csrf]) => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5_000);
        timer.unref();
        const res = await this.#fetchImpl(
          `${base}/exa.language_server_pb.LanguageServerService/RefreshMcpServers`,
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'x-codeium-csrf-token': csrf,
            },
            body: JSON.stringify({ serverName: 'antigravity-remote_hub' }),
            redirect: 'error',
            signal: controller.signal,
          },
        ).finally(() => clearTimeout(timer));
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return true;
      }),
    );

    const succeeded = results.filter((r) => r.status === 'fulfilled').length;
    const ok = succeeded > 0;
    const message = ok
      ? `Refreshed antigravity-remote_hub on ${succeeded}/${entries.length} Language Server window(s).`
      : `Failed to refresh antigravity-remote_hub on ${entries.length} Language Server window(s).`;
    this.#lastRefreshAt = new Date(this.#nowMs()).toISOString();
    this.#lastRefreshOk = ok;
    this.#lastRefreshMessage = message;
    return { ok, attempted: entries.length, succeeded, message };
  }

  async #tryRefreshAntigravityMcpServer(): Promise<boolean> {
    const res = await this.refreshConnectedMcpServers();
    return res.ok;
  }
}
