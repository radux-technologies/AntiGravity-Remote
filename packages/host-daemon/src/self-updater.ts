import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  cpSync,
  existsSync,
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
  UpdateConfigPatchSchema,
  writeFileAtomic,
  type ApplyUpdateInput,
  type ApplyUpdateResult,
  type AvailableReleaseInfo,
  type ReleaseAssetInfo,
  type UpdateAuthSource,
  type UpdateChannel,
  type UpdateConfig,
  type UpdateConfigPatch,
  type UpdateStatusSnapshot,
} from '@ag-remote/protocol';

export const DEFAULT_HOST_UPDATE_REPO = 'radux-technologies/AntiGravity-Remote';
const DEFAULT_CHECK_INTERVAL_MINUTES = 720; // 12h
const MIN_INTERVAL_MINUTES = 5;
const MAX_INTERVAL_MINUTES = 10_080; // 7d
const LOCK_STALE_MS = 10 * 60 * 1000;
const MAX_ASSET_BYTES = 100 * 1024 * 1024;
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
    throw new Error(
      `Refusing disallowed release download host "${parsed.hostname}"; only official GitHub HTTPS endpoints are permitted.`,
    );
  }
  return parsed;
}

interface StoredUpdateConfig {
  readonly schemaVersion: 1;
  readonly repo: string;
  readonly channel: UpdateChannel;
  readonly autoCheck: boolean;
  readonly autoApply: boolean;
  readonly checkIntervalMinutes: number;
  readonly autoRolloutFleet?: boolean | undefined;
  readonly autoRefreshMcp?: boolean | undefined;
  readonly autoRestartOnStalePlugin?: boolean | undefined;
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

interface StoredUpdateState {
  readonly schemaVersion: 1;
  readonly appliedVersion?: string | undefined;
  readonly appliedAt?: string | undefined;
  readonly rollbackVersion?: string | undefined;
  readonly updatedComponents?: readonly ('plugin' | 'host_daemon' | 'cli')[] | undefined;
  readonly reloadRequired?: boolean | undefined;
  readonly lastError?: string | undefined;
}

interface GitHubReleaseAsset {
  readonly name: string;
  readonly size: number;
  readonly browser_download_url: string;
  readonly content_type?: string | undefined;
}

interface GitHubRelease {
  readonly tag_name: string;
  readonly name?: string | null | undefined;
  readonly draft?: boolean | undefined;
  readonly prerelease?: boolean | undefined;
  readonly published_at?: string | undefined;
  readonly created_at?: string | undefined;
  readonly html_url?: string | undefined;
  readonly body?: string | null | undefined;
  readonly assets?: readonly GitHubReleaseAsset[] | undefined;
}

export interface HostSelfUpdateAgentOptions {
  readonly dataDir: string;
  readonly currentVersion: string;
  readonly pluginDir?: string | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly execFileSyncImpl?: typeof execFileSync | undefined;
  readonly enableAutoUpdate?: boolean | undefined;
  readonly now?: (() => number) | undefined;
  readonly onRestartRequired?: ((toVersion: string) => Promise<void> | void) | undefined;
  readonly onStatusChanged?: ((snapshot: UpdateStatusSnapshot) => void) | undefined;
  readonly onLog?: ((level: 'info' | 'warn' | 'error', message: string) => void) | undefined;
}

interface ParsedSemver {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly prerelease: readonly (string | number)[];
}

function parseSemver(raw: string): ParsedSemver | null {
  const cleaned = raw.trim().replace(/^v/i, '');
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(cleaned);
  if (!m) return null;
  const prerelease = m[4]
    ? m[4].split('.').map((part) => (/^\d+$/.test(part) ? Number.parseInt(part, 10) : part))
    : [];
  return {
    major: Number.parseInt(m[1]!, 10),
    minor: Number.parseInt(m[2]!, 10),
    patch: Number.parseInt(m[3]!, 10),
    prerelease,
  };
}

export function compareHostSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return a.localeCompare(b);
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;
  const maxLen = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < maxLen; i += 1) {
    const ia = pa.prerelease[i];
    const ib = pb.prerelease[i];
    if (ia === undefined) return -1;
    if (ib === undefined) return 1;
    if (ia === ib) continue;
    if (typeof ia === 'number' && typeof ib === 'number') return ia > ib ? 1 : -1;
    if (typeof ia === 'number') return -1;
    if (typeof ib === 'number') return 1;
    return ia.localeCompare(ib);
  }
  return 0;
}

function parseSha256Sums(content: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line);
    if (!m) continue;
    const hash = m[1]!.toLowerCase();
    const rawFile = m[2]!.trim();
    map.set(rawFile, hash);
    map.set(basename(rawFile), hash);
  }
  return map;
}

function sha256Buffer(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex').toLowerCase();
}

function resolveDefaultPluginDir(env: NodeJS.ProcessEnv): string {
  const home = env['HOME'] || env['USERPROFILE'] || homedir();
  return join(home, '.gemini', 'config', 'plugins', 'antigravity-remote');
}

function clampIntervalMinutes(minutes: number): number {
  if (!Number.isFinite(minutes)) return DEFAULT_CHECK_INTERVAL_MINUTES;
  return Math.max(MIN_INTERVAL_MINUTES, Math.min(MAX_INTERVAL_MINUTES, Math.round(minutes)));
}

function isAutoUpdateDisabledByEnv(env: NodeJS.ProcessEnv): boolean {
  return (
    env['NODE_ENV'] === 'test' ||
    Boolean(env['NODE_TEST_CONTEXT']) ||
    env['ANTIGRAVITY_REMOTE_DISABLE_AUTO_UPDATE'] === '1'
  );
}

export class HostSelfUpdateAgent {
  readonly #dataDir: string;
  readonly #currentVersion: string;
  readonly #pluginDir: string;
  readonly #env: NodeJS.ProcessEnv;
  readonly #fetch: typeof fetch;
  readonly #execFileSync: typeof execFileSync;
  readonly #enableAutoUpdate: boolean;
  readonly #now: () => number;
  readonly #onRestartRequired: ((toVersion: string) => Promise<void> | void) | undefined;
  readonly #onStatusChanged: ((snapshot: UpdateStatusSnapshot) => void) | undefined;
  readonly #onLog: ((level: 'info' | 'warn' | 'error', message: string) => void) | undefined;

  readonly #configPath: string;
  readonly #cachePath: string;
  readonly #statePath: string;
  readonly #updatesDir: string;
  readonly #rollbackDir: string;
  readonly #lockPath: string;

  #timer: NodeJS.Timeout | null = null;
  #busy = false;
  #transientState: 'downloading' | 'applying' | null = null;
  #lastSetConfigChanged = false;

  constructor(opts: HostSelfUpdateAgentOptions) {
    this.#dataDir = resolve(opts.dataDir);
    this.#currentVersion = opts.currentVersion;
    this.#env = opts.env ?? process.env;
    this.#pluginDir = resolve(opts.pluginDir ?? resolveDefaultPluginDir(this.#env));
    this.#fetch = opts.fetchImpl ?? globalThis.fetch;
    this.#execFileSync = opts.execFileSyncImpl ?? execFileSync;
    this.#enableAutoUpdate =
      opts.enableAutoUpdate !== undefined
        ? opts.enableAutoUpdate
        : !isAutoUpdateDisabledByEnv(this.#env);
    this.#now = opts.now ?? (() => Date.now());
    this.#onRestartRequired = opts.onRestartRequired;
    this.#onStatusChanged = opts.onStatusChanged;
    this.#onLog = opts.onLog;

    this.#configPath = join(this.#dataDir, 'update-config.json');
    this.#cachePath = join(this.#dataDir, 'update-check.json');
    this.#statePath = join(this.#dataDir, 'update-state.json');
    this.#updatesDir = join(this.#dataDir, 'updates');
    this.#rollbackDir = join(this.#updatesDir, 'rollback');
    this.#lockPath = join(this.#updatesDir, 'update.lock');
  }

  #readStoredConfigWithMeta(): {
    readonly config: StoredUpdateConfig;
    readonly validOnDisk: boolean;
  } {
    const fallbackChannel: UpdateChannel = 'stable';
    const fallback: StoredUpdateConfig = {
      schemaVersion: 1,
      repo: DEFAULT_HOST_UPDATE_REPO,
      channel: fallbackChannel,
      autoCheck: true,
      autoApply: false,
      checkIntervalMinutes: DEFAULT_CHECK_INTERVAL_MINUTES,
      autoRolloutFleet: false,
      autoRefreshMcp: true,
      autoRestartOnStalePlugin: true,
      updatePlugin: true,
      updateHostDaemon: true,
      updateCli: true,
    };
    if (!existsSync(this.#configPath)) return { config: fallback, validOnDisk: false };
    try {
      const parsedJson = JSON.parse(readFileSync(this.#configPath, 'utf8')) as unknown;
      if (
        !parsedJson ||
        typeof parsedJson !== 'object' ||
        Array.isArray(parsedJson) ||
        (parsedJson as { schemaVersion?: unknown }).schemaVersion !== 1
      ) {
        return { config: fallback, validOnDisk: false };
      }
      const raw = parsedJson as Partial<
        StoredUpdateConfig & { readonly checkIntervalHours?: number | undefined }
      >;
      const channel = normalizeUpdateChannel(raw.channel);
      const rawMinutes =
        typeof raw.checkIntervalMinutes === 'number' && Number.isFinite(raw.checkIntervalMinutes)
          ? raw.checkIntervalMinutes
          : typeof raw.checkIntervalHours === 'number' && Number.isFinite(raw.checkIntervalHours)
            ? raw.checkIntervalHours * 60
            : DEFAULT_CHECK_INTERVAL_MINUTES;
      const checkIntervalMinutes = clampIntervalMinutes(rawMinutes);
      const config: StoredUpdateConfig = {
        schemaVersion: 1,
        repo:
          typeof raw.repo === 'string' && /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(raw.repo)
            ? raw.repo
            : fallback.repo,
        channel,
        autoCheck: typeof raw.autoCheck === 'boolean' ? raw.autoCheck : fallback.autoCheck,
        autoApply: typeof raw.autoApply === 'boolean' ? raw.autoApply : fallback.autoApply,
        checkIntervalMinutes,
        autoRolloutFleet: raw.autoRolloutFleet === true,
        autoRefreshMcp: typeof raw.autoRefreshMcp === 'boolean' ? raw.autoRefreshMcp : true,
        autoRestartOnStalePlugin:
          typeof raw.autoRestartOnStalePlugin === 'boolean' ? raw.autoRestartOnStalePlugin : true,
        updatePlugin: typeof raw.updatePlugin === 'boolean' ? raw.updatePlugin : true,
        updateHostDaemon: typeof raw.updateHostDaemon === 'boolean' ? raw.updateHostDaemon : true,
        updateCli: typeof raw.updateCli === 'boolean' ? raw.updateCli : true,
        ...(typeof raw.githubToken === 'string' && raw.githubToken.trim().length > 0
          ? { githubToken: raw.githubToken.trim() }
          : {}),
      };
      return {
        validOnDisk: canonicalJson(parsedJson) === canonicalJson(config),
        config,
      };
    } catch {
      return { config: fallback, validOnDisk: false };
    }
  }

  #readStoredConfig(): StoredUpdateConfig {
    return this.#readStoredConfigWithMeta().config;
  }

  #readCheckCache(): StoredUpdateCheckCache | null {
    if (!existsSync(this.#cachePath)) return null;
    try {
      const raw = JSON.parse(readFileSync(this.#cachePath, 'utf8')) as Partial<StoredUpdateCheckCache>;
      if (!raw || typeof raw !== 'object' || typeof raw.checkedAt !== 'string') return null;
      return {
        schemaVersion: 1,
        checkedAt: raw.checkedAt,
        repo: typeof raw.repo === 'string' ? raw.repo : DEFAULT_HOST_UPDATE_REPO,
        channel: normalizeUpdateChannel(raw.channel),
        authSource: (raw.authSource as UpdateAuthSource) ?? 'public',
        ...(typeof raw.etag === 'string' ? { etag: raw.etag } : {}),
        ...(raw.latestRelease ? { latestRelease: raw.latestRelease } : {}),
        ...(typeof raw.lastError === 'string' ? { lastError: raw.lastError } : {}),
      };
    } catch {
      return null;
    }
  }

  #writeCheckCache(cache: StoredUpdateCheckCache): void {
    ensureOwnerOnlyDir(this.#dataDir);
    writeFileAtomic(this.#cachePath, `${JSON.stringify(cache, null, 2)}\n`);
  }

  #readUpdateState(): StoredUpdateState | null {
    if (!existsSync(this.#statePath)) return null;
    try {
      const raw = JSON.parse(readFileSync(this.#statePath, 'utf8')) as StoredUpdateState;
      return raw && typeof raw === 'object' ? raw : null;
    } catch {
      return null;
    }
  }

  #writeUpdateState(state: StoredUpdateState): void {
    ensureOwnerOnlyDir(this.#dataDir);
    writeFileAtomic(this.#statePath, `${JSON.stringify(state, null, 2)}\n`);
  }

  #toPublicConfig(cfg: StoredUpdateConfig): UpdateConfig {
    const minutes = clampIntervalMinutes(cfg.checkIntervalMinutes);
    return {
      repo: cfg.repo,
      channel: cfg.channel,
      autoCheck: cfg.autoCheck,
      autoApply: cfg.autoApply,
      checkIntervalMinutes: minutes,
      autoRolloutFleet: cfg.autoRolloutFleet === true,
      autoRefreshMcp: cfg.autoRefreshMcp !== false,
      autoRestartOnStalePlugin: cfg.autoRestartOnStalePlugin !== false,
      updatePlugin: cfg.updatePlugin,
      updateHostDaemon: cfg.updateHostDaemon,
      updateCli: cfg.updateCli,
      hasCustomToken: Boolean(cfg.githubToken),
    };
  }

  getConfig(): UpdateConfig {
    return this.#toPublicConfig(this.#readStoredConfig());
  }

  get lastSetConfigChanged(): boolean {
    return this.#lastSetConfigChanged;
  }

  setConfigWithMeta(patch: UpdateConfigPatch): {
    readonly snapshot: UpdateStatusSnapshot;
    readonly changed: boolean;
  } {
    const parsed = UpdateConfigPatchSchema.parse(patch);
    const { config: current, validOnDisk } = this.#readStoredConfigWithMeta();
    const nextChannel: UpdateChannel =
      parsed.channel !== undefined ? normalizeUpdateChannel(parsed.channel) : current.channel;

    const nextIntervalMinutes =
      parsed.checkIntervalMinutes !== undefined
        ? clampIntervalMinutes(parsed.checkIntervalMinutes)
        : clampIntervalMinutes(current.checkIntervalMinutes);

    const nextToken =
      parsed.githubToken === null
        ? undefined
        : parsed.githubToken !== undefined
          ? parsed.githubToken.trim() || undefined
          : current.githubToken;

    const next: StoredUpdateConfig = {
      schemaVersion: 1,
      repo: parsed.repo ?? current.repo,
      channel: nextChannel,
      autoCheck: parsed.autoCheck ?? current.autoCheck,
      autoApply: parsed.autoApply ?? current.autoApply,
      checkIntervalMinutes: nextIntervalMinutes,
      autoRolloutFleet: parsed.autoRolloutFleet ?? current.autoRolloutFleet ?? false,
      autoRefreshMcp: parsed.autoRefreshMcp ?? current.autoRefreshMcp ?? true,
      autoRestartOnStalePlugin:
        parsed.autoRestartOnStalePlugin ?? current.autoRestartOnStalePlugin ?? true,
      updatePlugin: parsed.updatePlugin ?? current.updatePlugin,
      updateHostDaemon: parsed.updateHostDaemon ?? current.updateHostDaemon,
      updateCli: parsed.updateCli ?? current.updateCli,
      ...(nextToken ? { githubToken: nextToken } : {}),
    };

    if (validOnDisk && canonicalJson(current) === canonicalJson(next)) {
      this.#lastSetConfigChanged = false;
      return { snapshot: this.getUpdateStatus(), changed: false };
    }

    ensureOwnerOnlyDir(this.#dataDir);
    writeFileAtomic(this.#configPath, `${JSON.stringify(next, null, 2)}\n`);
    this.#lastSetConfigChanged = true;
    this.#rescheduleTimerIfRunning();
    const snap = this.getUpdateStatus();
    this.#onStatusChanged?.(snap);
    return { snapshot: snap, changed: true };
  }

  setConfig(patch: UpdateConfigPatch): UpdateStatusSnapshot {
    return this.setConfigWithMeta(patch).snapshot;
  }

  #resolveGithubAuth(cfg: StoredUpdateConfig): {
    readonly token?: string | undefined;
    readonly source: UpdateAuthSource;
  } {
    try {
      const ghToken = this.#execFileSync('gh', ['auth', 'token'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 3000,
        windowsHide: true,
      }).trim();
      if (ghToken) return { token: ghToken, source: 'gh_cli' };
    } catch {
      // gh not installed or not authenticated
    }
    const envTok = (this.#env['GITHUB_TOKEN'] || this.#env['GH_TOKEN'] || '').trim();
    if (envTok) return { token: envTok, source: 'env_token' };
    if (cfg.githubToken?.trim()) return { token: cfg.githubToken.trim(), source: 'config_pat' };
    return { source: 'public' };
  }

  #listRollbackVersions(): string[] {
    if (!existsSync(this.#rollbackDir)) return [];
    try {
      return readdirSync(this.#rollbackDir)
        .filter((d) => !d.startsWith('.'))
        .sort((a, b) => compareHostSemver(b, a));
    } catch {
      return [];
    }
  }

  getUpdateStatus(): UpdateStatusSnapshot {
    const cfg = this.#readStoredConfig();
    const pubCfg = this.#toPublicConfig(cfg);
    const cache = this.#readCheckCache();
    const state = this.#readUpdateState();
    const rollbacks = this.#listRollbackVersions();
    const cachedIsPrerelease = Boolean(
      cache?.latestRelease &&
        (cache.latestRelease.prerelease ||
          (parseSemver(cache.latestRelease.version)?.prerelease.length ?? 0) > 0),
    );
    const cacheMatches =
      cache !== null &&
      cache.repo === cfg.repo &&
      cache.channel === cfg.channel &&
      !cachedIsPrerelease;
    const latestRelease = cacheMatches ? cache.latestRelease : undefined;
    const latestVersion = latestRelease?.version;

    const effectiveVersion =
      state?.appliedVersion && compareHostSemver(state.appliedVersion, this.#currentVersion) > 0
        ? state.appliedVersion
        : this.#currentVersion;
    const updateAvailable =
      latestVersion !== undefined && compareHostSemver(latestVersion, effectiveVersion) > 0;
    const reloadRequired =
      state?.reloadRequired === true &&
      state.appliedVersion !== undefined &&
      compareHostSemver(state.appliedVersion, this.#currentVersion) !== 0;

    let statusKind: UpdateStatusSnapshot['state'];
    if (this.#transientState) {
      statusKind = this.#transientState;
    } else if (reloadRequired) {
      statusKind = 'applied_reload_required';
    } else if (updateAvailable) {
      statusKind = 'update_available';
    } else if (cacheMatches && cache.lastError && !latestRelease) {
      statusKind = 'error';
    } else if (cacheMatches && latestRelease) {
      statusKind = 'up_to_date';
    } else {
      statusKind = 'unknown';
    }

    const lastCheckedAt = cacheMatches ? cache.checkedAt : undefined;
    const nextCheckAt = lastCheckedAt
      ? new Date(
          Date.parse(lastCheckedAt) + pubCfg.checkIntervalMinutes * 60 * 1000,
        ).toISOString()
      : undefined;

    return {
      currentVersion: this.#currentVersion,
      ...(latestVersion ? { latestVersion } : {}),
      updateAvailable,
      state: statusKind,
      repo: cfg.repo,
      authSource: cacheMatches ? cache.authSource : this.#resolveGithubAuth(cfg).source,
      ...(lastCheckedAt ? { lastCheckedAt } : {}),
      ...(nextCheckAt ? { nextCheckAt } : {}),
      ...(latestRelease ? { latestRelease } : {}),
      config: pubCfg,
      rollbackAvailable: rollbacks.length > 0,
      ...(rollbacks[0] ? { rollbackVersion: rollbacks[0] } : {}),
      reloadRequired,
      ...(reloadRequired
        ? {
            reloadMessage: `HostDaemon v${state?.appliedVersion} installed; daemon restart required to activate.`,
          }
        : {}),
      ...(state?.appliedVersion ? { appliedVersion: state.appliedVersion } : {}),
      ...(state?.appliedAt ? { lastAppliedAt: state.appliedAt } : {}),
      ...(state?.lastError || (cacheMatches ? cache.lastError : undefined)
        ? { lastError: state?.lastError ?? cache?.lastError }
        : {}),
    };
  }

  async checkUpdates(opts?: { readonly force?: boolean | undefined }): Promise<UpdateStatusSnapshot> {
    const cfg = this.#readStoredConfig();
    const pubCfg = this.#toPublicConfig(cfg);
    const cache = this.#readCheckCache();
    const nowMs = this.#now();

    const cachedIsPrerelease = Boolean(
      cache?.latestRelease &&
        (cache.latestRelease.prerelease ||
          (parseSemver(cache.latestRelease.version)?.prerelease.length ?? 0) > 0),
    );
    const cacheReusable =
      cache !== null &&
      cache.repo === cfg.repo &&
      cache.channel === cfg.channel &&
      !cachedIsPrerelease;

    if (
      !opts?.force &&
      cache &&
      cacheReusable &&
      Number.isFinite(Date.parse(cache.checkedAt)) &&
      nowMs - Date.parse(cache.checkedAt) < pubCfg.checkIntervalMinutes * 60 * 1000
    ) {
      return this.getUpdateStatus();
    }

    const auth = this.#resolveGithubAuth(cfg);
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': `AntiGravity-Remote-Host/${this.#currentVersion}`,
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (auth.token) {
      headers['Authorization'] = `Bearer ${auth.token}`;
    }
    if (cache && cacheReusable && cache.etag) {
      headers['If-None-Match'] = cache.etag;
    }

    const url = assertAllowedGitHubUrl(
      `https://api.github.com/repos/${cfg.repo}/releases?per_page=25`,
    ).toString();
    try {
      const resp = await this.#fetch(url, { headers, redirect: 'error' });
      if (resp.status === 304 && cache && cacheReusable) {
        this.#writeCheckCache({
          ...cache,
          checkedAt: new Date(nowMs).toISOString(),
          authSource: auth.source,
          lastError: undefined,
        });
        const snap = this.getUpdateStatus();
        this.#onStatusChanged?.(snap);
        return snap;
      }

      if (!resp.ok) {
        throw new Error(`GitHub Releases API returned HTTP ${resp.status} ${resp.statusText}`);
      }

      const rawReleases = (await resp.json()) as GitHubRelease[];
      const candidates = rawReleases
        .filter((r) => {
          if (r.draft) return false;
          const parsed = parseSemver(r.tag_name);
          if (!parsed) return false;
          return !(Boolean(r.prerelease) || parsed.prerelease.length > 0);
        })
        .sort((a, b) => compareHostSemver(b.tag_name, a.tag_name));

      const chosen = candidates[0];
      const latestRelease: AvailableReleaseInfo | undefined = chosen
        ? {
            version: chosen.tag_name.replace(/^v/i, ''),
            tagName: chosen.tag_name,
            name: chosen.name?.trim() || chosen.tag_name,
            prerelease: Boolean(chosen.prerelease),
            publishedAt: chosen.published_at || chosen.created_at || new Date(nowMs).toISOString(),
            htmlUrl:
              chosen.html_url || `https://github.com/${cfg.repo}/releases/tag/${chosen.tag_name}`,
            ...(chosen.body ? { releaseNotesPreview: chosen.body.slice(0, 600) } : {}),
            assets: (chosen.assets ?? []).map(
              (a): ReleaseAssetInfo => ({
                name: a.name,
                size: a.size,
                downloadUrl: a.browser_download_url,
                ...(a.content_type ? { contentType: a.content_type } : {}),
              }),
            ),
          }
        : undefined;

      const responseEtag = resp.headers?.get?.('etag') ?? undefined;
      this.#writeCheckCache({
        schemaVersion: 1,
        checkedAt: new Date(nowMs).toISOString(),
        repo: cfg.repo,
        channel: cfg.channel,
        authSource: auth.source,
        ...(responseEtag ? { etag: responseEtag } : {}),
        ...(latestRelease ? { latestRelease } : {}),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.#onLog?.('warn', `Host self-update check failed: ${msg}`);
      this.#writeCheckCache({
        schemaVersion: 1,
        checkedAt: new Date(nowMs).toISOString(),
        repo: cfg.repo,
        channel: cfg.channel,
        authSource: auth.source,
        ...(cache && cacheReusable && cache.etag ? { etag: cache.etag } : {}),
        ...(cache && cacheReusable && cache.latestRelease
          ? { latestRelease: cache.latestRelease }
          : {}),
        lastError: msg,
      });
    }

    const snap = this.getUpdateStatus();
    this.#onStatusChanged?.(snap);
    return snap;
  }

  #acquireUpdateLock(): boolean {
    ensureOwnerOnlyDir(this.#updatesDir);
    if (existsSync(this.#lockPath)) {
      try {
        const raw = JSON.parse(readFileSync(this.#lockPath, 'utf8')) as {
          pid?: number;
          startedAt?: string;
        };
        const ageMs = raw.startedAt ? this.#now() - Date.parse(raw.startedAt) : LOCK_STALE_MS + 1;
        const alive = typeof raw.pid === 'number' && raw.pid > 0 && isProcessAlive(raw.pid);
        if (alive && ageMs < LOCK_STALE_MS) {
          return false;
        }
      } catch {
        // Stale or malformed lock — reclaim
      }
      try {
        unlinkSync(this.#lockPath);
      } catch {
        // best-effort
      }
    }
    writeFileAtomic(
      this.#lockPath,
      `${JSON.stringify({ pid: process.pid, owner: 'host-daemon', startedAt: new Date(this.#now()).toISOString() })}\n`,
    );
    return true;
  }

  #releaseUpdateLock(): void {
    try {
      if (existsSync(this.#lockPath)) unlinkSync(this.#lockPath);
    } catch {
      // best-effort
    }
  }

  async #downloadAsset(url: string, authToken?: string): Promise<Buffer> {
    let currentUrl = assertAllowedGitHubUrl(url).toString();
    for (let hop = 0; hop <= MAX_DOWNLOAD_REDIRECTS; hop += 1) {
      const parsed = assertAllowedGitHubUrl(currentUrl);
      const isApiHost = parsed.hostname.toLowerCase() === 'api.github.com';
      const headers: Record<string, string> = {
        'User-Agent': `AntiGravity-Remote-Host/${this.#currentVersion}`,
        Accept: 'application/octet-stream',
      };
      if (authToken && isApiHost) {
        headers['Authorization'] = `Bearer ${authToken}`;
      }
      const resp = await this.#fetch(currentUrl, { headers, redirect: 'manual' });
      if (resp.status >= 300 && resp.status < 400) {
        const location = resp.headers?.get?.('location');
        if (!location) {
          throw new Error(`Redirect (HTTP ${resp.status}) missing Location header.`);
        }
        currentUrl = assertAllowedGitHubUrl(new URL(location, currentUrl).toString()).toString();
        continue;
      }
      if (!resp.ok) {
        throw new Error(`Failed to download release asset (${currentUrl}): HTTP ${resp.status}`);
      }
      const buf = Buffer.from(await resp.arrayBuffer());
      if (buf.byteLength > MAX_ASSET_BYTES) {
        throw new Error(`Downloaded asset exceeds safety limit (${MAX_ASSET_BYTES} bytes).`);
      }
      return buf;
    }
    throw new Error(`Too many redirects (${MAX_DOWNLOAD_REDIRECTS}) while downloading release asset.`);
  }

  async #resolveReleaseByVersion(
    cfg: StoredUpdateConfig,
    version?: string,
  ): Promise<AvailableReleaseInfo> {
    if (!version) {
      const snap = await this.checkUpdates({ force: true });
      if (!snap.latestRelease) {
        throw new Error(snap.lastError || `No release found for ${cfg.repo}.`);
      }
      return snap.latestRelease;
    }

    const normalized = version.replace(/^v/i, '');
    const tag = `v${normalized}`;
    const auth = this.#resolveGithubAuth(cfg);
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': `AntiGravity-Remote-Host/${this.#currentVersion}`,
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (auth.token) headers['Authorization'] = `Bearer ${auth.token}`;

    const tagUrl = assertAllowedGitHubUrl(
      `https://api.github.com/repos/${cfg.repo}/releases/tags/${encodeURIComponent(tag)}`,
    ).toString();
    const resp = await this.#fetch(tagUrl, { headers, redirect: 'error' });
    if (!resp.ok) {
      throw new Error(`GitHub Release "${tag}" not found (HTTP ${resp.status}).`);
    }
    const chosen = (await resp.json()) as GitHubRelease;
    return {
      version: chosen.tag_name.replace(/^v/i, ''),
      tagName: chosen.tag_name,
      name: chosen.name?.trim() || chosen.tag_name,
      prerelease: Boolean(chosen.prerelease),
      publishedAt: chosen.published_at || chosen.created_at || new Date(this.#now()).toISOString(),
      htmlUrl: chosen.html_url || `https://github.com/${cfg.repo}/releases/tag/${chosen.tag_name}`,
      assets: (chosen.assets ?? []).map(
        (a): ReleaseAssetInfo => ({
          name: a.name,
          size: a.size,
          downloadUrl: a.browser_download_url,
          ...(a.content_type ? { contentType: a.content_type } : {}),
        }),
      ),
    };
  }

  async applyUpdate(input?: ApplyUpdateInput): Promise<ApplyUpdateResult> {
    if (this.#busy) {
      return {
        ok: false,
        status: 'failed',
        fromVersion: this.#currentVersion,
        toVersion: this.#currentVersion,
        updatedComponents: [],
        reloadRequired: false,
        mcpRefreshed: false,
        message: 'Another host update is already in progress.',
        error: 'UPDATE_IN_PROGRESS',
      };
    }

    if (!this.#acquireUpdateLock()) {
      return {
        ok: false,
        status: 'failed',
        fromVersion: this.#currentVersion,
        toVersion: this.#currentVersion,
        updatedComponents: [],
        reloadRequired: false,
        mcpRefreshed: false,
        message: 'Shared update lock is currently held by another local process (LocalHub/CLI).',
        error: 'UPDATE_LOCK_HELD',
      };
    }

    this.#busy = true;
    const cfg = this.#readStoredConfig();
    const auth = this.#resolveGithubAuth(cfg);
    const stageDir = join(this.#updatesDir, `stage-host-${this.#now()}`);

    try {
      this.#transientState = 'downloading';
      this.#onStatusChanged?.(this.getUpdateStatus());

      const release = await this.#resolveReleaseByVersion(cfg, input?.version);
      if (!input?.version && compareHostSemver(release.version, this.#currentVersion) <= 0) {
        return {
          ok: true,
          status: 'up_to_date',
          fromVersion: this.#currentVersion,
          toVersion: release.version,
          updatedComponents: [],
          reloadRequired: false,
          mcpRefreshed: false,
          message: `HostDaemon is already up to date (v${this.#currentVersion}).`,
        };
      }

      const sumsAsset = release.assets.find((a) => a.name === 'SHA256SUMS.txt');
      if (!sumsAsset) {
        throw new Error(`Release ${release.tagName} is missing mandatory SHA256SUMS.txt.`);
      }
      const sumsText = (await this.#downloadAsset(sumsAsset.downloadUrl, auth.token)).toString(
        'utf8',
      );
      const expectedHashes = parseSha256Sums(sumsText);

      const wantHost = input?.updateHostDaemon ?? cfg.updateHostDaemon;
      const wantCli = input?.updateCli ?? cfg.updateCli;
      const wantPlugin =
        (input?.updatePlugin ?? cfg.updatePlugin) && existsSync(join(this.#pluginDir, 'plugin.json'));

      ensureOwnerOnlyDir(stageDir);
      const stagedFiles = new Map<string, string>();

      const downloadAndVerify = async (asset: ReleaseAssetInfo): Promise<string> => {
        const expected = expectedHashes.get(asset.name);
        if (!expected) {
          throw new Error(`SHA256SUMS.txt does not contain an entry for "${asset.name}".`);
        }
        const buf = await this.#downloadAsset(asset.downloadUrl, auth.token);
        const actual = sha256Buffer(buf);
        if (actual !== expected) {
          throw new Error(
            `SHA-256 verification FAILED for "${asset.name}" (expected ${expected}, got ${actual}).`,
          );
        }
        const outPath = join(stageDir, asset.name);
        writeFileAtomic(outPath, buf);
        if (asset.name.endsWith('.mjs')) {
          this.#execFileSync(process.execPath, ['--check', outPath], {
            stdio: 'ignore',
            timeout: 15_000,
            windowsHide: true,
          });
        }
        stagedFiles.set(asset.name, outPath);
        return outPath;
      };

      const hostAsset = wantHost
        ? release.assets.find((a) => a.name === 'antigravity-remote-host.mjs')
        : undefined;
      const cliAsset = wantCli
        ? release.assets.find((a) => a.name === 'antigravity-remote-cli.mjs')
        : undefined;
      const pluginAsset = wantPlugin
        ? release.assets.find(
            (a) => /^antigravity-remote-plugin-.*\.zip$/i.test(a.name),
          )
        : undefined;

      if (hostAsset) await downloadAndVerify(hostAsset);
      if (cliAsset) await downloadAndVerify(cliAsset);
      if (pluginAsset) await downloadAndVerify(pluginAsset);

      this.#transientState = 'applying';
      this.#onStatusChanged?.(this.getUpdateStatus());

      const binDir = join(this.#dataDir, 'bin');
      ensureOwnerOnlyDir(binDir);
      const rollbackSlot = join(this.#rollbackDir, this.#currentVersion);
      ensureOwnerOnlyDir(join(rollbackSlot, 'bin'));

      const updatedComponents: ('plugin' | 'host_daemon' | 'cli')[] = [];

      if (hostAsset && stagedFiles.has(hostAsset.name)) {
        const dest = join(binDir, 'antigravity-remote-host.mjs');
        if (existsSync(dest)) {
          copyFileSync(dest, join(rollbackSlot, 'bin', 'antigravity-remote-host.mjs'));
        }
        writeFileAtomic(dest, readFileSync(stagedFiles.get(hostAsset.name)!));
        updatedComponents.push('host_daemon');
      }

      if (cliAsset && stagedFiles.has(cliAsset.name)) {
        const dest = join(binDir, 'antigravity-remote-cli.mjs');
        if (existsSync(dest)) {
          copyFileSync(dest, join(rollbackSlot, 'bin', 'antigravity-remote-cli.mjs'));
        }
        writeFileAtomic(dest, readFileSync(stagedFiles.get(cliAsset.name)!));
        updatedComponents.push('cli');
      }

      if (pluginAsset && stagedFiles.has(pluginAsset.name)) {
        const extractDir = join(stageDir, 'plugin-extracted');
        mkdirSync(extractDir, { recursive: true });
        this.#extractZip(stagedFiles.get(pluginAsset.name)!, extractDir);
        const extractedRoot = existsSync(join(extractDir, 'plugin.json'))
          ? extractDir
          : join(extractDir, 'antigravity-remote');
        if (!existsSync(join(extractedRoot, 'plugin.json'))) {
          throw new Error('Plugin archive did not contain plugin.json.');
        }
        const rollbackPluginDir = join(rollbackSlot, 'plugin');
        if (existsSync(this.#pluginDir)) {
          rmSync(rollbackPluginDir, { recursive: true, force: true });
          cpSync(this.#pluginDir, rollbackPluginDir, { recursive: true });
        }
        cpSync(extractedRoot, this.#pluginDir, { recursive: true, force: true });
        updatedComponents.push('plugin');
      }

      const hostUpdated = updatedComponents.includes('host_daemon');
      this.#writeUpdateState({
        schemaVersion: 1,
        appliedVersion: release.version,
        appliedAt: new Date(this.#now()).toISOString(),
        rollbackVersion: this.#currentVersion,
        updatedComponents,
        reloadRequired: hostUpdated,
      });

      this.#onLog?.(
        'info',
        `Applied host update v${this.#currentVersion} -> v${release.version} (${updatedComponents.join(', ') || 'none'}).`,
      );

      if (hostUpdated && this.#onRestartRequired) {
        const timer = setTimeout(() => {
          void Promise.resolve(this.#onRestartRequired?.(release.version)).catch(() => {});
        }, 300);
        timer.unref();
      }

      return {
        ok: true,
        status: hostUpdated ? 'scheduled_restart' : 'applied',
        fromVersion: this.#currentVersion,
        toVersion: release.version,
        updatedComponents,
        rollbackVersion: this.#currentVersion,
        reloadRequired: hostUpdated,
        mcpRefreshed: false,
        message: hostUpdated
          ? `HostDaemon updated to v${release.version} (SHA-256 verified). Restart scheduled.`
          : `Updated components (${updatedComponents.join(', ')}) to v${release.version}.`,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.#onLog?.('error', `Host self-update failed: ${msg}`);
      const prevState = this.#readUpdateState();
      this.#writeUpdateState({
        schemaVersion: 1,
        ...(prevState?.appliedVersion ? { appliedVersion: prevState.appliedVersion } : {}),
        ...(prevState?.appliedAt ? { appliedAt: prevState.appliedAt } : {}),
        ...(prevState?.rollbackVersion ? { rollbackVersion: prevState.rollbackVersion } : {}),
        ...(prevState?.updatedComponents ? { updatedComponents: prevState.updatedComponents } : {}),
        ...(prevState?.reloadRequired !== undefined
          ? { reloadRequired: prevState.reloadRequired }
          : {}),
        lastError: msg,
      });
      return {
        ok: false,
        status: 'failed',
        fromVersion: this.#currentVersion,
        toVersion: input?.version ?? this.#currentVersion,
        updatedComponents: [],
        reloadRequired: false,
        mcpRefreshed: false,
        message: `Host self-update failed: ${msg}`,
        error: msg,
      };
    } finally {
      this.#transientState = null;
      this.#busy = false;
      this.#releaseUpdateLock();
      try {
        rmSync(stageDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
      this.#onStatusChanged?.(this.getUpdateStatus());
    }
  }

  #extractZip(zipPath: string, destDir: string): void {
    if (process.platform === 'win32') {
      const psExe = existsSync('C:\\Program Files\\PowerShell\\7\\pwsh.exe')
        ? 'C:\\Program Files\\PowerShell\\7\\pwsh.exe'
        : 'powershell.exe';
      this.#execFileSync(
        psExe,
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `Expand-Archive -LiteralPath '${zipPath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`,
        ],
        { stdio: 'ignore', timeout: 60_000, windowsHide: true },
      );
      return;
    }
    this.#execFileSync('unzip', ['-o', '-q', zipPath, '-d', destDir], {
      stdio: 'ignore',
      timeout: 60_000,
    });
  }

  async runAutoUpdateTick(): Promise<void> {
    if (this.#busy) return;
    const cfg = this.#readStoredConfig();
    if (!cfg.autoCheck) return;
    const status = await this.checkUpdates({ force: false });
    if (cfg.autoApply && status.updateAvailable) {
      this.#onLog?.(
        'info',
        `Autonomous HostDaemon update detected v${status.latestVersion} on "${cfg.channel}" channel; applying...`,
      );
      await this.applyUpdate();
    }
  }

  startTimer(): void {
    if (!this.#enableAutoUpdate || this.#timer) return;
    const cfg = this.getConfig();
    const intervalMs = Math.max(MIN_INTERVAL_MINUTES, cfg.checkIntervalMinutes) * 60 * 1000;
    this.#timer = setInterval(() => {
      void this.runAutoUpdateTick().catch(() => {});
    }, intervalMs);
    this.#timer.unref();
  }

  stopTimer(): void {
    if (this.#timer) {
      clearInterval(this.#timer);
      this.#timer = null;
    }
  }

  #rescheduleTimerIfRunning(): void {
    if (!this.#timer) return;
    this.stopTimer();
    this.startTimer();
  }
}

/**
 * Spawns a detached cross-platform helper that waits for the current daemon process to exit,
 * then restarts either the registered OS service (Windows Scheduled Task / systemd / launchd)
 * or a fresh detached `antigravity-remote-host.mjs serve` process with the original args.
 */
export function generateDetachedHostRestartScript(opts: {
  readonly dataDir: string;
  readonly hostScriptPath: string;
  readonly serviceStatus: 'service' | 'foreground' | 'unknown';
  readonly parentPid?: number | undefined;
}): string {
  const pid = opts.parentPid ?? process.pid;
  const scriptPath = resolve(opts.hostScriptPath);
  const dataDir = resolve(opts.dataDir);
  return `
import { execFileSync, spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

const parentPid = ${JSON.stringify(pid)};
const scriptPath = ${JSON.stringify(scriptPath)};
const dataDir = ${JSON.stringify(dataDir)};
const serviceStatus = ${JSON.stringify(opts.serviceStatus)};

function isAlive(p) {
  try { process.kill(p, 0); return true; } catch { return false; }
}

for (let i = 0; i < 40; i += 1) {
  if (!isAlive(parentPid)) break;
  await delay(250);
}
await delay(300);

if (process.platform === 'win32') {
  try {
    execFileSync('schtasks.exe', ['/Query', '/TN', 'AntiGravityRemoteHost'], { stdio: 'ignore', windowsHide: true });
    execFileSync('schtasks.exe', ['/Run', '/TN', 'AntiGravityRemoteHost'], { stdio: 'ignore', windowsHide: true });
    process.exit(0);
  } catch {}
} else if (process.platform === 'linux') {
  try {
    execFileSync('systemctl', ['--user', 'cat', 'antigravity-remote-host.service'], { stdio: 'ignore' });
    execFileSync('systemctl', ['--user', 'restart', 'antigravity-remote-host.service'], { stdio: 'ignore' });
    process.exit(0);
  } catch {}
} else if (process.platform === 'darwin' && typeof process.getuid === 'function') {
  try {
    const target = 'gui/' + process.getuid() + '/com.antigravity.remote.host';
    execFileSync('launchctl', ['print', target], { stdio: 'ignore' });
    execFileSync('launchctl', ['kickstart', '-k', target], { stdio: 'ignore' });
    process.exit(0);
  } catch {}
}

const childArgs =
  serviceStatus === 'service'
    ? [scriptPath, 'serve', '--service', '--data-dir', dataDir]
    : [scriptPath, 'serve', '--data-dir', dataDir];
const child = spawn(process.execPath, childArgs, {
  detached: true,
  stdio: 'ignore',
  shell: false,
  windowsHide: true,
});
child.unref();
`;
}

export function spawnDetachedHostRestart(opts: {
  readonly dataDir: string;
  readonly hostScriptPath: string;
  readonly serviceStatus: 'service' | 'foreground' | 'unknown';
  readonly parentPid?: number | undefined;
}): void {
  const scriptPath = resolve(opts.hostScriptPath);
  if (!existsSync(scriptPath)) return;
  const helperCode = generateDetachedHostRestartScript(opts);

  const child = spawn(process.execPath, ['--input-type=module', '-e', helperCode], {
    detached: true,
    stdio: 'ignore',
    shell: false,
    windowsHide: true,
  });
  child.unref();
}
