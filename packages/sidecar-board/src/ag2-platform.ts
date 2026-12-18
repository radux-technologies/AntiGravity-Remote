import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactSidecarText } from './redact.js';

export {
  buildHandoffConversationPrompt,
  createAg2Conversation,
  DesktopBookmarkSyncer,
  listAg2Conversations,
  type Ag2ConversationSummary,
  type Ag2CreateConversationOptions,
  type Ag2CreateConversationResult,
  type Ag2ListConversationsOptions,
  type Ag2ListConversationsResult,
  type DesktopBookmarkRecord,
  type DesktopBookmarkSyncResult,
  type DesktopBookmarkSyncerOptions,
} from '@ag-remote/protocol';

const CONVERSATION_ID_RE =
  /^(?:[0-9a-fA-F-]{8,64}|v1\/[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+)$/;
const SERVER_NAME_RE = /^[a-zA-Z0-9._:/-]{1,128}$/;
const MODEL_NAME_RE = /^[a-zA-Z0-9._:/-]{1,128}$/;
const PROJECT_ID_RE = /^[a-zA-Z0-9._:/-]{1,256}$/;
const LOOPBACK_LS_ADDR_RE = /^(?:127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$/i;
const MAX_NUDGE_MESSAGE_CHARS = 4096;
const MAX_TITLE_CHARS = 200;
const MAX_PLUGINS_SUMMARY = 100;
const LS_TIMEOUT_MS = 5000;
const AGENTAPI_TIMEOUT_MS = 15_000;

const PLUGIN_DIR_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function assertValidPluginDir(rawDir: string | undefined): string {
  const dirName = rawDir?.trim() || 'antigravity-remote';
  if (!PLUGIN_DIR_RE.test(dirName) || dirName === '.' || dirName === '..' || dirName.includes('..')) {
    throw new Ag2PlatformError('Invalid pluginDir identifier.', 400, 'INVALID_PLUGIN_DIR');
  }
  return dirName;
}

const DRIFT_TRACKED_FILES: readonly string[] = [
  'plugin.json',
  'mcp_config.json',
  'mcp/remote_hub/server.mjs',
  'mcp/remote_hub/local-hub.mjs',
  'mcp/remote_hub/dist/fleet.html',
  'sidecars/fleet_board/sidecar.json',
  'sidecars/fleet_board/main.mjs',
  'sidecars/fleet_board/app.js',
  'sidecars/fleet_board/index.html',
  'sidecars/fleet_board/styles.css',
];

export class Ag2PlatformError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(message: string, statusCode = 400, code = 'AG2_PLATFORM_ERROR') {
    super(message);
    this.name = 'Ag2PlatformError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface Ag2McpServerSummary {
  readonly serverName: string;
  readonly command: string;
}

export interface Ag2SidecarSummary {
  readonly sidecarId: string;
  readonly displayName: string;
}

export interface Ag2PluginSummary {
  readonly dir: string;
  readonly name: string;
  readonly displayName: string;
  readonly version: string;
  readonly disabled: boolean;
  readonly isGlobal: boolean;
}

export interface Ag2DriftReport {
  readonly staleFiles: readonly string[];
  readonly workspaceVersion?: string | undefined;
  readonly installedVersion?: string | undefined;
  readonly syncRecommended: boolean;
}

export interface Ag2HealthResult {
  readonly available: boolean;
  readonly pluginFound: boolean;
  readonly dir?: string | undefined;
  readonly name?: string | undefined;
  readonly displayName?: string | undefined;
  readonly version?: string | undefined;
  readonly disabled?: boolean | undefined;
  readonly isGlobal?: boolean | undefined;
  readonly customizationUri?: string | undefined;
  readonly mcpServers: readonly Ag2McpServerSummary[];
  readonly sidecars: readonly Ag2SidecarSummary[];
  readonly drift: Ag2DriftReport;
  readonly allPluginsSummary: readonly Ag2PluginSummary[];
  readonly reason?: string | undefined;
}

export interface Ag2HealthOptions {
  readonly lsAddress?: string | undefined;
  readonly csrfToken?: string | undefined;
  readonly pluginDir?: string | undefined;
  readonly workspaceUris?: readonly string[] | undefined;
  readonly installedPluginDir?: string | undefined;
  readonly repoPluginDir?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
}

export interface Ag2RefreshMcpOptions {
  readonly lsAddress?: string | undefined;
  readonly csrfToken?: string | undefined;
  readonly serverName?: string | undefined;
  readonly pluginDir?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
}

export interface Ag2RefreshMcpResult {
  readonly ok: boolean;
  readonly serverName: string;
  readonly refreshedAt: string;
}

export type Ag2ExecFileFn = (
  file: string,
  args: readonly string[],
  options: {
    readonly encoding: 'utf8';
    readonly shell: false;
    readonly windowsHide: true;
    readonly timeout: number;
    readonly env: NodeJS.ProcessEnv;
  },
) => Promise<{ readonly stdout: string; readonly stderr?: string | undefined }>;

export interface Ag2NudgeCoordinatorOptions {
  readonly agentapiExe?: string | undefined;
  readonly lsAddress?: string | undefined;
  readonly csrfToken?: string | undefined;
  readonly conversationId: string;
  readonly projectId?: string | undefined;
  readonly message: string;
  readonly title?: string | undefined;
  readonly model?: string | undefined;
  readonly confirmDirectSend: boolean;
  readonly redactText?: ((raw: string) => string) | undefined;
  readonly execFileImpl?: Ag2ExecFileFn | undefined;
}

export interface Ag2NudgeCoordinatorResult {
  readonly ok: boolean;
  readonly conversationId: string;
  readonly deliveredMessage: string;
  readonly sentAt: string;
  readonly response?: unknown;
}

function defaultExecFile(
  file: string,
  args: readonly string[],
  options: {
    readonly encoding: 'utf8';
    readonly shell: false;
    readonly windowsHide: true;
    readonly timeout: number;
    readonly env: NodeJS.ProcessEnv;
  },
): Promise<{ readonly stdout: string; readonly stderr?: string | undefined }> {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(file, [...args], options, (err, stdout, stderr) => {
      if (err) {
        rejectPromise(err);
        return;
      }
      resolvePromise({
        stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
        stderr: typeof stderr === 'string' ? stderr : String(stderr ?? ''),
      });
    });
  });
}

function normalizeLoopbackLsBaseUrl(rawAddress: string): string {
  const trimmed = rawAddress.trim();
  if (!trimmed) {
    throw new Ag2PlatformError('ANTIGRAVITY_LS_ADDRESS is empty.', 503, 'LS_UNAVAILABLE');
  }
  if (/^https?:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Ag2PlatformError('Invalid ANTIGRAVITY_LS_ADDRESS URL.', 400, 'INVALID_LS_ADDRESS');
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1' && host !== '[::1]') {
      throw new Ag2PlatformError(
        'ANTIGRAVITY_LS_ADDRESS must point to a loopback address.',
        400,
        'INVALID_LS_ADDRESS',
      );
    }
    return parsed.origin;
  }
  if (!LOOPBACK_LS_ADDR_RE.test(trimmed)) {
    throw new Ag2PlatformError(
      'ANTIGRAVITY_LS_ADDRESS must be loopback host:port.',
      400,
      'INVALID_LS_ADDRESS',
    );
  }
  return `http://${trimmed}`;
}

function readPluginJsonVersion(dirPath: string | undefined): string | undefined {
  if (!dirPath) return undefined;
  const manifestPath = join(dirPath, 'plugin.json');
  if (!existsSync(manifestPath)) return undefined;
  try {
    const parsed = JSON.parse(readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
    return typeof parsed['version'] === 'string' ? parsed['version'] : undefined;
  } catch {
    return undefined;
  }
}

function detectDefaultRepoPluginDir(): string | undefined {
  const envDir = process.env['ANTIGRAVITY_REMOTE_REPO_PLUGIN_DIR']?.trim();
  if (envDir && existsSync(join(envDir, 'plugin.json'))) {
    return envDir;
  }
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    const candidates = [
      resolve(here, '..', '..', '..', 'plugins', 'antigravity-remote'),
      resolve(process.cwd(), 'plugins', 'antigravity-remote'),
    ];
    for (const c of candidates) {
      if (existsSync(join(c, 'plugin.json'))) return c;
    }
  } catch {
    // ignore in packaged bundle edge cases
  }
  return undefined;
}

export function computeAg2PluginDrift(opts: {
  readonly installedPluginDir?: string | undefined;
  readonly repoPluginDir?: string | undefined;
  readonly targetPluginDir?: string | undefined;
}): Ag2DriftReport {
  const dirName = assertValidPluginDir(opts.targetPluginDir);
  const pluginsRoot = resolve(homedir(), '.gemini', 'config', 'plugins');
  const defaultInstalledDir = resolve(pluginsRoot, dirName);
  if (
    !defaultInstalledDir.startsWith(`${pluginsRoot}\\`) &&
    !defaultInstalledDir.startsWith(`${pluginsRoot}/`)
  ) {
    throw new Ag2PlatformError('Resolved pluginDir escapes plugins root.', 400, 'INVALID_PLUGIN_DIR');
  }
  const installedDir = opts.installedPluginDir ?? defaultInstalledDir;
  const repoDir = opts.repoPluginDir ?? detectDefaultRepoPluginDir();

  const installedVersion = readPluginJsonVersion(installedDir);
  const workspaceVersion = readPluginJsonVersion(repoDir);

  const staleFiles: string[] = [];
  if (repoDir && existsSync(repoDir) && existsSync(installedDir)) {
    for (const rel of DRIFT_TRACKED_FILES) {
      const repoFile = join(repoDir, ...rel.split('/'));
      const instFile = join(installedDir, ...rel.split('/'));
      if (!existsSync(repoFile)) continue;
      if (!existsSync(instFile)) {
        staleFiles.push(rel);
        continue;
      }
      try {
        const rs = statSync(repoFile);
        const is = statSync(instFile);
        const MAX_HASH_BYTES = 20 * 1024 * 1024;
        if (rs.size > MAX_HASH_BYTES || is.size > MAX_HASH_BYTES) {
          if (rs.size !== is.size) {
            staleFiles.push(rel);
          }
        } else {
          const normalizeBuf = (buf: Buffer): Buffer => {
            if (buf.includes(0)) return buf;
            return Buffer.from(buf.toString('utf8').replace(/\r\n/g, '\n'), 'utf8');
          };
          const repoHash = createHash('sha256').update(normalizeBuf(readFileSync(repoFile))).digest('hex');
          const instHash = createHash('sha256').update(normalizeBuf(readFileSync(instFile))).digest('hex');
          if (repoHash !== instHash) {
            staleFiles.push(rel);
          }
        }
      } catch {
        staleFiles.push(rel);
      }
    }
  }

  const versionMismatch = Boolean(
    workspaceVersion && installedVersion && workspaceVersion !== installedVersion,
  );

  return {
    staleFiles,
    ...(workspaceVersion !== undefined ? { workspaceVersion } : {}),
    ...(installedVersion !== undefined ? { installedVersion } : {}),
    syncRecommended: staleFiles.length > 0 || versionMismatch,
  };
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function projectMcpServers(rawPlugin: Record<string, unknown>): Ag2McpServerSummary[] {
  const raw = rawPlugin['mcpServers'] ?? rawPlugin['mcp_servers'];
  const out: Ag2McpServerSummary[] = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const rec = asRecord(item);
      if (!rec) continue;
      const serverName =
        typeof rec['serverName'] === 'string'
          ? rec['serverName']
          : typeof rec['server_name'] === 'string'
            ? rec['server_name']
            : typeof rec['name'] === 'string'
              ? rec['name']
              : '';
      const command = typeof rec['command'] === 'string' ? rec['command'] : '';
      if (serverName) {
        out.push({ serverName, command });
      }
    }
    return out;
  }
  const mapRec = asRecord(raw);
  if (mapRec) {
    for (const [serverName, val] of Object.entries(mapRec)) {
      const cfg = asRecord(val);
      const command = typeof cfg?.['command'] === 'string' ? cfg['command'] : '';
      if (serverName) {
        out.push({ serverName, command });
      }
    }
  }
  return out;
}

function projectSidecars(rawPlugin: Record<string, unknown>): Ag2SidecarSummary[] {
  const raw = rawPlugin['sidecars'];
  const out: Ag2SidecarSummary[] = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const rec = asRecord(item);
      if (!rec) continue;
      const sidecarId =
        typeof rec['sidecarId'] === 'string'
          ? rec['sidecarId']
          : typeof rec['sidecar_id'] === 'string'
            ? rec['sidecar_id']
            : typeof rec['id'] === 'string'
              ? rec['id']
              : '';
      const displayName =
        typeof rec['displayName'] === 'string'
          ? rec['displayName']
          : typeof rec['display_name'] === 'string'
            ? rec['display_name']
            : typeof rec['name'] === 'string'
              ? rec['name']
              : sidecarId;
      if (sidecarId) {
        out.push({ sidecarId, displayName });
      }
    }
    return out;
  }
  const mapRec = asRecord(raw);
  if (mapRec) {
    for (const [sidecarId, val] of Object.entries(mapRec)) {
      const cfg = asRecord(val);
      const displayName =
        typeof cfg?.['displayName'] === 'string'
          ? cfg['displayName']
          : typeof cfg?.['display_name'] === 'string'
            ? cfg['display_name']
            : sidecarId;
      if (sidecarId) {
        out.push({ sidecarId, displayName });
      }
    }
  }
  return out;
}

function projectRawPluginSummary(rawPlugin: Record<string, unknown>): Ag2PluginSummary {
  const pathStr = typeof rawPlugin['path'] === 'string' ? rawPlugin['path'] : '';
  const explicitDir =
    typeof rawPlugin['dir'] === 'string'
      ? rawPlugin['dir']
      : typeof rawPlugin['pluginDir'] === 'string'
        ? rawPlugin['pluginDir']
        : '';
  const dir = explicitDir || (pathStr ? basename(pathStr) : '');
  const name = typeof rawPlugin['name'] === 'string' ? rawPlugin['name'] : dir;
  const displayName =
    typeof rawPlugin['displayName'] === 'string'
      ? rawPlugin['displayName']
      : typeof rawPlugin['display_name'] === 'string'
        ? rawPlugin['display_name']
        : name || dir;
  const version = typeof rawPlugin['version'] === 'string' ? rawPlugin['version'] : '';
  const disabled = Boolean(rawPlugin['disabled']);
  const isGlobal = Boolean(rawPlugin['isGlobal'] ?? rawPlugin['is_global']);
  // Explicitly return ONLY bounded metadata fields (never copy readme, skills, agents, rules, hooksJson)
  return { dir, name, displayName, version, disabled, isGlobal };
}

export async function getAg2Health(opts: Ag2HealthOptions = {}): Promise<Ag2HealthResult> {
  const targetPlugin = assertValidPluginDir(opts.pluginDir);
  const drift = computeAg2PluginDrift({
    installedPluginDir: opts.installedPluginDir,
    repoPluginDir: opts.repoPluginDir,
    targetPluginDir: targetPlugin,
  });

  const lsAddress = (opts.lsAddress ?? process.env['ANTIGRAVITY_LS_ADDRESS'])?.trim();
  const csrfToken = (opts.csrfToken ?? process.env['ANTIGRAVITY_CSRF_TOKEN'])?.trim();

  if (!lsAddress || !csrfToken) {
    return {
      available: false,
      pluginFound: false,
      dir: targetPlugin,
      customizationUri: `customization://${targetPlugin}`,
      mcpServers: [],
      sidecars: [],
      drift,
      allPluginsSummary: [],
      reason: 'Antigravity Language Server environment is not attached.',
    };
  }

  let baseUrl: string;
  try {
    baseUrl = normalizeLoopbackLsBaseUrl(lsAddress);
  } catch (err) {
    return {
      available: false,
      pluginFound: false,
      dir: targetPlugin,
      customizationUri: `customization://${targetPlugin}`,
      mcpServers: [],
      sidecars: [],
      drift,
      allPluginsSummary: [],
      reason: err instanceof Error ? err.message : String(err),
    };
  }

  const fetchFn = opts.fetchImpl ?? fetch;
  const timeoutMs =
    typeof opts.timeoutMs === 'number' && opts.timeoutMs > 0 ? opts.timeoutMs : LS_TIMEOUT_MS;
  const body =
    opts.workspaceUris && opts.workspaceUris.length > 0
      ? { workspaceUris: [...opts.workspaceUris] }
      : {};

  let rawResponse: unknown;
  try {
    const res = await fetchFn(
      `${baseUrl}/exa.language_server_pb.LanguageServerService/GetAllPlugins`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-codeium-csrf-token': csrfToken,
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      },
    );
    if (!res.ok) {
      return {
        available: false,
        pluginFound: false,
        dir: targetPlugin,
        customizationUri: `customization://${targetPlugin}`,
        mcpServers: [],
        sidecars: [],
        drift,
        allPluginsSummary: [],
        reason: `GetAllPlugins returned HTTP ${res.status}`,
      };
    }
    rawResponse = await res.json();
  } catch (err) {
    return {
      available: false,
      pluginFound: false,
      dir: targetPlugin,
      customizationUri: `customization://${targetPlugin}`,
      mcpServers: [],
      sidecars: [],
      drift,
      allPluginsSummary: [],
      reason: err instanceof Error ? err.message : String(err),
    };
  }

  const respRec = asRecord(rawResponse);
  const rawPlugins: unknown[] = Array.isArray(rawResponse)
    ? rawResponse
    : Array.isArray(respRec?.['plugins'])
      ? (respRec['plugins'] as unknown[])
      : [];

  const allPluginsSummary: Ag2PluginSummary[] = [];
  let matchedRaw: Record<string, unknown> | null = null;
  let matchedSummary: Ag2PluginSummary | null = null;

  for (const item of rawPlugins) {
    const rec = asRecord(item);
    if (!rec) continue;
    // Project immediately without retaining heavy fields (readme, skills, agents, rules, hooksJson)
    const summary = projectRawPluginSummary(rec);
    if (allPluginsSummary.length < MAX_PLUGINS_SUMMARY) {
      allPluginsSummary.push(summary);
    }
    if (
      !matchedRaw &&
      (summary.name === targetPlugin ||
        summary.dir === targetPlugin ||
        summary.dir.endsWith(`/${targetPlugin}`) ||
        summary.dir.endsWith(`\\${targetPlugin}`))
    ) {
      matchedRaw = rec;
      matchedSummary = summary;
    }
  }

  if (!matchedRaw || !matchedSummary) {
    return {
      available: true,
      pluginFound: false,
      dir: targetPlugin,
      customizationUri: `customization://${targetPlugin}`,
      mcpServers: [],
      sidecars: [],
      drift,
      allPluginsSummary,
    };
  }

  const safeEffectiveDir = /^[a-zA-Z0-9._-]{1,64}$/.test(matchedSummary.dir) &&
    matchedSummary.dir !== '.' &&
    matchedSummary.dir !== '..' &&
    !matchedSummary.dir.includes('..')
      ? matchedSummary.dir
      : targetPlugin;
  const effectiveDir = safeEffectiveDir;
  const mcpServers = projectMcpServers(matchedRaw);
  const sidecars = projectSidecars(matchedRaw);

  return {
    available: true,
    pluginFound: true,
    dir: effectiveDir,
    name: matchedSummary.name,
    displayName: matchedSummary.displayName,
    version: matchedSummary.version,
    disabled: matchedSummary.disabled,
    isGlobal: matchedSummary.isGlobal,
    customizationUri: `customization://${effectiveDir}`,
    mcpServers,
    sidecars,
    drift,
    allPluginsSummary,
  };
}

export async function refreshAg2McpServer(
  opts: Ag2RefreshMcpOptions = {},
): Promise<Ag2RefreshMcpResult> {
  const lsAddress = (opts.lsAddress ?? process.env['ANTIGRAVITY_LS_ADDRESS'])?.trim();
  const csrfToken = (opts.csrfToken ?? process.env['ANTIGRAVITY_CSRF_TOKEN'])?.trim();
  if (!lsAddress || !csrfToken) {
    throw new Ag2PlatformError(
      'ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN are required to refresh MCP servers.',
      503,
      'LS_UNAVAILABLE',
    );
  }
  const baseUrl = normalizeLoopbackLsBaseUrl(lsAddress);
  const timeoutMs =
    typeof opts.timeoutMs === 'number' && opts.timeoutMs > 0 ? opts.timeoutMs : LS_TIMEOUT_MS;
  const fetchFn = opts.fetchImpl ?? fetch;

  if (opts.pluginDir !== undefined && opts.pluginDir.trim().length > 0) {
    assertValidPluginDir(opts.pluginDir);
  }
  let serverName = typeof opts.serverName === 'string' ? opts.serverName.trim() : '';
  if (!serverName) {
    const health = await getAg2Health({
      lsAddress: baseUrl,
      csrfToken,
      pluginDir: opts.pluginDir,
      timeoutMs,
      fetchImpl: fetchFn,
    });
    serverName = health.mcpServers[0]?.serverName?.trim() || 'antigravity-remote_hub';
  }

  if (!SERVER_NAME_RE.test(serverName) || serverName.startsWith('-')) {
    throw new Ag2PlatformError(
      `Invalid MCP serverName "${serverName}".`,
      400,
      'INVALID_SERVER_NAME',
    );
  }

  const res = await fetchFn(
    `${baseUrl}/exa.language_server_pb.LanguageServerService/RefreshMcpServers`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-codeium-csrf-token': csrfToken,
      },
      body: JSON.stringify({ serverName }),
      signal: AbortSignal.timeout(timeoutMs),
    },
  );
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Ag2PlatformError(
      `RefreshMcpServers failed with HTTP ${res.status}${errText ? `: ${errText.slice(0, 240)}` : ''}`,
      502,
      'LS_REFRESH_FAILED',
    );
  }

  return {
    ok: true,
    serverName,
    refreshedAt: new Date().toISOString(),
  };
}

export async function nudgeLocalCoordinator(
  opts: Ag2NudgeCoordinatorOptions,
): Promise<Ag2NudgeCoordinatorResult> {
  if (opts.confirmDirectSend !== true) {
    throw new Ag2PlatformError(
      'Direct coordinator nudge requires explicit confirmDirectSend=true.',
      400,
      'CONFIRM_REQUIRED',
    );
  }

  const conversationId =
    typeof opts.conversationId === 'string' ? opts.conversationId.trim() : '';
  if (
    !conversationId ||
    conversationId.startsWith('-') ||
    conversationId.includes('..') ||
    !CONVERSATION_ID_RE.test(conversationId)
  ) {
    throw new Ag2PlatformError(
      'Invalid conversationId for coordinator nudge.',
      400,
      'INVALID_CONVERSATION_ID',
    );
  }

  if (typeof opts.message !== 'string') {
    throw new Ag2PlatformError('Coordinator nudge message must be a string.', 400, 'INVALID_MESSAGE');
  }
  const cleanedRaw = opts.message.replace(/\x00/g, '').trim();
  if (!cleanedRaw) {
    throw new Ag2PlatformError('Coordinator nudge message cannot be empty.', 400, 'EMPTY_MESSAGE');
  }
  if (cleanedRaw.length > MAX_NUDGE_MESSAGE_CHARS) {
    throw new Ag2PlatformError(
      `Coordinator nudge message exceeds ${MAX_NUDGE_MESSAGE_CHARS} characters.`,
      400,
      'MESSAGE_TOO_LONG',
    );
  }

  const scrubFn = opts.redactText ?? redactSidecarText;
  const scrubbed = scrubFn(cleanedRaw);
  const safeMessage = scrubbed.startsWith('-') ? `[Fleet] ${scrubbed}` : scrubbed;
  if (safeMessage.length > MAX_NUDGE_MESSAGE_CHARS) {
    throw new Ag2PlatformError(
      `Sanitized coordinator nudge message exceeds ${MAX_NUDGE_MESSAGE_CHARS} characters.`,
      400,
      'MESSAGE_TOO_LONG',
    );
  }

  let cleanTitle: string | undefined;
  if (opts.title !== undefined) {
    if (typeof opts.title !== 'string') {
      throw new Ag2PlatformError('Invalid nudge title.', 400, 'INVALID_TITLE');
    }
    const t = opts.title.replace(/[\r\n\x00]+/g, ' ').trim();
    if (t.length > MAX_TITLE_CHARS) {
      throw new Ag2PlatformError(
        `Nudge title exceeds ${MAX_TITLE_CHARS} characters.`,
        400,
        'INVALID_TITLE',
      );
    }
    if (t.length > 0) cleanTitle = t;
  }

  let cleanModel: string | undefined;
  if (opts.model !== undefined && opts.model !== '') {
    if (
      typeof opts.model !== 'string' ||
      opts.model.trim().startsWith('-') ||
      !MODEL_NAME_RE.test(opts.model.trim())
    ) {
      throw new Ag2PlatformError('Invalid nudge model identifier.', 400, 'INVALID_MODEL');
    }
    cleanModel = opts.model.trim();
  }

  let cleanProjectId: string | undefined;
  if (opts.projectId !== undefined && opts.projectId !== '') {
    if (
      typeof opts.projectId !== 'string' ||
      opts.projectId.trim().startsWith('-') ||
      !PROJECT_ID_RE.test(opts.projectId.trim())
    ) {
      throw new Ag2PlatformError('Invalid projectId.', 400, 'INVALID_PROJECT_ID');
    }
    cleanProjectId = opts.projectId.trim();
  }

  const exeRaw =
    opts.agentapiExe !== undefined ? opts.agentapiExe : process.env['ANTIGRAVITY_AGENTAPI_EXE'];
  const exe = typeof exeRaw === 'string' ? exeRaw.trim() : '';
  const file = exe || 'agentapi';
  const args: string[] = [
    ...(exe ? ['agentapi'] : []),
    'send-message',
    '--as-user',
    ...(cleanTitle ? [`--title=${cleanTitle}`] : []),
    ...(cleanModel ? [`--model=${cleanModel}`] : []),
    conversationId,
    safeMessage,
  ];

  const resolvedLsAddress = opts.lsAddress?.trim()
    ? normalizeLoopbackLsBaseUrl(opts.lsAddress.trim())
    : undefined;
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...(cleanProjectId ? { ANTIGRAVITY_PROJECT_ID: cleanProjectId } : {}),
    ...(resolvedLsAddress ? { ANTIGRAVITY_LS_ADDRESS: resolvedLsAddress } : {}),
    ...(opts.csrfToken?.trim() ? { ANTIGRAVITY_CSRF_TOKEN: opts.csrfToken.trim() } : {}),
  };

  const execFn = opts.execFileImpl ?? defaultExecFile;
  const { stdout } = await execFn(file, args, {
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    timeout: AGENTAPI_TIMEOUT_MS,
    env,
  });

  let parsedResponse: unknown = undefined;
  const outTrimmed = stdout.trim();
  if (outTrimmed) {
    try {
      parsedResponse = JSON.parse(outTrimmed);
    } catch {
      parsedResponse = outTrimmed;
    }
  }

  return {
    ok: true,
    conversationId,
    deliveredMessage: safeMessage,
    sentAt: new Date().toISOString(),
    ...(parsedResponse !== undefined ? { response: parsedResponse } : {}),
  };
}
