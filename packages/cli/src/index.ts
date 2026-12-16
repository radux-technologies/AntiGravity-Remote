import { spawn, spawnSync } from 'node:child_process';
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, realpathSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { homedir, hostname } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  connectToLocalHub,
  DEFAULT_LOCAL_HUB_VERSION,
  ensureLocalHubRunning,
  LocalHubStore,
  SetupEngine,
  UpdateEngine,
} from '@ag-remote/local-hub';
import {
  agentControlPolicyAllows,
  AgentControlPolicySchema,
  canonicalJson,
  connectLocalIpcClient,
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  HttpsTlsModeSchema,
  isProcessAlive,
  normalizeAgentControlPolicy,
  PermissionModeSchema,
  probeIpcEndpoint,
  RemoteBoardViewerDocSchema,
  resolveCanonicalConfigDir,
  SetupModeSchema,
  SWARM_BOARD_PIPE_ENV_VAR,
  SWARM_BOARD_TOKEN_ENV_VAR,
  TransportKindSchema,
  UpdateChannelSchema,
  type AgentControlPolicy,
  type AuthHealthWarning,
  type HostCard,
  type HostPlatform,
  type HttpsTlsMode,
  type HubConfigPatch,
  type KnownHostTransport,
  type LocalHubIpcMessages,
  type LocalIpcClient,
  type PermissionMode,
  type RemoteBoardViewerDoc,
  type RemoteBoardViewerMember,
  type RemoteBoardViewerMessage,
  type SetupMode,
  type SetupPlanOptions,
  type SwarmWorkstreamSnapshot,
  type TransportKind,
  type UpdateConfigPatch,
} from '@ag-remote/protocol';
import { parseLeaseDuration } from './duration.js';
import {
  buildFleetUpgradeTargetsFromHosts,
  runFleetUpgrade,
  type FleetUpgradeExecutors,
  type FleetUpgradeTarget,
  type HostHealthProbeResult,
} from './fleet-upgrade.js';
import {
  formatApprovalsTable,
  formatDiscoveredHostsTable,
  formatDriversTable,
  formatFleetUpgradeReport,
  formatHostsTable,
  formatLeasesTable,
  formatSessionsTable,
  formatSetupJobReport,
  formatSetupPlanReport,
  formatSetupStatusReport,
  formatSwarmsTable,
  formatUpdateStatusReport,
  formatWhoami,
} from './formatters.js';

export * from './duration.js';
export * from './fleet-upgrade.js';
export * from './formatters.js';

export const AGENT_ENV_MARKERS = [
  'ANTIGRAVITY_CONVERSATION_ID',
  'ANTIGRAVITY_LS_ADDRESS',
  'ANTIGRAVITY_CSRF_TOKEN',
] as const;

export const PRIVILEGED_CLI_COMMANDS: ReadonlySet<string> = new Set([
  'approve',
  'deny',
  'pair',
  'hosts remove',
  'hosts transport-order',
  'hosts upgrade',
  'login',
  'logout',
  'lease create',
  'lease create --mode turbo',
  'lease mint',
  'lease revoke',
  'host enroll',
  'host promote-peer',
  'host revoke-peer',
  'host allow-identity',
  'host allow-identity add',
  'host allow-identity remove',
  'host trust-peer',
  'host pair-token',
  'host init --force',
  'host init --unrestricted-turbo',
  'setup',
  'update apply',
  'update rollback',
  'update config',
  'hub stop',
  'hub config',
]);

export interface AssertHumanCliPrivilegeOptions {
  readonly configDir?: string | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
}

export function getRequiredAgentPolicyForCliCommand(command: string): AgentControlPolicy | null {
  const normalized = command.trim().toLowerCase().replace(/\s+/g, ' ');
  if (
    normalized === 'update apply' ||
    normalized === 'update rollback' ||
    normalized === 'update config' ||
    normalized === 'hosts upgrade' ||
    normalized.startsWith('hosts upgrade ')
  ) {
    return 'updates';
  }
  if (
    normalized === 'hosts transport-order' ||
    normalized === 'hub stop' ||
    normalized === 'hub config'
  ) {
    return 'admin';
  }
  const isAgentBlockedInit = normalized === 'host init';
  const isPrivileged =
    PRIVILEGED_CLI_COMMANDS.has(normalized) ||
    normalized.startsWith('lease create ') ||
    normalized.startsWith('lease mint ') ||
    normalized.startsWith('lease revoke ') ||
    normalized.startsWith('host allow-identity add ') ||
    normalized.startsWith('host allow-identity remove ') ||
    (normalized.startsWith('host init ') &&
      (normalized.includes('--force') || normalized.includes('--unrestricted-turbo')));
  if (isPrivileged || isAgentBlockedInit) {
    return 'unrestricted';
  }
  return null;
}

export function resolveCliAgentControlPolicy(configDir: string): AgentControlPolicy {
  const hubPath = join(resolve(configDir), 'hub-config.json');
  if (existsSync(hubPath)) {
    try {
      const raw = JSON.parse(readFileSync(hubPath, 'utf8')) as { agentControlPolicy?: unknown };
      if (raw && typeof raw === 'object' && raw.agentControlPolicy !== undefined) {
        return normalizeAgentControlPolicy(raw.agentControlPolicy);
      }
    } catch {
      // fall through
    }
  }
  const policyPath = join(resolve(configDir), 'host-policy.json');
  if (existsSync(policyPath)) {
    try {
      const raw = JSON.parse(readFileSync(policyPath, 'utf8')) as { agentControlPolicy?: unknown };
      if (raw && typeof raw === 'object' && raw.agentControlPolicy !== undefined) {
        return normalizeAgentControlPolicy(raw.agentControlPolicy);
      }
    } catch {
      // fail-closed 'standard'
    }
  }
  return 'standard';
}

export class HumanPrivilegeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HumanPrivilegeError';
  }
}

/**
 * Q4.3 Option A — Auto-detects headless SSH or non-GUI Linux sessions so `antigravity-remote login`
 * switches seamlessly to the short-code broker flow without requiring `--headless`.
 */
export function isHeadlessEnvironment(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (
    (typeof env['SSH_CONNECTION'] === 'string' && env['SSH_CONNECTION'].trim().length > 0) ||
    (typeof env['SSH_TTY'] === 'string' && env['SSH_TTY'].trim().length > 0) ||
    (typeof env['SSH_CLIENT'] === 'string' && env['SSH_CLIENT'].trim().length > 0)
  ) {
    return true;
  }
  if (platform === 'linux') {
    const hasDisplay =
      typeof env['DISPLAY'] === 'string' && env['DISPLAY'].trim().length > 0;
    const hasWayland =
      typeof env['WAYLAND_DISPLAY'] === 'string' && env['WAYLAND_DISPLAY'].trim().length > 0;
    if (!hasDisplay && !hasWayland) return true;
  }
  return false;
}

/**
 * #19 Amendment 1 & Plan 4 — Fail-closed anti-self-approval / anti-escalation guard.
 * Blocks an agent with local `run_command` shell access from invoking human-privileged
 * CLI subcommands (including `host enroll`, `host promote-peer`, `host revoke-peer`,
 * `host allow-identity add/remove`, `host trust-peer`, `host pair-token`, `login`, `logout`,
 * `hosts transport-order`, `lease mint`, `lease create`, `approve`, `deny`, `pair`, `hosts remove`).
 */
export function assertHumanCliPrivilege(
  command: string,
  env: NodeJS.ProcessEnv = process.env,
  isTTY: boolean = Boolean(process.stdin.isTTY),
  opts?: AssertHumanCliPrivilegeOptions,
): void {
  const normalized = command.trim().toLowerCase().replace(/\s+/g, ' ');
  const isAgentBlockedInit = normalized === 'host init';
  const requiredTier = getRequiredAgentPolicyForCliCommand(command);
  if (requiredTier === null) return;
  const isPrivileged = !isAgentBlockedInit;

  const detectedEnv = AGENT_ENV_MARKERS.filter(
    (key) => typeof env[key] === 'string' && env[key]!.trim().length > 0,
  );
  const blockedByAgentEnv = detectedEnv.length > 0;
  const blockedByTty = isPrivileged && !isTTY;
  if (!blockedByAgentEnv && !blockedByTty) return;

  const activePolicy =
    opts?.agentControlPolicy ??
    (opts?.configDir ? resolveCliAgentControlPolicy(opts.configDir) : 'standard');
  if (agentControlPolicyAllows(activePolicy, requiredTier)) {
    return;
  }

  if (blockedByAgentEnv) {
    throw new HumanPrivilegeError(
      `Security refusal: "${command}" cannot run inside an agent shell under agentControlPolicy="${activePolicy}" (requires "${requiredTier}"; detected ${detectedEnv.join(', ')}). Run directly in your interactive terminal or raise agentControlPolicy.`,
    );
  }
  // Allow clean non-agent fresh-install scripts to invoke bare `host init` without a TTY,
  // while strictly requiring an interactive TTY for `--force` / `--unrestricted-turbo` and all other privileged commands.
  throw new HumanPrivilegeError(
    `Security refusal: "${command}" requires an interactive human TTY (stdin is not a TTY; active agentControlPolicy="${activePolicy}", requires "${requiredTier}").`,
  );
}

interface ParsedFlags {
  readonly positionals: string[];
  readonly firstPositionalIndex: number;
  readonly flags: Record<string, string | boolean>;
}

const BOOLEAN_CLI_FLAGS = new Set<string>([
  'json',
  'help',
  'permanent',
  'unlimited',
  'confirm-turbo',
  'keep-worktree',
  'headless',
  'overlay',
  'overlay-enabled',
  'overlay-whois-auth',
  'overlay-auto-self-signed-cert',
  'no-browser',
  'no-login',
  'no-register',
  'reauth',
  'no-auto-spawn',
  'auto-init',
  'attach-stdio',
  'remove',
  'clear',
  'all',
  'unrestricted',
  'force',
  'unrestricted-turbo',
  'dry-run',
  'skip-local',
  'watch',
  'roster-only',
  'refresh',
  'admin-elevate',
  'install-deps',
  'no-plugin',
  'no-host',
  'no-cli',
  'fleet',
]);

const UNICODE_CONFUSABLE_QUOTES_DASHES_RE = /[\u2018-\u201F\u2010-\u2015\u2212\uFF07\uFF02\uFF0D]/;
const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/;

function validateRemoteShellFlag(raw: unknown): 'posix' | 'win-cmd' | 'win-pwsh' | undefined {
  if (raw === undefined || raw === false) return undefined;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('Invalid --remote-shell value (expected posix, win-cmd, or win-pwsh).');
  }
  const trimmed = raw.trim();
  if (trimmed !== 'posix' && trimmed !== 'win-cmd' && trimmed !== 'win-pwsh') {
    throw new Error(`Invalid --remote-shell "${trimmed}" (expected posix, win-cmd, or win-pwsh).`);
  }
  return trimmed;
}

function validateSshTargetFlag(raw: unknown, flagName: string): string | undefined {
  if (raw === undefined || raw === false) return undefined;
  if (typeof raw !== 'string') {
    throw new Error(`Invalid --${flagName} value.`);
  }
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (
    trimmed.startsWith('-') ||
    CONTROL_CHARS_RE.test(trimmed) ||
    UNICODE_CONFUSABLE_QUOTES_DASHES_RE.test(trimmed) ||
    !/^[A-Za-z0-9][A-Za-z0-9._@:[\]-]{0,254}$/.test(trimmed)
  ) {
    throw new Error(`Invalid or unsafe --${flagName} value.`);
  }
  return trimmed;
}

function redactEndpointDescriptor(
  desc: ReturnType<LocalHubStore['readEndpointDescriptor']>,
) {
  if (!desc) return null;
  const { bootToken, agentBootToken, ...rest } = desc;
  return {
    ...rest,
    hasBootToken: Boolean(bootToken),
    hasAgentBootToken: Boolean(agentBootToken),
  };
}

function parseArgv(argv: readonly string[]): ParsedFlags {
  const positionals: string[] = [];
  let firstPositionalIndex = -1;
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 2) {
        const key = token.slice(2, eq);
        const rawVal = token.slice(eq + 1);
        if (BOOLEAN_CLI_FLAGS.has(key)) {
          const normalized = rawVal.trim().toLowerCase();
          if (normalized === 'true') {
            flags[key] = true;
          } else if (normalized === 'false') {
            flags[key] = false;
          } else {
            throw new Error(`Invalid boolean value "${rawVal}" for --${key} (expected true or false).`);
          }
        } else {
          flags[key] = rawVal;
        }
      } else {
        const key = token.slice(2);
        if (BOOLEAN_CLI_FLAGS.has(key)) {
          flags[key] = true;
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith('--')) {
            flags[key] = next;
            i += 1;
          } else {
            flags[key] = true;
          }
        }
      }
    } else {
      if (firstPositionalIndex === -1) firstPositionalIndex = i;
      positionals.push(token);
    }
  }
  return { positionals, firstPositionalIndex, flags };
}

/**
 * Computes the exact argv passed to `antigravity-remote-host.mjs` for `antigravity-remote host ...`,
 * removing only the top-level `host` command token while preserving every other flag verbatim.
 */
export function buildHostDaemonForwardArgs(argv: readonly string[]): string[] {
  const { firstPositionalIndex, positionals } = parseArgv(argv);
  if (firstPositionalIndex >= 0 && positionals[0] === 'host') {
    return [...argv.slice(0, firstPositionalIndex), ...argv.slice(firstPositionalIndex + 1)];
  }
  return argv.slice(1);
}

function sleep(ms: number): Promise<void> {
  return new Promise((res) => {
    setTimeout(res, ms);
  });
}

function tryOpenBrowser(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return false;
  }
  const safeUrl = parsed.toString();
  try {
    if (process.platform === 'win32') {
      const child = spawn('rundll32', ['url.dll,FileProtocolHandler', safeUrl], {
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
        shell: false,
      });
      child.unref();
      return true;
    }
    const opener = process.platform === 'darwin' ? 'open' : 'xdg-open';
    const child = spawn(opener, [safeUrl], {
      detached: true,
      stdio: 'ignore',
      shell: false,
    });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

async function startLoopbackCallbackServer(): Promise<{
  readonly redirectUri: string;
  readonly close: () => Promise<void>;
}> {
  const server: Server = createServer((req, res) => {
    const reqUrl = req.url ?? '/';
    if (reqUrl.startsWith('/callback')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        '<!doctype html><html><body style="font-family:sans-serif;padding:2rem">' +
          '<h2>AntiGravity Remote Sign-In Complete</h2>' +
          '<p>You may close this browser tab and return to your terminal.</p></body></html>',
      );
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
  });

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', rejectPromise);
      resolvePromise();
    });
  });
  const addr = server.address() as AddressInfo;
  return {
    redirectUri: `http://127.0.0.1:${addr.port}/callback`,
    close: () =>
      new Promise<void>((res) => {
        server.close(() => res());
      }),
  };
}

function resolveHostDaemonScript(): string | null {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, 'antigravity-remote-host.mjs'),
    resolve(here, '..', '..', '..', 'dist', 'antigravity-remote-host.mjs'),
    resolve(here, '..', '..', 'host-daemon', 'dist', 'index.js'),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return null;
}

function resolveDefaultUpgradeBundlePath(fileName: string): string | undefined {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, fileName),
    resolve(here, '..', '..', '..', 'dist', fileName),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return undefined;
}

function resolveDefaultInstallerDir(): string | undefined {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, '..', 'scripts'),
    resolve(here, '..', '..', '..', 'scripts'),
  ];
  for (const dir of candidates) {
    if (
      existsSync(join(dir, 'install-host-service.ps1')) ||
      existsSync(join(dir, 'install-host-service.sh'))
    ) {
      return dir;
    }
  }
  return undefined;
}

const VALID_SWARM_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const MAX_SWARM_META_BYTES = 64 * 1024;
const MAX_SWARM_BOARD_BYTES = 256 * 1024;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isSafeRecordKey(key: string): boolean {
  return key.length > 0 && !FORBIDDEN_PROTO_KEYS.has(key);
}

export function validateSwarmId(rawSwarmId: string): string {
  const trimmed = rawSwarmId.trim();
  if (
    !trimmed ||
    trimmed.length > 128 ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0') ||
    trimmed.includes(':') ||
    trimmed.endsWith('.') ||
    trimmed.endsWith('.lock') ||
    !VALID_SWARM_ID_RE.test(trimmed)
  ) {
    throw new Error(
      `Invalid swarmId "${rawSwarmId}": must be a single safe identifier segment without path traversal.`,
    );
  }
  return trimmed;
}

function isRealPathStrictlyInside(realRoot: string, realTarget: string): boolean {
  const realRel = relative(realRoot, realTarget);
  if (realRel === '' || realRel === '..' || realRel.startsWith('..') || isAbsolute(realRel)) {
    return false;
  }
  return true;
}

function readContainedFileUtf8(
  brainReal: string,
  swarmDirReal: string,
  fileName: 'members.json' | 'plan.json',
  maxBytes: number,
): { readonly text: string; readonly mtimeIso: string } | null {
  const candidatePath = join(swarmDirReal, fileName);
  if (!existsSync(candidatePath)) return null;
  const targetReal = realpathSync(candidatePath);
  if (
    !isRealPathStrictlyInside(brainReal, targetReal) ||
    !isRealPathStrictlyInside(swarmDirReal, targetReal)
  ) {
    throw new Error(
      `Security refusal: "${fileName}" escapes swarm/brain root containment.`,
    );
  }
  const fd = openSync(targetReal, 'r');
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > maxBytes) return null;
    const buf = Buffer.allocUnsafe(Math.min(st.size, maxBytes) + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, total);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) return null;
    }
    return {
      text: buf.subarray(0, total).toString('utf8'),
      mtimeIso: st.mtime.toISOString(),
    };
  } finally {
    closeSync(fd);
  }
}

function readContainedBoardTailUtf8(
  brainReal: string,
  swarmDirReal: string,
  maxBytes: number,
): { readonly text: string; readonly truncated: boolean } | null {
  const candidatePath = join(swarmDirReal, 'board.jsonl');
  if (!existsSync(candidatePath)) return null;
  const targetReal = realpathSync(candidatePath);
  if (
    !isRealPathStrictlyInside(brainReal, targetReal) ||
    !isRealPathStrictlyInside(swarmDirReal, targetReal)
  ) {
    throw new Error(
      'Security refusal: "board.jsonl" escapes swarm/brain root containment.',
    );
  }
  const fd = openSync(targetReal, 'r');
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return null;
    const startOffset = st.size > maxBytes ? st.size - maxBytes : 0;
    const toRead = st.size - startOffset;
    if (toRead <= 0) return { text: '', truncated: false };
    const buf = Buffer.allocUnsafe(toRead);
    let total = 0;
    while (total < toRead) {
      const n = readSync(fd, buf, total, toRead - total, startOffset + total);
      if (n <= 0) break;
      total += n;
    }
    return {
      text: buf.subarray(0, total).toString('utf8'),
      truncated: startOffset > 0,
    };
  } finally {
    closeSync(fd);
  }
}

function normalizeIsoTime(raw: unknown, fallbackIso: string): string {
  if (typeof raw === 'string' && raw.trim().length >= 10 && raw.trim().length <= 64) {
    return raw.trim();
  }
  return fallbackIso;
}

function sanitizeViewerMember(
  name: string,
  raw: Record<string, unknown>,
  defaults: {
    readonly nodeId: string;
    readonly hostLabel: string;
    readonly fallbackUpdatedAt: string;
  },
): RemoteBoardViewerMember {
  const killed = raw['killed'] === true;
  const wakeMode = typeof raw['wake_mode'] === 'string' ? raw['wake_mode'].slice(0, 64) : undefined;
  const phase =
    typeof raw['phase'] === 'string' && raw['phase'].trim()
      ? raw['phase'].trim().slice(0, 64)
      : killed
        ? 'killed'
        : wakeMode
          ? 'waiting'
          : 'working';
  const ownerKind =
    raw['owner_kind'] === 'HUMAN' || raw['owner_kind'] === 'AGENT'
      ? raw['owner_kind']
      : 'AGENT';
  const ownerLabel =
    typeof raw['owner_label'] === 'string' && raw['owner_label'].trim()
      ? raw['owner_label'].trim().slice(0, 256)
      : `${name}@${defaults.hostLabel}`.slice(0, 256);
  const nodeId =
    typeof raw['node_id'] === 'string' && raw['node_id'].trim()
      ? raw['node_id'].trim().slice(0, 128)
      : defaults.nodeId.slice(0, 128);

  const nonNegInt = (v: unknown): number | undefined =>
    typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : undefined;
  const optStr = (v: unknown, max: number): string | undefined =>
    typeof v === 'string' && v.length > 0 ? v.slice(0, max) : undefined;

  return {
    ...(optStr(raw['conversation_id'], 256) ? { conversation_id: optStr(raw['conversation_id'], 256) } : {}),
    ...(optStr(raw['role'], 64) ? { role: optStr(raw['role'], 64) } : {}),
    ...(optStr(raw['model'], 128) ? { model: optStr(raw['model'], 128) } : {}),
    ...(optStr(raw['applied_model'], 128) ? { applied_model: optStr(raw['applied_model'], 128) } : {}),
    ...(optStr(raw['desired_model'], 128) ? { desired_model: optStr(raw['desired_model'], 128) } : {}),
    ...(wakeMode ? { wake_mode: wakeMode } : {}),
    ...(nonNegInt(raw['wait_since']) !== undefined ? { wait_since: nonNegInt(raw['wait_since']) } : {}),
    ...(nonNegInt(raw['last_read_seq']) !== undefined ? { last_read_seq: nonNegInt(raw['last_read_seq']) } : {}),
    ...(nonNegInt(raw['last_nudged_seq']) !== undefined ? { last_nudged_seq: nonNegInt(raw['last_nudged_seq']) } : {}),
    ...(nonNegInt(raw['last_park_blocked_seq']) !== undefined
      ? { last_park_blocked_seq: nonNegInt(raw['last_park_blocked_seq']) }
      : {}),
    ...(killed ? { killed: true } : {}),
    phase,
    ...(optStr(raw['desired_state'], 64) ? { desired_state: optStr(raw['desired_state'], 64) } : {}),
    node_id: nodeId,
    owner_kind: ownerKind,
    owner_label: ownerLabel,
    updated_at: normalizeIsoTime(raw['updated_at'], defaults.fallbackUpdatedAt),
  };
}

function resolveContainedSwarmDirUnderRoot(
  brainRoot: string,
  safeId: string,
): { readonly brainReal: string; readonly swarmDirReal: string } | null {
  if (!existsSync(brainRoot)) return null;
  const brainReal = realpathSync(brainRoot);
  const swarmRoot = join(brainReal, safeId);
  if (!existsSync(swarmRoot)) return null;
  const swarmRootReal = realpathSync(swarmRoot);
  if (!isRealPathStrictlyInside(brainReal, swarmRootReal)) {
    throw new Error(
      `Security refusal: swarm directory for "${safeId}" escapes brain root containment.`,
    );
  }
  const swarmDir = join(swarmRootReal, '.system_generated', 'swarm');
  if (!existsSync(swarmDir)) return null;
  const swarmDirReal = realpathSync(swarmDir);
  if (!isRealPathStrictlyInside(brainReal, swarmDirReal)) {
    throw new Error(
      `Security refusal: .system_generated/swarm for "${safeId}" escapes brain root containment.`,
    );
  }
  return { brainReal, swarmDirReal };
}

function resolveLocalSwarmDir(
  swarmId: string,
  opts: {
    readonly appDataDir?: string | undefined;
    readonly db?: string | undefined;
    readonly env?: NodeJS.ProcessEnv | undefined;
  },
): { readonly brainReal: string; readonly swarmDirReal: string } | null {
  const safeId = validateSwarmId(swarmId);
  const env = opts.env ?? process.env;
  const candidateAppDataDirs: string[] = [];

  if (opts.db && opts.db.trim().length > 0) {
    const resolvedDb = resolve(opts.db.trim());
    if (existsSync(resolvedDb)) {
      const underDbBrain = resolveContainedSwarmDirUnderRoot(join(resolvedDb, 'brain'), safeId);
      if (underDbBrain) return underDbBrain;
      const underDbDirect = resolveContainedSwarmDirUnderRoot(resolvedDb, safeId);
      if (underDbDirect) return underDbDirect;
    }
  }

  if (opts.appDataDir && opts.appDataDir.trim().length > 0) {
    candidateAppDataDirs.push(resolve(opts.appDataDir.trim()));
  }
  const envDirs = [
    env['ANTIGRAVITY_SIDECAR_APP_DATA_DIR'],
    env['ANTIGRAVITY_EXECUTABLE_DATA_DIR'],
    env['ANTIGRAVITY_APP_DATA_DIR'],
  ];
  for (const d of envDirs) {
    if (typeof d === 'string' && d.trim().length > 0) {
      candidateAppDataDirs.push(resolve(d.trim()));
    }
  }
  candidateAppDataDirs.push(join(homedir(), '.gemini', 'antigravity'));

  for (const appDir of candidateAppDataDirs) {
    const matched = resolveContainedSwarmDirUnderRoot(resolve(appDir, 'brain'), safeId);
    if (matched) return matched;
  }
  return null;
}

/**
 * Strictly read-only local fallback builder for `RemoteBoardViewerDoc` reading
 * `<appData>/brain/<swarmId>/.system_generated/swarm/{members.json,board.jsonl,plan.json}`
 * and optional Hub workstream snapshot / cached remote sessions.
 */
export function readLocalSwarmBoardDoc(opts: {
  readonly swarmId: string;
  readonly since?: number | undefined;
  readonly rosterOnly?: boolean | undefined;
  readonly db?: string | undefined;
  readonly appDataDir?: string | undefined;
  readonly configDir?: string | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly workstream?: SwarmWorkstreamSnapshot | undefined;
}): RemoteBoardViewerDoc {
  const safeId = validateSwarmId(opts.swarmId);
  const since = Math.max(0, Math.floor(opts.since ?? 0));
  const rosterOnly = opts.rosterOnly === true;
  const nowIso = new Date().toISOString();
  const hostLabel = hostname() || 'local';

  let localNodeId = hostLabel;
  const cachedMembersFromSessions: Record<string, RemoteBoardViewerMember> = {};
  if (opts.configDir) {
    try {
      const store = new LocalHubStore(opts.configDir);
      if (existsSync(store.identityPath)) {
        const idRaw = JSON.parse(readFileSync(store.identityPath, 'utf8')) as { hostId?: unknown };
        if (typeof idRaw.hostId === 'string' && idRaw.hostId.trim()) {
          localNodeId = idRaw.hostId.trim();
        }
      }
      const knownHosts = new Map(store.loadKnownHosts().map((h) => [h.hostId, h.displayName]));
      for (const s of store.loadSessionsCache()) {
        if (s.swarmContext?.swarmId !== safeId) continue;
        const workerKey = s.swarmContext.workerName.trim();
        if (!isSafeRecordKey(workerKey)) continue;
        const remoteHostName = knownHosts.get(s.hostId) ?? s.hostId;
        cachedMembersFromSessions[workerKey] = {
          conversation_id: s.sessionId,
          ...(s.swarmContext.role ? { role: s.swarmContext.role.slice(0, 64) } : {}),
          phase: s.lifecycle,
          node_id: s.hostId.slice(0, 128),
          owner_kind: 'AGENT',
          owner_label: `${workerKey}@${remoteHostName}`.slice(0, 256),
          updated_at: normalizeIsoTime(s.updatedAt, nowIso),
        };
      }
    } catch {
      // Read-only fallback must never fail on optional cache read errors
    }
  }

  let title = opts.workstream?.title || safeId;
  const members: Record<string, RemoteBoardViewerMember> = { ...cachedMembersFromSessions };
  let allMessages: RemoteBoardViewerMessage[] = [];
  let head = 0;

  if (opts.workstream) {
    for (const w of opts.workstream.workers) {
      const workerKey = w.workerName.trim();
      if (!isSafeRecordKey(workerKey)) continue;
      members[workerKey] = {
        ...(w.conversationId || w.sessionId
          ? { conversation_id: (w.conversationId ?? w.sessionId)!.slice(0, 256) }
          : {}),
        ...(w.role ? { role: w.role.slice(0, 64) } : {}),
        ...(w.status === 'killed' ? { killed: true } : {}),
        phase: w.status,
        node_id: (w.hostId ?? localNodeId).slice(0, 128),
        owner_kind: 'AGENT',
        owner_label: w.ownerLabel.slice(0, 256),
        updated_at: normalizeIsoTime(w.updatedAt, opts.workstream.updatedAt || nowIso),
      };
    }
  }

  const resolvedSwarm = resolveLocalSwarmDir(safeId, {
    appDataDir: opts.appDataDir,
    db: opts.db,
    env: opts.env,
  });

  if (resolvedSwarm) {
    const { brainReal, swarmDirReal } = resolvedSwarm;
    const membersFile = readContainedFileUtf8(
      brainReal,
      swarmDirReal,
      'members.json',
      MAX_SWARM_META_BYTES,
    );
    if (membersFile) {
      try {
        const parsed = JSON.parse(membersFile.text) as {
          title?: unknown;
          members?: Record<string, unknown>;
        };
        if (typeof parsed.title === 'string' && parsed.title.trim()) {
          title = parsed.title.trim().slice(0, 256);
        }
        if (parsed.members && typeof parsed.members === 'object' && !Array.isArray(parsed.members)) {
          for (const [rawName, val] of Object.entries(parsed.members)) {
            const name = rawName.trim();
            if (!isSafeRecordKey(name) || !val || typeof val !== 'object' || Array.isArray(val)) {
              continue;
            }
            members[name] = sanitizeViewerMember(name, val as Record<string, unknown>, {
              nodeId: localNodeId,
              hostLabel,
              fallbackUpdatedAt: membersFile.mtimeIso,
            });
          }
        }
      } catch {
        // Ignore malformed members.json in read-only viewer fallback
      }
    }

    if (title === safeId) {
      const planFile = readContainedFileUtf8(
        brainReal,
        swarmDirReal,
        'plan.json',
        MAX_SWARM_META_BYTES,
      );
      if (planFile) {
        try {
          const plan = JSON.parse(planFile.text) as { title?: unknown };
          if (typeof plan.title === 'string' && plan.title.trim()) {
            title = plan.title.trim().slice(0, 256);
          }
        } catch {
          // ignore
        }
      }
    }

    const boardFile = readContainedBoardTailUtf8(brainReal, swarmDirReal, MAX_SWARM_BOARD_BYTES);
    if (boardFile) {
      const lines = boardFile.text.split(/\r?\n/);
      const startIdx = boardFile.truncated && lines.length > 1 ? 1 : 0;
      for (let i = startIdx; i < lines.length; i += 1) {
        const trimmed = lines[i]!.trim();
        if (!trimmed) continue;
        try {
          const row = JSON.parse(trimmed) as Record<string, unknown>;
          const seq = row['seq'];
          const agent = row['agent'];
          const text = row['text'];
          if (
            typeof seq !== 'number' ||
            !Number.isInteger(seq) ||
            seq < 0 ||
            typeof agent !== 'string' ||
            agent.length === 0 ||
            typeof text !== 'string'
          ) {
            continue;
          }
          if (seq > head) head = seq;
          if (!rosterOnly && seq > since) {
            allMessages.push({
              seq,
              agent: agent.slice(0, 128),
              text,
              time: normalizeIsoTime(row['time'], nowIso),
              ...(typeof row['channel'] === 'string' && row['channel'].trim()
                ? { channel: row['channel'].trim().slice(0, 128) }
                : {}),
            });
          }
        } catch {
          // Skip malformed NDJSON lines safely
        }
      }
    }
  }

  allMessages.sort((a, b) => a.seq - b.seq);
  const doc: RemoteBoardViewerDoc = {
    version: 1,
    swarm_id: safeId,
    title: title.slice(0, 256),
    head,
    since,
    members,
    messages: rosterOnly ? [] : allMessages,
  };
  return RemoteBoardViewerDocSchema.parse(doc) as RemoteBoardViewerDoc;
}

async function tryConnectExistingLocalHub(
  configDir: string,
  timeoutMs = 1000,
): Promise<LocalIpcClient | null> {
  try {
    const store = new LocalHubStore(configDir);
    const desc = store.readEndpointDescriptor();
    if (!desc || !isProcessAlive(desc.pid)) return null;
    const reachable = await probeIpcEndpoint(desc.pipeOrSocket, Math.min(timeoutMs, 600));
    if (!reachable) return null;
    return await connectLocalIpcClient({
      endpointPath: desc.pipeOrSocket,
      bootToken: desc.bootToken,
      clientKind: 'human_cli',
      timeoutMs,
    });
  } catch {
    return null;
  }
}

async function fetchSwarmViewerDoc(opts: {
  readonly swarmId: string;
  readonly since: number;
  readonly rosterOnly: boolean;
  readonly db?: string | undefined;
  readonly client: LocalIpcClient | null;
  readonly configDir: string;
  readonly appDataDir?: string | undefined;
  readonly env: NodeJS.ProcessEnv;
}): Promise<RemoteBoardViewerDoc> {
  const safeId = validateSwarmId(opts.swarmId);
  if (opts.client) {
    try {
      const hubDoc = await opts.client.request<LocalHubIpcMessages['hub/watchSwarmBoard']['result']>(
        'hub/watchSwarmBoard',
        {
          swarmId: safeId,
          since: opts.since,
          rosterOnly: opts.rosterOnly,
          ...(opts.db ? { db: opts.db } : {}),
        },
        5000,
      );
      const parsed = RemoteBoardViewerDocSchema.safeParse(hubDoc);
      if (parsed.success) {
        return parsed.data as RemoteBoardViewerDoc;
      }
    } catch {
      // Fall through to hub/getSwarmWorkstreams + local read-only fallback
    }

    try {
      const wsRes = await opts.client.request<
        LocalHubIpcMessages['hub/getSwarmWorkstreams']['result']
      >('hub/getSwarmWorkstreams', { swarmId: safeId, includeDisposed: true }, 5000);
      const matched = wsRes.swarms.find((s) => s.swarmId === safeId);
      if (matched) {
        return readLocalSwarmBoardDoc({
          swarmId: safeId,
          since: opts.since,
          rosterOnly: opts.rosterOnly,
          db: opts.db,
          appDataDir: opts.appDataDir,
          configDir: opts.configDir,
          env: opts.env,
          workstream: matched,
        });
      }
    } catch {
      // Fall through to pure local read-only fallback
    }
  }

  return readLocalSwarmBoardDoc({
    swarmId: safeId,
    since: opts.since,
    rosterOnly: opts.rosterOnly,
    db: opts.db,
    appDataDir: opts.appDataDir,
    configDir: opts.configDir,
    env: opts.env,
  });
}

function formatSwarmViewerHuman(doc: RemoteBoardViewerDoc): string {
  const memberEntries = Object.entries(doc.members);
  const lines = [
    `Swarm: ${doc.title} (${doc.swarm_id})`,
    `Head: #${doc.head ?? 0}  Members: ${memberEntries.length}  Messages: ${doc.messages.length}`,
  ];
  if (memberEntries.length > 0) {
    lines.push('Members:');
    for (const [name, m] of memberEntries) {
      const owner = m.owner_label ? ` [${m.owner_label}]` : '';
      lines.push(`  - ${name} (${m.phase ?? 'unknown'})${owner}`);
    }
  }
  return lines.join('\n');
}

async function fetchHealthAlertsGracefully(
  client: LocalIpcClient,
  hostId?: string,
): Promise<AuthHealthWarning[] | undefined> {
  try {
    const res = await client.request<LocalHubIpcMessages['hub/getHealthAlerts']['result']>(
      'hub/getHealthAlerts',
      hostId ? { hostId } : {},
      5000,
    );
    return Array.isArray(res?.alerts) ? res.alerts : [];
  } catch {
    return undefined;
  }
}

function printHelp(): string {
  return [
    'Usage: antigravity-remote <command> [subcommand] [args] [--json]',
    '',
    'Commands:',
    '  login [--broker <url>] [--headless] [--no-browser]',
    '  logout',
    '  whoami [--json]',
    '  hub start|status|stop|config [--agent-control standard|updates|admin|unrestricted] [--broker <url>] [--broker-canary <url>] [--broker-stable <url>] [--json]',
    '  hosts list|probe|discover [--broker <url>]|drivers <hostId> [--refresh]|remove <hostId>|transport-order <hostId> <order|default>',
    '  hosts upgrade [--hosts <h1,h2|all>] [--canary <hostId>] [--source-host <path>] [--source-cli <path>] [--source-installer <path>] [--dry-run] [--skip-local] [--json]',
    '  swarm --json [--watch] [--roster-only] [--db <db>] <swarmId>',
    '  swarm post [--channel <ch>] [--mentions a,b] [--swarm <swarmId>] [--json] "<message>"',
    '  swarm read [--since <seq>] [--limit <n>] [--swarm <swarmId>] [--json]',
    '  pair <pairing-token> [--transport overlay-https|relay-wss-e2ee|https-mtls|ssh-stdio] [--ssh-alias <name>] [--fallback-ssh <alias>] [--remote-shell posix|win-cmd|win-pwsh] [--mode bridged|sandbox_auto|turbo] [--permanent] [--unlimited]',
    '  sessions list|inspect <hostId> <sessionId>|cancel <hostId> <sessionId>|dispose <hostId> <sessionId>',
    '  approvals list|watch',
    '  approve <approvalId> [--host <hostId>] [--session <sessionId>] [--option <optionId>]',
    '  deny <approvalId> [--host <hostId>] [--session <sessionId>] [--reason <text>]',
    '  lease mint <hostId> [--workspaces <w1,w2|*>] [--mode bridged|sandbox_auto|turbo] [--ttl 1y|<dur>] [--permanent] [--unlimited] [--confirm-turbo]',
    '  lease create --host <hostId> [--workspaces <w1,w2|*>] --mode bridged|sandbox_auto|turbo [--ttl 1y|<dur>] [--permanent] [--unlimited] [--confirm-turbo]',
    '  lease list [--host <hostId>] | lease revoke <leaseId>',
    '  doctor [core|relay|lan_mtls|ssh|overlay|all] [--json]',
    '  setup [core|relay|lan_mtls|ssh|overlay|all] [--dry-run] [--broker <url>] [--headscale <url>] [--https-port <port>] [--tls-mode mtls|pinned-pop|system-ca-pop] [--install-deps] [--admin-elevate] [--unrestricted-turbo] [--json]',
    '  update check [--force] [--json] | status [--json] | apply [--version <ver>] [--no-plugin] [--no-host] [--no-cli] [--fleet] [--json] | rollback [--version <ver>] [--json] | config [--repo <owner/repo>] [--channel stable|canary] [--interval-minutes <n>] [--auto-check true|false] [--auto-apply true|false] [--auto-rollout-fleet true|false] [--canary-host <id|clear>] [--json]',
    '  host init|enroll|promote-peer|revoke-peer|allow-identity|trust-peer|pair-token|serve|status|drivers',
  ].join('\n');
}

export interface RunCliOptions {
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly isTTY?: boolean | undefined;
  readonly configDir?: string | undefined;
  readonly agentControlPolicy?: AgentControlPolicy | undefined;
  readonly stdin?: NodeJS.ReadableStream | undefined;
  readonly streamStdout?: { write(chunk: string): unknown } | undefined;
  readonly appDataDir?: string | undefined;
  readonly swarmWatchIntervalMs?: number | undefined;
  readonly registerSignals?: boolean | undefined;
  readonly fleetUpgradeExecutors?: FleetUpgradeExecutors | undefined;
  readonly fleetUpgradeTargets?: readonly FleetUpgradeTarget[] | undefined;
}

export async function runCli(
  argv: readonly string[],
  opts: RunCliOptions = {},
): Promise<{ readonly exitCode: number; readonly stdout: string; readonly stderr: string }> {
  const env = opts.env ?? process.env;
  const isTTY = opts.isTTY ?? Boolean(process.stdin.isTTY);
  const { positionals, flags } = parseArgv(argv);
  const jsonOut = flags['json'] === true;
  const hasExplicitCliConfigDir =
    (typeof flags['config-dir'] === 'string' && flags['config-dir'].trim().length > 0) ||
    (typeof flags['config_dir'] === 'string' && flags['config_dir'].trim().length > 0);
  const configDir =
    !hasExplicitCliConfigDir && opts.configDir
      ? resolve(opts.configDir)
      : resolveCanonicalConfigDir({
          argv,
          env,
          acceptLegacyDataDirAsConfig: false,
        }).configDir;

  const cmd = positionals[0] ?? 'help';
  const sub = positionals[1] ?? '';

  const privOpts: AssertHumanCliPrivilegeOptions = {
    configDir,
    ...(opts.agentControlPolicy !== undefined ? { agentControlPolicy: opts.agentControlPolicy } : {}),
  };

  try {
    if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
      return { exitCode: 0, stdout: printHelp() + '\n', stderr: '' };
    }

    if (cmd === 'host') {
      // CRITICAL SECURITY FIX (Plan 4): enforce human CLI privilege BEFORE delegating to host-daemon!
      const hostSub = sub.trim().toLowerCase();
      const hostSubArg = (positionals[2] ?? '').trim().toLowerCase();
      let privilegeKey: string;
      if (
        hostSub === 'allow-identity' &&
        (hostSubArg === 'add' || hostSubArg === 'remove' || hostSubArg === 'list')
      ) {
        privilegeKey = `host allow-identity ${hostSubArg}`;
      } else if (hostSub === 'init') {
        const initDangerFlags: string[] = [];
        if (flags['unrestricted-turbo'] === true) initDangerFlags.push('--unrestricted-turbo');
        if (flags['force'] === true) initDangerFlags.push('--force');
        privilegeKey =
          initDangerFlags.length > 0 ? `host init ${initDangerFlags.join(' ')}` : 'host init';
      } else {
        privilegeKey = hostSub ? `host ${hostSub}` : 'host';
      }
      assertHumanCliPrivilege(privilegeKey, env, isTTY, privOpts);

      const hostScript = resolveHostDaemonScript();
      if (!hostScript) {
        return {
          exitCode: 1,
          stdout: '',
          stderr:
            'Host daemon script not found (antigravity-remote-host.mjs). Run `npm run build` first.\n',
        };
      }
      const forwardedArgs = buildHostDaemonForwardArgs(argv);
      const res = spawnSync(process.execPath, [hostScript, ...forwardedArgs], {
        stdio: 'inherit',
        windowsHide: false,
        env,
      });
      return { exitCode: res.status ?? 1, stdout: '', stderr: '' };
    }

    if (cmd === 'hub') {
      const store = new LocalHubStore(configDir);
      if (sub === 'status') {
        const desc = store.readEndpointDescriptor();
        const alive = desc ? isProcessAlive(desc.pid) && (await probeIpcEndpoint(desc.pipeOrSocket, 800)) : false;
        const out = { running: alive, descriptor: alive ? redactEndpointDescriptor(desc) : null };
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(out, null, 2) : alive ? `Local Hub running (pid=${desc!.pid}, endpoint=${desc!.pipeOrSocket})` : 'Local Hub stopped.') + '\n',
          stderr: '',
        };
      }
      if (sub === 'start') {
        const desc = await ensureLocalHubRunning({ configDir });
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(redactEndpointDescriptor(desc), null, 2) : `Local Hub started (pid=${desc.pid}, endpoint=${desc.pipeOrSocket})`) + '\n',
          stderr: '',
        };
      }
      if (sub === 'stop') {
        assertHumanCliPrivilege('hub stop', env, isTTY, privOpts);
        const desc = store.readEndpointDescriptor();
        if (!desc || !isProcessAlive(desc.pid)) {
          return { exitCode: 0, stdout: 'Local Hub is not running.\n', stderr: '' };
        }
        process.kill(desc.pid, 'SIGTERM');
        return { exitCode: 0, stdout: `Sent SIGTERM to Local Hub (pid=${desc.pid}).\n`, stderr: '' };
      }
      if (sub === 'config') {
        const rawAgentCtrl = typeof flags['agent-control'] === 'string' ? flags['agent-control'].trim() : undefined;
        const rawBroker = typeof flags['broker'] === 'string' ? flags['broker'].trim() : undefined;
        const rawBrokerCanary =
          typeof flags['broker-canary'] === 'string' ? flags['broker-canary'].trim() : undefined;
        const rawBrokerStable =
          typeof flags['broker-stable'] === 'string' ? flags['broker-stable'].trim() : undefined;
        const hasMutation = Boolean(rawAgentCtrl || rawBroker || rawBrokerCanary || rawBrokerStable);
        if (hasMutation) {
          // Raising agentControlPolicy itself requires interactive TTY or already being unrestricted
          assertHumanCliPrivilege(
            rawAgentCtrl ? 'setup' : 'hub config',
            env,
            isTTY,
            privOpts,
          );
          const current = store.loadHubConfig();
          const patch: HubConfigPatch = {
            ...(rawAgentCtrl ? { agentControlPolicy: AgentControlPolicySchema.parse(rawAgentCtrl) } : {}),
            ...(rawBroker ? { defaultBrokerUrl: rawBroker } : {}),
            ...(rawBrokerCanary || rawBrokerStable
              ? {
                  brokerUrlsByChannel: {
                    ...(current.brokerUrlsByChannel ?? {}),
                    ...(rawBrokerCanary ? { canary: rawBrokerCanary } : {}),
                    ...(rawBrokerStable ? { stable: rawBrokerStable } : {}),
                  },
                }
              : {}),
          };
          const updated = store.updateHubConfig(patch);
          return {
            exitCode: 0,
            stdout:
              (jsonOut
                ? JSON.stringify(updated, null, 2)
                : `Updated Hub config (${updated.updatedFields.join(', ') || 'no changes'}): agentControlPolicy=${updated.config.agentControlPolicy ?? 'standard'}`) +
              '\n',
            stderr: '',
          };
        }
        const cfg = store.loadHubConfig();
        return {
          exitCode: 0,
          stdout:
            (jsonOut
              ? JSON.stringify({ config: cfg, configPath: store.hubConfigPath }, null, 2)
              : `Hub Config (${store.hubConfigPath})\n  agentControlPolicy: ${cfg.agentControlPolicy ?? 'standard'}\n  defaultBrokerUrl:   ${cfg.defaultBrokerUrl ?? '(unset)'}\n  canaryBrokerUrl:    ${cfg.brokerUrlsByChannel?.canary ?? '(inherit default)'}\n  stableBrokerUrl:    ${cfg.brokerUrlsByChannel?.stable ?? '(inherit default)'}`) +
            '\n',
          stderr: '',
        };
      }
      return { exitCode: 1, stdout: '', stderr: `Unknown hub subcommand: ${sub}\n` };
    }

    // Check privileged human-only CLI guards BEFORE connecting to Local Hub!
    if (cmd === 'approve') {
      assertHumanCliPrivilege('approve', env, isTTY, privOpts);
    } else if (cmd === 'deny') {
      assertHumanCliPrivilege('deny', env, isTTY, privOpts);
    } else if (cmd === 'pair') {
      assertHumanCliPrivilege('pair', env, isTTY, privOpts);
    } else if (cmd === 'login') {
      assertHumanCliPrivilege('login', env, isTTY, privOpts);
    } else if (cmd === 'logout') {
      assertHumanCliPrivilege('logout', env, isTTY, privOpts);
    } else if (cmd === 'hosts' && sub === 'remove') {
      assertHumanCliPrivilege('hosts remove', env, isTTY, privOpts);
    } else if (cmd === 'hosts' && sub === 'transport-order') {
      assertHumanCliPrivilege('hosts transport-order', env, isTTY, privOpts);
    } else if (cmd === 'hosts' && sub === 'upgrade') {
      assertHumanCliPrivilege('hosts upgrade', env, isTTY, privOpts);
    } else if (cmd === 'lease' && sub === 'mint') {
      assertHumanCliPrivilege('lease mint', env, isTTY, privOpts);
    } else if (cmd === 'lease' && sub === 'create') {
      const modeTag = flags['mode'] === 'turbo' ? ' --mode turbo' : '';
      assertHumanCliPrivilege(`lease create${modeTag}`, env, isTTY, privOpts);
    } else if (cmd === 'lease' && sub === 'revoke') {
      assertHumanCliPrivilege('lease revoke', env, isTTY, privOpts);
    } else if (cmd === 'setup' && flags['dry-run'] !== true) {
      assertHumanCliPrivilege('setup', env, isTTY, privOpts);
    } else if (cmd === 'update' && (sub === 'apply' || sub === 'rollback')) {
      assertHumanCliPrivilege(`update ${sub}`, env, isTTY, privOpts);
    } else if (cmd === 'update' && sub === 'config') {
      const hasConfigMutation =
        flags['repo'] !== undefined ||
        flags['channel'] !== undefined ||
        flags['auto-check'] !== undefined ||
        flags['auto-apply'] !== undefined ||
        flags['interval-hours'] !== undefined ||
        flags['interval-minutes'] !== undefined ||
        flags['auto-rollout-fleet'] !== undefined ||
        flags['canary-host'] !== undefined ||
        flags['update-plugin'] !== undefined ||
        flags['update-host'] !== undefined ||
        flags['update-cli'] !== undefined ||
        flags['github-token'] !== undefined;
      if (hasConfigMutation) {
        assertHumanCliPrivilege('update config', env, isTTY, privOpts);
      }
    }

    // Read-only `doctor` diagnostics (works even before Local Hub is running)
    if (cmd === 'doctor') {
      const rawModes = positionals.slice(1);
      const parsedModes: SetupMode[] =
        rawModes.length > 0
          ? rawModes.map((m) => SetupModeSchema.parse(m))
          : ['all'];
      const store = new LocalHubStore(configDir);
      const identity = store.loadOrCreateIdentity();
      const engine = new SetupEngine({ store, identity });
      const snap = await engine.getSetupStatus({ modes: parsedModes });
      return {
        exitCode: snap.overallStatus === 'error' ? 1 : 0,
        stdout: (jsonOut ? JSON.stringify(snap, null, 2) : formatSetupStatusReport(snap)) + '\n',
        stderr: '',
      };
    }

    // Machine-local `setup` auto-configuration (`--dry-run` is read-only; apply is human-privileged)
    if (cmd === 'setup') {
      const rawModes = positionals.slice(1);
      const parsedModes: SetupMode[] =
        rawModes.length > 0
          ? rawModes.map((m) => SetupModeSchema.parse(m))
          : ['all'];
      const httpsPortRaw =
        typeof flags['https-port'] === 'string' ? Number.parseInt(flags['https-port'], 10) : undefined;
      const sshPortRaw =
        typeof flags['ssh-port'] === 'string' ? Number.parseInt(flags['ssh-port'], 10) : undefined;
      const tlsMode =
        typeof flags['tls-mode'] === 'string'
          ? (HttpsTlsModeSchema.parse(flags['tls-mode']) as HttpsTlsMode)
          : undefined;
      const sanDnsNames =
        typeof flags['san-dns'] === 'string'
          ? flags['san-dns'].split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
      const sanIpAddresses =
        typeof flags['san-ip'] === 'string'
          ? flags['san-ip'].split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;

      const planOpts: SetupPlanOptions = {
        ...(typeof flags['broker'] === 'string' && flags['broker'].trim()
          ? { brokerUrl: flags['broker'].trim() }
          : {}),
        ...(typeof flags['headscale'] === 'string' && flags['headscale'].trim()
          ? { headscaleUrl: flags['headscale'].trim() }
          : {}),
        ...(httpsPortRaw !== undefined && Number.isInteger(httpsPortRaw)
          ? { httpsPort: httpsPortRaw }
          : {}),
        ...(sshPortRaw !== undefined && Number.isInteger(sshPortRaw)
          ? { sshPort: sshPortRaw }
          : {}),
        ...(tlsMode !== undefined ? { tlsMode } : {}),
        ...(sanDnsNames !== undefined ? { sanDnsNames } : {}),
        ...(sanIpAddresses !== undefined ? { sanIpAddresses } : {}),
        ...(flags['install-deps'] === true ? { installDeps: true } : {}),
        ...(flags['unrestricted-turbo'] === true ? { unrestrictedTurbo: true } : {}),
        ...(flags['confirm-turbo'] === true ? { confirmTurbo: true } : {}),
      };

      const store = new LocalHubStore(configDir);
      const identity = store.loadOrCreateIdentity();
      const engine = new SetupEngine({ store, identity });
      const plan = await engine.planSetup({ modes: parsedModes, options: planOpts });

      if (flags['dry-run'] === true) {
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(plan, null, 2) : formatSetupPlanReport(plan)) + '\n',
          stderr: '',
        };
      }

      const job = await engine.applySetup({
        planHash: plan.planHash,
        includeAdminElevation: flags['admin-elevate'] === true,
        ...(flags['confirm-turbo'] === true ? { confirmTurbo: true } : {}),
      });
      return {
        exitCode: job.status === 'failed' ? 1 : 0,
        stdout: (jsonOut ? JSON.stringify(job, null, 2) : formatSetupJobReport(job)) + '\n',
        stderr: '',
      };
    }

    // Plugin & bundle GitHub Releases `update` management
    if (cmd === 'update') {
      const store = new LocalHubStore(configDir);
      const updater = new UpdateEngine({
        store,
        currentVersion: DEFAULT_LOCAL_HUB_VERSION,
        env,
      });
      const updateSub = sub || 'status';

      if (updateSub === 'status') {
        const snap = updater.getUpdateStatus();
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(snap, null, 2) : formatUpdateStatusReport(snap)) + '\n',
          stderr: '',
        };
      }

      if (updateSub === 'check') {
        const snap = await updater.checkUpdates({ force: flags['force'] === true });
        return {
          exitCode: snap.state === 'error' ? 1 : 0,
          stdout: (jsonOut ? JSON.stringify(snap, null, 2) : formatUpdateStatusReport(snap)) + '\n',
          stderr: '',
        };
      }

      if (updateSub === 'apply') {
        const res = await updater.applyUpdate({
          ...(typeof flags['version'] === 'string' && flags['version'].trim()
            ? { version: flags['version'].trim() }
            : {}),
          ...(flags['no-plugin'] === true ? { updatePlugin: false } : {}),
          ...(flags['no-host'] === true ? { updateHostDaemon: false } : {}),
          ...(flags['no-cli'] === true ? { updateCli: false } : {}),
          ...(flags['fleet'] === true ? { triggerFleetUpgrade: true } : {}),
        });
        return {
          exitCode: res.ok ? 0 : 1,
          stdout: (jsonOut ? JSON.stringify(res, null, 2) : res.message) + '\n',
          stderr: '',
        };
      }

      if (updateSub === 'rollback') {
        const res = await updater.rollbackUpdate({
          ...(typeof flags['version'] === 'string' && flags['version'].trim()
            ? { version: flags['version'].trim() }
            : {}),
        });
        return {
          exitCode: res.ok ? 0 : 1,
          stdout: (jsonOut ? JSON.stringify(res, null, 2) : res.message) + '\n',
          stderr: '',
        };
      }

      if (updateSub === 'config') {
        const parseBoolFlag = (v: string | boolean | undefined): boolean | undefined => {
          if (typeof v === 'boolean') return v;
          if (typeof v !== 'string') return undefined;
          const lower = v.trim().toLowerCase();
          if (lower === 'true' || lower === '1' || lower === 'yes') return true;
          if (lower === 'false' || lower === '0' || lower === 'no') return false;
          throw new Error(`Invalid boolean flag value: "${v}" (expected true or false).`);
        };
        const patch: UpdateConfigPatch = {
          ...(typeof flags['repo'] === 'string' && flags['repo'].trim()
            ? { repo: flags['repo'].trim() }
            : {}),
          ...(typeof flags['channel'] === 'string'
            ? { channel: UpdateChannelSchema.parse(flags['channel']) }
            : {}),
          ...(flags['auto-check'] !== undefined
            ? { autoCheck: parseBoolFlag(flags['auto-check']) }
            : {}),
          ...(flags['auto-apply'] !== undefined
            ? { autoApply: parseBoolFlag(flags['auto-apply']) }
            : {}),
          ...(flags['interval-hours'] !== undefined
            ? {
                checkIntervalHours: (() => {
                  if (
                    typeof flags['interval-hours'] !== 'string' ||
                    !/^\d+$/.test(flags['interval-hours'].trim())
                  ) {
                    throw new Error(
                      `Invalid --interval-hours value: "${String(flags['interval-hours'])}". Expected an integer between 1 and 168.`,
                    );
                  }
                  const parsedHours = Number.parseInt(flags['interval-hours'].trim(), 10);
                  if (!Number.isInteger(parsedHours) || parsedHours < 1 || parsedHours > 168) {
                    throw new Error(
                      `Invalid --interval-hours value: ${parsedHours}. Expected an integer between 1 and 168.`,
                    );
                  }
                  return parsedHours;
                })(),
              }
            : {}),
          ...(flags['interval-minutes'] !== undefined
            ? {
                checkIntervalMinutes: (() => {
                  if (
                    typeof flags['interval-minutes'] !== 'string' ||
                    !/^\d+$/.test(flags['interval-minutes'].trim())
                  ) {
                    throw new Error(
                      `Invalid --interval-minutes value: "${String(flags['interval-minutes'])}". Expected an integer between 5 and 10080.`,
                    );
                  }
                  const parsedMinutes = Number.parseInt(flags['interval-minutes'].trim(), 10);
                  if (!Number.isInteger(parsedMinutes) || parsedMinutes < 5 || parsedMinutes > 10_080) {
                    throw new Error(
                      `Invalid --interval-minutes value: ${parsedMinutes}. Expected an integer between 5 and 10080.`,
                    );
                  }
                  return parsedMinutes;
                })(),
              }
            : {}),
          ...(flags['auto-rollout-fleet'] !== undefined
            ? { autoRolloutFleet: parseBoolFlag(flags['auto-rollout-fleet']) }
            : {}),
          ...(typeof flags['canary-host'] === 'string'
            ? {
                canaryHostId:
                  flags['canary-host'].trim().toLowerCase() === 'clear'
                    ? null
                    : flags['canary-host'].trim(),
              }
            : {}),
          ...(flags['update-plugin'] !== undefined
            ? { updatePlugin: parseBoolFlag(flags['update-plugin']) }
            : {}),
          ...(flags['update-host'] !== undefined
            ? { updateHostDaemon: parseBoolFlag(flags['update-host']) }
            : {}),
          ...(flags['update-cli'] !== undefined
            ? { updateCli: parseBoolFlag(flags['update-cli']) }
            : {}),
          ...(typeof flags['github-token'] === 'string'
            ? {
                githubToken:
                  flags['github-token'].trim().toLowerCase() === 'clear'
                    ? null
                    : flags['github-token'].trim(),
              }
            : {}),
        };
        const snap =
          Object.keys(patch).length > 0 ? updater.setConfig(patch) : updater.getUpdateStatus();
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(snap, null, 2) : formatUpdateStatusReport(snap)) + '\n',
          stderr: '',
        };
      }

      return {
        exitCode: 1,
        stdout: '',
        stderr: `Unknown update subcommand: ${updateSub}. Expected check|status|apply|rollback|config.\n`,
      };
    }

    // Stage 2: Distributed E2EE Swarm Board worker/operator CLI (`swarm post` / `swarm read`)
    if (cmd === 'swarm' && (sub === 'post' || sub === 'read')) {
      const pipePath = env[SWARM_BOARD_PIPE_ENV_VAR]?.trim();
      const pipeToken = env[SWARM_BOARD_TOKEN_ENV_VAR]?.trim();
      const swarmFlag =
        typeof flags['swarm'] === 'string' && flags['swarm'].trim()
          ? validateSwarmId(flags['swarm'])
          : undefined;

      if (sub === 'post') {
        const text = positionals.slice(2).join(' ').trim();
        if (!text) {
          throw new Error(
            'Usage: antigravity-remote swarm post [--channel <ch>] [--mentions a,b] [--swarm <swarmId>] [--json] "<message>"',
          );
        }
        const channel =
          typeof flags['channel'] === 'string' && flags['channel'].trim()
            ? flags['channel'].trim().toLowerCase()
            : 'main';
        const mentions =
          typeof flags['mentions'] === 'string' && flags['mentions'].trim()
            ? flags['mentions']
                .split(',')
                .map((m) => m.trim())
                .filter(Boolean)
            : undefined;

        if (pipePath && pipeToken) {
          const workerIpc = await connectLocalIpcClient({
            endpointPath: pipePath,
            bootToken: pipeToken,
            clientKind: 'human_cli',
            timeoutMs: 10_000,
          });
          try {
            const res = await workerIpc.request<Record<string, unknown>>('swarm/post', {
              text,
              channel,
              ...(mentions !== undefined ? { mentions } : {}),
            });
            return {
              exitCode: 0,
              stdout:
                (jsonOut
                  ? JSON.stringify(res, null, 2)
                  : `Posted to swarm ${String(res['swarmId'] ?? '')} #${String(res['seq'] ?? '')} (${channel})`) +
                '\n',
              stderr: '',
            };
          } finally {
            workerIpc.close();
          }
        }

        if (!swarmFlag) {
          throw new Error(
            `Not inside a swarm-bound remote session (${SWARM_BOARD_PIPE_ENV_VAR} unset); pass --swarm <swarmId> to post via Local Hub.`,
          );
        }
        const hub = await connectToLocalHub('human_cli', { configDir });
        try {
          const res = await hub.request<LocalHubIpcMessages['hub/sendMessage']['result']>(
            'hub/sendMessage',
            {
              requestId: `cli-swarm-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
              message: text,
              swarmBoard: {
                swarmId: swarmFlag,
                channel,
                ...(mentions !== undefined ? { mentions } : {}),
              },
            },
          );
          return {
            exitCode: 0,
            stdout:
              (jsonOut
                ? JSON.stringify(res, null, 2)
                : `Posted to swarm ${swarmFlag} #${res.boardSeq ?? 0} (${res.backend ?? 'hub'})`) +
              '\n',
            stderr: '',
          };
        } finally {
          hub.close();
        }
      }

      // sub === 'read'
      const sinceRaw =
        typeof flags['since'] === 'string' ? Number.parseInt(flags['since'].trim(), 10) : 0;
      const since = Number.isFinite(sinceRaw) && sinceRaw > 0 ? sinceRaw : 0;
      const limitRaw =
        typeof flags['limit'] === 'string' ? Number.parseInt(flags['limit'].trim(), 10) : 100;
      const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(200, limitRaw) : 100;

      if (pipePath && pipeToken) {
        const workerIpc = await connectLocalIpcClient({
          endpointPath: pipePath,
          bootToken: pipeToken,
          clientKind: 'human_cli',
          timeoutMs: 10_000,
        });
        try {
          const res = await workerIpc.request<{
            swarmId: string;
            backend: string;
            headSeq: number;
            posts: Array<{
              seq: number;
              senderWorker: string;
              senderHostId: string;
              channel: string;
              text: string;
              time: string;
            }>;
          }>('swarm/read', { since, limit });
          const humanLines = [
            `Swarm ${res.swarmId} (${res.backend} E2EE, head=#${res.headSeq}, posts=${res.posts.length}):`,
            ...res.posts.map(
              (p) => `  #${p.seq} [${p.channel}] @${p.senderWorker}@${p.senderHostId.slice(0, 8)}: ${p.text}`,
            ),
          ];
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(res, null, 2) : humanLines.join('\n')) + '\n',
            stderr: '',
          };
        } finally {
          workerIpc.close();
        }
      }

      const targetSwarmId =
        swarmFlag ?? (positionals[2] ? validateSwarmId(positionals[2]) : undefined);
      if (!targetSwarmId) {
        throw new Error(
          `Not inside a swarm-bound remote session (${SWARM_BOARD_PIPE_ENV_VAR} unset); pass --swarm <swarmId>.`,
        );
      }
      const hub = await connectToLocalHub('human_cli', { configDir });
      try {
        const doc = await hub.request<RemoteBoardViewerDoc>('hub/watchSwarmBoard', {
          swarmId: targetSwarmId,
          since,
          rosterOnly: false,
        });
        const humanLines = [
          `Swarm ${doc.swarm_id} (head=#${doc.head ?? 0}, messages=${doc.messages.length}):`,
          ...doc.messages.slice(0, limit).map(
            (m) => `  #${m.seq} [${m.channel ?? 'main'}] @${m.agent}: ${m.text}`,
          ),
        ];
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(doc, null, 2) : humanLines.join('\n')) + '\n',
          stderr: '',
        };
      } finally {
        hub.close();
      }
    }

    if (cmd === 'swarm' && sub === 'list') {
      await ensureLocalHubRunning({ configDir });
      const hub = await connectToLocalHub('human_cli', { configDir });
      try {
        const refresh = flags['refresh'] === true;
        const res = await hub.request<LocalHubIpcMessages['hub/discoverSwarms']['result']>(
          'hub/discoverSwarms',
          { refresh },
          30_000,
        );
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(res, null, 2) : formatSwarmsTable(res.swarms)) + '\n',
          stderr: '',
        };
      } finally {
        hub.close();
      }
    }

    // Read-only `swarm` viewer command (works via Local Hub IPC OR read-only local swarm dir fallback)
    if (cmd === 'swarm') {
      const swarmIds = positionals.slice(1).map((id) => validateSwarmId(id));
      if (swarmIds.length === 0) {
        throw new Error(
          'Usage: antigravity-remote swarm --json [--watch] [--roster-only] [--db <db>] <swarmId>',
        );
      }
      const watch = flags['watch'] === true;
      const rosterOnly = flags['roster-only'] === true;
      const db = typeof flags['db'] === 'string' && flags['db'].trim() ? flags['db'].trim() : undefined;
      const hubClient = await tryConnectExistingLocalHub(configDir);

      let bufferedStdout = '';
      const emitLine = (line: string) => {
        const payload = `${line}\n`;
        if (opts.streamStdout) {
          opts.streamStdout.write(payload);
        } else {
          bufferedStdout += payload;
        }
      };

      try {
        if (rosterOnly || !watch) {
          for (const swarmId of swarmIds) {
            const doc = await fetchSwarmViewerDoc({
              swarmId,
              since: 0,
              rosterOnly,
              db,
              client: hubClient,
              configDir,
              appDataDir: opts.appDataDir,
              env,
            });
            emitLine(jsonOut ? JSON.stringify(doc) : formatSwarmViewerHuman(doc));
          }
          return { exitCode: 0, stdout: bufferedStdout, stderr: '' };
        }

        // `--watch` mode: emit initial snapshot, then emit deltas until stdin hits EOF or SIGINT/SIGTERM
        const primarySwarmId = swarmIds[0]!;
        const initialDoc = await fetchSwarmViewerDoc({
          swarmId: primarySwarmId,
          since: 0,
          rosterOnly: false,
          db,
          client: hubClient,
          configDir,
          appDataDir: opts.appDataDir,
          env,
        });
        emitLine(jsonOut ? JSON.stringify(initialDoc) : formatSwarmViewerHuman(initialDoc));

        let lastHead = Math.max(
          initialDoc.head ?? 0,
          ...initialDoc.messages.map((m) => m.seq),
        );
        let lastMetaFingerprint = canonicalJson({
          title: initialDoc.title,
          members: initialDoc.members,
          channels: initialDoc.channels ?? [],
        });

        const stdinStream: NodeJS.ReadableStream = opts.stdin ?? process.stdin;
        const alreadyEnded =
          (stdinStream as NodeJS.ReadableStream & { readableEnded?: boolean; destroyed?: boolean })
            .readableEnded === true ||
          (stdinStream as NodeJS.ReadableStream & { destroyed?: boolean }).destroyed === true;

        if (!alreadyEnded) {
          const pollMs = Math.max(15, opts.swarmWatchIntervalMs ?? 500);
          await new Promise<void>((resolveWatch) => {
            let done = false;
            let polling = false;
            let timer: NodeJS.Timeout | null = null;

            const onData = () => {
              // Drain stdin so Node detects EOF cleanly on pipes
            };
            const finish = () => {
              if (done) return;
              done = true;
              if (timer) {
                clearTimeout(timer);
                timer = null;
              }
              stdinStream.removeListener('end', finish);
              stdinStream.removeListener('close', finish);
              stdinStream.removeListener('error', finish);
              stdinStream.removeListener('data', onData);
              if (opts.registerSignals) {
                process.removeListener('SIGINT', finish);
                process.removeListener('SIGTERM', finish);
              }
              resolveWatch();
            };

            const scheduleNext = () => {
              if (done) return;
              timer = setTimeout(() => {
                void tick();
              }, pollMs);
            };

            const tick = async () => {
              if (done || polling) return;
              polling = true;
              try {
                const nextDoc = await fetchSwarmViewerDoc({
                  swarmId: primarySwarmId,
                  since: lastHead,
                  rosterOnly: false,
                  db,
                  client: hubClient,
                  configDir,
                  appDataDir: opts.appDataDir,
                  env,
                });
                if (done) return;
                const newMessages = nextDoc.messages.filter((m) => m.seq > lastHead);
                const nextHead = Math.max(
                  lastHead,
                  nextDoc.head ?? 0,
                  ...newMessages.map((m) => m.seq),
                );
                const nextFingerprint = canonicalJson({
                  title: nextDoc.title,
                  members: nextDoc.members,
                  channels: nextDoc.channels ?? [],
                });

                if (
                  newMessages.length > 0 ||
                  nextHead > lastHead ||
                  nextFingerprint !== lastMetaFingerprint
                ) {
                  const deltaDoc: RemoteBoardViewerDoc = {
                    ...nextDoc,
                    head: nextHead,
                    since: lastHead,
                    messages: newMessages,
                  };
                  emitLine(jsonOut ? JSON.stringify(deltaDoc) : formatSwarmViewerHuman(deltaDoc));
                  lastHead = nextHead;
                  lastMetaFingerprint = nextFingerprint;
                }
              } catch {
                // Keep watching across transient read errors until EOF/signal
              } finally {
                polling = false;
                scheduleNext();
              }
            };

            stdinStream.on('data', onData);
            stdinStream.once('end', finish);
            stdinStream.once('close', finish);
            stdinStream.once('error', finish);
            if (opts.registerSignals) {
              process.once('SIGINT', finish);
              process.once('SIGTERM', finish);
            }
            if (typeof stdinStream.resume === 'function') {
              stdinStream.resume();
            }
            scheduleNext();
          });
        }

        return { exitCode: 0, stdout: bufferedStdout, stderr: '' };
      } finally {
        if (hubClient) hubClient.close();
      }
    }

    // Human-only rolling fleet upgrade (`antigravity-remote hosts upgrade`)
    if (cmd === 'hosts' && sub === 'upgrade') {
      const dryRun = flags['dry-run'] === true;
      const skipLocal = flags['skip-local'] === true;
      const hostsFilter =
        typeof flags['hosts'] === 'string' && flags['hosts'].trim()
          ? flags['hosts'].trim()
          : undefined;
      const canaryHost =
        typeof flags['canary'] === 'string' && flags['canary'].trim()
          ? flags['canary'].trim()
          : undefined;
      const sourceHostPath =
        (typeof flags['source-host'] === 'string' && flags['source-host'].trim()
          ? flags['source-host'].trim()
          : undefined) ?? resolveDefaultUpgradeBundlePath('antigravity-remote-host.mjs');
      if (!sourceHostPath) {
        throw new Error(
          'Host daemon bundle not found. Pass --source-host <path> or run `npm run build` first.',
        );
      }
      const sourceCliPath =
        (typeof flags['source-cli'] === 'string' && flags['source-cli'].trim()
          ? flags['source-cli'].trim()
          : undefined) ?? resolveDefaultUpgradeBundlePath('antigravity-remote-cli.mjs');
      const sourceInstallerPath =
        (typeof flags['source-installer'] === 'string' && flags['source-installer'].trim()
          ? flags['source-installer'].trim()
          : undefined) ?? resolveDefaultInstallerDir();

      const hubClient = opts.fleetUpgradeTargets
        ? null
        : await tryConnectExistingLocalHub(configDir);

      try {
        let targets: readonly FleetUpgradeTarget[];
        if (opts.fleetUpgradeTargets) {
          targets = opts.fleetUpgradeTargets;
        } else {
          const store = new LocalHubStore(configDir);
          const knownHosts = store.loadKnownHosts();
          let liveHosts: HostCard[] = [];
          if (hubClient) {
            try {
              const res = await hubClient.request<LocalHubIpcMessages['hub/listHosts']['result']>(
                'hub/listHosts',
                { includeOffline: true },
                10_000,
              );
              liveHosts = res.hosts;
            } catch {
              // Proceed with known-hosts metadata if Hub probe fails
            }
          }
          const localIdentity = store.loadOrCreateIdentity();
          const localPlatform: HostPlatform =
            process.platform === 'win32' || process.platform === 'darwin'
              ? process.platform
              : 'linux';
          targets = buildFleetUpgradeTargetsFromHosts({
            knownHosts,
            liveHosts,
            localHost: {
              hostId: localIdentity.hostId,
              displayName: hostname() || 'local',
              platform: localPlatform,
              dataDir: configDir,
            },
          });
        }

        const defaultProbeHostHealth = async (req: {
          readonly target: FleetUpgradeTarget;
        }): Promise<HostHealthProbeResult> => {
          if (req.target.isLocal) {
            const hostBin =
              req.target.platform === 'win32'
                ? join(req.target.dataDir ?? configDir, 'bin', 'antigravity-remote-host.mjs')
                : join(req.target.dataDir ?? configDir, 'antigravity-remote-host.mjs');
            const scriptToProbe = existsSync(hostBin) ? hostBin : resolveHostDaemonScript();
            if (!scriptToProbe) {
              return { healthy: false, reachable: false, error: 'Local host daemon script not found for probe.' };
            }
            const res = spawnSync(
              process.execPath,
              [scriptToProbe, 'status', '--data-dir', req.target.dataDir ?? configDir, '--json'],
              { encoding: 'utf8', windowsHide: true, timeout: 10_000 },
            );
            if (res.status !== 0) {
              return {
                healthy: false,
                reachable: false,
                error: `Local host status probe failed (exit=${res.status}): ${(res.stderr || res.stdout || '').trim()}`,
              };
            }
            try {
              const parsed = JSON.parse(res.stdout || '{}') as {
                daemonVersion?: string;
                version?: string;
              };
              return {
                healthy: true,
                reachable: true,
                ...(parsed.daemonVersion || parsed.version
                  ? { daemonVersion: parsed.daemonVersion ?? parsed.version }
                  : {}),
              };
            } catch {
              return { healthy: true, reachable: true };
            }
          }

          // Remote host probe via Local Hub `hub/listHosts({ includeOffline: false })`
          const activeHub = hubClient ?? (await tryConnectExistingLocalHub(configDir, 3000));
          const shouldCloseActiveHub = activeHub !== null && activeHub !== hubClient;
          try {
            if (!activeHub) {
              return {
                healthy: false,
                reachable: false,
                error: 'Local Hub unreachable for post-upgrade remote host/card health probe.',
              };
            }
            const listRes = await activeHub.request<LocalHubIpcMessages['hub/listHosts']['result']>(
              'hub/listHosts',
              { includeOffline: false },
              15_000,
            );
            const matched = listRes.hosts.find((h) => h.hostId === req.target.hostId);
            if (!matched) {
              return {
                healthy: false,
                reachable: false,
                error: `Host ${req.target.displayName} (${req.target.hostId}) did not return an online host/card after upgrade.`,
              };
            }
            const activeTr = listRes.transportStatus?.[req.target.hostId]?.activeKind;
            return {
              healthy: true,
              reachable: true,
              daemonVersion: matched.daemonVersion,
              ...(activeTr ? { activeTransport: activeTr } : {}),
            };
          } finally {
            if (shouldCloseActiveHub && activeHub) activeHub.close();
          }
        };

        const executors: FleetUpgradeExecutors = {
          probeHostHealth: defaultProbeHostHealth,
          ...opts.fleetUpgradeExecutors,
        };

        const report = await runFleetUpgrade({
          targets,
          hostsFilter,
          canaryHost,
          sourceHostPath,
          ...(sourceCliPath ? { sourceCliPath } : {}),
          ...(sourceInstallerPath ? { sourceInstallerPath } : {}),
          dryRun,
          skipLocal,
          executors,
        });

        return {
          exitCode: report.ok ? 0 : 1,
          stdout:
            (jsonOut ? JSON.stringify(report, null, 2) : formatFleetUpgradeReport(report)) + '\n',
          stderr: '',
        };
      } finally {
        if (hubClient) hubClient.close();
      }
    }

    const client = await connectToLocalHub('human_cli', { configDir });
    try {
      if (cmd === 'whoami') {
        const res = await client.request<LocalHubIpcMessages['hub/getAuthStatus']['result']>(
          'hub/getAuthStatus',
          { refreshOverlay: true },
        );
        const healthAlerts = await fetchHealthAlertsGracefully(client);
        const jsonPayload =
          healthAlerts !== undefined ? { ...res, healthAlerts } : res;
        return {
          exitCode: 0,
          stdout:
            (jsonOut
              ? JSON.stringify(jsonPayload, null, 2)
              : formatWhoami(res, healthAlerts)) + '\n',
          stderr: '',
        };
      }

      if (cmd === 'logout') {
        const res = await client.request<LocalHubIpcMessages['hub/logout']['result']>(
          'hub/logout',
          {},
        );
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(res, null, 2) : 'Signed out of AntiGravity Remote broker.') + '\n',
          stderr: '',
        };
      }

      if (cmd === 'login') {
        const brokerUrl =
          typeof flags['broker'] === 'string' && flags['broker'].trim()
            ? flags['broker'].trim()
            : undefined;
        const headless =
          flags['headless'] === true ||
          flags['no-browser'] === true ||
          isHeadlessEnvironment(env);

        let loopback: { readonly redirectUri: string; readonly close: () => Promise<void> } | null =
          null;
        try {
          if (!headless) {
            loopback = await startLoopbackCallbackServer();
          }
          const startRes = await client.request<LocalHubIpcMessages['hub/login']['result']>(
            'hub/login',
            {
              action: 'start_login',
              ...(brokerUrl !== undefined ? { brokerUrl } : {}),
              flowKind: headless ? 'cli_device' : 'desktop_pkce',
              headless,
              ...(loopback ? { loopbackRedirectUri: loopback.redirectUri } : {}),
            },
          );

          if (!jsonOut) {
            if (headless || startRes.userCode) {
              process.stderr.write(
                `\nSign in to AntiGravity Remote (headless code flow):\n` +
                  `  1. Open: ${startRes.verificationUrl ?? startRes.authUrl ?? ''}\n` +
                  (startRes.userCode ? `  2. Enter code: ${startRes.userCode}\n` : '') +
                  `  Expires: ${startRes.expiresAt ?? ''}\n\nWaiting for sign-in...\n`,
              );
            } else if (startRes.authUrl) {
              const opened = tryOpenBrowser(startRes.authUrl);
              process.stderr.write(
                opened
                  ? `Opened browser for Google sign-in.\nIf it did not open, visit:\n  ${startRes.authUrl}\nWaiting for sign-in...\n`
                  : `Open this URL in your browser to sign in:\n  ${startRes.authUrl}\nWaiting for sign-in...\n`,
              );
            }
          }

          const pollIntervalMs = Math.max(1000, (startRes.pollIntervalSec ?? 2) * 1000);
          const deadlineMs = startRes.expiresAt
            ? Date.parse(startRes.expiresAt)
            : Date.now() + 5 * 60_000;
          const sessionId = startRes.sessionId;
          if (!sessionId) {
            throw new Error('Broker did not return a login sessionId.');
          }

          let finalRes = startRes;
          while (finalRes.status !== 'signed_in') {
            if (Date.now() > deadlineMs) {
              throw new Error('Sign-in timed out before completion.');
            }
            await sleep(pollIntervalMs);
            finalRes = await client.request<LocalHubIpcMessages['hub/login']['result']>(
              'hub/login',
              {
                action: 'poll_login',
                sessionId,
                ...(brokerUrl !== undefined ? { brokerUrl } : {}),
              },
            );
          }

          return {
            exitCode: 0,
            stdout:
              (jsonOut
                ? JSON.stringify(finalRes, null, 2)
                : `Signed in as ${finalRes.authStatus.email ?? finalRes.authStatus.sub ?? 'verified account'} (hostId=${finalRes.authStatus.hostId}, expires=${finalRes.authStatus.expiresAt ?? 'unknown'}).`) +
              '\n',
            stderr: '',
          };
        } finally {
          if (loopback) await loopback.close();
        }
      }

      if (cmd === 'hosts') {
        if (sub === 'list' || sub === 'probe' || !sub) {
          const res = await client.request<LocalHubIpcMessages['hub/listHosts']['result']>(
            'hub/listHosts',
            { includeOffline: sub !== 'probe' },
          );
          const healthAlerts =
            res.healthAlerts !== undefined
              ? res.healthAlerts
              : await fetchHealthAlertsGracefully(client);
          const jsonPayload =
            healthAlerts !== undefined && res.healthAlerts === undefined
              ? { ...res, healthAlerts }
              : res;
          return {
            exitCode: 0,
            stdout:
              (jsonOut
                ? JSON.stringify(jsonPayload, null, 2)
                : formatHostsTable(
                    res.hosts,
                    res.transportStatus,
                    res.transportSummaryByHostId,
                    healthAlerts,
                  )) + '\n',
            stderr: '',
          };
        }
        if (sub === 'drivers') {
          const hostId = positionals[2]?.trim();
          if (!hostId) {
            throw new Error(
              'Usage: antigravity-remote hosts drivers <hostId> [--refresh] [--json]',
            );
          }
          const refresh = flags['refresh'] === true;
          const res = await client.request<LocalHubIpcMessages['hub/listHostDrivers']['result']>(
            'hub/listHostDrivers',
            {
              hostId,
              ...(refresh ? { refresh: true } : {}),
            },
          );
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(res, null, 2) : formatDriversTable(res)) + '\n',
            stderr: '',
          };
        }
        if (sub === 'discover') {
          const brokerUrl =
            typeof flags['broker'] === 'string' && flags['broker'].trim()
              ? flags['broker'].trim()
              : undefined;
          const res = await client.request<LocalHubIpcMessages['hub/discoverHosts']['result']>(
            'hub/discoverHosts',
            {
              ...(brokerUrl !== undefined ? { brokerUrl } : {}),
              includePaired: true,
            },
          );
          const table = formatDiscoveredHostsTable(res.hosts);
          const warnText =
            res.warnings && res.warnings.length > 0
              ? `\nWarnings:\n${res.warnings.map((w) => `  - ${w}`).join('\n')}`
              : '';
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(res, null, 2) : `${table}${warnText}`) + '\n',
            stderr: '',
          };
        }
        if (sub === 'transport-order') {
          const hostId = positionals[2];
          const rawOrder = positionals[3];
          if (!hostId || !rawOrder) {
            throw new Error(
              'Usage: antigravity-remote hosts transport-order <hostId> <overlay-https,relay-wss-e2ee,https-mtls,ssh-stdio | default>',
            );
          }
          const transportOrder: TransportKind[] | 'default' =
            rawOrder.trim().toLowerCase() === 'default'
              ? 'default'
              : rawOrder
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean)
                  .map((s) => TransportKindSchema.parse(s));
          const res = await client.request<LocalHubIpcMessages['hub/setTransportOrder']['result']>(
            'hub/setTransportOrder',
            { hostId, transportOrder },
          );
          return {
            exitCode: 0,
            stdout:
              (jsonOut
                ? JSON.stringify(res, null, 2)
                : `Updated transport order for ${res.hostId}: ${res.transportOrder.join(' -> ')}`) +
              '\n',
            stderr: '',
          };
        }
        if (sub === 'remove') {
          const hostId = positionals[2];
          if (!hostId) throw new Error('Usage: antigravity-remote hosts remove <hostId>');
          const res = await client.request<LocalHubIpcMessages['hub/removeHost']['result']>(
            'hub/removeHost',
            { hostId },
          );
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(res, null, 2) : res.removed ? `Removed host ${hostId}.` : `Host ${hostId} not found.`) + '\n',
            stderr: '',
          };
        }
      }

      if (cmd === 'pair') {
        const pairingToken = positionals[1];
        if (!pairingToken) throw new Error('Usage: antigravity-remote pair <pairing-token>');
        const remoteShell = validateRemoteShellFlag(flags['remote-shell']);
        const defaultMode =
          typeof flags['mode'] === 'string'
            ? PermissionModeSchema.parse(flags['mode'])
            : undefined;
        const fallbackSsh = validateSshTargetFlag(flags['fallback-ssh'], 'fallback-ssh');
        const sshAlias = validateSshTargetFlag(flags['ssh-alias'], 'ssh-alias');
        const fallbackTransports: KnownHostTransport[] | undefined = fallbackSsh
          ? [
              {
                kind: 'ssh-stdio',
                endpoint: fallbackSsh,
                sshAlias: fallbackSsh,
                ...(remoteShell !== undefined ? { remoteShell } : {}),
              },
            ]
          : undefined;
        const permanent = flags['permanent'] === true;
        const unlimited = flags['unlimited'] === true;
        const confirmTurbo = flags['confirm-turbo'] === true;

        const res = await client.request<LocalHubIpcMessages['hub/pairHost']['result']>(
          'hub/pairHost',
          {
            pairingToken,
            transportKind:
              typeof flags['transport'] === 'string'
                ? (flags['transport'] as TransportKind)
                : undefined,
            sshAlias,
            remoteShell,
            ...(fallbackTransports ? { fallbackTransports } : {}),
            ...(defaultMode !== undefined ? { defaultMode } : {}),
            ...(permanent ? { permanent: true } : {}),
            ...(unlimited ? { unlimited: true } : {}),
            ...(confirmTurbo ? { confirmTurbo: true } : {}),
          },
        );
        const extra = res.lease
          ? ` (permanent lease ${res.lease.leaseId}, mode=${res.lease.maxMode})`
          : '';
        return {
          exitCode: 0,
          stdout:
            (jsonOut
              ? JSON.stringify(res, null, 2)
              : `Paired host ${res.displayName} (${res.hostId})${extra}.`) + '\n',
          stderr: '',
        };
      }

      if (cmd === 'sessions') {
        if (sub === 'list' || !sub) {
          const includeHistory = flags['history'] === true;
          const includeLocal = flags['local'] === true;
          if (includeHistory || includeLocal) {
            const listed = await client.request<LocalHubIpcMessages['hub/listHosts']['result']>(
              'hub/listHosts',
              {
                includeOffline: true,
                includeLocal,
                includeSessions: true,
                includeHistory,
              },
              30_000,
            );
            const sessions = listed.sessions ?? [];
            return {
              exitCode: 0,
              stdout: (jsonOut ? JSON.stringify(sessions, null, 2) : formatSessionsTable(sessions)) + '\n',
              stderr: '',
            };
          }
          const ov = await client.request<LocalHubIpcMessages['hub/getOverview']['result']>(
            'hub/getOverview',
            { includeOffline: true },
          );
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(ov.sessions, null, 2) : formatSessionsTable(ov.sessions)) + '\n',
            stderr: '',
          };
        }
        if (sub === 'inspect') {
          const [, , hostId, sessionId] = positionals;
          if (!hostId || !sessionId) throw new Error('Usage: antigravity-remote sessions inspect <hostId> <sessionId>');
          const res = await client.request<LocalHubIpcMessages['hub/getSession']['result']>(
            'hub/getSession',
            { hostId, sessionId },
          );
          return { exitCode: 0, stdout: JSON.stringify(res, null, 2) + '\n', stderr: '' };
        }
        if (sub === 'cancel') {
          const [, , hostId, sessionId] = positionals;
          if (!hostId || !sessionId) throw new Error('Usage: antigravity-remote sessions cancel <hostId> <sessionId>');
          const res = await client.request<LocalHubIpcMessages['hub/cancelTurn']['result']>(
            'hub/cancelTurn',
            { hostId, sessionId },
          );
          return { exitCode: 0, stdout: JSON.stringify(res, null, 2) + '\n', stderr: '' };
        }
        if (sub === 'dispose') {
          const [, , hostId, sessionId] = positionals;
          if (!hostId || !sessionId) throw new Error('Usage: antigravity-remote sessions dispose <hostId> <sessionId>');
          const res = await client.request<LocalHubIpcMessages['hub/disposeSession']['result']>(
            'hub/disposeSession',
            { hostId, sessionId, removeWorktree: flags['keep-worktree'] !== true },
          );
          return { exitCode: 0, stdout: JSON.stringify(res, null, 2) + '\n', stderr: '' };
        }
      }

      if (cmd === 'approvals') {
        const ov = await client.request<LocalHubIpcMessages['hub/getOverview']['result']>(
          'hub/getOverview',
          { includeOffline: true },
        );
        if (sub === 'list' || !sub) {
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(ov.pendingApprovals, null, 2) : formatApprovalsTable(ov.pendingApprovals)) + '\n',
            stderr: '',
          };
        }
        if (sub === 'watch') {
          const evRes = await client.request<LocalHubIpcMessages['hub/waitEvent']['result']>(
            'hub/waitEvent',
            {
              afterEventSeq: ov.cursors,
              eventTypes: ['approval.requested', 'approval.resolved'],
              timeoutSec: typeof flags['timeout'] === 'string' ? Number(flags['timeout']) : 300,
            },
            310_000,
          );
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(evRes, null, 2) : formatApprovalsTable(evRes.pendingApprovals)) + '\n',
            stderr: '',
          };
        }
      }

      if (cmd === 'approve' || cmd === 'deny') {
        const approvalId = positionals[1];
        if (!approvalId) throw new Error(`Usage: antigravity-remote ${cmd} <approvalId>`);
        let hostId = typeof flags['host'] === 'string' ? flags['host'] : undefined;
        let sessionId = typeof flags['session'] === 'string' ? flags['session'] : undefined;
        if (!hostId || !sessionId) {
          const ov = await client.request<LocalHubIpcMessages['hub/getOverview']['result']>(
            'hub/getOverview',
            { includeOffline: true },
          );
          const match = ov.pendingApprovals.find((a) => a.approvalId === approvalId);
          if (!match) {
            throw new Error(`Pending approval "${approvalId}" not found; pass --host and --session explicitly.`);
          }
          hostId = match.hostId;
          sessionId = match.sessionId;
        }
        const res = await client.request<LocalHubIpcMessages['hub/resolveApproval']['result']>(
          'hub/resolveApproval',
          {
            hostId,
            sessionId,
            approvalId,
            decision: cmd === 'approve' ? 'approve' : 'deny',
            optionId: typeof flags['option'] === 'string' ? flags['option'] : undefined,
            reason: typeof flags['reason'] === 'string' ? flags['reason'] : undefined,
            actor: 'human_cli',
          },
        );
        return {
          exitCode: 0,
          stdout: (jsonOut ? JSON.stringify(res, null, 2) : `Approval ${res.approvalId}: ${res.status}`) + '\n',
          stderr: '',
        };
      }

      if (cmd === 'lease') {
        if (sub === 'list' || !sub) {
          const res = await client.request<LocalHubIpcMessages['hub/manageLease']['result']>(
            'hub/manageLease',
            {
              action: 'list',
              hostId: typeof flags['host'] === 'string' ? flags['host'] : undefined,
            },
          );
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(res.leases, null, 2) : formatLeasesTable(res.leases)) + '\n',
            stderr: '',
          };
        }
        if (sub === 'mint' || sub === 'create') {
          const hostId =
            (typeof flags['host'] === 'string' ? flags['host'].trim() : '') ||
            (positionals[2]?.trim() ?? '');
          if (!hostId) {
            throw new Error(
              sub === 'mint'
                ? 'Usage: antigravity-remote lease mint <hostId> [--workspaces <w1,w2|*>] [--mode bridged|sandbox_auto|turbo] [--ttl 1y|<dur>] [--permanent] [--unlimited] [--confirm-turbo]'
                : 'Missing --host <hostId>',
            );
          }
          const mode = PermissionModeSchema.parse(
            typeof flags['mode'] === 'string' ? flags['mode'] : 'bridged',
          ) as PermissionMode;
          const workspaces =
            typeof flags['workspaces'] === 'string'
              ? flags['workspaces']
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean)
              : [];
          const rawTtl = typeof flags['ttl'] === 'string' ? flags['ttl'] : undefined;
          let isPermanent = flags['permanent'] === true;
          let ttlSec: number | undefined;
          if (isPermanent) {
            ttlSec = 0;
          } else if (rawTtl !== undefined) {
            const parsedDur = parseLeaseDuration(rawTtl);
            isPermanent = parsedDur.permanent;
            ttlSec = parsedDur.ttlSec;
          } else if (mode !== 'turbo') {
            ttlSec = DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC; // 1y default for bridged / sandbox_auto
          }
          const isUnlimited = flags['unlimited'] === true;

          const res = await client.request<LocalHubIpcMessages['hub/manageLease']['result']>(
            'hub/manageLease',
            {
              action: 'create',
              hostId,
              allowedWorkspaces: workspaces,
              maxMode: mode,
              ...(ttlSec !== undefined ? { ttlSec } : {}),
              ...(isPermanent ? { permanent: true } : {}),
              ...(isUnlimited ? { unlimited: true } : {}),
              confirmTurbo: flags['confirm-turbo'] === true,
            },
          );
          const expLabel = res.created?.expiresAt === null ? 'permanent' : res.created?.expiresAt;
          const capsLabel =
            res.created &&
            res.created.maxDepth === 0 &&
            res.created.maxMessagesPerHour === 0 &&
            res.created.maxArtifactBytes === 0
              ? ', caps=unlimited'
              : '';
          return {
            exitCode: 0,
            stdout:
              (jsonOut
                ? JSON.stringify(res.created, null, 2)
                : `Created lease ${res.created?.leaseId} (mode=${mode}, expires=${expLabel}${capsLabel})`) +
              '\n',
            stderr: '',
          };
        }
        if (sub === 'revoke') {
          const leaseId = positionals[2];
          if (!leaseId) throw new Error('Usage: antigravity-remote lease revoke <leaseId>');
          const res = await client.request<LocalHubIpcMessages['hub/manageLease']['result']>(
            'hub/manageLease',
            { action: 'revoke', leaseId },
          );
          return {
            exitCode: 0,
            stdout: (jsonOut ? JSON.stringify(res, null, 2) : res.revoked ? `Revoked lease ${leaseId}.` : `Lease ${leaseId} not found.`) + '\n',
            stderr: '',
          };
        }
      }

      return { exitCode: 1, stdout: '', stderr: `Unknown command: ${argv.join(' ')}\n\n${printHelp()}\n` };
    } finally {
      client.close();
    }
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${err instanceof Error ? err.message : String(err)}\n`,
    };
  }
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const self = resolve(fileURLToPath(import.meta.url));
  const entry = resolve(process.argv[1]);
  return process.platform === 'win32'
    ? self.toLowerCase() === entry.toLowerCase()
    : self === entry;
})();

if (isMain) {
  void runCli(process.argv.slice(2), {
    streamStdout: process.stdout,
    registerSignals: true,
  }).then((res) => {
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    process.exit(res.exitCode);
  });
}
