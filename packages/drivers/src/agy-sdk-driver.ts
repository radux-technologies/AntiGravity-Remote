import { execFile, spawn, type ChildProcessByStdio } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  accessSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { promisify } from 'node:util';
import {
  dedupeAffectedPaths,
  DELEGATION_ENV_VAR,
  encodeNdjsonLine,
  ensureOwnerOnlyDir,
  isMutatingToolName,
  isWellFormedEncodedDelegationToken,
  isWellFormedSwarmPipePath,
  isWellFormedSwarmToken,
  NdjsonFramer,
  normalizeAffectedPath,
  normalizePermissionAffectedPaths,
  sha256Hex,
  SWARM_BOARD_PIPE_ENV_VAR,
  SWARM_BOARD_TOKEN_ENV_VAR,
  writeFileAtomic,
  type AgySdkProfileConfig,
  type DriverCapability,
  type HostDriverProfileDescriptor,
  type PermissionMode,
  type QueuedTurnSummary,
} from '@ag-remote/protocol';
import {
  cancelQueuedTurnInQueue,
  clearTurnQueueCleanly,
  createQueuedTurnRecord,
  summarizeTurnQueue,
  type DriverControlPatch,
  type DriverCreateSessionOpts,
  type DriverCreateSessionResult,
  type DriverDescriptor,
  type DriverEvent,
  type DriverHealth,
  type DriverPermissionOption,
  type DriverPermissionPrompt,
  type DriverPermissionResponse,
  type DriverResumeSessionOpts,
  type DriverSendPromptOpts,
  type DriverSendPromptResult,
  type DriverUpdateControlResult,
  type HostDriver,
  type QueuedTurnRecord,
} from './host-driver.js';
import { reapProcessTree } from './worktree.js';

declare const __AGY_SDK_WORKER_PY_B64__: string | undefined;

const execFileAsync = promisify(execFile);

const MAX_STDERR_TAIL_BYTES = 8 * 1024;
const MAX_ARGUMENTS_PREVIEW_CHARS = 4096;
const SAFE_ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SAFE_BARE_EXECUTABLE_RE = /^[a-zA-Z0-9._-]+$/;
const DEFAULT_DRIVER_VERSION = '9.1.0';
const DEFAULT_HEALTH_CHECK_TIMEOUT_MS = 10_000;

const HEALTH_PROBE_PYTHON_SNIPPET = [
  'import importlib',
  'try:',
  '    _m = importlib.import_module("google_antigravity")',
  'except ImportError:',
  '    _m = importlib.import_module("google.antigravity")',
  'print(getattr(_m, "__version__", "ok"))',
].join('\n');

export const AGY_SDK_CAPABILITIES: readonly DriverCapability[] = [
  'fork',
  'steer',
  'cancel',
  'diffs',
  'subagent_approvals',
  'sandbox',
] as const;

export interface AgySdkDriverOptions {
  readonly pythonPath?: string | undefined;
  readonly profiles: readonly AgySdkProfileConfig[];
  readonly dataDir?: string | undefined;
  readonly workerScriptPath?: string | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  /**
   * Optional host-local `PYTHONPATH` entries (primarily for tests injecting a mock
   * `google_antigravity` package). NEVER populated from remote `createSession` `opts.env`.
   */
  readonly extraPythonPath?: string | readonly string[] | undefined;
  readonly rpcTimeoutMs?: number | undefined;
  readonly reapGraceMs?: number | undefined;
  readonly healthCheckTimeoutMs?: number | undefined;
  readonly driverVersion?: string | undefined;
  readonly platform?: NodeJS.Platform | undefined;
}

export interface SanitizedChildEnvResult {
  readonly env: NodeJS.ProcessEnv;
  readonly secretsToRedact: readonly string[];
  readonly secretEnvVars: readonly string[];
}

interface PendingRpc {
  readonly method: string;
  readonly resolve: (result: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout | null;
}

interface SdkProcessHandle {
  readonly id: string;
  readonly child: ChildProcessByStdio<Writable, Readable, Readable>;
  readonly framer: NdjsonFramer;
  readonly pendingRpcs: Map<number, PendingRpc>;
  /** Maps worker-local raw sessionId -> globally unique driverSessionId */
  readonly rawToHandleId: Map<string, string>;
  readonly secretsToRedact: readonly string[];
  nextRpcId: number;
  stderrTail: string;
  closed: boolean;
}

type QueuedPrompt = QueuedTurnRecord;

interface TurnAccumulator {
  readonly turnId: string;
  text: string;
  readonly modifiedFiles: Map<string, string>;
  readonly nonMutatingPaths: Set<string>;
  startedEmitted: boolean;
  settled: boolean;
  cancelled: boolean;
}

interface SdkSessionEntry {
  readonly driverSessionId: string;
  readonly rawSessionId: string;
  readonly proc: SdkProcessHandle;
  readonly profile: AgySdkProfileConfig;
  readonly cwd: string;
  readonly sandbox: boolean;
  readonly unrestrictedTurbo: boolean;
  readonly effectiveMode: PermissionMode;
  readonly supportedModes: readonly string[];
  readonly supportsSteer: boolean;
  readonly supportsFork: boolean;
  readonly promptQueue: QueuedPrompt[];
  readonly activeTurns: Map<string, TurnAccumulator>;
  currentTurnId: string | null;
  disposed: boolean;
}

interface ArchivedSessionMeta {
  readonly profile: AgySdkProfileConfig;
  readonly effectiveMode: PermissionMode;
  readonly sandbox: boolean;
  readonly unrestrictedTurbo: boolean;
}

interface PendingPermissionEntry {
  readonly promptId: string;
  readonly requestId: string;
  readonly rawSessionId: string;
  readonly driverSessionId: string;
  readonly proc: SdkProcessHandle;
  readonly options: readonly DriverPermissionOption[];
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function isPlatformNormalizedPathCandidate(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    /^file:\/\//i.test(trimmed) ||
    /^\/+[A-Za-z]:[\\/]/.test(trimmed) ||
    /^[A-Za-z]:[\\/]/.test(trimmed) ||
    trimmed.includes('\\')
  );
}

function canonicalAffectedPathKey(normalized: string, platform: NodeJS.Platform): string {
  return platform === 'win32' ? normalized.replace(/\\/g, '/').toLowerCase() : normalized;
}

function getEnvValue(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const exact = env[name];
  if (typeof exact === 'string') return exact;
  if (process.platform === 'win32') {
    const upper = name.toUpperCase();
    for (const [k, v] of Object.entries(env)) {
      if (k.toUpperCase() === upper && typeof v === 'string') {
        return v;
      }
    }
  }
  return undefined;
}

function normalizeExtraPythonPath(
  extra: string | readonly string[] | undefined,
): string | undefined {
  if (extra === undefined) return undefined;
  const parts = (typeof extra === 'string' ? [extra] : extra)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length === 0) return undefined;
  return parts.join(delimiter);
}

/**
 * Scrubs any configured host-local secret strings before error messages or logs leave the driver.
 */
export function redactAgySdkSecrets(text: string, secrets: readonly string[]): string {
  if (!text || secrets.length === 0) return text;
  const uniqueSorted = [...new Set(secrets.filter((s) => typeof s === 'string' && s.length >= 4))]
    .sort((a, b) => b.length - a.length);
  let out = text;
  for (const secret of uniqueSorted) {
    if (out.includes(secret)) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  return out;
}

/**
 * Resolves the embedded `agy-sdk-worker.py` Python worker source:
 * 1. Esbuild-injected compile-time define (`__AGY_SDK_WORKER_PY_B64__`)
 * 2. Runtime global define (`globalThis.__AGY_SDK_WORKER_PY_B64` / `AGY_SDK_WORKER_PY_B64`)
 * 3. Unbundled filesystem fallback (`./agy-sdk-worker.py` or `../src/agy-sdk-worker.py`)
 */
export function resolveWorkerScriptSource(): string {
  if (typeof __AGY_SDK_WORKER_PY_B64__ === 'string' && __AGY_SDK_WORKER_PY_B64__.length > 0) {
    return Buffer.from(__AGY_SDK_WORKER_PY_B64__, 'base64').toString('utf8');
  }

  const globals = globalThis as Record<string, unknown>;
  for (const key of [
    '__AGY_SDK_WORKER_PY_B64',
    '__AGY_SDK_WORKER_PY_B64__',
    'AGY_SDK_WORKER_PY_B64',
  ]) {
    const val = globals[key];
    if (typeof val === 'string' && val.length > 0) {
      return Buffer.from(val, 'base64').toString('utf8');
    }
  }

  const candidateUrls = [
    new URL('./agy-sdk-worker.py', import.meta.url),
    new URL('../src/agy-sdk-worker.py', import.meta.url),
  ];
  for (const url of candidateUrls) {
    try {
      if (existsSync(url)) {
        return readFileSync(url, 'utf8');
      }
    } catch {
      // try next candidate
    }
  }

  throw new Error(
    'Unable to locate embedded or on-disk agy-sdk-worker.py source. Rebuild host-daemon bundle or verify package layout.',
  );
}

const ALLOWLISTED_OS_ENV_KEYS = [
  'PATH',
  'PATHEXT',
  'SYSTEMROOT',
  'WINDIR',
  'COMSPEC',
  'TEMP',
  'TMP',
  'TMPDIR',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'LOCALAPPDATA',
  'APPDATA',
  'LANG',
  'LC_ALL',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
] as const;

function buildBaseMinimalPythonEnv(
  hostEnv: NodeJS.ProcessEnv,
  extraPythonPath?: string | readonly string[] | undefined,
): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {
    PYTHONUNBUFFERED: '1',
    PYTHONUTF8: '1',
    PYTHONIOENCODING: 'utf-8',
    PYTHONSAFEPATH: '1',
  };

  for (const key of ALLOWLISTED_OS_ENV_KEYS) {
    const val = getEnvValue(hostEnv, key);
    if (val !== undefined && val.length > 0) {
      out[key] = val;
    }
  }

  const normalizedPyPath = normalizeExtraPythonPath(extraPythonPath);
  if (normalizedPyPath !== undefined) {
    out['PYTHONPATH'] = normalizedPyPath;
  }

  return out;
}

const RESERVED_LOADER_ENV_KEYS = new Set([
  'PATH',
  'PATHEXT',
  'PYTHONPATH',
  'PYTHONHOME',
  'PYTHONSTARTUP',
  'PYTHONINSPECT',
  'PYTHONUSERBASE',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'NODE_OPTIONS',
  'COMSPEC',
  'SYSTEMROOT',
  'WINDIR',
]);

/**
 * Constructs a strictly allowlisted child environment for a single `agy-sdk` session.
 *
 * SECURITY INVARIANT:
 * - Reads ONLY from host-local `hostEnv` (NEVER remote `opts.env`).
 * - Includes ONLY minimal OS essentials, `PYTHONUNBUFFERED=1`, optional constructor
 *   `extraPythonPath`, and ONLY the specific env vars declared by the resolved host profile.
 */
export function buildAgySdkChildEnv(
  profile: AgySdkProfileConfig,
  hostEnv: NodeJS.ProcessEnv = process.env,
  extraPythonPath?: string | readonly string[] | undefined,
): SanitizedChildEnvResult {
  const childEnv = buildBaseMinimalPythonEnv(hostEnv, extraPythonPath);
  const secretsToRedact: string[] = [];
  const secretEnvVars: string[] = [];

  const copyHostVar = (varName: string | undefined, isSecret: boolean) => {
    if (!varName) return;
    const trimmed = varName.trim();
    if (!SAFE_ENV_VAR_RE.test(trimmed)) return;
    if (RESERVED_LOADER_ENV_KEYS.has(trimmed.toUpperCase())) return;
    const val = getEnvValue(hostEnv, trimmed);
    if (val !== undefined && val.length > 0) {
      childEnv[trimmed] = val;
      if (isSecret) {
        secretsToRedact.push(val);
        secretEnvVars.push(trimmed);
      }
    } else if (isSecret) {
      secretEnvVars.push(trimmed);
    }
  };

  if (profile.apiKeyEnvVar) {
    copyHostVar(profile.apiKeyEnvVar, true);
  } else if (profile.backend === 'gemini-api') {
    copyHostVar('GEMINI_API_KEY', true);
  }

  if (profile.projectEnvVar) {
    copyHostVar(profile.projectEnvVar, false);
  } else if (profile.backend === 'vertex') {
    copyHostVar('GOOGLE_CLOUD_PROJECT', false);
  }

  if (profile.backend === 'vertex') {
    copyHostVar('GOOGLE_APPLICATION_CREDENTIALS', false);
    copyHostVar('GOOGLE_CLOUD_LOCATION', false);
  }

  return {
    env: childEnv,
    secretsToRedact: [...new Set(secretsToRedact)],
    secretEnvVars: [...new Set(secretEnvVars)],
  };
}

function findExecutableOnPath(command: string, hostEnv: NodeJS.ProcessEnv): string | null {
  const pathEnv = getEnvValue(hostEnv, 'PATH') ?? '';
  const dirs = pathEnv.split(delimiter).filter(Boolean);
  const hasExt = process.platform === 'win32' && /\.[a-z0-9]+$/i.test(command);
  const exts =
    process.platform === 'win32'
      ? hasExt
        ? ['']
        : (getEnvValue(hostEnv, 'PATHEXT') ?? '.COM;.EXE;.BAT;.CMD')
            .split(';')
            .filter(Boolean)
      : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, `${command}${ext}`);
      if (!existsSync(candidate)) continue;
      try {
        if (!statSync(candidate).isFile()) continue;
        if (process.platform !== 'win32') {
          accessSync(candidate, fsConstants.X_OK);
        }
        return candidate;
      } catch {
        // skip unreadable / non-executable entry
      }
    }
  }
  return null;
}

function validateAndResolvePythonPath(
  configuredPath: string | undefined,
  hostEnv: NodeJS.ProcessEnv,
): { ok: true; resolvedPath: string } | { ok: false; reason: string } {
  const raw = configuredPath?.trim();
  if (raw === undefined || raw.length === 0) {
    const candidates = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];
    for (const cand of candidates) {
      const found = findExecutableOnPath(cand, hostEnv);
      if (found) return { ok: true, resolvedPath: found };
    }
    return {
      ok: false,
      reason: `No Python 3 executable found on PATH (checked: ${candidates.join(', ')}). Configure drivers.agySdk.pythonPath in daemon-config.json.`,
    };
  }

  if (raw.includes('\0') || /[\r\n]/.test(raw) || raw.startsWith('-')) {
    return {
      ok: false,
      reason: `Invalid configured pythonPath "${raw}": must be a valid executable path or command name.`,
    };
  }

  const hasPathSep = raw.includes('/') || raw.includes('\\') || /^[a-zA-Z]:/.test(raw);
  if (hasPathSep) {
    const abs = resolve(raw);
    if (!existsSync(abs)) {
      return { ok: false, reason: `Configured Python executable not found: ${abs}` };
    }
    try {
      if (!statSync(abs).isFile()) {
        return { ok: false, reason: `Configured pythonPath is not a file: ${abs}` };
      }
      if (process.platform !== 'win32') {
        accessSync(abs, fsConstants.X_OK);
      }
    } catch (err) {
      return {
        ok: false,
        reason: `Configured Python executable is not runnable (${abs}): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    return { ok: true, resolvedPath: abs };
  }

  if (!SAFE_BARE_EXECUTABLE_RE.test(raw)) {
    return {
      ok: false,
      reason: `Unsafe bare pythonPath "${raw}": must contain only alphanumeric, dot, underscore, or hyphen characters.`,
    };
  }

  const found = findExecutableOnPath(raw, hostEnv);
  if (!found) {
    return { ok: false, reason: `Configured Python command "${raw}" was not found on PATH.` };
  }
  return { ok: true, resolvedPath: found };
}

function normalizePermissionOptions(raw: unknown): DriverPermissionOption[] {
  const out: DriverPermissionOption[] = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const rec = asRecord(item);
      if (!rec) continue;
      const optionId =
        typeof rec['optionId'] === 'string'
          ? rec['optionId']
          : typeof rec['id'] === 'string'
            ? rec['id']
            : '';
      if (!optionId.trim()) continue;
      const label =
        typeof rec['label'] === 'string'
          ? rec['label']
          : typeof rec['name'] === 'string'
            ? rec['name']
            : optionId;
      const rawKind = typeof rec['kind'] === 'string' ? rec['kind'] : '';
      let kind: DriverPermissionOption['kind'] = 'reject_once';
      if (rawKind === 'allow_once' || rawKind === 'allow_always' || rawKind === 'allow') {
        kind = 'allow_once';
      } else if (rawKind === 'custom_answer' || rawKind === 'answer') {
        kind = 'custom_answer';
      }
      out.push({ optionId: optionId.trim(), label, kind });
    }
  }
  if (out.length === 0) {
    out.push(
      { optionId: 'allow_once', label: 'Allow once', kind: 'allow_once' },
      { optionId: 'reject_once', label: 'Deny', kind: 'reject_once' },
    );
  }
  return out;
}

function sanitizeProfileForWorkerInit(profile: AgySdkProfileConfig): Record<string, unknown> {
  return {
    id: profile.id,
    label: profile.label,
    backend: profile.backend,
    ...(profile.baseUrl !== undefined ? { baseUrl: profile.baseUrl } : {}),
    ...(profile.model !== undefined ? { model: profile.model } : {}),
    ...(profile.apiKeyEnvVar !== undefined ? { apiKeyEnvVar: profile.apiKeyEnvVar } : {}),
    ...(profile.projectEnvVar !== undefined ? { projectEnvVar: profile.projectEnvVar } : {}),
    ...(profile.location !== undefined ? { location: profile.location } : {}),
    ...(profile.modelPath !== undefined ? { modelPath: profile.modelPath } : {}),
  };
}

function assertSandboxInvariant(sandbox: boolean, unrestrictedTurbo: boolean | undefined): void {
  if (sandbox === false && unrestrictedTurbo !== true) {
    throw new Error(
      'Security invariant violation: AgySdkDriver refuses sandbox=false without unrestrictedTurbo=true.',
    );
  }
}

export class AgySdkDriver implements HostDriver {
  readonly kind = 'agy-sdk' as const;
  readonly capabilities = AGY_SDK_CAPABILITIES;

  readonly #configuredPythonPath: string | undefined;
  readonly #profiles: readonly AgySdkProfileConfig[];
  readonly #profilesById = new Map<string, AgySdkProfileConfig>();
  readonly #dataDir: string | undefined;
  readonly #explicitWorkerScriptPath: string | undefined;
  readonly #hostEnv: NodeJS.ProcessEnv;
  readonly #extraPythonPath: string | readonly string[] | undefined;
  readonly #rpcTimeoutMs: number;
  readonly #reapGraceMs: number;
  readonly #healthCheckTimeoutMs: number;
  readonly #platform: NodeJS.Platform;

  #detectedVersion: string;
  #available = false;
  #lastHealthDetails: string | undefined;
  #started = false;
  #materializedWorkerPath: string | undefined;
  #materializedWorkerHash: string | undefined;
  #ephemeralTempDir: string | undefined;

  readonly #processes = new Map<string, SdkProcessHandle>();
  readonly #sessions = new Map<string, SdkSessionEntry>();
  readonly #sessionArchive = new Map<string, ArchivedSessionMeta>();
  readonly #pendingPermissions = new Map<string, PendingPermissionEntry>();
  readonly #eventHandlers = new Set<(event: DriverEvent) => void>();
  readonly #permissionHandlers = new Set<(prompt: DriverPermissionPrompt) => void>();

  constructor(opts: AgySdkDriverOptions) {
    this.#configuredPythonPath = opts.pythonPath;
    this.#profiles = [...opts.profiles];
    for (const profile of this.#profiles) {
      if (this.#profilesById.has(profile.id)) {
        throw new Error(`Duplicate agy-sdk profile id "${profile.id}".`);
      }
      this.#profilesById.set(profile.id, profile);
    }
    this.#dataDir = opts.dataDir;
    this.#explicitWorkerScriptPath = opts.workerScriptPath;
    this.#hostEnv = opts.env ?? process.env;
    this.#extraPythonPath = opts.extraPythonPath;
    this.#rpcTimeoutMs = opts.rpcTimeoutMs ?? 30_000;
    this.#reapGraceMs = opts.reapGraceMs ?? 2_000;
    this.#healthCheckTimeoutMs = opts.healthCheckTimeoutMs ?? DEFAULT_HEALTH_CHECK_TIMEOUT_MS;
    this.#platform = opts.platform ?? process.platform;
    this.#detectedVersion = opts.driverVersion ?? DEFAULT_DRIVER_VERSION;
  }

  #getSanitizedProfiles(): HostDriverProfileDescriptor[] {
    return this.#profiles.map((p) => ({
      id: p.id,
      label: p.label,
      backend: p.backend,
    }));
  }

  #collectAllProfileSecrets(): string[] {
    const secrets: string[] = [];
    for (const profile of this.#profiles) {
      const envVar = profile.apiKeyEnvVar ?? (profile.backend === 'gemini-api' ? 'GEMINI_API_KEY' : undefined);
      if (envVar) {
        const val = getEnvValue(this.#hostEnv, envVar);
        if (val && val.length >= 4) secrets.push(val);
      }
    }
    return [...new Set(secrets)];
  }

  #ensureWorkerScriptMaterialized(): string {
    if (this.#explicitWorkerScriptPath !== undefined) {
      const raw = this.#explicitWorkerScriptPath.trim();
      if (!raw || raw.includes('\0')) {
        throw new Error('Invalid workerScriptPath configured on AgySdkDriver.');
      }
      const abs = resolve(raw);
      if (!existsSync(abs) || !statSync(abs).isFile()) {
        throw new Error(`Configured agy-sdk workerScriptPath does not exist: ${abs}`);
      }
      return abs;
    }

    const source = resolveWorkerScriptSource();
    const contentHash = sha256Hex(source);

    let targetPath: string;
    if (this.#dataDir) {
      const binDir = join(resolve(this.#dataDir), 'bin');
      ensureOwnerOnlyDir(binDir);
      targetPath = join(binDir, 'agy-sdk-worker.py');
    } else {
      if (!this.#ephemeralTempDir || !existsSync(this.#ephemeralTempDir)) {
        this.#ephemeralTempDir = mkdtempSync(join(tmpdir(), 'ag-remote-agysdk-'));
        ensureOwnerOnlyDir(this.#ephemeralTempDir);
      }
      targetPath = join(this.#ephemeralTempDir, 'agy-sdk-worker.py');
    }

    if (
      this.#materializedWorkerPath === targetPath &&
      this.#materializedWorkerHash === contentHash
    ) {
      let fastSt: ReturnType<typeof lstatSync> | null = null;
      try {
        fastSt = lstatSync(targetPath);
      } catch {
        fastSt = null;
      }
      if (fastSt) {
        if (fastSt.isSymbolicLink() || !fastSt.isFile()) {
          throw new Error(
            `Security refusal: materialized worker path "${targetPath}" is not a regular file.`,
          );
        }
        return targetPath;
      }
    }

    let needsWrite = true;
    let existingSt: ReturnType<typeof lstatSync> | null = null;
    try {
      existingSt = lstatSync(targetPath);
    } catch {
      existingSt = null;
    }
    if (existingSt) {
      if (existingSt.isSymbolicLink() || !existingSt.isFile()) {
        throw new Error(
          `Security refusal: materialized worker path "${targetPath}" is not a regular file.`,
        );
      }
      try {
        const existingHash = sha256Hex(readFileSync(targetPath, 'utf8'));
        if (existingHash === contentHash) {
          needsWrite = false;
        }
      } catch {
        needsWrite = true;
      }
    }

    if (needsWrite) {
      writeFileAtomic(targetPath, source, { ownerOnly: true });
    }

    this.#materializedWorkerPath = targetPath;
    this.#materializedWorkerHash = contentHash;
    return targetPath;
  }

  /**
   * Returns the materialized path of `agy-sdk-worker.py` (materializing atomically if needed).
   */
  getMaterializedWorkerScriptPath(): string {
    return this.#ensureWorkerScriptMaterialized();
  }

  async start(): Promise<void> {
    this.#started = true;
    const health = await this.healthCheck();
    this.#available = health.ok;
    this.#lastHealthDetails = health.details;
    if (health.ok) {
      try {
        this.#ensureWorkerScriptMaterialized();
      } catch (err) {
        this.#available = false;
        this.#lastHealthDetails = err instanceof Error ? err.message : String(err);
      }
    }
  }

  async stop(): Promise<void> {
    this.#started = false;
    const sessionIds = [...this.#sessions.keys()];
    for (const sid of sessionIds) {
      try {
        await this.disposeSession(sid);
      } catch {
        // best-effort shutdown cleanup
      }
    }
    const procs = [...this.#processes.values()];
    for (const proc of procs) {
      await this.#terminateProcess(proc);
    }
    this.#processes.clear();
    this.#sessions.clear();
    this.#sessionArchive.clear();
    this.#pendingPermissions.clear();

    if (this.#ephemeralTempDir && existsSync(this.#ephemeralTempDir)) {
      try {
        rmSync(this.#ephemeralTempDir, { recursive: true, force: true });
      } catch {
        // best-effort temp dir cleanup
      }
      this.#ephemeralTempDir = undefined;
      this.#materializedWorkerPath = undefined;
      this.#materializedWorkerHash = undefined;
    }
  }

  async healthCheck(): Promise<DriverHealth> {
    const profiles = this.#getSanitizedProfiles();
    const allSecrets = this.#collectAllProfileSecrets();

    const pythonResolution = validateAndResolvePythonPath(
      this.#configuredPythonPath,
      this.#hostEnv,
    );
    if (!pythonResolution.ok) {
      this.#available = false;
      this.#lastHealthDetails = pythonResolution.reason;
      return {
        ok: false,
        version: this.#detectedVersion,
        capabilities: [...AGY_SDK_CAPABILITIES],
        profiles,
        details: pythonResolution.reason,
      };
    }

    const probeEnv = buildBaseMinimalPythonEnv(this.#hostEnv, this.#extraPythonPath);

    try {
      const { stdout } = await execFileAsync(
        pythonResolution.resolvedPath,
        ['-c', HEALTH_PROBE_PYTHON_SNIPPET],
        {
          timeout: this.#healthCheckTimeoutMs,
          windowsHide: true,
          env: probeEnv,
          maxBuffer: 64 * 1024,
        },
      );

      const sdkVersion = String(stdout ?? '').split(/\r?\n/)[0]?.trim() || 'ok';
      if (this.#profiles.length === 0) {
        const details =
          'Python and google-antigravity SDK are available, but no agy-sdk profiles are configured in daemon-config.json.';
        this.#available = false;
        this.#lastHealthDetails = details;
        return {
          ok: false,
          version: this.#detectedVersion,
          capabilities: [...AGY_SDK_CAPABILITIES],
          profiles,
          details,
        };
      }

      const details = `google-antigravity SDK ${sdkVersion} (${profiles.length} profile${profiles.length === 1 ? '' : 's'})`;
      this.#available = true;
      this.#lastHealthDetails = details;
      return {
        ok: true,
        version: this.#detectedVersion,
        capabilities: [...AGY_SDK_CAPABILITIES],
        profiles,
        details,
      };
    } catch (err) {
      const stderrText =
        err && typeof err === 'object' && 'stderr' in err
          ? String((err as { stderr?: unknown }).stderr ?? '').trim()
          : '';
      const timedOut = Boolean(
        err &&
          typeof err === 'object' &&
          (('killed' in err && (err as { killed?: boolean }).killed === true) ||
            ('code' in err && (err as { code?: unknown }).code === 'ETIMEDOUT')),
      );
      const rawMsg = stderrText || (err instanceof Error ? err.message : String(err));
      const redacted = redactAgySdkSecrets(rawMsg, allSecrets);
      const isMissingModule =
        !timedOut &&
        Boolean(stderrText) &&
        /ModuleNotFoundError|ImportError|No module named/i.test(redacted);
      const details = isMissingModule
        ? `Python SDK "google-antigravity" is not installed for ${pythonResolution.resolvedPath}. Install with: pip install google-antigravity`
        : `Python SDK health check failed (${pythonResolution.resolvedPath}): ${redacted.slice(0, 400)}`;

      this.#available = false;
      this.#lastHealthDetails = details;
      return {
        ok: false,
        version: this.#detectedVersion,
        capabilities: [...AGY_SDK_CAPABILITIES],
        profiles,
        details,
      };
    }
  }

  getDescriptor(): DriverDescriptor {
    return {
      kind: 'agy-sdk',
      version: this.#detectedVersion,
      available: this.#available,
      capabilities: [...AGY_SDK_CAPABILITIES],
      supportsModelSwitch: false,
      supportsModeSwitch: false,
      profiles: this.#getSanitizedProfiles(),
      ...(this.#lastHealthDetails !== undefined ? { details: this.#lastHealthDetails } : {}),
    };
  }

  #resolveProfile(requestedProfileId: string | undefined): AgySdkProfileConfig {
    if (requestedProfileId !== undefined) {
      const trimmed = requestedProfileId.trim();
      const found = this.#profilesById.get(trimmed);
      if (!found) {
        const known = this.#profiles.map((p) => p.id).join(', ') || '(none)';
        throw new Error(
          `Unknown agy-sdk driverProfile "${requestedProfileId}". Configured host profiles: ${known}.`,
        );
      }
      return found;
    }

    if (this.#profiles.length === 1) {
      return this.#profiles[0]!;
    }
    if (this.#profiles.length === 0) {
      throw new Error('No agy-sdk backend profiles are configured on this host.');
    }
    const known = this.#profiles.map((p) => p.id).join(', ');
    throw new Error(
      `Multiple agy-sdk profiles are configured (${known}); an explicit driverProfile is required.`,
    );
  }

  async createSession(opts: DriverCreateSessionOpts): Promise<DriverCreateSessionResult> {
    if (!this.#started) {
      this.#started = true;
    }

    // Fail-closed sandbox enforcement BEFORE touching profiles or spawning processes
    assertSandboxInvariant(opts.sandbox, opts.unrestrictedTurbo);

    const effectiveSandbox = !(opts.sandbox === false && opts.unrestrictedTurbo === true);
    const effectiveUnrestricted = !effectiveSandbox;

    // Forking a live session runs worker/fork on the parent worker to preserve conversation state
    if (opts.forkFromDriverSessionId) {
      const parent = this.#sessions.get(opts.forkFromDriverSessionId);
      if (!parent || parent.disposed || parent.proc.closed) {
        throw new Error(
          `Cannot fork unknown or inactive agy-sdk session "${opts.forkFromDriverSessionId}".`,
        );
      }
      if (opts.driverProfile !== undefined && opts.driverProfile !== parent.profile.id) {
        throw new Error(
          `Cannot fork agy-sdk session "${opts.forkFromDriverSessionId}" across different profiles ("${parent.profile.id}" -> "${opts.driverProfile}").`,
        );
      }
      if (effectiveSandbox !== parent.sandbox) {
        throw new Error(
          'Cannot fork agy-sdk session with a different sandbox posture than its parent session.',
        );
      }

      const forkResRaw = await this.#sendRpc(
        parent.proc,
        'worker/fork',
        {
          sessionId: parent.rawSessionId,
          newSessionId: opts.sessionId,
          cwd: opts.cwd,
          ...(opts.model !== undefined ? { model: opts.model } : {}),
        },
        this.#rpcTimeoutMs,
      );
      const forkRes = asRecord(forkResRaw) ?? {};
      const rawSessionId =
        typeof forkRes['sessionId'] === 'string' && forkRes['sessionId'].trim()
          ? forkRes['sessionId'].trim()
          : opts.sessionId;
      const driverSessionId = `${parent.proc.id.slice(0, 8)}:${rawSessionId}`;
      const supportedModes = Array.isArray(forkRes['supportedModes'])
        ? forkRes['supportedModes'].filter((m): m is string => typeof m === 'string')
        : parent.supportedModes;
      const supportsSteer =
        typeof forkRes['supportsSteer'] === 'boolean'
          ? forkRes['supportsSteer']
          : parent.supportsSteer;
      const supportsFork =
        typeof forkRes['supportsFork'] === 'boolean'
          ? forkRes['supportsFork']
          : parent.supportsFork;

      parent.proc.rawToHandleId.set(rawSessionId, driverSessionId);
      const forkedEntry: SdkSessionEntry = {
        driverSessionId,
        rawSessionId,
        proc: parent.proc,
        profile: parent.profile,
        cwd: opts.cwd,
        sandbox: parent.sandbox,
        unrestrictedTurbo: parent.unrestrictedTurbo,
        effectiveMode: opts.effectiveMode,
        supportedModes,
        supportsSteer,
        supportsFork,
        promptQueue: [],
        activeTurns: new Map(),
        currentTurnId: null,
        disposed: false,
      };
      this.#sessions.set(driverSessionId, forkedEntry);
      this.#sessionArchive.set(driverSessionId, {
        profile: parent.profile,
        effectiveMode: opts.effectiveMode,
        sandbox: parent.sandbox,
        unrestrictedTurbo: parent.unrestrictedTurbo,
      });

      return {
        driverSessionId,
        supportedModes,
        supportsSteer,
        supportsFork,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
        ...(parent.proc.child.pid !== undefined ? { workerPid: parent.proc.child.pid } : {}),
      };
    }

    const profile = this.#resolveProfile(opts.driverProfile);

    // Strictly ignore arbitrary `opts.env`! Build allowlisted child env purely from host-local env + profile,
    // forwarding ONLY a validated non-secret signed delegation token when supplied by HostDaemon.
    const { env: childEnv, secretsToRedact, secretEnvVars } = buildAgySdkChildEnv(
      profile,
      this.#hostEnv,
      this.#extraPythonPath,
    );
    const mergedSecretsToRedact = [...secretsToRedact];
    const mergedSecretEnvVars = [...secretEnvVars];
    const rawDelegationToken = opts.env?.[DELEGATION_ENV_VAR];
    if (isWellFormedEncodedDelegationToken(rawDelegationToken)) {
      childEnv[DELEGATION_ENV_VAR] = rawDelegationToken.trim();
    }
    const rawSwarmPipe = opts.env?.[SWARM_BOARD_PIPE_ENV_VAR];
    const rawSwarmToken = opts.env?.[SWARM_BOARD_TOKEN_ENV_VAR];
    if (isWellFormedSwarmPipePath(rawSwarmPipe) && isWellFormedSwarmToken(rawSwarmToken)) {
      childEnv[SWARM_BOARD_PIPE_ENV_VAR] = rawSwarmPipe.trim();
      childEnv[SWARM_BOARD_TOKEN_ENV_VAR] = rawSwarmToken.trim();
      mergedSecretsToRedact.push(rawSwarmToken.trim());
      mergedSecretEnvVars.push(SWARM_BOARD_TOKEN_ENV_VAR);
    }

    const pythonResolution = validateAndResolvePythonPath(
      this.#configuredPythonPath,
      this.#hostEnv,
    );
    if (!pythonResolution.ok) {
      throw new Error(pythonResolution.reason);
    }

    const workerScriptPath = this.#ensureWorkerScriptMaterialized();
    const proc = this.#spawnWorkerProcess(
      pythonResolution.resolvedPath,
      workerScriptPath,
      opts.cwd,
      childEnv,
      mergedSecretsToRedact,
    );

    try {
      const initRaw = await this.#sendRpc(
        proc,
        'worker/init',
        {
          sessionId: opts.sessionId,
          cwd: opts.cwd,
          effectiveMode: opts.effectiveMode,
          sandbox: effectiveSandbox,
          unrestrictedTurbo: effectiveUnrestricted,
          profile: sanitizeProfileForWorkerInit(profile),
          secretEnvVars: mergedSecretEnvVars,
          ...(opts.agentName !== undefined ? { agentName: opts.agentName } : {}),
          ...(opts.model !== undefined ? { model: opts.model } : {}),
          ...(opts.additionalDirs !== undefined ? { additionalDirs: [...opts.additionalDirs] } : {}),
        },
        this.#rpcTimeoutMs,
      );

      const initRes = asRecord(initRaw) ?? {};
      const rawSessionId =
        typeof initRes['sessionId'] === 'string' && initRes['sessionId'].trim()
          ? initRes['sessionId'].trim()
          : opts.sessionId;
      const driverSessionId = `${proc.id.slice(0, 8)}:${rawSessionId}`;
      const supportedModes = Array.isArray(initRes['supportedModes'])
        ? initRes['supportedModes'].filter((m): m is string => typeof m === 'string')
        : ['bridged', 'sandbox_auto', 'turbo'];
      const supportsSteer =
        typeof initRes['supportsSteer'] === 'boolean' ? initRes['supportsSteer'] : true;
      const supportsFork =
        typeof initRes['supportsFork'] === 'boolean' ? initRes['supportsFork'] : true;

      proc.rawToHandleId.set(rawSessionId, driverSessionId);
      const entry: SdkSessionEntry = {
        driverSessionId,
        rawSessionId,
        proc,
        profile,
        cwd: opts.cwd,
        sandbox: effectiveSandbox,
        unrestrictedTurbo: effectiveUnrestricted,
        effectiveMode: opts.effectiveMode,
        supportedModes,
        supportsSteer,
        supportsFork,
        promptQueue: [],
        activeTurns: new Map(),
        currentTurnId: null,
        disposed: false,
      };
      this.#sessions.set(driverSessionId, entry);
      this.#sessionArchive.set(driverSessionId, {
        profile,
        effectiveMode: opts.effectiveMode,
        sandbox: effectiveSandbox,
        unrestrictedTurbo: effectiveUnrestricted,
      });

      return {
        driverSessionId,
        supportedModes,
        supportsSteer,
        supportsFork,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
        ...(proc.child.pid !== undefined ? { workerPid: proc.child.pid } : {}),
      };
    } catch (err) {
      await this.#terminateProcess(proc);
      const rawMsg = err instanceof Error ? err.message : String(err);
      throw new Error(redactAgySdkSecrets(rawMsg, mergedSecretsToRedact));
    }
  }

  async resumeSession(
    driverSessionId: string,
    opts: DriverResumeSessionOpts,
  ): Promise<DriverCreateSessionResult> {
    const requestedSandbox = opts.sandbox ?? true;
    assertSandboxInvariant(requestedSandbox, opts.unrestrictedTurbo);

    const existing = this.#sessions.get(driverSessionId);
    if (existing && !existing.proc.closed && !existing.disposed) {
      return {
        driverSessionId: existing.driverSessionId,
        supportedModes: existing.supportedModes,
        supportsSteer: existing.supportsSteer,
        supportsFork: existing.supportsFork,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
        ...(existing.proc.child.pid !== undefined ? { workerPid: existing.proc.child.pid } : {}),
      };
    }

    const archived = this.#sessionArchive.get(driverSessionId);
    if (!archived) {
      throw new Error(`Unknown or disposed agy-sdk session "${driverSessionId}".`);
    }

    const colonIdx = driverSessionId.indexOf(':');
    const rawLookupId = colonIdx > 0 ? driverSessionId.slice(colonIdx + 1) : driverSessionId;
    return this.createSession({
      sessionId: rawLookupId,
      cwd: opts.cwd,
      isolationMode: 'none',
      effectiveMode: archived.effectiveMode,
      sandbox: requestedSandbox,
      unrestrictedTurbo: opts.unrestrictedTurbo ?? archived.unrestrictedTurbo,
      driverProfile: archived.profile.id,
    });
  }

  async sendPrompt(opts: DriverSendPromptOpts): Promise<DriverSendPromptResult> {
    const session = this.#sessions.get(opts.driverSessionId);
    if (!session || session.disposed) {
      throw new Error(`Unknown or disposed agy-sdk session: ${opts.driverSessionId}`);
    }
    if (session.proc.closed) {
      throw new Error(
        `Python worker process for agy-sdk session "${opts.driverSessionId}" has already exited.`,
      );
    }

    const turnId = opts.turnId && opts.turnId.trim().length > 0 ? opts.turnId : randomUUID();
    const hasActiveTurn = session.activeTurns.size > 0;
    if (hasActiveTurn) {
      if (opts.steer === true && session.supportsSteer) {
        this.#dispatchPromptNow(session, turnId, opts.prompt, true);
        return {
          status: 'sent',
          turnId,
          queuedCount: session.promptQueue.length,
        };
      }
      session.promptQueue.push(createQueuedTurnRecord({ ...opts, turnId }));
      return {
        status: 'queued',
        turnId,
        queuedCount: session.promptQueue.length,
      };
    }

    this.#dispatchPromptNow(session, turnId, opts.prompt, false);
    return {
      status: 'sent',
      turnId,
      queuedCount: session.promptQueue.length,
    };
  }

  getTurnQueue(driverSessionId: string): QueuedTurnSummary[] {
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed) return [];
    return summarizeTurnQueue(session.promptQueue);
  }

  async cancelQueuedTurn(
    driverSessionId: string,
    turnId: string,
  ): Promise<{ cancelled: boolean }> {
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed) {
      return { cancelled: false };
    }
    const removed = cancelQueuedTurnInQueue(session.promptQueue, turnId);
    return { cancelled: removed !== undefined };
  }

  async updateControl(
    driverSessionId: string,
    _patch: DriverControlPatch,
  ): Promise<DriverUpdateControlResult> {
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed || session.proc.closed) {
      return {
        applied: false,
        fallbackRecommended: 'fork',
        reason: `agy-sdk session "${driverSessionId}" is not active; fork to create a new session with updated controls.`,
      };
    }
    return {
      applied: false,
      fallbackRecommended: 'fork',
      reason:
        'Antigravity Python SDK worker does not support live mid-session model or permission mode switching; fork the session instead.',
    };
  }

  async cancelTurn(driverSessionId: string, reason?: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed || session.proc.closed) return;

    for (const acc of session.activeTurns.values()) {
      acc.cancelled = true;
    }

    for (const [promptId, perm] of this.#pendingPermissions.entries()) {
      if (perm.driverSessionId === driverSessionId) {
        this.#pendingPermissions.delete(promptId);
        void this.#sendRpc(
          perm.proc,
          'worker/permission_response',
          {
            requestId: perm.requestId,
            sessionId: perm.rawSessionId,
            outcome: 'cancelled',
            ...(reason !== undefined ? { reason } : {}),
          },
          this.#rpcTimeoutMs,
        ).catch(() => {
          // ignore race on closing process
        });
      }
    }

    try {
      await this.#sendRpc(
        session.proc,
        'worker/cancel',
        {
          sessionId: session.rawSessionId,
          ...(reason !== undefined ? { reason } : {}),
        },
        this.#rpcTimeoutMs,
      );
    } catch {
      // process may already have exited
    }
  }

  async disposeSession(driverSessionId: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    this.#sessionArchive.delete(driverSessionId);
    if (!session) return;

    session.disposed = true;
    clearTurnQueueCleanly(session.promptQueue);
    this.#sessions.delete(driverSessionId);

    const proc = session.proc;
    proc.rawToHandleId.delete(session.rawSessionId);

    for (const [promptId, perm] of this.#pendingPermissions.entries()) {
      if (perm.driverSessionId === driverSessionId) {
        this.#pendingPermissions.delete(promptId);
        this.#writeMessage(perm.proc, {
          jsonrpc: '2.0',
          id: proc.nextRpcId++,
          method: 'worker/permission_response',
          params: {
            requestId: perm.requestId,
            sessionId: perm.rawSessionId,
            outcome: 'cancelled',
            reason: 'Session disposed',
          },
        });
      }
    }

    if (proc.rawToHandleId.size === 0) {
      await this.#terminateProcess(proc);
    } else if (!proc.closed) {
      void this.#sendRpc(
        proc,
        'worker/cancel',
        { sessionId: session.rawSessionId, reason: 'Session disposed' },
        this.#rpcTimeoutMs,
      ).catch(() => {
        // ignore race
      });
    }
  }

  async respondPermission(promptId: string, response: DriverPermissionResponse): Promise<void> {
    const pending = this.#pendingPermissions.get(promptId);
    if (!pending) {
      throw new Error(`No pending agy-sdk permission request for promptId "${promptId}".`);
    }
    this.#pendingPermissions.delete(promptId);

    if (pending.proc.closed) {
      return;
    }

    let chosenOptionId = response.optionId;
    if (!chosenOptionId && response.outcome !== 'cancelled') {
      const targetKind = response.outcome === 'allow' ? 'allow_once' : 'reject_once';
      const match = pending.options.find((o) => o.kind === targetKind);
      chosenOptionId =
        match?.optionId ?? (response.outcome === 'allow' ? 'allow_once' : 'reject_once');
    }

    await this.#sendRpc(
      pending.proc,
      'worker/permission_response',
      {
        requestId: pending.requestId,
        sessionId: pending.rawSessionId,
        outcome: response.outcome,
        ...(chosenOptionId !== undefined ? { optionId: chosenOptionId } : {}),
        ...(response.answerText !== undefined ? { answerText: response.answerText } : {}),
        ...(response.reason !== undefined ? { reason: response.reason } : {}),
      },
      this.#rpcTimeoutMs,
    );
  }

  onEvent(handler: (event: DriverEvent) => void): () => void {
    this.#eventHandlers.add(handler);
    return () => {
      this.#eventHandlers.delete(handler);
    };
  }

  onPermissionRequest(handler: (prompt: DriverPermissionPrompt) => void): () => void {
    this.#permissionHandlers.add(handler);
    return () => {
      this.#permissionHandlers.delete(handler);
    };
  }

  // -------------------------------------------------------------------------
  // Internal Subprocess & JSON-RPC 2.0 Machinery
  // -------------------------------------------------------------------------

  #spawnWorkerProcess(
    pythonPath: string,
    workerScriptPath: string,
    cwd: string,
    childEnv: NodeJS.ProcessEnv,
    secretsToRedact: readonly string[],
  ): SdkProcessHandle {
    const child = spawn(pythonPath, ['-u', workerScriptPath], {
      cwd,
      env: childEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
      detached: process.platform !== 'win32',
    });

    const proc: SdkProcessHandle = {
      id: randomUUID(),
      child,
      framer: new NdjsonFramer(),
      pendingRpcs: new Map(),
      rawToHandleId: new Map(),
      secretsToRedact,
      nextRpcId: 1,
      stderrTail: '',
      closed: false,
    };
    this.#processes.set(proc.id, proc);

    child.stderr.on('data', (chunk: Buffer) => {
      const safeChunk = redactAgySdkSecrets(chunk.toString('utf8'), proc.secretsToRedact);
      proc.stderrTail += safeChunk;
      if (proc.stderrTail.length > MAX_STDERR_TAIL_BYTES) {
        proc.stderrTail = proc.stderrTail.slice(-MAX_STDERR_TAIL_BYTES);
      }
    });

    child.stdout.on('data', (chunk: Buffer) => {
      let messages: unknown[];
      try {
        messages = proc.framer.push(chunk);
      } catch (err) {
        const msg = redactAgySdkSecrets(
          err instanceof Error ? err.message : String(err),
          proc.secretsToRedact,
        );
        proc.stderrTail += `\n[framer error] ${msg}`;
        return;
      }
      for (const raw of messages) {
        this.#handleIncomingMessage(proc, raw);
      }
    });

    const onProcessEnd = (code: number | null, signal: NodeJS.Signals | null, err?: Error) => {
      if (proc.closed) return;
      proc.closed = true;
      this.#processes.delete(proc.id);

      const rawExitMsg = err
        ? `agy-sdk Python worker error: ${err.message}`
        : `agy-sdk Python worker exited (code=${String(code)}, signal=${String(signal)})${proc.stderrTail.trim() ? `: ${proc.stderrTail.trim().slice(-400)}` : ''}`;
      const exitMsg = redactAgySdkSecrets(rawExitMsg, proc.secretsToRedact);

      for (const [id, pending] of proc.pendingRpcs.entries()) {
        if (pending.timer) clearTimeout(pending.timer);
        proc.pendingRpcs.delete(id);
        pending.reject(new Error(exitMsg));
      }

      for (const [promptId, perm] of this.#pendingPermissions.entries()) {
        if (perm.proc === proc) {
          this.#pendingPermissions.delete(promptId);
        }
      }

      const now = new Date().toISOString();
      for (const sid of [...proc.rawToHandleId.values()]) {
        const sess = this.#sessions.get(sid);
        if (sess && !sess.disposed) {
          for (const [turnId, acc] of sess.activeTurns.entries()) {
            sess.activeTurns.delete(turnId);
            if (!acc.settled) {
              acc.settled = true;
              if (acc.cancelled) {
                this.#emitEvent({
                  type: 'turn.cancelled',
                  driverSessionId: sid,
                  turnId,
                  reason: exitMsg,
                  timestamp: now,
                });
              } else {
                this.#emitEvent({
                  type: 'turn.failed',
                  driverSessionId: sid,
                  turnId,
                  error: exitMsg,
                  timestamp: now,
                });
              }
            }
          }
          this.#emitEvent({
            type: 'session.exited',
            driverSessionId: sid,
            code,
            signal,
            timestamp: now,
          });
        }
      }
    };

    child.once('error', (err) => onProcessEnd(null, null, err));
    child.once('exit', (code, signal) => onProcessEnd(code, signal));

    return proc;
  }

  #dispatchPromptNow(
    session: SdkSessionEntry,
    turnId: string,
    prompt: string,
    steer: boolean,
  ): void {
    const acc: TurnAccumulator = {
      turnId,
      text: '',
      modifiedFiles: new Map(),
      nonMutatingPaths: new Set(),
      startedEmitted: false,
      settled: false,
      cancelled: false,
    };
    session.activeTurns.set(turnId, acc);
    session.currentTurnId = turnId;

    const method = steer ? 'worker/steer' : 'worker/prompt';
    void this.#sendRpc(
      session.proc,
      method,
      {
        sessionId: session.rawSessionId,
        turnId,
        prompt,
      },
      this.#rpcTimeoutMs,
    ).catch((err) => {
      if (acc.settled || session.disposed) return;
      acc.settled = true;
      session.activeTurns.delete(turnId);
      if (session.currentTurnId === turnId) {
        session.currentTurnId = session.activeTurns.keys().next().value ?? null;
      }
      const message = redactAgySdkSecrets(
        err instanceof Error ? err.message : String(err),
        session.proc.secretsToRedact,
      );
      if (acc.cancelled) {
        this.#emitEvent({
          type: 'turn.cancelled',
          driverSessionId: session.driverSessionId,
          turnId,
          reason: message,
          timestamp: new Date().toISOString(),
        });
      } else {
        this.#emitEvent({
          type: 'turn.failed',
          driverSessionId: session.driverSessionId,
          turnId,
          error: message,
          timestamp: new Date().toISOString(),
        });
      }
      this.#drainPromptQueue(session);
    });
  }

  #drainPromptQueue(session: SdkSessionEntry): void {
    if (session.disposed || session.proc.closed) return;
    if (session.activeTurns.size > 0) return;
    const next = session.promptQueue.shift();
    if (!next) return;
    this.#dispatchPromptNow(session, next.turnId, next.prompt, false);
  }

  #writeMessage(proc: SdkProcessHandle, msg: unknown): void {
    if (proc.closed || proc.child.stdin.destroyed || !proc.child.stdin.writable) return;
    proc.child.stdin.write(encodeNdjsonLine(msg));
  }

  #sendRpc(
    proc: SdkProcessHandle,
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
  ): Promise<unknown> {
    return new Promise((resolvePromise, rejectPromise) => {
      if (proc.closed || proc.child.stdin.destroyed || !proc.child.stdin.writable) {
        rejectPromise(new Error(`Cannot send agy-sdk RPC "${method}": worker process is closed.`));
        return;
      }

      const id = proc.nextRpcId;
      proc.nextRpcId += 1;

      let timer: NodeJS.Timeout | null = null;
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          proc.pendingRpcs.delete(id);
          rejectPromise(new Error(`agy-sdk RPC "${method}" timed out after ${timeoutMs}ms.`));
        }, timeoutMs);
        timer.unref();
      }

      proc.pendingRpcs.set(id, {
        method,
        resolve: resolvePromise,
        reject: rejectPromise,
        timer,
      });

      this.#writeMessage(proc, {
        jsonrpc: '2.0',
        id,
        method,
        params,
      });
    });
  }

  #handleIncomingMessage(proc: SdkProcessHandle, raw: unknown): void {
    const msg = asRecord(raw);
    if (!msg) return;

    const hasId = typeof msg['id'] === 'number' || typeof msg['id'] === 'string';
    const hasMethod = typeof msg['method'] === 'string';

    // 1. JSON-RPC Response to an outgoing request
    if (hasId && !hasMethod) {
      const idNum = typeof msg['id'] === 'number' ? msg['id'] : Number(msg['id']);
      const pending = proc.pendingRpcs.get(idNum);
      if (!pending) return;
      if (pending.timer) clearTimeout(pending.timer);
      proc.pendingRpcs.delete(idNum);

      const errObj = asRecord(msg['error']);
      if (errObj) {
        const rawErr =
          typeof errObj['message'] === 'string' ? errObj['message'] : JSON.stringify(errObj);
        pending.reject(new Error(redactAgySdkSecrets(rawErr, proc.secretsToRedact)));
      } else {
        pending.resolve(msg['result']);
      }
      return;
    }

    // 2. Inbound JSON-RPC Notification from Python worker
    if (!hasId && hasMethod) {
      const method = msg['method'] as string;
      const params = asRecord(msg['params']) ?? {};
      if (method === 'worker/event' && typeof params['type'] === 'string') {
        this.#handleWorkerNotification(proc, params['type'], params);
      } else {
        this.#handleWorkerNotification(proc, method, params);
      }
    }
  }

  #handleWorkerNotification(
    proc: SdkProcessHandle,
    eventType: string,
    params: Record<string, unknown>,
  ): void {
    const rawSessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : '';
    const driverSessionId =
      (rawSessionId ? proc.rawToHandleId.get(rawSessionId) : undefined) ??
      proc.rawToHandleId.values().next().value ??
      '';
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed) return;

    const turnId =
      typeof params['turnId'] === 'string' && params['turnId'].trim()
        ? params['turnId'].trim()
        : session.currentTurnId ?? 'unknown-turn';
    const acc = session.activeTurns.get(turnId);
    const timestamp =
      typeof params['timestamp'] === 'string' && params['timestamp'].trim()
        ? params['timestamp'].trim()
        : new Date().toISOString();

    if (eventType === 'turn.started') {
      if (acc) {
        if (acc.startedEmitted) return;
        acc.startedEmitted = true;
      }
      this.#emitEvent({
        type: 'turn.started',
        driverSessionId,
        turnId,
        timestamp,
      });
      return;
    }

    if (eventType === 'turn.delta') {
      const rawText = typeof params['text'] === 'string' ? params['text'] : '';
      if (!rawText) return;
      const channel: 'thought' | 'message' =
        params['channel'] === 'thought' ? 'thought' : 'message';
      const text = redactAgySdkSecrets(rawText, proc.secretsToRedact);
      if (channel === 'message' && acc && acc.text.length < 512 * 1024) {
        acc.text = (acc.text + rawText).slice(0, 512 * 1024);
      }
      this.#emitEvent({
        type: 'turn.delta',
        driverSessionId,
        turnId,
        text,
        channel,
        timestamp,
      });
      return;
    }

    if (eventType === 'turn.tool_call') {
      const toolCallId =
        typeof params['toolCallId'] === 'string' && params['toolCallId'].trim()
          ? params['toolCallId'].trim()
          : randomUUID();
      const toolName =
        typeof params['toolName'] === 'string' && params['toolName'].trim()
          ? params['toolName'].trim()
          : 'tool';
      const rawStatus = typeof params['status'] === 'string' ? params['status'] : 'started';
      const status: 'started' | 'in_progress' | 'completed' | 'failed' =
        rawStatus === 'completed' || rawStatus === 'done'
          ? 'completed'
          : rawStatus === 'failed' || rawStatus === 'error'
            ? 'failed'
            : rawStatus === 'in_progress'
              ? 'in_progress'
              : 'started';
      const summary =
        typeof params['summary'] === 'string'
          ? redactAgySdkSecrets(params['summary'], proc.secretsToRedact)
          : undefined;
      const rawSubagentId =
        typeof params['subagentId'] === 'string' && params['subagentId'].trim()
          ? redactAgySdkSecrets(params['subagentId'].trim(), proc.secretsToRedact).slice(0, 128)
          : undefined;
      const sourceAgent: 'primary' | 'subagent' =
        params['sourceAgent'] === 'subagent' || rawSubagentId !== undefined
          ? 'subagent'
          : 'primary';
      const rawAffectedPaths = Array.isArray(params['affectedPaths'])
        ? params['affectedPaths'].filter((p): p is string => typeof p === 'string' && p.length > 0)
        : [];
      const dedupedPaths =
        rawAffectedPaths.length > 0
          ? dedupeAffectedPaths(rawAffectedPaths, this.#platform)
          : [];
      const affectedPaths = dedupedPaths.length > 0 ? dedupedPaths : undefined;
      if (affectedPaths && acc) {
        const mutating = isMutatingToolName(toolName);
        for (const p of affectedPaths) {
          const key = canonicalAffectedPathKey(p, this.#platform);
          if (mutating) {
            acc.nonMutatingPaths.delete(key);
            if (!acc.modifiedFiles.has(key)) {
              acc.modifiedFiles.set(key, p);
            }
          } else if (!acc.modifiedFiles.has(key)) {
            acc.nonMutatingPaths.add(key);
          }
        }
      }

      this.#emitEvent({
        type: 'turn.tool_call',
        driverSessionId,
        turnId,
        toolCallId,
        toolName,
        status,
        sourceAgent,
        ...(rawSubagentId !== undefined ? { subagentId: rawSubagentId } : {}),
        ...(summary !== undefined ? { summary } : {}),
        ...(affectedPaths !== undefined && affectedPaths.length > 0 ? { affectedPaths } : {}),
        timestamp,
      });
      return;
    }

    if (eventType === 'turn.diff') {
      const rawPath = typeof params['path'] === 'string' ? params['path'] : 'unknown';
      const normalizedDiffPath =
        rawPath !== 'unknown' ? normalizeAffectedPath(rawPath, this.#platform) : null;
      const path =
        normalizedDiffPath !== null && isPlatformNormalizedPathCandidate(rawPath)
          ? normalizedDiffPath
          : rawPath;
      const diff =
        typeof params['diff'] === 'string'
          ? redactAgySdkSecrets(params['diff'], proc.secretsToRedact)
          : '';
      if (acc && normalizedDiffPath !== null) {
        const key = canonicalAffectedPathKey(normalizedDiffPath, this.#platform);
        acc.nonMutatingPaths.delete(key);
        if (!acc.modifiedFiles.has(key)) {
          acc.modifiedFiles.set(key, path);
        }
      }
      this.#emitEvent({
        type: 'turn.diff',
        driverSessionId,
        turnId,
        path,
        diff,
        timestamp,
      });
      return;
    }

    if (eventType === 'permission.request') {
      this.#handlePermissionRequest(proc, session, turnId, params);
      return;
    }

    if (eventType === 'turn.completed') {
      if (acc) {
        if (acc.settled) return;
        acc.settled = true;
      }
      session.activeTurns.delete(turnId);
      if (session.currentTurnId === turnId) {
        session.currentTurnId = session.activeTurns.keys().next().value ?? null;
      }

      const paramText = typeof params['text'] === 'string' ? params['text'] : '';
      const rawCompletedText = acc && acc.text.length > 0 ? acc.text : paramText;
      const text = redactAgySdkSecrets(rawCompletedText, proc.secretsToRedact);
      const stopReason = typeof params['stopReason'] === 'string' ? params['stopReason'] : undefined;
      const mergedByKey = new Map<string, string>(acc ? acc.modifiedFiles : []);
      if (Array.isArray(params['modifiedFiles'])) {
        for (const f of params['modifiedFiles']) {
          if (typeof f !== 'string' || !f.trim()) continue;
          const normalized = normalizeAffectedPath(f, this.#platform);
          if (normalized === null) continue;
          const key = canonicalAffectedPathKey(normalized, this.#platform);
          if (acc?.nonMutatingPaths.has(key) && !mergedByKey.has(key)) {
            continue;
          }
          if (!mergedByKey.has(key)) {
            mergedByKey.set(key, isPlatformNormalizedPathCandidate(f) ? normalized : f.trim());
          }
        }
      }

      this.#emitEvent({
        type: 'turn.completed',
        driverSessionId,
        turnId,
        text,
        ...(stopReason !== undefined ? { stopReason } : {}),
        modifiedFiles: [...mergedByKey.values()].sort(),
        timestamp,
      });
      this.#drainPromptQueue(session);
      return;
    }

    if (eventType === 'turn.failed') {
      if (acc) {
        if (acc.settled) return;
        acc.settled = true;
      }
      session.activeTurns.delete(turnId);
      if (session.currentTurnId === turnId) {
        session.currentTurnId = session.activeTurns.keys().next().value ?? null;
      }

      const rawError = typeof params['error'] === 'string' ? params['error'] : 'Unknown worker error';
      const error = redactAgySdkSecrets(rawError, proc.secretsToRedact);
      this.#emitEvent({
        type: 'turn.failed',
        driverSessionId,
        turnId,
        error,
        timestamp,
      });
      this.#drainPromptQueue(session);
      return;
    }

    if (eventType === 'turn.cancelled') {
      if (acc) {
        if (acc.settled) return;
        acc.settled = true;
      }
      session.activeTurns.delete(turnId);
      if (session.currentTurnId === turnId) {
        session.currentTurnId = session.activeTurns.keys().next().value ?? null;
      }

      const reason =
        typeof params['reason'] === 'string'
          ? redactAgySdkSecrets(params['reason'], proc.secretsToRedact)
          : undefined;
      this.#emitEvent({
        type: 'turn.cancelled',
        driverSessionId,
        turnId,
        ...(reason !== undefined ? { reason } : {}),
        timestamp,
      });
      this.#drainPromptQueue(session);
    }
  }

  #handlePermissionRequest(
    proc: SdkProcessHandle,
    session: SdkSessionEntry,
    turnId: string,
    params: Record<string, unknown>,
  ): void {
    const requestId =
      typeof params['requestId'] === 'string' && params['requestId'].trim()
        ? params['requestId'].trim()
        : randomUUID();
    const kind: 'tool_permission' | 'elicitation' =
      params['kind'] === 'elicitation' ? 'elicitation' : 'tool_permission';
    const sourceAgent: 'primary' | 'subagent' =
      params['sourceAgent'] === 'subagent' ||
      params['subagent'] === true ||
      (typeof params['subagentId'] === 'string' && params['subagentId'].trim().length > 0)
        ? 'subagent'
        : 'primary';
    const toolName =
      typeof params['toolName'] === 'string' && params['toolName'].trim()
        ? params['toolName'].trim()
        : 'tool';
    const toolSummary =
      typeof params['toolSummary'] === 'string' && params['toolSummary'].trim()
        ? redactAgySdkSecrets(params['toolSummary'].trim(), proc.secretsToRedact)
        : toolName;
    const rawPreview = typeof params['argumentsPreview'] === 'string' ? params['argumentsPreview'] : '';
    const argumentsPreview = redactAgySdkSecrets(
      rawPreview.length > MAX_ARGUMENTS_PREVIEW_CHARS
        ? `${rawPreview.slice(0, MAX_ARGUMENTS_PREVIEW_CHARS - 3)}...`
        : rawPreview,
      proc.secretsToRedact,
    );
    const commandLine =
      typeof params['commandLine'] === 'string' && params['commandLine'].trim()
        ? redactAgySdkSecrets(params['commandLine'].trim(), proc.secretsToRedact)
        : undefined;
    const rawPermAffectedPaths = Array.isArray(params['affectedPaths'])
      ? params['affectedPaths'].filter((p): p is string => typeof p === 'string' && p.length > 0)
      : [];
    const preservedPermAffectedPaths =
      rawPermAffectedPaths.length > 0
        ? normalizePermissionAffectedPaths(rawPermAffectedPaths, this.#platform)
        : [];
    const affectedPaths =
      preservedPermAffectedPaths.length > 0 ? preservedPermAffectedPaths : undefined;
    const options = normalizePermissionOptions(params['options']);

    // Fail closed if no permission handler is attached
    if (this.#permissionHandlers.size === 0) {
      const rejectOpt = options.find((o) => o.kind === 'reject_once')?.optionId ?? 'reject_once';
      void this.#sendRpc(
        proc,
        'worker/permission_response',
        {
          requestId,
          sessionId: session.rawSessionId,
          outcome: 'deny',
          optionId: rejectOpt,
          reason: 'No permission handler attached.',
        },
        this.#rpcTimeoutMs,
      ).catch(() => {
        // ignore race
      });
      return;
    }

    const promptId = randomUUID();
    const prompt: DriverPermissionPrompt = {
      promptId,
      driverSessionId: session.driverSessionId,
      turnId,
      kind,
      sourceAgent,
      toolName,
      toolSummary,
      argumentsPreview,
      ...(commandLine !== undefined ? { commandLine } : {}),
      ...(affectedPaths !== undefined && affectedPaths.length > 0 ? { affectedPaths } : {}),
      options,
    };

    this.#pendingPermissions.set(promptId, {
      promptId,
      requestId,
      rawSessionId: session.rawSessionId,
      driverSessionId: session.driverSessionId,
      proc,
      options,
    });

    for (const handler of this.#permissionHandlers) {
      try {
        handler(prompt);
      } catch {
        // isolate listener failure
      }
    }
  }

  #emitEvent(event: DriverEvent): void {
    for (const handler of this.#eventHandlers) {
      try {
        handler(event);
      } catch {
        // isolate listener failure
      }
    }
  }

  async #terminateProcess(proc: SdkProcessHandle): Promise<void> {
    const pid = proc.child.pid;
    if (proc.closed || pid === undefined) {
      this.#processes.delete(proc.id);
      return;
    }

    await reapProcessTree({
      pid,
      graceMs: this.#reapGraceMs,
      sendCancel: () => {
        if (!proc.closed) {
          this.#writeMessage(proc, {
            jsonrpc: '2.0',
            id: proc.nextRpcId++,
            method: 'worker/shutdown',
            params: { reason: 'Driver shutdown' },
          });
        }
        try {
          proc.child.stdin.end();
        } catch {
          // ignore
        }
      },
    });

    proc.closed = true;
    this.#processes.delete(proc.id);
  }
}
