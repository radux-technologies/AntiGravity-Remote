import { execFile, spawn, type ChildProcessByStdio } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { basename } from 'node:path';
import type { Readable, Writable } from 'node:stream';
import {
  dedupeAffectedPaths,
  encodeNdjsonLine,
  isMutatingToolName,
  NdjsonFramer,
  normalizeAffectedPath,
  normalizePermissionAffectedPaths,
  type DriverCapability,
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

const FORBIDDEN_FLAG = '--dangerously-skip-permissions';
const MAX_STDERR_TAIL_BYTES = 8 * 1024;
const MAX_ARGUMENTS_PREVIEW_CHARS = 4096;
const MAX_TOOL_CALL_MUTATING_CACHE = 512;
const AGY_ACP_BASE_CAPABILITIES: readonly DriverCapability[] = [
  'fork',
  'cancel',
  'diffs',
  'subagent_approvals',
  'sandbox',
];

export type AgyAcpExecFileFn = (
  binary: string,
  args: readonly string[],
  options: {
    readonly windowsHide: boolean;
    readonly encoding: 'utf8';
    readonly timeout: number;
  },
) => Promise<{ readonly stdout: string; readonly stderr?: string | undefined }>;

export interface AgyAcpDriverOptions {
  readonly agyBinary?: string | undefined;
  readonly acpSubcommandArgs?: readonly string[] | undefined;
  readonly extraArgs?: readonly string[] | undefined;
  readonly rpcTimeoutMs?: number | undefined;
  readonly healthCheckTimeoutMs?: number | undefined;
  readonly reapGraceMs?: number | undefined;
  readonly driverVersion?: string | undefined;
  readonly execFileImpl?: AgyAcpExecFileFn | undefined;
  readonly platform?: NodeJS.Platform | undefined;
}

export interface BuildAgyAcpSpawnArgsInput {
  readonly agyBinary: string;
  readonly acpSubcommandArgs?: readonly string[] | undefined;
  readonly extraArgs?: readonly string[] | undefined;
  readonly sandbox: boolean;
  readonly unrestrictedTurbo?: boolean | undefined;
  readonly agentName?: string | undefined;
  readonly additionalDirs?: readonly string[] | undefined;
}

function isLikelyAgyBinary(binary: string): boolean {
  const base = basename(binary).toLowerCase();
  return base === 'agy' || base === 'agy.exe' || base === 'agy.cmd';
}

/**
 * Constructs spawn arguments for `agy acp` (or a mock ACP executable in tests).
 *
 * CRITICAL SECURITY INVARIANT:
 * - When `opts.unrestrictedTurbo === true` AND `opts.sandbox === false`: omits `--sandbox`
 *   AND passes `--dangerously-skip-permissions`.
 * - In ALL other cases (`opts.unrestrictedTurbo !== true` or `opts.sandbox !== false`):
 *   STRICTLY FORBIDS `--dangerously-skip-permissions` in `extraArgs` (throws immediately)
 *   and defaults `--sandbox` ON unless `opts.sandbox === false`.
 */
export function buildAgyAcpSpawnArgs(opts: BuildAgyAcpSpawnArgsInput): string[] {
  const subArgs =
    opts.acpSubcommandArgs !== undefined
      ? [...opts.acpSubcommandArgs]
      : isLikelyAgyBinary(opts.agyBinary)
        ? ['acp', '--process-per-session']
        : [];
  const extra = opts.extraArgs ? [...opts.extraArgs] : [];

  const allowUnrestrictedSkip = opts.unrestrictedTurbo === true && opts.sandbox === false;
  const combined = [...subArgs, ...extra];

  if (allowUnrestrictedSkip) {
    if (!combined.includes(FORBIDDEN_FLAG)) {
      combined.push(FORBIDDEN_FLAG);
    }
  } else if (opts.sandbox !== false && !combined.includes('--sandbox')) {
    combined.push('--sandbox');
  }
  if (opts.agentName !== undefined) {
    const trimmedAgent = opts.agentName.trim();
    if (!trimmedAgent || trimmedAgent.startsWith('-') || /[\0\r\n]/.test(trimmedAgent)) {
      throw new Error('Invalid agentName: leading dash or control characters are forbidden.');
    }
    combined.push('--agent', trimmedAgent);
  }
  if (opts.additionalDirs) {
    for (const dir of opts.additionalDirs) {
      const trimmedDir = dir.trim();
      if (!trimmedDir || trimmedDir.startsWith('-') || /[\0\r\n]/.test(trimmedDir)) {
        throw new Error('Invalid additionalDir: leading dash or control characters are forbidden.');
      }
      combined.push('--add-dir', trimmedDir);
    }
  }

  if (!allowUnrestrictedSkip) {
    for (const arg of combined) {
      const lowerArg = arg.toLowerCase();
      if (
        arg === FORBIDDEN_FLAG ||
        arg.startsWith(`${FORBIDDEN_FLAG}=`) ||
        lowerArg === '--dangerously_skip_permissions' ||
        lowerArg.startsWith('--dangerously_skip_permissions=')
      ) {
        throw new Error(
          `Security invariant violation: "${FORBIDDEN_FLAG}" is strictly forbidden in AgyAcpDriver.`,
        );
      }
    }
  }
  return combined;
}

interface PendingRpc {
  readonly method: string;
  readonly resolve: (result: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout | null;
}

interface AcpProcessHandle {
  readonly id: string;
  readonly child: ChildProcessByStdio<Writable, Readable, Readable>;
  readonly framer: NdjsonFramer;
  readonly pendingRpcs: Map<number, PendingRpc>;
  /** Maps subprocess-local ACP sessionId -> globally unique driver handleId */
  readonly rawToHandleId: Map<string, string>;
  readonly spawnArgs: readonly string[];
  nextRpcId: number;
  stderrTail: string;
  closed: boolean;
  initCapabilities: {
    version: string;
    supportsSteer: boolean;
    supportsFork: boolean;
    supportsLoad: boolean;
    supportsResume: boolean;
    supportedModes: string[];
  };
}

type QueuedPrompt = QueuedTurnRecord;

interface TurnAccumulator {
  readonly turnId: string;
  text: string;
  readonly modifiedFiles: Set<string>;
  cancelled: boolean;
}

interface AcpSessionEntry {
  /** Globally unique handle returned to HostDaemon as `driverSessionId` */
  readonly driverSessionId: string;
  /** Subprocess-local sessionId spoken over ACP JSON-RPC stdio */
  readonly rawAcpSessionId: string;
  readonly proc: AcpProcessHandle;
  readonly cwd: string;
  readonly sandbox: boolean;
  readonly unrestrictedTurbo: boolean;
  readonly supportedModes: readonly string[];
  readonly supportsSteer: boolean;
  readonly supportsFork: boolean;
  readonly promptQueue: QueuedPrompt[];
  readonly activeTurns: Map<string, TurnAccumulator>;
  readonly toolCallInfoById: Map<string, { readonly toolName: string; readonly isMutating: boolean }>;
  currentTurnId: string | null;
  disposed: boolean;
}

interface PendingPermissionEntry {
  readonly promptId: string;
  readonly proc: AcpProcessHandle;
  readonly rpcId: string | number;
  readonly driverSessionId: string;
  readonly options: readonly DriverPermissionOption[];
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function extractModeStrings(raw: unknown): string[] {
  const out: string[] = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === 'string' && item.trim()) {
        out.push(item.trim());
      } else {
        const rec = asRecord(item);
        const id = rec?.['id'] ?? rec?.['modeId'] ?? rec?.['name'];
        if (typeof id === 'string' && id.trim()) {
          out.push(id.trim());
        }
      }
    }
    return [...new Set(out)];
  }
  const rec = asRecord(raw);
  if (rec) {
    if (Array.isArray(rec['availableModes'])) {
      return extractModeStrings(rec['availableModes']);
    }
    if (Array.isArray(rec['modes'])) {
      return extractModeStrings(rec['modes']);
    }
  }
  return out;
}

function extractBooleanCapability(obj: Record<string, unknown> | null, keys: readonly string[]): boolean {
  if (!obj) return false;
  for (const key of keys) {
    const val = obj[key];
    if (val === true) return true;
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      const nested = val as Record<string, unknown>;
      if (nested['supported'] !== false && nested['enabled'] !== false) {
        return true;
      }
    }
  }
  return false;
}

function collectRawAffectedPaths(toolCall: Record<string, unknown> | null): string[] {
  if (!toolCall) return [];
  const rawPaths: string[] = [];
  const addPath = (p: unknown) => {
    if (typeof p === 'string' && (p.trim().length > 0 || p.includes('\0'))) {
      rawPaths.push(p.includes('\0') ? p : p.trim());
    }
  };

  if (Array.isArray(toolCall['affectedPaths'])) {
    for (const p of toolCall['affectedPaths']) addPath(p);
  }
  if (Array.isArray(toolCall['locations'])) {
    for (const loc of toolCall['locations']) {
      if (typeof loc === 'string') {
        addPath(loc);
      } else {
        const rec = asRecord(loc);
        const pathVal = rec?.['path'];
        const uriVal = rec?.['uri'];
        addPath(pathVal);
        if (typeof uriVal === 'string' && uriVal !== pathVal) {
          addPath(uriVal);
        }
      }
    }
  }
  const rawInput = asRecord(toolCall['rawInput'] ?? toolCall['arguments'] ?? toolCall['input']);
  if (rawInput) {
    for (const field of [
      'path',
      'Path',
      'filePath',
      'file_path',
      'targetFile',
      'TargetFile',
      'cwd',
      'Cwd',
      'directory',
    ]) {
      addPath(rawInput[field]);
    }
    for (const listField of ['paths', 'files', 'affectedPaths']) {
      if (Array.isArray(rawInput[listField])) {
        for (const p of rawInput[listField]) addPath(p);
      }
    }
  }
  return rawPaths;
}

/**
 * Extracts normalized, scratch-filtered target paths strictly for telemetry
 * (`turn.tool_call.affectedPaths`) and `modifiedFiles` reporting.
 */
function extractAffectedPaths(
  toolCall: Record<string, unknown> | null,
  platform: NodeJS.Platform = process.platform,
): string[] | undefined {
  const rawPaths = collectRawAffectedPaths(toolCall);
  const deduped = dedupeAffectedPaths(rawPaths, platform);
  return deduped.length > 0 ? deduped : undefined;
}

/**
 * Authorization-safe target path extractor strictly for `#handlePermissionRequest`.
 * Preserves EVERY raw reported path (never dropping `.gemini/.../*.log`, `.system_generated/...`,
 * malformed URIs, or NUL-containing paths) so `evaluatePermissionRequest` / workspace jail
 * checks can explicitly deny or escalate them.
 */
function extractPermissionAffectedPaths(
  toolCall: Record<string, unknown> | null,
  platform: NodeJS.Platform = process.platform,
): string[] | undefined {
  const rawPaths = collectRawAffectedPaths(toolCall);
  const preserved = normalizePermissionAffectedPaths(rawPaths, platform);
  return preserved.length > 0 ? preserved : undefined;
}

function extractCommandLine(toolCall: Record<string, unknown> | null): string | undefined {
  if (!toolCall) return undefined;
  for (const k of ['commandLine', 'command']) {
    if (typeof toolCall[k] === 'string' && (toolCall[k] as string).trim()) {
      return (toolCall[k] as string).trim();
    }
  }
  const rawInput = asRecord(toolCall['rawInput'] ?? toolCall['arguments'] ?? toolCall['input']);
  if (rawInput) {
    for (const k of ['commandLine', 'CommandLine', 'command', 'cmd']) {
      if (typeof rawInput[k] === 'string' && (rawInput[k] as string).trim()) {
        return (rawInput[k] as string).trim();
      }
    }
  }
  return undefined;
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
      if (!optionId) continue;
      const label =
        typeof rec['name'] === 'string'
          ? rec['name']
          : typeof rec['label'] === 'string'
            ? rec['label']
            : optionId;
      const rawKind = typeof rec['kind'] === 'string' ? rec['kind'] : '';
      let kind: DriverPermissionOption['kind'] = 'reject_once';
      if (rawKind === 'allow_once' || rawKind === 'allow_always' || rawKind === 'allow') {
        kind = 'allow_once';
      } else if (rawKind === 'custom_answer' || rawKind === 'answer') {
        kind = 'custom_answer';
      }
      out.push({ optionId, label, kind });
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

function safeArgumentsPreview(toolCall: Record<string, unknown> | null): string {
  if (!toolCall) return '';
  const rawInput = toolCall['rawInput'] ?? toolCall['arguments'] ?? toolCall['input'];
  if (rawInput === undefined) return '';
  let str: string;
  if (typeof rawInput === 'string') {
    str = rawInput;
  } else {
    try {
      str = JSON.stringify(rawInput);
    } catch {
      str = String(rawInput);
    }
  }
  return str.length > MAX_ARGUMENTS_PREVIEW_CHARS
    ? `${str.slice(0, MAX_ARGUMENTS_PREVIEW_CHARS - 3)}...`
    : str;
}

export class AgyAcpDriver implements HostDriver {
  readonly kind = 'agy-acp' as const;

  readonly #agyBinary: string;
  readonly #acpSubcommandArgs: readonly string[] | undefined;
  readonly #extraArgs: readonly string[] | undefined;
  readonly #rpcTimeoutMs: number;
  readonly #healthCheckTimeoutMs: number;
  readonly #reapGraceMs: number;
  readonly #execFileImpl: AgyAcpExecFileFn | undefined;
  readonly #platform: NodeJS.Platform;
  #detectedVersion: string;
  #available = true;
  #started = false;

  readonly #processes = new Map<string, AcpProcessHandle>();
  readonly #sessions = new Map<string, AcpSessionEntry>();
  readonly #pendingPermissions = new Map<string, PendingPermissionEntry>();
  readonly #eventHandlers = new Set<(event: DriverEvent) => void>();
  readonly #permissionHandlers = new Set<(prompt: DriverPermissionPrompt) => void>();

  constructor(opts: AgyAcpDriverOptions = {}) {
    this.#agyBinary = opts.agyBinary ?? 'agy';
    this.#acpSubcommandArgs = opts.acpSubcommandArgs;
    this.#extraArgs = opts.extraArgs;
    this.#rpcTimeoutMs = opts.rpcTimeoutMs ?? 30_000;
    this.#healthCheckTimeoutMs = opts.healthCheckTimeoutMs ?? 15_000;
    this.#reapGraceMs = opts.reapGraceMs ?? 2_000;
    this.#execFileImpl = opts.execFileImpl;
    this.#platform = opts.platform ?? process.platform;
    this.#detectedVersion = opts.driverVersion ?? '9.0.2';
  }

  async start(): Promise<void> {
    this.#started = true;
    const health = await this.healthCheck();
    this.#available = health.ok;
    if (health.version) {
      this.#detectedVersion = health.version;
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
      await this.#terminateProcess(proc, undefined);
    }
    this.#processes.clear();
    this.#sessions.clear();
    this.#pendingPermissions.clear();
  }

  async healthCheck(): Promise<DriverHealth> {
    const capabilities: DriverCapability[] = [...AGY_ACP_BASE_CAPABILITIES];

    if (!isLikelyAgyBinary(this.#agyBinary)) {
      const ok = this.#agyBinary === process.execPath || existsSync(this.#agyBinary);
      return {
        ok,
        version: this.#detectedVersion,
        capabilities,
        details: ok ? `Configured ACP executable: ${this.#agyBinary}` : `Binary not found: ${this.#agyBinary}`,
      };
    }

    const runVersionProbe = (): Promise<string> => {
      if (this.#execFileImpl) {
        return this.#execFileImpl(this.#agyBinary, ['--version'], {
          windowsHide: true,
          encoding: 'utf8',
          timeout: this.#healthCheckTimeoutMs,
        }).then((res) => String(res.stdout ?? '').trim());
      }
      return new Promise((resolvePromise, rejectPromise) => {
        execFile(
          this.#agyBinary,
          ['--version'],
          {
            windowsHide: true,
            encoding: 'utf8',
            timeout: this.#healthCheckTimeoutMs,
          },
          (err, stdout) => {
            if (err) {
              rejectPromise(err);
              return;
            }
            resolvePromise(String(stdout ?? '').trim());
          },
        );
      });
    };

    const isProbeTimeout = (err: unknown): boolean => {
      if (!err || typeof err !== 'object') return false;
      const rec = err as { killed?: unknown; code?: unknown; message?: unknown };
      if (rec.killed === true) return true;
      if (rec.code === 'ETIMEDOUT') return true;
      return typeof rec.message === 'string' && /ETIMEDOUT|timed?\s*out/i.test(rec.message);
    };

    try {
      let out: string;
      try {
        out = await runVersionProbe();
      } catch (firstErr) {
        if (!isProbeTimeout(firstErr)) throw firstErr;
        // Retry once on cold-start timeout before declaring agy-acp unavailable.
        out = await runVersionProbe();
      }
      const firstLine = out.split(/\r?\n/)[0]?.trim() || this.#detectedVersion;
      this.#detectedVersion = firstLine;
      this.#available = true;
      return { ok: true, version: firstLine, capabilities };
    } catch (err) {
      this.#available = false;
      return {
        ok: false,
        version: this.#detectedVersion,
        capabilities,
        details: err instanceof Error ? err.message : String(err),
      };
    }
  }

  getDescriptor(): DriverDescriptor {
    return {
      kind: 'agy-acp',
      version: this.#detectedVersion,
      available: this.#available,
      capabilities: [...AGY_ACP_BASE_CAPABILITIES],
      supportsModelSwitch: false,
      supportsModeSwitch: false,
    };
  }

  /**
   * Returns the exact spawn args used for a given session (for auditing & unit verification).
   */
  getSessionSpawnArgs(driverSessionId: string): readonly string[] | undefined {
    return this.#sessions.get(driverSessionId)?.proc.spawnArgs;
  }

  async createSession(opts: DriverCreateSessionOpts): Promise<DriverCreateSessionResult> {
    if (!this.#started) {
      this.#started = true;
    }

    const effectiveSandbox = opts.sandbox !== false;
    const effectiveUnrestricted = opts.unrestrictedTurbo === true && opts.sandbox === false;

    // If forking from a live session in this driver, reuse its ACP process only if security posture matches
    const parentSession = opts.forkFromDriverSessionId
      ? this.#sessions.get(opts.forkFromDriverSessionId)
      : undefined;
    if (
      parentSession &&
      (parentSession.sandbox !== effectiveSandbox ||
        parentSession.unrestrictedTurbo !== effectiveUnrestricted)
    ) {
      throw new Error(
        'Security refusal: cannot fork ACP session into a different sandbox or unrestrictedTurbo posture.',
      );
    }

    let proc: AcpProcessHandle;
    let newlySpawned = false;
    if (parentSession && !parentSession.proc.closed) {
      proc = parentSession.proc;
    } else {
      proc = await this.#spawnAndInitialize(opts.cwd, {
        sandbox: opts.sandbox,
        unrestrictedTurbo: opts.unrestrictedTurbo,
        agentName: opts.agentName,
        additionalDirs: opts.additionalDirs,
        env: opts.env,
      });
      newlySpawned = true;
    }

    try {
      let responseRaw: unknown;
      if (opts.forkFromDriverSessionId) {
        const rawParentId = parentSession?.rawAcpSessionId ?? opts.forkFromDriverSessionId;
        const forkParams: Record<string, unknown> = {
          sessionId: rawParentId,
          cwd: opts.cwd,
          mcpServers: [],
          ...(opts.model !== undefined ? { model: opts.model } : {}),
        };
        responseRaw = await this.#sendRpc(proc, 'session/fork', forkParams, this.#rpcTimeoutMs);
      } else {
        const newParams: Record<string, unknown> = {
          cwd: opts.cwd,
          mcpServers: [],
          ...(opts.model !== undefined ? { model: opts.model } : {}),
          ...(opts.agentName !== undefined ? { agentName: opts.agentName } : {}),
        };
        responseRaw = await this.#sendRpc(proc, 'session/new', newParams, this.#rpcTimeoutMs);
      }

      const res = asRecord(responseRaw) ?? {};
      const rawAcpSessionId =
        typeof res['sessionId'] === 'string' && res['sessionId'].trim()
          ? res['sessionId'].trim()
          : opts.sessionId;
      const driverSessionId = `${proc.id.slice(0, 8)}:${rawAcpSessionId}`;

      const sessionModes = extractModeStrings(res['modes']);
      const supportedModes =
        sessionModes.length > 0 ? sessionModes : proc.initCapabilities.supportedModes;

      const resCaps = asRecord(res['capabilities']);
      const supportsSteer =
        typeof res['supportsSteer'] === 'boolean'
          ? res['supportsSteer']
          : resCaps && 'steer' in resCaps
            ? extractBooleanCapability(resCaps, ['steer'])
            : proc.initCapabilities.supportsSteer;
      const supportsFork =
        typeof res['supportsFork'] === 'boolean'
          ? res['supportsFork']
          : resCaps && 'fork' in resCaps
            ? extractBooleanCapability(resCaps, ['fork'])
            : proc.initCapabilities.supportsFork;

      proc.rawToHandleId.set(rawAcpSessionId, driverSessionId);

      const entry: AcpSessionEntry = {
        driverSessionId,
        rawAcpSessionId,
        proc,
        cwd: opts.cwd,
        sandbox: effectiveSandbox,
        unrestrictedTurbo: effectiveUnrestricted,
        supportedModes,
        supportsSteer,
        supportsFork,
        promptQueue: [],
        activeTurns: new Map(),
        toolCallInfoById: new Map(),
        currentTurnId: null,
        disposed: false,
      };
      this.#sessions.set(driverSessionId, entry);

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
      if (newlySpawned) {
        await this.#terminateProcess(proc, undefined);
      }
      throw err;
    }
  }

  async resumeSession(
    driverSessionId: string,
    opts: DriverResumeSessionOpts,
  ): Promise<DriverCreateSessionResult> {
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

    const resumeSandbox = opts.sandbox !== false;
    const resumeUnrestricted = opts.unrestrictedTurbo === true && opts.sandbox === false;

    const proc = await this.#spawnAndInitialize(opts.cwd, {
      sandbox: resumeSandbox,
      unrestrictedTurbo: resumeUnrestricted,
    });

    try {
      const colonIdx = driverSessionId.indexOf(':');
      const rawLookupId = colonIdx > 0 ? driverSessionId.slice(colonIdx + 1) : driverSessionId;
      const method = proc.initCapabilities.supportsResume ? 'session/resume' : 'session/load';
      const responseRaw = await this.#sendRpc(
        proc,
        method,
        { sessionId: rawLookupId, cwd: opts.cwd, mcpServers: [] },
        this.#rpcTimeoutMs,
      );
      const res = asRecord(responseRaw) ?? {};
      const rawAcpSessionId =
        typeof res['sessionId'] === 'string' && res['sessionId'].trim()
          ? res['sessionId'].trim()
          : rawLookupId;
      const resolvedId = `${proc.id.slice(0, 8)}:${rawAcpSessionId}`;
      const sessionModes = extractModeStrings(res['modes']);
      const supportedModes =
        sessionModes.length > 0 ? sessionModes : proc.initCapabilities.supportedModes;

      proc.rawToHandleId.set(rawAcpSessionId, resolvedId);
      const entry: AcpSessionEntry = {
        driverSessionId: resolvedId,
        rawAcpSessionId,
        proc,
        cwd: opts.cwd,
        sandbox: resumeSandbox,
        unrestrictedTurbo: resumeUnrestricted,
        supportedModes,
        supportsSteer: proc.initCapabilities.supportsSteer,
        supportsFork: proc.initCapabilities.supportsFork,
        promptQueue: [],
        activeTurns: new Map(),
        toolCallInfoById: new Map(),
        currentTurnId: null,
        disposed: false,
      };
      this.#sessions.set(resolvedId, entry);

      return {
        driverSessionId: resolvedId,
        supportedModes,
        supportsSteer: entry.supportsSteer,
        supportsFork: entry.supportsFork,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
        ...(proc.child.pid !== undefined ? { workerPid: proc.child.pid } : {}),
      };
    } catch (err) {
      await this.#terminateProcess(proc, undefined);
      throw err;
    }
  }

  async sendPrompt(opts: DriverSendPromptOpts): Promise<DriverSendPromptResult> {
    const session = this.#sessions.get(opts.driverSessionId);
    if (!session || session.disposed) {
      throw new Error(`Unknown or disposed ACP session: ${opts.driverSessionId}`);
    }
    if (session.proc.closed) {
      throw new Error(`ACP process for session "${opts.driverSessionId}" has already exited.`);
    }

    const wantsSteer = opts.steer === true || opts.mode === 'steer';
    if (wantsSteer && !session.supportsSteer) {
      const err = new Error(
        "STEER_UNSUPPORTED: Session driver (agy-acp) does not support mid-turn steer (supportsSteer=false). Re-send with mode='queue' and call cancel_remote_turn to preempt the active turn.",
      ) as Error & { code?: string };
      err.code = 'STEER_UNSUPPORTED';
      throw err;
    }

    const turnId = opts.turnId && opts.turnId.trim().length > 0 ? opts.turnId : randomUUID();
    const hasActiveTurn = session.activeTurns.size > 0;
    if (hasActiveTurn) {
      if (wantsSteer && session.supportsSteer) {
        this.#dispatchPromptNow(session, turnId, opts.prompt, true);
        return {
          status: 'sent',
          turnId,
          queuedCount: session.promptQueue.length,
        };
      }
      // Explicit FIFO queue mode when steer is false/omitted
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
        reason: `ACP session "${driverSessionId}" is not active; fork to create a new session with updated controls.`,
      };
    }
    return {
      applied: false,
      fallbackRecommended: 'fork',
      reason:
        'ACP driver does not natively support live mid-session model or permission mode switching; fork the session instead.',
    };
  }

  async cancelTurn(driverSessionId: string, reason?: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed || session.proc.closed) return;

    for (const acc of session.activeTurns.values()) {
      acc.cancelled = true;
    }
    // Also cancel any pending permission prompts for this session
    for (const [pid, perm] of this.#pendingPermissions.entries()) {
      if (perm.driverSessionId === driverSessionId) {
        this.#pendingPermissions.delete(pid);
        this.#writeMessage(perm.proc, {
          jsonrpc: '2.0',
          id: perm.rpcId,
          result: { outcome: { outcome: 'cancelled' } },
        });
      }
    }

    this.#writeMessage(session.proc, {
      jsonrpc: '2.0',
      method: 'session/cancel',
      params: {
        sessionId: session.rawAcpSessionId,
        ...(reason !== undefined ? { reason } : {}),
      },
    });
  }

  async disposeSession(driverSessionId: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    if (!session) return;

    session.disposed = true;
    session.toolCallInfoById.clear();
    clearTurnQueueCleanly(session.promptQueue);
    this.#sessions.delete(driverSessionId);

    const proc = session.proc;
    proc.rawToHandleId.delete(session.rawAcpSessionId);

    // Cancel any pending permission prompts for this session
    for (const [promptId, perm] of this.#pendingPermissions.entries()) {
      if (perm.driverSessionId === driverSessionId) {
        this.#pendingPermissions.delete(promptId);
        this.#writeMessage(perm.proc, {
          jsonrpc: '2.0',
          id: perm.rpcId,
          result: { outcome: { outcome: 'cancelled' } },
        });
      }
    }

    if (proc.rawToHandleId.size === 0) {
      await this.#terminateProcess(proc, session.rawAcpSessionId);
    } else if (!proc.closed) {
      // Other forked sessions still share this process; only cancel this session
      this.#writeMessage(proc, {
        jsonrpc: '2.0',
        method: 'session/cancel',
        params: { sessionId: session.rawAcpSessionId, reason: 'Session disposed' },
      });
    }
  }

  async respondPermission(promptId: string, response: DriverPermissionResponse): Promise<void> {
    const pending = this.#pendingPermissions.get(promptId);
    if (!pending) {
      throw new Error(`No pending ACP permission request for promptId "${promptId}".`);
    }
    this.#pendingPermissions.delete(promptId);

    if (pending.proc.closed) {
      return;
    }

    if (response.outcome === 'cancelled') {
      this.#writeMessage(pending.proc, {
        jsonrpc: '2.0',
        id: pending.rpcId,
        result: { outcome: { outcome: 'cancelled' } },
      });
      return;
    }

    let chosenOptionId = response.optionId;
    if (!chosenOptionId) {
      const targetKind = response.outcome === 'allow' ? 'allow_once' : 'reject_once';
      const match = pending.options.find((o) => o.kind === targetKind);
      chosenOptionId = match?.optionId ?? (response.outcome === 'allow' ? 'allow_once' : 'reject_once');
    }

    this.#writeMessage(pending.proc, {
      jsonrpc: '2.0',
      id: pending.rpcId,
      result: {
        outcome: {
          outcome: 'selected',
          optionId: chosenOptionId,
          ...(response.answerText !== undefined ? { answerText: response.answerText } : {}),
          ...(response.reason !== undefined ? { reason: response.reason } : {}),
        },
      },
    });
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
  // Internal ACP Subprocess & JSON-RPC 2.0 Machinery
  // -------------------------------------------------------------------------

  async #spawnAndInitialize(
    cwd: string,
    opts: {
      readonly sandbox: boolean;
      readonly unrestrictedTurbo?: boolean | undefined;
      readonly agentName?: string | undefined;
      readonly additionalDirs?: readonly string[] | undefined;
      readonly env?: Readonly<Record<string, string>> | undefined;
    },
  ): Promise<AcpProcessHandle> {
    const spawnArgs = buildAgyAcpSpawnArgs({
      agyBinary: this.#agyBinary,
      acpSubcommandArgs: this.#acpSubcommandArgs,
      extraArgs: this.#extraArgs,
      sandbox: opts.sandbox,
      unrestrictedTurbo: opts.unrestrictedTurbo,
      agentName: opts.agentName,
      additionalDirs: opts.additionalDirs,
    });

    const child = spawn(this.#agyBinary, spawnArgs, {
      cwd,
      env: opts.env ? { ...process.env, ...opts.env } : process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
      // On POSIX, place each ACP front process in its own process group so `process.kill(-pid, ...)` reaps its subtree
      detached: process.platform !== 'win32',
    });

    const proc: AcpProcessHandle = {
      id: randomUUID(),
      child,
      framer: new NdjsonFramer(),
      pendingRpcs: new Map(),
      rawToHandleId: new Map(),
      spawnArgs,
      nextRpcId: 1,
      stderrTail: '',
      closed: false,
      initCapabilities: {
        version: this.#detectedVersion,
        supportsSteer: false,
        supportsFork: false,
        supportsLoad: false,
        supportsResume: false,
        supportedModes: [],
      },
    };
    this.#processes.set(proc.id, proc);

    child.stderr.on('data', (chunk: Buffer) => {
      proc.stderrTail += chunk.toString('utf8');
      if (proc.stderrTail.length > MAX_STDERR_TAIL_BYTES) {
        proc.stderrTail = proc.stderrTail.slice(-MAX_STDERR_TAIL_BYTES);
      }
    });

    child.stdout.on('data', (chunk: Buffer) => {
      let messages: unknown[];
      try {
        messages = proc.framer.push(chunk);
      } catch (err) {
        proc.stderrTail += `\n[framer error] ${err instanceof Error ? err.message : String(err)}`;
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

      const exitMsg = err
        ? `ACP process error: ${err.message}`
        : `ACP process exited (code=${String(code)}, signal=${String(signal)})${proc.stderrTail.trim() ? `: ${proc.stderrTail.trim().slice(-400)}` : ''}`;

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
          sess.toolCallInfoById.clear();
          for (const [turnId, acc] of sess.activeTurns.entries()) {
            sess.activeTurns.delete(turnId);
            if (!acc.cancelled) {
              this.#emitEvent({
                type: 'turn.failed',
                driverSessionId: sid,
                turnId,
                error: exitMsg,
                timestamp: now,
              });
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

    try {
      const initRaw = await this.#sendRpc(
        proc,
        'initialize',
        {
          protocolVersion: 1,
          clientInfo: { name: 'antigravity-remote-host', version: '9.0.2' },
          clientCapabilities: {
            fs: { readTextFile: false, writeTextFile: false },
            terminal: false,
          },
        },
        this.#rpcTimeoutMs,
      );

      const initRes = asRecord(initRaw) ?? {};
      const agentInfo = asRecord(initRes['agentInfo']);
      const agentCaps = asRecord(initRes['agentCapabilities']);
      const sessionCaps = asRecord(agentCaps?.['sessionCapabilities']);
      const promptCaps = asRecord(agentCaps?.['promptCapabilities']);

      const version =
        typeof agentInfo?.['version'] === 'string' && agentInfo['version'].trim()
          ? agentInfo['version'].trim()
          : this.#detectedVersion;

      const supportsSteer =
        extractBooleanCapability(promptCaps, ['steer', 'midTurnSteer']) ||
        extractBooleanCapability(sessionCaps, ['steer']) ||
        extractBooleanCapability(agentCaps, ['steer']);

      const supportsFork =
        extractBooleanCapability(sessionCaps, ['fork']) ||
        extractBooleanCapability(agentCaps, ['fork']);

      const supportsLoad = extractBooleanCapability(agentCaps, ['loadSession']);
      const supportsResume =
        extractBooleanCapability(sessionCaps, ['resume']) ||
        extractBooleanCapability(agentCaps, ['resumeSession', 'resume']);

      const supportedModes = extractModeStrings(
        agentCaps?.['modes'] ?? initRes['modes'] ?? sessionCaps?.['modes'],
      );

      proc.initCapabilities = {
        version,
        supportsSteer,
        supportsFork,
        supportsLoad,
        supportsResume,
        supportedModes,
      };
      return proc;
    } catch (err) {
      await this.#terminateProcess(proc, undefined);
      throw err;
    }
  }

  #dispatchPromptNow(
    session: AcpSessionEntry,
    turnId: string,
    prompt: string,
    steer: boolean,
  ): void {
    const acc: TurnAccumulator = {
      turnId,
      text: '',
      modifiedFiles: new Set(),
      cancelled: false,
    };
    session.activeTurns.set(turnId, acc);
    session.currentTurnId = turnId;

    this.#emitEvent({
      type: 'turn.started',
      driverSessionId: session.driverSessionId,
      turnId,
      timestamp: new Date().toISOString(),
    });

    const params: Record<string, unknown> = {
      sessionId: session.rawAcpSessionId,
      turnId,
      prompt: [{ type: 'text', text: prompt }],
      ...(steer ? { steer: true } : {}),
    };

    // Prompt RPCs can run indefinitely (e.g., waiting for human approval); use timeoutMs = 0 (no premature timeout).
    void this.#sendRpc(session.proc, 'session/prompt', params, 0)
      .then((resultRaw) => {
        session.activeTurns.delete(turnId);
        if (session.activeTurns.size === 0) {
          session.toolCallInfoById.clear();
        }
        if (session.currentTurnId === turnId) {
          const nextActive = session.activeTurns.keys().next().value;
          session.currentTurnId = nextActive ?? null;
        }
        if (session.disposed) return;

        const res = asRecord(resultRaw) ?? {};
        const stopReason = typeof res['stopReason'] === 'string' ? res['stopReason'] : undefined;
        const resultText =
          typeof res['text'] === 'string' && !acc.text ? res['text'] : acc.text;

        if (acc.cancelled || stopReason === 'cancelled') {
          this.#emitEvent({
            type: 'turn.cancelled',
            driverSessionId: session.driverSessionId,
            turnId,
            ...(stopReason ? { reason: stopReason } : {}),
            timestamp: new Date().toISOString(),
          });
        } else {
          this.#emitEvent({
            type: 'turn.completed',
            driverSessionId: session.driverSessionId,
            turnId,
            text: resultText,
            ...(stopReason !== undefined ? { stopReason } : {}),
            modifiedFiles: dedupeAffectedPaths(acc.modifiedFiles, this.#platform).sort(),
            timestamp: new Date().toISOString(),
          });
        }

        this.#drainPromptQueue(session);
      })
      .catch((err) => {
        const stillTracked = session.activeTurns.delete(turnId);
        if (session.activeTurns.size === 0) {
          session.toolCallInfoById.clear();
        }
        if (session.currentTurnId === turnId) {
          const nextActive = session.activeTurns.keys().next().value;
          session.currentTurnId = nextActive ?? null;
        }
        if (session.disposed || !stillTracked) return;

        const message = err instanceof Error ? err.message : String(err);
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

  #drainPromptQueue(session: AcpSessionEntry): void {
    if (session.disposed || session.proc.closed) return;
    if (session.activeTurns.size > 0) return;
    const next = session.promptQueue.shift();
    if (!next) return;
    this.#dispatchPromptNow(session, next.turnId, next.prompt, false);
  }

  #writeMessage(proc: AcpProcessHandle, msg: unknown): void {
    if (proc.closed || proc.child.stdin.destroyed || !proc.child.stdin.writable) return;
    proc.child.stdin.write(encodeNdjsonLine(msg));
  }

  #sendRpc(
    proc: AcpProcessHandle,
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
  ): Promise<unknown> {
    return new Promise((resolvePromise, rejectPromise) => {
      if (proc.closed || proc.child.stdin.destroyed || !proc.child.stdin.writable) {
        rejectPromise(new Error(`Cannot send ACP RPC "${method}": process is closed.`));
        return;
      }

      const id = proc.nextRpcId;
      proc.nextRpcId += 1;

      let timer: NodeJS.Timeout | null = null;
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          proc.pendingRpcs.delete(id);
          rejectPromise(new Error(`ACP RPC "${method}" timed out after ${timeoutMs}ms.`));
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

  #handleIncomingMessage(proc: AcpProcessHandle, raw: unknown): void {
    const msg = asRecord(raw);
    if (!msg) return;

    const hasId = typeof msg['id'] === 'number' || typeof msg['id'] === 'string';
    const hasMethod = typeof msg['method'] === 'string';

    // 1. JSON-RPC Response to one of our outgoing requests
    if (hasId && !hasMethod) {
      const idNum = typeof msg['id'] === 'number' ? msg['id'] : Number(msg['id']);
      const pending = proc.pendingRpcs.get(idNum);
      if (!pending) return;
      if (pending.timer) clearTimeout(pending.timer);
      proc.pendingRpcs.delete(idNum);

      const errObj = asRecord(msg['error']);
      if (errObj) {
        const errMsg =
          typeof errObj['message'] === 'string' ? errObj['message'] : JSON.stringify(errObj);
        pending.reject(new Error(errMsg));
      } else {
        pending.resolve(msg['result']);
      }
      return;
    }

    // 2. Inbound JSON-RPC Request from ACP server (e.g., session/request_permission)
    if (hasId && hasMethod) {
      const method = msg['method'] as string;
      const rpcId = msg['id'] as string | number;
      const params = asRecord(msg['params']) ?? {};

      if (method === 'session/request_permission') {
        this.#handlePermissionRequest(proc, rpcId, params);
        return;
      }

      // Unknown inbound client RPC -> fail cleanly with JSON-RPC Method Not Found
      this.#writeMessage(proc, {
        jsonrpc: '2.0',
        id: rpcId,
        error: { code: -32601, message: `Unsupported ACP client method: ${method}` },
      });
      return;
    }

    // 3. Inbound JSON-RPC Notification (e.g., session/update)
    if (!hasId && hasMethod) {
      const method = msg['method'] as string;
      const params = asRecord(msg['params']) ?? {};
      if (method === 'session/update') {
        this.#handleSessionUpdate(proc, params);
      }
    }
  }

  #handleSessionUpdate(proc: AcpProcessHandle, params: Record<string, unknown>): void {
    const rawSessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : '';
    const sessionId = proc.rawToHandleId.get(rawSessionId) ?? rawSessionId;
    const session = this.#sessions.get(sessionId);
    if (!session || session.disposed) return;

    const update = asRecord(params['update']) ?? params;
    const turnId =
      typeof params['turnId'] === 'string'
        ? params['turnId']
        : typeof update['turnId'] === 'string'
          ? update['turnId']
          : session.currentTurnId ?? 'unknown-turn';

    const acc = session.activeTurns.get(turnId);
    const kind =
      typeof update['sessionUpdate'] === 'string'
        ? update['sessionUpdate']
        : typeof update['type'] === 'string'
          ? update['type']
          : '';
    const now = new Date().toISOString();

    if (
      kind === 'agent_message_chunk' ||
      kind === 'agent_thought_chunk' ||
      kind === 'message_chunk' ||
      kind === 'thought_chunk' ||
      kind === 'delta'
    ) {
      const content = asRecord(update['content']);
      const text =
        typeof content?.['text'] === 'string'
          ? content['text']
          : typeof update['text'] === 'string'
            ? update['text']
            : '';
      if (!text) return;
      const isThought = kind.includes('thought');
      if (!isThought && acc && acc.text.length < 512 * 1024) {
        acc.text = (acc.text + text).slice(0, 512 * 1024);
      }
      this.#emitEvent({
        type: 'turn.delta',
        driverSessionId: sessionId,
        turnId,
        text,
        channel: isThought ? 'thought' : 'message',
        timestamp: now,
      });
      return;
    }

    if (kind === 'tool_call' || kind === 'tool_call_update') {
      const hasExplicitToolCallId =
        typeof update['toolCallId'] === 'string' && update['toolCallId'].trim().length > 0;
      const toolCallId = hasExplicitToolCallId ? (update['toolCallId'] as string) : randomUUID();
      const candidateNames = [
        typeof update['toolName'] === 'string' ? update['toolName'].trim() : '',
        typeof update['name'] === 'string' ? update['name'].trim() : '',
        typeof update['kind'] === 'string' ? update['kind'].trim() : '',
      ].filter((s) => s.length > 0);
      const nonGenericName = candidateNames.find((s) => s.toLowerCase() !== 'tool');
      const explicitToolName = nonGenericName ?? candidateNames[0];
      const cachedInfo = hasExplicitToolCallId ? session.toolCallInfoById.get(toolCallId) : undefined;
      let toolName: string;
      let isMutating: boolean;
      if (nonGenericName !== undefined) {
        toolName = nonGenericName;
        isMutating =
          isMutatingToolName(nonGenericName) ||
          (typeof update['kind'] === 'string' && isMutatingToolName(update['kind']));
        if (hasExplicitToolCallId) {
          if (
            !session.toolCallInfoById.has(toolCallId) &&
            session.toolCallInfoById.size >= MAX_TOOL_CALL_MUTATING_CACHE
          ) {
            const oldestKey = session.toolCallInfoById.keys().next().value;
            if (oldestKey !== undefined) session.toolCallInfoById.delete(oldestKey);
          }
          session.toolCallInfoById.set(toolCallId, { toolName, isMutating });
        }
      } else if (cachedInfo !== undefined) {
        toolName = cachedInfo.toolName;
        isMutating = cachedInfo.isMutating;
      } else {
        toolName = explicitToolName ?? 'tool';
        isMutating = false;
      }
      const rawStatus = typeof update['status'] === 'string' ? update['status'] : 'started';
      const status: 'started' | 'in_progress' | 'completed' | 'failed' =
        rawStatus === 'completed' || rawStatus === 'done'
          ? 'completed'
          : rawStatus === 'failed' || rawStatus === 'error'
            ? 'failed'
            : rawStatus === 'in_progress'
              ? 'in_progress'
              : 'started';
      const summary = typeof update['title'] === 'string' ? update['title'] : undefined;
      const rawSubagentId =
        typeof update['subagentId'] === 'string' && update['subagentId'].trim()
          ? update['subagentId'].trim().slice(0, 128)
          : typeof params['subagentId'] === 'string' && params['subagentId'].trim()
            ? params['subagentId'].trim().slice(0, 128)
            : undefined;
      const sourceAgent: 'primary' | 'subagent' =
        update['sourceAgent'] === 'subagent' ||
        params['sourceAgent'] === 'subagent' ||
        update['subagent'] === true ||
        params['subagent'] === true ||
        rawSubagentId !== undefined
          ? 'subagent'
          : 'primary';
      const affectedPaths = extractAffectedPaths(update, this.#platform);
      if (affectedPaths && acc && isMutating) {
        for (const p of affectedPaths) acc.modifiedFiles.add(p);
      }

      this.#emitEvent({
        type: 'turn.tool_call',
        driverSessionId: sessionId,
        turnId,
        toolCallId,
        toolName,
        status,
        sourceAgent,
        ...(rawSubagentId !== undefined ? { subagentId: rawSubagentId } : {}),
        ...(summary !== undefined ? { summary } : {}),
        ...(affectedPaths !== undefined ? { affectedPaths } : {}),
        timestamp: now,
      });
      return;
    }

    if (kind === 'diff' || kind === 'file_diff') {
      const rawFilePath = typeof update['path'] === 'string' ? update['path'] : 'unknown';
      const normalizedDiffPath =
        rawFilePath !== 'unknown' ? normalizeAffectedPath(rawFilePath, this.#platform) : null;
      const filePath = normalizedDiffPath ?? rawFilePath;
      const diff = typeof update['diff'] === 'string' ? update['diff'] : '';
      if (acc && normalizedDiffPath !== null) {
        acc.modifiedFiles.add(normalizedDiffPath);
      }
      this.#emitEvent({
        type: 'turn.diff',
        driverSessionId: sessionId,
        turnId,
        path: filePath,
        diff,
        timestamp: now,
      });
    }
  }

  #handlePermissionRequest(
    proc: AcpProcessHandle,
    rpcId: string | number,
    params: Record<string, unknown>,
  ): void {
    const rawSessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : '';
    const sessionId =
      (rawSessionId ? proc.rawToHandleId.get(rawSessionId) : undefined) ??
      proc.rawToHandleId.values().next().value ??
      'unknown-session';
    const session = this.#sessions.get(sessionId);
    const turnId =
      typeof params['turnId'] === 'string'
        ? params['turnId']
        : session?.currentTurnId ?? 'unknown-turn';

    const toolCall = asRecord(params['toolCall']) ?? params;
    const toolName =
      typeof toolCall['toolName'] === 'string'
        ? toolCall['toolName']
        : typeof toolCall['name'] === 'string'
          ? toolCall['name']
          : typeof toolCall['kind'] === 'string'
            ? toolCall['kind']
            : typeof toolCall['title'] === 'string'
              ? toolCall['title']
              : 'tool';
    const toolSummary =
      typeof toolCall['title'] === 'string' && toolCall['title'].trim()
        ? toolCall['title'].trim()
        : toolName;

    const kind: 'tool_permission' | 'elicitation' =
      params['kind'] === 'elicitation' || toolCall['kind'] === 'elicitation'
        ? 'elicitation'
        : 'tool_permission';

    const sourceAgent: 'primary' | 'subagent' =
      params['sourceAgent'] === 'subagent' ||
      toolCall['sourceAgent'] === 'subagent' ||
      params['subagent'] === true ||
      toolCall['subagent'] === true ||
      (typeof params['subagentId'] === 'string' && params['subagentId'].trim().length > 0) ||
      (typeof toolCall['subagentId'] === 'string' && toolCall['subagentId'].trim().length > 0)
        ? 'subagent'
        : 'primary';

    const options = normalizePermissionOptions(params['options']);
    const commandLine = extractCommandLine(toolCall);
    const affectedPaths = extractPermissionAffectedPaths(toolCall, this.#platform);
    const argumentsPreview = safeArgumentsPreview(toolCall);

    const promptId = randomUUID();
    const prompt: DriverPermissionPrompt = {
      promptId,
      driverSessionId: sessionId,
      turnId,
      kind,
      sourceAgent,
      toolName,
      toolSummary,
      argumentsPreview,
      ...(commandLine !== undefined ? { commandLine } : {}),
      ...(affectedPaths !== undefined ? { affectedPaths } : {}),
      options,
    };

    // Fail closed if no permission handler is attached (never hang subprocess or auto-allow!)
    if (this.#permissionHandlers.size === 0) {
      const rejectOpt = options.find((o) => o.kind === 'reject_once')?.optionId ?? 'reject_once';
      this.#writeMessage(proc, {
        jsonrpc: '2.0',
        id: rpcId,
        result: { outcome: { outcome: 'selected', optionId: rejectOpt } },
      });
      return;
    }

    this.#pendingPermissions.set(promptId, {
      promptId,
      proc,
      rpcId,
      driverSessionId: sessionId,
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

  async #terminateProcess(
    proc: AcpProcessHandle,
    sessionIdForCancel: string | undefined,
  ): Promise<void> {
    const pid = proc.child.pid;
    if (proc.closed || pid === undefined) {
      this.#processes.delete(proc.id);
      return;
    }

    await reapProcessTree({
      pid,
      graceMs: this.#reapGraceMs,
      sendCancel: () => {
        if (!proc.closed && sessionIdForCancel) {
          this.#writeMessage(proc, {
            jsonrpc: '2.0',
            method: 'session/cancel',
            params: { sessionId: sessionIdForCancel, reason: 'Driver shutdown' },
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
