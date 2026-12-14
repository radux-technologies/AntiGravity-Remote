import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  AHP_SUPPORTED_PROTOCOL_VERSIONS,
  AhpActionEnvelopeSchema,
  AhpCreateSessionResultSchema,
  AhpInitializeResultSchema,
  AhpSubscribeResultSchema,
  AhpTargetConfigSchema,
  applyAhpActionToState,
  createInitialAhpSessionState,
  DEFAULT_AHP_TIMEOUT_MS,
  DELEGATION_ENV_VAR,
  encodeNdjsonLine,
  MAX_AHP_FRAME_BYTES,
  NdjsonFramer,
  SWARM_BOARD_PIPE_ENV_VAR,
  SWARM_BOARD_TOKEN_ENV_VAR,
  validateAhpWsUrl,
  type AhpActionEnvelope,
  type AhpInitializeResult,
  type AhpSessionReducerState,
  type AhpTargetConfig,
  type DriverCapability,
  type HostDriverDescriptor,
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

export const AHP_BASELINE_CAPABILITIES = [
  'fork',
  'steer',
  'cancel',
  'diffs',
  'subagent_approvals',
] as const satisfies readonly DriverCapability[];

const DEFAULT_RECONNECT_BASE_MS = 100;
const MAX_RECONNECT_DELAY_MS = 5_000;
const MAX_STDERR_SNIPPET_CHARS = 4_096;
const MAX_SUMMARY_CHARS = 512;
const MAX_ARGUMENTS_PREVIEW_CHARS = 4_096;
const WS_READY_STATE_OPEN = 1;

const ALLOWLISTED_STDIO_ENV_KEYS = new Set([
  'PATH',
  'Path',
  'PATHEXT',
  'SYSTEMROOT',
  'SystemRoot',
  'COMSPEC',
  'ComSpec',
  'WINDIR',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'TMPDIR',
  'TEMP',
  'TMP',
  'NODE_ENV',
  'LANG',
  'LC_ALL',
  'TERM',
]);

// Host-local stdio workers can safely receive the local swarm board IPC pipe + token;
// remote WebSocket targets MUST NEVER receive host-local IPC credentials over the network.
const ALLOWLISTED_STDIO_SESSION_ENV_KEYS = new Set<string>([
  DELEGATION_ENV_VAR,
  SWARM_BOARD_PIPE_ENV_VAR,
  SWARM_BOARD_TOKEN_ENV_VAR,
]);
const ALLOWLISTED_WS_SESSION_ENV_KEYS = new Set<string>([DELEGATION_ENV_VAR]);

export interface AhpV1DriverOptions {
  readonly targets: readonly AhpTargetConfig[];
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly defaultTimeoutMs?: number | undefined;
  readonly reconnectBaseMs?: number | undefined;
  readonly driverVersion?: string | undefined;
}

interface PendingRpcCall {
  readonly method: string;
  readonly resolve: (result: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

type QueuedPrompt = QueuedTurnRecord;

interface AhpSessionEntry {
  readonly driverSessionId: string;
  readonly remoteSessionId: string;
  readonly targetId: string;
  readonly channel: string;
  readonly supportedModes: readonly PermissionMode[];
  readonly supportsSteer: boolean;
  readonly supportsFork: boolean;
  reducerState: AhpSessionReducerState;
  inFlightTurnId: string | undefined;
  readonly promptQueue: QueuedPrompt[];
  disposed: boolean;
}

interface AhpPendingPermission {
  readonly promptId: string;
  readonly remotePromptId: string;
  readonly driverSessionId: string;
  readonly targetId: string;
  readonly channel: string;
  readonly turnId: string;
  readonly options: readonly DriverPermissionOption[];
  responding: boolean;
}

interface AhpTargetRuntime {
  readonly target: AhpTargetConfig;
  ws: WebSocket | null;
  child: ChildProcess | null;
  connected: boolean;
  connecting: Promise<void> | null;
  initialized: AhpInitializeResult | null;
  nextRpcId: number;
  readonly pendingRpcs: Map<number, PendingRpcCall>;
  reconnectTimer: ReturnType<typeof setTimeout> | null;
  reconnectAttempt: number;
  rawStderrBuf: string;
  stderrSnippet: string;
  lastError: string | undefined;
}

type NodeWebSocketCtor = new (
  url: string,
  protocolsOrInit?: string | string[] | { readonly headers?: Record<string, string> },
) => WebSocket;

function clampString(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value;
  return `${value.slice(0, Math.max(0, maxChars - 3))}...`;
}

function buildAllowlistedStdioEnv(
  sourceEnv: NodeJS.ProcessEnv,
  authEnvVar: string | undefined,
): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const key of ALLOWLISTED_STDIO_ENV_KEYS) {
    const val = sourceEnv[key];
    if (typeof val === 'string') {
      out[key] = val;
    }
  }
  if (authEnvVar) {
    const authVal = sourceEnv[authEnvVar];
    if (typeof authVal === 'string' && authVal.trim().length > 0) {
      out[authEnvVar] = authVal;
    }
  }
  return out;
}

function filterSessionEnv(
  rawEnv: Readonly<Record<string, string>> | undefined,
  transport: 'ws' | 'stdio',
): Record<string, string> | undefined {
  if (!rawEnv) return undefined;
  const allowlist =
    transport === 'stdio' ? ALLOWLISTED_STDIO_SESSION_ENV_KEYS : ALLOWLISTED_WS_SESSION_ENV_KEYS;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawEnv)) {
    if (allowlist.has(k) && typeof v === 'string' && v.length > 0) {
      out[k] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function computeTargetCapabilities(init: AhpInitializeResult | null): DriverCapability[] {
  const caps: DriverCapability[] = [];
  const serverCaps = init?.capabilities;
  if (!serverCaps || serverCaps.fork !== false) caps.push('fork');
  if (!serverCaps || serverCaps.steer !== false) caps.push('steer');
  if (!serverCaps || serverCaps.cancel !== false) caps.push('cancel');
  if (!serverCaps || serverCaps.diffs !== false) caps.push('diffs');
  if (!serverCaps || serverCaps.subagentApprovals !== false) caps.push('subagent_approvals');
  // Honest capability reporting: NEVER claim 'sandbox' unless explicitly confirmed by target
  if (serverCaps?.sandbox === true) {
    caps.push('sandbox');
  }
  return caps;
}

function intersectCapabilities(
  inits: readonly (AhpInitializeResult | null)[],
): DriverCapability[] {
  if (inits.length === 0) return [...AHP_BASELINE_CAPABILITIES];
  let acc = computeTargetCapabilities(inits[0] ?? null);
  for (let i = 1; i < inits.length; i += 1) {
    const next = new Set(computeTargetCapabilities(inits[i] ?? null));
    acc = acc.filter((c) => next.has(c));
  }
  return acc;
}

function resolveHonestSupportedModes(
  advertised: readonly PermissionMode[] | undefined,
  supportsSandbox: boolean,
): PermissionMode[] {
  const raw: PermissionMode[] =
    advertised && advertised.length > 0
      ? [...new Set(advertised)]
      : supportsSandbox
        ? ['bridged', 'sandbox_auto', 'turbo']
        : ['bridged', 'turbo'];
  return supportsSandbox ? raw : raw.filter((m) => m !== 'sandbox_auto');
}

/**
 * Pure-Node-26 VS Code Agent Host Protocol (`ahp-v1.1` / `1.2`) `HostDriver`.
 *
 * Supports both WebSocket (`wss:` default, loopback-only `ws:` opt-in, SSRF-guarded)
 * and host-local NDJSON `stdio` (`shell: false`, allowlisted env, `reapProcessTree`)
 * targets with zero external npm dependencies, monotonic reducer state synchronization,
 * automatic WebSocket reconnect replay, secret scrubbing, and `subagent_approvals`.
 */
export class AhpV1Driver implements HostDriver {
  readonly kind = 'ahp-v1.1' as const;

  readonly #targetsList: readonly AhpTargetConfig[];
  readonly #targetsById = new Map<string, AhpTargetConfig>();
  readonly #runtimes = new Map<string, AhpTargetRuntime>();
  readonly #sessions = new Map<string, AhpSessionEntry>();
  readonly #remoteToDriverSessionId = new Map<string, string>();
  readonly #pendingPermissions = new Map<string, AhpPendingPermission>();
  readonly #sessionSecrets = new Map<string, string[]>();
  readonly #eventListeners = new Set<(event: DriverEvent) => void>();
  readonly #permissionListeners = new Set<(prompt: DriverPermissionPrompt) => void>();

  readonly #env: NodeJS.ProcessEnv;
  readonly #defaultTimeoutMs: number;
  readonly #reconnectBaseMs: number;
  readonly #version: string;
  #stopped = false;

  constructor(opts: AhpV1DriverOptions) {
    const validated: AhpTargetConfig[] = [];
    for (const rawTarget of opts.targets) {
      const target = AhpTargetConfigSchema.parse(rawTarget);
      if (this.#targetsById.has(target.id)) {
        throw new Error(`Duplicate AHP target id "${target.id}".`);
      }
      if (target.transport === 'ws') {
        validateAhpWsUrl(target.endpointUrl!, target.allowWsLocalhost === true);
      }
      this.#targetsById.set(target.id, target);
      validated.push(target);
      this.#runtimes.set(target.id, {
        target,
        ws: null,
        child: null,
        connected: false,
        connecting: null,
        initialized: null,
        nextRpcId: 1,
        pendingRpcs: new Map(),
        reconnectTimer: null,
        reconnectAttempt: 0,
        rawStderrBuf: '',
        stderrSnippet: '',
        lastError: undefined,
      });
    }
    this.#targetsList = validated;
    this.#env = opts.env ?? process.env;
    this.#defaultTimeoutMs = opts.defaultTimeoutMs ?? DEFAULT_AHP_TIMEOUT_MS;
    this.#reconnectBaseMs = opts.reconnectBaseMs ?? DEFAULT_RECONNECT_BASE_MS;
    this.#version = opts.driverVersion ?? '1.1.0';
  }

  async start(): Promise<void> {
    this.#stopped = false;
  }

  async stop(): Promise<void> {
    this.#stopped = true;
    for (const session of this.#sessions.values()) {
      session.disposed = true;
      session.inFlightTurnId = undefined;
      session.promptQueue.length = 0;
    }
    this.#sessions.clear();
    this.#remoteToDriverSessionId.clear();
    this.#pendingPermissions.clear();
    this.#sessionSecrets.clear();

    const inFlightConnects: Promise<void>[] = [];
    for (const rt of this.#runtimes.values()) {
      if (rt.connecting) {
        inFlightConnects.push(rt.connecting.catch(() => undefined));
      }
    }

    await Promise.all(
      [...this.#runtimes.values()].map((rt) =>
        this.#teardownRuntimeTransport(rt, 'AhpV1Driver stopped.', true),
      ),
    );
    if (inFlightConnects.length > 0) {
      await Promise.all(inFlightConnects);
      await Promise.all(
        [...this.#runtimes.values()].map((rt) =>
          this.#teardownRuntimeTransport(rt, 'AhpV1Driver stopped.', true),
        ),
      );
    }
  }

  getDescriptor(): DriverDescriptor {
    const profiles: HostDriverProfileDescriptor[] = this.#targetsList.map((t) => ({
      id: t.id,
      label: t.label,
      backend: t.transport,
    }));
    // Intersect across ALL configured targets so an unconnected target (null -> no 'sandbox')
    // never inherits 'sandbox' from another connected target.
    const allInits = [...this.#runtimes.values()].map((r) => r.initialized);
    const capabilities = intersectCapabilities(allInits);

    return {
      kind: this.kind,
      version: this.#version,
      available: this.#targetsList.length > 0 && !this.#stopped,
      capabilities,
      supportsModelSwitch: false,
      supportsModeSwitch: false,
      ...(profiles.length > 0 ? { profiles } : {}),
      ...(this.#targetsList.length === 0
        ? { details: 'No AHP v1.1 targets configured in daemon-config.json.' }
        : {}),
    };
  }

  async healthCheck(): Promise<DriverHealth> {
    if (this.#stopped) {
      return {
        ok: false,
        version: this.#version,
        capabilities: [...AHP_BASELINE_CAPABILITIES],
        details: 'AhpV1Driver is stopped.',
      };
    }
    if (this.#targetsList.length === 0) {
      return {
        ok: false,
        version: this.#version,
        capabilities: [...AHP_BASELINE_CAPABILITIES],
        details: 'No AHP v1.1 targets configured.',
      };
    }

    const healthyProfiles: HostDriverProfileDescriptor[] = [];
    const errors: string[] = [];
    const initializedList: AhpInitializeResult[] = [];

    for (const target of this.#targetsList) {
      const rt = this.#runtimes.get(target.id)!;
      try {
        await this.#ensureConnected(rt);
        if (!rt.initialized) {
          throw new Error(`AHP target "${target.id}" did not complete initialize handshake.`);
        }
        healthyProfiles.push({
          id: target.id,
          label: target.label,
          backend: target.transport,
        });
        initializedList.push(rt.initialized);
      } catch (err) {
        const safeErr = this.#sanitizeError(err);
        rt.lastError = safeErr;
        errors.push(`${target.id}: ${safeErr}`);
      }
    }

    const capabilities = intersectCapabilities(initializedList);

    return {
      ok: healthyProfiles.length > 0,
      version: initializedList[0]?.protocolVersion ?? this.#version,
      capabilities,
      ...(healthyProfiles.length > 0 ? { profiles: healthyProfiles } : {}),
      ...(errors.length > 0
        ? { details: this.#sanitizeText(clampString(errors.join('; '), 512)) }
        : { details: `${healthyProfiles.length}/${this.#targetsList.length} AHP target(s) ready` }),
    };
  }

  async createSession(opts: DriverCreateSessionOpts): Promise<DriverCreateSessionResult> {
    if (this.#stopped) {
      throw new Error('AhpV1Driver is stopped.');
    }

    const target = this.#resolveTarget(opts.driverProfile);
    const rt = this.#runtimes.get(target.id)!;

    // Track per-session secret token for scrubbing BEFORE any RPC call
    const sessionSecrets: string[] = [];
    const swarmToken = opts.env?.[SWARM_BOARD_TOKEN_ENV_VAR]?.trim();
    if (swarmToken && swarmToken.length >= 4) {
      sessionSecrets.push(swarmToken);
    }

    try {
      await this.#ensureConnected(rt);

      let forkFromRemoteSessionId: string | undefined;
      if (opts.forkFromDriverSessionId) {
        if (rt.initialized?.capabilities?.fork === false) {
          throw new Error(`AHP target "${target.id}" does not support session forking.`);
        }
        const parent = this.#sessions.get(opts.forkFromDriverSessionId);
        if (parent) {
          if (parent.disposed) {
            throw new Error(
              `Cannot fork disposed AHP session "${opts.forkFromDriverSessionId}".`,
            );
          }
          if (parent.targetId !== target.id) {
            throw new Error(
              `Cannot fork AHP session across different targets ("${parent.targetId}" -> "${target.id}").`,
            );
          }
          if (!parent.supportsFork) {
            throw new Error(
              `Parent AHP session "${opts.forkFromDriverSessionId}" does not support forking.`,
            );
          }
          forkFromRemoteSessionId = parent.remoteSessionId;
        } else {
          const prefixMatch = /^ahp:([^:]+):/.exec(opts.forkFromDriverSessionId);
          if (prefixMatch && prefixMatch[1] !== target.id) {
            throw new Error(
              `Cannot fork AHP session across different targets ("${prefixMatch[1]}" -> "${target.id}").`,
            );
          }
          throw new Error(
            `Cannot fork unknown or disposed AHP session "${opts.forkFromDriverSessionId}".`,
          );
        }
      }

      // Never transmit host-local IPC tokens/pipes over remote WebSocket transports
      const filteredEnv = filterSessionEnv(opts.env, target.transport);
      const rawCreated = await this.#sendRpc(rt, 'createSession', {
        sessionId: opts.sessionId,
        cwd: opts.cwd,
        isolationMode: opts.isolationMode,
        effectiveMode: opts.effectiveMode,
        sandbox: opts.sandbox,
        mcpServers: [],
        ...(opts.agentName !== undefined ? { agentName: opts.agentName } : {}),
        ...(opts.model !== undefined ? { model: opts.model } : {}),
        ...(forkFromRemoteSessionId !== undefined
          ? { forkFromSessionId: forkFromRemoteSessionId }
          : {}),
        ...(filteredEnv !== undefined ? { env: filteredEnv } : {}),
      });

      const created = AhpCreateSessionResultSchema.parse(rawCreated);
      const driverSessionId = `ahp:${target.id}:${created.sessionId}`;
      const remoteKey = this.#remoteKey(target.id, created.sessionId);
      if (this.#sessions.has(driverSessionId) || this.#remoteToDriverSessionId.has(remoteKey)) {
        throw new Error(
          `AHP target "${target.id}" returned duplicate active sessionId "${created.sessionId}".`,
        );
      }

      const channel = created.channel ?? `ahp-session://${created.sessionId}`;
      const supportsSteer =
        created.supportsSteer ?? rt.initialized?.capabilities?.steer ?? true;
      const supportsFork =
        created.supportsFork ?? rt.initialized?.capabilities?.fork ?? true;
      const supportsSandbox = rt.initialized?.capabilities?.sandbox === true;
      const supportedModes = resolveHonestSupportedModes(created.supportedModes, supportsSandbox);

      const entry: AhpSessionEntry = {
        driverSessionId,
        remoteSessionId: created.sessionId,
        targetId: target.id,
        channel,
        supportedModes,
        supportsSteer,
        supportsFork,
        reducerState: createInitialAhpSessionState(created.sessionId),
        inFlightTurnId: undefined,
        promptQueue: [],
        disposed: false,
      };
      this.#sessions.set(driverSessionId, entry);
      this.#remoteToDriverSessionId.set(remoteKey, driverSessionId);
      if (sessionSecrets.length > 0) {
        this.#sessionSecrets.set(driverSessionId, sessionSecrets);
      }

      try {
        const subRaw = await this.#sendRpc(rt, 'subscribe', {
          channel,
          afterSeq: 0,
        });
        const subParsed = AhpSubscribeResultSchema.safeParse(subRaw);
        if (subParsed.success && subParsed.data.snapshot?.pendingActions) {
          for (const action of subParsed.data.snapshot.pendingActions) {
            this.#handleIncomingAction(target.id, action);
          }
        }
      } catch (subErr) {
        entry.disposed = true;
        this.#sessions.delete(driverSessionId);
        this.#remoteToDriverSessionId.delete(remoteKey);
        this.#sessionSecrets.delete(driverSessionId);
        if (rt.connected) {
          await this.#sendRpc(rt, 'disposeSession', { sessionId: created.sessionId }).catch(
            () => undefined,
          );
        }
        throw subErr;
      }

      return {
        driverSessionId,
        supportedModes: [...supportedModes],
        supportsSteer,
        supportsFork,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
      };
    } catch (err) {
      throw new Error(this.#sanitizeText(this.#scrubExtra(err, sessionSecrets)));
    }
  }

  async resumeSession(
    driverSessionId: string,
    _opts: DriverResumeSessionOpts,
  ): Promise<DriverCreateSessionResult> {
    const existing = this.#sessions.get(driverSessionId);
    if (!existing || existing.disposed) {
      throw new Error(`Unknown or disposed AHP session "${driverSessionId}".`);
    }
    const rt = this.#runtimes.get(existing.targetId)!;
    try {
      const wasConnected = rt.connected && rt.initialized !== null;
      await this.#ensureConnected(rt);
      // If we were already connected, #ensureConnected didn't run reconnect resubscribe,
      // so explicitly resubscribe this session to catch up any missed seqs.
      if (wasConnected) {
        await this.#resubscribeSession(rt, existing);
      }
      return {
        driverSessionId: existing.driverSessionId,
        supportedModes: [...existing.supportedModes],
        supportsSteer: existing.supportsSteer,
        supportsFork: existing.supportsFork,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
      };
    } catch (err) {
      throw new Error(this.#sanitizeError(err));
    }
  }

  async sendPrompt(opts: DriverSendPromptOpts): Promise<DriverSendPromptResult> {
    const session = this.#sessions.get(opts.driverSessionId);
    if (!session || session.disposed) {
      throw new Error(`Unknown or disposed AHP session "${opts.driverSessionId}".`);
    }
    const rt = this.#runtimes.get(session.targetId)!;
    const turnId = opts.turnId && opts.turnId.trim().length > 0 ? opts.turnId : randomUUID();
    const isActive =
      session.inFlightTurnId !== undefined ||
      (session.reducerState.status === 'running' &&
        session.reducerState.activeTurnId !== undefined);

    if (isActive && !(opts.steer === true && session.supportsSteer)) {
      session.promptQueue.push(createQueuedTurnRecord({ ...opts, turnId }));
      return {
        status: 'queued',
        turnId,
        queuedCount: session.promptQueue.length,
      };
    }

    const mode = opts.steer === true && session.supportsSteer ? 'steer' : 'queue';
    const prevInFlight = session.inFlightTurnId;
    session.inFlightTurnId = turnId;
    try {
      await this.#ensureConnected(rt);
      if (session.disposed) {
        throw new Error(`AHP session "${opts.driverSessionId}" was disposed.`);
      }
      await this.#sendRpc(rt, 'dispatchAction', {
        channel: session.channel,
        action: {
          type: 'chat/sendPrompt',
          sessionId: session.remoteSessionId,
          turnId,
          prompt: opts.prompt,
          mode,
        },
      });
      return {
        status: 'sent',
        turnId,
        queuedCount: session.promptQueue.length,
      };
    } catch (err) {
      if (session.inFlightTurnId === turnId) {
        session.inFlightTurnId = prevInFlight;
      }
      throw new Error(this.#sanitizeError(err));
    }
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
    if (!session || session.disposed) {
      return {
        applied: false,
        fallbackRecommended: 'fork',
        reason: `AHP session "${driverSessionId}" is not active; fork to start a new session with updated controls.`,
      };
    }
    return {
      applied: false,
      fallbackRecommended: 'fork',
      reason:
        'AHP v1.1 protocol does not support live mid-session model or permission mode switching; fork the session instead.',
    };
  }

  async cancelTurn(driverSessionId: string, reason?: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed) return;
    const rt = this.#runtimes.get(session.targetId);
    if (!rt) return;

    const cancelReason = this.#sanitizeText(reason ?? 'Turn cancelled');
    const droppedQueue = clearTurnQueueCleanly(session.promptQueue);
    const nowIso = new Date().toISOString();
    for (const queued of droppedQueue) {
      this.#emitEvent({
        type: 'turn.cancelled',
        driverSessionId,
        turnId: queued.turnId,
        reason: cancelReason,
        timestamp: nowIso,
      });
    }

    this.#purgePendingPermissionsForSession(driverSessionId);

    const activeTurnId = session.reducerState.activeTurnId ?? session.inFlightTurnId ?? '';
    try {
      if (rt.connected && rt.initialized !== null) {
        await this.#sendRpc(rt, 'dispatchAction', {
          channel: session.channel,
          action: {
            type: 'chat/cancelTurn',
            sessionId: session.remoteSessionId,
            turnId: activeTurnId,
            ...(reason !== undefined ? { reason } : {}),
          },
        });
      } else {
        session.inFlightTurnId = undefined;
      }
    } catch {
      session.inFlightTurnId = undefined;
    }
  }

  async disposeSession(driverSessionId: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    if (!session) return;
    session.disposed = true;
    session.inFlightTurnId = undefined;
    clearTurnQueueCleanly(session.promptQueue);
    this.#sessions.delete(driverSessionId);
    this.#remoteToDriverSessionId.delete(
      this.#remoteKey(session.targetId, session.remoteSessionId),
    );
    this.#sessionSecrets.delete(driverSessionId);
    this.#purgePendingPermissionsForSession(driverSessionId);

    const rt = this.#runtimes.get(session.targetId);
    if (rt && rt.connected && rt.initialized !== null) {
      try {
        await this.#sendRpc(rt, 'unsubscribe', { channel: session.channel });
      } catch {
        // ignore unsubscribe error
      }
      try {
        await this.#sendRpc(rt, 'disposeSession', { sessionId: session.remoteSessionId });
      } catch {
        // ignore disposeSession error
      }
    }
  }

  async respondPermission(promptId: string, response: DriverPermissionResponse): Promise<void> {
    const pending = this.#pendingPermissions.get(promptId);
    if (!pending) {
      throw new Error(`No pending AHP permission prompt for promptId "${promptId}".`);
    }
    if (pending.responding) {
      throw new Error(`AHP permission prompt "${promptId}" is already being resolved.`);
    }

    const session = this.#sessions.get(pending.driverSessionId);
    if (!session || session.disposed) {
      this.#pendingPermissions.delete(promptId);
      throw new Error(`AHP session "${pending.driverSessionId}" is disposed.`);
    }

    if (
      session.reducerState.status !== 'running' ||
      (session.reducerState.activeTurnId !== undefined &&
        session.reducerState.activeTurnId !== pending.turnId)
    ) {
      this.#pendingPermissions.delete(promptId);
      throw new Error(
        `Stale AHP permission prompt "${promptId}" for inactive turn "${pending.turnId}".`,
      );
    }

    if (
      response.optionId !== undefined &&
      pending.options.length > 0 &&
      !pending.options.some((o) => o.optionId === response.optionId)
    ) {
      throw new Error(
        `Invalid AHP permission optionId "${response.optionId}" for prompt "${promptId}".`,
      );
    }

    const rt = this.#runtimes.get(pending.targetId);
    if (!rt) {
      this.#pendingPermissions.delete(promptId);
      throw new Error(`Unknown AHP target "${pending.targetId}".`);
    }

    pending.responding = true;
    try {
      await this.#ensureConnected(rt);
      if (session.disposed) {
        this.#pendingPermissions.delete(promptId);
        throw new Error(`AHP session "${pending.driverSessionId}" was disposed.`);
      }
      await this.#sendRpc(rt, 'dispatchAction', {
        channel: pending.channel,
        action: {
          type: 'chat/permissionResponse',
          sessionId: session.remoteSessionId,
          turnId: pending.turnId,
          promptId: pending.remotePromptId,
          outcome: response.outcome,
          ...(response.optionId !== undefined ? { optionId: response.optionId } : {}),
          ...(response.answerText !== undefined ? { answerText: response.answerText } : {}),
          ...(response.reason !== undefined ? { reason: response.reason } : {}),
        },
      });
      this.#pendingPermissions.delete(promptId);
    } catch (err) {
      pending.responding = false;
      throw new Error(this.#sanitizeError(err));
    }
  }

  onEvent(listener: (event: DriverEvent) => void): () => void {
    this.#eventListeners.add(listener);
    return () => {
      this.#eventListeners.delete(listener);
    };
  }

  onPermissionRequest(listener: (prompt: DriverPermissionPrompt) => void): () => void {
    this.#permissionListeners.add(listener);
    return () => {
      this.#permissionListeners.delete(listener);
    };
  }

  // -------------------------------------------------------------------------
  // Target Resolution, Secret Scrubbing & Event Dispatch
  // -------------------------------------------------------------------------

  #remoteKey(targetId: string, remoteSessionId: string): string {
    return `${targetId}\0${remoteSessionId}`;
  }

  #purgePendingPermissionsForSession(driverSessionId: string, turnId?: string): void {
    for (const [pid, perm] of this.#pendingPermissions.entries()) {
      if (
        perm.driverSessionId === driverSessionId &&
        (turnId === undefined || perm.turnId === turnId)
      ) {
        this.#pendingPermissions.delete(pid);
      }
    }
  }

  #resolveTarget(profileId: string | undefined): AhpTargetConfig {
    if (profileId) {
      const target = this.#targetsById.get(profileId);
      if (!target) {
        throw new Error(
          `Unknown AHP v1.1 driverProfile "${profileId}". Configured profiles: ${
            this.#targetsList.map((t) => t.id).join(', ') || '(none)'
          }.`,
        );
      }
      return target;
    }
    if (this.#targetsList.length === 1) {
      return this.#targetsList[0]!;
    }
    throw new Error(
      this.#targetsList.length === 0
        ? 'No AHP v1.1 targets are configured on this host.'
        : 'Multiple AHP v1.1 targets are configured; specify driverProfile.',
    );
  }

  #resolveBearerHeader(target: AhpTargetConfig): string | undefined {
    if (!target.authEnvVar) return undefined;
    const raw = this.#env[target.authEnvVar];
    if (typeof raw !== 'string' || !raw.trim()) {
      throw new Error(
        `Missing required AHP auth environment variable "${target.authEnvVar}" for target "${target.id}".`,
      );
    }
    const trimmed = raw.trim();
    if (/[\x00-\x1f\x7f]/.test(trimmed)) {
      throw new Error(
        `Invalid AHP auth token format in environment variable "${target.authEnvVar}".`,
      );
    }
    if (/^bearer(?:\s+|$)/i.test(trimmed)) {
      const stripped = trimmed.replace(/^bearer(?:\s+|$)/i, '').trim();
      if (!stripped) {
        throw new Error(
          `Invalid empty Bearer token in environment variable "${target.authEnvVar}".`,
        );
      }
      return `Bearer ${stripped}`;
    }
    return `Bearer ${trimmed}`;
  }

  #collectSecrets(extra: readonly string[] = []): string[] {
    const secrets = new Set<string>();
    const addEncoded = (s: string) => {
      if (s.length < 4) return;
      secrets.add(s);
      try {
        const encoded = encodeURIComponent(s);
        if (encoded.length >= 4) secrets.add(encoded);
      } catch {
        // ignore encoding errors
      }
    };
    const addSecret = (val: string) => {
      const trimmed = val.trim();
      if (trimmed.length < 4) return;
      addEncoded(trimmed);
      if (/^bearer\s+/i.test(trimmed)) {
        const stripped = trimmed.replace(/^bearer\s+/i, '').trim();
        if (stripped.length >= 4) {
          addEncoded(stripped);
          addEncoded(`Bearer ${stripped}`);
        }
      } else {
        addEncoded(`Bearer ${trimmed}`);
      }
    };

    for (const target of this.#targetsList) {
      if (!target.authEnvVar) continue;
      const raw = this.#env[target.authEnvVar];
      if (typeof raw === 'string') addSecret(raw);
    }
    for (const list of this.#sessionSecrets.values()) {
      for (const s of list) addSecret(s);
    }
    for (const s of extra) addSecret(s);

    return [...secrets].sort((a, b) => b.length - a.length);
  }

  #sanitizeText(text: string, extraSecrets: readonly string[] = []): string {
    let out = text;
    for (const secret of this.#collectSecrets(extraSecrets)) {
      if (out.includes(secret)) {
        out = out.split(secret).join('[REDACTED]');
      }
    }
    return out
      .replace(
        /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
        '[REDACTED_PRIVATE_KEY]',
      )
      .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer [REDACTED]')
      .replace(/\bag(?:rp|rt|st|dt)1\.[A-Za-z0-9._-]{12,}/g, '[REDACTED]')
      .replace(
        /(^|[^A-Za-z0-9_-])([A-Za-z0-9_-]*(?:AG_REMOTE_SWARM_TOKEN|authorization|api[_-]?key|secret|password|token))(['"]?\s*[:=]\s*)(['"]?)[^\s'",;}\]]{6,}\4/gi,
        (_m, prefix: string, key: string, sep: string, quote: string) =>
          `${prefix}${key}${sep}${quote}[REDACTED]${quote}`,
      );
  }

  #scrubExtra(err: unknown, extraSecrets: readonly string[]): string {
    const raw = err instanceof Error ? err.message : String(err);
    return this.#sanitizeText(raw, extraSecrets);
  }

  #sanitizeError(err: unknown): string {
    return this.#scrubExtra(err, []);
  }

  #emitEvent(event: DriverEvent): void {
    for (const listener of this.#eventListeners) {
      try {
        listener(event);
      } catch {
        // isolate subscriber errors
      }
    }
  }

  #emitPermission(prompt: DriverPermissionPrompt): void {
    for (const listener of this.#permissionListeners) {
      try {
        listener(prompt);
      } catch {
        // isolate subscriber errors
      }
    }
  }

  // -------------------------------------------------------------------------
  // Connection Management (Native Node 26 WebSocket & Allowlisted Stdio)
  // -------------------------------------------------------------------------

  async #teardownRuntimeTransport(
    rt: AhpTargetRuntime,
    reason: string,
    resetReconnectState: boolean,
  ): Promise<void> {
    if (rt.reconnectTimer) {
      clearTimeout(rt.reconnectTimer);
      rt.reconnectTimer = null;
    }
    rt.connected = false;
    rt.initialized = null;
    if (resetReconnectState) {
      rt.reconnectAttempt = 0;
      rt.rawStderrBuf = '';
      rt.stderrSnippet = '';
    }
    this.#rejectAllPendingRpcs(rt, new Error(reason));

    if (rt.ws) {
      const wsToClose = rt.ws;
      rt.ws = null;
      try {
        wsToClose.close(1000, 'transport teardown');
      } catch {
        // ignore close error
      }
    }

    if (rt.child) {
      const childToReap = rt.child;
      rt.child = null;
      if (childToReap.pid !== undefined) {
        await reapProcessTree({
          pid: childToReap.pid,
          graceMs: 1_500,
          sendCancel: () => {
            try {
              childToReap.stdin?.end();
            } catch {
              // ignore stdin close error
            }
          },
        }).catch(() => undefined);
      }
    }
  }

  async #ensureConnected(rt: AhpTargetRuntime): Promise<void> {
    if (this.#stopped) throw new Error('AhpV1Driver is stopped.');
    if (rt.connected && rt.initialized !== null) return;
    if (rt.connecting) return rt.connecting;

    if (rt.reconnectTimer) {
      clearTimeout(rt.reconnectTimer);
      rt.reconnectTimer = null;
    }

    rt.connecting = (async () => {
      try {
        if (rt.target.transport === 'ws') {
          await this.#connectWebSocket(rt);
        } else {
          await this.#connectStdio(rt);
        }

        if (this.#stopped) {
          throw new Error('AhpV1Driver is stopped.');
        }

        const negotiatedRaw = await this.#sendRpc(rt, 'initialize', {
          clientInfo: { name: 'antigravity-remote', version: this.#version },
          protocolVersions: rt.target.protocolVersions ?? [...AHP_SUPPORTED_PROTOCOL_VERSIONS],
        });
        const initialized = AhpInitializeResultSchema.parse(negotiatedRaw);

        if (this.#stopped) {
          throw new Error('AhpV1Driver is stopped.');
        }

        rt.initialized = initialized;
        rt.reconnectAttempt = 0;
        rt.lastError = undefined;

        // Subscribe to root AHP channel for target-level notifications (optional on minimal hosts)
        try {
          await this.#sendRpc(rt, 'subscribe', { channel: 'ahp-root://', afterSeq: 0 });
        } catch (rootSubErr) {
          if (this.#stopped || !rt.connected) {
            throw rootSubErr;
          }
        }

        // If active sessions already exist (e.g., reconnect via sendPrompt/respondPermission/timer),
        // resubscribe all healthy session channels independently.
        if (this.#hasActiveSessionsForTarget(rt.target.id)) {
          await this.#resubscribeAllActiveSessions(rt);
        }
      } catch (err) {
        const safeReason = this.#sanitizeError(err);
        await this.#teardownRuntimeTransport(rt, safeReason, false);
        throw err;
      }
    })().finally(() => {
      rt.connecting = null;
    });

    return rt.connecting;
  }

  async #connectWebSocket(rt: AhpTargetRuntime): Promise<void> {
    const target = rt.target;
    const validatedUrl = validateAhpWsUrl(target.endpointUrl!, target.allowWsLocalhost === true);
    const authHeader = this.#resolveBearerHeader(target);
    const timeoutMs = target.timeoutMs ?? this.#defaultTimeoutMs;

    const WsCtor = globalThis.WebSocket as unknown as NodeWebSocketCtor | undefined;
    if (typeof WsCtor !== 'function') {
      throw new Error('Built-in Node 26 WebSocket is unavailable in this runtime.');
    }

    const ws = authHeader
      ? new WsCtor(validatedUrl.href, { headers: { Authorization: authHeader } })
      : new WsCtor(validatedUrl.href);
    ws.binaryType = 'arraybuffer';

    await new Promise<void>((resolveConnect, rejectConnect) => {
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          ws.close();
        } catch {
          // ignore
        }
        rejectConnect(new Error(`AHP WebSocket connect timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      timer.unref();

      ws.addEventListener(
        'open',
        () => {
          if (settled) {
            try {
              ws.close(1000, 'late open');
            } catch {
              // ignore
            }
            return;
          }
          settled = true;
          cleanup();
          if (this.#stopped) {
            try {
              ws.close(1000, 'driver stopped');
            } catch {
              // ignore
            }
            rejectConnect(new Error('AhpV1Driver is stopped.'));
            return;
          }
          rt.ws = ws;
          rt.connected = true;
          resolveConnect();
        },
        { once: true },
      );

      ws.addEventListener(
        'error',
        () => {
          if (settled) return;
          settled = true;
          cleanup();
          rejectConnect(
            new Error(`AHP WebSocket connection failed for target "${target.id}".`),
          );
        },
        { once: true },
      );

      ws.addEventListener(
        'close',
        () => {
          if (settled) return;
          settled = true;
          cleanup();
          rejectConnect(
            new Error(`AHP WebSocket closed before opening for target "${target.id}".`),
          );
        },
        { once: true },
      );
    });

    ws.addEventListener('message', (ev) => {
      const data = ev.data;
      if (typeof data === 'string') {
        if (Buffer.byteLength(data, 'utf8') > MAX_AHP_FRAME_BYTES) return;
        this.#handleIncomingJsonFrame(rt, data);
        return;
      }
      if (data instanceof ArrayBuffer) {
        if (data.byteLength > MAX_AHP_FRAME_BYTES) return;
        this.#handleIncomingJsonFrame(rt, Buffer.from(data).toString('utf8'));
        return;
      }
      if (ArrayBuffer.isView(data)) {
        if (data.byteLength > MAX_AHP_FRAME_BYTES) return;
        this.#handleIncomingJsonFrame(
          rt,
          Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('utf8'),
        );
        return;
      }
      if (typeof Blob !== 'undefined' && data instanceof Blob) {
        if (data.size > MAX_AHP_FRAME_BYTES) return;
        void data
          .arrayBuffer()
          .then((ab) => {
            if (ab.byteLength <= MAX_AHP_FRAME_BYTES && rt.ws === ws) {
              this.#handleIncomingJsonFrame(rt, Buffer.from(ab).toString('utf8'));
            }
          })
          .catch(() => undefined);
      }
    });

    ws.addEventListener('close', () => {
      if (rt.ws !== ws) return;
      rt.ws = null;
      rt.connected = false;
      rt.initialized = null;
      this.#rejectAllPendingRpcs(
        rt,
        new Error(`AHP WebSocket closed for target "${target.id}".`),
      );
      if (!this.#stopped && this.#hasActiveSessionsForTarget(target.id)) {
        this.#scheduleReconnect(rt);
      }
    });
  }

  async #connectStdio(rt: AhpTargetRuntime): Promise<void> {
    const target = rt.target;
    if (!target.command || !target.command.trim()) {
      throw new Error(`AHP stdio target "${target.id}" has no command configured.`);
    }

    const child = spawn(target.command, [...(target.args ?? [])], {
      shell: false,
      detached: process.platform !== 'win32',
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      env: buildAllowlistedStdioEnv(this.#env, target.authEnvVar),
    });

    const framer = new NdjsonFramer(MAX_AHP_FRAME_BYTES);
    rt.child = child;
    rt.connected = true;
    rt.rawStderrBuf = '';
    rt.stderrSnippet = '';

    child.stdin?.on('error', () => {
      // Prevent uncaught EPIPE errors if child exits mid-write; exit/error handler rejects pending RPCs
    });

    child.stdout?.on('data', (chunk: Buffer) => {
      if (rt.child !== child) return;
      try {
        const frames = framer.push(chunk);
        for (const frame of frames) {
          this.#handleIncomingObject(rt, frame);
        }
      } catch (err) {
        const safeErr = this.#sanitizeError(err);
        rt.lastError = safeErr;
        // Notify active sessions once before teardown nulls rt.child (avoiding duplicate exit events)
        for (const session of this.#sessions.values()) {
          if (session.targetId === target.id && !session.disposed) {
            session.inFlightTurnId = undefined;
            session.promptQueue.length = 0;
            this.#purgePendingPermissionsForSession(session.driverSessionId);
            this.#emitEvent({
              type: 'session.exited',
              driverSessionId: session.driverSessionId,
              code: null,
              signal: 'SIGKILL',
              timestamp: new Date().toISOString(),
            });
          }
        }
        // Tear down desynchronized/oversized stdio stream fail-closed
        void this.#teardownRuntimeTransport(
          rt,
          `AHP stdio framing error on target "${target.id}": ${safeErr}`,
          false,
        );
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (rt.child !== child) return;
      rt.rawStderrBuf = (rt.rawStderrBuf + chunk.toString('utf8')).slice(
        -(MAX_STDERR_SNIPPET_CHARS * 2),
      );
      // Sanitize AFTER concatenating chunks so secrets split across chunk boundaries are scrubbed
      rt.stderrSnippet = this.#sanitizeText(rt.rawStderrBuf).slice(-MAX_STDERR_SNIPPET_CHARS);
    });

    child.once('error', (err) => {
      if (rt.child !== child) return;
      rt.connected = false;
      rt.initialized = null;
      rt.child = null;
      const safeMsg = this.#sanitizeError(err);
      rt.lastError = safeMsg;
      this.#rejectAllPendingRpcs(
        rt,
        new Error(`AHP stdio target "${target.id}" error: ${safeMsg}`),
      );
    });

    child.once('exit', (code, signal) => {
      if (rt.child !== child) return;
      rt.connected = false;
      rt.initialized = null;
      rt.child = null;
      this.#rejectAllPendingRpcs(
        rt,
        new Error(
          `AHP stdio target "${target.id}" exited (code=${String(code)}, signal=${String(signal)}).`,
        ),
      );
      for (const session of this.#sessions.values()) {
        if (session.targetId === target.id && !session.disposed) {
          session.inFlightTurnId = undefined;
          session.promptQueue.length = 0;
          this.#purgePendingPermissionsForSession(session.driverSessionId);
          this.#emitEvent({
            type: 'session.exited',
            driverSessionId: session.driverSessionId,
            code,
            signal,
            timestamp: new Date().toISOString(),
          });
        }
      }
    });
  }

  #hasActiveSessionsForTarget(targetId: string): boolean {
    for (const s of this.#sessions.values()) {
      if (s.targetId === targetId && !s.disposed) return true;
    }
    return false;
  }

  #scheduleReconnect(rt: AhpTargetRuntime): void {
    if (this.#stopped || rt.reconnectTimer || rt.target.transport !== 'ws') return;
    const delayMs = Math.min(
      MAX_RECONNECT_DELAY_MS,
      this.#reconnectBaseMs * 2 ** Math.min(rt.reconnectAttempt, 6),
    );
    rt.reconnectAttempt += 1;
    rt.reconnectTimer = setTimeout(() => {
      rt.reconnectTimer = null;
      if (this.#stopped || !this.#hasActiveSessionsForTarget(rt.target.id)) return;
      void (async () => {
        try {
          await this.#ensureConnected(rt);
        } catch (err) {
          rt.lastError = this.#sanitizeError(err);
          if (!this.#stopped && !rt.connected && this.#hasActiveSessionsForTarget(rt.target.id)) {
            this.#scheduleReconnect(rt);
          }
        }
      })();
    }, delayMs);
    rt.reconnectTimer.unref();
  }

  async #resubscribeAllActiveSessions(rt: AhpTargetRuntime): Promise<void> {
    const activeSessions = [...this.#sessions.values()].filter(
      (s) => s.targetId === rt.target.id && !s.disposed,
    );
    for (const session of activeSessions) {
      if (this.#stopped || !rt.connected) break;
      if (session.disposed) continue;
      try {
        await this.#resubscribeSession(rt, session);
      } catch (err) {
        // Isolate per-session resubscribe failures so one vanished session never starves healthy ones
        rt.lastError = this.#sanitizeError(err);
      }
    }
  }

  async #resubscribeSession(rt: AhpTargetRuntime, session: AhpSessionEntry): Promise<void> {
    const afterSeq = Math.max(0, session.reducerState.lastSeq);
    const subRaw = await this.#sendRpc(rt, 'subscribe', {
      channel: session.channel,
      afterSeq,
    });
    const parsed = AhpSubscribeResultSchema.safeParse(subRaw);
    if (parsed.success && parsed.data.snapshot?.pendingActions) {
      for (const action of parsed.data.snapshot.pendingActions) {
        this.#handleIncomingAction(session.targetId, action);
      }
    }
  }

  // -------------------------------------------------------------------------
  // JSON-RPC 2.0 Framing & Reducer Event Mapping
  // -------------------------------------------------------------------------

  #sendRpc(
    rt: AhpTargetRuntime,
    method: string,
    params: Record<string, unknown>,
  ): Promise<unknown> {
    if (!rt.connected) {
      return Promise.reject(new Error(`AHP target "${rt.target.id}" is not connected.`));
    }

    const id = rt.nextRpcId++;
    const payload = { jsonrpc: '2.0' as const, id, method, params };
    const timeoutMs = rt.target.timeoutMs ?? this.#defaultTimeoutMs;

    return new Promise((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        rt.pendingRpcs.delete(id);
        rejectPromise(
          new Error(
            `AHP RPC "${method}" timed out after ${timeoutMs}ms on target "${rt.target.id}".`,
          ),
        );
      }, timeoutMs);
      timer.unref();

      rt.pendingRpcs.set(id, {
        method,
        resolve: resolvePromise,
        reject: rejectPromise,
        timer,
      });

      try {
        if (rt.ws) {
          if (rt.ws.readyState !== WS_READY_STATE_OPEN) {
            throw new Error(`AHP WebSocket for target "${rt.target.id}" is not open.`);
          }
          const serialized = JSON.stringify(payload);
          const bytes = Buffer.byteLength(serialized, 'utf8');
          if (bytes > MAX_AHP_FRAME_BYTES) {
            throw new Error(
              `AHP outbound WebSocket frame exceeds ${MAX_AHP_FRAME_BYTES} byte limit (${bytes} bytes).`,
            );
          }
          rt.ws.send(serialized);
        } else if (rt.child?.stdin && !rt.child.stdin.destroyed) {
          rt.child.stdin.write(encodeNdjsonLine(payload, MAX_AHP_FRAME_BYTES));
        } else {
          throw new Error(`AHP target "${rt.target.id}" transport is closed.`);
        }
      } catch (err) {
        clearTimeout(timer);
        rt.pendingRpcs.delete(id);
        rejectPromise(new Error(this.#sanitizeError(err)));
      }
    });
  }

  #rejectAllPendingRpcs(rt: AhpTargetRuntime, err: Error): void {
    for (const [id, pending] of rt.pendingRpcs.entries()) {
      clearTimeout(pending.timer);
      rt.pendingRpcs.delete(id);
      pending.reject(err);
    }
  }

  #handleIncomingJsonFrame(rt: AhpTargetRuntime, text: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return;
    }
    this.#handleIncomingObject(rt, parsed);
  }

  #handleIncomingObject(rt: AhpTargetRuntime, raw: unknown): void {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
    const obj = raw as Record<string, unknown>;

    // JSON-RPC 2.0 response
    if (
      typeof obj['id'] === 'number' &&
      (obj['result'] !== undefined || obj['error'] !== undefined)
    ) {
      const pending = rt.pendingRpcs.get(obj['id']);
      if (!pending) return;
      clearTimeout(pending.timer);
      rt.pendingRpcs.delete(obj['id']);

      if (obj['error'] && typeof obj['error'] === 'object') {
        const errObj = obj['error'] as Record<string, unknown>;
        const msg = typeof errObj['message'] === 'string' ? errObj['message'] : 'AHP RPC error';
        pending.reject(new Error(this.#sanitizeText(`AHP "${pending.method}" error: ${msg}`)));
      } else {
        pending.resolve(obj['result']);
      }
      return;
    }

    // JSON-RPC 2.0 server notification (`channel/action` or `channel/snapshot`)
    const method = typeof obj['method'] === 'string' ? obj['method'] : '';
    const params =
      obj['params'] && typeof obj['params'] === 'object' && !Array.isArray(obj['params'])
        ? (obj['params'] as Record<string, unknown>)
        : {};

    if (method === 'channel/action') {
      const rawAction = params['action'] ?? params;
      const parsedAction = AhpActionEnvelopeSchema.safeParse(rawAction);
      if (parsedAction.success) {
        this.#handleIncomingAction(rt.target.id, parsedAction.data);
      }
      return;
    }

    if (method === 'channel/snapshot') {
      const pendingActions = Array.isArray(params['pendingActions'])
        ? params['pendingActions']
        : Array.isArray(
              (params['snapshot'] as Record<string, unknown> | undefined)?.['pendingActions'],
            )
          ? ((params['snapshot'] as Record<string, unknown>)['pendingActions'] as unknown[])
          : [];
      for (const rawAct of pendingActions) {
        const parsedAction = AhpActionEnvelopeSchema.safeParse(rawAct);
        if (parsedAction.success) {
          this.#handleIncomingAction(rt.target.id, parsedAction.data);
        }
      }
    }
  }

  #handleIncomingAction(targetId: string, action: AhpActionEnvelope): void {
    const driverSessionId = this.#remoteToDriverSessionId.get(
      this.#remoteKey(targetId, action.sessionId),
    );
    if (!driverSessionId) return;
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed) return;

    const { nextState, applied } = applyAhpActionToState(session.reducerState, action);
    session.reducerState = nextState;
    if (!applied) return;

    const timestamp = action.timestamp ?? new Date().toISOString();

    switch (action.type) {
      case 'chat/turnStarted':
        session.inFlightTurnId = action.turnId;
        this.#emitEvent({
          type: 'turn.started',
          driverSessionId,
          turnId: action.turnId,
          timestamp,
        });
        break;

      case 'chat/delta':
        this.#emitEvent({
          type: 'turn.delta',
          driverSessionId,
          turnId: action.turnId,
          text: this.#sanitizeText(action.text),
          channel: action.channel ?? 'message',
          timestamp,
        });
        break;

      case 'chat/toolCall': {
        const mappedStatus = action.status === 'pending' ? 'started' : action.status;
        this.#emitEvent({
          type: 'turn.tool_call',
          driverSessionId,
          turnId: action.turnId,
          toolCallId: action.toolCallId,
          toolName: this.#sanitizeText(action.toolName),
          status: mappedStatus,
          ...(action.sourceAgent !== undefined ? { sourceAgent: action.sourceAgent } : {}),
          ...(action.subagentId !== undefined ? { subagentId: action.subagentId } : {}),
          ...(action.summary !== undefined
            ? { summary: this.#sanitizeText(clampString(action.summary, MAX_SUMMARY_CHARS)) }
            : {}),
          ...(action.affectedPaths !== undefined
            ? { affectedPaths: action.affectedPaths.map((p) => this.#sanitizeText(p)) }
            : {}),
          timestamp,
        });
        break;
      }

      case 'chat/diff':
        this.#emitEvent({
          type: 'turn.diff',
          driverSessionId,
          turnId: action.turnId,
          path: this.#sanitizeText(action.path),
          diff: this.#sanitizeText(action.diff),
          timestamp,
        });
        break;

      case 'chat/permissionRequested': {
        // Deduplicate repeated remotePromptId on the same session
        for (const existingPerm of this.#pendingPermissions.values()) {
          if (
            existingPerm.driverSessionId === driverSessionId &&
            existingPerm.remotePromptId === action.promptId
          ) {
            return;
          }
        }

        const localPromptId = `ahp-perm-${randomUUID()}`;
        const options: DriverPermissionOption[] =
          action.options && action.options.length > 0
            ? action.options.map((o) => ({
                optionId: o.optionId,
                label: this.#sanitizeText(o.label),
                kind:
                  o.kind === 'allow_once' || o.kind === 'allow_always'
                    ? 'allow_once'
                    : 'reject_once',
              }))
            : [
                { optionId: 'allow', label: 'Allow', kind: 'allow_once' },
                { optionId: 'deny', label: 'Deny', kind: 'reject_once' },
              ];
        this.#pendingPermissions.set(localPromptId, {
          promptId: localPromptId,
          remotePromptId: action.promptId,
          driverSessionId,
          targetId,
          channel: session.channel,
          turnId: action.turnId,
          options,
          responding: false,
        });
        const sanitizedToolName = this.#sanitizeText(action.toolName ?? 'ahp_permission');
        const sanitizedSummary = this.#sanitizeText(clampString(action.toolSummary, MAX_SUMMARY_CHARS));
        const sanitizedArgs = this.#sanitizeText(
          clampString(action.argumentsPreview, MAX_ARGUMENTS_PREVIEW_CHARS),
        );
        let extractedCommandLine: string | undefined =
          typeof action.commandLine === 'string' && action.commandLine.trim()
            ? this.#sanitizeText(action.commandLine.trim())
            : undefined;
        if (!extractedCommandLine && action.argumentsPreview.trim().startsWith('{')) {
          try {
            const parsedArgs = JSON.parse(action.argumentsPreview) as Record<string, unknown>;
            for (const key of ['commandLine', 'CommandLine', 'command', 'cmd']) {
              if (typeof parsedArgs[key] === 'string' && (parsedArgs[key] as string).trim()) {
                extractedCommandLine = this.#sanitizeText((parsedArgs[key] as string).trim());
                break;
              }
            }
          } catch {
            // Non-JSON argumentsPreview
          }
        }
        this.#emitPermission({
          promptId: localPromptId,
          driverSessionId,
          turnId: action.turnId,
          kind: action.kind,
          sourceAgent: action.sourceAgent,
          toolName: sanitizedToolName,
          toolSummary: sanitizedSummary,
          argumentsPreview: sanitizedArgs,
          ...(extractedCommandLine !== undefined ? { commandLine: extractedCommandLine } : {}),
          ...(action.affectedPaths !== undefined
            ? { affectedPaths: action.affectedPaths.map((p) => this.#sanitizeText(p)) }
            : {}),
          options,
        });
        break;
      }

      case 'chat/turnCompleted':
        if (session.inFlightTurnId === action.turnId || nextState.activeTurnId === undefined) {
          session.inFlightTurnId = undefined;
        }
        this.#purgePendingPermissionsForSession(driverSessionId, action.turnId);
        this.#emitEvent({
          type: 'turn.completed',
          driverSessionId,
          turnId: action.turnId,
          text: this.#sanitizeText(action.text ?? nextState.turnText),
          ...(action.stopReason !== undefined
            ? { stopReason: this.#sanitizeText(action.stopReason) }
            : {}),
          modifiedFiles: [...nextState.modifiedFiles]
            .sort()
            .map((f) => this.#sanitizeText(f)),
          timestamp,
        });
        this.#drainPromptQueue(session);
        break;

      case 'chat/turnFailed':
        if (session.inFlightTurnId === action.turnId || nextState.activeTurnId === undefined) {
          session.inFlightTurnId = undefined;
        }
        this.#purgePendingPermissionsForSession(driverSessionId, action.turnId);
        this.#emitEvent({
          type: 'turn.failed',
          driverSessionId,
          turnId: action.turnId,
          error: this.#sanitizeText(action.error),
          timestamp,
        });
        this.#drainPromptQueue(session);
        break;

      case 'chat/turnCancelled':
        if (session.inFlightTurnId === action.turnId || nextState.activeTurnId === undefined) {
          session.inFlightTurnId = undefined;
        }
        this.#purgePendingPermissionsForSession(driverSessionId, action.turnId);
        this.#emitEvent({
          type: 'turn.cancelled',
          driverSessionId,
          turnId: action.turnId,
          ...(action.reason !== undefined ? { reason: this.#sanitizeText(action.reason) } : {}),
          timestamp,
        });
        this.#drainPromptQueue(session);
        break;
    }
  }

  #drainPromptQueue(session: AhpSessionEntry): void {
    if (session.disposed || session.inFlightTurnId !== undefined || session.promptQueue.length === 0) {
      return;
    }
    const next = session.promptQueue.shift();
    if (!next) return;
    const rt = this.#runtimes.get(session.targetId);
    if (!rt) return;

    session.inFlightTurnId = next.turnId;
    void (async () => {
      try {
        await this.#ensureConnected(rt);
        if (session.disposed) return;
        await this.#sendRpc(rt, 'dispatchAction', {
          channel: session.channel,
          action: {
            type: 'chat/sendPrompt',
            sessionId: session.remoteSessionId,
            turnId: next.turnId,
            prompt: next.prompt,
            mode: 'queue',
          },
        });
      } catch (err) {
        if (session.inFlightTurnId === next.turnId) {
          session.inFlightTurnId = undefined;
        }
        if (!session.disposed) {
          this.#emitEvent({
            type: 'turn.failed',
            driverSessionId: session.driverSessionId,
            turnId: next.turnId,
            error: this.#sanitizeError(err),
            timestamp: new Date().toISOString(),
          });
          // Continue draining remaining queued prompts so one transient failure never strands the queue
          this.#drainPromptQueue(session);
        }
      }
    })();
  }
}

export { computeTargetCapabilities };
