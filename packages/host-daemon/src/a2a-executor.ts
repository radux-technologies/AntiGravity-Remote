import { randomUUID } from 'node:crypto';
import { basename } from 'node:path';
import {
  Role,
  TaskState,
  type Artifact,
  type Message,
  type Part,
  type Task,
} from '@a2a-js/sdk';
import {
  RequestMalformedError,
  UnsupportedOperationError,
} from '@a2a-js/sdk/errors';
import {
  AgentEvent,
  type AgentExecutor,
  type ExecutionEventBus,
  type RequestContext,
} from '@a2a-js/sdk/server';
import {
  AG_A2A_EXT,
  DEFAULT_MAX_MESSAGE_BYTES,
  extractTextFromA2aMessage,
  InboundA2aConfigSchema,
  type ApprovalRequest,
  type CapabilityLease,
  type DelegationHop,
  type EventEnvelope,
  type InboundA2aAuthMode,
  type InboundA2aConfig,
  type InboundA2aSkillConfig,
  type IsolationMode,
  type PermissionMode,
  type RemoteRpcMethods,
  type SessionCreateParams,
  type SessionLifecycle,
  type SessionOrigin,
  type TrustedPeerPolicy,
} from '@ag-remote/protocol';
import type { HandleRpcContext, HostDaemon } from './daemon.js';
import { STAGED_CONTEXT_SUBDIR } from './artifacts.js';

const DEFAULT_TURN_WAIT_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes
const MAX_TASK_TEXT_BYTES = 256 * 1024;
const MAX_DIFF_CHUNK_UTF8_BYTES = 240 * 1024;
const MAX_DATA_PART_JSON_BYTES = 128 * 1024;
const MAX_RAW_ATTACHMENTS_PER_MESSAGE = 16;
const MAX_RAW_ATTACHMENT_BYTES = 2 * 1024 * 1024;
const STREAM_SCRUB_LOOKBEHIND_CHARS = 256;
const MAX_CONTEXT_BINDINGS = 512;

export interface A2aAuthenticatedCaller {
  readonly authKind: InboundA2aAuthMode;
  readonly actor: string;
  readonly peerHostId?: string | undefined;
  readonly knownPeer?: TrustedPeerPolicy | undefined;
  readonly lease?: CapabilityLease | undefined;
  readonly isLocalAttach?: boolean | undefined;
  readonly serverVerifiedOverlayWhois?: boolean | undefined;
}

export interface A2aExecutorOptions {
  readonly daemon: HostDaemon;
  readonly config: InboundA2aConfig;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly turnTimeoutMs?: number | undefined;
}

interface StagedAttachmentInput {
  readonly relativePath: string;
  readonly content: string;
  readonly encoding: 'base64';
  readonly mediaType: string;
  readonly byteLength: number;
}

interface ContextBinding {
  readonly contextId: string;
  readonly sessionId: string;
  readonly skillId: string;
  readonly ownerActor: string;
  readonly authKind: InboundA2aAuthMode;
  readonly disposeOnComplete: boolean;
  readonly effectiveMode: PermissionMode;
  taskId: string;
  activeTurnId: string | undefined;
  pendingElicitationId: string | undefined;
  elicitationTimer: ReturnType<typeof setTimeout> | null;
  disposed: boolean;
}

interface ActiveExecution {
  readonly taskId: string;
  readonly contextId: string;
  readonly ownerActor: string;
  readonly authKind: InboundA2aAuthMode;
  readonly eventBus: ExecutionEventBus;
  sessionId: string | undefined;
  cancel: (reason: string) => void;
}

function asRecord(val: unknown): Record<string, unknown> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return {};
  return val as Record<string, unknown>;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

export function buildDaemonRpcContext(caller: A2aAuthenticatedCaller): HandleRpcContext {
  return {
    isRemote: caller.isLocalAttach !== true,
    ...(caller.peerHostId !== undefined ? { authenticatedPeerHostId: caller.peerHostId } : {}),
    ...(caller.serverVerifiedOverlayWhois === true ? { serverVerifiedOverlayWhois: true } : {}),
  };
}

export function mapSessionLifecycleToTaskState(lifecycle: SessionLifecycle): TaskState {
  switch (lifecycle) {
    case 'creating':
      return TaskState.TASK_STATE_SUBMITTED;
    case 'running':
    case 'cancelling':
      return TaskState.TASK_STATE_WORKING;
    case 'needs_input':
      return TaskState.TASK_STATE_INPUT_REQUIRED;
    case 'idle':
    case 'completed':
      return TaskState.TASK_STATE_COMPLETED;
    case 'failed':
      return TaskState.TASK_STATE_FAILED;
    case 'disposed':
      return TaskState.TASK_STATE_CANCELED;
    default:
      return TaskState.TASK_STATE_UNSPECIFIED;
  }
}

function isTerminalTaskState(state: TaskState | undefined): boolean {
  return (
    state === TaskState.TASK_STATE_COMPLETED ||
    state === TaskState.TASK_STATE_FAILED ||
    state === TaskState.TASK_STATE_CANCELED ||
    state === TaskState.TASK_STATE_REJECTED
  );
}

function splitUtf8StringSafe(text: string, maxUtf8Bytes: number): string[] {
  if (!text) return [];
  if (Buffer.byteLength(text, 'utf8') <= maxUtf8Bytes) return [text];

  const chunks: string[] = [];
  let current = '';
  let currentBytes = 0;
  for (const ch of text) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (current.length > 0 && currentBytes + chBytes > maxUtf8Bytes) {
      chunks.push(current);
      current = ch;
      currentBytes = chBytes;
    } else {
      current += ch;
      currentBytes += chBytes;
    }
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

function collectSecretValues(
  env: NodeJS.ProcessEnv,
  bearerTokenEnvVars?: readonly string[],
): string[] {
  const secrets = new Set<string>();
  for (const varName of bearerTokenEnvVars ?? []) {
    const raw = env[varName];
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (trimmed.length >= 4) {
      secrets.add(trimmed);
      secrets.add(`Bearer ${trimmed}`);
      try {
        const encoded = encodeURIComponent(trimmed);
        if (encoded.length >= 4) secrets.add(encoded);
      } catch {
        // ignore invalid surrogate encoding error
      }
    }
  }
  return [...secrets].sort((a, b) => b.length - a.length);
}

/**
 * Scrubs configured bearer tokens and common secret/key/JWT patterns from outbound A2A output.
 */
export function scrubA2aOutputText(
  raw: string,
  env: NodeJS.ProcessEnv,
  bearerTokenEnvVars?: readonly string[],
): string {
  if (!raw) return raw;
  let out = raw;
  for (const secret of collectSecretValues(env, bearerTokenEnvVars)) {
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
    .replace(/\bya29\.[A-Za-z0-9._-]{8,}/g, '[REDACTED]')
    .replace(/\b1\/\/[A-Za-z0-9._-]{8,}/g, '[REDACTED]')
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b/g, '[REDACTED]')
    .replace(/\bag(?:rp|rt|st|dt)1\.[A-Za-z0-9._-]{12,}/g, '[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]')
    .replace(
      /\b(x-sidecar-token|brokerSessionHandle|bootToken|boardKeyB64u|AG_REMOTE_SWARM_TOKEN|access[_-]?token|refresh[_-]?token|api[_-]?key|client[_-]?secret|private[_-]?key|secret|password|passwd|authorization)['"]?\s*([:=])\s*(['"]?)[^\s'",;}\]]{6,}\3/gi,
      (_m, key: string, sep: string) => `${key}${sep}[REDACTED]`,
    );
}

function makeAgentTextMessage(taskId: string, contextId: string, text: string): Message {
  return {
    messageId: randomUUID(),
    contextId,
    taskId,
    role: Role.ROLE_AGENT,
    parts: [
      {
        content: { $case: 'text', value: text },
        metadata: undefined,
        filename: '',
        mediaType: 'text/plain',
      },
    ],
    metadata: undefined,
    extensions: [],
    referenceTaskIds: [],
  };
}

function sanitizeAttachmentFilename(raw: string, index: number, mediaType: string): string {
  const base = basename(raw.trim().replace(/\\/g, '/'))
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120);
  if (base && base !== '.' && base !== '..') {
    return `${index + 1}-${base}`;
  }
  const ext =
    mediaType === 'application/json'
      ? 'json'
      : mediaType === 'text/plain'
        ? 'txt'
        : mediaType === 'text/markdown'
          ? 'md'
          : 'bin';
  return `attachment-${index + 1}.${ext}`;
}

function extractMessagePayload(parts: readonly Part[]): {
  readonly promptText: string;
  readonly attachments: StagedAttachmentInput[];
} {
  const textSegments: string[] = [];
  const attachments: StagedAttachmentInput[] = [];
  const seenNames = new Set<string>();

  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (!part?.content) continue;
    switch (part.content.$case) {
      case 'text': {
        if (part.content.value.trim().length > 0) {
          textSegments.push(part.content.value);
        }
        break;
      }
      case 'data': {
        let serialized: string;
        try {
          serialized = JSON.stringify(part.content.value, null, 2);
        } catch {
          throw new RequestMalformedError('Message data part is not JSON-serializable.');
        }
        if (Buffer.byteLength(serialized, 'utf8') > MAX_DATA_PART_JSON_BYTES) {
          throw new RequestMalformedError(
            `Message data part exceeds ${MAX_DATA_PART_JSON_BYTES} byte limit.`,
          );
        }
        const label = part.filename
          ? `Structured data (${part.filename}${part.mediaType ? `, ${part.mediaType}` : ''})`
          : `Structured data${part.mediaType ? ` (${part.mediaType})` : ''}`;
        textSegments.push(`[${label}]\n${serialized}`);
        break;
      }
      case 'url': {
        const rawUrl = part.content.value.trim();
        if (!rawUrl || /[\r\n\0\s]/.test(rawUrl) || rawUrl.length > 4096) {
          throw new RequestMalformedError('Message url part contains an invalid or malformed URL.');
        }
        const meta = [part.filename, part.mediaType].filter(Boolean).join(', ');
        textSegments.push(`[Referenced URL${meta ? ` (${meta})` : ''}: ${rawUrl}]`);
        break;
      }
      case 'raw': {
        if (attachments.length >= MAX_RAW_ATTACHMENTS_PER_MESSAGE) {
          throw new RequestMalformedError(
            `Message exceeds maximum of ${MAX_RAW_ATTACHMENTS_PER_MESSAGE} raw file attachments.`,
          );
        }
        const buf = Buffer.isBuffer(part.content.value)
          ? part.content.value
          : Buffer.from(part.content.value as Uint8Array);
        if (buf.byteLength > MAX_RAW_ATTACHMENT_BYTES) {
          throw new RequestMalformedError(
            `Raw attachment exceeds maximum size of ${MAX_RAW_ATTACHMENT_BYTES} bytes.`,
          );
        }
        let relName = sanitizeAttachmentFilename(part.filename, attachments.length, part.mediaType);
        while (seenNames.has(relName)) {
          relName = `${randomUUID().slice(0, 8)}-${relName}`;
        }
        seenNames.add(relName);
        attachments.push({
          relativePath: relName,
          content: buf.toString('base64'),
          encoding: 'base64',
          mediaType: part.mediaType || 'application/octet-stream',
          byteLength: buf.byteLength,
        });
        break;
      }
    }
  }

  return {
    promptText: textSegments.join('\n').trim(),
    attachments,
  };
}

export function readSessionIdFromTask(task: Task | undefined): string | undefined {
  const meta = task?.metadata;
  if (!isPlainRecord(meta)) return undefined;
  const sc = meta[AG_A2A_EXT.SESSION_CONTROL];
  if (isPlainRecord(sc) && typeof sc['sessionId'] === 'string' && sc['sessionId'].trim()) {
    return sc['sessionId'].trim();
  }
  const ws = meta[AG_A2A_EXT.WORKSPACE_ISOLATION];
  if (isPlainRecord(ws)) {
    const sess = ws['session'];
    if (isPlainRecord(sess) && typeof sess['sessionId'] === 'string' && sess['sessionId'].trim()) {
      return sess['sessionId'].trim();
    }
  }
  return undefined;
}

/**
 * A2A v1.0 `AgentExecutor` bridging `@a2a-js/sdk` `DefaultRequestHandler` to `HostDaemon`:
 * - **Path A (Fleet control extensions):** `fleet_pop_mtls` `session/create` & `session/message`
 *   delegated directly to `daemon.handleRpc(...)`, publishing the initial `Task` and finishing.
 * - **Path B (Standard A2A v1.0):** skill-scoped sessions for `bearer_token` and standard A2A
 *   `fleet_pop_mtls` callers, supporting `text`/`raw`/`url`/`data` parts, multi-turn `contextId`
 *   continuity, sliding-window secret scrubbing, strict `thought` filtering in both blocking and
 *   streaming modes, and strict `tool_permission` (host-local) vs `elicitation` (`INPUT_REQUIRED`)
 *   separation.
 */
export class A2aExecutor implements AgentExecutor {
  readonly #daemon: HostDaemon;
  readonly #config: InboundA2aConfig;
  readonly #env: NodeJS.ProcessEnv;
  readonly #turnTimeoutMs: number;
  readonly #taskToSession = new Map<string, string>();
  readonly #sessionToTask = new Map<string, string>();
  readonly #contexts = new Map<string, ContextBinding>();
  readonly #activeExecutions = new Map<string, ActiveExecution>();
  #pendingCreations = 0;
  #disposed = false;

  constructor(opts: A2aExecutorOptions) {
    this.#daemon = opts.daemon;
    this.#config = InboundA2aConfigSchema.parse(opts.config);
    this.#env = opts.env ?? process.env;
    this.#turnTimeoutMs = opts.turnTimeoutMs ?? DEFAULT_TURN_WAIT_TIMEOUT_MS;
  }

  get config(): InboundA2aConfig {
    return this.#config;
  }

  registerTaskSessionMapping(taskId: string, sessionId: string): void {
    if (!taskId || !sessionId) return;
    this.#taskToSession.set(taskId, sessionId);
    this.#sessionToTask.set(sessionId, taskId);
  }

  resolveTaskIdForSession(sessionId: string): string | undefined {
    return this.#sessionToTask.get(sessionId);
  }

  resolveSessionIdForTask(taskId: string): string | undefined {
    return this.#taskToSession.get(taskId);
  }

  hasActiveExecution(taskId: string): boolean {
    return this.#activeExecutions.has(taskId);
  }

  async cancelSessionForTask(
    taskId: string,
    reason: string,
    rpcCtx?: HandleRpcContext,
  ): Promise<RemoteRpcMethods['session/cancel']['result'] | null> {
    const active = this.#activeExecutions.get(taskId);
    if (active) {
      active.cancel(reason);
    }
    const binding = this.#findContextByTaskId(taskId);
    const sessionId = active?.sessionId ?? binding?.sessionId ?? this.#taskToSession.get(taskId);
    if (binding) {
      this.#clearElicitationTimer(binding);
      binding.pendingElicitationId = undefined;
      binding.activeTurnId = undefined;
    }
    if (!sessionId) return null;

    if (rpcCtx && !binding) {
      try {
        return await this.#daemon.handleRpc('session/cancel', { sessionId, reason }, rpcCtx);
      } catch {
        // Fall through to inbound cancel if session is no longer active
      }
    }

    await this.#daemon.cancelInboundA2aTurn(sessionId, reason);
    if (binding && binding.disposeOnComplete && !binding.disposed) {
      await this.#disposeContextBinding(binding);
    }
    return { status: 'cancelling', sessionId };
  }

  disconnectActorStreams(actor: string, reason = 'Caller revoked'): number {
    let closed = 0;
    for (const active of [...this.#activeExecutions.values()]) {
      if (active.ownerActor === actor) {
        active.cancel(reason);
        closed += 1;
      }
    }
    for (const binding of [...this.#contexts.values()]) {
      if (binding.ownerActor === actor && !binding.disposed) {
        void this.#daemon
          .cancelInboundA2aTurn(binding.sessionId, reason)
          .catch(() => {})
          .finally(() => {
            void this.#disposeContextBinding(binding);
          });
      }
    }
    return closed;
  }

  dispose(): void {
    if (this.#disposed) return;
    this.#disposed = true;
    for (const active of [...this.#activeExecutions.values()]) {
      active.cancel('Server shutting down');
    }
    this.#activeExecutions.clear();
    for (const binding of [...this.#contexts.values()]) {
      this.#clearElicitationTimer(binding);
      if (!binding.disposed) {
        void this.#disposeContextBinding(binding);
      }
    }
    this.#contexts.clear();
  }

  async execute(requestContext: RequestContext, eventBus: ExecutionEventBus): Promise<void> {
    if (this.#disposed) {
      throw new UnsupportedOperationError('A2A server is shutting down.');
    }

    const caller = requestContext.context.state.get('agCaller') as
      | A2aAuthenticatedCaller
      | undefined;
    if (!caller) {
      throw new UnsupportedOperationError('Missing authenticated A2A caller context.');
    }

    const reqMeta = asRecord(requestContext.request.metadata);
    const wsMetaRaw = reqMeta[AG_A2A_EXT.WORKSPACE_ISOLATION];
    const scMetaRaw = reqMeta[AG_A2A_EXT.SESSION_CONTROL];
    const wsMeta = isPlainRecord(wsMetaRaw) ? wsMetaRaw : undefined;
    const scMeta = isPlainRecord(scMetaRaw) ? scMetaRaw : undefined;

    if (caller.authKind === 'fleet_pop_mtls') {
      const hasExistingTask = requestContext.task !== undefined;
      const explicitAction = typeof wsMeta?.['action'] === 'string' ? wsMeta['action'] : undefined;
      const hasScSessionId =
        typeof scMeta?.['sessionId'] === 'string' && scMeta['sessionId'].trim().length > 0;
      const hasCreateHints =
        wsMeta !== undefined &&
        !hasExistingTask &&
        !hasScSessionId &&
        (wsMeta['workspaceId'] !== undefined ||
          wsMeta['cwd'] !== undefined ||
          wsMeta['lease'] !== undefined ||
          wsMeta['isolationMode'] !== undefined ||
          wsMeta['callerMode'] !== undefined ||
          wsMeta['driverKind'] !== undefined ||
          wsMeta['forkFromSessionId'] !== undefined);

      const isFleetCreate = explicitAction === 'create_session' || hasCreateHints;
      const isFleetMessage =
        !isFleetCreate &&
        ((typeof scMeta?.['requestId'] === 'string' && scMeta['requestId'].trim().length > 0) ||
          (hasScSessionId && (scMeta?.['mode'] === 'queue' || scMeta?.['mode'] === 'steer')));

      if (isFleetCreate) {
        await this.#executeFleetCreateSession(requestContext, eventBus, caller, wsMeta ?? {}, scMeta);
        return;
      }
      if (isFleetMessage) {
        await this.#executeFleetSendMessage(requestContext, eventBus, caller, scMeta ?? {}, wsMeta);
        return;
      }
    }

    await this.#executeStandardA2a(requestContext, eventBus, caller);
  }

  async cancelTask(taskId: string, eventBus: ExecutionEventBus): Promise<void> {
    const active = this.#activeExecutions.get(taskId);
    const binding = this.#findContextByTaskId(taskId);
    const contextId = active?.contextId ?? binding?.contextId ?? '';
    const sessionId = active?.sessionId ?? binding?.sessionId ?? this.#taskToSession.get(taskId);
    const reason = 'Canceled by A2A caller';

    if (active) {
      active.cancel(reason);
    }

    if (binding) {
      this.#clearElicitationTimer(binding);
      binding.pendingElicitationId = undefined;
      binding.activeTurnId = undefined;
    }

    if (sessionId) {
      try {
        await this.#daemon.cancelInboundA2aTurn(sessionId, reason);
      } catch {
        // best-effort cancellation
      }
      if (binding && binding.disposeOnComplete && !binding.disposed) {
        await this.#disposeContextBinding(binding);
      }
    }

    const now = new Date().toISOString();
    eventBus.publish(
      AgentEvent.statusUpdate({
        taskId,
        contextId,
        status: {
          state: TaskState.TASK_STATE_CANCELED,
          message: makeAgentTextMessage(taskId, contextId, reason),
          timestamp: now,
        },
        metadata: undefined,
      }),
    );
    eventBus.finished();
  }

  // -------------------------------------------------------------------------
  // Path A — Fleet Control Extensions (`session/create`, `session/message`)
  // -------------------------------------------------------------------------

  #activateRequestedExtensions(requestContext: RequestContext, uris: readonly string[]): void {
    const requested = requestContext.context.requestedExtensions;
    if (!requested || requested.length === 0) return;
    for (const uri of uris) {
      if (requested.includes(uri)) {
        requestContext.context.addActivatedExtension(uri);
      }
    }
  }

  async #executeFleetCreateSession(
    requestContext: RequestContext,
    eventBus: ExecutionEventBus,
    caller: A2aAuthenticatedCaller,
    wsMeta: Record<string, unknown>,
    scMeta: Record<string, unknown> | undefined,
  ): Promise<void> {
    this.#activateRequestedExtensions(requestContext, [
      AG_A2A_EXT.WORKSPACE_ISOLATION,
      AG_A2A_EXT.SESSION_CONTROL,
      AG_A2A_EXT.SWARM,
      AG_A2A_EXT.DELEGATION,
    ]);

    const reqMeta = asRecord(requestContext.request.metadata);
    const delMeta = isPlainRecord(reqMeta[AG_A2A_EXT.DELEGATION])
      ? (reqMeta[AG_A2A_EXT.DELEGATION] as Record<string, unknown>)
      : undefined;
    const swarmMeta = isPlainRecord(reqMeta[AG_A2A_EXT.SWARM])
      ? (reqMeta[AG_A2A_EXT.SWARM] as Record<string, unknown>)
      : undefined;

    const textFromParts = extractTextFromA2aMessage(requestContext.userMessage);
    const prompt =
      textFromParts || (typeof wsMeta['prompt'] === 'string' ? wsMeta['prompt'] : '');
    const requestId =
      (typeof scMeta?.['requestId'] === 'string' && scMeta['requestId'].trim()) ||
      (typeof wsMeta['requestId'] === 'string' && wsMeta['requestId'].trim()) ||
      requestContext.userMessage.messageId ||
      randomUUID();
    const lease = (wsMeta['lease'] ?? caller.lease) as CapabilityLease | undefined;
    const callerMode = (
      typeof wsMeta['callerMode'] === 'string' ? wsMeta['callerMode'] : 'bridged'
    ) as PermissionMode;
    const isolationMode = (
      typeof wsMeta['isolationMode'] === 'string'
        ? wsMeta['isolationMode']
        : typeof wsMeta['cwd'] === 'string' && wsMeta['cwd'].trim().length > 0
          ? 'none'
          : 'worktree'
    ) as IsolationMode;
    const origin = (
      isPlainRecord(wsMeta['origin'])
        ? wsMeta['origin']
        : {
            hostId: caller.peerHostId ?? this.#daemon.identity.hostId,
            depth: 0,
            onComplete: 'notify_origin',
          }
    ) as unknown as SessionOrigin;
    const delegationChain = (
      Array.isArray(delMeta?.['delegationChain'])
        ? delMeta['delegationChain']
        : Array.isArray(wsMeta['delegationChain'])
          ? wsMeta['delegationChain']
          : []
    ) as readonly DelegationHop[];

    const createParams: Record<string, unknown> = {
      requestId,
      ...(lease !== undefined ? { lease } : {}),
      callerMode,
      prompt,
      isolationMode,
      origin,
      delegationChain,
    };

    const optionalWsFields = [
      'workspaceId',
      'cwd',
      'baseBranch',
      'requestedMode',
      'agentName',
      'model',
      'driverKind',
      'driverProfile',
      'forkFromSessionId',
      'swarmContext',
      'swarmBoardBinding',
      'landingMode',
    ] as const;
    for (const key of optionalWsFields) {
      if (wsMeta[key] !== undefined) {
        createParams[key] = wsMeta[key];
      }
    }
    if (createParams['swarmContext'] === undefined && swarmMeta?.['swarmContext'] !== undefined) {
      createParams['swarmContext'] = swarmMeta['swarmContext'];
    }
    if (
      createParams['swarmBoardBinding'] === undefined &&
      swarmMeta?.['swarmBoardBinding'] !== undefined
    ) {
      createParams['swarmBoardBinding'] = swarmMeta['swarmBoardBinding'];
    }

    const taskId = requestContext.taskId;
    const contextId = requestContext.contextId;
    let result: RemoteRpcMethods['session/create']['result'];
    try {
      result = await this.#daemon.handleRpc(
        'session/create',
        createParams as unknown as SessionCreateParams,
        buildDaemonRpcContext(caller),
      );
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const errCode = (err as { code?: unknown } | null)?.code;
      const failTask: Task = {
        id: taskId,
        contextId,
        status: {
          state: TaskState.TASK_STATE_FAILED,
          message: makeAgentTextMessage(taskId, contextId, errMsg),
          timestamp: new Date().toISOString(),
        },
        artifacts: [],
        history: [requestContext.userMessage],
        metadata: {
          agError: {
            message: errMsg,
            ...(typeof errCode === 'number' || typeof errCode === 'string' ? { code: errCode } : {}),
          },
        },
      };
      eventBus.publish(AgentEvent.task(failTask));
      eventBus.finished();
      return;
    }

    const sessionId = result.session.sessionId;
    this.registerTaskSessionMapping(taskId, sessionId);

    const now = new Date().toISOString();
    const task: Task = {
      id: taskId,
      contextId,
      status: {
        state: TaskState.TASK_STATE_SUBMITTED,
        message: undefined,
        timestamp: now,
      },
      artifacts: [],
      history: [requestContext.userMessage],
      metadata: {
        [AG_A2A_EXT.WORKSPACE_ISOLATION]: result,
        [AG_A2A_EXT.SESSION_CONTROL]: {
          sessionId,
          effectiveMode: result.effectiveMode,
          notInherited: result.notInherited,
          supportsSteer: Boolean(result.session.supportsSteer),
          ...(result.worktreeBranch !== undefined ? { worktreeBranch: result.worktreeBranch } : {}),
        },
      },
    };
    eventBus.publish(AgentEvent.task(task));
    eventBus.finished();
  }

  async #executeFleetSendMessage(
    requestContext: RequestContext,
    eventBus: ExecutionEventBus,
    caller: A2aAuthenticatedCaller,
    scMeta: Record<string, unknown>,
    wsMeta: Record<string, unknown> | undefined,
  ): Promise<void> {
    this.#activateRequestedExtensions(requestContext, [
      AG_A2A_EXT.SESSION_CONTROL,
      AG_A2A_EXT.WORKSPACE_ISOLATION,
    ]);

    const taskId = requestContext.taskId;
    const contextId = requestContext.contextId;
    const targetSessionId =
      (typeof scMeta['sessionId'] === 'string' && scMeta['sessionId'].trim()) ||
      this.resolveSessionIdForTask(taskId) ||
      readSessionIdFromTask(requestContext.task) ||
      taskId;
    const mode: 'queue' | 'steer' = scMeta['mode'] === 'steer' ? 'steer' : 'queue';
    const requestId =
      (typeof scMeta['requestId'] === 'string' && scMeta['requestId'].trim()) ||
      requestContext.userMessage.messageId ||
      randomUUID();
    const lease = (scMeta['lease'] ?? wsMeta?.['lease'] ?? caller.lease) as
      | CapabilityLease
      | undefined;
    const message = extractTextFromA2aMessage(requestContext.userMessage);

    const sendParams: Record<string, unknown> = {
      sessionId: targetSessionId,
      message,
      mode,
      requestId,
      ...(lease !== undefined ? { lease } : {}),
    };

    let sendResult: RemoteRpcMethods['session/message']['result'];
    try {
      sendResult = await this.#daemon.handleRpc(
        'session/message',
        sendParams as unknown as RemoteRpcMethods['session/message']['params'],
        buildDaemonRpcContext(caller),
      );
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const rawCode = (err as { code?: unknown } | null)?.code;
      const errCode =
        typeof rawCode === 'number' || typeof rawCode === 'string'
          ? rawCode
          : errMsg.includes('STEER_UNSUPPORTED')
            ? 'STEER_UNSUPPORTED'
            : undefined;
      const existingOnErr = requestContext.task;
      const failTask: Task = {
        id: taskId,
        contextId,
        status: {
          state: TaskState.TASK_STATE_FAILED,
          message: makeAgentTextMessage(taskId, contextId, errMsg),
          timestamp: new Date().toISOString(),
        },
        artifacts: existingOnErr?.artifacts ? [...existingOnErr.artifacts] : [],
        history: existingOnErr?.history ? [...existingOnErr.history] : [requestContext.userMessage],
        metadata: {
          ...(isPlainRecord(existingOnErr?.metadata) ? existingOnErr.metadata : {}),
          agError: {
            message: errMsg,
            ...(errCode !== undefined ? { code: errCode } : {}),
          },
        },
      };
      eventBus.publish(AgentEvent.task(failTask));
      eventBus.finished();
      return;
    }

    this.registerTaskSessionMapping(taskId, targetSessionId);
    const existing = requestContext.task;
    const existingHistory = existing?.history ? [...existing.history] : [];
    if (!existingHistory.some((m) => m.messageId === requestContext.userMessage.messageId)) {
      existingHistory.push(requestContext.userMessage);
    }

    const now = new Date().toISOString();
    const task: Task = {
      id: taskId,
      contextId,
      status: {
        state: TaskState.TASK_STATE_WORKING,
        message: undefined,
        timestamp: now,
      },
      artifacts: existing?.artifacts ? [...existing.artifacts] : [],
      history: existingHistory,
      metadata: {
        ...(isPlainRecord(existing?.metadata) ? existing.metadata : {}),
        [AG_A2A_EXT.SESSION_CONTROL]: {
          ...sendResult,
          sessionId: targetSessionId,
        },
      },
    };
    eventBus.publish(AgentEvent.task(task));
    eventBus.finished();
  }

  // -------------------------------------------------------------------------
  // Path B — Standard A2A v1.0 Execution (Skill-Scoped)
  // -------------------------------------------------------------------------

  #scrub(raw: string): string {
    return scrubA2aOutputText(raw, this.#env, this.#config.bearerTokenEnvVars);
  }

  #sanitizeStandardError(err: unknown, caller: A2aAuthenticatedCaller, context: string): string {
    const rawMsg = this.#scrub(err instanceof Error ? err.message : String(err));
    const lower = rawMsg.toLowerCase();

    this.#daemon.auditLog.append({
      event: 'a2a.inbound_task_error',
      decision: 'deny',
      actor: caller.actor,
      details: { context, reason: rawMsg.slice(0, 512) },
    });

    if (caller.authKind === 'fleet_pop_mtls') {
      return rawMsg;
    }

    if (rawMsg.startsWith('FORBIDDEN:') || lower.includes('tool_permission')) {
      return 'Forbidden: operation is restricted to the host operator.';
    }
    if (lower.includes('not authorized') || lower.includes('has been revoked')) {
      return 'Forbidden: caller is not authorized for the requested skill.';
    }
    if (lower.includes('concurrency ceiling') || lower.includes('concurrency cap')) {
      return 'Host concurrency ceiling reached; retry later.';
    }
    if (lower.includes('not enabled') || lower.includes('unavailable')) {
      return 'Requested skill backend is currently unavailable.';
    }
    if (lower.includes('context staging is disabled') || lower.includes('allowcontextstage')) {
      return 'Raw file attachments are disabled for the requested skill workspace.';
    }
    if (lower.includes('exceeds limit') || lower.includes('stage_size_limit')) {
      return 'Attached file payload exceeds the allowed size limit.';
    }
    if (lower.includes('no pending elicitation')) {
      return 'Task is not waiting for caller input.';
    }
    if (err instanceof RequestMalformedError || err instanceof UnsupportedOperationError) {
      return rawMsg;
    }
    return 'Internal error executing inbound A2A skill.';
  }

  #resolveSkill(requestContext: RequestContext): InboundA2aSkillConfig {
    const reqMeta = asRecord(requestContext.request.metadata);
    const msgMeta = asRecord(requestContext.userMessage.metadata);
    const scMeta = asRecord(reqMeta[AG_A2A_EXT.SESSION_CONTROL]);
    const requestedSkillId =
      (typeof reqMeta['skillId'] === 'string' && reqMeta['skillId'].trim()) ||
      (typeof scMeta['skillId'] === 'string' && scMeta['skillId'].trim()) ||
      (typeof msgMeta['skillId'] === 'string' && msgMeta['skillId'].trim()) ||
      undefined;

    if (requestedSkillId) {
      const matched = this.#config.skills.find((s) => s.id === requestedSkillId);
      if (!matched) {
        throw new RequestMalformedError(`Unknown inbound A2A skillId "${requestedSkillId}".`);
      }
      return matched;
    }

    if (this.#config.skills.length === 1) {
      return this.#config.skills[0]!;
    }

    throw new RequestMalformedError(
      this.#config.skills.length === 0
        ? 'No inbound A2A skills are configured on this host.'
        : 'Multiple inbound A2A skills are configured; specify metadata.skillId.',
    );
  }

  #findContextByTaskId(taskId: string): ContextBinding | undefined {
    for (const binding of this.#contexts.values()) {
      if (binding.taskId === taskId) return binding;
    }
    return undefined;
  }

  #countActiveStandardTasks(): number {
    let count = this.#activeExecutions.size;
    for (const binding of this.#contexts.values()) {
      if (binding.pendingElicitationId && !this.#activeExecutions.has(binding.taskId)) {
        count += 1;
      }
    }
    return count;
  }

  #clearElicitationTimer(binding: ContextBinding): void {
    if (binding.elicitationTimer) {
      clearTimeout(binding.elicitationTimer);
      binding.elicitationTimer = null;
    }
  }

  #armElicitationTimer(binding: ContextBinding, eventBus: ExecutionEventBus): void {
    this.#clearElicitationTimer(binding);
    binding.elicitationTimer = setTimeout(() => {
      binding.elicitationTimer = null;
      if (!binding.pendingElicitationId || binding.disposed) return;
      binding.pendingElicitationId = undefined;
      binding.activeTurnId = undefined;
      const now = new Date().toISOString();
      eventBus.publish(
        AgentEvent.statusUpdate({
          taskId: binding.taskId,
          contextId: binding.contextId,
          status: {
            state: TaskState.TASK_STATE_CANCELED,
            message: makeAgentTextMessage(
              binding.taskId,
              binding.contextId,
              'Elicitation wait timed out.',
            ),
            timestamp: now,
          },
          metadata: undefined,
        }),
      );
      eventBus.finished();
      void this.#daemon
        .cancelInboundA2aTurn(binding.sessionId, 'Elicitation wait timed out.')
        .catch(() => {})
        .finally(() => {
          void this.#disposeContextBinding(binding);
        });
    }, this.#turnTimeoutMs);
    binding.elicitationTimer.unref();
  }

  async #disposeContextBinding(binding: ContextBinding): Promise<void> {
    if (binding.disposed) return;
    binding.disposed = true;
    this.#clearElicitationTimer(binding);
    if (this.#contexts.get(binding.contextId) === binding) {
      this.#contexts.delete(binding.contextId);
    }
    try {
      await this.#daemon.disposeInboundA2aSession(binding.sessionId, true);
    } catch {
      // best-effort cleanup
    }
  }

  #storeContextBinding(binding: ContextBinding): void {
    if (this.#contexts.size >= MAX_CONTEXT_BINDINGS && !this.#contexts.has(binding.contextId)) {
      let evicted: ContextBinding | undefined;
      for (const candidate of this.#contexts.values()) {
        if (!candidate.activeTurnId && !candidate.pendingElicitationId) {
          evicted = candidate;
          break;
        }
      }
      if (!evicted) {
        evicted = this.#contexts.values().next().value;
      }
      if (evicted) {
        this.#contexts.delete(evicted.contextId);
        void this.#disposeContextBinding(evicted);
      }
    }
    this.#contexts.set(binding.contextId, binding);
  }

  async #executeStandardA2a(
    requestContext: RequestContext,
    eventBus: ExecutionEventBus,
    caller: A2aAuthenticatedCaller,
  ): Promise<void> {
    const taskId = requestContext.taskId;
    const contextId = requestContext.contextId;
    const userMsg = requestContext.userMessage;
    const existingTask = requestContext.task;

    let extracted: { readonly promptText: string; readonly attachments: StagedAttachmentInput[] };
    try {
      extracted = extractMessagePayload(userMsg.parts ?? []);
    } catch (err) {
      this.#publishImmediateFailure(
        taskId,
        contextId,
        existingTask,
        userMsg,
        this.#sanitizeStandardError(err, caller, 'send:extract'),
        eventBus,
      );
      return;
    }

    const attachmentNotes = extracted.attachments.map(
      (a) =>
        `[Attached file staged at ${STAGED_CONTEXT_SUBDIR}/${a.relativePath} (${a.mediaType}, ${a.byteLength} bytes)]`,
    );
    const fullPrompt = [extracted.promptText, ...attachmentNotes].filter(Boolean).join('\n').trim();
    if (!fullPrompt) {
      this.#publishImmediateFailure(
        taskId,
        contextId,
        existingTask,
        userMsg,
        'params.message must include non-empty text, data, url, or raw content.',
        eventBus,
      );
      return;
    }
    if (Buffer.byteLength(fullPrompt, 'utf8') > DEFAULT_MAX_MESSAGE_BYTES) {
      this.#publishImmediateFailure(
        taskId,
        contextId,
        existingTask,
        userMsg,
        `Message exceeds ${DEFAULT_MAX_MESSAGE_BYTES} byte limit.`,
        eventBus,
      );
      return;
    }

    if (this.#activeExecutions.has(taskId)) {
      this.#publishImmediateFailure(
        taskId,
        contextId,
        existingTask,
        userMsg,
        `Task "${taskId}" is currently working (waiting on active turn or operator tool approval).`,
        eventBus,
      );
      return;
    }

    const bindingByTask = this.#findContextByTaskId(taskId);
    const bindingByContext = this.#contexts.get(contextId);
    const isElicitationResume =
      bindingByTask !== undefined &&
      bindingByTask.ownerActor === caller.actor &&
      !bindingByTask.disposed &&
      bindingByTask.pendingElicitationId !== undefined;

    if (existingTask && !isElicitationResume) {
      if (isTerminalTaskState(existingTask.status?.state)) {
        this.#publishImmediateFailure(
          taskId,
          contextId,
          existingTask,
          userMsg,
          `Task "${taskId}" is in a terminal state and cannot accept new messages.`,
          eventBus,
        );
        return;
      }
      this.#publishImmediateFailure(
        taskId,
        contextId,
        existingTask,
        userMsg,
        `Task "${taskId}" is not waiting for caller input.`,
        eventBus,
      );
      return;
    }

    const canReuseContextSession =
      !isElicitationResume &&
      !existingTask &&
      bindingByContext !== undefined &&
      bindingByContext.ownerActor === caller.actor &&
      !bindingByContext.disposed &&
      !bindingByContext.activeTurnId &&
      !bindingByContext.pendingElicitationId;

    let skill: InboundA2aSkillConfig | undefined;
    if (!isElicitationResume && !canReuseContextSession) {
      if (this.#countActiveStandardTasks() + this.#pendingCreations >= this.#config.maxConcurrentTasks) {
        this.#publishImmediateFailure(
          taskId,
          contextId,
          existingTask,
          userMsg,
          `Inbound A2A concurrency cap reached (${this.#config.maxConcurrentTasks} active tasks).`,
          eventBus,
        );
        return;
      }
      try {
        skill = this.#resolveSkill(requestContext);
      } catch (err) {
        this.#publishImmediateFailure(
          taskId,
          contextId,
          existingTask,
          userMsg,
          this.#sanitizeStandardError(err, caller, 'send:skill'),
          eventBus,
        );
        return;
      }
    }

    // Check workspace allowContextStage early for raw attachments before creating a session
    if (extracted.attachments.length > 0 && skill) {
      const ws = this.#daemon.policyEngine
        .getPolicy()
        .workspaces.find((w) => w.id === skill.workspaceId);
      if (ws && !ws.allowContextStage) {
        this.#publishImmediateFailure(
          taskId,
          contextId,
          existingTask,
          userMsg,
          this.#sanitizeStandardError(
            new Error(
              `Context staging is disabled for workspace "${ws.id}" (allowContextStage=false).`,
            ),
            caller,
            'send:attachments',
          ),
          eventBus,
        );
        return;
      }
    }

    let reservedSlot = false;
    if (!isElicitationResume && !canReuseContextSession) {
      this.#pendingCreations += 1;
      reservedSlot = true;
    }
    const releaseSlot = () => {
      if (!reservedSlot) return;
      reservedSlot = false;
      this.#pendingCreations = Math.max(0, this.#pendingCreations - 1);
    };

    let boundSessionId: string | undefined = isElicitationResume
      ? bindingByTask.sessionId
      : canReuseContextSession
        ? bindingByContext.sessionId
        : undefined;
    let boundTurnId: string | undefined = isElicitationResume
      ? bindingByTask.activeTurnId
      : undefined;
    let activeBinding: ContextBinding | undefined = isElicitationResume
      ? bindingByTask
      : canReuseContextSession
        ? bindingByContext
        : undefined;
    let taskPublished = false;
    let finished = false;
    let keepBusAlive = false;
    let accumulatedText = '';
    let accumulatedTextBytes = 0;
    let streamDeltaPending = '';
    let deltaFlushTimer: ReturnType<typeof setTimeout> | null = null;
    const bufferedEvents: EventEnvelope[] = [];

    let resolveDone!: () => void;
    const donePromise = new Promise<void>((r) => {
      resolveDone = r;
    });

    const appendBoundedText = (delta: string) => {
      if (!delta || accumulatedTextBytes >= MAX_TASK_TEXT_BYTES) return;
      const remaining = MAX_TASK_TEXT_BYTES - accumulatedTextBytes;
      const deltaBytes = Buffer.byteLength(delta, 'utf8');
      if (deltaBytes <= remaining) {
        accumulatedText += delta;
        accumulatedTextBytes += deltaBytes;
      } else {
        const part = splitUtf8StringSafe(delta, remaining)[0] ?? '';
        if (part) {
          accumulatedText += part;
          accumulatedTextBytes += Buffer.byteLength(part, 'utf8');
        }
      }
    };

    const flushPendingDelta = (flushAll: boolean) => {
      if (deltaFlushTimer) {
        clearTimeout(deltaFlushTimer);
        deltaFlushTimer = null;
      }
      if (!streamDeltaPending) return;
      const scrubbed = this.#scrub(streamDeltaPending);
      if (flushAll) {
        streamDeltaPending = '';
        if (scrubbed && !finished) {
          eventBus.publish(
            AgentEvent.statusUpdate({
              taskId,
              contextId,
              status: {
                state: TaskState.TASK_STATE_WORKING,
                message: makeAgentTextMessage(taskId, contextId, scrubbed),
                timestamp: new Date().toISOString(),
              },
              metadata: undefined,
            }),
          );
        }
        return;
      }
      if (scrubbed.length > STREAM_SCRUB_LOOKBEHIND_CHARS) {
        const lastBegin = scrubbed.lastIndexOf('-----BEGIN ');
        const hasClosingEnd =
          lastBegin >= 0 && scrubbed.indexOf('-----END ', lastBegin) > lastBegin;
        let splitIdx =
          lastBegin >= 0 && !hasClosingEnd && scrubbed.length - lastBegin <= 8192
            ? lastBegin
            : scrubbed.length - STREAM_SCRUB_LOOKBEHIND_CHARS;
        if (splitIdx > 0) {
          const prevCode = scrubbed.charCodeAt(splitIdx - 1);
          if (prevCode >= 0xd800 && prevCode <= 0xdbff) {
            splitIdx -= 1;
          }
        }
        const emitPart = scrubbed.slice(0, splitIdx);
        streamDeltaPending = scrubbed.slice(splitIdx);
        if (emitPart && !finished) {
          eventBus.publish(
            AgentEvent.statusUpdate({
              taskId,
              contextId,
              status: {
                state: TaskState.TASK_STATE_WORKING,
                message: makeAgentTextMessage(taskId, contextId, emitPart),
                timestamp: new Date().toISOString(),
              },
              metadata: undefined,
            }),
          );
        }
      } else {
        streamDeltaPending = scrubbed;
      }
      if (streamDeltaPending && !finished) {
        deltaFlushTimer = setTimeout(() => {
          deltaFlushTimer = null;
          if (!finished) {
            flushPendingDelta(true);
          }
        }, 40);
        deltaFlushTimer.unref();
      }
    };

    const emitDiffArtifact = (path: string, diffText: string) => {
      const scrubbed = this.#scrub(diffText);
      const chunks = splitUtf8StringSafe(scrubbed, MAX_DIFF_CHUNK_UTF8_BYTES);
      if (chunks.length === 0) return;
      const artifactId = `diff-${randomUUID()}`;
      for (let i = 0; i < chunks.length; i += 1) {
        const chunkStr = chunks[i]!;
        const artifact: Artifact = {
          artifactId,
          name: path,
          description: '',
          parts: [
            {
              content: { $case: 'raw', value: Buffer.from(chunkStr, 'utf8') },
              metadata: { path },
              filename: path,
              mediaType: 'text/x-diff',
            },
          ],
          metadata: { mimeType: 'text/x-diff', path },
          extensions: [],
        };
        eventBus.publish(
          AgentEvent.artifactUpdate({
            taskId,
            contextId,
            artifact,
            append: i > 0,
            lastChunk: i === chunks.length - 1,
            metadata: undefined,
          }),
        );
      }
    };

    const finalize = (
      state:
        | TaskState.TASK_STATE_COMPLETED
        | TaskState.TASK_STATE_FAILED
        | TaskState.TASK_STATE_CANCELED,
      text: string,
      opts: { readonly cancelDriver?: boolean; readonly disposeSession?: boolean } = {},
    ) => {
      if (finished) return;
      flushPendingDelta(true);
      finished = true;
      keepBusAlive = false;
      this.#activeExecutions.delete(taskId);

      const scrubbed = this.#scrub(text);
      const now = new Date().toISOString();
      if (!taskPublished) {
        taskPublished = true;
        eventBus.publish(
          AgentEvent.task(
            this.#buildWorkingOrInitialTask(
              taskId,
              contextId,
              existingTask,
              userMsg,
              state,
              activeBinding,
              scrubbed ? makeAgentTextMessage(taskId, contextId, scrubbed) : undefined,
            ),
          ),
        );
      } else {
        eventBus.publish(
          AgentEvent.statusUpdate({
            taskId,
            contextId,
            status: {
              state,
              message: scrubbed ? makeAgentTextMessage(taskId, contextId, scrubbed) : undefined,
              timestamp: now,
            },
            metadata: undefined,
          }),
        );
      }

      if (activeBinding) {
        this.#clearElicitationTimer(activeBinding);
        activeBinding.pendingElicitationId = undefined;
        activeBinding.activeTurnId = undefined;
        const stateLabel =
          state === TaskState.TASK_STATE_COMPLETED
            ? 'completed'
            : state === TaskState.TASK_STATE_FAILED
              ? 'failed'
              : 'canceled';
        this.#daemon.auditLog.append({
          event: 'a2a.inbound_task_completed',
          sessionId: activeBinding.sessionId,
          effectiveMode: activeBinding.effectiveMode,
          actor: activeBinding.ownerActor,
          details: { taskId, skillId: activeBinding.skillId, state: stateLabel },
        });
        const shouldDispose =
          opts.disposeSession ??
          (state !== TaskState.TASK_STATE_COMPLETED || activeBinding.disposeOnComplete);
        if (opts.cancelDriver && !activeBinding.disposed) {
          void this.#daemon
            .cancelInboundA2aTurn(activeBinding.sessionId, scrubbed || 'Task finalized')
            .catch(() => {})
            .finally(() => {
              if (shouldDispose) {
                void this.#disposeContextBinding(activeBinding!);
              }
            });
        } else if (shouldDispose) {
          void this.#disposeContextBinding(activeBinding);
        }
      }

      eventBus.finished();
      resolveDone();
    };

    const handleEvent = (ev: EventEnvelope) => {
      if (finished || !boundSessionId || ev.sessionId !== boundSessionId) return;
      if (boundTurnId && ev.turnId && ev.turnId !== boundTurnId) return;

      const payload = asRecord(ev.payload);
      switch (ev.type) {
        case 'turn.delta': {
          // Strictly strip internal thought reasoning deltas in BOTH blocking and streaming modes!
          if (payload['channel'] === 'thought') break;
          const text = typeof payload['text'] === 'string' ? payload['text'] : '';
          if (text) {
            appendBoundedText(text);
            streamDeltaPending += text;
            flushPendingDelta(false);
          }
          break;
        }
        case 'turn.diff': {
          const path = typeof payload['path'] === 'string' ? payload['path'] : 'patch.diff';
          const diff = typeof payload['diff'] === 'string' ? payload['diff'] : '';
          if (diff) {
            emitDiffArtifact(path, diff);
          }
          break;
        }
        case 'approval.requested': {
          const approval = payload['approval'] as ApprovalRequest | undefined;
          if (!approval) break;
          // CRITICAL SECURITY BOUNDARY:
          // ONLY genuine `elicitation` prompts bridge to TASK_STATE_INPUT_REQUIRED.
          // Host `tool_permission` approvals remain strictly host-local in TASK_STATE_WORKING!
          if (approval.kind === 'elicitation') {
            flushPendingDelta(true);
            const promptText = this.#scrub(
              approval.toolSummary ||
                approval.argumentsPreview ||
                'Additional input required to continue.',
            );
            if (activeBinding) {
              activeBinding.pendingElicitationId = approval.approvalId;
              this.#armElicitationTimer(activeBinding, eventBus);
            }
            finished = true;
            keepBusAlive = true;
            this.#activeExecutions.delete(taskId);
            eventBus.publish(
              AgentEvent.statusUpdate({
                taskId,
                contextId,
                status: {
                  state: TaskState.TASK_STATE_INPUT_REQUIRED,
                  message: makeAgentTextMessage(taskId, contextId, promptText),
                  timestamp: new Date().toISOString(),
                },
                metadata: {
                  [AG_A2A_EXT.APPROVALS]: {
                    substate: 'elicitation',
                    approvalId: approval.approvalId,
                  },
                },
              }),
            );
            // Do NOT call eventBus.finished() — DefaultRequestHandler keeps bus alive for INPUT_REQUIRED!
            resolveDone();
          } else {
            eventBus.publish(
              AgentEvent.statusUpdate({
                taskId,
                contextId,
                status: {
                  state: TaskState.TASK_STATE_WORKING,
                  message: undefined,
                  timestamp: new Date().toISOString(),
                },
                metadata:
                  caller.authKind === 'fleet_pop_mtls'
                    ? {
                        [AG_A2A_EXT.APPROVALS]: {
                          substate: 'tool_permission',
                          approvalId: approval.approvalId,
                        },
                      }
                    : undefined,
              }),
            );
          }
          break;
        }
        case 'turn.completed': {
          const snap = asRecord(payload['snapshot']);
          const snapText = typeof snap['text'] === 'string' ? snap['text'] : '';
          finalize(TaskState.TASK_STATE_COMPLETED, snapText || accumulatedText, {
            cancelDriver: false,
            disposeSession: activeBinding?.disposeOnComplete ?? true,
          });
          break;
        }
        case 'turn.failed': {
          const errMsg =
            typeof payload['error'] === 'string' ? payload['error'] : 'Remote task failed.';
          finalize(TaskState.TASK_STATE_FAILED, errMsg, {
            cancelDriver: false,
            disposeSession: true,
          });
          break;
        }
        case 'turn.cancelled': {
          const reason = typeof payload['reason'] === 'string' ? payload['reason'] : 'Task canceled.';
          finalize(TaskState.TASK_STATE_CANCELED, reason, {
            cancelDriver: false,
            disposeSession: activeBinding?.disposeOnComplete ?? true,
          });
          break;
        }
        case 'session.disposed': {
          if (activeBinding) {
            activeBinding.disposed = true;
            if (this.#contexts.get(activeBinding.contextId) === activeBinding) {
              this.#contexts.delete(activeBinding.contextId);
            }
          }
          finalize(TaskState.TASK_STATE_CANCELED, 'Host session disposed.', {
            cancelDriver: false,
            disposeSession: false,
          });
          break;
        }
        case 'session.state': {
          if (payload['lifecycle'] === 'failed') {
            finalize(TaskState.TASK_STATE_FAILED, 'Host driver worker exited unexpectedly.', {
              cancelDriver: false,
              disposeSession: true,
            });
          }
          break;
        }
        default:
          break;
      }
    };

    const unsub = this.#daemon.onEvent((ev) => {
      if (!taskPublished) {
        if (boundSessionId && ev.sessionId === boundSessionId) {
          bufferedEvents.push(ev);
        }
        return;
      }
      handleEvent(ev);
    });

    const timeoutTimer = setTimeout(() => {
      finalize(TaskState.TASK_STATE_FAILED, 'Turn timed out waiting for completion.', {
        cancelDriver: true,
        disposeSession: true,
      });
    }, this.#turnTimeoutMs);
    timeoutTimer.unref();

    const activeEntry: ActiveExecution = {
      taskId,
      contextId,
      ownerActor: caller.actor,
      authKind: caller.authKind,
      eventBus,
      sessionId: boundSessionId,
      cancel: (reason: string) => {
        finalize(TaskState.TASK_STATE_CANCELED, reason, {
          cancelDriver: true,
          disposeSession: activeBinding?.disposeOnComplete ?? true,
        });
      },
    };
    this.#activeExecutions.set(taskId, activeEntry);

    try {
      const stagedFiles =
        extracted.attachments.length > 0
          ? extracted.attachments.map((a) => ({
              relativePath: a.relativePath,
              content: a.content,
              encoding: a.encoding,
            }))
          : undefined;

      if (isElicitationResume && bindingByTask) {
        this.#clearElicitationTimer(bindingByTask);
        bindingByTask.pendingElicitationId = undefined;
        bindingByTask.taskId = taskId;
        if (stagedFiles) {
          this.#daemon.stageInboundA2aFiles(bindingByTask.sessionId, stagedFiles);
        }
        await this.#daemon.resolveInboundA2aElicitation(
          bindingByTask.sessionId,
          fullPrompt,
          caller.actor,
        );
      } else if (canReuseContextSession && bindingByContext) {
        bindingByContext.taskId = taskId;
        if (stagedFiles) {
          this.#daemon.stageInboundA2aFiles(bindingByContext.sessionId, stagedFiles);
        }
        const followUp = await this.#daemon.sendSessionMessageInternal({
          sessionId: bindingByContext.sessionId,
          prompt: fullPrompt,
          onTurnBound: (tid) => {
            boundTurnId = tid;
          },
        });
        boundTurnId = followUp.turnId;
        bindingByContext.activeTurnId = followUp.turnId;
        this.registerTaskSessionMapping(taskId, bindingByContext.sessionId);
      } else {
        const created = await this.#daemon.createInboundA2aSession({
          actor: caller.actor,
          authKind: caller.authKind,
          knownPeer: caller.knownPeer,
          skill: skill!,
          prompt: fullPrompt,
          ...(stagedFiles !== undefined ? { stagedFiles } : {}),
          onSessionBound: (sid, tid) => {
            boundSessionId = sid;
            boundTurnId = tid;
            activeEntry.sessionId = sid;
          },
        });
        const disposeOnComplete =
          caller.authKind === 'bearer_token' ? (skill!.disposeOnComplete ?? true) : false;
        activeBinding = {
          contextId,
          sessionId: created.session.sessionId,
          skillId: skill!.id,
          ownerActor: caller.actor,
          authKind: caller.authKind,
          disposeOnComplete,
          effectiveMode: created.effectiveMode,
          taskId,
          activeTurnId: created.turnId,
          pendingElicitationId: undefined,
          elicitationTimer: null,
          disposed: false,
        };
        boundSessionId = created.session.sessionId;
        boundTurnId = created.turnId;
        activeEntry.sessionId = boundSessionId;
        this.registerTaskSessionMapping(taskId, created.session.sessionId);
        this.#storeContextBinding(activeBinding);
        releaseSlot();

        this.#daemon.auditLog.append({
          event: 'a2a.inbound_task_created',
          sessionId: created.session.sessionId,
          effectiveMode: created.effectiveMode,
          actor: caller.actor,
          details: {
            taskId,
            skillId: skill!.id,
            authKind: caller.authKind,
            notInherited: created.notInherited,
          },
        });
      }

      if (!finished) {
        // CRITICAL: always publish AgentEvent.task(...) FIRST before any statusUpdate/artifactUpdate!
        taskPublished = true;
        eventBus.publish(
          AgentEvent.task(
            this.#buildWorkingOrInitialTask(
              taskId,
              contextId,
              existingTask,
              userMsg,
              TaskState.TASK_STATE_WORKING,
              activeBinding,
              undefined,
            ),
          ),
        );

        for (const ev of bufferedEvents.splice(0)) {
          if (finished) break;
          handleEvent(ev);
        }
      }

      if (!finished && !this.#disposed) {
        await donePromise;
      }

      if (this.#disposed && !finished) {
        finalize(TaskState.TASK_STATE_CANCELED, 'Server shutting down.', {
          cancelDriver: true,
          disposeSession: true,
        });
      }
    } catch (err) {
      releaseSlot();
      const safeMsg = this.#sanitizeStandardError(err, caller, 'send:execute');
      if (isElicitationResume && bindingByTask && safeMsg.startsWith('Forbidden:')) {
        // Restore prior elicitation state if caller attempted forbidden resolution
        bindingByTask.pendingElicitationId = 'pending';
        this.#armElicitationTimer(bindingByTask, eventBus);
      }
      finalize(TaskState.TASK_STATE_FAILED, safeMsg, {
        cancelDriver: !isElicitationResume || !safeMsg.startsWith('Forbidden:'),
        disposeSession: !isElicitationResume || !safeMsg.startsWith('Forbidden:'),
      });
    } finally {
      releaseSlot();
      clearTimeout(timeoutTimer);
      if (deltaFlushTimer) {
        clearTimeout(deltaFlushTimer);
        deltaFlushTimer = null;
      }
      this.#activeExecutions.delete(taskId);
      unsub();
      if (!keepBusAlive && !finished) {
        eventBus.finished();
      }
    }
  }

  #buildWorkingOrInitialTask(
    taskId: string,
    contextId: string,
    existingTask: Task | undefined,
    userMsg: Message,
    state: TaskState,
    binding: ContextBinding | undefined,
    statusMessage: Message | undefined,
  ): Task {
    const history = existingTask?.history ? [...existingTask.history] : [];
    if (!history.some((m) => m.messageId === userMsg.messageId)) {
      history.push(userMsg);
    }
    return {
      id: taskId,
      contextId,
      status: {
        state,
        message: statusMessage,
        timestamp: new Date().toISOString(),
      },
      artifacts: existingTask?.artifacts ? [...existingTask.artifacts] : [],
      history,
      metadata: {
        ...(isPlainRecord(existingTask?.metadata) ? existingTask.metadata : {}),
        ...(binding
          ? {
              skillId: binding.skillId,
              effectiveMode: binding.effectiveMode,
            }
          : {}),
      },
    };
  }

  #publishImmediateFailure(
    taskId: string,
    contextId: string,
    existingTask: Task | undefined,
    userMsg: Message,
    message: string,
    eventBus: ExecutionEventBus,
  ): void {
    eventBus.publish(
      AgentEvent.task(
        this.#buildWorkingOrInitialTask(
          taskId,
          contextId,
          existingTask,
          userMsg,
          TaskState.TASK_STATE_FAILED,
          undefined,
          makeAgentTextMessage(taskId, contextId, message),
        ),
      ),
    );
    eventBus.finished();
  }
}
