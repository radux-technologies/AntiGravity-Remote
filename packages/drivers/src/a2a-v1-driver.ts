import { randomUUID } from 'node:crypto';
import {
  A2aAgentCardSchema,
  A2aJsonRpcResponseSchema,
  A2aStreamResultSchema,
  parseSseStream,
  type A2aAgentCard,
  type A2aArtifact,
  type A2aInterfaceBinding,
  type A2aMessage,
  type A2aPart,
  type A2aStreamResult,
  type A2aTargetConfig,
  type A2aTask,
  type A2aTaskArtifactUpdateEvent,
  type A2aTaskStatus,
  type A2aTaskStatusUpdateEvent,
  type DriverCapability,
  type HostDriverProfileDescriptor,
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

export const A2A_DRIVER_CAPABILITIES = ['cancel', 'diffs'] as const satisfies readonly DriverCapability[];
export const MAX_AGENT_CARD_BYTES = 256 * 1024; // 256 KiB
export const MAX_A2A_SSE_EVENT_BYTES = 512 * 1024; // 512 KiB
export const MAX_A2A_JSON_RPC_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_A2A_ERROR_BODY_BYTES = 4 * 1024; // 4 KiB
export const DEFAULT_A2A_TIMEOUT_MS = 30_000;
const DEFAULT_POLL_INTERVAL_MS = 100;
const MAX_NON_STREAMING_POLLS = 120;
const MAX_ARGUMENTS_PREVIEW_CHARS = 4096;
const MAX_TOOL_SUMMARY_CHARS = 256;
const MAX_DETAILS_CHARS = 1024;

export interface A2aV1DriverOptions {
  readonly targets: readonly A2aTargetConfig[];
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly defaultTimeoutMs?: number | undefined;
  readonly driverVersion?: string | undefined;
}

interface DiscoveredA2aTarget {
  readonly target: A2aTargetConfig;
  readonly baseUrl: URL;
  readonly rpcUrl: URL;
  readonly card: A2aAgentCard;
  readonly supportsStreaming: boolean;
  readonly discoveredAtMs: number;
}

type QueuedPrompt = QueuedTurnRecord;

type ElicitationDecision =
  | { readonly action: 'continue'; readonly answerText: string }
  | { readonly action: 'cancel'; readonly reason: string };

interface PendingElicitation {
  readonly promptId: string;
  readonly session: A2aSessionEntry;
  readonly turn: A2aActiveTurn;
  readonly resolve: (decision: ElicitationDecision) => void;
}

interface BufferedDiffArtifact {
  path: string;
  chunks: string[];
}

interface A2aActiveTurn {
  readonly turnId: string;
  taskId: string | undefined;
  contextId: string;
  readonly abortController: AbortController;
  emittedText: string;
  lastStatusText: string;
  readonly processedArtifacts: Set<string>;
  readonly bufferedDiffs: Map<string, BufferedDiffArtifact>;
  readonly modifiedFiles: Set<string>;
  cancelled: boolean;
  cancelReason: string | undefined;
  remoteCancelSent: boolean;
  terminalEmitted: boolean;
  pendingElicitation: PendingElicitation | null;
}

interface A2aSessionEntry {
  readonly driverSessionId: string;
  readonly target: A2aTargetConfig;
  readonly discovered: DiscoveredA2aTarget;
  contextId: string;
  activeTurn: A2aActiveTurn | null;
  readonly promptQueue: QueuedPrompt[];
  disposed: boolean;
}

type PayloadProcessOutcome =
  | { readonly outcome: 'continue' }
  | { readonly outcome: 'poll' }
  | { readonly outcome: 'input-required'; readonly promptMessage: string }
  | { readonly outcome: 'terminal' };

function createAbortError(signal?: AbortSignal): Error {
  const reason: unknown = signal?.reason;
  if (reason instanceof Error) return reason;
  if (reason !== undefined) return new Error(String(reason));
  return new DOMException('A2A request aborted.', 'AbortError');
}

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const name = (err as { name?: unknown }).name;
  return name === 'AbortError' || name === 'TimeoutError';
}

function clampString(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value;
  return `${value.slice(0, Math.max(0, maxChars - 3))}...`;
}

import { validateRemoteSsrfUrl } from '@ag-remote/protocol';

/**
 * Validates an outbound A2A URL against SSRF and plaintext-transport rules:
 * - Only `https:` and `http:` schemes are accepted; embedded credentials and fragments are rejected.
 * - Unspecified (`0.0.0.0`, `::`) and link-local (`169.254.*`, `fe80::/10`) hosts are always rejected.
 * - `http:` is strictly forbidden unless `allowHttpLocalhost === true` AND the hostname is
 *   strictly `127.0.0.1`, `::1`, or `localhost`.
 */
export function validateA2aTargetUrl(rawUrl: string, allowHttpLocalhost: boolean): URL {
  return validateRemoteSsrfUrl(rawUrl, {
    allowedProtocols: ['https:', 'http:'],
    allowLoopbackPlaintext: allowHttpLocalhost,
    plaintextProtocols: ['http:'],
    label: 'A2A target URL',
  });
}

/**
 * Verifies that an interface URL advertised by a remote `AgentCard` satisfies all SSRF URL rules
 * AND shares the EXACT same `origin` as the host-configured `baseUrl`.
 */
export function verifyA2aSameOrigin(
  interfaceUrl: string,
  baseUrl: URL,
  allowHttpLocalhost: boolean,
): URL {
  const parsed = validateA2aTargetUrl(interfaceUrl, allowHttpLocalhost);
  if (parsed.origin !== baseUrl.origin) {
    throw new Error(
      `SSRF protection rejected cross-origin AgentCard interface URL (expected origin "${baseUrl.origin}", got "${parsed.origin}").`,
    );
  }
  return parsed;
}

function concatUint8Arrays(chunks: readonly Uint8Array[], totalBytes: number): Uint8Array {
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * Reads an HTTP `Response` body as UTF-8 text while strictly enforcing `maxBytes`.
 * Rejects early on oversized `Content-Length` headers and cancels the underlying stream
 * immediately if streamed chunks exceed `maxBytes`.
 */
export async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<string> {
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new Error('maxBytes must be a positive integer.');
  }

  if (signal?.aborted) {
    throw createAbortError(signal);
  }

  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const parsedLength = Number(contentLengthHeader.trim());
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      if (response.body) {
        await response.body.cancel().catch(() => {
          // ignore stream cancel errors
        });
      }
      throw new Error(`Response body exceeds maximum allowed size of ${maxBytes} bytes.`);
    }
  }

  if (!response.body) {
    const buf = new Uint8Array(await response.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new Error(`Response body exceeds maximum allowed size of ${maxBytes} bytes.`);
    }
    return new TextDecoder('utf-8').decode(buf);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let streamDone = false;

  const onAbort = () => {
    void reader.cancel(createAbortError(signal)).catch(() => {
      // ignore cancel errors
    });
  };
  if (signal) {
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    while (true) {
      if (signal?.aborted) {
        throw createAbortError(signal);
      }
      const { done, value } = await reader.read();
      if (done) {
        streamDone = true;
        break;
      }
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {
          // ignore cancel errors
        });
        streamDone = true;
        throw new Error(`Response body exceeds maximum allowed size of ${maxBytes} bytes.`);
      }
      chunks.push(value);
    }
  } finally {
    if (signal) {
      signal.removeEventListener('abort', onAbort);
    }
    if (!streamDone) {
      await reader.cancel().catch(() => {
        // ignore cleanup cancel errors
      });
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore if lock already released
    }
  }

  return new TextDecoder('utf-8').decode(concatUint8Arrays(chunks, totalBytes));
}

function isJsonRpcInterface(iface: A2aInterfaceBinding): boolean {
  const raw = (iface.protocolBinding ?? iface.transport ?? '').trim().toLowerCase();
  if (raw === '') return true;
  return raw.includes('jsonrpc') || raw.includes('json-rpc');
}

function isDiffMimeType(mime: string | undefined): boolean {
  if (!mime) return false;
  const lower = mime.trim().toLowerCase().split(';')[0]?.trim() ?? '';
  return (
    lower === 'text/x-diff' ||
    lower === 'text/x-patch' ||
    lower === 'application/x-patch' ||
    lower === 'text/diff'
  );
}

function looksLikeDiffFilename(name: string | undefined): boolean {
  if (!name) return false;
  const lower = name.trim().toLowerCase();
  return lower.endsWith('.diff') || lower.endsWith('.patch');
}

function looksLikeUnifiedDiff(text: string): boolean {
  return (
    text.includes('@@ ') ||
    (text.includes('--- ') && text.includes('+++ ')) ||
    text.startsWith('diff --git ')
  );
}

function decodeFileBytesText(rawBytes: string): string {
  const trimmed = rawBytes.trim();
  if (
    trimmed.length > 0 &&
    trimmed.length % 4 === 0 &&
    !/[\r\n\s]/.test(trimmed) &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)
  ) {
    try {
      return Buffer.from(trimmed, 'base64').toString('utf8');
    } catch {
      return rawBytes;
    }
  }
  return rawBytes;
}

function extractDiffTargetPath(
  diffText: string,
  candidates: readonly (string | undefined)[],
): string {
  for (const cand of candidates) {
    if (cand && cand.trim() && !looksLikeDiffFilename(cand)) {
      return cand.trim();
    }
  }

  const plusLine = diffText.match(/^\+\+\+\s+(?:b\/)?([^\t\r\n]+)/m);
  if (plusLine?.[1]) {
    const p = plusLine[1].trim();
    if (p && p !== '/dev/null') return p;
  }

  const gitHeader = diffText.match(/^diff --git\s+a\/(.+?)\s+b\/(.+)$/m);
  if (gitHeader?.[2]) {
    const p = gitHeader[2].trim();
    if (p) return p;
  }

  for (const cand of candidates) {
    if (cand && cand.trim()) return cand.trim();
  }
  return 'changes.diff';
}

function metadataString(
  meta: Readonly<Record<string, unknown>> | undefined,
  keys: readonly string[],
): string | undefined {
  if (!meta) return undefined;
  for (const key of keys) {
    const val = meta[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return undefined;
}

function extractPartsPlainText(parts: readonly A2aPart[] | undefined): string {
  if (!parts || parts.length === 0) return '';
  const segments: string[] = [];
  for (const part of parts) {
    if (part.kind === 'text') {
      if (part.text.length > 0) segments.push(part.text);
    } else if (part.kind === 'data') {
      const msg = part.data['message'] ?? part.data['prompt'] ?? part.data['text'];
      if (typeof msg === 'string' && msg.trim()) {
        segments.push(msg.trim());
      } else {
        segments.push(JSON.stringify(part.data));
      }
    } else if (part.kind === 'file') {
      const label = part.file.name ?? part.file.uri ?? 'file';
      segments.push(`[File: ${label}]`);
    }
  }
  return segments.join('\n').trim();
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    timer.unref();
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function createLinkedController(
  parentSignal?: AbortSignal,
  timeoutMs?: number,
): {
  readonly controller: AbortController;
  readonly clearTimer: () => void;
  readonly cleanup: () => void;
} {
  const controller = new AbortController();
  let timer: NodeJS.Timeout | null = null;

  const onParentAbort = () => {
    controller.abort(createAbortError(parentSignal));
  };

  if (parentSignal) {
    if (parentSignal.aborted) {
      controller.abort(createAbortError(parentSignal));
    } else {
      parentSignal.addEventListener('abort', onParentAbort, { once: true });
    }
  }

  if (timeoutMs !== undefined && timeoutMs > 0 && !controller.signal.aborted) {
    timer = setTimeout(() => {
      controller.abort(new DOMException(`A2A request timed out after ${timeoutMs}ms.`, 'TimeoutError'));
    }, timeoutMs);
    timer.unref();
  }

  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };

  const cleanup = () => {
    clearTimer();
    if (parentSignal) {
      parentSignal.removeEventListener('abort', onParentAbort);
    }
  };

  return { controller, clearTimer, cleanup };
}

/**
 * Pure-Node-26 outbound Agent2Agent (A2A) Protocol v1.0 `HostDriver`.
 *
 * Security & Sovereignty Invariants:
 * - Zero new npm runtime dependencies (uses Node 26 `fetch` + `@ag-remote/protocol` SSE/Zod).
 * - Strict host-local target allowlist: callers select a configured `driverProfile` ID, never URLs.
 * - Strict SSRF protection on both `baseUrl` and remote `AgentCard` `supportedInterfaces[].url`
 *   (HTTPS by default, loopback-only opt-in for `http:`, exact same-origin enforcement, `redirect: 'error'`).
 * - Strict `256 KiB` AgentCard body cap and `512 KiB` SSE event cap.
 * - Auth tokens resolved exclusively from host-local `env[authEnvVar]` and scrubbed from all errors/events.
 */
export class A2aV1Driver implements HostDriver {
  readonly kind = 'a2a-v1.0' as const;
  readonly capabilities = A2A_DRIVER_CAPABILITIES;

  readonly #targetsList: readonly A2aTargetConfig[];
  readonly #targetsById = new Map<string, A2aTargetConfig>();
  readonly #env: NodeJS.ProcessEnv;
  readonly #fetchImpl: typeof fetch;
  readonly #defaultTimeoutMs: number;
  readonly #version: string;

  #started = false;
  #available = false;
  #lastDetails: string | undefined;
  #nextRpcId = 1;

  readonly #discoveryCache = new Map<string, DiscoveredA2aTarget>();
  readonly #sessions = new Map<string, A2aSessionEntry>();
  readonly #pendingPermissions = new Map<string, PendingElicitation>();
  readonly #eventHandlers = new Set<(event: DriverEvent) => void>();
  readonly #permissionHandlers = new Set<(prompt: DriverPermissionPrompt) => void>();

  constructor(opts: A2aV1DriverOptions) {
    this.#targetsList = [...opts.targets];
    for (const target of this.#targetsList) {
      if (!target.id || !target.id.trim()) {
        throw new Error('Every A2A target configuration must specify a non-empty id.');
      }
      if (this.#targetsById.has(target.id)) {
        throw new Error(`Duplicate A2A target id "${target.id}".`);
      }
      this.#targetsById.set(target.id, target);
    }
    this.#env = opts.env ?? process.env;
    this.#fetchImpl = opts.fetchImpl ?? globalThis.fetch;
    this.#defaultTimeoutMs = opts.defaultTimeoutMs ?? DEFAULT_A2A_TIMEOUT_MS;
    this.#version = opts.driverVersion ?? '4.0.0-canary.4';
  }

  async start(): Promise<void> {
    this.#started = true;
    try {
      const health = await this.healthCheck();
      this.#available = health.ok;
      this.#lastDetails = health.details;
    } catch (err) {
      this.#available = false;
      this.#lastDetails = clampString(this.#sanitizeError(err), MAX_DETAILS_CHARS);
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
    this.#sessions.clear();
    this.#pendingPermissions.clear();
    this.#discoveryCache.clear();
  }

  async healthCheck(): Promise<DriverHealth> {
    const profiles = this.#getProfileDescriptors();
    if (this.#targetsList.length === 0) {
      this.#available = false;
      this.#lastDetails = 'No A2A v1.0 targets configured.';
      return {
        ok: false,
        version: this.#version,
        capabilities: [...this.capabilities],
        profiles,
        details: this.#lastDetails,
      };
    }

    const probeResults = await Promise.all(
      this.#targetsList.map(async (target) => {
        try {
          const discovered = await this.#discoverTarget(target);
          return { id: target.id, ok: true as const, name: discovered.card.name };
        } catch (err) {
          this.#discoveryCache.delete(target.id);
          return { id: target.id, ok: false as const, error: this.#sanitizeError(err) };
        }
      }),
    );

    const healthy = probeResults.filter((r) => r.ok);
    const unhealthy = probeResults.filter((r) => !r.ok);
    const ok = healthy.length > 0;
    this.#available = ok;

    const parts: string[] = [];
    if (healthy.length > 0) {
      parts.push(`healthy (${healthy.length}/${this.#targetsList.length}): ${healthy.map((h) => h.id).join(', ')}`);
    }
    if (unhealthy.length > 0) {
      parts.push(
        `unhealthy (${unhealthy.length}): ${unhealthy.map((u) => `${u.id} (${u.error})`).join('; ')}`,
      );
    }
    const details = clampString(this.#sanitizeText(parts.join(' | ')), MAX_DETAILS_CHARS);
    this.#lastDetails = details;

    return {
      ok,
      version: this.#version,
      capabilities: [...this.capabilities],
      profiles,
      details,
    };
  }

  getDescriptor(): DriverDescriptor {
    return {
      kind: this.kind,
      version: this.#version,
      available: this.#available,
      capabilities: [...this.capabilities],
      supportsModelSwitch: false,
      supportsModeSwitch: false,
      profiles: this.#getProfileDescriptors(),
      ...(this.#lastDetails !== undefined ? { details: this.#lastDetails } : {}),
    };
  }

  async createSession(opts: DriverCreateSessionOpts): Promise<DriverCreateSessionResult> {
    if (!this.#started) {
      this.#started = true;
    }

    if (opts.forkFromDriverSessionId) {
      throw new Error('Driver "a2a-v1.0" does not support session forking.');
    }

    const target = this.#resolveTarget(opts.driverProfile);
    const discovered = await this.#getOrDiscoverTarget(target);

    const driverSessionId = `a2a:${target.id}:${opts.sessionId || randomUUID()}`;
    const entry: A2aSessionEntry = {
      driverSessionId,
      target,
      discovered,
      contextId: randomUUID(),
      activeTurn: null,
      promptQueue: [],
      disposed: false,
    };
    this.#sessions.set(driverSessionId, entry);

    return {
      driverSessionId,
      supportedModes: [],
      supportsSteer: false,
      supportsFork: false,
      supportsModelSwitch: false,
      supportsModeSwitch: false,
    };
  }

  async resumeSession(
    driverSessionId: string,
    _opts: DriverResumeSessionOpts,
  ): Promise<DriverCreateSessionResult> {
    const existing = this.#sessions.get(driverSessionId);
    if (existing && !existing.disposed) {
      return {
        driverSessionId: existing.driverSessionId,
        supportedModes: [],
        supportsSteer: false,
        supportsFork: false,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
      };
    }
    throw new Error(`A2A v1.0 session "${driverSessionId}" is not active and cannot be resumed.`);
  }

  async sendPrompt(opts: DriverSendPromptOpts): Promise<DriverSendPromptResult> {
    const session = this.#sessions.get(opts.driverSessionId);
    if (!session || session.disposed) {
      throw new Error(`Unknown or disposed A2A session: ${opts.driverSessionId}`);
    }

    const turnId = opts.turnId && opts.turnId.trim().length > 0 ? opts.turnId : randomUUID();
    if (session.activeTurn !== null) {
      session.promptQueue.push(createQueuedTurnRecord({ ...opts, turnId }));
      return {
        status: 'queued',
        turnId,
        queuedCount: session.promptQueue.length,
      };
    }

    this.#dispatchTurn(session, turnId, opts.prompt);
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
    if (!session || session.disposed) {
      return {
        applied: false,
        fallbackRecommended: 'fork',
        reason: `A2A v1.0 session "${driverSessionId}" is not active.`,
      };
    }
    return {
      applied: false,
      fallbackRecommended: 'fork',
      reason:
        'A2A v1.0 driver does not support live mid-session model or permission mode switching.',
    };
  }

  async cancelTurn(driverSessionId: string, reason?: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    if (!session || session.disposed) return;
    const turn = session.activeTurn;
    if (!turn) return;

    const cancelReason = reason ?? 'Cancelled by caller';
    turn.cancelled = true;
    turn.cancelReason = cancelReason;

    if (turn.pendingElicitation) {
      const pending = turn.pendingElicitation;
      turn.pendingElicitation = null;
      this.#pendingPermissions.delete(pending.promptId);
      pending.resolve({ action: 'cancel', reason: cancelReason });
    }

    if (!turn.abortController.signal.aborted) {
      turn.abortController.abort(new DOMException(cancelReason, 'AbortError'));
    }

    await this.#sendTasksCancelOnce(session, turn, cancelReason);
  }

  async disposeSession(driverSessionId: string): Promise<void> {
    const session = this.#sessions.get(driverSessionId);
    if (!session) return;

    session.disposed = true;
    clearTurnQueueCleanly(session.promptQueue);
    this.#sessions.delete(driverSessionId);

    for (const [promptId, pending] of this.#pendingPermissions.entries()) {
      if (pending.session.driverSessionId === driverSessionId) {
        this.#pendingPermissions.delete(promptId);
        pending.turn.pendingElicitation = null;
        pending.resolve({ action: 'cancel', reason: 'Session disposed' });
      }
    }

    const turn = session.activeTurn;
    if (turn) {
      turn.cancelled = true;
      turn.cancelReason = 'Session disposed';
      if (!turn.abortController.signal.aborted) {
        turn.abortController.abort(new DOMException('Session disposed', 'AbortError'));
      }
      await this.#sendTasksCancelOnce(session, turn, 'Session disposed');
      session.activeTurn = null;
    }
  }

  async respondPermission(promptId: string, response: DriverPermissionResponse): Promise<void> {
    const pending = this.#pendingPermissions.get(promptId);
    if (!pending) {
      throw new Error(`No pending A2A elicitation request for promptId "${promptId}".`);
    }
    this.#pendingPermissions.delete(promptId);
    pending.turn.pendingElicitation = null;

    if (pending.session.disposed) {
      pending.resolve({ action: 'cancel', reason: 'Session disposed' });
      return;
    }

    if (response.outcome === 'allow') {
      const answerText =
        response.answerText !== undefined && response.answerText.trim().length > 0
          ? response.answerText
          : response.reason !== undefined && response.reason.trim().length > 0
            ? response.reason
            : 'Approved. Please proceed.';
      pending.resolve({ action: 'continue', answerText });
      return;
    }

    const reason =
      response.reason ??
      (response.outcome === 'deny' ? 'Rejected by operator' : 'Cancelled by operator');
    pending.turn.cancelled = true;
    pending.turn.cancelReason = reason;
    await this.#sendTasksCancelOnce(pending.session, pending.turn, reason);
    pending.resolve({ action: 'cancel', reason });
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
  // Target Resolution, Discovery, Auth & Secret Redaction
  // -------------------------------------------------------------------------

  #getProfileDescriptors(): HostDriverProfileDescriptor[] {
    return this.#targetsList.map((t) => ({
      id: t.id,
      label: t.label,
      backend: 'a2a-v1.0',
    }));
  }

  #resolveTarget(driverProfile: string | undefined): A2aTargetConfig {
    if (driverProfile !== undefined && driverProfile.trim() !== '') {
      const profileId = driverProfile.trim();
      const target = this.#targetsById.get(profileId);
      if (!target) {
        throw new Error(
          `Unknown A2A target profile "${profileId}". Only host-configured allowlisted A2A targets are permitted.`,
        );
      }
      return target;
    }

    if (this.#targetsList.length === 1) {
      return this.#targetsList[0]!;
    }
    if (this.#targetsList.length === 0) {
      throw new Error('No A2A v1.0 targets are configured on this host.');
    }
    throw new Error(
      `Multiple A2A targets are configured (${this.#targetsList.map((t) => t.id).join(', ')}); specify driverProfile to select one.`,
    );
  }

  #resolveAuthHeader(target: A2aTargetConfig): { readonly name: string; readonly value: string } | null {
    if (!target.authEnvVar) {
      return null;
    }
    const rawValue = this.#env[target.authEnvVar];
    const token = typeof rawValue === 'string' ? rawValue.trim() : '';
    if (!token) {
      throw new Error(
        `Required auth environment variable "${target.authEnvVar}" is not set for A2A target "${target.id}".`,
      );
    }
    if (/[\r\n]/.test(token)) {
      throw new Error(
        `Invalid auth credential format in environment variable "${target.authEnvVar}" for A2A target "${target.id}".`,
      );
    }

    const headerName = (target.authHeader ?? 'Authorization').trim();
    if (!headerName || /[\r\n:]/.test(headerName)) {
      throw new Error(`Invalid authHeader configured for A2A target "${target.id}".`);
    }

    const headerValue =
      headerName.toLowerCase() === 'authorization'
        ? /^bearer\s+/i.test(token)
          ? token
          : `Bearer ${token}`
        : token;

    return { name: headerName, value: headerValue };
  }

  #collectSecretValues(): string[] {
    const secrets = new Set<string>();
    for (const target of this.#targetsList) {
      if (!target.authEnvVar) continue;
      const raw = this.#env[target.authEnvVar];
      if (typeof raw !== 'string') continue;
      const trimmed = raw.trim();
      if (trimmed.length >= 4) {
        secrets.add(trimmed);
        if (/^bearer\s+/i.test(trimmed)) {
          const stripped = trimmed.replace(/^bearer\s+/i, '').trim();
          if (stripped.length >= 4) secrets.add(stripped);
        } else {
          secrets.add(`Bearer ${trimmed}`);
        }
        try {
          const encoded = encodeURIComponent(trimmed);
          if (encoded.length >= 4) secrets.add(encoded);
        } catch {
          // ignore encoding error
        }
      }
    }
    // Replace longer secret strings before shorter substrings so "Bearer <tok>" scrubs cleanly
    return [...secrets].sort((a, b) => b.length - a.length);
  }

  #sanitizeText(text: string): string {
    let out = text;
    for (const secret of this.#collectSecretValues()) {
      if (out.includes(secret)) {
        out = out.split(secret).join('[REDACTED]');
      }
    }
    // Also scrub any generic Authorization header dump
    out = out.replace(/(authorization\s*:\s*bearer\s+)[^\s'",;}\]]+/gi, '$1[REDACTED]');
    return out;
  }

  #sanitizeError(err: unknown): string {
    if (err instanceof Error) {
      const causeMsg =
        err.cause instanceof Error
          ? err.cause.message
          : typeof err.cause === 'string'
            ? err.cause
            : '';
      const combined =
        causeMsg && !err.message.includes(causeMsg) ? `${err.message} (${causeMsg})` : err.message;
      return this.#sanitizeText(combined);
    }
    return this.#sanitizeText(String(err));
  }

  #targetTimeoutMs(target: A2aTargetConfig): number {
    return target.timeoutMs ?? this.#defaultTimeoutMs;
  }

  async #getOrDiscoverTarget(target: A2aTargetConfig): Promise<DiscoveredA2aTarget> {
    const cached = this.#discoveryCache.get(target.id);
    if (cached && cached.target.baseUrl === target.baseUrl) {
      return cached;
    }
    return this.#discoverTarget(target);
  }

  async #discoverTarget(target: A2aTargetConfig): Promise<DiscoveredA2aTarget> {
    const allowHttpLocalhost = target.allowHttpLocalhost === true;
    const baseUrl = validateA2aTargetUrl(target.baseUrl, allowHttpLocalhost);
    const auth = this.#resolveAuthHeader(target);

    const basePath = baseUrl.pathname.replace(/\/+$/, '');
    const cardUrl = `${baseUrl.origin}${basePath}/.well-known/agent-card.json`;

    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (auth) {
      headers[auth.name] = auth.value;
    }

    const { controller, cleanup } = createLinkedController(undefined, this.#targetTimeoutMs(target));
    try {
      let response: Response;
      try {
        response = await this.#fetchImpl(cardUrl, {
          method: 'GET',
          headers,
          redirect: 'error',
          signal: controller.signal,
        });
      } catch (err) {
        throw new Error(
          this.#sanitizeText(
            `A2A AgentCard fetch failed for target "${target.id}": ${this.#sanitizeError(err)}`,
          ),
        );
      }

      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel().catch(() => {});
        throw new Error(
          `SSRF protection rejected HTTP ${response.status} redirect during A2A AgentCard discovery for target "${target.id}".`,
        );
      }

      if (!response.ok) {
        let snippet = '';
        try {
          snippet = (await readBoundedResponseText(response, MAX_A2A_ERROR_BODY_BYTES, controller.signal)).trim();
        } catch {
          // ignore error body read failure
        }
        const safeSnippet = snippet ? `: ${this.#sanitizeText(clampString(snippet, 300))}` : '';
        throw new Error(
          `A2A AgentCard discovery failed for target "${target.id}" (HTTP ${response.status})${safeSnippet}`,
        );
      }

      const rawText = await readBoundedResponseText(response, MAX_AGENT_CARD_BYTES, controller.signal);

      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(rawText);
      } catch {
        throw new Error(`A2A AgentCard for target "${target.id}" returned invalid JSON.`);
      }

      const validated = A2aAgentCardSchema.safeParse(parsedJson);
      if (!validated.success) {
        throw new Error(
          this.#sanitizeText(
            `A2A AgentCard schema validation failed for target "${target.id}": ${validated.error.issues
              .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
              .join('; ')}`,
          ),
        );
      }

      const card = validated.data;

      // Verify top-level `card.url` (if present) and EVERY `supportedInterfaces[].url` are strictly same-origin
      let validatedCardUrl: URL | undefined;
      if (card.url !== undefined) {
        validatedCardUrl = verifyA2aSameOrigin(card.url, baseUrl, allowHttpLocalhost);
      }

      let selectedRpcUrl: URL | undefined;
      for (const iface of card.supportedInterfaces) {
        const verifiedUrl = verifyA2aSameOrigin(iface.url, baseUrl, allowHttpLocalhost);
        if (!selectedRpcUrl && isJsonRpcInterface(iface)) {
          selectedRpcUrl = verifiedUrl;
        }
      }

      if (card.supportedInterfaces.length > 0 && !selectedRpcUrl) {
        throw new Error(
          `A2A AgentCard for target "${target.id}" does not advertise a compatible JSON-RPC interface.`,
        );
      }

      const rpcUrl = selectedRpcUrl ?? validatedCardUrl ?? baseUrl;
      const supportsStreaming = card.capabilities?.streaming !== false;

      const discovered: DiscoveredA2aTarget = {
        target,
        baseUrl,
        rpcUrl,
        card,
        supportsStreaming,
        discoveredAtMs: Date.now(),
      };
      this.#discoveryCache.set(target.id, discovered);
      return discovered;
    } finally {
      cleanup();
    }
  }

  // -------------------------------------------------------------------------
  // Turn Execution, SSE Streaming, Non-Streaming Fallback & Elicitation
  // -------------------------------------------------------------------------

  #dispatchTurn(session: A2aSessionEntry, turnId: string, prompt: string): void {
    const turn: A2aActiveTurn = {
      turnId,
      taskId: undefined,
      contextId: session.contextId,
      abortController: new AbortController(),
      emittedText: '',
      lastStatusText: '',
      processedArtifacts: new Set(),
      bufferedDiffs: new Map(),
      modifiedFiles: new Set(),
      cancelled: false,
      cancelReason: undefined,
      remoteCancelSent: false,
      terminalEmitted: false,
      pendingElicitation: null,
    };

    session.activeTurn = turn;
    this.#emitEvent({
      type: 'turn.started',
      driverSessionId: session.driverSessionId,
      turnId,
      timestamp: new Date().toISOString(),
    });

    void this.#runTurn(session, turn, prompt);
  }

  async #runTurn(session: A2aSessionEntry, turn: A2aActiveTurn, initialPrompt: string): Promise<void> {
    let outboundText = initialPrompt;

    try {
      while (!turn.terminalEmitted && !turn.cancelled && !session.disposed) {
        const outcome = session.discovered.supportsStreaming
          ? await this.#executeStreamingCall(session, turn, outboundText)
          : await this.#executeNonStreamingCall(session, turn, outboundText);

        if (turn.terminalEmitted || session.disposed) {
          break;
        }

        if (turn.cancelled) {
          this.#emitCancelledOnce(session, turn, turn.cancelReason);
          break;
        }

        if (outcome.outcome === 'input-required') {
          const decision = await this.#awaitElicitation(session, turn, outcome.promptMessage);
          if (session.disposed) {
            break;
          }
          if (decision.action === 'cancel' || turn.cancelled) {
            const reason = decision.action === 'cancel' ? decision.reason : (turn.cancelReason ?? 'Cancelled');
            turn.cancelled = true;
            turn.cancelReason = reason;
            await this.#sendTasksCancelOnce(session, turn, reason);
            this.#emitCancelledOnce(session, turn, reason);
            break;
          }
          outboundText = decision.answerText;
          continue;
        }

        if (outcome.outcome === 'terminal') {
          break;
        }

        // Stream or non-streaming call ended without reaching a terminal state or input-required
        throw new Error('A2A remote agent ended response before reaching a terminal task state.');
      }
    } catch (err) {
      if (!session.disposed && !turn.terminalEmitted) {
        if (turn.cancelled || (isAbortError(err) && turn.abortController.signal.aborted)) {
          this.#emitCancelledOnce(session, turn, turn.cancelReason ?? 'Turn cancelled');
        } else {
          turn.terminalEmitted = true;
          this.#emitEvent({
            type: 'turn.failed',
            driverSessionId: session.driverSessionId,
            turnId: turn.turnId,
            error: this.#sanitizeError(err),
            timestamp: new Date().toISOString(),
          });
        }
      }
    } finally {
      if (turn.pendingElicitation) {
        this.#pendingPermissions.delete(turn.pendingElicitation.promptId);
        turn.pendingElicitation = null;
      }
      if (session.activeTurn === turn) {
        session.activeTurn = null;
      }
      this.#drainPromptQueue(session);
    }
  }

  #drainPromptQueue(session: A2aSessionEntry): void {
    if (session.disposed || session.activeTurn !== null) return;
    const next = session.promptQueue.shift();
    if (!next) return;
    this.#dispatchTurn(session, next.turnId, next.prompt);
  }

  #buildMessageParams(turn: A2aActiveTurn, text: string): Record<string, unknown> {
    const message: A2aMessage = {
      kind: 'message',
      messageId: randomUUID(),
      role: 'user',
      parts: [{ kind: 'text', text }],
      ...(turn.taskId !== undefined ? { taskId: turn.taskId } : {}),
      contextId: turn.contextId,
    };
    return {
      message,
      configuration: {
        acceptedOutputModes: ['text/plain', 'text/markdown', 'text/x-diff'],
      },
    };
  }

  async #executeStreamingCall(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    text: string,
  ): Promise<PayloadProcessOutcome> {
    const rpcId = this.#nextRpcId++;
    const body = JSON.stringify({
      jsonrpc: '2.0',
      id: rpcId,
      method: 'message/stream',
      params: this.#buildMessageParams(turn, text),
    });

    const headers = this.#buildRpcHeaders(session.target, 'text/event-stream, application/json');
    const timeoutMs = this.#targetTimeoutMs(session.target);

    // Apply timeout to initial response headers; clear only the connect timer once headers arrive
    // while keeping `connectController` linked to `turn.abortController` for full SSE stream abort teardown.
    const {
      controller: connectController,
      clearTimer: clearConnectTimer,
      cleanup: cleanupConnect,
    } = createLinkedController(turn.abortController.signal, timeoutMs);

    try {
      let response: Response;
      try {
        response = await this.#fetchImpl(session.discovered.rpcUrl.href, {
          method: 'POST',
          headers,
          body,
          redirect: 'error',
          signal: connectController.signal,
        });
      } catch (err) {
        if (turn.cancelled || turn.abortController.signal.aborted) {
          throw createAbortError(turn.abortController.signal);
        }
        throw new Error(
          this.#sanitizeText(`A2A message/stream request failed: ${this.#sanitizeError(err)}`),
        );
      }
      clearConnectTimer();

      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel().catch(() => {});
        throw new Error(
          `SSRF protection rejected HTTP ${response.status} redirect on A2A message/stream.`,
        );
      }

      if (!response.ok) {
        let snippet = '';
        try {
          snippet = (
            await readBoundedResponseText(response, MAX_A2A_ERROR_BODY_BYTES, turn.abortController.signal)
          ).trim();
        } catch {
          // ignore snippet read errors
        }
        const safeSnippet = snippet ? `: ${this.#sanitizeText(clampString(snippet, 300))}` : '';
        throw new Error(`A2A message/stream failed (HTTP ${response.status})${safeSnippet}`);
      }

      const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
      if (!contentType.includes('text/event-stream')) {
        // A2A v1.0 allows returning an immediate JSON-RPC application/json response
        const rawJsonText = await readBoundedResponseText(
          response,
          MAX_A2A_JSON_RPC_BYTES,
          turn.abortController.signal,
        );
        return this.#processJsonRpcBody(session, turn, rawJsonText, 'message/stream');
      }

      if (!response.body) {
        throw new Error('A2A message/stream returned an empty SSE response body.');
      }

      for await (const sseEvent of parseSseStream(response.body, {
        maxEventBytes: MAX_A2A_SSE_EVENT_BYTES,
        signal: turn.abortController.signal,
      })) {
        const data = sseEvent.data.trim();
        if (!data || data === '[DONE]') continue;

        const outcome = this.#processSseFrame(session, turn, data);
        if (outcome.outcome === 'terminal' || outcome.outcome === 'input-required') {
          return outcome;
        }
      }

      return { outcome: 'continue' };
    } finally {
      cleanupConnect();
    }
  }

  async #executeNonStreamingCall(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    text: string,
  ): Promise<PayloadProcessOutcome> {
    const initialResult = await this.#sendJsonRpcRequest(
      session.target,
      session.discovered.rpcUrl,
      'message/send',
      this.#buildMessageParams(turn, text),
      turn.abortController.signal,
    );

    let outcome = this.#processA2aPayload(session, turn, initialResult);
    let polls = 0;

    while (outcome.outcome === 'poll' && !turn.terminalEmitted && !turn.cancelled && !session.disposed) {
      if (!turn.taskId) {
        throw new Error('A2A message/send returned non-terminal state without a taskId for polling.');
      }
      if (polls >= MAX_NON_STREAMING_POLLS) {
        throw new Error(`A2A tasks/get polling exceeded ${MAX_NON_STREAMING_POLLS} attempts.`);
      }
      polls += 1;
      await sleepAbortable(DEFAULT_POLL_INTERVAL_MS, turn.abortController.signal);
      const polledResult = await this.#sendJsonRpcRequest(
        session.target,
        session.discovered.rpcUrl,
        'tasks/get',
        { id: turn.taskId },
        turn.abortController.signal,
      );
      outcome = this.#processA2aPayload(session, turn, polledResult);
    }

    return outcome;
  }

  #buildRpcHeaders(target: A2aTargetConfig, accept: string): Record<string, string> {
    const auth = this.#resolveAuthHeader(target);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: accept,
    };
    if (auth) {
      headers[auth.name] = auth.value;
    }
    return headers;
  }

  async #sendJsonRpcRequest(
    target: A2aTargetConfig,
    rpcUrl: URL,
    method: string,
    params: Record<string, unknown>,
    parentSignal?: AbortSignal,
  ): Promise<unknown> {
    const rpcId = this.#nextRpcId++;
    const body = JSON.stringify({
      jsonrpc: '2.0',
      id: rpcId,
      method,
      params,
    });
    const headers = this.#buildRpcHeaders(target, 'application/json');
    const { controller, cleanup } = createLinkedController(parentSignal, this.#targetTimeoutMs(target));

    try {
      let response: Response;
      try {
        response = await this.#fetchImpl(rpcUrl.href, {
          method: 'POST',
          headers,
          body,
          redirect: 'error',
          signal: controller.signal,
        });
      } catch (err) {
        if (parentSignal?.aborted) {
          throw createAbortError(parentSignal);
        }
        throw new Error(
          this.#sanitizeText(`A2A JSON-RPC "${method}" request failed: ${this.#sanitizeError(err)}`),
        );
      }

      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel().catch(() => {});
        throw new Error(
          `SSRF protection rejected HTTP ${response.status} redirect on A2A JSON-RPC "${method}".`,
        );
      }

      if (!response.ok) {
        let snippet = '';
        try {
          snippet = (
            await readBoundedResponseText(response, MAX_A2A_ERROR_BODY_BYTES, controller.signal)
          ).trim();
        } catch {
          // ignore snippet read errors
        }
        const safeSnippet = snippet ? `: ${this.#sanitizeText(clampString(snippet, 300))}` : '';
        throw new Error(`A2A JSON-RPC "${method}" failed (HTTP ${response.status})${safeSnippet}`);
      }

      const rawText = await readBoundedResponseText(response, MAX_A2A_JSON_RPC_BYTES, controller.signal);
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        throw new Error(`A2A JSON-RPC "${method}" returned invalid JSON.`);
      }

      const rpc = A2aJsonRpcResponseSchema.safeParse(parsed);
      if (!rpc.success) {
        throw new Error(`A2A JSON-RPC "${method}" returned a malformed JSON-RPC 2.0 envelope.`);
      }
      if (rpc.data.error) {
        throw new Error(
          this.#sanitizeText(
            `A2A JSON-RPC "${method}" error (${rpc.data.error.code}): ${rpc.data.error.message}`,
          ),
        );
      }
      return rpc.data.result;
    } finally {
      cleanup();
    }
  }

  async #sendTasksCancelOnce(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    reason: string,
  ): Promise<void> {
    if (turn.remoteCancelSent || !turn.taskId) {
      return;
    }
    turn.remoteCancelSent = true;
    try {
      await this.#sendJsonRpcRequest(
        session.target,
        session.discovered.rpcUrl,
        'tasks/cancel',
        {
          id: turn.taskId,
          ...(reason ? { metadata: { reason } } : {}),
        },
        undefined,
      );
    } catch {
      // Best-effort remote cancellation: remote task may already be terminal or unreachable
    }
  }

  #processJsonRpcBody(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    rawJsonText: string,
    method: string,
  ): PayloadProcessOutcome {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJsonText);
    } catch {
      throw new Error(`A2A "${method}" returned invalid JSON.`);
    }
    const rpc = A2aJsonRpcResponseSchema.safeParse(parsed);
    if (!rpc.success) {
      throw new Error(`A2A "${method}" returned a malformed JSON-RPC 2.0 envelope.`);
    }
    if (rpc.data.error) {
      throw new Error(
        this.#sanitizeText(
          `A2A "${method}" error (${rpc.data.error.code}): ${rpc.data.error.message}`,
        ),
      );
    }
    return this.#processA2aPayload(session, turn, rpc.data.result);
  }

  #processSseFrame(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    frameData: string,
  ): PayloadProcessOutcome {
    let parsed: unknown;
    try {
      parsed = JSON.parse(frameData);
    } catch {
      throw new Error('A2A SSE frame contained invalid JSON.');
    }

    const rpc = A2aJsonRpcResponseSchema.safeParse(parsed);
    if (rpc.success) {
      if (rpc.data.error) {
        throw new Error(
          this.#sanitizeText(
            `A2A stream error (${rpc.data.error.code}): ${rpc.data.error.message}`,
          ),
        );
      }
      return this.#processA2aPayload(session, turn, rpc.data.result);
    }

    return this.#processA2aPayload(session, turn, parsed);
  }

  #processA2aPayload(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    rawPayload: unknown,
  ): PayloadProcessOutcome {
    const validated = A2aStreamResultSchema.safeParse(rawPayload);
    if (!validated.success) {
      throw new Error(
        this.#sanitizeText(
          `A2A payload schema validation failed: ${validated.error.issues
            .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
            .join('; ')}`,
        ),
      );
    }

    const item: A2aStreamResult = validated.data;

    if ('artifact' in item) {
      return this.#handleArtifactUpdate(session, turn, item);
    }
    if ('taskId' in item && 'status' in item) {
      return this.#handleStatusUpdate(session, turn, item);
    }
    if ('id' in item && 'status' in item) {
      return this.#handleTaskSnapshot(session, turn, item);
    }
    return this.#handleDirectMessage(session, turn, item);
  }

  #handleStatusUpdate(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    ev: A2aTaskStatusUpdateEvent,
  ): PayloadProcessOutcome {
    turn.taskId = ev.taskId;
    if (ev.contextId) {
      turn.contextId = ev.contextId;
      session.contextId = ev.contextId;
    }
    return this.#applyTaskStatus(session, turn, ev.status, false);
  }

  #handleArtifactUpdate(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    ev: A2aTaskArtifactUpdateEvent,
  ): PayloadProcessOutcome {
    turn.taskId = ev.taskId;
    if (ev.contextId) {
      turn.contextId = ev.contextId;
      session.contextId = ev.contextId;
    }
    this.#processArtifact(session, turn, ev.artifact, ev.append, ev.lastChunk);
    return { outcome: 'continue' };
  }

  #handleTaskSnapshot(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    task: A2aTask,
  ): PayloadProcessOutcome {
    turn.taskId = task.id;
    if (task.contextId) {
      turn.contextId = task.contextId;
      session.contextId = task.contextId;
    }
    if (task.artifacts) {
      for (const artifact of task.artifacts) {
        if (turn.processedArtifacts.has(artifact.artifactId)) continue;
        turn.processedArtifacts.add(artifact.artifactId);
        this.#processArtifact(session, turn, artifact, artifact.append, artifact.lastChunk);
      }
    }
    return this.#applyTaskStatus(session, turn, task.status, true);
  }

  #handleDirectMessage(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    msg: A2aMessage,
  ): PayloadProcessOutcome {
    if (msg.taskId) {
      turn.taskId = msg.taskId;
    }
    if (msg.contextId) {
      turn.contextId = msg.contextId;
      session.contextId = msg.contextId;
    }
    this.#processMessageParts(session, turn, msg.parts);
    this.#flushBufferedDiffs(session, turn);
    this.#emitCompletedOnce(session, turn, 'completed');
    return { outcome: 'terminal' };
  }

  #applyTaskStatus(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    status: A2aTaskStatus,
    isTaskPoll: boolean,
  ): PayloadProcessOutcome {
    const parts = status.message?.parts;
    switch (status.state) {
      case 'submitted':
      case 'working': {
        if (parts && parts.length > 0) {
          const textPreview = extractPartsPlainText(parts);
          if (!isTaskPoll || (textPreview && textPreview !== turn.lastStatusText)) {
            if (textPreview) turn.lastStatusText = textPreview;
            this.#processMessageParts(session, turn, parts);
          }
        }
        return isTaskPoll ? { outcome: 'poll' } : { outcome: 'continue' };
      }

      case 'input-required': {
        const rawPrompt = extractPartsPlainText(parts);
        const promptMessage = this.#sanitizeText(
          rawPrompt || 'Remote A2A agent requires additional input to continue.',
        );
        return { outcome: 'input-required', promptMessage };
      }

      case 'completed': {
        if (parts && parts.length > 0) {
          const textPreview = extractPartsPlainText(parts);
          if (!isTaskPoll || (textPreview && textPreview !== turn.lastStatusText)) {
            this.#processMessageParts(session, turn, parts);
          }
        }
        this.#flushBufferedDiffs(session, turn);
        this.#emitCompletedOnce(session, turn, 'completed');
        return { outcome: 'terminal' };
      }

      case 'failed':
      case 'rejected': {
        const rawError = extractPartsPlainText(parts);
        const errorText = this.#sanitizeText(
          rawError || `Remote A2A task ended with state "${status.state}".`,
        );
        if (!turn.terminalEmitted) {
          turn.terminalEmitted = true;
          this.#emitEvent({
            type: 'turn.failed',
            driverSessionId: session.driverSessionId,
            turnId: turn.turnId,
            error: errorText,
            timestamp: new Date().toISOString(),
          });
        }
        return { outcome: 'terminal' };
      }

      case 'canceled': {
        const rawReason = extractPartsPlainText(parts);
        const cancelReason = this.#sanitizeText(
          rawReason || turn.cancelReason || 'Task canceled by remote A2A agent.',
        );
        this.#emitCancelledOnce(session, turn, cancelReason);
        return { outcome: 'terminal' };
      }
    }
  }

  #processMessageParts(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    parts: readonly A2aPart[],
  ): void {
    for (const part of parts) {
      this.#processPart(session, turn, part, undefined, undefined, undefined);
    }
  }

  #processArtifact(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    artifact: A2aArtifact,
    appendOverride: boolean | undefined,
    lastChunkOverride: boolean | undefined,
  ): void {
    const append = appendOverride ?? artifact.append ?? false;
    const lastChunk = lastChunkOverride ?? artifact.lastChunk;

    for (const part of artifact.parts) {
      this.#processPart(session, turn, part, artifact, append, lastChunk);
    }

    if (lastChunk === true) {
      this.#flushBufferedDiff(session, turn, artifact.artifactId);
    }
  }

  #processPart(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    part: A2aPart,
    artifact: A2aArtifact | undefined,
    append: boolean | undefined,
    lastChunk: boolean | undefined,
  ): void {
    const artifactMime = metadataString(artifact?.metadata, ['mimeType', 'mediaType', 'contentType']);
    const partMime = metadataString(part.metadata, ['mimeType', 'mediaType', 'contentType']);
    const metaPath =
      metadataString(part.metadata, ['path', 'filePath', 'file']) ??
      metadataString(artifact?.metadata, ['path', 'filePath', 'file']);

    if (part.kind === 'file') {
      const mime = part.file.mimeType ?? part.file.mediaType ?? partMime ?? artifactMime;
      const isDiff =
        isDiffMimeType(mime) ||
        looksLikeDiffFilename(part.file.name) ||
        looksLikeDiffFilename(artifact?.name);

      if (isDiff && part.file.bytes !== undefined) {
        const decoded = this.#sanitizeText(decodeFileBytesText(part.file.bytes));
        const path = extractDiffTargetPath(decoded, [
          metaPath,
          part.file.name,
          artifact?.name,
          artifact?.artifactId,
        ]);
        this.#recordOrEmitDiff(session, turn, artifact?.artifactId, path, decoded, append, lastChunk);
        return;
      }

      if (part.file.bytes !== undefined && (!mime || mime.toLowerCase().startsWith('text/'))) {
        const decoded = this.#sanitizeText(decodeFileBytesText(part.file.bytes));
        const prefix = part.file.name ? `[Artifact: ${part.file.name}]\n` : '';
        this.#emitTextDelta(session, turn, `${prefix}${decoded}`);
        return;
      }

      const label = part.file.name ?? artifact?.name ?? artifact?.artifactId ?? 'file';
      const detail = part.file.uri ? ` (${this.#sanitizeText(part.file.uri)})` : '';
      this.#emitTextDelta(session, turn, `[Artifact: ${label}${detail}]`);
      return;
    }

    if (part.kind === 'text') {
      const safeText = this.#sanitizeText(part.text);
      const mime = partMime ?? artifactMime;
      const isDiff =
        isDiffMimeType(mime) ||
        (artifact !== undefined &&
          looksLikeDiffFilename(artifact.name) &&
          looksLikeUnifiedDiff(safeText));

      if (isDiff) {
        const path = extractDiffTargetPath(safeText, [
          metaPath,
          artifact?.name,
          artifact?.artifactId,
        ]);
        this.#recordOrEmitDiff(session, turn, artifact?.artifactId, path, safeText, append, lastChunk);
        return;
      }

      if (safeText.length > 0) {
        this.#emitTextDelta(session, turn, safeText);
      }
      return;
    }

    if (part.kind === 'data') {
      const diffVal = part.data['diff'];
      if (typeof diffVal === 'string' && diffVal.length > 0) {
        const safeDiff = this.#sanitizeText(diffVal);
        const dataPath = typeof part.data['path'] === 'string' ? part.data['path'] : undefined;
        const path = extractDiffTargetPath(safeDiff, [
          dataPath,
          metaPath,
          artifact?.name,
          artifact?.artifactId,
        ]);
        this.#recordOrEmitDiff(session, turn, artifact?.artifactId, path, safeDiff, append, lastChunk);
        return;
      }

      const summary = this.#sanitizeText(JSON.stringify(part.data));
      if (summary && summary !== '{}') {
        const label = artifact?.name ? `[Artifact: ${artifact.name}] ` : '';
        this.#emitTextDelta(session, turn, `${label}${summary}`);
      }
    }
  }

  #recordOrEmitDiff(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    artifactId: string | undefined,
    path: string,
    diffChunk: string,
    append: boolean | undefined,
    lastChunk: boolean | undefined,
  ): void {
    if (artifactId && lastChunk === false) {
      const existing = turn.bufferedDiffs.get(artifactId);
      if (existing && append) {
        existing.chunks.push(diffChunk);
      } else {
        turn.bufferedDiffs.set(artifactId, { path, chunks: [diffChunk] });
      }
      return;
    }

    if (artifactId && append && turn.bufferedDiffs.has(artifactId)) {
      const existing = turn.bufferedDiffs.get(artifactId)!;
      existing.chunks.push(diffChunk);
      this.#flushBufferedDiff(session, turn, artifactId);
      return;
    }

    this.#emitDiffEvent(session, turn, path, diffChunk);
  }

  #flushBufferedDiff(session: A2aSessionEntry, turn: A2aActiveTurn, artifactId: string): void {
    const buffered = turn.bufferedDiffs.get(artifactId);
    if (!buffered) return;
    turn.bufferedDiffs.delete(artifactId);
    const fullDiff = buffered.chunks.join('');
    if (fullDiff.length > 0) {
      const path = extractDiffTargetPath(fullDiff, [buffered.path]);
      this.#emitDiffEvent(session, turn, path, fullDiff);
    }
  }

  #flushBufferedDiffs(session: A2aSessionEntry, turn: A2aActiveTurn): void {
    for (const artifactId of [...turn.bufferedDiffs.keys()]) {
      this.#flushBufferedDiff(session, turn, artifactId);
    }
  }

  #emitDiffEvent(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    path: string,
    diff: string,
  ): void {
    const cleanPath = this.#sanitizeText(path);
    const cleanDiff = this.#sanitizeText(diff);
    turn.modifiedFiles.add(cleanPath);
    this.#emitEvent({
      type: 'turn.diff',
      driverSessionId: session.driverSessionId,
      turnId: turn.turnId,
      path: cleanPath,
      diff: cleanDiff,
      timestamp: new Date().toISOString(),
    });
  }

  #emitTextDelta(session: A2aSessionEntry, turn: A2aActiveTurn, text: string): void {
    if (!text) return;
    turn.emittedText += text;
    this.#emitEvent({
      type: 'turn.delta',
      driverSessionId: session.driverSessionId,
      turnId: turn.turnId,
      text,
      channel: 'message',
      timestamp: new Date().toISOString(),
    });
  }

  #emitCompletedOnce(session: A2aSessionEntry, turn: A2aActiveTurn, stopReason: string): void {
    if (turn.terminalEmitted || session.disposed) return;
    turn.terminalEmitted = true;
    this.#emitEvent({
      type: 'turn.completed',
      driverSessionId: session.driverSessionId,
      turnId: turn.turnId,
      text: turn.emittedText,
      stopReason,
      modifiedFiles: [...turn.modifiedFiles].sort(),
      timestamp: new Date().toISOString(),
    });
  }

  #emitCancelledOnce(session: A2aSessionEntry, turn: A2aActiveTurn, reason: string | undefined): void {
    if (turn.terminalEmitted || session.disposed) return;
    turn.terminalEmitted = true;
    this.#emitEvent({
      type: 'turn.cancelled',
      driverSessionId: session.driverSessionId,
      turnId: turn.turnId,
      ...(reason !== undefined ? { reason: this.#sanitizeText(reason) } : {}),
      timestamp: new Date().toISOString(),
    });
  }

  #awaitElicitation(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    promptMessage: string,
  ): Promise<ElicitationDecision> {
    return new Promise<ElicitationDecision>((resolve) => {
      if (session.disposed || turn.cancelled) {
        resolve({ action: 'cancel', reason: turn.cancelReason ?? 'Cancelled' });
        return;
      }

      const promptId = `a2a-elicit-${randomUUID()}`;
      const options: readonly DriverPermissionOption[] = [
        {
          optionId: 'allow_once',
          label: 'Approve / Continue',
          kind: 'allow_once',
        },
        {
          optionId: 'custom_answer',
          label: 'Provide Custom Answer',
          kind: 'custom_answer',
        },
        {
          optionId: 'reject_once',
          label: 'Reject / Cancel Task',
          kind: 'reject_once',
        },
      ];

      let settled = false;
      const settle = (decision: ElicitationDecision) => {
        if (settled) return;
        settled = true;
        this.#pendingPermissions.delete(promptId);
        if (turn.pendingElicitation?.promptId === promptId) {
          turn.pendingElicitation = null;
        }
        resolve(decision);
      };

      const pending: PendingElicitation = {
        promptId,
        session,
        turn,
        resolve: settle,
      };
      turn.pendingElicitation = pending;
      this.#pendingPermissions.set(promptId, pending);

      const prompt: DriverPermissionPrompt = {
        promptId,
        driverSessionId: session.driverSessionId,
        turnId: turn.turnId,
        kind: 'elicitation',
        sourceAgent: 'primary',
        toolName: 'a2a.input_required',
        toolSummary: clampString(
          `A2A agent "${session.target.label}" requested input`,
          MAX_TOOL_SUMMARY_CHARS,
        ),
        argumentsPreview: clampString(promptMessage, MAX_ARGUMENTS_PREVIEW_CHARS),
        options,
      };

      if (this.#permissionHandlers.size === 0) {
        // Fail closed if no permission handler is subscribed
        settle({ action: 'cancel', reason: 'No permission handler registered for A2A input-required.' });
        return;
      }

      for (const handler of this.#permissionHandlers) {
        try {
          handler(prompt);
        } catch {
          // isolate individual subscriber errors
        }
      }
    });
  }

  #emitEvent(event: DriverEvent): void {
    for (const handler of this.#eventHandlers) {
      try {
        handler(event);
      } catch {
        // isolate individual subscriber errors
      }
    }
  }
}
