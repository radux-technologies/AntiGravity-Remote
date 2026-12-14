import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  A2aAgentCardSchema,
  A2aJsonRpcRequestSchema,
  A2aMessageSchema,
  A2aTaskSchema,
  DEFAULT_MAX_MESSAGE_BYTES,
  InboundA2aConfigSchema,
  SlidingWindowRateLimiter,
  type A2aAgentCard,
  type A2aArtifact,
  type A2aJsonRpcId,
  type A2aMessage,
  type A2aTask,
  type A2aTaskArtifactUpdateEvent,
  type A2aTaskState,
  type A2aTaskStatusUpdateEvent,
  type ApprovalRequest,
  type EventEnvelope,
  type HostCardInboundA2aSummary,
  type InboundA2aAuthMode,
  type InboundA2aConfig,
  type InboundA2aSkillConfig,
  type PermissionMode,
  type TrustedPeerPolicy,
} from '@ag-remote/protocol';
import type { HostDaemon } from './daemon.js';

export const MAX_INBOUND_A2A_BODY_BYTES = 256 * 1024; // 256 KiB JSON-RPC body cap
export const MAX_INBOUND_A2A_SSE_EVENT_BYTES = 512 * 1024; // 512 KiB per-SSE-frame cap
const MAX_STORED_A2A_TASKS = 512;
const MAX_ACTOR_RATE_LIMITERS = 1024;
const DEFAULT_TURN_WAIT_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes
const DEFAULT_SSE_KEEPALIVE_MS = 15_000;
const MAX_TASK_TEXT_BYTES = 256 * 1024;
const MAX_TASK_ARTIFACTS = 32;
const MAX_TASK_ARTIFACTS_TOTAL_BYTES = 2 * 1024 * 1024;
const MAX_TASK_HISTORY = 32;
const MAX_DIFF_CHUNK_UTF8_BYTES = 240 * 1024; // base64 expands ~1.33x -> safely < 512 KiB JSON frame
const MAX_TEXT_CHUNK_JSON_BYTES = 256 * 1024; // serialized JSON budget safely < 512 KiB
const STREAM_SCRUB_LOOKBEHIND_CHARS = 256;

export interface InboundA2aAuthenticatedCaller {
  readonly authKind: InboundA2aAuthMode;
  readonly actor: string;
  readonly knownPeer?: TrustedPeerPolicy | undefined;
}

export interface InboundA2aFleetPeerAuth {
  readonly peerHostId: string;
  readonly knownPeer: TrustedPeerPolicy;
}

interface ActiveA2aStreamEntry {
  readonly res: ServerResponse;
  readonly ownerActor: string;
  readonly close: (reason: string) => void;
}

interface InboundA2aTaskRecord {
  readonly taskId: string;
  readonly contextId: string;
  readonly sessionId: string;
  readonly skillId: string;
  readonly ownerActor: string;
  readonly authKind: InboundA2aAuthMode;
  readonly effectiveMode: PermissionMode;
  state: A2aTaskState;
  activeTurnId: string | undefined;
  pendingElicitationId: string | undefined;
  elicitationIdleTimer: ReturnType<typeof setTimeout> | null;
  sessionDisposed: boolean;
  auditedCompletion: boolean;
  statusText: string;
  accumulatedText: string;
  accumulatedTextBytes: number;
  artifactsTotalBytes: number;
  readonly artifacts: A2aArtifact[];
  readonly history: A2aMessage[];
  readonly createdAt: string;
  updatedAt: string;
}

export interface InboundA2aHandlerOptions {
  readonly daemon: HostDaemon;
  readonly config: InboundA2aConfig;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly turnTimeoutMs?: number | undefined;
  readonly keepaliveIntervalMs?: number | undefined;
}

function sha256Digest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function sha256ShortHex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12);
}

function isTerminalState(state: A2aTaskState): boolean {
  return state === 'completed' || state === 'failed' || state === 'canceled' || state === 'rejected';
}

function sendJsonResponse(res: ServerResponse, statusCode: number, body: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(payload, 'utf8')),
    'cache-control': 'no-store',
  });
  res.end(payload);
}

function sendJsonRpcError(
  res: ServerResponse,
  httpStatus: number,
  id: A2aJsonRpcId | null,
  code: number,
  message: string,
): void {
  sendJsonResponse(res, httpStatus, {
    jsonrpc: '2.0',
    id,
    error: { code, message },
  });
}

function sendJsonRpcResult(
  res: ServerResponse,
  id: A2aJsonRpcId | null,
  result: unknown,
): void {
  sendJsonResponse(res, 200, {
    jsonrpc: '2.0',
    id,
    result,
  });
}

function extractUserTextFromMessage(msg: A2aMessage): string {
  const chunks: string[] = [];
  for (const part of msg.parts) {
    if (part.kind === 'text' && part.text.trim().length > 0) {
      chunks.push(part.text);
    }
  }
  return chunks.join('\n').trim();
}

function asRecord(val: unknown): Record<string, unknown> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return {};
  return val as Record<string, unknown>;
}

/**
 * Splits a string strictly on Unicode codepoint boundaries such that each chunk's
 * UTF-8 encoded byte length is <= `maxUtf8Bytes` (preventing U+FFFD corruption on
 * multi-byte UTF-8 sequences across chunked `text/x-diff` artifacts).
 */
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

/**
 * Splits a string strictly on Unicode codepoint boundaries such that each chunk's
 * `JSON.stringify(chunk)` UTF-8 byte length is <= `maxJsonBytes` (accounting for
 * multi-byte UTF-8 and `\uXXXX` JSON escaping so SSE frames are NEVER silently dropped).
 */
function splitStringByMaxJsonBytes(text: string, maxJsonBytes: number): string[] {
  if (!text) return [];
  if (Buffer.byteLength(JSON.stringify(text), 'utf8') <= maxJsonBytes) return [text];

  const chunks: string[] = [];
  let current = '';
  let currentJsonBytes = 2; // surrounding quotes
  for (const ch of text) {
    // Escaped byte size of a single codepoint inside JSON string (excluding surrounding quotes)
    const serialized = JSON.stringify(ch);
    const chJsonBytes = Buffer.byteLength(serialized, 'utf8') - 2;
    if (current.length > 0 && currentJsonBytes + chJsonBytes > maxJsonBytes) {
      chunks.push(current);
      current = ch;
      currentJsonBytes = 2 + chJsonBytes;
    } else {
      current += ch;
      currentJsonBytes += chJsonBytes;
    }
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

/**
 * Derives a safe `https://<host>` origin from an incoming request's `Host` header,
 * rejecting malformed/injected values (including `?`, `#`, `/`, whitespace, userinfo)
 * and falling back cleanly.
 */
export function deriveSafeRequestOrigin(
  hostHeader: string | undefined,
  fallbackOrigin = 'https://localhost',
): string {
  if (!hostHeader) return fallbackOrigin;
  const trimmed = hostHeader.trim();
  if (!trimmed || trimmed.length > 255 || /[\r\n\s/@\\?#]/.test(trimmed)) {
    return fallbackOrigin;
  }
  try {
    const parsed = new URL(`https://${trimmed}`);
    if (parsed.username || parsed.password) return fallbackOrigin;
    return parsed.origin;
  } catch {
    return fallbackOrigin;
  }
}

/**
 * Synthesizes a validated, secret-free A2A v1.0 `AgentCard` from HostDaemon identity +
 * `InboundA2aConfig`. Shared by both `GET /.well-known/agent-card.json` and the read-only
 * `antigravity-remote host a2a-card` CLI command.
 */
export function buildInboundA2aAgentCard(opts: {
  readonly displayName: string;
  readonly daemonVersion: string;
  readonly origin: string;
  readonly config: InboundA2aConfig;
}): A2aAgentCard {
  const cleanOrigin = opts.origin.replace(/\/+$/, '');
  const rpcUrl = `${cleanOrigin}/a2a`;
  const authSchemes: string[] = [];
  if (opts.config.authModes.includes('fleet_pop_mtls')) {
    authSchemes.push('MutualTLS', 'Ed25519-PoP');
  }
  if (opts.config.authModes.includes('bearer_token')) {
    authSchemes.push('Bearer');
  }

  const card: A2aAgentCard = {
    name: `${opts.displayName} (AntiGravity Remote)`,
    description: `AntiGravity Remote HostDaemon A2A v1.0 endpoint (${opts.displayName})`,
    url: rpcUrl,
    version: opts.daemonVersion,
    protocolVersion: '1.0',
    supportedInterfaces: [
      {
        url: rpcUrl,
        protocolBinding: 'JSONRPC',
        protocolVersion: '1.0',
      },
    ],
    defaultInputModes: ['text/plain', 'text/markdown'],
    defaultOutputModes: ['text/plain', 'text/markdown', 'text/x-diff'],
    skills: opts.config.skills.map((s) => ({
      id: s.id,
      name: s.name,
      description: s.description,
      ...(s.tags && s.tags.length > 0 ? { tags: [...s.tags] } : {}),
      inputModes: ['text/plain', 'text/markdown'],
      outputModes: ['text/plain', 'text/markdown', 'text/x-diff'],
    })),
    capabilities: {
      streaming: true,
      pushNotifications: false,
      stateTransitionHistory: false,
    },
    ...(authSchemes.length > 0 ? { authentication: { schemes: authSchemes } } : {}),
  };

  return A2aAgentCardSchema.parse(card);
}

/**
 * Stage 3 Opt-In Inbound A2A v1.0 Server mounted on `HostHttpsServer`.
 *
 * Security & Lifecycle invariants:
 * - Disabled (`404`) by default unless `config.enabled === true`.
 * - `publicAgentCard` defaults to `false` (requires auth unless explicitly enabled).
 * - Dual auth: `fleet_pop_mtls` (full peer/host ceiling) and opt-in `bearer_token`
 *   (SHA-256 `timingSafeEqual` against host-local env vars, opaque actor ID, HARD-CLAMPED `<= sandbox_auto`).
 * - Host `tool_permission` approvals NEVER surface as `input-required` and can NEVER be
 *   resolved by an external A2A caller; ONLY agent `elicitation` prompts bridge to `input-required`.
 * - Strict per-actor tenant isolation on `tasks/get`, `tasks/cancel`, and task continuation.
 * - Automatic HostDaemon session & worktree disposal on every terminal transition, timeout,
 *   disconnect, eviction, and shutdown (zero session/process/worktree leaks).
 * - Synchronous concurrency reservation, bounded per-task buffers, UTF-8/JSON-safe SSE chunking,
 *   sliding-window secret scrubbing, and generic external error sanitization.
 */
export class InboundA2aHandler {
  readonly #daemon: HostDaemon;
  readonly #config: InboundA2aConfig;
  readonly #env: NodeJS.ProcessEnv;
  readonly #turnTimeoutMs: number;
  readonly #keepaliveIntervalMs: number;
  readonly #tasks = new Map<string, InboundA2aTaskRecord>();
  readonly #actorLimiters = new Map<string, SlidingWindowRateLimiter>();
  readonly #activeStreams = new Set<ActiveA2aStreamEntry>();
  readonly #activeSyncWaiters = new Set<() => void>();
  #pendingTaskCreations = 0;
  #disposed = false;

  constructor(opts: InboundA2aHandlerOptions) {
    this.#daemon = opts.daemon;
    this.#config = InboundA2aConfigSchema.parse(opts.config);
    this.#env = opts.env ?? process.env;
    this.#turnTimeoutMs = opts.turnTimeoutMs ?? DEFAULT_TURN_WAIT_TIMEOUT_MS;
    this.#keepaliveIntervalMs = opts.keepaliveIntervalMs ?? DEFAULT_SSE_KEEPALIVE_MS;
  }

  get enabled(): boolean {
    return this.#config.enabled === true;
  }

  get config(): InboundA2aConfig {
    return this.#config;
  }

  getSanitizedHostCardSummary(): HostCardInboundA2aSummary | undefined {
    if (!this.#config.enabled) return undefined;
    return {
      enabled: true,
      skillCount: this.#config.skills.length,
      authModes: [...this.#config.authModes],
    };
  }

  buildAgentCard(origin: string): A2aAgentCard {
    return buildInboundA2aAgentCard({
      displayName: this.#daemon.identity.displayName,
      daemonVersion: this.#daemon.daemonVersion,
      origin,
      config: this.#config,
    });
  }

  /**
   * Authenticates an inbound A2A request via either pre-verified Fleet PoP/mTLS peer identity
   * or an opt-in `Authorization: Bearer <token>` matched in constant time against configured
   * host-local `bearerTokenEnvVars` (using an opaque actor ID so env var names stay strictly local).
   */
  authenticate(
    req: IncomingMessage,
    fleetPeer: InboundA2aFleetPeerAuth | null,
    routePath: string,
  ):
    | { readonly ok: true; readonly caller: InboundA2aAuthenticatedCaller }
    | { readonly ok: false; readonly status: number; readonly error: string } {
    if (fleetPeer && this.#config.authModes.includes('fleet_pop_mtls')) {
      if (this.#daemon.policyEngine.isPeerRevoked(fleetPeer.peerHostId)) {
        this.#daemon.auditLog.append({
          event: 'a2a.inbound_auth_rejected',
          decision: 'deny',
          actor: `peer:${fleetPeer.peerHostId}`,
          details: { route: routePath, reason: 'peer_revoked' },
        });
        return {
          ok: false,
          status: 403,
          error: 'Forbidden: peer has been revoked.',
        };
      }
      return {
        ok: true,
        caller: {
          authKind: 'fleet_pop_mtls',
          actor: `peer:${fleetPeer.peerHostId}`,
          knownPeer: fleetPeer.knownPeer,
        },
      };
    }

    if (this.#config.authModes.includes('bearer_token')) {
      const rawAuthHeader = req.headers['authorization'];
      const authHeader =
        typeof rawAuthHeader === 'string'
          ? rawAuthHeader
          : Array.isArray(rawAuthHeader)
            ? (rawAuthHeader[0] ?? '')
            : '';
      const bearerMatch = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (bearerMatch) {
        const candidate = bearerMatch[1]!;
        if (candidate.length >= 8 && !/[\r\n]/.test(candidate)) {
          const candidateDigest = sha256Digest(candidate);
          const envVars = this.#config.bearerTokenEnvVars ?? [];
          let matchedEnvVar: string | null = null;
          // Compare across ALL configured env vars without early exit to minimize timing variance
          for (const varName of envVars) {
            const rawSecret = this.#env[varName];
            if (typeof rawSecret !== 'string') continue;
            const trimmedSecret = rawSecret.trim();
            if (trimmedSecret.length < 8) continue;
            const secretDigest = sha256Digest(trimmedSecret);
            if (timingSafeEqual(candidateDigest, secretDigest) && matchedEnvVar === null) {
              matchedEnvVar = varName;
            }
          }
          if (matchedEnvVar !== null) {
            return {
              ok: true,
              caller: {
                authKind: 'bearer_token',
                // Opaque actor fingerprint: NEVER emit host-local env var names into audit logs!
                actor: `a2a-bearer:${sha256ShortHex(matchedEnvVar)}`,
              },
            };
          }
        }
        this.#daemon.auditLog.append({
          event: 'a2a.inbound_auth_rejected',
          decision: 'deny',
          details: { route: routePath, reason: 'invalid_bearer_token' },
        });
        return {
          ok: false,
          status: 401,
          error: 'Unauthorized: invalid Bearer token for inbound A2A endpoint.',
        };
      }
    }

    this.#daemon.auditLog.append({
      event: 'a2a.inbound_auth_rejected',
      decision: 'deny',
      details: { route: routePath, reason: 'missing_valid_credentials' },
    });
    return {
      ok: false,
      status: 401,
      error: 'Unauthorized: inbound A2A endpoint requires valid authentication.',
    };
  }

  async handleAgentCardRequest(
    req: IncomingMessage,
    res: ServerResponse,
    fleetPeer: InboundA2aFleetPeerAuth | null,
    fallbackOrigin: string,
  ): Promise<void> {
    if (!this.#config.enabled) {
      sendJsonResponse(res, 404, { error: 'Not Found' });
      return;
    }

    // Check auth BEFORE 405 when publicAgentCard is false (no endpoint-existence oracle)
    if (!this.#config.publicAgentCard) {
      const auth = this.authenticate(req, fleetPeer, '/.well-known/agent-card.json');
      if (!auth.ok) {
        sendJsonResponse(res, auth.status, { error: auth.error });
        return;
      }
    }

    if ((req.method ?? 'GET').toUpperCase() !== 'GET') {
      sendJsonResponse(res, 405, {
        error: 'Method Not Allowed; use GET /.well-known/agent-card.json.',
      });
      return;
    }

    const origin = deriveSafeRequestOrigin(req.headers.host, fallbackOrigin);
    const card = this.buildAgentCard(origin);
    sendJsonResponse(res, 200, card);
  }

  async handleJsonRpcRequest(
    req: IncomingMessage,
    res: ServerResponse,
    rawBody: string,
    fleetPeer: InboundA2aFleetPeerAuth | null,
    preAuthenticatedCaller?: InboundA2aAuthenticatedCaller,
  ): Promise<void> {
    if (!this.#config.enabled) {
      sendJsonResponse(res, 404, { error: 'Not Found' });
      return;
    }

    let caller: InboundA2aAuthenticatedCaller;
    if (preAuthenticatedCaller) {
      caller = preAuthenticatedCaller;
    } else {
      const auth = this.authenticate(req, fleetPeer, '/a2a');
      if (!auth.ok) {
        sendJsonRpcError(res, auth.status, null, -32000, auth.error);
        return;
      }
      caller = auth.caller;
    }

    if ((req.method ?? 'POST').toUpperCase() !== 'POST') {
      sendJsonResponse(res, 405, { error: 'Method Not Allowed; use POST /a2a.' });
      return;
    }

    // Per-actor sliding-window rate limit
    if (!this.#checkRateLimit(caller.actor)) {
      this.#daemon.auditLog.append({
        event: 'a2a.inbound_rate_limited',
        decision: 'deny',
        actor: caller.actor,
        details: { rateLimitPerHour: this.#config.rateLimitPerHour },
      });
      sendJsonRpcError(
        res,
        429,
        null,
        -32029,
        `Rate limit exceeded (${this.#config.rateLimitPerHour} requests/hour).`,
      );
      return;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBody);
    } catch {
      sendJsonRpcError(res, 400, null, -32700, 'Parse error: invalid JSON payload.');
      return;
    }

    const rpcParsed = A2aJsonRpcRequestSchema.safeParse(parsedJson);
    if (!rpcParsed.success) {
      sendJsonRpcError(res, 400, null, -32600, 'Invalid JSON-RPC 2.0 request envelope.');
      return;
    }

    const rpc = rpcParsed.data;
    const rpcId: A2aJsonRpcId | null = rpc.id ?? null;
    const params = asRecord(rpc.params);

    switch (rpc.method) {
      case 'message/send':
        await this.#handleMessageSend(res, rpcId, params, caller);
        return;

      case 'message/stream':
        await this.#handleMessageStream(res, rpcId, params, caller);
        return;

      case 'tasks/get':
        this.#handleTasksGet(res, rpcId, params, caller);
        return;

      case 'tasks/cancel':
        await this.#handleTasksCancel(res, rpcId, params, caller);
        return;

      default:
        sendJsonRpcError(res, 404, rpcId, -32601, `Method not found: ${rpc.method}`);
    }
  }

  /**
   * Immediately terminates all live Inbound A2A SSE streams belonging to `actor`
   * (e.g., `peer:<hostId>` upon `daemon.revokePeer()`).
   */
  disconnectActorStreams(actor: string, reason = 'Caller revoked'): number {
    let closed = 0;
    for (const entry of [...this.#activeStreams]) {
      if (entry.ownerActor === actor) {
        entry.close(reason);
        closed += 1;
      }
    }
    return closed;
  }

  /**
   * Clean shutdown: destroys active SSE sockets, settles sync waiters, disposes all
   * remaining HostDaemon sessions/worktrees, and clears `HostCard.inboundA2a`.
   */
  dispose(): void {
    this.#disposed = true;
    for (const entry of [...this.#activeStreams]) {
      entry.close('Server shutting down');
    }
    this.#activeStreams.clear();

    for (const wake of [...this.#activeSyncWaiters]) {
      try {
        wake();
      } catch {
        // ignore
      }
    }
    this.#activeSyncWaiters.clear();

    for (const task of this.#tasks.values()) {
      this.#clearElicitationIdleTimer(task);
      if (!task.sessionDisposed) {
        void this.#disposeTaskSession(task);
      }
    }
    this.#daemon.setInboundA2aSummary(undefined);
  }

  // -------------------------------------------------------------------------
  // Rate Limiting, Secret Scrubbing, Error Sanitization & Lifecycle Helpers
  // -------------------------------------------------------------------------

  #checkRateLimit(actor: string): boolean {
    let limiter = this.#actorLimiters.get(actor);
    if (!limiter) {
      if (this.#actorLimiters.size >= MAX_ACTOR_RATE_LIMITERS) {
        const oldest = this.#actorLimiters.keys().next().value;
        if (oldest !== undefined) this.#actorLimiters.delete(oldest);
      }
      limiter = new SlidingWindowRateLimiter(this.#config.rateLimitPerHour, 60 * 60 * 1000);
      this.#actorLimiters.set(actor, limiter);
    }
    return limiter.allow(actor).allowed;
  }

  #collectSecretValues(): string[] {
    const secrets = new Set<string>();
    for (const varName of this.#config.bearerTokenEnvVars ?? []) {
      const raw = this.#env[varName];
      if (typeof raw !== 'string') continue;
      const trimmed = raw.trim();
      if (trimmed.length >= 4) {
        secrets.add(trimmed);
        secrets.add(`Bearer ${trimmed}`);
        try {
          const encoded = encodeURIComponent(trimmed);
          if (encoded.length >= 4) secrets.add(encoded);
        } catch {
          // ignore
        }
      }
    }
    return [...secrets].sort((a, b) => b.length - a.length);
  }

  #scrubText(raw: string): string {
    let out = raw;
    for (const secret of this.#collectSecretValues()) {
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

  /**
   * Maps internal daemon/worktree/driver errors to safe external A2A errors without
   * leaking host filesystem paths, `workspaceId`, `hostId`, `sessionId`, or git stderr.
   */
  #classifyExternalError(
    err: unknown,
    actor: string,
    context: string,
  ): { readonly httpStatus: number; readonly rpcCode: number; readonly message: string } {
    const rawMsg = this.#scrubText(err instanceof Error ? err.message : String(err));
    const lower = rawMsg.toLowerCase();

    this.#daemon.auditLog.append({
      event: 'a2a.inbound_task_error',
      decision: 'deny',
      actor,
      details: { context, reason: rawMsg.slice(0, 512) },
    });

    if (rawMsg.startsWith('FORBIDDEN:') || lower.includes('tool_permission')) {
      return {
        httpStatus: 403,
        rpcCode: -32003,
        message: 'Forbidden: operation is restricted to the host operator.',
      };
    }
    if (lower.includes('not authorized') || lower.includes('has been revoked')) {
      return {
        httpStatus: 403,
        rpcCode: -32003,
        message: 'Forbidden: caller is not authorized for the requested skill.',
      };
    }
    if (lower.includes('concurrency ceiling')) {
      return {
        httpStatus: 429,
        rpcCode: -32029,
        message: 'Host concurrency ceiling reached; retry later.',
      };
    }
    if (lower.includes('not enabled') || lower.includes('unavailable')) {
      return {
        httpStatus: 503,
        rpcCode: -32000,
        message: 'Requested skill backend is currently unavailable.',
      };
    }
    if (lower.includes('no pending elicitation')) {
      return {
        httpStatus: 409,
        rpcCode: -32002,
        message: 'Task is not waiting for caller input.',
      };
    }
    return {
      httpStatus: 500,
      rpcCode: -32000,
      message: 'Internal error executing inbound A2A skill.',
    };
  }

  #countActiveTasks(): number {
    let count = 0;
    for (const t of this.#tasks.values()) {
      if (t.state === 'submitted' || t.state === 'working' || t.state === 'input-required') {
        count += 1;
      }
    }
    return count;
  }

  #clearElicitationIdleTimer(record: InboundA2aTaskRecord): void {
    if (record.elicitationIdleTimer) {
      clearTimeout(record.elicitationIdleTimer);
      record.elicitationIdleTimer = null;
    }
  }

  #armElicitationIdleTimer(record: InboundA2aTaskRecord): void {
    this.#clearElicitationIdleTimer(record);
    record.elicitationIdleTimer = setTimeout(() => {
      record.elicitationIdleTimer = null;
      if (record.state === 'input-required') {
        this.#finalizeTaskState(record, 'canceled', 'Elicitation wait timed out.', true);
      }
    }, this.#turnTimeoutMs);
    record.elicitationIdleTimer.unref();
  }

  async #disposeTaskSession(record: InboundA2aTaskRecord): Promise<void> {
    if (record.sessionDisposed) return;
    record.sessionDisposed = true;
    this.#clearElicitationIdleTimer(record);
    try {
      await this.#daemon.disposeInboundA2aSession(record.sessionId, true);
    } catch {
      // best-effort session/worktree cleanup
    }
  }

  #auditTaskCompletionOnce(record: InboundA2aTaskRecord, state: A2aTaskState): void {
    if (record.auditedCompletion) return;
    record.auditedCompletion = true;
    this.#daemon.auditLog.append({
      event: 'a2a.inbound_task_completed',
      sessionId: record.sessionId,
      effectiveMode: record.effectiveMode,
      actor: record.ownerActor,
      details: { taskId: record.taskId, skillId: record.skillId, state },
    });
  }

  /**
   * Synchronously transitions a task into a terminal state, audits completion once,
   * optionally cancels the active driver turn, and disposes the underlying HostDaemon
   * session & Git worktree so zero resources ever leak.
   */
  #finalizeTaskState(
    record: InboundA2aTaskRecord,
    state: 'completed' | 'failed' | 'canceled' | 'rejected',
    statusText: string,
    cancelDriverTurn: boolean,
  ): void {
    this.#clearElicitationIdleTimer(record);
    record.state = state;
    record.pendingElicitationId = undefined;
    record.statusText = statusText;
    record.updatedAt = new Date().toISOString();
    this.#auditTaskCompletionOnce(record, state);

    if (cancelDriverTurn && !record.sessionDisposed) {
      void this.#daemon
        .cancelInboundA2aTurn(record.sessionId, statusText || 'Task finalized')
        .catch(() => {})
        .finally(() => {
          void this.#disposeTaskSession(record);
        });
    } else {
      void this.#disposeTaskSession(record);
    }
  }

  #appendBoundedTaskText(record: InboundA2aTaskRecord, delta: string): void {
    if (!delta || record.accumulatedTextBytes >= MAX_TASK_TEXT_BYTES) return;
    const remaining = MAX_TASK_TEXT_BYTES - record.accumulatedTextBytes;
    const deltaBytes = Buffer.byteLength(delta, 'utf8');
    if (deltaBytes <= remaining) {
      record.accumulatedText += delta;
      record.accumulatedTextBytes += deltaBytes;
    } else {
      const safePart = splitUtf8StringSafe(delta, remaining)[0] ?? '';
      if (safePart) {
        record.accumulatedText += safePart;
        record.accumulatedTextBytes += Buffer.byteLength(safePart, 'utf8');
      }
    }
  }

  #appendBoundedHistory(record: InboundA2aTaskRecord, msg: A2aMessage): void {
    record.history.push(msg);
    if (record.history.length > MAX_TASK_HISTORY) {
      record.history.splice(0, record.history.length - MAX_TASK_HISTORY);
    }
  }

  #appendBoundedArtifact(record: InboundA2aTaskRecord, path: string, diffText: string): void {
    if (record.artifacts.length >= MAX_TASK_ARTIFACTS) return;
    const safeDiff = this.#scrubText(diffText);
    const diffBytes = Buffer.byteLength(safeDiff, 'utf8');
    if (diffBytes === 0) return;
    const remaining = MAX_TASK_ARTIFACTS_TOTAL_BYTES - record.artifactsTotalBytes;
    if (remaining <= 0) return;

    const boundedDiff =
      diffBytes <= remaining ? safeDiff : (splitUtf8StringSafe(safeDiff, remaining)[0] ?? '');
    if (!boundedDiff) return;

    record.artifactsTotalBytes += Buffer.byteLength(boundedDiff, 'utf8');
    record.artifacts.push({
      artifactId: `diff-${randomUUID()}`,
      name: path,
      parts: [
        {
          kind: 'file',
          file: {
            name: path,
            mimeType: 'text/x-diff',
            bytes: Buffer.from(boundedDiff, 'utf8').toString('base64'),
          },
          metadata: { path },
        },
      ],
      lastChunk: true,
      metadata: { mimeType: 'text/x-diff', path },
    });
  }

  #storeTask(record: InboundA2aTaskRecord): void {
    if (this.#tasks.size >= MAX_STORED_A2A_TASKS) {
      let evicted: InboundA2aTaskRecord | undefined;
      for (const [id, existing] of this.#tasks.entries()) {
        if (isTerminalState(existing.state)) {
          this.#tasks.delete(id);
          evicted = existing;
          break;
        }
      }
      if (!evicted) {
        const oldestKey = this.#tasks.keys().next().value;
        if (oldestKey !== undefined) {
          evicted = this.#tasks.get(oldestKey);
          this.#tasks.delete(oldestKey);
        }
      }
      if (evicted && !evicted.sessionDisposed) {
        void this.#disposeTaskSession(evicted);
      }
    }
    this.#tasks.set(record.taskId, record);
  }

  #resolveSkill(
    params: Record<string, unknown>,
    message: A2aMessage,
  ): { readonly ok: true; readonly skill: InboundA2aSkillConfig } | { readonly ok: false; readonly error: string } {
    const paramsMeta = asRecord(params['metadata']);
    const msgMeta = asRecord(message.metadata);
    const requestedSkillId =
      typeof paramsMeta['skillId'] === 'string' && paramsMeta['skillId'].trim()
        ? paramsMeta['skillId'].trim()
        : typeof msgMeta['skillId'] === 'string' && msgMeta['skillId'].trim()
          ? msgMeta['skillId'].trim()
          : undefined;

    if (requestedSkillId) {
      const matched = this.#config.skills.find((s) => s.id === requestedSkillId);
      if (!matched) {
        return { ok: false, error: `Unknown inbound A2A skillId "${requestedSkillId}".` };
      }
      return { ok: true, skill: matched };
    }

    if (this.#config.skills.length === 1) {
      return { ok: true, skill: this.#config.skills[0]! };
    }

    return {
      ok: false,
      error:
        this.#config.skills.length === 0
          ? 'No inbound A2A skills are configured on this host.'
          : 'Multiple inbound A2A skills are configured; specify params.metadata.skillId.',
    };
  }

  #toPublicA2aTask(record: InboundA2aTaskRecord): A2aTask {
    const statusText = this.#scrubText(record.statusText || record.accumulatedText);
    const statusMessage: A2aMessage | undefined = statusText
      ? {
          kind: 'message',
          role: 'agent',
          parts: [{ kind: 'text', text: statusText }],
          taskId: record.taskId,
          contextId: record.contextId,
        }
      : undefined;

    return A2aTaskSchema.parse({
      kind: 'task',
      id: record.taskId,
      contextId: record.contextId,
      status: {
        state: record.state,
        ...(statusMessage ? { message: statusMessage } : {}),
        timestamp: record.updatedAt,
      },
      ...(record.artifacts.length > 0 ? { artifacts: record.artifacts } : {}),
      ...(record.history.length > 0 ? { history: record.history } : {}),
      metadata: {
        skillId: record.skillId,
        effectiveMode: record.effectiveMode,
      },
    });
  }

  // -------------------------------------------------------------------------
  // JSON-RPC Method Handlers
  // -------------------------------------------------------------------------

  #handleTasksGet(
    res: ServerResponse,
    rpcId: A2aJsonRpcId | null,
    params: Record<string, unknown>,
    caller: InboundA2aAuthenticatedCaller,
  ): void {
    const taskId = typeof params['id'] === 'string' ? params['id'].trim() : '';
    if (!taskId) {
      sendJsonRpcError(res, 400, rpcId, -32602, 'tasks/get requires a non-empty params.id.');
      return;
    }
    const record = this.#tasks.get(taskId);
    // Strict per-actor tenant isolation: return indistinguishable Not Found across tenants
    if (!record || record.ownerActor !== caller.actor) {
      sendJsonRpcError(res, 404, rpcId, -32001, `Task "${taskId}" not found.`);
      return;
    }
    sendJsonRpcResult(res, rpcId, this.#toPublicA2aTask(record));
  }

  async #handleTasksCancel(
    res: ServerResponse,
    rpcId: A2aJsonRpcId | null,
    params: Record<string, unknown>,
    caller: InboundA2aAuthenticatedCaller,
  ): Promise<void> {
    const taskId = typeof params['id'] === 'string' ? params['id'].trim() : '';
    if (!taskId) {
      sendJsonRpcError(res, 400, rpcId, -32602, 'tasks/cancel requires a non-empty params.id.');
      return;
    }
    const record = this.#tasks.get(taskId);
    if (!record || record.ownerActor !== caller.actor) {
      sendJsonRpcError(res, 404, rpcId, -32001, `Task "${taskId}" not found.`);
      return;
    }

    const meta = asRecord(params['metadata']);
    const reason =
      typeof meta['reason'] === 'string' && meta['reason'].trim()
        ? meta['reason'].trim().slice(0, 256)
        : 'Canceled by A2A caller';

    if (!isTerminalState(record.state)) {
      this.#finalizeTaskState(record, 'canceled', reason, true);
    }

    sendJsonRpcResult(res, rpcId, this.#toPublicA2aTask(record));
  }

  async #handleMessageSend(
    res: ServerResponse,
    rpcId: A2aJsonRpcId | null,
    params: Record<string, unknown>,
    caller: InboundA2aAuthenticatedCaller,
  ): Promise<void> {
    const parsedMsg = A2aMessageSchema.safeParse(params['message']);
    if (!parsedMsg.success) {
      sendJsonRpcError(res, 400, rpcId, -32602, 'message/send requires a valid params.message.');
      return;
    }
    const userMsg = parsedMsg.data;
    const userText = extractUserTextFromMessage(userMsg);
    if (!userText) {
      sendJsonRpcError(res, 400, rpcId, -32602, 'params.message must include non-empty text.');
      return;
    }
    if (Buffer.byteLength(userText, 'utf8') > DEFAULT_MAX_MESSAGE_BYTES) {
      sendJsonRpcError(
        res,
        413,
        rpcId,
        -32602,
        `Message exceeds ${DEFAULT_MAX_MESSAGE_BYTES} byte limit.`,
      );
      return;
    }

    const requestedTaskId =
      userMsg.taskId?.trim() ||
      (typeof params['id'] === 'string' && params['id'].trim() ? params['id'].trim() : undefined);

    if (requestedTaskId) {
      await this.#continueTaskSync(res, rpcId, requestedTaskId, userMsg, userText, caller);
      return;
    }

    // Reserve concurrency slot synchronously BEFORE any await (eliminating TOCTOU race!)
    if (this.#countActiveTasks() + this.#pendingTaskCreations >= this.#config.maxConcurrentTasks) {
      sendJsonRpcError(
        res,
        429,
        rpcId,
        -32029,
        `Inbound A2A concurrency cap reached (${this.#config.maxConcurrentTasks} active tasks).`,
      );
      return;
    }

    const skillRes = this.#resolveSkill(params, userMsg);
    if (!skillRes.ok) {
      sendJsonRpcError(res, 400, rpcId, -32602, skillRes.error);
      return;
    }
    const skill = skillRes.skill;
    const taskId = `a2a-task-${randomUUID()}`;
    const contextId = userMsg.contextId?.trim() || `a2a-ctx-${randomUUID()}`;

    this.#pendingTaskCreations += 1;
    let slotReleased = false;
    const releasePendingSlot = () => {
      if (slotReleased) return;
      slotReleased = true;
      this.#pendingTaskCreations = Math.max(0, this.#pendingTaskCreations - 1);
    };

    let boundSessionId: string | null = null;
    let boundTurnId: string | null = null;
    const bufferedEvents: EventEnvelope[] = [];
    let taskRecord: InboundA2aTaskRecord | null = null;

    let resolveWait!: () => void;
    const donePromise = new Promise<void>((r) => {
      resolveWait = r;
    });
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      this.#activeSyncWaiters.delete(finish);
      resolveWait();
    };
    this.#activeSyncWaiters.add(finish);

    const processEvent = (ev: EventEnvelope) => {
      if (!taskRecord || !boundSessionId || ev.sessionId !== boundSessionId) return;
      if (boundTurnId && ev.turnId && ev.turnId !== boundTurnId) return;
      this.#applyEventToTaskRecord(taskRecord, ev, finish);
    };

    const unsub = this.#daemon.onEvent((ev) => {
      if (!taskRecord) {
        if (boundSessionId && ev.sessionId === boundSessionId) {
          bufferedEvents.push(ev);
        }
        return;
      }
      processEvent(ev);
    });

    let timedOut = false;
    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      if (taskRecord && !isTerminalState(taskRecord.state)) {
        this.#finalizeTaskState(taskRecord, 'failed', 'Turn timed out waiting for completion.', true);
      }
      finish();
    }, this.#turnTimeoutMs);
    timeoutTimer.unref();

    try {
      const created = await this.#daemon.createInboundA2aSession({
        actor: caller.actor,
        authKind: caller.authKind,
        knownPeer: caller.knownPeer,
        skill,
        prompt: userText,
        onSessionBound: (sid, tid) => {
          boundSessionId = sid;
          boundTurnId = tid;
        },
      });

      const now = new Date().toISOString();
      taskRecord = {
        taskId,
        contextId,
        sessionId: created.session.sessionId,
        skillId: skill.id,
        ownerActor: caller.actor,
        authKind: caller.authKind,
        effectiveMode: created.effectiveMode,
        state: 'working',
        activeTurnId: created.turnId,
        pendingElicitationId: undefined,
        elicitationIdleTimer: null,
        sessionDisposed: false,
        auditedCompletion: false,
        statusText: '',
        accumulatedText: '',
        accumulatedTextBytes: 0,
        artifactsTotalBytes: 0,
        artifacts: [],
        history: [{ ...userMsg, taskId, contextId }],
        createdAt: now,
        updatedAt: now,
      };
      this.#storeTask(taskRecord);
      releasePendingSlot();

      this.#daemon.auditLog.append({
        event: 'a2a.inbound_task_created',
        sessionId: created.session.sessionId,
        effectiveMode: created.effectiveMode,
        actor: caller.actor,
        details: {
          taskId,
          skillId: skill.id,
          authKind: caller.authKind,
          notInherited: created.notInherited,
        },
      });

      if (timedOut || this.#disposed) {
        if (!isTerminalState(taskRecord.state)) {
          this.#finalizeTaskState(
            taskRecord,
            timedOut ? 'failed' : 'canceled',
            timedOut ? 'Turn timed out waiting for completion.' : 'Server shutting down.',
            true,
          );
        }
        sendJsonRpcResult(res, rpcId, this.#toPublicA2aTask(taskRecord));
        return;
      }

      for (const buffered of bufferedEvents.splice(0)) {
        processEvent(buffered);
      }

      if (!settled && !this.#disposed && !timedOut) {
        await donePromise;
      }

      if ((timedOut || this.#disposed) && !isTerminalState(taskRecord.state)) {
        this.#finalizeTaskState(
          taskRecord,
          timedOut ? 'failed' : 'canceled',
          timedOut ? 'Turn timed out waiting for completion.' : 'Server shutting down.',
          true,
        );
      }

      sendJsonRpcResult(res, rpcId, this.#toPublicA2aTask(taskRecord));
    } catch (err) {
      releasePendingSlot();
      const classified = this.#classifyExternalError(err, caller.actor, 'message/send');
      sendJsonRpcError(res, classified.httpStatus, rpcId, classified.rpcCode, classified.message);
    } finally {
      releasePendingSlot();
      clearTimeout(timeoutTimer);
      this.#activeSyncWaiters.delete(finish);
      unsub();
    }
  }

  async #continueTaskSync(
    res: ServerResponse,
    rpcId: A2aJsonRpcId | null,
    taskId: string,
    userMsg: A2aMessage,
    userText: string,
    caller: InboundA2aAuthenticatedCaller,
  ): Promise<void> {
    const record = this.#tasks.get(taskId);
    if (!record || record.ownerActor !== caller.actor) {
      sendJsonRpcError(res, 404, rpcId, -32001, `Task "${taskId}" not found.`);
      return;
    }

    if (isTerminalState(record.state) || record.sessionDisposed) {
      sendJsonRpcError(
        res,
        409,
        rpcId,
        -32002,
        `Task "${taskId}" is in terminal state "${record.state}" and cannot accept new messages.`,
      );
      return;
    }
    if (record.state !== 'input-required') {
      sendJsonRpcError(
        res,
        409,
        rpcId,
        -32002,
        `Task "${taskId}" is currently working (waiting on active turn or operator tool approval).`,
      );
      return;
    }

    const boundTurnId = record.activeTurnId;
    let resolveWait!: () => void;
    const donePromise = new Promise<void>((r) => {
      resolveWait = r;
    });
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      this.#activeSyncWaiters.delete(finish);
      resolveWait();
    };
    this.#activeSyncWaiters.add(finish);

    const unsub = this.#daemon.onEvent((ev) => {
      if (ev.sessionId !== record.sessionId) return;
      if (boundTurnId && ev.turnId && ev.turnId !== boundTurnId) return;
      this.#applyEventToTaskRecord(record, ev, finish);
    });

    const timeoutTimer = setTimeout(() => {
      if (!isTerminalState(record.state)) {
        this.#finalizeTaskState(record, 'failed', 'Turn timed out waiting for completion.', true);
      }
      finish();
    }, this.#turnTimeoutMs);
    timeoutTimer.unref();

    const prevState = record.state;
    const prevElicitationId = record.pendingElicitationId;
    this.#clearElicitationIdleTimer(record);

    try {
      record.state = 'working';
      record.pendingElicitationId = undefined;
      record.statusText = '';
      record.accumulatedText = '';
      record.accumulatedTextBytes = 0;
      record.updatedAt = new Date().toISOString();
      this.#appendBoundedHistory(record, {
        ...userMsg,
        taskId: record.taskId,
        contextId: record.contextId,
      });

      await this.#daemon.resolveInboundA2aElicitation(record.sessionId, userText, caller.actor);

      if (!settled && !this.#disposed) {
        await donePromise;
      }
      if (this.#disposed && !isTerminalState(record.state)) {
        this.#finalizeTaskState(record, 'canceled', 'Server shutting down.', true);
      }
      sendJsonRpcResult(res, rpcId, this.#toPublicA2aTask(record));
    } catch (err) {
      const classified = this.#classifyExternalError(err, caller.actor, 'message/send:continue');
      if (classified.httpStatus === 403) {
        // Restore prior waiting state if caller attempted forbidden resolution
        record.state = prevState;
        record.pendingElicitationId = prevElicitationId;
        if (prevState === 'input-required') this.#armElicitationIdleTimer(record);
      } else if (!isTerminalState(record.state)) {
        this.#finalizeTaskState(record, 'failed', classified.message, true);
      }
      sendJsonRpcError(res, classified.httpStatus, rpcId, classified.rpcCode, classified.message);
    } finally {
      clearTimeout(timeoutTimer);
      this.#activeSyncWaiters.delete(finish);
      unsub();
    }
  }

  async #handleMessageStream(
    res: ServerResponse,
    rpcId: A2aJsonRpcId | null,
    params: Record<string, unknown>,
    caller: InboundA2aAuthenticatedCaller,
  ): Promise<void> {
    const parsedMsg = A2aMessageSchema.safeParse(params['message']);
    if (!parsedMsg.success) {
      sendJsonRpcError(res, 400, rpcId, -32602, 'message/stream requires a valid params.message.');
      return;
    }
    const userMsg = parsedMsg.data;
    const userText = extractUserTextFromMessage(userMsg);
    if (!userText) {
      sendJsonRpcError(res, 400, rpcId, -32602, 'params.message must include non-empty text.');
      return;
    }
    if (Buffer.byteLength(userText, 'utf8') > DEFAULT_MAX_MESSAGE_BYTES) {
      sendJsonRpcError(
        res,
        413,
        rpcId,
        -32602,
        `Message exceeds ${DEFAULT_MAX_MESSAGE_BYTES} byte limit.`,
      );
      return;
    }

    const requestedTaskId =
      userMsg.taskId?.trim() ||
      (typeof params['id'] === 'string' && params['id'].trim() ? params['id'].trim() : undefined);

    let existingTask: InboundA2aTaskRecord | undefined;
    let skill: InboundA2aSkillConfig | undefined;
    let reservedCreationSlot = false;
    const releasePendingSlot = () => {
      if (!reservedCreationSlot) return;
      reservedCreationSlot = false;
      this.#pendingTaskCreations = Math.max(0, this.#pendingTaskCreations - 1);
    };

    if (requestedTaskId) {
      existingTask = this.#tasks.get(requestedTaskId);
      if (!existingTask || existingTask.ownerActor !== caller.actor) {
        sendJsonRpcError(res, 404, rpcId, -32001, `Task "${requestedTaskId}" not found.`);
        return;
      }
      if (isTerminalState(existingTask.state) || existingTask.sessionDisposed) {
        sendJsonRpcError(
          res,
          409,
          rpcId,
          -32002,
          `Task "${requestedTaskId}" is already in terminal state "${existingTask.state}".`,
        );
        return;
      }
      if (existingTask.state !== 'input-required') {
        sendJsonRpcError(
          res,
          409,
          rpcId,
          -32002,
          `Task "${requestedTaskId}" is currently working.`,
        );
        return;
      }
    } else {
      if (this.#countActiveTasks() + this.#pendingTaskCreations >= this.#config.maxConcurrentTasks) {
        sendJsonRpcError(
          res,
          429,
          rpcId,
          -32029,
          `Inbound A2A concurrency cap reached (${this.#config.maxConcurrentTasks} active tasks).`,
        );
        return;
      }
      const skillRes = this.#resolveSkill(params, userMsg);
      if (!skillRes.ok) {
        sendJsonRpcError(res, 400, rpcId, -32602, skillRes.error);
        return;
      }
      skill = skillRes.skill;
      this.#pendingTaskCreations += 1;
      reservedCreationSlot = true;
    }

    // Write SSE frame strictly <= MAX_INBOUND_A2A_SSE_EVENT_BYTES (512 KiB), with guaranteed
    // small terminal fallback so `final: true` is NEVER silently dropped.
    const writeSsePayload = (
      result: A2aTaskStatusUpdateEvent | A2aTaskArtifactUpdateEvent,
    ): boolean => {
      if (res.writableEnded || res.destroyed || this.#disposed) return false;
      const frame = `data: ${JSON.stringify({ jsonrpc: '2.0', id: rpcId, result })}\n\n`;
      if (Buffer.byteLength(frame, 'utf8') <= MAX_INBOUND_A2A_SSE_EVENT_BYTES) {
        res.write(frame);
        return true;
      }
      if ('final' in result && result.final === true) {
        const fallback: A2aTaskStatusUpdateEvent = {
          kind: 'status-update',
          taskId: result.taskId,
          contextId: result.contextId,
          status: {
            state: result.status.state,
            timestamp: new Date().toISOString(),
          },
          final: true,
        };
        res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', id: rpcId, result: fallback })}\n\n`);
        return true;
      }
      return false;
    };

    const emitChunkedTextStatus = (
      record: InboundA2aTaskRecord,
      state: A2aTaskState,
      text: string,
      isFinal: boolean,
    ): void => {
      const scrubbed = this.#scrubText(text);
      if (!scrubbed) {
        writeSsePayload({
          kind: 'status-update',
          taskId: record.taskId,
          contextId: record.contextId,
          status: { state, timestamp: new Date().toISOString() },
          final: isFinal,
        });
        return;
      }
      const slices = splitStringByMaxJsonBytes(scrubbed, MAX_TEXT_CHUNK_JSON_BYTES);
      for (let i = 0; i < slices.length; i += 1) {
        const slice = slices[i]!;
        const lastSlice = i === slices.length - 1;
        writeSsePayload({
          kind: 'status-update',
          taskId: record.taskId,
          contextId: record.contextId,
          status: {
            state: lastSlice ? state : 'working',
            message: {
              kind: 'message',
              role: 'agent',
              parts: [{ kind: 'text', text: slice }],
              taskId: record.taskId,
              contextId: record.contextId,
            },
            timestamp: new Date().toISOString(),
          },
          final: lastSlice ? isFinal : false,
        });
      }
    };

    const emitChunkedDiffArtifact = (
      record: InboundA2aTaskRecord,
      path: string,
      diffText: string,
    ): void => {
      const scrubbed = this.#scrubText(diffText);
      const chunks = splitUtf8StringSafe(scrubbed, MAX_DIFF_CHUNK_UTF8_BYTES);
      if (chunks.length === 0) return;
      const artifactId = `diff-${randomUUID()}`;
      for (let i = 0; i < chunks.length; i += 1) {
        const chunkStr = chunks[i]!;
        const isLast = i === chunks.length - 1;
        const artifact: A2aArtifact = {
          artifactId,
          name: path,
          parts: [
            {
              kind: 'file',
              file: {
                name: path,
                mimeType: 'text/x-diff',
                bytes: Buffer.from(chunkStr, 'utf8').toString('base64'),
              },
              metadata: { path },
            },
          ],
          index: i,
          append: i > 0,
          lastChunk: isLast,
          metadata: { mimeType: 'text/x-diff', path },
        };
        writeSsePayload({
          kind: 'artifact-update',
          taskId: record.taskId,
          contextId: record.contextId,
          artifact,
          append: i > 0,
          lastChunk: isLast,
        });
      }
    };

    let taskRecord: InboundA2aTaskRecord | null = existingTask ?? null;
    let boundSessionId: string | null = existingTask ? existingTask.sessionId : null;
    let boundTurnId: string | null = existingTask?.activeTurnId ?? null;
    let sseStarted = false;
    let finished = false;
    let clientDisconnectedEarly = false;
    let streamDeltaPending = '';
    const bufferedEvents: EventEnvelope[] = [];
    let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
    let deltaFlushTimer: ReturnType<typeof setTimeout> | null = null;

    let resolveStreamDone!: () => void;
    const streamDonePromise = new Promise<void>((r) => {
      resolveStreamDone = r;
    });

    const flushPendingDelta = (record: InboundA2aTaskRecord, flushAll: boolean) => {
      if (deltaFlushTimer) {
        clearTimeout(deltaFlushTimer);
        deltaFlushTimer = null;
      }
      if (!streamDeltaPending) return;
      const scrubbed = this.#scrubText(streamDeltaPending);
      if (flushAll) {
        streamDeltaPending = '';
        if (scrubbed) {
          emitChunkedTextStatus(record, 'working', scrubbed, false);
        }
        return;
      }
      if (scrubbed.length > STREAM_SCRUB_LOOKBEHIND_CHARS) {
        // Hold back open PEM blocks across chunk boundaries so split private keys never leak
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
        if (emitPart) {
          emitChunkedTextStatus(record, 'working', emitPart, false);
        }
      } else {
        streamDeltaPending = scrubbed;
      }
      if (streamDeltaPending && !finished) {
        // Flush lookbehind tail after brief 40ms idle pause so live streaming never stalls
        deltaFlushTimer = setTimeout(() => {
          deltaFlushTimer = null;
          if (!finished && taskRecord) {
            flushPendingDelta(taskRecord, true);
          }
        }, 40);
        deltaFlushTimer.unref();
      }
    };

    let activeEntry: ActiveA2aStreamEntry | null = null;

    const endStream = (destroySocket = false) => {
      if (finished) return;
      finished = true;
      if (deltaFlushTimer) {
        clearTimeout(deltaFlushTimer);
        deltaFlushTimer = null;
      }
      if (keepaliveTimer) {
        clearInterval(keepaliveTimer);
        keepaliveTimer = null;
      }
      if (activeEntry) {
        this.#activeStreams.delete(activeEntry);
        activeEntry = null;
      }
      if (sseStarted && !res.writableEnded && !res.destroyed) {
        res.end();
      }
      if (destroySocket && !res.socket?.destroyed) {
        res.socket?.destroy();
      }
      resolveStreamDone();
    };

    const startSseHeaders = (record: InboundA2aTaskRecord) => {
      if (
        sseStarted ||
        finished ||
        clientDisconnectedEarly ||
        timedOut ||
        this.#disposed ||
        res.headersSent ||
        res.destroyed
      ) {
        return;
      }
      sseStarted = true;
      activeEntry = {
        res,
        ownerActor: caller.actor,
        close: (reason: string) => {
          if (taskRecord && !isTerminalState(taskRecord.state)) {
            this.#finalizeTaskState(taskRecord, 'canceled', reason, true);
          }
          endStream(true);
        },
      };
      this.#activeStreams.add(activeEntry);
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      });
      res.flushHeaders?.();
      writeSsePayload({
        kind: 'status-update',
        taskId: record.taskId,
        contextId: record.contextId,
        status: {
          state: 'working',
          timestamp: new Date().toISOString(),
        },
        final: false,
      });

      keepaliveTimer = setInterval(() => {
        if (!finished && !res.writableEnded && !res.destroyed) {
          res.write(': keepalive\n\n');
        }
      }, this.#keepaliveIntervalMs);
      keepaliveTimer.unref();
    };

    const handleStreamEvent = (ev: EventEnvelope) => {
      if (finished || !taskRecord || !boundSessionId || ev.sessionId !== boundSessionId) return;
      if (boundTurnId && ev.turnId && ev.turnId !== boundTurnId) return;

      const payload = asRecord(ev.payload);
      switch (ev.type) {
        case 'turn.delta': {
          // Never expose internal model thought reasoning deltas over outbound A2A streams
          if (payload['channel'] === 'thought') break;
          const text = typeof payload['text'] === 'string' ? payload['text'] : '';
          if (text) {
            this.#appendBoundedTaskText(taskRecord, text);
            taskRecord.updatedAt = new Date().toISOString();
            streamDeltaPending += text;
            flushPendingDelta(taskRecord, false);
          }
          break;
        }

        case 'turn.diff': {
          const path = typeof payload['path'] === 'string' ? payload['path'] : 'patch.diff';
          const diff = typeof payload['diff'] === 'string' ? payload['diff'] : '';
          if (diff) {
            this.#appendBoundedArtifact(taskRecord, path, diff);
            taskRecord.updatedAt = new Date().toISOString();
            emitChunkedDiffArtifact(taskRecord, path, diff);
          }
          break;
        }

        case 'approval.requested': {
          const approval = payload['approval'] as ApprovalRequest | undefined;
          if (!approval) break;
          // CRITICAL SECURITY BOUNDARY:
          // ONLY genuine agent `elicitation` prompts bridge to A2A `input-required`.
          // Host `tool_permission` approvals remain strictly operator-owned in ApprovalQueue!
          if (approval.kind === 'elicitation') {
            flushPendingDelta(taskRecord, true);
            const promptText = this.#scrubText(
              approval.toolSummary ||
                approval.argumentsPreview ||
                'Additional input required to continue.',
            );
            taskRecord.state = 'input-required';
            taskRecord.pendingElicitationId = approval.approvalId;
            taskRecord.statusText = promptText;
            taskRecord.updatedAt = new Date().toISOString();
            this.#armElicitationIdleTimer(taskRecord);
            emitChunkedTextStatus(taskRecord, 'input-required', promptText, false);
            endStream();
          } else {
            taskRecord.updatedAt = new Date().toISOString();
            writeSsePayload({
              kind: 'status-update',
              taskId: taskRecord.taskId,
              contextId: taskRecord.contextId,
              status: {
                state: 'working',
                timestamp: taskRecord.updatedAt,
              },
              final: false,
            });
          }
          break;
        }

        case 'turn.completed': {
          flushPendingDelta(taskRecord, true);
          const snap = asRecord(payload['snapshot']);
          const snapText = typeof snap['text'] === 'string' ? snap['text'] : '';
          const unsentText = snapText && !taskRecord.accumulatedText ? snapText : '';
          this.#finalizeTaskState(
            taskRecord,
            'completed',
            snapText || taskRecord.accumulatedText,
            false,
          );
          emitChunkedTextStatus(taskRecord, 'completed', unsentText, true);
          endStream();
          break;
        }

        case 'turn.failed': {
          flushPendingDelta(taskRecord, true);
          const errMsg = this.#scrubText(
            typeof payload['error'] === 'string' ? payload['error'] : 'Remote task failed.',
          );
          this.#finalizeTaskState(taskRecord, 'failed', errMsg, false);
          emitChunkedTextStatus(taskRecord, 'failed', errMsg, true);
          endStream();
          break;
        }

        case 'turn.cancelled': {
          flushPendingDelta(taskRecord, true);
          const reason = this.#scrubText(
            typeof payload['reason'] === 'string' ? payload['reason'] : 'Task canceled.',
          );
          this.#finalizeTaskState(taskRecord, 'canceled', reason, false);
          emitChunkedTextStatus(taskRecord, 'canceled', reason, true);
          endStream();
          break;
        }

        case 'session.disposed': {
          flushPendingDelta(taskRecord, true);
          if (!isTerminalState(taskRecord.state)) {
            this.#finalizeTaskState(taskRecord, 'canceled', 'Host session disposed.', false);
            emitChunkedTextStatus(taskRecord, 'canceled', 'Host session disposed.', true);
          }
          endStream();
          break;
        }

        case 'session.state': {
          if (payload['lifecycle'] === 'failed' && !isTerminalState(taskRecord.state)) {
            flushPendingDelta(taskRecord, true);
            this.#finalizeTaskState(taskRecord, 'failed', 'Host driver worker exited unexpectedly.', false);
            emitChunkedTextStatus(taskRecord, 'failed', 'Host driver worker exited unexpectedly.', true);
            endStream();
          }
          break;
        }

        default:
          break;
      }
    };

    const unsub = this.#daemon.onEvent((ev) => {
      if (!sseStarted || !taskRecord) {
        if (boundSessionId && ev.sessionId === boundSessionId) {
          bufferedEvents.push(ev);
        }
        return;
      }
      handleStreamEvent(ev);
    });

    const onClientClose = () => {
      if (finished || res.writableEnded) return;
      clientDisconnectedEarly = true;
      // SYNCHRONOUSLY mark task canceled and dispose session BEFORE endStream/unsub so
      // `maxConcurrentTasks` & `maxConcurrentSessions` slots can NEVER leak on disconnect!
      if (taskRecord && !isTerminalState(taskRecord.state) && taskRecord.state !== 'input-required') {
        this.#finalizeTaskState(taskRecord, 'canceled', 'A2A SSE client disconnected.', true);
      }
      endStream(true);
    };
    res.on('close', onClientClose);

    let timedOut = false;
    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      if (!finished) {
        if (taskRecord && !isTerminalState(taskRecord.state)) {
          this.#finalizeTaskState(taskRecord, 'failed', 'Inbound A2A stream timed out.', true);
        }
        if (taskRecord && sseStarted) {
          emitChunkedTextStatus(taskRecord, 'failed', 'Inbound A2A stream timed out.', true);
        }
        endStream(true);
      }
    }, this.#turnTimeoutMs);
    timeoutTimer.unref();

    const prevExistingState = existingTask?.state;
    const prevExistingElicId = existingTask?.pendingElicitationId;

    try {
      if (existingTask) {
        this.#clearElicitationIdleTimer(existingTask);
        existingTask.state = 'working';
        existingTask.pendingElicitationId = undefined;
        existingTask.updatedAt = new Date().toISOString();
        this.#appendBoundedHistory(existingTask, {
          ...userMsg,
          taskId: existingTask.taskId,
          contextId: existingTask.contextId,
        });

        // Verify elicitation BEFORE opening SSE headers so forbidden tool_permission returns clean 403 JSON-RPC
        await this.#daemon.resolveInboundA2aElicitation(
          existingTask.sessionId,
          userText,
          caller.actor,
        );
        if (finished || clientDisconnectedEarly || timedOut || this.#disposed || res.destroyed) {
          if (!isTerminalState(existingTask.state)) {
            this.#finalizeTaskState(
              existingTask,
              timedOut ? 'failed' : 'canceled',
              timedOut ? 'Inbound A2A stream timed out.' : 'A2A SSE client disconnected.',
              true,
            );
          }
          return;
        }
        startSseHeaders(existingTask);
      } else {
        const taskId = `a2a-task-${randomUUID()}`;
        const contextId = userMsg.contextId?.trim() || `a2a-ctx-${randomUUID()}`;
        const created = await this.#daemon.createInboundA2aSession({
          actor: caller.actor,
          authKind: caller.authKind,
          knownPeer: caller.knownPeer,
          skill: skill!,
          prompt: userText,
          onSessionBound: (sid, tid) => {
            boundSessionId = sid;
            boundTurnId = tid;
          },
        });

        const now = new Date().toISOString();
        taskRecord = {
          taskId,
          contextId,
          sessionId: created.session.sessionId,
          skillId: skill!.id,
          ownerActor: caller.actor,
          authKind: caller.authKind,
          effectiveMode: created.effectiveMode,
          state: 'working',
          activeTurnId: created.turnId,
          pendingElicitationId: undefined,
          elicitationIdleTimer: null,
          sessionDisposed: false,
          auditedCompletion: false,
          statusText: '',
          accumulatedText: '',
          accumulatedTextBytes: 0,
          artifactsTotalBytes: 0,
          artifacts: [],
          history: [{ ...userMsg, taskId, contextId }],
          createdAt: now,
          updatedAt: now,
        };
        this.#storeTask(taskRecord);
        releasePendingSlot();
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
        if (finished || clientDisconnectedEarly || timedOut || this.#disposed || res.destroyed) {
          if (!isTerminalState(taskRecord.state)) {
            this.#finalizeTaskState(
              taskRecord,
              timedOut ? 'failed' : 'canceled',
              timedOut ? 'Inbound A2A stream timed out.' : 'A2A SSE client disconnected.',
              true,
            );
          }
          return;
        }
        startSseHeaders(taskRecord);
      }

      for (const buffered of bufferedEvents.splice(0)) {
        if (finished || clientDisconnectedEarly) break;
        handleStreamEvent(buffered);
      }

      if (!finished) {
        await streamDonePromise;
      }
    } catch (err) {
      releasePendingSlot();
      const classified = this.#classifyExternalError(err, caller.actor, 'message/stream');
      if (existingTask && !sseStarted) {
        if (classified.httpStatus === 403 && prevExistingState !== undefined) {
          existingTask.state = prevExistingState;
          existingTask.pendingElicitationId = prevExistingElicId;
          if (prevExistingState === 'input-required') this.#armElicitationIdleTimer(existingTask);
        } else if (!isTerminalState(existingTask.state)) {
          this.#finalizeTaskState(existingTask, 'failed', classified.message, true);
        }
      }
      if (!sseStarted && !res.headersSent) {
        sendJsonRpcError(res, classified.httpStatus, rpcId, classified.rpcCode, classified.message);
      } else if (taskRecord && !finished) {
        if (!isTerminalState(taskRecord.state)) {
          this.#finalizeTaskState(taskRecord, 'failed', classified.message, true);
        }
        emitChunkedTextStatus(taskRecord, 'failed', classified.message, true);
        endStream(true);
      }
    } finally {
      releasePendingSlot();
      clearTimeout(timeoutTimer);
      res.off('close', onClientClose);
      unsub();
    }
  }

  #applyEventToTaskRecord(
    record: InboundA2aTaskRecord,
    ev: EventEnvelope,
    onDone: () => void,
  ): void {
    const payload = asRecord(ev.payload);
    switch (ev.type) {
      case 'turn.delta': {
        const text = typeof payload['text'] === 'string' ? payload['text'] : '';
        if (text) {
          this.#appendBoundedTaskText(record, text);
          record.updatedAt = new Date().toISOString();
        }
        break;
      }
      case 'turn.diff': {
        const path = typeof payload['path'] === 'string' ? payload['path'] : 'patch.diff';
        const diff = typeof payload['diff'] === 'string' ? payload['diff'] : '';
        if (diff) {
          this.#appendBoundedArtifact(record, path, diff);
          record.updatedAt = new Date().toISOString();
        }
        break;
      }
      case 'approval.requested': {
        const approval = payload['approval'] as ApprovalRequest | undefined;
        // Strictly ONLY `elicitation` transitions to `input-required`; `tool_permission` stays `working`!
        if (approval && approval.kind === 'elicitation') {
          record.state = 'input-required';
          record.pendingElicitationId = approval.approvalId;
          record.statusText = this.#scrubText(
            approval.toolSummary ||
              approval.argumentsPreview ||
              'Additional input required to continue.',
          );
          record.updatedAt = new Date().toISOString();
          this.#armElicitationIdleTimer(record);
          onDone();
        }
        break;
      }
      case 'turn.completed': {
        const snap = asRecord(payload['snapshot']);
        const snapText = typeof snap['text'] === 'string' ? snap['text'] : '';
        this.#finalizeTaskState(record, 'completed', snapText || record.accumulatedText, false);
        onDone();
        break;
      }
      case 'turn.failed': {
        const errMsg = this.#scrubText(
          typeof payload['error'] === 'string' ? payload['error'] : 'Remote task failed.',
        );
        this.#finalizeTaskState(record, 'failed', errMsg, false);
        onDone();
        break;
      }
      case 'turn.cancelled': {
        const reason = this.#scrubText(
          typeof payload['reason'] === 'string' ? payload['reason'] : 'Task canceled.',
        );
        this.#finalizeTaskState(record, 'canceled', reason, false);
        onDone();
        break;
      }
      case 'session.disposed': {
        if (!isTerminalState(record.state)) {
          this.#finalizeTaskState(record, 'canceled', 'Host session disposed.', false);
        }
        onDone();
        break;
      }
      case 'session.state': {
        if (payload['lifecycle'] === 'failed' && !isTerminalState(record.state)) {
          this.#finalizeTaskState(record, 'failed', 'Host driver worker exited unexpectedly.', false);
          onDone();
        }
        break;
      }
      default:
        break;
    }
  }
}
