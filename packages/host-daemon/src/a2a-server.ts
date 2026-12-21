import { createHash, timingSafeEqual, X509Certificate } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  A2A_PROTOCOL_VERSION,
  A2A_VERSION_HEADER,
  AGENT_CARD_PATH,
  Extensions,
  formatSSEErrorEvent,
  formatSSEEvent,
  HTTP_EXTENSION_HEADER,
  SSE_HEADERS,
  TaskState,
  type AgentCard,
  type AgentExtension,
  type AgentInterface,
  type CancelTaskRequest,
  type DeleteTaskPushNotificationConfigRequest,
  type GetExtendedAgentCardRequest,
  type GetTaskPushNotificationConfigRequest,
  type GetTaskRequest,
  type ListTaskPushNotificationConfigsRequest,
  type ListTaskPushNotificationConfigsResponse,
  type ListTasksRequest,
  type ListTasksResponse,
  type Message,
  type SecurityRequirement,
  type SecurityScheme,
  type SendMessageRequest,
  type StreamResponse,
  type SubscribeToTaskRequest,
  type Task,
  type TaskPushNotificationConfig,
} from '@a2a-js/sdk';
import {
  A2A_ERROR_CODE,
  ExtensionSupportRequiredError,
  PushNotificationNotSupportedError,
  RequestMalformedError,
  TaskNotFoundError,
  toJsonRpcError,
  toRestErrorBody,
  UnsupportedOperationError,
  VersionNotSupportedError,
} from '@a2a-js/sdk/errors';
import { GRPC_STATUS_CODE, GrpcUnsupportedOperationError } from '@a2a-js/sdk/errors/grpc';
import {
  DefaultExecutionEventBusManager,
  DefaultRequestHandler,
  JsonRpcTransportHandler,
  ServerCallContext,
  UnauthenticatedUser,
  type A2ARequestHandler,
  type OwnerResolver,
  type PushNotificationSender,
  type ServerCallContextBuilder,
  type User,
} from '@a2a-js/sdk/server';
import { DatabaseTaskStore } from '@a2a-js/sdk/server/database';
import {
  restHandler,
  type UserBuilder as ExpressUserBuilder,
} from '@a2a-js/sdk/server/express';
import {
  A2AService,
  grpcService,
  type UserBuilder as GrpcUserBuilder,
} from '@a2a-js/sdk/server/grpc';
import * as grpc from '@grpc/grpc-js';
import express, {
  type Express,
  type Request as ExpressRequest,
  type Response as ExpressResponse,
} from 'express';
import {
  AG_A2A_ALL_EXTENSIONS,
  AG_A2A_EXT,
  AG_A2A_METHOD_PARAM_SCHEMAS,
  CapabilityLeaseSchema,
  DEFAULT_A2A_GRPC_PORT,
  DEFAULT_POP_CLOCK_SKEW_MS,
  DEFAULT_POP_NONCE_TTL_MS,
  EMPTY_BODY_SHA256_HEX,
  extractPopHeaders,
  formatHostForUrl,
  getA2aMethodExtension,
  HostTelemetryMetadataSchema,
  InboundA2aConfigSchema,
  isA2aCoreMethod,
  isAgA2aExtensionMethod,
  PopNonceReplayCache,
  signFleetAgentCard,
  signFleetAgentCardJson,
  SlidingWindowRateLimiter,
  timingSafeEqualStrings,
  verifyPopSignature,
  type A2aProtocolBinding,
  type AgA2aExtensionUri,
  type CapabilityLease,
  type EventEnvelope,
  type HostCardInboundA2aSummary,
  type HostTelemetryMetadata,
  type HttpsTlsMode,
  type InboundA2aConfig,
  type RemoteSessionState,
  type TrustedPeerPolicy,
} from '@ag-remote/protocol';
import {
  A2aExecutor,
  buildDaemonRpcContext,
  mapSessionLifecycleToTaskState,
  readSessionIdFromTask,
  type A2aAuthenticatedCaller,
} from './a2a-executor.js';
import type { HostDaemon } from './daemon.js';
import {
  createA2aSqliteDatabase,
  type A2aSqliteDatabaseHandle,
} from './node-sqlite-dialect.js';
import {
  isTailnetIp,
  normalizeOverlayRemoteIp,
  OverlayWhoisVerifier,
  type OverlayWhoisVerifyFn,
} from './overlay-whois.js';
import { isHttpForbiddenAdminError } from './policy-engine.js';

export const MAX_INBOUND_A2A_BODY_BYTES = 256 * 1024; // 256 KiB for bearer_token callers
export const MAX_FLEET_A2A_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB for fleet_pop_mtls callers
export const MAX_INBOUND_A2A_SSE_EVENT_BYTES = 512 * 1024;
export const MAX_ACTIVE_SSE_STREAMS = 64;
export const DEFAULT_ORPHAN_TASK_REASON =
  'Task failed: HostDaemon restarted before execution completed.';
const MAX_CACHED_SIGNED_CARDS = 64;
const DEFAULT_MAX_STORED_TASKS = 5_000;
const DEFAULT_TASK_RETENTION_DAYS = 30;
const DEFAULT_PRUNE_INTERVAL_MS = 60 * 60 * 1000; // 1 hour
const DEFAULT_SSE_KEEPALIVE_MS = 15_000;
const MAX_ACTOR_RATE_LIMITERS = 1024;

export type { A2aAuthenticatedCaller };

export interface A2aFleetPeerAuth {
  readonly peerHostId: string;
  readonly knownPeer: TrustedPeerPolicy;
  readonly lease?: CapabilityLease | undefined;
}

export type JSONRPCResponse = {
  jsonrpc: string;
  id: string | number | null;
  result?: unknown;
  error?: unknown;
};

export interface A2aServerOptions {
  readonly daemon: HostDaemon;
  readonly config?: Partial<InboundA2aConfig> | InboundA2aConfig | undefined;
  readonly taskDbPath?: string | undefined;
  readonly restEnabled?: boolean | undefined;
  readonly grpcEnabled?: boolean | undefined;
  readonly grpcPort?: number | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly defaultOrigin?: string | undefined;
  readonly grpcAdvertiseHost?: string | undefined;
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly turnTimeoutMs?: number | undefined;
  readonly keepaliveIntervalMs?: number | undefined;
  readonly pruneIntervalMs?: number | undefined;
}

export interface BuildFleetAgentCardOptions {
  readonly hostId: string;
  readonly displayName: string;
  readonly daemonVersion: string;
  readonly origin: string;
  readonly config: InboundA2aConfig;
  readonly restEnabled?: boolean | undefined;
  readonly grpcOrigin?: string | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly extendedAgentCard?: boolean | undefined;
  readonly telemetry?: HostTelemetryMetadata | undefined;
}

export interface StartA2aGrpcOptions {
  readonly host: string;
  readonly port?: number | undefined;
  readonly cert: string | Buffer;
  readonly key: string | Buffer;
  readonly ca?: string | Buffer | readonly (string | Buffer)[] | undefined;
  readonly tlsMode: HttpsTlsMode;
  readonly requirePopOnMtls?: boolean | undefined;
  readonly requireLeaseHeader?: boolean | undefined;
  readonly popClockSkewMs?: number | undefined;
  readonly popReplayCache?: PopNonceReplayCache | undefined;
  readonly allowedClientCertFingerprints?: readonly string[] | undefined;
  readonly advertiseHost?: string | undefined;
  readonly overlayWhoisVerifier?: OverlayWhoisVerifyFn | OverlayWhoisVerifier | undefined;
  readonly requireOverlayWhoisOnTailnet?: boolean | undefined;
}

export interface A2aHttpHandleOptions {
  readonly pendingEnrollCandidate?: boolean | undefined;
  readonly rawBody?: string | undefined;
  readonly parsedBody?: unknown;
  readonly fallbackOrigin?: string | undefined;
  readonly requireFleetOnly?: boolean | undefined;
}

interface HttpRequestEnvelope {
  readonly caller: A2aAuthenticatedCaller | null;
  readonly pendingEnrollCandidate: boolean;
  readonly rawBody?: string | undefined;
  readonly parsedBody?: unknown;
  readonly hasParsedBody: boolean;
  readonly fallbackOrigin: string;
  readonly abortController: AbortController;
}

interface ActiveStreamHandle {
  readonly kind: 'sse' | 'events';
  readonly ownerActor: string;
  readonly close: (reason: string) => void;
}

/**
 * Wraps `grpc.ServerCredentials.createSsl(..., true)` with `rejectUnauthorized: false`
 * so `tlsMode === 'mtls'` + `bearer_token` mode still requests client certificates at
 * the TLS handshake (matching `HostHttpsServer`'s `requestCert: true, rejectUnauthorized: false`).
 * `grpc-js`'s `call.getAuthContext()` ONLY returns `sslPeerCertificate` when the underlying
 * TLS socket is `authorized === true`, so `grpcUserBuilder` enforces CA-verified client
 * certificates strictly on the `fleet_pop_mtls` path while permitting uncertified Bearer calls.
 */
class OptionalMtlsServerCredentials extends grpc.ServerCredentials {
  readonly #inner: grpc.ServerCredentials;

  constructor(inner: grpc.ServerCredentials) {
    super(
      { ...(inner._getConstructorOptions() ?? {}), requestCert: true, rejectUnauthorized: false },
      inner._getSecureContextOptions() ?? undefined,
    );
    this.#inner = inner;
  }

  override _equals(other: grpc.ServerCredentials): boolean {
    return other instanceof OptionalMtlsServerCredentials && this.#inner._equals(other.#inner);
  }
}

const DISABLED_PUSH_NOTIFICATION_SENDER: PushNotificationSender = {
  async send(): Promise<void> {
    throw new PushNotificationNotSupportedError(
      'Push notifications are disabled on AntiGravity Remote HostDaemon.',
    );
  },
};

function parseGrpcPeerAddress(peer: string): { readonly remoteIp: string; readonly remotePort: number } {
  const trimmed = (peer ?? '').trim();
  if (!trimmed || trimmed === 'unknown') {
    return { remoteIp: '', remotePort: 0 };
  }
  const stripped = trimmed.startsWith('ipv4:')
    ? trimmed.slice(5)
    : trimmed.startsWith('ipv6:')
      ? trimmed.slice(5)
      : trimmed;
  let decoded = stripped;
  if (stripped.includes('%')) {
    try {
      decoded = decodeURIComponent(stripped);
    } catch {
      // Preserve unescaped '%' (e.g. IPv6 zone IDs such as fe80::1%eth0)
      decoded = stripped;
    }
  }
  const lastColon = decoded.lastIndexOf(':');
  if (lastColon <= 0) {
    return { remoteIp: decoded.replace(/^\[|\]$/g, ''), remotePort: 0 };
  }
  const port = Number.parseInt(decoded.slice(lastColon + 1), 10);
  const host = decoded.slice(0, lastColon).replace(/^\[|\]$/g, '');
  return { remoteIp: host, remotePort: Number.isInteger(port) && port >= 0 ? port : 0 };
}

class AuthenticatedA2aUser implements User {
  readonly #userName: string;

  constructor(caller: A2aAuthenticatedCaller) {
    this.#userName = `${caller.authKind}:${caller.actor}`;
  }

  get isAuthenticated(): boolean {
    return true;
  }

  get userName(): string {
    return this.#userName;
  }
}

const EXTENSION_DESCRIPTIONS: Readonly<Record<AgA2aExtensionUri, string>> = {
  [AG_A2A_EXT.HOST_TELEMETRY]:
    'Host resources, workspaces, drivers, transports, policies, and live load telemetry.',
  [AG_A2A_EXT.WORKSPACE_ISOLATION]:
    'Workspace, cwd, Git worktree isolation, driver selection, and lease parameters.',
  [AG_A2A_EXT.SESSION_CONTROL]:
    'Session queueing/steering, idempotency requestId, event cursors, and lifecycle methods.',
  [AG_A2A_EXT.APPROVALS]:
    'Host-local tool_permission vs caller-facing elicitation substate markers and resolution.',
  [AG_A2A_EXT.ARTIFACTS]:
    'Patch export, byte-ranged artifact fetch, and context staging methods.',
  [AG_A2A_EXT.FLEET_ADMIN]:
    'Peer enrollment, Turbo SAS step-up, policy/config administration, diagnostics, and updates.',
  [AG_A2A_EXT.SWARM]:
    'Swarm context propagation, registry listing/announcement, event streams, and audit tail.',
  [AG_A2A_EXT.DELEGATION]: 'Signed multi-hop delegation chain propagation (agdt1.).',
};

function sha256Digest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function sha256ShortHex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 12);
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function isAsyncGenerator<T>(value: unknown): value is AsyncGenerator<T, void, undefined> {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as AsyncGenerator<T>)[Symbol.asyncIterator] === 'function' &&
    typeof (value as AsyncGenerator<T>).next === 'function'
  );
}

function toBuffer(val: string | Buffer): Buffer {
  return Buffer.isBuffer(val) ? val : Buffer.from(val, 'utf8');
}

function getHeaderString(
  headers: IncomingMessage['headers'],
  name: string,
): string | undefined {
  const raw = headers[name.toLowerCase()];
  if (typeof raw === 'string') return raw;
  if (Array.isArray(raw)) return raw.join(',');
  return undefined;
}

function extractHttpStatusFromRpcError(error: unknown): number {
  if (!isPlainRecord(error)) return 200;
  const code = error['code'];
  if (code === 403) return 403;
  const data = error['data'];
  if (isPlainRecord(data) && typeof data['statusCode'] === 'number') {
    return data['statusCode'];
  }
  if (Array.isArray(data)) {
    for (const item of data) {
      if (isPlainRecord(item)) {
        if (typeof item['statusCode'] === 'number') return item['statusCode'];
        const meta = item['metadata'];
        if (isPlainRecord(meta) && meta['statusCode'] === '403') return 403;
      }
    }
  }
  return 200;
}

function mapRpcErrorToRestStatus(error: unknown): number {
  const explicit = extractHttpStatusFromRpcError(error);
  if (explicit !== 200) return explicit;
  if (!isPlainRecord(error)) return 500;
  const code = error['code'];
  switch (code) {
    case A2A_ERROR_CODE.PARSE_ERROR:
    case A2A_ERROR_CODE.INVALID_REQUEST:
    case A2A_ERROR_CODE.INVALID_PARAMS:
    case A2A_ERROR_CODE.EXTENSION_SUPPORT_REQUIRED:
    case A2A_ERROR_CODE.VERSION_NOT_SUPPORTED:
    case A2A_ERROR_CODE.UNSUPPORTED_OPERATION:
    case A2A_ERROR_CODE.PUSH_NOTIFICATION_NOT_SUPPORTED:
      return 400;
    case A2A_ERROR_CODE.TASK_NOT_FOUND:
    case A2A_ERROR_CODE.METHOD_NOT_FOUND:
      return 404;
    default:
      return 500;
  }
}

function readBoundedBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        rejectPromise(new Error(`Request body exceeds ${maxBytes} byte limit.`));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolvePromise(Buffer.concat(chunks).toString('utf8')));
    req.on('error', rejectPromise);
  });
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(payload, 'utf8')),
    'cache-control': 'no-store',
  });
  res.end(payload);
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

function buildSupportedInterfaces(
  origin: string,
  restEnabled: boolean,
  grpcOrigin: string | undefined,
): AgentInterface[] {
  const cleanOrigin = origin.replace(/\/+$/, '');
  const ifaces: AgentInterface[] = [
    {
      url: `${cleanOrigin}/a2a`,
      protocolBinding: 'JSONRPC',
      tenant: '',
      protocolVersion: A2A_PROTOCOL_VERSION,
    },
  ];
  if (restEnabled) {
    ifaces.push({
      url: `${cleanOrigin}/v1`,
      protocolBinding: 'HTTP+JSON',
      tenant: '',
      protocolVersion: A2A_PROTOCOL_VERSION,
    });
  }
  if (grpcOrigin && grpcOrigin.trim().length > 0) {
    ifaces.push({
      url: grpcOrigin.replace(/\/+$/, ''),
      protocolBinding: 'GRPC',
      tenant: '',
      protocolVersion: A2A_PROTOCOL_VERSION,
    });
  }
  return ifaces;
}

/**
 * Builds a strict A2A v1.0 `AgentCard` (TS-shaped; convert via `serializeAgentCardJson` or
 * `signFleetAgentCardJson` before returning raw HTTP JSON!).
 */
export function buildFleetAgentCard(opts: BuildFleetAgentCardOptions): AgentCard {
  const restEnabled = opts.restEnabled !== false;
  const supportedInterfaces = buildSupportedInterfaces(opts.origin, restEnabled, opts.grpcOrigin);

  const isPopOnlyTls = opts.tlsMode === 'pinned-pop' || opts.tlsMode === 'system-ca-pop';
  const securitySchemes: Record<string, SecurityScheme> = {
    fleetPopMtls: isPopOnlyTls
      ? {
          scheme: {
            $case: 'apiKeySecurityScheme',
            value: {
              description:
                'Fleet Ed25519 request proof-of-possession signature (ag-pop-v1; no TLS client certificate).',
              location: 'header',
              name: 'X-AG-Signature',
            },
          },
        }
      : {
          scheme: {
            $case: 'mtlsSecurityScheme',
            value: {
              description:
                'Fleet mutual TLS and Ed25519 request proof-of-possession (ag-pop-v1).',
            },
          },
        },
  };
  if (opts.config.enabled && opts.config.authModes.includes('bearer_token')) {
    securitySchemes['bearerAuth'] = {
      scheme: {
        $case: 'httpAuthSecurityScheme',
        value: {
          description: 'Host-local Bearer token (hard-clamped to <= sandbox_auto).',
          scheme: 'bearer',
          bearerFormat: 'opaque',
        },
      },
    };
  }
  const securityRequirements: SecurityRequirement[] = Object.keys(securitySchemes).map((name) => ({
    schemes: { [name]: { list: [] } },
  }));

  const validatedTelemetry = opts.telemetry
    ? HostTelemetryMetadataSchema.parse(opts.telemetry)
    : undefined;

  const extensions: AgentExtension[] = AG_A2A_ALL_EXTENSIONS.map((uri) => ({
    uri,
    description: EXTENSION_DESCRIPTIONS[uri],
    required: false,
    params: uri === AG_A2A_EXT.HOST_TELEMETRY ? validatedTelemetry : undefined,
  }));

  return {
    name: `${opts.displayName} (AntiGravity Remote)`,
    description: `AntiGravity Remote HostDaemon A2A v1.0 endpoint (${opts.displayName})`,
    supportedInterfaces,
    provider: {
      organization: 'Radux Technologies',
      url: 'https://radux.uk',
    },
    version: opts.daemonVersion,
    capabilities: {
      streaming: true,
      pushNotifications: false,
      extendedAgentCard: opts.extendedAgentCard ?? opts.telemetry !== undefined,
      extensions,
    },
    securitySchemes,
    securityRequirements,
    defaultInputModes: ['text/plain', 'text/markdown', 'application/json', 'application/octet-stream'],
    defaultOutputModes: [
      'text/plain',
      'text/markdown',
      'text/x-diff',
      'application/json',
      'application/octet-stream',
    ],
    skills: opts.config.skills.map((s) => ({
      id: s.id,
      name: s.name,
      description: s.description,
      tags: s.tags ? [...s.tags] : [],
      examples: [],
      inputModes: ['text/plain', 'text/markdown', 'application/json', 'application/octet-stream'],
      outputModes: [
        'text/plain',
        'text/markdown',
        'text/x-diff',
        'application/json',
        'application/octet-stream',
      ],
      securityRequirements: [],
    })),
    signatures: [],
  };
}

/**
 * Projects `HostDaemon.getHostCard()` onto the strict `HostTelemetryMetadataSchema` shape.
 */
export function buildHostTelemetryMetadata(daemon: HostDaemon): HostTelemetryMetadata {
  const card = daemon.getHostCard();
  const policies: HostTelemetryMetadata['policies'] = {
    maxAllowedMode: card.maxAllowedMode,
    ...(card.unrestrictedTurbo !== undefined ? { unrestrictedTurbo: card.unrestrictedTurbo } : {}),
    ...(card.allowArbitraryCwd !== undefined ? { allowArbitraryCwd: card.allowArbitraryCwd } : {}),
    ...(card.defaultMode !== undefined ? { defaultMode: card.defaultMode } : {}),
    ...(card.enrollmentEnabled !== undefined ? { enrollmentEnabled: card.enrollmentEnabled } : {}),
    ...(card.ownerEmail !== undefined ? { ownerEmail: card.ownerEmail } : {}),
    ...(card.turboRequiresStepUp !== undefined
      ? { turboRequiresStepUp: card.turboRequiresStepUp }
      : {}),
    ...(card.inboundA2a !== undefined ? { inboundA2a: card.inboundA2a } : {}),
    ...(card.remoteAdminStatus !== undefined ? { remoteAdminStatus: card.remoteAdminStatus } : {}),
    ...(card.agentControlPolicy !== undefined
      ? { agentControlPolicy: card.agentControlPolicy }
      : {}),
    ...(card.updateChannel !== undefined ? { updateChannel: card.updateChannel } : {}),
    ...(card.autoUpdateEnabled !== undefined ? { autoUpdateEnabled: card.autoUpdateEnabled } : {}),
  };
  const load: HostTelemetryMetadata['load'] = {
    activeSessions: card.activeSessions,
    pendingCreations: card.pendingCreations,
    ...(card.cpuPercent !== undefined ? { cpuPercent: card.cpuPercent } : {}),
    ...(card.diskTotalBytes !== undefined ? { diskTotalBytes: card.diskTotalBytes } : {}),
    ...(card.diskFreeBytes !== undefined ? { diskFreeBytes: card.diskFreeBytes } : {}),
    ...(card.daemonUptimeSec !== undefined ? { daemonUptimeSec: card.daemonUptimeSec } : {}),
    ...(card.daemonPid !== undefined ? { daemonPid: card.daemonPid } : {}),
    ...(card.serviceStatus !== undefined ? { serviceStatus: card.serviceStatus } : {}),
  };

  return HostTelemetryMetadataSchema.parse({
    hostId: card.hostId,
    displayName: card.displayName,
    publicKeyPem: card.publicKeyPem,
    ...(card.encryptionPublicKeyPem !== undefined
      ? { encryptionPublicKeyPem: card.encryptionPublicKeyPem }
      : {}),
    daemonVersion: card.daemonVersion,
    resources: card.resources,
    workspaces: [...card.workspaces],
    drivers: [...card.drivers],
    transports: [...card.transports],
    policies,
    load,
    ...(card.transportDiagnostics !== undefined
      ? { transportDiagnostics: [...card.transportDiagnostics] }
      : {}),
    issuedAt: card.issuedAt,
  });
}

function synthesizeTaskFromSession(session: RemoteSessionState): Task {
  return {
    id: session.sessionId,
    contextId: session.sessionId,
    status: {
      state: mapSessionLifecycleToTaskState(session.lifecycle),
      message: undefined,
      timestamp: session.updatedAt,
    },
    artifacts: [],
    history: [],
    metadata: {
      [AG_A2A_EXT.SESSION_CONTROL]: session,
    },
  };
}

/**
 * Spec-compliant A2A v1.0 server (JSON-RPC 2.0, HTTP+JSON/REST, and pure `lf.a2a.v1.A2AService`
 * gRPC) backed by Kysely + Node 26 `node:sqlite` (`DatabaseTaskStore`) and an outer dispatcher
 * for `ag.*` Method Extensions. Push notifications are unconditionally disabled.
 *
 * Strict A2A v1.0 only — zero v0.3 compatibility layer.
 */
export class A2aServer {
  readonly #daemon: HostDaemon;
  readonly #config: InboundA2aConfig;
  readonly #env: NodeJS.ProcessEnv;
  readonly #restEnabled: boolean;
  readonly #grpcEnabled: boolean;
  readonly #configuredGrpcPort: number;
  readonly #tlsMode: HttpsTlsMode | undefined;
  readonly #keepaliveIntervalMs: number;
  readonly #maxStoredTasks: number;
  readonly #taskRetentionDays: number;
  readonly #sqlite: A2aSqliteDatabaseHandle;
  readonly #taskStore: DatabaseTaskStore<unknown>;
  readonly #eventBusManager: DefaultExecutionEventBusManager;
  readonly #executor: A2aExecutor;
  readonly #baseAgentCard: AgentCard;
  readonly #defaultHandler: DefaultRequestHandler;
  readonly #requestHandler: A2ARequestHandler;
  readonly #jsonRpcHandler: JsonRpcTransportHandler;
  readonly #app: Express;
  readonly #httpEnvelopes = new WeakMap<IncomingMessage, HttpRequestEnvelope>();
  readonly #userCallers = new WeakMap<User, A2aAuthenticatedCaller>();
  readonly #userPendingEnroll = new WeakSet<User>();
  readonly #actorLimiters = new Map<string, SlidingWindowRateLimiter>();
  readonly #activeStreams = new Set<ActiveStreamHandle>();

  #defaultOrigin: string;
  #grpcAdvertiseHost: string | undefined;
  #grpcServer: grpc.Server | null = null;
  #boundGrpcPort: number | null = null;
  #cachedSignedMinimalCard: { readonly key: string; readonly card: AgentCard } | null = null;
  readonly #cachedSignedMinimalCardJson = new Map<
    string,
    { readonly key: string; readonly json: Record<string, unknown> }
  >();
  #pruneTimer: ReturnType<typeof setInterval> | null = null;
  #closed = false;

  constructor(opts: A2aServerOptions) {
    this.#daemon = opts.daemon;
    this.#config = InboundA2aConfigSchema.parse(opts.config ?? {});
    this.#env = opts.env ?? process.env;
    this.#restEnabled = opts.restEnabled ?? this.#config.restEnabled ?? true;
    this.#grpcEnabled = opts.grpcEnabled ?? this.#config.grpcEnabled ?? false;
    this.#configuredGrpcPort = opts.grpcPort ?? this.#config.grpcPort ?? DEFAULT_A2A_GRPC_PORT;
    this.#tlsMode = opts.tlsMode;
    this.#defaultOrigin = (opts.defaultOrigin ?? 'https://localhost').replace(/\/+$/, '');
    this.#grpcAdvertiseHost = opts.grpcAdvertiseHost;
    this.#keepaliveIntervalMs = opts.keepaliveIntervalMs ?? DEFAULT_SSE_KEEPALIVE_MS;
    this.#maxStoredTasks = this.#config.maxStoredTasks ?? DEFAULT_MAX_STORED_TASKS;
    this.#taskRetentionDays = this.#config.taskRetentionDays ?? DEFAULT_TASK_RETENTION_DAYS;

    const dbPath = opts.taskDbPath ?? this.#config.taskDbPath ?? ':memory:';
    this.#sqlite = createA2aSqliteDatabase(dbPath);

    const ownerResolver: OwnerResolver = (ctx) => ctx.user?.userName || 'unknown';
    this.#taskStore = new DatabaseTaskStore(this.#sqlite.db, { ownerResolver });
    this.#eventBusManager = new DefaultExecutionEventBusManager(ownerResolver);
    this.#executor = new A2aExecutor({
      daemon: this.#daemon,
      config: this.#config,
      env: this.#env,
      ...(opts.turnTimeoutMs !== undefined ? { turnTimeoutMs: opts.turnTimeoutMs } : {}),
    });

    // Keep extendedAgentCard: true on the internal base card solely so DefaultRequestHandler
    // permits GetExtendedAgentCard for fleet_pop_mtls callers; all public/minimal cards
    // served via GET /.well-known/agent-card.json and getAgentCard() set extendedAgentCard: false.
    this.#baseAgentCard = buildFleetAgentCard({
      hostId: this.#daemon.identity.hostId,
      displayName: this.#daemon.identity.displayName,
      daemonVersion: this.#daemon.daemonVersion,
      origin: this.#defaultOrigin,
      config: this.#config,
      restEnabled: this.#restEnabled,
      grpcOrigin: this.#resolveGrpcOrigin(this.#defaultOrigin),
      tlsMode: this.#tlsMode,
      extendedAgentCard: true,
    });

    const signCard = async (card: AgentCard): Promise<AgentCard> => {
      return signFleetAgentCard(
        card,
        this.#daemon.identity.privateKeyPem,
        this.#daemon.identity.hostId,
      );
    };

    const extendedAgentCardProvider = async (context: ServerCallContext): Promise<AgentCard> => {
      const caller = context.state.get('agCaller') as A2aAuthenticatedCaller | undefined;
      if (!caller || caller.authKind !== 'fleet_pop_mtls') {
        throw new UnsupportedOperationError(
          'Extended AgentCard is restricted to fleet_pop_mtls callers.',
        );
      }
      const reqHeaders = context.state.get('headers') as
        | Record<string, string | string[] | undefined>
        | undefined;
      const rawHost = reqHeaders?.['host'];
      const hostHeader = Array.isArray(rawHost) ? rawHost[0] : rawHost;
      const fallback = (context.state.get('agFallbackOrigin') as string | undefined) ?? this.#defaultOrigin;
      const origin = deriveSafeRequestOrigin(hostHeader, fallback);
      return this.buildExtendedAgentCard(origin, this.#resolveGrpcOrigin(origin));
    };

    this.#defaultHandler = new DefaultRequestHandler(
      this.#baseAgentCard,
      this.#taskStore,
      this.#executor,
      this.#eventBusManager,
      undefined,
      DISABLED_PUSH_NOTIFICATION_SENDER,
      extendedAgentCardProvider,
      signCard,
    );

    this.#requestHandler = this.#createFleetRequestHandlerWrapper();
    this.#jsonRpcHandler = new JsonRpcTransportHandler(this.#requestHandler);
    this.#app = this.#createExpressApp();

    const pruneMs = opts.pruneIntervalMs ?? DEFAULT_PRUNE_INTERVAL_MS;
    if (pruneMs > 0) {
      this.#pruneTimer = setInterval(() => {
        void this.pruneNow().catch(() => {
          // best-effort background pruning
        });
      }, pruneMs);
      this.#pruneTimer.unref();
    }
  }

  get enabled(): boolean {
    return this.#config.enabled === true;
  }

  get config(): InboundA2aConfig {
    return this.#config;
  }

  get isBearerEnabled(): boolean {
    return this.#config.enabled === true && this.#config.authModes.includes('bearer_token');
  }

  get restEnabled(): boolean {
    return this.#restEnabled;
  }

  get grpcEnabled(): boolean {
    return this.#grpcEnabled;
  }

  get grpcPort(): number | null {
    return this.#boundGrpcPort;
  }

  get executor(): A2aExecutor {
    return this.#executor;
  }

  get requestHandler(): A2ARequestHandler {
    return this.#requestHandler;
  }

  get taskStore(): DatabaseTaskStore<unknown> {
    return this.#taskStore;
  }

  setDefaultOrigin(origin: string): void {
    this.#defaultOrigin = origin.replace(/\/+$/, '');
    this.#refreshBaseInterfaces();
  }

  pruneNow(): Promise<number> {
    return this.#sqlite.pruneTerminalTasks({
      maxStoredTasks: this.#maxStoredTasks,
      retentionDays: this.#taskRetentionDays,
    });
  }

  /**
   * Transitions orphaned SQLite `WORKING` / `INPUT_REQUIRED` task rows that are not backed
   * by an active in-memory execution or live `HostDaemon` session to `FAILED` so interrupted
   * tasks from a prior daemon run do not remain stuck indefinitely.
   */
  reconcileOrphanedTasks(reason = DEFAULT_ORPHAN_TASK_REASON): Promise<number> {
    return this.#sqlite.reconcileOrphanedTasks({
      reason,
      isLiveTask: (row) => {
        if (this.#executor.hasActiveExecution(row.id)) return true;
        let sessionId = this.#executor.resolveSessionIdForTask(row.id);
        if (!sessionId && row.metadata) {
          try {
            const parsed = JSON.parse(row.metadata) as unknown;
            if (isPlainRecord(parsed)) {
              sessionId = readSessionIdFromTask({ metadata: parsed } as Task);
            }
          } catch {
            // ignore malformed metadata JSON
          }
        }
        return this.#daemon.hasLiveSession(sessionId ?? row.id);
      },
    });
  }

  getSanitizedHostCardSummary(): HostCardInboundA2aSummary {
    const bindings: A2aProtocolBinding[] = ['JSONRPC'];
    if (this.#restEnabled) bindings.push('HTTP+JSON');
    if (this.#grpcEnabled) bindings.push('GRPC');
    return {
      enabled: this.#config.enabled === true,
      skillCount: this.#config.skills.length,
      authModes: [...this.#config.authModes],
      bindings,
      ...(this.#grpcEnabled ? { grpcPort: this.#boundGrpcPort ?? this.#configuredGrpcPort } : {}),
    };
  }

  buildMinimalAgentCard(origin: string = this.#defaultOrigin, grpcOrigin?: string): AgentCard {
    return buildFleetAgentCard({
      hostId: this.#daemon.identity.hostId,
      displayName: this.#daemon.identity.displayName,
      daemonVersion: this.#daemon.daemonVersion,
      origin,
      config: this.#config,
      restEnabled: this.#restEnabled,
      grpcOrigin: grpcOrigin ?? this.#resolveGrpcOrigin(origin),
      tlsMode: this.#tlsMode,
      extendedAgentCard: false,
    });
  }

  buildExtendedAgentCard(origin: string = this.#defaultOrigin, grpcOrigin?: string): AgentCard {
    return buildFleetAgentCard({
      hostId: this.#daemon.identity.hostId,
      displayName: this.#daemon.identity.displayName,
      daemonVersion: this.#daemon.daemonVersion,
      origin,
      config: this.#config,
      restEnabled: this.#restEnabled,
      grpcOrigin: grpcOrigin ?? this.#resolveGrpcOrigin(origin),
      tlsMode: this.#tlsMode,
      extendedAgentCard: true,
      telemetry: buildHostTelemetryMetadata(this.#daemon),
    });
  }

  #resolveGrpcOrigin(httpOrigin: string): string | undefined {
    if (!this.#grpcEnabled && this.#boundGrpcPort === null) return undefined;
    const port = this.#boundGrpcPort ?? this.#configuredGrpcPort;
    try {
      const parsed = new URL(httpOrigin);
      const normalized = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (normalized && normalized !== '0.0.0.0' && normalized !== '::') {
        return `${parsed.protocol}//${formatHostForUrl(parsed.hostname)}:${port}`;
      }
    } catch {
      // Fall through to configured advertise host when httpOrigin is absent or invalid.
    }
    if (this.#grpcAdvertiseHost && this.#grpcAdvertiseHost.trim().length > 0) {
      return `https://${formatHostForUrl(this.#grpcAdvertiseHost)}:${port}`;
    }
    return `https://localhost:${port}`;
  }

  #refreshBaseInterfaces(): void {
    const next = buildSupportedInterfaces(
      this.#defaultOrigin,
      this.#restEnabled,
      this.#resolveGrpcOrigin(this.#defaultOrigin),
    );
    this.#baseAgentCard.supportedInterfaces.splice(
      0,
      this.#baseAgentCard.supportedInterfaces.length,
      ...next,
    );
    this.#cachedSignedMinimalCard = null;
    this.#cachedSignedMinimalCardJson.clear();
  }

  #cardCacheKey(origin: string): string {
    return `${origin}|${this.#boundGrpcPort ?? this.#configuredGrpcPort}|${String(this.#grpcEnabled)}|${String(this.#restEnabled)}|${this.#tlsMode ?? 'mtls'}`;
  }

  async #getSignedMinimalCard(origin: string): Promise<AgentCard> {
    const key = this.#cardCacheKey(origin);
    if (origin === this.#defaultOrigin && this.#cachedSignedMinimalCard?.key === key) {
      return this.#cachedSignedMinimalCard.card;
    }
    const card = this.buildMinimalAgentCard(origin, this.#resolveGrpcOrigin(origin));
    const signed = await signFleetAgentCard(
      card,
      this.#daemon.identity.privateKeyPem,
      this.#daemon.identity.hostId,
    );
    if (origin === this.#defaultOrigin) {
      this.#cachedSignedMinimalCard = { key, card: signed };
    }
    return signed;
  }

  async #getSignedMinimalCardJson(origin: string): Promise<Record<string, unknown>> {
    const key = this.#cardCacheKey(origin);
    const cached = this.#cachedSignedMinimalCardJson.get(origin);
    if (cached && cached.key === key) {
      return cached.json;
    }
    const card = this.buildMinimalAgentCard(origin, this.#resolveGrpcOrigin(origin));
    const signedJson = await signFleetAgentCardJson(
      card,
      this.#daemon.identity.privateKeyPem,
      this.#daemon.identity.hostId,
    );
    if (this.#cachedSignedMinimalCardJson.size >= MAX_CACHED_SIGNED_CARDS) {
      const oldest = this.#cachedSignedMinimalCardJson.keys().next().value;
      if (oldest !== undefined) {
        this.#cachedSignedMinimalCardJson.delete(oldest);
      }
    }
    this.#cachedSignedMinimalCardJson.set(origin, { key, json: signedJson });
    return signedJson;
  }

  #countActiveStreams(kind: 'sse' | 'events'): number {
    let count = 0;
    for (const handle of this.#activeStreams) {
      if (handle.kind === kind) count += 1;
    }
    return count;
  }

  // -------------------------------------------------------------------------
  // Authentication & Rate Limiting Helpers
  // -------------------------------------------------------------------------

  authenticateBearerToken(
    rawAuthHeader: string | undefined,
    routeLabel: string,
  ):
    | { readonly ok: true; readonly caller: A2aAuthenticatedCaller }
    | { readonly ok: false; readonly status: number; readonly error: string } {
    if (!this.isBearerEnabled) {
      return {
        ok: false,
        status: 401,
        error: 'Unauthorized: Bearer authentication is not enabled for inbound A2A.',
      };
    }
    const header = (rawAuthHeader ?? '').trim();
    const match = /^Bearer\s+(\S+)$/i.exec(header);
    if (!match) {
      this.#daemon.auditLog.append({
        event: 'a2a.inbound_auth_rejected',
        decision: 'deny',
        details: { route: routeLabel, reason: 'missing_valid_credentials' },
      });
      return {
        ok: false,
        status: 401,
        error: 'Unauthorized: inbound A2A endpoint requires valid authentication.',
      };
    }
    const candidate = match[1]!;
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
            actor: `a2a-bearer:${sha256ShortHex(matchedEnvVar)}`,
          },
        };
      }
    }

    this.#daemon.auditLog.append({
      event: 'a2a.inbound_auth_rejected',
      decision: 'deny',
      details: { route: routeLabel, reason: 'invalid_bearer_token' },
    });
    return {
      ok: false,
      status: 401,
      error: 'Unauthorized: invalid Bearer token for inbound A2A endpoint.',
    };
  }

  authenticateBearer(
    req: IncomingMessage,
    routeLabel = '/a2a',
  ):
    | { readonly ok: true; readonly caller: A2aAuthenticatedCaller }
    | { readonly ok: false; readonly status: number; readonly error: string } {
    const raw = req.headers['authorization'];
    const header = typeof raw === 'string' ? raw : Array.isArray(raw) ? raw[0] : undefined;
    return this.authenticateBearerToken(header, routeLabel);
  }

  checkRateLimit(caller: A2aAuthenticatedCaller): boolean {
    if (caller.authKind === 'fleet_pop_mtls') return true;
    const actor = caller.actor;
    let limiter = this.#actorLimiters.get(actor);
    if (!limiter) {
      if (this.#actorLimiters.size >= MAX_ACTOR_RATE_LIMITERS) {
        const oldest = this.#actorLimiters.keys().next().value;
        if (oldest !== undefined) this.#actorLimiters.delete(oldest);
      }
      limiter = new SlidingWindowRateLimiter(this.#config.rateLimitPerHour, 60 * 60 * 1000);
      this.#actorLimiters.set(actor, limiter);
    }
    const allowed = limiter.allow(actor).allowed;
    if (!allowed) {
      this.#daemon.auditLog.append({
        event: 'a2a.inbound_rate_limited',
        decision: 'deny',
        actor,
        details: { rateLimitPerHour: this.#config.rateLimitPerHour },
      });
    }
    return allowed;
  }

  createCallContext(opts: {
    readonly caller: A2aAuthenticatedCaller;
    readonly requestedVersion?: string | undefined;
    readonly requestedExtensions?: readonly string[] | string | undefined;
    readonly headers?: Record<string, string | string[] | undefined> | undefined;
    readonly tenant?: string | undefined;
    readonly pendingEnrollCandidate?: boolean | undefined;
    readonly abortSignal?: AbortSignal | undefined;
    readonly fallbackOrigin?: string | undefined;
  }): ServerCallContext {
    const user = this.#wrapCallerAsUser(opts.caller, opts.pendingEnrollCandidate === true);
    const parsedExts =
      typeof opts.requestedExtensions === 'string'
        ? Extensions.parseServiceParameter(opts.requestedExtensions)
        : opts.requestedExtensions
          ? [...opts.requestedExtensions]
          : undefined;
    const state = new Map<string, unknown>();
    state.set('agCaller', opts.caller);
    state.set('agPendingEnroll', opts.pendingEnrollCandidate === true);
    if (opts.headers) state.set('headers', opts.headers);
    if (opts.abortSignal) state.set('agAbortSignal', opts.abortSignal);
    if (opts.fallbackOrigin) state.set('agFallbackOrigin', opts.fallbackOrigin);
    return new ServerCallContext({
      user,
      ...(opts.requestedVersion !== undefined ? { requestedVersion: opts.requestedVersion } : {}),
      ...(parsedExts !== undefined ? { requestedExtensions: parsedExts } : {}),
      ...(opts.tenant !== undefined ? { tenant: opts.tenant } : {}),
      state,
    });
  }

  #wrapCallerAsUser(caller: A2aAuthenticatedCaller, pendingEnroll: boolean): User {
    const user = new AuthenticatedA2aUser(caller);
    this.#userCallers.set(user, caller);
    if (pendingEnroll) {
      this.#userPendingEnroll.add(user);
    }
    return user;
  }

  #makeContextBuilder(fallbackOrigin?: string): ServerCallContextBuilder {
    return ({ extensions, user, headers, requestedVersion, tenant }) => {
      const state = new Map<string, unknown>();
      state.set('headers', headers);
      const resolvedFallbackOrigin = fallbackOrigin ?? this.#defaultOrigin;
      if (resolvedFallbackOrigin) {
        state.set('agFallbackOrigin', resolvedFallbackOrigin);
      }
      if (user) {
        const caller = this.#userCallers.get(user);
        if (caller) {
          state.set('agCaller', caller);
        }
        state.set('agPendingEnroll', this.#userPendingEnroll.has(user));
      }
      return new ServerCallContext({
        ...(extensions !== undefined ? { requestedExtensions: extensions } : {}),
        ...(user !== undefined ? { user } : {}),
        ...(tenant !== undefined ? { tenant } : {}),
        ...(requestedVersion !== undefined ? { requestedVersion } : {}),
        state,
      });
    };
  }

  // -------------------------------------------------------------------------
  // Thin Fleet `A2ARequestHandler` Wrapper (sessionId <-> taskId & enrichment)
  // -------------------------------------------------------------------------

  #createFleetRequestHandlerWrapper(): A2ARequestHandler {
    const ensureFleetSeedTask = async (
      params: SendMessageRequest,
      context: ServerCallContext,
      caller: A2aAuthenticatedCaller,
    ): Promise<SendMessageRequest> => {
      const incomingId = params.message?.taskId?.trim();
      if (!incomingId || !params.message) return params;

      const reqMeta = isPlainRecord(params.metadata) ? params.metadata : undefined;
      const wsMeta =
        reqMeta && isPlainRecord(reqMeta[AG_A2A_EXT.WORKSPACE_ISOLATION])
          ? (reqMeta[AG_A2A_EXT.WORKSPACE_ISOLATION] as Record<string, unknown>)
          : undefined;
      const scMeta =
        reqMeta && isPlainRecord(reqMeta[AG_A2A_EXT.SESSION_CONTROL])
          ? (reqMeta[AG_A2A_EXT.SESSION_CONTROL] as Record<string, unknown>)
          : undefined;
      const explicitAction = typeof wsMeta?.['action'] === 'string' ? wsMeta['action'] : undefined;
      const hasScSessionId =
        typeof scMeta?.['sessionId'] === 'string' && scMeta['sessionId'].trim().length > 0;
      const isFleetCreate = explicitAction === 'create_session';
      // Matches A2aExecutor.execute() Path A `isFleetMessage` classification exactly.
      const isFleetMsg =
        caller.authKind === 'fleet_pop_mtls' &&
        !isFleetCreate &&
        ((typeof scMeta?.['requestId'] === 'string' && scMeta['requestId'].trim().length > 0) ||
          (hasScSessionId && (scMeta?.['mode'] === 'queue' || scMeta?.['mode'] === 'steer')));
      const isTerminal = (s: TaskState | undefined): boolean =>
        s === TaskState.TASK_STATE_COMPLETED ||
        s === TaskState.TASK_STATE_FAILED ||
        s === TaskState.TASK_STATE_CANCELED ||
        s === TaskState.TASK_STATE_REJECTED;
      /**
       * Explicit Path A fleet-extension invariant: internal fleet sessions are long-lived
       * and reuse a single taskId across follow-up `session/message` turns even after a prior
       * turn finishes. External/standard Path B A2A tasks remain strictly immutable once
       * terminal (enforced by `@a2a-js/sdk` `DefaultRequestHandler`).
       */
      const reopenIfTerminalFleetTask = async (task: Task): Promise<void> => {
        if (caller.authKind !== 'fleet_pop_mtls' || !isFleetMsg || !isTerminal(task.status?.state)) {
          return;
        }
        await this.#taskStore.save(
          {
            ...task,
            status: {
              message: task.status?.message,
              state: TaskState.TASK_STATE_WORKING,
              timestamp: new Date().toISOString(),
            },
          },
          context,
        );
      };

      const mappedId = this.#executor.resolveTaskIdForSession(incomingId);
      if (mappedId && mappedId !== incomingId) {
        const loaded = await this.#taskStore.load(mappedId, context);
        if (loaded) {
          await reopenIfTerminalFleetTask(loaded);
          const normalizedContextId =
            params.message.contextId === incomingId ? loaded.contextId : params.message.contextId;
          return {
            ...params,
            message: {
              ...params.message,
              taskId: mappedId,
              contextId: normalizedContextId,
            },
          };
        }
      }

      const existing = await this.#taskStore.load(incomingId, context);
      if (existing) {
        await reopenIfTerminalFleetTask(existing);
        return params;
      }

      // Allow fleet SendMessage targeting a legacy/pre-existing HostDaemon sessionId
      if (isFleetMsg) {
        try {
          const session = await this.#daemon.handleRpc(
            'session/get',
            { sessionId: incomingId, includePendingApprovals: true },
            buildDaemonRpcContext(caller),
          );
          const seedTask: Task = {
            id: session.sessionId,
            contextId: params.message.contextId?.trim() || session.sessionId,
            status: {
              state: TaskState.TASK_STATE_WORKING,
              message: undefined,
              timestamp: session.updatedAt,
            },
            artifacts: [],
            history: [],
            metadata: {
              [AG_A2A_EXT.SESSION_CONTROL]: session,
            },
          };
          await this.#taskStore.save(seedTask, context);
          this.#executor.registerTaskSessionMapping(seedTask.id, session.sessionId);
          return params;
        } catch {
          // Let DefaultRequestHandler surface TaskNotFoundError
        }
      }
      return params;
    };

    const assertCoreCallerAuthorized = (context: ServerCallContext): A2aAuthenticatedCaller => {
      const caller = context.state.get('agCaller') as A2aAuthenticatedCaller | undefined;
      if (!caller) {
        throw new UnsupportedOperationError('Authentication required.');
      }
      if (context.state.get('agPendingEnroll') === true) {
        throw new UnsupportedOperationError(
          'Unseen peer may only invoke ag.peer/enroll before completing enrollment.',
        );
      }
      return caller;
    };

    const assertNoInlinePushConfig = (params: SendMessageRequest): void => {
      const cfg = params.configuration as
        | { taskPushNotificationConfig?: unknown; pushNotificationConfig?: unknown }
        | undefined;
      if (
        cfg &&
        (cfg.taskPushNotificationConfig !== undefined || cfg.pushNotificationConfig !== undefined)
      ) {
        throw new PushNotificationNotSupportedError(
          'Push notifications are disabled on AntiGravity Remote HostDaemon.',
        );
      }
    };

    return {
      getAgentCard: () => this.#getSignedMinimalCard(this.#defaultOrigin),

      getAuthenticatedExtendedAgentCard: (
        params: GetExtendedAgentCardRequest,
        context: ServerCallContext,
      ) => {
        assertCoreCallerAuthorized(context);
        return this.#defaultHandler.getAuthenticatedExtendedAgentCard(params, context);
      },

      sendMessage: async (
        params: SendMessageRequest,
        context: ServerCallContext,
      ): Promise<Message | Task> => {
        const caller = assertCoreCallerAuthorized(context);
        assertNoInlinePushConfig(params);
        const normalized =
          caller.authKind === 'fleet_pop_mtls'
            ? await ensureFleetSeedTask(params, context, caller)
            : params;
        return this.#defaultHandler.sendMessage(normalized, context);
      },

      sendMessageStream: async function* (
        this: A2aServer,
        params: SendMessageRequest,
        context: ServerCallContext,
      ): AsyncGenerator<StreamResponse, void, undefined> {
        const caller = assertCoreCallerAuthorized(context);
        assertNoInlinePushConfig(params);
        const normalized =
          caller.authKind === 'fleet_pop_mtls'
            ? await ensureFleetSeedTask(params, context, caller)
            : params;
        yield* this.#defaultHandler.sendMessageStream(normalized, context);
      }.bind(this),

      getTask: async (params: GetTaskRequest, context: ServerCallContext): Promise<Task> => {
        const caller = assertCoreCallerAuthorized(context);
        if (caller.authKind !== 'fleet_pop_mtls') {
          return this.#defaultHandler.getTask(params, context);
        }

        const reqHeaders = context.state.get('headers') as
          | Record<string, string | string[] | undefined>
          | undefined;
        const readHeader = (lowerName: string): string | undefined => {
          if (!reqHeaders) return undefined;
          const direct = reqHeaders[lowerName];
          if (direct !== undefined) {
            return Array.isArray(direct) ? direct[0] : direct;
          }
          for (const [k, v] of Object.entries(reqHeaders)) {
            if (k.toLowerCase() === lowerName) {
              return Array.isArray(v) ? v[0] : v;
            }
          }
          return undefined;
        };
        const rawIncludePending = readHeader('x-ag-include-pending-approvals')?.trim().toLowerCase();
        const includePendingApprovals =
          rawIncludePending === '0' || rawIncludePending === 'false' ? false : true;
        const rawMaxSnap = readHeader('x-ag-max-snapshot-bytes')?.trim();
        let maxSnapshotBytes: number | undefined;
        if (rawMaxSnap !== undefined && /^\d+$/.test(rawMaxSnap)) {
          const parsedMax = Number.parseInt(rawMaxSnap, 10);
          if (Number.isSafeInteger(parsedMax) && parsedMax >= 0) {
            maxSnapshotBytes = parsedMax;
          }
        }
        const sessionGetOpts = {
          includePendingApprovals,
          ...(maxSnapshotBytes !== undefined ? { maxSnapshotBytes } : {}),
        };

        const rpcCtx = buildDaemonRpcContext(caller);
        const mappedId = this.#executor.resolveTaskIdForSession(params.id) ?? params.id;
        try {
          const task = await this.#defaultHandler.getTask({ ...params, id: mappedId }, context);
          const sessionId =
            this.#executor.resolveSessionIdForTask(task.id) ?? readSessionIdFromTask(task);
          if (sessionId) {
            try {
              const session = await this.#daemon.handleRpc(
                'session/get',
                { sessionId, ...sessionGetOpts },
                rpcCtx,
              );
              return {
                ...task,
                metadata: {
                  ...(isPlainRecord(task.metadata) ? task.metadata : {}),
                  [AG_A2A_EXT.SESSION_CONTROL]: session,
                },
              };
            } catch (getErr) {
              const msg = getErr instanceof Error ? getErr.message : String(getErr);
              if (/^FORBIDDEN\b|\bFORBIDDEN:/i.test(msg)) {
                // Fail closed with indistinguishable TaskNotFoundError when sharing policy revoked access
                throw new TaskNotFoundError(`Task not found: ${params.id}`);
              }
              // Preserve stored task if session is no longer in daemon/history
            }
          }
          return task;
        } catch (err) {
          if (!(err instanceof TaskNotFoundError)) throw err;
          try {
            const session = await this.#daemon.handleRpc(
              'session/get',
              { sessionId: params.id, ...sessionGetOpts },
              rpcCtx,
            );
            return synthesizeTaskFromSession(session);
          } catch {
            throw err;
          }
        }
      },

      listTasks: async (
        params: ListTasksRequest,
        context: ServerCallContext,
      ): Promise<ListTasksResponse> => {
        const caller = assertCoreCallerAuthorized(context);
        const response = await this.#defaultHandler.listTasks(params, context);
        if (caller.authKind !== 'fleet_pop_mtls') {
          return response;
        }

        const reqHeaders = context.state.get('headers') as
          | Record<string, string | string[] | undefined>
          | undefined;
        const readFlagHeader = (name: string): boolean => {
          const v = reqHeaders?.[name];
          const s = Array.isArray(v) ? v[0] : v;
          return s === '1' || s === 'true';
        };
        const includeDisposed = readFlagHeader('x-ag-include-disposed');
        const includeHistory = readFlagHeader('x-ag-include-history');

        const rpcCtx = buildDaemonRpcContext(caller);
        let sessions: RemoteSessionState[] = [];
        try {
          const listed = await this.#daemon.handleRpc(
            'session/list',
            { includeDisposed, includeHistory },
            rpcCtx,
          );
          sessions = listed.sessions;
        } catch {
          return response;
        }

        const bySessionId = new Map<string, RemoteSessionState>();
        for (const s of sessions) {
          bySessionId.set(s.sessionId, s);
        }

        const representedSessions = new Set<string>();
        const enrichedTasks: Task[] = [];
        let filteredOutCount = 0;
        for (const task of response.tasks) {
          const sid =
            this.#executor.resolveSessionIdForTask(task.id) ??
            readSessionIdFromTask(task) ??
            (bySessionId.has(task.id) ? task.id : undefined);
          if (!sid) {
            enrichedTasks.push(task);
            continue;
          }
          const session = bySessionId.get(sid);
          if (!session) {
            // Exclude disposed sessions (when includeDisposed=false) or sessions hidden by sharing policy
            filteredOutCount += 1;
            continue;
          }
          representedSessions.add(sid);
          enrichedTasks.push({
            ...task,
            metadata: {
              ...(isPlainRecord(task.metadata) ? task.metadata : {}),
              [AG_A2A_EXT.SESSION_CONTROL]: session,
            },
          });
        }

        let extraCount = 0;
        if (!params.pageToken && !params.contextId) {
          for (const session of sessions) {
            if (representedSessions.has(session.sessionId)) continue;
            const mappedState = mapSessionLifecycleToTaskState(session.lifecycle);
            if (
              params.status !== undefined &&
              params.status !== TaskState.TASK_STATE_UNSPECIFIED &&
              mappedState !== params.status
            ) {
              continue;
            }
            if (
              params.statusTimestampAfter &&
              Date.parse(session.updatedAt) <= Date.parse(params.statusTimestampAfter)
            ) {
              continue;
            }
            enrichedTasks.push(synthesizeTaskFromSession(session));
            extraCount += 1;
          }
        }

        const totalSize =
          !params.pageToken && !response.nextPageToken
            ? enrichedTasks.length
            : Math.max(enrichedTasks.length, response.totalSize - filteredOutCount + extraCount);
        const effectivePageSize =
          typeof params.pageSize === 'number' && params.pageSize > 0
            ? params.pageSize
            : response.pageSize > 0
              ? response.pageSize
              : enrichedTasks.length;
        const pagedTasks =
          effectivePageSize > 0 && enrichedTasks.length > effectivePageSize
            ? enrichedTasks.slice(0, effectivePageSize)
            : enrichedTasks;

        return {
          tasks: pagedTasks,
          nextPageToken: response.nextPageToken,
          pageSize: effectivePageSize,
          totalSize,
        };
      },

      cancelTask: async (params: CancelTaskRequest, context: ServerCallContext): Promise<Task> => {
        const caller = assertCoreCallerAuthorized(context);
        if (caller.authKind !== 'fleet_pop_mtls') {
          return this.#defaultHandler.cancelTask(params, context);
        }

        const rpcCtx = buildDaemonRpcContext(caller);
        const mappedId = this.#executor.resolveTaskIdForSession(params.id) ?? params.id;
        const meta = isPlainRecord(params.metadata) ? params.metadata : undefined;
        const reason =
          typeof meta?.['reason'] === 'string' && meta['reason'].trim()
            ? meta['reason'].trim().slice(0, 256)
            : 'Canceled by A2A caller';

        const busActive = this.#eventBusManager.getByTaskId(mappedId, context) !== undefined;
        let cancelResult: { status: 'cancelling' | 'idle'; sessionId: string } | null = null;
        if (!busActive) {
          cancelResult = await this.#executor.cancelSessionForTask(mappedId, reason, rpcCtx);
        }

        try {
          const canceled = await this.#defaultHandler.cancelTask(
            { ...params, id: mappedId },
            context,
          );
          if (cancelResult) {
            return {
              ...canceled,
              metadata: {
                ...(isPlainRecord(canceled.metadata) ? canceled.metadata : {}),
                [AG_A2A_EXT.SESSION_CONTROL]: cancelResult,
              },
            };
          }
          return canceled;
        } catch (err) {
          if (!(err instanceof TaskNotFoundError)) throw err;
          // Legacy session without a SQLite task row
          try {
            const res = await this.#daemon.handleRpc(
              'session/cancel',
              { sessionId: params.id, reason },
              rpcCtx,
            );
            return {
              id: params.id,
              contextId: params.id,
              status: {
                state: TaskState.TASK_STATE_CANCELED,
                message: undefined,
                timestamp: new Date().toISOString(),
              },
              artifacts: [],
              history: [],
              metadata: {
                [AG_A2A_EXT.SESSION_CONTROL]: res,
              },
            };
          } catch {
            throw err;
          }
        }
      },

      createTaskPushNotificationConfig: async (
        _params: TaskPushNotificationConfig,
        context: ServerCallContext,
      ) => {
        assertCoreCallerAuthorized(context);
        throw new PushNotificationNotSupportedError(
          'Push notifications are disabled on AntiGravity Remote HostDaemon.',
        );
      },

      getTaskPushNotificationConfig: async (
        _params: GetTaskPushNotificationConfigRequest,
        context: ServerCallContext,
      ) => {
        assertCoreCallerAuthorized(context);
        throw new PushNotificationNotSupportedError(
          'Push notifications are disabled on AntiGravity Remote HostDaemon.',
        );
      },

      listTaskPushNotificationConfigs: async (
        _params: ListTaskPushNotificationConfigsRequest,
        context: ServerCallContext,
      ): Promise<ListTaskPushNotificationConfigsResponse> => {
        assertCoreCallerAuthorized(context);
        throw new PushNotificationNotSupportedError(
          'Push notifications are disabled on AntiGravity Remote HostDaemon.',
        );
      },

      deleteTaskPushNotificationConfig: async (
        _params: DeleteTaskPushNotificationConfigRequest,
        context: ServerCallContext,
      ) => {
        assertCoreCallerAuthorized(context);
        throw new PushNotificationNotSupportedError(
          'Push notifications are disabled on AntiGravity Remote HostDaemon.',
        );
      },

      resubscribe: async function* (
        this: A2aServer,
        params: SubscribeToTaskRequest,
        context: ServerCallContext,
      ): AsyncGenerator<StreamResponse, void, undefined> {
        const caller = assertCoreCallerAuthorized(context);
        const mappedId =
          caller.authKind === 'fleet_pop_mtls'
            ? (this.#executor.resolveTaskIdForSession(params.id) ?? params.id)
            : params.id;
        yield* this.#defaultHandler.resubscribe({ ...params, id: mappedId }, context);
      }.bind(this),
    };
  }

  // -------------------------------------------------------------------------
  // Outer JSON-RPC 2.0 Dispatcher (11 core A2A v1.0 + ~28 ag.* extensions)
  // -------------------------------------------------------------------------

  async handleJsonRpc(
    rawBody: string | Record<string, unknown>,
    context: ServerCallContext,
  ): Promise<JSONRPCResponse | AsyncGenerator<JSONRPCResponse, void, undefined>> {
    let parsed: unknown;
    if (typeof rawBody === 'string') {
      try {
        parsed = JSON.parse(rawBody);
      } catch {
        return {
          jsonrpc: '2.0',
          id: null,
          error: { code: A2A_ERROR_CODE.PARSE_ERROR, message: 'Parse error: invalid JSON payload.' },
        };
      }
    } else if (isPlainRecord(rawBody)) {
      parsed = rawBody;
    } else {
      return {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: A2A_ERROR_CODE.INVALID_REQUEST,
          message: 'Invalid JSON-RPC 2.0 request body.',
        },
      };
    }

    if (!isPlainRecord(parsed)) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: A2A_ERROR_CODE.INVALID_REQUEST,
          message: 'Invalid JSON-RPC 2.0 request object.',
        },
      };
    }

    const id: string | number | null =
      typeof parsed['id'] === 'string' || typeof parsed['id'] === 'number' ? parsed['id'] : null;

    // Strict A2A v1.0 version enforcement (no v0.3 fallback!)
    if (context.requestedVersion !== A2A_PROTOCOL_VERSION) {
      return {
        jsonrpc: '2.0',
        id,
        error: toJsonRpcError(
          new VersionNotSupportedError(
            `The requested A2A protocol version '${context.requestedVersion}' is not supported. Expected '${A2A_PROTOCOL_VERSION}'.`,
          ),
        ),
      };
    }

    const jsonrpc = parsed['jsonrpc'];
    const method = parsed['method'];
    if (jsonrpc !== '2.0' || typeof method !== 'string' || method.trim().length === 0) {
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: A2A_ERROR_CODE.INVALID_REQUEST,
          message: 'Invalid JSON-RPC 2.0 request envelope.',
        },
      };
    }

    if (isA2aCoreMethod(method)) {
      const pendingEnroll = context.state.get('agPendingEnroll') === true;
      if (pendingEnroll) {
        return {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32003,
            message: 'UNTRUSTED_PEER: unseen peer may only invoke ag.peer/enroll.',
            data: { statusCode: 403, code: 'UNTRUSTED_PEER' },
          },
        };
      }
      return this.#jsonRpcHandler.handle(parsed, context);
    }

    if (isAgA2aExtensionMethod(method)) {
      return this.#dispatchAgExtension(method, id, parsed['params'], context);
    }

    return {
      jsonrpc: '2.0',
      id,
      error: {
        code: A2A_ERROR_CODE.METHOD_NOT_FOUND,
        message: `Method not found: ${method}`,
      },
    };
  }

  async #dispatchAgExtension(
    method: keyof typeof AG_A2A_METHOD_PARAM_SCHEMAS,
    id: string | number | null,
    rawParams: unknown,
    context: ServerCallContext,
  ): Promise<JSONRPCResponse | AsyncGenerator<JSONRPCResponse, void, undefined>> {
    const desc = getA2aMethodExtension(method)!;
    const caller = context.state.get('agCaller') as A2aAuthenticatedCaller | undefined;
    const pendingEnroll = context.state.get('agPendingEnroll') === true;

    if (!caller || caller.authKind !== 'fleet_pop_mtls') {
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: A2A_ERROR_CODE.UNSUPPORTED_OPERATION,
          message: `Forbidden: "${method}" requires fleet_pop_mtls authentication.`,
          data: { statusCode: 403, reason: 'UNSUPPORTED_OPERATION' },
        },
      };
    }

    if (pendingEnroll) {
      const enrollmentEnabled = this.#daemon.policyEngine.getPolicy().enrollment?.enabled === true;
      if (method !== 'ag.peer/enroll' || !enrollmentEnabled) {
        return {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32003,
            message: `UNTRUSTED_PEER: unseen peer may only invoke ag.peer/enroll.`,
            data: { statusCode: 403, code: 'UNTRUSTED_PEER' },
          },
        };
      }
    }

    const requested = context.requestedExtensions ?? [];
    if (!requested.includes(desc.extensionUri)) {
      return {
        jsonrpc: '2.0',
        id,
        error: toJsonRpcError(
          new ExtensionSupportRequiredError(
            `Method "${method}" requires ${HTTP_EXTENSION_HEADER} header including "${desc.extensionUri}".`,
          ),
        ),
      };
    }

    const paramsCandidate = rawParams === undefined ? {} : rawParams;
    const schema = AG_A2A_METHOD_PARAM_SCHEMAS[method];
    const validated = schema.safeParse(paramsCandidate);
    if (!validated.success) {
      return {
        jsonrpc: '2.0',
        id,
        error: toJsonRpcError(
          new RequestMalformedError(
            `Invalid parameters for "${method}": ${validated.error.message}`,
          ),
        ),
      };
    }

    context.addActivatedExtension(desc.extensionUri);

    if (method === 'ag.events/subscribe') {
      if (this.#countActiveStreams('events') >= MAX_ACTIVE_SSE_STREAMS) {
        return {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32000,
            message: `Too many active event streams (limit ${MAX_ACTIVE_SSE_STREAMS}).`,
            data: { statusCode: 503, code: 'TOO_MANY_STREAMS' },
          },
        };
      }
      const afterEventSeq = (validated.data as { afterEventSeq: number }).afterEventSeq;
      context.state.set('agFlushSseImmediately', true);
      const signal = context.state.get('agAbortSignal') as AbortSignal | undefined;
      let onCloseHook: (() => void) | null = null;
      let reservationClosed = false;
      const onReservationAbort = () => {
        reservationHandle.close('Aborted');
      };
      const reservationHandle: ActiveStreamHandle = {
        kind: 'events',
        ownerActor: caller.actor,
        close: () => {
          if (reservationClosed) return;
          reservationClosed = true;
          this.#activeStreams.delete(reservationHandle);
          signal?.removeEventListener('abort', onReservationAbort);
          onCloseHook?.();
        },
      };
      if (!this.#closed && !signal?.aborted) {
        this.#activeStreams.add(reservationHandle);
        signal?.addEventListener('abort', onReservationAbort, { once: true });
      } else {
        reservationClosed = true;
      }
      return this.#createEventsSubscribeStream(id, afterEventSeq, caller, {
        isClosed: () => reservationClosed,
        setOnClose: (fn) => {
          onCloseHook = fn;
        },
        close: () => reservationHandle.close('Stream closed'),
      });
    }

    try {
      const result = await this.#daemon.handleRpc(
        desc.legacyRpcMethod,
        validated.data as Record<string, unknown>,
        buildDaemonRpcContext(caller),
      );
      return { jsonrpc: '2.0', id, result };
    } catch (err) {
      if (isHttpForbiddenAdminError(err)) {
        return {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32003,
            message: err.message,
            data: { code: err.code, statusCode: 403 },
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32000,
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }
  }

  async *#createEventsSubscribeStream(
    id: string | number | null,
    rawAfterSeq: number,
    caller: A2aAuthenticatedCaller,
    reservation: {
      readonly isClosed: () => boolean;
      readonly setOnClose: (fn: () => void) => void;
      readonly close: () => void;
    },
  ): AsyncGenerator<JSONRPCResponse, void, undefined> {
    const afterEventSeq =
      Number.isFinite(rawAfterSeq) && rawAfterSeq > 0 ? Math.floor(rawAfterSeq) : 0;
    const peerHostId = caller.peerHostId;

    const queue: JSONRPCResponse[] = [];
    let closed = false;
    let notify: (() => void) | null = null;
    let unsub: (() => void) | null = null;

    const wake = () => {
      const fn = notify;
      notify = null;
      fn?.();
    };

    const closeStream = () => {
      if (closed) return;
      closed = true;
      unsub?.();
      unsub = null;
      reservation.close();
      wake();
    };

    reservation.setOnClose(closeStream);

    if (this.#closed || reservation.isClosed()) {
      closeStream();
      return;
    }

    let lastSentSeq = afterEventSeq;
    const pushEvent = (env: EventEnvelope) => {
      if (closed) return;
      if (peerHostId) {
        if (this.#daemon.policyEngine.isPeerRevoked(peerHostId)) {
          closeStream();
          return;
        }
        if (!this.#daemon.canPeerAccessEvent(peerHostId, env)) {
          return;
        }
      }
      if (env.eventSeq > lastSentSeq) {
        lastSentSeq = env.eventSeq;
        queue.push({ jsonrpc: '2.0', id, result: { envelope: env } });
        wake();
      }
    };

    const replay = this.#daemon.getEventsSince(afterEventSeq);
    if (
      afterEventSeq > 0 &&
      replay.oldestAvailableSeq > 0 &&
      afterEventSeq < replay.oldestAvailableSeq - 1
    ) {
      queue.push({
        jsonrpc: '2.0',
        id,
        result: { ev_gap: { oldestAvailableSeq: replay.oldestAvailableSeq } },
      });
    }
    for (const env of replay.events) {
      pushEvent(env);
    }

    unsub = this.#daemon.onEvent(pushEvent);

    try {
      while (true) {
        while (queue.length > 0) {
          yield queue.shift()!;
        }
        if (closed) break;
        await new Promise<void>((resolve) => {
          notify = resolve;
        });
      }
    } finally {
      closeStream();
    }
  }

  // -------------------------------------------------------------------------
  // Express Sub-App (GET /.well-known/agent-card.json, POST /a2a, /v1/*)
  // -------------------------------------------------------------------------

  #createExpressApp(): Express {
    const app = express();
    app.disable('x-powered-by');

    // GET /.well-known/agent-card.json — JWS-signed ProtoJSON minimal AgentCard (fail-closed)
    app.get(`/${AGENT_CARD_PATH}`, async (req: ExpressRequest, res: ExpressResponse) => {
      const env = this.#httpEnvelopes.get(req);
      const fallback = env?.fallbackOrigin ?? this.#defaultOrigin;
      const origin = deriveSafeRequestOrigin(req.headers.host, fallback);
      try {
        const signedJson = await this.#getSignedMinimalCardJson(origin);
        sendJson(res, 200, signedJson);
      } catch (err) {
        this.#daemon.auditLog.append({
          event: 'a2a.agent_card_sign_failed',
          decision: 'deny',
          details: {
            origin,
            reason: err instanceof Error ? err.message : String(err),
          },
        });
        sendJson(res, 500, { error: 'Failed to sign AgentCard.' });
      }
    });

    app.all(`/${AGENT_CARD_PATH}`, (_req: ExpressRequest, res: ExpressResponse) => {
      sendJson(res, 405, {
        error: `Method Not Allowed; use GET /${AGENT_CARD_PATH}.`,
      });
    });

    // POST /a2a — JSON-RPC 2.0 (11 core A2A v1.0 + outer ag.* Method Extensions)
    app.post('/a2a', async (req: ExpressRequest, res: ExpressResponse) => {
      const env = this.#httpEnvelopes.get(req);
      if (!env?.caller) {
        sendJson(res, 401, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32000, message: 'Unauthorized.' },
        });
        return;
      }

      const caller = env.caller;
      if (!this.checkRateLimit(caller)) {
        sendJson(res, 429, {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32029,
            message: `Rate limit exceeded (${this.#config.rateLimitPerHour} requests/hour).`,
          },
        });
        return;
      }

      const contentType = (req.headers['content-type'] ?? '').toLowerCase();
      if (!contentType.includes('application/json') && !contentType.includes('application/a2a+json')) {
        sendJson(res, 415, { error: 'Unsupported Media Type: expected application/json.' });
        return;
      }

      let bodyInput: string | Record<string, unknown>;
      if (env.hasParsedBody && isPlainRecord(env.parsedBody)) {
        bodyInput = env.parsedBody;
      } else if (env.rawBody !== undefined) {
        bodyInput = env.rawBody;
      } else {
        const cap =
          caller.authKind === 'fleet_pop_mtls'
            ? MAX_FLEET_A2A_BODY_BYTES
            : MAX_INBOUND_A2A_BODY_BYTES;
        try {
          bodyInput = await readBoundedBody(req, cap);
        } catch (err) {
          sendJson(res, 413, {
            jsonrpc: '2.0',
            id: null,
            error: {
              code: A2A_ERROR_CODE.INVALID_REQUEST,
              message: err instanceof Error ? err.message : 'Payload too large.',
            },
          });
          return;
        }
      }

      const context = this.createCallContext({
        caller,
        requestedVersion: getHeaderString(req.headers, A2A_VERSION_HEADER),
        requestedExtensions: getHeaderString(req.headers, HTTP_EXTENSION_HEADER),
        headers: req.headers,
        pendingEnrollCandidate: env.pendingEnrollCandidate,
        abortSignal: env.abortController.signal,
        fallbackOrigin: env.fallbackOrigin,
      });

      const outcome = await this.handleJsonRpc(bodyInput, context);
      if (context.activatedExtensions && context.activatedExtensions.length > 0) {
        res.setHeader(
          HTTP_EXTENSION_HEADER,
          Extensions.toServiceParameter(context.activatedExtensions),
        );
      }

      if (isAsyncGenerator<JSONRPCResponse>(outcome)) {
        await this.#writeSseGenerator(
          req,
          res,
          outcome,
          caller.actor,
          env.abortController,
          (v) => v,
          context.state.get('agFlushSseImmediately') === true,
        );
        return;
      }

      const statusCode = outcome.error ? extractHttpStatusFromRpcError(outcome.error) : 200;
      sendJson(res, statusCode, outcome);
    });

    app.all('/a2a', (_req: ExpressRequest, res: ExpressResponse) => {
      sendJson(res, 405, { error: 'Method Not Allowed; use POST /a2a.' });
    });

    if (this.#restEnabled) {
      // REST adapter for ag.* Method Extensions (must mount BEFORE restHandler!)
      app.get('/v1/extensions/ag/events/subscribe', async (req: ExpressRequest, res: ExpressResponse) => {
        const afterRaw = typeof req.query['afterEventSeq'] === 'string'
          ? Number.parseInt(req.query['afterEventSeq'], 10)
          : 0;
        const afterEventSeq = Number.isInteger(afterRaw) && afterRaw >= 0 ? afterRaw : 0;
        await this.#handleRestExtension(req, res, 'events', 'subscribe', { afterEventSeq });
      });

      app.post(
        '/v1/extensions/ag/:group/:action',
        async (req: ExpressRequest, res: ExpressResponse) => {
          const group = String(req.params['group'] ?? '');
          const action = String(req.params['action'] ?? '');
          await this.#handleRestExtension(req, res, group, action, undefined);
        },
      );

      const expressUserBuilder: ExpressUserBuilder = async (req: ExpressRequest) => {
        const env = this.#httpEnvelopes.get(req);
        if (!env?.caller) {
          return new UnauthenticatedUser();
        }
        return this.#wrapCallerAsUser(env.caller, env.pendingEnrollCandidate);
      };

      // Pre-populate req.body if https-server.ts already drained the stream for PoP verification
      app.use('/v1', (req: ExpressRequest, res: ExpressResponse, next) => {
        const env = this.#httpEnvelopes.get(req);
        if (env?.caller && !this.checkRateLimit(env.caller)) {
          res.status(429).json(
            toRestErrorBody(
              new UnsupportedOperationError(
                `Rate limit exceeded (${this.#config.rateLimitPerHour} requests/hour).`,
              ),
              429,
            ),
          );
          return;
        }
        if (env?.hasParsedBody) {
          req.body = env.parsedBody;
        } else if (env?.rawBody !== undefined) {
          const rawCt = (req.headers['content-type'] ?? '').split(';', 1)[0]?.trim().toLowerCase();
          if (env.rawBody.length === 0) {
            req.body = {};
          } else if (!rawCt || rawCt === 'application/json' || rawCt === 'application/a2a+json') {
            try {
              req.body = JSON.parse(env.rawBody);
            } catch {
              res.status(400).json(
                toRestErrorBody(new RequestMalformedError('Invalid JSON payload.'), 400),
              );
              return;
            }
          }
        }
        next();
      });

      // Strict A2A v1.0 REST handler (v0.3 compatibility disabled).
      app.use(
        '/v1',
        restHandler({
          requestHandler: this.#requestHandler,
          userBuilder: expressUserBuilder,
          contextBuilder: this.#makeContextBuilder(),
        }),
      );
    }

    app.use((_req: ExpressRequest, res: ExpressResponse) => {
      sendJson(res, 404, { error: 'Not Found' });
    });

    return app;
  }

  async #handleRestExtension(
    req: ExpressRequest,
    res: ExpressResponse,
    group: string,
    action: string,
    overrideParams: Record<string, unknown> | undefined,
  ): Promise<void> {
    const env = this.#httpEnvelopes.get(req);
    if (!env?.caller) {
      sendJson(res, 401, { error: 'Unauthorized.' });
      return;
    }

    const method = `ag.${group}/${action}`;
    if (!isAgA2aExtensionMethod(method)) {
      sendJson(res, 404, { error: `Unknown A2A extension method: ${method}` });
      return;
    }

    let params: unknown = overrideParams;
    if (params === undefined) {
      if (env.hasParsedBody) {
        params = env.parsedBody;
      } else if (env.rawBody !== undefined) {
        if (env.rawBody.trim().length === 0) {
          params = {};
        } else {
          try {
            params = JSON.parse(env.rawBody);
          } catch {
            sendJson(res, 400, { error: 'Invalid JSON payload.' });
            return;
          }
        }
      } else {
        const cap =
          env.caller.authKind === 'fleet_pop_mtls'
            ? MAX_FLEET_A2A_BODY_BYTES
            : MAX_INBOUND_A2A_BODY_BYTES;
        try {
          const raw = await readBoundedBody(req, cap);
          params = raw.trim().length === 0 ? {} : JSON.parse(raw);
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Invalid request body.';
          sendJson(res, msg.includes('exceeds') ? 413 : 400, { error: msg });
          return;
        }
      }
    }

    const context = this.createCallContext({
      caller: env.caller,
      requestedVersion: getHeaderString(req.headers, A2A_VERSION_HEADER),
      requestedExtensions: getHeaderString(req.headers, HTTP_EXTENSION_HEADER),
      headers: req.headers,
      pendingEnrollCandidate: env.pendingEnrollCandidate,
      abortSignal: env.abortController.signal,
      fallbackOrigin: env.fallbackOrigin,
    });

    const outcome = await this.handleJsonRpc(
      { jsonrpc: '2.0', id: 'rest', method, params: isPlainRecord(params) ? params : params },
      context,
    );

    if (context.activatedExtensions && context.activatedExtensions.length > 0) {
      res.setHeader(
        HTTP_EXTENSION_HEADER,
        Extensions.toServiceParameter(context.activatedExtensions),
      );
    }

    if (isAsyncGenerator<JSONRPCResponse>(outcome)) {
      await this.#writeSseGenerator(
        req,
        res,
        outcome,
        env.caller.actor,
        env.abortController,
        (chunk) => chunk.result ?? chunk,
        context.state.get('agFlushSseImmediately') === true,
      );
      return;
    }

    if (outcome.error) {
      const status = mapRpcErrorToRestStatus(outcome.error);
      sendJson(res, status, { error: outcome.error });
      return;
    }
    sendJson(res, 200, outcome.result ?? {});
  }

  async #writeSseGenerator(
    req: IncomingMessage,
    res: ServerResponse,
    stream: AsyncGenerator<JSONRPCResponse, void, undefined>,
    ownerActor: string,
    abortController: AbortController,
    mapChunk: (chunk: JSONRPCResponse) => unknown,
    flushImmediately = false,
  ): Promise<void> {
    const iterator = stream[Symbol.asyncIterator]();
    if (this.#countActiveStreams('sse') >= MAX_ACTIVE_SSE_STREAMS) {
      abortController.abort();
      await iterator.return?.().catch(() => {});
      if (!res.headersSent) {
        sendJson(res, 503, {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32000,
            message: `Too many active SSE streams (limit ${MAX_ACTIVE_SSE_STREAMS}).`,
            data: { statusCode: 503, code: 'TOO_MANY_STREAMS' },
          },
        });
      }
      return;
    }

    // Reserve the SSE slot synchronously before awaiting iterator.next() to prevent
    // concurrent callers from bypassing MAX_ACTIVE_SSE_STREAMS via TOCTOU.
    let closed = false;
    let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
    const handle: ActiveStreamHandle = {
      kind: 'sse',
      ownerActor,
      close: () => {
        if (closed) return;
        closed = true;
        abortController.abort();
        if (keepaliveTimer) {
          clearInterval(keepaliveTimer);
          keepaliveTimer = null;
        }
        this.#activeStreams.delete(handle);
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
      },
    };
    const onClose = () => handle.close('Stream closed');
    this.#activeStreams.add(handle);
    req.once('close', onClose);
    res.once('close', onClose);
    res.once('error', onClose);

    try {
      let first: IteratorResult<JSONRPCResponse, void> | null = null;
      if (!flushImmediately) {
        try {
          first = await iterator.next();
        } catch (err) {
          if (!res.headersSent && !res.writableEnded && !res.destroyed) {
            sendJson(res, 200, {
              jsonrpc: '2.0',
              id: null,
              error: toJsonRpcError(err),
            });
          }
          return;
        }
      }

      if (closed || res.writableEnded || res.destroyed || this.#closed || abortController.signal.aborted) {
        abortController.abort();
        return;
      }

      for (const [k, v] of Object.entries(SSE_HEADERS)) {
        res.setHeader(k, v);
      }
      res.flushHeaders?.();

      keepaliveTimer = setInterval(() => {
        if (!closed && !res.writableEnded && !res.destroyed) {
          res.write(': keepalive\n\n');
        }
      }, this.#keepaliveIntervalMs);
      keepaliveTimer.unref();

      if (first && !first.done && !closed) {
        res.write(formatSSEEvent(mapChunk(first.value)));
      }
      if (!first || !first.done) {
        while (!closed) {
          const next = await iterator.next();
          if (next.done || closed) break;
          res.write(formatSSEEvent(mapChunk(next.value)));
        }
      }
    } catch (err) {
      if (!closed && !res.writableEnded && !res.destroyed) {
        res.write(formatSSEErrorEvent(toJsonRpcError(err)));
      }
    } finally {
      req.off('close', onClose);
      res.off('close', onClose);
      res.off('error', onClose);
      handle.close('Stream finished');
      await iterator.return?.().catch(() => {});
    }
  }

  /**
   * Dispatches an already-authenticated HTTP request into the A2A v1.0 Express sub-app.
   */
  handleHttp(
    req: IncomingMessage,
    res: ServerResponse,
    caller: A2aAuthenticatedCaller | null,
    optionsOrPendingEnroll?: boolean | A2aHttpHandleOptions,
  ): Promise<void> {
    const opts: A2aHttpHandleOptions =
      typeof optionsOrPendingEnroll === 'boolean'
        ? { pendingEnrollCandidate: optionsOrPendingEnroll }
        : (optionsOrPendingEnroll ?? {});
    const abortController = new AbortController();
    const onAbort = () => abortController.abort();
    req.once('close', onAbort);
    res.once('close', onAbort);

    this.#httpEnvelopes.set(req, {
      caller,
      pendingEnrollCandidate: opts.pendingEnrollCandidate === true,
      ...(opts.rawBody !== undefined ? { rawBody: opts.rawBody } : {}),
      ...(Object.prototype.hasOwnProperty.call(opts, 'parsedBody')
        ? { parsedBody: opts.parsedBody, hasParsedBody: true }
        : { hasParsedBody: false }),
      fallbackOrigin: opts.fallbackOrigin ?? this.#defaultOrigin,
      abortController,
    });

    return new Promise<void>((resolvePromise) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        req.off('close', onAbort);
        res.off('close', onAbort);
        resolvePromise();
      };
      res.once('finish', done);
      res.once('close', done);
      this.#app(req as ExpressRequest, res as ExpressResponse, () => {
        if (!res.headersSent) {
          sendJson(res, 404, { error: 'Not Found' });
        }
        done();
      });
    });
  }

  // -------------------------------------------------------------------------
  // Pure `lf.a2a.v1.A2AService` gRPC Server (optional, default port 8444)
  // -------------------------------------------------------------------------

  async startGrpc(opts: StartA2aGrpcOptions): Promise<number> {
    if (this.#grpcServer && this.#boundGrpcPort !== null) {
      return this.#boundGrpcPort;
    }

    const port = opts.port ?? this.#configuredGrpcPort;
    const certBuf = toBuffer(opts.cert);
    const keyBuf = toBuffer(opts.key);
    const caBuf =
      opts.ca === undefined
        ? null
        : Array.isArray(opts.ca)
          ? Buffer.concat((opts.ca as readonly (string | Buffer)[]).map(toBuffer))
          : toBuffer(opts.ca as string | Buffer);
    const isMtls = opts.tlsMode === 'mtls';
    const allowUncertifiedBearer = isMtls && this.isBearerEnabled;
    const baseCreds = grpc.ServerCredentials.createSsl(
      caBuf,
      [{ private_key: keyBuf, cert_chain: certBuf }],
      isMtls,
    );
    const creds = allowUncertifiedBearer ? new OptionalMtlsServerCredentials(baseCreds) : baseCreds;

    const whoisInstance =
      opts.overlayWhoisVerifier instanceof OverlayWhoisVerifier
        ? opts.overlayWhoisVerifier
        : undefined;
    const whoisFn: OverlayWhoisVerifyFn | undefined =
      typeof opts.overlayWhoisVerifier === 'function' ? opts.overlayWhoisVerifier : undefined;
    const requireOverlayWhoisOnTailnet =
      opts.requireOverlayWhoisOnTailnet ?? (opts.overlayWhoisVerifier !== undefined && !isMtls);
    const decodedPayloadBytes = new WeakMap<object, number>();
    const instrumentedService = Object.fromEntries(
      Object.entries(A2AService).map(([methodName, def]) => [
        methodName,
        {
          ...def,
          requestDeserialize: (value: Buffer) => {
            const decoded = def.requestDeserialize(value);
            if (decoded && typeof decoded === 'object') {
              decodedPayloadBytes.set(decoded as object, value.byteLength);
            }
            return decoded;
          },
        },
      ]),
    ) as typeof A2AService;

    const replayCache = opts.popReplayCache ?? new PopNonceReplayCache(DEFAULT_POP_NONCE_TTL_MS);
    const clockSkewMs = opts.popClockSkewMs ?? DEFAULT_POP_CLOCK_SKEW_MS;
    const allowedFps = (opts.allowedClientCertFingerprints ?? []).map((fp) =>
      fp.replace(/:/g, '').trim().toLowerCase(),
    );

    const grpcUserBuilder: GrpcUserBuilder = async (call) => {
      const mdMap: Record<string, string | undefined> = {};
      for (const [k, v] of Object.entries(call.metadata.getMap())) {
        mdMap[k.toLowerCase()] = typeof v === 'string' ? v : v.toString('utf8');
      }

      const authHeader = mdMap['authorization'];
      const hasPeerId = typeof mdMap['x-ag-peer-id'] === 'string' && mdMap['x-ag-peer-id'].trim().length > 0;

      if (authHeader && /^Bearer\s+/i.test(authHeader.trim()) && !hasPeerId) {
        const bearerRes = this.authenticateBearerToken(authHeader, 'grpc');
        if (!bearerRes.ok) {
          throw new GrpcUnsupportedOperationError({
            message: bearerRes.error,
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        if (!this.checkRateLimit(bearerRes.caller)) {
          throw new GrpcUnsupportedOperationError({
            message: `Rate limit exceeded (${this.#config.rateLimitPerHour} requests/hour).`,
            status: GRPC_STATUS_CODE.RESOURCE_EXHAUSTED,
          });
        }
        const reqObj = (call as { request?: unknown }).request;
        const reqBytes =
          reqObj && typeof reqObj === 'object' ? decodedPayloadBytes.get(reqObj) : undefined;
        if (reqBytes !== undefined && reqBytes > MAX_INBOUND_A2A_BODY_BYTES) {
          throw new GrpcUnsupportedOperationError({
            message: `Request payload (${reqBytes} bytes) exceeds ${MAX_INBOUND_A2A_BODY_BYTES} byte Bearer limit.`,
            status: GRPC_STATUS_CODE.RESOURCE_EXHAUSTED,
          });
        }
        return this.#wrapCallerAsUser(bearerRes.caller, false);
      }

      // Fleet PoP / mTLS authentication path
      let clientCertFp: string | undefined;
      if (isMtls) {
        const authCtx = call.getAuthContext() as unknown as Record<string, unknown> | undefined;
        const rawCert = authCtx?.['x509_pem_cert'] ?? authCtx?.['sslPeerCertificate'];
        const certEntry = Array.isArray(rawCert) ? rawCert[0] : rawCert;
        let certMaterial: string | Buffer | undefined;
        if (typeof certEntry === 'string' && certEntry.length > 0) {
          certMaterial = certEntry;
        } else if (Buffer.isBuffer(certEntry) && certEntry.byteLength > 0) {
          certMaterial = certEntry;
        } else if (
          certEntry &&
          typeof certEntry === 'object' &&
          Buffer.isBuffer((certEntry as { raw?: unknown }).raw) &&
          (certEntry as { raw: Buffer }).raw.byteLength > 0
        ) {
          certMaterial = (certEntry as { raw: Buffer }).raw;
        }
        if (certMaterial === undefined) {
          throw new GrpcUnsupportedOperationError({
            message: 'mTLS client certificate is required for fleet_pop_mtls gRPC authentication.',
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        try {
          clientCertFp = new X509Certificate(certMaterial).fingerprint256
            .replace(/:/g, '')
            .toLowerCase();
        } catch {
          throw new GrpcUnsupportedOperationError({
            message: 'Invalid mTLS client certificate presented on gRPC connection.',
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        if (
          allowedFps.length > 0 &&
          !allowedFps.some((fp) => timingSafeEqualStrings(clientCertFp!, fp))
        ) {
          throw new GrpcUnsupportedOperationError({
            message: 'mTLS client certificate fingerprint is not allowlisted.',
            status: GRPC_STATUS_CODE.PERMISSION_DENIED,
          });
        }
      }

      const popRequired =
        opts.tlsMode !== 'mtls'
          ? true
          : opts.requirePopOnMtls !== undefined
            ? opts.requirePopOnMtls
            : this.#daemon.policyEngine.getPolicy().requirePopOnMtls !== false;

      let peerHostId: string | undefined;
      let knownPeer: TrustedPeerPolicy | undefined;
      const pop = extractPopHeaders(mdMap);

      if (!pop) {
        if (popRequired || opts.tlsMode !== 'mtls') {
          throw new GrpcUnsupportedOperationError({
            message: 'Missing mandatory Ed25519 PoP metadata (x-ag-peer-id, x-ag-timestamp, x-ag-nonce, x-ag-signature).',
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
      } else {
        if (!pop.peerHostId || !pop.nonce || !pop.signature || !Number.isFinite(pop.timestampMs)) {
          throw new GrpcUnsupportedOperationError({
            message: 'Malformed or incomplete Ed25519 PoP metadata.',
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        const nowMs = Date.now();
        if (Math.abs(nowMs - pop.timestampMs) > clockSkewMs) {
          throw new GrpcUnsupportedOperationError({
            message: `PoP timestamp skew exceeds ${clockSkewMs}ms limit.`,
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        if (this.#daemon.policyEngine.isPeerRevoked(pop.peerHostId)) {
          throw new GrpcUnsupportedOperationError({
            message: `PEER_REVOKED: peer "${pop.peerHostId}" has been revoked.`,
            status: GRPC_STATUS_CODE.PERMISSION_DENIED,
          });
        }
        knownPeer = this.#daemon.policyEngine.findTrustedPeer(pop.peerHostId);
        if (!knownPeer) {
          throw new GrpcUnsupportedOperationError({
            message: `UNTRUSTED_PEER: peer "${pop.peerHostId}" is not trusted on this host.`,
            status: GRPC_STATUS_CODE.PERMISSION_DENIED,
          });
        }
        if (replayCache.has(pop.peerHostId, pop.nonce, nowMs)) {
          throw new GrpcUnsupportedOperationError({
            message: 'PoP nonce replay detected.',
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        const callPath =
          typeof (call as { getPath?: () => string }).getPath === 'function'
            ? (call as { getPath: () => string }).getPath()
            : '/lf.a2a.v1.A2AService';
        const sigOk = verifyPopSignature(
          {
            method: 'POST',
            pathAndQuery: callPath,
            targetHostId: this.#daemon.identity.hostId,
            peerHostId: pop.peerHostId,
            timestampMs: pop.timestampMs,
            nonce: pop.nonce,
            bodySha256Hex: EMPTY_BODY_SHA256_HEX,
          },
          pop.signature,
          knownPeer.publicKeyPem,
        );
        if (!sigOk) {
          throw new GrpcUnsupportedOperationError({
            message: 'Invalid Ed25519 PoP signature.',
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        if (!replayCache.checkAndRemember(pop.peerHostId, pop.nonce, Date.now())) {
          throw new GrpcUnsupportedOperationError({
            message: 'PoP nonce replay detected.',
            status: GRPC_STATUS_CODE.UNAUTHENTICATED,
          });
        }
        peerHostId = pop.peerHostId;
      }

      let verifiedLease: CapabilityLease | undefined;
      const leaseRaw = mdMap['x-ag-lease'];
      if (leaseRaw !== undefined) {
        try {
          const decoded = Buffer.from(leaseRaw.trim(), 'base64url').toString('utf8');
          const lease = CapabilityLeaseSchema.parse(JSON.parse(decoded)) as CapabilityLease;
          if (peerHostId && lease.issuerHostId !== peerHostId) {
            throw new Error(
              `x-ag-lease issuerHostId "${lease.issuerHostId}" does not match PoP peer "${peerHostId}".`,
            );
          }
          const leasePeer = this.#daemon.policyEngine.verifyPeerAndLease(lease);
          verifiedLease = lease;
          if (!knownPeer) {
            knownPeer = leasePeer;
            peerHostId = leasePeer.peerHostId;
          }
        } catch (err) {
          throw new GrpcUnsupportedOperationError({
            message: `Invalid x-ag-lease metadata: ${err instanceof Error ? err.message : String(err)}`,
            status: GRPC_STATUS_CODE.PERMISSION_DENIED,
          });
        }
      } else if (opts.requireLeaseHeader) {
        throw new GrpcUnsupportedOperationError({
          message: 'Missing mandatory x-ag-lease metadata.',
          status: GRPC_STATUS_CODE.UNAUTHENTICATED,
        });
      }

      if (!peerHostId && !clientCertFp) {
        throw new GrpcUnsupportedOperationError({
          message: 'Authentication required for A2A gRPC endpoint.',
          status: GRPC_STATUS_CODE.UNAUTHENTICATED,
        });
      }

      if (knownPeer?.overlayNodeStableId && (whoisInstance || whoisFn)) {
        const peerStr =
          typeof (call as { getPeer?: () => string }).getPeer === 'function'
            ? (call as { getPeer: () => string }).getPeer()
            : '';
        const { remoteIp, remotePort } = parseGrpcPeerAddress(peerStr);
        const normIp = normalizeOverlayRemoteIp(remoteIp);
        const callPath =
          typeof (call as { getPath?: () => string }).getPath === 'function'
            ? (call as { getPath: () => string }).getPath()
            : '/lf.a2a.v1.A2AService';
        let resolvedStableId: string | null = null;
        try {
          if (whoisInstance) {
            const identity = await whoisInstance.resolveRemotePeer(remoteIp, remotePort);
            resolvedStableId = identity?.overlayNodeStableId ?? null;
          } else if (whoisFn) {
            const att = await whoisFn(
              remoteIp,
              remotePort,
              knownPeer.peerHostId,
              knownPeer.publicKeyPem,
            );
            resolvedStableId = att?.overlayNodeStableId ?? null;
          }
        } catch (err) {
          const reason = err instanceof Error ? err.message : String(err);
          this.#daemon.auditLog.append({
            event: 'overlay.whois_failed',
            decision: 'deny',
            actor: knownPeer.peerHostId,
            details: {
              expectedOverlayNodeStableId: knownPeer.overlayNodeStableId,
              remoteIp: normIp,
              pathname: callPath,
              reason,
            },
          });
          throw new GrpcUnsupportedOperationError({
            message: `Overlay whois verification failed: ${reason}`,
            status: GRPC_STATUS_CODE.PERMISSION_DENIED,
          });
        }
        if (resolvedStableId !== null) {
          if (resolvedStableId !== knownPeer.overlayNodeStableId) {
            this.#daemon.auditLog.append({
              event: 'overlay.node_id_mismatch',
              decision: 'deny',
              actor: knownPeer.peerHostId,
              details: {
                expectedOverlayNodeStableId: knownPeer.overlayNodeStableId,
                actualOverlayNodeStableId: resolvedStableId,
                remoteIp: normIp,
                pathname: callPath,
              },
            });
            throw new GrpcUnsupportedOperationError({
              message: `OVERLAY_NODE_MISMATCH: overlay node "${resolvedStableId}" does not match pinned peer node "${knownPeer.overlayNodeStableId}".`,
              status: GRPC_STATUS_CODE.PERMISSION_DENIED,
            });
          }
        } else if (isTailnetIp(normIp) && requireOverlayWhoisOnTailnet) {
          this.#daemon.auditLog.append({
            event: 'overlay.whois_rejected',
            decision: 'deny',
            actor: knownPeer.peerHostId,
            details: {
              expectedOverlayNodeStableId: knownPeer.overlayNodeStableId,
              remoteIp: normIp,
              pathname: callPath,
              reason: 'tailnet_whois_unavailable_or_tagged',
            },
          });
          throw new GrpcUnsupportedOperationError({
            message: 'Overlay whois verification failed on Tailnet socket.',
            status: GRPC_STATUS_CODE.PERMISSION_DENIED,
          });
        }
      }

      const caller: A2aAuthenticatedCaller = {
        authKind: 'fleet_pop_mtls',
        actor: peerHostId ? `peer:${peerHostId}` : `mtls:${clientCertFp!.slice(0, 16)}`,
        ...(peerHostId !== undefined ? { peerHostId } : {}),
        ...(knownPeer !== undefined ? { knownPeer } : {}),
        ...(verifiedLease !== undefined ? { lease: verifiedLease } : {}),
      };
      return this.#wrapCallerAsUser(caller, false);
    };

    const server = new grpc.Server({
      'grpc.max_receive_message_length': MAX_FLEET_A2A_BODY_BYTES,
    });
    // STRICT: Register ONLY pure `lf.a2a.v1.A2AService` (NO custom gRPC service for ag.*!)
    server.addService(
      instrumentedService,
      grpcService({
        requestHandler: this.#requestHandler,
        userBuilder: grpcUserBuilder,
        contextBuilder: this.#makeContextBuilder(),
      }),
    );

    const bindAddr = `${formatHostForUrl(opts.host)}:${port}`;
    const boundPort = await new Promise<number>((resolvePromise, rejectPromise) => {
      server.bindAsync(bindAddr, creds, (err, actualPort) => {
        if (err) {
          rejectPromise(err);
          return;
        }
        resolvePromise(actualPort);
      });
    });

    this.#grpcServer = server;
    this.#boundGrpcPort = boundPort;
    if (opts.advertiseHost) {
      this.#grpcAdvertiseHost = opts.advertiseHost;
    }
    this.#refreshBaseInterfaces();
    return boundPort;
  }

  async stopGrpc(): Promise<void> {
    const server = this.#grpcServer;
    this.#grpcServer = null;
    this.#boundGrpcPort = null;
    if (!server) return;
    await new Promise<void>((resolvePromise) => {
      const timer = setTimeout(() => {
        try {
          server.forceShutdown();
        } catch {
          // ignore
        }
        resolvePromise();
      }, 2_000);
      timer.unref();
      server.tryShutdown(() => {
        clearTimeout(timer);
        resolvePromise();
      });
    });
    this.#refreshBaseInterfaces();
  }

  // -------------------------------------------------------------------------
  // Lifecycle & Revocation
  // -------------------------------------------------------------------------

  disconnectActorStreams(actor: string, reason = 'Caller revoked'): number {
    let closed = this.#executor.disconnectActorStreams(actor, reason);
    for (const handle of [...this.#activeStreams]) {
      if (handle.ownerActor === actor) {
        handle.close(reason);
        closed += 1;
      }
    }
    return closed;
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    this.#daemon.setInboundA2aSummary(undefined);
    if (this.#pruneTimer) {
      clearInterval(this.#pruneTimer);
      this.#pruneTimer = null;
    }
    for (const handle of [...this.#activeStreams]) {
      handle.close('Server shutting down');
    }
    this.#activeStreams.clear();
    this.#executor.dispose();
    await this.stopGrpc();
    await this.#sqlite.close();
  }

  dispose(): void {
    void this.close();
  }
}
