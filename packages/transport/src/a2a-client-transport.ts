import { randomUUID, X509Certificate } from 'node:crypto';
import { isIP } from 'node:net';
import type { PeerCertificate } from 'node:tls';
import * as grpc from '@grpc/grpc-js';
import {
  A2A_PROTOCOL_VERSION,
  A2A_VERSION_HEADER,
  AGENT_CARD_PATH,
  AgentCard,
  CancelTaskRequest,
  DeleteTaskPushNotificationConfigRequest,
  GetExtendedAgentCardRequest,
  GetTaskPushNotificationConfigRequest,
  GetTaskRequest,
  HTTP_EXTENSION_HEADER,
  ListTaskPushNotificationConfigsRequest,
  ListTaskPushNotificationConfigsResponse,
  ListTasksRequest,
  ListTasksResponse,
  Role,
  SendMessageRequest,
  SendMessageResponse,
  StreamResponse,
  SubscribeToTaskRequest,
  Task,
  TaskPushNotificationConfig,
  TaskState,
  parseSseStream,
  type AgentInterface,
  type SendMessageResult,
} from '@a2a-js/sdk';
import {
  Client,
  ClientFactory,
  DefaultAgentCardResolver,
  JsonRpcTransportFactory,
  RestTransportFactory,
  ServiceParameters,
  withA2AExtensions,
  withA2AVersion,
  type BeforeArgs,
  type CallInterceptor,
  type ClientConfig,
  type RequestOptions,
  type Transport,
  type TransportFactory,
} from '@a2a-js/sdk/client';
import { GrpcTransportFactory } from '@a2a-js/sdk/client/grpc';
import {
  A2AError,
  A2A_ERROR_CODE,
  UnsupportedOperationError,
  VersionNotSupportedError,
  fromJsonRpcErrorResponse,
  isJsonRpcError,
  isRestError,
} from '@a2a-js/sdk/errors';
import {
  AG_A2A_EXT,
  AG_A2A_METHOD_EXTENSION_MAP,
  DEFAULT_A2A_FETCH_TIMEOUT_MS,
  DEFAULT_MAX_SSE_EVENT_BYTES,
  HostCardSchema,
  HostTelemetryMetadataSchema,
  LEGACY_TO_AG_A2A_METHOD_MAP,
  filterSafeAgentCardInterfaces,
  createGuardedA2aFetch,
  ensureA2aPartText,
  extractTextFromA2aMessage,
  normalizeCertFingerprintSha256,
  parseAgentCardJson,
  serializeAgentCardJson,
  signHttpPopHeaders,
  timingSafeEqualStrings,
  verifyFleetAgentCard,
  type A2aProtocolBinding,
  type AgA2aCoreMethod,
  type AgA2aExtensionMethod,
  type CapabilityLease,
  type HostCard,
  type HttpsTlsMode,
  type RemoteRpcMethods,
  type RemoteSessionState,
} from '@ag-remote/protocol';
import { RemoteRpcError, isRemoteRpcError } from './adapter.js';

const JSON_CONTENT_TYPE = 'application/json';
const MAX_LIST_TASKS_PAGES = 20;

function throwableFromFailedFleetTask(task: Task, method: string): RemoteRpcError {
  const agErr = isPlainRecord(task.metadata?.['agError'])
    ? (task.metadata!['agError'] as Record<string, unknown>)
    : undefined;
  const rawFromMsg = task.status?.message ? extractTextFromA2aMessage(task.status.message) : '';
  const strippedMsg = rawFromMsg.replace(/^Agent execution error:\s*/i, '').trim();
  const message =
    (typeof agErr?.['message'] === 'string' && agErr['message'].trim()) ||
    strippedMsg ||
    `A2A ${method} task failed.`;
  const rawCode = agErr?.['code'];
  const err = new RemoteRpcError(message, typeof rawCode === 'number' ? rawCode : -32000);
  if (typeof rawCode === 'string') {
    (err as { code?: unknown }).code = rawCode;
  }
  return err;
}

const CLIENT_METHOD_TO_GRPC_RPC: Readonly<Record<string, string>> = {
  getAgentCard: 'GetExtendedAgentCard',
  sendMessage: 'SendMessage',
  sendMessageStream: 'SendStreamingMessage',
  getTask: 'GetTask',
  listTasks: 'ListTasks',
  cancelTask: 'CancelTask',
  resubscribeTask: 'SubscribeToTask',
  createTaskPushNotificationConfig: 'CreateTaskPushNotificationConfig',
  getTaskPushNotificationConfig: 'GetTaskPushNotificationConfig',
  listTaskPushNotificationConfig: 'ListTaskPushNotificationConfigs',
  deleteTaskPushNotificationConfig: 'DeleteTaskPushNotificationConfig',
};

type JsonRpcErrorEnvelope = Parameters<typeof fromJsonRpcErrorResponse>[0];

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isA2aTask(result: SendMessageResult): result is Task {
  return typeof result === 'object' && result !== null && 'id' in result && 'status' in result;
}

function encodeLeaseHeader(lease: CapabilityLease): string {
  return Buffer.from(JSON.stringify(lease), 'utf8').toString('base64url');
}

function decodeLeaseHeader(raw: string): CapabilityLease | undefined {
  try {
    const parsed = JSON.parse(Buffer.from(raw.trim(), 'base64url').toString('utf8')) as unknown;
    return isPlainRecord(parsed) ? (parsed as unknown as CapabilityLease) : undefined;
  } catch {
    return undefined;
  }
}

function toBuffer(value: string | Buffer | undefined): Buffer | null {
  if (value === undefined) return null;
  return Buffer.isBuffer(value) ? value : Buffer.from(value, 'utf8');
}

function extractCertSha256Hex(cert: PeerCertificate | undefined): string | null {
  if (!cert) return null;
  if (typeof cert.fingerprint256 === 'string' && cert.fingerprint256.length > 0) {
    return cert.fingerprint256.replace(/:/g, '').trim().toLowerCase();
  }
  if (cert.raw && cert.raw.byteLength > 0) {
    return new X509Certificate(cert.raw).fingerprint256.replace(/:/g, '').toLowerCase();
  }
  return null;
}

export function normalizeA2aProtocolBinding(raw: string | undefined): A2aProtocolBinding | undefined {
  if (!raw) return undefined;
  const upper = raw.trim().toUpperCase();
  if (upper === 'GRPC') return 'GRPC';
  if (upper === 'HTTP+JSON') return 'HTTP+JSON';
  if (upper === 'JSONRPC') return 'JSONRPC';
  return undefined;
}

/**
 * Extracts the preferred `A2aProtocolBinding` from an `AgentCard`'s `supportedInterfaces[]`,
 * honoring optional `preferredBindings` overrides first and then the card's declared order.
 */
export function selectPreferredA2aBinding(
  card: AgentCard | Record<string, unknown>,
  preferredBindings?: readonly A2aProtocolBinding[],
): A2aProtocolBinding {
  const rawIfaces = isPlainRecord(card) ? card['supportedInterfaces'] : card.supportedInterfaces;
  const bindings: A2aProtocolBinding[] = [];
  if (Array.isArray(rawIfaces)) {
    for (const item of rawIfaces) {
      if (!isPlainRecord(item) && (typeof item !== 'object' || item === null)) continue;
      const iface = item as Partial<AgentInterface>;
      const version = typeof iface.protocolVersion === 'string' ? iface.protocolVersion.trim() : '';
      if (version && version !== A2A_PROTOCOL_VERSION) continue;
      const parsed = normalizeA2aProtocolBinding(
        typeof iface.protocolBinding === 'string' ? iface.protocolBinding : undefined,
      );
      if (parsed && !bindings.includes(parsed)) {
        bindings.push(parsed);
      }
    }
  }
  if (preferredBindings && preferredBindings.length > 0) {
    for (const pref of preferredBindings) {
      if (bindings.includes(pref)) return pref;
    }
  }
  return bindings[0] ?? 'JSONRPC';
}

export class A2aHttpError extends Error {
  readonly statusCode: number;
  readonly status: number;
  readonly statusText: string;
  readonly responseBody: string;
  readonly method: string;

  constructor(statusCode: number, statusText: string, responseBody: string, method: string) {
    super(
      `A2A HTTP error for ${method}: ${statusCode}${statusText ? ` ${statusText}` : ''}: ${responseBody.slice(0, 512)}`,
    );
    this.name = 'A2aHttpError';
    this.statusCode = statusCode;
    this.status = statusCode;
    this.statusText = statusText;
    this.responseBody = responseBody;
    this.method = method;
  }
}

export class AgentCardVerificationError extends Error {
  readonly isAgentCardVerificationError = true as const;
  readonly hostId: string;

  constructor(hostId: string, reason: string) {
    super(`Remote AgentCard verification failed for ${hostId}: ${reason}`);
    this.name = 'AgentCardVerificationError';
    this.hostId = hostId;
  }
}

export function isAgentCardVerificationError(err: unknown): err is AgentCardVerificationError {
  return (
    err instanceof AgentCardVerificationError ||
    (typeof err === 'object' &&
      err !== null &&
      (err as { isAgentCardVerificationError?: unknown }).isAgentCardVerificationError === true)
  );
}

/**
 * Returns `true` when an error indicates the remote peer does not support A2A v1.0
 * (or the requested A2A v1.0 operation). Retained for error classification; Phase 2
 * (`v7.0.0`) removed automatic fallback to the legacy RPC endpoint so callers fail closed.
 *
 * Strictly returns `false` for `AgentCard` signature verification failures, TLS pin
 * mismatches, auth rejections (401/403), rate limits (429), and task-lifecycle state
 * rejections (e.g. `Task ... is in a terminal state`).
 */
export function isA2aUnsupportedError(err: unknown, depth = 0): boolean {
  if (!err || depth > 4) return false;
  if (isAgentCardVerificationError(err)) return false;

  const message =
    err instanceof Error
      ? err.message
      : typeof (err as { message?: unknown }).message === 'string'
        ? (err as { message: string }).message
        : '';

  // Do not confuse a live A2A v1.0 terminal-task or auth rejection with missing A2A support.
  if (
    /terminal state|cannot be modified|\bUNTRUSTED_PEER\b|unseen peer may only invoke|authentication required|requires fleet_pop_mtls|^forbidden:/i.test(
      message,
    )
  ) {
    return false;
  }

  if (err instanceof VersionNotSupportedError || err instanceof UnsupportedOperationError) {
    return true;
  }

  if (err instanceof A2aHttpError) {
    if (err.statusCode === 404 && /task not found/i.test(`${message} ${err.responseBody}`)) {
      return false;
    }
    return err.statusCode === 404 || err.statusCode === 405 || err.statusCode === 501;
  }

  if (isRestError(err)) {
    if (err.statusCode === 404 || err.statusCode === 405 || err.statusCode === 501) {
      // Distinguish TaskNotFound (404 with task-not-found) from missing endpoint.
      if (err.statusCode === 404 && /task not found/i.test(message)) {
        return false;
      }
      return true;
    }
  }

  if (isJsonRpcError(err)) {
    const code = err.envelopeCode;
    if (
      code === A2A_ERROR_CODE.METHOD_NOT_FOUND ||
      code === A2A_ERROR_CODE.VERSION_NOT_SUPPORTED ||
      code === A2A_ERROR_CODE.UNSUPPORTED_OPERATION ||
      code === A2A_ERROR_CODE.EXTENDED_CARD_NOT_CONFIGURED
    ) {
      return true;
    }
  }

  const rec = err as {
    readonly name?: unknown;
    readonly code?: unknown;
    readonly statusCode?: unknown;
    readonly status?: unknown;
    readonly envelopeCode?: unknown;
    readonly cause?: unknown;
  };

  if (
    rec.name === 'VersionNotSupportedError' ||
    rec.name === 'UnsupportedOperationError' ||
    rec.name === 'JsonRpcVersionNotSupportedError' ||
    rec.name === 'RestVersionNotSupportedError' ||
    rec.name === 'JsonRpcUnsupportedOperationError' ||
    rec.name === 'RestUnsupportedOperationError'
  ) {
    return true;
  }

  const statusCode =
    typeof rec.statusCode === 'number'
      ? rec.statusCode
      : typeof rec.status === 'number'
        ? rec.status
        : undefined;
  if (statusCode === 404 || statusCode === 405 || statusCode === 501) {
    if (statusCode === 404 && /task not found/i.test(message)) {
      return false;
    }
    return true;
  }

  const code =
    typeof rec.envelopeCode === 'number'
      ? rec.envelopeCode
      : typeof rec.code === 'number'
        ? rec.code
        : undefined;
  if (
    code === -32601 ||
    code === -32009 ||
    code === -32007 ||
    code === -32004
  ) {
    return true;
  }
  if (rec.code === 'METHOD_NOT_FOUND' || rec.code === 'VERSION_NOT_SUPPORTED') {
    return true;
  }

  if (message) {
    if (
      /\bmethod not found\b/i.test(message) ||
      /\bunknown (?:rpc )?method\b/i.test(message) ||
      /\bunsupported (?:a2a )?version\b/i.test(message) ||
      /\bversion not supported\b/i.test(message) ||
      /\bunsupported operation\b/i.test(message) ||
      /\bnot implemented\b/i.test(message) ||
      /\bnot found:\s*\/a2a\b/i.test(message) ||
      /\bmethod not allowed\b/i.test(message) ||
      /status:\s*(?:404|405|501)\b/i.test(message) ||
      /\bhttp error.*:\s*(?:404|405|501)\b/i.test(message)
    ) {
      return true;
    }
  }

  if (rec.cause !== undefined && rec.cause !== err) {
    return isA2aUnsupportedError(rec.cause, depth + 1);
  }

  return false;
}

/**
 * Converts an `@a2a-js/sdk` application/protocol error into `RemoteRpcError` so
 * `MultiTransportAdapter` never fails over on valid remote application/policy errors
 * and callers expecting `RemoteRpcError` keep working transparently.
 */
export function toRemoteRpcError(err: unknown): RemoteRpcError | null {
  if (isRemoteRpcError(err)) return err;
  if (isJsonRpcError(err)) {
    return new RemoteRpcError(err.message, err.envelopeCode);
  }
  if (isRestError(err)) {
    return new RemoteRpcError(err.message, err.statusCode);
  }
  if (err instanceof A2AError) {
    return new RemoteRpcError(err.message, A2A_ERROR_CODE.INTERNAL_ERROR);
  }
  return null;
}

function decodeJwsKid(protectedB64u: unknown): string | undefined {
  if (typeof protectedB64u !== 'string' || !/^[A-Za-z0-9_-]+$/.test(protectedB64u)) {
    return undefined;
  }
  try {
    const parsed = JSON.parse(Buffer.from(protectedB64u, 'base64url').toString('utf8')) as unknown;
    return isPlainRecord(parsed) && typeof parsed['kid'] === 'string' ? parsed['kid'] : undefined;
  } catch {
    return undefined;
  }
}

function extractFirstJwsSignature(
  protoJson: Record<string, unknown>,
  preferredHostId?: string,
): string | undefined {
  const sigs = protoJson['signatures'];
  if (!Array.isArray(sigs)) return undefined;
  let fallback: string | undefined;
  for (const entry of sigs) {
    if (!isPlainRecord(entry)) continue;
    const sig = entry['signature'];
    if (typeof sig !== 'string' || sig.length < 16 || sig.length > 512) continue;
    if (preferredHostId !== undefined && decodeJwsKid(entry['protected']) === preferredHostId) {
      return sig;
    }
    fallback ??= sig;
  }
  return fallback;
}

function toProtoAgentCardRecord(card: AgentCard | Record<string, unknown>): Record<string, unknown> | null {
  if (isPlainRecord(card)) {
    const caps = card['capabilities'];
    if (caps === undefined || isPlainRecord(caps)) {
      return card;
    }
  }
  try {
    return serializeAgentCardJson(card as AgentCard);
  } catch {
    return null;
  }
}

/**
 * Extracts a `HostCard` projection from an A2A v1.0 extended `AgentCard`'s
 * `capabilities.extensions` entry for `AG_A2A_EXT.HOST_TELEMETRY`.
 *
 * Accepts:
 * 1. `params.hostCard` (valid `HostCardSchema`) if a peer embeds the full card,
 * 2. flat `params` with `schemaVersion: 1` (valid `HostCardSchema`), or
 * 3. strict `HostTelemetryMetadataSchema` params, flattened onto `HostCard` (copying the
 *    `AgentCard`'s matching JWS `signature` when present and omitting `signature` otherwise,
 *    since `HostCard.signature` is optional). Wire verification is strictly via the enclosing
 *    `AgentCard`'s Ed25519 JWS signature.
 *
 * Returns `null` when telemetry extension data is absent or lacks required `HostCard` fields
 * (`publicKeyPem` or `resources`).
 */
export function extractHostCardFromAgentCard(
  agentCardJson: Record<string, unknown> | AgentCard,
  fallbackPublicKeyPem?: string,
): HostCard | null {
  const protoJson = toProtoAgentCardRecord(agentCardJson);
  if (!protoJson) return null;

  const caps = protoJson['capabilities'];
  if (!isPlainRecord(caps)) return null;
  const exts = caps['extensions'];
  if (!Array.isArray(exts)) return null;

  let telemetryParams: Record<string, unknown> | null = null;
  for (const ext of exts) {
    if (!isPlainRecord(ext)) continue;
    if (ext['uri'] !== AG_A2A_EXT.HOST_TELEMETRY) continue;
    if (isPlainRecord(ext['params'])) {
      telemetryParams = ext['params'];
      break;
    }
  }
  if (!telemetryParams) return null;

  if (isPlainRecord(telemetryParams['hostCard'])) {
    const parsedNested = HostCardSchema.safeParse(telemetryParams['hostCard']);
    if (parsedNested.success) return parsedNested.data as HostCard;
  }

  if (telemetryParams['schemaVersion'] === 1) {
    const parsedFlat = HostCardSchema.safeParse(telemetryParams);
    if (parsedFlat.success) return parsedFlat.data as HostCard;
  }

  const parsedMeta = HostTelemetryMetadataSchema.safeParse(telemetryParams);
  if (!parsedMeta.success) return null;
  const meta = parsedMeta.data;

  const publicKeyPem =
    meta.publicKeyPem ??
    (fallbackPublicKeyPem && fallbackPublicKeyPem.trim().length >= 32
      ? fallbackPublicKeyPem.trim()
      : undefined);
  if (!publicKeyPem || !meta.resources) {
    return null;
  }

  const displayName =
    meta.displayName ??
    (typeof protoJson['name'] === 'string' && protoJson['name'].trim().length > 0
      ? protoJson['name'].trim().slice(0, 128)
      : meta.hostId);
  const daemonVersion =
    meta.daemonVersion ??
    (typeof protoJson['version'] === 'string' && protoJson['version'].trim().length > 0
      ? protoJson['version'].trim().slice(0, 64)
      : '0.0.0');
  const issuedAt = meta.issuedAt ?? new Date().toISOString();
  const signature = extractFirstJwsSignature(protoJson, meta.hostId);
  const policies = meta.policies;
  const load = meta.load;

  const candidate: HostCard = {
    schemaVersion: 1,
    hostId: meta.hostId,
    displayName,
    publicKeyPem,
    ...(meta.encryptionPublicKeyPem !== undefined
      ? { encryptionPublicKeyPem: meta.encryptionPublicKeyPem }
      : {}),
    daemonVersion,
    resources: meta.resources,
    drivers: meta.drivers ?? [],
    transports: meta.transports ?? [],
    workspaces: meta.workspaces ?? [],
    maxAllowedMode: policies?.maxAllowedMode ?? 'bridged',
    ...(policies?.unrestrictedTurbo !== undefined
      ? { unrestrictedTurbo: policies.unrestrictedTurbo }
      : {}),
    ...(policies?.allowArbitraryCwd !== undefined
      ? { allowArbitraryCwd: policies.allowArbitraryCwd }
      : {}),
    ...(policies?.defaultMode !== undefined ? { defaultMode: policies.defaultMode } : {}),
    ...(policies?.enrollmentEnabled !== undefined
      ? { enrollmentEnabled: policies.enrollmentEnabled }
      : {}),
    ...(policies?.ownerEmail !== undefined ? { ownerEmail: policies.ownerEmail } : {}),
    ...(policies?.turboRequiresStepUp !== undefined
      ? { turboRequiresStepUp: policies.turboRequiresStepUp }
      : {}),
    ...(policies?.inboundA2a !== undefined ? { inboundA2a: policies.inboundA2a } : {}),
    activeSessions: load?.activeSessions ?? 0,
    pendingCreations: load?.pendingCreations ?? 0,
    ...(load?.cpuPercent !== undefined ? { cpuPercent: load.cpuPercent } : {}),
    ...(load?.diskTotalBytes !== undefined ? { diskTotalBytes: load.diskTotalBytes } : {}),
    ...(load?.diskFreeBytes !== undefined ? { diskFreeBytes: load.diskFreeBytes } : {}),
    ...(load?.daemonUptimeSec !== undefined ? { daemonUptimeSec: load.daemonUptimeSec } : {}),
    ...(load?.daemonPid !== undefined ? { daemonPid: load.daemonPid } : {}),
    ...(load?.serviceStatus !== undefined ? { serviceStatus: load.serviceStatus } : {}),
    ...(policies?.remoteAdminStatus !== undefined
      ? { remoteAdminStatus: policies.remoteAdminStatus }
      : {}),
    ...(policies?.agentControlPolicy !== undefined
      ? { agentControlPolicy: policies.agentControlPolicy }
      : {}),
    ...(policies?.updateChannel !== undefined ? { updateChannel: policies.updateChannel } : {}),
    ...(policies?.autoUpdateEnabled !== undefined
      ? { autoUpdateEnabled: policies.autoUpdateEnabled }
      : {}),
    ...(meta.transportDiagnostics !== undefined
      ? { transportDiagnostics: meta.transportDiagnostics }
      : {}),
    issuedAt,
    ...(signature !== undefined ? { signature } : {}),
  };

  const validated = HostCardSchema.safeParse(candidate);
  return validated.success ? (validated.data as HostCard) : null;
}

// ---------------------------------------------------------------------------
// Relay / Local-Attach JSON-RPC A2A v1.0 Transport
// ---------------------------------------------------------------------------

export interface RelayA2aRequestOptions {
  readonly requestId?: string | undefined;
  readonly lease?: CapabilityLease | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly timeoutMs?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly onOpen?: (() => void) | undefined;
}

export interface RelayA2aChannel {
  sendA2aRequest<TResult = unknown>(
    method: string,
    params: Record<string, unknown>,
    opts?: RelayA2aRequestOptions,
  ): Promise<TResult>;
  streamA2aRequest(
    method: string,
    params: Record<string, unknown>,
    opts?: RelayA2aRequestOptions,
  ): AsyncGenerator<unknown, void, undefined>;
}

function buildRelayHeaders(options?: RequestOptions): Record<string, string> {
  const headers: Record<string, string> = {};
  if (options?.serviceParameters) {
    for (const [k, v] of Object.entries(options.serviceParameters)) {
      headers[k] = v;
    }
  }
  const hasVersion = Object.keys(headers).some(
    (k) => k.toLowerCase() === A2A_VERSION_HEADER.toLowerCase(),
  );
  if (!hasVersion) {
    headers[A2A_VERSION_HEADER] = A2A_PROTOCOL_VERSION;
  }
  return headers;
}

function toJsonRpcErrorEnvelope(
  id: string | number | null,
  rawError: unknown,
): JsonRpcErrorEnvelope | null {
  if (!isPlainRecord(rawError)) return null;
  const code = rawError['code'];
  const message = rawError['message'];
  if (typeof code !== 'number' || typeof message !== 'string') return null;
  const data = rawError['data'];
  const error: JsonRpcErrorEnvelope['error'] = { code, message };
  if (Array.isArray(data)) {
    error.data = data as Array<Record<string, unknown>>;
  } else if (isPlainRecord(data)) {
    error.data = data;
  }
  return {
    jsonrpc: '2.0',
    id,
    error,
  };
}

function unwrapStreamPayload(raw: unknown): unknown {
  if (isPlainRecord(raw) && raw['jsonrpc'] === '2.0') {
    if ('error' in raw && raw['error'] !== undefined) {
      const id =
        typeof raw['id'] === 'string' || typeof raw['id'] === 'number' ? raw['id'] : null;
      const env = toJsonRpcErrorEnvelope(id, raw['error']);
      if (env) throw fromJsonRpcErrorResponse(env);
    }
    if ('result' in raw) {
      return raw['result'];
    }
  }
  return raw;
}

function toRecordParams(value: unknown): Record<string, unknown> {
  return isPlainRecord(value) ? value : {};
}

/**
 * `@a2a-js/sdk/client` `Transport` implementing strict A2A v1.0 JSON-RPC 2.0 over a
 * `RelayA2aChannel` (such as `RelayWssTransportAdapter` using `rpc_req` / `rpc_res` /
 * `rpc_stream_chunk` / `rpc_stream_end`, or `LocalHostAttachClient` over NDJSON IPC).
 */
export class RelayJsonRpcA2aTransport implements Transport {
  readonly #channel: RelayA2aChannel;
  readonly #defaultLease?: CapabilityLease | undefined;

  constructor(channel: RelayA2aChannel, opts?: { readonly lease?: CapabilityLease | undefined }) {
    this.#channel = channel;
    this.#defaultLease = opts?.lease;
  }

  get protocolName(): string {
    return 'JSONRPC';
  }

  get protocolVersion(): string {
    return A2A_PROTOCOL_VERSION;
  }

  async callRawJsonRpc<T = unknown>(
    method: string,
    params: Record<string, unknown>,
    opts: RelayA2aRequestOptions = {},
  ): Promise<T> {
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    const hasVersion = Object.keys(headers).some(
      (k) => k.toLowerCase() === A2A_VERSION_HEADER.toLowerCase(),
    );
    if (!hasVersion) {
      headers[A2A_VERSION_HEADER] = A2A_PROTOCOL_VERSION;
    }
    const lease = opts.lease ?? this.#defaultLease;
    return this.#channel.sendA2aRequest<T>(method, params, {
      ...opts,
      headers,
      ...(lease !== undefined ? { lease } : {}),
    });
  }

  async *streamRawJsonRpc(
    method: string,
    params: Record<string, unknown>,
    opts: RelayA2aRequestOptions = {},
  ): AsyncGenerator<unknown, void, undefined> {
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    const hasVersion = Object.keys(headers).some(
      (k) => k.toLowerCase() === A2A_VERSION_HEADER.toLowerCase(),
    );
    if (!hasVersion) {
      headers[A2A_VERSION_HEADER] = A2A_PROTOCOL_VERSION;
    }
    const lease = opts.lease ?? this.#defaultLease;
    for await (const chunk of this.#channel.streamA2aRequest(method, params, {
      ...opts,
      headers,
      ...(lease !== undefined ? { lease } : {}),
    })) {
      yield unwrapStreamPayload(chunk);
    }
  }

  #requestOpts(options?: RequestOptions): RelayA2aRequestOptions {
    const headers = buildRelayHeaders(options);
    let lease: CapabilityLease | undefined;
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === 'x-ag-lease' && v.trim().length > 0) {
        lease = decodeLeaseHeader(v);
        break;
      }
    }
    return {
      headers,
      ...(lease !== undefined ? { lease } : {}),
      ...(options?.signal !== undefined ? { signal: options.signal } : {}),
    };
  }

  async getExtendedAgentCard(
    params: GetExtendedAgentCardRequest,
    options?: RequestOptions,
  ): Promise<AgentCard> {
    const res = await this.callRawJsonRpc(
      'GetExtendedAgentCard',
      toRecordParams(GetExtendedAgentCardRequest.toJSON(params)),
      this.#requestOpts(options),
    );
    return AgentCard.fromJSON(res);
  }

  async sendMessage(
    params: SendMessageRequest,
    options?: RequestOptions,
  ): Promise<SendMessageResult> {
    const res = await this.callRawJsonRpc(
      'SendMessage',
      toRecordParams(SendMessageRequest.toJSON(params)),
      this.#requestOpts(options),
    );
    const parsed = SendMessageResponse.fromJSON(res);
    if (!parsed.payload) {
      throw new Error('Invalid A2A SendMessageResponse: missing payload.');
    }
    return parsed.payload.value;
  }

  async *sendMessageStream(
    params: SendMessageRequest,
    options?: RequestOptions,
  ): AsyncGenerator<StreamResponse, void, undefined> {
    for await (const item of this.streamRawJsonRpc(
      'SendStreamingMessage',
      toRecordParams(SendMessageRequest.toJSON(params)),
      this.#requestOpts(options),
    )) {
      yield StreamResponse.fromJSON(item);
    }
  }

  async createTaskPushNotificationConfig(
    params: TaskPushNotificationConfig,
    options?: RequestOptions,
  ): Promise<TaskPushNotificationConfig> {
    const res = await this.callRawJsonRpc(
      'CreateTaskPushNotificationConfig',
      toRecordParams(TaskPushNotificationConfig.toJSON(params)),
      this.#requestOpts(options),
    );
    return TaskPushNotificationConfig.fromJSON(res);
  }

  async getTaskPushNotificationConfig(
    params: GetTaskPushNotificationConfigRequest,
    options?: RequestOptions,
  ): Promise<TaskPushNotificationConfig> {
    const res = await this.callRawJsonRpc(
      'GetTaskPushNotificationConfig',
      toRecordParams(GetTaskPushNotificationConfigRequest.toJSON(params)),
      this.#requestOpts(options),
    );
    return TaskPushNotificationConfig.fromJSON(res);
  }

  async listTaskPushNotificationConfig(
    params: ListTaskPushNotificationConfigsRequest,
    options?: RequestOptions,
  ): Promise<ListTaskPushNotificationConfigsResponse> {
    const res = await this.callRawJsonRpc(
      'ListTaskPushNotificationConfigs',
      toRecordParams(ListTaskPushNotificationConfigsRequest.toJSON(params)),
      this.#requestOpts(options),
    );
    return ListTaskPushNotificationConfigsResponse.fromJSON(res);
  }

  async deleteTaskPushNotificationConfig(
    params: DeleteTaskPushNotificationConfigRequest,
    options?: RequestOptions,
  ): Promise<void> {
    await this.callRawJsonRpc(
      'DeleteTaskPushNotificationConfig',
      toRecordParams(DeleteTaskPushNotificationConfigRequest.toJSON(params)),
      this.#requestOpts(options),
    );
  }

  async getTask(params: GetTaskRequest, options?: RequestOptions): Promise<Task> {
    const res = await this.callRawJsonRpc(
      'GetTask',
      toRecordParams(GetTaskRequest.toJSON(params)),
      this.#requestOpts(options),
    );
    return Task.fromJSON(res);
  }

  async cancelTask(params: CancelTaskRequest, options?: RequestOptions): Promise<Task> {
    const res = await this.callRawJsonRpc(
      'CancelTask',
      toRecordParams(CancelTaskRequest.toJSON(params)),
      this.#requestOpts(options),
    );
    return Task.fromJSON(res);
  }

  async listTasks(params: ListTasksRequest, options?: RequestOptions): Promise<ListTasksResponse> {
    const res = await this.callRawJsonRpc(
      'ListTasks',
      toRecordParams(ListTasksRequest.toJSON(params)),
      this.#requestOpts(options),
    );
    return ListTasksResponse.fromJSON(res);
  }

  async *resubscribeTask(
    params: SubscribeToTaskRequest,
    options?: RequestOptions,
  ): AsyncGenerator<StreamResponse, void, undefined> {
    for await (const item of this.streamRawJsonRpc(
      'SubscribeToTask',
      toRecordParams(SubscribeToTaskRequest.toJSON(params)),
      this.#requestOpts(options),
    )) {
      yield StreamResponse.fromJSON(item);
    }
  }
}

// ---------------------------------------------------------------------------
// Normalizing gRPC TransportFactory Wrapper (strips https:// scheme -> host:port)
// ---------------------------------------------------------------------------

class FleetGrpcTransportFactory implements TransportFactory {
  readonly #inner: GrpcTransportFactory;

  constructor(credentials: grpc.ChannelCredentials, timeoutMs?: number) {
    this.#inner = new GrpcTransportFactory({
      grpcChannelCredentials: credentials,
      ...(timeoutMs !== undefined && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? { grpcCallOptions: {} }
        : {}),
    });
  }

  get protocolName(): string {
    return 'GRPC';
  }

  async create(url: string, agentCard: AgentCard): Promise<Transport> {
    let target = url.trim();
    if (/^https?:\/\//i.test(target)) {
      const parsed = new URL(target);
      const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
      target = `${parsed.hostname}:${port}`;
    }
    return this.#inner.create(target, agentCard);
  }
}

class IpSafeSslChannelCredentials extends grpc.ChannelCredentials {
  readonly #base: grpc.ChannelCredentials;

  constructor(base: grpc.ChannelCredentials) {
    super();
    this.#base = base;
  }

  override compose(callCredentials: grpc.CallCredentials): grpc.ChannelCredentials {
    return new IpSafeSslChannelCredentials(this.#base.compose(callCredentials));
  }

  override _isSecure(): boolean {
    return this.#base._isSecure();
  }

  override _equals(other: grpc.ChannelCredentials): boolean {
    return other instanceof IpSafeSslChannelCredentials && this.#base._equals(other.#base);
  }

  override _createSecureConnector(
    ...args: Parameters<grpc.ChannelCredentials['_createSecureConnector']>
  ): ReturnType<grpc.ChannelCredentials['_createSecureConnector']> {
    const inner = this.#base._createSecureConnector(...args);
    const connOpts = (inner as { connectionOptions?: { servername?: string } }).connectionOptions;
    if (
      connOpts &&
      typeof connOpts.servername === 'string' &&
      isIP(connOpts.servername.replace(/^\[|\]$/g, '')) !== 0
    ) {
      delete connOpts.servername;
    }
    return inner;
  }
}

function buildGrpcChannelCredentials(opts: {
  readonly caPem?: string | Buffer | undefined;
  readonly clientCertPem?: string | Buffer | undefined;
  readonly clientKeyPem?: string | Buffer | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly targetHostId: string;
}): grpc.ChannelCredentials | null {
  // Never create an insecure or unverified gRPC channel. For CA-less pinned-pop mode,
  // Node TLS skips checkServerIdentity when rejectUnauthorized=false, so stick to
  // JSONRPC / HTTP+JSON backed by createGuardedA2aFetch's cork() fingerprint pinning.
  if (opts.tlsMode === 'pinned-pop') {
    return null;
  }
  const rootCerts = toBuffer(opts.caPem);
  const clientKey = opts.tlsMode === 'mtls' || opts.tlsMode === undefined ? toBuffer(opts.clientKeyPem) : null;
  const clientCert = opts.tlsMode === 'mtls' || opts.tlsMode === undefined ? toBuffer(opts.clientCertPem) : null;
  if (opts.tlsMode === 'mtls' && !rootCerts) {
    return null;
  }

  const expectedFp = opts.certFingerprintSha256
    ? normalizeCertFingerprintSha256(opts.certFingerprintSha256)
    : undefined;

  if (expectedFp) {
    return new IpSafeSslChannelCredentials(
      grpc.credentials.createSsl(rootCerts, clientKey, clientCert, {
        checkServerIdentity: (_hostname: string, cert: PeerCertificate) => {
          const actual = extractCertSha256Hex(cert);
          if (!actual || !timingSafeEqualStrings(actual, expectedFp)) {
            return new Error(
              `gRPC TLS certificate fingerprint mismatch for "${opts.targetHostId}": expected ${expectedFp}, got ${actual ?? 'none'}.`,
            );
          }
          return undefined;
        },
      }),
    );
  }
  return new IpSafeSslChannelCredentials(
    grpc.credentials.createSsl(rootCerts, clientKey, clientCert),
  );
}

// ---------------------------------------------------------------------------
// A2aFleetClient
// ---------------------------------------------------------------------------

export interface A2aFleetClientOptions {
  readonly baseUrl?: string | undefined;
  readonly targetHostId: string;
  readonly expectedPublicKeyPem?: string | undefined;
  readonly popIdentity?: { readonly hostId: string; readonly privateKeyPem: string } | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly caPem?: string | Buffer | undefined;
  readonly clientCertPem?: string | Buffer | undefined;
  readonly clientKeyPem?: string | Buffer | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly lease?: CapabilityLease | undefined;
  readonly timeoutMs?: number | undefined;
  readonly preferredBindings?: readonly A2aProtocolBinding[] | undefined;
  readonly allowInsecureLoopbackHttp?: boolean | undefined;
  readonly baseFetch?: typeof fetch | undefined;
  readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
  readonly relayTransport?: RelayJsonRpcA2aTransport | undefined;
  readonly grpcChannelCredentials?: grpc.ChannelCredentials | undefined;
}

export interface A2aConnectAndVerifyOptions {
  readonly expectedPublicKeyPem?: string | undefined;
  readonly expectedHostId?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly skipSameOriginCheck?: boolean | undefined;
}

export interface A2aConnectAndVerifyResult {
  readonly agentCard: AgentCard;
  readonly agentCardJson: Record<string, unknown>;
  readonly binding: A2aProtocolBinding;
  readonly hostCard: HostCard | null;
  readonly verifiedKid?: string | undefined;
}

export interface A2aCallOptions {
  readonly lease?: CapabilityLease | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly requestId?: string | undefined;
  readonly extensions?: readonly string[] | undefined;
  readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
  readonly onOpen?: (() => void) | undefined;
}

function combineAbortSignal(
  callerSignal: AbortSignal | undefined,
  timeoutMs: number | undefined,
): AbortSignal | undefined {
  const timeoutSignal =
    timeoutMs !== undefined && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? AbortSignal.timeout(timeoutMs)
      : undefined;
  if (callerSignal && timeoutSignal) {
    return AbortSignal.any([callerSignal, timeoutSignal]);
  }
  return callerSignal ?? timeoutSignal;
}

function stripEnvelopeKeysForStrictExtension(
  params: Record<string, unknown>,
  optsLease: CapabilityLease | undefined,
  optsRequestId: string | undefined,
): {
  readonly cleanParams: Record<string, unknown>;
  readonly lease?: CapabilityLease | undefined;
  readonly requestId?: string | undefined;
} {
  const cleanParams: Record<string, unknown> = {};
  let extractedLease = optsLease;
  let extractedRequestId = optsRequestId;
  for (const [key, value] of Object.entries(params)) {
    if (key === 'lease') {
      if (extractedLease === undefined && isPlainRecord(value)) {
        extractedLease = value as unknown as CapabilityLease;
      }
      continue;
    }
    if (key === 'requestId') {
      if (extractedRequestId === undefined && typeof value === 'string' && value.length > 0) {
        extractedRequestId = value;
      }
      continue;
    }
    if (value !== undefined) {
      cleanParams[key] = value;
    }
  }
  return {
    cleanParams,
    ...(extractedLease !== undefined ? { lease: extractedLease } : {}),
    ...(extractedRequestId !== undefined ? { requestId: extractedRequestId } : {}),
  };
}

/**
 * Strict A2A v1.0 fleet client wrapping `@a2a-js/sdk/client` (`ClientFactory`,
 * `DefaultAgentCardResolver`, `JsonRpcTransportFactory`, `RestTransportFactory`) and
 * `GrpcTransportFactory` (for pure `lf.a2a.v1.A2AService` core calls), paired with
 * `createGuardedA2aFetch` for SSRF protection, UTF-8 byte caps, `cork()` TLS pinning,
 * mTLS, and Ed25519 PoP.
 *
 * All `ag.*` Method Extensions are sent strictly to `:8443` `POST /a2a` (JSON-RPC 2.0)
 * with `A2A-Version: 1.0` and `A2A-Extensions: <extensionUri>` — never to `:8444` gRPC.
 */
export class A2aFleetClient {
  readonly #opts: A2aFleetClientOptions;
  readonly #baseUrl: URL | null;
  readonly #a2aRpcUrl: string | null;
  readonly #guardedFetch: typeof fetch | null;
  readonly #relayTransport: RelayJsonRpcA2aTransport | null;
  readonly #clientFactory: ClientFactory | null;
  readonly #clientConfig: ClientConfig;

  #client: Client | null = null;
  #agentCard: AgentCard | undefined;
  #agentCardJson: Record<string, unknown> | undefined;
  #activeBinding: A2aProtocolBinding | undefined;

  constructor(opts: A2aFleetClientOptions) {
    this.#opts = opts;
    this.#relayTransport = opts.relayTransport ?? null;

    if (!this.#relayTransport && !opts.baseUrl) {
      throw new Error('A2aFleetClient requires either baseUrl or relayTransport.');
    }

    const grpcPopInterceptor: CallInterceptor = {
      before: async (args: BeforeArgs) => {
        if (this.#activeBinding !== 'GRPC' || !this.#opts.popIdentity || !args.input) {
          return;
        }
        const rpcName = CLIENT_METHOD_TO_GRPC_RPC[args.input.method];
        if (!rpcName) return;
        const popHeaders = signHttpPopHeaders({
          method: 'POST',
          pathAndQuery: `/lf.a2a.v1.A2AService/${rpcName}`,
          targetHostId: this.#opts.targetHostId,
          peerHostId: this.#opts.popIdentity.hostId,
          privateKeyPem: this.#opts.popIdentity.privateKeyPem,
        });
        const existing = args.options?.serviceParameters ?? {};
        const merged: Record<string, string> = { ...existing };
        for (const [k, v] of Object.entries(popHeaders)) {
          merged[k.toLowerCase()] = v;
        }
        if (this.#opts.lease && !Object.keys(merged).some((k) => k.toLowerCase() === 'x-ag-lease')) {
          merged['x-ag-lease'] = encodeLeaseHeader(this.#opts.lease);
        }
        args.options = {
          ...(args.options ?? {}),
          serviceParameters: merged,
        };
      },
      after: async () => {
        // no-op
      },
    };

    this.#clientConfig = {
      polling: true,
      acceptedOutputModes: ['text/plain', 'application/json'],
      interceptors: [grpcPopInterceptor],
    };

    if (opts.baseUrl) {
      const parsed = new URL(opts.baseUrl);
      this.#baseUrl = parsed;
      this.#a2aRpcUrl = new URL('/a2a', parsed).toString();
      const allowHttp = opts.allowInsecureLoopbackHttp ?? parsed.protocol === 'http:';
      const guardedFetch = createGuardedA2aFetch({
        allowInsecureLoopbackHttp: allowHttp,
        allowedOrigin: parsed.origin,
        targetHostId: opts.targetHostId,
        timeoutMs: opts.timeoutMs ?? DEFAULT_A2A_FETCH_TIMEOUT_MS,
        ...(opts.baseFetch !== undefined ? { baseFetch: opts.baseFetch } : {}),
        ...(opts.extraHeaders !== undefined ? { extraHeaders: opts.extraHeaders } : {}),
        ...(opts.certFingerprintSha256 !== undefined
          ? { certFingerprintSha256: opts.certFingerprintSha256 }
          : {}),
        ...(opts.caPem !== undefined ? { caPem: opts.caPem } : {}),
        ...(opts.clientCertPem !== undefined ? { clientCertPem: opts.clientCertPem } : {}),
        ...(opts.clientKeyPem !== undefined ? { clientKeyPem: opts.clientKeyPem } : {}),
        ...(opts.tlsMode !== undefined ? { tlsMode: opts.tlsMode } : {}),
        ...(opts.popIdentity !== undefined ? { popIdentity: opts.popIdentity } : {}),
        ...(opts.lease !== undefined ? { lease: opts.lease } : {}),
      });
      this.#guardedFetch = guardedFetch;

      const transports: TransportFactory[] = [
        new JsonRpcTransportFactory({ fetchImpl: guardedFetch }),
        new RestTransportFactory({ fetchImpl: guardedFetch }),
      ];

      if (parsed.protocol === 'https:') {
        const grpcCreds =
          opts.grpcChannelCredentials ??
          buildGrpcChannelCredentials({
            caPem: opts.caPem,
            clientCertPem: opts.clientCertPem,
            clientKeyPem: opts.clientKeyPem,
            certFingerprintSha256: opts.certFingerprintSha256,
            tlsMode: opts.tlsMode,
            targetHostId: opts.targetHostId,
          });
        if (grpcCreds) {
          transports.push(new FleetGrpcTransportFactory(grpcCreds, opts.timeoutMs));
        }
      }

      const registeredNames = new Set(transports.map((t) => t.protocolName.toUpperCase()));
      const preferred = opts.preferredBindings?.filter((b) => registeredNames.has(b));

      this.#clientFactory = new ClientFactory({
        transports,
        cardResolver: new DefaultAgentCardResolver({ fetchImpl: guardedFetch }),
        clientConfig: this.#clientConfig,
        ...(preferred && preferred.length > 0 ? { preferredTransports: [...preferred] } : {}),
      });
    } else {
      this.#baseUrl = null;
      this.#a2aRpcUrl = null;
      this.#guardedFetch = null;
      this.#clientFactory = null;
    }
  }

  get sdkClient(): Client | null {
    return this.#client;
  }

  get verifiedAgentCard(): AgentCard | undefined {
    return this.#agentCard;
  }

  get verifiedAgentCardJson(): Record<string, unknown> | undefined {
    return this.#agentCardJson;
  }

  get activeBinding(): A2aProtocolBinding | undefined {
    return this.#activeBinding;
  }

  get guardedFetch(): typeof fetch | undefined {
    return this.#guardedFetch ?? undefined;
  }

  /**
   * Releases any underlying transport handle (e.g. an open gRPC HTTP/2 client channel).
   */
  close(): void {
    const transport = (
      this.#client as {
        transport?: {
          grpcClient?: { close?: () => void };
          base?: { grpcClient?: { close?: () => void } };
        };
      } | null
    )?.transport;
    try {
      transport?.grpcClient?.close?.();
      transport?.base?.grpcClient?.close?.();
    } catch {
      // ignore close errors during teardown
    }
    this.#client = null;
  }

  /**
   * Fetches and verifies the minimal public `AgentCard` at `GET /.well-known/agent-card.json`.
   */
  async fetchPublicAgentCard(opts: A2aConnectAndVerifyOptions = {}): Promise<{
    readonly agentCard: AgentCard;
    readonly agentCardJson: Record<string, unknown>;
    readonly verifiedKid?: string | undefined;
  }> {
    if (!this.#guardedFetch || !this.#baseUrl) {
      throw new UnsupportedOperationError(
        'Public AgentCard HTTP fetch is not available on a relay-only A2aFleetClient.',
      );
    }
    const cardUrl = new URL(`/${AGENT_CARD_PATH}`, this.#baseUrl).toString();
    const signal = combineAbortSignal(opts.signal, opts.timeoutMs ?? this.#opts.timeoutMs);
    const res = await this.#guardedFetch(cardUrl, {
      method: 'GET',
      headers: {
        Accept: JSON_CONTENT_TYPE,
        [A2A_VERSION_HEADER]: A2A_PROTOCOL_VERSION,
      },
      ...(signal !== undefined ? { signal } : {}),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new A2aHttpError(res.status, res.statusText, text, 'GET /.well-known/agent-card.json');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new A2aHttpError(res.status, res.statusText, text, 'GET /.well-known/agent-card.json');
    }
    if (!isPlainRecord(parsed)) {
      throw new AgentCardVerificationError(
        opts.expectedHostId ?? this.#opts.targetHostId,
        'Public AgentCard response is not a JSON object.',
      );
    }
    const expectedHostId = opts.expectedHostId ?? this.#opts.targetHostId;
    const expectedPubKey = opts.expectedPublicKeyPem ?? this.#opts.expectedPublicKeyPem;
    const check = await verifyFleetAgentCard(parsed, expectedPubKey || undefined, expectedHostId);
    if (!check.valid) {
      throw new AgentCardVerificationError(
        expectedHostId,
        check.reason ?? 'JWS signature verification failed.',
      );
    }
    return {
      agentCard: parseAgentCardJson(parsed),
      agentCardJson: parsed,
      ...(check.kid !== undefined ? { verifiedKid: check.kid } : {}),
    };
  }

  /**
   * Calls `GetExtendedAgentCard` on `POST /a2a` (or over `relayTransport`) with
   * `A2A-Version: 1.0` and `A2A-Extensions: AG_A2A_EXT.HOST_TELEMETRY`, verifies the
   * raw wire ProtoJSON `AgentCard` via `verifyFleetAgentCard`, validates same-origin
   * `supportedInterfaces[]` (allowing same-host `:8444` gRPC), constructs the SDK `Client`
   * for the preferred binding, and projects `HostCard` from `HOST_TELEMETRY` metadata.
   */
  async connectAndVerifyCard(
    opts: A2aConnectAndVerifyOptions = {},
  ): Promise<A2aConnectAndVerifyResult> {
    const expectedHostId = opts.expectedHostId ?? this.#opts.targetHostId;
    const expectedPubKey = (opts.expectedPublicKeyPem ?? this.#opts.expectedPublicKeyPem) || undefined;
    const timeoutMs = opts.timeoutMs ?? this.#opts.timeoutMs ?? DEFAULT_A2A_FETCH_TIMEOUT_MS;

    const rawCard = await this.#postRawJsonRpc<unknown>(
      'GetExtendedAgentCard',
      { tenant: '' },
      {
        [A2A_VERSION_HEADER]: A2A_PROTOCOL_VERSION,
        [HTTP_EXTENSION_HEADER]: AG_A2A_EXT.HOST_TELEMETRY,
      },
      {
        timeoutMs,
        ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
      },
    );

    if (!isPlainRecord(rawCard)) {
      throw new AgentCardVerificationError(
        expectedHostId,
        'GetExtendedAgentCard did not return a JSON object.',
      );
    }

    const verifyRes = await verifyFleetAgentCard(rawCard, expectedPubKey, expectedHostId || undefined);
    if (!verifyRes.valid) {
      throw new AgentCardVerificationError(
        expectedHostId || 'unknown',
        verifyRes.reason ?? 'JWS signature verification failed.',
      );
    }

    let safeCardJson = rawCard;
    if (this.#baseUrl && !opts.skipSameOriginCheck) {
      const filtered = filterSafeAgentCardInterfaces(this.#baseUrl, rawCard, {
        allowGrpcSameHost: true,
        ignoreUnselectedCrossHostGrpc: true,
        preferredBindings: this.#opts.preferredBindings,
        allowInsecureLoopbackHttp:
          this.#opts.allowInsecureLoopbackHttp ?? this.#baseUrl.protocol === 'http:',
      });
      safeCardJson = filtered.card;
    }

    const agentCard = parseAgentCardJson(safeCardJson);
    let binding: A2aProtocolBinding;
    let client: Client;

    if (this.#relayTransport) {
      binding = 'JSONRPC';
      this.#activeBinding = binding;
      client = new Client(this.#relayTransport, agentCard, this.#clientConfig);
    } else if (this.#clientFactory && this.#a2aRpcUrl && this.#guardedFetch) {
      const hasInterfaces = Array.isArray(agentCard.supportedInterfaces) && agentCard.supportedInterfaces.length > 0;
      if (hasInterfaces) {
        try {
          client = await this.#clientFactory.createFromAgentCard(agentCard);
          binding = normalizeA2aProtocolBinding(client.transport.protocolName) ?? 'JSONRPC';
        } catch {
          const fallbackTransport = await new JsonRpcTransportFactory({
            fetchImpl: this.#guardedFetch,
          }).create(this.#a2aRpcUrl, agentCard);
          client = new Client(fallbackTransport, agentCard, this.#clientConfig);
          binding = 'JSONRPC';
        }
      } else {
        const fallbackTransport = await new JsonRpcTransportFactory({
          fetchImpl: this.#guardedFetch,
        }).create(this.#a2aRpcUrl, agentCard);
        client = new Client(fallbackTransport, agentCard, this.#clientConfig);
        binding = selectPreferredA2aBinding(rawCard, this.#opts.preferredBindings);
      }
      this.#activeBinding = binding;
    } else {
      throw new Error('A2aFleetClient is missing both relayTransport and HTTP client factory.');
    }

    this.#client = client;
    this.#agentCard = agentCard;
    this.#agentCardJson = rawCard;

    const hostCard = extractHostCardFromAgentCard(rawCard, expectedPubKey);
    if (hostCard && expectedHostId && hostCard.hostId !== expectedHostId) {
      throw new AgentCardVerificationError(
        expectedHostId,
        `AgentCard host-telemetry hostId "${hostCard.hostId}" does not match expected "${expectedHostId}".`,
      );
    }

    return {
      agentCard,
      agentCardJson: rawCard,
      binding,
      hostCard,
      ...(verifyRes.kid !== undefined ? { verifiedKid: verifyRes.kid } : {}),
    };
  }

  #buildRequestOptions(opts: A2aCallOptions = {}): RequestOptions {
    const updates = [withA2AVersion(A2A_PROTOCOL_VERSION)];
    if (opts.extensions && opts.extensions.length > 0) {
      updates.push(withA2AExtensions(...opts.extensions));
    }
    const serviceParameters = ServiceParameters.create(...updates);
    if (opts.lease) {
      const leaseHeaderName = this.#activeBinding === 'GRPC' ? 'x-ag-lease' : 'X-AG-Lease';
      serviceParameters[leaseHeaderName] = encodeLeaseHeader(opts.lease);
    }
    if (opts.requestId && this.#activeBinding !== 'GRPC') {
      serviceParameters['X-Request-Id'] = opts.requestId;
    }
    if (opts.extraHeaders) {
      for (const [k, v] of Object.entries(opts.extraHeaders)) {
        serviceParameters[this.#activeBinding === 'GRPC' ? k.toLowerCase() : k] = v;
      }
    }
    const signal = combineAbortSignal(opts.signal, opts.timeoutMs ?? this.#opts.timeoutMs);
    return {
      serviceParameters,
      ...(signal !== undefined ? { signal } : {}),
    };
  }

  async #postRawJsonRpc<T = unknown>(
    method: string,
    params: Record<string, unknown>,
    extraHeaders: Readonly<Record<string, string>>,
    opts: {
      readonly lease?: CapabilityLease | undefined;
      readonly signal?: AbortSignal | undefined;
      readonly timeoutMs?: number | undefined;
      readonly requestId?: string | undefined;
    } = {},
  ): Promise<T> {
    const headers: Record<string, string> = {
      [A2A_VERSION_HEADER]: A2A_PROTOCOL_VERSION,
      ...extraHeaders,
    };
    const requestId = opts.requestId || randomUUID();
    if (opts.lease) {
      headers['X-AG-Lease'] = encodeLeaseHeader(opts.lease);
    }

    if (this.#relayTransport) {
      return this.#relayTransport.callRawJsonRpc<T>(method, params, {
        requestId,
        headers,
        ...(opts.lease !== undefined ? { lease: opts.lease } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
        ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
      });
    }

    if (!this.#guardedFetch || !this.#a2aRpcUrl) {
      throw new Error('A2aFleetClient HTTP endpoint is not configured.');
    }

    headers['Content-Type'] = JSON_CONTENT_TYPE;
    headers['Accept'] = JSON_CONTENT_TYPE;
    headers['X-Request-Id'] = requestId;

    const signal = combineAbortSignal(opts.signal, opts.timeoutMs ?? this.#opts.timeoutMs);
    const res = await this.#guardedFetch(this.#a2aRpcUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: requestId,
        method,
        params,
      }),
      ...(signal !== undefined ? { signal } : {}),
    });

    const text = await res.text();
    let parsed: unknown;
    let parseOk = false;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
        parseOk = true;
      } catch {
        parseOk = false;
      }
    }

    if (parseOk && isPlainRecord(parsed) && parsed['jsonrpc'] === '2.0' && 'error' in parsed) {
      const envId =
        typeof parsed['id'] === 'string' || typeof parsed['id'] === 'number'
          ? parsed['id']
          : null;
      const env = toJsonRpcErrorEnvelope(envId, parsed['error']);
      if (env) {
        throw fromJsonRpcErrorResponse(env);
      }
    }

    if (!res.ok) {
      throw new A2aHttpError(res.status, res.statusText, text, method);
    }

    if (!parseOk || !isPlainRecord(parsed) || parsed['jsonrpc'] !== '2.0') {
      throw new A2aHttpError(res.status, 'Invalid JSON-RPC response', text, method);
    }
    if (parsed['id'] !== requestId) {
      throw new Error(
        `JSON-RPC response ID mismatch for ${method}: expected "${requestId}", got "${String(parsed['id'])}".`,
      );
    }
    return parsed['result'] as T;
  }

  /**
   * Invokes a core unary A2A v1.0 method via the connected SDK `Client` (or directly
   * via `POST /a2a` / `relayTransport` when called before `connectAndVerifyCard`).
   */
  async invokeCore<T = unknown>(
    method: AgA2aCoreMethod,
    params: Record<string, unknown> | object,
    opts: A2aCallOptions = {},
  ): Promise<T> {
    if (method === 'SendStreamingMessage' || method === 'SubscribeToTask') {
      throw new UnsupportedOperationError(
        `A2A method "${method}" is streaming; use sdkClient.sendMessageStream / resubscribeTask.`,
      );
    }

    const reqOpts = this.#buildRequestOptions(opts);
    const client = this.#client;
    if (client) {
      switch (method) {
        case 'GetExtendedAgentCard':
          return (await client.getAgentCard(reqOpts)) as unknown as T;
        case 'SendMessage':
          return (await client.sendMessage(params as SendMessageRequest, reqOpts)) as unknown as T;
        case 'GetTask':
          return (await client.getTask(params as GetTaskRequest, reqOpts)) as unknown as T;
        case 'ListTasks':
          return (await client.listTasks(params as ListTasksRequest, reqOpts)) as unknown as T;
        case 'CancelTask':
          return (await client.cancelTask(params as CancelTaskRequest, reqOpts)) as unknown as T;
        case 'CreateTaskPushNotificationConfig':
          return (await client.createTaskPushNotificationConfig(
            params as TaskPushNotificationConfig,
            reqOpts,
          )) as unknown as T;
        case 'GetTaskPushNotificationConfig':
          return (await client.getTaskPushNotificationConfig(
            params as GetTaskPushNotificationConfigRequest,
            reqOpts,
          )) as unknown as T;
        case 'ListTaskPushNotificationConfigs':
          return (await client.listTaskPushNotificationConfig(
            params as ListTaskPushNotificationConfigsRequest,
            reqOpts,
          )) as unknown as T;
        case 'DeleteTaskPushNotificationConfig':
          return (await client.deleteTaskPushNotificationConfig(
            params as DeleteTaskPushNotificationConfigRequest,
            reqOpts,
          )) as unknown as T;
      }
    }

    const headers: Record<string, string> = { ...(opts.extraHeaders ?? {}) };
    if (opts.extensions && opts.extensions.length > 0) {
      headers[HTTP_EXTENSION_HEADER] = opts.extensions.join(', ');
    }
    const wireParams = this.#serializeCoreRequest(method, params);
    const raw = await this.#postRawJsonRpc<unknown>(method, wireParams, headers, opts);
    return this.#deserializeCoreResponse(method, raw) as T;
  }

  #serializeCoreRequest(method: AgA2aCoreMethod, params: object): Record<string, unknown> {
    switch (method) {
      case 'GetExtendedAgentCard':
        return toRecordParams(GetExtendedAgentCardRequest.toJSON(params as GetExtendedAgentCardRequest));
      case 'SendMessage':
        return toRecordParams(SendMessageRequest.toJSON(params as SendMessageRequest));
      case 'GetTask':
        return toRecordParams(GetTaskRequest.toJSON(params as GetTaskRequest));
      case 'ListTasks':
        return toRecordParams(ListTasksRequest.toJSON(params as ListTasksRequest));
      case 'CancelTask':
        return toRecordParams(CancelTaskRequest.toJSON(params as CancelTaskRequest));
      case 'CreateTaskPushNotificationConfig':
        return toRecordParams(TaskPushNotificationConfig.toJSON(params as TaskPushNotificationConfig));
      case 'GetTaskPushNotificationConfig':
        return toRecordParams(
          GetTaskPushNotificationConfigRequest.toJSON(params as GetTaskPushNotificationConfigRequest),
        );
      case 'ListTaskPushNotificationConfigs':
        return toRecordParams(
          ListTaskPushNotificationConfigsRequest.toJSON(
            params as ListTaskPushNotificationConfigsRequest,
          ),
        );
      case 'DeleteTaskPushNotificationConfig':
        return toRecordParams(
          DeleteTaskPushNotificationConfigRequest.toJSON(
            params as DeleteTaskPushNotificationConfigRequest,
          ),
        );
      default:
        return toRecordParams(params);
    }
  }

  #deserializeCoreResponse(method: AgA2aCoreMethod, raw: unknown): unknown {
    switch (method) {
      case 'GetExtendedAgentCard':
        return AgentCard.fromJSON(raw);
      case 'SendMessage': {
        const parsed = SendMessageResponse.fromJSON(raw);
        if (!parsed.payload) {
          throw new Error('Invalid A2A SendMessageResponse: missing payload.');
        }
        return parsed.payload.value;
      }
      case 'GetTask':
      case 'CancelTask':
        return Task.fromJSON(raw);
      case 'ListTasks':
        return ListTasksResponse.fromJSON(raw);
      case 'CreateTaskPushNotificationConfig':
      case 'GetTaskPushNotificationConfig':
        return TaskPushNotificationConfig.fromJSON(raw);
      case 'ListTaskPushNotificationConfigs':
        return ListTaskPushNotificationConfigsResponse.fromJSON(raw);
      case 'DeleteTaskPushNotificationConfig':
        return undefined;
      default:
        return raw;
    }
  }

  /**
   * Invokes an AntiGravity `ag.*` Method Extension strictly over `:8443` `POST /a2a`
   * JSON-RPC 2.0 (or `relayTransport`), always setting `A2A-Version: 1.0` and
   * `A2A-Extensions: desc.extensionUri`. Never routes to `:8444` gRPC.
   */
  async invokeExtension<T = unknown>(
    method: AgA2aExtensionMethod,
    params: Record<string, unknown>,
    opts: A2aCallOptions = {},
  ): Promise<T> {
    const desc = AG_A2A_METHOD_EXTENSION_MAP[method];
    const { cleanParams, lease, requestId } = stripEnvelopeKeysForStrictExtension(
      params,
      opts.lease,
      opts.requestId,
    );
    const extList = [desc.extensionUri, ...(opts.extensions ?? [])];
    const uniqueExts = [...new Set(extList)];
    return this.#postRawJsonRpc<T>(
      method,
      cleanParams,
      { [HTTP_EXTENSION_HEADER]: uniqueExts.join(', ') },
      {
        ...(lease !== undefined ? { lease } : {}),
        ...(requestId !== undefined ? { requestId } : {}),
        ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      },
    );
  }

  /**
   * Streams responses from a streaming `ag.*` Method Extension (e.g. `ag.events/subscribe`)
   * over `POST /a2a` SSE (via `guardedFetch` + `parseSseStream`) or `relayTransport`.
   */
  async *streamExtension<T = unknown>(
    method: AgA2aExtensionMethod,
    params: Record<string, unknown>,
    opts: A2aCallOptions = {},
  ): AsyncGenerator<T, void, undefined> {
    const desc = AG_A2A_METHOD_EXTENSION_MAP[method];
    const { cleanParams, lease, requestId: resolvedReqId } = stripEnvelopeKeysForStrictExtension(
      params,
      opts.lease,
      opts.requestId,
    );
    const requestId = resolvedReqId || randomUUID();
    const extHeader = [...new Set([desc.extensionUri, ...(opts.extensions ?? [])])].join(', ');

    if (this.#relayTransport) {
      for await (const item of this.#relayTransport.streamRawJsonRpc(method, cleanParams, {
        requestId,
        headers: {
          [A2A_VERSION_HEADER]: A2A_PROTOCOL_VERSION,
          [HTTP_EXTENSION_HEADER]: extHeader,
        },
        ...(lease !== undefined ? { lease } : {}),
        ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
        ...(opts.onOpen !== undefined ? { onOpen: opts.onOpen } : {}),
      })) {
        yield item as T;
      }
      return;
    }

    if (!this.#guardedFetch || !this.#a2aRpcUrl) {
      throw new Error('A2aFleetClient HTTP endpoint is not configured.');
    }

    const headers: Record<string, string> = {
      'Content-Type': JSON_CONTENT_TYPE,
      Accept: 'text/event-stream',
      [A2A_VERSION_HEADER]: A2A_PROTOCOL_VERSION,
      [HTTP_EXTENSION_HEADER]: extHeader,
      'X-Request-Id': requestId,
    };
    if (lease) {
      headers['X-AG-Lease'] = encodeLeaseHeader(lease);
    }

    const res = await this.#guardedFetch(this.#a2aRpcUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: requestId,
        method,
        params: cleanParams,
      }),
      ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
    });

    if (!res.ok) {
      const text = await res.text();
      try {
        const parsed = JSON.parse(text) as unknown;
        if (isPlainRecord(parsed) && 'error' in parsed) {
          const env = toJsonRpcErrorEnvelope(requestId, parsed['error']);
          if (env) throw fromJsonRpcErrorResponse(env);
        }
      } catch (inner) {
        if (isJsonRpcError(inner)) throw inner;
      }
      throw new A2aHttpError(res.status, res.statusText, text, method);
    }

    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    if (!contentType.includes('text/event-stream')) {
      const text = await res.text();
      try {
        const parsed = JSON.parse(text) as unknown;
        if (isPlainRecord(parsed) && 'error' in parsed) {
          const env = toJsonRpcErrorEnvelope(requestId, parsed['error']);
          if (env) throw fromJsonRpcErrorResponse(env);
        }
      } catch (inner) {
        if (isJsonRpcError(inner)) throw inner;
      }
      throw new A2aHttpError(
        res.status,
        `Expected text/event-stream for ${method}, got ${contentType || 'none'}`,
        text,
        method,
      );
    }

    opts.onOpen?.();

    for await (const sseEvent of parseSseStream(res, DEFAULT_MAX_SSE_EVENT_BYTES)) {
      if (!sseEvent.data.trim()) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(sseEvent.data);
      } catch {
        continue;
      }
      if (sseEvent.type === 'error') {
        const env = toJsonRpcErrorEnvelope(
          requestId,
          isPlainRecord(parsed) && 'error' in parsed ? parsed['error'] : parsed,
        );
        if (env) throw fromJsonRpcErrorResponse(env);
        throw new RemoteRpcError(`SSE error from ${method}: ${sseEvent.data.slice(0, 512)}`);
      }
      yield unwrapStreamPayload(parsed) as T;
    }
  }

  /**
   * Translates a legacy `RemoteRpcMethods` call into its A2A v1.0 core method or `ag.*`
   * Method Extension and maps the response back to the exact legacy `result` shape.
   */
  async invokeLegacyMapped<M extends keyof RemoteRpcMethods>(
    method: M,
    params: RemoteRpcMethods[M]['params'] | Record<string, unknown>,
    opts?: A2aCallOptions,
  ): Promise<RemoteRpcMethods[M]['result']>;
  async invokeLegacyMapped(
    method: string,
    params: Record<string, unknown>,
    opts?: A2aCallOptions,
  ): Promise<unknown>;
  async invokeLegacyMapped(
    method: string,
    rawParams: unknown,
    opts: A2aCallOptions = {},
  ): Promise<unknown> {
    const params = isPlainRecord(rawParams) ? rawParams : {};

    switch (method) {
      case 'host/card': {
        const res = await this.connectAndVerifyCard({
          ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
          ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
          ...(this.#relayTransport ? { skipSameOriginCheck: true } : {}),
        });
        if (!res.hostCard) {
          throw new UnsupportedOperationError(
            'Extended AgentCard does not include full host-telemetry HostCard fields.',
          );
        }
        return res.hostCard;
      }

      case 'session/create': {
        const requestId =
          opts.requestId ||
          (typeof params['requestId'] === 'string' && params['requestId'] ? params['requestId'] : undefined) ||
          randomUUID();
        const lease =
          opts.lease ?? (isPlainRecord(params['lease']) ? (params['lease'] as unknown as CapabilityLease) : undefined);
        const extensions: string[] = [AG_A2A_EXT.WORKSPACE_ISOLATION];
        if (Array.isArray(params['delegationChain']) && params['delegationChain'].length > 0) {
          extensions.push(AG_A2A_EXT.DELEGATION);
        }
        if (params['swarmContext'] !== undefined || params['swarmBoardBinding'] !== undefined) {
          extensions.push(AG_A2A_EXT.SWARM);
        }
        const promptText = typeof params['prompt'] === 'string' ? params['prompt'] : '';
        const sendReq: SendMessageRequest = {
          tenant: '',
          message: {
            messageId: requestId,
            contextId: '',
            taskId: '',
            role: Role.ROLE_USER,
            parts: promptText.length > 0 ? [ensureA2aPartText(promptText)] : [],
            metadata: undefined,
            extensions,
            referenceTaskIds: [],
          },
          configuration: {
            returnImmediately: false,
            acceptedOutputModes: ['text/plain', 'application/json'],
            taskPushNotificationConfig: undefined,
          },
          metadata: {
            [AG_A2A_EXT.WORKSPACE_ISOLATION]: {
              action: 'create_session',
              ...params,
            },
          },
        };
        const result = await this.invokeCore<SendMessageResult>('SendMessage', sendReq, {
          ...opts,
          ...(lease !== undefined ? { lease } : {}),
          requestId,
          extensions,
        });
        if (!isA2aTask(result)) {
          throw new Error('A2A SendMessage(create_session) returned a Message instead of a Task.');
        }
        if (
          result.status?.state === TaskState.TASK_STATE_FAILED ||
          result.status?.state === TaskState.TASK_STATE_REJECTED
        ) {
          throw throwableFromFailedFleetTask(result, 'session/create');
        }
        const payload = result.metadata?.[AG_A2A_EXT.WORKSPACE_ISOLATION];
        if (!isPlainRecord(payload)) {
          throw new Error(
            'A2A SendMessage(create_session) Task missing workspace-isolation result metadata.',
          );
        }
        return payload;
      }

      case 'session/message': {
        const sessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : '';
        const text = typeof params['message'] === 'string' ? params['message'] : '';
        const mode = params['mode'];
        const requestId =
          opts.requestId ||
          (typeof params['requestId'] === 'string' && params['requestId'] ? params['requestId'] : undefined) ||
          randomUUID();
        const lease =
          opts.lease ?? (isPlainRecord(params['lease']) ? (params['lease'] as unknown as CapabilityLease) : undefined);
        const sendReq: SendMessageRequest = {
          tenant: '',
          message: {
            messageId: requestId,
            contextId: sessionId,
            taskId: sessionId,
            role: Role.ROLE_USER,
            parts: [ensureA2aPartText(text)],
            metadata: undefined,
            extensions: [AG_A2A_EXT.SESSION_CONTROL],
            referenceTaskIds: [],
          },
          configuration: {
            returnImmediately: false,
            acceptedOutputModes: ['text/plain', 'application/json'],
            taskPushNotificationConfig: undefined,
          },
          metadata: {
            [AG_A2A_EXT.SESSION_CONTROL]: {
              ...(mode !== undefined ? { mode } : {}),
              requestId,
            },
          },
        };
        const result = await this.invokeCore<SendMessageResult>('SendMessage', sendReq, {
          ...opts,
          ...(lease !== undefined ? { lease } : {}),
          requestId,
          extensions: [AG_A2A_EXT.SESSION_CONTROL],
        });
        if (!isA2aTask(result)) {
          throw new Error('A2A SendMessage(session/message) returned a Message instead of a Task.');
        }
        if (
          result.status?.state === TaskState.TASK_STATE_FAILED ||
          result.status?.state === TaskState.TASK_STATE_REJECTED
        ) {
          throw throwableFromFailedFleetTask(result, 'session/message');
        }
        const payload = result.metadata?.[AG_A2A_EXT.SESSION_CONTROL];
        if (!isPlainRecord(payload)) {
          throw new Error(
            'A2A SendMessage(session/message) Task missing session-control result metadata.',
          );
        }
        return payload;
      }

      case 'session/get': {
        const sessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : '';
        const getReq: GetTaskRequest = {
          tenant: '',
          id: sessionId,
        };
        const getHeaders: Record<string, string> = { ...(opts.extraHeaders ?? {}) };
        const rawMaxSnapshotBytes = params['maxSnapshotBytes'];
        if (
          typeof rawMaxSnapshotBytes === 'number' &&
          Number.isFinite(rawMaxSnapshotBytes) &&
          rawMaxSnapshotBytes >= 0
        ) {
          getHeaders['x-ag-max-snapshot-bytes'] = String(Math.trunc(rawMaxSnapshotBytes));
        }
        if (params['includePendingApprovals'] === false) {
          getHeaders['x-ag-include-pending-approvals'] = '0';
        }
        const extensions = [AG_A2A_EXT.SESSION_CONTROL];
        const task = await this.invokeCore<Task>('GetTask', getReq, {
          ...opts,
          extensions,
          ...(Object.keys(getHeaders).length > 0 ? { extraHeaders: getHeaders } : {}),
        });
        const meta = task.metadata?.[AG_A2A_EXT.SESSION_CONTROL];
        if (isPlainRecord(meta)) {
          if (isPlainRecord(meta['session']) && !('sessionId' in meta)) {
            return meta['session'];
          }
          return meta;
        }
        throw new Error('A2A GetTask response missing session-control metadata.');
      }

      case 'session/list': {
        const listHeaders: Record<string, string> = {};
        if (params['includeDisposed'] === true) listHeaders['x-ag-include-disposed'] = '1';
        if (params['includeHistory'] === true) listHeaders['x-ag-include-history'] = '1';
        const sessions: RemoteSessionState[] = [];
        let pageToken = '';
        for (let page = 0; page < MAX_LIST_TASKS_PAGES; page += 1) {
          const listReq: ListTasksRequest = {
            tenant: '',
            contextId: '',
            status: TaskState.TASK_STATE_UNSPECIFIED,
            pageToken,
            pageSize: 100,
            statusTimestampAfter: undefined,
          };
          const resp = await this.invokeCore<ListTasksResponse>('ListTasks', listReq, {
            ...opts,
            extensions: [AG_A2A_EXT.SESSION_CONTROL],
            ...(Object.keys(listHeaders).length > 0 ? { extraHeaders: listHeaders } : {}),
          });
          for (const task of resp.tasks) {
            const meta = task.metadata?.[AG_A2A_EXT.SESSION_CONTROL];
            if (isPlainRecord(meta)) {
              if (isPlainRecord(meta['session'])) {
                sessions.push(meta['session'] as unknown as RemoteSessionState);
              } else if (typeof meta['sessionId'] === 'string') {
                sessions.push(meta as unknown as RemoteSessionState);
              }
            }
          }
          if (!resp.nextPageToken) break;
          pageToken = resp.nextPageToken;
        }
        return { sessions };
      }

      case 'session/cancel': {
        const sessionId = typeof params['sessionId'] === 'string' ? params['sessionId'] : '';
        const cancelReq: CancelTaskRequest = {
          tenant: '',
          id: sessionId,
          metadata: params['reason'] !== undefined ? { reason: params['reason'] } : undefined,
        };
        const task = await this.invokeCore<Task>('CancelTask', cancelReq, {
          ...opts,
          extensions: [AG_A2A_EXT.SESSION_CONTROL],
        });
        const meta = task.metadata?.[AG_A2A_EXT.SESSION_CONTROL];
        if (
          isPlainRecord(meta) &&
          (meta['status'] === 'cancelling' || meta['status'] === 'idle') &&
          typeof meta['sessionId'] === 'string'
        ) {
          return meta;
        }
        return {
          status:
            task.status?.state === TaskState.TASK_STATE_CANCELED ? 'cancelling' : 'idle',
          sessionId: sessionId || task.id,
        };
      }

      case 'events/subscribe': {
        throw new UnsupportedOperationError(
          'events/subscribe is a streaming operation; use streamExtension("ag.events/subscribe", ...).',
        );
      }

      default: {
        const agMethod = LEGACY_TO_AG_A2A_METHOD_MAP[method];
        if (!agMethod) {
          throw new UnsupportedOperationError(`No A2A v1.0 mapping defined for RPC "${method}".`);
        }
        return this.invokeExtension(agMethod, params, opts);
      }
    }
  }
}
