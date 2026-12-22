import { randomUUID, X509Certificate } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { isIP } from 'node:net';
import {
  checkServerIdentity as tlsCheckServerIdentity,
  type PeerCertificate,
  type TLSSocket,
} from 'node:tls';
import {
  A2A_PROTOCOL_VERSION,
  AGENT_CARD_PATH,
  Role,
  TaskState,
  taskStateToJSON,
  type AgentCard,
  type Artifact,
  type CancelTaskRequest,
  type GetTaskRequest,
  type Message,
  type Part,
  type SendMessageRequest,
  type SendMessageResult,
  type StreamResponse,
  type Task,
  type TaskArtifactUpdateEvent,
  type TaskStatus,
  type TaskStatusUpdateEvent,
} from '@a2a-js/sdk';
import {
  ClientFactory,
  DefaultAgentCardResolver,
  JsonRpcTransportFactory,
  RestTransportFactory,
  ServiceParameters,
  withA2AVersion,
  type Client,
  type RequestOptions,
  type Transport,
  type TransportFactory,
} from '@a2a-js/sdk/client';
import { GrpcTransportFactory } from '@a2a-js/sdk/client/grpc';
import * as grpc from '@grpc/grpc-js';
import {
  createGuardedA2aFetch,
  createOAuth2ClientCredentialsProvider,
  DEFAULT_A2A_CARD_CACHE_TTL_MS,
  DEFAULT_A2A_FETCH_TIMEOUT_MS,
  DEFAULT_MAX_A2A_JSON_RPC_BYTES,
  DEFAULT_MAX_AGENT_CARD_BYTES,
  DEFAULT_MAX_SSE_EVENT_BYTES,
  ensureA2aPartText,
  filterSafeAgentCardInterfaces,
  normalizeCertFingerprintSha256,
  scrubA2aSecret,
  signHttpPopHeaders,
  timingSafeEqualStrings,
  validateRemoteA2aUrl,
  type A2aProtocolBinding,
  type A2aTargetAuthMode,
  type A2aTargetConfig,
  type DriverCapability,
  type HostDriverProfileDescriptor,
  type HttpsTlsMode,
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
  type DriverPromptAttachment,
  type DriverResumeSessionOpts,
  type DriverSendPromptOpts,
  type DriverSendPromptResult,
  type DriverUpdateControlResult,
  type HostDriver,
  type QueuedTurnRecord,
} from './host-driver.js';

export const A2A_DRIVER_CAPABILITIES = [
  'cancel',
  'diffs',
] as const satisfies readonly DriverCapability[];
export const MAX_AGENT_CARD_BYTES = DEFAULT_MAX_AGENT_CARD_BYTES; // 256 KiB
export const MAX_A2A_SSE_EVENT_BYTES = DEFAULT_MAX_SSE_EVENT_BYTES; // 512 KiB
export const MAX_A2A_JSON_RPC_BYTES = DEFAULT_MAX_A2A_JSON_RPC_BYTES; // 2 MiB
export const MAX_A2A_ERROR_BODY_BYTES = 4 * 1024; // 4 KiB
export const DEFAULT_A2A_TIMEOUT_MS = DEFAULT_A2A_FETCH_TIMEOUT_MS; // 30s

const DEFAULT_POLL_INTERVAL_MS = 100;
const MAX_NON_STREAMING_POLLS = 120;
const MAX_ARGUMENTS_PREVIEW_CHARS = 4096;
const MAX_TOOL_SUMMARY_CHARS = 256;
const MAX_DETAILS_CHARS = 1024;
const MAX_PEM_FILE_BYTES = 1024 * 1024; // 1 MiB
const SKILL_ID_RE = /^[a-zA-Z0-9._-]{1,128}$/;
const DEFAULT_ACCEPTED_OUTPUT_MODES = ['text/plain', 'text/markdown', 'text/x-diff'];

export interface A2aV1TargetTlsOverrides {
  readonly caPath?: string | undefined;
  readonly caPem?: string | Buffer | undefined;
  readonly clientCertPath?: string | undefined;
  readonly clientCertPem?: string | Buffer | undefined;
  readonly clientKeyPath?: string | undefined;
  readonly clientKeyPem?: string | Buffer | undefined;
}

export interface A2aV1DriverTarget extends A2aTargetConfig {
  readonly clientCertPath?: string | undefined;
  readonly clientKeyPath?: string | undefined;
  readonly targetHostId?: string | undefined;
}

export interface A2aV1PopIdentity {
  readonly hostId: string;
  readonly privateKeyPem: string;
}

export interface A2aHealthCheckOptions {
  readonly forceRefresh?: boolean | undefined;
}

export interface A2aV1DriverOptions {
  readonly targets: readonly A2aV1DriverTarget[];
  readonly env?: NodeJS.ProcessEnv | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly defaultTimeoutMs?: number | undefined;
  readonly driverVersion?: string | undefined;
  readonly caPath?: string | undefined;
  readonly caPem?: string | Buffer | undefined;
  readonly clientCertPath?: string | undefined;
  readonly clientCertPem?: string | Buffer | undefined;
  readonly clientKeyPath?: string | undefined;
  readonly clientKeyPem?: string | Buffer | undefined;
  readonly perTargetTls?: Readonly<Record<string, A2aV1TargetTlsOverrides>> | undefined;
  readonly popIdentity?: A2aV1PopIdentity | undefined;
}

interface ResolvedTlsMaterials {
  readonly caPem?: Buffer | undefined;
  readonly clientCertPem?: Buffer | undefined;
  readonly clientKeyPem?: Buffer | undefined;
}

type AuthHeaderProvider = () => Promise<Readonly<Record<string, string>>> | Readonly<Record<string, string>>;

interface DiscoveredA2aTarget {
  readonly target: A2aV1DriverTarget;
  readonly baseUrl: URL;
  readonly card: AgentCard;
  readonly client: Client;
  readonly supportsStreaming: boolean;
  readonly discoveredAtMs: number;
  readonly authProvider: AuthHeaderProvider | undefined;
  readonly popIdentity: A2aV1PopIdentity | undefined;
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
  readonly skillId: string | undefined;
  readonly metadata: Readonly<Record<string, unknown>> | undefined;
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
  readonly target: A2aV1DriverTarget;
  readonly discovered: DiscoveredA2aTarget;
  readonly skillId: string | undefined;
  readonly metadata: Readonly<Record<string, unknown>> | undefined;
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

type GrpcRpcMethodName = 'SendMessage' | 'SendStreamingMessage' | 'GetTask' | 'CancelTask';

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function createAbortError(signal?: AbortSignal): Error {
  const reason: unknown = signal?.reason;
  if (reason instanceof Error) return reason;
  if (reason !== undefined) return new Error(String(reason));
  return new DOMException('A2A request aborted.', 'AbortError');
}

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const name = (err as { name?: unknown }).name;
  if (name === 'AbortError' || name === 'TimeoutError') return true;
  const code = (err as { code?: unknown }).code;
  // grpc.status.CANCELLED === 1
  if (code === grpc.status.CANCELLED) return true;
  return false;
}

function clampString(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value;
  return `${value.slice(0, Math.max(0, maxChars - 3))}...`;
}

function normalizeHost(hostname: string): string {
  const lower = hostname.trim().toLowerCase();
  const unbracketed = lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
  return unbracketed.replace(/\.+$/, '');
}

function isStrictLoopbackHost(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  const unbracketed = lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
  return unbracketed === '127.0.0.1' || unbracketed === '::1' || unbracketed === 'localhost';
}

function toBuffer(value: string | Buffer): Buffer {
  return Buffer.isBuffer(value) ? value : Buffer.from(value, 'utf8');
}

function readPemFileSafe(filePath: string, label: string): Buffer {
  const trimmed = filePath.trim();
  if (!trimmed) {
    throw new Error(`Invalid empty ${label} file path.`);
  }
  let st: ReturnType<typeof statSync>;
  try {
    st = statSync(trimmed);
  } catch (err) {
    throw new Error(
      `Failed to stat ${label} file "${trimmed}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!st.isFile()) {
    throw new Error(`${label} path "${trimmed}" is not a regular file.`);
  }
  if (st.size === 0 || st.size > MAX_PEM_FILE_BYTES) {
    throw new Error(
      `${label} file "${trimmed}" size must be between 1 and ${MAX_PEM_FILE_BYTES} bytes.`,
    );
  }
  return readFileSync(trimmed);
}

function verifyPeerCertFingerprint(
  cert: PeerCertificate | undefined,
  expectedFingerprintSha256: string,
  targetLabel: string,
): Error | undefined {
  if (!cert || !cert.raw || cert.raw.byteLength === 0) {
    return new Error(
      `Remote peer "${targetLabel}" presented no TLS certificate for pin verification.`,
    );
  }
  const actualFp = new X509Certificate(cert.raw).fingerprint256
    .replace(/:/g, '')
    .toLowerCase();
  if (!timingSafeEqualStrings(actualFp, expectedFingerprintSha256)) {
    return new Error(
      `TLS certificate fingerprint mismatch for "${targetLabel}": expected ${expectedFingerprintSha256}, got ${actualFp}.`,
    );
  }
  return undefined;
}

class IpSafeGrpcChannelCredentials extends grpc.ChannelCredentials {
  readonly #base: grpc.ChannelCredentials;

  constructor(base: grpc.ChannelCredentials) {
    super();
    this.#base = base;
  }

  override compose(callCredentials: grpc.CallCredentials): grpc.ChannelCredentials {
    return new IpSafeGrpcChannelCredentials(this.#base.compose(callCredentials));
  }

  override _isSecure(): boolean {
    return this.#base._isSecure();
  }

  override _equals(other: grpc.ChannelCredentials): boolean {
    return other instanceof IpSafeGrpcChannelCredentials && this.#base._equals(other.#base);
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

class PinnedGrpcChannelCredentials extends grpc.ChannelCredentials {
  readonly #base: grpc.ChannelCredentials;
  readonly #expectedFingerprintSha256: string;
  readonly #targetLabel: string;

  constructor(
    base: grpc.ChannelCredentials,
    expectedFingerprintSha256: string,
    targetLabel: string,
  ) {
    super();
    this.#base = base;
    this.#expectedFingerprintSha256 = expectedFingerprintSha256;
    this.#targetLabel = targetLabel;
  }

  override compose(callCredentials: grpc.CallCredentials): grpc.ChannelCredentials {
    return new PinnedGrpcChannelCredentials(
      this.#base.compose(callCredentials),
      this.#expectedFingerprintSha256,
      this.#targetLabel,
    );
  }

  override _isSecure(): boolean {
    return true;
  }

  override _equals(other: grpc.ChannelCredentials): boolean {
    return (
      other instanceof PinnedGrpcChannelCredentials &&
      this.#expectedFingerprintSha256 === other.#expectedFingerprintSha256 &&
      this.#base._equals(other.#base)
    );
  }

  override _createSecureConnector(
    ...args: Parameters<grpc.ChannelCredentials['_createSecureConnector']>
  ): ReturnType<grpc.ChannelCredentials['_createSecureConnector']> {
    const inner = this.#base._createSecureConnector(...args);
    const expectedFp = this.#expectedFingerprintSha256;
    const label = this.#targetLabel;
    return {
      async connect(socket) {
        const result = await inner.connect(socket);
        const tlsSock = result.socket as TLSSocket;
        const peerCert =
          typeof tlsSock.getPeerCertificate === 'function'
            ? tlsSock.getPeerCertificate(false)
            : undefined;
        const pinErr = verifyPeerCertFingerprint(peerCert, expectedFp, label);
        if (pinErr) {
          tlsSock.destroy(pinErr);
          throw pinErr;
        }
        return result;
      },
      waitForReady: () => inner.waitForReady(),
      getCallCredentials: () => inner.getCallCredentials(),
      destroy: () => inner.destroy(),
    };
  }
}

function buildGrpcChannelCredentials(
  parsedUrl: URL,
  target: A2aV1DriverTarget,
  allowHttpLocalhost: boolean,
  tls: ResolvedTlsMaterials,
): grpc.ChannelCredentials {
  if (parsedUrl.protocol === 'http:') {
    if (allowHttpLocalhost && isStrictLoopbackHost(parsedUrl.hostname)) {
      return grpc.credentials.createInsecure();
    }
    throw new Error(
      `Security refusal: insecure gRPC is strictly forbidden unless allowHttpLocalhost is true on a loopback host (got "${parsedUrl.origin}").`,
    );
  }

  const expectedFp = target.certFingerprintSha256
    ? normalizeCertFingerprintSha256(target.certFingerprintSha256)
    : undefined;
  if (target.tlsMode === 'pinned-pop' && !expectedFp) {
    throw new Error('Security refusal: pinned-pop requires a valid 64-hex certFingerprintSha256.');
  }

  const caBuf = tls.caPem ?? null;
  const clientKeyBuf = tls.clientKeyPem ?? null;
  const clientCertBuf = tls.clientCertPem ?? null;
  const targetLabel = target.targetHostId ?? parsedUrl.host;

  const rejectUnauthorized =
    target.tlsMode === 'pinned-pop'
      ? false
      : target.tlsMode === 'mtls'
        ? Boolean(caBuf) || !expectedFp
        : expectedFp && !caBuf && target.tlsMode !== 'system-ca-pop'
          ? false
          : true;

  const verifyOpts: grpc.VerifyOptions = {
    rejectUnauthorized,
  };
  if (expectedFp) {
    verifyOpts.checkServerIdentity = (hostname: string, cert: PeerCertificate) => {
      if (rejectUnauthorized) {
        const hostErr = tlsCheckServerIdentity(hostname, cert);
        if (hostErr) return hostErr;
      }
      return verifyPeerCertFingerprint(cert, expectedFp, targetLabel);
    };
  }

  const baseCreds = new IpSafeGrpcChannelCredentials(
    grpc.credentials.createSsl(caBuf, clientKeyBuf, clientCertBuf, verifyOpts),
  );
  if (expectedFp && !rejectUnauthorized) {
    // Node tls.connect skips checkServerIdentity when rejectUnauthorized is false (self-signed
    // pinned-pop certs), so verify the leaf SHA-256 fingerprint before resolving the TLS socket.
    return new PinnedGrpcChannelCredentials(baseCreds, expectedFp, targetLabel);
  }
  return baseCreds;
}

function closeClientTransportBestEffort(client: Client): void {
  const maybeTransport = client.transport as unknown as {
    grpcClient?: { close?: () => void };
    base?: { grpcClient?: { close?: () => void } };
  };
  try {
    maybeTransport.grpcClient?.close?.();
    maybeTransport.base?.grpcClient?.close?.();
  } catch {
    // best-effort channel close
  }
}

/**
 * Validates an outbound A2A URL against SSRF and plaintext-transport rules:
 * - Only `https:` and `http:` schemes are accepted; embedded credentials and fragments are rejected.
 * - Unspecified (`0.0.0.0`, `::`), link-local (`169.254.*`, `fe80::/10`), broadcast, and cloud IMDS
 *   hosts are always rejected.
 * - `http:` is strictly forbidden unless `allowHttpLocalhost === true` AND the hostname is
 *   strictly `127.0.0.1`, `::1`, or `localhost`.
 */
export function validateA2aTargetUrl(rawUrl: string, allowHttpLocalhost: boolean): URL {
  return validateRemoteA2aUrl(rawUrl, {
    allowInsecureLoopbackHttp: allowHttpLocalhost,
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
      await response.body?.cancel().catch(() => {});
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
    void reader.cancel(createAbortError(signal)).catch(() => {});
  };
  signal?.addEventListener('abort', onAbort, { once: true });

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
        await reader.cancel().catch(() => {});
        streamDone = true;
        throw new Error(`Response body exceeds maximum allowed size of ${maxBytes} bytes.`);
      }
      chunks.push(value);
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    if (!streamDone) {
      await reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore if lock already released
    }
  }

  return new TextDecoder('utf-8').decode(concatUint8Arrays(chunks, totalBytes));
}

/**
 * Converts a `DriverPromptAttachment` into a canonical `@a2a-js/sdk` v1.0 `Part`
 * (`text`, `raw`, `url`, or `data` via ts-proto `{ $case, value }`).
 */
export function buildA2aOutboundPart(attachment: DriverPromptAttachment): Part {
  const metadata = attachment.metadata !== undefined ? { ...attachment.metadata } : undefined;
  const filename = attachment.filename ?? '';

  switch (attachment.kind) {
    case 'text':
      return {
        content: { $case: 'text', value: attachment.text },
        metadata,
        filename,
        mediaType: attachment.mediaType ?? 'text/plain',
      };
    case 'raw': {
      const buf =
        typeof attachment.raw === 'string'
          ? Buffer.from(attachment.raw, attachment.encoding === 'utf8' ? 'utf8' : 'base64')
          : Buffer.from(attachment.raw.buffer, attachment.raw.byteOffset, attachment.raw.byteLength);
      return {
        content: { $case: 'raw', value: buf },
        metadata,
        filename,
        mediaType: attachment.mediaType ?? 'application/octet-stream',
      };
    }
    case 'url':
      return {
        content: { $case: 'url', value: attachment.url },
        metadata,
        filename,
        mediaType: attachment.mediaType ?? 'application/octet-stream',
      };
    case 'data':
      return {
        content: { $case: 'data', value: attachment.data },
        metadata,
        filename,
        mediaType: attachment.mediaType ?? 'application/json',
      };
  }
}

/**
 * Builds canonical A2A v1.0 outbound `Part[]` from prompt text and optional structured attachments.
 */
export function buildA2aOutboundParts(
  prompt: string,
  attachments?: readonly DriverPromptAttachment[],
): Part[] {
  const parts: Part[] = [];
  if (prompt.length > 0 || !attachments || attachments.length === 0) {
    parts.push(ensureA2aPartText(prompt));
  }
  if (attachments) {
    for (const attachment of attachments) {
      parts.push(buildA2aOutboundPart(attachment));
    }
  }
  return parts;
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

function extractDiffTargetPath(
  diffText: string,
  candidates: readonly (string | undefined)[],
  fallbacks: readonly (string | undefined)[] = [],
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

  for (const cand of [...candidates, ...fallbacks]) {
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

function extractPartsPlainText(parts: readonly Part[] | undefined): string {
  if (!parts || parts.length === 0) return '';
  const segments: string[] = [];
  for (const part of parts) {
    const content = part.content;
    if (!content) continue;
    switch (content.$case) {
      case 'text':
        if (content.value.length > 0) segments.push(content.value);
        break;
      case 'data': {
        if (isPlainRecord(content.value)) {
          const msg =
            content.value['message'] ?? content.value['prompt'] ?? content.value['text'];
          if (typeof msg === 'string' && msg.trim()) {
            segments.push(msg.trim());
            break;
          }
        }
        const serialized = JSON.stringify(content.value);
        if (serialized !== undefined) segments.push(serialized);
        break;
      }
      case 'raw':
        segments.push(`[File: ${part.filename || 'file'}]`);
        break;
      case 'url':
        segments.push(`[File: ${part.filename || content.value || 'file'}]`);
        break;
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
      controller.abort(
        new DOMException(`A2A request timed out after ${timeoutMs}ms.`, 'TimeoutError'),
      );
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

function normalizeSkillId(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (!SKILL_ID_RE.test(trimmed)) {
    throw new Error(`Invalid A2A skillId "${clampString(trimmed, 64)}".`);
  }
  return trimmed;
}

function isLegacyProtocolVersion(version: string | undefined): boolean {
  if (!version) return false;
  return version.trim().startsWith('0.');
}

function validateDiscoveredAgentCard(
  rawCard: unknown,
  targetId: string,
  baseUrl: URL,
  allowHttpLocalhost: boolean,
  preferredBindings?: readonly A2aProtocolBinding[],
): AgentCard {
  if (!isPlainRecord(rawCard)) {
    throw new Error(`A2A AgentCard for target "${targetId}" must be a JSON object.`);
  }
  if (typeof rawCard['name'] !== 'string' || rawCard['name'].trim().length === 0) {
    throw new Error(`A2A AgentCard for target "${targetId}" is missing a valid "name".`);
  }
  const rawInterfaces = rawCard['supportedInterfaces'];
  if (!Array.isArray(rawInterfaces) || rawInterfaces.length === 0) {
    throw new Error(
      `A2A AgentCard for target "${targetId}" is missing v1.0 "supportedInterfaces".`,
    );
  }

  const filtered = filterSafeAgentCardInterfaces(baseUrl, rawCard, {
    allowGrpcSameHost: true,
    ignoreUnselectedCrossHostGrpc: true,
    preferredBindings,
    allowInsecureLoopbackHttp: allowHttpLocalhost,
  });

  const card = filtered.card as unknown as AgentCard;
  const v1Interfaces = card.supportedInterfaces.filter(
    (iface) => !isLegacyProtocolVersion(iface.protocolVersion),
  );
  if (v1Interfaces.length === 0) {
    throw new Error(
      `A2A AgentCard for target "${targetId}" does not advertise an A2A v1.0 interface (v0.3 legacy mode is disabled).`,
    );
  }

  if (v1Interfaces.length === card.supportedInterfaces.length) {
    return card;
  }
  return {
    ...card,
    supportedInterfaces: v1Interfaces,
  };
}

/**
 * Outbound Agent2Agent (A2A) Protocol v1.0 `HostDriver` backed by `@a2a-js/sdk/client`,
 * `@a2a-js/sdk/client/grpc`, and `@ag-remote/protocol` `createGuardedA2aFetch`.
 *
 * Security & Sovereignty Invariants:
 * - Strict A2A v1.0 only (no legacy v0.3 compatibility layer).
 * - Strict host-local target allowlist: callers select a configured `driverProfile` ID, never URLs.
 * - Strict SSRF protection on both `baseUrl` and remote `AgentCard` `supportedInterfaces[].url`
 *   (HTTPS by default, loopback-only opt-in for `http:`, exact same-origin / same-host gRPC,
 *   `redirect: 'error'`, and raw UTF-8 byte caps on cards, JSON-RPC/REST responses, and SSE events).
 * - TLS certificate SHA-256 fingerprint pinning on both HTTPS (`cork()`) and gRPC (`createSsl` +
 *   pre-frame socket pin verification).
 * - Supports `header`, `bearer`, `mtls`, `pop` (Ed25519 `ag-pop-v1`), and `oauth2` auth modes with
 *   all secret credentials scrubbed from errors, `healthCheck()` details, and `DriverEvent` payloads.
 */
export class A2aV1Driver implements HostDriver {
  readonly kind = 'a2a-v1.0' as const;
  readonly capabilities = A2A_DRIVER_CAPABILITIES;

  readonly #targetsList: readonly A2aV1DriverTarget[];
  readonly #targetsById = new Map<string, A2aV1DriverTarget>();
  readonly #env: NodeJS.ProcessEnv;
  readonly #customFetchImpl: typeof fetch | undefined;
  readonly #defaultTimeoutMs: number;
  readonly #version: string;
  readonly #defaultTls: A2aV1TargetTlsOverrides;
  readonly #perTargetTls: Readonly<Record<string, A2aV1TargetTlsOverrides>>;
  readonly #popIdentity: A2aV1PopIdentity | undefined;

  #started = false;
  #available = false;
  #lastDetails: string | undefined;

  readonly #discoveryCache = new Map<string, DiscoveredA2aTarget>();
  readonly #failedTargets = new Set<string>();
  readonly #oauth2Providers = new Map<string, () => Promise<Record<string, string>>>();
  readonly #dynamicSecrets = new Set<string>();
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
    // Keep undefined when not injected so createGuardedA2aFetch can use node:https TLS pinning/mTLS.
    this.#customFetchImpl = opts.fetchImpl;
    this.#defaultTimeoutMs = opts.defaultTimeoutMs ?? DEFAULT_A2A_TIMEOUT_MS;
    this.#version = opts.driverVersion ?? '9.2.0';
    this.#defaultTls = {
      caPath: opts.caPath,
      caPem: opts.caPem,
      clientCertPath: opts.clientCertPath,
      clientCertPem: opts.clientCertPem,
      clientKeyPath: opts.clientKeyPath,
      clientKeyPem: opts.clientKeyPem,
    };
    this.#perTargetTls = opts.perTargetTls ?? {};
    this.#popIdentity = opts.popIdentity;
  }

  async start(): Promise<void> {
    this.#started = true;
    try {
      const health = await this.healthCheck({ forceRefresh: true });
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
    for (const cached of this.#discoveryCache.values()) {
      closeClientTransportBestEffort(cached.client);
    }
    this.#sessions.clear();
    this.#pendingPermissions.clear();
    this.#discoveryCache.clear();
    this.#failedTargets.clear();
    this.#oauth2Providers.clear();
    this.#dynamicSecrets.clear();
  }

  invalidateDiscoveryCache(targetId?: string): void {
    if (targetId !== undefined) {
      const prev = this.#discoveryCache.get(targetId);
      if (prev) closeClientTransportBestEffort(prev.client);
      this.#discoveryCache.delete(targetId);
      this.#failedTargets.delete(targetId);
      return;
    }
    for (const prev of this.#discoveryCache.values()) {
      closeClientTransportBestEffort(prev.client);
    }
    this.#discoveryCache.clear();
    this.#failedTargets.clear();
  }

  async healthCheck(opts?: A2aHealthCheckOptions): Promise<DriverHealth> {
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

    const forceRefresh = opts?.forceRefresh === true;
    const probeResults = await Promise.all(
      this.#targetsList.map(async (target) => {
        try {
          const mustRefresh = forceRefresh || this.#failedTargets.has(target.id);
          const discovered = await this.#getOrDiscoverTarget(target, mustRefresh);
          this.#failedTargets.delete(target.id);
          return { id: target.id, ok: true as const, name: discovered.card.name };
        } catch (err) {
          this.#evictDiscovery(target.id);
          this.#failedTargets.add(target.id);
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
      parts.push(
        `healthy (${healthy.length}/${this.#targetsList.length}): ${healthy.map((h) => h.id).join(', ')}`,
      );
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

    const { target, profileSkillId } = this.#resolveTarget(opts.driverProfile);
    const metadataSkillId = normalizeSkillId(opts.metadata?.['skillId']);
    const explicitSkillId = normalizeSkillId(opts.skillId);
    const targetSkillId = normalizeSkillId(target.skillId);
    const skillId = explicitSkillId ?? metadataSkillId ?? profileSkillId ?? targetSkillId;

    const discovered = await this.#getOrDiscoverTarget(target, false);
    this.#failedTargets.delete(target.id);

    const driverSessionId = `a2a:${target.id}:${opts.sessionId || randomUUID()}`;
    const entry: A2aSessionEntry = {
      driverSessionId,
      target,
      discovered,
      skillId,
      metadata: opts.metadata !== undefined ? { ...opts.metadata } : undefined,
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

    this.#dispatchTurn(session, turnId, opts.prompt, opts.attachments, opts.metadata);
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

    await this.#sendTasksCancelOnce(session, turn);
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
      await this.#sendTasksCancelOnce(session, turn);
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
    await this.#sendTasksCancelOnce(pending.session, pending.turn);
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
  // Target Resolution, Auth Modes, TLS, Discovery & Secret Redaction
  // -------------------------------------------------------------------------

  #getProfileDescriptors(): HostDriverProfileDescriptor[] {
    return this.#targetsList.map((t) => ({
      id: t.id,
      label: t.label,
      backend: 'a2a-v1.0',
    }));
  }

  #resolveTarget(driverProfile: string | undefined): {
    readonly target: A2aV1DriverTarget;
    readonly profileSkillId: string | undefined;
  } {
    if (driverProfile !== undefined && driverProfile.trim() !== '') {
      const profileId = driverProfile.trim();
      const direct = this.#targetsById.get(profileId);
      if (direct) {
        return { target: direct, profileSkillId: undefined };
      }
      // Allow optional `<targetId>:<skillId>` or `<targetId>/<skillId>` selector for multi-skill targets
      for (const sep of [':', '/'] as const) {
        const idx = profileId.indexOf(sep);
        if (idx > 0 && idx === profileId.lastIndexOf(sep)) {
          const targetPart = profileId.slice(0, idx);
          const skillPart = profileId.slice(idx + 1);
          const matchedTarget = this.#targetsById.get(targetPart);
          if (matchedTarget && SKILL_ID_RE.test(skillPart)) {
            return { target: matchedTarget, profileSkillId: skillPart };
          }
        }
      }
      throw new Error(
        `Unknown A2A target profile "${profileId}". Only host-configured allowlisted A2A targets are permitted.`,
      );
    }

    if (this.#targetsList.length === 1) {
      return { target: this.#targetsList[0]!, profileSkillId: undefined };
    }
    if (this.#targetsList.length === 0) {
      throw new Error('No A2A v1.0 targets are configured on this host.');
    }
    throw new Error(
      `Multiple A2A targets are configured (${this.#targetsList.map((t) => t.id).join(', ')}); specify driverProfile to select one.`,
    );
  }

  #effectiveAuthMode(target: A2aV1DriverTarget): A2aTargetAuthMode | 'none' {
    if (target.authMode !== undefined) return target.authMode;
    if (target.oauth2 !== undefined) return 'oauth2';
    if (target.authHeader !== undefined) return 'header';
    if (target.authEnvVar !== undefined) return 'bearer';
    return 'none';
  }

  #resolveEnvSecret(target: A2aV1DriverTarget): string {
    if (!target.authEnvVar) {
      throw new Error(
        `A2A target "${target.id}" requires authEnvVar for the configured authMode.`,
      );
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
    return token;
  }

  #resolveStaticAuthHeaders(
    target: A2aV1DriverTarget,
    mode: 'header' | 'bearer',
  ): Record<string, string> {
    const token = this.#resolveEnvSecret(target);
    if (mode === 'bearer') {
      const value = /^bearer\s+/i.test(token) ? token : `Bearer ${token}`;
      return { Authorization: value };
    }

    const headerName = (target.authHeader ?? 'Authorization').trim();
    if (!headerName || /[\r\n:]/.test(headerName)) {
      throw new Error(`Invalid authHeader configured for A2A target "${target.id}".`);
    }
    if (headerName.toLowerCase() === 'authorization') {
      const value =
        target.authMode === 'header'
          ? token
          : /^bearer\s+/i.test(token)
            ? token
            : `Bearer ${token}`;
      return { [headerName]: value };
    }
    return { [headerName]: token };
  }

  #resolveTargetTls(
    target: A2aV1DriverTarget,
    authMode: A2aTargetAuthMode | 'none',
  ): ResolvedTlsMaterials {
    const override = this.#perTargetTls[target.id];
    const caPath = override?.caPath ?? target.caPath ?? this.#defaultTls.caPath;
    const caRaw = override?.caPem ?? this.#defaultTls.caPem;
    const caPem =
      caRaw !== undefined
        ? toBuffer(caRaw)
        : caPath !== undefined
          ? readPemFileSafe(caPath, 'CA certificate')
          : undefined;

    const clientCertPath =
      override?.clientCertPath ??
      target.clientCertPath ??
      this.#defaultTls.clientCertPath ??
      (authMode === 'mtls' ? this.#env['AG_REMOTE_A2A_CLIENT_CERT_PATH'] : undefined);
    const clientCertRaw = override?.clientCertPem ?? this.#defaultTls.clientCertPem;
    const clientCertPem =
      clientCertRaw !== undefined
        ? toBuffer(clientCertRaw)
        : clientCertPath !== undefined && clientCertPath.trim().length > 0
          ? readPemFileSafe(clientCertPath, 'client certificate')
          : undefined;

    const clientKeyPath =
      override?.clientKeyPath ??
      target.clientKeyPath ??
      this.#defaultTls.clientKeyPath ??
      (authMode === 'mtls' ? this.#env['AG_REMOTE_A2A_CLIENT_KEY_PATH'] : undefined);
    const clientKeyRaw = override?.clientKeyPem ?? this.#defaultTls.clientKeyPem;
    const clientKeyPem =
      clientKeyRaw !== undefined
        ? toBuffer(clientKeyRaw)
        : clientKeyPath !== undefined && clientKeyPath.trim().length > 0
          ? readPemFileSafe(clientKeyPath, 'client private key')
          : undefined;

    if (clientKeyPem) {
      this.#rememberSecret(clientKeyPem.toString('utf8'));
    }

    if (authMode === 'mtls' && (!clientCertPem || !clientKeyPem)) {
      throw new Error(
        `A2A target "${target.id}" uses authMode "mtls" but client certificate/key material is not configured.`,
      );
    }

    return { caPem, clientCertPem, clientKeyPem };
  }

  #resolvePopIdentity(target: A2aV1DriverTarget): A2aV1PopIdentity {
    if (this.#popIdentity) {
      this.#rememberSecret(this.#popIdentity.privateKeyPem);
      return this.#popIdentity;
    }
    const hostId = this.#env['AG_REMOTE_A2A_POP_HOST_ID']?.trim() ?? '';
    const keyPath = this.#env['AG_REMOTE_A2A_POP_PRIVATE_KEY_PATH']?.trim() ?? '';
    const keyPemEnv = this.#env['AG_REMOTE_A2A_POP_PRIVATE_KEY_PEM']?.trim() ?? '';
    const privateKeyPem = keyPath
      ? readPemFileSafe(keyPath, 'Ed25519 PoP private key').toString('utf8')
      : keyPemEnv;
    if (!hostId || !privateKeyPem) {
      throw new Error(
        `A2A target "${target.id}" uses authMode "pop" but no Ed25519 popIdentity is configured.`,
      );
    }
    this.#rememberSecret(privateKeyPem);
    return { hostId, privateKeyPem };
  }

  #buildAuthProvider(
    target: A2aV1DriverTarget,
    authMode: A2aTargetAuthMode | 'none',
    tls: ResolvedTlsMaterials,
  ): AuthHeaderProvider | undefined {
    switch (authMode) {
      case 'none':
      case 'mtls':
      case 'pop':
        return undefined;
      case 'header':
      case 'bearer':
        // Validate eagerly so missing/malformed credentials fail before any network request.
        this.#resolveStaticAuthHeaders(target, authMode);
        return () => this.#resolveStaticAuthHeaders(target, authMode);
      case 'oauth2': {
        if (!target.oauth2) {
          throw new Error(
            `A2A target "${target.id}" uses authMode "oauth2" but oauth2 configuration is missing.`,
          );
        }
        const oauthCfg = target.oauth2;
        if (!this.#env[oauthCfg.clientIdEnvVar]?.trim()) {
          throw new Error(
            `Required OAuth2 client ID env var "${oauthCfg.clientIdEnvVar}" is not set for A2A target "${target.id}".`,
          );
        }
        if (!this.#env[oauthCfg.clientSecretEnvVar]?.trim()) {
          throw new Error(
            `Required OAuth2 client secret env var "${oauthCfg.clientSecretEnvVar}" is not set for A2A target "${target.id}".`,
          );
        }
        let provider = this.#oauth2Providers.get(target.id);
        if (!provider) {
          // Use a dedicated guarded fetch without allowedOrigin since the OAuth2 IdP may differ.
          const oauthFetch = createGuardedA2aFetch({
            ...(this.#customFetchImpl !== undefined ? { baseFetch: this.#customFetchImpl } : {}),
            allowInsecureLoopbackHttp: oauthCfg.allowHttpLocalhost === true,
            timeoutMs: this.#targetTimeoutMs(target),
            secretsToScrub: () => this.#collectSecretValues(),
            ...(tls.caPem !== undefined ? { caPem: tls.caPem } : {}),
          });
          const rawProvider = createOAuth2ClientCredentialsProvider(oauthCfg, oauthFetch, this.#env);
          provider = async () => {
            const headers = await rawProvider();
            for (const val of Object.values(headers)) {
              this.#rememberSecret(val);
            }
            return headers;
          };
          this.#oauth2Providers.set(target.id, provider);
        }
        return provider;
      }
    }
  }

  #rememberSecret(value: string): void {
    const trimmed = value.trim();
    if (trimmed.length >= 4) {
      this.#dynamicSecrets.add(trimmed);
    }
  }

  #collectSecretValues(): string[] {
    const secrets = new Set<string>(this.#dynamicSecrets);
    if (this.#popIdentity?.privateKeyPem) {
      secrets.add(this.#popIdentity.privateKeyPem.trim());
    }
    for (const target of this.#targetsList) {
      if (target.authEnvVar) {
        const raw = this.#env[target.authEnvVar];
        if (typeof raw === 'string' && raw.trim().length >= 4) {
          secrets.add(raw.trim());
        }
      }
      if (target.oauth2?.clientSecretEnvVar) {
        const raw = this.#env[target.oauth2.clientSecretEnvVar];
        if (typeof raw === 'string' && raw.trim().length >= 4) {
          secrets.add(raw.trim());
        }
      }
    }
    return [...secrets];
  }

  #sanitizeText(text: string): string {
    return scrubA2aSecret(text, this.#collectSecretValues());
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

  #targetTimeoutMs(target: A2aV1DriverTarget): number {
    return target.timeoutMs ?? this.#defaultTimeoutMs;
  }

  #evictDiscovery(targetId: string): void {
    const prev = this.#discoveryCache.get(targetId);
    if (prev) {
      closeClientTransportBestEffort(prev.client);
      this.#discoveryCache.delete(targetId);
    }
  }

  async #getOrDiscoverTarget(
    target: A2aV1DriverTarget,
    forceRefresh: boolean,
  ): Promise<DiscoveredA2aTarget> {
    const ttlMs = target.cardCacheTtlMs ?? DEFAULT_A2A_CARD_CACHE_TTL_MS;
    const cached = this.#discoveryCache.get(target.id);
    if (
      !forceRefresh &&
      cached &&
      cached.target.baseUrl === target.baseUrl &&
      ttlMs > 0 &&
      Date.now() - cached.discoveredAtMs < ttlMs
    ) {
      return cached;
    }
    return this.#discoverTarget(target);
  }

  #createGuardedGrpcTransportFactory(
    target: A2aV1DriverTarget,
    baseUrl: URL,
    allowHttpLocalhost: boolean,
    tls: ResolvedTlsMaterials,
  ): TransportFactory {
    const baseHost = normalizeHost(baseUrl.hostname);
    return {
      protocolName: 'GRPC',
      async create(rawUrl: string, agentCard: AgentCard): Promise<Transport> {
        const parsed = validateRemoteA2aUrl(rawUrl, {
          allowInsecureLoopbackHttp: allowHttpLocalhost,
        });
        if (parsed.protocol !== baseUrl.protocol || normalizeHost(parsed.hostname) !== baseHost) {
          throw new Error(
            `SSRF protection rejected cross-host AgentCard GRPC interface URL (expected ${baseUrl.protocol}//${baseUrl.hostname}, got "${parsed.origin}").`,
          );
        }
        const creds = buildGrpcChannelCredentials(parsed, target, allowHttpLocalhost, tls);
        const defaultPort = parsed.protocol === 'https:' ? '443' : '80';
        const endpoint = parsed.port ? parsed.host : `${parsed.host}:${defaultPort}`;
        const inner = new GrpcTransportFactory({ grpcChannelCredentials: creds });
        return inner.create(endpoint, agentCard);
      },
    };
  }

  async #discoverTarget(target: A2aV1DriverTarget): Promise<DiscoveredA2aTarget> {
    const allowHttpLocalhost = target.allowHttpLocalhost === true;
    const baseUrl = validateRemoteA2aUrl(target.baseUrl, {
      allowInsecureLoopbackHttp: allowHttpLocalhost,
    });
    const authMode = this.#effectiveAuthMode(target);
    const tls = this.#resolveTargetTls(target, authMode);
    const popIdentity = authMode === 'pop' ? this.#resolvePopIdentity(target) : undefined;
    const authProvider = this.#buildAuthProvider(target, authMode, tls);
    const effectiveTlsMode: HttpsTlsMode | undefined =
      target.tlsMode ?? (authMode === 'mtls' ? 'mtls' : undefined);

    const guardedFetch = createGuardedA2aFetch({
      ...(this.#customFetchImpl !== undefined ? { baseFetch: this.#customFetchImpl } : {}),
      allowInsecureLoopbackHttp: allowHttpLocalhost,
      allowedOrigin: baseUrl.origin,
      maxCardBytes: MAX_AGENT_CARD_BYTES,
      maxRpcBytes: MAX_A2A_JSON_RPC_BYTES,
      maxSseEventBytes: MAX_A2A_SSE_EVENT_BYTES,
      timeoutMs: this.#targetTimeoutMs(target),
      secretsToScrub: () => this.#collectSecretValues(),
      ...(target.certFingerprintSha256 !== undefined
        ? { certFingerprintSha256: target.certFingerprintSha256 }
        : {}),
      ...(tls.caPem !== undefined ? { caPem: tls.caPem } : {}),
      ...(tls.clientCertPem !== undefined ? { clientCertPem: tls.clientCertPem } : {}),
      ...(tls.clientKeyPem !== undefined ? { clientKeyPem: tls.clientKeyPem } : {}),
      ...(effectiveTlsMode !== undefined ? { tlsMode: effectiveTlsMode } : {}),
      ...(target.targetHostId !== undefined ? { targetHostId: target.targetHostId } : {}),
      ...(popIdentity !== undefined ? { popIdentity } : {}),
      ...(authProvider !== undefined ? { authProvider } : {}),
    });

    const resolver = new DefaultAgentCardResolver({ fetchImpl: guardedFetch });
    const basePath = baseUrl.pathname.replace(/\/+$/, '');
    const resolverBase = `${baseUrl.origin}${basePath}/`;

    let rawCard: AgentCard;
    try {
      rawCard = await resolver.resolve(resolverBase, AGENT_CARD_PATH);
    } catch (err) {
      throw new Error(
        this.#sanitizeText(
          `A2A AgentCard fetch failed for target "${target.id}": ${this.#sanitizeError(err)}`,
        ),
      );
    }

    const preferredBindings: readonly A2aProtocolBinding[] | undefined = target.preferredBindings;
    const card = validateDiscoveredAgentCard(
      rawCard,
      target.id,
      baseUrl,
      allowHttpLocalhost,
      preferredBindings,
    );
    const factory = new ClientFactory({
      transports: [
        new JsonRpcTransportFactory({ fetchImpl: guardedFetch }),
        new RestTransportFactory({ fetchImpl: guardedFetch }),
        this.#createGuardedGrpcTransportFactory(target, baseUrl, allowHttpLocalhost, tls),
      ],
      cardResolver: resolver,
      ...(preferredBindings && preferredBindings.length > 0
        ? { preferredTransports: [...preferredBindings] }
        : {}),
      clientConfig: {
        acceptedOutputModes: [...DEFAULT_ACCEPTED_OUTPUT_MODES],
        polling: card.capabilities?.streaming === false,
      },
    });

    let client: Client;
    try {
      client = await factory.createFromAgentCard(card);
    } catch (err) {
      throw new Error(
        this.#sanitizeText(
          `Failed to initialize A2A client for target "${target.id}": ${this.#sanitizeError(err)}`,
        ),
      );
    }

    const discovered: DiscoveredA2aTarget = {
      target,
      baseUrl,
      card,
      client,
      supportsStreaming: card.capabilities?.streaming !== false,
      discoveredAtMs: Date.now(),
      authProvider,
      popIdentity,
    };

    const prev = this.#discoveryCache.get(target.id);
    if (prev && prev.client !== client) {
      closeClientTransportBestEffort(prev.client);
    }
    this.#discoveryCache.set(target.id, discovered);
    return discovered;
  }

  // -------------------------------------------------------------------------
  // Turn Execution, Streaming, Polling Fallback & Elicitation
  // -------------------------------------------------------------------------

  #dispatchTurn(
    session: A2aSessionEntry,
    turnId: string,
    prompt: string,
    attachments: readonly DriverPromptAttachment[] | undefined,
    metadata: Readonly<Record<string, unknown>> | undefined,
  ): void {
    let promptSkillId: string | undefined;
    try {
      promptSkillId = normalizeSkillId(metadata?.['skillId']);
    } catch (err) {
      this.#emitEvent({
        type: 'turn.started',
        driverSessionId: session.driverSessionId,
        turnId,
        timestamp: new Date().toISOString(),
      });
      this.#emitEvent({
        type: 'turn.failed',
        driverSessionId: session.driverSessionId,
        turnId,
        error: this.#sanitizeError(err),
        timestamp: new Date().toISOString(),
      });
      this.#drainPromptQueue(session);
      return;
    }

    const turn: A2aActiveTurn = {
      turnId,
      taskId: undefined,
      contextId: session.contextId,
      skillId: promptSkillId ?? session.skillId,
      metadata: metadata !== undefined ? { ...metadata } : undefined,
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

    const initialParts = buildA2aOutboundParts(prompt, attachments);
    void this.#runTurn(session, turn, initialParts);
  }

  async #runTurn(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    initialParts: Part[],
  ): Promise<void> {
    let outboundParts = initialParts;

    try {
      while (!turn.terminalEmitted && !turn.cancelled && !session.disposed) {
        let outcome = session.discovered.supportsStreaming
          ? await this.#executeStreamingCall(session, turn, outboundParts)
          : await this.#executeNonStreamingCall(session, turn, outboundParts);

        if (
          outcome.outcome === 'poll' &&
          !turn.terminalEmitted &&
          !turn.cancelled &&
          !session.disposed
        ) {
          outcome = await this.#pollTaskUntilSettled(session, turn);
        }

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
            const reason =
              decision.action === 'cancel' ? decision.reason : (turn.cancelReason ?? 'Cancelled');
            turn.cancelled = true;
            turn.cancelReason = reason;
            await this.#sendTasksCancelOnce(session, turn);
            this.#emitCancelledOnce(session, turn, reason);
            break;
          }
          outboundParts = [ensureA2aPartText(decision.answerText)];
          continue;
        }

        if (outcome.outcome === 'terminal') {
          break;
        }

        throw new Error('A2A remote agent ended response before reaching a terminal task state.');
      }
    } catch (err) {
      if (!session.disposed && !turn.terminalEmitted) {
        if (turn.cancelled || (turn.abortController.signal.aborted && isAbortError(err))) {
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
    this.#dispatchTurn(session, next.turnId, next.prompt, next.attachments, next.metadata);
  }

  #buildSendMessageRequest(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    parts: Part[],
    returnImmediately: boolean,
  ): SendMessageRequest {
    const mergedMetadata: Record<string, unknown> = {
      ...(session.metadata ?? {}),
      ...(turn.metadata ?? {}),
      ...(turn.skillId !== undefined ? { skillId: turn.skillId } : {}),
    };
    const metadata = Object.keys(mergedMetadata).length > 0 ? mergedMetadata : undefined;

    return {
      tenant: '',
      message: {
        messageId: randomUUID(),
        contextId: turn.contextId,
        taskId: turn.taskId ?? '',
        role: Role.ROLE_USER,
        parts,
        metadata: undefined,
        extensions: [],
        referenceTaskIds: [],
      },
      configuration: {
        acceptedOutputModes: [...DEFAULT_ACCEPTED_OUTPUT_MODES],
        taskPushNotificationConfig: undefined,
        returnImmediately,
      },
      metadata,
    };
  }

  async #buildRequestOptions(
    discovered: DiscoveredA2aTarget,
    signal: AbortSignal | undefined,
    grpcMethod: GrpcRpcMethodName,
  ): Promise<RequestOptions> {
    const serviceParameters = ServiceParameters.create(withA2AVersion(A2A_PROTOCOL_VERSION));
    if (discovered.client.transport.protocolName.toUpperCase() === 'GRPC') {
      if (discovered.authProvider) {
        const headers = await discovered.authProvider();
        for (const [k, v] of Object.entries(headers)) {
          serviceParameters[k.toLowerCase()] = v;
        }
      }
      if (discovered.popIdentity) {
        const popHeaders = signHttpPopHeaders({
          method: 'POST',
          pathAndQuery: `/lf.a2a.v1.A2AService/${grpcMethod}`,
          targetHostId: discovered.target.targetHostId ?? discovered.baseUrl.origin,
          peerHostId: discovered.popIdentity.hostId,
          privateKeyPem: discovered.popIdentity.privateKeyPem,
        });
        for (const [k, v] of Object.entries(popHeaders)) {
          serviceParameters[k.toLowerCase()] = v;
        }
      }
    }
    return {
      serviceParameters,
      ...(signal !== undefined ? { signal } : {}),
    };
  }

  async #executeStreamingCall(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    parts: Part[],
  ): Promise<PayloadProcessOutcome> {
    const req = this.#buildSendMessageRequest(session, turn, parts, false);
    const reqOpts = await this.#buildRequestOptions(
      session.discovered,
      turn.abortController.signal,
      'SendStreamingMessage',
    );
    let lastOutcome: PayloadProcessOutcome = { outcome: 'continue' };

    for await (const event of session.discovered.client.sendMessageStream(req, reqOpts)) {
      if (turn.cancelled || session.disposed) {
        return { outcome: 'terminal' };
      }
      const outcome = this.#processStreamResponse(session, turn, event);
      lastOutcome = outcome;
      if (outcome.outcome === 'terminal' || outcome.outcome === 'input-required') {
        return outcome;
      }
    }

    return lastOutcome;
  }

  async #executeNonStreamingCall(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    parts: Part[],
  ): Promise<PayloadProcessOutcome> {
    const req = this.#buildSendMessageRequest(session, turn, parts, false);
    const { controller, cleanup } = createLinkedController(
      turn.abortController.signal,
      this.#targetTimeoutMs(session.target),
    );
    try {
      const reqOpts = await this.#buildRequestOptions(
        session.discovered,
        controller.signal,
        'SendMessage',
      );
      const result = await session.discovered.client.sendMessage(req, reqOpts);
      return this.#processSendMessageResult(session, turn, result);
    } finally {
      cleanup();
    }
  }

  async #pollTaskUntilSettled(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
  ): Promise<PayloadProcessOutcome> {
    let outcome: PayloadProcessOutcome = { outcome: 'poll' };
    let polls = 0;

    while (
      outcome.outcome === 'poll' &&
      !turn.terminalEmitted &&
      !turn.cancelled &&
      !session.disposed
    ) {
      if (!turn.taskId) {
        throw new Error('A2A SendMessage returned non-terminal state without a taskId for polling.');
      }
      if (polls >= MAX_NON_STREAMING_POLLS) {
        throw new Error(`A2A GetTask polling exceeded ${MAX_NON_STREAMING_POLLS} attempts.`);
      }
      polls += 1;
      await sleepAbortable(DEFAULT_POLL_INTERVAL_MS, turn.abortController.signal);

      const getReq: GetTaskRequest = {
        tenant: '',
        id: turn.taskId,
      };
      const { controller, cleanup } = createLinkedController(
        turn.abortController.signal,
        this.#targetTimeoutMs(session.target),
      );
      try {
        const reqOpts = await this.#buildRequestOptions(
          session.discovered,
          controller.signal,
          'GetTask',
        );
        const task = await session.discovered.client.getTask(getReq, reqOpts);
        outcome = this.#handleTaskSnapshot(session, turn, task);
      } finally {
        cleanup();
      }
    }

    return outcome;
  }

  async #sendTasksCancelOnce(session: A2aSessionEntry, turn: A2aActiveTurn): Promise<void> {
    if (turn.remoteCancelSent || !turn.taskId) {
      return;
    }
    turn.remoteCancelSent = true;
    const cancelReq: CancelTaskRequest = {
      tenant: '',
      id: turn.taskId,
      metadata: undefined,
    };
    const { controller, cleanup } = createLinkedController(
      undefined,
      this.#targetTimeoutMs(session.target),
    );
    try {
      const reqOpts = await this.#buildRequestOptions(
        session.discovered,
        controller.signal,
        'CancelTask',
      );
      await session.discovered.client.cancelTask(cancelReq, reqOpts);
    } catch {
      // Best-effort remote cancellation: task may already be terminal or unreachable
    } finally {
      cleanup();
    }
  }

  #processSendMessageResult(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    result: SendMessageResult,
  ): PayloadProcessOutcome {
    if ('messageId' in result) {
      return this.#handleDirectMessage(session, turn, result);
    }
    return this.#handleTaskSnapshot(session, turn, result);
  }

  #processStreamResponse(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    event: StreamResponse,
  ): PayloadProcessOutcome {
    const payload = event.payload;
    if (!payload) {
      throw new Error('A2A stream response is missing a payload.');
    }
    switch (payload.$case) {
      case 'task':
        return this.#handleTaskSnapshot(session, turn, payload.value);
      case 'message':
        return this.#handleDirectMessage(session, turn, payload.value);
      case 'statusUpdate':
        return this.#handleStatusUpdate(session, turn, payload.value);
      case 'artifactUpdate':
        return this.#handleArtifactUpdate(session, turn, payload.value);
    }
  }

  #handleStatusUpdate(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    ev: TaskStatusUpdateEvent,
  ): PayloadProcessOutcome {
    if (ev.taskId) turn.taskId = ev.taskId;
    if (ev.contextId) {
      turn.contextId = ev.contextId;
      session.contextId = ev.contextId;
    }
    if (!ev.status) {
      return { outcome: 'continue' };
    }
    return this.#applyTaskStatus(session, turn, ev.status, false);
  }

  #handleArtifactUpdate(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    ev: TaskArtifactUpdateEvent,
  ): PayloadProcessOutcome {
    if (ev.taskId) turn.taskId = ev.taskId;
    if (ev.contextId) {
      turn.contextId = ev.contextId;
      session.contextId = ev.contextId;
    }
    if (ev.artifact) {
      if (ev.artifact.artifactId && ev.lastChunk === true) {
        turn.processedArtifacts.add(ev.artifact.artifactId);
      }
      this.#processArtifact(session, turn, ev.artifact, ev.append, ev.lastChunk);
    }
    return { outcome: 'continue' };
  }

  #handleTaskSnapshot(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    task: Task,
  ): PayloadProcessOutcome {
    if (task.id) turn.taskId = task.id;
    if (task.contextId) {
      turn.contextId = task.contextId;
      session.contextId = task.contextId;
    }
    if (Array.isArray(task.artifacts)) {
      for (const artifact of task.artifacts) {
        if (artifact.artifactId && turn.processedArtifacts.has(artifact.artifactId)) continue;
        if (artifact.artifactId) turn.processedArtifacts.add(artifact.artifactId);
        this.#processArtifact(session, turn, artifact, false, true);
      }
    }
    if (!task.status) {
      return { outcome: 'poll' };
    }
    return this.#applyTaskStatus(session, turn, task.status, true);
  }

  #handleDirectMessage(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    msg: Message,
  ): PayloadProcessOutcome {
    if (msg.taskId) turn.taskId = msg.taskId;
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
    status: TaskStatus,
    isTaskPoll: boolean,
  ): PayloadProcessOutcome {
    const parts = status.message?.parts;
    switch (status.state) {
      case TaskState.TASK_STATE_UNSPECIFIED:
      case TaskState.TASK_STATE_SUBMITTED:
      case TaskState.TASK_STATE_WORKING: {
        if (parts && parts.length > 0) {
          const textPreview = extractPartsPlainText(parts);
          if (!isTaskPoll || (textPreview && textPreview !== turn.lastStatusText)) {
            if (textPreview) turn.lastStatusText = textPreview;
            this.#processMessageParts(session, turn, parts);
          }
        }
        return isTaskPoll ? { outcome: 'poll' } : { outcome: 'continue' };
      }

      case TaskState.TASK_STATE_INPUT_REQUIRED: {
        const rawPrompt = extractPartsPlainText(parts);
        const promptMessage = this.#sanitizeText(
          rawPrompt || 'Remote A2A agent requires additional input to continue.',
        );
        return { outcome: 'input-required', promptMessage };
      }

      case TaskState.TASK_STATE_COMPLETED: {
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

      case TaskState.TASK_STATE_FAILED:
      case TaskState.TASK_STATE_REJECTED:
      case TaskState.TASK_STATE_AUTH_REQUIRED: {
        const rawError = extractPartsPlainText(parts);
        const errorText = this.#sanitizeText(
          rawError || `Remote A2A task ended with state "${taskStateToJSON(status.state)}".`,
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

      case TaskState.TASK_STATE_CANCELED: {
        const rawReason = extractPartsPlainText(parts);
        const cancelReason = this.#sanitizeText(
          rawReason || turn.cancelReason || 'Task canceled by remote A2A agent.',
        );
        this.#emitCancelledOnce(session, turn, cancelReason);
        return { outcome: 'terminal' };
      }

      default: {
        if (!turn.terminalEmitted) {
          turn.terminalEmitted = true;
          this.#emitEvent({
            type: 'turn.failed',
            driverSessionId: session.driverSessionId,
            turnId: turn.turnId,
            error: `Remote A2A task returned unrecognized state "${String(status.state)}".`,
            timestamp: new Date().toISOString(),
          });
        }
        return { outcome: 'terminal' };
      }
    }
  }

  #processMessageParts(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    parts: readonly Part[],
  ): void {
    for (const part of parts) {
      this.#processPart(session, turn, part, undefined, false, true);
    }
  }

  #processArtifact(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    artifact: Artifact,
    append: boolean,
    lastChunk: boolean,
  ): void {
    for (const part of artifact.parts) {
      this.#processPart(session, turn, part, artifact, append, lastChunk);
    }

    if (lastChunk === true && artifact.artifactId) {
      this.#flushBufferedDiff(session, turn, artifact.artifactId);
    }
  }

  #processPart(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    part: Part,
    artifact: Artifact | undefined,
    append: boolean,
    lastChunk: boolean,
  ): void {
    const content = part.content;
    if (!content) return;

    const artifactMeta = isPlainRecord(artifact?.metadata) ? artifact.metadata : undefined;
    const partMeta = isPlainRecord(part.metadata) ? part.metadata : undefined;
    const artifactMime = metadataString(artifactMeta, ['mimeType', 'mediaType', 'contentType']);
    const partMime =
      (part.mediaType.trim() || undefined) ??
      metadataString(partMeta, ['mimeType', 'mediaType', 'contentType']);
    const mime = partMime ?? artifactMime;
    const filename = part.filename.trim() || undefined;
    const artifactName = artifact?.name.trim() || undefined;
    const artifactId = artifact?.artifactId.trim() || undefined;
    const metaPath =
      metadataString(partMeta, ['path', 'filePath', 'file']) ??
      metadataString(artifactMeta, ['path', 'filePath', 'file']);

    switch (content.$case) {
      case 'raw': {
        const isDiff =
          isDiffMimeType(mime) ||
          looksLikeDiffFilename(filename) ||
          looksLikeDiffFilename(artifactName);
        const rawBuf = Buffer.isBuffer(content.value)
          ? content.value
          : Buffer.from(content.value);

        if (isDiff) {
          const decoded = this.#sanitizeText(rawBuf.toString('utf8'));
          const path = extractDiffTargetPath(
            decoded,
            [metaPath, filename, artifactName],
            [artifactId],
          );
          this.#recordOrEmitDiff(session, turn, artifactId, path, decoded, append, lastChunk);
          return;
        }

        if (!mime || mime.toLowerCase().startsWith('text/')) {
          const decoded = this.#sanitizeText(rawBuf.toString('utf8'));
          const prefix = filename ? `[Artifact: ${filename}]\n` : '';
          this.#emitTextDelta(session, turn, `${prefix}${decoded}`);
          return;
        }

        const label = filename ?? artifactName ?? artifactId ?? 'file';
        this.#emitTextDelta(session, turn, `[Artifact: ${label}]`);
        return;
      }

      case 'url': {
        const label = filename ?? artifactName ?? artifactId ?? 'file';
        const detail = content.value ? ` (${this.#sanitizeText(content.value)})` : '';
        this.#emitTextDelta(session, turn, `[Artifact: ${label}${detail}]`);
        return;
      }

      case 'text': {
        const safeText = this.#sanitizeText(content.value);
        const isDiff =
          isDiffMimeType(mime) ||
          looksLikeDiffFilename(filename) ||
          (artifact !== undefined &&
            looksLikeDiffFilename(artifactName) &&
            looksLikeUnifiedDiff(safeText));

        if (isDiff) {
          const path = extractDiffTargetPath(
            safeText,
            [metaPath, filename, artifactName],
            [artifactId],
          );
          this.#recordOrEmitDiff(session, turn, artifactId, path, safeText, append, lastChunk);
          return;
        }

        if (safeText.length > 0) {
          this.#emitTextDelta(session, turn, safeText);
        }
        return;
      }

      case 'data': {
        if (isPlainRecord(content.value)) {
          const diffVal = content.value['diff'];
          if (typeof diffVal === 'string' && diffVal.length > 0) {
            const safeDiff = this.#sanitizeText(diffVal);
            const dataPath =
              typeof content.value['path'] === 'string' ? content.value['path'] : undefined;
            const path = extractDiffTargetPath(
              safeDiff,
              [dataPath, metaPath, filename, artifactName],
              [artifactId],
            );
            this.#recordOrEmitDiff(session, turn, artifactId, path, safeDiff, append, lastChunk);
            return;
          }
        }

        const serialized = JSON.stringify(content.value);
        const summary = serialized !== undefined ? this.#sanitizeText(serialized) : '';
        if (summary && summary !== '{}' && summary !== 'null') {
          const label = artifactName ? `[Artifact: ${artifactName}] ` : '';
          this.#emitTextDelta(session, turn, `${label}${summary}`);
        }
        return;
      }
    }
  }

  #recordOrEmitDiff(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    artifactId: string | undefined,
    path: string,
    diffChunk: string,
    append: boolean,
    lastChunk: boolean,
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
      const path = extractDiffTargetPath(
        fullDiff,
        buffered.path !== artifactId ? [buffered.path] : [],
        [artifactId],
      );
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

  #emitCancelledOnce(
    session: A2aSessionEntry,
    turn: A2aActiveTurn,
    reason: string | undefined,
  ): void {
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
        settle({
          action: 'cancel',
          reason: 'No permission handler registered for A2A input-required.',
        });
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

/**
 * Default A2A v1.0 driver version, derived directly from `A2aV1Driver`'s default
 * constructor assignment so it stays in strict lockstep with `scripts/bump-version.mjs`.
 */
export const A2A_DRIVER_VERSION: string = new A2aV1Driver({
  targets: [],
  env: {},
}).getDescriptor().version;
