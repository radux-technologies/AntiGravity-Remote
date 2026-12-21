import type {
  A2aProtocolBinding,
  CapabilityLease,
  EventEnvelope,
  HostCard,
  HttpsTlsMode,
  IdentityAttestation,
  TransportKind,
  TrustedBrokerKey,
} from '@ag-remote/protocol';

export interface TransportRequest {
  readonly method: string;
  readonly params: Record<string, unknown>;
  readonly requestId: string;
  readonly lease?: CapabilityLease | undefined;
  readonly timeoutMs?: number | undefined;
}

/**
 * RPC methods whose HostDaemon parameter schemas are `.strict()` without `requestId` / `lease`.
 * Keeping those envelope keys out of `params` (while still sending JSON-RPC `id`, `X-Request-Id`,
 * and `X-AG-Lease` headers) prevents strict-schema rejection on extension RPCs.
 */
const STRICT_NO_ENVELOPE_PARAM_METHODS = new Set<string>([
  'host/updatePolicy',
  'host/updateDaemonConfig',
  'host/reloadOrRestart',
  'host/setUpdateConfig',
  'host/applyUpdate',
  'host/reconcileFirewall',
  'session/updateControl',
]);

export function buildTransportRpcParams(
  req: Pick<TransportRequest, 'method' | 'params' | 'lease'>,
  requestId: string | undefined,
  opts?: { readonly includeLease?: boolean | undefined },
): Record<string, unknown> {
  if (STRICT_NO_ENVELOPE_PARAM_METHODS.has(req.method)) {
    return { ...req.params };
  }
  return {
    ...req.params,
    ...(opts?.includeLease !== false && req.lease !== undefined && req.params['lease'] === undefined
      ? { lease: req.lease }
      : {}),
    ...(requestId !== undefined && req.params['requestId'] === undefined ? { requestId } : {}),
  };
}

export class RemoteRpcError extends Error {
  readonly isRemoteRpcError = true as const;
  readonly code?: number | undefined;

  constructor(message: string, code?: number) {
    super(message);
    this.name = 'RemoteRpcError';
    this.code = code;
  }
}

export function isRemoteRpcError(err: unknown): err is RemoteRpcError {
  return (
    err instanceof RemoteRpcError ||
    (typeof err === 'object' &&
      err !== null &&
      (err as { isRemoteRpcError?: unknown }).isRemoteRpcError === true)
  );
}

export interface FastSkipTransportError extends Error {
  readonly fastSkip: true;
}

export function isFastSkipTransportError(err: unknown): err is FastSkipTransportError {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as { fastSkip?: unknown }).fastSkip === true
  );
}

export interface QuotaExhaustedTransportErrorOptions {
  readonly statusCode?: number | undefined;
  readonly resetAt?: string | undefined;
  readonly retryAfterSec?: number | undefined;
}

export class QuotaExhaustedTransportError extends Error implements FastSkipTransportError {
  readonly fastSkip = true as const;
  readonly code = 'RELAY_QUOTA_EXHAUSTED' as const;
  readonly statusCode?: number | undefined;
  readonly resetAt?: string | undefined;
  readonly retryAfterSec?: number | undefined;

  constructor(message: string, opts: QuotaExhaustedTransportErrorOptions = {}) {
    super(message);
    this.name = 'QuotaExhaustedTransportError';
    this.statusCode = opts.statusCode;
    this.resetAt = opts.resetAt;
    this.retryAfterSec = opts.retryAfterSec;
  }
}

/** Alias consumed by the GCP AuthBroker & Relay Gateway client. */
export const BrokerQuotaExhaustedError = QuotaExhaustedTransportError;
export type BrokerQuotaExhaustedError = QuotaExhaustedTransportError;

export function isQuotaExhaustedTransportError(
  err: unknown,
): err is QuotaExhaustedTransportError {
  return (
    err instanceof QuotaExhaustedTransportError ||
    (typeof err === 'object' &&
      err !== null &&
      (err as { code?: unknown }).code === 'RELAY_QUOTA_EXHAUSTED')
  );
}

export interface LocalTransportIdentity {
  readonly hostId: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export interface HostConnectionConfig {
  readonly hostId: string;
  readonly displayName?: string | undefined;
  readonly publicKeyPem: string;
  readonly kind: TransportKind;
  readonly endpoint: string;
  readonly localIdentity?: LocalTransportIdentity | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly brokerUrl?: string | undefined;
  readonly trustedBrokers?: readonly TrustedBrokerKey[] | undefined;
  readonly overlayNodeStableId?: string | undefined;
  readonly overlayDnsName?: string | undefined;
  readonly overlayOnly?: boolean | undefined;
  readonly identityAttestation?: IdentityAttestation | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly clientCertPath?: string | undefined;
  readonly clientKeyPath?: string | undefined;
  readonly caCertPath?: string | undefined;
  readonly defaultCertsDir?: string | undefined;
  readonly connectTimeoutMs?: number | undefined;
  readonly transportOrder?: readonly TransportKind[] | undefined;
  readonly preferredBindings?: readonly A2aProtocolBinding[] | undefined;
  readonly candidateTransports?: readonly HostConnectionConfig[] | undefined;
  readonly fallbackTransports?: readonly HostConnectionConfig[] | undefined;
  readonly failoverThreshold?: number | undefined;
  readonly failbackProbeIntervalMs?: number | undefined;
  readonly fastSkipProbeMs?: number | undefined;
  readonly onTransportDrop?: ((reason: string) => void) | undefined;
  readonly onFailover?:
    | ((event: {
        readonly hostId: string;
        readonly fromKind: TransportKind;
        readonly toKind: TransportKind;
        readonly reason: string;
        readonly isFailback?: boolean | undefined;
      }) => void)
    | undefined;
}

export interface TransportConnectOptions {
  readonly timeoutMs?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

export function createConnectTimeoutError(message: string): Error {
  const err = new Error(message);
  err.name = 'TimeoutError';
  return err;
}

export function toConnectAbortError(reason: unknown, fallbackMessage: string): Error {
  if (reason instanceof Error) {
    return reason;
  }
  if (
    typeof reason === 'object' &&
    reason !== null &&
    typeof (reason as { message?: unknown }).message === 'string'
  ) {
    const err = new Error((reason as { message: string }).message);
    const rawName = (reason as { name?: unknown }).name;
    err.name = typeof rawName === 'string' && rawName.length > 0 ? rawName : 'AbortError';
    return err;
  }
  const msg =
    typeof reason === 'string' && reason.trim().length > 0 ? reason.trim() : fallbackMessage;
  const err = new Error(msg);
  err.name = 'AbortError';
  return err;
}

export function isConnectTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const rec = err as { name?: unknown; code?: unknown; message?: unknown };
  if (rec.name === 'TimeoutError' || rec.code === 'ETIMEDOUT') return true;
  return typeof rec.message === 'string' && /timed?\s*out/i.test(rec.message);
}

export interface TransportAdapter {
  readonly kind: TransportKind;
  readonly hostId: string;
  readonly availabilityProbeTimeoutMs?: number | undefined;
  isAvailable?(): Promise<boolean> | boolean;
  connect(opts?: TransportConnectOptions): Promise<HostCard>;
  disconnect(): Promise<void>;
  isConnected(): boolean;
  getLastEventSeq(): number;
  getActiveTransportKind?(): TransportKind;
  getActiveTransportKinds?(): readonly TransportKind[];
  getTransportOrder?(): readonly TransportKind[];
  isRelayQuotaExhausted?(): boolean;
  getVerifiedAgentCard?(): Record<string, unknown> | undefined;
  getActiveA2aBinding?(): A2aProtocolBinding | undefined;
  isUsingA2a?(): boolean;
  invoke<TResult = unknown>(req: TransportRequest): Promise<TResult>;
  subscribeEvents(
    afterEventSeq: number,
    onEvent: (ev: EventEnvelope) => void,
    onGap?: (oldestAvailableSeq: number) => void,
  ): Promise<() => void>;
}

export interface BackoffOptions {
  readonly initialMs?: number | undefined;
  readonly maxMs?: number | undefined;
  readonly factor?: number | undefined;
  readonly jitterRatio?: number | undefined;
}

export function computeBackoffDelay(attempt: number, opts: BackoffOptions = {}): number {
  const initialMs = opts.initialMs ?? 500;
  const maxMs = opts.maxMs ?? 30_000;
  const factor = opts.factor ?? 2;
  const jitterRatio = opts.jitterRatio ?? 0.2;
  const base = Math.min(maxMs, initialMs * Math.pow(factor, Math.max(0, attempt)));
  const jitter = base * jitterRatio * (Math.random() * 2 - 1);
  return Math.max(100, Math.round(base + jitter));
}

export interface TransportEventSub {
  afterEventSeq: number;
  readonly onEvent: (ev: EventEnvelope) => void;
  readonly onGap?: ((oldestAvailableSeq: number) => void) | undefined;
}
