import { randomUUID } from 'node:crypto';
import {
  decodeControlFrame,
  decodeHandshakeFrame,
  decodeRelayFrame,
  E2eeCipherState,
  encodeHandshakeFrame,
  EventEnvelopeSchema,
  HostCardSchema,
  isBrokerQuotaExhaustedError,
  normalizeBrokerOrigin,
  processServerHelloAndCreateClientFinish,
  RelayFrameKind,
  requestRelayTicket,
  resolveVerifiedSplitOriginWsUrl,
  validateTunnelInnerMessage,
  WS_CLOSE_HOST_OFFLINE,
  WS_CLOSE_REVOKED,
  WS_CLOSE_TRY_AGAIN_LATER,
  ZERO_CONN_ID,
  createClientHello,
  type A2aProtocolBinding,
  type ClientHelloState,
  type E2eeServerHello,
  type EventEnvelope,
  type GoogleOidcBrokerAttestation,
  type HostCard,
  type TrustedBrokerKey,
  type TunnelInnerMessage,
} from '@ag-remote/protocol';
import {
  computeBackoffDelay,
  createConnectTimeoutError,
  QuotaExhaustedTransportError,
  RemoteRpcError,
  toConnectAbortError,
  type HostConnectionConfig,
  type TransportAdapter,
  type TransportConnectOptions,
  type TransportEventSub,
  type TransportRequest,
} from './adapter.js';
import {
  A2aFleetClient,
  RelayJsonRpcA2aTransport,
  isAgentCardVerificationError,
  toRemoteRpcError,
  type RelayA2aChannel,
  type RelayA2aRequestOptions,
} from './a2a-client-transport.js';

export const DEFAULT_RELAY_PING_INTERVAL_MS = 45_000;
export const DEFAULT_RELAY_PONG_TIMEOUT_MS = 10_000;
export const DEFAULT_RELAY_QUOTA_COOLDOWN_MS = 15 * 60 * 1000;
export const DEFAULT_RELAY_CONNECT_TIMEOUT_MS = 15_000;
export const DEFAULT_RELAY_RPC_TIMEOUT_MS = 30_000;
const MAX_PENDING_RELAY_STREAM_CHUNKS = 4096;

type RuntimeWebSocket = InstanceType<typeof globalThis.WebSocket>;

export interface RelayWssTransportAdapterOptions {
  readonly pingIntervalMs?: number | undefined;
  readonly pongTimeoutMs?: number | undefined;
  readonly defaultQuotaCooldownMs?: number | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly webSocketFactory?: ((url: string) => RuntimeWebSocket) | undefined;
  /** @deprecated Ignored in v7.0.0; A2A v1.0 `GetExtendedAgentCard` verification is always required on connect. */
  readonly probeA2aOnConnect?: boolean | undefined;
}

interface PendingRpc {
  readonly resolve: (value: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout;
  readonly cleanupAbort?: (() => void) | undefined;
}

interface PendingStreamWaiter {
  readonly resolve: (result: IteratorResult<unknown, void>) => void;
  readonly reject: (err: Error) => void;
}

class PendingRelayStream {
  readonly #buffer: unknown[] = [];
  readonly #waiters: PendingStreamWaiter[] = [];
  #done = false;
  #error: Error | null = null;

  push(payload: unknown): void {
    if (this.#done) return;
    const waiter = this.#waiters.shift();
    if (waiter) {
      waiter.resolve({ value: payload, done: false });
      return;
    }
    if (this.#buffer.length >= MAX_PENDING_RELAY_STREAM_CHUNKS) {
      this.end(
        new Error(
          `Relay RPC stream buffer exceeded ${MAX_PENDING_RELAY_STREAM_CHUNKS} queued chunks.`,
        ),
      );
      return;
    }
    this.#buffer.push(payload);
  }

  end(error?: Error): void {
    if (this.#done) return;
    this.#done = true;
    this.#error = error ?? null;
    while (this.#waiters.length > 0) {
      const waiter = this.#waiters.shift()!;
      if (this.#error) {
        waiter.reject(this.#error);
      } else {
        waiter.resolve({ value: undefined, done: true });
      }
    }
  }

  next(): Promise<IteratorResult<unknown, void>> {
    if (this.#buffer.length > 0) {
      return Promise.resolve({ value: this.#buffer.shift()!, done: false });
    }
    if (this.#done) {
      if (this.#error) {
        return Promise.reject(this.#error);
      }
      return Promise.resolve({ value: undefined, done: true });
    }
    return new Promise<IteratorResult<unknown, void>>((resolve, reject) => {
      this.#waiters.push({ resolve, reject });
    });
  }
}

function tryDeriveBrokerOrigin(config: HostConnectionConfig): string | null {
  const raw = config.brokerUrl?.trim();
  if (!raw) return null;
  try {
    return normalizeBrokerOrigin(raw);
  } catch {
    return null;
  }
}

function toUint8Array(data: unknown): Uint8Array | null {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return null;
}

/**
 * End-to-end encrypted WebSocket relay transport (`relay-wss-e2ee`) speaking the
 * split-origin GCP `AuthBroker` (Cloud Run) + `HostRelay` (COS Relay VM) binary outer envelope
 * and 1-RTT forward-secret X25519 + Ed25519 + HKDF-SHA256 + AES-256-GCM tunnel.
 */
export class RelayWssTransportAdapter implements TransportAdapter, RelayA2aChannel {
  readonly kind = 'relay-wss-e2ee' as const;
  readonly hostId: string;

  readonly #config: HostConnectionConfig;
  readonly #brokerOrigin: string | null;
  readonly #pingIntervalMs: number;
  readonly #pongTimeoutMs: number;
  readonly #defaultQuotaCooldownMs: number;
  readonly #fetchImpl: typeof fetch | undefined;
  readonly #webSocketFactory: (url: string) => RuntimeWebSocket;

  readonly #subs = new Set<TransportEventSub>();
  readonly #pendingRpcs = new Map<string, PendingRpc>();
  readonly #pendingStreams = new Map<string, PendingRelayStream>();
  readonly #refreshedBrokerKeys: TrustedBrokerKey[] = [];

  #ws: RuntimeWebSocket | null = null;
  #cipher: E2eeCipherState | null = null;
  #connected = false;
  #closed = false;
  #lastEventSeq = 0;
  #lastCard: HostCard | null = null;
  #quotaCooldownUntilMs = 0;
  #connectPromise: Promise<HostCard> | null = null;
  #pingTimer: NodeJS.Timeout | null = null;
  #pongTimer: NodeJS.Timeout | null = null;
  #useA2a = false;
  #a2aClient: A2aFleetClient | null = null;
  #agentCardJson: Record<string, unknown> | undefined = undefined;
  #activeA2aBinding: A2aProtocolBinding | undefined = undefined;
  #eventStreamAbort: AbortController | null = null;
  #eventStreamReconnectTimer: NodeJS.Timeout | null = null;
  #eventStreamAttempt = 0;

  constructor(config: HostConnectionConfig, opts: RelayWssTransportAdapterOptions = {}) {
    this.#config = config;
    this.hostId = config.hostId;
    this.#brokerOrigin = tryDeriveBrokerOrigin(config);
    this.#pingIntervalMs = Math.max(500, opts.pingIntervalMs ?? DEFAULT_RELAY_PING_INTERVAL_MS);
    this.#pongTimeoutMs = Math.max(250, opts.pongTimeoutMs ?? DEFAULT_RELAY_PONG_TIMEOUT_MS);
    this.#defaultQuotaCooldownMs = Math.max(
      1_000,
      opts.defaultQuotaCooldownMs ?? DEFAULT_RELAY_QUOTA_COOLDOWN_MS,
    );
    this.#fetchImpl = opts.fetchImpl;
    this.#webSocketFactory = opts.webSocketFactory ?? ((url: string) => new globalThis.WebSocket(url));
  }

  #getValidBrokerAttestation(nowMs: number = Date.now()): GoogleOidcBrokerAttestation | null {
    const att = this.#config.identityAttestation;
    if (!att || att.provider !== 'google-oidc-broker') return null;
    const expMs = Date.parse(att.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) return null;
    return att;
  }

  getActiveTransportKind(): 'relay-wss-e2ee' {
    return this.kind;
  }

  isRelayQuotaExhausted(): boolean {
    return Date.now() < this.#quotaCooldownUntilMs;
  }

  getQuotaCooldownUntilMs(): number {
    return this.#quotaCooldownUntilMs;
  }

  isAvailable(): boolean {
    if (Date.now() < this.#quotaCooldownUntilMs) return false;
    if (!this.#brokerOrigin) return false;
    if (!this.#config.localIdentity) return false;
    if (!this.#getValidBrokerAttestation()) return false;
    return true;
  }

  isConnected(): boolean {
    return (
      !this.#closed &&
      this.#connected &&
      this.#ws !== null &&
      this.#ws.readyState === globalThis.WebSocket.OPEN &&
      this.#cipher !== null &&
      !this.#cipher.isDestroyed
    );
  }

  getLastEventSeq(): number {
    return this.#lastEventSeq;
  }

  getCachedCard(): HostCard | null {
    return this.#lastCard;
  }

  getVerifiedAgentCard(): Record<string, unknown> | undefined {
    return this.#agentCardJson;
  }

  getActiveA2aBinding(): A2aProtocolBinding | undefined {
    return this.#activeA2aBinding;
  }

  isUsingA2a(): boolean {
    return this.#useA2a;
  }

  #resetA2aState(): void {
    this.#useA2a = false;
    this.#a2aClient = null;
    this.#agentCardJson = undefined;
    this.#activeA2aBinding = undefined;
  }

  #markQuotaExhausted(opts: {
    readonly resetAt?: string | undefined;
    readonly retryAfterSec?: number | undefined;
    readonly statusCode?: number | undefined;
    readonly message?: string | undefined;
  }): QuotaExhaustedTransportError {
    const nowMs = Date.now();
    let untilMs = nowMs + this.#defaultQuotaCooldownMs;

    if (opts.resetAt) {
      const parsedReset = Date.parse(opts.resetAt);
      if (Number.isFinite(parsedReset) && parsedReset > nowMs) {
        untilMs = Math.min(parsedReset, nowMs + 24 * 60 * 60 * 1000);
      }
    } else if (
      typeof opts.retryAfterSec === 'number' &&
      Number.isFinite(opts.retryAfterSec) &&
      opts.retryAfterSec > 0
    ) {
      untilMs = nowMs + Math.min(opts.retryAfterSec, 24 * 60 * 60) * 1000;
    }

    this.#quotaCooldownUntilMs = Math.max(this.#quotaCooldownUntilMs, untilMs);
    return new QuotaExhaustedTransportError(
      opts.message ?? 'Relay quota exhausted; entering failover cooldown.',
      {
        ...(opts.statusCode !== undefined ? { statusCode: opts.statusCode } : {}),
        ...(opts.resetAt !== undefined ? { resetAt: opts.resetAt } : {}),
        ...(opts.retryAfterSec !== undefined ? { retryAfterSec: opts.retryAfterSec } : {}),
      },
    );
  }

  #raceWithConnectBudget<T>(
    promise: Promise<T>,
    opts: { readonly timeoutMs?: number | undefined; readonly signal?: AbortSignal | undefined },
    label: string,
  ): Promise<T> {
    const hasTimeout = opts.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs);
    const signal = opts.signal;
    if (!hasTimeout && !signal) {
      return promise;
    }
    if (signal?.aborted) {
      void promise.catch(() => {});
      return Promise.reject(toConnectAbortError(signal.reason, `${label} aborted for ${this.hostId}.`));
    }
    if (hasTimeout && opts.timeoutMs! <= 0) {
      void promise.catch(() => {});
      return Promise.reject(
        createConnectTimeoutError(`${label} timed out after ${opts.timeoutMs}ms for ${this.hostId}.`),
      );
    }

    return new Promise<T>((resolve, reject) => {
      let settled = false;
      let timer: NodeJS.Timeout | null = null;
      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
      };
      const onAbort = () => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(toConnectAbortError(signal?.reason, `${label} aborted for ${this.hostId}.`));
      };
      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }
      if (hasTimeout) {
        const ms = Math.max(1, Math.floor(opts.timeoutMs!));
        timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(createConnectTimeoutError(`${label} timed out after ${ms}ms for ${this.hostId}.`));
        }, ms);
        timer.unref();
      }
      promise.then(
        (value) => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve(value);
        },
        (err) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        },
      );
    });
  }

  async connect(opts?: TransportConnectOptions): Promise<HostCard> {
    this.#closed = false;

    if (opts?.signal?.aborted) {
      const abortErr = toConnectAbortError(
        opts.signal.reason,
        `Relay connect aborted for ${this.hostId}.`,
      );
      this.#cleanupSocket(abortErr, false);
      throw abortErr;
    }
    if (opts?.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs) && opts.timeoutMs <= 0) {
      const timeoutErr = createConnectTimeoutError(
        `Relay connect timed out after ${opts.timeoutMs}ms for ${this.hostId}.`,
      );
      this.#cleanupSocket(timeoutErr, false);
      throw timeoutErr;
    }

    if (this.isConnected() && this.#lastCard && !this.#cipher?.needsRekey()) {
      return this.#lastCard;
    }
    if (this.#connectPromise) {
      if (opts?.timeoutMs !== undefined || opts?.signal !== undefined) {
        return this.#raceWithConnectBudget(this.#connectPromise, opts, 'Relay connect');
      }
      return this.#connectPromise;
    }

    const promise = this.#connectInternal(opts).finally(() => {
      if (this.#connectPromise === promise) {
        this.#connectPromise = null;
      }
    });
    this.#connectPromise = promise;
    return promise;
  }

  async #connectInternal(opts?: TransportConnectOptions): Promise<HostCard> {
    if (this.isRelayQuotaExhausted()) {
      const remainingSec = Math.max(1, Math.ceil((this.#quotaCooldownUntilMs - Date.now()) / 1000));
      throw new QuotaExhaustedTransportError(
        `Relay transport for ${this.hostId} is in quota cooldown (${remainingSec}s remaining).`,
        {
          statusCode: 429,
          resetAt: new Date(this.#quotaCooldownUntilMs).toISOString(),
          retryAfterSec: remainingSec,
        },
      );
    }

    const brokerOrigin = this.#brokerOrigin;
    if (!brokerOrigin) {
      throw new Error(`RelayWssTransportAdapter requires explicit brokerUrl for split-origin relay (${this.hostId}).`);
    }
    const localIdentity = this.#config.localIdentity;
    if (!localIdentity) {
      throw new Error(`RelayWssTransportAdapter requires localIdentity for ${this.hostId}.`);
    }
    const attestation = this.#getValidBrokerAttestation();
    if (!attestation) {
      throw new Error(
        `RelayWssTransportAdapter requires a non-expired google-oidc-broker identityAttestation for ${this.hostId}.`,
      );
    }

    // Tear down any stale socket cleanly before opening a fresh E2EE tunnel
    this.#cleanupSocket(new Error('Reconnecting relay tunnel'), false);

    const defaultTimeoutMs = this.#config.connectTimeoutMs ?? DEFAULT_RELAY_CONNECT_TIMEOUT_MS;
    const rawConnectTimeoutMs =
      opts?.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs)
        ? Math.min(opts.timeoutMs, defaultTimeoutMs)
        : defaultTimeoutMs;
    if (opts?.signal?.aborted) {
      throw toConnectAbortError(opts.signal.reason, `Relay connect aborted for ${this.hostId}.`);
    }
    if (rawConnectTimeoutMs <= 0) {
      throw createConnectTimeoutError(
        `Relay connect timed out after ${rawConnectTimeoutMs}ms for ${this.hostId}.`,
      );
    }

    const connectTimeoutMs = Math.max(1, Math.floor(rawConnectTimeoutMs));
    const deadlineMs = Date.now() + connectTimeoutMs;
    const remainingMs = (): number => Math.max(0, deadlineMs - Date.now());
    const signal = opts?.signal;

    let ticketWsUrl: string;
    try {
      const ticketBudget = remainingMs();
      if (ticketBudget <= 0) {
        throw createConnectTimeoutError(
          `Relay connect timed out after ${connectTimeoutMs}ms for ${this.hostId}.`,
        );
      }
      const ticketRes = await this.#raceWithConnectBudget(
        requestRelayTicket({
          brokerUrl: brokerOrigin,
          identity: localIdentity,
          attestation,
          targetHostId: this.hostId,
          role: 'caller',
          fetchImpl: this.#fetchImpl,
          timeoutMs: ticketBudget,
        }),
        { timeoutMs: ticketBudget, signal },
        'Relay ticket request',
      );
      const trustedKeys: TrustedBrokerKey[] = [
        ...(this.#config.trustedBrokers ?? []),
        {
          brokerUrl: normalizeBrokerOrigin(attestation.brokerUrl),
          keyId: attestation.brokerKeyId,
          publicKeyPem: attestation.brokerPublicKeyPem,
        },
        ...this.#refreshedBrokerKeys,
      ];
      const resolveBudget = remainingMs();
      if (resolveBudget <= 0) {
        throw createConnectTimeoutError(
          `Relay connect timed out after ${connectTimeoutMs}ms for ${this.hostId}.`,
        );
      }
      const verifiedWs = await this.#raceWithConnectBudget(
        resolveVerifiedSplitOriginWsUrl({
          brokerUrl: brokerOrigin,
          ticketResponse: ticketRes,
          kind: 'relay',
          trustedBrokers: trustedKeys,
          expectedTargetHostId: this.hostId,
          expectedRole: 'caller',
          expectedPeerHostId: localIdentity.hostId,
          fetchImpl: this.#fetchImpl,
          timeoutMs: resolveBudget,
        }),
        { timeoutMs: resolveBudget, signal },
        'Relay split-origin verify',
      );
      if (verifiedWs.refreshedTrustedBrokers) {
        for (const k of verifiedWs.refreshedTrustedBrokers) {
          if (!this.#refreshedBrokerKeys.some((e) => e.keyId === k.keyId)) {
            this.#refreshedBrokerKeys.push(k);
          }
        }
      }
      ticketWsUrl = verifiedWs.wsUrl.toString();
    } catch (err) {
      if (isBrokerQuotaExhaustedError(err)) {
        throw this.#markQuotaExhausted({
          statusCode: err.statusCode,
          resetAt: err.resetAt,
          retryAfterSec: err.retryAfterSec,
          message: err.message,
        });
      }
      throw err;
    }

    if (signal?.aborted) {
      throw toConnectAbortError(signal.reason, `Relay connect aborted for ${this.hostId}.`);
    }
    const wsBudgetMs = remainingMs();
    if (wsBudgetMs <= 0) {
      throw createConnectTimeoutError(
        `Relay E2EE handshake timed out after ${connectTimeoutMs}ms for ${this.hostId}.`,
      );
    }

    const ws = this.#webSocketFactory(ticketWsUrl);
    ws.binaryType = 'arraybuffer';
    this.#ws = ws;

    const clientHelloState: ClientHelloState = createClientHello({
      callerHostId: localIdentity.hostId,
      callerPublicKeyPem: localIdentity.publicKeyPem,
      attestation,
      ...(this.#config.displayName ? { peerLabel: this.#config.displayName } : {}),
    });

    const card = await new Promise<HostCard>((resolveConnect, rejectConnect) => {
      let settled = false;
      let serverHelloDone = false;
      let timer: NodeJS.Timeout | null = null;

      const onAbort = () => {
        finishReject(
          toConnectAbortError(signal?.reason, `Relay E2EE handshake aborted for ${this.hostId}.`),
        );
      };

      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
        if (this.#ws === ws) {
          this.#cleanupSocket(err, false);
        } else {
          try {
            ws.close(1000, 'Handshake aborted');
          } catch {
            // ignore
          }
        }
        rejectConnect(err);
      };

      const finishResolve = (verifiedCard: HostCard) => {
        if (settled) return;
        settled = true;
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
        this.#connected = true;
        this.#lastCard = verifiedCard;
        this.#quotaCooldownUntilMs = 0;
        this.#attachActiveHandlers(ws);
        this.#startKeepalive(ws);
        resolveConnect(verifiedCard);
      };

      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener('abort', onAbort, { once: true });
      }

      timer = setTimeout(() => {
        finishReject(
          createConnectTimeoutError(
            `Relay E2EE handshake timed out after ${connectTimeoutMs}ms for ${this.hostId}.`,
          ),
        );
      }, wsBudgetMs);
      timer.unref();

      const onOpen = () => {
        if (settled) return;
        try {
          const helloFrame = encodeHandshakeFrame(ZERO_CONN_ID, clientHelloState.clientHello);
          ws.send(helloFrame);
        } catch (err) {
          finishReject(err instanceof Error ? err : new Error(String(err)));
        }
      };

      const onMessage = (ev: { readonly data: unknown }) => {
        if (settled) return;
        if (typeof ev.data === 'string') {
          return;
        }
        const rawBytes = toUint8Array(ev.data);
        if (!rawBytes) {
          finishReject(new Error('Relay received unexpected non-binary message during handshake.'));
          return;
        }

        let frame;
        try {
          frame = decodeRelayFrame(rawBytes);
        } catch (err) {
          finishReject(err instanceof Error ? err : new Error(String(err)));
          return;
        }

        if (frame.kind === RelayFrameKind.Control) {
          try {
            const ctrl = decodeControlFrame(frame);
            if (ctrl.type === 'quota_exceeded') {
              finishReject(
                this.#markQuotaExhausted({
                  statusCode: 429,
                  message: ctrl.message || 'Relay quota exhausted.',
                }),
              );
              return;
            }
            if (ctrl.type === 'device_revoked') {
              finishReject(
                new Error(`DEVICE_REVOKED: ${ctrl.reason || ctrl.message || 'Device revoked'}`),
              );
              return;
            }
            if (ctrl.type === 'host_offline') {
              finishReject(new Error(`Host offline: ${ctrl.message || this.hostId}`));
              return;
            }
            finishReject(
              new Error(ctrl.message || ctrl.code || `Relay control rejection: ${ctrl.type}`),
            );
          } catch (err) {
            finishReject(err instanceof Error ? err : new Error(String(err)));
          }
          return;
        }

        if (!serverHelloDone) {
          if (frame.kind !== RelayFrameKind.Handshake) {
            finishReject(
              new Error(`Expected ServerHello handshake frame (0x01), got 0x${frame.kind.toString(16)}.`),
            );
            return;
          }
          try {
            const serverHello = decodeHandshakeFrame<E2eeServerHello>(frame);
            const hs = processServerHelloAndCreateClientFinish({
              connId: frame.connId,
              clientHelloState,
              serverHello,
              expectedHostId: this.hostId,
              expectedHostPublicKeyPem: this.#config.publicKeyPem,
              callerPrivateKeyPem: localIdentity.privateKeyPem,
            });
            this.#cipher = hs.cipherState;
            serverHelloDone = true;

            const finishFrame = hs.cipherState.encryptJson({
              t: 'client_finish',
              finish: hs.clientFinish,
            });
            ws.send(finishFrame);
          } catch (err) {
            finishReject(err instanceof Error ? err : new Error(String(err)));
          }
          return;
        }

        // Second frame in 1-RTT handshake: encrypted HostCard (s2c counter = 0)
        if (frame.kind !== RelayFrameKind.EncryptedData || !this.#cipher) {
          finishReject(new Error('Expected encrypted HostCard frame (0x02) during handshake.'));
          return;
        }
        try {
          const inner = this.#cipher.decryptJson<TunnelInnerMessage>(frame);
          if (inner.t !== 'host_card') {
            finishReject(new Error(`Expected inner message "host_card", got "${inner.t}".`));
            return;
          }
          const parsed = HostCardSchema.safeParse(inner.card);
          if (!parsed.success) {
            finishReject(
              new Error(`Remote HostCard validation failed for ${this.hostId}: ${parsed.error.message}`),
            );
            return;
          }
          if (parsed.data.hostId !== this.hostId) {
            finishReject(
              new Error(
                `Remote HostCard hostId mismatch for ${this.hostId}: got "${parsed.data.hostId}".`,
              ),
            );
            return;
          }
          const handshakeCard = parsed.data as HostCard;
          ws.removeEventListener('open', onOpen);
          ws.removeEventListener('message', onMessage);
          ws.removeEventListener('close', onClose);
          ws.removeEventListener('error', onError);
          finishResolve(handshakeCard);
        } catch (err) {
          finishReject(err instanceof Error ? err : new Error(String(err)));
        }
      };

      const onClose = (ev: { readonly code?: number; readonly reason?: string }) => {
        const code = ev.code ?? 1006;
        const reason = ev.reason ?? '';
        if (code === WS_CLOSE_TRY_AGAIN_LATER) {
          finishReject(
            this.#markQuotaExhausted({
              statusCode: 503,
              message: reason || 'Relay quota/capacity exhausted (WS 1013).',
            }),
          );
          return;
        }
        if (code === WS_CLOSE_REVOKED) {
          finishReject(new Error(`DEVICE_REVOKED: ${reason || 'Device revoked (WS 4003)'}`));
          return;
        }
        if (code === WS_CLOSE_HOST_OFFLINE) {
          finishReject(new Error(`Host offline (WS 4004): ${reason || this.hostId}`));
          return;
        }
        finishReject(new Error(`Relay WebSocket closed during handshake (${code}): ${reason}`));
      };

      const onError = () => {
        if (!settled) {
          finishReject(new Error(`Relay WebSocket connection error for ${this.hostId}.`));
        }
      };

      ws.addEventListener('open', onOpen);
      ws.addEventListener('message', onMessage);
      ws.addEventListener('close', onClose);
      ws.addEventListener('error', onError);
    });

    if (!this.isConnected()) {
      throw new Error(`Relay transport for ${this.hostId} disconnected before A2A v1.0 verification.`);
    }

    if (signal?.aborted) {
      const abortErr = toConnectAbortError(signal.reason, `Relay connect aborted for ${this.hostId}.`);
      this.#cleanupSocket(abortErr, true);
      throw abortErr;
    }
    const probeBudgetMs = remainingMs();
    if (probeBudgetMs <= 0) {
      const timeoutErr = createConnectTimeoutError(
        `Relay connect timed out after ${connectTimeoutMs}ms for ${this.hostId}.`,
      );
      this.#cleanupSocket(timeoutErr, true);
      throw timeoutErr;
    }

    const probedCard = await this.#probeA2aAfterHandshake(card, probeBudgetMs, signal);
    this.#lastCard = probedCard;
    if (this.#subs.size > 0 && this.isConnected() && this.#a2aClient) {
      await this.#startEventStream(this.#computeLowestSubSeq());
    }
    return probedCard;
  }

  async #probeA2aAfterHandshake(
    handshakeCard: HostCard,
    connectTimeoutMs: number,
    signal?: AbortSignal,
  ): Promise<HostCard> {
    const rawChannel: RelayA2aChannel = {
      sendA2aRequest: <T = unknown>(
        method: string,
        params: Record<string, unknown>,
        opts: RelayA2aRequestOptions = {},
      ) => this.#sendRawRpc<T>(method, params, opts),
      streamA2aRequest: (
        method: string,
        params: Record<string, unknown>,
        opts: RelayA2aRequestOptions = {},
      ) => this.streamA2aRequest(method, params, opts),
    };
    const relayTransport = new RelayJsonRpcA2aTransport(rawChannel);
    const client = new A2aFleetClient({
      targetHostId: this.hostId,
      expectedPublicKeyPem: this.#config.publicKeyPem,
      relayTransport,
    });
    const probeTimeoutMs = Math.max(1, Math.min(connectTimeoutMs, 2_000));
    try {
      const res = await client.connectAndVerifyCard({
        expectedPublicKeyPem: this.#config.publicKeyPem,
        expectedHostId: this.hostId,
        timeoutMs: probeTimeoutMs,
        ...(signal !== undefined ? { signal } : {}),
        skipSameOriginCheck: true,
      });
      this.#a2aClient = client;
      this.#useA2a = true;
      this.#agentCardJson = res.agentCardJson;
      this.#activeA2aBinding = 'JSONRPC';
      return res.hostCard ?? handshakeCard;
    } catch (err) {
      this.#resetA2aState();
      const failure = err instanceof Error ? err : new Error(String(err));
      this.#cleanupSocket(failure, true);
      throw err;
    }
  }

  #attachActiveHandlers(ws: RuntimeWebSocket): void {
    ws.addEventListener('message', (ev) => {
      if (this.#ws !== ws) return;

      if (typeof ev.data === 'string') {
        if (ev.data === 'pong') {
          this.#clearPongTimer();
        }
        return;
      }

      const rawBytes = toUint8Array(ev.data);
      if (!rawBytes) return;

      let frame;
      try {
        frame = decodeRelayFrame(rawBytes);
      } catch (err) {
        this.#handleActiveDrop(
          err instanceof Error ? err : new Error(String(err)),
          'Malformed relay outer frame',
        );
        return;
      }

      if (frame.kind === RelayFrameKind.Control) {
        try {
          const ctrl = decodeControlFrame(frame);
          if (ctrl.type === 'quota_exceeded') {
            const qErr = this.#markQuotaExhausted({
              statusCode: 429,
              message: ctrl.message || 'Relay quota exhausted.',
            });
            this.#handleActiveDrop(qErr, qErr.message);
            return;
          }
          if (ctrl.type === 'device_revoked') {
            const rErr = new Error(
              `DEVICE_REVOKED: ${ctrl.reason || ctrl.message || 'Device revoked'}`,
            );
            this.#handleActiveDrop(rErr, rErr.message);
            return;
          }
          if (ctrl.type === 'host_offline') {
            const oErr = new Error(`Host offline: ${ctrl.message || this.hostId}`);
            this.#handleActiveDrop(oErr, oErr.message);
            return;
          }
        } catch {
          // ignore malformed control payload
        }
        return;
      }

      if (frame.kind !== RelayFrameKind.EncryptedData || !this.#cipher) {
        this.#handleActiveDrop(
          new Error(`Unexpected relay frame kind 0x${frame.kind.toString(16)} on active session.`),
          'Unexpected relay frame kind',
        );
        return;
      }

      let msg: TunnelInnerMessage;
      try {
        msg = validateTunnelInnerMessage(this.#cipher.decryptJson(frame));
      } catch (err) {
        const decErr = err instanceof Error ? err : new Error(String(err));
        this.#handleActiveDrop(decErr, `Relay E2EE decryption error: ${decErr.message}`);
        return;
      }

      this.#handleInnerMessage(msg);
    });

    ws.addEventListener('close', (ev) => {
      if (this.#ws !== ws) return;
      const code = ev.code ?? 1006;
      const reason = ev.reason ?? '';
      let dropErr: Error;
      if (code === WS_CLOSE_TRY_AGAIN_LATER) {
        dropErr = this.#markQuotaExhausted({
          statusCode: 503,
          message: reason || 'Relay quota exhausted (WS 1013).',
        });
      } else if (code === WS_CLOSE_REVOKED) {
        dropErr = new Error(`DEVICE_REVOKED: ${reason || 'Device revoked (WS 4003)'}`);
      } else if (code === WS_CLOSE_HOST_OFFLINE) {
        dropErr = new Error(`Host offline (WS 4004): ${reason || this.hostId}`);
      } else {
        dropErr = new Error(`Relay WebSocket closed (${code}): ${reason}`);
      }
      this.#handleActiveDrop(dropErr, dropErr.message);
    });

    ws.addEventListener('error', () => {
      if (this.#ws !== ws) return;
      this.#handleActiveDrop(
        new Error(`Relay WebSocket error for ${this.hostId}.`),
        'Relay WebSocket error',
      );
    });
  }

  #handleInnerMessage(msg: TunnelInnerMessage): void {
    if (msg.t === 'rpc_res') {
      const pending = this.#pendingRpcs.get(msg.id);
      if (pending) {
        this.#pendingRpcs.delete(msg.id);
        clearTimeout(pending.timer);
        pending.cleanupAbort?.();
        if (msg.error) {
          pending.reject(
            new RemoteRpcError(
              msg.error.message || `Remote RPC error ${msg.error.code}`,
              msg.error.code,
            ),
          );
        } else {
          pending.resolve(msg.result);
        }
        return;
      }
      const pendingStream = this.#pendingStreams.get(msg.id);
      if (pendingStream) {
        this.#pendingStreams.delete(msg.id);
        if (msg.error) {
          pendingStream.end(
            new RemoteRpcError(
              msg.error.message || `Remote RPC error ${msg.error.code}`,
              msg.error.code,
            ),
          );
        } else {
          if (msg.result !== undefined) {
            pendingStream.push(msg.result);
          }
          pendingStream.end();
        }
      }
      return;
    }

    if (msg.t === 'rpc_stream_chunk') {
      const pendingStream = this.#pendingStreams.get(msg.id);
      if (!pendingStream) return;
      pendingStream.push(msg.payload);
      return;
    }

    if (msg.t === 'rpc_stream_end') {
      const pendingStream = this.#pendingStreams.get(msg.id);
      if (!pendingStream) return;
      this.#pendingStreams.delete(msg.id);
      if (msg.error) {
        pendingStream.end(
          new RemoteRpcError(
            msg.error.message || `Remote RPC stream error ${msg.error.code}`,
            msg.error.code,
          ),
        );
      } else {
        pendingStream.end();
      }
    }
  }

  #startKeepalive(ws: RuntimeWebSocket): void {
    this.#stopKeepalive();
    this.#pingTimer = setInterval(() => {
      if (this.#ws !== ws || ws.readyState !== globalThis.WebSocket.OPEN) {
        this.#stopKeepalive();
        return;
      }
      try {
        // Text "ping" is answered "pong" immediately by the Relay Gateway without waking the peer
        ws.send('ping');
      } catch {
        this.#handleActiveDrop(new Error('Failed to send relay keepalive ping'), 'Relay ping send error');
        return;
      }
      this.#clearPongTimer();
      this.#pongTimer = setTimeout(() => {
        if (this.#ws !== ws) return;
        this.#handleActiveDrop(
          new Error(`Relay keepalive pong timeout after ${this.#pongTimeoutMs}ms`),
          'Relay ping/pong liveness timeout',
        );
      }, this.#pongTimeoutMs);
      this.#pongTimer.unref();
    }, this.#pingIntervalMs);
    this.#pingTimer.unref();
  }

  #clearPongTimer(): void {
    if (this.#pongTimer) {
      clearTimeout(this.#pongTimer);
      this.#pongTimer = null;
    }
  }

  #stopKeepalive(): void {
    if (this.#pingTimer) {
      clearInterval(this.#pingTimer);
      this.#pingTimer = null;
    }
    this.#clearPongTimer();
  }

  #handleActiveDrop(err: Error, dropReason: string): void {
    const wasConnected = this.#connected;
    this.#cleanupSocket(err, false);
    if (!this.#closed && wasConnected) {
      this.#config.onTransportDrop?.(dropReason);
    }
  }

  #cleanupSocket(rejectReason: Error, sendClose: boolean): void {
    this.#eventStreamAttempt = 0;
    this.#stopEventStream();
    this.#stopKeepalive();
    this.#connected = false;

    const ws = this.#ws;
    this.#ws = null;
    if (ws) {
      try {
        if (
          sendClose &&
          (ws.readyState === globalThis.WebSocket.OPEN ||
            ws.readyState === globalThis.WebSocket.CONNECTING)
        ) {
          ws.close(1000, 'Client disconnect');
        } else if (
          ws.readyState === globalThis.WebSocket.OPEN ||
          ws.readyState === globalThis.WebSocket.CONNECTING
        ) {
          ws.close(1000, 'Session reset');
        }
      } catch {
        // ignore close failure
      }
    }

    if (this.#cipher) {
      this.#cipher.destroy();
      this.#cipher = null;
    }

    for (const [id, pending] of this.#pendingRpcs.entries()) {
      this.#pendingRpcs.delete(id);
      clearTimeout(pending.timer);
      pending.cleanupAbort?.();
      pending.reject(rejectReason);
    }

    for (const [id, stream] of this.#pendingStreams.entries()) {
      this.#pendingStreams.delete(id);
      stream.end(rejectReason);
    }

    this.#resetA2aState();
  }

  #computeLowestSubSeq(): number {
    if (this.#subs.size === 0) return this.#lastEventSeq;
    let minSeq = Number.POSITIVE_INFINITY;
    for (const sub of this.#subs) {
      if (sub.afterEventSeq < minSeq) minSeq = sub.afterEventSeq;
    }
    return Number.isFinite(minSeq) ? minSeq : this.#lastEventSeq;
  }

  #sendEncrypted(msg: TunnelInnerMessage): void {
    if (!this.isConnected() || !this.#ws || !this.#cipher) {
      throw new Error(`Relay transport for ${this.hostId} is not connected.`);
    }
    const frame = this.#cipher.encryptJson(msg);
    this.#ws.send(frame);
  }

  #stopEventStream(): void {
    if (this.#eventStreamReconnectTimer) {
      clearTimeout(this.#eventStreamReconnectTimer);
      this.#eventStreamReconnectTimer = null;
    }
    if (this.#eventStreamAbort) {
      const ac = this.#eventStreamAbort;
      this.#eventStreamAbort = null;
      ac.abort();
    }
  }

  #scheduleEventStreamReconnect(): void {
    if (
      this.#closed ||
      this.#eventStreamReconnectTimer ||
      !this.isConnected() ||
      !this.#a2aClient ||
      this.#subs.size === 0
    ) {
      return;
    }
    const delay = computeBackoffDelay(this.#eventStreamAttempt);
    this.#eventStreamAttempt += 1;
    this.#eventStreamReconnectTimer = setTimeout(() => {
      this.#eventStreamReconnectTimer = null;
      if (!this.#closed && this.isConnected() && this.#a2aClient && this.#subs.size > 0) {
        void this.#startEventStream(this.#computeLowestSubSeq());
      }
    }, delay);
    this.#eventStreamReconnectTimer.unref();
  }

  #dispatchEventStreamFrame(frame: unknown): void {
    if (!frame || typeof frame !== 'object' || Array.isArray(frame)) return;
    const rec = frame as Record<string, unknown>;
    const gap = rec['ev_gap'];
    if (gap && typeof gap === 'object' && !Array.isArray(gap)) {
      const oldestRaw = (gap as Record<string, unknown>)['oldestAvailableSeq'];
      const oldest = typeof oldestRaw === 'number' && Number.isFinite(oldestRaw) ? oldestRaw : 0;
      for (const sub of this.#subs) {
        sub.onGap?.(oldest);
      }
      return;
    }
    const rawEnv = rec['envelope'];
    if (rawEnv === undefined) return;
    const parsed = EventEnvelopeSchema.safeParse(rawEnv);
    if (!parsed.success) return;
    const ev = parsed.data as EventEnvelope;
    if (ev.eventSeq > this.#lastEventSeq) {
      this.#lastEventSeq = ev.eventSeq;
    }
    for (const sub of this.#subs) {
      if (ev.eventSeq > sub.afterEventSeq) {
        sub.afterEventSeq = ev.eventSeq;
        sub.onEvent(ev);
      }
    }
  }

  #startEventStream(afterEventSeq: number): Promise<void> {
    this.#stopEventStream();
    const client = this.#a2aClient;
    if (!this.isConnected() || !client || this.#subs.size === 0) {
      return Promise.resolve();
    }
    const ac = new AbortController();
    this.#eventStreamAbort = ac;
    const cursor = Math.max(0, afterEventSeq);

    return new Promise<void>((resolveOpen) => {
      let resolved = false;
      const markReady = () => {
        if (resolved) return;
        resolved = true;
        resolveOpen();
      };

      void (async () => {
        try {
          for await (const frame of client.streamExtension<unknown>(
            'ag.events/subscribe',
            { afterEventSeq: cursor },
            {
              signal: ac.signal,
              onOpen: markReady,
            },
          )) {
            if (ac.signal.aborted || this.#closed) return;
            this.#eventStreamAttempt = 0;
            this.#dispatchEventStreamFrame(frame);
          }
        } catch {
          // Stream closed, aborted, or errored; retry with backoff while the WS stays connected.
        } finally {
          markReady();
          if (this.#eventStreamAbort === ac) {
            this.#eventStreamAbort = null;
          }
        }
        if (!ac.signal.aborted && !this.#closed && this.isConnected() && this.#subs.size > 0) {
          this.#scheduleEventStreamReconnect();
        }
      })();
    });
  }

  async disconnect(): Promise<void> {
    this.#closed = true;
    this.#subs.clear();
    this.#eventStreamAttempt = 0;
    this.#stopEventStream();
    this.#cleanupSocket(new Error(`Relay transport for ${this.hostId} disconnected.`), true);
  }

  async #ensureConnectedForRequest(): Promise<void> {
    if (this.#closed) {
      throw new Error(`Transport for ${this.hostId} is closed.`);
    }
    if (!this.isConnected() || this.#cipher?.needsRekey()) {
      if (this.#cipher?.needsRekey()) {
        this.#cleanupSocket(new Error('Re-keying E2EE session'), true);
      }
      await this.connect();
    }
  }

  #sendRawRpc<TResult = unknown>(
    method: string,
    params: Record<string, unknown>,
    opts: RelayA2aRequestOptions = {},
  ): Promise<TResult> {
    if (opts.signal?.aborted) {
      const reason = opts.signal.reason;
      return Promise.reject(
        reason instanceof Error ? reason : new DOMException('Relay RPC request aborted.', 'AbortError'),
      );
    }

    const id = opts.requestId || randomUUID();
    const timeoutMs = opts.timeoutMs ?? DEFAULT_RELAY_RPC_TIMEOUT_MS;

    return new Promise<TResult>((resolvePromise, rejectPromise) => {
      let cleanupAbort: (() => void) | undefined;
      const timer = setTimeout(() => {
        if (this.#pendingRpcs.delete(id)) {
          cleanupAbort?.();
          rejectPromise(new Error(`Relay RPC "${method}" timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);
      timer.unref();

      if (opts.signal) {
        const onAbort = () => {
          if (this.#pendingRpcs.delete(id)) {
            clearTimeout(timer);
            const reason = opts.signal?.reason;
            rejectPromise(
              reason instanceof Error
                ? reason
                : new DOMException(`Relay RPC "${method}" aborted.`, 'AbortError'),
            );
          }
        };
        opts.signal.addEventListener('abort', onAbort, { once: true });
        cleanupAbort = () => opts.signal?.removeEventListener('abort', onAbort);
      }

      this.#pendingRpcs.set(id, {
        resolve: resolvePromise as (v: unknown) => void,
        reject: rejectPromise,
        timer,
        cleanupAbort,
      });

      try {
        this.#sendEncrypted({
          t: 'rpc_req',
          id,
          method,
          params,
          ...(opts.lease !== undefined ? { lease: opts.lease } : {}),
          ...(opts.headers !== undefined ? { headers: opts.headers } : {}),
        });
      } catch (err) {
        this.#pendingRpcs.delete(id);
        clearTimeout(timer);
        cleanupAbort?.();
        rejectPromise(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /**
   * Sends a unary A2A v1.0 JSON-RPC request over the E2EE relay tunnel with optional
   * `headers` (`A2A-Version`, `A2A-Extensions`) and `lease`.
   */
  async sendA2aRequest<TResult = unknown>(
    method: string,
    params: Record<string, unknown>,
    opts: RelayA2aRequestOptions = {},
  ): Promise<TResult> {
    await this.#ensureConnectedForRequest();
    return this.#sendRawRpc<TResult>(method, params, opts);
  }

  /**
   * Sends a streaming A2A v1.0 JSON-RPC request over the E2EE relay tunnel and yields
   * payloads from incoming `rpc_stream_chunk` frames until `rpc_stream_end`.
   */
  async *streamA2aRequest(
    method: string,
    params: Record<string, unknown>,
    opts: RelayA2aRequestOptions = {},
  ): AsyncGenerator<unknown, void, undefined> {
    await this.#ensureConnectedForRequest();
    if (opts.signal?.aborted) {
      const reason = opts.signal.reason;
      throw reason instanceof Error
        ? reason
        : new DOMException(`Relay RPC stream "${method}" aborted.`, 'AbortError');
    }

    const id = opts.requestId || randomUUID();
    const stream = new PendingRelayStream();
    this.#pendingStreams.set(id, stream);

    let sentRequest = false;
    let cancelSent = false;
    const sendCancelIfNeeded = () => {
      if (cancelSent || !sentRequest || !this.isConnected()) return;
      cancelSent = true;
      try {
        this.#sendEncrypted({ t: 'rpc_stream_cancel', id });
      } catch {
        // ignore send failure during teardown
      }
    };

    const onAbort = () => {
      const wasPending = this.#pendingStreams.delete(id);
      if (wasPending) {
        sendCancelIfNeeded();
      }
      const reason = opts.signal?.reason;
      stream.end(
        reason instanceof Error
          ? reason
          : new DOMException(`Relay RPC stream "${method}" aborted.`, 'AbortError'),
      );
    };
    if (opts.signal) {
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }

    try {
      this.#sendEncrypted({
        t: 'rpc_req',
        id,
        method,
        params,
        ...(opts.lease !== undefined ? { lease: opts.lease } : {}),
        ...(opts.headers !== undefined ? { headers: opts.headers } : {}),
      });
      sentRequest = true;
      opts.onOpen?.();

      while (true) {
        const next = await stream.next();
        if (next.done) break;
        yield next.value;
      }
    } finally {
      const wasPending = this.#pendingStreams.delete(id);
      if (opts.signal) {
        opts.signal.removeEventListener('abort', onAbort);
      }
      if (wasPending) {
        sendCancelIfNeeded();
      }
    }
  }

  async invoke<TResult = unknown>(req: TransportRequest): Promise<TResult> {
    await this.#ensureConnectedForRequest();

    const client = this.#a2aClient;
    if (!client) {
      throw new Error(`Relay transport for ${this.hostId} is not connected.`);
    }

    try {
      const result = (await client.invokeLegacyMapped(req.method, req.params, {
        ...(req.lease !== undefined ? { lease: req.lease } : {}),
        ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
        ...(req.requestId ? { requestId: req.requestId } : {}),
      })) as TResult;
      if (req.method === 'host/card' && client.verifiedAgentCardJson) {
        this.#agentCardJson = client.verifiedAgentCardJson;
        this.#activeA2aBinding = 'JSONRPC';
        this.#lastCard = result as unknown as HostCard;
      }
      return result;
    } catch (err) {
      if (isAgentCardVerificationError(err)) {
        throw err;
      }
      const rpcErr = toRemoteRpcError(err);
      if (rpcErr) throw rpcErr;
      throw err;
    }
  }

  async subscribeEvents(
    afterEventSeq: number,
    onEvent: (ev: EventEnvelope) => void,
    onGap?: (oldestAvailableSeq: number) => void,
  ): Promise<() => void> {
    const sub: TransportEventSub = {
      afterEventSeq: Math.max(0, afterEventSeq),
      onEvent,
      onGap,
    };
    this.#subs.add(sub);

    if (this.isConnected() && this.#a2aClient) {
      await this.#startEventStream(this.#computeLowestSubSeq());
    }

    return () => {
      this.#subs.delete(sub);
      if (this.#subs.size === 0) {
        this.#stopEventStream();
      }
    };
  }
}
