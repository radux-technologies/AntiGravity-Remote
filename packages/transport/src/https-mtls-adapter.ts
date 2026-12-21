import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  EventEnvelopeSchema,
  type A2aProtocolBinding,
  type EventEnvelope,
  type HostCard,
  type HttpsTlsMode,
} from '@ag-remote/protocol';
import {
  computeBackoffDelay,
  createConnectTimeoutError,
  toConnectAbortError,
  type HostConnectionConfig,
  type TransportAdapter,
  type TransportConnectOptions,
  type TransportEventSub,
  type TransportRequest,
} from './adapter.js';
import {
  A2aFleetClient,
  A2aHttpError,
  isAgentCardVerificationError,
  toRemoteRpcError,
} from './a2a-client-transport.js';

class HttpsRpcHttpError extends Error {
  readonly statusCode: number;
  readonly responseBody: string;

  constructor(statusCode: number, responseBody: string) {
    super(`HTTPS RPC ${statusCode}: ${responseBody.slice(0, 512)}`);
    this.name = 'HttpsRpcHttpError';
    this.statusCode = statusCode;
    this.responseBody = responseBody;
  }
}

const DEFAULT_PREFERRED_A2A_BINDINGS: readonly A2aProtocolBinding[] = [
  'JSONRPC',
  'HTTP+JSON',
  'GRPC',
];

function normalizeFingerprint(hex: string): string {
  return hex.replace(/:/g, '').trim().toLowerCase();
}

function validateSha256Fingerprint(raw: string, contextLabel: string): string {
  const norm = normalizeFingerprint(raw);
  if (!/^[a-f0-9]{64}$/.test(norm)) {
    throw new Error(`Invalid TLS SHA-256 certificate fingerprint in ${contextLabel}.`);
  }
  return norm;
}

/**
 * Direct TLS 1.3 mTLS / PoP transport over LAN / Tailscale / WireGuard.
 * Uses strict A2A v1.0 (`POST /a2a` JSON-RPC 2.0, `/v1/*` REST, and optional `:8444` gRPC)
 * for RPCs and `ag.events/subscribe` over `POST /a2a` SSE with `afterEventSeq` automatic replay on disconnect.
 */
export class HttpsMtlsTransportAdapter implements TransportAdapter {
  readonly kind = 'https-mtls' as const;
  readonly hostId: string;

  readonly #config: HostConnectionConfig;
  readonly #baseUrl: URL;
  readonly #tlsMode: HttpsTlsMode;
  readonly #expectedFingerprint: string | null;
  readonly #subs = new Set<TransportEventSub>();
  #connected = false;
  #closed = false;
  #lastEventSeq = 0;
  #lastCard: HostCard | null = null;
  #sseAbort: AbortController | null = null;
  #sseReconnectTimer: NodeJS.Timeout | null = null;
  #sseAttempt = 0;
  #clientCert: Buffer | undefined;
  #clientKey: Buffer | undefined;
  #caCert: Buffer | undefined;
  #useA2a = false;
  #a2aClient: A2aFleetClient | null = null;
  #agentCardJson: Record<string, unknown> | undefined = undefined;
  #activeA2aBinding: A2aProtocolBinding | undefined = undefined;

  constructor(config: HostConnectionConfig) {
    this.#config = config;
    this.hostId = config.hostId;
    this.#tlsMode = config.tlsMode ?? 'mtls';
    this.#baseUrl = new URL(config.endpoint);
    if (this.#baseUrl.protocol !== 'https:' && this.#baseUrl.protocol !== 'http:') {
      throw new Error(`Unsupported https-mtls endpoint protocol: ${this.#baseUrl.protocol}`);
    }
    if (this.#baseUrl.protocol === 'http:') {
      const h = this.#baseUrl.hostname.toLowerCase();
      const isLoopback = h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
      if (!isLoopback) {
        throw new Error(
          `Plaintext http endpoints are restricted to loopback addresses (got "${this.#baseUrl.hostname}").`,
        );
      }
    }

    this.#expectedFingerprint = config.certFingerprintSha256
      ? validateSha256Fingerprint(config.certFingerprintSha256, `config for ${this.hostId}`)
      : null;

    const resolveOptionalCert = (
      explicitPath: string | undefined,
      defaultNames: readonly string[],
    ): Buffer | undefined => {
      if (explicitPath) {
        return readFileSync(explicitPath);
      }
      if (config.defaultCertsDir) {
        for (const name of defaultNames) {
          const candidate = join(config.defaultCertsDir, name);
          if (existsSync(candidate)) {
            return readFileSync(candidate);
          }
        }
      }
      return undefined;
    };

    // Only auto-load Fleet mTLS certs/CA from defaultCertsDir when tlsMode === 'mtls'.
    // In 'system-ca-pop', omit default ca.crt so Node validates public/ACME certs via system roots.
    // In 'pinned-pop', verify self-signed TLS 1.3 cert strictly by SHA-256 fingerprint pin + Ed25519 PoP.
    if (this.#tlsMode === 'mtls') {
      this.#clientCert = resolveOptionalCert(config.clientCertPath, ['host.crt', 'client.crt', 'client.pem']);
      this.#clientKey = resolveOptionalCert(config.clientKeyPath, ['host.key', 'client.key']);
      this.#caCert = resolveOptionalCert(config.caCertPath, ['ca.crt', 'ca.pem']);
    } else if (this.#tlsMode === 'system-ca-pop') {
      this.#caCert = config.caCertPath ? readFileSync(config.caCertPath) : undefined;
    } else if (this.#tlsMode === 'pinned-pop') {
      if (!this.#expectedFingerprint) {
        throw new Error(
          `HttpsMtlsTransportAdapter in tlsMode="pinned-pop" requires a valid 64-hex certFingerprintSha256 for ${this.hostId}.`,
        );
      }
    }
  }

  get tlsMode(): HttpsTlsMode {
    return this.#tlsMode;
  }

  getActiveTransportKind(): 'https-mtls' {
    return this.kind;
  }

  isConnected(): boolean {
    return this.#connected;
  }

  getLastEventSeq(): number {
    return this.#lastEventSeq;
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
    this.#a2aClient?.close();
    this.#useA2a = false;
    this.#a2aClient = null;
    this.#agentCardJson = undefined;
    this.#activeA2aBinding = undefined;
  }

  #getOrCreateA2aClient(): A2aFleetClient {
    if (this.#a2aClient) return this.#a2aClient;
    const localId = this.#config.localIdentity;
    const client = new A2aFleetClient({
      baseUrl: this.#baseUrl.origin,
      targetHostId: this.hostId,
      ...(this.#config.publicKeyPem ? { expectedPublicKeyPem: this.#config.publicKeyPem } : {}),
      ...(localId ? { popIdentity: { hostId: localId.hostId, privateKeyPem: localId.privateKeyPem } } : {}),
      ...(this.#expectedFingerprint ? { certFingerprintSha256: this.#expectedFingerprint } : {}),
      ...(this.#caCert !== undefined ? { caPem: this.#caCert } : {}),
      ...(this.#tlsMode === 'mtls' && this.#clientCert !== undefined
        ? { clientCertPem: this.#clientCert }
        : {}),
      ...(this.#tlsMode === 'mtls' && this.#clientKey !== undefined
        ? { clientKeyPem: this.#clientKey }
        : {}),
      tlsMode: this.#tlsMode,
      preferredBindings:
        this.#config.preferredBindings && this.#config.preferredBindings.length > 0
          ? [...this.#config.preferredBindings]
          : [...DEFAULT_PREFERRED_A2A_BINDINGS],
      allowInsecureLoopbackHttp: this.#baseUrl.protocol === 'http:',
    });
    this.#a2aClient = client;
    return client;
  }

  async connect(opts?: TransportConnectOptions): Promise<HostCard> {
    this.#closed = false;
    const defaultMs = this.#config.connectTimeoutMs ?? 15_000;
    const clampedTimeoutMs =
      opts?.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs)
        ? Math.min(opts.timeoutMs, defaultMs)
        : defaultMs;

    if (opts?.signal?.aborted) {
      this.#connected = false;
      this.#resetA2aState();
      throw toConnectAbortError(opts.signal.reason, `HTTPS connect aborted for ${this.hostId}.`);
    }
    if (clampedTimeoutMs <= 0) {
      this.#connected = false;
      this.#resetA2aState();
      throw createConnectTimeoutError(
        `HTTPS connect timed out after ${clampedTimeoutMs}ms for ${this.hostId}.`,
      );
    }

    const effectiveTimeoutMs = Math.max(1, Math.floor(clampedTimeoutMs));
    const deadlineMs = Date.now() + effectiveTimeoutMs;
    const remainingMs = (): number => Math.max(0, deadlineMs - Date.now());

    const ac = new AbortController();
    const onCallerAbort = () => {
      this.#connected = false;
      ac.abort(
        toConnectAbortError(opts?.signal?.reason, `HTTPS connect aborted for ${this.hostId}.`),
      );
    };
    if (opts?.signal) {
      opts.signal.addEventListener('abort', onCallerAbort, { once: true });
    }
    const timer = setTimeout(() => {
      this.#connected = false;
      ac.abort(
        createConnectTimeoutError(
          `HTTPS connect timed out after ${effectiveTimeoutMs}ms for ${this.hostId}.`,
        ),
      );
    }, effectiveTimeoutMs);
    timer.unref();

    const a2aClient = this.#getOrCreateA2aClient();
    const attemptA2aConnect = async () => {
      if (ac.signal.aborted) {
        throw toConnectAbortError(ac.signal.reason, `HTTPS connect aborted for ${this.hostId}.`);
      }
      const budgetMs = remainingMs();
      if (budgetMs <= 0) {
        throw createConnectTimeoutError(
          `HTTPS connect timed out after ${effectiveTimeoutMs}ms for ${this.hostId}.`,
        );
      }
      return a2aClient.connectAndVerifyCard({
        ...(this.#config.publicKeyPem ? { expectedPublicKeyPem: this.#config.publicKeyPem } : {}),
        expectedHostId: this.hostId,
        timeoutMs: budgetMs,
        signal: ac.signal,
      });
    };

    try {
      let a2aRes: Awaited<ReturnType<A2aFleetClient['connectAndVerifyCard']>>;
      try {
        a2aRes = await attemptA2aConnect();
      } catch (err) {
        if (ac.signal.aborted) {
          this.#connected = false;
          this.#resetA2aState();
          throw toConnectAbortError(ac.signal.reason, `HTTPS connect aborted for ${this.hostId}.`);
        }
        if (isAgentCardVerificationError(err)) {
          this.#connected = false;
          this.#resetA2aState();
          throw err;
        }
        const errMsg = err instanceof Error ? err.message : String(err);
        const errEnvelopeCode =
          (err as { envelopeCode?: unknown; code?: unknown } | null)?.envelopeCode ??
          (err as { code?: unknown } | null)?.code;
        const errDataCode = (
          (err as { data?: { code?: unknown } } | null)?.data ?? undefined
        )?.code;
        const isUntrustedPeer =
          (err instanceof A2aHttpError &&
            err.statusCode === 403 &&
            /UNTRUSTED_PEER|untrusted peer|unknown peer/i.test(err.responseBody)) ||
          errDataCode === 'UNTRUSTED_PEER' ||
          ((errEnvelopeCode === 403 ||
            errEnvelopeCode === -32000 ||
            errEnvelopeCode === -32003 ||
            errEnvelopeCode === -32004) &&
            /UNTRUSTED_PEER|untrusted peer|unknown peer/i.test(errMsg)) ||
          /\bUNTRUSTED_PEER\b/.test(errMsg);
        if (isUntrustedPeer) {
          if (this.#config.identityAttestation && this.#config.localIdentity) {
            try {
              const enrollBudgetMs = remainingMs();
              if (enrollBudgetMs <= 0) {
                throw createConnectTimeoutError(
                  `HTTPS connect timed out after ${effectiveTimeoutMs}ms for ${this.hostId}.`,
                );
              }
              await a2aClient.invokeExtension(
                'ag.peer/enroll',
                {
                  attestation: this.#config.identityAttestation,
                  ...(this.#config.displayName ? { peerLabel: this.#config.displayName } : {}),
                },
                { timeoutMs: enrollBudgetMs, signal: ac.signal },
              );
              a2aRes = await attemptA2aConnect();
            } catch (enrollErr) {
              this.#connected = false;
              this.#resetA2aState();
              if (ac.signal.aborted) {
                throw toConnectAbortError(
                  ac.signal.reason,
                  `HTTPS connect aborted for ${this.hostId}.`,
                );
              }
              throw enrollErr;
            }
          } else {
            this.#connected = false;
            this.#resetA2aState();
            throw new HttpsRpcHttpError(
              err instanceof A2aHttpError ? err.statusCode : 403,
              err instanceof A2aHttpError ? err.responseBody : errMsg,
            );
          }
        } else {
          this.#connected = false;
          this.#resetA2aState();
          throw err;
        }
      }

      if (ac.signal.aborted) {
        this.#connected = false;
        this.#resetA2aState();
        throw toConnectAbortError(ac.signal.reason, `HTTPS connect aborted for ${this.hostId}.`);
      }

      if (this.#closed) {
        this.#connected = false;
        this.#resetA2aState();
        throw new Error(`Transport for ${this.hostId} is closed.`);
      }

      if (!a2aRes.hostCard) {
        this.#connected = false;
        this.#resetA2aState();
        throw new Error(
          `Remote AgentCard for ${this.hostId} is missing required host-telemetry metadata.`,
        );
      }

      this.#agentCardJson = a2aRes.agentCardJson;
      this.#activeA2aBinding = a2aRes.binding;
      this.#useA2a = true;
      this.#connected = true;
      this.#lastCard = a2aRes.hostCard;
      if (this.#subs.size > 0 && !this.#sseAbort) {
        this.#openSseStream();
      }
      return a2aRes.hostCard;
    } finally {
      clearTimeout(timer);
      if (opts?.signal) {
        opts.signal.removeEventListener('abort', onCallerAbort);
      }
    }
  }

  async disconnect(): Promise<void> {
    this.#closed = true;
    this.#connected = false;
    this.#resetA2aState();
    if (this.#sseReconnectTimer) {
      clearTimeout(this.#sseReconnectTimer);
      this.#sseReconnectTimer = null;
    }
    if (this.#sseAbort) {
      this.#sseAbort.abort();
      this.#sseAbort = null;
    }
  }

  async invoke<TResult = unknown>(req: TransportRequest): Promise<TResult> {
    if (this.#closed) {
      throw new Error(`Transport for ${this.hostId} is closed.`);
    }

    const client = this.#a2aClient ?? this.#getOrCreateA2aClient();
    try {
      const result = (await client.invokeLegacyMapped(req.method, req.params, {
        ...(req.lease !== undefined ? { lease: req.lease } : {}),
        ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
        ...(req.requestId ? { requestId: req.requestId } : {}),
      })) as TResult;
      if (req.method === 'host/card' && client.verifiedAgentCardJson) {
        this.#useA2a = true;
        this.#agentCardJson = client.verifiedAgentCardJson;
        this.#activeA2aBinding = client.activeBinding;
        this.#lastCard = result as unknown as HostCard;
      }
      return result;
    } catch (err) {
      if (isAgentCardVerificationError(err)) {
        throw err;
      }
      const rpcErr = toRemoteRpcError(err);
      if (rpcErr) throw rpcErr;
      if (err instanceof A2aHttpError) {
        throw new HttpsRpcHttpError(err.statusCode, err.responseBody);
      }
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
    if (!this.#closed && !this.#sseAbort) {
      this.#openSseStream();
    }
    return () => {
      this.#subs.delete(sub);
      if (this.#subs.size === 0 && this.#sseAbort) {
        this.#sseAbort.abort();
        this.#sseAbort = null;
      }
    };
  }

  #computeLowestSubSeq(): number {
    if (this.#subs.size === 0) return this.#lastEventSeq;
    let minSeq = Number.POSITIVE_INFINITY;
    for (const s of this.#subs) {
      if (s.afterEventSeq < minSeq) minSeq = s.afterEventSeq;
    }
    return Number.isFinite(minSeq) ? minSeq : this.#lastEventSeq;
  }

  #openSseStream(): void {
    if (this.#closed || this.#sseAbort || this.#subs.size === 0) return;

    const ac = new AbortController();
    this.#sseAbort = ac;
    const cursor = this.#computeLowestSubSeq();
    const client = this.#getOrCreateA2aClient();

    void (async () => {
      let dropReason: string | null = null;
      try {
        for await (const frame of client.streamExtension<unknown>(
          'ag.events/subscribe',
          { afterEventSeq: cursor },
          {
            signal: ac.signal,
            onOpen: () => {
              if (!ac.signal.aborted && !this.#closed) {
                this.#sseAttempt = 0;
                this.#connected = true;
              }
            },
          },
        )) {
          if (ac.signal.aborted || this.#closed) return;
          this.#dispatchEventStreamFrame(frame);
        }
        dropReason = 'HTTPS ag.events/subscribe stream closed';
      } catch (err) {
        if (ac.signal.aborted || this.#closed) return;
        const msg = err instanceof Error ? err.message : String(err);
        dropReason = `HTTPS ag.events/subscribe error: ${msg}`;
      } finally {
        if (this.#sseAbort === ac) {
          this.#sseAbort = null;
        }
      }

      if (!ac.signal.aborted && !this.#closed) {
        this.#connected = false;
        if (this.#subs.size > 0) {
          this.#config.onTransportDrop?.(dropReason ?? 'HTTPS ag.events/subscribe stream closed');
          this.#scheduleSseReconnect();
        }
      }
    })();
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
    const parsedEv = EventEnvelopeSchema.safeParse(rawEnv);
    if (!parsedEv.success) return;
    const ev = parsedEv.data as EventEnvelope;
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

  #scheduleSseReconnect(): void {
    if (this.#closed || this.#sseReconnectTimer || this.#subs.size === 0) return;
    const delay = computeBackoffDelay(this.#sseAttempt);
    this.#sseAttempt += 1;
    this.#sseReconnectTimer = setTimeout(() => {
      this.#sseReconnectTimer = null;
      this.#openSseStream();
    }, delay);
    this.#sseReconnectTimer.unref();
  }

  getCachedCard(): HostCard | null {
    return this.#lastCard;
  }
}
