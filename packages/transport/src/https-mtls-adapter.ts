import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { request as httpsRequest, type ClientRequest } from 'node:http';
import { request as tlsHttpsRequest, type RequestOptions as HttpsRequestOptions } from 'node:https';
import { join } from 'node:path';
import {
  checkServerIdentity as defaultCheckServerIdentity,
  type PeerCertificate,
  type TLSSocket,
} from 'node:tls';
import {
  EventEnvelopeSchema,
  signHttpPopHeaders,
  timingSafeEqualStrings,
  verifyHostCard,
  type A2aProtocolBinding,
  type EventEnvelope,
  type HostCard,
  type HttpsTlsMode,
} from '@ag-remote/protocol';
import {
  buildTransportRpcParams,
  computeBackoffDelay,
  RemoteRpcError,
  type HostConnectionConfig,
  type TransportAdapter,
  type TransportEventSub,
  type TransportRequest,
} from './adapter.js';
import {
  A2aFleetClient,
  A2aHttpError,
  isA2aUnsupportedError,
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

const MAX_HTTPS_RPC_RESPONSE_BYTES = 16 * 1024 * 1024; // 16 MiB
const MAX_HTTPS_SSE_BUFFER_BYTES = 4 * 1024 * 1024; // 4 MiB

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

function getCertSha256(cert: PeerCertificate | undefined): string | null {
  if (!cert) return null;
  if (typeof cert.fingerprint256 === 'string' && cert.fingerprint256.length > 0) {
    return normalizeFingerprint(cert.fingerprint256);
  }
  if (cert.raw && cert.raw.length > 0) {
    return createHash('sha256').update(cert.raw).digest('hex').toLowerCase();
  }
  return null;
}

/**
 * Direct TLS 1.3 mTLS transport over LAN / Tailscale / WireGuard.
 * Uses `POST /rpc` for JSON-RPC 2.0 requests and `GET /events` (`text/event-stream`)
 * with `Last-Event-ID` automatic replay on disconnect.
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
  #sseReq: ClientRequest | null = null;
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
      allowInsecureLoopbackHttp: this.#baseUrl.protocol === 'http:',
    });
    this.#a2aClient = client;
    return client;
  }

  async connect(): Promise<HostCard> {
    this.#closed = false;
    const timeoutMs = this.#config.connectTimeoutMs ?? 15_000;

    // Phase 1 dual-stack: probe A2A v1.0 GetExtendedAgentCard first when identity/mTLS is available.
    const canTryA2a =
      (Boolean(this.#config.publicKeyPem) || Boolean(this.#config.localIdentity) || this.#tlsMode === 'mtls') &&
      (Boolean(this.#config.localIdentity) || this.#tlsMode === 'mtls');
    if (canTryA2a) {
      const a2aClient = this.#getOrCreateA2aClient();
      const attemptA2aConnect = async () =>
        a2aClient.connectAndVerifyCard({
          ...(this.#config.publicKeyPem ? { expectedPublicKeyPem: this.#config.publicKeyPem } : {}),
          expectedHostId: this.hostId,
          timeoutMs,
        });

      let a2aRes: Awaited<ReturnType<A2aFleetClient['connectAndVerifyCard']>> | null = null;
      try {
        a2aRes = await attemptA2aConnect();
      } catch (err) {
        if (isAgentCardVerificationError(err)) {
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
          ((errEnvelopeCode === 403 || errEnvelopeCode === -32000 || errEnvelopeCode === -32004) &&
            /UNTRUSTED_PEER|untrusted peer|unknown peer/i.test(errMsg)) ||
          /\bUNTRUSTED_PEER\b/.test(errMsg);
        if (isUntrustedPeer) {
          if (this.#config.identityAttestation && this.#config.localIdentity) {
            try {
              await a2aClient.invokeExtension(
                'ag.peer/enroll',
                {
                  attestation: this.#config.identityAttestation,
                  ...(this.#config.displayName ? { peerLabel: this.#config.displayName } : {}),
                },
                { timeoutMs },
              );
              a2aRes = await attemptA2aConnect();
            } catch (enrollErr) {
              if (isAgentCardVerificationError(enrollErr)) {
                this.#resetA2aState();
                throw enrollErr;
              }
              // Fall back to legacy POST /rpc peer/enroll + host/card for v5.1.0 peers.
              this.#resetA2aState();
            }
          } else {
            this.#resetA2aState();
            throw new HttpsRpcHttpError(
              err instanceof A2aHttpError ? err.statusCode : 403,
              err instanceof A2aHttpError ? err.responseBody : errMsg,
            );
          }
        } else {
          const isFallbackProbeError =
            isA2aUnsupportedError(err) ||
            (err instanceof A2aHttpError &&
              (err.statusCode === 400 ||
                err.statusCode === 404 ||
                err.statusCode === 405 ||
                err.statusCode === 501 ||
                err.statusText === 'Invalid JSON-RPC response' ||
                ((err.statusCode === 401 || err.statusCode === 403) &&
                  /bearer|inbound.?a2a|a2a.*auth/i.test(err.responseBody))));
          if (isFallbackProbeError) {
            this.#resetA2aState();
          } else {
            this.#resetA2aState();
            throw err;
          }
        }
      }

      if (a2aRes) {
        this.#agentCardJson = a2aRes.agentCardJson;
        this.#activeA2aBinding = a2aRes.binding;
        if (a2aRes.hostCard) {
          this.#useA2a = true;
          this.#connected = true;
          this.#lastCard = a2aRes.hostCard;
          if (this.#subs.size > 0 && !this.#sseReq) {
            this.#openSseStream();
          }
          return a2aRes.hostCard;
        }
        // Minimal card without host-telemetry HostCard projection: fall back to legacy host/card.
        this.#useA2a = false;
      }
    }

    let card: HostCard;
    try {
      card = await this.#invokeLegacy<HostCard>({
        method: 'host/card',
        params: {},
        requestId: randomUUID(),
        timeoutMs,
      });
    } catch (err) {
      const isUntrustedPeer =
        err instanceof HttpsRpcHttpError &&
        err.statusCode === 403 &&
        /UNTRUSTED_PEER|untrusted peer|unknown peer/i.test(err.responseBody);
      if (isUntrustedPeer && this.#config.identityAttestation && this.#config.localIdentity) {
        await this.#invokeLegacy({
          method: 'peer/enroll',
          params: {
            attestation: this.#config.identityAttestation,
            ...(this.#config.displayName ? { peerLabel: this.#config.displayName } : {}),
          },
          requestId: randomUUID(),
          timeoutMs,
        });
        card = await this.#invokeLegacy<HostCard>({
          method: 'host/card',
          params: {},
          requestId: randomUUID(),
          timeoutMs,
        });
      } else {
        throw err;
      }
    }
    const verified = verifyHostCard(card, this.#config.publicKeyPem);
    if (!verified.valid) {
      throw new Error(`Remote HostCard verification failed for ${this.hostId}: ${verified.reason}`);
    }
    const verifiedCard = verified.card ?? card;
    this.#connected = true;
    this.#lastCard = verifiedCard;
    if (this.#subs.size > 0 && !this.#sseReq) {
      this.#openSseStream();
    }
    return verifiedCard;
  }

  async disconnect(): Promise<void> {
    this.#closed = true;
    this.#connected = false;
    this.#resetA2aState();
    if (this.#sseReconnectTimer) {
      clearTimeout(this.#sseReconnectTimer);
      this.#sseReconnectTimer = null;
    }
    if (this.#sseReq) {
      this.#sseReq.destroy();
      this.#sseReq = null;
    }
  }

  async invoke<TResult = unknown>(req: TransportRequest): Promise<TResult> {
    if (this.#closed) {
      throw new Error(`Transport for ${this.hostId} is closed.`);
    }

    if (this.#useA2a && this.#a2aClient) {
      try {
        const result = (await this.#a2aClient.invokeLegacyMapped(req.method, req.params, {
          ...(req.lease !== undefined ? { lease: req.lease } : {}),
          ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
          ...(req.requestId ? { requestId: req.requestId } : {}),
        })) as TResult;
        if (req.method === 'host/card' && this.#a2aClient.verifiedAgentCardJson) {
          this.#agentCardJson = this.#a2aClient.verifiedAgentCardJson;
          this.#activeA2aBinding = this.#a2aClient.activeBinding;
          this.#lastCard = result as unknown as HostCard;
        }
        return result;
      } catch (err) {
        if (isA2aUnsupportedError(err)) {
          return this.#invokeLegacy<TResult>(req);
        }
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

    return this.#invokeLegacy<TResult>(req);
  }

  async #invokeLegacy<TResult = unknown>(req: TransportRequest): Promise<TResult> {
    if (this.#closed) {
      throw new Error(`Transport for ${this.hostId} is closed.`);
    }

    const rpcUrl = new URL('/rpc', this.#baseUrl);
    const id = req.requestId || randomUUID();
    const timeoutMs = req.timeoutMs ?? 30_000;
    const body = JSON.stringify({
      jsonrpc: '2.0',
      id,
      method: req.method,
      params: buildTransportRpcParams(req, id),
    });

    const pathAndQuery = `${rpcUrl.pathname}${rpcUrl.search}`;
    const popHeaders = this.#buildPopHeaders('POST', pathAndQuery, body);
    const opts = this.#buildRequestOptions(rpcUrl, 'POST', {
      'Content-Type': 'application/json',
      'Content-Length': String(Buffer.byteLength(body, 'utf8')),
      'X-Request-Id': id,
      ...popHeaders,
      ...(req.lease
        ? { 'X-AG-Lease': Buffer.from(JSON.stringify(req.lease), 'utf8').toString('base64url') }
        : {}),
    });

    const rawText = await new Promise<string>((resolvePromise, rejectPromise) => {
      const transportReq =
        rpcUrl.protocol === 'https:'
          ? tlsHttpsRequest(opts, handleResponse)
          : httpsRequest(opts, handleResponse);

      const timer = setTimeout(() => {
        transportReq.destroy(new Error(`HTTPS RPC "${req.method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref();

      function handleResponse(res: import('node:http').IncomingMessage) {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let aborted = false;
        res.on('data', (c: Buffer) => {
          if (aborted) return;
          totalBytes += c.byteLength;
          if (totalBytes > MAX_HTTPS_RPC_RESPONSE_BYTES) {
            aborted = true;
            clearTimeout(timer);
            res.destroy();
            rejectPromise(
              new Error(`HTTPS RPC response exceeded ${MAX_HTTPS_RPC_RESPONSE_BYTES} byte limit.`),
            );
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => {
          if (aborted) return;
          clearTimeout(timer);
          const text = Buffer.concat(chunks, totalBytes).toString('utf8');
          if ((res.statusCode ?? 500) >= 400) {
            rejectPromise(new HttpsRpcHttpError(res.statusCode ?? 500, text));
            return;
          }
          resolvePromise(text);
        });
        res.on('error', (err) => {
          if (aborted) return;
          clearTimeout(timer);
          rejectPromise(err);
        });
      }

      transportReq.on('error', (err) => {
        clearTimeout(timer);
        rejectPromise(err);
      });

      this.#attachPinCheck(transportReq);
      transportReq.write(body);
      transportReq.end();
    });

    const parsed = JSON.parse(rawText) as {
      result?: TResult;
      error?: { code: number; message: string };
    };
    if (parsed.error) {
      throw new RemoteRpcError(
        parsed.error.message || `Remote RPC error ${parsed.error.code}`,
        parsed.error.code,
      );
    }
    return parsed.result as TResult;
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
    if (!this.#closed && !this.#sseReq) {
      this.#openSseStream();
    }
    return () => {
      this.#subs.delete(sub);
      if (this.#subs.size === 0 && this.#sseReq) {
        this.#sseReq.destroy();
        this.#sseReq = null;
      }
    };
  }

  #buildPopHeaders(
    method: 'GET' | 'POST',
    pathAndQuery: string,
    body?: string,
  ): Record<string, string> {
    const localId = this.#config.localIdentity;
    if (localId) {
      return signHttpPopHeaders({
        method,
        pathAndQuery,
        targetHostId: this.hostId,
        peerHostId: localId.hostId,
        privateKeyPem: localId.privateKeyPem,
        body,
      });
    }
    if (this.#tlsMode !== 'mtls') {
      throw new Error(
        `HttpsMtlsTransportAdapter in tlsMode="${this.#tlsMode}" requires localIdentity for Ed25519 PoP.`,
      );
    }
    return {};
  }

  #buildRequestOptions(
    url: URL,
    method: 'GET' | 'POST',
    headers: Record<string, string>,
  ): HttpsRequestOptions {
    const isHttps = url.protocol === 'https:';
    const expectedFp = this.#expectedFingerprint;

    const rejectUnauthorized =
      this.#tlsMode === 'system-ca-pop'
        ? true
        : this.#tlsMode === 'pinned-pop'
          ? false
          : this.#caCert
            ? true
            : !expectedFp;

    return {
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port ? Number(url.port) : isHttps ? 443 : 80,
      path: `${url.pathname}${url.search}`,
      method,
      headers,
      ...(isHttps
        ? {
            minVersion: 'TLSv1.3' as const,
            // Never pool sockets through https.globalAgent when pinning with rejectUnauthorized=false
            // so different pins/modes can never cross-reuse TLS sockets or cached sessions.
            ...(expectedFp && !rejectUnauthorized ? { agent: false } : {}),
            ...(this.#tlsMode === 'mtls' && this.#clientCert ? { cert: this.#clientCert } : {}),
            ...(this.#tlsMode === 'mtls' && this.#clientKey ? { key: this.#clientKey } : {}),
            ...(this.#caCert ? { ca: this.#caCert } : {}),
            rejectUnauthorized,
            ...(expectedFp
              ? {
                  checkServerIdentity: (hostname: string, cert: PeerCertificate) => {
                    const actual = getCertSha256(cert);
                    if (!actual || !timingSafeEqualStrings(actual, expectedFp)) {
                      return new Error(
                        `TLS certificate fingerprint mismatch for ${this.hostId}: expected ${expectedFp}, got ${actual ?? 'none'}`,
                      );
                    }
                    if (this.#tlsMode === 'system-ca-pop' || this.#caCert) {
                      return defaultCheckServerIdentity(hostname, cert);
                    }
                    return undefined;
                  },
                }
              : {}),
          }
        : {}),
    };
  }

  /**
   * Enforces SHA-256 leaf certificate pinning on the live `TLSSocket` BEFORE any HTTP
   * request bytes (headers, PoP signatures, or RPC bodies) can flush over the wire.
   * Critical because Node.js `node:tls` skips `checkServerIdentity` whenever `rejectUnauthorized: false`
   * (used by `tlsMode: 'pinned-pop'` and CA-less pinned `mtls`).
   */
  #attachPinCheck(req: ClientRequest): void {
    if (this.#baseUrl.protocol !== 'https:') return;
    const expectedFp = this.#expectedFingerprint;
    if (!expectedFp) return;

    req.on('socket', (rawSock) => {
      const sock = rawSock as TLSSocket;
      if (sock.destroyed) return;

      // Cork the socket immediately so queued HTTP headers/body NEVER flush before pin verification.
      sock.cork();
      let settled = false;

      const verifyAndRelease = () => {
        if (settled) return;
        settled = true;
        if (sock.destroyed) return;

        const peerCert =
          typeof sock.getPeerCertificate === 'function' ? sock.getPeerCertificate(false) : undefined;
        const actual = getCertSha256(peerCert);
        if (!actual || !timingSafeEqualStrings(actual, expectedFp)) {
          const err = new Error(
            `TLS certificate fingerprint mismatch for ${this.hostId}: expected ${expectedFp}, got ${actual ?? 'none'}`,
          );
          sock.destroy(err);
          return;
        }
        sock.uncork();
      };

      if (sock.encrypted && !sock.connecting) {
        verifyAndRelease();
      } else {
        sock.prependOnceListener('secureConnect', verifyAndRelease);
        sock.once('close', () => {
          settled = true;
        });
      }
    });
  }

  #computeLowestSubSeq(): number {
    let minSeq = this.#lastEventSeq;
    for (const s of this.#subs) {
      if (s.afterEventSeq < minSeq) minSeq = s.afterEventSeq;
    }
    return minSeq;
  }

  #openSseStream(): void {
    if (this.#closed || this.#sseReq || this.#subs.size === 0) return;

    const eventsUrl = new URL('/events', this.#baseUrl);
    const cursor = this.#computeLowestSubSeq();
    const pathAndQuery = `${eventsUrl.pathname}${eventsUrl.search}`;
    const popHeaders = this.#buildPopHeaders('GET', pathAndQuery);
    const headers: Record<string, string> = {
      Accept: 'text/event-stream',
      'Cache-Control': 'no-cache',
      ...popHeaders,
    };
    if (cursor > 0) {
      headers['Last-Event-ID'] = `${this.hostId}:${cursor}`;
    }

    const opts = this.#buildRequestOptions(eventsUrl, 'GET', headers);
    const req =
      eventsUrl.protocol === 'https:'
        ? tlsHttpsRequest(opts, (res) => this.#consumeSseResponse(res))
        : httpsRequest(opts, (res) => this.#consumeSseResponse(res));

    this.#sseReq = req;
    this.#attachPinCheck(req);

    req.on('error', (err) => {
      if (this.#sseReq === req) this.#sseReq = null;
      this.#connected = false;
      if (!this.#closed) {
        this.#config.onTransportDrop?.(`HTTPS SSE error: ${err.message}`);
        this.#scheduleSseReconnect();
      }
    });
    req.end();
  }

  #consumeSseResponse(res: import('node:http').IncomingMessage): void {
    if ((res.statusCode ?? 500) >= 400) {
      res.resume();
      this.#sseReq = null;
      this.#connected = false;
      if (!this.#closed) {
        this.#config.onTransportDrop?.(`HTTPS SSE HTTP ${res.statusCode ?? 500}`);
        this.#scheduleSseReconnect();
      }
      return;
    }

    this.#sseAttempt = 0;
    this.#connected = true;
    let buf = '';
    let eventName = 'message';
    let dataLines: string[] = [];
    let dataBytes = 0;

    const flushEvent = () => {
      if (dataLines.length === 0) {
        eventName = 'message';
        dataBytes = 0;
        return;
      }
      const rawData = dataLines.join('\n');
      dataLines = [];
      dataBytes = 0;
      const curName = eventName;
      eventName = 'message';

      try {
        const parsedJson = JSON.parse(rawData) as Record<string, unknown>;
        if (curName === 'gap') {
          const oldest =
            typeof parsedJson['oldestAvailableSeq'] === 'number'
              ? parsedJson['oldestAvailableSeq']
              : 0;
          for (const sub of this.#subs) {
            sub.onGap?.(oldest);
          }
          return;
        }
        const parsedEv = EventEnvelopeSchema.safeParse(parsedJson);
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
      } catch {
        // ignore malformed SSE event frame
      }
    };

    res.setEncoding('utf8');
    res.on('data', (chunk: string) => {
      buf += chunk;
      if (Buffer.byteLength(buf, 'utf8') > MAX_HTTPS_SSE_BUFFER_BYTES) {
        res.destroy(new Error(`HTTPS SSE buffer exceeded ${MAX_HTTPS_SSE_BUFFER_BYTES} byte limit.`));
        return;
      }
      while (true) {
        const idx = buf.indexOf('\n');
        if (idx === -1) break;
        const line = buf.slice(0, idx).replace(/\r$/, '');
        buf = buf.slice(idx + 1);

        if (line === '') {
          flushEvent();
        } else if (line.startsWith(':')) {
          // keepalive comment
        } else if (line.startsWith('event:')) {
          eventName = line.slice('event:'.length).trim();
        } else if (line.startsWith('data:')) {
          const part = line.slice('data:'.length).trimStart();
          dataBytes += Buffer.byteLength(part, 'utf8') + 1;
          if (dataBytes > MAX_HTTPS_SSE_BUFFER_BYTES) {
            res.destroy(new Error(`HTTPS SSE event exceeded ${MAX_HTTPS_SSE_BUFFER_BYTES} byte limit.`));
            return;
          }
          dataLines.push(part);
        }
      }
    });

    const onClose = () => {
      this.#sseReq = null;
      this.#connected = false;
      if (!this.#closed && this.#subs.size > 0) {
        this.#config.onTransportDrop?.('HTTPS SSE stream closed');
        this.#scheduleSseReconnect();
      }
    };

    res.once('end', onClose);
    res.once('error', onClose);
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
