import { randomUUID, X509Certificate } from 'node:crypto';
import http, { type ClientRequest } from 'node:http';
import https from 'node:https';
import type { TLSSocket } from 'node:tls';
import {
  normalizeBrokerOrigin,
  requestSwarmTicket,
  resolveVerifiedSplitOriginHttpUrl,
  type SwarmTicketResponse,
} from './broker-client.js';
import { timingSafeEqualStrings, type Ed25519KeyPair } from './crypto.js';
import type { GoogleOidcBrokerAttestation, TrustedBrokerKey } from './identity.js';
import { signHttpPopHeaders } from './pop.js';
import {
  decryptSwarmBoardPost,
  encryptSwarmBoardPost,
  extractSwarmBoardWakeTargets,
  isAllowedSwarmBoardEndpointUrl,
  SwarmBoardEncryptedEntrySchema,
  type SwarmBoardBackend,
  type SwarmBoardDecryptedPost,
  type SwarmBoardEncryptedEntry,
  type SwarmBoardMemberRecord,
} from './swarm-board.js';

const MAX_OVERLAY_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB response body cap
const MAX_SSE_BUFFER_BYTES = 256 * 1024; // 256 KiB SSE line buffer cap
const MAX_SEEN_CLIENT_POST_IDS = 4096;
const WS_CLOSE_REVOKED = 4003;
import type { HttpsTlsMode } from './types.js';

export interface SwarmBoardClientOptions {
  readonly swarmId: string;
  readonly backend: SwarmBoardBackend;
  readonly endpointUrl: string;
  readonly boardKeyB64u: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly workerName: string;
  readonly channels?: readonly string[] | undefined;
  readonly subscribeAll?: boolean | undefined;
  /** Required for `'broker'` backend. */
  readonly attestation?: GoogleOidcBrokerAttestation | undefined;
  readonly trustedBrokers?: readonly TrustedBrokerKey[] | undefined;
  readonly allowedHosts?: readonly string[] | undefined;
  /** Required for `'overlay'` backend (target hostId for PoP). */
  readonly targetHostId?: string | undefined;
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly certFingerprintSha256?: string | undefined;
  readonly clientCert?: string | Buffer | undefined;
  readonly clientKey?: string | Buffer | undefined;
  readonly ca?: string | Buffer | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
  readonly reconnectBaseMs?: number | undefined;
  readonly keepaliveMs?: number | undefined;
}

export interface SwarmBoardPostInput {
  readonly text: string;
  readonly channel?: string | undefined;
  readonly mentions?: readonly string[] | undefined;
  readonly clientPostId?: string | undefined;
  readonly senderWorker?: string | undefined;
  readonly localSeq?: number | undefined;
  readonly metadata?: Record<string, unknown> | undefined;
}

export interface SwarmBoardPostResult {
  readonly seq: number;
  readonly clientPostId: string;
  readonly duplicate: boolean;
  readonly post: SwarmBoardDecryptedPost;
}

export type SwarmBoardPostListener = (post: SwarmBoardDecryptedPost) => void;

function normalizeCertFingerprint(raw: string): string {
  return raw.replace(/:/g, '').trim().toLowerCase();
}

/**
 * Dual-backend E2EE Distributed Swarm Board client shared by `HostDaemon` and `LocalHubService`.
 *
 * Supports:
 * - `'broker'`: Split-origin GCP `AuthBroker` (Cloud Run) + `SwarmBoard` (COS Relay VM, short-lived `SwarmConnectTicket` + WSS + Firestore REST replay)
 * - `'overlay'`: Always-on peer `HostDaemon` HTTPS server (Ed25519 PoP + TLS pinning/mTLS + SSE replay)
 */
export class SwarmBoardClient {
  readonly swarmId: string;
  readonly backend: SwarmBoardBackend;
  readonly endpointUrl: string;
  readonly #boardKeyB64u: string;
  readonly #identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly #workerName: string;
  readonly #channels: readonly string[];
  readonly #subscribeAll: boolean;
  readonly #attestation: GoogleOidcBrokerAttestation | undefined;
  readonly #trustedBrokers: TrustedBrokerKey[];
  readonly #allowedHosts: readonly string[] | undefined;
  readonly #targetHostId: string | undefined;
  readonly #tlsMode: HttpsTlsMode;
  readonly #certFingerprintSha256: string | undefined;
  readonly #clientCert: string | Buffer | undefined;
  readonly #clientKey: string | Buffer | undefined;
  readonly #ca: string | Buffer | undefined;
  readonly #fetchImpl: typeof fetch | undefined;
  readonly #timeoutMs: number;
  readonly #reconnectBaseMs: number;
  readonly #keepaliveMs: number;

  readonly #listeners = new Set<SwarmBoardPostListener>();
  readonly #seenClientPostIds = new Set<string>();
  readonly #postsBySeq = new Map<number, SwarmBoardDecryptedPost>();

  #lastSeenSeq = 0;
  #cachedTicket: {
    readonly ticket: SwarmTicketResponse;
    readonly relayOrigin: string;
    readonly wsUrl: URL;
    readonly postsUrl: URL;
    readonly expiresAtMs: number;
  } | null = null;
  #started = false;
  #closed = false;
  #ws: WebSocket | null = null;
  #wsKeepaliveTimer: NodeJS.Timeout | null = null;
  #sseReq: http.ClientRequest | null = null;
  #reconnectTimer: NodeJS.Timeout | null = null;
  #reconnectAttempt = 0;

  constructor(opts: SwarmBoardClientOptions) {
    this.swarmId = opts.swarmId;
    this.backend = opts.backend;
    this.endpointUrl = opts.endpointUrl.replace(/\/+$/, '');
    if (!isAllowedSwarmBoardEndpointUrl(this.endpointUrl)) {
      throw new Error(
        `Security refusal: SwarmBoardClient endpointUrl "${this.endpointUrl}" must be a valid https:// URL without credentials or link-local host.`,
      );
    }
    this.#boardKeyB64u = opts.boardKeyB64u;
    this.#identity = opts.identity;
    this.#workerName = opts.workerName;
    this.#channels =
      opts.channels && opts.channels.length > 0 ? [...opts.channels] : ['main'];
    this.#subscribeAll = opts.subscribeAll === true;
    this.#attestation = opts.attestation;
    this.#trustedBrokers = [...(opts.trustedBrokers ?? [])];
    if (opts.attestation) {
      const attKey: TrustedBrokerKey = {
        brokerUrl: normalizeBrokerOrigin(opts.attestation.brokerUrl),
        keyId: opts.attestation.brokerKeyId,
        publicKeyPem: opts.attestation.brokerPublicKeyPem,
      };
      if (
        !this.#trustedBrokers.some(
          (k) => k.keyId === attKey.keyId && k.publicKeyPem.trim() === attKey.publicKeyPem.trim(),
        )
      ) {
        this.#trustedBrokers.push(attKey);
      }
    }
    this.#allowedHosts = opts.allowedHosts;
    this.#targetHostId = opts.targetHostId;
    this.#tlsMode = opts.tlsMode ?? (opts.ca ? 'mtls' : 'pinned-pop');
    this.#certFingerprintSha256 = opts.certFingerprintSha256
      ? normalizeCertFingerprint(opts.certFingerprintSha256)
      : undefined;
    if (
      this.backend === 'overlay' &&
      this.#tlsMode === 'pinned-pop' &&
      (!this.#certFingerprintSha256 || !/^[a-f0-9]{64}$/.test(this.#certFingerprintSha256))
    ) {
      throw new Error(
        'Security refusal: Overlay SwarmBoardClient with tlsMode="pinned-pop" requires a valid 64-hex SHA-256 certFingerprintSha256.',
      );
    }
    this.#clientCert = opts.clientCert;
    this.#clientKey = opts.clientKey;
    this.#ca = opts.ca;
    this.#fetchImpl = opts.fetchImpl;
    this.#timeoutMs = opts.timeoutMs ?? 15_000;
    this.#reconnectBaseMs = opts.reconnectBaseMs ?? 750;
    this.#keepaliveMs = opts.keepaliveMs ?? 25_000;
  }

  get lastSeenSeq(): number {
    return this.#lastSeenSeq;
  }

  getCachedPosts(since = 0): SwarmBoardDecryptedPost[] {
    return [...this.#postsBySeq.values()]
      .filter((p) => p.seq > since)
      .sort((a, b) => a.seq - b.seq);
  }

  onPost(listener: SwarmBoardPostListener): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  async start(opts?: { readonly failFastInitialSync?: boolean | undefined }): Promise<void> {
    if (this.#started || this.#closed) return;
    this.#started = true;
    try {
      await this.syncSince(this.#lastSeenSeq);
    } catch (err) {
      if (opts?.failFastInitialSync) {
        this.#started = false;
        throw err;
      }
      // Initial sync failure is non-fatal when not fail-fast; reconnect loop will catch up
    }
    this.#openLiveStream();
  }

  close(): void {
    this.#closed = true;
    this.#started = false;
    if (this.#reconnectTimer) {
      clearTimeout(this.#reconnectTimer);
      this.#reconnectTimer = null;
    }
    if (this.#wsKeepaliveTimer) {
      clearInterval(this.#wsKeepaliveTimer);
      this.#wsKeepaliveTimer = null;
    }
    if (this.#ws) {
      try {
        this.#ws.close(1000, 'client_closed');
      } catch {
        // ignore close error
      }
      this.#ws = null;
    }
    if (this.#sseReq) {
      try {
        this.#sseReq.destroy();
      } catch {
        // ignore destroy error
      }
      this.#sseReq = null;
    }
  }

  async post(input: SwarmBoardPostInput): Promise<SwarmBoardPostResult> {
    const channel = (input.channel?.trim().toLowerCase() || 'main');
    const senderWorker = input.senderWorker?.trim() || this.#workerName;
    const clientPostId = input.clientPostId?.trim() || `post-${randomUUID()}`;
    const time = new Date().toISOString();
    const wakeTargets = extractSwarmBoardWakeTargets(input.text, input.mentions);

    const { ivB64u, ciphertextB64u } = encryptSwarmBoardPost(
      this.#boardKeyB64u,
      {
        swarmId: this.swarmId,
        clientPostId,
        senderHostId: this.#identity.hostId,
        senderWorker,
        channel,
        wakeTargets,
      },
      {
        text: input.text,
        time,
        ...(input.localSeq !== undefined ? { localSeq: input.localSeq } : {}),
        ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
      },
    );

    const bodyObj = {
      clientPostId,
      senderHostId: this.#identity.hostId,
      senderWorker,
      channel,
      wakeTargets,
      ivB64u,
      ciphertextB64u,
    };

    const resData =
      this.backend === 'broker'
        ? await this.#brokerFetch('POST', `/v1/swarm/${encodeURIComponent(this.swarmId)}/posts`, bodyObj)
        : await this.#overlayRequest('POST', `/swarm/${encodeURIComponent(this.swarmId)}/posts`, bodyObj);

    const obj = resData as { entry?: unknown; duplicate?: unknown };
    const encryptedEntry = SwarmBoardEncryptedEntrySchema.parse(obj.entry);
    const decrypted = this.#ingestEncryptedEntry(encryptedEntry, false);
    return {
      seq: decrypted.seq,
      clientPostId: decrypted.clientPostId,
      duplicate: obj.duplicate === true,
      post: decrypted,
    };
  }

  async syncSince(sinceSeq = this.#lastSeenSeq, limit = 200): Promise<SwarmBoardDecryptedPost[]> {
    const safeSince = Math.max(0, Math.floor(sinceSeq));
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const query = `?since=${safeSince}&limit=${safeLimit}`;

    const resData =
      this.backend === 'broker'
        ? await this.#brokerFetch('GET', `/v1/swarm/${encodeURIComponent(this.swarmId)}/posts${query}`)
        : await this.#overlayRequest('GET', `/swarm/${encodeURIComponent(this.swarmId)}/posts${query}`);

    const obj = resData as { posts?: unknown[] };
    const rawPosts = Array.isArray(obj.posts) ? obj.posts : [];
    const newlyDecrypted: SwarmBoardDecryptedPost[] = [];
    for (const raw of rawPosts) {
      const parsed = SwarmBoardEncryptedEntrySchema.safeParse(raw);
      if (!parsed.success) continue;
      const alreadySeen = this.#postsBySeq.has(parsed.data.seq);
      try {
        const dec = this.#ingestEncryptedEntry(parsed.data, !alreadySeen);
        if (!alreadySeen) {
          newlyDecrypted.push(dec);
        }
      } catch {
        // Ignore entries failing AAD/GCM decryption (wrong key or tampered entry)
      }
    }
    return newlyDecrypted;
  }

  async upsertMember(member: Omit<SwarmBoardMemberRecord, 'hostId' | 'updatedAt'>): Promise<void> {
    const bodyObj = {
      hostId: this.#identity.hostId,
      workerName: member.workerName,
      role: member.role,
      phase: member.phase,
      wakeMode: member.wakeMode,
      channels: member.channels,
      updatedAt: new Date().toISOString(),
    };

    if (this.backend === 'broker') {
      await this.#brokerFetch('POST', `/v1/swarm/${encodeURIComponent(this.swarmId)}/members`, bodyObj);
    } else {
      await this.#overlayRequest('POST', `/swarm/${encodeURIComponent(this.swarmId)}/roster`, bodyObj);
    }
  }

  #ingestEncryptedEntry(
    entry: SwarmBoardEncryptedEntry,
    notifyListeners: boolean,
  ): SwarmBoardDecryptedPost {
    const existing = this.#postsBySeq.get(entry.seq);
    if (existing) {
      return existing;
    }

    const decrypted = decryptSwarmBoardPost(
      this.#boardKeyB64u,
      entry,
      this.swarmId,
      this.backend,
    );
    this.#postsBySeq.set(decrypted.seq, decrypted);
    if (decrypted.seq > this.#lastSeenSeq) {
      this.#lastSeenSeq = decrypted.seq;
    }
    const isNewClientPost = !this.#seenClientPostIds.has(decrypted.clientPostId);
    this.#seenClientPostIds.add(decrypted.clientPostId);
    if (this.#seenClientPostIds.size > MAX_SEEN_CLIENT_POST_IDS) {
      const oldest = this.#seenClientPostIds.values().next().value;
      if (oldest !== undefined) this.#seenClientPostIds.delete(oldest);
    }

    // Keep local in-memory cache bounded to 2,000 entries
    if (this.#postsBySeq.size > 2000) {
      const keys = [...this.#postsBySeq.keys()].sort((a, b) => a - b);
      const excess = keys.length - 2000;
      for (let i = 0; i < excess; i++) {
        this.#postsBySeq.delete(keys[i]!);
      }
    }

    if (notifyListeners && isNewClientPost) {
      for (const listener of this.#listeners) {
        try {
          listener(decrypted);
        } catch {
          // isolate listener errors
        }
      }
    }
    return decrypted;
  }

  async #getValidBrokerTicket(forceFresh = false): Promise<{
    readonly ticket: SwarmTicketResponse;
    readonly relayOrigin: string;
    readonly wsUrl: URL;
    readonly postsUrl: URL;
    readonly expiresAtMs: number;
  }> {
    if (!this.#attestation) {
      throw new Error('Broker SwarmBoardClient requires a valid GoogleOidcBrokerAttestation.');
    }
    const nowMs = Date.now();
    if (!forceFresh && this.#cachedTicket && this.#cachedTicket.expiresAtMs - nowMs > 10_000) {
      return this.#cachedTicket;
    }
    const ticket = await requestSwarmTicket({
      brokerUrl: this.endpointUrl,
      identity: this.#identity,
      attestation: this.#attestation,
      swarmId: this.swarmId,
      ...(this.#allowedHosts !== undefined ? { allowedHosts: this.#allowedHosts } : {}),
      workerName: this.#workerName,
      fetchImpl: this.#fetchImpl,
      timeoutMs: this.#timeoutMs,
    });
    const verified = await resolveVerifiedSplitOriginHttpUrl({
      brokerUrl: this.endpointUrl,
      ticketResponse: ticket,
      trustedBrokers: this.#trustedBrokers,
      expectedSwarmId: this.swarmId,
      expectedPeerHostId: this.#identity.hostId,
      fetchImpl: this.#fetchImpl,
      timeoutMs: this.#timeoutMs,
    });
    if (verified.refreshedTrustedBrokers) {
      for (const k of verified.refreshedTrustedBrokers) {
        if (!this.#trustedBrokers.some((existing) => existing.keyId === k.keyId)) {
          this.#trustedBrokers.push(k);
        }
      }
    }
    const expMs = Date.parse(ticket.expiresAt);
    const entry = {
      ticket,
      relayOrigin: verified.relayOrigin,
      wsUrl: verified.wsUrl,
      postsUrl: verified.postsUrl,
      expiresAtMs: Number.isFinite(expMs) ? expMs : nowMs + 45_000,
    };
    this.#cachedTicket = entry;
    return entry;
  }

  async #brokerFetch(
    method: 'GET' | 'POST',
    pathAndQuery: string,
    bodyObj?: unknown,
  ): Promise<unknown> {
    const verifiedTicket = await this.#getValidBrokerTicket(false);
    const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined;
    const doFetch = this.#fetchImpl ?? globalThis.fetch;
    const signal =
      typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(this.#timeoutMs) : undefined;

    const execute = async (relayOrigin: string, tok: string) => {
      const reqUrl = new URL(pathAndQuery, relayOrigin);
      return doFetch(reqUrl.toString(), {
        method,
        redirect: 'error',
        headers: {
          accept: 'application/json',
          authorization: `Bearer ${tok}`,
          'x-ag-peer-id': this.#identity.hostId,
          ...(bodyStr !== undefined ? { 'content-type': 'application/json; charset=utf-8' } : {}),
        },
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        ...(signal !== undefined ? { signal } : {}),
      });
    };

    let res = await execute(verifiedTicket.relayOrigin, verifiedTicket.ticket.ticket);
    if (res.status === 401) {
      const fresh = await this.#getValidBrokerTicket(true);
      res = await execute(fresh.relayOrigin, fresh.ticket.ticket);
    }
    let text: string;
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            totalBytes += value.byteLength;
            if (totalBytes > MAX_OVERLAY_RESPONSE_BYTES) {
              void reader.cancel().catch(() => {});
              throw new Error(
                `SwarmBoard broker response exceeded ${MAX_OVERLAY_RESPONSE_BYTES} byte cap.`,
              );
            }
            chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
          }
        }
      } finally {
        reader.releaseLock();
      }
      text = Buffer.concat(chunks, totalBytes).toString('utf8');
    } else {
      text = await res.text();
      if (Buffer.byteLength(text, 'utf8') > MAX_OVERLAY_RESPONSE_BYTES) {
        throw new Error(
          `SwarmBoard broker response exceeded ${MAX_OVERLAY_RESPONSE_BYTES} byte cap.`,
        );
      }
    }
    if (!res.ok) {
      throw new Error(`SwarmBoard broker HTTP ${res.status}: ${text.slice(0, 256)}`);
    }
    return text.trim() ? JSON.parse(text) : {};
  }

  #buildOverlayTlsOptions(): https.RequestOptions {
    const isHttps = this.endpointUrl.startsWith('https://');
    if (!isHttps) return {};
    const tlsOpts: https.RequestOptions = {
      minVersion: 'TLSv1.3',
    };
    if (this.#tlsMode === 'mtls') {
      if (this.#clientCert) tlsOpts.cert = this.#clientCert;
      if (this.#clientKey) tlsOpts.key = this.#clientKey;
      if (this.#ca) tlsOpts.ca = this.#ca;
      tlsOpts.rejectUnauthorized = true;
    } else if (this.#tlsMode === 'pinned-pop') {
      // Never pool sockets through https.globalAgent when pinning with rejectUnauthorized=false
      tlsOpts.agent = false;
      tlsOpts.rejectUnauthorized = false;
    } else {
      tlsOpts.rejectUnauthorized = true;
    }
    return tlsOpts;
  }

  #verifyPinnedSocket(socket: TLSSocket | null | undefined): Error | null {
    if (this.#tlsMode !== 'pinned-pop') return null;
    if (!this.#certFingerprintSha256 || !/^[a-f0-9]{64}$/.test(this.#certFingerprintSha256)) {
      return new Error('Security refusal: pinned-pop requires a valid 64-hex certFingerprintSha256.');
    }
    if (!socket || typeof socket.getPeerCertificate !== 'function') {
      return new Error('Missing TLS peer socket for pinned-pop verification.');
    }
    const cert = socket.getPeerCertificate(true);
    if (!cert || !cert.raw) {
      return new Error('Remote peer presented no TLS certificate for pinned-pop verification.');
    }
    const actualFp = normalizeCertFingerprint(new X509Certificate(cert.raw).fingerprint256);
    if (!timingSafeEqualStrings(actualFp, this.#certFingerprintSha256)) {
      return new Error(
        `TLS certificate fingerprint mismatch on overlay swarm board: expected ${this.#certFingerprintSha256}, got ${actualFp}.`,
      );
    }
    return null;
  }

  /**
   * Corks the TLS socket before any HTTP headers (including signed Ed25519 PoP
   * headers) or request body bytes flush, verifying the pinned certificate
   * fingerprint on `secureConnect` and destroying the socket on mismatch.
   */
  #attachPreFlushPinCheck(req: ClientRequest): void {
    if (this.#tlsMode !== 'pinned-pop') return;
    req.on('socket', (rawSock) => {
      const sock = rawSock as TLSSocket;
      if (sock.destroyed) return;
      sock.cork();
      let settled = false;

      const verifyAndRelease = () => {
        if (settled) return;
        settled = true;
        if (sock.destroyed) return;
        const pinErr = this.#verifyPinnedSocket(sock);
        if (pinErr) {
          sock.destroy(pinErr);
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

  async #overlayRequest(
    method: 'GET' | 'POST',
    pathAndQuery: string,
    bodyObj?: unknown,
  ): Promise<unknown> {
    const reqUrl = new URL(pathAndQuery, this.endpointUrl);
    const canonicalPathAndQuery = `${reqUrl.pathname}${reqUrl.search}`;
    const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined;
    const targetHostId = this.#targetHostId ?? reqUrl.origin;

    const popHeaders = signHttpPopHeaders({
      method,
      pathAndQuery: canonicalPathAndQuery,
      targetHostId,
      peerHostId: this.#identity.hostId,
      privateKeyPem: this.#identity.privateKeyPem,
      ...(bodyStr !== undefined ? { body: bodyStr } : {}),
    });

    const headers: Record<string, string> = {
      accept: 'application/json',
      ...popHeaders,
      ...(bodyStr !== undefined
        ? {
            'content-type': 'application/json; charset=utf-8',
            'content-length': String(Buffer.byteLength(bodyStr, 'utf8')),
          }
        : {}),
    };

    const isHttps = reqUrl.protocol === 'https:';
    const tlsOpts = this.#buildOverlayTlsOptions();

    return new Promise((resolvePromise, rejectPromise) => {
      const reqOpts: https.RequestOptions = {
        ...tlsOpts,
        protocol: reqUrl.protocol,
        hostname: reqUrl.hostname,
        port: reqUrl.port ? Number(reqUrl.port) : isHttps ? 443 : 80,
        path: canonicalPathAndQuery,
        method,
        headers,
        timeout: this.#timeoutMs,
      };

      const req = (isHttps ? https : http).request(reqOpts, (res) => {
        if (isHttps) {
          const pinErr = this.#verifyPinnedSocket(res.socket as TLSSocket);
          if (pinErr) {
            res.destroy();
            rejectPromise(pinErr);
            return;
          }
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.byteLength;
          if (totalBytes > MAX_OVERLAY_RESPONSE_BYTES) {
            res.destroy();
            rejectPromise(
              new Error(`Overlay SwarmBoard response exceeded ${MAX_OVERLAY_RESPONSE_BYTES} byte cap.`),
            );
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const status = res.statusCode ?? 0;
          if (status < 200 || status >= 300) {
            rejectPromise(new Error(`Overlay SwarmBoard HTTP ${status}: ${text.slice(0, 256)}`));
            return;
          }
          try {
            resolvePromise(text.trim() ? JSON.parse(text) : {});
          } catch (err) {
            rejectPromise(err);
          }
        });
      });

      if (isHttps) {
        this.#attachPreFlushPinCheck(req);
      }
      req.on('timeout', () => {
        req.destroy(new Error(`Overlay SwarmBoard request timed out after ${this.#timeoutMs}ms.`));
      });
      req.on('error', rejectPromise);
      if (bodyStr !== undefined) {
        req.write(bodyStr);
      }
      req.end();
    });
  }

  #scheduleReconnect(): void {
    if (this.#closed || !this.#started || this.#reconnectTimer) return;
    const delayMs = Math.min(30_000, this.#reconnectBaseMs * 2 ** Math.min(this.#reconnectAttempt, 6));
    this.#reconnectAttempt += 1;
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = null;
      if (this.#closed || !this.#started) return;
      void this.syncSince(this.#lastSeenSeq)
        .catch(() => {})
        .finally(() => {
          if (!this.#closed && this.#started) {
            this.#openLiveStream();
          }
        });
    }, delayMs);
    this.#reconnectTimer.unref();
  }

  #openLiveStream(): void {
    if (this.#closed || !this.#started) return;
    if (this.backend === 'broker') {
      void this.#openBrokerWs();
    } else {
      this.#openOverlaySse();
    }
  }

  async #openBrokerWs(): Promise<void> {
    if (this.#closed || !this.#started) return;
    if (typeof globalThis.WebSocket !== 'function') {
      this.#scheduleReconnect();
      return;
    }

    let verifiedTicket: {
      readonly ticket: SwarmTicketResponse;
      readonly relayOrigin: string;
      readonly wsUrl: URL;
      readonly postsUrl: URL;
      readonly expiresAtMs: number;
    };
    try {
      // Always mint and cryptographically verify a fresh one-shot split-origin ticket for WebSocket upgrade
      verifiedTicket = await this.#getValidBrokerTicket(true);
    } catch {
      this.#scheduleReconnect();
      return;
    }

    if (this.#closed || !this.#started) return;

    const wsUrl = new URL(verifiedTicket.wsUrl.toString());
    wsUrl.searchParams.set('worker', this.#workerName);
    wsUrl.searchParams.set('channels', this.#channels.join(','));
    if (this.#subscribeAll) {
      wsUrl.searchParams.set('all', '1');
    }

    try {
      const ws = new globalThis.WebSocket(wsUrl.toString());
      this.#ws = ws;

      ws.addEventListener('open', () => {
        this.#reconnectAttempt = 0;
        void this.syncSince(this.#lastSeenSeq).catch(() => {});
        if (this.#wsKeepaliveTimer) clearInterval(this.#wsKeepaliveTimer);
        this.#wsKeepaliveTimer = setInterval(() => {
          if (ws.readyState === 1) {
            try {
              ws.send('ping');
            } catch {
              // ignore ping send error
            }
          }
        }, this.#keepaliveMs);
        this.#wsKeepaliveTimer.unref();
      });

      ws.addEventListener('message', (ev) => {
        const raw = typeof ev.data === 'string' ? ev.data : '';
        if (!raw || raw === 'pong') return;
        try {
          const parsed = JSON.parse(raw) as { type?: string; entry?: unknown };
          if (parsed.type === 'board_post' && parsed.entry) {
            const validated = SwarmBoardEncryptedEntrySchema.safeParse(parsed.entry);
            if (validated.success) {
              this.#ingestEncryptedEntry(validated.data, true);
            }
          }
        } catch {
          // ignore malformed frames
        }
      });

      const handleClose = (ev?: { code?: number }) => {
        if (this.#ws === ws) this.#ws = null;
        if (this.#wsKeepaliveTimer) {
          clearInterval(this.#wsKeepaliveTimer);
          this.#wsKeepaliveTimer = null;
        }
        if (ev?.code === WS_CLOSE_REVOKED) {
          // Stop reconnecting immediately on device revocation
          this.#closed = true;
          return;
        }
        this.#scheduleReconnect();
      };
      ws.addEventListener('close', (ev) => handleClose({ code: ev.code }));
      ws.addEventListener('error', () => handleClose());
    } catch {
      this.#scheduleReconnect();
    }
  }

  #openOverlaySse(): void {
    if (this.#closed || !this.#started) return;
    const reqUrl = new URL(
      `/swarm/${encodeURIComponent(this.swarmId)}/events?since=${this.#lastSeenSeq}`,
      this.endpointUrl,
    );
    const canonicalPathAndQuery = `${reqUrl.pathname}${reqUrl.search}`;
    const targetHostId = this.#targetHostId ?? reqUrl.origin;

    const popHeaders = signHttpPopHeaders({
      method: 'GET',
      pathAndQuery: canonicalPathAndQuery,
      targetHostId,
      peerHostId: this.#identity.hostId,
      privateKeyPem: this.#identity.privateKeyPem,
    });

    const isHttps = reqUrl.protocol === 'https:';
    const tlsOpts = this.#buildOverlayTlsOptions();

    const req = (isHttps ? https : http).request(
      {
        ...tlsOpts,
        protocol: reqUrl.protocol,
        hostname: reqUrl.hostname,
        port: reqUrl.port ? Number(reqUrl.port) : isHttps ? 443 : 80,
        path: canonicalPathAndQuery,
        method: 'GET',
        headers: {
          accept: 'text/event-stream',
          ...(this.#lastSeenSeq > 0 ? { 'last-event-id': String(this.#lastSeenSeq) } : {}),
          ...popHeaders,
        },
      },
      (res) => {
        if (isHttps) {
          const pinErr = this.#verifyPinnedSocket(res.socket as TLSSocket);
          if (pinErr) {
            res.destroy();
            this.#scheduleReconnect();
            return;
          }
        }
        if ((res.statusCode ?? 0) !== 200) {
          res.resume();
          this.#scheduleReconnect();
          return;
        }
        this.#reconnectAttempt = 0;

        let buffer = '';
        let currentDataLines: string[] = [];
        let currentDataBytes = 0;

        const flushEvent = () => {
          if (currentDataLines.length === 0) return;
          const dataText = currentDataLines.join('\n').trim();
          currentDataLines = [];
          currentDataBytes = 0;
          if (!dataText) return;
          try {
            const parsed = JSON.parse(dataText) as unknown;
            const validated = SwarmBoardEncryptedEntrySchema.safeParse(parsed);
            if (validated.success) {
              this.#ingestEncryptedEntry(validated.data, true);
            }
          } catch {
            // ignore non-entry SSE payloads
          }
        };

        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          buffer += chunk;
          if (Buffer.byteLength(buffer, 'utf8') > MAX_SSE_BUFFER_BYTES) {
            res.destroy();
            if (this.#sseReq === req) this.#sseReq = null;
            this.#scheduleReconnect();
            return;
          }
          let idx = buffer.indexOf('\n');
          while (idx >= 0) {
            const line = buffer.slice(0, idx).replace(/\r$/, '');
            buffer = buffer.slice(idx + 1);
            if (line === '') {
              flushEvent();
            } else if (line.startsWith('data:')) {
              const part = line.slice(5).trimStart();
              currentDataBytes += Buffer.byteLength(part, 'utf8') + 1;
              if (currentDataBytes > MAX_SSE_BUFFER_BYTES) {
                res.destroy();
                if (this.#sseReq === req) this.#sseReq = null;
                this.#scheduleReconnect();
                return;
              }
              currentDataLines.push(part);
            }
            idx = buffer.indexOf('\n');
          }
        });
        res.on('end', () => {
          if (this.#sseReq === req) this.#sseReq = null;
          this.#scheduleReconnect();
        });
        res.on('error', () => {
          if (this.#sseReq === req) this.#sseReq = null;
          this.#scheduleReconnect();
        });
      },
    );

    this.#sseReq = req;
    if (isHttps) {
      this.#attachPreFlushPinCheck(req);
    }
    req.on('error', () => {
      if (this.#sseReq === req) this.#sseReq = null;
      this.#scheduleReconnect();
    });
    req.end();
  }
}
