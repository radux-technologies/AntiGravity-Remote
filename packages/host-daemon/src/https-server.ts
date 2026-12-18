import { X509Certificate } from 'node:crypto';
import {
  createServer,
  type Server as HttpsServer,
} from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import type { TLSSocket } from 'node:tls';
import { AGENT_CARD_PATH } from '@a2a-js/sdk';
import {
  AG_A2A_EXT,
  CapabilityLeaseSchema,
  computePopBodySha256Hex,
  DEFAULT_POP_CLOCK_SKEW_MS,
  DEFAULT_POP_NONCE_TTL_MS,
  deriveHostId,
  EMPTY_BODY_SHA256_HEX,
  extractPopHeaders,
  InboundA2aConfigSchema,
  PopNonceReplayCache,
  SwarmBoardMemberRecordSchema,
  SwarmBoardPostSubmitSchema,
  SwarmIdSchema,
  SwarmRegistryEntrySchema,
  timingSafeEqualStrings,
  verifyPopSignature,
  type CapabilityLease,
  type EventEnvelope,
  type HttpsTlsMode,
  type InboundA2aConfig,
  type OverlayWhoisAttestation,
  type ParsedPopHeaders,
  type PopHttpMethod,
  type SwarmBoardEncryptedEntry,
  type SwarmRegistryEntry,
  type TrustedPeerPolicy,
} from '@ag-remote/protocol';
import {
  A2aServer,
  MAX_FLEET_A2A_BODY_BYTES,
  MAX_INBOUND_A2A_BODY_BYTES,
  type A2aAuthenticatedCaller,
  type A2aFleetPeerAuth,
} from './a2a-server.js';
import type { HostDaemon } from './daemon.js';
import { isHttpForbiddenAdminError, isSameOwnerPeer } from './policy-engine.js';
import {
  isTailnetIp,
  normalizeOverlayRemoteIp,
  OverlayWhoisVerifier,
  type OverlayWhoisVerifyFn,
} from './overlay-whois.js';

export const DEFAULT_SSE_KEEPALIVE_MS = 15_000;
export const DEFAULT_MAX_RPC_BODY_BYTES = 4 * 1024 * 1024;
const SOCKET_WHOIS_CACHE_TTL_MS = 15_000;

export type { OverlayWhoisVerifyFn };

export interface HostHttpsServerOptions {
  readonly daemon: HostDaemon;
  readonly host: string;
  readonly port: number;
  readonly cert: string | Buffer;
  readonly key: string | Buffer;
  readonly ca?: string | Buffer | readonly (string | Buffer)[] | undefined;
  /**
   * Explicit TLS mode (`'mtls' | 'system-ca-pop' | 'pinned-pop'`).
   * Defaults to `'mtls'` when `ca` is provided, otherwise `'pinned-pop'`.
   */
  readonly tlsMode?: HttpsTlsMode | undefined;
  readonly allowedClientCertFingerprints?: readonly string[] | undefined;
  /**
   * Optional explicit opt-in to require `X-AG-Lease` HTTP header on every request.
   * Defaults to `false` (non-mTLS connections authenticate via Ed25519 Request PoP instead).
   */
  readonly requireLeaseHeader?: boolean | undefined;
  /**
   * Optional override forcing Ed25519 PoP headers even when an mTLS CA is configured.
   * When omitted, follows `hostPolicy.requirePopOnMtls` on mTLS and is ALWAYS mandatory when `!hasCa`.
   */
  readonly requirePopOnMtls?: boolean | undefined;
  readonly popClockSkewMs?: number | undefined;
  readonly popNonceTtlMs?: number | undefined;
  /**
   * Optional Plan 3 verifier for incoming Tailnet sockets via local `tailscaled` `/localapi/v0/whois`.
   * Accepts either an `OverlayWhoisVerifier` instance or a bound `verifier.verify.bind(verifier)` callback.
   */
  readonly overlayWhoisVerifier?: OverlayWhoisVerifyFn | OverlayWhoisVerifier | undefined;
  /**
   * When true, incoming Tailnet sockets for overlay-pinned peers must verify against LocalAPI `/whois`.
   * Defaults to `true` when `overlayWhoisVerifier` is configured and `tlsMode !== 'mtls'`.
   */
  readonly requireOverlayWhoisOnTailnet?: boolean | undefined;
  readonly keepaliveIntervalMs?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  /** Opt-in external Inbound A2A v1.0 configuration (internal fleet_pop_mtls A2A v1.0 is always mounted). */
  readonly inboundA2a?: InboundA2aConfig | undefined;
  readonly inboundA2aEnv?: NodeJS.ProcessEnv | undefined;
  /** Optional externally owned `A2aServer` instance (caller manages lifecycle). */
  readonly a2aServer?: A2aServer | undefined;
  readonly grpcEnabled?: boolean | undefined;
  readonly grpcPort?: number | undefined;
  readonly restEnabled?: boolean | undefined;
  readonly taskDbPath?: string | undefined;
  readonly httpsAdvertiseHost?: string | undefined;
}

export function normalizeCertFingerprint(raw: string): string {
  return raw.replace(/:/g, '').trim().toLowerCase();
}

export function computeCertFingerprintSha256(certPemOrDer: string | Buffer): string {
  return normalizeCertFingerprint(new X509Certificate(certPemOrDer).fingerprint256);
}

/**
 * Parses an SSE `Last-Event-ID` value (either `${hostId}:${eventSeq}` or plain integer).
 */
export function parseLastEventId(raw: string | undefined): number {
  if (!raw || !raw.trim()) return 0;
  const trimmed = raw.trim();
  const colonIdx = trimmed.lastIndexOf(':');
  const seqStr = colonIdx >= 0 ? trimmed.slice(colonIdx + 1) : trimmed;
  const parsed = Number.parseInt(seqStr, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

function formatSseEvent(envelope: EventEnvelope): string {
  return `id: ${envelope.eventId}\nevent: ${envelope.type}\ndata: ${JSON.stringify(envelope)}\n\n`;
}

function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<string> {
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
    req.on('end', () => {
      resolvePromise(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', rejectPromise);
  });
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

interface Phase1AuthOk {
  readonly ok: true;
  readonly pop: ParsedPopHeaders | null;
  readonly knownPeer: TrustedPeerPolicy | undefined;
  readonly authedPeerHostId: string | null;
  readonly pendingEnrollCandidate: boolean;
  readonly lease?: CapabilityLease | undefined;
}

type Phase1AuthResult =
  | Phase1AuthOk
  | { readonly ok: false; readonly status: number; readonly error: string };

interface ActiveSseStream {
  readonly peerHostId: string | null;
  readonly close: () => void;
}

interface SocketWhoisCacheEntry {
  readonly stableId: string | null;
  readonly expiresAtMs: number;
}

function isOverlayWhoisVerifierInstance(
  val: OverlayWhoisVerifyFn | OverlayWhoisVerifier | undefined,
): val is OverlayWhoisVerifier {
  return (
    val instanceof OverlayWhoisVerifier ||
    (typeof val === 'object' &&
      val !== null &&
      typeof (val as OverlayWhoisVerifier).verify === 'function' &&
      typeof (val as OverlayWhoisVerifier).resolveRemotePeer === 'function')
  );
}

/**
 * TLS 1.3 HTTPS server supporting all three `HttpsTlsMode` modes:
 * - `'mtls'` (Fleet CA client cert verification + optional `requirePopOnMtls`)
 * - `'pinned-pop'` (self-signed TLS 1.3 cert pinned via SHA-256 + mandatory Ed25519 Request PoP)
 * - `'system-ca-pop'` (public/ACME TLS 1.3 cert verified via system roots + mandatory Ed25519 Request PoP)
 * Plus Plan 3 `OverlayWhoisVerifier` integration, `overlayNodeStableId` anti-spoofing enforcement,
 * and instant per-peer SSE disconnection on revocation.
 */
const MAX_ACTIVE_SSE_STREAMS = 64;

export class HostHttpsServer {
  readonly #daemon: HostDaemon;
  readonly #host: string;
  readonly #port: number;
  readonly #tlsMode: HttpsTlsMode;
  readonly #hasCa: boolean;
  readonly #certFingerprintSha256: string | undefined;
  readonly #allowedFingerprints: readonly string[];
  readonly #requireLeaseHeader: boolean;
  readonly #requirePopOnMtlsOverride: boolean | undefined;
  readonly #popClockSkewMs: number;
  readonly #popReplayCache: PopNonceReplayCache;
  readonly #overlayWhoisVerifierFn: OverlayWhoisVerifyFn | undefined;
  readonly #overlayWhoisInstance: OverlayWhoisVerifier | undefined;
  readonly #requireOverlayWhoisOnTailnet: boolean;
  readonly #socketWhoisCache = new WeakMap<object, SocketWhoisCacheEntry>();
  readonly #auditedVerifiedSockets = new WeakSet<object>();
  readonly #keepaliveIntervalMs: number;
  readonly #maxBodyBytes: number;
  readonly #cert: string | Buffer;
  readonly #key: string | Buffer;
  readonly #ca: string | Buffer | readonly (string | Buffer)[] | undefined;
  readonly #grpcEnabled: boolean;
  readonly #grpcPortConfig: number | undefined;
  readonly #httpsAdvertiseHost: string | undefined;
  readonly #a2aServer: A2aServer;
  readonly #ownsA2aServer: boolean;
  readonly #server: HttpsServer;
  readonly #activeSseStreams = new Set<ActiveSseStream>();

  #boundAddress: AddressInfo | null = null;
  #unsubPeerRevoked: (() => void) | null = null;

  constructor(opts: HostHttpsServerOptions) {
    this.#daemon = opts.daemon;
    this.#host = opts.host;
    this.#port = opts.port;
    this.#allowedFingerprints = (opts.allowedClientCertFingerprints ?? []).map(
      normalizeCertFingerprint,
    );
    const rawHasCa =
      opts.ca !== undefined && (!Array.isArray(opts.ca) || opts.ca.length > 0);
    this.#tlsMode = opts.tlsMode ?? (rawHasCa ? 'mtls' : 'pinned-pop');
    if (this.#tlsMode === 'mtls' && !rawHasCa) {
      throw new Error('HostHttpsServer in tlsMode="mtls" requires a CA certificate (opts.ca).');
    }
    this.#hasCa = this.#tlsMode === 'mtls' && rawHasCa;
    // Do NOT couple !hasCa to X-AG-Lease; non-mTLS uses Ed25519 Request PoP on /rpc and /events!
    this.#requireLeaseHeader = opts.requireLeaseHeader === true;
    this.#requirePopOnMtlsOverride = opts.requirePopOnMtls;
    this.#popClockSkewMs = opts.popClockSkewMs ?? DEFAULT_POP_CLOCK_SKEW_MS;
    this.#popReplayCache = new PopNonceReplayCache(
      opts.popNonceTtlMs ?? DEFAULT_POP_NONCE_TTL_MS,
    );
    if (isOverlayWhoisVerifierInstance(opts.overlayWhoisVerifier)) {
      this.#overlayWhoisInstance = opts.overlayWhoisVerifier;
      this.#overlayWhoisVerifierFn = opts.overlayWhoisVerifier.verify.bind(
        opts.overlayWhoisVerifier,
      );
    } else if (typeof opts.overlayWhoisVerifier === 'function') {
      this.#overlayWhoisInstance = undefined;
      this.#overlayWhoisVerifierFn = opts.overlayWhoisVerifier;
    } else {
      this.#overlayWhoisInstance = undefined;
      this.#overlayWhoisVerifierFn = undefined;
    }
    this.#requireOverlayWhoisOnTailnet =
      opts.requireOverlayWhoisOnTailnet ??
      (this.#overlayWhoisVerifierFn !== undefined && this.#tlsMode !== 'mtls');
    this.#keepaliveIntervalMs = opts.keepaliveIntervalMs ?? DEFAULT_SSE_KEEPALIVE_MS;
    this.#maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_RPC_BODY_BYTES;
    this.#cert = opts.cert;
    this.#key = opts.key;
    this.#ca = opts.ca;
    this.#grpcEnabled = opts.grpcEnabled ?? opts.inboundA2a?.grpcEnabled ?? false;
    this.#grpcPortConfig = opts.grpcPort ?? opts.inboundA2a?.grpcPort;
    this.#httpsAdvertiseHost = opts.httpsAdvertiseHost;

    if (opts.a2aServer) {
      this.#a2aServer = opts.a2aServer;
      this.#ownsA2aServer = false;
    } else {
      const inboundCfg = opts.inboundA2a
        ? InboundA2aConfigSchema.parse(opts.inboundA2a)
        : InboundA2aConfigSchema.parse({});
      this.#a2aServer = new A2aServer({
        daemon: opts.daemon,
        config: inboundCfg,
        taskDbPath: opts.taskDbPath ?? inboundCfg.taskDbPath ?? join(opts.daemon.dataDir, 'a2a-tasks.sqlite'),
        ...(opts.restEnabled !== undefined ? { restEnabled: opts.restEnabled } : {}),
        grpcEnabled: this.#grpcEnabled,
        ...(this.#grpcPortConfig !== undefined ? { grpcPort: this.#grpcPortConfig } : {}),
        ...(opts.httpsAdvertiseHost !== undefined
          ? { grpcAdvertiseHost: opts.httpsAdvertiseHost }
          : {}),
        env: opts.inboundA2aEnv,
        keepaliveIntervalMs: this.#keepaliveIntervalMs,
      });
      this.#ownsA2aServer = true;
    }
    if (this.#a2aServer.enabled || this.#a2aServer.grpcEnabled) {
      this.#daemon.setInboundA2aSummary(this.#a2aServer.getSanitizedHostCardSummary());
    }

    try {
      this.#certFingerprintSha256 = computeCertFingerprintSha256(opts.cert);
    } catch {
      this.#certFingerprintSha256 = undefined;
    }

    const caOpt: string | Buffer | (string | Buffer)[] | undefined =
      opts.ca === undefined
        ? undefined
        : Array.isArray(opts.ca)
          ? [...(opts.ca as readonly (string | Buffer)[])]
          : (opts.ca as string | Buffer);

    // Per-route mTLS enforcement: relax handshake `rejectUnauthorized` ONLY when external
    // `bearer_token` A2A is enabled; every fleet route, `/v1/extensions/ag/*`, and
    // `fleet_pop_mtls` A2A call still strictly enforces `socket.authorized === true`!
    const allowUncertifiedBearer = this.#hasCa && this.#a2aServer.isBearerEnabled;

    this.#server = createServer(
      {
        cert: opts.cert,
        key: opts.key,
        ...(this.#hasCa && caOpt !== undefined ? { ca: caOpt } : {}),
        minVersion: 'TLSv1.3',
        requestCert: this.#hasCa,
        rejectUnauthorized: this.#hasCa && !allowUncertifiedBearer,
      },
      (req, res) => {
        void this.#handleRequest(req, res).catch(() => {
          if (!res.headersSent && !res.writableEnded) {
            sendJson(res, 500, {
              error: 'Internal server error.',
            });
          } else if (!res.writableEnded && !res.destroyed) {
            res.end();
          }
        });
      },
    );
  }

  get address(): AddressInfo | null {
    return this.#boundAddress;
  }

  get tlsMode(): HttpsTlsMode {
    return this.#tlsMode;
  }

  get certFingerprintSha256(): string | undefined {
    return this.#certFingerprintSha256;
  }

  get url(): string | null {
    if (!this.#boundAddress) return null;
    const host = this.#boundAddress.family === 'IPv6'
      ? `[${this.#boundAddress.address}]`
      : this.#boundAddress.address;
    return `https://${host}:${this.#boundAddress.port}`;
  }

  get a2aServer(): A2aServer {
    return this.#a2aServer;
  }

  get grpcPort(): number | null {
    return this.#a2aServer.grpcPort;
  }

  /**
   * Immediately terminates all live SSE event streams belonging to `peerHostId`
   * (invoked automatically upon `daemon.revokePeer()`).
   */
  disconnectPeerStreams(peerHostId: string): number {
    let closed = 0;
    for (const entry of [...this.#activeSseStreams]) {
      if (entry.peerHostId === peerHostId) {
        entry.close();
        closed += 1;
      }
    }
    closed += this.#a2aServer.disconnectActorStreams(`peer:${peerHostId}`, 'Peer revoked');
    return closed;
  }

  async start(): Promise<AddressInfo> {
    await new Promise<void>((resolvePromise, rejectPromise) => {
      this.#server.once('error', rejectPromise);
      this.#server.listen(this.#port, this.#host, () => {
        this.#server.removeListener('error', rejectPromise);
        resolvePromise();
      });
    });

    const addr = this.#server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Unexpected non-TCP address from HTTPS server.');
    }
    this.#boundAddress = addr;
    if (this.url && this.#ownsA2aServer) {
      this.#a2aServer.setDefaultOrigin(this.url);
    }
    if (this.#ownsA2aServer && (this.#grpcEnabled || this.#a2aServer.grpcEnabled)) {
      try {
        await this.#a2aServer.startGrpc({
          host: this.#host,
          ...(this.#grpcPortConfig !== undefined ? { port: this.#grpcPortConfig } : {}),
          cert: this.#cert,
          key: this.#key,
          ...(this.#ca !== undefined ? { ca: this.#ca } : {}),
          tlsMode: this.#tlsMode,
          ...(this.#requirePopOnMtlsOverride !== undefined
            ? { requirePopOnMtls: this.#requirePopOnMtlsOverride }
            : {}),
          requireLeaseHeader: this.#requireLeaseHeader,
          popClockSkewMs: this.#popClockSkewMs,
          popReplayCache: this.#popReplayCache,
          allowedClientCertFingerprints: this.#allowedFingerprints,
          ...(this.#httpsAdvertiseHost !== undefined
            ? { advertiseHost: this.#httpsAdvertiseHost }
            : {}),
        });
        if (this.#a2aServer.enabled || this.#a2aServer.grpcEnabled) {
          this.#daemon.setInboundA2aSummary(this.#a2aServer.getSanitizedHostCardSummary());
        }
      } catch (err) {
        await this.stop();
        throw err;
      }
    }
    this.#unsubPeerRevoked?.();
    this.#unsubPeerRevoked = this.#daemon.onPeerRevoked((peerHostId) => {
      this.disconnectPeerStreams(peerHostId);
    });
    return addr;
  }

  async stop(): Promise<void> {
    this.#unsubPeerRevoked?.();
    this.#unsubPeerRevoked = null;

    for (const entry of [...this.#activeSseStreams]) {
      entry.close();
    }
    this.#activeSseStreams.clear();
    if (this.#ownsA2aServer) {
      await this.#a2aServer.close();
    }

    if (this.#server.listening) {
      await new Promise<void>((resolvePromise) => {
        this.#server.close(() => resolvePromise());
      });
    }
    this.#boundAddress = null;
  }

  #isPopRequired(): boolean {
    if (!this.#hasCa) return true;
    if (this.#requirePopOnMtlsOverride !== undefined) {
      return this.#requirePopOnMtlsOverride;
    }
    return this.#daemon.policyEngine.getPolicy().requirePopOnMtls !== false;
  }

  #auditPopRejection(peerHostId: string | undefined, reason: string, pathname: string): void {
    this.#daemon.auditLog.append({
      event: 'pop.rejected',
      decision: 'deny',
      ...(peerHostId ? { actor: peerHostId } : {}),
      details: { reason, pathname },
    });
  }

  async #resolveEnrollOverlayAttestation(
    req: IncomingMessage,
    peerHostId: string,
    verifyPubKeyPem: string,
    pathname: string,
  ): Promise<
    | { readonly ok: true; readonly attestation: OverlayWhoisAttestation }
    | { readonly ok: false; readonly status: number; readonly error: string }
  > {
    if (!this.#overlayWhoisVerifierFn) {
      this.#auditPopRejection(peerHostId, 'overlay_whois_not_configured', pathname);
      return {
        ok: false,
        status: 403,
        error: 'Overlay whois verification is not configured on this HTTPS server.',
      };
    }

    const remoteIp = req.socket.remoteAddress ?? '';
    const remotePort = req.socket.remotePort ?? 0;

    if (this.#overlayWhoisInstance) {
      let peerIdentity;
      try {
        peerIdentity = await this.#overlayWhoisInstance.resolveRemotePeer(
          remoteIp,
          remotePort,
          req.socket,
        );
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        this.#daemon.auditLog.append({
          event: 'overlay.whois_failed',
          decision: 'deny',
          actor: peerHostId,
          details: {
            remoteIp: normalizeOverlayRemoteIp(remoteIp),
            pathname,
            reason,
          },
        });
        return {
          ok: false,
          status: 403,
          error: `Overlay whois identity verification failed: ${reason}`,
        };
      }

      if (!peerIdentity) {
        this.#auditPopRejection(peerHostId, 'overlay_whois_non_tailnet', pathname);
        return {
          ok: false,
          status: 403,
          error: 'Overlay whois identity verification failed (non-Tailnet socket).',
        };
      }

      if (peerIdentity.isTagged || !peerIdentity.email) {
        this.#daemon.auditLog.append({
          event: 'overlay.whois_tagged_rejected',
          decision: 'deny',
          actor: peerHostId,
          details: {
            overlayNodeStableId: peerIdentity.overlayNodeStableId,
            tags: peerIdentity.tags,
            isTagged: peerIdentity.isTagged,
            remoteIp: peerIdentity.tailnetIp,
            pathname,
            reason: peerIdentity.isTagged
              ? 'tagged_devices_cannot_auto_enroll'
              : 'missing_user_email',
          },
        });
        return {
          ok: false,
          status: 403,
          error:
            'OVERLAY_TAGGED_DEVICE_REJECTED: tagged overlay nodes cannot auto-enroll via email whois.',
        };
      }
    }

    let verifiedAtt: OverlayWhoisAttestation | null;
    try {
      verifiedAtt = this.#overlayWhoisInstance
        ? await this.#overlayWhoisInstance.verify(
            remoteIp,
            remotePort,
            peerHostId,
            verifyPubKeyPem,
            req.socket,
          )
        : await this.#overlayWhoisVerifierFn(remoteIp, remotePort, peerHostId, verifyPubKeyPem);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.#daemon.auditLog.append({
        event: 'overlay.whois_failed',
        decision: 'deny',
        actor: peerHostId,
        details: {
          remoteIp: normalizeOverlayRemoteIp(remoteIp),
          pathname,
          reason,
        },
      });
      return {
        ok: false,
        status: 403,
        error: `Overlay whois identity verification failed: ${reason}`,
      };
    }

    if (!verifiedAtt) {
      this.#auditPopRejection(peerHostId, 'overlay_whois_rejected', pathname);
      return {
        ok: false,
        status: 403,
        error: 'Overlay whois identity verification failed.',
      };
    }

    return { ok: true, attestation: verifiedAtt };
  }

  /**
   * Verifies that an incoming overlay connection from a trusted peer with a pinned
   * `peer.overlayNodeStableId` still resolves to that exact Tailnet node (blocking CGNAT IP-reuse spoofing).
   * Non-Tailnet sockets (e.g. LAN `https-mtls`) resolve to `null` and pass through cleanly.
   */
  async #verifyPinnedOverlayPeer(
    req: IncomingMessage,
    knownPeer: TrustedPeerPolicy | undefined,
    pathname: string,
  ): Promise<{ readonly ok: true } | { readonly ok: false; readonly status: number; readonly error: string }> {
    if (!knownPeer?.overlayNodeStableId || !this.#overlayWhoisVerifierFn) {
      return { ok: true };
    }

    const remoteIp = req.socket.remoteAddress ?? '';
    const remotePort = req.socket.remotePort ?? 0;
    const normIp = normalizeOverlayRemoteIp(remoteIp);
    const nowMs = Date.now();

    let resolvedStableId: string | null = null;

    if (this.#overlayWhoisInstance) {
      try {
        const identity = await this.#overlayWhoisInstance.resolveRemotePeer(
          remoteIp,
          remotePort,
          req.socket,
        );
        resolvedStableId = identity?.overlayNodeStableId ?? null;
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        this.#daemon.auditLog.append({
          event: 'overlay.whois_failed',
          decision: 'deny',
          actor: knownPeer.peerHostId,
          details: {
            expectedOverlayNodeStableId: knownPeer.overlayNodeStableId,
            remoteIp: normIp,
            pathname,
            reason,
          },
        });
        return {
          ok: false,
          status: 403,
          error: `Overlay whois verification failed: ${reason}`,
        };
      }
    } else {
      const cached = this.#socketWhoisCache.get(req.socket);
      if (cached && cached.expiresAtMs > nowMs) {
        resolvedStableId = cached.stableId;
      } else {
        try {
          const att = await this.#overlayWhoisVerifierFn(
            remoteIp,
            remotePort,
            knownPeer.peerHostId,
            knownPeer.publicKeyPem,
          );
          resolvedStableId = att?.overlayNodeStableId ?? null;
          this.#socketWhoisCache.set(req.socket, {
            stableId: resolvedStableId,
            expiresAtMs: Date.now() + SOCKET_WHOIS_CACHE_TTL_MS,
          });
        } catch (err) {
          const reason = err instanceof Error ? err.message : String(err);
          this.#daemon.auditLog.append({
            event: 'overlay.whois_failed',
            decision: 'deny',
            actor: knownPeer.peerHostId,
            details: {
              expectedOverlayNodeStableId: knownPeer.overlayNodeStableId,
              remoteIp: normIp,
              pathname,
              reason,
            },
          });
          return {
            ok: false,
            status: 403,
            error: `Overlay whois verification failed: ${reason}`,
          };
        }
      }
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
            pathname,
          },
        });
        return {
          ok: false,
          status: 403,
          error: `OVERLAY_NODE_MISMATCH: overlay node "${resolvedStableId}" does not match pinned peer node "${knownPeer.overlayNodeStableId}".`,
        };
      }

      if (!this.#auditedVerifiedSockets.has(req.socket)) {
        this.#auditedVerifiedSockets.add(req.socket);
        this.#daemon.auditLog.append({
          event: 'overlay.whois_verified',
          decision: 'allow',
          actor: knownPeer.peerHostId,
          details: {
            overlayNodeStableId: resolvedStableId,
            remoteIp: normIp,
            pathname,
          },
        });
      }
      return { ok: true };
    }

    if (isTailnetIp(normIp) && this.#requireOverlayWhoisOnTailnet) {
      this.#daemon.auditLog.append({
        event: 'overlay.whois_rejected',
        decision: 'deny',
        actor: knownPeer.peerHostId,
        details: {
          expectedOverlayNodeStableId: knownPeer.overlayNodeStableId,
          remoteIp: normIp,
          pathname,
          reason: 'tailnet_whois_unavailable_or_tagged',
        },
      });
      return {
        ok: false,
        status: 403,
        error: 'Overlay whois verification failed on Tailnet socket.',
      };
    }

    return { ok: true };
  }

  /**
   * Phase 1 (headers-only, BEFORE reading request body):
   * - Verifies mTLS client cert & fingerprint allowlist when `hasCa`.
   * - Validates Ed25519 PoP header structure, timestamp skew (`<= 60 s`), peer revocation,
   *   replay nonce cache, and unknown-peer fail-closed gating (permitting unseen peers ONLY
   *   on `POST /rpc` when `enrollment.enabled === true` so Phase 2 can gate strictly on `peer/enroll`).
   * - Validates optional `X-AG-Lease` header and binds `lease.issuerHostId === authedPeerHostId`.
   */
  /**
   * Shared mTLS client certificate + `allowedClientCertFingerprints` verification gate,
   * enforced unconditionally on `/rpc`, `/events`, `/swarm/*`, AND Inbound A2A routes
   * whenever `tlsMode === 'mtls'`.
   */
  #verifyMtlsClientCert(
    req: IncomingMessage,
  ): { readonly ok: true } | { readonly ok: false; readonly status: number; readonly error: string } {
    if (!this.#hasCa) return { ok: true };
    const tlsSocket = req.socket as TLSSocket;
    if (!tlsSocket.authorized) {
      return {
        ok: false,
        status: 401,
        error: `mTLS client certificate rejected: ${String(tlsSocket.authorizationError || 'unauthorized')}`,
      };
    }

    if (this.#allowedFingerprints.length > 0) {
      const peerCert = tlsSocket.getPeerCertificate(false);
      const rawFp =
        peerCert && typeof peerCert.fingerprint256 === 'string'
          ? normalizeCertFingerprint(peerCert.fingerprint256)
          : '';
      const matched =
        rawFp.length === 64 &&
        this.#allowedFingerprints.some((allowed) => timingSafeEqualStrings(rawFp, allowed));
      if (!matched) {
        return {
          ok: false,
          status: 403,
          error: 'mTLS client certificate fingerprint is not allowlisted.',
        };
      }
    }
    return { ok: true };
  }

  #authenticatePhase1(req: IncomingMessage, parsedUrl: URL): Phase1AuthResult {
    const mtlsCheck = this.#verifyMtlsClientCert(req);
    if (!mtlsCheck.ok) {
      return mtlsCheck;
    }

    const pop = extractPopHeaders(req.headers);
    const popRequired = this.#isPopRequired();
    let knownPeer: TrustedPeerPolicy | undefined;
    let authedPeerHostId: string | null = null;
    let pendingEnrollCandidate = false;

    if (!pop) {
      if (popRequired) {
        this.#auditPopRejection(undefined, 'missing_pop_headers', parsedUrl.pathname);
        return {
          ok: false,
          status: 401,
          error:
            'Missing mandatory Ed25519 PoP headers (X-AG-Peer-Id, X-AG-Timestamp, X-AG-Nonce, X-AG-Signature).',
        };
      }
    } else {
      if (!pop.peerHostId || !pop.nonce || !pop.signature || !Number.isFinite(pop.timestampMs)) {
        this.#auditPopRejection(pop.peerHostId || undefined, 'malformed_pop_headers', parsedUrl.pathname);
        return {
          ok: false,
          status: 401,
          error: 'Malformed or incomplete Ed25519 PoP headers.',
        };
      }

      const nowMs = Date.now();
      if (Math.abs(nowMs - pop.timestampMs) > this.#popClockSkewMs) {
        this.#auditPopRejection(pop.peerHostId, 'clock_skew_exceeded', parsedUrl.pathname);
        return {
          ok: false,
          status: 401,
          error: `PoP timestamp skew exceeds ${this.#popClockSkewMs}ms limit.`,
        };
      }

      if (this.#daemon.policyEngine.isPeerRevoked(pop.peerHostId)) {
        this.#auditPopRejection(pop.peerHostId, 'peer_revoked', parsedUrl.pathname);
        return {
          ok: false,
          status: 403,
          error: `PEER_REVOKED: peer "${pop.peerHostId}" has been revoked.`,
        };
      }

      knownPeer = this.#daemon.policyEngine.findTrustedPeer(pop.peerHostId);
      if (!knownPeer) {
        const enrollmentEnabled = this.#daemon.policyEngine.getPolicy().enrollment?.enabled === true;
        const canAttemptEnroll =
          enrollmentEnabled &&
          req.method === 'POST' &&
          (parsedUrl.pathname === '/rpc' ||
            parsedUrl.pathname === '/a2a' ||
            parsedUrl.pathname === '/v1/extensions/ag/peer/enroll');
        if (!canAttemptEnroll) {
          this.#auditPopRejection(pop.peerHostId, 'untrusted_peer', parsedUrl.pathname);
          return {
            ok: false,
            status: 403,
            error: `UNTRUSTED_PEER: peer "${pop.peerHostId}" is not trusted on this host.`,
          };
        }
        pendingEnrollCandidate = true;
      }

      if (this.#popReplayCache.has(pop.peerHostId, pop.nonce, nowMs)) {
        this.#auditPopRejection(pop.peerHostId, 'nonce_replay', parsedUrl.pathname);
        return {
          ok: false,
          status: 401,
          error: 'PoP nonce replay detected.',
        };
      }

      authedPeerHostId = pop.peerHostId;
    }

    const leaseHeader = req.headers['x-ag-lease'];
    const leaseRaw = Array.isArray(leaseHeader) ? leaseHeader[0] : leaseHeader;
    let verifiedLease: CapabilityLease | undefined;
    if (leaseRaw !== undefined) {
      try {
        const decoded = Buffer.from(leaseRaw.trim(), 'base64url').toString('utf8');
        const lease = CapabilityLeaseSchema.parse(JSON.parse(decoded)) as CapabilityLease;
        if (authedPeerHostId && lease.issuerHostId !== authedPeerHostId) {
          this.#auditPopRejection(authedPeerHostId, 'lease_peer_mismatch', parsedUrl.pathname);
          return {
            ok: false,
            status: 403,
            error: `X-AG-Lease issuerHostId "${lease.issuerHostId}" does not match PoP peer "${authedPeerHostId}".`,
          };
        }
        const leasePeer = this.#daemon.policyEngine.verifyPeerAndLease(lease);
        verifiedLease = lease;
        if (!knownPeer && !authedPeerHostId) {
          knownPeer = leasePeer;
          authedPeerHostId = leasePeer.peerHostId;
        }
      } catch (err) {
        return {
          ok: false,
          status: 403,
          error: `Invalid X-AG-Lease header: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    } else if (this.#requireLeaseHeader) {
      return {
        ok: false,
        status: 401,
        error: 'Missing mandatory X-AG-Lease header.',
      };
    }

    return {
      ok: true,
      pop,
      knownPeer,
      authedPeerHostId,
      pendingEnrollCandidate,
      ...(verifiedLease !== undefined ? { lease: verifiedLease } : {}),
    };
  }

  async #handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const parsedUrl = new URL(req.url ?? '/', 'https://localhost');

    if (
      parsedUrl.pathname === `/${AGENT_CARD_PATH}` ||
      parsedUrl.pathname === '/a2a' ||
      parsedUrl.pathname === '/v1' ||
      parsedUrl.pathname.startsWith('/v1/')
    ) {
      await this.#handleA2aRoute(req, res, parsedUrl);
      return;
    }

    if (parsedUrl.pathname === '/swarm') {
      const auth = this.#authenticatePhase1(req, parsedUrl);
      if (!auth.ok) {
        sendJson(res, auth.status, { error: auth.error });
        return;
      }
      await this.#handleSwarmRegistryListRoute(req, res, parsedUrl, auth);
      return;
    }

    const swarmMatch = /^\/swarm\/([^/]+)\/(posts|events|roster|meta)$/.exec(parsedUrl.pathname);
    if (swarmMatch) {
      const auth = this.#authenticatePhase1(req, parsedUrl);
      if (!auth.ok) {
        sendJson(res, auth.status, { error: auth.error });
        return;
      }
      let swarmId: string;
      try {
        swarmId = decodeURIComponent(swarmMatch[1]!);
      } catch {
        sendJson(res, 400, { error: 'Malformed percent-encoding in swarmId path segment.' });
        return;
      }
      const action = swarmMatch[2]!;
      await this.#handleSwarmBoardRoute(req, res, parsedUrl, auth, swarmId, action);
      return;
    }

    if (parsedUrl.pathname !== '/rpc' && parsedUrl.pathname !== '/events') {
      const auth = this.#authenticatePhase1(req, parsedUrl);
      if (!auth.ok) {
        sendJson(res, auth.status, { error: auth.error });
        return;
      }
      sendJson(res, 404, { error: `Not Found: ${parsedUrl.pathname}` });
      return;
    }

    if (parsedUrl.pathname === '/rpc' && req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method Not Allowed; use POST /rpc.' });
      return;
    }
    if (parsedUrl.pathname === '/events' && req.method !== 'GET') {
      sendJson(res, 405, { error: 'Method Not Allowed; use GET /events.' });
      return;
    }

    const auth = this.#authenticatePhase1(req, parsedUrl);
    if (!auth.ok) {
      sendJson(res, auth.status, { error: auth.error });
      return;
    }

    if (parsedUrl.pathname === '/rpc') {
      await this.#handleRpc(req, res, parsedUrl, auth);
      return;
    }

    await this.#handleSseEvents(req, res, parsedUrl, auth);
  }

  async #handleRpc(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
    auth: Phase1AuthOk,
  ): Promise<void> {
    const contentType = req.headers['content-type'] ?? '';
    if (!contentType.toLowerCase().includes('application/json')) {
      sendJson(res, 415, { error: 'Unsupported Media Type: expected application/json.' });
      return;
    }

    let rawBody: string;
    try {
      rawBody = await readJsonBody(req, this.#maxBodyBytes);
    } catch (err) {
      sendJson(res, 413, { error: err instanceof Error ? err.message : 'Payload too large.' });
      return;
    }

    let payload: unknown;
    try {
      payload = JSON.parse(rawBody);
    } catch (err) {
      sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32700,
          message: `Parse error: ${err instanceof Error ? err.message : String(err)}`,
        },
      });
      return;
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request object.' },
      });
      return;
    }

    const msg = payload as Record<string, unknown>;
    const id = typeof msg['id'] === 'string' || typeof msg['id'] === 'number' ? msg['id'] : null;
    const method = typeof msg['method'] === 'string' ? msg['method'] : '';
    const params: Record<string, unknown> =
      msg['params'] && typeof msg['params'] === 'object' && !Array.isArray(msg['params'])
        ? { ...(msg['params'] as Record<string, unknown>) }
        : {};

    if (!method) {
      sendJson(res, 400, {
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Missing JSON-RPC method.' },
      });
      return;
    }

    // Phase 2 PoP verification over full request body SHA-256
    let serverVerifiedOverlayWhois = false;
    if (auth.pop) {
      let verifyPubKeyPem: string | undefined;

      if (auth.knownPeer) {
        verifyPubKeyPem = auth.knownPeer.publicKeyPem;
      } else if (auth.pendingEnrollCandidate) {
        // Strict Q1.3 Option A: unseen peers may ONLY invoke `peer/enroll`; every other route fails closed.
        if (method !== 'peer/enroll') {
          this.#auditPopRejection(auth.pop.peerHostId, 'untrusted_peer_non_enroll_route', parsedUrl.pathname);
          sendJson(res, 403, {
            error: `UNTRUSTED_PEER: unseen peer "${auth.pop.peerHostId}" may only invoke peer/enroll.`,
          });
          return;
        }
        const att = params['attestation'];
        const attObj =
          att && typeof att === 'object' && !Array.isArray(att)
            ? (att as Record<string, unknown>)
            : null;
        const candidatePem =
          typeof attObj?.['devicePublicKeyPem'] === 'string'
            ? attObj['devicePublicKeyPem']
            : typeof params['devicePublicKeyPem'] === 'string'
              ? params['devicePublicKeyPem']
              : undefined;
        if (!candidatePem) {
          this.#auditPopRejection(auth.pop.peerHostId, 'missing_enroll_pubkey', parsedUrl.pathname);
          sendJson(res, 403, { error: 'UNTRUSTED_PEER: peer/enroll requires devicePublicKeyPem.' });
          return;
        }
        let derivedId: string;
        try {
          derivedId = deriveHostId(candidatePem);
        } catch {
          this.#auditPopRejection(auth.pop.peerHostId, 'invalid_enroll_pubkey', parsedUrl.pathname);
          sendJson(res, 403, { error: 'Invalid devicePublicKeyPem in peer/enroll.' });
          return;
        }
        if (derivedId !== auth.pop.peerHostId) {
          this.#auditPopRejection(auth.pop.peerHostId, 'enroll_peer_id_mismatch', parsedUrl.pathname);
          sendJson(res, 403, {
            error: 'PoP X-AG-Peer-Id does not match attestation devicePublicKeyPem.',
          });
          return;
        }
        verifyPubKeyPem = candidatePem;
      }

      if (!verifyPubKeyPem) {
        this.#auditPopRejection(auth.pop.peerHostId, 'missing_peer_key', parsedUrl.pathname);
        sendJson(res, 403, { error: 'UNTRUSTED_PEER: unable to resolve peer public key.' });
        return;
      }

      const pathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`;
      const bodySha256Hex = computePopBodySha256Hex(rawBody);
      const sigOk = verifyPopSignature(
        {
          method: 'POST',
          pathAndQuery,
          targetHostId: this.#daemon.identity.hostId,
          peerHostId: auth.pop.peerHostId,
          timestampMs: auth.pop.timestampMs,
          nonce: auth.pop.nonce,
          bodySha256Hex,
        },
        auth.pop.signature,
        verifyPubKeyPem,
      );
      if (!sigOk) {
        this.#auditPopRejection(auth.pop.peerHostId, 'invalid_pop_signature', parsedUrl.pathname);
        sendJson(res, 403, { error: 'Invalid Ed25519 PoP signature.' });
        return;
      }

      // Record nonce ONLY after Ed25519 signature verification succeeds so unauthenticated traffic
      // cannot flood or evict legitimate entries from the replay cache.
      if (!this.#popReplayCache.checkAndRemember(auth.pop.peerHostId, auth.pop.nonce, Date.now())) {
        this.#auditPopRejection(auth.pop.peerHostId, 'nonce_replay', parsedUrl.pathname);
        sendJson(res, 401, { error: 'PoP nonce replay detected.' });
        return;
      }

      // Bind body `params.lease` strictly to the PoP-authenticated peer so leases cannot be replayed cross-peer
      const bodyLease = params['lease'];
      if (bodyLease && typeof bodyLease === 'object' && !Array.isArray(bodyLease)) {
        const leaseIssuer = (bodyLease as Record<string, unknown>)['issuerHostId'];
        if (typeof leaseIssuer === 'string' && leaseIssuer !== auth.pop.peerHostId) {
          this.#auditPopRejection(auth.pop.peerHostId, 'body_lease_peer_mismatch', parsedUrl.pathname);
          sendJson(res, 403, {
            error: `Lease issuerHostId "${leaseIssuer}" does not match PoP peer "${auth.pop.peerHostId}".`,
          });
          return;
        }
      }

      // Enforce pinned overlayNodeStableId anti-spoofing for EVERY known peer BEFORE dispatching
      // ANY method (including `peer/enroll`) so a stolen peer key on another Tailnet node cannot
      // overwrite `peer.overlayNodeStableId` or bypass anti-spoofing checks.
      if (auth.knownPeer) {
        const pinCheck = await this.#verifyPinnedOverlayPeer(req, auth.knownPeer, parsedUrl.pathname);
        if (!pinCheck.ok) {
          sendJson(res, pinCheck.status, { error: pinCheck.error });
          return;
        }
      }

      // Server-side Plan 3 overlay /whois attestation resolution (NEVER accept unverified client overlay-whois claims!)
      if (method === 'peer/enroll') {
        const att = params['attestation'];
        const attObj =
          att && typeof att === 'object' && !Array.isArray(att)
            ? (att as Record<string, unknown>)
            : null;
        const isOverlayEnroll = !attObj || attObj['provider'] === 'overlay-whois';
        if (isOverlayEnroll) {
          const resolved = await this.#resolveEnrollOverlayAttestation(
            req,
            auth.pop.peerHostId,
            verifyPubKeyPem,
            parsedUrl.pathname,
          );
          if (!resolved.ok) {
            sendJson(res, resolved.status, { error: resolved.error });
            return;
          }
          params['attestation'] = resolved.attestation;
          serverVerifiedOverlayWhois = true;
        }
      }
    }

    try {
      const result = await this.#daemon.handleRpc(method, params, {
        ...(auth.authedPeerHostId ? { authenticatedPeerHostId: auth.authedPeerHostId } : {}),
        serverVerifiedOverlayWhois,
        isRemote: true,
      });
      sendJson(res, 200, { jsonrpc: '2.0', id, result });
    } catch (err) {
      if (isHttpForbiddenAdminError(err)) {
        sendJson(res, 403, {
          jsonrpc: '2.0',
          id,
          error: {
            code: 403,
            message: err.message,
            data: { code: err.code, statusCode: 403 },
          },
        });
        return;
      }
      sendJson(res, 200, {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32000,
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  }

  async #handleSseEvents(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
    auth: Phase1AuthOk,
  ): Promise<void> {
    // Phase 2 PoP verification for GET /events (empty body hash)
    if (auth.pop) {
      if (!auth.knownPeer) {
        this.#auditPopRejection(auth.pop.peerHostId, 'untrusted_peer_sse', parsedUrl.pathname);
        sendJson(res, 403, { error: `UNTRUSTED_PEER: peer "${auth.pop.peerHostId}" is not trusted.` });
        return;
      }
      const pathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`;
      const sigOk = verifyPopSignature(
        {
          method: 'GET',
          pathAndQuery,
          targetHostId: this.#daemon.identity.hostId,
          peerHostId: auth.pop.peerHostId,
          timestampMs: auth.pop.timestampMs,
          nonce: auth.pop.nonce,
          bodySha256Hex: EMPTY_BODY_SHA256_HEX,
        },
        auth.pop.signature,
        auth.knownPeer.publicKeyPem,
      );
      if (!sigOk) {
        this.#auditPopRejection(auth.pop.peerHostId, 'invalid_pop_signature_sse', parsedUrl.pathname);
        sendJson(res, 403, { error: 'Invalid Ed25519 PoP signature.' });
        return;
      }

      // Record nonce ONLY after Ed25519 signature verification succeeds.
      if (!this.#popReplayCache.checkAndRemember(auth.pop.peerHostId, auth.pop.nonce, Date.now())) {
        this.#auditPopRejection(auth.pop.peerHostId, 'nonce_replay', parsedUrl.pathname);
        sendJson(res, 401, { error: 'PoP nonce replay detected.' });
        return;
      }

      const pinCheck = await this.#verifyPinnedOverlayPeer(req, auth.knownPeer, parsedUrl.pathname);
      if (!pinCheck.ok) {
        sendJson(res, pinCheck.status, { error: pinCheck.error });
        return;
      }
    }

    const headerVal = req.headers['last-event-id'];
    const lastEventHeader = Array.isArray(headerVal) ? headerVal[0] : headerVal;
    const queryAfter = parsedUrl.searchParams.get('afterEventSeq') ?? undefined;
    const afterEventSeq = lastEventHeader
      ? parseLastEventId(lastEventHeader)
      : parseLastEventId(queryAfter);

    if (this.#activeSseStreams.size >= MAX_ACTIVE_SSE_STREAMS) {
      sendJson(res, 503, { error: 'Too many active SSE streams.' });
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.flushHeaders();

    let closed = false;
    let unsub: () => void = () => {};
    let keepaliveTimer: NodeJS.Timeout | undefined;
    const streamEntry: ActiveSseStream = {
      peerHostId: auth.authedPeerHostId,
      close: () => {
        if (closed) return;
        closed = true;
        if (keepaliveTimer) clearInterval(keepaliveTimer);
        unsub();
        this.#activeSseStreams.delete(streamEntry);
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
        if (!res.socket?.destroyed) {
          res.socket?.destroy();
        }
      },
    };
    this.#activeSseStreams.add(streamEntry);
    req.once('close', streamEntry.close);
    res.once('close', streamEntry.close);
    res.once('error', streamEntry.close);

    let lastSentSeq = afterEventSeq;
    const replay = this.#daemon.getEventsSince(afterEventSeq);
    if (
      afterEventSeq > 0 &&
      replay.oldestAvailableSeq > 0 &&
      afterEventSeq < replay.oldestAvailableSeq - 1
    ) {
      res.write(
        `event: gap\ndata: ${JSON.stringify({ oldestAvailableSeq: replay.oldestAvailableSeq })}\n\n`,
      );
    }
    for (const env of replay.events) {
      if (auth.authedPeerHostId && !this.#daemon.canPeerAccessEvent(auth.authedPeerHostId, env)) {
        continue;
      }
      if (env.eventSeq > lastSentSeq) {
        lastSentSeq = env.eventSeq;
        res.write(formatSseEvent(env));
      }
    }

    unsub = this.#daemon.onEvent((env) => {
      if (closed || res.writableEnded || res.destroyed) return;
      if (auth.authedPeerHostId) {
        if (this.#daemon.policyEngine.isPeerRevoked(auth.authedPeerHostId)) {
          streamEntry.close();
          return;
        }
        if (!this.#daemon.canPeerAccessEvent(auth.authedPeerHostId, env)) {
          return;
        }
      }
      if (env.eventSeq > lastSentSeq) {
        lastSentSeq = env.eventSeq;
        res.write(formatSseEvent(env));
      }
    });

    keepaliveTimer = setInterval(() => {
      if (!res.writableEnded && !res.destroyed) {
        res.write(': keepalive\n\n');
      }
    }, this.#keepaliveIntervalMs);
    keepaliveTimer.unref();
  }

  #verifySwarmPeerHeaders(
    res: ServerResponse,
    parsedUrl: URL,
    auth: Phase1AuthOk,
  ): auth is Phase1AuthOk & {
    readonly pop: ParsedPopHeaders;
    readonly knownPeer: TrustedPeerPolicy;
    readonly authedPeerHostId: string;
  } {
    // Unconditionally require Ed25519 PoP + trusted non-revoked peer BEFORE reading body
    // (including tlsMode="mtls" when requirePopOnMtls is false) so peerId can never be null or spoofed.
    if (!auth.pop) {
      this.#auditPopRejection(undefined, 'missing_pop_headers_swarm', parsedUrl.pathname);
      sendJson(res, 401, {
        error:
          'Missing mandatory Ed25519 PoP headers (X-AG-Peer-Id, X-AG-Timestamp, X-AG-Nonce, X-AG-Signature) for swarm board route.',
      });
      return false;
    }
    if (!auth.knownPeer || !auth.authedPeerHostId) {
      this.#auditPopRejection(auth.pop.peerHostId, 'untrusted_peer_swarm_board', parsedUrl.pathname);
      sendJson(res, 403, { error: `UNTRUSTED_PEER: peer "${auth.pop.peerHostId}" is not trusted.` });
      return false;
    }
    if (this.#daemon.policyEngine.isPeerRevoked(auth.authedPeerHostId)) {
      this.#auditPopRejection(auth.authedPeerHostId, 'peer_revoked_swarm', parsedUrl.pathname);
      sendJson(res, 403, { error: `PEER_REVOKED: peer "${auth.authedPeerHostId}" has been revoked.` });
      return false;
    }
    return true;
  }

  async #verifySwarmPeerSignatureAndPin(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
    method: string,
    rawBody: string,
    pop: ParsedPopHeaders,
    knownPeer: TrustedPeerPolicy,
  ): Promise<boolean> {
    const pathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`;
    const bodySha256Hex = method === 'POST' ? computePopBodySha256Hex(rawBody) : EMPTY_BODY_SHA256_HEX;
    const sigOk = verifyPopSignature(
      {
        method: method as 'GET' | 'POST',
        pathAndQuery,
        targetHostId: this.#daemon.identity.hostId,
        peerHostId: pop.peerHostId,
        timestampMs: pop.timestampMs,
        nonce: pop.nonce,
        bodySha256Hex,
      },
      pop.signature,
      knownPeer.publicKeyPem,
    );
    if (!sigOk) {
      this.#auditPopRejection(pop.peerHostId, 'invalid_pop_signature_swarm', parsedUrl.pathname);
      sendJson(res, 403, { error: 'Invalid Ed25519 PoP signature.' });
      return false;
    }
    if (!this.#popReplayCache.checkAndRemember(pop.peerHostId, pop.nonce, Date.now())) {
      this.#auditPopRejection(pop.peerHostId, 'nonce_replay', parsedUrl.pathname);
      sendJson(res, 401, { error: 'PoP nonce replay detected.' });
      return false;
    }
    const pinCheck = await this.#verifyPinnedOverlayPeer(req, knownPeer, parsedUrl.pathname);
    if (!pinCheck.ok) {
      sendJson(res, pinCheck.status, { error: pinCheck.error });
      return false;
    }
    return true;
  }

  async #handleSwarmRegistryListRoute(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
    auth: Phase1AuthOk,
  ): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    if (method !== 'GET') {
      sendJson(res, 405, { error: 'Method Not Allowed; use GET /swarm.' });
      return;
    }
    if (!this.#verifySwarmPeerHeaders(res, parsedUrl, auth)) {
      return;
    }
    const sigPinOk = await this.#verifySwarmPeerSignatureAndPin(
      req,
      res,
      parsedUrl,
      method,
      '',
      auth.pop,
      auth.knownPeer,
    );
    if (!sigPinOk) return;

    if (!isSameOwnerPeer(auth.knownPeer, this.#daemon.policyEngine.getPolicy())) {
      sendJson(res, 403, {
        error: 'SWARM_REGISTRY_FORBIDDEN: peer is not a verified same-owner peer.',
      });
      return;
    }
    sendJson(res, 200, {
      swarms: this.#daemon.swarmBoardStore.listRegistryEntries(),
    });
  }

  async #handleSwarmBoardRoute(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
    auth: Phase1AuthOk,
    rawSwarmId: string,
    action: string,
  ): Promise<void> {
    const parsedSwarm = SwarmIdSchema.safeParse(rawSwarmId);
    if (!parsedSwarm.success) {
      sendJson(res, 400, { error: 'Invalid swarmId path segment.' });
      return;
    }
    const swarmId = parsedSwarm.data;
    const method = (req.method ?? 'GET').toUpperCase();

    if (action === 'events' && method !== 'GET') {
      sendJson(res, 405, { error: 'Method Not Allowed; use GET /swarm/:swarmId/events.' });
      return;
    }
    if (action === 'meta' && method !== 'POST') {
      sendJson(res, 405, { error: `Method Not Allowed; use POST /swarm/${swarmId}/meta.` });
      return;
    }
    if ((action === 'posts' || action === 'roster') && method !== 'GET' && method !== 'POST') {
      sendJson(res, 405, { error: `Method Not Allowed on /swarm/${swarmId}/${action}.` });
      return;
    }

    if (!this.#verifySwarmPeerHeaders(res, parsedUrl, auth)) {
      return;
    }

    let rawBody = '';
    if (method === 'POST') {
      const contentType = req.headers['content-type'] ?? '';
      if (!contentType.toLowerCase().includes('application/json')) {
        sendJson(res, 415, { error: 'Unsupported Media Type: expected application/json.' });
        return;
      }
      try {
        rawBody = await readJsonBody(req, Math.min(this.#maxBodyBytes, 128 * 1024));
      } catch (err) {
        sendJson(res, 413, { error: err instanceof Error ? err.message : 'Payload too large.' });
        return;
      }
    }

    const sigPinOk = await this.#verifySwarmPeerSignatureAndPin(
      req,
      res,
      parsedUrl,
      method,
      rawBody,
      auth.pop,
      auth.knownPeer,
    );
    if (!sigPinOk) return;

    const peerId = auth.authedPeerHostId;

    if (action === 'meta' && method === 'POST') {
      if (!isSameOwnerPeer(auth.knownPeer, this.#daemon.policyEngine.getPolicy())) {
        sendJson(res, 403, {
          error: 'SWARM_REGISTRY_FORBIDDEN: peer is not a verified same-owner peer.',
        });
        return;
      }
      let body: unknown;
      try {
        body = JSON.parse(rawBody);
      } catch {
        sendJson(res, 400, { error: 'Invalid JSON body.' });
        return;
      }
      const parsedEntry = SwarmRegistryEntrySchema.safeParse(body);
      if (!parsedEntry.success) {
        sendJson(res, 400, { error: `Invalid swarm registry entry: ${parsedEntry.error.message}` });
        return;
      }
      if (parsedEntry.data.swarmId !== swarmId) {
        sendJson(res, 400, {
          error: `Swarm metadata swarmId "${parsedEntry.data.swarmId}" does not match path "${swarmId}".`,
        });
        return;
      }
      const savedEntry: SwarmRegistryEntry = this.#daemon.swarmBoardStore.upsertRegistryEntry(
        parsedEntry.data,
      );
      sendJson(res, 200, { stored: true, entry: savedEntry });
      return;
    }

    if (action === 'posts' && method === 'GET') {
      const since = parseLastEventId(parsedUrl.searchParams.get('since') ?? undefined);
      const limitRaw = Number.parseInt(parsedUrl.searchParams.get('limit') ?? '200', 10);
      const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(200, limitRaw)) : 200;
      const listed = this.#daemon.swarmBoardStore.listPosts(swarmId, since, limit);
      sendJson(res, 200, listed);
      return;
    }

    if (action === 'posts' && method === 'POST') {
      let body: unknown;
      try {
        body = JSON.parse(rawBody);
      } catch {
        sendJson(res, 400, { error: 'Invalid JSON body.' });
        return;
      }
      const parsedSubmit = SwarmBoardPostSubmitSchema.safeParse(body);
      if (!parsedSubmit.success) {
        sendJson(res, 400, { error: `Invalid swarm board post: ${parsedSubmit.error.message}` });
        return;
      }
      if (parsedSubmit.data.senderHostId !== peerId) {
        sendJson(res, 403, {
          error: `senderHostId "${parsedSubmit.data.senderHostId}" does not match authenticated peer "${peerId}".`,
        });
        return;
      }
      try {
        const resAppend = this.#daemon.swarmBoardStore.appendPost(swarmId, parsedSubmit.data);
        sendJson(res, resAppend.duplicate ? 200 : 201, resAppend);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const status = /out of bounds|too large|exceeds/i.test(msg) ? 413 : 400;
        sendJson(res, status, { error: msg });
      }
      return;
    }

    if (action === 'roster' && method === 'GET') {
      sendJson(res, 200, {
        swarmId,
        members: this.#daemon.swarmBoardStore.listMembers(swarmId),
      });
      return;
    }

    if (action === 'roster' && method === 'POST') {
      let body: unknown;
      try {
        body = JSON.parse(rawBody);
      } catch {
        sendJson(res, 400, { error: 'Invalid JSON body.' });
        return;
      }
      const parsedMember = SwarmBoardMemberRecordSchema.safeParse(body);
      if (!parsedMember.success) {
        sendJson(res, 400, { error: `Invalid swarm member payload: ${parsedMember.error.message}` });
        return;
      }
      if (parsedMember.data.hostId !== peerId) {
        sendJson(res, 403, {
          error: `Member hostId "${parsedMember.data.hostId}" does not match authenticated peer "${peerId}".`,
        });
        return;
      }
      const saved = this.#daemon.swarmBoardStore.upsertMember(swarmId, parsedMember.data);
      sendJson(res, 200, { ok: true, member: saved });
      return;
    }

    // GET /swarm/:swarmId/events (SSE stream with Last-Event-ID / ?since= replay)
    const headerVal = req.headers['last-event-id'];
    const lastEventHeader = Array.isArray(headerVal) ? headerVal[0] : headerVal;
    const querySince = parsedUrl.searchParams.get('since') ?? undefined;
    let lastSentSeq = lastEventHeader ? parseLastEventId(lastEventHeader) : parseLastEventId(querySince);

    if (this.#activeSseStreams.size >= MAX_ACTIVE_SSE_STREAMS) {
      sendJson(res, 503, { error: 'Too many active SSE streams.' });
      return;
    }

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.flushHeaders();

    let closed = false;
    let unsub: () => void = () => {};
    let keepaliveTimer: NodeJS.Timeout | undefined;
    const streamEntry: ActiveSseStream = {
      peerHostId: auth.authedPeerHostId,
      close: () => {
        if (closed) return;
        closed = true;
        if (keepaliveTimer) clearInterval(keepaliveTimer);
        unsub();
        this.#activeSseStreams.delete(streamEntry);
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
        if (!res.socket?.destroyed) {
          res.socket?.destroy();
        }
      },
    };
    this.#activeSseStreams.add(streamEntry);
    req.once('close', streamEntry.close);
    res.once('close', streamEntry.close);
    res.once('error', streamEntry.close);

    const sendBoardSse = (entry: SwarmBoardEncryptedEntry) => {
      if (closed || res.writableEnded || res.destroyed) return;
      if (auth.authedPeerHostId && this.#daemon.policyEngine.isPeerRevoked(auth.authedPeerHostId)) {
        streamEntry.close();
        return;
      }
      if (entry.seq <= lastSentSeq) return;
      lastSentSeq = entry.seq;
      res.write(`id: ${entry.seq}\nevent: swarm.board_post\ndata: ${JSON.stringify(entry)}\n\n`);
    };

    const replay = this.#daemon.swarmBoardStore.listPosts(swarmId, lastSentSeq, 200);
    for (const entry of replay.posts) {
      sendBoardSse(entry);
    }

    unsub = this.#daemon.swarmBoardStore.subscribe(swarmId, sendBoardSse);
    keepaliveTimer = setInterval(() => {
      if (!res.writableEnded && !res.destroyed) {
        res.write(': keepalive\n\n');
      }
    }, this.#keepaliveIntervalMs);
    keepaliveTimer.unref();
  }

  #checkA2aBodyLeaseBinding(
    parsedBody: unknown,
    isJsonRpc: boolean,
    peerHostId: string,
  ): string | null {
    if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) return null;
    const root = parsedBody as Record<string, unknown>;
    const params = isJsonRpc
      ? root['params'] && typeof root['params'] === 'object' && !Array.isArray(root['params'])
        ? (root['params'] as Record<string, unknown>)
        : null
      : root;
    if (!params) return null;

    const candidates: unknown[] = [params['lease']];
    const meta =
      params['metadata'] && typeof params['metadata'] === 'object' && !Array.isArray(params['metadata'])
        ? (params['metadata'] as Record<string, unknown>)
        : null;
    if (meta) {
      const ws = meta[AG_A2A_EXT.WORKSPACE_ISOLATION];
      if (ws && typeof ws === 'object' && !Array.isArray(ws)) {
        candidates.push((ws as Record<string, unknown>)['lease']);
      }
      const sc = meta[AG_A2A_EXT.SESSION_CONTROL];
      if (sc && typeof sc === 'object' && !Array.isArray(sc)) {
        candidates.push((sc as Record<string, unknown>)['lease']);
      }
    }
    for (const candidate of candidates) {
      if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
        const issuer = (candidate as Record<string, unknown>)['issuerHostId'];
        if (typeof issuer === 'string' && issuer !== peerHostId) {
          return issuer;
        }
      }
    }
    return null;
  }

  async #handleA2aRoute(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl: URL,
  ): Promise<void> {
    const pathname = parsedUrl.pathname;
    const isAgentCard = pathname === `/${AGENT_CARD_PATH}`;
    const isJsonRpc = pathname === '/a2a';
    const isRestExtension =
      pathname === '/v1/extensions/ag' || pathname.startsWith('/v1/extensions/ag/');
    const method = (req.method ?? 'GET').toUpperCase();
    const fallbackOrigin = this.url ?? 'https://localhost';

    const sendRouteError = (status: number, message: string, rpcCode = -32000) => {
      if (isJsonRpc) {
        sendJson(res, status, {
          jsonrpc: '2.0',
          id: null,
          error: { code: rpcCode, message },
        });
      } else {
        sendJson(res, status, { error: message });
      }
    };

    const hasPeerHeader =
      typeof req.headers['x-ag-peer-id'] === 'string' &&
      req.headers['x-ag-peer-id'].trim().length > 0;
    const rawAuth = req.headers['authorization'];
    const authHeader =
      typeof rawAuth === 'string' ? rawAuth : Array.isArray(rawAuth) ? (rawAuth[0] ?? '') : '';
    const hasBearerHeader = /^Bearer\s+/i.test(authHeader.trim());
    const tlsSocket = req.socket as TLSSocket;
    const hasValidMtlsCertWithoutPop =
      this.#hasCa && tlsSocket.authorized === true && !this.#isPopRequired() && !hasBearerHeader;
    const isFleetAttempt = isRestExtension || hasPeerHeader || hasValidMtlsCertWithoutPop;

    if (isFleetAttempt) {
      // Strictly enforce mTLS + PoP + optional X-AG-Lease (even when bearer_token relaxed handshake)
      const auth = this.#authenticatePhase1(req, parsedUrl);
      if (!auth.ok) {
        sendRouteError(auth.status, auth.error);
        return;
      }

      if (auth.pop && method !== 'GET' && method !== 'POST' && method !== 'DELETE') {
        sendRouteError(405, `Method Not Allowed: "${method}" is not supported with Ed25519 PoP.`);
        return;
      }

      let rawBody: string | undefined;
      if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
        try {
          rawBody = await readJsonBody(
            req,
            Math.min(this.#maxBodyBytes, MAX_FLEET_A2A_BODY_BYTES),
          );
        } catch (err) {
          sendRouteError(
            413,
            err instanceof Error ? err.message : 'Payload too large.',
            -32600,
          );
          return;
        }
      }

      let parsedBody: unknown;
      let hasParsedBody = false;
      let serverVerifiedOverlayWhois = false;

      if (auth.pop) {
        let verifyPubKeyPem: string | undefined = auth.knownPeer?.publicKeyPem;
        let isEnrollCall = false;
        let enrollParamsObj: Record<string, unknown> | null = null;

        if (rawBody !== undefined && rawBody.trim().length > 0) {
          try {
            parsedBody = JSON.parse(rawBody);
            hasParsedBody = true;
          } catch {
            // Defer JSON syntax error formatting to A2aServer unless enroll requires inspection
          }
        }

        if (hasParsedBody && parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
          const root = parsedBody as Record<string, unknown>;
          if (isJsonRpc && root['method'] === 'ag.peer/enroll') {
            isEnrollCall = true;
            if (root['params'] && typeof root['params'] === 'object' && !Array.isArray(root['params'])) {
              enrollParamsObj = { ...(root['params'] as Record<string, unknown>) };
            }
          } else if (pathname === '/v1/extensions/ag/peer/enroll' && method === 'POST') {
            isEnrollCall = true;
            enrollParamsObj = { ...root };
          }
        }

        if (auth.pendingEnrollCandidate) {
          if (!isEnrollCall || !enrollParamsObj) {
            this.#auditPopRejection(auth.pop.peerHostId, 'untrusted_peer_non_enroll_a2a', pathname);
            sendRouteError(
              403,
              `UNTRUSTED_PEER: unseen peer "${auth.pop.peerHostId}" may only invoke ag.peer/enroll.`,
            );
            return;
          }
          const att = enrollParamsObj['attestation'];
          const attObj =
            att && typeof att === 'object' && !Array.isArray(att)
              ? (att as Record<string, unknown>)
              : null;
          const candidatePem =
            typeof attObj?.['devicePublicKeyPem'] === 'string'
              ? attObj['devicePublicKeyPem']
              : undefined;
          if (!candidatePem) {
            this.#auditPopRejection(auth.pop.peerHostId, 'missing_enroll_pubkey_a2a', pathname);
            sendRouteError(
              403,
              'UNTRUSTED_PEER: ag.peer/enroll requires attestation.devicePublicKeyPem.',
            );
            return;
          }
          let derivedId: string;
          try {
            derivedId = deriveHostId(candidatePem);
          } catch {
            this.#auditPopRejection(auth.pop.peerHostId, 'invalid_enroll_pubkey_a2a', pathname);
            sendRouteError(403, 'Invalid devicePublicKeyPem in ag.peer/enroll.');
            return;
          }
          if (derivedId !== auth.pop.peerHostId) {
            this.#auditPopRejection(auth.pop.peerHostId, 'enroll_peer_id_mismatch_a2a', pathname);
            sendRouteError(
              403,
              'PoP X-AG-Peer-Id does not match attestation devicePublicKeyPem.',
            );
            return;
          }
          verifyPubKeyPem = candidatePem;
        }

        if (!verifyPubKeyPem) {
          this.#auditPopRejection(auth.pop.peerHostId, 'missing_peer_key_a2a', pathname);
          sendRouteError(403, 'UNTRUSTED_PEER: unable to resolve peer public key.');
          return;
        }

        const pathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`;
        const bodySha256Hex =
          rawBody !== undefined ? computePopBodySha256Hex(rawBody) : EMPTY_BODY_SHA256_HEX;
        const sigOk = verifyPopSignature(
          {
            method: method as PopHttpMethod,
            pathAndQuery,
            targetHostId: this.#daemon.identity.hostId,
            peerHostId: auth.pop.peerHostId,
            timestampMs: auth.pop.timestampMs,
            nonce: auth.pop.nonce,
            bodySha256Hex,
          },
          auth.pop.signature,
          verifyPubKeyPem,
        );
        if (!sigOk) {
          this.#auditPopRejection(auth.pop.peerHostId, 'invalid_pop_signature_a2a', pathname);
          sendRouteError(401, 'Invalid Ed25519 request proof-of-possession signature.');
          return;
        }

        if (!this.#popReplayCache.checkAndRemember(auth.pop.peerHostId, auth.pop.nonce, Date.now())) {
          this.#auditPopRejection(auth.pop.peerHostId, 'pop_nonce_replayed_a2a', pathname);
          sendRouteError(401, 'Replayed Ed25519 PoP request nonce.');
          return;
        }

        if (hasParsedBody) {
          const mismatchedIssuer = this.#checkA2aBodyLeaseBinding(
            parsedBody,
            isJsonRpc,
            auth.pop.peerHostId,
          );
          if (mismatchedIssuer !== null) {
            this.#auditPopRejection(auth.pop.peerHostId, 'body_lease_peer_mismatch_a2a', pathname);
            sendRouteError(
              403,
              `Lease issuerHostId "${mismatchedIssuer}" does not match PoP peer "${auth.pop.peerHostId}".`,
            );
            return;
          }
        }

        if (auth.knownPeer) {
          const whoisCheck = await this.#verifyPinnedOverlayPeer(req, auth.knownPeer, pathname);
          if (!whoisCheck.ok) {
            sendRouteError(whoisCheck.status, whoisCheck.error);
            return;
          }
        }

        // Server-side overlay /whois attestation resolution for ag.peer/enroll
        if (isEnrollCall && enrollParamsObj) {
          const att = enrollParamsObj['attestation'];
          const attObj =
            att && typeof att === 'object' && !Array.isArray(att)
              ? (att as Record<string, unknown>)
              : null;
          const isOverlayEnroll = !attObj || attObj['provider'] === 'overlay-whois';
          if (isOverlayEnroll) {
            const resolved = await this.#resolveEnrollOverlayAttestation(
              req,
              auth.pop.peerHostId,
              verifyPubKeyPem,
              pathname,
            );
            if (!resolved.ok) {
              sendRouteError(resolved.status, resolved.error);
              return;
            }
            enrollParamsObj['attestation'] = resolved.attestation;
            if (isJsonRpc && parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
              parsedBody = {
                ...(parsedBody as Record<string, unknown>),
                params: enrollParamsObj,
              };
            } else {
              parsedBody = enrollParamsObj;
            }
            hasParsedBody = true;
            serverVerifiedOverlayWhois = true;
          }
        }
      }

      let fleetPeer: A2aFleetPeerAuth | undefined;
      if (auth.authedPeerHostId && auth.knownPeer) {
        fleetPeer = {
          peerHostId: auth.authedPeerHostId,
          knownPeer: auth.knownPeer,
          ...(auth.lease !== undefined ? { lease: auth.lease } : {}),
        };
      }

      let actor = auth.authedPeerHostId ? `peer:${auth.authedPeerHostId}` : 'mtls:unknown';
      if (!auth.authedPeerHostId && this.#hasCa) {
        const peerCert = tlsSocket.getPeerCertificate(false);
        const fp =
          peerCert && typeof peerCert.fingerprint256 === 'string'
            ? normalizeCertFingerprint(peerCert.fingerprint256)
            : '';
        if (fp) actor = `mtls:${fp.slice(0, 16)}`;
      }

      const caller: A2aAuthenticatedCaller = {
        authKind: 'fleet_pop_mtls',
        actor,
        ...(auth.authedPeerHostId ? { peerHostId: auth.authedPeerHostId } : {}),
        ...(fleetPeer ? { knownPeer: fleetPeer.knownPeer } : {}),
        ...(auth.lease !== undefined ? { lease: auth.lease } : {}),
        ...(serverVerifiedOverlayWhois ? { serverVerifiedOverlayWhois: true } : {}),
      };

      await this.#a2aServer.handleHttp(req, res, caller, {
        pendingEnrollCandidate: auth.pendingEnrollCandidate,
        ...(rawBody !== undefined ? { rawBody } : {}),
        ...(hasParsedBody ? { parsedBody } : {}),
        fallbackOrigin,
      });
      return;
    }

    // External (non-fleet) A2A path: return 404 when external inboundA2a is disabled
    if (!this.#a2aServer.enabled) {
      sendJson(res, 404, { error: 'Not Found' });
      return;
    }

    if (isAgentCard && this.#a2aServer.config.publicAgentCard === true) {
      if (method !== 'GET') {
        sendJson(res, 405, {
          error: `Method Not Allowed; use GET /${AGENT_CARD_PATH}.`,
        });
        return;
      }
      await this.#a2aServer.handleHttp(req, res, null, { fallbackOrigin });
      return;
    }

    const bearerRes = this.#a2aServer.authenticateBearer(req, pathname);
    if (!bearerRes.ok) {
      sendRouteError(bearerRes.status, bearerRes.error);
      return;
    }

    let rawBody: string | undefined;
    if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      try {
        rawBody = await readJsonBody(
          req,
          Math.min(this.#maxBodyBytes, MAX_INBOUND_A2A_BODY_BYTES),
        );
      } catch (err) {
        sendRouteError(
          413,
          err instanceof Error ? err.message : 'Payload too large.',
          -32600,
        );
        return;
      }
    }

    await this.#a2aServer.handleHttp(req, res, bearerRes.caller, {
      ...(rawBody !== undefined ? { rawBody } : {}),
      fallbackOrigin,
    });
  }
}

export function createHostHttpsServer(opts: HostHttpsServerOptions): HostHttpsServer {
  return new HostHttpsServer(opts);
}
