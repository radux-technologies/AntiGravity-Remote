import { createPublicKey } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  acceptClientHelloAndCreateServerHello,
  CapabilityLeaseSchema,
  connIdToHex,
  decodeControlFrame,
  decodeHandshakeFrame,
  decodeRelayFrame,
  deriveHostId,
  E2eeCipherState,
  encodeControlFrame,
  encodeHandshakeFrame,
  fetchRevocations,
  GoogleOidcBrokerAttestationSchema,
  isA2aCoreMethod,
  isAgA2aExtensionMethod,
  isLoopbackOrigin,
  normalizeBrokerOrigin,
  registerHost,
  RelayFrameKind,
  requestRelayTicket,
  resolveVerifiedSplitOriginWsUrl,
  RevocationListFileSchema,
  validateRemoteSsrfUrl,
  validateTunnelInnerMessage,
  verifyClientFinish,
  verifyGoogleOidcBrokerAttestation,
  writeFileAtomic,
  WS_CLOSE_REPLACED,
  WS_CLOSE_REVOKED,
  type A2aProtocolBinding,
  type A2aSupportedInterface,
  type CapabilityLease,
  type E2eeClientHello,
  type GoogleOidcBrokerAttestation,
  type RevocationEntry,
  type RevocationListFile,
  type TrustedBrokerKey,
  type TunnelInnerMessage,
} from '@ag-remote/protocol';
import { A2A_PROTOCOL_VERSION } from '@a2a-js/sdk';
import type { A2aServer } from './a2a-server.js';
import { getHostDataPaths, type HostDaemon } from './daemon.js';
import { isHttpForbiddenAdminError, type RevocationChecker } from './policy-engine.js';

export const DEFAULT_CONNECTOR_PING_INTERVAL_MS = 45_000;
export const DEFAULT_CONNECTOR_PONG_TIMEOUT_MS = 10_000;
export const DEFAULT_REVOCATION_POLL_INTERVAL_MS = 15 * 60 * 1000;
export const DEFAULT_HOST_REREGISTER_INTERVAL_MS = 6 * 60 * 60 * 1000;
export const DEFAULT_CONNECTOR_CONNECT_TIMEOUT_MS = 15_000;
export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000;

const ZERO_CONN_ID_HEX = '00000000000000000000000000000000';
const MAX_PENDING_HANDSHAKES = 64;
const MAX_RELAY_SESSIONS = 64;

type RuntimeWebSocket = InstanceType<typeof globalThis.WebSocket>;

export interface HostRelayConfig {
  readonly enabled: boolean;
  readonly brokerUrl: string;
}

export interface HostRelayConnectorOptions {
  readonly daemon: HostDaemon;
  readonly enabled: boolean;
  readonly brokerUrl: string;
  /** Optional explicit host attestation override; defaults to `<dataDir>/keys/host-attestation.json`. */
  readonly hostAttestation?: GoogleOidcBrokerAttestation | undefined;
  readonly pingIntervalMs?: number | undefined;
  readonly pongTimeoutMs?: number | undefined;
  readonly revocationPollIntervalMs?: number | undefined;
  readonly reregisterIntervalMs?: number | undefined;
  readonly connectTimeoutMs?: number | undefined;
  readonly handshakeTimeoutMs?: number | undefined;
  /** When true, transient network errors during start() defer to background exponential backoff. */
  readonly allowDeferredConnect?: boolean | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly webSocketFactory?: ((url: string) => RuntimeWebSocket) | undefined;
  /** Optional `A2aServer` instance; falls back to `daemon.getA2aServer()` when omitted. */
  readonly a2aServer?: A2aServer | undefined;
}

interface ValidatedRelayPrereqs {
  readonly brokerOrigin: string;
  readonly attestation: GoogleOidcBrokerAttestation;
}

interface ActiveRelayPeerSession {
  readonly connId: Uint8Array;
  readonly connIdHex: string;
  readonly callerHostId: string;
  readonly callerPublicKeyPem: string;
  readonly cipher: E2eeCipherState;
  readonly transcriptHash: Buffer;
  readonly createdAtMs: number;
  readonly abortController: AbortController;
  readonly activeStreams: Map<string, AbortController>;
  activeEventStreamId: string | null;
  eventStreamEpoch: number;
  pendingAttestation: GoogleOidcBrokerAttestation | null;
  pendingPeerLabel: string | undefined;
  handshakeTimer: NodeJS.Timeout | null;
  handshakeComplete: boolean;
}

export function getHostAttestationPath(dataDir: string): string {
  return join(getHostDataPaths(dataDir).keysDir, 'host-attestation.json');
}

export function getHostRevocationsPath(dataDir: string): string {
  return join(getHostDataPaths(dataDir).root, 'revocations.json');
}

export function loadHostAttestation(dataDir: string): GoogleOidcBrokerAttestation | null {
  const path = getHostAttestationPath(dataDir);
  if (!existsSync(path)) return null;
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    const parsed = GoogleOidcBrokerAttestationSchema.safeParse(raw);
    return parsed.success ? (parsed.data as GoogleOidcBrokerAttestation) : null;
  } catch {
    return null;
  }
}

export function saveHostAttestation(
  dataDir: string,
  attestation: GoogleOidcBrokerAttestation,
): void {
  const validated = GoogleOidcBrokerAttestationSchema.parse(attestation);
  writeFileAtomic(
    getHostAttestationPath(dataDir),
    `${JSON.stringify(validated, null, 2)}\n`,
    { ownerOnly: true },
  );
}

function computeReconnectDelayMs(attempt: number): number {
  const base = Math.min(60_000, 500 * Math.pow(2, Math.max(0, attempt)));
  const jitter = base * 0.2 * (Math.random() * 2 - 1);
  return Math.max(200, Math.round(base + jitter));
}

function toUint8Array(data: unknown): Uint8Array | null {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return null;
}

function spkiKeysEqual(pemA: string, pemB: string): boolean {
  try {
    const derA = createPublicKey(pemA).export({ type: 'spki', format: 'der' });
    const derB = createPublicKey(pemB).export({ type: 'spki', format: 'der' });
    return Buffer.isBuffer(derA) && Buffer.isBuffer(derB) && derA.equals(derB);
  } catch {
    return false;
  }
}

/**
 * Outbound E2EE WebSocket relay connector running inside `HostDaemon` alongside
 * `HostHttpsServer` and local attach IPC.
 *
 * Security invariants:
 * - Fail-closed unless `relay.enabled === true`, `host-policy.json -> enrollment.enabled === true`,
 *   and a valid owner-only `keys/host-attestation.json` is present.
 * - Auto-enrolls unseen same-account/allowed peers via `policyEngine.enrollPeerFromAttestation(..., { serverVerifiedOverlayWhois: false })`,
 *   structurally hard-clamped at `<= sandbox_auto` (NEVER `turbo`).
 * - Enforces `lease.issuerHostId === session.callerHostId` on every RPC carrying a lease.
 * - Dispatches decrypted RPCs with `{ isRemote: true, authenticatedPeerHostId: session.callerHostId, serverVerifiedOverlayWhois: false }`,
 *   preserving Plan 1's anti-self-promotion and overlay-whois verification boundaries.
 * - Drops active `connId` sessions immediately upon `daemon.onPeerRevoked` or broker revocation sync.
 */
export class HostRelayConnector {
  readonly #daemon: HostDaemon;
  readonly #paths: ReturnType<typeof getHostDataPaths>;
  readonly #enabled: boolean;
  readonly #rawBrokerUrl: string;
  readonly #explicitAttestation: GoogleOidcBrokerAttestation | undefined;
  readonly #pingIntervalMs: number;
  readonly #pongTimeoutMs: number;
  readonly #revocationPollIntervalMs: number;
  readonly #reregisterIntervalMs: number;
  readonly #connectTimeoutMs: number;
  readonly #handshakeTimeoutMs: number;
  readonly #allowDeferredConnect: boolean;
  readonly #fetchImpl: typeof fetch | undefined;
  readonly #webSocketFactory: (url: string) => RuntimeWebSocket;
  readonly #a2aServer: A2aServer | undefined;

  readonly #sessions = new Map<string, ActiveRelayPeerSession>();
  readonly #revokedPeers = new Set<string>();
  readonly #revokedLeases = new Set<string>();
  readonly #revokedOverlayNodes = new Set<string>();
  readonly #refreshedBrokerKeys: TrustedBrokerKey[] = [];
  #syncingBrokerRevocation = false;

  #brokerOrigin: string | null = null;
  #relayEndpoint: string | null = null;
  #hostAttestation: GoogleOidcBrokerAttestation | null = null;
  #revocationFile: RevocationListFile = {
    schemaVersion: 1,
    updatedAt: new Date(0).toISOString(),
    entries: [],
  };
  #lastRevocationSyncSuccessMs = 0;

  #ws: RuntimeWebSocket | null = null;
  #connectingPromise: Promise<void> | null = null;
  #started = false;
  #stopped = true;
  #connected = false;
  #reconnectAttempt = 0;
  #reconnectTimer: NodeJS.Timeout | null = null;
  #pingTimer: NodeJS.Timeout | null = null;
  #pongTimer: NodeJS.Timeout | null = null;
  #revocationTimer: NodeJS.Timeout | null = null;
  #reregisterTimer: NodeJS.Timeout | null = null;
  #unsubPeerRevoked: (() => void) | null = null;

  constructor(opts: HostRelayConnectorOptions) {
    this.#daemon = opts.daemon;
    this.#paths = getHostDataPaths(opts.daemon.dataDir);
    this.#enabled = opts.enabled === true;
    this.#rawBrokerUrl = opts.brokerUrl;
    this.#explicitAttestation = opts.hostAttestation;
    this.#pingIntervalMs = Math.max(500, opts.pingIntervalMs ?? DEFAULT_CONNECTOR_PING_INTERVAL_MS);
    this.#pongTimeoutMs = Math.max(250, opts.pongTimeoutMs ?? DEFAULT_CONNECTOR_PONG_TIMEOUT_MS);
    this.#revocationPollIntervalMs = Math.max(
      1_000,
      opts.revocationPollIntervalMs ?? DEFAULT_REVOCATION_POLL_INTERVAL_MS,
    );
    this.#reregisterIntervalMs = Math.max(
      5_000,
      opts.reregisterIntervalMs ?? DEFAULT_HOST_REREGISTER_INTERVAL_MS,
    );
    this.#connectTimeoutMs = Math.max(
      1_000,
      opts.connectTimeoutMs ?? DEFAULT_CONNECTOR_CONNECT_TIMEOUT_MS,
    );
    this.#handshakeTimeoutMs = Math.max(
      500,
      opts.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS,
    );
    this.#allowDeferredConnect = opts.allowDeferredConnect === true;
    this.#fetchImpl = opts.fetchImpl;
    this.#webSocketFactory = opts.webSocketFactory ?? ((url: string) => new globalThis.WebSocket(url));
    this.#a2aServer = opts.a2aServer;
  }

  get isConnected(): boolean {
    return (
      this.#started &&
      !this.#stopped &&
      this.#connected &&
      this.#ws !== null &&
      this.#ws.readyState === globalThis.WebSocket.OPEN
    );
  }

  get relayEndpoint(): string | null {
    return this.#relayEndpoint;
  }

  get activeSessionCount(): number {
    return this.#sessions.size;
  }

  isRevocationCacheFresh(nowMs: number = Date.now()): boolean {
    if (this.#lastRevocationSyncSuccessMs <= 0) return false;
    const staleWindowMs = Math.max(this.#revocationPollIntervalMs * 2, 30 * 60 * 1000);
    return nowMs - this.#lastRevocationSyncSuccessMs <= staleWindowMs;
  }

  #validatePrerequisites(): ValidatedRelayPrereqs {
    if (!this.#enabled) {
      throw new Error('RELAY_FAIL_CLOSED: relay.enabled is not true in daemon-config.json.');
    }

    let brokerOrigin: string;
    try {
      brokerOrigin = normalizeBrokerOrigin(this.#rawBrokerUrl);
    } catch {
      throw new Error(`RELAY_FAIL_CLOSED: invalid relay brokerUrl "${this.#rawBrokerUrl}".`);
    }

    const policy = this.#daemon.policyEngine.getPolicy();
    if (!policy.enrollment || policy.enrollment.enabled !== true) {
      throw new Error(
        'RELAY_FAIL_CLOSED: host-policy.json enrollment.enabled must be true before starting HostRelayConnector.',
      );
    }

    const attestation = this.#explicitAttestation ?? loadHostAttestation(this.#daemon.dataDir);
    if (!attestation) {
      throw new Error(
        `RELAY_FAIL_CLOSED: missing or invalid host attestation at "${getHostAttestationPath(this.#daemon.dataDir)}".`,
      );
    }

    const parsed = GoogleOidcBrokerAttestationSchema.safeParse(attestation);
    if (!parsed.success) {
      throw new Error(`RELAY_FAIL_CLOSED: invalid host attestation schema: ${parsed.error.message}`);
    }
    if (attestation.deviceHostId !== this.#daemon.identity.hostId) {
      throw new Error(
        `RELAY_FAIL_CLOSED: host attestation deviceHostId "${attestation.deviceHostId}" does not match daemon hostId "${this.#daemon.identity.hostId}".`,
      );
    }
    if (!spkiKeysEqual(attestation.devicePublicKeyPem, this.#daemon.identity.publicKeyPem)) {
      throw new Error(
        'RELAY_FAIL_CLOSED: host attestation devicePublicKeyPem does not match daemon publicKeyPem.',
      );
    }
    if (normalizeBrokerOrigin(attestation.brokerUrl) !== brokerOrigin) {
      throw new Error(
        `RELAY_FAIL_CLOSED: host attestation brokerUrl "${attestation.brokerUrl}" does not match configured brokerUrl "${brokerOrigin}".`,
      );
    }
    const expMs = Date.parse(attestation.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      throw new Error('RELAY_FAIL_CLOSED: host attestation has expired.');
    }

    if (policy.enrollment.trustedBrokers.length === 0) {
      throw new Error(
        'RELAY_FAIL_CLOSED: host-policy.json enrollment.trustedBrokers must pin at least one broker key.',
      );
    }
    const attVerify = verifyGoogleOidcBrokerAttestation(
      attestation,
      policy.enrollment.trustedBrokers,
    );
    if (!attVerify.valid) {
      throw new Error(
        `RELAY_FAIL_CLOSED: host attestation failed pinned broker verification: ${attVerify.reason}`,
      );
    }

    return { brokerOrigin, attestation };
  }

  #loadLocalRevocations(): void {
    const revPath = getHostRevocationsPath(this.#daemon.dataDir);
    this.#revokedPeers.clear();
    this.#revokedLeases.clear();
    this.#revokedOverlayNodes.clear();

    if (existsSync(revPath)) {
      try {
        const parsed = RevocationListFileSchema.parse(JSON.parse(readFileSync(revPath, 'utf8')));
        this.#revocationFile = parsed as RevocationListFile;
      } catch {
        this.#revocationFile = {
          schemaVersion: 1,
          updatedAt: new Date(0).toISOString(),
          entries: [],
        };
      }
    }

    for (const entry of this.#revocationFile.entries) {
      if (entry.peerHostId) this.#revokedPeers.add(entry.peerHostId);
      if (entry.leaseId) this.#revokedLeases.add(entry.leaseId);
      if (entry.overlayNodeStableId) this.#revokedOverlayNodes.add(entry.overlayNodeStableId);
    }
  }

  #persistRevocations(): void {
    const revPath = getHostRevocationsPath(this.#daemon.dataDir);
    const validated = RevocationListFileSchema.parse(this.#revocationFile);
    writeFileAtomic(revPath, `${JSON.stringify(validated, null, 2)}\n`, { ownerOnly: true });
  }

  #installRevocationChecker(): void {
    const checker: RevocationChecker = {
      isPeerRevoked: (peerHostId: string) => this.#revokedPeers.has(peerHostId),
      isLeaseRevoked: (leaseId: string) => this.#revokedLeases.has(leaseId),
      isOverlayNodeRevoked: (nodeId: string) => this.#revokedOverlayNodes.has(nodeId),
    };
    this.#daemon.policyEngine.setRevocationChecker(checker);
  }

  async syncRevocationsOnce(): Promise<number> {
    if (!this.#brokerOrigin || !this.#hostAttestation) return 0;

    const res = await fetchRevocations({
      brokerUrl: this.#brokerOrigin,
      identity: this.#daemon.identity,
      attestation: this.#hostAttestation,
      ...(this.#revocationFile.lastSyncedAt ? { since: this.#revocationFile.lastSyncedAt } : {}),
      fetchImpl: this.#fetchImpl,
      timeoutMs: this.#connectTimeoutMs,
    });

    const existingEntries = [...this.#revocationFile.entries];
    const existingKeys = new Set(
      existingEntries.map((e) => `${e.source}:${e.peerHostId ?? ''}:${e.leaseId ?? ''}`),
    );

    let added = 0;
    const newlyRevokedPeers: Array<{ readonly peerHostId: string; readonly reason: string }> = [];

    for (const rec of res.revocations) {
      const key = `broker:${rec.deviceHostId}:`;
      this.#revokedPeers.add(rec.deviceHostId);
      if (!existingKeys.has(key)) {
        const entry: RevocationEntry = {
          peerHostId: rec.deviceHostId,
          revokedAt: rec.revokedAt,
          reason: rec.reason,
          source: 'broker',
        };
        existingEntries.push(entry);
        existingKeys.add(key);
        added += 1;
        newlyRevokedPeers.push({ peerHostId: rec.deviceHostId, reason: rec.reason });
      }
    }

    this.#revocationFile = {
      schemaVersion: 1,
      updatedAt: res.serverTime,
      lastSyncedAt: res.serverTime,
      brokerUrl: this.#brokerOrigin,
      entries: existingEntries,
    };
    this.#persistRevocations();
    this.#lastRevocationSyncSuccessMs = Date.now();

    for (const item of newlyRevokedPeers) {
      this.disconnectPeerSessions(item.peerHostId, item.reason);
      if (this.#daemon.policyEngine.findTrustedPeer(item.peerHostId)) {
        this.#syncingBrokerRevocation = true;
        try {
          this.#daemon.revokePeer(item.peerHostId, item.reason);
        } finally {
          this.#syncingBrokerRevocation = false;
        }
      }
    }

    return added;
  }

  async registerHostDescriptorOnce(): Promise<void> {
    if (!this.#brokerOrigin || !this.#hostAttestation) return;
    const policy = this.#daemon.policyEngine.getPolicy();
    if (!policy.enrollment?.enabled) return;

    const card = this.#daemon.getHostCard();
    const a2aServer = this.#a2aServer ?? this.#daemon.getA2aServer();
    const supportedInterfaces: A2aSupportedInterface[] = [];
    if (a2aServer) {
      const seenUrls = new Set<string>();
      const candidateOrigins = card.transports
        .filter((t) => t.kind === 'overlay-https' || t.kind === 'https-mtls')
        .map((t) => {
          try {
            return new URL(t.endpoint).origin;
          } catch {
            return undefined;
          }
        })
        .filter((o): o is string => typeof o === 'string' && o.startsWith('https://'));
      const primaryOrigin = candidateOrigins[0];
      if (primaryOrigin) {
        const minimal = a2aServer.buildMinimalAgentCard(primaryOrigin);
        for (const iface of minimal.supportedInterfaces) {
          if (supportedInterfaces.length >= 8) break;
          let urlValid = false;
          try {
            const u = new URL(iface.url);
            urlValid = u.protocol === 'https:' || u.protocol === 'grpcs:' || u.protocol === 'wss:';
          } catch {
            urlValid = false;
          }
          if (!urlValid) continue;
          const binding = iface.protocolBinding as A2aProtocolBinding;
          const key = `${binding}|${iface.url}`;
          if (seenUrls.has(key)) continue;
          seenUrls.add(key);
          const tenant = typeof iface.tenant === 'string' ? iface.tenant.trim() : '';
          supportedInterfaces.push({
            url: iface.url,
            protocolBinding: binding,
            protocolVersion: iface.protocolVersion,
            ...(tenant.length > 0 ? { tenant } : {}),
          });
        }
      }
    }
    const res = await registerHost({
      brokerUrl: this.#brokerOrigin,
      identity: this.#daemon.identity,
      attestation: this.#hostAttestation,
      displayName: this.#daemon.identity.displayName,
      ...(card.encryptionPublicKeyPem
        ? { encryptionPublicKeyPem: card.encryptionPublicKeyPem }
        : {}),
      allowedIdentities: policy.enrollment.allowedIdentities,
      transports: card.transports,
      ...(supportedInterfaces.length > 0 ? { supportedInterfaces } : {}),
      a2aVersion: A2A_PROTOCOL_VERSION,
      version: this.#daemon.daemonVersion,
      autoEnrollMaxMode: policy.enrollment.autoEnrollMaxMode,
      fetchImpl: this.#fetchImpl,
      timeoutMs: this.#connectTimeoutMs,
    });
    if (typeof res.relayEndpoint === 'string' && res.relayEndpoint.trim()) {
      const parsedEndpoint = validateRemoteSsrfUrl(res.relayEndpoint, {
        allowedProtocols: ['wss:', 'ws:'],
        allowLoopbackPlaintext: isLoopbackOrigin(this.#brokerOrigin),
        plaintextProtocols: ['ws:'],
        label: 'Registered split-origin relayEndpoint',
      });
      this.#relayEndpoint = parsedEndpoint.toString();
      this.#daemon.addTransportDescriptor({
        kind: 'relay-wss-e2ee',
        endpoint: this.#relayEndpoint,
        brokerUrl: this.#brokerOrigin,
      });
    }
  }

  async start(): Promise<void> {
    if (this.#started) return;

    let prereqs: ValidatedRelayPrereqs;
    try {
      prereqs = this.#validatePrerequisites();
    } catch (err) {
      this.#daemon.auditLog.append({
        event: 'relay.start_denied',
        decision: 'deny',
        details: {
          reason: err instanceof Error ? err.message : String(err),
        },
      });
      throw err;
    }

    this.#brokerOrigin = prereqs.brokerOrigin;
    this.#hostAttestation = prereqs.attestation;
    this.#relayEndpoint = null;
    this.#started = true;
    this.#stopped = false;

    this.#loadLocalRevocations();
    this.#installRevocationChecker();

    this.#unsubPeerRevoked?.();
    this.#unsubPeerRevoked = this.#daemon.onPeerRevoked((peerHostId, reason) => {
      const revReason = reason ?? 'revoked by host owner';
      this.#revokedPeers.add(peerHostId);
      const alreadyRecorded =
        this.#syncingBrokerRevocation ||
        this.#revocationFile.entries.some(
          (e) => (e.source === 'local' || e.source === 'broker') && e.peerHostId === peerHostId,
        );
      if (!alreadyRecorded) {
        const nowIso = new Date().toISOString();
        this.#revocationFile = {
          ...this.#revocationFile,
          updatedAt: nowIso,
          entries: [
            ...this.#revocationFile.entries,
            {
              peerHostId,
              revokedAt: nowIso,
              reason: revReason,
              source: 'local',
            },
          ],
        };
        try {
          this.#persistRevocations();
        } catch {
          // ignore local persistence error during revocation tear-down
        }
      }
      this.disconnectPeerSessions(peerHostId, revReason);
    });

    const bootConnect = async () => {
      try {
        await this.syncRevocationsOnce();
      } catch (err) {
        this.#daemon.auditLog.append({
          event: 'relay.revocation_sync_failed',
          details: { error: err instanceof Error ? err.message : String(err) },
        });
      }
      await this.registerHostDescriptorOnce();
      await this.#connectOutboundOnce();
    };

    try {
      await bootConnect();
    } catch (err) {
      if (!this.#allowDeferredConnect) {
        await this.stop();
        throw err;
      }
      this.#daemon.auditLog.append({
        event: 'relay.connect_deferred',
        details: { error: err instanceof Error ? err.message : String(err) },
      });
      this.#scheduleReconnect();
    }

    this.#revocationTimer = setInterval(() => {
      void this.syncRevocationsOnce().catch((err) => {
        this.#daemon.auditLog.append({
          event: 'relay.revocation_sync_failed',
          details: { error: err instanceof Error ? err.message : String(err) },
        });
      });
    }, this.#revocationPollIntervalMs);
    this.#revocationTimer.unref();

    this.#reregisterTimer = setInterval(() => {
      void this.registerHostDescriptorOnce().catch(() => {
        // will retry on next periodic registration tick
      });
    }, this.#reregisterIntervalMs);
    this.#reregisterTimer.unref();
  }

  async stop(): Promise<void> {
    this.#stopped = true;
    this.#started = false;
    this.#connected = false;

    this.#unsubPeerRevoked?.();
    this.#unsubPeerRevoked = null;

    if (this.#reconnectTimer) {
      clearTimeout(this.#reconnectTimer);
      this.#reconnectTimer = null;
    }
    if (this.#revocationTimer) {
      clearInterval(this.#revocationTimer);
      this.#revocationTimer = null;
    }
    if (this.#reregisterTimer) {
      clearInterval(this.#reregisterTimer);
      this.#reregisterTimer = null;
    }
    this.#stopKeepalive();
    this.#teardownAllSessions();

    const ws = this.#ws;
    this.#ws = null;
    this.#connectingPromise = null;
    if (ws) {
      try {
        if (
          ws.readyState === globalThis.WebSocket.OPEN ||
          ws.readyState === globalThis.WebSocket.CONNECTING
        ) {
          ws.close(1000, 'Host daemon stopping');
        }
      } catch {
        // ignore close failure
      }
    }
  }

  /**
   * Immediately terminates all active E2EE virtual tunnel sessions for `peerHostId`
   * without touching any running `agy acp` sessions.
   */
  disconnectPeerSessions(peerHostId: string, reason = 'Device revoked'): number {
    let dropped = 0;
    for (const [connIdHex, session] of [...this.#sessions.entries()]) {
      if (session.callerHostId !== peerHostId) continue;
      this.#sendControl(session.connId, {
        v: 1,
        type: 'device_revoked',
        code: 'PEER_REVOKED',
        deviceHostId: peerHostId,
        connIdHex,
        reason,
      });
      this.#dropSession(connIdHex);
      dropped += 1;
    }
    return dropped;
  }

  /**
   * Triggers an outbound relay reconnect attempt, coalescing any overlapping
   * in-flight connect/reconnect promises via `#connectingPromise`.
   */
  async reconnectNow(): Promise<void> {
    if (this.#stopped || !this.#started) return;
    await this.#connectOutboundOnce();
  }

  async #connectOutboundOnce(): Promise<void> {
    if (this.#stopped || !this.#brokerOrigin || !this.#hostAttestation) return;
    if (this.#connectingPromise) {
      return this.#connectingPromise;
    }
    const attempt = this.#performConnectOutboundOnce().finally(() => {
      if (this.#connectingPromise === attempt) {
        this.#connectingPromise = null;
      }
    });
    this.#connectingPromise = attempt;
    return attempt;
  }

  async #performConnectOutboundOnce(): Promise<void> {
    if (this.#stopped || !this.#brokerOrigin || !this.#hostAttestation) return;
    if (this.#connected && this.#ws && this.#ws.readyState === globalThis.WebSocket.OPEN) {
      return;
    }

    const ticketRes = await requestRelayTicket({
      brokerUrl: this.#brokerOrigin,
      identity: this.#daemon.identity,
      attestation: this.#hostAttestation,
      targetHostId: this.#daemon.identity.hostId,
      role: 'host',
      fetchImpl: this.#fetchImpl,
      timeoutMs: this.#connectTimeoutMs,
    });

    if (this.#stopped) return;
    const policy = this.#daemon.policyEngine.getPolicy();
    const trustedKeys: TrustedBrokerKey[] = [
      ...(policy.enrollment?.trustedBrokers ?? []),
      ...this.#refreshedBrokerKeys,
    ];
    const verifiedWs = await resolveVerifiedSplitOriginWsUrl({
      brokerUrl: this.#brokerOrigin,
      ticketResponse: ticketRes,
      kind: 'relay',
      trustedBrokers: trustedKeys,
      expectedTargetHostId: this.#daemon.identity.hostId,
      expectedRole: 'host',
      expectedPeerHostId: this.#daemon.identity.hostId,
      fetchImpl: this.#fetchImpl,
      timeoutMs: this.#connectTimeoutMs,
    });
    if (verifiedWs.refreshedTrustedBrokers) {
      for (const k of verifiedWs.refreshedTrustedBrokers) {
        if (!this.#refreshedBrokerKeys.some((e) => e.keyId === k.keyId)) {
          this.#refreshedBrokerKeys.push(k);
        }
      }
    }
    const derivedEndpoint = `${verifiedWs.wsUrl.origin}/v1/relay/ws?hostId=${this.#daemon.identity.hostId}`;
    if (this.#relayEndpoint !== derivedEndpoint) {
      this.#relayEndpoint = derivedEndpoint;
      this.#daemon.addTransportDescriptor({
        kind: 'relay-wss-e2ee',
        endpoint: derivedEndpoint,
        brokerUrl: this.#brokerOrigin,
      });
    }

    const ws = this.#webSocketFactory(verifiedWs.wsUrl.toString());
    ws.binaryType = 'arraybuffer';
    this.#ws = ws;

    await new Promise<void>((resolveOpen, rejectOpen) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          ws.close(1000, 'Connect timeout');
        } catch {
          // ignore
        }
        rejectOpen(
          new Error(`Host relay outbound WSS timed out after ${this.#connectTimeoutMs}ms.`),
        );
      }, this.#connectTimeoutMs);
      timer.unref();

      const onOpen = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        ws.removeEventListener('open', onOpen);
        ws.removeEventListener('close', onEarlyClose);
        ws.removeEventListener('error', onEarlyError);

        if (this.#stopped || this.#ws !== ws) {
          try {
            ws.close(1000, 'Connector stopped');
          } catch {
            // ignore
          }
          resolveOpen();
          return;
        }

        this.#connected = true;
        this.#reconnectAttempt = 0;
        this.#attachActiveSocketHandlers(ws);
        this.#startKeepalive(ws);
        this.#daemon.auditLog.append({
          event: 'relay.connected',
          details: { brokerUrl: this.#brokerOrigin, endpoint: this.#relayEndpoint },
        });
        resolveOpen();
      };

      const onEarlyClose = (ev: { readonly code?: number; readonly reason?: string }) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (this.#ws === ws) this.#ws = null;
        rejectOpen(
          new Error(`Host relay WebSocket closed before open (${ev.code ?? 1006}): ${ev.reason ?? ''}`),
        );
      };

      const onEarlyError = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (this.#ws === ws) this.#ws = null;
        rejectOpen(new Error('Host relay WebSocket failed to connect.'));
      };

      ws.addEventListener('open', onOpen);
      ws.addEventListener('close', onEarlyClose);
      ws.addEventListener('error', onEarlyError);
    });
  }

  #attachActiveSocketHandlers(ws: RuntimeWebSocket): void {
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
      void this.#handleRelayBinaryFrame(rawBytes);
    });

    ws.addEventListener('close', (ev) => {
      if (this.#ws !== ws) return;
      this.#ws = null;
      this.#connected = false;
      this.#stopKeepalive();
      this.#teardownAllSessions();

      const code = ev.code ?? 1006;
      const reason = ev.reason ?? '';

      if (code === WS_CLOSE_REVOKED) {
        this.#daemon.auditLog.append({
          event: 'relay.host_revoked',
          decision: 'deny',
          details: { code, reason },
        });
        this.#stopped = true;
        return;
      }

      if (code === WS_CLOSE_REPLACED) {
        this.#reconnectAttempt = Math.max(this.#reconnectAttempt, 3);
      }

      this.#daemon.auditLog.append({
        event: 'relay.disconnected',
        details: {
          code,
          reason,
          reconnectAttempt: this.#reconnectAttempt,
        },
      });

      if (!this.#stopped) {
        this.#scheduleReconnect();
      }
    });

    ws.addEventListener('error', () => {
      if (this.#ws !== ws) return;
      try {
        ws.close(1011, 'Socket error');
      } catch {
        // ignore
      }
    });
  }

  #scheduleReconnect(): void {
    if (this.#stopped || this.#reconnectTimer) return;
    const delayMs = computeReconnectDelayMs(this.#reconnectAttempt);
    this.#reconnectAttempt += 1;
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = null;
      if (this.#stopped) return;
      void (async () => {
        try {
          await this.registerHostDescriptorOnce();
          await this.#connectOutboundOnce();
          if (!this.isRevocationCacheFresh()) {
            await this.syncRevocationsOnce().catch(() => {
              // Keep stale cache until next poll if broker revocation sync transiently fails
            });
          }
        } catch {
          if (!this.#stopped) {
            this.#scheduleReconnect();
          }
        }
      })();
    }, delayMs);
    this.#reconnectTimer.unref();
  }

  #startKeepalive(ws: RuntimeWebSocket): void {
    this.#stopKeepalive();
    this.#pingTimer = setInterval(() => {
      if (this.#ws !== ws || ws.readyState !== globalThis.WebSocket.OPEN) {
        this.#stopKeepalive();
        return;
      }
      try {
        // Text "ping" -> edge auto-response "pong" (0 DO wake-ups, 0 GB-s!)
        ws.send('ping');
      } catch {
        try {
          ws.close(1011, 'Ping failed');
        } catch {
          // ignore
        }
        return;
      }
      this.#clearPongTimer();
      this.#pongTimer = setTimeout(() => {
        if (this.#ws !== ws) return;
        try {
          ws.close(1011, 'Pong timeout');
        } catch {
          // ignore
        }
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

  #dropSession(connIdHex: string): void {
    const session = this.#sessions.get(connIdHex);
    if (!session) return;
    this.#sessions.delete(connIdHex);
    session.abortController.abort();
    for (const streamAc of session.activeStreams.values()) {
      streamAc.abort();
    }
    session.activeStreams.clear();
    session.activeEventStreamId = null;
    if (session.handshakeTimer) {
      clearTimeout(session.handshakeTimer);
      session.handshakeTimer = null;
    }
    session.cipher.destroy();
  }

  #pruneExpiredPendingHandshakes(nowMs: number = Date.now()): number {
    let pendingCount = 0;
    for (const [connIdHex, session] of this.#sessions) {
      if (session.handshakeComplete) continue;
      if (nowMs - session.createdAtMs >= this.#handshakeTimeoutMs) {
        this.#dropSession(connIdHex);
      } else {
        pendingCount += 1;
      }
    }
    return pendingCount;
  }

  #teardownAllSessions(): void {
    for (const connIdHex of [...this.#sessions.keys()]) {
      this.#dropSession(connIdHex);
    }
  }

  #sendRaw(bytes: Uint8Array): boolean {
    if (!this.#ws || this.#ws.readyState !== globalThis.WebSocket.OPEN) return false;
    try {
      this.#ws.send(bytes);
      return true;
    } catch {
      return false;
    }
  }

  #sendControl(
    connId: Uint8Array,
    msg: Parameters<typeof encodeControlFrame>[1],
  ): boolean {
    try {
      return this.#sendRaw(encodeControlFrame(connId, msg));
    } catch {
      return false;
    }
  }

  #sendEncrypted(session: ActiveRelayPeerSession, msg: TunnelInnerMessage): boolean {
    if (session.cipher.isDestroyed || !this.#sessions.has(session.connIdHex)) return false;
    try {
      const frame = session.cipher.encryptJson(msg);
      return this.#sendRaw(frame);
    } catch {
      this.#dropSession(session.connIdHex);
      return false;
    }
  }

  async #handleRelayBinaryFrame(rawBytes: Uint8Array): Promise<void> {
    let frame;
    try {
      frame = decodeRelayFrame(rawBytes);
    } catch {
      return;
    }

    const connIdHex = connIdToHex(frame.connId);

    if (frame.kind === RelayFrameKind.Control) {
      try {
        const ctrl = decodeControlFrame(frame);
        if (ctrl.type === 'peer_closed') {
          // Tear down strictly the relay-stamped outer header connId (never trust JSON ctrl.connIdHex),
          // without touching running agy acp sessions.
          if (connIdHex !== ZERO_CONN_ID_HEX) {
            this.#dropSession(connIdHex);
          }
        } else if (ctrl.type === 'device_revoked') {
          // Only the Relay Gateway emits ZERO_CONN_ID control frames; caller frames are always stamped
          // with a non-zero connId by the Relay Gateway. Ignore caller-forged device_revoked frames.
          if (connIdHex !== ZERO_CONN_ID_HEX) {
            this.#daemon.auditLog.append({
              event: 'relay.forged_control_ignored',
              decision: 'deny',
              details: {
                connIdHex,
                type: ctrl.type,
                claimedDeviceHostId: ctrl.deviceHostId,
              },
            });
            return;
          }
          if (ctrl.deviceHostId === this.#daemon.identity.hostId) {
            await this.stop();
          } else if (ctrl.deviceHostId) {
            this.disconnectPeerSessions(ctrl.deviceHostId, ctrl.reason ?? 'Device revoked');
          }
        }
      } catch {
        // ignore malformed control frame
      }
      return;
    }

    if (frame.kind === RelayFrameKind.Handshake) {
      this.#handleClientHello(frame.connId, connIdHex, frame);
      return;
    }

    if (frame.kind === RelayFrameKind.EncryptedData) {
      await this.#handleEncryptedFrame(connIdHex, frame);
    }
  }

  #handleClientHello(
    connId: Uint8Array,
    connIdHex: string,
    frame: ReturnType<typeof decodeRelayFrame>,
  ): void {
    if (connIdHex === ZERO_CONN_ID_HEX) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'INVALID_CONN_ID',
        message: 'Zero connId is not permitted for caller sessions.',
      });
      return;
    }

    if (this.#sessions.has(connIdHex)) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'DUPLICATE_HANDSHAKE',
        message: 'Session already exists for connId.',
      });
      return;
    }

    if (this.#sessions.size >= MAX_RELAY_SESSIONS) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'MAX_SESSIONS_REACHED',
        message: 'Too many active relay sessions; retry shortly.',
      });
      return;
    }

    if (this.#pruneExpiredPendingHandshakes() >= MAX_PENDING_HANDSHAKES) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'HANDSHAKE_BUSY',
        message: 'Too many pending relay handshakes; retry shortly.',
      });
      return;
    }

    let clientHello: E2eeClientHello;
    try {
      clientHello = decodeHandshakeFrame<E2eeClientHello>(frame);
    } catch (err) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'INVALID_CLIENT_HELLO',
        message: err instanceof Error ? err.message : 'Malformed ClientHello',
      });
      return;
    }

    if (
      !clientHello ||
      clientHello.v !== 1 ||
      clientHello.type !== 'client_hello' ||
      typeof clientHello.callerHostId !== 'string' ||
      typeof clientHello.callerPublicKeyPem !== 'string'
    ) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'INVALID_CLIENT_HELLO',
        message: 'Malformed ClientHello fields.',
      });
      return;
    }

    let derivedCallerId: string;
    try {
      derivedCallerId = deriveHostId(clientHello.callerPublicKeyPem);
    } catch {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'INVALID_PUBLIC_KEY',
        message: 'Invalid callerPublicKeyPem.',
      });
      return;
    }
    if (derivedCallerId !== clientHello.callerHostId) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'IDENTITY_MISMATCH',
        message: 'ClientHello callerHostId does not match callerPublicKeyPem.',
      });
      return;
    }

    // Check revocation first (local policy + revocations.json)
    if (this.#daemon.policyEngine.isPeerRevoked(clientHello.callerHostId)) {
      this.#daemon.auditLog.append({
        event: 'relay.handshake_rejected',
        decision: 'deny',
        actor: clientHello.callerHostId,
        details: { connIdHex, reason: 'peer_revoked' },
      });
      this.#sendControl(connId, {
        v: 1,
        type: 'device_revoked',
        code: 'PEER_REVOKED',
        deviceHostId: clientHello.callerHostId,
        reason: 'Peer has been revoked on this host.',
      });
      return;
    }

    const existingPeer = this.#daemon.policyEngine.findTrustedPeer(clientHello.callerHostId);
    let pinnedCallerPublicKeyPem: string;
    let pendingAttestation: GoogleOidcBrokerAttestation | null = null;
    let pendingPeerLabel: string | undefined;

    if (existingPeer) {
      if (existingPeer.revoked) {
        this.#sendControl(connId, {
          v: 1,
          type: 'device_revoked',
          code: 'PEER_REVOKED',
          deviceHostId: clientHello.callerHostId,
          reason: existingPeer.revokedReason ?? 'Peer revoked',
        });
        return;
      }
      if (!spkiKeysEqual(existingPeer.publicKeyPem, clientHello.callerPublicKeyPem)) {
        this.#sendControl(connId, {
          v: 1,
          type: 'handshake_error',
          code: 'KEY_MISMATCH',
          message: 'Caller public key does not match pinned trustedPeer key.',
        });
        return;
      }
      // Pin the local trustedPeer SPKI rather than trusting caller-supplied PEM bytes.
      pinnedCallerPublicKeyPem = existingPeer.publicKeyPem;
      // Preserve verified attestation candidate for legacy peers missing ownership metadata so
      // post-ClientFinish crypto auto-backfill can populate `sameOwner` + `identitySub` safely
      // (only while broker revocation state is fresh; stale cache skips backfill without breaking handshake).
      if (
        existingPeer.sameOwner === undefined &&
        !existingPeer.identitySub &&
        clientHello.attestation &&
        clientHello.attestation.deviceHostId === clientHello.callerHostId &&
        spkiKeysEqual(clientHello.attestation.devicePublicKeyPem, existingPeer.publicKeyPem)
      ) {
        if (this.isRevocationCacheFresh()) {
          pendingAttestation = clientHello.attestation;
        } else {
          this.#daemon.auditLog.append({
            event: 'relay.ownership_backfill_skipped',
            decision: 'deny',
            actor: clientHello.callerHostId,
            details: { connIdHex, reason: 'revocation_cache_stale' },
          });
        }
      }
    } else {
      // Unseen caller: fail-closed unless valid broker attestation + fresh revocation state.
      // Do NOT persist to host-policy.json until ClientFinish proves private-key possession!
      if (!clientHello.attestation) {
        this.#daemon.auditLog.append({
          event: 'relay.handshake_rejected',
          decision: 'deny',
          actor: clientHello.callerHostId,
          details: { connIdHex, reason: 'untrusted_peer_no_attestation' },
        });
        this.#sendControl(connId, {
          v: 1,
          type: 'handshake_error',
          code: 'UNTRUSTED_PEER',
          message: `UNTRUSTED_PEER: caller "${clientHello.callerHostId}" requires a valid broker attestation.`,
        });
        return;
      }

      if (!this.isRevocationCacheFresh()) {
        this.#daemon.auditLog.append({
          event: 'relay.handshake_rejected',
          decision: 'deny',
          actor: clientHello.callerHostId,
          details: { connIdHex, reason: 'revocation_cache_stale' },
        });
        this.#sendControl(connId, {
          v: 1,
          type: 'handshake_error',
          code: 'REVOCATION_STATE_STALE',
          message: 'Auto-enrollment unavailable while broker revocation state is stale.',
        });
        return;
      }

      if (
        clientHello.attestation.deviceHostId !== clientHello.callerHostId ||
        !spkiKeysEqual(clientHello.attestation.devicePublicKeyPem, clientHello.callerPublicKeyPem)
      ) {
        this.#daemon.auditLog.append({
          event: 'relay.handshake_rejected',
          decision: 'deny',
          actor: clientHello.callerHostId,
          details: { connIdHex, reason: 'attestation_identity_mismatch' },
        });
        this.#sendControl(connId, {
          v: 1,
          type: 'handshake_error',
          code: 'IDENTITY_MISMATCH',
          message: 'ClientHello attestation does not match callerHostId / callerPublicKeyPem.',
        });
        return;
      }

      pinnedCallerPublicKeyPem = clientHello.attestation.devicePublicKeyPem;
      pendingAttestation = clientHello.attestation;
      pendingPeerLabel = clientHello.peerLabel;
    }

    let hs;
    try {
      hs = acceptClientHelloAndCreateServerHello({
        connId,
        clientHello,
        hostId: this.#daemon.identity.hostId,
        hostPublicKeyPem: this.#daemon.identity.publicKeyPem,
        hostPrivateKeyPem: this.#daemon.identity.privateKeyPem,
      });
    } catch (err) {
      this.#sendControl(connId, {
        v: 1,
        type: 'handshake_error',
        code: 'HANDSHAKE_CRYPTO_ERROR',
        message: err instanceof Error ? err.message : String(err),
      });
      return;
    }

    const session: ActiveRelayPeerSession = {
      connId: new Uint8Array(connId),
      connIdHex,
      callerHostId: hs.callerHostId,
      callerPublicKeyPem: pinnedCallerPublicKeyPem,
      cipher: hs.cipherState,
      transcriptHash: hs.transcriptHash,
      createdAtMs: Date.now(),
      abortController: new AbortController(),
      pendingAttestation,
      pendingPeerLabel,
      handshakeTimer: null,
      handshakeComplete: false,
      activeStreams: new Map<string, AbortController>(),
      activeEventStreamId: null,
      eventStreamEpoch: 0,
    };
    session.handshakeTimer = setTimeout(() => {
      const current = this.#sessions.get(connIdHex);
      if (current && !current.handshakeComplete) {
        this.#dropSession(connIdHex);
      }
    }, this.#handshakeTimeoutMs);
    session.handshakeTimer.unref();

    this.#sessions.set(connIdHex, session);

    // Send ONLY 0x01 ServerHello here. Defer enrollment mutation and Encrypted(HostCard)
    // until ClientFinish proves possession of callerPublicKeyPem!
    const sentHello = this.#sendRaw(encodeHandshakeFrame(session.connId, hs.serverHello));
    if (!sentHello) {
      this.#dropSession(connIdHex);
    }
  }

  async #handleEncryptedFrame(
    connIdHex: string,
    frame: ReturnType<typeof decodeRelayFrame>,
  ): Promise<void> {
    const session = this.#sessions.get(connIdHex);
    if (!session) return;

    if (this.#daemon.policyEngine.isPeerRevoked(session.callerHostId)) {
      this.disconnectPeerSessions(session.callerHostId, 'Peer revoked');
      return;
    }
    if (
      (session.handshakeComplete || !session.pendingAttestation) &&
      !this.#daemon.policyEngine.findTrustedPeer(session.callerHostId)
    ) {
      this.disconnectPeerSessions(session.callerHostId, 'Peer untrusted');
      return;
    }

    let msg: TunnelInnerMessage;
    try {
      msg = validateTunnelInnerMessage(session.cipher.decryptJson(frame));
    } catch (err) {
      this.#daemon.auditLog.append({
        event: 'relay.decrypt_failed',
        decision: 'deny',
        actor: session.callerHostId,
        details: {
          connIdHex,
          error: err instanceof Error ? err.message : String(err),
        },
      });
      this.#dropSession(connIdHex);
      return;
    }

    if (!session.handshakeComplete) {
      if (msg.t !== 'client_finish') {
        this.#daemon.auditLog.append({
          event: 'relay.handshake_rejected',
          decision: 'deny',
          actor: session.callerHostId,
          details: { connIdHex, reason: 'expected_client_finish', got: msg.t },
        });
        this.#sendControl(session.connId, {
          v: 1,
          type: 'handshake_error',
          code: 'EXPECTED_CLIENT_FINISH',
          message: 'ClientFinish required before sending RPC or event messages.',
        });
        this.#dropSession(connIdHex);
        return;
      }

      const ok = verifyClientFinish({
        transcriptHash: session.transcriptHash,
        callerPublicKeyPem: session.callerPublicKeyPem,
        clientFinish: msg.finish,
      });
      if (!ok) {
        this.#daemon.auditLog.append({
          event: 'relay.handshake_rejected',
          decision: 'deny',
          actor: session.callerHostId,
          details: { connIdHex, reason: 'invalid_client_finish_signature' },
        });
        this.#sendControl(session.connId, {
          v: 1,
          type: 'handshake_error',
          code: 'INVALID_CLIENT_FINISH',
          message: 'ClientFinish Ed25519 transcript signature verification failed.',
        });
        this.#dropSession(connIdHex);
        return;
      }

      // Caller has cryptographically proven possession of callerPublicKeyPem over the
      // connId-bound transcript. Now enforce trust / execute deferred auto-enrollment.
      if (this.#daemon.policyEngine.isPeerRevoked(session.callerHostId)) {
        this.disconnectPeerSessions(session.callerHostId, 'Peer revoked');
        return;
      }

      const currentPeer = this.#daemon.policyEngine.findTrustedPeer(session.callerHostId);
      if (currentPeer) {
        if (currentPeer.revoked) {
          this.#sendControl(session.connId, {
            v: 1,
            type: 'device_revoked',
            code: 'PEER_REVOKED',
            deviceHostId: session.callerHostId,
            reason: currentPeer.revokedReason ?? 'Peer revoked',
          });
          this.#dropSession(connIdHex);
          return;
        }
        if (!spkiKeysEqual(currentPeer.publicKeyPem, session.callerPublicKeyPem)) {
          this.#sendControl(session.connId, {
            v: 1,
            type: 'handshake_error',
            code: 'KEY_MISMATCH',
            message: 'Caller public key does not match pinned trustedPeer key.',
          });
          this.#dropSession(connIdHex);
          return;
        }
        if (
          session.pendingAttestation &&
          currentPeer.sameOwner === undefined &&
          !currentPeer.identitySub
        ) {
          if (this.isRevocationCacheFresh()) {
            try {
              this.#daemon.tryBackfillTrustedPeerOwnership(session.pendingAttestation, {
                serverVerifiedOverlayWhois: false,
              });
            } catch {
              // Fail closed: keep existing legacy peer unchanged if backfill verification fails.
            }
          } else {
            this.#daemon.auditLog.append({
              event: 'relay.ownership_backfill_skipped',
              decision: 'deny',
              actor: session.callerHostId,
              details: { connIdHex, reason: 'revocation_cache_stale' },
            });
          }
          session.pendingAttestation = null;
        }
      } else if (session.pendingAttestation) {
        if (!this.isRevocationCacheFresh()) {
          this.#daemon.auditLog.append({
            event: 'relay.handshake_rejected',
            decision: 'deny',
            actor: session.callerHostId,
            details: { connIdHex, reason: 'revocation_cache_stale' },
          });
          this.#sendControl(session.connId, {
            v: 1,
            type: 'handshake_error',
            code: 'REVOCATION_STATE_STALE',
            message: 'Auto-enrollment unavailable while broker revocation state is stale.',
          });
          this.#dropSession(connIdHex);
          return;
        }
        try {
          // Hard-clamped at <= sandbox_auto (NEVER turbo!) & NEVER trusts overlay-whois over relay!
          this.#daemon.policyEngine.enrollPeerFromAttestation(
            this.#paths.policyPath,
            session.pendingAttestation,
            session.pendingPeerLabel,
            { serverVerifiedOverlayWhois: false },
          );
        } catch (err) {
          this.#daemon.auditLog.append({
            event: 'relay.handshake_rejected',
            decision: 'deny',
            actor: session.callerHostId,
            details: {
              connIdHex,
              reason: 'auto_enroll_rejected',
              error: err instanceof Error ? err.message : String(err),
            },
          });
          this.#sendControl(session.connId, {
            v: 1,
            type: 'handshake_error',
            code: 'AUTO_ENROLL_REJECTED',
            message: err instanceof Error ? err.message : String(err),
          });
          this.#dropSession(connIdHex);
          return;
        }
      } else {
        this.#sendControl(session.connId, {
          v: 1,
          type: 'handshake_error',
          code: 'UNTRUSTED_PEER',
          message: `UNTRUSTED_PEER: caller "${session.callerHostId}" is no longer trusted.`,
        });
        this.#dropSession(connIdHex);
        return;
      }

      session.pendingAttestation = null;
      session.pendingPeerLabel = undefined;
      if (session.handshakeTimer) {
        clearTimeout(session.handshakeTimer);
        session.handshakeTimer = null;
      }
      session.handshakeComplete = true;

      // Only send Encrypted(HostCard, s2c counter=0) AFTER ClientFinish authentication & trust check pass!
      this.#sendEncrypted(session, {
        t: 'host_card',
        card: this.#daemon.getHostCard(),
      });
      return;
    }

    if (msg.t === 'rpc_stream_cancel') {
      const existingAc = session.activeStreams.get(msg.id);
      if (existingAc) {
        session.activeStreams.delete(msg.id);
        if (session.activeEventStreamId === msg.id) {
          session.activeEventStreamId = null;
        }
        existingAc.abort();
      }
      return;
    }

    if (msg.t === 'rpc_req') {
      await this.#handleRpcRequest(session, msg);
    }
  }

  async #handleRpcRequest(
    session: ActiveRelayPeerSession,
    msg: Extract<TunnelInnerMessage, { readonly t: 'rpc_req' }>,
  ): Promise<void> {
    if (
      this.#daemon.policyEngine.isPeerRevoked(session.callerHostId) ||
      !this.#daemon.policyEngine.findTrustedPeer(session.callerHostId)
    ) {
      this.disconnectPeerSessions(session.callerHostId, 'Peer revoked or untrusted');
      return;
    }

    const rpcParams: Record<string, unknown> =
      msg.params && typeof msg.params === 'object' && !Array.isArray(msg.params)
        ? { ...msg.params }
        : {};

    // Bind lease strictly to the authenticated E2EE session peer (anti cross-caller lease confusion!)
    const paramLease = rpcParams['lease'];
    if (paramLease && typeof paramLease === 'object' && !Array.isArray(paramLease)) {
      const paramIssuer = (paramLease as Record<string, unknown>)['issuerHostId'];
      if (typeof paramIssuer === 'string' && paramIssuer !== session.callerHostId) {
        this.#daemon.auditLog.append({
          event: 'relay.lease_peer_mismatch',
          decision: 'deny',
          actor: session.callerHostId,
          details: {
            connIdHex: session.connIdHex,
            method: msg.method,
            leaseIssuer: paramIssuer,
          },
        });
        this.#sendEncrypted(session, {
          t: 'rpc_res',
          id: msg.id,
          error: {
            code: -32000,
            message: `Lease issuerHostId "${paramIssuer}" does not match authenticated relay peer "${session.callerHostId}".`,
          },
        });
        return;
      }
    }

    let resolvedLease: CapabilityLease | undefined = msg.lease;
    if (resolvedLease === undefined && msg.headers) {
      const rawLeaseHdr = Object.entries(msg.headers).find(
        ([k]) => k.toLowerCase() === 'x-ag-lease',
      )?.[1];
      if (typeof rawLeaseHdr === 'string' && rawLeaseHdr.trim().length > 0) {
        try {
          const parsedJson = JSON.parse(
            Buffer.from(rawLeaseHdr.trim(), 'base64url').toString('utf8'),
          ) as unknown;
          const parsedLease = CapabilityLeaseSchema.safeParse(parsedJson);
          if (parsedLease.success) {
            resolvedLease = parsedLease.data;
          }
        } catch {
          // Malformed X-AG-Lease header over relay — ignore here and let downstream handler reject
        }
      }
    }

    if (resolvedLease !== undefined) {
      if (resolvedLease.issuerHostId !== session.callerHostId) {
        this.#daemon.auditLog.append({
          event: 'relay.lease_peer_mismatch',
          decision: 'deny',
          actor: session.callerHostId,
          details: {
            connIdHex: session.connIdHex,
            method: msg.method,
            leaseIssuer: resolvedLease.issuerHostId,
          },
        });
        this.#sendEncrypted(session, {
          t: 'rpc_res',
          id: msg.id,
          error: {
            code: -32000,
            message: `Lease issuerHostId "${resolvedLease.issuerHostId}" does not match authenticated relay peer "${session.callerHostId}".`,
          },
        });
        return;
      }
    }

    const a2aServer = this.#a2aServer ?? this.#daemon.getA2aServer();
    if (isA2aCoreMethod(msg.method) || isAgA2aExtensionMethod(msg.method)) {
      if (!a2aServer) {
        this.#sendEncrypted(session, {
          t: 'rpc_res',
          id: msg.id,
          error: {
            code: -32601,
            message: 'A2A server is not attached on this host.',
          },
        });
        return;
      }
      const normalizedHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(msg.headers ?? {})) {
        normalizedHeaders[k.toLowerCase()] = v;
      }
      const rawVersion = normalizedHeaders['a2a-version'];
      const requestedVersion =
        typeof rawVersion === 'string' && rawVersion.trim().length > 0
          ? rawVersion.trim()
          : undefined;
      const requestedExtensions = normalizedHeaders['a2a-extensions'];
      const knownPeer = this.#daemon.policyEngine.findTrustedPeer(session.callerHostId);
      const isEventSubscribe = msg.method === 'ag.events/subscribe';
      const streamAbort = new AbortController();
      const onSessionAbort = () => streamAbort.abort();
      if (session.abortController.signal.aborted) {
        streamAbort.abort();
      } else {
        session.abortController.signal.addEventListener('abort', onSessionAbort, { once: true });
      }
      const eventEpoch = isEventSubscribe ? (session.eventStreamEpoch += 1) : 0;
      const abortExistingStreamById = (streamId: string) => {
        const priorAc = session.activeStreams.get(streamId);
        if (priorAc && priorAc !== streamAbort) {
          session.activeStreams.delete(streamId);
          if (session.activeEventStreamId === streamId) {
            session.activeEventStreamId = null;
          }
          priorAc.abort();
        }
      };
      if (isEventSubscribe && session.activeEventStreamId !== null) {
        abortExistingStreamById(session.activeEventStreamId);
      }
      const context = a2aServer.createCallContext({
        caller: {
          authKind: 'fleet_pop_mtls',
          actor: `peer:${session.callerHostId}`,
          peerHostId: session.callerHostId,
          ...(knownPeer ? { knownPeer } : {}),
          ...(resolvedLease !== undefined ? { lease: resolvedLease } : {}),
          serverVerifiedOverlayWhois: false,
        },
        ...(requestedVersion !== undefined ? { requestedVersion } : {}),
        ...(requestedExtensions !== undefined ? { requestedExtensions } : {}),
        headers: normalizedHeaders,
        abortSignal: streamAbort.signal,
      });

      const detachStreamAbort = () => {
        session.abortController.signal.removeEventListener('abort', onSessionAbort);
        if (session.activeStreams.get(msg.id) === streamAbort) {
          session.activeStreams.delete(msg.id);
        }
        if (isEventSubscribe && session.activeEventStreamId === msg.id) {
          session.activeEventStreamId = null;
        }
      };

      try {
        const outcome = await a2aServer.handleJsonRpc(
          { jsonrpc: '2.0', id: msg.id, method: msg.method, params: rpcParams },
          context,
        );
        if (
          typeof outcome === 'object' &&
          outcome !== null &&
          typeof (outcome as AsyncGenerator<unknown>)[Symbol.asyncIterator] === 'function'
        ) {
          const gen = outcome as AsyncGenerator<unknown>;
          if (
            streamAbort.signal.aborted ||
            !this.#sessions.has(session.connIdHex) ||
            (isEventSubscribe && session.eventStreamEpoch !== eventEpoch)
          ) {
            streamAbort.abort();
            detachStreamAbort();
            await gen.return?.(undefined).catch(() => {});
            return;
          }
          // Re-check for duplicate stream ID or interleaved prior ag.events/subscribe after await.
          abortExistingStreamById(msg.id);
          if (isEventSubscribe && session.activeEventStreamId !== null && session.activeEventStreamId !== msg.id) {
            abortExistingStreamById(session.activeEventStreamId);
          }
          session.activeStreams.set(msg.id, streamAbort);
          if (isEventSubscribe) {
            session.activeEventStreamId = msg.id;
          }
          // Pump stream asynchronously so concurrent RPCs (e.g. CancelTask) are not blocked.
          void (async () => {
            let seq = 0;
            try {
              for await (const chunk of gen) {
                if (!this.#sessions.has(session.connIdHex) || streamAbort.signal.aborted) {
                  return;
                }
                seq += 1;
                const sent = this.#sendEncrypted(session, {
                  t: 'rpc_stream_chunk',
                  id: msg.id,
                  seq,
                  payload: chunk,
                });
                if (!sent) return;
              }
              if (this.#sessions.has(session.connIdHex) && !streamAbort.signal.aborted) {
                this.#sendEncrypted(session, {
                  t: 'rpc_stream_end',
                  id: msg.id,
                });
              }
            } catch (err) {
              if (this.#sessions.has(session.connIdHex) && !streamAbort.signal.aborted) {
                this.#sendEncrypted(session, {
                  t: 'rpc_stream_end',
                  id: msg.id,
                  error: {
                    code: isHttpForbiddenAdminError(err) ? -32003 : -32000,
                    message: err instanceof Error ? err.message : String(err),
                  },
                });
              }
            } finally {
              detachStreamAbort();
              await gen.return?.(undefined).catch(() => {});
            }
          })();
          return;
        }
        detachStreamAbort();

        if (!this.#sessions.has(session.connIdHex)) return;
        const resp = outcome as { readonly result?: unknown; readonly error?: unknown };
        if (resp.error !== undefined) {
          const errObj =
            resp.error && typeof resp.error === 'object'
              ? (resp.error as Record<string, unknown>)
              : {};
          const code =
            typeof errObj['code'] === 'number' && Number.isInteger(errObj['code'])
              ? errObj['code']
              : -32000;
          const message =
            typeof errObj['message'] === 'string' ? errObj['message'] : 'A2A RPC error.';
          this.#sendEncrypted(session, {
            t: 'rpc_res',
            id: msg.id,
            error: { code, message },
          });
        } else {
          this.#sendEncrypted(session, {
            t: 'rpc_res',
            id: msg.id,
            result: resp.result,
          });
        }
      } catch (err) {
        detachStreamAbort();
        if (!this.#sessions.has(session.connIdHex)) return;
        this.#sendEncrypted(session, {
          t: 'rpc_res',
          id: msg.id,
          error: {
            code: isHttpForbiddenAdminError(err) ? -32003 : -32000,
            message: err instanceof Error ? err.message : String(err),
          },
        });
      }
      return;
    }

    this.#sendEncrypted(session, {
      t: 'rpc_res',
      id: msg.id,
      error: {
        code: -32601,
        message: `Method not found: ${msg.method}`,
      },
    });
  }
}
