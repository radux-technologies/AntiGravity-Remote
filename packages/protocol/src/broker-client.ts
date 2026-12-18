import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { validateRemoteSsrfUrl } from './ahp.js';
import { deriveHostId, type Ed25519KeyPair } from './crypto.js';
import {
  attachDeviceSignatureToAttestation,
  verifyBrokerAttestationSignatureOnly,
  type GoogleOidcBrokerAttestation,
  type IdentityMatchRule,
  type TrustedBrokerKey,
} from './identity.js';
import { POP_HEADER_ATTESTATION, signHttpPopHeaders, type PopHttpMethod } from './pop.js';
import type { A2aSupportedInterface } from './schemas.js';
import type { SwarmRegistryEntry } from './swarm-board.js';
import type { HostTransportDescriptor } from './types.js';

export const DEFAULT_BROKER_TIMEOUT_MS = 15_000;
export const MAX_BROKER_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const RELAY_TICKET_PREFIX = 'agrt1.';
export const SWARM_TICKET_PREFIX = 'agst1.';
const TICKET_HOST_ID_RE = /^[a-f0-9]{16}$/;
const TICKET_SWARM_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const TICKET_BOARD_SCOPE_RE = /^[a-f0-9]{64}$/;

export type BrokerAuthFlowKind = 'desktop_pkce' | 'cli_device';
export type BrokerRelayRole = 'host' | 'caller';

export interface BrokerPublicJwk {
  readonly kty: 'OKP';
  readonly crv: 'Ed25519';
  readonly alg: 'EdDSA';
  readonly use: 'sig';
  readonly kid: string;
  readonly x: string;
  readonly publicKeyPem: string;
  readonly status: 'active' | 'retiring';
  readonly createdAt: string;
}

export interface BrokerJwksResponse {
  readonly schemaVersion: 1;
  readonly brokerUrl: string;
  /** Optional default split-origin Relay Gateway HTTPS origin paired with this broker. */
  readonly relayOrigin?: string | undefined;
  readonly keys: readonly BrokerPublicJwk[];
}

export interface StartBrokerAuthResponse {
  readonly sessionId: string;
  readonly flowKind: BrokerAuthFlowKind;
  readonly authUrl: string;
  readonly verificationUri?: string | undefined;
  readonly verificationUriComplete?: string | undefined;
  readonly userCode?: string | undefined;
  readonly expiresAt: string;
  readonly pollIntervalSec: number;
}

export type PollBrokerAuthResponse =
  | {
      readonly status: 'pending';
      readonly expiresAt?: string | undefined;
    }
  | {
      readonly status: 'completed';
      readonly attestation: GoogleOidcBrokerAttestation;
      readonly jwks: BrokerJwksResponse;
      readonly trustedBrokers: readonly TrustedBrokerKey[];
    };

export interface RegisterHostResponse {
  readonly registered: true;
  readonly hostId: string;
  readonly relayEndpoint: string;
  readonly lastSeenAt: string;
}

export interface DiscoveredHostEntry {
  readonly hostId: string;
  readonly displayName: string;
  readonly publicKeyPem: string;
  readonly encryptionPublicKeyPem?: string | undefined;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly ownerEmail?: string | undefined;
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly transports: readonly HostTransportDescriptor[];
  readonly relayEndpoint: string;
  readonly supportedInterfaces?: readonly A2aSupportedInterface[] | undefined;
  readonly a2aVersion?: string | undefined;
  readonly version?: string | undefined;
  readonly lastSeenAt: string;
}

export interface DiscoverHostsResponse {
  readonly hosts: readonly DiscoveredHostEntry[];
}

export interface RelayConnectTicketClaims {
  readonly v: 1;
  readonly jti: string;
  readonly kid: string;
  readonly role: BrokerRelayRole;
  readonly targetHostId: string;
  readonly peerHostId: string;
  /** Cryptographically bound Relay Gateway origin (normalized https:// or loopback http://). */
  readonly relayOrigin: string;
  readonly iat: number;
  readonly exp: number;
}

export interface RelayTicketResponse {
  readonly ticket: string;
  /** Split-origin Relay Gateway HTTPS origin cryptographically bound inside `ticket`. */
  readonly relayOrigin: string;
  readonly wsUrl: string;
  readonly role: BrokerRelayRole;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly expiresAt: string;
}

export interface SwarmConnectTicketClaims {
  readonly v: 1;
  readonly jti: string;
  readonly kid: string;
  readonly swarmId: string;
  readonly boardScope: string;
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly peerHostId: string;
  /** Cryptographically bound Relay/SwarmBoard Gateway origin (normalized https:// or loopback http://). */
  readonly relayOrigin: string;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly iat: number;
  readonly exp: number;
}

export interface SwarmTicketResponse {
  readonly ticket: string;
  /** Split-origin Relay/SwarmBoard Gateway HTTPS origin cryptographically bound inside `ticket`. */
  readonly relayOrigin: string;
  readonly swarmId: string;
  readonly boardScope: string;
  readonly wsUrl: string;
  readonly postsUrl: string;
  readonly peerHostId: string;
  readonly expiresAt: string;
}

export interface RevokeDeviceResponse {
  readonly revoked: true;
  readonly deviceHostId: string;
  readonly revokedAt: string;
  readonly reason: string;
  readonly disconnectedSockets: number;
}

export interface BrokerRevocationRecord {
  readonly deviceHostId: string;
  readonly revokedAt: string;
  readonly reason: string;
}

export interface FetchRevocationsResponse {
  readonly revocations: readonly BrokerRevocationRecord[];
  readonly serverTime: string;
}

export interface BrokerQuotaExhaustedErrorOptions {
  readonly statusCode?: number | undefined;
  readonly resetAt?: string | undefined;
  readonly retryAfterSec?: number | undefined;
  readonly brokerCode?: string | undefined;
}

/**
 * Thrown when the Broker/Relay reports quota or capacity exhaustion
 * (HTTP 429/503 or WS close 1013). Carries `fastSkip = true` and `code = 'RELAY_QUOTA_EXHAUSTED'`
 * so `MultiTransportAdapter` triggers immediate single-step transport failover.
 */
export class BrokerQuotaExhaustedError extends Error {
  readonly fastSkip = true as const;
  readonly code = 'RELAY_QUOTA_EXHAUSTED' as const;
  readonly statusCode?: number | undefined;
  readonly resetAt?: string | undefined;
  readonly retryAfterSec?: number | undefined;
  readonly brokerCode?: string | undefined;

  constructor(message: string, opts: BrokerQuotaExhaustedErrorOptions = {}) {
    super(message);
    this.name = 'BrokerQuotaExhaustedError';
    this.statusCode = opts.statusCode;
    this.resetAt = opts.resetAt;
    this.retryAfterSec = opts.retryAfterSec;
    this.brokerCode = opts.brokerCode;
  }
}

export function isBrokerQuotaExhaustedError(err: unknown): err is BrokerQuotaExhaustedError {
  return (
    err instanceof BrokerQuotaExhaustedError ||
    (typeof err === 'object' &&
      err !== null &&
      (err as { code?: unknown }).code === 'RELAY_QUOTA_EXHAUSTED')
  );
}

export class BrokerHttpError extends Error {
  readonly statusCode: number;
  readonly errorCode?: string | undefined;
  readonly responseBody: string;

  constructor(statusCode: number, message: string, errorCode?: string, responseBody = '') {
    super(message);
    this.name = 'BrokerHttpError';
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.responseBody = responseBody;
  }
}

export interface BrokerFetchOptions {
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}

export function isLoopbackOrigin(urlOrOrigin: string): boolean {
  try {
    const parsed = new URL(urlOrOrigin.trim());
    const h = parsed.hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
  } catch {
    return false;
  }
}

export function normalizeBrokerOrigin(brokerUrl: string): string {
  const parsed = new URL(brokerUrl.trim());
  if (parsed.protocol === 'ws:') parsed.protocol = 'http:';
  else if (parsed.protocol === 'wss:') parsed.protocol = 'https:';
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported broker URL protocol: ${parsed.protocol}`);
  }
  if (parsed.protocol === 'http:') {
    if (!isLoopbackOrigin(parsed.origin)) {
      throw new Error(
        `Plaintext http broker URLs are restricted to loopback hosts (got "${parsed.hostname}").`,
      );
    }
  }
  return parsed.origin;
}

/**
 * Validates and normalizes a split-origin Relay / SwarmBoard Gateway origin against SSRF
 * and plaintext-transport rules, returning its canonical `https://` (or loopback `http://`) origin.
 */
export function normalizeRelayOrigin(
  relayUrl: string,
  opts: { readonly allowLoopbackPlaintext?: boolean | undefined } = {},
): string {
  const parsed = validateRemoteSsrfUrl(relayUrl, {
    allowedProtocols: ['https:', 'http:', 'wss:', 'ws:'],
    allowLoopbackPlaintext: opts.allowLoopbackPlaintext ?? true,
    plaintextProtocols: ['http:', 'ws:'],
    label: 'Relay origin URL',
  });
  const host = parsed.hostname.toLowerCase();
  if (host === '255.255.255.255') {
    throw new Error(`SSRF protection rejected broadcast Relay origin URL host "${host}".`);
  }
  if (parsed.protocol === 'ws:') parsed.protocol = 'http:';
  else if (parsed.protocol === 'wss:') parsed.protocol = 'https:';
  return parsed.origin;
}

function parseSignedTicketEnvelope(
  ticket: string,
  expectedPrefix: string,
):
  | { readonly ok: true; readonly payloadBytes: Buffer; readonly sigBytes: Buffer; readonly parsed: Record<string, unknown> }
  | { readonly ok: false; readonly reason: string } {
  if (typeof ticket !== 'string' || !ticket.startsWith(expectedPrefix)) {
    return { ok: false, reason: `Invalid ticket prefix (expected "${expectedPrefix}").` };
  }
  const rest = ticket.slice(expectedPrefix.length);
  const dotIdx = rest.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== rest.lastIndexOf('.')) {
    return { ok: false, reason: 'Malformed signed ticket structure.' };
  }
  const payloadB64u = rest.slice(0, dotIdx);
  const sigB64u = rest.slice(dotIdx + 1);
  if (!payloadB64u || !sigB64u || !/^[A-Za-z0-9_-]+$/.test(payloadB64u) || !/^[A-Za-z0-9_-]+$/.test(sigB64u)) {
    return { ok: false, reason: 'Malformed base64url ticket encoding.' };
  }
  try {
    const payloadBytes = Buffer.from(payloadB64u, 'base64url');
    const sigBytes = Buffer.from(sigB64u, 'base64url');
    if (sigBytes.byteLength !== 64) {
      return { ok: false, reason: 'Invalid Ed25519 ticket signature length.' };
    }
    const parsed = JSON.parse(payloadBytes.toString('utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, reason: 'Ticket payload must be a JSON object.' };
    }
    return { ok: true, payloadBytes, sigBytes, parsed: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, reason: 'Failed to decode signed ticket payload.' };
  }
}

function findMatchingBrokerKeys(
  brokerOrigin: string,
  kid: string,
  trustedBrokers: readonly TrustedBrokerKey[],
): TrustedBrokerKey[] {
  const normalizedBroker = normalizeBrokerOrigin(brokerOrigin);
  return trustedBrokers.filter((k) => {
    try {
      return k.keyId === kid && normalizeBrokerOrigin(k.brokerUrl) === normalizedBroker;
    } catch {
      return false;
    }
  });
}

function verifyTicketEd25519Signature(
  payloadBytes: Buffer,
  sigBytes: Buffer,
  matchingKeys: readonly TrustedBrokerKey[],
): boolean {
  for (const key of matchingKeys) {
    try {
      const pubKey = createPublicKey(key.publicKeyPem);
      if (cryptoVerify(null, payloadBytes, pubKey, sigBytes)) {
        return true;
      }
    } catch {
      // try next candidate key
    }
  }
  return false;
}

export type VerifyTicketResult<TClaims> =
  | { readonly valid: true; readonly claims: TClaims }
  | { readonly valid: false; readonly reason: string; readonly unknownKid?: boolean | undefined; readonly kid?: string | undefined };

export function verifyBrokerSignedRelayTicket(opts: {
  readonly ticket: string;
  readonly brokerUrl: string;
  readonly trustedBrokers: readonly TrustedBrokerKey[];
  readonly expectedTargetHostId?: string | undefined;
  readonly expectedRole?: BrokerRelayRole | undefined;
  readonly expectedPeerHostId?: string | undefined;
  readonly allowLoopbackPlaintext?: boolean | undefined;
  readonly nowSec?: number | undefined;
}): VerifyTicketResult<RelayConnectTicketClaims> {
  const env = parseSignedTicketEnvelope(opts.ticket, RELAY_TICKET_PREFIX);
  if (!env.ok) return { valid: false, reason: env.reason };

  const p = env.parsed;
  if (
    p['v'] !== 1 ||
    typeof p['jti'] !== 'string' ||
    !p['jti'] ||
    typeof p['kid'] !== 'string' ||
    !p['kid'] ||
    (p['role'] !== 'host' && p['role'] !== 'caller') ||
    typeof p['targetHostId'] !== 'string' ||
    !TICKET_HOST_ID_RE.test(p['targetHostId']) ||
    typeof p['peerHostId'] !== 'string' ||
    !TICKET_HOST_ID_RE.test(p['peerHostId']) ||
    typeof p['relayOrigin'] !== 'string' ||
    !p['relayOrigin'] ||
    typeof p['iat'] !== 'number' ||
    !Number.isFinite(p['iat']) ||
    typeof p['exp'] !== 'number' ||
    !Number.isFinite(p['exp'])
  ) {
    return { valid: false, reason: 'Relay ticket missing required v4.0.0 split-origin claims.' };
  }

  let normalizedRelayOrigin: string;
  try {
    normalizedRelayOrigin = normalizeRelayOrigin(p['relayOrigin'], {
      allowLoopbackPlaintext: opts.allowLoopbackPlaintext ?? isLoopbackOrigin(opts.brokerUrl),
    });
  } catch (err) {
    return {
      valid: false,
      reason: `Relay ticket relayOrigin failed SSRF/transport check: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (opts.expectedTargetHostId !== undefined && p['targetHostId'] !== opts.expectedTargetHostId) {
    return { valid: false, reason: 'Relay ticket targetHostId mismatch.' };
  }
  if (opts.expectedRole !== undefined && p['role'] !== opts.expectedRole) {
    return { valid: false, reason: 'Relay ticket role mismatch.' };
  }
  if (opts.expectedPeerHostId !== undefined && p['peerHostId'] !== opts.expectedPeerHostId) {
    return { valid: false, reason: 'Relay ticket peerHostId mismatch.' };
  }
  if (p['role'] === 'host' && p['peerHostId'] !== p['targetHostId']) {
    return { valid: false, reason: 'Host relay ticket must bind peerHostId === targetHostId.' };
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  if (p['exp'] <= nowSec) {
    return { valid: false, reason: 'Relay ticket has expired.' };
  }
  if (p['iat'] > nowSec + 60) {
    return { valid: false, reason: 'Relay ticket iat is in the future.' };
  }

  const kid = p['kid'];
  const matchingKeys = findMatchingBrokerKeys(opts.brokerUrl, kid, opts.trustedBrokers);
  if (matchingKeys.length === 0) {
    return {
      valid: false,
      unknownKid: true,
      kid,
      reason: `Unknown broker signing key "${kid}" for ${normalizeBrokerOrigin(opts.brokerUrl)}.`,
    };
  }

  if (!verifyTicketEd25519Signature(env.payloadBytes, env.sigBytes, matchingKeys)) {
    return { valid: false, reason: 'Relay ticket Ed25519 signature verification failed.' };
  }

  return {
    valid: true,
    claims: {
      v: 1,
      jti: p['jti'],
      kid,
      role: p['role'],
      targetHostId: p['targetHostId'],
      peerHostId: p['peerHostId'],
      relayOrigin: normalizedRelayOrigin,
      iat: p['iat'],
      exp: p['exp'],
    },
  };
}

export function verifyBrokerSignedSwarmTicket(opts: {
  readonly ticket: string;
  readonly brokerUrl: string;
  readonly trustedBrokers: readonly TrustedBrokerKey[];
  readonly expectedSwarmId?: string | undefined;
  readonly expectedPeerHostId?: string | undefined;
  readonly allowLoopbackPlaintext?: boolean | undefined;
  readonly nowSec?: number | undefined;
}): VerifyTicketResult<SwarmConnectTicketClaims> {
  const env = parseSignedTicketEnvelope(opts.ticket, SWARM_TICKET_PREFIX);
  if (!env.ok) return { valid: false, reason: env.reason };

  const p = env.parsed;
  if (
    p['v'] !== 1 ||
    typeof p['jti'] !== 'string' ||
    !p['jti'] ||
    typeof p['kid'] !== 'string' ||
    !p['kid'] ||
    typeof p['swarmId'] !== 'string' ||
    !TICKET_SWARM_ID_RE.test(p['swarmId']) ||
    typeof p['boardScope'] !== 'string' ||
    !TICKET_BOARD_SCOPE_RE.test(p['boardScope']) ||
    typeof p['ownerIss'] !== 'string' ||
    !p['ownerIss'] ||
    typeof p['ownerSub'] !== 'string' ||
    !p['ownerSub'] ||
    typeof p['peerHostId'] !== 'string' ||
    !TICKET_HOST_ID_RE.test(p['peerHostId']) ||
    typeof p['relayOrigin'] !== 'string' ||
    !p['relayOrigin'] ||
    typeof p['iat'] !== 'number' ||
    !Number.isFinite(p['iat']) ||
    typeof p['exp'] !== 'number' ||
    !Number.isFinite(p['exp'])
  ) {
    return { valid: false, reason: 'Swarm ticket missing required v4.0.0 split-origin claims.' };
  }

  let normalizedRelayOrigin: string;
  try {
    normalizedRelayOrigin = normalizeRelayOrigin(p['relayOrigin'], {
      allowLoopbackPlaintext: opts.allowLoopbackPlaintext ?? isLoopbackOrigin(opts.brokerUrl),
    });
  } catch (err) {
    return {
      valid: false,
      reason: `Swarm ticket relayOrigin failed SSRF/transport check: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (opts.expectedSwarmId !== undefined && p['swarmId'] !== opts.expectedSwarmId) {
    return { valid: false, reason: 'Swarm ticket swarmId mismatch.' };
  }
  if (opts.expectedPeerHostId !== undefined && p['peerHostId'] !== opts.expectedPeerHostId) {
    return { valid: false, reason: 'Swarm ticket peerHostId mismatch.' };
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  if (p['exp'] <= nowSec) {
    return { valid: false, reason: 'Swarm ticket has expired.' };
  }
  if (p['iat'] > nowSec + 60) {
    return { valid: false, reason: 'Swarm ticket iat is in the future.' };
  }

  const kid = p['kid'];
  const matchingKeys = findMatchingBrokerKeys(opts.brokerUrl, kid, opts.trustedBrokers);
  if (matchingKeys.length === 0) {
    return {
      valid: false,
      unknownKid: true,
      kid,
      reason: `Unknown broker signing key "${kid}" for ${normalizeBrokerOrigin(opts.brokerUrl)}.`,
    };
  }

  if (!verifyTicketEd25519Signature(env.payloadBytes, env.sigBytes, matchingKeys)) {
    return { valid: false, reason: 'Swarm ticket Ed25519 signature verification failed.' };
  }

  const allowedHosts = Array.isArray(p['allowedHosts'])
    ? (p['allowedHosts'].filter((h): h is string => typeof h === 'string') as readonly string[])
    : undefined;

  return {
    valid: true,
    claims: {
      v: 1,
      jti: p['jti'],
      kid,
      swarmId: p['swarmId'],
      boardScope: p['boardScope'],
      ownerIss: p['ownerIss'],
      ownerSub: p['ownerSub'],
      peerHostId: p['peerHostId'],
      relayOrigin: normalizedRelayOrigin,
      ...(allowedHosts !== undefined ? { allowedHosts } : {}),
      iat: p['iat'],
      exp: p['exp'],
    },
  };
}

export interface VerifiedSplitOriginWsResult {
  readonly wsUrl: URL;
  readonly relayOrigin: string;
  readonly refreshedTrustedBrokers?: readonly TrustedBrokerKey[] | undefined;
}

/**
 * Cryptographically verifies a split-origin `RelayTicketResponse` or `SwarmTicketResponse`
 * against pinned broker keys (with one-shot JWKS refresh on Cloud KMS key rotation) and
 * asserts `wsUrl` matches the broker-signed `claims.relayOrigin` and passes SSRF checks.
 */
export async function resolveVerifiedSplitOriginWsUrl(opts: {
  readonly brokerUrl: string;
  readonly ticketResponse: Pick<RelayTicketResponse, 'ticket' | 'relayOrigin' | 'wsUrl'> | Pick<SwarmTicketResponse, 'ticket' | 'relayOrigin' | 'wsUrl'>;
  readonly kind: 'relay' | 'swarm';
  readonly trustedBrokers: readonly TrustedBrokerKey[];
  readonly expectedTargetHostId?: string | undefined;
  readonly expectedRole?: BrokerRelayRole | undefined;
  readonly expectedSwarmId?: string | undefined;
  readonly expectedPeerHostId?: string | undefined;
  readonly allowLoopbackPlaintext?: boolean | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}): Promise<VerifiedSplitOriginWsResult> {
  const brokerOrigin = normalizeBrokerOrigin(opts.brokerUrl);
  const allowLoopback = opts.allowLoopbackPlaintext ?? isLoopbackOrigin(brokerOrigin);

  const runVerify = (keys: readonly TrustedBrokerKey[]) =>
    opts.kind === 'relay'
      ? verifyBrokerSignedRelayTicket({
          ticket: opts.ticketResponse.ticket,
          brokerUrl: brokerOrigin,
          trustedBrokers: keys,
          expectedTargetHostId: opts.expectedTargetHostId,
          expectedRole: opts.expectedRole,
          expectedPeerHostId: opts.expectedPeerHostId,
          allowLoopbackPlaintext: allowLoopback,
        })
      : verifyBrokerSignedSwarmTicket({
          ticket: opts.ticketResponse.ticket,
          brokerUrl: brokerOrigin,
          trustedBrokers: keys,
          expectedSwarmId: opts.expectedSwarmId,
          expectedPeerHostId: opts.expectedPeerHostId,
          allowLoopbackPlaintext: allowLoopback,
        });

  let refreshedTrustedBrokers: TrustedBrokerKey[] | undefined;
  let verifyRes = runVerify(opts.trustedBrokers);
  if (!verifyRes.valid && verifyRes.unknownKid) {
    const missingKid = verifyRes.kid ?? 'unknown';
    try {
      const jwks = await fetchBrokerJwks(brokerOrigin, {
        fetchImpl: opts.fetchImpl,
        timeoutMs: opts.timeoutMs,
      });
      refreshedTrustedBrokers = jwksToTrustedBrokerKeys(jwks, brokerOrigin);
      verifyRes = runVerify([...opts.trustedBrokers, ...refreshedTrustedBrokers]);
    } catch (err) {
      throw new Error(
        `Broker JWKS refresh failed while verifying rotated ticket key "${missingKid}": ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  if (!verifyRes.valid) {
    throw new Error(`Security refusal: ${verifyRes.reason}`);
  }

  const signedRelayOrigin = verifyRes.claims.relayOrigin;
  if (typeof opts.ticketResponse.relayOrigin !== 'string' || !opts.ticketResponse.relayOrigin.trim()) {
    throw new Error('Security refusal: ticket response missing required split-origin relayOrigin field.');
  }
  const responseRelayOrigin = normalizeRelayOrigin(opts.ticketResponse.relayOrigin, {
    allowLoopbackPlaintext: allowLoopback,
  });
  if (responseRelayOrigin !== signedRelayOrigin) {
    throw new Error(
      `Security refusal: ticket response relayOrigin "${responseRelayOrigin}" does not match signed claim "${signedRelayOrigin}".`,
    );
  }

  const wsUrl = validateRemoteSsrfUrl(opts.ticketResponse.wsUrl, {
    allowedProtocols: ['wss:', 'ws:'],
    allowLoopbackPlaintext: allowLoopback,
    plaintextProtocols: ['ws:'],
    label: 'Split-origin Relay WebSocket URL',
  });
  if (wsUrl.hostname.toLowerCase() === '255.255.255.255') {
    throw new Error('SSRF protection rejected broadcast Relay WebSocket host "255.255.255.255".');
  }
  const wsAsHttpOrigin = normalizeRelayOrigin(wsUrl.origin, { allowLoopbackPlaintext: allowLoopback });
  if (wsAsHttpOrigin !== signedRelayOrigin) {
    throw new Error(
      `Security refusal: ticket wsUrl origin "${wsUrl.origin}" does not match broker-signed relayOrigin "${signedRelayOrigin}".`,
    );
  }

  return {
    wsUrl,
    relayOrigin: signedRelayOrigin,
    ...(refreshedTrustedBrokers !== undefined ? { refreshedTrustedBrokers } : {}),
  };
}

export interface VerifiedSplitOriginSwarmEndpoints {
  readonly relayOrigin: string;
  readonly wsUrl: URL;
  readonly postsUrl: URL;
  readonly refreshedTrustedBrokers?: readonly TrustedBrokerKey[] | undefined;
}

/**
 * Cryptographically verifies a split-origin `SwarmTicketResponse`, confirming both `wsUrl`
 * and `postsUrl` match the broker-signed `claims.relayOrigin` and satisfy SSRF protections.
 */
export async function resolveVerifiedSplitOriginHttpUrl(opts: {
  readonly brokerUrl: string;
  readonly ticketResponse: SwarmTicketResponse;
  readonly trustedBrokers: readonly TrustedBrokerKey[];
  readonly expectedSwarmId?: string | undefined;
  readonly expectedPeerHostId?: string | undefined;
  readonly allowLoopbackPlaintext?: boolean | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}): Promise<VerifiedSplitOriginSwarmEndpoints> {
  const brokerOrigin = normalizeBrokerOrigin(opts.brokerUrl);
  const allowLoopback = opts.allowLoopbackPlaintext ?? isLoopbackOrigin(brokerOrigin);

  const wsVerified = await resolveVerifiedSplitOriginWsUrl({
    brokerUrl: brokerOrigin,
    ticketResponse: opts.ticketResponse,
    kind: 'swarm',
    trustedBrokers: opts.trustedBrokers,
    expectedSwarmId: opts.expectedSwarmId,
    expectedPeerHostId: opts.expectedPeerHostId,
    allowLoopbackPlaintext: allowLoopback,
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });

  const postsUrl = validateRemoteSsrfUrl(opts.ticketResponse.postsUrl, {
    allowedProtocols: ['https:', 'http:'],
    allowLoopbackPlaintext: allowLoopback,
    plaintextProtocols: ['http:'],
    label: 'Split-origin SwarmBoard HTTP URL',
  });
  if (postsUrl.hostname.toLowerCase() === '255.255.255.255') {
    throw new Error('SSRF protection rejected broadcast SwarmBoard HTTP host "255.255.255.255".');
  }
  const postsOrigin = normalizeRelayOrigin(postsUrl.origin, { allowLoopbackPlaintext: allowLoopback });
  if (postsOrigin !== wsVerified.relayOrigin) {
    throw new Error(
      `Security refusal: ticket postsUrl origin "${postsUrl.origin}" does not match broker-signed relayOrigin "${wsVerified.relayOrigin}".`,
    );
  }

  return {
    relayOrigin: wsVerified.relayOrigin,
    wsUrl: wsVerified.wsUrl,
    postsUrl,
    ...(wsVerified.refreshedTrustedBrokers !== undefined
      ? { refreshedTrustedBrokers: wsVerified.refreshedTrustedBrokers }
      : {}),
  };
}

export function jwksToTrustedBrokerKeys(
  jwks: BrokerJwksResponse,
  expectedBrokerUrl?: string,
): TrustedBrokerKey[] {
  if (!jwks || jwks.schemaVersion !== 1 || typeof jwks.brokerUrl !== 'string' || !Array.isArray(jwks.keys)) {
    throw new Error('Malformed broker JWKS payload.');
  }
  const origin = normalizeBrokerOrigin(jwks.brokerUrl);
  if (expectedBrokerUrl !== undefined && normalizeBrokerOrigin(expectedBrokerUrl) !== origin) {
    throw new Error(
      `Broker JWKS origin mismatch: expected ${normalizeBrokerOrigin(expectedBrokerUrl)}, got ${origin}.`,
    );
  }
  return jwks.keys
    .filter(
      (k) =>
        k &&
        k.kty === 'OKP' &&
        k.crv === 'Ed25519' &&
        typeof k.kid === 'string' &&
        k.kid.length > 0 &&
        typeof k.publicKeyPem === 'string' &&
        k.publicKeyPem.length >= 32,
    )
    .map((k) => ({
      brokerUrl: origin,
      keyId: k.kid,
      publicKeyPem: k.publicKeyPem,
    }));
}

function parseRetryAfterSeconds(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (/^\d+$/.test(trimmed)) {
    const secs = Number.parseInt(trimmed, 10);
    return Number.isFinite(secs) && secs >= 0 ? secs : undefined;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, Math.ceil((dateMs - Date.now()) / 1000));
  }
  return undefined;
}

function buildErrorFromResponse(status: number, headers: Headers, bodyText: string): Error {
  let parsed: Record<string, unknown> | null = null;
  try {
    const json = JSON.parse(bodyText) as unknown;
    if (json && typeof json === 'object' && !Array.isArray(json)) {
      parsed = json as Record<string, unknown>;
    }
  } catch {
    // non-JSON response body
  }

  const errCode = typeof parsed?.['error'] === 'string' ? parsed['error'] : undefined;
  const brokerSubCode = typeof parsed?.['code'] === 'string' ? parsed['code'] : undefined;
  const msg =
    typeof parsed?.['message'] === 'string' && parsed['message'].trim()
      ? parsed['message'].trim()
      : errCode
        ? `Broker HTTP ${status}: ${errCode}`
        : `Broker HTTP ${status}: ${bodyText.slice(0, 256)}`;

  const isQuotaStatus =
    status === 429 ||
    status === 503 ||
    errCode === 'relay_quota_exhausted' ||
    errCode === 'broker_quota_exceeded' ||
    errCode === 'relay_quota_exceeded' ||
    errCode === 'max_callers_exceeded';

  if (isQuotaStatus) {
    const headerReset = headers.get('x-ag-quota-reset')?.trim() || undefined;
    const bodyReset =
      typeof parsed?.['quotaResetAt'] === 'string' && parsed['quotaResetAt'].trim()
        ? parsed['quotaResetAt'].trim()
        : undefined;
    const resetAt = headerReset ?? bodyReset;

    const headerRetryAfter = parseRetryAfterSeconds(headers.get('retry-after'));
    const bodyRetryAfter =
      typeof parsed?.['retryAfterSec'] === 'number' && Number.isFinite(parsed['retryAfterSec'])
        ? Math.max(0, Math.floor(parsed['retryAfterSec']))
        : undefined;
    const retryAfterSec = headerRetryAfter ?? bodyRetryAfter;

    return new BrokerQuotaExhaustedError(msg, {
      statusCode: status,
      ...(resetAt !== undefined ? { resetAt } : {}),
      ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
      ...(brokerSubCode !== undefined ? { brokerCode: brokerSubCode } : {}),
    });
  }

  return new BrokerHttpError(status, msg, errCode, bodyText);
}

async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const fallback = await res.text();
    if (Buffer.byteLength(fallback, 'utf8') > maxBytes) {
      throw new BrokerHttpError(
        res.status,
        `Broker response exceeded ${maxBytes} byte limit.`,
        'response_too_large',
      );
    }
    return fallback;
  }
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          void reader.cancel().catch(() => {});
          throw new BrokerHttpError(
            res.status,
            `Broker response exceeded ${maxBytes} byte limit.`,
            'response_too_large',
          );
        }
        chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, totalBytes).toString('utf8');
}

async function brokerRequest(opts: {
  readonly brokerUrl: string;
  readonly method: PopHttpMethod;
  readonly pathAndQuery: string;
  readonly identity?: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'> | undefined;
  readonly bodyObj?: unknown;
  readonly extraHeaders?: Record<string, string> | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
  readonly allowedStatuses?: readonly number[] | undefined;
}): Promise<{ readonly status: number; readonly headers: Headers; readonly data: unknown }> {
  const origin = normalizeBrokerOrigin(opts.brokerUrl);
  const reqUrl = new URL(opts.pathAndQuery, origin);
  const canonicalPathAndQuery = `${reqUrl.pathname}${reqUrl.search}`;
  const bodyStr = opts.bodyObj !== undefined ? JSON.stringify(opts.bodyObj) : undefined;

  const headers: Record<string, string> = {
    accept: 'application/json',
    ...(bodyStr !== undefined ? { 'content-type': 'application/json; charset=utf-8' } : {}),
    ...(opts.extraHeaders ?? {}),
  };

  if (opts.identity) {
    const popHeaders = signHttpPopHeaders({
      method: opts.method,
      pathAndQuery: canonicalPathAndQuery,
      targetHostId: origin,
      peerHostId: opts.identity.hostId,
      privateKeyPem: opts.identity.privateKeyPem,
      ...(bodyStr !== undefined ? { body: bodyStr } : {}),
    });
    Object.assign(headers, popHeaders);
  }

  const doFetch = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_BROKER_TIMEOUT_MS;
  const signal = typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined;

  const res = await doFetch(reqUrl.toString(), {
    method: opts.method,
    headers,
    redirect: 'error',
    ...(bodyStr !== undefined ? { body: bodyStr } : {}),
    ...(signal !== undefined ? { signal } : {}),
  });

  const text = await readBoundedResponseText(res, MAX_BROKER_RESPONSE_BYTES);
  const isAllowed = res.ok || (opts.allowedStatuses?.includes(res.status) ?? false);
  if (!isAllowed) {
    throw buildErrorFromResponse(res.status, res.headers, text);
  }

  let data: unknown = null;
  if (text.trim().length > 0) {
    try {
      data = JSON.parse(text);
    } catch {
      throw new BrokerHttpError(
        res.status,
        `Broker returned malformed JSON (HTTP ${res.status}).`,
        'invalid_json',
        text,
      );
    }
  }
  return { status: res.status, headers: res.headers, data };
}

// ---------------------------------------------------------------------------
// Broker API Methods (Exact Wire Match to `deploy/gcp-broker`)
// ---------------------------------------------------------------------------

export async function fetchBrokerJwks(
  brokerUrl: string,
  opts: BrokerFetchOptions = {},
): Promise<BrokerJwksResponse> {
  const { data } = await brokerRequest({
    brokerUrl,
    method: 'GET',
    pathAndQuery: '/.well-known/ag-broker-jwks.json',
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as BrokerJwksResponse;
}

export interface StartBrokerAuthOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly flowKind: BrokerAuthFlowKind;
  readonly identity: Ed25519KeyPair;
  readonly loopbackRedirectUri?: string | undefined;
}

export async function startBrokerAuth(
  opts: StartBrokerAuthOptions,
): Promise<StartBrokerAuthResponse> {
  const { data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'POST',
    pathAndQuery: '/v1/auth/start',
    identity: opts.identity,
    bodyObj: {
      flowKind: opts.flowKind,
      hostId: opts.identity.hostId,
      publicKeyPem: opts.identity.publicKeyPem,
      ...(opts.loopbackRedirectUri !== undefined
        ? { loopbackRedirectUri: opts.loopbackRedirectUri }
        : {}),
    },
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as StartBrokerAuthResponse;
}

export interface PollBrokerAuthOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly sessionId: string;
  readonly identity: Ed25519KeyPair;
}

/**
 * Polls `POST /v1/auth/poll`. When the broker returns `200 completed`, automatically attaches
 * the local device's Ed25519 `deviceSignature` via `attachDeviceSignatureToAttestation(...)`
 * so the returned attestation is immediately ready for `/v1/hosts/*`, `/v1/relay/ticket`,
 * and remote host auto-enrollment.
 */
export async function pollBrokerAuth(opts: PollBrokerAuthOptions): Promise<PollBrokerAuthResponse> {
  const { status, data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'POST',
    pathAndQuery: '/v1/auth/poll',
    identity: opts.identity,
    bodyObj: { sessionId: opts.sessionId },
    allowedStatuses: [202],
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });

  const rec = (data ?? {}) as Record<string, unknown>;
  if (status === 202 || rec['status'] === 'pending') {
    return {
      status: 'pending',
      ...(typeof rec['expiresAt'] === 'string' ? { expiresAt: rec['expiresAt'] } : {}),
    };
  }

  const rawAttestation = rec['attestation'] as GoogleOidcBrokerAttestation;
  const jwks = rec['jwks'] as BrokerJwksResponse;
  if (!rawAttestation || !jwks) {
    throw new BrokerHttpError(
      status,
      'Broker /v1/auth/poll completed response missing attestation or jwks.',
      'invalid_poll_response',
    );
  }

  // Defense-in-depth: validate JWKS origin and verify brokerSignature + expiry BEFORE signing with device private key
  const expectedOrigin = normalizeBrokerOrigin(opts.brokerUrl);
  let trustedBrokers: TrustedBrokerKey[];
  try {
    trustedBrokers = jwksToTrustedBrokerKeys(jwks, opts.brokerUrl);
  } catch (err) {
    throw new BrokerHttpError(
      status,
      err instanceof Error ? err.message : 'Invalid broker JWKS in /v1/auth/poll response.',
      'jwks_mismatch',
    );
  }
  if (
    rawAttestation.deviceHostId !== opts.identity.hostId ||
    deriveHostId(rawAttestation.devicePublicKeyPem) !== opts.identity.hostId ||
    normalizeBrokerOrigin(rawAttestation.brokerUrl) !== expectedOrigin
  ) {
    throw new BrokerHttpError(
      status,
      'Broker /v1/auth/poll attestation identity or brokerUrl mismatch.',
      'attestation_mismatch',
    );
  }

  const brokerSigCheck = verifyBrokerAttestationSignatureOnly(rawAttestation, trustedBrokers);
  if (!brokerSigCheck.valid) {
    throw new BrokerHttpError(
      status,
      `Broker /v1/auth/poll attestation verification failed: ${brokerSigCheck.reason ?? 'invalid broker signature'}`,
      'invalid_broker_attestation',
    );
  }

  const signedAttestation = attachDeviceSignatureToAttestation(
    rawAttestation,
    opts.identity.privateKeyPem,
  );
  return {
    status: 'completed',
    attestation: signedAttestation,
    jwks,
    trustedBrokers,
  };
}

export interface RegisterHostOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly displayName: string;
  readonly encryptionPublicKeyPem?: string | undefined;
  readonly allowedIdentities?: readonly IdentityMatchRule[] | undefined;
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
  readonly supportedInterfaces?: readonly A2aSupportedInterface[] | undefined;
  readonly a2aVersion?: string | undefined;
  readonly version?: string | undefined;
  /** Structurally capped at `'bridged' | 'sandbox_auto'` — NEVER `'turbo'`. */
  readonly autoEnrollMaxMode?: 'bridged' | 'sandbox_auto' | undefined;
}

export async function registerHost(opts: RegisterHostOptions): Promise<RegisterHostResponse> {
  const autoEnrollMaxMode = opts.autoEnrollMaxMode ?? 'sandbox_auto';
  if (autoEnrollMaxMode !== 'bridged' && autoEnrollMaxMode !== 'sandbox_auto') {
    throw new Error('registerHost autoEnrollMaxMode must be "bridged" or "sandbox_auto".');
  }
  const { data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'POST',
    pathAndQuery: '/v1/hosts/register',
    identity: opts.identity,
    bodyObj: {
      attestation: opts.attestation,
      displayName: opts.displayName,
      ...(opts.encryptionPublicKeyPem !== undefined
        ? { encryptionPublicKeyPem: opts.encryptionPublicKeyPem }
        : {}),
      ...(opts.allowedIdentities !== undefined
        ? { allowedIdentities: opts.allowedIdentities }
        : {}),
      ...(opts.transports !== undefined ? { transports: opts.transports } : {}),
      ...(opts.supportedInterfaces !== undefined
        ? { supportedInterfaces: opts.supportedInterfaces }
        : {}),
      ...(opts.a2aVersion !== undefined ? { a2aVersion: opts.a2aVersion } : {}),
      ...(opts.version !== undefined ? { version: opts.version } : {}),
      autoEnrollMaxMode,
    },
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as RegisterHostResponse;
}

export interface DiscoverHostsOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
}

export async function discoverHosts(opts: DiscoverHostsOptions): Promise<DiscoverHostsResponse> {
  const { data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'POST',
    pathAndQuery: '/v1/hosts/discover',
    identity: opts.identity,
    bodyObj: { attestation: opts.attestation },
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as DiscoverHostsResponse;
}

export interface RequestRelayTicketOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly targetHostId: string;
  readonly role: BrokerRelayRole;
}

export async function requestRelayTicket(
  opts: RequestRelayTicketOptions,
): Promise<RelayTicketResponse> {
  const { data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'POST',
    pathAndQuery: '/v1/relay/ticket',
    identity: opts.identity,
    bodyObj: {
      attestation: opts.attestation,
      targetHostId: opts.targetHostId,
      role: opts.role,
    },
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as RelayTicketResponse;
}

export interface RequestSwarmTicketOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly swarmId: string;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly workerName?: string | undefined;
}

export async function requestSwarmTicket(
  opts: RequestSwarmTicketOptions,
): Promise<SwarmTicketResponse> {
  const { data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'POST',
    pathAndQuery: '/v1/swarm/ticket',
    identity: opts.identity,
    bodyObj: {
      attestation: opts.attestation,
      swarmId: opts.swarmId,
      ...(opts.allowedHosts !== undefined ? { allowedHosts: [...opts.allowedHosts] } : {}),
      ...(opts.workerName !== undefined ? { workerName: opts.workerName } : {}),
    },
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as SwarmTicketResponse;
}

export interface RevokeDeviceOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly deviceHostId: string;
  readonly reason?: string | undefined;
  readonly targetHostIds?: readonly string[] | undefined;
}

export async function revokeDevice(opts: RevokeDeviceOptions): Promise<RevokeDeviceResponse> {
  const { data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'POST',
    pathAndQuery: '/v1/devices/revoke',
    identity: opts.identity,
    bodyObj: {
      attestation: opts.attestation,
      deviceHostId: opts.deviceHostId,
      ...(opts.reason !== undefined ? { reason: opts.reason } : {}),
      ...(opts.targetHostIds !== undefined ? { targetHostIds: opts.targetHostIds } : {}),
    },
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as RevokeDeviceResponse;
}

export interface FetchRevocationsOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly since?: string | undefined;
  readonly attestation?: GoogleOidcBrokerAttestation | undefined;
}

export async function fetchRevocations(
  opts: FetchRevocationsOptions,
): Promise<FetchRevocationsResponse> {
  const pathAndQuery = opts.since
    ? `/v1/revocations?since=${encodeURIComponent(opts.since)}`
    : '/v1/revocations';

  const extraHeaders: Record<string, string> | undefined = opts.attestation
    ? {
        [POP_HEADER_ATTESTATION]: Buffer.from(JSON.stringify(opts.attestation), 'utf8').toString(
          'base64url',
        ),
      }
    : undefined;

  const { data } = await brokerRequest({
    brokerUrl: opts.brokerUrl,
    method: 'GET',
    pathAndQuery,
    identity: opts.identity,
    extraHeaders,
    fetchImpl: opts.fetchImpl,
    timeoutMs: opts.timeoutMs,
  });
  return data as FetchRevocationsResponse;
}

export interface PublishSwarmRegistryEntryOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
  readonly entry: SwarmRegistryEntry;
}

export interface PublishSwarmRegistryEntryResult {
  readonly published: boolean;
  readonly unsupported?: boolean | undefined;
  readonly entry?: SwarmRegistryEntry | undefined;
}

export async function publishSwarmRegistryEntry(
  opts: PublishSwarmRegistryEntryOptions,
): Promise<PublishSwarmRegistryEntryResult> {
  try {
    const { status, data } = await brokerRequest({
      brokerUrl: opts.brokerUrl,
      method: 'POST',
      pathAndQuery: '/v1/swarms',
      identity: opts.identity,
      extraHeaders: {
        [POP_HEADER_ATTESTATION]: Buffer.from(JSON.stringify(opts.attestation), 'utf8').toString(
          'base64url',
        ),
      },
      bodyObj: {
        attestation: opts.attestation,
        entry: opts.entry,
      },
      allowedStatuses: [404],
      fetchImpl: opts.fetchImpl,
      timeoutMs: opts.timeoutMs,
    });
    if (status === 404) {
      return { published: false, unsupported: true };
    }
    const rec = (data ?? {}) as { entry?: SwarmRegistryEntry };
    return {
      published: true,
      ...(rec.entry !== undefined ? { entry: rec.entry } : {}),
    };
  } catch (err) {
    if (err instanceof BrokerHttpError && err.statusCode === 404) {
      return { published: false, unsupported: true };
    }
    throw err;
  }
}

export interface ListBrokerSwarmsOptions extends BrokerFetchOptions {
  readonly brokerUrl: string;
  readonly identity: Pick<Ed25519KeyPair, 'hostId' | 'privateKeyPem'>;
  readonly attestation: GoogleOidcBrokerAttestation;
}

export interface ListBrokerSwarmsResult {
  readonly swarms: readonly SwarmRegistryEntry[];
  readonly unsupported?: boolean | undefined;
}

export async function listBrokerSwarms(
  opts: ListBrokerSwarmsOptions,
): Promise<ListBrokerSwarmsResult> {
  try {
    const { status, data } = await brokerRequest({
      brokerUrl: opts.brokerUrl,
      method: 'GET',
      pathAndQuery: '/v1/swarms',
      identity: opts.identity,
      extraHeaders: {
        [POP_HEADER_ATTESTATION]: Buffer.from(JSON.stringify(opts.attestation), 'utf8').toString(
          'base64url',
        ),
      },
      allowedStatuses: [404],
      fetchImpl: opts.fetchImpl,
      timeoutMs: opts.timeoutMs,
    });
    if (status === 404) {
      return { swarms: [], unsupported: true };
    }
    const rec = (data ?? {}) as { swarms?: unknown };
    return {
      swarms: Array.isArray(rec.swarms) ? (rec.swarms as SwarmRegistryEntry[]) : [],
    };
  } catch (err) {
    if (err instanceof BrokerHttpError && err.statusCode === 404) {
      return { swarms: [], unsupported: true };
    }
    throw err;
  }
}
