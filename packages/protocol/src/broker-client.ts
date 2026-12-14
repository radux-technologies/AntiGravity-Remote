import { deriveHostId, type Ed25519KeyPair } from './crypto.js';
import {
  attachDeviceSignatureToAttestation,
  verifyBrokerAttestationSignatureOnly,
  type GoogleOidcBrokerAttestation,
  type IdentityMatchRule,
  type TrustedBrokerKey,
} from './identity.js';
import { POP_HEADER_ATTESTATION, signHttpPopHeaders } from './pop.js';
import type { HostTransportDescriptor } from './types.js';

export const DEFAULT_BROKER_TIMEOUT_MS = 15_000;
export const MAX_BROKER_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB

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
  readonly ownerIss: string;
  readonly ownerSub: string;
  readonly ownerEmail?: string | undefined;
  readonly autoEnrollMaxMode: 'bridged' | 'sandbox_auto';
  readonly transports: readonly HostTransportDescriptor[];
  readonly relayEndpoint: string;
  readonly lastSeenAt: string;
}

export interface DiscoverHostsResponse {
  readonly hosts: readonly DiscoveredHostEntry[];
}

export interface RelayTicketResponse {
  readonly ticket: string;
  readonly wsUrl: string;
  readonly role: BrokerRelayRole;
  readonly targetHostId: string;
  readonly peerHostId: string;
  readonly expiresAt: string;
}

export interface SwarmTicketResponse {
  readonly ticket: string;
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
 * Thrown when the Cloudflare Workers Free Broker/Relay reports quota/capacity exhaustion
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

export function normalizeBrokerOrigin(brokerUrl: string): string {
  const parsed = new URL(brokerUrl.trim());
  if (parsed.protocol === 'ws:') parsed.protocol = 'http:';
  else if (parsed.protocol === 'wss:') parsed.protocol = 'https:';
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported broker URL protocol: ${parsed.protocol}`);
  }
  if (parsed.protocol === 'http:') {
    const h = parsed.hostname.toLowerCase();
    const isLoopback = h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
    if (!isLoopback) {
      throw new Error(
        `Plaintext http broker URLs are restricted to loopback hosts (got "${parsed.hostname}").`,
      );
    }
  }
  return parsed.origin;
}

export function deriveWsOriginFromBrokerUrl(brokerUrl: string): string {
  const origin = normalizeBrokerOrigin(brokerUrl);
  const parsed = new URL(origin);
  parsed.protocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  return parsed.origin;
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
  readonly method: 'GET' | 'POST';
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
// Broker API Methods (Exact Wire Match to `deploy/cf-relay-broker`)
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
  readonly allowedIdentities?: readonly IdentityMatchRule[] | undefined;
  readonly transports?: readonly HostTransportDescriptor[] | undefined;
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
      ...(opts.allowedIdentities !== undefined
        ? { allowedIdentities: opts.allowedIdentities }
        : {}),
      ...(opts.transports !== undefined ? { transports: opts.transports } : {}),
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
