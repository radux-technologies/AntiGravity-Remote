import { randomUUID } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
  A2A_PROTOCOL_VERSION_RE,
  base64UrlDecode,
  base64UrlEncode,
  buildBrokerAttestationSigningPayload,
  canonicalJson,
  canonicalizeIssuer,
  computePkceChallengeS256,
  constantTimeEqualStrings,
  deriveHostIdFromPem,
  deriveOwnerScopeHash,
  deriveSwarmBoardScope,
  escapeHtml,
  evaluateBrokerEdgeAllowlist,
  FORBIDDEN_RECORD_KEYS,
  generateHumanUserCode,
  generatePkceVerifier,
  generateRandomBase64Url,
  generateRandomHex,
  getHeaderValue,
  matchPrincipalAgainstHost,
  normalizeOrigin,
  normalizeUserCode,
  parseEdgeAllowlistCsv,
  readBoundedNodeRequestBody,
  sha256Hex,
  toWsOrigin,
  truncateWsCloseReason,
  validateAllowedIdentities,
  validateEncryptionPublicKeyPem,
  validateSupportedInterfaces,
  validateSwarmRegistryEntry,
  validateTransports,
  verifyGoogleIdToken,
  verifyHttpPopRequest,
  verifyPresentedBrokerAttestation,
} from '../shared/crypto.js';
import type { BrokerDataStore, OAuthSessionRecord } from '../shared/firestore-store.js';
import type { InternalAuthHeaderProvider } from '../shared/gcp-iam-auth.js';
import type { BrokerKeySigner } from '../shared/kms-signer.js';
import {
  CONN_ID_HEX_REGEX,
  DEFAULT_ATTESTATION_TTL_SEC,
  DEFAULT_GOOGLE_AUTH_URL,
  DEFAULT_GOOGLE_JWKS_URL,
  DEFAULT_GOOGLE_TOKEN_URL,
  DEFAULT_RELAY_TICKET_TTL_SEC,
  GCP_BROKER_VERSION,
  GOOGLE_OAUTH_SCOPE,
  HOST_ID_REGEX,
  HUB_METRICS_BUCKET_MS,
  HUB_METRICS_KEY_REGEX,
  HUB_METRICS_MAX_BUCKETS,
  HUB_METRICS_MAX_KEYS,
  HUB_METRICS_SOURCE_ID_REGEX,
  HUB_METRICS_TTL_MS,
  HUB_STATE_MAX_BODY_BYTES,
  HUB_STATE_MAX_CIPHERTEXT_BYTES,
  HUB_STATE_MAX_WRAPPED_KEYS,
  MAX_AUTH_BODY_BYTES,
  OAUTH_SESSION_TTL_SEC,
  POP_HEADER_ATTESTATION,
  POP_HEADER_PEER_ID,
  RELAY_TICKET_PREFIX,
  STALE_HOST_THRESHOLD_MS,
  SWARM_ID_REGEX,
  SWARM_REGISTRY_MAX_BODY_BYTES,
  SWARM_REGISTRY_MAX_PER_OWNER,
  SWARM_REGISTRY_MAX_WRAPPED_KEYS,
  SWARM_TICKET_PREFIX,
  type AuthFlowKind,
  type AuthPollRequest,
  type AuthStartRequest,
  type AuthStartResponse,
  type BrokerEnvConfig,
  type BrokerJwksResponse,
  type BrokerPublicJwk,
  type DeviceRevokeRequest,
  type DiscoveredHostEntry,
  type GoogleJwksKey,
  type GoogleOidcBrokerAttestation,
  type HostRegisterRequest,
  type HubMetricsSourceKind,
  type HubStateEnvelope,
  type RelayConnectTicketPayload,
  type RelayHostTelemetry,
  type RelayInternalStatusResponse,
  type RelayTicketRequest,
  type RelayTicketResponse,
  type RevocationRecord,
  type RevocationsResponse,
  type SwarmConnectTicketPayload,
  type SwarmRegistryEntry,
  type SwarmRegistryListResponse,
  type SwarmRegistryPublishRequest,
  type SwarmTicketRequest,
  type SwarmTicketResponse,
  type WrappedSwarmBoardKey,
} from '../shared/types.js';
import {
  fetchHeadscaleOverview,
  HEADSCALE_ACL_TAG_REGEX,
  HEADSCALE_NOT_CONFIGURED_ERROR,
  HEADSCALE_NUMERIC_ID_REGEX,
  HeadscaleApiKeyResolver,
  headscaleRequest,
  sanitizeHeadscaleNode,
  validateHeadscaleUrl,
  type HeadscaleFetchResult,
} from './headscale-proxy.js';

const DEVICE_FORM_ACTION_CSP = "'self' https://accounts.google.com";
const MAX_ACTIVE_OAUTH_SESSIONS = 1000;
const MAX_PENDING_SESSIONS_PER_HOST = 5;
const DEVICE_CODE_FAILURE_WINDOW_MS = 5 * 60 * 1000;
const MAX_DEVICE_CODE_FAILURES_PER_WINDOW = 10;
const MAX_ATTESTATION_HEADER_BYTES = 32 * 1024;
const RELAY_STATUS_TIMEOUT_MS = 2_500;
const RELAY_DISCONNECT_TIMEOUT_MS = 5_000;
const HOST_VERSION_REGEX = /^[0-9A-Za-z._+-]{1,64}$/;
const HUB_STATE_ENVELOPE_ALLOWED_KEYS = new Set(['alg', 'ivB64u', 'ciphertextB64u', 'wrappedKeys', 'aad']);
const METRICS_RANGE_WINDOWS_MS = new Map<string, number>([
  ['1h', 3_600_000],
  ['24h', 24 * 3_600_000],
  ['7d', 7 * 86_400_000],
  ['14d', 14 * 86_400_000],
]);
const DEFAULT_HEADSCALE_PREAUTH_TTL_MS = 3_600_000; // 1 hour (matches Headscale CLI default)

function validateHubStateEnvelope(
  raw: unknown,
):
  | { readonly ok: true; readonly envelope: HubStateEnvelope }
  | { readonly ok: false; readonly status: number; readonly error: string; readonly message?: string | undefined } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, status: 400, error: 'invalid_envelope', message: 'envelope must be a JSON object.' };
  }
  const rec = raw as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (FORBIDDEN_RECORD_KEYS.has(key) || !HUB_STATE_ENVELOPE_ALLOWED_KEYS.has(key)) {
      return { ok: false, status: 400, error: 'invalid_envelope', message: `Unsupported envelope field "${key}".` };
    }
  }
  const alg = typeof rec['alg'] === 'string' ? rec['alg'].trim() : '';
  if (!alg || alg.length > 64 || /[\x00-\x1f\x7f\s]/.test(alg)) {
    return { ok: false, status: 400, error: 'invalid_envelope_alg' };
  }
  const ivB64u = typeof rec['ivB64u'] === 'string' ? rec['ivB64u'].trim() : '';
  if (!ivB64u || ivB64u.length > 64) {
    return { ok: false, status: 400, error: 'invalid_envelope_iv' };
  }
  const ciphertextB64u = typeof rec['ciphertextB64u'] === 'string' ? rec['ciphertextB64u'].trim() : '';
  if (!ciphertextB64u) {
    return { ok: false, status: 400, error: 'invalid_envelope_ciphertext' };
  }
  let ivBytes: Buffer;
  let ctBytes: Buffer;
  try {
    ivBytes = base64UrlDecode(ivB64u);
    ctBytes = base64UrlDecode(ciphertextB64u);
  } catch {
    return { ok: false, status: 400, error: 'invalid_envelope_encoding' };
  }
  if (ivBytes.byteLength < 1 || ivBytes.byteLength > 48) {
    return { ok: false, status: 400, error: 'invalid_envelope_iv' };
  }
  if (ctBytes.byteLength < 1 || ctBytes.byteLength > HUB_STATE_MAX_CIPHERTEXT_BYTES) {
    return {
      ok: false,
      status: 413,
      error: 'hub_state_ciphertext_too_large',
      message: `Decoded ciphertext must not exceed ${HUB_STATE_MAX_CIPHERTEXT_BYTES} bytes.`,
    };
  }
  const rawWrapped = rec['wrappedKeys'];
  if (!rawWrapped || typeof rawWrapped !== 'object' || Array.isArray(rawWrapped)) {
    return { ok: false, status: 400, error: 'invalid_wrapped_keys' };
  }
  const wrappedEntries = Object.entries(rawWrapped as Record<string, unknown>);
  if (wrappedEntries.length > HUB_STATE_MAX_WRAPPED_KEYS) {
    return {
      ok: false,
      status: 400,
      error: 'too_many_wrapped_keys',
      message: `wrappedKeys cannot exceed ${HUB_STATE_MAX_WRAPPED_KEYS} entries.`,
    };
  }
  // Use a plain object (never Object.create(null)) because Firestore rejects null-prototype maps.
  const wrappedKeys: Record<string, string> = {};
  for (const [k, v] of wrappedEntries) {
    if (FORBIDDEN_RECORD_KEYS.has(k) || k.length < 1 || k.length > 128 || /[\x00-\x1f\x7f\s]/.test(k)) {
      return { ok: false, status: 400, error: 'invalid_wrapped_keys' };
    }
    if (typeof v !== 'string' || v.length < 1 || v.length > 2048 || /[\x00-\x1f\x7f]/.test(v)) {
      return { ok: false, status: 400, error: 'invalid_wrapped_keys' };
    }
    wrappedKeys[k] = v;
  }
  let aad: string | undefined;
  if (rec['aad'] !== undefined) {
    if (typeof rec['aad'] !== 'string' || rec['aad'].length > 4096 || /[\x00-\x1f\x7f]/.test(rec['aad'])) {
      return { ok: false, status: 400, error: 'invalid_envelope_aad' };
    }
    aad = rec['aad'];
  }
  return {
    ok: true,
    envelope: {
      alg,
      ivB64u,
      ciphertextB64u,
      wrappedKeys,
      ...(aad !== undefined ? { aad } : {}),
    },
  };
}

function validateHubMetricsMap(raw: unknown): Record<string, number> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length === 0 || entries.length > HUB_METRICS_MAX_KEYS) return null;
  const out: Record<string, number> = {};
  for (const [k, v] of entries) {
    if (FORBIDDEN_RECORD_KEYS.has(k) || !HUB_METRICS_KEY_REGEX.test(k)) return null;
    if (typeof v !== 'number' || !Number.isFinite(v)) return null;
    out[k] = v;
  }
  return out;
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': String(Buffer.byteLength(payload, 'utf8')),
    ...extraHeaders,
  });
  res.end(payload);
}

function sendHtml(
  res: ServerResponse,
  status: number,
  html: string,
  formAction = "'self'",
  extraHeaders?: Record<string, string>,
): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}`,
    'content-length': String(Buffer.byteLength(html, 'utf8')),
    ...extraHeaders,
  });
  res.end(html);
}

function parseCookieHeader(header: string | undefined): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!header) return cookies;
  for (const part of header.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (name) cookies.set(name, val);
  }
  return cookies;
}

function formatOAuthCookie(name: string, value: string, isHttps: boolean): string {
  const attrs = ['Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${OAUTH_SESSION_TTL_SEC}`];
  if (isHttps) attrs.push('Secure');
  return `${name}=${value}; ${attrs.join('; ')}`;
}

function isValidLoopbackRedirectUri(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:') return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase();
    return host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
  } catch {
    return false;
  }
}

function parseMaxAgeSeconds(cacheControl: string | null): number {
  if (!cacheControl) return 3600;
  const m = /max-age=(\d+)/i.exec(cacheControl);
  if (!m || !m[1]) return 3600;
  const parsed = Number(m[1]);
  if (!Number.isFinite(parsed) || parsed <= 0) return 3600;
  return Math.min(86_400, Math.max(60, Math.floor(parsed)));
}

function clampPositiveInt(raw: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < min || raw > max) return fallback;
  return Math.floor(raw);
}

export interface AuthBrokerServerOptions {
  readonly config: BrokerEnvConfig;
  readonly store: BrokerDataStore;
  readonly signer: BrokerKeySigner;
  readonly internalAuth?: InternalAuthHeaderProvider | undefined;
}

export class AuthBrokerHandler {
  readonly #config: BrokerEnvConfig;
  readonly #store: BrokerDataStore;
  readonly #signer: BrokerKeySigner;
  readonly #internalAuth: InternalAuthHeaderProvider | undefined;
  readonly #fetchImpl: typeof fetch;
  readonly #relayOrigin: string;
  readonly #relayWsOrigin: string;
  readonly #headscaleUrl: string | undefined;
  readonly #headscaleKeyResolver: HeadscaleApiKeyResolver;
  readonly #startedAtMs = Date.now();

  #deviceCodeFailureState = { windowStartMs: 0, count: 0 };
  #googleJwksCache: { readonly keys: readonly GoogleJwksKey[]; readonly expiresAtMs: number } | null = null;
  readonly #lastRelayMetricBucketByOwner = new Map<string, number>();

  constructor(opts: AuthBrokerServerOptions) {
    this.#config = opts.config;
    this.#store = opts.store;
    this.#signer = opts.signer;
    this.#internalAuth = opts.internalAuth;
    this.#fetchImpl = opts.config.fetchImpl ?? globalThis.fetch;
    this.#relayOrigin = normalizeOrigin(opts.config.relayPublicOrigin);
    this.#relayWsOrigin = toWsOrigin(this.#relayOrigin);
    this.#headscaleUrl = validateHeadscaleUrl(opts.config.headscaleUrl);
    this.#headscaleKeyResolver = new HeadscaleApiKeyResolver({
      staticApiKey: opts.config.headscaleApiKey,
      secretName: opts.config.headscaleApiKeySecretName,
      fetchImpl: this.#fetchImpl,
    });
  }

  #resolveBrokerOrigin(req: IncomingMessage): string {
    if (this.#config.brokerPublicOrigin?.trim()) {
      return normalizeOrigin(this.#config.brokerPublicOrigin);
    }
    const host = getHeaderValue(req.headers, 'host') || '127.0.0.1:8080';
    const fwdProto = getHeaderValue(req.headers, 'x-forwarded-proto').split(',')[0]?.trim().toLowerCase();
    const isLoopback = host.startsWith('127.0.0.1') || host.startsWith('localhost') || host.startsWith('[::1]');
    const proto = fwdProto === 'https' || fwdProto === 'http' ? fwdProto : isLoopback ? 'http' : 'https';
    return normalizeOrigin(`${proto}://${host}`);
  }

  async #buildJwksResponse(brokerOrigin: string): Promise<BrokerJwksResponse> {
    const { all } = await this.#signer.getKeys(false);
    const keys: BrokerPublicJwk[] = all.map((k) => ({
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      kid: k.kid,
      x: k.publicJwkX,
      publicKeyPem: k.publicKeyPem,
      status: k.status,
      createdAt: new Date(k.createdAtMs).toISOString(),
    }));
    return {
      schemaVersion: 1,
      brokerUrl: brokerOrigin,
      relayOrigin: this.#relayOrigin,
      keys,
    };
  }

  async #getGoogleJwks(forceRefresh = false): Promise<readonly GoogleJwksKey[]> {
    const nowMs = Date.now();
    if (!forceRefresh && this.#googleJwksCache && this.#googleJwksCache.expiresAtMs > nowMs) {
      return this.#googleJwksCache.keys;
    }
    const jwksUrl = this.#config.googleJwksUrl?.trim() || DEFAULT_GOOGLE_JWKS_URL;
    const resp = await this.#fetchImpl(jwksUrl, {
      method: 'GET',
      headers: { accept: 'application/json' },
    });
    if (!resp.ok) {
      throw new Error(`Failed to fetch Google JWKS (HTTP ${resp.status}).`);
    }
    const body = (await resp.json()) as { keys?: GoogleJwksKey[] };
    if (!body || !Array.isArray(body.keys)) {
      throw new Error('Malformed Google JWKS payload.');
    }
    const maxAgeSec = parseMaxAgeSeconds(resp.headers.get('cache-control'));
    this.#googleJwksCache = { keys: body.keys, expiresAtMs: nowMs + maxAgeSec * 1000 };
    return body.keys;
  }

  async #signCanonicalBase64Url(kid: string, payload: unknown): Promise<string> {
    const bytes = Buffer.from(canonicalJson(payload), 'utf8');
    const sig = await this.#signer.signEd25519(kid, bytes);
    return base64UrlEncode(sig);
  }

  async #signTicket(prefix: string, kid: string, payload: RelayConnectTicketPayload | SwarmConnectTicketPayload): Promise<string> {
    const payloadBytes = Buffer.from(canonicalJson(payload), 'utf8');
    const sig = await this.#signer.signEd25519(kid, payloadBytes);
    return `${prefix}${base64UrlEncode(payloadBytes)}.${base64UrlEncode(sig)}`;
  }

  async #authenticateWithAttestation(
    req: IncomingMessage,
    url: URL,
    brokerOrigin: string,
    bodyBytes: Buffer,
    attestation: GoogleOidcBrokerAttestation,
    opts?: { readonly enforceEdgeAllowlist?: boolean | undefined },
  ): Promise<
    | { readonly ok: true; readonly attestation: GoogleOidcBrokerAttestation; readonly brokerOrigin: string }
    | { readonly ok: false; readonly status: number; readonly body: unknown }
  > {
    let { byKid } = await this.#signer.getKeys(false);
    let attCheck = verifyPresentedBrokerAttestation({
      attestation,
      expectedBrokerUrl: brokerOrigin,
      brokerKeysByKid: byKid,
    });
    if (!attCheck.valid && attCheck.reason?.startsWith('Unknown brokerKeyId')) {
      ({ byKid } = await this.#signer.getKeys(true));
      attCheck = verifyPresentedBrokerAttestation({
        attestation,
        expectedBrokerUrl: brokerOrigin,
        brokerKeysByKid: byKid,
      });
    }
    if (!attCheck.valid) {
      return { ok: false, status: 401, body: { error: 'invalid_attestation', message: attCheck.reason } };
    }

    const popCheck = await verifyHttpPopRequest({
      method: req.method ?? 'GET',
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: req.headers,
      bodyBytes,
      targetHostId: brokerOrigin,
      expectedPeerHostId: attestation.deviceHostId,
      peerPublicKeyPem: attestation.devicePublicKeyPem,
      consumeNonce: (peer, nonce, now) => this.#store.consumePopNonce(peer, nonce, now),
    });
    if (!popCheck.valid) {
      return { ok: false, status: popCheck.status ?? 401, body: { error: 'invalid_pop', message: popCheck.reason } };
    }

    const revoked = await this.#store.getRevocation(attestation.deviceHostId);
    if (revoked) {
      return {
        ok: false,
        status: 403,
        body: { error: 'device_revoked', deviceHostId: attestation.deviceHostId, reason: revoked.reason },
      };
    }

    if (opts?.enforceEdgeAllowlist !== false) {
      const allowlistDecision = evaluateBrokerEdgeAllowlist(attestation.principal, this.#config);
      if (!allowlistDecision.allowed) {
        return {
          ok: false,
          status: 403,
          body: {
            error: 'broker_allowlist_denied',
            message: 'This Google account is not authorized by the broker edge allowlist.',
          },
        };
      }
    }

    return { ok: true, attestation, brokerOrigin };
  }

  #decodeAttestationHeader(
    req: IncomingMessage,
  ):
    | { readonly present: false }
    | { readonly present: true; readonly ok: true; readonly attestation: GoogleOidcBrokerAttestation }
    | { readonly present: true; readonly ok: false; readonly status: number; readonly error: string } {
    const attHeader = getHeaderValue(req.headers, POP_HEADER_ATTESTATION);
    if (!attHeader) return { present: false };
    if (attHeader.length > MAX_ATTESTATION_HEADER_BYTES) {
      return { present: true, ok: false, status: 400, error: 'attestation_header_too_large' };
    }
    try {
      const parsed = JSON.parse(base64UrlDecode(attHeader).toString('utf8')) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { present: true, ok: false, status: 400, error: 'invalid_attestation_header' };
      }
      return { present: true, ok: true, attestation: parsed as GoogleOidcBrokerAttestation };
    } catch {
      return { present: true, ok: false, status: 400, error: 'invalid_attestation_header' };
    }
  }

  async #authenticateEmptyBodyRequest(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<{ readonly attestation: GoogleOidcBrokerAttestation; readonly ownerIss: string; readonly ownerSub: string } | null> {
    const decoded = this.#decodeAttestationHeader(req);
    if (!decoded.present) {
      sendJson(res, 401, { ok: false, error: 'missing_attestation_header' });
      return null;
    }
    if (!decoded.ok) {
      sendJson(res, decoded.status, { ok: false, error: decoded.error });
      return null;
    }
    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, Buffer.alloc(0), decoded.attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return null;
    }
    return {
      attestation: auth.attestation,
      ownerIss: canonicalizeIssuer(auth.attestation.principal.iss),
      ownerSub: auth.attestation.principal.sub,
    };
  }

  async #authenticateJsonBodyRequest(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
    maxBytes: number,
    opts?: { readonly allowEmptyBody?: boolean | undefined },
  ): Promise<{
    readonly attestation: GoogleOidcBrokerAttestation;
    readonly ownerIss: string;
    readonly ownerSub: string;
    readonly body: Record<string, unknown>;
  } | null> {
    const bodyRes = await readBoundedNodeRequestBody(req, maxBytes);
    if (!bodyRes.ok) {
      sendJson(res, 413, { ok: false, error: 'payload_too_large' });
      return null;
    }
    let body: Record<string, unknown> = {};
    if (bodyRes.bytes.byteLength === 0) {
      if (!opts?.allowEmptyBody) {
        sendJson(res, 400, { ok: false, error: 'invalid_json' });
        return null;
      }
    } else {
      try {
        const parsed = JSON.parse(bodyRes.bytes.toString('utf8')) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          sendJson(res, 400, { ok: false, error: 'invalid_json' });
          return null;
        }
        body = parsed as Record<string, unknown>;
      } catch {
        sendJson(res, 400, { ok: false, error: 'invalid_json' });
        return null;
      }
    }

    let attestation: GoogleOidcBrokerAttestation | undefined;
    const headerDecoded = this.#decodeAttestationHeader(req);
    if (headerDecoded.present) {
      if (!headerDecoded.ok) {
        sendJson(res, headerDecoded.status, { ok: false, error: headerDecoded.error });
        return null;
      }
      attestation = headerDecoded.attestation;
    } else if (body['attestation'] && typeof body['attestation'] === 'object' && !Array.isArray(body['attestation'])) {
      attestation = body['attestation'] as GoogleOidcBrokerAttestation;
    }
    if (!attestation) {
      sendJson(res, 401, { ok: false, error: 'missing_attestation' });
      return null;
    }

    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, bodyRes.bytes, attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return null;
    }
    return {
      attestation: auth.attestation,
      ownerIss: canonicalizeIssuer(auth.attestation.principal.iss),
      ownerSub: auth.attestation.principal.sub,
      body,
    };
  }

  async #callRelayInternal(
    path: string,
    opts: { readonly method: 'GET' | 'POST'; readonly body?: unknown | undefined; readonly timeoutMs: number },
  ): Promise<
    | { readonly ok: true; readonly data: Record<string, unknown> }
    | { readonly ok: false; readonly status: number; readonly error: string }
  > {
    const relayInternalUrl = this.#config.relayInternalUrl?.trim();
    if (!relayInternalUrl) {
      return { ok: false, status: 503, error: 'relay_internal_url_not_configured' };
    }
    try {
      const endpoint = `${relayInternalUrl.replace(/\/+$/, '')}${path}`;
      const headers: Record<string, string> = { accept: 'application/json' };
      let serializedBody: string | undefined;
      if (opts.body !== undefined) {
        headers['content-type'] = 'application/json; charset=utf-8';
        serializedBody = JSON.stringify(opts.body);
      }
      if (this.#internalAuth) {
        headers['authorization'] = await this.#internalAuth.getAuthorizationHeader(relayInternalUrl);
      }
      const resp = await this.#fetchImpl(endpoint, {
        method: opts.method,
        headers,
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
        redirect: 'manual',
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
      if (!resp.ok) {
        const mappedStatus = resp.status >= 400 && resp.status < 500 ? resp.status : 502;
        return { ok: false, status: mappedStatus, error: `relay_http_${resp.status}` };
      }
      const data = (await resp.json()) as unknown;
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        return { ok: false, status: 502, error: 'relay_invalid_json' };
      }
      return { ok: true, data: data as Record<string, unknown> };
    } catch (err) {
      return {
        ok: false,
        status: 502,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const brokerOrigin = this.#resolveBrokerOrigin(req);
      const url = new URL(req.url || '/', brokerOrigin);
      const { pathname } = url;
      const method = (req.method ?? 'GET').toUpperCase();

      if (pathname === '/health' && method === 'GET') {
        const { active } = await this.#signer.getKeys(false);
        sendJson(res, 200, {
          ok: true,
          service: 'ag-remote-broker',
          channel: this.#config.channel,
          version: GCP_BROKER_VERSION,
          activeKeyId: active.kid,
          relayOrigin: this.#relayOrigin,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (pathname === '/.well-known/ag-broker-jwks.json' && method === 'GET') {
        const jwks = await this.#buildJwksResponse(brokerOrigin);
        sendJson(res, 200, jwks, { 'cache-control': 'public, max-age=300' });
        return;
      }

      if (pathname === '/v1/auth/start' && method === 'POST') {
        await this.#handleAuthStart(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/auth/authorize' && (method === 'GET' || method === 'POST')) {
        await this.#handleAuthAuthorize(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/auth/device' && (method === 'GET' || method === 'POST')) {
        await this.#handleAuthDevice(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/auth/callback' && method === 'GET') {
        await this.#handleAuthCallback(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/auth/poll' && method === 'POST') {
        await this.#handleAuthPoll(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/hosts/register' && method === 'POST') {
        await this.#handleHostRegister(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/hosts/discover' && method === 'POST') {
        await this.#handleHostDiscover(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/relay/ticket' && method === 'POST') {
        await this.#handleRelayTicket(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/swarm/ticket' && method === 'POST') {
        await this.#handleSwarmTicket(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/swarms' && method === 'POST') {
        await this.#handleSwarmRegistryPublish(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/swarms' && method === 'GET') {
        await this.#handleSwarmRegistryList(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/devices/revoke' && method === 'POST') {
        await this.#handleDeviceRevoke(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/revocations' && method === 'GET') {
        await this.#handleGetRevocations(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/status' && method === 'GET') {
        await this.#handleGetStatus(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/relay/disconnect' && method === 'POST') {
        await this.#handleRelayDisconnect(req, res, url, brokerOrigin);
        return;
      }
      const deleteHostMatch = method === 'DELETE' ? /^\/v1\/hosts\/([^/]+)$/.exec(pathname) : null;
      if (deleteHostMatch) {
        await this.#handleDeleteHost(req, res, url, brokerOrigin, deleteHostMatch[1]!);
        return;
      }
      if (pathname === '/v1/revocations/remove' && method === 'POST') {
        await this.#handleRemoveRevocation(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/swarms/prune' && method === 'POST') {
        await this.#handlePruneSwarm(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/hub-state' && method === 'GET') {
        await this.#handleGetHubState(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/hub-state' && method === 'PUT') {
        await this.#handlePutHubState(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/metrics' && method === 'GET') {
        await this.#handleGetMetrics(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/metrics' && method === 'POST') {
        await this.#handlePostMetrics(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/headscale/overview' && method === 'GET') {
        await this.#handleHeadscaleOverview(req, res, url, brokerOrigin);
        return;
      }
      const hsExpireNodeMatch = method === 'POST' ? /^\/v1\/headscale\/nodes\/([^/]+)\/expire$/.exec(pathname) : null;
      if (hsExpireNodeMatch) {
        await this.#handleHeadscaleNodeExpire(req, res, url, brokerOrigin, hsExpireNodeMatch[1]!);
        return;
      }
      const hsDeleteNodeMatch = method === 'DELETE' ? /^\/v1\/headscale\/nodes\/([^/]+)$/.exec(pathname) : null;
      if (hsDeleteNodeMatch) {
        await this.#handleHeadscaleNodeDelete(req, res, url, brokerOrigin, hsDeleteNodeMatch[1]!);
        return;
      }
      const hsRouteMatch = method === 'POST' ? /^\/v1\/headscale\/routes\/([^/]+)\/(enable|disable)$/.exec(pathname) : null;
      if (hsRouteMatch) {
        await this.#handleHeadscaleRouteToggle(
          req,
          res,
          url,
          brokerOrigin,
          hsRouteMatch[1]!,
          hsRouteMatch[2]! as 'enable' | 'disable',
        );
        return;
      }
      if (pathname === '/v1/headscale/preauthkeys' && method === 'POST') {
        await this.#handleHeadscaleCreatePreAuthKey(req, res, url, brokerOrigin);
        return;
      }
      if (pathname === '/v1/headscale/preauthkeys/expire' && method === 'POST') {
        await this.#handleHeadscaleExpirePreAuthKey(req, res, url, brokerOrigin);
        return;
      }

      sendJson(res, 404, { error: 'not_found', path: pathname });
    } catch (err) {
      console.error('[AuthBroker] Unexpected error:', err);
      sendJson(res, 500, { error: 'internal_error', message: 'Internal broker error.' });
    }
  }

  async #handleAuthStart(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: AuthStartRequest;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as AuthStartRequest;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }

    const flowKind: AuthFlowKind | null =
      body?.flowKind === 'desktop_pkce' || body?.flowKind === 'cli_device' ? body.flowKind : null;
    if (!flowKind) {
      sendJson(res, 400, { error: 'invalid_flow_kind', message: 'Expected desktop_pkce or cli_device.' });
      return;
    }
    if (typeof body.hostId !== 'string' || !HOST_ID_REGEX.test(body.hostId)) {
      sendJson(res, 400, { error: 'invalid_host_id' });
      return;
    }
    if (typeof body.publicKeyPem !== 'string' || !body.publicKeyPem.trim()) {
      sendJson(res, 400, { error: 'invalid_public_key' });
      return;
    }

    let derivedHostId: string;
    try {
      derivedHostId = deriveHostIdFromPem(body.publicKeyPem);
    } catch {
      sendJson(res, 400, { error: 'invalid_public_key', message: 'Expected valid Ed25519 SPKI PEM.' });
      return;
    }
    if (derivedHostId !== body.hostId) {
      sendJson(res, 400, { error: 'host_id_mismatch', message: 'hostId does not match publicKeyPem.' });
      return;
    }

    if (body.loopbackRedirectUri !== undefined) {
      if (
        flowKind !== 'desktop_pkce' ||
        typeof body.loopbackRedirectUri !== 'string' ||
        body.loopbackRedirectUri.length > 512 ||
        !isValidLoopbackRedirectUri(body.loopbackRedirectUri)
      ) {
        sendJson(res, 400, {
          error: 'invalid_loopback_redirect',
          message: 'loopbackRedirectUri must be an <=512 char http://127.0.0.1 or http://localhost URI for desktop_pkce.',
        });
        return;
      }
    }

    const pop = await verifyHttpPopRequest({
      method: 'POST',
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: req.headers,
      bodyBytes: bodyRes.bytes,
      targetHostId: brokerOrigin,
      expectedPeerHostId: body.hostId,
      peerPublicKeyPem: body.publicKeyPem,
      consumeNonce: (peer, nonce, now) => this.#store.consumePopNonce(peer, nonce, now),
    });
    if (!pop.valid) {
      sendJson(res, pop.status ?? 401, { error: 'invalid_pop', message: pop.reason });
      return;
    }

    const revoked = await this.#store.getRevocation(body.hostId);
    if (revoked) {
      sendJson(res, 403, { error: 'device_revoked', deviceHostId: body.hostId, reason: revoked.reason });
      return;
    }

    const nowMs = Date.now();
    const pendingCounts = await this.#store.countPendingOAuthSessions(body.hostId, nowMs);
    if (pendingCounts.total >= MAX_ACTIVE_OAUTH_SESSIONS) {
      sendJson(res, 429, { error: 'too_many_pending_sessions', message: 'Broker auth queue temporarily full; retry shortly.' });
      return;
    }
    if (pendingCounts.forHost >= MAX_PENDING_SESSIONS_PER_HOST) {
      sendJson(res, 429, { error: 'too_many_host_auth_sessions', message: 'Too many pending auth sessions for this hostId.' });
      return;
    }

    const expiresAtMs = nowMs + OAUTH_SESSION_TTL_SEC * 1000;
    const sessionId = generateRandomHex(16);
    const pkceVerifier = generatePkceVerifier();
    const state = generateRandomBase64Url(24);
    const userCode = flowKind === 'cli_device' ? generateHumanUserCode() : null;

    await this.#store.createOAuthSession({
      sessionId,
      flowKind,
      userCode,
      hostId: body.hostId,
      publicKeyPem: body.publicKeyPem,
      pkceVerifier,
      state,
      loopbackRedirectUri: body.loopbackRedirectUri ?? null,
      csrfTokenSha256: null,
      oauthBindSha256: null,
      status: 'pending',
      attestationJson: null,
      errorMessage: null,
      expiresAtMs,
    });

    const responsePayload: AuthStartResponse =
      flowKind === 'desktop_pkce'
        ? {
            sessionId,
            flowKind,
            authUrl: `${brokerOrigin}/v1/auth/authorize?session=${encodeURIComponent(sessionId)}`,
            expiresAt: new Date(expiresAtMs).toISOString(),
            pollIntervalSec: 2,
          }
        : {
            sessionId,
            flowKind,
            authUrl: `${brokerOrigin}/v1/auth/device`,
            verificationUri: `${brokerOrigin}/v1/auth/device`,
            verificationUriComplete: `${brokerOrigin}/v1/auth/device?user_code=${encodeURIComponent(userCode!)}`,
            userCode: userCode!,
            expiresAt: new Date(expiresAtMs).toISOString(),
            pollIntervalSec: 3,
          };

    sendJson(res, 200, responsePayload);
  }

  async #sendGoogleAuthRedirect(
    res: ServerResponse,
    session: OAuthSessionRecord,
    brokerOrigin: string,
  ): Promise<void> {
    const clientId = this.#config.googleClientId?.trim();
    const clientSecret = this.#config.googleClientSecret?.trim();
    if (!clientId || !clientSecret) {
      sendJson(res, 503, {
        error: 'broker_not_configured',
        message: 'GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be configured via GCP Secret Manager.',
      });
      return;
    }

    const codeChallenge = computePkceChallengeS256(session.pkceVerifier);
    const googleAuthUrl = new URL(this.#config.googleAuthUrl?.trim() || DEFAULT_GOOGLE_AUTH_URL);
    googleAuthUrl.searchParams.set('client_id', clientId);
    googleAuthUrl.searchParams.set('redirect_uri', `${brokerOrigin}/v1/auth/callback`);
    googleAuthUrl.searchParams.set('response_type', 'code');
    googleAuthUrl.searchParams.set('scope', GOOGLE_OAUTH_SCOPE);
    googleAuthUrl.searchParams.set('state', session.state);
    googleAuthUrl.searchParams.set('code_challenge', codeChallenge);
    googleAuthUrl.searchParams.set('code_challenge_method', 'S256');
    googleAuthUrl.searchParams.set('prompt', 'select_account');

    const bindToken = generateRandomBase64Url(24);
    const bindSha256 = sha256Hex(bindToken);
    await this.#store.updateOAuthSessionFields(
      session.sessionId,
      { oauthBindSha256: bindSha256 },
      'pending',
    );

    const isHttps = brokerOrigin.startsWith('https://');
    res.writeHead(302, {
      location: googleAuthUrl.toString(),
      'cache-control': 'no-store',
      'set-cookie': formatOAuthCookie('__Host-ag_oauth_bind', bindToken, isHttps),
    });
    res.end();
  }

  async #handleAuthAuthorize(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const isHttps = brokerOrigin.startsWith('https://');

    if (method === 'GET') {
      const sessionId = url.searchParams.get('session')?.trim() ?? '';
      if (!sessionId) {
        sendHtml(res, 400, this.#renderPage('Invalid Request', 'Missing session parameter.'));
        return;
      }
      const session = await this.#store.getOAuthSession(sessionId);
      if (!session || session.status !== 'pending' || session.expiresAtMs <= Date.now()) {
        sendHtml(
          res,
          410,
          this.#renderPage('Session Expired', 'This sign-in session is invalid or has expired. Restart login from your terminal.'),
        );
        return;
      }
      const csrfToken = generateRandomBase64Url(24);
      await this.#store.updateOAuthSessionFields(
        session.sessionId,
        { csrfTokenSha256: sha256Hex(csrfToken) },
        'pending',
      );
      const keyFingerprint = sha256Hex(session.publicKeyPem)
        .slice(0, 32)
        .replace(/(.{4})/g, '$1:')
        .replace(/:$/, '');
      sendHtml(
        res,
        200,
        this.#renderAuthorizeConfirmPage(session.sessionId, session.hostId, keyFingerprint, csrfToken),
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', csrfToken, isHttps) },
      );
      return;
    }

    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    const ct = getHeaderValue(req.headers, 'content-type').toLowerCase();
    let sessionId = '';
    let csrfToken = '';
    if (ct.includes('application/json')) {
      try {
        const parsed = JSON.parse(bodyRes.bytes.toString('utf8')) as { session?: string; csrf_token?: string };
        sessionId = parsed.session?.trim() ?? '';
        csrfToken = parsed.csrf_token?.trim() ?? '';
      } catch {
        sendJson(res, 400, { error: 'invalid_json' });
        return;
      }
    } else {
      const params = new URLSearchParams(bodyRes.bytes.toString('utf8'));
      sessionId = params.get('session')?.trim() ?? '';
      csrfToken = params.get('csrf_token')?.trim() ?? '';
    }

    if (!sessionId) {
      sendHtml(res, 400, this.#renderPage('Invalid Request', 'Missing session parameter.'));
      return;
    }
    const cookies = parseCookieHeader(req.headers.cookie);
    const csrfCookie = cookies.get('__Host-ag_oauth_csrf') ?? '';
    const session = await this.#store.getOAuthSession(sessionId);
    if (!session || session.status !== 'pending' || session.expiresAtMs <= Date.now()) {
      sendHtml(
        res,
        410,
        this.#renderPage('Session Expired', 'This sign-in session is invalid or has expired. Restart login from your terminal.'),
      );
      return;
    }

    const csrfHex = csrfToken ? sha256Hex(csrfToken) : '';
    if (
      !csrfToken ||
      !csrfCookie ||
      !session.csrfTokenSha256 ||
      !constantTimeEqualStrings(csrfToken, csrfCookie) ||
      !constantTimeEqualStrings(csrfHex, session.csrfTokenSha256)
    ) {
      sendHtml(
        res,
        403,
        this.#renderPage('Request Rejected', 'Invalid or missing CSRF confirmation token. Reload the confirmation page and try again.'),
      );
      return;
    }

    await this.#store.updateOAuthSessionFields(session.sessionId, { csrfTokenSha256: null }, 'pending');
    await this.#sendGoogleAuthRedirect(res, session, brokerOrigin);
  }

  #recordDeviceCodeFailure(nowMs: number): boolean {
    if (nowMs - this.#deviceCodeFailureState.windowStartMs > DEVICE_CODE_FAILURE_WINDOW_MS) {
      this.#deviceCodeFailureState = { windowStartMs: nowMs, count: 1 };
      return false;
    }
    this.#deviceCodeFailureState.count += 1;
    return this.#deviceCodeFailureState.count > MAX_DEVICE_CODE_FAILURES_PER_WINDOW;
  }

  async #handleAuthDevice(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const isHttps = brokerOrigin.startsWith('https://');

    if (method === 'GET') {
      const prefill = normalizeUserCode(url.searchParams.get('user_code') ?? '') ?? '';
      const csrfToken = generateRandomBase64Url(24);
      sendHtml(res, 200, this.#renderDeviceCodePage(prefill, undefined, csrfToken), DEVICE_FORM_ACTION_CSP, {
        'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', csrfToken, isHttps),
      });
      return;
    }

    const nowMs = Date.now();
    if (
      nowMs - this.#deviceCodeFailureState.windowStartMs <= DEVICE_CODE_FAILURE_WINDOW_MS &&
      this.#deviceCodeFailureState.count >= MAX_DEVICE_CODE_FAILURES_PER_WINDOW
    ) {
      sendJson(res, 429, { error: 'too_many_attempts', message: 'Too many device code attempts; retry later.' });
      return;
    }

    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    const ct = getHeaderValue(req.headers, 'content-type').toLowerCase();
    let rawCode = '';
    let csrfToken = '';
    if (ct.includes('application/json')) {
      try {
        const parsed = JSON.parse(bodyRes.bytes.toString('utf8')) as {
          user_code?: string;
          userCode?: string;
          csrf_token?: string;
        };
        rawCode = parsed.user_code ?? parsed.userCode ?? '';
        csrfToken = parsed.csrf_token?.trim() ?? '';
      } catch {
        sendJson(res, 400, { error: 'invalid_json' });
        return;
      }
    } else {
      const params = new URLSearchParams(bodyRes.bytes.toString('utf8'));
      rawCode = params.get('user_code') ?? params.get('userCode') ?? '';
      csrfToken = params.get('csrf_token')?.trim() ?? '';
    }

    const cookies = parseCookieHeader(req.headers.cookie);
    const csrfCookie = cookies.get('__Host-ag_oauth_csrf') ?? '';
    if (!csrfToken || !csrfCookie || !constantTimeEqualStrings(csrfToken, csrfCookie)) {
      if (ct.includes('application/json')) {
        sendJson(res, 403, { error: 'csrf_failed', message: 'Missing or invalid CSRF confirmation token.' });
        return;
      }
      const nextCsrf = generateRandomBase64Url(24);
      sendHtml(
        res,
        403,
        this.#renderDeviceCodePage('', 'Session verification expired. Submit the code again.', nextCsrf),
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', nextCsrf, isHttps) },
      );
      return;
    }

    const normalized = normalizeUserCode(rawCode);
    if (!normalized) {
      if (this.#recordDeviceCodeFailure(nowMs)) {
        sendJson(res, 429, { error: 'too_many_attempts' });
        return;
      }
      if (ct.includes('application/json')) {
        sendJson(res, 400, { error: 'invalid_user_code', message: 'Enter the 8-character code shown in your CLI.' });
        return;
      }
      const nextCsrf = generateRandomBase64Url(24);
      sendHtml(
        res,
        400,
        this.#renderDeviceCodePage('', 'Invalid code format. Enter the 8-character code shown in your CLI (e.g. ABCD-EFGH).', nextCsrf),
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', nextCsrf, isHttps) },
      );
      return;
    }

    const session = await this.#store.getOAuthSessionByUserCode(normalized);
    if (!session || session.status !== 'pending' || session.expiresAtMs <= nowMs) {
      if (this.#recordDeviceCodeFailure(nowMs)) {
        sendJson(res, 429, { error: 'too_many_attempts' });
        return;
      }
      if (ct.includes('application/json')) {
        sendJson(res, 404, { error: 'session_expired_or_not_found' });
        return;
      }
      const nextCsrf = generateRandomBase64Url(24);
      sendHtml(
        res,
        404,
        this.#renderDeviceCodePage('', 'That code was not found or has expired. Generate a new code from your CLI.', nextCsrf),
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', nextCsrf, isHttps) },
      );
      return;
    }

    this.#deviceCodeFailureState = { windowStartMs: 0, count: 0 };
    await this.#sendGoogleAuthRedirect(res, session, brokerOrigin);
  }

  async #handleAuthCallback(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const state = url.searchParams.get('state')?.trim() ?? '';
    const code = url.searchParams.get('code')?.trim() ?? '';
    const oauthError = url.searchParams.get('error')?.trim() ?? '';

    if (!state) {
      sendHtml(res, 400, this.#renderPage('Invalid Callback', 'Missing OAuth state parameter.'));
      return;
    }

    const nowMs = Date.now();
    const session = await this.#store.getOAuthSessionByState(state);
    if (!session || session.status !== 'pending' || session.expiresAtMs <= nowMs) {
      sendHtml(res, 410, this.#renderPage('Sign-In Expired', 'This sign-in session is invalid, already completed, or expired.'));
      return;
    }

    const cookies = parseCookieHeader(req.headers.cookie);
    const bindCookie = cookies.get('__Host-ag_oauth_bind') ?? '';
    const bindHex = bindCookie ? sha256Hex(bindCookie) : '';
    if (!bindCookie || !session.oauthBindSha256 || !constantTimeEqualStrings(bindHex, session.oauthBindSha256)) {
      sendHtml(
        res,
        403,
        this.#renderPage(
          'Session Binding Failed',
          'Browser OAuth session binding cookie is missing or mismatched. Restart login from the same browser session.',
        ),
      );
      return;
    }

    const claimed = await this.#store.claimOAuthSessionForExchange(session.sessionId, nowMs);
    if (!claimed) {
      sendHtml(res, 410, this.#renderPage('Sign-In Expired', 'This sign-in session is already being completed or expired.'));
      return;
    }

    const failSession = async (errorMessage: string, status: number, title: string, body: string) => {
      await this.#store.updateOAuthSessionFields(
        session.sessionId,
        { status: 'failed', pkceVerifier: '', attestationJson: null, errorMessage },
        'exchanging',
      );
      sendHtml(res, status, this.#renderPage(title, body));
    };

    if (oauthError) {
      await failSession(`google_oauth_error:${oauthError}`, 400, 'Sign-In Cancelled', `Google sign-in returned error: ${oauthError}`);
      return;
    }
    if (!code) {
      await failSession('missing_authorization_code', 400, 'Sign-In Failed', 'Missing authorization code from Google.');
      return;
    }

    const clientId = this.#config.googleClientId?.trim();
    const clientSecret = this.#config.googleClientSecret?.trim();
    if (!clientId || !clientSecret) {
      await failSession('broker_misconfigured', 503, 'Broker Misconfigured', 'OAuth client credentials are not configured.');
      return;
    }

    if (await this.#store.getRevocation(session.hostId)) {
      await failSession('device_revoked', 403, 'Device Revoked', 'This device has been revoked and cannot be attested.');
      return;
    }

    const tokenEndpoint = this.#config.googleTokenUrl?.trim() || DEFAULT_GOOGLE_TOKEN_URL;
    const form = new URLSearchParams();
    form.set('client_id', clientId);
    form.set('client_secret', clientSecret);
    form.set('code', code);
    form.set('code_verifier', session.pkceVerifier);
    form.set('redirect_uri', `${brokerOrigin}/v1/auth/callback`);
    form.set('grant_type', 'authorization_code');

    const tokenResp = await this.#fetchImpl(tokenEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: form.toString(),
    });
    if (!tokenResp.ok) {
      await failSession(
        `token_exchange_failed:${tokenResp.status}`,
        502,
        'Sign-In Failed',
        `Google token exchange failed (HTTP ${tokenResp.status}).`,
      );
      return;
    }

    // Strict Zero-Token-Custody: extract ONLY id_token and discard access/refresh tokens immediately!
    const tokenJson = (await tokenResp.json()) as { id_token?: unknown };
    const idToken = typeof tokenJson?.id_token === 'string' ? tokenJson.id_token : '';
    if (!idToken) {
      await failSession('missing_id_token', 502, 'Sign-In Failed', 'Google token response omitted id_token.');
      return;
    }

    let jwks = await this.#getGoogleJwks(false);
    let verified = verifyGoogleIdToken({ idToken, expectedClientId: clientId, jwks });
    if (!verified.valid && verified.unknownKid) {
      jwks = await this.#getGoogleJwks(true);
      verified = verifyGoogleIdToken({ idToken, expectedClientId: clientId, jwks });
    }
    if (!verified.valid || !verified.principal) {
      const reason = verified.reason ?? 'invalid_id_token';
      await failSession(reason, 403, 'Identity Verification Rejected', reason);
      return;
    }

    const allowlistDecision = evaluateBrokerEdgeAllowlist(verified.principal, this.#config);
    if (!allowlistDecision.allowed) {
      await failSession(
        allowlistDecision.reason ?? 'broker_allowlist_denied',
        403,
        'Account Not Authorized',
        'This Google account is not authorized to sign in through this broker. Contact the broker operator if you expect access.',
      );
      return;
    }

    const { active } = await this.#signer.getKeys(false);
    const issuedNowMs = Date.now();
    const ttlSec = clampPositiveInt(this.#config.attestationTtlSec, DEFAULT_ATTESTATION_TTL_SEC, 60, 31_536_000);
    const revocationEpoch = await this.#store.countRevocations();
    const unsignedAtt: Omit<GoogleOidcBrokerAttestation, 'brokerSignature' | 'deviceSignature'> = {
      schemaVersion: 1,
      provider: 'google-oidc-broker',
      attestationId: randomUUID(),
      brokerUrl: brokerOrigin,
      brokerKeyId: active.kid,
      brokerPublicKeyPem: active.publicKeyPem,
      deviceHostId: session.hostId,
      devicePublicKeyPem: session.publicKeyPem,
      principal: verified.principal,
      issuedAt: new Date(issuedNowMs).toISOString(),
      expiresAt: new Date(issuedNowMs + ttlSec * 1000).toISOString(),
      revocationEpoch,
    };
    const brokerSignature = await this.#signCanonicalBase64Url(
      active.kid,
      buildBrokerAttestationSigningPayload(unsignedAtt),
    );
    const attestation: GoogleOidcBrokerAttestation = {
      ...unsignedAtt,
      deviceSignature: '',
      brokerSignature,
    };

    await this.#store.updateOAuthSessionFields(
      session.sessionId,
      {
        status: 'completed',
        pkceVerifier: '',
        attestationJson: JSON.stringify(attestation),
        errorMessage: null,
      },
      'exchanging',
    );

    await this.#store.upsertAttestedDevice({
      deviceHostId: session.hostId,
      ownerIss: canonicalizeIssuer(verified.principal.iss),
      ownerSub: verified.principal.sub,
      ownerEmail: verified.principal.email ?? null,
      publicKeyPem: session.publicKeyPem,
      lastSeenAtMs: issuedNowMs,
    });

    if (session.loopbackRedirectUri && isValidLoopbackRedirectUri(session.loopbackRedirectUri)) {
      const target = new URL(session.loopbackRedirectUri);
      target.searchParams.set('session', session.sessionId);
      target.searchParams.set('status', 'ok');
      res.writeHead(302, { location: target.toString(), 'cache-control': 'no-store' });
      res.end();
      return;
    }

    const identityLabel = verified.principal.email ?? verified.principal.sub;
    sendHtml(
      res,
      200,
      this.#renderPage(
        'Device Authenticated',
        `Signed in as ${identityLabel} for device ${session.hostId}. You may close this tab and return to your terminal.`,
      ),
    );
  }

  async #handleAuthPoll(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: AuthPollRequest;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as AuthPollRequest;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    const sessionId = typeof body?.sessionId === 'string' ? body.sessionId.trim() : '';
    if (!sessionId) {
      sendJson(res, 400, { error: 'missing_session_id' });
      return;
    }

    const session = await this.#store.getOAuthSession(sessionId);
    if (!session) {
      sendJson(res, 404, { status: 'not_found', error: 'oauth_session_not_found' });
      return;
    }

    const pop = await verifyHttpPopRequest({
      method: 'POST',
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: req.headers,
      bodyBytes: bodyRes.bytes,
      targetHostId: brokerOrigin,
      expectedPeerHostId: session.hostId,
      peerPublicKeyPem: session.publicKeyPem,
      consumeNonce: (peer, nonce, now) => this.#store.consumePopNonce(peer, nonce, now),
    });
    if (!pop.valid) {
      sendJson(res, pop.status ?? 401, { error: 'invalid_pop', message: pop.reason });
      return;
    }

    const revoked = await this.#store.getRevocation(session.hostId);
    if (revoked) {
      sendJson(res, 403, { error: 'device_revoked', deviceHostId: session.hostId, reason: revoked.reason });
      return;
    }

    if (session.status === 'consumed') {
      sendJson(res, 410, { status: 'consumed', error: 'oauth_session_already_consumed' });
      return;
    }
    if (session.expiresAtMs <= Date.now() && session.status === 'pending') {
      sendJson(res, 410, { status: 'expired', error: 'oauth_session_expired' });
      return;
    }
    if (session.status === 'failed') {
      sendJson(res, 400, { status: 'failed', error: session.errorMessage ?? 'oauth_failed' });
      return;
    }
    if (session.status === 'pending' || session.status === 'exchanging') {
      sendJson(res, 202, { status: 'pending', expiresAt: new Date(session.expiresAtMs).toISOString() });
      return;
    }
    if (!session.attestationJson) {
      sendJson(res, 500, { status: 'failed', error: 'missing_attestation' });
      return;
    }

    const consumed = await this.#store.updateOAuthSessionFields(
      session.sessionId,
      { status: 'consumed', attestationJson: null },
      'completed',
    );
    if (!consumed) {
      sendJson(res, 410, { status: 'consumed', error: 'oauth_session_already_consumed' });
      return;
    }

    const attestation = JSON.parse(session.attestationJson) as GoogleOidcBrokerAttestation;
    const jwks = await this.#buildJwksResponse(brokerOrigin);
    sendJson(res, 200, { status: 'completed', attestation, jwks });
  }

  async #handleHostRegister(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: HostRegisterRequest;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as HostRegisterRequest;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    if (!body?.attestation) {
      sendJson(res, 400, { error: 'missing_attestation' });
      return;
    }

    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, bodyRes.bytes, body.attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return;
    }

    const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';
    if (!displayName || displayName.length > 128) {
      sendJson(res, 400, { error: 'invalid_display_name' });
      return;
    }

    const autoEnrollMaxMode = body.autoEnrollMaxMode ?? 'sandbox_auto';
    if (autoEnrollMaxMode !== 'bridged' && autoEnrollMaxMode !== 'sandbox_auto') {
      sendJson(res, 400, {
        error: 'invalid_auto_enroll_max_mode',
        message: 'autoEnrollMaxMode must be bridged or sandbox_auto (turbo always requires local step-up).',
      });
      return;
    }

    const allowedIdentities = validateAllowedIdentities(body.allowedIdentities);
    if (allowedIdentities === null) {
      sendJson(res, 400, { error: 'invalid_allowed_identities' });
      return;
    }
    const transports = validateTransports(body.transports);
    if (transports === null) {
      sendJson(res, 400, { error: 'invalid_transports' });
      return;
    }
    const supportedInterfaces = validateSupportedInterfaces(body.supportedInterfaces);
    if (supportedInterfaces === null) {
      sendJson(res, 400, { error: 'invalid_supported_interfaces' });
      return;
    }
    let a2aVersion: string | undefined;
    if (body.a2aVersion !== undefined) {
      if (typeof body.a2aVersion !== 'string') {
        sendJson(res, 400, { error: 'invalid_a2a_version' });
        return;
      }
      const trimmedA2a = body.a2aVersion.trim();
      if (!A2A_PROTOCOL_VERSION_RE.test(trimmedA2a)) {
        sendJson(res, 400, { error: 'invalid_a2a_version', message: 'a2aVersion must be a 1.x A2A version (e.g. 1.0).' });
        return;
      }
      a2aVersion = trimmedA2a;
    }
    let version: string | undefined;
    if (body.version !== undefined) {
      if (typeof body.version !== 'string') {
        sendJson(res, 400, { error: 'invalid_version' });
        return;
      }
      const trimmedVer = body.version.trim();
      if (!HOST_VERSION_REGEX.test(trimmedVer)) {
        sendJson(res, 400, { error: 'invalid_version' });
        return;
      }
      version = trimmedVer;
    }
    const encryptionPublicKeyPem = validateEncryptionPublicKeyPem(body.encryptionPublicKeyPem);
    if (encryptionPublicKeyPem === null) {
      sendJson(res, 400, { error: 'invalid_encryption_public_key_pem' });
      return;
    }

    const nowMs = Date.now();
    await this.#store.upsertHost({
      hostId: auth.attestation.deviceHostId,
      ownerIss: canonicalizeIssuer(auth.attestation.principal.iss),
      ownerSub: auth.attestation.principal.sub,
      ownerEmail: auth.attestation.principal.email ?? null,
      displayName,
      publicKeyPem: auth.attestation.devicePublicKeyPem,
      encryptionPublicKeyPem: encryptionPublicKeyPem ?? null,
      allowedIdentities,
      transports,
      ...(supportedInterfaces !== undefined ? { supportedInterfaces } : {}),
      ...(a2aVersion !== undefined ? { a2aVersion } : {}),
      ...(version !== undefined ? { version } : {}),
      autoEnrollMaxMode,
      lastSeenAtMs: nowMs,
      revoked: false,
    });

    const relayEndpoint = `${this.#relayWsOrigin}/v1/relay/ws?hostId=${auth.attestation.deviceHostId}`;
    sendJson(res, 200, {
      registered: true,
      hostId: auth.attestation.deviceHostId,
      relayEndpoint,
      lastSeenAt: new Date(nowMs).toISOString(),
    });
  }

  async #handleHostDiscover(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: { attestation?: GoogleOidcBrokerAttestation };
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as { attestation?: GoogleOidcBrokerAttestation };
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    if (!body?.attestation) {
      sendJson(res, 400, { error: 'missing_attestation' });
      return;
    }

    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, bodyRes.bytes, body.attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return;
    }

    const rows = await this.#store.listActiveHosts();
    const matched: DiscoveredHostEntry[] = [];
    for (const row of rows) {
      if (await this.#store.getRevocation(row.hostId)) continue;
      if (!matchPrincipalAgainstHost(auth.attestation.principal, row.ownerIss, row.ownerSub, row.allowedIdentities)) {
        continue;
      }
      matched.push({
        hostId: row.hostId,
        displayName: row.displayName,
        publicKeyPem: row.publicKeyPem,
        ...(row.encryptionPublicKeyPem ? { encryptionPublicKeyPem: row.encryptionPublicKeyPem } : {}),
        ownerIss: row.ownerIss,
        ownerSub: row.ownerSub,
        ...(row.ownerEmail ? { ownerEmail: row.ownerEmail } : {}),
        autoEnrollMaxMode: row.autoEnrollMaxMode,
        transports: row.transports,
        ...(row.supportedInterfaces && row.supportedInterfaces.length > 0
          ? { supportedInterfaces: row.supportedInterfaces }
          : {}),
        ...(row.a2aVersion ? { a2aVersion: row.a2aVersion } : {}),
        ...(row.version ? { version: row.version } : {}),
        relayEndpoint: `${this.#relayWsOrigin}/v1/relay/ws?hostId=${row.hostId}`,
        lastSeenAt: new Date(row.lastSeenAtMs).toISOString(),
      });
    }

    sendJson(res, 200, { hosts: matched });
  }

  async #handleRelayTicket(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: RelayTicketRequest;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as RelayTicketRequest;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    if (!body?.attestation) {
      sendJson(res, 400, { error: 'missing_attestation' });
      return;
    }
    if (typeof body.targetHostId !== 'string' || !HOST_ID_REGEX.test(body.targetHostId)) {
      sendJson(res, 400, { error: 'invalid_target_host_id' });
      return;
    }
    if (body.role !== 'host' && body.role !== 'caller') {
      sendJson(res, 400, { error: 'invalid_role', message: 'role must be host or caller.' });
      return;
    }

    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, bodyRes.bytes, body.attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return;
    }

    const targetRevoked = await this.#store.getRevocation(body.targetHostId);
    if (targetRevoked) {
      sendJson(res, 403, { error: 'device_revoked', deviceHostId: body.targetHostId, reason: targetRevoked.reason });
      return;
    }

    const callerHostId = auth.attestation.deviceHostId;
    if (body.role === 'host') {
      if (callerHostId !== body.targetHostId) {
        sendJson(res, 403, {
          error: 'host_role_mismatch',
          message: 'Host ticket requires callerHostId === targetHostId.',
        });
        return;
      }
    } else {
      const targetHost = await this.#store.getHost(body.targetHostId);
      if (!targetHost || targetHost.revoked) {
        sendJson(res, 404, { error: 'host_not_found', targetHostId: body.targetHostId });
        return;
      }
      if (
        !matchPrincipalAgainstHost(
          auth.attestation.principal,
          targetHost.ownerIss,
          targetHost.ownerSub,
          targetHost.allowedIdentities,
        )
      ) {
        sendJson(res, 403, { error: 'not_authorized_for_host', targetHostId: body.targetHostId });
        return;
      }
    }

    const { active } = await this.#signer.getKeys(false);
    const nowSec = Math.floor(Date.now() / 1000);
    const ticketTtlSec = clampPositiveInt(this.#config.relayTicketTtlSec, DEFAULT_RELAY_TICKET_TTL_SEC, 10, 300);
    const expSec = nowSec + ticketTtlSec;
    const ticket = await this.#signTicket(RELAY_TICKET_PREFIX, active.kid, {
      v: 1,
      jti: generateRandomHex(16),
      kid: active.kid,
      role: body.role,
      targetHostId: body.targetHostId,
      peerHostId: callerHostId,
      relayOrigin: this.#relayOrigin,
      iat: nowSec,
      exp: expSec,
    });

    const payload: RelayTicketResponse = {
      ticket,
      relayOrigin: this.#relayOrigin,
      wsUrl: `${this.#relayWsOrigin}/v1/relay/ws?hostId=${body.targetHostId}&role=${body.role}&ticket=${encodeURIComponent(ticket)}`,
      role: body.role,
      targetHostId: body.targetHostId,
      peerHostId: callerHostId,
      expiresAt: new Date(expSec * 1000).toISOString(),
    };
    sendJson(res, 200, payload);
  }

  async #handleSwarmTicket(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: SwarmTicketRequest;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as SwarmTicketRequest;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    if (!body?.attestation) {
      sendJson(res, 400, { error: 'missing_attestation' });
      return;
    }
    if (typeof body.swarmId !== 'string' || !SWARM_ID_REGEX.test(body.swarmId.trim())) {
      sendJson(res, 400, { error: 'invalid_swarm_id' });
      return;
    }
    const swarmId = body.swarmId.trim();

    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, bodyRes.bytes, body.attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return;
    }

    const callerHostId = auth.attestation.deviceHostId;
    const ownerIss = canonicalizeIssuer(auth.attestation.principal.iss);
    const ownerSub = auth.attestation.principal.sub;
    const boardScope = deriveSwarmBoardScope(ownerIss, ownerSub, swarmId);

    await this.#store.upsertSwarmScope(ownerSub, boardScope, Date.now());

    const allowedHosts = Array.isArray(body.allowedHosts)
      ? [
          ...new Set(
            body.allowedHosts
              .filter((h): h is string => typeof h === 'string' && HOST_ID_REGEX.test(h))
              .slice(0, 64),
          ),
        ]
      : undefined;

    const { active } = await this.#signer.getKeys(false);
    const nowSec = Math.floor(Date.now() / 1000);
    const ticketTtlSec = clampPositiveInt(this.#config.relayTicketTtlSec, DEFAULT_RELAY_TICKET_TTL_SEC, 10, 300);
    const expSec = nowSec + ticketTtlSec;

    const ticket = await this.#signTicket(SWARM_TICKET_PREFIX, active.kid, {
      v: 1,
      jti: generateRandomHex(16),
      kid: active.kid,
      swarmId,
      boardScope,
      ownerIss,
      ownerSub,
      peerHostId: callerHostId,
      relayOrigin: this.#relayOrigin,
      ...(allowedHosts && allowedHosts.length > 0 ? { allowedHosts } : {}),
      iat: nowSec,
      exp: expSec,
    });

    const encodedSwarm = encodeURIComponent(swarmId);
    const payload: SwarmTicketResponse = {
      ticket,
      relayOrigin: this.#relayOrigin,
      swarmId,
      boardScope,
      wsUrl: `${this.#relayWsOrigin}/v1/swarm/${encodedSwarm}/ws?ticket=${encodeURIComponent(ticket)}`,
      postsUrl: `${this.#relayOrigin}/v1/swarm/${encodedSwarm}/posts`,
      peerHostId: callerHostId,
      expiresAt: new Date(expSec * 1000).toISOString(),
    };
    sendJson(res, 200, payload);
  }

  async #handleSwarmRegistryPublish(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, SWARM_REGISTRY_MAX_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: SwarmRegistryPublishRequest;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as SwarmRegistryPublishRequest;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    if (!body?.attestation) {
      sendJson(res, 400, { error: 'missing_attestation' });
      return;
    }
    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, bodyRes.bytes, body.attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return;
    }

    const incoming = validateSwarmRegistryEntry(body.entry);
    if (!incoming) {
      sendJson(res, 400, { error: 'invalid_swarm_registry_entry' });
      return;
    }

    const ownerIss = canonicalizeIssuer(auth.attestation.principal.iss);
    const ownerSub = auth.attestation.principal.sub;
    const nowMs = Date.now();
    const existingEntry = await this.#store.getSwarmRegistryEntry(ownerIss, ownerSub, incoming.swarmId, nowMs);

    let merged: SwarmRegistryEntry = {
      ...incoming,
      updatedAt: new Date(nowMs).toISOString(),
    };

    if (existingEntry) {
      const mergedChannels = [...new Set([...existingEntry.channels, ...incoming.channels])].slice(0, 16);
      const mergedParticipants = [
        ...new Set([...existingEntry.participantHostIds, ...incoming.participantHostIds]),
      ].slice(0, 128);
      const mergedWrapped: Record<string, WrappedSwarmBoardKey> = Object.create(null) as Record<
        string,
        WrappedSwarmBoardKey
      >;
      for (const [k, v] of Object.entries(existingEntry.wrappedKeys)) {
        if (!FORBIDDEN_RECORD_KEYS.has(k)) mergedWrapped[k] = v;
      }
      for (const [k, v] of Object.entries(incoming.wrappedKeys)) {
        if (!FORBIDDEN_RECORD_KEYS.has(k)) mergedWrapped[k] = v;
      }
      if (Object.keys(mergedWrapped).length > SWARM_REGISTRY_MAX_WRAPPED_KEYS) {
        sendJson(res, 400, {
          error: 'too_many_wrapped_keys',
          message: `Swarm wrappedKeys cannot exceed ${SWARM_REGISTRY_MAX_WRAPPED_KEYS} recipients.`,
        });
        return;
      }
      const mergedHeadSeq =
        existingEntry.headSeq !== undefined || incoming.headSeq !== undefined
          ? Math.max(existingEntry.headSeq ?? 0, incoming.headSeq ?? 0)
          : undefined;
      const resolvedTitle = incoming.title ?? existingEntry.title;
      const resolvedTargetHostId = incoming.targetHostId ?? existingEntry.targetHostId;
      const resolvedFingerprint = incoming.certFingerprintSha256 ?? existingEntry.certFingerprintSha256;
      const resolvedTlsMode = incoming.tlsMode ?? existingEntry.tlsMode;

      merged = {
        schemaVersion: 1,
        swarmId: incoming.swarmId,
        ...(resolvedTitle !== undefined ? { title: resolvedTitle } : {}),
        creatorHostId: existingEntry.creatorHostId,
        backend: incoming.backend,
        endpointUrl: incoming.endpointUrl,
        ...(resolvedTargetHostId !== undefined ? { targetHostId: resolvedTargetHostId } : {}),
        ...(resolvedFingerprint !== undefined ? { certFingerprintSha256: resolvedFingerprint } : {}),
        ...(resolvedTlsMode !== undefined ? { tlsMode: resolvedTlsMode } : {}),
        channels: mergedChannels,
        participantHostIds: mergedParticipants,
        wrappedKeys: mergedWrapped,
        ...(mergedHeadSeq !== undefined ? { headSeq: mergedHeadSeq } : {}),
        createdAt: existingEntry.createdAt,
        updatedAt: new Date(nowMs).toISOString(),
      };
    } else {
      const activeCount = await this.#store.countActiveSwarmRegistryEntries(ownerIss, ownerSub, nowMs);
      if (activeCount >= SWARM_REGISTRY_MAX_PER_OWNER) {
        sendJson(res, 429, {
          error: 'swarm_registry_limit_exceeded',
          message: `Maximum active swarms per owner (${SWARM_REGISTRY_MAX_PER_OWNER}) exceeded.`,
        });
        return;
      }
    }

    if (Buffer.byteLength(JSON.stringify(merged), 'utf8') > SWARM_REGISTRY_MAX_BODY_BYTES) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }

    await this.#store.upsertSwarmRegistryEntry(ownerIss, ownerSub, merged, nowMs);
    sendJson(res, 200, { published: true, entry: merged });
  }

  async #handleSwarmRegistryList(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const attHeader = getHeaderValue(req.headers, POP_HEADER_ATTESTATION);
    if (!attHeader) {
      sendJson(res, 401, { error: 'missing_attestation_header' });
      return;
    }
    let attestation: GoogleOidcBrokerAttestation;
    try {
      attestation = JSON.parse(base64UrlDecode(attHeader).toString('utf8')) as GoogleOidcBrokerAttestation;
    } catch {
      sendJson(res, 400, { error: 'invalid_attestation_header' });
      return;
    }

    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, Buffer.alloc(0), attestation);
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return;
    }

    const ownerIss = canonicalizeIssuer(auth.attestation.principal.iss);
    const ownerSub = auth.attestation.principal.sub;
    const rawEntries = await this.#store.listSwarmRegistryEntries(ownerIss, ownerSub, Date.now());
    const swarms: SwarmRegistryEntry[] = [];
    for (const raw of rawEntries) {
      const valid = validateSwarmRegistryEntry(raw);
      if (valid) swarms.push(valid);
    }

    const payload: SwarmRegistryListResponse = { swarms };
    sendJson(res, 200, payload);
  }

  async #handleDeviceRevoke(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const bodyRes = await readBoundedNodeRequestBody(req, MAX_AUTH_BODY_BYTES);
    if (!bodyRes.ok) {
      sendJson(res, 413, { error: 'payload_too_large' });
      return;
    }
    let body: DeviceRevokeRequest;
    try {
      body = JSON.parse(bodyRes.bytes.toString('utf8')) as DeviceRevokeRequest;
    } catch {
      sendJson(res, 400, { error: 'invalid_json' });
      return;
    }
    if (!body?.attestation) {
      sendJson(res, 400, { error: 'missing_attestation' });
      return;
    }
    if (typeof body.deviceHostId !== 'string' || !HOST_ID_REGEX.test(body.deviceHostId)) {
      sendJson(res, 400, { error: 'invalid_device_host_id' });
      return;
    }

    const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, bodyRes.bytes, body.attestation, {
      enforceEdgeAllowlist: false,
    });
    if (!auth.ok) {
      sendJson(res, auth.status, auth.body);
      return;
    }

    const callerSub = auth.attestation.principal.sub;
    const callerHostId = auth.attestation.deviceHostId;

    if (body.deviceHostId !== callerHostId) {
      const allowlistDecision = evaluateBrokerEdgeAllowlist(auth.attestation.principal, this.#config);
      if (!allowlistDecision.allowed) {
        sendJson(res, 403, {
          error: 'broker_allowlist_denied',
          message: 'Removed accounts may only self-revoke their own device.',
        });
        return;
      }
      const [targetHost, targetDevice] = await Promise.all([
        this.#store.getHost(body.deviceHostId),
        this.#store.getAttestedDevice(body.deviceHostId),
      ]);
      const knownOwners = new Set<string>();
      if (targetHost) knownOwners.add(targetHost.ownerSub);
      if (targetDevice) knownOwners.add(targetDevice.ownerSub);
      if (!knownOwners.has(callerSub)) {
        sendJson(res, 403, {
          error: 'forbidden',
          message: 'Target device is unknown or owned by a different account.',
        });
        return;
      }
    }

    const reason =
      typeof body.reason === 'string' && body.reason.trim()
        ? body.reason.trim().slice(0, 256)
        : 'revoked_by_owner';
    const nowMs = Date.now();

    await this.#store.upsertRevocation({
      deviceHostId: body.deviceHostId,
      ownerSub: callerSub,
      revokedBySub: callerSub,
      reason,
      revokedAtMs: nowMs,
    });
    await this.#store.markHostRevoked(body.deviceHostId);

    // Push immediate disconnect over private VPC to the COS Relay Gateway (severs BOTH HostRelay + SwarmBoard sockets!)
    let disconnectedSockets = 0;
    const relayInternalUrl = this.#config.relayInternalUrl?.trim();
    if (relayInternalUrl) {
      try {
        const endpoint = `${relayInternalUrl.replace(/\/+$/, '')}/internal/disconnect`;
        const headers: Record<string, string> = { 'content-type': 'application/json; charset=utf-8' };
        if (this.#internalAuth) {
          headers['authorization'] = await this.#internalAuth.getAuthorizationHeader(relayInternalUrl);
        }
        const pushResp = await this.#fetchImpl(endpoint, {
          method: 'POST',
          headers,
          body: JSON.stringify({ deviceHostId: body.deviceHostId, reason }),
          signal: AbortSignal.timeout(5_000),
        });
        if (pushResp.ok) {
          const data = (await pushResp.json()) as { disconnected?: number };
          if (typeof data.disconnected === 'number') {
            disconnectedSockets = data.disconnected;
          }
        }
      } catch (err) {
        console.warn('[AuthBroker] Internal disconnect push failed (revocation persisted in Firestore):', err);
      }
    }

    sendJson(res, 200, {
      revoked: true,
      deviceHostId: body.deviceHostId,
      revokedAt: new Date(nowMs).toISOString(),
      reason,
      disconnectedSockets,
    });
  }

  async #handleGetRevocations(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const attHeader = getHeaderValue(req.headers, POP_HEADER_ATTESTATION);
    const emptyBody = Buffer.alloc(0);

    let ownerSub: string;
    if (attHeader) {
      let attestation: GoogleOidcBrokerAttestation;
      try {
        attestation = JSON.parse(base64UrlDecode(attHeader).toString('utf8')) as GoogleOidcBrokerAttestation;
      } catch {
        sendJson(res, 400, { error: 'invalid_attestation_header' });
        return;
      }
      const auth = await this.#authenticateWithAttestation(req, url, brokerOrigin, emptyBody, attestation, {
        enforceEdgeAllowlist: false,
      });
      if (!auth.ok) {
        sendJson(res, auth.status, auth.body);
        return;
      }
      ownerSub = auth.attestation.principal.sub;
    } else {
      const peerHostId = getHeaderValue(req.headers, POP_HEADER_PEER_ID);
      if (!HOST_ID_REGEX.test(peerHostId)) {
        sendJson(res, 401, { error: 'invalid_peer_id' });
        return;
      }
      if (await this.#store.getRevocation(peerHostId)) {
        sendJson(res, 403, { error: 'device_revoked', deviceHostId: peerHostId });
        return;
      }
      const host = await this.#store.getHost(peerHostId);
      const record = host && !host.revoked ? host : await this.#store.getAttestedDevice(peerHostId);
      if (!record) {
        sendJson(res, 401, { error: 'unknown_device' });
        return;
      }
      const pop = await verifyHttpPopRequest({
        method: 'GET',
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: req.headers,
        bodyBytes: emptyBody,
        targetHostId: brokerOrigin,
        expectedPeerHostId: peerHostId,
        peerPublicKeyPem: record.publicKeyPem,
        consumeNonce: (peer, nonce, now) => this.#store.consumePopNonce(peer, nonce, now),
      });
      if (!pop.valid) {
        sendJson(res, pop.status ?? 401, { error: 'invalid_pop', message: pop.reason });
        return;
      }
      ownerSub = record.ownerSub;
    }

    const sinceRaw = url.searchParams.get('since')?.trim();
    let sinceMs = 0;
    if (sinceRaw) {
      const parsed = Date.parse(sinceRaw);
      if (!Number.isFinite(parsed)) {
        sendJson(res, 400, { error: 'invalid_since', message: 'Query parameter since must be ISO-8601.' });
        return;
      }
      sinceMs = parsed;
    }

    const rows = await this.#store.listRevocationsByOwnerSince(ownerSub, sinceMs);
    const revocations: RevocationRecord[] = rows.map((r) => ({
      deviceHostId: r.deviceHostId,
      revokedAt: new Date(r.revokedAtMs).toISOString(),
      reason: r.reason,
    }));
    const payload: RevocationsResponse = {
      revocations,
      serverTime: new Date().toISOString(),
    };
    sendJson(res, 200, payload);
  }

  async #handleGetStatus(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateEmptyBodyRequest(req, res, url, brokerOrigin);
    if (!auth) return;

    const { ownerIss, ownerSub, attestation } = auth;
    const ownerScopeHash = deriveOwnerScopeHash(ownerIss, ownerSub);
    const nowMs = Date.now();

    const [
      keysBundle,
      allActiveHosts,
      attestedDeviceIds,
      swarmRegistryCount,
      swarmBoardsCount,
      revocationsCount,
      pendingOauth,
      ownerSwarmScopes,
      relayCall,
    ] = await Promise.all([
      this.#signer.getKeys(false),
      this.#store.listActiveHosts(),
      this.#store.listAttestedDeviceIdsByOwner(ownerIss, ownerSub),
      this.#store.countActiveSwarmRegistryEntries(ownerIss, ownerSub, nowMs),
      this.#store.countActiveSwarmBoardsByOwner(ownerIss, ownerSub, nowMs),
      this.#store.countRevocations(),
      this.#store.countPendingOAuthSessions(attestation.deviceHostId, nowMs),
      this.#store.listSwarmScopesByOwner(ownerSub),
      this.#callRelayInternal('/internal/status', { method: 'GET', timeoutMs: RELAY_STATUS_TIMEOUT_MS }),
    ]);

    const ownerHosts = allActiveHosts.filter(
      (h) => canonicalizeIssuer(h.ownerIss) === ownerIss && h.ownerSub === ownerSub,
    );
    const ownerDeviceIds = new Set<string>([
      attestation.deviceHostId,
      ...ownerHosts.map((h) => h.hostId),
      ...attestedDeviceIds,
    ]);
    const ownerScopeSet = new Set<string>(ownerSwarmScopes);

    const liveRelayHostById = new Map<string, RelayHostTelemetry>();
    let relayPayload: Record<string, unknown>;
    if (relayCall.ok && relayCall.data['ok'] === true) {
      const rawRelay = relayCall.data as unknown as RelayInternalStatusResponse;
      const rawHosts = Array.isArray(rawRelay.hosts) ? rawRelay.hosts : [];
      const scopedRelayHosts: RelayHostTelemetry[] = [];
      for (const rh of rawHosts) {
        if (rh && typeof rh.hostId === 'string' && ownerDeviceIds.has(rh.hostId)) {
          scopedRelayHosts.push(rh);
          liveRelayHostById.set(rh.hostId, rh);
        }
      }
      const rawScopes =
        rawRelay.swarmSocketsByScope && typeof rawRelay.swarmSocketsByScope === 'object'
          ? rawRelay.swarmSocketsByScope
          : {};
      const scopedSwarmSockets: Record<string, number> = {};
      for (const [scope, count] of Object.entries(rawScopes)) {
        if (ownerScopeSet.has(scope) && typeof count === 'number') {
          scopedSwarmSockets[scope] = count;
        }
      }
      const scopedActiveHosts = scopedRelayHosts.length;
      const scopedActiveCallers = scopedRelayHosts.reduce(
        (sum, rh) => sum + (typeof rh.callerCount === 'number' && Number.isFinite(rh.callerCount) ? rh.callerCount : 0),
        0,
      );
      const scopedActiveSwarmSockets = Object.values(scopedSwarmSockets).reduce((sum, n) => sum + n, 0);
      relayPayload = {
        ...rawRelay,
        hosts: scopedRelayHosts,
        swarmSocketsByScope: scopedSwarmSockets,
        activeHosts: scopedActiveHosts,
        activeCallers: scopedActiveCallers,
        activeSwarmSockets: scopedActiveSwarmSockets,
      };

      // Deduplicated 5-minute Relay telemetry snapshot (<= 288 writes/day/owner, zero extra IAM on Relay).
      const bucketStartMs = Math.floor(nowMs / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
      if (this.#lastRelayMetricBucketByOwner.get(ownerScopeHash) !== bucketStartMs) {
        if (this.#lastRelayMetricBucketByOwner.size >= 1000) {
          this.#lastRelayMetricBucketByOwner.clear();
        }
        this.#lastRelayMetricBucketByOwner.set(ownerScopeHash, bucketStartMs);
        try {
          const c = rawRelay.counters;
          await this.#store.upsertHubMetricsBucket({
            ownerScopeHash,
            ownerIss,
            ownerSub,
            sourceKind: 'relay',
            sourceId: 'relay-gateway',
            bucketStartMs,
            metrics: {
              activeHosts: scopedActiveHosts,
              activeCallers: scopedActiveCallers,
              activeSwarmSockets: scopedActiveSwarmSockets,
              framesRelayed: Number(c?.framesRelayed ?? 0),
              bytesRelayed: Number(c?.bytesRelayed ?? 0),
              hostConnects: Number(c?.hostConnects ?? 0),
              callerConnects: Number(c?.callerConnects ?? 0),
              ticketRejects: Number(c?.ticketRejects ?? 0),
              ticketReplays: Number(c?.ticketReplays ?? 0),
              authErrors: Number(c?.authErrors ?? 0),
              memoryRssBytes: Number(rawRelay.memoryRssBytes ?? 0),
            },
            nowMs,
          });
        } catch (err) {
          console.warn('[AuthBroker] Best-effort relay metrics snapshot failed:', err);
        }
      }
    } else {
      relayPayload = {
        ok: false,
        error: relayCall.ok ? 'relay_status_unhealthy' : relayCall.error,
      };
    }

    let onlineHosts = 0;
    let staleHosts = 0;
    const hosts = [];
    for (const h of ownerHosts) {
      if (await this.#store.getRevocation(h.hostId)) continue;
      const live = liveRelayHostById.get(h.hostId);
      const online = Boolean(live);
      if (online) {
        onlineHosts += 1;
      } else if (nowMs - h.lastSeenAtMs > STALE_HOST_THRESHOLD_MS) {
        staleHosts += 1;
      }
      hosts.push({
        hostId: h.hostId,
        label: h.displayName,
        ...(h.ownerEmail ? { ownerEmail: h.ownerEmail } : {}),
        lastSeenAtMs: h.lastSeenAtMs,
        online,
        ...(live ? { connectedAtMs: live.connectedAtMs, callerCount: live.callerCount } : {}),
        ...(h.supportedInterfaces && h.supportedInterfaces.length > 0
          ? { supportedInterfaces: h.supportedInterfaces }
          : {}),
        ...(h.a2aVersion ? { a2aVersion: h.a2aVersion } : {}),
        ...(h.version ? { version: h.version } : {}),
      });
    }

    const keyCheck = this.#headscaleUrl
      ? await this.#headscaleKeyResolver.resolve()
      : null;
    const headscaleConfigured = Boolean(this.#headscaleUrl && keyCheck?.ok);
    sendJson(res, 200, {
      ok: true,
      broker: {
        service: 'auth-broker',
        channel: this.#config.channel,
        version: GCP_BROKER_VERSION,
        activeKeyId: keysBundle.active.kid,
        relayOrigin: this.#relayOrigin,
        uptimeSec: Math.max(0, Math.floor((nowMs - this.#startedAtMs) / 1000)),
        startedAtMs: this.#startedAtMs,
        memoryRssBytes: process.memoryUsage().rss,
        allowedEmails: [...parseEdgeAllowlistCsv(this.#config.allowedEmails)].sort(),
        allowedDomains: [...parseEdgeAllowlistCsv(this.#config.allowedDomains, { stripTrailingDots: true })].sort(),
        timestamp: new Date(nowMs).toISOString(),
      },
      jwksKeys: keysBundle.all.map((k) => ({
        kid: k.kid,
        kty: 'OKP' as const,
        crv: 'Ed25519' as const,
        active: k.status === 'active',
        status: k.status,
      })),
      counts: {
        registeredHosts: hosts.length,
        onlineHosts,
        staleHosts,
        attestedDevices: attestedDeviceIds.length,
        swarmRegistry: swarmRegistryCount,
        swarmBoards: swarmBoardsCount,
        revocations: revocationsCount,
        pendingOauthSessions: pendingOauth.total,
      },
      hosts,
      relay: relayPayload,
      headscaleConfigured,
      ...(this.#headscaleUrl ? { headscaleUrl: this.#headscaleUrl } : {}),
    });
  }

  async #handleRelayDisconnect(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES);
    if (!auth) return;

    const hostId = typeof auth.body['hostId'] === 'string' ? auth.body['hostId'].trim() : '';
    if (!HOST_ID_REGEX.test(hostId)) {
      sendJson(res, 400, { ok: false, error: 'invalid_host_id' });
      return;
    }
    let connIdHex: string | undefined;
    if (auth.body['connIdHex'] !== undefined) {
      if (typeof auth.body['connIdHex'] !== 'string' || !CONN_ID_HEX_REGEX.test(auth.body['connIdHex'].trim().toLowerCase())) {
        sendJson(res, 400, { ok: false, error: 'invalid_conn_id_hex' });
        return;
      }
      connIdHex = auth.body['connIdHex'].trim().toLowerCase();
    }
    const reason =
      typeof auth.body['reason'] === 'string' && auth.body['reason'].trim()
        ? truncateWsCloseReason(auth.body['reason'].trim(), 123)
        : 'disconnected_by_owner';

    if (hostId !== auth.attestation.deviceHostId) {
      const [targetHost, targetDevice] = await Promise.all([
        this.#store.getHost(hostId),
        this.#store.getAttestedDevice(hostId),
      ]);
      const ownedByCaller =
        (targetHost && canonicalizeIssuer(targetHost.ownerIss) === auth.ownerIss && targetHost.ownerSub === auth.ownerSub) ||
        (targetDevice && canonicalizeIssuer(targetDevice.ownerIss) === auth.ownerIss && targetDevice.ownerSub === auth.ownerSub);
      if (!ownedByCaller) {
        sendJson(res, 403, { ok: false, error: 'forbidden', message: 'Target host is unknown or owned by a different account.' });
        return;
      }
    }

    const result = await this.#callRelayInternal('/internal/disconnect', {
      method: 'POST',
      body: {
        deviceHostId: hostId,
        ...(connIdHex !== undefined ? { connIdHex } : {}),
        reason,
        revoked: false,
      },
      timeoutMs: RELAY_DISCONNECT_TIMEOUT_MS,
    });
    if (!result.ok) {
      sendJson(res, result.status, { ok: false, error: result.error });
      return;
    }
    sendJson(res, 200, {
      ok: true,
      hostId,
      ...(connIdHex !== undefined ? { connIdHex } : {}),
      disconnected: Number(result.data['disconnected'] ?? 0),
      relayDisconnected: Number(result.data['relayDisconnected'] ?? 0),
      swarmDisconnected: Number(result.data['swarmDisconnected'] ?? 0),
    });
  }

  async #handleDeleteHost(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
    rawHostId: string,
  ): Promise<void> {
    const auth = await this.#authenticateEmptyBodyRequest(req, res, url, brokerOrigin);
    if (!auth) return;

    let hostId: string;
    try {
      hostId = decodeURIComponent(rawHostId).trim();
    } catch {
      sendJson(res, 400, { ok: false, error: 'invalid_host_id' });
      return;
    }
    if (!HOST_ID_REGEX.test(hostId)) {
      sendJson(res, 400, { ok: false, error: 'invalid_host_id' });
      return;
    }
    const host = await this.#store.getHost(hostId);
    if (!host) {
      sendJson(res, 404, { ok: false, error: 'host_not_found' });
      return;
    }
    if (canonicalizeIssuer(host.ownerIss) !== auth.ownerIss || host.ownerSub !== auth.ownerSub) {
      sendJson(res, 403, { ok: false, error: 'forbidden', message: 'Host is owned by a different account.' });
      return;
    }
    await this.#store.deleteHost(hostId);
    sendJson(res, 200, { ok: true, deleted: true, hostId });
  }

  async #handleRemoveRevocation(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES);
    if (!auth) return;

    const targetId = typeof auth.body['targetId'] === 'string' ? auth.body['targetId'].trim() : '';
    if (!HOST_ID_REGEX.test(targetId)) {
      sendJson(res, 400, { ok: false, error: 'invalid_target_id' });
      return;
    }
    const revocation = await this.#store.getRevocation(targetId);
    if (!revocation) {
      sendJson(res, 404, { ok: false, error: 'revocation_not_found' });
      return;
    }
    if (revocation.ownerSub !== auth.ownerSub) {
      sendJson(res, 403, { ok: false, error: 'forbidden', message: 'Revocation is owned by a different account.' });
      return;
    }
    const [host, device] = await Promise.all([
      this.#store.getHost(targetId),
      this.#store.getAttestedDevice(targetId),
    ]);
    if (
      (host && (canonicalizeIssuer(host.ownerIss) !== auth.ownerIss || host.ownerSub !== auth.ownerSub)) ||
      (device && (canonicalizeIssuer(device.ownerIss) !== auth.ownerIss || device.ownerSub !== auth.ownerSub))
    ) {
      sendJson(res, 403, { ok: false, error: 'forbidden', message: 'Revocation is owned by a different account.' });
      return;
    }

    await this.#store.deleteRevocation(targetId);
    if (host && host.revoked) {
      await this.#store.clearHostRevoked(targetId);
    }
    sendJson(res, 200, { ok: true, removed: true, targetId });
  }

  async #handlePruneSwarm(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES);
    if (!auth) return;

    const swarmId = typeof auth.body['swarmId'] === 'string' ? auth.body['swarmId'].trim() : '';
    if (!SWARM_ID_REGEX.test(swarmId) || swarmId.includes('..')) {
      sendJson(res, 400, { ok: false, error: 'invalid_swarm_id' });
      return;
    }
    const boardScope = deriveSwarmBoardScope(auth.ownerIss, auth.ownerSub, swarmId);
    const boardMeta = await this.#store.getSwarmBoardMeta(boardScope);
    if (
      boardMeta &&
      (canonicalizeIssuer(boardMeta.ownerIss) !== auth.ownerIss || boardMeta.ownerSub !== auth.ownerSub)
    ) {
      sendJson(res, 403, { ok: false, error: 'forbidden', message: 'Swarm board is owned by a different account.' });
      return;
    }

    const [deletedRegistry, boardRes] = await Promise.all([
      this.#store.deleteSwarmRegistryEntry(auth.ownerIss, auth.ownerSub, swarmId),
      this.#store.deleteSwarmBoard(boardScope),
    ]);
    await this.#store.deleteSwarmScope(auth.ownerSub, boardScope);

    if (
      !deletedRegistry &&
      !boardRes.deletedBoard &&
      boardRes.deletedPosts === 0 &&
      boardRes.deletedMembers === 0 &&
      boardRes.deletedIdempotency === 0
    ) {
      sendJson(res, 404, { ok: false, error: 'swarm_not_found' });
      return;
    }
    sendJson(res, 200, {
      ok: true,
      swarmId,
      boardScope,
      deletedRegistry,
      ...boardRes,
    });
  }

  async #handleGetHubState(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateEmptyBodyRequest(req, res, url, brokerOrigin);
    if (!auth) return;

    const ownerScopeHash = deriveOwnerScopeHash(auth.ownerIss, auth.ownerSub);
    const state = await this.#store.getHubState(ownerScopeHash);
    if (!state) {
      sendJson(res, 200, { exists: false, revision: 0 });
      return;
    }
    sendJson(res, 200, {
      exists: true,
      revision: state.revision,
      updatedAtMs: state.updatedAtMs,
      updatedByHostId: state.updatedByHostId,
      envelope: state.envelope,
    });
  }

  async #handlePutHubState(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, HUB_STATE_MAX_BODY_BYTES);
    if (!auth) return;

    const expectedRevision = auth.body['expectedRevision'];
    if (typeof expectedRevision !== 'number' || !Number.isSafeInteger(expectedRevision) || expectedRevision < 0) {
      sendJson(res, 400, { ok: false, error: 'invalid_expected_revision' });
      return;
    }
    const updatedByHostId =
      typeof auth.body['updatedByHostId'] === 'string' ? auth.body['updatedByHostId'].trim() : '';
    if (!HOST_ID_REGEX.test(updatedByHostId) || updatedByHostId !== auth.attestation.deviceHostId) {
      sendJson(res, 403, {
        ok: false,
        error: 'updated_by_host_mismatch',
        message: 'updatedByHostId must match the authenticated deviceHostId.',
      });
      return;
    }
    const envCheck = validateHubStateEnvelope(auth.body['envelope']);
    if (!envCheck.ok) {
      sendJson(res, envCheck.status, {
        ok: false,
        error: envCheck.error,
        ...(envCheck.message ? { message: envCheck.message } : {}),
      });
      return;
    }

    const ownerScopeHash = deriveOwnerScopeHash(auth.ownerIss, auth.ownerSub);
    const result = await this.#store.putHubState({
      ownerScopeHash,
      ownerIss: auth.ownerIss,
      ownerSub: auth.ownerSub,
      expectedRevision,
      updatedByHostId,
      envelope: envCheck.envelope,
      nowMs: Date.now(),
    });
    if (!result.ok) {
      sendJson(res, 409, {
        ok: false,
        error: 'HUB_STATE_CONFLICT',
        currentRevision: result.currentRevision,
        ...(result.updatedAtMs !== undefined ? { updatedAtMs: result.updatedAtMs } : {}),
        ...(result.updatedByHostId !== undefined ? { updatedByHostId: result.updatedByHostId } : {}),
        ...(result.envelope !== undefined ? { envelope: result.envelope } : {}),
      });
      return;
    }
    sendJson(res, 200, {
      ok: true,
      revision: result.revision,
      updatedAtMs: result.updatedAtMs,
    });
  }

  async #handlePostMetrics(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES);
    if (!auth) return;

    const rawKind = auth.body['sourceKind'];
    if (rawKind !== 'local_hub' && rawKind !== 'relay') {
      sendJson(res, 400, { ok: false, error: 'invalid_source_kind', message: 'Expected local_hub or relay.' });
      return;
    }
    const sourceKind: HubMetricsSourceKind = rawKind;
    const sourceId = typeof auth.body['sourceId'] === 'string' ? auth.body['sourceId'].trim() : '';
    if (!HUB_METRICS_SOURCE_ID_REGEX.test(sourceId)) {
      sendJson(res, 400, { ok: false, error: 'invalid_source_id' });
      return;
    }
    const nowMs = Date.now();
    const rawBucket = auth.body['bucketStartMs'];
    let targetMs = nowMs;
    if (rawBucket !== undefined) {
      if (typeof rawBucket !== 'number' || !Number.isFinite(rawBucket)) {
        sendJson(res, 400, { ok: false, error: 'invalid_bucket_start_ms' });
        return;
      }
      if (rawBucket < nowMs - HUB_METRICS_TTL_MS || rawBucket > nowMs + HUB_METRICS_BUCKET_MS) {
        sendJson(res, 400, { ok: false, error: 'bucket_start_out_of_range' });
        return;
      }
      targetMs = rawBucket;
    }
    const bucketStartMs = Math.floor(targetMs / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
    const metrics = validateHubMetricsMap(auth.body['metrics']);
    if (!metrics) {
      sendJson(res, 400, {
        ok: false,
        error: 'invalid_metrics',
        message: `metrics must be a non-empty object of up to ${HUB_METRICS_MAX_KEYS} finite numbers.`,
      });
      return;
    }

    const ownerScopeHash = deriveOwnerScopeHash(auth.ownerIss, auth.ownerSub);
    await this.#store.upsertHubMetricsBucket({
      ownerScopeHash,
      ownerIss: auth.ownerIss,
      ownerSub: auth.ownerSub,
      sourceKind,
      sourceId,
      bucketStartMs,
      metrics,
      nowMs,
    });
    sendJson(res, 200, { ok: true, bucketStartMs });
  }

  async #handleGetMetrics(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateEmptyBodyRequest(req, res, url, brokerOrigin);
    if (!auth) return;

    const range = url.searchParams.get('range')?.trim() || '1h';
    const windowMs = METRICS_RANGE_WINDOWS_MS.get(range);
    if (windowMs === undefined) {
      sendJson(res, 400, { ok: false, error: 'invalid_range', message: 'Expected one of: 1h, 24h, 7d, 14d.' });
      return;
    }
    const rawSourceId = url.searchParams.get('sourceId')?.trim();
    let sourceId: string | undefined;
    if (rawSourceId) {
      if (!HUB_METRICS_SOURCE_ID_REGEX.test(rawSourceId)) {
        sendJson(res, 400, { ok: false, error: 'invalid_source_id' });
        return;
      }
      sourceId = rawSourceId;
    }

    const ownerScopeHash = deriveOwnerScopeHash(auth.ownerIss, auth.ownerSub);
    const sinceBucketStartMs = Math.floor((Date.now() - windowMs) / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
    const buckets = await this.#store.queryHubMetricsBuckets({
      ownerScopeHash,
      sinceBucketStartMs,
      sourceId,
      limit: HUB_METRICS_MAX_BUCKETS,
    });
    sendJson(res, 200, {
      ok: true,
      range,
      bucketMs: HUB_METRICS_BUCKET_MS,
      buckets,
    });
  }

  async #requireHeadscaleConfig(
    res: ServerResponse,
  ): Promise<{ readonly baseUrl: string; readonly apiKey: string } | null> {
    if (!this.#headscaleUrl) {
      sendJson(res, 503, {
        ok: false,
        configured: false,
        error: HEADSCALE_NOT_CONFIGURED_ERROR,
      });
      return null;
    }
    const keyRes = await this.#headscaleKeyResolver.resolve();
    if (!keyRes.ok) {
      sendJson(res, keyRes.status, {
        ok: false,
        configured: false,
        error: keyRes.message,
      });
      return null;
    }
    return { baseUrl: this.#headscaleUrl, apiKey: keyRes.apiKey };
  }

  async #callHeadscaleRequestWithRetry(
    res: ServerResponse,
    opts: {
      readonly pathAndQuery: string;
      readonly method?: 'GET' | 'POST' | 'DELETE' | 'PUT' | undefined;
      readonly body?: unknown | undefined;
    },
  ): Promise<HeadscaleFetchResult | null> {
    const hs = await this.#requireHeadscaleConfig(res);
    if (!hs) return null;
    let result = await headscaleRequest({
      baseUrl: hs.baseUrl,
      apiKey: hs.apiKey,
      fetchImpl: this.#fetchImpl,
      pathAndQuery: opts.pathAndQuery,
      method: opts.method,
      body: opts.body,
    });
    if (
      !result.ok &&
      result.upstreamStatus === 401 &&
      this.#headscaleKeyResolver.supportsRotationRefresh
    ) {
      this.#headscaleKeyResolver.invalidateCache();
      const refreshed = await this.#headscaleKeyResolver.resolve({ forceRefresh: true });
      if (refreshed.ok) {
        result = await headscaleRequest({
          baseUrl: hs.baseUrl,
          apiKey: refreshed.apiKey,
          fetchImpl: this.#fetchImpl,
          pathAndQuery: opts.pathAndQuery,
          method: opts.method,
          body: opts.body,
        });
      }
    }
    return result;
  }

  async #handleHeadscaleOverview(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    // Allowlisted broker operators (verified OIDC + PoP + edge allowlist) share the single Headscale Admin API key.
    const auth = await this.#authenticateEmptyBodyRequest(req, res, url, brokerOrigin);
    if (!auth) return;
    const hs = await this.#requireHeadscaleConfig(res);
    if (!hs) return;

    let sawUnauthorized = false;
    let overview = await fetchHeadscaleOverview({
      baseUrl: hs.baseUrl,
      apiKey: hs.apiKey,
      fetchImpl: this.#fetchImpl,
      onUnauthorized: () => {
        sawUnauthorized = true;
      },
    });
    if (sawUnauthorized && this.#headscaleKeyResolver.supportsRotationRefresh) {
      this.#headscaleKeyResolver.invalidateCache();
      const refreshed = await this.#headscaleKeyResolver.resolve({ forceRefresh: true });
      if (refreshed.ok) {
        overview = await fetchHeadscaleOverview({
          baseUrl: hs.baseUrl,
          apiKey: refreshed.apiKey,
          fetchImpl: this.#fetchImpl,
        });
      }
    }
    sendJson(res, 200, overview);
  }

  async #handleHeadscaleNodeExpire(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
    rawId: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES, {
      allowEmptyBody: true,
    });
    if (!auth) return;

    let nodeId: string;
    try {
      nodeId = decodeURIComponent(rawId).trim();
    } catch {
      sendJson(res, 400, { ok: false, error: 'invalid_node_id' });
      return;
    }
    if (!HEADSCALE_NUMERIC_ID_REGEX.test(nodeId)) {
      sendJson(res, 400, { ok: false, error: 'invalid_node_id' });
      return;
    }
    const result = await this.#callHeadscaleRequestWithRetry(res, {
      pathAndQuery: `/api/v1/node/${nodeId}/expire`,
      method: 'POST',
    });
    if (!result) return;
    if (!result.ok) {
      sendJson(res, result.status, { ok: false, error: result.error, message: result.message });
      return;
    }
    sendJson(res, 200, {
      ok: true,
      ...(result.data['node'] !== undefined ? { node: sanitizeHeadscaleNode(result.data['node']) } : {}),
    });
  }

  async #handleHeadscaleNodeDelete(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
    rawId: string,
  ): Promise<void> {
    const auth = await this.#authenticateEmptyBodyRequest(req, res, url, brokerOrigin);
    if (!auth) return;

    let nodeId: string;
    try {
      nodeId = decodeURIComponent(rawId).trim();
    } catch {
      sendJson(res, 400, { ok: false, error: 'invalid_node_id' });
      return;
    }
    if (!HEADSCALE_NUMERIC_ID_REGEX.test(nodeId)) {
      sendJson(res, 400, { ok: false, error: 'invalid_node_id' });
      return;
    }
    const result = await this.#callHeadscaleRequestWithRetry(res, {
      pathAndQuery: `/api/v1/node/${nodeId}`,
      method: 'DELETE',
    });
    if (!result) return;
    if (!result.ok) {
      sendJson(res, result.status, { ok: false, error: result.error, message: result.message });
      return;
    }
    sendJson(res, 200, { ok: true, deleted: true, nodeId });
  }

  async #handleHeadscaleRouteToggle(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
    rawId: string,
    action: 'enable' | 'disable',
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES, {
      allowEmptyBody: true,
    });
    if (!auth) return;

    let routeId: string;
    try {
      routeId = decodeURIComponent(rawId).trim();
    } catch {
      sendJson(res, 400, { ok: false, error: 'invalid_route_id' });
      return;
    }
    if (!HEADSCALE_NUMERIC_ID_REGEX.test(routeId)) {
      sendJson(res, 400, { ok: false, error: 'invalid_route_id' });
      return;
    }
    const result = await this.#callHeadscaleRequestWithRetry(res, {
      pathAndQuery: `/api/v1/routes/${routeId}/${action}`,
      method: 'POST',
    });
    if (!result) return;
    if (!result.ok) {
      sendJson(res, result.status, { ok: false, error: result.error, message: result.message });
      return;
    }
    sendJson(res, 200, { ok: true, routeId, enabled: action === 'enable' });
  }

  async #handleHeadscaleCreatePreAuthKey(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES);
    if (!auth) return;
    const hsPrecheck = await this.#requireHeadscaleConfig(res);
    if (!hsPrecheck) return;

    const user = typeof auth.body['user'] === 'string' ? auth.body['user'].trim() : '';
    if (!user || user.length > 128 || /[\x00-\x1f\x7f]/.test(user)) {
      sendJson(res, 400, { ok: false, error: 'invalid_user' });
      return;
    }
    if (auth.body['reusable'] !== undefined && typeof auth.body['reusable'] !== 'boolean') {
      sendJson(res, 400, { ok: false, error: 'invalid_reusable' });
      return;
    }
    if (auth.body['ephemeral'] !== undefined && typeof auth.body['ephemeral'] !== 'boolean') {
      sendJson(res, 400, { ok: false, error: 'invalid_ephemeral' });
      return;
    }
    let expiration: string;
    if (auth.body['expiration'] !== undefined) {
      if (typeof auth.body['expiration'] !== 'string') {
        sendJson(res, 400, { ok: false, error: 'invalid_expiration' });
        return;
      }
      const parsedMs = Date.parse(auth.body['expiration'].trim());
      if (!Number.isFinite(parsedMs) || parsedMs <= Date.now()) {
        sendJson(res, 400, {
          ok: false,
          error: 'invalid_expiration',
          message: 'expiration must be a valid future ISO-8601 timestamp.',
        });
        return;
      }
      expiration = new Date(parsedMs).toISOString();
    } else {
      // Headscale v0.25.1 treats an omitted expiration as zero-time (0001-01-01T00:00:00Z,
      // immediately expired); default to +1h to match the Headscale CLI.
      expiration = new Date(Date.now() + DEFAULT_HEADSCALE_PREAUTH_TTL_MS).toISOString();
    }
    let aclTags: string[] | undefined;
    if (auth.body['aclTags'] !== undefined) {
      if (!Array.isArray(auth.body['aclTags']) || auth.body['aclTags'].length > 32) {
        sendJson(res, 400, { ok: false, error: 'invalid_acl_tags' });
        return;
      }
      aclTags = [];
      for (const t of auth.body['aclTags']) {
        if (typeof t !== 'string' || !HEADSCALE_ACL_TAG_REGEX.test(t.trim())) {
          sendJson(res, 400, { ok: false, error: 'invalid_acl_tags' });
          return;
        }
        aclTags.push(t.trim());
      }
    }

    const result = await this.#callHeadscaleRequestWithRetry(res, {
      pathAndQuery: '/api/v1/preauthkey',
      method: 'POST',
      body: {
        user,
        reusable: auth.body['reusable'] === true,
        ephemeral: auth.body['ephemeral'] === true,
        ...(expiration !== undefined ? { expiration } : {}),
        ...(aclTags !== undefined ? { aclTags } : {}),
      },
    });
    if (!result) return;
    if (!result.ok) {
      sendJson(res, result.status, { ok: false, error: result.error, message: result.message });
      return;
    }
    sendJson(res, 200, {
      ok: true,
      preAuthKey: result.data['preAuthKey'] ?? result.data['pre_auth_key'] ?? result.data,
    });
  }

  async #handleHeadscaleExpirePreAuthKey(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    brokerOrigin: string,
  ): Promise<void> {
    const auth = await this.#authenticateJsonBodyRequest(req, res, url, brokerOrigin, MAX_AUTH_BODY_BYTES);
    if (!auth) return;

    const user = typeof auth.body['user'] === 'string' ? auth.body['user'].trim() : '';
    const key = typeof auth.body['key'] === 'string' ? auth.body['key'].trim() : '';
    if (!user || user.length > 128 || /[\x00-\x1f\x7f]/.test(user)) {
      sendJson(res, 400, { ok: false, error: 'invalid_user' });
      return;
    }
    if (!key || key.length > 256 || /[\x00-\x1f\x7f\s]/.test(key)) {
      sendJson(res, 400, { ok: false, error: 'invalid_key' });
      return;
    }
    const result = await this.#callHeadscaleRequestWithRetry(res, {
      pathAndQuery: '/api/v1/preauthkey/expire',
      method: 'POST',
      body: { user, key },
    });
    if (!result) return;
    if (!result.ok) {
      sendJson(res, result.status, { ok: false, error: result.error, message: result.message });
      return;
    }
    sendJson(res, 200, { ok: true, expired: true });
  }

  #renderPage(title: string, message: string): string {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} - AntiGravity Remote</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 28px; max-width: 440px; width: 92%; box-shadow: 0 8px 32px rgba(0,0,0,0.4); }
  h1 { margin: 0 0 12px; font-size: 20px; }
  p { margin: 0; line-height: 1.5; color: #b1bac4; word-break: break-word; }
</style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
  </main>
</body>
</html>`;
  }

  #renderAuthorizeConfirmPage(
    sessionId: string,
    hostId: string,
    keyFingerprint: string,
    csrfToken: string,
  ): string {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Confirm Device Sign-In - AntiGravity Remote</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 28px; max-width: 460px; width: 92%; box-shadow: 0 8px 32px rgba(0,0,0,0.4); }
  h1 { margin: 0 0 10px; font-size: 20px; }
  p { margin: 0 0 14px; color: #b1bac4; line-height: 1.5; word-break: break-word; }
  code { font-family: ui-monospace, monospace; background: #0d1117; border: 1px solid #30363d; padding: 2px 6px; border-radius: 6px; color: #79c0ff; }
  button { width: 100%; padding: 12px; font-size: 15px; font-weight: 600; background: #238636; color: #fff; border: none; border-radius: 8px; cursor: pointer; }
</style>
</head>
<body>
  <main class="card">
    <h1>Confirm Device Authorization</h1>
    <p>Verify that you initiated sign-in for device <code>${escapeHtml(hostId)}</code> before continuing to Google.</p>
    <p>Key fingerprint: <code>${escapeHtml(keyFingerprint)}</code></p>
    <form method="POST" action="/v1/auth/authorize">
      <input type="hidden" name="session" value="${escapeHtml(sessionId)}" />
      <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}" />
      <button type="submit">Continue with Google</button>
    </form>
  </main>
</body>
</html>`;
  }

  #renderDeviceCodePage(prefillCode: string, errorMessage?: string, csrfToken = ''): string {
    const errBlock = errorMessage ? `<p class="err">${escapeHtml(errorMessage)}</p>` : '';
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device Sign-In - AntiGravity Remote</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 28px; max-width: 420px; width: 92%; }
  h1 { margin: 0 0 8px; font-size: 20px; }
  p { margin: 0 0 16px; color: #b1bac4; line-height: 1.5; }
  .err { color: #ff7b72; }
  input { width: 100%; box-sizing: border-box; padding: 12px; font-size: 18px; letter-spacing: 2px; text-transform: uppercase; background: #0d1117; border: 1px solid #30363d; border-radius: 8px; color: #e6edf3; margin-bottom: 14px; }
  button { width: 100%; padding: 12px; font-size: 15px; font-weight: 600; background: #238636; color: #fff; border: none; border-radius: 8px; cursor: pointer; }
</style>
</head>
<body>
  <main class="card">
    <h1>Authorize CLI Device</h1>
    <p>Enter the 8-character code displayed in your terminal to continue with Google Sign-In.</p>
    ${errBlock}
    <form method="POST" action="/v1/auth/device">
      <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}" />
      <input name="user_code" type="text" autocomplete="off" placeholder="ABCD-EFGH" value="${escapeHtml(prefillCode)}" maxlength="12" required />
      <button type="submit">Continue with Google</button>
    </form>
  </main>
</body>
</html>`;
  }
}

export function createAuthBrokerServer(opts: AuthBrokerServerOptions): {
  readonly handler: AuthBrokerHandler;
  readonly server: Server;
} {
  const handler = new AuthBrokerHandler(opts);
  const server = createServer((req, res) => {
    void handler.handleRequest(req, res);
  });
  return { handler, server };
}
