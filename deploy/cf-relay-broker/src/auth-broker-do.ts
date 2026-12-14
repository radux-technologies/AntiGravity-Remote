import { DurableObject } from 'cloudflare:workers';
import {
  base64UrlDecode,
  buildQuotaExceededResponse,
  canonicalizeIssuer,
  computePkceChallengeS256,
  constantTimeEqualStrings,
  deriveHostIdFromPem,
  deriveSwarmBoardScope,
  escapeHtml,
  generateEd25519BrokerKey,
  generateHumanUserCode,
  generatePkceVerifier,
  generateRandomBase64Url,
  generateRandomHex,
  importEd25519PrivateKeyFromPkcs8,
  importEd25519PublicKeyFromPem,
  isQuotaLikeError,
  matchPrincipalAgainstHost,
  mintBrokerSignedAttestation,
  normalizeOrigin,
  normalizeUserCode,
  PopNonceReplayCache,
  readBoundedRequestBody,
  sha256Hex,
  signRelayConnectTicket,
  signSwarmConnectTicket,
  utf8Decode,
  utf8Encode,
  verifyGoogleIdToken,
  verifyHttpPopRequest,
  verifyPresentedBrokerAttestation,
} from './crypto.js';
import {
  DEFAULT_ATTESTATION_TTL_SEC,
  DEFAULT_GOOGLE_AUTH_URL,
  DEFAULT_GOOGLE_JWKS_URL,
  DEFAULT_GOOGLE_TOKEN_URL,
  DEFAULT_RELAY_TICKET_TTL_SEC,
  GOOGLE_OAUTH_SCOPE,
  HOST_ID_REGEX,
  MAX_AUTH_BODY_BYTES,
  OAUTH_SESSION_TTL_SEC,
  POP_HEADER_ATTESTATION,
  POP_HEADER_PEER_ID,
  SWARM_ID_REGEX,
  type AuthFlowKind,
  type AuthPollRequest,
  type AuthStartRequest,
  type AuthStartResponse,
  type BrokerJwksResponse,
  type BrokerPublicJwk,
  type DeviceRevokeRequest,
  type DiscoveredHostEntry,
  type Env,
  type GoogleJwksKey,
  type GoogleOidcBrokerAttestation,
  type HostRegisterRequest,
  type HostTransportDescriptor,
  type IdentityMatchRule,
  type IdentityPrincipal,
  type InternalBrokerKeyEntry,
  type RelayTicketRequest,
  type RelayTicketResponse,
  type RevocationRecord,
  type RevocationsResponse,
  type SwarmTicketRequest,
  type SwarmTicketResponse,
} from './types.js';

interface LoadedBrokerKey {
  readonly kid: string;
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicKeyPem: string;
  readonly publicJwkX: string;
  readonly status: 'active' | 'retiring';
  readonly createdAt: number;
}

interface BrokerKeyRow {
  kid: string;
  pub_jwk: string;
  pub_pem: string;
  priv_pkcs8_b64: string;
  status: string;
  created_at: number;
}

interface OAuthSessionRow {
  session_id: string;
  flow_kind: string;
  user_code: string | null;
  host_id: string;
  public_key_pem: string;
  pkce_verifier: string;
  state: string;
  loopback_redirect_uri: string | null;
  csrf_token_sha256: string | null;
  oauth_bind_sha256: string | null;
  status: string;
  attestation_json: string | null;
  error_message: string | null;
  expires_at: number;
}

interface HostRow {
  host_id: string;
  owner_iss: string;
  owner_sub: string;
  owner_email: string | null;
  display_name: string;
  public_key_pem: string;
  allowed_identities_json: string;
  transports_json: string;
  auto_enroll_max_mode: string;
  last_seen_at: number;
  revoked: number;
}

interface AttestedDeviceRow {
  device_host_id: string;
  owner_iss: string;
  owner_sub: string;
  owner_email: string | null;
  public_key_pem: string;
  last_seen_at: number;
}

interface RevocationRow {
  device_host_id: string;
  owner_sub: string;
  revoked_by_sub: string;
  reason: string;
  revoked_at: number;
}

function jsonResponse(body: unknown, status: number = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders,
    },
  });
}

const DEVICE_FORM_ACTION_CSP = "'self' https://accounts.google.com";

function htmlResponse(
  html: string,
  status: number = 200,
  formAction: string = "'self'",
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}`,
      ...extraHeaders,
    },
  });
}

function parseCookieHeader(header: string | null): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!header) return cookies;
  for (const part of header.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (name) {
      cookies.set(name, val);
    }
  }
  return cookies;
}

function formatOAuthCookie(name: string, value: string): string {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${OAUTH_SESSION_TTL_SEC}`;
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

function parsePositiveIntEnv(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) return fallback;
  return Math.floor(n);
}

export function parseEdgeAllowlistCsv(
  raw: string | undefined,
  opts?: { readonly stripTrailingDots?: boolean | undefined },
): ReadonlySet<string> {
  const entries = new Set<string>();
  if (typeof raw !== 'string') return entries;
  for (const segment of raw.split(',')) {
    let normalized = segment.trim().toLowerCase();
    if (opts?.stripTrailingDots) {
      normalized = normalized.replace(/\.+$/, '');
    }
    if (normalized.length > 0) {
      entries.add(normalized);
    }
  }
  return entries;
}

export interface EdgeAllowlistDecision {
  readonly allowed: boolean;
  readonly reason?: string | undefined;
}

/**
 * Evaluates optional fail-closed edge identity allowlists (`ALLOWED_EMAILS` and `ALLOWED_DOMAINS`).
 *
 * - When BOTH env vars are unset, empty, or contain only whitespace/commas: returns `{ allowed: true }`
 *   to preserve open self-hosted behavior (per-host `HostPolicyEngine` remains authoritative).
 * - When EITHER is non-empty: fails closed unless `principal.emailVerified === true` AND either:
 *   - Verified `principal.email` (lowercased) is in `ALLOWED_EMAILS`, OR
 *   - Verified Google Workspace `principal.hd` claim (lowercased with optional trailing DNS dots
 *     stripped, strictly from Google's signed `id_token.hd` claim — never inferred from splitting
 *     `email`) is in `ALLOWED_DOMAINS`.
 */
export function evaluateBrokerEdgeAllowlist(
  principal: IdentityPrincipal,
  env: Pick<Env, 'ALLOWED_EMAILS' | 'ALLOWED_DOMAINS'>,
): EdgeAllowlistDecision {
  const allowedEmails = parseEdgeAllowlistCsv(env.ALLOWED_EMAILS);
  const allowedDomains = parseEdgeAllowlistCsv(env.ALLOWED_DOMAINS, { stripTrailingDots: true });

  if (allowedEmails.size === 0 && allowedDomains.size === 0) {
    return { allowed: true };
  }

  if (principal.emailVerified !== true) {
    return {
      allowed: false,
      reason: 'broker_allowlist_unverified_email',
    };
  }

  const normalizedEmail =
    typeof principal.email === 'string' ? principal.email.trim().toLowerCase() : '';
  if (normalizedEmail && allowedEmails.has(normalizedEmail)) {
    return { allowed: true };
  }

  const normalizedHd =
    typeof principal.hd === 'string'
      ? principal.hd.trim().toLowerCase().replace(/\.+$/, '')
      : '';
  if (normalizedHd && allowedDomains.has(normalizedHd)) {
    return { allowed: true };
  }

  return {
    allowed: false,
    reason: 'broker_allowlist_denied',
  };
}

function toWsOrigin(httpOrigin: string): string {
  const url = new URL(httpOrigin);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.origin;
}

function validateAllowedIdentities(raw: unknown): readonly IdentityMatchRule[] | null {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 64) return null;
  const out: IdentityMatchRule[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') return null;
    const rec = item as Record<string, unknown>;
    if (typeof rec.iss !== 'string' || !rec.iss.trim()) return null;
    const maxAutoEnrollMode =
      rec.maxAutoEnrollMode === undefined
        ? undefined
        : rec.maxAutoEnrollMode === 'bridged' || rec.maxAutoEnrollMode === 'sandbox_auto'
          ? rec.maxAutoEnrollMode
          : null;
    if (maxAutoEnrollMode === null) return null;
    const label = typeof rec.label === 'string' && rec.label.trim() ? rec.label.trim() : undefined;

    if (rec.kind === 'sub') {
      if (typeof rec.sub !== 'string' || !rec.sub.trim()) return null;
      out.push({
        kind: 'sub',
        iss: canonicalizeIssuer(rec.iss),
        sub: rec.sub.trim(),
        ...(label !== undefined ? { label } : {}),
        ...(maxAutoEnrollMode !== undefined ? { maxAutoEnrollMode } : {}),
      });
    } else if (rec.kind === 'email') {
      if (typeof rec.email !== 'string' || !rec.email.includes('@')) return null;
      out.push({
        kind: 'email',
        iss: canonicalizeIssuer(rec.iss),
        email: rec.email.trim().toLowerCase(),
        requireVerified: true,
        ...(label !== undefined ? { label } : {}),
        ...(maxAutoEnrollMode !== undefined ? { maxAutoEnrollMode } : {}),
      });
    } else if (rec.kind === 'hd') {
      if (typeof rec.hd !== 'string' || !rec.hd.trim()) return null;
      out.push({
        kind: 'hd',
        iss: canonicalizeIssuer(rec.iss),
        hd: rec.hd.trim().toLowerCase(),
        ...(label !== undefined ? { label } : {}),
        ...(maxAutoEnrollMode !== undefined ? { maxAutoEnrollMode } : {}),
      });
    } else {
      return null;
    }
  }
  return out;
}

const SAFE_SSH_TARGET_RE = /^[A-Za-z0-9[][A-Za-z0-9._:@[\]-]{0,254}$/;
const SHA256_HEX_64_RE = /^[a-fA-F0-9]{64}$/;
const MAX_ACTIVE_OAUTH_SESSIONS = 1000;
const MAX_PENDING_SESSIONS_PER_HOST = 5;
const DEVICE_CODE_FAILURE_WINDOW_MS = 5 * 60 * 1000;
const MAX_DEVICE_CODE_FAILURES_PER_WINDOW = 10;

function validateTransports(raw: unknown): readonly HostTransportDescriptor[] | null {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 16) return null;
  const validKinds = new Set(['overlay-https', 'relay-wss-e2ee', 'https-mtls', 'ssh-stdio']);
  const out: HostTransportDescriptor[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') return null;
    const rec = item as Record<string, unknown>;
    if (typeof rec.kind !== 'string' || !validKinds.has(rec.kind)) return null;
    if (typeof rec.endpoint !== 'string') return null;
    const endpoint = rec.endpoint.trim();
    if (!endpoint || endpoint.length > 512) return null;

    if (rec.kind === 'ssh-stdio') {
      if (endpoint.startsWith('-') || !SAFE_SSH_TARGET_RE.test(endpoint)) return null;
    } else if (rec.kind === 'https-mtls' || rec.kind === 'overlay-https') {
      try {
        const parsed = new URL(endpoint);
        if (parsed.protocol !== 'https:') return null;
      } catch {
        return null;
      }
    } else if (rec.kind === 'relay-wss-e2ee') {
      try {
        const parsed = new URL(endpoint);
        if (parsed.protocol !== 'wss:') return null;
      } catch {
        return null;
      }
    }

    let certFingerprintSha256: string | undefined;
    if (rec.certFingerprintSha256 !== undefined) {
      if (typeof rec.certFingerprintSha256 !== 'string') return null;
      const fp = rec.certFingerprintSha256.trim();
      if (!SHA256_HEX_64_RE.test(fp)) return null;
      certFingerprintSha256 = fp.toLowerCase();
    }

    out.push({
      kind: rec.kind as HostTransportDescriptor['kind'],
      endpoint,
      ...(certFingerprintSha256 !== undefined ? { certFingerprintSha256 } : {}),
      ...(rec.tlsMode === 'mtls' || rec.tlsMode === 'system-ca-pop' || rec.tlsMode === 'pinned-pop'
        ? { tlsMode: rec.tlsMode }
        : {}),
      ...(typeof rec.brokerUrl === 'string' ? { brokerUrl: rec.brokerUrl } : {}),
      ...(typeof rec.overlayNodeStableId === 'string'
        ? { overlayNodeStableId: rec.overlayNodeStableId }
        : {}),
      ...(typeof rec.overlayDnsName === 'string' ? { overlayDnsName: rec.overlayDnsName } : {}),
    });
  }
  return out;
}

export class AuthBrokerDO extends DurableObject<Env> {
  readonly #replayCache = new PopNonceReplayCache();
  readonly #authStartReplayCache = new PopNonceReplayCache();
  #deviceCodeFailureState: { windowStartMs: number; count: number } = { windowStartMs: 0, count: 0 };
  #brokerKeysCache: LoadedBrokerKey[] | null = null;
  #googleJwksCache: { keys: GoogleJwksKey[]; expiresAtMs: number } | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.#initSchema();
    });
  }

  #initSchema(): void {
    const sql = this.ctx.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS broker_keys (
        kid TEXT PRIMARY KEY,
        pub_jwk TEXT NOT NULL,
        pub_pem TEXT NOT NULL,
        priv_pkcs8_b64 TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_sessions (
        session_id TEXT PRIMARY KEY,
        flow_kind TEXT NOT NULL,
        user_code TEXT UNIQUE,
        host_id TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        pkce_verifier TEXT NOT NULL,
        state TEXT UNIQUE NOT NULL,
        loopback_redirect_uri TEXT,
        csrf_token_sha256 TEXT,
        oauth_bind_sha256 TEXT,
        status TEXT NOT NULL,
        attestation_json TEXT,
        error_message TEXT,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS attested_devices (
        device_host_id TEXT PRIMARY KEY,
        owner_iss TEXT NOT NULL,
        owner_sub TEXT NOT NULL,
        owner_email TEXT,
        public_key_pem TEXT NOT NULL,
        last_seen_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hosts (
        host_id TEXT PRIMARY KEY,
        owner_iss TEXT NOT NULL,
        owner_sub TEXT NOT NULL,
        owner_email TEXT,
        display_name TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        allowed_identities_json TEXT NOT NULL,
        transports_json TEXT NOT NULL,
        auto_enroll_max_mode TEXT NOT NULL,
        last_seen_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS revocations (
        device_host_id TEXT PRIMARY KEY,
        owner_sub TEXT NOT NULL,
        revoked_by_sub TEXT NOT NULL,
        reason TEXT NOT NULL,
        revoked_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS swarm_scopes (
        owner_sub TEXT NOT NULL,
        board_scope TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (owner_sub, board_scope)
      );

      CREATE INDEX IF NOT EXISTS idx_oauth_sessions_expires ON oauth_sessions(expires_at);
      CREATE INDEX IF NOT EXISTS idx_hosts_owner ON hosts(owner_iss, owner_sub, revoked);
      CREATE INDEX IF NOT EXISTS idx_revocations_owner_time ON revocations(owner_sub, revoked_at);
    `);

    for (const col of ['csrf_token_sha256', 'oauth_bind_sha256']) {
      try {
        sql.exec(`ALTER TABLE oauth_sessions ADD COLUMN ${col} TEXT`);
      } catch {
        // Column already exists on initialized databases
      }
    }
  }

  async #ensureBrokerKeys(): Promise<{
    readonly active: LoadedBrokerKey;
    readonly all: readonly LoadedBrokerKey[];
    readonly byKid: ReadonlyMap<string, LoadedBrokerKey>;
  }> {
    if (!this.#brokerKeysCache) {
      const sql = this.ctx.storage.sql;
      const nowMs = Date.now();

      // Optional operator-supplied PKCS8 Ed25519 key secret override (supports zero-downtime rotation)
      if (this.env.BROKER_SIGNING_KEY_PKCS8?.trim()) {
        const imported = await importEd25519PrivateKeyFromPkcs8(this.env.BROKER_SIGNING_KEY_PKCS8);
        const existing = sql
          .exec('SELECT kid, status FROM broker_keys WHERE kid = ?', imported.kid)
          .toArray() as Array<{ kid: string; status: string }>;

        if (existing.length === 0 || existing[0]!.status !== 'active') {
          sql.exec("UPDATE broker_keys SET status = 'retiring' WHERE status = 'active' AND kid != ?", imported.kid);
          const pubJwkJson = JSON.stringify({
            kty: 'OKP',
            crv: 'Ed25519',
            alg: 'EdDSA',
            use: 'sig',
            kid: imported.kid,
            x: imported.publicJwkX,
          });
          sql.exec(
            `INSERT INTO broker_keys (kid, pub_jwk, pub_pem, priv_pkcs8_b64, status, created_at)
             VALUES (?, ?, ?, ?, 'active', ?)
             ON CONFLICT(kid) DO UPDATE SET status = 'active', pub_jwk = excluded.pub_jwk, pub_pem = excluded.pub_pem, priv_pkcs8_b64 = excluded.priv_pkcs8_b64`,
            imported.kid,
            pubJwkJson,
            imported.publicKeyPem,
            imported.privatePkcs8B64,
            nowMs,
          );
        }
      }

      let rows = sql
        .exec("SELECT kid, pub_jwk, pub_pem, priv_pkcs8_b64, status, created_at FROM broker_keys WHERE status IN ('active', 'retiring') ORDER BY created_at DESC")
        .toArray() as unknown as BrokerKeyRow[];

      const hasActive = rows.some((r) => r.status === 'active');
      if (!hasActive) {
        const generated = await generateEd25519BrokerKey();
        const pubJwkJson = JSON.stringify({
          kty: 'OKP',
          crv: 'Ed25519',
          alg: 'EdDSA',
          use: 'sig',
          kid: generated.kid,
          x: generated.publicJwkX,
        });
        sql.exec(
          `INSERT INTO broker_keys (kid, pub_jwk, pub_pem, priv_pkcs8_b64, status, created_at)
           VALUES (?, ?, ?, ?, 'active', ?)`,
          generated.kid,
          pubJwkJson,
          generated.publicKeyPem,
          generated.privatePkcs8B64,
          nowMs,
        );
        rows = sql
          .exec("SELECT kid, pub_jwk, pub_pem, priv_pkcs8_b64, status, created_at FROM broker_keys WHERE status IN ('active', 'retiring') ORDER BY created_at DESC")
          .toArray() as unknown as BrokerKeyRow[];
      }

      const loaded: LoadedBrokerKey[] = [];
      for (const row of rows) {
        const keyMaterial = await importEd25519PrivateKeyFromPkcs8(row.priv_pkcs8_b64);
        loaded.push({
          kid: row.kid,
          publicKey: keyMaterial.publicKey,
          privateKey: keyMaterial.privateKey,
          publicKeyPem: row.pub_pem,
          publicJwkX: keyMaterial.publicJwkX,
          status: row.status === 'active' ? 'active' : 'retiring',
          createdAt: Number(row.created_at),
        });
      }
      this.#brokerKeysCache = loaded;
    }

    const active = this.#brokerKeysCache.find((k) => k.status === 'active') ?? this.#brokerKeysCache[0]!;
    const byKid = new Map<string, LoadedBrokerKey>();
    for (const k of this.#brokerKeysCache) {
      byKid.set(k.kid, k);
    }
    return { active, all: this.#brokerKeysCache, byKid };
  }

  async #buildJwksResponse(brokerOrigin: string): Promise<BrokerJwksResponse> {
    const { all } = await this.#ensureBrokerKeys();
    const keys: BrokerPublicJwk[] = all.map((k) => ({
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      kid: k.kid,
      x: k.publicJwkX,
      publicKeyPem: k.publicKeyPem,
      status: k.status,
      createdAt: new Date(k.createdAt).toISOString(),
    }));
    return {
      schemaVersion: 1,
      brokerUrl: brokerOrigin,
      keys,
    };
  }

  #isDeviceRevoked(deviceHostId: string): RevocationRow | null {
    const rows = this.ctx.storage.sql
      .exec('SELECT device_host_id, owner_sub, revoked_by_sub, reason, revoked_at FROM revocations WHERE device_host_id = ?', deviceHostId)
      .toArray() as unknown as RevocationRow[];
    return rows[0] ?? null;
  }

  #getRevocationEpoch(): number {
    const row = this.ctx.storage.sql
      .exec('SELECT COUNT(*) AS cnt FROM revocations')
      .one() as { cnt: number };
    return Number(row.cnt ?? 0);
  }

  async #getGoogleJwks(forceRefresh: boolean = false): Promise<readonly GoogleJwksKey[]> {
    const nowMs = Date.now();
    if (!forceRefresh && this.#googleJwksCache && this.#googleJwksCache.expiresAtMs > nowMs) {
      return this.#googleJwksCache.keys;
    }
    const jwksUrl = this.env.GOOGLE_JWKS_URL?.trim() || DEFAULT_GOOGLE_JWKS_URL;
    const resp = await fetch(jwksUrl, {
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
    this.#googleJwksCache = {
      keys: body.keys,
      expiresAtMs: nowMs + maxAgeSec * 1000,
    };
    return body.keys;
  }

  async #readBoundedBody(request: Request): Promise<
    | { readonly ok: true; readonly bytes: Uint8Array }
    | { readonly ok: false; readonly response: Response }
  > {
    const res = await readBoundedRequestBody(request, MAX_AUTH_BODY_BYTES);
    if (!res.ok) {
      return { ok: false, response: jsonResponse({ error: 'payload_too_large' }, 413) };
    }
    return { ok: true, bytes: res.bytes };
  }

  async #authenticateWithAttestation(
    request: Request,
    bodyBytes: Uint8Array,
    attestation: GoogleOidcBrokerAttestation,
    opts?: { readonly enforceEdgeAllowlist?: boolean | undefined },
  ): Promise<
    | { readonly ok: true; readonly attestation: GoogleOidcBrokerAttestation; readonly brokerOrigin: string }
    | { readonly ok: false; readonly response: Response }
  > {
    const brokerOrigin = normalizeOrigin(request.url);
    const { byKid } = await this.#ensureBrokerKeys();

    const attCheck = await verifyPresentedBrokerAttestation({
      attestation,
      expectedBrokerUrl: brokerOrigin,
      brokerKeysByKid: byKid,
    });
    if (!attCheck.valid) {
      return {
        ok: false,
        response: jsonResponse({ error: 'invalid_attestation', message: attCheck.reason }, 401),
      };
    }

    const popCheck = await verifyHttpPopRequest({
      request,
      bodyBytes,
      targetHostId: brokerOrigin,
      expectedPeerHostId: attestation.deviceHostId,
      peerPublicKeyPem: attestation.devicePublicKeyPem,
      replayCache: this.#replayCache,
    });
    if (!popCheck.valid) {
      return {
        ok: false,
        response: jsonResponse(
          { error: 'invalid_pop', message: popCheck.reason },
          popCheck.status ?? 401,
        ),
      };
    }

    const revoked = this.#isDeviceRevoked(attestation.deviceHostId);
    if (revoked) {
      return {
        ok: false,
        response: jsonResponse(
          {
            error: 'device_revoked',
            deviceHostId: attestation.deviceHostId,
            reason: revoked.reason,
          },
          403,
        ),
      };
    }

    if (opts?.enforceEdgeAllowlist !== false) {
      const allowlistDecision = evaluateBrokerEdgeAllowlist(attestation.principal, this.env);
      if (!allowlistDecision.allowed) {
        return {
          ok: false,
          response: jsonResponse(
            {
              error: 'broker_allowlist_denied',
              message: 'This Google account is not authorized by the broker edge allowlist.',
            },
            403,
          ),
        };
      }
    }

    return { ok: true, attestation, brokerOrigin };
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;
      const method = request.method.toUpperCase();

      // Internal DO-to-DO broker key fetch (never routed from front Worker)
      if (url.hostname === 'internal' && pathname === '/internal/broker-keys' && method === 'GET') {
        const { all } = await this.#ensureBrokerKeys();
        const keys: InternalBrokerKeyEntry[] = all.map((k) => ({
          kid: k.kid,
          publicKeyPem: k.publicKeyPem,
          status: k.status,
        }));
        return jsonResponse({ keys }, 200);
      }

      if (pathname === '/health' && method === 'GET') {
        const { active } = await this.#ensureBrokerKeys();
        return jsonResponse({
          ok: true,
          service: 'ag-remote-broker',
          version: '3.1.0',
          activeKeyId: active.kid,
          timestamp: new Date().toISOString(),
        });
      }

      if (pathname === '/.well-known/ag-broker-jwks.json' && method === 'GET') {
        const jwks = await this.#buildJwksResponse(normalizeOrigin(request.url));
        return jsonResponse(jwks, 200, { 'cache-control': 'public, max-age=300' });
      }

      if (pathname === '/v1/auth/start' && method === 'POST') {
        return await this.#handleAuthStart(request);
      }
      if (pathname === '/v1/auth/authorize' && (method === 'GET' || method === 'POST')) {
        return await this.#handleAuthAuthorize(request, url);
      }
      if (pathname === '/v1/auth/device' && (method === 'GET' || method === 'POST')) {
        return await this.#handleAuthDevice(request, url);
      }
      if (pathname === '/v1/auth/callback' && method === 'GET') {
        return await this.#handleAuthCallback(request, url);
      }
      if (pathname === '/v1/auth/poll' && method === 'POST') {
        return await this.#handleAuthPoll(request);
      }
      if (pathname === '/v1/hosts/register' && method === 'POST') {
        return await this.#handleHostRegister(request);
      }
      if (pathname === '/v1/hosts/discover' && method === 'POST') {
        return await this.#handleHostDiscover(request);
      }
      if (pathname === '/v1/relay/ticket' && method === 'POST') {
        return await this.#handleRelayTicket(request);
      }
      if (pathname === '/v1/swarm/ticket' && method === 'POST') {
        return await this.#handleSwarmTicket(request);
      }
      if (pathname === '/v1/devices/revoke' && method === 'POST') {
        return await this.#handleDeviceRevoke(request);
      }
      if (pathname === '/v1/revocations' && method === 'GET') {
        return await this.#handleGetRevocations(request, url);
      }

      return jsonResponse({ error: 'not_found', path: pathname }, 404);
    } catch (err) {
      if (isQuotaLikeError(err)) {
        return buildQuotaExceededResponse({
          status: 429,
          code: 'broker_quota_exceeded',
          message: 'Auth broker daily free-tier limit exceeded.',
          resetIso: this.env.QUOTA_RESET_ISO,
        });
      }
      console.error('[AuthBrokerDO] Unexpected error:', err);
      return jsonResponse(
        {
          error: 'internal_error',
          message: 'Internal broker error.',
        },
        500,
      );
    }
  }

  async #handleAuthStart(request: Request): Promise<Response> {
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    let body: AuthStartRequest;
    try {
      body = JSON.parse(utf8Decode(bodyRes.bytes)) as AuthStartRequest;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    const flowKind: AuthFlowKind | null =
      body?.flowKind === 'desktop_pkce' || body?.flowKind === 'cli_device' ? body.flowKind : null;
    if (!flowKind) {
      return jsonResponse({ error: 'invalid_flow_kind', message: 'Expected desktop_pkce or cli_device.' }, 400);
    }
    if (typeof body.hostId !== 'string' || !HOST_ID_REGEX.test(body.hostId)) {
      return jsonResponse({ error: 'invalid_host_id' }, 400);
    }
    if (typeof body.publicKeyPem !== 'string' || !body.publicKeyPem.trim()) {
      return jsonResponse({ error: 'invalid_public_key' }, 400);
    }

    // Verify publicKeyPem is valid Ed25519 SPKI and matches claimed hostId
    let derivedHostId: string;
    try {
      derivedHostId = await deriveHostIdFromPem(body.publicKeyPem);
    } catch {
      return jsonResponse({ error: 'invalid_public_key', message: 'Expected valid Ed25519 SPKI PEM.' }, 400);
    }
    if (derivedHostId !== body.hostId) {
      return jsonResponse({ error: 'host_id_mismatch', message: 'hostId does not match publicKeyPem.' }, 400);
    }

    if (body.loopbackRedirectUri !== undefined) {
      if (
        flowKind !== 'desktop_pkce' ||
        typeof body.loopbackRedirectUri !== 'string' ||
        body.loopbackRedirectUri.length > 512 ||
        !isValidLoopbackRedirectUri(body.loopbackRedirectUri)
      ) {
        return jsonResponse(
          { error: 'invalid_loopback_redirect', message: 'loopbackRedirectUri must be an <=512 char http://127.0.0.1 or http://localhost URI for desktop_pkce.' },
          400,
        );
      }
    }

    const brokerOrigin = normalizeOrigin(request.url);
    const pop = await verifyHttpPopRequest({
      request,
      bodyBytes: bodyRes.bytes,
      targetHostId: brokerOrigin,
      expectedPeerHostId: body.hostId,
      peerPublicKeyPem: body.publicKeyPem,
      replayCache: this.#authStartReplayCache,
    });
    if (!pop.valid) {
      return jsonResponse({ error: 'invalid_pop', message: pop.reason }, pop.status ?? 401);
    }

    const revoked = this.#isDeviceRevoked(body.hostId);
    if (revoked) {
      return jsonResponse(
        { error: 'device_revoked', deviceHostId: body.hostId, reason: revoked.reason },
        403,
      );
    }

    const nowMs = Date.now();
    const expiresAtMs = nowMs + OAUTH_SESSION_TTL_SEC * 1000;
    const sessionId = generateRandomHex(16);
    const pkceVerifier = generatePkceVerifier();
    const state = generateRandomBase64Url(24);
    const userCode = flowKind === 'cli_device' ? generateHumanUserCode() : null;

    const sql = this.ctx.storage.sql;
    sql.exec('DELETE FROM oauth_sessions WHERE expires_at < ?', nowMs);

    const totalPending =
      (sql
        .exec("SELECT COUNT(*) AS cnt FROM oauth_sessions WHERE status = 'pending'")
        .toArray() as Array<{ cnt: number }>)[0]?.cnt ?? 0;
    if (Number(totalPending) >= MAX_ACTIVE_OAUTH_SESSIONS) {
      return jsonResponse(
        { error: 'too_many_pending_sessions', message: 'Broker auth queue temporarily full; retry shortly.' },
        429,
      );
    }
    const hostPending =
      (sql
        .exec("SELECT COUNT(*) AS cnt FROM oauth_sessions WHERE host_id = ? AND status = 'pending'", body.hostId)
        .toArray() as Array<{ cnt: number }>)[0]?.cnt ?? 0;
    if (Number(hostPending) >= MAX_PENDING_SESSIONS_PER_HOST) {
      return jsonResponse(
        { error: 'too_many_host_auth_sessions', message: 'Too many pending auth sessions for this hostId.' },
        429,
      );
    }

    sql.exec(
      `INSERT INTO oauth_sessions
       (session_id, flow_kind, user_code, host_id, public_key_pem, pkce_verifier, state, loopback_redirect_uri, csrf_token_sha256, oauth_bind_sha256, status, attestation_json, error_message, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'pending', NULL, NULL, ?)`,
      sessionId,
      flowKind,
      userCode,
      body.hostId,
      body.publicKeyPem,
      pkceVerifier,
      state,
      body.loopbackRedirectUri ?? null,
      expiresAtMs,
    );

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

    return jsonResponse(responsePayload, 200);
  }

  async #buildGoogleAuthRedirect(session: OAuthSessionRow, brokerOrigin: string): Promise<Response> {
    const clientId = this.env.GOOGLE_CLIENT_ID?.trim();
    const clientSecret = this.env.GOOGLE_CLIENT_SECRET?.trim();
    if (!clientId || !clientSecret) {
      return jsonResponse(
        {
          error: 'broker_not_configured',
          message: 'GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be configured via Wrangler secrets.',
        },
        503,
      );
    }

    const codeChallenge = await computePkceChallengeS256(session.pkce_verifier);
    const googleAuthUrl = new URL(this.env.GOOGLE_AUTH_URL?.trim() || DEFAULT_GOOGLE_AUTH_URL);
    googleAuthUrl.searchParams.set('client_id', clientId);
    googleAuthUrl.searchParams.set('redirect_uri', `${brokerOrigin}/v1/auth/callback`);
    googleAuthUrl.searchParams.set('response_type', 'code');
    // STRICTLY non-sensitive OIDC scopes ONLY (zero Google App Verification)
    googleAuthUrl.searchParams.set('scope', GOOGLE_OAUTH_SCOPE);
    googleAuthUrl.searchParams.set('state', session.state);
    googleAuthUrl.searchParams.set('code_challenge', codeChallenge);
    googleAuthUrl.searchParams.set('code_challenge_method', 'S256');
    googleAuthUrl.searchParams.set('prompt', 'select_account');

    const bindToken = generateRandomBase64Url(24);
    const bindSha256 = await sha256Hex(bindToken);
    this.ctx.storage.sql.exec(
      "UPDATE oauth_sessions SET oauth_bind_sha256 = ? WHERE session_id = ? AND status = 'pending'",
      bindSha256,
      session.session_id,
    );

    return new Response(null, {
      status: 302,
      headers: {
        location: googleAuthUrl.toString(),
        'cache-control': 'no-store',
        'set-cookie': formatOAuthCookie('__Host-ag_oauth_bind', bindToken),
      },
    });
  }

  async #handleAuthAuthorize(request: Request, url: URL): Promise<Response> {
    const method = request.method.toUpperCase();
    if (method === 'GET') {
      const sessionId = url.searchParams.get('session')?.trim() ?? '';
      if (!sessionId) {
        return htmlResponse(this.#renderPage('Invalid Request', 'Missing session parameter.'), 400);
      }
      const rows = this.ctx.storage.sql
        .exec('SELECT * FROM oauth_sessions WHERE session_id = ?', sessionId)
        .toArray() as unknown as OAuthSessionRow[];
      const session = rows[0];
      if (!session || session.status !== 'pending' || Number(session.expires_at) <= Date.now()) {
        return htmlResponse(
          this.#renderPage('Session Expired', 'This sign-in session is invalid or has expired. Restart login from your terminal.'),
          410,
        );
      }
      const csrfToken = generateRandomBase64Url(24);
      const csrfSha256 = await sha256Hex(csrfToken);
      this.ctx.storage.sql.exec(
        "UPDATE oauth_sessions SET csrf_token_sha256 = ? WHERE session_id = ? AND status = 'pending'",
        csrfSha256,
        session.session_id,
      );
      const keyHashHex = await sha256Hex(session.public_key_pem);
      const keyFingerprint = keyHashHex.slice(0, 32).replace(/(.{4})/g, '$1:').replace(/:$/, '');
      return htmlResponse(
        this.#renderAuthorizeConfirmPage(session.session_id, session.host_id, keyFingerprint, csrfToken),
        200,
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', csrfToken) },
      );
    }

    // POST /v1/auth/authorize confirmation step
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    const ct = (request.headers.get('content-type') ?? '').toLowerCase();
    let sessionId = '';
    let csrfToken = '';
    if (ct.includes('application/json')) {
      try {
        const parsed = JSON.parse(utf8Decode(bodyRes.bytes)) as { session?: string; csrf_token?: string };
        sessionId = parsed.session?.trim() ?? '';
        csrfToken = parsed.csrf_token?.trim() ?? '';
      } catch {
        return jsonResponse({ error: 'invalid_json' }, 400);
      }
    } else {
      const params = new URLSearchParams(utf8Decode(bodyRes.bytes));
      sessionId = params.get('session')?.trim() ?? '';
      csrfToken = params.get('csrf_token')?.trim() ?? '';
    }

    if (!sessionId) {
      return htmlResponse(this.#renderPage('Invalid Request', 'Missing session parameter.'), 400);
    }
    const cookies = parseCookieHeader(request.headers.get('cookie'));
    const csrfCookie = cookies.get('__Host-ag_oauth_csrf') ?? '';
    const rows = this.ctx.storage.sql
      .exec('SELECT * FROM oauth_sessions WHERE session_id = ?', sessionId)
      .toArray() as unknown as OAuthSessionRow[];
    const session = rows[0];
    if (!session || session.status !== 'pending' || Number(session.expires_at) <= Date.now()) {
      return htmlResponse(
        this.#renderPage('Session Expired', 'This sign-in session is invalid or has expired. Restart login from your terminal.'),
        410,
      );
    }

    const csrfHex = csrfToken ? await sha256Hex(csrfToken) : '';
    if (
      !csrfToken ||
      !csrfCookie ||
      !session.csrf_token_sha256 ||
      !constantTimeEqualStrings(csrfToken, csrfCookie) ||
      !constantTimeEqualStrings(csrfHex, session.csrf_token_sha256)
    ) {
      return htmlResponse(
        this.#renderPage('Request Rejected', 'Invalid or missing CSRF confirmation token. Reload the confirmation page and try again.'),
        403,
      );
    }

    this.ctx.storage.sql.exec(
      "UPDATE oauth_sessions SET csrf_token_sha256 = NULL WHERE session_id = ? AND status = 'pending'",
      session.session_id,
    );
    return this.#buildGoogleAuthRedirect(session, normalizeOrigin(request.url));
  }

  #recordDeviceCodeFailure(nowMs: number): boolean {
    if (nowMs - this.#deviceCodeFailureState.windowStartMs > DEVICE_CODE_FAILURE_WINDOW_MS) {
      this.#deviceCodeFailureState = { windowStartMs: nowMs, count: 1 };
      return false;
    }
    this.#deviceCodeFailureState.count += 1;
    return this.#deviceCodeFailureState.count > MAX_DEVICE_CODE_FAILURES_PER_WINDOW;
  }

  async #handleAuthDevice(request: Request, url: URL): Promise<Response> {
    const method = request.method.toUpperCase();
    if (method === 'GET') {
      const prefill = normalizeUserCode(url.searchParams.get('user_code') ?? '') ?? '';
      const csrfToken = generateRandomBase64Url(24);
      return htmlResponse(
        this.#renderDeviceCodePage(prefill, undefined, csrfToken),
        200,
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', csrfToken) },
      );
    }

    // POST /v1/auth/device
    const nowMs = Date.now();
    if (
      nowMs - this.#deviceCodeFailureState.windowStartMs <= DEVICE_CODE_FAILURE_WINDOW_MS &&
      this.#deviceCodeFailureState.count >= MAX_DEVICE_CODE_FAILURES_PER_WINDOW
    ) {
      return jsonResponse({ error: 'too_many_attempts', message: 'Too many device code attempts; retry later.' }, 429);
    }

    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    const ct = (request.headers.get('content-type') ?? '').toLowerCase();
    let rawCode = '';
    let csrfToken = '';
    if (ct.includes('application/json')) {
      try {
        const parsed = JSON.parse(utf8Decode(bodyRes.bytes)) as {
          user_code?: string;
          userCode?: string;
          csrf_token?: string;
        };
        rawCode = parsed.user_code ?? parsed.userCode ?? '';
        csrfToken = parsed.csrf_token?.trim() ?? '';
      } catch {
        return jsonResponse({ error: 'invalid_json' }, 400);
      }
    } else {
      const params = new URLSearchParams(utf8Decode(bodyRes.bytes));
      rawCode = params.get('user_code') ?? params.get('userCode') ?? '';
      csrfToken = params.get('csrf_token')?.trim() ?? '';
    }

    const cookies = parseCookieHeader(request.headers.get('cookie'));
    const csrfCookie = cookies.get('__Host-ag_oauth_csrf') ?? '';
    if (!csrfToken || !csrfCookie || !constantTimeEqualStrings(csrfToken, csrfCookie)) {
      if (ct.includes('application/json')) {
        return jsonResponse({ error: 'csrf_failed', message: 'Missing or invalid CSRF confirmation token.' }, 403);
      }
      const nextCsrf = generateRandomBase64Url(24);
      return htmlResponse(
        this.#renderDeviceCodePage('', 'Session verification expired. Submit the code again.', nextCsrf),
        403,
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', nextCsrf) },
      );
    }

    const normalized = normalizeUserCode(rawCode);
    if (!normalized) {
      const rateLimited = this.#recordDeviceCodeFailure(nowMs);
      if (rateLimited) {
        return jsonResponse({ error: 'too_many_attempts' }, 429);
      }
      if (ct.includes('application/json')) {
        return jsonResponse({ error: 'invalid_user_code', message: 'Enter the 8-character code shown in your CLI.' }, 400);
      }
      const nextCsrf = generateRandomBase64Url(24);
      return htmlResponse(
        this.#renderDeviceCodePage('', 'Invalid code format. Enter the 8-character code shown in your CLI (e.g. ABCD-EFGH).', nextCsrf),
        400,
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', nextCsrf) },
      );
    }

    const rows = this.ctx.storage.sql
      .exec("SELECT * FROM oauth_sessions WHERE user_code = ? AND flow_kind = 'cli_device'", normalized)
      .toArray() as unknown as OAuthSessionRow[];
    const session = rows[0];
    if (!session || session.status !== 'pending' || Number(session.expires_at) <= Date.now()) {
      const rateLimited = this.#recordDeviceCodeFailure(nowMs);
      if (rateLimited) {
        return jsonResponse({ error: 'too_many_attempts' }, 429);
      }
      if (ct.includes('application/json')) {
        return jsonResponse({ error: 'session_expired_or_not_found' }, 404);
      }
      const nextCsrf = generateRandomBase64Url(24);
      return htmlResponse(
        this.#renderDeviceCodePage('', 'That code was not found or has expired. Generate a new code from your CLI.', nextCsrf),
        404,
        DEVICE_FORM_ACTION_CSP,
        { 'set-cookie': formatOAuthCookie('__Host-ag_oauth_csrf', nextCsrf) },
      );
    }

    this.#deviceCodeFailureState = { windowStartMs: 0, count: 0 };
    return this.#buildGoogleAuthRedirect(session, normalizeOrigin(request.url));
  }

  async #handleAuthCallback(request: Request, url: URL): Promise<Response> {
    const state = url.searchParams.get('state')?.trim() ?? '';
    const code = url.searchParams.get('code')?.trim() ?? '';
    const oauthError = url.searchParams.get('error')?.trim() ?? '';

    if (!state) {
      return htmlResponse(this.#renderPage('Invalid Callback', 'Missing OAuth state parameter.'), 400);
    }

    const sql = this.ctx.storage.sql;
    const rows = sql
      .exec('SELECT * FROM oauth_sessions WHERE state = ?', state)
      .toArray() as unknown as OAuthSessionRow[];
    const session = rows[0];
    if (!session || session.status !== 'pending' || Number(session.expires_at) <= Date.now()) {
      return htmlResponse(
        this.#renderPage('Sign-In Expired', 'This sign-in session is invalid, already completed, or expired.'),
        410,
      );
    }

    const cookies = parseCookieHeader(request.headers.get('cookie'));
    const bindCookie = cookies.get('__Host-ag_oauth_bind') ?? '';
    const bindHex = bindCookie ? await sha256Hex(bindCookie) : '';
    if (!bindCookie || !session.oauth_bind_sha256 || !constantTimeEqualStrings(bindHex, session.oauth_bind_sha256)) {
      return htmlResponse(
        this.#renderPage(
          'Session Binding Failed',
          'Browser OAuth session binding cookie is missing or mismatched. Restart login from the same browser session.',
        ),
        403,
      );
    }

    const claim = sql.exec(
      "UPDATE oauth_sessions SET status = 'exchanging', oauth_bind_sha256 = NULL WHERE session_id = ? AND status = 'pending'",
      session.session_id,
    );
    if (claim.rowsWritten !== 1) {
      return htmlResponse(
        this.#renderPage('Sign-In Expired', 'This sign-in session is already being completed or expired.'),
        410,
      );
    }

    if (oauthError) {
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        `google_oauth_error:${oauthError}`,
        session.session_id,
      );
      return htmlResponse(
        this.#renderPage('Sign-In Cancelled', `Google sign-in returned error: ${oauthError}`),
        400,
      );
    }

    if (!code) {
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        'missing_authorization_code',
        session.session_id,
      );
      return htmlResponse(this.#renderPage('Sign-In Failed', 'Missing authorization code from Google.'), 400);
    }

    const clientId = this.env.GOOGLE_CLIENT_ID?.trim();
    const clientSecret = this.env.GOOGLE_CLIENT_SECRET?.trim();
    if (!clientId || !clientSecret) {
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        'broker_misconfigured',
        session.session_id,
      );
      return htmlResponse(this.#renderPage('Broker Misconfigured', 'OAuth client credentials are not configured.'), 503);
    }

    // Re-check revocations before completing sign-in
    const revoked = this.#isDeviceRevoked(session.host_id);
    if (revoked) {
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        'device_revoked',
        session.session_id,
      );
      return htmlResponse(
        this.#renderPage('Device Revoked', 'This device has been revoked and cannot be attested.'),
        403,
      );
    }

    const brokerOrigin = normalizeOrigin(request.url);
    const tokenEndpoint = this.env.GOOGLE_TOKEN_URL?.trim() || DEFAULT_GOOGLE_TOKEN_URL;

    const form = new URLSearchParams();
    form.set('client_id', clientId);
    form.set('client_secret', clientSecret);
    form.set('code', code);
    form.set('code_verifier', session.pkce_verifier);
    form.set('redirect_uri', `${brokerOrigin}/v1/auth/callback`);
    form.set('grant_type', 'authorization_code');

    const tokenResp = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: form.toString(),
    });

    if (!tokenResp.ok) {
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        `token_exchange_failed:${tokenResp.status}`,
        session.session_id,
      );
      return htmlResponse(
        this.#renderPage('Sign-In Failed', `Google token exchange failed (HTTP ${tokenResp.status}).`),
        502,
      );
    }

    // Q2.2 STRICT POLICY: Extract ONLY id_token and discard access_token / refresh_token immediately!
    const tokenJson = (await tokenResp.json()) as { id_token?: unknown };
    const idToken = typeof tokenJson?.id_token === 'string' ? tokenJson.id_token : '';
    if (!idToken) {
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        'missing_id_token',
        session.session_id,
      );
      return htmlResponse(this.#renderPage('Sign-In Failed', 'Google token response omitted id_token.'), 502);
    }

    // Verify RS256 Google id_token against cached Google JWKS (auto-refreshes once on unknown kid)
    let jwks = await this.#getGoogleJwks(false);
    let verified = await verifyGoogleIdToken({
      idToken,
      expectedClientId: clientId,
      jwks,
    });
    if (!verified.valid && verified.unknownKid) {
      jwks = await this.#getGoogleJwks(true);
      verified = await verifyGoogleIdToken({
        idToken,
        expectedClientId: clientId,
        jwks,
      });
    }

    if (!verified.valid || !verified.principal) {
      const reason = verified.reason ?? 'invalid_id_token';
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        reason,
        session.session_id,
      );
      return htmlResponse(
        this.#renderPage('Identity Verification Rejected', reason),
        403,
      );
    }

    // Optional fail-closed edge identity allowlist (in addition to per-host HostPolicyEngine)
    const allowlistDecision = evaluateBrokerEdgeAllowlist(verified.principal, this.env);
    if (!allowlistDecision.allowed) {
      sql.exec(
        "UPDATE oauth_sessions SET status = 'failed', pkce_verifier = '', attestation_json = NULL, error_message = ? WHERE session_id = ? AND status = 'exchanging'",
        allowlistDecision.reason ?? 'broker_allowlist_denied',
        session.session_id,
      );
      return htmlResponse(
        this.#renderPage(
          'Account Not Authorized',
          'This Google account is not authorized to sign in through this broker. Contact the broker operator if you expect access.',
        ),
        403,
      );
    }

    const { active } = await this.#ensureBrokerKeys();
    const nowMs = Date.now();
    const ttlSec = parsePositiveIntEnv(
      this.env.ATTESTATION_TTL_SEC,
      DEFAULT_ATTESTATION_TTL_SEC,
      60,
      31_536_000,
    );

    const attestation = await mintBrokerSignedAttestation(
      {
        schemaVersion: 1,
        provider: 'google-oidc-broker',
        attestationId: crypto.randomUUID(),
        brokerUrl: brokerOrigin,
        brokerKeyId: active.kid,
        brokerPublicKeyPem: active.publicKeyPem,
        deviceHostId: session.host_id,
        devicePublicKeyPem: session.public_key_pem,
        principal: verified.principal,
        issuedAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + ttlSec * 1000).toISOString(),
        revocationEpoch: this.#getRevocationEpoch(),
      },
      active.privateKey,
    );

    // Wipe pkce_verifier and store minted attestation (ZERO Google tokens stored!)
    sql.exec(
      `UPDATE oauth_sessions
       SET status = 'completed', pkce_verifier = '', attestation_json = ?, error_message = NULL
       WHERE session_id = ? AND status = 'exchanging'`,
      JSON.stringify(attestation),
      session.session_id,
    );

    // Record device-to-account ownership so caller-only devices can also be revoked cleanly
    sql.exec(
      `INSERT INTO attested_devices (device_host_id, owner_iss, owner_sub, owner_email, public_key_pem, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(device_host_id) DO UPDATE SET
         owner_iss = excluded.owner_iss,
         owner_sub = excluded.owner_sub,
         owner_email = excluded.owner_email,
         public_key_pem = excluded.public_key_pem,
         last_seen_at = excluded.last_seen_at`,
      session.host_id,
      verified.principal.iss,
      verified.principal.sub,
      verified.principal.email ?? null,
      session.public_key_pem,
      nowMs,
    );

    if (session.loopback_redirect_uri && isValidLoopbackRedirectUri(session.loopback_redirect_uri)) {
      const target = new URL(session.loopback_redirect_uri);
      target.searchParams.set('session', session.session_id);
      target.searchParams.set('status', 'ok');
      return Response.redirect(target.toString(), 302);
    }

    const identityLabel = verified.principal.email ?? verified.principal.sub;
    return htmlResponse(
      this.#renderPage(
        'Device Authenticated',
        `Signed in as ${identityLabel} for device ${session.host_id}. You may close this tab and return to your terminal.`,
      ),
      200,
    );
  }

  async #handleAuthPoll(request: Request): Promise<Response> {
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    let body: AuthPollRequest;
    try {
      body = JSON.parse(utf8Decode(bodyRes.bytes)) as AuthPollRequest;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    const sessionId = typeof body?.sessionId === 'string' ? body.sessionId.trim() : '';
    if (!sessionId) {
      return jsonResponse({ error: 'missing_session_id' }, 400);
    }

    const sql = this.ctx.storage.sql;
    const rows = sql
      .exec('SELECT * FROM oauth_sessions WHERE session_id = ?', sessionId)
      .toArray() as unknown as OAuthSessionRow[];
    const session = rows[0];
    if (!session) {
      return jsonResponse({ status: 'not_found', error: 'oauth_session_not_found' }, 404);
    }

    const brokerOrigin = normalizeOrigin(request.url);
    const pop = await verifyHttpPopRequest({
      request,
      bodyBytes: bodyRes.bytes,
      targetHostId: brokerOrigin,
      expectedPeerHostId: session.host_id,
      peerPublicKeyPem: session.public_key_pem,
      replayCache: this.#replayCache,
    });
    if (!pop.valid) {
      return jsonResponse({ error: 'invalid_pop', message: pop.reason }, pop.status ?? 401);
    }

    const revoked = this.#isDeviceRevoked(session.host_id);
    if (revoked) {
      return jsonResponse(
        { error: 'device_revoked', deviceHostId: session.host_id, reason: revoked.reason },
        403,
      );
    }

    if (session.status === 'consumed') {
      return jsonResponse({ status: 'consumed', error: 'oauth_session_already_consumed' }, 410);
    }
    if (Number(session.expires_at) <= Date.now() && session.status === 'pending') {
      return jsonResponse({ status: 'expired', error: 'oauth_session_expired' }, 410);
    }
    if (session.status === 'failed') {
      return jsonResponse(
        { status: 'failed', error: session.error_message ?? 'oauth_failed' },
        400,
      );
    }
    if (session.status === 'pending') {
      return jsonResponse(
        {
          status: 'pending',
          expiresAt: new Date(Number(session.expires_at)).toISOString(),
        },
        202,
      );
    }

    if (!session.attestation_json) {
      return jsonResponse({ status: 'failed', error: 'missing_attestation' }, 500);
    }

    const attestation = JSON.parse(session.attestation_json) as GoogleOidcBrokerAttestation;
    // Mark single-use session consumed and clear stored attestation
    sql.exec(
      "UPDATE oauth_sessions SET status = 'consumed', attestation_json = NULL WHERE session_id = ?",
      session.session_id,
    );

    const jwks = await this.#buildJwksResponse(brokerOrigin);
    return jsonResponse(
      {
        status: 'completed',
        attestation,
        jwks,
      },
      200,
    );
  }

  async #handleHostRegister(request: Request): Promise<Response> {
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    let body: HostRegisterRequest;
    try {
      body = JSON.parse(utf8Decode(bodyRes.bytes)) as HostRegisterRequest;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    if (!body?.attestation) {
      return jsonResponse({ error: 'missing_attestation' }, 400);
    }

    const auth = await this.#authenticateWithAttestation(request, bodyRes.bytes, body.attestation);
    if (!auth.ok) return auth.response;

    const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';
    if (!displayName || displayName.length > 128) {
      return jsonResponse({ error: 'invalid_display_name' }, 400);
    }

    // Structural ceiling: NEVER allow 'turbo' auto-enrollment!
    const autoEnrollMaxMode = body.autoEnrollMaxMode ?? 'sandbox_auto';
    if (autoEnrollMaxMode !== 'bridged' && autoEnrollMaxMode !== 'sandbox_auto') {
      return jsonResponse(
        {
          error: 'invalid_auto_enroll_max_mode',
          message: 'autoEnrollMaxMode must be bridged or sandbox_auto (turbo always requires local step-up).',
        },
        400,
      );
    }

    const allowedIdentities = validateAllowedIdentities(body.allowedIdentities);
    if (allowedIdentities === null) {
      return jsonResponse({ error: 'invalid_allowed_identities' }, 400);
    }

    const transports = validateTransports(body.transports);
    if (transports === null) {
      return jsonResponse({ error: 'invalid_transports' }, 400);
    }

    const nowMs = Date.now();
    const { attestation, brokerOrigin } = auth;
    this.ctx.storage.sql.exec(
      `INSERT INTO hosts (
         host_id, owner_iss, owner_sub, owner_email, display_name, public_key_pem,
         allowed_identities_json, transports_json, auto_enroll_max_mode, last_seen_at, revoked
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
       ON CONFLICT(host_id) DO UPDATE SET
         owner_iss = excluded.owner_iss,
         owner_sub = excluded.owner_sub,
         owner_email = excluded.owner_email,
         display_name = excluded.display_name,
         public_key_pem = excluded.public_key_pem,
         allowed_identities_json = excluded.allowed_identities_json,
         transports_json = excluded.transports_json,
         auto_enroll_max_mode = excluded.auto_enroll_max_mode,
         last_seen_at = excluded.last_seen_at,
         revoked = 0`,
      attestation.deviceHostId,
      canonicalizeIssuer(attestation.principal.iss),
      attestation.principal.sub,
      attestation.principal.email ?? null,
      displayName,
      attestation.devicePublicKeyPem,
      JSON.stringify(allowedIdentities),
      JSON.stringify(transports),
      autoEnrollMaxMode,
      nowMs,
    );

    const relayEndpoint = `${toWsOrigin(brokerOrigin)}/v1/relay/ws?hostId=${attestation.deviceHostId}`;
    return jsonResponse({
      registered: true,
      hostId: attestation.deviceHostId,
      relayEndpoint,
      lastSeenAt: new Date(nowMs).toISOString(),
    });
  }

  async #handleHostDiscover(request: Request): Promise<Response> {
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    let body: { attestation?: GoogleOidcBrokerAttestation };
    try {
      body = JSON.parse(utf8Decode(bodyRes.bytes)) as { attestation?: GoogleOidcBrokerAttestation };
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }
    if (!body?.attestation) {
      return jsonResponse({ error: 'missing_attestation' }, 400);
    }

    const auth = await this.#authenticateWithAttestation(request, bodyRes.bytes, body.attestation);
    if (!auth.ok) return auth.response;

    const wsOrigin = toWsOrigin(auth.brokerOrigin);
    const rows = this.ctx.storage.sql
      .exec('SELECT * FROM hosts WHERE revoked = 0 ORDER BY last_seen_at DESC')
      .toArray() as unknown as HostRow[];

    const matched: DiscoveredHostEntry[] = [];
    for (const row of rows) {
      if (this.#isDeviceRevoked(row.host_id)) continue;
      const allowed = JSON.parse(row.allowed_identities_json) as IdentityMatchRule[];
      if (!matchPrincipalAgainstHost(auth.attestation.principal, row.owner_iss, row.owner_sub, allowed)) {
        continue;
      }
      const transports = JSON.parse(row.transports_json) as HostTransportDescriptor[];
      matched.push({
        hostId: row.host_id,
        displayName: row.display_name,
        publicKeyPem: row.public_key_pem,
        ownerIss: row.owner_iss,
        ownerSub: row.owner_sub,
        ...(row.owner_email ? { ownerEmail: row.owner_email } : {}),
        autoEnrollMaxMode: row.auto_enroll_max_mode === 'bridged' ? 'bridged' : 'sandbox_auto',
        transports,
        relayEndpoint: `${wsOrigin}/v1/relay/ws?hostId=${row.host_id}`,
        lastSeenAt: new Date(Number(row.last_seen_at)).toISOString(),
      });
    }

    return jsonResponse({ hosts: matched });
  }

  async #handleRelayTicket(request: Request): Promise<Response> {
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    let body: RelayTicketRequest;
    try {
      body = JSON.parse(utf8Decode(bodyRes.bytes)) as RelayTicketRequest;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    if (!body?.attestation) {
      return jsonResponse({ error: 'missing_attestation' }, 400);
    }
    if (typeof body.targetHostId !== 'string' || !HOST_ID_REGEX.test(body.targetHostId)) {
      return jsonResponse({ error: 'invalid_target_host_id' }, 400);
    }
    if (body.role !== 'host' && body.role !== 'caller') {
      return jsonResponse({ error: 'invalid_role', message: 'role must be host or caller.' }, 400);
    }

    const auth = await this.#authenticateWithAttestation(request, bodyRes.bytes, body.attestation);
    if (!auth.ok) return auth.response;

    // Check revocation for targetHostId too (caller was already checked in #authenticateWithAttestation)
    const targetRevoked = this.#isDeviceRevoked(body.targetHostId);
    if (targetRevoked) {
      return jsonResponse(
        { error: 'device_revoked', deviceHostId: body.targetHostId, reason: targetRevoked.reason },
        403,
      );
    }

    const callerHostId = auth.attestation.deviceHostId;
    if (body.role === 'host') {
      if (callerHostId !== body.targetHostId) {
        return jsonResponse(
          { error: 'host_role_mismatch', message: 'Host ticket requires callerHostId === targetHostId.' },
          403,
        );
      }
    } else {
      // role === 'caller': verify target host is registered, not revoked, and authorizes caller's principal
      const hostRows = this.ctx.storage.sql
        .exec('SELECT * FROM hosts WHERE host_id = ? AND revoked = 0', body.targetHostId)
        .toArray() as unknown as HostRow[];
      const targetHost = hostRows[0];
      if (!targetHost) {
        return jsonResponse({ error: 'host_not_found', targetHostId: body.targetHostId }, 404);
      }
      const allowed = JSON.parse(targetHost.allowed_identities_json) as IdentityMatchRule[];
      if (
        !matchPrincipalAgainstHost(
          auth.attestation.principal,
          targetHost.owner_iss,
          targetHost.owner_sub,
          allowed,
        )
      ) {
        return jsonResponse(
          { error: 'not_authorized_for_host', targetHostId: body.targetHostId },
          403,
        );
      }
    }

    const { active } = await this.#ensureBrokerKeys();
    const nowSec = Math.floor(Date.now() / 1000);
    const ticketTtlSec = parsePositiveIntEnv(
      this.env.RELAY_TICKET_TTL_SEC,
      DEFAULT_RELAY_TICKET_TTL_SEC,
      10,
      300,
    );
    const expSec = nowSec + ticketTtlSec;
    const ticket = await signRelayConnectTicket(
      {
        v: 1,
        jti: generateRandomHex(16),
        kid: active.kid,
        role: body.role,
        targetHostId: body.targetHostId,
        peerHostId: callerHostId,
        iat: nowSec,
        exp: expSec,
      },
      active.privateKey,
    );

    const wsUrl = `${toWsOrigin(auth.brokerOrigin)}/v1/relay/ws?hostId=${body.targetHostId}&role=${body.role}&ticket=${encodeURIComponent(ticket)}`;
    const payload: RelayTicketResponse = {
      ticket,
      wsUrl,
      role: body.role,
      targetHostId: body.targetHostId,
      peerHostId: callerHostId,
      expiresAt: new Date(expSec * 1000).toISOString(),
    };
    return jsonResponse(payload, 200);
  }

  async #handleSwarmTicket(request: Request): Promise<Response> {
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    let body: SwarmTicketRequest;
    try {
      body = JSON.parse(utf8Decode(bodyRes.bytes)) as SwarmTicketRequest;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    if (!body?.attestation) {
      return jsonResponse({ error: 'missing_attestation' }, 400);
    }
    if (typeof body.swarmId !== 'string' || !SWARM_ID_REGEX.test(body.swarmId.trim())) {
      return jsonResponse({ error: 'invalid_swarm_id' }, 400);
    }
    const swarmId = body.swarmId.trim();

    const auth = await this.#authenticateWithAttestation(request, bodyRes.bytes, body.attestation);
    if (!auth.ok) return auth.response;

    const callerHostId = auth.attestation.deviceHostId;
    const ownerIss = canonicalizeIssuer(auth.attestation.principal.iss);
    const ownerSub = auth.attestation.principal.sub;
    const boardScope = await deriveSwarmBoardScope(ownerIss, ownerSub, swarmId);

    this.ctx.storage.sql.exec(
      `INSERT INTO swarm_scopes (owner_sub, board_scope, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(owner_sub, board_scope) DO UPDATE SET updated_at = excluded.updated_at`,
      ownerSub,
      boardScope,
      Date.now(),
    );

    const allowedHosts = Array.isArray(body.allowedHosts)
      ? [
          ...new Set(
            body.allowedHosts
              .filter((h): h is string => typeof h === 'string' && HOST_ID_REGEX.test(h))
              .slice(0, 64),
          ),
        ]
      : undefined;

    const { active } = await this.#ensureBrokerKeys();
    const nowSec = Math.floor(Date.now() / 1000);
    const ticketTtlSec = parsePositiveIntEnv(
      this.env.RELAY_TICKET_TTL_SEC,
      DEFAULT_RELAY_TICKET_TTL_SEC,
      10,
      300,
    );
    const expSec = nowSec + ticketTtlSec;

    const ticket = await signSwarmConnectTicket(
      {
        v: 1,
        jti: generateRandomHex(16),
        kid: active.kid,
        swarmId,
        boardScope,
        ownerIss,
        ownerSub,
        peerHostId: callerHostId,
        ...(allowedHosts && allowedHosts.length > 0 ? { allowedHosts } : {}),
        iat: nowSec,
        exp: expSec,
      },
      active.privateKey,
    );

    const encodedSwarm = encodeURIComponent(swarmId);
    const wsUrl = `${toWsOrigin(auth.brokerOrigin)}/v1/swarm/${encodedSwarm}/ws?ticket=${encodeURIComponent(ticket)}`;
    const postsUrl = `${auth.brokerOrigin}/v1/swarm/${encodedSwarm}/posts`;
    const payload: SwarmTicketResponse = {
      ticket,
      swarmId,
      boardScope,
      wsUrl,
      postsUrl,
      peerHostId: callerHostId,
      expiresAt: new Date(expSec * 1000).toISOString(),
    };
    return jsonResponse(payload, 200);
  }

  async #handleDeviceRevoke(request: Request): Promise<Response> {
    const bodyRes = await this.#readBoundedBody(request);
    if (!bodyRes.ok) return bodyRes.response;

    let body: DeviceRevokeRequest;
    try {
      body = JSON.parse(utf8Decode(bodyRes.bytes)) as DeviceRevokeRequest;
    } catch {
      return jsonResponse({ error: 'invalid_json' }, 400);
    }

    if (!body?.attestation) {
      return jsonResponse({ error: 'missing_attestation' }, 400);
    }
    if (typeof body.deviceHostId !== 'string' || !HOST_ID_REGEX.test(body.deviceHostId)) {
      return jsonResponse({ error: 'invalid_device_host_id' }, 400);
    }

    // Keep /v1/devices/revoke callable even after an account is removed from ALLOWED_EMAILS / ALLOWED_DOMAINS
    // so removed devices can still cleanly self-revoke on logout.
    const auth = await this.#authenticateWithAttestation(request, bodyRes.bytes, body.attestation, {
      enforceEdgeAllowlist: false,
    });
    if (!auth.ok) return auth.response;

    const callerSub = auth.attestation.principal.sub;
    const callerHostId = auth.attestation.deviceHostId;
    const sql = this.ctx.storage.sql;

    // Authorization check: enforce edge allowlist and fail CLOSED on unknown/unowned target devices
    if (body.deviceHostId !== callerHostId) {
      const allowlistDecision = evaluateBrokerEdgeAllowlist(auth.attestation.principal, this.env);
      if (!allowlistDecision.allowed) {
        return jsonResponse(
          {
            error: 'broker_allowlist_denied',
            message: 'Removed accounts may only self-revoke their own device.',
          },
          403,
        );
      }
      const targetHostRows = sql
        .exec('SELECT owner_sub FROM hosts WHERE host_id = ?', body.deviceHostId)
        .toArray() as Array<{ owner_sub: string }>;
      const targetDeviceRows = sql
        .exec('SELECT owner_sub FROM attested_devices WHERE device_host_id = ?', body.deviceHostId)
        .toArray() as Array<{ owner_sub: string }>;

      const knownOwnerSubs = new Set<string>();
      for (const r of targetHostRows) knownOwnerSubs.add(r.owner_sub);
      for (const r of targetDeviceRows) knownOwnerSubs.add(r.owner_sub);

      if (!knownOwnerSubs.has(callerSub)) {
        return jsonResponse(
          { error: 'forbidden', message: 'Target device is unknown or owned by a different account.' },
          403,
        );
      }
    }

    const reason =
      typeof body.reason === 'string' && body.reason.trim()
        ? body.reason.trim().slice(0, 256)
        : 'revoked_by_owner';
    const nowMs = Date.now();

    sql.exec(
      `INSERT INTO revocations (device_host_id, owner_sub, revoked_by_sub, reason, revoked_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(device_host_id) DO UPDATE SET
         revoked_by_sub = excluded.revoked_by_sub,
         reason = excluded.reason,
         revoked_at = excluded.revoked_at`,
      body.deviceHostId,
      callerSub,
      callerSub,
      reason,
      nowMs,
    );
    sql.exec('UPDATE hosts SET revoked = 1 WHERE host_id = ?', body.deviceHostId);

    // Push immediate disconnect to the device's own HostRelayDO + all hosts owned by this account
    const relayHostIds = new Set<string>([body.deviceHostId]);
    const ownerHosts = sql
      .exec('SELECT host_id FROM hosts WHERE owner_sub = ?', callerSub)
      .toArray() as Array<{ host_id: string }>;
    for (const row of ownerHosts) {
      relayHostIds.add(row.host_id);
    }
    if (Array.isArray(body.targetHostIds)) {
      const ownedSet = new Set(ownerHosts.map((h) => h.host_id));
      for (const h of body.targetHostIds) {
        if (typeof h === 'string' && HOST_ID_REGEX.test(h) && (ownedSet.has(h) || h === body.deviceHostId)) {
          relayHostIds.add(h);
        }
      }
    }

    const swarmScopes = sql
      .exec('SELECT board_scope FROM swarm_scopes WHERE owner_sub = ?', callerSub)
      .toArray() as Array<{ board_scope: string }>;

    let disconnectedSockets = 0;
    const disconnectCalls = [
      ...[...relayHostIds].map(async (relayHostId) => {
        const stub = this.env.HOST_RELAY.get(this.env.HOST_RELAY.idFromName(relayHostId));
        const resp = await stub.fetch('https://internal/internal/disconnect', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ deviceHostId: body.deviceHostId, reason }),
        });
        if (resp.ok) {
          const data = (await resp.json()) as { disconnected?: number };
          if (typeof data.disconnected === 'number') {
            disconnectedSockets += data.disconnected;
          }
        }
      }),
      ...swarmScopes.map(async (row) => {
        const stub = this.env.SWARM_BOARD.get(this.env.SWARM_BOARD.idFromName(row.board_scope));
        const resp = await stub.fetch('https://internal/internal/disconnect', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ deviceHostId: body.deviceHostId, reason }),
        });
        if (resp.ok) {
          const data = (await resp.json()) as { disconnected?: number };
          if (typeof data.disconnected === 'number') {
            disconnectedSockets += data.disconnected;
          }
        }
      }),
    ];
    await Promise.allSettled(disconnectCalls);

    return jsonResponse({
      revoked: true,
      deviceHostId: body.deviceHostId,
      revokedAt: new Date(nowMs).toISOString(),
      reason,
      disconnectedSockets,
    });
  }

  async #handleGetRevocations(request: Request, url: URL): Promise<Response> {
    const brokerOrigin = normalizeOrigin(request.url);
    const attHeader = request.headers.get(POP_HEADER_ATTESTATION)?.trim();
    const emptyBody = new Uint8Array(0);

    let ownerSub: string;
    if (attHeader) {
      let attestation: GoogleOidcBrokerAttestation;
      try {
        attestation = JSON.parse(utf8Decode(base64UrlDecode(attHeader))) as GoogleOidcBrokerAttestation;
      } catch {
        return jsonResponse({ error: 'invalid_attestation_header' }, 400);
      }
      // Keep GET /v1/revocations callable even after edge allowlist updates so hosts can sync revocations.
      const auth = await this.#authenticateWithAttestation(request, emptyBody, attestation, {
        enforceEdgeAllowlist: false,
      });
      if (!auth.ok) return auth.response;
      ownerSub = auth.attestation.principal.sub;
    } else {
      // Authenticate via Ed25519 PoP against registered host or attested device key
      const peerHostId = request.headers.get(POP_HEADER_PEER_ID)?.trim() ?? '';
      if (!HOST_ID_REGEX.test(peerHostId)) {
        return jsonResponse({ error: 'invalid_peer_id' }, 401);
      }
      if (this.#isDeviceRevoked(peerHostId)) {
        return jsonResponse({ error: 'device_revoked', deviceHostId: peerHostId }, 403);
      }
      const sql = this.ctx.storage.sql;
      const hostRows = sql
        .exec('SELECT owner_sub, public_key_pem FROM hosts WHERE host_id = ? AND revoked = 0', peerHostId)
        .toArray() as Array<{ owner_sub: string; public_key_pem: string }>;
      const devRows =
        hostRows.length > 0
          ? hostRows
          : (sql
              .exec('SELECT owner_sub, public_key_pem FROM attested_devices WHERE device_host_id = ?', peerHostId)
              .toArray() as unknown as Array<AttestedDeviceRow>);
      const record = devRows[0];
      if (!record) {
        return jsonResponse({ error: 'unknown_device' }, 401);
      }
      const pop = await verifyHttpPopRequest({
        request,
        bodyBytes: emptyBody,
        targetHostId: brokerOrigin,
        expectedPeerHostId: peerHostId,
        peerPublicKeyPem: record.public_key_pem,
        replayCache: this.#replayCache,
      });
      if (!pop.valid) {
        return jsonResponse({ error: 'invalid_pop', message: pop.reason }, pop.status ?? 401);
      }
      ownerSub = record.owner_sub;
    }

    const sinceRaw = url.searchParams.get('since')?.trim();
    let sinceMs = 0;
    if (sinceRaw) {
      const parsed = Date.parse(sinceRaw);
      if (!Number.isFinite(parsed)) {
        return jsonResponse({ error: 'invalid_since', message: 'Query parameter since must be ISO-8601.' }, 400);
      }
      sinceMs = parsed;
    }

    const rows = this.ctx.storage.sql
      .exec(
        'SELECT device_host_id, reason, revoked_at FROM revocations WHERE owner_sub = ? AND revoked_at > ? ORDER BY revoked_at ASC',
        ownerSub,
        sinceMs,
      )
      .toArray() as Array<{ device_host_id: string; reason: string; revoked_at: number }>;

    const revocations: RevocationRecord[] = rows.map((r) => ({
      deviceHostId: r.device_host_id,
      revokedAt: new Date(Number(r.revoked_at)).toISOString(),
      reason: r.reason,
    }));

    const payload: RevocationsResponse = {
      revocations,
      serverTime: new Date().toISOString(),
    };
    return jsonResponse(payload, 200);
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

  #renderDeviceCodePage(prefillCode: string, errorMessage?: string, csrfToken: string = ''): string {
    const errBlock = errorMessage
      ? `<p class="err">${escapeHtml(errorMessage)}</p>`
      : '';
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
