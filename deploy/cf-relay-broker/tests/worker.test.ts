import { env } from 'cloudflare:workers';
import {
  evictDurableObject,
  listDurableObjectIds,
  reset,
  runInDurableObject,
  SELF,
} from 'cloudflare:test';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  base64UrlEncode,
  buildDeviceIdentityClaimPayload,
  buildPopCanonicalString,
  bytesToHex,
  canonicalJson,
  computePkceChallengeS256,
  derToPem,
  deriveHostIdFromPem,
  generateRandomHex,
  hexToBytes,
  sha256Hex,
  signCanonicalPayload,
  signEd25519Bytes,
  utf8Decode,
  utf8Encode,
  verifyCanonicalPayload,
} from '../src/crypto.js';
import {
  EMPTY_BODY_SHA256_HEX,
  POP_HEADER_ATTESTATION,
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  RELAY_FRAME_VERSION,
  RELAY_HEADER_BYTES,
  RelayFrameKind,
  WS_CLOSE_HOST_OFFLINE,
  WS_CLOSE_REPLACED,
  WS_CLOSE_REVOKED,
  type AuthStartResponse,
  type BrokerJwksResponse,
  type DiscoveredHostEntry,
  type GoogleOidcBrokerAttestation,
  type RelayControlMessage,
  type RelayTicketResponse,
  type RevocationsResponse,
} from '../src/types.js';

const BROKER_ORIGIN = 'https://ag-remote-broker.example.workers.dev';
const GOOGLE_CLIENT_ID = 'test-google-client-id.apps.googleusercontent.com';

interface TestDeviceIdentity {
  readonly hostId: string;
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicKeyPem: string;
}

interface TestGoogleRsaIdp {
  readonly kid: string;
  readonly privateKey: CryptoKey;
  readonly publicJwk: Record<string, unknown>;
}

let googleIdp: TestGoogleRsaIdp;

async function createTestDevice(): Promise<TestDeviceIdentity> {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
  const publicKeyPem = derToPem(spki, 'PUBLIC KEY');
  const hostId = await deriveHostIdFromPem(publicKeyPem);
  return {
    hostId,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyPem,
  };
}

async function createTestGoogleRsaIdp(kid: string = 'google-test-key-1'): Promise<TestGoogleRsaIdp> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  return {
    kid,
    privateKey: pair.privateKey,
    publicJwk: {
      kty: 'RSA',
      alg: 'RS256',
      use: 'sig',
      kid,
      n: pubJwk.n,
      e: pubJwk.e,
    },
  };
}

async function signGoogleIdToken(
  idp: TestGoogleRsaIdp,
  claims: Record<string, unknown>,
  headerOverrides?: Record<string, unknown>,
): Promise<string> {
  const header = { alg: 'RS256', typ: 'JWT', kid: idp.kid, ...headerOverrides };
  const headerB64u = base64UrlEncode(utf8Encode(JSON.stringify(header)));
  const payloadB64u = base64UrlEncode(utf8Encode(JSON.stringify(claims)));
  const signingInput = utf8Encode(`${headerB64u}.${payloadB64u}`);
  const sig = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, idp.privateKey, signingInput);
  return `${headerB64u}.${payloadB64u}.${base64UrlEncode(new Uint8Array(sig))}`;
}

async function signedFetch(opts: {
  readonly method: 'GET' | 'POST';
  readonly pathAndQuery: string;
  readonly device: TestDeviceIdentity;
  readonly body?: unknown;
  readonly timestampMs?: number;
  readonly nonce?: string;
  readonly extraHeaders?: Record<string, string>;
  readonly overrideSignature?: string;
  readonly targetHostId?: string;
}): Promise<Response> {
  const bodyStr = opts.body !== undefined ? JSON.stringify(opts.body) : '';
  const bodyBytes = bodyStr ? utf8Encode(bodyStr) : new Uint8Array(0);
  const bodySha256Hex =
    bodyBytes.byteLength === 0 ? EMPTY_BODY_SHA256_HEX : await sha256Hex(bodyBytes);
  const timestampMs = opts.timestampMs ?? Date.now();
  const nonce = opts.nonce ?? generateRandomHex(16);

  const canonical = buildPopCanonicalString({
    method: opts.method,
    pathAndQuery: opts.pathAndQuery,
    targetHostId: opts.targetHostId ?? BROKER_ORIGIN,
    peerHostId: opts.device.hostId,
    timestampMs,
    nonce,
    bodySha256Hex,
  });
  const signature =
    opts.overrideSignature ?? (await signEd25519Bytes(utf8Encode(canonical), opts.device.privateKey));

  const headers: Record<string, string> = {
    [POP_HEADER_PEER_ID]: opts.device.hostId,
    [POP_HEADER_TIMESTAMP]: String(timestampMs),
    [POP_HEADER_NONCE]: nonce,
    [POP_HEADER_SIGNATURE]: signature,
    ...(opts.body !== undefined ? { 'content-type': 'application/json' } : {}),
    ...(opts.extraHeaders ?? {}),
  };

  return SELF.fetch(`${BROKER_ORIGIN}${opts.pathAndQuery}`, {
    method: opts.method,
    headers,
    ...(opts.body !== undefined ? { body: bodyStr } : {}),
  });
}

async function attachDeviceSignature(
  attestation: GoogleOidcBrokerAttestation,
  device: TestDeviceIdentity,
): Promise<GoogleOidcBrokerAttestation> {
  const claim = buildDeviceIdentityClaimPayload({
    brokerUrl: attestation.brokerUrl,
    deviceHostId: attestation.deviceHostId,
    expiresAt: attestation.expiresAt,
    issuedAt: attestation.issuedAt,
    principal: attestation.principal,
  });
  const deviceSignature = await signCanonicalPayload(claim, device.privateKey);
  return { ...attestation, deviceSignature };
}

interface MockGoogleOidcConfig {
  readonly idp: TestGoogleRsaIdp;
  readonly idToken: string;
  readonly includeTokensToVerifyDiscard?: boolean | undefined;
  readonly onTokenPost?: ((body: string) => void) | undefined;
}

let activeGoogleMock: MockGoogleOidcConfig | null = null;

function mockGoogleOidcSuccess(
  idp: TestGoogleRsaIdp,
  idToken: string,
  opts?: { readonly includeTokensToVerifyDiscard?: boolean; readonly onTokenPost?: (body: string) => void },
): void {
  activeGoogleMock = {
    idp,
    idToken,
    includeTokensToVerifyDiscard: opts?.includeTokensToVerifyDiscard,
    onTokenPost: opts?.onTokenPost,
  };
}

function extractSetCookieValue(res: Response, cookieName: string): string {
  const setCookie = res.headers.get('set-cookie') ?? '';
  const escaped = cookieName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = setCookie.match(new RegExp(`(?:^|,\\s*)${escaped}=([^;]+)`));
  return match?.[1] ?? '';
}

function extractHiddenInputValue(html: string, inputName: string): string {
  const escaped = inputName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = html.match(new RegExp(`name=["']${escaped}["'][^>]*value=["']([^"']+)["']`, 'i'));
  return match?.[1] ?? '';
}

async function completeAuthorizeConfirmStep(authUrl: string): Promise<{
  readonly redirectUrl: URL;
  readonly bindCookie: string;
}> {
  const getRes = await SELF.fetch(authUrl, { redirect: 'manual' });
  expect(getRes.status).toBe(200);
  const csrfCookie = extractSetCookieValue(getRes, '__Host-ag_oauth_csrf');
  expect(csrfCookie.length).toBeGreaterThan(10);
  const html = await getRes.text();
  const csrfToken = extractHiddenInputValue(html, 'csrf_token');
  const sessionId = extractHiddenInputValue(html, 'session');
  expect(csrfToken.length).toBeGreaterThan(10);
  expect(sessionId.length).toBeGreaterThan(0);

  const postRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/auth/authorize`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: `__Host-ag_oauth_csrf=${csrfCookie}`,
    },
    body: new URLSearchParams({ session: sessionId, csrf_token: csrfToken }).toString(),
    redirect: 'manual',
  });
  expect(postRes.status).toBe(302);
  const bindCookie = extractSetCookieValue(postRes, '__Host-ag_oauth_bind');
  expect(bindCookie.length).toBeGreaterThan(10);
  return {
    redirectUrl: new URL(postRes.headers.get('location')!),
    bindCookie,
  };
}

/**
 * Completes the full Desktop PKCE OAuth flow for a test device and attaches its client-side deviceSignature.
 */
async function authenticateDeviceViaDesktopPkce(
  device: TestDeviceIdentity,
  claims: { sub: string; email: string; hd?: string; email_verified?: boolean },
): Promise<GoogleOidcBrokerAttestation> {
  const startRes = await signedFetch({
    method: 'POST',
    pathAndQuery: '/v1/auth/start',
    device,
    body: {
      flowKind: 'desktop_pkce',
      hostId: device.hostId,
      publicKeyPem: device.publicKeyPem,
    },
  });
  expect(startRes.status).toBe(200);
  const startData = (await startRes.json()) as AuthStartResponse;

  const { redirectUrl, bindCookie } = await completeAuthorizeConfirmStep(startData.authUrl);
  expect(redirectUrl.searchParams.get('scope')).toBe('openid email profile');
  expect(redirectUrl.searchParams.get('code_challenge_method')).toBe('S256');
  const state = redirectUrl.searchParams.get('state')!;
  expect(state.length).toBeGreaterThan(10);

  const nowSec = Math.floor(Date.now() / 1000);
  const idToken = await signGoogleIdToken(googleIdp, {
    iss: 'https://accounts.google.com',
    aud: GOOGLE_CLIENT_ID,
    sub: claims.sub,
    email: claims.email,
    email_verified: claims.email_verified ?? true,
    ...(claims.hd ? { hd: claims.hd } : {}),
    iat: nowSec - 5,
    exp: nowSec + 3600,
  });

  mockGoogleOidcSuccess(googleIdp, idToken, { includeTokensToVerifyDiscard: true });

  const cbRes = await SELF.fetch(
    `${BROKER_ORIGIN}/v1/auth/callback?code=mock-google-auth-code&state=${encodeURIComponent(state)}`,
    {
      redirect: 'manual',
      headers: { cookie: `__Host-ag_oauth_bind=${bindCookie}` },
    },
  );
  expect(cbRes.status).toBe(200);

  const pollRes = await signedFetch({
    method: 'POST',
    pathAndQuery: '/v1/auth/poll',
    device,
    body: { sessionId: startData.sessionId },
  });
  expect(pollRes.status).toBe(200);
  const pollData = (await pollRes.json()) as {
    status: string;
    attestation: GoogleOidcBrokerAttestation;
    jwks: BrokerJwksResponse;
  };
  expect(pollData.status).toBe('completed');
  return attachDeviceSignature(pollData.attestation, device);
}

function makeBinaryFrame(kind: number, connIdHex: string, payload: Uint8Array): Uint8Array {
  const frame = new Uint8Array(RELAY_HEADER_BYTES + payload.byteLength);
  frame[0] = RELAY_FRAME_VERSION;
  frame[1] = kind;
  frame.set(hexToBytes(connIdHex), 2);
  frame.set(payload, RELAY_HEADER_BYTES);
  return frame;
}

function decodeControlFrame(buf: ArrayBuffer | Uint8Array): {
  readonly connIdHex: string;
  readonly msg: RelayControlMessage;
} {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  expect(bytes[0]).toBe(RELAY_FRAME_VERSION);
  expect(bytes[1]).toBe(RelayFrameKind.Control);
  const connIdHex = bytesToHex(bytes.subarray(2, RELAY_HEADER_BYTES));
  const msg = JSON.parse(utf8Decode(bytes.subarray(RELAY_HEADER_BYTES))) as RelayControlMessage;
  return { connIdHex, msg };
}

function waitForMessage(ws: WebSocket, timeoutMs: number = 3000): Promise<string | ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WebSocket message')), timeoutMs);
    const onMsg = (ev: MessageEvent) => {
      clearTimeout(timer);
      ws.removeEventListener('message', onMsg);
      resolve(ev.data as string | ArrayBuffer);
    };
    ws.addEventListener('message', onMsg);
  });
}

function waitForClose(ws: WebSocket, timeoutMs: number = 3000): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WebSocket close')), timeoutMs);
    const onClose = (ev: CloseEvent) => {
      clearTimeout(timer);
      ws.removeEventListener('close', onClose);
      resolve({ code: ev.code, reason: ev.reason });
    };
    ws.addEventListener('close', onClose);
  });
}

beforeAll(async () => {
  googleIdp = await createTestGoogleRsaIdp('google-test-key-1');
});

beforeEach(async () => {
  await reset();
  activeGoogleMock = null;
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();

    if (urlStr === 'https://oauth2.googleapis.com/token' && method === 'POST') {
      if (!activeGoogleMock) {
        throw new Error('Unexpected Google token exchange without active mock.');
      }
      const bodyStr =
        typeof init?.body === 'string'
          ? init.body
          : input instanceof Request
            ? await input.clone().text()
            : '';
      activeGoogleMock.onTokenPost?.(bodyStr);
      return new Response(
        JSON.stringify({
          id_token: activeGoogleMock.idToken,
          ...(activeGoogleMock.includeTokensToVerifyDiscard
            ? {
                access_token: 'ya29.SECRET_ACCESS_TOKEN_MUST_NOT_BE_STORED',
                refresh_token: '1//0gSECRET_REFRESH_TOKEN_MUST_NOT_BE_STORED',
              }
            : {}),
          token_type: 'Bearer',
          expires_in: 3600,
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
        },
      );
    }

    if (urlStr === 'https://www.googleapis.com/oauth2/v3/certs' && method === 'GET') {
      if (!activeGoogleMock) {
        throw new Error('Unexpected Google JWKS fetch without active mock.');
      }
      return new Response(JSON.stringify({ keys: [activeGoogleMock.idp.publicJwk] }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'cache-control': 'public, max-age=3600',
        },
      });
    }

    throw new Error(`Blocked unexpected outbound fetch in test: ${method} ${urlStr}`);
  });
});

afterEach(() => {
  activeGoogleMock = null;
  vi.restoreAllMocks();
});

describe('Cloudflare Workers Free OIDC Broker & Hibernating E2EE Relay', () => {
  it('serves /health and /.well-known/ag-broker-jwks.json and blocks /internal/* externally', async () => {
    const healthRes = await SELF.fetch(`${BROKER_ORIGIN}/health`);
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { ok: boolean; activeKeyId: string };
    expect(health.ok).toBe(true);
    expect(health.activeKeyId).toMatch(/^agbk-[a-f0-9]{16}$/);

    const jwksRes = await SELF.fetch(`${BROKER_ORIGIN}/.well-known/ag-broker-jwks.json`);
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as BrokerJwksResponse;
    expect(jwks.schemaVersion).toBe(1);
    expect(jwks.brokerUrl).toBe(BROKER_ORIGIN);
    expect(jwks.keys.length).toBe(1);
    expect(jwks.keys[0]!.kty).toBe('OKP');
    expect(jwks.keys[0]!.crv).toBe('Ed25519');
    expect(jwks.keys[0]!.alg).toBe('EdDSA');
    expect(jwks.keys[0]!.kid).toBe(health.activeKeyId);
    expect(jwks.keys[0]!.publicKeyPem).toContain('-----BEGIN PUBLIC KEY-----');

    // Internal endpoints must never be accessible via the public front Worker
    const internalKeys = await SELF.fetch(`${BROKER_ORIGIN}/internal/broker-keys`);
    expect(internalKeys.status).toBe(404);
    const internalDisconnect = await SELF.fetch(`${BROKER_ORIGIN}/internal/disconnect`, {
      method: 'POST',
      body: JSON.stringify({ deviceHostId: '0123456789abcdef' }),
    });
    expect(internalDisconnect.status).toBe(404);
  });

  it('rejects unauthenticated or malformed WebSocket upgrades at the front door without waking HostRelayDO', async () => {
    // Missing Upgrade header -> 400
    const noUpgrade = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=0123456789abcdef&ticket=agrt1.abc.def`,
    );
    expect(noUpgrade.status).toBe(400);

    // Malformed hostId -> 400
    const badHostId = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=NOT_HEX&ticket=agrt1.abc.def`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(badHostId.status).toBe(400);

    // Invalid role -> 400
    const badRole = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=0123456789abcdef&role=admin&ticket=agrt1.abc.def`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(badRole.status).toBe(400);

    // Missing ticket -> 401
    const missingTicket = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=0123456789abcdef&role=caller`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(missingTicket.status).toBe(401);

    // Wrong ticket prefix -> 401
    const wrongPrefix = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=0123456789abcdef&role=caller&ticket=bearer-junk`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(wrongPrefix.status).toBe(401);

    // Confirm ZERO HostRelayDO instances were ever created/woken!
    const createdRelayIds = await listDurableObjectIds(env.HOST_RELAY);
    expect(createdRelayIds).toEqual([]);
  });

  it('completes Desktop PKCE OAuth flow, mints 30-day Ed25519 attestation, verifies PKCE S256, and stores ZERO Google tokens in SQLite', async () => {
    const device = await createTestDevice();

    // Open-redirect URI on desktop_pkce must be rejected
    const badLoopback = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device,
      body: {
        flowKind: 'desktop_pkce',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
        loopbackRedirectUri: 'https://evil.example.com/steal',
      },
    });
    expect(badLoopback.status).toBe(400);

    const startRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device,
      body: {
        flowKind: 'desktop_pkce',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
        loopbackRedirectUri: 'http://127.0.0.1:41234/callback',
      },
    });
    expect(startRes.status).toBe(200);
    const startData = (await startRes.json()) as AuthStartResponse;
    expect(startData.flowKind).toBe('desktop_pkce');
    expect(startData.authUrl).toContain('/v1/auth/authorize?session=');

    // Polling before callback returns 202 pending
    const pendingPoll = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/poll',
      device,
      body: { sessionId: startData.sessionId },
    });
    expect(pendingPoll.status).toBe(202);

    // Follow authorize confirmation screen and verify strict scope + PKCE challenge
    const { redirectUrl: googleRedirect, bindCookie } = await completeAuthorizeConfirmStep(
      startData.authUrl,
    );
    expect(googleRedirect.searchParams.get('scope')).toBe('openid email profile');
    expect(googleRedirect.searchParams.get('code_challenge_method')).toBe('S256');
    const sentCodeChallenge = googleRedirect.searchParams.get('code_challenge')!;
    const state = googleRedirect.searchParams.get('state')!;

    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleIdToken(googleIdp, {
      iss: 'https://accounts.google.com',
      aud: GOOGLE_CLIENT_ID,
      sub: 'google-sub-alice-001',
      email: 'alice@radux.example',
      email_verified: true,
      hd: 'radux.example',
      iat: nowSec - 10,
      exp: nowSec + 3600,
    });

    let capturedTokenBody = '';
    mockGoogleOidcSuccess(googleIdp, idToken, {
      includeTokensToVerifyDiscard: true,
      onTokenPost: (b) => {
        capturedTokenBody = b;
      },
    });

    const cbRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/auth/callback?code=auth-code-123&state=${encodeURIComponent(state)}`,
      {
        redirect: 'manual',
        headers: { cookie: `__Host-ag_oauth_bind=${bindCookie}` },
      },
    );
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get('location')).toContain('http://127.0.0.1:41234/callback');

    // Verify broker sent confidential client_secret and matching PKCE code_verifier
    const tokenParams = new URLSearchParams(capturedTokenBody);
    expect(tokenParams.get('client_secret')).toBe('test-google-client-secret-do-not-leak');
    const verifier = tokenParams.get('code_verifier')!;
    expect(await computePkceChallengeS256(verifier)).toBe(sentCodeChallenge);

    // Poll retrieves minted 30-day attestation
    const pollRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/poll',
      device,
      body: { sessionId: startData.sessionId },
    });
    expect(pollRes.status).toBe(200);
    const pollJson = (await pollRes.json()) as {
      status: string;
      attestation: GoogleOidcBrokerAttestation;
      jwks: BrokerJwksResponse;
    };
    expect(pollJson.status).toBe('completed');
    const att = pollJson.attestation;
    expect(att.provider).toBe('google-oidc-broker');
    expect(att.deviceHostId).toBe(device.hostId);
    expect(att.principal.iss).toBe('https://accounts.google.com');
    expect(att.principal.sub).toBe('google-sub-alice-001');
    expect(att.principal.email).toBe('alice@radux.example');
    expect(att.principal.hd).toBe('radux.example');
    expect(att.deviceSignature).toBe('');

    const ttlSec = Math.round((Date.parse(att.expiresAt) - Date.parse(att.issuedAt)) / 1000);
    expect(ttlSec).toBe(2_592_000); // Exact 30 days

    // Verify brokerSignature matches Plan 1's exact canonical payload (minus brokerSignature & deviceSignature)
    const { brokerSignature, deviceSignature: _devSig, ...unsignedForBroker } = att;
    const brokerJwk = pollJson.jwks.keys.find((k) => k.kid === att.brokerKeyId)!;
    const brokerPubKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', x: brokerJwk.x, ext: true },
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    expect(await verifyCanonicalPayload(unsignedForBroker, brokerSignature, brokerPubKey)).toBe(true);

    // Single-use session: second poll returns 410 consumed
    const secondPoll = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/poll',
      device,
      body: { sessionId: startData.sessionId },
    });
    expect(secondPoll.status).toBe(410);

    // Inspect AuthBrokerDO SQLite directly: ZERO Google refresh_token / access_token stored!
    const authStub = env.AUTH_BROKER.get(env.AUTH_BROKER.idFromName('broker-v1'));
    await runInDurableObject(authStub, async (_instance, stateObj) => {
      const tables = stateObj.storage.sql
        .exec("SELECT name, sql FROM sqlite_master WHERE type = 'table'")
        .toArray() as Array<{ name: string; sql: string }>;
      const allSchema = tables.map((t) => t.sql).join('\n');
      expect(allSchema.toLowerCase()).not.toContain('refresh_token');
      expect(allSchema.toLowerCase()).not.toContain('access_token');

      const sessionRows = stateObj.storage.sql
        .exec('SELECT status, pkce_verifier, attestation_json FROM oauth_sessions WHERE session_id = ?', startData.sessionId)
        .toArray() as Array<{ status: string; pkce_verifier: string; attestation_json: string | null }>;
      expect(sessionRows[0]!.status).toBe('consumed');
      expect(sessionRows[0]!.pkce_verifier).toBe('');
      expect(sessionRows[0]!.attestation_json).toBeNull();
    });
  });

  it('completes Headless CLI short-code flow (cli_device) and blocks cross-device poll theft', async () => {
    const cliDevice = await createTestDevice();
    const attackerDevice = await createTestDevice();

    const startRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device: cliDevice,
      body: {
        flowKind: 'cli_device',
        hostId: cliDevice.hostId,
        publicKeyPem: cliDevice.publicKeyPem,
      },
    });
    expect(startRes.status).toBe(200);
    const startData = (await startRes.json()) as AuthStartResponse;
    expect(startData.flowKind).toBe('cli_device');
    expect(startData.userCode).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(startData.verificationUri).toBe(`${BROKER_ORIGIN}/v1/auth/device`);

    // GET /v1/auth/device renders clean HTML with CSP allowing POST -> 302 redirect to Google OAuth
    const pageRes = await SELF.fetch(startData.verificationUriComplete!);
    expect(pageRes.status).toBe(200);
    const deviceCsp = pageRes.headers.get('content-security-policy') ?? '';
    expect(deviceCsp).toContain("default-src 'none'");
    expect(deviceCsp).toContain("form-action 'self' https://accounts.google.com");
    const csrfCookie = extractSetCookieValue(pageRes, '__Host-ag_oauth_csrf');
    const html = await pageRes.text();
    expect(html).toContain(startData.userCode!);
    const csrfToken = extractHiddenInputValue(html, 'csrf_token');
    expect(csrfToken.length).toBeGreaterThan(10);

    // POST /v1/auth/device rejects missing CSRF token (403)
    const missingCsrfRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/auth/device`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ user_code: startData.userCode! }).toString(),
      redirect: 'manual',
    });
    expect(missingCsrfRes.status).toBe(403);

    // POST /v1/auth/device accepts lowercase code without hyphen when CSRF matches
    const rawCode = startData.userCode!.replace('-', '').toLowerCase();
    const submitRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/auth/device`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `__Host-ag_oauth_csrf=${csrfCookie}`,
      },
      body: new URLSearchParams({ user_code: rawCode, csrf_token: csrfToken }).toString(),
      redirect: 'manual',
    });
    expect(submitRes.status).toBe(302);
    const bindCookie = extractSetCookieValue(submitRes, '__Host-ag_oauth_bind');
    expect(bindCookie.length).toBeGreaterThan(10);
    const googleUrl = new URL(submitRes.headers.get('location')!);
    expect(googleUrl.searchParams.get('scope')).toBe('openid email profile');
    const state = googleUrl.searchParams.get('state')!;

    const nowSec = Math.floor(Date.now() / 1000);
    const idToken = await signGoogleIdToken(googleIdp, {
      iss: 'accounts.google.com', // Also verify non-https issuer canonicalization
      aud: GOOGLE_CLIENT_ID,
      sub: 'google-sub-cli-002',
      email: 'cli-user@gmail.com',
      email_verified: true,
      iat: nowSec - 5,
      exp: nowSec + 3600,
    });
    mockGoogleOidcSuccess(googleIdp, idToken);

    // Missing or wrong __Host-ag_oauth_bind cookie on callback is rejected with 403
    const unauthCbRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/auth/callback?code=cli-code-99&state=${encodeURIComponent(state)}`,
    );
    expect(unauthCbRes.status).toBe(403);

    const cbRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/auth/callback?code=cli-code-99&state=${encodeURIComponent(state)}`,
      { headers: { cookie: `__Host-ag_oauth_bind=${bindCookie}` } },
    );
    expect(cbRes.status).toBe(200);
    expect(await cbRes.text()).toContain('Device Authenticated');

    // Attacker with different Ed25519 key cannot steal the session via /v1/auth/poll
    const stealPoll = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/poll',
      device: attackerDevice,
      body: { sessionId: startData.sessionId },
    });
    expect(stealPoll.status).toBe(403);

    // Legitimate CLI device completes poll cleanly
    const pollRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/poll',
      device: cliDevice,
      body: { sessionId: startData.sessionId },
    });
    expect(pollRes.status).toBe(200);
    const pollData = (await pollRes.json()) as { attestation: GoogleOidcBrokerAttestation };
    expect(pollData.attestation.principal.iss).toBe('https://accounts.google.com');
    expect(pollData.attestation.principal.sub).toBe('google-sub-cli-002');
  });

  it('pins device-code HTML Content-Security-Policy form-action strictly to self and https://accounts.google.com', async () => {
    const getRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/auth/device`);
    expect(getRes.status).toBe(200);
    const getCsp = getRes.headers.get('content-security-policy') ?? '';
    expect(getCsp).toContain("default-src 'none'");
    expect(getCsp).toContain("form-action 'self' https://accounts.google.com");
    expect(getCsp).not.toContain('*');

    const csrfCookie = extractSetCookieValue(getRes, '__Host-ag_oauth_csrf');
    const csrfToken = extractHiddenInputValue(await getRes.text(), 'csrf_token');
    const badPostRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/auth/device`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `__Host-ag_oauth_csrf=${csrfCookie}`,
      },
      body: new URLSearchParams({ user_code: 'BAD', csrf_token: csrfToken }).toString(),
    });
    expect(badPostRes.status).toBe(400);
    expect(badPostRes.headers.get('content-security-policy') ?? '').toContain(
      "form-action 'self' https://accounts.google.com",
    );
  });

  it('rejects invalid RS256 Google ID tokens (email_verified=false, wrong aud, wrong iss, expired, tampered) and invalid Ed25519 PoP', async () => {
    const device = await createTestDevice();

    // 1. Ed25519 PoP negative cases
    const missingPop = await SELF.fetch(`${BROKER_ORIGIN}/v1/auth/start`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        flowKind: 'desktop_pkce',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
      }),
    });
    expect(missingPop.status).toBe(401);

    const badSig = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device,
      overrideSignature: base64UrlEncode(new Uint8Array(64)),
      body: {
        flowKind: 'desktop_pkce',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
      },
    });
    expect(badSig.status).toBe(403);

    const staleTimestamp = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device,
      timestampMs: Date.now() - 120_000,
      body: {
        flowKind: 'desktop_pkce',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
      },
    });
    expect(staleTimestamp.status).toBe(401);

    // Nonce replay rejection
    const fixedNonce = generateRandomHex(16);
    const firstReq = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device,
      nonce: fixedNonce,
      body: {
        flowKind: 'desktop_pkce',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
      },
    });
    expect(firstReq.status).toBe(200);

    const replayReq = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device,
      nonce: fixedNonce,
      body: {
        flowKind: 'desktop_pkce',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
      },
    });
    expect(replayReq.status).toBe(401);

    // 2. RS256 Google ID Token negative cases
    const nowSec = Math.floor(Date.now() / 1000);
    const badIdTokens: Array<{ name: string; build: () => Promise<string> }> = [
      {
        name: 'email_verified=false',
        build: () =>
          signGoogleIdToken(googleIdp, {
            iss: 'https://accounts.google.com',
            aud: GOOGLE_CLIENT_ID,
            sub: 'sub-unverified',
            email: 'unverified@example.com',
            email_verified: false,
            iat: nowSec - 5,
            exp: nowSec + 3600,
          }),
      },
      {
        name: 'wrong aud',
        build: () =>
          signGoogleIdToken(googleIdp, {
            iss: 'https://accounts.google.com',
            aud: 'some-other-client.apps.googleusercontent.com',
            sub: 'sub-wrong-aud',
            email: 'a@example.com',
            email_verified: true,
            iat: nowSec - 5,
            exp: nowSec + 3600,
          }),
      },
      {
        name: 'wrong iss',
        build: () =>
          signGoogleIdToken(googleIdp, {
            iss: 'https://evil-idp.example.com',
            aud: GOOGLE_CLIENT_ID,
            sub: 'sub-wrong-iss',
            email: 'a@example.com',
            email_verified: true,
            iat: nowSec - 5,
            exp: nowSec + 3600,
          }),
      },
      {
        name: 'expired token',
        build: () =>
          signGoogleIdToken(googleIdp, {
            iss: 'https://accounts.google.com',
            aud: GOOGLE_CLIENT_ID,
            sub: 'sub-expired',
            email: 'a@example.com',
            email_verified: true,
            iat: nowSec - 7200,
            exp: nowSec - 10,
          }),
      },
      {
        name: 'tampered signature',
        build: async () => {
          const valid = await signGoogleIdToken(googleIdp, {
            iss: 'https://accounts.google.com',
            aud: GOOGLE_CLIENT_ID,
            sub: 'sub-tampered',
            email: 'a@example.com',
            email_verified: true,
            iat: nowSec - 5,
            exp: nowSec + 3600,
          });
          const parts = valid.split('.');
          const fakePayload = base64UrlEncode(
            utf8Encode(
              JSON.stringify({
                iss: 'https://accounts.google.com',
                aud: GOOGLE_CLIENT_ID,
                sub: 'sub-hijacked-admin',
                email: 'admin@example.com',
                email_verified: true,
                iat: nowSec - 5,
                exp: nowSec + 3600,
              }),
            ),
          );
          return `${parts[0]}.${fakePayload}.${parts[2]}`;
        },
      },
    ];

    for (const tc of badIdTokens) {
      const sRes = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/auth/start',
        device,
        body: {
          flowKind: 'desktop_pkce',
          hostId: device.hostId,
          publicKeyPem: device.publicKeyPem,
        },
      });
      const sData = (await sRes.json()) as AuthStartResponse;
      const { redirectUrl, bindCookie } = await completeAuthorizeConfirmStep(sData.authUrl);
      const state = redirectUrl.searchParams.get('state')!;
      const badToken = await tc.build();
      mockGoogleOidcSuccess(googleIdp, badToken);

      const cbRes = await SELF.fetch(
        `${BROKER_ORIGIN}/v1/auth/callback?code=c-${tc.name}&state=${encodeURIComponent(state)}`,
        { headers: { cookie: `__Host-ag_oauth_bind=${bindCookie}` } },
      );
      expect(cbRes.status, `Expected callback 403 for ${tc.name}`).toBe(403);

      const pRes = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/auth/poll',
        device,
        body: { sessionId: sData.sessionId },
      });
      expect(pRes.status, `Expected poll 400 failed for ${tc.name}`).toBe(400);
    }
  });

  it('enforces host registration autoEnrollMaxMode cap, identity-scoped discovery, and relay ticket authorization', async () => {
    const hostDev = await createTestDevice();
    const sameAcctCaller = await createTestDevice();
    const crossLinkedCaller = await createTestDevice();
    const outsiderCaller = await createTestDevice();

    const hostAtt = await authenticateDeviceViaDesktopPkce(hostDev, {
      sub: 'sub-owner-1',
      email: 'owner@radux.example',
      hd: 'radux.example',
    });
    const sameAtt = await authenticateDeviceViaDesktopPkce(sameAcctCaller, {
      sub: 'sub-owner-1',
      email: 'owner@radux.example',
      hd: 'radux.example',
    });
    const crossAtt = await authenticateDeviceViaDesktopPkce(crossLinkedCaller, {
      sub: 'sub-personal-2',
      email: 'owner.personal@gmail.com',
    });
    const outsiderAtt = await authenticateDeviceViaDesktopPkce(outsiderCaller, {
      sub: 'sub-outsider-9',
      email: 'stranger@other.example',
    });

    // Reject turbo autoEnrollMaxMode at broker layer
    const badRegister = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/hosts/register',
      device: hostDev,
      body: {
        attestation: hostAtt,
        displayName: 'workstation-01',
        autoEnrollMaxMode: 'turbo',
      },
    });
    expect(badRegister.status).toBe(400);

    // Valid host registration with cross-linked personal email in allowedIdentities
    const regRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/hosts/register',
      device: hostDev,
      body: {
        attestation: hostAtt,
        displayName: 'workstation-01',
        autoEnrollMaxMode: 'sandbox_auto',
        allowedIdentities: [
          {
            kind: 'email',
            iss: 'https://accounts.google.com',
            email: 'OWNER.PERSONAL@gmail.com',
            requireVerified: true,
          },
        ],
        transports: [{ kind: 'https-mtls', endpoint: 'https://192.0.2.10:8443' }],
      },
    });
    expect(regRes.status).toBe(200);

    // Same-account & cross-linked callers discover the host; outsider does NOT
    for (const [dev, att, expectedCount] of [
      [sameAcctCaller, sameAtt, 1],
      [crossLinkedCaller, crossAtt, 1],
      [outsiderCaller, outsiderAtt, 0],
    ] as const) {
      const discRes = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/discover',
        device: dev,
        body: { attestation: att },
      });
      expect(discRes.status).toBe(200);
      const disc = (await discRes.json()) as { hosts: DiscoveredHostEntry[] };
      expect(disc.hosts.length).toBe(expectedCount);
    }

    // Outsider cannot mint a caller relay ticket
    const outsiderTicket = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/relay/ticket',
      device: outsiderCaller,
      body: { attestation: outsiderAtt, targetHostId: hostDev.hostId, role: 'caller' },
    });
    expect(outsiderTicket.status).toBe(403);

    // Caller cannot mint a host-role ticket for a different device
    const spoofHostRole = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/relay/ticket',
      device: sameAcctCaller,
      body: { attestation: sameAtt, targetHostId: hostDev.hostId, role: 'host' },
    });
    expect(spoofHostRole.status).toBe(403);

    // Authorized caller gets 60-second signed ticket
    const okTicket = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/relay/ticket',
      device: crossLinkedCaller,
      body: { attestation: crossAtt, targetHostId: hostDev.hostId, role: 'caller' },
    });
    expect(okTicket.status).toBe(200);
    const ticketData = (await okTicket.json()) as RelayTicketResponse;
    expect(ticketData.ticket.startsWith('agrt1.')).toBe(true);
    expect(ticketData.role).toBe('caller');
    expect(ticketData.targetHostId).toBe(hostDev.hostId);
    expect(ticketData.peerHostId).toBe(crossLinkedCaller.hostId);
  });

  it('relays 1,000 binary frames with ZERO SQLite/storage writes, stamps connId anti-spoofing, answers ping->pong, enforces host replace (4001), host offline (4004), and quota 429', async () => {
    const hostDev = await createTestDevice();
    const callerDev = await createTestDevice();

    const hostAtt = await authenticateDeviceViaDesktopPkce(hostDev, {
      sub: 'sub-relay-owner',
      email: 'relay@radux.example',
    });
    const callerAtt = await authenticateDeviceViaDesktopPkce(callerDev, {
      sub: 'sub-relay-owner',
      email: 'relay@radux.example',
    });

    const regRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/hosts/register',
      device: hostDev,
      body: { attestation: hostAtt, displayName: 'server-01', autoEnrollMaxMode: 'sandbox_auto' },
    });
    expect(regRes.status).toBe(200);

    const mintTicket = async (dev: TestDeviceIdentity, att: GoogleOidcBrokerAttestation, role: 'host' | 'caller') => {
      const res = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: dev,
        body: { attestation: att, targetHostId: hostDev.hostId, role },
      });
      expect(res.status).toBe(200);
      return (await res.json()) as RelayTicketResponse;
    };

    // Instrument HostRelayDO storage to assert ZERO storage/SQLite writes!
    const relayStub = env.HOST_RELAY.get(env.HOST_RELAY.idFromName(hostDev.hostId));
    let sqlExecCalls = 0;
    let kvWriteCalls = 0;

    await runInDurableObject(relayStub, (_instance, stateObj) => {
      const origSqlExec = stateObj.storage.sql.exec.bind(stateObj.storage.sql);
      stateObj.storage.sql.exec = ((...args: Parameters<typeof origSqlExec>) => {
        sqlExecCalls++;
        return origSqlExec(...args);
      }) as typeof stateObj.storage.sql.exec;

      const origPut = stateObj.storage.put.bind(stateObj.storage);
      stateObj.storage.put = ((...args: Parameters<typeof origPut>) => {
        kvWriteCalls++;
        return origPut(...args);
      }) as typeof stateObj.storage.put;
    });

    // 1. Connect Host #1
    const hostTicket1 = await mintTicket(hostDev, hostAtt, 'host');
    const hostUpgrade1 = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=host&ticket=${encodeURIComponent(hostTicket1.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(hostUpgrade1.status).toBe(101);
    const hostWs1 = hostUpgrade1.webSocket!;
    hostWs1.accept();

    // Ticket replay must be rejected with 401
    const replayUpgrade = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=host&ticket=${encodeURIComponent(hostTicket1.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(replayUpgrade.status).toBe(401);

    // 2. Host replacement closes stale Host #1 with code 4001
    const host1Closed = waitForClose(hostWs1);
    const hostTicket2 = await mintTicket(hostDev, hostAtt, 'host');
    const hostUpgrade2 = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=host&ticket=${encodeURIComponent(hostTicket2.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(hostUpgrade2.status).toBe(101);
    const hostWs = hostUpgrade2.webSocket!;
    hostWs.accept();
    const closeInfo1 = await host1Closed;
    expect(closeInfo1.code).toBe(WS_CLOSE_REPLACED);

    // 3. Verify "ping" -> "pong" Hibernation auto-response
    const pongPromise = waitForMessage(hostWs);
    hostWs.send('ping');
    expect(await pongPromise).toBe('pong');

    // 4. Connect Caller
    const callerTicket = await mintTicket(callerDev, callerAtt, 'caller');
    const callerUpgrade = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(callerTicket.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(callerUpgrade.status).toBe(101);
    const callerWs = callerUpgrade.webSocket!;
    callerWs.accept();

    // 5. Relay 1,000 binary frames from caller -> host with SPOOFED connId in header!
    const FRAME_COUNT = 1000;
    const SPOOFED_CONN_ID = 'deadbeefdeadbeefdeadbeefdeadbeef';
    let assignedConnIdHex = '';
    let hostReceivedCount = 0;
    let spoofedOverwrittenAll = true;
    let payloadSum = 0;

    const allFramesReceived = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`Only received ${hostReceivedCount}/${FRAME_COUNT} frames`)),
        15_000,
      );
      const onHostMsg = (ev: MessageEvent) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        const bytes = new Uint8Array(ev.data);
        const connIdHex = bytesToHex(bytes.subarray(2, RELAY_HEADER_BYTES));
        if (!assignedConnIdHex) assignedConnIdHex = connIdHex;
        if (connIdHex === SPOOFED_CONN_ID || connIdHex !== assignedConnIdHex) {
          spoofedOverwrittenAll = false;
        }
        const seqView = new DataView(bytes.buffer, bytes.byteOffset + RELAY_HEADER_BYTES, 4);
        payloadSum += seqView.getUint32(0, false);
        hostReceivedCount++;
        if (hostReceivedCount === FRAME_COUNT) {
          clearTimeout(timer);
          hostWs.removeEventListener('message', onHostMsg);
          resolve();
        }
      };
      hostWs.addEventListener('message', onHostMsg);
    });

    for (let i = 0; i < FRAME_COUNT; i++) {
      const payload = new Uint8Array(32);
      new DataView(payload.buffer).setUint32(0, i, false);
      const frame = makeBinaryFrame(RelayFrameKind.EncryptedData, SPOOFED_CONN_ID, payload);
      callerWs.send(frame);
    }

    await allFramesReceived;
    expect(hostReceivedCount).toBe(FRAME_COUNT);
    expect(assignedConnIdHex).toMatch(/^[a-f0-9]{32}$/);
    expect(assignedConnIdHex).not.toBe(SPOOFED_CONN_ID);
    expect(spoofedOverwrittenAll).toBe(true);
    expect(payloadSum).toBe((FRAME_COUNT * (FRAME_COUNT - 1)) / 2);

    // 6. Host replies using server-assigned connId -> caller receives opaque frame intact
    const replyPayload = utf8Encode('opaque-ciphertext-reply-001');
    const callerGotReply = waitForMessage(callerWs);
    hostWs.send(makeBinaryFrame(RelayFrameKind.EncryptedData, assignedConnIdHex, replyPayload));
    const replyRaw = (await callerGotReply) as ArrayBuffer;
    const replyBytes = new Uint8Array(replyRaw);
    expect(bytesToHex(replyBytes.subarray(2, RELAY_HEADER_BYTES))).toBe(assignedConnIdHex);
    expect(utf8Decode(replyBytes.subarray(RELAY_HEADER_BYTES))).toBe('opaque-ciphertext-reply-001');

    // 7. Verify MAX_CALLERS_PER_HOST (16) cap returns structured HTTP 429 with X-AG-Quota-Reset & Retry-After
    const extraCallers: WebSocket[] = [];
    for (let i = 1; i < 16; i++) {
      const t = await mintTicket(callerDev, callerAtt, 'caller');
      const up = await SELF.fetch(
        `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(t.ticket)}`,
        { headers: { upgrade: 'websocket' } },
      );
      expect(up.status).toBe(101);
      up.webSocket!.accept();
      extraCallers.push(up.webSocket!);
    }
    const overLimitTicket = await mintTicket(callerDev, callerAtt, 'caller');
    const overLimitRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(overLimitTicket.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(overLimitRes.status).toBe(429);
    expect(overLimitRes.headers.get('x-ag-quota-reset')).toMatch(/T00:00:00\.000Z$/);
    expect(Number(overLimitRes.headers.get('retry-after'))).toBeGreaterThan(0);
    const overLimitBody = (await overLimitRes.json()) as { error: string; code: string };
    expect(overLimitBody.error).toBe('relay_quota_exhausted');
    expect(overLimitBody.code).toBe('max_callers_exceeded');

    for (const sock of extraCallers) {
      sock.close(1000, 'cleanup');
    }

    // 8. Host closes -> caller receives Frame 0x03 host_offline and close code 4004
    const callerClosePromise = waitForClose(callerWs);
    const callerOfflineFrame = waitForMessage(callerWs);
    hostWs.close(1000, 'host shutdown');
    const ctrl = decodeControlFrame((await callerOfflineFrame) as ArrayBuffer);
    expect(ctrl.msg.type).toBe('host_offline');
    expect((await callerClosePromise).code).toBe(WS_CLOSE_HOST_OFFLINE);

    // 9. Caller sending frame while host is offline receives Frame 0x03 host_offline + close 4004
    const offlineCallerTicket = await mintTicket(callerDev, callerAtt, 'caller');
    const offlineCallerUpgrade = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(offlineCallerTicket.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(offlineCallerUpgrade.status).toBe(101);
    const offlineCallerWs = offlineCallerUpgrade.webSocket!;
    offlineCallerWs.accept();
    const offlineMsgP = waitForMessage(offlineCallerWs);
    const offlineCloseP = waitForClose(offlineCallerWs);
    offlineCallerWs.send(makeBinaryFrame(RelayFrameKind.Handshake, SPOOFED_CONN_ID, utf8Encode('{}')));
    expect(decodeControlFrame((await offlineMsgP) as ArrayBuffer).msg.code).toBe('host_offline');
    expect((await offlineCloseP).code).toBe(WS_CLOSE_HOST_OFFLINE);

    // 10. MATHEMATICAL PROOF: ZERO SQLite/KV writes in HostRelayDO across entire 1,000-frame lifecycle!
    expect(sqlExecCalls).toBe(0);
    expect(kvWriteCalls).toBe(0);
  }, 20_000);

  it('severs active caller sockets immediately (WS 4003) on POST /v1/devices/revoke and serves delta GET /v1/revocations?since=<iso>', async () => {
    const hostDev = await createTestDevice();
    const laptopDev = await createTestDevice();
    const outsiderDev = await createTestDevice();

    const hostAtt = await authenticateDeviceViaDesktopPkce(hostDev, {
      sub: 'sub-revoke-owner',
      email: 'sec@radux.example',
    });
    const laptopAtt = await authenticateDeviceViaDesktopPkce(laptopDev, {
      sub: 'sub-revoke-owner',
      email: 'sec@radux.example',
    });
    const outsiderAtt = await authenticateDeviceViaDesktopPkce(outsiderDev, {
      sub: 'sub-different-person',
      email: 'other@example.com',
    });

    await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/hosts/register',
      device: hostDev,
      body: { attestation: hostAtt, displayName: 'workstation-01', autoEnrollMaxMode: 'sandbox_auto' },
    });

    const hostTicket = (await (
      await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: hostDev,
        body: { attestation: hostAtt, targetHostId: hostDev.hostId, role: 'host' },
      })
    ).json()) as RelayTicketResponse;

    const callerTicket = (await (
      await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: laptopDev,
        body: { attestation: laptopAtt, targetHostId: hostDev.hostId, role: 'caller' },
      })
    ).json()) as RelayTicketResponse;

    const hostUp = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=host&ticket=${encodeURIComponent(hostTicket.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(hostUp.status).toBe(101);
    const hostWs = hostUp.webSocket!;
    hostWs.accept();

    const laptopUp = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(callerTicket.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    const laptopWs = laptopUp.webSocket!;
    laptopWs.accept();

    // Outsider cannot revoke owner's laptop OR pre-revoke an unknown unowned deviceHostId (fail-closed)
    const badRevoke = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/devices/revoke',
      device: outsiderDev,
      body: { attestation: outsiderAtt, deviceHostId: laptopDev.hostId, reason: 'unauthorized' },
    });
    expect(badRevoke.status).toBe(403);

    const unknownPreRevoke = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/devices/revoke',
      device: outsiderDev,
      body: { attestation: outsiderAtt, deviceHostId: 'fedcba9876543210', reason: 'pre-revoke-dos' },
    });
    expect(unknownPreRevoke.status).toBe(403);

    const beforeIso = new Date(Date.now() - 1000).toISOString();
    const laptopCtrlP = waitForMessage(laptopWs);
    const laptopCloseP = waitForClose(laptopWs);
    const hostPeerClosedP = waitForMessage(hostWs);

    // Owner revokes lost laptop -> instant push disconnect!
    const revokeRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/devices/revoke',
      device: hostDev,
      body: {
        attestation: hostAtt,
        deviceHostId: laptopDev.hostId,
        reason: 'lost_laptop',
      },
    });
    expect(revokeRes.status).toBe(200);
    const revokeJson = (await revokeRes.json()) as {
      revoked: boolean;
      disconnectedSockets: number;
      revokedAt: string;
    };
    expect(revokeJson.revoked).toBe(true);
    expect(revokeJson.disconnectedSockets).toBeGreaterThanOrEqual(1);

    // Laptop socket receives device_revoked control frame & closes with 4003 immediately
    const laptopCtrl = decodeControlFrame((await laptopCtrlP) as ArrayBuffer);
    expect(laptopCtrl.msg.type).toBe('device_revoked');
    expect(laptopCtrl.msg.deviceHostId).toBe(laptopDev.hostId);
    expect((await laptopCloseP).code).toBe(WS_CLOSE_REVOKED);

    // Host receives peer_closed notification with closeCode 4003
    const hostCtrl = decodeControlFrame((await hostPeerClosedP) as ArrayBuffer);
    expect(hostCtrl.msg.type).toBe('peer_closed');
    expect(hostCtrl.msg.peerHostId).toBe(laptopDev.hostId);
    expect(hostCtrl.msg.closeCode).toBe(WS_CLOSE_REVOKED);

    // Revoked laptop can no longer request tickets OR start a new OAuth flow
    const blockedTicket = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/relay/ticket',
      device: laptopDev,
      body: { attestation: laptopAtt, targetHostId: hostDev.hostId, role: 'caller' },
    });
    expect(blockedTicket.status).toBe(403);

    const blockedAuthStart = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device: laptopDev,
      body: {
        flowKind: 'desktop_pkce',
        hostId: laptopDev.hostId,
        publicKeyPem: laptopDev.publicKeyPem,
      },
    });
    expect(blockedAuthStart.status).toBe(403);

    // Host polls delta revocations via GET /v1/revocations?since=<beforeIso>
    const deltaRes1 = await signedFetch({
      method: 'GET',
      pathAndQuery: `/v1/revocations?since=${encodeURIComponent(beforeIso)}`,
      device: hostDev,
    });
    expect(deltaRes1.status).toBe(200);
    const delta1 = (await deltaRes1.json()) as RevocationsResponse;
    expect(delta1.revocations.length).toBe(1);
    expect(delta1.revocations[0]!.deviceHostId).toBe(laptopDev.hostId);
    expect(delta1.revocations[0]!.reason).toBe('lost_laptop');

    // Polling with since = serverTime (after revocation) returns empty delta
    const afterIso = new Date(Date.parse(revokeJson.revokedAt) + 1000).toISOString();
    const deltaRes2 = await signedFetch({
      method: 'GET',
      pathAndQuery: `/v1/revocations?since=${encodeURIComponent(afterIso)}`,
      device: hostDev,
    });
    expect(deltaRes2.status).toBe(200);
    const delta2 = (await deltaRes2.json()) as RevocationsResponse;
    expect(delta2.revocations).toEqual([]);

    hostWs.close(1000, 'test complete');
  });

  it('preserves WebSocket routing across real Durable Object hibernation eviction and handles Google JWKS key rotation', async () => {
    const hostDev = await createTestDevice();
    const callerDev = await createTestDevice();

    // Rotate Google JWKS to a brand-new kid mid-flight and confirm automatic JWKS refresh succeeds
    const rotatedGoogleIdp = await createTestGoogleRsaIdp('google-rotated-key-2');

    // First auth warms AuthBrokerDO Google JWKS cache with googleIdp ('google-test-key-1')
    const hostAtt = await authenticateDeviceViaDesktopPkce(hostDev, {
      sub: 'sub-hibernate-owner',
      email: 'hib@radux.example',
    });

    // Second auth uses rotatedGoogleIdp ('google-rotated-key-2'), forcing automatic JWKS cache refresh
    const startRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/start',
      device: callerDev,
      body: { flowKind: 'desktop_pkce', hostId: callerDev.hostId, publicKeyPem: callerDev.publicKeyPem },
    });
    const startData = (await startRes.json()) as AuthStartResponse;
    const { redirectUrl, bindCookie } = await completeAuthorizeConfirmStep(startData.authUrl);
    const state = redirectUrl.searchParams.get('state')!;
    const nowSec = Math.floor(Date.now() / 1000);
    const rotatedIdToken = await signGoogleIdToken(rotatedGoogleIdp, {
      iss: 'https://accounts.google.com',
      aud: GOOGLE_CLIENT_ID,
      sub: 'sub-hibernate-owner',
      email: 'hib@radux.example',
      email_verified: true,
      iat: nowSec - 5,
      exp: nowSec + 3600,
    });
    mockGoogleOidcSuccess(rotatedGoogleIdp, rotatedIdToken);
    const cbRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/auth/callback?code=rotated-code&state=${encodeURIComponent(state)}`,
      { headers: { cookie: `__Host-ag_oauth_bind=${bindCookie}` } },
    );
    expect(cbRes.status).toBe(200);
    const pollRes = await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/auth/poll',
      device: callerDev,
      body: { sessionId: startData.sessionId },
    });
    expect(pollRes.status).toBe(200);
    const callerAtt = await attachDeviceSignature(
      ((await pollRes.json()) as { attestation: GoogleOidcBrokerAttestation }).attestation,
      callerDev,
    );

    await signedFetch({
      method: 'POST',
      pathAndQuery: '/v1/hosts/register',
      device: hostDev,
      body: { attestation: hostAtt, displayName: 'hib-host-01', autoEnrollMaxMode: 'sandbox_auto' },
    });

    const hostTicket = (await (
      await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: hostDev,
        body: { attestation: hostAtt, targetHostId: hostDev.hostId, role: 'host' },
      })
    ).json()) as RelayTicketResponse;

    const callerTicket = (await (
      await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: callerDev,
        body: { attestation: callerAtt, targetHostId: hostDev.hostId, role: 'caller' },
      })
    ).json()) as RelayTicketResponse;

    // Tampered relay ticket signature must be rejected with 401 by HostRelayDO
    const tamperedTicket = `${callerTicket.ticket.slice(0, -4)}AAAA`;
    const tamperedUp = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(tamperedTicket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(tamperedUp.status).toBe(401);
    const tamperedBody = (await tamperedUp.json()) as { error: string };
    expect(tamperedBody.error).toBe('invalid_ticket');

    const hostUp = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=host&ticket=${encodeURIComponent(hostTicket.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(hostUp.status).toBe(101);
    const hostWs = hostUp.webSocket!;
    hostWs.accept();

    const callerUp = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(callerTicket.ticket)}`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(callerUp.status).toBe(101);
    const callerWs = callerUp.webSocket!;
    callerWs.accept();

    // Evict HostRelayDO from memory (simulating Cloudflare WebSocket Hibernation)
    const relayStub = env.HOST_RELAY.get(env.HOST_RELAY.idFromName(hostDev.hostId));
    await evictDurableObject(relayStub, { webSockets: 'hibernate' });

    // Edge auto-response "ping" -> "pong" still works across hibernation
    const pongP = waitForMessage(callerWs);
    callerWs.send('ping');
    expect(await pongP).toBe('pong');

    // Sending binary frame wakes DO cleanly using deserializeAttachment() + Hibernation tags
    const hostGotFrameP = waitForMessage(hostWs);
    callerWs.send(
      makeBinaryFrame(
        RelayFrameKind.EncryptedData,
        '00000000000000000000000000000000',
        utf8Encode('post-hibernation-ciphertext'),
      ),
    );
    const hostBytes = new Uint8Array((await hostGotFrameP) as ArrayBuffer);
    const assignedConnIdHex = bytesToHex(hostBytes.subarray(2, RELAY_HEADER_BYTES));
    expect(assignedConnIdHex).not.toBe('00000000000000000000000000000000');
    expect(utf8Decode(hostBytes.subarray(RELAY_HEADER_BYTES))).toBe('post-hibernation-ciphertext');

    // Host replies back through awakened DO using that exact connIdHex
    const callerGotReplyP = waitForMessage(callerWs);
    hostWs.send(
      makeBinaryFrame(
        RelayFrameKind.EncryptedData,
        assignedConnIdHex,
        utf8Encode('post-hibernation-reply'),
      ),
    );
    const callerBytes = new Uint8Array((await callerGotReplyP) as ArrayBuffer);
    expect(utf8Decode(callerBytes.subarray(RELAY_HEADER_BYTES))).toBe('post-hibernation-reply');

    callerWs.close(1000, 'done');
    hostWs.close(1000, 'done');
  });

  describe('Optional Fail-Closed Edge Identity Allowlist (ALLOWED_EMAILS / ALLOWED_DOMAINS)', () => {
    const ORIG_ENV_SYM = Symbol('origBrokerEnv');

    async function setBrokerAllowlistEnv(overrides: {
      readonly ALLOWED_EMAILS?: string | undefined;
      readonly ALLOWED_DOMAINS?: string | undefined;
    }): Promise<void> {
      const authStub = env.AUTH_BROKER.get(env.AUTH_BROKER.idFromName('broker-v1'));
      await runInDurableObject(authStub, (instance) => {
        const inst = instance as unknown as {
          env: Record<string, unknown>;
          [ORIG_ENV_SYM]?: Record<string, unknown>;
        };
        const origEnv = inst[ORIG_ENV_SYM] ?? inst.env;
        inst[ORIG_ENV_SYM] = origEnv;
        const overlayEnv = Object.create(origEnv) as Record<string, unknown>;
        Object.defineProperties(overlayEnv, {
          ALLOWED_EMAILS: {
            value: overrides.ALLOWED_EMAILS,
            enumerable: true,
            configurable: true,
            writable: true,
          },
          ALLOWED_DOMAINS: {
            value: overrides.ALLOWED_DOMAINS,
            enumerable: true,
            configurable: true,
            writable: true,
          },
        });
        Object.defineProperty(inst, 'env', {
          value: overlayEnv,
          configurable: true,
          writable: true,
        });
      });
    }

    async function restoreBrokerAllowlistEnv(): Promise<void> {
      const authStub = env.AUTH_BROKER.get(env.AUTH_BROKER.idFromName('broker-v1'));
      await runInDurableObject(authStub, (instance) => {
        const inst = instance as unknown as {
          env: Record<string, unknown>;
          [ORIG_ENV_SYM]?: Record<string, unknown>;
        };
        if (inst[ORIG_ENV_SYM]) {
          Object.defineProperty(inst, 'env', {
            value: inst[ORIG_ENV_SYM],
            configurable: true,
            writable: true,
          });
          delete inst[ORIG_ENV_SYM];
        }
      });
    }

    afterEach(async () => {
      await restoreBrokerAllowlistEnv();
    });

    async function attemptDesktopPkceLogin(
      device: TestDeviceIdentity,
      claims: {
        readonly sub: string;
        readonly email?: string | undefined;
        readonly hd?: string | undefined;
        readonly email_verified?: boolean | undefined;
      },
      opts?: { readonly loopbackRedirectUri?: string | undefined },
    ): Promise<{
      readonly sessionId: string;
      readonly callbackRes: Response;
      readonly callbackBody: string;
      readonly pollRes: Response;
      readonly pollJson: {
        readonly status?: string;
        readonly error?: string;
        readonly attestation?: GoogleOidcBrokerAttestation;
      };
    }> {
      const startRes = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/auth/start',
        device,
        body: {
          flowKind: 'desktop_pkce',
          hostId: device.hostId,
          publicKeyPem: device.publicKeyPem,
          ...(opts?.loopbackRedirectUri ? { loopbackRedirectUri: opts.loopbackRedirectUri } : {}),
        },
      });
      expect(startRes.status).toBe(200);
      const startData = (await startRes.json()) as AuthStartResponse;

      const { redirectUrl, bindCookie } = await completeAuthorizeConfirmStep(startData.authUrl);
      const state = redirectUrl.searchParams.get('state')!;

      const nowSec = Math.floor(Date.now() / 1000);
      const idToken = await signGoogleIdToken(googleIdp, {
        iss: 'https://accounts.google.com',
        aud: GOOGLE_CLIENT_ID,
        sub: claims.sub,
        ...(claims.email !== undefined ? { email: claims.email } : {}),
        email_verified: claims.email_verified ?? true,
        ...(claims.hd !== undefined ? { hd: claims.hd } : {}),
        iat: nowSec - 5,
        exp: nowSec + 3600,
      });
      mockGoogleOidcSuccess(googleIdp, idToken, { includeTokensToVerifyDiscard: true });

      const callbackRes = await SELF.fetch(
        `${BROKER_ORIGIN}/v1/auth/callback?code=edge-allowlist-code&state=${encodeURIComponent(state)}`,
        {
          redirect: 'manual',
          headers: { cookie: `__Host-ag_oauth_bind=${bindCookie}` },
        },
      );
      const callbackBody = await callbackRes.text();

      const pollRes = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/auth/poll',
        device,
        body: { sessionId: startData.sessionId },
      });
      const pollJson = (await pollRes.json()) as {
        readonly status?: string;
        readonly error?: string;
        readonly attestation?: GoogleOidcBrokerAttestation;
      };

      return { sessionId: startData.sessionId, callbackRes, callbackBody, pollRes, pollJson };
    }

    it('preserves open self-hosted login when ALLOWED_EMAILS and ALLOWED_DOMAINS are unset or whitespace-only', async () => {
      // 1. Default (both unset) allows both Workspace and consumer Gmail logins
      const devDefault1 = await createTestDevice();
      const resDefault1 = await attemptDesktopPkceLogin(devDefault1, {
        sub: 'sub-open-gmail',
        email: 'open.user@gmail.com',
      });
      expect(resDefault1.callbackRes.status).toBe(200);
      expect(resDefault1.pollRes.status).toBe(200);
      expect(resDefault1.pollJson.status).toBe('completed');
      expect(resDefault1.pollJson.attestation?.principal.email).toBe('open.user@gmail.com');

      // 2. Whitespace-only / empty-segment env vars must NOT accidentally lock everyone out
      await setBrokerAllowlistEnv({
        ALLOWED_EMAILS: '   ,  , \t ',
        ALLOWED_DOMAINS: '  , ',
      });
      const devWhitespace = await createTestDevice();
      const resWhitespace = await attemptDesktopPkceLogin(devWhitespace, {
        sub: 'sub-open-ws',
        email: 'anyone@example.org',
      });
      expect(resWhitespace.callbackRes.status).toBe(200);
      expect(resWhitespace.pollRes.status).toBe(200);
      expect(resWhitespace.pollJson.status).toBe('completed');
      expect(resWhitespace.pollJson.attestation?.principal.email).toBe('anyone@example.org');
    });

    it('enforces ALLOWED_EMAILS case-insensitively and fails closed (403 + zero minted attestation + zero stored tokens) for unlisted or unverified accounts', async () => {
      await setBrokerAllowlistEnv({
        ALLOWED_EMAILS: ' Alice.Dev@Example.COM ,  personal.user@gmail.com , ',
        ALLOWED_DOMAINS: undefined,
      });

      // Listed email matches case-insensitively
      const allowedDev = await createTestDevice();
      const allowedRes = await attemptDesktopPkceLogin(allowedDev, {
        sub: 'sub-allowed-alice',
        email: 'ALICE.DEV@example.com',
      });
      expect(allowedRes.callbackRes.status).toBe(200);
      expect(allowedRes.pollRes.status).toBe(200);
      expect(allowedRes.pollJson.status).toBe('completed');
      expect(allowedRes.pollJson.attestation?.principal.email).toBe('ALICE.DEV@example.com');

      // Unlisted email fails closed with HTTP 403 HTML (never redirects to loopback, never mints attestation)
      const rejectedDev = await createTestDevice();
      const rejectedRes = await attemptDesktopPkceLogin(
        rejectedDev,
        {
          sub: 'sub-unlisted-eve',
          email: 'eve@example.com',
        },
        { loopbackRedirectUri: 'http://127.0.0.1:41234/callback' },
      );
      expect(rejectedRes.callbackRes.status).toBe(403);
      expect(rejectedRes.callbackRes.headers.get('content-type')).toContain('text/html');
      expect(rejectedRes.callbackRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      expect(rejectedRes.callbackRes.headers.get('location')).toBeNull();
      expect(rejectedRes.callbackBody).toContain('Account Not Authorized');
      // Must NOT leak configured allowlist values to rejected callers
      expect(rejectedRes.callbackBody.toLowerCase()).not.toContain('alice.dev@example.com');
      expect(rejectedRes.callbackBody.toLowerCase()).not.toContain('personal.user@gmail.com');

      // Poll returns 400 failed with zero minted attestation
      expect(rejectedRes.pollRes.status).toBe(400);
      expect(rejectedRes.pollJson.status).toBe('failed');
      expect(rejectedRes.pollJson.error).toBe('broker_allowlist_denied');
      expect(rejectedRes.pollJson.attestation).toBeUndefined();

      // Verify SQLite state directly: session failed, pkce_verifier wiped, no attestation, no attested_devices row, zero Google tokens
      const authStub = env.AUTH_BROKER.get(env.AUTH_BROKER.idFromName('broker-v1'));
      await runInDurableObject(authStub, async (_instance, stateObj) => {
        const sessionRows = stateObj.storage.sql
          .exec(
            'SELECT status, pkce_verifier, attestation_json, error_message FROM oauth_sessions WHERE session_id = ?',
            rejectedRes.sessionId,
          )
          .toArray() as Array<{
          status: string;
          pkce_verifier: string;
          attestation_json: string | null;
          error_message: string | null;
        }>;
        expect(sessionRows.length).toBe(1);
        expect(sessionRows[0]!.status).toBe('failed');
        expect(sessionRows[0]!.pkce_verifier).toBe('');
        expect(sessionRows[0]!.attestation_json).toBeNull();
        expect(sessionRows[0]!.error_message).toBe('broker_allowlist_denied');
        expect(JSON.stringify(sessionRows)).not.toContain('SECRET_ACCESS_TOKEN');
        expect(JSON.stringify(sessionRows)).not.toContain('SECRET_REFRESH_TOKEN');

        const attestedRows = stateObj.storage.sql
          .exec('SELECT device_host_id FROM attested_devices WHERE device_host_id = ?', rejectedDev.hostId)
          .toArray();
        expect(attestedRows).toEqual([]);
      });

      // Listed email with email_verified=false MUST still fail closed before allowlist evaluation
      const unverifiedDev = await createTestDevice();
      const unverifiedRes = await attemptDesktopPkceLogin(unverifiedDev, {
        sub: 'sub-unverified-alice',
        email: 'alice.dev@example.com',
        email_verified: false,
      });
      expect(unverifiedRes.callbackRes.status).toBe(403);
      expect(unverifiedRes.pollRes.status).toBe(400);
      expect(unverifiedRes.pollJson.status).toBe('failed');
      expect(unverifiedRes.pollJson.error).toContain('email_verified');
      expect(unverifiedRes.pollJson.attestation).toBeUndefined();
    });

    it('enforces ALLOWED_DOMAINS strictly via signed id_token.hd and rejects consumer accounts without matching hd (never splits email)', async () => {
      await setBrokerAllowlistEnv({
        ALLOWED_EMAILS: undefined,
        ALLOWED_DOMAINS: ' Radux.Example. ,  ',
      });

      // Verified Google Workspace account with matching signed `hd` succeeds (case-insensitive & trailing DNS dot normalized)
      const wsDev = await createTestDevice();
      const wsRes = await attemptDesktopPkceLogin(wsDev, {
        sub: 'sub-ws-member',
        email: 'engineer@radux.example',
        hd: 'Radux.Example',
      });
      expect(wsRes.callbackRes.status).toBe(200);
      expect(wsRes.pollRes.status).toBe(200);
      expect(wsRes.pollJson.status).toBe('completed');
      expect(wsRes.pollJson.attestation?.principal.hd).toBe('Radux.Example');

      // Trailing DNS dot on signed `hd` also normalizes cleanly
      const wsDotDev = await createTestDevice();
      const wsDotRes = await attemptDesktopPkceLogin(wsDotDev, {
        sub: 'sub-ws-member-dot',
        email: 'engineer2@radux.example',
        hd: 'radux.example.',
      });
      expect(wsDotRes.callbackRes.status).toBe(200);
      expect(wsDotRes.pollRes.status).toBe(200);
      expect(wsDotRes.pollJson.status).toBe('completed');

      // Consumer Gmail (no `hd` claim) is rejected fail-closed
      const gmailDev = await createTestDevice();
      const gmailRes = await attemptDesktopPkceLogin(gmailDev, {
        sub: 'sub-consumer-gmail',
        email: 'consumer@gmail.com',
      });
      expect(gmailRes.callbackRes.status).toBe(403);
      expect(gmailRes.pollRes.status).toBe(400);
      expect(gmailRes.pollJson.status).toBe('failed');
      expect(gmailRes.pollJson.error).toBe('broker_allowlist_denied');
      expect(gmailRes.pollJson.attestation).toBeUndefined();

      // Anti-spoofing: account whose email ends with @radux.example WITHOUT signed `hd` claim MUST be rejected!
      const spoofNoHdDev = await createTestDevice();
      const spoofNoHdRes = await attemptDesktopPkceLogin(spoofNoHdDev, {
        sub: 'sub-spoof-no-hd',
        email: 'spoof@radux.example',
      });
      expect(spoofNoHdRes.callbackRes.status).toBe(403);
      expect(spoofNoHdRes.pollRes.status).toBe(400);
      expect(spoofNoHdRes.pollJson.status).toBe('failed');
      expect(spoofNoHdRes.pollJson.error).toBe('broker_allowlist_denied');
      expect(spoofNoHdRes.pollJson.attestation).toBeUndefined();

      // Anti-spoofing: account with @radux.example email but DIFFERENT signed `hd` MUST be rejected!
      const spoofWrongHdDev = await createTestDevice();
      const spoofWrongHdRes = await attemptDesktopPkceLogin(spoofWrongHdDev, {
        sub: 'sub-spoof-wrong-hd',
        email: 'spoof@radux.example',
        hd: 'other-org.example',
      });
      expect(spoofWrongHdRes.callbackRes.status).toBe(403);
      expect(spoofWrongHdRes.pollRes.status).toBe(400);
      expect(spoofWrongHdRes.pollJson.status).toBe('failed');
      expect(spoofWrongHdRes.pollJson.error).toBe('broker_allowlist_denied');
      expect(spoofWrongHdRes.pollJson.attestation).toBeUndefined();

      // Workspace `hd` match with email_verified=false MUST still fail closed before allowlist evaluation
      const unverifiedWsDev = await createTestDevice();
      const unverifiedWsRes = await attemptDesktopPkceLogin(unverifiedWsDev, {
        sub: 'sub-ws-unverified',
        email: 'unverified@radux.example',
        hd: 'radux.example',
        email_verified: false,
      });
      expect(unverifiedWsRes.callbackRes.status).toBe(403);
      expect(unverifiedWsRes.pollRes.status).toBe(400);
      expect(unverifiedWsRes.pollJson.error).toContain('email_verified');
      expect(unverifiedWsRes.pollJson.attestation).toBeUndefined();
    });

    it('supports combined ALLOWED_DOMAINS + ALLOWED_EMAILS cross-linking while rejecting third-party accounts', async () => {
      await setBrokerAllowlistEnv({
        ALLOWED_DOMAINS: 'radux.example',
        ALLOWED_EMAILS: 'operator.personal@gmail.com',
      });

      // 1. Workspace account matches ALLOWED_DOMAINS
      const workDev = await createTestDevice();
      const workRes = await attemptDesktopPkceLogin(workDev, {
        sub: 'sub-combo-work',
        email: 'admin@radux.example',
        hd: 'radux.example',
      });
      expect(workRes.callbackRes.status).toBe(200);
      expect(workRes.pollRes.status).toBe(200);
      expect(workRes.pollJson.status).toBe('completed');
      expect(workRes.pollJson.attestation?.principal.hd).toBe('radux.example');

      // 2. Explicit cross-linked personal Gmail matches ALLOWED_EMAILS (case-insensitive)
      const personalDev = await createTestDevice();
      const personalRes = await attemptDesktopPkceLogin(personalDev, {
        sub: 'sub-combo-personal',
        email: 'Operator.Personal@GMAIL.com',
      });
      expect(personalRes.callbackRes.status).toBe(200);
      expect(personalRes.pollRes.status).toBe(200);
      expect(personalRes.pollJson.status).toBe('completed');
      expect(personalRes.pollJson.attestation?.principal.email).toBe('Operator.Personal@GMAIL.com');

      // 3. Third-party Workspace account rejected
      const otherOrgDev = await createTestDevice();
      const otherOrgRes = await attemptDesktopPkceLogin(otherOrgDev, {
        sub: 'sub-combo-other-org',
        email: 'member@other.example',
        hd: 'other.example',
      });
      expect(otherOrgRes.callbackRes.status).toBe(403);
      expect(otherOrgRes.pollRes.status).toBe(400);
      expect(otherOrgRes.pollJson.status).toBe('failed');
      expect(otherOrgRes.pollJson.error).toBe('broker_allowlist_denied');
      expect(otherOrgRes.pollJson.attestation).toBeUndefined();

      // 4. Third-party consumer Gmail rejected
      const strangerGmailDev = await createTestDevice();
      const strangerGmailRes = await attemptDesktopPkceLogin(strangerGmailDev, {
        sub: 'sub-combo-stranger',
        email: 'stranger@gmail.com',
      });
      expect(strangerGmailRes.callbackRes.status).toBe(403);
      expect(strangerGmailRes.pollRes.status).toBe(400);
      expect(strangerGmailRes.pollJson.status).toBe('failed');
      expect(strangerGmailRes.pollJson.error).toBe('broker_allowlist_denied');
      expect(strangerGmailRes.pollJson.attestation).toBeUndefined();

      // 5. Unlisted email ending with @radux.example but missing `hd` still rejected
      const spoofComboDev = await createTestDevice();
      const spoofComboRes = await attemptDesktopPkceLogin(spoofComboDev, {
        sub: 'sub-combo-spoof',
        email: 'fake@radux.example',
      });
      expect(spoofComboRes.callbackRes.status).toBe(403);
      expect(spoofComboRes.pollRes.status).toBe(400);
      expect(spoofComboRes.pollJson.status).toBe('failed');
      expect(spoofComboRes.pollJson.error).toBe('broker_allowlist_denied');
      expect(spoofComboRes.pollJson.attestation).toBeUndefined();
    });

    it('immediately rejects previously-attested accounts (HTTP 403) on /v1/hosts/register, /v1/hosts/discover, and /v1/relay/ticket after removal from ALLOWED_EMAILS / ALLOWED_DOMAINS while keeping /v1/devices/revoke and /v1/revocations callable', async () => {
      await setBrokerAllowlistEnv({
        ALLOWED_DOMAINS: 'radux.example',
        ALLOWED_EMAILS: 'operator.personal@gmail.com',
      });

      const hostDev = await createTestDevice();
      const personalDev = await createTestDevice();

      const hostAtt = await authenticateDeviceViaDesktopPkce(hostDev, {
        sub: 'sub-post-oauth-host',
        email: 'owner@radux.example',
        hd: 'radux.example',
      });
      const personalAtt = await authenticateDeviceViaDesktopPkce(personalDev, {
        sub: 'sub-post-oauth-personal',
        email: 'operator.personal@gmail.com',
      });

      // Baseline while both accounts are allowed: register, discover, and relay ticket all succeed
      const baselineReg = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/register',
        device: hostDev,
        body: {
          attestation: hostAtt,
          displayName: 'post-oauth-host',
          autoEnrollMaxMode: 'sandbox_auto',
          allowedIdentities: [
            {
              kind: 'email',
              iss: 'https://accounts.google.com',
              email: 'operator.personal@gmail.com',
              requireVerified: true,
            },
          ],
        },
      });
      expect(baselineReg.status).toBe(200);

      const baselineDisc = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/discover',
        device: personalDev,
        body: { attestation: personalAtt },
      });
      expect(baselineDisc.status).toBe(200);

      const baselineTicket = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: personalDev,
        body: { attestation: personalAtt, targetHostId: hostDev.hostId, role: 'caller' },
      });
      expect(baselineTicket.status).toBe(200);

      // 1. Remove personal Gmail from ALLOWED_EMAILS (keep Workspace domain active)
      await setBrokerAllowlistEnv({
        ALLOWED_DOMAINS: 'radux.example',
        ALLOWED_EMAILS: undefined,
      });

      const deniedPersonalReg = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/register',
        device: personalDev,
        body: {
          attestation: personalAtt,
          displayName: 'REMOVED-PERSONAL',
          autoEnrollMaxMode: 'sandbox_auto',
        },
      });
      expect(deniedPersonalReg.status).toBe(403);
      expect(((await deniedPersonalReg.json()) as { error: string }).error).toBe('broker_allowlist_denied');

      const deniedPersonalDisc = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/discover',
        device: personalDev,
        body: { attestation: personalAtt },
      });
      expect(deniedPersonalDisc.status).toBe(403);
      expect(((await deniedPersonalDisc.json()) as { error: string }).error).toBe('broker_allowlist_denied');

      const deniedPersonalTicket = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: personalDev,
        body: { attestation: personalAtt, targetHostId: hostDev.hostId, role: 'caller' },
      });
      expect(deniedPersonalTicket.status).toBe(403);
      expect(((await deniedPersonalTicket.json()) as { error: string }).error).toBe('broker_allowlist_denied');

      // Still-allowed Workspace host remains functional
      const stillAllowedHostTicket = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: hostDev,
        body: { attestation: hostAtt, targetHostId: hostDev.hostId, role: 'host' },
      });
      expect(stillAllowedHostTicket.status).toBe(200);

      // Removed personal device CAN still query /v1/revocations (via X-AG-Attestation) and self-revoke on logout
      const personalAttHeader = base64UrlEncode(utf8Encode(JSON.stringify(personalAtt)));
      const personalRevocationsRes = await signedFetch({
        method: 'GET',
        pathAndQuery: '/v1/revocations',
        device: personalDev,
        extraHeaders: { [POP_HEADER_ATTESTATION]: personalAttHeader },
      });
      expect(personalRevocationsRes.status).toBe(200);

      const personalSelfRevoke = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/devices/revoke',
        device: personalDev,
        body: {
          attestation: personalAtt,
          deviceHostId: personalDev.hostId,
          reason: 'logout_after_allowlist_removal',
        },
      });
      expect(personalSelfRevoke.status).toBe(200);
      expect(((await personalSelfRevoke.json()) as { revoked: boolean }).revoked).toBe(true);

      // 2. Now remove radux.example from ALLOWED_DOMAINS as well
      await setBrokerAllowlistEnv({
        ALLOWED_DOMAINS: 'other-org.example',
        ALLOWED_EMAILS: undefined,
      });

      const deniedHostReg = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/register',
        device: hostDev,
        body: {
          attestation: hostAtt,
          displayName: 'post-oauth-host',
          autoEnrollMaxMode: 'sandbox_auto',
        },
      });
      expect(deniedHostReg.status).toBe(403);
      expect(((await deniedHostReg.json()) as { error: string }).error).toBe('broker_allowlist_denied');

      const deniedHostDisc = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/discover',
        device: hostDev,
        body: { attestation: hostAtt },
      });
      expect(deniedHostDisc.status).toBe(403);
      expect(((await deniedHostDisc.json()) as { error: string }).error).toBe('broker_allowlist_denied');

      const deniedHostTicket = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/relay/ticket',
        device: hostDev,
        body: { attestation: hostAtt, targetHostId: hostDev.hostId, role: 'host' },
      });
      expect(deniedHostTicket.status).toBe(403);
      expect(((await deniedHostTicket.json()) as { error: string }).error).toBe('broker_allowlist_denied');

      // Removed host CAN still sync revocations (both PoP-only and X-AG-Attestation) and self-revoke
      const hostRevocationsPop = await signedFetch({
        method: 'GET',
        pathAndQuery: '/v1/revocations',
        device: hostDev,
      });
      expect(hostRevocationsPop.status).toBe(200);

      const hostAttHeader = base64UrlEncode(utf8Encode(JSON.stringify(hostAtt)));
      const hostRevocationsAtt = await signedFetch({
        method: 'GET',
        pathAndQuery: '/v1/revocations',
        device: hostDev,
        extraHeaders: { [POP_HEADER_ATTESTATION]: hostAttHeader },
      });
      expect(hostRevocationsAtt.status).toBe(200);

      const hostSelfRevoke = await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/devices/revoke',
        device: hostDev,
        body: {
          attestation: hostAtt,
          deviceHostId: hostDev.hostId,
          reason: 'domain_removed_logout',
        },
      });
      expect(hostSelfRevoke.status).toBe(200);
      expect(((await hostSelfRevoke.json()) as { revoked: boolean }).revoked).toBe(true);
    });

    it('rejects caller-forged Control (0x03) frames on HostRelayDO and rejects forged SwarmBoardDO tickets at edge without initializing SQLite', async () => {
      const hostDev = await createTestDevice();
      const callerDev = await createTestDevice();
      const hostAtt = await authenticateDeviceViaDesktopPkce(hostDev, {
        sub: 'sub-ctrl-test',
        email: 'ctrl@example.com',
      });
      const callerAtt = await authenticateDeviceViaDesktopPkce(callerDev, {
        sub: 'sub-ctrl-test',
        email: 'ctrl@example.com',
      });
      await signedFetch({
        method: 'POST',
        pathAndQuery: '/v1/hosts/register',
        device: hostDev,
        body: { attestation: hostAtt, displayName: 'server-02', autoEnrollMaxMode: 'sandbox_auto' },
      });

      const hostTicket = (await (
        await signedFetch({
          method: 'POST',
          pathAndQuery: '/v1/relay/ticket',
          device: hostDev,
          body: { attestation: hostAtt, targetHostId: hostDev.hostId, role: 'host' },
        })
      ).json()) as RelayTicketResponse;
      const callerTicket = (await (
        await signedFetch({
          method: 'POST',
          pathAndQuery: '/v1/relay/ticket',
          device: callerDev,
          body: { attestation: callerAtt, targetHostId: hostDev.hostId, role: 'caller' },
        })
      ).json()) as RelayTicketResponse;

      const hostUp = await SELF.fetch(
        `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=host&ticket=${encodeURIComponent(hostTicket.ticket)}`,
        { headers: { upgrade: 'websocket' } },
      );
      expect(hostUp.status).toBe(101);
      const hostWs = hostUp.webSocket!;
      hostWs.accept();

      const callerUp = await SELF.fetch(
        `${BROKER_ORIGIN}/v1/relay/ws?hostId=${hostDev.hostId}&role=caller&ticket=${encodeURIComponent(callerTicket.ticket)}`,
        { headers: { upgrade: 'websocket' } },
      );
      expect(callerUp.status).toBe(101);
      const callerWs = callerUp.webSocket!;
      callerWs.accept();

      const callerCloseP = waitForClose(callerWs);
      const forgedCtrl = makeBinaryFrame(
        RelayFrameKind.Control,
        '00000000000000000000000000000000',
        utf8Encode(JSON.stringify({ v: 1, type: 'device_revoked', deviceHostId: hostDev.hostId })),
      );
      callerWs.send(forgedCtrl);
      const closed = await callerCloseP;
      expect(closed.code).toBe(1008);
      hostWs.close(1000, 'done');

      // Forged swarm board ticket is rejected at the edge without instantiating SwarmBoardDO SQLite tables
      const forgedScope = 'a'.repeat(64);
      const forgedPayloadB64u = base64UrlEncode(
        utf8Encode(
          JSON.stringify({
            v: 1,
            jti: 'jti-forged',
            kid: 'agbk-forged',
            swarmId: 'forged-swarm-edge',
            boardScope: forgedScope,
            ownerIss: 'https://accounts.google.com',
            ownerSub: 'sub-forged',
            peerHostId: hostDev.hostId,
            iat: Math.floor(Date.now() / 1000) - 5,
            exp: Math.floor(Date.now() / 1000) + 60,
          }),
        ),
      );
      const forgedRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/forged-swarm-edge/posts`, {
        method: 'GET',
        headers: { authorization: `Bearer agst1.${forgedPayloadB64u}.${base64UrlEncode(new Uint8Array(64))}` },
      });
      expect(forgedRes.status).toBe(401);

      const forgedStub = env.SWARM_BOARD.get(env.SWARM_BOARD.idFromName(forgedScope));
      const tableCount = await runInDurableObject(forgedStub, (_instance, stateObj) => {
        const rows = stateObj.storage.sql
          .exec("SELECT COUNT(*) AS cnt FROM sqlite_master WHERE type = 'table'")
          .toArray() as Array<{ cnt: number }>;
        return Number(rows[0]?.cnt ?? 0);
      });
      expect(tableCount).toBe(0);
    });
  });
});
