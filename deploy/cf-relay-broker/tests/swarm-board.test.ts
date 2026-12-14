import { env } from 'cloudflare:workers';
import { runInDurableObject, SELF } from 'cloudflare:test';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  base64UrlEncode,
  buildDeviceIdentityClaimPayload,
  buildPopCanonicalString,
  canonicalJson,
  computePkceChallengeS256,
  derToPem,
  deriveHostIdFromPem,
  generateRandomHex,
  sha256Hex,
  signCanonicalPayload,
  signEd25519Bytes,
  utf8Encode,
} from '../src/crypto.js';
import {
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  SWARM_MAX_CIPHERTEXT_BYTES,
  type AuthStartResponse,
  type GoogleOidcBrokerAttestation,
  type SwarmTicketResponse,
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
  return { hostId, publicKey: pair.publicKey, privateKey: pair.privateKey, publicKeyPem };
}

async function createTestGoogleRsaIdp(kid = 'google-swarm-test-1'): Promise<TestGoogleRsaIdp> {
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
    publicJwk: { kty: 'RSA', alg: 'RS256', use: 'sig', kid, n: pubJwk.n, e: pubJwk.e },
  };
}

async function signGoogleIdToken(
  idp: TestGoogleRsaIdp,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = { alg: 'RS256', typ: 'JWT', kid: idp.kid };
  const headerB64u = base64UrlEncode(utf8Encode(JSON.stringify(header)));
  const payloadB64u = base64UrlEncode(utf8Encode(JSON.stringify(claims)));
  const signingInput = utf8Encode(`${headerB64u}.${payloadB64u}`);
  const sig = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, idp.privateKey, signingInput);
  return `${headerB64u}.${payloadB64u}.${base64UrlEncode(new Uint8Array(sig))}`;
}

async function signPopJsonPost(
  device: TestDeviceIdentity,
  pathAndQuery: string,
  bodyObj: unknown,
): Promise<Response> {
  const bodyStr = JSON.stringify(bodyObj);
  const bodySha = await sha256Hex(utf8Encode(bodyStr));
  const ts = Date.now();
  const nonce = generateRandomHex(16);
  const canonical = buildPopCanonicalString({
    method: 'POST',
    pathAndQuery,
    targetHostId: BROKER_ORIGIN,
    peerHostId: device.hostId,
    timestampMs: ts,
    nonce,
    bodySha256Hex: bodySha,
  });
  const sig = await signEd25519Bytes(utf8Encode(canonical), device.privateKey);
  return SELF.fetch(`${BROKER_ORIGIN}${pathAndQuery}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      [POP_HEADER_PEER_ID]: device.hostId,
      [POP_HEADER_TIMESTAMP]: String(ts),
      [POP_HEADER_NONCE]: nonce,
      [POP_HEADER_SIGNATURE]: sig,
    },
    body: bodyStr,
  });
}

async function mintAttestationForUser(
  device: TestDeviceIdentity,
  sub: string,
  email: string,
): Promise<GoogleOidcBrokerAttestation> {
  const startRes = await signPopJsonPost(device, '/v1/auth/start', {
    flowKind: 'desktop_pkce',
    hostId: device.hostId,
    publicKeyPem: device.publicKeyPem,
  });
  expect(startRes.status).toBe(200);
  const started = (await startRes.json()) as AuthStartResponse;

  const getRes = await SELF.fetch(started.authUrl, { redirect: 'manual' });
  expect(getRes.status).toBe(200);
  const csrfCookie =
    (getRes.headers.get('set-cookie') ?? '').match(/(?:^|,\s*)__Host-ag_oauth_csrf=([^;]+)/)?.[1] ?? '';
  const html = await getRes.text();
  const csrfToken = html.match(/name=["']csrf_token["'][^>]*value=["']([^"']+)["']/i)?.[1] ?? '';
  const sessionId = html.match(/name=["']session["'][^>]*value=["']([^"']+)["']/i)?.[1] ?? '';
  expect(csrfCookie.length).toBeGreaterThan(10);
  expect(csrfToken.length).toBeGreaterThan(10);

  const authRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/auth/authorize`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: `__Host-ag_oauth_csrf=${csrfCookie}`,
    },
    body: new URLSearchParams({ session: sessionId, csrf_token: csrfToken }).toString(),
    redirect: 'manual',
  });
  expect(authRes.status).toBe(302);
  const bindCookie =
    (authRes.headers.get('set-cookie') ?? '').match(/(?:^|,\s*)__Host-ag_oauth_bind=([^;]+)/)?.[1] ?? '';
  expect(bindCookie.length).toBeGreaterThan(10);
  const googleRedirect = new URL(authRes.headers.get('location')!);
  const state = googleRedirect.searchParams.get('state')!;
  const challenge = googleRedirect.searchParams.get('code_challenge')!;

  const nowSec = Math.floor(Date.now() / 1000);
  const idToken = await signGoogleIdToken(googleIdp, {
    iss: 'https://accounts.google.com',
    aud: GOOGLE_CLIENT_ID,
    sub,
    email,
    email_verified: true,
    iat: nowSec,
    exp: nowSec + 3600,
  });

  const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (u.includes('oauth2.googleapis.com/token')) {
      const form = new URLSearchParams(String(init?.body ?? ''));
      const verifier = form.get('code_verifier') ?? '';
      expect(await computePkceChallengeS256(verifier)).toBe(challenge);
      return new Response(JSON.stringify({ id_token: idToken }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (u.includes('googleapis.com/oauth2/v3/certs')) {
      return new Response(JSON.stringify({ keys: [googleIdp.publicJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    throw new Error(`Unexpected external fetch: ${u}`);
  });

  try {
    const cbRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/auth/callback?code=fake-auth-code&state=${encodeURIComponent(state)}`,
      { headers: { cookie: `__Host-ag_oauth_bind=${bindCookie}` } },
    );
    expect(cbRes.status).toBe(200);
  } finally {
    fetchSpy.mockRestore();
  }

  const pollRes = await signPopJsonPost(device, '/v1/auth/poll', { sessionId: started.sessionId });
  expect(pollRes.status).toBe(200);
  const polled = (await pollRes.json()) as { status: string; attestation: GoogleOidcBrokerAttestation };
  expect(polled.status).toBe('completed');

  const deviceSignature = await signCanonicalPayload(
    buildDeviceIdentityClaimPayload({
      brokerUrl: polled.attestation.brokerUrl,
      deviceHostId: polled.attestation.deviceHostId,
      expiresAt: polled.attestation.expiresAt,
      issuedAt: polled.attestation.issuedAt,
      principal: polled.attestation.principal,
    }),
    device.privateKey,
  );
  return { ...polled.attestation, deviceSignature };
}

beforeAll(async () => {
  googleIdp = await createTestGoogleRsaIdp();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Stage 2: SwarmBoardDO E2EE Persistence, Isolation, Targeted Hibernated WS & GC', () => {
  it('mints swarm tickets, stores opaque ciphertext idempotently, isolates accounts, and enforces sender/size bounds', async () => {
    const devA1 = await createTestDevice();
    const devA2 = await createTestDevice();
    const devB1 = await createTestDevice();

    const attA1 = await mintAttestationForUser(devA1, 'sub-owner-alpha', 'alpha@example.com');
    const attA2 = await mintAttestationForUser(devA2, 'sub-owner-alpha', 'alpha@example.com');
    const attB1 = await mintAttestationForUser(devB1, 'sub-owner-bravo', 'bravo@example.com');

    const swarmId = 'swarm-stage2-e2ee-1';

    const tA1Res = await signPopJsonPost(devA1, '/v1/swarm/ticket', {
      attestation: attA1,
      swarmId,
      workerName: 'worker-a1',
    });
    expect(tA1Res.status).toBe(200);
    const ticketA1 = (await tA1Res.json()) as SwarmTicketResponse;
    expect(ticketA1.swarmId).toBe(swarmId);
    expect(ticketA1.ticket.startsWith('agst1.')).toBe(true);

    const tA2Res = await signPopJsonPost(devA2, '/v1/swarm/ticket', {
      attestation: attA2,
      swarmId,
      workerName: 'worker-a2',
    });
    expect(tA2Res.status).toBe(200);
    const ticketA2 = (await tA2Res.json()) as SwarmTicketResponse;
    expect(ticketA2.boardScope).toBe(ticketA1.boardScope);

    const tB1Res = await signPopJsonPost(devB1, '/v1/swarm/ticket', {
      attestation: attB1,
      swarmId,
      workerName: 'worker-b1',
    });
    expect(tB1Res.status).toBe(200);
    const ticketB1 = (await tB1Res.json()) as SwarmTicketResponse;
    // Different owner account MUST derive a completely isolated boardScope
    expect(ticketB1.boardScope).not.toBe(ticketA1.boardScope);

    const ivB64u = base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)));
    const ctB64u = base64UrlEncode(crypto.getRandomValues(new Uint8Array(64)));

    // 1. Valid ciphertext post from A1
    const postRes1 = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/posts`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${ticketA1.ticket}`,
        [POP_HEADER_PEER_ID]: devA1.hostId,
      },
      body: JSON.stringify({
        clientPostId: 'cid-1',
        senderHostId: devA1.hostId,
        senderWorker: 'worker-a1',
        channel: 'main',
        wakeTargets: ['@worker-a2'],
        ivB64u,
        ciphertextB64u: ctB64u,
      }),
    });
    expect(postRes1.status).toBe(201);
    const posted1 = (await postRes1.json()) as { entry: { seq: number }; duplicate: boolean };
    expect(posted1.duplicate).toBe(false);
    expect(posted1.entry.seq).toBe(1);

    // 2. Idempotent retry returns same seq with duplicate=true
    const postResDup = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/posts`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${ticketA1.ticket}`,
        [POP_HEADER_PEER_ID]: devA1.hostId,
      },
      body: JSON.stringify({
        clientPostId: 'cid-1',
        senderHostId: devA1.hostId,
        senderWorker: 'worker-a1',
        channel: 'main',
        wakeTargets: ['@worker-a2'],
        ivB64u,
        ciphertextB64u: ctB64u,
      }),
    });
    expect(postResDup.status).toBe(200);
    const postedDup = (await postResDup.json()) as { entry: { seq: number }; duplicate: boolean };
    expect(postedDup.duplicate).toBe(true);
    expect(postedDup.entry.seq).toBe(1);

    // 3. Same-account peer A2 reads A1's encrypted post
    const listA2 = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/posts?since=0`, {
      headers: { authorization: `Bearer ${ticketA2.ticket}`, [POP_HEADER_PEER_ID]: devA2.hostId },
    });
    expect(listA2.status).toBe(200);
    const dataA2 = (await listA2.json()) as { headSeq: number; posts: Array<{ clientPostId: string }> };
    expect(dataA2.headSeq).toBe(1);
    expect(dataA2.posts.length).toBe(1);
    expect(dataA2.posts[0]?.clientPostId).toBe('cid-1');

    // 4. Different account B1 sees EMPTY board (strict tenant isolation!)
    const listB1 = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/posts?since=0`, {
      headers: { authorization: `Bearer ${ticketB1.ticket}`, [POP_HEADER_PEER_ID]: devB1.hostId },
    });
    expect(listB1.status).toBe(200);
    const dataB1 = (await listB1.json()) as { headSeq: number; posts: unknown[] };
    expect(dataB1.headSeq).toBe(0);
    expect(dataB1.posts.length).toBe(0);

    // 5. Spoofed senderHostId rejected with 403
    const spoofRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/posts`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${ticketA1.ticket}`,
        [POP_HEADER_PEER_ID]: devA1.hostId,
      },
      body: JSON.stringify({
        clientPostId: 'cid-spoof',
        senderHostId: devA2.hostId, // mismatch!
        senderWorker: 'worker-a2',
        channel: 'main',
        wakeTargets: [],
        ivB64u,
        ciphertextB64u: ctB64u,
      }),
    });
    expect(spoofRes.status).toBe(403);

    // 6. Oversized >64 KiB ciphertext rejected with 413
    const oversizedCt = base64UrlEncode(new Uint8Array(SWARM_MAX_CIPHERTEXT_BYTES + 64));
    const bigRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/posts`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${ticketA1.ticket}`,
        [POP_HEADER_PEER_ID]: devA1.hostId,
      },
      body: JSON.stringify({
        clientPostId: 'cid-big',
        senderHostId: devA1.hostId,
        senderWorker: 'worker-a1',
        channel: 'main',
        wakeTargets: [],
        ivB64u,
        ciphertextB64u: oversizedCt,
      }),
    });
    expect(bigRes.status).toBe(413);

    // 7. Roster upsert & query works
    const rosterPost = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/members`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${ticketA1.ticket}`,
        [POP_HEADER_PEER_ID]: devA1.hostId,
      },
      body: JSON.stringify({
        workerName: 'worker-a1',
        role: 'implementer',
        phase: 'RUNNING',
        wakeMode: 'mentions',
        channels: ['main', 'backend'],
      }),
    });
    expect(rosterPost.status).toBe(200);
    const rosterGet = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/roster`, {
      headers: { authorization: `Bearer ${ticketA2.ticket}`, [POP_HEADER_PEER_ID]: devA2.hostId },
    });
    expect(rosterGet.status).toBe(200);
    const rosterData = (await rosterGet.json()) as { members: Array<{ workerName: string }> };
    expect(rosterData.members.some((m) => m.workerName === 'worker-a1')).toBe(true);
  });

  it('routes hibernated WebSocket wakeup notifications ONLY to matching @mentions and purges expired boards on alarm()', async () => {
    const devA = await createTestDevice();
    const devB = await createTestDevice();
    const devC = await createTestDevice();
    const attA = await mintAttestationForUser(devA, 'sub-ws-owner', 'ws@example.com');
    const attB = await mintAttestationForUser(devB, 'sub-ws-owner', 'ws@example.com');
    const attC = await mintAttestationForUser(devC, 'sub-ws-owner', 'ws@example.com');

    const swarmId = 'swarm-ws-wake-1';
    const ticketA = (await (
      await signPopJsonPost(devA, '/v1/swarm/ticket', { attestation: attA, swarmId })
    ).json()) as SwarmTicketResponse;
    const ticketB = (await (
      await signPopJsonPost(devB, '/v1/swarm/ticket', { attestation: attB, swarmId })
    ).json()) as SwarmTicketResponse;
    const ticketC = (await (
      await signPopJsonPost(devC, '/v1/swarm/ticket', { attestation: attC, swarmId })
    ).json()) as SwarmTicketResponse;

    // Connect worker-b (targeted) and worker-c (NOT targeted) via WebSocket
    const wsBRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/swarm/${swarmId}/ws?ticket=${encodeURIComponent(ticketB.ticket)}&worker=worker-b&channels=main`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(wsBRes.status).toBe(101);
    const wsB = wsBRes.webSocket!;
    wsB.accept();

    const wsCRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/swarm/${swarmId}/ws?ticket=${encodeURIComponent(ticketC.ticket)}&worker=worker-c&channels=frontend`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(wsCRes.status).toBe(101);
    const wsC = wsCRes.webSocket!;
    wsC.accept();

    // Ticket replay for WS MUST fail with 401
    const replayRes = await SELF.fetch(
      `${BROKER_ORIGIN}/v1/swarm/${swarmId}/ws?ticket=${encodeURIComponent(ticketB.ticket)}&worker=worker-b`,
      { headers: { upgrade: 'websocket' } },
    );
    expect(replayRes.status).toBe(401);

    const receivedB: string[] = [];
    const receivedC: string[] = [];
    wsB.addEventListener('message', (ev) => {
      if (typeof ev.data === 'string') receivedB.push(ev.data);
    });
    wsC.addEventListener('message', (ev) => {
      if (typeof ev.data === 'string') receivedC.push(ev.data);
    });

    const ivB64u = base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)));
    const ctB64u = base64UrlEncode(crypto.getRandomValues(new Uint8Array(48)));

    // Post targeting ONLY @worker-b
    const postRes = await SELF.fetch(`${BROKER_ORIGIN}/v1/swarm/${swarmId}/posts`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${ticketA.ticket}`,
        [POP_HEADER_PEER_ID]: devA.hostId,
      },
      body: JSON.stringify({
        clientPostId: 'cid-wake-b',
        senderHostId: devA.hostId,
        senderWorker: 'worker-a',
        channel: 'main',
        wakeTargets: ['@worker-b'],
        ivB64u,
        ciphertextB64u: ctB64u,
      }),
    });
    expect(postRes.status).toBe(201);

    await new Promise((r) => setTimeout(r, 80));
    expect(receivedB.length).toBe(1);
    expect(JSON.parse(receivedB[0]!).entry.clientPostId).toBe('cid-wake-b');
    expect(receivedC.length).toBe(0);

    wsB.close(1000, 'done');
    wsC.close(1000, 'done');

    // Verify 30-day TTL alarm GC purges expired board rows cleanly
    const stub = env.SWARM_BOARD.get(env.SWARM_BOARD.idFromName(ticketA.boardScope));
    await runInDurableObject(stub, async (instance, state) => {
      state.storage.sql.exec('UPDATE board_meta SET expires_at = ? WHERE id = 1', Date.now() - 1000);
      await instance.alarm?.();
      const postCnt = state.storage.sql
        .exec('SELECT COUNT(*) AS cnt FROM board_posts')
        .toArray() as Array<{ cnt: number }>;
      const metaCnt = state.storage.sql
        .exec('SELECT COUNT(*) AS cnt FROM board_meta')
        .toArray() as Array<{ cnt: number }>;
      expect(Number(postCnt[0]?.cnt)).toBe(0);
      expect(Number(metaCnt[0]?.cnt)).toBe(0);
    });
  });
});
