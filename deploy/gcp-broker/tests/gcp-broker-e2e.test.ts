import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  type KeyObject,
} from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';

import { createAuthBrokerServer } from '../src/broker/server.js';
import { createRelayGatewayServers } from '../src/relay/server.js';
import {
  base64UrlEncode,
  buildDeviceIdentityClaimPayload,
  buildPopCanonicalString,
  canonicalJson,
  deriveHostIdFromPem,
  sha256Hex,
} from '../src/shared/crypto.js';
import { InMemoryBrokerStore } from '../src/shared/firestore-store.js';
import { StaticInternalTokenAuth } from '../src/shared/gcp-iam-auth.js';
import { LocalEd25519Signer } from '../src/shared/kms-signer.js';
import {
  EMPTY_BODY_SHA256_HEX,
  GCP_BROKER_VERSION,
  POP_HEADER_ATTESTATION,
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  RELAY_FRAME_VERSION,
  RELAY_HEADER_BYTES,
  RelayFrameKind,
  WS_CLOSE_REVOKED,
  type GoogleOidcBrokerAttestation,
  type RelayTicketResponse,
  type SwarmTicketResponse,
} from '../src/shared/types.js';

interface TestEd25519Device {
  readonly hostId: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
  readonly privateKey: KeyObject;
}

function makeDevice(): TestEd25519Device {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const hostId = deriveHostIdFromPem(publicKeyPem);
  return { hostId, publicKeyPem, privateKeyPem, privateKey };
}

function makePopHeaders(opts: {
  readonly device: TestEd25519Device;
  readonly method: string;
  readonly pathAndQuery: string;
  readonly targetHostId: string;
  readonly body?: string | undefined;
}): Record<string, string> {
  const ts = Date.now();
  const nonce = randomBytes(16).toString('hex');
  const bodySha = opts.body ? sha256Hex(opts.body) : EMPTY_BODY_SHA256_HEX;
  const canonical = buildPopCanonicalString({
    method: opts.method,
    pathAndQuery: opts.pathAndQuery,
    targetHostId: opts.targetHostId,
    peerHostId: opts.device.hostId,
    timestampMs: ts,
    nonce,
    bodySha256Hex: bodySha,
  });
  const sig = cryptoSign(null, Buffer.from(canonical, 'utf8'), opts.device.privateKey).toString('base64url');
  return {
    [POP_HEADER_PEER_ID]: opts.device.hostId,
    [POP_HEADER_TIMESTAMP]: String(ts),
    [POP_HEADER_NONCE]: nonce,
    [POP_HEADER_SIGNATURE]: sig,
  };
}

function attachDeviceSig(
  att: GoogleOidcBrokerAttestation,
  device: TestEd25519Device,
): GoogleOidcBrokerAttestation {
  const claim = buildDeviceIdentityClaimPayload({
    brokerUrl: att.brokerUrl,
    deviceHostId: att.deviceHostId,
    expiresAt: att.expiresAt,
    issuedAt: att.issuedAt,
    principal: att.principal,
  });
  const sig = cryptoSign(null, Buffer.from(canonicalJson(claim), 'utf8'), device.privateKey).toString('base64url');
  return { ...att, deviceSignature: sig };
}

function signFakeGoogleIdToken(opts: {
  readonly rsaPrivateKey: KeyObject;
  readonly kid: string;
  readonly clientId: string;
  readonly sub: string;
  readonly email: string;
  readonly hd?: string | undefined;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: opts.kid }), 'utf8'));
  const payload = base64UrlEncode(
    Buffer.from(
      JSON.stringify({
        iss: 'https://accounts.google.com',
        aud: opts.clientId,
        sub: opts.sub,
        email: opts.email,
        email_verified: true,
        ...(opts.hd ? { hd: opts.hd } : {}),
        iat: nowSec,
        exp: nowSec + 3600,
      }),
      'utf8',
    ),
  );
  const sig = cryptoSign('RSA-SHA256', Buffer.from(`${header}.${payload}`, 'ascii'), opts.rsaPrivateKey).toString(
    'base64url',
  );
  return `${header}.${payload}.${sig}`;
}

function extractCookiePair(setCookieHeader: string | null): string {
  assert.ok(setCookieHeader, 'Expected Set-Cookie header');
  return setCookieHeader.split(';')[0]!.trim();
}

function waitWsOpen(ws: WebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });
}

function waitWsMessage(ws: WebSocket): Promise<{ readonly data: Buffer | string; readonly isBinary: boolean }> {
  return new Promise((resolve, reject) => {
    ws.once('message', (data, isBinary) => {
      resolve({
        data: isBinary
          ? Buffer.isBuffer(data)
            ? data
            : Buffer.concat(Array.isArray(data) ? data : [Buffer.from(data)])
          : data.toString(),
        isBinary,
      });
    });
    ws.once('error', reject);
  });
}

function waitWsClose(ws: WebSocket): Promise<{ readonly code: number; readonly reason: string }> {
  return new Promise((resolve) => {
    ws.once('close', (code, reason) => resolve({ code, reason: reason.toString('utf8') }));
  });
}

describe('GCP-Native Split-Origin AuthBroker + COS Relay / SwarmBoard Gateway E2E', () => {
  const cleanups: Array<() => Promise<void>> = [];

  after(async () => {
    for (const fn of cleanups.reverse()) {
      await fn();
    }
  });

  async function startSplitStack(opts?: { readonly allowedEmails?: string | undefined }) {
    const rsaPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaJwk = rsaPair.publicKey.export({ format: 'jwk' }) as { n: string; e: string };
    const googleKid = 'google-test-key-1';
    const googleClientId = 'test-gcp-client-id.apps.googleusercontent.com';
    let nextGoogleUser = { sub: 'sub-gcp-owner-1', email: 'owner@radux.example', hd: 'radux.example' };

    const store = new InMemoryBrokerStore();
    const signer = new LocalEd25519Signer();
    const internalAuth = new StaticInternalTokenAuth('test-vpc-internal-secret-token');

    // Mock Google OIDC Token + JWKS fetch
    const mockGoogleFetch: typeof fetch = async (input, init) => {
      const urlStr = String(input);
      if (urlStr === 'https://mock-google.test/jwks') {
        return new Response(
          JSON.stringify({
            keys: [{ kty: 'RSA', kid: googleKid, alg: 'RS256', use: 'sig', n: rsaJwk.n, e: rsaJwk.e }],
          }),
          { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'max-age=3600' } },
        );
      }
      if (urlStr === 'https://mock-google.test/token') {
        const idToken = signFakeGoogleIdToken({
          rsaPrivateKey: rsaPair.privateKey,
          kid: googleKid,
          clientId: googleClientId,
          sub: nextGoogleUser.sub,
          email: nextGoogleUser.email,
          hd: nextGoogleUser.hd,
        });
        return new Response(
          JSON.stringify({
            id_token: idToken,
            access_token: 'discarded-never-stored',
            refresh_token: 'discarded-never-stored',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return globalThis.fetch(input, init);
    };

    // Start Relay Gateway first to discover its separate public & internal ports (placeholder origins patched via config)
    let brokerOrigin = '';
    let relayOrigin = '';
    let relayInternalUrl = '';

    // Pre-allocate relay servers on ephemeral loopback ports
    const dummyBrokerPromise = { origin: '' };
    const relayServers = createRelayGatewayServers({
      config: {
        channel: 'stable',
        brokerPublicOrigin: 'http://127.0.0.1:1', // overridden by custom jwksCache below
        relayPublicOrigin: 'http://127.0.0.1:2', // replaced once listening
        maxCallersPerHost: 8,
      },
      store,
      internalAuthVerifier: internalAuth,
    });
    await relayServers.close();

    // Cleanly listen on 3 distinct ephemeral ports: Broker HTTP, Relay Public HTTP/WS, Relay Internal VPC
    // Create a minimal HTTP probe to reserve ports or better: start Relay after Broker with known relay port!
    const { createServer } = await import('node:http');
    const reservePort = async (): Promise<number> => {
      const srv = createServer();
      await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
      const port = (srv.address() as AddressInfo).port;
      await new Promise<void>((r) => srv.close(() => r()));
      return port;
    };

    const brokerPort = await reservePort();
    const relayPort = await reservePort();
    const internalPort = await reservePort();
    brokerOrigin = `http://127.0.0.1:${brokerPort}`;
    relayOrigin = `http://127.0.0.1:${relayPort}`;
    relayInternalUrl = `http://127.0.0.1:${internalPort}`;
    void dummyBrokerPromise;

    const broker = createAuthBrokerServer({
      config: {
        channel: 'stable',
        brokerPublicOrigin: brokerOrigin,
        relayPublicOrigin: relayOrigin,
        relayInternalUrl,
        googleClientId,
        googleClientSecret: 'test-client-secret',
        googleAuthUrl: 'https://mock-google.test/auth',
        googleTokenUrl: 'https://mock-google.test/token',
        googleJwksUrl: 'https://mock-google.test/jwks',
        allowedEmails: opts?.allowedEmails,
        fetchImpl: mockGoogleFetch,
      },
      store,
      signer,
      internalAuth,
    });

    const relay = createRelayGatewayServers({
      config: {
        channel: 'stable',
        brokerPublicOrigin: brokerOrigin,
        relayPublicOrigin: relayOrigin,
        maxCallersPerHost: 4,
      },
      store,
      internalAuthVerifier: internalAuth,
    });

    await Promise.all([
      new Promise<void>((r) => broker.server.listen(brokerPort, '127.0.0.1', r)),
      new Promise<void>((r) => relay.publicServer.listen(relayPort, '127.0.0.1', r)),
      new Promise<void>((r) => relay.internalServer.listen(internalPort, '127.0.0.1', r)),
    ]);

    cleanups.push(async () => {
      await relay.close();
      broker.server.closeAllConnections?.();
      await new Promise<void>((r) => broker.server.close(() => r()));
    });

    async function completeCliDeviceOAuth(device: TestEd25519Device): Promise<GoogleOidcBrokerAttestation> {
      const startBody = JSON.stringify({
        flowKind: 'cli_device',
        hostId: device.hostId,
        publicKeyPem: device.publicKeyPem,
      });
      const startRes = await fetch(`${brokerOrigin}/v1/auth/start`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...makePopHeaders({
            device,
            method: 'POST',
            pathAndQuery: '/v1/auth/start',
            targetHostId: brokerOrigin,
            body: startBody,
          }),
        },
        body: startBody,
      });
      assert.equal(startRes.status, 200);
      const started = (await startRes.json()) as { sessionId: string; userCode: string };
      assert.ok(started.userCode);

      // GET /v1/auth/device to obtain CSRF cookie + hidden token
      const devPageRes = await fetch(`${brokerOrigin}/v1/auth/device?user_code=${encodeURIComponent(started.userCode)}`);
      assert.equal(devPageRes.status, 200);
      const csrfCookie = extractCookiePair(devPageRes.headers.get('set-cookie'));
      const html = await devPageRes.text();
      const csrfMatch = /name="csrf_token"\s+value="([^"]+)"/.exec(html);
      assert.ok(csrfMatch?.[1], 'Expected csrf_token hidden input');

      // POST /v1/auth/device -> 302 redirect to Google with __Host-ag_oauth_bind cookie
      const submitRes = await fetch(`${brokerOrigin}/v1/auth/device`, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          cookie: csrfCookie,
        },
        body: new URLSearchParams({ user_code: started.userCode, csrf_token: csrfMatch[1] }).toString(),
      });
      assert.equal(submitRes.status, 302);
      const bindCookie = extractCookiePair(submitRes.headers.get('set-cookie'));
      const googleRedirect = new URL(submitRes.headers.get('location')!);
      const state = googleRedirect.searchParams.get('state')!;
      assert.ok(state);

      // GET /v1/auth/callback with bind cookie
      const cbRes = await fetch(
        `${brokerOrigin}/v1/auth/callback?code=fake-google-code&state=${encodeURIComponent(state)}`,
        { headers: { cookie: bindCookie } },
      );
      assert.equal(cbRes.status, 200);

      // POST /v1/auth/poll -> single-use attestation + JWKS
      const pollBody = JSON.stringify({ sessionId: started.sessionId });
      const pollRes = await fetch(`${brokerOrigin}/v1/auth/poll`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...makePopHeaders({
            device,
            method: 'POST',
            pathAndQuery: '/v1/auth/poll',
            targetHostId: brokerOrigin,
            body: pollBody,
          }),
        },
        body: pollBody,
      });
      assert.equal(pollRes.status, 200);
      const polled = (await pollRes.json()) as {
        status: string;
        attestation: GoogleOidcBrokerAttestation;
        jwks: { relayOrigin: string };
      };
      assert.equal(polled.status, 'completed');
      assert.equal(polled.jwks.relayOrigin, relayOrigin);

      // Second poll MUST return 410 consumed (single-use)
      const pollAgainRes = await fetch(`${brokerOrigin}/v1/auth/poll`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...makePopHeaders({
            device,
            method: 'POST',
            pathAndQuery: '/v1/auth/poll',
            targetHostId: brokerOrigin,
            body: pollBody,
          }),
        },
        body: pollBody,
      });
      assert.equal(pollAgainRes.status, 410);

      return attachDeviceSig(polled.attestation, device);
    }

    return {
      brokerOrigin,
      relayOrigin,
      relayInternalUrl,
      signer,
      store,
      relay,
      setNextGoogleUser: (u: { sub: string; email: string; hd?: string }) => {
        nextGoogleUser = { sub: u.sub, email: u.email, hd: u.hd ?? '' };
      },
      completeCliDeviceOAuth,
    };
  }

  it('completes OAuth, split-origin HostRelay binary multiplexing, KMS key rotation, SwarmBoard wakeups, SwarmRegistry, and VPC instant revocation', async () => {
    const stack = await startSplitStack();
    const hostDev = makeDevice();
    const callerDev = makeDevice();

    // 1. Health & split-origin JWKS check
    const brokerHealth = (await (await fetch(`${stack.brokerOrigin}/health`)).json()) as {
      ok: boolean;
      version: string;
      relayOrigin: string;
    };
    assert.equal(brokerHealth.ok, true);
    assert.equal(brokerHealth.version, GCP_BROKER_VERSION);
    assert.equal(brokerHealth.relayOrigin, stack.relayOrigin);

    const relayHealth = (await (await fetch(`${stack.relayOrigin}/health`)).json()) as Record<string, unknown>;
    assert.equal(relayHealth['ok'], true);
    assert.equal(relayHealth['service'], 'relay-gateway');
    assert.equal(relayHealth['version'], GCP_BROKER_VERSION);
    assert.equal('activeHosts' in relayHealth, false);
    assert.equal('activeCallers' in relayHealth, false);
    assert.equal('activeSwarmSockets' in relayHealth, false);

    // Public relay MUST never expose /internal/*
    const leakedInternal = await fetch(`${stack.relayOrigin}/internal/disconnect`, { method: 'POST' });
    assert.equal(leakedInternal.status, 404);

    // Internal VPC :8089 MUST reject unauthenticated disconnect calls with 403
    const unauthInternal = await fetch(`${stack.relayInternalUrl}/internal/disconnect`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ deviceHostId: callerDev.hostId }),
    });
    assert.equal(unauthInternal.status, 403);

    // 2. OAuth attestation for host and caller
    const hostAtt = await stack.completeCliDeviceOAuth(hostDev);
    const callerAtt = await stack.completeCliDeviceOAuth(callerDev);

    // 3. Register host — MUST reject autoEnrollMaxMode="turbo" and accept sandbox_auto returning split-origin relayEndpoint
    const badRegBody = JSON.stringify({
      attestation: hostAtt,
      displayName: 'Host-1',
      autoEnrollMaxMode: 'turbo',
    });
    const badRegRes = await fetch(`${stack.brokerOrigin}/v1/hosts/register`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePopHeaders({
          device: hostDev,
          method: 'POST',
          pathAndQuery: '/v1/hosts/register',
          targetHostId: stack.brokerOrigin,
          body: badRegBody,
        }),
      },
      body: badRegBody,
    });
    assert.equal(badRegRes.status, 400);

    const regBody = JSON.stringify({
      attestation: hostAtt,
      displayName: 'Host-Split-1',
      autoEnrollMaxMode: 'sandbox_auto',
    });
    const regRes = await fetch(`${stack.brokerOrigin}/v1/hosts/register`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePopHeaders({
          device: hostDev,
          method: 'POST',
          pathAndQuery: '/v1/hosts/register',
          targetHostId: stack.brokerOrigin,
          body: regBody,
        }),
      },
      body: regBody,
    });
    assert.equal(regRes.status, 200);
    const regJson = (await regRes.json()) as { relayEndpoint: string };
    assert.ok(regJson.relayEndpoint.startsWith(stack.relayOrigin.replace('http://', 'ws://')));

    // 4. Discover hosts returns split-origin relayEndpoint
    const discBody = JSON.stringify({ attestation: callerAtt });
    const discRes = await fetch(`${stack.brokerOrigin}/v1/hosts/discover`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePopHeaders({
          device: callerDev,
          method: 'POST',
          pathAndQuery: '/v1/hosts/discover',
          targetHostId: stack.brokerOrigin,
          body: discBody,
        }),
      },
      body: discBody,
    });
    assert.equal(discRes.status, 200);
    const discJson = (await discRes.json()) as { hosts: Array<{ hostId: string; relayEndpoint: string }> };
    assert.equal(discJson.hosts.length, 1);
    assert.equal(discJson.hosts[0]!.hostId, hostDev.hostId);
    assert.equal(discJson.hosts[0]!.relayEndpoint, regJson.relayEndpoint);

    // 5. Mint split-origin RelayConnectTickets & connect Host + Caller to COS Relay port
    const mintRelayTicket = async (
      device: TestEd25519Device,
      att: GoogleOidcBrokerAttestation,
      role: 'host' | 'caller',
    ): Promise<RelayTicketResponse> => {
      const body = JSON.stringify({ attestation: att, targetHostId: hostDev.hostId, role });
      const res = await fetch(`${stack.brokerOrigin}/v1/relay/ticket`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...makePopHeaders({
            device,
            method: 'POST',
            pathAndQuery: '/v1/relay/ticket',
            targetHostId: stack.brokerOrigin,
            body,
          }),
        },
        body,
      });
      assert.equal(res.status, 200);
      return (await res.json()) as RelayTicketResponse;
    };

    const hostTicket = await mintRelayTicket(hostDev, hostAtt, 'host');
    assert.equal(hostTicket.relayOrigin, stack.relayOrigin);
    const hostWs = new WebSocket(hostTicket.wsUrl);
    await waitWsOpen(hostWs);

    // Zero-downtime Cloud KMS rotation BEFORE minting caller ticket!
    stack.signer.rotateKey();

    const callerTicket = await mintRelayTicket(callerDev, callerAtt, 'caller');
    const callerWs = new WebSocket(callerTicket.wsUrl);
    await waitWsOpen(callerWs);

    // Text ping -> pong keepalive
    const pongPromise = waitWsMessage(callerWs);
    callerWs.send('ping');
    const pongMsg = await pongPromise;
    assert.equal(pongMsg.isBinary, false);
    assert.equal(pongMsg.data, 'pong');

    // Caller -> Host opaque binary frame (Relay unconditionally overwrites spoofed connId bytes 2..17!)
    const hostRecvPromise = waitWsMessage(hostWs);
    const callerFrame = Buffer.alloc(RELAY_HEADER_BYTES + 12);
    callerFrame[0] = RELAY_FRAME_VERSION;
    callerFrame[1] = RelayFrameKind.EncryptedData;
    callerFrame.fill(0xaa, 2, RELAY_HEADER_BYTES); // spoofed connId
    Buffer.from('opaque-e2ee!', 'utf8').copy(callerFrame, RELAY_HEADER_BYTES);
    callerWs.send(callerFrame, { binary: true });

    const forwarded = await hostRecvPromise;
    assert.equal(forwarded.isBinary, true);
    const forwardedBuf = forwarded.data as Buffer;
    assert.notDeepEqual(forwardedBuf.subarray(2, RELAY_HEADER_BYTES), Buffer.alloc(16, 0xaa));
    assert.equal(forwardedBuf.subarray(RELAY_HEADER_BYTES).toString('utf8'), 'opaque-e2ee!');

    // Host -> Caller reply routed back by stamped connId
    const callerRecvPromise = waitWsMessage(callerWs);
    const hostReply = Buffer.alloc(RELAY_HEADER_BYTES + 4);
    hostReply[0] = RELAY_FRAME_VERSION;
    hostReply[1] = RelayFrameKind.EncryptedData;
    forwardedBuf.subarray(2, RELAY_HEADER_BYTES).copy(hostReply, 2);
    Buffer.from('PONG', 'utf8').copy(hostReply, RELAY_HEADER_BYTES);
    hostWs.send(hostReply, { binary: true });
    const callerReply = await callerRecvPromise;
    assert.equal((callerReply.data as Buffer).subarray(RELAY_HEADER_BYTES).toString('utf8'), 'PONG');

    // 6. SwarmBoard split-origin HTTP posts + ACID monotonic seq + idempotency + live WS wakeup!
    const mintSwarmTicket = async (
      device: TestEd25519Device,
      att: GoogleOidcBrokerAttestation,
      swarmId: string,
    ): Promise<SwarmTicketResponse> => {
      const body = JSON.stringify({ attestation: att, swarmId, allowedHosts: [hostDev.hostId, callerDev.hostId] });
      const res = await fetch(`${stack.brokerOrigin}/v1/swarm/ticket`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...makePopHeaders({
            device,
            method: 'POST',
            pathAndQuery: '/v1/swarm/ticket',
            targetHostId: stack.brokerOrigin,
            body,
          }),
        },
        body,
      });
      assert.equal(res.status, 200);
      return (await res.json()) as SwarmTicketResponse;
    };

    const swarmHostTicket = await mintSwarmTicket(hostDev, hostAtt, 'swarm-gcp-1');
    const swarmCallerTicket = await mintSwarmTicket(callerDev, callerAtt, 'swarm-gcp-1');
    assert.equal(swarmCallerTicket.relayOrigin, stack.relayOrigin);
    assert.ok(swarmCallerTicket.postsUrl.startsWith(stack.relayOrigin));

    const swarmWs = new WebSocket(`${swarmCallerTicket.wsUrl}&worker=verifier&channels=main`);
    await waitWsOpen(swarmWs);

    const wakeupPromise = waitWsMessage(swarmWs);
    const postPayload = {
      clientPostId: 'post-idemp-1',
      senderHostId: hostDev.hostId,
      senderWorker: 'builder',
      channel: 'main',
      wakeTargets: ['@verifier'],
      ivB64u: base64UrlEncode(randomBytes(12)),
      ciphertextB64u: base64UrlEncode(randomBytes(48)),
    };
    const postRes1 = await fetch(swarmHostTicket.postsUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${swarmHostTicket.ticket}`,
        'x-ag-peer-id': hostDev.hostId,
      },
      body: JSON.stringify(postPayload),
    });
    assert.equal(postRes1.status, 201);
    const postJson1 = (await postRes1.json()) as { duplicate: boolean; entry: { seq: number } };
    assert.equal(postJson1.duplicate, false);
    assert.equal(postJson1.entry.seq, 1);

    // Live WS wakeup delivered immediately!
    const wakeupMsg = await wakeupPromise;
    const wakeupParsed = JSON.parse(String(wakeupMsg.data)) as { type: string; entry: { seq: number } };
    assert.equal(wakeupParsed.type, 'board_post');
    assert.equal(wakeupParsed.entry.seq, 1);

    // Duplicate clientPostId returns 200 duplicate:true with identical seq
    const postResDup = await fetch(swarmHostTicket.postsUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${swarmHostTicket.ticket}`,
        'x-ag-peer-id': hostDev.hostId,
      },
      body: JSON.stringify(postPayload),
    });
    assert.equal(postResDup.status, 200);
    const postJsonDup = (await postResDup.json()) as { duplicate: boolean; entry: { seq: number } };
    assert.equal(postJsonDup.duplicate, true);
    assert.equal(postJsonDup.entry.seq, 1);

    // 7. Swarm Registry publish + list on AuthBroker
    const regSwarmBody = JSON.stringify({
      attestation: hostAtt,
      entry: {
        schemaVersion: 1,
        swarmId: 'swarm-gcp-1',
        title: 'GCP Migration Test',
        creatorHostId: hostDev.hostId,
        backend: 'broker',
        endpointUrl: 'https://ag-remote-broker-test.run.app',
        channels: ['main'],
        participantHostIds: [hostDev.hostId],
        wrappedKeys: {},
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    });
    const pubSwarmRes = await fetch(`${stack.brokerOrigin}/v1/swarms`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePopHeaders({
          device: hostDev,
          method: 'POST',
          pathAndQuery: '/v1/swarms',
          targetHostId: stack.brokerOrigin,
          body: regSwarmBody,
        }),
      },
      body: regSwarmBody,
    });
    assert.equal(pubSwarmRes.status, 200);

    const listSwarmsRes = await fetch(`${stack.brokerOrigin}/v1/swarms`, {
      method: 'GET',
      headers: {
        [POP_HEADER_ATTESTATION]: Buffer.from(JSON.stringify(callerAtt), 'utf8').toString('base64url'),
        ...makePopHeaders({
          device: callerDev,
          method: 'GET',
          pathAndQuery: '/v1/swarms',
          targetHostId: stack.brokerOrigin,
        }),
      },
    });
    assert.equal(listSwarmsRes.status, 200);
    const listSwarmsJson = (await listSwarmsRes.json()) as { swarms: Array<{ swarmId: string }> };
    assert.equal(listSwarmsJson.swarms.length, 1);
    assert.equal(listSwarmsJson.swarms[0]!.swarmId, 'swarm-gcp-1');

    // 8. Instant VPC revocation kicks BOTH caller's HostRelay socket AND SwarmBoard socket with WS 4003!
    const callerClosePromise = waitWsClose(callerWs);
    const swarmClosePromise = waitWsClose(swarmWs);
    const revBody = JSON.stringify({
      attestation: hostAtt,
      deviceHostId: callerDev.hostId,
      reason: 'compromised_laptop',
    });
    const revRes = await fetch(`${stack.brokerOrigin}/v1/devices/revoke`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePopHeaders({
          device: hostDev,
          method: 'POST',
          pathAndQuery: '/v1/devices/revoke',
          targetHostId: stack.brokerOrigin,
          body: revBody,
        }),
      },
      body: revBody,
    });
    assert.equal(revRes.status, 200);
    const revJson = (await revRes.json()) as { revoked: boolean; disconnectedSockets: number };
    assert.equal(revJson.revoked, true);
    assert.equal(revJson.disconnectedSockets, 2);

    const [callerClosed, swarmClosed] = await Promise.all([callerClosePromise, swarmClosePromise]);
    assert.equal(callerClosed.code, WS_CLOSE_REVOKED);
    assert.equal(swarmClosed.code, WS_CLOSE_REVOKED);

    hostWs.close(1000, 'test_done');
  });
});
