import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync, randomBytes, sign as cryptoSign, type KeyObject } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';

import { createAuthBrokerServer } from '../src/broker/server.js';
import { HeadscaleApiKeyResolver } from '../src/broker/headscale-proxy.js';
import { createRelayGatewayServers } from '../src/relay/server.js';
import {
  base64UrlEncode,
  buildBrokerAttestationSigningPayload,
  buildDeviceIdentityClaimPayload,
  buildPopCanonicalString,
  canonicalJson,
  deriveHostIdFromPem,
  sha256Hex,
  truncateWsCloseReason,
} from '../src/shared/crypto.js';
import { InMemoryBrokerStore } from '../src/shared/firestore-store.js';
import { StaticInternalTokenAuth } from '../src/shared/gcp-iam-auth.js';
import { LocalEd25519Signer } from '../src/shared/kms-signer.js';
import {
  EMPTY_BODY_SHA256_HEX,
  GCP_BROKER_VERSION,
  HUB_METRICS_BUCKET_MS,
  HUB_STATE_MAX_CIPHERTEXT_BYTES,
  POP_HEADER_ATTESTATION,
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  RELAY_FRAME_VERSION,
  RELAY_HEADER_BYTES,
  RelayFrameKind,
  STALE_HOST_THRESHOLD_MS,
  WS_CLOSE_DISCONNECTED,
  type GoogleOidcBrokerAttestation,
  type RelayTicketResponse,
  type SwarmTicketResponse,
} from '../src/shared/types.js';

interface TestDev {
  readonly hostId: string;
  readonly publicKeyPem: string;
  readonly privateKey: KeyObject;
}

function makeDevice(): TestDev {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  return { hostId: deriveHostIdFromPem(publicKeyPem), publicKeyPem, privateKey };
}

function makePop(
  dev: TestDev,
  method: string,
  pathAndQuery: string,
  targetHostId: string,
  body?: string,
): Record<string, string> {
  const ts = Date.now();
  const nonce = randomBytes(16).toString('hex');
  const canonical = buildPopCanonicalString({
    method,
    pathAndQuery,
    targetHostId,
    peerHostId: dev.hostId,
    timestampMs: ts,
    nonce,
    bodySha256Hex: body ? sha256Hex(body) : EMPTY_BODY_SHA256_HEX,
  });
  const sig = cryptoSign(null, Buffer.from(canonical, 'utf8'), dev.privateKey).toString('base64url');
  return {
    [POP_HEADER_PEER_ID]: dev.hostId,
    [POP_HEADER_TIMESTAMP]: String(ts),
    [POP_HEADER_NONCE]: nonce,
    [POP_HEADER_SIGNATURE]: sig,
  };
}

function attHeader(att: GoogleOidcBrokerAttestation): Record<string, string> {
  return {
    [POP_HEADER_ATTESTATION]: Buffer.from(JSON.stringify(att), 'utf8').toString('base64url'),
  };
}

async function mintAttestation(
  signer: LocalEd25519Signer,
  brokerUrl: string,
  dev: TestDev,
  principal: { iss: string; sub: string; email?: string; emailVerified?: boolean; hd?: string },
): Promise<GoogleOidcBrokerAttestation> {
  const { active } = await signer.getKeys();
  const now = Date.now();
  const unsigned = {
    schemaVersion: 1 as const,
    provider: 'google-oidc-broker' as const,
    attestationId: `att-${randomBytes(8).toString('hex')}`,
    brokerUrl,
    brokerKeyId: active.kid,
    brokerPublicKeyPem: active.publicKeyPem,
    deviceHostId: dev.hostId,
    devicePublicKeyPem: dev.publicKeyPem,
    principal,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 86_400_000).toISOString(),
    revocationEpoch: 0,
  };
  const brokerSigBytes = await signer.signEd25519(
    active.kid,
    Buffer.from(canonicalJson(buildBrokerAttestationSigningPayload(unsigned)), 'utf8'),
  );
  const deviceSig = cryptoSign(
    null,
    Buffer.from(
      canonicalJson(
        buildDeviceIdentityClaimPayload({
          brokerUrl: unsigned.brokerUrl,
          deviceHostId: unsigned.deviceHostId,
          expiresAt: unsigned.expiresAt,
          issuedAt: unsigned.issuedAt,
          principal: unsigned.principal,
        }),
      ),
      'utf8',
    ),
    dev.privateKey,
  ).toString('base64url');
  return {
    ...unsigned,
    brokerSignature: base64UrlEncode(brokerSigBytes),
    deviceSignature: deviceSig,
  };
}

async function reservePort(): Promise<number> {
  const srv = createServer();
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as AddressInfo).port;
  await new Promise<void>((r) => srv.close(() => r()));
  return port;
}

function waitWsOpen(ws: WebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });
}

function waitWsMessage(ws: WebSocket): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    ws.once('message', (data) => {
      resolve(Buffer.isBuffer(data) ? data : Buffer.concat(Array.isArray(data) ? data : [Buffer.from(data as ArrayBuffer)]));
    });
    ws.once('error', reject);
  });
}

function waitWsClose(ws: WebSocket): Promise<{ readonly code: number; readonly reason: string }> {
  return new Promise((resolve) => {
    ws.once('close', (code, reason) => resolve({ code, reason: reason.toString('utf8') }));
  });
}

describe('Remote Hub v8.0.0 Telemetry, Management, E2EE Hub State, Metrics & Headscale Proxy', () => {
  const cleanups: Array<() => Promise<void>> = [];

  after(async () => {
    for (const fn of cleanups.reverse()) await fn();
  });

  async function startEnv(opts?: {
    readonly headscaleUrl?: string;
    readonly headscaleApiKey?: string;
    readonly headscaleApiKeySecretName?: string;
    readonly headscaleFetch?: (url: URL, init?: RequestInit) => Promise<Response> | Response;
    readonly omitRelayInternal?: boolean;
  }) {
    const brokerPort = await reservePort();
    const relayPort = await reservePort();
    const internalPort = await reservePort();
    const brokerOrigin = `http://127.0.0.1:${brokerPort}`;
    const relayOrigin = `http://127.0.0.1:${relayPort}`;
    const relayInternalUrl = `http://127.0.0.1:${internalPort}`;

    const store = new InMemoryBrokerStore();
    const signer = new LocalEd25519Signer();
    const internalAuth = new StaticInternalTokenAuth('v8-internal-token');

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      if (
        (url.hostname === 'mock-headscale.test' ||
          url.hostname === 'metadata.google.internal' ||
          url.hostname === 'secretmanager.googleapis.com') &&
        opts?.headscaleFetch
      ) {
        return opts.headscaleFetch(url, init);
      }
      return globalThis.fetch(input, init);
    };

    const broker = createAuthBrokerServer({
      config: {
        channel: 'stable',
        brokerPublicOrigin: brokerOrigin,
        relayPublicOrigin: relayOrigin,
        relayInternalUrl: opts?.omitRelayInternal ? undefined : relayInternalUrl,
        allowedEmails: 'alice@radux.example,bob@radux.example',
        allowedDomains: 'radux.example',
        headscaleUrl: opts?.headscaleUrl,
        headscaleApiKey: opts?.headscaleApiKey,
        headscaleApiKeySecretName: opts?.headscaleApiKeySecretName,
        fetchImpl,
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
        maxCallersPerHost: 8,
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

    async function callBroker(
      dev: TestDev,
      att: GoogleOidcBrokerAttestation,
      method: 'GET' | 'POST' | 'PUT' | 'DELETE',
      pathAndQuery: string,
      bodyObj?: Record<string, unknown>,
      attInBody = false,
    ): Promise<{ status: number; json: Record<string, unknown> }> {
      const payloadObj = bodyObj ? (attInBody ? { attestation: att, ...bodyObj } : bodyObj) : undefined;
      const bodyStr = payloadObj !== undefined ? JSON.stringify(payloadObj) : undefined;
      const headers: Record<string, string> = {
        ...(bodyStr !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(attInBody ? {} : attHeader(att)),
        ...makePop(dev, method, pathAndQuery, brokerOrigin, bodyStr),
      };
      const resp = await fetch(`${brokerOrigin}${pathAndQuery}`, {
        method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
      });
      return { status: resp.status, json: (await resp.json()) as Record<string, unknown> };
    }

    return { brokerOrigin, relayOrigin, relayInternalUrl, store, signer, relay, internalAuth, callBroker };
  }

  it('rejects non-https HEADSCALE_URL at startup and returns 503 when unconfigured', async () => {
    const store = new InMemoryBrokerStore();
    const signer = new LocalEd25519Signer();
    assert.throws(
      () =>
        createAuthBrokerServer({
          config: {
            channel: 'stable',
            relayPublicOrigin: 'https://relay.example',
            headscaleUrl: 'http://hs.example',
          },
          store,
          signer,
        }),
      /must use https:\/\//i,
    );
    assert.throws(
      () =>
        createAuthBrokerServer({
          config: {
            channel: 'stable',
            relayPublicOrigin: 'https://relay.example',
            headscaleUrl: 'https://user:pass@hs.example',
          },
          store,
          signer,
        }),
      /credentials/i,
    );

    const env = await startEnv({ headscaleUrl: 'https://mock-headscale.test' }); // no API key
    const alice = makeDevice();
    const aliceAtt = await mintAttestation(env.signer, env.brokerOrigin, alice, {
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@radux.example',
      emailVerified: true,
    });

    const res = await env.callBroker(alice, aliceAtt, 'GET', '/v1/headscale/overview');
    assert.equal(res.status, 503);
    assert.deepEqual(res.json, {
      ok: false,
      configured: false,
      error: 'Headscale Admin API not configured on AuthBroker.',
    });
  });

  it('supports C1 registration fields, B2 relay telemetry, GET /v1/status join, and owner-scoped management actions', async () => {
    const env = await startEnv();
    const aliceHost = makeDevice();
    const aliceCaller = makeDevice();
    const aliceStale = makeDevice();
    const bobHost = makeDevice();

    const alicePrincipal = {
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@radux.example',
      emailVerified: true,
    };
    const bobPrincipal = {
      iss: 'https://accounts.google.com',
      sub: 'sub-bob',
      email: 'bob@radux.example',
      emailVerified: true,
    };

    const aliceHostAtt = await mintAttestation(env.signer, env.brokerOrigin, aliceHost, alicePrincipal);
    const aliceCallerAtt = await mintAttestation(env.signer, env.brokerOrigin, aliceCaller, alicePrincipal);
    const aliceStaleAtt = await mintAttestation(env.signer, env.brokerOrigin, aliceStale, alicePrincipal);
    const bobHostAtt = await mintAttestation(env.signer, env.brokerOrigin, bobHost, bobPrincipal);

    await env.store.upsertAttestedDevice({
      deviceHostId: aliceHost.hostId,
      ownerIss: alicePrincipal.iss,
      ownerSub: alicePrincipal.sub,
      ownerEmail: alicePrincipal.email,
      publicKeyPem: aliceHost.publicKeyPem,
      lastSeenAtMs: Date.now(),
    });
    await env.store.upsertAttestedDevice({
      deviceHostId: aliceCaller.hostId,
      ownerIss: 'accounts.google.com', // legacy bare issuer (must still match canonical https://accounts.google.com)
      ownerSub: alicePrincipal.sub,
      ownerEmail: alicePrincipal.email,
      publicKeyPem: aliceCaller.publicKeyPem,
      lastSeenAtMs: Date.now(),
    });

    // Reject A2A 0.3 in a2aVersion and invalid version
    const badA2a = await env.callBroker(
      aliceHost,
      aliceHostAtt,
      'POST',
      '/v1/hosts/register',
      { displayName: 'Alice-1', a2aVersion: '0.3' },
      true,
    );
    assert.equal(badA2a.status, 400);

    const badVer = await env.callBroker(
      aliceHost,
      aliceHostAtt,
      'POST',
      '/v1/hosts/register',
      { displayName: 'Alice-1', version: 'bad version!' },
      true,
    );
    assert.equal(badVer.status, 400);

    // Register Alice host with supportedInterfaces, a2aVersion, version
    const interfaces = [
      { url: 'https://alice-1.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
      { url: 'alice-1.example:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
    ];
    const regOk = await env.callBroker(
      aliceHost,
      aliceHostAtt,
      'POST',
      '/v1/hosts/register',
      { displayName: 'Alice-1', supportedInterfaces: interfaces, a2aVersion: '1.0', version: '7.0.0' },
      true,
    );
    assert.equal(regOk.status, 200);

    // Register Alice stale host and backdate lastSeenAtMs
    await env.callBroker(aliceStale, aliceStaleAtt, 'POST', '/v1/hosts/register', { displayName: 'Alice-Stale' }, true);
    const staleRec = await env.store.getHost(aliceStale.hostId);
    assert.ok(staleRec);
    await env.store.upsertHost({ ...staleRec, lastSeenAtMs: Date.now() - STALE_HOST_THRESHOLD_MS - 60_000 });

    // Register Bob host (different owner)
    await env.callBroker(bobHost, bobHostAtt, 'POST', '/v1/hosts/register', { displayName: 'Bob-1' }, true);

    // Verify discover returns a2aVersion & version & supportedInterfaces
    const disc = await env.callBroker(aliceCaller, aliceCallerAtt, 'POST', '/v1/hosts/discover', {}, true);
    assert.equal(disc.status, 200);
    const discHosts = disc.json['hosts'] as Array<Record<string, unknown>>;
    const foundAlice1 = discHosts.find((h) => h['hostId'] === aliceHost.hostId);
    assert.ok(foundAlice1);
    assert.equal(foundAlice1['a2aVersion'], '1.0');
    assert.equal(foundAlice1['version'], '7.0.0');
    assert.deepEqual(foundAlice1['supportedInterfaces'], interfaces);

    // Relay public /internal/status -> 404; internal unauthenticated -> 403
    assert.equal((await fetch(`${env.relayOrigin}/internal/status`)).status, 404);
    assert.equal((await fetch(`${env.relayInternalUrl}/internal/status`)).status, 403);

    // Connect Alice host + caller and Bob host to Relay, relay 1 frame to increment counters
    const hostTicket = (
      await env.callBroker(
        aliceHost,
        aliceHostAtt,
        'POST',
        '/v1/relay/ticket',
        { targetHostId: aliceHost.hostId, role: 'host' },
        true,
      )
    ).json as unknown as RelayTicketResponse;
    const hostWs = new WebSocket(hostTicket.wsUrl);
    await waitWsOpen(hostWs);

    // Trigger 1 ticket replay + 1 invalid ticket reject
    await assert.rejects(
      () =>
        new Promise<void>((r, j) => {
          const w = new WebSocket(hostTicket.wsUrl);
          w.once('open', () => r());
          w.once('error', j);
        }),
    );
    await assert.rejects(
      () =>
        new Promise<void>((r, j) => {
          const w = new WebSocket(`${env.relayOrigin.replace('http://', 'ws://')}/v1/relay/ws?hostId=${aliceHost.hostId}&ticket=agrt1.bad.sig`);
          w.once('open', () => r());
          w.once('error', j);
        }),
    );

    const callerTicket = (
      await env.callBroker(
        aliceCaller,
        aliceCallerAtt,
        'POST',
        '/v1/relay/ticket',
        { targetHostId: aliceHost.hostId, role: 'caller' },
        true,
      )
    ).json as unknown as RelayTicketResponse;
    const callerWs = new WebSocket(callerTicket.wsUrl);
    await waitWsOpen(callerWs);

    const bobTicket = (
      await env.callBroker(
        bobHost,
        bobHostAtt,
        'POST',
        '/v1/relay/ticket',
        { targetHostId: bobHost.hostId, role: 'host' },
        true,
      )
    ).json as unknown as RelayTicketResponse;
    const bobWs = new WebSocket(bobTicket.wsUrl);
    await waitWsOpen(bobWs);

    // Send caller -> host frame so we capture server-assigned connIdHex and increment counters
    const hostMsgPromise = waitWsMessage(hostWs);
    const frame = Buffer.alloc(RELAY_HEADER_BYTES + 5);
    frame[0] = RELAY_FRAME_VERSION;
    frame[1] = RelayFrameKind.EncryptedData;
    Buffer.from('hello', 'utf8').copy(frame, RELAY_HEADER_BYTES);
    callerWs.send(frame, { binary: true });
    const forwarded = await hostMsgPromise;
    const connIdHex = forwarded.subarray(2, RELAY_HEADER_BYTES).toString('hex');

    // Create swarm registry entry + swarm board post + WS socket for Alice
    const swarmTicket = (
      await env.callBroker(aliceHost, aliceHostAtt, 'POST', '/v1/swarm/ticket', { swarmId: 'prune-me' }, true)
    ).json as unknown as SwarmTicketResponse;
    const postRes = await fetch(swarmTicket.postsUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${swarmTicket.ticket}`,
        'x-ag-peer-id': aliceHost.hostId,
      },
      body: JSON.stringify({
        clientPostId: 'p1',
        senderHostId: aliceHost.hostId,
        senderWorker: 'w1',
        channel: 'main',
        wakeTargets: [],
        ivB64u: base64UrlEncode(randomBytes(12)),
        ciphertextB64u: base64UrlEncode(randomBytes(32)),
      }),
    });
    assert.equal(postRes.status, 201);
    await env.callBroker(
      aliceHost,
      aliceHostAtt,
      'POST',
      '/v1/swarms',
      {
        entry: {
          schemaVersion: 1,
          swarmId: 'prune-me',
          creatorHostId: aliceHost.hostId,
          backend: 'broker',
          endpointUrl: 'https://broker.example',
          channels: ['main'],
          participantHostIds: [aliceHost.hostId],
          wrappedKeys: {},
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      },
      true,
    );

    // GET /v1/status as Alice
    const statusRes = await env.callBroker(aliceCaller, aliceCallerAtt, 'GET', '/v1/status');
    assert.equal(statusRes.status, 200);
    const s = statusRes.json;
    assert.equal(s['ok'], true);
    const brokerInfo = s['broker'] as Record<string, unknown>;
    assert.equal(brokerInfo['service'], 'auth-broker');
    assert.equal(brokerInfo['version'], GCP_BROKER_VERSION);
    assert.deepEqual(brokerInfo['allowedEmails'], ['alice@radux.example', 'bob@radux.example']);
    assert.deepEqual(brokerInfo['allowedDomains'], ['radux.example']);
    assert.equal(s['headscaleConfigured'], false);

    const counts = s['counts'] as Record<string, number>;
    assert.equal(counts['registeredHosts'], 2); // Alice-1 + Alice-Stale (not Bob!)
    assert.equal(counts['onlineHosts'], 1);
    assert.equal(counts['staleHosts'], 1);
    assert.equal(counts['attestedDevices'], 2);
    assert.equal(counts['swarmRegistry'], 1);
    assert.equal(counts['swarmBoards'], 1);

    const hosts = s['hosts'] as Array<Record<string, unknown>>;
    const alice1Status = hosts.find((h) => h['hostId'] === aliceHost.hostId);
    assert.equal(alice1Status?.['online'], true);
    assert.equal(alice1Status?.['callerCount'], 1);
    assert.equal(alice1Status?.['label'], 'Alice-1');
    assert.equal(alice1Status?.['version'], '7.0.0');
    assert.equal(alice1Status?.['a2aVersion'], '1.0');
    const aliceStaleStatus = hosts.find((h) => h['hostId'] === aliceStale.hostId);
    assert.equal(aliceStaleStatus?.['online'], false);

    const relayInfo = s['relay'] as Record<string, unknown>;
    assert.equal(relayInfo['ok'], true);
    assert.equal(relayInfo['service'], 'relay-gateway');
    const relayHosts = relayInfo['hosts'] as Array<Record<string, unknown>>;
    assert.equal(relayHosts.length, 1); // Bob's hostId is NOT leaked to Alice!
    assert.equal(relayInfo['activeHosts'], 1); // owner-scoped (excludes Bob's connected host)
    assert.equal(relayInfo['activeCallers'], 1);
    assert.equal(relayInfo['activeSwarmSockets'], 0);
    assert.equal(relayHosts[0]?.['hostId'], aliceHost.hostId);
    assert.equal(relayHosts[0]?.['framesRelayed'], 1);
    assert.equal(relayHosts[0]?.['bytesRelayed'], RELAY_HEADER_BYTES + 5);
    const counters = relayInfo['counters'] as Record<string, number>;
    assert.equal(counters['framesRelayed'], 1);
    assert.equal(counters['ticketReplays'], 1);
    assert.equal(counters['ticketRejects'], 1);
    assert.equal(counters['hostConnects'], 2);
    assert.equal(counters['callerConnects'], 1);

    // Relay snapshot should be persisted automatically in /v1/metrics for sourceId=relay-gateway
    const autoMetrics = await env.callBroker(
      aliceCaller,
      aliceCallerAtt,
      'GET',
      '/v1/metrics?range=1h&sourceId=relay-gateway',
    );
    assert.equal(autoMetrics.status, 200);
    const autoBuckets = autoMetrics.json['buckets'] as Array<{ sourceKind: string; metrics: Record<string, number> }>;
    assert.equal(autoBuckets.length, 1);
    assert.equal(autoBuckets[0]?.sourceKind, 'relay');
    assert.equal(autoBuckets[0]?.metrics['activeHosts'], 1);
    assert.equal(autoBuckets[0]?.metrics['activeCallers'], 1);

    // Cross-owner disconnect & delete host must fail with 403
    assert.equal(
      (await env.callBroker(bobHost, bobHostAtt, 'POST', '/v1/relay/disconnect', { hostId: aliceHost.hostId })).status,
      403,
    );
    assert.equal((await env.callBroker(bobHost, bobHostAtt, 'DELETE', `/v1/hosts/${aliceStale.hostId}`)).status, 403);

    // Disconnect single caller connIdHex with multi-byte UTF-8 reason > 123 bytes (RFC 6455 §5.5 safe clamp!)
    const longEmojiReason = '🛑'.repeat(60); // 120 UTF-16 code units, 240 UTF-8 bytes
    assert.ok(Buffer.byteLength(truncateWsCloseReason(longEmojiReason, 123), 'utf8') <= 123);
    assert.equal(truncateWsCloseReason(longEmojiReason, 123), '🛑'.repeat(30)); // 120 bytes, no split surrogate
    const callerCloseP = waitWsClose(callerWs);
    const discConn = await env.callBroker(aliceHost, aliceHostAtt, 'POST', '/v1/relay/disconnect', {
      hostId: aliceHost.hostId,
      connIdHex,
      reason: longEmojiReason,
    });
    assert.equal(discConn.status, 200);
    assert.equal(discConn.json['disconnected'], 1);
    const callerClosed = await callerCloseP;
    assert.equal(callerClosed.code, WS_CLOSE_DISCONNECTED);
    assert.ok(Buffer.byteLength(callerClosed.reason, 'utf8') <= 123);
    assert.equal(hostWs.readyState, WebSocket.OPEN);
    assert.equal(await env.store.getRevocation(aliceCaller.hostId), null);

    // Disconnect full host (non-revocation: WS 4002, no revocation added!)
    const hostCloseP = waitWsClose(hostWs);
    const discHost = await env.callBroker(aliceHost, aliceHostAtt, 'POST', '/v1/relay/disconnect', {
      hostId: aliceHost.hostId,
    });
    assert.equal(discHost.status, 200);
    assert.equal(discHost.json['disconnected'], 1);
    assert.equal((await hostCloseP).code, WS_CLOSE_DISCONNECTED);
    assert.equal(await env.store.getRevocation(aliceHost.hostId), null);

    // Revoke Alice stale host, verify cross-owner remove fails (403), then owner removes revocation
    const revRes = await env.callBroker(
      aliceHost,
      aliceHostAtt,
      'POST',
      '/v1/devices/revoke',
      { deviceHostId: aliceStale.hostId, reason: 'temp' },
      true,
    );
    assert.equal(revRes.status, 200);
    assert.equal(
      (await env.callBroker(bobHost, bobHostAtt, 'POST', '/v1/revocations/remove', { targetId: aliceStale.hostId })).status,
      403,
    );
    const unrevRes = await env.callBroker(aliceHost, aliceHostAtt, 'POST', '/v1/revocations/remove', {
      targetId: aliceStale.hostId,
    });
    assert.equal(unrevRes.status, 200);
    assert.equal(await env.store.getRevocation(aliceStale.hostId), null);
    assert.equal((await env.store.getHost(aliceStale.hostId))?.revoked, false);

    // DELETE stale host
    const delHost = await env.callBroker(aliceHost, aliceHostAtt, 'DELETE', `/v1/hosts/${aliceStale.hostId}`);
    assert.equal(delHost.status, 200);
    assert.equal(await env.store.getHost(aliceStale.hostId), null);
    assert.equal((await env.callBroker(aliceHost, aliceHostAtt, 'DELETE', `/v1/hosts/${aliceStale.hostId}`)).status, 404);

    // Prune swarm (Bob gets 404 because boardScope is owner-derived; Alice deletes registry + board + posts)
    assert.equal(
      (await env.callBroker(bobHost, bobHostAtt, 'POST', '/v1/swarms/prune', { swarmId: 'prune-me' })).status,
      404,
    );
    const pruneRes = await env.callBroker(aliceHost, aliceHostAtt, 'POST', '/v1/swarms/prune', {
      swarmId: 'prune-me',
    });
    assert.equal(pruneRes.status, 200);
    assert.equal(pruneRes.json['deletedRegistry'], true);
    assert.equal(pruneRes.json['deletedBoard'], true);
    assert.equal(pruneRes.json['deletedPosts'], 1);
    assert.equal(await env.store.getSwarmBoardMeta(swarmTicket.boardScope), null);
    assert.equal(
      (await env.callBroker(aliceHost, aliceHostAtt, 'POST', '/v1/swarms/prune', { swarmId: 'prune-me' })).status,
      404,
    );

    bobWs.close(1000, 'done');
  });

  it('returns graceful relay error on GET /v1/status when Relay is unreachable', async () => {
    const env = await startEnv({ omitRelayInternal: true });
    const alice = makeDevice();
    const aliceAtt = await mintAttestation(env.signer, env.brokerOrigin, alice, {
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@radux.example',
      emailVerified: true,
    });
    const res = await env.callBroker(alice, aliceAtt, 'GET', '/v1/status');
    assert.equal(res.status, 200);
    assert.equal(res.json['ok'], true);
    assert.deepEqual(res.json['relay'], { ok: false, error: 'relay_internal_url_not_configured' });
  });

  it('enforces E2EE hub-state OCC revision conflicts, size/key caps, and owner isolation', async () => {
    const env = await startEnv();
    const alice = makeDevice();
    const bob = makeDevice();
    const aliceAtt = await mintAttestation(env.signer, env.brokerOrigin, alice, {
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@radux.example',
      emailVerified: true,
    });
    const bobAtt = await mintAttestation(env.signer, env.brokerOrigin, bob, {
      iss: 'https://accounts.google.com',
      sub: 'sub-bob',
      email: 'bob@radux.example',
      emailVerified: true,
    });

    const empty = await env.callBroker(alice, aliceAtt, 'GET', '/v1/hub-state');
    assert.equal(empty.status, 200);
    assert.deepEqual(empty.json, { exists: false, revision: 0 });

    const env1 = {
      alg: 'AES-256-GCM',
      ivB64u: base64UrlEncode(randomBytes(12)),
      ciphertextB64u: base64UrlEncode(Buffer.from('encrypted-blob-1')),
      wrappedKeys: { [alice.hostId]: 'wrapped-key-a' },
      aad: 'hub-state-v1',
    };

    // Wrong initial expectedRevision -> 409
    const badRev = await env.callBroker(alice, aliceAtt, 'PUT', '/v1/hub-state', {
      expectedRevision: 1,
      updatedByHostId: alice.hostId,
      envelope: env1,
    });
    assert.equal(badRev.status, 409);
    assert.equal(badRev.json['error'], 'HUB_STATE_CONFLICT');
    assert.equal(badRev.json['currentRevision'], 0);

    // Spoofed updatedByHostId -> 403
    const spoofed = await env.callBroker(alice, aliceAtt, 'PUT', '/v1/hub-state', {
      expectedRevision: 0,
      updatedByHostId: bob.hostId,
      envelope: env1,
    });
    assert.equal(spoofed.status, 403);

    // Valid put 0 -> 1
    const put1 = await env.callBroker(alice, aliceAtt, 'PUT', '/v1/hub-state', {
      expectedRevision: 0,
      updatedByHostId: alice.hostId,
      envelope: env1,
    });
    assert.equal(put1.status, 200);
    assert.equal(put1.json['ok'], true);
    assert.equal(put1.json['revision'], 1);

    // GET returns revision 1 for Alice, still empty for Bob
    const get1 = await env.callBroker(alice, aliceAtt, 'GET', '/v1/hub-state');
    assert.equal(get1.status, 200);
    assert.equal(get1.json['exists'], true);
    assert.equal(get1.json['revision'], 1);
    assert.deepEqual(get1.json['envelope'], env1);
    const bobGet = await env.callBroker(bob, bobAtt, 'GET', '/v1/hub-state');
    assert.deepEqual(bobGet.json, { exists: false, revision: 0 });

    // Stale put expectedRevision=0 -> 409 with current envelope
    const conflict = await env.callBroker(alice, aliceAtt, 'PUT', '/v1/hub-state', {
      expectedRevision: 0,
      updatedByHostId: alice.hostId,
      envelope: env1,
    });
    assert.equal(conflict.status, 409);
    assert.equal(conflict.json['currentRevision'], 1);
    assert.deepEqual(conflict.json['envelope'], env1);

    // Oversized ciphertext (> 512 KiB) -> 413
    const huge = await env.callBroker(alice, aliceAtt, 'PUT', '/v1/hub-state', {
      expectedRevision: 1,
      updatedByHostId: alice.hostId,
      envelope: {
        ...env1,
        ciphertextB64u: base64UrlEncode(Buffer.alloc(HUB_STATE_MAX_CIPHERTEXT_BYTES + 1, 7)),
      },
    });
    assert.equal(huge.status, 413);

    // Too many wrappedKeys (> 64) -> 400
    const tooManyKeys: Record<string, string> = {};
    for (let i = 0; i < 65; i += 1) tooManyKeys[`h${i}`] = 'wk';
    const manyRes = await env.callBroker(alice, aliceAtt, 'PUT', '/v1/hub-state', {
      expectedRevision: 1,
      updatedByHostId: alice.hostId,
      envelope: { ...env1, wrappedKeys: tooManyKeys },
    });
    assert.equal(manyRes.status, 400);
  });

  it('stores and queries 5-minute TTL metrics with bucket snapping and range filtering', async () => {
    const env = await startEnv();
    const alice = makeDevice();
    const aliceAtt = await mintAttestation(env.signer, env.brokerOrigin, alice, {
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@radux.example',
      emailVerified: true,
    });

    const nowMs = Date.now();
    const currentBucket = Math.floor(nowMs / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
    const oldBucket = currentBucket - 3 * 3_600_000; // 3 hours ago

    const p1 = await env.callBroker(alice, aliceAtt, 'POST', '/v1/metrics', {
      sourceKind: 'local_hub',
      sourceId: alice.hostId,
      bucketStartMs: currentBucket + 123_456, // should snap down
      metrics: { ipcRequests: 42, avgRttMs: 12.5 },
    });
    assert.equal(p1.status, 200);
    assert.equal(p1.json['bucketStartMs'], currentBucket);

    const p2 = await env.callBroker(alice, aliceAtt, 'POST', '/v1/metrics', {
      sourceKind: 'local_hub',
      sourceId: alice.hostId,
      bucketStartMs: oldBucket,
      metrics: { ipcRequests: 10 },
    });
    assert.equal(p2.status, 200);

    // Invalid range (including Object.prototype keys), sourceKind, and non-finite metric
    assert.equal((await env.callBroker(alice, aliceAtt, 'GET', '/v1/metrics?range=99d')).status, 400);
    assert.equal((await env.callBroker(alice, aliceAtt, 'GET', '/v1/metrics?range=constructor')).status, 400);
    assert.equal((await env.callBroker(alice, aliceAtt, 'GET', '/v1/metrics?range=toString')).status, 400);
    assert.equal(
      (
        await env.callBroker(alice, aliceAtt, 'POST', '/v1/metrics', {
          sourceKind: 'invalid',
          sourceId: alice.hostId,
          metrics: { a: 1 },
        })
      ).status,
      400,
    );

    const g1h = await env.callBroker(alice, aliceAtt, 'GET', `/v1/metrics?range=1h&sourceId=${alice.hostId}`);
    assert.equal(g1h.status, 200);
    assert.equal(g1h.json['bucketMs'], 300_000);
    assert.equal((g1h.json['buckets'] as unknown[]).length, 1);

    const g24h = await env.callBroker(alice, aliceAtt, 'GET', `/v1/metrics?range=24h&sourceId=${alice.hostId}`);
    assert.equal(g24h.status, 200);
    const buckets = g24h.json['buckets'] as Array<{ bucketStartMs: number }>;
    assert.equal(buckets.length, 2);
    assert.equal(buckets[0]!.bucketStartMs, oldBucket);
    assert.equal(buckets[1]!.bucketStartMs, currentBucket);
  });

  it('proxies Headscale v0.25.1 Admin API, redacts keys in overview/nodes/routes/expire, defaults expiration, rejects redirects & bad IDs', async () => {
    const apiKey = 'hs-admin-secret-value-never-leak';
    const embeddedNodePakSecret = 'reusable-node-preauth-secret-999988887777';
    const seenRequests: string[] = [];
    const createdPayloads: Array<Record<string, unknown>> = [];

    const env = await startEnv({
      headscaleUrl: 'https://mock-headscale.test',
      headscaleApiKey: apiKey,
      headscaleFetch: (url, init) => {
        assert.equal(init?.redirect, 'manual');
        assert.equal((init?.headers as Record<string, string>)['authorization'], `Bearer ${apiKey}`);
        const method = (init?.method ?? 'GET').toUpperCase();
        seenRequests.push(`${method} ${url.pathname}${url.search}`);

        if (url.pathname === '/health') {
          return new Response(JSON.stringify({ databaseConnectivity: true }), { status: 200 });
        }
        if (url.pathname === '/api/v1/node' && method === 'GET') {
          return new Response(
            JSON.stringify({
              nodes: [
                {
                  id: '1',
                  givenName: 'svr2',
                  online: true,
                  preAuthKey: {
                    id: '5',
                    user: 'alice',
                    key: embeddedNodePakSecret,
                    reusable: true,
                    ephemeral: false,
                    used: true,
                  },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.pathname === '/api/v1/user' && method === 'GET') {
          return new Response(JSON.stringify({ users: [{ id: '1', name: 'alice' }] }), { status: 200 });
        }
        if (url.pathname === '/api/v1/routes' && method === 'GET') {
          return new Response(
            JSON.stringify({
              routes: [
                {
                  id: '7',
                  prefix: '10.0.0.0/24',
                  enabled: false,
                  node: {
                    id: '1',
                    preAuthKey: { id: '5', user: 'alice', key: embeddedNodePakSecret, reusable: true },
                  },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.pathname === '/api/v1/apikey' && method === 'GET') {
          return new Response(
            JSON.stringify({
              apiKeys: [{ id: '1', prefix: 'hs-admin', hash: 'SUPER_SECRET_HASH', expiration: '2027-01-01T00:00:00Z' }],
            }),
            { status: 200 },
          );
        }
        if (url.pathname === '/api/v1/policy' && method === 'GET') {
          return new Response(JSON.stringify({ policy: '{"acls":[]}' }), { status: 200 });
        }
        if (url.pathname === '/api/v1/preauthkey' && method === 'GET' && url.searchParams.get('user') === 'alice') {
          return new Response(
            JSON.stringify({
              preAuthKeys: [
                {
                  id: '9',
                  user: 'alice',
                  key: 'deadbeefcafebabe1234567890abcdef',
                  reusable: false,
                  ephemeral: false,
                  used: false,
                  aclTags: ['tag:ag-host'],
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.pathname === '/api/v1/node/1/expire' && method === 'POST') {
          return new Response(
            JSON.stringify({
              node: {
                id: '1',
                pre_auth_key: { id: '5', user: 'alice', key: embeddedNodePakSecret, reusable: true },
              },
            }),
            { status: 200 },
          );
        }
        if (url.pathname === '/api/v1/node/1' && method === 'DELETE') {
          return new Response('{}', { status: 200 });
        }
        if (url.pathname === '/api/v1/node/999/expire' && method === 'POST') {
          return new Response(null, { status: 302, headers: { location: 'https://evil.example/steal' } });
        }
        if (url.pathname === '/api/v1/routes/7/enable' && method === 'POST') {
          return new Response('{}', { status: 200 });
        }
        if (url.pathname === '/api/v1/routes/7/disable' && method === 'POST') {
          return new Response('{}', { status: 200 });
        }
        if (url.pathname === '/api/v1/preauthkey' && method === 'POST') {
          if (typeof init?.body === 'string') {
            createdPayloads.push(JSON.parse(init.body) as Record<string, unknown>);
          }
          return new Response(
            JSON.stringify({ preAuthKey: { id: '10', user: 'alice', key: 'fresh-minted-key-once' } }),
            { status: 200 },
          );
        }
        if (url.pathname === '/api/v1/preauthkey/expire' && method === 'POST') {
          return new Response('{}', { status: 200 });
        }
        return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
      },
    });

    const alice = makeDevice();
    const aliceAtt = await mintAttestation(env.signer, env.brokerOrigin, alice, {
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@radux.example',
      emailVerified: true,
    });

    const ov = await env.callBroker(alice, aliceAtt, 'GET', '/v1/headscale/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json['ok'], true);
    assert.equal(ov.json['configured'], true);
    assert.equal(ov.json['healthy'], true);
    const rawOv = JSON.stringify(ov.json);
    assert.equal(rawOv.includes(apiKey), false);
    assert.equal(rawOv.includes('SUPER_SECRET_HASH'), false);
    assert.equal(rawOv.includes('deadbeefcafebabe1234567890abcdef'), false);
    assert.equal(rawOv.includes(embeddedNodePakSecret), false);
    const preauthKeys = ov.json['preauthKeys'] as Array<Record<string, unknown>>;
    assert.equal(preauthKeys.length, 1);
    assert.equal(preauthKeys[0]?.['prefix'], 'deadbeef');
    assert.equal('key' in preauthKeys[0]!, false);
    const ovNode = (ov.json['nodes'] as Array<Record<string, unknown>>)[0]!;
    assert.equal((ovNode['preAuthKey'] as Record<string, unknown>)['prefix'], 'reusable');
    assert.equal('key' in (ovNode['preAuthKey'] as Record<string, unknown>), false);
    const ovRoute = (ov.json['routes'] as Array<Record<string, unknown>>)[0]!;
    const ovRouteNode = ovRoute['node'] as Record<string, unknown>;
    assert.equal('key' in (ovRouteNode['preAuthKey'] as Record<string, unknown>), false);

    // Invalid IDs -> 400
    assert.equal((await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/nodes/abc/expire')).status, 400);
    assert.equal((await env.callBroker(alice, aliceAtt, 'DELETE', '/v1/headscale/nodes/1..2')).status, 400);
    assert.equal((await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/routes/bad/enable')).status, 400);

    // Redirect rejected -> 502
    const redir = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/nodes/999/expire');
    assert.equal(redir.status, 502);
    assert.equal(redir.json['error'], 'headscale_redirect_rejected');

    // Valid node expire also redacts embedded pre_auth_key.key
    const expiredNode = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/nodes/1/expire');
    assert.equal(expiredNode.status, 200);
    assert.equal(JSON.stringify(expiredNode.json).includes(embeddedNodePakSecret), false);
    assert.equal((expiredNode.json['node'] as { pre_auth_key: { prefix: string } }).pre_auth_key.prefix, 'reusable');
    assert.equal((await env.callBroker(alice, aliceAtt, 'DELETE', '/v1/headscale/nodes/1')).status, 200);
    assert.equal((await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/routes/7/enable')).status, 200);
    assert.equal((await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/routes/7/disable')).status, 200);

    // Reject past expiration on preauthkey create
    const pastExp = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/preauthkeys', {
      user: 'alice',
      expiration: '2020-01-01T00:00:00Z',
    });
    assert.equal(pastExp.status, 400);

    // Omitted expiration defaults to ~+1h in the future (avoids Headscale v0.25.1 zero-time expiry bug)
    const beforeDefaultMs = Date.now();
    const createdDefault = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/preauthkeys', {
      user: 'alice',
    });
    assert.equal(createdDefault.status, 200);
    const defaultExpMs = Date.parse(String(createdPayloads[0]?.['expiration'] ?? ''));
    assert.ok(defaultExpMs >= beforeDefaultMs + 3_500_000 && defaultExpMs <= beforeDefaultMs + 3_700_000);

    const futureIso = new Date(Date.now() + 86_400_000).toISOString();
    const created = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/preauthkeys', {
      user: 'alice',
      reusable: false,
      ephemeral: true,
      expiration: futureIso,
      aclTags: ['tag:ag-host'],
    });
    assert.equal(created.status, 200);
    assert.equal((created.json['preAuthKey'] as Record<string, unknown>)['key'], 'fresh-minted-key-once');

    const expired = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/preauthkeys/expire', {
      user: 'alice',
      key: 'fresh-minted-key-once',
    });
    assert.equal(expired.status, 200);

    assert.ok(seenRequests.includes('GET /api/v1/preauthkey?user=alice'));
    assert.ok(seenRequests.includes('POST /api/v1/routes/7/enable'));
    assert.ok(seenRequests.includes('POST /api/v1/routes/7/disable'));
  });

  it('resolves Headscale key dynamically from Secret Manager with 5m cache, handles unminted 404->503, and retries once on 401 rotation', async () => {
    let secretState: 'unminted' | 'v1' | 'v2' = 'unminted';
    let secretAccessCalls = 0;

    const env = await startEnv({
      headscaleUrl: 'https://mock-headscale.test',
      headscaleApiKeySecretName: 'projects/test-proj/secrets/ag-remote-broker-headscale-api-key/versions/latest',
      headscaleFetch: (url, init) => {
        if (url.hostname === 'metadata.google.internal') {
          return new Response(JSON.stringify({ access_token: 'gcp-meta-tok' }), { status: 200 });
        }
        if (url.hostname === 'secretmanager.googleapis.com') {
          secretAccessCalls += 1;
          if (secretState === 'unminted') {
            return new Response(
              JSON.stringify({ error: { code: 404, status: 'NOT_FOUND', message: 'no versions' } }),
              { status: 404 },
            );
          }
          const activeSecret = secretState === 'v1' ? 'hs-key-v1-secret' : 'hs-key-v2-rotated';
          return new Response(
            JSON.stringify({
              payload: { data: Buffer.from(activeSecret, 'utf8').toString('base64') },
            }),
            { status: 200 },
          );
        }
        const authHdr = (init?.headers as Record<string, string>)['authorization'];
        if (secretState === 'v2' && authHdr === 'Bearer hs-key-v1-secret') {
          return new Response(JSON.stringify({ message: 'Unauthorized key hs-key-v1-secret' }), { status: 401 });
        }
        if (url.pathname === '/api/v1/routes/7/enable') {
          return new Response('{}', { status: 200 });
        }
        return new Response(JSON.stringify({ databaseConnectivity: true }), { status: 200 });
      },
    });

    const alice = makeDevice();
    const aliceAtt = await mintAttestation(env.signer, env.brokerOrigin, alice, {
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@radux.example',
      emailVerified: true,
    });

    // 1. Unminted secret -> /v1/status reports headscaleConfigured=false; /v1/headscale/overview -> 503
    const stUnminted = await env.callBroker(alice, aliceAtt, 'GET', '/v1/status');
    assert.equal(stUnminted.status, 200);
    assert.equal(stUnminted.json['headscaleConfigured'], false);

    const ovUnminted = await env.callBroker(alice, aliceAtt, 'GET', '/v1/headscale/overview');
    assert.equal(ovUnminted.status, 503);
    assert.equal(ovUnminted.json['configured'], false);
    assert.equal(ovUnminted.json['error'], 'Headscale Admin API key has not been minted yet.');

    // 2. Mint v1 in Secret Manager -> cached across status + headscale route call
    secretState = 'v1';
    const stMinted = await env.callBroker(alice, aliceAtt, 'GET', '/v1/status');
    assert.equal(stMinted.json['headscaleConfigured'], true);
    const beforeCalls = secretAccessCalls;
    const en1 = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/routes/7/enable', {});
    assert.equal(en1.status, 200);
    assert.equal(secretAccessCalls, beforeCalls); // served from 5m in-memory cache!

    // 3. Rotate to v2: next call hits 401 once, invalidates cache, fetches v2 once, and succeeds
    secretState = 'v2';
    const en2 = await env.callBroker(alice, aliceAtt, 'POST', '/v1/headscale/routes/7/enable', {});
    assert.equal(en2.status, 200);
    assert.equal(secretAccessCalls, beforeCalls + 1);

    // 4. Unit test resolver TTL & single-flight deduplication
    let clockMs = 1_000_000;
    let resolverFetches = 0;
    const resolver = new HeadscaleApiKeyResolver({
      secretName: 'projects/test-proj/secrets/hs-key',
      cacheTtlMs: 300_000,
      now: () => clockMs,
      fetchImpl: async (input) => {
        const u = new URL(String(input));
        if (u.hostname === 'metadata.google.internal') {
          return new Response(JSON.stringify({ access_token: 'meta-tok' }), { status: 200 });
        }
        resolverFetches += 1;
        return new Response(
          JSON.stringify({ payload: { data: Buffer.from(`key-${resolverFetches}`, 'utf8').toString('base64') } }),
          { status: 200 },
        );
      },
    });
    const [r1, r2] = await Promise.all([resolver.resolve(), resolver.resolve()]);
    assert.equal(r1.ok && r1.apiKey, 'key-1');
    assert.equal(r2.ok && r2.apiKey, 'key-1');
    assert.equal(resolverFetches, 1);
    clockMs += 300_001;
    const r3 = await resolver.resolve();
    assert.equal(r3.ok && r3.apiKey, 'key-2');
    assert.equal(resolverFetches, 2);
  });
});
