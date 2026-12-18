import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync, randomBytes, sign as cryptoSign, type KeyObject } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';

import { createAuthBrokerServer } from '../src/broker/server.js';
import { createRelayGatewayServers } from '../src/relay/server.js';
import {
  base64UrlEncode,
  buildBrokerAttestationSigningPayload,
  buildDeviceIdentityClaimPayload,
  buildPopCanonicalString,
  canonicalJson,
  deriveHostIdFromPem,
  evaluateBrokerEdgeAllowlist,
  sha256Hex,
  validateSupportedInterfaces,
  validateTransports,
} from '../src/shared/crypto.js';
import { InMemoryBrokerStore } from '../src/shared/firestore-store.js';
import { StaticInternalTokenAuth } from '../src/shared/gcp-iam-auth.js';
import { LocalEd25519Signer } from '../src/shared/kms-signer.js';
import {
  EMPTY_BODY_SHA256_HEX,
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  RELAY_FRAME_VERSION,
  RELAY_HEADER_BYTES,
  RELAY_TICKET_PREFIX,
  RelayFrameKind,
  WS_CLOSE_HOST_OFFLINE,
  WS_CLOSE_REPLACED,
  type GoogleOidcBrokerAttestation,
  type RelayTicketResponse,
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
  nonceOverride?: string,
  tsOverride?: number,
): Record<string, string> {
  const ts = tsOverride ?? Date.now();
  const nonce = nonceOverride ?? randomBytes(16).toString('hex');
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

describe('GCP Broker & Relay Security Invariants', () => {
  const cleanups: Array<() => Promise<void>> = [];

  after(async () => {
    for (const fn of cleanups.reverse()) await fn();
  });

  it('validateTransports strictly rejects removed ssh-stdio descriptors (even alongside valid transports)', () => {
    assert.deepEqual(validateTransports(undefined), []);
    assert.equal(validateTransports([]), null);

    // Valid transport array passes cleanly
    const valid = validateTransports([
      { kind: 'https-mtls', endpoint: 'https://10.0.0.5:8443', tlsMode: 'mtls' },
      { kind: 'overlay-https', endpoint: 'https://host.tailnet.internal:8443', tlsMode: 'pinned-pop' },
    ]);
    assert.deepEqual(valid, [
      { kind: 'https-mtls', endpoint: 'https://10.0.0.5:8443', tlsMode: 'mtls' },
      { kind: 'overlay-https', endpoint: 'https://host.tailnet.internal:8443', tlsMode: 'pinned-pop' },
    ]);

    // Mixed and SSH-only arrays are strictly rejected in R2 (v5.1.0+)
    assert.equal(
      validateTransports([
        { kind: 'ssh-stdio', endpoint: 'legacy-host' },
        { kind: 'https-mtls', endpoint: 'https://10.0.0.5:8443', tlsMode: 'mtls' },
      ]),
      null,
    );
    assert.equal(validateTransports([{ kind: 'ssh-stdio', endpoint: 'legacy-host' }]), null);

    // Unknown kinds and insecure endpoints are rejected
    assert.equal(
      validateTransports([{ kind: 'telnet', endpoint: 'telnet://10.0.0.5:23' }]),
      null,
    );
    assert.equal(
      validateTransports([{ kind: 'https-mtls', endpoint: 'http://insecure.example:8443' }]),
      null,
    );
  });

  it('validateSupportedInterfaces accepts valid A2A v1.0 interfaces and rejects invalid or oversized ones', () => {
    assert.equal(validateSupportedInterfaces(undefined), undefined);
    assert.deepEqual(validateSupportedInterfaces([]), []);

    const valid = validateSupportedInterfaces([
      { url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
      {
        url: 'https://host.example:8443/v1',
        protocolBinding: 'HTTP+JSON',
        protocolVersion: '1.0.0',
        tenant: 'acme-prod',
      },
      { url: 'grpcs://host.example:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
      { url: 'host.tailnet.internal:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
      { url: '[2001:db8::1]:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
      { url: 'wss://relay.example/v1/relay/ws?hostId=0123456789abcdef', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
    ]);
    assert.ok(Array.isArray(valid));
    assert.equal(valid.length, 6);
    assert.equal(valid[1]?.tenant, 'acme-prod');

    // Oversized array (> 8 entries)
    const tooMany = Array.from({ length: 9 }, (_, i) => ({
      url: `https://host-${i}.example:8443/a2a`,
      protocolBinding: 'JSONRPC',
      protocolVersion: '1.0',
    }));
    assert.equal(validateSupportedInterfaces(tooMany), null);

    // Non-array / non-object / unknown keys
    assert.equal(validateSupportedInterfaces('not-an-array'), null);
    assert.equal(validateSupportedInterfaces([null]), null);
    assert.equal(
      validateSupportedInterfaces([
        { url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0', extra: true },
      ]),
      null,
    );

    // Invalid bindings, versions, insecure URLs, credentials, oversized URLs, bad host:port, bad tenant
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://host.example:8443/a2a', protocolBinding: 'SOAP', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: 'bad' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '0.3' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '0.3.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '2.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0-alpha' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'http://insecure.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'grpc://insecure.example:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://user:pass@host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: `https://host.example/${'a'.repeat(500)}`, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'host.example:0', protocolBinding: 'GRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'host.example:70000', protocolBinding: 'GRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: '999.0.0.1:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'host.example/no-port', protocolBinding: 'GRPC', protocolVersion: '1.0' }]),
      null,
    );
    assert.equal(
      validateSupportedInterfaces([{ url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0', tenant: 'bad tenant' }]),
      null,
    );
  });

  it('enforces edge allowlist, PoP replay/skew protection, and self-revocation carve-out', async () => {
    assert.equal(
      evaluateBrokerEdgeAllowlist(
        { iss: 'https://accounts.google.com', sub: '1', email: 'alice@radux.example', emailVerified: true },
        { allowedEmails: 'alice@radux.example' },
      ).allowed,
      true,
    );
    assert.equal(
      evaluateBrokerEdgeAllowlist(
        { iss: 'https://accounts.google.com', sub: '2', email: 'bob@evil.example', emailVerified: true },
        { allowedEmails: 'alice@radux.example', allowedDomains: 'radux.example' },
      ).allowed,
      false,
    );
    // Domain match MUST come from verified Google `hd` claim, never email suffix alone!
    assert.equal(
      evaluateBrokerEdgeAllowlist(
        { iss: 'https://accounts.google.com', sub: '3', email: 'carol@radux.example', emailVerified: true },
        { allowedDomains: 'radux.example' },
      ).allowed,
      false,
    );
    assert.equal(
      evaluateBrokerEdgeAllowlist(
        { iss: 'https://accounts.google.com', sub: '3', email: 'carol@radux.example', emailVerified: true, hd: 'radux.example.' },
        { allowedDomains: 'radux.example' },
      ).allowed,
      true,
    );

    const brokerPort = await reservePort();
    const relayPort = await reservePort();
    const internalPort = await reservePort();
    const brokerOrigin = `http://127.0.0.1:${brokerPort}`;
    const relayOrigin = `http://127.0.0.1:${relayPort}`;

    const store = new InMemoryBrokerStore();
    const signer = new LocalEd25519Signer();
    const internalAuth = new StaticInternalTokenAuth('sec-test-tok');

    const broker = createAuthBrokerServer({
      config: {
        channel: 'stable',
        brokerPublicOrigin: brokerOrigin,
        relayPublicOrigin: relayOrigin,
        relayInternalUrl: `http://127.0.0.1:${internalPort}`,
        allowedEmails: 'allowed@radux.example',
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
        maxCallersPerHost: 1,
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

    const allowedDev = makeDevice();
    const removedDev = makeDevice();
    const allowedAtt = await mintAttestation(signer, brokerOrigin, allowedDev, {
      iss: 'https://accounts.google.com',
      sub: 'sub-allowed',
      email: 'allowed@radux.example',
      emailVerified: true,
    });
    const removedAtt = await mintAttestation(signer, brokerOrigin, removedDev, {
      iss: 'https://accounts.google.com',
      sub: 'sub-removed',
      email: 'removed@other.example',
      emailVerified: true,
    });

    // Removed account blocked from /v1/hosts/discover (403)
    const discRemovedBody = JSON.stringify({ attestation: removedAtt });
    const discRemovedRes = await fetch(`${brokerOrigin}/v1/hosts/discover`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePop(removedDev, 'POST', '/v1/hosts/discover', brokerOrigin, discRemovedBody),
      },
      body: discRemovedBody,
    });
    assert.equal(discRemovedRes.status, 403);

    // Removed account STILL permitted to self-revoke cleanly!
    const selfRevBody = JSON.stringify({ attestation: removedAtt, deviceHostId: removedDev.hostId });
    const selfRevRes = await fetch(`${brokerOrigin}/v1/devices/revoke`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePop(removedDev, 'POST', '/v1/devices/revoke', brokerOrigin, selfRevBody),
      },
      body: selfRevBody,
    });
    assert.equal(selfRevRes.status, 200);

    // PoP nonce replay rejected with 401
    const regInterfaces = [
      { url: 'https://sechost.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
      { url: 'sechost.example:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
    ];
    const regBody = JSON.stringify({
      attestation: allowedAtt,
      displayName: 'SecHost',
      supportedInterfaces: regInterfaces,
    });
    const fixedNonce = 'fixed-replay-nonce-123456';
    const popHeaders = makePop(allowedDev, 'POST', '/v1/hosts/register', brokerOrigin, regBody, fixedNonce);
    const r1 = await fetch(`${brokerOrigin}/v1/hosts/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...popHeaders },
      body: regBody,
    });
    assert.equal(r1.status, 200);
    const r2 = await fetch(`${brokerOrigin}/v1/hosts/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...popHeaders },
      body: regBody,
    });
    assert.equal(r2.status, 401);

    // Invalid supportedInterfaces rejected with 400; discovery returns validated supportedInterfaces
    const badIfBody = JSON.stringify({
      attestation: allowedAtt,
      displayName: 'SecHost',
      supportedInterfaces: [{ url: 'http://bad.example/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
    });
    const badIfRes = await fetch(`${brokerOrigin}/v1/hosts/register`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePop(allowedDev, 'POST', '/v1/hosts/register', brokerOrigin, badIfBody),
      },
      body: badIfBody,
    });
    assert.equal(badIfRes.status, 400);

    const discBody = JSON.stringify({ attestation: allowedAtt });
    const discRes = await fetch(`${brokerOrigin}/v1/hosts/discover`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...makePop(allowedDev, 'POST', '/v1/hosts/discover', brokerOrigin, discBody),
      },
      body: discBody,
    });
    assert.equal(discRes.status, 200);
    const discJson = (await discRes.json()) as { hosts: Array<{ hostId: string; supportedInterfaces?: unknown }> };
    const foundSec = discJson.hosts.find((h) => h.hostId === allowedDev.hostId);
    assert.deepEqual(foundSec?.supportedInterfaces, regInterfaces);

    // Relay invariants: ticket replay rejected, wrong relayOrigin rejected, caller Control frame rejected (1008), host replace (4001), maxCallersPerHost (429)
    const mint = async (role: 'host' | 'caller'): Promise<RelayTicketResponse> => {
      const b = JSON.stringify({ attestation: allowedAtt, targetHostId: allowedDev.hostId, role });
      const res = await fetch(`${brokerOrigin}/v1/relay/ticket`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...makePop(allowedDev, 'POST', '/v1/relay/ticket', brokerOrigin, b),
        },
        body: b,
      });
      assert.equal(res.status, 200);
      return (await res.json()) as RelayTicketResponse;
    };

    const hostT1 = await mint('host');
    const hostWs1 = new WebSocket(hostT1.wsUrl);
    await new Promise<void>((r, j) => {
      hostWs1.once('open', () => r());
      hostWs1.once('error', j);
    });

    // Replaying exact same ticket jti MUST fail upgrade (401)
    await assert.rejects(
      () =>
        new Promise<void>((r, j) => {
          const dup = new WebSocket(hostT1.wsUrl);
          dup.once('open', () => r());
          dup.once('error', j);
        }),
    );

    // Ticket signed for a DIFFERENT relayOrigin MUST be rejected by Relay Gateway!
    const { active } = await signer.getKeys();
    const wrongOriginPayload = Buffer.from(
      canonicalJson({
        v: 1,
        jti: randomBytes(16).toString('hex'),
        kid: active.kid,
        role: 'caller',
        targetHostId: allowedDev.hostId,
        peerHostId: allowedDev.hostId,
        relayOrigin: 'https://some-other-relay.example',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 60,
      }),
      'utf8',
    );
    const wrongSig = await signer.signEd25519(active.kid, wrongOriginPayload);
    const wrongTicket = `${RELAY_TICKET_PREFIX}${base64UrlEncode(wrongOriginPayload)}.${base64UrlEncode(wrongSig)}`;
    await assert.rejects(
      () =>
        new Promise<void>((r, j) => {
          const bad = new WebSocket(
            `${relayOrigin.replace('http://', 'ws://')}/v1/relay/ws?hostId=${allowedDev.hostId}&role=caller&ticket=${encodeURIComponent(wrongTicket)}`,
          );
          bad.once('open', () => r());
          bad.once('error', j);
        }),
    );

    // Second host connection replaces first host cleanly with WS 4001
    const host1Close = new Promise<number>((r) => hostWs1.once('close', (c) => r(c)));
    const hostT2 = await mint('host');
    const hostWs2 = new WebSocket(hostT2.wsUrl);
    await new Promise<void>((r, j) => {
      hostWs2.once('open', () => r());
      hostWs2.once('error', j);
    });
    assert.equal(await host1Close, WS_CLOSE_REPLACED);

    // Caller 1 connects (maxCallersPerHost=1); Caller 2 rejected with 429!
    const callerT1 = await mint('caller');
    const callerWs1 = new WebSocket(callerT1.wsUrl);
    await new Promise<void>((r, j) => {
      callerWs1.once('open', () => r());
      callerWs1.once('error', j);
    });

    const callerT2 = await mint('caller');
    await assert.rejects(
      () =>
        new Promise<void>((r, j) => {
          const c2 = new WebSocket(callerT2.wsUrl);
          c2.once('open', () => r());
          c2.once('error', j);
        }),
    );

    // Caller sending Control (0x03) frame is immediately kicked with 1008!
    const c1Close = new Promise<number>((r) => callerWs1.once('close', (c) => r(c)));
    const ctrlAttempt = Buffer.alloc(RELAY_HEADER_BYTES + 2);
    ctrlAttempt[0] = RELAY_FRAME_VERSION;
    ctrlAttempt[1] = RelayFrameKind.Control;
    Buffer.from('{}', 'utf8').copy(ctrlAttempt, RELAY_HEADER_BYTES);
    callerWs1.send(ctrlAttempt, { binary: true });
    assert.equal(await c1Close, 1008);

    // New caller gets WS 4004 when host disconnects
    const callerT3 = await mint('caller');
    const callerWs3 = new WebSocket(callerT3.wsUrl);
    await new Promise<void>((r, j) => {
      callerWs3.once('open', () => r());
      callerWs3.once('error', j);
    });
    const c3Close = new Promise<number>((r) => callerWs3.once('close', (c) => r(c)));
    hostWs2.close(1000, 'host_down');
    assert.equal(await c3Close, WS_CLOSE_HOST_OFFLINE);
  });
});
