import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, randomBytes, sign as cryptoSign } from 'node:crypto';

import {
  acceptClientHelloAndCreateServerHello,
  attachDeviceSignatureToAttestation,
  BrokerHttpError,
  BrokerQuotaExhaustedError,
  canonicalJson,
  computeHandshakeTranscriptHash,
  connIdToHex,
  createClientHello,
  createGoogleOidcBrokerAttestation,
  decodeControlFrame,
  decodeHandshakeFrame,
  decodeRelayFrame,
  deriveE2eeSessionKeys,
  E2eeCipherState,
  E2eeProtocolError,
  encodeControlFrame,
  encodeHandshakeFrame,
  encodeRelayFrame,
  fetchBrokerJwks,
  fetchRevocations,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  hexToConnId,
  isBrokerQuotaExhaustedError,
  normalizeRelayOrigin,
  pollBrokerAuth,
  processServerHelloAndCreateClientFinish,
  RELAY_FRAME_VERSION,
  RELAY_HEADER_BYTES,
  RELAY_MAX_FRAME_BYTES,
  RELAY_TICKET_PREFIX,
  RelayFrameKind,
  requestRelayTicket,
  resolveVerifiedSplitOriginHttpUrl,
  resolveVerifiedSplitOriginWsUrl,
  signBrokerAttestationPayload,
  signHostCard,
  startBrokerAuth,
  SWARM_TICKET_PREFIX,
  verifyBrokerSignedRelayTicket,
  verifyClientFinish,
  verifyGoogleOidcBrokerAttestation,
  verifyHttpPopHeaders,
} from '../../packages/protocol/dist/index.js';

function makeHostCard(kp) {
  return signHostCard(
    {
      schemaVersion: 1,
      hostId: kp.hostId,
      displayName: 'e2ee-test-host',
      publicKeyPem: kp.publicKeyPem,
      daemonVersion: '1.0.0',
      resources: {
        platform: 'linux',
        arch: 'x64',
        cpuCount: 8,
        memoryBytes: 16 * 1024 ** 3,
        freeMemoryBytes: 8 * 1024 ** 3,
      },
      drivers: [],
      transports: [
        { kind: 'relay-wss-e2ee', endpoint: `wss://broker.example/v1/relay/ws?hostId=${kp.hostId}` },
      ],
      workspaces: [],
      maxAllowedMode: 'sandbox_auto',
      activeSessions: 0,
      pendingCreations: 0,
      issuedAt: new Date().toISOString(),
    },
    kp.privateKeyPem,
  );
}

function runHandshake(hostKp, callerKp, connId = new Uint8Array(randomBytes(16))) {
  const chState = createClientHello({
    callerHostId: callerKp.hostId,
    callerPublicKeyPem: callerKp.publicKeyPem,
  });
  const hostHs = acceptClientHelloAndCreateServerHello({
    connId,
    clientHello: chState.clientHello,
    hostId: hostKp.hostId,
    hostPublicKeyPem: hostKp.publicKeyPem,
    hostPrivateKeyPem: hostKp.privateKeyPem,
  });
  const callerHs = processServerHelloAndCreateClientFinish({
    connId,
    clientHelloState: chState,
    serverHello: hostHs.serverHello,
    expectedHostId: hostKp.hostId,
    expectedHostPublicKeyPem: hostKp.publicKeyPem,
    callerPrivateKeyPem: callerKp.privateKeyPem,
  });
  const finishOk = verifyClientFinish({
    transcriptHash: hostHs.transcriptHash,
    callerPublicKeyPem: callerKp.publicKeyPem,
    clientFinish: callerHs.clientFinish,
  });
  return { connId, chState, hostHs, callerHs, finishOk };
}

describe('E2EE Outer Relay Framing (18B Header + 4 MiB + 4 KiB Cap)', () => {
  it('encodes and decodes Handshake (0x01), EncryptedData (0x02), and Control (0x03) frames losslessly', () => {
    const connId = new Uint8Array(randomBytes(16));
    const connHex = connIdToHex(connId);
    assert.equal(connHex.length, 32);
    assert.deepEqual(hexToConnId(connHex), connId);

    const payload = new Uint8Array(Buffer.from('hello-frame', 'utf8'));
    for (const kind of [RelayFrameKind.Handshake, RelayFrameKind.EncryptedData, RelayFrameKind.Control]) {
      const wire = encodeRelayFrame({
        version: RELAY_FRAME_VERSION,
        kind,
        connId,
        payload,
      });
      assert.equal(wire.byteLength, RELAY_HEADER_BYTES + payload.byteLength);
      assert.equal(wire[0], 0x01);
      assert.equal(wire[1], kind);

      const decoded = decodeRelayFrame(wire);
      assert.equal(decoded.version, 1);
      assert.equal(decoded.kind, kind);
      assert.deepEqual(decoded.connId, connId);
      assert.deepEqual(decoded.payload, payload);
    }

    const ctrlBytes = encodeControlFrame(connId, {
      v: 1,
      type: 'peer_closed',
      connIdHex: connHex,
      closeCode: 1000,
    });
    const ctrlDecoded = decodeControlFrame(decodeRelayFrame(ctrlBytes));
    assert.equal(ctrlDecoded.type, 'peer_closed');
    assert.equal(ctrlDecoded.connIdHex, connHex);
  });

  it('rejects short frames, oversized frames (> 4 MiB + 4 KiB), bad versions, bad kinds, and invalid connIds', () => {
    const connId = new Uint8Array(randomBytes(16));

    // Too short (< 18 bytes)
    assert.throws(() => decodeRelayFrame(new Uint8Array(17)), (err) => {
      assert.ok(err instanceof E2eeProtocolError);
      assert.equal(err.code, 'FRAME_TOO_SHORT');
      return true;
    });

    // Oversized (> RELAY_MAX_FRAME_BYTES)
    const oversizedPayload = new Uint8Array(RELAY_MAX_FRAME_BYTES - RELAY_HEADER_BYTES + 1);
    assert.throws(
      () =>
        encodeRelayFrame({
          version: 1,
          kind: RelayFrameKind.EncryptedData,
          connId,
          payload: oversizedPayload,
        }),
      (err) => err instanceof E2eeProtocolError && err.code === 'FRAME_TOO_LARGE',
    );
    const oversizedRaw = new Uint8Array(RELAY_MAX_FRAME_BYTES + 1);
    oversizedRaw[0] = 0x01;
    oversizedRaw[1] = 0x02;
    assert.throws(
      () => decodeRelayFrame(oversizedRaw),
      (err) => err instanceof E2eeProtocolError && err.code === 'FRAME_TOO_LARGE',
    );

    // Unsupported version & kind
    const badVer = new Uint8Array(20);
    badVer[0] = 0x02;
    badVer[1] = 0x01;
    assert.throws(
      () => decodeRelayFrame(badVer),
      (err) => err instanceof E2eeProtocolError && err.code === 'UNSUPPORTED_VERSION',
    );

    const badKind = new Uint8Array(20);
    badKind[0] = 0x01;
    badKind[1] = 0x99;
    assert.throws(
      () => decodeRelayFrame(badKind),
      (err) => err instanceof E2eeProtocolError && err.code === 'UNSUPPORTED_KIND',
    );

    // Bad connId length
    assert.throws(
      () =>
        encodeRelayFrame({
          version: 1,
          kind: RelayFrameKind.Handshake,
          connId: new Uint8Array(8),
          payload: new Uint8Array(0),
        }),
      (err) => err instanceof E2eeProtocolError && err.code === 'INVALID_CONN_ID',
    );
  });
});

describe('1-RTT Forward-Secret E2EE Handshake & AES-256-GCM CipherState', () => {
  const hostKp = generateEd25519KeyPair();
  const callerKp = generateEd25519KeyPair();
  const attackerKp = generateEd25519KeyPair();

  it('completes full 1-RTT X25519 + Ed25519 + HKDF-SHA256 + AES-256-GCM handshake and bidirectional encrypted messaging', () => {
    const { connId, hostHs, callerHs, finishOk } = runHandshake(hostKp, callerKp);
    assert.equal(finishOk, true);
    assert.deepEqual(hostHs.transcriptHash, callerHs.transcriptHash);
    assert.deepEqual(hostHs.sessionKeys.c2sKey, callerHs.sessionKeys.c2sKey);
    assert.deepEqual(hostHs.sessionKeys.s2cKey, callerHs.sessionKeys.s2cKey);
    assert.deepEqual(hostHs.sessionKeys.c2sIvBase, callerHs.sessionKeys.c2sIvBase);
    assert.deepEqual(hostHs.sessionKeys.s2cIvBase, callerHs.sessionKeys.s2cIvBase);

    // Server -> Caller ctr=0: HostCard
    const card = makeHostCard(hostKp);
    const encCard = hostHs.cipherState.encryptJson({ t: 'host_card', card });
    const decCard = callerHs.cipherState.decryptJson(encCard);
    assert.equal(decCard.t, 'host_card');
    assert.equal(decCard.card.hostId, hostKp.hostId);

    // Caller -> Server ctr=0: ClientFinish
    const encFinish = callerHs.cipherState.encryptJson({
      t: 'client_finish',
      finish: callerHs.clientFinish,
    });
    const decFinish = hostHs.cipherState.decryptJson(encFinish);
    assert.equal(decFinish.t, 'client_finish');
    assert.equal(
      verifyClientFinish({
        transcriptHash: hostHs.transcriptHash,
        callerPublicKeyPem: callerKp.publicKeyPem,
        clientFinish: decFinish.finish,
      }),
      true,
    );

    // Caller -> Server ctr=1: rpc_req; Server -> Caller ctr=1: rpc_res
    const encReq = callerHs.cipherState.encryptJson({
      t: 'rpc_req',
      id: 'req-1',
      method: 'session/create',
      params: { prompt: 'secret-payload-xyz' },
    });
    assert.equal(Buffer.from(encReq).includes('secret-payload-xyz'), false);
    const decReq = hostHs.cipherState.decryptJson(encReq);
    assert.equal(decReq.t, 'rpc_req');
    assert.equal(decReq.params.prompt, 'secret-payload-xyz');

    const encRes = hostHs.cipherState.encryptJson({
      t: 'rpc_res',
      id: 'req-1',
      result: { ok: true },
    });
    const decRes = callerHs.cipherState.decryptJson(encRes);
    assert.equal(decRes.t, 'rpc_res');
    assert.deepEqual(decRes.result, { ok: true });
    assert.equal(callerHs.cipherState.sendCounter, 2n);
    assert.equal(hostHs.cipherState.expectedRecvCounter, 2n);
    assert.equal(hostHs.cipherState.sendCounter, 2n);
    assert.equal(callerHs.cipherState.expectedRecvCounter, 2n);
    assert.equal(connId.byteLength, 16);

    hostHs.cipherState.destroy();
    callerHs.cipherState.destroy();
  });

  it('guarantees forward secrecy: sequential handshakes with identical static Ed25519 keys & connId derive distinct keys', () => {
    const connId = new Uint8Array(randomBytes(16));
    const hs1 = runHandshake(hostKp, callerKp, connId);
    const hs2 = runHandshake(hostKp, callerKp, connId);

    assert.equal(hs1.finishOk, true);
    assert.equal(hs2.finishOk, true);
    assert.notDeepEqual(hs1.hostHs.sessionKeys.c2sKey, hs2.hostHs.sessionKeys.c2sKey);
    assert.notDeepEqual(hs1.hostHs.sessionKeys.s2cKey, hs2.hostHs.sessionKeys.s2cKey);
    assert.notDeepEqual(hs1.hostHs.sessionKeys.c2sIvBase, hs2.hostHs.sessionKeys.c2sIvBase);
    assert.notDeepEqual(hs1.hostHs.sessionKeys.s2cIvBase, hs2.hostHs.sessionKeys.s2cIvBase);
    assert.notDeepEqual(hs1.hostHs.transcriptHash, hs2.hostHs.transcriptHash);
  });

  it('rejects wrong pinned host publicKeyPem, tampered ServerHello signature, role reflection, and tampered ClientFinish', () => {
    const connId = new Uint8Array(randomBytes(16));
    const chState = createClientHello({
      callerHostId: callerKp.hostId,
      callerPublicKeyPem: callerKp.publicKeyPem,
    });
    const hostHs = acceptClientHelloAndCreateServerHello({
      connId,
      clientHello: chState.clientHello,
      hostId: hostKp.hostId,
      hostPublicKeyPem: hostKp.publicKeyPem,
      hostPrivateKeyPem: hostKp.privateKeyPem,
    });

    // 1. Wrong pinned publicKeyPem
    assert.throws(
      () =>
        processServerHelloAndCreateClientFinish({
          connId,
          clientHelloState: chState,
          serverHello: hostHs.serverHello,
          expectedHostId: attackerKp.hostId,
          expectedHostPublicKeyPem: attackerKp.publicKeyPem,
          callerPrivateKeyPem: callerKp.privateKeyPem,
        }),
      (err) => err instanceof E2eeProtocolError && err.code === 'HOST_ID_MISMATCH',
    );

    // 2. Spoofed ServerHello signed by attacker claiming hostKp.hostId
    const forgedServerHello = {
      ...hostHs.serverHello,
      hostPublicKeyPem: attackerKp.publicKeyPem,
    };
    assert.throws(
      () =>
        processServerHelloAndCreateClientFinish({
          connId,
          clientHelloState: chState,
          serverHello: forgedServerHello,
          expectedHostId: hostKp.hostId,
          expectedHostPublicKeyPem: hostKp.publicKeyPem,
          callerPrivateKeyPem: callerKp.privateKeyPem,
        }),
      (err) => err instanceof E2eeProtocolError && err.code === 'PIN_MISMATCH',
    );

    // 3. Tampered transcriptSigB64u in ServerHello
    const tamperedSig = {
      ...hostHs.serverHello,
      transcriptSigB64u: Buffer.from(randomBytes(64)).toString('base64url'),
    };
    assert.throws(
      () =>
        processServerHelloAndCreateClientFinish({
          connId,
          clientHelloState: chState,
          serverHello: tamperedSig,
          expectedHostId: hostKp.hostId,
          expectedHostPublicKeyPem: hostKp.publicKeyPem,
          callerPrivateKeyPem: callerKp.privateKeyPem,
        }),
      (err) => err instanceof E2eeProtocolError && err.code === 'INVALID_SERVER_SIGNATURE',
    );

    // 4. Tampered connId between relay and client (transcript mismatch)
    const wrongConnId = new Uint8Array(randomBytes(16));
    assert.throws(
      () =>
        processServerHelloAndCreateClientFinish({
          connId: wrongConnId,
          clientHelloState: chState,
          serverHello: hostHs.serverHello,
          expectedHostId: hostKp.hostId,
          expectedHostPublicKeyPem: hostKp.publicKeyPem,
          callerPrivateKeyPem: callerKp.privateKeyPem,
        }),
      (err) => err instanceof E2eeProtocolError && err.code === 'INVALID_SERVER_SIGNATURE',
    );

    // 5. Role-reflection attack: presenting ServerHello signature as ClientFinish signature
    assert.equal(
      verifyClientFinish({
        transcriptHash: hostHs.transcriptHash,
        callerPublicKeyPem: hostKp.publicKeyPem,
        clientFinish: {
          v: 1,
          type: 'client_finish',
          transcriptSigB64u: hostHs.serverHello.transcriptSigB64u,
        },
      }),
      false,
    );

    // 6. Tampered ClientFinish signature
    const validCaller = processServerHelloAndCreateClientFinish({
      connId,
      clientHelloState: chState,
      serverHello: hostHs.serverHello,
      expectedHostId: hostKp.hostId,
      expectedHostPublicKeyPem: hostKp.publicKeyPem,
      callerPrivateKeyPem: callerKp.privateKeyPem,
    });
    assert.equal(
      verifyClientFinish({
        transcriptHash: hostHs.transcriptHash,
        callerPublicKeyPem: callerKp.publicKeyPem,
        clientFinish: {
          ...validCaller.clientFinish,
          transcriptSigB64u: Buffer.from(randomBytes(64)).toString('base64url'),
        },
      }),
      false,
    );
  });

  it('rejects flipped ciphertext/tag/AAD/counter bytes, replayed frames, out-of-order frames, reflection, and re-key bounds', () => {
    const { hostHs, callerHs } = runHandshake(hostKp, callerKp);
    const frame0 = callerHs.cipherState.encryptFrame(Buffer.from('msg-0', 'utf8'));
    const frame1 = callerHs.cipherState.encryptFrame(Buffer.from('msg-1', 'utf8'));
    const frame2 = callerHs.cipherState.encryptFrame(Buffer.from('msg-2', 'utf8'));

    // 1. Out-of-order frame (ctr=1 before ctr=0) rejected without advancing counter
    assert.throws(
      () => hostHs.cipherState.decryptFrame(frame1),
      (err) => err instanceof E2eeProtocolError && err.code === 'OUT_OF_ORDER',
    );

    // 2. Flipped ciphertext byte rejected (AUTH_TAG_FAILED) without advancing counter
    const tamperedCt = new Uint8Array(frame0);
    tamperedCt[RELAY_HEADER_BYTES + 8] ^= 0x01;
    assert.throws(
      () => hostHs.cipherState.decryptFrame(tamperedCt),
      (err) => err instanceof E2eeProtocolError && err.code === 'AUTH_TAG_FAILED',
    );

    // 3. Flipped auth tag byte rejected
    const tamperedTag = new Uint8Array(frame0);
    tamperedTag[tamperedTag.byteLength - 1] ^= 0x80;
    assert.throws(
      () => hostHs.cipherState.decryptFrame(tamperedTag),
      (err) => err instanceof E2eeProtocolError && err.code === 'AUTH_TAG_FAILED',
    );

    // 4. Flipped connId byte in outer header rejected (CONN_ID_MISMATCH)
    const tamperedConn = new Uint8Array(frame0);
    tamperedConn[2] ^= 0xff;
    assert.throws(
      () => hostHs.cipherState.decryptFrame(tamperedConn),
      (err) => err instanceof E2eeProtocolError && err.code === 'CONN_ID_MISMATCH',
    );

    // 5. Cross-direction reflection (sending caller's c2s frame0 back to caller as s2c)
    assert.throws(
      () => callerHs.cipherState.decryptFrame(frame0),
      (err) => err instanceof E2eeProtocolError && err.code === 'AUTH_TAG_FAILED',
    );

    // 6. Genuine frame0 decrypts cleanly (proving rejected tamper attempts didn't corrupt counter)
    assert.equal(hostHs.cipherState.decryptFrame(frame0).toString('utf8'), 'msg-0');

    // 7. Replayed frame0 (ctr=0 < expected=1) rejected
    assert.throws(
      () => hostHs.cipherState.decryptFrame(frame0),
      (err) => err instanceof E2eeProtocolError && err.code === 'REPLAY_DETECTED',
    );

    // 8. Genuine frame1 & frame2 decrypt cleanly in order
    assert.equal(hostHs.cipherState.decryptFrame(frame1).toString('utf8'), 'msg-1');
    assert.equal(hostHs.cipherState.decryptFrame(frame2).toString('utf8'), 'msg-2');

    // 9. Re-key enforcement on counter ceiling and 24h age ceiling
    const shortLived = new E2eeCipherState({
      role: 'caller',
      connId: new Uint8Array(randomBytes(16)),
      keys: deriveE2eeSessionKeys(
        randomBytes(32),
        computeHandshakeTranscriptHash({
          connId: new Uint8Array(randomBytes(16)),
          hostId: hostKp.hostId,
          callerHostId: callerKp.hostId,
          ephCallerRaw: randomBytes(32),
          ephHostRaw: randomBytes(32),
          nonceC: randomBytes(32),
          nonceH: randomBytes(32),
        }),
      ),
      createdAtMs: 1_000,
      maxCounter: 1n,
      maxSessionAgeMs: 5_000,
    });
    shortLived.encrypt(Buffer.from('a'), 1_000);
    shortLived.encrypt(Buffer.from('b'), 1_000);
    assert.throws(
      () => shortLived.encrypt(Buffer.from('c'), 1_000),
      (err) => err instanceof E2eeProtocolError && err.code === 'REKEY_REQUIRED',
    );
    assert.throws(
      () => shortLived.encrypt(Buffer.from('d'), 6_000),
      (err) => err instanceof E2eeProtocolError && err.code === 'REKEY_REQUIRED',
    );
  });

  it('round-trips encodeHandshakeFrame/decodeHandshakeFrame cleanly', () => {
    const connId = new Uint8Array(randomBytes(16));
    const ch = createClientHello({
      callerHostId: callerKp.hostId,
      callerPublicKeyPem: callerKp.publicKeyPem,
    }).clientHello;
    const wire = encodeHandshakeFrame(connId, ch);
    const parsed = decodeHandshakeFrame(decodeRelayFrame(wire));
    assert.equal(parsed.type, 'client_hello');
    assert.equal(parsed.callerHostId, callerKp.hostId);
  });
});

describe('BrokerClient PoP Signing, Auto-DeviceSignature & Quota Error Parsing', () => {
  const brokerKp = generateEd25519KeyPair();
  const deviceKp = generateEd25519KeyPair();
  const brokerUrl = 'https://ag-remote-broker.example.workers.dev';
  const brokerKeyId = `agbk-${brokerKp.hostId}`;

  it('signs ag-pop-v1 with targetHostId=origin, auto-attaches deviceSignature on pollBrokerAuth, and passes X-AG-Attestation on fetchRevocations', async () => {
    const capturedRequests = [];
    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 86_400_000).toISOString();
    const unsignedAtt = {
      schemaVersion: 1,
      provider: 'google-oidc-broker',
      attestationId: 'att-unit-1',
      brokerUrl,
      brokerKeyId,
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      deviceHostId: deviceKp.hostId,
      devicePublicKeyPem: deviceKp.publicKeyPem,
      principal: {
        iss: GOOGLE_OIDC_ISSUER,
        sub: 'sub-unit-1',
        email: 'operator@radux.example',
        emailVerified: true,
      },
      issuedAt: nowIso,
      expiresAt: expIso,
      revocationEpoch: 0,
    };
    const brokerSig = signBrokerAttestationPayload(unsignedAtt, brokerKp.privateKeyPem);

    let pollCount = 0;
    const mockFetch = async (url, init = {}) => {
      const parsedUrl = new URL(String(url));
      const headers = Object.fromEntries(
        Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)]),
      );
      const bodyStr = typeof init.body === 'string' ? init.body : '';
      capturedRequests.push({ method: init.method, url: parsedUrl, headers, bodyStr });

      if (parsedUrl.pathname === '/.well-known/ag-broker-jwks.json') {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            brokerUrl,
            keys: [
              {
                kty: 'OKP',
                crv: 'Ed25519',
                alg: 'EdDSA',
                use: 'sig',
                kid: brokerKeyId,
                x: 'test-x',
                publicKeyPem: brokerKp.publicKeyPem,
                status: 'active',
                createdAt: nowIso,
              },
            ],
          }),
          { status: 200 },
        );
      }

      // Verify PoP signature on every authenticated broker endpoint
      const pop = verifyHttpPopHeaders({
        method: init.method,
        pathAndQuery: `${parsedUrl.pathname}${parsedUrl.search}`,
        targetHostId: brokerUrl,
        headers,
        peerPublicKeyPem: deviceKp.publicKeyPem,
        body: bodyStr || undefined,
      });
      assert.equal(pop.valid, true, `PoP failed for ${parsedUrl.pathname}: ${pop.reason}`);

      if (parsedUrl.pathname === '/v1/auth/start') {
        return new Response(
          JSON.stringify({
            sessionId: 'sess-auth-1',
            flowKind: 'cli_device',
            authUrl: `${brokerUrl}/v1/auth/device`,
            userCode: 'ABCD-EFGH',
            expiresAt: expIso,
            pollIntervalSec: 3,
          }),
          { status: 200 },
        );
      }

      if (parsedUrl.pathname === '/v1/auth/poll') {
        pollCount += 1;
        if (pollCount === 1) {
          return new Response(JSON.stringify({ status: 'pending', expiresAt: expIso }), {
            status: 202,
          });
        }
        return new Response(
          JSON.stringify({
            status: 'completed',
            attestation: { ...unsignedAtt, deviceSignature: '', brokerSignature: brokerSig },
            jwks: {
              schemaVersion: 1,
              brokerUrl,
              keys: [
                {
                  kty: 'OKP',
                  crv: 'Ed25519',
                  alg: 'EdDSA',
                  use: 'sig',
                  kid: brokerKeyId,
                  x: 'test-x',
                  publicKeyPem: brokerKp.publicKeyPem,
                  status: 'active',
                  createdAt: nowIso,
                },
              ],
            },
          }),
          { status: 200 },
        );
      }

      if (parsedUrl.pathname === '/v1/revocations') {
        assert.ok(headers['x-ag-attestation'], 'Expected X-AG-Attestation header on fetchRevocations');
        return new Response(
          JSON.stringify({ revocations: [], serverTime: nowIso }),
          { status: 200 },
        );
      }

      return new Response(JSON.stringify({ error: 'not_found' }), { status: 404 });
    };

    const jwks = await fetchBrokerJwks(brokerUrl, { fetchImpl: mockFetch });
    assert.equal(jwks.keys[0].kid, brokerKeyId);

    const started = await startBrokerAuth({
      brokerUrl,
      flowKind: 'cli_device',
      identity: deviceKp,
      fetchImpl: mockFetch,
    });
    assert.equal(started.userCode, 'ABCD-EFGH');

    const pending = await pollBrokerAuth({
      brokerUrl,
      sessionId: started.sessionId,
      identity: deviceKp,
      fetchImpl: mockFetch,
    });
    assert.equal(pending.status, 'pending');

    const completed = await pollBrokerAuth({
      brokerUrl,
      sessionId: started.sessionId,
      identity: deviceKp,
      fetchImpl: mockFetch,
    });
    assert.equal(completed.status, 'completed');
    assert.ok(completed.attestation.deviceSignature.length > 20);
    const verified = verifyGoogleOidcBrokerAttestation(
      completed.attestation,
      completed.trustedBrokers,
    );
    assert.equal(verified.valid, true, verified.reason);

    const revs = await fetchRevocations({
      brokerUrl,
      identity: deviceKp,
      attestation: completed.attestation,
      since: nowIso,
      fetchImpl: mockFetch,
    });
    assert.deepEqual(revs.revocations, []);
    assert.ok(capturedRequests.some((r) => r.url.searchParams.get('since') === nowIso));
  });

  it('throws fastSkip BrokerQuotaExhaustedError parsing X-AG-Quota-Reset and Retry-After on HTTP 429/503', async () => {
    const att = attachDeviceSignatureToAttestation(
      createGoogleOidcBrokerAttestation({
        attestationId: 'att-q-1',
        brokerUrl,
        brokerKeyId,
        brokerPublicKeyPem: brokerKp.publicKeyPem,
        brokerPrivateKeyPem: brokerKp.privateKeyPem,
        devicePublicKeyPem: deviceKp.publicKeyPem,
        devicePrivateKeyPem: deviceKp.privateKeyPem,
        principal: { iss: GOOGLE_OIDC_ISSUER, sub: 'sub-q', email: 'q@radux.example', emailVerified: true },
        issuedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      }),
      deviceKp.privateKeyPem,
    );

    const resetIso = new Date(Date.now() + 3600_000).toISOString();
    const quotaFetch = async () =>
      new Response(
        JSON.stringify({
          error: 'relay_quota_exhausted',
          code: 'broker_quota_exceeded',
          message: 'Daily free limit reached',
          quotaResetAt: resetIso,
          retryAfterSec: 3600,
        }),
        {
          status: 429,
          headers: {
            'content-type': 'application/json',
            'x-ag-quota-reset': resetIso,
            'retry-after': '3600',
          },
        },
      );

    await assert.rejects(
      () =>
        requestRelayTicket({
          brokerUrl,
          identity: deviceKp,
          attestation: att,
          targetHostId: brokerKp.hostId,
          role: 'caller',
          fetchImpl: quotaFetch,
        }),
      (err) => {
        assert.ok(err instanceof BrokerQuotaExhaustedError);
        assert.equal(isBrokerQuotaExhaustedError(err), true);
        assert.equal(err.fastSkip, true);
        assert.equal(err.code, 'RELAY_QUOTA_EXHAUSTED');
        assert.equal(err.statusCode, 429);
        assert.equal(err.resetAt, resetIso);
        assert.equal(err.retryAfterSec, 3600);
        return true;
      },
    );

    // Non-quota HTTP 403 yields BrokerHttpError (not fastSkip)
    const forbiddenFetch = async () =>
      new Response(JSON.stringify({ error: 'device_revoked', message: 'Revoked' }), { status: 403 });

    await assert.rejects(
      () =>
        requestRelayTicket({
          brokerUrl,
          identity: deviceKp,
          attestation: att,
          targetHostId: brokerKp.hostId,
          role: 'caller',
          fetchImpl: forbiddenFetch,
        }),
      (err) => {
        assert.ok(err instanceof BrokerHttpError);
        assert.equal(err.statusCode, 403);
        assert.equal(err.errorCode, 'device_revoked');
        return true;
      },
    );
  });

  it('verifies split-origin signed tickets, enforces SSRF/tamper protection, and handles KMS key rotation via JWKS', async () => {
    const splitBrokerUrl = 'https://ag-remote-broker-abc.us-central1.run.app';
    const splitRelayOrigin = 'https://relay-34-120-1-2.sslip.io';
    const splitWsUrl = `wss://relay-34-120-1-2.sslip.io/v1/relay/ws?hostId=${deviceKp.hostId}&role=caller&ticket=placeholder`;
    const nowSec = Math.floor(Date.now() / 1000);

    const signTicket = (prefix, claims, privKeyPem) => {
      const payloadBytes = Buffer.from(canonicalJson(claims), 'utf8');
      const sig = cryptoSign(null, payloadBytes, createPrivateKey(privKeyPem)).toString('base64url');
      return `${prefix}${payloadBytes.toString('base64url')}.${sig}`;
    };

    const trustedBrokers = [
      { brokerUrl: splitBrokerUrl, keyId: brokerKeyId, publicKeyPem: brokerKp.publicKeyPem },
    ];

    const validRelayTicket = signTicket(
      RELAY_TICKET_PREFIX,
      {
        v: 1,
        jti: 'jti-split-1',
        kid: brokerKeyId,
        role: 'caller',
        targetHostId: deviceKp.hostId,
        peerHostId: brokerKp.hostId,
        relayOrigin: splitRelayOrigin,
        iat: nowSec,
        exp: nowSec + 60,
      },
      brokerKp.privateKeyPem,
    );

    const okWs = await resolveVerifiedSplitOriginWsUrl({
      brokerUrl: splitBrokerUrl,
      kind: 'relay',
      ticketResponse: {
        ticket: validRelayTicket,
        relayOrigin: splitRelayOrigin,
        wsUrl: splitWsUrl,
      },
      trustedBrokers,
      expectedTargetHostId: deviceKp.hostId,
      expectedRole: 'caller',
      expectedPeerHostId: brokerKp.hostId,
    });
    assert.equal(okWs.relayOrigin, splitRelayOrigin);
    assert.equal(okWs.wsUrl.origin, 'wss://relay-34-120-1-2.sslip.io');

    // Tampered wsUrl pointing to an attacker origin must fail closed
    await assert.rejects(
      () =>
        resolveVerifiedSplitOriginWsUrl({
          brokerUrl: splitBrokerUrl,
          kind: 'relay',
          ticketResponse: {
            ticket: validRelayTicket,
            relayOrigin: splitRelayOrigin,
            wsUrl: `wss://evil.attacker.example/v1/relay/ws?hostId=${deviceKp.hostId}`,
          },
          trustedBrokers,
          expectedTargetHostId: deviceKp.hostId,
          expectedRole: 'caller',
        }),
      /does not match broker-signed relayOrigin/i,
    );

    // SSRF targets must be rejected even if signed
    for (const badTarget of [
      'https://169.254.169.254',
      'https://metadata.google.internal',
      'https://0.0.0.0:8443',
      'https://255.255.255.255',
      'http://relay-34-120-1-2.sslip.io',
      'ws://relay-34-120-1-2.sslip.io',
    ]) {
      assert.throws(
        () => normalizeRelayOrigin(badTarget, { allowLoopbackPlaintext: false }),
        /SSRF|Plaintext/i,
      );
      const ssrfTicket = signTicket(
        RELAY_TICKET_PREFIX,
        {
          v: 1,
          jti: 'jti-ssrf',
          kid: brokerKeyId,
          role: 'caller',
          targetHostId: deviceKp.hostId,
          peerHostId: brokerKp.hostId,
          relayOrigin: badTarget,
          iat: nowSec,
          exp: nowSec + 60,
        },
        brokerKp.privateKeyPem,
      );
      const check = verifyBrokerSignedRelayTicket({
        ticket: ssrfTicket,
        brokerUrl: splitBrokerUrl,
        trustedBrokers,
        allowLoopbackPlaintext: false,
      });
      assert.equal(check.valid, false, `Expected SSRF relayOrigin "${badTarget}" to be rejected`);
    }

    // Zero-downtime KMS key rotation: ticket signed by rotated key triggers JWKS refresh
    const rotatedKp = generateEd25519KeyPair();
    const rotatedKid = `agbk-${rotatedKp.hostId}`;
    const rotatedSwarmTicket = signTicket(
      SWARM_TICKET_PREFIX,
      {
        v: 1,
        jti: 'jti-swarm-rot-1',
        kid: rotatedKid,
        swarmId: 'swarm-rot-1',
        boardScope: 'a'.repeat(64),
        ownerIss: GOOGLE_OIDC_ISSUER,
        ownerSub: 'sub-rot',
        peerHostId: deviceKp.hostId,
        relayOrigin: splitRelayOrigin,
        iat: nowSec,
        exp: nowSec + 60,
      },
      rotatedKp.privateKeyPem,
    );
    let jwksFetched = 0;
    const rotatedRes = await resolveVerifiedSplitOriginHttpUrl({
      brokerUrl: splitBrokerUrl,
      ticketResponse: {
        ticket: rotatedSwarmTicket,
        relayOrigin: splitRelayOrigin,
        swarmId: 'swarm-rot-1',
        boardScope: 'a'.repeat(64),
        wsUrl: `wss://relay-34-120-1-2.sslip.io/v1/swarm/swarm-rot-1/ws?ticket=${encodeURIComponent(rotatedSwarmTicket)}`,
        postsUrl: `${splitRelayOrigin}/v1/swarm/swarm-rot-1/posts`,
        peerHostId: deviceKp.hostId,
        expiresAt: new Date((nowSec + 60) * 1000).toISOString(),
      },
      trustedBrokers,
      expectedSwarmId: 'swarm-rot-1',
      expectedPeerHostId: deviceKp.hostId,
      fetchImpl: async (url) => {
        jwksFetched += 1;
        assert.equal(String(url), `${splitBrokerUrl}/.well-known/ag-broker-jwks.json`);
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            brokerUrl: splitBrokerUrl,
            relayOrigin: splitRelayOrigin,
            keys: [
              {
                kty: 'OKP',
                crv: 'Ed25519',
                alg: 'EdDSA',
                use: 'sig',
                kid: rotatedKid,
                x: 'rot-x',
                publicKeyPem: rotatedKp.publicKeyPem,
                status: 'active',
                createdAt: new Date().toISOString(),
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });
    assert.equal(jwksFetched, 1);
    assert.equal(rotatedRes.relayOrigin, splitRelayOrigin);
    assert.equal(rotatedRes.postsUrl.origin, splitRelayOrigin);
    assert.equal(rotatedRes.refreshedTrustedBrokers?.length, 1);
  });
});
