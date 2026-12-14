import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createSign, generateKeyPairSync } from 'node:crypto';
import { join, resolve } from 'node:path';

import {
  attachDeviceSignatureToAttestation,
  buildPopCanonicalString,
  createGoogleOidcBrokerAttestation,
  DEFAULT_POP_CLOCK_SKEW_MS,
  deriveSasVerificationCode,
  EMPTY_BODY_SHA256_HEX,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  HostEnrollmentPolicySchema,
  matchIdentityAgainstEnrollment,
  normalizeSasDigits,
  POP_HEADER_NONCE,
  POP_HEADER_PEER_ID,
  POP_HEADER_SIGNATURE,
  POP_HEADER_TIMESTAMP,
  PopNonceReplayCache,
  resolveCanonicalConfigDir,
  signBrokerAttestationPayload,
  signHttpPopHeaders,
  verifyGoogleIdToken,
  verifyGoogleOidcBrokerAttestation,
  verifyHttpPopHeaders,
} from '../../packages/protocol/dist/index.js';

function createSyntheticRsaJwkPair(kid = 'google-test-key-1') {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = {
    ...publicKey.export({ format: 'jwk' }),
    kid,
    use: 'sig',
    alg: 'RS256',
  };
  return { kid, jwk, privateKey };
}

function mintSyntheticJwt(header, payload, privateKey) {
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = `${h}.${p}`;
  const signer = createSign('RSA-SHA256');
  signer.update(signingInput, 'ascii');
  signer.end();
  const sig = signer.sign(privateKey).toString('base64url');
  return `${signingInput}.${sig}`;
}

describe('Pure node:crypto RS256 Google ID token verification', () => {
  const rsaA = createSyntheticRsaJwkPair('kid-a');
  const rsaB = createSyntheticRsaJwkPair('kid-b');
  const clientId = '1234567890-testclient.apps.googleusercontent.com';
  const nowMs = Date.UTC(2026, 5, 1, 12, 0, 0);
  const nowSec = Math.floor(nowMs / 1000);

  it('verifies valid RS256 tokens (both accounts.google.com issuer forms) and extracts IdentityPrincipal', () => {
    const token = mintSyntheticJwt(
      { alg: 'RS256', typ: 'JWT', kid: rsaA.kid },
      {
        iss: 'https://accounts.google.com',
        sub: '110011223344556677889',
        aud: clientId,
        email: 'operator@radux.example',
        email_verified: true,
        hd: 'radux.example',
        iat: nowSec - 30,
        exp: nowSec + 3600,
      },
      rsaA.privateKey,
    );

    const principal = verifyGoogleIdToken({
      idToken: token,
      expectedAudience: clientId,
      jwks: [rsaB.jwk, rsaA.jwk],
      nowMs,
    });
    assert.deepEqual(principal, {
      iss: GOOGLE_OIDC_ISSUER,
      sub: '110011223344556677889',
      email: 'operator@radux.example',
      emailVerified: true,
      hd: 'radux.example',
    });

    // Legacy issuer form `accounts.google.com` normalizes to https://accounts.google.com
    const legacyIssToken = mintSyntheticJwt(
      { alg: 'RS256', typ: 'JWT', kid: rsaA.kid },
      {
        iss: 'accounts.google.com',
        sub: '9988776655',
        aud: clientId,
        email: 'personal@gmail.example',
        email_verified: true,
        iat: nowSec - 10,
        exp: nowSec + 600,
      },
      rsaA.privateKey,
    );
    const p2 = verifyGoogleIdToken({
      idToken: legacyIssToken,
      expectedAudience: [clientId],
      jwks: [rsaA.jwk],
      nowMs,
    });
    assert.equal(p2.iss, GOOGLE_OIDC_ISSUER);
    assert.equal(p2.sub, '9988776655');
    assert.equal(p2.hd, undefined);
  });

  it('rejects wrong aud, wrong iss, expired exp, future iat, tampered payload, unknown kid, non-RS256 alg, and email_verified=false', () => {
    const basePayload = {
      iss: 'https://accounts.google.com',
      sub: 'sub-1',
      aud: clientId,
      email: 'user@radux.example',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 600,
    };

    // Wrong aud
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: mintSyntheticJwt({ alg: 'RS256', kid: rsaA.kid }, { ...basePayload, aud: 'wrong-client' }, rsaA.privateKey),
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /audience/i,
    );

    // Wrong iss
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: mintSyntheticJwt({ alg: 'RS256', kid: rsaA.kid }, { ...basePayload, iss: 'https://evil.example' }, rsaA.privateKey),
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /issuer/i,
    );

    // Expired exp (beyond default 60s skew)
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: mintSyntheticJwt({ alg: 'RS256', kid: rsaA.kid }, { ...basePayload, exp: nowSec - 120 }, rsaA.privateKey),
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /expired/i,
    );

    // Future iat (beyond default 60s skew)
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: mintSyntheticJwt({ alg: 'RS256', kid: rsaA.kid }, { ...basePayload, iat: nowSec + 180 }, rsaA.privateKey),
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /future/i,
    );

    // Tampered payload
    const validToken = mintSyntheticJwt({ alg: 'RS256', kid: rsaA.kid }, basePayload, rsaA.privateKey);
    const parts = validToken.split('.');
    const tamperedPayload = Buffer.from(
      JSON.stringify({ ...basePayload, sub: 'attacker-sub' }),
      'utf8',
    ).toString('base64url');
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: `${parts[0]}.${tamperedPayload}.${parts[2]}`,
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /signature/i,
    );

    // Unknown kid
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: mintSyntheticJwt({ alg: 'RS256', kid: 'unknown-kid' }, basePayload, rsaA.privateKey),
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /kid/i,
    );

    // Unsupported alg
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: mintSyntheticJwt({ alg: 'none', kid: rsaA.kid }, basePayload, rsaA.privateKey),
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /RS256/i,
    );

    // email_verified: false rejected
    assert.throws(
      () =>
        verifyGoogleIdToken({
          idToken: mintSyntheticJwt(
            { alg: 'RS256', kid: rsaA.kid },
            { ...basePayload, email_verified: false },
            rsaA.privateKey,
          ),
          expectedAudience: clientId,
          jwks: [rsaA.jwk],
          nowMs,
        }),
      /email_verified/i,
    );
  });
});

describe('GoogleOidcBrokerAttestation signing & verification', () => {
  const brokerKp = generateEd25519KeyPair();
  const rogueBrokerKp = generateEd25519KeyPair();
  const deviceKp = generateEd25519KeyPair();
  const otherDeviceKp = generateEd25519KeyPair();
  const brokerUrl = 'https://ag-remote-broker.example.workers.dev';
  const trustedBrokers = [
    { brokerUrl, keyId: 'bk-2026-01', publicKeyPem: brokerKp.publicKeyPem },
  ];
  const nowMs = Date.UTC(2026, 5, 1, 12, 0, 0);
  const principal = {
    iss: GOOGLE_OIDC_ISSUER,
    sub: '100200300400',
    email: 'owner@radux.example',
    emailVerified: true,
    hd: 'radux.example',
  };

  it('verifies valid broker + device dual-signed attestation (including broker-first -> device-countersign flow)', () => {
    // Broker signs without deviceSignature; client countersigns after /v1/auth/poll
    const unsigned = {
      schemaVersion: 1,
      provider: 'google-oidc-broker',
      attestationId: 'att-001',
      brokerUrl,
      brokerKeyId: 'bk-2026-01',
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      deviceHostId: deviceKp.hostId,
      devicePublicKeyPem: deviceKp.publicKeyPem,
      principal,
      issuedAt: new Date(nowMs - 10_000).toISOString(),
      expiresAt: new Date(nowMs + 30 * 86_400_000).toISOString(),
      revocationEpoch: 1,
    };
    const brokerSignature = signBrokerAttestationPayload(unsigned, brokerKp.privateKeyPem);
    const completed = attachDeviceSignatureToAttestation(
      { ...unsigned, brokerSignature },
      deviceKp.privateKeyPem,
    );

    assert.equal(
      verifyGoogleOidcBrokerAttestation(completed, trustedBrokers, nowMs).valid,
      true,
    );

    // Trailing slash normalization on brokerUrl works seamlessly
    assert.equal(
      verifyGoogleOidcBrokerAttestation(
        completed,
        [{ brokerUrl: `${brokerUrl}/`, keyId: 'bk-2026-01', publicKeyPem: brokerKp.publicKeyPem }],
        nowMs,
      ).valid,
      true,
    );
  });

  it('rejects untrusted broker key, mismatched deviceHostId, forged deviceSignature, and expired attestation', () => {
    const valid = createGoogleOidcBrokerAttestation({
      attestationId: 'att-002',
      brokerUrl,
      brokerKeyId: 'bk-2026-01',
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      brokerPrivateKeyPem: brokerKp.privateKeyPem,
      devicePublicKeyPem: deviceKp.publicKeyPem,
      devicePrivateKeyPem: deviceKp.privateKeyPem,
      principal,
      issuedAt: new Date(nowMs - 5_000).toISOString(),
      expiresAt: new Date(nowMs + 3600_000).toISOString(),
    });

    // Untrusted broker key
    const untrusted = createGoogleOidcBrokerAttestation({
      attestationId: 'att-rogue',
      brokerUrl,
      brokerKeyId: 'bk-2026-01',
      brokerPublicKeyPem: rogueBrokerKp.publicKeyPem,
      brokerPrivateKeyPem: rogueBrokerKp.privateKeyPem,
      devicePublicKeyPem: deviceKp.publicKeyPem,
      devicePrivateKeyPem: deviceKp.privateKeyPem,
      principal,
      issuedAt: new Date(nowMs - 5_000).toISOString(),
      expiresAt: new Date(nowMs + 3600_000).toISOString(),
    });
    assert.equal(verifyGoogleOidcBrokerAttestation(untrusted, trustedBrokers, nowMs).valid, false);

    // Mismatched deviceHostId
    assert.equal(
      verifyGoogleOidcBrokerAttestation(
        { ...valid, deviceHostId: otherDeviceKp.hostId },
        trustedBrokers,
        nowMs,
      ).valid,
      false,
    );

    // Forged deviceSignature (signed by wrong device key)
    const forgedDeviceSig = attachDeviceSignatureToAttestation(valid, otherDeviceKp.privateKeyPem);
    assert.equal(
      verifyGoogleOidcBrokerAttestation(forgedDeviceSig, trustedBrokers, nowMs).valid,
      false,
    );

    // Expired attestation
    assert.equal(
      verifyGoogleOidcBrokerAttestation(valid, trustedBrokers, nowMs + 7200_000).valid,
      false,
    );
  });
});

describe('matchIdentityAgainstEnrollment() & structural auto-enroll ceiling', () => {
  const enrollmentPolicy = {
    enabled: true,
    ownerIdentity: {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'owner-sub-123',
      email: 'owner@radux.example',
      emailVerified: true,
      hd: 'radux.example',
    },
    allowedIdentities: [
      {
        kind: 'email',
        iss: GOOGLE_OIDC_ISSUER,
        email: 'personal.alias@gmail.example',
        requireVerified: true,
        maxAutoEnrollMode: 'sandbox_auto',
      },
      {
        kind: 'hd',
        iss: GOOGLE_OIDC_ISSUER,
        hd: 'partner.example',
        maxAutoEnrollMode: 'bridged',
      },
      {
        kind: 'sub',
        iss: GOOGLE_OIDC_ISSUER,
        sub: 'secondary-sub-999',
        label: 'secondary-device-owner',
      },
    ],
    autoEnrollMaxMode: 'sandbox_auto',
    turboRequiresStepUp: true,
    trustedBrokers: [],
  };

  it('rejects all identities when enabled=false and rejects turbo in Zod schema', () => {
    const disabledRes = matchIdentityAgainstEnrollment(
      enrollmentPolicy.ownerIdentity,
      { ...enrollmentPolicy, enabled: false },
    );
    assert.equal(disabledRes.matched, false);

    // Structural schema enforcement: autoEnrollMaxMode cannot be 'turbo'
    assert.equal(
      HostEnrollmentPolicySchema.safeParse({
        ...enrollmentPolicy,
        autoEnrollMaxMode: 'turbo',
      }).success,
      false,
    );
    assert.equal(
      HostEnrollmentPolicySchema.safeParse({
        ...enrollmentPolicy,
        turboRequiresStepUp: false,
      }).success,
      false,
    );
  });

  it('matches ownerIdentity, cross-linked case-insensitive verified email, Workspace hd, sub, and rejects unverified/unknown', () => {
    const ownerRes = matchIdentityAgainstEnrollment(
      { iss: 'accounts.google.com', sub: 'owner-sub-123', email: 'owner@radux.example', emailVerified: true },
      enrollmentPolicy,
    );
    assert.equal(ownerRes.matched, true);
    assert.equal(ownerRes.effectiveAutoEnrollCap, 'sandbox_auto');
    assert.equal(ownerRes.matchedBy, 'ownerIdentity');

    // Cross-linked Gmail case-insensitive match
    const gmailRes = matchIdentityAgainstEnrollment(
      {
        iss: GOOGLE_OIDC_ISSUER,
        sub: 'gmail-sub-456',
        email: 'Personal.Alias@GMAIL.EXAMPLE',
        emailVerified: true,
      },
      enrollmentPolicy,
    );
    assert.equal(gmailRes.matched, true);
    assert.equal(gmailRes.effectiveAutoEnrollCap, 'sandbox_auto');

    // Unverified email rejected
    const unverifiedRes = matchIdentityAgainstEnrollment(
      {
        iss: GOOGLE_OIDC_ISSUER,
        sub: 'gmail-sub-456',
        email: 'personal.alias@gmail.example',
        emailVerified: false,
      },
      enrollmentPolicy,
    );
    assert.equal(unverifiedRes.matched, false);

    // Workspace hd rule narrows cap to 'bridged'
    const hdRes = matchIdentityAgainstEnrollment(
      {
        iss: GOOGLE_OIDC_ISSUER,
        sub: 'partner-sub-777',
        email: 'dev@partner.example',
        emailVerified: true,
        hd: 'PARTNER.EXAMPLE',
      },
      enrollmentPolicy,
    );
    assert.equal(hdRes.matched, true);
    assert.equal(hdRes.effectiveAutoEnrollCap, 'bridged');

    // Sub rule match
    const subRes = matchIdentityAgainstEnrollment(
      { iss: GOOGLE_OIDC_ISSUER, sub: 'secondary-sub-999' },
      enrollmentPolicy,
    );
    assert.equal(subRes.matched, true);
    assert.equal(subRes.effectiveAutoEnrollCap, 'sandbox_auto');

    // Non-matching identity rejected
    const strangerRes = matchIdentityAgainstEnrollment(
      {
        iss: GOOGLE_OIDC_ISSUER,
        sub: 'stranger-sub',
        email: 'stranger@other.example',
        emailVerified: true,
      },
      enrollmentPolicy,
    );
    assert.equal(strangerRes.matched, false);
  });
});

describe('Ed25519 HTTP Request PoP & PopNonceReplayCache', () => {
  const peerKp = generateEd25519KeyPair();
  const hostA = generateEd25519KeyPair();
  const hostB = generateEd25519KeyPair();
  const nowMs = Date.UTC(2026, 5, 1, 12, 0, 0);

  it('signs and verifies POST /rpc and GET /events PoP headers and enforces ag-pop-v1 canonical format', () => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: '1', method: 'host/card', params: {} });
    const cache = new PopNonceReplayCache(120_000);

    const postHeaders = signHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      peerHostId: peerKp.hostId,
      privateKeyPem: peerKp.privateKeyPem,
      body,
      nowMs,
      nonce: 'nonce-post-001',
    });
    assert.equal(postHeaders[POP_HEADER_PEER_ID], peerKp.hostId);
    assert.equal(postHeaders[POP_HEADER_TIMESTAMP], String(nowMs));
    assert.equal(postHeaders[POP_HEADER_NONCE], 'nonce-post-001');
    assert.ok(postHeaders[POP_HEADER_SIGNATURE].length > 32);

    const okPost = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      headers: postHeaders,
      peerPublicKeyPem: peerKp.publicKeyPem,
      body,
      nowMs: nowMs + 5_000,
      replayCache: cache,
    });
    assert.equal(okPost.valid, true);
    assert.equal(okPost.peerHostId, peerKp.hostId);

    // Replay of identical nonce MUST be rejected
    const replayPost = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      headers: postHeaders,
      peerPublicKeyPem: peerKp.publicKeyPem,
      body,
      nowMs: nowMs + 6_000,
      replayCache: cache,
    });
    assert.equal(replayPost.valid, false);
    assert.match(replayPost.reason ?? '', /replay/i);

    // GET /events with empty body hash
    const getHeaders = signHttpPopHeaders({
      method: 'GET',
      pathAndQuery: '/events?afterEventSeq=5',
      targetHostId: hostA.hostId,
      peerHostId: peerKp.hostId,
      privateKeyPem: peerKp.privateKeyPem,
      nowMs,
      nonce: 'nonce-get-001',
    });
    const okGet = verifyHttpPopHeaders({
      method: 'GET',
      pathAndQuery: '/events?afterEventSeq=5',
      targetHostId: hostA.hostId,
      headers: getHeaders,
      peerPublicKeyPem: peerKp.publicKeyPem,
      bodySha256Hex: EMPTY_BODY_SHA256_HEX,
      nowMs,
      replayCache: cache,
    });
    assert.equal(okGet.valid, true);

    // Verify exact ag-pop-v1 canonical tuple format
    const canonical = buildPopCanonicalString({
      method: 'GET',
      pathAndQuery: '/events',
      targetHostId: hostA.hostId,
      peerHostId: peerKp.hostId,
      timestampMs: nowMs,
      nonce: 'n1',
      bodySha256Hex: EMPTY_BODY_SHA256_HEX,
    });
    assert.equal(
      canonical,
      `ag-pop-v1\nGET\n/events\n${hostA.hostId}\n${peerKp.hostId}\n${nowMs}\nn1\n${EMPTY_BODY_SHA256_HEX}`,
    );
  });

  it('rejects clock skew (> 60s), body tampering, and target-host confusion', () => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: '2', method: 'session/list', params: {} });
    const headers = signHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      peerHostId: peerKp.hostId,
      privateKeyPem: peerKp.privateKeyPem,
      body,
      nowMs,
      nonce: 'nonce-sec-001',
    });

    // Clock skew > 60s in future or past
    const skewedPast = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      headers,
      peerPublicKeyPem: peerKp.publicKeyPem,
      body,
      nowMs: nowMs + DEFAULT_POP_CLOCK_SKEW_MS + 1000,
    });
    assert.equal(skewedPast.valid, false);
    assert.match(skewedPast.reason ?? '', /skew/i);

    // Body tampering
    const tampered = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      headers,
      peerPublicKeyPem: peerKp.publicKeyPem,
      body: body.replace('session/list', 'session/create'),
      nowMs,
    });
    assert.equal(tampered.valid, false);
    assert.match(tampered.reason ?? '', /signature/i);

    // Target-host confusion (replaying hostA request against hostB)
    const confusedTarget = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostB.hostId,
      headers,
      peerPublicKeyPem: peerKp.publicKeyPem,
      body,
      nowMs,
    });
    assert.equal(confusedTarget.valid, false);
    assert.match(confusedTarget.reason ?? '', /signature/i);
  });

  it('refuses PopNonceReplayCache saturation without evicting active nonces, ignores invalid signatures, and rejects mismatched peerHostId', () => {
    const cache = new PopNonceReplayCache(10_000, 2);
    const body = '{}';
    const baseMs = 1_700_000_000_000;

    // 1. Forged signature must NOT pollute the replay cache
    const validHeaders = signHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      peerHostId: peerKp.hostId,
      privateKeyPem: peerKp.privateKeyPem,
      body,
      nowMs: baseMs,
      nonce: 'nonce-good-0001',
    });
    const forgedRes = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      headers: { ...validHeaders, [POP_HEADER_SIGNATURE]: 'A'.repeat(86) },
      peerPublicKeyPem: peerKp.publicKeyPem,
      body,
      nowMs: baseMs,
      replayCache: cache,
    });
    assert.equal(forgedRes.valid, false);
    assert.equal(cache.size, 0);

    // 2. PeerHostId / public key mismatch is rejected before accept
    const otherPeer = generateEd25519KeyPair();
    const mismatchRes = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/rpc',
      targetHostId: hostA.hostId,
      headers: validHeaders,
      peerPublicKeyPem: otherPeer.publicKeyPem,
      body,
      nowMs: baseMs,
      replayCache: cache,
    });
    assert.equal(mismatchRes.valid, false);
    assert.match(mismatchRes.reason ?? '', /match peer public key/i);

    // 3. Valid requests fill capacity (2) then 3rd active nonce fails closed without evicting active entries
    assert.equal(cache.checkAndRemember(peerKp.hostId, 'nonce-active-01', baseMs), true);
    assert.equal(cache.checkAndRemember(peerKp.hostId, 'nonce-active-02', baseMs), true);
    assert.equal(cache.checkAndRemember(peerKp.hostId, 'nonce-active-03', baseMs), false);
    assert.equal(cache.has(peerKp.hostId, 'nonce-active-01', baseMs + 1000), true);
  });
});

describe('deriveSasVerificationCode() & resolveCanonicalConfigDir()', () => {
  it('derives deterministic, symmetric 6-digit + 3-word SAS codes with and without challengeNonce', () => {
    const peerA = generateEd25519KeyPair();
    const peerB = generateEd25519KeyPair();

    const staticAB = deriveSasVerificationCode(
      peerA.hostId,
      peerA.publicKeyPem,
      peerB.hostId,
      peerB.publicKeyPem,
    );
    const staticBA = deriveSasVerificationCode(
      peerB.hostId,
      peerB.publicKeyPem,
      peerA.hostId,
      peerA.publicKeyPem,
    );
    assert.deepEqual(staticAB, staticBA);
    assert.match(staticAB.digits, /^\d{6}$/);
    assert.match(staticAB.formattedDigits, /^\d{3}-\d{3}$/);
    assert.equal(staticAB.words.length, 3);
    assert.match(staticAB.formatted, /^\d{3}-\d{3} \/ [a-z]+-[a-z]+-[a-z]+$/);
    assert.equal(normalizeSasDigits(staticAB.formattedDigits), staticAB.digits);

    const onlineNonce1 = deriveSasVerificationCode(
      peerA.hostId,
      peerA.publicKeyPem,
      peerB.hostId,
      peerB.publicKeyPem,
      'nonce-11112222',
    );
    const onlineNonce1Swapped = deriveSasVerificationCode(
      peerB.hostId,
      peerB.publicKeyPem,
      peerA.hostId,
      peerA.publicKeyPem,
      'nonce-11112222',
    );
    const onlineNonce2 = deriveSasVerificationCode(
      peerA.hostId,
      peerA.publicKeyPem,
      peerB.hostId,
      peerB.publicKeyPem,
      'nonce-33334444',
    );

    assert.deepEqual(onlineNonce1, onlineNonce1Swapped);
    assert.notEqual(onlineNonce1.fingerprint, staticAB.fingerprint);
    assert.notEqual(onlineNonce1.fingerprint, onlineNonce2.fingerprint);
  });

  it('keeps canonical ~/.gemini/config/antigravity-remote unified and never diverts MCP server configDir on --plugin_data_dir or legacy --data_dir', () => {
    const fakeHome = resolve('/tmp/ag-home-test');
    const canonicalDefault = resolve(join(fakeHome, '.gemini', 'config', 'antigravity-remote'));
    const pluginTmp = resolve('/tmp/ag-plugin-data');
    const customCfg = resolve('/tmp/ag-custom-cfg');

    // MCP server passing --plugin_data_dir or legacy --data_dir MUST NOT divert configDir
    const r1 = resolveCanonicalConfigDir({
      argv: [`--plugin_data_dir=${pluginTmp}`],
      env: {},
      homeDir: fakeHome,
    });
    assert.equal(r1.configDir, canonicalDefault);
    assert.equal(r1.pluginDataDir, pluginTmp);

    const rLegacyMcp = resolveCanonicalConfigDir({
      argv: [`--data_dir=${pluginTmp}`],
      env: {},
      homeDir: fakeHome,
    });
    assert.equal(rLegacyMcp.configDir, canonicalDefault);
    assert.equal(rLegacyMcp.pluginDataDir, pluginTmp);

    // Explicit --config_dir and ANTIGRAVITY_REMOTE_CONFIG_DIR override cleanly
    const rCliOverride = resolveCanonicalConfigDir({
      argv: [`--config_dir=${customCfg}`, `--plugin_data_dir=${pluginTmp}`],
      env: {},
      homeDir: fakeHome,
    });
    assert.equal(rCliOverride.configDir, customCfg);
    assert.equal(rCliOverride.pluginDataDir, pluginTmp);

    const rEnvOverride = resolveCanonicalConfigDir({
      argv: [`--plugin_data_dir=${pluginTmp}`],
      env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: customCfg },
      homeDir: fakeHome,
    });
    assert.equal(rEnvOverride.configDir, customCfg);
    assert.equal(rEnvOverride.pluginDataDir, pluginTmp);

    // Standalone host-daemon accepts legacy --data-dir and ANTIGRAVITY_REMOTE_DATA_DIR
    const rHostLegacyFlag = resolveCanonicalConfigDir({
      argv: ['--data-dir', customCfg],
      env: {},
      acceptLegacyDataDirAsConfig: true,
      homeDir: fakeHome,
    });
    assert.equal(rHostLegacyFlag.configDir, customCfg);
    assert.equal(rHostLegacyFlag.pluginDataDir, undefined);

    const rHostLegacyEnv = resolveCanonicalConfigDir({
      argv: [],
      env: { ANTIGRAVITY_REMOTE_DATA_DIR: customCfg },
      acceptLegacyDataDirAsConfig: true,
      homeDir: fakeHome,
    });
    assert.equal(rHostLegacyEnv.configDir, customCfg);
  });
});
