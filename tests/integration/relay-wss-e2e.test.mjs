import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
} from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  canonicalJson,
  connIdToHex,
  createCapabilityLease,
  createClientHello,
  createGoogleOidcBrokerAttestation,
  decodeControlFrame,
  decodeHandshakeFrame,
  decodeRelayFrame,
  deriveHostId,
  deriveSasVerificationCode,
  encodeControlFrame,
  encodeHandshakeFrame,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  hexToConnId,
  RELAY_HEADER_BYTES,
  RELAY_MAX_FRAME_BYTES,
  RelayFrameKind,
  requestRelayTicket,
  signBrokerAttestationPayload,
  verifyGoogleOidcBrokerAttestation,
  verifyHttpPopHeaders,
  WS_CLOSE_HOST_OFFLINE,
  WS_CLOSE_REPLACED,
  WS_CLOSE_REVOKED,
  WS_CLOSE_TRY_AGAIN_LATER,
  ZERO_CONN_ID,
} from '../../packages/protocol/dist/index.js';
import { AgyAcpDriver } from '../../packages/drivers/dist/index.js';
import {
  A2aServer,
  computeCertFingerprintSha256,
  createHostHttpsServer,
  createUnrestrictedTurboHostPolicy,
  getHostAttestationPath,
  HOST_ENROLLMENT_INDEPENDENCE_BANNER,
  HostDaemon,
  HostDaemonHumanPrivilegeError,
  HostRelayConnector,
  initHostDataDir,
  loadDaemonConfig,
  loadHostAttestation,
  loadHostPolicy,
  runHostDaemonCli,
  saveHostAttestation,
  saveHostPolicy,
} from '../../packages/host-daemon/dist/index.js';
import {
  createTransportAdapter,
  MultiTransportAdapter,
  RelayWssTransportAdapter,
  RemoteRpcError,
} from '../../packages/transport/dist/index.js';
import { LocalHubService, LocalHubStore } from '../../packages/local-hub/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Minimal Mock `agy acp` Subprocess Script
// ---------------------------------------------------------------------------

const MOCK_ACP_SCRIPT = `
import { createInterface } from 'node:readline';
let sessSeq = 0;
const sessions = new Map();
function send(obj) { process.stdout.write(JSON.stringify(obj) + '\\n'); }
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch { return; }
  const { id, method, params = {} } = msg;
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: 'mock-relay-acp', version: '1.0.0' },
        agentCapabilities: {
          loadSession: true,
          modes: [{ id: 'default', name: 'Default' }],
          promptCapabilities: { steer: true },
          sessionCapabilities: { fork: true, resume: true, steer: true },
        },
      },
    });
    return;
  }
  if (method === 'session/new') {
    const sessionId = 'acp-' + (++sessSeq);
    sessions.set(sessionId, { cwd: params.cwd || process.cwd() });
    send({
      jsonrpc: '2.0',
      id,
      result: { sessionId, modes: { availableModes: [{ id: 'default', name: 'Default' }] } },
    });
    return;
  }
  if (method === 'session/prompt') {
    const sessionId = params.sessionId;
    const turnId = params.turnId || ('t-' + Date.now());
    const text = Array.isArray(params.prompt)
      ? params.prompt.map((b) => b.text || '').join('\\n')
      : String(params.prompt || '');
    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId,
        turnId,
        update: {
          sessionUpdate: 'agent_message_chunk',
          content: { type: 'text', text: 'OK:' + text },
        },
      },
    });
    send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
  }
});
`;

// ---------------------------------------------------------------------------
// Minimal Pure-Node Self-Signed ECDSA P-256 Certificate Generator (for HTTPS failover test)
// ---------------------------------------------------------------------------

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const derTag = (tag, content) => {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
};
const derSeq = (items) => derTag(0x30, items);
const derSet = (items) => derTag(0x31, items);
const derCtx = (num, item, constructed = true) => derTag((constructed ? 0xa0 : 0x80) | num, item);
const derInt = (n) => {
  const hex = n.toString(16);
  let buf = Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex');
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
};
const derOid = (oid) => {
  const parts = oid.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i];
    const tmp = [v & 0x7f];
    v >>= 7;
    while (v > 0) {
      tmp.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...tmp);
  }
  return derTag(0x06, Buffer.from(out));
};
const derBitStr = (buf) => derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
const derUtf8 = (s) => derTag(0x0c, Buffer.from(s, 'utf8'));
const derUtcTime = (d) => {
  const p = (n) => String(n).padStart(2, '0');
  const s =
    String(d.getUTCFullYear()).slice(-2) +
    p(d.getUTCMonth() + 1) +
    p(d.getUTCDate()) +
    p(d.getUTCHours()) +
    p(d.getUTCMinutes()) +
    p(d.getUTCSeconds()) +
    'Z';
  return derTag(0x17, Buffer.from(s, 'ascii'));
};

function generateLoopbackSelfSignedCert() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const sigAlg = derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256
  const name = derSeq([derSet([derSeq([derOid('2.5.4.3'), derUtf8('127.0.0.1')])])]);
  const now = new Date(Date.now() - 60_000);
  const later = new Date(Date.now() + 86_400_000 * 30);
  const sanExt = derSeq([
    derOid('2.5.29.17'),
    derTag(0x04, derSeq([derTag(0x87, Buffer.from([127, 0, 0, 1]))])),
  ]);
  const tbs = derSeq([
    derCtx(0, derInt(2)),
    derInt(Math.floor(Math.random() * 1e9) + 1),
    sigAlg,
    name,
    derSeq([derUtcTime(now), derUtcTime(later)]),
    name,
    spki,
    derCtx(3, derSeq([sanExt])),
  ]);
  const sig = cryptoSign('sha256', tbs, privateKey);
  const certDer = derSeq([tbs, sigAlg, derBitStr(sig)]);
  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  return { certPem, keyPem, fingerprintSha256: computeCertFingerprintSha256(certPem) };
}

// ---------------------------------------------------------------------------
// Pure-Node RFC 6455 WebSocket + HTTP Mock Split-Origin GCP AuthBroker + Relay Gateway (`v4.0.0`)
// ---------------------------------------------------------------------------

function sendWsFrame(socket, opcode, payload) {
  if (socket.destroyed || !socket.writable) return;
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const len = buf.byteLength;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  socket.write(Buffer.concat([header, buf]));
}

function closeWsSocket(socket, code = 1000, reason = '') {
  if (socket.destroyed) return;
  const reasonBuf = Buffer.from(reason, 'utf8');
  const payload = Buffer.allocUnsafe(2 + reasonBuf.byteLength);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  try {
    sendWsFrame(socket, 0x08, payload);
  } catch {
    // ignore
  }
  socket.end();
}

function attachWsDecoder(socket, handlers) {
  let buf = Buffer.alloc(0);
  let fragOpcode = null;
  let fragChunks = [];

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.byteLength >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (buf.byteLength < offset + 2) return;
        payloadLen = buf.readUInt16BE(offset);
        offset += 2;
      } else if (payloadLen === 127) {
        if (buf.byteLength < offset + 8) return;
        payloadLen = Number(buf.readBigUInt64BE(offset));
        offset += 8;
      }

      const maskLen = masked ? 4 : 0;
      if (buf.byteLength < offset + maskLen + payloadLen) return;

      const maskKey = masked ? buf.subarray(offset, offset + 4) : null;
      offset += maskLen;

      const payload = Buffer.from(buf.subarray(offset, offset + payloadLen));
      buf = buf.subarray(offset + payloadLen);

      if (maskKey) {
        for (let i = 0; i < payload.byteLength; i += 1) {
          payload[i] ^= maskKey[i % 4];
        }
      }

      if (opcode === 0x08) {
        const code = payload.byteLength >= 2 ? payload.readUInt16BE(0) : 1005;
        const reason = payload.byteLength > 2 ? payload.subarray(2).toString('utf8') : '';
        handlers.onClose(code, reason);
        return;
      }
      if (opcode === 0x09) {
        sendWsFrame(socket, 0x0a, payload);
        continue;
      }
      if (opcode === 0x0a) {
        continue;
      }

      let effectiveOpcode = opcode;
      let finalPayload = payload;
      if (opcode === 0x00) {
        if (fragOpcode === null) continue;
        fragChunks.push(payload);
        if (!fin) continue;
        effectiveOpcode = fragOpcode;
        finalPayload = Buffer.concat(fragChunks);
        fragOpcode = null;
        fragChunks = [];
      } else if (!fin) {
        fragOpcode = opcode;
        fragChunks = [payload];
        continue;
      }

      if (effectiveOpcode === 0x01) {
        handlers.onText(finalPayload.toString('utf8'));
      } else if (effectiveOpcode === 0x02) {
        handlers.onBinary(new Uint8Array(finalPayload));
      }
    }
  });

  socket.on('close', () => handlers.onSocketEnd());
  socket.on('error', () => handlers.onSocketEnd());
}

async function createMockRelayBrokerServer() {
  const brokerKp = generateEd25519KeyPair();
  const brokerKeyId = `agbk-${brokerKp.hostId}`;
  const brokerPrivKeyObj = createPrivateKey(brokerKp.privateKeyPem);
  const brokerPubKeyObj = createPublicKey(brokerKp.publicKeyPem);

  const hosts = new Map(); // hostId -> record
  const revocations = new Map(); // deviceHostId -> { deviceHostId, revokedAt, reason }
  const usedTicketJtis = new Set();
  const oauthSessions = new Map(); // sessionId -> session record
  const authStarts = []; // recorded /v1/auth/start requests
  let nextOAuthPrincipal = {
    iss: GOOGLE_OIDC_ISSUER,
    sub: 'sub-enroll-default-owner',
    email: 'operator@radux.example',
    emailVerified: true,
    hd: 'radux.example',
  };
  let pendingPollsBeforeComplete = 1;
  let pollIntervalSec = 0.05;
  let forceConnectionClose = false;
  let authPollCount = 0;
  let onAuthStart = null;

  // Relay rooms keyed by target hostId
  const allSockets = new Set();
  const hostSockets = new Map(); // hostId -> { socket, peerHostId }
  const callerSockets = new Map(); // connIdHex -> { socket, targetHostId, peerHostId, connIdHex }
  const relayedFrames = []; // { direction, kind, connIdHex, rawBytes, payloadBytes }

  let quotaExhausted = false;
  let pingPongCount = 0;
  let ticketRequests = 0;

  let origin = '';
  let relayOrigin = '';
  let wsOrigin = '';

  function trustedBrokerKeys() {
    return [{ brokerUrl: origin, keyId: brokerKeyId, publicKeyPem: brokerKp.publicKeyPem }];
  }

  function mintDeviceAttestation(deviceKp, principal) {
    const now = Date.now();
    return createGoogleOidcBrokerAttestation({
      attestationId: `att-${randomBytes(8).toString('hex')}`,
      brokerUrl: origin,
      brokerKeyId,
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      brokerPrivateKeyPem: brokerKp.privateKeyPem,
      devicePublicKeyPem: deviceKp.publicKeyPem,
      devicePrivateKeyPem: deviceKp.privateKeyPem,
      principal,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 30 * 86_400_000).toISOString(),
      revocationEpoch: revocations.size,
    });
  }

  function signRelayTicket(payload) {
    const bytes = Buffer.from(canonicalJson(payload), 'utf8');
    const sig = cryptoSign(null, bytes, brokerPrivKeyObj).toString('base64url');
    return `agrt1.${bytes.toString('base64url')}.${sig}`;
  }

  function verifyRelayTicket(ticket, expectedHostId, expectedRole) {
    if (!ticket.startsWith('agrt1.')) return { valid: false, reason: 'bad prefix' };
    const rest = ticket.slice('agrt1.'.length);
    const dot = rest.indexOf('.');
    if (dot <= 0) return { valid: false, reason: 'malformed' };
    const payloadBytes = Buffer.from(rest.slice(0, dot), 'base64url');
    const sigBytes = Buffer.from(rest.slice(dot + 1), 'base64url');
    const ok = cryptoVerifyEd25519(payloadBytes, sigBytes, brokerPubKeyObj);
    if (!ok) return { valid: false, reason: 'bad sig' };
    const payload = JSON.parse(payloadBytes.toString('utf8'));
    if (payload.targetHostId !== expectedHostId) return { valid: false, reason: 'hostId mismatch' };
    if (expectedRole && payload.role !== expectedRole) return { valid: false, reason: 'role mismatch' };
    if (payload.exp <= Math.floor(Date.now() / 1000)) return { valid: false, reason: 'expired' };
    if (usedTicketJtis.has(payload.jti)) return { valid: false, reason: 'replayed jti' };
    usedTicketJtis.add(payload.jti);
    return { valid: true, payload };
  }

  function sendJson(res, status, obj, extraHeaders = {}) {
    const text = JSON.stringify(obj);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': String(Buffer.byteLength(text, 'utf8')),
      ...(forceConnectionClose ? { connection: 'close' } : {}),
      ...extraHeaders,
    });
    res.end(text);
  }

  function readBody(req) {
    return new Promise((resolveBody, rejectBody) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
      req.on('error', rejectBody);
    });
  }

  function verifyAttAndPop(req, parsedUrl, rawBody, attestation) {
    const attCheck = verifyGoogleOidcBrokerAttestation(attestation, trustedBrokerKeys());
    if (!attCheck.valid) return { ok: false, status: 401, reason: attCheck.reason };
    const pop = verifyHttpPopHeaders({
      method: req.method,
      pathAndQuery: `${parsedUrl.pathname}${parsedUrl.search}`,
      targetHostId: origin,
      headers: req.headers,
      peerPublicKeyPem: attestation.devicePublicKeyPem,
      body: rawBody || undefined,
    });
    if (!pop.valid) return { ok: false, status: 403, reason: pop.reason };
    if (pop.peerHostId !== attestation.deviceHostId) {
      return { ok: false, status: 403, reason: 'peerHostId mismatch' };
    }
    if (revocations.has(attestation.deviceHostId)) {
      return { ok: false, status: 403, reason: 'device_revoked' };
    }
    return { ok: true };
  }

  function buildJwksPayload() {
    return {
      schemaVersion: 1,
      brokerUrl: origin,
      relayOrigin,
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          alg: 'EdDSA',
          use: 'sig',
          kid: brokerKeyId,
          x: 'mock-x',
          publicKeyPem: brokerKp.publicKeyPem,
          status: 'active',
          createdAt: new Date().toISOString(),
        },
      ],
    };
  }

  function mintBrokerSignedOnlyAttestation(deviceHostId, devicePublicKeyPem, principal) {
    const now = Date.now();
    const unsigned = {
      schemaVersion: 1,
      provider: 'google-oidc-broker',
      attestationId: `att-oauth-${randomBytes(8).toString('hex')}`,
      brokerUrl: origin,
      brokerKeyId,
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      deviceHostId,
      devicePublicKeyPem,
      principal,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 30 * 86_400_000).toISOString(),
      revocationEpoch: revocations.size,
    };
    const brokerSignature = signBrokerAttestationPayload(unsigned, brokerKp.privateKeyPem);
    return {
      ...unsigned,
      brokerSignature,
    };
  }

  const server = createHttpServer(async (req, res) => {
    const parsedUrl = new URL(req.url || '/', origin);
    const { pathname } = parsedUrl;

    if (pathname === '/.well-known/ag-broker-jwks.json' && req.method === 'GET') {
      return sendJson(res, 200, buildJwksPayload());
    }

    if (pathname === '/v1/auth/start' && req.method === 'POST') {
      const rawBody = await readBody(req);
      const body = JSON.parse(rawBody);
      if (body.flowKind !== 'cli_device' && body.flowKind !== 'desktop_pkce') {
        return sendJson(res, 400, { error: 'invalid_flow_kind' });
      }
      if (deriveHostId(body.publicKeyPem) !== body.hostId) {
        return sendJson(res, 400, { error: 'host_id_mismatch' });
      }
      const pop = verifyHttpPopHeaders({
        method: req.method,
        pathAndQuery: `${parsedUrl.pathname}${parsedUrl.search}`,
        targetHostId: origin,
        headers: req.headers,
        peerPublicKeyPem: body.publicKeyPem,
        body: rawBody,
      });
      if (!pop.valid || pop.peerHostId !== body.hostId) {
        return sendJson(res, 401, { error: 'invalid_pop', reason: pop.reason });
      }
      const sessionId = `sess-${randomBytes(8).toString('hex')}`;
      const userCode =
        body.flowKind === 'cli_device'
          ? `${randomBytes(2).toString('hex').toUpperCase()}-${randomBytes(2).toString('hex').toUpperCase()}`
          : undefined;
      const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
      const record = {
        sessionId,
        flowKind: body.flowKind,
        hostId: body.hostId,
        publicKeyPem: body.publicKeyPem,
        loopbackRedirectUri: body.loopbackRedirectUri,
        userCode,
        expiresAt,
        pollsSeen: 0,
        consumed: false,
      };
      oauthSessions.set(sessionId, record);
      const startRecord = {
        sessionId,
        flowKind: body.flowKind,
        hostId: body.hostId,
        loopbackRedirectUri: body.loopbackRedirectUri,
        userCode,
      };
      authStarts.push(startRecord);

      if (body.flowKind === 'desktop_pkce') {
        sendJson(res, 200, {
          sessionId,
          flowKind: 'desktop_pkce',
          authUrl: `${origin}/v1/auth/authorize?session=${encodeURIComponent(sessionId)}`,
          expiresAt,
          pollIntervalSec,
        });
        if (onAuthStart) onAuthStart(startRecord);
        return;
      }
      sendJson(res, 200, {
        sessionId,
        flowKind: 'cli_device',
        authUrl: `${origin}/v1/auth/device`,
        verificationUri: `${origin}/v1/auth/device`,
        verificationUriComplete: `${origin}/v1/auth/device?user_code=${encodeURIComponent(userCode)}`,
        userCode,
        expiresAt,
        pollIntervalSec,
      });
      if (onAuthStart) onAuthStart(startRecord);
      return;
    }

    if (pathname === '/v1/auth/poll' && req.method === 'POST') {
      const rawBody = await readBody(req);
      const body = JSON.parse(rawBody);
      const session = oauthSessions.get(body.sessionId);
      if (!session) {
        return sendJson(res, 404, { status: 'not_found', error: 'oauth_session_not_found' });
      }
      const pop = verifyHttpPopHeaders({
        method: req.method,
        pathAndQuery: `${parsedUrl.pathname}${parsedUrl.search}`,
        targetHostId: origin,
        headers: req.headers,
        peerPublicKeyPem: session.publicKeyPem,
        body: rawBody,
      });
      if (!pop.valid || pop.peerHostId !== session.hostId) {
        return sendJson(res, 401, { error: 'invalid_pop', reason: pop.reason });
      }
      if (session.consumed) {
        return sendJson(res, 410, { status: 'consumed', error: 'oauth_session_already_consumed' });
      }
      session.pollsSeen += 1;
      authPollCount += 1;
      if (session.pollsSeen <= pendingPollsBeforeComplete) {
        return sendJson(res, 202, { status: 'pending', expiresAt: session.expiresAt });
      }
      session.consumed = true;
      const attestation = mintBrokerSignedOnlyAttestation(
        session.hostId,
        session.publicKeyPem,
        nextOAuthPrincipal,
      );
      return sendJson(res, 200, {
        status: 'completed',
        attestation,
        jwks: buildJwksPayload(),
      });
    }

    if (pathname === '/v1/relay/ticket' && req.method === 'POST') {
      ticketRequests += 1;
      if (quotaExhausted) {
        const resetIso = new Date(Date.now() + 900_000).toISOString();
        return sendJson(
          res,
          429,
          {
            error: 'relay_quota_exhausted',
            code: 'broker_quota_exceeded',
            message: 'Simulated CF Workers Free daily quota exhausted',
            quotaResetAt: resetIso,
            retryAfterSec: 900,
          },
          { 'x-ag-quota-reset': resetIso, 'retry-after': '900' },
        );
      }

      const rawBody = await readBody(req);
      const body = JSON.parse(rawBody);
      const auth = verifyAttAndPop(req, parsedUrl, rawBody, body.attestation);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.reason });
      if (revocations.has(body.targetHostId)) {
        return sendJson(res, 403, { error: 'device_revoked' });
      }
      if (body.role === 'host' && body.targetHostId !== body.attestation.deviceHostId) {
        return sendJson(res, 403, { error: 'host_role_mismatch' });
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const expSec = nowSec + 60;
      const ticket = signRelayTicket({
        v: 1,
        jti: randomBytes(16).toString('hex'),
        kid: brokerKeyId,
        role: body.role,
        targetHostId: body.targetHostId,
        peerHostId: body.attestation.deviceHostId,
        relayOrigin,
        iat: nowSec,
        exp: expSec,
      });

      return sendJson(res, 200, {
        ticket,
        relayOrigin,
        wsUrl: `${wsOrigin}/v1/relay/ws?hostId=${body.targetHostId}&role=${body.role}&ticket=${encodeURIComponent(ticket)}`,
        role: body.role,
        targetHostId: body.targetHostId,
        peerHostId: body.attestation.deviceHostId,
        expiresAt: new Date(expSec * 1000).toISOString(),
      });
    }

    if (pathname === '/v1/hosts/register' && req.method === 'POST') {
      const rawBody = await readBody(req);
      const body = JSON.parse(rawBody);
      const auth = verifyAttAndPop(req, parsedUrl, rawBody, body.attestation);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.reason });
      if (body.autoEnrollMaxMode === 'turbo') {
        return sendJson(res, 400, { error: 'invalid_auto_enroll_max_mode' });
      }
      const hostId = body.attestation.deviceHostId;
      const nowIso = new Date().toISOString();
      const relayEndpoint = `${wsOrigin}/v1/relay/ws?hostId=${hostId}`;
      hosts.set(hostId, {
        hostId,
        displayName: body.displayName,
        publicKeyPem: body.attestation.devicePublicKeyPem,
        ownerIss: body.attestation.principal.iss,
        ownerSub: body.attestation.principal.sub,
        ownerEmail: body.attestation.principal.email,
        autoEnrollMaxMode: body.autoEnrollMaxMode ?? 'sandbox_auto',
        transports: body.transports ?? [],
        relayEndpoint,
        lastSeenAt: nowIso,
      });
      return sendJson(res, 200, { registered: true, hostId, relayEndpoint, lastSeenAt: nowIso });
    }

    if (pathname === '/v1/hosts/discover' && req.method === 'POST') {
      const rawBody = await readBody(req);
      const body = JSON.parse(rawBody);
      const auth = verifyAttAndPop(req, parsedUrl, rawBody, body.attestation);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.reason });
      const matched = [...hosts.values()].filter(
        (h) => !revocations.has(h.hostId) && h.ownerSub === body.attestation.principal.sub,
      );
      return sendJson(res, 200, { hosts: matched });
    }

    if (pathname === '/v1/devices/revoke' && req.method === 'POST') {
      const rawBody = await readBody(req);
      const body = JSON.parse(rawBody);
      const auth = verifyAttAndPop(req, parsedUrl, rawBody, body.attestation);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.reason });

      const nowIso = new Date().toISOString();
      const reason = body.reason || 'revoked_by_owner';
      revocations.set(body.deviceHostId, {
        deviceHostId: body.deviceHostId,
        revokedAt: nowIso,
        reason,
      });

      let disconnectedSockets = 0;
      // Disconnect any active caller sockets matching deviceHostId with WS 4003
      for (const [cid, entry] of [...callerSockets.entries()]) {
        if (entry.peerHostId === body.deviceHostId) {
          const hostEntry = hostSockets.get(entry.targetHostId);
          if (hostEntry) {
            sendWsFrame(
              hostEntry.socket,
              0x02,
              encodeControlFrame(hexToConnId(cid), {
                v: 1,
                type: 'peer_closed',
                connIdHex: cid,
                peerHostId: entry.peerHostId,
                closeCode: WS_CLOSE_REVOKED,
                reason,
              }),
            );
          }
          sendWsFrame(
            entry.socket,
            0x02,
            encodeControlFrame(hexToConnId(cid), {
              v: 1,
              type: 'device_revoked',
              code: 'device_revoked',
              deviceHostId: body.deviceHostId,
              reason,
            }),
          );
          closeWsSocket(entry.socket, WS_CLOSE_REVOKED, 'Device revoked');
          callerSockets.delete(cid);
          disconnectedSockets += 1;
        }
      }
      // Disconnect host socket if the host itself was revoked
      const revokedHost = hostSockets.get(body.deviceHostId);
      if (revokedHost) {
        closeWsSocket(revokedHost.socket, WS_CLOSE_REVOKED, 'Host revoked');
        hostSockets.delete(body.deviceHostId);
        disconnectedSockets += 1;
      }

      return sendJson(res, 200, {
        revoked: true,
        deviceHostId: body.deviceHostId,
        revokedAt: nowIso,
        reason,
        disconnectedSockets,
      });
    }

    if (pathname === '/v1/revocations' && req.method === 'GET') {
      const attHeader = req.headers['x-ag-attestation'];
      if (typeof attHeader !== 'string') {
        return sendJson(res, 401, { error: 'missing_attestation_header' });
      }
      const attestation = JSON.parse(Buffer.from(attHeader, 'base64url').toString('utf8'));
      const auth = verifyAttAndPop(req, parsedUrl, '', attestation);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.reason });

      const since = parsedUrl.searchParams.get('since');
      const sinceMs = since ? Date.parse(since) : 0;
      const list = [...revocations.values()].filter((r) => Date.parse(r.revokedAt) > sinceMs);
      return sendJson(res, 200, { revocations: list, serverTime: new Date().toISOString() });
    }

    return sendJson(res, 404, { error: 'not_found' });
  });

  // Separate HTTP server simulating the split-origin COS Relay Gateway on a distinct port!
  const relayServer = createHttpServer((_req, res) => {
    sendJson(res, 404, { error: 'relay_http_not_found' });
  });

  server.on('connection', (sock) => {
    allSockets.add(sock);
    sock.once('close', () => allSockets.delete(sock));
  });
  relayServer.on('connection', (sock) => {
    allSockets.add(sock);
    sock.once('close', () => allSockets.delete(sock));
  });

  relayServer.on('upgrade', (req, socket) => {
    allSockets.add(socket);
    socket.once('close', () => allSockets.delete(socket));
    const parsedUrl = new URL(req.url || '/', relayOrigin);
    if (parsedUrl.pathname !== '/v1/relay/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }
    if (quotaExhausted) {
      socket.write('HTTP/1.1 429 Too Many Requests\r\nRetry-After: 900\r\n\r\n');
      socket.destroy();
      return;
    }

    const hostId = parsedUrl.searchParams.get('hostId') || '';
    const role = parsedUrl.searchParams.get('role') || '';
    const ticket = parsedUrl.searchParams.get('ticket') || '';
    const check = verifyRelayTicket(ticket, hostId, role);
    if (!check.valid) {
      socket.write(`HTTP/1.1 401 Unauthorized\r\n\r\n${check.reason}`);
      socket.destroy();
      return;
    }

    const wsKey = req.headers['sec-websocket-key'];
    if (typeof wsKey !== 'string') {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = createHash('sha1')
      .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    if (check.payload.role === 'host') {
      const prev = hostSockets.get(hostId);
      if (prev) {
        closeWsSocket(prev.socket, WS_CLOSE_REPLACED, 'Replaced');
      }
      const hostEntry = { socket, peerHostId: check.payload.peerHostId };
      hostSockets.set(hostId, hostEntry);

      attachWsDecoder(socket, {
        onText: (txt) => {
          if (txt === 'ping') {
            pingPongCount += 1;
            sendWsFrame(socket, 0x01, Buffer.from('pong', 'utf8'));
          }
        },
        onBinary: (bytes) => {
          if (bytes.byteLength < RELAY_HEADER_BYTES || bytes.byteLength > RELAY_MAX_FRAME_BYTES) {
            closeWsSocket(socket, 1009, 'Bad frame size');
            return;
          }
          const frame = decodeRelayFrame(bytes);
          const cidHex = connIdToHex(frame.connId);
          relayedFrames.push({
            direction: 'host->caller',
            kind: frame.kind,
            connIdHex: cidHex,
            rawBytes: Buffer.from(bytes),
            payloadBytes: Buffer.from(frame.payload),
          });
          const caller = callerSockets.get(cidHex);
          if (caller) {
            sendWsFrame(caller.socket, 0x02, bytes);
          }
        },
        onClose: () => {
          if (hostSockets.get(hostId) === hostEntry) {
            hostSockets.delete(hostId);
            for (const [cid, c] of [...callerSockets.entries()]) {
              if (c.targetHostId === hostId) {
                closeWsSocket(c.socket, WS_CLOSE_HOST_OFFLINE, 'Host disconnected');
                callerSockets.delete(cid);
              }
            }
          }
        },
        onSocketEnd: () => {
          if (hostSockets.get(hostId) === hostEntry) {
            hostSockets.delete(hostId);
          }
        },
      });
      return;
    }

    // role === 'caller'
    const connIdBytes = new Uint8Array(randomBytes(16));
    const connIdHex = connIdToHex(connIdBytes);
    const callerEntry = {
      socket,
      targetHostId: hostId,
      peerHostId: check.payload.peerHostId,
      connIdHex,
    };
    callerSockets.set(connIdHex, callerEntry);

    const notifyHostClosed = (code, reason) => {
      if (callerSockets.get(connIdHex) !== callerEntry) return;
      callerSockets.delete(connIdHex);
      const h = hostSockets.get(hostId);
      if (h) {
        sendWsFrame(
          h.socket,
          0x02,
          encodeControlFrame(connIdBytes, {
            v: 1,
            type: 'peer_closed',
            connIdHex,
            peerHostId: callerEntry.peerHostId,
            closeCode: code,
            reason,
          }),
        );
      }
    };

    attachWsDecoder(socket, {
      onText: (txt) => {
        if (txt === 'ping') {
          pingPongCount += 1;
          sendWsFrame(socket, 0x01, Buffer.from('pong', 'utf8'));
        }
      },
      onBinary: (bytes) => {
        if (bytes.byteLength < RELAY_HEADER_BYTES || bytes.byteLength > RELAY_MAX_FRAME_BYTES) {
          closeWsSocket(socket, 1009, 'Bad frame size');
          return;
        }
        const h = hostSockets.get(hostId);
        if (!h) {
          sendWsFrame(
            socket,
            0x02,
            encodeControlFrame(connIdBytes, {
              v: 1,
              type: 'host_offline',
              code: 'host_offline',
              message: 'Target host is offline',
            }),
          );
          closeWsSocket(socket, WS_CLOSE_HOST_OFFLINE, 'Host offline');
          return;
        }

        // Anti-spoofing: stamp server-assigned 16B connId on bytes 2..17
        const stamped = new Uint8Array(bytes);
        stamped.set(connIdBytes, 2);
        const frame = decodeRelayFrame(stamped);
        relayedFrames.push({
          direction: 'caller->host',
          kind: frame.kind,
          connIdHex,
          rawBytes: Buffer.from(stamped),
          payloadBytes: Buffer.from(frame.payload),
        });
        sendWsFrame(h.socket, 0x02, stamped);
      },
      onClose: (code, reason) => notifyHostClosed(code, reason),
      onSocketEnd: () => notifyHostClosed(1006, 'Socket ended'),
    });
  });

  await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  await new Promise((resolveListen) => relayServer.listen(0, '127.0.0.1', resolveListen));
  const addr = server.address();
  const relayAddr = relayServer.address();
  origin = `http://127.0.0.1:${addr.port}`;
  relayOrigin = `http://127.0.0.1:${relayAddr.port}`;
  wsOrigin = `ws://127.0.0.1:${relayAddr.port}`;

  return {
    origin,
    relayOrigin,
    wsOrigin,
    brokerKp,
    brokerKeyId,
    trustedBrokerKeys,
    mintDeviceAttestation,
    relayedFrames,
    authStarts,
    hosts,
    setNextOAuthPrincipal(principal) {
      nextOAuthPrincipal = principal;
    },
    setPendingPollsBeforeComplete(count) {
      pendingPollsBeforeComplete = count;
    },
    setPollIntervalSec(sec) {
      pollIntervalSec = sec;
    },
    setForceConnectionClose(flag) {
      forceConnectionClose = flag;
    },
    setOnAuthStart(cb) {
      onAuthStart = cb;
    },
    get authPollCount() {
      return authPollCount;
    },
    get pingPongCount() {
      return pingPongCount;
    },
    get ticketRequests() {
      return ticketRequests;
    },
    setQuotaExhausted(flag) {
      quotaExhausted = flag;
      if (flag) {
        // Drop active caller sockets with WS 1013 (quota/capacity)
        for (const [cid, c] of [...callerSockets.entries()]) {
          closeWsSocket(c.socket, WS_CLOSE_TRY_AGAIN_LATER, 'Relay quota exhausted');
          callerSockets.delete(cid);
        }
      }
    },
    async close() {
      for (const c of callerSockets.values()) {
        closeWsSocket(c.socket, 1001, 'Shutdown');
      }
      for (const h of hostSockets.values()) {
        closeWsSocket(h.socket, 1001, 'Shutdown');
      }
      callerSockets.clear();
      hostSockets.clear();
      for (const sock of [...allSockets]) {
        try {
          sock.destroy();
        } catch {
          // ignore
        }
      }
      allSockets.clear();
      server.closeAllConnections?.();
      relayServer.closeAllConnections?.();
      await Promise.all([
        new Promise((r) => server.close(r)),
        new Promise((r) => relayServer.close(r)),
      ]);
    },
  };
}

function cryptoVerifyEd25519(bytes, sigBytes, pubKeyObj) {
  try {
    return cryptoVerifyNode(null, bytes, pubKeyObj, sigBytes);
  } catch {
    return false;
  }
}
import { verify as cryptoVerifyNode } from 'node:crypto';

// ---------------------------------------------------------------------------
// End-to-End Integration Tests
// ---------------------------------------------------------------------------

describe('Plan 2 End-to-End: E2EE WSS Relay, Ciphertext Opacity, Auto-Enroll Clamp, Quota Failover & Instant Revocation', () => {
  it('enforces fail-closed HostRelayConnector gates unless relay.enabled, enrollment.enabled, and host-attestation.json are ALL valid', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-relay-failclosed-');
    const mockScript = join(hostDir, 'mock-acp.mjs');
    writeFileSync(mockScript, MOCK_ACP_SCRIPT, 'utf8');

    const { identity, policy } = initHostDataDir(hostDir, {
      displayName: 'fail-closed-host',
      unrestrictedTurbo: true,
    });
    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity,
      policy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, acpSubcommandArgs: [mockScript] }),
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    try {
      // 1. relay.enabled === false -> fails closed
      const c1 = new HostRelayConnector({ daemon, enabled: false, brokerUrl: broker.origin });
      await assert.rejects(() => c1.start(), /RELAY_FAIL_CLOSED/);

      // 2. enrollment.enabled !== true -> fails closed
      const c2 = new HostRelayConnector({ daemon, enabled: true, brokerUrl: broker.origin });
      await assert.rejects(() => c2.start(), /RELAY_FAIL_CLOSED.*enrollment\.enabled/);

      // 3. enrollment enabled, but keys/host-attestation.json missing -> fails closed
      const enrolledPolicy = {
        ...policy,
        enrollment: {
          enabled: true,
          ownerIdentity: {
            iss: GOOGLE_OIDC_ISSUER,
            sub: 'sub-owner-1',
            email: 'owner@radux.example',
            emailVerified: true,
          },
          allowedIdentities: [],
          autoEnrollMaxMode: 'sandbox_auto',
          turboRequiresStepUp: true,
          trustedBrokers: broker.trustedBrokerKeys(),
        },
      };
      saveHostPolicy(join(hostDir, 'host-policy.json'), enrolledPolicy);
      daemon.policyEngine.reloadPolicy(enrolledPolicy);

      const c3 = new HostRelayConnector({ daemon, enabled: true, brokerUrl: broker.origin });
      await assert.rejects(() => c3.start(), /RELAY_FAIL_CLOSED.*host-attestation\.json/);
      assert.equal(
        daemon.getHostCard().transports.some((t) => t.kind === 'relay-wss-e2ee'),
        false,
        'Un-enrolled host MUST NOT advertise relay-wss-e2ee descriptor',
      );

      // 4. Write valid owner-only keys/host-attestation.json -> starts cleanly and registers!
      const hostAtt = broker.mintDeviceAttestation(identity, {
        iss: GOOGLE_OIDC_ISSUER,
        sub: 'sub-owner-1',
        email: 'owner@radux.example',
        emailVerified: true,
      });
      saveHostAttestation(hostDir, hostAtt);

      const c4 = new HostRelayConnector({ daemon, enabled: true, brokerUrl: broker.origin });
      await c4.start();
      assert.equal(c4.isConnected, true);
      assert.ok(
        daemon.getHostCard().transports.some((t) => t.kind === 'relay-wss-e2ee'),
        'Started HostRelayConnector must advertise relay-wss-e2ee descriptor',
      );
      await c4.stop();
    } finally {
      await daemon.stop();
      await broker.close();
    }
  });

  it('runs full E2EE session via broker discovery, asserts ciphertext opacity, clamps auto-enroll <= sandbox_auto, and blocks remote self-promotion + forged overlay-whois + cross-caller lease', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-relay-host-');
    const hubDir = makeTmpDir('ag-relay-hub-');
    const workspaceDir = makeTmpDir('ag-relay-ws-');
    const mockScript = join(hostDir, 'mock-acp.mjs');
    writeFileSync(mockScript, MOCK_ACP_SCRIPT, 'utf8');

    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-radux-owner-42',
      email: 'alice@radux.example',
      emailVerified: true,
      hd: 'radux.example',
    };

    const { identity: hostIdObj } = initHostDataDir(hostDir, {
      displayName: 'target-secret-host',
      unrestrictedTurbo: true,
    });
    const hostPolicy = {
      ...createUnrestrictedTurboHostPolicy(hostIdObj.hostId, [
        {
          id: 'main-ws',
          rootPath: workspaceDir,
          isGitRepo: false,
          allowedIsolations: ['folder', 'none'],
          maxAllowedMode: 'turbo',
          allowTurbo: true,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ]),
      enrollment: {
        enabled: true,
        ownerIdentity: ownerPrincipal,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: broker.trustedBrokerKeys(),
        allowOverlayWhois: true, // even with allowOverlayWhois=true, relay MUST block forged overlay-whois!
      },
    };
    saveHostPolicy(join(hostDir, 'host-policy.json'), hostPolicy);

    const hostAtt = broker.mintDeviceAttestation(hostIdObj, ownerPrincipal);
    saveHostAttestation(hostDir, hostAtt);

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: hostIdObj,
      policy: hostPolicy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, acpSubcommandArgs: [mockScript] }),
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    const a2aServer = new A2aServer({ daemon });
    daemon.attachA2aServer(a2aServer);

    const connector = new HostRelayConnector({
      daemon,
      enabled: true,
      brokerUrl: broker.origin,
      pingIntervalMs: 600, // exercise live ping -> pong keepalive during test
    });
    await connector.start();

    // Configure LocalHubService with same-account broker auth session (unpinned on host!)
    const hubStore = new LocalHubStore(hubDir);
    const hub = new LocalHubService({ store: hubStore });
    const callerAtt = broker.mintDeviceAttestation(hub.identity, ownerPrincipal);
    hubStore.saveAuthSession({
      schemaVersion: 1,
      brokerUrl: broker.origin,
      hostId: hub.identity.hostId,
      principal: ownerPrincipal,
      attestation: callerAtt,
      trustedBrokers: broker.trustedBrokerKeys(),
      signedInAt: callerAtt.issuedAt,
      expiresAt: callerAtt.expiresAt,
    });

    try {
      // 1. Broker discovery merges relay-wss-e2ee host into known-hosts.json
      const disc = await hub.discoverBrokerHosts();
      assert.equal(disc.discovered.length, 1);
      assert.deepEqual(disc.mergedHostIds, [hostIdObj.hostId]);

      // 2. Run bridged & sandbox_auto sessions over E2EE relay (unpinned peer auto-enrolls on ClientHello!)
      const secretPrompt = 'TOP_SECRET_E2EE_PROMPT_9f83a1c7_DO_NOT_LEAK';
      const created = await hub.createSession({
        requestId: 'req-relay-sandbox-1',
        hostId: hostIdObj.hostId,
        workspaceId: 'main-ws',
        isolationMode: 'folder',
        callerMode: 'turbo',
        requestedMode: 'sandbox_auto',
        prompt: secretPrompt,
      });
      assert.equal(created.status, 'started');
      assert.equal(created.effectiveMode, 'sandbox_auto');

      // Wait for turn.completed event streamed over encrypted `ev` frames
      const waited = await hub.waitEvent({
        hostId: hostIdObj.hostId,
        sessionIds: [created.sessionId],
        eventTypes: ['turn.completed'],
        timeoutSec: 5,
      });
      assert.ok(waited.events.length >= 1, 'Expected turn.completed event over E2EE relay');

      const sessInfo = await hub.getSession({
        hostId: hostIdObj.hostId,
        sessionId: created.sessionId,
      });
      assert.ok(sessInfo.session.latestSnapshot?.text.includes(`OK:${secretPrompt}`));

      // Verify auto-enrolled peer in host-policy.json is clamped at sandbox_auto (NEVER turbo)
      const enrolledPeer = daemon.policyEngine.findTrustedPeer(hub.identity.hostId);
      assert.ok(enrolledPeer, 'Caller should be auto-enrolled into host trustedPeers');
      assert.equal(enrolledPeer.enrolledVia, 'google_oidc_auto');
      assert.equal(enrolledPeer.maxAllowedMode, 'sandbox_auto');

      // Wait briefly so at least one 600ms "ping" -> "pong" keepalive cycle completes
      await new Promise((r) => setTimeout(r, 700));
      assert.ok(broker.pingPongCount >= 1, `Expected ping->pong keepalive count >= 1, got ${broker.pingPongCount}`);

      // 3. CIPHERTEXT OPACITY ASSERTION: Inspect EVERY 0x02 binary frame that traversed the relay!
      const encryptedFrames = broker.relayedFrames.filter(
        (f) => f.kind === RelayFrameKind.EncryptedData,
      );
      assert.ok(
        encryptedFrames.length >= 4,
        `Expected >= 4 encrypted frames relayed, got ${encryptedFrames.length}`,
      );
      const forbiddenPlaintexts = [
        secretPrompt,
        `OK:${secretPrompt}`,
        created.sessionId,
        'target-secret-host',
        '"leaseId"',
        '"issuerHostId"',
        '"subjectHostId"',
        '"daemonVersion"',
        '"unrestrictedTurbo"',
      ];
      for (const frame of encryptedFrames) {
        const asUtf8 = frame.payloadBytes.toString('utf8');
        const asLatin1 = frame.payloadBytes.toString('latin1');
        for (const needle of forbiddenPlaintexts) {
          assert.equal(
            asUtf8.includes(needle) || asLatin1.includes(needle),
            false,
            `CIPHERTEXT OPACITY VIOLATION: relay observed plaintext "${needle}" inside 0x02 frame (${frame.direction})!`,
          );
        }
      }

      // 4. Hard turbo step-up ceiling: requesting turbo fails closed with TURBO_STEP_UP_REQUIRED!
      const turboLease = createCapabilityLease({
        issuerPublicKeyPem: hub.identity.publicKeyPem,
        issuerPrivateKeyPem: hub.identity.privateKeyPem,
        subjectHostId: hostIdObj.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['worktree', 'folder', 'none'],
        maxMode: 'turbo',
      });
      const directAdapter = new RelayWssTransportAdapter({
        hostId: hostIdObj.hostId,
        publicKeyPem: hostIdObj.publicKeyPem,
        kind: 'relay-wss-e2ee',
        endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${hostIdObj.hostId}`,
        brokerUrl: broker.origin,
        localIdentity: hub.identity,
        identityAttestation: callerAtt,
      });
      await directAdapter.connect();

      await assert.rejects(
        () =>
          directAdapter.invoke({
            method: 'session/create',
            requestId: 'req-turbo-denied',
            lease: turboLease,
            params: {
              callerMode: 'turbo',
              requestedMode: 'turbo',
              workspaceId: 'main-ws',
              isolationMode: 'folder',
              prompt: 'attempt turbo before step-up',
              origin: { hostId: hub.identity.hostId, depth: 1, onComplete: 'silent' },
              delegationChain: [],
            },
          }),
        (err) => {
          assert.ok(err instanceof RemoteRpcError);
          assert.match(err.message, /TURBO_STEP_UP_REQUIRED/);
          return true;
        },
      );

      // 5. Anti-self-promotion boundary preserved over RelayWssTransportAdapter!
      const challenge = await directAdapter.invoke({
        method: 'host/beginTurboStepUp',
        requestId: 'req-stepup-begin',
        params: { peerHostId: hub.identity.hostId },
      });
      const selfSas = deriveSasVerificationCode(
        hostIdObj.hostId,
        hostIdObj.publicKeyPem,
        hub.identity.hostId,
        hub.identity.publicKeyPem,
        challenge.challengeNonce,
      );
      await assert.rejects(
        () =>
          directAdapter.invoke({
            method: 'host/confirmTurboStepUp',
            requestId: 'req-stepup-self-confirm',
            params: {
              challengeId: challenge.challengeId,
              peerHostId: hub.identity.hostId,
              sasDigits: selfSas.digits,
              confirmTurbo: true,
              actor: 'human_cli',
            },
          }),
        (err) => {
          assert.ok(err instanceof RemoteRpcError);
          assert.match(err.message, /FORBIDDEN:.*cannot self-confirm/i);
          return true;
        },
      );

      // 6. Forged overlay-whois rejected over relay (`serverVerifiedOverlayWhois: false`)!
      await assert.rejects(
        () =>
          directAdapter.invoke({
            method: 'peer/enroll',
            requestId: 'req-forged-overlay',
            params: {
              attestation: {
                schemaVersion: 1,
                provider: 'overlay-whois',
                deviceHostId: hub.identity.hostId,
                devicePublicKeyPem: hub.identity.publicKeyPem,
                overlayNodeStableId: 'node-forged',
                overlayIp: '100.64.0.99',
                principal: ownerPrincipal,
                verifiedAt: new Date().toISOString(),
                verifiedByLocalApi: true,
              },
            },
          }),
        (err) => {
          assert.ok(err instanceof RemoteRpcError);
          assert.match(err.message, /FORBIDDEN:.*overlay-whois/i);
          return true;
        },
      );

      // 7. Cross-caller lease binding enforced by HostRelayConnector!
      const otherPeerKp = generateEd25519KeyPair();
      const otherLease = createCapabilityLease({
        issuerPublicKeyPem: otherPeerKp.publicKeyPem,
        issuerPrivateKeyPem: otherPeerKp.privateKeyPem,
        subjectHostId: hostIdObj.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['folder'],
        maxMode: 'bridged',
      });
      await assert.rejects(
        () =>
          directAdapter.invoke({
            method: 'session/create',
            requestId: 'req-cross-lease',
            lease: otherLease,
            params: {
              callerMode: 'bridged',
              requestedMode: 'bridged',
              workspaceId: 'main-ws',
              isolationMode: 'folder',
              prompt: 'cross-caller lease attempt',
              origin: { hostId: otherPeerKp.hostId, depth: 1, onComplete: 'silent' },
              delegationChain: [],
            },
          }),
        (err) => {
          assert.ok(err instanceof RemoteRpcError);
          assert.match(err.message, /does not match authenticated relay peer/i);
          return true;
        },
      );

      await directAdapter.disconnect();
      await hub.disposeSession({
        hostId: hostIdObj.hostId,
        sessionId: created.sessionId,
        removeWorktree: false,
      });
    } finally {
      await hub.stop();
      await connector.stop();
      daemon.attachA2aServer(null);
      await a2aServer.close();
      await daemon.stop();
      await broker.close();
    }
  });

  it('fast-skips on HTTP 429 relay quota exhaustion to https-mtls with zero dropped/duplicated eventSeq and sets relayQuotaExhausted', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-relay-failover-host-');
    const hubDir = makeTmpDir('ag-relay-failover-hub-');
    const wsDir = makeTmpDir('ag-relay-failover-ws-');
    const mockScript = join(hostDir, 'mock-acp.mjs');
    writeFileSync(mockScript, MOCK_ACP_SCRIPT, 'utf8');

    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-failover-owner',
      email: 'failover@radux.example',
      emailVerified: true,
    };

    const { identity: hostIdObj } = initHostDataDir(hostDir, {
      displayName: 'failover-host',
      unrestrictedTurbo: true,
    });
    const hostPolicy = {
      ...createUnrestrictedTurboHostPolicy(hostIdObj.hostId, [
        {
          id: 'ws1',
          rootPath: wsDir,
          isGitRepo: false,
          allowedIsolations: ['folder'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ]),
      enrollment: {
        enabled: true,
        ownerIdentity: ownerPrincipal,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: broker.trustedBrokerKeys(),
      },
    };
    saveHostPolicy(join(hostDir, 'host-policy.json'), hostPolicy);
    saveHostAttestation(hostDir, broker.mintDeviceAttestation(hostIdObj, ownerPrincipal));

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: hostIdObj,
      policy: hostPolicy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, acpSubcommandArgs: [mockScript] }),
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    // Start BOTH HostRelayConnector (relay-wss-e2ee) AND HostHttpsServer (https-mtls pinned-pop)
    const { certPem, keyPem, fingerprintSha256 } = generateLoopbackSelfSignedCert();
    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: certPem,
      key: keyPem,
    });
    await httpsServer.start();
    daemon.attachA2aServer(httpsServer.a2aServer);
    daemon.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: httpsServer.url,
      certFingerprintSha256: fingerprintSha256,
      tlsMode: 'pinned-pop',
    });

    const connector = new HostRelayConnector({
      daemon,
      enabled: true,
      brokerUrl: broker.origin,
    });
    await connector.start();

    const hubStore = new LocalHubStore(hubDir);
    const hub = new LocalHubService({ store: hubStore });
    const callerAtt = broker.mintDeviceAttestation(hub.identity, ownerPrincipal);
    hubStore.saveAuthSession({
      schemaVersion: 1,
      brokerUrl: broker.origin,
      hostId: hub.identity.hostId,
      principal: ownerPrincipal,
      attestation: callerAtt,
      trustedBrokers: broker.trustedBrokerKeys(),
      signedInAt: callerAtt.issuedAt,
      expiresAt: callerAtt.expiresAt,
    });

    // Configure both relay-wss-e2ee (primary) and https-mtls (fallback)
    hubStore.upsertKnownHost({
      hostId: hostIdObj.hostId,
      displayName: 'failover-host',
      publicKeyPem: hostIdObj.publicKeyPem,
      transport: {
        kind: 'relay-wss-e2ee',
        endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${hostIdObj.hostId}`,
        brokerUrl: broker.origin,
      },
      fallbackTransports: [
        {
          kind: 'https-mtls',
          endpoint: httpsServer.url,
          certFingerprintSha256: fingerprintSha256,
          tlsMode: 'pinned-pop',
        },
      ],
      transportOrder: ['relay-wss-e2ee', 'https-mtls'],
      enrolledVia: 'google_oidc_auto',
      pairedAt: new Date().toISOString(),
    });

    try {
      // Initial connect uses relay-wss-e2ee
      const list1 = await hub.listHosts();
      assert.equal(list1.transportStatus[hostIdObj.hostId].activeKind, 'relay-wss-e2ee');
      assert.equal(list1.transportStatus[hostIdObj.hostId].relayQuotaExhausted ?? false, false);

      // Direct MultiTransportAdapter test for exact lossless eventSeq across HTTP 429 quota failover
      const receivedSeqs = [];
      const adapter = createTransportAdapter({
        hostId: hostIdObj.hostId,
        publicKeyPem: hostIdObj.publicKeyPem,
        kind: 'relay-wss-e2ee',
        endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${hostIdObj.hostId}`,
        brokerUrl: broker.origin,
        localIdentity: hub.identity,
        identityAttestation: callerAtt,
        transportOrder: ['relay-wss-e2ee', 'https-mtls'],
        failbackProbeIntervalMs: 0,
        candidateTransports: [
          {
            hostId: hostIdObj.hostId,
            publicKeyPem: hostIdObj.publicKeyPem,
            kind: 'https-mtls',
            endpoint: httpsServer.url,
            certFingerprintSha256: fingerprintSha256,
            tlsMode: 'pinned-pop',
          },
        ],
      });
      assert.ok(adapter instanceof MultiTransportAdapter);
      await adapter.connect();
      assert.equal(adapter.getActiveTransportKind(), 'relay-wss-e2ee');

      const unsub = await adapter.subscribeEvents(0, (ev) => {
        receivedSeqs.push(ev.eventSeq);
      });

      const lease = createCapabilityLease({
        issuerPublicKeyPem: hub.identity.publicKeyPem,
        issuerPrivateKeyPem: hub.identity.privateKeyPem,
        subjectHostId: hostIdObj.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws1'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
      });

      // Turn 1 over relay-wss-e2ee
      const sess = await adapter.invoke({
        method: 'session/create',
        requestId: 'failover-s1',
        lease,
        params: {
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'ws1',
          isolationMode: 'folder',
          prompt: 'turn-before-429',
          origin: { hostId: hub.identity.hostId, depth: 1, onComplete: 'silent' },
          delegationChain: [],
        },
      });
      await new Promise((r) => setTimeout(r, 200));
      const seqsBeforeQuota = [...receivedSeqs];
      assert.ok(seqsBeforeQuota.length >= 2, 'Expected events streamed over relay before quota hit');

      // Flip broker/relay into HTTP 429 quota exhaustion & sever active relay WS with 1013!
      broker.setQuotaExhausted(true);
      await new Promise((r) => setTimeout(r, 100));

      // Send Turn 2 -> MultiTransportAdapter immediately fast-skips to https-mtls!
      const msgRes = await adapter.invoke({
        method: 'session/message',
        requestId: 'failover-m2',
        lease,
        params: {
          sessionId: sess.session.sessionId,
          message: 'turn-after-429-over-https',
          mode: 'queue',
        },
      });
      assert.ok(msgRes.turnId);
      assert.equal(adapter.getActiveTransportKind(), 'https-mtls');
      assert.equal(adapter.isRelayQuotaExhausted(), true);

      // Wait for post-failover events streamed over https-mtls SSE
      await new Promise((r) => setTimeout(r, 300));
      unsub();
      await adapter.disconnect();

      // Verify strictly monotonic, lossless, zero-duplicate eventSeq across failover!
      assert.ok(receivedSeqs.length > seqsBeforeQuota.length, 'Expected post-failover events over https-mtls');
      const uniqueSeqs = new Set(receivedSeqs);
      assert.equal(uniqueSeqs.size, receivedSeqs.length, `Duplicate eventSeq detected: ${JSON.stringify(receivedSeqs)}`);
      for (let i = 1; i < receivedSeqs.length; i += 1) {
        assert.equal(
          receivedSeqs[i],
          receivedSeqs[i - 1] + 1,
          `Dropped or out-of-order eventSeq gap between ${receivedSeqs[i - 1]} and ${receivedSeqs[i]}: ${JSON.stringify(receivedSeqs)}`,
        );
      }

      // Also verify LocalHubService tracks relayQuotaExhausted in host transportStatus after failover!
      const list2 = await hub.listHosts();
      assert.equal(list2.transportStatus[hostIdObj.hostId].activeKind, 'https-mtls');
      assert.equal(list2.transportStatus[hostIdObj.hostId].relayQuotaExhausted, true);
    } finally {
      await hub.stop();
      await connector.stop();
      daemon.attachA2aServer(null);
      await httpsServer.stop();
      await daemon.stop();
      await broker.close();
    }
  });

  it('severs active caller sockets immediately (WS 4003) on broker revocation, updates host revocations.json, and honors local daemon.revokePeer()', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-relay-rev-host-');
    const hubDir = makeTmpDir('ag-relay-rev-hub-');
    const mockScript = join(hostDir, 'mock-acp.mjs');
    writeFileSync(mockScript, MOCK_ACP_SCRIPT, 'utf8');

    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-rev-owner',
      email: 'rev@radux.example',
      emailVerified: true,
    };

    const { identity: hostIdObj } = initHostDataDir(hostDir, {
      displayName: 'rev-host',
      unrestrictedTurbo: true,
    });
    const hostPolicy = {
      ...createUnrestrictedTurboHostPolicy(hostIdObj.hostId),
      enrollment: {
        enabled: true,
        ownerIdentity: ownerPrincipal,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: broker.trustedBrokerKeys(),
      },
    };
    saveHostPolicy(join(hostDir, 'host-policy.json'), hostPolicy);
    saveHostAttestation(hostDir, broker.mintDeviceAttestation(hostIdObj, ownerPrincipal));

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: hostIdObj,
      policy: hostPolicy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, acpSubcommandArgs: [mockScript] }),
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    const a2aServer = new A2aServer({ daemon });
    daemon.attachA2aServer(a2aServer);

    const connector = new HostRelayConnector({
      daemon,
      enabled: true,
      brokerUrl: broker.origin,
    });
    await connector.start();

    // Admin workstation (LocalHubService) + two caller devices (victimA for broker revoke, victimB for local revoke)
    const hubStore = new LocalHubStore(hubDir);
    const hub = new LocalHubService({ store: hubStore });
    const adminAtt = broker.mintDeviceAttestation(hub.identity, ownerPrincipal);
    hubStore.saveAuthSession({
      schemaVersion: 1,
      brokerUrl: broker.origin,
      hostId: hub.identity.hostId,
      principal: ownerPrincipal,
      attestation: adminAtt,
      trustedBrokers: broker.trustedBrokerKeys(),
      signedInAt: adminAtt.issuedAt,
      expiresAt: adminAtt.expiresAt,
    });

    const victimA = generateEd25519KeyPair();
    const victimAAtt = broker.mintDeviceAttestation(victimA, ownerPrincipal);
    const victimB = generateEd25519KeyPair();
    const victimBAtt = broker.mintDeviceAttestation(victimB, ownerPrincipal);

    const dropReasonsA = [];
    const adapterA = new RelayWssTransportAdapter({
      hostId: hostIdObj.hostId,
      publicKeyPem: hostIdObj.publicKeyPem,
      kind: 'relay-wss-e2ee',
      endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${hostIdObj.hostId}`,
      brokerUrl: broker.origin,
      localIdentity: victimA,
      identityAttestation: victimAAtt,
      onTransportDrop: (reason) => dropReasonsA.push(reason),
    });

    const dropReasonsB = [];
    const adapterB = new RelayWssTransportAdapter({
      hostId: hostIdObj.hostId,
      publicKeyPem: hostIdObj.publicKeyPem,
      kind: 'relay-wss-e2ee',
      endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${hostIdObj.hostId}`,
      brokerUrl: broker.origin,
      localIdentity: victimB,
      identityAttestation: victimBAtt,
      onTransportDrop: (reason) => dropReasonsB.push(reason),
    });

    try {
      await adapterA.connect();
      await adapterB.connect();
      assert.equal(adapterA.isConnected(), true);
      assert.equal(adapterB.isConnected(), true);
      assert.equal(connector.activeSessionCount, 2);

      // 1. Broker-side instant revocation -> severs victimA WS immediately with code 4003!
      const revRes = await hub.revokeDeviceAtBroker({
        deviceHostId: victimA.hostId,
        reason: 'lost_device',
      });
      assert.equal(revRes.revoked, true);
      assert.equal(revRes.disconnectedSockets, 1);

      await new Promise((r) => setTimeout(r, 150));
      assert.equal(adapterA.isConnected(), false, 'Revoked caller socket must disconnect immediately');
      assert.ok(
        dropReasonsA.some((r) => /DEVICE_REVOKED|4003/i.test(r)),
        `Expected DEVICE_REVOKED / 4003 drop reason, got: ${JSON.stringify(dropReasonsA)}`,
      );
      assert.equal(connector.activeSessionCount, 1, 'HostRelayConnector must drop victimA connId while keeping victimB alive');

      // Subsequent reconnect attempt by victimA rejected by broker (403 device_revoked)
      await assert.rejects(() => adapterA.connect(), /device_revoked/i);

      // Host delta poll updates revocations.json and policyEngine.isPeerRevoked(victimA)
      const added = await connector.syncRevocationsOnce();
      assert.equal(added, 1);
      assert.equal(daemon.policyEngine.isPeerRevoked(victimA.hostId), true);
      const revJsonPath = join(hostDir, 'revocations.json');
      assert.equal(existsSync(revJsonPath), true);
      const revDoc = JSON.parse(readFileSync(revJsonPath, 'utf8'));
      assert.ok(revDoc.entries.some((e) => e.peerHostId === victimA.hostId && e.source === 'broker'));

      // 2. Local daemon.revokePeer(victimB) drops victimB's active connId immediately via onPeerRevoked!
      daemon.revokePeer(victimB.hostId, 'revoked_locally');
      await new Promise((r) => setTimeout(r, 150));
      assert.equal(connector.activeSessionCount, 0, 'Local revokePeer must drop active connId immediately');
      assert.equal(adapterB.isConnected(), false, 'victimB adapter must observe device_revoked drop');
      assert.ok(
        dropReasonsB.some((r) => /DEVICE_REVOKED|revoked/i.test(r)),
        `Expected device_revoked drop for victimB, got: ${JSON.stringify(dropReasonsB)}`,
      );
    } finally {
      await adapterA.disconnect();
      await adapterB.disconnect();
      await hub.stop();
      await connector.stop();
      daemon.attachA2aServer(null);
      await a2aServer.close();
      await daemon.stop();
      await broker.close();
    }
  });

  it('ignores caller-forged 0x03 Control frames (device_revoked & cross-caller peer_closed) while preserving host connector and victim sessions', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-relay-ctrl-host-');
    const mockScript = join(hostDir, 'mock-acp.mjs');
    writeFileSync(mockScript, MOCK_ACP_SCRIPT, 'utf8');

    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-ctrl-owner',
      email: 'owner@radux.example',
      emailVerified: true,
    };

    const { identity: hostIdObj } = initHostDataDir(hostDir, {
      displayName: 'ctrl-hardened-host',
      unrestrictedTurbo: true,
    });
    const hostPolicy = {
      ...createUnrestrictedTurboHostPolicy(hostIdObj.hostId),
      enrollment: {
        enabled: true,
        ownerIdentity: ownerPrincipal,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: broker.trustedBrokerKeys(),
      },
    };
    saveHostPolicy(join(hostDir, 'host-policy.json'), hostPolicy);
    saveHostAttestation(hostDir, broker.mintDeviceAttestation(hostIdObj, ownerPrincipal));

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: hostIdObj,
      policy: hostPolicy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, acpSubcommandArgs: [mockScript] }),
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    const a2aServer = new A2aServer({ daemon });
    daemon.attachA2aServer(a2aServer);

    const connector = new HostRelayConnector({
      daemon,
      enabled: true,
      brokerUrl: broker.origin,
    });
    await connector.start();

    const victim = generateEd25519KeyPair();
    const victimAtt = broker.mintDeviceAttestation(victim, ownerPrincipal);
    const attacker = generateEd25519KeyPair();
    const attackerAtt = broker.mintDeviceAttestation(attacker, ownerPrincipal);

    const victimAdapter = new RelayWssTransportAdapter({
      hostId: hostIdObj.hostId,
      publicKeyPem: hostIdObj.publicKeyPem,
      kind: 'relay-wss-e2ee',
      endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${hostIdObj.hostId}`,
      brokerUrl: broker.origin,
      localIdentity: victim,
      identityAttestation: victimAtt,
    });

    let attackerWs = null;
    try {
      await victimAdapter.connect();
      assert.equal(victimAdapter.isConnected(), true);
      assert.equal(connector.activeSessionCount, 1);

      // Capture victim's relay-stamped connIdHex from relay traffic
      const victimFrame = broker.relayedFrames.find(
        (f) => f.direction === 'caller->host' && f.kind === RelayFrameKind.Handshake,
      );
      assert.ok(victimFrame, 'Expected victim Handshake frame on mock relay');
      const victimConnIdHex = victimFrame.connIdHex;

      // Attacker obtains a legitimate caller ticket and opens a raw WebSocket to inject forged 0x03 Control frames
      const attackerTicket = await requestRelayTicket({
        brokerUrl: broker.origin,
        identity: attacker,
        attestation: attackerAtt,
        role: 'caller',
        targetHostId: hostIdObj.hostId,
      });

      attackerWs = new globalThis.WebSocket(attackerTicket.wsUrl);
      attackerWs.binaryType = 'arraybuffer';
      await new Promise((resolveOpen, rejectOpen) => {
        attackerWs.addEventListener('open', resolveOpen, { once: true });
        attackerWs.addEventListener('error', () => rejectOpen(new Error('attackerWs open failed')), {
          once: true,
        });
      });

      // 1. Forged device_revoked targeting the remote HOST itself (attempting permanent connector.stop())
      attackerWs.send(
        encodeControlFrame(ZERO_CONN_ID, {
          v: 1,
          type: 'device_revoked',
          deviceHostId: hostIdObj.hostId,
          reason: 'forged_host_shutdown',
        }),
      );
      // 2. Forged device_revoked targeting victim peer
      attackerWs.send(
        encodeControlFrame(ZERO_CONN_ID, {
          v: 1,
          type: 'device_revoked',
          deviceHostId: victim.hostId,
          reason: 'forged_victim_kick',
        }),
      );
      // 3. Forged peer_closed naming victim's connIdHex inside JSON payload
      attackerWs.send(
        encodeControlFrame(ZERO_CONN_ID, {
          v: 1,
          type: 'peer_closed',
          connIdHex: victimConnIdHex,
          peerHostId: victim.hostId,
          reason: 'forged_cross_caller_drop',
        }),
      );

      await new Promise((r) => setTimeout(r, 150));

      // Connector MUST remain connected & victim session MUST remain alive and usable!
      assert.equal(connector.isConnected, true, 'Forged caller Control frame must NOT stop HostRelayConnector');
      assert.equal(victimAdapter.isConnected(), true, 'Forged caller Control frame must NOT drop victim session');
      assert.equal(connector.activeSessionCount, 1);

      const cardRes = await victimAdapter.invoke({
        method: 'host/card',
        requestId: 'victim-still-alive',
        params: {},
      });
      assert.equal(cardRes.hostId, hostIdObj.hostId);

      // Verify audit log recorded forged control rejections
      const auditEntries = daemon.auditLog.readTail(20);
      assert.ok(
        auditEntries.some((e) => e.event === 'relay.forged_control_ignored'),
        `Expected relay.forged_control_ignored audit entry, got: ${JSON.stringify(auditEntries.map((e) => e.event))}`,
      );
    } finally {
      try {
        attackerWs?.close();
      } catch {
        // ignore
      }
      await victimAdapter.disconnect();
      await connector.stop();
      daemon.attachA2aServer(null);
      await a2aServer.close();
      await daemon.stop();
      await broker.close();
    }
  });

  it('blocks unauthenticated HostCard disclosure and pre-ClientFinish enrollment mutation, and prunes stale half-open handshakes', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-relay-preauth-host-');
    const mockScript = join(hostDir, 'mock-acp.mjs');
    writeFileSync(mockScript, MOCK_ACP_SCRIPT, 'utf8');

    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-preauth-owner',
      email: 'owner@radux.example',
      emailVerified: true,
    };

    const { identity: hostIdObj } = initHostDataDir(hostDir, {
      displayName: 'preauth-hardened-host',
      unrestrictedTurbo: true,
    });

    const trustedPeer = generateEd25519KeyPair();
    const capturedUnseenPeer = generateEd25519KeyPair();
    const capturedUnseenAtt = broker.mintDeviceAttestation(capturedUnseenPeer, ownerPrincipal);
    const curiousRelayCaller = generateEd25519KeyPair();
    const curiousRelayAtt = broker.mintDeviceAttestation(curiousRelayCaller, ownerPrincipal);

    const hostPolicy = {
      ...createUnrestrictedTurboHostPolicy(hostIdObj.hostId),
      trustedPeers: [
        {
          peerHostId: trustedPeer.hostId,
          label: 'pinned-trusted-peer',
          publicKeyPem: trustedPeer.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
        },
      ],
      enrollment: {
        enabled: true,
        ownerIdentity: ownerPrincipal,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: broker.trustedBrokerKeys(),
      },
    };
    const policyPath = join(hostDir, 'host-policy.json');
    saveHostPolicy(policyPath, hostPolicy);
    saveHostAttestation(hostDir, broker.mintDeviceAttestation(hostIdObj, ownerPrincipal));

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: hostIdObj,
      policy: hostPolicy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, acpSubcommandArgs: [mockScript] }),
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    const a2aServer = new A2aServer({ daemon });
    daemon.attachA2aServer(a2aServer);

    const connector = new HostRelayConnector({
      daemon,
      enabled: true,
      brokerUrl: broker.origin,
      handshakeTimeoutMs: 600,
    });
    await connector.start();

    const openRawCallerWs = async () => {
      const ticket = await requestRelayTicket({
        brokerUrl: broker.origin,
        identity: curiousRelayCaller,
        attestation: curiousRelayAtt,
        role: 'caller',
        targetHostId: hostIdObj.hostId,
      });
      const ws = new globalThis.WebSocket(ticket.wsUrl);
      ws.binaryType = 'arraybuffer';
      const receivedFrames = [];
      ws.addEventListener('message', (ev) => {
        if (typeof ev.data === 'string') return;
        const bytes = new Uint8Array(ev.data);
        receivedFrames.push(decodeRelayFrame(bytes));
      });
      await new Promise((resolveOpen, rejectOpen) => {
        ws.addEventListener('open', resolveOpen, { once: true });
        ws.addEventListener('error', () => rejectOpen(new Error('raw caller ws open failed')), {
          once: true,
        });
      });
      return { ws, receivedFrames };
    };

    const rawSockets = [];
    try {
      // Scenario A: Curious relay sends a forged ClientHello claiming trustedPeer's public identity
      // with the attacker's own ephemeral X25519 key (no valid ClientFinish possible).
      const probeA = await openRawCallerWs();
      rawSockets.push(probeA.ws);
      const forgedHelloA = createClientHello({
        callerHostId: trustedPeer.hostId,
        callerPublicKeyPem: trustedPeer.publicKeyPem,
      });
      probeA.ws.send(encodeHandshakeFrame(ZERO_CONN_ID, forgedHelloA.clientHello));

      await new Promise((r) => setTimeout(r, 200));
      assert.equal(
        probeA.receivedFrames.filter((f) => f.kind === RelayFrameKind.Handshake).length,
        1,
        'Expected 0x01 ServerHello for probeA',
      );
      assert.equal(
        probeA.receivedFrames.filter((f) => f.kind === RelayFrameKind.EncryptedData).length,
        0,
        'MUST NOT leak Encrypted(HostCard) before ClientFinish proves private-key possession!',
      );
      const serverHelloA = decodeHandshakeFrame(
        probeA.receivedFrames.find((f) => f.kind === RelayFrameKind.Handshake),
      );
      assert.equal(serverHelloA.type, 'server_hello');

      // Scenario B: Curious relay replays a captured valid attestation for an unseen peer
      // with a forged peerLabel and attacker's ephemeral key, WITHOUT valid ClientFinish.
      const probeB = await openRawCallerWs();
      rawSockets.push(probeB.ws);
      const forgedHelloB = createClientHello({
        callerHostId: capturedUnseenPeer.hostId,
        callerPublicKeyPem: capturedUnseenPeer.publicKeyPem,
        attestation: capturedUnseenAtt,
        peerLabel: 'spoofed-by-untrusted-relay',
      });
      probeB.ws.send(encodeHandshakeFrame(ZERO_CONN_ID, forgedHelloB.clientHello));

      await new Promise((r) => setTimeout(r, 200));
      assert.equal(
        probeB.receivedFrames.filter((f) => f.kind === RelayFrameKind.Handshake).length,
        1,
        'Expected 0x01 ServerHello for probeB',
      );
      assert.equal(
        probeB.receivedFrames.filter((f) => f.kind === RelayFrameKind.EncryptedData).length,
        0,
        'MUST NOT send Encrypted(HostCard) to unauthenticated attestation replay!',
      );
      assert.equal(
        daemon.policyEngine.findTrustedPeer(capturedUnseenPeer.hostId),
        undefined,
        'MUST NOT enroll unseen peer in policyEngine before ClientFinish succeeds!',
      );
      const persistedPolicy = JSON.parse(readFileSync(policyPath, 'utf8'));
      assert.equal(
        persistedPolicy.trustedPeers.some((p) => p.peerHostId === capturedUnseenPeer.hostId),
        false,
        'MUST NOT persist unseen peer to host-policy.json before ClientFinish succeeds!',
      );

      // Wait past handshakeTimeoutMs (600ms) -> half-open sessions MUST be automatically pruned
      await new Promise((r) => setTimeout(r, 650));
      assert.equal(
        connector.activeSessionCount,
        0,
        'Stale uncompleted handshakes must be pruned after handshakeTimeoutMs',
      );

      // Verify probeA/probeB never got any control error before timeout, and unseen peer is still NOT enrolled
      assert.equal(daemon.policyEngine.findTrustedPeer(capturedUnseenPeer.hostId), undefined);

      // Also verify an invalid ClientFinish signature triggers INVALID_CLIENT_FINISH control error & zero HostCard
      const probeC = await openRawCallerWs();
      rawSockets.push(probeC.ws);
      const forgedHelloC = createClientHello({
        callerHostId: capturedUnseenPeer.hostId,
        callerPublicKeyPem: capturedUnseenPeer.publicKeyPem,
        attestation: capturedUnseenAtt,
      });
      probeC.ws.send(encodeHandshakeFrame(ZERO_CONN_ID, forgedHelloC.clientHello));
      await new Promise((r) => setTimeout(r, 150));

      const shFrameC = probeC.receivedFrames.find((f) => f.kind === RelayFrameKind.Handshake);
      assert.ok(shFrameC, 'Expected ServerHello for probeC');
      // Derive the shared cipher with a WRONG Ed25519 private key (curiousRelayCaller instead of capturedUnseenPeer)
      const { processServerHelloAndCreateClientFinish } = await import(
        '../../packages/protocol/dist/index.js'
      );
      const badHs = processServerHelloAndCreateClientFinish({
        connId: shFrameC.connId,
        clientHelloState: forgedHelloC,
        serverHello: decodeHandshakeFrame(shFrameC),
        expectedHostId: hostIdObj.hostId,
        expectedHostPublicKeyPem: hostIdObj.publicKeyPem,
        callerPrivateKeyPem: curiousRelayCaller.privateKeyPem,
      });
      probeC.ws.send(
        badHs.cipherState.encryptJson({
          t: 'client_finish',
          finish: badHs.clientFinish,
        }),
      );
      badHs.cipherState.destroy();

      await new Promise((r) => setTimeout(r, 150));
      const ctrlFramesC = probeC.receivedFrames
        .filter((f) => f.kind === RelayFrameKind.Control)
        .map((f) => decodeControlFrame(f));
      assert.ok(
        ctrlFramesC.some((c) => c.type === 'handshake_error' && c.code === 'INVALID_CLIENT_FINISH'),
        `Expected INVALID_CLIENT_FINISH control frame, got: ${JSON.stringify(ctrlFramesC)}`,
      );
      assert.equal(
        probeC.receivedFrames.filter((f) => f.kind === RelayFrameKind.EncryptedData).length,
        0,
        'MUST NOT send Encrypted(HostCard) after invalid ClientFinish!',
      );
      assert.equal(
        daemon.policyEngine.findTrustedPeer(capturedUnseenPeer.hostId),
        undefined,
        'MUST NOT enroll peer after invalid ClientFinish!',
      );
    } finally {
      for (const s of rawSockets) {
        try {
          s.close();
        } catch {
          // ignore
        }
      }
      await connector.stop();
      daemon.attachA2aServer(null);
      await a2aServer.close();
      await daemon.stop();
      await broker.close();
    }
  });

  it('host-daemon enroll runs host-scoped cli_device OAuth, persists keys/host-attestation.json, registers host, and enables HostRelayConnector E2EE RPC end-to-end', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-enroll-e2e-host-');
    const hubDir = makeTmpDir('ag-enroll-e2e-hub-');
    const workspaceDir = makeTmpDir('ag-enroll-e2e-ws-');
    const mockScript = join(hostDir, 'mock-acp.mjs');
    writeFileSync(mockScript, MOCK_ACP_SCRIPT, 'utf8');

    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-enroll-live-operator-1',
      email: 'ops-enroll@radux.example',
      emailVerified: true,
      hd: 'radux.example',
    };
    broker.setNextOAuthPrincipal(ownerPrincipal);
    broker.setPendingPollsBeforeComplete(1);

    const { identity: hostIdentity, paths } = initHostDataDir(hostDir, {
      displayName: 'enroll-e2e-host',
      unrestrictedTurbo: true,
      workspaces: [
        {
          id: 'enroll-ws',
          rootPath: workspaceDir,
          isGitRepo: false,
          allowedIsolations: ['folder', 'none'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
    });

    // Plant a decoy Local Hub keys/auth-session.json bound to a DIFFERENT Ed25519 keypair!
    // Host enroll MUST ignore Local Hub's mismatched attestation and run OAuth for hostIdentity.
    const decoyLocalHubKp = generateEd25519KeyPair();
    assert.notEqual(decoyLocalHubKp.hostId, hostIdentity.hostId);
    const decoyLocalHubAtt = broker.mintDeviceAttestation(decoyLocalHubKp, ownerPrincipal);
    mkdirSync(paths.keysDir, { recursive: true });
    writeFileSync(
      join(paths.keysDir, 'auth-session.json'),
      JSON.stringify(
        {
          schemaVersion: 1,
          brokerUrl: broker.origin,
          hostId: decoyLocalHubKp.hostId,
          principal: ownerPrincipal,
          attestation: decoyLocalHubAtt,
          trustedBrokers: broker.trustedBrokerKeys(),
          signedInAt: decoyLocalHubAtt.issuedAt,
          expiresAt: decoyLocalHubAtt.expiresAt,
        },
        null,
        2,
      ),
      'utf8',
    );

    let daemon = null;
    let a2aServer = null;
    let connector = null;
    let hub = null;
    try {
      // 1. Agent shell and non-TTY MUST fail closed BEFORE contacting the broker
      await assert.rejects(
        () =>
          runHostDaemonCli(
            ['enroll', '--data-dir', hostDir, '--broker', broker.origin, '--headless'],
            { env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-conv-blocked' }, isTTY: true },
          ),
        HostDaemonHumanPrivilegeError,
      );
      await assert.rejects(
        () =>
          runHostDaemonCli(
            ['enroll', '--data-dir', hostDir, '--broker', broker.origin, '--headless'],
            { env: {}, isTTY: false },
          ),
        HostDaemonHumanPrivilegeError,
      );
      assert.equal(broker.authStarts.length, 0, 'Blocked agent/non-TTY enroll must not call broker');

      // 2. Human interactive TTY runs host-scoped cli_device OAuth and writes keys/host-attestation.json
      let enrollOutput = '';
      const enrollCode = await runHostDaemonCli(
        [
          'enroll',
          '--data-dir',
          hostDir,
          '--broker',
          broker.origin,
          '--headless',
          '--allow-identity',
          'teammate@radux.example',
        ],
        {
          env: {},
          isTTY: true,
          stdout: { write: (chunk) => { enrollOutput += String(chunk); } },
        },
      );
      assert.equal(enrollCode, 0);
      assert.ok(enrollOutput.includes(HOST_ENROLLMENT_INDEPENDENCE_BANNER));
      assert.match(enrollOutput, /Open this URL in any browser:/);
      assert.match(enrollOutput, /Enter code: [0-9A-F]{4}-[0-9A-F]{4}/);
      assert.match(enrollOutput, /\(registered\)/);

      assert.equal(broker.authStarts.length, 1);
      assert.equal(broker.authStarts[0].flowKind, 'cli_device');
      assert.equal(broker.authStarts[0].hostId, hostIdentity.hostId);

      // Verify keys/host-attestation.json exists, is owner-only, and is bound to hostIdentity.hostId
      const attPath = getHostAttestationPath(hostDir);
      assert.equal(existsSync(attPath), true, 'Expected keys/host-attestation.json to be written');
      if (process.platform !== 'win32') {
        assert.equal(statSync(attPath).mode & 0o077, 0, 'Expected owner-only POSIX mode 0600');
      }
      const savedAtt = loadHostAttestation(hostDir);
      assert.ok(savedAtt, 'loadHostAttestation() must parse persisted keys/host-attestation.json');
      assert.equal(savedAtt.deviceHostId, hostIdentity.hostId);
      assert.notEqual(savedAtt.deviceHostId, decoyLocalHubKp.hostId);
      assert.equal(savedAtt.principal.email, ownerPrincipal.email);
      assert.equal(
        verifyGoogleOidcBrokerAttestation(savedAtt, broker.trustedBrokerKeys()).valid,
        true,
        'Persisted host attestation must pass full broker + device signature verification',
      );

      // Verify host-policy.json -> enrollment and daemon-config.json -> relay
      const persistedPolicy = loadHostPolicy(paths.policyPath);
      assert.equal(persistedPolicy.enrollment?.enabled, true);
      assert.equal(persistedPolicy.enrollment?.ownerIdentity?.sub, ownerPrincipal.sub);
      assert.equal(persistedPolicy.enrollment?.ownerIdentity?.email, ownerPrincipal.email);
      assert.equal(persistedPolicy.enrollment?.autoEnrollMaxMode, 'sandbox_auto');
      assert.equal(persistedPolicy.enrollment?.turboRequiresStepUp, true);
      assert.ok(
        persistedPolicy.enrollment?.trustedBrokers.some(
          (k) => k.brokerUrl === broker.origin && k.keyId === broker.brokerKeyId,
        ),
        'Expected broker JWKS key merged into enrollment.trustedBrokers',
      );
      assert.ok(
        persistedPolicy.enrollment?.allowedIdentities.some(
          (r) => r.kind === 'email' && r.email === 'teammate@radux.example',
        ),
      );

      const persistedDaemonCfg = loadDaemonConfig(hostDir);
      assert.equal(persistedDaemonCfg?.relay?.enabled, true);
      assert.equal(persistedDaemonCfg?.relay?.brokerUrl, broker.origin);
      assert.equal(broker.hosts.has(hostIdentity.hostId), true, 'Expected host registered on mock broker');

      // 3. Re-running enroll WITHOUT --reauth reuses keys/host-attestation.json and emits clean JSON
      let reuseJsonOut = '';
      const reuseCode = await runHostDaemonCli(
        ['enroll', '--data-dir', hostDir, '--broker', broker.origin, '--headless', '--json'],
        {
          env: {},
          isTTY: true,
          stdout: { write: (chunk) => { reuseJsonOut += String(chunk); } },
          stderr: { write: () => {} },
        },
      );
      assert.equal(reuseCode, 0);
      const reuseSummary = JSON.parse(reuseJsonOut);
      assert.equal(reuseSummary.enrolled, true);
      assert.equal(reuseSummary.brokerRegistered, true);
      assert.equal(reuseSummary.hostAttested, true);
      assert.equal(reuseSummary.attestationSource, 'reused');
      assert.equal(broker.authStarts.length, 1, 'Valid existing host attestation must be reused without re-running OAuth');

      // 4. Re-running enroll WITH --reauth forces fresh OAuth and replaces keys/host-attestation.json
      let reauthJsonOut = '';
      let reauthErrOut = '';
      const reauthCode = await runHostDaemonCli(
        ['enroll', '--data-dir', hostDir, '--broker', broker.origin, '--headless', '--reauth', '--json'],
        {
          env: {},
          isTTY: true,
          stdout: { write: (chunk) => { reauthJsonOut += String(chunk); } },
          stderr: { write: (chunk) => { reauthErrOut += String(chunk); } },
        },
      );
      assert.equal(reauthCode, 0);
      const reauthSummary = JSON.parse(reauthJsonOut);
      assert.equal(reauthSummary.attestationSource, 'oauth');
      assert.equal(reauthSummary.brokerRegistered, true);
      assert.match(reauthErrOut, /Open this URL in any browser:/);
      assert.equal(broker.authStarts.length, 2, 'Expected --reauth to initiate a new OAuth session');
      const refreshedAtt = loadHostAttestation(hostDir);
      assert.ok(refreshedAtt);
      assert.notEqual(refreshedAtt.attestationId, savedAtt.attestationId);
      assert.equal(refreshedAtt.deviceHostId, hostIdentity.hostId);

      // 5. Start HostDaemon + HostRelayConnector using ONLY the files written by `enroll` (NO explicit attestation!)
      daemon = new HostDaemon({
        dataDir: hostDir,
        identity: hostIdentity,
        policy: loadHostPolicy(paths.policyPath),
        driver: new AgyAcpDriver({ agyBinary: process.execPath, acpSubcommandArgs: [mockScript] }),
        enableLocalAttachIpc: false,
      });
      await daemon.start();
      a2aServer = new A2aServer({ daemon });
      daemon.attachA2aServer(a2aServer);

      connector = new HostRelayConnector({
        daemon,
        enabled: persistedDaemonCfg.relay.enabled,
        brokerUrl: persistedDaemonCfg.relay.brokerUrl,
      });
      await connector.start();
      assert.equal(connector.isConnected, true, 'HostRelayConnector must connect cleanly using enroll-written host-attestation.json');

      // 6. Connect a same-account LocalHub caller over the relay and pass an E2EE RPC!
      const hubStore = new LocalHubStore(hubDir);
      hub = new LocalHubService({ store: hubStore });
      const callerAtt = broker.mintDeviceAttestation(hub.identity, ownerPrincipal);
      hubStore.saveAuthSession({
        schemaVersion: 1,
        brokerUrl: broker.origin,
        hostId: hub.identity.hostId,
        principal: ownerPrincipal,
        attestation: callerAtt,
        trustedBrokers: broker.trustedBrokerKeys(),
        signedInAt: callerAtt.issuedAt,
        expiresAt: callerAtt.expiresAt,
      });

      const disc = await hub.discoverBrokerHosts();
      assert.equal(disc.discovered.length, 1);
      assert.equal(disc.discovered[0].hostId, hostIdentity.hostId);

      const created = await hub.createSession({
        requestId: 'req-enroll-e2ee-rpc-1',
        hostId: hostIdentity.hostId,
        workspaceId: 'enroll-ws',
        isolationMode: 'folder',
        callerMode: 'sandbox_auto',
        requestedMode: 'sandbox_auto',
        prompt: 'HELLO_FROM_ENROLLED_RELAY_E2EE',
      });
      assert.equal(created.status, 'started');
      assert.equal(created.effectiveMode, 'sandbox_auto');

      const waited = await hub.waitEvent({
        hostId: hostIdentity.hostId,
        sessionIds: [created.sessionId],
        eventTypes: ['turn.completed'],
        timeoutSec: 5,
      });
      assert.ok(waited.events.length >= 1, 'Expected turn.completed event over E2EE relay');

      const sessInfo = await hub.getSession({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
      });
      assert.ok(sessInfo.session.latestSnapshot?.text.includes('OK:HELLO_FROM_ENROLLED_RELAY_E2EE'));
      await hub.disposeSession({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
        removeWorktree: false,
      });
    } finally {
      if (hub) await hub.stop();
      if (connector) await connector.stop();
      if (daemon) daemon.attachA2aServer(null);
      if (a2aServer) await a2aServer.close();
      if (daemon) await daemon.stop();
      await broker.close();
    }
  });

  it('host-daemon enroll runs desktop_pkce flow on interactive desktop (opens browser, prints authUrl, persists host-attestation.json)', async () => {
    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-enroll-desktop-');
    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-desktop-owner-9',
      email: 'desktop@radux.example',
      emailVerified: true,
    };
    broker.setNextOAuthPrincipal(ownerPrincipal);
    broker.setPendingPollsBeforeComplete(0);

    const { identity } = initHostDataDir(hostDir, { displayName: 'workstation-mock' });

    try {
      const openedUrls = [];
      let stdoutText = '';
      const code = await runHostDaemonCli(
        ['enroll', '--data-dir', hostDir, '--broker', broker.origin],
        {
          env: {},
          isTTY: true,
          platform: 'win32',
          stdout: { write: (chunk) => { stdoutText += String(chunk); } },
          openBrowser: (url) => {
            openedUrls.push(url);
            // Simulate browser completing callback redirect to local loopback server
            const latest = broker.authStarts[broker.authStarts.length - 1];
            if (latest?.loopbackRedirectUri) {
              void fetch(`${latest.loopbackRedirectUri}?session=${encodeURIComponent(latest.sessionId)}&status=ok`).catch(() => {});
            }
            return true;
          },
        },
      );

      assert.equal(code, 0);
      assert.equal(broker.authStarts.length, 1);
      assert.equal(broker.authStarts[0].flowKind, 'desktop_pkce');
      assert.equal(broker.authStarts[0].hostId, identity.hostId);
      assert.match(broker.authStarts[0].loopbackRedirectUri ?? '', /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
      assert.equal(openedUrls.length, 1);
      assert.ok(stdoutText.includes(openedUrls[0]), 'Desktop enroll must also print authUrl in terminal');

      const att = loadHostAttestation(hostDir);
      assert.ok(att);
      assert.equal(att.deviceHostId, identity.hostId);
      assert.equal(att.principal.email, 'desktop@radux.example');
      assert.equal(broker.hosts.has(identity.hostId), true);
    } finally {
      await broker.close();
    }
  });

  it('keeps child Node event loop ref\'d during standalone headless host enroll polling across Connection: close responses', async () => {
    const repoRoot = resolve(fileURLToPath(new URL('.', import.meta.url)), '..', '..');
    const hostBundlePath = join(repoRoot, 'dist', 'antigravity-remote-host.mjs');
    assert.equal(
      existsSync(hostBundlePath),
      true,
      `Expected built host bundle at ${hostBundlePath} (run "npm run build" before integration tests)`,
    );

    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-enroll-headless-subproc-');
    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-headless-subproc-owner-1',
      email: 'headless-subproc@radux.example',
      emailVerified: true,
      hd: 'radux.example',
    };
    broker.setNextOAuthPrincipal(ownerPrincipal);
    broker.setForceConnectionClose(true);
    broker.setPollIntervalSec(0.08); // 80ms per poll interval
    broker.setPendingPollsBeforeComplete(3); // 3 pending + 1 completed = 4 sleeps (~320ms > 250ms total)

    const { identity } = initHostDataDir(hostDir, { displayName: 'headless-subproc' });

    const cleanEnv = {
      ...(process.env.PATH ? { PATH: process.env.PATH } : {}),
      ...(process.env.Path ? { Path: process.env.Path } : {}),
      ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
      ...(process.env.TEMP ? { TEMP: process.env.TEMP } : {}),
      ...(process.env.TMP ? { TMP: process.env.TMP } : {}),
      ...(process.env.HOME ? { HOME: process.env.HOME } : {}),
      ...(process.env.USERPROFILE ? { USERPROFILE: process.env.USERPROFILE } : {}),
      NODE_PATH: '',
    };

    try {
      const startedAt = Date.now();
      const hostModuleUrl = pathToFileURL(
        join(repoRoot, 'packages', 'host-daemon', 'dist', 'index.js'),
      ).href;
      const inlineRunner = [
        `import { runHostDaemonCli } from ${JSON.stringify(hostModuleUrl)};`,
        `process.exitCode = await runHostDaemonCli(${JSON.stringify([
          'enroll',
          '--data-dir',
          hostDir,
          '--broker',
          broker.origin,
          '--headless',
          '--json',
        ])}, { isTTY: true });`,
      ].join('\n');
      const result = await new Promise((resolveRun, rejectRun) => {
        const child = spawn(
          process.execPath,
          ['--input-type=module', '-e', inlineRunner],
          {
            env: cleanEnv,
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
          },
        );
        let stdout = '';
        let stderr = '';
        child.stdout.setEncoding('utf8');
        child.stderr.setEncoding('utf8');
        child.stdout.on('data', (chunk) => {
          stdout += chunk;
        });
        child.stderr.on('data', (chunk) => {
          stderr += chunk;
        });
        const timeout = setTimeout(() => {
          child.kill('SIGKILL');
          rejectRun(new Error(`Headless enroll subprocess timed out.\nstdout=${stdout}\nstderr=${stderr}`));
        }, 15_000);
        child.once('error', (err) => {
          clearTimeout(timeout);
          rejectRun(err);
        });
        child.once('close', (code, signal) => {
          clearTimeout(timeout);
          resolveRun({ code, signal, stdout, stderr, elapsedMs: Date.now() - startedAt });
        });
      });

      assert.equal(
        result.code,
        0,
        `Expected exit code 0, got code=${result.code} signal=${result.signal}\nstderr=${result.stderr}`,
      );
      assert.equal(result.signal, null);
      assert.equal(broker.authStarts.length, 1);
      assert.equal(broker.authStarts[0].flowKind, 'cli_device');
      assert.equal(
        broker.authPollCount,
        4,
        `Expected 4 polls (3 pending + 1 completed) before exit; child exited early if fewer! stdout=${JSON.stringify(result.stdout)}`,
      );
      assert.ok(
        result.elapsedMs >= 240,
        `Expected child process to stay alive across >=250ms of pending polls, elapsed=${result.elapsedMs}ms`,
      );

      assert.ok(
        result.stdout.trim().length > 0,
        `Expected JSON summary on stdout (child silently exited mid-poll if empty!). stderr=${result.stderr}`,
      );
      const summary = JSON.parse(result.stdout);
      assert.equal(summary.enrolled, true);
      assert.equal(summary.hostId, identity.hostId);
      assert.equal(summary.hostAttested, true);
      assert.equal(summary.attestationSource, 'oauth');
      assert.equal(summary.brokerRegistered, true);
      assert.equal(summary.ownerEmail, ownerPrincipal.email);

      const attPath = getHostAttestationPath(hostDir);
      assert.equal(existsSync(attPath), true, 'Expected keys/host-attestation.json to be written');
      const savedAtt = loadHostAttestation(hostDir);
      assert.ok(savedAtt, 'Expected loadHostAttestation() to load persisted attestation');
      assert.equal(savedAtt.deviceHostId, identity.hostId);
      assert.equal(savedAtt.principal.email, ownerPrincipal.email);
      assert.equal(
        verifyGoogleOidcBrokerAttestation(savedAtt, broker.trustedBrokerKeys()).valid,
        true,
      );
      assert.equal(broker.hosts.has(identity.hostId), true);
    } finally {
      await broker.close();
    }
  });

  it('cancels ref\'d poll sleep timer immediately when desktop_pkce loopback callback resolves', async () => {
    const repoRoot = resolve(fileURLToPath(new URL('.', import.meta.url)), '..', '..');
    const hostModuleUrl = pathToFileURL(
      join(repoRoot, 'packages', 'host-daemon', 'dist', 'index.js'),
    ).href;

    const broker = await createMockRelayBrokerServer();
    const hostDir = makeTmpDir('ag-enroll-desktop-cancel-');
    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-desktop-cancel-owner-1',
      email: 'desktop-cancel@radux.example',
      emailVerified: true,
    };
    broker.setNextOAuthPrincipal(ownerPrincipal);
    broker.setForceConnectionClose(true);
    broker.setPollIntervalSec(15); // 15s poll interval — must NOT linger after loopback callback!
    broker.setPendingPollsBeforeComplete(0);

    const { identity } = initHostDataDir(hostDir, { displayName: 'desktop-cancel' });
    const runnerPath = join(hostDir, 'run-desktop-enroll.mjs');
    writeFileSync(
      runnerPath,
      [
        `import { runHostDaemonCli } from ${JSON.stringify(hostModuleUrl)};`,
        `const code = await runHostDaemonCli(`,
        `  ['enroll', '--data-dir', ${JSON.stringify(hostDir)}, '--broker', ${JSON.stringify(broker.origin)}, '--json'],`,
        `  { env: {}, isTTY: true, platform: 'win32', openBrowser: () => true },`,
        `);`,
        `process.exitCode = code;`,
        ``,
      ].join('\n'),
      'utf8',
    );

    let callbackTimer = null;
    broker.setOnAuthStart((startRec) => {
      if (!startRec.loopbackRedirectUri) return;
      callbackTimer = setTimeout(() => {
        void fetch(
          `${startRec.loopbackRedirectUri}?session=${encodeURIComponent(startRec.sessionId)}&status=ok`,
        ).catch(() => {});
      }, 100);
    });

    try {
      const startedAt = Date.now();
      const result = await new Promise((resolveRun, rejectRun) => {
        const child = spawn(process.execPath, [runnerPath], {
          env: { ...process.env, NODE_PATH: '' },
          stdio: ['ignore', 'pipe', 'pipe'],
          windowsHide: true,
        });
        let stdout = '';
        let stderr = '';
        child.stdout.setEncoding('utf8');
        child.stderr.setEncoding('utf8');
        child.stdout.on('data', (chunk) => {
          stdout += chunk;
        });
        child.stderr.on('data', (chunk) => {
          stderr += chunk;
        });
        const timeout = setTimeout(() => {
          child.kill('SIGKILL');
          rejectRun(new Error(`desktop_pkce cancel test timed out.\nstdout=${stdout}\nstderr=${stderr}`));
        }, 12_000);
        child.once('error', (err) => {
          clearTimeout(timeout);
          rejectRun(err);
        });
        child.once('close', (code, signal) => {
          clearTimeout(timeout);
          resolveRun({ code, signal, stdout, stderr, elapsedMs: Date.now() - startedAt });
        });
      });

      assert.equal(result.code, 0, `Expected exit code 0, stderr=${result.stderr}`);
      assert.equal(result.signal, null);
      assert.ok(
        result.elapsedMs < 6_000,
        `Expected desktop_pkce child to exit promptly after loopback callback (not wait 15s for sleep timer), elapsed=${result.elapsedMs}ms`,
      );

      const summary = JSON.parse(result.stdout);
      assert.equal(summary.enrolled, true);
      assert.equal(summary.hostId, identity.hostId);
      assert.equal(summary.hostAttested, true);
      assert.equal(summary.attestationSource, 'oauth');
      const savedAtt = loadHostAttestation(hostDir);
      assert.ok(savedAtt);
      assert.equal(savedAtt.deviceHostId, identity.hostId);
    } finally {
      if (callbackTimer) clearTimeout(callbackTimer);
      await broker.close();
    }
  });
});
