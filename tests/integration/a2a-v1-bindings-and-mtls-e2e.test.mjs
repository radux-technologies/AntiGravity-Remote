import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerifyNode,
} from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { Role, TaskState } from '@a2a-js/sdk';
import * as grpc from '@grpc/grpc-js';

import {
  AG_A2A_EXT,
  acceptClientHelloAndCreateServerHello,
  canonicalJson,
  connIdToHex,
  createCapabilityLease,
  createGoogleOidcBrokerAttestation,
  decodeControlFrame,
  decodeHandshakeFrame,
  decodeRelayFrame,
  deriveHostId,
  encodeControlFrame,
  encodeHandshakeFrame,
  generateEd25519KeyPair,
  generateFleetCaCert,
  generateSelfSignedTlsCert,
  GOOGLE_OIDC_ISSUER,
  hexToConnId,
  issueCaSignedTlsCert,
  RELAY_HEADER_BYTES,
  RELAY_MAX_FRAME_BYTES,
  RelayFrameKind,
  signHttpPopHeaders,
  verifyClientFinish,
  verifyFleetAgentCard,
  verifyGoogleOidcBrokerAttestation,
  verifyHttpPopHeaders,
  WS_CLOSE_HOST_OFFLINE,
  WS_CLOSE_REPLACED,
  WS_CLOSE_REVOKED,
} from '../../packages/protocol/dist/index.js';
import {
  A2aServer,
  computeCertFingerprintSha256,
  createDefaultHostPolicy,
  createHostHttpsServer,
  HostDaemon,
  HostRelayConnector,
  initHostDataDir,
  runHostDaemonCli,
  saveHostAttestation,
  saveHostPolicy,
} from '../../packages/host-daemon/dist/index.js';
import {
  A2aFleetClient,
  HttpsMtlsTransportAdapter,
  MultiTransportAdapter,
  RelayJsonRpcA2aTransport,
  RelayWssTransportAdapter,
} from '../../packages/transport/dist/index.js';
import { A2aV1Driver } from '../../packages/drivers/dist/index.js';
import { LocalHostAttachClient } from '../../packages/local-hub/dist/index.js';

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

async function waitFor(predicate, timeoutMs = 5_000, label = 'condition') {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}.`);
}

function encodeLeaseB64u(lease) {
  return Buffer.from(JSON.stringify(lease), 'utf8').toString('base64url');
}

function closeA2aFleetClientBestEffort(client) {
  try {
    if (typeof client?.close === 'function') {
      client.close();
      return;
    }
    const transport = client?.sdkClient?.transport;
    transport?.grpcClient?.close?.();
    transport?.base?.grpcClient?.close?.();
  } catch {
    // ignore cleanup
  }
}

function createMockDriver() {
  const eventListeners = new Set();
  const permListeners = new Set();
  const activeTurns = new Map();
  let seq = 0;

  const emitEvent = (ev) => {
    for (const fn of eventListeners) fn(ev);
  };

  return {
    emitEvent,
    driver: {
      kind: 'agy-acp',
      async start() {},
      async stop() {},
      async healthCheck() {
        return { ok: true, version: '1.0.0', capabilities: ['cancel', 'diffs', 'sandbox'] };
      },
      getDescriptor() {
        return { kind: 'agy-acp', version: '1.0.0', available: true, capabilities: ['cancel', 'diffs', 'sandbox'] };
      },
      async createSession(opts) {
        seq += 1;
        return {
          driverSessionId: `mock-ds-${seq}-${opts.sessionId}`,
          supportedModes: ['bridged', 'sandbox_auto'],
          supportsSteer: false,
          supportsFork: false,
        };
      },
      async resumeSession() {
        throw new Error('unused');
      },
      async sendPrompt(opts) {
        activeTurns.set(opts.driverSessionId, opts.turnId);
        const prompt = String(opts.prompt ?? '');
        queueMicrotask(() => {
          emitEvent({
            type: 'turn.started',
            driverSessionId: opts.driverSessionId,
            turnId: opts.turnId,
            timestamp: new Date().toISOString(),
          });
          if (prompt.includes('HOLD_TURN')) {
            emitEvent({
              type: 'turn.delta',
              driverSessionId: opts.driverSessionId,
              turnId: opts.turnId,
              text: 'Working...',
              timestamp: new Date().toISOString(),
            });
            return;
          }
          emitEvent({
            type: 'turn.delta',
            driverSessionId: opts.driverSessionId,
            turnId: opts.turnId,
            text: `ECHO:${prompt}`,
            timestamp: new Date().toISOString(),
          });
          emitEvent({
            type: 'turn.completed',
            driverSessionId: opts.driverSessionId,
            turnId: opts.turnId,
            text: `ECHO:${prompt}`,
            modifiedFiles: [],
            timestamp: new Date().toISOString(),
          });
        });
        return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
      },
      async cancelTurn(driverSessionId, reason) {
        const turnId = activeTurns.get(driverSessionId) ?? 'unknown';
        emitEvent({
          type: 'turn.cancelled',
          driverSessionId,
          turnId,
          reason: reason ?? 'cancelled',
          timestamp: new Date().toISOString(),
        });
      },
      async disposeSession() {},
      async respondPermission() {},
      onEvent(fn) {
        eventListeners.add(fn);
        return () => eventListeners.delete(fn);
      },
      onPermissionRequest(fn) {
        permListeners.add(fn);
        return () => permListeners.delete(fn);
      },
    },
  };
}

function httpsRawRequest(urlStr, opts = {}) {
  const url = new URL(urlStr);
  const method = (opts.method ?? 'GET').toUpperCase();
  const body = typeof opts.body === 'string' ? opts.body : opts.body !== undefined ? JSON.stringify(opts.body) : undefined;
  const headers = { ...(opts.headers ?? {}) };
  if (body !== undefined && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')) {
    headers['Content-Length'] = String(Buffer.byteLength(body, 'utf8'));
  }

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: url.hostname,
        port: Number(url.port || 443),
        path: `${url.pathname}${url.search}`,
        method,
        headers,
        agent: false,
        minVersion: 'TLSv1.3',
        ...(opts.ca !== undefined ? { ca: opts.ca } : {}),
        ...(opts.cert !== undefined ? { cert: opts.cert } : {}),
        ...(opts.key !== undefined ? { key: opts.key } : {}),
        rejectUnauthorized: opts.rejectUnauthorized ?? Boolean(opts.ca),
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json;
          try {
            json = JSON.parse(text);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function createPinnedHttpsFetch(expectedFingerprintSha256) {
  return async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.toString());
    const method = (init.method ?? 'GET').toUpperCase();
    const headers = {};
    if (init.headers) {
      new Headers(init.headers).forEach((v, k) => {
        headers[k] = v;
      });
    }
    const bodyBuf =
      init.body === undefined || init.body === null
        ? undefined
        : typeof init.body === 'string'
          ? Buffer.from(init.body, 'utf8')
          : init.body instanceof Uint8Array
            ? Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength)
            : init.body instanceof ArrayBuffer
              ? Buffer.from(init.body)
              : Buffer.from(String(init.body), 'utf8');
    if (bodyBuf !== undefined && !headers['content-length']) {
      headers['content-length'] = String(bodyBuf.byteLength);
    }
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: url.hostname,
          port: Number(url.port || 443),
          path: `${url.pathname}${url.search}`,
          method,
          headers,
          rejectUnauthorized: false,
          agent: false,
          minVersion: 'TLSv1.3',
        },
        (res) => {
          const peerCert = res.socket?.getPeerCertificate?.(true);
          const actualFp = peerCert?.fingerprint256
            ? peerCert.fingerprint256.replace(/:/g, '').toLowerCase()
            : '';
          if (expectedFingerprintSha256 && actualFp !== expectedFingerprintSha256) {
            res.destroy();
            reject(new Error(`Pinned TLS mismatch: ${actualFp} !== ${expectedFingerprintSha256}`));
            return;
          }
          const respHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) {
              for (const item of v) respHeaders.append(k, item);
            } else if (v !== undefined) {
              respHeaders.set(k, v);
            }
          }
          resolve(new Response(Readable.toWeb(res), { status: res.statusCode ?? 200, headers: respHeaders }));
        },
      );
      if (init.signal) {
        const onAbort = () => req.destroy(init.signal.reason ?? new DOMException('Aborted', 'AbortError'));
        if (init.signal.aborted) {
          onAbort();
          return;
        }
        init.signal.addEventListener('abort', onAbort, { once: true });
      }
      req.on('error', reject);
      if (bodyBuf !== undefined) req.write(bodyBuf);
      req.end();
    });
  };
}

function buildFleetCreateMessageReq(peerHostId, workspaceId, lease, prompt = 'HOLD_TURN check') {
  const requestId = randomUUID();
  return {
    tenant: '',
    message: {
      messageId: requestId,
      contextId: '',
      taskId: '',
      role: Role.ROLE_USER,
      parts: [{ content: { $case: 'text', value: prompt }, filename: '', mediaType: 'text/plain' }],
      extensions: [AG_A2A_EXT.WORKSPACE_ISOLATION],
      referenceTaskIds: [],
    },
    configuration: {
      returnImmediately: false,
      acceptedOutputModes: ['text/plain', 'application/json'],
    },
    metadata: {
      [AG_A2A_EXT.WORKSPACE_ISOLATION]: {
        action: 'create_session',
        requestId,
        workspaceId,
        isolationMode: 'folder',
        callerMode: 'sandbox_auto',
        requestedMode: 'sandbox_auto',
        prompt,
        lease,
        origin: { hostId: peerHostId, depth: 0, onComplete: 'notify_origin' },
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Minimal Pure-Node RFC 6455 WebSocket + Split-Origin Mock Broker & Relay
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
      if (opcode === 0x0a) continue;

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

async function createMockRelayBroker() {
  const brokerKp = generateEd25519KeyPair();
  const brokerKeyId = `agbk-${brokerKp.hostId}`;
  const brokerPriv = createPrivateKey(brokerKp.privateKeyPem);
  const brokerPub = createPublicKey(brokerKp.publicKeyPem);
  const usedJtis = new Set();
  const allSockets = new Set();
  const hostSockets = new Map();
  const callerSockets = new Map();

  let origin = '';
  let relayOrigin = '';
  let wsOrigin = '';

  const trustedBrokerKeys = () => [{ brokerUrl: origin, keyId: brokerKeyId, publicKeyPem: brokerKp.publicKeyPem }];
  const mintAttestation = (kp, principal) => {
    const now = Date.now();
    return createGoogleOidcBrokerAttestation({
      attestationId: `att-${randomBytes(8).toString('hex')}`,
      brokerUrl: origin,
      brokerKeyId,
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      brokerPrivateKeyPem: brokerKp.privateKeyPem,
      devicePublicKeyPem: kp.publicKeyPem,
      devicePrivateKeyPem: kp.privateKeyPem,
      principal,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 86_400_000).toISOString(),
      revocationEpoch: 0,
    });
  };
  const signTicket = (payload) => {
    const bytes = Buffer.from(canonicalJson(payload), 'utf8');
    const sig = cryptoSign(null, bytes, brokerPriv).toString('base64url');
    return `agrt1.${bytes.toString('base64url')}.${sig}`;
  };
  const verifyTicket = (ticket, expectedHostId, expectedRole) => {
    if (!ticket.startsWith('agrt1.')) return { valid: false, reason: 'bad prefix' };
    const rest = ticket.slice('agrt1.'.length);
    const dot = rest.indexOf('.');
    if (dot <= 0) return { valid: false, reason: 'malformed' };
    const payloadBytes = Buffer.from(rest.slice(0, dot), 'base64url');
    const sigBytes = Buffer.from(rest.slice(dot + 1), 'base64url');
    if (!cryptoVerifyNode(null, payloadBytes, brokerPub, sigBytes)) return { valid: false, reason: 'bad sig' };
    const payload = JSON.parse(payloadBytes.toString('utf8'));
    if (payload.targetHostId !== expectedHostId) return { valid: false, reason: 'host mismatch' };
    if (expectedRole && payload.role !== expectedRole) return { valid: false, reason: 'role mismatch' };
    if (usedJtis.has(payload.jti)) return { valid: false, reason: 'replay' };
    usedJtis.add(payload.jti);
    return { valid: true, payload };
  };
  const sendJson = (res, status, obj) => {
    const text = JSON.stringify(obj);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': String(Buffer.byteLength(text, 'utf8')),
    });
    res.end(text);
  };
  const readBody = (req) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  const verifyAttAndPop = (req, parsedUrl, rawBody, attestation) => {
    const att = verifyGoogleOidcBrokerAttestation(attestation, trustedBrokerKeys());
    if (!att.valid) return { ok: false, status: 401, reason: att.reason };
    const pop = verifyHttpPopHeaders({
      method: req.method,
      pathAndQuery: `${parsedUrl.pathname}${parsedUrl.search}`,
      targetHostId: origin,
      headers: req.headers,
      peerPublicKeyPem: attestation.devicePublicKeyPem,
      body: rawBody || undefined,
    });
    if (!pop.valid || pop.peerHostId !== attestation.deviceHostId) {
      return { ok: false, status: 403, reason: pop.reason || 'peer mismatch' };
    }
    return { ok: true };
  };

  const brokerServer = createHttpServer(async (req, res) => {
    const parsedUrl = new URL(req.url || '/', origin);
    const { pathname } = parsedUrl;
    if (pathname === '/.well-known/ag-broker-jwks.json' && req.method === 'GET') {
      return sendJson(res, 200, {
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
      });
    }
    if (pathname === '/v1/relay/ticket' && req.method === 'POST') {
      const rawBody = await readBody(req);
      const body = JSON.parse(rawBody);
      const auth = verifyAttAndPop(req, parsedUrl, rawBody, body.attestation);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.reason });
      const nowSec = Math.floor(Date.now() / 1000);
      const expSec = nowSec + 60;
      const ticket = signTicket({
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
      const hostId = body.attestation.deviceHostId;
      return sendJson(res, 200, {
        registered: true,
        hostId,
        relayEndpoint: `${wsOrigin}/v1/relay/ws?hostId=${hostId}`,
        lastSeenAt: new Date().toISOString(),
      });
    }
    if (pathname === '/v1/revocations' && req.method === 'GET') {
      const attHeader = req.headers['x-ag-attestation'];
      if (typeof attHeader !== 'string') return sendJson(res, 401, { error: 'missing_att' });
      const attestation = JSON.parse(Buffer.from(attHeader, 'base64url').toString('utf8'));
      const auth = verifyAttAndPop(req, parsedUrl, '', attestation);
      if (!auth.ok) return sendJson(res, auth.status, { error: auth.reason });
      return sendJson(res, 200, { revocations: [], serverTime: new Date().toISOString() });
    }
    return sendJson(res, 404, { error: 'not_found' });
  });

  const relayServer = createHttpServer((_req, res) => sendJson(res, 404, { error: 'not_found' }));
  brokerServer.on('connection', (s) => {
    allSockets.add(s);
    s.once('close', () => allSockets.delete(s));
  });
  relayServer.on('connection', (s) => {
    allSockets.add(s);
    s.once('close', () => allSockets.delete(s));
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
    const hostId = parsedUrl.searchParams.get('hostId') || '';
    const role = parsedUrl.searchParams.get('role') || '';
    const ticket = parsedUrl.searchParams.get('ticket') || '';
    const check = verifyTicket(ticket, hostId, role);
    if (!check.valid) {
      socket.write(`HTTP/1.1 401 Unauthorized\r\n\r\n${check.reason}`);
      socket.destroy();
      return;
    }
    const wsKey = req.headers['sec-websocket-key'];
    const accept = createHash('sha1').update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    if (check.payload.role === 'host') {
      const prev = hostSockets.get(hostId);
      if (prev) closeWsSocket(prev.socket, WS_CLOSE_REPLACED, 'Replaced');
      const hostEntry = { socket };
      hostSockets.set(hostId, hostEntry);
      attachWsDecoder(socket, {
        onText: (txt) => {
          if (txt === 'ping') sendWsFrame(socket, 0x01, Buffer.from('pong', 'utf8'));
        },
        onBinary: (bytes) => {
          if (bytes.byteLength < RELAY_HEADER_BYTES || bytes.byteLength > RELAY_MAX_FRAME_BYTES) return;
          const frame = decodeRelayFrame(bytes);
          const caller = callerSockets.get(connIdToHex(frame.connId));
          if (caller) sendWsFrame(caller.socket, 0x02, bytes);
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
          if (hostSockets.get(hostId) === hostEntry) hostSockets.delete(hostId);
        },
      });
      return;
    }

    const connIdBytes = new Uint8Array(randomBytes(16));
    const connIdHex = connIdToHex(connIdBytes);
    const callerEntry = { socket, targetHostId: hostId, peerHostId: check.payload.peerHostId };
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
        if (txt === 'ping') sendWsFrame(socket, 0x01, Buffer.from('pong', 'utf8'));
      },
      onBinary: (bytes) => {
        if (bytes.byteLength < RELAY_HEADER_BYTES || bytes.byteLength > RELAY_MAX_FRAME_BYTES) return;
        const h = hostSockets.get(hostId);
        if (!h) {
          sendWsFrame(
            socket,
            0x02,
            encodeControlFrame(connIdBytes, { v: 1, type: 'host_offline', code: 'host_offline', message: 'Offline' }),
          );
          closeWsSocket(socket, WS_CLOSE_HOST_OFFLINE, 'Offline');
          return;
        }
        const stamped = new Uint8Array(bytes);
        stamped.set(connIdBytes, 2);
        sendWsFrame(h.socket, 0x02, stamped);
      },
      onClose: (code, reason) => notifyHostClosed(code, reason),
      onSocketEnd: () => notifyHostClosed(1006, 'Ended'),
    });
  });

  await new Promise((r) => brokerServer.listen(0, '127.0.0.1', r));
  await new Promise((r) => relayServer.listen(0, '127.0.0.1', r));
  origin = `http://127.0.0.1:${brokerServer.address().port}`;
  relayOrigin = `http://127.0.0.1:${relayServer.address().port}`;
  wsOrigin = `ws://127.0.0.1:${relayServer.address().port}`;

  return {
    origin,
    relayOrigin,
    wsOrigin,
    trustedBrokerKeys,
    mintAttestation,
    async close() {
      for (const c of callerSockets.values()) closeWsSocket(c.socket, 1001, 'Shutdown');
      for (const h of hostSockets.values()) closeWsSocket(h.socket, 1001, 'Shutdown');
      callerSockets.clear();
      hostSockets.clear();
      for (const s of [...allSockets]) {
        try {
          s.destroy();
        } catch {
          // ignore
        }
      }
      allSockets.clear();
      brokerServer.closeAllConnections?.();
      relayServer.closeAllConnections?.();
      await Promise.all([
        new Promise((r) => brokerServer.close(r)),
        new Promise((r) => relayServer.close(r)),
      ]);
    },
  };
}

function makeSampleSignedHostCard(kp, displayName, daemonVersion = '5.1.0', endpoint = 'https://127.0.0.1:8443') {
  return {
    schemaVersion: 1,
    hostId: kp.hostId,
    displayName,
    publicKeyPem: kp.publicKeyPem,
    daemonVersion,
    resources: {
      platform: 'linux',
      arch: 'x64',
      cpuCount: 4,
      memoryBytes: 8 * 1024 ** 3,
      freeMemoryBytes: 4 * 1024 ** 3,
    },
    drivers: [{ kind: 'agy-acp', version: '1.0.0', available: true, capabilities: ['cancel'] }],
    transports: [{ kind: 'https-mtls', endpoint }],
    workspaces: [],
    maxAllowedMode: 'sandbox_auto',
    activeSessions: 0,
    pendingCreations: 0,
    issuedAt: new Date().toISOString(),
  };
}

describe('Plan 3 M6 E2E: A2A v1.0 Bindings (JSON-RPC / REST / gRPC), Per-Route mTLS, Lease, Relay Streaming & Fallback', () => {
  it('serves JWS-signed AgentCard, full binding matrix (JSONRPC, HTTP+JSON, GRPC), pure lf.a2a.v1.A2AService, REST extensions, and A2aV1Driver gRPC pinning', async () => {
    const dataDir = makeTmpDir('ag-m6-matrix-');
    const wsDir = makeTmpDir('ag-m6-matrix-ws-');
    writeFileSync(join(wsDir, 'README.md'), '# test\n', 'utf8');

    const ca = generateFleetCaCert({ commonName: 'M6 Test Fleet CA' });
    const serverCert = issueCaSignedTlsCert({
      caCertPem: ca.certPem,
      caKeyPem: ca.keyPem,
      commonName: '127.0.0.1',
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
      serverAuth: true,
      clientAuth: true,
    });

    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const BEARER_TOKEN = 'm6_matrix_bearer_token_11223344';

    const mock = createMockDriver();
    const policy = {
      ...createDefaultHostPolicy(
        hostKp.hostId,
        [
          {
            id: 'ws-a2a',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder', 'none'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        [
          {
            peerHostId: peerKp.hostId,
            label: 'matrix-peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-a2a'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
    };

    const daemon = new HostDaemon({
      dataDir,
      identity: { ...hostKp, displayName: 'matrix-host' },
      policy,
      driver: mock.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: serverCert.certPem,
      key: serverCert.keyPem,
      ca: ca.certPem,
      tlsMode: 'system-ca-pop',
      httpsAdvertiseHost: 'localhost',
      restEnabled: true,
      grpcEnabled: true,
      grpcPort: 0,
      inboundA2a: {
        enabled: true,
        publicAgentCard: true,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['M6_MATRIX_TOKEN'],
        skills: [
          {
            id: 'echo',
            name: 'Echo Skill',
            description: 'Echoes input for binding verification.',
            tags: ['echo'],
            workspaceId: 'ws-a2a',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { M6_MATRIX_TOKEN: BEARER_TOKEN },
    });
    await httpsServer.start();
    const baseUrl = `https://localhost:${httpsServer.address.port}`;
    const grpcPort = httpsServer.grpcPort;
    assert.ok(Number.isInteger(grpcPort) && grpcPort > 0, `Expected bound grpcPort > 0, got ${grpcPort}`);

    const lease = createCapabilityLease({
      issuerPublicKeyPem: peerKp.publicKeyPem,
      issuerPrivateKeyPem: peerKp.privateKeyPem,
      subjectHostId: hostKp.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['ws-a2a'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'sandbox_auto',
      ttlSec: 3600,
    });

    const clientsToClose = [];
    try {
      // 1. Verify GET /.well-known/agent-card.json JWS signature, 3 interfaces, and securitySchemes
      const cardRes = await httpsRawRequest(`${baseUrl}/.well-known/agent-card.json`, {
        ca: ca.certPem,
      });
      assert.equal(cardRes.status, 200, cardRes.text);
      const cardJson = cardRes.json;
      const bindings = cardJson.supportedInterfaces.map((i) => i.protocolBinding);
      assert.deepEqual(bindings, ['JSONRPC', 'HTTP+JSON', 'GRPC']);
      assert.ok(cardJson.securitySchemes?.fleetPopMtls?.apiKeySecurityScheme, 'Expected apiKeySecurityScheme for system-ca-pop mode');
      assert.ok(cardJson.securitySchemes?.bearerAuth?.httpAuthSecurityScheme, 'Expected httpAuthSecurityScheme preserved');
      const cardVerify = await verifyFleetAgentCard(cardJson, hostKp.publicKeyPem, hostKp.hostId);
      assert.equal(cardVerify.valid, true, cardVerify.reason);
      assert.equal(cardVerify.kid, hostKp.hostId);

      // 2. Binding matrix: JSONRPC, HTTP+JSON, GRPC
      for (const binding of ['JSONRPC', 'HTTP+JSON', 'GRPC']) {
        const client = new A2aFleetClient({
          baseUrl,
          targetHostId: hostKp.hostId,
          expectedPublicKeyPem: hostKp.publicKeyPem,
          popIdentity: { hostId: peerKp.hostId, privateKeyPem: peerKp.privateKeyPem },
          caPem: ca.certPem,
          tlsMode: 'system-ca-pop',
          preferredBindings: [binding],
          lease,
          timeoutMs: 10_000,
        });
        clientsToClose.push(client);

        const connected = await client.connectAndVerifyCard({
          expectedPublicKeyPem: hostKp.publicKeyPem,
          expectedHostId: hostKp.hostId,
        });
        assert.equal(connected.binding, binding, `Expected active binding ${binding}, got ${connected.binding}`);
        assert.equal(connected.verifiedKid, hostKp.hostId);

        // GetExtendedAgentCard
        const extCard =
          binding === 'GRPC'
            ? await client.sdkClient.getAgentCard({
                serviceParameters: {
                  'a2a-version': '1.0',
                  'a2a-extensions': AG_A2A_EXT.HOST_TELEMETRY,
                },
              })
            : await client.invokeCore(
                'GetExtendedAgentCard',
                { tenant: '' },
                { extensions: [AG_A2A_EXT.HOST_TELEMETRY] },
              );
        assert.ok(extCard?.name?.includes('matrix-host'), `${binding}: GetExtendedAgentCard failed`);

        // SendMessage (creates active task)
        const sentTask = await client.invokeCore(
          'SendMessage',
          buildFleetCreateMessageReq(peerKp.hostId, 'ws-a2a', lease, `HOLD_TURN ${binding}`),
          { extensions: [AG_A2A_EXT.WORKSPACE_ISOLATION], lease },
        );
        assert.ok(sentTask?.id, `${binding}: SendMessage did not return Task`);

        // GetTask
        const fetchedTask = await client.invokeCore(
          'GetTask',
          { tenant: '', id: sentTask.id },
          { extensions: [AG_A2A_EXT.SESSION_CONTROL] },
        );
        assert.equal(fetchedTask.id, sentTask.id, `${binding}: GetTask id mismatch`);

        // ListTasks
        const listed = await client.invokeCore(
          'ListTasks',
          {
            tenant: '',
            contextId: '',
            status: TaskState.TASK_STATE_UNSPECIFIED,
            pageToken: '',
            pageSize: 50,
            statusTimestampAfter: undefined,
          },
          { extensions: [AG_A2A_EXT.SESSION_CONTROL] },
        );
        assert.ok(
          listed.tasks.some((t) => t.id === sentTask.id),
          `${binding}: ListTasks should include created task ${sentTask.id}`,
        );

        // CancelTask
        const canceled = await client.invokeCore(
          'CancelTask',
          { tenant: '', id: sentTask.id, metadata: { reason: `cancel-${binding}` } },
          { extensions: [AG_A2A_EXT.SESSION_CONTROL] },
        );
        assert.equal(canceled.id, sentTask.id, `${binding}: CancelTask id mismatch`);
        assert.equal(canceled.status?.state, TaskState.TASK_STATE_CANCELED, `${binding}: expected TASK_STATE_CANCELED`);
      }

      // 3. Assert :8444 gRPC is PURE lf.a2a.v1.A2AService (unimplemented custom service -> UNIMPLEMENTED)
      const rawGrpcClient = new grpc.Client(
        `localhost:${grpcPort}`,
        grpc.credentials.createSsl(Buffer.from(ca.certPem, 'utf8')),
      );
      try {
        const unimplErr = await new Promise((resolve) => {
          rawGrpcClient.makeUnaryRequest(
            '/ag.remote.v1.FleetExtensions/ListDrivers',
            (b) => b,
            (b) => b,
            Buffer.alloc(0),
            new grpc.Metadata(),
            (err) => resolve(err),
          );
        });
        assert.ok(unimplErr, 'Expected error calling custom /ag.remote.v1.FleetExtensions/* on gRPC');
        assert.equal(unimplErr.code, grpc.status.UNIMPLEMENTED, `Expected UNIMPLEMENTED, got ${unimplErr.code}: ${unimplErr.message}`);
      } finally {
        rawGrpcClient.close();
      }

      // 4. REST extension route: POST /v1/extensions/ag/host/drivers
      const extBody = JSON.stringify({});
      const popHeadersOk = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/v1/extensions/ag/host/drivers',
        targetHostId: hostKp.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
        body: extBody,
      });
      const restExtOk = await httpsRawRequest(`${baseUrl}/v1/extensions/ag/host/drivers`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN,
          ...popHeadersOk,
        },
        body: extBody,
      });
      assert.equal(restExtOk.status, 200, restExtOk.text);
      assert.ok(Array.isArray(restExtOk.json?.drivers), 'Expected drivers array from REST extension');

      // Missing A2A-Extensions -> fails closed
      const popHeadersNoExt = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/v1/extensions/ag/host/drivers',
        targetHostId: hostKp.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
        body: extBody,
      });
      const restExtMissing = await httpsRawRequest(`${baseUrl}/v1/extensions/ag/host/drivers`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          ...popHeadersNoExt,
        },
        body: extBody,
      });
      assert.equal(restExtMissing.status, 400, restExtMissing.text);
      assert.match(restExtMissing.text, /A2A-Extensions/i);

      // Bearer token (no PoP/mTLS) -> fails closed
      const restExtBearer = await httpsRawRequest(`${baseUrl}/v1/extensions/ag/host/drivers`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN,
          Authorization: `Bearer ${BEARER_TOKEN}`,
        },
        body: extBody,
      });
      assert.ok(
        restExtBearer.status === 401 || restExtBearer.status === 403,
        `Expected 401/403 for bearer_token on REST extension, got ${restExtBearer.status}: ${restExtBearer.text}`,
      );

      // 5. A2aV1Driver over gRPC with CA-verified + certFingerprintSha256 pinning
      const caPinnedDriver = new A2aV1Driver({
        targets: [
          {
            id: 'ca-grpc',
            label: 'CA Pinned gRPC',
            baseUrl,
            authMode: 'bearer',
            authEnvVar: 'DRV_TOKEN',
            tlsMode: 'system-ca-pop',
            certFingerprintSha256: serverCert.certFingerprintSha256,
            preferredBindings: ['GRPC'],
            timeoutMs: 10_000,
          },
        ],
        env: { DRV_TOKEN: BEARER_TOKEN },
        caPem: ca.certPem,
      });
      try {
        await caPinnedDriver.start();
        const health = await caPinnedDriver.healthCheck();
        assert.equal(health.ok, true, health.details);
        const events = [];
        caPinnedDriver.onEvent((ev) => events.push(ev));
        const sess = await caPinnedDriver.createSession({
          sessionId: 'drv-ca-grpc-1',
          cwd: wsDir,
          isolationMode: 'none',
          effectiveMode: 'sandbox_auto',
          sandbox: true,
          driverProfile: 'ca-grpc',
        });
        await caPinnedDriver.sendPrompt({
          driverSessionId: sess.driverSessionId,
          turnId: 't-ca-1',
          prompt: 'hello-ca-grpc',
        });
        await waitFor(
          () => events.some((e) => (e.type === 'turn.completed' || e.type === 'turn.failed') && e.turnId === 't-ca-1'),
          8_000,
          'CA-pinned gRPC turn completion',
        );
        const done = events.find((e) => e.type === 'turn.completed' && e.turnId === 't-ca-1');
        const fail = events.find((e) => e.type === 'turn.failed' && e.turnId === 't-ca-1');
        assert.ok(done, `Expected CA-pinned gRPC turn.completed, got failed: ${fail?.error}`);
        assert.ok(done.text.includes('ECHO:hello-ca-grpc'));
      } finally {
        await caPinnedDriver.stop();
      }
    } finally {
      for (const c of clientsToClose) closeA2aFleetClientBestEffort(c);
      await httpsServer.stop();
      await daemon.stop();
    }

    // 6. A2aV1Driver over gRPC with self-signed certFingerprintSha256 pinning (PinnedGrpcChannelCredentials)
    const selfDir = makeTmpDir('ag-m6-selfgrpc-');
    const selfCert = generateSelfSignedTlsCert({
      commonName: '127.0.0.1',
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
    });
    const selfKp = generateEd25519KeyPair();
    const selfMock = createMockDriver();
    const selfDaemon = new HostDaemon({
      dataDir: selfDir,
      identity: { ...selfKp, displayName: 'self-grpc-host' },
      policy: {
        ...createDefaultHostPolicy(selfKp.hostId, [
          {
            id: 'ws-self',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ]),
        maxAllowedMode: 'sandbox_auto',
      },
      driver: selfMock.driver,
      enableLocalAttachIpc: false,
    });
    await selfDaemon.start();
    const selfHttps = createHostHttpsServer({
      daemon: selfDaemon,
      host: '127.0.0.1',
      port: 0,
      cert: selfCert.certPem,
      key: selfCert.keyPem,
      tlsMode: 'pinned-pop',
      httpsAdvertiseHost: 'localhost',
      grpcEnabled: true,
      grpcPort: 0,
      inboundA2a: {
        enabled: true,
        publicAgentCard: true,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['SELF_GRPC_TOKEN'],
        skills: [
          {
            id: 'echo',
            name: 'Echo',
            description: 'Echo',
            workspaceId: 'ws-self',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { SELF_GRPC_TOKEN: 'self_grpc_secret_9900' },
    });
    await selfHttps.start();

    const selfBaseUrl = `https://localhost:${selfHttps.address.port}`;
    const selfPinnedDriver = new A2aV1Driver({
      targets: [
        {
          id: 'self-grpc',
          label: 'Self-Signed Pinned gRPC',
          baseUrl: selfBaseUrl,
          authMode: 'bearer',
          authEnvVar: 'SELF_GRPC_TOKEN',
          tlsMode: 'pinned-pop',
          certFingerprintSha256: selfCert.certFingerprintSha256,
          preferredBindings: ['GRPC'],
          timeoutMs: 10_000,
        },
      ],
      env: { SELF_GRPC_TOKEN: 'self_grpc_secret_9900' },
    });
    try {
      await selfPinnedDriver.start();
      const health = await selfPinnedDriver.healthCheck();
      assert.equal(health.ok, true, health.details);
      const events = [];
      selfPinnedDriver.onEvent((ev) => events.push(ev));
      const sess = await selfPinnedDriver.createSession({
        sessionId: 'drv-self-grpc-1',
        cwd: wsDir,
        isolationMode: 'none',
        effectiveMode: 'sandbox_auto',
        sandbox: true,
        driverProfile: 'self-grpc',
      });
      await selfPinnedDriver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-self-1',
        prompt: 'hello-self-grpc',
      });
      await waitFor(
        () => events.some((e) => (e.type === 'turn.completed' || e.type === 'turn.failed') && e.turnId === 't-self-1'),
        8_000,
        'Self-signed pinned gRPC turn completion',
      );
      const done = events.find((e) => e.type === 'turn.completed' && e.turnId === 't-self-1');
      const fail = events.find((e) => e.type === 'turn.failed' && e.turnId === 't-self-1');
      assert.ok(done, `PinnedGrpcChannelCredentials self-signed gRPC failed: ${fail?.error}`);
      assert.ok(done.text.includes('ECHO:hello-self-grpc'));

      // Negative check: mismatched certFingerprintSha256 rejects gRPC connection even when discovery fetch succeeds
      const wrongPinDriver = new A2aV1Driver({
        targets: [
          {
            id: 'self-grpc-wrong-pin',
            label: 'Self-Signed Wrong Pin gRPC',
            baseUrl: selfBaseUrl,
            authMode: 'bearer',
            authEnvVar: 'SELF_GRPC_TOKEN',
            tlsMode: 'pinned-pop',
            certFingerprintSha256: '0'.repeat(64),
            preferredBindings: ['GRPC'],
            timeoutMs: 3_000,
          },
        ],
        env: { SELF_GRPC_TOKEN: 'self_grpc_secret_9900' },
        fetchImpl: createPinnedHttpsFetch(selfCert.certFingerprintSha256),
      });
      try {
        await wrongPinDriver.start();
        const wpEvents = [];
        wrongPinDriver.onEvent((ev) => wpEvents.push(ev));
        const wpSess = await wrongPinDriver.createSession({
          sessionId: 'drv-wrong-pin-1',
          cwd: wsDir,
          isolationMode: 'none',
          effectiveMode: 'sandbox_auto',
          sandbox: true,
          driverProfile: 'self-grpc-wrong-pin',
        });
        await wrongPinDriver.sendPrompt({
          driverSessionId: wpSess.driverSessionId,
          turnId: 't-wp-1',
          prompt: 'should-fail-pin',
        });
        await waitFor(
          () => wpEvents.some((e) => (e.type === 'turn.completed' || e.type === 'turn.failed') && e.turnId === 't-wp-1'),
          5_000,
          'wrong-pin gRPC turn failure',
        );
        const wpFail = wpEvents.find((e) => e.type === 'turn.failed' && e.turnId === 't-wp-1');
        assert.ok(wpFail, 'Expected turn.failed when gRPC TLS fingerprint pin mismatches');
      } finally {
        await wrongPinDriver.stop();
      }
    } finally {
      await selfPinnedDriver.stop();
      await selfHttps.stop();
      await selfDaemon.stop();
    }
  });

  it('enforces per-route mTLS (bearer allowed on core A2A only; rejected on ag.*, GetExtendedAgentCard, /rpc; handshake rejected when bearer disabled)', async () => {
    const dir = makeTmpDir('ag-m6-mtls-');
    const wsDir = makeTmpDir('ag-m6-mtls-ws-');
    const ca = generateFleetCaCert({ commonName: 'M6 mTLS CA' });
    const serverCert = issueCaSignedTlsCert({
      caCertPem: ca.certPem,
      caKeyPem: ca.keyPem,
      commonName: '127.0.0.1',
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
    });
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const TOKEN = 'mtls_bearer_secret_55667788';

    const daemon = new HostDaemon({
      dataDir: dir,
      identity: { ...hostKp, displayName: 'mtls-host' },
      policy: {
        ...createDefaultHostPolicy(
          hostKp.hostId,
          [
            {
              id: 'ws-m',
              rootPath: wsDir,
              isGitRepo: false,
              allowedIsolations: ['folder'],
              maxAllowedMode: 'sandbox_auto',
              allowTurbo: false,
              allowArtifactRead: true,
              allowContextStage: true,
            },
          ],
          [
            {
              peerHostId: peerKp.hostId,
              label: 'p1',
              publicKeyPem: peerKp.publicKeyPem,
              maxAllowedMode: 'sandbox_auto',
              allowedWorkspaces: ['ws-m'],
            },
          ],
        ),
        maxAllowedMode: 'sandbox_auto',
      },
      driver: createMockDriver().driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const serverWithBearer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: serverCert.certPem,
      key: serverCert.keyPem,
      ca: ca.certPem,
      tlsMode: 'mtls',
      taskDbPath: join(dir, 'tasks-bearer.sqlite'),
      inboundA2a: {
        enabled: true,
        publicAgentCard: false,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['MTLS_A2A_TOK'],
        skills: [
          {
            id: 'echo',
            name: 'Echo',
            description: 'Echo',
            workspaceId: 'ws-m',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { MTLS_A2A_TOK: TOKEN },
    });
    await serverWithBearer.start();

    try {
      // Uncertified caller with valid Bearer token: SendMessage + GetTask succeed
      const sendRes = await httpsRawRequest(`${serverWithBearer.url}/a2a`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          Authorization: `Bearer ${TOKEN}`,
        },
        body: {
          jsonrpc: '2.0',
          id: 'b-send',
          method: 'SendMessage',
          params: {
            message: {
              messageId: randomUUID(),
              role: 'ROLE_USER',
              parts: [{ text: 'hello-bearer', mediaType: 'text/plain' }],
            },
          },
        },
      });
      assert.equal(sendRes.status, 200, sendRes.text);
      const taskId = sendRes.json?.result?.task?.id ?? sendRes.json?.result?.id;
      assert.ok(taskId, `Expected task id from bearer SendMessage, got ${sendRes.text}`);

      const getRes = await httpsRawRequest(`${serverWithBearer.url}/a2a`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          Authorization: `Bearer ${TOKEN}`,
        },
        body: {
          jsonrpc: '2.0',
          id: 'b-get',
          method: 'GetTask',
          params: { id: taskId },
        },
      });
      assert.equal(getRes.status, 200, getRes.text);
      assert.equal(getRes.json?.result?.id, taskId);

      // Rejected on ag.host/drivers
      const agRes = await httpsRawRequest(`${serverWithBearer.url}/a2a`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN,
          Authorization: `Bearer ${TOKEN}`,
        },
        body: {
          jsonrpc: '2.0',
          id: 'b-ag',
          method: 'ag.host/drivers',
          params: {},
        },
      });
      assert.ok(
        agRes.status === 403 || agRes.json?.error !== undefined,
        `Expected bearer rejection on ag.host/drivers, got ${agRes.status}: ${agRes.text}`,
      );
      assert.equal(agRes.json?.result, undefined);

      // Rejected on GetExtendedAgentCard
      const extRes = await httpsRawRequest(`${serverWithBearer.url}/a2a`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          'A2A-Extensions': AG_A2A_EXT.HOST_TELEMETRY,
          Authorization: `Bearer ${TOKEN}`,
        },
        body: {
          jsonrpc: '2.0',
          id: 'b-ext',
          method: 'GetExtendedAgentCard',
          params: {},
        },
      });
      assert.ok(
        extRes.status >= 400 || extRes.json?.error !== undefined,
        `Expected bearer rejection on GetExtendedAgentCard, got ${extRes.status}: ${extRes.text}`,
      );
      assert.equal(extRes.json?.result, undefined);

      // Rejected on legacy POST /rpc
      const rpcBody = JSON.stringify({ jsonrpc: '2.0', id: 'b-rpc', method: 'host/card', params: {} });
      const rpcRes = await httpsRawRequest(`${serverWithBearer.url}/rpc`, {
        method: 'POST',
        ca: ca.certPem,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TOKEN}`,
          ...signHttpPopHeaders({
            method: 'POST',
            pathAndQuery: '/rpc',
            targetHostId: hostKp.hostId,
            peerHostId: peerKp.hostId,
            privateKeyPem: peerKp.privateKeyPem,
            body: rpcBody,
          }),
        },
        body: rpcBody,
      });
      assert.equal(rpcRes.status, 401, rpcRes.text);
      assert.match(rpcRes.text, /mTLS client certificate rejected/i);
    } finally {
      await serverWithBearer.stop();
    }

    // With bearer_token disabled -> TLS handshake rejects uncertified callers
    const serverStrictMtls = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: serverCert.certPem,
      key: serverCert.keyPem,
      ca: ca.certPem,
      tlsMode: 'mtls',
      taskDbPath: join(dir, 'tasks-strict.sqlite'),
      inboundA2a: {
        enabled: true,
        publicAgentCard: false,
        authModes: ['fleet_pop_mtls'],
        skills: [],
      },
    });
    await serverStrictMtls.start();
    try {
      await assert.rejects(
        () =>
          httpsRawRequest(`${serverStrictMtls.url}/a2a`, {
            method: 'POST',
            ca: ca.certPem,
            headers: { 'Content-Type': 'application/json', 'A2A-Version': '1.0' },
            body: { jsonrpc: '2.0', id: '1', method: 'GetExtendedAgentCard', params: {} },
          }),
        (err) => {
          const msg = `${err?.code ?? ''} ${err?.message ?? ''}`;
          return /ECONNRESET|ERR_SSL|CERTIFICATE_REQUIRED|socket hang up|TLS/i.test(msg);
        },
        'Expected TLS handshake rejection when uncertified caller connects with bearer_token disabled',
      );
    } finally {
      await serverStrictMtls.stop();
      await daemon.stop();
    }
  });

  it('enforces X-AG-Lease on POST /a2a when requireLeaseHeader is true (rejects missing, expired, tampered; accepts valid)', async () => {
    const dir = makeTmpDir('ag-m6-lease-');
    const wsDir = makeTmpDir('ag-m6-lease-ws-');
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const selfCert = generateSelfSignedTlsCert({ commonName: '127.0.0.1', ipAddresses: ['127.0.0.1'] });

    const daemon = new HostDaemon({
      dataDir: dir,
      identity: { ...hostKp, displayName: 'lease-host' },
      policy: createDefaultHostPolicy(
        hostKp.hostId,
        [
          {
            id: 'ws-l',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        [
          {
            peerHostId: peerKp.hostId,
            label: 'lease-peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-l'],
          },
        ],
      ),
      driver: createMockDriver().driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const srv = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: selfCert.certPem,
      key: selfCert.keyPem,
      tlsMode: 'pinned-pop',
      requireLeaseHeader: true,
    });
    await srv.start();

    const callA2a = (leaseHeader) => {
      const body = JSON.stringify({ jsonrpc: '2.0', id: 'l-1', method: 'ag.host/drivers', params: {} });
      const pop = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostKp.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
        body,
      });
      return httpsRawRequest(`${srv.url}/a2a`, {
        method: 'POST',
        rejectUnauthorized: false,
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          'A2A-Extensions': AG_A2A_EXT.FLEET_ADMIN,
          ...pop,
          ...(leaseHeader !== undefined ? { 'X-AG-Lease': leaseHeader } : {}),
        },
        body,
      });
    };

    try {
      // Missing X-AG-Lease -> 401
      const missingRes = await callA2a(undefined);
      assert.equal(missingRes.status, 401, missingRes.text);

      // Expired X-AG-Lease -> 403
      const expiredLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: hostKp.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['ws-l'],
        maxMode: 'sandbox_auto',
        nowMs: Date.now() - 3600_000,
        ttlSec: 60,
      });
      const expiredRes = await callA2a(encodeLeaseB64u(expiredLease));
      assert.equal(expiredRes.status, 403, expiredRes.text);

      // Tampered X-AG-Lease -> 403
      const validLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: hostKp.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['ws-l'],
        maxMode: 'sandbox_auto',
        ttlSec: 3600,
      });
      const tamperedLease = { ...validLease, maxMode: 'turbo' };
      const tamperedRes = await callA2a(encodeLeaseB64u(tamperedLease));
      assert.equal(tamperedRes.status, 403, tamperedRes.text);

      // Valid X-AG-Lease -> 200
      const okRes = await callA2a(encodeLeaseB64u(validLease));
      assert.equal(okRes.status, 200, okRes.text);
      assert.ok(Array.isArray(okRes.json?.result?.drivers));
    } finally {
      await srv.stop();
      await daemon.stop();
    }
  });

  it('runs relay-wss-e2ee A2A v1.0 streaming (ag.events/subscribe & SendStreamingMessage) and MultiTransportAdapter failover preserving eventSeq continuity', async (t) => {
    const broker = await createMockRelayBroker();
    const hostDir = makeTmpDir('ag-m6-relay-');
    const wsDir = makeTmpDir('ag-m6-relay-ws-');
    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-m6-owner',
      email: 'owner@radux.example',
      emailVerified: true,
      hd: 'radux.example',
    };

    const { identity: hostIdObj } = initHostDataDir(hostDir, { displayName: 'relay-a2a-host' });
    const callerKp = generateEd25519KeyPair();
    const hostPolicy = {
      ...createDefaultHostPolicy(
        hostIdObj.hostId,
        [
          {
            id: 'ws-r',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder', 'none'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        [
          {
            peerHostId: callerKp.hostId,
            label: 'relay-caller',
            publicKeyPem: callerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-r'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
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
    saveHostAttestation(hostDir, broker.mintAttestation(hostIdObj, ownerPrincipal));

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: hostIdObj,
      policy: hostPolicy,
      driver: createMockDriver().driver,
      enableLocalAttachIpc: false,
    });
    let standaloneA2a = null;
    let connector = null;
    try {
      await daemon.start();
      standaloneA2a = new A2aServer({
        daemon,
        taskDbPath: ':memory:',
        restEnabled: true,
        grpcEnabled: false,
        config: {
          enabled: true,
          authModes: ['fleet_pop_mtls'],
          skills: [
            {
              id: 'echo',
              name: 'Echo',
              description: 'Echo',
              workspaceId: 'ws-r',
              isolationMode: 'folder',
              maxAllowedMode: 'sandbox_auto',
            },
          ],
        },
      });
      daemon.attachA2aServer(standaloneA2a);

      connector = new HostRelayConnector({
        daemon,
        enabled: true,
        brokerUrl: broker.origin,
        a2aServer: standaloneA2a,
      });
      await connector.start();

      const callerAtt = broker.mintAttestation(callerKp, ownerPrincipal);
      const lease = createCapabilityLease({
        issuerPublicKeyPem: callerKp.publicKeyPem,
        issuerPrivateKeyPem: callerKp.privateKeyPem,
        subjectHostId: hostIdObj.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['ws-r'],
        allowedIsolations: ['folder', 'none'],
        maxMode: 'sandbox_auto',
        ttlSec: 3600,
      });

      const makeRelayAdapter = () =>
        new RelayWssTransportAdapter({
          hostId: hostIdObj.hostId,
          publicKeyPem: hostIdObj.publicKeyPem,
          kind: 'relay-wss-e2ee',
          endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${hostIdObj.hostId}`,
          brokerUrl: broker.origin,
          localIdentity: callerKp,
          identityAttestation: callerAtt,
          trustedBrokers: broker.trustedBrokerKeys(),
        });

      await t.test('negotiates A2A v1.0, invokes session/list + ag.* + streaming over relay-wss-e2ee', async () => {
        const relayAdapter = makeRelayAdapter();
        try {
          await relayAdapter.connect();
          assert.equal(relayAdapter.isUsingA2a(), true, 'Expected RelayWssTransportAdapter to negotiate A2A v1.0');
          const verifiedCard = relayAdapter.getVerifiedAgentCard();
          assert.ok(verifiedCard, 'Expected verified AgentCard on relay adapter');
          const check = await verifyFleetAgentCard(verifiedCard, hostIdObj.publicKeyPem, hostIdObj.hostId);
          assert.equal(check.valid, true, check.reason);

          // Use RelayJsonRpcA2aTransport with defaultLease so we exercise session/create + session/message +
          // streaming end-to-end independently of the top-level req.lease forwarding bug verified below.
          const relayTransport = new RelayJsonRpcA2aTransport(relayAdapter, { lease });
          const relayFleetClient = new A2aFleetClient({
            targetHostId: hostIdObj.hostId,
            expectedPublicKeyPem: hostIdObj.publicKeyPem,
            relayTransport,
            lease,
          });
          await relayFleetClient.connectAndVerifyCard({
            expectedPublicKeyPem: hostIdObj.publicKeyPem,
            expectedHostId: hostIdObj.hostId,
            skipSameOriginCheck: true,
          });

          const created = await relayFleetClient.invokeLegacyMapped(
            'session/create',
            {
              workspaceId: 'ws-r',
              isolationMode: 'folder',
              callerMode: 'sandbox_auto',
              requestedMode: 'sandbox_auto',
              prompt: 'relay-hello-1',
              origin: { hostId: callerKp.hostId, depth: 0, onComplete: 'notify_origin' },
            },
            { lease, requestId: randomUUID() },
          );
          const sessionId = created.session.sessionId;
          assert.ok(sessionId);

          const msgRes = await relayFleetClient.invokeLegacyMapped(
            'session/message',
            { sessionId, message: 'relay-hello-2' },
            { lease, requestId: randomUUID() },
          );
          assert.ok(msgRes.turnId);

          const listRes = await relayAdapter.invoke({
            method: 'session/list',
            params: {},
            requestId: randomUUID(),
          });
          assert.ok(listRes.sessions.some((s) => s.sessionId === sessionId));

          const driversRes = await relayAdapter.invoke({
            method: 'host/drivers',
            params: {},
            requestId: randomUUID(),
          });
          assert.ok(Array.isArray(driversRes.drivers));

          // Streaming: SendStreamingMessage (verifies rpc_stream_chunk + rpc_stream_end)
          const streamChunks = [];
          for await (const chunk of relayTransport.sendMessageStream({
            tenant: '',
            message: {
              messageId: randomUUID(),
              contextId: '',
              taskId: '',
              role: Role.ROLE_USER,
              parts: [{ content: { $case: 'text', value: 'stream-over-relay' }, filename: '', mediaType: 'text/plain' }],
              extensions: [],
              referenceTaskIds: [],
            },
          })) {
            streamChunks.push(chunk);
          }
          assert.ok(streamChunks.length >= 1, 'Expected >= 1 streamed chunk from SendStreamingMessage over relay');

          // Streaming extension: ag.events/subscribe via A2aFleetClient.streamExtension
          // Use a lease-free RelayJsonRpcA2aTransport here because HostRelayConnector.#handleRpcRequest
          // currently copies msg.lease into rpcParams.lease before calling a2aServer.handleJsonRpc
          // (causing .strict() Zod validation to reject ag.* extensions with unrecognized key "lease").
          const streamOnlyClient = new A2aFleetClient({
            targetHostId: hostIdObj.hostId,
            expectedPublicKeyPem: hostIdObj.publicKeyPem,
            relayTransport: new RelayJsonRpcA2aTransport(relayAdapter),
          });
          const abortCtrl = new AbortController();
          const receivedSubEvents = [];
          const streamTask = (async () => {
            try {
              for await (const item of streamOnlyClient.streamExtension(
                'ag.events/subscribe',
                { afterEventSeq: 0 },
                { signal: abortCtrl.signal },
              )) {
                if (item?.envelope) receivedSubEvents.push(item.envelope);
                if (receivedSubEvents.length >= 2) {
                  abortCtrl.abort();
                  break;
                }
              }
            } catch (err) {
              if (err?.name !== 'AbortError') throw err;
            }
          })();
          await Promise.race([
            waitFor(() => receivedSubEvents.length >= 2, 5_000, 'ag.events/subscribe chunks over relay'),
            streamTask,
          ]);
          await streamTask;
          assert.ok(receivedSubEvents.length >= 2, 'Expected >= 2 streamed events from ag.events/subscribe');
          assert.ok(receivedSubEvents.every((e) => typeof e.eventSeq === 'number'));
        } finally {
          await relayAdapter.disconnect();
        }
      });

      await t.test('fails over MultiTransportAdapter from primary HttpsMtlsTransportAdapter to RelayWssTransportAdapter preserving eventSeq continuity', async () => {
        const selfCert = generateSelfSignedTlsCert({ commonName: '127.0.0.1', ipAddresses: ['127.0.0.1'] });
        const httpsServer = createHostHttpsServer({
          daemon,
          host: '127.0.0.1',
          port: 0,
          cert: selfCert.certPem,
          key: selfCert.keyPem,
          tlsMode: 'pinned-pop',
          a2aServer: standaloneA2a,
        });
        await httpsServer.start();

        let multi;
        const httpsAdapter = new HttpsMtlsTransportAdapter({
          hostId: hostIdObj.hostId,
          publicKeyPem: hostIdObj.publicKeyPem,
          kind: 'https-mtls',
          endpoint: httpsServer.url,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: selfCert.certFingerprintSha256,
          localIdentity: callerKp,
          onTransportDrop: (reason) => multi?.notifyTransportDrop(0, reason),
        });
        const relayFailoverAdapter = makeRelayAdapter();
        const failovers = [];
        multi = new MultiTransportAdapter([httpsAdapter, relayFailoverAdapter], {
          preserveOrder: true,
          retryThreshold: 1,
          failbackProbeIntervalMs: 0,
          onFailover: (ev) => failovers.push(ev),
        });

        const seenSeqs = [];
        const seenEvents = [];
        try {
          await multi.connect();
          assert.equal(multi.getActiveTransportKind(), 'https-mtls');
          const unsub = await multi.subscribeEvents(0, (ev) => {
            seenSeqs.push(ev.eventSeq);
            seenEvents.push(ev);
          });

          const s1 = await multi.invoke({
            method: 'session/create',
            params: {
              workspaceId: 'ws-r',
              isolationMode: 'folder',
              callerMode: 'sandbox_auto',
              requestedMode: 'sandbox_auto',
              prompt: 'before-failover',
              origin: { hostId: callerKp.hostId, depth: 0, onComplete: 'notify_origin' },
            },
            lease,
            requestId: randomUUID(),
          });
          await waitFor(
            () => seenEvents.some((e) => e.type === 'turn.completed' && e.sessionId === s1.session.sessionId),
            5_000,
            'pre-failover turn.completed',
          );
          const countBefore = seenSeqs.length;

          // Drop primary HTTPS server and trigger failover
          await httpsServer.stop();
          await waitFor(() => multi.getActiveTransportKind() === 'relay-wss-e2ee', 3_000, 'failover to relay-wss-e2ee').catch(
            async () => {
              await multi.invoke({ method: 'host/drivers', params: {}, requestId: randomUUID() });
            },
          );
          assert.equal(multi.getActiveTransportKind(), 'relay-wss-e2ee');
          assert.ok(failovers.length >= 1, 'Expected onFailover callback');

          // Emit a post-failover turn on the daemon (using RelayJsonRpcA2aTransport with defaultLease
          // so failover eventSeq continuity is verified independently of RelayWssTransportAdapter's req.lease bug).
          const postTransport = new RelayJsonRpcA2aTransport(relayFailoverAdapter, { lease });
          const postClient = new A2aFleetClient({
            targetHostId: hostIdObj.hostId,
            expectedPublicKeyPem: hostIdObj.publicKeyPem,
            relayTransport: postTransport,
            lease,
          });
          await postClient.connectAndVerifyCard({
            expectedPublicKeyPem: hostIdObj.publicKeyPem,
            expectedHostId: hostIdObj.hostId,
            skipSameOriginCheck: true,
          });
          const postMsg = await postClient.invokeLegacyMapped(
            'session/message',
            { sessionId: s1.session.sessionId, message: 'after-failover' },
            { lease, requestId: randomUUID() },
          );
          await waitFor(
            () => seenEvents.some((e) => e.type === 'turn.completed' && e.turnId === postMsg.turnId),
            5_000,
            'post-failover turn.completed',
          );
          assert.ok(seenSeqs.length > countBefore, 'Expected post-failover events delivered over relay');
          for (let i = 1; i < seenSeqs.length; i += 1) {
            assert.ok(
              seenSeqs[i] > seenSeqs[i - 1],
              `Expected strictly increasing eventSeq across failover (no duplicates): ${JSON.stringify(seenSeqs)}`,
            );
          }
          unsub();
        } finally {
          await multi.disconnect();
          await httpsServer.stop();
        }
      });

      await t.test('forwards top-level CapabilityLease on RelayWssTransportAdapter.invoke(session/create & session/message)', async () => {
        const relayAdapter = makeRelayAdapter();
        try {
          await relayAdapter.connect();
          assert.equal(relayAdapter.isUsingA2a(), true);
          const created = await relayAdapter.invoke({
            method: 'session/create',
            params: {
              workspaceId: 'ws-r',
              isolationMode: 'folder',
              callerMode: 'sandbox_auto',
              requestedMode: 'sandbox_auto',
              prompt: 'top-level-lease-create',
              origin: { hostId: callerKp.hostId, depth: 0, onComplete: 'notify_origin' },
            },
            lease,
            requestId: randomUUID(),
          });
          assert.ok(created.session.sessionId);
          const sent = await relayAdapter.invoke({
            method: 'session/message',
            params: { sessionId: created.session.sessionId, message: 'top-level-lease-msg' },
            lease,
            requestId: randomUUID(),
          });
          assert.ok(sent.turnId);
        } finally {
          await relayAdapter.disconnect();
        }
      });
    } finally {
      if (connector) await connector.stop();
      daemon.attachA2aServer(null);
      if (standaloneA2a) await standaloneA2a.close();
      await daemon.stop();
      await broker.close();
    }
  });

  it('enforces Phase 2 strict rejection: /rpc 404, legacy relay rpc_req -32601, and zero fallback on HTTPS/relay connect()', async () => {
    const callerKp = generateEd25519KeyPair();
    const broker = await createMockRelayBroker();
    const ownerPrincipal = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'sub-m6-phase2-strict',
      email: 'phase2-strict@radux.example',
      emailVerified: true,
    };
    const callerAtt = broker.mintAttestation(callerKp, ownerPrincipal);

    // (a) & (b) Live HostHttpsServer + HostRelayConnector rejecting legacy /rpc and non-A2A rpc_req
    const hostDir = makeTmpDir('ag-m6-p2-strict-');
    const { identity: liveHostId } = initHostDataDir(hostDir, { displayName: 'p2-strict-host' });
    const livePolicy = {
      ...createDefaultHostPolicy(liveHostId.hostId, [], [
        {
          peerHostId: callerKp.hostId,
          label: 'p2-caller',
          publicKeyPem: callerKp.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
        },
      ]),
      maxAllowedMode: 'sandbox_auto',
      enrollment: {
        enabled: true,
        ownerIdentity: ownerPrincipal,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: broker.trustedBrokerKeys(),
      },
    };
    saveHostPolicy(join(hostDir, 'host-policy.json'), livePolicy);
    saveHostAttestation(hostDir, broker.mintAttestation(liveHostId, ownerPrincipal));

    const liveCert = generateSelfSignedTlsCert({ commonName: '127.0.0.1', ipAddresses: ['127.0.0.1'] });
    const liveDaemon = new HostDaemon({
      dataDir: hostDir,
      identity: liveHostId,
      policy: livePolicy,
      driver: createMockDriver().driver,
      enableLocalAttachIpc: false,
    });
    let liveHttps = null;
    let liveConnector = null;
    let liveRelayAdapter = null;
    try {
      await liveDaemon.start();
      liveHttps = createHostHttpsServer({
        daemon: liveDaemon,
        host: '127.0.0.1',
        port: 0,
        cert: liveCert.certPem,
        key: liveCert.keyPem,
        tlsMode: 'pinned-pop',
        taskDbPath: ':memory:',
      });
      liveDaemon.attachA2aServer(liveHttps.a2aServer);
      await liveHttps.start();

      // (a) Authenticated POST /rpc and GET /rpc MUST return 404
      const postRpcBody = JSON.stringify({ jsonrpc: '2.0', id: 'p2-post-rpc', method: 'host/card', params: {} });
      const postRpcRes = await httpsRawRequest(`${liveHttps.url}/rpc`, {
        method: 'POST',
        rejectUnauthorized: false,
        headers: {
          'Content-Type': 'application/json',
          ...signHttpPopHeaders({
            method: 'POST',
            pathAndQuery: '/rpc',
            targetHostId: liveHostId.hostId,
            peerHostId: callerKp.hostId,
            privateKeyPem: callerKp.privateKeyPem,
            body: postRpcBody,
          }),
        },
        body: postRpcBody,
      });
      assert.equal(postRpcRes.status, 404, `Expected 404 on authenticated POST /rpc, got ${postRpcRes.status}: ${postRpcRes.text}`);

      const getRpcRes = await httpsRawRequest(`${liveHttps.url}/rpc`, {
        method: 'GET',
        rejectUnauthorized: false,
        headers: {
          ...signHttpPopHeaders({
            method: 'GET',
            pathAndQuery: '/rpc',
            targetHostId: liveHostId.hostId,
            peerHostId: callerKp.hostId,
            privateKeyPem: callerKp.privateKeyPem,
            body: '',
          }),
        },
      });
      assert.equal(getRpcRes.status, 404, `Expected 404 on authenticated GET /rpc, got ${getRpcRes.status}: ${getRpcRes.text}`);

      // (b) Legacy non-A2A rpc_req (host/card) over E2EE relay MUST return -32601 on HostRelayConnector
      liveConnector = new HostRelayConnector({
        daemon: liveDaemon,
        enabled: true,
        brokerUrl: broker.origin,
      });
      await liveConnector.start();

      liveRelayAdapter = new RelayWssTransportAdapter({
        hostId: liveHostId.hostId,
        publicKeyPem: liveHostId.publicKeyPem,
        kind: 'relay-wss-e2ee',
        endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${liveHostId.hostId}`,
        brokerUrl: broker.origin,
        localIdentity: callerKp,
        identityAttestation: callerAtt,
        trustedBrokers: broker.trustedBrokerKeys(),
      });
      await liveRelayAdapter.connect();
      assert.equal(liveRelayAdapter.isUsingA2a(), true);
      await assert.rejects(
        () => liveRelayAdapter.sendA2aRequest('host/card', {}),
        (err) => err?.code === -32601 && /Method not found/i.test(String(err?.message ?? '')),
      );
    } finally {
      if (liveRelayAdapter) await liveRelayAdapter.disconnect();
      if (liveConnector) await liveConnector.stop();
      liveDaemon.attachA2aServer(null);
      if (liveHttps) await liveHttps.stop();
      await liveDaemon.stop();
    }

    // (c) HttpsMtlsTransportAdapter.connect() fails closed when mock peer returns 404 on POST /a2a (and NEVER calls POST /rpc)
    const peerKp = generateEd25519KeyPair();
    const selfCert = generateSelfSignedTlsCert({ commonName: '127.0.0.1', ipAddresses: ['127.0.0.1'] });
    let a2aCalls = 0;
    const legacyCalls = [];
    let legacyUrl = '';

    const legacyHttps = https.createServer(
      { cert: selfCert.certPem, key: selfCert.keyPem, minVersion: 'TLSv1.3' },
      (req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const url = new URL(req.url || '/', legacyUrl);
          if (req.method === 'POST' && url.pathname === '/a2a') {
            a2aCalls += 1;
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Not Found: /a2a' }));
            return;
          }
          if (req.method === 'POST' && url.pathname === '/rpc') {
            const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            legacyCalls.push(rpc.method);
            const card = makeSampleSignedHostCard(peerKp, 'legacy-v5-host', '5.1.0', legacyUrl);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: card }));
            return;
          }
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Not Found' }));
        });
      },
    );
    await new Promise((r) => legacyHttps.listen(0, '127.0.0.1', r));
    legacyUrl = `https://127.0.0.1:${legacyHttps.address().port}`;

    const httpsAdapter = new HttpsMtlsTransportAdapter({
      hostId: peerKp.hostId,
      publicKeyPem: peerKp.publicKeyPem,
      kind: 'https-mtls',
      endpoint: legacyUrl,
      tlsMode: 'pinned-pop',
      certFingerprintSha256: selfCert.certFingerprintSha256,
      localIdentity: callerKp,
    });
    try {
      await assert.rejects(() => httpsAdapter.connect(), /404|Not Found|A2A|AgentCard/i);
      assert.ok(a2aCalls >= 1, 'Expected connect() to probe POST /a2a');
      assert.deepEqual(legacyCalls, [], 'Phase 2 connect() MUST NOT fall back to POST /rpc');
    } finally {
      await httpsAdapter.disconnect();
      legacyHttps.closeAllConnections?.();
      await new Promise((r) => legacyHttps.close(r));
    }

    // (d) RelayWssTransportAdapter.connect() fails closed when mock relay peer returns -32601 on GetExtendedAgentCard
    const relayHostKp = generateEd25519KeyPair();
    const hostAtt = broker.mintAttestation(relayHostKp, ownerPrincipal);
    const ticketBody = JSON.stringify({
      attestation: hostAtt,
      targetHostId: relayHostKp.hostId,
      role: 'host',
    });
    const ticketRes = await fetch(`${broker.origin}/v1/relay/ticket`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...signHttpPopHeaders({
          method: 'POST',
          pathAndQuery: '/v1/relay/ticket',
          targetHostId: broker.origin,
          peerHostId: relayHostKp.hostId,
          privateKeyPem: relayHostKp.privateKeyPem,
          body: ticketBody,
        }),
      },
      body: ticketBody,
    }).then((r) => r.json());

    const hostWs = new globalThis.WebSocket(ticketRes.wsUrl);
    hostWs.binaryType = 'arraybuffer';
    await new Promise((resolve, reject) => {
      hostWs.addEventListener('open', resolve, { once: true });
      hostWs.addEventListener('error', () => reject(new Error('hostWs open failed')), { once: true });
    });

    const relayLegacyMethods = [];
    const hostSessions = new Map();
    hostWs.addEventListener('message', (ev) => {
      if (typeof ev.data === 'string') return;
      const frame = decodeRelayFrame(new Uint8Array(ev.data));
      const cidHex = connIdToHex(frame.connId);
      if (frame.kind === RelayFrameKind.Handshake) {
        const hello = decodeHandshakeFrame(frame);
        const hs = acceptClientHelloAndCreateServerHello({
          connId: frame.connId,
          clientHello: hello,
          hostId: relayHostKp.hostId,
          hostPublicKeyPem: relayHostKp.publicKeyPem,
          hostPrivateKeyPem: relayHostKp.privateKeyPem,
        });
        hostSessions.set(cidHex, { cipher: hs.cipherState, transcriptHash: hs.transcriptHash, callerPub: hello.callerPublicKeyPem, done: false });
        hostWs.send(encodeHandshakeFrame(frame.connId, hs.serverHello));
        return;
      }
      if (frame.kind === RelayFrameKind.EncryptedData) {
        const sess = hostSessions.get(cidHex);
        if (!sess) return;
        const msg = sess.cipher.decryptJson(frame);
        if (!sess.done && msg.t === 'client_finish') {
          assert.equal(verifyClientFinish({ transcriptHash: sess.transcriptHash, callerPublicKeyPem: sess.callerPub, clientFinish: msg.finish }), true);
          sess.done = true;
          hostWs.send(
            sess.cipher.encryptJson({
              t: 'host_card',
              card: makeSampleSignedHostCard(relayHostKp, 'legacy-relay-v5', '5.1.0'),
            }),
          );
          return;
        }
        if (msg.t === 'rpc_req') {
          relayLegacyMethods.push(msg.method);
          hostWs.send(
            sess.cipher.encryptJson({
              t: 'rpc_res',
              id: msg.id,
              error: { code: -32601, message: `Method not found: ${msg.method}` },
            }),
          );
        }
      }
    });

    const relayAdapter = new RelayWssTransportAdapter({
      hostId: relayHostKp.hostId,
      publicKeyPem: relayHostKp.publicKeyPem,
      kind: 'relay-wss-e2ee',
      endpoint: `${broker.wsOrigin}/v1/relay/ws?hostId=${relayHostKp.hostId}`,
      brokerUrl: broker.origin,
      localIdentity: callerKp,
      identityAttestation: callerAtt,
      trustedBrokers: broker.trustedBrokerKeys(),
    });
    try {
      await assert.rejects(() => relayAdapter.connect(), /Method not found|-32601|A2A|AgentCard/i);
      assert.deepEqual(relayLegacyMethods, ['GetExtendedAgentCard']);
    } finally {
      await relayAdapter.disconnect();
      hostWs.close(1000, 'Done');
      for (const s of hostSessions.values()) s.cipher.destroy();
      await broker.close();
    }
  });

  it('runs host a2a-card CLI (--json) and serves GetExtendedAgentCard from standalone relay-only A2aServer over LocalHostAttachClient', async () => {
    const tmpDir = makeTmpDir('ag-m6-cli-standalone-');
    const { identity, policy } = initHostDataDir(tmpDir, { displayName: 'cli-card-host' });

    let stdout = '';
    let stderr = '';
    const exitCode = await runHostDaemonCli(['a2a-card', '--data-dir', tmpDir, '--json'], {
      stdout: { write: (chunk) => { stdout += chunk; } },
      stderr: { write: (chunk) => { stderr += chunk; } },
      env: { ...process.env, ANTIGRAVITY_REMOTE_CONFIG_DIR: tmpDir },
      isTTY: false,
    });
    assert.equal(exitCode, 0, stderr);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.signed, true);
    assert.ok(parsed.agentCard);
    const cliVerify = await verifyFleetAgentCard(parsed.agentCard, identity.publicKeyPem, identity.hostId);
    assert.equal(cliVerify.valid, true, cliVerify.reason);
    assert.equal(cliVerify.kid, identity.hostId);

    // Standalone A2aServer (no HostHttpsServer) attached directly to HostDaemon + LocalHostAttachClient
    const daemon = new HostDaemon({
      dataDir: tmpDir,
      identity,
      policy,
      driver: createMockDriver().driver,
      enableLocalAttachIpc: true,
    });
    await daemon.start();
    const standalone = new A2aServer({
      daemon,
      taskDbPath: ':memory:',
      restEnabled: false,
      grpcEnabled: false,
    });
    daemon.attachA2aServer(standalone);

    const attachClient = new LocalHostAttachClient(tmpDir, () => {}, {
      expectedPublicKeyPem: identity.publicKeyPem,
      timeoutMs: 5_000,
    });
    try {
      const ok = await attachClient.connect();
      assert.equal(ok, true, 'Expected LocalHostAttachClient to connect to standalone HostDaemon');
      assert.equal(attachClient.isUsingA2a(), true, 'Expected LocalHostAttachClient to negotiate A2A v1.0');
      const cached = attachClient.getVerifiedAgentCard();
      assert.ok(cached, 'Expected verified AgentCard from attachClient');
      const directCard = await attachClient.sendA2aRequest('GetExtendedAgentCard', { tenant: '' });
      const verifyDirect = await verifyFleetAgentCard(directCard, identity.publicKeyPem, identity.hostId);
      assert.equal(verifyDirect.valid, true, verifyDirect.reason);
      assert.equal(verifyDirect.kid, identity.hostId);
    } finally {
      attachClient.close();
      daemon.attachA2aServer(null);
      await standalone.close();
      await daemon.stop();
    }
  });
});
