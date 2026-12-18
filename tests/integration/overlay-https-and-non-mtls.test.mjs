import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign as cryptoSign, X509Certificate } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer, request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AG_A2A_EXT,
  createCapabilityLease,
  createPairingToken,
  encodePairingToken,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  signFleetAgentCardJson,
  signHttpPopHeaders,
} from '../../packages/protocol/dist/index.js';
import { AgyAcpDriver } from '../../packages/drivers/dist/index.js';
import {
  createHostHttpsServer,
  createUnrestrictedTurboHostPolicy,
  ensureOverlaySelfSignedCert,
  HostDaemon,
  initHostDataDir,
  OverlayWhoisVerifier,
} from '../../packages/host-daemon/dist/index.js';
import {
  clearOverlayProbeCache,
  HttpsMtlsTransportAdapter,
  MultiTransportAdapter,
  OverlayHttpsTransportAdapter,
  OverlayUnavailableError,
} from '../../packages/transport/dist/index.js';
import { LocalHubService, LocalHubStore } from '../../packages/local-hub/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const d of tempDirs) {
    rmSync(d, { recursive: true, force: true });
  }
});

const MOCK_ACP_SCRIPT = `
import { createInterface } from 'node:readline';
let sessSeq = 0;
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
        agentInfo: { name: 'mock-overlay-acp', version: '1.0.0' },
        agentCapabilities: { loadSession: true, modes: [{ id: 'default', name: 'Default' }] },
      },
    });
    return;
  }
  if (method === 'session/new') {
    send({
      jsonrpc: '2.0',
      id,
      result: { sessionId: 'acp-' + (++sessSeq), modes: { availableModes: [{ id: 'default', name: 'Default' }] } },
    });
    return;
  }
  if (method === 'session/prompt') {
    const text = Array.isArray(params.prompt)
      ? params.prompt.map((b) => b.text || '').join('\\n')
      : String(params.prompt || '');
    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId: params.sessionId,
        turnId: params.turnId || 't-1',
        update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'ACK:' + text } },
      },
    });
    send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
  }
});
`;

// ---------------------------------------------------------------------------
// Pure-Node X.509 v3 ECDSA P-256 CA + Leaf Cert Helper (for system-ca-pop / mtls tests)
// ---------------------------------------------------------------------------

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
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
const derBitString = (buf) => derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
const derOctet = (buf) => derTag(0x04, buf);
const derUtf8 = (str) => derTag(0x0c, Buffer.from(str, 'utf8'));
const derOid = (oid) => {
  const p = oid.split('.').map(Number);
  const out = [p[0] * 40 + p[1]];
  for (let i = 2; i < p.length; i++) {
    let v = p[i];
    const enc = [v & 0x7f];
    v >>= 7;
    while (v > 0) { enc.unshift((v & 0x7f) | 0x80); v >>= 7; }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
};
const derUtc = (d) => {
  const pad = (x) => String(x).padStart(2, '0');
  return derTag(
    0x17,
    Buffer.from(
      `${pad(d.getUTCFullYear() % 100)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`,
      'ascii',
    ),
  );
};
const derName = (cn) => derSeq([derSet([derSeq([derOid('2.5.4.3'), derUtf8(cn)])])]);
const derToPem = (der, label) =>
  `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

function createTestCert({ cn, issuerCn, issuerKey, serial, isCa, sanLoopback }) {
  const kp = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = kp.publicKey.export({ type: 'spki', format: 'der' });
  const algId = derSeq([derOid('1.2.840.10045.4.3.2')]);
  const now = new Date();
  const exts = [];
  if (isCa) {
    exts.push(derSeq([derOid('2.5.29.19'), Buffer.from([0x01, 0x01, 0xff]), derOctet(derSeq([Buffer.from([0x01, 0x01, 0xff])]))]));
    exts.push(derSeq([derOid('2.5.29.15'), Buffer.from([0x01, 0x01, 0xff]), derOctet(derTag(0x03, Buffer.from([0x01, 0x06])))]));
  } else {
    exts.push(derSeq([derOid('2.5.29.19'), derOctet(derSeq([]))]));
  }
  if (sanLoopback) {
    exts.push(
      derSeq([
        derOid('2.5.29.17'),
        derOctet(derSeq([derCtx(2, Buffer.from('localhost', 'ascii'), false), derCtx(7, Buffer.from([127, 0, 0, 1]), false)])),
      ]),
    );
  }
  const tbs = derSeq([
    derCtx(0, derInt(2)),
    derInt(serial),
    algId,
    derName(issuerCn ?? cn),
    derSeq([derUtc(new Date(now.getTime() - 60_000)), derUtc(new Date(now.getTime() + 86_400_000))]),
    derName(cn),
    spki,
    derCtx(3, derSeq(exts)),
  ]);
  const sig = cryptoSign('sha256', tbs, issuerKey ?? kp.privateKey);
  const certPem = derToPem(derSeq([tbs, algId, derBitString(sig)]), 'CERTIFICATE');
  const keyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const fp256 = new X509Certificate(certPem).fingerprint256.replace(/:/g, '').toLowerCase();
  return { certPem, keyPem, privateKey: kp.privateKey, fp256 };
}

function makeMockSocketPath(tag) {
  const id = randomBytes(6).toString('hex');
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\ag-int-${tag}-${process.pid}-${id}`;
  }
  const dir = makeTmpDir(`ag-int-sock-${tag}-`);
  return join(dir, 'tailscaled.sock');
}

async function startMockLocalApi(getState) {
  const socketPath = makeMockSocketPath('localapi');
  const server = createHttpServer((req, res) => {
    const u = new URL(req.url, 'http://local-tailscaled.sock');
    const state = getState();
    if (u.pathname === '/localapi/v0/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(state.status));
      return;
    }
    if (u.pathname === '/localapi/v0/whois') {
      if (!state.whois) {
        res.writeHead(404);
        res.end('not found');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(state.whois));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(socketPath, () => {
      server.removeListener('error', rejectPromise);
      resolvePromise();
    });
  });
  return {
    socketPath,
    async close() {
      await new Promise((r) => server.close(() => r()));
    },
  };
}

function rawHttpsRequest({ url, method, headers = {}, body, rejectUnauthorized = false, ca }) {
  const u = new URL(url);
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpsRequest(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: Number(u.port),
        path: `${u.pathname}${u.search}`,
        method,
        headers,
        minVersion: 'TLSv1.3',
        rejectUnauthorized,
        ...(ca ? { ca } : {}),
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolvePromise({
            statusCode: res.statusCode ?? 500,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', rejectPromise);
    if (body) req.write(body);
    req.end();
  });
}

function makeGitRepo(prefix) {
  const dir = makeTmpDir(prefix);
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['config', 'user.email', 'test@example.local'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  writeFileSync(join(dir, 'README.md'), '# Overlay Test Repo\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  return dir;
}

describe('Plan 3 Integration: overlay-https, Non-mTLS TLS Modes, Brokerless /whois & Failover', () => {
  it('supports BOTH pinned-pop and system-ca-pop non-mTLS HTTP 200 on host/card & GET /events while ignoring defaultCertsDir/ca.crt', async () => {
    clearOverlayProbeCache();
    const hostDataDir = makeTmpDir('ag-overlay-tls-host-');
    const repoDir = makeGitRepo('ag-overlay-tls-repo-');
    const decoyFleetCertsDir = makeTmpDir('ag-decoy-fleet-certs-');
    const acmeDir = makeTmpDir('ag-acme-certs-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_ACP_SCRIPT, 'utf8');

    // Decoy Fleet CA sitting in defaultCertsDir/ca.crt (MUST be ignored by pinned-pop & system-ca-pop!)
    const decoyCa = createTestCert({ cn: 'Decoy-Fleet-CA', serial: 1001, isCa: true });
    const decoyClient = createTestCert({
      cn: 'decoy-client',
      issuerCn: 'Decoy-Fleet-CA',
      issuerKey: decoyCa.privateKey,
      serial: 1002,
      isCa: false,
    });
    writeFileSync(join(decoyFleetCertsDir, 'ca.crt'), decoyCa.certPem, 'utf8');
    writeFileSync(join(decoyFleetCertsDir, 'client.crt'), decoyClient.certPem, 'utf8');
    writeFileSync(join(decoyFleetCertsDir, 'client.key'), decoyClient.keyPem, 'utf8');

    // Separate "public ACME / tailscale cert" CA & server leaf for system-ca-pop
    const acmeCa = createTestCert({ cn: 'Simulated-Public-ACME-CA', serial: 2001, isCa: true });
    const acmeServer = createTestCert({
      cn: 'localhost',
      issuerCn: 'Simulated-Public-ACME-CA',
      issuerKey: acmeCa.privateKey,
      serial: 2002,
      isCa: false,
      sanLoopback: true,
    });
    const acmeCaPath = join(acmeDir, 'acme-root.crt');
    writeFileSync(acmeCaPath, acmeCa.certPem, 'utf8');

    const peerKp = generateEd25519KeyPair();
    const { identity: hostIdentity } = initHostDataDir(hostDataDir, { displayName: 'overlay-tls-host' });
    const policy = {
      ...createUnrestrictedTurboHostPolicy(hostIdentity.hostId),
      workspaces: [
        {
          id: 'overlay-repo',
          rootPath: repoDir,
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['folder', 'worktree'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
      trustedPeers: [
        {
          peerHostId: peerKp.hostId,
          label: 'trusted-overlay-peer',
          publicKeyPem: peerKp.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
        },
      ],
    };

    const driver = new AgyAcpDriver({ agyBinary: process.execPath, extraArgs: [mockAcpPath] });
    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const mockLocalApi = await startMockLocalApi(() => ({
      status: {
        BackendState: 'Running',
        Self: { ID: 'n-client', HostName: 'client', DNSName: 'client.tailnet.internal.', TailscaleIPs: ['100.64.0.99'], Online: true },
        Peer: {
          'nodekey:srv': {
            ID: 'n-overlay-srv',
            HostName: 'overlay-tls-host',
            DNSName: 'localhost.',
            TailscaleIPs: ['100.64.0.10'],
            Online: true,
            Tags: ['tag:ag-host'],
          },
        },
      },
    }));

    // 1. Auto-generated self-signed ECDSA P-256 cert -> tlsMode: 'pinned-pop'
    const selfCert = ensureOverlaySelfSignedCert(hostDataDir, { commonName: 'localhost' });
    const pinnedServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: selfCert.certPem,
      key: selfCert.keyPem,
      tlsMode: 'pinned-pop',
    });

    // 2. Public/ACME cert -> tlsMode: 'system-ca-pop'
    const sysCaServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: acmeServer.certPem,
      key: acmeServer.keyPem,
      tlsMode: 'system-ca-pop',
    });

    try {
      const pinnedAddr = await pinnedServer.start();
      const pinnedEndpoint = `https://127.0.0.1:${pinnedAddr.port}`;
      assert.equal(pinnedServer.tlsMode, 'pinned-pop');

      // Connect in pinned-pop EVEN WITH unrelated decoy Fleet ca.crt sitting in defaultCertsDir!
      const pinnedAdapter = new OverlayHttpsTransportAdapter(
        {
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'overlay-https',
          endpoint: pinnedEndpoint,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: selfCert.certFingerprintSha256,
          overlayNodeStableId: 'n-overlay-srv',
          defaultCertsDir: decoyFleetCertsDir,
          localIdentity: peerKp,
        },
        { socketPath: mockLocalApi.socketPath, bypassCache: true },
      );

      const pinnedCard = await pinnedAdapter.connect();
      assert.equal(pinnedCard.hostId, hostIdentity.hostId);

      // Verify SSE GET /events works with Ed25519 PoP (no X-AG-Lease!) + Last-Event-ID replay
      const pinnedEvents = [];
      const unsubPinned = await pinnedAdapter.subscribeEvents(0, (ev) => pinnedEvents.push(ev));

      const lease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: hostIdentity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['overlay-repo'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        ttlSec: 3600,
      });
      await pinnedAdapter.invoke({
        method: 'session/create',
        requestId: 'req-pinned-1',
        lease,
        params: {
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'overlay-repo',
          isolationMode: 'folder',
          prompt: 'HELLO_PINNED_POP',
          origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
        },
      });

      const deadline = Date.now() + 4000;
      while (Date.now() < deadline && !pinnedEvents.some((e) => e.type === 'turn.completed')) {
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.ok(pinnedEvents.some((e) => e.type === 'turn.completed'), 'Expected SSE turn.completed over pinned-pop');

      // Legacy GET /events is removed (returns 404 for authenticated peers)
      const legacyEventsPop = signHttpPopHeaders({
        method: 'GET',
        pathAndQuery: '/events',
        targetHostId: hostIdentity.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
      });
      const legacyEventsRes = await rawHttpsRequest({
        url: `${pinnedEndpoint}/events`,
        method: 'GET',
        headers: { Accept: 'text/event-stream', ...legacyEventsPop },
      });
      assert.equal(legacyEventsRes.statusCode, 404);

      // Security checks on POST /a2a ag.events/subscribe: unauthenticated -> 401/404, tampered sig -> 403, replayed nonce -> 401
      const subBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 'sec-ev-sub',
        method: 'ag.events/subscribe',
        params: { afterEventSeq: 0 },
      });
      const subHeaders = {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
        'A2A-Version': '1.0',
        'A2A-Extensions': AG_A2A_EXT.SWARM,
      };
      const unauthSse = await rawHttpsRequest({
        url: `${pinnedEndpoint}/a2a`,
        method: 'POST',
        headers: subHeaders,
        body: subBody,
      });
      assert.ok(unauthSse.statusCode === 401 || unauthSse.statusCode === 404);

      const validPop = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostIdentity.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
        body: subBody,
        nonce: 'fixed-nonce-sse-replay-check',
      });
      const tamperedSse = await rawHttpsRequest({
        url: `${pinnedEndpoint}/a2a`,
        method: 'POST',
        headers: { ...subHeaders, ...validPop, 'x-ag-signature': 'AAAA' + validPop['x-ag-signature'].slice(4) },
        body: subBody,
      });
      assert.ok(tamperedSse.statusCode === 401 || tamperedSse.statusCode === 403);

      // Consume the nonce once via a real POST /a2a ag.events/subscribe request, then replay -> 401!
      await new Promise((resolvePromise, rejectPromise) => {
        const u = new URL(`${pinnedEndpoint}/a2a`);
        const r = httpsRequest(
          {
            hostname: u.hostname,
            port: Number(u.port),
            path: u.pathname,
            method: 'POST',
            minVersion: 'TLSv1.3',
            rejectUnauthorized: false,
            headers: { ...subHeaders, ...validPop },
          },
          (res) => {
            assert.equal(res.statusCode, 200);
            res.destroy();
            resolvePromise();
          },
        );
        r.on('error', rejectPromise);
        r.end(subBody);
      });
      const replaySse = await rawHttpsRequest({
        url: `${pinnedEndpoint}/a2a`,
        method: 'POST',
        headers: { ...subHeaders, ...validPop },
        body: subBody,
      });
      assert.equal(replaySse.statusCode, 401);

      unsubPinned();
      await pinnedAdapter.disconnect();

      // Now test tlsMode: 'system-ca-pop' — must ignore decoy defaultCertsDir/ca.crt and succeed with HTTP 200!
      const sysAddr = await sysCaServer.start();
      const sysEndpoint = `https://localhost:${sysAddr.port}`;
      assert.equal(sysCaServer.tlsMode, 'system-ca-pop');

      const sysAdapter = new OverlayHttpsTransportAdapter(
        {
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'overlay-https',
          endpoint: sysEndpoint,
          tlsMode: 'system-ca-pop',
          caCertPath: acmeCaPath, // simulates system root CA trust in hermetic test
          defaultCertsDir: decoyFleetCertsDir, // decoy Fleet CA on disk MUST be ignored!
          overlayNodeStableId: 'n-overlay-srv',
          localIdentity: peerKp,
        },
        { socketPath: mockLocalApi.socketPath, bypassCache: true },
      );
      assert.equal(sysAdapter.tlsMode, 'system-ca-pop');

      const sysCard = await sysAdapter.connect();
      assert.equal(sysCard.hostId, hostIdentity.hostId);

      const sysEvents = [];
      const unsubSys = await sysAdapter.subscribeEvents(0, (ev) => sysEvents.push(ev));
      await new Promise((r) => setTimeout(r, 150));
      assert.ok(sysEvents.length > 0, 'Expected SSE replay events over system-ca-pop GET /events');
      unsubSys();
      await sysAdapter.disconnect();

      // Confirm that in mtls mode, the decoy Fleet CA in defaultCertsDir IS still strictly enforced (fails against acmeServer)
      const mtlsAdapterAgainstAcme = new OverlayHttpsTransportAdapter(
        {
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'overlay-https',
          endpoint: sysEndpoint,
          tlsMode: 'mtls',
          defaultCertsDir: decoyFleetCertsDir,
          overlayNodeStableId: 'n-overlay-srv',
          localIdentity: peerKp,
        },
        { socketPath: mockLocalApi.socketPath, bypassCache: true },
      );
      await assert.rejects(() => mtlsAdapterAgainstAcme.connect(), /certificate|unable to verify|self-signed|issuer/i);

      // CRITICAL regression check: in pinned-pop (and CA-less pinned mtls), a mismatched certFingerprintSha256
      // MUST fail closed on BOTH POST /rpc and GET /events BEFORE any HTTP headers/body reach the server!
      const unpinnedReceived = [];
      const spyHttpsServer = createHttpsServer(
        {
          cert: selfCert.certPem,
          key: selfCert.keyPem,
          minVersion: 'TLSv1.3',
        },
        (req, res) => {
          unpinnedReceived.push({ method: req.method, url: req.url, headers: req.headers });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: '1', result: daemon.getHostCard() }));
        },
      );
      await new Promise((r) => spyHttpsServer.listen(0, '127.0.0.1', r));
      try {
        const spyAddr = spyHttpsServer.address();
        const spyEndpoint = `https://127.0.0.1:${spyAddr.port}`;
        const bogusFp = '0'.repeat(64);

        let ssePinErr = null;
        const badPinOverlay = new OverlayHttpsTransportAdapter(
          {
            hostId: hostIdentity.hostId,
            publicKeyPem: hostIdentity.publicKeyPem,
            kind: 'overlay-https',
            endpoint: spyEndpoint,
            tlsMode: 'pinned-pop',
            certFingerprintSha256: bogusFp,
            overlayNodeStableId: 'n-overlay-srv',
            localIdentity: peerKp,
            onTransportDrop: (reason) => {
              if (!ssePinErr) ssePinErr = reason;
            },
          },
          { socketPath: mockLocalApi.socketPath, bypassCache: true },
        );

        await assert.rejects(
          () => badPinOverlay.connect(),
          /TLS certificate fingerprint mismatch/i,
        );
        assert.equal(
          unpinnedReceived.length,
          0,
          'POST /rpc in pinned-pop MUST NOT transmit any HTTP request to an unpinned certificate',
        );

        const unsubBadSse = await badPinOverlay.subscribeEvents(0, () => {});
        const sseDeadline = Date.now() + 2000;
        while (Date.now() < sseDeadline && !ssePinErr) {
          await new Promise((r) => setTimeout(r, 25));
        }
        unsubBadSse();
        await badPinOverlay.disconnect();
        assert.match(String(ssePinErr ?? ''), /TLS certificate fingerprint mismatch/i);
        assert.equal(
          unpinnedReceived.length,
          0,
          'GET /events in pinned-pop MUST NOT transmit any HTTP request to an unpinned certificate',
        );

        // Also verify CA-less pinned mtls enforces pin before any HTTP bytes flow
        const badPinMtls = new HttpsMtlsTransportAdapter({
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'https-mtls',
          endpoint: spyEndpoint,
          tlsMode: 'mtls',
          certFingerprintSha256: bogusFp,
          localIdentity: peerKp,
        });
        await assert.rejects(
          () => badPinMtls.connect(),
          /TLS certificate fingerprint mismatch/i,
        );
        assert.equal(
          unpinnedReceived.length,
          0,
          'CA-less pinned mtls MUST NOT transmit any HTTP request to an unpinned certificate',
        );
      } finally {
        await new Promise((r) => spyHttpsServer.close(() => r()));
      }
    } finally {
      await pinnedServer.stop().catch(() => {});
      await sysCaServer.stop().catch(() => {});
      await mockLocalApi.close();
      await daemon.stop();
    }
  });

  it('enforces brokerless overlay-whois enrollment <= sandbox_auto, TURBO_STEP_UP_REQUIRED, tagged-devices rejection, overlayNodeStableId anti-spoofing (403) & instant revocation SSE disconnect', async () => {
    clearOverlayProbeCache();
    const hostDataDir = makeTmpDir('ag-whois-e2e-host-');
    const repoDir = makeGitRepo('ag-whois-e2e-repo-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_ACP_SCRIPT, 'utf8');

    const { identity: hostIdentity } = initHostDataDir(hostDataDir, {
      displayName: 'whois-host',
      unrestrictedTurbo: true,
    });
    const policy = {
      ...createUnrestrictedTurboHostPolicy(hostIdentity.hostId),
      enrollment: {
        enabled: true,
        allowOverlayWhois: true,
        ownerIdentity: {
          iss: GOOGLE_OIDC_ISSUER,
          sub: 'owner-sub-whois',
          email: 'owner@example.com',
          emailVerified: true,
          hd: 'example.com',
        },
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: [],
      },
      workspaces: [
        {
          id: 'work-repo',
          rootPath: repoDir,
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['folder', 'worktree'],
          maxAllowedMode: 'turbo',
          allowTurbo: true,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
      trustedPeers: [],
    };

    const driver = new AgyAcpDriver({ agyBinary: process.execPath, extraArgs: [mockAcpPath] });
    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    let currentWhoisFixture = {
      Node: {
        ID: 50,
        StableID: 'n-tagged-server-50',
        Name: 'srv.tailnet.example.internal.',
        MachineAuthorized: true,
        Tags: ['tag:ag-host'],
      },
      UserProfile: { ID: 9999, LoginName: 'tagged-devices' },
    };

    const mockLocalApi = await startMockLocalApi(() => ({
      status: {
        BackendState: 'Running',
        Self: { ID: 'n-client-ws', HostName: 'ws', DNSName: 'ws.tailnet.internal.', TailscaleIPs: ['100.64.0.5'], Online: true },
        Peer: {
          'nodekey:target': {
            ID: 'n-target-host',
            HostName: 'whois-host',
            DNSName: 'localhost.',
            TailscaleIPs: ['100.64.0.2'],
            Online: true,
            Tags: ['tag:ag-host'],
          },
        },
      },
      whois: currentWhoisFixture,
    }));

    const whoisVerifier = new OverlayWhoisVerifier({
      socketPath: mockLocalApi.socketPath,
      allowLoopbackForTesting: true,
      cacheTtlMs: 0, // deterministic immediate reflection of mock whois fixture flips
    });

    const selfCert = ensureOverlaySelfSignedCert(hostDataDir, { commonName: 'localhost' });
    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: selfCert.certPem,
      key: selfCert.keyPem,
      tlsMode: 'pinned-pop',
      overlayWhoisVerifier: whoisVerifier,
      requireOverlayWhoisOnTailnet: true,
    });

    try {
      const addr = await httpsServer.start();
      const endpoint = `https://127.0.0.1:${addr.port}`;
      const newPeerKp = generateEd25519KeyPair();

      const adapter = new OverlayHttpsTransportAdapter(
        {
          hostId: hostIdentity.hostId,
          displayName: 'alice-roaming-laptop',
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'overlay-https',
          endpoint,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: selfCert.certFingerprintSha256,
          overlayNodeStableId: 'n-target-host',
          localIdentity: newPeerKp,
        },
        { socketPath: mockLocalApi.socketPath, bypassCache: true },
      );

      // 1. Before enrollment, non-`peer/enroll` RPCs & GET /events MUST fail closed (HTTP 403)!
      await assert.rejects(
        () => adapter.invoke({ method: 'host/card', params: {}, requestId: 'pre-card' }),
        /403|UNTRUSTED_PEER/,
      );
      const preSubBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 'pre-sub',
        method: 'ag.events/subscribe',
        params: { afterEventSeq: 0 },
      });
      const preSsePop = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostIdentity.hostId,
        peerHostId: newPeerKp.hostId,
        privateKeyPem: newPeerKp.privateKeyPem,
        body: preSubBody,
      });
      const preSseRes = await rawHttpsRequest({
        url: `${endpoint}/a2a`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'text/event-stream',
          'A2A-Version': '1.0',
          'A2A-Extensions': AG_A2A_EXT.SWARM,
          ...preSsePop,
        },
        body: preSubBody,
      });
      assert.equal(preSseRes.statusCode, 403);

      // 2. While /whois reports `tagged-devices`, `peer/enroll` MUST fail closed & audit rejection!
      await assert.rejects(
        () =>
          adapter.invoke({
            method: 'peer/enroll',
            requestId: 'enroll-tagged-reject',
            params: {
              devicePublicKeyPem: newPeerKp.publicKeyPem,
              peerLabel: 'tagged-attempt',
            },
          }),
        /403|OVERLAY_TAGGED_DEVICE_REJECTED/,
      );
      assert.equal(daemon.policyEngine.findTrustedPeer(newPeerKp.hostId), undefined);
      assert.ok(
        daemon.auditLog.readTail(20).some((e) => e.event === 'overlay.whois_tagged_rejected'),
        'Expected overlay.whois_tagged_rejected audit entry',
      );

      // 3. Switch /whois to untagged user-owned workstation matching ownerIdentity email -> enroll succeeds!
      currentWhoisFixture = {
        Node: {
          ID: 51,
          StableID: 'n-alice-ws-01',
          Name: 'alice-laptop.tailnet.example.internal.',
          MachineAuthorized: true,
          KeyExpiry: new Date(Date.now() + 86_400_000).toISOString(),
          Tags: [],
        },
        UserProfile: {
          ID: 1001,
          LoginName: 'owner@example.com',
          DisplayName: 'Owner',
        },
      };

      const enrollRes = await adapter.invoke({
        method: 'peer/enroll',
        requestId: 'enroll-user-ok',
        params: {
          devicePublicKeyPem: newPeerKp.publicKeyPem,
          peerLabel: 'alice-roaming-laptop',
        },
      });
      assert.equal(enrollRes.enrolled, true);
      assert.equal(enrollRes.maxAllowedMode, 'sandbox_auto');
      assert.equal(enrollRes.turboRequiresStepUp, true);

      const enrolledPeer = daemon.policyEngine.findTrustedPeer(newPeerKp.hostId);
      assert.ok(enrolledPeer);
      assert.equal(enrolledPeer.enrolledVia, 'overlay_whois_auto');
      assert.equal(enrolledPeer.overlayNodeStableId, 'n-alice-ws-01');
      assert.equal(enrolledPeer.maxAllowedMode, 'sandbox_auto');

      // 4. bridged & sandbox_auto succeed; turbo fails closed with TURBO_STEP_UP_REQUIRED!
      const bridgedLease = createCapabilityLease({
        issuerPublicKeyPem: newPeerKp.publicKeyPem,
        issuerPrivateKeyPem: newPeerKp.privateKeyPem,
        subjectHostId: hostIdentity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['work-repo'],
        allowedIsolations: ['folder'],
        maxMode: 'bridged',
        ttlSec: 31_536_000,
      });
      const bridgedSess = await adapter.invoke({
        method: 'session/create',
        requestId: 'sess-bridged',
        lease: bridgedLease,
        params: {
          callerMode: 'bridged',
          requestedMode: 'bridged',
          workspaceId: 'work-repo',
          isolationMode: 'folder',
          prompt: 'HELLO_BRIDGED',
          origin: { hostId: newPeerKp.hostId, depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
        },
      });
      assert.equal(bridgedSess.effectiveMode, 'bridged');

      const sandboxLease = createCapabilityLease({
        issuerPublicKeyPem: newPeerKp.publicKeyPem,
        issuerPrivateKeyPem: newPeerKp.privateKeyPem,
        subjectHostId: hostIdentity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['work-repo'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        ttlSec: 31_536_000,
      });
      const sandboxSess = await adapter.invoke({
        method: 'session/create',
        requestId: 'sess-sandbox',
        lease: sandboxLease,
        params: {
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'work-repo',
          isolationMode: 'folder',
          prompt: 'HELLO_SANDBOX',
          origin: { hostId: newPeerKp.hostId, depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
        },
      });
      assert.equal(sandboxSess.effectiveMode, 'sandbox_auto');

      const turboLease = createCapabilityLease({
        issuerPublicKeyPem: newPeerKp.publicKeyPem,
        issuerPrivateKeyPem: newPeerKp.privateKeyPem,
        subjectHostId: hostIdentity.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['folder'],
        maxMode: 'turbo',
        permanent: true,
      });
      await assert.rejects(
        () =>
          adapter.invoke({
            method: 'session/create',
            requestId: 'sess-turbo-denied',
            lease: turboLease,
            params: {
              callerMode: 'turbo',
              requestedMode: 'turbo',
              workspaceId: 'work-repo',
              isolationMode: 'folder',
              prompt: 'SHOULD_BLOCK_TURBO',
              origin: { hostId: newPeerKp.hostId, depth: 1, onComplete: 'notify_origin' },
              delegationChain: [],
            },
          }),
        /TURBO_STEP_UP_REQUIRED/,
      );

      // 5. Simulate CGNAT IP reuse spoofing: different Tailnet node StableID presents same IP -> HTTP 403!
      currentWhoisFixture = {
        Node: {
          ID: 99,
          StableID: 'n-spoofed-node-99',
          Name: 'attacker.tailnet.example.internal.',
          MachineAuthorized: true,
          KeyExpiry: new Date(Date.now() + 86_400_000).toISOString(),
          Tags: [],
        },
        UserProfile: {
          ID: 1001,
          LoginName: 'owner@example.com',
        },
      };
      await assert.rejects(
        () => adapter.invoke({ method: 'host/card', params: {}, requestId: 'spoof-rpc' }),
        /403|OVERLAY_NODE_MISMATCH/,
      );
      const spoofSubBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 'spoof-sub',
        method: 'ag.events/subscribe',
        params: { afterEventSeq: 0 },
      });
      const spoofSsePop = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostIdentity.hostId,
        peerHostId: newPeerKp.hostId,
        privateKeyPem: newPeerKp.privateKeyPem,
        body: spoofSubBody,
      });
      const spoofSseRes = await rawHttpsRequest({
        url: `${endpoint}/a2a`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'text/event-stream',
          'A2A-Version': '1.0',
          'A2A-Extensions': AG_A2A_EXT.SWARM,
          ...spoofSsePop,
        },
        body: spoofSubBody,
      });
      assert.equal(spoofSseRes.statusCode, 403);
      assert.match(spoofSseRes.body, /OVERLAY_NODE_MISMATCH/);

      // HIGH regression check: stolen key on a spoofed Tailnet node MUST NOT bypass pinning
      // or overwrite existing peer.overlayNodeStableId via POST /rpc peer/enroll!
      await assert.rejects(
        () =>
          adapter.invoke({
            method: 'peer/enroll',
            requestId: 'spoof-enroll-overwrite',
            params: {
              devicePublicKeyPem: newPeerKp.publicKeyPem,
              peerLabel: 'hijacked-node-label',
            },
          }),
        /403|OVERLAY_NODE_MISMATCH/,
      );
      assert.equal(
        daemon.policyEngine.findTrustedPeer(newPeerKp.hostId)?.overlayNodeStableId,
        'n-alice-ws-01',
        'peer.overlayNodeStableId MUST remain pinned to the original enrolled node',
      );

      // Defense-in-depth check directly on HostPolicyEngine.enrollPeerFromAttestation()
      assert.throws(
        () =>
          daemon.policyEngine.enrollPeerFromAttestation(
            null,
            {
              schemaVersion: 1,
              provider: 'overlay-whois',
              deviceHostId: newPeerKp.hostId,
              devicePublicKeyPem: newPeerKp.publicKeyPem,
              overlayNodeStableId: 'n-spoofed-node-99',
              overlayIp: '100.64.0.99',
              principal: {
                iss: 'overlay-whois',
                sub: 'overlay:n-spoofed-node-99',
                email: 'owner@example.com',
                emailVerified: true,
                hd: 'example.com',
              },
              verifiedAt: new Date().toISOString(),
              verifiedByLocalApi: true,
            },
            'hijack-direct',
            { serverVerifiedOverlayWhois: true },
          ),
        /OVERLAY_NODE_MISMATCH/,
      );
      assert.equal(
        daemon.policyEngine.findTrustedPeer(newPeerKp.hostId)?.overlayNodeStableId,
        'n-alice-ws-01',
      );

      assert.ok(
        daemon.auditLog.readTail(20).some((e) => e.event === 'overlay.node_id_mismatch'),
        'Expected tamper-evident overlay.node_id_mismatch audit entry',
      );
      assert.equal(daemon.auditLog.verifyChain().valid, true, 'Audit log hash chain must remain valid');

      // 6. Verify bound callback signature (`whoisVerifier.verify.bind(whoisVerifier)`) ALSO enforces
      //    brokerless enrollment AND pinned overlayNodeStableId anti-spoofing (HTTP 403)!
      const boundServer = createHostHttpsServer({
        daemon,
        host: '127.0.0.1',
        port: 0,
        cert: selfCert.certPem,
        key: selfCert.keyPem,
        tlsMode: 'pinned-pop',
        overlayWhoisVerifier: whoisVerifier.verify.bind(whoisVerifier),
        requireOverlayWhoisOnTailnet: true,
      });
      const boundAddr = await boundServer.start();
      try {
        const boundEndpoint = `https://127.0.0.1:${boundAddr.port}`;
        const boundPeerKp = generateEd25519KeyPair();
        currentWhoisFixture = {
          Node: {
            ID: 61,
            StableID: 'n-bound-ws-61',
            Name: 'bound-laptop.tailnet.example.internal.',
            MachineAuthorized: true,
            KeyExpiry: new Date(Date.now() + 86_400_000).toISOString(),
            Tags: [],
          },
          UserProfile: { ID: 1001, LoginName: 'owner@example.com' },
        };
        const boundAdapter = new OverlayHttpsTransportAdapter(
          {
            hostId: hostIdentity.hostId,
            publicKeyPem: hostIdentity.publicKeyPem,
            kind: 'overlay-https',
            endpoint: boundEndpoint,
            tlsMode: 'pinned-pop',
            certFingerprintSha256: selfCert.certFingerprintSha256,
            overlayNodeStableId: 'n-target-host',
            localIdentity: boundPeerKp,
          },
          { socketPath: mockLocalApi.socketPath, bypassCache: true },
        );
        const boundEnroll = await boundAdapter.invoke({
          method: 'peer/enroll',
          requestId: 'bound-enroll-1',
          params: { devicePublicKeyPem: boundPeerKp.publicKeyPem, peerLabel: 'bound-cb-peer' },
        });
        assert.equal(boundEnroll.enrolled, true);
        assert.equal(boundEnroll.maxAllowedMode, 'sandbox_auto');
        assert.equal(
          daemon.policyEngine.findTrustedPeer(boundPeerKp.hostId)?.overlayNodeStableId,
          'n-bound-ws-61',
        );

        // Flip StableID on mock /whois -> bound callback server MUST reject with HTTP 403 OVERLAY_NODE_MISMATCH!
        currentWhoisFixture = {
          ...currentWhoisFixture,
          Node: { ...currentWhoisFixture.Node, StableID: 'n-bound-spoof-99' },
        };
        await assert.rejects(
          () => boundAdapter.invoke({ method: 'host/card', params: {}, requestId: 'bound-spoof' }),
          /403|OVERLAY_NODE_MISMATCH/,
        );
        await boundAdapter.disconnect();
      } finally {
        await boundServer.stop().catch(() => {});
      }

      // 7. Restore legitimate node -> open live SSE stream -> instant revocation disconnects SSE & blocks RPC/SSE!
      currentWhoisFixture = {
        ...currentWhoisFixture,
        Node: { ...currentWhoisFixture.Node, StableID: 'n-alice-ws-01' },
      };

      let sseDropReason = null;
      const liveEvents = [];
      const sseAdapter = new OverlayHttpsTransportAdapter(
        {
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'overlay-https',
          endpoint,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: selfCert.certFingerprintSha256,
          overlayNodeStableId: 'n-target-host',
          localIdentity: newPeerKp,
          onTransportDrop: (reason) => {
            sseDropReason = reason;
          },
        },
        { socketPath: mockLocalApi.socketPath, bypassCache: true },
      );
      const unsub = await sseAdapter.subscribeEvents(0, (ev) => liveEvents.push(ev));
      const waitLive = Date.now() + 2000;
      while (Date.now() < waitLive && liveEvents.length === 0) {
        await new Promise((r) => setTimeout(r, 30));
      }
      assert.ok(liveEvents.length > 0, 'Expected live SSE event delivery before revocation');

      daemon.revokePeer(newPeerKp.hostId, 'revoked overlay device');

      const dropDeadline = Date.now() + 2000;
      while (Date.now() < dropDeadline && !sseDropReason) {
        await new Promise((r) => setTimeout(r, 30));
      }
      assert.ok(sseDropReason, 'Expected active SSE stream to disconnect immediately on revokePeer()');

      await assert.rejects(
        () => adapter.invoke({ method: 'host/card', params: {}, requestId: 'after-revoke' }),
        /403|PEER_REVOKED/,
      );

      unsub();
      await sseAdapter.disconnect();
      await adapter.disconnect();
    } finally {
      await httpsServer.stop().catch(() => {});
      await mockLocalApi.close();
      await daemon.stop();
    }
  });

  it('performs Global-first Overlay failover when tailscaled is absent or drops mid-session with exact eventSeq continuity, and auto-merges verified overlay-https HostCard updates in LocalHubService', async () => {
    clearOverlayProbeCache();
    const hostDataDir = makeTmpDir('ag-failover-host-');
    const hubDataDir = makeTmpDir('ag-failover-hub-');
    const repoDir = makeGitRepo('ag-failover-repo-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_ACP_SCRIPT, 'utf8');

    const hubStore = new LocalHubStore(hubDataDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();

    const { identity: hostIdentity } = initHostDataDir(hostDataDir, { displayName: 'failover-host' });
    const policy = {
      ...createUnrestrictedTurboHostPolicy(hostIdentity.hostId),
      workspaces: [
        {
          id: 'fo-repo',
          rootPath: repoDir,
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['folder'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
      trustedPeers: [
        {
          peerHostId: hubIdentity.hostId,
          label: 'hub-peer',
          publicKeyPem: hubIdentity.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
        },
      ],
    };

    const driver = new AgyAcpDriver({ agyBinary: process.execPath, extraArgs: [mockAcpPath] });
    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const selfCert = ensureOverlaySelfSignedCert(hostDataDir, { commonName: 'localhost' });
    const overlayServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: selfCert.certPem,
      key: selfCert.keyPem,
      tlsMode: 'pinned-pop',
    });
    const lanBackupServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: selfCert.certPem,
      key: selfCert.keyPem,
      tlsMode: 'pinned-pop',
    });

    const mockLocalApi = await startMockLocalApi(() => ({
      status: {
        BackendState: 'Running',
        Self: { ID: 'n-hub', HostName: 'hub', DNSName: 'hub.tailnet.internal.', TailscaleIPs: ['100.64.0.9'], Online: true },
        Peer: {
          'nodekey:fo': {
            ID: 'n-fo-host',
            HostName: 'failover-host',
            DNSName: 'localhost.',
            TailscaleIPs: ['100.64.0.10'],
            Online: true,
            Tags: ['tag:ag-host'],
          },
        },
      },
    }));

    try {
      const overlayAddr = await overlayServer.start();
      const lanAddr = await lanBackupServer.start();
      const overlayEndpoint = `https://127.0.0.1:${overlayAddr.port}`;
      const lanEndpoint = `https://127.0.0.1:${lanAddr.port}`;

      // Case A: tailscaled absent -> <25ms fast-skip on overlay-https -> connects via relay-wss-e2ee mock
      const absentPipe = makeMockSocketPath('absent');
      const absentOverlay = new OverlayHttpsTransportAdapter(
        {
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'overlay-https',
          endpoint: overlayEndpoint,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: selfCert.certFingerprintSha256,
          overlayNodeStableId: 'n-fo-host',
          localIdentity: hubIdentity,
        },
        { socketPath: absentPipe, timeoutMs: 50, bypassCache: true },
      );

      const t0 = performance.now();
      assert.equal(await absentOverlay.isAvailable(), false);
      assert.ok(performance.now() - t0 < 25, 'Expected absent overlay-https isAvailable() < 25ms');
      await assert.rejects(
        () => absentOverlay.connect(),
        (err) => err instanceof OverlayUnavailableError && err.fastSkip === true,
      );

      const signedCard = daemon.getHostCard();
      let mockRelayConnected = false;
      const mockRelay = {
        kind: 'relay-wss-e2ee',
        hostId: hostIdentity.hostId,
        isAvailable: () => true,
        isConnected: () => mockRelayConnected,
        getLastEventSeq: () => 0,
        getActiveTransportKind: () => 'relay-wss-e2ee',
        connect: async () => {
          mockRelayConnected = true;
          return signedCard;
        },
        disconnect: async () => {
          mockRelayConnected = false;
        },
        invoke: async () => ({ ok: true }),
        subscribeEvents: async () => () => {},
      };
      const mtaAbsent = new MultiTransportAdapter([absentOverlay, mockRelay], {
        failbackProbeIntervalMs: 0,
      });
      await mtaAbsent.connect();
      assert.equal(mtaAbsent.getActiveTransportKind(), 'relay-wss-e2ee');
      await mtaAbsent.disconnect();

      // Case B: tailscaled online -> mid-session WireGuard drop -> seamless failover with EXACT eventSeq continuity!
      const liveOverlay = new OverlayHttpsTransportAdapter(
        {
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'overlay-https',
          endpoint: overlayEndpoint,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: selfCert.certFingerprintSha256,
          overlayNodeStableId: 'n-fo-host',
          localIdentity: hubIdentity,
        },
        { socketPath: mockLocalApi.socketPath, timeoutMs: 50 },
      );
      const liveLan = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        publicKeyPem: hostIdentity.publicKeyPem,
        kind: 'https-mtls',
        endpoint: lanEndpoint,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: selfCert.certFingerprintSha256,
        localIdentity: hubIdentity,
      });

      const failovers = [];
      const mtaLive = new MultiTransportAdapter([liveOverlay, liveLan], {
        retryThreshold: 1,
        failbackProbeIntervalMs: 0,
        onFailover: (ev) => failovers.push(ev),
      });

      const seenSeqs = [];
      await mtaLive.connect();
      assert.equal(mtaLive.getActiveTransportKind(), 'overlay-https');
      const unsubLive = await mtaLive.subscribeEvents(0, (ev) => seenSeqs.push(ev.eventSeq));

      const lease = createCapabilityLease({
        issuerPublicKeyPem: hubIdentity.publicKeyPem,
        issuerPrivateKeyPem: hubIdentity.privateKeyPem,
        subjectHostId: hostIdentity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['fo-repo'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        ttlSec: 3600,
      });

      // Turn 1 over overlay-https
      await mtaLive.invoke({
        method: 'session/create',
        requestId: 'fo-turn-1',
        lease,
        params: {
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'fo-repo',
          isolationMode: 'folder',
          prompt: 'TURN_1_OVERLAY',
          origin: { hostId: hubIdentity.hostId, depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
        },
      });
      const wait1 = Date.now() + 3000;
      while (Date.now() < wait1 && seenSeqs.length < 3) {
        await new Promise((r) => setTimeout(r, 40));
      }
      const seqBeforeDrop = seenSeqs[seenSeqs.length - 1];
      assert.ok(seqBeforeDrop >= 3, `Expected events over overlay-https before drop, got ${seenSeqs}`);

      // Simulate mid-session WireGuard drop: close mock LocalAPI pipe AND stop overlayServer!
      await mockLocalApi.close();
      await overlayServer.stop();
      clearOverlayProbeCache();

      // Trigger RPC -> MultiTransportAdapter fast-skips dead overlay-https and fails over to https-mtls!
      const sess2 = await mtaLive.invoke({
        method: 'session/create',
        requestId: 'fo-turn-2',
        lease,
        params: {
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'fo-repo',
          isolationMode: 'folder',
          prompt: 'TURN_2_AFTER_FAILOVER',
          origin: { hostId: hubIdentity.hostId, depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
        },
      });
      assert.equal(sess2.effectiveMode, 'sandbox_auto');
      assert.equal(mtaLive.getActiveTransportKind(), 'https-mtls');
      assert.ok(
        failovers.some((f) => f.fromKind === 'overlay-https' && f.toKind === 'https-mtls'),
        'Expected overlay-https -> https-mtls failover event',
      );

      const wait2 = Date.now() + 3000;
      while (Date.now() < wait2 && seenSeqs[seenSeqs.length - 1] < daemon.currentEventSeq) {
        await new Promise((r) => setTimeout(r, 40));
      }

      // Assert strictly contiguous 1..N eventSeq with ZERO gaps and ZERO duplicates!
      assert.ok(seenSeqs.length > seqBeforeDrop, 'Expected post-failover events on https-mtls');
      for (let i = 0; i < seenSeqs.length; i += 1) {
        assert.equal(
          seenSeqs[i],
          i + 1,
          `Event sequence continuity broken at index ${i}: ${JSON.stringify(seenSeqs)}`,
        );
      }

      unsubLive();
      await mtaLive.disconnect();

      // Case C: LocalHubService auto-merges newly advertised overlay-https from verified HostCard refresh
      // AND discoverOverlayHosts() discovers & registers a live overlay host!
      daemon.addTransportDescriptor({
        kind: 'overlay-https',
        endpoint: `https://failover-host.tailnet.example.internal:${lanAddr.port}`,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: selfCert.certFingerprintSha256,
        overlayNodeStableId: 'n-fo-advertised',
        overlayDnsName: 'failover-host.tailnet.example.internal',
      });

      const hubService = new LocalHubService({ store: hubStore });
      try {
        const token = encodePairingToken(
          createPairingToken({
            displayName: hostIdentity.displayName,
            publicKeyPem: hostIdentity.publicKeyPem,
            privateKeyPem: hostIdentity.privateKeyPem,
            endpoints: [
              {
                kind: 'https-mtls',
                endpoint: lanEndpoint,
                tlsMode: 'pinned-pop',
                certFingerprintSha256: selfCert.certFingerprintSha256,
              },
            ],
          }),
        );
        hubService.pairHost({ pairingToken: token, transportKind: 'https-mtls' });
        await hubService.ensureConnected(hostIdentity.hostId);

        const persisted = hubStore.loadKnownHosts().find((h) => h.hostId === hostIdentity.hostId);
        assert.ok(persisted);
        assert.equal(persisted.overlayNodeStableId, 'n-fo-advertised');
        const mergedOverlay = persisted.transports?.find((t) => t.kind === 'overlay-https');
        assert.ok(mergedOverlay, 'Expected verified HostCard overlay-https transport auto-merged into known-hosts.json');
        assert.equal(mergedOverlay.tlsMode, 'pinned-pop');
        assert.equal(mergedOverlay.overlayNodeStableId, 'n-fo-advertised');
        assert.equal(mergedOverlay.overlayDnsName, 'failover-host.tailnet.example.internal');

        // Verify LocalHubService.discoverOverlayHosts() hook against a live LocalAPI socket & host
        const discoveryMock = await startMockLocalApi(() => ({
          status: {
            BackendState: 'Running',
            Self: { ID: 'n-hub', HostName: 'hub', DNSName: 'hub.tailnet.internal.', TailscaleIPs: ['100.64.0.9'], Online: true },
            Peer: {
              'nodekey:disc': {
                ID: 'n-fo-advertised',
                HostName: 'failover-host',
                DNSName: 'localhost.',
                TailscaleIPs: ['100.64.0.10'],
                Online: true,
                Tags: ['tag:ag-host'],
              },
            },
          },
        }));
        try {
          const discovered = await hubService.discoverOverlayHosts({
            socketPath: discoveryMock.socketPath,
            port: lanAddr.port,
            tlsMode: 'pinned-pop',
            autoRegister: true,
          });
          assert.equal(discovered.length, 1);
          assert.equal(discovered[0].card?.hostId, hostIdentity.hostId);
          assert.equal(discovered[0].certFingerprintSha256, selfCert.certFingerprintSha256);

          // MEDIUM regression check: MITM serving a legitimate signed HostCard over a DIFFERENT TLS cert
          // MUST be rejected during discoverOverlayHosts() and NEVER auto-registered!
          const mitmCertDir = makeTmpDir('ag-mitm-cert-');
          const mitmCert = ensureOverlaySelfSignedCert(mitmCertDir, { commonName: 'localhost' });
          assert.notEqual(mitmCert.certFingerprintSha256, selfCert.certFingerprintSha256);

          const mitmSignedAgentCard = await signFleetAgentCardJson(
            lanBackupServer.a2aServer.buildExtendedAgentCard(lanEndpoint),
            hostIdentity.privateKeyPem,
            hostIdentity.hostId,
          );
          const mitmServer = createHttpsServer(
            {
              cert: mitmCert.certPem,
              key: mitmCert.keyPem,
              minVersion: 'TLSv1.3',
            },
            (req, res) => {
              const chunks = [];
              req.on('data', (c) => chunks.push(c));
              req.on('end', () => {
                const reqPath = new URL(req.url || '/', 'https://localhost').pathname;
                if (req.method === 'POST' && reqPath === '/a2a') {
                  let reqId = 'mitm';
                  try {
                    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                    if (parsed?.id !== undefined) reqId = parsed.id;
                  } catch {
                    // keep fallback id
                  }
                  const payload = JSON.stringify({
                    jsonrpc: '2.0',
                    id: reqId,
                    result: mitmSignedAgentCard,
                  });
                  res.writeHead(200, { 'Content-Type': 'application/json' });
                  res.end(payload);
                  return;
                }
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'Not Found' }));
              });
            },
          );
          await new Promise((r) => mitmServer.listen(0, '127.0.0.1', r));
          const freshHubDir = makeTmpDir('ag-mitm-hub-');
          const freshHubStore = new LocalHubStore(freshHubDir);
          const freshHubService = new LocalHubService({ store: freshHubStore });
          try {
            const mitmAddr = mitmServer.address();
            const mitmDiscovered = await freshHubService.discoverOverlayHosts({
              socketPath: discoveryMock.socketPath,
              port: mitmAddr.port,
              tlsMode: 'pinned-pop',
              autoRegister: true,
            });
            assert.equal(mitmDiscovered.length, 1);
            assert.equal(mitmDiscovered[0].card, undefined, 'MITM-substituted TLS cert MUST NOT return a trusted card');
            assert.equal(mitmDiscovered[0].certFingerprintSha256, undefined, 'MITM cert fingerprint MUST NOT be returned');
            assert.match(
              String(mitmDiscovered[0].probeError ?? ''),
              /fingerprint does not match signed HostCard/i,
            );
            assert.equal(
              freshHubStore.loadKnownHosts().length,
              0,
              'MITM-substituted host MUST NOT be auto-registered into known-hosts.json',
            );
          } finally {
            await freshHubService.stop();
            await new Promise((r) => mitmServer.close(() => r()));
          }
        } finally {
          await discoveryMock.close();
        }
      } finally {
        await hubService.stop();
      }
    } finally {
      await overlayServer.stop().catch(() => {});
      await lanBackupServer.stop().catch(() => {});
      await mockLocalApi.close().catch(() => {});
      await daemon.stop();
    }
  });
});
