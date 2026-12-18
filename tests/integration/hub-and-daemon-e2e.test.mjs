import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign as cryptoSign, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  createCapabilityLease,
  createGoogleOidcBrokerAttestation,
  createPairingToken,
  deriveIpcEndpointPath,
  deriveSasVerificationCode,
  encodePairingToken,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  signHttpPopHeaders,
} from '../../packages/protocol/dist/index.js';
import { AgyAcpDriver } from '../../packages/drivers/dist/index.js';
import {
  createDefaultHostPolicy,
  createHostHttpsServer,
  createUnrestrictedTurboHostPolicy,
  HostDaemon,
  initHostDataDir,
} from '../../packages/host-daemon/dist/index.js';
import {
  FallbackTransportAdapter,
  HttpsMtlsTransportAdapter,
} from '../../packages/transport/dist/index.js';
import {
  LocalHubService,
  LocalHubStore,
  startHubIpcServer,
} from '../../packages/local-hub/dist/index.js';
import {
  createLocalIpcHubBridge,
  createStandaloneSidecarServer,
} from '../../packages/sidecar-board/dist/index.js';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const BUILT_MCP_SERVER = join(REPO_ROOT, 'plugins', 'antigravity-remote', 'mcp', 'remote_hub', 'server.mjs');
const BUILT_LOCAL_HUB = join(REPO_ROOT, 'plugins', 'antigravity-remote', 'mcp', 'remote_hub', 'local-hub.mjs');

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

// ---------------------------------------------------------------------------
// Mock `agy acp` Subprocess Supporting Permissions, Worktree Edits & Slow Turns
// ---------------------------------------------------------------------------

const MOCK_E2E_ACP_SCRIPT = `
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const sessions = new Map();
const pendingRpcs = new Map();
let rpcSeq = 100;
let sessSeq = 0;

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\\n');
}

function requestClient(method, params) {
  return new Promise((resolve, reject) => {
    const id = ++rpcSeq;
    pendingRpcs.set(id, { resolve, reject });
    send({ jsonrpc: '2.0', id, method, params });
  });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch { return; }

  if (msg.id !== undefined && !msg.method) {
    const p = pendingRpcs.get(msg.id);
    if (p) {
      pendingRpcs.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message || 'rpc error'));
      else p.resolve(msg.result);
    }
    return;
  }

  const { id, method, params = {} } = msg;
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: 'mock-e2e-acp', version: '1.0.0' },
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
    const sess = sessions.get(sessionId);
    const turnId = params.turnId || ('t-' + Date.now());
    const text = Array.isArray(params.prompt)
      ? params.prompt.map((b) => b.text || '').join('\\n')
      : String(params.prompt || '');

    if (text.includes('PERM_AND_EDIT')) {
      const perm = await requestClient('session/request_permission', {
        sessionId,
        turnId,
        toolCall: {
          name: 'edit_file',
          title: 'Write generated.txt in worktree',
          arguments: { path: 'generated.txt' },
        },
        options: [
          { optionId: 'allow_once', name: 'Allow once', kind: 'allow_once' },
          { optionId: 'reject_once', name: 'Reject', kind: 'reject_once' },
        ],
      });
      const approved = perm?.outcome?.outcome === 'selected' && perm?.outcome?.optionId === 'allow_once';
      if (approved && sess) {
        writeFileSync(join(sess.cwd, 'generated.txt'), 'hello from remote worktree\\nline 2\\n', 'utf8');
      }
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'agent_message_chunk',
            content: { type: 'text', text: approved ? 'APPROVED_AND_EDITED' : 'DENIED_BY_HUMAN' },
          },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    if (text.includes('INSPECT_ARGV')) {
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'agent_message_chunk',
            content: {
              type: 'text',
              text: JSON.stringify({ argv: process.argv.slice(2), cwd: sess?.cwd ?? '' }),
            },
          },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    if (text.includes('SLOW_TURN')) {
      await new Promise((r) => setTimeout(r, 600));
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'SLOW_DONE' } },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId,
        turnId,
        update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'OK:' + text } },
      },
    });
    send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
  }
});
`;

// ---------------------------------------------------------------------------
// Pure-Node X.509 v3 ECDSA P-256 PKI Helper (Loopback TLS 1.3 mTLS)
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

function createCert({ cn, issuerCn, issuerKey, serial, isCa, sanLoopback }) {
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

function makeGitRepo(prefix) {
  const dir = makeTmpDir(prefix);
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['config', 'user.email', 'test@example.local'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  writeFileSync(join(dir, 'README.md'), '# Sample Repo\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  return dir;
}

function withTransportKind(adapter, kind) {
  return {
    kind,
    hostId: adapter.hostId,
    connect: () => adapter.connect(),
    disconnect: () => adapter.disconnect(),
    isConnected: () => adapter.isConnected(),
    getLastEventSeq: () => adapter.getLastEventSeq(),
    subscribeEvents: (afterEventSeq, onEvent, onGap) => adapter.subscribeEvents(afterEventSeq, onEvent, onGap),
    invoke: (req) => adapter.invoke(req),
  };
}

describe('Cross-Stack E2E: LocalHub + HostDaemon + Sidecar + Transports + Compiled Bundles', () => {
  it('runs full https-mtls flow: pair -> worktree -> bridged approval via live Sidecar -> patch/artifact/stage -> drop & eventSeq replay -> dispose', async () => {
    const repoDir = makeGitRepo('ag-e2e-repo-');
    const hostDataDir = makeTmpDir('ag-e2e-host-');
    const hubDataDir = makeTmpDir('ag-e2e-hub-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_E2E_ACP_SCRIPT, 'utf8');

    const serverCert = createCert({ cn: 'localhost', serial: 100, isCa: false, sanLoopback: true });
    const hubStore = new LocalHubStore(hubDataDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();

    const { identity: hostIdentity } = initHostDataDir(hostDataDir, { displayName: 'e2e-https-host' });
    const policy = {
      ...createDefaultHostPolicy(hostIdentity.hostId),
      maxAllowedMode: 'sandbox_auto',
      workspaces: [
        {
          id: 'sample-repo',
          rootPath: repoDir,
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree', 'folder'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
      trustedPeers: [
        {
          peerHostId: hubIdentity.hostId,
          label: 'local-e2e-hub',
          publicKeyPem: hubIdentity.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['sample-repo'],
        },
      ],
    };

    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      acpSubcommand: [],
    });
    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: serverCert.certPem,
      key: serverCert.keyPem,
    });
    await httpsServer.start();
    const endpointUrl = httpsServer.url;
    daemon.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: endpointUrl,
      certFingerprintSha256: serverCert.fp256,
      tlsMode: 'pinned-pop',
    });

    let createdTransport = null;
    const hubService = new LocalHubService({
      store: hubStore,
      enableAutoUpdateTimer: false,
      transportFactory: (cfg) => {
        createdTransport = new HttpsMtlsTransportAdapter({
          ...cfg,
          localIdentity: hubIdentity,
          kind: 'https-mtls',
          endpoint: endpointUrl,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: serverCert.fp256,
        });
        return createdTransport;
      },
    });
    const hubIpc = await startHubIpcServer({
      service: hubService,
      endpointPath: deriveIpcEndpointPath('hub', {
        userSeed: `hub-e2e-${randomBytes(6).toString('hex')}`,
        configDir: hubDataDir,
      }),
    });

    const sidecarToken = randomBytes(16).toString('hex');
    const sidecarBridge = createLocalIpcHubBridge({ endpointFile: hubStore.endpointPath });
    const sidecar = await createStandaloneSidecarServer({
      port: 0,
      uiToken: sidecarToken,
      bridge: sidecarBridge,
      pollIntervalMs: 100,
    });

    try {
      // 1. Pair host via signed 5-minute token
      const pairingToken = encodePairingToken(
        createPairingToken({
          displayName: hostIdentity.displayName,
          publicKeyPem: hostIdentity.publicKeyPem,
          privateKeyPem: hostIdentity.privateKeyPem,
          endpoints: [
            {
              kind: 'https-mtls',
              endpoint: endpointUrl,
              certFingerprintSha256: serverCert.fp256,
              tlsMode: 'pinned-pop',
            },
          ],
        }),
      );
      const paired = hubService.pairHost({ pairingToken });
      assert.equal(paired.hostId, hostIdentity.hostId);

      const { hosts } = await hubService.listHosts();
      assert.equal(hosts.length, 1);
      assert.equal(hosts[0].hostId, hostIdentity.hostId);

      // 2. Start bridged worktree session that pauses for human approval
      const created = await hubService.createSession({
        requestId: 'req-e2e-1',
        hostId: hostIdentity.hostId,
        workspaceId: 'sample-repo',
        isolationMode: 'worktree',
        requestedMode: 'bridged',
        prompt: 'PERM_AND_EDIT',
      });
      assert.equal(created.status, 'started');
      assert.equal(created.effectiveMode, 'bridged');
      assert.ok(created.worktreeBranch);

      // 3. Wait reactively for approval.requested
      const aprWait = await hubService.waitEvent({
        hostId: hostIdentity.hostId,
        sessionIds: [created.sessionId],
        eventTypes: ['approval.requested'],
        timeoutSec: 10,
      });
      assert.equal(aprWait.pendingApprovals.length, 1);
      const approvalId = aprWait.pendingApprovals[0].approvalId;

      // 4. Verify live Sidecar sees pending approval via Local Hub IPC and resolves it with X-Sidecar-Token
      const snapResp = await fetch(`${sidecar.url}/api/snapshot`, {
        headers: { 'X-Sidecar-Token': sidecarToken },
      });
      assert.equal(snapResp.status, 200);
      const snapJson = await snapResp.json();
      assert.ok(snapJson.pendingApprovals.some((a) => a.approvalId === approvalId));

      const approveResp = await fetch(`${sidecar.url}/api/actions/resolve-approval`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Sidecar-Token': sidecarToken,
        },
        body: JSON.stringify({
          hostId: hostIdentity.hostId,
          sessionId: created.sessionId,
          approvalId,
          decision: 'approve',
          optionId: 'allow_once',
        }),
      });
      assert.equal(approveResp.status, 200);
      const approveJson = await approveResp.json();
      assert.equal(approveJson.resolved, true);

      // 5. Wait reactively for turn.completed
      const doneWait = await hubService.waitEvent({
        hostId: hostIdentity.hostId,
        sessionIds: [created.sessionId],
        afterEventSeq: aprWait.cursors,
        eventTypes: ['turn.completed'],
        timeoutSec: 10,
      });
      assert.ok(doneWait.events.some((e) => e.type === 'turn.completed'));
      const sessInfo = await hubService.getSession({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
      });
      assert.ok(sessInfo.session.latestSnapshot.text.includes('APPROVED_AND_EDITED'));

      // 6. Stage context, export patch, and fetch byte-ranged artifact
      const staged = await hubService.stageContext({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
        files: [{ relativePath: 'brief.md', content: 'Context note' }],
      });
      assert.equal(staged.stagedPaths.length, 1);

      const patch = await hubService.exportPatch({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
      });
      assert.ok(patch.patch.includes('hello from remote worktree'));
      assert.ok(patch.changedFiles.includes('generated.txt'));

      const artifact = await hubService.fetchArtifact({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
        relativePath: 'generated.txt',
        offset: 0,
        length: 10,
      });
      assert.equal(artifact.content, 'hello from');
      assert.equal(artifact.eof, false);

      // 7. Mid-turn transport drop survivability + eventSeq replay
      const cursorBeforeSlow = hubService.getCursorsRecord()[hostIdentity.hostId] ?? 0;
      await hubService.sendMessage({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
        requestId: 'req-e2e-slow',
        message: 'SLOW_TURN',
      });
      // Disconnect client transport mid-turn while remote HostDaemon keeps running!
      await createdTransport.disconnect();
      await new Promise((r) => setTimeout(r, 850));
      // Reconnect and verify missed turn.completed event replays cleanly from HostDaemon ring buffer!
      const replayed = [];
      await createdTransport.connect();
      const unsub = await createdTransport.subscribeEvents(cursorBeforeSlow, (ev) => replayed.push(ev));
      await new Promise((r) => setTimeout(r, 250));
      unsub();
      assert.ok(
        replayed.some((e) => e.type === 'turn.completed' && e.sessionId === created.sessionId),
        `Expected replayed turn.completed after transport drop; got ${replayed.map((e) => e.type).join(',')}`,
      );

      // 8. Clean disposal & worktree removal
      const disposed = await hubService.disposeSession({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
        removeWorktree: true,
      });
      assert.equal(disposed.status, 'disposed');
      assert.equal(disposed.worktreeRemoved, true);
    } finally {
      await sidecar.close();
      sidecarBridge.close?.();
      await hubIpc.close();
      await hubService.stop();
      await httpsServer.stop();
      await daemon.stop();
    }
  });

  it('runs full loopback TLS 1.3 https-mtls flow with X-AG-Lease & SSE Last-Event-ID replay', async () => {
    const repoDir = makeGitRepo('ag-e2e-mtls-repo-');
    const hostDataDir = makeTmpDir('ag-e2e-mtls-host-');
    const hubDataDir = makeTmpDir('ag-e2e-mtls-hub-');
    const pkiDir = makeTmpDir('ag-e2e-pki-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_E2E_ACP_SCRIPT, 'utf8');

    const ca = createCert({ cn: 'AG-E2E-CA', serial: 1, isCa: true, sanLoopback: false });
    const serverCert = createCert({
      cn: 'localhost',
      issuerCn: 'AG-E2E-CA',
      issuerKey: ca.privateKey,
      serial: 2,
      isCa: false,
      sanLoopback: true,
    });
    const clientCert = createCert({
      cn: 'ag-local-hub',
      issuerCn: 'AG-E2E-CA',
      issuerKey: ca.privateKey,
      serial: 3,
      isCa: false,
      sanLoopback: false,
    });
    const caPath = join(pkiDir, 'ca.pem');
    const cliCertPath = join(pkiDir, 'client.pem');
    const cliKeyPath = join(pkiDir, 'client.key');
    writeFileSync(caPath, ca.certPem, 'utf8');
    writeFileSync(cliCertPath, clientCert.certPem, 'utf8');
    writeFileSync(cliKeyPath, clientCert.keyPem, 'utf8');

    const hubStore = new LocalHubStore(hubDataDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();
    const { identity: hostIdentity } = initHostDataDir(hostDataDir, { displayName: 'e2e-mtls-host' });

    const policy = {
      ...createDefaultHostPolicy(hostIdentity.hostId),
      maxAllowedMode: 'sandbox_auto',
      workspaces: [
        {
          id: 'mtls-repo',
          rootPath: repoDir,
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree', 'folder'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
      trustedPeers: [
        {
          peerHostId: hubIdentity.hostId,
          label: 'local-mtls-hub',
          publicKeyPem: hubIdentity.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['mtls-repo'],
        },
      ],
    };

    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, extraArgs: [mockAcpPath], acpSubcommand: [] }),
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
      allowedClientCertFingerprints: [clientCert.fp256],
      requireLeaseHeader: false,
    });
    await httpsServer.start();
    const endpointUrl = httpsServer.url;
    daemon.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: endpointUrl,
      certFingerprintSha256: serverCert.fp256,
    });

    const adapter = new HttpsMtlsTransportAdapter({
      hostId: hostIdentity.hostId,
      publicKeyPem: hostIdentity.publicKeyPem,
      localIdentity: hubIdentity,
      kind: 'https-mtls',
      endpoint: endpointUrl,
      certFingerprintSha256: serverCert.fp256,
      clientCertPath: cliCertPath,
      clientKeyPath: cliKeyPath,
      caCertPath: caPath,
    });

    const hubService = new LocalHubService({
      store: hubStore,
      transportFactory: () => adapter,
    });

    try {
      const pairingToken = encodePairingToken(
        createPairingToken({
          displayName: hostIdentity.displayName,
          publicKeyPem: hostIdentity.publicKeyPem,
          privateKeyPem: hostIdentity.privateKeyPem,
          endpoints: [
            { kind: 'https-mtls', endpoint: endpointUrl, certFingerprintSha256: serverCert.fp256 },
          ],
        }),
      );
      hubService.pairHost({ pairingToken, transportKind: 'https-mtls' });

      const created = await hubService.createSession({
        requestId: 'req-mtls-1',
        hostId: hostIdentity.hostId,
        workspaceId: 'mtls-repo',
        isolationMode: 'folder',
        requestedMode: 'sandbox_auto',
        prompt: 'HELLO_MTLS',
      });
      const done = await hubService.waitEvent({
        hostId: hostIdentity.hostId,
        sessionIds: [created.sessionId],
        eventTypes: ['turn.completed'],
        timeoutSec: 10,
      });
      assert.ok(done.events.some((e) => e.type === 'turn.completed'));
      const lastSeq = done.events[done.events.length - 1].eventSeq;

      // Verify SSE Last-Event-ID replay on a fresh mTLS adapter starting from seq 1
      const adapter2 = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        publicKeyPem: hostIdentity.publicKeyPem,
        localIdentity: hubIdentity,
        kind: 'https-mtls',
        endpoint: endpointUrl,
        certFingerprintSha256: serverCert.fp256,
        clientCertPath: cliCertPath,
        clientKeyPath: cliKeyPath,
        caCertPath: caPath,
      });
      const replayed = [];
      const unsub = await adapter2.subscribeEvents(1, (ev) => replayed.push(ev));
      await new Promise((r) => setTimeout(r, 300));
      unsub();
      await adapter2.disconnect();
      assert.ok(replayed.some((e) => e.eventSeq === lastSeq && e.type === 'turn.completed'));
    } finally {
      await hubService.stop();
      await httpsServer.stop();
      await daemon.stop();
    }
  });

  it('spawns compiled server.mjs talking to compiled local-hub.mjs and checks local agy acp --help', async () => {
    const cfgDir = makeTmpDir('ag-compiled-e2e-');
    const hubProc = spawn(process.execPath, [BUILT_LOCAL_HUB, `--config_dir=${cfgDir}`], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    try {
      // Wait for compiled local-hub.mjs to emit listening banner
      await new Promise((resolvePromise, rejectPromise) => {
        let stderr = '';
        const timer = setTimeout(() => rejectPromise(new Error(`local-hub.mjs startup timeout: ${stderr}`)), 8000);
        hubProc.stderr.on('data', (d) => {
          stderr += d.toString('utf8');
          if (stderr.includes('[local-hub] listening on')) {
            clearTimeout(timer);
            resolvePromise();
          }
        });
        hubProc.once('error', (err) => { clearTimeout(timer); rejectPromise(err); });
      });

      // Spawn compiled server.mjs pointing at the isolated compiled local-hub.mjs via --config_dir
      const mcpResp = await new Promise((resolvePromise, rejectPromise) => {
        const mcpProc = spawn(process.execPath, [BUILT_MCP_SERVER, `--config_dir=${cfgDir}`], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        });
        const out = [];
        let buf = '';
        mcpProc.stdout.setEncoding('utf8');
        mcpProc.stdout.on('data', (chunk) => {
          buf += chunk;
          while (buf.includes('\n')) {
            const idx = buf.indexOf('\n');
            const line = buf.slice(0, idx).trim();
            buf = buf.slice(idx + 1);
            if (line) out.push(JSON.parse(line));
          }
        });
        mcpProc.once('error', rejectPromise);
        mcpProc.once('close', () => resolvePromise(out));
        mcpProc.stdin.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: { protocolVersion: '2025-03-26', capabilities: {} },
          }) + '\n',
        );
        mcpProc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) + '\n');
        mcpProc.stdin.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: { name: 'list_hosts', arguments: {} },
          }) + '\n',
        );
        mcpProc.stdin.end();
      });

      const listTools = mcpResp.find((r) => r.id === 2).result.tools;
      assert.equal(listTools.length, 10, 'Compiled server.mjs must expose exactly 10 tools to non-UI clients');
      const liveListHosts = mcpResp.find((r) => r.id === 3).result;
      assert.equal(liveListHosts.isError, undefined);
      assert.deepEqual(liveListHosts.structuredContent.hosts, []);

      // Non-quota read-only local `agy acp --help` verification (Go flag package writes help to stderr).
      // On CI runners without `agy` installed on PATH, skip ONLY this live binary check while keeping
      // it strictly mandatory locally and keeping the compiled local-hub.mjs + server.mjs E2E above active.
      const acpHelpRes = spawnSync('agy', ['acp', '--help'], {
        encoding: 'utf8',
        windowsHide: true,
      });
      const agyMissingInCi =
        process.env.CI === 'true' && acpHelpRes.error && acpHelpRes.error.code === 'ENOENT';
      if (!agyMissingInCi) {
        const acpHelp = `${acpHelpRes.stdout || ''}\n${acpHelpRes.stderr || ''}`;
        assert.ok(acpHelp.includes('--process-per-session'));
        assert.ok(acpHelp.includes('--sandbox'));
        assert.ok(acpHelp.includes('--stdio'));
      }
    } finally {
      hubProc.kill('SIGTERM');
    }
  });

  it('runs Full Unrestricted Turbo E2E (hub-config defaultCallerMode=turbo + permanent expiresAt:null unlimited lease + arbitrary cwd + --dangerously-skip-permissions + zero approval blocks)', async () => {
    const arbitraryCwd = makeTmpDir('ag-e2e-any-cwd-'); // intentionally NOT a Git repo
    const hostDataDir = makeTmpDir('ag-e2e-turbo-host-');
    const hubDataDir = makeTmpDir('ag-e2e-turbo-hub-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_E2E_ACP_SCRIPT, 'utf8');

    const hubStore = new LocalHubStore(hubDataDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();
    hubStore.saveHubConfig({ defaultCallerMode: 'turbo' });

    const { identity: hostIdentity } = initHostDataDir(hostDataDir, {
      displayName: 'e2e-turbo-host',
      unrestrictedTurbo: true,
    });
    const policy = createUnrestrictedTurboHostPolicy(hostIdentity.hostId, [], [
      {
        peerHostId: hubIdentity.hostId,
        label: 'local-turbo-hub',
        publicKeyPem: hubIdentity.publicKeyPem,
        maxAllowedMode: 'turbo',
        allowedWorkspaces: ['*'],
      },
    ]);

    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      acpSubcommand: [],
    });
    const serverCert = createCert({ cn: 'localhost', serial: 200, isCa: false, sanLoopback: true });
    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: serverCert.certPem,
      key: serverCert.keyPem,
    });
    await httpsServer.start();
    const endpointUrl = httpsServer.url;
    daemon.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: endpointUrl,
      certFingerprintSha256: serverCert.fp256,
      tlsMode: 'pinned-pop',
    });

    const hubService = new LocalHubService({
      store: hubStore,
      enableAutoUpdateTimer: false,
      transportFactory: (cfg) =>
        new HttpsMtlsTransportAdapter({
          ...cfg,
          localIdentity: hubIdentity,
          kind: 'https-mtls',
          endpoint: endpointUrl,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: serverCert.fp256,
        }),
    });

    try {
      const pairingToken = encodePairingToken(
        createPairingToken({
          displayName: hostIdentity.displayName,
          publicKeyPem: hostIdentity.publicKeyPem,
          privateKeyPem: hostIdentity.privateKeyPem,
          endpoints: [
            {
              kind: 'https-mtls',
              endpoint: endpointUrl,
              certFingerprintSha256: serverCert.fp256,
              tlsMode: 'pinned-pop',
            },
          ],
        }),
      );
      hubService.pairHost({ pairingToken, defaultMode: 'turbo' });

      // Mint permanent (expiresAt: null), unlimited (0 caps) human-authorized turbo lease
      const leaseRes = hubService.manageLease({
        action: 'create',
        hostId: hostIdentity.hostId,
        allowedWorkspaces: ['*'],
        maxMode: 'turbo',
        permanent: true,
        unlimited: true,
        confirmTurbo: true,
      });
      assert.equal(leaseRes.created.expiresAt, null);
      assert.equal(leaseRes.created.maxDepth, 0);
      assert.equal(leaseRes.created.maxMessagesPerHour, 0);
      assert.equal(leaseRes.created.maxArtifactBytes, 0);

      // Verify getHosts/listHosts surfaces unrestrictedTurbo, allowArbitraryCwd, defaultMode & transportStatus
      const hostInfo = await hubService.getHosts();
      assert.equal(hostInfo.hosts.length, 1);
      assert.equal(hostInfo.hosts[0].unrestrictedTurbo, true);
      assert.equal(hostInfo.hosts[0].allowArbitraryCwd, true);
      assert.equal(hostInfo.hosts[0].defaultMode, 'turbo');
      assert.equal(hostInfo.transportStatus[hostIdentity.hostId].activeKind, 'https-mtls');

      // 1. Start session with arbitrary cwd, omitting workspaceId, isolationMode & requestedMode
      const created = await hubService.createSession({
        requestId: 'req-turbo-1',
        hostId: hostIdentity.hostId,
        cwd: arbitraryCwd,
        prompt: 'INSPECT_ARGV',
      });
      assert.equal(created.status, 'started');
      assert.equal(created.effectiveMode, 'turbo');
      assert.deepEqual(created.notInherited, []);

      const doneArgv = await hubService.waitEvent({
        hostId: hostIdentity.hostId,
        sessionIds: [created.sessionId],
        eventTypes: ['turn.completed'],
        timeoutSec: 10,
      });
      assert.ok(doneArgv.events.some((e) => e.type === 'turn.completed'));
      const sessArgv = await hubService.getSession({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
      });
      const snapText = sessArgv.session.latestSnapshot.text;
      assert.ok(snapText.includes('--dangerously-skip-permissions'), `Expected --dangerously-skip-permissions in ${snapText}`);
      assert.equal(snapText.includes('--sandbox'), false, `Expected no --sandbox in ${snapText}`);
      assert.equal(sessArgv.session.isolationMode, 'folder');

      // 2. Permission request inside Unrestricted Turbo auto-approves with ZERO pending approvals!
      const cursorBeforePerm = hubService.getCursorsRecord()[hostIdentity.hostId] ?? 0;
      await hubService.sendMessage({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
        requestId: 'req-turbo-perm',
        message: 'PERM_AND_EDIT',
      });
      const donePerm = await hubService.waitEvent({
        hostId: hostIdentity.hostId,
        sessionIds: [created.sessionId],
        afterEventSeq: { [hostIdentity.hostId]: cursorBeforePerm },
        eventTypes: ['turn.completed', 'approval.requested'],
        timeoutSec: 10,
      });
      assert.equal(donePerm.pendingApprovals.length, 0);
      assert.ok(donePerm.events.some((e) => e.type === 'turn.completed'));
      const sessPerm = await hubService.getSession({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
      });
      assert.ok(sessPerm.session.latestSnapshot.text.includes('APPROVED_AND_EDITED'));

      // 3. Explicit isolationMode: 'worktree' on a non-Git arbitrary cwd STILL fails closed!
      await assert.rejects(
        () =>
          hubService.createSession({
            requestId: 'req-turbo-bad-worktree',
            hostId: hostIdentity.hostId,
            cwd: arbitraryCwd,
            isolationMode: 'worktree',
            prompt: 'should fail',
          }),
        /Git repository|worktree/i,
      );

      await hubService.disposeSession({
        hostId: hostIdentity.hostId,
        sessionId: created.sessionId,
        removeWorktree: false,
      });
    } finally {
      await hubService.stop();
      await httpsServer.stop();
      await daemon.stop();
    }
  });

  it('FallbackTransportAdapter fails over seamlessly from unreachable/dropped primary overlay-https to live https-mtls preserving eventSeq cursors', async () => {
    const repoDir = makeGitRepo('ag-e2e-fb-repo-');
    const hostDataDir = makeTmpDir('ag-e2e-fb-host-');
    const hubDataDir = makeTmpDir('ag-e2e-fb-hub-');
    const pkiDir = makeTmpDir('ag-e2e-fb-pki-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_E2E_ACP_SCRIPT, 'utf8');

    const ca = createCert({ cn: 'AG-FB-CA', serial: 1, isCa: true, sanLoopback: false });
    const serverCert = createCert({
      cn: 'localhost',
      issuerCn: 'AG-FB-CA',
      issuerKey: ca.privateKey,
      serial: 2,
      isCa: false,
      sanLoopback: true,
    });
    const clientCert = createCert({
      cn: 'ag-fb-hub',
      issuerCn: 'AG-FB-CA',
      issuerKey: ca.privateKey,
      serial: 3,
      isCa: false,
      sanLoopback: false,
    });
    const caPath = join(pkiDir, 'ca.pem');
    const cliCertPath = join(pkiDir, 'client.pem');
    const cliKeyPath = join(pkiDir, 'client.key');
    writeFileSync(caPath, ca.certPem, 'utf8');
    writeFileSync(cliCertPath, clientCert.certPem, 'utf8');
    writeFileSync(cliKeyPath, clientCert.keyPem, 'utf8');

    const hubStore = new LocalHubStore(hubDataDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();
    const { identity: hostIdentity } = initHostDataDir(hostDataDir, { displayName: 'e2e-fb-host' });

    const policy = {
      ...createDefaultHostPolicy(hostIdentity.hostId),
      maxAllowedMode: 'sandbox_auto',
      workspaces: [
        {
          id: 'fb-repo',
          rootPath: repoDir,
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree', 'folder'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
      trustedPeers: [
        {
          peerHostId: hubIdentity.hostId,
          label: 'local-fb-hub',
          publicKeyPem: hubIdentity.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['fb-repo'],
        },
      ],
    };

    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, extraArgs: [mockAcpPath], acpSubcommand: [] }),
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
      allowedClientCertFingerprints: [clientCert.fp256],
      requireLeaseHeader: false,
    });
    await httpsServer.start();
    const livePrimaryUrl = httpsServer.url;

    const backupHttpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: serverCert.certPem,
      key: serverCert.keyPem,
      ca: ca.certPem,
      allowedClientCertFingerprints: [clientCert.fp256],
      requireLeaseHeader: false,
    });
    await backupHttpsServer.start();
    const liveBackupUrl = backupHttpsServer.url;

    daemon.addTransportDescriptor({
      kind: 'overlay-https',
      endpoint: livePrimaryUrl,
      certFingerprintSha256: serverCert.fp256,
    });
    daemon.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: liveBackupUrl,
      certFingerprintSha256: serverCert.fp256,
    });

    try {
      // Part A: Initial connect failover from unreachable primary overlay-https -> live backup https-mtls
      const deadPrimaryAdapter = withTransportKind(
        new HttpsMtlsTransportAdapter({
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          kind: 'https-mtls',
          endpoint: 'https://127.0.0.1:1',
          connectTimeoutMs: 1500,
        }),
        'overlay-https',
      );
      const initBackupAdapter = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        publicKeyPem: hostIdentity.publicKeyPem,
        localIdentity: hubIdentity,
        kind: 'https-mtls',
        endpoint: liveBackupUrl,
        certFingerprintSha256: serverCert.fp256,
        clientCertPath: cliCertPath,
        clientKeyPath: cliKeyPath,
        caCertPath: caPath,
        connectTimeoutMs: 2000,
      });
      const initFailovers = [];
      const initFallback = new FallbackTransportAdapter([deadPrimaryAdapter, initBackupAdapter], {
        retryThreshold: 1,
        failbackProbeIntervalMs: 0,
        onFailover: (ev) => initFailovers.push(ev),
      });
      const cardA = await initFallback.connect();
      assert.equal(cardA.hostId, hostIdentity.hostId);
      assert.equal(initFallback.getActiveTransportKind(), 'https-mtls');
      assert.equal(initFailovers.length, 1);
      assert.equal(initFailovers[0].fromKind, 'overlay-https');
      assert.equal(initFailovers[0].toKind, 'https-mtls');
      await initFallback.disconnect();

      // Part B: Live primary overlay-https drops mid-session -> seamless failover to backup https-mtls preserving eventSeq cursors
      const livePrimaryAdapter = withTransportKind(
        new HttpsMtlsTransportAdapter({
          hostId: hostIdentity.hostId,
          publicKeyPem: hostIdentity.publicKeyPem,
          localIdentity: hubIdentity,
          kind: 'https-mtls',
          endpoint: livePrimaryUrl,
          certFingerprintSha256: serverCert.fp256,
          clientCertPath: cliCertPath,
          clientKeyPath: cliKeyPath,
          caCertPath: caPath,
          connectTimeoutMs: 2000,
        }),
        'overlay-https',
      );
      const backupHttpsAdapter = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        publicKeyPem: hostIdentity.publicKeyPem,
        localIdentity: hubIdentity,
        kind: 'https-mtls',
        endpoint: liveBackupUrl,
        certFingerprintSha256: serverCert.fp256,
        clientCertPath: cliCertPath,
        clientKeyPath: cliKeyPath,
        caCertPath: caPath,
        connectTimeoutMs: 2000,
      });
      const midFailovers = [];
      const liveFallback = new FallbackTransportAdapter([livePrimaryAdapter, backupHttpsAdapter], {
        retryThreshold: 1,
        failbackProbeIntervalMs: 0,
        onFailover: (ev) => midFailovers.push(ev),
      });

      const hubService = new LocalHubService({
        store: hubStore,
        enableAutoUpdateTimer: false,
        transportFactory: () => liveFallback,
      });

      try {
        const pairingToken = encodePairingToken(
          createPairingToken({
            displayName: hostIdentity.displayName,
            publicKeyPem: hostIdentity.publicKeyPem,
            privateKeyPem: hostIdentity.privateKeyPem,
            endpoints: [
              { kind: 'overlay-https', endpoint: livePrimaryUrl, certFingerprintSha256: serverCert.fp256 },
              { kind: 'https-mtls', endpoint: liveBackupUrl, certFingerprintSha256: serverCert.fp256 },
            ],
          }),
        );
        hubService.pairHost({ pairingToken, transportKind: 'overlay-https' });

        // Primary overlay-https is active initially
        const hostsBefore = await hubService.listHosts();
        assert.equal(hostsBefore.transportStatus[hostIdentity.hostId].activeKind, 'overlay-https');

        const seenSeqs = [];
        const unsubSeq = await liveFallback.subscribeEvents(0, (ev) => seenSeqs.push(ev.eventSeq));

        const created = await hubService.createSession({
          requestId: 'req-fb-1',
          hostId: hostIdentity.hostId,
          workspaceId: 'fb-repo',
          isolationMode: 'folder',
          requestedMode: 'sandbox_auto',
          prompt: 'TURN_ONE_HTTPS',
        });
        const done1 = await hubService.waitEvent({
          hostId: hostIdentity.hostId,
          sessionIds: [created.sessionId],
          eventTypes: ['turn.completed'],
          timeoutSec: 10,
        });
        assert.ok(done1.events.some((e) => e.type === 'turn.completed'));
        const seqAfterTurn1 = hubService.getCursorsRecord()[hostIdentity.hostId] ?? 0;
        assert.ok(seqAfterTurn1 > 0);

        // Simulate primary outage
        await httpsServer.stop();

        // Turn 2 automatically fails over to backup https-mtls and preserves eventSeq without duplicates!
        await hubService.sendMessage({
          hostId: hostIdentity.hostId,
          sessionId: created.sessionId,
          requestId: 'req-fb-2',
          message: 'TURN_TWO_AFTER_FAILOVER',
        });
        assert.equal(liveFallback.getActiveTransportKind(), 'https-mtls');
        assert.equal(midFailovers.length, 1);
        assert.equal(midFailovers[0].fromKind, 'overlay-https');
        assert.equal(midFailovers[0].toKind, 'https-mtls');

        const done2 = await hubService.waitEvent({
          hostId: hostIdentity.hostId,
          sessionIds: [created.sessionId],
          afterEventSeq: { [hostIdentity.hostId]: seqAfterTurn1 },
          eventTypes: ['turn.completed'],
          timeoutSec: 10,
        });
        assert.ok(done2.events.some((e) => e.type === 'turn.completed' && e.eventSeq > seqAfterTurn1));

        // Verify strictly increasing eventSeq with zero duplicates across transport failover
        unsubSeq();
        for (let i = 1; i < seenSeqs.length; i += 1) {
          assert.ok(
            seenSeqs[i] > seenSeqs[i - 1],
            `Expected strictly increasing eventSeq across failover, got ${JSON.stringify(seenSeqs)}`,
          );
        }

        const hostsAfter = await hubService.listHosts();
        assert.equal(hostsAfter.transportStatus[hostIdentity.hostId].activeKind, 'https-mtls');

        await hubService.disposeSession({
          hostId: hostIdentity.hostId,
          sessionId: created.sessionId,
          removeWorktree: false,
        });
      } finally {
        await hubService.stop();
      }
    } finally {
      await httpsServer.stop().catch(() => {});
      await backupHttpsServer.stop().catch(() => {});
      await daemon.stop();
    }
  });

  it('runs non-mTLS (!hasCa) TLS 1.3 + Ed25519 PoP E2E: fixes HTTP 401 on host/card & GET /events, enforces peer/enroll <= sandbox_auto, SAS turbo step-up, and instant revocation SSE disconnect', async () => {
    const repoDir = makeGitRepo('ag-e2e-pop-repo-');
    const hostDataDir = makeTmpDir('ag-e2e-pop-host-');
    const hubDataDir = makeTmpDir('ag-e2e-pop-hub-');
    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_E2E_ACP_SCRIPT, 'utf8');

    // Self-signed server cert (NO CA configured on HostHttpsServer => !hasCa!)
    const serverCert = createCert({ cn: 'localhost', serial: 10, isCa: false, sanLoopback: true });
    const brokerKp = generateEd25519KeyPair();
    const brokerUrl = 'https://ag-remote-broker.example.workers.dev';

    const hubStore = new LocalHubStore(hubDataDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();
    const { identity: hostIdentity } = initHostDataDir(hostDataDir, {
      displayName: 'e2e-pop-host',
      unrestrictedTurbo: true,
    });

    const policy = {
      ...createUnrestrictedTurboHostPolicy(hostIdentity.hostId, [
        {
          id: 'pop-repo',
          rootPath: repoDir,
          isGitRepo: true,
          defaultBranch: 'main',
          allowedIsolations: ['worktree', 'folder'],
          maxAllowedMode: 'turbo',
          allowTurbo: true,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ]),
      enrollment: {
        enabled: true,
        ownerIdentity: {
          iss: GOOGLE_OIDC_ISSUER,
          sub: 'owner-sub-e2e',
          email: 'owner@radux.example',
          emailVerified: true,
          hd: 'radux.example',
        },
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: [
          { brokerUrl, keyId: 'bk-e2e', publicKeyPem: brokerKp.publicKeyPem },
        ],
      },
      // Note: hubIdentity is NOT in trustedPeers[] initially (first-contact auto-enrollment!)
      trustedPeers: [],
    };

    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy,
      driver: new AgyAcpDriver({ agyBinary: process.execPath, extraArgs: [mockAcpPath], acpSubcommand: [] }),
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    // No `ca` passed => !hasCa => mandatory Ed25519 PoP (NOT X-AG-Lease!)
    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: serverCert.certPem,
      key: serverCert.keyPem,
    });
    await httpsServer.start();
    const endpointUrl = httpsServer.url;
    daemon.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: endpointUrl,
      certFingerprintSha256: serverCert.fp256,
      tlsMode: 'pinned-pop',
    });

    const rawHttpsCall = (method, path, headers, body) =>
      new Promise((resolvePromise, rejectPromise) => {
        const u = new URL(path, endpointUrl);
        const req = httpsRequest(
          {
            hostname: u.hostname,
            port: Number(u.port),
            path: `${u.pathname}${u.search}`,
            method,
            headers,
            minVersion: 'TLSv1.3',
            rejectUnauthorized: false,
          },
          (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () =>
              resolvePromise({
                status: res.statusCode,
                body: Buffer.concat(chunks).toString('utf8'),
              }),
            );
          },
        );
        req.on('error', rejectPromise);
        if (body !== undefined) req.write(body);
        req.end();
      });

    try {
      // 1. Unsigned request to non-mTLS server MUST fail closed with HTTP 401
      const unsignedResp = await rawHttpsCall(
        'POST',
        '/rpc',
        { 'Content-Type': 'application/json' },
        JSON.stringify({ jsonrpc: '2.0', id: 'u1', method: 'host/card', params: {} }),
      );
      assert.equal(unsignedResp.status, 401);

      // 2. Unseen peer calling host/card (not peer/enroll) fails closed with HTTP 403 UNTRUSTED_PEER
      const cardBody = JSON.stringify({ jsonrpc: '2.0', id: 'u2', method: 'host/card', params: {} });
      const unseenCardHeaders = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/rpc',
        targetHostId: hostIdentity.hostId,
        peerHostId: hubIdentity.hostId,
        privateKeyPem: hubIdentity.privateKeyPem,
        body: cardBody,
      });
      const unseenCardResp = await rawHttpsCall(
        'POST',
        '/rpc',
        { 'Content-Type': 'application/json', ...unseenCardHeaders },
        cardBody,
      );
      assert.equal(unseenCardResp.status, 403);
      assert.match(unseenCardResp.body, /UNTRUSTED_PEER/);

      // 3. First-contact auto-enrollment via HttpsMtlsTransportAdapter (tlsMode: 'pinned-pop') + identityAttestation!
      const nowMs = Date.now();
      const attestation = createGoogleOidcBrokerAttestation({
        attestationId: 'att-e2e-pop-1',
        brokerUrl,
        brokerKeyId: 'bk-e2e',
        brokerPublicKeyPem: brokerKp.publicKeyPem,
        brokerPrivateKeyPem: brokerKp.privateKeyPem,
        devicePublicKeyPem: hubIdentity.publicKeyPem,
        devicePrivateKeyPem: hubIdentity.privateKeyPem,
        principal: {
          iss: GOOGLE_OIDC_ISSUER,
          sub: 'owner-sub-e2e',
          email: 'owner@radux.example',
          emailVerified: true,
          hd: 'radux.example',
        },
        issuedAt: new Date(nowMs - 5_000).toISOString(),
        expiresAt: new Date(nowMs + 30 * 86_400_000).toISOString(),
      });

      const popAdapter = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        displayName: 'roaming-hub',
        publicKeyPem: hostIdentity.publicKeyPem,
        kind: 'https-mtls',
        endpoint: endpointUrl,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: serverCert.fp256,
        localIdentity: hubIdentity,
        identityAttestation: attestation,
      });

      // connect() gets 403 UNTRUSTED_PEER on host/card -> auto-calls PoP-signed peer/enroll -> retries host/card -> 200 OK!
      const card = await popAdapter.connect();
      assert.equal(card.hostId, hostIdentity.hostId);
      assert.equal(card.enrollmentEnabled, true);
      assert.equal(card.ownerEmail, 'owner@radux.example');
      assert.equal(card.turboRequiresStepUp, true);

      // Verify peer persisted capped at sandbox_auto (NOT turbo!)
      const enrolledPeer = daemon.policyEngine.findTrustedPeer(hubIdentity.hostId);
      assert.equal(enrolledPeer?.maxAllowedMode, 'sandbox_auto');
      assert.equal(enrolledPeer?.enrolledVia, 'google_oidc_auto');

      // Verify legacy POST /rpc returns 404 for authenticated peers in Phase 2 (strict A2A v1.0 cutover)
      const legacyRpcBody = JSON.stringify({ jsonrpc: '2.0', id: 'legacy-404', method: 'host/card', params: {} });
      const legacyRpcHeaders = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/rpc',
        targetHostId: hostIdentity.hostId,
        peerHostId: hubIdentity.hostId,
        privateKeyPem: hubIdentity.privateKeyPem,
        body: legacyRpcBody,
      });
      const legacyRpcResp = await rawHttpsCall(
        'POST',
        '/rpc',
        { 'Content-Type': 'application/json', ...legacyRpcHeaders },
        legacyRpcBody,
      );
      assert.equal(legacyRpcResp.status, 404);

      // 4. Invalid-signature PoP requests MUST NOT pollute the replay cache; bad sig, nonce replay, and body tamper all get 401 on POST /a2a!
      const replayBody = JSON.stringify({ jsonrpc: '2.0', id: 'r1', method: 'GetExtendedAgentCard', params: { tenant: '' } });
      const badSigHeaders = {
        ...signHttpPopHeaders({
          method: 'POST',
          pathAndQuery: '/a2a',
          targetHostId: hostIdentity.hostId,
          peerHostId: hubIdentity.hostId,
          privateKeyPem: hubIdentity.privateKeyPem,
          body: replayBody,
          nonce: 'fixed-replay-nonce-1',
        }),
        'x-ag-signature': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      };
      const badSigResp = await rawHttpsCall(
        'POST',
        '/a2a',
        { 'Content-Type': 'application/json', 'A2A-Version': '1.0', ...badSigHeaders },
        replayBody,
      );
      assert.equal(badSigResp.status, 401);

      // Legitimate request reusing the SAME nonce that was sent with a forged signature MUST STILL SUCCEED!
      const replayHeaders = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostIdentity.hostId,
        peerHostId: hubIdentity.hostId,
        privateKeyPem: hubIdentity.privateKeyPem,
        body: replayBody,
        nonce: 'fixed-replay-nonce-1',
      });
      const firstOk = await rawHttpsCall(
        'POST',
        '/a2a',
        { 'Content-Type': 'application/json', 'A2A-Version': '1.0', ...replayHeaders },
        replayBody,
      );
      assert.equal(firstOk.status, 200);
      // Replaying the valid request MUST now be rejected with HTTP 401
      const replayBlocked = await rawHttpsCall(
        'POST',
        '/a2a',
        { 'Content-Type': 'application/json', 'A2A-Version': '1.0', ...replayHeaders },
        replayBody,
      );
      assert.equal(replayBlocked.status, 401);

      const tamperedHeaders = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostIdentity.hostId,
        peerHostId: hubIdentity.hostId,
        privateKeyPem: hubIdentity.privateKeyPem,
        body: replayBody,
      });
      const tamperedResp = await rawHttpsCall(
        'POST',
        '/a2a',
        { 'Content-Type': 'application/json', 'A2A-Version': '1.0', ...tamperedHeaders },
        replayBody.replace('GetExtendedAgentCard', 'ListTasks'),
      );
      assert.equal(tamperedResp.status, 401);

      // Client-forged overlay-whois JSON without serverVerifiedOverlayWhois MUST fail closed
      const forgedOverlayKp = generateEd25519KeyPair();
      await assert.rejects(
        () =>
          daemon.handleRpc('peer/enroll', {
            attestation: {
              schemaVersion: 1,
              provider: 'overlay-whois',
              deviceHostId: forgedOverlayKp.hostId,
              devicePublicKeyPem: forgedOverlayKp.publicKeyPem,
              overlayNodeStableId: 'n999SPOOF',
              overlayIp: '100.64.0.99',
              principal: {
                iss: 'overlay-whois',
                sub: 'owner@radux.example',
                email: 'owner@radux.example',
                emailVerified: true,
              },
              verifiedAt: new Date().toISOString(),
              verifiedByLocalApi: true,
            },
          }),
        /FORBIDDEN.*LocalAPI \/whois/i,
      );

      // 5. Subscribe to GET /events SSE (with Ed25519 PoP — NO HTTP 401!) and run capped sandbox_auto session
      const sseEvents = [];
      let sseDropReason = null;
      const popAdapterWithDrop = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        publicKeyPem: hostIdentity.publicKeyPem,
        kind: 'https-mtls',
        endpoint: endpointUrl,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: serverCert.fp256,
        localIdentity: hubIdentity,
        onTransportDrop: (reason) => {
          sseDropReason = reason;
        },
      });
      const unsubSse = await popAdapterWithDrop.subscribeEvents(0, (ev) => sseEvents.push(ev));

      const sandboxLease = createCapabilityLease({
        issuerPublicKeyPem: hubIdentity.publicKeyPem,
        issuerPrivateKeyPem: hubIdentity.privateKeyPem,
        subjectHostId: hostIdentity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['pop-repo'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        ttlSec: 31_536_000,
      });
      const createdSandbox = await popAdapter.invoke({
        method: 'session/create',
        requestId: 'req-pop-sandbox-1',
        lease: sandboxLease,
        params: {
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'pop-repo',
          isolationMode: 'folder',
          prompt: 'HELLO_POP_SANDBOX',
          origin: { hostId: hubIdentity.hostId, depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
        },
      });
      assert.equal(createdSandbox.effectiveMode, 'sandbox_auto');

      // Wait briefly for SSE turn.completed delivery over non-mTLS PoP GET /events
      const deadline = Date.now() + 5000;
      while (
        Date.now() < deadline &&
        !sseEvents.some((e) => e.type === 'turn.completed' && e.sessionId === createdSandbox.session.sessionId)
      ) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.ok(
        sseEvents.some((e) => e.type === 'turn.completed' && e.sessionId === createdSandbox.session.sessionId),
        'Expected turn.completed over non-mTLS PoP GET /events SSE',
      );
      const lastSeenSeq = sseEvents[sseEvents.length - 1].eventSeq;

      // Verify Last-Event-ID replay on a fresh non-mTLS PoP SSE connection
      const replayEvents = [];
      const popReplayAdapter = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        publicKeyPem: hostIdentity.publicKeyPem,
        kind: 'https-mtls',
        endpoint: endpointUrl,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: serverCert.fp256,
        localIdentity: hubIdentity,
      });
      const unsubReplay = await popReplayAdapter.subscribeEvents(1, (ev) => replayEvents.push(ev));
      await new Promise((r) => setTimeout(r, 250));
      unsubReplay();
      await popReplayAdapter.disconnect();
      assert.ok(replayEvents.some((e) => e.eventSeq === lastSeenSeq));

      // 6. Requesting turbo BEFORE step-up fails with TURBO_STEP_UP_REQUIRED!
      const turboLease = createCapabilityLease({
        issuerPublicKeyPem: hubIdentity.publicKeyPem,
        issuerPrivateKeyPem: hubIdentity.privateKeyPem,
        subjectHostId: hostIdentity.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['folder'],
        maxMode: 'turbo',
        permanent: true,
      });
      await assert.rejects(
        () =>
          popAdapter.invoke({
            method: 'session/create',
            requestId: 'req-pop-turbo-blocked',
            lease: turboLease,
            params: {
              callerMode: 'turbo',
              requestedMode: 'turbo',
              workspaceId: 'pop-repo',
              isolationMode: 'folder',
              prompt: 'SHOULD_BLOCK_TURBO',
              origin: { hostId: hubIdentity.hostId, depth: 1, onComplete: 'notify_origin' },
              delegationChain: [],
            },
          }),
        /TURBO_STEP_UP_REQUIRED/,
      );

      // 7. Interactive SAS step-up security:
      //    (a) Auto-enrolled peer CAN initiate its own challenge to display the SAS code,
      //    (b) Remote self-confirmation over HTTPS MUST FAIL CLOSED (cannot self-promote!),
      //    (c) Collusion from a second unpromoted sandbox_auto peer MUST FAIL CLOSED,
      //    (d) Target-host local confirmation promotes peer 1 to turbo & unlocks real turbo sessions,
      //    (e) Once promoted to turbo, peer 1 (as trusted management peer) CAN remotely confirm peer 2's SAS challenge!
      const challenge = await popAdapter.invoke({
        method: 'host/beginTurboStepUp',
        requestId: 'req-stepup-begin',
        params: { peerHostId: hubIdentity.hostId, permanent: true },
      });
      assert.equal(challenge.peerHostId, hubIdentity.hostId);
      assert.ok(challenge.challengeNonce.length >= 16);

      const sas = deriveSasVerificationCode(
        hostIdentity.hostId,
        hostIdentity.publicKeyPem,
        hubIdentity.hostId,
        hubIdentity.publicKeyPem,
        challenge.challengeNonce,
      );

      // (b) Self-promotion over HTTPS MUST FAIL CLOSED!
      await assert.rejects(
        () =>
          popAdapter.invoke({
            method: 'host/confirmTurboStepUp',
            requestId: 'req-stepup-self-attack',
            params: {
              challengeId: challenge.challengeId,
              peerHostId: hubIdentity.hostId,
              sasDigits: sas.formattedDigits,
              confirmTurbo: true,
              actor: 'human_mcp_app',
              permanent: true,
            },
          }),
        /FORBIDDEN.*self-confirm/i,
      );
      assert.equal(daemon.policyEngine.findTrustedPeer(hubIdentity.hostId)?.maxAllowedMode, 'sandbox_auto');

      // (c) Enroll a second unpromoted peer and verify mutual collusion over HTTPS ALSO fails closed!
      const secondPeerKp = generateEd25519KeyPair();
      const secondAttestation = createGoogleOidcBrokerAttestation({
        attestationId: 'att-e2e-pop-2',
        brokerUrl,
        brokerKeyId: 'bk-e2e',
        brokerPublicKeyPem: brokerKp.publicKeyPem,
        brokerPrivateKeyPem: brokerKp.privateKeyPem,
        devicePublicKeyPem: secondPeerKp.publicKeyPem,
        devicePrivateKeyPem: secondPeerKp.privateKeyPem,
        principal: {
          iss: GOOGLE_OIDC_ISSUER,
          sub: 'owner-sub-e2e',
          email: 'owner@radux.example',
          emailVerified: true,
          hd: 'radux.example',
        },
        issuedAt: new Date(nowMs - 5_000).toISOString(),
        expiresAt: new Date(nowMs + 30 * 86_400_000).toISOString(),
      });
      const secondAdapter = new HttpsMtlsTransportAdapter({
        hostId: hostIdentity.hostId,
        displayName: 'second-roaming-laptop',
        publicKeyPem: hostIdentity.publicKeyPem,
        kind: 'https-mtls',
        endpoint: endpointUrl,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: serverCert.fp256,
        localIdentity: secondPeerKp,
        identityAttestation: secondAttestation,
      });
      await secondAdapter.connect();
      assert.equal(daemon.policyEngine.findTrustedPeer(secondPeerKp.hostId)?.maxAllowedMode, 'sandbox_auto');

      await assert.rejects(
        () =>
          secondAdapter.invoke({
            method: 'host/confirmTurboStepUp',
            requestId: 'req-stepup-collude-attack',
            params: {
              challengeId: challenge.challengeId,
              peerHostId: hubIdentity.hostId,
              sasDigits: sas.formattedDigits,
              confirmTurbo: true,
              actor: 'human_mcp_app',
            },
          }),
        /FORBIDDEN.*turbo-promoted management peer/i,
      );
      assert.equal(daemon.policyEngine.findTrustedPeer(hubIdentity.hostId)?.maxAllowedMode, 'sandbox_auto');

      // (d) Target-host local human confirmation (non-remote local attach IPC / CLI) succeeds!
      const confirmed = await daemon.handleRpc('host/confirmTurboStepUp', {
        challengeId: challenge.challengeId,
        peerHostId: hubIdentity.hostId,
        sasDigits: sas.formattedDigits,
        confirmTurbo: true,
        actor: 'human_cli',
        permanent: true,
      });
      assert.equal(confirmed.promoted, true);
      assert.equal(confirmed.maxAllowedMode, 'turbo');
      assert.equal(confirmed.turboSasFingerprint, sas.fingerprint);

      // Verify turbo session NOW succeeds for the promoted peer!
      const createdTurbo = await popAdapter.invoke({
        method: 'session/create',
        requestId: 'req-pop-turbo-unlocked',
        lease: turboLease,
        params: {
          callerMode: 'turbo',
          requestedMode: 'turbo',
          workspaceId: 'pop-repo',
          isolationMode: 'folder',
          prompt: 'HELLO_POP_TURBO',
          origin: { hostId: hubIdentity.hostId, depth: 1, onComplete: 'notify_origin' },
          delegationChain: [],
        },
      });
      assert.equal(createdTurbo.effectiveMode, 'turbo');

      // (e) Now that peer 1 IS a turbo-promoted management peer, it CAN confirm peer 2's SAS challenge remotely over HTTPS!
      const peer2Challenge = await secondAdapter.invoke({
        method: 'host/beginTurboStepUp',
        requestId: 'req-stepup-p2-begin',
        params: { peerHostId: secondPeerKp.hostId },
      });
      const peer2Sas = deriveSasVerificationCode(
        hostIdentity.hostId,
        hostIdentity.publicKeyPem,
        secondPeerKp.hostId,
        secondPeerKp.publicKeyPem,
        peer2Challenge.challengeNonce,
      );
      const peer2Confirmed = await popAdapter.invoke({
        method: 'host/confirmTurboStepUp',
        requestId: 'req-stepup-p2-confirm-by-mgmt',
        params: {
          challengeId: peer2Challenge.challengeId,
          peerHostId: secondPeerKp.hostId,
          sasDigits: peer2Sas.formattedDigits,
          confirmTurbo: true,
          actor: 'human_mcp_app',
        },
      });
      assert.equal(peer2Confirmed.promoted, true);
      assert.equal(peer2Confirmed.maxAllowedMode, 'turbo');
      await secondAdapter.disconnect();

      // 8. Instant revocation severs the live SSE stream AND rejects the very next RPC with HTTP 403 PEER_REVOKED!
      const revRes = daemon.revokePeer(hubIdentity.hostId, 'compromised test device');
      assert.equal(revRes.revoked, true);

      const dropDeadline = Date.now() + 2000;
      while (Date.now() < dropDeadline && !sseDropReason) {
        await new Promise((r) => setTimeout(r, 30));
      }
      assert.ok(sseDropReason, 'Expected live SSE stream to be severed immediately upon revokePeer()');

      await assert.rejects(
        () =>
          popAdapter.invoke({
            method: 'host/card',
            requestId: 'req-after-revoke',
            params: {},
          }),
        /403|PEER_REVOKED/,
      );

      unsubSse();
      await popAdapterWithDrop.disconnect();
      await popAdapter.disconnect();
    } finally {
      await httpsServer.stop().catch(() => {});
      await daemon.stop();
    }
  });

  it('normalizes legacy v1 known-hosts.json non-destructively into v2 and preserves v1 backup', () => {
    const cfgDir = makeTmpDir('ag-v1-compat-');
    const store = new LocalHubStore(cfgDir);
    store.ensureDirs();
    const remoteKp = generateEd25519KeyPair();

    const v1Doc = {
      schemaVersion: 1,
      hosts: [
        {
          hostId: remoteKp.hostId,
          displayName: 'SERVER-01',
          publicKeyPem: remoteKp.publicKeyPem,
          transport: {
            kind: 'https-mtls',
            endpoint: 'https://192.0.2.2:8443',
            certFingerprintSha256: 'a'.repeat(64),
          },
          fallbackTransports: [
            {
              kind: 'relay-wss-e2ee',
              endpoint: 'wss://relay.example/v1/relay/ws?hostId=' + remoteKp.hostId,
            },
          ],
          defaultMode: 'turbo',
          pairedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
    };
    writeFileSync(store.knownHostsPath, JSON.stringify(v1Doc, null, 2) + '\n', 'utf8');

    // Reading v1 upgrades cleanly into schemaVersion 2 while keeping non-SSH fields and creating v1 backup
    const loaded = store.loadKnownHosts();
    assert.equal(loaded.length, 1);
    assert.equal(loaded[0].hostId, remoteKp.hostId);
    assert.equal(loaded[0].transport.kind, 'https-mtls');
    assert.equal(loaded[0].fallbackTransports?.length, 1);
    assert.equal(loaded[0].fallbackTransports?.[0].kind, 'relay-wss-e2ee');
    assert.equal(loaded[0].transports?.length, 2);
    assert.equal(loaded[0].defaultMode, 'turbo');

    store.saveKnownHosts(loaded);
    assert.equal(existsSync(store.knownHostsBackupPath), true);
    const backup = JSON.parse(readFileSync(store.knownHostsBackupPath, 'utf8'));
    assert.equal(backup.schemaVersion, 1);
    const upgraded = JSON.parse(readFileSync(store.knownHostsPath, 'utf8'));
    assert.equal(upgraded.schemaVersion, 2);
    assert.equal(upgraded.hosts[0].transport.kind, 'https-mtls');
    assert.equal(upgraded.hosts[0].fallbackTransports?.length, 1);
    assert.equal(upgraded.hosts[0].transports.length, 2);
  });
});
