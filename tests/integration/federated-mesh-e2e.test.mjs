import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createCapabilityLease,
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  generateEd25519KeyPair,
} from '../../packages/protocol/dist/index.js';
import {
  A2aServer,
  createHostHttpsServer,
  generateSelfSignedOverlayCert,
  HostDaemon,
  initHostDataDir,
  saveHostPolicy,
} from '../../packages/host-daemon/dist/index.js';
import {
  createTransportAdapter,
  HttpsMtlsTransportAdapter,
} from '../../packages/transport/dist/index.js';
import { LocalHubService, LocalHubStore } from '../../packages/local-hub/dist/index.js';

const tempDirs = [];
const cleanups = [];

function makeTmpDir(prefix = 'ag-mesh-e2e-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    try {
      await fn();
    } catch {
      // ignore cleanup failures
    }
  }
  for (const d of tempDirs) {
    rmSync(d, { recursive: true, force: true });
  }
});

function createFakeInteractiveDriver(kind = 'agy-acp') {
  const eventListeners = new Set();
  const permListeners = new Set();
  const sessions = new Map();
  let counter = 0;

  return {
    kind,
    promptsReceived: [],
    async healthCheck() {
      return {
        ok: true,
        version: '1.5.30',
        capabilities: ['fork', 'steer', 'cancel', 'diffs', 'sandbox'],
      };
    },
    getDescriptor() {
      return {
        kind,
        version: '1.5.30',
        available: true,
        capabilities: ['fork', 'steer', 'cancel', 'diffs', 'sandbox'],
      };
    },
    async start() {},
    async stop() {},
    async createSession({ sessionId, cwd }) {
      counter += 1;
      const driverSessionId = `drv-${kind}-${counter}`;
      sessions.set(driverSessionId, { sessionId, cwd });
      return {
        driverSessionId,
        supportsSteer: true,
        supportsFork: true,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
        supportedModes: ['bridged', 'sandbox_auto'],
      };
    },
    async resumeSession() {
      throw new Error('unused');
    },
    async sendPrompt({ driverSessionId, turnId, prompt }) {
      this.promptsReceived.push({ driverSessionId, turnId, prompt });
      setTimeout(() => {
        const now = new Date().toISOString();
        for (const l of eventListeners) {
          l({
            driverSessionId,
            turnId,
            type: 'turn.delta',
            channel: 'message',
            text: `ACK:${prompt}`,
            timestamp: now,
          });
          l({
            driverSessionId,
            turnId,
            type: 'turn.completed',
            text: `DONE:${prompt}`,
            modifiedFiles: [],
            timestamp: now,
          });
        }
      }, 15);
      return { status: 'sent', turnId, queuedCount: 0 };
    },
    async cancelTurn() {},
    async disposeSession({ driverSessionId }) {
      sessions.delete(driverSessionId);
    },
    async respondPermission() {},
    onEvent(listener) {
      eventListeners.add(listener);
      return () => eventListeners.delete(listener);
    },
    onPermissionRequest(listener) {
      permListeners.add(listener);
      return () => permListeners.delete(listener);
    },
  };
}

function waitForCondition(predicate, timeoutMs = 5_000, label = 'condition') {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      void Promise.resolve(predicate())
        .then((val) => {
          if (val) {
            clearInterval(timer);
            resolve(val);
            return;
          }
          if (Date.now() - start > timeoutMs) {
            clearInterval(timer);
            reject(new Error(`Timed out waiting for ${label}.`));
          }
        })
        .catch((err) => {
          clearInterval(timer);
          reject(err);
        });
    }, 20);
  });
}

describe('Federated Mesh E2E: Local Attach, Durable History, Same-Owner Policies & Swarm Key Discovery', () => {
  it('exposes remote-originated session on local Hub with local_inbound provenance, allows local follow-up, persists across restart, enforces sharing policies, and unwraps X25519 swarm keys', async () => {
    const dirA = makeTmpDir('ag-mesh-hubA-');
    const dirB = makeTmpDir('ag-mesh-hostB-');
    const repoB = makeTmpDir('ag-mesh-repoB-');
    writeFileSync(join(repoB, 'README.md'), '# Host B Workspace\n', 'utf8');

    const kpGuest = generateEd25519KeyPair();
    const kpSameOwnerPeer = generateEd25519KeyPair();
    const storeA = new LocalHubStore(dirA);
    const kpA = storeA.loadOrCreateIdentity();

    const { identity: idB, policy: basePolicyB } = initHostDataDir(dirB, {
      displayName: 'HOST-B-SVR',
      workspaces: [
        {
          id: 'ws-b',
          rootPath: repoB,
          isGitRepo: false,
          allowedIsolations: ['folder', 'none'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
          allowEphemeralBranchPush: false,
        },
      ],
    });

    const tlsCert = generateSelfSignedOverlayCert({
      commonName: idB.hostId,
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
    });

    const policyB = {
      ...basePolicyB,
      maxAllowedMode: 'sandbox_auto',
      sessionSharingPolicy: 'owner_full',
      trustedPeers: [
        {
          peerHostId: kpA.hostId,
          label: 'HOST-A-HUB',
          publicKeyPem: kpA.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          sameOwner: true,
        },
        {
          peerHostId: kpSameOwnerPeer.hostId,
          label: 'SAME-OWNER-PEER',
          publicKeyPem: kpSameOwnerPeer.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          sameOwner: true,
        },
        {
          peerHostId: kpGuest.hostId,
          label: 'GUEST-UNATTESTED',
          publicKeyPem: kpGuest.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
        },
      ],
    };
    saveHostPolicy(join(dirB, 'host-policy.json'), policyB);

    const driverB1 = createFakeInteractiveDriver('agy-acp');
    const daemonB1 = new HostDaemon({
      dataDir: dirB,
      identity: idB,
      policy: policyB,
      drivers: [driverB1],
      daemonVersion: '3.2.0',
      enableLocalAttachIpc: true,
      driverRecoveryDelaysMs: [],
    });
    const serverB1 = createHostHttpsServer({
      daemon: daemonB1,
      port: 0,
      host: '127.0.0.1',
      tlsMode: 'pinned-pop',
      cert: tlsCert.certPem,
      key: tlsCert.keyPem,
    });
    daemonB1.attachA2aServer(serverB1.a2aServer);
    cleanups.push(() => daemonB1.stop());
    cleanups.push(() => serverB1.stop());
    cleanups.push(() => daemonB1.attachA2aServer(null));

    const addrB1 = await serverB1.start();
    const endpointUrlB = `https://127.0.0.1:${addrB1.port}`;
    daemonB1.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: endpointUrlB,
      tlsMode: 'pinned-pop',
      certFingerprintSha256: tlsCert.certFingerprintSha256,
    });
    await daemonB1.start();
    const cardB = daemonB1.getHostCard();
    assert.ok(cardB.encryptionPublicKeyPem, 'HostDaemon HostCard must advertise X25519 key');

    // Pair Host B onto Host A's Hub as auto-enrolled same-owner peer (with X25519 key)
    storeA.upsertKnownHost({
      hostId: cardB.hostId,
      displayName: cardB.displayName,
      publicKeyPem: cardB.publicKeyPem,
      encryptionPublicKeyPem: cardB.encryptionPublicKeyPem,
      transport: {
        kind: 'https-mtls',
        endpoint: endpointUrlB,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: tlsCert.certFingerprintSha256,
      },
      transports: [
        {
          kind: 'https-mtls',
          endpoint: endpointUrlB,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: tlsCert.certFingerprintSha256,
        },
      ],
      identityProvider: 'google-oidc-broker',
      enrolledVia: 'google_oidc_auto',
      autoEnrolledMode: 'sandbox_auto',
      pairedAt: new Date().toISOString(),
      cachedCard: cardB,
    });

    const hubA = new LocalHubService({
      store: storeA,
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      transportFactory: createTransportAdapter,
    });
    cleanups.push(() => hubA.stop());

    // Host A creates a swarm-bound remote session on Host B (using Host B as overlay distributed board!)
    const swarmId = 'swarm-mesh-e2e-1';
    const created = await hubA.createSession({
      requestId: 'req-e2e-create-1',
      hostId: cardB.hostId,
      prompt: 'Analyze Z390 telemetry',
      workspaceId: 'ws-b',
      isolationMode: 'folder',
      requestedMode: 'sandbox_auto',
      swarmContext: {
        swarmId,
        workerName: 'worker-b1',
        role: 'worker',
        channels: ['main', 'triage'],
        distributedBoard: 'overlay',
        overlayBoardHostId: cardB.hostId,
      },
    });
    assert.equal(created.hostId, cardB.hostId);

    // Wait for initial turn completion
    await waitForCondition(
      async () => {
        const res = await hubA.getSession({ hostId: cardB.hostId, sessionId: created.sessionId });
        return res.session.lifecycle === 'completed' ? res : null;
      },
      5_000,
      'initial turn completion on Host B',
    );

    // 1. Start Host B's OWN LocalHubService sharing dirB -> Local Attach sees session as local_inbound!
    const storeB = new LocalHubStore(dirB);
    const hubB = new LocalHubService({
      store: storeB,
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
    });
    cleanups.push(() => hubB.stop());

    const ovB = await hubB.getOverview({ includeOffline: true });
    assert.equal(ovB.localHostId, cardB.hostId);
    assert.equal(ovB.localHostCard?.hostId, cardB.hostId);

    const hostsResB = await hubB.listHosts({
      includeLocal: true,
      includeSessions: true,
      includeHistory: true,
    });
    assert.ok(hostsResB.hosts.some((h) => h.hostId === cardB.hostId));
    const localViewSess = hostsResB.sessions?.find((s) => s.sessionId === created.sessionId);
    assert.ok(localViewSess, 'Host B local Hub must see remote-originated session via local attach');
    assert.equal(localViewSess.ownerScope, 'local_inbound');

    // Local Hub on Host B can send follow-up turn to that session over Local Attach Pipe
    const sentLocal = await hubB.sendMessage({
      hostId: cardB.hostId,
      sessionId: created.sessionId,
      message: 'Local operator steer message',
      requestId: 'req-local-msg-1',
      actor: 'human_cli',
    });
    assert.equal(sentLocal.status, 'sent');
    await waitForCondition(
      () => driverB1.promptsReceived.some((p) => p.prompt === 'Local operator steer message'),
      5_000,
      'local operator follow-up prompt',
    );

    // 2. Discover federated swarm WITHOUT copying swarm-keys.json:
    // Give Hub A a brief moment to complete background swarm/announce, then call hubB.discoverSwarms({ refresh: true })
    await waitForCondition(
      async () => {
        const listedSwarms = daemonB1.swarmBoardStore.listRegistryEntries();
        return listedSwarms.some((e) => e.swarmId === swarmId);
      },
      5_000,
      'swarm/announce persisted on Host B',
    );
    assert.equal(Object.hasOwn(storeB.loadSwarmBoardKeys(), swarmId), false);
    const discoveredB = await hubB.discoverSwarms({ refresh: true });
    assert.ok(discoveredB.discoveredCount >= 1);
    assert.ok(discoveredB.swarms.some((sw) => sw.swarmId === swarmId));
    assert.equal(
      Object.hasOwn(storeB.loadSwarmBoardKeys(), swarmId),
      true,
      'Host B Hub must unwrap X25519 swarm key into local swarm-keys.json',
    );

    // 3. Same-owner peer policies (owner_full vs owner_observe vs peer_isolated) + guest isolation
    const makePeerClient = (peerKp, localDaemonHostId) =>
      createTransportAdapter({
        kind: 'https-mtls',
        hostId: localDaemonHostId,
        publicKeyPem: cardB.publicKeyPem,
        endpoint: endpointUrlB,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: tlsCert.certFingerprintSha256,
        localIdentity: {
          hostId: peerKp.hostId,
          publicKeyPem: peerKp.publicKeyPem,
          privateKeyPem: peerKp.privateKeyPem,
        },
      });

    const peerSameAdapter = makePeerClient(kpSameOwnerPeer, cardB.hostId);
    const guestAdapter = makePeerClient(kpGuest, cardB.hostId);
    await peerSameAdapter.connect();
    await guestAdapter.connect();
    cleanups.push(() => peerSameAdapter.disconnect());
    cleanups.push(() => guestAdapter.disconnect());

    const sameLease = createCapabilityLease({
      issuerPublicKeyPem: kpSameOwnerPeer.publicKeyPem,
      issuerPrivateKeyPem: kpSameOwnerPeer.privateKeyPem,
      subjectHostId: cardB.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'sandbox_auto',
      ttlSec: DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
    });
    const guestLease = createCapabilityLease({
      issuerPublicKeyPem: kpGuest.publicKeyPem,
      issuerPrivateKeyPem: kpGuest.privateKeyPem,
      subjectHostId: cardB.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'sandbox_auto',
      ttlSec: 3600,
    });

    // Under owner_full: same-owner peer sees session (same_owner_peer) AND can message it; guest CANNOT
    const sameListFull = await peerSameAdapter.invoke({
      method: 'session/list',
      requestId: 'sl-1',
      params: { includeDisposed: false },
    });
    assert.equal(sameListFull.sessions.length, 1);
    assert.equal(sameListFull.sessions[0].ownerScope, 'same_owner_peer');

    const guestListFull = await guestAdapter.invoke({
      method: 'session/list',
      requestId: 'gl-1',
      params: { includeDisposed: false },
    });
    assert.equal(guestListFull.sessions.length, 0);
    await assert.rejects(
      () =>
        guestAdapter.invoke({
          method: 'session/get',
          requestId: 'gg-1',
          params: { sessionId: created.sessionId, includePendingApprovals: false },
        }),
      // A2A v1.0 tenant isolation returns indistinguishable TaskNotFoundError (-32001) to avoid existence oracles
      /FORBIDDEN|own|Task not found/i,
    );
    await assert.rejects(
      () =>
        guestAdapter.invoke({
          method: 'session/message',
          requestId: 'gm-1',
          lease: guestLease,
          params: {
            requestId: 'gm-1',
            lease: guestLease,
            sessionId: created.sessionId,
            message: 'guest inject',
          },
        }),
      /FORBIDDEN|own|Task not found/i,
    );

    const peerMsgFull = await peerSameAdapter.invoke({
      method: 'session/message',
      requestId: 'pm-1',
      lease: sameLease,
      params: {
        requestId: 'pm-1',
        lease: sameLease,
        sessionId: created.sessionId,
        message: 'Same-owner steer',
      },
    });
    assert.equal(peerMsgFull.status, 'sent');

    // Switch to owner_observe: same-owner peer can read, CANNOT mutate
    daemonB1.policyEngine.updatePolicy(
      join(dirB, 'host-policy.json'),
      { sessionSharingPolicy: 'owner_observe' },
      false,
    );
    const peerGetObs = await peerSameAdapter.invoke({
      method: 'session/get',
      requestId: 'pg-obs',
      params: { sessionId: created.sessionId, includePendingApprovals: false },
    });
    assert.equal(peerGetObs.ownerScope, 'same_owner_peer');
    await assert.rejects(
      () =>
        peerSameAdapter.invoke({
          method: 'session/message',
          requestId: 'pm-obs',
          lease: sameLease,
          params: {
            requestId: 'pm-obs',
            lease: sameLease,
            sessionId: created.sessionId,
            message: 'blocked observe mutate',
          },
        }),
      /FORBIDDEN|own/i,
    );

    // Switch to peer_isolated: same-owner peer cannot read or mutate originator sessions
    daemonB1.policyEngine.updatePolicy(
      join(dirB, 'host-policy.json'),
      { sessionSharingPolicy: 'peer_isolated' },
      false,
    );
    const peerListIso = await peerSameAdapter.invoke({
      method: 'session/list',
      requestId: 'sl-iso',
      params: { includeDisposed: false },
    });
    assert.equal(peerListIso.sessions.length, 0);

    // 4. Restart Host B Daemon & Hub -> historical session remains queryable with persistedHistory=true!
    await peerSameAdapter.disconnect();
    await guestAdapter.disconnect();
    await hubB.stop();
    daemonB1.attachA2aServer(null);
    await serverB1.stop();
    await daemonB1.stop();

    assert.ok(existsSync(join(dirB, 'sessions-history.jsonl')));
    const driverB2 = createFakeInteractiveDriver('agy-acp');
    const daemonB2 = new HostDaemon({
      dataDir: dirB,
      identity: idB,
      policy: { ...policyB, sessionSharingPolicy: 'owner_full' },
      drivers: [driverB2],
      daemonVersion: '3.2.0',
      enableLocalAttachIpc: true,
      driverRecoveryDelaysMs: [],
    });
    const a2aB2 = new A2aServer({ daemon: daemonB2 });
    daemonB2.attachA2aServer(a2aB2);
    cleanups.push(() => daemonB2.stop());
    cleanups.push(async () => {
      daemonB2.attachA2aServer(null);
      await a2aB2.close();
    });
    await daemonB2.start();

    const hubB2 = new LocalHubService({
      store: new LocalHubStore(dirB),
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
    });
    cleanups.push(() => hubB2.stop());

    const hostsAfterRestart = await hubB2.listHosts({
      includeLocal: true,
      includeSessions: true,
      includeHistory: true,
    });
    const histSess = hostsAfterRestart.sessions?.find((s) => s.sessionId === created.sessionId);
    assert.ok(histSess, 'Expected historical session after daemon restart');
    assert.equal(histSess.persistedHistory, true);
    assert.equal(histSess.ownerScope, 'local_inbound');

    const histDetail = await hubB2.getSession({
      hostId: idB.hostId,
      sessionId: created.sessionId,
    });
    assert.equal(histDetail.session.persistedHistory, true);
    assert.equal(histDetail.session.sessionId, created.sessionId);
  });
});
