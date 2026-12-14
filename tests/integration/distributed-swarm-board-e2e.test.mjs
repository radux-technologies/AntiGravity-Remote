import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  connectLocalIpcClient,
  createCapabilityLease,
  generateEd25519KeyPair,
  generateSelfSignedTlsCert,
  generateSwarmBoardKey,
  SWARM_BOARD_PIPE_ENV_VAR,
  SWARM_BOARD_TOKEN_ENV_VAR,
  UNTRUSTED_SWARM_POST_NOTICE,
} from '../../packages/protocol/dist/index.js';
import {
  computeCertFingerprintSha256,
  createDefaultHostPolicy,
  createHostHttpsServer,
  HostDaemon,
} from '../../packages/host-daemon/dist/index.js';
import { LocalHubService, LocalHubStore } from '../../packages/local-hub/dist/index.js';
import { runCli } from '../../packages/cli/dist/index.js';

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

function createFakeSwarmDriver() {
  const capturedCreateOpts = [];
  const capturedPrompts = [];
  const listeners = new Set();
  return {
    capturedCreateOpts,
    capturedPrompts,
    driver: {
      kind: 'agy-acp',
      async start() {},
      async stop() {},
      async healthCheck() {
        return {
          ok: true,
          version: '1.0.0',
          capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
        };
      },
      getDescriptor() {
        return {
          kind: 'agy-acp',
          version: '1.0.0',
          available: true,
          capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
        };
      },
      async createSession(opts) {
        capturedCreateOpts.push(opts);
        return {
          driverSessionId: `drv-${opts.sessionId}`,
          supportedModes: ['bridged', 'sandbox_auto'],
          supportsSteer: true,
          supportsFork: true,
        };
      },
      async resumeSession() {
        throw new Error('unused');
      },
      async sendPrompt(opts) {
        capturedPrompts.push(opts);
        return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
      },
      async cancelTurn() {},
      async disposeSession() {},
      async respondPermission() {},
      onEvent(fn) {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
      onPermissionRequest() {
        return () => {};
      },
    },
  };
}

async function waitFor(predicate, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 30));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition.`);
}

describe('Stage 2 E2E: Overlay-Synced E2EE Distributed Swarm Board Surviving Originating Hub Sleep', () => {
  it('coordinates Host B <-> Host C autonomously while Origin Hub sleeps, enforces worker pipe isolation, and replays on origin reconnect', async () => {
    const hubConfigDir = makeTmpDir('ag-s2-origin-hub-');
    const hostBDir = makeTmpDir('ag-s2-host-b-');
    const hostCDir = makeTmpDir('ag-s2-host-c-');
    const wsB = makeTmpDir('ag-s2-ws-b-');
    const wsC = makeTmpDir('ag-s2-ws-c-');
    writeFileSync(join(wsB, 'README.md'), 'host b\n', 'utf8');
    writeFileSync(join(wsC, 'README.md'), 'host c\n', 'utf8');

    const hubStore = new LocalHubStore(hubConfigDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();
    const hostBKp = generateEd25519KeyPair();
    const hostCKp = generateEd25519KeyPair();

    const tlsB = generateSelfSignedTlsCert({ commonName: 'host-b.local', dnsNames: ['localhost'], ips: ['127.0.0.1'] });
    const tlsC = generateSelfSignedTlsCert({ commonName: 'host-c.local', dnsNames: ['localhost'], ips: ['127.0.0.1'] });
    const fpB = computeCertFingerprintSha256(tlsB.certPem);
    const fpC = computeCertFingerprintSha256(tlsC.certPem);

    const fakeB = createFakeSwarmDriver();
    const fakeC = createFakeSwarmDriver();

    const daemonB = new HostDaemon({
      dataDir: hostBDir,
      identity: { ...hostBKp, displayName: 'host-b' },
      policy: {
        ...createDefaultHostPolicy(hostBKp.hostId),
        maxAllowedMode: 'sandbox_auto',
        workspaces: [
          {
            id: 'ws-b',
            rootPath: wsB,
            isGitRepo: false,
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
            label: 'origin-hub',
            publicKeyPem: hubIdentity.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-b'],
          },
          // Host C is also a trusted fleet peer so Host C can connect to Host B's Overlay Swarm Board!
          {
            peerHostId: hostCKp.hostId,
            label: 'host-c',
            publicKeyPem: hostCKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-b'],
          },
        ],
      },
      driver: fakeB.driver,
      enableLocalAttachIpc: false,
    });

    const daemonC = new HostDaemon({
      dataDir: hostCDir,
      identity: { ...hostCKp, displayName: 'host-c' },
      policy: {
        ...createDefaultHostPolicy(hostCKp.hostId),
        maxAllowedMode: 'sandbox_auto',
        workspaces: [
          {
            id: 'ws-c',
            rootPath: wsC,
            isGitRepo: false,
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
            label: 'origin-hub',
            publicKeyPem: hubIdentity.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-c'],
          },
          // Mutual fleet trust so Host C permits outbound Overlay Swarm Board sync to Host B
          {
            peerHostId: hostBKp.hostId,
            label: 'host-b',
            publicKeyPem: hostBKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-c'],
          },
        ],
      },
      driver: fakeC.driver,
      enableLocalAttachIpc: false,
    });

    await daemonB.start();
    await daemonC.start();

    const httpsB = createHostHttpsServer({
      daemon: daemonB,
      host: '127.0.0.1',
      port: 0,
      cert: tlsB.certPem,
      key: tlsB.keyPem,
      tlsMode: 'pinned-pop',
    });
    const httpsC = createHostHttpsServer({
      daemon: daemonC,
      host: '127.0.0.1',
      port: 0,
      cert: tlsC.certPem,
      key: tlsC.keyPem,
      tlsMode: 'pinned-pop',
    });
    const addrB = await httpsB.start();
    const addrC = await httpsC.start();
    const urlB = `https://127.0.0.1:${addrB.port}`;
    const urlC = `https://127.0.0.1:${addrC.port}`;

    daemonB.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: urlB,
      tlsMode: 'pinned-pop',
      certFingerprintSha256: fpB,
    });
    daemonC.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: urlC,
      tlsMode: 'pinned-pop',
      certFingerprintSha256: fpC,
    });

    hubStore.upsertKnownHost({
      hostId: hostBKp.hostId,
      displayName: 'host-b',
      publicKeyPem: hostBKp.publicKeyPem,
      transport: {
        kind: 'https-mtls',
        endpoint: urlB,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: fpB,
      },
      pairedAt: new Date().toISOString(),
    });
    hubStore.upsertKnownHost({
      hostId: hostCKp.hostId,
      displayName: 'host-c',
      publicKeyPem: hostCKp.publicKeyPem,
      transport: {
        kind: 'https-mtls',
        endpoint: urlC,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: fpC,
      },
      pairedAt: new Date().toISOString(),
    });

    let originHub = new LocalHubService({ store: hubStore, enableAutoUpdateTimer: false });
    const swarmId = 'swarm-offline-origin-1';

    try {
      // 1. Origin Hub spawns worker-b on Host B and worker-c on Host C bound to Host B's Overlay E2EE board
      await originHub.createSession({
        requestId: 'req-wb',
        hostId: hostBKp.hostId,
        workspaceId: 'ws-b',
        isolationMode: 'folder',
        prompt: 'Start backend worker B',
        swarmContext: {
          swarmId,
          workerName: 'worker-b',
          role: 'backend',
          distributedBoard: 'overlay',
          overlayBoardHostId: hostBKp.hostId,
          channels: ['main', 'backend'],
        },
      });
      await originHub.createSession({
        requestId: 'req-wc',
        hostId: hostCKp.hostId,
        workspaceId: 'ws-c',
        isolationMode: 'folder',
        prompt: 'Start frontend worker C',
        swarmContext: {
          swarmId,
          workerName: 'worker-c',
          role: 'frontend',
          distributedBoard: 'overlay',
          overlayBoardHostId: hostBKp.hostId,
          channels: ['main', 'frontend'],
        },
      });

      assert.equal(fakeB.capturedCreateOpts.length, 1);
      assert.equal(fakeC.capturedCreateOpts.length, 1);

      const envB = fakeB.capturedCreateOpts[0].env;
      const envC = fakeC.capturedCreateOpts[0].env;
      assert.ok(envB?.[SWARM_BOARD_PIPE_ENV_VAR] && envB?.[SWARM_BOARD_TOKEN_ENV_VAR]);
      assert.ok(envC?.[SWARM_BOARD_PIPE_ENV_VAR] && envC?.[SWARM_BOARD_TOKEN_ENV_VAR]);

      // Verify single-swarm-scoped worker IPC pipe rejects forbidden host methods
      const probeWorkerIpc = await connectLocalIpcClient({
        endpointPath: envB[SWARM_BOARD_PIPE_ENV_VAR],
        bootToken: envB[SWARM_BOARD_TOKEN_ENV_VAR],
        clientKind: 'human_cli',
        timeoutMs: 5000,
      });
      try {
        await assert.rejects(
          () => probeWorkerIpc.request('hub/listHosts', {}),
          /Forbidden: swarm worker pipe/i,
        );
      } finally {
        probeWorkerIpc.close();
      }

      // 2. SIMULATE ORIGINATING LAPTOP SLEEP / COMPLETE HUB SHUTDOWN!
      await originHub.stop();

      // 3. While Origin Hub is COMPLETELY OFFLINE, worker-b posts "@worker-c API schema ready!" via CLI
      const postBRes = await runCli(
        ['swarm', 'post', '--channel', 'main', '--json', '@worker-c API schema ready: SECRET_TOKEN_XYZ!'],
        { env: { ...process.env, ...envB }, isTTY: false },
      );
      assert.equal(postBRes.exitCode, 0, postBRes.stderr);

      // Assert ciphertext opacity on disk at Host B (plaintext MUST NEVER appear in JSONL!)
      const rawDisk = readFileSync(join(hostBDir, 'swarm-boards', `${swarmId}.jsonl`), 'utf8');
      assert.equal(rawDisk.includes('SECRET_TOKEN_XYZ'), false);

      // 4. Host C's worker-c MUST wake up autonomously with untrusted-framed wakeup prompt!
      await waitFor(() =>
        fakeC.capturedPrompts.some((p) => p.prompt.includes('API schema ready: SECRET_TOKEN_XYZ!')),
      );
      const wakePromptC = fakeC.capturedPrompts.find((p) =>
        p.prompt.includes('API schema ready: SECRET_TOKEN_XYZ!'),
      );
      assert.ok(wakePromptC.prompt.includes(UNTRUSTED_SWARM_POST_NOTICE));

      // 5. worker-c reads board via CLI and replies to @worker-b — waking worker-b autonomously too!
      const readCRes = await runCli(['swarm', 'read', '--json'], {
        env: { ...process.env, ...envC },
        isTTY: false,
      });
      assert.equal(readCRes.exitCode, 0, readCRes.stderr);
      const parsedReadC = JSON.parse(readCRes.stdout);
      assert.equal(parsedReadC.posts.length, 1);
      assert.equal(parsedReadC.posts[0].senderWorker, 'worker-b');

      const postCRes = await runCli(
        ['swarm', 'post', '--channel', 'backend', '--json', '@#backend Verified contract from Host C!'],
        { env: { ...process.env, ...envC }, isTTY: false },
      );
      assert.equal(postCRes.exitCode, 0, postCRes.stderr);

      await waitFor(() =>
        fakeB.capturedPrompts.some((p) => p.prompt.includes('Verified contract from Host C!')),
      );

      // 6. Originating Hub WAKES UP (fresh LocalHubService over same configDir with persisted swarm-keys.json)
      originHub = new LocalHubService({
        store: new LocalHubStore(hubConfigDir),
        enableAutoUpdateTimer: false,
      });

      // Send a coordinator board post via sendMessage({ swarmBoard }) — automatically reconnects & syncs missed posts!
      const coordPost = await originHub.sendMessage({
        requestId: 'req-coord-1',
        message: '@all Coordinator back online, wrapping up!',
        swarmBoard: { swarmId, channel: 'main' },
      });
      assert.equal(coordPost.status, 'sent');
      assert.equal(coordPost.swarmId, swarmId);
      assert.equal(coordPost.backend, 'overlay');
      assert.equal(coordPost.boardSeq, 3);

      // SwarmWorkstreams includes decrypted distributedBoard feed with all 3 posts (zero key material!)
      const wsSnap = originHub.getSwarmWorkstreams({ swarmId });
      assert.equal(wsSnap.swarms.length, 1);
      const dist = wsSnap.swarms[0].distributedBoard;
      assert.ok(dist, 'Expected distributedBoard summary on SwarmWorkstreamSnapshot');
      assert.equal(dist.backend, 'overlay');
      assert.equal(dist.headSeq, 3);
      assert.equal(dist.posts.length, 3);
      assert.equal(dist.posts[0].senderWorker, 'worker-b');
      assert.equal(dist.posts[1].senderWorker, 'worker-c');
      assert.equal(dist.posts[2].senderWorker, 'coordinator');

      // waitEvent with eventTypes=['swarm.board_post'] and afterBoardSeq=2 returns post #3
      const waited = await originHub.waitEvent({
        swarmId,
        eventTypes: ['swarm.board_post'],
        afterBoardSeq: 2,
        timeoutSec: 2,
      });
      assert.equal(waited.events.length, 1);
      assert.equal(waited.events[0].type, 'swarm.board_post');
      assert.equal(waited.events[0].payload.post.seq, 3);

      // 7. Negative QA security regressions against live HostHttpsServer & HostDaemon:
      // 7a. Unauthenticated GET /swarm/:swarmId/posts and malformed %ZZ URI return 401/400 without crashing server
      const rawHttpsGet = (targetUrl) =>
        new Promise((resolve, reject) => {
          const req = https.request(
            targetUrl,
            { method: 'GET', rejectUnauthorized: false, agent: false },
            (res) => {
              let body = '';
              res.on('data', (c) => {
                body += String(c);
              });
              res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
            },
          );
          req.on('error', reject);
          req.end();
        });

      const unauthSwarm = await rawHttpsGet(`${urlB}/swarm/${swarmId}/posts`);
      assert.equal(unauthSwarm.status, 401);

      const malformedSwarm = await rawHttpsGet(`${urlB}/swarm/%ZZ/posts`);
      assert.ok(
        malformedSwarm.status === 400 || malformedSwarm.status === 401,
        `Expected 400/401 on malformed URI, got ${malformedSwarm.status}`,
      );

      // Server must remain alive & responsive after malformed request (fail-closed 401 on unauth /health + authenticated post succeeds)
      const healthAfter = await rawHttpsGet(`${urlB}/health`);
      assert.equal(healthAfter.status, 401);
      const afterMalformedPost = await originHub.sendMessage({
        requestId: 'req-coord-after-malformed',
        message: 'Server healthy after malformed URI probe',
        swarmBoard: { swarmId, channel: 'main' },
      });
      assert.equal(afterMalformedPost.boardSeq, 4);

      // 7b. HostDaemon rejects untrusted overlay targetHostId or mismatched broker origin in swarmBoardBinding
      const untrustedKp = generateEd25519KeyPair();
      const testLeaseB = createCapabilityLease({
        issuerPublicKeyPem: hubIdentity.publicKeyPem,
        issuerPrivateKeyPem: hubIdentity.privateKeyPem,
        subjectHostId: hostBKp.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws-b'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        maxDepth: 2,
      });
      await assert.rejects(
        () =>
          daemonB.handleRpc(
            'session/create',
            {
              requestId: 'req-ssrf-overlay',
              lease: testLeaseB,
              callerMode: 'sandbox_auto',
              workspaceId: 'ws-b',
              isolationMode: 'folder',
              prompt: 'attempt untrusted overlay binding',
              swarmContext: {
                swarmId: 'swarm-ssrf-test',
                workerName: 'worker-x',
              },
              swarmBoardBinding: {
                swarmId: 'swarm-ssrf-test',
                backend: 'overlay',
                endpointUrl: 'https://127.0.0.1:9999',
                targetHostId: untrustedKp.hostId,
                boardKeyB64u: generateSwarmBoardKey(),
                workerName: 'worker-x',
                tlsMode: 'pinned-pop',
                certFingerprintSha256: 'a'.repeat(64),
              },
            },
            {
              authenticatedPeerHostId: hubIdentity.hostId,
            },
          ),
        /not an active trusted peer/i,
      );

      await assert.rejects(
        () =>
          daemonB.handleRpc(
            'session/create',
            {
              requestId: 'req-ssrf-broker',
              lease: testLeaseB,
              callerMode: 'sandbox_auto',
              workspaceId: 'ws-b',
              isolationMode: 'folder',
              prompt: 'attempt broker binding without attestation',
              swarmContext: {
                swarmId: 'swarm-broker-ssrf',
                workerName: 'worker-x',
              },
              swarmBoardBinding: {
                swarmId: 'swarm-broker-ssrf',
                backend: 'broker',
                endpointUrl: 'https://evil-broker.example.com',
                boardKeyB64u: generateSwarmBoardKey(),
                workerName: 'worker-x',
              },
            },
            {
              authenticatedPeerHostId: hubIdentity.hostId,
            },
          ),
        /host-attestation\.json/i,
      );
    } finally {
      await originHub.stop();
      await httpsB.stop();
      await httpsC.stop();
      await daemonB.stop();
      await daemonC.stop();
    }
  });
});
