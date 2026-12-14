import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  connectLocalIpcClient,
  createLocalIpcServer,
  DaemonConfigPatchSchema,
  DaemonConfigUpdateParamsSchema,
  deriveIpcEndpointPath,
  encodeNdjsonLine,
  generateEd25519KeyPair,
  HostCardSchema,
  HostPolicyPatchSchema,
  HostPolicySchema,
  HostPolicyUpdateParamsSchema,
  HostReloadOrRestartParamsSchema,
  HubConfigPatchSchema,
  KnownHostPatchSchema,
  NdjsonFramer,
  SessionControlUpdateSchema,
  signHostCard,
  SwarmWorkstreamSnapshotSchema,
  verifyHostCard,
} from '../../packages/protocol/dist/index.js';
import {
  buildFleetUpgradeTargetsFromHosts,
  discoverLocalSwarmIds,
  LocalHubService,
  LocalHubStore,
  orderFleetUpgradeTargets,
  startHubIpcServer,
  SwarmContainmentError,
  SwarmCorrelator,
  validateSwarmId,
} from '../../packages/local-hub/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  }
});

function makeValidPolicyBase(hostId) {
  return {
    schemaVersion: 1,
    hostId,
    maxAllowedMode: 'turbo',
    allowTurbo: true,
    maxConcurrentSessions: 8,
    maxDepth: 10,
    rateLimitMessagesPerHour: 100,
    approvalTimeoutSec: 600,
    maxSnapshotBytes: 16384,
    maxPatchBytes: 2 * 1024 * 1024,
    maxStageBytes: 1024 * 1024,
    hardDenyPathGlobs: ['**/.ssh/**'],
    hardDenyCommandRegexes: ['rm\\s+-rf\\s+/'],
    sandboxAutoEscalateRegexes: ['git\\s+push'],
    workspaces: [],
    trustedPeers: [],
  };
}

describe('Local IPC push notifications & disconnect lifecycle', () => {
  it('delivers interleaved pushNotification frames alongside concurrent RPC requests without ID collision', async () => {
    const dir = makeTmpDir('ag-ipc-push-interleave-');
    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `push-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const bootToken = randomBytes(32).toString('hex');

    /** @type {Map<string, (method: string, params: Record<string, unknown>) => boolean>} */
    const clientPushers = new Map();

    const srv = await createLocalIpcServer({
      endpointPath,
      bootToken,
      hubHostId: '0123456789abcdef',
      hubVersion: '2.2.0',
      async onRequest(method, params, ctx) {
        assert.equal(typeof ctx.socketId, 'string');
        assert.ok(ctx.socketId.length > 0);
        clientPushers.set(ctx.socketId, ctx.pushNotification);

        if (method === 'work') {
          const seq = Number(params.seq ?? 0);
          const pushedMidFlight = ctx.pushNotification('hub/event', {
            phase: 'mid',
            seq,
          });
          assert.equal(pushedMidFlight, true);

          await new Promise((r) => setTimeout(r, (12 - (seq % 5)) * 5));

          ctx.pushNotification('hub/event', {
            phase: 'after',
            seq,
          });
          return { echoSeq: seq, ok: true };
        }

        if (method === 'burstPush') {
          for (let i = 0; i < 5; i += 1) {
            assert.equal(ctx.pushNotification('hub/burst', { idx: i }), true);
          }
          return { count: 5 };
        }

        return { method, params };
      },
    });

    const client = await connectLocalIpcClient({
      endpointPath,
      bootToken,
      clientKind: 'mcp_app_ui',
      clientPid: process.pid,
      timeoutMs: 5000,
    });

    try {
      const receivedA = [];
      const receivedB = [];
      const unsubA = client.onNotification((method, params) => {
        receivedA.push({ method, params });
      });
      // Register a second handler whose callback throws to prove error isolation.
      client.onNotification((method, params) => {
        receivedB.push({ method, params });
        if (method === 'hub/burst' && params.idx === 0) {
          throw new Error('subscriber bug should not break framing');
        }
      });

      const burstRes = await client.request('burstPush', {});
      assert.deepEqual(burstRes, { count: 5 });

      const rpcPromises = [];
      for (let seq = 1; seq <= 10; seq += 1) {
        rpcPromises.push(client.request('work', { seq }));
      }
      const rpcResults = await Promise.all(rpcPromises);

      for (let i = 0; i < 10; i += 1) {
        assert.deepEqual(rpcResults[i], { echoSeq: i + 1, ok: true });
      }

      // Allow trailing notifications in the socket buffer to flush.
      await new Promise((r) => setTimeout(r, 30));

      assert.equal(receivedA.length, 25); // 5 burst + 10 mid + 10 after
      assert.equal(receivedB.length, 25);

      const midSeqs = new Set(
        receivedA
          .filter((n) => n.method === 'hub/event' && n.params.phase === 'mid')
          .map((n) => n.params.seq),
      );
      const afterSeqs = new Set(
        receivedA
          .filter((n) => n.method === 'hub/event' && n.params.phase === 'after')
          .map((n) => n.params.seq),
      );
      assert.equal(midSeqs.size, 10);
      assert.equal(afterSeqs.size, 10);

      // Unsubscribe listener A and verify listener B still receives subsequent pushes.
      unsubA();
      assert.equal(clientPushers.size, 1);
      const [pushFn] = [...clientPushers.values()];
      assert.equal(pushFn('hub/postUnsub', { final: true }), true);
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(receivedA.length, 25);
      assert.equal(receivedB.length, 26);
      assert.deepEqual(receivedB[25], { method: 'hub/postUnsub', params: { final: true } });
    } finally {
      client.close();
      await srv.close();
    }
  });

  it('encodes pushNotification frames strictly as JSON-RPC 2.0 notifications without an id field', async () => {
    const dir = makeTmpDir('ag-ipc-push-wire-');
    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `wire-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const bootToken = randomBytes(32).toString('hex');

    const srv = await createLocalIpcServer({
      endpointPath,
      bootToken,
      hubHostId: 'fedcba9876543210',
      hubVersion: '2.2.0',
      onRequest(method, _params, ctx) {
        if (method === 'triggerPush') {
          assert.equal(ctx.pushNotification('hub/stateDelta', { eventId: 42 }), true);
          return { triggered: true };
        }
        return {};
      },
    });

    try {
      const wireMessages = await new Promise((resolve, reject) => {
        const socket = createConnection(endpointPath);
        const framer = new NdjsonFramer();
        const collected = [];
        const timer = setTimeout(() => {
          socket.destroy();
          reject(new Error('Timed out waiting for wire notification'));
        }, 5000);

        socket.once('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });

        socket.on('data', (chunk) => {
          for (const msg of framer.push(chunk)) {
            collected.push(msg);
            if (msg.id === 'req-hello') {
              socket.write(
                encodeNdjsonLine({
                  jsonrpc: '2.0',
                  id: 'req-trigger',
                  method: 'triggerPush',
                  params: {},
                }),
              );
            }
            const hasPush = collected.some((m) => m.method === 'hub/stateDelta');
            const hasTriggerResp = collected.some((m) => m.id === 'req-trigger');
            if (hasPush && hasTriggerResp) {
              clearTimeout(timer);
              socket.end();
              resolve(collected);
            }
          }
        });

        socket.once('connect', () => {
          socket.write(
            encodeNdjsonLine({
              jsonrpc: '2.0',
              id: 'req-hello',
              method: 'ipc/hello',
              params: {
                bootToken,
                clientKind: 'sidecar_ui',
                clientPid: process.pid,
              },
            }),
          );
        });
      });

      const notif = wireMessages.find((m) => m.method === 'hub/stateDelta');
      assert.ok(notif, 'expected pushed notification on raw socket');
      assert.equal(notif.jsonrpc, '2.0');
      assert.equal(Object.prototype.hasOwnProperty.call(notif, 'id'), false);
      assert.deepEqual(notif.params, { eventId: 42 });
    } finally {
      await srv.close();
    }
  });

  it('invokes onSocketClosed once on disconnect, isolates sockets, and returns false from pushNotification after close', async () => {
    const dir = makeTmpDir('ag-ipc-push-close-');
    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `close-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const bootToken = randomBytes(32).toString('hex');

    /** @type {string[]} */
    const closedSocketIds = [];
    /** @type {Map<string, { socketId: string, push: (m: string, p: Record<string, unknown>) => boolean }>} */
    const sessionsByTag = new Map();

    let resolveClosedA;
    const closedAPromise = new Promise((r) => {
      resolveClosedA = r;
    });

    const srv = await createLocalIpcServer({
      endpointPath,
      bootToken,
      hubHostId: 'abcdef0123456789',
      hubVersion: '2.2.0',
      onRequest(method, params, ctx) {
        if (method === 'register') {
          const tag = String(params.tag);
          sessionsByTag.set(tag, { socketId: ctx.socketId, push: ctx.pushNotification });
          return { socketId: ctx.socketId };
        }
        return {};
      },
      onSocketClosed(socketId) {
        closedSocketIds.push(socketId);
        if (sessionsByTag.get('A')?.socketId === socketId) {
          resolveClosedA(socketId);
        }
      },
    });

    const clientA = await connectLocalIpcClient({
      endpointPath,
      bootToken,
      clientKind: 'mcp_app_ui',
      clientPid: process.pid,
    });
    const clientB = await connectLocalIpcClient({
      endpointPath,
      bootToken,
      clientKind: 'sidecar_ui',
      clientPid: process.pid,
    });

    try {
      const notifsA = [];
      const notifsB = [];
      clientA.onNotification((method, params) => notifsA.push({ method, params }));
      clientB.onNotification((method, params) => notifsB.push({ method, params }));

      const regA = await clientA.request('register', { tag: 'A' });
      const regB = await clientB.request('register', { tag: 'B' });
      assert.notEqual(regA.socketId, regB.socketId);

      // Sending on socket A must NOT leak onto socket B.
      assert.equal(sessionsByTag.get('A').push('hub/targeted', { target: 'A' }), true);
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(notifsA.length, 1);
      assert.equal(notifsB.length, 0);

      clientA.close();
      const closedId = await closedAPromise;
      assert.equal(closedId, regA.socketId);
      assert.deepEqual(
        closedSocketIds.filter((id) => id === regA.socketId),
        [regA.socketId],
      );

      // Push on disconnected socket A must safely return false without throwing.
      assert.equal(sessionsByTag.get('A').push('hub/afterClose', { seq: 99 }), false);

      // Socket B remains connected and receives notifications normally.
      assert.equal(sessionsByTag.get('B').push('hub/targeted', { target: 'B' }), true);
      await new Promise((r) => setTimeout(r, 30));
      assert.deepEqual(notifsB, [{ method: 'hub/targeted', params: { target: 'B' } }]);
    } finally {
      clientA.close();
      clientB.close();
      await srv.close();
    }
  });
});

describe('HostPolicySchema & Stage 4.5 protocol schemas', () => {
  it('defaults allowRemoteAdmin and allowRemoteSecurityEscalation to false and validates strict booleans', () => {
    const kp = generateEd25519KeyPair();
    const base = makeValidPolicyBase(kp.hostId);

    const defaulted = HostPolicySchema.parse(base);
    assert.equal(defaulted.allowRemoteAdmin, false);
    assert.equal(defaulted.allowRemoteSecurityEscalation, false);

    const withUndefined = HostPolicySchema.parse({
      ...base,
      allowRemoteAdmin: undefined,
      allowRemoteSecurityEscalation: undefined,
    });
    assert.equal(withUndefined.allowRemoteAdmin, false);
    assert.equal(withUndefined.allowRemoteSecurityEscalation, false);

    const enabled = HostPolicySchema.parse({
      ...base,
      allowRemoteAdmin: true,
      allowRemoteSecurityEscalation: true,
    });
    assert.equal(enabled.allowRemoteAdmin, true);
    assert.equal(enabled.allowRemoteSecurityEscalation, true);

    for (const badVal of ['true', 1, 0, null, {}]) {
      assert.equal(
        HostPolicySchema.safeParse({ ...base, allowRemoteAdmin: badVal }).success,
        false,
      );
      assert.equal(
        HostPolicySchema.safeParse({ ...base, allowRemoteSecurityEscalation: badVal }).success,
        false,
      );
    }
  });

  it('validates & signs HostCard telemetry/admin fields and SwarmWorkstreamSnapshot unified fields', () => {
    const kp = generateEd25519KeyPair();
    const now = new Date().toISOString();

    const card = signHostCard(
      {
        schemaVersion: 1,
        hostId: kp.hostId,
        displayName: 'telemetry-host',
        publicKeyPem: kp.publicKeyPem,
        daemonVersion: '2.2.0',
        resources: {
          platform: 'linux',
          arch: 'x64',
          cpuCount: 16,
          memoryBytes: 64 * 1024 * 1024 * 1024,
          freeMemoryBytes: 32 * 1024 * 1024 * 1024,
          gpuSummary: '1x GPU-A (24 GiB)',
        },
        drivers: [],
        transports: [{ kind: 'overlay-https', endpoint: 'https://100.64.0.10:8443' }],
        workspaces: [],
        maxAllowedMode: 'turbo',
        activeSessions: 2,
        pendingCreations: 0,
        cpuPercent: 18.5,
        diskTotalBytes: 1_000_000_000_000,
        diskFreeBytes: 420_000_000_000,
        daemonUptimeSec: 86400,
        daemonPid: 4321,
        serviceStatus: 'service',
        remoteAdminStatus: 'operational',
        transportDiagnostics: [
          {
            transport: 'overlay-https',
            healthy: true,
            rttMs: 14,
            lastSuccessAt: now,
          },
          {
            transport: 'relay-wss-e2ee',
            healthy: false,
            lastError: 'relay quota warning',
            lastErrorAt: now,
          },
        ],
        issuedAt: now,
      },
      kp.privateKeyPem,
    );

    assert.equal(verifyHostCard(card, kp.publicKeyPem).valid, true);
    assert.equal(HostCardSchema.safeParse(card).success, true);

    const invalidService = HostCardSchema.safeParse({
      ...card,
      serviceStatus: 'docker_container',
    });
    assert.equal(invalidService.success, false);

    const snapshot = SwarmWorkstreamSnapshotSchema.parse({
      swarmId: 'swarm-45',
      title: 'Stage 4.5 Swarm',
      source: 'correlated',
      hostCount: 2,
      activeWorkerCount: 3,
      pendingApprovalCount: 1,
      threads: [],
      workers: [],
      localBoardPosts: [
        {
          seq: 14,
          agent: 'coordinator',
          text: 'Begin Phase 1',
          time: now,
          channel: 'general',
          control: { phase: 1 },
        },
      ],
      localChannels: [{ name: 'general', topic: 'Main coordination', archived: false, memberCount: 4 }],
      delegationEdges: [
        {
          parentSessionId: 'sess-root',
          parentHostId: kp.hostId,
          childSessionId: 'sess-child',
          childHostId: kp.hostId,
          hopDepth: 1,
          effectiveMode: 'sandbox_auto',
        },
      ],
      updatedAt: now,
    });
    assert.equal(snapshot.localBoardPosts?.length, 1);
    assert.equal(snapshot.localChannels?.[0]?.memberCount, 4);
    assert.equal(snapshot.delegationEdges?.[0]?.hopDepth, 1);
  });

  it('validates Stage 4.5 config/control patch schemas and rejects secret/seed injection', () => {
    const hubPatch = HubConfigPatchSchema.parse({
      defaultMode: 'sandbox_auto',
      failbackProbeIntervalMs: 30_000,
      defaultTransportOrder: ['overlay-https', 'https-mtls'],
    });
    assert.equal(hubPatch.defaultMode, 'sandbox_auto');

    const khPatch = KnownHostPatchSchema.parse({
      displayName: 'renamed-workstation',
      defaultMode: 'bridged',
      sshAlias: 'ws-dev',
      remoteShell: 'win-pwsh',
      overlayOnly: true,
    });
    assert.equal(khPatch.remoteShell, 'win-pwsh');

    const policyPatch = HostPolicyPatchSchema.parse({
      allowRemoteAdmin: true,
      approvalTimeoutSec: 300,
    });
    assert.equal(policyPatch.allowRemoteAdmin, true);

    const daemonPatch = DaemonConfigPatchSchema.parse({
      httpsPort: 8443,
      overlayEnabled: true,
      drivers: {
        agySdk: {
          enabled: true,
          profiles: [
            {
              id: 'local-default',
              label: 'Local Example Model',
              backend: 'local-compat',
              model: 'example-model-a',
            },
          ],
        },
      },
      inboundA2a: {
        enabled: false,
        maxConcurrentTasks: 4,
      },
    });
    assert.equal(daemonPatch.drivers?.agySdk?.profiles?.[0]?.model, 'example-model-a');

    // Secret/seed fields must not be accepted via remote DaemonConfigPatch.
    assert.equal(DaemonConfigPatchSchema.safeParse({ ipcSeed: 'secret-seed' }).success, false);
    assert.equal(DaemonConfigPatchSchema.safeParse({ tlsKey: '/etc/ssl/host.key' }).success, false);

    const ctrl = SessionControlUpdateSchema.parse({
      sessionId: 'sess-123',
      model: 'example-model-b',
      mode: 'sandbox_auto',
      actor: 'human_mcp_app',
    });
    assert.equal(ctrl.model, 'example-model-b');

    assert.equal(
      HostPolicyUpdateParamsSchema.safeParse({
        patch: { allowRemoteAdmin: true },
        actor: 'human_cli',
        confirmHostId: '0123456789abcdef',
      }).success,
      true,
    );
    assert.equal(
      DaemonConfigUpdateParamsSchema.safeParse({
        patch: { overlayEnabled: false },
        actor: 'human_mcp_app',
      }).success,
      true,
    );
    assert.equal(
      HostReloadOrRestartParamsSchema.safeParse({
        action: 'reload_policy',
        confirmHostId: '0123456789abcdef',
        actor: 'human_sidecar',
      }).success,
      true,
    );
  });
});

// Phase 2B unit tests: SwarmCorrelator v1 & tailing, LocalHubStore config patches, Hub IPC server push & Stage 4.5 routes

function makeMockHubServiceForPhase2B(options = {}) {
  const dir = makeTmpDir('ag-hub-p2b-');
  const store = new LocalHubStore(dir);
  const remoteKp = generateEd25519KeyPair();
  const nowIso = new Date().toISOString();
  const card = signHostCard(
    {
      schemaVersion: 1,
      hostId: remoteKp.hostId,
      displayName: 'Remote Alpha',
      publicKeyPem: remoteKp.publicKeyPem,
      daemonVersion: '2.1.0',
      resources: { platform: 'linux', arch: 'x64', cpuCount: 8, memoryBytes: 16 * 1024 ** 3, freeMemoryBytes: 8 * 1024 ** 3 },
      drivers: [{ kind: 'agy-acp', version: '1.0.0', available: true, capabilities: ['steer'] }],
      transports: [{ kind: 'https-mtls', endpoint: 'https://remote-alpha.local:8443', tlsMode: 'mtls' }],
      workspaces: [
        {
          id: 'ws-main',
          rootPath: '/srv/ws',
          isGitRepo: true,
          allowedIsolations: ['worktree'],
          maxAllowedMode: 'turbo',
          allowTurbo: true,
          allowArtifactRead: true,
          allowContextStage: true,
          allowEphemeralBranchPush: true,
        },
      ],
      maxAllowedMode: 'turbo',
      remoteAdminStatus: 'operational',
      activeSessions: 0,
      pendingCreations: 0,
      issuedAt: nowIso,
    },
    remoteKp.privateKeyPem,
  );
  HostCardSchema.parse(card);

  store.upsertKnownHost({
    hostId: remoteKp.hostId,
    displayName: 'Remote Alpha',
    publicKeyPem: remoteKp.publicKeyPem,
    transport: { kind: 'https-mtls', endpoint: 'https://remote-alpha.local:8443', tlsMode: 'mtls' },
    fallbackTransports: [{ kind: 'ssh-stdio', endpoint: 'ops@remote-alpha.local', sshAlias: 'alpha', remoteShell: 'posix' }],
    pairedAt: nowIso,
    cachedCard: card,
  });

  const invokes = [];
  let connected = false;
  let remotePolicy = makeValidPolicyBase(remoteKp.hostId);
  remotePolicy = { ...remotePolicy, allowRemoteAdmin: true, allowEphemeralBranchPush: true };
  let remoteDaemonConfig = { httpsHost: '0.0.0.0', httpsPort: 8443, overlayEnabled: false };
  const activeSessions = new Map();
  const sessionQueue = new Map([['sess-r1', [{ turnId: 'turn-q1', requestId: 'req-q1', queuedAt: nowIso, promptPreview: 'Next prompt', position: 1, mode: 'queue', actor: 'human_cli' }]]]);

  const service = new LocalHubService({
    store,
    brainDirs: options.brainDirs,
    enableAutoUpdateTimer: false,
    enableSwarmWatch: options.enableSwarmWatch ?? false,
    fleetUpgradeExec: options.fleetUpgradeExec,
    fleetUpgradeProbe: options.fleetUpgradeProbe,
    transportFactory: () => ({
      kind: 'https-mtls',
      hostId: remoteKp.hostId,
      getActiveTransportKind: () => 'https-mtls',
      getActiveTransportKinds: () => ['https-mtls', 'ssh-stdio'],
      isConnected: () => connected,
      async connect() {
        connected = true;
        return card;
      },
      async disconnect() {
        connected = false;
      },
      async subscribeEvents() {
        return () => {};
      },
      async invoke(req) {
        invokes.push(req);
        if (req.method === 'session/create') {
          const sess = {
            sessionId: 'sess-r1',
            driverKind: 'agy-acp',
            driverSessionId: 'drv-r1',
            hostId: remoteKp.hostId,
            workspaceId: req.params.workspaceId ?? 'ws-main',
            isolationMode: req.params.isolationMode ?? 'worktree',
            effectiveMode: 'sandbox_auto',
            notInherited: [],
            lifecycle: 'idle',
            origin: req.params.origin ?? { hostId: service.identity.hostId, depth: 0, onComplete: 'notify_origin' },
            delegationChain: req.params.delegationChain ?? [],
            lastEventSeq: 1,
            queuedCount: 0,
            inputNeeded: [],
            model: req.params.model ?? 'example-model-a',
            createdAt: nowIso,
            updatedAt: nowIso,
          };
          activeSessions.set(sess.sessionId, sess);
          return { session: sess, effectiveMode: 'sandbox_auto', notInherited: [] };
        }
        if (req.method === 'session/message') {
          return { status: 'sent', turnId: 'turn-r1', queuedCount: 0 };
        }
        if (req.method === 'session/get') {
          return activeSessions.get(req.params.sessionId);
        }
        if (req.method === 'session/pushEphemeralBranch') {
          return { branchName: 'swarm/test/worker', commitSha: 'a'.repeat(40), remoteName: 'origin', pushedAt: nowIso };
        }
        if (req.method === 'host/getConfig') {
          return {
            hostId: remoteKp.hostId,
            hostPolicy: remotePolicy,
            daemonConfig: remoteDaemonConfig,
            remoteAdminStatus: 'operational',
            configHash: 'hash-remote-1',
            capturedAt: nowIso,
          };
        }
        if (req.method === 'host/updatePolicy') {
          remotePolicy = { ...remotePolicy, ...req.params.patch };
          return { policy: remotePolicy, hotReloaded: true, restartRequired: false, diffSummary: Object.keys(req.params.patch ?? {}), configHash: 'hash-remote-2' };
        }
        if (req.method === 'host/updateDaemonConfig') {
          remoteDaemonConfig = { ...remoteDaemonConfig, ...req.params.patch };
          return { config: remoteDaemonConfig, restartRequired: true, diffSummary: Object.keys(req.params.patch ?? {}), configHash: 'hash-remote-3' };
        }
        if (req.method === 'host/reloadOrRestart') {
          return { ok: true, action: req.params.action, restarted: req.params.action === 'restart_daemon' };
        }
        if (req.method === 'host/diagnostics') {
          return {
            hostId: remoteKp.hostId,
            displayName: 'Remote Alpha',
            daemonVersion: '2.1.0',
            capturedAt: nowIso,
            uptimeSec: 120,
            pid: 9999,
            serviceStatus: 'foreground',
            remoteAdminStatus: 'operational',
            platform: 'linux',
            arch: 'x64',
            cpuCount: 8,
            memoryBytes: 16 * 1024 ** 3,
            freeMemoryBytes: 8 * 1024 ** 3,
            activeSessions: activeSessions.size,
            pendingCreations: 0,
            transportDiagnostics: [{ transport: 'https-mtls', healthy: true, rttMs: 5 }],
            drivers: [{ kind: 'agy-acp', version: '1.0.0', available: true, capabilities: ['steer'] }],
          };
        }
        if (req.method === 'host/daemonLogTail') {
          return { entries: [{ seq: 1, timestamp: nowIso, level: 'info', message: 'Remote daemon healthy', hostId: remoteKp.hostId }] };
        }
        if (req.method === 'session/updateControl') {
          const existing = activeSessions.get(req.params.sessionId);
          if (existing) {
            activeSessions.set(req.params.sessionId, {
              ...existing,
              ...(req.params.model ? { model: req.params.model } : {}),
              ...(req.params.mode ? { effectiveMode: req.params.mode } : {}),
            });
          }
          return {
            ok: true,
            applied: true,
            sessionId: req.params.sessionId,
            model: req.params.model ?? existing?.model ?? 'example-model-b',
            effectiveMode: req.params.mode ?? existing?.effectiveMode ?? 'sandbox_auto',
            appliedAt: nowIso,
          };
        }
        if (req.method === 'session/getTurnQueue') {
          return { sessionId: req.params.sessionId, queue: sessionQueue.get(req.params.sessionId) ?? [] };
        }
        if (req.method === 'session/cancelQueuedTurn') {
          const prev = sessionQueue.get(req.params.sessionId) ?? [];
          const next = prev.filter((item) => item.turnId !== req.params.turnId);
          sessionQueue.set(req.params.sessionId, next);
          return { sessionId: req.params.sessionId, turnId: req.params.turnId, cancelled: next.length < prev.length };
        }
        if (req.method === 'events/history') {
          return {
            events: [
              {
                eventSeq: 42,
                eventId: 'ev-42',
                hostId: remoteKp.hostId,
                sessionId: req.params.sessionId ?? 'sess-r1',
                type: 'turn.completed',
                timestamp: nowIso,
                payload: { text: 'Completed slice' },
              },
            ],
            hasMore: false,
            oldestSeq: 42,
            newestSeq: 42,
          };
        }
        throw new Error(`Unhandled mock RPC method: ${req.method}`);
      },
    }),
  });

  service.manageLease({
    action: 'create',
    hostId: remoteKp.hostId,
    allowedWorkspaces: ['*'],
    maxMode: 'turbo',
    confirmTurbo: true,
    ttlSec: 3600,
  });

  return { dir, store, remoteKp, service, invokes };
}

describe('SwarmCorrelator v1 paths, incremental tailing, channels, delegationEdges & fs.watch (Phase 2B)', () => {
  it('supports flat and v1/<realm>/<actor>/<leaf> paths read-only while blocking traversal and symlink escapes', () => {
    const root = makeTmpDir('ag-swarm-v1-');
    const brainDir = join(root, 'brain');
    const outsideDir = join(root, 'outside');
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(outsideDir, 'board.jsonl'), '{"seq":1,"agent":"evil","text":"escaped","time":"2026-01-01T00:00:00Z"}\n');

    const v1Id = 'v1/cloud-prod/alice@example.com/swarm-leaf-1';
    const flatId = 'swarm-flat-uuid-01';
    assert.equal(validateSwarmId(v1Id), true);
    assert.equal(validateSwarmId(flatId), true);
    assert.equal(validateSwarmId('v2/realm/actor/leaf'), false);
    assert.equal(validateSwarmId('v1/realm/../evil/leaf'), false);
    assert.equal(validateSwarmId('v1/realm/actor/leaf:1'), false);
    assert.equal(validateSwarmId('v1/realm/actor/leaf.lock'), false);

    const v1SwarmDir = join(brainDir, 'v1', 'cloud-prod', 'alice@example.com', 'swarm-leaf-1', '.system_generated', 'swarm');
    const flatSwarmDir = join(brainDir, flatId, '.system_generated', 'swarm');
    mkdirSync(v1SwarmDir, { recursive: true });
    mkdirSync(flatSwarmDir, { recursive: true });

    writeFileSync(
      join(v1SwarmDir, 'members.json'),
      JSON.stringify({ title: 'V1 Cloud Swarm', members: { coordinator: { role: 'coordinator', phase: 'RUNNING', wake_mode: 'mentions', killed: false } } }),
    );
    writeFileSync(
      join(v1SwarmDir, 'board.jsonl'),
      JSON.stringify({ seq: 1, agent: 'coordinator', text: 'Bootstrap v1 swarm', time: '2026-01-01T00:00:00Z' }) + '\n',
    );
    writeFileSync(
      join(flatSwarmDir, 'plan.json'),
      JSON.stringify({ title: 'Flat Swarm', tasks: { t1: 'Build parser' }, threads: [{ id: 'th-1', title: 'Parser', tasks: ['t1'] }] }),
    );

    const escapedLeaf = join(brainDir, 'v1', 'cloud-prod', 'alice@example.com', 'escaped-leaf');
    try {
      symlinkSync(outsideDir, escapedLeaf, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      // Symlink privilege may vary in locked-down Windows CI; containment check below still executes when created.
    }

    const discovered = discoverLocalSwarmIds({ brainDirs: [brainDir] });
    assert.deepEqual(discovered, [flatId, v1Id]);

    const correlator = new SwarmCorrelator({ brainDirs: [brainDir], localHostId: 'hub-local-1' });
    const v1BeforeFiles = readdirSync(v1SwarmDir);
    const snapV1 = correlator.readLocalSwarm(v1Id);
    const v1AfterFiles = readdirSync(v1SwarmDir);

    assert.ok(snapV1);
    assert.equal(snapV1.members?.title, 'V1 Cloud Swarm');
    assert.equal(snapV1.localBoardPosts.length, 1);
    assert.deepEqual(v1AfterFiles, v1BeforeFiles, 'SwarmCorrelator must stay strictly read-only on .system_generated/swarm');

    assert.throws(
      () => correlator.readLocalSwarm('v1/cloud-prod/alice@example.com/../evil'),
      (err) => err instanceof SwarmContainmentError && err.code === 'INVALID_SWARM_ID',
    );
    correlator.close();
  });

  it('tails board.jsonl incrementally, bounds localBoardPosts to 200 entries, handles truncation, derives localChannels and delegationEdges', () => {
    const root = makeTmpDir('ag-swarm-tail-');
    const brainDir = join(root, 'brain');
    const swarmId = 'v1/org-east/builder@example.com/tail-test-1';
    const swarmDir = join(brainDir, 'v1', 'org-east', 'builder@example.com', 'tail-test-1', '.system_generated', 'swarm');
    mkdirSync(swarmDir, { recursive: true });
    const boardPath = join(swarmDir, 'board.jsonl');

    writeFileSync(
      boardPath,
      [
        JSON.stringify({ seq: 1, agent: 'coordinator', text: 'Create ops channel', time: '2026-01-01T00:00:01Z', control: { op: 'create', channel: 'ops', topic: 'Deployments' } }),
        JSON.stringify({ seq: 2, agent: 'worker-a', text: 'Ready in ops', time: '2026-01-01T00:00:02Z', channel: 'ops' }),
        JSON.stringify({ seq: 3, agent: 'coordinator', text: 'Hello main board', time: '2026-01-01T00:00:03Z' }),
      ].join('\n') + '\n',
    );

    const correlator = new SwarmCorrelator({ brainDirs: [brainDir], localHostId: 'hub-local-1' });
    const first = correlator.readLocalSwarm(swarmId);
    assert.ok(first);
    assert.equal(first.boardHeadSeq, 3);
    assert.equal(first.localBoardPosts.length, 3);
    assert.equal(first.localChannels.find((c) => c.name === 'ops')?.topic, 'Deployments');
    assert.equal(first.localChannels.find((c) => c.name === 'ops')?.memberCount, 2);

    // Append 230 more posts -> tailer only parses appended delta and bounds localBoardPosts to 200
    const appended = [];
    for (let seq = 4; seq <= 233; seq += 1) {
      appended.push(JSON.stringify({ seq, agent: `worker-${seq % 3}`, text: `Msg ${seq}`, time: '2026-01-01T00:01:00Z', channel: 'ops' }));
    }
    appended.push(JSON.stringify({ seq: 234, agent: 'coordinator', text: 'Archive ops', time: '2026-01-01T00:02:00Z', control: { op: 'archive', channel: 'ops' } }));
    appendFileSync(boardPath, appended.join('\n') + '\n');

    const second = correlator.readLocalSwarm(swarmId);
    assert.ok(second);
    assert.equal(second.boardHeadSeq, 234);
    assert.equal(second.localBoardPosts.length, 200);
    assert.equal(second.localBoardPosts[0].seq, 35);
    assert.equal(second.localBoardPosts[199].seq, 234);
    assert.equal(second.localChannels.find((c) => c.name === 'ops')?.archived, true);

    const remoteSessions = [
      {
        sessionId: 'sess-child-1',
        driverKind: 'agy-acp',
        driverSessionId: 'drv-1',
        hostId: 'host-remote-1',
        isolationMode: 'worktree',
        effectiveMode: 'sandbox_auto',
        notInherited: [],
        lifecycle: 'running',
        origin: { hostId: 'hub-local-1', conversationId: 'conv-root-1', depth: 1, onComplete: 'notify_origin' },
        delegationChain: [{ hostId: 'hub-local-1', sessionId: 'sess-parent-1', depth: 0, effectiveMode: 'sandbox_auto' }],
        swarmContext: { swarmId, workerName: 'remote-builder', role: 'worker' },
        lastEventSeq: 2,
        queuedCount: 0,
        inputNeeded: [],
        createdAt: '2026-01-01T00:00:00Z',
        updatedAt: '2026-01-01T00:02:00Z',
      },
    ];
    const correlated = correlator.correlateWorkstreams({ sessions: remoteSessions, swarmId });
    assert.equal(correlated.length, 1);
    const snap = SwarmWorkstreamSnapshotSchema.parse(correlated[0]);
    assert.equal(snap.localBoardPosts?.length, 200);
    assert.equal(snap.localChannels?.find((c) => c.name === 'ops')?.archived, true);
    assert.equal(snap.delegationEdges?.[0]?.parentSessionId, 'sess-parent-1');
    assert.equal(snap.delegationEdges?.[0]?.childSessionId, 'sess-child-1');
    assert.equal(snap.delegationEdges?.[0]?.hopDepth, 1);

    // Truncate / rotate board.jsonl to smaller content -> offset resets cleanly
    writeFileSync(boardPath, JSON.stringify({ seq: 1, agent: 'fresh', text: 'Rotated board', time: '2026-01-01T00:03:00Z' }) + '\n');
    const afterTruncate = correlator.readLocalSwarm(swarmId);
    assert.ok(afterTruncate);
    assert.equal(afterTruncate.boardHeadSeq, 1);
    assert.equal(afterTruncate.localBoardPosts.length, 1);
    assert.equal(afterTruncate.localBoardPosts[0].text, 'Rotated board');
    correlator.close();
  });

  it('coalesces rapid local brain changes via debounced fs.watch and notifies onLocalSwarmChanged', async () => {
    const root = makeTmpDir('ag-swarm-watch-');
    const brainDir = join(root, 'brain');
    const swarmId = 'swarm-watch-1';
    const swarmDir = join(brainDir, swarmId, '.system_generated', 'swarm');
    mkdirSync(swarmDir, { recursive: true });
    const boardPath = join(swarmDir, 'board.jsonl');
    writeFileSync(boardPath, JSON.stringify({ seq: 1, agent: 'coordinator', text: 'init', time: '2026-01-01T00:00:00Z' }) + '\n');

    const triggered = [];
    const correlator = new SwarmCorrelator({
      brainDirs: [brainDir],
      watchDebounceMs: 120,
      watchPollIntervalMs: 150,
      onLocalSwarmChanged: (changedId) => triggered.push(changedId),
    });

    try {
      appendFileSync(boardPath, JSON.stringify({ seq: 2, agent: 'worker-1', text: 'burst-1', time: '2026-01-01T00:00:01Z' }) + '\n');
      appendFileSync(boardPath, JSON.stringify({ seq: 3, agent: 'worker-2', text: 'burst-2', time: '2026-01-01T00:00:02Z' }) + '\n');
      await new Promise((r) => setTimeout(r, 450));
      assert.ok(triggered.includes(swarmId), `Expected watch callback for ${swarmId}, got: ${JSON.stringify(triggered)}`);
    } finally {
      correlator.close();
    }
  });
});

describe('LocalHubStore HubConfig/KnownHost patches, live IPC push, actor provenance & Stage 4.5 HubService RPCs (Phase 2B)', () => {
  it('validates and persists updateHubConfig and updateKnownHost cleanly', () => {
    const dir = makeTmpDir('ag-store-p2b-');
    const store = new LocalHubStore(dir);
    const kp = generateEd25519KeyPair();
    store.upsertKnownHost({
      hostId: kp.hostId,
      displayName: 'Old Name',
      publicKeyPem: kp.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://old.local:8443', tlsMode: 'mtls' },
      fallbackTransports: [{ kind: 'ssh-stdio', endpoint: 'dev@old.local', sshAlias: 'old-box', remoteShell: 'posix' }],
      pairedAt: new Date().toISOString(),
    });

    const hubRes = store.updateHubConfig({
      defaultMode: 'sandbox_auto',
      failbackProbeIntervalMs: 25_000,
      defaultTransportOrder: ['https-mtls', 'ssh-stdio', 'https-mtls'],
    });
    assert.deepEqual(hubRes.config.defaultTransportOrder, ['https-mtls', 'ssh-stdio']);
    assert.equal(store.loadHubConfig().failbackProbeIntervalMs, 25_000);
    assert.throws(() => store.updateHubConfig({ failbackProbeIntervalMs: -5 }));

    const khRes = store.updateKnownHost(kp.hostId, {
      displayName: 'Renamed Box',
      defaultMode: 'bridged',
      sshAlias: 'new-alias',
      remoteShell: 'win-pwsh',
      overlayOnly: true,
      fallbackTransports: [],
      transportOrder: ['ssh-stdio', 'https-mtls'],
    });
    assert.equal(khRes.host.displayName, 'Renamed Box');
    assert.equal(khRes.host.defaultMode, 'bridged');
    assert.equal(khRes.host.transport.overlayOnly, true);
    assert.deepEqual(khRes.host.transportOrder, ['ssh-stdio', 'https-mtls']);
    // Replacing fallbackTransports with [] removed stale ssh-stdio unless synthesized by sshAlias; since sshAlias was passed, check only new-alias remains
    const sshTransports = (khRes.host.transports ?? []).filter((t) => t.kind === 'ssh-stdio');
    assert.equal(sshTransports.length, 1);
    assert.equal(sshTransports[0].sshAlias, 'new-alias');
    assert.equal(sshTransports[0].remoteShell, 'win-pwsh');
  });

  it('pushes live ipc/event notifications on hub/subscribeEvents, cleans up closed sockets, enforces actor anti-spoofing, tracks transport RTT & runs Stage 4.5 HubService RPCs + fleet upgrade', async () => {
    const brainDir = makeTmpDir('ag-hub-brain-p2b-');
    const swarmId = 'swarm-live-push-1';
    const swarmDir = join(brainDir, swarmId, '.system_generated', 'swarm');
    mkdirSync(swarmDir, { recursive: true });
    writeFileSync(join(swarmDir, 'board.jsonl'), JSON.stringify({ seq: 1, agent: 'coordinator', text: 'start', time: '2026-01-01T00:00:00Z' }) + '\n');

    const upgradeExecCalls = [];
    const { dir, remoteKp, service } = makeMockHubServiceForPhase2B({
      brainDirs: [brainDir],
      enableSwarmWatch: true,
      fleetUpgradeExec: async (file, args) => {
        upgradeExecCalls.push({ file, args });
        return { stdout: '', stderr: '', exitCode: 0 };
      },
      fleetUpgradeProbe: async (target) => ({ ok: true, daemonVersion: target.isLocal ? '2.1.0' : '2.2.0' }),
    });

    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `p2b-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const running = await startHubIpcServer({ service, endpointPath });
    let sidecarClient;
    let appClient;
    let agentClient;

    try {
      sidecarClient = await connectLocalIpcClient({
        endpointPath: running.descriptor.pipeOrSocket,
        bootToken: running.descriptor.bootToken,
        clientKind: 'sidecar_ui',
      });
      appClient = await connectLocalIpcClient({
        endpointPath: running.descriptor.pipeOrSocket,
        bootToken: running.descriptor.bootToken,
        clientKind: 'mcp_app_ui',
      });
      agentClient = await connectLocalIpcClient({
        endpointPath: running.descriptor.pipeOrSocket,
        bootToken: running.descriptor.agentBootToken ?? running.descriptor.bootToken,
        clientKind: 'mcp_agent',
      });
      const receivedSidecar = [];
      const receivedApp = [];
      sidecarClient.onNotification((method, params) => {
        if (method === 'ipc/event') receivedSidecar.push(params.event);
      });
      appClient.onNotification((method, params) => {
        if (method === 'ipc/event') receivedApp.push(params.event);
      });

      const subRes = await sidecarClient.request('hub/subscribeEvents', {});
      assert.equal(subRes.subscribed, true);
      await appClient.request('hub/subscribeEvents', {});

      // 1. Live push of host.config_updated from hub/updateHubConfig
      await sidecarClient.request('hub/updateHubConfig', {
        patch: { defaultMode: 'sandbox_auto', failbackProbeIntervalMs: 18_000 },
      });

      // 2. Live push of swarm.local_updated from fs.watch
      appendFileSync(join(swarmDir, 'board.jsonl'), JSON.stringify({ seq: 2, agent: 'worker-1', text: 'update', time: '2026-01-01T00:00:05Z' }) + '\n');

      // Wait briefly for debounce + async socket notification delivery
      await new Promise((r) => setTimeout(r, 450));
      assert.ok(receivedSidecar.some((e) => e.type === 'host.config_updated'));
      assert.ok(receivedSidecar.some((e) => e.type === 'swarm.local_updated'));
      assert.equal(receivedApp.length >= 2, true);

      // 3. Unsubscribe + closed socket cleanup
      await appClient.request('hub/unsubscribeEvents', {});
      const appCountAfterUnsub = receivedApp.length;
      sidecarClient.close();
      await new Promise((r) => setTimeout(r, 60));

      // 4. Transport diagnostics RTT attached on HostCard & getHostDiagnostics
      const hostsRes = await appClient.request('hub/listHosts', { includeOffline: true });
      assert.equal(hostsRes.hosts.length, 1);
      const cardDiag = hostsRes.hosts[0].transportDiagnostics?.find((d) => d.transport === 'https-mtls');
      assert.ok(cardDiag);
      assert.equal(cardDiag.healthy, true);
      assert.equal(typeof cardDiag.rttMs, 'number');

      const hostDiag = await appClient.request('hub/getHostDiagnostics', { hostId: remoteKp.hostId });
      assert.equal(hostDiag.hostId, remoteKp.hostId);
      assert.ok(hostDiag.transportDiagnostics.some((d) => d.transport === 'https-mtls' && d.healthy));

      // 5. Actor anti-spoofing + audit provenance on createSession / sendMessage
      await assert.rejects(
        () =>
          agentClient.request('hub/createSession', {
            requestId: 'req-spoof-1',
            prompt: 'hi',
            isolationMode: 'worktree',
            actor: 'human_mcp_app',
          }),
        /Forbidden.*spoof/i,
      );
      await assert.rejects(
        () =>
          agentClient.request('hub/sendMessage', {
            requestId: 'req-spoof-2',
            hostId: remoteKp.hostId,
            sessionId: 'sess-r1',
            message: 'hi',
            actor: 'human_sidecar',
          }),
        /Forbidden.*spoof/i,
      );

      const humanCreated = await appClient.request('hub/createSession', {
        requestId: 'req-human-1',
        hostId: remoteKp.hostId,
        workspaceId: 'ws-main',
        isolationMode: 'worktree',
        prompt: 'Inspect status',
        model: 'example-model-a',
      });
      assert.equal(humanCreated.sessionId, 'sess-r1');
      const sessState = await appClient.request('hub/getSession', {
        hostId: remoteKp.hostId,
        sessionId: 'sess-r1',
      });
      assert.equal(sessState.session.initiatedByActor, 'human_mcp_app');

      await appClient.request('hub/sendMessage', {
        requestId: 'req-msg-1',
        hostId: remoteKp.hostId,
        sessionId: 'sess-r1',
        message: 'secret prompt content must not appear in audit',
      });
      const auditTail = await appClient.request('hub/readAudit', { limit: 20 });
      assert.ok(auditTail.entries.some((e) => e.event === 'session.created' && e.actor === 'human_mcp_app'));
      assert.ok(auditTail.entries.some((e) => e.event === 'session.message_sent' && e.actor === 'human_mcp_app'));
      assert.equal(JSON.stringify(auditTail).includes('secret prompt content'), false);

      // 6. Stage 4.5 Remote & Local Admin / Session Control / Fleet Upgrade RPCs
      const remoteCfg = await appClient.request('hub/getHostConfig', { hostId: remoteKp.hostId });
      assert.equal(remoteCfg.configHash, 'hash-remote-1');
      const polRes = await appClient.request('hub/updateHostPolicy', {
        hostId: remoteKp.hostId,
        patch: { approvalTimeoutSec: 450 },
      });
      assert.equal(polRes.hotReloaded, true);

      const dCfgRes = await appClient.request('hub/updateHostDaemonConfig', {
        hostId: remoteKp.hostId,
        patch: { httpsPort: 9443 },
      });
      assert.equal(dCfgRes.restartRequired, true);

      const reloadRes = await appClient.request('hub/reloadOrRestartHost', {
        hostId: remoteKp.hostId,
        action: 'reload_policy',
        confirmHostId: remoteKp.hostId,
      });
      assert.equal(reloadRes.ok, true);

      const logsRes = await appClient.request('hub/getHostDaemonLogs', { hostId: remoteKp.hostId });
      assert.equal(logsRes.entries[0].message, 'Remote daemon healthy');

      const ctrlRes = await appClient.request('hub/updateSessionControl', {
        hostId: remoteKp.hostId,
        sessionId: 'sess-r1',
        model: 'example-model-b',
        mode: 'bridged',
      });
      assert.equal(ctrlRes.model, 'example-model-b');
      assert.equal(ctrlRes.effectiveMode, 'bridged');

      const qRes = await appClient.request('hub/getSessionQueue', {
        hostId: remoteKp.hostId,
        sessionId: 'sess-r1',
      });
      assert.equal(qRes.queue.length, 1);

      const cancelQ = await appClient.request('hub/cancelQueuedTurn', {
        hostId: remoteKp.hostId,
        sessionId: 'sess-r1',
        turnId: 'turn-q1',
      });
      assert.equal(cancelQ.cancelled, true);

      const histRes = await appClient.request('hub/getSessionHistory', {
        hostId: remoteKp.hostId,
        sessionId: 'sess-r1',
      });
      assert.equal(histRes.events.length, 1);

      // Local stopped daemon fallback: atomic host-policy.json + optimistic concurrency + daemon-config.json redaction
      const localCfg = await appClient.request('hub/getHostConfig', { hostId: service.identity.hostId });
      const localPol = await appClient.request('hub/updateHostPolicy', {
        hostId: service.identity.hostId,
        patch: { auditEnabled: true, approvalTimeoutSec: 420 },
        expectedConfigHash: localCfg.configHash,
      });
      assert.equal(localPol.hotReloaded, false);
      assert.equal(localPol.restartRequired, true);
      await assert.rejects(
        () =>
          appClient.request('hub/updateHostPolicy', {
            hostId: service.identity.hostId,
            patch: { approvalTimeoutSec: 500 },
            expectedConfigHash: 'stale-hash-value',
          }),
        /CONFIG_HASH_MISMATCH/,
      );

      // Fleet upgrade dry-run canary -> remote -> local ordering + upgrade.progress events via re-subscribed client
      await appClient.request('hub/subscribeEvents', {});
      const dryJob = await appClient.request('hub/runFleetUpgrade', {
        dryRun: true,
        canaryHost: remoteKp.hostId,
        expectedVersion: '2.2.0',
      });
      assert.equal(dryJob.status, 'completed');
      assert.equal(dryJob.hosts.length, 2);
      assert.equal(dryJob.hosts[0].role, 'canary');
      assert.equal(dryJob.hosts[0].hostId, remoteKp.hostId);
      assert.equal(dryJob.hosts[1].role, 'local');
      assert.equal(dryJob.hosts[1].status, 'planned');

      const statusRes = await appClient.request('hub/getFleetUpgradeStatus', { jobId: dryJob.jobId });
      assert.equal(statusRes.job?.jobId, dryJob.jobId);
      await new Promise((r) => setTimeout(r, 80));
      assert.ok(receivedApp.length > appCountAfterUnsub);
      assert.ok(receivedApp.some((e) => e.type === 'upgrade.progress'));
      assert.equal(upgradeExecCalls.length, 0);

      // Verify helper target ordering directly
      const targets = buildFleetUpgradeTargetsFromHosts({
        knownHosts: service.store.loadKnownHosts(),
        localHostId: service.identity.hostId,
      });
      const ordered = orderFleetUpgradeTargets(targets, remoteKp.hostId);
      assert.equal(ordered[0].role, 'canary');
      assert.equal(ordered[ordered.length - 1].isLocal, true);

      // Verify async non-dryRun fleet upgrade + automatic rollback when post-upgrade probe fails
      const bundleFile = join(dir, 'mock-host-bundle.mjs');
      const bundleBytes = Buffer.from('// mock remote host bundle\nexport const version = "2.2.0";\n', 'utf8');
      writeFileSync(bundleFile, bundleBytes);
      const { createHash } = await import('node:crypto');
      const bundleSha = createHash('sha256').update(bundleBytes).digest('hex');

      const rollbackExecCalls = [];
      let probeShouldFail = true;
      const asyncService = new LocalHubService({
        store: service.store,
        enableAutoUpdateTimer: false,
        enableSwarmWatch: false,
        fleetUpgradeExec: async (file, args) => {
          rollbackExecCalls.push({ file, args });
          const cmd = args[args.length - 1] ?? '';
          if (file === 'ssh' && cmd.includes('sha256sum')) {
            return { stdout: `${bundleSha}  remote\n`, stderr: '', exitCode: 0 };
          }
          return { stdout: '', stderr: '', exitCode: 0 };
        },
        fleetUpgradeProbe: async () => {
          if (probeShouldFail) {
            probeShouldFail = false;
            return { ok: false, error: 'Simulated post-upgrade probe failure' };
          }
          return { ok: true, daemonVersion: '2.1.0' };
        },
      });
      try {
        const upgradeEvents = [];
        asyncService.subscribeEvents((_seq, ev) => {
          if (ev.type === 'upgrade.progress') upgradeEvents.push(ev);
        });
        const asyncJob = await asyncService.runFleetUpgrade({
          canaryHost: remoteKp.hostId,
          sourceHostPath: bundleFile,
          expectedVersion: '2.2.0',
        });
        assert.equal(asyncJob.status, 'running');
        // Wait for async rollout + rollback to complete
        let finalJob = asyncJob;
        for (let attempt = 0; attempt < 30; attempt += 1) {
          finalJob = asyncService.getFleetUpgradeStatus({ jobId: asyncJob.jobId }).job;
          if (finalJob.status !== 'running' && finalJob.status !== 'queued') break;
          await new Promise((r) => setTimeout(r, 30));
        }
        assert.equal(finalJob.status, 'aborted');
        assert.equal(finalJob.aborted, true);
        assert.equal(finalJob.hosts[0].status, 'rolled_back');
        assert.equal(finalJob.hosts[0].rollbackSucceeded, true);
        assert.equal(finalJob.hosts[1].status, 'skipped');
        assert.ok(rollbackExecCalls.length >= 4);
        assert.ok(upgradeEvents.some((ev) => ev.payload.hostStatus === 'rolling_back'));
        assert.ok(upgradeEvents.some((ev) => ev.payload.hostStatus === 'rolled_back'));
      } finally {
        await asyncService.stop();
      }
    } finally {
      agentClient?.close();
      appClient?.close();
      sidecarClient?.close();
      await running.close();
      await service.stop();
    }
  });
});

