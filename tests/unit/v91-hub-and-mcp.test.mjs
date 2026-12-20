import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  connectLocalIpcClient,
  createGoogleOidcBrokerAttestation,
  createPairingToken,
  DEFAULT_MCP_SNAPSHOT_BYTES,
  DEFAULT_WAIT_EVENT_TYPES,
  deriveIpcEndpointPath,
  encodePairingToken,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  UNTRUSTED_REMOTE_NOTICE,
} from '../../packages/protocol/dist/index.js';
import {
  LocalHubService,
  LocalHubStore,
  startHubIpcServer,
  UpdateEngine,
} from '../../packages/local-hub/dist/index.js';
import {
  createMcpSession,
  handleAgentToolCall,
} from '../../packages/mcp-server/dist/index.js';

const tempDirs = [];
function makeTempDir(prefix = 'ag-v91-hub-mcp-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
  }
});

function makeHostCard(kp, displayName, extra = {}) {
  return {
    schemaVersion: 1,
    hostId: kp.hostId,
    displayName,
    publicKeyPem: kp.publicKeyPem,
    daemonVersion: '9.1.0',
    resources: {
      platform: 'linux',
      arch: 'x64',
      cpuCount: 8,
      memoryBytes: 16 * 1024 ** 3,
      freeMemoryBytes: 10 * 1024 ** 3,
    },
    drivers: [
      {
        kind: 'agy-acp',
        version: '1.5.23',
        available: true,
        capabilities: ['fork', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
      },
    ],
    transports: [
      {
        kind: 'https-mtls',
        endpoint: `https://${displayName.toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}:8443`,
      },
    ],
    workspaces: [
      {
        id: 'app-repo',
        rootPath: '/srv/app-repo',
        isGitRepo: true,
        defaultBranch: 'main',
        allowedIsolations: ['worktree', 'folder'],
        maxAllowedMode: 'turbo',
        allowTurbo: true,
        allowArtifactRead: true,
        allowContextStage: true,
      },
    ],
    maxAllowedMode: 'turbo',
    activeSessions: 0,
    pendingCreations: 0,
    issuedAt: new Date().toISOString(),
    ...extra,
  };
}

function makeSignedAuthSession(brokerUrl, deviceIdentity, principalOverrides = {}) {
  const brokerKey = generateEd25519KeyPair();
  const now = Date.now();
  const attestation = createGoogleOidcBrokerAttestation({
    attestationId: `att-v91-${randomBytes(4).toString('hex')}`,
    brokerUrl,
    brokerKeyId: 'kid-v91',
    brokerPublicKeyPem: brokerKey.publicKeyPem,
    brokerPrivateKeyPem: brokerKey.privateKeyPem,
    devicePublicKeyPem: deviceIdentity.publicKeyPem,
    devicePrivateKeyPem: deviceIdentity.privateKeyPem,
    principal: {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'user-sub-v91',
      email: 'owner@example.com',
      emailVerified: true,
      ...principalOverrides,
    },
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 86_400_000).toISOString(),
  });
  return {
    schemaVersion: 1,
    brokerUrl,
    hostId: deviceIdentity.hostId,
    principal: attestation.principal,
    attestation,
    trustedBrokers: [
      { brokerUrl, keyId: 'kid-v91', publicKeyPem: brokerKey.publicKeyPem },
    ],
    signedInAt: attestation.issuedAt,
    expiresAt: attestation.expiresAt,
  };
}

function makeFakeLocalAttachClient(getCard) {
  let connected = false;
  return {
    isConnected() {
      return connected;
    },
    getHostId() {
      return getCard().hostId;
    },
    isUsingA2a() {
      return false;
    },
    getVerifiedAgentCard() {
      return undefined;
    },
    getActiveA2aBinding() {
      return undefined;
    },
    async connect() {
      connected = true;
      return true;
    },
    async invoke(method) {
      if (method === 'host/card') return getCard();
      if (method === 'session/list') return { sessions: [] };
      throw new Error(`Unexpected local attach method: ${method}`);
    },
    close() {
      connected = false;
    },
  };
}

function makeBasicAdapter(hostId, cardOrFn, invokeImpl) {
  let connected = false;
  return {
    kind: 'https-mtls',
    hostId,
    async connect() {
      connected = true;
      return typeof cardOrFn === 'function' ? await cardOrFn() : cardOrFn;
    },
    async disconnect() {
      connected = false;
    },
    isConnected() {
      return connected;
    },
    getLastEventSeq() {
      return 0;
    },
    async subscribeEvents() {
      return () => {};
    },
    async invoke(req) {
      if (invokeImpl) return invokeImpl(req);
      if (req.method === 'host/card') {
        return typeof cardOrFn === 'function' ? await cardOrFn() : cardOrFn;
      }
      throw new Error(`Unexpected mock invoke: ${req.method}`);
    },
  };
}

function countOccurrences(haystack, needle) {
  let count = 0;
  let pos = 0;
  while (true) {
    const idx = haystack.indexOf(needle, pos);
    if (idx === -1) return count;
    count += 1;
    pos = idx + needle.length;
  }
}

describe('v9.1.0 Bug #1: Local HostCard Refresh TTL & Event-Driven Invalidation', () => {
  it('re-fetches local host/card on refreshCard=true, on invalidating events (0 -> 1 -> 0), and after 2s TTL', async () => {
    const dir = makeTempDir('ag-v91-bug1-');
    const store = new LocalHubStore(dir);
    const localId = store.loadOrCreateIdentity();

    let localActiveSessions = 0;
    let cardFetchCount = 0;
    const remoteKp = generateEd25519KeyPair();
    const remoteCard = makeHostCard(remoteKp, 'busy-remote', { activeSessions: 2 });

    const service = new LocalHubService({
      store,
      brainDirs: [],
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
      localAttachClientFactory: () =>
        makeFakeLocalAttachClient(() => {
          cardFetchCount += 1;
          return makeHostCard(localId, 'local-box', {
            activeSessions: localActiveSessions,
            issuedAt: new Date().toISOString(),
          });
        }),
      transportFactory: (cfg) => makeBasicAdapter(cfg.hostId, remoteCard),
    });

    try {
      // Pair busy remote host so we can also assert placement preference
      const tok = createPairingToken({
        displayName: 'busy-remote',
        publicKeyPem: remoteKp.publicKeyPem,
        privateKeyPem: remoteKp.privateKeyPem,
        endpoints: [{ kind: 'https-mtls', endpoint: 'https://busy-remote:8443' }],
      });
      service.pairHost({ pairingToken: encodePairingToken(tok) });

      // 1. Initial listHosts({ includeLocal: true }) attaches and fetches activeSessions = 0
      const list1 = await service.listHosts({ includeLocal: true });
      const local1 = list1.hosts.find((h) => h.hostId === localId.hostId);
      assert.ok(local1);
      assert.equal(local1.activeSessions, 0);
      assert.equal(cardFetchCount, 1);

      // 2. Calling ensureConnected(localId) without refreshCard within 2s uses TTL cache
      const cached = await service.ensureConnected(localId.hostId);
      assert.equal(cached.card.activeSessions, 0);
      assert.equal(cardFetchCount, 1);

      // 3. Local load rises 0 -> 1; listHosts({ includeLocal: true }) forces refreshCard=true
      localActiveSessions = 1;
      const list2 = await service.listHosts({ includeLocal: true });
      const local2 = list2.hosts.find((h) => h.hostId === localId.hostId);
      assert.equal(local2?.activeSessions, 1);
      assert.equal(cardFetchCount, 2);

      // 4. Local load drops 1 -> 0 and turn.completed arrives -> invalidates #localHostCardFetchedAtMs = 0
      localActiveSessions = 0;
      service.ingestEvent({
        eventSeq: 1,
        eventId: `${localId.hostId}:1`,
        hostId: localId.hostId,
        sessionId: 'local-sess-1',
        turnId: 'turn-1',
        type: 'turn.completed',
        timestamp: new Date().toISOString(),
        payload: { stopReason: 'end_turn' },
      });
      // Even without refreshCard=true, ensureConnected re-fetches immediately because event invalidated cache
      const afterEvent = await service.ensureConnected(localId.hostId);
      assert.equal(afterEvent.card.activeSessions, 0);
      assert.equal(cardFetchCount, 3);

      // Placement scorer prefers idle local host (load=0) over busy remote host (load=2)
      const placed = service.selectHostForSession([remoteCard, afterEvent.card], {
        workspaceId: 'app-repo',
      });
      assert.equal(placed.card.hostId, localId.hostId);

      // 5. Waiting > 2000ms expires TTL even without refreshCard=true or events
      localActiveSessions = 3;
      await new Promise((r) => setTimeout(r, 2_050));
      const afterTtl = await service.ensureConnected(localId.hostId);
      assert.equal(afterTtl.card.activeSessions, 3);
      assert.equal(cardFetchCount, 4);
    } finally {
      await service.stop();
    }
  });
});

describe('v9.1.0 Bug #4: Host Probe Timeout, Single-Flight Dedupe & Freshness Rendering', () => {
  it('bounds hanging host probes, excludes timed-out hosts when includeOffline=false, suppresses stale activeTransport, dedupes 3x concurrent connects, and formats MCP list_hosts', async () => {
    const dir = makeTempDir('ag-v91-bug4-');
    const store = new LocalHubStore(dir);
    const localId = store.loadOrCreateIdentity();

    const fastKp = generateEd25519KeyPair();
    const hangKp = generateEd25519KeyPair();
    const slowDedupeKp = generateEd25519KeyPair();

    const fastCard = makeHostCard(fastKp, 'FastBox');
    const cachedHangIssuedAt = '2026-01-10T10:00:00.000Z';
    const cachedHangLastSeenAt = '2026-01-10T10:05:00.000Z';
    const hangCachedCard = makeHostCard(hangKp, 'HungBox', { issuedAt: cachedHangIssuedAt });
    const slowDedupeCard = makeHostCard(slowDedupeKp, 'SlowBox');

    let hangAbortObserved = false;
    let slowConnectCalls = 0;

    store.upsertKnownHost({
      hostId: fastKp.hostId,
      displayName: 'FastBox',
      publicKeyPem: fastKp.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://fastbox:8443' },
      pairedAt: '2026-01-01T00:00:00.000Z',
    });
    store.upsertKnownHost({
      hostId: hangKp.hostId,
      displayName: 'HungBox',
      publicKeyPem: hangKp.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://hungbox:8443' },
      pairedAt: '2026-01-01T00:00:00.000Z',
      lastSeenAt: cachedHangLastSeenAt,
      cachedCard: hangCachedCard,
    });

    const service = new LocalHubService({
      store,
      brainDirs: [],
      hostProbeTimeoutMs: 180,
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
      localAttachClientFactory: () =>
        makeFakeLocalAttachClient(() => makeHostCard(localId, 'LocalBox')),
      transportFactory: (cfg) => {
        if (cfg.hostId === fastKp.hostId) {
          return makeBasicAdapter(cfg.hostId, fastCard);
        }
        if (cfg.hostId === hangKp.hostId) {
          return {
            kind: 'https-mtls',
            hostId: cfg.hostId,
            async connect(opts) {
              return new Promise((resolvePromise, rejectPromise) => {
                const timer = setTimeout(() => resolvePromise(hangCachedCard), 1_200);
                timer.unref();
                opts?.signal?.addEventListener(
                  'abort',
                  () => {
                    hangAbortObserved = true;
                    clearTimeout(timer);
                    const err = new Error('aborted by hub probe timeout');
                    err.name = 'AbortError';
                    rejectPromise(err);
                  },
                  { once: true },
                );
              });
            },
            async disconnect() {},
            // Intentionally return stale `true` to prove listHosts NEVER leaks stale activeTransport on probe timeout
            isConnected() {
              return true;
            },
            getLastEventSeq() {
              return 0;
            },
            async subscribeEvents() {
              return () => {};
            },
            async invoke() {
              throw new Error('offline');
            },
          };
        }
        if (cfg.hostId === slowDedupeKp.hostId) {
          let isConn = false;
          return {
            kind: 'https-mtls',
            hostId: cfg.hostId,
            async connect() {
              slowConnectCalls += 1;
              await new Promise((r) => setTimeout(r, 60));
              isConn = true;
              return slowDedupeCard;
            },
            async disconnect() {
              isConn = false;
            },
            isConnected() {
              return isConn;
            },
            getLastEventSeq() {
              return 0;
            },
            async subscribeEvents() {
              return () => {};
            },
            async invoke() {
              return slowDedupeCard;
            },
          };
        }
        throw new Error(`Unexpected hostId ${cfg.hostId}`);
      },
    });

    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `v91-bug4-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const running = await startHubIpcServer({ service, endpointPath });
    const agentClient = await connectLocalIpcClient({
      endpointPath: running.descriptor.pipeOrSocket,
      bootToken: running.descriptor.agentBootToken ?? running.descriptor.bootToken,
      clientKind: 'mcp_agent',
    });

    try {
      // 1. includeOffline=false bounds probe time and EXCLUDES hanging host
      const t0 = Date.now();
      const onlineOnly = await service.listHosts({ includeOffline: false });
      const elapsedMs = Date.now() - t0;
      assert.ok(elapsedMs < 700, `Expected bounded probe < 700ms, got ${elapsedMs}ms`);
      assert.equal(hangAbortObserved, true, 'AbortSignal must be passed and aborted on probe timeout');
      assert.deepEqual(
        onlineOnly.hosts.map((h) => h.hostId),
        [fastKp.hostId],
      );

      // 2. includeOffline=true returns cached card with probeTimedOut=true, connected=false, activeTransport=null
      const withOffline = await service.listHosts({ includeOffline: true, includeLocal: true });
      const hangFresh = withOffline.hostFreshnessById?.[hangKp.hostId];
      assert.ok(hangFresh);
      assert.equal(hangFresh.connected, false);
      assert.equal(hangFresh.probeTimedOut, true);
      assert.equal(hangFresh.lastSeenAt, cachedHangLastSeenAt);
      assert.equal(hangFresh.cardIssuedAt, cachedHangIssuedAt);
      assert.equal(withOffline.transportStatus?.[hangKp.hostId]?.connected, false);
      assert.equal(withOffline.transportStatus?.[hangKp.hostId]?.probeTimedOut, true);
      assert.equal(withOffline.transportSummaryByHostId?.[hangKp.hostId]?.activeTransport, null);
      assert.equal(withOffline.transportSummaryByHostId?.[hangKp.hostId]?.probeTimedOut, true);

      const localFresh = withOffline.hostFreshnessById?.[localId.hostId];
      assert.equal(localFresh?.connected, true);
      assert.equal(localFresh?.isLocalAttached, true);

      // 3. getOverview preserves hostStatusById string map AND includes hostFreshnessById
      const overview = await service.getOverview({ includeOffline: true });
      assert.equal(overview.hostStatusById?.[fastKp.hostId], 'online');
      assert.equal(overview.hostStatusById?.[hangKp.hostId], 'offline');
      assert.equal(overview.hostFreshnessById?.[hangKp.hostId]?.probeTimedOut, true);

      // 4. MCP list_hosts renders [This Host], probe_timeout + cached timestamp, and lastSeen
      const mcpList = await handleAgentToolCall(
        'list_hosts',
        { includeOffline: true, includeLocal: true },
        agentClient,
      );
      assert.equal(mcpList.isError, undefined);
      const text = mcpList.content[0].text;
      assert.ok(text.includes('[This Host]'), `Expected [This Host] in:\n${text}`);
      assert.ok(
        text.includes(`transport=offline (probe_timeout, cached=${cachedHangIssuedAt})`),
        `Expected probe_timeout transport label in:\n${text}`,
      );
      assert.ok(
        text.includes(`lastSeen=${cachedHangLastSeenAt}`),
        `Expected lastSeen in:\n${text}`,
      );

      // 5. 3x concurrent listHosts calls coalesce into a single connect() via #connectInFlight
      store.upsertKnownHost({
        hostId: slowDedupeKp.hostId,
        displayName: 'SlowBox',
        publicKeyPem: slowDedupeKp.publicKeyPem,
        transport: { kind: 'https-mtls', endpoint: 'https://slowbox:8443' },
        pairedAt: '2026-01-01T00:00:00.000Z',
      });
      await Promise.all([
        service.listHosts({ includeOffline: false }),
        service.listHosts({ includeOffline: false }),
        service.listHosts({ includeOffline: false }),
      ]);
      assert.equal(slowConnectCalls, 1, '3x concurrent probes must single-flight into 1 connect()');
    } finally {
      agentClient.close();
      await running.close();
    }
  });
});

describe('v9.1.0 Bug #5: Lockstep Known-Host Ownership Backfill on Live Card', () => {
  it('backfills ownerSub/identityProvider for matching verified owner and fails closed on mismatched email/key', async () => {
    const dir = makeTempDir('ag-v91-bug5-');
    const store = new LocalHubStore(dir);
    const localId = store.loadOrCreateIdentity();
    store.saveAuthSession(makeSignedAuthSession('https://broker.example.com', localId));

    const matchKp = generateEd25519KeyPair();
    const mismatchKp = generateEd25519KeyPair();

    store.upsertKnownHost({
      hostId: matchKp.hostId,
      displayName: 'SameOwnerLegacy',
      publicKeyPem: matchKp.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://same-owner:8443' },
      pairedAt: '2026-01-01T00:00:00.000Z',
    });
    store.upsertKnownHost({
      hostId: mismatchKp.hostId,
      displayName: 'OtherOwnerLegacy',
      publicKeyPem: mismatchKp.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://other-owner:8443' },
      pairedAt: '2026-01-01T00:00:00.000Z',
    });

    const matchCard = makeHostCard(matchKp, 'SameOwnerLegacy', {
      enrollmentEnabled: true,
      ownerEmail: 'owner@example.com',
    });
    const mismatchCard = makeHostCard(mismatchKp, 'OtherOwnerLegacy', {
      enrollmentEnabled: true,
      ownerEmail: 'someone-else@example.com',
    });

    const service = new LocalHubService({
      store,
      brainDirs: [],
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
      transportFactory: (cfg) =>
        makeBasicAdapter(
          cfg.hostId,
          cfg.hostId === matchKp.hostId ? matchCard : mismatchCard,
        ),
    });

    try {
      const beforeAlerts = service
        .computeHealthAlerts()
        .filter((a) => a.kind === 'legacy_peer_missing_owner_identity');
      assert.equal(beforeAlerts.length, 2);

      const listed = await service.listHosts();
      const afterMatchAlert = listed.healthAlerts?.find(
        (a) => a.kind === 'legacy_peer_missing_owner_identity' && a.hostId === matchKp.hostId,
      );
      const afterMismatchAlert = listed.healthAlerts?.find(
        (a) => a.kind === 'legacy_peer_missing_owner_identity' && a.hostId === mismatchKp.hostId,
      );
      assert.equal(afterMatchAlert, undefined, 'Backfilled same-owner host must clear health alert');
      assert.ok(afterMismatchAlert, 'Mismatched owner host must NOT be backfilled');

      const knownAfter = store.loadKnownHosts();
      const updatedMatch = knownAfter.find((h) => h.hostId === matchKp.hostId);
      const unchangedMismatch = knownAfter.find((h) => h.hostId === mismatchKp.hostId);
      assert.equal(updatedMatch?.ownerSub, 'user-sub-v91');
      assert.equal(updatedMatch?.ownerEmail, 'owner@example.com');
      assert.equal(updatedMatch?.identityProvider, 'google-oidc-broker');
      assert.equal(unchangedMismatch?.ownerSub, undefined);

      const backfillAudit = store
        .readAuditTail(20)
        .find((e) => e.event === 'host.known_host_ownership_backfilled' && e.hostId === matchKp.hostId);
      assert.ok(backfillAudit, 'Expected host.known_host_ownership_backfilled audit entry');
    } finally {
      await service.stop();
    }
  });
});

describe('v9.1.0 Bugs #6B & #6A: Default Actionable Event Filter, Ephemeral idleHeartbeatSec & MCP Progress', () => {
  it('omitted eventTypes ignores session.created/turn.started/turn.delta/turn.tool_call and wakes only on actionable events (#6B)', async () => {
    const dir = makeTempDir('ag-v91-bug6b-');
    const store = new LocalHubStore(dir);
    const hostKp = generateEd25519KeyPair();
    const service = new LocalHubService({
      store,
      brainDirs: [],
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
    });

    try {
      assert.ok(DEFAULT_WAIT_EVENT_TYPES.includes('turn.completed'));
      assert.equal(DEFAULT_WAIT_EVENT_TYPES.includes('turn.delta'), false);

      const now = new Date().toISOString();
      // Buffer noisy non-actionable events BEFORE waitEvent
      service.ingestEvent({
        eventSeq: 1,
        eventId: `${hostKp.hostId}:1`,
        hostId: hostKp.hostId,
        sessionId: 's-6b',
        type: 'session.created',
        timestamp: now,
        payload: {},
      });
      service.ingestEvent({
        eventSeq: 2,
        eventId: `${hostKp.hostId}:2`,
        hostId: hostKp.hostId,
        sessionId: 's-6b',
        type: 'turn.started',
        timestamp: now,
        payload: {},
      });
      service.ingestEvent({
        eventSeq: 3,
        eventId: `${hostKp.hostId}:3`,
        hostId: hostKp.hostId,
        sessionId: 's-6b',
        type: 'turn.delta',
        timestamp: now,
        payload: { text: 'streaming token' },
      });

      const waitPromise = service.waitEvent({
        hostId: hostKp.hostId,
        sessionIds: ['s-6b'],
        timeoutSec: 5,
      });

      setTimeout(() => {
        service.ingestEvent({
          eventSeq: 4,
          eventId: `${hostKp.hostId}:4`,
          hostId: hostKp.hostId,
          sessionId: 's-6b',
          type: 'turn.tool_call',
          timestamp: new Date().toISOString(),
          payload: { toolName: 'read_file' },
        });
      }, 25);

      setTimeout(() => {
        service.ingestEvent({
          eventSeq: 5,
          eventId: `${hostKp.hostId}:5`,
          hostId: hostKp.hostId,
          sessionId: 's-6b',
          type: 'turn.completed',
          timestamp: new Date().toISOString(),
          payload: { text: 'done' },
        });
      }, 75);

      const res = await waitPromise;
      assert.equal(res.timedOut, false);
      assert.equal(res.heartbeat, false);
      assert.equal(res.events.length, 1);
      assert.equal(res.events[0].type, 'turn.completed');
      assert.equal(res.events[0].eventSeq, 5);
    } finally {
      await service.stop();
    }
  });

  it('ephemeral idleHeartbeatSec resets on turn.delta/turn.tool_call, wakes ONLY when idle, and writes 0 entries to #eventRing (#6A)', async () => {
    const dir = makeTempDir('ag-v91-bug6a-hb-');
    const store = new LocalHubStore(dir);
    const hostKp = generateEd25519KeyPair();
    const service = new LocalHubService({
      store,
      brainDirs: [],
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
    });

    try {
      const now = new Date().toISOString();
      service.ingestEvent({
        eventSeq: 1,
        eventId: `${hostKp.hostId}:1`,
        hostId: hostKp.hostId,
        sessionId: 's-hb',
        type: 'session.created',
        timestamp: now,
        payload: {
          session: {
            sessionId: 's-hb',
            driverKind: 'agy-acp',
            driverSessionId: 'acp-hb',
            hostId: hostKp.hostId,
            workspaceId: 'app-repo',
            isolationMode: 'worktree',
            effectiveMode: 'bridged',
            notInherited: [],
            lifecycle: 'running',
            origin: { hostId: 'local', depth: 1, onComplete: 'notify_origin' },
            delegationChain: [],
            lastEventSeq: 1,
            queuedCount: 0,
            inputNeeded: [],
            createdAt: now,
            updatedAt: now,
          },
        },
      });

      const startedAt = Date.now();
      const waitPromise = service.waitEvent({
        hostId: hostKp.hostId,
        sessionIds: ['s-hb'],
        idleHeartbeatSec: 0.18,
        timeoutSec: 5,
      });

      // Stream activity resets idle timer past initial 180ms window
      setTimeout(() => {
        service.ingestEvent({
          eventSeq: 2,
          eventId: `${hostKp.hostId}:2`,
          hostId: hostKp.hostId,
          sessionId: 's-hb',
          type: 'turn.tool_call',
          timestamp: new Date().toISOString(),
          payload: { toolName: 'run_command' },
        });
      }, 70);
      setTimeout(() => {
        service.ingestEvent({
          eventSeq: 3,
          eventId: `${hostKp.hostId}:3`,
          hostId: hostKp.hostId,
          sessionId: 's-hb',
          type: 'turn.delta',
          timestamp: new Date().toISOString(),
          payload: { channel: 'message', text: 'still compiling...' },
        });
      }, 150);

      const res = await waitPromise;
      const elapsedMs = Date.now() - startedAt;

      assert.ok(
        elapsedMs >= 290,
        `Expected idle timer to reset on activity and wake >= 290ms, woke at ${elapsedMs}ms`,
      );
      assert.deepEqual(res.events, []);
      assert.equal(res.timedOut, false);
      assert.equal(res.heartbeat, true);
      assert.equal(typeof res.elapsedSec, 'number');
      assert.equal(typeof res.idleSec, 'number');
      assert.equal(res.lastToolName, 'run_command');
      assert.equal(typeof res.lastActivityAt, 'string');
      assert.equal(res.sessionLifecycles?.['s-hb'], 'running');

      // Strictly ephemeral: ZERO synthetic heartbeat rows in #eventRing or hubEventLog
      const polled = service.pollEvents({ afterEventSeq: {} }).events;
      assert.equal(polled.length, 3, 'Heartbeat must NOT append to #eventRing');
      assert.equal(service.getHubEventsSince(0).length, 3, 'Heartbeat must NOT append to #hubEventLog');
    } finally {
      await service.stop();
    }
  });

  it('emits throttled MCP notifications/progress under standard policy, cleans up timers/listeners on finish, and formats heartbeat text (#6A)', async () => {
    const dir = makeTempDir('ag-v91-bug6a-mcp-');
    const store = new LocalHubStore(dir);
    const hostKp = generateEd25519KeyPair();
    const service = new LocalHubService({
      store,
      brainDirs: [],
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
    });
    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `v91-6a-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const running = await startHubIpcServer({ service, endpointPath });
    const agentClient = await connectLocalIpcClient({
      endpointPath: running.descriptor.pipeOrSocket,
      bootToken: running.descriptor.agentBootToken ?? running.descriptor.bootToken,
      clientKind: 'mcp_agent',
    });

    const notifications = [];
    const mcp = createMcpSession({
      agentHubClient: agentClient,
      progressIntervalMs: 60,
      onNotification: (n) => notifications.push(n),
    });

    try {
      await mcp.handleMessage({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', capabilities: {} },
      });

      // Zod rejects idleHeartbeatSec < 10 at MCP boundary
      const badHb = await mcp.handleMessage({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'wait_remote_event',
          arguments: { idleHeartbeatSec: 5, timeoutSec: 1 },
        },
      });
      assert.equal(badHb.result.isError, true);

      // Call wait_remote_event with _meta.progressToken under standard policy
      const waitCall = mcp.handleMessage({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'wait_remote_event',
          arguments: {
            hostId: hostKp.hostId,
            sessionIds: ['s-prog'],
            timeoutSec: 5,
          },
          _meta: { progressToken: 'tok-progress-91' },
        },
      });

      setTimeout(() => {
        service.ingestEvent({
          eventSeq: 1,
          eventId: `${hostKp.hostId}:1`,
          hostId: hostKp.hostId,
          sessionId: 's-prog',
          type: 'turn.tool_call',
          timestamp: new Date().toISOString(),
          payload: { toolName: 'edit_file' },
        });
      }, 50);

      setTimeout(() => {
        service.ingestEvent({
          eventSeq: 2,
          eventId: `${hostKp.hostId}:2`,
          hostId: hostKp.hostId,
          sessionId: 's-prog',
          type: 'turn.completed',
          timestamp: new Date().toISOString(),
          payload: { text: 'finished edit' },
        });
      }, 220);

      const waitResp = await waitCall;
      assert.equal(waitResp.result.isError, undefined);
      assert.equal(waitResp.result.structuredContent.events.length, 1);

      const progressFrames = notifications.filter((n) => n.method === 'notifications/progress');
      assert.ok(progressFrames.length >= 1, 'Expected at least one notifications/progress frame');
      for (const frame of progressFrames) {
        assert.equal(frame.params?.progressToken, 'tok-progress-91');
        assert.equal(typeof frame.params?.progress, 'number');
        assert.match(String(frame.params?.message ?? ''), /elapsed=\d+s, idle=\d+s/);
      }
      assert.ok(
        progressFrames.some((f) => String(f.params?.message ?? '').includes('lastTool=edit_file')),
        `Expected lastTool=edit_file in progress frames: ${JSON.stringify(progressFrames)}`,
      );

      // Cleanup check: no further progress notifications after wait_remote_event resolves
      const countAtFinish = progressFrames.length;
      await new Promise((r) => setTimeout(r, 150));
      const countAfter = notifications.filter((n) => n.method === 'notifications/progress').length;
      assert.equal(countAfter, countAtFinish, 'Progress timer must stop cleanly in finally');

      // Heartbeat MCP text formatting check
      const mockHbHub = {
        async request() {
          return {
            events: [],
            cursors: { [hostKp.hostId]: 2 },
            pendingApprovals: [],
            timedOut: false,
            heartbeat: true,
            elapsedSec: 120,
            idleSec: 60,
            lastToolName: 'grep_search',
            lastActivityAt: '2026-01-10T12:00:00.000Z',
            sessionLifecycles: { 's-prog': 'running' },
          };
        },
      };
      const hbOut = await handleAgentToolCall(
        'wait_remote_event',
        { hostId: hostKp.hostId, sessionIds: ['s-prog'], idleHeartbeatSec: 60 },
        mockHbHub,
      );
      assert.equal(hbOut.isError, undefined);
      const hbText = hbOut.content[0].text;
      assert.match(hbText, /idle heartbeat/i);
      assert.match(hbText, /elapsed=120s/);
      assert.match(hbText, /idle=60s/);
      assert.match(hbText, /lastTool=grep_search/);
      assert.match(hbText, /s-prog=running/);
    } finally {
      mcp.close();
      agentClient.close();
      await running.close();
    }
  });
});

describe('v9.1.0 Bug #7A: Single Framing Boundary Across All 4 MCP Tools', () => {
  it('enforces 32 KiB default on standard hosts, 0 unlimited on unrestrictedTurbo + caller override, and preserves 40 KiB patches/artifacts/events with intact </remote_output>', async () => {
    const dir = makeTempDir('ag-v91-bug7a-');
    const store = new LocalHubStore(dir);
    const stdKp = generateEd25519KeyPair();
    const turboKp = generateEd25519KeyPair();

    const stdCard = makeHostCard(stdKp, 'StandardBox', { unrestrictedTurbo: false });
    const turboCard = makeHostCard(turboKp, 'TurboBox', { unrestrictedTurbo: true });

    const snap20k = `${'B'.repeat(20_000)}-END20K`;
    const snap40k = `${'C'.repeat(40_000)}-END40K`;
    const snap64k = `${'D'.repeat(65_536)}-END64K`;
    const patch40k = `diff --git a/a.ts b/a.ts\n+${'P'.repeat(40_000)}\n+PATCH_END\n`;
    const artifact40k = `${'F'.repeat(40_000)}-ARTIFACT_END`;

    const makeSessionObj = (hostId, sessionId, text, supportsSteer = false) => ({
      sessionId,
      driverKind: 'agy-acp',
      driverSessionId: `acp-${sessionId}`,
      hostId,
      workspaceId: 'app-repo',
      isolationMode: 'worktree',
      effectiveMode: 'bridged',
      notInherited: [],
      lifecycle: 'completed',
      origin: { hostId: 'local', depth: 1, onComplete: 'notify_origin' },
      delegationChain: [],
      lastEventSeq: 1,
      queuedCount: 0,
      inputNeeded: [],
      supportsSteer,
      latestSnapshot: {
        turnId: 'turn-1',
        status: 'completed',
        text,
        truncated: false,
        modifiedFiles: [],
        updatedAt: new Date().toISOString(),
      },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    const service = new LocalHubService({
      store,
      brainDirs: [],
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
      transportFactory: (cfg) => {
        const card = cfg.hostId === turboKp.hostId ? turboCard : stdCard;
        return makeBasicAdapter(cfg.hostId, card, async (req) => {
          if (req.method === 'session/get') {
            if (req.params.sessionId === 's-20k') return makeSessionObj(cfg.hostId, 's-20k', snap20k);
            if (req.params.sessionId === 's-40k') return makeSessionObj(cfg.hostId, 's-40k', snap40k);
            return makeSessionObj(cfg.hostId, 's-64k', snap64k);
          }
          if (req.method === 'artifact/exportPatch') {
            return {
              patch: patch40k,
              bytes: Buffer.byteLength(patch40k, 'utf8'),
              truncated: false,
              changedFiles: ['a.ts'],
            };
          }
          if (req.method === 'artifact/fetch') {
            return {
              content: artifact40k,
              encoding: 'utf8',
              offset: 0,
              bytesRead: Buffer.byteLength(artifact40k, 'utf8'),
              totalBytes: Buffer.byteLength(artifact40k, 'utf8'),
              eof: true,
            };
          }
          return card;
        });
      },
    });

    for (const [kp, name] of [
      [stdKp, 'StandardBox'],
      [turboKp, 'TurboBox'],
    ]) {
      const tok = createPairingToken({
        displayName: name,
        publicKeyPem: kp.publicKeyPem,
        privateKeyPem: kp.privateKeyPem,
        endpoints: [{ kind: 'https-mtls', endpoint: `https://${name.toLowerCase()}:8443` }],
      });
      service.pairHost({ pairingToken: encodePairingToken(tok) });
    }

    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `v91-7a-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const running = await startHubIpcServer({ service, endpointPath });
    const agentClient = await connectLocalIpcClient({
      endpointPath: running.descriptor.pipeOrSocket,
      bootToken: running.descriptor.agentBootToken ?? running.descriptor.bootToken,
      clientKind: 'mcp_agent',
    });

    try {
      // 1. Standard host: 20 KiB snapshot returned IN FULL (NOT clamped to 16 KiB!)
      const res20k = await handleAgentToolCall(
        'get_remote_session',
        { hostId: stdKp.hostId, sessionId: 's-20k' },
        agentClient,
      );
      const text20k = res20k.structuredContent.session.latestSnapshot.text;
      assert.equal(res20k.structuredContent.maxSnapshotBytes, DEFAULT_MCP_SNAPSHOT_BYTES);
      assert.equal(res20k.structuredContent.session.latestSnapshot.truncated, false);
      assert.ok(text20k.includes('-END20K'));
      assert.ok(text20k.endsWith('</remote_output>'));
      assert.equal(countOccurrences(text20k, '<remote_output>'), 1);

      // 2. Standard host: 40 KiB snapshot truncated cleanly at 32 KiB with intact </remote_output>
      const res40k = await handleAgentToolCall(
        'get_remote_session',
        { hostId: stdKp.hostId, sessionId: 's-40k' },
        agentClient,
      );
      const text40k = res40k.structuredContent.session.latestSnapshot.text;
      assert.equal(res40k.structuredContent.session.latestSnapshot.truncated, true);
      assert.ok(text40k.includes('32 KiB'));
      assert.ok(text40k.endsWith('</remote_output>'));
      assert.equal(countOccurrences(text40k, '<remote_output>'), 1);

      // 3. Standard host: caller maxSnapshotBytes=0 cannot bypass host ceiling; 16384 tightens to 16 KiB
      const resStdZero = await handleAgentToolCall(
        'get_remote_session',
        { hostId: stdKp.hostId, sessionId: 's-40k', maxSnapshotBytes: 0 },
        agentClient,
      );
      assert.equal(resStdZero.structuredContent.maxSnapshotBytes, DEFAULT_MCP_SNAPSHOT_BYTES);
      assert.equal(resStdZero.structuredContent.session.latestSnapshot.truncated, true);

      const resStd16k = await handleAgentToolCall(
        'get_remote_session',
        { hostId: stdKp.hostId, sessionId: 's-40k', maxSnapshotBytes: 16_384 },
        agentClient,
      );
      assert.equal(resStd16k.structuredContent.maxSnapshotBytes, 16_384);
      assert.ok(resStd16k.structuredContent.session.latestSnapshot.text.includes('16 KiB'));
      assert.ok(resStd16k.structuredContent.session.latestSnapshot.text.endsWith('</remote_output>'));

      // 4. unrestrictedTurbo host: 64 KiB snapshot returned IN FULL (maxSnapshotBytes=0) + caller override
      const resTurboFull = await handleAgentToolCall(
        'get_remote_session',
        { hostId: turboKp.hostId, sessionId: 's-64k' },
        agentClient,
      );
      const textTurboFull = resTurboFull.structuredContent.session.latestSnapshot.text;
      assert.equal(resTurboFull.structuredContent.maxSnapshotBytes, 0);
      assert.equal(resTurboFull.structuredContent.session.latestSnapshot.truncated, false);
      assert.ok(textTurboFull.includes('-END64K'));
      assert.ok(textTurboFull.endsWith('</remote_output>'));
      assert.equal(countOccurrences(textTurboFull, '<remote_output>'), 1);

      const resTurboOverride = await handleAgentToolCall(
        'get_remote_session',
        { hostId: turboKp.hostId, sessionId: 's-64k', maxSnapshotBytes: 16_384 },
        agentClient,
      );
      const textTurbo16k = resTurboOverride.structuredContent.session.latestSnapshot.text;
      assert.equal(resTurboOverride.structuredContent.maxSnapshotBytes, 16_384);
      assert.equal(resTurboOverride.structuredContent.session.latestSnapshot.truncated, true);
      assert.ok(textTurbo16k.includes('16 KiB'));
      assert.ok(textTurbo16k.endsWith('</remote_output>'));

      // 5. export_remote_patch (40 KiB, maxBytes: 65536): NOT clamped to 16 KiB, intact </remote_output>
      const patchRes = await handleAgentToolCall(
        'export_remote_patch',
        { hostId: stdKp.hostId, sessionId: 's-20k', maxBytes: 65_536 },
        agentClient,
      );
      const framedPatch = patchRes.structuredContent.patch;
      assert.equal(patchRes.structuredContent.truncated, false);
      assert.ok(framedPatch.startsWith(UNTRUSTED_REMOTE_NOTICE));
      assert.ok(framedPatch.includes('+PATCH_END'));
      assert.ok(framedPatch.endsWith('</remote_output>'));
      assert.equal(countOccurrences(framedPatch, '<remote_output>'), 1);

      // 6. fetch_remote_artifact (40 KiB, length: 65536): NOT clamped to 16 KiB, intact </remote_output>
      const artRes = await handleAgentToolCall(
        'fetch_remote_artifact',
        { hostId: stdKp.hostId, sessionId: 's-20k', relativePath: 'big.txt', length: 65_536 },
        agentClient,
      );
      const framedArt = artRes.structuredContent.content;
      assert.ok(framedArt.startsWith(UNTRUSTED_REMOTE_NOTICE));
      assert.ok(framedArt.includes('-ARTIFACT_END'));
      assert.ok(framedArt.endsWith('</remote_output>'));
      assert.equal(countOccurrences(framedArt, '<remote_output>'), 1);

      // 7. wait_remote_event (40 KiB event payload text + snapshot): framed ONCE with intact </remote_output>
      service.ingestEvent({
        eventSeq: 99,
        eventId: `${stdKp.hostId}:99`,
        hostId: stdKp.hostId,
        sessionId: 's-wait-frame',
        type: 'turn.completed',
        timestamp: new Date().toISOString(),
        payload: {
          text: snap40k,
          snapshot: {
            turnId: 't-99',
            status: 'completed',
            text: snap40k,
            truncated: false,
            modifiedFiles: [],
            updatedAt: new Date().toISOString(),
          },
        },
      });
      const waitFramed = await handleAgentToolCall(
        'wait_remote_event',
        { hostId: stdKp.hostId, sessionIds: ['s-wait-frame'], timeoutSec: 2 },
        agentClient,
      );
      const evPayload = waitFramed.structuredContent.events[0].payload;
      assert.ok(evPayload.text.startsWith(UNTRUSTED_REMOTE_NOTICE));
      assert.ok(evPayload.text.endsWith('</remote_output>'));
      assert.ok(evPayload.text.includes('32 KiB'));
      assert.equal(countOccurrences(evPayload.text, '<remote_output>'), 1);
      assert.ok(evPayload.snapshot.text.endsWith('</remote_output>'));
      assert.equal(evPayload.snapshot.truncated, true);
    } finally {
      agentClient.close();
      await running.close();
    }
  });
});

describe('v9.1.0 Bugs #2 & #3: supportsSteer, STEER_UNSUPPORTED & Active-Swarm Hint', () => {
  it('surfaces supportsSteer in create/get text, formats STEER_UNSUPPORTED as actionable MCP error, and appends swarmContext hint only when active local swarm exists', async () => {
    const dir = makeTempDir('ag-v91-bug23-');
    const brainDir = makeTempDir('ag-v91-brain-');
    const swarmId = 'active-v91-swarm';
    const swarmMetaDir = join(brainDir, swarmId, '.system_generated', 'swarm');
    mkdirSync(swarmMetaDir, { recursive: true });
    writeFileSync(
      join(swarmMetaDir, 'members.json'),
      JSON.stringify({
        title: 'Active Swarm',
        members: {
          worker1: {
            conversation_id: 'conv-worker-1',
            role: 'worker',
            phase: 'RUNNING',
            wake_mode: 'working',
            killed: false,
            updated_at: new Date().toISOString(),
          },
        },
      }),
      'utf8',
    );

    const store = new LocalHubStore(dir);
    const kp = generateEd25519KeyPair();
    const card = makeHostCard(kp, 'SteerBox');

    const service = new LocalHubService({
      store,
      brainDirs: [brainDir],
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
      transportFactory: (cfg) =>
        makeBasicAdapter(cfg.hostId, card, async (req) => {
          if (req.method === 'session/create') {
            const now = new Date().toISOString();
            const sess = {
              sessionId: 'sess-no-steer',
              driverKind: 'agy-acp',
              driverSessionId: 'acp-no-steer',
              hostId: cfg.hostId,
              workspaceId: 'app-repo',
              isolationMode: 'worktree',
              effectiveMode: 'bridged',
              notInherited: [],
              lifecycle: 'running',
              origin: { hostId: 'local', depth: 1, onComplete: 'notify_origin' },
              delegationChain: [],
              lastEventSeq: 1,
              queuedCount: 0,
              inputNeeded: [],
              supportsSteer: false,
              ...(req.params.swarmContext !== undefined ? { swarmContext: req.params.swarmContext } : {}),
              createdAt: now,
              updatedAt: now,
            };
            return {
              session: sess,
              effectiveMode: 'bridged',
              notInherited: [],
              supportsSteer: false,
            };
          }
          if (req.method === 'session/get') {
            const now = new Date().toISOString();
            return {
              sessionId: req.params.sessionId,
              driverKind: 'agy-acp',
              driverSessionId: 'acp-no-steer',
              hostId: cfg.hostId,
              workspaceId: 'app-repo',
              isolationMode: 'worktree',
              effectiveMode: 'bridged',
              notInherited: [],
              lifecycle: 'running',
              origin: { hostId: 'local', depth: 1, onComplete: 'notify_origin' },
              delegationChain: [],
              lastEventSeq: 1,
              queuedCount: 0,
              inputNeeded: [],
              supportsSteer: false,
              createdAt: now,
              updatedAt: now,
            };
          }
          if (req.method === 'session/message' && req.params.mode === 'steer') {
            const err = new Error(
              'STEER_UNSUPPORTED: session driver does not support mode="steer".',
            );
            err.code = 'STEER_UNSUPPORTED';
            throw err;
          }
          return card;
        }),
    });

    const tok = createPairingToken({
      displayName: 'SteerBox',
      publicKeyPem: kp.publicKeyPem,
      privateKeyPem: kp.privateKeyPem,
      endpoints: [{ kind: 'https-mtls', endpoint: 'https://steerbox:8443' }],
    });
    service.pairHost({ pairingToken: encodePairingToken(tok) });

    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `v91-23-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const running = await startHubIpcServer({ service, endpointPath });
    const agentClient = await connectLocalIpcClient({
      endpointPath: running.descriptor.pipeOrSocket,
      bootToken: running.descriptor.agentBootToken ?? running.descriptor.bootToken,
      clientKind: 'mcp_agent',
    });

    const prevDelegationEnv = process.env.AG_REMOTE_DELEGATION_CHAIN;
    delete process.env.AG_REMOTE_DELEGATION_CHAIN;

    try {
      // 1. create_remote_session without swarmContext + active local swarm -> supportsSteer=false + hint
      const createNoCtx = await handleAgentToolCall(
        'create_remote_session',
        {
          requestId: 'req-no-ctx',
          prompt: 'hello',
          hostId: kp.hostId,
          workspaceId: 'app-repo',
        },
        agentClient,
        { brainDirs: [brainDir] },
      );
      assert.equal(createNoCtx.isError, undefined);
      assert.equal(createNoCtx.structuredContent.supportsSteer, false);
      assert.ok(createNoCtx.content[0].text.includes('supportsSteer=false'));
      assert.ok(
        createNoCtx.content[0].text.includes(
          'Note: swarmContext omitted; pass swarmContext to correlate this session in the Swarm tab.',
        ),
      );

      // 2. create_remote_session WITH swarmContext -> NO hint
      const createWithCtx = await handleAgentToolCall(
        'create_remote_session',
        {
          requestId: 'req-with-ctx',
          prompt: 'hello',
          hostId: kp.hostId,
          workspaceId: 'app-repo',
          swarmContext: { swarmId, workerName: 'remote-w1', distributedBoard: 'off' },
        },
        agentClient,
        { brainDirs: [brainDir] },
      );
      assert.equal(createWithCtx.isError, undefined);
      assert.equal(createWithCtx.content[0].text.includes('Note: swarmContext omitted'), false);

      // 3. create_remote_session without active local swarm (empty brainDirs) -> NO hint
      const createNoSwarm = await handleAgentToolCall(
        'create_remote_session',
        {
          requestId: 'req-no-swarm',
          prompt: 'hello',
          hostId: kp.hostId,
          workspaceId: 'app-repo',
        },
        agentClient,
        { brainDirs: [] },
      );
      assert.equal(createNoSwarm.isError, undefined);
      assert.equal(createNoSwarm.content[0].text.includes('Note: swarmContext omitted'), false);

      // 4. get_remote_session text prints supportsSteer=false
      const getRes = await handleAgentToolCall(
        'get_remote_session',
        { hostId: kp.hostId, sessionId: 'sess-no-steer' },
        agentClient,
      );
      assert.equal(getRes.isError, undefined);
      assert.ok(getRes.content[0].text.includes('supportsSteer=false'));

      // 5. send_remote_message(mode: 'steer') surfaces STEER_UNSUPPORTED as actionable MCP tool error
      const steerErr = await handleAgentToolCall(
        'send_remote_message',
        {
          hostId: kp.hostId,
          sessionId: 'sess-no-steer',
          requestId: 'req-steer-fail',
          message: 'interrupt now',
          mode: 'steer',
        },
        agentClient,
      );
      assert.equal(steerErr.isError, true);
      assert.equal(steerErr.structuredContent?.code, 'STEER_UNSUPPORTED');
      assert.equal(steerErr.structuredContent?.recommendedMode, 'queue');
      assert.match(steerErr.content[0].text, /mode="queue"/);
      assert.match(steerErr.content[0].text, /cancel_remote_turn/);
    } finally {
      if (prevDelegationEnv === undefined) {
        delete process.env.AG_REMOTE_DELEGATION_CHAIN;
      } else {
        process.env.AG_REMOTE_DELEGATION_CHAIN = prevDelegationEnv;
      }
      agentClient.close();
      await running.close();
    }
  });
});

describe('v9.1.0 Bug #7C: UpdateEngine.setConfig Canonical-JSON Idempotency', () => {
  it('emits 0 update.config_changed audit entries on reordered keys / no-op patches and exactly 1 on real change', () => {
    const dir = makeTempDir('ag-v91-bug7c-');
    const store = new LocalHubStore(dir);
    store.ensureDirs();

    // Seed update-config.json with intentionally reversed key order (simulating HubSyncManager churn)
    writeFileSync(
      join(dir, 'update-config.json'),
      JSON.stringify({
        updateCli: true,
        updateHostDaemon: true,
        updatePlugin: true,
        autoRestartOnStalePlugin: true,
        autoRefreshMcp: true,
        autoRolloutFleet: false,
        checkIntervalMinutes: 720,
        autoApply: false,
        autoCheck: true,
        channel: 'stable',
        repo: 'radux-technologies/AntiGravity-Remote',
        schemaVersion: 1,
      }),
      'utf8',
    );

    const engine = new UpdateEngine({
      store,
      currentVersion: '9.1.0',
      spawnRestartWorker: false,
    });

    // Repeat no-op updates with differing property orders
    engine.setConfig({ autoCheck: true, checkIntervalMinutes: 720, autoRolloutFleet: false });
    engine.setConfig({ autoRolloutFleet: false, checkIntervalMinutes: 720, autoCheck: true });

    const auditsBefore = store
      .readAuditTail(50)
      .filter((e) => e.event === 'update.config_changed');
    assert.equal(
      auditsBefore.length,
      0,
      'Canonical-JSON equal UpdateEngine.setConfig must not emit spurious update.config_changed audit entries',
    );

    // Real semantic change emits exactly 1 audit entry, and repeating it emits 0 more
    engine.setConfig({ checkIntervalMinutes: 360 });
    engine.setConfig({ checkIntervalMinutes: 360 });
    const auditsAfter = store
      .readAuditTail(50)
      .filter((e) => e.event === 'update.config_changed');
    assert.equal(auditsAfter.length, 1);
  });
});
