import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  connectLocalIpcClient,
  createGoogleOidcBrokerAttestation,
  generateEd25519KeyPair,
  generateStaticX25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  HUB_METRICS_BUCKET_MS,
  POP_HEADER_ATTESTATION,
  verifyHttpPopHeaders,
  writeFileAtomic,
} from '../../packages/protocol/dist/index.js';
import {
  decryptHubStatePayload,
  encryptHubStatePayload,
  HubMetricsCollector,
  HubSyncManager,
  HUMAN_ONLY_IPC_METHODS,
  LocalHubService,
  LocalHubStore,
  mergeHubStatePayloads,
  SetupEngine,
  startHubIpcServer,
} from '../../packages/local-hub/dist/index.js';
import {
  createMcpSession,
  UI_EXTENSION_ID,
  UI_TOOL_DEFINITIONS,
} from '../../packages/mcp-server/dist/index.js';
import {
  computeAg2PluginDrift,
  createStandaloneSidecarServer,
  projectRedactedSidecarSnapshot,
} from '../../packages/sidecar-board/dist/index.js';
import { runCli } from '../../packages/cli/dist/index.js';

const CURRENT_REPO_VERSION = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
).version;

const tempDirs = [];
function makeTempDir(prefix = 'ag-v8-hub-') {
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

function makeSignedAuthSession(brokerUrl, deviceIdentity) {
  const brokerKey = generateEd25519KeyPair();
  const now = Date.now();
  const attestation = createGoogleOidcBrokerAttestation({
    attestationId: 'att-v8-test-1',
    brokerUrl,
    brokerKeyId: 'kid-1',
    brokerPublicKeyPem: brokerKey.publicKeyPem,
    brokerPrivateKeyPem: brokerKey.privateKeyPem,
    devicePublicKeyPem: deviceIdentity.publicKeyPem,
    devicePrivateKeyPem: deviceIdentity.privateKeyPem,
    principal: {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'user-sub-123',
      email: 'owner@example.com',
      emailVerified: true,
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
      { brokerUrl, keyId: 'kid-1', publicKeyPem: brokerKey.publicKeyPem },
    ],
    signedInAt: attestation.issuedAt,
    expiresAt: attestation.expiresAt,
  };
}

function makeKnownHost(hostId, displayName, pairedAt, extra = {}) {
  const kp = generateEd25519KeyPair();
  return {
    hostId,
    displayName,
    publicKeyPem: kp.publicKeyPem,
    transport: { kind: 'https-mtls', endpoint: `https://${hostId}.local:8443` },
    pairedAt,
    ...extra,
  };
}

describe('v8 Hub Store & Log Tail', () => {
  it('persists syncEnabled, autoRolloutHubId, preferredA2aBindings and clears nullable fields', () => {
    const dir = makeTempDir();
    const store = new LocalHubStore(dir);
    const updated = store.updateHubConfig({
      defaultBrokerUrl: 'https://broker.example.com',
      syncEnabled: false,
      autoRolloutHubId: 'aaaaaaaaaaaaaaaa',
      preferredA2aBindings: ['GRPC', 'JSONRPC', 'GRPC'],
    });
    assert.equal(updated.config.syncEnabled, false);
    assert.equal(updated.config.autoRolloutHubId, 'aaaaaaaaaaaaaaaa');
    assert.deepEqual(updated.config.preferredA2aBindings, ['GRPC', 'JSONRPC']);

    const reloaded = store.loadHubConfig();
    assert.equal(reloaded.syncEnabled, false);
    assert.equal(reloaded.autoRolloutHubId, 'aaaaaaaaaaaaaaaa');
    assert.deepEqual(reloaded.preferredA2aBindings, ['GRPC', 'JSONRPC']);

    const cleared = store.updateHubConfig({
      defaultBrokerUrl: '',
      autoRolloutHubId: null,
    });
    assert.equal(cleared.config.defaultBrokerUrl, undefined);
    assert.equal(cleared.config.autoRolloutHubId, undefined);
    assert.ok(cleared.updatedFields.includes('defaultBrokerUrl'));
    assert.ok(cleared.updatedFields.includes('autoRolloutHubId'));
  });

  it('reads bounded tail of local-hub.log and handles missing file & clamping', () => {
    const dir = makeTempDir();
    const store = new LocalHubStore(dir);
    const missing = store.readHubLogTail(50);
    assert.equal(missing.ok, true);
    assert.deepEqual(missing.lines, []);
    assert.equal(missing.truncated, false);

    const all = Array.from({ length: 1200 }, (_, i) => `line-${i + 1}`);
    writeFileSync(store.logFilePath, all.join('\n') + '\n', 'utf8');
    const tail = store.readHubLogTail(5000);
    assert.equal(tail.ok, true);
    assert.equal(tail.lines.length, 1000);
    assert.equal(tail.lines[0], 'line-201');
    assert.equal(tail.lines[999], 'line-1200');
    assert.equal(tail.truncated, true);

    // Redacts bearer tokens, tickets, pre-auth keys, bootToken, and PEM private keys
    writeFileSync(
      store.logFilePath,
      [
        'ok line',
        'Authorization: Bearer super_secret_token_1234567890',
        'key=tskey-auth-k12345-secret999 bootToken="abcdef0123456789"',
        'ticket agba1.verysecretpayload123456',
        '-----BEGIN PRIVATE KEY-----',
        'MC4CAQAwBQYDK2VwBCIEINotARealKeyMaterialAtAll12345',
        '-----END PRIVATE KEY-----',
      ].join('\n') + '\n',
      'utf8',
    );
    const redacted = store.readHubLogTail(20).lines.join('\n');
    assert.equal(redacted.includes('super_secret_token'), false);
    assert.equal(redacted.includes('tskey-auth-'), false);
    assert.equal(redacted.includes('abcdef0123456789'), false);
    assert.equal(redacted.includes('verysecretpayload'), false);
    assert.equal(redacted.includes('NotARealKeyMaterial'), false);
    assert.ok(redacted.includes('[REDACTED_PRIVATE_KEY]'));
  });
});

describe('v8 HubMetricsCollector', () => {
  it('tracks counters, avg/p95 latency, rolls over buckets, retries flush, and merges live bucket', async () => {
    let now = 1_700_000_100_000;
    const flushed = [];
    let shouldFail = true;
    const collector = new HubMetricsCollector({
      sourceId: 'hub-alpha',
      nowMs: () => now,
      memoryRssFn: () => 42_000_000,
      flushBucket: async (b) => {
        if (shouldFail) throw new Error('offline');
        flushed.push(b);
      },
    });

    for (let i = 1; i <= 20; i += 1) {
      collector.recordIpcRequest(i * 10, i === 20);
    }
    collector.recordTransportRtt('relay-wss-e2ee', 80);
    collector.recordTransportRtt('relay-wss-e2ee', 120);
    collector.recordTransportRtt('overlay-https', 15);
    collector.recordTransportFailover();
    collector.recordSessionCreated();
    collector.recordSessionCompleted();
    collector.recordSessionFailed();
    collector.recordEvent();

    const live = collector.getLiveBucket();
    assert.equal(live.metrics.ipcRequests, 20);
    assert.equal(live.metrics.ipcErrors, 1);
    assert.equal(live.metrics.rpcLatencyAvgMs, 105);
    assert.equal(live.metrics.rpcLatencyP95Ms, 190);
    assert.equal(live.metrics.relayRttAvgMs, 100);
    assert.equal(live.metrics.directRttAvgMs, 15);
    assert.equal(live.metrics.transportFailovers, 1);
    assert.equal(live.metrics.sessionsCreated, 1);
    assert.equal(live.metrics.sessionsCompleted, 1);
    assert.equal(live.metrics.sessionsFailed, 1);
    assert.equal(live.metrics.eventCount, 1);
    assert.equal(live.metrics.memoryRssBytes, 42_000_000);

    // Advance into next 5-minute bucket
    now += HUB_METRICS_BUCKET_MS;
    assert.equal(await collector.flushPending(), 0);
    assert.equal(collector.getPendingFlushCount(), 1);

    shouldFail = false;
    assert.equal(await collector.flushPending(), 1);
    assert.equal(collector.getPendingFlushCount(), 0);
    assert.equal(flushed.length, 1);

    const remoteBucket = {
      sourceKind: 'relay',
      sourceId: 'relay-eu',
      bucketStartMs: live.bucketStartMs,
      metrics: { framesRelayed: 500, bytesRelayed: 12345 },
      updatedAtMs: live.bucketStartMs + 1000,
    };
    const merged = collector.mergeBuckets({ range: '1h', remoteBuckets: [remoteBucket] });
    assert.ok(merged.liveBucket);
    assert.equal(merged.buckets.length, 3); // remote relay + local flushed + live bucket
    const filtered = collector.mergeBuckets({
      range: '1h',
      sourceId: 'relay-eu',
      remoteBuckets: [remoteBucket],
    });
    assert.equal(filtered.buckets.length, 1);
    assert.equal(filtered.liveBucket, undefined);
  });

  it('guards in-flight queue eviction and drops expired or permanently rejected (400) buckets', async () => {
    let now = 1_700_000_000_000;
    let mode = 'evict';
    const flushedStarts = [];
    const collector = new HubMetricsCollector({
      sourceId: 'hub-beta',
      ringCapacity: 2,
      nowMs: () => now,
      flushBucket: async (b) => {
        if (mode === 'evict') {
          mode = 'ok';
          // Advance 3 buckets while b is in flight so ringCapacity=2 evicts b from #pendingFlush.
          now += HUB_METRICS_BUCKET_MS * 3;
          collector.recordEvent();
          now += HUB_METRICS_BUCKET_MS;
          collector.recordEvent();
          now += HUB_METRICS_BUCKET_MS;
          collector.recordEvent();
        }
        flushedStarts.push(b.bucketStartMs);
      },
    });

    collector.recordEvent();
    const firstStart = Math.floor(now / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
    now += HUB_METRICS_BUCKET_MS;
    collector.recordEvent(); // rolls firstStart into #pendingFlush
    const count = await collector.flushPending();
    assert.equal(count, 3);
    assert.equal(flushedStarts[0], firstStart);
    assert.equal(collector.getPendingFlushCount(), 0);

    // Expired (>14d) bucket is skipped and HTTP 400 bucket is dropped without blocking later valid bucket.
    const flushed2 = [];
    let rejectFirst = true;
    let now2 = 1_700_000_000_000;
    const collector2 = new HubMetricsCollector({
      sourceId: 'hub-gamma',
      ringCapacity: 4,
      nowMs: () => now2,
      flushBucket: async (b) => {
        if (rejectFirst) {
          rejectFirst = false;
          throw Object.assign(new Error('bucket_start_out_of_range'), { statusCode: 400 });
        }
        flushed2.push(b.bucketStartMs);
      },
    });
    collector2.recordEvent();
    const expiredStart = Math.floor(now2 / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
    now2 += 15 * 86_400_000;
    collector2.recordEvent(); // rolls expiredStart
    const badStart = Math.floor(now2 / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
    now2 += HUB_METRICS_BUCKET_MS;
    collector2.recordEvent(); // rolls badStart
    const goodStart = Math.floor(now2 / HUB_METRICS_BUCKET_MS) * HUB_METRICS_BUCKET_MS;
    now2 += HUB_METRICS_BUCKET_MS;
    collector2.recordEvent(); // rolls goodStart
    const flushedCount2 = await collector2.flushPending();
    assert.equal(flushedCount2, 1);
    assert.deepEqual(flushed2, [goodStart]);
    assert.equal(flushed2.includes(expiredStart), false);
    assert.equal(flushed2.includes(badStart), false);
    assert.equal(collector2.getPendingFlushCount(), 0);
  });
});

describe('v8 Hub E2EE State Sync', () => {
  it('encrypts/decrypts HubStatePayload for multiple X25519 recipients and rejects unknown host', () => {
    const xA = generateStaticX25519KeyPair();
    const xB = generateStaticX25519KeyPair();
    const xC = generateStaticX25519KeyPair();
    const payload = {
      version: 1,
      updatedAtMs: 1_700_000_000_000,
      updatedByHostId: 'aaaaaaaaaaaaaaaa',
      knownHosts: [makeKnownHost('cccccccccccccccc', 'Peer C', '2026-01-01T00:00:00.000Z')],
      desktopBookmarks: [],
      sharedConfig: { defaultBrokerUrl: 'https://broker.example.com', agentControlPolicy: 'admin' },
      tombstones: {},
    };
    const env = encryptHubStatePayload({
      payload,
      recipients: [
        { hostId: 'aaaaaaaaaaaaaaaa', encryptionPublicKeyPem: xA.publicKeyPem },
        { hostId: 'bbbbbbbbbbbbbbbb', encryptionPublicKeyPem: xB.publicKeyPem },
      ],
    });
    assert.equal(typeof env.wrappedKeys['aaaaaaaaaaaaaaaa'], 'string');
    assert.equal(typeof env.wrappedKeys['bbbbbbbbbbbbbbbb'], 'string');
    const decA = decryptHubStatePayload({
      envelope: env,
      selfHostIds: ['aaaaaaaaaaaaaaaa'],
      x25519PrivateKeyPem: xA.privateKeyPem,
    });
    const decB = decryptHubStatePayload({
      envelope: env,
      selfHostIds: ['bbbbbbbbbbbbbbbb'],
      x25519PrivateKeyPem: xB.privateKeyPem,
    });
    assert.deepEqual(decA, payload);
    assert.deepEqual(decB, payload);
    assert.throws(() =>
      decryptHubStatePayload({
        envelope: env,
        selfHostIds: ['dddddddddddddddd'],
        x25519PrivateKeyPem: xC.privateKeyPem,
      }),
    );
  });

  it('merges knownHosts and bookmarks with tombstones and enforces agentControlPolicy push guard + audit', () => {
    const now = 1_700_000_000_000;
    const h1 = makeKnownHost('1111111111111111', 'H1-old', '2023-11-14T22:00:00.000Z');
    const h1New = makeKnownHost('1111111111111111', 'H1-new', '2023-11-14T22:10:00.000Z');
    const h2Deleted = makeKnownHost('2222222222222222', 'H2', '2023-11-14T22:00:00.000Z');
    const res = mergeHubStatePayloads({
      local: {
        version: 1,
        updatedAtMs: now - 5_000,
        updatedByHostId: 'aaaaaaaaaaaaaaaa',
        knownHosts: [h1, h2Deleted],
        desktopBookmarks: [],
        sharedConfig: { agentControlPolicy: 'standard' },
        tombstones: {},
      },
      remote: {
        version: 1,
        updatedAtMs: now,
        updatedByHostId: 'bbbbbbbbbbbbbbbb',
        knownHosts: [h1New],
        desktopBookmarks: [],
        sharedConfig: { agentControlPolicy: 'admin', autoRolloutHubId: 'bbbbbbbbbbbbbbbb' },
        tombstones: { 'host:2222222222222222': Date.parse('2023-11-14T22:05:00.000Z') },
      },
      selfHostId: 'aaaaaaaaaaaaaaaa',
      nowMs: now,
    });
    assert.equal(res.merged.knownHosts.length, 1);
    assert.equal(res.merged.knownHosts[0].displayName, 'H1-new');
    assert.equal(res.merged.sharedConfig.agentControlPolicy, 'admin');
    assert.deepEqual(res.appliedRemotePolicy, { previousPolicy: 'standard', nextPolicy: 'admin' });
  });

  it('handles CAS 409 retry, persists hub-sync-state.json revision, blocks non-human policy push, and audits remote policy', async () => {
    const dir = makeTempDir();
    const store = new LocalHubStore(dir);
    const id = store.loadOrCreateIdentity();
    const x = store.loadOrCreateX25519KeyPair();
    const brokerUrl = 'https://broker.example.com';
    const auth = makeSignedAuthSession(brokerUrl, id);

    let serverState = null;
    let pendingConflictState = null;
    let lastPushedPayload = null;
    const appliedPolicies = [];

    const mockFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname === '/v1/hub-state' && init.method === 'GET') {
        if (!serverState) return new Response(JSON.stringify({ exists: false, revision: 0 }), { status: 200 });
        return new Response(JSON.stringify({ exists: true, ...serverState }), { status: 200 });
      }
      if (u.pathname === '/v1/hub-state' && init.method === 'PUT') {
        const body = JSON.parse(init.body);
        if (pendingConflictState) {
          serverState = pendingConflictState;
          pendingConflictState = null;
          return new Response(
            JSON.stringify({
              ok: false,
              error: 'HUB_STATE_CONFLICT',
              currentRevision: serverState.revision,
              updatedAtMs: serverState.updatedAtMs,
              updatedByHostId: serverState.updatedByHostId,
              envelope: serverState.envelope,
            }),
            { status: 409 },
          );
        }
        const nextRev = (serverState?.revision ?? 0) + 1;
        serverState = {
          revision: nextRev,
          updatedAtMs: Date.now(),
          updatedByHostId: body.updatedByHostId,
          envelope: body.envelope,
        };
        lastPushedPayload = decryptHubStatePayload({
          envelope: body.envelope,
          selfHostIds: [id.hostId],
          x25519PrivateKeyPem: x.privateKeyPem,
        });
        return new Response(JSON.stringify({ ok: true, revision: nextRev, updatedAtMs: serverState.updatedAtMs }), {
          status: 200,
        });
      }
      return new Response('not found', { status: 404 });
    };

    const sync = new HubSyncManager({
      store,
      identity: id,
      x25519Identity: x,
      getSelfHostIds: () => [id.hostId],
      getRecipients: () => [{ hostId: id.hostId, encryptionPublicKeyPem: x.publicKeyPem }],
      getAuthContext: () => ({ brokerUrl, identity: id, attestation: auth.attestation }),
      getSharedUpdateConfig: () => ({ autoCheck: true }),
      applySharedUpdateConfig: () => {},
      onAppliedRemotePolicy: (info) => appliedPolicies.push(info),
      fetchImpl: mockFetch,
    });

    // Non-human policy mutation must NOT be pushed to remote.
    store.updateHubConfig({ agentControlPolicy: 'unrestricted' });
    sync.markLocalChange({ agentControlPolicyChanged: true, byHuman: false, schedule: false });
    const first = await sync.syncNow({ force: true });
    assert.equal(first.status, 'pushed');
    assert.equal(first.revision, 1);
    assert.equal(lastPushedPayload.sharedConfig.agentControlPolicy, undefined);

    // Human policy mutation IS pushed.
    sync.markLocalChange({ agentControlPolicyChanged: true, byHuman: true, schedule: false });
    const second = await sync.syncNow({ force: true });
    assert.equal(second.revision, 2);
    assert.equal(lastPushedPayload.sharedConfig.agentControlPolicy, 'unrestricted');

    // Persisted hub-sync-state.json contains `revision` (for HostDaemon readCoLocatedLocalHubStatus).
    const disk = JSON.parse(readFileSync(join(dir, 'hub-sync-state.json'), 'utf8'));
    assert.equal(disk.revision, 2);

    // Local syncEnabled toggle is strictly local and never synced.
    sync.setEnabled(false);
    const disabledRes = await sync.syncNow();
    assert.equal(disabledRes.status, 'disabled');
    sync.setEnabled(true);

    // Simulate concurrent remote update with 409 conflict & retry.
    const remotePayload = {
      version: 1,
      updatedAtMs: Date.now() + 10_000,
      updatedByHostId: 'bbbbbbbbbbbbbbbb',
      knownHosts: [makeKnownHost('3333333333333333', 'RemotePeer', new Date().toISOString())],
      desktopBookmarks: [],
      sharedConfig: { agentControlPolicy: 'standard' },
      tombstones: {},
    };
    pendingConflictState = {
      revision: 3,
      updatedAtMs: remotePayload.updatedAtMs,
      updatedByHostId: 'bbbbbbbbbbbbbbbb',
      envelope: encryptHubStatePayload({
        payload: remotePayload,
        recipients: [{ hostId: id.hostId, encryptionPublicKeyPem: x.publicKeyPem }],
      }),
    };
    const third = await sync.syncNow({ force: true });
    assert.equal(third.revision, 4);
    assert.equal(third.conflict, undefined);
    assert.ok(store.loadKnownHosts().some((h) => h.hostId === '3333333333333333'));
    assert.equal(appliedPolicies.length, 1);
    assert.equal(appliedPolicies[0].nextPolicy, 'standard');
    assert.equal(appliedPolicies[0].updatedByHostId, 'bbbbbbbbbbbbbbbb');
  });

  it('enforces AAD/writer binding, skips proto-polluting keys, refuses push without self key, and tombstones cleared config fields', async () => {
    const xA = generateStaticX25519KeyPair();
    const payload = {
      version: 1,
      updatedAtMs: 1_700_000_000_000,
      updatedByHostId: 'aaaaaaaaaaaaaaaa',
      knownHosts: [],
      desktopBookmarks: [],
      sharedConfig: { defaultBrokerUrl: 'https://broker.example.com', autoRolloutHubId: 'aaaaaaaaaaaaaaaa' },
      tombstones: {},
    };
    const env = encryptHubStatePayload({
      payload,
      recipients: [
        { hostId: '__proto__', encryptionPublicKeyPem: xA.publicKeyPem },
        { hostId: 'constructor', encryptionPublicKeyPem: xA.publicKeyPem },
        { hostId: 'prototype', encryptionPublicKeyPem: xA.publicKeyPem },
        { hostId: 'aaaaaaaaaaaaaaaa', encryptionPublicKeyPem: xA.publicKeyPem },
      ],
    });
    assert.equal(Object.prototype.hasOwnProperty.call(env.wrappedKeys, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(env.wrappedKeys, 'constructor'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(env.wrappedKeys, 'prototype'), false);

    // Missing AAD or mismatched writer rejected
    const noAad = { ...env };
    delete noAad.aad;
    assert.throws(
      () => decryptHubStatePayload({ envelope: noAad, selfHostIds: ['aaaaaaaaaaaaaaaa'], x25519PrivateKeyPem: xA.privateKeyPem }),
      /missing required authenticated AAD/i,
    );
    assert.throws(
      () =>
        decryptHubStatePayload({
          envelope: env,
          selfHostIds: ['aaaaaaaaaaaaaaaa'],
          x25519PrivateKeyPem: xA.privateKeyPem,
          expectedUpdatedByHostId: 'bbbbbbbbbbbbbbbb',
        }),
      /does not match expected writer/i,
    );

    // Clearing defaultBrokerUrl/autoRolloutHubId via tombstone does NOT resurrect, and deletes on peer pull
    const clearedLocal = {
      version: 1,
      updatedAtMs: 2_000_000,
      updatedByHostId: 'aaaaaaaaaaaaaaaa',
      knownHosts: [],
      desktopBookmarks: [],
      sharedConfig: {},
      tombstones: { 'config:defaultBrokerUrl': 2_000_000, 'config:autoRolloutHubId': 2_000_000 },
    };
    const olderRemote = {
      version: 1,
      updatedAtMs: 1_500_000,
      updatedByHostId: 'bbbbbbbbbbbbbbbb',
      knownHosts: [],
      desktopBookmarks: [],
      sharedConfig: { defaultBrokerUrl: 'https://broker.example.com', autoRolloutHubId: 'bbbbbbbbbbbbbbbb' },
      tombstones: {},
    };
    const mergedCleared = mergeHubStatePayloads({
      local: clearedLocal,
      remote: olderRemote,
      selfHostId: 'aaaaaaaaaaaaaaaa',
      nowMs: 2_000_000,
      preferRemoteSharedConfig: false,
    });
    assert.equal(mergedCleared.merged.sharedConfig.defaultBrokerUrl, undefined);
    assert.equal(mergedCleared.merged.sharedConfig.autoRolloutHubId, undefined);

    // Peer hub pulling cleared state deletes both fields locally; fresh hub without tombstone still pulls values
    const peerDir = makeTempDir();
    const peerStore = new LocalHubStore(peerDir);
    const peerId = peerStore.loadOrCreateIdentity();
    const peerX = generateStaticX25519KeyPair();
    const brokerUrl = 'http://127.0.0.1:49994';
    const peerAuth = makeSignedAuthSession(brokerUrl, peerId);
    peerStore.saveAuthSession(peerAuth);
    peerStore.updateHubConfig({ defaultBrokerUrl: brokerUrl, autoRolloutHubId: peerId.hostId });
    const now = Date.now();
    const remoteCleared = {
      version: 1,
      updatedAtMs: now + 5000,
      updatedByHostId: 'cccccccccccccccc',
      knownHosts: [],
      desktopBookmarks: [],
      sharedConfig: {},
      tombstones: { 'config:defaultBrokerUrl': now + 5000, 'config:autoRolloutHubId': now + 5000 },
    };
    const peerSync = new HubSyncManager({
      store: peerStore,
      identity: peerId,
      x25519Identity: peerX,
      getSelfHostIds: () => [peerId.hostId],
      getRecipients: () => [{ hostId: 'cccccccccccccccc', encryptionPublicKeyPem: xA.publicKeyPem }], // missing self!
      getAuthContext: () => ({ brokerUrl, identity: peerId, attestation: peerAuth.attestation }),
      getSharedUpdateConfig: () => ({}),
      applySharedUpdateConfig: () => {},
      onAppliedRemotePolicy: () => {},
      fetchImpl: async (url, init) => {
        if (init.method === 'GET') {
          return new Response(
            JSON.stringify({
              exists: true,
              revision: 1,
              updatedAtMs: remoteCleared.updatedAtMs,
              updatedByHostId: 'cccccccccccccccc',
              envelope: encryptHubStatePayload({
                payload: remoteCleared,
                recipients: [{ hostId: peerId.hostId, encryptionPublicKeyPem: peerX.publicKeyPem }],
              }),
            }),
            { status: 200 },
          );
        }
        return new Response('unexpected', { status: 500 });
      },
    });
    const pullRes = await peerSync.syncNow({ direction: 'pull', force: true });
    assert.equal(pullRes.ok, true);
    assert.equal(peerStore.loadHubConfig().defaultBrokerUrl, undefined);
    assert.equal(peerStore.loadHubConfig().autoRolloutHubId, undefined);

    // Push fails closed when self hostId is missing from wrappedKeys
    peerSync.markLocalChange({
      tombstoneKeys: ['constructor', 'prototype', '__proto__', 'config:autoRolloutHubId'],
      schedule: false,
    });
    const st = peerSync.loadState();
    assert.equal(Object.prototype.hasOwnProperty.call(st.tombstones, 'constructor'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(st.tombstones, 'prototype'), false);
    const pushFail = await peerSync.syncNow({ direction: 'push', force: true });
    assert.equal(pushFail.status, 'error');
    assert.match(pushFail.error, /missing wrapped key for local hub hostId/i);
  });
});

describe('v8 LocalHubService, IPC Gating, Remote Hub Proxy & Health Alerts', () => {
  it('enforces HUMAN_ONLY_IPC_METHODS even under unrestricted, tracks IPC clients, proxies broker endpoints with PoP+attestation, and emits 6 new alerts', async () => {
    const dir = makeTempDir();
    const store = new LocalHubStore(dir);
    const identity = store.loadOrCreateIdentity();
    const brokerUrl = 'http://127.0.0.1:49991';
    const relayOrigin = 'http://127.0.0.1:49992';
    const authSession = makeSignedAuthSession(brokerUrl, identity);
    store.saveAuthSession(authSession);
    store.updateHubConfig({ defaultBrokerUrl: brokerUrl, agentControlPolicy: 'unrestricted' });
    writeFileSync(store.logFilePath, 'boot ok\nready\n', 'utf8');
    // Seed a stale host-endpoint.json to trigger local_host_daemon_stopped, and a legacy peer.
    writeFileSync(join(dir, 'host-endpoint.json'), JSON.stringify({ pid: 999999 }), 'utf8');
    store.upsertKnownHost(makeKnownHost('4444444444444444', 'OfflinePeer', new Date().toISOString()));

    const seenCalls = [];
    const mockFetch = async (url, init = {}) => {
      const u = new URL(url);
      const method = (init.method ?? 'GET').toUpperCase();
      seenCalls.push({ method, pathname: u.pathname, search: u.search, headers: init.headers });
      if (u.origin === relayOrigin && u.pathname === '/health') {
        return new Response(
          JSON.stringify({ ok: true, service: 'relay-gateway', channel: 'stable', version: '6.0.0', timestamp: new Date().toISOString() }),
          { status: 200 },
        );
      }
      // Verify X-AG-Attestation and PoP signature on all broker /v1/* calls
      const hdrs = init.headers ?? {};
      const attHeader = hdrs[POP_HEADER_ATTESTATION] ?? hdrs['X-AG-Attestation'];
      assert.ok(typeof attHeader === 'string' && attHeader.length > 10, `missing X-AG-Attestation on ${u.pathname}`);
      const popCheck = verifyHttpPopHeaders({
        method,
        pathAndQuery: `${u.pathname}${u.search}`,
        targetHostId: brokerUrl,
        headers: hdrs,
        peerPublicKeyPem: identity.publicKeyPem,
        ...(typeof init.body === 'string' ? { body: init.body } : {}),
      });
      assert.equal(popCheck.valid, true, `PoP failed for ${method} ${u.pathname}: ${popCheck.reason}`);

      if (u.pathname === '/v1/status') {
        return new Response(
          JSON.stringify({
            ok: true,
            broker: {
              service: 'auth-broker',
              channel: 'stable',
              version: '6.0.0',
              activeKeyId: 'kid-1',
              relayOrigin,
              uptimeSec: 120,
              startedAtMs: Date.now() - 120_000,
              memoryRssBytes: 50_000_000,
              allowedEmails: ['owner@example.com'],
              allowedDomains: [],
              timestamp: new Date().toISOString(),
            },
            jwksKeys: [{ kid: 'kid-1', kty: 'OKP', crv: 'Ed25519', active: true, status: 'active' }],
            counts: {
              registeredHosts: 1,
              onlineHosts: 0,
              staleHosts: 1,
              attestedDevices: 1,
              swarmRegistry: 0,
              swarmBoards: 0,
              revocations: 0,
              pendingOauthSessions: 0,
            },
            hosts: [],
            relay: { ok: false, error: 'unreachable' },
            headscaleConfigured: false,
          }),
          { status: 200 },
        );
      }
      if (u.pathname === '/v1/metrics' && method === 'GET') {
        return new Response(
          JSON.stringify({ ok: true, range: '24h', bucketMs: HUB_METRICS_BUCKET_MS, buckets: [] }),
          { status: 200 },
        );
      }
      if (u.pathname === '/v1/headscale/overview') {
        return new Response(JSON.stringify({ ok: false, configured: false, error: 'not configured' }), {
          status: 503,
        });
      }
      if (u.pathname === '/v1/headscale/preauthkeys' && method === 'POST') {
        return new Response(
          JSON.stringify({ ok: true, preAuthKey: { id: '1', user: 'alice', key: 'tskey-auth-secret-once-12345' } }),
          { status: 200 },
        );
      }
      if (u.pathname === '/v1/relay/disconnect' && method === 'POST') {
        return new Response(JSON.stringify({ ok: true, disconnected: 1 }), { status: 200 });
      }
      if (u.pathname === '/v1/hosts/4444444444444444' && method === 'DELETE') {
        return new Response(JSON.stringify({ ok: true, deleted: true }), { status: 200 });
      }
      if (u.pathname === '/v1/revocations/remove' && method === 'POST') {
        return new Response(JSON.stringify({ ok: true, removed: true }), { status: 200 });
      }
      if (u.pathname === '/v1/swarms/prune' && method === 'POST') {
        return new Response(JSON.stringify({ ok: true, deletedRegistry: true }), { status: 200 });
      }
      if (u.pathname === '/v1/headscale/nodes/7/expire' && method === 'POST') {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (u.pathname === '/v1/headscale/nodes/8' && method === 'DELETE') {
        return new Response(JSON.stringify({ ok: true, deleted: true }), { status: 200 });
      }
      if (u.pathname === '/v1/headscale/routes/3/enable' && method === 'POST') {
        return new Response(JSON.stringify({ ok: true, enabled: true }), { status: 200 });
      }
      if (u.pathname === '/v1/headscale/preauthkeys/expire' && method === 'POST') {
        return new Response(JSON.stringify({ ok: true, expired: true }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: 'not_found' }), { status: 404 });
    };

    const lifecycleEvents = [];
    const service = new LocalHubService({
      store,
      fetchImpl: mockFetch,
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
      hostProbeTimeoutMs: 200,
    });
    const ipc = await startHubIpcServer({
      service,
      onLifecycleAction: (action) => {
        lifecycleEvents.push(action);
      },
    });
    const humanClient = await connectLocalIpcClient({
      endpointPath: ipc.descriptor.pipeOrSocket,
      bootToken: ipc.descriptor.bootToken,
      clientKind: 'mcp_app_ui',
    });
    const agentClient = await connectLocalIpcClient({
      endpointPath: ipc.descriptor.pipeOrSocket,
      bootToken: ipc.descriptor.agentBootToken,
      clientKind: 'mcp_agent',
    });

    try {
      // Every HUMAN_ONLY_IPC_METHODS entry is rejected for mcp_agent even under unrestricted.
      for (const method of HUMAN_ONLY_IPC_METHODS) {
        await assert.rejects(
          () => agentClient.request(method, { confirm: true, enabled: false, hostId: '4444444444444444' }),
          /Forbidden: IPC method.*human callers/i,
          `Expected mcp_agent blocked on ${method}`,
        );
      }

      // Diagnostics tracks connected IPC clients and kinds
      const diag = await humanClient.request('hub/getDiagnostics', {});
      assert.equal(diag.pid, process.pid);
      assert.equal(diag.version, CURRENT_REPO_VERSION);
      assert.ok(diag.connectedIpcClients >= 2);
      assert.equal(diag.ipcClientsByKind['mcp_app_ui'], 1);
      assert.equal(diag.ipcClientsByKind['mcp_agent'], 1);
      assert.equal(Array.isArray(diag.peerHubs), true);
      assert.equal(Array.isArray(diag.competingAutoRolloutHubs), true);

      // Logs
      const logs = await humanClient.request('hub/getLogs', { lines: 1 });
      assert.equal(logs.ok, true);
      assert.deepEqual(logs.lines, ['ready']);

      // Lifecycle requires confirm: true
      await assert.rejects(() => humanClient.request('hub/restart', {}), /Confirmation required/i);
      const restartRes = await humanClient.request('hub/restart', { confirm: true });
      assert.deepEqual(restartRes, { ok: true, action: 'restart', scheduled: true });

      // Remote hub status + Headscale 503 + all proxy actions
      const remote = await humanClient.request('hub/getRemoteHubStatus', {});
      assert.equal(remote.configured, true);
      assert.equal(remote.status.broker.version, '6.0.0');
      assert.equal(typeof remote.brokerRttMs, 'number');
      assert.equal(typeof remote.relayRttMs, 'number');

      const hs = await humanClient.request('hub/getHeadscaleOverview', {});
      assert.deepEqual(hs, { ok: false, configured: false, error: 'not configured' });

      await humanClient.request('hub/remoteRelayDisconnect', { hostId: '4444444444444444' });
      await humanClient.request('hub/remoteDeregisterHost', { hostId: '4444444444444444' });
      await humanClient.request('hub/remoteRemoveRevocation', { targetId: '4444444444444444' });
      await humanClient.request('hub/remotePruneSwarm', { swarmId: 'sw-1' });
      await humanClient.request('hub/headscaleNodeAction', { nodeId: '7', action: 'expire' });
      await humanClient.request('hub/headscaleNodeAction', { nodeId: '8', action: 'delete' });
      await humanClient.request('hub/headscaleRouteAction', { routeId: '3', action: 'enable' });
      const createdKey = await humanClient.request('hub/headscaleCreatePreauthKey', { user: 'alice' });
      assert.equal(createdKey.preAuthKey.key, 'tskey-auth-secret-once-12345');
      await humanClient.request('hub/headscaleExpirePreauthKey', { user: 'alice', key: 'abc' });

      // Metrics merges live bucket even when remote is empty
      const metrics = await humanClient.request('hub/getMetrics', { range: '24h' });
      assert.equal(metrics.ok, true);
      assert.equal(metrics.bucketMs, HUB_METRICS_BUCKET_MS);
      assert.ok(metrics.liveBucket.metrics.ipcRequests >= 10);

      // getOverview reports offline hostStatusById (never defaults to online!)
      const overview = await humanClient.request('hub/getOverview', { includeOffline: true });
      assert.equal(overview.hostStatusById['4444444444444444'], 'offline');

      // Health alerts include new codes (daemon stopped, broker mismatch, legacy peer, sync conflict)
      writeFileAtomic(
        join(dir, 'hub-sync-state.json'),
        JSON.stringify({ schemaVersion: 1, revision: 2, conflict: true, lastError: 'boom' }),
      );
      const alerts = service.computeHealthAlerts();
      const kinds = new Set(alerts.map((a) => a.kind));
      assert.ok(kinds.has('local_host_daemon_stopped'));
      assert.ok(kinds.has('broker_version_mismatch'));
      assert.ok(kinds.has('legacy_peer_missing_owner_identity'));
      assert.ok(kinds.has('hub_sync_conflict'));

      // Wait briefly for scheduled lifecycle callback
      await new Promise((r) => setTimeout(r, 150));
      assert.deepEqual(lifecycleEvents, ['restart']);
    } finally {
      humanClient.close();
      agentClient.close();
      await ipc.close();
    }
  });

  it('SetupEngine probes broker /health JSON body (ok:false fails) + relay /health and plans gRPC port', async () => {
    const dir = makeTempDir();
    const store = new LocalHubStore(dir);
    const identity = store.loadOrCreateIdentity();
    store.updateHubConfig({ defaultBrokerUrl: 'http://127.0.0.1:49995' });
    const mockFetch = async (url) => {
      if (url.endsWith('/health') && url.includes('49995')) {
        return new Response(
          JSON.stringify({ ok: false, version: '6.0.0', relayOrigin: 'http://127.0.0.1:49996' }),
          { status: 200 },
        );
      }
      if (url.endsWith('/.well-known/ag-broker-jwks.json')) {
        return new Response(JSON.stringify({ schemaVersion: 1, keys: [] }), { status: 200 });
      }
      if (url.endsWith('/health') && url.includes('49996')) {
        return new Response(JSON.stringify({ ok: true, version: '7.0.0' }), { status: 200 });
      }
      return new Response('', { status: 404 });
    };
    const engine = new SetupEngine({ store, identity, fetchImpl: mockFetch });
    const status = await engine.getSetupStatus({ modes: ['relay'] });
    const relayCard = status.cards.find((c) => c.mode === 'relay');
    assert.equal(relayCard.checks.find((c) => c.id === 'relay.broker_health').status, 'fail');
    assert.equal(relayCard.checks.find((c) => c.id === 'relay.relay_health').status, 'pass');

    const plan = await engine.planSetup({
      modes: ['lan_mtls'],
      options: { enableGrpc: true, grpcPort: 9444 },
    });
    assert.ok(plan.steps.some((s) => s.stepId === 'lan_mtls.open_grpc_firewall' && s.title.includes('9444')));
  });
});

describe('v8 MCP Server Tools & Bug Fixes', () => {
  it('registers all 16 app_* tools hidden from model, adds hub tab, accepts _meta.uiSessionNonce, forwards confirmTurbo, and guards app_export_patch', async () => {
    const new16 = [
      'app_get_hub_diagnostics',
      'app_get_hub_logs',
      'app_hub_lifecycle',
      'app_hub_sync_now',
      'app_hub_set_sync_enabled',
      'app_get_remote_hub_status',
      'app_get_hub_metrics',
      'app_remote_relay_disconnect',
      'app_remote_deregister_host',
      'app_remote_remove_revocation',
      'app_remote_prune_swarm',
      'app_get_headscale_overview',
      'app_headscale_node_action',
      'app_headscale_route_action',
      'app_headscale_create_preauth_key',
      'app_headscale_expire_preauth_key',
    ];
    for (const name of new16) {
      const def = UI_TOOL_DEFINITIONS.find((t) => t.name === name);
      assert.ok(def, `missing UI tool ${name}`);
      assert.deepEqual(def._meta?.ui?.visibility, ['app']);
    }
    const openTool = UI_TOOL_DEFINITIONS.find((t) => t.name === 'open_remote_fleet');
    assert.ok(openTool.inputSchema.properties.tab.enum.includes('hub'));

    const calls = [];
    const mockHub = {
      async request(method, params) {
        calls.push({ method, params });
        if (method === 'hub/getOverview') {
          return { hosts: [], sessions: [{ sessionId: 's1', hostId: 'h1' }], pendingApprovals: [] };
        }
        if (method === 'hub/applySetup') return { jobId: 'j1', status: 'completed' };
        if (method === 'hub/exportPatch') return { diff: '' }; // intentionally omit changedFiles
        if (method === 'hub/getDiagnostics') return { pid: 123, version: '7.0.0', uptimeSec: 5 };
        return { ok: true };
      },
      close() {},
    };

    const nonce = 'test-nonce-0123456789abcdef0123456789';
    const session = createMcpSession({ appHubClient: mockHub, uiSessionNonce: nonce });
    await session.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { capabilities: { extensions: { [UI_EXTENSION_ID]: { version: '1.0' } } } },
    });

    // open_remote_fleet with tab: 'hub'
    const opened = await session.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'open_remote_fleet', arguments: { tab: 'hub' } },
    });
    assert.equal(opened.result.structuredContent.initialTab, 'hub');

    // _meta.uiSessionNonce works without polluting arguments
    const diag = await session.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'app_get_hub_diagnostics',
        arguments: {},
        _meta: { uiSessionNonce: nonce },
      },
    });
    assert.equal(diag.result.isError, undefined);
    assert.equal(diag.result.structuredContent.pid, 123);

    // app_apply_setup forwards confirmTurbo: true
    await session.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'app_apply_setup',
        arguments: { planHash: '0123456789abcdef0123456789abcdef', confirmTurbo: true },
        _meta: { uiSessionNonce: nonce },
      },
    });
    const applyCall = calls.find((c) => c.method === 'hub/applySetup');
    assert.equal(applyCall.params.confirmTurbo, true);

    // app_export_patch handles missing changedFiles without throwing
    const exp = await session.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'app_export_patch',
        arguments: { hostId: 'h1', sessionId: 's1' },
        _meta: { uiSessionNonce: nonce },
      },
    });
    assert.equal(exp.result.isError, undefined);
    assert.deepEqual(exp.result.structuredContent.changedFiles, []);
  });
});

describe('v8 Sidecar Backend Fixes & /api/hub/** Routes', () => {
  it('computeAg2PluginDrift normalizes CRLF->LF and ignores mtime-only drift', () => {
    const repoDir = makeTempDir('ag-repo-');
    const instDir = makeTempDir('ag-inst-');
    mkdirSync(join(repoDir, 'mcp', 'remote_hub'), { recursive: true });
    mkdirSync(join(instDir, 'mcp', 'remote_hub'), { recursive: true });
    writeFileSync(join(repoDir, 'plugin.json'), '{\r\n  "version": "7.0.0"\r\n}\r\n', 'utf8');
    writeFileSync(join(instDir, 'plugin.json'), '{\n  "version": "7.0.0"\n}\n', 'utf8');
    const future = new Date(Date.now() + 60_000);
    utimesSync(join(repoDir, 'plugin.json'), future, future);

    const drift = computeAg2PluginDrift({ repoPluginDir: repoDir, installedPluginDir: instDir });
    assert.deepEqual(drift.staleFiles, []);
    assert.equal(drift.syncRecommended, false);

    writeFileSync(join(repoDir, 'plugin.json'), '{\n  "version": "7.0.1"\n}\n', 'utf8');
    const drift2 = computeAg2PluginDrift({ repoPluginDir: repoDir, installedPluginDir: instDir });
    assert.ok(drift2.staleFiles.includes('plugin.json'));
    assert.equal(drift2.syncRecommended, true);
  });

  it('preserves snapshot A2A/status maps, worker driver/lifecycle, post verifiedActor, and all 6 new health alerts', () => {
    const snap = projectRedactedSidecarSnapshot({
      hosts: [],
      sessions: [],
      pendingApprovals: [],
      cursors: {},
      hostStatusById: { h1: 'offline' },
      a2aBindingByHostId: { h1: 'GRPC' },
      agentCardsByHostId: { h1: { name: 'Host 1' } },
      healthAlerts: [
        { kind: 'local_host_daemon_stopped', severity: 'warn', message: 'stopped' },
        { kind: 'broker_version_mismatch', severity: 'warn', message: 'mismatch' },
        { kind: 'legacy_peer_missing_owner_identity', severity: 'warn', message: 'legacy' },
        { kind: 'low_disk_space', severity: 'warn', message: 'disk' },
        { kind: 'competing_auto_rollout_hubs', severity: 'warn', message: 'competing' },
        { kind: 'hub_sync_conflict', severity: 'error', message: 'conflict' },
      ],
      swarmWorkstreams: [
        {
          swarmId: 'sw-1',
          title: 'Swarm 1',
          source: 'remote_only',
          hostCount: 1,
          activeWorkerCount: 1,
          pendingApprovalCount: 0,
          threads: [],
          workers: [
            {
              workerName: 'w1',
              location: 'remote',
              ownerLabel: 'w1',
              status: 'working',
              lifecycle: 'running',
              driverKind: 'a2a-v1.0',
              driverProfile: 'prod',
              pendingApprovals: 0,
            },
          ],
          distributedBoard: {
            backend: 'broker',
            endpointUrl: 'https://broker.example.com',
            headSeq: 1,
            posts: [
              {
                seq: 1,
                clientPostId: 'p1',
                senderHostId: 'h1',
                senderWorker: 'coordinator',
                channel: 'main',
                wakeTargets: [],
                text: 'hello',
                time: '2026-01-01T00:00:00.000Z',
                createdAt: '2026-01-01T00:00:00.000Z',
                verifiedActor: 'human_sidecar',
              },
            ],
          },
          updatedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
    });
    assert.deepEqual(snap.hostStatusById, { h1: 'offline' });
    assert.deepEqual(snap.a2aBindingByHostId, { h1: 'GRPC' });
    assert.deepEqual(snap.agentCardsByHostId, { h1: { name: 'Host 1' } });
    assert.equal(snap.healthAlerts.length, 6);
    assert.equal(snap.swarmWorkstreams[0].workers[0].driverKind, 'a2a-v1.0');
    assert.equal(snap.swarmWorkstreams[0].workers[0].driverProfile, 'prod');
    assert.equal(snap.swarmWorkstreams[0].workers[0].lifecycle, 'running');
    assert.equal(snap.swarmWorkstreams[0].distributedBoard.posts[0].verifiedActor, 'human_sidecar');
  });

  it('serves all /api/hub/** and /api/hosts/:hostId/agent-card routes with token+Origin auth and unredacted one-time preauth key', async () => {
    const token = 'sidecar-token-0123456789abcdef0123456789';
    const bridge = {
      async getOverview() { return { hosts: [], sessions: [], pendingApprovals: [], cursors: {} }; },
      async pollEvents() { return { events: [], cursors: {}, pendingApprovals: [] }; },
      async resolveApproval() { return { resolved: true, approvalId: 'a', status: 'approved' }; },
      async cancelTurn() { return { status: 'cancelled' }; },
      async disposeSession() { return { status: 'disposed' }; },
      async pairHost() { return { paired: true, hostId: 'h1', displayName: 'H1' }; },
      async manageLease() { return { leases: [] }; },
      async readAuditTail() { return { entries: [] }; },
      async getAgentCard({ hostId }) { return { hostId, verified: true, agentCard: { name: 'H1' } }; },
      async getHubDiagnostics() { return { pid: 1, version: '7.0.0', peerHubs: [], competingAutoRolloutHubs: [] }; },
      async getHubLogs({ lines }) { return { ok: true, lines: [`n=${lines}`] }; },
      async hubLifecycle({ action }) { return { ok: true, action, scheduled: true }; },
      async hubSyncNow() { return { ok: true, revision: 3, updatedAtMs: 1, status: 'synced' }; },
      async hubSetSyncEnabled({ enabled }) { return { ok: true, syncEnabled: enabled }; },
      async getRemoteHubStatus() { return { ok: true, configured: false }; },
      async getHubMetrics({ range }) { return { ok: true, range, bucketMs: 300000, buckets: [] }; },
      async remoteRelayDisconnect() { return { ok: true }; },
      async remoteDeregisterHost({ hostId }) { return { ok: true, deleted: true, hostId }; },
      async remoteRemoveRevocation() { return { ok: true }; },
      async remotePruneSwarm() { return { ok: true }; },
      async getHeadscaleOverview() { return { ok: false, configured: false, error: 'unset' }; },
      async headscaleNodeAction({ nodeId, action }) { return { ok: true, nodeId, action }; },
      async headscaleRouteAction({ routeId, action }) { return { ok: true, routeId, action }; },
      async headscaleCreatePreauthKey() { return { ok: true, preAuthKey: { key: 'tskey-auth-one-time-xyz' } }; },
      async headscaleExpirePreauthKey() { return { ok: true }; },
    };
    const srv = await createStandaloneSidecarServer({ uiToken: token, bridge, pollIntervalMs: 0 });
    const req = (path, init = {}) =>
      fetch(`${srv.url}${path}`, {
        ...init,
        headers: {
          'x-sidecar-token': token,
          ...(init.body ? { 'content-type': 'application/json' } : {}),
          ...(init.headers ?? {}),
        },
      });
    try {
      // Missing token -> 401; foreign origin -> 403
      assert.equal((await fetch(`${srv.url}/api/hub/diagnostics`)).status, 401);
      assert.equal((await fetch(`${srv.url}/api/hub/remote/hosts/abc`, { method: 'DELETE' })).status, 401);
      assert.equal(
        (await req('/api/hub/diagnostics', { headers: { origin: 'https://evil.example' } })).status,
        403,
      );

      assert.equal((await (await req('/api/hosts/h1/agent-card')).json()).verified, true);
      assert.equal((await (await req('/api/hub/diagnostics')).json()).pid, 1);
      assert.deepEqual((await (await req('/api/hub/logs?lines=50')).json()).lines, ['n=50']);
      assert.equal(
        (await req('/api/hub/lifecycle', { method: 'POST', body: JSON.stringify({ action: 'restart' }) })).status,
        400,
      );
      assert.equal(
        (await (await req('/api/hub/lifecycle', { method: 'POST', body: JSON.stringify({ action: 'restart', confirm: true }) })).json()).scheduled,
        true,
      );
      assert.equal(
        (await (await req('/api/hub/sync', { method: 'POST', body: '{}' })).json()).revision,
        3,
      );
      assert.equal(
        (await (await req('/api/hub/sync-enabled', { method: 'POST', body: JSON.stringify({ enabled: false }) })).json()).syncEnabled,
        false,
      );
      assert.equal((await (await req('/api/hub/remote-status')).json()).configured, false);
      assert.equal((await (await req('/api/hub/metrics?range=7d')).json()).range, '7d');
      assert.equal(
        (await (await req('/api/hub/remote/disconnect', { method: 'POST', body: JSON.stringify({ hostId: 'h1' }) })).json()).ok,
        true,
      );
      assert.equal(
        (await (await req('/api/hub/remote/hosts/abc123', { method: 'DELETE' })).json()).hostId,
        'abc123',
      );
      assert.equal(
        (await (await req('/api/hub/remote/revocations/remove', { method: 'POST', body: JSON.stringify({ targetId: 'h1' }) })).json()).ok,
        true,
      );
      assert.equal(
        (await (await req('/api/hub/remote/swarms/prune', { method: 'POST', body: JSON.stringify({ swarmId: 'sw-1' }) })).json()).ok,
        true,
      );
      assert.equal((await (await req('/api/hub/headscale/overview')).json()).configured, false);
      assert.equal((await req('/api/hub/headscale/nodes/12/delete', { method: 'POST' })).status, 415);
      assert.equal((await req('/api/hub/headscale/routes/5/disable', { method: 'POST' })).status, 415);
      assert.equal((await req('/api/hub/headscale/nodes/not-a-num/expire', { method: 'POST', body: '{}' })).status, 400);
      assert.equal(
        (await (await req('/api/hub/headscale/nodes/12/delete', { method: 'POST', body: '{}' })).json()).action,
        'delete',
      );
      assert.equal(
        (await (await req('/api/hub/headscale/routes/5/disable', { method: 'POST', body: '{}' })).json()).action,
        'disable',
      );
      const created = await (
        await req('/api/hub/headscale/preauthkeys', { method: 'POST', body: JSON.stringify({ user: 'alice' }) })
      ).json();
      assert.equal(created.preAuthKey.key, 'tskey-auth-one-time-xyz');
      assert.equal(
        (await (await req('/api/hub/headscale/preauthkeys/expire', { method: 'POST', body: JSON.stringify({ user: 'alice', key: 'k' }) })).json()).ok,
        true,
      );
    } finally {
      await srv.close();
    }
  });
});

describe('v8 CLI Hub & A2A Commands', () => {
  it('lists a2a-card, hosts card, --enable-grpc, and new hub subcommands in help; handles hub status/logs & setup dry-run', async () => {
    const dir = makeTempDir();
    const help = await runCli(['--help'], { configDir: dir, isTTY: true });
    assert.equal(help.exitCode, 0);
    assert.match(help.stdout, /a2a-card/);
    assert.match(help.stdout, /hosts .*card <hostId>/);
    assert.match(help.stdout, /--enable-grpc/);
    assert.match(help.stdout, /--grpc-port/);
    assert.match(help.stdout, /hub .*logs.*sync.*remote-status/);

    const statusStopped = await runCli(['hub', 'status', '--json'], { configDir: dir, isTTY: true });
    assert.equal(statusStopped.exitCode, 0);
    assert.equal(JSON.parse(statusStopped.stdout).running, false);

    writeFileSync(join(dir, 'local-hub.log'), 'hello-log\n', 'utf8');
    const logs = await runCli(['hub', 'logs', '--lines', '5'], { configDir: dir, isTTY: true });
    assert.equal(logs.exitCode, 0);
    assert.match(logs.stdout, /hello-log/);

    const plan = await runCli(
      ['setup', 'lan_mtls', '--dry-run', '--enable-grpc', '--grpc-port', '9445', '--json'],
      { configDir: dir, isTTY: true },
    );
    assert.equal(plan.exitCode, 0);
    const parsedPlan = JSON.parse(plan.stdout);
    assert.ok(parsedPlan.steps.some((s) => s.stepId === 'lan_mtls.open_grpc_firewall' && s.title.includes('9445')));
  });
});
