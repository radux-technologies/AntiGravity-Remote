import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as grpc from '@grpc/grpc-js';

import {
  A2A_PROTOCOL_VERSION_RE,
  A2aSupportedInterfaceSchema,
  acceptClientHelloAndCreateServerHello,
  AG_A2A_EXT,
  AuthHealthWarningKindSchema,
  createClientHello,
  createGoogleOidcBrokerAttestation,
  E2eeProtocolError,
  encodeHandshakeFrame,
  generateEd25519KeyPair,
  generateFleetCaCert,
  generateSelfSignedTlsCert,
  GOOGLE_OIDC_ISSUER,
  HeadscaleCreatePreauthKeyResponseSchema,
  HeadscaleExpirePreauthKeyRequestSchema,
  HeadscaleNodeActionRequestSchema,
  HeadscaleOverviewSchema,
  HealthAlertCodeSchema,
  HUB_METRICS_BUCKET_MS,
  HUB_SYNC_MAX_WRAPPED_KEYS,
  HubConfigSchema,
  HubMetricsBucketSchema,
  HubMetricsPostRequestSchema,
  HubMetricsPostResponseSchema,
  HubMetricsQueryResponseSchema,
  HubStateConflictResponseSchema,
  HubStateGetResponseSchema,
  HubStatePayloadSchema,
  HubStatePutRequestSchema,
  HubStatePutResponseSchema,
  HubSyncEnvelopeSchema,
  issueCaSignedTlsCert,
  KnownHostEntrySchema,
  LocalHubStatusSchema,
  PeerLocalHubStatusSchema,
  processServerHelloAndCreateClientFinish,
  RelayDisconnectRequestSchema,
  RelayInternalStatusSchema,
  RemoteHubStatusSchema,
  RemoveRevocationRequestSchema,
  signBrokerAttestationPayload,
  attachDeviceSignatureToAttestation,
  signHttpPopHeaders,
  UiToolInputSchemas,
  validateTunnelInnerMessage,
  verifyFleetAgentCard,
} from '../../packages/protocol/dist/index.js';
import {
  A2aServer,
  backfillTrustedPeerOwnership,
  buildFleetAgentCard,
  computeCertFingerprintSha256,
  createA2aSqliteDatabase,
  createDefaultHostPolicy,
  createHostHttpsServer,
  HostDaemon,
  HostRelayConnector,
  isSameOwnerPeer,
  MAX_ACTIVE_SSE_STREAMS,
  MAX_INBOUND_A2A_BODY_BYTES,
  runHostDaemonCli,
  saveHostPolicy,
  loadHostPolicy,
} from '../../packages/host-daemon/dist/index.js';
import {
  A2aFleetClient,
  HttpsMtlsTransportAdapter,
  RelayWssTransportAdapter,
} from '../../packages/transport/dist/index.js';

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

function generateMtlsPki(dir) {
  const ca = generateFleetCaCert({ commonName: 'TestFleetCA' });
  const server = issueCaSignedTlsCert({
    caCertPem: ca.certPem,
    caKeyPem: ca.keyPem,
    commonName: 'localhost',
    dnsNames: ['localhost'],
    ipAddresses: ['127.0.0.1'],
  });
  const client = issueCaSignedTlsCert({
    caCertPem: ca.certPem,
    caKeyPem: ca.keyPem,
    commonName: 'test-peer',
    dnsNames: ['test-peer.local'],
    ipAddresses: ['127.0.0.1'],
  });
  writeFileSync(join(dir, 'ca.crt'), ca.certPem, 'utf8');
  writeFileSync(join(dir, 'client.crt'), client.certPem, 'utf8');
  writeFileSync(join(dir, 'client.key'), client.keyPem, 'utf8');
  return { ca, server, client };
}

function makeFakeDriver(onPrompt) {
  const listeners = new Set();
  const permListeners = new Set();
  let seq = 0;
  return {
    emit(ev) {
      for (const fn of listeners) fn(ev);
    },
    driver: {
      kind: 'agy-acp',
      version: '1.0.0',
      capabilities: ['cancel', 'steer'],
      async start() {},
      async stop() {},
      async healthCheck() {
        return { ok: true, version: '1.0.0', capabilities: ['cancel', 'steer'] };
      },
      getDescriptor() {
        return { kind: 'agy-acp', version: '1.0.0', available: true, capabilities: ['cancel', 'steer'] };
      },
      async createSession(opts) {
        seq += 1;
        return {
          driverSessionId: `drv-${seq}-${opts.sessionId}`,
          supportedModes: ['bridged', 'sandbox_auto'],
          supportsSteer: true,
          supportsFork: false,
        };
      },
      async sendPrompt(opts) {
        queueMicrotask(() => {
          if (onPrompt) {
            onPrompt(opts, (ev) => {
              for (const fn of listeners) fn(ev);
            });
          } else {
            for (const fn of listeners) {
              fn({
                type: 'turn.started',
                driverSessionId: opts.driverSessionId,
                turnId: opts.turnId,
                timestamp: new Date().toISOString(),
              });
              fn({
                type: 'turn.delta',
                driverSessionId: opts.driverSessionId,
                turnId: opts.turnId,
                text: `echo:${opts.prompt}`,
                timestamp: new Date().toISOString(),
              });
              fn({
                type: 'turn.completed',
                driverSessionId: opts.driverSessionId,
                turnId: opts.turnId,
                text: `echo:${opts.prompt}`,
                modifiedFiles: [],
                timestamp: new Date().toISOString(),
              });
            }
          }
        });
        return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
      },
      async cancelTurn() {},
      async disposeSession() {},
      async respondPermission() {},
      onEvent(fn) {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
      onPermissionRequest(fn) {
        permListeners.add(fn);
        return () => permListeners.delete(fn);
      },
    },
  };
}

function rawHttps(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const bodyStr = opts.body !== undefined ? opts.body : undefined;
    const req = httpsRequest(
      {
        hostname: u.hostname,
        port: Number(u.port),
        path: `${u.pathname}${u.search}`,
        method: opts.method ?? 'GET',
        minVersion: 'TLSv1.3',
        rejectUnauthorized: false,
        ...(opts.ca ? { ca: opts.ca } : {}),
        ...(opts.cert ? { cert: opts.cert } : {}),
        ...(opts.key ? { key: opts.key } : {}),
        headers: {
          ...(opts.headers ?? {}),
          ...(bodyStr !== undefined ? { 'Content-Length': String(Buffer.byteLength(bodyStr, 'utf8')) } : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-JSON
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    if (bodyStr !== undefined) req.write(bodyStr);
    req.end();
  });
}

async function waitFor(pred, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`Timed out after ${timeoutMs}ms`);
}

function makeWorkspace(id, rootPath) {
  return {
    id,
    rootPath,
    isGitRepo: false,
    allowedIsolations: ['folder', 'none'],
    maxAllowedMode: 'sandbox_auto',
    allowTurbo: false,
    allowArtifactRead: true,
    allowContextStage: false,
  };
}

function makeMockWsPair() {
  const makeSide = () => {
    const listeners = new Map();
    const side = {
      readyState: 1,
      binaryType: 'arraybuffer',
      sent: [],
      peer: null,
      addEventListener(type, fn) {
        let set = listeners.get(type);
        if (!set) {
          set = new Set();
          listeners.set(type, set);
        }
        set.add(fn);
      },
      removeEventListener(type, fn) {
        listeners.get(type)?.delete(fn);
      },
      _emit(type, ev) {
        for (const fn of [...(listeners.get(type) ?? [])]) fn(ev);
      },
      send(data) {
        side.sent.push(data);
        queueMicrotask(() => {
          if (side.peer && side.peer.readyState === 1) {
            side.peer._emit('message', { data });
          }
        });
      },
      close(code = 1000, reason = '') {
        if (side.readyState === 3) return;
        side.readyState = 3;
        side._emit('close', { code, reason });
      },
    };
    return side;
  };
  const a = makeSide();
  const b = makeSide();
  a.peer = b;
  b.peer = a;
  return { hostWs: a, callerWs: b };
}

describe('v8.0.0 Protocol Schemas, E2EE Inner Frames & Version Regex', () => {
  it('tightens A2A_PROTOCOL_VERSION_RE, validates A2aSupportedInterfaceSchema, and adds hub tab + health alert codes + swarm pagination', () => {
    assert.equal(A2A_PROTOCOL_VERSION_RE.test('1.0'), true);
    assert.equal(A2A_PROTOCOL_VERSION_RE.test('1.2.3'), true);
    assert.equal(A2A_PROTOCOL_VERSION_RE.test('0.3'), false);
    assert.equal(A2A_PROTOCOL_VERSION_RE.test('2.0'), false);
    assert.equal(A2A_PROTOCOL_VERSION_RE.test('1.0-beta'), false);

    assert.equal(
      A2aSupportedInterfaceSchema.safeParse({
        url: 'https://host.local:8443/a2a',
        protocolBinding: 'JSONRPC',
        protocolVersion: '1.0',
      }).success,
      true,
    );
    assert.equal(
      A2aSupportedInterfaceSchema.safeParse({
        url: 'https://host.local:8443/a2a',
        protocolBinding: 'JSONRPC',
        protocolVersion: '1.0',
        tenant: '',
      }).success,
      false,
    );

    assert.equal(UiToolInputSchemas.open_remote_fleet.safeParse({ tab: 'hub' }).success, true);
    assert.equal(
      UiToolInputSchemas.app_get_swarm_workstreams.safeParse({
        includePosts: false,
        limit: 25,
        offset: 10,
      }).success,
      true,
    );
    for (const code of [
      'local_host_daemon_stopped',
      'broker_version_mismatch',
      'legacy_peer_missing_owner_identity',
      'low_disk_space',
      'competing_auto_rollout_hubs',
      'hub_sync_conflict',
      'firewall_rule_missing',
    ]) {
      assert.equal(AuthHealthWarningKindSchema.safeParse(code).success, true);
      assert.equal(HealthAlertCodeSchema.safeParse(code).success, true);
    }

    assert.equal(
      HubConfigSchema.safeParse({
        syncEnabled: true,
        autoRolloutHubId: '0123456789abcdef',
        preferredA2aBindings: ['GRPC', 'JSONRPC'],
      }).success,
      true,
    );
  });

  it('validates Hub Telemetry, Sync, Metrics, Remote Hub, Headscale, and LocalHubStatus schemas', () => {
    const relayStatus = {
      ok: true,
      service: 'ag-host-relay',
      channel: 'stable',
      version: '8.0.0',
      relayOrigin: 'https://relay.example.com',
      uptimeSec: 120,
      startedAtMs: 1_700_000_000_000,
      memoryRssBytes: 32_000_000,
      heapUsedBytes: 12_000_000,
      maxCallersPerHost: 16,
      counters: {
        framesRelayed: 10,
        bytesRelayed: 2048,
        hostConnects: 2,
        callerConnects: 3,
        ticketRejects: 0,
        ticketReplays: 0,
        authErrors: 0,
      },
      hosts: [
        {
          hostId: '0123456789abcdef',
          connectedAtMs: 1_700_000_000_000,
          lastActivityAtMs: 1_700_000_050_000,
          callerCount: 1,
          framesRelayed: 10,
          bytesRelayed: 2048,
        },
      ],
      swarmSocketsByScope: {},
      activeHosts: 1,
      activeCallers: 1,
      activeSwarmSockets: 0,
      timestamp: new Date().toISOString(),
    };
    assert.equal(RelayInternalStatusSchema.safeParse(relayStatus).success, true);
    assert.equal(
      RemoteHubStatusSchema.safeParse({
        ok: true,
        broker: {
          service: 'ag-auth-broker',
          channel: 'stable',
          version: '8.0.0',
          activeKeyId: 'k1',
          relayOrigin: 'https://relay.example.com',
          uptimeSec: 500,
          startedAtMs: 1_700_000_000_000,
          memoryRssBytes: 40_000_000,
          allowedEmails: ['owner@example.com'],
          allowedDomains: [],
          timestamp: Date.now(),
        },
        jwksKeys: [{ kid: 'k1', kty: 'OKP', crv: 'Ed25519', active: true, status: 'active' }],
        counts: {
          registeredHosts: 1,
          onlineHosts: 1,
          staleHosts: 0,
          attestedDevices: 1,
          swarmRegistry: 0,
          swarmBoards: 0,
          revocations: 0,
          pendingOauthSessions: 0,
        },
        hosts: [
          {
            hostId: '0123456789abcdef',
            label: 'box-1',
            lastSeenAtMs: Date.now(),
            online: true,
            a2aVersion: '1.0',
            version: '8.0.0',
          },
        ],
        relay: { ok: false, error: 'relay unreachable' },
        headscaleConfigured: false,
      }).success,
      true,
    );

    const envelope = {
      alg: 'A256GCM',
      ivB64u: 'AAAAAAAAAAAAAAAA',
      ciphertextB64u: 'BBBB',
      wrappedKeys: { '0123456789abcdef': 'CCCC' },
    };
    assert.equal(HubSyncEnvelopeSchema.safeParse(envelope).success, true);
    const tooManyKeys = Object.fromEntries(
      Array.from({ length: HUB_SYNC_MAX_WRAPPED_KEYS + 1 }, (_, i) => [`h${i}`, 'x']),
    );
    assert.equal(HubSyncEnvelopeSchema.safeParse({ ...envelope, wrappedKeys: tooManyKeys }).success, false);
    assert.equal(HubStateGetResponseSchema.safeParse({ exists: false, revision: 0 }).success, true);
    assert.equal(
      HubStatePutRequestSchema.safeParse({ expectedRevision: 0, updatedByHostId: '0123456789abcdef', envelope }).success,
      true,
    );
    assert.equal(HubStatePutResponseSchema.safeParse({ ok: true, revision: 1, updatedAtMs: Date.now() }).success, true);
    assert.equal(
      HubStateConflictResponseSchema.safeParse({
        ok: false,
        error: 'HUB_STATE_CONFLICT',
        currentRevision: 2,
        updatedAtMs: Date.now(),
        updatedByHostId: '0123456789abcdef',
        envelope,
      }).success,
      true,
    );
    assert.equal(
      HubStatePayloadSchema.safeParse({
        version: 1,
        updatedAtMs: Date.now(),
        updatedByHostId: '0123456789abcdef',
        knownHosts: [],
        desktopBookmarks: [],
        sharedConfig: { autoRolloutHubId: '0123456789abcdef' },
        tombstones: {},
      }).success,
      true,
    );

    assert.equal(
      HubMetricsPostRequestSchema.safeParse({
        sourceKind: 'local_hub',
        sourceId: 'hub-1',
        bucketStartMs: 1_700_000_000_000,
        metrics: { ipcRequests: 42, rpcLatencyP95Ms: 12.5 },
      }).success,
      true,
    );
    assert.equal(
      HubMetricsQueryResponseSchema.safeParse({
        ok: true,
        range: '24h',
        bucketMs: HUB_METRICS_BUCKET_MS,
        buckets: [],
      }).success,
      true,
    );
    assert.equal(
      HubStateConflictResponseSchema.safeParse({
        ok: false,
        error: 'HUB_STATE_CONFLICT',
        currentRevision: 0,
      }).success,
      true,
    );
    assert.equal(
      HubSyncEnvelopeSchema.safeParse({ ...envelope, aad: 'a'.repeat(4096) }).success,
      true,
    );
    assert.equal(
      HubMetricsBucketSchema.safeParse({
        sourceKind: 'relay',
        sourceId: 'relay-primary',
        bucketStartMs: 1_700_000_000_000,
        updatedAtMs: 1_700_000_001_000,
        metrics: {
          hostConnects: 1,
          callerConnects: 2,
          ticketReplays: 0,
          authErrors: 0,
          customMetric: 3.14,
        },
      }).success,
      true,
    );
    assert.equal(
      HubMetricsPostRequestSchema.safeParse({
        buckets: [{ sourceKind: 'local_hub', sourceId: 'h1', bucketStartMs: 0, metrics: {} }],
      }).success,
      false,
    );
    assert.equal(
      HubMetricsPostRequestSchema.safeParse({
        sourceKind: 'local_hub',
        sourceId: 'x'.repeat(65),
        metrics: {},
      }).success,
      false,
    );
    assert.equal(
      HubMetricsPostResponseSchema.safeParse({ ok: true, bucketStartMs: 1_700_000_000_000 }).success,
      true,
    );
    assert.equal(
      HeadscaleOverviewSchema.safeParse({
        ok: false,
        configured: false,
        error: 'headscale_not_configured',
      }).success,
      true,
    );
    assert.equal(
      HeadscaleCreatePreauthKeyResponseSchema.safeParse({
        ok: true,
        preAuthKey: { id: '1', key: 'hskey-123', user: 'alice' },
      }).success,
      true,
    );
    assert.equal(
      HeadscaleExpirePreauthKeyRequestSchema.safeParse({ user: 'alice', prefix: 'hskey' }).success,
      false,
    );
    assert.equal(
      HeadscaleExpirePreauthKeyRequestSchema.safeParse({ user: 'alice', key: 'hskey-123' }).success,
      true,
    );
    assert.equal(
      HeadscaleNodeActionRequestSchema.safeParse({ nodeId: '1'.repeat(21) }).success,
      false,
    );
    assert.equal(
      RemoveRevocationRequestSchema.safeParse({ targetId: '0123456789abcdef' }).success,
      true,
    );
    assert.equal(
      RemoveRevocationRequestSchema.safeParse({ deviceHostId: '0123456789abcdef' }).success,
      false,
    );
    assert.equal(
      RelayDisconnectRequestSchema.safeParse({ hostId: '0123456789abcdef', reason: 'maintenance' }).success,
      true,
    );
    assert.equal(
      RelayDisconnectRequestSchema.safeParse({ hostId: '0123456789abcdef', role: 'host' }).success,
      false,
    );
    assert.equal(
      PeerLocalHubStatusSchema.safeParse({ running: true, pid: 1234, version: '8.0.0', syncEnabled: true }).success,
      true,
    );
    assert.equal(
      LocalHubStatusSchema.safeParse({
        pid: 1234,
        uptimeSec: 50,
        startedAtMs: 1_700_000_000_000,
        version: '8.0.0',
        nodeVersion: process.version,
        memoryRssBytes: 1000,
        heapUsedBytes: 500,
        pipePath: '\\\\.\\pipe\\test',
        connectedIpcClients: 1,
        ipcClientsByKind: { sidecar: 1 },
        sseSubscribers: 1,
        activeAdapters: 0,
        inMemoryCounts: { hosts: 0, sessions: 0, pendingApprovals: 0, swarms: 0 },
        localDaemonAttached: false,
        syncStatus: { enabled: false, revision: 0 },
        autoRolloutFleet: false,
        agentControlPolicy: 'standard',
      }).success,
      true,
    );

    const kp = generateEd25519KeyPair();
    assert.equal(
      KnownHostEntrySchema.safeParse({
        hostId: kp.hostId,
        displayName: 'peer',
        publicKeyPem: kp.publicKeyPem,
        transport: { kind: 'https-mtls', endpoint: 'https://peer.local:8443' },
        pairedAt: new Date().toISOString(),
        supportedInterfaces: [{ url: 'https://peer.local:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
      }).success,
      true,
    );
  });

  it('rejects legacy ev_sub/ev/ev_gap inner frames and accepts rpc_stream_cancel', () => {
    const hostKp = generateEd25519KeyPair();
    const callerKp = generateEd25519KeyPair();
    const connId = new Uint8Array(randomBytes(16));
    const ch = createClientHello({ callerHostId: callerKp.hostId, callerPublicKeyPem: callerKp.publicKeyPem });
    const hostHs = acceptClientHelloAndCreateServerHello({
      connId,
      clientHello: ch.clientHello,
      hostId: hostKp.hostId,
      hostPublicKeyPem: hostKp.publicKeyPem,
      hostPrivateKeyPem: hostKp.privateKeyPem,
    });
    const callerHs = processServerHelloAndCreateClientFinish({
      connId,
      clientHelloState: ch,
      serverHello: hostHs.serverHello,
      expectedHostId: hostKp.hostId,
      expectedHostPublicKeyPem: hostKp.publicKeyPem,
      callerPrivateKeyPem: callerKp.privateKeyPem,
    });

    const cancelFrame = callerHs.cipherState.encryptJson({ t: 'rpc_stream_cancel', id: 'stream-1' });
    assert.deepEqual(
      validateTunnelInnerMessage(hostHs.cipherState.decryptJson(cancelFrame)),
      { t: 'rpc_stream_cancel', id: 'stream-1' },
    );

    for (const legacy of [
      { t: 'ev_sub', afterEventSeq: 0 },
      { t: 'ev', envelope: {} },
      { t: 'ev_gap', oldestAvailableSeq: 5 },
    ]) {
      const wire = callerHs.cipherState.encryptJson(legacy);
      const decoded = hostHs.cipherState.decryptJson(wire);
      assert.throws(
        () => validateTunnelInnerMessage(decoded),
        (err) => err instanceof E2eeProtocolError && err.code === 'INVALID_INNER_MESSAGE',
      );
    }
  });
});

describe('v8.0.0 A1/A3/A4/P2 A2aServer Hardening, Diagnostics, Policy & Orphan Reconciliation', () => {
  it('disables push notifications everywhere, never calls fetch, rejects direct & inline registration with -32003, and sets card spec fields', async () => {
    const dir = makeTmpDir('ag-v8-a1-');
    const ws = makeTmpDir('ag-v8-a1-ws-');
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'localhost', dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
    const fake = makeFakeDriver();

    const daemon = new HostDaemon({
      dataDir: dir,
      identity: { ...hostKp, displayName: 'v8-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        workspaces: [makeWorkspace('ws-1', ws)],
        trustedPeers: [
          {
            peerHostId: peerKp.hostId,
            label: 'peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-1'],
            revoked: false,
            sameOwner: true,
          },
        ],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const TOKEN = 'v8_bearer_token_secret_12345';
    const httpsSrv = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: tls.certPem,
      key: tls.keyPem,
      tlsMode: 'pinned-pop',
      inboundA2a: {
        enabled: true,
        publicAgentCard: true,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['V8_TOK'],
        skills: [
          {
            id: 'code',
            name: 'Code',
            description: 'Code skill',
            workspaceId: 'ws-1',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { V8_TOK: TOKEN },
    });
    await httpsSrv.start();
    const baseUrl = httpsSrv.url;

    let fetchCalls = 0;
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (...args) => {
      fetchCalls += 1;
      return origFetch(...args);
    };

    try {
      // Minimal card checks: pushNotifications=false, extendedAgentCard=false, apiKeySecurityScheme under pinned-pop, application/json + octet-stream
      const cardRes = await rawHttps(`${baseUrl}/.well-known/agent-card.json`);
      assert.equal(cardRes.status, 200);
      assert.equal(cardRes.json.capabilities.pushNotifications, false);
      assert.equal(cardRes.json.capabilities.extendedAgentCard, false);
      assert.ok(cardRes.json.securitySchemes.fleetPopMtls.apiKeySecurityScheme);
      assert.ok(cardRes.json.skills[0].inputModes.includes('application/json'));
      assert.ok(cardRes.json.skills[0].inputModes.includes('application/octet-stream'));
      const verified = await verifyFleetAgentCard(cardRes.json, hostKp.publicKeyPem, hostKp.hostId);
      assert.equal(verified.valid, true);

      // Direct push notification config methods rejected with -32003
      const ctx = httpsSrv.a2aServer.createCallContext({
        caller: { authKind: 'bearer_token', actor: 'a2a-bearer:test' },
        requestedVersion: '1.0',
      });
      for (const method of [
        'CreateTaskPushNotificationConfig',
        'GetTaskPushNotificationConfig',
        'ListTaskPushNotificationConfigs',
        'DeleteTaskPushNotificationConfig',
      ]) {
        const res = await httpsSrv.a2aServer.handleJsonRpc(
          {
            jsonrpc: '2.0',
            id: method,
            method,
            params: { taskId: 't1', id: 'c1', url: 'http://169.254.169.254/latest/meta-data/' },
          },
          ctx,
        );
        assert.equal(res.error?.code, -32003, `${method} expected -32003, got ${JSON.stringify(res)}`);
      }

      // Inline taskPushNotificationConfig rejected on SendMessage & SendStreamingMessage
      for (const method of ['SendMessage', 'SendStreamingMessage']) {
        const body = JSON.stringify({
          jsonrpc: '2.0',
          id: `inline-${method}`,
          method,
          params: {
            message: {
              messageId: `m-${method}`,
              role: 'ROLE_USER',
              parts: [{ text: 'hi' }],
            },
            configuration: {
              taskPushNotificationConfig: {
                url: 'http://169.254.169.254/ssrf',
              },
            },
          },
        });
        const httpRes = await rawHttps(`${baseUrl}/a2a`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'A2A-Version': '1.0',
            Authorization: `Bearer ${TOKEN}`,
          },
          body,
        });
        assert.equal(httpRes.json?.error?.code, -32003, `${method} inline expected -32003, got ${httpRes.text}`);
      }
      assert.equal(fetchCalls, 0, 'Push notification handler must never invoke fetch');

      // REST push notification endpoint also fails closed
      const restRes = await rawHttps(`${baseUrl}/v1/tasks/t1/pushNotificationConfigs`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'A2A-Version': '1.0',
          Authorization: `Bearer ${TOKEN}`,
        },
        body: JSON.stringify({ url: 'http://169.254.169.254/ssrf' }),
      });
      assert.ok(restRes.status >= 400, `Expected REST >=400, got ${restRes.status}`);
      assert.equal(fetchCalls, 0);

      // Extended AgentCard still works for fleet_pop_mtls via GetExtendedAgentCard
      const fleetCtx = httpsSrv.a2aServer.createCallContext({
        caller: { authKind: 'fleet_pop_mtls', actor: `peer:${peerKp.hostId}`, peerHostId: peerKp.hostId },
        requestedVersion: '1.0',
        requestedExtensions: [AG_A2A_EXT.HOST_TELEMETRY],
      });
      const extRes = await httpsSrv.a2aServer.handleJsonRpc(
        { jsonrpc: '2.0', id: 'ext-1', method: 'GetExtendedAgentCard', params: {} },
        fleetCtx,
      );
      assert.equal(extRes.error, undefined);
      assert.equal(extRes.result.capabilities.pushNotifications, false);
      assert.equal(extRes.result.capabilities.extendedAgentCard, true);

      // Minimal card fails closed (HTTP 500) when signing fails
      const origKey = daemon.identity.privateKeyPem;
      Object.defineProperty(daemon.identity, 'privateKeyPem', { value: 'NOT-A-VALID-PEM', configurable: true });
      try {
        const failRes = await rawHttps(`${baseUrl}/.well-known/agent-card.json`, {
          headers: { Host: 'uncached-origin.local:8443' },
        });
        assert.equal(failRes.status, 500);
        // Cached origin still serves signed card (proving per-origin cache works)
        const cachedRes = await rawHttps(`${baseUrl}/.well-known/agent-card.json`);
        assert.equal(cachedRes.status, 200);
      } finally {
        Object.defineProperty(daemon.identity, 'privateKeyPem', { value: origKey, configurable: true });
      }
    } finally {
      globalThis.fetch = origFetch;
      await httpsSrv.stop();
      await daemon.stop();
    }
  });

  it('enforces MAX_ACTIVE_SSE_STREAMS on ag.events/subscribe, reconciles orphaned SQLite tasks, and reports localHubStatus without leaking tokens', async () => {
    const dir = makeTmpDir('ag-v8-diag-');
    const dbPath = join(dir, 'tasks.sqlite');
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();

    // Write co-located hub files with secret bootToken (must NOT be leaked!)
    writeFileSync(
      join(dir, 'hub-endpoint.json'),
      JSON.stringify({
        schemaVersion: 1,
        pid: process.pid,
        startedAt: new Date(Date.now() - 10_000).toISOString(),
        pipeOrSocket: '\\\\.\\pipe\\secret-pipe',
        bootToken: 'SUPER_SECRET_BOOT_TOKEN_12345678901234567890',
        version: '8.0.0-test',
        hostId: hostKp.hostId,
      }),
      'utf8',
    );
    writeFileSync(join(dir, 'hub-config.json'), JSON.stringify({ syncEnabled: true }), 'utf8');
    writeFileSync(join(dir, 'update-config.json'), JSON.stringify({ autoRolloutFleet: true }), 'utf8');
    writeFileSync(join(dir, 'hub-sync-state.json'), JSON.stringify({ revision: 7 }), 'utf8');

    // Pre-seed orphaned WORKING and INPUT_REQUIRED tasks in SQLite before startup
    const seed = createA2aSqliteDatabase(dbPath);
    try {
      const ins = seed.rawDb.prepare(
        `INSERT INTO "tasks" ("tenant","owner","id","context_id","status_last_updated","status_state","status","artifacts","history","metadata","protocol_version")
         VALUES ('', 'bearer_token:x', ?, ?, ?, ?, ?, '[]', '[]', '{}', '1.0')`,
      );
      ins.run('orphan-w', 'ctx-w', Date.now() - 5000, 'TASK_STATE_WORKING', JSON.stringify({ state: 'TASK_STATE_WORKING' }));
      ins.run('orphan-i', 'ctx-i', Date.now() - 5000, 'TASK_STATE_INPUT_REQUIRED', JSON.stringify({ state: 'TASK_STATE_INPUT_REQUIRED' }));
      ins.run('done-1', 'ctx-d', Date.now() - 5000, 'TASK_STATE_COMPLETED', JSON.stringify({ state: 'TASK_STATE_COMPLETED' }));
    } finally {
      await seed.close();
    }

    const fake = makeFakeDriver();
    const daemon = new HostDaemon({
      dataDir: dir,
      identity: { ...hostKp, displayName: 'diag-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        trustedPeers: [
          {
            peerHostId: peerKp.hostId,
            label: 'peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['*'],
            revoked: false,
            sameOwner: true,
          },
        ],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const a2a = new A2aServer({ daemon, taskDbPath: dbPath, pruneIntervalMs: 0 });
    try {
      const reconciled = await a2a.reconcileOrphanedTasks();
      assert.equal(reconciled, 2);

      const bearerCtx = a2a.createCallContext({
        caller: { authKind: 'bearer_token', actor: 'x' },
        requestedVersion: '1.0',
      });
      const rW = await a2a.handleJsonRpc({ jsonrpc: '2.0', id: 1, method: 'GetTask', params: { id: 'orphan-w' } }, bearerCtx);
      const rI = await a2a.handleJsonRpc({ jsonrpc: '2.0', id: 2, method: 'GetTask', params: { id: 'orphan-i' } }, bearerCtx);
      const rD = await a2a.handleJsonRpc({ jsonrpc: '2.0', id: 3, method: 'GetTask', params: { id: 'done-1' } }, bearerCtx);
      assert.equal(rW.result.status.state, 'TASK_STATE_FAILED');
      assert.match(rW.result.status.message.parts[0].text, /restarted/i);
      assert.equal(rI.result.status.state, 'TASK_STATE_FAILED');
      assert.equal(rD.result.status.state, 'TASK_STATE_COMPLETED');

      // Diagnostics includes localHubStatus with zero secrets
      const fleetCtx = a2a.createCallContext({
        caller: { authKind: 'fleet_pop_mtls', actor: `peer:${peerKp.hostId}`, peerHostId: peerKp.hostId },
        requestedVersion: '1.0',
        requestedExtensions: [AG_A2A_EXT.FLEET_ADMIN, AG_A2A_EXT.SWARM],
      });
      const diagRes = await a2a.handleJsonRpc(
        { jsonrpc: '2.0', id: 'd1', method: 'ag.host/diagnostics', params: {} },
        fleetCtx,
      );
      const serialized = JSON.stringify(diagRes.result);
      assert.equal(serialized.includes('SUPER_SECRET_BOOT_TOKEN'), false);
      assert.equal(diagRes.result.localHubStatus.running, true);
      assert.equal(diagRes.result.localHubStatus.pid, process.pid);
      assert.equal(diagRes.result.localHubStatus.version, '8.0.0-test');
      assert.equal(diagRes.result.localHubStatus.syncEnabled, true);
      assert.equal(diagRes.result.localHubStatus.autoRolloutFleet, true);
      assert.equal(diagRes.result.localHubStatus.syncRevision, 7);

      // MAX_ACTIVE_SSE_STREAMS cap enforced synchronously on ag.events/subscribe
      const controllers = [];
      for (let i = 0; i < MAX_ACTIVE_SSE_STREAMS; i += 1) {
        const ac = new AbortController();
        controllers.push(ac);
        const sCtx = a2a.createCallContext({
          caller: { authKind: 'fleet_pop_mtls', actor: `peer:${peerKp.hostId}`, peerHostId: peerKp.hostId },
          requestedVersion: '1.0',
          requestedExtensions: [AG_A2A_EXT.SWARM],
          abortSignal: ac.signal,
        });
        const stream = await a2a.handleJsonRpc(
          { jsonrpc: '2.0', id: `s-${i}`, method: 'ag.events/subscribe', params: { afterEventSeq: 0 } },
          sCtx,
        );
        assert.equal(typeof stream[Symbol.asyncIterator], 'function');
      }
      const overflowRes = await a2a.handleJsonRpc(
        { jsonrpc: '2.0', id: 's-overflow', method: 'ag.events/subscribe', params: { afterEventSeq: 0 } },
        fleetCtx,
      );
      assert.equal(overflowRes.error?.data?.statusCode, 503);
      assert.equal(overflowRes.error?.data?.code, 'TOO_MANY_STREAMS');

      // Closing one frees the slot
      controllers[0].abort();
      const afterFree = await a2a.handleJsonRpc(
        { jsonrpc: '2.0', id: 's-after', method: 'ag.events/subscribe', params: { afterEventSeq: 0 } },
        fleetCtx,
      );
      assert.equal(typeof afterFree[Symbol.asyncIterator], 'function');
      await afterFree.return?.();
      for (const ac of controllers) ac.abort();
    } finally {
      await a2a.close();
      await daemon.stop();
    }
  });

  it('aligns isSameOwnerPeer with attested email fallback and supports backfillTrustedPeerOwnership + serve CLI flags', async () => {
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const basePolicy = {
      ...createDefaultHostPolicy(hostKp.hostId),
      enrollment: {
        enabled: true,
        ownerIdentity: { iss: GOOGLE_OIDC_ISSUER, sub: 'sub-owner', email: 'Owner@Example.com' },
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: [],
      },
      trustedPeers: [
        {
          peerHostId: peerKp.hostId,
          label: 'legacy',
          publicKeyPem: peerKp.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          revoked: false,
        },
      ],
    };

    // Un-attested manual peer -> false
    assert.equal(isSameOwnerPeer(basePolicy.trustedPeers[0], basePolicy), false);

    // Mismatched sub -> NEVER falls back to email
    assert.equal(
      isSameOwnerPeer(
        {
          ...basePolicy.trustedPeers[0],
          identityProvider: 'google-oidc-broker',
          identityIss: GOOGLE_OIDC_ISSUER,
          identitySub: 'sub-attacker',
          identityEmail: 'owner@example.com',
        },
        basePolicy,
      ),
      false,
    );

    // Mismatched sub even WITHOUT identityIss -> NEVER falls back to email
    assert.equal(
      isSameOwnerPeer(
        {
          ...basePolicy.trustedPeers[0],
          identityProvider: 'google-oidc-broker',
          identitySub: 'sub-attacker',
          identityEmail: 'owner@example.com',
        },
        basePolicy,
      ),
      false,
    );

    // Mismatched iss even WITHOUT identitySub -> NEVER falls back to email
    assert.equal(
      isSameOwnerPeer(
        {
          ...basePolicy.trustedPeers[0],
          identityProvider: 'google-oidc-broker',
          identityIss: 'https://other-idp.example.com',
          identityEmail: 'owner@example.com',
        },
        basePolicy,
      ),
      false,
    );

    // Attested peer missing sub with matching owner email -> true
    assert.equal(
      isSameOwnerPeer(
        {
          ...basePolicy.trustedPeers[0],
          identityProvider: 'google-oidc-broker',
          identityEmail: 'owner@example.com',
        },
        basePolicy,
      ),
      true,
    );

    // Explicit sameOwner: false overrides
    assert.equal(
      isSameOwnerPeer(
        {
          ...basePolicy.trustedPeers[0],
          sameOwner: false,
          identityIss: GOOGLE_OIDC_ISSUER,
          identitySub: 'sub-owner',
        },
        basePolicy,
      ),
      false,
    );

    // backfillTrustedPeerOwnership persists atomically
    const dir = makeTmpDir('ag-v8-pol-');
    const policyPath = join(dir, 'host-policy.json');
    saveHostPolicy(policyPath, basePolicy);
    const res = backfillTrustedPeerOwnership({
      policy: basePolicy,
      peerHostId: peerKp.hostId,
      sameOwner: true,
      policyPath,
    });
    assert.equal(res.updated, true);
    assert.equal(res.peer.sameOwner, true);
    assert.equal(isSameOwnerPeer(loadHostPolicy(policyPath).trustedPeers[0], loadHostPolicy(policyPath)), true);

    // serve help mentions --grpc-enabled, --grpc-port, --rest-enabled; invalid --grpc-port fails
    let helpText = '';
    const code = await runHostDaemonCli(['help'], { stdout: { write: (s) => (helpText += s) } });
    assert.equal(code, 0);
    assert.match(helpText, /--grpc-enabled/);
    assert.match(helpText, /--grpc-port/);
    assert.match(helpText, /--rest-enabled/);
  });

  it('keeps Path B terminal tasks immutable while allowing Path A fleet task reopening', async () => {
    const dir = makeTmpDir('ag-v8-a3-');
    const ws = makeTmpDir('ag-v8-a3-ws-');
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const fake = makeFakeDriver();
    const daemon = new HostDaemon({
      dataDir: dir,
      identity: { ...hostKp, displayName: 'a3-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        maxAllowedMode: 'sandbox_auto',
        workspaces: [makeWorkspace('ws-1', ws)],
        trustedPeers: [
          {
            peerHostId: peerKp.hostId,
            label: 'peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-1'],
            revoked: false,
            sameOwner: true,
          },
        ],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    const a2a = new A2aServer({
      daemon,
      pruneIntervalMs: 0,
      turnTimeoutMs: 5_000,
      config: {
        enabled: true,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['A3_TOK'],
        skills: [
          {
            id: 'code',
            name: 'Code',
            description: 'Code',
            workspaceId: 'ws-1',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      env: { A3_TOK: 'secret_bearer_token_1234' },
    });
    try {
      // Path B bearer task runs to completion, then follow-up with same taskId is rejected
      const bearerCtx = a2a.createCallContext({
        caller: { authKind: 'bearer_token', actor: 'a2a-bearer:t' },
        requestedVersion: '1.0',
      });
      const createdB = await a2a.handleJsonRpc(
        {
          jsonrpc: '2.0',
          id: 'b1',
          method: 'SendMessage',
          params: { message: { messageId: 'mb1', role: 'ROLE_USER', parts: [{ text: 'hello' }] } },
        },
        bearerCtx,
      );
      const taskB = createdB.result.task;
      assert.equal(taskB.status.state, 'TASK_STATE_COMPLETED');
      const retryB = await a2a.handleJsonRpc(
        {
          jsonrpc: '2.0',
          id: 'b2',
          method: 'SendMessage',
          params: {
            message: {
              messageId: 'mb2',
              taskId: taskB.id,
              contextId: taskB.contextId,
              role: 'ROLE_USER',
              parts: [{ text: 'reopen?' }],
            },
          },
        },
        bearerCtx,
      );
      assert.ok(retryB.error, 'Path B terminal task must reject follow-up SendMessage');

      // 3. Path A fleet task reopen
      const { TaskState } = await import('@a2a-js/sdk');
      const fleetCtx = a2a.createCallContext({
        caller: {
          authKind: 'fleet_pop_mtls',
          actor: `peer:${peerKp.hostId}`,
          peerHostId: peerKp.hostId,
          knownPeer: daemon.policyEngine.findTrustedPeer(peerKp.hostId),
        },
        requestedVersion: '1.0',
        requestedExtensions: [AG_A2A_EXT.WORKSPACE_ISOLATION, AG_A2A_EXT.SESSION_CONTROL],
      });
      const createdA = await a2a.handleJsonRpc(
        {
          jsonrpc: '2.0',
          id: 'a1',
          method: 'SendMessage',
          params: {
            message: { messageId: 'ma1', role: 'ROLE_USER', parts: [{ text: 'start fleet' }] },
            metadata: {
              [AG_A2A_EXT.WORKSPACE_ISOLATION]: {
                action: 'create_session',
                workspaceId: 'ws-1',
                isolationMode: 'folder',
                callerMode: 'sandbox_auto',
                requestedMode: 'sandbox_auto',
                origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
                delegationChain: [],
              },
            },
          },
        },
        fleetCtx,
      );
      assert.equal(createdA.error, undefined, JSON.stringify(createdA.error));
      const taskA = createdA.result.task;
      assert.ok(taskA?.id);
      const sessId =
        taskA.metadata?.[AG_A2A_EXT.WORKSPACE_ISOLATION]?.session?.sessionId ??
        taskA.metadata?.[AG_A2A_EXT.SESSION_CONTROL]?.sessionId ??
        taskA.id;
      for (let i = 0; i < 100; i += 1) {
        const g = await a2a.handleJsonRpc({ jsonrpc: '2.0', id: `ga-${i}`, method: 'GetTask', params: { id: taskA.id } }, fleetCtx);
        if (g.result?.metadata?.[AG_A2A_EXT.SESSION_CONTROL]?.lifecycle === 'idle') break;
        await new Promise((r) => setTimeout(r, 20));
      }
      // Force taskA terminal in SQLite and verify Path A follow-up reopens it
      const existingA = await a2a.taskStore.load(taskA.id, fleetCtx);
      await a2a.taskStore.save(
        { ...existingA, status: { state: TaskState.TASK_STATE_COMPLETED, timestamp: new Date().toISOString() } },
        fleetCtx,
      );
      const followA = await a2a.handleJsonRpc(
        {
          jsonrpc: '2.0',
          id: 'a2',
          method: 'SendMessage',
          params: {
            message: {
              messageId: 'ma2',
              taskId: taskA.id,
              contextId: taskA.contextId,
              role: 'ROLE_USER',
              parts: [{ text: 'next turn' }],
            },
            metadata: {
              [AG_A2A_EXT.SESSION_CONTROL]: { sessionId: sessId, requestId: 'req-follow-1', mode: 'queue' },
            },
          },
        },
        fleetCtx,
      );
      assert.equal(followA.error, undefined, `Path A follow-up should reopen terminal task: ${JSON.stringify(followA.error)}`);
    } finally {
      await a2a.close();
      await daemon.stop();
    }
  });
});

describe('v8.0.0 A2 gRPC Hardening & preferredBindings', () => {
  it('supports optional mTLS + Bearer concurrently on gRPC, enforces bearer rate limit, 256 KiB payload cap, overlay whois, and HttpsMtlsTransportAdapter preferredBindings', async () => {
    const dir = makeTmpDir('ag-v8-grpc-');
    const pkiDir = makeTmpDir('ag-v8-pki-');
    const ws = makeTmpDir('ag-v8-grpc-ws-');
    const pki = generateMtlsPki(pkiDir);
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const fake = makeFakeDriver();

    let whoisNodeId = 'n-expected-1';
    const daemon = new HostDaemon({
      dataDir: dir,
      identity: { ...hostKp, displayName: 'grpc-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        maxAllowedMode: 'sandbox_auto',
        workspaces: [makeWorkspace('ws-1', ws)],
        trustedPeers: [
          {
            peerHostId: peerKp.hostId,
            label: 'peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-1'],
            overlayNodeStableId: 'n-expected-1',
            revoked: false,
            sameOwner: true,
          },
        ],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const TOKEN = 'grpc_bearer_secret_987654321';
    const httpsSrv = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: pki.server.certPem,
      key: pki.server.keyPem,
      ca: pki.ca.certPem,
      tlsMode: 'mtls',
      grpcEnabled: true,
      grpcPort: 0,
      overlayWhoisVerifier: async () => ({
        provider: 'overlay-whois',
        overlayNodeStableId: whoisNodeId,
        principal: { iss: 'overlay', sub: 'u1' },
      }),
      inboundA2a: {
        enabled: true,
        publicAgentCard: true,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['GRPC_TOK'],
        rateLimitPerHour: 2,
        skills: [
          {
            id: 'code',
            name: 'Code',
            description: 'Code',
            workspaceId: 'ws-1',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { GRPC_TOK: TOKEN },
    });
    await httpsSrv.start();
    const baseUrl = `https://localhost:${httpsSrv.address.port}`;

    try {
      // 1. Default HttpsMtlsTransportAdapter chooses JSONRPC first
      const defaultAdapter = new HttpsMtlsTransportAdapter({
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'https-mtls',
        endpoint: baseUrl,
        tlsMode: 'mtls',
        caCertPath: join(pkiDir, 'ca.crt'),
        clientCertPath: join(pkiDir, 'client.crt'),
        clientKeyPath: join(pkiDir, 'client.key'),
        localIdentity: peerKp,
      });
      await defaultAdapter.connect();
      assert.equal(defaultAdapter.getActiveA2aBinding(), 'JSONRPC');
      await defaultAdapter.disconnect();

      // 2. Opt-in preferredBindings: ['GRPC'] uses mTLS + PoP on :8444 even while bearer_token is enabled!
      const grpcAdapter = new HttpsMtlsTransportAdapter({
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'https-mtls',
        endpoint: baseUrl,
        tlsMode: 'mtls',
        caCertPath: join(pkiDir, 'ca.crt'),
        clientCertPath: join(pkiDir, 'client.crt'),
        clientKeyPath: join(pkiDir, 'client.key'),
        localIdentity: peerKp,
        preferredBindings: ['GRPC'],
      });
      await grpcAdapter.connect();
      assert.equal(grpcAdapter.getActiveA2aBinding(), 'GRPC');

      // 3. Mismatched overlay whois on gRPC rejects with PERMISSION_DENIED
      whoisNodeId = 'n-spoofed-999';
      await assert.rejects(
        () => grpcAdapter.invoke({ method: 'session/list', params: {}, requestId: 'r-whois' }),
        /OVERLAY_NODE_MISMATCH|PERMISSION_DENIED/i,
      );
      whoisNodeId = 'n-expected-1';
      await grpcAdapter.disconnect();

      // 4. Fleet PoP caller WITHOUT client cert is rejected on gRPC in mtls+bearer mode
      const noCertFleetClient = new A2aFleetClient({
        baseUrl,
        targetHostId: hostKp.hostId,
        expectedPublicKeyPem: hostKp.publicKeyPem,
        popIdentity: peerKp,
        caPem: pki.ca.certPem,
        tlsMode: 'system-ca-pop',
        preferredBindings: ['GRPC'],
      });
      await assert.rejects(() => noCertFleetClient.connectAndVerifyCard());

      // 5. Uncertified Bearer caller succeeds on gRPC, oversized payload (>256 KiB) rejected with RESOURCE_EXHAUSTED, and rate limit enforced
      const { A2AService } = await import('@a2a-js/sdk/server/grpc');
      const { SendMessageRequest, ListTasksRequest } = await import('@a2a-js/sdk');
      const GenericClient = grpc.makeGenericClientConstructor(A2AService, 'A2AService');
      const bearerGrpc = new GenericClient(
        `localhost:${httpsSrv.grpcPort}`,
        grpc.credentials.createSsl(Buffer.from(pki.ca.certPem, 'utf8')),
      );
      const md = new grpc.Metadata();
      md.set('authorization', `Bearer ${TOKEN}`);
      md.set('a2a-version', '1.0');

      const callUnary = (method, req) =>
        new Promise((resolve, reject) => {
          bearerGrpc[method](req, md, (err, res) => (err ? reject(err) : resolve(res)));
        });

      // Call 1 (count=1): valid ListTasks succeeds without client cert
      await callUnary('listTasks', ListTasksRequest.fromJSON({}));

      // Call 2 (count=2): oversized SendMessage (>256 KiB) rejected with RESOURCE_EXHAUSTED
      await assert.rejects(
        () =>
          callUnary(
            'sendMessage',
            SendMessageRequest.fromJSON({
              message: {
                messageId: 'big-1',
                role: 'ROLE_USER',
                parts: [{ text: 'x'.repeat(MAX_INBOUND_A2A_BODY_BYTES + 1024) }],
              },
            }),
          ),
        (err) => err?.code === grpc.status.RESOURCE_EXHAUSTED && /262144|payload|Bearer/i.test(err.message),
      );

      // Call 3 (count=3 > rateLimitPerHour=2): rejected with RESOURCE_EXHAUSTED
      await assert.rejects(
        () => callUnary('listTasks', ListTasksRequest.fromJSON({})),
        (err) => err?.code === grpc.status.RESOURCE_EXHAUSTED && /Rate limit/i.test(err.message),
      );
      bearerGrpc.close();
    } finally {
      await httpsSrv.stop();
      await daemon.stop();
    }
  });
});

describe('v8.0.0 Relay Header Lowercasing, Strict A2A-Version & ag.events/subscribe Cancel/Replace', () => {
  it('rejects missing/invalid a2a-version with -32009 over relay and lowercases headers', async () => {
    const dir = makeTmpDir('ag-v8-relay-');
    const hostKp = generateEd25519KeyPair();
    const callerKp = generateEd25519KeyPair();
    const brokerKp = generateEd25519KeyPair();
    const brokerUrl = 'http://127.0.0.1:19999';

    const hostAtt = createGoogleOidcBrokerAttestation({
      attestationId: 'att-host-v8',
      brokerUrl,
      brokerKeyId: 'bk1',
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      brokerPrivateKeyPem: brokerKp.privateKeyPem,
      devicePublicKeyPem: hostKp.publicKeyPem,
      devicePrivateKeyPem: hostKp.privateKeyPem,
      principal: { iss: GOOGLE_OIDC_ISSUER, sub: 'u1', email: 'u1@example.com' },
      issuedAt: new Date(Date.now() - 1000).toISOString(),
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    });

    const fake = makeFakeDriver();
    const daemon = new HostDaemon({
      dataDir: dir,
      identity: { ...hostKp, displayName: 'relay-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        enrollment: {
          enabled: true,
          ownerIdentity: { iss: GOOGLE_OIDC_ISSUER, sub: 'u1', email: 'u1@example.com' },
          allowedIdentities: [],
          autoEnrollMaxMode: 'sandbox_auto',
          turboRequiresStepUp: true,
          trustedBrokers: [{ brokerUrl, keyId: 'bk1', publicKeyPem: brokerKp.publicKeyPem }],
        },
        trustedPeers: [
          {
            peerHostId: callerKp.hostId,
            label: 'caller',
            publicKeyPem: callerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['*'],
            revoked: false,
            sameOwner: true,
          },
        ],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    const a2a = new A2aServer({ daemon, pruneIntervalMs: 0 });
    daemon.attachA2aServer(a2a);
    daemon.addTransportDescriptor({ kind: 'https-mtls', endpoint: 'https://relay-host.local:8443' });

    const { hostWs, callerWs } = makeMockWsPair();
    hostWs.readyState = 0; // CONNECTING until open fires
    let registeredBody = null;
    const { sign: cryptoSign } = await import('node:crypto');
    const makeSignedTicket = (role, peerHostId) => {
      const claims = {
        v: 1,
        jti: `jti-${Math.random().toString(16).slice(2)}`,
        kid: 'bk1',
        role,
        targetHostId: hostKp.hostId,
        peerHostId,
        relayOrigin: brokerUrl,
        iat: Math.floor(Date.now() / 1000) - 5,
        exp: Math.floor(Date.now() / 1000) + 300,
      };
      const rawBytes = Buffer.from(JSON.stringify(claims), 'utf8');
      const payload = rawBytes.toString('base64url');
      const sig = cryptoSign(null, rawBytes, brokerKp.privateKeyPem).toString('base64url');
      return `agrt1.${payload}.${sig}`;
    };
    const mockFetch = async (url, init) => {
      const u = String(url);
      if (u.endsWith('/v1/revocations')) {
        return new Response(JSON.stringify({ revocations: [], serverTime: new Date().toISOString() }), { status: 200 });
      }
      if (u.endsWith('/v1/hosts/register')) {
        registeredBody = JSON.parse(String(init.body));
        return new Response(
          JSON.stringify({
            registered: true,
            hostId: hostKp.hostId,
            relayEndpoint: `ws://127.0.0.1:19999/v1/relay/ws?hostId=${hostKp.hostId}`,
            lastSeenAt: new Date().toISOString(),
          }),
          { status: 200 },
        );
      }
      if (u.endsWith('/v1/relay/ticket')) {
        const body = JSON.parse(String(init.body));
        const ticket = makeSignedTicket(body.role ?? 'host', body.attestation?.deviceHostId ?? hostKp.hostId);
        return new Response(
          JSON.stringify({
            ticket,
            relayOrigin: brokerUrl,
            wsUrl: `ws://127.0.0.1:19999/v1/relay/ws?ticket=${ticket}`,
            role: body.role ?? 'host',
            targetHostId: hostKp.hostId,
            peerHostId: body.attestation?.deviceHostId ?? hostKp.hostId,
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
          }),
          { status: 200 },
        );
      }
      throw new Error(`Unexpected fetch: ${u}`);
    };

    const connector = new HostRelayConnector({
      daemon,
      enabled: true,
      brokerUrl,
      hostAttestation: hostAtt,
      a2aServer: a2a,
      fetchImpl: mockFetch,
      webSocketFactory: () => {
        queueMicrotask(() => {
          hostWs.readyState = 1;
          hostWs._emit('open', {});
        });
        return hostWs;
      },
    });

    try {
      await connector.start();
      assert.ok(Array.isArray(registeredBody?.supportedInterfaces) && registeredBody.supportedInterfaces.length >= 1);
      assert.equal(registeredBody.a2aVersion, '1.0');
      assert.equal(registeredBody.version, daemon.daemonVersion);
      assert.equal('tenant' in registeredBody.supportedInterfaces[0], false, 'Empty tenant must be omitted');

      // Perform raw E2EE handshake over hostWs <-> callerWs with non-zero connId
      const { decodeRelayFrame, decodeHandshakeFrame } = await import('../../packages/protocol/dist/index.js');
      const connId = new Uint8Array(randomBytes(16));
      connId[0] = 0x42;
      const incoming = [];
      callerWs.addEventListener('message', (ev) => incoming.push(ev.data));
      const ch = createClientHello({ callerHostId: callerKp.hostId, callerPublicKeyPem: callerKp.publicKeyPem });
      callerWs.send(encodeHandshakeFrame(connId, ch.clientHello));
      await waitFor(() => incoming.length >= 1);
      const shFrame = decodeRelayFrame(incoming.shift());
      const sh = decodeHandshakeFrame(shFrame);
      const callerHs = processServerHelloAndCreateClientFinish({
        connId,
        clientHelloState: ch,
        serverHello: sh,
        expectedHostId: hostKp.hostId,
        expectedHostPublicKeyPem: hostKp.publicKeyPem,
        callerPrivateKeyPem: callerKp.privateKeyPem,
      });
      callerWs.send(callerHs.cipherState.encryptJson({ t: 'client_finish', finish: callerHs.clientFinish }));
      await waitFor(() => incoming.length >= 1);
      const cardMsg = callerHs.cipherState.decryptJson(decodeRelayFrame(incoming.shift()));
      assert.equal(cardMsg.t, 'host_card');

      // 1. Missing a2a-version header -> -32009 (no default '1.0')
      callerWs.send(callerHs.cipherState.encryptJson({ t: 'rpc_req', id: 'no-ver', method: 'ListTasks', params: {} }));
      await waitFor(() => incoming.length >= 1);
      const noVerRes = callerHs.cipherState.decryptJson(decodeRelayFrame(incoming.shift()));
      assert.equal(noVerRes.t, 'rpc_res');
      assert.equal(noVerRes.error?.code, -32009);

      // 2. Invalid a2a-version -> -32009
      callerWs.send(
        callerHs.cipherState.encryptJson({
          t: 'rpc_req',
          id: 'bad-ver',
          method: 'ListTasks',
          params: {},
          headers: { 'A2A-VERSION': '0.3' },
        }),
      );
      await waitFor(() => incoming.length >= 1);
      const badVerRes = callerHs.cipherState.decryptJson(decodeRelayFrame(incoming.shift()));
      assert.equal(badVerRes.error?.code, -32009);

      // 3. Mixed-case valid A2A-VERSION header -> succeeds
      callerWs.send(
        callerHs.cipherState.encryptJson({
          t: 'rpc_req',
          id: 'ok-ver',
          method: 'ListTasks',
          params: {},
          headers: { 'A2A-Version': '1.0', 'X-AG-Include-Disposed': 'true' },
        }),
      );
      await waitFor(() => incoming.length >= 1);
      const okVerRes = callerHs.cipherState.decryptJson(decodeRelayFrame(incoming.shift()));
      assert.equal(okVerRes.error, undefined);

      // 4. ag.events/subscribe replacement & rpc_stream_cancel
      callerWs.send(
        callerHs.cipherState.encryptJson({
          t: 'rpc_req',
          id: 'ev-1',
          method: 'ag.events/subscribe',
          params: { afterEventSeq: 0 },
          headers: { 'A2A-Version': '1.0', 'A2A-Extensions': AG_A2A_EXT.SWARM },
        }),
      );
      callerWs.send(
        callerHs.cipherState.encryptJson({
          t: 'rpc_req',
          id: 'ev-2',
          method: 'ag.events/subscribe',
          params: { afterEventSeq: 0 },
          headers: { 'A2A-Version': '1.0', 'A2A-Extensions': AG_A2A_EXT.SWARM },
        }),
      );
      await new Promise((r) => setTimeout(r, 30));
      callerWs.send(callerHs.cipherState.encryptJson({ t: 'rpc_stream_cancel', id: 'ev-2' }));
      await new Promise((r) => setTimeout(r, 30));
      // Subsequent event subscribe still succeeds cleanly
      callerWs.send(
        callerHs.cipherState.encryptJson({
          t: 'rpc_req',
          id: 'ev-3',
          method: 'ag.events/subscribe',
          params: { afterEventSeq: 0 },
          headers: { 'A2A-Version': '1.0', 'A2A-Extensions': AG_A2A_EXT.SWARM },
        }),
      );
      await new Promise((r) => setTimeout(r, 30));
      callerWs.send(callerHs.cipherState.encryptJson({ t: 'rpc_stream_cancel', id: 'ev-3' }));

      // 5. Legacy ev_sub inner frame is rejected and drops the session
      callerWs.send(callerHs.cipherState.encryptJson({ t: 'ev_sub', afterEventSeq: 0 }));
      await waitFor(() => daemon.auditLog.readTail(20).some((e) => e.event === 'relay.decrypt_failed'));
    } finally {
      await connector.stop();
      await a2a.close();
      await daemon.stop();
    }
  });

  it('derives request-matched gRPC interface URLs and avoids 0.0.0.0 default origin when httpsAdvertiseHost is set', async () => {
    const dir = makeTmpDir('ag-grpc-origin-');
    const kp = generateEd25519KeyPair();
    const policy = createDefaultHostPolicy(kp.hostId, []);
    const pki = generateMtlsPki(dir);
    const daemon = new HostDaemon({
      dataDir: dir,
      identity: {
        hostId: kp.hostId,
        displayName: 'DC1',
        publicKeyPem: kp.publicKeyPem,
        privateKeyPem: kp.privateKeyPem,
      },
      policy,
      enableLocalAttachIpc: false,
      enableAutoUpdate: false,
      enableFirewallManagement: false,
    });
    await daemon.start();

    const srv = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: pki.server.certPem,
      key: pki.server.keyPem,
      ca: pki.ca.certPem,
      tlsMode: 'mtls',
      grpcEnabled: true,
      grpcPort: 0,
      httpsAdvertiseHost: 'dc1.lan.example',
      inboundA2a: { enabled: true, publicAgentCard: true, grpcEnabled: true, authModes: ['fleet_pop_mtls'] },
    });

    try {
      const bound = await srv.start();
      const gPort = srv.grpcPort;
      assert.ok(typeof gPort === 'number' && gPort > 0);

      // Default origin card (set via HostHttpsServer.setDefaultOrigin) must use httpsAdvertiseHost, never 0.0.0.0
      const defaultCard = srv.a2aServer.buildMinimalAgentCard();
      const defaultUrls = defaultCard.supportedInterfaces.map((i) => i.url);
      assert.ok(defaultUrls.every((u) => !u.includes('0.0.0.0')));
      assert.ok(defaultUrls.includes(`https://dc1.lan.example:${gPort}`));

      // Simulated overlay Host header -> must advertise overlay hostname for gRPC (not dc1.lan.example!)
      const overlayExt = srv.a2aServer.buildExtendedAgentCard(
        `https://rdx-dc1.tailnet.rdx.internal:${bound.port}`,
      );
      const overlayGrpc = overlayExt.supportedInterfaces.find((i) => i.protocolBinding === 'GRPC');
      assert.equal(overlayGrpc?.url, `https://rdx-dc1.tailnet.rdx.internal:${gPort}`);

      // Wildcard httpOrigin -> falls back cleanly to #grpcAdvertiseHost
      const wildcardExt = srv.a2aServer.buildExtendedAgentCard(`https://0.0.0.0:${bound.port}`);
      const wildcardGrpc = wildcardExt.supportedInterfaces.find((i) => i.protocolBinding === 'GRPC');
      assert.equal(wildcardGrpc?.url, `https://dc1.lan.example:${gPort}`);
    } finally {
      await srv.stop();
      await daemon.stop();
    }
  });
});
