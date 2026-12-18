import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import {
  createGoogleOidcBrokerAttestation,
  createPairingToken,
  encodePairingToken,
  generateEd25519KeyPair,
  generateStaticX25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  sha256Hex,
} from '../../packages/protocol/dist/index.js';
import {
  decryptHubStatePayload,
  encryptHubStatePayload,
  HubSyncManager,
  LocalHubService,
  LocalHubStore,
  UpdateEngine,
} from '../../packages/local-hub/dist/index.js';
import {
  createMcpSession,
  UI_EXTENSION_ID,
  UI_TOOL_DEFINITIONS,
} from '../../packages/mcp-server/dist/index.js';
import { createMcpAppTransport } from '../../packages/ui-mcp-app/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix = 'ag-v9-test-') {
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
  const brokerKp = generateEd25519KeyPair();
  const now = Date.now();
  const issuedAt = new Date(now - 60_000).toISOString();
  const expiresAt = new Date(now + 24 * 60 * 60_000).toISOString();
  const principal = {
    iss: GOOGLE_OIDC_ISSUER,
    sub: 'sub-v9-owner',
    email: 'owner@example.com',
    emailVerified: true,
  };
  const attestation = createGoogleOidcBrokerAttestation({
    attestationId: `att-${deviceIdentity.hostId}`,
    brokerUrl,
    brokerKeyId: 'kid-v9-1',
    brokerPublicKeyPem: brokerKp.publicKeyPem,
    brokerPrivateKeyPem: brokerKp.privateKeyPem,
    devicePublicKeyPem: deviceIdentity.publicKeyPem,
    devicePrivateKeyPem: deviceIdentity.privateKeyPem,
    principal,
    issuedAt,
    expiresAt,
  });
  return {
    schemaVersion: 1,
    brokerUrl,
    hostId: deviceIdentity.hostId,
    principal,
    attestation,
    trustedBrokers: [{ brokerUrl, keyId: 'kid-v9-1', publicKeyPem: brokerKp.publicKeyPem }],
    signedInAt: issuedAt,
    expiresAt,
  };
}

function makeMockHostCard(kp, displayName) {
  return {
    schemaVersion: 1,
    hostId: kp.hostId,
    displayName,
    publicKeyPem: kp.publicKeyPem,
    daemonVersion: '8.0.0',
    resources: {
      platform: 'win32',
      arch: 'x64',
      cpuCount: 8,
      memoryBytes: 16 * 1024 ** 3,
      freeMemoryBytes: 10 * 1024 ** 3,
    },
    drivers: [
      {
        kind: 'a2a-v1.0',
        version: '1.0.0',
        available: true,
        capabilities: ['fork', 'steer', 'cancel', 'sandbox'],
      },
    ],
    transports: [
      { kind: 'https-mtls', endpoint: `https://${displayName.toLowerCase()}:8443` },
      { kind: 'overlay-https', endpoint: `https://${displayName.toLowerCase()}.tailnet.internal:8443` },
      { kind: 'relay-wss-e2ee', endpoint: `wss://canonical-relay.example/ws/${kp.hostId}` },
    ],
    workspaces: [],
    maxAllowedMode: 'turbo',
    defaultMode: 'bridged',
    activeSessions: 0,
    pendingCreations: 0,
    issuedAt: new Date().toISOString(),
  };
}

describe('v9 MCP App _uiSessionNonce schema, argument forwarding, and listChanged notifications', () => {
  it('declares _uiSessionNonce on every app_* tool, accepts nonce without _meta, strips it, and emits list_changed', async () => {
    const appTools = UI_TOOL_DEFINITIONS.filter((t) => t.name.startsWith('app_'));
    assert.ok(appTools.length >= 2);
    for (const tool of appTools) {
      assert.equal(
        tool.inputSchema?.properties?._uiSessionNonce?.type,
        'string',
        `Expected ${tool.name} inputSchema.properties._uiSessionNonce to have type "string"`,
      );
    }
    const openFleetTool = UI_TOOL_DEFINITIONS.find((t) => t.name === 'open_remote_fleet');
    assert.ok(openFleetTool);
    assert.equal(
      Boolean(openFleetTool.inputSchema?.properties && '_uiSessionNonce' in openFleetTool.inputSchema.properties),
      false,
      'open_remote_fleet must not declare _uiSessionNonce',
    );

    const hubRequests = [];
    const notifListeners = new Set();
    const emittedNotifications = [];

    const mcp = createMcpSession({
      watchPluginDir: false,
      onNotification: (msg) => {
        emittedNotifications.push(msg);
      },
      hubFactory: async (kind) => ({
        isConnected: () => true,
        close: () => {},
        onClose: () => () => {},
        onNotification: (cb) => {
          notifListeners.add(cb);
          return () => {
            notifListeners.delete(cb);
          };
        },
        request: async (method, params = {}) => {
          hubRequests.push({ kind, method, params });
          if (method === 'hub/subscribeEvents') {
            return { subscribed: true };
          }
          if (method === 'hub/getMcpRuntimeStatus') {
            return {
              currentVersion: '8.0.0',
              installedPluginVersion: '8.0.0',
              staleClientCount: 0,
              reloadRequired: false,
              autoRefreshMcp: true,
              autoRestartOnStalePlugin: true,
              lsBridgeCount: 1,
              connectedClients: [],
            };
          }
          if (method === 'hub/getRemoteHubStatus') {
            return {
              ok: true,
              configured: true,
              brokerUrl: 'https://broker.example.com',
              brokerRttMs: 12,
              relayRttMs: 14,
            };
          }
          if (method === 'hub/reconcileHostFirewall') {
            return {
              ok: true,
              changed: false,
              dryRun: Boolean(params.dryRun),
              addedRules: [],
              removedRules: [],
              hostId: 'aaaaaaaaaaaaaaaa',
              status: {
                platform: 'win32',
                backend: 'windows_netsecurity',
                status: 'ok',
                autoManageFirewall: true,
                elevated: true,
                rules: [],
              },
            };
          }
          throw new Error(`Unexpected hub request: ${method}`);
        },
      }),
    });

    try {
      const initRes = await mcp.handleMessage({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: { extensions: { [UI_EXTENSION_ID]: {} } },
        },
      });
      assert.equal(initRes.result?.capabilities?.tools?.listChanged, true);
      assert.equal(initRes.result?.capabilities?.resources?.listChanged, true);

      // Verify missing and wrong _uiSessionNonce fail with -32001 (with _meta completely absent)
      for (const [id, toolName, args] of [
        [2, 'app_get_mcp_runtime_status', {}],
        [3, 'app_get_mcp_runtime_status', { _uiSessionNonce: 'invalid-nonce' }],
        [4, 'app_get_remote_hub_status', {}],
        [5, 'app_reconcile_host_firewall', { dryRun: true, _uiSessionNonce: 'wrong' }],
      ]) {
        const res = await mcp.handleMessage({
          jsonrpc: '2.0',
          id,
          method: 'tools/call',
          params: { name: toolName, arguments: args },
        });
        assert.equal(res.error?.code, -32001, `Expected -32001 for ${toolName}`);
      }

      // Valid calls with _uiSessionNonce in arguments ONLY (no params._meta) must succeed and strip nonce
      const okCalls = [
        [10, 'app_get_mcp_runtime_status', {}],
        [11, 'app_get_remote_hub_status', {}],
        [12, 'app_reconcile_host_firewall', { dryRun: true }],
      ];
      for (const [id, toolName, args] of okCalls) {
        const res = await mcp.handleMessage({
          jsonrpc: '2.0',
          id,
          method: 'tools/call',
          params: {
            name: toolName,
            arguments: { ...args, _uiSessionNonce: mcp.uiSessionNonce },
          },
        });
        assert.equal(res.error, undefined, `Unexpected error for ${toolName}`);
        assert.notEqual(res.result?.isError, true, `Unexpected tool error for ${toolName}: ${JSON.stringify(res.result)}`);
      }

      const dispatched = hubRequests.filter((r) => r.method !== 'hub/subscribeEvents');
      assert.equal(dispatched.length, 3);
      for (const req of dispatched) {
        assert.equal('_uiSessionNonce' in req.params, false, `_uiSessionNonce must be stripped before ${req.method}`);
      }

      // Allow connectPromise.then microtasks to settle so notifListeners are registered
      await Promise.resolve();
      assert.ok(notifListeners.size >= 1);

      emittedNotifications.length = 0;
      for (const cb of notifListeners) {
        cb('ipc/event', {
          event: { type: 'host.config_updated', payload: { scope: 'hub' } },
        });
      }
      assert.ok(
        emittedNotifications.some((m) => m.method === 'notifications/tools/list_changed'),
        'Expected notifications/tools/list_changed on hub config update',
      );
      assert.equal(
        emittedNotifications.some((m) => m.method === 'notifications/resources/list_changed'),
        false,
        'host.config_updated(hub) should only notify tools/list_changed',
      );

      emittedNotifications.length = 0;
      for (const cb of notifListeners) {
        cb('ipc/event', {
          event: { type: 'plugin.updated', payload: { installedVersion: '9.0.0' } },
        });
      }
      assert.ok(emittedNotifications.some((m) => m.method === 'notifications/tools/list_changed'));
      assert.ok(emittedNotifications.some((m) => m.method === 'notifications/resources/list_changed'));
    } finally {
      await mcp.close();
    }
  });
});

describe('v9 UpdateEngine migration, no-op dedup, reloadRequired clear & LS RefreshMcpServers fan-out', () => {
  it('silently migrates checkIntervalHours, deduplicates no-op setConfig, clears reloadRequired, and fans out RefreshMcpServers', async () => {
    const dir = makeTmpDir('ag-v9-upd-');
    const store = new LocalHubStore(dir);
    store.ensureDirs();
    writeFileSync(
      join(dir, 'update-config.json'),
      JSON.stringify({ schemaVersion: 1, checkIntervalHours: 3, channel: 'stable' }, null, 2),
      'utf8',
    );

    const lsCalls = [];
    const pluginDir = join(makeTmpDir('ag-v9-plugins-'), 'antigravity-remote');
    mkdirSync(join(pluginDir, 'mcp', 'remote_hub'), { recursive: true });
    writeFileSync(join(pluginDir, 'plugin.json'), JSON.stringify({ name: 'antigravity-remote', version: '2.0.1' }), 'utf8');
    writeFileSync(join(pluginDir, 'mcp', 'remote_hub', 'server.mjs'), 'export const v = "2.0.1";\n', 'utf8');

    const engine = new UpdateEngine({
      store,
      currentVersion: '2.0.1',
      pluginInstallDir: pluginDir,
      spawnRestartWorker: false,
      env: {},
      execFileImpl: async () => ({ ok: true, exitCode: 0, stdout: '', stderr: '' }),
      getLsTargets: () => [
        { lsAddress: '127.0.0.1:41001', csrfToken: 'tok-window-1' },
        { lsAddress: 'http://127.0.0.1:41001', csrfToken: 'tok-window-1' }, // duplicate origin -> deduped
        { lsAddress: 'http://localhost:41002', csrfToken: 'tok-window-2' },
        { lsAddress: 'https://192.168.1.50:41003', csrfToken: 'tok-non-loopback' }, // rejected
      ],
      fetchImpl: async (url, init = {}) => {
        lsCalls.push({
          url: String(url),
          csrf: init.headers?.['x-codeium-csrf-token'],
          body: typeof init.body === 'string' ? JSON.parse(init.body) : null,
        });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });

    const migratedCfg = engine.getPublicConfig();
    assert.equal(migratedCfg.checkIntervalMinutes, 180);
    assert.equal('checkIntervalHours' in migratedCfg, false);

    // Canonicalize on first setConfig, then repeat identical setConfig twice -> 0 duplicate audits
    engine.setConfig({ checkIntervalMinutes: 90, autoRefreshMcp: true, autoRestartOnStalePlugin: true });
    const auditsAfterFirst = store
      .readAuditTail(50)
      .filter((a) => a.event === 'update.config_changed').length;
    assert.equal(auditsAfterFirst, 1);
    engine.setConfig({ checkIntervalMinutes: 90, autoRefreshMcp: true, autoRestartOnStalePlugin: true });
    engine.setConfig({ checkIntervalMinutes: 90 });
    const auditsAfterNoOps = store
      .readAuditTail(50)
      .filter((a) => a.event === 'update.config_changed').length;
    assert.equal(auditsAfterNoOps, 1);

    // RefreshMcpServers fan-out across unique loopback targets only
    const refreshRes = await engine.refreshConnectedMcpServers();
    assert.equal(refreshRes.ok, true);
    assert.equal(refreshRes.attempted, 2);
    assert.equal(refreshRes.succeeded, 2);
    assert.equal(lsCalls.length, 2);
    assert.deepEqual(
      lsCalls.map((c) => c.url).sort(),
      [
        'http://127.0.0.1:41001/exa.language_server_pb.LanguageServerService/RefreshMcpServers',
        'http://localhost:41002/exa.language_server_pb.LanguageServerService/RefreshMcpServers',
      ],
    );
    for (const c of lsCalls) {
      assert.deepEqual(c.body, { serverName: 'antigravity-remote_hub' });
      assert.ok(c.csrf === 'tok-window-1' || c.csrf === 'tok-window-2');
    }

    // Apply a plugin update without LS targets so reloadRequired becomes true, then test auto-clear gating
    const archiveBytes = Buffer.from('v2-1-0-plugin');
    const sumsText = `${sha256Hex(archiveBytes)}  antigravity-remote-plugin-v2.1.0.tar.gz\n`;
    const applyEngine = new UpdateEngine({
      store,
      currentVersion: '2.0.1',
      pluginInstallDir: pluginDir,
      spawnRestartWorker: false,
      env: {},
      execFileImpl: async (_file, args) =>
        args[0] === '--check'
          ? { ok: true, exitCode: 0, stdout: '', stderr: '' }
          : { ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true },
      extractArchiveImpl: async (_archive, destDir) => {
        mkdirSync(join(destDir, 'mcp', 'remote_hub'), { recursive: true });
        writeFileSync(join(destDir, 'plugin.json'), JSON.stringify({ name: 'antigravity-remote', version: '2.1.0' }), 'utf8');
        writeFileSync(join(destDir, 'mcp', 'remote_hub', 'server.mjs'), 'export const v = "2.1.0";\n', 'utf8');
      },
      fetchImpl: async (url) => {
        const u = String(url);
        if (u.includes('/releases?')) {
          return new Response(
            JSON.stringify([
              {
                tag_name: 'v2.1.0',
                draft: false,
                prerelease: false,
                assets: [
                  { name: 'SHA256SUMS.txt', size: sumsText.length, url: 'https://api.github.com/assets/1' },
                  { name: 'antigravity-remote-plugin-v2.1.0.tar.gz', size: archiveBytes.length, url: 'https://api.github.com/assets/2' },
                ],
              },
            ]),
            { status: 200 },
          );
        }
        if (u.endsWith('/assets/1')) return new Response(sumsText, { status: 200 });
        if (u.endsWith('/assets/2')) return new Response(archiveBytes, { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });
    const applied = await applyEngine.applyUpdate({ updatePlugin: true, updateHostDaemon: false, updateCli: false });
    assert.equal(applied.ok, true, applied.error);
    assert.equal(applied.reloadRequired, true);

    const staleClientEngine = new UpdateEngine({
      store,
      currentVersion: '2.1.0',
      pluginInstallDir: pluginDir,
      hasStaleMcpClient: () => true,
    });
    assert.equal(staleClientEngine.clearReloadRequiredIfUpToDate({ emit: false }), false);
    assert.equal(staleClientEngine.getUpdateStatus().reloadRequired, true);

    const cleanClientEngine = new UpdateEngine({
      store,
      currentVersion: '2.1.0',
      pluginInstallDir: pluginDir,
      hasStaleMcpClient: () => false,
    });
    assert.equal(cleanClientEngine.clearReloadRequiredIfUpToDate({ emit: false }), true);
    assert.equal(cleanClientEngine.getUpdateStatus().reloadRequired, false);
  });
});

describe('v9 HubSyncManager dedup, undefined updateConfig safety, cert-path preservation & relay filter', () => {
  it('skips unchanged writes/pushes, handles undefined local updateConfig keys without canonicalJson throw, preserves certs, and drops stale relay origins', async () => {
    const dir = makeTmpDir('ag-v9-sync-');
    const store = new LocalHubStore(dir);
    const id = store.loadOrCreateIdentity();
    const x25519 = store.loadOrCreateX25519KeyPair();
    const brokerUrl = 'http://127.0.0.1:49980';
    const auth = makeSignedAuthSession(brokerUrl, id);
    store.saveAuthSession(auth);

    const peerKp = generateEd25519KeyPair();
    store.upsertKnownHost({
      hostId: peerKp.hostId,
      displayName: 'Peer-Certs',
      publicKeyPem: peerKp.publicKeyPem,
      transport: {
        kind: 'https-mtls',
        endpoint: 'https://peer-certs.local:8443',
        clientCertPath: '/local/only/client.crt',
        clientKeyPath: '/local/only/client.key',
        caCertPath: '/local/only/ca.crt',
      },
      transports: [
        {
          kind: 'https-mtls',
          endpoint: 'https://peer-certs.local:8443',
          clientCertPath: '/local/only/client.crt',
          clientKeyPath: '/local/only/client.key',
          caCertPath: '/local/only/ca.crt',
        },
        {
          kind: 'relay-wss-e2ee',
          endpoint: `wss://stale-relay.example/ws/${peerKp.hostId}`,
        },
        {
          kind: 'relay-wss-e2ee',
          endpoint: `wss://canonical-relay.example/ws/${peerKp.hostId}`,
        },
      ],
      pairedAt: '2026-01-01T00:00:00.000Z',
    });

    const remoteWriterId = 'bbbbbbbbbbbbbbbb';
    const remoteTs = Date.now() + 60_000;
    const remotePayload = {
      version: 1,
      updatedAtMs: remoteTs,
      updatedByHostId: remoteWriterId,
      knownHosts: [
        {
          hostId: peerKp.hostId,
          displayName: 'Peer-Certs',
          publicKeyPem: peerKp.publicKeyPem,
          transport: { kind: 'https-mtls', endpoint: 'https://peer-certs.local:8443' },
          transports: [
            { kind: 'https-mtls', endpoint: 'https://peer-certs.local:8443' },
            { kind: 'relay-wss-e2ee', endpoint: `wss://stale-relay.example/ws/${peerKp.hostId}` },
            { kind: 'relay-wss-e2ee', endpoint: `wss://canonical-relay.example/ws/${peerKp.hostId}` },
          ],
          pairedAt: '2026-01-01T00:00:00.000Z',
          lastSeenAt: new Date(remoteTs).toISOString(),
        },
      ],
      desktopBookmarks: [],
      sharedConfig: {
        updateConfig: {
          autoCheck: true,
          autoRefreshMcp: true,
        },
      },
      tombstones: {},
    };

    let putCalls = 0;
    let pushedEnvelopes = [];
    let currentSharedUpdate = { autoCheck: true }; // Note: autoRefreshMcp is undefined locally!
    let applyUpdateCalls = 0;

    // Spy on store.saveKnownHosts & store.saveHubConfig without changing behavior
    let saveKnownHostsCalls = 0;
    let saveHubConfigCalls = 0;
    const origSaveHosts = store.saveKnownHosts.bind(store);
    const origSaveCfg = store.saveHubConfig.bind(store);
    store.saveKnownHosts = (...args) => {
      saveKnownHostsCalls += 1;
      return origSaveHosts(...args);
    };
    store.saveHubConfig = (...args) => {
      saveHubConfigCalls += 1;
      return origSaveCfg(...args);
    };

    let serveRemote = true;
    const sync = new HubSyncManager({
      store,
      identity: id,
      x25519Identity: x25519,
      getSelfHostIds: () => [id.hostId],
      getRecipients: () => [{ hostId: id.hostId, encryptionPublicKeyPem: x25519.publicKeyPem }],
      getAuthContext: () => ({ brokerUrl, identity: id, attestation: auth.attestation }),
      getCanonicalRelayOrigin: () => 'wss://canonical-relay.example',
      getSharedUpdateConfig: () => currentSharedUpdate,
      applySharedUpdateConfig: (cfg) => {
        applyUpdateCalls += 1;
        currentSharedUpdate = { ...currentSharedUpdate, ...cfg };
      },
      onAppliedRemotePolicy: () => {},
      fetchImpl: async (_url, init = {}) => {
        const method = (init.method ?? 'GET').toUpperCase();
        if (method === 'GET') {
          if (!serveRemote) {
            return new Response(JSON.stringify({ exists: false, revision: 0 }), { status: 200 });
          }
          return new Response(
            JSON.stringify({
              exists: true,
              revision: 5,
              updatedAtMs: remotePayload.updatedAtMs,
              updatedByHostId: remoteWriterId,
              envelope: encryptHubStatePayload({
                payload: remotePayload,
                recipients: [{ hostId: id.hostId, encryptionPublicKeyPem: x25519.publicKeyPem }],
              }),
            }),
            { status: 200 },
          );
        }
        if (method === 'PUT') {
          putCalls += 1;
          const body = JSON.parse(String(init.body));
          pushedEnvelopes.push(body.envelope);
          return new Response(
            JSON.stringify({ ok: true, revision: 6, updatedAtMs: Date.now() }),
            { status: 200 },
          );
        }
        return new Response('unexpected', { status: 500 });
      },
    });

    // 1. First pull applies cleanly (without canonicalJson(undefined) crash!) and preserves local cert paths + strips stale relay
    const firstPull = await sync.syncNow({ direction: 'pull', force: true });
    assert.equal(firstPull.ok, true);
    assert.equal(firstPull.status, 'pulled');
    assert.equal(applyUpdateCalls, 1);
    assert.equal(currentSharedUpdate.autoRefreshMcp, true);

    const savedPeer = store.loadKnownHosts().find((h) => h.hostId === peerKp.hostId);
    assert.ok(savedPeer);
    assert.equal(savedPeer.transport.clientCertPath, '/local/only/client.crt');
    assert.equal(savedPeer.transport.clientKeyPath, '/local/only/client.key');
    assert.equal(savedPeer.transport.caCertPath, '/local/only/ca.crt');
    const relayEndpoints = (savedPeer.transports ?? [])
      .filter((t) => t.kind === 'relay-wss-e2ee')
      .map((t) => t.endpoint);
    assert.deepEqual(relayEndpoints, [`wss://canonical-relay.example/ws/${peerKp.hostId}`]);

    // 2. Second pull with identical payload -> 0 writes, 0 applySharedUpdateConfig calls, 0 PUTs!
    saveKnownHostsCalls = 0;
    saveHubConfigCalls = 0;
    applyUpdateCalls = 0;
    putCalls = 0;
    const secondPull = await sync.syncNow({ direction: 'pull', force: true });
    assert.equal(secondPull.ok, true);
    assert.equal(secondPull.status, 'no_change');
    assert.equal(saveKnownHostsCalls, 0);
    assert.equal(saveHubConfigCalls, 0);
    assert.equal(applyUpdateCalls, 0);
    assert.equal(putCalls, 0);

    // 3. Explicit push strips local cert paths from encrypted envelope
    const pushRes = await sync.syncNow({ direction: 'push', force: true });
    assert.equal(pushRes.ok, true);
    assert.equal(putCalls, 1);
    const decryptedPush = decryptHubStatePayload({
      envelope: pushedEnvelopes[0],
      selfHostIds: [id.hostId],
      x25519PrivateKeyPem: x25519.privateKeyPem,
    });
    const pushedPeer = decryptedPush.knownHosts.find((h) => h.hostId === peerKp.hostId);
    assert.ok(pushedPeer);
    assert.equal(pushedPeer.transport.clientCertPath, undefined);
    assert.equal(pushedPeer.transport.clientKeyPath, undefined);
    assert.equal(pushedPeer.transport.caCertPath, undefined);
    for (const tr of pushedPeer.transports ?? []) {
      assert.equal(tr.clientCertPath, undefined);
      assert.equal(tr.clientKeyPath, undefined);
      assert.equal(tr.caCertPath, undefined);
    }
  });
});

describe('v9 LocalHubService onFailover error preservation & firewall_rule_missing health alert', () => {
  it('preserves real event.reason in transportDiagnostics.lastError and emits firewall_rule_missing alert', async () => {
    const dir = makeTmpDir('ag-v9-hub-');
    const store = new LocalHubStore(dir);
    const peerKp = generateEd25519KeyPair();
    const card = makeMockHostCard(peerKp, 'Win-Firewall-Peer');

    let capturedOnFailover = null;
    const makeMockAdapter = (cfg) => {
      if (cfg.onFailover) capturedOnFailover = cfg.onFailover;
      return {
        kind: cfg.kind,
        hostId: cfg.hostId,
        async connect() {
          return card;
        },
        async disconnect() {},
        isConnected: () => true,
        getLastEventSeq: () => 0,
        async subscribeEvents() {
          return () => {};
        },
        async invoke(req) {
          if (req.method === 'host/diagnostics') {
            return {
              hostId: peerKp.hostId,
              displayName: card.displayName,
              daemonVersion: '8.0.0',
              platform: 'win32',
              arch: 'x64',
              pid: 4242,
              uptimeSec: 120,
              serviceStatus: 'service',
              remoteAdminStatus: 'operational',
              activeSessions: 0,
              pendingCreations: 0,
              resources: card.resources,
              transportDiagnostics: [],
              recentLogs: [],
              firewallStatus: {
                platform: 'win32',
                backend: 'windows_netsecurity',
                status: 'missing',
                autoManageFirewall: true,
                elevated: false,
                rules: [
                  {
                    name: 'AntiGravity-Remote-gRPC-In-TCP-LAN',
                    service: 'grpc',
                    protocol: 'TCP',
                    port: 8444,
                    scope: 'lan',
                    present: false,
                    profiles: ['Private', 'Domain'],
                  },
                ],
                commandHint: 'antigravity-remote host firewall sync',
              },
              collectedAt: new Date().toISOString(),
            };
          }
          if (req.method === 'host/card') return card;
          throw new Error(`Unexpected mock method: ${req.method}`);
        },
      };
    };

    const service = new LocalHubService({
      store,
      enableAutoUpdateTimer: false,
      enableSwarmWatch: false,
      enableBackgroundSync: false,
      enableMetricsFlush: false,
      transportFactory: makeMockAdapter,
    });

    const token = createPairingToken({
      displayName: card.displayName,
      publicKeyPem: peerKp.publicKeyPem,
      privateKeyPem: peerKp.privateKeyPem,
      endpoints: [{ kind: 'overlay-https', endpoint: `https://${peerKp.hostId.slice(0, 8)}.tailnet.internal:8443` }],
    });
    service.pairHost({ pairingToken: encodePairingToken(token) });

    await service.ensureConnected(peerKp.hostId);
    assert.ok(capturedOnFailover, 'Expected transportFactory to receive onFailover callback');

    capturedOnFailover({
      hostId: peerKp.hostId,
      fromKind: 'overlay-https',
      toKind: 'relay-wss-e2ee',
      isFailback: false,
      reason: 'A2A ServerCard host mismatch: lan.radux.uk != tailnet.rdx.internal',
    });

    // Populate #cachedHostDiagnostics with firewallStatus: 'missing'
    const hostDiag = await service.getHostDiagnostics({ hostId: peerKp.hostId });
    const overlayDiag = hostDiag.transportDiagnostics.find((d) => d.transport === 'overlay-https');
    assert.ok(overlayDiag, 'Expected overlay-https entry in transportDiagnostics');
    assert.match(overlayDiag.lastError ?? '', /A2A ServerCard host mismatch/);

    const alerts = service.computeHealthAlerts();
    const fwAlert = alerts.find((a) => a.kind === 'firewall_rule_missing' && a.hostId === peerKp.hostId);
    assert.ok(fwAlert, 'Expected firewall_rule_missing health alert');
    assert.match(fwAlert.message, /TCP 8444/);
  });
});

describe('v9 ui-mcp-app _uiSessionNonce injection in arguments', () => {
  it('sends _uiSessionNonce inside arguments alongside _meta so stripped-_meta bridges succeed', async () => {
    const prevDoc = globalThis.document;
    const calledParams = [];
    globalThis.document = {
      querySelector: (selector) =>
        selector === 'meta[name="ag-ui-nonce"]'
          ? { getAttribute: (name) => (name === 'content' ? 'nonce-xyz-999' : null) }
          : null,
    };
    try {
      const transport = createMcpAppTransport({
        callServerTool: async (params) => {
          calledParams.push(params);
          return {
            structuredContent: {
              hosts: [],
              sessions: [],
              pendingApprovals: [],
              cursors: {},
            },
          };
        },
        getHostCapabilities: () => ({}),
      });
      await transport.getFleetState({ includeOffline: true });
      assert.equal(calledParams.length, 1);
      assert.equal(calledParams[0].name, 'app_get_fleet_state');
      assert.equal(calledParams[0].arguments?._uiSessionNonce, 'nonce-xyz-999');
      assert.equal(calledParams[0].arguments?.includeOffline, true);
      assert.equal(calledParams[0]._meta?.uiSessionNonce, 'nonce-xyz-999');
    } finally {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
    }
  });
});
