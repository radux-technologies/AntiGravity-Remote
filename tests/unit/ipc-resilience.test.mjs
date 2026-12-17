import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  DEFAULT_MAX_NDJSON_LINE_BYTES,
  connectLocalIpcClient,
  createLocalIpcServer,
  deriveIpcEndpointPath,
  encodeNdjsonLine,
  isLocalIpcTransportError,
  isPreTransmissionIpcError,
} from '../../packages/protocol/dist/index.js';
import {
  ensureLocalHubRunning,
  fitSwarmWorkstreamsToIpcBudget,
  LOCAL_HUB_LOG_FILENAME,
  LOCAL_HUB_PREV_LOG_FILENAME,
  LocalHubService,
  LocalHubStore,
  prepareLocalHubLogFd,
  resolveDefaultHubScript,
  resolveNodeExecutable,
  startHubIpcServer,
} from '../../packages/local-hub/dist/index.js';
import {
  createMcpSession,
  UI_EXTENSION_ID,
} from '../../packages/mcp-server/dist/index.js';
import {
  createLocalIpcHubBridge,
  createStandaloneSidecarServer,
} from '../../packages/sidecar-board/dist/index.js';
import { buildTransportRpcParams } from '../../packages/transport/dist/index.js';

const tempDirs = [];
const cleanups = [];

function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(async () => {
  for (const fn of cleanups.reverse()) {
    try {
      await fn();
    } catch {
      // ignore cleanup failures
    }
  }
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
  }
});

function rawHttpRequest({ port, method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest({ host: '127.0.0.1', port, method, path, headers }, (res) => {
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
        resolvePromise({ status: res.statusCode ?? 0, headers: res.headers, text, json });
      });
    });
    req.on('error', rejectPromise);
    if (body !== null) req.write(body);
    req.end();
  });
}

describe('Local IPC, Launcher, Sidecar & MCP Server Resilience', () => {
  it('createLocalIpcServer survives abrupt client disconnect/socket errors and routes server errors to onError', async () => {
    const dir = makeTmpDir('ag-ipc-res-');
    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `res-${randomBytes(8).toString('hex')}`,
      configDir: dir,
    });
    const bootToken = randomBytes(32).toString('hex');
    const closedSockets = [];
    const serverErrors = [];
    const acceptedSockets = [];

    const srv = await createLocalIpcServer({
      endpointPath,
      bootToken,
      hubHostId: '0123456789abcdef',
      hubVersion: '4.0.0-test',
      onSocketClosed(id) {
        closedSockets.push(id);
      },
      onError(err) {
        serverErrors.push(err.message);
      },
      async onRequest(method) {
        if (method === 'slow') {
          await new Promise((r) => setTimeout(r, 80));
          return { payload: 'x'.repeat(32_768) };
        }
        if (method === 'huge') {
          return { payload: 'x'.repeat(DEFAULT_MAX_NDJSON_LINE_BYTES + 1024) };
        }
        return { ok: true };
      },
    });
    cleanups.push(() => srv.close());
    srv.server.on('connection', (sock) => acceptedSockets.push(sock));

    // 1. Connect raw socket, authenticate, fire slow RPC, then destroy socket mid-flight
    const raw = createConnection(endpointPath);
    await new Promise((r, j) => {
      raw.once('connect', r);
      raw.once('error', j);
    });
    raw.on('error', () => {});
    raw.write(
      encodeNdjsonLine({
        jsonrpc: '2.0',
        id: 'h1',
        method: 'ipc/hello',
        params: { bootToken, clientKind: 'sidecar_ui', clientPid: process.pid },
      }),
    );
    await new Promise((r) => setTimeout(r, 25));
    raw.write(encodeNdjsonLine({ jsonrpc: '2.0', id: 's1', method: 'slow', params: {} }));
    await new Promise((r) => setTimeout(r, 15));
    raw.destroy();
    await new Promise((r) => setTimeout(r, 120));

    // 2. Simulate an EPIPE error emitted directly on a server-side accepted socket
    const c2 = await connectLocalIpcClient({
      endpointPath,
      bootToken,
      clientKind: 'mcp_app_ui',
      timeoutMs: 5000,
    });
    let c2Closed = false;
    c2.onClose?.(() => {
      c2Closed = true;
    });
    assert.equal(c2.isConnected?.(), true);
    const serverSock2 = acceptedSockets[acceptedSockets.length - 1];
    assert.ok(serverSock2, 'expected server socket for c2');
    const epipe = Object.assign(new Error('write EPIPE'), { code: 'EPIPE' });
    serverSock2.emit('error', epipe);
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(c2Closed, true);
    assert.equal(c2.isConnected?.(), false);

    // 3. Post-listen server error must route to onError without throwing uncaughtException
    srv.server.emit('error', new Error('transient pipe error'));
    assert.deepEqual(serverErrors, ['transient pipe error']);
    assert.ok(closedSockets.length >= 2);

    // 4. Subsequent client still succeeds
    const c3 = await connectLocalIpcClient({
      endpointPath,
      bootToken,
      clientKind: 'human_cli',
      timeoutMs: 5000,
    });
    try {
      // Oversized RPC response must return a JSON-RPC error without closing the socket
      await assert.rejects(() => c3.request('huge'), /exceeds .* byte limit/i);
      assert.equal(c3.isConnected?.(), true);
      assert.deepEqual(await c3.request('ping'), { ok: true });
    } finally {
      c3.close();
    }
  });

  it('resolveNodeExecutable avoids Electron Antigravity.exe, skips .cmd shims, and falls back with ELECTRON_RUN_AS_NODE=1', () => {
    // Windows Electron host with .cmd shim before real node.exe
    const winExisting = new Set([
      'C:\\shims\\node.cmd',
      'C:\\Program Files\\nodejs\\node.exe',
    ]);
    const winRes = resolveNodeExecutable({
      platform: 'win32',
      execPath: 'C:\\Users\\Admin\\AppData\\Local\\Programs\\antigravity\\Antigravity.exe',
      versions: { node: '24.0.0', electron: '38.0.0' },
      env: {
        PATH: 'C:\\shims;C:\\Program Files\\nodejs',
        ProgramFiles: 'C:\\Program Files',
        LOCALAPPDATA: 'C:\\Users\\Admin\\AppData\\Local',
      },
      isExecutableFile: (p) => winExisting.has(p),
    });
    assert.equal(winRes.command, 'C:\\Program Files\\nodejs\\node.exe');
    assert.equal(winRes.env, undefined);

    // Windows Electron host with no node.exe anywhere -> fallback with ELECTRON_RUN_AS_NODE=1
    const winFallback = resolveNodeExecutable({
      platform: 'win32',
      execPath: 'C:\\Apps\\Antigravity.exe',
      versions: { node: '24.0.0', electron: '38.0.0' },
      env: { PATH: 'C:\\empty' },
      isExecutableFile: () => false,
    });
    assert.equal(winFallback.command, 'C:\\Apps\\Antigravity.exe');
    assert.equal(winFallback.env?.ELECTRON_RUN_AS_NODE, '1');

    // Plain node process stays unchanged
    const plain = resolveNodeExecutable({
      platform: 'linux',
      execPath: '/usr/local/bin/node',
      versions: { node: '26.15.0' },
      env: { PATH: '/usr/bin' },
      isExecutableFile: () => true,
    });
    assert.equal(plain.command, '/usr/local/bin/node');
    assert.equal(plain.env, undefined);

    // Linux Electron host checks standard fallback /usr/local/bin/node when PATH misses it
    const linuxRes = resolveNodeExecutable({
      platform: 'linux',
      execPath: '/opt/antigravity/antigravity',
      versions: { node: '24.0.0', electron: '38.0.0' },
      env: { PATH: '/nonexistent' },
      isExecutableFile: (p) => p === '/usr/local/bin/node',
    });
    assert.equal(linuxRes.command, '/usr/local/bin/node');

    // Explicit override always wins
    const override = resolveNodeExecutable({
      nodeExecPath: '/custom/node26',
      execPath: '/opt/antigravity/antigravity',
      versions: { electron: '38.0.0' },
    });
    assert.equal(override.command, '/custom/node26');
  });

  it('resolveDefaultHubScript finds sibling mcp/remote_hub/local-hub.mjs from sidecars/fleet_board and prepareLocalHubLogFd rotates', async () => {
    const root = makeTmpDir('ag-layout-');
    const sidecarDir = join(root, 'sidecars', 'fleet_board');
    const hubDir = join(root, 'mcp', 'remote_hub');
    mkdirSync(sidecarDir, { recursive: true });
    mkdirSync(hubDir, { recursive: true });
    const hubScript = join(hubDir, 'local-hub.mjs');
    writeFileSync(hubScript, '// hub\n', 'utf8');

    const prevOverride = process.env.ANTIGRAVITY_REMOTE_HUB_SCRIPT;
    delete process.env.ANTIGRAVITY_REMOTE_HUB_SCRIPT;
    try {
      assert.equal(resolveDefaultHubScript(sidecarDir), hubScript);
    } finally {
      if (prevOverride !== undefined) process.env.ANTIGRAVITY_REMOTE_HUB_SCRIPT = prevOverride;
    }

    // Log rotation
    const cfgDir = makeTmpDir('ag-log-');
    const logPath = join(cfgDir, LOCAL_HUB_LOG_FILENAME);
    const prevPath = join(cfgDir, LOCAL_HUB_PREV_LOG_FILENAME);
    writeFileSync(logPath, 'A'.repeat(2048), 'utf8');
    const fd = prepareLocalHubLogFd(cfgDir, 1024);
    assert.notEqual(fd, null);
    closeSync(fd);
    assert.equal(existsSync(prevPath), true);
    assert.equal(readFileSync(prevPath, 'utf8').length, 2048);
    assert.equal(readFileSync(logPath, 'utf8').length, 0);

    // ensureLocalHubRunning removes stale dead-PID descriptor and writes child stderr to local-hub.log
    const spawnCfg = makeTmpDir('ag-spawn-');
    const store = new LocalHubStore(spawnCfg);
    store.writeEndpointDescriptor({
      schemaVersion: 1,
      pid: 999999,
      startedAt: new Date().toISOString(),
      pipeOrSocket: deriveIpcEndpointPath('hub', { configDir: spawnCfg }),
      bootToken: randomBytes(32).toString('hex'),
      version: '4.0.0-test',
      hostId: '0123456789abcdef',
    });
    const crashingScript = join(spawnCfg, 'crash-hub.mjs');
    writeFileSync(crashingScript, 'process.stderr.write("boom-sentinel-stderr\\n"); process.exit(1);\n', 'utf8');
    await assert.rejects(
      () =>
        ensureLocalHubRunning({
          configDir: spawnCfg,
          hubScriptPath: crashingScript,
          timeoutMs: 600,
        }),
      /Timed out waiting for Local Hub Daemon.*local-hub\.log/,
    );
    assert.equal(store.readEndpointDescriptor(), null);
    assert.match(readFileSync(join(spawnCfg, LOCAL_HUB_LOG_FILENAME), 'utf8'), /boom-sentinel-stderr/);
  });

  it('sidecar bridge auto-starts on stale PID, retries read-only RPC after hub restart, skips mutating retry, and emits 503 + hub_status', async () => {
    const dir = makeTmpDir('ag-sc-bridge-');
    const store = new LocalHubStore(dir);
    // Seed a stale endpoint pointing at a dead PID
    store.writeEndpointDescriptor({
      schemaVersion: 1,
      pid: 999998,
      startedAt: new Date().toISOString(),
      pipeOrSocket: deriveIpcEndpointPath('hub', { configDir: dir }),
      bootToken: randomBytes(32).toString('hex'),
      version: '4.0.0-test',
      hostId: '0123456789abcdef',
    });

    let activeHub = null;
    let ensureCalls = 0;
    const startFreshHub = async () => {
      ensureCalls += 1;
      const service = new LocalHubService({ store, hubVersion: '4.0.0-test', enableAutoUpdateTimer: false });
      activeHub = await startHubIpcServer({ service });
      return activeHub.descriptor;
    };
    cleanups.push(async () => {
      if (activeHub) await activeHub.close();
    });

    const statuses = [];
    const bridge = createLocalIpcHubBridge({
      configDir: dir,
      autoStartHub: true,
      ensureHubRunning: startFreshHub,
      spawnCooldownMs: 50,
    });
    cleanups.push(() => bridge.close?.());
    bridge.subscribeHubStatus?.((st) => statuses.push(st));
    const unsubEv = bridge.subscribeEvents?.(() => {});
    cleanups.push(() => unsubEv?.());

    const first = await bridge.getSwarmWorkstreams({});
    assert.equal(Array.isArray(first.swarms), true);
    assert.equal(ensureCalls, 1);
    assert.equal(bridge.getHubStatus?.().connected, true);

    // Wait briefly for push subscription to finish
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(bridge.isPushSubscribed?.(), true);

    // Stop hub abruptly; verify isPushSubscribed flips false immediately via onClose
    const oldHub = activeHub;
    activeHub = null;
    await oldHub.close();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(bridge.isPushSubscribed?.(), false);
    assert.equal(bridge.getHubStatus?.().connected, false);

    // Read-only RPC automatically triggers ensureHubRunning and succeeds
    const second = await bridge.discoverSwarms({ refresh: false });
    assert.equal(typeof second.discoveredCount, 'number');
    assert.equal(ensureCalls, 2);
    assert.equal(bridge.getHubStatus?.().connected, true);
    assert.ok(statuses.some((s) => s.connected === false));
    assert.equal(statuses[statuses.length - 1]?.connected, true);

    // Mid-flight IPC connection closed on a mutating RPC must NOT be retried
    const mutDir = makeTmpDir('ag-sc-mut-');
    const mutEp = deriveIpcEndpointPath('hub', {
      userSeed: `mut-${randomBytes(8).toString('hex')}`,
      configDir: mutDir,
    });
    const mutToken = randomBytes(32).toString('hex');
    let resolveCalls = 0;
    const mutSrv = await createLocalIpcServer({
      endpointPath: mutEp,
      bootToken: mutToken,
      hubHostId: '0123456789abcdef',
      hubVersion: '4.0.0-test',
      async onRequest(method) {
        if (method === 'hub/resolveApproval') {
          resolveCalls += 1;
          setTimeout(() => {
            void mutSrv.close();
          }, 10);
          return new Promise(() => {});
        }
        return {};
      },
    });
    cleanups.push(() => mutSrv.close());
    const mutStore = new LocalHubStore(mutDir);
    mutStore.writeEndpointDescriptor({
      schemaVersion: 1,
      pid: process.pid,
      startedAt: new Date().toISOString(),
      pipeOrSocket: mutEp,
      bootToken: mutToken,
      version: '4.0.0-test',
      hostId: '0123456789abcdef',
    });
    let mutEnsureCalls = 0;
    const mutBridge = createLocalIpcHubBridge({
      configDir: mutDir,
      autoStartHub: true,
      ensureHubRunning: async () => {
        mutEnsureCalls += 1;
        return mutStore.readEndpointDescriptor();
      },
    });
    cleanups.push(() => mutBridge.close?.());
    await assert.rejects(
      () =>
        mutBridge.resolveApproval({
          approvalId: 'appr-1',
          hostId: '0123456789abcdef',
          decision: 'approve',
          actor: 'human_sidecar',
        }),
      /IPC connection closed/i,
    );
    assert.equal(resolveCalls, 1);
    assert.equal(mutEnsureCalls, 1);

    // Sidecar HTTP server maps unavailable hub to 503 HUB_UNAVAILABLE and emits hub_status SSE frame
    const deadDir = makeTmpDir('ag-sc-dead-');
    let failEnsureCount = 0;
    const deadBridge = createLocalIpcHubBridge({
      configDir: deadDir,
      autoStartHub: true,
      spawnCooldownMs: 5_000,
      ensureHubRunning: async () => {
        failEnsureCount += 1;
        const e = Object.assign(new Error('connect ENOENT \\\\.\\pipe\\missing'), { code: 'ENOENT' });
        throw e;
      },
    });
    cleanups.push(() => deadBridge.close?.());

    const token = 'test-token-for-resilience-0123456789abcdef';
    const srv = await createStandaloneSidecarServer({
      port: 0,
      uiToken: token,
      bridge: deadBridge,
      pollIntervalMs: 0,
    });
    cleanups.push(() => srv.close());

    const discRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/actions/discover-swarms',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': token,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ refresh: true }),
    });
    assert.equal(discRes.status, 503);
    assert.equal(discRes.json?.code, 'HUB_UNAVAILABLE');
    assert.match(discRes.json?.error ?? '', /Local Hub Daemon is unavailable/);

    // Subsequent call within cooldown does not spawn again when still unavailable
    assert.equal(failEnsureCount, 1);
    const snapRes = await rawHttpRequest({
      port: srv.port,
      method: 'GET',
      path: '/api/snapshot',
      headers: { Host: `127.0.0.1:${srv.port}`, 'X-Sidecar-Token': token },
    });
    assert.equal(snapRes.status, 503);
    assert.equal(failEnsureCount, 1);

    // SSE stream immediately announces hub_status connected=false when hub is already down
    const ticketRes = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      path: '/api/events/ticket',
      headers: {
        Host: `127.0.0.1:${srv.port}`,
        'X-Sidecar-Token': token,
        'Content-Type': 'application/json',
      },
      body: '{}',
    });
    assert.equal(ticketRes.status, 200);
    const sseText = await new Promise((resolvePromise, rejectPromise) => {
      let buf = '';
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: srv.port,
          method: 'GET',
          path: `/api/events?ticket=${encodeURIComponent(ticketRes.json.ticket)}`,
          headers: { Host: `127.0.0.1:${srv.port}` },
        },
        (res) => {
          res.on('data', (c) => {
            buf += c.toString('utf8');
            if (buf.includes('event: hub_status')) {
              req.destroy();
              resolvePromise(buf);
            }
          });
        },
      );
      req.on('error', (err) => {
        if (buf.includes('event: hub_status')) resolvePromise(buf);
        else rejectPromise(err);
      });
      req.end();
    });
    assert.match(sseText, /event: hub_status/);
    assert.match(sseText, /"connected":false/);

    // Transport error classification sanity (must ignore filesystem ENOENT errors)
    assert.equal(isLocalIpcTransportError(new Error('IPC connection closed.')), true);
    assert.equal(isPreTransmissionIpcError(new Error('IPC connection closed.')), false);
    assert.equal(isPreTransmissionIpcError(new Error('IPC socket is closed.')), true);
    assert.equal(
      isPreTransmissionIpcError(Object.assign(new Error('connect ENOENT \\\\.\\pipe\\x'), { code: 'ENOENT' })),
      true,
    );
    assert.equal(
      isLocalIpcTransportError(Object.assign(new Error('ENOENT: no such file or directory, open \'foo\''), { code: 'ENOENT', syscall: 'open' })),
      false,
    );
    assert.equal(
      isPreTransmissionIpcError(new Error('ENOENT: no such file or directory')),
      false,
    );
  });

  it('fitSwarmWorkstreamsToIpcBudget compacts oversized localBoardPosts cleanly below 4 MiB NDJSON limit', () => {
    const bigText = 'M'.repeat(4000);
    const makeSwarm = (idx, active) => ({
      swarmId: `swarm-${idx}`,
      title: `Swarm ${idx}`,
      source: 'local',
      hostCount: 1,
      activeWorkerCount: active ? 2 : 0,
      pendingApprovalCount: 0,
      threads: [],
      workers: [],
      localBoardPosts: Array.from({ length: 40 }, (_, i) => ({
        seq: i + 1,
        agent: 'worker',
        text: bigText,
        time: new Date(1_700_000_000_000 + idx * 1000 + i).toISOString(),
      })),
      updatedAt: new Date(1_700_000_000_000 + idx * 10_000).toISOString(),
    });
    const input = Array.from({ length: 30 }, (_, i) => makeSwarm(i, i === 0));
    const rawBytes = Buffer.byteLength(JSON.stringify(input), 'utf8');
    assert.ok(rawBytes > DEFAULT_MAX_NDJSON_LINE_BYTES, `expected >4MiB fixture, got ${rawBytes}`);
    const fitted = fitSwarmWorkstreamsToIpcBudget(input, 2_000_000);
    const fittedBytes = Buffer.byteLength(JSON.stringify(fitted), 'utf8');
    assert.ok(fittedBytes <= 2_000_000, `expected <=2MiB fitted, got ${fittedBytes}`);
    assert.equal(fitted.length, input.length);
    assert.ok(fitted[0].localBoardPosts && fitted[0].localBoardPosts.length > 0);
  });

  it('buildTransportRpcParams omits envelope requestId/lease for strict host admin RPCs while preserving them for session RPCs', () => {
    const fakeLease = { leaseId: 'lease-1' };
    for (const method of [
      'host/applyUpdate',
      'host/setUpdateConfig',
      'host/updatePolicy',
      'host/updateDaemonConfig',
      'host/reloadOrRestart',
      'session/updateControl',
    ]) {
      const params = buildTransportRpcParams(
        { method, params: { version: '4.0.0-canary.5' }, lease: fakeLease },
        'req-123',
      );
      assert.deepEqual(params, { version: '4.0.0-canary.5' }, `unexpected envelope keys for ${method}`);
    }
    const createParams = buildTransportRpcParams(
      { method: 'session/create', params: { workspaceId: 'w1' }, lease: fakeLease },
      'req-456',
    );
    assert.deepEqual(createParams, { workspaceId: 'w1', lease: fakeLease, requestId: 'req-456' });
  });

  it('createMcpSession clears cached hubFactory promises on rejection, onClose, and transport errors', async () => {
    let factoryCalls = 0;
    let triggerClose = null;
    let failSocketClosedOnce = false;

    const session = createMcpSession({
      agentControlPolicy: 'standard',
      hubFactory: async (kind) => {
        factoryCalls += 1;
        const callNum = factoryCalls;
        if (callNum === 1) {
          throw Object.assign(new Error('connect ENOENT \\\\.\\pipe\\test'), { code: 'ENOENT' });
        }
        let connected = true;
        return {
          hubHostId: '0123456789abcdef',
          hubVersion: '4.0.0-test',
          async request(method) {
            if (failSocketClosedOnce) {
              failSocketClosedOnce = false;
              connected = false;
              throw new Error('IPC socket is closed.');
            }
            if (method === 'hub/listHosts') {
              return { hosts: [], kind, callNum };
            }
            return {};
          },
          onNotification() {
            return () => {};
          },
          onClose(fn) {
            triggerClose = () => {
              connected = false;
              fn('IPC connection closed.');
            };
            return () => {
              triggerClose = null;
            };
          },
          isConnected() {
            return connected;
          },
          close() {
            connected = false;
          },
        };
      },
    });
    cleanups.push(() => session.close());

    await session.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { capabilities: { extensions: { [UI_EXTENSION_ID]: {} } } },
    });

    // 1. Initial connect rejects -> error returned, slot NOT poisoned
    const r1 = await session.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'list_hosts', arguments: {} },
    });
    assert.equal(r1?.result?.isError, true);
    assert.equal(factoryCalls, 1);

    // 2. Next call dials again and succeeds
    const r2 = await session.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'list_hosts', arguments: {} },
    });
    assert.equal(r2?.result?.isError, undefined);
    assert.equal(factoryCalls, 2);

    // 3. Cached client reused while healthy
    await session.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'list_hosts', arguments: {} },
    });
    assert.equal(factoryCalls, 2);

    // 4. onClose invalidates slot -> next call dials a fresh client
    assert.ok(typeof triggerClose === 'function');
    triggerClose();
    await session.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'list_hosts', arguments: {} },
    });
    assert.equal(factoryCalls, 3);

    // 5. Pre-transmission 'IPC socket is closed.' invalidates and retries transparently
    failSocketClosedOnce = true;
    const r6 = await session.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'list_hosts', arguments: {} },
    });
    assert.equal(r6?.result?.isError, undefined);
    assert.equal(factoryCalls, 4);

    // 6. Session close after a rejected connect must not throw
    const badSession = createMcpSession({
      agentControlPolicy: 'standard',
      hubFactory: async () => {
        throw new Error('offline');
      },
    });
    await badSession.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    await badSession.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'list_hosts', arguments: {} },
    });
    await assert.doesNotReject(() => badSession.close());
  });
});
