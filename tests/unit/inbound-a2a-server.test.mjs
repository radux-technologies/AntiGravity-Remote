import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AG_A2A_EXT,
  generateEd25519KeyPair,
  generateSelfSignedTlsCert,
  parseAgentCardJson,
  signHttpPopHeaders,
  verifyFleetAgentCard,
} from '../../packages/protocol/dist/index.js';
import {
  createDisabledDriverPlaceholder,
  DisabledDriverPlaceholder,
  DriverRegistry,
} from '../../packages/drivers/dist/index.js';
import {
  A2aExecutor,
  A2aServer,
  createA2aSqliteDatabase,
  createDefaultHostPolicy,
  createHostHttpsServer,
  HostDaemon,
  initHostDataDir,
  runHostDaemonCli,
} from '../../packages/host-daemon/dist/index.js';

const CURRENT_REPO_VERSION = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
).version;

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

function v1Message(text, extra = {}) {
  return {
    messageId: randomUUID(),
    role: 'ROLE_USER',
    parts: [{ text }],
    ...extra,
  };
}

function rpcSend(id, text, extra = {}) {
  const { metadata, messageExtra } = extra;
  return JSON.stringify({
    jsonrpc: '2.0',
    id,
    method: 'SendMessage',
    params: {
      message: v1Message(text, messageExtra),
      ...(metadata !== undefined ? { metadata } : {}),
    },
  });
}

function rpcStream(id, text, extra = {}) {
  const { metadata, messageExtra } = extra;
  return JSON.stringify({
    jsonrpc: '2.0',
    id,
    method: 'SendStreamingMessage',
    params: {
      message: v1Message(text, messageExtra),
      ...(metadata !== undefined ? { metadata } : {}),
    },
  });
}

function rpcGetTask(id, taskId) {
  return JSON.stringify({
    jsonrpc: '2.0',
    id,
    method: 'GetTask',
    params: { id: taskId },
  });
}

function rpcCancelTask(id, taskId) {
  return JSON.stringify({
    jsonrpc: '2.0',
    id,
    method: 'CancelTask',
    params: { id: taskId },
  });
}

function rawHttpsRequest(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const bodyStr = opts.body !== undefined ? String(opts.body) : undefined;
    const headers = {
      ...(opts.headers ?? {}),
      ...(bodyStr !== undefined
        ? {
            'content-type': 'application/json; charset=utf-8',
            'content-length': String(Buffer.byteLength(bodyStr, 'utf8')),
          }
        : {}),
    };
    const req = https.request(
      {
        hostname: u.hostname,
        port: Number(u.port),
        path: `${u.pathname}${u.search}`,
        method: opts.method ?? 'GET',
        headers,
        rejectUnauthorized: false,
        agent: false,
        minVersion: 'TLSv1.3',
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
            // non-JSON (e.g. SSE)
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

function createScriptedDriver(behavior) {
  const eventListeners = new Set();
  const permListeners = new Set();
  const pendingPerms = new Map();
  const activeTurnsBySession = new Map();
  const createdSessions = [];
  const disposedSessions = [];
  const cancelledTurns = [];

  const emitEvent = (ev) => {
    for (const fn of eventListeners) fn(ev);
  };
  const emitPerm = (p) => {
    for (const fn of permListeners) fn(p);
  };

  return {
    createdSessions,
    disposedSessions,
    cancelledTurns,
    driver: {
      kind: 'agy-acp',
      async start() {},
      async stop() {},
      async healthCheck() {
        return {
          ok: true,
          version: '1.0.0',
          capabilities: ['cancel', 'diffs', 'sandbox'],
        };
      },
      getDescriptor() {
        return {
          kind: 'agy-acp',
          version: '1.0.0',
          available: true,
          capabilities: ['cancel', 'diffs', 'sandbox'],
        };
      },
      async createSession(opts) {
        createdSessions.push(opts);
        return {
          driverSessionId: `drv-${opts.sessionId}`,
          supportedModes: ['bridged', 'sandbox_auto', 'turbo'],
          supportsSteer: false,
          supportsFork: false,
        };
      },
      async resumeSession() {
        throw new Error('unused');
      },
      async sendPrompt(opts) {
        activeTurnsBySession.set(opts.driverSessionId, opts.turnId);
        queueMicrotask(() => {
          behavior({
            opts,
            emitEvent,
            emitPerm,
            registerPermHandler: (promptId, fn) => pendingPerms.set(promptId, fn),
          });
        });
        return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
      },
      async cancelTurn(driverSessionId, reason) {
        const turnId = activeTurnsBySession.get(driverSessionId) ?? 'unknown';
        cancelledTurns.push({ driverSessionId, turnId, reason });
        emitEvent({
          type: 'turn.cancelled',
          driverSessionId,
          turnId,
          reason: reason ?? 'cancelled',
          timestamp: new Date().toISOString(),
        });
      },
      async disposeSession(driverSessionId) {
        disposedSessions.push(driverSessionId);
      },
      async respondPermission(promptId, response) {
        const handler = pendingPerms.get(promptId);
        pendingPerms.delete(promptId);
        if (handler) {
          handler(response);
        }
      },
      onEvent(fn) {
        eventListeners.add(fn);
        return () => eventListeners.delete(fn);
      },
      onPermissionRequest(fn) {
        permListeners.add(fn);
        return () => permListeners.delete(fn);
      },
    },
  };
}

function makeWorkspace(id, rootPath, overrides = {}) {
  return {
    id,
    rootPath,
    isGitRepo: false,
    allowedIsolations: ['folder'],
    maxAllowedMode: 'sandbox_auto',
    allowTurbo: false,
    allowArtifactRead: true,
    allowContextStage: true,
    ...overrides,
  };
}

async function waitFor(predicate, timeoutMs = 4_000, intervalMs = 15) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await predicate();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return null;
}

describe('Inbound A2A v1.0 Server (A2aServer + A2aExecutor + SQLite TaskStore)', () => {
  it('stays fail-closed (404) by default when inboundA2a is disabled', async () => {
    const hostDir = makeTmpDir('ag-a2a-dis-');
    const wsDir = makeTmpDir('ag-a2a-ws-dis-');
    const kp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'localhost', dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
    const fake = createScriptedDriver(() => {});

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...kp, displayName: 'disabled-host' },
      policy: {
        ...createDefaultHostPolicy(kp.hostId),
        workspaces: [makeWorkspace('ws-1', wsDir)],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    const server = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: tls.certPem,
      key: tls.keyPem,
      tlsMode: 'pinned-pop',
    });
    const addr = await server.start();
    const baseUrl = `https://127.0.0.1:${addr.port}`;

    try {
      assert.equal(typeof A2aExecutor, 'function');
      assert.deepEqual(daemon.getHostCard().inboundA2a, {
        enabled: false,
        skillCount: 0,
        authModes: ['fleet_pop_mtls'],
        bindings: ['JSONRPC', 'HTTP+JSON'],
      });
      const cardRes = await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`);
      assert.equal(cardRes.status, 404);
      const rpcRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { 'a2a-version': '1.0' },
        body: rpcGetTask(1, 'x'),
      });
      assert.equal(rpcRes.status, 404);
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('enforces publicAgentCard auth, JWS-signed AgentCard, Bearer <= sandbox_auto clamp, cross-tenant isolation, secret scrubbing, and rate limiting', async () => {
    const hostDir = makeTmpDir('ag-a2a-sec-');
    const wsDir = makeTmpDir('ag-a2a-ws-sec-');
    writeFileSync(join(wsDir, 'app.ts'), 'export const x = 1;\n', 'utf8');

    const hostKp = generateEd25519KeyPair();
    const peerTurboKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'localhost', dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });

    const TOKEN_A = 'a2a_super_secret_token_alpha_9988';
    const TOKEN_B = 'a2a_super_secret_token_beta_7766';
    const testEnv = {
      A2A_CLIENT_A_TOKEN: TOKEN_A,
      A2A_CLIENT_B_TOKEN: TOKEN_B,
    };

    const fake = createScriptedDriver(({ opts, emitEvent }) => {
      emitEvent({
        type: 'turn.delta',
        driverSessionId: opts.driverSessionId,
        turnId: opts.turnId,
        text: `Processed with secret leak attempt: ${TOKEN_A}`,
        timestamp: new Date().toISOString(),
      });
      emitEvent({
        type: 'turn.diff',
        driverSessionId: opts.driverSessionId,
        turnId: opts.turnId,
        path: 'app.ts',
        diff: `--- a/app.ts\n+++ b/app.ts\n@@ -1 +1 @@\n-export const x = 1;\n+export const x = 2; // ${TOKEN_A}\n`,
        timestamp: new Date().toISOString(),
      });
      emitEvent({
        type: 'turn.completed',
        driverSessionId: opts.driverSessionId,
        turnId: opts.turnId,
        text: `Processed with secret leak attempt: ${TOKEN_A}`,
        modifiedFiles: ['app.ts'],
        timestamp: new Date().toISOString(),
      });
    });

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...hostKp, displayName: 'sec-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        maxAllowedMode: 'turbo',
        allowTurbo: true,
        workspaces: [makeWorkspace('ws-main', wsDir, { maxAllowedMode: 'turbo', allowTurbo: true })],
        trustedPeers: [
          {
            peerHostId: peerTurboKp.hostId,
            label: 'trusted-turbo-peer',
            publicKeyPem: peerTurboKp.publicKeyPem,
            maxAllowedMode: 'turbo',
            allowedWorkspaces: ['ws-main'],
          },
        ],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const server = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: tls.certPem,
      key: tls.keyPem,
      tlsMode: 'pinned-pop',
      inboundA2a: {
        enabled: true,
        publicAgentCard: false,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['A2A_CLIENT_A_TOKEN', 'A2A_CLIENT_B_TOKEN'],
        maxConcurrentTasks: 4,
        rateLimitPerHour: 4,
        skills: [
          {
            id: 'code-review',
            name: 'Code Review',
            description: 'Reviews workspace code.',
            tags: ['review'],
            workspaceId: 'ws-main',
            isolationMode: 'folder',
            maxAllowedMode: 'turbo',
          },
        ],
      },
      inboundA2aEnv: testEnv,
    });
    const addr = await server.start();
    const baseUrl = `https://127.0.0.1:${addr.port}`;

    try {
      // 1. HostCard projection advertises sanitized inboundA2a summary (no secrets/env var names)
      const hostCard = daemon.getHostCard();
      assert.deepEqual(hostCard.inboundA2a, {
        enabled: true,
        skillCount: 1,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bindings: ['JSONRPC', 'HTTP+JSON'],
      });
      assert.equal(JSON.stringify(hostCard).includes('A2A_CLIENT_A_TOKEN'), false);
      assert.equal(JSON.stringify(hostCard).includes(TOKEN_A), false);

      // 2. publicAgentCard: false -> unauth and bad bearer return 401
      assert.equal((await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`)).status, 401);
      assert.equal(
        (
          await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`, {
            headers: { authorization: 'Bearer wrong_token_value_1234' },
          })
        ).status,
        401,
      );

      // Valid bearer -> 200 JWS-signed v1.0 AgentCard with zero leaked paths/workspaceId/env vars
      const okCard = await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`, {
        headers: { authorization: `Bearer ${TOKEN_A}` },
      });
      assert.equal(okCard.status, 200);
      const parsedCard = parseAgentCardJson(okCard.json);
      assert.equal(parsedCard.supportedInterfaces[0].url, `${baseUrl}/a2a`);
      assert.equal(parsedCard.supportedInterfaces[0].protocolVersion, '1.0');
      assert.equal(parsedCard.skills.length, 1);
      assert.equal(parsedCard.skills[0].id, 'code-review');
      const sigCheck = await verifyFleetAgentCard(okCard.json, hostKp.publicKeyPem, hostKp.hostId);
      assert.equal(sigCheck.valid, true, sigCheck.reason);
      assert.equal(okCard.text.includes('ws-main'), false);
      assert.equal(okCard.text.includes('A2A_CLIENT_A_TOKEN'), false);
      assert.equal(okCard.text.includes(wsDir), false);

      // 3. Bearer SendMessage -> HARD-CLAMPED to sandbox_auto (NEVER turbo!) + secret scrubbed!
      const sendRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_A}`, 'a2a-version': '1.0' },
        body: rpcSend('rpc-1', 'Please review app.ts'),
      });
      assert.equal(sendRes.status, 200);
      const taskA = sendRes.json.result.task;
      assert.ok(taskA, 'SendMessageResponse must contain .task');
      assert.equal(taskA.status.state, 'TASK_STATE_COMPLETED');
      assert.equal(taskA.metadata.effectiveMode, 'sandbox_auto');
      assert.equal(fake.createdSessions[0].effectiveMode, 'sandbox_auto');
      assert.equal(fake.createdSessions[0].sandbox, true);

      // Secret MUST be scrubbed from BOTH status text and base64 raw diff artifact!
      assert.equal(sendRes.text.includes(TOKEN_A), false);
      assert.ok(taskA.status.message.parts[0].text.includes('[REDACTED]'));
      const diffB64 = taskA.artifacts[0].parts[0].raw;
      const decodedDiff = Buffer.from(diffB64, 'base64').toString('utf8');
      assert.equal(decodedDiff.includes(TOKEN_A), false);
      assert.ok(decodedDiff.includes('[REDACTED]'));

      // 4. Cross-tenant isolation: Actor B gets indistinguishable TaskNotFoundError (-32001)
      const crossGet = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_B}`, 'a2a-version': '1.0' },
        body: rpcGetTask('rpc-cross-get', taskA.id),
      });
      const missingGet = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_B}`, 'a2a-version': '1.0' },
        body: rpcGetTask('rpc-missing-get', '00000000-0000-4000-8000-000000000000'),
      });
      assert.equal(crossGet.json.error.code, -32001);
      assert.equal(missingGet.json.error.code, -32001);
      assert.equal(crossGet.status, missingGet.status);

      // Actor A CAN read their own task
      const ownGet = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_A}`, 'a2a-version': '1.0' },
        body: rpcGetTask('rpc-own-get', taskA.id),
      });
      assert.equal(ownGet.status, 200);
      assert.equal(ownGet.json.result.id, taskA.id);

      // 5. Fleet PoP trusted turbo peer CAN reach turbo (with sandbox=true when allowUnsandboxedTurbo=false)
      const fleetSendBody = rpcSend('rpc-fleet-1', 'Fleet PoP turbo run', {
        metadata: { skillId: 'code-review' },
      });
      const popHeaders = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostKp.hostId,
        peerHostId: peerTurboKp.hostId,
        privateKeyPem: peerTurboKp.privateKeyPem,
        body: fleetSendBody,
      });
      const fleetRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { ...popHeaders, 'a2a-version': '1.0' },
        body: fleetSendBody,
      });
      assert.equal(fleetRes.status, 200);
      assert.equal(fleetRes.json.result.task.metadata.effectiveMode, 'turbo');
      assert.equal(fake.createdSessions[1].effectiveMode, 'turbo');
      assert.equal(fake.createdSessions[1].sandbox, true);

      // Audit log MUST NOT leak host-local env var name or token value
      const auditTail = JSON.stringify(daemon.auditLog.readTail(50));
      assert.equal(auditTail.includes('A2A_CLIENT_A_TOKEN'), false);
      assert.equal(auditTail.includes(TOKEN_A), false);

      // 6. Rate limiting per actor (rateLimitPerHour=4; Actor A already used 2 -> 2 more ok, 5th is 429/-32029)
      for (let i = 0; i < 2; i += 1) {
        const r = await rawHttpsRequest(`${baseUrl}/a2a`, {
          method: 'POST',
          headers: { authorization: `Bearer ${TOKEN_A}`, 'a2a-version': '1.0' },
          body: rpcGetTask(`rl-${i}`, taskA.id),
        });
        assert.equal(r.status, 200);
      }
      const rateLimited = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_A}`, 'a2a-version': '1.0' },
        body: rpcGetTask('rl-over', taskA.id),
      });
      assert.equal(rateLimited.status, 429);
      assert.equal(rateLimited.json.error.code, -32029);
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('persists tasks across A2aServer SQLite restart, handles concurrent SendMessage updates, and prunes via pruneNow()', async () => {
    const hostDir = makeTmpDir('ag-a2a-sql-');
    const wsDir = makeTmpDir('ag-a2a-ws-sql-');
    const dbPath = join(hostDir, 'a2a-tasks.sqlite');
    const hostKp = generateEd25519KeyPair();

    const fake = createScriptedDriver(({ opts, emitEvent }) => {
      emitEvent({
        type: 'turn.completed',
        driverSessionId: opts.driverSessionId,
        turnId: opts.turnId,
        text: `done:${opts.prompt}`,
        modifiedFiles: [],
        timestamp: new Date().toISOString(),
      });
    });

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...hostKp, displayName: 'sql-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        maxConcurrentSessions: 0,
        workspaces: [makeWorkspace('ws-sql', wsDir)],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const config = {
      enabled: true,
      authModes: ['bearer_token'],
      maxConcurrentTasks: 16,
      maxStoredTasks: 10,
      taskRetentionDays: 7,
      skills: [
        {
          id: 'echo',
          name: 'Echo',
          description: 'Echoes input',
          workspaceId: 'ws-sql',
          isolationMode: 'folder',
          maxAllowedMode: 'sandbox_auto',
        },
      ],
    };
    const callerA = { authKind: 'bearer_token', actor: 'a2a-bearer:tenant-a' };

    let server1 = new A2aServer({ daemon, config, taskDbPath: dbPath, pruneIntervalMs: 0 });
    let server2 = null;
    try {
      // 1. Send a task and verify persistence across restart
      const ctx1 = server1.createCallContext({ caller: callerA, requestedVersion: '1.0' });
      const res1 = await server1.handleJsonRpc(JSON.parse(rpcSend('p-1', 'persist-me')), ctx1);
      const task1 = res1.result.task;
      assert.equal(task1.status.state, 'TASK_STATE_COMPLETED');
      assert.equal(task1.status.message.parts[0].text, 'done:persist-me');

      // 2. Concurrent SendMessage updates
      const concurrentResponses = await Promise.all(
        Array.from({ length: 5 }, (_, i) => {
          const ctx = server1.createCallContext({ caller: callerA, requestedVersion: '1.0' });
          return server1.handleJsonRpc(JSON.parse(rpcSend(`conc-${i}`, `job-${i}`)), ctx);
        }),
      );
      const concurrentIds = concurrentResponses.map((r) => r.result.task.id);
      assert.equal(new Set(concurrentIds).size, 5, 'Concurrent tasks must have unique IDs');
      for (const r of concurrentResponses) {
        assert.equal(r.result.task.status.state, 'TASK_STATE_COMPLETED');
      }

      await server1.close();
      server1 = null;

      // 3. Reopen new A2aServer pointing at the same .sqlite file
      server2 = new A2aServer({ daemon, config, taskDbPath: dbPath, pruneIntervalMs: 0 });
      const ctxRead = server2.createCallContext({ caller: callerA, requestedVersion: '1.0' });
      const loaded = await server2.handleJsonRpc(JSON.parse(rpcGetTask('get-1', task1.id)), ctxRead);
      assert.equal(loaded.result.id, task1.id);
      assert.equal(loaded.result.contextId, task1.contextId);
      assert.equal(loaded.result.status.state, 'TASK_STATE_COMPLETED');

      for (const cid of concurrentIds) {
        const cr = await server2.handleJsonRpc(JSON.parse(rpcGetTask(`get-${cid}`, cid)), ctxRead);
        assert.equal(cr.result.id, cid);
      }

      // 4. Retention pruning via pruneNow(): age-based + count-based + preserves non-terminal tasks
      const inspectHandle = createA2aSqliteDatabase(dbPath);
      try {
        const owner = `${callerA.authKind}:${callerA.actor}`;
        const insertStmt = inspectHandle.rawDb.prepare(
          `INSERT INTO "tasks" ("tenant","owner","id","context_id","status_last_updated","status_state","status","artifacts","history","metadata","protocol_version")
           VALUES (?, ?, ?, ?, ?, ?, ?, '[]', '[]', '{}', '1.0')`,
        );
        const now = Date.now();
        const oldTs = now - 30 * 86_400_000;
        // 1 old completed task -> pruned by age
        insertStmt.run('', owner, 'old-completed-1', 'ctx-old-1', oldTs, 'TASK_STATE_COMPLETED', JSON.stringify({ state: 'TASK_STATE_COMPLETED' }));
        // 1 old working (non-terminal) task -> MUST NOT be pruned
        insertStmt.run('', owner, 'old-working-1', 'ctx-old-w', oldTs, 'TASK_STATE_WORKING', JSON.stringify({ state: 'TASK_STATE_WORKING' }));
        // Insert 7 more recent completed tasks (6 existing + 7 = 13 recent completed; maxStoredTasks = 10 -> 3 pruned by count)
        for (let i = 0; i < 7; i += 1) {
          const ts = now - (100 - i) * 1000; // older than the 6 created above? wait: deterministic ascending
          insertStmt.run('', owner, `recent-extra-${i}`, `ctx-ex-${i}`, ts, 'TASK_STATE_COMPLETED', JSON.stringify({ state: 'TASK_STATE_COMPLETED' }));
        }
      } finally {
        await inspectHandle.close();
      }

      const pruned = await server2.pruneNow();
      assert.equal(pruned, 4, `Expected 1 age-pruned + 3 count-pruned terminal tasks, got ${pruned}`);

      // Verify old completed is gone, old working still exists, and newest task still exists
      const oldComp = await server2.handleJsonRpc(JSON.parse(rpcGetTask('g-oc', 'old-completed-1')), ctxRead);
      assert.equal(oldComp.error.code, -32001);
      const oldWork = await server2.handleJsonRpc(JSON.parse(rpcGetTask('g-ow', 'old-working-1')), ctxRead);
      assert.equal(oldWork.result.id, 'old-working-1');
      const keptNewest = await server2.handleJsonRpc(JSON.parse(rpcGetTask('g-new', task1.id)), ctxRead);
      assert.equal(keptNewest.result.id, task1.id);
    } finally {
      if (server1) await server1.close();
      if (server2) await server2.close();
      await daemon.stop();
    }
  });

  it('rejects strict v0.3 requests (message/send -> -32601, missing/0.3 A2A-Version -> -32009) and gates ag.* method extensions', async () => {
    const hostDir = makeTmpDir('ag-a2a-gate-');
    const wsDir = makeTmpDir('ag-a2a-ws-gate-');
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'localhost', dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
    const TOKEN = 'a2a_gate_secret_token_9900';

    const fake = createScriptedDriver(() => {});
    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...hostKp, displayName: 'gate-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        workspaces: [makeWorkspace('ws-g', wsDir)],
        trustedPeers: [
          {
            peerHostId: peerKp.hostId,
            label: 'fleet-peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-g'],
          },
        ],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const server = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: tls.certPem,
      key: tls.keyPem,
      tlsMode: 'pinned-pop',
      inboundA2a: {
        enabled: true,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['A2A_GATE_TOKEN'],
        skills: [
          {
            id: 's1',
            name: 'S1',
            description: 'S1',
            workspaceId: 'ws-g',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { A2A_GATE_TOKEN: TOKEN },
    });
    const addr = await server.start();
    const baseUrl = `https://127.0.0.1:${addr.port}`;

    try {
      // 1. Legacy v0.3 method name -> -32601
      const legacyMethod = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'v03-m', method: 'message/send', params: {} }),
      });
      assert.equal(legacyMethod.json.error.code, -32601);

      // 2. Missing A2A-Version -> -32009
      const missingVer = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}` },
        body: rpcGetTask('no-ver', 'x'),
      });
      assert.equal(missingVer.json.error.code, -32009);

      // 3. A2A-Version: 0.3 -> -32009
      const oldVer = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '0.3' },
        body: rpcGetTask('old-ver', 'x'),
      });
      assert.equal(oldVer.json.error.code, -32009);

      // 4. ag.* with bearer_token -> fails closed (403 / -32004) even with A2A-Extensions
      const extBody = JSON.stringify({ jsonrpc: '2.0', id: 'ext-1', method: 'ag.host/drivers', params: {} });
      const bearerExt = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${TOKEN}`,
          'a2a-version': '1.0',
          'a2a-extensions': AG_A2A_EXT.FLEET_ADMIN,
        },
        body: extBody,
      });
      assert.equal(bearerExt.status, 403);
      assert.equal(bearerExt.json.error.code, -32004);

      // 5. ag.* with fleet_pop_mtls WITHOUT A2A-Extensions -> -32008
      const popNoExt = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostKp.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
        body: extBody,
      });
      const fleetNoExt = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { ...popNoExt, 'a2a-version': '1.0' },
        body: extBody,
      });
      assert.equal(fleetNoExt.json.error.code, -32008);

      // 6. ag.* with fleet_pop_mtls + wrong A2A-Extensions URI -> -32008
      const popWrongExt = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostKp.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
        body: extBody,
      });
      const fleetWrongExt = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { ...popWrongExt, 'a2a-version': '1.0', 'a2a-extensions': AG_A2A_EXT.SWARM },
        body: extBody,
      });
      assert.equal(fleetWrongExt.json.error.code, -32008);

      // 7. ag.* with fleet_pop_mtls + matching A2A-Extensions -> succeeds!
      const popOk = signHttpPopHeaders({
        method: 'POST',
        pathAndQuery: '/a2a',
        targetHostId: hostKp.hostId,
        peerHostId: peerKp.hostId,
        privateKeyPem: peerKp.privateKeyPem,
        body: extBody,
      });
      const fleetOk = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { ...popOk, 'a2a-version': '1.0', 'a2a-extensions': AG_A2A_EXT.FLEET_ADMIN },
        body: extBody,
      });
      assert.equal(fleetOk.status, 200);
      assert.equal(fleetOk.json.error, undefined);
      assert.ok(Array.isArray(fleetOk.json.result.drivers));
      assert.match(String(fleetOk.headers['a2a-extensions'] ?? ''), /fleet-admin\/v1/);
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('strictly separates host tool_permission (stays TASK_STATE_WORKING) from elicitation (TASK_STATE_INPUT_REQUIRED), filters thought deltas identically in blocking & streaming, and supports a2a-card CLI', async () => {
    const hostDir = makeTmpDir('ag-a2a-perm-');
    const wsDir = makeTmpDir('ag-a2a-ws-perm-');
    const hostKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'localhost', dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
    const TOKEN = 'a2a_perm_boundary_secret_1234';
    const SECRET_THOUGHT = 'INTERNAL_THOUGHT_CHAIN_DO_NOT_LEAK_777';

    const fake = createScriptedDriver(({ opts, emitEvent, emitPerm, registerPermHandler }) => {
      if (opts.prompt === 'thought-check') {
        emitEvent({
          type: 'turn.delta',
          driverSessionId: opts.driverSessionId,
          turnId: opts.turnId,
          channel: 'thought',
          text: SECRET_THOUGHT,
          timestamp: new Date().toISOString(),
        });
        emitEvent({
          type: 'turn.delta',
          driverSessionId: opts.driverSessionId,
          turnId: opts.turnId,
          channel: 'message',
          text: 'Visible answer payload',
          timestamp: new Date().toISOString(),
        });
        emitEvent({
          type: 'turn.completed',
          driverSessionId: opts.driverSessionId,
          turnId: opts.turnId,
          text: 'Visible answer payload',
          modifiedFiles: [],
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (opts.prompt === 'run build') {
        const permId = 'perm-tool-1';
        registerPermHandler(permId, (resp) => {
          emitEvent({
            type: 'turn.completed',
            driverSessionId: opts.driverSessionId,
            turnId: opts.turnId,
            text: `tool_permission resolved: ${resp.outcome}`,
            modifiedFiles: [],
            timestamp: new Date().toISOString(),
          });
        });
        emitPerm({
          promptId: permId,
          driverSessionId: opts.driverSessionId,
          turnId: opts.turnId,
          kind: 'tool_permission',
          sourceAgent: 'primary',
          toolName: 'run_shell',
          toolSummary: 'Run shell command',
          argumentsPreview: 'echo SECRET_ARG',
          options: [
            { optionId: 'allow', label: 'Allow', kind: 'allow_once' },
            { optionId: 'deny', label: 'Deny', kind: 'reject_once' },
          ],
        });
        return;
      }

      const elicId = 'perm-elic-1';
      registerPermHandler(elicId, (resp) => {
        emitEvent({
          type: 'turn.delta',
          driverSessionId: opts.driverSessionId,
          turnId: opts.turnId,
          text: `Got answer: ${resp.answerText}`,
          timestamp: new Date().toISOString(),
        });
        emitEvent({
          type: 'turn.completed',
          driverSessionId: opts.driverSessionId,
          turnId: opts.turnId,
          text: `Got answer: ${resp.answerText}`,
          modifiedFiles: [],
          timestamp: new Date().toISOString(),
        });
      });
      emitPerm({
        promptId: elicId,
        driverSessionId: opts.driverSessionId,
        turnId: opts.turnId,
        kind: 'elicitation',
        sourceAgent: 'primary',
        toolSummary: 'Which target environment should we configure?',
        argumentsPreview: 'staging or prod?',
        options: [{ optionId: 'answer', label: 'Answer', kind: 'allow_once' }],
      });
    });

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...hostKp, displayName: 'perm-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        maxAllowedMode: 'bridged',
        workspaces: [makeWorkspace('ws-p', wsDir, { maxAllowedMode: 'bridged' })],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const server = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: tls.certPem,
      key: tls.keyPem,
      tlsMode: 'pinned-pop',
      inboundA2a: {
        enabled: true,
        publicAgentCard: false,
        authModes: ['bearer_token'],
        bearerTokenEnvVars: ['A2A_PERM_TOKEN'],
        maxConcurrentTasks: 4,
        rateLimitPerHour: 120,
        skills: [
          {
            id: 'assist',
            name: 'Assistant',
            description: 'Helpful skill.',
            workspaceId: 'ws-p',
            isolationMode: 'folder',
            maxAllowedMode: 'bridged',
          },
        ],
      },
      inboundA2aEnv: { A2A_PERM_TOKEN: TOKEN },
    });
    const addr = await server.start();
    const baseUrl = `https://127.0.0.1:${addr.port}`;

    try {
      // 0. channel === 'thought' filtered identically in BOTH SendMessage (blocking) and SendStreamingMessage (SSE)
      const blockingThought = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: rpcSend('th-block', 'thought-check'),
      });
      assert.equal(blockingThought.status, 200);
      assert.equal(blockingThought.text.includes(SECRET_THOUGHT), false);
      assert.ok(blockingThought.text.includes('Visible answer payload'));

      const streamThought = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: rpcStream('th-sse', 'thought-check'),
      });
      assert.equal(streamThought.status, 200);
      assert.match(String(streamThought.headers['content-type'] ?? ''), /text\/event-stream/i);
      assert.equal(streamThought.text.includes(SECRET_THOUGHT), false);
      assert.ok(streamThought.text.includes('Visible answer payload'));

      // 1. tool_permission stays TASK_STATE_WORKING (not exposed as TASK_STATE_INPUT_REQUIRED)
      const send1Promise = rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: rpcSend('t1', 'run build'),
      });

      const pending = await waitFor(() => {
        const list = daemon.approvalQueue.listPending();
        return list.length > 0 ? list : null;
      });
      assert.ok(pending && pending.length === 1);
      assert.equal(pending[0].kind, 'tool_permission');

      // Direct call via ListTasks confirms task is TASK_STATE_WORKING and never leaks tool_permission args
      const listRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'lt', method: 'ListTasks', params: {} }),
      });
      const activeTasks = listRes.json.result.tasks.filter(
        (t) => t.status.state !== 'TASK_STATE_COMPLETED',
      );
      assert.equal(activeTasks.length, 1);
      assert.equal(activeTasks[0].status.state, 'TASK_STATE_WORKING');
      assert.equal(JSON.stringify(activeTasks[0]).includes('SECRET_ARG'), false);

      // Direct elicitation resolution MUST refuse tool_permission fail-closed
      await assert.rejects(
        () => daemon.resolveInboundA2aElicitation(pending[0].sessionId, 'approve me!', 'a2a-bearer:x'),
        /FORBIDDEN:.*tool_permission/i,
      );
      await assert.rejects(
        () => daemon.approvalQueue.resolveElicitation(pending[0].approvalId, pending[0].sessionId, 'bypass'),
        /FORBIDDEN:.*tool_permission/i,
      );

      await daemon.approvalQueue.cancelForSession(pending[0].sessionId, 'operator denied');
      const send1Res = await send1Promise;
      assert.equal(send1Res.status, 200);
      assert.equal(send1Res.json.result.task.status.state, 'TASK_STATE_COMPLETED');

      // 2. Genuine elicitation -> TASK_STATE_INPUT_REQUIRED -> follow-up completes
      const send2Res = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: rpcSend('t2', 'configure deploy'),
      });
      assert.equal(send2Res.status, 200);
      const task2 = send2Res.json.result.task;
      assert.equal(task2.status.state, 'TASK_STATE_INPUT_REQUIRED');

      const followUpRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: rpcSend('t2-reply', 'staging', {
          messageExtra: { taskId: task2.id, contextId: task2.contextId },
        }),
      });
      assert.equal(followUpRes.status, 200);
      const task2Done = followUpRes.json.result.task;
      assert.equal(task2Done.status.state, 'TASK_STATE_COMPLETED');
      assert.ok(task2Done.status.message.parts[0].text.includes('Got answer: staging'));

      // 3. Read-only `a2a-card --json` CLI returns sanitized JWS-signed AgentCard
      const cliDir = makeTmpDir('ag-a2a-cli-');
      initHostDataDir(cliDir, { displayName: 'cli-a2a-host' });
      writeFileSync(
        join(cliDir, 'daemon-config.json'),
        JSON.stringify({
          httpsHost: '127.0.0.1',
          httpsPort: 8443,
          inboundA2a: {
            enabled: true,
            publicAgentCard: false,
            authModes: ['bearer_token'],
            bearerTokenEnvVars: ['SECRET_VAR_NEVER_PRINTED'],
            skills: [
              {
                id: 'demo-skill',
                name: 'Demo Skill',
                description: 'Demo',
                workspaceId: 'ws-hidden',
                isolationMode: 'folder',
                maxAllowedMode: 'bridged',
              },
            ],
          },
        }),
        'utf8',
      );
      let cliOut = '';
      const code = await runHostDaemonCli(['a2a-card', '--data-dir', cliDir, '--json'], {
        stdout: { write: (s) => { cliOut += String(s); return true; } },
      });
      assert.equal(code, 0);
      assert.equal(cliOut.includes('SECRET_VAR_NEVER_PRINTED'), false);
      assert.equal(cliOut.includes('ws-hidden'), false);
      const cliJson = JSON.parse(cliOut);
      assert.equal(cliJson.enabled, true);
      assert.equal(cliJson.signed, true);
      assert.equal(cliJson.agentCard.skills[0].id, 'demo-skill');
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('prevents lifecycle/security regressions: disposes completed sessions, supports maxConcurrentSessions=0, sanitizes broken skill errors, frees slots on CancelTask, and rejects spoofed X-AG-Peer-Id', async () => {
    const hostDir = makeTmpDir('ag-a2a-qa-');
    const wsDir = makeTmpDir('ag-a2a-ws-qa-');
    const hostKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'localhost', dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
    const TOKEN = 'a2a_qa_regression_token_554433';

    let slowMode = false;
    const fake = createScriptedDriver(({ opts, emitEvent }) => {
      if (slowMode) {
        emitEvent({
          type: 'turn.delta',
          driverSessionId: opts.driverSessionId,
          turnId: opts.turnId,
          text: 'Streaming slowly...',
          timestamp: new Date().toISOString(),
        });
        return;
      }
      emitEvent({
        type: 'turn.completed',
        driverSessionId: opts.driverSessionId,
        turnId: opts.turnId,
        text: 'Quick done',
        modifiedFiles: [],
        timestamp: new Date().toISOString(),
      });
    });

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...hostKp, displayName: 'qa-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        maxConcurrentSessions: 0,
        maxAllowedMode: 'sandbox_auto',
        workspaces: [makeWorkspace('ws-secret-internal', wsDir)],
      },
      driver: fake.driver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const server = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: tls.certPem,
      key: tls.keyPem,
      tlsMode: 'pinned-pop',
      inboundA2a: {
        enabled: true,
        publicAgentCard: false,
        authModes: ['bearer_token'],
        bearerTokenEnvVars: ['A2A_QA_TOKEN'],
        maxConcurrentTasks: 2,
        rateLimitPerHour: 200,
        skills: [
          {
            id: 'fast-skill',
            name: 'Fast Skill',
            description: 'Fast skill.',
            workspaceId: 'ws-secret-internal',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
          {
            id: 'broken-skill',
            name: 'Broken Skill',
            description: 'Misconfigured missing workspace.',
            workspaceId: 'ws-does-not-exist-internal',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { A2A_QA_TOKEN: TOKEN },
    });
    const addr = await server.start();
    const baseUrl = `https://127.0.0.1:${addr.port}`;

    try {
      // 1. 6 serial completed tasks on maxConcurrentSessions=0 succeed and dispose every session
      for (let i = 0; i < 6; i += 1) {
        const r = await rawHttpsRequest(`${baseUrl}/a2a`, {
          method: 'POST',
          headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
          body: rpcSend(`ser-${i}`, `run ${i}`, { metadata: { skillId: 'fast-skill' } }),
        });
        assert.equal(r.status, 200);
        assert.equal(r.json.result.task.status.state, 'TASK_STATE_COMPLETED');
      }
      await waitFor(() => fake.disposedSessions.length === 6);
      assert.equal(fake.disposedSessions.length, 6);
      assert.equal(daemon.getHostCard().activeSessions, 0);

      // 2. Broken skill error MUST NOT leak internal workspaceId or filesystem paths
      const errRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: rpcSend('err-1', 'boom', { metadata: { skillId: 'broken-skill' } }),
      });
      assert.equal(errRes.text.includes('ws-does-not-exist-internal'), false);
      assert.equal(errRes.text.includes(wsDir), false);
      const isFailedTask = errRes.json?.result?.task?.status?.state === 'TASK_STATE_FAILED';
      const isRpcErr = Boolean(errRes.json?.error);
      assert.ok(isFailedTask || isRpcErr, 'Broken skill must fail cleanly');

      // 3. 3 slow SendStreamingMessage tasks on maxConcurrentTasks=2 cancelled via CancelTask free slots cleanly
      slowMode = true;
      for (let i = 0; i < 3; i += 1) {
        const u = new URL(`${baseUrl}/a2a`);
        const bodyStr = rpcStream(`slow-${i}`, `stream ${i}`, { metadata: { skillId: 'fast-skill' } });
        let reqHandle;
        const firstTaskId = await new Promise((resolve, reject) => {
          let buf = '';
          let done = false;
          reqHandle = https.request(
            {
              hostname: u.hostname,
              port: Number(u.port),
              path: u.pathname,
              method: 'POST',
              headers: {
                authorization: `Bearer ${TOKEN}`,
                'a2a-version': '1.0',
                'content-type': 'application/json',
                'content-length': String(Buffer.byteLength(bodyStr, 'utf8')),
              },
              rejectUnauthorized: false,
              agent: false,
              minVersion: 'TLSv1.3',
            },
            (res) => {
              res.on('data', (chunk) => {
                buf += chunk.toString('utf8');
                const m = buf.match(/"id"\s*:\s*"([^"]+)"/);
                if (!done && buf.includes('"task"') && m) {
                  // Parse first SSE data line for task.id
                  for (const line of buf.split('\n')) {
                    if (!line.startsWith('data:')) continue;
                    try {
                      const ev = JSON.parse(line.slice(5).trim());
                      const tid = ev.result?.task?.id ?? ev.result?.statusUpdate?.taskId;
                      if (tid) {
                        done = true;
                        resolve(tid);
                        return;
                      }
                    } catch {
                      // incomplete line
                    }
                  }
                }
              });
            },
          );
          reqHandle.on('error', (e) => {
            if (!done) reject(e);
          });
          reqHandle.write(bodyStr);
          reqHandle.end();
        });

        const cancelRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
          method: 'POST',
          headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
          body: rpcCancelTask(`can-${i}`, firstTaskId),
        });
        assert.equal(cancelRes.status, 200);
        assert.equal(cancelRes.json.result.status.state, 'TASK_STATE_CANCELED');
        reqHandle.destroy();
        await waitFor(() => daemon.getHostCard().activeSessions === 0);
      }

      // Subsequent normal task succeeds (zero leaked concurrency slots)
      slowMode = false;
      const afterCancels = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}`, 'a2a-version': '1.0' },
        body: rpcSend('after-cancels', 'still healthy', { metadata: { skillId: 'fast-skill' } }),
      });
      assert.equal(afterCancels.status, 200);
      assert.equal(afterCancels.json.result.task.status.state, 'TASK_STATE_COMPLETED');

      // 4. Arbitrary X-AG-Peer-Id on bearer-only host rejected with 401
      const fakePeerRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { 'x-ag-peer-id': 'deadbeefdeadbeef', 'a2a-version': '1.0' },
        body: rpcGetTask('spoof', 'x'),
      });
      assert.equal(fakePeerRes.status, 401);
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('removes dead sendInboundA2aMessage, reports honest DisabledDriverPlaceholder version/details, and excludes a2a-v1.0 from AUTO_STUB_KINDS', async () => {
    // Dead method removed from HostDaemon.prototype
    assert.equal('sendInboundA2aMessage' in HostDaemon.prototype, false);
    assert.equal(HostDaemon.prototype.sendInboundA2aMessage, undefined);

    // createDisabledDriverPlaceholder constructs DisabledDriverPlaceholder instances cleanly
    assert.ok(createDisabledDriverPlaceholder('ahp-v1.1') instanceof DisabledDriverPlaceholder);

    for (const kind of ['ahp-v1.1', 'a2a-v1.0', 'agy-sdk']) {
      const placeholder = new DisabledDriverPlaceholder(kind);
      const desc = placeholder.getDescriptor();
      const health = await placeholder.healthCheck();

      assert.equal(desc.version, CURRENT_REPO_VERSION);
      assert.notEqual(desc.version, '0.0.0-phase2-stub');
      assert.equal(desc.available, false);
      assert.ok(desc.details.includes('Disabled in daemon-config.json'), `Unexpected details for ${kind}: ${desc.details}`);

      assert.equal(health.version, CURRENT_REPO_VERSION);
      assert.notEqual(health.version, '0.0.0-phase2-stub');
      assert.equal(health.ok, false);
      assert.ok(health.details.includes('Disabled in daemon-config.json'));
    }

    // DriverRegistry does NOT auto-register 'a2a-v1.0' as a stub, while keeping ahp-v1.1 / agy-sdk
    const registry = new DriverRegistry({ registerPhase2Stubs: true });
    assert.equal(registry.has('a2a-v1.0'), false, 'a2a-v1.0 must NOT be in AUTO_STUB_KINDS');
    assert.equal(registry.listKinds().includes('a2a-v1.0'), false);
    assert.equal(registry.has('ahp-v1.1'), true);
    assert.equal(registry.has('agy-sdk'), true);
    assert.equal(registry.hasRealDriver('ahp-v1.1'), false);
    assert.equal(registry.hasRealDriver('agy-sdk'), false);

    // Honest disabled descriptor is still exposed for unregistered a2a-v1.0
    const descriptors = await registry.getDescriptors();
    const a2aDesc = descriptors.find((d) => d.kind === 'a2a-v1.0');
    assert.ok(a2aDesc, 'Expected disabled descriptor for unregistered a2a-v1.0');
    assert.equal(a2aDesc.available, false);
    assert.equal(a2aDesc.version, CURRENT_REPO_VERSION);
    assert.ok(a2aDesc.details.includes('Disabled in daemon-config.json'));
  });
});
