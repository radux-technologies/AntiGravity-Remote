import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  A2aAgentCardSchema,
  generateEd25519KeyPair,
  generateSelfSignedTlsCert,
  signHttpPopHeaders,
} from '../../packages/protocol/dist/index.js';
import {
  createDefaultHostPolicy,
  createHostHttpsServer,
  HostDaemon,
  initHostDataDir,
  runHostDaemonCli,
} from '../../packages/host-daemon/dist/index.js';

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

describe('Stage 3: Opt-In Inbound A2A v1.0 Server Security & Protocol Semantics', () => {
  it('stays fail-closed (404/401) by default when inboundA2a is disabled', async () => {
    const hostDir = makeTmpDir('ag-s3-disabled-');
    const wsDir = makeTmpDir('ag-s3-ws-dis-');
    const kp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'host.local', dnsNames: ['localhost'], ips: ['127.0.0.1'] });
    const fake = createScriptedDriver(() => {});

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...kp, displayName: 'disabled-host' },
      policy: {
        ...createDefaultHostPolicy(kp.hostId),
        workspaces: [
          {
            id: 'ws-1',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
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
    });
    const addr = await server.start();
    const baseUrl = `https://127.0.0.1:${addr.port}`;

    try {
      assert.equal(daemon.getSignedHostCard().inboundA2a, undefined);
      const cardRes = await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`);
      assert.ok(cardRes.status === 401 || cardRes.status === 404);
      const rpcRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tasks/get', params: { id: 'x' } }),
      });
      assert.ok(rpcRes.status === 401 || rpcRes.status === 404);
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('enforces publicAgentCard auth, Bearer <= sandbox_auto hard clamp, tenant isolation, secret scrubbing, and rate limit', async () => {
    const hostDir = makeTmpDir('ag-s3-sec-');
    const wsDir = makeTmpDir('ag-s3-ws-sec-');
    writeFileSync(join(wsDir, 'app.ts'), 'export const x = 1;\n', 'utf8');

    const hostKp = generateEd25519KeyPair();
    const peerTurboKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'sec-host.local', dnsNames: ['localhost'], ips: ['127.0.0.1'] });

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
        workspaces: [
          {
            id: 'ws-main',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder'],
            maxAllowedMode: 'turbo',
            allowTurbo: true,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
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
            // Skill allows turbo, so we can verify Bearer is STILL hard-clamped to sandbox_auto!
            maxAllowedMode: 'turbo',
          },
        ],
      },
      inboundA2aEnv: testEnv,
    });
    const addr = await server.start();
    const baseUrl = `https://127.0.0.1:${addr.port}`;

    try {
      // 1. Signed HostCard advertises sanitized inboundA2a summary (no secrets/env var names)
      const hostCard = daemon.getSignedHostCard();
      assert.deepEqual(hostCard.inboundA2a, {
        enabled: true,
        skillCount: 1,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
      });
      assert.equal(JSON.stringify(hostCard).includes('A2A_CLIENT_A_TOKEN'), false);
      assert.equal(JSON.stringify(hostCard).includes(TOKEN_A), false);

      // 2. publicAgentCard: false -> unauth GET /.well-known/agent-card.json MUST return 401
      const unauthCard = await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`);
      assert.equal(unauthCard.status, 401);

      // Bad bearer token -> 401
      const badBearerCard = await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`, {
        headers: { authorization: 'Bearer wrong_token_value_1234' },
      });
      assert.equal(badBearerCard.status, 401);

      // Valid bearer token -> 200 valid A2aAgentCard with zero leaked paths/workspaceId/env vars
      const okCard = await rawHttpsRequest(`${baseUrl}/.well-known/agent-card.json`, {
        headers: { authorization: `Bearer ${TOKEN_A}` },
      });
      assert.equal(okCard.status, 200);
      const parsedCard = A2aAgentCardSchema.parse(okCard.json);
      assert.equal(parsedCard.supportedInterfaces[0].url, `${baseUrl}/a2a`);
      assert.equal(parsedCard.skills.length, 1);
      assert.equal(parsedCard.skills[0].id, 'code-review');
      assert.equal(okCard.text.includes('ws-main'), false);
      assert.equal(okCard.text.includes('A2A_CLIENT_A_TOKEN'), false);
      assert.equal(okCard.text.includes(wsDir), false);

      // 3. Bearer message/send -> HARD-CLAMPED to sandbox_auto (NEVER turbo!) + secret scrubbed!
      const sendBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 'rpc-1',
        method: 'message/send',
        params: {
          message: {
            kind: 'message',
            role: 'user',
            parts: [{ kind: 'text', text: 'Please review app.ts' }],
          },
        },
      });
      const sendRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_A}` },
        body: sendBody,
      });
      assert.equal(sendRes.status, 200);
      assert.equal(sendRes.json.result.status.state, 'completed');
      assert.equal(sendRes.json.result.metadata.effectiveMode, 'sandbox_auto');
      assert.equal(fake.createdSessions[0].effectiveMode, 'sandbox_auto');
      assert.equal(fake.createdSessions[0].sandbox, true);
      // Secret MUST be scrubbed from BOTH status text and base64 diff artifact!
      assert.equal(sendRes.text.includes(TOKEN_A), false);
      const diffB64 = sendRes.json.result.artifacts[0].parts[0].file.bytes;
      const decodedDiff = Buffer.from(diffB64, 'base64').toString('utf8');
      assert.equal(decodedDiff.includes(TOKEN_A), false);
      assert.ok(decodedDiff.includes('[REDACTED]'));

      const taskIdA = sendRes.json.result.id;

      // 4. Tenant Isolation: Actor B (TOKEN_B) MUST NOT read or cancel Actor A's task!
      const crossGet = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_B}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'rpc-cross-get',
          method: 'tasks/get',
          params: { id: taskIdA },
        }),
      });
      assert.equal(crossGet.status, 404);
      assert.equal(crossGet.json.error.code, -32001);

      // Actor A CAN read their own task
      const ownGet = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_A}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'rpc-own-get',
          method: 'tasks/get',
          params: { id: taskIdA },
        }),
      });
      assert.equal(ownGet.status, 200);
      assert.equal(ownGet.json.result.id, taskIdA);

      // 5. Fleet PoP trusted turbo peer CAN reach turbo when skill+workspace+host permit
      const fleetSendBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 'rpc-fleet-1',
        method: 'message/send',
        params: {
          metadata: { skillId: 'code-review' },
          message: {
            kind: 'message',
            role: 'user',
            parts: [{ kind: 'text', text: 'Fleet PoP turbo run' }],
          },
        },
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
        headers: popHeaders,
        body: fleetSendBody,
      });
      assert.equal(fleetRes.status, 200);
      assert.equal(fleetRes.json.result.metadata.effectiveMode, 'turbo');
      assert.equal(fake.createdSessions[1].effectiveMode, 'turbo');
      // P1-2: Host has allowUnsandboxedTurbo=false -> MUST still pass sandbox=true!
      assert.equal(fake.createdSessions[1].sandbox, true);

      // P2: Audit log MUST NOT leak host-local env var name A2A_CLIENT_A_TOKEN
      const auditTail = JSON.stringify(daemon.auditLog.readTail(50));
      assert.equal(auditTail.includes('A2A_CLIENT_A_TOKEN'), false);
      assert.equal(auditTail.includes(TOKEN_A), false);

      // 6. Rate limiting per actor (rateLimitPerHour=4 for Actor A: already used 2 on /a2a -> 2 more allowed, 5th returns 429)
      for (let i = 0; i < 2; i += 1) {
        const r = await rawHttpsRequest(`${baseUrl}/a2a`, {
          method: 'POST',
          headers: { authorization: `Bearer ${TOKEN_A}` },
          body: JSON.stringify({ jsonrpc: '2.0', id: `rl-${i}`, method: 'tasks/get', params: { id: taskIdA } }),
        });
        assert.equal(r.status, 200);
      }
      const rateLimited = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN_A}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'rl-over', method: 'tasks/get', params: { id: taskIdA } }),
      });
      assert.equal(rateLimited.status, 429);
      assert.equal(rateLimited.json.error.code, -32029);
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('strictly separates host tool_permission (never external input-required) from agent elicitation (bridged cleanly) and supports host a2a-card CLI', async () => {
    const hostDir = makeTmpDir('ag-s3-perm-');
    const wsDir = makeTmpDir('ag-s3-ws-perm-');
    const hostKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'perm-host.local', dnsNames: ['localhost'], ips: ['127.0.0.1'] });
    const TOKEN = 'a2a_perm_boundary_secret_1234';

    let step = 0;
    const fake = createScriptedDriver(({ opts, emitEvent, emitPerm, registerPermHandler }) => {
      step += 1;
      if (step === 1) {
        // First turn emits a HOST tool_permission (must NEVER become A2A input-required!)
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
      } else {
        // Second turn emits a genuine agent elicitation (bridges to A2A input-required!)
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
      }
    });

    const daemon = new HostDaemon({
      dataDir: hostDir,
      identity: { ...hostKp, displayName: 'perm-host' },
      policy: {
        ...createDefaultHostPolicy(hostKp.hostId),
        maxAllowedMode: 'bridged',
        workspaces: [
          {
            id: 'ws-p',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder'],
            maxAllowedMode: 'bridged',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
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
      // 1. Start turn 1 via message/send in background — it hits tool_permission and MUST stay 'working' (NOT input-required!)
      const send1Promise = rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 't1',
          method: 'message/send',
          params: {
            message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: 'run build' }] },
          },
        }),
      });

      // Wait for ApprovalQueue to hold the tool_permission
      let pending = [];
      for (let i = 0; i < 40; i += 1) {
        pending = daemon.approvalQueue.listPending();
        if (pending.length > 0) break;
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(pending.length, 1);
      assert.equal(pending[0].kind, 'tool_permission');

      // Direct call to resolveInboundA2aElicitation MUST refuse tool_permission fail-closed!
      await assert.rejects(
        () => daemon.resolveInboundA2aElicitation(pending[0].sessionId, 'approve me!', 'a2a-bearer:A2A_PERM_TOKEN'),
        /FORBIDDEN:.*tool_permission/i,
      );

      // Also ApprovalQueue.resolveElicitation itself refuses tool_permission!
      await assert.rejects(
        () => daemon.approvalQueue.resolveElicitation(pending[0].approvalId, pending[0].sessionId, 'bypass'),
        /FORBIDDEN:.*tool_permission/i,
      );

      // Operator cancels pending approvals so turn 1 finishes cleanly
      await daemon.approvalQueue.cancelForSession(pending[0].sessionId, 'operator denied');
      const send1Res = await send1Promise;
      assert.equal(send1Res.status, 200);
      assert.equal(send1Res.json.result.status.state, 'completed');

      // 2. Turn 2 emits genuine `elicitation` -> bridges to `input-required` -> follow-up completes!
      const send2Res = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 't2',
          method: 'message/send',
          params: {
            message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: 'configure deploy' }] },
          },
        }),
      });
      assert.equal(send2Res.status, 200);
      assert.equal(send2Res.json.result.status.state, 'input-required');
      const taskId2 = send2Res.json.result.id;

      const followUpRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 't2-reply',
          method: 'message/send',
          params: {
            message: {
              kind: 'message',
              role: 'user',
              taskId: taskId2,
              parts: [{ kind: 'text', text: 'staging' }],
            },
          },
        }),
      });
      assert.equal(followUpRes.status, 200);
      assert.equal(followUpRes.json.result.status.state, 'completed');
      assert.ok(followUpRes.json.result.status.message.parts[0].text.includes('Got answer: staging'));

      // 3. Read-only `a2a-card --json` CLI command returns sanitized AgentCard
      const cliDir = makeTmpDir('ag-s3-cli-');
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
      assert.equal(cliJson.agentCard.skills[0].id, 'demo-skill');
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });

  it('prevents Stage 3 QA P0/P1 regressions: disposes completed sessions, frees slots on SSE abort, supports maxConcurrentSessions=0, and hides internal paths in errors', async () => {
    const hostDir = makeTmpDir('ag-s3-qa-');
    const wsDir = makeTmpDir('ag-s3-ws-qa-');
    const hostKp = generateEd25519KeyPair();
    const tls = generateSelfSignedTlsCert({ commonName: 'qa-host.local', dnsNames: ['localhost'], ips: ['127.0.0.1'] });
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
        // P1-5: 0 === unlimited on unrestrictedTurbo hosts!
        maxConcurrentSessions: 0,
        maxAllowedMode: 'sandbox_auto',
        workspaces: [
          {
            id: 'ws-secret-internal',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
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
      // 1. P0-1 + P1-5: 6 serial completed tasks on maxConcurrentSessions=0 MUST succeed AND dispose every session!
      for (let i = 0; i < 6; i += 1) {
        const r = await rawHttpsRequest(`${baseUrl}/a2a`, {
          method: 'POST',
          headers: { authorization: `Bearer ${TOKEN}` },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: `ser-${i}`,
            method: 'message/send',
            params: {
              metadata: { skillId: 'fast-skill' },
              message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: `run ${i}` }] },
            },
          }),
        });
        assert.equal(r.status, 200);
        assert.equal(r.json.result.status.state, 'completed');
      }
      // Give microtasks a tick for async disposeInboundA2aSession
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(fake.disposedSessions.length, 6);
      assert.equal(daemon.getSignedHostCard().activeSessions, 0);

      // 2. P1-6: Broken skill error MUST NOT leak internal workspaceId or filesystem paths
      const errRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'err-1',
          method: 'message/send',
          params: {
            metadata: { skillId: 'broken-skill' },
            message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: 'boom' }] },
          },
        }),
      });
      assert.equal(errRes.status, 500);
      assert.equal(errRes.text.includes('ws-does-not-exist-internal'), false);
      assert.equal(errRes.text.includes(wsDir), false);

      // 3. P0-2: 4 aborted message/stream connections on maxConcurrentTasks=2 MUST free slots cleanly!
      slowMode = true;
      for (let i = 0; i < 4; i += 1) {
        await new Promise((resolve) => {
          const u = new URL(`${baseUrl}/a2a`);
          const bodyStr = JSON.stringify({
            jsonrpc: '2.0',
            id: `abort-${i}`,
            method: 'message/stream',
            params: {
              metadata: { skillId: 'fast-skill' },
              message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: `stream ${i}` }] },
            },
          });
          const req = https.request(
            {
              hostname: u.hostname,
              port: Number(u.port),
              path: u.pathname,
              method: 'POST',
              headers: {
                authorization: `Bearer ${TOKEN}`,
                'content-type': 'application/json',
                'content-length': String(Buffer.byteLength(bodyStr, 'utf8')),
              },
              rejectUnauthorized: false,
              agent: false,
              minVersion: 'TLSv1.3',
            },
            (res) => {
              res.once('data', () => {
                req.destroy();
                resolve();
              });
            },
          );
          req.on('error', () => resolve());
          req.write(bodyStr);
          req.end();
        });
        await new Promise((r) => setTimeout(r, 40));
      }

      // Subsequent normal task MUST still succeed (zero leaked concurrency slots!)
      slowMode = false;
      const afterAborts = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'after-aborts',
          method: 'message/send',
          params: {
            metadata: { skillId: 'fast-skill' },
            message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: 'still healthy' }] },
          },
        }),
      });
      assert.equal(afterAborts.status, 200);
      assert.equal(afterAborts.json.result.status.state, 'completed');

      // 4. P1-3: Arbitrary X-AG-Peer-Id on bearer-only host rejected pre-body with 401
      const fakePeerRes = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { 'x-ag-peer-id': 'deadbeefdeadbeef' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'spoof', method: 'tasks/get', params: { id: 'x' } }),
      });
      assert.equal(fakePeerRes.status, 401);

      // 5. P1-NEW: Early client disconnect DURING delayed async createSession MUST finalize & dispose cleanly!
      const origCreate = fake.driver.createSession.bind(fake.driver);
      fake.driver.createSession = async (opts) => {
        await new Promise((r) => setTimeout(r, 80));
        return origCreate(opts);
      };
      try {
        for (let i = 0; i < 3; i += 1) {
          await new Promise((resolve) => {
            const u = new URL(`${baseUrl}/a2a`);
            const bodyStr = JSON.stringify({
              jsonrpc: '2.0',
              id: `early-abort-${i}`,
              method: 'message/stream',
              params: {
                metadata: { skillId: 'fast-skill' },
                message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: `early ${i}` }] },
              },
            });
            const req = https.request(
              {
                hostname: u.hostname,
                port: Number(u.port),
                path: u.pathname,
                method: 'POST',
                headers: {
                  authorization: `Bearer ${TOKEN}`,
                  'content-type': 'application/json',
                  'content-length': String(Buffer.byteLength(bodyStr, 'utf8')),
                },
                rejectUnauthorized: false,
                agent: false,
                minVersion: 'TLSv1.3',
              },
              () => resolve(),
            );
            req.on('error', () => resolve());
            req.write(bodyStr);
            req.end();
            setTimeout(() => {
              req.destroy();
              resolve();
            }, 20);
          });
        }
        await new Promise((r) => setTimeout(r, 200));
      } finally {
        fake.driver.createSession = origCreate;
      }

      const afterEarlyAborts = await rawHttpsRequest(`${baseUrl}/a2a`, {
        method: 'POST',
        headers: { authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 'after-early-aborts',
          method: 'message/send',
          params: {
            metadata: { skillId: 'fast-skill' },
            message: { kind: 'message', role: 'user', parts: [{ kind: 'text', text: 'healthy after early aborts' }] },
          },
        }),
      });
      assert.equal(afterEarlyAborts.status, 200);
      assert.equal(afterEarlyAborts.json.result.status.state, 'completed');
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(daemon.getSignedHostCard().activeSessions, 0);
    } finally {
      await server.stop();
      await daemon.stop();
    }
  });
});
