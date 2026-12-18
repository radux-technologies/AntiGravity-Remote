import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';

import {
  generateEd25519KeyPair,
  generateSelfSignedTlsCert,
} from '../../packages/protocol/dist/index.js';
import { A2aV1Driver } from '../../packages/drivers/dist/index.js';
import {
  computeCertFingerprintSha256,
  createDefaultHostPolicy,
  createHostHttpsServer,
  HostDaemon,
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

/**
 * Pure-Node-26 TLS 1.3 `fetchImpl` pinned to a test server's self-signed certificate
 * (avoids mutating global NODE_TLS_REJECT_UNAUTHORIZED while verifying real TLS 1.3).
 */
function createPinnedHttpsFetch(expectedFingerprintSha256) {
  return async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.toString());
    const method = (init.method ?? 'GET').toUpperCase();
    const headers = {};
    if (init.headers) {
      new Headers(init.headers).forEach((v, k) => {
        headers[k] = v;
      });
    }
    const bodyBuf =
      init.body === undefined || init.body === null
        ? undefined
        : typeof init.body === 'string'
          ? Buffer.from(init.body, 'utf8')
          : init.body instanceof Uint8Array
            ? Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength)
            : init.body instanceof ArrayBuffer
              ? Buffer.from(init.body)
              : Buffer.from(String(init.body), 'utf8');
    if (bodyBuf !== undefined && !headers['content-length']) {
      headers['content-length'] = String(bodyBuf.byteLength);
    }

    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: url.hostname,
          port: Number(url.port || 443),
          path: `${url.pathname}${url.search}`,
          method,
          headers,
          rejectUnauthorized: false,
          agent: false,
          minVersion: 'TLSv1.3',
        },
        (res) => {
          const peerCert = res.socket?.getPeerCertificate?.(true);
          const actualFp = peerCert?.fingerprint256
            ? peerCert.fingerprint256.replace(/:/g, '').toLowerCase()
            : '';
          if (actualFp !== expectedFingerprintSha256) {
            res.destroy();
            reject(new Error(`Pinned TLS mismatch: ${actualFp} !== ${expectedFingerprintSha256}`));
            return;
          }
          const respHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) {
              for (const item of v) respHeaders.append(k, item);
            } else if (v !== undefined) {
              respHeaders.set(k, v);
            }
          }
          const webStream = Readable.toWeb(res);
          resolve(
            new Response(webStream, {
              status: res.statusCode ?? 200,
              headers: respHeaders,
            }),
          );
        },
      );

      if (init.signal) {
        const onAbort = () => {
          req.destroy(init.signal.reason ?? new DOMException('Aborted', 'AbortError'));
        };
        if (init.signal.aborted) {
          onAbort();
          return;
        }
        init.signal.addEventListener('abort', onAbort, { once: true });
      }
      req.on('error', reject);
      if (bodyBuf !== undefined) req.write(bodyBuf);
      req.end();
    });
  };
}

function createInteropBackendDriver() {
  const eventListeners = new Set();
  const permListeners = new Set();
  const pendingPerms = new Map();
  const activeTurns = new Map();
  let turnIndex = 0;

  const emitEvent = (ev) => {
    for (const fn of eventListeners) fn(ev);
  };
  const emitPerm = (p) => {
    for (const fn of permListeners) fn(p);
  };

  return {
    driver: {
      kind: 'agy-acp',
      async start() {},
      async stop() {},
      async healthCheck() {
        return { ok: true, version: '1.0.0', capabilities: ['cancel', 'diffs', 'sandbox'] };
      },
      getDescriptor() {
        return { kind: 'agy-acp', version: '1.0.0', available: true, capabilities: ['cancel', 'diffs', 'sandbox'] };
      },
      async createSession(opts) {
        return {
          driverSessionId: `backend-${opts.sessionId}`,
          supportedModes: ['bridged', 'sandbox_auto'],
          supportsSteer: false,
          supportsFork: false,
        };
      },
      async resumeSession() {
        throw new Error('unused');
      },
      async sendPrompt(opts) {
        activeTurns.set(opts.driverSessionId, opts.turnId);
        turnIndex += 1;
        const currentTurn = turnIndex;
        queueMicrotask(() => {
          if (currentTurn === 1) {
            emitEvent({
              type: 'turn.delta',
              driverSessionId: opts.driverSessionId,
              turnId: opts.turnId,
              text: 'Analyzing repository... ',
              timestamp: new Date().toISOString(),
            });
            const promptId = `elic-${opts.turnId}`;
            pendingPerms.set(promptId, (resp) => {
              emitEvent({
                type: 'turn.delta',
                driverSessionId: opts.driverSessionId,
                turnId: opts.turnId,
                text: `Applying change (${resp.answerText})!`,
                timestamp: new Date().toISOString(),
              });
              emitEvent({
                type: 'turn.diff',
                driverSessionId: opts.driverSessionId,
                turnId: opts.turnId,
                path: 'src/index.ts',
                diff: '--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1 +1 @@\n-export const v = 1;\n+export const v = 2;\n',
                timestamp: new Date().toISOString(),
              });
              emitEvent({
                type: 'turn.completed',
                driverSessionId: opts.driverSessionId,
                turnId: opts.turnId,
                text: `Analyzing repository... Applying change (${resp.answerText})!`,
                modifiedFiles: ['src/index.ts'],
                timestamp: new Date().toISOString(),
              });
            });
            emitPerm({
              promptId,
              driverSessionId: opts.driverSessionId,
              turnId: opts.turnId,
              kind: 'elicitation',
              sourceAgent: 'primary',
              toolSummary: 'Confirm version bump to v2?',
              argumentsPreview: 'Reply with confirmation',
              options: [{ optionId: 'confirm', label: 'Confirm', kind: 'allow_once' }],
            });
          } else {
            // Turn 2: slow streaming turn that will be canceled via A2A tasks/cancel!
            emitEvent({
              type: 'turn.delta',
              driverSessionId: opts.driverSessionId,
              turnId: opts.turnId,
              text: 'Long running scan started...',
              timestamp: new Date().toISOString(),
            });
          }
        });
        return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
      },
      async cancelTurn(driverSessionId, reason) {
        const turnId = activeTurns.get(driverSessionId) ?? 'unknown';
        emitEvent({
          type: 'turn.cancelled',
          driverSessionId,
          turnId,
          reason: reason ?? 'cancelled',
          timestamp: new Date().toISOString(),
        });
      },
      async disposeSession() {},
      async respondPermission(promptId, response) {
        const handler = pendingPerms.get(promptId);
        pendingPerms.delete(promptId);
        if (handler) handler(response);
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

async function waitFor(predicate, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for interop condition.`);
}

describe('Stage 3 E2E Self-Interop: Outbound A2aV1Driver <-> Inbound A2A v1.0 HostHttpsServer (TLS 1.3)', () => {
  it('completes discovery, SSE streaming, elicitation input-required roundtrip, text/x-diff artifact, and tasks/cancel', async () => {
    const hostBDir = makeTmpDir('ag-s3-interop-b-');
    const wsB = makeTmpDir('ag-s3-interop-ws-');
    writeFileSync(join(wsB, 'index.ts'), 'export const v = 1;\n', 'utf8');

    const hostBKp = generateEd25519KeyPair();
    const tlsB = generateSelfSignedTlsCert({
      commonName: 'host-b.local',
      dnsNames: ['localhost'],
      ips: ['127.0.0.1'],
    });
    const fpB = computeCertFingerprintSha256(tlsB.certPem);
    const SHARED_TOKEN = 'interop_bearer_token_9988776655';

    const backend = createInteropBackendDriver();
    const daemonB = new HostDaemon({
      dataDir: hostBDir,
      identity: { ...hostBKp, displayName: 'host-b-a2a' },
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
      },
      driver: backend.driver,
      enableLocalAttachIpc: false,
    });
    await daemonB.start();

    const httpsB = createHostHttpsServer({
      daemon: daemonB,
      host: '127.0.0.1',
      port: 0,
      cert: tlsB.certPem,
      key: tlsB.keyPem,
      tlsMode: 'pinned-pop',
      inboundA2a: {
        enabled: true,
        publicAgentCard: false,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bearerTokenEnvVars: ['HOST_B_INBOUND_A2A_TOKEN'],
        maxConcurrentTasks: 4,
        rateLimitPerHour: 120,
        skills: [
          {
            id: 'refactor',
            name: 'Refactor Assistant',
            description: 'Performs scoped refactoring with diffs.',
            tags: ['refactor'],
            workspaceId: 'ws-b',
            isolationMode: 'folder',
            maxAllowedMode: 'sandbox_auto',
          },
        ],
      },
      inboundA2aEnv: { HOST_B_INBOUND_A2A_TOKEN: SHARED_TOKEN },
    });
    const addrB = await httpsB.start();
    const urlB = `https://127.0.0.1:${addrB.port}`;

    // Outbound A2aV1Driver (Host A) pointing at Host B's Inbound A2A v1.0 server over TLS 1.3
    const driverA = new A2aV1Driver({
      targets: [
        {
          id: 'host-b-refactor',
          label: 'Host B Refactor Agent',
          baseUrl: urlB,
          authEnvVar: 'OUTBOUND_HOST_B_TOKEN',
          timeoutMs: 10_000,
        },
      ],
      env: { OUTBOUND_HOST_B_TOKEN: SHARED_TOKEN },
      fetchImpl: createPinnedHttpsFetch(fpB),
    });

    const events = [];
    const perms = [];
    driverA.onEvent((ev) => events.push(ev));
    driverA.onPermissionRequest((p) => perms.push(p));

    try {
      await driverA.start();

      // 1. Discovery via GET /.well-known/agent-card.json
      const health = await driverA.healthCheck();
      assert.equal(health.ok, true);
      assert.equal(health.profiles?.length, 1);
      assert.equal(health.profiles[0].id, 'host-b-refactor');

      // 2. HostCard advertises inboundA2a summary
      const cardB = daemonB.getSignedHostCard();
      assert.deepEqual(cardB.inboundA2a, {
        enabled: true,
        skillCount: 1,
        authModes: ['fleet_pop_mtls', 'bearer_token'],
        bindings: ['JSONRPC', 'HTTP+JSON'],
      });

      // 3. Create session & run streaming turn 1 (SSE -> elicitation input-required -> diff artifact -> completed)
      const created = await driverA.createSession({
        sessionId: 'client-sess-1',
        cwd: wsB,
        isolationMode: 'folder',
        effectiveMode: 'sandbox_auto',
        sandbox: true,
        driverProfile: 'host-b-refactor',
      });

      await driverA.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-1',
        prompt: 'Bump version to v2',
      });

      // Wait for elicitation prompt bridged via A2A `input-required`
      await waitFor(() => perms.length === 1 || events.some((e) => e.type === 'turn.failed'));
      const earlyFail = events.find((e) => e.type === 'turn.failed');
      assert.equal(earlyFail, undefined, `Unexpected turn.failed: ${JSON.stringify(earlyFail)} events=${JSON.stringify(events)}`);
      assert.equal(perms[0].kind, 'elicitation');
      assert.ok(
        (perms[0].argumentsPreview || perms[0].toolSummary).includes('Confirm version bump to v2?'),
      );

      // Answer elicitation -> triggers follow-up message/stream -> text/x-diff artifact + completed!
      await driverA.respondPermission(perms[0].promptId, {
        outcome: 'allow',
        answerText: 'yes-v2',
      });

      await waitFor(() => events.some((e) => e.type === 'turn.completed' && e.turnId === 'turn-1'));
      const diffEv = events.find((e) => e.type === 'turn.diff' && e.turnId === 'turn-1');
      assert.ok(diffEv, 'Expected turn.diff parsed from A2A text/x-diff artifact-update');
      assert.equal(diffEv.path, 'src/index.ts');
      assert.ok(diffEv.diff.includes('export const v = 2;'));

      const completedEv = events.find((e) => e.type === 'turn.completed' && e.turnId === 'turn-1');
      assert.ok(completedEv.text.includes('Analyzing repository...'));
      assert.ok(completedEv.text.includes('Applying change (yes-v2)!'));

      // 4. Turn 2: Start slow streaming turn and cancel via A2A tasks/cancel!
      await driverA.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-2',
        prompt: 'Start long scan',
      });

      await waitFor(() =>
        events.some((e) => e.type === 'turn.delta' && e.turnId === 'turn-2'),
      );

      await driverA.cancelTurn(created.driverSessionId, 'turn-2', 'User aborted scan');
      await waitFor(() =>
        events.some((e) => e.type === 'turn.cancelled' && e.turnId === 'turn-2'),
      );
    } finally {
      await driverA.stop();
      await httpsB.stop();
      await daemonB.stop();
    }
  });
});
