import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';

import {
  assertSameOriginAgentCardInterfaces,
  filterSafeAgentCardInterfaces,
  createGuardedA2aFetch,
  generateEd25519KeyPair,
  generateSelfSignedTlsCert,
  verifyHttpPopHeaders,
} from '../../packages/protocol/dist/index.js';
import {
  A2A_DRIVER_CAPABILITIES,
  A2aV1Driver,
  buildA2aOutboundParts,
  MAX_AGENT_CARD_BYTES,
  readBoundedResponseText,
  validateA2aTargetUrl,
  verifyA2aSameOrigin,
} from '../../packages/drivers/dist/a2a-v1-driver.js';

// ---------------------------------------------------------------------------
// Helpers: Strict A2A v1.0 Mock HTTP/SSE Server, Wire Builders & Waiters
// ---------------------------------------------------------------------------

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function writeSseFrame(res, payload) {
  res.write(`data: ${JSON.stringify(payload)}\n\n`);
}

function assertV1VersionHeader(req) {
  assert.equal(req.headers['a2a-version'], '1.0', `Expected A2A-Version: 1.0 on ${req.method} ${req.url}`);
}

function agentMessage(textOrParts, extra = {}) {
  const parts = typeof textOrParts === 'string' ? [{ text: textOrParts }] : textOrParts;
  return {
    messageId: randomUUID(),
    role: 'ROLE_AGENT',
    parts,
    ...extra,
  };
}

function createAgentCard(baseUrl, overrides = {}) {
  return {
    name: 'Mock A2A Agent',
    description: 'Local test A2A v1.0 server',
    version: '1.0.0',
    supportedInterfaces: [
      {
        url: `${baseUrl}/a2a/rpc`,
        protocolBinding: 'JSONRPC',
        protocolVersion: '1.0',
      },
    ],
    defaultInputModes: ['text/plain'],
    defaultOutputModes: ['text/plain', 'text/x-diff'],
    skills: [
      {
        id: 'patch-code',
        name: 'Patch Code',
        description: 'Produces unified diffs',
        tags: ['code'],
      },
    ],
    capabilities: {
      streaming: true,
      pushNotifications: false,
      extendedAgentCard: false,
    },
    ...overrides,
  };
}

async function startMockServer(handler) {
  const server = createServer((req, res) => {
    void Promise.resolve(handler(req, res)).catch((err) => {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader('Content-Type', 'text/plain');
      }
      if (!res.writableEnded) {
        res.end(err instanceof Error ? err.message : String(err));
      }
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    server,
    port,
    baseUrl,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

async function startMockHttpsServer(tlsOpts, handler) {
  const server = createHttpsServer(
    {
      cert: tlsOpts.certPem,
      key: tlsOpts.keyPem,
      minVersion: 'TLSv1.3',
    },
    (req, res) => {
      void Promise.resolve(handler(req, res)).catch((err) => {
        if (!res.headersSent) {
          res.statusCode = 500;
          res.setHeader('Content-Type', 'text/plain');
        }
        if (!res.writableEnded) {
          res.end(err instanceof Error ? err.message : String(err));
        }
      });
    },
  );

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `https://127.0.0.1:${port}`;

  return {
    server,
    port,
    baseUrl,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

function waitForCondition(predicate, timeoutMs = 5_000, label = 'condition') {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      try {
        const result = predicate();
        if (result) {
          clearInterval(timer);
          resolve(result);
          return;
        }
        if (Date.now() - start > timeoutMs) {
          clearInterval(timer);
          reject(new Error(`Timed out after ${timeoutMs}ms waiting for ${label}.`));
        }
      } catch (err) {
        clearInterval(timer);
        reject(err);
      }
    }, 10);
    timer.unref();
  });
}

function makeSessionOpts(overrides = {}) {
  return {
    sessionId: 'sess-test-1',
    cwd: process.cwd(),
    isolationMode: 'none',
    effectiveMode: 'bridged',
    sandbox: true,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Test Suite
// ---------------------------------------------------------------------------

describe('A2aV1Driver — Strict A2A v1.0 Discovery, Streaming, Auth, Parts & SSRF Security', () => {
  const serversToClose = [];

  after(async () => {
    for (const s of serversToClose) {
      await s.close();
    }
    serversToClose.length = 0;
  });

  async function trackServer(handler) {
    const srv = await startMockServer(handler);
    serversToClose.push(srv);
    return srv;
  }

  async function trackHttpsServer(tlsOpts, handler) {
    const srv = await startMockHttpsServer(tlsOpts, handler);
    serversToClose.push(srv);
    return srv;
  }

  it('reports honest capabilities (cancel, diffs only) and unhealthy state when no targets are configured', async () => {
    const driver = new A2aV1Driver({ targets: [] });
    assert.equal(driver.kind, 'a2a-v1.0');
    assert.deepEqual([...driver.capabilities], ['cancel', 'diffs']);
    assert.deepEqual([...A2A_DRIVER_CAPABILITIES], ['cancel', 'diffs']);
    assert.equal(driver.capabilities.includes('sandbox'), false);
    assert.equal(driver.capabilities.includes('fork'), false);

    const health = await driver.healthCheck();
    assert.equal(health.ok, false);
    assert.deepEqual(health.capabilities, ['cancel', 'diffs']);
    assert.deepEqual(health.profiles, []);

    const desc = driver.getDescriptor();
    assert.equal(desc.kind, 'a2a-v1.0');
    assert.equal(desc.available, false);
    assert.deepEqual(desc.capabilities, ['cancel', 'diffs']);
    assert.deepEqual(desc.profiles, []);

    await assert.rejects(
      () => driver.createSession(makeSessionOpts()),
      /No A2A v1\.0 targets are configured/i,
    );
  });

  it('discovers /.well-known/agent-card.json with A2A-Version: 1.0, sends auth header, caches card, and reports healthCheck() profiles', async () => {
    let cardFetchCount = 0;
    let seenAuthHeader = null;
    const secretToken = 'a2a-discovery-secret-4242';

    const srv = await trackServer((req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        cardFetchCount += 1;
        seenAuthHeader = req.headers.authorization ?? null;
        if (seenAuthHeader !== `Bearer ${secretToken}`) {
          res.statusCode = 401;
          res.end('Unauthorized');
          return;
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }
      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'research-agent',
          label: 'Research A2A Agent',
          baseUrl: srv.baseUrl,
          authEnvVar: 'RESEARCH_A2A_TOKEN',
          allowHttpLocalhost: true,
        },
        {
          id: 'offline-agent',
          label: 'Offline A2A Agent',
          baseUrl: 'http://127.0.0.1:1',
          allowHttpLocalhost: true,
          timeoutMs: 300,
        },
      ],
      env: { RESEARCH_A2A_TOKEN: secretToken },
      driverVersion: '2.0.0-test',
    });

    const health = await driver.healthCheck();
    assert.equal(health.ok, true);
    assert.equal(health.version, '2.0.0-test');
    assert.deepEqual(health.capabilities, ['cancel', 'diffs']);
    assert.deepEqual(health.profiles, [
      { id: 'research-agent', label: 'Research A2A Agent', backend: 'a2a-v1.0' },
      { id: 'offline-agent', label: 'Offline A2A Agent', backend: 'a2a-v1.0' },
    ]);
    assert.equal(seenAuthHeader, `Bearer ${secretToken}`);
    assert.equal(cardFetchCount, 1);
    assert.equal(health.details?.includes(secretToken), false);

    // Omitting driverProfile with multiple targets must fail closed
    await assert.rejects(
      () => driver.createSession(makeSessionOpts()),
      /Multiple A2A targets are configured/i,
    );

    // Forking must be rejected honestly
    await assert.rejects(
      () =>
        driver.createSession(
          makeSessionOpts({ driverProfile: 'research-agent', forkFromDriverSessionId: 'parent-1' }),
        ),
      /does not support session forking/i,
    );

    // Creating a session for the healthy profile reuses cached AgentCard (still 1 fetch)
    const created = await driver.createSession(makeSessionOpts({ driverProfile: 'research-agent' }));
    assert.match(created.driverSessionId, /^a2a:research-agent:/);
    assert.equal(created.supportsSteer, false);
    assert.equal(created.supportsFork, false);
    assert.equal(cardFetchCount, 1);

    await driver.stop();
  });

  it('supports cardCacheTtlMs cache hit, expiry refresh, forceRefresh: true, and invalidateDiscoveryCache', async () => {
    let fetchCount = 0;
    const srv = await trackServer((req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        fetchCount += 1;
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'ttl-agent',
          label: 'TTL Agent',
          baseUrl: srv.baseUrl,
          allowHttpLocalhost: true,
          cardCacheTtlMs: 80,
        },
      ],
    });

    // Initial discovery
    const h1 = await driver.healthCheck();
    assert.equal(h1.ok, true);
    assert.equal(fetchCount, 1);

    // Immediate cache hit
    const h2 = await driver.healthCheck();
    assert.equal(h2.ok, true);
    assert.equal(fetchCount, 1);

    // Wait past TTL expiry -> refreshes
    await new Promise((r) => setTimeout(r, 120));
    const h3 = await driver.healthCheck();
    assert.equal(h3.ok, true);
    assert.equal(fetchCount, 2);

    // forceRefresh: true bypasses TTL
    const h4 = await driver.healthCheck({ forceRefresh: true });
    assert.equal(h4.ok, true);
    assert.equal(fetchCount, 3);

    // invalidateDiscoveryCache(targetId) forces next fetch
    driver.invalidateDiscoveryCache('ttl-agent');
    await driver.createSession(makeSessionOpts({ sessionId: 's-ttl-1' }));
    assert.equal(fetchCount, 4);

    // invalidateDiscoveryCache() (all) forces next fetch
    driver.invalidateDiscoveryCache();
    await driver.createSession(makeSessionOpts({ sessionId: 's-ttl-2' }));
    assert.equal(fetchCount, 5);

    await driver.stop();
  });

  it('executes full SendStreamingMessage SSE lifecycle: WORKING -> INPUT_REQUIRED -> respondPermission -> raw diff Artifact -> COMPLETED', async () => {
    const receivedRpcCalls = [];
    const sampleDiff = [
      '--- a/src/example.ts',
      '+++ b/src/example.ts',
      '@@ -1,2 +1,2 @@',
      '-export const value = 1;',
      '+export const value = 2;',
      '',
    ].join('\n');
    const diffBase64 = Buffer.from(sampleDiff, 'utf8').toString('base64');

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const raw = await readRequestBody(req);
        const rpc = JSON.parse(raw);
        receivedRpcCalls.push(rpc);
        assert.equal(rpc.jsonrpc, '2.0');
        assert.equal(rpc.method, 'SendStreamingMessage');

        const msg = rpc.params.message;
        assert.equal(msg.role, 'ROLE_USER');
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache');

        if (!msg.taskId) {
          // Turn phase 1: initial task + working -> input-required
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              task: {
                id: 'task-sse-100',
                contextId: msg.contextId,
                status: { state: 'TASK_STATE_SUBMITTED' },
              },
            },
          });

          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'task-sse-100',
                contextId: msg.contextId,
                status: {
                  state: 'TASK_STATE_WORKING',
                  message: agentMessage('Inspecting files...\n'),
                },
              },
            },
          });

          // Split SSE frame across chunks deliberately to exercise incremental SSE parsing
          const inputReqFrame = JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'task-sse-100',
                contextId: msg.contextId,
                status: {
                  state: 'TASK_STATE_INPUT_REQUIRED',
                  message: agentMessage('Approve updating src/example.ts?'),
                },
              },
            },
          });
          res.write(`data: ${inputReqFrame.slice(0, 45)}`);
          await new Promise((r) => setTimeout(r, 15));
          res.end(`${inputReqFrame.slice(45)}\n\n`);
          return;
        }

        // Turn phase 2: follow-up on same taskId/contextId -> working -> Artifact (raw diff + text summary) -> completed
        assert.equal(msg.taskId, 'task-sse-100');
        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            statusUpdate: {
              taskId: 'task-sse-100',
              contextId: msg.contextId,
              status: {
                state: 'TASK_STATE_WORKING',
                message: agentMessage('Applying approved change...\n'),
              },
            },
          },
        });

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            artifactUpdate: {
              taskId: 'task-sse-100',
              contextId: msg.contextId,
              artifact: {
                artifactId: 'art-diff-1',
                name: 'example.diff',
                parts: [
                  {
                    raw: diffBase64,
                    filename: 'src/example.ts',
                    mediaType: 'text/x-diff',
                  },
                ],
              },
              lastChunk: true,
            },
          },
        });

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            artifactUpdate: {
              taskId: 'task-sse-100',
              contextId: msg.contextId,
              artifact: {
                artifactId: 'art-summary-1',
                name: 'summary.txt',
                parts: [{ text: 'Patch verified cleanly.' }],
              },
              lastChunk: true,
            },
          },
        });

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            statusUpdate: {
              taskId: 'task-sse-100',
              contextId: msg.contextId,
              status: {
                state: 'TASK_STATE_COMPLETED',
              },
            },
          },
        });
        res.end();
        return;
      }

      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'coder',
          label: 'Coder A2A',
          baseUrl: srv.baseUrl,
          allowHttpLocalhost: true,
        },
      ],
    });

    const events = [];
    const prompts = [];
    driver.onEvent((ev) => events.push(ev));
    driver.onPermissionRequest((p) => prompts.push(p));

    await driver.start();
    const { driverSessionId } = await driver.createSession(makeSessionOpts());

    const sendRes = await driver.sendPrompt({
      driverSessionId,
      turnId: 'turn-1',
      prompt: 'Update value in src/example.ts to 2',
    });
    assert.equal(sendRes.status, 'sent');
    assert.equal(sendRes.turnId, 'turn-1');

    const prompt = await waitForCondition(() => prompts[0], 5_000, 'elicitation prompt');
    assert.equal(prompt.kind, 'elicitation');
    assert.equal(prompt.sourceAgent, 'primary');
    assert.equal(prompt.toolName, 'a2a.input_required');
    assert.equal(prompt.driverSessionId, driverSessionId);
    assert.equal(prompt.turnId, 'turn-1');
    assert.match(prompt.argumentsPreview, /Approve updating src\/example\.ts\?/);
    assert.ok(prompt.options.some((o) => o.kind === 'allow_once'));
    assert.ok(prompt.options.some((o) => o.kind === 'custom_answer'));
    assert.ok(prompt.options.some((o) => o.kind === 'reject_once'));

    await driver.respondPermission(prompt.promptId, {
      outcome: 'allow',
      optionId: 'custom_answer',
      answerText: 'Yes, proceed with src/example.ts',
    });

    const completed = await waitForCondition(
      () => events.find((e) => e.type === 'turn.completed'),
      5_000,
      'turn.completed event',
    );

    assert.equal(receivedRpcCalls.length, 2);
    const firstMsg = receivedRpcCalls[0].params.message;
    const secondMsg = receivedRpcCalls[1].params.message;
    assert.equal(secondMsg.taskId, 'task-sse-100');
    assert.equal(secondMsg.contextId, firstMsg.contextId);
    assert.equal(secondMsg.parts[0].text, 'Yes, proceed with src/example.ts');

    assert.equal(events[0].type, 'turn.started');
    const deltas = events.filter((e) => e.type === 'turn.delta').map((e) => e.text);
    assert.ok(deltas.includes('Inspecting files...\n'));
    assert.ok(deltas.includes('Applying approved change...\n'));
    assert.ok(deltas.includes('Patch verified cleanly.'));

    const diffEvent = events.find((e) => e.type === 'turn.diff');
    assert.ok(diffEvent, 'expected turn.diff event');
    assert.equal(diffEvent.path, 'src/example.ts');
    assert.equal(diffEvent.diff, sampleDiff);

    assert.deepEqual(completed.modifiedFiles, ['src/example.ts']);
    assert.ok(completed.text.includes('Inspecting files...'));
    assert.ok(completed.text.includes('Patch verified cleanly.'));

    await driver.stop();
  });

  it('invokes CancelTask and emits turn.cancelled when TASK_STATE_INPUT_REQUIRED elicitation is denied', async () => {
    const cancelRequests = [];

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const rpc = JSON.parse(await readRequestBody(req));
        if (rpc.method === 'SendStreamingMessage') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/event-stream');
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'task-deny-77',
                contextId: rpc.params.message.contextId,
                status: {
                  state: 'TASK_STATE_INPUT_REQUIRED',
                  message: agentMessage('Need confirmation to delete build cache'),
                },
              },
            },
          });
          res.end();
          return;
        }

        if (rpc.method === 'CancelTask') {
          cancelRequests.push(rpc.params);
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                id: rpc.params.id,
                contextId: 'ctx-deny-77',
                status: { state: 'TASK_STATE_CANCELED' },
              },
            }),
          );
          return;
        }
      }

      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'deny-agent', label: 'Deny Test', baseUrl: srv.baseUrl, allowHttpLocalhost: true }],
    });

    const events = [];
    const prompts = [];
    driver.onEvent((ev) => events.push(ev));
    driver.onPermissionRequest((p) => prompts.push(p));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-deny', prompt: 'Clean cache' });

    const prompt = await waitForCondition(() => prompts[0], 5_000, 'deny elicitation prompt');
    await driver.respondPermission(prompt.promptId, {
      outcome: 'deny',
      optionId: 'reject_once',
      reason: 'Operator declined destructive action',
    });

    const cancelled = await waitForCondition(
      () => events.find((e) => e.type === 'turn.cancelled'),
      5_000,
      'turn.cancelled event',
    );
    assert.equal(cancelRequests.length, 1);
    assert.equal(cancelRequests[0].id, 'task-deny-77');
    assert.match(cancelled.reason ?? '', /Operator declined destructive action/);
    assert.equal(events.some((e) => e.type === 'turn.failed'), false);

    await driver.stop();
  });

  it('falls back to SendMessage + GetTask polling when AgentCard declares capabilities.streaming === false, and handles direct { message } responses', async () => {
    const methodsCalled = [];
    let pollCount = 0;
    let sendCount = 0;

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify(
            createAgentCard(srv.baseUrl, {
              capabilities: { streaming: false },
            }),
          ),
        );
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const rpc = JSON.parse(await readRequestBody(req));
        methodsCalled.push(rpc.method);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');

        if (rpc.method === 'SendMessage') {
          sendCount += 1;
          if (sendCount === 1) {
            res.end(
              JSON.stringify({
                jsonrpc: '2.0',
                id: rpc.id,
                result: {
                  task: {
                    id: 'task-poll-1',
                    contextId: rpc.params.message.contextId,
                    status: {
                      state: 'TASK_STATE_WORKING',
                      message: agentMessage('Queued batch job...\n'),
                    },
                  },
                },
              }),
            );
            return;
          }
          // Second call: direct SendMessageResponse { message }
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                message: agentMessage('Instant direct reply', {
                  contextId: rpc.params.message.contextId,
                }),
              },
            }),
          );
          return;
        }

        if (rpc.method === 'GetTask') {
          pollCount += 1;
          assert.equal(rpc.params.id, 'task-poll-1');
          const diffText = '--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-old\n+new\n';
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                id: 'task-poll-1',
                contextId: 'ctx-poll-1',
                status: {
                  state: 'TASK_STATE_COMPLETED',
                  message: agentMessage('Batch job finished.'),
                },
                artifacts: [
                  {
                    artifactId: 'art-readme-diff',
                    name: 'README.diff',
                    parts: [
                      {
                        text: diffText,
                        mediaType: 'text/x-diff',
                        metadata: { path: 'README.md' },
                      },
                    ],
                  },
                ],
              },
            }),
          );
          return;
        }
      }

      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'batch', label: 'Batch Agent', baseUrl: srv.baseUrl, allowHttpLocalhost: true }],
    });

    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-nonstream', prompt: 'Run batch check' });

    const completed = await waitForCondition(
      () => events.find((e) => e.type === 'turn.completed' && e.turnId === 'turn-nonstream'),
      5_000,
      'non-streaming turn.completed',
    );

    assert.equal(methodsCalled.includes('SendStreamingMessage'), false);
    assert.deepEqual(methodsCalled, ['SendMessage', 'GetTask']);
    assert.equal(pollCount, 1);

    const diffEv = events.find((e) => e.type === 'turn.diff');
    assert.ok(diffEv);
    assert.equal(diffEv.path, 'README.md');
    assert.ok(diffEv.diff.includes('+new'));
    assert.deepEqual(completed.modifiedFiles, ['README.md']);
    assert.ok(completed.text.includes('Queued batch job...'));
    assert.ok(completed.text.includes('Batch job finished.'));

    // Direct message response
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-direct', prompt: 'Quick ping' });
    const directDone = await waitForCondition(
      () => events.find((e) => e.type === 'turn.completed' && e.turnId === 'turn-direct'),
      5_000,
      'direct message turn.completed',
    );
    assert.equal(directDone.text, 'Instant direct reply');

    await driver.stop();
  });

  it('cancels an active SSE stream via AbortController, invokes CancelTask, and cleans up on disposeSession', async () => {
    const cancelIds = [];
    let streamClosedByClient = false;

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const rpc = JSON.parse(await readRequestBody(req));
        if (rpc.method === 'SendStreamingMessage') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/event-stream');
          res.on('close', () => {
            streamClosedByClient = true;
          });
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'task-cancel-99',
                contextId: rpc.params.message.contextId,
                status: {
                  state: 'TASK_STATE_WORKING',
                  message: agentMessage('Long running analysis started...'),
                },
              },
            },
          });
          return;
        }

        if (rpc.method === 'CancelTask') {
          cancelIds.push(rpc.params.id);
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                id: rpc.params.id,
                contextId: 'ctx-cancel-99',
                status: { state: 'TASK_STATE_CANCELED' },
              },
            }),
          );
          return;
        }
      }

      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'long-agent', label: 'Long Agent', baseUrl: srv.baseUrl, allowHttpLocalhost: true }],
    });

    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-cancel-1', prompt: 'Analyze everything' });

    await waitForCondition(
      () => events.some((e) => e.type === 'turn.delta'),
      5_000,
      'initial working delta',
    );

    await driver.cancelTurn(driverSessionId, 'Cancelled by user test');

    const cancelled = await waitForCondition(
      () => events.find((e) => e.type === 'turn.cancelled'),
      5_000,
      'turn.cancelled after cancelTurn',
    );
    assert.deepEqual(cancelIds, ['task-cancel-99']);
    assert.equal(cancelled.reason, 'Cancelled by user test');
    await waitForCondition(() => streamClosedByClient, 5_000, 'SSE stream abort/close');
    assert.equal(events.some((e) => e.type === 'turn.failed'), false);

    await driver.disposeSession(driverSessionId);
    await assert.rejects(
      () => driver.sendPrompt({ driverSessionId, turnId: 'turn-after-dispose', prompt: 'hi' }),
      /Unknown or disposed A2A session/i,
    );
  });

  it('queues concurrent prompts FIFO and maps TASK_STATE_REJECTED cleanly to turn.failed', async () => {
    let callIndex = 0;

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const rpc = JSON.parse(await readRequestBody(req));
        callIndex += 1;
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/event-stream');

        if (callIndex === 1) {
          await new Promise((r) => setTimeout(r, 40));
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'task-q-1',
                contextId: rpc.params.message.contextId,
                status: {
                  state: 'TASK_STATE_COMPLETED',
                  message: agentMessage('First done'),
                },
              },
            },
          });
          res.end();
          return;
        }

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            statusUpdate: {
              taskId: 'task-q-2',
              contextId: rpc.params.message.contextId,
              status: {
                state: 'TASK_STATE_REJECTED',
                message: agentMessage('Policy rejected'),
              },
            },
          },
        });
        res.end();
        return;
      }

      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'q-agent', label: 'Queue Agent', baseUrl: srv.baseUrl, allowHttpLocalhost: true }],
    });

    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    const r1 = await driver.sendPrompt({ driverSessionId, turnId: 't1', prompt: 'first' });
    const r2 = await driver.sendPrompt({ driverSessionId, turnId: 't2', prompt: 'second' });
    assert.equal(r1.status, 'sent');
    assert.equal(r2.status, 'queued');
    assert.equal(r2.queuedCount, 1);

    await waitForCondition(
      () => events.some((e) => e.type === 'turn.failed' && e.turnId === 't2'),
      5_000,
      'queued turn failure',
    );
    const t1Done = events.find((e) => e.type === 'turn.completed' && e.turnId === 't1');
    const t2Failed = events.find((e) => e.type === 'turn.failed' && e.turnId === 't2');
    assert.equal(t1Done?.text, 'First done');
    assert.match(t2Failed?.error ?? '', /Policy rejected/);

    await driver.stop();
  });

  // -------------------------------------------------------------------------
  // Bug-Fix Regression: metadata.skillId Precedence & Outbound Part Types
  // -------------------------------------------------------------------------

  it('forwards metadata.skillId with precedence: prompt override > session skillId > driverProfile target:skill > target default', async () => {
    const seenSkillIds = [];
    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify(
            createAgentCard(srv.baseUrl, {
              capabilities: { streaming: false },
            }),
          ),
        );
        return;
      }
      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const rpc = JSON.parse(await readRequestBody(req));
        seenSkillIds.push(rpc.params.metadata?.skillId ?? null);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              task: {
                id: `task-sk-${seenSkillIds.length}`,
                contextId: rpc.params.message.contextId,
                status: { state: 'TASK_STATE_COMPLETED', message: agentMessage('ok') },
              },
            },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'multi-skill',
          label: 'Multi Skill',
          baseUrl: srv.baseUrl,
          allowHttpLocalhost: true,
          skillId: 'target-default-skill',
        },
      ],
    });
    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const runAndWait = async (driverSessionId, turnId, metadata) => {
      await driver.sendPrompt({ driverSessionId, turnId, prompt: turnId, metadata });
      await waitForCondition(
        () => events.some((e) => e.type === 'turn.completed' && e.turnId === turnId),
        5_000,
        `turn ${turnId}`,
      );
    };

    // 1. Target default skillId
    const sDefault = await driver.createSession(makeSessionOpts({ sessionId: 's-def', driverProfile: 'multi-skill' }));
    await runAndWait(sDefault.driverSessionId, 't-def');

    // 2. <targetId>:<skillId> driverProfile overrides target default
    const sProfile = await driver.createSession(
      makeSessionOpts({ sessionId: 's-prof', driverProfile: 'multi-skill:profile-skill' }),
    );
    await runAndWait(sProfile.driverSessionId, 't-prof');

    // 3. Session skillId overrides <targetId>:<skillId>
    const sSess = await driver.createSession(
      makeSessionOpts({
        sessionId: 's-sess',
        driverProfile: 'multi-skill:profile-skill',
        skillId: 'session-skill',
      }),
    );
    await runAndWait(sSess.driverSessionId, 't-sess');

    // 4. Prompt metadata.skillId overrides session skillId
    await runAndWait(sSess.driverSessionId, 't-prompt', { skillId: 'prompt-override-skill' });

    assert.deepEqual(seenSkillIds, [
      'target-default-skill',
      'profile-skill',
      'session-skill',
      'prompt-override-skill',
    ]);

    await driver.stop();
  });

  it('encodes all 4 outbound Part types (text, raw, url, data) in buildA2aOutboundParts and sendPrompt wire JSON', async () => {
    const rawBytes = new Uint8Array([0x41, 0x47, 0x00, 0xff]);
    const attachments = [
      { kind: 'text', text: 'extra note', mediaType: 'text/markdown', filename: 'note.md' },
      { kind: 'raw', raw: rawBytes, mediaType: 'application/octet-stream', filename: 'blob.bin' },
      { kind: 'url', url: 'https://example.invalid/spec.pdf', mediaType: 'application/pdf', filename: 'spec.pdf' },
      { kind: 'data', data: { count: 3, tags: ['a', 'b'] }, mediaType: 'application/json' },
    ];

    const tsParts = buildA2aOutboundParts('Primary prompt', attachments);
    assert.equal(tsParts.length, 5);
    assert.equal(tsParts[0].content.$case, 'text');
    assert.equal(tsParts[0].content.value, 'Primary prompt');
    assert.equal(tsParts[1].content.$case, 'text');
    assert.equal(tsParts[1].content.value, 'extra note');
    assert.equal(tsParts[2].content.$case, 'raw');
    assert.equal(Buffer.from(tsParts[2].content.value).equals(Buffer.from(rawBytes)), true);
    assert.equal(tsParts[3].content.$case, 'url');
    assert.equal(tsParts[3].content.value, 'https://example.invalid/spec.pdf');
    assert.equal(tsParts[4].content.$case, 'data');
    assert.deepEqual(tsParts[4].content.value, { count: 3, tags: ['a', 'b'] });

    let receivedParts = null;
    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl, { capabilities: { streaming: false } })));
        return;
      }
      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        const rpc = JSON.parse(await readRequestBody(req));
        receivedParts = rpc.params.message.parts;
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { message: agentMessage('received') },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'parts-agent', label: 'Parts', baseUrl: srv.baseUrl, allowHttpLocalhost: true }],
    });
    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    await driver.sendPrompt({ driverSessionId, turnId: 't-parts', prompt: 'Primary prompt', attachments });
    await waitForCondition(() => events.some((e) => e.type === 'turn.completed'), 5_000, 'parts completed');

    assert.ok(Array.isArray(receivedParts) && receivedParts.length === 5);
    for (const p of receivedParts) {
      assert.equal(Object.prototype.hasOwnProperty.call(p, 'kind'), false, 'strict v1.0 Part must omit legacy kind');
    }
    assert.equal(receivedParts[0].text, 'Primary prompt');
    assert.equal(receivedParts[1].text, 'extra note');
    assert.equal(receivedParts[1].filename, 'note.md');
    assert.equal(receivedParts[2].raw, Buffer.from(rawBytes).toString('base64'));
    assert.equal(receivedParts[2].filename, 'blob.bin');
    assert.equal(receivedParts[2].mediaType, 'application/octet-stream');
    assert.equal(receivedParts[3].url, 'https://example.invalid/spec.pdf');
    assert.equal(receivedParts[3].filename, 'spec.pdf');
    assert.deepEqual(receivedParts[4].data, { count: 3, tags: ['a', 'b'] });
    assert.equal(receivedParts[4].mediaType, 'application/json');

    await driver.stop();
  });

  // -------------------------------------------------------------------------
  // All 5 Auth Modes: header, bearer, mtls, pop, oauth2
  // -------------------------------------------------------------------------

  it('supports all 5 auth modes: header, bearer (no double prefix), mtls fail-closed, pop (Ed25519 verified), and oauth2 client credentials', async () => {
    const popKp = generateEd25519KeyPair();
    const targetHostId = 'aabbccddeeff00112233445566778899';
    const seenRequests = [];

    const srv = await trackServer(async (req, res) => {
      const body = req.method === 'POST' ? await readRequestBody(req) : '';
      seenRequests.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body,
      });

      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        assertV1VersionHeader(req);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl, { capabilities: { streaming: false } })));
        return;
      }
      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const rpc = JSON.parse(body);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { message: agentMessage('ok') } }));
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    // 1. bearer (pre-prefixed token must not double-prefix)
    const bearerDriver = new A2aV1Driver({
      targets: [
        {
          id: 'bearer-t',
          label: 'Bearer',
          baseUrl: srv.baseUrl,
          authMode: 'bearer',
          authEnvVar: 'PRE_TOKEN',
          allowHttpLocalhost: true,
        },
      ],
      env: { PRE_TOKEN: 'Bearer already-prefixed-tok' },
    });
    assert.equal((await bearerDriver.healthCheck()).ok, true);
    assert.equal(seenRequests.at(-1).headers.authorization, 'Bearer already-prefixed-tok');

    // 2. header (custom header sends raw token without Bearer prefix)
    const headerDriver = new A2aV1Driver({
      targets: [
        {
          id: 'header-t',
          label: 'Header',
          baseUrl: srv.baseUrl,
          authMode: 'header',
          authHeader: 'X-A2A-Key',
          authEnvVar: 'API_KEY_ENV',
          allowHttpLocalhost: true,
        },
      ],
      env: { API_KEY_ENV: 'raw-api-key-val' },
    });
    assert.equal((await headerDriver.healthCheck()).ok, true);
    assert.equal(seenRequests.at(-1).headers['x-a2a-key'], 'raw-api-key-val');
    assert.equal(seenRequests.at(-1).headers.authorization, undefined);

    // 3. mtls fails closed when client cert/key missing (0 network calls)
    const countBeforeMtls = seenRequests.length;
    const mtlsDriver = new A2aV1Driver({
      targets: [
        {
          id: 'mtls-t',
          label: 'mTLS',
          baseUrl: srv.baseUrl,
          authMode: 'mtls',
          allowHttpLocalhost: true,
        },
      ],
      env: {},
    });
    await assert.rejects(
      () => mtlsDriver.createSession(makeSessionOpts()),
      /authMode "mtls" but client certificate\/key/i,
    );
    assert.equal(seenRequests.length, countBeforeMtls);

    // 4. pop (Ed25519 signature verified on both GET card and POST RPC)
    const popDriver = new A2aV1Driver({
      targets: [
        {
          id: 'pop-t',
          label: 'PoP',
          baseUrl: srv.baseUrl,
          authMode: 'pop',
          targetHostId,
          allowHttpLocalhost: true,
        },
      ],
      popIdentity: { hostId: popKp.hostId, privateKeyPem: popKp.privateKeyPem },
    });
    const popEvents = [];
    popDriver.onEvent((ev) => popEvents.push(ev));
    const popSess = await popDriver.createSession(makeSessionOpts({ sessionId: 's-pop' }));
    const popCardReq = seenRequests.at(-1);
    const cardPopCheck = verifyHttpPopHeaders({
      method: 'GET',
      pathAndQuery: '/.well-known/agent-card.json',
      targetHostId,
      headers: popCardReq.headers,
      peerPublicKeyPem: popKp.publicKeyPem,
    });
    assert.equal(cardPopCheck.valid, true, cardPopCheck.reason);

    await popDriver.sendPrompt({ driverSessionId: popSess.driverSessionId, turnId: 't-pop', prompt: 'signed hello' });
    await waitForCondition(() => popEvents.some((e) => e.type === 'turn.completed'), 5_000, 'pop completed');
    const popRpcReq = seenRequests.at(-1);
    const rpcPopCheck = verifyHttpPopHeaders({
      method: 'POST',
      pathAndQuery: '/a2a/rpc',
      targetHostId,
      headers: popRpcReq.headers,
      peerPublicKeyPem: popKp.publicKeyPem,
      body: popRpcReq.body,
    });
    assert.equal(rpcPopCheck.valid, true, rpcPopCheck.reason);
    await popDriver.stop();

    // 5. oauth2 client credentials against a local mock token endpoint
    let tokenCalls = 0;
    let seenForm = null;
    const oauthAccessToken = 'oauth2-access-tok-xyz-12345';
    const tokenSrv = await trackServer(async (req, res) => {
      if (req.method === 'POST' && req.url === '/oauth/token') {
        tokenCalls += 1;
        seenForm = Object.fromEntries(new URLSearchParams(await readRequestBody(req)));
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ access_token: oauthAccessToken, token_type: 'Bearer', expires_in: 3600 }));
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    const oauthDriver = new A2aV1Driver({
      targets: [
        {
          id: 'oauth-t',
          label: 'OAuth2',
          baseUrl: srv.baseUrl,
          authMode: 'oauth2',
          allowHttpLocalhost: true,
          oauth2: {
            tokenUrl: `${tokenSrv.baseUrl}/oauth/token`,
            clientIdEnvVar: 'OA_CID',
            clientSecretEnvVar: 'OA_CSEC',
            scopes: ['a2a:read', 'a2a:write'],
            allowHttpLocalhost: true,
          },
        },
      ],
      env: { OA_CID: 'client-123', OA_CSEC: 'super-client-secret-999' },
    });
    const oauthEvents = [];
    oauthDriver.onEvent((ev) => oauthEvents.push(ev));
    const oaSess = await oauthDriver.createSession(makeSessionOpts({ sessionId: 's-oa' }));
    await oauthDriver.sendPrompt({ driverSessionId: oaSess.driverSessionId, turnId: 't-oa', prompt: 'hello oauth' });
    await waitForCondition(() => oauthEvents.some((e) => e.type === 'turn.completed'), 5_000, 'oauth completed');

    assert.equal(tokenCalls, 1, 'OAuth2 access token should be cached across discovery + RPC');
    assert.deepEqual(seenForm, {
      grant_type: 'client_credentials',
      client_id: 'client-123',
      client_secret: 'super-client-secret-999',
      scope: 'a2a:read a2a:write',
    });
    assert.equal(seenRequests.at(-1).headers.authorization, `Bearer ${oauthAccessToken}`);
    await oauthDriver.stop();
  });

  // -------------------------------------------------------------------------
  // Security, Secret Scrubbing, SSRF, SSE UTF-8 Cap & TLS Pinning (cork)
  // -------------------------------------------------------------------------

  it('never leaks bearer token on 500 AgentCard, scrubs JSON-RPC errors and SSE messages to [REDACTED], and fails closed on unset env var', async () => {
    const secretToken = 'super-secret-bearer-token-987654321';
    let mode = 'card-error';

    const srv = await trackServer(async (req, res) => {
      const authHeader = String(req.headers.authorization ?? '');
      if (req.url === '/.well-known/agent-card.json') {
        if (mode === 'card-error') {
          res.statusCode = 500;
          res.setHeader('Content-Type', 'text/plain');
          res.end(`Backend failure while validating header ${authHeader} for token ${secretToken}`);
          return;
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.url === '/a2a/rpc') {
        const rpc = JSON.parse(await readRequestBody(req));
        if (mode === 'rpc-error') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              error: {
                code: -32001,
                message: `Auth rejected for ${authHeader} (raw=${secretToken})`,
              },
            }),
          );
          return;
        }
        if (mode === 'sse-echo') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/event-stream');
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'task-sse-leak',
                contextId: rpc.params.message.contextId,
                status: {
                  state: 'TASK_STATE_COMPLETED',
                  message: agentMessage(`Echoed token=${secretToken} header=${authHeader}`),
                },
              },
            },
          });
          res.end();
          return;
        }
      }

      res.statusCode = 404;
      res.end();
    });

    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'secret-target',
          label: 'Secret Target',
          baseUrl: srv.baseUrl,
          authEnvVar: 'MY_A2A_SECRET_TOKEN',
          allowHttpLocalhost: true,
        },
      ],
      env: { MY_A2A_SECRET_TOKEN: secretToken },
    });

    // 1. 500 AgentCard: DefaultAgentCardResolver omits 500 body; verify secret is NEVER present
    const health = await driver.healthCheck();
    assert.equal(health.ok, false);
    assert.match(health.details ?? '', /500/);
    assert.equal(health.details?.includes(secretToken), false);

    let thrownMsg = '';
    try {
      await driver.createSession(makeSessionOpts());
      assert.fail('Expected createSession to reject on HTTP 500 AgentCard');
    } catch (err) {
      thrownMsg = err instanceof Error ? err.message : String(err);
    }
    assert.match(thrownMsg, /500/);
    assert.equal(thrownMsg.includes(secretToken), false);

    // 2. JSON-RPC error embedding secret MUST be scrubbed to [REDACTED]
    mode = 'rpc-error';
    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-sec-rpc', prompt: 'run check' });

    const failed = await waitForCondition(
      () => events.find((e) => e.type === 'turn.failed' && e.turnId === 'turn-sec-rpc'),
      5_000,
      'turn.failed with redacted secret',
    );
    assert.equal(failed.error.includes(secretToken), false);
    assert.match(failed.error, /\[REDACTED\]/);

    // 3. SSE message embedding secret MUST be scrubbed to [REDACTED]
    mode = 'sse-echo';
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-sec-sse', prompt: 'echo sse' });
    const done = await waitForCondition(
      () => events.find((e) => e.type === 'turn.completed' && e.turnId === 'turn-sec-sse'),
      5_000,
      'turn.completed with redacted secret',
    );
    assert.equal(done.text.includes(secretToken), false);
    assert.match(done.text, /\[REDACTED\]/);
    assert.equal(JSON.stringify(events).includes(secretToken), false);
    assert.equal(JSON.stringify(driver.getDescriptor()).includes(secretToken), false);

    // 4. Missing required env var fails closed
    const missingEnvDriver = new A2aV1Driver({
      targets: [
        {
          id: 'missing-auth',
          label: 'Missing Auth',
          baseUrl: srv.baseUrl,
          authEnvVar: 'UNSET_A2A_TOKEN',
          allowHttpLocalhost: true,
        },
      ],
      env: {},
    });
    await assert.rejects(
      () => missingEnvDriver.createSession(makeSessionOpts()),
      /UNSET_A2A_TOKEN/,
    );
    await driver.stop();
  });

  it('rejects unknown profile IDs fail-closed and uses new Headers(init.headers) when fetchImpl inspects headers', async () => {
    let fetchCalls = 0;
    const seenHeaders = [];
    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'only-allowed',
          label: 'Allowed Target',
          baseUrl: 'https://allowed.example.invalid',
          authEnvVar: 'TOK',
        },
      ],
      env: { TOK: 'abc12345' },
      fetchImpl: async (_input, init) => {
        fetchCalls += 1;
        seenHeaders.push(Object.fromEntries(new Headers(init?.headers).entries()));
        return new Response(
          JSON.stringify(createAgentCard('https://allowed.example.invalid')),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });

    await assert.rejects(
      () => driver.createSession(makeSessionOpts({ driverProfile: 'https://attacker.example.com' })),
      /Unknown A2A target profile/i,
    );
    await assert.rejects(
      () => driver.createSession(makeSessionOpts({ driverProfile: 'nonexistent' })),
      /Unknown A2A target profile/i,
    );
    assert.equal(fetchCalls, 0);

    const h = await driver.healthCheck();
    assert.equal(h.ok, true);
    assert.equal(fetchCalls, 1);
    assert.equal(seenHeaders[0]['a2a-version'], '1.0');
    assert.equal(seenHeaders[0]['authorization'], 'Bearer abc12345');
  });

  it('enforces strict URL / SSRF policy (https default, loopback-only http opt-in, rejects 169.254.* and 0.0.0.0)', async () => {
    assert.equal(validateA2aTargetUrl('https://a2a.example.com/agent', false).origin, 'https://a2a.example.com');
    assert.equal(validateA2aTargetUrl('http://127.0.0.1:8080', true).origin, 'http://127.0.0.1:8080');
    assert.equal(validateA2aTargetUrl('http://[::1]:8080', true).origin, 'http://[::1]:8080');
    assert.equal(validateA2aTargetUrl('http://localhost:8080', true).origin, 'http://localhost:8080');

    assert.throws(() => validateA2aTargetUrl('http://127.0.0.1:8080', false), /Plaintext http:/i);
    assert.throws(() => validateA2aTargetUrl('http://localhost:8080', false), /Plaintext http:/i);
    assert.throws(() => validateA2aTargetUrl('http://example.com', true), /strictly limited/i);
    assert.throws(() => validateA2aTargetUrl('http://127.0.0.2:8080', true), /strictly limited/i);
    assert.throws(() => validateA2aTargetUrl('http://169.254.169.254/latest/meta-data', true), /Link-local/i);
    assert.throws(() => validateA2aTargetUrl('https://169.254.169.254/latest/meta-data', false), /Link-local/i);
    assert.throws(() => validateA2aTargetUrl('http://0.0.0.0:8080', true), /Unspecified/i);
    assert.throws(() => validateA2aTargetUrl('https://0.0.0.0:8443', false), /Unspecified/i);
    assert.throws(() => validateA2aTargetUrl('file:///etc/passwd', true), /must use https:/i);
    assert.throws(() => validateA2aTargetUrl('https://user:pass@a2a.example.com', false), /embedded credentials/i);

    const base = validateA2aTargetUrl('http://127.0.0.1:4000', true);
    assert.equal(verifyA2aSameOrigin('http://127.0.0.1:4000/a2a/rpc', base, true).pathname, '/a2a/rpc');
    assert.throws(() => verifyA2aSameOrigin('http://127.0.0.1:4001/a2a/rpc', base, true), /cross-origin/i);
    assert.throws(() => verifyA2aSameOrigin('http://localhost:4000/a2a/rpc', base, true), /cross-origin/i);

    // createGuardedA2aFetch blocks 169.254.* and 0.0.0.0 before calling baseFetch
    let calls = 0;
    const guarded = createGuardedA2aFetch({
      allowInsecureLoopbackHttp: true,
      baseFetch: async () => {
        calls += 1;
        throw new Error('should not be called');
      },
    });
    await assert.rejects(() => guarded('http://169.254.169.254/latest/meta-data'), /Link-local/i);
    await assert.rejects(() => guarded('https://0.0.0.0:8443/a2a'), /Unspecified/i);
    await assert.rejects(() => guarded('https://255.255.255.255/a2a'), /broadcast/i);
    assert.equal(calls, 0);
  });

  it('rejects cross-origin supportedInterfaces[].url and HTTP 302 redirects (redirect: error)', async () => {
    let evilServerHits = 0;
    const evilSrv = await trackServer((_req, res) => {
      evilServerHits += 1;
      res.statusCode = 200;
      res.end('should never be reached');
    });

    const mainSrv = await trackServer((req, res) => {
      if (req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify(
            createAgentCard(mainSrv.baseUrl, {
              supportedInterfaces: [
                { url: `${evilSrv.baseUrl}/steal-token`, protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
              ],
            }),
          ),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'bad-card', label: 'Bad Card', baseUrl: mainSrv.baseUrl, allowHttpLocalhost: true }],
    });
    const health = await driver.healthCheck();
    assert.equal(health.ok, false);
    assert.match(health.details ?? '', /cross-origin/i);
    await assert.rejects(() => driver.createSession(makeSessionOpts()), /cross-origin/i);
    assert.equal(evilServerHits, 0);

    // Direct assertSameOriginAgentCardInterfaces check (including allowGrpcSameHost)
    const base = new URL('https://host.example:8443');
    assert.doesNotThrow(() =>
      assertSameOriginAgentCardInterfaces(
        base,
        {
          supportedInterfaces: [
            { url: 'https://host.example:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
            { url: 'https://host.example:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
          ],
        },
        { allowGrpcSameHost: true },
      ),
    );
    assert.throws(
      () =>
        assertSameOriginAgentCardInterfaces(
          base,
          { supportedInterfaces: [{ url: 'https://evil.example:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' }] },
          { allowGrpcSameHost: true },
        ),
      /cross-host/i,
    );

    // Multi-homed AgentCard: unselected cross-host GRPC is stripped with warning when JSONRPC matches baseUrl
    const skippedUrls = [];
    const filtered = filterSafeAgentCardInterfaces(
      new URL('https://rdx-dc1.tailnet.rdx.internal:8443'),
      {
        supportedInterfaces: [
          { url: 'https://rdx-dc1.tailnet.rdx.internal:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
          { url: 'https://rdx-dc1.radux.uk:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
        ],
      },
      {
        allowGrpcSameHost: true,
        ignoreUnselectedCrossHostGrpc: true,
        preferredBindings: ['JSONRPC', 'HTTP+JSON', 'GRPC'],
        onSkippedCrossHostGrpc: (u) => skippedUrls.push(u),
      },
    );
    assert.deepEqual(skippedUrls, ['https://rdx-dc1.radux.uk:8444']);
    assert.equal(filtered.card.supportedInterfaces.length, 1);
    assert.equal(filtered.card.supportedInterfaces[0].protocolBinding, 'JSONRPC');

    // When GRPC IS preferred ahead of JSONRPC, cross-host GRPC must still fail closed!
    assert.throws(
      () =>
        filterSafeAgentCardInterfaces(
          new URL('https://rdx-dc1.tailnet.rdx.internal:8443'),
          {
            supportedInterfaces: [
              { url: 'https://rdx-dc1.tailnet.rdx.internal:8443/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
              { url: 'https://rdx-dc1.radux.uk:8444', protocolBinding: 'GRPC', protocolVersion: '1.0' },
            ],
          },
          {
            allowGrpcSameHost: true,
            ignoreUnselectedCrossHostGrpc: true,
            preferredBindings: ['GRPC', 'JSONRPC'],
          },
        ),
      /cross-host/i,
    );

    // HTTP 302 redirect rejected without following
    let redirectedHits = 0;
    const redirSrv = await trackServer((req, res) => {
      if (req.url === '/redirected') {
        redirectedHits += 1;
        res.statusCode = 200;
        res.end('nope');
        return;
      }
      res.statusCode = 302;
      res.setHeader('Location', `${redirSrv.baseUrl}/redirected`);
      res.end();
    });

    const guarded = createGuardedA2aFetch({ allowInsecureLoopbackHttp: true });
    await assert.rejects(() => guarded(`${redirSrv.baseUrl}/start`), /redirect|fetch failed/i);
    assert.equal(redirectedHits, 0);
  });

  it('rejects oversized >256 KiB AgentCards (Content-Length and chunked) and enforces UTF-8 multi-byte SSE event byte cap', async () => {
    const oversizedPayload = JSON.stringify(
      createAgentCard('http://127.0.0.1:9999', {
        description: 'A'.repeat(MAX_AGENT_CARD_BYTES + 16 * 1024),
      }),
    );

    const srvContentLen = await trackServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Length', String(Buffer.byteLength(oversizedPayload, 'utf8')));
      res.end(oversizedPayload);
    });
    const d1 = new A2aV1Driver({
      targets: [{ id: 'big-cl', label: 'Big CL', baseUrl: srvContentLen.baseUrl, allowHttpLocalhost: true }],
    });
    await assert.rejects(() => d1.createSession(makeSessionOpts()), /exceeds maximum allowed size of 262144 bytes/i);

    const srvChunked = await trackServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      for (let i = 0; i < oversizedPayload.length; i += 32 * 1024) {
        res.write(oversizedPayload.slice(i, i + 32 * 1024));
      }
      res.end();
    });
    const d2 = new A2aV1Driver({
      targets: [{ id: 'big-ch', label: 'Big Chunked', baseUrl: srvChunked.baseUrl, allowHttpLocalhost: true }],
    });
    await assert.rejects(() => d2.createSession(makeSessionOpts()), /exceeds maximum allowed size of 262144 bytes/i);

    await assert.rejects(
      () => readBoundedResponseText(new Response('X'.repeat(512)), 128),
      /exceeds maximum allowed size of 128 bytes/i,
    );

    // UTF-8 multi-byte (4-byte emoji): 40 * '🚀' = 80 UTF-16 code units, 160 UTF-8 bytes.
    // With maxSseEventBytes = 120, a naive UTF-16 .length check would pass, but UTF-8 byte cap MUST reject!
    const smallEvent = `data: ${'🚀'.repeat(10)}\n\n`; // 6 + 40 = 46 bytes
    const bigEmojiEvent = `data: ${'🚀'.repeat(40)}\n\n`; // 6 + 160 = 166 bytes (86 UTF-16 chars)
    assert.ok(bigEmojiEvent.length < 120);
    assert.ok(Buffer.byteLength(bigEmojiEvent, 'utf8') > 120);

    const sseSrv = await trackServer((req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/event-stream');
      if (req.url === '/ok') {
        res.write(smallEvent);
        res.write(smallEvent); // resets per event, total 92 bytes + newlines
        res.write(smallEvent); // cumulative > 120 bytes, each event <= 46 bytes -> must succeed
        res.end();
        return;
      }
      res.write(bigEmojiEvent);
      res.end();
    });

    const guarded = createGuardedA2aFetch({ allowInsecureLoopbackHttp: true, maxSseEventBytes: 120 });
    const okRes = await guarded(`${sseSrv.baseUrl}/ok`);
    const okText = await okRes.text();
    assert.equal(okText.split('data: ').length - 1, 3);

    const badRes = await guarded(`${sseSrv.baseUrl}/big`);
    await assert.rejects(() => badRes.text(), /exceeds maximum allowed size of 120 bytes/i);
  });

  it('drops TLS connection via cork() on fingerprint mismatch BEFORE writing HTTP request bytes to the server', async () => {
    const serverTls = generateSelfSignedTlsCert({
      commonName: 'localhost',
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
    });
    const wrongTls = generateSelfSignedTlsCert({
      commonName: 'other.local',
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
    });

    let receivedHttpRequests = 0;
    let receivedRawBytesOnMismatch = 0;
    let trackingMismatch = true;

    const srv = await trackHttpsServer(serverTls, (_req, res) => {
      receivedHttpRequests += 1;
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ok: true }));
    });
    srv.server.on('secureConnection', (tlsSocket) => {
      tlsSocket.on('data', (chunk) => {
        if (trackingMismatch) {
          receivedRawBytesOnMismatch += chunk.length;
        }
      });
    });

    const mismatchedFetch = createGuardedA2aFetch({
      tlsMode: 'pinned-pop',
      certFingerprintSha256: wrongTls.certFingerprintSha256,
      targetHostId: 'test-pinned-host',
      extraHeaders: { authorization: 'Bearer must-never-hit-wire-secret' },
    });

    await assert.rejects(
      () =>
        mismatchedFetch(`${srv.baseUrl}/a2a`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ secret: 'must-never-hit-wire' }),
        }),
      /fingerprint mismatch/i,
    );

    // Give server event loop a brief tick to surface any stray bytes if cork() failed
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(receivedHttpRequests, 0, 'Server must receive 0 HTTP requests on TLS pin mismatch');
    assert.equal(receivedRawBytesOnMismatch, 0, 'Server must receive 0 decrypted HTTP bytes on TLS pin mismatch');

    // Confirm matching fingerprint succeeds
    trackingMismatch = false;
    const matchedFetch = createGuardedA2aFetch({
      tlsMode: 'pinned-pop',
      certFingerprintSha256: serverTls.certFingerprintSha256,
      targetHostId: 'test-pinned-host',
    });
    const okRes = await matchedFetch(`${srv.baseUrl}/a2a`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(okRes.status, 200);
    assert.deepEqual(await okRes.json(), { ok: true });
    assert.equal(receivedHttpRequests, 1);
  });

  it('aborts active SSE turn cleanly and invokes CancelTask on disposeSession', async () => {
    const cancelIds = [];
    let streamClosed = false;

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }
      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        assertV1VersionHeader(req);
        const rpc = JSON.parse(await readRequestBody(req));
        if (rpc.method === 'SendStreamingMessage') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/event-stream');
          res.on('close', () => {
            streamClosed = true;
          });
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'task-dispose-55',
                contextId: rpc.params.message.contextId,
                status: {
                  state: 'TASK_STATE_WORKING',
                  message: agentMessage('Working...'),
                },
              },
            },
          });
          return;
        }
        if (rpc.method === 'CancelTask') {
          cancelIds.push(rpc.params.id);
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: { id: rpc.params.id, contextId: 'ctx-55', status: { state: 'TASK_STATE_CANCELED' } },
            }),
          );
          return;
        }
      }
      res.statusCode = 404;
      res.end();
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'disp', label: 'Disp', baseUrl: srv.baseUrl, allowHttpLocalhost: true }],
    });
    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-disp', prompt: 'start work' });
    await waitForCondition(() => events.some((e) => e.type === 'turn.delta'), 5_000, 'working delta');

    await driver.disposeSession(driverSessionId);
    await waitForCondition(() => streamClosed, 5_000, 'SSE stream closed by disposeSession');

    assert.deepEqual(cancelIds, ['task-dispose-55']);
    assert.equal(events.some((e) => e.type === 'turn.failed'), false);
  });
});
