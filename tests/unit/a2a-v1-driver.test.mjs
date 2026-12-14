import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

import {
  A2A_DRIVER_CAPABILITIES,
  A2aV1Driver,
  MAX_AGENT_CARD_BYTES,
  readBoundedResponseText,
  validateA2aTargetUrl,
  verifyA2aSameOrigin,
} from '../../packages/drivers/dist/a2a-v1-driver.js';

// ---------------------------------------------------------------------------
// Helpers: Local Mock A2A v1.0 HTTP/SSE Server & Event Waiters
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

function createAgentCard(baseUrl, overrides = {}) {
  return {
    name: 'Mock A2A Agent',
    description: 'Local test A2A v1.0 server',
    version: '1.0.0',
    protocolVersion: '1.0',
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
      },
    ],
    capabilities: {
      streaming: true,
      pushNotifications: false,
      stateTransitionHistory: false,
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

describe('A2aV1Driver — Discovery, SSE Streaming, Elicitation, Cancellation & SSRF Security', () => {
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

  it('discovers /.well-known/agent-card.json, sends auth header, caches card, and reports healthCheck() profiles', async () => {
    let cardFetchCount = 0;
    let seenAuthHeader = null;
    const secretToken = 'a2a-discovery-secret-4242';

    const srv = await trackServer((req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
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

  it('executes full message/stream SSE lifecycle: working -> input-required -> respondPermission follow-up -> text/x-diff Artifact -> completed', async () => {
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
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        const raw = await readRequestBody(req);
        const rpc = JSON.parse(raw);
        receivedRpcCalls.push(rpc);
        assert.equal(rpc.jsonrpc, '2.0');
        assert.equal(rpc.method, 'message/stream');

        const msg = rpc.params.message;
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache');

        if (!msg.taskId) {
          // Turn phase 1: working -> input-required
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              kind: 'status-update',
              taskId: 'task-sse-100',
              contextId: msg.contextId,
              status: {
                state: 'working',
                message: {
                  kind: 'message',
                  role: 'agent',
                  parts: [{ kind: 'text', text: 'Inspecting files...\n' }],
                },
              },
              final: false,
            },
          });

          // Split SSE frame across chunks deliberately to exercise incremental SSE parsing
          const inputReqFrame = JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              kind: 'status-update',
              taskId: 'task-sse-100',
              contextId: msg.contextId,
              status: {
                state: 'input-required',
                message: {
                  kind: 'message',
                  role: 'agent',
                  parts: [{ kind: 'text', text: 'Approve updating src/example.ts?' }],
                },
              },
              final: true,
            },
          });
          res.write(`data: ${inputReqFrame.slice(0, 45)}`);
          await new Promise((r) => setTimeout(r, 15));
          res.end(`${inputReqFrame.slice(45)}\n\n`);
          return;
        }

        // Turn phase 2: follow-up on same taskId/contextId -> working -> Artifact (diff + summary) -> completed
        assert.equal(msg.taskId, 'task-sse-100');
        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            kind: 'status-update',
            taskId: 'task-sse-100',
            contextId: msg.contextId,
            status: {
              state: 'working',
              message: {
                kind: 'message',
                role: 'agent',
                parts: [{ kind: 'text', text: 'Applying approved change...\n' }],
              },
            },
            final: false,
          },
        });

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            kind: 'artifact-update',
            taskId: 'task-sse-100',
            contextId: msg.contextId,
            artifact: {
              artifactId: 'art-diff-1',
              name: 'example.diff',
              parts: [
                {
                  kind: 'file',
                  file: {
                    name: 'src/example.ts',
                    mimeType: 'text/x-diff',
                    bytes: diffBase64,
                  },
                },
              ],
            },
            lastChunk: true,
          },
        });

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            kind: 'artifact-update',
            taskId: 'task-sse-100',
            contextId: msg.contextId,
            artifact: {
              artifactId: 'art-summary-1',
              name: 'summary.txt',
              parts: [{ kind: 'text', text: 'Patch verified cleanly.' }],
            },
            lastChunk: true,
          },
        });

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            kind: 'status-update',
            taskId: 'task-sse-100',
            contextId: msg.contextId,
            status: {
              state: 'completed',
            },
            final: true,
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
    // Single configured target resolves automatically when driverProfile is omitted
    const { driverSessionId } = await driver.createSession(makeSessionOpts());

    const sendRes = await driver.sendPrompt({
      driverSessionId,
      turnId: 'turn-1',
      prompt: 'Update value in src/example.ts to 2',
    });
    assert.equal(sendRes.status, 'sent');
    assert.equal(sendRes.turnId, 'turn-1');

    // Wait for input-required elicitation prompt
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

    // Respond with custom answer
    await driver.respondPermission(prompt.promptId, {
      outcome: 'allow',
      optionId: 'custom_answer',
      answerText: 'Yes, proceed with src/example.ts',
    });

    // Wait for turn.completed
    const completed = await waitForCondition(
      () => events.find((e) => e.type === 'turn.completed'),
      5_000,
      'turn.completed event',
    );

    // Verify follow-up message preserved exact taskId and contextId
    assert.equal(receivedRpcCalls.length, 2);
    const firstMsg = receivedRpcCalls[0].params.message;
    const secondMsg = receivedRpcCalls[1].params.message;
    assert.equal(secondMsg.taskId, 'task-sse-100');
    assert.equal(secondMsg.contextId, firstMsg.contextId);
    assert.equal(secondMsg.parts[0].text, 'Yes, proceed with src/example.ts');

    // Verify event mapping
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

  it('invokes tasks/cancel and emits turn.cancelled when input-required elicitation is denied', async () => {
    const cancelRequests = [];

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        const rpc = JSON.parse(await readRequestBody(req));
        if (rpc.method === 'message/stream') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/event-stream');
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              kind: 'status-update',
              taskId: 'task-deny-77',
              contextId: rpc.params.message.contextId,
              status: {
                state: 'input-required',
                message: {
                  kind: 'message',
                  role: 'agent',
                  parts: [{ kind: 'text', text: 'Need confirmation to delete build cache' }],
                },
              },
              final: true,
            },
          });
          res.end();
          return;
        }

        if (rpc.method === 'tasks/cancel') {
          cancelRequests.push(rpc.params);
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                kind: 'task',
                id: rpc.params.id,
                status: { state: 'canceled' },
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

  it('falls back to message/send + tasks/get polling when AgentCard declares capabilities.streaming === false', async () => {
    const methodsCalled = [];
    let pollCount = 0;

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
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
        const rpc = JSON.parse(await readRequestBody(req));
        methodsCalled.push(rpc.method);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');

        if (rpc.method === 'message/send') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                kind: 'task',
                id: 'task-poll-1',
                contextId: rpc.params.message.contextId,
                status: {
                  state: 'working',
                  message: {
                    kind: 'message',
                    role: 'agent',
                    parts: [{ kind: 'text', text: 'Queued batch job...\n' }],
                  },
                },
              },
            }),
          );
          return;
        }

        if (rpc.method === 'tasks/get') {
          pollCount += 1;
          assert.equal(rpc.params.id, 'task-poll-1');
          const diffText = '--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-old\n+new\n';
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                kind: 'task',
                id: 'task-poll-1',
                status: {
                  state: 'completed',
                  message: {
                    kind: 'message',
                    role: 'agent',
                    parts: [{ kind: 'text', text: 'Batch job finished.' }],
                  },
                },
                artifacts: [
                  {
                    artifactId: 'art-readme-diff',
                    name: 'README.diff',
                    parts: [
                      {
                        kind: 'text',
                        text: diffText,
                        metadata: { mimeType: 'text/x-diff', path: 'README.md' },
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
      () => events.find((e) => e.type === 'turn.completed'),
      5_000,
      'non-streaming turn.completed',
    );

    assert.equal(methodsCalled.includes('message/stream'), false);
    assert.deepEqual(methodsCalled, ['message/send', 'tasks/get']);
    assert.equal(pollCount, 1);

    const diffEv = events.find((e) => e.type === 'turn.diff');
    assert.ok(diffEv);
    assert.equal(diffEv.path, 'README.md');
    assert.ok(diffEv.diff.includes('+new'));

    assert.deepEqual(completed.modifiedFiles, ['README.md']);
    assert.ok(completed.text.includes('Queued batch job...'));
    assert.ok(completed.text.includes('Batch job finished.'));

    await driver.stop();
  });

  it('cancels an active SSE stream via AbortController, invokes tasks/cancel, and cleans up on disposeSession', async () => {
    const cancelIds = [];
    let streamClosedByClient = false;

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        const rpc = JSON.parse(await readRequestBody(req));
        if (rpc.method === 'message/stream') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/event-stream');
          res.on('close', () => {
            streamClosedByClient = true;
          });
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              kind: 'status-update',
              taskId: 'task-cancel-99',
              contextId: rpc.params.message.contextId,
              status: {
                state: 'working',
                message: {
                  kind: 'message',
                  role: 'agent',
                  parts: [{ kind: 'text', text: 'Long running analysis started...' }],
                },
              },
              final: false,
            },
          });
          // Intentionally leave stream open; only client AbortController teardown closes it
          return;
        }

        if (rpc.method === 'tasks/cancel') {
          cancelIds.push(rpc.params.id);
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: { kind: 'task', id: rpc.params.id, status: { state: 'canceled' } },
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

    // Wait until initial working delta arrives so taskId is known and SSE stream is actively open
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

    // Dispose session and confirm subsequent sendPrompt fails closed
    await driver.disposeSession(driverSessionId);
    await assert.rejects(
      () => driver.sendPrompt({ driverSessionId, turnId: 'turn-after-dispose', prompt: 'hi' }),
      /Unknown or disposed A2A session/i,
    );
  });

  it('queues concurrent prompts FIFO and maps failed/rejected states cleanly to turn.failed', async () => {
    let callIndex = 0;

    const srv = await trackServer(async (req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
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
              kind: 'status-update',
              taskId: 'task-q-1',
              status: {
                state: 'completed',
                message: { kind: 'message', role: 'agent', parts: [{ kind: 'text', text: 'First done' }] },
              },
              final: true,
            },
          });
          res.end();
          return;
        }

        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            kind: 'status-update',
            taskId: 'task-q-2',
            status: {
              state: 'rejected',
              message: { kind: 'message', role: 'agent', parts: [{ kind: 'text', text: 'Policy rejected' }] },
            },
            final: true,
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
  // Security & SSRF Protection Tests
  // -------------------------------------------------------------------------

  it('rejects unknown profile IDs fail-closed without making any network requests', async () => {
    let fetchCalls = 0;
    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'only-allowed',
          label: 'Allowed Target',
          baseUrl: 'https://allowed.example.invalid',
        },
      ],
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error('fetch should never be called');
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
  });

  it('enforces strict URL / SSRF policy (https default, loopback-only http opt-in, rejects 169.254.* and 0.0.0.0)', async () => {
    // Allowed URLs
    assert.equal(validateA2aTargetUrl('https://a2a.example.com/agent', false).origin, 'https://a2a.example.com');
    assert.equal(validateA2aTargetUrl('http://127.0.0.1:8080', true).origin, 'http://127.0.0.1:8080');
    assert.equal(validateA2aTargetUrl('http://[::1]:8080', true).origin, 'http://[::1]:8080');
    assert.equal(validateA2aTargetUrl('http://localhost:8080', true).origin, 'http://localhost:8080');

    // Rejected URLs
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

    // Same-origin enforcement
    const base = validateA2aTargetUrl('http://127.0.0.1:4000', true);
    assert.equal(verifyA2aSameOrigin('http://127.0.0.1:4000/a2a/rpc', base, true).pathname, '/a2a/rpc');
    assert.throws(
      () => verifyA2aSameOrigin('http://127.0.0.1:4001/a2a/rpc', base, true),
      /cross-origin/i,
    );
    assert.throws(
      () => verifyA2aSameOrigin('http://localhost:4000/a2a/rpc', base, true),
      /cross-origin/i,
    );

    // Driver-level rejection on non-loopback http: target without invoking fetch
    let fetchCalls = 0;
    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'bad-http',
          label: 'Non-loopback HTTP',
          baseUrl: 'http://10.0.0.5:8080',
          allowHttpLocalhost: true,
        },
      ],
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error('fetch should not be called');
      },
    });
    const health = await driver.healthCheck();
    assert.equal(health.ok, false);
    await assert.rejects(() => driver.createSession(makeSessionOpts()), /strictly limited/i);
    assert.equal(fetchCalls, 0);
  });

  it('rejects cross-origin supportedInterfaces[].url in AgentCard to prevent SSRF redirection', async () => {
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
                {
                  url: `${evilSrv.baseUrl}/steal-token`,
                  protocolBinding: 'JSONRPC',
                },
              ],
            }),
          ),
        );
        return;
      }
      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [
        {
          id: 'compromised-card',
          label: 'Compromised Card',
          baseUrl: mainSrv.baseUrl,
          allowHttpLocalhost: true,
        },
      ],
    });

    const health = await driver.healthCheck();
    assert.equal(health.ok, false);
    assert.match(health.details ?? '', /cross-origin/i);

    await assert.rejects(() => driver.createSession(makeSessionOpts()), /cross-origin/i);
    assert.equal(evilServerHits, 0);
  });

  it('rejects HTTP 302 redirects on AgentCard discovery and JSON-RPC calls (redirect: error)', async () => {
    let redirectedTargetHits = 0;

    const srv = await trackServer((req, res) => {
      if (req.url === '/redirected') {
        redirectedTargetHits += 1;
        res.statusCode = 200;
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }
      if (req.url === '/.well-known/agent-card.json') {
        res.statusCode = 302;
        res.setHeader('Location', `${srv.baseUrl}/redirected`);
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end('Not found');
    });

    const driver = new A2aV1Driver({
      targets: [{ id: 'redir-card', label: 'Redirect Card', baseUrl: srv.baseUrl, allowHttpLocalhost: true }],
    });

    const health = await driver.healthCheck();
    assert.equal(health.ok, false);
    await assert.rejects(() => driver.createSession(makeSessionOpts()), /fetch failed|redirect/i);
    assert.equal(redirectedTargetHits, 0);

    // Also verify HTTP 302 redirect on JSON-RPC POST is rejected
    let rpcRedirectHits = 0;
    const rpcRedirSrv = await trackServer((req, res) => {
      if (req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(rpcRedirSrv.baseUrl)));
        return;
      }
      if (req.url === '/a2a/rpc') {
        res.statusCode = 302;
        res.setHeader('Location', `${rpcRedirSrv.baseUrl}/stolen`);
        res.end();
        return;
      }
      if (req.url === '/stolen') {
        rpcRedirectHits += 1;
        res.statusCode = 200;
        res.end('stolen');
        return;
      }
      res.statusCode = 404;
      res.end('Not found');
    });

    const driver2 = new A2aV1Driver({
      targets: [{ id: 'redir-rpc', label: 'Redirect RPC', baseUrl: rpcRedirSrv.baseUrl, allowHttpLocalhost: true }],
    });
    const events = [];
    driver2.onEvent((ev) => events.push(ev));
    const { driverSessionId } = await driver2.createSession(makeSessionOpts());
    await driver2.sendPrompt({ driverSessionId, turnId: 't-redir', prompt: 'hello' });

    const failed = await waitForCondition(
      () => events.find((e) => e.type === 'turn.failed'),
      5_000,
      'turn.failed on 302 redirect',
    );
    assert.match(failed.error, /redirect|fetch failed/i);
    assert.equal(rpcRedirectHits, 0);
  });

  it('rejects oversized >256 KiB AgentCards (both Content-Length and chunked transfer encoding)', async () => {
    const oversizedPayload = JSON.stringify(
      createAgentCard('http://127.0.0.1:9999', {
        description: 'A'.repeat(MAX_AGENT_CARD_BYTES + 16 * 1024),
      }),
    );
    assert.ok(Buffer.byteLength(oversizedPayload, 'utf8') > MAX_AGENT_CARD_BYTES);

    // 1. With explicit Content-Length
    const srvContentLen = await trackServer((req, res) => {
      if (req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Content-Length', String(Buffer.byteLength(oversizedPayload, 'utf8')));
        res.end(oversizedPayload);
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    const driver1 = new A2aV1Driver({
      targets: [{ id: 'big-cl', label: 'Big CL', baseUrl: srvContentLen.baseUrl, allowHttpLocalhost: true }],
    });
    await assert.rejects(
      () => driver1.createSession(makeSessionOpts()),
      /exceeds maximum allowed size of 262144 bytes/i,
    );

    // 2. Chunked transfer encoding (no Content-Length header)
    const srvChunked = await trackServer((req, res) => {
      if (req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        const chunkSize = 32 * 1024;
        for (let i = 0; i < oversizedPayload.length; i += chunkSize) {
          res.write(oversizedPayload.slice(i, i + chunkSize));
        }
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    const driver2 = new A2aV1Driver({
      targets: [{ id: 'big-chunked', label: 'Big Chunked', baseUrl: srvChunked.baseUrl, allowHttpLocalhost: true }],
    });
    await assert.rejects(
      () => driver2.createSession(makeSessionOpts()),
      /exceeds maximum allowed size of 262144 bytes/i,
    );

    // Direct helper check
    const syntheticResp = new Response('X'.repeat(512));
    await assert.rejects(
      () => readBoundedResponseText(syntheticResp, 128),
      /exceeds maximum allowed size of 128 bytes/i,
    );
  });

  it('never leaks bearer token from authEnvVar in thrown errors, healthCheck details, or DriverEvent payloads', async () => {
    const secretToken = 'super-secret-bearer-token-987654321';
    let mode = 'card-error';

    const srv = await trackServer(async (req, res) => {
      const authHeader = String(req.headers.authorization ?? '');
      if (req.url === '/.well-known/agent-card.json') {
        if (mode === 'card-error') {
          // Hostile/misconfigured server echoes the received Authorization header in HTTP 500 body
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
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        // Echo token inside JSON-RPC error message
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

    // 1. Discovery failure must scrub secret from healthCheck().details and createSession() error
    const health = await driver.healthCheck();
    assert.equal(health.ok, false);
    assert.equal(health.details?.includes(secretToken), false);
    assert.match(health.details ?? '', /\[REDACTED\]/);

    let thrownMsg = '';
    try {
      await driver.createSession(makeSessionOpts());
      assert.fail('Expected createSession to reject on HTTP 500 AgentCard');
    } catch (err) {
      thrownMsg = err instanceof Error ? err.message : String(err);
    }
    assert.equal(thrownMsg.includes(secretToken), false);
    assert.match(thrownMsg, /\[REDACTED\]/);

    // 2. JSON-RPC error during turn must scrub secret from DriverEvent (turn.failed)
    mode = 'card-ok';
    const events = [];
    driver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await driver.createSession(makeSessionOpts());
    await driver.sendPrompt({ driverSessionId, turnId: 'turn-sec', prompt: 'run check' });

    const failed = await waitForCondition(
      () => events.find((e) => e.type === 'turn.failed'),
      5_000,
      'turn.failed with redacted secret',
    );
    assert.equal(failed.error.includes(secretToken), false);
    assert.match(failed.error, /\[REDACTED\]/);
    assert.equal(JSON.stringify(events).includes(secretToken), false);
    assert.equal(JSON.stringify(driver.getDescriptor()).includes(secretToken), false);

    // 3. Missing required env var fails closed without leaking any values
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
  });

  it('supports custom authHeader, avoids double Bearer prefix, and aborts active SSE turn cleanly on disposeSession', async () => {
    const seenHeaders = [];
    const cancelIds = [];
    let streamClosed = false;

    const srv = await trackServer(async (req, res) => {
      seenHeaders.push({
        url: req.url,
        authorization: req.headers.authorization ?? null,
        custom: req.headers['x-a2a-key'] ?? null,
      });

      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(createAgentCard(srv.baseUrl)));
        return;
      }

      if (req.method === 'POST' && req.url === '/a2a/rpc') {
        const rpc = JSON.parse(await readRequestBody(req));
        if (rpc.method === 'message/stream') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/event-stream');
          res.on('close', () => {
            streamClosed = true;
          });
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              kind: 'status-update',
              taskId: 'task-dispose-55',
              status: {
                state: 'working',
                message: { kind: 'message', role: 'agent', parts: [{ kind: 'text', text: 'Working...' }] },
              },
              final: false,
            },
          });
          return;
        }
        if (rpc.method === 'tasks/cancel') {
          cancelIds.push(rpc.params.id);
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: { kind: 'task', id: rpc.params.id, status: { state: 'canceled' } },
            }),
          );
          return;
        }
      }
      res.statusCode = 404;
      res.end();
    });

    // 1. Pre-prefixed "Bearer " token must not double-prefix
    const prePrefixedDriver = new A2aV1Driver({
      targets: [
        {
          id: 'prefixed',
          label: 'Prefixed',
          baseUrl: srv.baseUrl,
          authEnvVar: 'PRE_TOKEN',
          allowHttpLocalhost: true,
        },
      ],
      env: { PRE_TOKEN: 'Bearer already-prefixed-tok' },
    });
    const h1 = await prePrefixedDriver.healthCheck();
    assert.equal(h1.ok, true);
    assert.equal(seenHeaders[0].authorization, 'Bearer already-prefixed-tok');

    // 2. Custom authHeader sends raw token without Bearer prefix, and disposeSession cancels active stream
    const customHeaderDriver = new A2aV1Driver({
      targets: [
        {
          id: 'custom-hdr',
          label: 'Custom Header',
          baseUrl: srv.baseUrl,
          authEnvVar: 'API_KEY_ENV',
          authHeader: 'X-A2A-Key',
          allowHttpLocalhost: true,
        },
      ],
      env: { API_KEY_ENV: 'raw-api-key-val' },
    });
    const events = [];
    customHeaderDriver.onEvent((ev) => events.push(ev));

    const { driverSessionId } = await customHeaderDriver.createSession(makeSessionOpts());
    await customHeaderDriver.sendPrompt({ driverSessionId, turnId: 'turn-disp', prompt: 'start work' });
    await waitForCondition(() => events.some((e) => e.type === 'turn.delta'), 5_000, 'working delta');

    await customHeaderDriver.disposeSession(driverSessionId);
    await waitForCondition(() => streamClosed, 5_000, 'SSE stream closed by disposeSession');

    assert.deepEqual(cancelIds, ['task-dispose-55']);
    assert.equal(events.some((e) => e.type === 'turn.failed'), false);
    const customCardHit = seenHeaders.find((h) => h.custom === 'raw-api-key-val');
    assert.ok(customCardHit, 'expected custom X-A2A-Key header without Bearer prefix');
    assert.equal(customCardHit.authorization, null);
  });
});
