import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AhpDriverConfigSchema,
  AhpTargetConfigSchema,
  applyAhpActionToState,
  createInitialAhpSessionState,
  DELEGATION_ENV_VAR,
  MAX_AHP_FRAME_BYTES,
  MAX_AHP_MODIFIED_FILES,
  MAX_AHP_TURN_TEXT_CHARS,
  SWARM_BOARD_PIPE_ENV_VAR,
  SWARM_BOARD_TOKEN_ENV_VAR,
  validateAhpWsUrl,
} from '../../packages/protocol/dist/index.js';
import { AhpV1Driver } from '../../packages/drivers/dist/index.js';
import { buildHostDriverRegistry } from '../../packages/host-daemon/dist/index.js';

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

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

// ---------------------------------------------------------------------------
// Minimal Pure-Node-26 RFC 6455 WebSocket Mock Server (Zero External Deps)
// ---------------------------------------------------------------------------

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function encodeWsFrame(payloadBuf, opcode = 0x81) {
  const len = payloadBuf.byteLength;
  let header;
  if (len < 126) {
    header = Buffer.from([opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuf]);
}

function encodeWsTextFrame(text) {
  return encodeWsFrame(Buffer.from(text, 'utf8'), 0x81);
}

function encodeWsBinaryFrame(text) {
  return encodeWsFrame(Buffer.from(text, 'utf8'), 0x82);
}

function createWsFrameReader(onText, onClose) {
  let buf = Buffer.alloc(0);
  return (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + len) return;
      const maskKey = masked ? buf.subarray(offset, offset + 4) : null;
      offset += maskLen;
      const payload = Buffer.from(buf.subarray(offset, offset + len));
      buf = buf.subarray(offset + len);
      if (maskKey) {
        for (let i = 0; i < payload.length; i += 1) {
          payload[i] ^= maskKey[i & 3];
        }
      }
      if (opcode === 0x08) {
        onClose();
        return;
      }
      if (opcode === 0x01 || opcode === 0x02) {
        onText(payload.toString('utf8'));
      }
    }
  };
}

async function startMockAhpWsServer(opts = {}) {
  const receivedAuthHeaders = [];
  const createSessionParams = [];
  const dispatchedActions = [];
  const subscribedRequests = [];
  const sockets = new Set();
  const actionLogBySession = new Map();
  let seqCounter = 0;
  let sessionCounter = 0;
  let activeSocket = null;

  const sendJson = (sock, obj, asBinary = false) => {
    if (!sock || sock.destroyed) return;
    const text = JSON.stringify(obj);
    sock.write(asBinary ? encodeWsBinaryFrame(text) : encodeWsTextFrame(text));
  };

  const emitAction = (sessionId, actionFields, asBinary = false) => {
    seqCounter += 1;
    const action = {
      seq: seqCounter,
      sessionId,
      ...actionFields,
      timestamp: new Date().toISOString(),
    };
    const log = actionLogBySession.get(sessionId) ?? [];
    log.push(action);
    actionLogBySession.set(sessionId, log);
    if (activeSocket && !activeSocket.destroyed) {
      sendJson(
        activeSocket,
        {
          jsonrpc: '2.0',
          method: 'channel/action',
          params: { channel: `ahp-session://${sessionId}`, action },
        },
        asBinary,
      );
    }
    return action;
  };

  const server = createServer();
  server.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    const auth = req.headers['authorization'];
    if (auth) receivedAuthHeaders.push(String(auth));
    if (opts.expectedAuth && auth !== opts.expectedAuth) {
      socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    sockets.add(socket);
    activeSocket = socket;

    const reader = createWsFrameReader(
      (text) => {
        const msg = JSON.parse(text);
        const { id, method, params } = msg;

        if (method === 'initialize') {
          if (opts.failInitialize) {
            sendJson(socket, {
              jsonrpc: '2.0',
              id,
              error: { code: -32000, message: opts.failInitializeMessage ?? 'init rejected' },
            });
            return;
          }
          sendJson(socket, {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: '1.1.0',
              serverInfo: { name: 'mock-ahp-ws', version: '1.1.0' },
              capabilities: {
                fork: opts.advertiseFork ?? true,
                steer: opts.advertiseSteer ?? true,
                cancel: true,
                diffs: true,
                subagentApprovals: true,
                sandbox: opts.advertiseSandbox === true,
                replay: true,
              },
            },
          });
          return;
        }

        if (method === 'subscribe') {
          subscribedRequests.push(params);
          const ch = String(params.channel ?? '');
          const afterSeq = Number(params.afterSeq ?? 0);
          let pendingActions = [];
          if (ch.startsWith('ahp-session://')) {
            const sid = ch.slice('ahp-session://'.length);
            const log = actionLogBySession.get(sid) ?? [];
            // Deliberately include one duplicate (seq === afterSeq) on reconnect to test idempotent reducer!
            pendingActions = log.filter((a) => a.seq >= Math.max(1, afterSeq));
          }
          sendJson(socket, {
            jsonrpc: '2.0',
            id,
            result: {
              channel: ch,
              seq: seqCounter,
              snapshot: {
                channel: ch,
                seq: seqCounter,
                pendingActions,
              },
            },
          });
          return;
        }

        if (method === 'createSession') {
          createSessionParams.push(params);
          sessionCounter += 1;
          const sid = `rem-ahp-${sessionCounter}`;
          actionLogBySession.set(sid, []);
          sendJson(socket, {
            jsonrpc: '2.0',
            id,
            result: {
              sessionId: sid,
              channel: `ahp-session://${sid}`,
              supportedModes: ['bridged', 'sandbox_auto'],
              supportsSteer: opts.advertiseSteer ?? true,
              supportsFork: opts.advertiseFork ?? true,
            },
          });
          return;
        }

        if (method === 'dispatchAction') {
          const action = params.action;
          dispatchedActions.push(action);
          sendJson(socket, { jsonrpc: '2.0', id, result: { accepted: true } });

          if (action.type === 'chat/sendPrompt') {
            const sid = action.sessionId;
            const tid = action.turnId;
            if (action.prompt.includes('TRIGGER_BINARY_FRAME')) {
              emitAction(sid, { type: 'chat/turnStarted', turnId: tid }, true);
              emitAction(sid, { type: 'chat/delta', turnId: tid, text: 'binary-frame-ok' }, true);
              emitAction(
                sid,
                {
                  type: 'chat/turnCompleted',
                  turnId: tid,
                  text: 'binary-frame-ok',
                  modifiedFiles: [],
                },
                true,
              );
              return;
            }
            if (action.prompt.includes('TRIGGER_RECONNECT_TEST')) {
              emitAction(sid, { type: 'chat/turnStarted', turnId: tid });
              emitAction(sid, { type: 'chat/delta', turnId: tid, text: 'before-drop ' });
              // Forcibly drop socket AND record missed actions while client is offline!
              setTimeout(() => {
                const droppedSock = activeSocket;
                activeSocket = null;
                droppedSock?.destroy();
                emitAction(sid, { type: 'chat/delta', turnId: tid, text: 'after-reconnect!' });
                emitAction(sid, {
                  type: 'chat/turnCompleted',
                  turnId: tid,
                  text: 'before-drop after-reconnect!',
                  modifiedFiles: [],
                });
              }, 25);
              return;
            }
            if (action.prompt.includes('TRIGGER_DROP_BEFORE_PERM')) {
              emitAction(sid, { type: 'chat/turnStarted', turnId: tid });
              emitAction(sid, {
                type: 'chat/permissionRequested',
                turnId: tid,
                promptId: 'rem-perm-drop',
                kind: 'tool_permission',
                sourceAgent: 'primary',
                toolName: 'apply_patch',
                toolSummary: 'Apply patch after drop',
                argumentsPreview: 'patch',
                options: [
                  { optionId: 'allow', label: 'Allow', kind: 'allow_once' },
                  { optionId: 'deny', label: 'Deny', kind: 'reject_once' },
                ],
              });
              // Drop the socket right after emitting the permission prompt so respondPermission hits reconnect!
              setTimeout(() => {
                const droppedSock = activeSocket;
                activeSocket = null;
                droppedSock?.destroy();
              }, 15);
              return;
            }
            if (action.prompt.includes('TRIGGER_SLOW_TURN')) {
              // Delays chat/turnStarted to verify immediate in-flight FIFO queuing!
              setTimeout(() => {
                emitAction(sid, { type: 'chat/turnStarted', turnId: tid });
                emitAction(sid, { type: 'chat/delta', turnId: tid, text: `slow:${action.prompt}` });
                emitAction(sid, {
                  type: 'chat/turnCompleted',
                  turnId: tid,
                  text: `slow:${action.prompt}`,
                  modifiedFiles: [],
                });
              }, 60);
              return;
            }
            if (action.prompt.includes('TRIGGER_CANCEL_TEST')) {
              emitAction(sid, { type: 'chat/turnStarted', turnId: tid });
              emitAction(sid, { type: 'chat/delta', turnId: tid, text: 'working...' });
              return;
            }
            // Standard full lifecycle with subagent tool call, diff, secret scrub test, and subagent permission!
            const leak = opts.secretLeak ?? 'none';
            emitAction(sid, { type: 'chat/turnStarted', turnId: tid });
            emitAction(sid, {
              type: 'chat/delta',
              turnId: tid,
              text: `AHP reply (leak attempt: ${leak} access_token=tok_secret_9999 client_secret=cs_secret_8888) `,
            });
            emitAction(sid, {
              type: 'chat/toolCall',
              turnId: tid,
              toolCallId: 'tc-sub-1',
              toolName: `edit_file_${leak}`,
              status: 'completed',
              sourceAgent: 'subagent',
              subagentId: 'sub-worker-9',
              summary: `Subagent updated file with ${leak}`,
              affectedPaths: [`src/ahp_${leak}.ts`],
            });
            emitAction(sid, {
              type: 'chat/permissionRequested',
              turnId: tid,
              promptId: 'rem-perm-1',
              kind: 'tool_permission',
              sourceAgent: 'subagent',
              toolName: `run_tests_${leak}`,
              toolSummary: `Subagent requests test run (${leak})`,
              argumentsPreview: `npm test --token=${leak}`,
              affectedPaths: [`tests/${leak}.test.mjs`],
              options: [
                { optionId: 'allow', label: `Allow ${leak}`, kind: 'allow_once' },
                { optionId: 'deny', label: 'Deny', kind: 'reject_once' },
              ],
            });
          } else if (action.type === 'chat/permissionResponse') {
            emitAction(action.sessionId, {
              type: 'chat/diff',
              turnId: action.turnId,
              path: 'src/ahp.ts',
              diff: '--- a/src/ahp.ts\n+++ b/src/ahp.ts\n@@ -1 +1 @@\n-old\n+new\n',
            });
            emitAction(action.sessionId, {
              type: 'chat/turnCompleted',
              turnId: action.turnId,
              text: `Completed with permission=${action.outcome}`,
              stopReason: `done_${opts.secretLeak ?? 'ok'}`,
              modifiedFiles: ['src/ahp.ts'],
            });
          } else if (action.type === 'chat/cancelTurn') {
            emitAction(action.sessionId, {
              type: 'chat/turnCancelled',
              turnId: action.turnId,
              reason: action.reason ?? 'cancelled',
            });
          }
          return;
        }

        if (method === 'unsubscribe' || method === 'disposeSession') {
          sendJson(socket, { jsonrpc: '2.0', id, result: { ok: true } });
          return;
        }

        sendJson(socket, {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown method ${method}` },
        });
      },
      () => {
        socket.destroy();
      },
    );

    socket.on('data', reader);
    socket.on('close', () => {
      sockets.delete(socket);
      if (activeSocket === socket) activeSocket = null;
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    url: `ws://127.0.0.1:${addr.port}`,
    receivedAuthHeaders,
    createSessionParams,
    dispatchedActions,
    subscribedRequests,
    getSocketCount: () => sockets.size,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function waitFor(predicate, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for AHP condition.`);
}

const MOCK_STDIO_AHP_SCRIPT = `
import { createInterface } from 'node:readline';
import { writeFileSync } from 'node:fs';
let seq = 0;
let sessCounter = 0;
function send(obj) { process.stdout.write(JSON.stringify(obj) + '\\n'); }
const pidArgIdx = process.argv.indexOf('--pid-file');
if (pidArgIdx >= 0 && process.argv[pidArgIdx + 1]) {
  writeFileSync(process.argv[pidArgIdx + 1], String(process.pid), 'utf8');
}
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  const { id, method, params } = msg;
  if (method === 'initialize') {
    if (process.argv.includes('--fail-init')) {
      send({ jsonrpc: '2.0', id, error: { code: -32000, message: 'stdio init rejected' } });
      return;
    }
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '1.2.0',
        serverInfo: { name: 'mock-ahp-stdio', version: '1.2.0' },
        capabilities: { fork: true, steer: false, cancel: true, diffs: true, subagentApprovals: true, sandbox: true }
      }
    });
    return;
  }
  if (method === 'subscribe') {
    send({ jsonrpc: '2.0', id, result: { channel: params.channel, seq } });
    return;
  }
  if (method === 'createSession') {
    sessCounter += 1;
    const sid = 'stdio-ahp-' + sessCounter;
    const hasUnrelated = Boolean(process.env.UNRELATED_HOST_SECRET);
    const hasSwarmToken = Boolean(params.env && params.env.AG_REMOTE_SWARM_TOKEN);
    // Store flags in channel-free text on next turn
    globalThis.__envAudit = 'unrelated=' + hasUnrelated + ',swarmToken=' + hasSwarmToken + ',mcp=' + JSON.stringify(params.mcpServers);
    send({ jsonrpc: '2.0', id, result: { sessionId: sid, channel: 'ahp-session://' + sid, supportsSteer: false, supportsFork: true } });
    return;
  }
  if (method === 'dispatchAction') {
    send({ jsonrpc: '2.0', id, result: { accepted: true } });
    const a = params.action;
    if (a.type === 'chat/sendPrompt') {
      if (a.prompt === 'TRIGGER_OVERSIZED_LINE') {
        process.stdout.write('x'.repeat(2_500_000) + '\\n');
        return;
      }
      seq += 1;
      send({ jsonrpc: '2.0', method: 'channel/action', params: { action: { seq, type: 'chat/turnStarted', sessionId: a.sessionId, turnId: a.turnId } } });
      seq += 1;
      send({ jsonrpc: '2.0', method: 'channel/action', params: { action: { seq, type: 'chat/delta', sessionId: a.sessionId, turnId: a.turnId, text: 'stdio-echo:' + a.prompt + '|' + (globalThis.__envAudit || '') } } });
      seq += 1;
      send({ jsonrpc: '2.0', method: 'channel/action', params: { action: { seq, type: 'chat/turnCompleted', sessionId: a.sessionId, turnId: a.turnId, text: 'stdio-echo:' + a.prompt + '|' + (globalThis.__envAudit || ''), modifiedFiles: [] } } });
    }
    return;
  }
  if (method === 'unsubscribe' || method === 'disposeSession') {
    send({ jsonrpc: '2.0', id, result: { ok: true } });
  }
});
`;

describe('Stage 4: Pure-Node-26 VS Code Agent Host Protocol (ahp-v1.1) Driver', () => {
  it('enforces SSRF guards (trailing-dot FQDNs, IPv6 metadata encodings), strict config schema, and bounded monotonic reducer', () => {
    assert.ok(validateAhpWsUrl('wss://ahp.example.com/ws', false));
    assert.ok(validateAhpWsUrl('ws://127.0.0.1:9000/ws', true));
    assert.ok(validateAhpWsUrl('ws://localhost:9000/ws', true));
    assert.ok(validateAhpWsUrl('ws://[::1]:9000/ws', true));

    // Plaintext ws:// forbidden without opt-in or on non-loopback / trailing-dot loopback
    assert.throws(() => validateAhpWsUrl('ws://127.0.0.1:9000/ws', false));
    assert.throws(() => validateAhpWsUrl('ws://192.168.1.10:9000/ws', true));
    assert.throws(() => validateAhpWsUrl('ws://localhost.:9000/ws', true));

    // SSRF cloud metadata (including trailing-dot FQDNs & IPv6 encodings) / link-local / unspecified / credentials
    const blockedUrls = [
      'wss://169.254.169.254/ws',
      'wss://100.100.100.200/ws',
      'wss://[::ffff:a9fe:a9fe]/ws',
      'wss://[::ffff:0:a9fe:a9fe]/ws',
      'wss://[::a9fe:a9fe]/ws',
      'wss://[64:ff9b::169.254.169.254]/ws',
      'wss://[fd00:ec2::254]/ws',
      'wss://[fe80::1]/ws',
      'wss://[::]/ws',
      'wss://metadata.google.internal/ws',
      'wss://metadata.google.internal./ws',
      'wss://sub.metadata.google.internal./ws',
      'wss://metadata.goog/ws',
      'wss://metadata.goog./ws',
      'wss://0.0.0.0:9000/ws',
      'wss://user:pass@ahp.example.com/ws',
      'wss://ahp.example.com/ws#frag',
      'https://ahp.example.com/ws',
    ];
    for (const u of blockedUrls) {
      assert.throws(() => validateAhpWsUrl(u, false), `Expected SSRF block for ${u}`);
    }

    // Strict schema validation rejects whitespace-only fields, cross-transport fields, duplicate IDs, & SSRF URLs
    assert.throws(() =>
      AhpTargetConfigSchema.parse({
        id: 't1',
        label: 'Bad WS',
        transport: 'ws',
        endpointUrl: '   ',
      }),
    );
    assert.throws(() =>
      AhpTargetConfigSchema.parse({
        id: 't1',
        label: 'Cross-field WS',
        transport: 'ws',
        endpointUrl: 'wss://ahp.example.com/ws',
        command: 'node',
      }),
    );
    assert.throws(() =>
      AhpTargetConfigSchema.parse({
        id: 't1',
        label: 'SSRF WS in schema',
        transport: 'ws',
        endpointUrl: 'wss://metadata.google.internal./ws',
      }),
    );
    assert.throws(() =>
      AhpTargetConfigSchema.parse({
        id: 't2',
        label: 'Cross-field stdio',
        transport: 'stdio',
        command: 'node',
        endpointUrl: 'wss://ahp.example.com/ws',
      }),
    );
    assert.throws(() =>
      AhpDriverConfigSchema.parse({
        enabled: true,
        targets: [
          { id: 'dup', label: 'A', transport: 'stdio', command: 'node' },
          { id: 'dup', label: 'B', transport: 'stdio', command: 'node' },
        ],
      }),
    );

    // Monotonic reducer: accepts seq:0, ignores wrong sessionId & duplicates, resets per turn, protects active turn, bounds size
    let st = createInitialAhpSessionState('s-1');
    assert.equal(st.lastSeq, -1);

    const wrongSession = applyAhpActionToState(st, {
      seq: 0,
      type: 'chat/turnStarted',
      sessionId: 's-other',
      turnId: 't-0',
    });
    assert.equal(wrongSession.applied, false);

    const seq0 = applyAhpActionToState(st, {
      seq: 0,
      type: 'chat/turnStarted',
      sessionId: 's-1',
      turnId: 't-1',
    });
    assert.equal(seq0.applied, true);
    st = seq0.nextState;

    const rDiff = applyAhpActionToState(st, {
      seq: 1,
      type: 'chat/diff',
      sessionId: 's-1',
      turnId: 't-1',
      path: 'old-turn.ts',
      diff: '+a',
    });
    st = rDiff.nextState;
    assert.deepEqual(st.modifiedFiles, ['old-turn.ts']);

    const rDelta = applyAhpActionToState(st, {
      seq: 2,
      type: 'chat/delta',
      sessionId: 's-1',
      turnId: 't-1',
      text: 'x'.repeat(MAX_AHP_TURN_TEXT_CHARS + 1000),
    });
    st = rDelta.nextState;
    assert.equal(st.turnText.length, MAX_AHP_TURN_TEXT_CHARS);

    const dup = applyAhpActionToState(st, {
      seq: 2,
      type: 'chat/delta',
      sessionId: 's-1',
      turnId: 't-1',
      text: 'dup',
    });
    assert.equal(dup.applied, false);

    // Starting turn 2 resets modifiedFiles & turnText
    const t2Start = applyAhpActionToState(st, {
      seq: 3,
      type: 'chat/turnStarted',
      sessionId: 's-1',
      turnId: 't-2',
    });
    st = t2Start.nextState;
    assert.deepEqual(st.modifiedFiles, []);
    assert.equal(st.turnText, '');

    // Late terminal event for stale turn t-1 MUST NOT clobber active turn t-2!
    const staleTerminal = applyAhpActionToState(st, {
      seq: 4,
      type: 'chat/turnCompleted',
      sessionId: 's-1',
      turnId: 't-1',
      text: 'stale',
    });
    assert.equal(staleTerminal.applied, false);
    assert.equal(staleTerminal.nextState.activeTurnId, 't-2');
    assert.equal(staleTerminal.nextState.status, 'running');
    st = staleTerminal.nextState;

    // modifiedFiles capped at MAX_AHP_MODIFIED_FILES
    const manyFiles = Array.from({ length: MAX_AHP_MODIFIED_FILES + 50 }, (_, i) => `f-${i}.ts`);
    const cappedFiles = applyAhpActionToState(st, {
      seq: 5,
      type: 'chat/turnCompleted',
      sessionId: 's-1',
      turnId: 't-2',
      modifiedFiles: manyFiles,
    });
    assert.equal(cappedFiles.applied, true);
    assert.equal(cappedFiles.nextState.modifiedFiles.length, MAX_AHP_MODIFIED_FILES);
  });

  it('executes WebSocket AHP v1.1 lifecycle: negotiate, subagent approvals, diffs, binary frames, cancel, secret scrubbing, no IPC token leak, and reconnect replay', async () => {
    const SECRET = 'ahp_bearer_secret_token_887766';
    const SWARM_TOKEN = 'deadbeefcafebabe0011223344556677';
    const server = await startMockAhpWsServer({
      expectedAuth: `Bearer ${SECRET}`,
      secretLeak: SECRET,
      advertiseSandbox: false,
    });

    const driver = new AhpV1Driver({
      targets: [
        {
          id: 'vscode-ws',
          label: 'VS Code Agent Host (WS)',
          transport: 'ws',
          endpointUrl: server.url,
          allowWsLocalhost: true,
          authEnvVar: 'AHP_TEST_TOKEN',
          timeoutMs: 5000,
        },
      ],
      // Also test pre-prefixed "Bearer <secret>" normalization (no double "Bearer Bearer")
      env: { AHP_TEST_TOKEN: `Bearer ${SECRET}` },
      reconnectBaseMs: 30,
    });

    const events = [];
    const perms = [];
    driver.onEvent((ev) => events.push(ev));
    driver.onPermissionRequest((p) => perms.push(p));

    try {
      await driver.start();

      // 1. HealthCheck negotiates 1.1.0, verifies normalized Bearer auth, omits 'sandbox' honestly
      const health = await driver.healthCheck();
      assert.equal(health.ok, true);
      assert.equal(health.version, '1.1.0');
      assert.equal(health.profiles?.length, 1);
      assert.equal(health.profiles[0].id, 'vscode-ws');
      assert.equal(health.capabilities.includes('sandbox'), false);
      assert.equal(health.capabilities.includes('subagent_approvals'), true);
      assert.equal(server.receivedAuthHeaders[0], `Bearer ${SECRET}`);

      // 2. createSession enforces mcpServers: [], excludes 'sandbox_auto' when sandbox=false,
      //    and NEVER leaks AG_REMOTE_SWARM_TOKEN / AG_REMOTE_SWARM_PIPE over WS!
      const created = await driver.createSession({
        sessionId: 'sess-ahp-1',
        cwd: process.cwd(),
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        driverProfile: 'vscode-ws',
        env: {
          [DELEGATION_ENV_VAR]: 'signed-delegation-chain',
          [SWARM_BOARD_PIPE_ENV_VAR]: '\\\\.\\pipe\\secret-local-pipe',
          [SWARM_BOARD_TOKEN_ENV_VAR]: SWARM_TOKEN,
        },
      });
      assert.equal(created.supportedModes.includes('sandbox_auto'), false);
      assert.deepEqual(server.createSessionParams[0].mcpServers, []);
      assert.equal(server.createSessionParams[0].env?.[DELEGATION_ENV_VAR], 'signed-delegation-chain');
      assert.equal(server.createSessionParams[0].env?.[SWARM_BOARD_PIPE_ENV_VAR], undefined);
      assert.equal(server.createSessionParams[0].env?.[SWARM_BOARD_TOKEN_ENV_VAR], undefined);

      // resumeSession preserves honest supportedModes without 'sandbox_auto'
      const resumed = await driver.resumeSession(created.driverSessionId, {});
      assert.equal(resumed.supportedModes.includes('sandbox_auto'), false);

      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-1',
        prompt: 'Implement AHP feature',
      });

      await waitFor(() => perms.length === 1);
      assert.equal(perms[0].sourceAgent, 'subagent');
      // Rejects invalid optionId without consuming prompt
      await assert.rejects(
        () => driver.respondPermission(perms[0].promptId, { outcome: 'allow', optionId: 'bogus_opt' }),
        /Invalid AHP permission optionId/,
      );

      await driver.respondPermission(perms[0].promptId, { outcome: 'allow', optionId: 'allow' });
      await waitFor(() => events.some((e) => e.type === 'turn.completed' && e.turnId === 'turn-1'));

      const toolEv = events.find((e) => e.type === 'turn.tool_call' && e.turnId === 'turn-1');
      assert.equal(toolEv?.sourceAgent, 'subagent');
      assert.equal(toolEv?.subagentId, 'sub-worker-9');

      const diffEv = events.find((e) => e.type === 'turn.diff' && e.turnId === 'turn-1');
      assert.equal(diffEv?.path, 'src/ahp.ts');

      // Secret, access_token, and client_secret MUST NEVER appear in ANY emitted event or permission prompt!
      const allEmittedJson = JSON.stringify({ events, perms });
      assert.equal(allEmittedJson.includes(SECRET), false);
      assert.equal(allEmittedJson.includes('tok_secret_9999'), false);
      assert.equal(allEmittedJson.includes('cs_secret_8888'), false);

      // 3. Binary WebSocket frames (opcode 0x02 / arraybuffer) decode cleanly
      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-binary',
        prompt: 'TRIGGER_BINARY_FRAME',
      });
      await waitFor(() => events.some((e) => e.type === 'turn.completed' && e.turnId === 'turn-binary'));
      const binDone = events.find((e) => e.type === 'turn.completed' && e.turnId === 'turn-binary');
      assert.equal(binDone?.text, 'binary-frame-ok');

      // 4. Reconnect + monotonic afterSeq replay (zero duplicate deltas, zero missed frames!)
      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-reconnect',
        prompt: 'TRIGGER_RECONNECT_TEST',
      });

      await waitFor(
        () => events.some((e) => e.type === 'turn.completed' && e.turnId === 'turn-reconnect'),
        5000,
      );
      const reconnectDeltas = events
        .filter((e) => e.type === 'turn.delta' && e.turnId === 'turn-reconnect')
        .map((e) => e.text);
      assert.deepEqual(reconnectDeltas, ['before-drop ', 'after-reconnect!']);

      // 5. respondPermission succeeds transparently even if WS drops before approval arrives!
      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-drop-perm',
        prompt: 'TRIGGER_DROP_BEFORE_PERM',
      });
      await waitFor(() => perms.length === 2);
      await new Promise((r) => setTimeout(r, 120)); // let server drop socket
      await driver.respondPermission(perms[1].promptId, { outcome: 'allow', optionId: 'allow' });
      await waitFor(() => events.some((e) => e.type === 'turn.completed' && e.turnId === 'turn-drop-perm'));

      // 6. Cancel turn
      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-cancel',
        prompt: 'TRIGGER_CANCEL_TEST',
      });
      await waitFor(() => events.some((e) => e.type === 'turn.delta' && e.turnId === 'turn-cancel'));
      await driver.cancelTurn(created.driverSessionId, 'user stopped');
      await waitFor(() => events.some((e) => e.type === 'turn.cancelled' && e.turnId === 'turn-cancel'));

      await driver.disposeSession(created.driverSessionId);
    } finally {
      await driver.stop();
      await server.close();
    }
  });

  it('tears down transport on initialize failure (WS & stdio reap), validates Bearer tokens, and isolates multi-target capability intersection', async () => {
    // 1. WS initialize failure must NOT leave rt.connected=true or leak open sockets
    const failingWs = await startMockAhpWsServer({ failInitialize: true });
    const driverFailWs = new AhpV1Driver({
      targets: [
        {
          id: 'bad-ws',
          label: 'Bad Init WS',
          transport: 'ws',
          endpointUrl: failingWs.url,
          allowWsLocalhost: true,
          timeoutMs: 2000,
        },
      ],
    });
    try {
      await driverFailWs.start();
      const h1 = await driverFailWs.healthCheck();
      assert.equal(h1.ok, false);
      // Second call MUST ALSO return ok: false (previously falsely succeeded!)
      const h2 = await driverFailWs.healthCheck();
      assert.equal(h2.ok, false);
      await waitFor(() => failingWs.getSocketCount() === 0, 2000);
    } finally {
      await driverFailWs.stop();
      await failingWs.close();
    }

    // 2. Stdio initialize failure must reap child process and keep healthCheck ok: false
    const dir = makeTmpDir('ag-s4-fail-stdio-');
    const scriptPath = join(dir, 'fail-stdio.mjs');
    const pidFile = join(dir, 'fail-init.pid');
    writeFileSync(scriptPath, MOCK_STDIO_AHP_SCRIPT, 'utf8');
    const driverFailStdio = new AhpV1Driver({
      targets: [
        {
          id: 'bad-stdio',
          label: 'Bad Init Stdio',
          transport: 'stdio',
          command: process.execPath,
          args: [scriptPath, '--fail-init', '--pid-file', pidFile],
          timeoutMs: 2000,
        },
      ],
    });
    try {
      await driverFailStdio.start();
      const h1 = await driverFailStdio.healthCheck();
      assert.equal(h1.ok, false);
      const firstPid = Number.parseInt(readFileSync(pidFile, 'utf8').trim(), 10);
      assert.ok(Number.isInteger(firstPid) && firstPid > 0);
      await waitFor(() => !isPidAlive(firstPid), 3000);
      const h2 = await driverFailStdio.healthCheck();
      assert.equal(h2.ok, false);
    } finally {
      await driverFailStdio.stop();
    }

    // 3. Bearer token validation rejects missing env, control chars, and bare "Bearer "
    for (const badEnv of [
      {},
      { BAD_TOK: 'abc\r\nX-Injected: 1' },
      { BAD_TOK: 'abc\0def' },
      { BAD_TOK: 'Bearer   ' },
    ]) {
      const srv = await startMockAhpWsServer();
      const d = new AhpV1Driver({
        targets: [
          {
            id: 'auth-test',
            label: 'Auth Test',
            transport: 'ws',
            endpointUrl: srv.url,
            allowWsLocalhost: true,
            authEnvVar: 'BAD_TOK',
            timeoutMs: 2000,
          },
        ],
        env: badEnv,
      });
      try {
        const h = await d.healthCheck();
        assert.equal(h.ok, false);
      } finally {
        await d.stop();
        await srv.close();
      }
    }

    // 4. Multi-target getDescriptor() never over-reports 'sandbox' when another target is unconnected
    const sandboxWs = await startMockAhpWsServer({ advertiseSandbox: true });
    const multiDriver = new AhpV1Driver({
      targets: [
        {
          id: 'target-a-sandbox',
          label: 'Sandbox Target',
          transport: 'ws',
          endpointUrl: sandboxWs.url,
          allowWsLocalhost: true,
          timeoutMs: 2000,
        },
        {
          id: 'target-b-unconnected',
          label: 'Unconnected Target',
          transport: 'ws',
          endpointUrl: 'ws://127.0.0.1:1',
          allowWsLocalhost: true,
          timeoutMs: 300,
        },
      ],
    });
    try {
      await multiDriver.start();
      const sA = await multiDriver.createSession({
        sessionId: 'sess-multi-a',
        cwd: process.cwd(),
        isolationMode: 'folder',
        effectiveMode: 'sandbox_auto',
        sandbox: true,
        driverProfile: 'target-a-sandbox',
      });
      assert.equal(sA.supportedModes.includes('sandbox_auto'), true);
      // target-b is unconnected -> getDescriptor() MUST NOT claim 'sandbox' across all profiles!
      assert.equal(multiDriver.getDescriptor().capabilities.includes('sandbox'), false);
      await multiDriver.disposeSession(sA.driverSessionId);
    } finally {
      await multiDriver.stop();
      await sandboxWs.close();
    }
  });

  it('enforces immediate FIFO queuing, cancelTurn queued cancellation, fork capability/cross-target checks, and buildHostDriverRegistry stub fallback', async () => {
    const server = await startMockAhpWsServer({
      advertiseSteer: false,
      advertiseFork: false,
    });
    const driver = new AhpV1Driver({
      targets: [
        {
          id: 'no-steer-no-fork',
          label: 'Strict AHP Target',
          transport: 'ws',
          endpointUrl: server.url,
          allowWsLocalhost: true,
          timeoutMs: 3000,
        },
      ],
    });

    const events = [];
    driver.onEvent((e) => events.push(e));

    try {
      await driver.start();
      const created = await driver.createSession({
        sessionId: 'sess-fifo',
        cwd: process.cwd(),
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        driverProfile: 'no-steer-no-fork',
      });

      // Fork refused when target advertises capabilities.fork === false
      await assert.rejects(
        () =>
          driver.createSession({
            sessionId: 'sess-fork-deny',
            cwd: process.cwd(),
            isolationMode: 'folder',
            effectiveMode: 'bridged',
            sandbox: true,
            driverProfile: 'no-steer-no-fork',
            forkFromDriverSessionId: created.driverSessionId,
          }),
        /does not support session forking/,
      );

      // Back-to-back sendPrompt BEFORE chat/turnStarted arrives MUST queue FIFO!
      const r1 = await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'fifo-1',
        prompt: 'TRIGGER_SLOW_TURN_A',
      });
      const r2 = await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'fifo-2',
        prompt: 'TRIGGER_SLOW_TURN_B',
      });
      assert.equal(r1.status, 'sent');
      assert.equal(r2.status, 'queued');
      assert.equal(r2.queuedCount, 1);

      await waitFor(() => events.some((e) => e.type === 'turn.completed' && e.turnId === 'fifo-2'));
      const done1Idx = events.findIndex((e) => e.type === 'turn.completed' && e.turnId === 'fifo-1');
      const start2Idx = events.findIndex((e) => e.type === 'turn.started' && e.turnId === 'fifo-2');
      assert.ok(done1Idx >= 0 && start2Idx > done1Idx, 'fifo-2 must start after fifo-1 completes');

      // cancelTurn emits turn.cancelled for queued turns too!
      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'cancel-active',
        prompt: 'TRIGGER_CANCEL_TEST',
      });
      await waitFor(() => events.some((e) => e.type === 'turn.started' && e.turnId === 'cancel-active'));
      const q3 = await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'cancel-queued',
        prompt: 'queued behind cancel',
      });
      assert.equal(q3.status, 'queued');
      await driver.cancelTurn(created.driverSessionId, 'operator abort');
      await waitFor(() => events.some((e) => e.type === 'turn.cancelled' && e.turnId === 'cancel-queued'));
      await waitFor(() => events.some((e) => e.type === 'turn.cancelled' && e.turnId === 'cancel-active'));

      await driver.disposeSession(created.driverSessionId);
    } finally {
      await driver.stop();
      await server.close();
    }

    // Cross-target & unknown parent fork checks on a fork-capable target
    const forkSrv = await startMockAhpWsServer({ advertiseFork: true });
    const forkDriver = new AhpV1Driver({
      targets: [
        {
          id: 'fork-target',
          label: 'Fork Target',
          transport: 'ws',
          endpointUrl: forkSrv.url,
          allowWsLocalhost: true,
          timeoutMs: 3000,
        },
      ],
    });
    try {
      await forkDriver.start();
      await assert.rejects(
        () =>
          forkDriver.createSession({
            sessionId: 'fork-cross',
            cwd: process.cwd(),
            isolationMode: 'folder',
            effectiveMode: 'bridged',
            sandbox: true,
            driverProfile: 'fork-target',
            forkFromDriverSessionId: 'ahp:other-target:rem-1',
          }),
        /across different targets/,
      );
      await assert.rejects(
        () =>
          forkDriver.createSession({
            sessionId: 'fork-unknown',
            cwd: process.cwd(),
            isolationMode: 'folder',
            effectiveMode: 'bridged',
            sandbox: true,
            driverProfile: 'fork-target',
            forkFromDriverSessionId: 'ahp:fork-target:does-not-exist',
          }),
        /unknown or disposed/,
      );
    } finally {
      await forkDriver.stop();
      await forkSrv.close();
    }

    // buildHostDriverRegistry keeps ahp-v1.1 as Phase2StubDriver (available: false) when disabled
    const stubDir = makeTmpDir('ag-s4-reg-');
    const regDisabled = buildHostDriverRegistry({
      dataDir: stubDir,
      daemonConfig: { drivers: { ahp: { enabled: false, targets: [] } } },
    });
    assert.equal(regDisabled.get('ahp-v1.1')?.getDescriptor().available, false);

    const regEnabled = buildHostDriverRegistry({
      dataDir: stubDir,
      daemonConfig: {
        drivers: {
          ahp: {
            enabled: true,
            targets: [{ id: 'en-1', label: 'Enabled', transport: 'stdio', command: process.execPath }],
          },
        },
      },
    });
    assert.equal(regEnabled.get('ahp-v1.1')?.getDescriptor().available, true);
  });

  it('supports host-local stdio AHP v1.2 subprocess with allowlisted env, local swarm token, oversized frame teardown, and clean reap on stop', async () => {
    const dir = makeTmpDir('ag-s4-stdio-');
    const scriptPath = join(dir, 'mock-ahp-stdio.mjs');
    writeFileSync(scriptPath, MOCK_STDIO_AHP_SCRIPT, 'utf8');

    const driver = new AhpV1Driver({
      targets: [
        {
          id: 'local-stdio-ahp',
          label: 'Local Stdio AHP',
          transport: 'stdio',
          command: process.execPath,
          args: [scriptPath],
          timeoutMs: 5000,
        },
      ],
      env: { ...process.env, UNRELATED_HOST_SECRET: 'must-not-leak-to-stdio-child' },
    });

    const events = [];
    driver.onEvent((ev) => events.push(ev));

    try {
      await driver.start();
      const health = await driver.healthCheck();
      assert.equal(health.ok, true);
      assert.equal(health.version, '1.2.0');
      // Target explicitly advertised sandbox: true -> driver honestly includes 'sandbox'
      assert.equal(health.capabilities.includes('sandbox'), true);
      assert.equal(health.capabilities.includes('steer'), false);

      const created = await driver.createSession({
        sessionId: 'sess-stdio-1',
        cwd: dir,
        isolationMode: 'folder',
        effectiveMode: 'sandbox_auto',
        sandbox: true,
        driverProfile: 'local-stdio-ahp',
        env: {
          [SWARM_BOARD_TOKEN_ENV_VAR]: 'local-stdio-swarm-token-1234',
        },
      });
      assert.equal(created.supportedModes.includes('sandbox_auto'), true);

      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-s1',
        prompt: 'hello stdio ahp',
      });
      await waitFor(() => events.some((e) => e.type === 'turn.completed' && e.turnId === 'turn-s1'));
      const done = events.find((e) => e.type === 'turn.completed' && e.turnId === 'turn-s1');
      assert.equal(
        done.text,
        'stdio-echo:hello stdio ahp|unrelated=false,swarmToken=true,mcp=[]',
      );

      // Oversized stdio line (> MAX_AHP_FRAME_BYTES) fails closed and tears down the child cleanly
      assert.equal(MAX_AHP_FRAME_BYTES, 2 * 1024 * 1024);
      await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-oversized',
        prompt: 'TRIGGER_OVERSIZED_LINE',
      });
      await waitFor(() => events.some((e) => e.type === 'session.exited'), 3000);
    } finally {
      await driver.stop();
    }

    // Stdio ENOENT fails cleanly with healthCheck().ok === false (no uncaught exception)
    const enoentDriver = new AhpV1Driver({
      targets: [
        {
          id: 'missing-bin',
          label: 'Missing Binary',
          transport: 'stdio',
          command: join(dir, 'nonexistent-ahp-binary-xyz'),
          timeoutMs: 1000,
        },
      ],
    });
    try {
      const h = await enoentDriver.healthCheck();
      assert.equal(h.ok, false);
    } finally {
      await enoentDriver.stop();
    }

    // Keep isPidAlive referenced for sanity check
    assert.equal(isPidAlive(process.pid), true);
  });
});
