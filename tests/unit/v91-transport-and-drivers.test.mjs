import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  accessSync,
  constants as fsConstants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

import { generateEd25519KeyPair } from '../../packages/protocol/dist/index.js';
import {
  HttpsMtlsTransportAdapter,
  isConnectTimeoutError,
  MultiTransportAdapter,
  OverlayHttpsTransportAdapter,
  RelayWssTransportAdapter,
} from '../../packages/transport/dist/index.js';
import {
  AgyAcpDriver,
  AgySdkDriver,
} from '../../packages/drivers/dist/index.js';

// ---------------------------------------------------------------------------
// Shared Helpers
// ---------------------------------------------------------------------------

function makeHostCard(kp) {
  return {
    schemaVersion: 1,
    hostId: kp.hostId,
    displayName: 'v91-test-host',
    publicKeyPem: kp.publicKeyPem,
    daemonVersion: '9.1.0',
    resources: {
      platform: 'win32',
      arch: 'x64',
      cpuCount: 8,
      memoryBytes: 16 * 1024 ** 3,
      freeMemoryBytes: 8 * 1024 ** 3,
    },
    drivers: [],
    transports: [{ kind: 'https-mtls', endpoint: 'https://192.0.2.10:8443' }],
    workspaces: [],
    maxAllowedMode: 'sandbox_auto',
    activeSessions: 0,
    pendingCreations: 0,
    issuedAt: new Date().toISOString(),
  };
}

function waitForEvent(emitter, predicate, timeoutMs = 8_000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      unsub?.();
      reject(new Error(`Timed out after ${timeoutMs}ms waiting for expected event.`));
    }, timeoutMs);
    timer.unref();

    const unsub = emitter.onEvent((ev) => {
      if (predicate(ev)) {
        clearTimeout(timer);
        unsub();
        resolve(ev);
      }
    });
  });
}

function findPythonOnPath() {
  const pathEnv = process.env.PATH ?? process.env.Path ?? '';
  const dirs = pathEnv.split(delimiter).filter(Boolean);
  const names = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];
  const exts =
    process.platform === 'win32'
      ? (process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)
      : [''];

  for (const name of names) {
    for (const dir of dirs) {
      for (const ext of exts) {
        const candidate = join(dir, `${name}${ext}`);
        if (!existsSync(candidate)) continue;
        try {
          if (!statSync(candidate).isFile()) continue;
          if (process.platform !== 'win32') {
            accessSync(candidate, fsConstants.X_OK);
          }
          const ver = execFileSync(candidate, ['--version'], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
            timeout: 3000,
          }).trim();
          if (/Python\s+3\.\d+/i.test(ver)) {
            return candidate;
          }
        } catch {
          // try next candidate
        }
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Mock ACP Process & Mock Python SDK Worker Scripts
// ---------------------------------------------------------------------------

const MOCK_V91_ACP_SCRIPT = `
import { createInterface } from 'node:readline';

const argv = process.argv.slice(2);
const supportsSteer = argv.includes('--with-steer');
const sessions = new Map();
const activeTurnCancels = new Map();
let seq = 0;

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\\n');
}

function sleepWithCancel(ms, sessionId) {
  return new Promise((resolve) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      activeTurnCancels.delete(sessionId);
      resolve({ cancelled: false });
    }, ms);
    activeTurnCancels.set(sessionId, () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      activeTurnCancels.delete(sessionId);
      resolve({ cancelled: true });
    });
  });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return;
  }

  const { id, method, params = {} } = msg;

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: 'mock-v91-acp', version: '9.1.0-mock' },
        agentCapabilities: {
          loadSession: true,
          modes: [{ id: 'default', name: 'Default' }],
          promptCapabilities: supportsSteer ? { steer: true } : {},
          sessionCapabilities: { fork: true, resume: true, ...(supportsSteer ? { steer: true } : {}) },
        },
      },
    });
    return;
  }

  if (method === 'session/new') {
    const sessionId = 'acp-v91-' + (++seq);
    sessions.set(sessionId, { sessionId });
    send({
      jsonrpc: '2.0',
      id,
      result: {
        sessionId,
        capabilities: { fork: true, ...(supportsSteer ? { steer: true } : {}) },
      },
    });
    return;
  }

  if (method === 'session/cancel') {
    const cancelFn = activeTurnCancels.get(params.sessionId);
    if (cancelFn) cancelFn();
    return;
  }

  if (method === 'session/prompt') {
    const sessionId = params.sessionId;
    const turnId = params.turnId;
    const promptText = Array.isArray(params.prompt)
      ? params.prompt.map((p) => p.text || '').join('')
      : String(params.prompt || '');

    if (promptText.startsWith('SLOW:')) {
      const ms = Number.parseInt(promptText.slice('SLOW:'.length), 10) || 4000;
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'slow-start:' } },
        },
      });
      const waitRes = await sleepWithCancel(ms, sessionId);
      if (waitRes.cancelled) {
        send({ jsonrpc: '2.0', id, result: { stopReason: 'cancelled' } });
        return;
      }
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'done:' + promptText } },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    if (promptText === 'PATHS_TEST') {
      // 1. Read-only tools must NOT pollute modifiedFiles
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-read',
            toolName: 'read_file',
            status: 'completed',
            locations: [{ path: '/V:/Work/ReadOnly.cs' }, { path: 'V:\\\\Work\\\\AlsoReadOnly.cs' }],
          },
        },
      });
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-grep',
            toolName: 'grep_search',
            status: 'completed',
            rawInput: { path: 'V:/Work/Searched.cs' },
          },
        },
      });
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-ls',
            toolName: 'list_dir',
            status: 'completed',
            rawInput: { directory: 'V:\\\\Work' },
          },
        },
      });
      // 2. Mutating tool with Windows /V:/ + V:\\ casing duplicates + file:/// URI
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-edit',
            toolName: 'edit_file',
            status: 'completed',
            locations: [
              { path: '/V:/Work/Foo.cs' },
              { path: 'V:\\\\Work\\\\foo.cs' },
              { uri: 'file:///V:/Work/FOO.CS' },
            ],
          },
        },
      });
      // 3. Mutating tool touching ONLY Antigravity internal scratch/task logs -> must be excluded
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-scratch',
            toolName: 'write_file',
            status: 'completed',
            rawInput: {
              targetFile: 'C:\\\\Users\\\\Administrator\\\\.gemini\\\\antigravity-cli\\\\brain\\\\conv-1\\\\task-1.log',
              path: 'C:\\\\Users\\\\Administrator\\\\.gemini\\\\antigravity\\\\brain\\\\conv-1\\\\.system_generated\\\\steps\\\\5\\\\output.txt',
            },
          },
        },
      });
      // 4. Second mutating tool with percent-encoded file:/// URI
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-replace',
            toolName: 'replace_file_content',
            status: 'completed',
            rawInput: { TargetFile: 'file:///V:/Work/Bar%20File.cs' },
          },
        },
      });
      // 5. Diff events: duplicate Foo.cs in lowercase + scratch log diff
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'diff', path: '/V:/Work/foo.cs', diff: '+change' },
        },
      });
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'diff',
            path: 'C:\\\\Users\\\\Administrator\\\\.gemini\\\\antigravity-cli\\\\brain\\\\conv-1\\\\task-9.log',
            diff: '+internal',
          },
        },
      });
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'PATHS_OK' } },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId,
        turnId,
        update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'ECHO:' + promptText } },
      },
    });
    send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
  }
});
`;

const MOCK_V91_SDK_WORKER_PY = `
import json
import sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "worker/init":
        sid = params.get("sessionId") or "sdk-sess-1"
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "sessionId": sid,
                "supportedModes": ["bridged", "sandbox_auto", "turbo"],
                "supportsSteer": True,
                "supportsFork": True,
            },
        })
    elif method == "worker/prompt":
        sid = params.get("sessionId")
        tid = params.get("turnId")
        send({"jsonrpc": "2.0", "id": req_id, "result": {"accepted": True, "turnId": tid}})
        send({"jsonrpc": "2.0", "method": "turn.started", "params": {"sessionId": sid, "turnId": tid}})
        send({
            "jsonrpc": "2.0",
            "method": "turn.tool_call",
            "params": {
                "sessionId": sid,
                "turnId": tid,
                "toolCallId": "tc-sdk-read",
                "toolName": "read_file",
                "status": "completed",
                "affectedPaths": ["/V:/Work/ReadOnly.cs"],
            },
        })
        send({
            "jsonrpc": "2.0",
            "method": "turn.tool_call",
            "params": {
                "sessionId": sid,
                "turnId": tid,
                "toolCallId": "tc-sdk-grep",
                "toolName": "grep_search",
                "status": "completed",
                "affectedPaths": ["V:\\\\Work\\\\GrepOnly.cs"],
            },
        })
        send({
            "jsonrpc": "2.0",
            "method": "turn.tool_call",
            "params": {
                "sessionId": sid,
                "turnId": tid,
                "toolCallId": "tc-sdk-edit",
                "toolName": "edit_file",
                "status": "completed",
                "affectedPaths": [
                    "/V:/Work/Foo.cs",
                    "V:\\\\Work\\\\foo.cs",
                    "C:\\\\Users\\\\Administrator\\\\.gemini\\\\antigravity-cli\\\\brain\\\\conv-1\\\\task-1.log",
                ],
            },
        })
        send({
            "jsonrpc": "2.0",
            "method": "turn.diff",
            "params": {"sessionId": sid, "turnId": tid, "path": "/V:/Work/FOO.CS", "diff": "+sdk"},
        })
        send({
            "jsonrpc": "2.0",
            "method": "turn.diff",
            "params": {
                "sessionId": sid,
                "turnId": tid,
                "path": "C:\\\\Users\\\\Administrator\\\\.gemini\\\\antigravity-cli\\\\brain\\\\conv-1\\\\task-7.log",
                "diff": "+scratch",
            },
        })
        # Deliberately include read-only & scratch paths in worker turn.completed modifiedFiles
        # (matching agy-sdk-worker.py) to prove AgySdkDriver filters them out!
        send({
            "jsonrpc": "2.0",
            "method": "turn.completed",
            "params": {
                "sessionId": sid,
                "turnId": tid,
                "text": "SDK_PATHS_OK",
                "stopReason": "end_turn",
                "modifiedFiles": [
                    "/V:/Work/ReadOnly.cs",
                    "V:\\\\Work\\\\GrepOnly.cs",
                    "/V:/Work/Foo.cs",
                    "V:\\\\Work\\\\foo.cs",
                    "C:\\\\Users\\\\Administrator\\\\.gemini\\\\antigravity-cli\\\\brain\\\\conv-1\\\\task-1.log",
                ],
            },
        })
    elif method == "worker/shutdown":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
        break
`;

let rootTmp;
let mockAcpPath;
let mockSdkWorkerPath;
let workDir;
let pythonExe;

before(() => {
  rootTmp = mkdtempSync(join(tmpdir(), 'ag-remote-v91-td-'));
  mockAcpPath = join(rootTmp, 'mock-v91-acp.mjs');
  mockSdkWorkerPath = join(rootTmp, 'mock-v91-sdk-worker.py');
  workDir = join(rootTmp, 'workspace');
  mkdirSync(workDir, { recursive: true });
  writeFileSync(mockAcpPath, MOCK_V91_ACP_SCRIPT, 'utf8');
  writeFileSync(mockSdkWorkerPath, MOCK_V91_SDK_WORKER_PY, 'utf8');
  pythonExe = findPythonOnPath();
});

after(() => {
  if (rootTmp && existsSync(rootTmp)) {
    rmSync(rootTmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 1. Bug #4: Abortable Connect Timeouts & Immediate Disconnect State
// ---------------------------------------------------------------------------

describe('v9.1.0 #4: TransportAdapter abortable connect timeouts & immediate disconnect state', () => {
  const hostKp = generateEd25519KeyPair();
  const card = makeHostCard(hostKp);

  it('HttpsMtlsTransportAdapter clamps timeoutMs and aborts hanging probe socket immediately without lingering 15s', async () => {
    const activeSockets = new Set();
    let requestCount = 0;
    const server = createHttpServer((_req, _res) => {
      requestCount += 1;
      // Intentionally never respond to simulate blackholed/hanging peer.
    });
    server.on('connection', (sock) => {
      activeSockets.add(sock);
      sock.once('close', () => activeSockets.delete(sock));
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    try {
      const adapter = new HttpsMtlsTransportAdapter({
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'https-mtls',
        endpoint: `http://127.0.0.1:${port}`,
        connectTimeoutMs: 15_000,
      });

      // 1. Bounded timeoutMs (150ms) aborts well before 15s default
      const t0 = performance.now();
      await assert.rejects(
        () => adapter.connect({ timeoutMs: 150 }),
        (err) => isConnectTimeoutError(err),
      );
      const elapsedTimeoutMs = performance.now() - t0;
      assert.ok(
        elapsedTimeoutMs < 2_000,
        `Expected clamped 150ms timeout well under 2000ms, took ${elapsedTimeoutMs.toFixed(1)}ms`,
      );
      assert.equal(adapter.isConnected(), false);

      // 2. External AbortSignal cancels in-flight probe promptly
      const ac = new AbortController();
      const abortTimer = setTimeout(() => ac.abort(new Error('probe cancelled by caller')), 80);
      abortTimer.unref();
      const t1 = performance.now();
      await assert.rejects(
        () => adapter.connect({ timeoutMs: 10_000, signal: ac.signal }),
        /probe cancelled by caller|abort/i,
      );
      clearTimeout(abortTimer);
      const elapsedAbortMs = performance.now() - t1;
      assert.ok(
        elapsedAbortMs < 2_000,
        `Expected AbortSignal cancellation well under 2000ms, took ${elapsedAbortMs.toFixed(1)}ms`,
      );
      assert.equal(adapter.isConnected(), false);

      // 3. Pre-aborted signal fails immediately without sending a network request
      const countBeforePreAbort = requestCount;
      const preAborted = new AbortController();
      preAborted.abort(new Error('pre-aborted probe'));
      await assert.rejects(
        () => adapter.connect({ signal: preAborted.signal }),
        /pre-aborted probe/i,
      );
      assert.equal(requestCount, countBeforePreAbort);
      assert.equal(adapter.isConnected(), false);
    } finally {
      for (const sock of activeSockets) {
        sock.destroy();
      }
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('MultiTransportAdapter flips isConnected() === false immediately on 100-200ms timeout or abort when a previously connected peer hangs', async () => {
    let hangReconnect = false;
    let connected = false;
    let disconnectCalls = 0;
    let lastConnectOpts;

    const hangingAdapter = {
      kind: 'https-mtls',
      hostId: hostKp.hostId,
      isConnected() {
        return connected;
      },
      getLastEventSeq() {
        return 0;
      },
      getActiveTransportKind() {
        return 'https-mtls';
      },
      async connect(opts) {
        lastConnectOpts = opts;
        if (!hangReconnect) {
          connected = true;
          return card;
        }
        // Simulate a hung peer whose adapter ignores opts and never settles within the timeout
        return new Promise((resolve) => {
          const t = setTimeout(() => {
            connected = true;
            resolve(card);
          }, 5_000);
          t.unref();
        });
      },
      async disconnect() {
        disconnectCalls += 1;
        connected = false;
      },
      async invoke() {
        return { ok: true };
      },
      async subscribeEvents() {
        return () => {};
      },
    };

    const mta = new MultiTransportAdapter([hangingAdapter], {
      failbackProbeIntervalMs: 0,
    });

    // Initial connect succeeds -> isConnected() is true
    await mta.connect();
    assert.equal(mta.isConnected(), true);

    // Peer now hangs; reconnect with 150ms timeout MUST fail fast and flip isConnected() === false immediately
    hangReconnect = true;
    const t0 = performance.now();
    await assert.rejects(
      () => mta.connect({ timeoutMs: 150 }),
      (err) => isConnectTimeoutError(err),
    );
    const elapsedMs = performance.now() - t0;
    assert.ok(
      elapsedMs < 1_500,
      `Expected MultiTransportAdapter timeout around 150ms, took ${elapsedMs.toFixed(1)}ms`,
    );
    assert.equal(
      mta.isConnected(),
      false,
      'isConnected() must flip to false immediately on reconnect timeout',
    );
    assert.ok(lastConnectOpts?.timeoutMs !== undefined && lastConnectOpts.timeoutMs <= 150);
    assert.equal(lastConnectOpts?.signal?.aborted, true);
    assert.ok(disconnectCalls >= 1);

    // Reconnect cleanly again, then abort externally via AbortController at 100ms
    hangReconnect = false;
    await mta.connect();
    assert.equal(mta.isConnected(), true);

    hangReconnect = true;
    const ac = new AbortController();
    const abortTimer = setTimeout(() => ac.abort(new Error('external probe cancel')), 100);
    abortTimer.unref();
    const t1 = performance.now();
    await assert.rejects(
      () => mta.connect({ timeoutMs: 5_000, signal: ac.signal }),
      /external probe cancel/i,
    );
    clearTimeout(abortTimer);
    const elapsedAbortMs = performance.now() - t1;
    assert.ok(elapsedAbortMs < 1_500);
    assert.equal(
      mta.isConnected(),
      false,
      'isConnected() must flip to false immediately on external AbortSignal',
    );

    await mta.disconnect();
  });

  it('MultiTransportAdapter tracks remaining deadline budget across candidate transports and bounds slow isAvailable() probes', async () => {
    const observedBudgets = [];
    let primaryConnected = false;
    let fallbackConnected = false;

    const slowFailingPrimary = {
      kind: 'overlay-https',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => primaryConnected,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'overlay-https',
      async connect(opts) {
        observedBudgets.push({ kind: 'overlay-https', timeoutMs: opts?.timeoutMs });
        await new Promise((r) => setTimeout(r, 90));
        throw new Error('ECONNREFUSED');
      },
      async disconnect() {
        primaryConnected = false;
      },
      async invoke() {
        return {};
      },
      async subscribeEvents() {
        return () => {};
      },
    };

    const healthyFallback = {
      kind: 'https-mtls',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => fallbackConnected,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'https-mtls',
      async connect(opts) {
        observedBudgets.push({ kind: 'https-mtls', timeoutMs: opts?.timeoutMs });
        fallbackConnected = true;
        return card;
      },
      async disconnect() {
        fallbackConnected = false;
      },
      async invoke() {
        return {};
      },
      async subscribeEvents() {
        return () => {};
      },
    };

    const mta = new MultiTransportAdapter([slowFailingPrimary, healthyFallback], {
      failbackProbeIntervalMs: 0,
    });
    const res = await mta.connect({ timeoutMs: 500 });
    assert.equal(res.hostId, hostKp.hostId);
    assert.equal(mta.isConnected(), true);
    assert.equal(mta.getActiveTransportKind(), 'https-mtls');
    assert.equal(observedBudgets.length, 2);
    assert.ok(observedBudgets[0].timeoutMs <= 500);
    assert.ok(
      observedBudgets[1].timeoutMs < observedBudgets[0].timeoutMs,
      `Expected remaining budget for fallback (${observedBudgets[1].timeoutMs}ms) to be strictly less than initial (${observedBudgets[0].timeoutMs}ms)`,
    );
    await mta.disconnect();

    // Slow isAvailable() probe must NOT exceed connect timeoutMs budget
    const stuckAvailAdapter = {
      kind: 'overlay-https',
      hostId: hostKp.hostId,
      availabilityProbeTimeoutMs: 5_000,
      isAvailable: () =>
        new Promise((resolve) => {
          const t = setTimeout(() => resolve(true), 5_000);
          t.unref();
        }),
      isConnected: () => false,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'overlay-https',
      async connect() {
        return card;
      },
      async disconnect() {},
      async invoke() {
        return {};
      },
      async subscribeEvents() {
        return () => {};
      },
    };

    const mtaProbe = new MultiTransportAdapter([stuckAvailAdapter], {
      failbackProbeIntervalMs: 0,
    });
    const t0 = performance.now();
    await assert.rejects(() => mtaProbe.connect({ timeoutMs: 120 }));
    assert.ok(performance.now() - t0 < 1_500);
    assert.equal(mtaProbe.isConnected(), false);
  });

  it('OverlayHttpsTransportAdapter and RelayWssTransportAdapter honor immediate abort and zero timeout', async () => {
    const overlay = new OverlayHttpsTransportAdapter(
      {
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'overlay-https',
        endpoint: 'https://100.64.0.10:8443',
      },
      { socketPath: join(rootTmp, 'nonexistent-tailscale.sock') },
    );
    const ac1 = new AbortController();
    ac1.abort(new Error('overlay aborted'));
    await assert.rejects(() => overlay.connect({ signal: ac1.signal }), /overlay aborted/i);
    await assert.rejects(
      () => overlay.connect({ timeoutMs: 0 }),
      (err) => isConnectTimeoutError(err),
    );
    assert.equal(overlay.isConnected(), false);

    const relay = new RelayWssTransportAdapter({
      hostId: hostKp.hostId,
      publicKeyPem: hostKp.publicKeyPem,
      kind: 'relay-wss-e2ee',
      endpoint: 'wss://relay.example.invalid/v1/relay/ws',
      brokerUrl: 'https://broker.example.invalid',
    });
    const ac2 = new AbortController();
    ac2.abort(new Error('relay aborted'));
    await assert.rejects(() => relay.connect({ signal: ac2.signal }), /relay aborted/i);
    await assert.rejects(
      () => relay.connect({ timeoutMs: 0 }),
      (err) => isConnectTimeoutError(err),
    );
    assert.equal(relay.isConnected(), false);
  });
});

// ---------------------------------------------------------------------------
// 2. Bug #2: AgyAcpDriver Honest Capabilities & Fail-Closed STEER_UNSUPPORTED
// ---------------------------------------------------------------------------

describe('v9.1.0 #2: AgyAcpDriver honest capabilities, fail-closed STEER_UNSUPPORTED & queue+cancel preemption', () => {
  it('omits "steer" from getDescriptor() and healthCheck() capabilities while retaining genuine capabilities', async () => {
    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    await driver.start();
    try {
      const desc = driver.getDescriptor();
      const health = await driver.healthCheck();

      assert.equal(desc.capabilities.includes('steer'), false);
      assert.equal(health.capabilities.includes('steer'), false);

      for (const expectedCap of ['fork', 'cancel', 'diffs', 'subagent_approvals', 'sandbox']) {
        assert.equal(
          desc.capabilities.includes(expectedCap),
          true,
          `Expected descriptor capabilities to include "${expectedCap}"`,
        );
        assert.equal(
          health.capabilities.includes(expectedCap),
          true,
          `Expected healthCheck capabilities to include "${expectedCap}"`,
        );
      }
    } finally {
      await driver.stop();
    }
  });

  it('throws fail-closed STEER_UNSUPPORTED with zero queued prompt when supportsSteer=false, and drains explicit queue on cancelTurn', async () => {
    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    await driver.start();
    try {
      const sess = await driver.createSession({
        sessionId: 'v91-steer-check',
        cwd: workDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      });
      assert.equal(sess.supportsSteer, false);

      // Even while idle, steer:true on supportsSteer=false fails closed cleanly
      await assert.rejects(
        () =>
          driver.sendPrompt({
            driverSessionId: sess.driverSessionId,
            turnId: 't-idle-steer',
            prompt: 'should fail closed when idle',
            steer: true,
          }),
        (err) =>
          err instanceof Error &&
          err.code === 'STEER_UNSUPPORTED' &&
          /STEER_UNSUPPORTED/i.test(err.message) &&
          /mode='queue'/i.test(err.message) &&
          /cancel_remote_turn/i.test(err.message),
      );
      assert.deepEqual(driver.getTurnQueue(sess.driverSessionId), []);

      // Start an active long-running turn
      const startRes = await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-active',
        prompt: 'SLOW:5000',
      });
      assert.equal(startRes.status, 'sent');

      // While active, steer:true MUST throw STEER_UNSUPPORTED WITHOUT pushing to promptQueue!
      await assert.rejects(
        () =>
          driver.sendPrompt({
            driverSessionId: sess.driverSessionId,
            turnId: 't-steer-rejected',
            prompt: 'do not silently queue me',
            steer: true,
          }),
        (err) => err instanceof Error && err.code === 'STEER_UNSUPPORTED',
      );
      assert.deepEqual(
        driver.getTurnQueue(sess.driverSessionId),
        [],
        'Failed steer attempt must leave promptQueue completely empty',
      );

      // Explicit mode:'queue' (steer:false) + cancelTurn() drains queued prompt cleanly on turn.cancelled
      const cancelledP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.cancelled' && ev.turnId === 't-active',
      );
      const queuedCompletedP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-preempt-next',
      );

      const queueRes = await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-preempt-next',
        prompt: 'PREEMPTED_FOLLOW_UP',
        steer: false,
        mode: 'queue',
      });
      assert.equal(queueRes.status, 'queued');
      assert.equal(queueRes.queuedCount, 1);
      assert.equal(driver.getTurnQueue(sess.driverSessionId).length, 1);

      await driver.cancelTurn(sess.driverSessionId, 'preempt stuck turn');
      const cancelEv = await cancelledP;
      assert.equal(cancelEv.turnId, 't-active');

      const completedEv = await queuedCompletedP;
      assert.equal(completedEv.text, 'ECHO:PREEMPTED_FOLLOW_UP');
      assert.deepEqual(driver.getTurnQueue(sess.driverSessionId), []);

      await driver.disposeSession(sess.driverSessionId);
    } finally {
      await driver.stop();
    }
  });
});

// ---------------------------------------------------------------------------
// 3. Bug #7B: Windows Path Normalization, Dedupe & Write-Only modifiedFiles
// ---------------------------------------------------------------------------

describe('v9.1.0 #7B: Driver path normalization, case-insensitive win32 dedupe & write-only modifiedFiles', () => {
  it('AgyAcpDriver normalizes /V:/Work/Foo.cs + V:\\Work\\foo.cs, excludes read-only tools and .gemini/.../task-1.log', async () => {
    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
      platform: 'win32',
    });
    await driver.start();
    try {
      const sess = await driver.createSession({
        sessionId: 'v91-acp-paths',
        cwd: workDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      });

      const events = [];
      const unsub = driver.onEvent((ev) => {
        if (ev.driverSessionId === sess.driverSessionId) events.push(ev);
      });

      const doneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-paths',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-paths',
        prompt: 'PATHS_TEST',
      });
      const doneEv = await doneP;
      unsub();

      assert.equal(doneEv.text, 'PATHS_OK');

      // Check per-tool_call normalized affectedPaths
      const editTool = events.find((e) => e.type === 'turn.tool_call' && e.toolCallId === 'tc-edit');
      assert.deepEqual(editTool?.affectedPaths, ['V:\\Work\\Foo.cs']);

      const scratchTool = events.find(
        (e) => e.type === 'turn.tool_call' && e.toolCallId === 'tc-scratch',
      );
      assert.equal(scratchTool?.affectedPaths, undefined);

      // Final modifiedFiles must include ONLY normalized, deduped mutating-tool/diff workspace paths
      assert.deepEqual(doneEv.modifiedFiles, ['V:\\Work\\Bar File.cs', 'V:\\Work\\Foo.cs']);

      await driver.disposeSession(sess.driverSessionId);
    } finally {
      await driver.stop();
    }
  });

  it('AgySdkDriver normalizes /V:/Work/Foo.cs + V:\\Work\\foo.cs, excludes read-only tools and .gemini/.../task-1.log', async (t) => {
    if (!pythonExe) {
      t.skip('Python 3 executable is not available on PATH');
      return;
    }

    const driver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: [
        {
          id: 'local-test',
          label: 'Local Test Profile',
          backend: 'local-compat',
          baseUrl: 'http://127.0.0.1:11434/v1',
          model: 'test-model',
        },
      ],
      workerScriptPath: mockSdkWorkerPath,
      reapGraceMs: 300,
      platform: 'win32',
    });

    try {
      const sess = await driver.createSession({
        sessionId: 'v91-sdk-paths',
        cwd: workDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        driverProfile: 'local-test',
      });

      const events = [];
      const unsub = driver.onEvent((ev) => {
        if (ev.driverSessionId === sess.driverSessionId) events.push(ev);
      });

      const doneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-sdk-paths',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-sdk-paths',
        prompt: 'PATHS_TEST',
      });
      const doneEv = await doneP;
      unsub();

      assert.equal(doneEv.text, 'SDK_PATHS_OK');

      const editTool = events.find(
        (e) => e.type === 'turn.tool_call' && e.toolCallId === 'tc-sdk-edit',
      );
      assert.deepEqual(editTool?.affectedPaths, ['V:\\Work\\Foo.cs']);

      assert.deepEqual(
        doneEv.modifiedFiles,
        ['V:\\Work\\Foo.cs'],
        'AgySdkDriver modifiedFiles must exclude read_file, grep_search, task-1.log, and deduplicate /V:/ + V:\\ casing',
      );

      await driver.disposeSession(sess.driverSessionId);
    } finally {
      await driver.stop();
    }
  });
});
