import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createServer as createHttpServer } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { createConnection } from 'node:net';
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
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

import {
  createCapabilityLease,
  deriveSasVerificationCode,
  encodeNdjsonLine,
  frameUntrustedRemoteOutput,
  generateEd25519KeyPair,
  getA2aMethodExtension,
  LEGACY_TO_AG_A2A_METHOD_MAP,
  NdjsonFramer,
  signHttpPopHeaders,
} from '../../packages/protocol/dist/index.js';
import {
  A2aV1Driver,
  AgyAcpDriver,
  AgySdkDriver,
  AhpV1Driver,
  DriverRegistry,
} from '../../packages/drivers/dist/index.js';
import {
  createDefaultHostPolicy,
  createHostHttpsServer,
  DaemonLogRingBuffer,
  generateSelfSignedOverlayCert,
  HostDaemon,
  initHostDataDir,
  loadDaemonConfig,
  loadHostPolicy,
  readHostEndpointDescriptor,
  saveDaemonConfigAtomic,
  saveHostPolicy,
} from '../../packages/host-daemon/dist/index.js';

const tempDirs = [];
const cleanups = [];

function makeTmpDir(prefix = 'ag-remote-sovereign-e2e-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    try {
      await fn();
    } catch {
      // ignore teardown errors
    }
  }
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function waitForCondition(predicate, timeoutMs = 5_000, label = 'condition') {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    let checking = false;
    const timer = setInterval(() => {
      if (checking) return;
      checking = true;
      void Promise.resolve(predicate())
        .then((val) => {
          checking = false;
          if (val) {
            clearInterval(timer);
            resolve(val);
            return;
          }
          if (Date.now() - start > timeoutMs) {
            clearInterval(timer);
            reject(new Error(`Timed out after ${timeoutMs}ms waiting for ${label}.`));
          }
        })
        .catch((err) => {
          checking = false;
          clearInterval(timer);
          reject(err);
        });
    }, 15);
    timer.unref();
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
          if (process.platform !== 'win32') accessSync(candidate, fsConstants.X_OK);
          const ver = execFileSync(candidate, ['--version'], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
            timeout: 3000,
          }).trim();
          if (/Python\s+3\.\d+/i.test(ver)) return candidate;
        } catch {
          // ignore
        }
      }
    }
  }
  return null;
}

async function postHttpsRpcWithPop(baseUrl, targetHostId, peerKp, method, params) {
  const a2aMethod = LEGACY_TO_AG_A2A_METHOD_MAP[method] ?? method;
  const extDesc = getA2aMethodExtension(a2aMethod);
  const rpcUrl = new URL('/a2a', baseUrl);
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: `${a2aMethod}-${Date.now()}-${Math.random()}`,
    method: a2aMethod,
    params,
  });
  const popHeaders = signHttpPopHeaders({
    method: 'POST',
    pathAndQuery: '/a2a',
    targetHostId,
    peerHostId: peerKp.hostId,
    privateKeyPem: peerKp.privateKeyPem,
    body,
  });

  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      {
        hostname: rpcUrl.hostname,
        port: Number(rpcUrl.port),
        path: '/a2a',
        method: 'POST',
        rejectUnauthorized: false,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(body, 'utf8')),
          'A2A-Version': '1.0',
          ...(extDesc ? { 'A2A-Extensions': extDesc.extensionUri } : {}),
          ...popHeaders,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch {
            // keep null
          }
          resolve({ statusCode: res.statusCode ?? 0, text, json: parsed });
        });
      },
    );
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function callAttachIpcRpc(dataDir, method, params) {
  const endpoint = readHostEndpointDescriptor(dataDir);
  assert.ok(endpoint, 'Expected host-endpoint.json to exist');

  return new Promise((resolve, reject) => {
    const socket = createConnection(endpoint.pipeOrSocket);
    const framer = new NdjsonFramer();
    let step = 'hello';

    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`Attach IPC RPC "${method}" timed out`));
    }, 5000);
    timer.unref();

    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    socket.on('connect', () => {
      socket.write(
        encodeNdjsonLine({
          jsonrpc: '2.0',
          id: 1,
          method: 'attach/hello',
          params: { bootToken: endpoint.bootToken },
        }),
      );
    });

    socket.on('data', (chunk) => {
      for (const frame of framer.push(chunk)) {
        if (step === 'hello') {
          if (frame.error) {
            clearTimeout(timer);
            socket.end();
            reject(new Error(frame.error.message));
            return;
          }
          step = 'rpc';
          const a2aMethod = LEGACY_TO_AG_A2A_METHOD_MAP[method] ?? method;
          const extDesc = getA2aMethodExtension(a2aMethod);
          socket.write(
            encodeNdjsonLine({
              jsonrpc: '2.0',
              id: 2,
              method: a2aMethod,
              params,
              headers: {
                'A2A-Version': '1.0',
                ...(extDesc ? { 'A2A-Extensions': extDesc.extensionUri } : {}),
              },
            }),
          );
          continue;
        }
        clearTimeout(timer);
        socket.end();
        if (frame.error) {
          const err = new Error(frame.error.message);
          err.code = frame.error.code;
          err.data = frame.error.data;
          reject(err);
        } else {
          resolve(frame.result);
        }
        return;
      }
    });
  });
}

// ---------------------------------------------------------------------------
// Mock Helpers for All 4 Drivers (Gate-synchronized Turn Queueing)
// ---------------------------------------------------------------------------

function makeGateControlledAcpScript(gateFilePath) {
  return `
import { existsSync } from 'node:fs';
import { createInterface } from 'node:readline';

const GATE_FILE = ${JSON.stringify(gateFilePath)};
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
let seq = 0;

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\\n');
}

function waitForGate() {
  return new Promise((resolve) => {
    const t = setInterval(() => {
      if (existsSync(GATE_FILE)) {
        clearInterval(t);
        resolve();
      }
    }, 15);
  });
}

rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const msg = JSON.parse(trimmed);
  const { id, method, params = {} } = msg;
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: 'mock-acp-e2e', version: '2.1.0' },
        agentCapabilities: {
          loadSession: true,
          modes: { availableModes: [{ id: 'bridged', name: 'Bridged' }, { id: 'sandbox_auto', name: 'Sandbox' }] },
          promptCapabilities: { steer: true },
          sessionCapabilities: { fork: true, resume: true, steer: true },
        },
      },
    });
    return;
  }
  if (method === 'session/new' || method === 'session/fork') {
    const sid = 'acp-e2e-' + (++seq);
    send({
      jsonrpc: '2.0',
      id,
      result: {
        sessionId: sid,
        modes: { availableModes: [{ id: 'bridged', name: 'Bridged' }, { id: 'sandbox_auto', name: 'Sandbox' }] },
        capabilities: { steer: true, fork: true },
      },
    });
    return;
  }
  if (method === 'session/prompt') {
    const sessionId = params.sessionId;
    const turnId = params.turnId;
    const promptText = Array.isArray(params.prompt)
      ? params.prompt.map((p) => p.text || '').join('')
      : String(params.prompt || '');
    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId,
        turnId,
        update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'start:' + promptText } },
      },
    });
    if (promptText.includes('HOLD_GATE')) {
      await waitForGate();
    }
    send({
      jsonrpc: '2.0',
      method: 'session/update',
      params: {
        sessionId,
        turnId,
        update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: ' done:' + promptText } },
      },
    });
    send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
    return;
  }
  if (method === 'session/cancel') {
    return;
  }
  send({ jsonrpc: '2.0', id, result: {} });
});
`;
}

async function startGateAhpWsServer() {
  const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
  let activeSocket = null;
  let seq = 0;
  const startedPrompts = [];

  function encodeText(text) {
    const buf = Buffer.from(text, 'utf8');
    const len = buf.byteLength;
    const hdr =
      len < 126
        ? Buffer.from([0x81, len])
        : Buffer.from([0x81, 126, (len >> 8) & 0xff, len & 0xff]);
    return Buffer.concat([hdr, buf]);
  }

  function sendJson(socket, obj) {
    socket.write(encodeText(JSON.stringify(obj)));
  }

  function createReader(onText) {
    let buf = Buffer.alloc(0);
    return (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const masked = (buf[1] & 0x80) !== 0;
        let payloadLen = buf[1] & 0x7f;
        let offset = 2;
        if (payloadLen === 126) {
          if (buf.length < 4) return;
          payloadLen = buf.readUInt16BE(2);
          offset = 4;
        }
        const maskOffset = offset;
        if (masked) offset += 4;
        if (buf.length < offset + payloadLen) return;
        const payload = Buffer.from(buf.subarray(offset, offset + payloadLen));
        if (masked) {
          for (let i = 0; i < payloadLen; i++) payload[i] ^= buf[maskOffset + (i % 4)];
        }
        const opcode = buf[0] & 0x0f;
        buf = buf.subarray(offset + payloadLen);
        if (opcode === 0x8) return;
        if (opcode === 0x1 || opcode === 0x2) onText(payload.toString('utf8'));
      }
    };
  }

  const server = createHttpServer((_req, res) => {
    res.statusCode = 426;
    res.end('Upgrade Required');
  });

  server.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    const accept = createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    activeSocket = socket;
    const onData = createReader((text) => {
      const msg = JSON.parse(text);
      const { id, method, params = {} } = msg;
      if (method === 'initialize') {
        sendJson(socket, {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '1.1.0',
            serverInfo: { name: 'mock-ahp-e2e', version: '1.1.0' },
            capabilities: { fork: true, steer: true, cancel: true, diffs: true, replay: true },
          },
        });
        return;
      }
      if (method === 'createSession') {
        sendJson(socket, {
          jsonrpc: '2.0',
          id,
          result: {
            sessionId: 'ahp-e2e-1',
            channel: 'ahp-session://ahp-e2e-1',
            supportedModes: ['bridged', 'sandbox_auto'],
            supportsSteer: true,
            supportsFork: true,
          },
        });
        return;
      }
      if (method === 'subscribe') {
        sendJson(socket, {
          jsonrpc: '2.0',
          id,
          result: {
            channel: params.channel,
            seq,
            snapshot: { channel: params.channel, seq, pendingActions: [] },
          },
        });
        return;
      }
      if (method === 'unsubscribe') {
        sendJson(socket, { jsonrpc: '2.0', id, result: { unsubscribed: true } });
        return;
      }
      if (method === 'disposeSession') {
        sendJson(socket, { jsonrpc: '2.0', id, result: { disposed: true } });
        return;
      }
      if (method === 'dispatchAction') {
        const action = params.action;
        sendJson(socket, { jsonrpc: '2.0', id, result: { accepted: true } });
        if (action.type === 'chat/sendPrompt') {
          startedPrompts.push(action.prompt);
          seq += 1;
          sendJson(socket, {
            jsonrpc: '2.0',
            method: 'channel/action',
            params: {
              channel: 'ahp-session://ahp-e2e-1',
              action: {
                type: 'chat/turnStarted',
                sessionId: action.sessionId,
                turnId: action.turnId,
                seq,
                timestamp: new Date().toISOString(),
              },
            },
          });
          if (!action.prompt.includes('HOLD_GATE')) {
            seq += 1;
            sendJson(socket, {
              jsonrpc: '2.0',
              method: 'channel/action',
              params: {
                channel: 'ahp-session://ahp-e2e-1',
                action: {
                  type: 'chat/turnCompleted',
                  sessionId: action.sessionId,
                  turnId: action.turnId,
                  text: `ahp-done:${action.prompt}`,
                  modifiedFiles: [],
                  seq,
                  timestamp: new Date().toISOString(),
                },
              },
            });
          }
        }
      }
    });
    socket.on('data', onData);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    wsUrl: `ws://127.0.0.1:${port}/ahp`,
    startedPrompts,
    completeTurn(sessionId, turnId, text) {
      seq += 1;
      sendJson(activeSocket, {
        jsonrpc: '2.0',
        method: 'channel/action',
        params: {
          channel: `ahp-session://${sessionId}`,
          action: {
            type: 'chat/turnCompleted',
            sessionId,
            turnId,
            text,
            modifiedFiles: [],
            seq,
            timestamp: new Date().toISOString(),
          },
        },
      });
    },
    close: () =>
      new Promise((resolve) => {
        activeSocket?.destroy();
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

async function startGateA2aServer() {
  const startedPrompts = [];
  let releaseFirstTurn = null;

  const server = createHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const addr = server.address();
      const baseUrl = `http://127.0.0.1:${addr.port}`;
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            name: 'Mock A2A E2E',
            description: 'A2A E2E mock',
            version: '1.0.0',
            supportedInterfaces: [
              { url: `${baseUrl}/a2a/rpc`, protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
            ],
            defaultInputModes: ['text/plain'],
            defaultOutputModes: ['text/plain'],
            skills: [{ id: 'run', name: 'Run', description: 'Run' }],
            capabilities: { streaming: true, pushNotifications: false },
          }),
        );
        return;
      }

      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (req.headers['a2a-version'] !== '1.0') {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id ?? null,
            error: { code: -32009, message: 'Expected A2A-Version: 1.0' },
          }),
        );
        return;
      }
      if (rpc.method === 'CancelTask') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { id: rpc.params?.id ?? '', contextId: '', status: { state: 'TASK_STATE_CANCELED' } },
          }),
        );
        return;
      }
      if (rpc.method !== 'SendStreamingMessage') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            error: { code: -32601, message: `Method not found: ${rpc.method}` },
          }),
        );
        return;
      }
      const textPart = rpc.params?.message?.parts?.[0]?.text ?? '';
      startedPrompts.push(textPart);
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/event-stream');
      res.setHeader('Cache-Control', 'no-cache');
      res.flushHeaders?.();

      const finish = () => {
        if (res.writableEnded || res.destroyed) return;
        res.write(
          `data: ${JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: `task-${rpc.id}`,
                contextId: rpc.params.message.contextId,
                status: {
                  state: 'TASK_STATE_COMPLETED',
                  message: {
                    messageId: `msg-${rpc.id}`,
                    role: 'ROLE_AGENT',
                    parts: [{ text: `a2a-done:${textPart}`, mediaType: 'text/plain' }],
                  },
                },
              },
            },
          })}\n\n`,
        );
        res.end();
      };

      if (textPart.includes('HOLD_GATE')) {
        releaseFirstTurn = finish;
      } else {
        finish();
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    startedPrompts,
    releaseFirstTurn: () => releaseFirstTurn?.(),
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

function writeGateMockGoogleAntigravityPackage(dir, gateFilePath) {
  const pkgDir = join(dir, 'google_antigravity');
  mkdirSync(pkgDir, { recursive: true });
  writeFileSync(
    join(pkgDir, '__init__.py'),
    `
import asyncio
import os

__version__ = "0.9.9-e2e"
GATE_FILE = ${JSON.stringify(gateFilePath)}

class _BaseAgentConfig:
    def __init__(self, **kwargs):
        self.kwargs = dict(kwargs)
        self.cwd = kwargs.get("cwd")
        self.workspaces = kwargs.get("workspaces", [])
        self.sandbox = kwargs.get("sandbox", True)
        self.unrestricted_turbo = kwargs.get("unrestricted_turbo", False)
        self.effective_mode = kwargs.get("effective_mode", "bridged")
        self.model = kwargs.get("model")
        self.api_key = kwargs.get("api_key")
        self.permission_handler = kwargs.get("permission_handler")
        self.safety_predicate = kwargs.get("safety_predicate")

class LocalOpenAIAgentConfig(_BaseAgentConfig):
    pass

class LiteRTAgentConfig(_BaseAgentConfig):
    pass

class LocalAgentConfig(_BaseAgentConfig):
    pass

class _MockResponse:
    def __init__(self, prompt):
        self._prompt = prompt
    @property
    def thoughts(self):
        async def _g():
            if False: yield ""
        return _g()
    @property
    def tool_calls(self):
        async def _g():
            if False: yield None
        return _g()
    @property
    def diffs(self):
        async def _g():
            if False: yield None
        return _g()
    def __aiter__(self):
        async def _g():
            if "HOLD_GATE" in self._prompt:
                while not os.path.exists(GATE_FILE):
                    await asyncio.sleep(0.015)
            yield "sdk-done:" + self._prompt
        return _g()

class Agent:
    def __init__(self, config, permission_handler=None):
        self.config = config
        self.permission_handler = permission_handler
        self.supported_modes = ["bridged", "sandbox_auto", "turbo"]
    async def __aenter__(self):
        return self
    async def __aexit__(self, *args):
        pass
    async def cancel(self, reason=""):
        pass
    async def chat(self, prompt, steer=False, turn_id=None):
        return _MockResponse(prompt)
    async def steer(self, prompt, turn_id=None):
        return _MockResponse(prompt)
`,
    'utf8',
  );
  return dir;
}

// ---------------------------------------------------------------------------
// Integration Test Suites
// ---------------------------------------------------------------------------

describe('Stage 4.5 E2E: Sovereign Remote Admin, Local Attach IPC, Telemetry, Turn Queues, Control & History', () => {
  it('supports human_sidecar on confirmTurboStepUp while blocking self-promotion & collusion, and serves Stage 4.5 remote/local admin + 403 LOCAL_ONLY_ESCALATION', async () => {
    const dir = makeTmpDir('ag-remote-e2e-admin-');
    const wsDir = makeTmpDir('ag-remote-e2e-ws-');
    const mgmtPeer = generateEd25519KeyPair();
    const targetPeer = generateEd25519KeyPair();
    const unpromotedPeer = generateEd25519KeyPair();

    const { identity, policy, paths } = initHostDataDir(dir, {
      displayName: 'e2e-sovereign-host',
      workspaces: [
        {
          id: 'main-ws',
          rootPath: wsDir,
          isGitRepo: false,
          allowedIsolations: ['folder', 'none'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
    });

    const seededPolicy = {
      ...policy,
      maxAllowedMode: 'sandbox_auto',
      allowRemoteAdmin: false,
      allowRemoteSecurityEscalation: false,
      trustedPeers: [
        {
          peerHostId: mgmtPeer.hostId,
          label: 'mgmt-peer',
          publicKeyPem: mgmtPeer.publicKeyPem,
          maxAllowedMode: 'turbo',
          allowedWorkspaces: ['*'],
          turboPromotedAt: '2026-01-01T00:00:00.000Z',
          turboPromotedBy: 'human_cli',
        },
        {
          peerHostId: targetPeer.hostId,
          label: 'target-peer',
          publicKeyPem: targetPeer.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          enrolledVia: 'google_oidc_auto',
          enrolledAt: '2026-01-01T00:00:00.000Z',
        },
        {
          peerHostId: unpromotedPeer.hostId,
          label: 'unpromoted-peer',
          publicKeyPem: unpromotedPeer.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          enrolledVia: 'google_oidc_auto',
          enrolledAt: '2026-01-01T00:00:00.000Z',
        },
      ],
    };
    saveHostPolicy(paths.policyPath, seededPolicy);
    saveDaemonConfigAtomic(dir, {
      httpsHost: '127.0.0.1',
      httpsPort: 8443,
      tlsKey: '/private/e2e-host.key',
      ipcSeed: 'e2e-secret-ipc-seed',
    });

    const logRing = new DaemonLogRingBuffer({
      dataDir: dir,
      extraSecrets: ['e2e-secret-ipc-seed'],
    });
    logRing.info('test', 'Booting daemon with Authorization: Bearer top_secret_token_abc and e2e-secret-ipc-seed');

    let restartCount = 0;
    const gateFile = join(dir, 'acp-gate.txt');
    const mockAcpFile = join(dir, 'mock-acp-admin.mjs');
    writeFileSync(mockAcpFile, makeGateControlledAcpScript(gateFile), 'utf8');

    const acpDriver = new AgyAcpDriver({
      agyBinary: process.execPath,
      acpSubcommandArgs: [mockAcpFile],
    });
    const registry = new DriverRegistry({
      drivers: [acpDriver],
      defaultDriverKind: 'agy-acp',
      registerPhase2Stubs: true,
    });

    const daemon = new HostDaemon({
      dataDir: dir,
      identity,
      policy: loadHostPolicy(paths.policyPath),
      driverRegistry: registry,
      daemonConfig: loadDaemonConfig(dir),
      daemonConfigPath: paths.daemonConfigPath,
      daemonLogRing: logRing,
      startedAt: new Date(Date.now() - 5_000).toISOString(),
      serviceStatus: 'service',
      onRestartRequested: async () => {
        restartCount += 1;
      },
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();

    const tlsCert = generateSelfSignedOverlayCert({
      commonName: '127.0.0.1',
      ipAddresses: ['127.0.0.1'],
    });
    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: tlsCert.certPem,
      key: tlsCert.keyPem,
      tlsMode: 'pinned-pop',
    });
    daemon.attachA2aServer(httpsServer.a2aServer);
    cleanups.push(() => httpsServer.stop());
    cleanups.push(() => daemon.attachA2aServer(null));
    await httpsServer.start();
    const baseUrl = httpsServer.url;

    // 1. Extended HostCard telemetry & remoteAdminStatus
    const card = daemon.getHostCard();
    assert.equal(card.hostId, identity.hostId);
    assert.equal(typeof card.cpuPercent, 'number');
    assert.ok(card.diskTotalBytes > 0);
    assert.ok(card.daemonUptimeSec >= 4);
    assert.equal(card.daemonPid, process.pid);
    assert.equal(card.serviceStatus, 'service');
    assert.equal(card.remoteAdminStatus, 'disabled');

    // 2. human_sidecar on host/confirmTurboStepUp
    const begin1 = await postHttpsRpcWithPop(baseUrl, identity.hostId, targetPeer, 'host/beginTurboStepUp', {
      peerHostId: targetPeer.hostId,
    });
    assert.equal(begin1.statusCode, 200);
    const ch1 = begin1.json.result;
    const sas1 = deriveSasVerificationCode(
      identity.hostId,
      identity.publicKeyPem,
      targetPeer.hostId,
      targetPeer.publicKeyPem,
      ch1.challengeNonce,
    );

    // Self-promotion with human_sidecar MUST be blocked
    const selfConfirm = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      targetPeer,
      'host/confirmTurboStepUp',
      {
        challengeId: ch1.challengeId,
        peerHostId: targetPeer.hostId,
        sasDigits: sas1.digits,
        confirmTurbo: true,
        actor: 'human_sidecar',
      },
    );
    assert.match(selfConfirm.json.error.message, /cannot self-confirm/i);

    // Unpromoted peer collusion with human_sidecar MUST be blocked
    const colludeConfirm = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      unpromotedPeer,
      'host/confirmTurboStepUp',
      {
        challengeId: ch1.challengeId,
        peerHostId: targetPeer.hostId,
        sasDigits: sas1.digits,
        confirmTurbo: true,
        actor: 'human_sidecar',
      },
    );
    assert.match(colludeConfirm.json.error.message, /turbo-promoted management peer/i);

    // Promoted management peer confirming with human_sidecar SUCCEEDS
    const okConfirm = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/confirmTurboStepUp',
      {
        challengeId: ch1.challengeId,
        peerHostId: targetPeer.hostId,
        sasDigits: sas1.digits,
        confirmTurbo: true,
        actor: 'human_sidecar',
      },
    );
    assert.equal(okConfirm.statusCode, 200);
    assert.equal(okConfirm.json.result.promoted, true);
    assert.equal(okConfirm.json.result.maxAllowedMode, 'turbo');
    assert.match(
      loadHostPolicy(paths.policyPath).trustedPeers.find((p) => p.peerHostId === targetPeer.hostId)
        .turboPromotedBy,
      /^human_sidecar:/,
    );

    // 3. Remote host/getConfig succeeds read-only when allowRemoteAdmin=false; mutations fail 403
    const getCfg1 = await postHttpsRpcWithPop(baseUrl, identity.hostId, mgmtPeer, 'host/getConfig', {});
    assert.equal(getCfg1.statusCode, 200);
    assert.equal(getCfg1.json.result.remoteAdminStatus, 'disabled');
    assert.equal(getCfg1.json.result.daemonConfig.hasTlsKey, true);
    assert.equal(getCfg1.json.result.daemonConfig.hasIpcSeed, true);
    assert.equal(getCfg1.text.includes('e2e-secret-ipc-seed'), false);
    const hash1 = getCfg1.json.result.configHash;

    const blockedTier1 = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/updatePolicy',
      { patch: { maxConcurrentSessions: 7 }, actor: 'human_sidecar' },
    );
    assert.equal(blockedTier1.statusCode, 403);
    assert.equal(blockedTier1.json.error.code, -32003);
    assert.equal(blockedTier1.json.error.data.statusCode, 403);

    const blockedTier2 = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/updatePolicy',
      {
        patch: { allowTurbo: true },
        actor: 'human_sidecar',
        confirmHostId: identity.hostId,
      },
    );
    assert.equal(blockedTier2.statusCode, 403);
    assert.equal(blockedTier2.json.error.code, -32003);
    assert.equal(blockedTier2.json.error.data.statusCode, 403);
    assert.equal(blockedTier2.json.error.data.code, 'LOCAL_ONLY_ESCALATION');
    assert.match(blockedTier2.json.error.message, /antigravity-remote host policy/i);

    // 4. Local attach IPC (isRemote: false) enables allowRemoteAdmin=true and hot-reloads
    const localEnable = await callAttachIpcRpc(dir, 'host/updatePolicy', {
      patch: { allowRemoteAdmin: true },
      actor: 'human_cli',
      expectedConfigHash: hash1,
    });
    assert.equal(localEnable.policy.allowRemoteAdmin, true);
    assert.equal(localEnable.hotReloaded, true);
    assert.equal(daemon.getHostCard().remoteAdminStatus, 'operational');

    // Now remote Tier-1 succeeds while Tier-2 STILL fails closed with 403 LOCAL_ONLY_ESCALATION
    const stillBlockedTier2 = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/updatePolicy',
      {
        patch: { maxAllowedMode: 'turbo', allowTurbo: true },
        actor: 'human_sidecar',
        confirmHostId: identity.hostId,
      },
    );
    assert.equal(stillBlockedTier2.statusCode, 403);
    assert.equal(stillBlockedTier2.json.error.data.code, 'LOCAL_ONLY_ESCALATION');

    const remoteTier1 = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/updatePolicy',
      {
        patch: { maxConcurrentSessions: 5, hostAskCommandRegexes: ['^terraform\\b'] },
        actor: 'human_sidecar',
        expectedConfigHash: localEnable.configHash,
      },
    );
    assert.equal(remoteTier1.statusCode, 200);
    assert.equal(remoteTier1.json.result.policy.maxConcurrentSessions, 5);
    assert.equal(remoteTier1.json.result.hotReloaded, true);

    // 5. Remote host/revokePeer: unpromoted peer & self-revoke rejected; mgmtPeer revoking unpromotedPeer succeeds
    const unpromotedRevoke = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      unpromotedPeer,
      'host/revokePeer',
      { peerHostId: targetPeer.hostId },
    );
    assert.equal(unpromotedRevoke.statusCode, 200);
    assert.match(unpromotedRevoke.json.error.message, /turbo-promoted/i);

    const selfRevoke = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/revokePeer',
      { peerHostId: mgmtPeer.hostId },
    );
    assert.match(selfRevoke.json.error.message, /self-revoke|self-confirm/i);

    const okRevoke = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/revokePeer',
      { peerHostId: unpromotedPeer.hostId, reason: 'retired' },
    );
    assert.equal(okRevoke.statusCode, 200);
    assert.equal(okRevoke.json.result.revoked, true);
    assert.equal(daemon.policyEngine.isPeerRevoked(unpromotedPeer.hostId), true);

    // Refresh configHash after peer revocation (which mutated hostPolicy.trustedPeers)
    const getCfgAfterRevoke = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/getConfig',
      {},
    );
    assert.equal(getCfgAfterRevoke.statusCode, 200);

    // 6. Remote host/updateDaemonConfig, host/reloadOrRestart, host/diagnostics, host/daemonLogTail
    const updDaemonCfg = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/updateDaemonConfig',
      {
        patch: { httpsPort: 9443, httpsAdvertiseHost: 'sovereign.example.test' },
        actor: 'human_sidecar',
        confirmHostId: identity.hostId,
        expectedConfigHash: getCfgAfterRevoke.json.result.configHash,
      },
    );
    assert.equal(updDaemonCfg.statusCode, 200);
    assert.equal(updDaemonCfg.json.result.restartRequired, true);
    assert.equal(updDaemonCfg.json.result.config.httpsPort, 9443);
    assert.equal(loadDaemonConfig(dir).ipcSeed, 'e2e-secret-ipc-seed');

    const refreshRes = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/reloadOrRestart',
      { action: 'refresh_drivers', confirmHostId: identity.hostId, actor: 'human_sidecar' },
    );
    assert.equal(refreshRes.statusCode, 200);
    assert.equal(refreshRes.json.result.ok, true);

    const diagRes = await postHttpsRpcWithPop(baseUrl, identity.hostId, mgmtPeer, 'host/diagnostics', {});
    assert.equal(diagRes.statusCode, 200);
    assert.equal(diagRes.json.result.hostId, identity.hostId);
    assert.equal(diagRes.json.result.serviceStatus, 'service');
    assert.equal(diagRes.json.result.remoteAdminStatus, 'operational');
    assert.ok(diagRes.json.result.diskTotalBytes > 0);
    assert.ok(Array.isArray(diagRes.json.result.drivers));

    const logsRes = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/daemonLogTail',
      { limit: 999 },
    );
    assert.equal(logsRes.statusCode, 200);
    assert.ok(logsRes.json.result.entries.length <= 200);
    assert.equal(logsRes.text.includes('top_secret_token_abc'), false);
    assert.equal(logsRes.text.includes('e2e-secret-ipc-seed'), false);

    const restartRes = await postHttpsRpcWithPop(
      baseUrl,
      identity.hostId,
      mgmtPeer,
      'host/reloadOrRestart',
      { action: 'restart_daemon', confirmHostId: identity.hostId, actor: 'human_sidecar' },
    );
    assert.equal(restartRes.statusCode, 200);
    assert.equal(restartRes.json.result.ok, true);
    assert.equal(restartRes.json.result.restarted, true);
    await waitForCondition(() => restartCount === 1, 3_000, 'restart callback after 250ms flush');
  });

  it('implements getTurnQueue, cancelQueuedTurn, and honest updateControl across ALL 4 drivers (agy-acp, ahp-v1, agy-sdk, a2a-v1)', async () => {
    const dir = makeTmpDir('ag-remote-4drivers-queue-');
    const longPrompt = `HOLD_QUEUE_PROMPT ${'x'.repeat(240)}`;

    // Helper to verify generic driver behavior cleanly across any started driver
    async function verifyDriverQueueAndControl(driver, createOpts, driverLabel, releaseActiveTurn) {
      const desc = driver.getDescriptor();
      assert.equal(desc.supportsModelSwitch, false, `${driverLabel} descriptor supportsModelSwitch`);
      assert.equal(desc.supportsModeSwitch, false, `${driverLabel} descriptor supportsModeSwitch`);

      const events = [];
      const unsub = driver.onEvent((ev) => events.push(ev));

      const created = await driver.createSession(createOpts);
      assert.equal(created.supportsModelSwitch, false);
      assert.equal(created.supportsModeSwitch, false);

      // Update control honestly recommends 'fork'
      const ctrl = await driver.updateControl(created.driverSessionId, {
        model: 'example-model-b',
        mode: 'sandbox_auto',
      });
      assert.equal(ctrl.applied, false);
      assert.equal(ctrl.fallbackRecommended, 'fork');
      assert.ok(ctrl.reason && ctrl.reason.length > 0);

      // Turn 1: stays active until released
      const t1 = await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-1',
        prompt: 'HOLD_GATE turn one',
      });
      assert.equal(t1.status, 'sent');
      assert.equal(t1.turnId, 'turn-1');

      // Wait until turn 1 is recognized as started (or AHP reducer running) before queueing 2 & 3
      await waitForCondition(
        () => events.some((e) => e.type === 'turn.started' && e.turnId === 'turn-1'),
        5_000,
        `${driverLabel} turn-1 started`,
      );

      const t2 = await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-2-cancel-me',
        prompt: longPrompt,
        requestId: 'req-2',
        mode: 'queue',
        actor: 'human_cli',
      });
      assert.equal(t2.status, 'queued');
      assert.equal(t2.turnId, 'turn-2-cancel-me');
      assert.equal(t2.queuedCount, 1);

      const t3 = await driver.sendPrompt({
        driverSessionId: created.driverSessionId,
        turnId: 'turn-3-keep-me',
        prompt: 'AFTER_RELEASE_TURN_3',
        requestId: 'req-3',
        mode: 'queue',
      });
      assert.equal(t3.status, 'queued');
      assert.equal(t3.turnId, 'turn-3-keep-me');
      assert.equal(t3.queuedCount, 2);

      const queueBefore = driver.getTurnQueue(created.driverSessionId);
      assert.equal(queueBefore.length, 2);
      assert.equal(queueBefore[0].turnId, 'turn-2-cancel-me');
      assert.equal(queueBefore[0].position, 0);
      assert.equal(queueBefore[0].mode, 'queue');
      assert.equal(queueBefore[0].requestId, 'req-2');
      assert.equal(queueBefore[0].actor, 'human_cli');
      assert.ok(Date.parse(queueBefore[0].queuedAt) > 0);
      assert.ok(queueBefore[0].promptPreview.length <= 160);
      assert.equal(queueBefore[1].turnId, 'turn-3-keep-me');
      assert.equal(queueBefore[1].position, 1);

      // Cancelling an already-running turn via cancelQueuedTurn returns false
      assert.deepEqual(
        await driver.cancelQueuedTurn(created.driverSessionId, 'turn-1'),
        { cancelled: false },
      );

      // Cancelling queued turn 2 succeeds cleanly and shifts turn 3 to position 0
      assert.deepEqual(
        await driver.cancelQueuedTurn(created.driverSessionId, 'turn-2-cancel-me'),
        { cancelled: true },
      );
      const queueAfter = driver.getTurnQueue(created.driverSessionId);
      assert.equal(queueAfter.length, 1);
      assert.equal(queueAfter[0].turnId, 'turn-3-keep-me');
      assert.equal(queueAfter[0].position, 0);

      // Release active turn 1 -> verify turn 1 and turn 3 complete while turn 2 NEVER ran
      await releaseActiveTurn(created.driverSessionId);
      await waitForCondition(
        () => events.some((e) => e.type === 'turn.completed' && e.turnId === 'turn-3-keep-me'),
        5_000,
        `${driverLabel} turn-3 completed`,
      );
      assert.equal(
        events.some((e) => e.turnId === 'turn-2-cancel-me' && e.type === 'turn.started'),
        false,
        `${driverLabel} cancelled queued turn must never execute`,
      );

      unsub();
      await driver.disposeSession(created.driverSessionId);
    }

    // 1) agy-acp
    {
      const acpGate = join(dir, 'acp-gate.txt');
      const acpScript = join(dir, 'mock-acp-queue.mjs');
      writeFileSync(acpScript, makeGateControlledAcpScript(acpGate), 'utf8');
      const acp = new AgyAcpDriver({
        agyBinary: process.execPath,
        acpSubcommandArgs: [acpScript],
      });
      cleanups.push(() => acp.stop());
      await acp.start();
      await verifyDriverQueueAndControl(
        acp,
        { sessionId: 'q-acp', cwd: dir, isolationMode: 'none', effectiveMode: 'bridged', sandbox: true },
        'agy-acp',
        () => {
          writeFileSync(acpGate, 'go', 'utf8');
        },
      );
      await acp.stop();
    }

    // 2) ahp-v1.1
    {
      const ahpSrv = await startGateAhpWsServer();
      cleanups.push(() => ahpSrv.close());
      const ahp = new AhpV1Driver({
        targets: [
          {
            id: 'ahp-e2e',
            label: 'AHP E2E Mock',
            transport: 'ws',
            endpointUrl: ahpSrv.wsUrl,
            allowWsLocalhost: true,
          },
        ],
      });
      cleanups.push(() => ahp.stop());
      await ahp.start();
      await verifyDriverQueueAndControl(
        ahp,
        {
          sessionId: 'q-ahp',
          driverProfile: 'ahp-e2e',
          cwd: dir,
          isolationMode: 'none',
          effectiveMode: 'bridged',
          sandbox: true,
        },
        'ahp-v1.1',
        () => ahpSrv.completeTurn('ahp-e2e-1', 'turn-1', 'ahp-turn1-done'),
      );
      await ahp.stop();
      await ahpSrv.close();
    }

    // 3) a2a-v1.0
    {
      const a2aSrv = await startGateA2aServer();
      cleanups.push(() => a2aSrv.close());
      const a2a = new A2aV1Driver({
        targets: [
          {
            id: 'a2a-e2e',
            label: 'A2A E2E Mock',
            baseUrl: a2aSrv.baseUrl,
            allowHttpLocalhost: true,
          },
        ],
      });
      cleanups.push(() => a2a.stop());
      await a2a.start();
      await verifyDriverQueueAndControl(
        a2a,
        {
          sessionId: 'q-a2a',
          driverProfile: 'a2a-e2e',
          cwd: dir,
          isolationMode: 'none',
          effectiveMode: 'bridged',
          sandbox: true,
        },
        'a2a-v1.0',
        () => a2aSrv.releaseFirstTurn(),
      );
      await a2a.stop();
      await a2aSrv.close();
    }

    // 4) agy-sdk
    const pyPath = findPythonOnPath();
    assert.ok(pyPath, 'Expected Python 3 executable on PATH to test AgySdkDriver');
    {
      const sdkGate = join(dir, 'sdk-gate.txt');
      const pyPkgRoot = writeGateMockGoogleAntigravityPackage(join(dir, 'pypkg'), sdkGate);
      const sdk = new AgySdkDriver({
        pythonPath: pyPath,
        dataDir: join(dir, 'sdk-data'),
        extraPythonPath: pyPkgRoot,
        profiles: [
          {
            id: 'sdk-e2e',
            label: 'SDK Mock',
            backend: 'local-compat',
            baseUrl: 'http://127.0.0.1:11434/v1',
            model: 'example-model-a',
          },
        ],
      });
      cleanups.push(() => sdk.stop());
      await sdk.start();
      await verifyDriverQueueAndControl(
        sdk,
        {
          sessionId: 'q-sdk',
          driverProfile: 'sdk-e2e',
          cwd: dir,
          isolationMode: 'none',
          effectiveMode: 'bridged',
          sandbox: true,
        },
        'agy-sdk',
        () => {
          writeFileSync(sdkGate, 'go', 'utf8');
        },
      );
      await sdk.stop();
    }
  });

  it('persists SessionRecord metadata, enforces 5-way permission clamp on session/updateControl, exposes session queue RPCs, and paginates events/history with untrusted framing', async () => {
    const dir = makeTmpDir('ag-remote-daemon-ctrl-');
    const wsDir = makeTmpDir('ag-remote-ctrl-ws-');
    const peerKp = generateEd25519KeyPair();

    const { identity, policy, paths } = initHostDataDir(dir, {
      displayName: 'ctrl-host',
      workspaces: [
        {
          id: 'ws-ctrl',
          rootPath: wsDir,
          isGitRepo: false,
          allowedIsolations: ['folder', 'none'],
          maxAllowedMode: 'sandbox_auto',
          allowTurbo: false,
          allowArtifactRead: true,
          allowContextStage: true,
        },
      ],
    });

    const seededPolicy = {
      ...policy,
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      defaultDriver: 'agy-acp',
      allowedDrivers: ['agy-acp', 'a2a-v1.0'],
      trustedPeers: [
        {
          peerHostId: peerKp.hostId,
          label: 'ctrl-peer',
          publicKeyPem: peerKp.publicKeyPem,
          maxAllowedMode: 'turbo',
          allowedWorkspaces: ['*'],
          turboPromotedAt: '2026-01-01T00:00:00.000Z',
          turboPromotedBy: 'human_cli',
        },
      ],
    };
    saveHostPolicy(paths.policyPath, seededPolicy);

    const acpGate = join(dir, 'daemon-acp-gate.txt');
    const acpScript = join(dir, 'mock-daemon-acp.mjs');
    writeFileSync(acpScript, makeGateControlledAcpScript(acpGate), 'utf8');
    const realAcp = new AgyAcpDriver({
      agyBinary: process.execPath,
      acpSubcommandArgs: [acpScript],
    });

    const capturedUpdateControlCalls = [];
    const customEventListeners = new Set();
    const customQueue = [];
    const mockLiveControlDriver = {
      kind: 'a2a-v1.0',
      start: async () => {},
      stop: async () => {},
      healthCheck: async () => ({
        ok: true,
        version: '2.1.0',
        capabilities: ['cancel', 'diffs'],
      }),
      getDescriptor: () => ({
        kind: 'a2a-v1.0',
        version: '2.1.0',
        available: true,
        capabilities: ['cancel', 'diffs'],
        supportsModelSwitch: true,
        supportsModeSwitch: true,
      }),
      createSession: async (opts) => ({
        driverSessionId: `live-${opts.sessionId}`,
        supportedModes: ['bridged', 'sandbox_auto'],
        supportsSteer: false,
        supportsFork: false,
        supportsModelSwitch: true,
        supportsModeSwitch: true,
      }),
      resumeSession: async (id) => ({
        driverSessionId: id,
        supportedModes: ['bridged', 'sandbox_auto'],
        supportsSteer: false,
        supportsFork: false,
        supportsModelSwitch: true,
        supportsModeSwitch: true,
      }),
      sendPrompt: async (opts) => {
        if (customQueue.length === 0 && opts.prompt.includes('HOLD')) {
          customQueue.push({
            turnId: opts.turnId,
            queuedAt: new Date().toISOString(),
            promptPreview: opts.prompt,
            position: 0,
            mode: 'queue',
          });
          return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
        }
        return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
      },
      getTurnQueue: () => [],
      cancelQueuedTurn: async () => ({ cancelled: false }),
      updateControl: async (driverSessionId, patch) => {
        capturedUpdateControlCalls.push({ driverSessionId, patch });
        return {
          applied: true,
          ...(patch.model !== undefined ? { model: patch.model } : {}),
          ...(patch.mode !== undefined ? { mode: patch.mode } : {}),
        };
      },
      cancelTurn: async () => {},
      disposeSession: async () => {},
      respondPermission: async () => {},
      onEvent: (fn) => {
        customEventListeners.add(fn);
        return () => customEventListeners.delete(fn);
      },
      onPermissionRequest: () => () => {},
    };

    const registry = new DriverRegistry({
      drivers: [realAcp, mockLiveControlDriver],
      defaultDriverKind: 'agy-acp',
      registerPhase2Stubs: true,
    });

    const daemon = new HostDaemon({
      dataDir: dir,
      identity,
      policy: loadHostPolicy(paths.policyPath),
      driverRegistry: registry,
      enableLocalAttachIpc: false,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();

    const leaseBridged = createCapabilityLease({
      issuerPublicKeyPem: peerKp.publicKeyPem,
      issuerPrivateKeyPem: peerKp.privateKeyPem,
      subjectHostId: identity.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['ws-ctrl'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'bridged',
    });

    const leaseSandbox = createCapabilityLease({
      issuerPublicKeyPem: peerKp.publicKeyPem,
      issuerPrivateKeyPem: peerKp.privateKeyPem,
      subjectHostId: identity.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['ws-ctrl'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'sandbox_auto',
    });

    // 1) Session on real AgyAcpDriver: metadata persisted, queue RPCs work, updateControl recommends 'fork'
    const acpRes = await daemon.handleRpc('session/create', {
      requestId: 'req-create-acp',
      lease: leaseSandbox,
      callerMode: 'sandbox_auto',
      requestedMode: 'sandbox_auto',
      prompt: 'HOLD_GATE initial turn',
      workspaceId: 'ws-ctrl',
      isolationMode: 'none',
      model: 'example-model-a',
      agentName: 'architect',
      origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
      delegationChain: [],
    });

    assert.equal(acpRes.session.model, 'example-model-a');
    assert.equal(acpRes.session.agentName, 'architect');
    assert.equal(acpRes.session.supportsSteer, true);
    assert.equal(acpRes.session.supportsFork, true);
    assert.equal(acpRes.session.supportsModelSwitch, false);
    assert.equal(acpRes.session.supportsModeSwitch, false);
    assert.deepEqual(acpRes.session.supportedModes, ['bridged', 'sandbox_auto']);

    // Queue turns via HostDaemon RPC and inspect / cancel
    const msg2 = await daemon.handleRpc('session/message', {
      requestId: 'req-msg-2',
      lease: leaseSandbox,
      sessionId: acpRes.session.sessionId,
      message: 'Second queued prompt',
      mode: 'queue',
    });
    assert.equal(msg2.status, 'queued');
    assert.equal(msg2.queuedCount, 1);

    const qRes = await daemon.handleRpc('session/getTurnQueue', {
      sessionId: acpRes.session.sessionId,
    });
    assert.equal(qRes.queue.length, 1);
    assert.equal(qRes.queue[0].turnId, msg2.turnId);

    const sessionSnapWithQueue = await daemon.handleRpc('session/get', {
      sessionId: acpRes.session.sessionId,
    });
    assert.equal(sessionSnapWithQueue.queuedTurnCount, 1);

    const cancelQ = await daemon.handleRpc('session/cancelQueuedTurn', {
      sessionId: acpRes.session.sessionId,
      turnId: msg2.turnId,
    });
    assert.equal(cancelQ.cancelled, true);

    // Release gate so ACP turn finishes cleanly with framed output in an event
    writeFileSync(acpGate, 'go', 'utf8');
    await waitForCondition(async () => {
      const s = await daemon.handleRpc('session/get', { sessionId: acpRes.session.sessionId });
      return s.lifecycle === 'completed' || s.lifecycle === 'idle';
    }, 5_000, 'ACP session completed after gate release');

    const acpCtrl = await daemon.handleRpc(
      'session/updateControl',
      {
        sessionId: acpRes.session.sessionId,
        model: 'example-model-b',
        mode: 'turbo',
        actor: 'human_sidecar',
      },
      { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
    );
    assert.equal(acpCtrl.ok, false);
    assert.equal(acpCtrl.applied, false);
    assert.equal(acpCtrl.fallbackRecommended, 'fork');
    // Clamped to min(turbo, lease=sandbox_auto, host=sandbox_auto, ws=sandbox_auto) = sandbox_auto!
    assert.equal(acpCtrl.effectiveMode, 'sandbox_auto');

    // 2) Session on live-control driver with lease=bridged + delegationChain=[sandbox_auto]:
    //    5-way clamp MUST restrict requested mode='turbo' -> 'bridged' BEFORE driver.updateControl!
    const liveRes = await daemon.handleRpc('session/create', {
      requestId: 'req-create-live',
      lease: leaseBridged,
      callerMode: 'bridged',
      requestedMode: 'bridged',
      driverKind: 'a2a-v1.0',
      prompt: 'Live control test',
      workspaceId: 'ws-ctrl',
      isolationMode: 'none',
      model: 'example-model-a',
      origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
      delegationChain: [
        {
          hostId: 'upstream-host',
          sessionId: 'up-1',
          depth: 0,
          effectiveMode: 'sandbox_auto',
        },
      ],
    });
    assert.equal(liveRes.session.supportsModelSwitch, true);
    assert.equal(liveRes.session.supportsModeSwitch, true);

    const ctrlApplied = await daemon.handleRpc(
      'session/updateControl',
      {
        sessionId: liveRes.session.sessionId,
        model: 'example-model-b',
        mode: 'turbo',
        actor: 'human_sidecar',
      },
      { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
    );
    assert.equal(ctrlApplied.ok, true);
    assert.equal(ctrlApplied.applied, true);
    assert.equal(ctrlApplied.model, 'example-model-b');
    assert.equal(ctrlApplied.effectiveMode, 'bridged');
    assert.equal(capturedUpdateControlCalls.length, 1);
    assert.equal(capturedUpdateControlCalls[0].patch.mode, 'bridged');
    assert.equal(capturedUpdateControlCalls[0].patch.model, 'example-model-b');

    const afterCtrlGet = await daemon.handleRpc('session/get', {
      sessionId: liveRes.session.sessionId,
    });
    assert.equal(afterCtrlGet.model, 'example-model-b');
    assert.equal(afterCtrlGet.effectiveMode, 'bridged');

    // 3) Emit a framed remote output delta and test events/history pagination
    const framedSample = frameUntrustedRemoteOutput('untrusted delta body', {
      hostId: identity.hostId,
      sessionId: liveRes.session.sessionId,
    }).text;
    for (const listener of customEventListeners) {
      listener({
        type: 'turn.delta',
        driverSessionId: `live-${liveRes.session.sessionId}`,
        turnId: 'turn-framed-1',
        text: framedSample,
        timestamp: new Date().toISOString(),
      });
    }

    const page1 = await daemon.handleRpc('events/history', {
      limit: 2,
      sessionId: liveRes.session.sessionId,
    });
    assert.equal(page1.events.length, 2);
    assert.equal(page1.hasMore, true);
    assert.ok(page1.oldestSeq < page1.newestSeq);
    const framedEvent = page1.events.find((e) => e.type === 'turn.delta');
    assert.ok(framedEvent);
    assert.match(framedEvent.payload.text, /UNTRUSTED REMOTE OUTPUT[\s\S]*<remote_output>/);

    const page2 = await daemon.handleRpc('events/history', {
      limit: 2,
      sessionId: liveRes.session.sessionId,
      beforeSeq: page1.oldestSeq,
    });
    assert.ok(page2.events.length >= 1);
    for (const ev of page2.events) {
      assert.ok(ev.eventSeq < page1.oldestSeq);
    }
  });

  it('enforces cross-peer session/event isolation and forkFromSessionId non-escalation across trusted peers', async () => {
    const dir = makeTmpDir('ag-remote-peer-iso-');
    const wsDir = join(dir, 'ws-iso');
    mkdirSync(wsDir, { recursive: true });
    const mockAcpFile = join(dir, 'mock-acp-iso.mjs');
    writeFileSync(mockAcpFile, makeGateControlledAcpScript(join(dir, 'gate-iso.txt')), 'utf8');
    writeFileSync(join(dir, 'gate-iso.txt'), 'open', 'utf8');

    const { identity, paths } = initHostDataDir(dir, { displayName: 'iso-host' });
    const peerA = generateEd25519KeyPair();
    const peerB = generateEd25519KeyPair();
    const policy = {
      ...createDefaultHostPolicy(
        identity.hostId,
        [
          {
            id: 'ws-iso',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder', 'none'],
            maxAllowedMode: 'turbo',
            allowTurbo: true,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        [
          {
            peerHostId: peerA.hostId,
            label: 'peer-a',
            publicKeyPem: peerA.publicKeyPem,
            maxAllowedMode: 'turbo',
            allowedWorkspaces: ['ws-iso'],
            turboPromotedAt: '2026-01-01T00:00:00.000Z',
            turboPromotedBy: 'human_cli',
          },
          {
            peerHostId: peerB.hostId,
            label: 'peer-b',
            publicKeyPem: peerB.publicKeyPem,
            maxAllowedMode: 'turbo',
            allowedWorkspaces: ['ws-iso'],
            turboPromotedAt: '2026-01-01T00:00:00.000Z',
            turboPromotedBy: 'human_cli',
          },
        ],
      ),
      maxAllowedMode: 'turbo',
      allowTurbo: true,
    };
    saveHostPolicy(paths.policyPath, policy);

    const acpDriver = new AgyAcpDriver({
      agyBinary: process.execPath,
      acpSubcommandArgs: [mockAcpFile],
    });
    const daemon = new HostDaemon({
      dataDir: dir,
      identity,
      policy: loadHostPolicy(paths.policyPath),
      driverRegistry: new DriverRegistry({ drivers: [acpDriver], defaultDriverKind: 'agy-acp' }),
      enableLocalAttachIpc: false,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();

    const leaseASandbox = createCapabilityLease({
      issuerPublicKeyPem: peerA.publicKeyPem,
      issuerPrivateKeyPem: peerA.privateKeyPem,
      subjectHostId: identity.hostId,
      humanAuthorized: false,
      allowedWorkspaces: ['ws-iso'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'sandbox_auto',
    });
    const leaseATurbo = createCapabilityLease({
      issuerPublicKeyPem: peerA.publicKeyPem,
      issuerPrivateKeyPem: peerA.privateKeyPem,
      subjectHostId: identity.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['ws-iso'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'turbo',
    });
    const leaseBTurbo = createCapabilityLease({
      issuerPublicKeyPem: peerB.publicKeyPem,
      issuerPrivateKeyPem: peerB.privateKeyPem,
      subjectHostId: identity.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['ws-iso'],
      allowedIsolations: ['folder', 'none'],
      maxMode: 'turbo',
    });

    const createdA = await daemon.handleRpc(
      'session/create',
      {
        requestId: 'req-iso-a1',
        lease: leaseASandbox,
        callerMode: 'sandbox_auto',
        requestedMode: 'sandbox_auto',
        prompt: 'hello peer a',
        workspaceId: 'ws-iso',
        isolationMode: 'none',
        origin: { hostId: peerA.hostId, depth: 0, onComplete: 'notify_origin' },
        delegationChain: [],
      },
      { isRemote: true, authenticatedPeerHostId: peerA.hostId },
    );

    const ctxB = { isRemote: true, authenticatedPeerHostId: peerB.hostId };
    await assert.rejects(
      () => daemon.handleRpc('session/get', { sessionId: createdA.session.sessionId }, ctxB),
      /Forbidden|owned|access/i,
    );
    const listB = await daemon.handleRpc('session/list', {}, ctxB);
    assert.equal(listB.sessions.length, 0);

    const histB = await daemon.handleRpc('events/history', { limit: 50 }, ctxB);
    assert.equal(
      histB.events.some((e) => e.sessionId === createdA.session.sessionId),
      false,
    );

    // Cross-peer fork MUST fail
    await assert.rejects(
      () =>
        daemon.handleRpc(
          'session/create',
          {
            requestId: 'req-iso-fork-b',
            lease: leaseBTurbo,
            callerMode: 'sandbox_auto',
            requestedMode: 'sandbox_auto',
            prompt: 'steal fork',
            workspaceId: 'ws-iso',
            isolationMode: 'none',
            forkFromSessionId: createdA.session.sessionId,
            origin: { hostId: peerB.hostId, depth: 0, onComplete: 'notify_origin' },
            delegationChain: [],
          },
          ctxB,
        ),
      /Forbidden|owned|fork|access/i,
    );

    // Same-peer fork MUST NOT escalate sandbox_auto parent session to turbo
    await assert.rejects(
      () =>
        daemon.handleRpc(
          'session/create',
          {
            requestId: 'req-iso-fork-a-esc',
            lease: leaseATurbo,
            callerMode: 'turbo',
            requestedMode: 'turbo',
            prompt: 'escalate fork',
            workspaceId: 'ws-iso',
            isolationMode: 'none',
            forkFromSessionId: createdA.session.sessionId,
            origin: { hostId: peerA.hostId, depth: 0, onComplete: 'notify_origin' },
            delegationChain: [],
          },
          { isRemote: true, authenticatedPeerHostId: peerA.hostId },
        ),
      /escalat|fork|mode/i,
    );
  });
});
