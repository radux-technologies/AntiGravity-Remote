import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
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
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

import {
  connectLocalIpcClient,
  createPairingToken,
  deriveIpcEndpointPath,
  encodePairingToken,
  HostDriversListResultSchema,
  isProcessAlive,
} from '../../packages/protocol/dist/index.js';
import {
  A2aV1Driver,
  AgyAcpDriver,
  AgySdkDriver,
  AhpV1Driver,
} from '../../packages/drivers/dist/index.js';
import {
  createDefaultHostPolicy,
  createHostHttpsServer,
  generateSelfSignedOverlayCert,
  HostDaemon,
  initHostDataDir,
} from '../../packages/host-daemon/dist/index.js';
import { HttpsMtlsTransportAdapter } from '../../packages/transport/dist/index.js';
import {
  LocalHubService,
  LocalHubStore,
  startHubIpcServer,
} from '../../packages/local-hub/dist/index.js';
import {
  createMcpSession,
  UI_EXTENSION_ID,
  UI_RESOURCE_URI,
} from '../../packages/mcp-server/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

const cleanupFns = [];
after(async () => {
  for (const fn of cleanupFns.reverse()) {
    try {
      await fn();
    } catch {
      // best-effort test cleanup
    }
  }
  cleanupFns.length = 0;
  for (const d of tempDirs) {
    if (existsSync(d)) {
      rmSync(d, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
    }
  }
});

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

function makeGitRepo(prefix) {
  const dir = makeTmpDir(prefix);
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['config', 'user.email', 'test@example.local'], {
    cwd: dir,
    stdio: 'pipe',
    windowsHide: true,
  });
  execFileSync('git', ['config', 'user.name', 'Test User'], {
    cwd: dir,
    stdio: 'pipe',
    windowsHide: true,
  });
  writeFileSync(join(dir, 'README.md'), '# Multi-Driver E2E Repo\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'pipe', windowsHide: true });
  return dir;
}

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

// ---------------------------------------------------------------------------
// 1. Mock ACP Subprocess (`agy-acp`)
// ---------------------------------------------------------------------------

const MOCK_E2E_ACP_SCRIPT = `
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const sessions = new Map();
const pendingRpcs = new Map();
let rpcSeq = 100;
let sessSeq = 0;

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\\n');
}

function requestClient(method, params) {
  return new Promise((resolve, reject) => {
    const id = ++rpcSeq;
    pendingRpcs.set(id, { resolve, reject });
    send({ jsonrpc: '2.0', id, method, params });
  });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch { return; }

  if (msg.id !== undefined && !msg.method) {
    const p = pendingRpcs.get(msg.id);
    if (p) {
      pendingRpcs.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message || 'rpc error'));
      else p.resolve(msg.result);
    }
    return;
  }

  const { id, method, params = {} } = msg;
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: 1,
        agentInfo: { name: 'mock-multi-acp', version: '2.0.0-mock' },
        agentCapabilities: {
          loadSession: true,
          modes: [{ id: 'default', name: 'Default' }],
          promptCapabilities: { steer: true },
          sessionCapabilities: { fork: true, resume: true, steer: true },
        },
      },
    });
    return;
  }

  if (method === 'session/new') {
    const sessionId = 'acp-' + (++sessSeq);
    sessions.set(sessionId, { cwd: params.cwd || process.cwd() });
    send({
      jsonrpc: '2.0',
      id,
      result: { sessionId, modes: { availableModes: [{ id: 'default', name: 'Default' }] } },
    });
    return;
  }

  if (method === 'session/prompt') {
    const sessionId = params.sessionId;
    const sess = sessions.get(sessionId);
    const turnId = params.turnId || ('t-' + Date.now());
    const text = Array.isArray(params.prompt)
      ? params.prompt.map((b) => b.text || '').join('\\n')
      : String(params.prompt || '');

    if (text.includes('ACP_PERM_TASK')) {
      const perm = await requestClient('session/request_permission', {
        sessionId,
        turnId,
        toolCall: {
          name: 'edit_file',
          title: 'Write acp-output.txt in worktree',
          arguments: { path: 'acp-output.txt' },
        },
        options: [
          { optionId: 'allow_once', name: 'Allow once', kind: 'allow_once' },
          { optionId: 'reject_once', name: 'Reject', kind: 'reject_once' },
        ],
      });
      const approved = perm?.outcome?.outcome === 'selected' && perm?.outcome?.optionId === 'allow_once';
      if (approved && sess) {
        writeFileSync(join(sess.cwd, 'acp-output.txt'), 'acp-worktree-change\\n', 'utf8');
      }
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'agent_message_chunk',
            content: { type: 'text', text: approved ? 'ACP_APPROVED_OK' : 'ACP_DENIED' },
          },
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
        update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'ACP_ECHO:' + text } },
      },
    });
    send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
  }
});
`;

// ---------------------------------------------------------------------------
// 2. Mock Python 3 `google_antigravity` SDK Package (`agy-sdk`)
// ---------------------------------------------------------------------------

const MOCK_GOOGLE_ANTIGRAVITY_PY = `
from __future__ import annotations

import asyncio
import json
import os
from typing import Any

__version__ = "2.0.0-mock-sdk"


class CapabilitiesConfig:
    def __init__(self, sandbox: bool = True, unrestricted_turbo: bool = False) -> None:
        self.sandbox = sandbox
        self.unrestricted_turbo = unrestricted_turbo


class _BaseCfg:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = dict(kwargs)
        self.cwd = kwargs.get("cwd")
        self.sandbox = kwargs.get("sandbox", True)
        self.unrestricted_turbo = kwargs.get("unrestricted_turbo", False)
        self.model = kwargs.get("model")
        self.api_key = kwargs.get("api_key")
        self.permission_handler = kwargs.get("permission_handler")


class LocalOpenAIAgentConfig(_BaseCfg):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.base_url = kwargs.get("base_url")


class LiteRTAgentConfig(_BaseCfg):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.model_path = kwargs.get("model_path")


class LocalAgentConfig(_BaseCfg):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.vertex = kwargs.get("vertex", False)
        self.project = kwargs.get("project")
        self.location = kwargs.get("location")


class _MockToolCall:
    def __init__(self, tool_call_id: str, name: str, status: str, summary: str, affected_paths: list[str] | None = None) -> None:
        self.tool_call_id = tool_call_id
        self.name = name
        self.status = status
        self.summary = summary
        self.affected_paths = affected_paths or []


class _MockDiff:
    def __init__(self, path: str, diff: str) -> None:
        self.path = path
        self.diff = diff


class _MockResponse:
    def __init__(self, *, thoughts=None, tool_calls=None, diffs=None, tokens=None) -> None:
        self._thoughts = thoughts or []
        self._tool_calls = tool_calls or []
        self._diffs = diffs or []
        self._tokens = tokens or []

    @property
    def thoughts(self):
        async def _gen():
            for t in self._thoughts:
                yield t
                await asyncio.sleep(0)
        return _gen()

    @property
    def tool_calls(self):
        async def _gen():
            for tc in self._tool_calls:
                yield tc
                await asyncio.sleep(0)
        return _gen()

    @property
    def diffs(self):
        async def _gen():
            for d in self._diffs:
                yield d
                await asyncio.sleep(0)
        return _gen()

    def __aiter__(self):
        async def _gen():
            for tok in self._tokens:
                yield tok
                await asyncio.sleep(0)
        return _gen()


class Agent:
    def __init__(self, config: _BaseCfg, permission_handler: Any = None) -> None:
        self.config = config
        self.permission_handler = permission_handler or config.permission_handler
        self.supported_modes = ["bridged", "sandbox_auto", "turbo"]

    def set_permission_handler(self, handler: Any) -> None:
        self.permission_handler = handler

    async def __aenter__(self) -> "Agent":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    async def chat(self, prompt: str, steer: bool = False, turn_id: str | None = None) -> _MockResponse:
        if "SDK_PERM_TASK" in prompt:
            decision = await self.permission_handler(
                {
                    "turnId": turn_id,
                    "kind": "tool_permission",
                    "sourceAgent": "primary",
                    "toolName": "write_file",
                    "toolSummary": "Write src/sdk-change.txt via agy-sdk",
                    "argumentsPreview": json.dumps({"path": "src/sdk-change.txt"}),
                    "affectedPaths": ["src/sdk-change.txt"],
                    "options": [
                        {"optionId": "allow_once", "label": "Allow once", "kind": "allow_once"},
                        {"optionId": "reject_once", "label": "Deny", "kind": "reject_once"},
                    ],
                }
            )
            outcome = decision.get("outcome")
            if outcome == "allow":
                return _MockResponse(
                    thoughts=["applying approved sdk edit"],
                    tool_calls=[
                        _MockToolCall(
                            "tc-sdk-1",
                            "write_file",
                            "completed",
                            "Updated src/sdk-change.txt",
                            affected_paths=["src/sdk-change.txt"],
                        )
                    ],
                    diffs=[_MockDiff("src/sdk-change.txt", "+sdk approved edit\\n")],
                    tokens=[f"SDK_APPROVED_OK:pid={os.getpid()}:cfg={self.config.__class__.__name__}"],
                )
            return _MockResponse(tokens=["SDK_DENIED"])

        return _MockResponse(tokens=[f"SDK_ECHO:{prompt}:pid={os.getpid()}"])
`;

// ---------------------------------------------------------------------------
// 3. Real Local HTTP/SSE Mock A2A v1.0 Server (`a2a-v1.0`)
// ---------------------------------------------------------------------------

async function startMockA2aServer(expectedToken) {
  const sampleDiff = [
    '--- a/src/a2a-change.ts',
    '+++ b/src/a2a-change.ts',
    '@@ -1 +1 @@',
    '-export const a2a = false;',
    '+export const a2a = true;',
    '',
  ].join('\n');
  const diffBase64 = Buffer.from(sampleDiff, 'utf8').toString('base64');

  const server = createServer(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${expectedToken}`) {
      res.statusCode = 401;
      res.end('Unauthorized');
      return;
    }

    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          name: 'E2E Research A2A Agent',
          description: 'Mock local A2A v1.0 streaming agent for E2E verification',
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
          skills: [{ id: 'research', name: 'Research & Patch', description: 'Research & Patch' }],
          capabilities: { streaming: true },
        }),
      );
      return;
    }

    if (req.method === 'POST' && req.url === '/a2a/rpc') {
      const rpc = JSON.parse(await readRequestBody(req));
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
      if (rpc.method === 'SendStreamingMessage') {
        const msg = rpc.params.message;
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache');

        if (!msg.taskId) {
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'a2a-task-e2e-1',
                contextId: msg.contextId,
                status: {
                  state: 'TASK_STATE_WORKING',
                  message: {
                    messageId: 'a2a-msg-work-1',
                    role: 'ROLE_AGENT',
                    parts: [{ text: 'A2A analyzing request...\n', mediaType: 'text/plain' }],
                  },
                },
              },
            },
          });
          writeSseFrame(res, {
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              statusUpdate: {
                taskId: 'a2a-task-e2e-1',
                contextId: msg.contextId,
                status: {
                  state: 'TASK_STATE_INPUT_REQUIRED',
                  message: {
                    messageId: 'a2a-msg-input-1',
                    role: 'ROLE_AGENT',
                    parts: [{ text: 'Confirm A2A patch for src/a2a-change.ts?', mediaType: 'text/plain' }],
                  },
                },
              },
            },
          });
          res.end();
          return;
        }

        const answer = msg.parts?.[0]?.text ?? '';
        writeSseFrame(res, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            artifactUpdate: {
              taskId: msg.taskId,
              contextId: msg.contextId,
              artifact: {
                artifactId: 'art-a2a-diff-1',
                name: 'a2a-change.diff',
                parts: [
                  {
                    raw: diffBase64,
                    filename: 'src/a2a-change.ts',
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
            statusUpdate: {
              taskId: msg.taskId,
              contextId: msg.contextId,
              status: {
                state: 'TASK_STATE_COMPLETED',
                message: {
                  messageId: 'a2a-msg-done-1',
                  role: 'ROLE_AGENT',
                  parts: [{ text: `A2A_ELICIT_OK:${answer}`, mediaType: 'text/plain' }],
                },
              },
            },
          },
        });
        res.end();
        return;
      }

      if (rpc.method === 'CancelTask') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { id: rpc.params.id, contextId: 'ctx-e2e', status: { state: 'TASK_STATE_CANCELED' } },
          }),
        );
        return;
      }
    }

    res.statusCode = 404;
    res.end('Not found');
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const close = () =>
    new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    });
  cleanupFns.push(close);
  return { baseUrl, close };
}

describe('Multi-Driver E2E: Concurrent agy-acp + a2a-v1.0 + agy-sdk on One HostDaemon + LocalHub + MCP Server', () => {
  it('advertises all 3 live drivers + profiles, runs concurrent isolated sessions with approvals & cleanup, enforces exact 10/62 MCP tool counts, and fails closed on DRIVER_NOT_ALLOWED', async (t) => {
    const pythonExe = findPythonOnPath();
    if (!pythonExe) {
      t.skip('Python 3 executable is not available on PATH');
      return;
    }

    const a2aSecret = 'e2e-a2a-secret-9911';
    const sdkSecret = 'e2e-sdk-secret-7733';

    const repoDir = makeGitRepo('ag-multi-e2e-repo-');
    const hostDataDir = makeTmpDir('ag-multi-e2e-host-');
    const hubDataDir = makeTmpDir('ag-multi-e2e-hub-');
    const mockSitePackagesDir = makeTmpDir('ag-multi-e2e-pypkg-');
    const uiHtmlPath = join(hubDataDir, 'fleet.html');
    writeFileSync(uiHtmlPath, '<!DOCTYPE html><html><body>Remote Fleet E2E UI</body></html>', 'utf8');

    const mockAcpPath = join(hostDataDir, 'mock-acp.mjs');
    writeFileSync(mockAcpPath, MOCK_E2E_ACP_SCRIPT, 'utf8');

    const sdkPkgDir = join(mockSitePackagesDir, 'google_antigravity');
    mkdirSync(sdkPkgDir, { recursive: true });
    writeFileSync(join(sdkPkgDir, '__init__.py'), MOCK_GOOGLE_ANTIGRAVITY_PY, 'utf8');

    const a2aSrv = await startMockA2aServer(a2aSecret);

    // Build all 3 real drivers
    const acpDriver = new AgyAcpDriver({
      agyBinary: process.execPath,
      acpSubcommandArgs: [],
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
    });
    const a2aDriver = new A2aV1Driver({
      targets: [
        {
          id: 'research-agent',
          label: 'Research A2A Agent',
          baseUrl: a2aSrv.baseUrl,
          authEnvVar: 'E2E_A2A_TOKEN',
          allowHttpLocalhost: true,
        },
      ],
      env: { E2E_A2A_TOKEN: a2aSecret },
    });
    const sdkDriver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: [
        {
          id: 'local-ollama',
          label: 'Local Compat HTTP',
          backend: 'local-compat',
          baseUrl: 'http://127.0.0.1:11434/v1',
          model: 'local-e2e-model',
        },
        {
          id: 'cloud-gemini-api',
          label: 'Gemini API Key',
          backend: 'gemini-api',
          apiKeyEnvVar: 'E2E_SDK_API_KEY',
          model: 'api-e2e-model',
        },
      ],
      dataDir: hostDataDir,
      extraPythonPath: mockSitePackagesDir,
      env: { ...process.env, E2E_SDK_API_KEY: sdkSecret },
      reapGraceMs: 300,
    });

    const hubStore = new LocalHubStore(hubDataDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();
    const { identity: hostIdentity } = initHostDataDir(hostDataDir, {
      displayName: 'e2e-multi-driver-host',
    });

    const basePolicy = {
      ...createDefaultHostPolicy(
        hostIdentity.hostId,
        [
          {
            id: 'multi-repo',
            rootPath: repoDir,
            isGitRepo: true,
            defaultBranch: 'main',
            allowedIsolations: ['worktree', 'folder', 'none'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        [
          {
            peerHostId: hubIdentity.hostId,
            label: 'e2e-local-hub',
            publicKeyPem: hubIdentity.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['multi-repo'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
      defaultDriver: 'agy-acp',
      allowedDrivers: ['agy-acp', 'a2a-v1.0', 'agy-sdk'],
    };

    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity: hostIdentity,
      policy: basePolicy,
      drivers: [acpDriver, a2aDriver, sdkDriver],
      enableLocalAttachIpc: false,
    });
    await daemon.start();

    const selfCert = generateSelfSignedOverlayCert({
      commonName: 'localhost',
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
    });
    const httpsServer = createHostHttpsServer({
      daemon,
      host: '127.0.0.1',
      port: 0,
      cert: selfCert.certPem,
      key: selfCert.keyPem,
      tlsMode: 'pinned-pop',
    });
    await httpsServer.start();
    const endpointUrl = httpsServer.url;
    daemon.addTransportDescriptor({
      kind: 'https-mtls',
      endpoint: endpointUrl,
      tlsMode: 'pinned-pop',
      certFingerprintSha256: selfCert.certFingerprintSha256,
    });

    const hubService = new LocalHubService({
      store: hubStore,
      transportFactory: (cfg) =>
        new HttpsMtlsTransportAdapter({
          hostId: cfg.hostId,
          publicKeyPem: cfg.publicKeyPem,
          kind: 'https-mtls',
          endpoint: cfg.endpoint,
          tlsMode: 'pinned-pop',
          certFingerprintSha256: cfg.certFingerprintSha256,
          localIdentity: hubIdentity,
        }),
    });

    const hubEndpoint = deriveIpcEndpointPath('hub', {
      userSeed: `multi-e2e-${randomBytes(6).toString('hex')}`,
      configDir: hubDataDir,
    });
    const hubIpc = await startHubIpcServer({
      service: hubService,
      endpointPath: hubEndpoint,
    });

    let agentClient;
    let appClient;
    try {
      agentClient = await connectLocalIpcClient({
        endpointPath: hubIpc.descriptor.pipeOrSocket,
        bootToken: hubIpc.descriptor.agentBootToken ?? hubIpc.descriptor.bootToken,
        clientKind: 'mcp_agent',
      });
      appClient = await connectLocalIpcClient({
        endpointPath: hubIpc.descriptor.pipeOrSocket,
        bootToken: hubIpc.descriptor.bootToken,
        clientKind: 'mcp_app_ui',
      });
      // Pair the multi-driver host
      const pairingToken = encodePairingToken(
        createPairingToken({
          displayName: hostIdentity.displayName,
          publicKeyPem: hostIdentity.publicKeyPem,
          privateKeyPem: hostIdentity.privateKeyPem,
          endpoints: [
            {
              kind: 'https-mtls',
              endpoint: endpointUrl,
              tlsMode: 'pinned-pop',
              certFingerprintSha256: selfCert.certFingerprintSha256,
            },
          ],
        }),
      );
      hubService.pairHost({ pairingToken, transportKind: 'https-mtls' });

      // 1. Verify exact MCP tool counts: agy CLI = 10 agent tools, App 2.0 = 62 tools
      const cliMcp = createMcpSession({
        agentHubClient: agentClient,
        appHubClient: appClient,
        uiHtmlPath,
      });
      await cliMcp.handleMessage({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', capabilities: {} },
      });
      const cliToolsRes = await cliMcp.handleMessage({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      });
      assert.equal(cliToolsRes.result.tools.length, 10, 'agy CLI must expose exact 10 agent tools');
      const cliResourcesRes = await cliMcp.handleMessage({
        jsonrpc: '2.0',
        id: 3,
        method: 'resources/list',
      });
      assert.equal(cliResourcesRes.result.resources.length, 0);

      const appMcp = createMcpSession({
        agentHubClient: agentClient,
        appHubClient: appClient,
        uiHtmlPath,
      });
      await appMcp.handleMessage({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: { extensions: { [UI_EXTENSION_ID]: { version: '1.0' } } },
        },
      });
      const appToolsRes = await appMcp.handleMessage({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      });
      assert.equal(appToolsRes.result.tools.length, 62, 'App 2.0 must expose exact 62 tools');
      const appResourcesRes = await appMcp.handleMessage({
        jsonrpc: '2.0',
        id: 3,
        method: 'resources/list',
      });
      assert.equal(appResourcesRes.result.resources.length, 1);
      assert.equal(appResourcesRes.result.resources[0].uri, UI_RESOURCE_URI);

      // 2. Verify HostCard.drivers[] & list_hosts advertise all 3 live drivers + profiles and deferred ahp-v1.1
      const listHostsRes = await cliMcp.handleMessage({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: { name: 'list_hosts', arguments: {} },
      });
      assert.equal(listHostsRes.result.isError, undefined);
      const listHostsText = listHostsRes.result.content[0].text;
      assert.match(listHostsText, /agy-acp/);
      assert.match(listHostsText, /a2a-v1\.0\(research-agent\)/);
      assert.match(listHostsText, /agy-sdk\(local-ollama,cloud-gemini-api\)/);
      assert.equal(listHostsText.includes(a2aSecret), false);
      assert.equal(listHostsText.includes(sdkSecret), false);

      const hostCard = listHostsRes.result.structuredContent.hosts[0];
      assert.equal(hostCard.hostId, hostIdentity.hostId);
      assert.equal(hostCard.drivers.length, 4);
      assert.equal(hostCard.drivers.find((d) => d.kind === 'agy-acp')?.available, true);
      assert.equal(hostCard.drivers.find((d) => d.kind === 'a2a-v1.0')?.available, true);
      assert.deepEqual(
        hostCard.drivers.find((d) => d.kind === 'a2a-v1.0')?.profiles?.map((p) => p.id),
        ['research-agent'],
      );
      assert.equal(hostCard.drivers.find((d) => d.kind === 'agy-sdk')?.available, true);
      assert.deepEqual(
        hostCard.drivers.find((d) => d.kind === 'agy-sdk')?.profiles?.map((p) => p.id),
        ['local-ollama', 'cloud-gemini-api'],
      );
      assert.equal(hostCard.drivers.find((d) => d.kind === 'ahp-v1.1')?.available, false);

      const serializedCard = JSON.stringify(hostCard);
      assert.equal(serializedCard.includes(a2aSecret), false);
      assert.equal(serializedCard.includes(sdkSecret), false);

      // Also verify host/drivers RPC over live HTTPS transport via LocalHubService
      const hostDriversRes = await hubService.listHostDrivers({
        hostId: hostIdentity.hostId,
        refresh: true,
      });
      const validatedDrivers = HostDriversListResultSchema.parse({
        defaultDriver: hostDriversRes.defaultDriver,
        allowedDrivers: hostDriversRes.allowedDrivers,
        drivers: hostDriversRes.drivers,
      });
      assert.equal(validatedDrivers.defaultDriver, 'agy-acp');
      assert.deepEqual(validatedDrivers.allowedDrivers, ['agy-acp', 'a2a-v1.0', 'agy-sdk']);
      assert.equal(validatedDrivers.drivers.filter((d) => d.available).length, 3);

      // 3. Launch ALL 3 sessions CONCURRENTLY via MCP create_remote_session on the SAME HostDaemon!
      const [acpCreateRes, a2aCreateRes, sdkCreateRes] = await Promise.all([
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 20,
          method: 'tools/call',
          params: {
            name: 'create_remote_session',
            arguments: {
              requestId: 'e2e-req-acp',
              hostId: hostIdentity.hostId,
              workspaceId: 'multi-repo',
              isolationMode: 'worktree',
              requestedMode: 'bridged',
              driverKind: 'agy-acp',
              prompt: 'ACP_PERM_TASK',
            },
          },
        }),
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 21,
          method: 'tools/call',
          params: {
            name: 'create_remote_session',
            arguments: {
              requestId: 'e2e-req-a2a',
              hostId: hostIdentity.hostId,
              workspaceId: 'multi-repo',
              isolationMode: 'none',
              requestedMode: 'bridged',
              driverKind: 'a2a-v1.0',
              driverProfile: 'research-agent',
              prompt: 'A2A_ELICIT_TASK',
            },
          },
        }),
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 22,
          method: 'tools/call',
          params: {
            name: 'create_remote_session',
            arguments: {
              requestId: 'e2e-req-sdk',
              hostId: hostIdentity.hostId,
              workspaceId: 'multi-repo',
              isolationMode: 'folder',
              requestedMode: 'bridged',
              driverKind: 'agy-sdk',
              driverProfile: 'local-ollama',
              prompt: 'SDK_PERM_TASK',
            },
          },
        }),
      ]);

      assert.equal(acpCreateRes.result.isError, undefined, JSON.stringify(acpCreateRes.result));
      assert.equal(a2aCreateRes.result.isError, undefined, JSON.stringify(a2aCreateRes.result));
      assert.equal(sdkCreateRes.result.isError, undefined, JSON.stringify(sdkCreateRes.result));

      const acpSessionId = acpCreateRes.result.structuredContent.sessionId;
      const a2aSessionId = a2aCreateRes.result.structuredContent.sessionId;
      const sdkSessionId = sdkCreateRes.result.structuredContent.sessionId;
      const allSessionIds = [acpSessionId, a2aSessionId, sdkSessionId];

      // 4. Wait until all 3 concurrent sessions raise their isolated approval/elicitation requests
      const approvalsBySession = new Map();
      let cursorMap = {};
      for (let attempt = 0; attempt < 10 && approvalsBySession.size < 3; attempt += 1) {
        const waitRes = await cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 30 + attempt,
          method: 'tools/call',
          params: {
            name: 'wait_remote_event',
            arguments: {
              hostId: hostIdentity.hostId,
              sessionIds: allSessionIds,
              afterEventSeq: cursorMap,
              eventTypes: ['approval.requested'],
              timeoutSec: 10,
            },
          },
        });
        assert.equal(waitRes.result.isError, undefined);
        cursorMap = waitRes.result.structuredContent.cursors;
        for (const apr of waitRes.result.structuredContent.pendingApprovals) {
          if (allSessionIds.includes(apr.sessionId) && apr.status === 'pending') {
            approvalsBySession.set(apr.sessionId, apr);
          }
        }
      }
      assert.equal(
        approvalsBySession.size,
        3,
        `Expected 3 concurrent approvals (acp/a2a/sdk), got ${approvalsBySession.size}`,
      );
      assert.equal(approvalsBySession.get(acpSessionId).kind, 'tool_permission');
      assert.equal(approvalsBySession.get(a2aSessionId).kind, 'elicitation');
      assert.equal(approvalsBySession.get(sdkSessionId).kind, 'tool_permission');

      // 5. Resolve all 3 approvals via App 2.0 MCP app_resolve_approval (isolated per session & driver)
      const [aprAcpRes, aprA2aRes, aprSdkRes] = await Promise.all([
        appMcp.handleMessage({
          jsonrpc: '2.0',
          id: 50,
          method: 'tools/call',
          params: {
            name: 'app_resolve_approval',
            arguments: {
              hostId: hostIdentity.hostId,
              sessionId: acpSessionId,
              approvalId: approvalsBySession.get(acpSessionId).approvalId,
              decision: 'approve',
              optionId: 'allow_once',
              _uiSessionNonce: appMcp.uiSessionNonce,
            },
          },
        }),
        appMcp.handleMessage({
          jsonrpc: '2.0',
          id: 51,
          method: 'tools/call',
          params: {
            name: 'app_resolve_approval',
            arguments: {
              hostId: hostIdentity.hostId,
              sessionId: a2aSessionId,
              approvalId: approvalsBySession.get(a2aSessionId).approvalId,
              decision: 'approve',
              optionId: 'custom_answer',
              answerText: 'Proceed with A2A patch',
              _uiSessionNonce: appMcp.uiSessionNonce,
            },
          },
        }),
        appMcp.handleMessage({
          jsonrpc: '2.0',
          id: 52,
          method: 'tools/call',
          params: {
            name: 'app_resolve_approval',
            arguments: {
              hostId: hostIdentity.hostId,
              sessionId: sdkSessionId,
              approvalId: approvalsBySession.get(sdkSessionId).approvalId,
              decision: 'approve',
              optionId: 'allow_once',
              _uiSessionNonce: appMcp.uiSessionNonce,
            },
          },
        }),
      ]);
      assert.equal(aprAcpRes.result.structuredContent.resolved, true);
      assert.equal(aprA2aRes.result.structuredContent.resolved, true);
      assert.equal(aprSdkRes.result.structuredContent.resolved, true);

      // 6. Wait for all 3 sessions to complete cleanly
      const completedSessions = new Set();
      for (let attempt = 0; attempt < 10 && completedSessions.size < 3; attempt += 1) {
        const waitDone = await cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 60 + attempt,
          method: 'tools/call',
          params: {
            name: 'wait_remote_event',
            arguments: {
              hostId: hostIdentity.hostId,
              sessionIds: allSessionIds,
              afterEventSeq: cursorMap,
              eventTypes: ['turn.completed'],
              timeoutSec: 10,
            },
          },
        });
        assert.equal(waitDone.result.isError, undefined);
        cursorMap = waitDone.result.structuredContent.cursors;
        for (const ev of waitDone.result.structuredContent.events) {
          if (ev.type === 'turn.completed' && ev.sessionId) {
            completedSessions.add(ev.sessionId);
          }
        }
      }
      assert.equal(
        completedSessions.size,
        3,
        `Expected all 3 concurrent sessions to complete; completed: ${[...completedSessions].join(', ')}`,
      );

      // 7. Inspect each session via get_remote_session -> verify driverKind, driverProfile, isolated outputs & diffs
      const [getAcp, getA2a, getSdk] = await Promise.all([
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 80,
          method: 'tools/call',
          params: {
            name: 'get_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: acpSessionId },
          },
        }),
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 81,
          method: 'tools/call',
          params: {
            name: 'get_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: a2aSessionId },
          },
        }),
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 82,
          method: 'tools/call',
          params: {
            name: 'get_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: sdkSessionId },
          },
        }),
      ]);

      const acpSess = getAcp.result.structuredContent.session;
      const a2aSess = getA2a.result.structuredContent.session;
      const sdkSess = getSdk.result.structuredContent.session;

      assert.equal(acpSess.driverKind, 'agy-acp');
      assert.match(acpSess.latestSnapshot.text, /ACP_APPROVED_OK/);
      assert.equal(acpSess.latestSnapshot.text.includes('A2A_ELICIT_OK'), false);
      assert.equal(acpSess.latestSnapshot.text.includes('SDK_APPROVED_OK'), false);

      assert.equal(a2aSess.driverKind, 'a2a-v1.0');
      assert.equal(a2aSess.driverProfile, 'research-agent');
      assert.match(a2aSess.latestSnapshot.text, /A2A_ELICIT_OK:Proceed with A2A patch/);
      assert.ok(a2aSess.latestSnapshot.modifiedFiles.includes('src/a2a-change.ts'));

      assert.equal(sdkSess.driverKind, 'agy-sdk');
      assert.equal(sdkSess.driverProfile, 'local-ollama');
      assert.match(sdkSess.latestSnapshot.text, /SDK_APPROVED_OK:pid=\d+:cfg=LocalOpenAIAgentConfig/);
      assert.ok(sdkSess.latestSnapshot.modifiedFiles.includes('src/sdk-change.txt'));

      const sdkPidMatch = sdkSess.latestSnapshot.text.match(/pid=(\d+)/);
      assert.ok(sdkPidMatch, 'Expected live Python worker PID in agy-sdk output');
      const sdkWorkerPid = Number.parseInt(sdkPidMatch[1], 10);
      assert.equal(isProcessAlive(sdkWorkerPid), true, 'Expected agy-sdk Python worker alive prior to dispose');

      // 8. Clean disposal across all 3 drivers (worktree removed for agy-acp, Python worker reaped for agy-sdk)
      const [dispAcp, dispA2a, dispSdk] = await Promise.all([
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 90,
          method: 'tools/call',
          params: {
            name: 'dispose_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: acpSessionId, removeWorktree: true },
          },
        }),
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 91,
          method: 'tools/call',
          params: {
            name: 'dispose_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: a2aSessionId },
          },
        }),
        cliMcp.handleMessage({
          jsonrpc: '2.0',
          id: 92,
          method: 'tools/call',
          params: {
            name: 'dispose_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: sdkSessionId },
          },
        }),
      ]);
      assert.equal(dispAcp.result.structuredContent.status, 'disposed');
      assert.equal(dispAcp.result.structuredContent.worktreeRemoved, true);
      assert.equal(dispA2a.result.structuredContent.status, 'disposed');
      assert.equal(dispSdk.result.structuredContent.status, 'disposed');
      assert.equal(isProcessAlive(sdkWorkerPid), false, 'Expected agy-sdk Python worker reaped after dispose');

      // 9. Fail-closed DRIVER_NOT_ALLOWED when hostPolicy.allowedDrivers restricts drivers to ['agy-acp']
      daemon.policyEngine.reloadPolicy({
        ...basePolicy,
        allowedDrivers: ['agy-acp'],
      });

      const deniedA2a = await cliMcp.handleMessage({
        jsonrpc: '2.0',
        id: 100,
        method: 'tools/call',
        params: {
          name: 'create_remote_session',
          arguments: {
            requestId: 'e2e-req-a2a-denied',
            hostId: hostIdentity.hostId,
            workspaceId: 'multi-repo',
            isolationMode: 'none',
            driverKind: 'a2a-v1.0',
            driverProfile: 'research-agent',
            prompt: 'should fail closed',
          },
        },
      });
      assert.equal(deniedA2a.result.isError, true);
      assert.match(deniedA2a.result.content[0].text, /DRIVER_NOT_ALLOWED/);

      const deniedSdk = await cliMcp.handleMessage({
        jsonrpc: '2.0',
        id: 101,
        method: 'tools/call',
        params: {
          name: 'create_remote_session',
          arguments: {
            requestId: 'e2e-req-sdk-denied',
            hostId: hostIdentity.hostId,
            workspaceId: 'multi-repo',
            isolationMode: 'folder',
            driverKind: 'agy-sdk',
            driverProfile: 'local-ollama',
            prompt: 'should fail closed',
          },
        },
      });
      assert.equal(deniedSdk.result.isError, true);
      assert.match(deniedSdk.result.content[0].text, /DRIVER_NOT_ALLOWED/);
    } finally {
      agentClient?.close();
      appClient?.close();
      await hubIpc.close();
      await hubService.stop();
      await httpsServer.stop();
      await daemon.stop();
    }
  });

  it('Stage 4: runs all 4 live drivers concurrently (agy-acp + a2a-v1.0 + agy-sdk + ahp-v1.1) with zero cross-session bleed', async () => {
    const hostDir = makeTmpDir('ag-s4-md-host-');
    const hubDir = makeTmpDir('ag-s4-md-hub-');
    const wsRepo = makeGitRepo('ag-s4-md-repo-');

    const ahpScriptPath = join(hostDir, 'mock-ahp-e2e.mjs');
    writeFileSync(
      ahpScriptPath,
      `
import { createInterface } from 'node:readline';
let seq = 0;
let sessN = 0;
function send(o) { process.stdout.write(JSON.stringify(o) + '\\n'); }
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const { id, method, params } = JSON.parse(line);
  if (method === 'initialize') {
    send({ jsonrpc: '2.0', id, result: { protocolVersion: '1.1.0', serverInfo: { name: 'e2e-ahp', version: '1.1.0' }, capabilities: { fork: true, steer: true, cancel: true, diffs: true, subagentApprovals: true, sandbox: false } } });
    return;
  }
  if (method === 'subscribe') { send({ jsonrpc: '2.0', id, result: { channel: params.channel, seq } }); return; }
  if (method === 'createSession') {
    sessN += 1;
    const sid = 'ahp-e2e-' + sessN;
    send({ jsonrpc: '2.0', id, result: { sessionId: sid, channel: 'ahp-session://' + sid, supportsSteer: true, supportsFork: true } });
    return;
  }
  if (method === 'dispatchAction') {
    send({ jsonrpc: '2.0', id, result: { accepted: true } });
    const a = params.action;
    if (a.type === 'chat/sendPrompt') {
      seq += 1;
      send({ jsonrpc: '2.0', method: 'channel/action', params: { action: { seq, type: 'chat/turnStarted', sessionId: a.sessionId, turnId: a.turnId } } });
      seq += 1;
      send({ jsonrpc: '2.0', method: 'channel/action', params: { action: { seq, type: 'chat/delta', sessionId: a.sessionId, turnId: a.turnId, text: 'AHP_ISOLATED_OK:' + a.prompt } } });
      seq += 1;
      send({ jsonrpc: '2.0', method: 'channel/action', params: { action: { seq, type: 'chat/turnCompleted', sessionId: a.sessionId, turnId: a.turnId, text: 'AHP_ISOLATED_OK:' + a.prompt, modifiedFiles: [] } } });
    }
    return;
  }
  if (method === 'unsubscribe' || method === 'disposeSession') send({ jsonrpc: '2.0', id, result: { ok: true } });
});
`,
      'utf8',
    );

    const makeQuickStubDriver = (kind, tag) => {
      const listeners = new Set();
      let n = 0;
      return {
        kind,
        async start() {},
        async stop() {},
        async healthCheck() {
          return {
            ok: true,
            version: '1.0.0',
            capabilities: ['cancel', 'diffs'],
            profiles: [{ id: `${tag}-prof`, label: `${tag} profile` }],
          };
        },
        getDescriptor() {
          return {
            kind,
            version: '1.0.0',
            available: true,
            capabilities: ['cancel', 'diffs'],
            profiles: [{ id: `${tag}-prof`, label: `${tag} profile` }],
          };
        },
        async createSession() {
          n += 1;
          return {
            driverSessionId: `shared-drv-${n}`,
            supportedModes: ['bridged', 'sandbox_auto'],
            supportsSteer: false,
            supportsFork: false,
          };
        },
        async resumeSession() {
          throw new Error('unused');
        },
        async sendPrompt(opts) {
          queueMicrotask(() => {
            for (const fn of listeners) {
              fn({
                type: 'turn.completed',
                driverSessionId: opts.driverSessionId,
                turnId: opts.turnId,
                text: `${tag}_ISOLATED_OK:${opts.prompt}`,
                modifiedFiles: [],
                timestamp: new Date().toISOString(),
              });
            }
          });
          return { status: 'sent', turnId: opts.turnId, queuedCount: 0 };
        },
        async cancelTurn() {},
        async disposeSession() {},
        async respondPermission() {},
        onEvent(fn) {
          listeners.add(fn);
          return () => listeners.delete(fn);
        },
        onPermissionRequest() {
          return () => {};
        },
      };
    };

    const { identity: hostIdentity } = initHostDataDir(hostDir, { displayName: 'quad-driver-host' });
    const hubStore = new LocalHubStore(hubDir);
    const hubIdentity = hubStore.loadOrCreateIdentity();
    const cert = generateSelfSignedOverlayCert({
      commonName: 'localhost',
      dnsNames: ['localhost'],
      ipAddresses: ['127.0.0.1'],
    });

    const ahpDriver = new AhpV1Driver({
      targets: [
        {
          id: 'vscode-local',
          label: 'VS Code AHP Local',
          transport: 'stdio',
          command: process.execPath,
          args: [ahpScriptPath],
          timeoutMs: 5000,
        },
      ],
    });

    const policy = {
      ...createDefaultHostPolicy(
        hostIdentity.hostId,
        [
          {
            id: 'quad-repo',
            rootPath: wsRepo,
            isGitRepo: true,
            defaultBranch: 'main',
            allowedIsolations: ['worktree', 'folder', 'none'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        [
          {
            peerHostId: hubIdentity.hostId,
            label: 'hub',
            publicKeyPem: hubIdentity.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['quad-repo'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
      defaultDriver: 'agy-acp',
      allowedDrivers: ['agy-acp', 'a2a-v1.0', 'agy-sdk', 'ahp-v1.1'],
    };

    const uiHtmlPath = join(hubDir, 'mock-fleet.html');
    writeFileSync(uiHtmlPath, '<!doctype html><html><body>Mock Quad Fleet UI</body></html>', 'utf8');

    let daemon;
    let httpsServer;
    let hubService;
    let hubIpc;
    let agentClient;
    let appClient;

    try {
      daemon = new HostDaemon({
        dataDir: hostDir,
        identity: hostIdentity,
        policy,
        drivers: [
          makeQuickStubDriver('agy-acp', 'ACP'),
          makeQuickStubDriver('a2a-v1.0', 'A2A'),
          makeQuickStubDriver('agy-sdk', 'SDK'),
          ahpDriver,
        ],
        enableLocalAttachIpc: false,
      });
      await daemon.start();

      httpsServer = createHostHttpsServer({
        daemon,
        host: '127.0.0.1',
        port: 0,
        cert: cert.certPem,
        key: cert.keyPem,
        tlsMode: 'pinned-pop',
      });
      await httpsServer.start();
      const endpoint = httpsServer.url;
      daemon.addTransportDescriptor({
        kind: 'https-mtls',
        endpoint,
        tlsMode: 'pinned-pop',
        certFingerprintSha256: cert.certFingerprintSha256,
      });

      hubService = new LocalHubService({
        store: hubStore,
        transportFactory: (cfg) =>
          new HttpsMtlsTransportAdapter({
            hostId: cfg.hostId,
            publicKeyPem: cfg.publicKeyPem,
            kind: 'https-mtls',
            endpoint: cfg.endpoint,
            tlsMode: 'pinned-pop',
            certFingerprintSha256: cfg.certFingerprintSha256,
            localIdentity: hubIdentity,
          }),
      });
      const token = encodePairingToken(
        createPairingToken({
          displayName: hostIdentity.displayName,
          publicKeyPem: hostIdentity.publicKeyPem,
          privateKeyPem: hostIdentity.privateKeyPem,
          endpoints: [
            {
              kind: 'https-mtls',
              endpoint,
              tlsMode: 'pinned-pop',
              certFingerprintSha256: cert.certFingerprintSha256,
            },
          ],
        }),
      );
      hubService.pairHost({ pairingToken: token, transportKind: 'https-mtls' });

      const ipcEndpoint = deriveIpcEndpointPath('hub', {
        userSeed: `quad-e2e-${randomBytes(6).toString('hex')}`,
        configDir: hubDir,
      });
      hubIpc = await startHubIpcServer({
        service: hubService,
        endpointPath: ipcEndpoint,
      });
      agentClient = await connectLocalIpcClient({
        endpointPath: hubIpc.descriptor.pipeOrSocket,
        bootToken: hubIpc.descriptor.agentBootToken ?? hubIpc.descriptor.bootToken,
        clientKind: 'mcp_agent',
      });
      appClient = await connectLocalIpcClient({
        endpointPath: hubIpc.descriptor.pipeOrSocket,
        bootToken: hubIpc.descriptor.bootToken,
        clientKind: 'mcp_app_ui',
      });
      const mcp = createMcpSession({
        agentHubClient: agentClient,
        appHubClient: appClient,
        uiHtmlPath,
      });
      await mcp.handleMessage({
        jsonrpc: '2.0',
        id: 0,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', capabilities: {} },
      });

      // Strictly 10 agent MCP tools even after Stage 4 adds ahp-v1.1!
      const toolsList = await mcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
      assert.equal(toolsList.result.tools.length, 10);

      // Verify ALL 4 drivers are live and ahp-v1.1 advertises its profile & honest capabilities
      const driversRes = await hubService.listHostDrivers({ hostId: hostIdentity.hostId, refresh: true });
      assert.equal(driversRes.drivers.filter((d) => d.available).length, 4);
      const ahpDesc = driversRes.drivers.find((d) => d.kind === 'ahp-v1.1');
      assert.equal(ahpDesc?.available, true);
      assert.equal(ahpDesc?.profiles?.[0]?.id, 'vscode-local');
      assert.equal(ahpDesc?.capabilities.includes('sandbox'), false);

      // Spawn all 4 drivers concurrently on the same HostDaemon!
      const [sAcp, sA2a, sSdk, sAhp] = await Promise.all([
        mcp.handleMessage({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'create_remote_session',
            arguments: {
              requestId: 'q-acp',
              hostId: hostIdentity.hostId,
              workspaceId: 'quad-repo',
              isolationMode: 'folder',
              driverKind: 'agy-acp',
              prompt: 'P_ACP',
            },
          },
        }),
        mcp.handleMessage({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'create_remote_session',
            arguments: {
              requestId: 'q-a2a',
              hostId: hostIdentity.hostId,
              workspaceId: 'quad-repo',
              isolationMode: 'none',
              driverKind: 'a2a-v1.0',
              driverProfile: 'A2A-prof',
              prompt: 'P_A2A',
            },
          },
        }),
        mcp.handleMessage({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: {
            name: 'create_remote_session',
            arguments: {
              requestId: 'q-sdk',
              hostId: hostIdentity.hostId,
              workspaceId: 'quad-repo',
              isolationMode: 'folder',
              driverKind: 'agy-sdk',
              driverProfile: 'SDK-prof',
              prompt: 'P_SDK',
            },
          },
        }),
        mcp.handleMessage({
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: {
            name: 'create_remote_session',
            arguments: {
              requestId: 'q-ahp',
              hostId: hostIdentity.hostId,
              workspaceId: 'quad-repo',
              isolationMode: 'folder',
              driverKind: 'ahp-v1.1',
              driverProfile: 'vscode-local',
              prompt: 'P_AHP',
            },
          },
        }),
      ]);

      assert.equal(sAcp.result.isError, undefined, JSON.stringify(sAcp.result));
      assert.equal(sA2a.result.isError, undefined, JSON.stringify(sA2a.result));
      assert.equal(sSdk.result.isError, undefined, JSON.stringify(sSdk.result));
      assert.equal(sAhp.result.isError, undefined, JSON.stringify(sAhp.result));

      const ids = [
        { id: sAcp.result.structuredContent.sessionId, kind: 'agy-acp', expected: 'ACP_ISOLATED_OK:P_ACP' },
        { id: sA2a.result.structuredContent.sessionId, kind: 'a2a-v1.0', expected: 'A2A_ISOLATED_OK:P_A2A' },
        { id: sSdk.result.structuredContent.sessionId, kind: 'agy-sdk', expected: 'SDK_ISOLATED_OK:P_SDK' },
        { id: sAhp.result.structuredContent.sessionId, kind: 'ahp-v1.1', expected: 'AHP_ISOLATED_OK:P_AHP' },
      ];

      // Wait for all 4 sessions to complete cleanly with zero cross-session bleed!
      const completed = new Set();
      let cursor = {};
      for (let attempt = 0; attempt < 15 && completed.size < 4; attempt += 1) {
        const w = await mcp.handleMessage({
          jsonrpc: '2.0',
          id: 20 + attempt,
          method: 'tools/call',
          params: {
            name: 'wait_remote_event',
            arguments: {
              hostId: hostIdentity.hostId,
              sessionIds: ids.map((x) => x.id),
              eventTypes: ['turn.completed'],
              afterEventSeq: cursor,
              timeoutSec: 5,
            },
          },
        });
        assert.equal(w.result.isError, undefined, JSON.stringify(w.result));
        cursor = w.result.structuredContent.cursors ?? cursor;
        for (const ev of w.result.structuredContent.events ?? []) {
          if (ev.type === 'turn.completed') completed.add(ev.sessionId);
        }
      }
      assert.equal(completed.size, 4, `Expected all 4 sessions to complete; completed: ${[...completed].join(', ')}`);

      for (const item of ids) {
        const snap = await mcp.handleMessage({
          jsonrpc: '2.0',
          id: 50,
          method: 'tools/call',
          params: {
            name: 'get_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: item.id },
          },
        });
        const session = snap.result.structuredContent.session;
        assert.equal(session.driverKind, item.kind);
        const text = session.latestSnapshot.text;
        assert.ok(text.includes(item.expected), `Expected ${item.expected} in ${text}`);
        for (const other of ids) {
          if (other.id !== item.id) {
            assert.equal(text.includes(other.expected), false, `Cross-session bleed: ${other.expected} in ${item.kind}`);
          }
        }
        await mcp.handleMessage({
          jsonrpc: '2.0',
          id: 60,
          method: 'tools/call',
          params: {
            name: 'dispose_remote_session',
            arguments: { hostId: hostIdentity.hostId, sessionId: item.id },
          },
        });
      }
    } finally {
      agentClient?.close();
      appClient?.close();
      await hubIpc?.close();
      await hubService?.stop();
      await httpsServer?.stop();
      await daemon?.stop();
    }
  });
});
