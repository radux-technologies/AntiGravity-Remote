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

import {
  AG_A2A_EXT,
  evaluatePermissionRequest,
  generateEd25519KeyPair,
} from '../../packages/protocol/dist/index.js';
import {
  A2aFleetClient,
  HttpsMtlsTransportAdapter,
  isConnectTimeoutError,
  MultiTransportAdapter,
  OverlayHttpsTransportAdapter,
  RelayJsonRpcA2aTransport,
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
const pendingPermResolvers = new Map();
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

  if (!method && id !== undefined && pendingPermResolvers.has(id)) {
    const resolvePerm = pendingPermResolvers.get(id);
    pendingPermResolvers.delete(id);
    resolvePerm(msg);
    return;
  }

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

    if (promptText === 'PERM_SCRATCH_AND_NUL_TEST') {
      const permId = 'perm-' + (++seq);
      const permResponseP = new Promise((resolve) => {
        pendingPermResolvers.set(permId, resolve);
      });
      send({
        jsonrpc: '2.0',
        id: permId,
        method: 'session/request_permission',
        params: {
          sessionId,
          turnId,
          toolCall: {
            toolName: 'write_file',
            title: 'Write outside scratch log and nul path',
            locations: [
              { path: 'C:\\\\Outside\\\\.gemini\\\\antigravity-cli\\\\brain\\\\c1\\\\task-1.log' },
              { path: 'C:\\\\Work\\\\evil\\u0000.ts' },
              { uri: 'file:///C:/Outside/.system_generated/steps/1/output.txt' },
            ],
          },
          options: [
            { optionId: 'allow_once', name: 'Allow', kind: 'allow_once' },
            { optionId: 'reject_once', name: 'Deny', kind: 'reject_once' },
          ],
        },
      });
      await permResponseP;
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'PERM_DONE' } },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    if (promptText === 'PARTIAL_TOOL_UPDATE_TEST') {
      // 1. Mutating edit_file started without locations, then partial tool_call_update omits toolName/name/kind
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-partial-edit',
            toolName: 'edit_file',
            status: 'started',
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
            sessionUpdate: 'tool_call_update',
            toolCallId: 'tc-partial-edit',
            toolName: 'tool',
            status: 'in_progress',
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
            sessionUpdate: 'tool_call_update',
            toolCallId: 'tc-partial-edit',
            status: 'completed',
            locations: [{ path: '/V:/Work/PartialEdited.cs' }],
          },
        },
      });
      // 2. Bare ACP kind 'move' started without locations, then partial tool_call_update provides locations
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-partial-move',
            kind: 'move',
            status: 'started',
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
            sessionUpdate: 'tool_call_update',
            toolCallId: 'tc-partial-move',
            status: 'completed',
            locations: [{ path: '/V:/Work/MovedFile.cs' }],
          },
        },
      });
      // 3. Read-only tool_call followed by partial tool_call_update -> MUST remain excluded
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'tc-partial-read',
            toolName: 'read_file',
            status: 'started',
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
            sessionUpdate: 'tool_call_update',
            toolCallId: 'tc-partial-read',
            status: 'completed',
            locations: [{ path: '/V:/Work/PartialReadOnly.cs' }],
          },
        },
      });
      // 4. Unknown partial tool_call_update with no prior classification -> MUST remain excluded
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call_update',
            toolCallId: 'tc-unknown-partial',
            status: 'completed',
            locations: [{ path: '/V:/Work/UnknownPartial.cs' }],
          },
        },
      });
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'PARTIAL_OK' } },
        },
      });
      send({ jsonrpc: '2.0', id, result: { stopReason: 'end_turn' } });
      return;
    }

    if (promptText === 'PARTIAL_STALE_ID_TEST') {
      // Reuses 'tc-partial-edit' on a new turn without a tool_call declaration; cache must be cleared!
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: {
            sessionUpdate: 'tool_call_update',
            toolCallId: 'tc-partial-edit',
            status: 'completed',
            locations: [{ path: '/V:/Work/StaleCacheLeak.cs' }],
          },
        },
      });
      send({
        jsonrpc: '2.0',
        method: 'session/update',
        params: {
          sessionId,
          turnId,
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'STALE_OK' } },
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

pending_perm_turns = {}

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
    elif method == "worker/permission_response":
        perm_req_id = params.get("requestId")
        send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
        pending = pending_perm_turns.pop(perm_req_id, None)
        if pending is not None:
            psid, ptid = pending
            send({
                "jsonrpc": "2.0",
                "method": "turn.completed",
                "params": {
                    "sessionId": psid,
                    "turnId": ptid,
                    "text": "SDK_PERM_DONE",
                    "stopReason": "end_turn",
                    "modifiedFiles": [],
                },
            })
    elif method == "worker/prompt":
        sid = params.get("sessionId")
        tid = params.get("turnId")
        prompt_text = params.get("prompt") or ""
        send({"jsonrpc": "2.0", "id": req_id, "result": {"accepted": True, "turnId": tid}})
        send({"jsonrpc": "2.0", "method": "turn.started", "params": {"sessionId": sid, "turnId": tid}})
        if prompt_text == "PERM_SCRATCH_AND_NUL_TEST":
            perm_req_id = "sdk-perm-1"
            pending_perm_turns[perm_req_id] = (sid, tid)
            send({
                "jsonrpc": "2.0",
                "method": "permission.request",
                "params": {
                    "requestId": perm_req_id,
                    "sessionId": sid,
                    "turnId": tid,
                    "kind": "tool_permission",
                    "toolName": "write_file",
                    "toolSummary": "Write outside scratch log and nul path",
                    "argumentsPreview": "{}",
                    "affectedPaths": [
                        "C:\\\\Outside\\\\.gemini\\\\antigravity-cli\\\\brain\\\\c1\\\\task-1.log",
                        "C:\\\\Work\\\\evil\\x00.ts",
                        "file:///C:/Outside/.system_generated/logs/run.log",
                    ],
                    "options": [
                        {"optionId": "allow_once", "label": "Allow", "kind": "allow_once"},
                        {"optionId": "reject_once", "label": "Deny", "kind": "reject_once"},
                    ],
                },
            })
            continue
        if prompt_text == "WIN32_SEP_DEDUPE_TEST":
            send({
                "jsonrpc": "2.0",
                "method": "turn.tool_call",
                "params": {
                    "sessionId": sid,
                    "turnId": tid,
                    "toolCallId": "tc-sep-read",
                    "toolName": "read_file",
                    "status": "completed",
                    "affectedPaths": ["src/index.ts"],
                },
            })
            send({
                "jsonrpc": "2.0",
                "method": "turn.tool_call",
                "params": {
                    "sessionId": sid,
                    "turnId": tid,
                    "toolCallId": "tc-sep-edit-1",
                    "toolName": "edit_file",
                    "status": "completed",
                    "affectedPaths": ["src/app.ts"],
                },
            })
            send({
                "jsonrpc": "2.0",
                "method": "turn.tool_call",
                "params": {
                    "sessionId": sid,
                    "turnId": tid,
                    "toolCallId": "tc-sep-edit-2",
                    "toolName": "edit_file",
                    "status": "completed",
                    "affectedPaths": ["src\\\\APP.ts"],
                },
            })
            send({
                "jsonrpc": "2.0",
                "method": "turn.diff",
                "params": {"sessionId": sid, "turnId": tid, "path": "src\\\\app.ts", "diff": "+sep"},
            })
            send({
                "jsonrpc": "2.0",
                "method": "turn.completed",
                "params": {
                    "sessionId": sid,
                    "turnId": tid,
                    "text": "SDK_SEP_OK",
                    "stopReason": "end_turn",
                    "modifiedFiles": [
                        "src\\\\INDEX.ts",
                        "src/index.ts",
                        "src\\\\APP.ts",
                        "src/app.ts",
                    ],
                },
            })
            continue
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
    assert.ok(
      observedBudgets[0].timeoutMs > 0 && observedBudgets[0].timeoutMs <= 250,
      `Expected primary candidate slice (${observedBudgets[0].timeoutMs}ms) to be bounded to <= 250ms of 500ms budget`,
    );
    assert.ok(
      observedBudgets[1].timeoutMs > 0 && observedBudgets[1].timeoutMs < 460,
      `Expected remaining budget for fallback (${observedBudgets[1].timeoutMs}ms) to reflect elapsed primary time (< 460ms)`,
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

  it('MultiTransportAdapter slices connect timeout across candidates so hanging primary fails over to healthy fallback within bounded timeoutMs (Copilot #16)', async () => {
    let primaryDisconnectCalls = 0;
    let primarySignal;
    let primaryTimeoutMs;
    let fallbackConnected = false;
    const failovers = [];

    const hangingPrimary = {
      kind: 'overlay-https',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => false,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'overlay-https',
      async connect(opts) {
        primarySignal = opts?.signal;
        primaryTimeoutMs = opts?.timeoutMs;
        // Intentionally ignore abort signal and hang well beyond the 400ms overall budget
        return new Promise((resolve) => {
          const t = setTimeout(() => resolve(card), 5_000);
          t.unref();
        });
      },
      async disconnect() {
        primaryDisconnectCalls += 1;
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
      async connect() {
        await new Promise((r) => setTimeout(r, 10));
        fallbackConnected = true;
        return card;
      },
      async disconnect() {
        fallbackConnected = false;
      },
      async invoke() {
        return { ok: true };
      },
      async subscribeEvents() {
        return () => {};
      },
    };

    const mta = new MultiTransportAdapter([hangingPrimary, healthyFallback], {
      failbackProbeIntervalMs: 0,
      onFailover: (ev) => failovers.push(ev),
    });

    const t0 = performance.now();
    const res = await mta.connect({ timeoutMs: 400 });
    const elapsedMs = performance.now() - t0;

    assert.equal(res.hostId, hostKp.hostId);
    assert.equal(mta.isConnected(), true);
    assert.equal(mta.getActiveTransportKind(), 'https-mtls');
    assert.ok(
      elapsedMs < 1_500,
      `Expected failover connect within bounded 400ms budget (and < 1500ms ceiling), took ${elapsedMs.toFixed(1)}ms`,
    );
    assert.ok(
      primaryTimeoutMs !== undefined && primaryTimeoutMs <= 200,
      `Expected primary candidate slice <= 200ms, got ${primaryTimeoutMs}ms`,
    );
    assert.equal(primarySignal?.aborted, true, 'Primary candidate child AbortSignal must abort on slice timeout');
    assert.ok(primaryDisconnectCalls >= 1, 'Hanging primary must be cleaned up via disconnect()');
    assert.equal(failovers.length, 1);
    assert.equal(failovers[0].fromKind, 'overlay-https');
    assert.equal(failovers[0].toKind, 'https-mtls');
    assert.match(failovers[0].reason, /timed out/i);

    await mta.disconnect();
  });

  it('MultiTransportAdapter enforces connect timeout through subscribeEvents restoration and invokes late unsub cleanup (Copilot #12)', async () => {
    let connected = false;
    let disconnectCalls = 0;
    let lateUnsubCalls = 0;

    const hangingSubAdapter = {
      kind: 'https-mtls',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => connected,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'https-mtls',
      async connect() {
        connected = true;
        return card;
      },
      async disconnect() {
        disconnectCalls += 1;
        connected = false;
      },
      async invoke() {
        return {};
      },
      async subscribeEvents() {
        return new Promise((resolve) => {
          const t = setTimeout(() => {
            resolve(() => {
              lateUnsubCalls += 1;
            });
          }, 300);
          t.unref();
        });
      },
    };

    const mta = new MultiTransportAdapter([hangingSubAdapter], {
      failbackProbeIntervalMs: 0,
    });

    // Register a subscriber prior to connect so #activateAdapter must restore it via subscribeEvents()
    const outerUnsub = await mta.subscribeEvents(0, () => {});

    const t0 = performance.now();
    await assert.rejects(
      () => mta.connect({ timeoutMs: 150 }),
      (err) => isConnectTimeoutError(err),
    );
    const elapsedMs = performance.now() - t0;

    assert.ok(
      elapsedMs < 1_000,
      `Expected hanging subscribeEvents to reject promptly near 150ms, took ${elapsedMs.toFixed(1)}ms`,
    );
    assert.equal(mta.isConnected(), false, 'isConnected() must remain false when subscribeEvents times out');
    assert.ok(disconnectCalls >= 1, 'Candidate must be disconnected after subscribeEvents timeout');

    // Allow the late subscribeEvents() promise to settle and verify immediate lateUnsub() cleanup
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(
      lateUnsubCalls,
      1,
      'Late-resolving subscribeEvents() subscription must be unsubscribed immediately',
    );

    outerUnsub();
    await mta.disconnect();
  });

  it('MultiTransportAdapter does not disconnect a healthy later retry when an abandoned timed-out attempt resolves late (R2-#9)', async () => {
    let connectAttempt = 0;
    let connected = false;
    let disconnectCalls = 0;

    const retryAdapter = {
      kind: 'https-mtls',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => connected,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'https-mtls',
      async connect() {
        connectAttempt += 1;
        if (connectAttempt === 1) {
          // Attempt 1 ignores signal/timeout and resolves late AFTER attempt 2 succeeds
          return new Promise((resolve) => {
            const t = setTimeout(() => resolve(card), 240);
            t.unref();
          });
        }
        await new Promise((r) => setTimeout(r, 10));
        connected = true;
        return card;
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

    const mta = new MultiTransportAdapter([retryAdapter], {
      failbackProbeIntervalMs: 0,
    });

    // Attempt 1 times out at 80ms -> abandoned and disconnect() called once
    await assert.rejects(
      () => mta.connect({ timeoutMs: 80 }),
      (err) => isConnectTimeoutError(err),
    );
    assert.equal(mta.isConnected(), false);
    assert.equal(disconnectCalls, 1);

    // Attempt 2 retries immediately on the same adapter and succeeds before Attempt 1 resolves
    const retryCard = await mta.connect({ timeoutMs: 500 });
    assert.equal(retryCard.hostId, hostKp.hostId);
    assert.equal(mta.isConnected(), true);
    assert.equal(retryAdapter.isConnected(), true);
    assert.equal(disconnectCalls, 1);

    // Wait past Attempt 1's 240ms late resolution -> healthy Attempt 2 connection MUST remain intact!
    await new Promise((r) => setTimeout(r, 260));
    assert.equal(
      mta.isConnected(),
      true,
      'Late resolution from abandoned Attempt 1 must NOT disconnect healthy Attempt 2',
    );
    assert.equal(retryAdapter.isConnected(), true);
    assert.equal(disconnectCalls, 1);

    await mta.disconnect();

    // Complementary check: when no retry occurs on an abandoned adapter, late resolution still cleans up
    let orphanDisconnects = 0;
    const orphanAdapter = {
      kind: 'https-mtls',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => false,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'https-mtls',
      async connect() {
        return new Promise((resolve) => {
          const t = setTimeout(() => resolve(card), 180);
          t.unref();
        });
      },
      async disconnect() {
        orphanDisconnects += 1;
      },
      async invoke() {
        return {};
      },
      async subscribeEvents() {
        return () => {};
      },
    };
    const mtaOrphan = new MultiTransportAdapter([orphanAdapter], { failbackProbeIntervalMs: 0 });
    await assert.rejects(
      () => mtaOrphan.connect({ timeoutMs: 60 }),
      (err) => isConnectTimeoutError(err),
    );
    assert.equal(orphanDisconnects, 1);
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(
      orphanDisconnects,
      2,
      'Unretried abandoned connect that resolves late must still invoke disconnect() cleanup',
    );
  });

  it('OverlayHttpsTransportAdapter races slow readiness probes against timeoutMs and AbortSignal without blocking for CLI fallback minimums (R2-#19)', async () => {
    const hangingOverlay = new OverlayHttpsTransportAdapter(
      {
        hostId: hostKp.hostId,
        publicKeyPem: hostKp.publicKeyPem,
        kind: 'overlay-https',
        endpoint: 'https://100.64.0.10:8443',
      },
      {
        // Simulate Windows/macOS CLI fallback ignoring small timeoutMs and blocking for 2000ms
        probeAvailabilityImpl: () =>
          new Promise((resolve) => {
            const t = setTimeout(
              () =>
                resolve({
                  available: false,
                  reason: 'probe_timeout',
                  probeDurationMs: 2_000,
                  peers: [],
                }),
              2_000,
            );
            t.unref();
          }),
      },
    );

    const t0 = performance.now();
    await assert.rejects(
      () => hangingOverlay.connect({ timeoutMs: 100 }),
      (err) => isConnectTimeoutError(err),
    );
    const elapsedTimeoutMs = performance.now() - t0;
    assert.ok(
      elapsedTimeoutMs < 800,
      `Expected OverlayHttpsTransportAdapter connect({ timeoutMs: 100 }) to reject well under 800ms (not wait 1500-2000ms), took ${elapsedTimeoutMs.toFixed(1)}ms`,
    );
    assert.equal(hangingOverlay.isConnected(), false);

    // External AbortSignal also cancels hanging readiness probe promptly
    const ac = new AbortController();
    const abortTimer = setTimeout(() => ac.abort(new Error('overlay probe cancelled')), 60);
    abortTimer.unref();
    const t1 = performance.now();
    await assert.rejects(
      () => hangingOverlay.connect({ timeoutMs: 5_000, signal: ac.signal }),
      /overlay probe cancelled/i,
    );
    clearTimeout(abortTimer);
    const elapsedAbortMs = performance.now() - t1;
    assert.ok(
      elapsedAbortMs < 800,
      `Expected OverlayHttpsTransportAdapter abort to reject well under 800ms, took ${elapsedAbortMs.toFixed(1)}ms`,
    );
    assert.equal(hangingOverlay.isConnected(), false);
  });

  it('MultiTransportAdapter clears connected state and disconnects candidate when failback subscribeEvents throws (R3-#3)', async () => {
    let primaryShouldSucceedConnect = false;
    let primaryConnected = false;
    let primaryDisconnectCalls = 0;
    let fallbackConnected = false;
    let fallbackDisconnectCalls = 0;

    const primary = {
      kind: 'overlay-https',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => primaryConnected,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'overlay-https',
      async connect() {
        if (!primaryShouldSucceedConnect) {
          throw new Error('primary initially unreachable');
        }
        primaryConnected = true;
        return card;
      },
      async disconnect() {
        primaryDisconnectCalls += 1;
        primaryConnected = false;
      },
      async invoke() {
        return { ok: true };
      },
      async subscribeEvents() {
        throw new Error('subscribeEvents failed during failback');
      },
    };

    const fallback = {
      kind: 'https-mtls',
      hostId: hostKp.hostId,
      isAvailable: () => true,
      isConnected: () => fallbackConnected,
      getLastEventSeq: () => 0,
      getActiveTransportKind: () => 'https-mtls',
      async connect() {
        fallbackConnected = true;
        return card;
      },
      async disconnect() {
        fallbackDisconnectCalls += 1;
        fallbackConnected = false;
      },
      async invoke() {
        return { ok: true };
      },
      async subscribeEvents() {
        return () => {};
      },
    };

    const mta = new MultiTransportAdapter([primary, fallback], {
      failbackProbeIntervalMs: 0,
      failbackHysteresisCount: 1,
    });

    await mta.connect();
    assert.equal(mta.isConnected(), true);
    assert.equal(mta.getActiveTransportKind(), 'https-mtls');

    // Attach an active subscriber so failback must restore it on primary
    const unsub = await mta.subscribeEvents(0, () => {});

    // Primary now accepts connect() but fails subscribeEvents() during failback activation
    primaryShouldSucceedConnect = true;
    const switchedBack = await mta.probeHigherPriorityTransportsOnce();
    assert.equal(switchedBack, false);
    assert.equal(
      mta.isConnected(),
      false,
      'MultiTransportAdapter must NOT report isConnected() === true after failback subscription restoration fails',
    );
    assert.equal(
      primary.isConnected(),
      false,
      'Failed failback candidate must be disconnected',
    );
    assert.ok(
      primaryDisconnectCalls >= 1,
      `Expected failed failback candidate disconnect() to be called, got ${primaryDisconnectCalls}`,
    );
    assert.ok(fallbackDisconnectCalls >= 1, 'Previous fallback adapter was torn down during switch');

    unsub();
    await mta.disconnect();
  });

  it('A2aFleetClient propagates x-ag-max-snapshot-bytes and x-ag-include-pending-approvals headers on session/get GetTask (R3-#12)', async () => {
    const relayCalls = [];
    const relayTransport = new RelayJsonRpcA2aTransport({
      async sendA2aRequest(method, params, opts) {
        relayCalls.push({ method, params, headers: opts?.headers ?? {} });
        return {
          id: String(params['id'] ?? 'sess-1'),
          contextId: String(params['id'] ?? 'sess-1'),
          status: { state: 'TASK_STATE_WORKING' },
          metadata: {
            [AG_A2A_EXT.SESSION_CONTROL]: {
              session: {
                sessionId: String(params['id'] ?? 'sess-1'),
                hostId: hostKp.hostId,
                lifecycle: 'idle',
                maxSnapshotBytes: 32768,
                appliedMaxSnapshotBytes: 4096,
              },
            },
          },
        };
      },
      async *streamA2aRequest() {
        // unused
      },
    });

    const relayClient = new A2aFleetClient({
      targetHostId: hostKp.hostId,
      relayTransport,
    });

    const res1 = await relayClient.invokeLegacyMapped('session/get', {
      sessionId: 'sess-relay-1',
      maxSnapshotBytes: 4096,
      includePendingApprovals: false,
    });
    assert.equal(res1.sessionId, 'sess-relay-1');
    assert.equal(res1.appliedMaxSnapshotBytes, 4096);
    assert.equal(relayCalls.length, 1);
    assert.equal(relayCalls[0].method, 'GetTask');
    assert.equal(relayCalls[0].headers['x-ag-max-snapshot-bytes'], '4096');
    assert.equal(relayCalls[0].headers['x-ag-include-pending-approvals'], '0');

    await relayClient.invokeLegacyMapped('session/get', {
      sessionId: 'sess-relay-2',
      maxSnapshotBytes: 0,
    });
    assert.equal(relayCalls.length, 2);
    assert.equal(relayCalls[1].headers['x-ag-max-snapshot-bytes'], '0');
    assert.equal(relayCalls[1].headers['x-ag-include-pending-approvals'], undefined);

    // Also verify HTTP JSONRPC forwarding via baseFetch
    const httpHeadersCaptured = [];
    const httpClient = new A2aFleetClient({
      baseUrl: 'http://127.0.0.1:18443',
      targetHostId: hostKp.hostId,
      allowInsecureLoopbackHttp: true,
      baseFetch: async (_input, init) => {
        const hdrs = new Headers(init?.headers);
        httpHeadersCaptured.push({
          maxSnapshotBytes: hdrs.get('x-ag-max-snapshot-bytes'),
          includePendingApprovals: hdrs.get('x-ag-include-pending-approvals'),
        });
        const body = JSON.parse(Buffer.from(init?.body ?? new Uint8Array()).toString('utf8'));
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              id: 'sess-http-1',
              contextId: 'sess-http-1',
              status: { state: 'TASK_STATE_WORKING' },
              metadata: {
                [AG_A2A_EXT.SESSION_CONTROL]: {
                  session: {
                    sessionId: 'sess-http-1',
                    hostId: hostKp.hostId,
                    lifecycle: 'idle',
                  },
                },
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });

    const httpRes = await httpClient.invokeLegacyMapped('session/get', {
      sessionId: 'sess-http-1',
      maxSnapshotBytes: 2048.9,
      includePendingApprovals: false,
    });
    assert.equal(httpRes.sessionId, 'sess-http-1');
    assert.equal(httpHeadersCaptured.length, 1);
    assert.equal(httpHeadersCaptured[0].maxSnapshotBytes, '2048');
    assert.equal(httpHeadersCaptured[0].includePendingApprovals, '0');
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

  it('AgyAcpDriver preserves outside-workspace scratch-log and NUL paths in onPermissionRequest for authorization (Copilot #1)', async () => {
    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
      platform: 'win32',
    });
    await driver.start();
    try {
      const sess = await driver.createSession({
        sessionId: 'v91-acp-perm-paths',
        cwd: workDir,
        isolationMode: 'folder',
        effectiveMode: 'sandbox_auto',
        sandbox: true,
      });

      const capturedPrompts = [];
      const unsubPerm = driver.onPermissionRequest((prompt) => {
        capturedPrompts.push(prompt);
        void driver.respondPermission(prompt.promptId, {
          outcome: 'deny',
          reason: 'denied by regression test',
        });
      });

      const doneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-acp-perm',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-acp-perm',
        prompt: 'PERM_SCRATCH_AND_NUL_TEST',
      });
      const doneEv = await doneP;
      unsubPerm();

      assert.equal(doneEv.text, 'PERM_DONE');
      assert.equal(capturedPrompts.length, 1);
      const permPaths = capturedPrompts[0].affectedPaths ?? [];
      assert.ok(
        permPaths.includes('C:\\Outside\\.gemini\\antigravity-cli\\brain\\c1\\task-1.log'),
        `Expected outside scratch-log path to be preserved in permission prompt, got: ${JSON.stringify(permPaths)}`,
      );
      assert.ok(
        permPaths.includes('C:\\Work\\evil\0.ts'),
        `Expected NUL-containing path to be preserved verbatim in permission prompt, got: ${JSON.stringify(permPaths)}`,
      );
      assert.ok(
        permPaths.includes('C:\\Outside\\.system_generated\\steps\\1\\output.txt'),
        `Expected .system_generated URI path to be preserved in permission prompt, got: ${JSON.stringify(permPaths)}`,
      );

      // Verify evaluatePermissionRequest explicitly hard-denies the preserved NUL path
      const minimalPolicy = {
        schemaVersion: 1,
        hostId: 'host-perm-test',
        maxAllowedMode: 'sandbox_auto',
        allowTurbo: false,
        maxConcurrentSessions: 8,
        maxDepth: 10,
        rateLimitMessagesPerHour: 100,
        approvalTimeoutSec: 600,
        maxSnapshotBytes: 32768,
        maxPatchBytes: 2 * 1024 * 1024,
        maxStageBytes: 1024 * 1024,
        hardDenyPathGlobs: [],
        hardDenyCommandRegexes: [],
        sandboxAutoEscalateRegexes: [],
        workspaces: [],
        trustedPeers: [],
      };
      const evalRes = evaluatePermissionRequest(
        'sandbox_auto',
        { toolName: 'write_file', affectedPaths: permPaths },
        minimalPolicy,
        workDir,
      );
      assert.equal(evalRes.action, 'deny');
      assert.equal(evalRes.matchedRule, 'null_byte_path');

      await driver.disposeSession(sess.driverSessionId);
    } finally {
      await driver.stop();
    }
  });

  it('AgySdkDriver preserves scratch-log & NUL paths in onPermissionRequest (Copilot #2) and dedupes win32 / vs \\ paths across tool events (Copilot #8)', async (t) => {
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
        sessionId: 'v91-sdk-perm-and-sep',
        cwd: workDir,
        isolationMode: 'folder',
        effectiveMode: 'sandbox_auto',
        sandbox: true,
        driverProfile: 'local-test',
      });

      // 1. Copilot #2: permission prompt must preserve outside scratch-log, .system_generated, and NUL paths
      const capturedPrompts = [];
      const unsubPerm = driver.onPermissionRequest((prompt) => {
        capturedPrompts.push(prompt);
        void driver.respondPermission(prompt.promptId, {
          outcome: 'deny',
          reason: 'denied by regression test',
        });
      });

      const permDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-sdk-perm',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-sdk-perm',
        prompt: 'PERM_SCRATCH_AND_NUL_TEST',
      });
      const permDoneEv = await permDoneP;
      unsubPerm();

      assert.equal(permDoneEv.text, 'SDK_PERM_DONE');
      assert.equal(capturedPrompts.length, 1);
      const sdkPermPaths = capturedPrompts[0].affectedPaths ?? [];
      assert.ok(
        sdkPermPaths.includes('C:\\Outside\\.gemini\\antigravity-cli\\brain\\c1\\task-1.log'),
        `Expected SDK permission prompt to preserve scratch-log path, got: ${JSON.stringify(sdkPermPaths)}`,
      );
      assert.ok(
        sdkPermPaths.includes('C:\\Work\\evil\0.ts'),
        `Expected SDK permission prompt to preserve NUL path verbatim, got: ${JSON.stringify(sdkPermPaths)}`,
      );
      assert.ok(
        sdkPermPaths.includes('C:\\Outside\\.system_generated\\logs\\run.log'),
        `Expected SDK permission prompt to preserve .system_generated URI path, got: ${JSON.stringify(sdkPermPaths)}`,
      );

      // 2. Copilot #8: read_file('src/index.ts') suppresses 'src\\INDEX.ts' in modifiedFiles,
      // and edit_file('src/app.ts') + edit_file('src\\APP.ts') + diff('src\\app.ts') dedupe to ['src/app.ts']
      const sepDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-sdk-sep',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-sdk-sep',
        prompt: 'WIN32_SEP_DEDUPE_TEST',
      });
      const sepDoneEv = await sepDoneP;

      assert.equal(sepDoneEv.text, 'SDK_SEP_OK');
      assert.deepEqual(
        sepDoneEv.modifiedFiles,
        ['src/app.ts'],
        `Expected win32 separator-insensitive dedupe and read-only exclusion, got: ${JSON.stringify(sepDoneEv.modifiedFiles)}`,
      );

      await driver.disposeSession(sess.driverSessionId);
    } finally {
      await driver.stop();
    }
  });

  it('AgyAcpDriver caches mutating-tool classification and original toolName by toolCallId for partial tool_call_update events and clears cache on turn completion (R2-#10, R3-#5)', async () => {
    const driver = new AgyAcpDriver({
      agyBinary: process.execPath,
      extraArgs: [mockAcpPath],
      reapGraceMs: 250,
      platform: 'win32',
    });
    await driver.start();
    try {
      const sess = await driver.createSession({
        sessionId: 'v91-acp-partial-tool',
        cwd: workDir,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      });

      const toolEvents1 = [];
      const unsub1 = driver.onEvent((ev) => {
        if (ev.type === 'turn.tool_call' && ev.turnId === 't-partial-1') {
          toolEvents1.push(ev);
        }
      });

      const doneP1 = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-partial-1',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-partial-1',
        prompt: 'PARTIAL_TOOL_UPDATE_TEST',
      });
      const doneEv1 = await doneP1;
      unsub1();

      assert.equal(doneEv1.text, 'PARTIAL_OK');
      assert.deepEqual(
        doneEv1.modifiedFiles,
        ['V:\\Work\\MovedFile.cs', 'V:\\Work\\PartialEdited.cs'],
        `Expected partial tool_call_update locations for cached mutating toolCallIds only, got: ${JSON.stringify(doneEv1.modifiedFiles)}`,
      );

      // R3-#5: Partial tool_call_update events omitting toolName/name/kind (or sending generic 'tool')
      // must emit the cached original toolName (not 'tool') so HostDaemon classifies them accurately
      const editInProgressEv = toolEvents1.find(
        (e) => e.toolCallId === 'tc-partial-edit' && e.status === 'in_progress',
      );
      assert.equal(editInProgressEv?.toolName, 'edit_file');

      const editCompletedEv = toolEvents1.find(
        (e) => e.toolCallId === 'tc-partial-edit' && e.status === 'completed',
      );
      assert.equal(editCompletedEv?.toolName, 'edit_file');
      assert.deepEqual(editCompletedEv?.affectedPaths, ['V:\\Work\\PartialEdited.cs']);

      const moveCompletedEv = toolEvents1.find(
        (e) => e.toolCallId === 'tc-partial-move' && e.status === 'completed',
      );
      assert.equal(moveCompletedEv?.toolName, 'move');
      assert.deepEqual(moveCompletedEv?.affectedPaths, ['V:\\Work\\MovedFile.cs']);

      const readCompletedEv = toolEvents1.find(
        (e) => e.toolCallId === 'tc-partial-read' && e.status === 'completed',
      );
      assert.equal(readCompletedEv?.toolName, 'read_file');

      const unknownCompletedEv = toolEvents1.find(
        (e) => e.toolCallId === 'tc-unknown-partial' && e.status === 'completed',
      );
      assert.equal(unknownCompletedEv?.toolName, 'tool');

      // Next turn reusing an old toolCallId without declaring toolName/kind must NOT inherit stale cache
      const toolEvents2 = [];
      const unsub2 = driver.onEvent((ev) => {
        if (ev.type === 'turn.tool_call' && ev.turnId === 't-partial-2') {
          toolEvents2.push(ev);
        }
      });
      const doneP2 = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-partial-2',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-partial-2',
        prompt: 'PARTIAL_STALE_ID_TEST',
      });
      const doneEv2 = await doneP2;
      unsub2();

      assert.equal(doneEv2.text, 'STALE_OK');
      assert.deepEqual(
        doneEv2.modifiedFiles,
        [],
        `Expected toolCallInfoById cache to clear after turn completion, got: ${JSON.stringify(doneEv2.modifiedFiles)}`,
      );
      assert.equal(
        toolEvents2.find((e) => e.toolCallId === 'tc-partial-edit')?.toolName,
        'tool',
      );

      await driver.disposeSession(sess.driverSessionId);
    } finally {
      await driver.stop();
    }
  });
});
