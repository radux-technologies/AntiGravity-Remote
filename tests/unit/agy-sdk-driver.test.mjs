import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  accessSync,
  constants as fsConstants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

import { isProcessAlive } from '../../packages/protocol/dist/index.js';
import {
  AGY_SDK_CAPABILITIES,
  AgySdkDriver,
  buildAgySdkChildEnv,
  redactAgySdkSecrets,
  resolveWorkerScriptSource,
} from '../../packages/drivers/dist/agy-sdk-driver.js';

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

const MOCK_GOOGLE_ANTIGRAVITY_INIT_PY = `
from __future__ import annotations

import asyncio
import json
import os
from typing import Any

__version__ = "0.9.9-mock"


class CapabilitiesConfig:
    def __init__(self, sandbox: bool = True, unrestricted_turbo: bool = False) -> None:
        self.sandbox = sandbox
        self.unrestricted_turbo = unrestricted_turbo


class _BaseAgentConfig:
    def __init__(self, **kwargs: Any) -> None:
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
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.base_url = kwargs.get("base_url")


class LiteRTAgentConfig(_BaseAgentConfig):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.model_path = kwargs.get("model_path")


class LocalAgentConfig(_BaseAgentConfig):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.vertex = kwargs.get("vertex", False)
        self.project = kwargs.get("project")
        self.location = kwargs.get("location")


class _MockToolCall:
    def __init__(
        self,
        tool_call_id: str,
        name: str,
        status: str,
        summary: str,
        affected_paths: list[str] | None = None,
    ) -> None:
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
    def __init__(
        self,
        *,
        thoughts: list[str] | None = None,
        tool_calls: list[_MockToolCall] | None = None,
        diffs: list[_MockDiff] | None = None,
        tokens: list[str] | None = None,
        slow_ms: int = 0,
        cancel_event: asyncio.Event | None = None,
    ) -> None:
        self._thoughts = thoughts or []
        self._tool_calls = tool_calls or []
        self._diffs = diffs or []
        self._tokens = tokens or []
        self._slow_ms = slow_ms
        self._cancel_event = cancel_event

    @property
    def thoughts(self):
        async def _gen():
            for item in self._thoughts:
                yield item
                await asyncio.sleep(0)
        return _gen()

    @property
    def tool_calls(self):
        async def _gen():
            for item in self._tool_calls:
                yield item
                await asyncio.sleep(0)
        return _gen()

    @property
    def diffs(self):
        async def _gen():
            for item in self._diffs:
                yield item
                await asyncio.sleep(0)
        return _gen()

    def __aiter__(self):
        async def _gen():
            if self._slow_ms > 0:
                yield "working..."
                step = 0.02
                remaining = self._slow_ms / 1000.0
                while remaining > 0:
                    if self._cancel_event is not None and self._cancel_event.is_set():
                        return
                    await asyncio.sleep(min(step, remaining))
                    remaining -= step
            for tok in self._tokens:
                yield tok
                await asyncio.sleep(0)
        return _gen()


class Agent:
    def __init__(self, config: _BaseAgentConfig, permission_handler: Any = None) -> None:
        self.config = config
        self.permission_handler = permission_handler or config.permission_handler
        self.supported_modes = ["bridged", "sandbox_auto", "turbo"]
        self.history: list[str] = []
        self._cancel_event = asyncio.Event()
        self.closed = False

    def set_permission_handler(self, handler: Any) -> None:
        self.permission_handler = handler

    async def __aenter__(self) -> "Agent":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.closed = True

    async def cancel(self, reason: str = "cancelled") -> None:
        self._cancel_event.set()

    async def fork(
        self,
        *,
        cwd: str | None = None,
        model: str | None = None,
        permission_handler: Any = None,
        safety_predicate: Any = None,
    ) -> "Agent":
        new_kwargs = dict(self.config.kwargs)
        if cwd is not None:
            new_kwargs["cwd"] = cwd
        if model is not None:
            new_kwargs["model"] = model
        if permission_handler is not None:
            new_kwargs["permission_handler"] = permission_handler
        if safety_predicate is not None:
            new_kwargs["safety_predicate"] = safety_predicate
        cloned_cfg = self.config.__class__(**new_kwargs)
        child = Agent(cloned_cfg, permission_handler=permission_handler or self.permission_handler)
        child.history = list(self.history)
        return child

    async def steer(self, prompt: str, turn_id: str | None = None) -> _MockResponse:
        self.history.append(f"[STEER]{prompt}")
        return _MockResponse(
            thoughts=["adjusting plan mid-turn"],
            tool_calls=[_MockToolCall("tc-steer", "steer_action", "completed", "Applied steering")],
            tokens=["[STEER]", "ECHO:", prompt],
        )

    async def chat(
        self,
        prompt: str,
        steer: bool = False,
        turn_id: str | None = None,
    ) -> _MockResponse:
        self._cancel_event.clear()
        self.history.append(prompt)

        if prompt == "INFO":
            info = {
                "pid": os.getpid(),
                "cwd": os.getcwd(),
                "configClass": self.config.__class__.__name__,
                "baseUrl": getattr(self.config, "base_url", None),
                "modelPath": getattr(self.config, "model_path", None),
                "model": getattr(self.config, "model", None),
                "vertex": getattr(self.config, "vertex", False),
                "project": getattr(self.config, "project", None),
                "location": getattr(self.config, "location", None),
                "hasApiKey": bool(getattr(self.config, "api_key", None)),
                "apiKeyLen": len(getattr(self.config, "api_key", None) or ""),
                "apiKeyPrefix": (getattr(self.config, "api_key", None) or "")[:3],
                "sandbox": bool(self.config.sandbox),
                "unrestrictedTurbo": bool(self.config.unrestricted_turbo),
                "callerInjectedPresent": "CALLER_INJECTED_EVIL_VAR" in os.environ,
                "envGeminiKeyPrefix": (os.environ.get("GEMINI_API_KEY") or "")[:6],
                "envGac": os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"),
            }
            return _MockResponse(
                thoughts=["inspecting backend configuration"],
                tool_calls=[
                    _MockToolCall(
                        "tc-info",
                        "inspect_backend",
                        "completed",
                        "Inspected backend config",
                        affected_paths=["src/demo.txt"],
                    )
                ],
                diffs=[_MockDiff("src/demo.txt", "+backend verified\\n")],
                tokens=[json.dumps(info)],
            )

        if prompt == "FAIL_SECRET":
            secret = getattr(self.config, "api_key", None) or os.environ.get("GEMINI_API_KEY") or "no-secret"
            raise RuntimeError(f"Simulated backend failure carrying secret={secret} in trace")

        if prompt == "LEAK_STREAM_SECRET":
            secret = getattr(self.config, "api_key", None) or os.environ.get("GEMINI_API_KEY") or "no-secret"
            return _MockResponse(
                thoughts=[f"internal thought referencing {secret} directly"],
                tokens=[f"streamed answer leaking {secret} verbatim"],
            )

        if prompt == "LEAK_SPLIT_SECRET":
            secret = getattr(self.config, "api_key", None) or os.environ.get("GEMINI_API_KEY") or "no-secret"
            mid = len(secret) // 2
            return _MockResponse(
                thoughts=["assembling multi-chunk output"],
                tokens=["prefix:", secret[:mid], secret[mid:], ":suffix"],
            )

        if prompt == "LEAK_DIRECT_STRING":
            secret = getattr(self.config, "api_key", None) or os.environ.get("GEMINI_API_KEY") or "no-secret"
            return f"direct-string-response secret={secret}"

        if prompt == "HISTORY":
            return _MockResponse(tokens=["HIST=" + "|".join(self.history)])

        if prompt.startswith("SLOW:"):
            ms = int(prompt[len("SLOW:"):])
            return _MockResponse(
                thoughts=["starting slow operation"],
                tokens=[f"done:{prompt}"],
                slow_ms=ms,
                cancel_event=self._cancel_event,
            )

        if prompt.startswith("PERM:"):
            spec = json.loads(prompt[len("PERM:"):])
            decision = await self.permission_handler(
                {
                    "turnId": turn_id,
                    "kind": spec.get("kind", "tool_permission"),
                    "sourceAgent": spec.get("sourceAgent", "primary"),
                    "toolName": spec.get("toolName", "run_command"),
                    "toolSummary": spec.get("toolSummary", "Run workspace command"),
                    "argumentsPreview": json.dumps(spec.get("args", {})),
                    "commandLine": spec.get("commandLine"),
                    "affectedPaths": spec.get("affectedPaths", []),
                    "options": [
                        {"optionId": "opt_allow", "label": "Allow once", "kind": "allow_once"},
                        {"optionId": "opt_deny", "label": "Deny", "kind": "reject_once"},
                    ],
                }
            )
            outcome = decision.get("outcome")
            diffs = []
            if outcome == "allow":
                diffs.append(_MockDiff("src/approved.txt", "+approved change\\n"))
            return _MockResponse(
                thoughts=["evaluated permission outcome"],
                tool_calls=[
                    _MockToolCall(
                        "tc-perm",
                        spec.get("toolName", "run_command"),
                        "completed" if outcome == "allow" else "failed",
                        f"Permission outcome: {outcome}",
                        affected_paths=["src/approved.txt"] if outcome == "allow" else [],
                    )
                ],
                diffs=diffs,
                tokens=[f"PERM_RESULT:{outcome}:{decision.get('optionId') or ''}"],
            )

        prefix = "[STEER]" if steer else ""
        return _MockResponse(
            thoughts=[f"thinking about {prompt}"],
            tool_calls=[_MockToolCall("tc-echo", "echo_tool", "completed", "Echoed prompt")],
            diffs=[_MockDiff("README.md", "+echoed\\n")],
            tokens=[f"{prefix}ECHO:", prompt],
        )
`;

function waitForEvent(driver, predicate, timeoutMs = 25_000) {
  return new Promise((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => {
      unsub?.();
      rejectPromise(new Error(`Timed out after ${timeoutMs}ms waiting for driver event.`));
    }, timeoutMs);
    timer.unref();

    const unsub = driver.onEvent((ev) => {
      if (predicate(ev)) {
        clearTimeout(timer);
        unsub();
        resolvePromise(ev);
      }
    });
  });
}

let rootTmp;
let mockSitePackagesDir;
let workDirA;
let workDirB;
let dataDir;
let pythonExe;

const ALL_PROFILES = [
  {
    id: 'local-ollama',
    label: 'Local Compatible HTTP',
    backend: 'local-compat',
    baseUrl: 'http://127.0.0.1:11434/v1',
    model: 'local-test-model',
  },
  {
    id: 'on-device-litert',
    label: 'On-Device LiteRT',
    backend: 'litert',
    modelPath: '/models/test-edge.litertlm',
    model: 'litert-test-model',
  },
  {
    id: 'cloud-gemini-api',
    label: 'Gemini API Key Profile',
    backend: 'gemini-api',
    apiKeyEnvVar: 'TEST_HOST_GEMINI_KEY',
    model: 'api-test-model',
  },
  {
    id: 'cloud-vertex',
    label: 'Vertex AI ADC Profile',
    backend: 'vertex',
    projectEnvVar: 'TEST_VERTEX_PROJECT',
    location: 'europe-west4',
    model: 'vertex-test-model',
  },
];

const HOST_SECRET_KEY = 'HOST-SUPER-SECRET-KEY-987654321';
const CALLER_INJECTED_SECRET = 'EVIL-CALLER-INJECTED-KEY-000000';

before(() => {
  pythonExe = findPythonOnPath();
  rootTmp = mkdtempSync(join(tmpdir(), 'ag-remote-agysdk-test-'));
  mockSitePackagesDir = join(rootTmp, 'mock-site-packages');
  const pkgDir = join(mockSitePackagesDir, 'google_antigravity');
  mkdirSync(pkgDir, { recursive: true });
  writeFileSync(join(pkgDir, '__init__.py'), MOCK_GOOGLE_ANTIGRAVITY_INIT_PY, 'utf8');

  workDirA = join(rootTmp, 'workspace-a');
  workDirB = join(rootTmp, 'workspace-b');
  dataDir = join(rootTmp, 'host-data');
  mkdirSync(workDirA, { recursive: true });
  mkdirSync(workDirB, { recursive: true });
  mkdirSync(dataDir, { recursive: true });
});

after(() => {
  if (rootTmp && existsSync(rootTmp)) {
    rmSync(rootTmp, { recursive: true, force: true });
  }
});

describe('AgySdkDriver: Worker Embedding, Env Isolation & Redaction Helpers', () => {
  it('resolves worker source from global base64 define first and falls back to on-disk agy-sdk-worker.py', () => {
    const onDisk = resolveWorkerScriptSource();
    assert.ok(onDisk.includes('class AgySdkWorkerServer'), 'Expected on-disk Python worker source');

    const sentinel = '# embedded-override-worker\nprint("ok")\n';
    const g = globalThis;
    const prev = g.__AGY_SDK_WORKER_PY_B64;
    try {
      g.__AGY_SDK_WORKER_PY_B64 = Buffer.from(sentinel, 'utf8').toString('base64');
      assert.equal(resolveWorkerScriptSource(), sentinel);
    } finally {
      if (prev === undefined) delete g.__AGY_SDK_WORKER_PY_B64;
      else g.__AGY_SDK_WORKER_PY_B64 = prev;
    }
  });

  it('builds strictly allowlisted child environments without leaking unrelated host vars or secrets', () => {
    const fakeHostEnv = {
      PATH: process.env.PATH ?? '',
      SYSTEMROOT: process.env.SYSTEMROOT ?? 'C:\\Windows',
      TEMP: tmpdir(),
      UNRELATED_AWS_SECRET: 'aws-secret-must-not-leak',
      GEMINI_API_KEY: 'ambient-gemini-key-should-not-leak-to-litert',
      TEST_HOST_GEMINI_KEY: HOST_SECRET_KEY,
      TEST_VERTEX_PROJECT: 'demo-vertex-proj',
      GOOGLE_APPLICATION_CREDENTIALS: '/host/creds/adc.json',
      PYTHONSTARTUP: '/tmp/evil-startup.py',
    };

    const litertRes = buildAgySdkChildEnv(ALL_PROFILES[1], fakeHostEnv, mockSitePackagesDir);
    assert.equal(litertRes.env.PYTHONUNBUFFERED, '1');
    assert.equal(litertRes.env.PYTHONPATH, mockSitePackagesDir);
    assert.equal(litertRes.env.UNRELATED_AWS_SECRET, undefined);
    assert.equal(litertRes.env.GEMINI_API_KEY, undefined);
    assert.equal(litertRes.env.TEST_HOST_GEMINI_KEY, undefined);
    assert.equal(litertRes.env.GOOGLE_APPLICATION_CREDENTIALS, undefined);
    assert.equal(litertRes.env.PYTHONSTARTUP, undefined);

    const apiRes = buildAgySdkChildEnv(ALL_PROFILES[2], fakeHostEnv);
    assert.equal(apiRes.env.TEST_HOST_GEMINI_KEY, HOST_SECRET_KEY);
    assert.equal(apiRes.env.PYTHONPATH, undefined);
    assert.equal(apiRes.env.GOOGLE_APPLICATION_CREDENTIALS, undefined);
    assert.ok(apiRes.secretsToRedact.includes(HOST_SECRET_KEY));

    const vertexRes = buildAgySdkChildEnv(ALL_PROFILES[3], fakeHostEnv);
    assert.equal(vertexRes.env.TEST_VERTEX_PROJECT, 'demo-vertex-proj');
    assert.equal(vertexRes.env.GOOGLE_APPLICATION_CREDENTIALS, '/host/creds/adc.json');
    assert.equal(vertexRes.env.TEST_HOST_GEMINI_KEY, undefined);

    const specialSecret = 'sk+$^.*()[secret-token]';
    const scrubbed = redactAgySdkSecrets(
      `Failed auth with token ${HOST_SECRET_KEY} and ${specialSecret} and again ${HOST_SECRET_KEY}`,
      [...apiRes.secretsToRedact, specialSecret],
    );
    assert.equal(scrubbed.includes(HOST_SECRET_KEY), false);
    assert.equal(scrubbed.includes(specialSecret), false);
    assert.equal(
      scrubbed,
      'Failed auth with token [REDACTED] and [REDACTED] and again [REDACTED]',
    );

    // Reserved loader env vars cannot be hijacked via apiKeyEnvVar/projectEnvVar
    const hijackProfile = {
      id: 'hijack-attempt',
      label: 'Hijack Attempt',
      backend: 'local-compat',
      apiKeyEnvVar: 'PYTHONSTARTUP',
    };
    const hijackRes = buildAgySdkChildEnv(hijackProfile, fakeHostEnv);
    assert.equal(hijackRes.env.PYTHONSTARTUP, undefined);
  });
});

describe('AgySdkDriver: Health Check, All 4 Backends, Streaming, Approvals, Steer, Cancel, Fork & Security', () => {
  it('healthCheck() reports ok=true with mock SDK + sanitized profiles, and ok=false cleanly when SDK or profiles missing', async (t) => {
    if (!pythonExe) {
      t.skip('Python 3 executable is not available on PATH');
      return;
    }

    // 1. Healthy with mock google_antigravity + 4 profiles
    const healthyDriver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: ALL_PROFILES,
      dataDir,
      extraPythonPath: mockSitePackagesDir,
      env: { ...process.env, TEST_HOST_GEMINI_KEY: HOST_SECRET_KEY },
      reapGraceMs: 400,
    });

    await healthyDriver.start();
    try {
      const health = await healthyDriver.healthCheck();
      assert.equal(health.ok, true);
      assert.deepEqual(health.capabilities, AGY_SDK_CAPABILITIES);
      assert.equal(health.profiles?.length, 4);
      assert.deepEqual(
        health.profiles?.map((p) => ({ id: p.id, backend: p.backend })),
        [
          { id: 'local-ollama', backend: 'local-compat' },
          { id: 'on-device-litert', backend: 'litert' },
          { id: 'cloud-gemini-api', backend: 'gemini-api' },
          { id: 'cloud-vertex', backend: 'vertex' },
        ],
      );

      // Verify sanitized profiles NEVER leak secrets or env var names
      const serialized = JSON.stringify({ health, desc: healthyDriver.getDescriptor() });
      assert.equal(serialized.includes(HOST_SECRET_KEY), false);
      assert.equal(serialized.includes('TEST_HOST_GEMINI_KEY'), false);
      assert.equal(serialized.includes('baseUrl'), false);

      // Verify atomic materialization under <dataDir>/bin/agy-sdk-worker.py
      const workerPath = healthyDriver.getMaterializedWorkerScriptPath();
      assert.equal(workerPath, join(dataDir, 'bin', 'agy-sdk-worker.py'));
      assert.equal(existsSync(workerPath), true);
      assert.ok(readFileSync(workerPath, 'utf8').includes('AgySdkWorkerServer'));
    } finally {
      await healthyDriver.stop();
    }

    // 2. Missing google_antigravity package -> available: false cleanly (no crash)
    const missingSdkDriver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: ALL_PROFILES,
      env: { ...process.env },
    });
    const missingHealth = await missingSdkDriver.healthCheck();
    assert.equal(missingHealth.ok, false);
    assert.equal(missingSdkDriver.getDescriptor().available, false);
    assert.match(missingHealth.details ?? '', /google-antigravity/i);

    // 3. SDK present, but 0 profiles configured -> available: false cleanly
    const noProfilesDriver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: [],
      extraPythonPath: mockSitePackagesDir,
    });
    const noProfHealth = await noProfilesDriver.healthCheck();
    assert.equal(noProfHealth.ok, false);
    assert.match(noProfHealth.details ?? '', /no agy-sdk profiles/i);

    // 4. Non-existent pythonPath -> available: false cleanly
    const badPyDriver = new AgySdkDriver({
      pythonPath: join(rootTmp, 'nonexistent-python-binary'),
      profiles: ALL_PROFILES,
    });
    const badPyHealth = await badPyDriver.healthCheck();
    assert.equal(badPyHealth.ok, false);
    assert.match(badPyHealth.details ?? '', /not found/i);
  });

  it('initializes all 4 backend profiles (local-compat, litert, gemini-api, vertex) and streams thoughts, tool calls, diffs & completions', async (t) => {
    if (!pythonExe) {
      t.skip('Python 3 executable is not available on PATH');
      return;
    }

    const driver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: ALL_PROFILES,
      dataDir,
      extraPythonPath: mockSitePackagesDir,
      env: {
        ...process.env,
        TEST_HOST_GEMINI_KEY: HOST_SECRET_KEY,
        TEST_VERTEX_PROJECT: 'radux-vertex-proj',
        GOOGLE_APPLICATION_CREDENTIALS: join(rootTmp, 'adc.json'),
      },
      reapGraceMs: 400,
    });
    await driver.start();

    try {
      const expectations = [
        {
          profileId: 'local-ollama',
          configClass: 'LocalOpenAIAgentConfig',
          check: (info) => {
            assert.equal(info.baseUrl, 'http://127.0.0.1:11434/v1');
            assert.equal(info.model, 'local-test-model');
            assert.equal(info.hasApiKey, false);
            assert.equal(info.sandbox, true);
          },
        },
        {
          profileId: 'on-device-litert',
          configClass: 'LiteRTAgentConfig',
          check: (info) => {
            assert.equal(info.modelPath, '/models/test-edge.litertlm');
            assert.equal(info.model, 'litert-test-model');
            assert.equal(info.hasApiKey, false);
            assert.equal(info.sandbox, true);
          },
        },
        {
          profileId: 'cloud-gemini-api',
          configClass: 'LocalAgentConfig',
          check: (info) => {
            assert.equal(info.hasApiKey, true);
            assert.equal(info.apiKeyLen, HOST_SECRET_KEY.length);
            assert.equal(info.apiKeyPrefix, 'HOS');
            assert.equal(info.vertex, false);
            assert.equal(info.model, 'api-test-model');
          },
        },
        {
          profileId: 'cloud-vertex',
          configClass: 'LocalAgentConfig',
          check: (info) => {
            assert.equal(info.vertex, true);
            assert.equal(info.project, 'radux-vertex-proj');
            assert.equal(info.location, 'europe-west4');
            assert.equal(info.envGac, join(rootTmp, 'adc.json'));
            assert.equal(info.model, 'vertex-test-model');
          },
        },
      ];

      for (const exp of expectations) {
        const events = [];
        const unsub = driver.onEvent((ev) => events.push(ev));

        const sess = await driver.createSession({
          sessionId: `sess-${exp.profileId}`,
          cwd: workDirA,
          isolationMode: 'folder',
          effectiveMode: 'bridged',
          sandbox: true,
          driverProfile: exp.profileId,
        });
        assert.ok(Number.isInteger(sess.workerPid) && sess.workerPid > 0);

        const doneP = waitForEvent(
          driver,
          (ev) => ev.type === 'turn.completed' && ev.driverSessionId === sess.driverSessionId,
        );
        const sendRes = await driver.sendPrompt({
          driverSessionId: sess.driverSessionId,
          turnId: `t-${exp.profileId}`,
          prompt: 'INFO',
        });
        assert.equal(sendRes.status, 'sent');

        const doneEv = await doneP;
        const info = JSON.parse(doneEv.text);
        assert.equal(info.configClass, exp.configClass);
        assert.equal(info.pid, sess.workerPid);
        exp.check(info);

        // Verify full event stream coverage: started, thought delta, message delta, tool_call, diff, completed
        assert.ok(events.some((e) => e.type === 'turn.started' && e.turnId === `t-${exp.profileId}`));
        assert.ok(events.some((e) => e.type === 'turn.delta' && e.channel === 'thought'));
        assert.ok(events.some((e) => e.type === 'turn.delta' && e.channel === 'message'));
        assert.ok(
          events.some(
            (e) =>
              e.type === 'turn.tool_call' &&
              e.toolName === 'inspect_backend' &&
              e.status === 'completed',
          ),
        );
        assert.ok(events.some((e) => e.type === 'turn.diff' && e.path === 'src/demo.txt'));
        assert.deepEqual(doneEv.modifiedFiles, ['src/demo.txt']);

        unsub();
        await driver.disposeSession(sess.driverSessionId);
        assert.equal(isProcessAlive(sess.workerPid), false);
      }
    } finally {
      await driver.stop();
    }
  });

  it('supports permission.request -> respondPermission (allow & deny), mid-turn steer, cancelTurn, and worker/fork', async (t) => {
    if (!pythonExe) {
      t.skip('Python 3 executable is not available on PATH');
      return;
    }

    const driver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: [ALL_PROFILES[0]],
      extraPythonPath: mockSitePackagesDir,
      reapGraceMs: 400,
    });
    await driver.start();

    try {
      // Single configured profile allows omitting driverProfile cleanly
      const sess = await driver.createSession({
        sessionId: 'sess-interactive',
        cwd: workDirA,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
      });

      // 1. Permission round-trip (allow)
      let capturedPrompt = null;
      const unsubPerm = driver.onPermissionRequest((prompt) => {
        capturedPrompt = prompt;
        void driver.respondPermission(prompt.promptId, {
          outcome: 'allow',
          optionId: 'opt_allow',
        });
      });

      const permAllowDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-perm-allow',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-perm-allow',
        prompt:
          'PERM:' +
          JSON.stringify({
            toolName: 'run_command',
            toolSummary: 'Run unit tests',
            commandLine: 'npm test',
            affectedPaths: ['src/approved.txt'],
            sourceAgent: 'subagent',
          }),
      });
      const permAllowDone = await permAllowDoneP;
      assert.ok(capturedPrompt !== null);
      assert.equal(capturedPrompt.toolName, 'run_command');
      assert.equal(capturedPrompt.sourceAgent, 'subagent');
      assert.equal(capturedPrompt.commandLine, 'npm test');
      assert.equal(permAllowDone.text, 'PERM_RESULT:allow:opt_allow');
      assert.deepEqual(permAllowDone.modifiedFiles, ['src/approved.txt']);
      unsubPerm();

      // 1b. Permission round-trip (explicit deny)
      const unsubDeny = driver.onPermissionRequest((prompt) => {
        void driver.respondPermission(prompt.promptId, {
          outcome: 'deny',
          optionId: 'opt_deny',
          reason: 'Operator rejected command',
        });
      });
      const permDenyDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-perm-deny',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-perm-deny',
        prompt: 'PERM:' + JSON.stringify({ toolName: 'delete_files' }),
      });
      const permDenyDone = await permDenyDoneP;
      assert.equal(permDenyDone.text, 'PERM_RESULT:deny:opt_deny');
      unsubDeny();

      // 2. Permission fail-closed when no permission handler is attached (never hangs or auto-allows)
      const permNoHandlerDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-perm-failclosed',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-perm-failclosed',
        prompt: 'PERM:' + JSON.stringify({ toolName: 'edit_file' }),
      });
      const permNoHandlerDone = await permNoHandlerDoneP;
      assert.match(permNoHandlerDone.text, /^PERM_RESULT:deny:/);

      // 3. Mid-turn steer during slow turn
      const slowDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-slow-steer',
      );
      const steerDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-steer-now',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-slow-steer',
        prompt: 'SLOW:350',
      });
      const steerRes = await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-steer-now',
        prompt: 'change direction',
        steer: true,
      });
      assert.equal(steerRes.status, 'sent');
      const steerEv = await steerDoneP;
      assert.equal(steerEv.text, '[STEER]ECHO:change direction');
      await slowDoneP;

      // 3b. FIFO queue when steer is false/omitted while a turn is active
      const fifoFirstP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-fifo-1',
      );
      const fifoSecondP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.turnId === 't-fifo-2',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-fifo-1',
        prompt: 'SLOW:200',
      });
      const queuedRes = await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-fifo-2',
        prompt: 'queued-after-slow',
      });
      assert.equal(queuedRes.status, 'queued');
      assert.equal(queuedRes.queuedCount, 1);
      await fifoFirstP;
      const fifoSecondEv = await fifoSecondP;
      assert.equal(fifoSecondEv.text, 'ECHO:queued-after-slow');

      // 3c. resumeSession on live session returns same handle & PID cleanly
      const resumedLive = await driver.resumeSession(sess.driverSessionId, {
        cwd: workDirA,
        sandbox: true,
      });
      assert.equal(resumedLive.driverSessionId, sess.driverSessionId);
      assert.equal(resumedLive.workerPid, sess.workerPid);

      // 4. cancelTurn aborts an in-flight slow turn cleanly
      const cancelEvP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.cancelled' && ev.turnId === 't-cancel-me',
      );
      await driver.sendPrompt({
        driverSessionId: sess.driverSessionId,
        turnId: 't-cancel-me',
        prompt: 'SLOW:5000',
      });
      await driver.cancelTurn(sess.driverSessionId, 'operator cancelled');
      const cancelEv = await cancelEvP;
      assert.equal(cancelEv.turnId, 't-cancel-me');

      // 5. Fork session preserves history and survives parent disposal via ref-counting
      const forked = await driver.createSession({
        sessionId: 'sess-forked',
        cwd: workDirB,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        forkFromDriverSessionId: sess.driverSessionId,
      });
      assert.notEqual(forked.driverSessionId, sess.driverSessionId);

      await driver.disposeSession(sess.driverSessionId);
      assert.equal(isProcessAlive(forked.workerPid), true);

      const histDoneP = waitForEvent(
        driver,
        (ev) => ev.type === 'turn.completed' && ev.driverSessionId === forked.driverSessionId,
      );
      await driver.sendPrompt({
        driverSessionId: forked.driverSessionId,
        turnId: 't-fork-hist',
        prompt: 'HISTORY',
      });
      const histDone = await histDoneP;
      assert.match(histDone.text, /\[STEER\]change direction/);

      await driver.disposeSession(forked.driverSessionId);
      assert.equal(isProcessAlive(forked.workerPid), false);

      // Verify temp worker script materialized when dataDir is omitted, and cleaned up on stop()
      const tempWorkerPath = driver.getMaterializedWorkerScriptPath();
      assert.equal(existsSync(tempWorkerPath), true);
      await driver.stop();
      assert.equal(existsSync(tempWorkerPath), false);
    } finally {
      await driver.stop();
    }
  });

  it('enforces per-session process isolation (distinct PIDs + isolated CWDs) and cleans up each PID on disposeSession', async (t) => {
    if (!pythonExe) {
      t.skip('Python 3 executable is not available on PATH');
      return;
    }

    const driver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: ALL_PROFILES,
      dataDir,
      extraPythonPath: mockSitePackagesDir,
      reapGraceMs: 400,
    });
    await driver.start();

    try {
      const s1 = await driver.createSession({
        sessionId: 'iso-a',
        cwd: workDirA,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        driverProfile: 'local-ollama',
      });
      const s2 = await driver.createSession({
        sessionId: 'iso-b',
        cwd: workDirB,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        driverProfile: 'on-device-litert',
      });

      assert.ok(s1.workerPid && s2.workerPid);
      assert.notEqual(s1.workerPid, s2.workerPid, 'Each session must run in its own Python process');
      assert.equal(isProcessAlive(s1.workerPid), true);
      assert.equal(isProcessAlive(s2.workerPid), true);

      const d1P = waitForEvent(
        driver,
        (e) => e.type === 'turn.completed' && e.driverSessionId === s1.driverSessionId,
      );
      const d2P = waitForEvent(
        driver,
        (e) => e.type === 'turn.completed' && e.driverSessionId === s2.driverSessionId,
      );
      await driver.sendPrompt({ driverSessionId: s1.driverSessionId, turnId: 't1', prompt: 'INFO' });
      await driver.sendPrompt({ driverSessionId: s2.driverSessionId, turnId: 't2', prompt: 'INFO' });

      const info1 = JSON.parse((await d1P).text);
      const info2 = JSON.parse((await d2P).text);
      assert.equal(info1.pid, s1.workerPid);
      assert.equal(info2.pid, s2.workerPid);
      assert.equal(info1.cwd.toLowerCase(), workDirA.toLowerCase());
      assert.equal(info2.cwd.toLowerCase(), workDirB.toLowerCase());

      // Disposing s1 reaps s1.workerPid without affecting s2.workerPid
      await driver.disposeSession(s1.driverSessionId);
      assert.equal(isProcessAlive(s1.workerPid), false);
      assert.equal(isProcessAlive(s2.workerPid), true);

      await driver.disposeSession(s2.driverSessionId);
      assert.equal(isProcessAlive(s2.workerPid), false);
    } finally {
      await driver.stop();
    }
  });

  it('enforces security invariants: unknown profile fail-closed, caller opts.env ignored, secret scrubbing in turn.failed, and sandbox fail-closed', async (t) => {
    if (!pythonExe) {
      t.skip('Python 3 executable is not available on PATH');
      return;
    }

    const driver = new AgySdkDriver({
      pythonPath: pythonExe,
      profiles: ALL_PROFILES,
      dataDir,
      extraPythonPath: mockSitePackagesDir,
      env: {
        ...process.env,
        TEST_HOST_GEMINI_KEY: HOST_SECRET_KEY,
        GEMINI_API_KEY: HOST_SECRET_KEY,
      },
      reapGraceMs: 400,
    });
    await driver.start();

    try {
      // 1. Unknown driverProfile fails closed
      await assert.rejects(
        () =>
          driver.createSession({
            sessionId: 'sec-unknown-profile',
            cwd: workDirA,
            isolationMode: 'folder',
            effectiveMode: 'bridged',
            sandbox: true,
            driverProfile: 'does-not-exist',
          }),
        /Unknown agy-sdk driverProfile/i,
      );

      // 2. Omitted driverProfile when multiple profiles exist fails closed
      await assert.rejects(
        () =>
          driver.createSession({
            sessionId: 'sec-ambiguous-profile',
            cwd: workDirA,
            isolationMode: 'folder',
            effectiveMode: 'bridged',
            sandbox: true,
          }),
        /explicit driverProfile is required/i,
      );

      // 3. sandbox: false without unrestrictedTurbo: true is refused fail-closed!
      await assert.rejects(
        () =>
          driver.createSession({
            sessionId: 'sec-unsandboxed-denied',
            cwd: workDirA,
            isolationMode: 'folder',
            effectiveMode: 'turbo',
            sandbox: false,
            driverProfile: 'local-ollama',
          }),
        /Security invariant violation/i,
      );

      await assert.rejects(
        () =>
          driver.createSession({
            sessionId: 'sec-unsandboxed-explicit-false',
            cwd: workDirA,
            isolationMode: 'folder',
            effectiveMode: 'turbo',
            sandbox: false,
            unrestrictedTurbo: false,
            driverProfile: 'local-ollama',
          }),
        /Security invariant violation/i,
      );

      // 4. sandbox: false WITH unrestrictedTurbo: true is allowed explicitly
      const turboSess = await driver.createSession({
        sessionId: 'sec-unrestricted-turbo',
        cwd: workDirA,
        isolationMode: 'folder',
        effectiveMode: 'turbo',
        sandbox: false,
        unrestrictedTurbo: true,
        driverProfile: 'local-ollama',
      });
      const turboInfoP = waitForEvent(
        driver,
        (e) => e.type === 'turn.completed' && e.driverSessionId === turboSess.driverSessionId,
      );
      await driver.sendPrompt({
        driverSessionId: turboSess.driverSessionId,
        turnId: 't-turbo',
        prompt: 'INFO',
      });
      const turboInfo = JSON.parse((await turboInfoP).text);
      assert.equal(turboInfo.sandbox, false);
      assert.equal(turboInfo.unrestrictedTurbo, true);
      await driver.disposeSession(turboSess.driverSessionId);

      // 5. Caller-injected opts.env (GEMINI_API_KEY, PYTHONPATH, custom vars) MUST be ignored
      const apiSess = await driver.createSession({
        sessionId: 'sec-secret-sovereignty',
        cwd: workDirA,
        isolationMode: 'folder',
        effectiveMode: 'bridged',
        sandbox: true,
        driverProfile: 'cloud-gemini-api',
        env: {
          GEMINI_API_KEY: CALLER_INJECTED_SECRET,
          TEST_HOST_GEMINI_KEY: CALLER_INJECTED_SECRET,
          CALLER_INJECTED_EVIL_VAR: 'pwned',
          PYTHONPATH: '/evil/site-packages',
        },
      });

      const envInfoP = waitForEvent(
        driver,
        (e) => e.type === 'turn.completed' && e.driverSessionId === apiSess.driverSessionId,
      );
      await driver.sendPrompt({
        driverSessionId: apiSess.driverSessionId,
        turnId: 't-env-check',
        prompt: 'INFO',
      });
      const envInfo = JSON.parse((await envInfoP).text);
      assert.equal(envInfo.callerInjectedPresent, false);
      assert.equal(envInfo.apiKeyPrefix, 'HOS', 'Must use host-local secret, never caller opts.env');
      assert.equal(envInfo.apiKeyLen, HOST_SECRET_KEY.length);

      // 6. Host secret value MUST be redacted from turn.failed error text
      const failEvP = waitForEvent(
        driver,
        (e) => e.type === 'turn.failed' && e.driverSessionId === apiSess.driverSessionId,
      );
      await driver.sendPrompt({
        driverSessionId: apiSess.driverSessionId,
        turnId: 't-fail-secret',
        prompt: 'FAIL_SECRET',
      });
      const failEv = await failEvP;
      assert.equal(
        failEv.error.includes(HOST_SECRET_KEY),
        false,
        `Host secret leaked in turn.failed: ${failEv.error}`,
      );
      assert.ok(failEv.error.includes('[REDACTED]'), `Expected [REDACTED] marker in: ${failEv.error}`);

      // 7. Host secret MUST be scrubbed from streamed turn.delta (thought + message) and turn.completed
      const leakEvents = [];
      const unsubLeak = driver.onEvent((ev) => {
        if (ev.driverSessionId === apiSess.driverSessionId) leakEvents.push(ev);
      });
      try {
        const streamDoneP = waitForEvent(
          driver,
          (ev) => ev.type === 'turn.completed' && ev.turnId === 't-leak-stream',
        );
        await driver.sendPrompt({
          driverSessionId: apiSess.driverSessionId,
          turnId: 't-leak-stream',
          prompt: 'LEAK_STREAM_SECRET',
        });
        const streamDone = await streamDoneP;
        const streamDeltas = leakEvents.filter(
          (e) => e.type === 'turn.delta' && e.turnId === 't-leak-stream',
        );
        assert.ok(streamDeltas.some((e) => e.channel === 'thought'));
        assert.ok(streamDeltas.some((e) => e.channel === 'message'));
        for (const d of streamDeltas) {
          assert.equal(d.text.includes(HOST_SECRET_KEY), false, `Secret leaked in turn.delta (${d.channel}): ${d.text}`);
          assert.ok(d.text.includes('[REDACTED]'), `Expected [REDACTED] in turn.delta (${d.channel}): ${d.text}`);
        }
        assert.equal(streamDone.text.includes(HOST_SECRET_KEY), false, `Secret leaked in turn.completed: ${streamDone.text}`);
        assert.ok(streamDone.text.includes('[REDACTED]'), `Expected [REDACTED] in turn.completed: ${streamDone.text}`);

        // 7b. Split-chunk secret across multiple streamed deltas MUST be scrubbed on assembled turn.completed
        const splitDoneP = waitForEvent(
          driver,
          (ev) => ev.type === 'turn.completed' && ev.turnId === 't-leak-split',
        );
        await driver.sendPrompt({
          driverSessionId: apiSess.driverSessionId,
          turnId: 't-leak-split',
          prompt: 'LEAK_SPLIT_SECRET',
        });
        const splitDone = await splitDoneP;
        assert.equal(
          splitDone.text.includes(HOST_SECRET_KEY),
          false,
          `Split-chunk secret leaked in assembled turn.completed: ${splitDone.text}`,
        );
        assert.ok(
          splitDone.text.includes('[REDACTED]'),
          `Expected [REDACTED] in split-chunk turn.completed: ${splitDone.text}`,
        );

        // 7c. Direct string response (isinstance(response, str)) MUST scrub both delta and completed text
        const directDoneP = waitForEvent(
          driver,
          (ev) => ev.type === 'turn.completed' && ev.turnId === 't-leak-direct',
        );
        await driver.sendPrompt({
          driverSessionId: apiSess.driverSessionId,
          turnId: 't-leak-direct',
          prompt: 'LEAK_DIRECT_STRING',
        });
        const directDone = await directDoneP;
        const directDeltas = leakEvents.filter(
          (e) => e.type === 'turn.delta' && e.turnId === 't-leak-direct',
        );
        assert.ok(directDeltas.length >= 1);
        for (const d of directDeltas) {
          assert.equal(d.text.includes(HOST_SECRET_KEY), false);
          assert.ok(d.text.includes('[REDACTED]'));
        }
        assert.equal(directDone.text.includes(HOST_SECRET_KEY), false);
        assert.ok(directDone.text.includes('[REDACTED]'));
      } finally {
        unsubLeak();
      }

      await driver.disposeSession(apiSess.driverSessionId);

      // 8. Defense-in-depth: swapping the materialized worker path to a symlink (or non-regular file)
      //    after initial caching MUST fail closed on the fast-path with Security refusal!
      const swapDataDir = mkdtempSync(join(tmpdir(), 'ag-sdk-swap-'));
      try {
        const swapDriver = new AgySdkDriver({
          pythonPath: pythonExe,
          profiles: [ALL_PROFILES[0]],
          dataDir: swapDataDir,
          extraPythonPath: mockSitePackagesDir,
        });
        const materialized = swapDriver.getMaterializedWorkerScriptPath();
        assert.equal(existsSync(materialized), true);
        // Fast-path cache hit succeeds while regular file is intact
        assert.equal(swapDriver.getMaterializedWorkerScriptPath(), materialized);

        const decoyFile = join(swapDataDir, 'decoy.py');
        writeFileSync(decoyFile, 'print("decoy")\n', 'utf8');
        unlinkSync(materialized);

        let symlinkCreated = false;
        try {
          symlinkSync(decoyFile, materialized, 'file');
          symlinkCreated = true;
        } catch {
          // Unprivileged Windows without Developer Mode may disallow file symlinks -> use directory swap fallback
          mkdirSync(materialized);
        }
        assert.throws(
          () => swapDriver.getMaterializedWorkerScriptPath(),
          /Security refusal:.*not a regular file/i,
          symlinkCreated
            ? 'Fast-path must reject swapped symlink with Security refusal'
            : 'Fast-path must reject swapped non-regular directory with Security refusal',
        );
      } finally {
        rmSync(swapDataDir, { recursive: true, force: true });
      }
    } finally {
      await driver.stop();
    }
  });
});
