import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createCapabilityLease,
  generateEd25519KeyPair,
  HostDriversListResultSchema,
  signApprovalDecision,
} from '../../packages/protocol/dist/index.js';
import {
  A2aV1Driver,
  AgyAcpDriver,
  AgySdkDriver,
  DriverRegistry,
} from '../../packages/drivers/dist/index.js';
import {
  assertHostDaemonHumanPrivilege,
  AuditLog,
  buildHostDriverRegistry,
  createDefaultHostPolicy,
  DriverRpcError,
  HostDaemon,
  HostPolicyEngine,
  initHostDataDir,
  isDriverRpcError,
  loadDaemonConfig,
  runHostDaemonCli,
  saveHostPolicy,
} from '../../packages/host-daemon/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

const serversToClose = [];
after(async () => {
  for (const s of serversToClose) {
    await s.close();
  }
  serversToClose.length = 0;
  for (const dir of tempDirs) {
    if (existsSync(dir)) {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  }
});

function createControlledMockDriver({
  kind,
  version = '2.0.0-mock',
  capabilities = ['cancel', 'diffs'],
  profiles,
  fixedDriverSessionId = 'shared-driver-session-42',
  available = true,
  failStart = false,
}) {
  let isAvailable = available;
  let healthCalls = 0;
  const eventListeners = new Set();
  const permListeners = new Set();

  const calls = {
    started: 0,
    stopped: 0,
    created: [],
    prompts: [],
    cancelled: [],
    disposed: [],
    permissions: [],
  };

  const driver = {
    kind,
    calls,
    setAvailable(next) {
      isAvailable = next;
    },
    getHealthCalls() {
      return healthCalls;
    },
    emitEvent(ev) {
      for (const listener of eventListeners) {
        listener(ev);
      }
    },
    emitPermission(prompt) {
      for (const listener of permListeners) {
        listener(prompt);
      }
    },
    async start() {
      calls.started += 1;
      if (failStart) {
        throw new Error(`Simulated startup failure for ${kind}`);
      }
    },
    async stop() {
      calls.stopped += 1;
    },
    async healthCheck() {
      healthCalls += 1;
      return {
        ok: isAvailable,
        version,
        capabilities: [...capabilities],
        ...(profiles !== undefined ? { profiles: [...profiles] } : {}),
        details: isAvailable ? `${kind} healthy` : `${kind} offline`,
      };
    },
    getDescriptor() {
      return {
        kind,
        version,
        available: isAvailable,
        capabilities: [...capabilities],
        ...(profiles !== undefined ? { profiles: [...profiles] } : {}),
        details: isAvailable ? `${kind} healthy` : `${kind} offline`,
      };
    },
    async createSession(opts) {
      calls.created.push(opts);
      return {
        driverSessionId: fixedDriverSessionId,
        supportedModes: ['bridged', 'sandbox_auto'],
        supportsSteer: capabilities.includes('steer'),
        supportsFork: capabilities.includes('fork'),
      };
    },
    async resumeSession(driverSessionId) {
      return {
        driverSessionId,
        supportedModes: ['bridged'],
        supportsSteer: false,
        supportsFork: false,
      };
    },
    async sendPrompt(opts) {
      calls.prompts.push(opts);
      return {
        status: 'sent',
        turnId: opts.turnId,
        queuedCount: 0,
      };
    },
    async cancelTurn(driverSessionId, reason) {
      calls.cancelled.push({ driverSessionId, reason });
    },
    async disposeSession(driverSessionId) {
      calls.disposed.push(driverSessionId);
    },
    async respondPermission(promptId, response) {
      calls.permissions.push({ promptId, response });
    },
    onEvent(handler) {
      eventListeners.add(handler);
      return () => eventListeners.delete(handler);
    },
    onPermissionRequest(handler) {
      permListeners.add(handler);
      return () => permListeners.delete(handler);
    },
  };

  return driver;
}

describe('DriverRegistry: Multi-Driver Dispatch, Startup Isolation & Caching', () => {
  it('registers multiple drivers, auto-stubs ahp-v1.1, isolates non-default start failures, and caches healthCheck', async () => {
    const acp = createControlledMockDriver({
      kind: 'agy-acp',
      capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
    });
    const a2a = createControlledMockDriver({
      kind: 'a2a-v1.0',
      capabilities: ['cancel', 'diffs'],
      profiles: [{ id: 'research-agent', label: 'Research A2A', backend: 'a2a-v1.0' }],
      failStart: true,
    });
    const sdk = createControlledMockDriver({
      kind: 'agy-sdk',
      capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
      profiles: [{ id: 'local-ollama', label: 'Local Compat', backend: 'local-compat' }],
    });

    const registry = new DriverRegistry({
      drivers: [acp, a2a, sdk],
      defaultDriverKind: 'agy-acp',
      healthCacheTtlMs: 30_000,
    });

    assert.equal(registry.hasRealDriver('agy-acp'), true);
    assert.equal(registry.hasRealDriver('a2a-v1.0'), true);
    assert.equal(registry.hasRealDriver('agy-sdk'), true);
    assert.equal(registry.has('ahp-v1.1'), true);
    assert.equal(registry.hasRealDriver('ahp-v1.1'), false);

    // Non-default driver startup failure MUST be isolated
    const outcomes = await registry.startAll();
    assert.equal(outcomes.find((o) => o.kind === 'agy-acp')?.ok, true);
    assert.equal(outcomes.find((o) => o.kind === 'agy-sdk')?.ok, true);
    assert.equal(outcomes.find((o) => o.kind === 'a2a-v1.0')?.ok, false);
    assert.match(outcomes.find((o) => o.kind === 'a2a-v1.0')?.error ?? '', /Simulated startup failure/);

    const descs1 = await registry.getDescriptors();
    assert.deepEqual(
      descs1.map((d) => d.kind),
      ['agy-acp', 'a2a-v1.0', 'agy-sdk', 'ahp-v1.1'],
    );
    assert.equal(descs1.find((d) => d.kind === 'agy-acp')?.available, true);
    assert.equal(descs1.find((d) => d.kind === 'a2a-v1.0')?.available, false);
    assert.equal(descs1.find((d) => d.kind === 'agy-sdk')?.available, true);
    assert.equal(descs1.find((d) => d.kind === 'ahp-v1.1')?.available, false);
    assert.equal(acp.getHealthCalls(), 1);

    // Second call uses cache (no extra healthCheck calls)
    await registry.getDescriptors();
    assert.equal(acp.getHealthCalls(), 1);

    // Explicit refresh re-probes
    await registry.getDescriptors({ refresh: true });
    assert.equal(acp.getHealthCalls(), 2);

    // Unified multiplexing tags callbacks with driverKind
    const seenEvents = [];
    const seenPerms = [];
    const unsubEv = registry.onEvent((k, ev) => seenEvents.push({ k, ev }));
    const unsubPerm = registry.onPermissionRequest((k, p) => seenPerms.push({ k, p }));

    acp.emitEvent({
      type: 'turn.delta',
      driverSessionId: 'same-id',
      turnId: 't1',
      text: 'from-acp',
      timestamp: new Date().toISOString(),
    });
    sdk.emitEvent({
      type: 'turn.delta',
      driverSessionId: 'same-id',
      turnId: 't1',
      text: 'from-sdk',
      timestamp: new Date().toISOString(),
    });
    sdk.emitPermission({
      promptId: 'p1',
      driverSessionId: 'same-id',
      turnId: 't1',
      kind: 'tool_permission',
      sourceAgent: 'primary',
      toolName: 'run_command',
      toolSummary: 'Run tests',
      argumentsPreview: '{}',
      options: [{ optionId: 'allow_once', label: 'Allow', kind: 'allow_once' }],
    });

    assert.equal(seenEvents.length, 2);
    assert.equal(seenEvents[0].k, 'agy-acp');
    assert.equal(seenEvents[1].k, 'agy-sdk');
    assert.equal(seenPerms.length, 1);
    assert.equal(seenPerms[0].k, 'agy-sdk');

    unsubEv();
    unsubPerm();
    await registry.stopAll();
    assert.equal(acp.calls.stopped, 1);
    assert.equal(a2a.calls.stopped, 1);
    assert.equal(sdk.calls.stopped, 1);
  });
});

describe('HostPolicyEngine.authorizeDriverSelection: Sovereign Global & Per-Workspace Clamping', () => {
  it('defaults legacy v1/v1.2 host-policy.json (omitting driver fields) to agy-acp only and fails closed on others', () => {
    const tmpDir = makeTmpDir('ag-driver-pol-legacy-');
    const hostKp = generateEd25519KeyPair();
    const ws = {
      id: 'legacy-ws',
      rootPath: tmpDir,
      isGitRepo: false,
      allowedIsolations: ['folder'],
      maxAllowedMode: 'bridged',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: true,
    };
    const legacyPolicy = createDefaultHostPolicy(hostKp.hostId, [ws]);
    assert.equal(legacyPolicy.defaultDriver, undefined);
    assert.equal(legacyPolicy.allowedDrivers, undefined);

    const engine = new HostPolicyEngine({
      policy: legacyPolicy,
      auditLog: new AuditLog(tmpDir, hostKp.hostId),
      hostPublicKeyPem: hostKp.publicKeyPem,
    });

    assert.deepEqual(engine.getDriverPolicy(), {
      defaultDriver: 'agy-acp',
      allowedDrivers: ['agy-acp'],
    });

    const implicit = engine.authorizeDriverSelection(undefined, ws);
    assert.equal(implicit.allowed, true);
    assert.equal(implicit.driverKind, 'agy-acp');

    const explicitAcp = engine.authorizeDriverSelection('agy-acp', ws);
    assert.equal(explicitAcp.allowed, true);
    assert.equal(explicitAcp.driverKind, 'agy-acp');

    for (const disallowed of ['a2a-v1.0', 'agy-sdk', 'ahp-v1.1']) {
      const res = engine.authorizeDriverSelection(disallowed, ws);
      assert.equal(res.allowed, false);
      assert.equal(res.code, 'DRIVER_NOT_ALLOWED');
      assert.match(res.reason, /not allowed/i);
    }
  });

  it('enforces global allowedDrivers AND per-workspace allowedDrivers intersection without allowing expansion', () => {
    const tmpDir = makeTmpDir('ag-driver-pol-clamp-');
    const hostKp = generateEd25519KeyPair();
    const wsAcpOnly = {
      id: 'ws-acp-only',
      rootPath: tmpDir,
      isGitRepo: false,
      allowedIsolations: ['folder'],
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: true,
      allowedDrivers: ['agy-acp'],
    };
    const wsWiderAttempt = {
      id: 'ws-wider',
      rootPath: tmpDir,
      isGitRepo: false,
      allowedIsolations: ['folder'],
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: true,
      allowedDrivers: ['a2a-v1.0', 'agy-sdk'],
    };
    const wsInherited = {
      id: 'ws-inherited',
      rootPath: tmpDir,
      isGitRepo: false,
      allowedIsolations: ['folder'],
      maxAllowedMode: 'sandbox_auto',
      allowTurbo: false,
      allowArtifactRead: true,
      allowContextStage: true,
    };

    const policy = {
      ...createDefaultHostPolicy(hostKp.hostId, [wsAcpOnly, wsWiderAttempt, wsInherited]),
      defaultDriver: 'a2a-v1.0',
      allowedDrivers: ['agy-acp', 'a2a-v1.0'],
    };

    const engine = new HostPolicyEngine({
      policy,
      auditLog: new AuditLog(tmpDir, hostKp.hostId),
      hostPublicKeyPem: hostKp.publicKeyPem,
    });

    // Global defaultDriver ('a2a-v1.0') succeeds on wsInherited
    const inheritedDefault = engine.authorizeDriverSelection(undefined, wsInherited);
    assert.equal(inheritedDefault.allowed, true);
    assert.equal(inheritedDefault.driverKind, 'a2a-v1.0');

    // Workspace clamp blocks a2a-v1.0 on wsAcpOnly even though globally allowed
    const wsBlocked = engine.authorizeDriverSelection('a2a-v1.0', wsAcpOnly);
    assert.equal(wsBlocked.allowed, false);
    assert.equal(wsBlocked.code, 'DRIVER_NOT_ALLOWED');
    assert.match(wsBlocked.reason, /ws-acp-only/);

    // Workspace cannot expand beyond global allowedDrivers (agy-sdk not in host allowedDrivers)
    const noExpand = engine.authorizeDriverSelection('agy-sdk', wsWiderAttempt);
    assert.equal(noExpand.allowed, false);
    assert.equal(noExpand.code, 'DRIVER_NOT_ALLOWED');

    // Intersection ('a2a-v1.0') IS allowed on wsWiderAttempt
    const interAllowed = engine.authorizeDriverSelection('a2a-v1.0', wsWiderAttempt);
    assert.equal(interAllowed.allowed, true);
    assert.equal(interAllowed.driverKind, 'a2a-v1.0');
    assert.deepEqual(interAllowed.allowedDrivers, ['a2a-v1.0']);

    // Explicitly empty host allowedDrivers blocks everything
    engine.reloadPolicy({ ...policy, allowedDrivers: [] });
    const emptyBlock = engine.authorizeDriverSelection('agy-acp', wsInherited);
    assert.equal(emptyBlock.allowed, false);
    assert.equal(emptyBlock.code, 'DRIVER_NOT_ALLOWED');
  });
});

describe('HostDaemon: Multi-Driver Routing, Collision Isolation, Fail-Closed Errors & host/drivers RPC', () => {
  it('isolates identical driverSessionIds across concurrent drivers, routes RPCs/approvals accurately, and serves host/drivers + live HostCard', async () => {
    const tmpDir = makeTmpDir('ag-daemon-multi-');
    const wsDir = join(tmpDir, 'ws');
    mkdirSync(wsDir, { recursive: true });
    const hostDataDir = join(tmpDir, 'host-data');

    const { identity } = initHostDataDir(hostDataDir, { displayName: 'multi-driver-host' });
    const peerKp = generateEd25519KeyPair();

    const acp = createControlledMockDriver({
      kind: 'agy-acp',
      version: '2.0.0-acp',
      capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
      fixedDriverSessionId: 'identical-session-id',
    });
    const a2a = createControlledMockDriver({
      kind: 'a2a-v1.0',
      version: '2.0.0-a2a',
      capabilities: ['cancel', 'diffs'],
      profiles: [{ id: 'research-agent', label: 'Research A2A', backend: 'a2a-v1.0' }],
      fixedDriverSessionId: 'identical-session-id',
    });
    const sdk = createControlledMockDriver({
      kind: 'agy-sdk',
      version: '2.0.0-sdk',
      capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
      profiles: [{ id: 'local-ollama', label: 'Local Compat', backend: 'local-compat' }],
      fixedDriverSessionId: 'identical-session-id',
    });

    const policy = {
      ...createDefaultHostPolicy(
        identity.hostId,
        [
          {
            id: 'ws-all',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder', 'none'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
          {
            id: 'ws-acp-only',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder', 'none'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
            allowedDrivers: ['agy-acp'],
          },
        ],
        [
          {
            peerHostId: peerKp.hostId,
            label: 'test-peer',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-all', 'ws-acp-only'],
          },
        ],
      ),
      maxAllowedMode: 'sandbox_auto',
      defaultDriver: 'agy-acp',
      allowedDrivers: ['agy-acp', 'a2a-v1.0', 'agy-sdk'],
    };

    const daemon = new HostDaemon({
      dataDir: hostDataDir,
      identity,
      policy,
      drivers: [acp, a2a, sdk],
      enableLocalAttachIpc: false,
    });

    // Backward-compatible getter returns default driver
    assert.equal(daemon.driver, acp);
    assert.equal(daemon.driverRegistry.hasRealDriver('agy-acp'), true);
    assert.equal(daemon.driverRegistry.hasRealDriver('a2a-v1.0'), true);
    assert.equal(daemon.driverRegistry.hasRealDriver('agy-sdk'), true);
    assert.equal(daemon.driverRegistry.hasRealDriver('ahp-v1.1'), false);

    const emittedEvents = [];
    daemon.onEvent((env) => emittedEvents.push(env));

    await daemon.start();
    try {
      // 1. Live HostCard advertises all 3 live drivers + profiles and deferred ahp-v1.1 stub
      const card = await daemon.handleRpc('host/card', {});
      assert.equal(card.drivers.length, 4);
      assert.equal(card.drivers.find((d) => d.kind === 'agy-acp')?.available, true);
      assert.equal(card.drivers.find((d) => d.kind === 'a2a-v1.0')?.available, true);
      assert.deepEqual(card.drivers.find((d) => d.kind === 'a2a-v1.0')?.profiles, [
        { id: 'research-agent', label: 'Research A2A', backend: 'a2a-v1.0' },
      ]);
      assert.equal(card.drivers.find((d) => d.kind === 'agy-sdk')?.available, true);
      assert.deepEqual(card.drivers.find((d) => d.kind === 'agy-sdk')?.profiles, [
        { id: 'local-ollama', label: 'Local Compat', backend: 'local-compat' },
      ]);
      assert.equal(card.drivers.find((d) => d.kind === 'ahp-v1.1')?.available, false);

      // 2. host/drivers RPC returns schema-valid HostDriversListResult and supports refresh
      const driversRes = await daemon.handleRpc('host/drivers', {});
      const validated = HostDriversListResultSchema.parse(driversRes);
      assert.equal(validated.defaultDriver, 'agy-acp');
      assert.deepEqual(validated.allowedDrivers, ['agy-acp', 'a2a-v1.0', 'agy-sdk']);
      assert.equal(validated.drivers.length, 4);
      const callsBeforeRefresh = a2a.getHealthCalls();
      await daemon.handleRpc('host/drivers', { refresh: true });
      assert.equal(a2a.getHealthCalls(), callsBeforeRefresh + 1);

      const lease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: identity.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['ws-all', 'ws-acp-only'],
        allowedIsolations: ['folder', 'none'],
        maxMode: 'sandbox_auto',
      });

      // 3. Create 3 concurrent sessions on 3 drivers — ALL returning driverSessionId="identical-session-id"
      const sAcp = await daemon.handleRpc('session/create', {
        requestId: 'req-acp',
        lease,
        callerMode: 'bridged',
        requestedMode: 'bridged',
        workspaceId: 'ws-all',
        isolationMode: 'folder',
        prompt: 'prompt for acp',
        origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      const sA2a = await daemon.handleRpc('session/create', {
        requestId: 'req-a2a',
        lease,
        callerMode: 'bridged',
        requestedMode: 'bridged',
        workspaceId: 'ws-all',
        isolationMode: 'none',
        driverKind: 'a2a-v1.0',
        driverProfile: 'research-agent',
        prompt: 'prompt for a2a',
        origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      const sSdk = await daemon.handleRpc('session/create', {
        requestId: 'req-sdk',
        lease,
        callerMode: 'bridged',
        requestedMode: 'bridged',
        workspaceId: 'ws-all',
        isolationMode: 'folder',
        driverKind: 'agy-sdk',
        driverProfile: 'local-ollama',
        prompt: 'prompt for sdk',
        origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
        delegationChain: [],
      });

      assert.equal(sAcp.session.driverKind, 'agy-acp');
      assert.equal(sAcp.session.driverProfile, undefined);
      assert.equal(sA2a.session.driverKind, 'a2a-v1.0');
      assert.equal(sA2a.session.driverProfile, 'research-agent');
      assert.equal(sSdk.session.driverKind, 'agy-sdk');
      assert.equal(sSdk.session.driverProfile, 'local-ollama');
      assert.equal(a2a.calls.created[0].driverProfile, 'research-agent');
      assert.equal(sdk.calls.created[0].driverProfile, 'local-ollama');

      // 4. Emit deltas with IDENTICAL driverSessionId from each driver -> verify zero cross-session bleed!
      const ts = new Date().toISOString();
      acp.emitEvent({
        type: 'turn.delta',
        driverSessionId: 'identical-session-id',
        turnId: sAcp.session.activeTurnId,
        text: 'ACP_ONLY_OUTPUT',
        timestamp: ts,
      });
      a2a.emitEvent({
        type: 'turn.delta',
        driverSessionId: 'identical-session-id',
        turnId: sA2a.session.activeTurnId,
        text: 'A2A_ONLY_OUTPUT',
        timestamp: ts,
      });
      sdk.emitEvent({
        type: 'turn.delta',
        driverSessionId: 'identical-session-id',
        turnId: sSdk.session.activeTurnId,
        text: 'SDK_ONLY_OUTPUT',
        timestamp: ts,
      });

      const getAcp = await daemon.handleRpc('session/get', { sessionId: sAcp.session.sessionId });
      const getA2a = await daemon.handleRpc('session/get', { sessionId: sA2a.session.sessionId });
      const getSdk = await daemon.handleRpc('session/get', { sessionId: sSdk.session.sessionId });

      assert.equal(getAcp.latestSnapshot?.text, 'ACP_ONLY_OUTPUT');
      assert.equal(getA2a.latestSnapshot?.text, 'A2A_ONLY_OUTPUT');
      assert.equal(getSdk.latestSnapshot?.text, 'SDK_ONLY_OUTPUT');

      // Verify EventEnvelope payloads carry driverKind & driverProfile
      const a2aDeltaEnv = emittedEvents.find(
        (e) => e.type === 'turn.delta' && e.sessionId === sA2a.session.sessionId,
      );
      assert.equal(a2aDeltaEnv?.payload?.driverKind, 'a2a-v1.0');
      assert.equal(a2aDeltaEnv?.payload?.driverProfile, 'research-agent');

      const sdkDeltaEnv = emittedEvents.find(
        (e) => e.type === 'turn.delta' && e.sessionId === sSdk.session.sessionId,
      );
      assert.equal(sdkDeltaEnv?.payload?.driverKind, 'agy-sdk');
      assert.equal(sdkDeltaEnv?.payload?.driverProfile, 'local-ollama');

      // 5. Emit permission requests with IDENTICAL driverSessionId on a2a and sdk -> verify isolated respondPermission routing
      a2a.emitPermission({
        promptId: 'perm-a2a-1',
        driverSessionId: 'identical-session-id',
        turnId: sA2a.session.activeTurnId,
        kind: 'elicitation',
        sourceAgent: 'primary',
        toolName: 'a2a.input_required',
        toolSummary: 'A2A question',
        argumentsPreview: 'Confirm target?',
        options: [
          { optionId: 'custom_answer', label: 'Answer', kind: 'custom_answer' },
          { optionId: 'reject_once', label: 'Deny', kind: 'reject_once' },
        ],
      });
      sdk.emitPermission({
        promptId: 'perm-sdk-1',
        driverSessionId: 'identical-session-id',
        turnId: sSdk.session.activeTurnId,
        kind: 'tool_permission',
        sourceAgent: 'primary',
        toolName: 'run_command',
        toolSummary: 'SDK test command',
        argumentsPreview: '{}',
        options: [
          { optionId: 'allow_once', label: 'Allow', kind: 'allow_once' },
          { optionId: 'reject_once', label: 'Deny', kind: 'reject_once' },
        ],
      });

      await new Promise((r) => setTimeout(r, 20));
      const a2aPending = (
        await daemon.handleRpc('session/get', { sessionId: sA2a.session.sessionId })
      ).inputNeeded;
      const sdkPending = (
        await daemon.handleRpc('session/get', { sessionId: sSdk.session.sessionId })
      ).inputNeeded;
      assert.equal(a2aPending.length, 1);
      assert.equal(sdkPending.length, 1);

      const a2aDecision = signApprovalDecision(
        {
          schemaVersion: 1,
          approvalId: a2aPending[0].approvalId,
          hostId: identity.hostId,
          sessionId: sA2a.session.sessionId,
          decision: 'approve',
          optionId: 'custom_answer',
          answerText: 'Proceed A2A',
          actor: 'human_cli',
          signerHostId: peerKp.hostId,
          signerPublicKeyPem: peerKp.publicKeyPem,
          decidedAt: new Date().toISOString(),
        },
        peerKp.privateKeyPem,
      );
      await daemon.handleRpc('approval/resolve', { decision: a2aDecision });

      assert.equal(a2a.calls.permissions.length, 1);
      assert.equal(a2a.calls.permissions[0].promptId, 'perm-a2a-1');
      assert.equal(a2a.calls.permissions[0].response.answerText, 'Proceed A2A');
      assert.equal(sdk.calls.permissions.length, 0);
      assert.equal(acp.calls.permissions.length, 0);

      // 6. Verify sendMessage, cancelTurn, and disposeSession route strictly to the owning driver
      await daemon.handleRpc('session/message', {
        requestId: 'msg-sdk-1',
        lease,
        sessionId: sSdk.session.sessionId,
        message: 'follow up sdk',
        mode: 'steer',
      });
      assert.equal(sdk.calls.prompts.length, 2);
      assert.equal(a2a.calls.prompts.length, 1);
      assert.equal(acp.calls.prompts.length, 1);

      await daemon.handleRpc('session/cancel', {
        sessionId: sA2a.session.sessionId,
        reason: 'cancel a2a only',
      });
      assert.equal(a2a.calls.cancelled.length, 1);
      assert.equal(sdk.calls.cancelled.length, 0);
      assert.equal(acp.calls.cancelled.length, 0);

      await daemon.handleRpc('session/dispose', { sessionId: sSdk.session.sessionId });
      assert.equal(sdk.calls.disposed.length, 1);
      assert.equal(a2a.calls.disposed.length, 0);
      assert.equal(acp.calls.disposed.length, 0);

      // 7. Fail-closed DRIVER_NOT_ALLOWED (workspace clamp + disallowed stub)
      await assert.rejects(
        () =>
          daemon.handleRpc('session/create', {
            requestId: 'req-ws-blocked',
            lease,
            callerMode: 'bridged',
            workspaceId: 'ws-acp-only',
            isolationMode: 'none',
            driverKind: 'a2a-v1.0',
            driverProfile: 'research-agent',
            prompt: 'should be blocked by ws',
            origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
            delegationChain: [],
          }),
        (err) => {
          assert.ok(err instanceof DriverRpcError);
          assert.equal(isDriverRpcError(err), true);
          assert.equal(err.code, 'DRIVER_NOT_ALLOWED');
          assert.match(err.message, /DRIVER_NOT_ALLOWED/);
          return true;
        },
      );

      // 8. Fail-closed DRIVER_UNAVAILABLE on stub (ahp-v1.1) even if allowed by policy
      daemon.policyEngine.reloadPolicy({
        ...policy,
        allowedDrivers: ['agy-acp', 'a2a-v1.0', 'agy-sdk', 'ahp-v1.1'],
      });
      await assert.rejects(
        () =>
          daemon.handleRpc('session/create', {
            requestId: 'req-ahp-stub',
            lease,
            callerMode: 'bridged',
            workspaceId: 'ws-all',
            isolationMode: 'none',
            driverKind: 'ahp-v1.1',
            prompt: 'should fail unavailable on stub',
            origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
            delegationChain: [],
          }),
        (err) => {
          assert.ok(err instanceof DriverRpcError);
          assert.equal(err.code, 'DRIVER_UNAVAILABLE');
          assert.match(err.message, /DRIVER_UNAVAILABLE/);
          return true;
        },
      );

      // 9. Fail-closed DRIVER_UNAVAILABLE when a real driver flips unhealthy and health refreshes
      a2a.setAvailable(false);
      await daemon.handleRpc('host/drivers', { refresh: true });
      assert.equal(
        daemon.getSignedHostCard().drivers.find((d) => d.kind === 'a2a-v1.0')?.available,
        false,
      );
      await assert.rejects(
        () =>
          daemon.handleRpc('session/create', {
            requestId: 'req-a2a-unhealthy',
            lease,
            callerMode: 'bridged',
            workspaceId: 'ws-all',
            isolationMode: 'none',
            driverKind: 'a2a-v1.0',
            driverProfile: 'research-agent',
            prompt: 'should fail unavailable when unhealthy',
            origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
            delegationChain: [],
          }),
        (err) => {
          assert.ok(err instanceof DriverRpcError);
          assert.equal(err.code, 'DRIVER_UNAVAILABLE');
          assert.match(err.message, /DRIVER_UNAVAILABLE/);
          return true;
        },
      );
    } finally {
      await daemon.stop();
    }
  });
});

describe('daemon-config.json Drivers Schema, buildHostDriverRegistry & Read-Only host drivers CLI', () => {
  it('validates drivers config via HostDriversConfigSchema, builds DriverRegistry, and runs read-only drivers CLI without leaking secrets', async () => {
    const secretToken = 'super-secret-a2a-token-998877';
    const srv = createServer((req, res) => {
      if (req.method === 'GET' && req.url === '/.well-known/agent-card.json') {
        if (req.headers.authorization !== `Bearer ${secretToken}`) {
          res.statusCode = 401;
          res.end('Unauthorized');
          return;
        }
        const addr = srv.address();
        const baseUrl = `http://127.0.0.1:${addr.port}`;
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            name: 'CLI Probe A2A Agent',
            description: 'Test agent for host drivers CLI',
            version: '1.0.0',
            supportedInterfaces: [{ url: `${baseUrl}/rpc`, protocolBinding: 'JSONRPC' }],
            defaultInputModes: ['text/plain'],
            defaultOutputModes: ['text/plain'],
            skills: [{ id: 's1', name: 'Skill 1' }],
            capabilities: { streaming: true },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end('Not found');
    });
    await new Promise((resolvePromise, rejectPromise) => {
      srv.once('error', rejectPromise);
      srv.listen(0, '127.0.0.1', () => {
        srv.off('error', rejectPromise);
        resolvePromise();
      });
    });
    serversToClose.push({
      close: () =>
        new Promise((resolvePromise) => {
          srv.closeAllConnections?.();
          srv.close(() => resolvePromise());
        }),
    });
    const port = srv.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    const dataDir = makeTmpDir('ag-drivers-cli-');
    const { policy, paths } = initHostDataDir(dataDir, { displayName: 'drivers-cli-host' });
    saveHostPolicy(paths.policyPath, {
      ...policy,
      defaultDriver: 'agy-acp',
      allowedDrivers: ['agy-acp', 'a2a-v1.0', 'agy-sdk'],
    });

    // 1. Invalid daemon-config.json drivers schema is rejected by loadDaemonConfig
    writeFileSync(
      paths.daemonConfigPath,
      JSON.stringify({
        drivers: {
          a2a: {
            enabled: true,
            targets: [{ id: '../bad-id', label: 'Bad', baseUrl }],
          },
        },
      }),
      'utf8',
    );
    assert.throws(() => loadDaemonConfig(dataDir));

    // 2. Valid daemon-config.json loads and builds real A2aV1Driver + AgySdkDriver
    writeFileSync(
      paths.daemonConfigPath,
      JSON.stringify({
        drivers: {
          a2a: {
            enabled: true,
            targets: [
              {
                id: 'cli-probe-agent',
                label: 'CLI Probe A2A',
                baseUrl,
                authEnvVar: 'CLI_TEST_A2A_SECRET',
                allowHttpLocalhost: true,
              },
            ],
          },
          agySdk: {
            enabled: true,
            pythonPath: join(dataDir, 'missing-python-exe'),
            profiles: [
              {
                id: 'local-edge',
                label: 'Local Edge',
                backend: 'litert',
              },
            ],
          },
        },
      }),
      'utf8',
    );

    const loadedCfg = loadDaemonConfig(dataDir);
    assert.equal(loadedCfg?.drivers?.a2a?.enabled, true);
    assert.equal(loadedCfg?.drivers?.agySdk?.enabled, true);

    const reg = buildHostDriverRegistry({
      dataDir,
      daemonConfig: loadedCfg,
      env: { ...process.env, CLI_TEST_A2A_SECRET: secretToken },
    });
    assert.ok(reg.get('agy-acp') instanceof AgyAcpDriver);
    assert.ok(reg.get('a2a-v1.0') instanceof A2aV1Driver);
    assert.ok(reg.get('agy-sdk') instanceof AgySdkDriver);
    assert.equal(reg.hasRealDriver('ahp-v1.1'), false);

    // 3. `drivers` subcommand is NOT gated by assertHostDaemonHumanPrivilege (safe in agent shell & non-TTY)
    assert.doesNotThrow(() =>
      assertHostDaemonHumanPrivilege('drivers', { ANTIGRAVITY_CONVERSATION_ID: 'agent-ro' }, false),
    );

    let jsonOut = '';
    const jsonCode = await runHostDaemonCli(['drivers', '--data-dir', dataDir, '--json'], {
      env: { ...process.env, ANTIGRAVITY_CONVERSATION_ID: 'agent-ro', CLI_TEST_A2A_SECRET: secretToken },
      isTTY: false,
      stdout: { write: (chunk) => { jsonOut += String(chunk); } },
    });
    assert.equal(jsonCode, 0);
    assert.equal(jsonOut.includes(secretToken), false, 'JSON output must never leak A2A secret token');
    assert.equal(jsonOut.includes('CLI_TEST_A2A_SECRET'), false, 'JSON output must never leak secret env var name');

    const parsed = HostDriversListResultSchema.parse(JSON.parse(jsonOut));
    assert.equal(parsed.defaultDriver, 'agy-acp');
    assert.deepEqual(parsed.allowedDrivers, ['agy-acp', 'a2a-v1.0', 'agy-sdk']);
    const a2aDesc = parsed.drivers.find((d) => d.kind === 'a2a-v1.0');
    assert.equal(a2aDesc?.available, true);
    assert.deepEqual(a2aDesc?.profiles, [
      { id: 'cli-probe-agent', label: 'CLI Probe A2A', backend: 'a2a-v1.0' },
    ]);
    const sdkDesc = parsed.drivers.find((d) => d.kind === 'agy-sdk');
    assert.equal(sdkDesc?.available, false);
    assert.equal(parsed.drivers.find((d) => d.kind === 'ahp-v1.1')?.available, false);

    // 4. Table output renders cleanly and leaks zero secrets
    let tableOut = '';
    const tableCode = await runHostDaemonCli(['drivers', '--data-dir', dataDir], {
      env: { ...process.env, CLI_TEST_A2A_SECRET: secretToken },
      isTTY: false,
      stdout: { write: (chunk) => { tableOut += String(chunk); } },
    });
    assert.equal(tableCode, 0);
    assert.match(tableOut, /Default Driver:\s+agy-acp/);
    assert.match(tableOut, /Allowed Drivers:\s+agy-acp, a2a-v1\.0, agy-sdk/);
    assert.match(tableOut, /a2a-v1\.0\s+available/);
    assert.match(tableOut, /cli-probe-agent/);
    assert.match(tableOut, /ahp-v1\.1\s+unavailable/);
    assert.equal(tableOut.includes(secretToken), false, 'Table output must never leak secrets');
  });
});
