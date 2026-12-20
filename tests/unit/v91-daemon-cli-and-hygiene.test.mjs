import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, sign as cryptoSign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AG_A2A_EXT,
  createCapabilityLease,
  createGoogleOidcBrokerAttestation,
  dedupeAffectedPaths,
  ensureA2aPartText,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  HostCardSchema,
  HostTelemetryLoadMetadataSchema,
  HostTelemetryMetadataSchema,
  RELAY_TICKET_PREFIX,
} from '../../packages/protocol/dist/index.js';
import {
  A2aExecutor,
  assertHostDaemonHumanPrivilege,
  buildHostTelemetryMetadata,
  HostDaemon,
  HostDaemonHumanPrivilegeError,
  HostRelayConnector,
  HostSelfUpdateAgent,
  initHostDataDir,
  loadHostPolicy,
  runHostDaemonCli,
  saveHostPolicy,
} from '../../packages/host-daemon/dist/index.js';
import {
  assertHumanCliPrivilege,
  buildHostDaemonForwardArgs,
  HumanPrivilegeError,
  PRIVILEGED_CLI_COMMANDS,
  runCli,
} from '../../packages/cli/dist/index.js';
import { LocalHubStore } from '../../packages/local-hub/dist/index.js';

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

function createControllableDriver({ supportsSteer = false } = {}) {
  const eventListeners = new Set();
  const sendCalls = [];
  let counter = 0;

  return {
    kind: 'agy-acp',
    sendCalls,
    emit(ev) {
      for (const cb of eventListeners) cb(ev);
    },
    async healthCheck() {
      return {
        ok: true,
        kind: 'agy-acp',
        version: 'test-v91',
        available: true,
        capabilities: supportsSteer ? ['steer', 'cancel'] : ['cancel'],
      };
    },
    getDescriptor() {
      return {
        kind: 'agy-acp',
        version: 'test-v91',
        available: true,
        capabilities: supportsSteer ? ['steer', 'cancel'] : ['cancel'],
      };
    },
    async start() {},
    async stop() {},
    onEvent(cb) {
      eventListeners.add(cb);
      return () => eventListeners.delete(cb);
    },
    onPermissionRequest() {
      return () => {};
    },
    async createSession(opts) {
      counter += 1;
      return {
        driverSessionId: `drv-sess-${counter}`,
        supportsSteer,
        supportsFork: false,
        supportsModelSwitch: false,
        supportsModeSwitch: false,
        supportedModes: ['bridged', 'sandbox_auto', 'turbo'],
        cwd: opts.cwd,
      };
    },
    async sendPrompt(opts) {
      sendCalls.push(opts);
      return {
        status: 'sent',
        turnId: opts.turnId,
        queuedCount: 0,
      };
    },
    async cancelTurn() {},
    async disposeSession() {},
    async resolvePermission() {},
  };
}

function createTestHostAndPeer({
  maxConcurrentSessions = 8,
  maxAllowedMode = 'sandbox_auto',
  peerMaxAllowedMode = 'sandbox_auto',
  peerLegacy = false,
  ownerIdentity,
  trustedBrokers = [],
  allowOverlayWhois = false,
} = {}) {
  const dataDir = makeTmpDir('ag-v91-host-');
  const workspaceDir = makeTmpDir('ag-v91-ws-');
  const { identity, paths } = initHostDataDir(dataDir, { displayName: 'v91-test-host' });
  const peerKp = generateEd25519KeyPair();

  const basePolicy = loadHostPolicy(paths.policyPath);
  const nextPolicy = {
    ...basePolicy,
    maxAllowedMode,
    allowTurbo: maxAllowedMode === 'turbo',
    maxConcurrentSessions,
    workspaces: [
      {
        id: 'repo-main',
        rootPath: workspaceDir,
        isGitRepo: false,
        allowedIsolations: ['folder', 'none'],
        maxAllowedMode,
        allowTurbo: maxAllowedMode === 'turbo',
        allowArtifactRead: true,
        allowContextStage: true,
      },
    ],
    ...(ownerIdentity
      ? {
          enrollment: {
            enabled: true,
            ownerIdentity,
            allowedIdentities: [],
            autoEnrollMaxMode: 'sandbox_auto',
            turboRequiresStepUp: true,
            trustedBrokers,
            allowOverlayWhois,
          },
        }
      : {}),
    trustedPeers: [
      {
        peerHostId: peerKp.hostId,
        label: 'test-peer',
        publicKeyPem: peerKp.publicKeyPem,
        maxAllowedMode: peerMaxAllowedMode,
        allowedWorkspaces: ['*'],
        revoked: false,
        ...(peerLegacy ? {} : { sameOwner: true }),
      },
    ],
  };
  saveHostPolicy(paths.policyPath, nextPolicy);

  const lease = createCapabilityLease({
    issuerPublicKeyPem: peerKp.publicKeyPem,
    issuerPrivateKeyPem: peerKp.privateKeyPem,
    subjectHostId: identity.hostId,
    humanAuthorized: true,
    allowedWorkspaces: ['*'],
    allowedIsolations: ['folder', 'none'],
    maxMode: peerMaxAllowedMode,
    maxDepth: 5,
  });

  return { dataDir, workspaceDir, identity, paths, peerKp, policy: nextPolicy, lease };
}

function makeSignedRelayTicket({ brokerKp, kid, targetHostId, relayOrigin }) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    v: 1,
    jti: `jti-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    kid,
    role: 'host',
    targetHostId,
    peerHostId: targetHostId,
    relayOrigin,
    iat: nowSec,
    exp: nowSec + 300,
  };
  const payloadBytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const sigBytes = cryptoSign(null, payloadBytes, createPrivateKey(brokerKp.privateKeyPem));
  return `${RELAY_TICKET_PREFIX}${payloadBytes.toString('base64url')}.${sigBytes.toString('base64url')}`;
}

class FakeWebSocket {
  constructor(url) {
    this.url = url;
    this.binaryType = 'arraybuffer';
    this.readyState = globalThis.WebSocket.CONNECTING;
    this.sent = [];
    this.closedWith = null;
    this._listeners = new Map();
  }
  addEventListener(type, fn) {
    let set = this._listeners.get(type);
    if (!set) {
      set = new Set();
      this._listeners.set(type, set);
    }
    set.add(fn);
  }
  removeEventListener(type, fn) {
    this._listeners.get(type)?.delete(fn);
  }
  emit(type, ev = {}) {
    if (type === 'open') this.readyState = globalThis.WebSocket.OPEN;
    if (type === 'close') this.readyState = globalThis.WebSocket.CLOSED;
    for (const fn of [...(this._listeners.get(type) ?? [])]) {
      fn(ev);
    }
  }
  send(data) {
    this.sent.push(data);
  }
  close(code = 1000, reason = '') {
    this.closedWith = { code, reason };
    if (this.readyState !== globalThis.WebSocket.CLOSED) {
      this.emit('close', { code, reason });
    }
  }
}

// ---------------------------------------------------------------------------
// Bug #1 — activeSessions vs #countLiveSessions + .strict() wire safety
// ---------------------------------------------------------------------------

describe('v9.1.0 Bug #1: HostDaemon activeSessions vs live admission cap', () => {
  it('reports only busy sessions in getHostCard/telemetry while capping undisposed live sessions at maxConcurrentSessions', async () => {
    const { dataDir, identity, policy, peerKp, lease } = createTestHostAndPeer({
      maxConcurrentSessions: 2,
    });
    const driver = createControllableDriver({ supportsSteer: false });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
      enableFirewallManagement: false,
    });
    await daemon.start();

    try {
      const rpcCtx = { isRemote: true, authenticatedPeerHostId: peerKp.hostId };
      const c1 = await daemon.handleRpc(
        'session/create',
        {
          requestId: 'req-c1',
          lease,
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'repo-main',
          isolationMode: 'folder',
          prompt: 'task 1',
        },
        rpcCtx,
      );
      const c2 = await daemon.handleRpc(
        'session/create',
        {
          requestId: 'req-c2',
          lease,
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'repo-main',
          isolationMode: 'folder',
          prompt: 'task 2',
        },
        rpcCtx,
      );

      assert.equal(daemon.getHostCard().activeSessions, 2);
      assert.equal(buildHostTelemetryMetadata(daemon).load.activeSessions, 2);

      // Complete session 1 (remains undisposed/live, but no longer active/busy)
      driver.emit({
        type: 'turn.completed',
        driverSessionId: c1.session.driverSessionId,
        turnId: c1.session.activeTurnId,
        text: 'done 1',
        modifiedFiles: [],
      });

      const cardAfterComplete = daemon.getHostCard();
      assert.equal(cardAfterComplete.activeSessions, 1);
      // 100% .strict() wire-compatible with v9.0.2 (no liveSessions property added)
      const parsedCard = HostCardSchema.parse(cardAfterComplete);
      assert.equal(parsedCard.activeSessions, 1);
      assert.equal('liveSessions' in cardAfterComplete, false);

      const telemetry = buildHostTelemetryMetadata(daemon);
      const parsedTelemetry = HostTelemetryMetadataSchema.parse(telemetry);
      assert.equal(parsedTelemetry.load.activeSessions, 1);
      assert.deepEqual(HostTelemetryLoadMetadataSchema.parse(telemetry.load).activeSessions, 1);

      // Admission control STILL enforces maxConcurrentSessions: 2 using live (non-disposed) count
      await assert.rejects(
        () =>
          daemon.handleRpc(
            'session/create',
            {
              requestId: 'req-c3-blocked',
              lease,
              callerMode: 'sandbox_auto',
              requestedMode: 'sandbox_auto',
              workspaceId: 'repo-main',
              isolationMode: 'folder',
              prompt: 'task 3 blocked',
            },
            rpcCtx,
          ),
        /concurrency|maxConcurrentSessions|active sessions|ceiling/i,
      );

      // Once session 1 is disposed, a 3rd session is admitted cleanly
      await daemon.handleRpc('session/dispose', { sessionId: c1.session.sessionId }, rpcCtx);
      const c3 = await daemon.handleRpc(
        'session/create',
        {
          requestId: 'req-c3-allowed',
          lease,
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'repo-main',
          isolationMode: 'folder',
          prompt: 'task 3 allowed',
        },
        rpcCtx,
      );
      assert.equal(daemon.getHostCard().activeSessions, 2);

      // Complete both remaining sessions -> activeSessions returns to 0
      driver.emit({
        type: 'turn.completed',
        driverSessionId: c2.session.driverSessionId,
        turnId: c2.session.activeTurnId,
        text: 'done 2',
        modifiedFiles: [],
      });
      driver.emit({
        type: 'turn.completed',
        driverSessionId: c3.session.driverSessionId,
        turnId: c3.session.activeTurnId,
        text: 'done 3',
        modifiedFiles: [],
      });
      assert.equal(daemon.getHostCard().activeSessions, 0);
    } finally {
      await daemon.stop();
    }
  });
});

// ---------------------------------------------------------------------------
// Bug #2 — STEER_UNSUPPORTED fail-closed propagation + supportsSteer
// ---------------------------------------------------------------------------

describe('v9.1.0 Bug #2: STEER_UNSUPPORTED propagation and supportsSteer truth', () => {
  it('exposes supportsSteer=false on session/create & session/get and rejects steer fail-closed in daemon and A2aExecutor', async () => {
    const { dataDir, identity, policy, peerKp, lease } = createTestHostAndPeer();
    const driver = createControllableDriver({ supportsSteer: false });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
      enableFirewallManagement: false,
    });
    await daemon.start();

    try {
      const rpcCtx = { isRemote: true, authenticatedPeerHostId: peerKp.hostId };
      const created = await daemon.handleRpc(
        'session/create',
        {
          requestId: 'req-steer-create',
          lease,
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'repo-main',
          isolationMode: 'folder',
          prompt: 'initial turn',
        },
        rpcCtx,
      );
      assert.equal(created.supportsSteer, false);
      assert.equal(created.session.supportsSteer, false);

      const state = await daemon.handleRpc(
        'session/get',
        { sessionId: created.session.sessionId },
        rpcCtx,
      );
      assert.equal(state.supportsSteer, false);

      const callsBeforeSteer = driver.sendCalls.length;
      await assert.rejects(
        () =>
          daemon.handleRpc(
            'session/message',
            {
              requestId: 'req-steer-deny',
              lease,
              sessionId: created.session.sessionId,
              message: 'please interrupt now',
              mode: 'steer',
            },
            rpcCtx,
          ),
        (err) => {
          assert.equal(err.code, 'STEER_UNSUPPORTED');
          assert.match(err.message, /STEER_UNSUPPORTED/);
          assert.match(err.message, /mode="queue"/);
          assert.match(err.message, /cancel_remote_turn/);
          return true;
        },
      );
      // Must NOT have called driver.sendPrompt or queued a turn
      assert.equal(driver.sendCalls.length, callsBeforeSteer);

      // Verify A2aExecutor #executeFleetCreateSession & #executeFleetSendMessage propagation
      const executor = new A2aExecutor({ daemon, config: {} });
      const fleetCaller = {
        authKind: 'fleet_pop_mtls',
        actor: peerKp.hostId,
        peerHostId: peerKp.hostId,
        knownPeer: policy.trustedPeers[0],
        lease,
      };
      const makeCtx = (taskId, contextId, text, metadata) => ({
        taskId,
        contextId,
        task: undefined,
        userMessage: {
          messageId: `msg-${taskId}`,
          contextId,
          taskId,
          role: 'ROLE_USER',
          parts: [ensureA2aPartText(text)],
          extensions: [],
          referenceTaskIds: [],
        },
        request: { metadata },
        context: {
          state: new Map([['agCaller', fleetCaller]]),
          requestedExtensions: [AG_A2A_EXT.WORKSPACE_ISOLATION, AG_A2A_EXT.SESSION_CONTROL],
          addActivatedExtension() {},
        },
      });

      const createEvents = [];
      await executor.execute(
        makeCtx('a2a-create-1', 'ctx-1', 'a2a prompt', {
          [AG_A2A_EXT.WORKSPACE_ISOLATION]: {
            action: 'create_session',
            callerMode: 'sandbox_auto',
            requestedMode: 'sandbox_auto',
            workspaceId: 'repo-main',
            isolationMode: 'folder',
            requestId: 'a2a-req-create-1',
            lease,
          },
        }),
        { publish: (e) => createEvents.push(e), finished() {} },
      );
      const createdTask = createEvents.find((e) => e.kind === 'task')?.data;
      assert.ok(createdTask);
      assert.equal(createdTask.metadata[AG_A2A_EXT.SESSION_CONTROL].supportsSteer, false);
      assert.equal(createdTask.metadata[AG_A2A_EXT.WORKSPACE_ISOLATION].supportsSteer, false);

      const a2aSessionId = createdTask.metadata[AG_A2A_EXT.SESSION_CONTROL].sessionId;
      const callsBeforeA2aSteer = driver.sendCalls.length;
      const steerEvents = [];
      await executor.execute(
        makeCtx('a2a-create-1', 'ctx-1', 'try steer via a2a', {
          [AG_A2A_EXT.SESSION_CONTROL]: {
            sessionId: a2aSessionId,
            mode: 'steer',
            requestId: 'a2a-req-steer-1',
            lease,
          },
        }),
        { publish: (e) => steerEvents.push(e), finished() {} },
      );
      const failedTask = steerEvents.find((e) => e.kind === 'task')?.data;
      assert.ok(failedTask);
      assert.equal(failedTask.metadata.agError.code, 'STEER_UNSUPPORTED');
      assert.match(failedTask.metadata.agError.message, /mode="queue"/);
      assert.match(failedTask.metadata.agError.message, /cancel_remote_turn/);
      assert.equal(driver.sendCalls.length, callsBeforeA2aSteer);

      // Re-sending with mode="queue" succeeds cleanly
      const queueRes = await daemon.handleRpc(
        'session/message',
        {
          requestId: 'req-queue-ok',
          lease,
          sessionId: created.session.sessionId,
          message: 'queued follow-up',
          mode: 'queue',
        },
        rpcCtx,
      );
      assert.equal(queueRes.status, 'sent');
      assert.equal(driver.sendCalls.length, callsBeforeA2aSteer + 1);
    } finally {
      await daemon.stop();
    }
  });

  it('permits mode="steer" when the session driver declares supportsSteer=true', async () => {
    const { dataDir, identity, policy, peerKp, lease } = createTestHostAndPeer();
    const driver = createControllableDriver({ supportsSteer: true });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
      enableFirewallManagement: false,
    });
    await daemon.start();

    try {
      const rpcCtx = { isRemote: true, authenticatedPeerHostId: peerKp.hostId };
      const created = await daemon.handleRpc(
        'session/create',
        {
          requestId: 'req-steer-yes-create',
          lease,
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'repo-main',
          isolationMode: 'folder',
          prompt: 'initial turn',
        },
        rpcCtx,
      );
      assert.equal(created.supportsSteer, true);
      assert.equal(created.session.supportsSteer, true);

      const steerRes = await daemon.handleRpc(
        'session/message',
        {
          requestId: 'req-steer-yes-send',
          lease,
          sessionId: created.session.sessionId,
          message: 'steer live',
          mode: 'steer',
        },
        rpcCtx,
      );
      assert.equal(steerRes.status, 'sent');
      assert.equal(driver.sendCalls.at(-1)?.steer, true);
      assert.equal(driver.sendCalls.at(-1)?.mode, 'steer');
    } finally {
      await daemon.stop();
    }
  });
});

// ---------------------------------------------------------------------------
// Bug #7B Site 2 — Write-only normalized modifiedFiles in HostDaemon
// ---------------------------------------------------------------------------

describe('v9.1.0 Bug #7B Site 2: HostDaemon.#handleDriverEvent write-only normalized modifiedFiles', () => {
  it('excludes read-only tools and scratch logs, and normalizes/deduplicates mutated paths', async () => {
    const { dataDir, identity, policy, peerKp, lease } = createTestHostAndPeer();
    const driver = createControllableDriver({ supportsSteer: false });
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
      enableFirewallManagement: false,
    });
    await daemon.start();

    const emittedEvents = [];
    const unsub = daemon.onEvent((ev) => emittedEvents.push(ev));

    try {
      const rpcCtx = { isRemote: true, authenticatedPeerHostId: peerKp.hostId };
      const created = await daemon.handleRpc(
        'session/create',
        {
          requestId: 'req-7b-create',
          lease,
          callerMode: 'sandbox_auto',
          requestedMode: 'sandbox_auto',
          workspaceId: 'repo-main',
          isolationMode: 'folder',
          prompt: 'inspect and edit',
        },
        rpcCtx,
      );
      const drvId = created.session.driverSessionId;
      const turnId = created.session.activeTurnId;

      // Read-only tools MUST NOT pollute modifiedFiles
      driver.emit({
        type: 'turn.tool_call',
        driverSessionId: drvId,
        turnId,
        toolCallId: 'tc-read-1',
        toolName: 'read_file',
        status: 'completed',
        affectedPaths: ['/V:/Work/ReadOnly.cs', 'src/read-only.ts'],
      });
      driver.emit({
        type: 'turn.tool_call',
        driverSessionId: drvId,
        turnId,
        toolCallId: 'tc-grep-1',
        toolName: 'grep_search',
        status: 'completed',
        affectedPaths: ['src/searched.ts'],
      });

      // Mutating tool with drive-prefix noise, case duplicate (win32), and scratch log
      driver.emit({
        type: 'turn.tool_call',
        driverSessionId: drvId,
        turnId,
        toolCallId: 'tc-edit-1',
        toolName: 'edit_file',
        status: 'completed',
        affectedPaths: [
          '/V:/Work/Foo.cs',
          'V:\\Work\\foo.cs',
          'C:/Users/Admin/.gemini/antigravity-cli/brain/1234/task-1.log',
        ],
      });

      // turn.diff with redundant path form
      driver.emit({
        type: 'turn.diff',
        driverSessionId: drvId,
        turnId,
        path: 'src/patched.ts',
        diff: '@@ -1 +1 @@\n-old\n+new\n',
      });

      // turn.completed with another scratch log & duplicate
      driver.emit({
        type: 'turn.completed',
        driverSessionId: drvId,
        turnId,
        text: 'finished edits',
        modifiedFiles: [
          'src/patched.ts',
          '/home/user/.gemini/antigravity-cli/brain/abcd/run.log',
        ],
      });

      const session = await daemon.handleRpc(
        'session/get',
        { sessionId: created.session.sessionId },
        rpcCtx,
      );
      const expected = dedupeAffectedPaths(
        ['/V:/Work/Foo.cs', 'V:\\Work\\foo.cs', 'src/patched.ts'],
        process.platform,
      ).sort();

      assert.deepEqual(session.latestSnapshot.modifiedFiles, expected);
      for (const p of session.latestSnapshot.modifiedFiles) {
        assert.equal(p.includes('ReadOnly'), false);
        assert.equal(p.includes('read-only'), false);
        assert.equal(p.includes('searched'), false);
        assert.equal(p.includes('.gemini/antigravity-cli/brain/'), false);
      }

      const editEvent = emittedEvents.find(
        (e) => e.type === 'turn.tool_call' && e.payload?.toolCallId === 'tc-edit-1',
      );
      assert.ok(editEvent);
      assert.equal(
        editEvent.payload.affectedPaths.some((p) => p.includes('antigravity-cli/brain')),
        false,
      );
    } finally {
      unsub();
      await daemon.stop();
    }
  });
});

// ---------------------------------------------------------------------------
// Bug #5 — Cryptographic Auto-Backfill + Manual `reconcile-peers` CLI
// ---------------------------------------------------------------------------

describe('v9.1.0 Bug #5: Cryptographic peer ownership auto-backfill and host reconcile-peers CLI', () => {
  it('auto-backfills legacy peer on verified same-owner broker & overlay-whois attestations and fails closed on mismatches', async () => {
    const brokerKp = generateEd25519KeyPair();
    const brokerUrl = 'https://broker.example.test';
    const brokerKeyId = 'broker-key-1';
    const ownerIdentity = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'owner-sub-123',
      email: 'owner@example.com',
      emailVerified: true,
    };

    const { dataDir, identity, paths, peerKp, policy } = createTestHostAndPeer({
      maxAllowedMode: 'turbo',
      peerMaxAllowedMode: 'bridged',
      peerLegacy: true,
      ownerIdentity,
      trustedBrokers: [{ brokerUrl, keyId: brokerKeyId, publicKeyPem: brokerKp.publicKeyPem }],
      allowOverlayWhois: true,
    });

    // Also add a second legacy peer for overlay-whois and a revoked legacy peer
    const overlayPeerKp = generateEd25519KeyPair();
    const revokedPeerKp = generateEd25519KeyPair();
    const seededPolicy = {
      ...policy,
      trustedPeers: [
        ...policy.trustedPeers,
        {
          peerHostId: overlayPeerKp.hostId,
          label: 'legacy-overlay-peer',
          publicKeyPem: overlayPeerKp.publicKeyPem,
          maxAllowedMode: 'sandbox_auto',
          allowedWorkspaces: ['*'],
          revoked: false,
        },
        {
          peerHostId: revokedPeerKp.hostId,
          label: 'legacy-revoked-peer',
          publicKeyPem: revokedPeerKp.publicKeyPem,
          maxAllowedMode: 'bridged',
          allowedWorkspaces: ['*'],
          revoked: true,
          revokedAt: new Date().toISOString(),
          revokedReason: 'lost laptop',
        },
      ],
    };
    saveHostPolicy(paths.policyPath, seededPolicy);

    const driver = createControllableDriver();
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy: seededPolicy,
      driver,
      enableLocalAttachIpc: false,
      enableFirewallManagement: false,
    });
    await daemon.start();

    try {
      const nowIso = new Date().toISOString();
      const expIso = new Date(Date.now() + 3600_000).toISOString();

      // 1. Fail closed on mismatched publicKeyPem (attacker tries to bind another key to peerKp.hostId)
      const attackerKp = generateEd25519KeyPair();
      const wrongKeyAtt = {
        ...createGoogleOidcBrokerAttestation({
          attestationId: 'att-wrong-key',
          brokerUrl,
          brokerKeyId,
          brokerPublicKeyPem: brokerKp.publicKeyPem,
          brokerPrivateKeyPem: brokerKp.privateKeyPem,
          devicePublicKeyPem: attackerKp.publicKeyPem,
          devicePrivateKeyPem: attackerKp.privateKeyPem,
          principal: ownerIdentity,
          issuedAt: nowIso,
          expiresAt: expIso,
        }),
        deviceHostId: peerKp.hostId,
      };
      const wrongKeyRes = daemon.tryBackfillTrustedPeerOwnership(wrongKeyAtt);
      assert.equal(wrongKeyRes.backfilled, false);
      assert.equal(daemon.policyEngine.findTrustedPeer(peerKp.hostId)?.sameOwner, undefined);

      // 2. Fail closed on mismatched identitySub (even with identical email!)
      const wrongSubAtt = createGoogleOidcBrokerAttestation({
        attestationId: 'att-wrong-sub',
        brokerUrl,
        brokerKeyId,
        brokerPublicKeyPem: brokerKp.publicKeyPem,
        brokerPrivateKeyPem: brokerKp.privateKeyPem,
        devicePublicKeyPem: peerKp.publicKeyPem,
        devicePrivateKeyPem: peerKp.privateKeyPem,
        principal: {
          iss: GOOGLE_OIDC_ISSUER,
          sub: 'different-sub-999',
          email: 'owner@example.com',
          emailVerified: true,
        },
        issuedAt: nowIso,
        expiresAt: expIso,
      });
      const wrongSubRes = daemon.tryBackfillTrustedPeerOwnership(wrongSubAtt);
      assert.equal(wrongSubRes.backfilled, false);
      assert.equal(wrongSubRes.reason, 'owner_identity_mismatch');
      assert.equal(daemon.policyEngine.findTrustedPeer(peerKp.hostId)?.sameOwner, undefined);

      // 3. Fail closed on unverified overlay-whois (serverVerifiedOverlayWhois !== true)
      const overlayAtt = {
        schemaVersion: 1,
        provider: 'overlay-whois',
        deviceHostId: overlayPeerKp.hostId,
        devicePublicKeyPem: overlayPeerKp.publicKeyPem,
        overlayNodeStableId: 'node-stable-01',
        overlayIp: '100.64.0.42',
        principal: {
          iss: 'overlay-whois',
          sub: 'overlay:node-stable-01',
          email: 'owner@example.com',
          emailVerified: true,
        },
        verifiedAt: nowIso,
        verifiedByLocalApi: true,
      };
      const unverifiedOverlay = daemon.tryBackfillTrustedPeerOwnership(overlayAtt, {
        serverVerifiedOverlayWhois: false,
      });
      assert.equal(unverifiedOverlay.backfilled, false);
      assert.equal(unverifiedOverlay.reason, 'unverified_overlay_whois');

      // 4. Fail closed on revoked peer
      const revokedAtt = createGoogleOidcBrokerAttestation({
        attestationId: 'att-revoked',
        brokerUrl,
        brokerKeyId,
        brokerPublicKeyPem: brokerKp.publicKeyPem,
        brokerPrivateKeyPem: brokerKp.privateKeyPem,
        devicePublicKeyPem: revokedPeerKp.publicKeyPem,
        devicePrivateKeyPem: revokedPeerKp.privateKeyPem,
        principal: ownerIdentity,
        issuedAt: nowIso,
        expiresAt: expIso,
      });
      const revokedRes = daemon.tryBackfillTrustedPeerOwnership(revokedAtt);
      assert.equal(revokedRes.backfilled, false);
      assert.equal(revokedRes.reason, 'peer_revoked');

      // 5. Success: verified same-owner google-oidc-broker attestation via peer/enroll
      const validBrokerAtt = createGoogleOidcBrokerAttestation({
        attestationId: 'att-valid-owner',
        brokerUrl,
        brokerKeyId,
        brokerPublicKeyPem: brokerKp.publicKeyPem,
        brokerPrivateKeyPem: brokerKp.privateKeyPem,
        devicePublicKeyPem: peerKp.publicKeyPem,
        devicePrivateKeyPem: peerKp.privateKeyPem,
        principal: ownerIdentity,
        issuedAt: nowIso,
        expiresAt: expIso,
      });
      const enrollRes = await daemon.handleRpc(
        'peer/enroll',
        { attestation: validBrokerAtt },
        { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
      );
      assert.equal(enrollRes.enrolled, true);

      const updatedPeer = daemon.policyEngine.findTrustedPeer(peerKp.hostId);
      assert.equal(updatedPeer?.sameOwner, true);
      assert.equal(updatedPeer?.identitySub, ownerIdentity.sub);
      assert.equal(updatedPeer?.identityIss, GOOGLE_OIDC_ISSUER);
      assert.equal(updatedPeer?.identityEmail, ownerIdentity.email);
      assert.equal(updatedPeer?.identityProvider, 'google-oidc-broker');
      // Never raises maxAllowedMode or mutates publicKeyPem
      assert.equal(updatedPeer?.maxAllowedMode, 'bridged');
      assert.equal(updatedPeer?.publicKeyPem, peerKp.publicKeyPem);

      const diskPeer = loadHostPolicy(paths.policyPath).trustedPeers.find(
        (p) => p.peerHostId === peerKp.hostId,
      );
      assert.equal(diskPeer?.sameOwner, true);
      assert.equal(diskPeer?.identitySub, ownerIdentity.sub);

      // 6. Success: server-verified overlay-whois attestation
      const overlayRes = daemon.tryBackfillTrustedPeerOwnership(overlayAtt, {
        serverVerifiedOverlayWhois: true,
      });
      assert.equal(overlayRes.backfilled, true);
      assert.equal(overlayRes.peer?.sameOwner, true);
      assert.equal(overlayRes.peer?.identityProvider, 'overlay-whois');
      assert.equal(overlayRes.peer?.maxAllowedMode, 'sandbox_auto');
      assert.equal(overlayRes.peer?.publicKeyPem, overlayPeerKp.publicKeyPem);

      // Verify explicit audit entries with actor='system_crypto_reconcile'
      const backfillAudits = daemon.auditLog
        .readTail(50)
        .filter((e) => e.event === 'peer.ownership_backfilled');
      assert.equal(backfillAudits.length, 2);
      assert.ok(backfillAudits.every((e) => e.actor === 'system_crypto_reconcile'));
    } finally {
      await daemon.stop();
    }
  });

  it('gates host reconcile-peers behind human CLI privilege and reconciles verified known-hosts safely', async () => {
    assert.equal(PRIVILEGED_CLI_COMMANDS.has('host reconcile-peers'), true);
    assert.throws(
      () =>
        assertHumanCliPrivilege(
          'host reconcile-peers',
          { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
          true,
        ),
      HumanPrivilegeError,
    );
    assert.throws(
      () => assertHumanCliPrivilege('host reconcile-peers', {}, false),
      HumanPrivilegeError,
    );
    assert.doesNotThrow(() => assertHumanCliPrivilege('host reconcile-peers', {}, true));

    assert.throws(
      () =>
        assertHostDaemonHumanPrivilege(
          'reconcile-peers',
          { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
          true,
        ),
      HostDaemonHumanPrivilegeError,
    );
    assert.throws(
      () => assertHostDaemonHumanPrivilege('reconcile-peers', {}, false),
      HostDaemonHumanPrivilegeError,
    );

    assert.deepEqual(
      buildHostDaemonForwardArgs(['host', 'reconcile-peers', '--same-owner', '--dry-run', '--json']),
      ['reconcile-peers', '--same-owner', '--dry-run', '--json'],
    );

    const dataDir = makeTmpDir('ag-reconcile-cli-');
    const { paths } = initHostDataDir(dataDir, { displayName: 'reconcile-host' });
    const ownerIdentity = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'owner-sub-cli',
      email: 'alice@example.com',
      emailVerified: true,
    };

    const peerGood = generateEd25519KeyPair();
    const peerWrongSub = generateEd25519KeyPair();
    const peerWrongKey = generateEd25519KeyPair();
    const rogueKey = generateEd25519KeyPair();

    const policy = loadHostPolicy(paths.policyPath);
    saveHostPolicy(paths.policyPath, {
      ...policy,
      enrollment: {
        enabled: true,
        ownerIdentity,
        allowedIdentities: [],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: [],
      },
      trustedPeers: [
        {
          peerHostId: peerGood.hostId,
          label: 'my-workstation',
          publicKeyPem: peerGood.publicKeyPem,
          maxAllowedMode: 'bridged',
          allowedWorkspaces: ['*'],
          revoked: false,
        },
        {
          peerHostId: peerWrongSub.hostId,
          label: 'colleague-laptop',
          publicKeyPem: peerWrongSub.publicKeyPem,
          maxAllowedMode: 'bridged',
          allowedWorkspaces: ['*'],
          revoked: false,
        },
        {
          peerHostId: peerWrongKey.hostId,
          label: 'key-mismatch-host',
          publicKeyPem: peerWrongKey.publicKeyPem,
          maxAllowedMode: 'bridged',
          allowedWorkspaces: ['*'],
          revoked: false,
        },
      ],
    });

    const store = new LocalHubStore(dataDir);
    const nowIso = new Date().toISOString();
    store.upsertKnownHost({
      hostId: peerGood.hostId,
      displayName: 'my-workstation',
      publicKeyPem: peerGood.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://127.0.0.1:8443' },
      identityProvider: 'google-oidc-broker',
      ownerEmail: 'alice@example.com',
      ownerSub: 'owner-sub-cli',
      pairedAt: nowIso,
    });
    store.upsertKnownHost({
      hostId: peerWrongSub.hostId,
      displayName: 'colleague-laptop',
      publicKeyPem: peerWrongSub.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://127.0.0.1:8444' },
      identityProvider: 'google-oidc-broker',
      ownerEmail: 'bob@example.com',
      ownerSub: 'different-sub-cli',
      pairedAt: nowIso,
    });
    store.upsertKnownHost({
      hostId: peerWrongKey.hostId,
      displayName: 'key-mismatch-host',
      publicKeyPem: rogueKey.publicKeyPem,
      transport: { kind: 'https-mtls', endpoint: 'https://127.0.0.1:8445' },
      identityProvider: 'google-oidc-broker',
      ownerEmail: 'alice@example.com',
      ownerSub: 'owner-sub-cli',
      pairedAt: nowIso,
    });

    // CLI agent-shell block before delegating to host-daemon
    const blockedRes = await runCli(
      ['host', 'reconcile-peers', '--same-owner', '--data-dir', dataDir],
      {
        configDir: dataDir,
        env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-blocked' },
        isTTY: true,
      },
    );
    assert.equal(blockedRes.exitCode, 1);
    assert.match(blockedRes.stderr, /Security refusal/);

    // Dry-run does not mutate host-policy.json
    let dryOut = '';
    const dryCode = await runHostDaemonCli(
      ['reconcile-peers', '--same-owner', '--dry-run', '--data-dir', dataDir, '--json'],
      { env: {}, isTTY: true, stdout: { write: (s) => { dryOut += s; } } },
    );
    assert.equal(dryCode, 0);
    const dryParsed = JSON.parse(dryOut);
    assert.equal(dryParsed.ok, true);
    assert.equal(dryParsed.dryRun, true);
    assert.equal(dryParsed.reconciled.length, 1);
    assert.equal(dryParsed.reconciled[0].peerHostId, peerGood.hostId);
    assert.ok(
      dryParsed.skipped.some(
        (s) => s.peerHostId === peerWrongSub.hostId && s.reason === 'owner_sub_mismatch',
      ),
    );
    assert.ok(
      dryParsed.skipped.some(
        (s) => s.peerHostId === peerWrongKey.hostId && s.reason === 'public_key_mismatch',
      ),
    );
    assert.equal(
      loadHostPolicy(paths.policyPath).trustedPeers.find((p) => p.peerHostId === peerGood.hostId)
        ?.sameOwner,
      undefined,
    );

    // Live apply mutates ONLY peerGood and preserves maxAllowedMode/publicKeyPem
    let applyOut = '';
    const applyCode = await runHostDaemonCli(
      ['reconcile-peers', '--same-owner', '--data-dir', dataDir, '--json'],
      { env: {}, isTTY: true, stdout: { write: (s) => { applyOut += s; } } },
    );
    assert.equal(applyCode, 0);
    const applyParsed = JSON.parse(applyOut);
    assert.equal(applyParsed.dryRun, false);
    assert.equal(applyParsed.reconciled.length, 1);

    const finalPolicy = loadHostPolicy(paths.policyPath);
    const finalGood = finalPolicy.trustedPeers.find((p) => p.peerHostId === peerGood.hostId);
    const finalWrongSub = finalPolicy.trustedPeers.find((p) => p.peerHostId === peerWrongSub.hostId);
    const finalWrongKey = finalPolicy.trustedPeers.find((p) => p.peerHostId === peerWrongKey.hostId);
    assert.equal(finalGood?.sameOwner, true);
    assert.equal(finalGood?.identitySub, 'owner-sub-cli');
    assert.equal(finalGood?.maxAllowedMode, 'bridged');
    assert.equal(finalGood?.publicKeyPem, peerGood.publicKeyPem);
    assert.equal(finalWrongSub?.sameOwner, undefined);
    assert.equal(finalWrongKey?.sameOwner, undefined);
  });
});

// ---------------------------------------------------------------------------
// Bug #7C — self-updater canonical-JSON idempotency + relay-connector hygiene
// ---------------------------------------------------------------------------

describe('v9.1.0 Bug #7C: self-updater idempotency and relay-connector disconnect audit + reconnect mutex', () => {
  it('skips disk rewrite and host.update_config_changed audit logs on canonical-JSON no-op updates', async () => {
    const updaterDir = makeTmpDir('ag-v91-updater-');
    let statusCallbacks = 0;
    const updater = new HostSelfUpdateAgent({
      dataDir: updaterDir,
      currentVersion: '9.1.0',
      enableAutoUpdate: false,
      onStatusChanged: () => {
        statusCallbacks += 1;
      },
    });

    // 1. Initial mutation writes update-config.json
    updater.setConfig({ autoApply: true, checkIntervalMinutes: 60 });
    assert.equal(updater.lastSetConfigChanged, true);
    assert.equal(statusCallbacks, 1);

    // Rewrite update-config.json with deliberately reordered keys (identical logical config)
    const configPath = join(updaterDir, 'update-config.json');
    const parsed = JSON.parse(readFileSync(configPath, 'utf8'));
    const reversedObj = Object.fromEntries(Object.entries(parsed).reverse());
    const reversedRaw = `${JSON.stringify(reversedObj, null, 2)}\n`;
    writeFileSync(configPath, reversedRaw, 'utf8');

    // 2. Identical patch with reordered keys -> canonical-JSON no-op (no disk write, no callback!)
    updater.setConfig({ checkIntervalMinutes: 60, autoApply: true });
    assert.equal(updater.lastSetConfigChanged, false);
    assert.equal(statusCallbacks, 1);
    assert.equal(readFileSync(configPath, 'utf8'), reversedRaw);

    // 3. Via HostDaemon.#rpcHostSetUpdateConfig: identical update skips host.update_config_changed audit log
    const { dataDir, identity, policy } = createTestHostAndPeer();
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver: createControllableDriver(),
      enableLocalAttachIpc: false,
      enableFirewallManagement: false,
    });
    await daemon.start();
    try {
      await daemon.handleRpc('host/setUpdateConfig', {
        patch: { autoApply: true, checkIntervalMinutes: 120 },
        actor: 'human_cli',
      });
      await daemon.handleRpc('host/setUpdateConfig', {
        patch: { checkIntervalMinutes: 120, autoApply: true },
        actor: 'human_cli',
      });
      const updateAudits = daemon.auditLog
        .readTail(50)
        .filter((e) => e.event === 'host.update_config_changed');
      assert.equal(updateAudits.length, 1);
    } finally {
      await daemon.stop();
    }
  });

  it('emits relay.disconnected on socket close and coalesces concurrent reconnect attempts via #connectingPromise', async () => {
    const brokerKp = generateEd25519KeyPair();
    const brokerUrl = 'http://127.0.0.1:18442';
    const relayOrigin = 'http://127.0.0.1:18443';
    const brokerKeyId = 'relay-test-key-1';
    const ownerIdentity = {
      iss: GOOGLE_OIDC_ISSUER,
      sub: 'relay-owner-sub',
      email: 'relay@example.com',
      emailVerified: true,
    };

    const { dataDir, identity, policy } = createTestHostAndPeer({
      ownerIdentity,
      trustedBrokers: [{ brokerUrl, keyId: brokerKeyId, publicKeyPem: brokerKp.publicKeyPem }],
    });
    const hostAttestation = createGoogleOidcBrokerAttestation({
      attestationId: 'att-host-relay',
      brokerUrl,
      brokerKeyId,
      brokerPublicKeyPem: brokerKp.publicKeyPem,
      brokerPrivateKeyPem: brokerKp.privateKeyPem,
      devicePublicKeyPem: identity.publicKeyPem,
      devicePrivateKeyPem: identity.privateKeyPem,
      principal: ownerIdentity,
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    });

    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver: createControllableDriver(),
      enableLocalAttachIpc: false,
      enableFirewallManagement: false,
    });
    await daemon.start();

    let ticketRequests = 0;
    let ticketGate = null;
    const sockets = [];

    const mockFetch = async (url) => {
      const u = new URL(String(url));
      if (u.pathname === '/v1/revocations') {
        return new Response(
          JSON.stringify({ serverTime: new Date().toISOString(), revocations: [] }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (u.pathname === '/v1/hosts/register') {
        return new Response(
          JSON.stringify({
            registered: true,
            hostId: identity.hostId,
            relayEndpoint: `ws://127.0.0.1:18443/v1/relay/ws?hostId=${identity.hostId}`,
            lastSeenAt: new Date().toISOString(),
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (u.pathname === '/v1/relay/ticket') {
        ticketRequests += 1;
        if (ticketGate) {
          await ticketGate;
        }
        const ticket = makeSignedRelayTicket({
          brokerKp,
          kid: brokerKeyId,
          targetHostId: identity.hostId,
          relayOrigin,
        });
        return new Response(
          JSON.stringify({
            ticket,
            relayOrigin,
            wsUrl: `ws://127.0.0.1:18443/v1/relay/ws?hostId=${identity.hostId}&ticket=1`,
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ error: `unexpected path ${u.pathname}` }), {
        status: 404,
      });
    };

    const connector = new HostRelayConnector({
      daemon,
      enabled: true,
      brokerUrl,
      hostAttestation,
      fetchImpl: mockFetch,
      webSocketFactory: (wsUrl) => {
        const ws = new FakeWebSocket(wsUrl);
        sockets.push(ws);
        queueMicrotask(() => ws.emit('open'));
        return ws;
      },
    });

    try {
      await connector.start();
      assert.equal(sockets.length, 1);
      assert.equal(ticketRequests, 1);

      // 1. Trigger unsolicited socket close -> emits relay.disconnected audit entry
      sockets[0].emit('close', { code: 1006, reason: 'edge reset' });

      const disconnectedAudit = daemon.auditLog
        .readTail(20)
        .find((e) => e.event === 'relay.disconnected');
      assert.ok(disconnectedAudit, 'Expected relay.disconnected audit entry on socket close');
      assert.equal(disconnectedAudit.details.code, 1006);
      assert.equal(disconnectedAudit.details.reason, 'edge reset');
      assert.equal(typeof disconnectedAudit.details.reconnectAttempt, 'number');

      // 2. Fire 3 concurrent reconnectNow() calls while ticket fetch is gated -> coalesced into 1 attempt
      ticketRequests = 0;
      const socketsBefore = sockets.length;
      let releaseGate;
      ticketGate = new Promise((r) => {
        releaseGate = r;
      });

      const p1 = connector.reconnectNow();
      const p2 = connector.reconnectNow();
      const p3 = connector.reconnectNow();

      // Release gated ticket fetch so the single shared attempt completes
      releaseGate();
      ticketGate = null;
      await Promise.all([p1, p2, p3]);

      assert.equal(ticketRequests, 1, 'Overlapping reconnects must coalesce to 1 ticket request');
      assert.equal(
        sockets.length - socketsBefore,
        1,
        'Overlapping reconnects must create only 1 outbound WebSocket',
      );
    } finally {
      await connector.stop();
      await daemon.stop();
    }
  });
});
