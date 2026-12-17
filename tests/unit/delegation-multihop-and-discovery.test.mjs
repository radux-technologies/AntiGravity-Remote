import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  computeEffectiveMode,
  connectLocalIpcClient,
  createCapabilityLease,
  createSignedDelegationToken,
  decodeDelegationToken,
  DELEGATION_ENV_VAR,
  deriveIpcEndpointPath,
  encodeDelegationToken,
  generateEd25519KeyPair,
  isWellFormedEncodedDelegationToken,
  signHostCard,
  verifySignedDelegationToken,
} from '../../packages/protocol/dist/index.js';
import {
  createDefaultHostPolicy,
  HostDaemon,
} from '../../packages/host-daemon/dist/index.js';
import {
  eventEnvelopeToStreamEntry,
  LocalHubService,
  LocalHubStore,
  startHubIpcServer,
} from '../../packages/local-hub/dist/index.js';
import {
  AGENT_TOOL_DEFINITIONS,
  handleAgentToolCall,
} from '../../packages/mcp-server/dist/index.js';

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

describe('Stage 1: Signed Multi-Hop Delegation Tokens, Cycle Guards & Anti-Escalation', () => {
  it('signs, encodes, decodes, and verifies SignedDelegationToken with hop ceiling clamping', () => {
    const kp = generateEd25519KeyPair();
    const token = createSignedDelegationToken({
      hops: [
        { hostId: 'aaaa1111aaaa1111', sessionId: 'sess-1', depth: 1, effectiveMode: 'sandbox_auto' },
        { hostId: kp.hostId, sessionId: 'sess-2', depth: 2, effectiveMode: 'bridged' },
      ],
      // Requesting turbo here MUST automatically clamp to bridged (min across hops)
      parentEffectiveMode: 'turbo',
      signerPublicKeyPem: kp.publicKeyPem,
      signerPrivateKeyPem: kp.privateKeyPem,
    });

    assert.equal(token.parentEffectiveMode, 'bridged');
    const encoded = encodeDelegationToken(token);
    assert.equal(isWellFormedEncodedDelegationToken(encoded), true);

    const decoded = decodeDelegationToken(encoded);
    assert.deepEqual(decoded, token);
    assert.equal(verifySignedDelegationToken(decoded, { expectedSignerHostId: kp.hostId }).valid, true);

    // Tampered parentEffectiveMode fails verification
    const tampered = { ...decoded, parentEffectiveMode: 'turbo' };
    const tamperedCheck = verifySignedDelegationToken(tampered);
    assert.equal(tamperedCheck.valid, false);

    // Expired token fails verification
    const expiredCheck = verifySignedDelegationToken(decoded, {
      nowMs: Date.parse(decoded.expiresAt) + 10_000,
    });
    assert.equal(expiredCheck.valid, false);
    assert.match(expiredCheck.reason ?? '', /expired/i);

    // Malformed strings fail format guard
    assert.equal(isWellFormedEncodedDelegationToken('badprefix.abc123456789012345'), false);
    assert.equal(isWellFormedEncodedDelegationToken('agdt1.has spaces!'), false);

    // Untrusted throwaway key fails trustedPublicKeys check
    const attackerKp = generateEd25519KeyPair();
    const attackerToken = createSignedDelegationToken({
      hops: [{ hostId: attackerKp.hostId, sessionId: 'forged-1', depth: 1, effectiveMode: 'turbo' }],
      parentEffectiveMode: 'turbo',
      signerPublicKeyPem: attackerKp.publicKeyPem,
      signerPrivateKeyPem: attackerKp.privateKeyPem,
    });
    const untrustedCheck = verifySignedDelegationToken(attackerToken, {
      trustedPublicKeys: [kp.publicKeyPem],
    });
    assert.equal(untrustedCheck.valid, false);
    assert.match(untrustedCheck.reason ?? '', /not in the trusted signer key set/i);

    // Empty hops or last-hop hostId mismatch rejected
    assert.throws(
      () =>
        createSignedDelegationToken({
          hops: [],
          parentEffectiveMode: 'bridged',
          signerPublicKeyPem: kp.publicKeyPem,
          signerPrivateKeyPem: kp.privateKeyPem,
        }),
      /at least one hop/i,
    );
    assert.throws(
      () =>
        createSignedDelegationToken({
          hops: [{ hostId: 'bbbb2222bbbb2222', sessionId: 's-1', depth: 1, effectiveMode: 'bridged' }],
          parentEffectiveMode: 'bridged',
          signerPublicKeyPem: kp.publicKeyPem,
          signerPrivateKeyPem: kp.privateKeyPem,
        }),
      /must match last hop/i,
    );
  });

  it('rejects delegation host cycles and ancestor anti-escalation in computeEffectiveMode', () => {
    const issuerKp = generateEd25519KeyPair();
    const hostKp = generateEd25519KeyPair();
    const policy = {
      ...createDefaultHostPolicy(hostKp.hostId),
      maxAllowedMode: 'turbo',
      allowTurbo: true,
      maxDepth: 10,
    };
    const lease = createCapabilityLease({
      issuerPublicKeyPem: issuerKp.publicKeyPem,
      issuerPrivateKeyPem: issuerKp.privateKeyPem,
      subjectHostId: hostKp.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder'],
      maxMode: 'turbo',
      maxDepth: 10,
    });

    // 2nd appearance on hostKp is permitted (e.g. A -> B -> A verifier)
    const twoHops = [
      { hostId: hostKp.hostId, sessionId: 's-1', depth: 1, effectiveMode: 'turbo' },
      { hostId: 'bbbb2222bbbb2222', sessionId: 's-2', depth: 2, effectiveMode: 'turbo' },
    ];
    const okRes = computeEffectiveMode({
      callerMode: 'turbo',
      requestedMode: 'turbo',
      lease,
      hostPolicy: policy,
      delegationDepth: 3,
      delegationChain: twoHops,
    });
    assert.equal(okRes.effectiveMode, 'turbo');

    // 3rd appearance on hostKp MUST be rejected as a delegation cycle
    const cyclicHops = [
      ...twoHops,
      { hostId: hostKp.hostId, sessionId: 's-3', depth: 3, effectiveMode: 'turbo' },
    ];
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          requestedMode: 'turbo',
          lease,
          hostPolicy: policy,
          delegationDepth: 4,
          delegationChain: cyclicHops,
        }),
      /Delegation cycle detected/,
    );

    // Ancestor hop in sandbox_auto blocks explicit turbo escalation
    const clampedChain = [
      { hostId: 'cccc3333cccc3333', sessionId: 's-1', depth: 1, effectiveMode: 'sandbox_auto' },
    ];
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          requestedMode: 'turbo',
          lease,
          hostPolicy: policy,
          delegationDepth: 2,
          delegationChain: clampedChain,
        }),
      /Anti-escalation violation/,
    );

    // Implicit inheritance clamps to delegationChain ceiling and records notInherited
    const inheritedRes = computeEffectiveMode({
      callerMode: 'turbo',
      lease,
      hostPolicy: policy,
      delegationDepth: 2,
      delegationChain: clampedChain,
    });
    assert.equal(inheritedRes.effectiveMode, 'sandbox_auto');
    assert.ok(inheritedRes.notInherited.some((s) => s.includes('delegationChain')));

    // Cycle detection MUST still trigger when maxDepth === 0 (unlimited depth)
    const unlimitedPolicy = { ...policy, maxDepth: 0 };
    const unlimitedLease = createCapabilityLease({
      issuerPublicKeyPem: issuerKp.publicKeyPem,
      issuerPrivateKeyPem: issuerKp.privateKeyPem,
      subjectHostId: hostKp.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder'],
      maxMode: 'turbo',
      maxDepth: 0,
    });
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          requestedMode: 'turbo',
          lease: unlimitedLease,
          hostPolicy: unlimitedPolicy,
          delegationDepth: 4,
          delegationChain: cyclicHops,
        }),
      /Delegation cycle detected/,
    );

    // Invalid hop effectiveMode fails closed
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          lease,
          hostPolicy: policy,
          delegationDepth: 2,
          delegationChain: [
            { hostId: 'dddd4444dddd4444', sessionId: 's-bad', depth: 1, effectiveMode: 'invalid_mode' },
          ],
        }),
      /Invalid delegation hop effectiveMode/,
    );
  });
});

describe('Stage 1: Cross-Session Discovery, Swarm Wait Filtering & Subagent Attribution (10-Tool Ceiling)', () => {
  it('preserves strict 10-tool agent MCP ceiling while exposing cross-session discovery and swarmId waiting', async () => {
    assert.equal(AGENT_TOOL_DEFINITIONS.length, 10);

    const dir = makeTmpDir('ag-stage1-hub-');
    const store = new LocalHubStore(dir);
    const remoteKp = generateEd25519KeyPair();
    const card = signHostCard(
      {
        schemaVersion: 1,
        hostId: remoteKp.hostId,
        displayName: 'linux-stage1',
        publicKeyPem: remoteKp.publicKeyPem,
        daemonVersion: '2.2.0',
        resources: {
          platform: 'linux',
          arch: 'x64',
          cpuCount: 8,
          memoryBytes: 16 * 1024 ** 3,
          freeMemoryBytes: 10 * 1024 ** 3,
        },
        drivers: [
          {
            kind: 'agy-acp',
            version: '1.5.23',
            available: true,
            capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
          },
        ],
        transports: [{ kind: 'relay-wss-e2ee', endpoint: 'wss://broker.example/v1/relay/ws' }],
        workspaces: [
          {
            id: 'repo-1',
            rootPath: '/srv/repo-1',
            isGitRepo: true,
            defaultBranch: 'main',
            allowedIsolations: ['worktree', 'folder'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        maxAllowedMode: 'sandbox_auto',
        activeSessions: 1,
        pendingCreations: 0,
        issuedAt: new Date().toISOString(),
      },
      remoteKp.privateKeyPem,
    );

    let eventHandler = null;
    const capturedCreates = [];
    const hub = new LocalHubService({
      store,
      transportFactory: () => ({
        kind: 'relay-wss-e2ee',
        hostId: remoteKp.hostId,
        async connect() {
          return card;
        },
        async disconnect() {},
        isConnected() {
          return true;
        },
        getLastEventSeq() {
          return 1;
        },
        async subscribeEvents(_after, cb) {
          eventHandler = cb;
          return () => {
            eventHandler = null;
          };
        },
        async invoke(req) {
          if (req.method === 'host/card') return card;
          if (req.method === 'session/create') {
            capturedCreates.push(req.params);
            const sessionId = `sess-${capturedCreates.length}`;
            const nowIso = new Date().toISOString();
            return {
              session: {
                sessionId,
                driverKind: 'agy-acp',
                driverSessionId: `drv-${sessionId}`,
                hostId: remoteKp.hostId,
                workspaceId: 'repo-1',
                isolationMode: 'folder',
                ...(req.params.swarmContext ? { swarmContext: req.params.swarmContext } : {}),
                effectiveMode: 'sandbox_auto',
                notInherited: [],
                lifecycle: 'running',
                origin: req.params.origin,
                delegationChain: req.params.delegationChain ?? [],
                lastEventSeq: 1,
                queuedCount: 0,
                inputNeeded: [],
                latestSnapshot: {
                  turnId: 't-1',
                  status: 'running',
                  text: 'SECRET_UNTRUSTED_SNAPSHOT_MUST_NOT_LEAK',
                  truncated: false,
                  modifiedFiles: [],
                  updatedAt: nowIso,
                },
                createdAt: nowIso,
                updatedAt: nowIso,
              },
              effectiveMode: 'sandbox_auto',
              notInherited: [],
            };
          }
          throw new Error(`Unexpected RPC ${req.method}`);
        },
      }),
    });

    try {
      store.upsertKnownHost({
        hostId: remoteKp.hostId,
        displayName: 'linux-stage1',
        publicKeyPem: remoteKp.publicKeyPem,
        transport: { kind: 'relay-wss-e2ee', endpoint: 'wss://broker.example/v1/relay/ws' },
        pairedAt: new Date().toISOString(),
        cachedCard: card,
      });
      hub.manageLease({
        action: 'create',
        hostId: remoteKp.hostId,
        allowedWorkspaces: ['repo-1'],
        maxMode: 'sandbox_auto',
        ttlSec: 3600,
      });

      await hub.createSession({
        requestId: 'req-s1',
        hostId: remoteKp.hostId,
        workspaceId: 'repo-1',
        isolationMode: 'folder',
        prompt: 'work on swarm alpha',
        swarmContext: { swarmId: 'swarm-alpha-1', workerName: 'linux-worker' },
      });
      await hub.createSession({
        requestId: 'req-s2',
        hostId: remoteKp.hostId,
        workspaceId: 'repo-1',
        isolationMode: 'folder',
        prompt: 'work on swarm beta',
        swarmContext: { swarmId: 'swarm-beta-2', workerName: 'linux-worker-2' },
      });

      // Default list_hosts omits sessions (zero token bloat)
      const defaultRes = await hub.listHosts();
      assert.equal(defaultRes.sessions, undefined);

      // includeSessions=true returns metadata-only summaries (ZERO latestSnapshot.text!)
      const allSessRes = await hub.listHosts({ includeSessions: true });
      assert.equal(allSessRes.sessions?.length, 2);
      assert.equal(JSON.stringify(allSessRes.sessions).includes('SECRET_UNTRUSTED_SNAPSHOT'), false);

      // swarmId filter narrows sessions cleanly
      const alphaSessRes = await hub.listHosts({ includeSessions: true, swarmId: 'swarm-alpha-1' });
      assert.equal(alphaSessRes.sessions?.length, 1);
      assert.equal(alphaSessRes.sessions?.[0]?.swarmContext?.swarmId, 'swarm-alpha-1');

      // platform mismatch returns 0 hosts AND 0 sessions
      const macRes = await hub.listHosts({ includeSessions: true, platform: 'darwin' });
      assert.equal(macRes.hosts.length, 0);
      assert.equal(macRes.sessions?.length, 0);

      // wait_remote_event({ swarmId }) wakes ONLY for matching swarm events
      assert.ok(eventHandler, 'Expected event subscription handler');
      const waitPromise = hub.waitEvent({
        swarmId: 'swarm-alpha-1',
        eventTypes: ['turn.completed'],
        timeoutSec: 5,
      });
      // Non-matching swarm event should NOT wake waiter
      eventHandler({
        eventSeq: 2,
        eventId: 'ev-2',
        hostId: remoteKp.hostId,
        sessionId: 'sess-2',
        turnId: 't-2',
        type: 'turn.completed',
        timestamp: new Date().toISOString(),
        payload: { swarmContext: { swarmId: 'swarm-beta-2', workerName: 'linux-worker-2' } },
      });
      // Matching swarm event wakes waiter immediately
      eventHandler({
        eventSeq: 3,
        eventId: 'ev-3',
        hostId: remoteKp.hostId,
        sessionId: 'sess-1',
        turnId: 't-1',
        type: 'turn.completed',
        timestamp: new Date().toISOString(),
        payload: { swarmContext: { swarmId: 'swarm-alpha-1', workerName: 'linux-worker' } },
      });
      const waited = await waitPromise;
      assert.equal(waited.events.length, 1);
      assert.equal(waited.events[0]?.sessionId, 'sess-1');
    } finally {
      await hub.stop();
    }
  });

  it('propagates AG_REMOTE_DELEGATION_CHAIN in MCP handler and fails closed on corrupted token', async () => {
    const prevEnv = process.env[DELEGATION_ENV_VAR];
    const kp = generateEd25519KeyPair();
    const capturedIpc = [];
    const mockHub = {
      async request(method, params) {
        capturedIpc.push({ method, params });
        return {
          status: 'started',
          hostId: 'aaaa1111aaaa1111',
          sessionId: 'sess-hop-3',
          effectiveMode: 'bridged',
          notInherited: [],
          placementReason: 'pinned',
        };
      },
    };

    try {
      const validToken = createSignedDelegationToken({
        hops: [
          { hostId: kp.hostId, sessionId: 'sess-hop-1', depth: 1, effectiveMode: 'sandbox_auto' },
        ],
        parentEffectiveMode: 'sandbox_auto',
        signerPublicKeyPem: kp.publicKeyPem,
        signerPrivateKeyPem: kp.privateKeyPem,
      });
      process.env[DELEGATION_ENV_VAR] = encodeDelegationToken(validToken);

      const okOut = await handleAgentToolCall(
        'create_remote_session',
        { requestId: 'req-hop', prompt: 'delegate further' },
        mockHub,
      );
      assert.notEqual(okOut.isError, true);
      assert.equal(capturedIpc.length, 1);
      assert.equal(capturedIpc[0].params.delegationToken, encodeDelegationToken(validToken));
      assert.equal(capturedIpc[0].params.delegationChain, undefined);
      assert.equal(capturedIpc[0].params.parentEffectiveMode, undefined);

      // Corrupted token MUST fail closed
      process.env[DELEGATION_ENV_VAR] = 'agdt1.corrupted_not_valid_json_payload_12345';
      const errOut = await handleAgentToolCall(
        'create_remote_session',
        { requestId: 'req-hop-bad', prompt: 'attempt bypass' },
        mockHub,
      );
      assert.equal(errOut.isError, true);
      assert.equal(capturedIpc.length, 1);
    } finally {
      if (prevEnv === undefined) delete process.env[DELEGATION_ENV_VAR];
      else process.env[DELEGATION_ENV_VAR] = prevEnv;
    }
  });

  it('rejects self-signed untrusted delegationToken in LocalHubService and blocks unsigned delegationChain from mcp_agent over IPC', async () => {
    const dir = makeTmpDir('ag-stage1-trust-');
    const store = new LocalHubStore(dir);
    const remoteKp = generateEd25519KeyPair();
    const attackerKp = generateEd25519KeyPair();
    const card = signHostCard(
      {
        schemaVersion: 1,
        hostId: remoteKp.hostId,
        displayName: 'trust-target',
        publicKeyPem: remoteKp.publicKeyPem,
        daemonVersion: '2.1.0',
        resources: {
          platform: 'linux',
          arch: 'x64',
          cpuCount: 4,
          memoryBytes: 8 * 1024 ** 3,
          freeMemoryBytes: 4 * 1024 ** 3,
        },
        drivers: [
          {
            kind: 'agy-acp',
            version: '1.5.23',
            available: true,
            capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
          },
        ],
        transports: [{ kind: 'https-mtls', endpoint: 'https://trust-target.local:8443' }],
        workspaces: [
          {
            id: 'ws-1',
            rootPath: '/srv/ws-1',
            isGitRepo: true,
            defaultBranch: 'main',
            allowedIsolations: ['folder'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        maxAllowedMode: 'sandbox_auto',
        activeSessions: 0,
        pendingCreations: 0,
        issuedAt: new Date().toISOString(),
      },
      remoteKp.privateKeyPem,
    );

    const capturedRpc = [];
    const hub = new LocalHubService({
      store,
      transportFactory: () => ({
        kind: 'https-mtls',
        hostId: remoteKp.hostId,
        async connect() {
          return card;
        },
        async disconnect() {},
        isConnected() {
          return true;
        },
        getLastEventSeq() {
          return 1;
        },
        async subscribeEvents() {
          return () => {};
        },
        async invoke(req) {
          if (req.method === 'host/card') return card;
          if (req.method === 'session/create') {
            capturedRpc.push(req.params);
            const nowIso = new Date().toISOString();
            return {
              session: {
                sessionId: 'sess-verified-hop',
                driverKind: 'agy-acp',
                driverSessionId: 'drv-1',
                hostId: remoteKp.hostId,
                workspaceId: 'ws-1',
                isolationMode: 'folder',
                effectiveMode: req.params.callerMode,
                notInherited: [],
                lifecycle: 'running',
                origin: req.params.origin,
                delegationChain: req.params.delegationChain,
                lastEventSeq: 1,
                queuedCount: 0,
                inputNeeded: [],
                createdAt: nowIso,
                updatedAt: nowIso,
              },
              effectiveMode: req.params.callerMode,
              notInherited: [],
            };
          }
          throw new Error(`Unexpected RPC ${req.method}`);
        },
      }),
    });

    const endpointPath = deriveIpcEndpointPath('hub-stage1-test', { configDir: dir });
    const runningIpc = await startHubIpcServer({ service: hub, endpointPath });
    let agentClient;
    try {
      agentClient = await connectLocalIpcClient({
        endpointPath: runningIpc.descriptor.pipeOrSocket,
        bootToken: runningIpc.descriptor.agentBootToken ?? runningIpc.descriptor.bootToken,
        clientKind: 'mcp_agent',
        timeoutMs: 5000,
      });
      store.upsertKnownHost({
        hostId: remoteKp.hostId,
        displayName: 'trust-target',
        publicKeyPem: remoteKp.publicKeyPem,
        transport: { kind: 'https-mtls', endpoint: 'https://trust-target.local:8443' },
        pairedAt: new Date().toISOString(),
        cachedCard: card,
      });

      // 1. Self-signed throwaway key forgery MUST fail closed
      const forgedToken = createSignedDelegationToken({
        hops: [{ hostId: attackerKp.hostId, sessionId: 'forged-1', depth: 1, effectiveMode: 'turbo' }],
        parentEffectiveMode: 'turbo',
        signerPublicKeyPem: attackerKp.publicKeyPem,
        signerPrivateKeyPem: attackerKp.privateKeyPem,
      });
      await assert.rejects(
        () =>
          agentClient.request('hub/createSession', {
            requestId: 'req-forged',
            hostId: remoteKp.hostId,
            workspaceId: 'ws-1',
            isolationMode: 'folder',
            prompt: 'bypass',
            delegationToken: encodeDelegationToken(forgedToken),
          }),
        /trusted signer verification|not in the trusted signer key set/i,
      );

      // 2. Raw unsigned delegationChain from mcp_agent MUST be rejected at IPC boundary
      await assert.rejects(
        () =>
          agentClient.request('hub/createSession', {
            requestId: 'req-unsigned',
            hostId: remoteKp.hostId,
            workspaceId: 'ws-1',
            isolationMode: 'folder',
            prompt: 'raw unsigned',
            delegationChain: [],
          }),
        /Forbidden: mcp_agent clients cannot pass raw unsigned/i,
      );

      // 3. Valid token signed by a trusted known host succeeds and clamps mode + increments depth
      const trustedToken = createSignedDelegationToken({
        hops: [{ hostId: remoteKp.hostId, sessionId: 'sess-origin-1', depth: 1, effectiveMode: 'bridged' }],
        parentEffectiveMode: 'bridged',
        signerPublicKeyPem: remoteKp.publicKeyPem,
        signerPrivateKeyPem: remoteKp.privateKeyPem,
      });
      const okRes = await agentClient.request('hub/createSession', {
        requestId: 'req-valid-hop',
        hostId: remoteKp.hostId,
        workspaceId: 'ws-1',
        isolationMode: 'folder',
        prompt: 'valid nested hop',
        delegationToken: encodeDelegationToken(trustedToken),
      });
      assert.equal(okRes.status, 'started');
      assert.equal(capturedRpc.length, 1);
      assert.equal(capturedRpc[0].callerMode, 'bridged');
      assert.equal(capturedRpc[0].origin.depth, 2);
      assert.equal(capturedRpc[0].delegationChain.length, 1);
    } finally {
      agentClient?.close();
      await runningIpc.close();
      await hub.stop();
    }
  });

  it('injects signed AG_REMOTE_DELEGATION_CHAIN into HostDaemon child driver env and preserves subagent tool_call attribution', async () => {
    const dataDir = makeTmpDir('ag-stage1-daemon-');
    const wsDir = makeTmpDir('ag-stage1-ws-');
    writeFileSync(join(wsDir, 'README.md'), 'hello\n', 'utf8');

    const capturedDriverOpts = [];
    const listeners = new Set();
    const fakeDriver = {
      kind: 'agy-acp',
      async start() {},
      async stop() {},
      async healthCheck() {
        return {
          ok: true,
          version: '1.0.0',
          capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
        };
      },
      getDescriptor() {
        return {
          kind: 'agy-acp',
          version: '1.0.0',
          available: true,
          capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
        };
      },
      async createSession(opts) {
        capturedDriverOpts.push(opts);
        return {
          driverSessionId: `drv-${opts.sessionId}`,
          supportedModes: ['bridged', 'sandbox_auto'],
          supportsSteer: true,
          supportsFork: true,
        };
      },
      async resumeSession() {
        throw new Error('unused');
      },
      async sendPrompt(opts) {
        // Emit a subagent-attributed tool_call
        for (const fn of listeners) {
          fn({
            type: 'turn.tool_call',
            driverSessionId: opts.driverSessionId,
            turnId: opts.turnId,
            toolCallId: 'tc-sub-1',
            toolName: 'read_file',
            status: 'completed',
            sourceAgent: 'subagent',
            subagentId: 'research-worker-7',
            summary: 'Read README.md',
            timestamp: new Date().toISOString(),
          });
        }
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

    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const basePolicy = createDefaultHostPolicy(hostKp.hostId);
    const daemon = new HostDaemon({
      dataDir,
      identity: {
        hostId: hostKp.hostId,
        displayName: 'stage1-daemon',
        publicKeyPem: hostKp.publicKeyPem,
        privateKeyPem: hostKp.privateKeyPem,
      },
      policy: {
        ...basePolicy,
        maxAllowedMode: 'sandbox_auto',
        workspaces: [
          {
            id: 'ws-1',
            rootPath: wsDir,
            isGitRepo: false,
            allowedIsolations: ['folder'],
            maxAllowedMode: 'sandbox_auto',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: true,
          },
        ],
        trustedPeers: [
          {
            peerHostId: peerKp.hostId,
            label: 'origin',
            publicKeyPem: peerKp.publicKeyPem,
            maxAllowedMode: 'sandbox_auto',
            allowedWorkspaces: ['ws-1'],
          },
        ],
      },
      driver: fakeDriver,
      enableLocalAttachIpc: false,
    });
    await daemon.start();
    try {
      const events = [];
      daemon.onEvent((ev) => events.push(ev));

      const lease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: daemon.identity.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['ws-1'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        maxDepth: 5,
      });

      await daemon.handleRpc('session/create', {
        requestId: 'req-d1',
        lease,
        callerMode: 'sandbox_auto',
        workspaceId: 'ws-1',
        isolationMode: 'folder',
        prompt: 'inspect repo',
        origin: { hostId: peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });

      assert.equal(capturedDriverOpts.length, 1);
      const rawToken = capturedDriverOpts[0].env?.[DELEGATION_ENV_VAR];
      assert.equal(isWellFormedEncodedDelegationToken(rawToken), true);
      const decoded = decodeDelegationToken(rawToken);
      assert.equal(
        verifySignedDelegationToken(decoded, { expectedSignerHostId: daemon.identity.hostId }).valid,
        true,
      );
      assert.equal(decoded.hops.length, 1);
      assert.equal(decoded.hops[0].hostId, daemon.identity.hostId);
      assert.equal(decoded.parentEffectiveMode, 'sandbox_auto');

      const tcEvent = events.find((e) => e.type === 'turn.tool_call');
      assert.ok(tcEvent, 'Expected turn.tool_call event');
      const streamEntry = eventEnvelopeToStreamEntry(tcEvent);
      assert.equal(streamEntry?.sourceAgent, 'subagent');
      assert.equal(streamEntry?.subagentId, 'research-worker-7');

      // Negative check 1: Malformed delegationChain rejected by HostDaemon
      await assert.rejects(
        () =>
          daemon.handleRpc('session/create', {
            requestId: 'req-d-bad-chain',
            lease,
            callerMode: 'sandbox_auto',
            workspaceId: 'ws-1',
            isolationMode: 'folder',
            prompt: 'malformed chain',
            delegationChain: [{ hostId: '', sessionId: 's', depth: -1, effectiveMode: 'invalid' }],
          }),
        /Invalid delegationChain/i,
      );

      // Negative check 2: Depth off-by-one — origin.depth=0 with chain.length === maxDepth (5) MUST fail (nextDepth = 6 > 5)
      const depthFiveChain = [
        { hostId: 'aaaa1111aaaa1111', sessionId: 's1', depth: 1, effectiveMode: 'sandbox_auto' },
        { hostId: 'bbbb2222bbbb2222', sessionId: 's2', depth: 2, effectiveMode: 'sandbox_auto' },
        { hostId: 'cccc3333cccc3333', sessionId: 's3', depth: 3, effectiveMode: 'sandbox_auto' },
        { hostId: 'dddd4444dddd4444', sessionId: 's4', depth: 4, effectiveMode: 'sandbox_auto' },
        { hostId: 'eeee5555eeee5555', sessionId: 's5', depth: 5, effectiveMode: 'sandbox_auto' },
      ];
      await assert.rejects(
        () =>
          daemon.handleRpc('session/create', {
            requestId: 'req-d-depth-bypass',
            lease,
            callerMode: 'sandbox_auto',
            workspaceId: 'ws-1',
            isolationMode: 'folder',
            prompt: 'depth bypass attempt',
            origin: { hostId: peerKp.hostId, depth: 0, onComplete: 'notify_origin' },
            delegationChain: depthFiveChain,
          }),
        /Delegation depth 6 exceeds/i,
      );
    } finally {
      await daemon.stop();
    }
  });
});
