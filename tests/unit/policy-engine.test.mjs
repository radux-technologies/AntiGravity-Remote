import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

import {
  computeEffectiveMode,
  createCapabilityLease,
  createGoogleOidcBrokerAttestation,
  evaluatePermissionRequest,
  generateEd25519KeyPair,
  GOOGLE_OIDC_ISSUER,
  IdempotencyCache,
  isTurboStepUpRequiredError,
  MAX_FINITE_LEASE_TTL_SEC,
  PERMISSION_MODE_RANK,
  SlidingWindowRateLimiter,
  TurboStepUpRequiredError,
} from '../../packages/protocol/dist/index.js';
import {
  AuditLog,
  createUnrestrictedTurboHostPolicy,
  HostPolicyEngine,
  promoteTrustedPeerToTurbo,
  revokeTrustedPeer,
  saveHostPolicy,
} from '../../packages/host-daemon/dist/index.js';

const MODES = ['bridged', 'sandbox_auto', 'turbo'];
const RANK_TO_MODE = ['bridged', 'sandbox_auto', 'turbo'];

const issuerKp = generateEd25519KeyPair();
const targetKp = generateEd25519KeyPair();

function makeHostPolicy({ maxAllowedMode = 'turbo', allowTurbo = true, wsMaxMode = 'turbo', wsAllowTurbo = true } = {}) {
  const workspace = {
    id: 'repo-main',
    rootPath: join(tmpdir(), 'ag-policy-ws'),
    isGitRepo: true,
    defaultBranch: 'main',
    allowedIsolations: ['worktree', 'folder'],
    maxAllowedMode: wsMaxMode,
    allowTurbo: wsAllowTurbo,
    allowArtifactRead: true,
    allowContextStage: true,
  };
  return {
    hostPolicy: {
      schemaVersion: 1,
      hostId: targetKp.hostId,
      maxAllowedMode,
      allowTurbo,
      maxConcurrentSessions: 8,
      maxDepth: 10,
      rateLimitMessagesPerHour: 100,
      approvalTimeoutSec: 600,
      maxSnapshotBytes: 16384,
      maxPatchBytes: 2 * 1024 * 1024,
      maxStageBytes: 1024 * 1024,
      hardDenyPathGlobs: ['**/secrets/*.env'],
      hardDenyCommandRegexes: ['\\bdrop\\s+database\\b'],
      sandboxAutoEscalateRegexes: ['\\bnpm\\s+publish\\b'],
      hostAskCommandRegexes: ['\\bdocker\\s+push\\b'],
      workspaces: [workspace],
      trustedPeers: [],
    },
    workspace,
  };
}

function makeLease(maxMode, humanAuthorized = true, maxDepth = 10) {
  return createCapabilityLease({
    issuerPublicKeyPem: issuerKp.publicKeyPem,
    issuerPrivateKeyPem: issuerKp.privateKeyPem,
    subjectHostId: targetKp.hostId,
    humanAuthorized,
    allowedWorkspaces: ['repo-main'],
    allowedIsolations: ['worktree', 'folder'],
    maxMode,
    maxDepth,
  });
}

describe('Exhaustive 27-cell anti-escalation matrix & turbo opt-in gates', () => {
  it('verifies all 27 (callerMode x lease.maxMode x hostPolicy.maxAllowedMode) combinations with turbo enabled', () => {
    for (const callerMode of MODES) {
      for (const leaseMode of MODES) {
        for (const hostMode of MODES) {
          const lease = makeLease(leaseMode, true);
          const { hostPolicy, workspace } = makeHostPolicy({
            maxAllowedMode: hostMode,
            allowTurbo: true,
            wsMaxMode: 'turbo',
            wsAllowTurbo: true,
          });

          const expectedRank = Math.min(
            PERMISSION_MODE_RANK[callerMode],
            PERMISSION_MODE_RANK[leaseMode],
            PERMISSION_MODE_RANK[hostMode],
          );
          const expectedMode = RANK_TO_MODE[expectedRank];

          const res = computeEffectiveMode({
            callerMode,
            lease,
            hostPolicy,
            workspacePolicy: workspace,
          });
          assert.equal(
            res.effectiveMode,
            expectedMode,
            `Failed cell (${callerMode}, ${leaseMode}, ${hostMode}): got ${res.effectiveMode}, expected ${expectedMode}`,
          );
          if (PERMISSION_MODE_RANK[callerMode] > expectedRank) {
            assert.ok(res.notInherited.length > 0, 'Expected notInherited explanation when clamped');
          }
        }
      }
    }
  });

  it('hard-errors if non-turbo caller requests turbo, or if any turbo opt-in flag is missing', () => {
    const turboLease = makeLease('turbo', true);
    const { hostPolicy, workspace } = makeHostPolicy({ allowTurbo: true, wsAllowTurbo: true });

    // 1. Non-turbo caller requesting turbo -> hard error
    for (const callerMode of ['bridged', 'sandbox_auto']) {
      assert.throws(
        () =>
          computeEffectiveMode({
            callerMode,
            requestedMode: 'turbo',
            lease: turboLease,
            hostPolicy,
            workspacePolicy: workspace,
          }),
        /Anti-escalation violation/,
      );
    }

    // 2. hostPolicy.allowTurbo = false -> hard error on requestedMode: 'turbo'
    const noHostTurbo = makeHostPolicy({ allowTurbo: false, wsAllowTurbo: true });
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          requestedMode: 'turbo',
          lease: turboLease,
          hostPolicy: noHostTurbo.hostPolicy,
          workspacePolicy: noHostTurbo.workspace,
        }),
      /hostPolicy\.allowTurbo/,
    );

    // 3. workspacePolicy.allowTurbo = false -> hard error on requestedMode: 'turbo'
    const noWsTurbo = makeHostPolicy({ allowTurbo: true, wsAllowTurbo: false });
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          requestedMode: 'turbo',
          lease: turboLease,
          hostPolicy: noWsTurbo.hostPolicy,
          workspacePolicy: noWsTurbo.workspace,
        }),
      /workspacePolicy\(repo-main\)\.allowTurbo/,
    );

    // 4. Implicit inheritance without requestedMode clamps turbo down to sandbox_auto when allowTurbo=false
    const clamped = computeEffectiveMode({
      callerMode: 'turbo',
      lease: turboLease,
      hostPolicy: noHostTurbo.hostPolicy,
      workspacePolicy: noHostTurbo.workspace,
    });
    assert.equal(clamped.effectiveMode, 'sandbox_auto');
    assert.ok(clamped.notInherited.some((s) => s.includes('hostPolicy.allowTurbo')));
  });

  it('rejects delegation depth > 10 or > lease.maxDepth', () => {
    const lease = makeLease('sandbox_auto', false, 4);
    const { hostPolicy, workspace } = makeHostPolicy({ maxAllowedMode: 'sandbox_auto', allowTurbo: false });

    assert.doesNotThrow(() =>
      computeEffectiveMode({ callerMode: 'bridged', lease, hostPolicy, workspacePolicy: workspace, delegationDepth: 4 }),
    );
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'bridged',
          lease,
          hostPolicy,
          workspacePolicy: workspace,
          delegationDepth: 5,
        }),
      /Delegation depth 5 exceeds hard ceiling 4/,
    );
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'bridged',
          lease: makeLease('bridged', false, 10),
          hostPolicy,
          workspacePolicy: workspace,
          delegationDepth: 11,
        }),
      /Delegation depth 11 exceeds hard ceiling 10/,
    );
  });

  it('treats maxDepth: 0 as unlimited and allows turbo without workspacePolicy when arbitrary cwd is used', () => {
    const unlimitedLease = makeLease('turbo', true, 0);
    const { hostPolicy } = makeHostPolicy({ maxAllowedMode: 'turbo', allowTurbo: true });
    const unlimitedPolicy = {
      ...hostPolicy,
      maxDepth: 0,
      unrestrictedTurbo: true,
      allowArbitraryCwd: true,
    };

    // Both lease.maxDepth=0 and hostPolicy.maxDepth=0 -> unlimited depth!
    const deepRes = computeEffectiveMode({
      callerMode: 'turbo',
      requestedMode: 'turbo',
      lease: unlimitedLease,
      hostPolicy: unlimitedPolicy,
      workspacePolicy: undefined,
      delegationDepth: 42,
    });
    assert.equal(deepRes.effectiveMode, 'turbo');
    assert.deepEqual(deepRes.notInherited, []);

    // If either side has a positive cap, that positive cap is enforced
    const hostCapped = { ...unlimitedPolicy, maxDepth: 5 };
    assert.doesNotThrow(() =>
      computeEffectiveMode({
        callerMode: 'turbo',
        lease: unlimitedLease,
        hostPolicy: hostCapped,
        delegationDepth: 5,
      }),
    );
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          lease: unlimitedLease,
          hostPolicy: hostCapped,
          delegationDepth: 6,
        }),
      /Delegation depth 6 exceeds hard ceiling 5/,
    );

    const leaseCapped = makeLease('turbo', true, 3);
    assert.doesNotThrow(() =>
      computeEffectiveMode({
        callerMode: 'turbo',
        lease: leaseCapped,
        hostPolicy: unlimitedPolicy,
        delegationDepth: 3,
      }),
    );
    assert.throws(
      () =>
        computeEffectiveMode({
          callerMode: 'turbo',
          lease: leaseCapped,
          hostPolicy: unlimitedPolicy,
          delegationDepth: 4,
        }),
      /Delegation depth 4 exceeds hard ceiling 3/,
    );
  });
});

describe('evaluatePermissionRequest across bridged, sandbox_auto, and turbo', () => {
  const { hostPolicy, workspace } = makeHostPolicy({ allowTurbo: true, wsAllowTurbo: true });

  it('enforces hardDenyPathGlobs and hardDenyCommandRegexes EVEN IN TURBO MODE', () => {
    const configDeny = evaluatePermissionRequest(
      'turbo',
      {
        toolName: 'write_file',
        affectedPaths: ['C:/Users/alice/.gemini/config/config.json'],
      },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(configDeny.action, 'deny');
    assert.equal(configDeny.reason, 'hard_deny_rule');

    const keyDeny = evaluatePermissionRequest(
      'turbo',
      {
        toolName: 'read_file',
        affectedPaths: ['/home/alice/.gemini/config/antigravity-remote/keys/host.key'],
      },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(keyDeny.action, 'deny');

    const customGlobDeny = evaluatePermissionRequest(
      'turbo',
      {
        toolName: 'read_file',
        affectedPaths: [join(workspace.rootPath, 'secrets', 'prod.env')],
      },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(customGlobDeny.action, 'deny');

    const cmdDeny = evaluatePermissionRequest(
      'turbo',
      {
        toolName: 'run_command',
        commandLine: 'psql -c "DROP DATABASE prod"',
      },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(cmdDeny.action, 'deny');
  });

  it('always routes elicitation and bridged mode to ask_human', () => {
    const elic = evaluatePermissionRequest(
      'turbo',
      { kind: 'elicitation', toolName: 'ask_question' },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(elic.action, 'ask_human');
    assert.equal(elic.reason, 'elicitation');

    const bridged = evaluatePermissionRequest(
      'bridged',
      { toolName: 'run_command', commandLine: 'npm test', affectedPaths: [join(workspace.rootPath, 'src', 'a.ts')] },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(bridged.action, 'ask_human');
    assert.equal(bridged.reason, 'bridged_mode');
  });

  it('auto-approves inside worktree in sandbox_auto and escalates git push, host-ask, and outside-worktree writes', () => {
    const safeEdit = evaluatePermissionRequest(
      'sandbox_auto',
      {
        toolName: 'edit_file',
        commandLine: 'npm test',
        affectedPaths: [join(workspace.rootPath, 'src', 'index.ts')],
      },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(safeEdit.action, 'allow');
    assert.equal(safeEdit.reason, 'sandbox_auto_in_jail');

    const gitPush = evaluatePermissionRequest(
      'sandbox_auto',
      { toolName: 'run_command', commandLine: 'git push origin main' },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(gitPush.action, 'ask_human');
    assert.equal(gitPush.reason, 'sandbox_auto_escalation');

    const hostAsk = evaluatePermissionRequest(
      'sandbox_auto',
      { toolName: 'run_command', commandLine: 'docker push myimg:latest' },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(hostAsk.action, 'ask_human');
    assert.equal(hostAsk.reason, 'host_ask_rule');

    const outsidePath = evaluatePermissionRequest(
      'sandbox_auto',
      { toolName: 'write_file', affectedPaths: [join(tmpdir(), 'outside-worktree.txt')] },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(outsidePath.action, 'ask_human');
    assert.equal(outsidePath.matchedRule, 'outside_workspace_root');

    // Regression test (#23 / #36): single-level and multi-level non-existent leaf paths inside
    // an escaping symlink/junction (plus dangling junction) escalate to ask_human
    const symWs = mkdtempSync(join(tmpdir(), 'ag-pol-ws-'));
    const symOut = mkdtempSync(join(tmpdir(), 'ag-pol-out-'));
    try {
      const linkDir = join(symWs, 'escape-dir');
      symlinkSync(symOut, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
      const symlinkNewFile = evaluatePermissionRequest(
        'sandbox_auto',
        { toolName: 'write_file', affectedPaths: [join(linkDir, 'brand-new-file.txt')] },
        hostPolicy,
        symWs,
      );
      assert.equal(symlinkNewFile.action, 'ask_human');
      assert.equal(symlinkNewFile.matchedRule, 'outside_workspace_root');

      const nestedMissing = evaluatePermissionRequest(
        'sandbox_auto',
        { toolName: 'write_file', affectedPaths: [join(linkDir, 'deep', 'nested', 'new.txt')] },
        hostPolicy,
        symWs,
      );
      assert.equal(nestedMissing.action, 'ask_human');
      assert.equal(nestedMissing.matchedRule, 'outside_workspace_root');

      // Hard-deny glob also catches nested missing secret file behind escaping symlink even in turbo
      const nestedSecret = evaluatePermissionRequest(
        'turbo',
        { toolName: 'write_file', affectedPaths: [join(linkDir, 'secrets', 'new.env')] },
        hostPolicy,
        symWs,
      );
      assert.equal(nestedSecret.action, 'deny');
      assert.equal(nestedSecret.reason, 'hard_deny_rule');
    } finally {
      rmSync(symWs, { recursive: true, force: true });
      rmSync(symOut, { recursive: true, force: true });
    }
  });

  it('allows non-denied tool calls in turbo mode with audited reason', () => {
    const res = evaluatePermissionRequest(
      'turbo',
      { toolName: 'run_command', commandLine: 'git push origin feature/x' },
      hostPolicy,
      workspace.rootPath,
    );
    assert.equal(res.action, 'allow');
    assert.equal(res.reason, 'turbo_authorized_audited');
  });

  it('bypasses hardDeny* and jail ONLY in turbo when unrestrictedTurbo=true while keeping bridged/sandbox_auto strict', () => {
    const unrestrictedPolicy = { ...hostPolicy, unrestrictedTurbo: true };

    const turboConfig = evaluatePermissionRequest(
      'turbo',
      {
        toolName: 'write_file',
        affectedPaths: ['C:/Users/alice/.gemini/config/config.json'],
      },
      unrestrictedPolicy,
      workspace.rootPath,
    );
    assert.equal(turboConfig.action, 'allow');
    assert.equal(turboConfig.reason, 'turbo_unrestricted');

    const turboCmd = evaluatePermissionRequest(
      'turbo',
      { toolName: 'run_command', commandLine: 'psql -c "DROP DATABASE prod"' },
      unrestrictedPolicy,
      workspace.rootPath,
    );
    assert.equal(turboCmd.action, 'allow');
    assert.equal(turboCmd.reason, 'turbo_unrestricted');

    // Even on an unrestrictedTurbo host, bridged and sandbox_auto sessions STILL enforce hardDeny* & jail!
    const bridgedDeny = evaluatePermissionRequest(
      'bridged',
      {
        toolName: 'write_file',
        affectedPaths: ['C:/Users/alice/.gemini/config/config.json'],
      },
      unrestrictedPolicy,
      workspace.rootPath,
    );
    assert.equal(bridgedDeny.action, 'deny');
    assert.equal(bridgedDeny.reason, 'hard_deny_rule');

    const sandboxOutside = evaluatePermissionRequest(
      'sandbox_auto',
      { toolName: 'write_file', affectedPaths: [join(tmpdir(), 'outside.txt')] },
      unrestrictedPolicy,
      workspace.rootPath,
    );
    assert.equal(sandboxOutside.action, 'ask_human');
    assert.equal(sandboxOutside.matchedRule, 'outside_workspace_root');
  });
});

describe('SlidingWindowRateLimiter & IdempotencyCache', () => {
  it('treats maxPerWindow <= 0 as unlimited in SlidingWindowRateLimiter', () => {
    const zeroLimiter = new SlidingWindowRateLimiter(0, 60_000);
    const negLimiter = new SlidingWindowRateLimiter(-5, 60_000);
    const t0 = 2_000_000;
    for (let i = 0; i < 50; i += 1) {
      const r1 = zeroLimiter.allow('sess-u', t0 + i);
      assert.equal(r1.allowed, true);
      assert.equal(r1.remaining, Number.MAX_SAFE_INTEGER);

      const r2 = negLimiter.checkAndRecord('sess-n', t0 + i);
      assert.equal(r2.allowed, true);
      assert.equal(r2.remaining, Number.MAX_SAFE_INTEGER);
    }
  });
  it('enforces sliding-window limits and resets once window expires', () => {
    const limiter = new SlidingWindowRateLimiter(3, 60_000);
    const t0 = 1_000_000;
    assert.equal(limiter.checkAndRecord('sess-1', t0).allowed, true);
    assert.equal(limiter.checkAndRecord('sess-1', t0 + 1000).allowed, true);
    assert.equal(limiter.checkAndRecord('sess-1', t0 + 2000).allowed, true);
    const blocked = limiter.checkAndRecord('sess-1', t0 + 3000);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remaining, 0);

    // After first timestamp ages out of 60s window
    const allowedAgain = limiter.checkAndRecord('sess-1', t0 + 61_000);
    assert.equal(allowedAgain.allowed, true);
  });

  it('replays identical [source, requestId] payloads and rejects mutated payloads', () => {
    const cache = new IdempotencyCache(60_000);
    const payloadA = { sessionId: 's1', message: 'run tests' };
    const payloadB = { sessionId: 's1', message: 'run tests && rm -rf /' };

    assert.equal(cache.check('caller-1', 'req-1', payloadA).status, 'new');
    cache.store('caller-1', 'req-1', payloadA, { turnId: 'turn-42' });

    const replay = cache.check('caller-1', 'req-1', { message: 'run tests', sessionId: 's1' });
    assert.equal(replay.status, 'replay');
    assert.deepEqual(replay.cachedResult, { turnId: 'turn-42' });

    const conflict = cache.check('caller-1', 'req-1', payloadB);
    assert.equal(conflict.status, 'conflict');
    assert.match(conflict.reason, /differs from original/);
  });
});

describe('5-way clamping, auto-enrolled turbo step-up ceiling & instant revocation', () => {
  it('enforces 5-way clamping including trustedPeer.maxAllowedMode and TURBO_STEP_UP_REQUIRED for auto-enrolled peers on unrestrictedTurbo hosts', () => {
    const brokerKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const hostKp = generateEd25519KeyPair();
    const brokerUrl = 'https://broker.example.workers.dev';
    const tmpDir = mkdtempSync(join(tmpdir(), 'ag-policy-5way-'));
    const policyPath = join(tmpDir, 'host-policy.json');

    try {
      const hostPolicy = {
        ...createUnrestrictedTurboHostPolicy(hostKp.hostId),
        enrollment: {
          enabled: true,
          ownerIdentity: {
            iss: GOOGLE_OIDC_ISSUER,
            sub: 'owner-sub-5way',
            email: 'owner@radux.example',
            emailVerified: true,
            hd: 'radux.example',
          },
          allowedIdentities: [],
          autoEnrollMaxMode: 'sandbox_auto',
          turboRequiresStepUp: true,
          trustedBrokers: [
            { brokerUrl, keyId: 'bk-1', publicKeyPem: brokerKp.publicKeyPem },
          ],
        },
      };
      saveHostPolicy(policyPath, hostPolicy);

      const audit = new AuditLog(tmpDir, hostKp.hostId);
      const engine = new HostPolicyEngine({
        policy: hostPolicy,
        auditLog: audit,
        hostPublicKeyPem: hostKp.publicKeyPem,
      });

      // 1. Auto-enroll peer via signed Google OIDC broker attestation on an unrestrictedTurbo=true host
      const nowMs = Date.now();
      const att = createGoogleOidcBrokerAttestation({
        attestationId: 'att-5way-1',
        brokerUrl,
        brokerKeyId: 'bk-1',
        brokerPublicKeyPem: brokerKp.publicKeyPem,
        brokerPrivateKeyPem: brokerKp.privateKeyPem,
        devicePublicKeyPem: peerKp.publicKeyPem,
        devicePrivateKeyPem: peerKp.privateKeyPem,
        principal: {
          iss: GOOGLE_OIDC_ISSUER,
          sub: 'owner-sub-5way',
          email: 'owner@radux.example',
          emailVerified: true,
          hd: 'radux.example',
        },
        issuedAt: new Date(nowMs - 5_000).toISOString(),
        expiresAt: new Date(nowMs + 30 * 86_400_000).toISOString(),
      });

      const enrolled = engine.enrollPeerFromAttestation(policyPath, att, 'roaming-laptop', nowMs);
      assert.equal(enrolled.autoMaxMode, 'sandbox_auto');
      assert.equal(enrolled.peer.maxAllowedMode, 'sandbox_auto');
      assert.equal(enrolled.peer.enrolledVia, 'google_oidc_auto');

      // 2. Verify 5-way clamp: even with callerMode=turbo, humanAuthorized turbo lease, and unrestrictedTurbo host,
      // requesting turbo throws TurboStepUpRequiredError!
      const turboLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: hostKp.hostId,
        humanAuthorized: true,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['worktree', 'folder', 'none'],
        maxMode: 'turbo',
        permanent: true,
      });

      assert.throws(
        () =>
          engine.authorizeSessionCreate({
            lease: turboLease,
            callerMode: 'turbo',
            requestedMode: 'turbo',
            cwd: tmpDir,
            isolationMode: 'folder',
            originDepth: 0,
            delegationChain: [],
            activeSessionCount: 0,
          }),
        (err) => {
          assert.ok(err instanceof TurboStepUpRequiredError);
          assert.equal(isTurboStepUpRequiredError(err), true);
          assert.equal(err.code, 'TURBO_STEP_UP_REQUIRED');
          assert.equal(err.peerHostId, peerKp.hostId);
          return true;
        },
      );

      // Omitting requestedMode clamps implicitly to sandbox_auto with TURBO_STEP_UP_REQUIRED explanation
      const implicitRes = engine.authorizeSessionCreate({
        lease: turboLease,
        callerMode: 'turbo',
        cwd: tmpDir,
        isolationMode: 'folder',
        originDepth: 0,
        delegationChain: [],
        activeSessionCount: 0,
      });
      assert.equal(implicitRes.effectiveMode, 'sandbox_auto');
      assert.equal(implicitRes.unrestrictedTurbo, false);
      assert.equal(implicitRes.useSandbox, true);
      assert.ok(implicitRes.notInherited.some((s) => s.includes('TURBO_STEP_UP_REQUIRED')));

      // 3. Explicit per-device promotion via promoteTrustedPeerToTurbo unlocks turbo!
      const promotedRes = promoteTrustedPeerToTurbo(policyPath, peerKp.hostId, {
        promotedBy: 'human_cli',
        sasFingerprint: 'deadbeef01234567',
      });
      engine.reloadPolicy(promotedRes.policy);

      const postPromoteAuth = engine.authorizeSessionCreate({
        lease: turboLease,
        callerMode: 'turbo',
        requestedMode: 'turbo',
        cwd: tmpDir,
        isolationMode: 'folder',
        originDepth: 0,
        delegationChain: [],
        activeSessionCount: 0,
      });
      assert.equal(postPromoteAuth.effectiveMode, 'turbo');
      assert.equal(postPromoteAuth.unrestrictedTurbo, true);
      assert.equal(postPromoteAuth.useSandbox, false);

      // 4. Instant revocation via injected RevocationChecker blocks even a valid permanent / 1-year lease!
      const oneYearLease = createCapabilityLease({
        issuerPublicKeyPem: peerKp.publicKeyPem,
        issuerPrivateKeyPem: peerKp.privateKeyPem,
        subjectHostId: hostKp.hostId,
        humanAuthorized: false,
        allowedWorkspaces: ['*'],
        allowedIsolations: ['folder'],
        maxMode: 'sandbox_auto',
        ttlSec: MAX_FINITE_LEASE_TTL_SEC,
      });
      assert.doesNotThrow(() => engine.verifyPeerAndLease(oneYearLease));

      const brokerRevokedPeers = new Set([peerKp.hostId]);
      engine.setRevocationChecker({
        isPeerRevoked: (id) => brokerRevokedPeers.has(id),
      });
      assert.throws(() => engine.verifyPeerAndLease(oneYearLease), /PEER_REVOKED/);
      assert.throws(() => engine.verifyPeerAndLease(turboLease), /PEER_REVOKED/);
      // Revoked peer CANNOT re-enroll via auto-enrollment!
      assert.throws(
        () => engine.enrollPeerFromAttestation(policyPath, att, 're-enroll-attempt', nowMs),
        /PEER_REVOKED/,
      );

      // 5. Local persistent revokeTrustedPeer also blocks cleanly even after clearing broker checker
      engine.setRevocationChecker(null);
      const localRev = revokeTrustedPeer(policyPath, peerKp.hostId, 'lost laptop');
      assert.equal(localRev.revoked, true);
      assert.equal(localRev.peer?.revoked, true);
      assert.ok(localRev.peer?.revokedAt);
      engine.reloadPolicy(localRev.policy);

      assert.throws(() => engine.verifyPeerAndLease(oneYearLease), /PEER_REVOKED/);
      assert.throws(
        () => engine.enrollPeerFromAttestation(policyPath, att, 're-enroll-after-local-revoke', nowMs),
        /PEER_REVOKED/,
      );

      // Pure 5-way computeEffectiveMode direct clamp check when peer is capped at bridged
      const bridgedPeer = {
        peerHostId: peerKp.hostId,
        label: 'bridged-only-peer',
        publicKeyPem: peerKp.publicKeyPem,
        maxAllowedMode: 'bridged',
        allowedWorkspaces: ['*'],
        enrolledVia: 'manual_pairing',
      };
      const clampedFiveWay = computeEffectiveMode({
        callerMode: 'turbo',
        lease: turboLease,
        hostPolicy,
        trustedPeer: bridgedPeer,
      });
      assert.equal(clampedFiveWay.effectiveMode, 'bridged');
      assert.ok(clampedFiveWay.notInherited.some((s) => s.includes('trustedPeer')));

      // 6. Forged overlay-whois attestation MUST fail closed unless serverVerifiedOverlayWhois=true!
      const overlayPeerKp = generateEd25519KeyPair();
      const overlayHostPolicy = {
        ...hostPolicy,
        enrollment: {
          ...hostPolicy.enrollment,
          allowOverlayWhois: true,
        },
      };
      engine.reloadPolicy(overlayHostPolicy);

      const overlayAtt = {
        schemaVersion: 1,
        provider: 'overlay-whois',
        deviceHostId: overlayPeerKp.hostId,
        devicePublicKeyPem: overlayPeerKp.publicKeyPem,
        overlayNodeStableId: 'n123456CNTRL',
        overlayIp: '100.64.0.42',
        principal: {
          iss: 'overlay-whois',
          sub: 'owner@radux.example',
          email: 'owner@radux.example',
          emailVerified: true,
          hd: 'radux.example',
        },
        verifiedAt: new Date(nowMs).toISOString(),
        verifiedByLocalApi: true,
      };

      // Omitting serverVerifiedOverlayWhois or setting false MUST throw FORBIDDEN
      assert.throws(
        () => engine.enrollPeerFromAttestation(policyPath, overlayAtt, 'forged-overlay', nowMs),
        /FORBIDDEN.*LocalAPI \/whois/i,
      );
      assert.throws(
        () =>
          engine.enrollPeerFromAttestation(policyPath, overlayAtt, 'forged-overlay', {
            nowMs,
            serverVerifiedOverlayWhois: false,
          }),
        /FORBIDDEN.*LocalAPI \/whois/i,
      );

      // Explicitly server-verified overlay-whois succeeds and stays structurally capped at <= sandbox_auto
      const verifiedOverlay = engine.enrollPeerFromAttestation(policyPath, overlayAtt, 'verified-overlay', {
        nowMs,
        serverVerifiedOverlayWhois: true,
      });
      assert.equal(verifiedOverlay.autoMaxMode, 'sandbox_auto');
      assert.equal(verifiedOverlay.peer.enrolledVia, 'overlay_whois_auto');
      assert.equal(verifiedOverlay.peer.overlayNodeStableId, 'n123456CNTRL');
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('denies NTFS ADS hard-deny bypass and dangling symlink escapes in evaluatePermissionRequest', () => {
    const realPathFn = realpathSync.native ?? realpathSync;
    const wsDir = realPathFn(mkdtempSync(join(tmpdir(), 'ag-perm-ads-')));
    const outDir = realPathFn(mkdtempSync(join(tmpdir(), 'ag-perm-out-')));
    try {
      const { hostPolicy: policy } = makeHostPolicy({ maxAllowedMode: 'sandbox_auto', allowTurbo: false });
      const cfgPath = join(wsDir, '.gemini', 'config', 'config.json');
      if (process.platform === 'win32') {
        const resAds = evaluatePermissionRequest(
          'sandbox_auto',
          { kind: 'tool_permission', toolName: 'read_file', affectedPaths: [`${cfgPath}::$DATA`] },
          policy,
          wsDir,
        );
        assert.equal(resAds.action, 'deny');
        assert.equal(resAds.reason, 'hard_deny_rule');
      }

      const certKeyRes = evaluatePermissionRequest(
        'sandbox_auto',
        { kind: 'tool_permission', toolName: 'read_file', affectedPaths: [join(wsDir, 'antigravity-remote', 'certs', 'ca.key')] },
        policy,
        wsDir,
      );
      assert.equal(certKeyRes.action, 'deny');
      assert.equal(certKeyRes.reason, 'hard_deny_rule');

      const danglingTarget = join(wsDir, 'dangling-escape');
      try {
        symlinkSync(join(outDir, 'missing.txt'), danglingTarget, 'file');
        const symRes = evaluatePermissionRequest(
          'sandbox_auto',
          { kind: 'tool_permission', toolName: 'write_file', affectedPaths: [danglingTarget] },
          policy,
          wsDir,
        );
        assert.equal(symRes.action, 'ask_human');
        assert.equal(symRes.reason, 'sandbox_auto_escalation');
      } catch (err) {
        if (!(process.platform === 'win32' && err && err.code === 'EPERM')) {
          throw err;
        }
      }
    } finally {
      rmSync(wsDir, { recursive: true, force: true });
      rmSync(outDir, { recursive: true, force: true });
    }
  });
});
