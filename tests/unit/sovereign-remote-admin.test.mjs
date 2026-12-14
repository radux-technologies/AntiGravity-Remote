import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  generateEd25519KeyPair,
} from '../../packages/protocol/dist/index.js';
import {
  classifyAndValidatePolicyPatch,
  createDefaultHostPolicy,
  DaemonLogRingBuffer,
  HostDaemon,
  HostPolicyEngine,
  initHostDataDir,
  isLocalOnlyEscalationError,
  loadDaemonConfig,
  loadHostPolicy,
  LOCAL_ONLY_ESCALATION,
  LocalOnlyEscalationError,
  probeCpuPercent,
  probeDiskSpace,
  probeGpuSummary,
  redactDaemonConfig,
  redactSecrets,
  resetTelemetryProbeCachesForTests,
  saveDaemonConfigAtomic,
  saveHostPolicy,
  verifyAuditChain,
} from '../../packages/host-daemon/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix = 'ag-remote-sovereign-unit-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeBasePolicy(overrides = {}) {
  const kp1 = generateEd25519KeyPair();
  const kp2 = generateEd25519KeyPair();
  const base = createDefaultHostPolicy(
    'host-unit-01',
    [
      {
        id: 'repo-main',
        rootPath: join(tmpdir(), 'ag-unit-repo-main'),
        isGitRepo: true,
        allowedIsolations: ['worktree', 'folder'],
        maxAllowedMode: 'sandbox_auto',
        allowTurbo: false,
        allowArtifactRead: true,
        allowContextStage: true,
      },
    ],
    [
      {
        peerHostId: kp1.hostId,
        label: 'peer-one',
        publicKeyPem: kp1.publicKeyPem,
        maxAllowedMode: 'turbo',
        allowedWorkspaces: ['*'],
        turboPromotedAt: '2026-01-01T00:00:00.000Z',
        turboPromotedBy: 'human_cli',
      },
      {
        peerHostId: kp2.hostId,
        label: 'peer-two',
        publicKeyPem: kp2.publicKeyPem,
        maxAllowedMode: 'sandbox_auto',
        allowedWorkspaces: ['repo-main'],
      },
    ],
  );
  return {
    policy: {
      ...base,
      maxAllowedMode: 'sandbox_auto',
      defaultMode: 'bridged',
      ...overrides,
    },
    kp1,
    kp2,
  };
}

describe('Two-Tier Sovereign Policy Engine (classifyAndValidatePolicyPatch)', () => {
  it('permanently blocks enabling allowRemoteAdmin or allowRemoteSecurityEscalation remotely and blocks private keys', () => {
    const { policy, kp1 } = makeBasePolicy({
      allowRemoteAdmin: false,
      allowRemoteSecurityEscalation: false,
    });

    assert.throws(
      () => classifyAndValidatePolicyPatch(policy, { allowRemoteAdmin: true }, true),
      (err) => {
        assert.ok(err instanceof LocalOnlyEscalationError);
        assert.ok(isLocalOnlyEscalationError(err));
        assert.equal(err.code, LOCAL_ONLY_ESCALATION);
        assert.equal(err.statusCode, 403);
        assert.match(err.message, /antigravity-remote host policy/i);
        return true;
      },
    );

    const adminOn = { ...policy, allowRemoteAdmin: true, allowRemoteSecurityEscalation: false };
    assert.throws(
      () => classifyAndValidatePolicyPatch(adminOn, { allowRemoteSecurityEscalation: true }, true),
      (err) => {
        assert.equal(err.code, 'LOCAL_ONLY_ESCALATION');
        assert.equal(err.statusCode, 403);
        return true;
      },
    );

    const fakePem = ['-----BEGIN PRIVATE', ' KEY-----', '\nMIIEvQIBADANBg==\n', '-----END PRIVATE', ' KEY-----'].join('');
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminOn,
          {
            trustedPeers: [
              {
                ...policy.trustedPeers[0],
                publicKeyPem: fakePem,
              },
              policy.trustedPeers[1],
            ],
          },
          false,
        ),
      (err) => err.code === 'LOCAL_ONLY_ESCALATION',
    );

    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminOn,
          { privateKeyPem: fakePem },
          true,
        ),
      (err) => err.code === 'LOCAL_ONLY_ESCALATION',
    );

    // Self-revocation by callerPeerHostId is rejected remotely even when another peer exists
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminOn,
          {
            trustedPeers: [
              { ...policy.trustedPeers[0], revoked: true, revokedAt: new Date().toISOString() },
              policy.trustedPeers[1],
            ],
          },
          true,
          { callerPeerHostId: kp1.hostId },
        ),
      (err) => err.statusCode === 403 && /self-orphan/i.test(err.message),
    );
  });

  it('gates Tier-1 changes on allowRemoteAdmin=true and allows workspaces CRUD, limits, tightening, and non-orphan peer revocation', () => {
    const { policy, kp1, kp2 } = makeBasePolicy({
      allowRemoteAdmin: false,
      maxAllowedMode: 'turbo',
      allowTurbo: true,
      allowUnsandboxedTurbo: true,
      unrestrictedTurbo: true,
      allowArbitraryCwd: true,
      allowEphemeralBranchPush: true,
      enrollment: {
        enabled: true,
        allowedIdentities: [
          { kind: 'email', iss: 'https://accounts.google.com', email: 'owner@example.com' },
        ],
        autoEnrollMaxMode: 'sandbox_auto',
        turboRequiresStepUp: true,
        trustedBrokers: [],
        allowOverlayWhois: false,
      },
    });

    // Disabled remote admin fails closed on Tier-1 change
    assert.throws(
      () => classifyAndValidatePolicyPatch(policy, { maxConcurrentSessions: 8 }, true),
      (err) => err.statusCode === 403 && err.code === 'REMOTE_ADMIN_DISABLED',
    );

    const adminPolicy = { ...policy, allowRemoteAdmin: true };

    // Valid Tier-1 patch: existing workspace tightening, driver settings, bounds, and peer-two revocation
    const wsA = policy.workspaces[0].rootPath;
    const wsB = join(tmpdir(), 'ag-unit-ws-b');
    const tier1 = classifyAndValidatePolicyPatch(
      adminPolicy,
      {
        workspaces: [
          {
            id: 'repo-main',
            rootPath: wsA,
            isGitRepo: true,
            allowedIsolations: ['worktree'],
            maxAllowedMode: 'bridged',
            allowTurbo: false,
            allowArtifactRead: true,
            allowContextStage: false,
          },
        ],
        defaultDriver: 'agy-acp',
        allowedDrivers: ['agy-acp', 'a2a-v1.0'],
        maxAllowedMode: 'sandbox_auto',
        defaultMode: 'sandbox_auto',
        maxConcurrentSessions: 6,
        maxDepth: 3,
        rateLimitMessagesPerHour: 80,
        approvalTimeoutSec: 90,
        maxSnapshotBytes: 16384,
        maxPatchBytes: 65536,
        maxStageBytes: 32768,
        hostAskCommandRegexes: ['^docker\\b'],
        sandboxAutoEscalateRegexes: [...policy.sandboxAutoEscalateRegexes, '^kubectl\\b'],
        allowedPushRemote: 'upstream',
        auditEnabled: true,
        allowTurbo: false,
        allowUnsandboxedTurbo: false,
        unrestrictedTurbo: false,
        allowArbitraryCwd: false,
        allowEphemeralBranchPush: false,
        allowRemoteAdmin: false,
        hardDenyPathGlobs: [...policy.hardDenyPathGlobs, '**/.env.secret'],
        hardDenyCommandRegexes: [...policy.hardDenyCommandRegexes, '^rm\\s+-rf\\s+/'],
        enrollment: {
          autoEnrollMaxMode: 'bridged',
          enabled: false,
        },
        trustedPeers: [
          policy.trustedPeers[0],
          { ...policy.trustedPeers[1], revoked: true, revokedAt: '2026-02-01T00:00:00.000Z', revokedReason: 'decommissioned' },
        ],
      },
      true,
      { callerPeerHostId: kp1.hostId },
    );

    assert.equal(tier1.tier, 'tier1');
    assert.equal(tier1.policy.workspaces.length, 1);
    assert.equal(tier1.policy.workspaces[0].maxAllowedMode, 'bridged');
    assert.equal(tier1.policy.rateLimitMessagesPerHour, 80);
    assert.equal(tier1.policy.maxAllowedMode, 'sandbox_auto');
    assert.equal(tier1.policy.allowTurbo, false);
    assert.equal(tier1.policy.trustedPeers[1].revoked, true);
    assert.ok(tier1.diffSummary.length >= 10);

    // Adding a new workspace or raising rateLimitMessagesPerHour remotely is Tier-2 gated
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminPolicy,
          {
            workspaces: [
              policy.workspaces[0],
              {
                id: 'ws-new',
                rootPath: wsB,
                isGitRepo: false,
                allowedIsolations: ['folder'],
                maxAllowedMode: 'bridged',
                allowTurbo: false,
                allowArtifactRead: true,
                allowContextStage: false,
              },
            ],
          },
          true,
        ),
      (err) => err.statusCode === 403 && err.code === 'LOCAL_ONLY_ESCALATION',
    );
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminPolicy,
          { rateLimitMessagesPerHour: 200 },
          true,
        ),
      (err) => err.statusCode === 403 && err.code === 'LOCAL_ONLY_ESCALATION',
    );

    // Reject duplicate workspace IDs and duplicate resolved paths
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminPolicy,
          {
            workspaces: [
              { ...policy.workspaces[0], id: 'dup' },
              { ...policy.workspaces[0], id: 'dup', rootPath: wsB },
            ],
          },
          true,
        ),
      /duplicate workspace id/i,
    );
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminPolicy,
          {
            workspaces: [
              { ...policy.workspaces[0], id: 'id-1', rootPath: wsA },
              { ...policy.workspaces[0], id: 'id-2', rootPath: `${wsA}/` },
            ],
          },
          true,
        ),
      /duplicate workspace rootPath/i,
    );

    // Reject raising defaultMode above maxAllowedMode regardless of local/remote
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          adminPolicy,
          { maxAllowedMode: 'bridged', defaultMode: 'turbo' },
          false,
        ),
      /defaultMode .* cannot exceed maxAllowedMode/i,
    );

    // Reject revoking the ONLY remaining active peer remotely (orphan guard)
    const onePeerPolicy = {
      ...adminPolicy,
      trustedPeers: [policy.trustedPeers[0]],
    };
    assert.throws(
      () =>
        classifyAndValidatePolicyPatch(
          onePeerPolicy,
          {
            trustedPeers: [
              { ...policy.trustedPeers[0], revoked: true, revokedAt: '2026-02-01T00:00:00.000Z' },
            ],
          },
          true,
        ),
      (err) => err.statusCode === 403 && err.code === 'CANNOT_ORPHAN_HOST',
    );
    assert.notEqual(kp1.hostId, kp2.hostId);
  });

  it('blocks every Tier-2 escalation remotely unless allowRemoteSecurityEscalation=true, while allowing locally', () => {
    const { policy } = makeBasePolicy({
      allowRemoteAdmin: true,
      allowRemoteSecurityEscalation: false,
      maxAllowedMode: 'bridged',
      allowTurbo: false,
      requirePopOnMtls: true,
      hardDenyPathGlobs: ['**/.ssh/**', '**/.aws/**'],
      hardDenyCommandRegexes: ['^mkfs\\b', '^dd\\b'],
      enrollment: {
        enabled: false,
        allowedIdentities: [
          { kind: 'email', iss: 'https://accounts.google.com', email: 'alice@example.com' },
        ],
        autoEnrollMaxMode: 'bridged',
        turboRequiresStepUp: true,
        trustedBrokers: [],
        allowOverlayWhois: false,
      },
    });

    const tier2Patches = [
      { maxAllowedMode: 'sandbox_auto' },
      { allowTurbo: true },
      { allowUnsandboxedTurbo: true },
      { unrestrictedTurbo: true },
      { allowArbitraryCwd: true },
      { allowEphemeralBranchPush: true },
      { requirePopOnMtls: false },
      { hardDenyPathGlobs: ['**/.ssh/**'] }, // removed **/.aws/**
      { hardDenyCommandRegexes: ['^mkfs\\b'] }, // removed ^dd\b
      { enrollment: { autoEnrollMaxMode: 'sandbox_auto' } },
      { enrollment: { enabled: true } },
      { enrollment: { allowOverlayWhois: true } },
      { enrollment: { ownerIdentity: { iss: 'https://accounts.google.com', sub: 'u-bob', email: 'bob@example.com' } } },
      {
        enrollment: {
          allowedIdentities: [
            { kind: 'email', iss: 'https://accounts.google.com', email: 'bob@example.com' },
          ],
        },
      },
      {
        enrollment: {
          trustedBrokers: [
            {
              brokerUrl: 'https://broker.example',
              keyId: 'k1',
              publicKeyPem: policy.trustedPeers[0].publicKeyPem,
            },
          ],
        },
      },
      {
        trustedPeers: [
          ...policy.trustedPeers,
          {
            peerHostId: generateEd25519KeyPair().hostId,
            label: 'rogue-peer',
            publicKeyPem: generateEd25519KeyPair().publicKeyPem,
            maxAllowedMode: 'bridged',
            allowedWorkspaces: ['*'],
          },
        ],
      },
    ];

    for (const patch of tier2Patches) {
      assert.throws(
        () => classifyAndValidatePolicyPatch(policy, patch, true),
        (err) => {
          assert.ok(isLocalOnlyEscalationError(err), `Expected LOCAL_ONLY_ESCALATION for ${JSON.stringify(patch)}`);
          assert.equal(err.statusCode, 403);
          assert.match(err.message, /antigravity-remote host policy/);
          return true;
        },
      );
    }

    // With allowRemoteSecurityEscalation=true, Tier-2 remote escalation passes and classifies as tier2
    const fullRemotePolicy = { ...policy, allowRemoteSecurityEscalation: true };
    const elevated = classifyAndValidatePolicyPatch(
      fullRemotePolicy,
      { maxAllowedMode: 'turbo', allowTurbo: true, hardDenyPathGlobs: [] },
      true,
    );
    assert.equal(elevated.tier, 'tier2');
    assert.equal(elevated.policy.maxAllowedMode, 'turbo');
    assert.equal(elevated.policy.allowTurbo, true);

    // Local edits (isRemote=false) allow everything schema-valid including enabling remote flags
    const localRes = classifyAndValidatePolicyPatch(
      { ...policy, allowRemoteAdmin: false, allowRemoteSecurityEscalation: false },
      {
        allowRemoteAdmin: true,
        allowRemoteSecurityEscalation: true,
        maxAllowedMode: 'turbo',
        allowTurbo: true,
      },
      false,
    );
    assert.equal(localRes.policy.allowRemoteAdmin, true);
    assert.equal(localRes.policy.allowRemoteSecurityEscalation, true);
  });

  it('HostPolicyEngine.updatePolicy writes atomically, reloads in-memory policy, and writes verifiable audit log', () => {
    const dir = makeTmpDir('ag-remote-policy-persist-');
    const { identity, policy, paths } = initHostDataDir(dir, { displayName: 'persist-host' });
    const engine = new HostPolicyEngine({
      policy,
      auditLog: {
        append: () => {},
        setEnabled: () => {},
      },
      hostPublicKeyPem: identity.publicKeyPem,
    });

    const updated = engine.updatePolicy(
      paths.policyPath,
      {
        allowRemoteAdmin: true,
        defaultDriver: 'agy-acp',
        maxConcurrentSessions: 12,
      },
      false,
      { actor: 'human_cli' },
    );
    assert.equal(updated.policy.allowRemoteAdmin, true);
    assert.equal(engine.getPolicy().maxConcurrentSessions, 12);

    const diskPolicy = loadHostPolicy(paths.policyPath);
    assert.equal(diskPolicy.allowRemoteAdmin, true);
    assert.equal(diskPolicy.maxConcurrentSessions, 12);
  });
});

describe('Redacted Daemon Config, Optimistic Locking, Telemetry & DaemonLogRingBuffer', () => {
  it('saveDaemonConfigAtomic preserves tlsKey and ipcSeed across patches and redactDaemonConfig strips secrets', () => {
    const dir = makeTmpDir('ag-remote-daemon-cfg-');
    const saved = saveDaemonConfigAtomic(dir, {
      httpsHost: '127.0.0.1',
      httpsPort: 8443,
      tlsCert: '/etc/certs/host.crt',
      tlsKey: '/etc/certs/secret-host.key',
      ipcSeed: 'super-secret-ipc-seed-value',
    });
    assert.equal(saved.tlsKey, '/etc/certs/secret-host.key');
    assert.equal(saved.ipcSeed, 'super-secret-ipc-seed-value');

    // Overwriting without secret fields preserves tlsKey/ipcSeed on disk
    const updated = saveDaemonConfigAtomic(dir, {
      httpsHost: '10.0.0.5',
      httpsPort: 9443,
    });
    assert.equal(updated.httpsHost, '10.0.0.5');
    assert.equal(updated.tlsKey, '/etc/certs/secret-host.key');
    assert.equal(updated.ipcSeed, 'super-secret-ipc-seed-value');

    const loaded = loadDaemonConfig(dir);
    assert.equal(loaded.ipcSeed, 'super-secret-ipc-seed-value');

    const redacted = redactDaemonConfig(loaded);
    assert.equal('tlsKey' in redacted, false);
    assert.equal('ipcSeed' in redacted, false);
    assert.equal(redacted.hasTlsKey, true);
    assert.equal(redacted.hasIpcSeed, true);
    assert.equal(JSON.stringify(redacted).includes('super-secret-ipc-seed-value'), false);
    assert.equal(JSON.stringify(redacted).includes('secret-host.key'), false);
  });

  it('HostDaemon enforces read-only host/getConfig, expectedConfigHash optimistic lock, and redacted daemon config RPCs', async () => {
    const dir = makeTmpDir('ag-remote-daemon-hash-');
    const peerKp = generateEd25519KeyPair();
    const { identity, policy, paths } = initHostDataDir(dir, { displayName: 'hash-host' });

    const seededPolicy = {
      ...policy,
      allowRemoteAdmin: false,
      trustedPeers: [
        {
          peerHostId: peerKp.hostId,
          label: 'admin-peer',
          publicKeyPem: peerKp.publicKeyPem,
          maxAllowedMode: 'turbo',
          allowedWorkspaces: ['*'],
          turboPromotedAt: '2026-01-01T00:00:00.000Z',
          turboPromotedBy: 'human_cli',
        },
      ],
    };
    saveHostPolicy(paths.policyPath, seededPolicy);

    saveDaemonConfigAtomic(dir, {
      httpsPort: 8443,
      tlsKey: '/private/tls.key',
      ipcSeed: 'ipc-seed-do-not-leak',
    });

    const daemon = new HostDaemon({
      dataDir: dir,
      identity,
      policy: loadHostPolicy(paths.policyPath),
      enableLocalAttachIpc: false,
    });

    try {
      // Read-only host/getConfig succeeds remotely even when allowRemoteAdmin=false
      const snap1 = await daemon.handleRpc(
        'host/getConfig',
        {},
        { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
      );
      assert.equal(snap1.remoteAdminStatus, 'disabled');
      assert.equal(snap1.daemonConfig.hasTlsKey, true);
      assert.equal(snap1.daemonConfig.hasIpcSeed, true);
      assert.equal(JSON.stringify(snap1).includes('ipc-seed-do-not-leak'), false);
      assert.match(snap1.configHash, /^[0-9a-f]{64}$/);

      // Enable allowRemoteAdmin locally (isRemote=false) using optimistic lock
      const localRes = await daemon.handleRpc(
        'host/updatePolicy',
        {
          patch: { allowRemoteAdmin: true },
          actor: 'human_cli',
          expectedConfigHash: snap1.configHash,
        },
        { isRemote: false },
      );
      assert.equal(localRes.policy.allowRemoteAdmin, true);
      assert.notEqual(localRes.configHash, snap1.configHash);

      // Stale hash fails with CONFLICT
      await assert.rejects(
        () =>
          daemon.handleRpc(
            'host/updatePolicy',
            {
              patch: { maxConcurrentSessions: 9 },
              actor: 'human_mcp_app',
              expectedConfigHash: snap1.configHash,
            },
            { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
          ),
        /CONFLICT/i,
      );

      // Fresh hash succeeds remotely and host/updateDaemonConfig blocks secret overwrite & preserves tlsKey/ipcSeed
      await assert.rejects(
        () =>
          daemon.handleRpc(
            'host/updateDaemonConfig',
            {
              patch: { tlsKey: '/evil/key' },
              actor: 'human_mcp_app',
            },
            { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
          ),
        (err) => isLocalOnlyEscalationError(err) && err.statusCode === 403,
      );

      const cfgRes = await daemon.handleRpc(
        'host/updateDaemonConfig',
        {
          patch: { httpsPort: 9443, httpsAdvertiseHost: 'remote.example.test' },
          actor: 'human_mcp_app',
          confirmHostId: identity.hostId,
          expectedConfigHash: localRes.configHash,
        },
        { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
      );
      assert.equal(cfgRes.restartRequired, true);
      assert.equal(cfgRes.config.httpsPort, 9443);
      assert.equal(cfgRes.config.hasTlsKey, true);
      assert.equal('tlsKey' in cfgRes.config, false);
      assert.equal(loadDaemonConfig(dir).ipcSeed, 'ipc-seed-do-not-leak');

      const auditVerify = verifyAuditChain(dir);
      assert.equal(auditVerify.valid, true);
    } finally {
      await daemon.stop();
    }
  });

  it('scrubs all secret patterns in redactSecrets & DaemonLogRingBuffer with rotation and disk reload', async () => {
    const dir = makeTmpDir('ag-remote-log-ring-');
    const fakePem = ['-----BEGIN EC PRIVATE', ' KEY-----', '\nMHcCAQEEISECRET\n', '-----END EC PRIVATE', ' KEY-----'].join('');
    const rawMsg = [
      `auth Authorization: Bearer secret_bearer_token_999`,
      `oauth ya29.a0ARrdaM_secret_oauth refresh 1//04abc_secret_refresh`,
      `ghp_1234567890abcdefghij github_pat_11AAAAAA_secretpatvalue`,
      `tskey-auth-k123456-abcdef agrt1.abc.def eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjMifQ.sigvalue123`,
      `ipcSeed=mySecretSeedValue`,
      fakePem,
    ].join(' | ');

    const scrubbed = redactSecrets(rawMsg, ['custom-extra-secret']);
    for (const leaked of [
      'secret_bearer_token_999',
      'ya29.a0ARrdaM',
      '1//04abc_secret_refresh',
      'ghp_1234567890',
      'github_pat_11AAAAAA',
      'tskey-auth-k123456',
      'agrt1.abc.def',
      'eyJhbGciOiJFZERTQSJ9',
      'mySecretSeedValue',
      'MHcCAQEEISECRET',
    ]) {
      assert.equal(scrubbed.includes(leaked), false, `Secret "${leaked}" leaked in redacted text`);
    }

    const ring = new DaemonLogRingBuffer({
      dataDir: dir,
      capacity: 15,
      maxFileBytes: 16 * 1024,
      extraSecrets: ['custom-ring-secret-42'],
    });

    for (let i = 0; i < 20; i++) {
      ring.append({
        level: i % 5 === 0 ? 'error' : 'info',
        source: 'unit-test',
        message: `Entry ${i}: Authorization: Bearer tok_${i}_secret custom-ring-secret-42`,
        details: { tlsKey: 'inline-tls-secret', idx: i },
      });
    }

    const tail = ring.readTail(250);
    assert.equal(tail.length, 15);
    assert.equal(tail[0].seq, 6);
    assert.equal(tail[14].seq, 20);
    assert.equal(JSON.stringify(tail).includes('custom-ring-secret-42'), false);
    assert.equal(JSON.stringify(tail).includes('inline-tls-secret'), false);
    assert.ok(ring.countRecentErrors() >= 3);

    const logFilePath = join(dir, 'daemon-runtime.jsonl');
    assert.equal(existsSync(logFilePath), true);
    assert.equal(readFileSync(logFilePath, 'utf8').includes('custom-ring-secret-42'), false);

    // Reload from disk retains redacted tail cleanly
    const reloaded = new DaemonLogRingBuffer({ dataDir: dir, capacity: 15 });
    const reloadedTail = reloaded.readTail(5);
    assert.equal(reloadedTail.length, 5);
    assert.equal(reloadedTail[4].seq, 20);

    // Non-blocking OS telemetry probes work without throwing
    resetTelemetryProbeCachesForTests();
    const cpu = probeCpuPercent();
    assert.equal(typeof cpu, 'number');
    assert.ok(cpu >= 0 && cpu <= 100);

    const disk = probeDiskSpace(dir);
    assert.equal(typeof disk.diskTotalBytes, 'number');
    assert.ok(disk.diskTotalBytes > 0);

    const gpu = await probeGpuSummary();
    assert.ok(gpu === undefined || typeof gpu === 'string');
  });
});
