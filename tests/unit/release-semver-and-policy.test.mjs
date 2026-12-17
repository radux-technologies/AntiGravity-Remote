import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  checkVersionParity,
  classifyConventionalCommits,
  compareSemver as compareBumpSemver,
  computeNextStableVersion,
  parseSemver as parseBumpSemver,
} from '../../scripts/bump-version.mjs';
import {
  generateEd25519KeyPair,
  signApprovalDecision,
  signHostCard,
  verifyApprovalDecision,
  verifyHostCard,
} from '../../packages/protocol/dist/index.js';
import {
  assertHostDaemonHumanPrivilege,
  classifyAndValidatePolicyPatch,
  createDefaultHostPolicy,
  HostDaemonHumanPrivilegeError,
} from '../../packages/host-daemon/dist/index.js';
import {
  LocalHubStore,
  runFleetUpgrade,
  UpdateEngine,
} from '../../packages/local-hub/dist/index.js';
import {
  assertHumanCliPrivilege,
  HumanPrivilegeError,
} from '../../packages/cli/dist/index.js';

const tempDirs = [];
function makeTempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const d of tempDirs) {
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
  }
});

describe('SemVer 2.0 Bump Engine & Single-Stream Stable Strategy', () => {
  it('parses, compares, and computes Stable SemVer versions from Conventional Commits', () => {
    assert.deepEqual(parseBumpSemver('v3.3.0-canary.12'), {
      major: 3,
      minor: 3,
      patch: 0,
      prerelease: ['canary', '12'],
      prereleaseRaw: 'canary.12',
      normalized: '3.3.0-canary.12',
      core: '3.3.0',
      isPrerelease: true,
    });

    assert.equal(compareBumpSemver('3.3.0-canary.1', '3.3.0-canary.2'), -1);
    assert.equal(compareBumpSemver('3.3.0-canary.2', '3.3.0-canary.10'), -1);
    assert.equal(compareBumpSemver('3.3.0-canary.10', '3.3.0'), -1);
    assert.equal(compareBumpSemver('3.3.0', '3.3.0'), 0);

    assert.equal(classifyConventionalCommits(['fix: patch bug']), 'patch');
    assert.equal(classifyConventionalCommits(['feat(ui): add status badge', 'fix: typo']), 'minor');
    assert.equal(classifyConventionalCommits(['feat!: break wire format']), 'major');
    assert.equal(
      classifyConventionalCommits(['chore: cleanup\n\nBREAKING CHANGE: drop legacy key']),
      'major',
    );
    assert.equal(classifyConventionalCommits([]), 'patch');

    // Prerelease -> Stable promotion & Stable -> Stable bump
    assert.equal(
      computeNextStableVersion({ currentVersion: '4.0.0-canary.6', commitMessages: ['fix: polish'] })
        .version,
      '4.0.0',
    );
    assert.equal(
      computeNextStableVersion({ currentVersion: '4.0.0', commitMessages: ['feat: feature'] })
        .version,
      '4.1.0',
    );
    assert.equal(
      computeNextStableVersion({ currentVersion: '4.0.0', commitMessages: ['fix: bug'] }).version,
      '4.0.1',
    );
    assert.equal(
      computeNextStableVersion({ currentVersion: '4.0.0', commitMessages: ['feat!: break'] }).version,
      '5.0.0',
    );
    assert.equal(
      computeNextStableVersion({ currentVersion: '4.0.0', explicitBump: 'minor' }).version,
      '4.1.0',
    );
  });

  it('reports clean repository-wide version parity', () => {
    const parity = checkVersionParity();
    assert.equal(
      parity.ok,
      true,
      `Version parity mismatches detected: ${JSON.stringify(parity.mismatches)}`,
    );
  });
});

describe('UpdateEngine Stable-Only Channel, Configurable Polling, Legacy Read Tolerance & ETag 304', () => {
  it('coerces legacy prerelease/canary -> stable, ignores prereleases, strips legacy config keys, and honors HTTP 304', async () => {
    const dir = makeTempDir('ag-upd-etag-');
    // Seed legacy configs containing removed canary fields to prove strict-Zod read tolerance
    writeFileSync(
      join(dir, 'update-config.json'),
      JSON.stringify({
        repo: 'radux-technologies/AntiGravity-Remote',
        channel: 'canary',
        autoCheck: true,
        autoApply: true,
        checkIntervalMinutes: 15,
        autoRolloutFleet: true,
        canaryHostId: 'd52f1860f737f43c',
      }),
      'utf8',
    );
    writeFileSync(
      join(dir, 'hub-config.json'),
      JSON.stringify({
        brokerUrlsByChannel: {
          canary: 'https://ag-remote-broker-canary.example.run.app',
          stable: 'https://ag-remote-broker.example.run.app',
        },
        agentControlPolicy: 'standard',
      }),
      'utf8',
    );

    const store = new LocalHubStore(dir);
    const loadedHubCfg = store.loadHubConfig();
    assert.equal(loadedHubCfg.defaultBrokerUrl, 'https://ag-remote-broker.example.run.app');
    assert.equal('brokerUrlsByChannel' in loadedHubCfg, false);

    // Legacy signed HostCard with updateChannel: 'canary' must still pass Ed25519 verification
    const kp = generateEd25519KeyPair();
    const legacyCard = signHostCard(
      {
        schemaVersion: 1,
        hostId: kp.hostId,
        displayName: 'LegacyPeer',
        publicKeyPem: kp.publicKeyPem,
        daemonVersion: '4.0.0-canary.6',
        resources: { platform: 'win32', arch: 'x64', cpuCount: 4, memoryBytes: 8e9, freeMemoryBytes: 4e9 },
        drivers: [],
        transports: [{ kind: 'https-mtls', endpoint: 'https://legacy.example:8443' }],
        workspaces: [],
        maxAllowedMode: 'bridged',
        defaultMode: 'bridged',
        activeSessions: 0,
        pendingCreations: 0,
        updateChannel: 'canary',
        issuedAt: '2026-12-17T00:00:00.000Z',
      },
      kp.privateKeyPem,
    );
    assert.equal(verifyHostCard(legacyCard, kp.publicKeyPem).valid, true);

    let nowMs = Date.parse('2026-12-15T12:00:00Z');
    const seenIfNoneMatch = [];

    const mockReleases = [
      {
        tag_name: 'v4.1.0-canary.2',
        name: 'v4.1.0-canary.2',
        draft: false,
        prerelease: true,
        published_at: '2026-12-15T11:30:00Z',
        html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v4.1.0-canary.2',
        assets: [],
      },
      {
        tag_name: 'v4.0.0',
        name: 'v4.0.0',
        draft: false,
        prerelease: false,
        published_at: '2026-12-14T11:30:00Z',
        html_url: 'https://github.com/radux-technologies/AntiGravity-Remote/releases/tag/v4.0.0',
        assets: [],
      },
    ];

    const engine = new UpdateEngine({
      store,
      currentVersion: '4.0.0-canary.6',
      nowMs: () => nowMs,
      env: {},
      execFileImpl: async () => ({ ok: false, exitCode: 1, stdout: '', stderr: '', notFound: true }),
      fetchImpl: async (_url, init) => {
        const hdrs = init?.headers ?? {};
        const inm = hdrs['If-None-Match'] ?? hdrs['if-none-match'] ?? null;
        seenIfNoneMatch.push(inm);
        if (inm === 'W/"etag-stable-1"') {
          return new Response(null, { status: 304 });
        }
        return new Response(JSON.stringify(mockReleases), {
          status: 200,
          headers: { etag: 'W/"etag-stable-1"', 'content-type': 'application/json' },
        });
      },
    });

    // Loaded legacy config coerced to stable, preserved checkIntervalMinutes=15, stripped canaryHostId
    const initial = engine.getUpdateStatus();
    assert.equal(initial.config.channel, 'stable');
    assert.equal(initial.config.checkIntervalMinutes, 15);
    assert.equal('canaryHostId' in initial.config, false);

    // Legacy 'prerelease' input also normalizes cleanly to 'stable'
    const cfgSnap = engine.setConfig({
      channel: 'prerelease',
      autoApply: true,
      autoRolloutFleet: true,
    });
    assert.equal(cfgSnap.config.channel, 'stable');
    assert.equal(cfgSnap.config.checkIntervalMinutes, 15);
    assert.equal(cfgSnap.config.autoRolloutFleet, true);

    // First check gets 200, skips v4.1.0-canary.2 prerelease, picks v4.0.0, stores ETag
    const first = await engine.checkUpdates({ force: true });
    assert.equal(first.latestVersion, '4.0.0');
    assert.equal(first.updateAvailable, true);
    assert.equal(seenIfNoneMatch.length, 1);
    assert.equal(seenIfNoneMatch[0], null);

    // Within 15m TTL: cached without network call
    nowMs += 10 * 60 * 1000;
    await engine.checkUpdates({ force: false });
    assert.equal(seenIfNoneMatch.length, 1);

    // After 15m TTL: sends If-None-Match and preserves latestRelease on HTTP 304
    nowMs += 6 * 60 * 1000;
    const second = await engine.checkUpdates({ force: false });
    assert.equal(seenIfNoneMatch.length, 2);
    assert.equal(seenIfNoneMatch[1], 'W/"etag-stable-1"');
    assert.equal(second.latestVersion, '4.0.0');
    assert.equal(second.updateAvailable, true);
    assert.equal(second.lastError, undefined);
  });
});

describe('4-Tier agentControlPolicy Across CLI, HostDaemon, Policy Engine & Approvals', () => {
  const agentEnv = { ANTIGRAVITY_CONVERSATION_ID: 'conv-test-123' };

  it('enforces standard -> updates -> admin -> unrestricted tiers in assertHumanCliPrivilege', () => {
    // Default 'standard' blocks all privileged CLI commands in agent shells
    assert.throws(() => assertHumanCliPrivilege('update apply', agentEnv, false), HumanPrivilegeError);
    assert.throws(() => assertHumanCliPrivilege('hosts upgrade', agentEnv, false), HumanPrivilegeError);
    assert.throws(() => assertHumanCliPrivilege('hosts transport-order', agentEnv, false), HumanPrivilegeError);
    assert.throws(() => assertHumanCliPrivilege('approve', agentEnv, false), HumanPrivilegeError);

    // 'updates' unlocks update + fleet upgrade commands, keeps admin & unrestricted locked
    assert.doesNotThrow(() =>
      assertHumanCliPrivilege('update apply', agentEnv, false, { agentControlPolicy: 'updates' }),
    );
    assert.doesNotThrow(() =>
      assertHumanCliPrivilege('hosts upgrade --all', agentEnv, false, { agentControlPolicy: 'updates' }),
    );
    assert.throws(
      () => assertHumanCliPrivilege('hosts transport-order', agentEnv, false, { agentControlPolicy: 'updates' }),
      HumanPrivilegeError,
    );
    assert.throws(
      () => assertHumanCliPrivilege('approve', agentEnv, false, { agentControlPolicy: 'updates' }),
      HumanPrivilegeError,
    );

    // 'admin' unlocks updates + admin commands, keeps trust/approval mutations locked
    assert.doesNotThrow(() =>
      assertHumanCliPrivilege('hosts transport-order', agentEnv, false, { agentControlPolicy: 'admin' }),
    );
    assert.doesNotThrow(() =>
      assertHumanCliPrivilege('hub stop', agentEnv, false, { agentControlPolicy: 'admin' }),
    );
    assert.throws(
      () => assertHumanCliPrivilege('approve', agentEnv, false, { agentControlPolicy: 'admin' }),
      HumanPrivilegeError,
    );
    assert.throws(
      () => assertHumanCliPrivilege('host enroll', agentEnv, false, { agentControlPolicy: 'admin' }),
      HumanPrivilegeError,
    );

    // 'unrestricted' unlocks all privileged CLI & host-daemon commands
    assert.doesNotThrow(() =>
      assertHumanCliPrivilege('approve', agentEnv, false, { agentControlPolicy: 'unrestricted' }),
    );
    assert.doesNotThrow(() =>
      assertHumanCliPrivilege('host enroll', agentEnv, false, { agentControlPolicy: 'unrestricted' }),
    );

    // HostDaemon direct guard matches
    assert.throws(
      () => assertHostDaemonHumanPrivilege('enroll', agentEnv, false, { agentControlPolicy: 'admin' }),
      HostDaemonHumanPrivilegeError,
    );
    assert.doesNotThrow(() =>
      assertHostDaemonHumanPrivilege('enroll', agentEnv, false, { agentControlPolicy: 'unrestricted' }),
    );
  });

  it('classifies broadening agentControlPolicy as Tier-2 LOCAL_ONLY_ESCALATION and enforces allowAgentActor on approvals', () => {
    const kp = generateEd25519KeyPair();
    const policy = {
      ...createDefaultHostPolicy(kp.hostId),
      allowRemoteAdmin: true,
      allowRemoteSecurityEscalation: false,
      agentControlPolicy: 'standard',
    };

    // Remotely broadening standard -> admin fails closed with LOCAL_ONLY_ESCALATION
    assert.throws(
      () => classifyAndValidatePolicyPatch(policy, { agentControlPolicy: 'admin' }, true),
      /LOCAL_ONLY_ESCALATION/,
    );

    // Tightening unrestricted -> updates is Tier-1
    const loosePolicy = { ...policy, agentControlPolicy: 'unrestricted' };
    const tightened = classifyAndValidatePolicyPatch(loosePolicy, { agentControlPolicy: 'updates' }, true);
    assert.equal(tightened.tier, 'tier1');
    assert.equal(tightened.policy.agentControlPolicy, 'updates');

    // ApprovalDecision with actor='mcp_agent' rejected by default, accepted ONLY with allowAgentActor=true
    const decision = signApprovalDecision(
      {
        schemaVersion: 1,
        approvalId: 'apr-1',
        hostId: kp.hostId,
        sessionId: 'sess-1',
        decision: 'approve',
        actor: 'mcp_agent',
        signerHostId: kp.hostId,
        signerPublicKeyPem: kp.publicKeyPem,
        decidedAt: new Date().toISOString(),
      },
      kp.privateKeyPem,
    );

    const denied = verifyApprovalDecision(decision, kp.publicKeyPem);
    assert.equal(denied.valid, false);
    assert.match(denied.reason ?? '', /unrestricted/i);

    const allowed = verifyApprovalDecision(decision, kp.publicKeyPem, { allowAgentActor: true });
    assert.equal(allowed.valid, true);
  });
});

describe('Fleet Upgrade Native RPC Rollout & Windows PowerShell SSH Fallback', () => {
  it('prefers native host/applyUpdate RPC over SSH and orders Remotes -> Local', async () => {
    const order = [];
    const sshCalls = [];
    const targets = [
      { hostId: 'local-1', displayName: 'PC1', platform: 'win32', role: 'local', isLocal: true },
      { hostId: 'rem-b', displayName: 'DC1', platform: 'win32', role: 'remote', isLocal: false, sshTarget: 'dc1' },
      { hostId: 'rem-a', displayName: 'SVR2', platform: 'win32', role: 'remote', isLocal: false, sshTarget: 'svr2' },
    ];

    const report = await runFleetUpgrade({
      targets,
      expectedVersion: '4.0.0',
      applyRemoteUpdateRpc: async (target, version) => {
        order.push(`rpc:${target.hostId}:${version}`);
        return {
          ok: true,
          status: 'applied',
          fromVersion: '3.2.0',
          toVersion: version ?? '4.0.0',
          updatedComponents: ['host_daemon'],
          reloadRequired: false,
          mcpRefreshed: false,
          message: 'updated via RPC',
        };
      },
      probeHost: async (target) => {
        order.push(`probe:${target.hostId}`);
        return { ok: true, daemonVersion: '4.0.0' };
      },
      execCommand: async (file, args) => {
        sshCalls.push([file, ...args]);
        return { stdout: '', stderr: '', exitCode: 0 };
      },
    });

    assert.equal(report.ok, true);
    assert.equal(sshCalls.length, 0, 'SSH must not be invoked when native RPC succeeds');
    assert.deepEqual(order, [
      'rpc:rem-a:4.0.0',
      'probe:rem-a',
      'rpc:rem-b:4.0.0',
      'probe:rem-b',
      'probe:local-1',
    ]);
  });

  it('falls back to Windows PowerShell SSH commands (not POSIX mkdir -p) for legacy win32 hosts', async () => {
    const dir = makeTempDir('ag-win-ssh-');
    const bundlePath = join(dir, 'antigravity-remote-host.mjs');
    const payload = 'export const v = "4.0.0";\n';
    writeFileSync(bundlePath, payload, 'utf8');
    const expectedSha = createHash('sha256').update(payload).digest('hex');

    const recordedCmds = [];
    const report = await runFleetUpgrade({
      targets: [
        {
          hostId: 'win-legacy',
          displayName: 'RDX-WIN-SVR2',
          platform: 'win32',
          role: 'remote',
          isLocal: false,
          sshTarget: 'rdx-win-svr2',
          remoteShell: 'win-pwsh',
          remoteHostScript: 'C:\\Users\\Administrator\\.gemini\\config\\antigravity-remote\\bin\\antigravity-remote-host.mjs',
        },
      ],
      skipLocal: true,
      expectedVersion: '4.0.0',
      sourceHostPath: bundlePath,
      applyRemoteUpdateRpc: async () => {
        throw new Error('Method not found: host/applyUpdate');
      },
      probeHost: async () => ({ ok: true, daemonVersion: '4.0.0' }),
      execCommand: async (file, args) => {
        recordedCmds.push({ file, args });
        const lastArg = args[args.length - 1] ?? '';
        if (file === 'ssh' && lastArg.includes('-EncodedCommand')) {
          const b64 = lastArg.split('-EncodedCommand ')[1]?.trim() ?? '';
          const decoded = Buffer.from(b64, 'base64').toString('utf16le');
          if (decoded.includes('Get-FileHash')) {
            return { stdout: `${expectedSha}\n`, stderr: '', exitCode: 0 };
          }
        }
        return { stdout: '', stderr: '', exitCode: 0 };
      },
    });

    assert.equal(report.ok, true);
    const sshCmds = recordedCmds.filter((c) => c.file === 'ssh');
    assert.equal(sshCmds.length, 3);
    for (const call of sshCmds) {
      const cmdStr = call.args[call.args.length - 1];
      assert.ok(cmdStr.startsWith('powershell -NoProfile -NonInteractive -EncodedCommand '));
      assert.equal(cmdStr.includes('mkdir -p'), false);
    }
  });
});
