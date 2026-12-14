import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AgentToolInputSchemas,
  AuthHealthWarningSchema,
  createCapabilityLease,
  EphemeralBranchResultSchema,
  generateEd25519KeyPair,
  HostPolicySchema,
  RemoteBoardViewerDocSchema,
  SessionStreamEntrySchema,
  SwarmSessionContextSchema,
  SwarmWorkstreamSnapshotSchema,
  UiToolInputSchemas,
  WorkspaceExportSchema,
} from '../../packages/protocol/dist/index.js';
import {
  assertValidEphemeralSwarmBranchName,
  prepareSessionWorktree,
  pushEphemeralSwarmBranch,
  validateEphemeralSwarmBranchName,
  validateGitRemoteName,
} from '../../packages/drivers/dist/index.js';
import {
  createDefaultHostPolicy,
  createUnrestrictedTurboHostPolicy,
  HostDaemon,
  verifyAuditChain,
} from '../../packages/host-daemon/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
  }
});

function git(cwd, args, env) {
  return execFileSync('git', ['-C', cwd, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    ...(env ? { env } : {}),
  }).trim();
}

function createRepoWithBareRemote(remoteName = 'origin') {
  const root = makeTmpDir('ag-ephemeral-git-');
  const bareDir = join(root, 'remote.git');
  const repoDir = join(root, 'repo');
  mkdirSync(bareDir, { recursive: true });
  mkdirSync(repoDir, { recursive: true });

  execFileSync('git', ['init', '--bare', bareDir], {
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    shell: false,
  });
  execFileSync('git', ['init', '-b', 'main', repoDir], {
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    shell: false,
  });

  const authorEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'Test Author',
    GIT_AUTHOR_EMAIL: 'test@example.com',
    GIT_COMMITTER_NAME: 'Test Author',
    GIT_COMMITTER_EMAIL: 'test@example.com',
  };

  git(repoDir, ['config', 'user.name', 'Test Author']);
  git(repoDir, ['config', 'user.email', 'test@example.com']);
  git(repoDir, ['remote', 'add', remoteName, bareDir]);
  writeFileSync(join(repoDir, 'README.md'), '# Initial Repo\n', 'utf8');
  git(repoDir, ['add', 'README.md']);
  git(repoDir, ['commit', '-m', 'initial commit'], authorEnv);
  git(repoDir, ['push', '-u', remoteName, 'main']);

  const initialSha = git(repoDir, ['rev-parse', 'HEAD']);
  return { root, bareDir, repoDir, initialSha };
}

function createMockDriver() {
  const eventListeners = new Set();
  const permListeners = new Set();
  let seq = 0;

  return {
    kind: 'agy-acp',
    async start() {},
    async stop() {},
    getDescriptor() {
      return {
        kind: 'agy-acp',
        version: 'mock-1.0',
        available: true,
        capabilities: ['fork', 'steer', 'cancel', 'diffs', 'subagent_approvals', 'sandbox'],
      };
    },
    onEvent(listener) {
      eventListeners.add(listener);
      return () => eventListeners.delete(listener);
    },
    onPermissionRequest(listener) {
      permListeners.add(listener);
      return () => permListeners.delete(listener);
    },
    async createSession() {
      seq += 1;
      return {
        driverSessionId: `mock-drv-${seq}`,
        supportedModes: ['default'],
        supportsSteer: true,
        supportsFork: true,
      };
    },
    async sendPrompt({ driverSessionId, turnId }) {
      queueMicrotask(() => {
        const ts = new Date().toISOString();
        for (const l of eventListeners) {
          l({ type: 'turn.started', driverSessionId, turnId, timestamp: ts });
          l({
            type: 'turn.completed',
            driverSessionId,
            turnId,
            text: 'done',
            modifiedFiles: [],
            timestamp: ts,
          });
        }
      });
      return { status: 'sent', turnId, queuedCount: 0 };
    },
    async cancelTurn() {},
    async disposeSession() {},
    async respondPermission() {},
  };
}

describe('Plan C Wave 3A protocol schema backward compatibility and v1.3 contracts', () => {
  it('accepts legacy v1/v1.2 WorkspaceExport & HostPolicy and optional v1.3 ephemeral push fields', () => {
    const legacyWs = {
      id: 'app-repo',
      rootPath: '/srv/app-repo',
      isGitRepo: true,
      defaultBranch: 'main',
      allowedIsolations: ['worktree', 'folder'],
      maxAllowedMode: 'turbo',
      allowTurbo: true,
      allowArtifactRead: true,
      allowContextStage: true,
    };
    assert.ok(WorkspaceExportSchema.safeParse(legacyWs).success);

    const v13Ws = {
      ...legacyWs,
      allowEphemeralBranchPush: true,
      allowedPushRemote: 'origin',
    };
    assert.ok(WorkspaceExportSchema.safeParse(v13Ws).success);

    assert.equal(
      WorkspaceExportSchema.safeParse({
        ...legacyWs,
        allowedPushRemote: 'https://evil.example/repo.git',
      }).success,
      false,
    );
    assert.equal(
      WorkspaceExportSchema.safeParse({
        ...legacyWs,
        allowedPushRemote: '--upload-pack=evil',
      }).success,
      false,
    );

    const kp = generateEd25519KeyPair();
    const policy = createDefaultHostPolicy(kp.hostId, [v13Ws]);
    assert.equal(policy.allowEphemeralBranchPush, false);
    assert.ok(HostPolicySchema.safeParse(policy).success);
    assert.ok(
      HostPolicySchema.safeParse({
        ...policy,
        allowEphemeralBranchPush: true,
        allowedPushRemote: 'upstream',
      }).success,
    );
  });

  it('validates SwarmSessionContext, tool schemas, alerts, stream entries, and viewer docs', () => {
    const validCtx = {
      swarmId: '0feb239c-d681-44e6-9cb7-889bbb1b16a7',
      threadId: 'wave-3a',
      workerName: 'planc-proto-daemon',
      role: 'builder',
      councilMode: 'swarm',
    };
    assert.ok(SwarmSessionContextSchema.safeParse(validCtx).success);
    assert.equal(
      SwarmSessionContextSchema.safeParse({ swarmId: '../escape', workerName: 'worker-1' }).success,
      false,
    );
    assert.equal(
      SwarmSessionContextSchema.safeParse({ swarmId: 'swarm-1', workerName: 'UPPER' }).success,
      false,
    );

    assert.ok(
      AgentToolInputSchemas.create_remote_session.safeParse({
        requestId: 'req-1',
        prompt: 'build package',
        swarmContext: validCtx,
        landingMode: 'ephemeral_branch',
      }).success,
    );
    assert.ok(
      AgentToolInputSchemas.export_remote_patch.safeParse({
        hostId: 'host-1',
        sessionId: 'sess-1',
        pushEphemeralBranch: true,
        remoteName: 'origin',
        commitMessage: 'swarm snapshot',
      }).success,
    );
    assert.ok(UiToolInputSchemas.open_remote_fleet.safeParse({ tab: 'swarm' }).success);
    assert.ok(
      UiToolInputSchemas.app_get_swarm_workstreams.safeParse({
        swarmId: validCtx.swarmId,
        includeDisposed: false,
      }).success,
    );
    assert.ok(
      UiToolInputSchemas.app_get_session_stream.safeParse({
        sessionId: 'sess-1',
        afterEventSeq: 10,
        limit: 50,
      }).success,
    );

    const now = new Date().toISOString();
    assert.ok(
      AuthHealthWarningSchema.safeParse({
        kind: 'attestation_expiring',
        severity: 'warn',
        hostId: '0123456789abcdef',
        expiresAt: now,
        daysRemaining: 5,
        message: 'Broker attestation expires in 5 days.',
      }).success,
    );
    assert.ok(
      SessionStreamEntrySchema.safeParse({
        eventSeq: 4,
        timestamp: now,
        type: 'turn.diff',
        path: 'src/index.ts',
        diff: '+export const ok = true;\n',
      }).success,
    );
    assert.ok(
      EphemeralBranchResultSchema.safeParse({
        branchName: 'swarm/swarm-1/worker-1',
        commitSha: 'a'.repeat(40),
        remoteName: 'origin',
      }).success,
    );
    assert.ok(
      SwarmWorkstreamSnapshotSchema.safeParse({
        swarmId: validCtx.swarmId,
        title: 'Plan C Swarm',
        councilMode: 'swarm',
        source: 'correlated',
        hostCount: 2,
        activeWorkerCount: 1,
        pendingApprovalCount: 0,
        threads: [
          {
            threadId: 'wave-3a',
            title: 'Protocol and Daemon',
            status: 'active',
            workers: [],
          },
        ],
        workers: [],
        updatedAt: now,
      }).success,
    );
    assert.ok(
      RemoteBoardViewerDocSchema.safeParse({
        version: 1,
        swarm_id: validCtx.swarmId,
        title: 'Plan C Swarm',
        head: 1,
        since: 0,
        members: {
          'worker-1': {
            role: 'worker',
            phase: 'RUNNING',
            node_id: 'host-a',
            owner_kind: 'AGENT',
            owner_label: 'worker-1@host-a',
            updated_at: now,
          },
        },
        messages: [
          {
            seq: 1,
            agent: 'worker-1',
            text: 'Started workstream',
            time: now,
          },
        ],
      }).success,
    );
  });
});

describe('Sovereign ephemeral swarm branch & remote name validation', () => {
  it('accepts strictly valid swarm/<swarmId>/<workerName> names and Git remote names', () => {
    assert.equal(
      validateEphemeralSwarmBranchName('0feb239c-d681-44e6-9cb7-889bbb1b16a7', 'planc-proto-daemon'),
      'swarm/0feb239c-d681-44e6-9cb7-889bbb1b16a7/planc-proto-daemon',
    );
    assert.equal(
      validateEphemeralSwarmBranchName('Swarm_2026.1', 'w0_test-9'),
      'swarm/Swarm_2026.1/w0_test-9',
    );
    assert.equal(
      assertValidEphemeralSwarmBranchName('swarm/Swarm_2026.1/w0_test-9'),
      'swarm/Swarm_2026.1/w0_test-9',
    );
    assert.equal(validateGitRemoteName('origin'), 'origin');
    assert.equal(validateGitRemoteName('swarm_mirror-1.0'), 'swarm_mirror-1.0');
  });

  it('rejects main, master, .., tags, leading -, colons, whitespace, and arbitrary remote URLs', () => {
    const badPairs = [
      ['main', 'worker-1'],
      ['master', 'worker-1'],
      ['swarm-1', 'main'],
      ['swarm-1', 'master'],
      ['swarm-1', 'head'],
      ['..', 'worker-1'],
      ['a..b', 'worker-1'],
      ['../escape', 'worker-1'],
      ['swarm-1', '../escape'],
      ['refs/tags/v1', 'worker-1'],
      ['swarm-1', 'refs/tags/v1'],
      ['-leading-dash', 'worker-1'],
      ['swarm-1', '-worker'],
      ['.hidden', 'worker-1'],
      ['swarm.lock', 'worker-1'],
      ['swarm:main', 'worker-1'],
      ['swarm-1', 'worker:main'],
      ['swarm 1', 'worker-1'],
      ['swarm-1', 'worker 1'],
      ['swarm-1', 'UpperWorker'],
      ['a'.repeat(65), 'worker-1'],
      ['swarm-1', 'w'.repeat(25)],
    ];
    for (const [swarmId, workerName] of badPairs) {
      assert.throws(
        () => validateEphemeralSwarmBranchName(swarmId, workerName),
        /Invalid ephemeral swarm/,
        `Expected rejection for (${swarmId}, ${workerName})`,
      );
    }

    const badFullBranches = [
      'main',
      'master',
      'HEAD',
      'refs/heads/main',
      'refs/tags/v1.0.0',
      '+swarm/swarm-1/worker-1',
      '-swarm/swarm-1/worker-1',
      'swarm/swarm-1/worker-1:refs/heads/main',
      'swarm/a..b/worker-1',
      'swarm/swarm-1/worker-1/extra',
      'swarm/swarm-1/main',
      'swarm/swarm-1/worker 1',
    ];
    for (const branch of badFullBranches) {
      assert.throws(
        () => assertValidEphemeralSwarmBranchName(branch),
        /Invalid ephemeral swarm/,
        `Expected rejection for full branch "${branch}"`,
      );
    }

    const badRemotes = [
      '',
      '-origin',
      '--upload-pack=evil',
      'https://example.com/org/repo.git',
      'git@github.com:org/repo.git',
      'ssh://git@host/repo.git',
      'file:///tmp/bare.git',
      '../bare.git',
      'origin/main',
      'origin\\main',
      'origin extra',
      'origin..bad',
    ];
    for (const remote of badRemotes) {
      assert.throws(
        () => validateGitRemoteName(remote),
        /Invalid Git remote name/,
        `Expected rejection for remote "${remote}"`,
      );
    }
  });
});

describe('Real Git worktree + bare remote pushEphemeralSwarmBranch behavior', () => {
  it('stages/commits uncommitted changes (excluding .ag-remote-staged), handles missing git author config, and pushes refs/heads/swarm/*', () => {
    const { root, bareDir, repoDir, initialSha } = createRepoWithBareRemote('origin');
    const worktreesBaseDir = join(root, 'worktrees');
    const workspace = {
      id: 'demo-repo',
      rootPath: repoDir,
      isGitRepo: true,
      defaultBranch: 'main',
      allowedIsolations: ['worktree', 'folder'],
      maxAllowedMode: 'turbo',
      allowTurbo: true,
      allowArtifactRead: true,
      allowContextStage: true,
      allowEphemeralBranchPush: true,
      allowedPushRemote: 'origin',
    };

    const wt = prepareSessionWorktree({
      workspace,
      isolationMode: 'worktree',
      sessionId: 'sess-ephem-1',
      worktreesBaseDir,
    });

    writeFileSync(join(wt.workingDir, 'worker-output.txt'), 'hello from remote worker\n', 'utf8');
    mkdirSync(join(wt.workingDir, '.ag-remote-staged'), { recursive: true });
    writeFileSync(
      join(wt.workingDir, '.ag-remote-staged', 'context.md'),
      'internal staged context that must not be pushed\n',
      'utf8',
    );

    // Clear repo-local git author config and isolate global config to verify safe fallback author env
    git(repoDir, ['config', '--unset', 'user.name']);
    git(repoDir, ['config', '--unset', 'user.email']);
    const emptyGlobalConfig = join(root, 'empty.gitconfig');
    writeFileSync(emptyGlobalConfig, '', 'utf8');

    const prevEnv = {
      GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL,
      GIT_CONFIG_NOSYSTEM: process.env.GIT_CONFIG_NOSYSTEM,
      GIT_AUTHOR_NAME: process.env.GIT_AUTHOR_NAME,
      GIT_AUTHOR_EMAIL: process.env.GIT_AUTHOR_EMAIL,
      GIT_COMMITTER_NAME: process.env.GIT_COMMITTER_NAME,
      GIT_COMMITTER_EMAIL: process.env.GIT_COMMITTER_EMAIL,
    };
    let pushed;
    try {
      process.env.GIT_CONFIG_GLOBAL = emptyGlobalConfig;
      process.env.GIT_CONFIG_NOSYSTEM = '1';
      delete process.env.GIT_AUTHOR_NAME;
      delete process.env.GIT_AUTHOR_EMAIL;
      delete process.env.GIT_COMMITTER_NAME;
      delete process.env.GIT_COMMITTER_EMAIL;

      pushed = pushEphemeralSwarmBranch(wt.workingDir, {
        swarmId: '0feb239c-d681-44e6-9cb7-889bbb1b16a7',
        workerName: 'worker-alpha',
        remoteName: 'origin',
      });
    } finally {
      for (const [key, val] of Object.entries(prevEnv)) {
        if (val === undefined) delete process.env[key];
        else process.env[key] = val;
      }
    }

    assert.equal(
      pushed.branchName,
      'swarm/0feb239c-d681-44e6-9cb7-889bbb1b16a7/worker-alpha',
    );
    assert.equal(pushed.remoteName, 'origin');
    assert.match(pushed.commitSha, /^[a-f0-9]{40}$/);
    assert.notEqual(pushed.commitSha, initialSha);

    const remoteBranchSha = git(bareDir, [
      'rev-parse',
      'refs/heads/swarm/0feb239c-d681-44e6-9cb7-889bbb1b16a7/worker-alpha',
    ]);
    assert.equal(remoteBranchSha, pushed.commitSha);

    // Ensure main on bare remote was untouched
    assert.equal(git(bareDir, ['rev-parse', 'refs/heads/main']), initialSha);

    // Ensure committed tree includes worker-output.txt and excludes .ag-remote-staged/
    const treeFiles = git(bareDir, ['ls-tree', '-r', '--name-only', pushed.commitSha]).split(/\r?\n/);
    assert.ok(treeFiles.includes('worker-output.txt'));
    assert.equal(
      treeFiles.some((f) => f.includes('.ag-remote-staged')),
      false,
      '.ag-remote-staged/ must never be committed or pushed',
    );

    // Non-fast-forward push refusal test: create a diverging worktree from initial main and try pushing to same branch
    const wtDiverge = prepareSessionWorktree({
      workspace,
      isolationMode: 'worktree',
      sessionId: 'sess-ephem-diverge',
      worktreesBaseDir,
      baseBranch: 'main',
    });
    writeFileSync(join(wtDiverge.workingDir, 'diverge.txt'), 'conflicting branch history\n', 'utf8');

    assert.throws(
      () =>
        pushEphemeralSwarmBranch(wtDiverge.workingDir, {
          swarmId: '0feb239c-d681-44e6-9cb7-889bbb1b16a7',
          workerName: 'worker-alpha',
          remoteName: 'origin',
        }),
      /Failed to push ephemeral branch/,
    );
    // Remote ref MUST remain at the original commit SHA (proving no --force or + refspec was used)
    assert.equal(
      git(bareDir, ['rev-parse', 'refs/heads/swarm/0feb239c-d681-44e6-9cb7-889bbb1b16a7/worker-alpha']),
      pushed.commitSha,
    );

    // Reject direct URL/path remotes and unsafe branch names
    assert.throws(
      () =>
        pushEphemeralSwarmBranch(wt.workingDir, {
          swarmId: 'swarm-1',
          workerName: 'worker-1',
          remoteName: bareDir,
        }),
      /Invalid Git remote name/,
    );
    assert.throws(
      () =>
        pushEphemeralSwarmBranch(wt.workingDir, {
          branchName: 'main',
          remoteName: 'origin',
        }),
      /Invalid ephemeral swarm branch name/,
    );
    assert.throws(
      () =>
        pushEphemeralSwarmBranch(wt.workingDir, {
          branchName: 'refs/tags/v1.3.0',
          remoteName: 'origin',
        }),
      /Invalid ephemeral swarm branch name/,
    );
  });
});

describe('HostDaemon & PolicyEngine sovereign fail-closed ephemeral branch push', () => {
  function setupDaemonHarness({ policyBuilder, remoteName = 'origin' }) {
    const { root, bareDir, repoDir, initialSha } = createRepoWithBareRemote(remoteName);
    const dataDir = join(root, 'daemon-data');
    const hostKp = generateEd25519KeyPair();
    const peerKp = generateEd25519KeyPair();
    const identity = {
      hostId: hostKp.hostId,
      displayName: 'test-remote-host',
      publicKeyPem: hostKp.publicKeyPem,
      privateKeyPem: hostKp.privateKeyPem,
    };
    const trustedPeer = {
      peerHostId: peerKp.hostId,
      label: 'local-coordinator',
      publicKeyPem: peerKp.publicKeyPem,
      maxAllowedMode: 'turbo',
      allowedWorkspaces: ['*'],
    };
    const policy = policyBuilder({ hostId: hostKp.hostId, repoDir, trustedPeer });
    const driver = createMockDriver();
    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver,
      enableLocalAttachIpc: false,
    });
    const lease = createCapabilityLease({
      issuerPublicKeyPem: peerKp.publicKeyPem,
      issuerPrivateKeyPem: peerKp.privateKeyPem,
      subjectHostId: hostKp.hostId,
      humanAuthorized: true,
      allowedWorkspaces: ['*'],
      allowedIsolations: ['worktree', 'folder', 'none'],
      maxMode: 'turbo',
      maxDepth: 10,
    });
    return { root, bareDir, repoDir, initialSha, dataDir, daemon, lease, hostKp, peerKp, policy };
  }

  it('fails closed (EPHEMERAL_PUSH_NOT_ALLOWED) on standard workspace when allowEphemeralBranchPush=false', async () => {
    const h = setupDaemonHarness({
      policyBuilder: ({ hostId, repoDir, trustedPeer }) =>
        createDefaultHostPolicy(
          hostId,
          [
            {
              id: 'repo-main',
              rootPath: repoDir,
              isGitRepo: true,
              defaultBranch: 'main',
              allowedIsolations: ['worktree', 'folder'],
              maxAllowedMode: 'turbo',
              allowTurbo: true,
              allowArtifactRead: true,
              allowContextStage: true,
              // allowEphemeralBranchPush intentionally omitted (defaults false)
            },
          ],
          [trustedPeer],
        ),
    });

    await h.daemon.start();
    const emittedEvents = [];
    h.daemon.onEvent((env) => emittedEvents.push(env));

    try {
      const swarmContext = {
        swarmId: 'swarm-failclosed-1',
        threadId: 'thread-a',
        workerName: 'worker-deny',
        role: 'builder',
        councilMode: 'swarm',
      };
      const created = await h.daemon.handleRpc('session/create', {
        requestId: 'req-std-1',
        lease: h.lease,
        callerMode: 'bridged',
        prompt: 'implement change',
        workspaceId: 'repo-main',
        isolationMode: 'worktree',
        origin: { hostId: h.peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
        swarmContext,
        landingMode: 'ephemeral_branch',
      });

      assert.deepEqual(created.session.swarmContext, swarmContext);
      assert.equal(created.session.landingMode, 'ephemeral_branch');

      const createdEvent = emittedEvents.find((e) => e.type === 'session.created');
      assert.ok(createdEvent);
      assert.deepEqual(createdEvent.payload.swarmContext, swarmContext);
      assert.equal(createdEvent.payload.landingMode, 'ephemeral_branch');

      writeFileSync(join(created.session.workspacePath, 'denied.txt'), 'must not push\n', 'utf8');

      await assert.rejects(
        () =>
          h.daemon.handleRpc('session/pushEphemeralBranch', {
            sessionId: created.session.sessionId,
          }),
        /EPHEMERAL_PUSH_NOT_ALLOWED/,
      );

      // Bare remote MUST NOT have the branch
      assert.throws(() =>
        git(h.bareDir, ['rev-parse', '--verify', 'refs/heads/swarm/swarm-failclosed-1/worker-deny']),
      );

      const auditTail = h.daemon.auditLog.readTail(50);
      assert.ok(auditTail.some((e) => e.event === 'session.ephemeral_branch_push_rejected'));
      assert.equal(verifyAuditChain(h.daemon.auditLog.auditDir).valid, true);
    } finally {
      await h.daemon.stop();
    }
  });

  it('fails closed on unrestrictedTurbo arbitrary cwd unless allowEphemeralBranchPush=true is explicitly enabled, then succeeds and writes hash-chained audit entry', async () => {
    const h = setupDaemonHarness({
      policyBuilder: ({ hostId, trustedPeer }) =>
        createUnrestrictedTurboHostPolicy(hostId, [], [trustedPeer]),
    });

    // Verify unrestrictedTurbo defaults allowEphemeralBranchPush to false!
    assert.equal(h.policy.unrestrictedTurbo, true);
    assert.equal(h.policy.allowEphemeralBranchPush, false);

    await h.daemon.start();
    const emittedEvents = [];
    h.daemon.onEvent((env) => emittedEvents.push(env));

    try {
      const swarmContext = {
        swarmId: 'swarm-turbo-1',
        threadId: 'thread-turbo',
        workerName: 'worker-turbo',
        role: 'builder',
        councilMode: 'council-build',
      };
      const created = await h.daemon.handleRpc('session/create', {
        requestId: 'req-turbo-1',
        lease: h.lease,
        callerMode: 'turbo',
        requestedMode: 'turbo',
        prompt: 'build in arbitrary cwd',
        cwd: h.repoDir,
        isolationMode: 'worktree',
        origin: { hostId: h.peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
        swarmContext,
        // omit landingMode to verify default is 'patch'
      });

      assert.equal(created.session.landingMode, 'patch');
      assert.deepEqual(created.session.swarmContext, swarmContext);

      writeFileSync(join(created.session.workspacePath, 'turbo-work.txt'), 'turbo change\n', 'utf8');

      // 1. Even with unrestrictedTurbo=true, fails closed while allowEphemeralBranchPush=false!
      await assert.rejects(
        () =>
          h.daemon.handleRpc('session/pushEphemeralBranch', {
            sessionId: created.session.sessionId,
          }),
        /EPHEMERAL_PUSH_NOT_ALLOWED/,
      );

      // 2. Explicitly enable allowEphemeralBranchPush on hostPolicy (pinned to 'origin')
      h.daemon.policyEngine.reloadPolicy({
        ...h.policy,
        allowEphemeralBranchPush: true,
        allowedPushRemote: 'origin',
      });

      // Unapproved remote or URL still fails closed
      await assert.rejects(
        () =>
          h.daemon.handleRpc('session/pushEphemeralBranch', {
            sessionId: created.session.sessionId,
            remoteName: 'upstream',
          }),
        /EPHEMERAL_PUSH_NOT_ALLOWED/,
      );
      await assert.rejects(
        () =>
          h.daemon.handleRpc('session/pushEphemeralBranch', {
            sessionId: created.session.sessionId,
            remoteName: 'https://evil.example/repo.git',
          }),
        /EPHEMERAL_PUSH_NOT_ALLOWED/,
      );

      // Approved push succeeds!
      const pushed = await h.daemon.handleRpc(
        'session/pushEphemeralBranch',
        {
          sessionId: created.session.sessionId,
          commitMessage: 'chore(swarm): push turbo slice',
        },
        { authenticatedPeerHostId: h.peerKp.hostId, isRemote: true },
      );

      assert.equal(pushed.branchName, 'swarm/swarm-turbo-1/worker-turbo');
      assert.equal(pushed.remoteName, 'origin');
      assert.match(pushed.commitSha, /^[a-f0-9]{40}$/);

      // Remote bare repo received the exact commit
      assert.equal(
        git(h.bareDir, ['rev-parse', 'refs/heads/swarm/swarm-turbo-1/worker-turbo']),
        pushed.commitSha,
      );

      // Session state & emitted EventEnvelope reflect ephemeralBranch
      const fetched = await h.daemon.handleRpc('session/get', {
        sessionId: created.session.sessionId,
      });
      assert.deepEqual(fetched.ephemeralBranch, pushed);

      const pushedStateEvent = emittedEvents.find(
        (e) => e.type === 'session.state' && e.payload?.ephemeralBranch?.commitSha === pushed.commitSha,
      );
      assert.ok(pushedStateEvent, 'Expected session.state EventEnvelope with ephemeralBranch payload');
      assert.deepEqual(pushedStateEvent.payload.swarmContext, swarmContext);

      // Hash-chained audit log recorded session.ephemeral_branch_pushed and verifies intact
      const auditTail = h.daemon.auditLog.readTail(100);
      const pushAudit = auditTail.find((e) => e.event === 'session.ephemeral_branch_pushed');
      assert.ok(pushAudit, 'Expected session.ephemeral_branch_pushed audit entry');
      assert.equal(pushAudit.decision, 'allow');
      assert.equal(pushAudit.details.branchName, pushed.branchName);
      assert.equal(pushAudit.details.commitSha, pushed.commitSha);
      assert.equal(pushAudit.details.remoteName, 'origin');
      assert.equal(pushAudit.details.peerHostId, h.peerKp.hostId);

      const chainCheck = verifyAuditChain(h.daemon.auditLog.auditDir);
      assert.equal(chainCheck.valid, true);
      assert.ok(chainCheck.checkedEntries >= 2);
    } finally {
      await h.daemon.stop();
    }
  });

  it('enforces allowedPushRemote, isolationMode=worktree, and swarmContext on explicitly enabled allowlisted workspace', async () => {
    const h = setupDaemonHarness({
      remoteName: 'swarm-origin',
      policyBuilder: ({ hostId, repoDir, trustedPeer }) => ({
        ...createDefaultHostPolicy(
          hostId,
          [
            {
              id: 'repo-optin',
              rootPath: repoDir,
              isGitRepo: true,
              defaultBranch: 'main',
              allowedIsolations: ['worktree', 'folder'],
              maxAllowedMode: 'sandbox_auto',
              allowTurbo: false,
              allowArtifactRead: true,
              allowContextStage: true,
              allowEphemeralBranchPush: true,
              allowedPushRemote: 'swarm-origin',
            },
          ],
          [trustedPeer],
        ),
        maxAllowedMode: 'sandbox_auto',
      }),
    });

    await h.daemon.start();
    try {
      // 1. Session without swarmContext fails closed
      const noSwarmSess = await h.daemon.handleRpc('session/create', {
        requestId: 'req-noswarm-1',
        lease: h.lease,
        callerMode: 'sandbox_auto',
        prompt: 'non-swarm work',
        workspaceId: 'repo-optin',
        isolationMode: 'worktree',
        origin: { hostId: h.peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
      });
      await assert.rejects(
        () =>
          h.daemon.handleRpc('session/pushEphemeralBranch', {
            sessionId: noSwarmSess.session.sessionId,
          }),
        /EPHEMERAL_PUSH_NOT_ALLOWED/,
      );

      // 2. Folder isolation session with swarmContext fails closed
      const folderSess = await h.daemon.handleRpc('session/create', {
        requestId: 'req-folder-1',
        lease: h.lease,
        callerMode: 'sandbox_auto',
        prompt: 'folder work',
        workspaceId: 'repo-optin',
        isolationMode: 'folder',
        origin: { hostId: h.peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
        swarmContext: { swarmId: 'swarm-optin-1', workerName: 'folder-worker' },
      });
      await assert.rejects(
        () =>
          h.daemon.handleRpc('session/pushEphemeralBranch', {
            sessionId: folderSess.session.sessionId,
          }),
        /EPHEMERAL_PUSH_NOT_ALLOWED/,
      );

      // 3. Valid worktree swarm session rejects wrong remote ('origin'), succeeds with configured 'swarm-origin'
      const wtSess = await h.daemon.handleRpc('session/create', {
        requestId: 'req-optin-1',
        lease: h.lease,
        callerMode: 'sandbox_auto',
        prompt: 'worktree swarm work',
        workspaceId: 'repo-optin',
        isolationMode: 'worktree',
        origin: { hostId: h.peerKp.hostId, depth: 1, onComplete: 'notify_origin' },
        delegationChain: [],
        swarmContext: { swarmId: 'swarm-optin-1', workerName: 'ws-worker' },
        landingMode: 'ephemeral_branch',
      });
      writeFileSync(join(wtSess.session.workspacePath, 'optin.txt'), 'authorized push\n', 'utf8');

      await assert.rejects(
        () =>
          h.daemon.handleRpc('session/pushEphemeralBranch', {
            sessionId: wtSess.session.sessionId,
            remoteName: 'origin',
          }),
        /EPHEMERAL_PUSH_NOT_ALLOWED/,
      );

      const pushed = await h.daemon.handleRpc('session/pushEphemeralBranch', {
        sessionId: wtSess.session.sessionId,
      });
      assert.equal(pushed.branchName, 'swarm/swarm-optin-1/ws-worker');
      assert.equal(pushed.remoteName, 'swarm-origin');
      assert.equal(
        git(h.bareDir, ['rev-parse', 'refs/heads/swarm/swarm-optin-1/ws-worker']),
        pushed.commitSha,
      );
      assert.equal(existsSync(join(h.daemon.auditLog.auditDir)), true);
      assert.equal(verifyAuditChain(h.daemon.auditLog.auditDir).valid, true);
    } finally {
      await h.daemon.stop();
    }
  });
});
