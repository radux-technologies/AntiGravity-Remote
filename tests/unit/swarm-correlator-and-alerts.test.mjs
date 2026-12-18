import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  AuthHealthWarningSchema,
  createPairingToken,
  encodePairingToken,
  generateEd25519KeyPair,
  RemoteBoardViewerDocSchema,
  SessionStreamEntrySchema,
  SwarmWorkstreamSnapshotSchema,
} from '../../packages/protocol/dist/index.js';
import {
  LocalHubService,
  LocalHubStore,
  MAX_SWARM_JSON_BYTES,
  readContainedSwarmJson,
  readLocalSwarmData,
  resolveBrainDirs,
  SessionStreamRingBuffer,
  SwarmContainmentError,
  SwarmCorrelator,
  validateSwarmId,
} from '../../packages/local-hub/dist/index.js';

const tempDirs = [];
function makeTmpDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const d of tempDirs) {
    rmSync(d, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
  }
});

function writeSwarmDir(brainDir, swarmId, files) {
  const swarmDir = join(brainDir, swarmId, '.system_generated', 'swarm');
  mkdirSync(swarmDir, { recursive: true });
  for (const [name, content] of Object.entries(files)) {
    const text = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
    writeFileSync(join(swarmDir, name), text, 'utf8');
  }
  return swarmDir;
}

function makeSignedAttestation(hostKp, expiresAtIso) {
  const brokerKp = generateEd25519KeyPair();
  return {
    schemaVersion: 1,
    provider: 'google-oidc-broker',
    attestationId: 'att-test-secret-id-001',
    brokerUrl: 'https://broker.example.workers.dev',
    brokerKeyId: 'bk-1',
    brokerPublicKeyPem: brokerKp.publicKeyPem,
    deviceHostId: hostKp.hostId,
    devicePublicKeyPem: hostKp.publicKeyPem,
    principal: {
      iss: 'https://accounts.google.com',
      sub: 'user-sub-123',
      email: 'ops@example.com',
      emailVerified: true,
    },
    issuedAt: new Date(Date.now() - 86_400_000).toISOString(),
    expiresAt: expiresAtIso,
    deviceSignature: 'DEV_SIG_SENSITIVE_VALUE_DO_NOT_LEAK_1234567890',
    brokerSignature: 'BRK_SIG_SENSITIVE_VALUE_DO_NOT_LEAK_1234567890',
  };
}

function makeLocalAuthSession(hostKp, expiresAtIso) {
  const attestation = makeSignedAttestation(hostKp, expiresAtIso);
  return {
    schemaVersion: 1,
    brokerUrl: attestation.brokerUrl,
    hostId: hostKp.hostId,
    principal: attestation.principal,
    attestation,
    trustedBrokers: [
      {
        brokerUrl: attestation.brokerUrl,
        keyId: attestation.brokerKeyId,
        publicKeyPem: attestation.brokerPublicKeyPem,
      },
    ],
    signedInAt: attestation.issuedAt,
    expiresAt: expiresAtIso,
    brokerSessionHandle: 'BROKER_SESSION_SECRET_TOKEN_DO_NOT_LEAK',
  };
}

function makeRemoteSession(overrides = {}) {
  const now = new Date().toISOString();
  return {
    sessionId: 'sess-remote-1',
    driverKind: 'agy-acp',
    driverSessionId: 'acp-remote-1',
    hostId: '0123456789abcdef',
    workspaceId: 'repo-main',
    isolationMode: 'worktree',
    worktreeBranch: 'ag-remote/sess-remote-1',
    swarmContext: {
      swarmId: '0feb239c-d681-44e6-9cb7-889bbb1b16a7',
      threadId: 'thread-build',
      workerName: 'remote-builder',
      role: 'builder',
      councilMode: 'orchestrate',
    },
    landingMode: 'patch',
    effectiveMode: 'sandbox_auto',
    notInherited: [],
    lifecycle: 'running',
    origin: { hostId: 'local-host', depth: 1, onComplete: 'notify_origin' },
    delegationChain: [],
    lastEventSeq: 3,
    queuedCount: 0,
    inputNeeded: [],
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

describe('SwarmCorrelator Read-Only Correlation & Security Containment', () => {
  it('resolves brainDirs honoring injectable brainDirs, ANTIGRAVITY_SIDECAR_APP_DATA_DIR, ANTIGRAVITY_EXECUTABLE_DATA_DIR, and home fallback', () => {
    const customDir = join(tmpdir(), 'ag-custom-brain');
    assert.deepEqual(resolveBrainDirs({ brainDirs: [customDir, customDir] }), [customDir]);

    const sidecarDir = join(tmpdir(), 'ag-sidecar-data');
    const execDir = join(tmpdir(), 'ag-exec-data');
    const envDirs = resolveBrainDirs({
      env: {
        ANTIGRAVITY_SIDECAR_APP_DATA_DIR: sidecarDir,
        ANTIGRAVITY_EXECUTABLE_DATA_DIR: execDir,
      },
      homeDir: join(tmpdir(), 'ignored-home'),
    });
    assert.deepEqual(envDirs, [join(sidecarDir, 'brain'), join(execDir, 'brain')]);

    const nestedAppData = join(tmpdir(), 'ag-nested-app-data');
    const nestedSidecarExec = join(nestedAppData, 'sidecar_data', 'antigravity-remote', 'fleet_board', 'data');
    assert.deepEqual(
      resolveBrainDirs({
        env: { ANTIGRAVITY_EXECUTABLE_DATA_DIR: nestedSidecarExec },
        homeDir: join(tmpdir(), 'ignored-home'),
      }),
      [join(nestedAppData, 'brain')],
    );

    const homeRoot = join(tmpdir(), 'ag-home-fallback');
    assert.deepEqual(resolveBrainDirs({ env: {}, homeDir: homeRoot }), [
      join(homeRoot, '.gemini', 'antigravity', 'brain'),
    ]);
  });

  it('correlates local plan.json & members.json with remote swarm sessions read-only and maps all landingStatus states', () => {
    const brainDir = makeTmpDir('ag-brain-corr-');
    const swarmId = '0feb239c-d681-44e6-9cb7-889bbb1b16a7';
    const swarmDir = writeSwarmDir(brainDir, swarmId, {
      'plan.json': {
        goal: { title: 'Cross-Host Release', line: 'Parallel build and verification.' },
        tasks: {
          coordinator: 'Coordinate workstreams',
          'remote-builder': 'Build package on remote host',
          'remote-verifier': 'Run full test suite remotely',
        },
        threads: [
          {
            id: 'thread-build',
            title: 'Remote Build & Verify',
            goal: 'Execute parallel remote slices',
            tasks: ['coordinator', 'remote-builder', 'remote-verifier'],
          },
        ],
      },
      'members.json': {
        title: 'Cross-Host Swarm v1.3',
        members: {
          coordinator: {
            conversation_id: swarmId,
            role: 'coordinator',
            model: 'test-model-a',
            phase: 'RUNNING',
            wake_mode: 'mentions',
            killed: false,
          },
        },
      },
    });

    const beforeFiles = readdirSync(swarmDir).sort();
    const beforePlanMtime = statSync(join(swarmDir, 'plan.json')).mtimeMs;
    const beforeMembersMtime = statSync(join(swarmDir, 'members.json')).mtimeMs;

    const hostDisplayNames = new Map([
      ['host-a', 'SERVER-01'],
      ['host-b', 'LAPTOP-01'],
    ]);
    const activeTransports = new Map([
      ['host-a', 'overlay-https'],
      ['host-b', 'relay-wss-e2ee'],
    ]);

    const now = new Date().toISOString();
    const sessions = [
      makeRemoteSession({
        sessionId: 'sess-active',
        hostId: 'host-a',
        lifecycle: 'running',
        swarmContext: {
          swarmId,
          threadId: 'thread-build',
          workerName: 'remote-builder',
          role: 'builder',
          councilMode: 'orchestrate',
        },
      }),
      makeRemoteSession({
        sessionId: 'sess-patch-ready',
        hostId: 'host-b',
        lifecycle: 'completed',
        swarmContext: {
          swarmId,
          threadId: 'thread-build',
          workerName: 'remote-verifier',
          role: 'verifier',
        },
      }),
      makeRemoteSession({
        sessionId: 'sess-branch-pushed',
        hostId: 'host-a',
        lifecycle: 'completed',
        landingMode: 'ephemeral_branch',
        ephemeralBranch: {
          branchName: `swarm/${swarmId}/branch-worker`,
          commitSha: 'a'.repeat(40),
          remoteName: 'origin',
        },
        swarmContext: {
          swarmId,
          threadId: 'thread-land',
          workerName: 'branch-worker',
        },
      }),
      makeRemoteSession({
        sessionId: 'sess-failed',
        hostId: 'host-b',
        lifecycle: 'failed',
        swarmContext: {
          swarmId,
          threadId: 'thread-land',
          workerName: 'failed-worker',
        },
      }),
      makeRemoteSession({
        sessionId: 'sess-disposed',
        hostId: 'host-b',
        lifecycle: 'disposed',
        swarmContext: {
          swarmId,
          threadId: 'thread-land',
          workerName: 'disposed-worker',
        },
      }),
      makeRemoteSession({
        sessionId: 'sess-approval',
        hostId: 'host-a',
        lifecycle: 'needs_input',
        inputNeeded: [
          {
            approvalId: 'apr-1',
            hostId: 'host-a',
            sessionId: 'sess-approval',
            turnId: 'turn-1',
            kind: 'tool_permission',
            sourceAgent: 'primary',
            toolSummary: 'npm test',
            argumentsPreview: '{}',
            reasonForEscalation: 'bridged_mode',
            options: [{ optionId: 'allow_once', label: 'Allow', kind: 'allow_once' }],
            createdAt: now,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
            status: 'pending',
          },
        ],
        swarmContext: {
          swarmId,
          threadId: 'thread-build',
          workerName: 'approval-worker',
        },
      }),
    ];

    const correlator = new SwarmCorrelator({
      brainDirs: [brainDir],
      localHostId: 'local-hub-id',
      localDisplayName: 'WORKSTATION-01',
    });

    // Exclude disposed by default
    const activeOnly = correlator.correlateWorkstreams({
      sessions,
      hostDisplayNames,
      activeTransports,
    });
    assert.equal(activeOnly.length, 1);
    const snap = SwarmWorkstreamSnapshotSchema.parse(activeOnly[0]);
    assert.equal(snap.swarmId, swarmId);
    assert.equal(snap.title, 'Cross-Host Swarm v1.3');
    assert.equal(snap.source, 'correlated');
    assert.equal(snap.councilMode, 'orchestrate');
    assert.equal(snap.hostCount, 3); // local + host-a + host-b
    assert.equal(snap.pendingApprovalCount, 1);
    assert.equal(
      snap.workers.some((w) => w.workerName === 'disposed-worker'),
      false,
    );

    const builder = snap.workers.find((w) => w.workerName === 'remote-builder');
    assert.equal(builder?.ownerLabel, 'remote-builder@SERVER-01');
    assert.equal(builder?.activeTransport, 'overlay-https');
    assert.equal(builder?.landingStatus, 'active');

    const verifier = snap.workers.find((w) => w.workerName === 'remote-verifier');
    assert.equal(verifier?.ownerLabel, 'remote-verifier@LAPTOP-01');
    assert.equal(verifier?.activeTransport, 'relay-wss-e2ee');
    assert.equal(verifier?.landingStatus, 'patch_ready');

    const branchWorker = snap.workers.find((w) => w.workerName === 'branch-worker');
    assert.equal(branchWorker?.landingStatus, 'branch_pushed');
    assert.equal(branchWorker?.ephemeralBranch?.branchName, `swarm/${swarmId}/branch-worker`);

    const failedWorker = snap.workers.find((w) => w.workerName === 'failed-worker');
    assert.equal(failedWorker?.landingStatus, 'failed');

    const buildThread = snap.threads.find((t) => t.threadId === 'thread-build');
    assert.ok(buildThread);
    assert.equal(buildThread.status, 'blocked'); // pending approval present

    // Include disposed when requested
    const withDisposed = correlator.correlateWorkstreams({
      sessions,
      hostDisplayNames,
      activeTransports,
      includeDisposed: true,
    });
    const disposedWorker = withDisposed[0].workers.find((w) => w.workerName === 'disposed-worker');
    assert.equal(disposedWorker?.landingStatus, 'disposed');
    assert.equal(disposedWorker?.status, 'disposed');

    // Strictly read-only: zero files added or touched inside brainDir
    assert.deepEqual(readdirSync(swarmDir).sort(), beforeFiles);
    assert.equal(statSync(join(swarmDir, 'plan.json')).mtimeMs, beforePlanMtime);
    assert.equal(statSync(join(swarmDir, 'members.json')).mtimeMs, beforeMembersMtime);
  });

  it('rejects brain/ path-traversal swarmIds, symlink escapes, and > 64 KiB JSON files', () => {
    const root = makeTmpDir('ag-brain-sec-');
    const brainDir = join(root, 'brain');
    const outsideDir = join(root, 'outside');
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    // 1. Path traversal / unsafe swarmId rejection
    const badIds = [
      '',
      '.',
      '..',
      '../outside',
      '..\\outside',
      'foo/bar',
      'foo\\bar',
      'a..b',
      '-leading-dash',
      'trailing.',
      'bad.lock',
      'C:drive',
      'bad\0null',
    ];
    for (const bad of badIds) {
      assert.equal(validateSwarmId(bad), false, `Expected validateSwarmId(${JSON.stringify(bad)}) to be false`);
      assert.throws(
        () => readLocalSwarmData(bad, { brainDirs: [brainDir] }),
        (err) => err instanceof SwarmContainmentError && err.code === 'INVALID_SWARM_ID',
        `Expected INVALID_SWARM_ID for ${JSON.stringify(bad)}`,
      );
    }

    // 2. Directory symlink/junction escape outside brainDir
    const outsideSwarmTarget = join(outsideDir, 'stolen-swarm');
    mkdirSync(join(outsideSwarmTarget, '.system_generated', 'swarm'), { recursive: true });
    writeFileSync(
      join(outsideSwarmTarget, '.system_generated', 'swarm', 'members.json'),
      JSON.stringify({ title: 'Escaped', members: {} }),
      'utf8',
    );
    const linkType = process.platform === 'win32' ? 'junction' : 'dir';
    symlinkSync(outsideSwarmTarget, join(brainDir, 'escaped-swarm'), linkType);

    assert.throws(
      () => readContainedSwarmJson(brainDir, 'escaped-swarm', 'members.json'),
      (err) => err instanceof SwarmContainmentError && err.code === 'SYMLINK_ESCAPE',
    );

    // Nested .system_generated/swarm symlink escape
    const nestedSwarmRoot = join(brainDir, 'nested-escape', '.system_generated');
    mkdirSync(nestedSwarmRoot, { recursive: true });
    symlinkSync(
      join(outsideSwarmTarget, '.system_generated', 'swarm'),
      join(nestedSwarmRoot, 'swarm'),
      linkType,
    );
    assert.throws(
      () => readLocalSwarmData('nested-escape', { brainDirs: [brainDir] }),
      (err) => err instanceof SwarmContainmentError && err.code === 'SYMLINK_ESCAPE',
    );

    // File symlink escape (when OS grants file symlink privilege)
    const fileLinkSwarmDir = writeSwarmDir(brainDir, 'file-link-swarm', {});
    const outsideFile = join(outsideDir, 'secret.json');
    writeFileSync(outsideFile, JSON.stringify({ title: 'Secret', members: {} }), 'utf8');
    let fileSymlinkCreated = false;
    try {
      symlinkSync(outsideFile, join(fileLinkSwarmDir, 'members.json'), 'file');
      fileSymlinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode may return EPERM for file symlinks
    }
    if (fileSymlinkCreated) {
      assert.throws(
        () => readContainedSwarmJson(brainDir, 'file-link-swarm', 'members.json'),
        (err) => err instanceof SwarmContainmentError && err.code === 'SYMLINK_ESCAPE',
      );
    }

    // 3. > 64 KiB JSON cap rejection
    const oversizedPayload = JSON.stringify({
      goal: { title: 'Too Big', line: 'x'.repeat(MAX_SWARM_JSON_BYTES + 1024) },
      threads: [],
    });
    assert.ok(Buffer.byteLength(oversizedPayload, 'utf8') > MAX_SWARM_JSON_BYTES);
    writeSwarmDir(brainDir, 'oversized-swarm', {
      'plan.json': oversizedPayload,
    });
    assert.throws(
      () => readContainedSwarmJson(brainDir, 'oversized-swarm', 'plan.json'),
      (err) => err instanceof SwarmContainmentError && err.code === 'FILE_TOO_LARGE',
    );

    // 4. Unscoped discovery gracefully skips bad/escaped/oversized swarms without crashing valid ones
    writeSwarmDir(brainDir, 'valid-swarm-1', {
      'members.json': { title: 'Valid Swarm', members: { coordinator: { role: 'coordinator', killed: false } } },
    });
    const correlator = new SwarmCorrelator({ brainDirs: [brainDir] });
    const discovered = correlator.correlateWorkstreams({ sessions: [] });
    assert.equal(discovered.length, 1);
    assert.equal(discovered[0].swarmId, 'valid-swarm-1');
  });

  it('builds builtin swarm_board-compatible RemoteBoardViewerDoc snapshots, deltas, and rosterOnly payloads', () => {
    const brainDir = makeTmpDir('ag-brain-viewer-');
    const swarmId = 'swarm-viewer-001';
    const now = new Date().toISOString();
    writeSwarmDir(brainDir, swarmId, {
      'members.json': {
        title: 'Viewer Parity Swarm',
        members: {
          coordinator: {
            conversation_id: swarmId,
            role: 'coordinator',
            phase: 'RUNNING',
            wake_mode: 'mentions',
            wait_since: 2,
            last_read_seq: 2,
            killed: false,
          },
        },
      },
      'board.jsonl': [
        JSON.stringify({ seq: 1, agent: 'coordinator', text: '@builder start build', time: now }),
        JSON.stringify({ seq: 2, agent: 'builder', text: '@coordinator build running', time: now }),
        JSON.stringify({ seq: 3, agent: 'builder', text: '@coordinator [done] green', time: now }),
      ].join('\n') + '\n',
    });

    const correlator = new SwarmCorrelator({
      brainDirs: [brainDir],
      localHostId: 'local-node-1',
      localDisplayName: 'WORKSTATION-01',
    });

    const remoteSess = makeRemoteSession({
      sessionId: 'sess-v-1',
      hostId: 'remote-node-2',
      lifecycle: 'running',
      swarmContext: { swarmId, workerName: 'builder', role: 'worker' },
    });

    const fullDoc = RemoteBoardViewerDocSchema.parse(
      correlator.buildRemoteBoardViewerDoc(
        { swarmId, since: 0 },
        {
          sessions: [remoteSess],
          hostDisplayNames: new Map([['remote-node-2', 'SERVER-01']]),
        },
      ),
    );
    assert.equal(fullDoc.swarm_id, swarmId);
    assert.equal(fullDoc.title, 'Viewer Parity Swarm');
    assert.equal(fullDoc.since, 0);
    assert.equal(fullDoc.head, 3);
    assert.equal(fullDoc.messages.length, 3);
    assert.equal(fullDoc.members['coordinator']?.node_id, 'local-node-1');
    assert.equal(fullDoc.members['coordinator']?.owner_kind, 'AGENT');
    assert.equal(fullDoc.members['coordinator']?.owner_label, 'coordinator@WORKSTATION-01');
    assert.equal(fullDoc.members['builder']?.node_id, 'remote-node-2');
    assert.equal(fullDoc.members['builder']?.owner_kind, 'AGENT');
    assert.equal(fullDoc.members['builder']?.owner_label, 'builder@SERVER-01');
    assert.equal(fullDoc.members['builder']?.phase, 'RUNNING');
    assert.ok(fullDoc.members['builder']?.updated_at);

    // Delta since=2 returns ONLY seq 3
    const deltaDoc = RemoteBoardViewerDocSchema.parse(
      correlator.buildRemoteBoardViewerDoc(
        { swarmId, since: 2 },
        {
          sessions: [remoteSess],
          hostDisplayNames: new Map([['remote-node-2', 'SERVER-01']]),
        },
      ),
    );
    assert.equal(deltaDoc.since, 2);
    assert.equal(deltaDoc.head, 3);
    assert.deepEqual(
      deltaDoc.messages.map((m) => m.seq),
      [3],
    );

    // rosterOnly omits messages while keeping full member roster
    const rosterDoc = RemoteBoardViewerDocSchema.parse(
      correlator.buildRemoteBoardViewerDoc(
        { swarmId, rosterOnly: true },
        {
          sessions: [remoteSess],
          hostDisplayNames: new Map([['remote-node-2', 'SERVER-01']]),
        },
      ),
    );
    assert.equal(rosterDoc.messages.length, 0);
    assert.ok(rosterDoc.members['builder']);
  });

  it('classifies retired local workers via bounded >64 KiB board.jsonl scan without false failures, zeroes activeWorkerCount on idle swarms, and settles historical threads', () => {
    const brainDir = makeTmpDir('ag-brain-hist-');
    const histSwarmId = 'hist-local-swarm-01';
    const activeSwarmId = 'active-local-swarm-02';
    const now = new Date().toISOString();

    // Build a >140 KiB board.jsonl (spanning multiple 64 KiB scan chunks) where [done] posts
    // occur at seq 1-4, far earlier than the 64 KiB viewer tail window.
    const boardLines = [
      JSON.stringify({ seq: 1, agent: 'early-done-worker', text: '@coordinator [done] built & verified module', time: now }),
      JSON.stringify({ seq: 2, agent: 'bold-done-worker', text: '@coordinator @verifier **[done]** docs landed', time: now }),
      JSON.stringify({ seq: 3, agent: 'done-then-failed-worker', text: '@coordinator [done] initial pass', time: now }),
      JSON.stringify({ seq: 4, agent: 'done-then-failed-worker', text: '@coordinator [failed] regression found during recheck', time: now }),
      JSON.stringify({ seq: 5, agent: 'quoted-done-worker', text: '@verifier Ready for review. On approval, please post `@coordinator [done]`', time: now }),
    ];
    const fillerPayload = 'F'.repeat(2048);
    for (let seq = 6; seq <= 80; seq += 1) {
      boardLines.push(
        JSON.stringify({ seq, agent: 'monitor', text: `heartbeat ${seq} ${fillerPayload}`, time: now }),
      );
    }
    const boardText = boardLines.join('\n') + '\n';
    assert.ok(Buffer.byteLength(boardText, 'utf8') > 140 * 1024, 'Expected multi-chunk >140 KiB board.jsonl');

    writeSwarmDir(brainDir, histSwarmId, {
      'plan.json': {
        goal: { title: 'Completed Historical Swarm' },
        tasks: {
          'early-done-worker': 'Early build',
          'bold-done-worker': 'Docs',
          'quoted-done-worker': 'Review handoff',
          monitor: 'Stall monitor',
        },
        threads: [
          { id: 't-build', title: 'Build & Docs', tasks: ['early-done-worker', 'bold-done-worker'] },
          { id: 't-verify-coord', title: 'Verify with Coordinator', tasks: ['quoted-done-worker', 'coordinator'] },
          { id: 't-monitor-only', title: 'Health Monitoring', tasks: ['monitor'] },
        ],
      },
      'members.json': {
        title: 'Completed Historical Swarm',
        members: {
          coordinator: { role: 'coordinator', phase: 'RUNNING', desired_state: 'RUNNING', wake_mode: 'mentions', killed: false },
          monitor: { role: 'worker', phase: 'RUNNING', desired_state: 'RUNNING', wake_mode: 'anything', killed: false },
          'early-done-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', wake_mode: 'working', killed: true },
          'bold-done-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', wake_mode: 'working', killed: true },
          'done-then-failed-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', wake_mode: 'working', killed: true },
          'quoted-done-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', wake_mode: 'working', killed: true },
          'no-post-retired-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', wake_mode: 'working', killed: true },
        },
      },
      'board.jsonl': boardText,
    });

    writeSwarmDir(brainDir, activeSwarmId, {
      'plan.json': {
        goal: { title: 'Live Active Local Swarm' },
        tasks: { 'active-worker': 'In progress', 'waiting-worker': 'Waiting' },
        threads: [
          { id: 't-active', title: 'Active Slice', tasks: ['active-worker'] },
          { id: 't-waiting', title: 'Idle Slice', tasks: ['waiting-worker'] },
        ],
      },
      'members.json': {
        title: 'Live Active Local Swarm',
        members: {
          coordinator: { role: 'coordinator', phase: 'RUNNING', desired_state: 'RUNNING', wake_mode: 'mentions', killed: false },
          'active-worker': { role: 'worker', phase: 'RUNNING', desired_state: 'RUNNING', wake_mode: 'working', killed: false },
          'waiting-worker': { role: 'worker', phase: 'RUNNING', desired_state: 'RUNNING', wake_mode: 'mentions', killed: false },
        },
      },
    });

    const correlator = new SwarmCorrelator({
      brainDirs: [brainDir],
      localHostId: 'local-pc1',
      localDisplayName: 'WORKSTATION-01',
    });

    const snapshots = correlator.correlateWorkstreams({ sessions: [], includeDisposed: true });
    assert.equal(snapshots.length, 2);

    const histSnap = SwarmWorkstreamSnapshotSchema.parse(
      snapshots.find((s) => s.swarmId === histSwarmId),
    );
    assert.equal(histSnap.source, 'local_only');
    assert.equal(histSnap.activeWorkerCount, 0, 'Parked coordinator/monitor must NOT count as active workers');

    const byName = new Map(histSnap.workers.map((w) => [w.workerName, w]));
    assert.equal(byName.get('early-done-worker')?.status, 'completed');
    assert.equal(byName.get('early-done-worker')?.landingStatus, undefined);
    assert.equal(byName.get('bold-done-worker')?.status, 'completed');
    assert.equal(byName.get('done-then-failed-worker')?.status, 'killed', 'Later explicit failure clears done -> killed (never failed)');
    assert.equal(byName.get('quoted-done-worker')?.status, 'killed', 'Quoted [done] in body must not false-match leading [done]');
    assert.equal(byName.get('no-post-retired-worker')?.status, 'killed');
    assert.equal(byName.get('coordinator')?.status, 'waiting');
    assert.equal(byName.get('monitor')?.status, 'waiting');
    assert.equal(
      histSnap.workers.some((w) => w.status === 'failed'),
      false,
      'Retired local workers must never be classified as failed',
    );

    const threadsById = new Map(histSnap.threads.map((t) => [t.threadId, t]));
    assert.equal(threadsById.get('t-build')?.status, 'done');
    assert.equal(threadsById.get('t-verify-coord')?.status, 'done');
    assert.equal(threadsById.get('t-monitor-only')?.status, 'done');
    assert.equal(threadsById.get('unassigned')?.status, 'done');

    const activeSnap = SwarmWorkstreamSnapshotSchema.parse(
      snapshots.find((s) => s.swarmId === activeSwarmId),
    );
    assert.equal(activeSnap.activeWorkerCount, 1, 'Only working/needs_input workers count toward activeWorkerCount');
    const activeThreads = new Map(activeSnap.threads.map((t) => [t.threadId, t]));
    assert.equal(activeThreads.get('t-active')?.status, 'active');
    assert.equal(activeThreads.get('t-waiting')?.status, 'queued');
  });

  it('guards against multi-mention ReDoS, handles UTF-8 chunk boundaries / malformed / >256 KiB lines, and distinguishes stale vs resumed working members', () => {
    const brainDir = makeTmpDir('ag-brain-edge-');
    const now = new Date().toISOString();

    // 1. ReDoS guard + UTF-8 multi-byte char straddling exact 64 KiB boundary + malformed JSONL + >256 KiB line
    const edgeSwarmId = 'chunk-redos-edge-01';
    const redosNonMatch = `${'@a  '.repeat(50)}${'@b\r\n'.repeat(50)}still working on diagnostics`;
    const redosMatch = `${'@coord  '.repeat(30)}@verifier,\r\n[done] completed multi-mention report`;

    const prefixLines = [
      JSON.stringify({ seq: 1, agent: 'redos-worker', text: redosNonMatch, time: now }),
      JSON.stringify({ seq: 2, agent: 'redos-done-worker', text: redosMatch, time: now }),
    ];
    let prefixText = prefixLines.join('\n') + '\n';
    // Pad with valid JSONL lines so that the 4-byte emoji '🚀' inside utf8-boundary-worker's line
    // straddles the exact 65536-byte (64 KiB) chunk boundary!
    const utf8LinePrefix = '{"seq":50,"agent":"utf8-boundary-worker","text":"@coordinator [done] ';
    const targetPrefixBytes = 65536 - Buffer.byteLength(utf8LinePrefix, 'utf8') - 2; // 2 bytes of 4-byte 🚀 in chunk 0, 2 bytes in chunk 1
    let seq = 3;
    while (Buffer.byteLength(prefixText, 'utf8') + 200 < targetPrefixBytes) {
      const remaining = targetPrefixBytes - Buffer.byteLength(prefixText, 'utf8');
      const padLen = Math.min(1024, Math.max(0, remaining - 90));
      prefixText += JSON.stringify({ seq, agent: 'monitor', text: `pad-${seq}-${'x'.repeat(padLen)}`, time: now }) + '\n';
      seq += 1;
    }
    // Fine-tune exact byte alignment so '🚀' (4 UTF-8 bytes) spans offset 65534..65537
    const finePadNeeded = targetPrefixBytes - Buffer.byteLength(prefixText, 'utf8');
    if (finePadNeeded > 0) {
      // Pad with spaces before the newline of an innocuous comment-like malformed line, or adjust last JSON text
      const padLineOverhead = Buffer.byteLength('{"seq":49,"agent":"monitor","text":""}\n', 'utf8');
      if (finePadNeeded >= padLineOverhead) {
        prefixText += `{"seq":49,"agent":"monitor","text":"${'z'.repeat(finePadNeeded - padLineOverhead)}"}\n`;
      } else {
        prefixText += ' '.repeat(finePadNeeded - 1) + '\n';
      }
    }
    const boundaryLine = `${utf8LinePrefix}🚀 café boundary ok","time":"${now}"}\n`;
    const rocketByteOffset = Buffer.byteLength(prefixText, 'utf8') + Buffer.byteLength(utf8LinePrefix, 'utf8');
    assert.ok(
      rocketByteOffset < 65536 && rocketByteOffset + 4 > 65536,
      `Expected 4-byte UTF-8 emoji to straddle 65536-byte boundary (start=${rocketByteOffset})`,
    );

    const malformedLine = '{malformed-ndjson-line-without-closing-brace\n';
    const oversizedLine = JSON.stringify({
      seq: 51,
      agent: 'oversized-worker',
      text: `@coordinator [done] ${'Q'.repeat(270 * 1024)}`,
      time: now,
    }) + '\n';
    assert.ok(Buffer.byteLength(oversizedLine, 'utf8') > 256 * 1024);
    const afterOversizedLine = JSON.stringify({
      seq: 52,
      agent: 'after-oversized-worker',
      text: '@coordinator [done] survived oversized line',
      time: now,
    }) + '\n';

    const edgeBoard = prefixText + boundaryLine + malformedLine + oversizedLine + afterOversizedLine;
    writeSwarmDir(brainDir, edgeSwarmId, {
      'members.json': {
        title: 'Chunk & ReDoS Edge Swarm',
        members: {
          coordinator: { role: 'coordinator', phase: 'RUNNING', wake_mode: 'mentions', killed: false },
          'redos-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
          'redos-done-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
          'utf8-boundary-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
          'oversized-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
          'after-oversized-worker': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
        },
      },
      'board.jsonl': edgeBoard,
    });

    // Dedicated ReDoS timing guard on adversarial multi-mention strings (<50ms)
    const redosBenchId = 'redos-bench-00';
    const redosBenchBoard = [
      JSON.stringify({ seq: 1, agent: 'bench-a', text: `${'@a '.repeat(40)}still running`, time: now }),
      JSON.stringify({ seq: 2, agent: 'bench-b', text: redosNonMatch, time: now }),
      JSON.stringify({ seq: 3, agent: 'bench-c', text: redosMatch, time: now }),
    ].join('\n') + '\n';
    writeSwarmDir(brainDir, redosBenchId, {
      'members.json': {
        title: 'ReDoS Bench',
        members: {
          'bench-a': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
          'bench-b': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
          'bench-c': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
        },
      },
      'board.jsonl': redosBenchBoard,
    });
    const redosBenchCorrelator = new SwarmCorrelator({ brainDirs: [brainDir] });
    const tRedos0 = performance.now();
    const [redosBenchSnap] = redosBenchCorrelator.correlateWorkstreams({ sessions: [], swarmId: redosBenchId });
    const redosElapsedMs = performance.now() - tRedos0;
    assert.ok(redosElapsedMs < 50, `Expected ReDoS guard (<50ms), took ${redosElapsedMs.toFixed(1)}ms`);
    assert.equal(redosBenchSnap.workers.find((w) => w.workerName === 'bench-a')?.status, 'killed');
    assert.equal(redosBenchSnap.workers.find((w) => w.workerName === 'bench-b')?.status, 'killed');
    assert.equal(redosBenchSnap.workers.find((w) => w.workerName === 'bench-c')?.status, 'completed');

    const t0 = performance.now();
    const edgeCorrelator = new SwarmCorrelator({ brainDirs: [brainDir] });
    const [edgeSnap] = edgeCorrelator.correlateWorkstreams({ sessions: [], swarmId: edgeSwarmId });
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 250, `Expected linear O(N) chunked board scan (<250ms), took ${elapsedMs.toFixed(1)}ms`);
    assert.ok(edgeSnap);
    SwarmWorkstreamSnapshotSchema.parse(edgeSnap);

    const edgeWorkers = new Map(edgeSnap.workers.map((w) => [w.workerName, w]));
    assert.equal(edgeWorkers.get('redos-worker')?.status, 'killed');
    assert.equal(edgeWorkers.get('redos-done-worker')?.status, 'completed');
    assert.equal(edgeWorkers.get('utf8-boundary-worker')?.status, 'completed');
    assert.equal(edgeWorkers.get('oversized-worker')?.status, 'killed');
    assert.equal(edgeWorkers.get('after-oversized-worker')?.status, 'completed');

    // 2. Stale wake_mode='working' cases:
    // (a) Coordinator posted [done] at board head yet members.json still says wake_mode='working', killed=false
    const doneAtHeadSwarmId = 'coord-done-at-head-02';
    writeSwarmDir(brainDir, doneAtHeadSwarmId, {
      'plan.json': {
        goal: { title: 'Coordinator Done At Head' },
        threads: [{ id: 't-main', title: 'Main', tasks: ['worker-a'] }],
      },
      'members.json': {
        title: 'Coordinator Done At Head',
        members: {
          coordinator: {
            role: 'coordinator',
            phase: 'RUNNING',
            desired_state: 'RUNNING',
            wake_mode: 'working',
            last_nudged_seq: 20,
            killed: false,
          },
          'worker-a': { role: 'worker', phase: 'KILLED', desired_state: 'KILLED', killed: true },
        },
      },
      'board.jsonl': [
        JSON.stringify({ seq: 19, agent: 'worker-a', text: '@coordinator [done] delivered', time: now }),
        JSON.stringify({ seq: 20, agent: 'coordinator', text: '[done] All work complete and delivered.', time: now }),
      ].join('\n') + '\n',
    });

    // (b) Abandoned worker (>24h stale) still stuck in wake_mode='working' without [done]
    const abandonedSwarmId = 'abandoned-working-03';
    writeSwarmDir(brainDir, abandonedSwarmId, {
      'plan.json': {
        goal: { title: 'Abandoned Swarm' },
        threads: [{ id: 't-abandoned', title: 'Abandoned Task', tasks: ['stuck-worker'] }],
      },
      'members.json': {
        title: 'Abandoned Swarm',
        members: {
          coordinator: { role: 'coordinator', phase: 'RUNNING', wake_mode: 'mentions', killed: false },
          'stuck-worker': { role: 'worker', phase: 'RUNNING', wake_mode: 'working', killed: false },
        },
      },
    });

    // (c) Resumed multi-phase coordinator (fresh, <24h): earlier [done] at seq 10, newer board head at seq 12
    const resumedSwarmId = 'resumed-multiphase-04';
    writeSwarmDir(brainDir, resumedSwarmId, {
      'members.json': {
        title: 'Resumed Multi-Phase Swarm',
        members: {
          coordinator: {
            role: 'coordinator',
            phase: 'RUNNING',
            wake_mode: 'working',
            last_nudged_seq: 12,
            killed: false,
          },
          'phase2-verifier': { role: 'worker', phase: 'RUNNING', wake_mode: 'mentions', killed: false },
        },
      },
      'board.jsonl': [
        JSON.stringify({ seq: 10, agent: 'coordinator', text: '[done] Phase 1 complete', time: now }),
        JSON.stringify({ seq: 12, agent: 'phase2-verifier', text: '@coordinator Phase 2 findings ready', time: now }),
      ].join('\n') + '\n',
    });

    // Fresh clock (now): doneAtHead settles immediately; resumed stays active
    const freshNowMs = Date.now();
    const freshCorrelator = new SwarmCorrelator({
      brainDirs: [brainDir],
      nowMs: () => freshNowMs,
      staleWorkingMs: 24 * 60 * 60 * 1000,
    });
    const [doneHeadSnap] = freshCorrelator.correlateWorkstreams({ sessions: [], swarmId: doneAtHeadSwarmId });
    assert.equal(doneHeadSnap.activeWorkerCount, 0);
    assert.equal(
      doneHeadSnap.workers.find((w) => w.workerName === 'coordinator')?.status,
      'completed',
    );
    assert.equal(doneHeadSnap.threads.every((t) => t.status === 'done'), true);

    const [resumedSnap] = freshCorrelator.correlateWorkstreams({ sessions: [], swarmId: resumedSwarmId });
    assert.equal(resumedSnap.activeWorkerCount, 1, 'Resumed multi-phase coordinator (doneSeq < headSeq) must remain active');
    assert.equal(
      resumedSnap.workers.find((w) => w.workerName === 'coordinator')?.status,
      'working',
    );

    // Future clock (+48h): abandoned working swarm (>24h stale) is demoted to waiting & 0 active
    const staleCorrelator = new SwarmCorrelator({
      brainDirs: [brainDir],
      nowMs: () => freshNowMs + 48 * 60 * 60 * 1000,
      staleWorkingMs: 24 * 60 * 60 * 1000,
    });
    const [abandonedSnap] = staleCorrelator.correlateWorkstreams({ sessions: [], swarmId: abandonedSwarmId });
    assert.equal(abandonedSnap.activeWorkerCount, 0, 'Abandoned >24h wake_mode=working must not remain active');
    assert.equal(
      abandonedSnap.workers.find((w) => w.workerName === 'stuck-worker')?.status,
      'waiting',
    );
    assert.equal(abandonedSnap.threads.find((t) => t.threadId === 't-abandoned')?.status, 'queued');
  });
});

describe('SessionStreamRingBuffer Bounding, Live Ingestion & Pruning', () => {
  it('enforces max 500 entries and max 512 KiB per session, clamping oversized single entries', () => {
    const countRing = new SessionStreamRingBuffer({ maxEntries: 500, maxBytes: 512 * 1024 });
    const now = new Date().toISOString();
    for (let i = 1; i <= 600; i += 1) {
      countRing.push({
        eventSeq: i,
        timestamp: now,
        type: 'turn.delta',
        channel: 'message',
        text: `chunk-${i}`,
      });
    }
    assert.equal(countRing.size, 500);
    assert.equal(countRing.evictedCount, 100);
    assert.equal(countRing.lastEventSeq, 600);
    const fullRead = countRing.read(0, 500);
    assert.equal(fullRead.entries.length, 500);
    assert.equal(fullRead.entries[0].eventSeq, 101);
    assert.equal(fullRead.entries[499].eventSeq, 600);
    assert.equal(fullRead.truncated, true);

    const tailRead = countRing.read(595, 50);
    assert.deepEqual(
      tailRead.entries.map((e) => e.eventSeq),
      [596, 597, 598, 599, 600],
    );

    // Byte-budget eviction (512 KiB)
    const byteRing = new SessionStreamRingBuffer({ maxEntries: 500, maxBytes: 512 * 1024 });
    const chunk64k = 'X'.repeat(64 * 1024);
    for (let i = 1; i <= 12; i += 1) {
      byteRing.push({
        eventSeq: i,
        timestamp: now,
        type: 'turn.diff',
        path: `src/file-${i}.ts`,
        diff: chunk64k,
      });
    }
    assert.ok(byteRing.totalBytes <= 512 * 1024, `totalBytes=${byteRing.totalBytes} exceeded 512 KiB`);
    assert.ok(byteRing.size < 12);
    assert.ok(byteRing.evictedCount > 0);

    // Single entry exceeding maxBytes is safely clamped
    const smallCapRing = new SessionStreamRingBuffer({ maxEntries: 10, maxBytes: 2048 });
    smallCapRing.push({
      eventSeq: 1,
      timestamp: now,
      type: 'turn.diff',
      path: 'big.diff',
      diff: 'D'.repeat(10_000),
    });
    assert.ok(smallCapRing.totalBytes <= 2048);
    assert.equal(smallCapRing.read(0, 10).truncated, true);
  });

  it('populates LocalHubService session stream from live EventEnvelopes and prunes on session dispose', async () => {
    const dir = makeTmpDir('ag-hub-stream-');
    const remoteKp = generateEd25519KeyPair();
    const card = {
      schemaVersion: 1,
      hostId: remoteKp.hostId,
      displayName: 'stream-host',
      publicKeyPem: remoteKp.publicKeyPem,
      daemonVersion: '1.2.1',
      resources: {
        platform: 'linux',
        arch: 'x64',
        cpuCount: 4,
        memoryBytes: 8 * 1024 ** 3,
        freeMemoryBytes: 4 * 1024 ** 3,
      },
      drivers: [],
      transports: [{ kind: 'https-mtls', endpoint: 'https://stream-host.test:8443' }],
      workspaces: [],
      maxAllowedMode: 'bridged',
      activeSessions: 0,
      pendingCreations: 0,
      issuedAt: new Date().toISOString(),
    };

    const store = new LocalHubStore(dir);
    const service = new LocalHubService({
      store,
      brainDirs: [],
      transportFactory: (cfg) => ({
        kind: cfg.kind,
        hostId: cfg.hostId,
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
          if (req.method === 'session/dispose') {
            return { status: 'disposed', worktreeRemoved: true };
          }
          throw new Error(`Unexpected method ${req.method}`);
        },
      }),
    });

    const token = createPairingToken({
      displayName: card.displayName,
      publicKeyPem: remoteKp.publicKeyPem,
      privateKeyPem: remoteKp.privateKeyPem,
      endpoints: [{ kind: 'https-mtls', endpoint: 'https://stream-host.test:8443' }],
    });
    service.pairHost({ pairingToken: encodePairingToken(token) });

    const now = new Date().toISOString();
    const events = [
      { eventSeq: 1, type: 'turn.started', payload: { turnId: 'turn-1' } },
      { eventSeq: 2, type: 'turn.delta', payload: { channel: 'thought', text: 'Planning fix' } },
      { eventSeq: 3, type: 'turn.delta', payload: { channel: 'message', text: 'Applying patch' } },
      {
        eventSeq: 4,
        type: 'turn.tool_call',
        payload: { toolName: 'edit_file', status: 'completed', summary: 'Updated src/app.ts' },
      },
      {
        eventSeq: 5,
        type: 'turn.diff',
        payload: { path: 'src/app.ts', diff: '@@ -1 +1 @@\n-old\n+new\n' },
      },
      {
        eventSeq: 6,
        type: 'approval.requested',
        payload: {
          approval: {
            approvalId: 'apr-stream-1',
            hostId: remoteKp.hostId,
            sessionId: 'sess-live-1',
            turnId: 'turn-1',
            kind: 'tool_permission',
            sourceAgent: 'primary',
            toolName: 'run_command',
            toolSummary: 'npm test',
            argumentsPreview: '{}',
            reasonForEscalation: 'bridged_mode',
            options: [{ optionId: 'allow_once', label: 'Allow', kind: 'allow_once' }],
            createdAt: now,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
            status: 'pending',
          },
        },
      },
      { eventSeq: 7, type: 'turn.completed', payload: { stopReason: 'end_turn', text: 'Done' } },
    ];

    for (const ev of events) {
      service.ingestEvent({
        eventSeq: ev.eventSeq,
        eventId: `${remoteKp.hostId}:${ev.eventSeq}`,
        hostId: remoteKp.hostId,
        sessionId: 'sess-live-1',
        turnId: 'turn-1',
        type: ev.type,
        timestamp: now,
        payload: ev.payload,
      });
    }

    const streamAll = service.getSessionStream('sess-live-1', 0, 50);
    assert.equal(streamAll.hostId, remoteKp.hostId);
    assert.equal(streamAll.lastEventSeq, 7);
    assert.equal(streamAll.entries.length, 7);
    for (const entry of streamAll.entries) {
      SessionStreamEntrySchema.parse(entry);
    }
    assert.equal(streamAll.entries[1].channel, 'thought');
    assert.equal(streamAll.entries[3].toolName, 'edit_file');
    assert.equal(streamAll.entries[4].path, 'src/app.ts');

    const streamDelta = service.getSessionStream({
      hostId: remoteKp.hostId,
      sessionId: 'sess-live-1',
      afterEventSeq: 4,
      limit: 10,
    });
    assert.deepEqual(
      streamDelta.entries.map((e) => e.eventSeq),
      [5, 6, 7],
    );

    // Prune cleanly on disposeSession
    await service.disposeSession({
      hostId: remoteKp.hostId,
      sessionId: 'sess-live-1',
      removeWorktree: true,
    });
    const afterDispose = service.getSessionStream('sess-live-1');
    assert.equal(afterDispose.entries.length, 0);
    assert.equal(afterDispose.lastEventSeq, 0);
  });
});

describe('LocalHubService.computeHealthAlerts() Proactive Health & Redaction', () => {
  it('emits attestation_expiring (<=7d), attestation_expired (<=0), optional host-attestation, relay_quota_exhausted, and transport_degraded with ZERO secret leakage', async () => {
    const dir = makeTmpDir('ag-hub-alerts-');
    const store = new LocalHubStore(dir);
    const remoteKp = generateEd25519KeyPair();

    const card = {
      schemaVersion: 1,
      hostId: remoteKp.hostId,
      displayName: 'SERVER-01',
      publicKeyPem: remoteKp.publicKeyPem,
      daemonVersion: '1.2.1',
      resources: {
        platform: 'win32',
        arch: 'x64',
        cpuCount: 16,
        memoryBytes: 32 * 1024 ** 3,
        freeMemoryBytes: 16 * 1024 ** 3,
      },
      drivers: [],
      transports: [
        { kind: 'overlay-https', endpoint: 'https://server-01.ts.net:8443' },
        { kind: 'relay-wss-e2ee', endpoint: 'wss://broker.example.workers.dev/relay' },
        { kind: 'https-mtls', endpoint: 'https://server-01.test:8443' },
      ],
      workspaces: [],
      maxAllowedMode: 'turbo',
      activeSessions: 0,
      pendingCreations: 0,
      issuedAt: new Date().toISOString(),
    };

    let mockRelayQuotaExhausted = false;
    let mockActiveKind = 'overlay-https';

    const service = new LocalHubService({
      store,
      brainDirs: [],
      transportFactory: (cfg) => ({
        kind: cfg.kind,
        hostId: cfg.hostId,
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
        getActiveTransportKind() {
          return mockActiveKind;
        },
        getActiveTransportKinds() {
          return ['overlay-https', 'relay-wss-e2ee', 'https-mtls'];
        },
        isRelayQuotaExhausted() {
          return mockRelayQuotaExhausted;
        },
        async subscribeEvents() {
          return () => {};
        },
        async invoke() {
          return card;
        },
      }),
    });

    const token = createPairingToken({
      displayName: card.displayName,
      publicKeyPem: remoteKp.publicKeyPem,
      privateKeyPem: remoteKp.privateKeyPem,
      endpoints: [
        { kind: 'overlay-https', endpoint: 'https://server-01.ts.net:8443' },
        { kind: 'relay-wss-e2ee', endpoint: 'wss://broker.example.workers.dev/relay' },
        { kind: 'https-mtls', endpoint: 'https://server-01.test:8443' },
      ],
    });
    service.pairHost({ pairingToken: encodePairingToken(token) });

    const nowMs = Date.now();
    // 1. Healthy 20-day attestation: manually paired host without ownerSub triggers legacy_peer_missing_owner_identity once signed in
    store.saveAuthSession(
      makeLocalAuthSession(service.identity, new Date(nowMs + 20 * 86_400_000).toISOString()),
    );
    const legacyAlerts = service.computeHealthAlerts({ nowMs });
    assert.equal(legacyAlerts.length, 1);
    assert.equal(legacyAlerts[0].kind, 'legacy_peer_missing_owner_identity');
    assert.equal(legacyAlerts[0].hostId, remoteKp.hostId);

    // Attach verified ownerSub to the known host -> zero alerts
    const pairedHost = store.loadKnownHosts().find((h) => h.hostId === remoteKp.hostId);
    assert.ok(pairedHost);
    store.upsertKnownHost({ ...pairedHost, ownerSub: 'user-sub-123' });
    const healthyAlerts = service.computeHealthAlerts({ nowMs });
    assert.equal(healthyAlerts.length, 0);

    // 2. Expiring in 5 days (<= 7d) -> attestation_expiring warn, strictly redacted
    store.saveAuthSession(
      makeLocalAuthSession(service.identity, new Date(nowMs + 5 * 86_400_000).toISOString()),
    );
    const expiringAlerts = service.computeHealthAlerts({ nowMs });
    assert.equal(expiringAlerts.length, 1);
    const expiring = AuthHealthWarningSchema.parse(expiringAlerts[0]);
    assert.equal(expiring.kind, 'attestation_expiring');
    assert.equal(expiring.severity, 'warn');
    assert.equal(expiring.daysRemaining, 5);
    const expiringJson = JSON.stringify(expiringAlerts);
    assert.equal(expiringJson.includes('BROKER_SESSION_SECRET_TOKEN_DO_NOT_LEAK'), false);
    assert.equal(expiringJson.includes('DEV_SIG_SENSITIVE_VALUE'), false);
    assert.equal(expiringJson.includes('BRK_SIG_SENSITIVE_VALUE'), false);
    assert.equal(expiringJson.includes('BEGIN PUBLIC KEY'), false);

    // 3. Expired 2 days ago -> attestation_expired error
    store.saveAuthSession(
      makeLocalAuthSession(service.identity, new Date(nowMs - 2 * 86_400_000).toISOString()),
    );
    const expiredAlerts = service.computeHealthAlerts({ nowMs });
    const expired = expiredAlerts.find((a) => a.kind === 'attestation_expired');
    assert.ok(expired);
    assert.equal(expired.severity, 'error');
    assert.equal(expired.daysRemaining, 0);

    // 4. Optional keys/host-attestation.json expiring in 3 days
    const daemonKp = generateEd25519KeyPair();
    writeFileSync(
      join(store.keysDir, 'host-attestation.json'),
      JSON.stringify(makeSignedAttestation(daemonKp, new Date(nowMs + 3 * 86_400_000).toISOString())),
      'utf8',
    );
    const withHostAttest = service.computeHealthAlerts({ nowMs });
    assert.ok(
      withHostAttest.some(
        (a) =>
          a.kind === 'attestation_expiring' &&
          a.hostId === daemonKp.hostId &&
          a.daysRemaining === 3,
      ),
    );

    // 5. relay_quota_exhausted + transport_degraded failover alerts surfaced in listHosts & getFleetState
    mockRelayQuotaExhausted = true;
    mockActiveKind = 'https-mtls';
    const listed = await service.listHosts({ includeOffline: true });
    assert.ok(Array.isArray(listed.healthAlerts));
    assert.ok(
      listed.healthAlerts.some(
        (a) => a.kind === 'relay_quota_exhausted' && a.hostId === remoteKp.hostId,
      ),
    );
    assert.ok(
      listed.healthAlerts.some(
        (a) => a.kind === 'transport_degraded' && a.hostId === remoteKp.hostId,
      ),
    );

    const fleetState = await service.getFleetState({ includeOffline: true });
    assert.ok(Array.isArray(fleetState.healthAlerts));
    assert.ok(fleetState.healthAlerts.some((a) => a.kind === 'attestation_expired'));
    assert.ok(fleetState.healthAlerts.some((a) => a.kind === 'relay_quota_exhausted'));
    for (const alert of fleetState.healthAlerts) {
      AuthHealthWarningSchema.parse(alert);
    }
    const allAlertsJson = JSON.stringify(fleetState.healthAlerts);
    assert.equal(allAlertsJson.includes('BROKER_SESSION_SECRET_TOKEN_DO_NOT_LEAK'), false);
    assert.equal(allAlertsJson.includes('DEV_SIG_SENSITIVE_VALUE'), false);
    assert.equal(allAlertsJson.includes('BRK_SIG_SENSITIVE_VALUE'), false);
  });

  it('skips __proto__, constructor, and prototype keys when indexing parsed swarm JSON records', () => {
    const root = makeTmpDir('ag-brain-proto-');
    const brainDir = join(root, 'brain');
    const swarmId = 'proto-hygiene-01';
    const swarmDir = join(brainDir, swarmId, '.system_generated', 'swarm');
    mkdirSync(swarmDir, { recursive: true });
    writeFileSync(
      join(swarmDir, 'plan.json'),
      '{"goal":{"title":"Proto Guard"},"tasks":{"__proto__":"evil","constructor":"evil","prototype":"evil","safe-task":"real work"},"threads":[{"id":"t1","title":"Main","tasks":["safe-task"]}]}',
      'utf8',
    );
    writeFileSync(
      join(swarmDir, 'members.json'),
      '{"title":"Proto Guard","members":{"__proto__":{"role":"evil"},"constructor":{"role":"evil"},"prototype":{"role":"evil"},"safe-worker":{"role":"worker"}}}',
      'utf8',
    );

    const parsed = readLocalSwarmData(swarmId, { brainDirs: [brainDir] });
    assert.ok(parsed);
    assert.deepEqual(Object.keys(parsed.plan.tasks), ['safe-task']);
    assert.deepEqual(Object.keys(parsed.members.members), ['safe-worker']);
    assert.equal(Object.hasOwn(parsed.plan.tasks, '__proto__'), false);
    assert.equal(Object.hasOwn(parsed.members.members, 'constructor'), false);

    const correlator = new SwarmCorrelator({ brainDirs: [brainDir] });
    const viewerDoc = correlator.buildRemoteBoardViewerDoc({ swarmId }, { sessions: [] });
    assert.deepEqual(Object.keys(viewerDoc.members), ['safe-worker']);
    assert.equal(Object.hasOwn(viewerDoc.members, '__proto__'), false);
    assert.equal(Object.hasOwn(viewerDoc.members, 'constructor'), false);
    assert.equal(Object.hasOwn(viewerDoc.members, 'prototype'), false);
    assert.equal(({}).role, undefined);
  });
});
