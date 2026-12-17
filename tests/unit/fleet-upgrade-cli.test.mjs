import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';

import {
  createLocalIpcServer,
  deriveIpcEndpointPath,
  generateEd25519KeyPair,
  RemoteBoardViewerDocSchema,
} from '../../packages/protocol/dist/index.js';
import { LocalHubStore } from '../../packages/local-hub/dist/index.js';
import {
  AGENT_ENV_MARKERS,
  assertHumanCliPrivilege,
  assertNoRemovedUpgradeFlags,
  formatFleetUpgradeReport,
  formatHealthAlerts,
  formatHostsTable,
  formatWhoami,
  HumanPrivilegeError,
  isTerminalFleetUpgradeStatus,
  parseHostsUpgradeFilter,
  readLocalSwarmBoardDoc,
  REMOVED_FLEET_UPGRADE_FLAGS,
  runCli,
  runFleetUpgrade,
  toFleetUpgradeReport,
  validateSwarmId,
} from '../../packages/cli/dist/index.js';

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

function makeFleetUpgradeJob(overrides = {}) {
  return {
    jobId: 'job-upgrade-01',
    status: 'completed',
    dryRun: false,
    aborted: false,
    startedAt: '2026-12-17T00:00:00.000Z',
    finishedAt: '2026-12-17T00:01:00.000Z',
    targetVersion: '5.0.0',
    hosts: [
      {
        orderIndex: 0,
        hostId: 'bbbb2222bbbb2222',
        displayName: 'LAPTOP-01',
        role: 'remote',
        platform: 'win32',
        isLocal: false,
        status: 'upgraded',
        previousVersion: '4.9.0',
        daemonVersion: '5.0.0',
        sha256Verified: true,
        probeHealthy: true,
        updatedAt: '2026-12-17T00:00:30.000Z',
      },
      {
        orderIndex: 1,
        hostId: 'aaaa1111aaaa1111',
        displayName: 'WORKSTATION-01',
        role: 'local',
        platform: 'win32',
        isLocal: true,
        status: 'upgraded',
        previousVersion: '4.9.0',
        daemonVersion: '5.0.0',
        sha256Verified: true,
        probeHealthy: true,
        updatedAt: '2026-12-17T00:01:00.000Z',
      },
    ],
    ...overrides,
  };
}

function createLocalSwarmFixture(appDataDir, swarmId) {
  const swarmDir = join(appDataDir, 'brain', swarmId, '.system_generated', 'swarm');
  mkdirSync(swarmDir, { recursive: true });
  writeFileSync(
    join(swarmDir, 'members.json'),
    JSON.stringify(
      {
        title: 'Cross-Host Fleet Upgrade Swarm',
        members: {
          coordinator: {
            conversation_id: 'conv-coord-01',
            role: 'coordinator',
            wake_mode: 'mentions',
            last_read_seq: 1,
          },
          builder: {
            conversation_id: 'conv-builder-02',
            role: 'worker',
            last_read_seq: 1,
          },
        },
      },
      null,
      2,
    ),
    'utf8',
  );
  writeFileSync(
    join(swarmDir, 'board.jsonl'),
    JSON.stringify({
      seq: 1,
      agent: 'coordinator',
      text: '@builder start build verification',
      time: '2026-12-11T18:00:00.000Z',
    }) + '\n',
    'utf8',
  );
  return swarmDir;
}

describe('Plan C Component 4 — Human Privilege Guard for hosts upgrade', () => {
  it('assertHumanCliPrivilege("hosts upgrade") throws HumanPrivilegeError on any AGENT_ENV_MARKERS var or non-TTY', async () => {
    for (const marker of AGENT_ENV_MARKERS) {
      assert.throws(
        () => assertHumanCliPrivilege('hosts upgrade', { [marker]: 'active-agent-session' }, true),
        HumanPrivilegeError,
        `Expected hosts upgrade to fail closed when ${marker} is set`,
      );
      assert.throws(
        () =>
          assertHumanCliPrivilege(
            'hosts upgrade --dry-run',
            { [marker]: 'active-agent-session' },
            true,
          ),
        HumanPrivilegeError,
      );
    }

    assert.throws(
      () => assertHumanCliPrivilege('hosts upgrade', {}, false),
      HumanPrivilegeError,
      'Expected hosts upgrade to fail closed when stdin is non-TTY',
    );
    assert.doesNotThrow(
      () => assertHumanCliPrivilege('hosts upgrade', {}, true),
      'Expected hosts upgrade to succeed in clean interactive TTY',
    );

    // Read-only swarm viewer remains allowed in agent shells and non-TTY pipes
    assert.doesNotThrow(() =>
      assertHumanCliPrivilege('swarm', { ANTIGRAVITY_CONVERSATION_ID: 'agent-conv-1' }, false),
    );

    // End-to-end runCli check: refuses BEFORE touching bundles or Hub (isolated standard-policy configDir)
    const isoConfigDir = makeTmpDir('ag-upgrade-priv-iso-');
    const agentRes = await runCli(['hosts', 'upgrade', '--dry-run'], {
      configDir: isoConfigDir,
      env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-conv-99' },
      isTTY: true,
    });
    assert.equal(agentRes.exitCode, 1);
    assert.match(agentRes.stderr, /Security refusal/);

    const nonTtyRes = await runCli(['hosts', 'upgrade', '--dry-run'], {
      configDir: isoConfigDir,
      env: {},
      isTTY: false,
    });
    assert.equal(nonTtyRes.exitCode, 1);
    assert.match(nonTtyRes.stderr, /Security refusal/);
  });
});

describe('Plan C Component 4 — Fleet Upgrade CLI Delegation via Local Hub RPC (v5.0.0)', () => {
  it('rejects removed SSH/SCP push flags (--source-host, --source-cli, --source-installer) before contacting Local Hub', async () => {
    assert.deepEqual([...REMOVED_FLEET_UPGRADE_FLAGS], [
      'source-host',
      'source-cli',
      'source-installer',
    ]);

    assert.doesNotThrow(() => assertNoRemovedUpgradeFlags({}));
    assert.doesNotThrow(() => assertNoRemovedUpgradeFlags({ 'source-host': false }));
    for (const flag of REMOVED_FLEET_UPGRADE_FLAGS) {
      assert.throws(
        () => assertNoRemovedUpgradeFlags({ [flag]: '/tmp/bundle' }),
        /Unsupported flag\(s\):.*--source-.*removed in v5\.0\.0/,
      );
    }
    assert.throws(
      () =>
        assertNoRemovedUpgradeFlags({
          'source-host': '/a',
          'source-cli': '/b',
          'source-installer': '/c',
        }),
      /--source-host, --source-cli, --source-installer/,
    );

    const cfgDir = makeTmpDir('ag-upgrade-removed-flags-');
    let rpcCalls = 0;
    const mockClient = {
      async request() {
        rpcCalls += 1;
        return makeFleetUpgradeJob();
      },
    };

    for (const argv of [
      ['hosts', 'upgrade', '--source-host', '/tmp/host.mjs'],
      ['hosts', 'upgrade', '--source-cli', '/tmp/cli.mjs'],
      ['hosts', 'upgrade', '--source-installer', '/tmp/scripts'],
    ]) {
      const res = await runCli(argv, {
        configDir: cfgDir,
        env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
        isTTY: true,
        fleetUpgradeClient: mockClient,
      });
      assert.equal(res.exitCode, 1);
      assert.match(res.stderr, /Unsupported flag\(s\):.*removed in v5\.0\.0/);
    }
    assert.equal(rpcCalls, 0, 'Removed flags must fail before calling Local Hub IPC');
  });

  it('parses --hosts and --all filters and rejects conflicting --all + --hosts or invalid values', async () => {
    assert.equal(parseHostsUpgradeFilter(undefined, false), undefined);
    assert.equal(parseHostsUpgradeFilter(undefined, true), undefined);
    assert.equal(parseHostsUpgradeFilter('all', false), undefined);
    assert.equal(parseHostsUpgradeFilter('ALL', true), undefined);
    assert.deepEqual(parseHostsUpgradeFilter('h1, h2, h1, ', false), ['h1', 'h2']);

    assert.throws(
      () => parseHostsUpgradeFilter('h1,h2', true),
      /Cannot combine --all with a specific --hosts filter/,
    );
    assert.throws(() => parseHostsUpgradeFilter(' , , ', false), /Invalid --hosts value/);

    const cfgDir = makeTmpDir('ag-upgrade-filter-');
    let rpcCalls = 0;
    const mockClient = {
      async request() {
        rpcCalls += 1;
        return makeFleetUpgradeJob();
      },
    };

    const conflictRes = await runCli(['hosts', 'upgrade', '--all', '--hosts', 'bbbb2222bbbb2222'], {
      configDir: cfgDir,
      env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
      isTTY: true,
      fleetUpgradeClient: mockClient,
    });
    assert.equal(conflictRes.exitCode, 1);
    assert.match(conflictRes.stderr, /Cannot combine --all with a specific --hosts filter/);

    const bareHostsRes = await runCli(['hosts', 'upgrade', '--hosts'], {
      configDir: cfgDir,
      env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
      isTTY: true,
      fleetUpgradeClient: mockClient,
    });
    assert.equal(bareHostsRes.exitCode, 1);
    assert.match(bareHostsRes.stderr, /Invalid --hosts value/);

    const emptyVerRes = await runCli(['hosts', 'upgrade', '--version'], {
      configDir: cfgDir,
      env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
      isTTY: true,
      fleetUpgradeClient: mockClient,
    });
    assert.equal(emptyVerRes.exitCode, 1);
    assert.match(emptyVerRes.stderr, /Invalid --version value/);

    assert.equal(rpcCalls, 0);
  });

  it('delegates hosts upgrade to hub/runFleetUpgrade with --dry-run, --hosts, --all, --version, --skip-local, and --json', async () => {
    const cfgDir = makeTmpDir('ag-upgrade-delegate-');
    const calls = [];
    const client = {
      async request(method, params) {
        calls.push({ method, params });
        if (method === 'hub/runFleetUpgrade') {
          if (params.dryRun) {
            return makeFleetUpgradeJob({
              jobId: 'job-dry-1',
              dryRun: true,
              status: 'completed',
              hosts: [
                {
                  orderIndex: 0,
                  hostId: 'bbbb2222bbbb2222',
                  displayName: 'LAPTOP-01',
                  role: 'remote',
                  platform: 'win32',
                  isLocal: false,
                  status: 'planned',
                  detail: 'Dry-run: would upgrade remote host LAPTOP-01 via host/applyUpdate RPC.',
                  updatedAt: '2026-12-17T00:00:00.000Z',
                },
              ],
            });
          }
          return makeFleetUpgradeJob({
            jobId: 'job-live-1',
            targetVersion: params.expectedVersion,
            status: 'completed',
          });
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    };

    const dryRes = await runCli(['hosts', 'upgrade', '--dry-run', '--json'], {
      configDir: cfgDir,
      env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
      isTTY: true,
      fleetUpgradeClient: client,
      fleetUpgradePollIntervalMs: 0,
    });
    assert.equal(dryRes.exitCode, 0, dryRes.stderr);
    const dryJson = JSON.parse(dryRes.stdout);
    assert.equal(dryJson.ok, true);
    assert.equal(dryJson.dryRun, true);
    assert.equal(dryJson.jobId, 'job-dry-1');
    assert.equal(dryJson.results[0].status, 'planned');
    assert.deepEqual(calls[0], {
      method: 'hub/runFleetUpgrade',
      params: { dryRun: true, skipLocal: false },
    });

    const scopedRes = await runCli(
      [
        'hosts',
        'upgrade',
        '--hosts',
        'bbbb2222bbbb2222,cccc3333cccc3333',
        '--version',
        '5.0.0',
        '--skip-local',
        '--json',
      ],
      {
        configDir: cfgDir,
        env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
        isTTY: true,
        fleetUpgradeClient: client,
        fleetUpgradePollIntervalMs: 0,
      },
    );
    assert.equal(scopedRes.exitCode, 0, scopedRes.stderr);
    assert.deepEqual(calls[1], {
      method: 'hub/runFleetUpgrade',
      params: {
        hostIds: ['bbbb2222bbbb2222', 'cccc3333cccc3333'],
        expectedVersion: '5.0.0',
        dryRun: false,
        skipLocal: true,
      },
    });

    const allRes = await runCli(['hosts', 'upgrade', '--all', '--version', '5.0.1'], {
      configDir: cfgDir,
      env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
      isTTY: true,
      fleetUpgradeClient: client,
      fleetUpgradePollIntervalMs: 0,
    });
    assert.equal(allRes.exitCode, 0, allRes.stderr);
    assert.match(allRes.stdout, /Fleet Rolling Upgrade: COMPLETED/);
    assert.match(allRes.stdout, /Version:\s+5\.0\.1/);
    assert.deepEqual(calls[2], {
      method: 'hub/runFleetUpgrade',
      params: {
        expectedVersion: '5.0.1',
        dryRun: false,
        skipLocal: false,
      },
    });
  });

  it('polls hub/getFleetUpgradeStatus until terminal state, retries transient IPC errors, and fails cleanly on exhausted retries or missing job', async () => {
    assert.equal(isTerminalFleetUpgradeStatus('queued'), false);
    assert.equal(isTerminalFleetUpgradeStatus('running'), false);
    assert.equal(isTerminalFleetUpgradeStatus('completed'), true);
    assert.equal(isTerminalFleetUpgradeStatus('aborted'), true);
    assert.equal(isTerminalFleetUpgradeStatus('failed'), true);

    const cfgDir = makeTmpDir('ag-upgrade-poll-');
    const progressStatuses = [];
    const sleeps = [];
    let pollAttempt = 0;

    const retryClient = {
      async request(method, params) {
        if (method === 'hub/runFleetUpgrade') {
          return makeFleetUpgradeJob({ jobId: 'job-poll-1', status: 'queued', finishedAt: undefined });
        }
        if (method === 'hub/getFleetUpgradeStatus') {
          assert.equal(params.jobId, 'job-poll-1');
          pollAttempt += 1;
          if (pollAttempt === 1) {
            return { job: makeFleetUpgradeJob({ jobId: 'job-poll-1', status: 'running', finishedAt: undefined }) };
          }
          // 3 consecutive transient IPC transport errors should be retried and succeed on attempt 5
          if (pollAttempt >= 2 && pollAttempt <= 4) {
            throw Object.assign(new Error('IPC connection closed.'), { code: 'ECONNRESET' });
          }
          return { job: makeFleetUpgradeJob({ jobId: 'job-poll-1', status: 'completed' }) };
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    };

    const report = await runFleetUpgrade({
      client: retryClient,
      version: '5.0.0',
      pollIntervalMs: 10,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      onProgress: (job) => progressStatuses.push(job.status),
    });
    assert.equal(report.ok, true);
    assert.equal(report.status, 'completed');
    assert.equal(pollAttempt, 5);
    assert.equal(sleeps.length, 5);
    assert.deepEqual(progressStatuses, ['queued', 'running', 'completed']);

    // 4th consecutive transient IPC error exhausts MAX_TRANSIENT_POLL_ERRORS and throws
    let alwaysFailPolls = 0;
    await assert.rejects(
      () =>
        runFleetUpgrade({
          client: {
            async request(method) {
              if (method === 'hub/runFleetUpgrade') {
                return makeFleetUpgradeJob({ jobId: 'job-err-1', status: 'running', finishedAt: undefined });
              }
              alwaysFailPolls += 1;
              throw Object.assign(new Error('IPC connection closed.'), { code: 'ECONNRESET' });
            },
          },
          pollIntervalMs: 0,
        }),
      /IPC connection closed/,
    );
    assert.equal(alwaysFailPolls, 4);

    // Non-transport error fails immediately without retrying
    let nonTransportPolls = 0;
    await assert.rejects(
      () =>
        runFleetUpgrade({
          client: {
            async request(method) {
              if (method === 'hub/runFleetUpgrade') {
                return makeFleetUpgradeJob({ jobId: 'job-err-2', status: 'running', finishedAt: undefined });
              }
              nonTransportPolls += 1;
              throw new Error('Unauthorized: access denied');
            },
          },
          pollIntervalMs: 0,
        }),
      /Unauthorized/,
    );
    assert.equal(nonTransportPolls, 1);

    // Missing job (Hub restarted) fails clearly
    await assert.rejects(
      () =>
        runFleetUpgrade({
          client: {
            async request(method) {
              if (method === 'hub/runFleetUpgrade') {
                return makeFleetUpgradeJob({ jobId: 'job-gone-1', status: 'running', finishedAt: undefined });
              }
              return { job: null };
            },
          },
          pollIntervalMs: 0,
        }),
      /no longer tracked by Local Hub/,
    );

    // Aborted terminal job returns exitCode 1 via runCli
    const abortRes = await runCli(['hosts', 'upgrade', '--json'], {
      configDir: cfgDir,
      env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: cfgDir },
      isTTY: true,
      fleetUpgradePollIntervalMs: 0,
      fleetUpgradeClient: {
        async request(method) {
          if (method === 'hub/runFleetUpgrade') {
            return makeFleetUpgradeJob({ jobId: 'job-abort-1', status: 'running', finishedAt: undefined });
          }
          return {
            job: makeFleetUpgradeJob({
              jobId: 'job-abort-1',
              status: 'aborted',
              aborted: true,
              abortedAtHostId: 'bbbb2222bbbb2222',
              hosts: [
                {
                  orderIndex: 0,
                  hostId: 'bbbb2222bbbb2222',
                  displayName: 'LAPTOP-01',
                  role: 'remote',
                  platform: 'win32',
                  isLocal: false,
                  status: 'failed',
                  sha256Verified: true,
                  probeHealthy: false,
                  error: 'Post-upgrade probe timed out',
                  updatedAt: '2026-12-17T00:00:30.000Z',
                },
                {
                  orderIndex: 1,
                  hostId: 'aaaa1111aaaa1111',
                  displayName: 'WORKSTATION-01',
                  role: 'local',
                  platform: 'win32',
                  isLocal: true,
                  status: 'skipped',
                  detail: 'Skipped because rollout aborted.',
                  updatedAt: '2026-12-17T00:00:30.000Z',
                },
              ],
            }),
          };
        },
      },
    });
    assert.equal(abortRes.exitCode, 1);
    const abortJson = JSON.parse(abortRes.stdout);
    assert.equal(abortJson.ok, false);
    assert.equal(abortJson.aborted, true);
    assert.equal(abortJson.abortedAtHostId, 'bbbb2222bbbb2222');
  });

  it('formats FleetUpgradeReport cleanly for dry-run, aborted/rollback, failed, and empty results', () => {
    const emptyReport = toFleetUpgradeReport(
      makeFleetUpgradeJob({ jobId: 'job-empty', dryRun: true, hosts: [] }),
    );
    const emptyText = formatFleetUpgradeReport(emptyReport);
    assert.match(emptyText, /DRY RUN \(no changes applied\)/);
    assert.match(emptyText, /job-empty/);
    assert.match(emptyText, /GitHub Releases \(via Local Hub RPC\)/);
    assert.match(emptyText, /No eligible upgrade targets matched\./);

    const abortedReport = toFleetUpgradeReport(
      makeFleetUpgradeJob({
        jobId: 'job-rb-1',
        status: 'aborted',
        aborted: true,
        abortedAtHostId: 'cccc3333cccc3333',
        hosts: [
          {
            orderIndex: 0,
            hostId: 'bbbb2222bbbb2222',
            displayName: 'LAPTOP-01',
            role: 'remote',
            platform: 'win32',
            isLocal: false,
            status: 'upgraded',
            sha256Verified: true,
            probeHealthy: true,
            updatedAt: '2026-12-17T00:00:10.000Z',
          },
          {
            orderIndex: 1,
            hostId: 'cccc3333cccc3333',
            displayName: 'SERVER-01',
            role: 'remote',
            platform: 'linux',
            isLocal: false,
            status: 'rolled_back',
            sha256Verified: true,
            probeHealthy: false,
            rollbackAttempted: true,
            rollbackSucceeded: true,
            error: 'probe failed',
            updatedAt: '2026-12-17T00:00:20.000Z',
          },
          {
            orderIndex: 2,
            hostId: 'aaaa1111aaaa1111',
            displayName: 'WORKSTATION-01',
            role: 'local',
            platform: 'win32',
            isLocal: true,
            status: 'skipped',
            detail: 'Skipped after abort',
            updatedAt: '2026-12-17T00:00:20.000Z',
          },
        ],
      }),
    );
    const abortedText = formatFleetUpgradeReport(abortedReport);
    assert.match(abortedText, /Fleet Rolling Upgrade: ABORTED/);
    assert.match(abortedText, /REMOTE/);
    assert.match(abortedText, /LOCAL/);
    assert.match(abortedText, /LAPTOP-01/);
    assert.match(abortedText, /restored \.prev/);
    assert.match(abortedText, /skipped/);
    assert.match(abortedText, /ABORTED rollout at host cccc3333cccc3333/);

    const failedReport = toFleetUpgradeReport(
      makeFleetUpgradeJob({
        jobId: 'job-fail-1',
        status: 'failed',
        aborted: false,
        error: 'Release fetch failed',
        hosts: [],
      }),
    );
    const failedText = formatFleetUpgradeReport(failedReport);
    assert.match(failedText, /Fleet Rolling Upgrade: FAILED/);
    assert.match(failedText, /Error: Release fetch failed/);
  });
});

describe('Plan C Component 4 — Read-Only swarm --json Viewer CLI (--roster-only & --watch EOF)', () => {
  it('rejects path traversal in swarmId, symlink escapes on swarm dir/files, and prototype-polluting JSON keys in offline viewer', async () => {
    const swarmSecCfgDir = makeTmpDir('ag-cli-swarm-sec-cfg-');
    for (const bad of ['../etc/passwd', 'a/b', 'a\\b', '..', '.hidden', 'swarm.lock', 'id:1']) {
      assert.throws(() => validateSwarmId(bad), /Invalid swarmId/);
      const res = await runCli(['swarm', '--json', '--roster-only', bad], {
        configDir: swarmSecCfgDir,
        env: { ANTIGRAVITY_REMOTE_CONFIG_DIR: swarmSecCfgDir },
        isTTY: false,
      });
      assert.equal(res.exitCode, 1);
      assert.match(res.stderr, /Invalid swarmId/);
    }

    // Symlink escape on swarm directory AND individual members.json/plan.json/board.jsonl files
    const secRoot = makeTmpDir('ag-cli-swarm-sec-');
    const appDataDir = join(secRoot, 'appdata');
    const brainDir = join(appDataDir, 'brain');
    const outsideDir = join(secRoot, 'outside');
    mkdirSync(brainDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    const outsideSwarmTarget = join(outsideDir, 'escaped');
    mkdirSync(join(outsideSwarmTarget, '.system_generated', 'swarm'), { recursive: true });
    writeFileSync(
      join(outsideSwarmTarget, '.system_generated', 'swarm', 'members.json'),
      JSON.stringify({ title: 'Escaped', members: {} }),
      'utf8',
    );
    const linkType = process.platform === 'win32' ? 'junction' : 'dir';
    symlinkSync(outsideSwarmTarget, join(brainDir, 'escaped-dir-swarm'), linkType);

    assert.throws(
      () => readLocalSwarmBoardDoc({ swarmId: 'escaped-dir-swarm', appDataDir }),
      /Security refusal:.*escapes brain root/i,
    );

    const fileLinkSwarmDir = join(brainDir, 'file-link-swarm', '.system_generated', 'swarm');
    mkdirSync(fileLinkSwarmDir, { recursive: true });
    const outsideFile = join(outsideDir, 'secret.json');
    writeFileSync(outsideFile, JSON.stringify({ title: 'Secret', members: {} }), 'utf8');
    let fileLinkCreated = false;
    try {
      symlinkSync(outsideFile, join(fileLinkSwarmDir, 'members.json'), 'file');
      fileLinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode may disallow file symlinks
    }
    if (fileLinkCreated) {
      assert.throws(
        () => readLocalSwarmBoardDoc({ swarmId: 'file-link-swarm', appDataDir }),
        /Security refusal:.*"members\.json" escapes swarm\/brain root/i,
      );
    }

    // Prototype-key hygiene: __proto__, constructor, prototype in members.json are stripped cleanly
    const protoSwarmDir = join(brainDir, 'proto-safe-swarm', '.system_generated', 'swarm');
    mkdirSync(protoSwarmDir, { recursive: true });
    writeFileSync(
      join(protoSwarmDir, 'members.json'),
      '{"title":"Proto Safe","members":{"__proto__":{"role":"evil"},"constructor":{"role":"evil"},"prototype":{"role":"evil"},"legit":{"role":"worker"}}}',
      'utf8',
    );
    const protoDoc = readLocalSwarmBoardDoc({ swarmId: 'proto-safe-swarm', appDataDir });
    assert.deepEqual(Object.keys(protoDoc.members), ['legit']);
    assert.equal(Object.hasOwn(protoDoc.members, '__proto__'), false);
    assert.equal(Object.hasOwn(protoDoc.members, 'constructor'), false);
    assert.equal(Object.hasOwn(protoDoc.members, 'prototype'), false);
    assert.equal(Object.prototype.role, undefined);
  });

  it('emits valid RemoteBoardViewerDoc NDJSON in --roster-only and --watch modes and exits cleanly on stdin EOF', async () => {
    const appDataDir = makeTmpDir('ag-swarm-appdata-');
    const cfgDir = makeTmpDir('ag-swarm-cfg-');
    const swarmId = '0feb239c-d681-44e6-9cb7-889bbb1b16a7';
    const swarmDir = createLocalSwarmFixture(appDataDir, swarmId);

    // 1. --roster-only (works even inside agent env & non-TTY)
    const rosterRes = await runCli(['swarm', '--json', '--roster-only', swarmId], {
      env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-ro' },
      isTTY: false,
      configDir: cfgDir,
      appDataDir,
    });
    assert.equal(rosterRes.exitCode, 0, rosterRes.stderr);
    const rosterLines = rosterRes.stdout.trim().split('\n');
    assert.equal(rosterLines.length, 1);
    const rosterDoc = RemoteBoardViewerDocSchema.parse(JSON.parse(rosterLines[0]));
    assert.equal(rosterDoc.swarm_id, swarmId);
    assert.equal(rosterDoc.title, 'Cross-Host Fleet Upgrade Swarm');
    assert.deepEqual(rosterDoc.messages, []);
    assert.equal(rosterDoc.members.coordinator.owner_kind, 'AGENT');
    assert.ok(rosterDoc.members.coordinator.owner_label?.startsWith('coordinator@'));
    assert.equal(rosterDoc.members.builder.role, 'worker');

    // 2. --watch streams initial snapshot, then delta when board.jsonl appends, then exits cleanly at stdin EOF
    const fakeStdin = new PassThrough();
    const streamedLines = [];
    const watchPromise = runCli(['swarm', '--json', '--watch', swarmId], {
      env: {},
      isTTY: false,
      configDir: cfgDir,
      appDataDir,
      stdin: fakeStdin,
      swarmWatchIntervalMs: 25,
      streamStdout: {
        write(chunk) {
          for (const line of String(chunk).split('\n').filter(Boolean)) {
            streamedLines.push(line);
          }
        },
      },
    });

    // Wait for initial snapshot line
    const waitForLines = async (count) => {
      const deadline = Date.now() + 4000;
      while (streamedLines.length < count && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      assert.ok(
        streamedLines.length >= count,
        `Timed out waiting for ${count} NDJSON lines (got ${streamedLines.length})`,
      );
    };

    await waitForLines(1);
    const snap = RemoteBoardViewerDocSchema.parse(JSON.parse(streamedLines[0]));
    assert.equal(snap.since, 0);
    assert.equal(snap.head, 1);
    assert.equal(snap.messages.length, 1);
    assert.equal(snap.messages[0].seq, 1);

    // Append message #2 and verify delta line
    appendFileSync(
      join(swarmDir, 'board.jsonl'),
      JSON.stringify({
        seq: 2,
        agent: 'builder',
        text: '@coordinator [done] unit tests green',
        time: '2026-12-11T18:01:00.000Z',
      }) + '\n',
      'utf8',
    );

    await waitForLines(2);
    const delta = RemoteBoardViewerDocSchema.parse(JSON.parse(streamedLines[1]));
    assert.equal(delta.since, 1);
    assert.equal(delta.head, 2);
    assert.equal(delta.messages.length, 1);
    assert.equal(delta.messages[0].seq, 2);
    assert.equal(delta.messages[0].agent, 'builder');

    // Close stdin (EOF) -> watcher must exit cleanly with exitCode 0!
    fakeStdin.end();
    const watchRes = await watchPromise;
    assert.equal(watchRes.exitCode, 0);
  });

  it('queries Local Hub IPC hub/watchSwarmBoard when Hub is live and handles real child-process pipe EOF', async () => {
    const cfgDir = makeTmpDir('ag-swarm-ipc-cfg-');
    const store = new LocalHubStore(cfgDir);
    const kp = generateEd25519KeyPair();
    const endpointPath = deriveIpcEndpointPath('hub', {
      configDir: cfgDir,
      userSeed: `swarm-watch-ipc-${kp.hostId}`,
    });
    const bootToken = randomBytes(24).toString('hex');
    const swarmId = 'swarm-live-ipc-01';
    let watchCalls = 0;

    const ipcServer = await createLocalIpcServer({
      endpointPath,
      bootToken,
      hubHostId: kp.hostId,
      hubVersion: '1.3.0',
      onRequest(method, params) {
        if (method === 'hub/watchSwarmBoard') {
          watchCalls += 1;
          const since = typeof params.since === 'number' ? params.since : 0;
          const rosterOnly = params.rosterOnly === true;
          const allMsgs = [
            {
              seq: 1,
              agent: 'remote-worker',
              text: '@coordinator hello from paired host',
              time: '2026-12-11T18:10:00.000Z',
            },
          ];
          return {
            version: 1,
            swarm_id: String(params.swarmId),
            title: 'Live IPC Swarm',
            head: 1,
            since,
            members: {
              'remote-worker': {
                role: 'worker',
                phase: 'working',
                node_id: 'bbbb2222bbbb2222',
                owner_kind: 'AGENT',
                owner_label: 'remote-worker@LAPTOP-01',
                updated_at: '2026-12-11T18:10:00.000Z',
              },
            },
            messages: rosterOnly ? [] : allMsgs.filter((m) => m.seq > since),
          };
        }
        throw new Error(`Unsupported method: ${method}`);
      },
    });
    store.writeEndpointDescriptor({
      schemaVersion: 1,
      pid: process.pid,
      startedAt: new Date().toISOString(),
      pipeOrSocket: endpointPath,
      bootToken,
      version: '1.3.0',
      hostId: kp.hostId,
    });

    try {
      // Spawn real CLI process via Node and verify live NDJSON + clean exit on stdin pipe EOF
      const cliEntry = resolve(
        fileURLToPath(new URL('../../packages/cli/dist/index.js', import.meta.url)),
      );
      const child = spawn(
        process.execPath,
        [cliEntry, '--config-dir', cfgDir, 'swarm', '--json', '--watch', swarmId],
        {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        },
      );

      let outBuf = '';
      let errBuf = '';
      child.stderr.on('data', (c) => {
        errBuf += c.toString('utf8');
      });

      const firstLine = await new Promise((resolveLine, rejectLine) => {
        const timer = setTimeout(() => {
          child.kill();
          rejectLine(new Error(`Timed out waiting for watcher NDJSON output. stderr=${errBuf}`));
        }, 8000);
        child.stdout.on('data', (chunk) => {
          outBuf += chunk.toString('utf8');
          const nl = outBuf.indexOf('\n');
          if (nl >= 0) {
            clearTimeout(timer);
            resolveLine(outBuf.slice(0, nl));
          }
        });
        child.once('error', (err) => {
          clearTimeout(timer);
          rejectLine(err);
        });
      });

      const doc = RemoteBoardViewerDocSchema.parse(JSON.parse(firstLine));
      assert.equal(doc.swarm_id, swarmId);
      assert.equal(doc.title, 'Live IPC Swarm');
      assert.equal(doc.members['remote-worker'].owner_label, 'remote-worker@LAPTOP-01');
      assert.equal(doc.messages.length, 1);
      assert.ok(watchCalls >= 1);

      // End stdin pipe -> process MUST exit 0 cleanly without hanging!
      child.stdin.end();
      const exitCode = await new Promise((resolveExit, rejectExit) => {
        const timer = setTimeout(() => {
          child.kill();
          rejectExit(new Error('Watcher child did not exit cleanly on stdin EOF'));
        }, 5000);
        child.once('exit', (code) => {
          clearTimeout(timer);
          resolveExit(code);
        });
      });
      assert.equal(exitCode, 0, `Expected exit 0 on stdin EOF, stderr=${errBuf}`);
    } finally {
      await ipcServer.close();
    }
  });
});

describe('Plan C Component 4 — Health Alert Formatting & Graceful Older-Hub Handling', () => {
  it('renders healthAlerts prominently in formatWhoami and formatHostsTable while preserving empty-table contract', () => {
    assert.equal(formatHostsTable([]), 'No paired hosts.');
    assert.equal(formatHealthAlerts([]), '');

    const alerts = [
      {
        kind: 'attestation_expiring',
        severity: 'warn',
        expiresAt: '2026-12-16T18:00:00.000Z',
        daysRemaining: 5,
        message: 'Broker attestation expires in 5d',
      },
      {
        kind: 'relay_quota_exhausted',
        severity: 'error',
        hostId: 'bbbb2222bbbb2222',
        message: 'Relay quota exhausted; failed over to https-mtls',
      },
    ];

    const whoamiText = formatWhoami(
      {
        signedIn: true,
        hostId: 'aaaa1111aaaa1111',
        email: 'ops@example.com',
        identityProvider: 'google-oidc-broker',
      },
      alerts,
    );
    assert.match(whoamiText, /Health Alerts:/);
    assert.match(
      whoamiText,
      /WARN: Broker attestation expires in 5d — run 'antigravity-remote login' to renew/,
    );
    assert.match(whoamiText, /ERROR: \[bbbb2222bbbb2222\] Relay quota exhausted/);

    const hostsEmptyWithAlert = formatHostsTable([], undefined, undefined, [alerts[0]]);
    assert.match(hostsEmptyWithAlert, /^No paired hosts\./);
    assert.match(hostsEmptyWithAlert, /WARN: Broker attestation expires in 5d/);
  });

  it('surfaces healthAlerts from whoami and hosts list IPC and degrades gracefully on older hubs', async () => {
    const cfgDir = makeTmpDir('ag-alerts-ipc-');
    const store = new LocalHubStore(cfgDir);
    const kp = generateEd25519KeyPair();
    const endpointPath = deriveIpcEndpointPath('hub', {
      configDir: cfgDir,
      userSeed: `alerts-ipc-${kp.hostId}`,
    });
    const bootToken = randomBytes(24).toString('hex');
    let simulateOldHub = false;

    const ipcServer = await createLocalIpcServer({
      endpointPath,
      bootToken,
      hubHostId: kp.hostId,
      hubVersion: '1.3.0',
      onRequest(method) {
        if (method === 'hub/getAuthStatus') {
          return {
            signedIn: true,
            hostId: kp.hostId,
            email: 'ops@example.com',
            identityProvider: 'google-oidc-broker',
          };
        }
        if (method === 'hub/getHealthAlerts') {
          if (simulateOldHub) {
            throw new Error('Unknown Local Hub IPC method: hub/getHealthAlerts');
          }
          return {
            alerts: [
              {
                kind: 'attestation_expiring',
                severity: 'warn',
                daysRemaining: 4,
                message: 'Broker attestation expires in 4d',
              },
            ],
            checkedAt: '2026-12-11T18:20:00.000Z',
          };
        }
        if (method === 'hub/listHosts') {
          return {
            hosts: [],
            ...(simulateOldHub
              ? {}
              : {
                  healthAlerts: [
                    {
                      kind: 'transport_degraded',
                      severity: 'warn',
                      hostId: 'bbbb2222bbbb2222',
                      message: 'Transport degraded on overlay-https; using relay-wss-e2ee',
                    },
                  ],
                }),
          };
        }
        throw new Error(`Unknown method: ${method}`);
      },
    });
    store.writeEndpointDescriptor({
      schemaVersion: 1,
      pid: process.pid,
      startedAt: new Date().toISOString(),
      pipeOrSocket: endpointPath,
      bootToken,
      version: '1.3.0',
      hostId: kp.hostId,
    });

    try {
      const whoamiNew = await runCli(['whoami'], { configDir: cfgDir, env: {}, isTTY: false });
      assert.equal(whoamiNew.exitCode, 0, whoamiNew.stderr);
      assert.match(whoamiNew.stdout, /WARN: Broker attestation expires in 4d — run 'antigravity-remote login' to renew/);

      const hostsNew = await runCli(['hosts', 'list'], { configDir: cfgDir, env: {}, isTTY: false });
      assert.equal(hostsNew.exitCode, 0, hostsNew.stderr);
      assert.match(hostsNew.stdout, /WARN: \[bbbb2222bbbb2222\] Transport degraded/);

      // Older Hub without hub/getHealthAlerts or healthAlerts field -> still exits 0 cleanly
      simulateOldHub = true;
      const whoamiOld = await runCli(['whoami'], { configDir: cfgDir, env: {}, isTTY: false });
      assert.equal(whoamiOld.exitCode, 0, whoamiOld.stderr);
      assert.doesNotMatch(whoamiOld.stdout, /Health Alerts:/);

      const hostsOld = await runCli(['hosts', 'list'], { configDir: cfgDir, env: {}, isTTY: false });
      assert.equal(hostsOld.exitCode, 0, hostsOld.stderr);
      assert.equal(hostsOld.stdout.trim(), 'No paired hosts.');
    } finally {
      await ipcServer.close();
    }
  });
});
