import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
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
  buildFleetUpgradeTargetsFromHosts,
  encodePowerShellCommand,
  expandPosixPathExpr,
  expandWinPathExpr,
  formatFleetUpgradeReport,
  formatHealthAlerts,
  formatHostsTable,
  formatWhoami,
  HumanPrivilegeError,
  isSafeSshTarget,
  orderFleetUpgradeTargets,
  readLocalSwarmBoardDoc,
  runCli,
  runFleetUpgrade,
  UnsafeSshTargetError,
  validateSafeRemotePath,
  validateSshTarget,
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

function sha256Of(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function createMockBundles(baseDir) {
  const hostCode = 'export const daemonVersion = "1.3.0";\n';
  const cliCode = 'export const cliVersion = "1.3.0";\n';
  const ps1Code = '# installer ps1 stub\n';
  const shCode = '#!/usr/bin/env bash\n';
  const hostPath = join(baseDir, 'antigravity-remote-host.mjs');
  const cliPath = join(baseDir, 'antigravity-remote-cli.mjs');
  const scriptsDir = join(baseDir, 'scripts');
  mkdirSync(scriptsDir, { recursive: true });
  const ps1Path = join(scriptsDir, 'install-host-service.ps1');
  const shPath = join(scriptsDir, 'install-host-service.sh');
  writeFileSync(hostPath, hostCode, 'utf8');
  writeFileSync(cliPath, cliCode, 'utf8');
  writeFileSync(ps1Path, ps1Code, 'utf8');
  writeFileSync(shPath, shCode, 'utf8');
  return {
    hostPath,
    cliPath,
    scriptsDir,
    ps1Path,
    shPath,
    hostSha256: sha256Of(hostCode),
    cliSha256: sha256Of(cliCode),
    ps1Sha256: sha256Of(ps1Code),
    shSha256: sha256Of(shCode),
  };
}

function decodeEncodedPsFromArgs(args) {
  const joined = args.join(' ');
  const m = /-EncodedCommand\s+([A-Za-z0-9+/=]+)/.exec(joined);
  if (!m) return null;
  return Buffer.from(m[1], 'base64').toString('utf16le');
}

function makeSampleTargets() {
  return [
    {
      hostId: 'aaaa1111aaaa1111',
      displayName: 'WORKSTATION-01',
      platform: 'win32',
      isLocal: true,
      currentVersion: '1.2.1',
    },
    {
      hostId: 'bbbb2222bbbb2222',
      displayName: 'LAPTOP-01',
      platform: 'win32',
      isLocal: false,
      sshTarget: 'laptop-01',
      remoteShell: 'win-pwsh',
      currentVersion: '1.2.1',
    },
    {
      hostId: 'cccc3333cccc3333',
      displayName: 'SERVER-01',
      platform: 'linux',
      isLocal: false,
      sshTarget: 'ops@server-01.local',
      remoteShell: 'posix',
      currentVersion: '1.2.1',
    },
  ];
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

    // End-to-end runCli check: refuses BEFORE touching bundles or Hub
    const agentRes = await runCli(['hosts', 'upgrade', '--dry-run'], {
      env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-conv-99' },
      isTTY: true,
    });
    assert.equal(agentRes.exitCode, 1);
    assert.match(agentRes.stderr, /Security refusal/);

    const nonTtyRes = await runCli(['hosts', 'upgrade', '--dry-run'], {
      env: {},
      isTTY: false,
    });
    assert.equal(nonTtyRes.exitCode, 1);
    assert.match(nonTtyRes.stderr, /Security refusal/);
  });
});

describe('Plan C Component 4 — Fleet Rolling Upgrade Ordering, SSH Safety, SHA-256 Gate & Rollback', () => {
  it('rejects unsafe SSH aliases (-oProxyCommand=..., ;calc, shell metacharacters) fail-closed', async () => {
    const unsafeAliases = [
      '-oProxyCommand=calc',
      ';calc',
      'server-01;calc',
      'user@-oProxyCommand=evil',
      'server-01 && whoami',
      'server-01 | id',
      'server-01 $(whoami)',
      'server-01\nProxyCommand=x',
      '../evil-host',
      'host with spaces',
      '',
    ];

    for (const bad of unsafeAliases) {
      assert.equal(isSafeSshTarget(bad), false, `Expected "${bad}" to be rejected`);
      assert.throws(() => validateSshTarget(bad), UnsafeSshTargetError);
    }

    for (const good of ['laptop-01', 'SERVER-01', 'ops@10.0.0.5', 'admin_1@host.tailnet.ts.net']) {
      assert.equal(isSafeSshTarget(good), true, `Expected "${good}" to be accepted`);
      assert.equal(validateSshTarget(good), good);
    }

    const dir = makeTmpDir('ag-upgrade-ssh-');
    const bundles = createMockBundles(dir);
    let commandsCalled = 0;

    for (const badAlias of ['-oProxyCommand=calc', ';calc']) {
      await assert.rejects(
        () =>
          runFleetUpgrade({
            targets: [
              {
                hostId: 'bad0000000000001',
                displayName: 'EVIL-HOST',
                platform: 'linux',
                isLocal: false,
                sshTarget: badAlias,
              },
            ],
            sourceHostPath: bundles.hostPath,
            sourceCliPath: bundles.cliPath,
            sourceInstallerPath: bundles.scriptsDir,
            dryRun: true,
            executors: {
              execCommand: async () => {
                commandsCalled += 1;
                return { exitCode: 0, stdout: '', stderr: '' };
              },
            },
          }),
        UnsafeSshTargetError,
      );
    }
    assert.equal(commandsCalled, 0, 'Unsafe SSH alias must abort before running any command');
  });

  it('orders targets strictly Canary -> Remaining Remotes -> Local, supports --canary and --skip-local', () => {
    const targets = makeSampleTargets();

    // Default: first non-local (LAPTOP-01) is canary, SERVER-01 is remote, WORKSTATION-01 is local last
    const defaultOrder = orderFleetUpgradeTargets(targets);
    assert.deepEqual(
      defaultOrder.map((t) => `${t.role}:${t.displayName}`),
      ['canary:LAPTOP-01', 'remote:SERVER-01', 'local:WORKSTATION-01'],
    );

    // Explicit --canary SERVER-01 promotes SERVER-01 to index 0, keeps local last
    const customCanary = orderFleetUpgradeTargets(targets, { canaryHost: 'SERVER-01' });
    assert.deepEqual(
      customCanary.map((t) => `${t.role}:${t.displayName}`),
      ['canary:SERVER-01', 'remote:LAPTOP-01', 'local:WORKSTATION-01'],
    );

    // --skip-local removes local host
    const skipLocal = orderFleetUpgradeTargets(targets, { skipLocal: true });
    assert.deepEqual(
      skipLocal.map((t) => `${t.role}:${t.displayName}`),
      ['canary:LAPTOP-01', 'remote:SERVER-01'],
    );

    // Cannot designate local host as canary while remotes exist
    assert.throws(
      () => orderFleetUpgradeTargets(targets, { canaryHost: 'WORKSTATION-01' }),
      /local host must always upgrade last/i,
    );

    // buildFleetUpgradeTargetsFromHosts maps known-hosts + local cleanly
    const built = buildFleetUpgradeTargetsFromHosts({
      knownHosts: [
        {
          hostId: 'bbbb2222bbbb2222',
          displayName: 'LAPTOP-01',
          publicKeyPem: 'pem',
          transport: {
            kind: 'ssh-stdio',
            endpoint: 'laptop-01',
            sshAlias: 'laptop-01',
            remoteShell: 'win-pwsh',
          },
          pairedAt: '2026-12-01T00:00:00.000Z',
        },
      ],
      localHost: {
        hostId: 'aaaa1111aaaa1111',
        displayName: 'WORKSTATION-01',
        platform: 'win32',
      },
    });
    assert.equal(built.length, 2);
    assert.equal(built[0].sshTarget, 'laptop-01');
    assert.equal(built[0].platform, 'win32');
    assert.equal(built[1].isLocal, true);
  });

  it('pre-validates local bundles with node --check and performs zero mutations in --dry-run', async () => {
    const dir = makeTmpDir('ag-upgrade-dryrun-');
    const bundles = createMockBundles(dir);
    const brokenHost = join(dir, 'broken-host.mjs');
    writeFileSync(brokenHost, 'export const broken = {{{;\n', 'utf8');

    // Syntax error in local bundle must abort BEFORE touching any host
    let mutations = 0;
    await assert.rejects(
      () =>
        runFleetUpgrade({
          targets: makeSampleTargets(),
          sourceHostPath: brokenHost,
          sourceInstallerPath: bundles.scriptsDir,
          dryRun: false,
          executors: {
            copyToRemote: async () => {
              mutations += 1;
            },
            runInstallerUpgrade: async () => {
              mutations += 1;
              return { exitCode: 0, stdout: '', stderr: '' };
            },
          },
        }),
      /node --check/,
    );
    assert.equal(mutations, 0);

    // --dry-run validates bundles + hashes + returns Canary -> Remote -> Local plan with zero mutations
    const dryRes = await runCli(
      [
        'hosts',
        'upgrade',
        '--dry-run',
        '--json',
        '--source-host',
        bundles.hostPath,
        '--source-cli',
        bundles.cliPath,
        '--source-installer',
        bundles.scriptsDir,
      ],
      {
        env: {},
        isTTY: true,
        fleetUpgradeTargets: makeSampleTargets(),
        fleetUpgradeExecutors: {
          copyToRemote: async () => {
            mutations += 1;
          },
          computeRemoteSha256: async () => {
            mutations += 1;
            return bundles.hostSha256;
          },
          runInstallerUpgrade: async () => {
            mutations += 1;
            return { exitCode: 0, stdout: '', stderr: '' };
          },
          probeHostHealth: async () => {
            mutations += 1;
            return { healthy: true, reachable: true };
          },
          rollbackHost: async () => {
            mutations += 1;
            return { exitCode: 0, stdout: '', stderr: '' };
          },
        },
      },
    );
    assert.equal(dryRes.exitCode, 0, dryRes.stderr);
    assert.equal(mutations, 0, '--dry-run must perform zero mutations or remote calls');
    const parsed = JSON.parse(dryRes.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.dryRun, true);
    assert.equal(parsed.hostBundle.sha256, bundles.hostSha256);
    assert.equal(parsed.cliBundle.sha256, bundles.cliSha256);
    assert.deepEqual(
      parsed.results.map((r) => `${r.role}:${r.displayName}:${r.status}`),
      [
        'canary:LAPTOP-01:planned',
        'remote:SERVER-01:planned',
        'local:WORKSTATION-01:planned',
      ],
    );
  });

  it('aborts BEFORE stopping the service when remote SHA-256 mismatches local SHA-256', async () => {
    const dir = makeTmpDir('ag-upgrade-sha-');
    const bundles = createMockBundles(dir);
    let upgradeCalls = 0;
    let rollbackCalls = 0;

    const cliRes = await runCli(
      [
        'hosts',
        'upgrade',
        '--json',
        '--source-host',
        bundles.hostPath,
        '--source-cli',
        bundles.cliPath,
        '--source-installer',
        bundles.scriptsDir,
      ],
      {
        env: {},
        isTTY: true,
        fleetUpgradeTargets: makeSampleTargets(),
        fleetUpgradeExecutors: {
          copyToRemote: async () => {},
          computeRemoteSha256: async () => 'f'.repeat(64), // corrupted upload hash
          runInstallerUpgrade: async () => {
            upgradeCalls += 1;
            return { exitCode: 0, stdout: '', stderr: '' };
          },
          probeHostHealth: async () => ({ healthy: true, reachable: true }),
          rollbackHost: async () => {
            rollbackCalls += 1;
            return { exitCode: 0, stdout: '', stderr: '' };
          },
        },
      },
    );

    assert.equal(cliRes.exitCode, 1);
    assert.equal(upgradeCalls, 0, 'Service MUST NOT be stopped or upgraded on SHA-256 mismatch');
    assert.equal(rollbackCalls, 0, 'Rollback should not run when service was never touched');

    const report = JSON.parse(cliRes.stdout);
    assert.equal(report.ok, false);
    assert.equal(report.aborted, true);
    assert.equal(report.abortedAtHostId, 'bbbb2222bbbb2222');
    assert.equal(report.results[0].status, 'failed');
    assert.equal(report.results[0].sha256Verified, false);
    assert.equal(report.results[0].serviceStopped, false);
    assert.match(report.results[0].error, /SHA-256 mismatch/i);
    assert.equal(report.results[1].status, 'skipped');
    assert.equal(report.results[2].status, 'skipped');
  });

  it('executes automatic .prev.mjs rollback and aborts remaining hosts on post-upgrade probe failure', async () => {
    const dir = makeTmpDir('ag-upgrade-rb-');
    const bundles = createMockBundles(dir);
    const events = [];
    const sshCommands = [];

    const report = await runFleetUpgrade({
      targets: makeSampleTargets(),
      sourceHostPath: bundles.hostPath,
      sourceCliPath: bundles.cliPath,
      sourceInstallerPath: bundles.scriptsDir,
      probeAttempts: 1,
      probeRetryDelayMs: 0,
      expectedVersion: '1.3.0',
      executors: {
        // Use default execCommand interceptor to verify exact SSH/SCP/UpgradeOnly/rollback command args!
        execCommand: async (file, args) => {
          if (file === process.execPath && args[0] === '--check') {
            return { exitCode: 0, stdout: '', stderr: '' };
          }
          const decodedPs = decodeEncodedPsFromArgs(args);
          sshCommands.push({ file, args: [...args], decodedPs });
          const effectiveText = decodedPs ?? args.join(' ');
          // Return matching local SHA-256 for Get-FileHash / node -e SHA-256 checks
          if (effectiveText.includes('Get-FileHash') || effectiveText.includes('createHash("sha256")')) {
            let expectedHex = bundles.hostSha256;
            if (effectiveText.includes('antigravity-remote-cli.mjs')) {
              expectedHex = bundles.cliSha256;
            } else if (effectiveText.includes('install-host-service.ps1')) {
              expectedHex = bundles.ps1Sha256;
            } else if (effectiveText.includes('install-host-service.sh')) {
              expectedHex = bundles.shSha256;
            }
            return {
              exitCode: 0,
              stdout: expectedHex + '\n',
              stderr: '',
            };
          }
          if (effectiveText.includes('antigravity-remote-host.prev.mjs')) {
            events.push(`rollback:${args.find((a) => a === 'ops@server-01.local' || a === 'laptop-01') ?? 'local'}`);
            return { exitCode: 0, stdout: 'rollback-restored\n', stderr: '' };
          }
          if (effectiveText.includes('-UpgradeOnly') || effectiveText.includes('--upgrade-only')) {
            const who = args.find((a) => a === 'ops@server-01.local' || a === 'laptop-01') ?? 'local';
            events.push(`upgrade:${who}`);
            return { exitCode: 0, stdout: '[done] Non-destructive Host Daemon upgrade complete.\n', stderr: '' };
          }
          return { exitCode: 0, stdout: '', stderr: '' };
        },
        probeHostHealth: async ({ target }) => {
          events.push(`probe:${target.displayName}`);
          if (target.displayName === 'LAPTOP-01') {
            return { healthy: true, reachable: true, daemonVersion: '1.3.0', activeTransport: 'overlay-https' };
          }
          // Second host (SERVER-01) fails post-upgrade health probe -> must rollback and abort local!
          return {
            healthy: false,
            reachable: false,
            error: 'host/card probe timed out after upgrade',
          };
        },
      },
    });

    assert.equal(report.ok, false);
    assert.equal(report.aborted, true);
    assert.equal(report.abortedAtHostId, 'cccc3333cccc3333');
    assert.deepEqual(events, [
      'upgrade:laptop-01',
      'probe:LAPTOP-01',
      'upgrade:ops@server-01.local',
      'probe:SERVER-01',
      'rollback:ops@server-01.local',
    ]);

    assert.equal(report.results[0].status, 'upgraded');
    assert.equal(report.results[0].role, 'canary');
    assert.equal(report.results[1].status, 'rolled_back');
    assert.equal(report.results[1].rollbackAttempted, true);
    assert.equal(report.results[1].rollbackSucceeded, true);
    assert.equal(report.results[2].status, 'skipped');
    assert.equal(report.results[2].role, 'local');

    // Verify all ssh/scp invocations used '--' separator, Windows used -EncodedCommand + icacls, and installer SHA-256 was verified
    const scpInvocations = sshCommands.filter((c) => c.file === 'scp');
    assert.ok(scpInvocations.length >= 6);
    for (const c of scpInvocations) {
      assert.ok(c.args.includes('--'), 'scp must include "--" before file/target operands');
    }
    const winSshCmds = sshCommands.filter(
      (c) => c.file === 'ssh' && c.args.includes('laptop-01'),
    );
    assert.ok(winSshCmds.length >= 5, 'Expected staging + 3 SHA-256 checks + upgrade SSH calls on Windows');
    for (const c of winSshCmds) {
      const remoteStr = c.args[c.args.length - 1];
      assert.match(
        remoteStr,
        /^powershell -NoProfile -NonInteractive (?:-ExecutionPolicy Bypass )?-EncodedCommand [A-Za-z0-9+/=]+$/,
        `Windows remote SSH must strictly use -EncodedCommand, got: ${remoteStr}`,
      );
      assert.equal(remoteStr.includes(' -Command '), false);
    }
    const winStagingCmd = winSshCmds.find((c) => c.decodedPs?.includes('New-Item'));
    assert.ok(winStagingCmd, 'Windows remote must create staging dir');
    assert.match(
      winStagingCmd.decodedPs,
      /icacls \$s \/inheritance:r \/grant:r "\$\{principal\}:\(OI\)\(CI\)\(F\)"/,
      'Windows remote staging dir must apply owner-only icacls',
    );
    const winInstallerShaCmd = winSshCmds.find(
      (c) => c.decodedPs?.includes('Get-FileHash') && c.decodedPs?.includes('install-host-service.ps1'),
    );
    assert.ok(winInstallerShaCmd, 'Windows remote must verify installer SHA-256 before stopping service');
    const winUpgradeCmd = winSshCmds.find(
      (c) => c.decodedPs?.includes('install-host-service.ps1') && c.decodedPs?.includes('-UpgradeOnly'),
    );
    assert.ok(winUpgradeCmd, 'Windows remote must invoke install-host-service.ps1 -UpgradeOnly');
    const posixInstallerShaCmd = sshCommands.find(
      (c) =>
        c.file === 'ssh' &&
        c.args.includes('ops@server-01.local') &&
        c.args.some((a) => a.includes('createHash("sha256")') && a.includes('install-host-service.sh')),
    );
    assert.ok(posixInstallerShaCmd, 'POSIX remote must verify installer SHA-256 before stopping service');
    const posixUpgradeCmd = sshCommands.find(
      (c) => c.file === 'ssh' && c.args.some((a) => a.includes('install-host-service.sh') && a.includes('--upgrade-only')),
    );
    assert.ok(posixUpgradeCmd, 'POSIX remote must invoke install-host-service.sh --upgrade-only');
    const posixRollbackCmd = sshCommands.find(
      (c) => c.file === 'ssh' && c.args.some((a) => a.includes('antigravity-remote-host.prev.mjs')),
    );
    assert.ok(posixRollbackCmd, 'Rollback must restore antigravity-remote-host.prev.mjs and restart service');

    const formatted = formatFleetUpgradeReport(report);
    assert.match(formatted, /ABORTED/);
    assert.match(formatted, /CANARY/);
    assert.match(formatted, /LAPTOP-01/);
    assert.match(formatted, /restored \.prev/);
    assert.match(formatted, /skipped/);
  });

  it('hardens validateSafeRemotePath, expandPosixPathExpr, Windows -EncodedCommand rollback, and installer SHA-256/missing fail-closed gates', async () => {
    // 1. Tightened validateSafeRemotePath rejects quotes, cmd.exe/PowerShell/POSIX metacharacters, globs, leading -, and control chars
    const unsafePaths = [
      '',
      '-rf',
      '$HOME/-evil',
      '~/foo"bar',
      "~/foo'bar",
      '$HOME\\dir\\%COMSPEC%',
      'C:\\dir\\a^b',
      'C:\\dir\\a!b',
      'C:\\dir\\(a)',
      '/tmp/a{b}',
      '/tmp/a[0]',
      '/tmp/a*',
      '/tmp/a?',
      '/tmp/a#comment',
      '/tmp/a\x07bell',
      '/tmp/a\tb',
      '/tmp/a\nb',
      '/tmp/../etc',
    ];
    for (const bad of unsafePaths) {
      assert.throws(() => validateSafeRemotePath(bad, 'remote path'), /Unsafe remote path/, `Expected rejection for ${JSON.stringify(bad)}`);
    }
    for (const good of [
      '$HOME\\.gemini\\config\\antigravity-remote',
      '~/.gemini/config/antigravity-remote',
      'C:\\Users\\dev\\OneDrive - Example\\data',
      '/home/ops/.gemini/config/antigravity-remote',
    ]) {
      assert.equal(validateSafeRemotePath(good, 'remote path'), good);
    }

    // 2. expandPosixPathExpr emits "$HOME"/'...' (never interpolates rest inside double quotes)
    assert.equal(
      expandPosixPathExpr('$HOME/.gemini/config/antigravity-remote'),
      '"$HOME"/\'.gemini/config/antigravity-remote\'',
    );
    assert.equal(
      expandPosixPathExpr('~/.gemini/config/antigravity-remote'),
      '"$HOME"/\'.gemini/config/antigravity-remote\'',
    );
    assert.equal(expandWinPathExpr('$HOME\\.gemini\\data'), "Join-Path $HOME '.gemini\\data'");

    // 3. encodePowerShellCommand encodes UTF-16LE base64 cleanly
    const encoded = encodePowerShellCommand("Write-Output 'ok'");
    assert.match(encoded, /^[A-Za-z0-9+/=]+$/);
    assert.equal(Buffer.from(encoded, 'base64').toString('utf16le'), "Write-Output 'ok'");

    // 4. Missing platform installer fails closed upfront BEFORE touching any host
    const emptyScriptsDir = makeTmpDir('ag-upgrade-noinst-');
    const dir = makeTmpDir('ag-upgrade-instcheck-');
    const bundles = createMockBundles(dir);
    let touchedHost = false;
    await assert.rejects(
      () =>
        runFleetUpgrade({
          targets: [
            {
              hostId: 'win0000000000001',
              displayName: 'WIN-ONLY',
              platform: 'win32',
              isLocal: false,
              sshTarget: 'win-only',
              remoteShell: 'win-cmd',
            },
          ],
          sourceHostPath: bundles.hostPath,
          sourceInstallerPath: emptyScriptsDir,
          dryRun: false,
          executors: {
            execCommand: async (file, args) => {
              if (file === process.execPath && args[0] === '--check') {
                return { exitCode: 0, stdout: '', stderr: '' };
              }
              touchedHost = true;
              return { exitCode: 0, stdout: '', stderr: '' };
            },
          },
        }),
      /Required installer script "install-host-service\.ps1"/,
    );
    assert.equal(touchedHost, false, 'Missing installer must fail closed before touching any host');

    // 5. Remote installer SHA-256 mismatch aborts BEFORE stopping service
    let upgradeCalls = 0;
    const shaMismatchReport = await runFleetUpgrade({
      targets: [
        {
          hostId: 'win0000000000002',
          displayName: 'WIN-INST-BAD',
          platform: 'win32',
          isLocal: false,
          sshTarget: 'win-inst-bad',
          remoteShell: 'win-cmd',
        },
      ],
      sourceHostPath: bundles.hostPath,
      sourceCliPath: bundles.cliPath,
      sourceInstallerPath: bundles.scriptsDir,
      executors: {
        copyToRemote: async () => {},
        computeRemoteSha256: async ({ remotePath }) => {
          if (remotePath.includes('install-host-service.ps1')) return 'e'.repeat(64);
          if (remotePath.includes('antigravity-remote-cli.mjs')) return bundles.cliSha256;
          return bundles.hostSha256;
        },
        runInstallerUpgrade: async () => {
          upgradeCalls += 1;
          return { exitCode: 0, stdout: '', stderr: '' };
        },
      },
    });
    assert.equal(shaMismatchReport.ok, false);
    assert.equal(shaMismatchReport.aborted, true);
    assert.equal(upgradeCalls, 0, 'Service MUST NOT stop when installer SHA-256 mismatches');
    assert.equal(shaMismatchReport.results[0].serviceStopped, false);
    assert.equal(shaMismatchReport.results[0].sha256Verified, false);
    assert.match(shaMismatchReport.results[0].error, /Remote installer script SHA-256 mismatch/i);

    // 6. Windows remote rollback uses -EncodedCommand, expandWinPathExpr for $HOME\..., waits for task stop, and re-applies icacls
    const winRollbackCmds = [];
    const winRbReport = await runFleetUpgrade({
      targets: [
        {
          hostId: 'win0000000000003',
          displayName: 'WIN-CMD-RB',
          platform: 'win32',
          isLocal: false,
          sshTarget: 'win-cmd-rb',
          remoteShell: 'win-cmd',
          dataDir: '$HOME\\.gemini\\config\\antigravity-remote',
        },
      ],
      sourceHostPath: bundles.hostPath,
      sourceCliPath: bundles.cliPath,
      sourceInstallerPath: bundles.scriptsDir,
      probeAttempts: 1,
      probeRetryDelayMs: 0,
      executors: {
        execCommand: async (file, args) => {
          if (file === process.execPath && args[0] === '--check') {
            return { exitCode: 0, stdout: '', stderr: '' };
          }
          const decoded = decodeEncodedPsFromArgs(args);
          if (decoded?.includes('Get-FileHash')) {
            const hex = decoded.includes('install-host-service.ps1')
              ? bundles.ps1Sha256
              : decoded.includes('antigravity-remote-cli.mjs')
                ? bundles.cliSha256
                : bundles.hostSha256;
            return { exitCode: 0, stdout: hex + '\n', stderr: '' };
          }
          if (decoded?.includes('antigravity-remote-host.prev.mjs')) {
            winRollbackCmds.push({ remoteStr: args[args.length - 1], decoded });
            return { exitCode: 0, stdout: 'rollback-restored\n', stderr: '' };
          }
          return { exitCode: 0, stdout: 'ok\n', stderr: '' };
        },
        probeHostHealth: async () => ({ healthy: false, reachable: false, error: 'probe failed' }),
      },
    });
    assert.equal(winRbReport.results[0].status, 'rolled_back');
    assert.equal(winRollbackCmds.length, 1);
    assert.match(
      winRollbackCmds[0].remoteStr,
      /^powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand [A-Za-z0-9+/=]+$/,
    );
    assert.match(winRollbackCmds[0].decoded, /Join-Path \$HOME '\.gemini\\config\\antigravity-remote'/);
    assert.match(winRollbackCmds[0].decoded, /\$t\.State -ne 'Running'/);
    assert.match(winRollbackCmds[0].decoded, /icacls \$cur \/inheritance:r \/grant:r "\$\{principal\}:\(F\)"/);
    assert.match(winRollbackCmds[0].decoded, /icacls \$cliCur \/inheritance:r \/grant:r "\$\{principal\}:\(F\)"/);
  });
});

describe('Plan C Component 4 — Read-Only swarm --json Viewer CLI (--roster-only & --watch EOF)', () => {
  it('rejects path traversal in swarmId, symlink escapes on swarm dir/files, and prototype-polluting JSON keys in offline viewer', async () => {
    for (const bad of ['../etc/passwd', 'a/b', 'a\\b', '..', '.hidden', 'swarm.lock', 'id:1']) {
      assert.throws(() => validateSwarmId(bad), /Invalid swarmId/);
      const res = await runCli(['swarm', '--json', '--roster-only', bad], {
        env: {},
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
        message: 'Relay quota exhausted; failed over to SSH',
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
                      message: 'Transport degraded on overlay-https; using ssh-stdio',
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
