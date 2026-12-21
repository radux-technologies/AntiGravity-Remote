import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC,
  deriveSasVerificationCode,
  generateEd25519KeyPair,
  deriveIpcEndpointPath,
  MAX_FINITE_LEASE_TTL_SEC,
} from '../../packages/protocol/dist/index.js';
import {
  AGENT_ENV_MARKERS,
  assertHumanCliPrivilege,
  buildHostDaemonForwardArgs,
  formatDiscoveredHostsTable,
  formatHostsTable,
  formatLeasesTable,
  formatRemainingDuration,
  formatWhoami,
  HumanPrivilegeError,
  isHeadlessEnvironment,
  parseLeaseDuration,
  runCli,
} from '../../packages/cli/dist/index.js';
import {
  A2aServer,
  assertHostDaemonHumanPrivilege,
  HOST_ENROLLMENT_INDEPENDENCE_BANNER,
  HostDaemon,
  HostDaemonHumanPrivilegeError,
  initHostDataDir,
  isHeadlessHostEnvironment,
  loadDaemonConfig,
  loadHostPolicy,
  runHostDaemonCli,
  upsertTrustedPeer,
} from '../../packages/host-daemon/dist/index.js';
import { LocalHubService, LocalHubStore, startHubIpcServer } from '../../packages/local-hub/dist/index.js';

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

describe('CLI Human Privilege Guard & Delegation Parity (Plan 4 Component 1)', () => {
  const ALL_PRIVILEGED_CLI_COMMANDS = [
    'login',
    'logout',
    'host enroll',
    'host promote-peer',
    'host revoke-peer',
    'host allow-identity',
    'host allow-identity add',
    'host allow-identity remove',
    'host trust-peer',
    'host reconcile-peers',
    'host pair-token',
    'hosts transport-order',
    'lease mint',
    'lease create',
    'lease create --mode turbo',
    'lease revoke',
    'host init --force',
    'host init --unrestricted-turbo',
    'pair',
    'approve',
    'deny',
    'hosts remove',
  ];

  it('assertHumanCliPrivilege throws HumanPrivilegeError for ALL privileged commands when agent env markers are set or stdin is non-TTY', () => {
    for (const cmd of ALL_PRIVILEGED_CLI_COMMANDS) {
      for (const marker of AGENT_ENV_MARKERS) {
        assert.throws(
          () => assertHumanCliPrivilege(cmd, { [marker]: 'active-agent-val' }, true),
          HumanPrivilegeError,
          `Expected ${cmd} to fail closed when ${marker} is set`,
        );
      }
      assert.throws(
        () => assertHumanCliPrivilege(cmd, {}, false),
        HumanPrivilegeError,
        `Expected ${cmd} to fail closed when stdin is non-TTY`,
      );
      assert.doesNotThrow(
        () => assertHumanCliPrivilege(cmd, {}, true),
        `Expected ${cmd} to succeed in clean interactive TTY`,
      );
    }

    // Read-only commands remain allowed in agent / non-TTY shells
    for (const roCmd of [
      'whoami',
      'hosts list',
      'hosts discover',
      'host status',
      'host allow-identity list',
      'sessions list',
      'approvals list',
      'lease list',
    ]) {
      assert.doesNotThrow(
        () => assertHumanCliPrivilege(roCmd, { ANTIGRAVITY_CONVERSATION_ID: 'conv-1' }, false),
        `Expected read-only command "${roCmd}" to remain allowed`,
      );
    }
  });

  it('closes the cmd === "host" delegation bypass in runCli BEFORE spawning host-daemon', async () => {
    const blockedDelegations = [
      ['host', 'enroll', '--broker', 'https://broker.example.workers.dev'],
      [
        'host',
        'enroll',
        '--broker',
        'https://broker.example.workers.dev',
        '--headless',
        '--no-browser',
        '--no-login',
        '--no-register',
        '--reauth',
        '--overlay',
        '--overlay-tls',
        'pinned-pop',
        '--allow-identity',
        'alice@example.com',
        '--auto-enroll-mode',
        'sandbox_auto',
      ],
      ['host', '--reauth', '--no-login', 'enroll', '--broker', 'https://broker.example.workers.dev'],
      ['host', 'promote-peer', '0123456789abcdef', '--mode', 'turbo', '--sas', '123456'],
      ['host', 'revoke-peer', '0123456789abcdef'],
      ['host', 'allow-identity', 'add', 'alice@example.com'],
      ['host', 'allow-identity', 'remove', 'alice@example.com'],
      ['host', 'trust-peer', '--label', 'evil', '--pubkey-file', '/tmp/x.pub'],
      ['host', 'reconcile-peers', '--same-owner'],
      ['host', 'pair-token'],
      ['login', '--broker', 'https://broker.example.workers.dev'],
      ['logout'],
      ['hosts', 'transport-order', '0123456789abcdef', 'https-mtls,relay-wss-e2ee'],
      ['lease', 'mint', '0123456789abcdef', '--mode', 'sandbox_auto'],
      ['lease', 'revoke', 'lease-123'],
      ['host', 'init', '--unrestricted-turbo', '--force'],
    ];

    const isoConfigDir = mkdtempSync(join(tmpdir(), 'ag-cli-priv-iso-'));
    try {
      for (const argv of blockedDelegations) {
        const envBlocked = await runCli(argv, {
          configDir: isoConfigDir,
          env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-conv-42' },
          isTTY: true,
        });
        assert.equal(envBlocked.exitCode, 1, `Expected exitCode 1 for ${argv.join(' ')} with agent env`);
        assert.match(envBlocked.stderr, /Security refusal/);

        const nonTtyBlocked = await runCli(argv, { configDir: isoConfigDir, env: {}, isTTY: false });
        assert.equal(nonTtyBlocked.exitCode, 1, `Expected exitCode 1 for ${argv.join(' ')} without TTY`);
        assert.match(nonTtyBlocked.stderr, /Security refusal/);
      }
    } finally {
      rmSync(isoConfigDir, { recursive: true, force: true });
    }

    // Agent shells are blocked even on bare `host init` / direct `init`, while clean non-agent
    // fresh-install scripts (`env: {}`, `isTTY: false`) remain permitted for bare `init` only.
    assert.throws(
      () => assertHumanCliPrivilege('host init', { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' }, true),
      HumanPrivilegeError,
    );
    assert.doesNotThrow(() => assertHumanCliPrivilege('host init', {}, false));
    assert.throws(
      () => assertHostDaemonHumanPrivilege('init', { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' }, true),
      HostDaemonHumanPrivilegeError,
    );
    assert.throws(
      () => assertHostDaemonHumanPrivilege('init --unrestricted-turbo', {}, false),
      HostDaemonHumanPrivilegeError,
    );
    assert.throws(
      () => assertHostDaemonHumanPrivilege('init --force', {}, false),
      HostDaemonHumanPrivilegeError,
    );
    assert.doesNotThrow(() => assertHostDaemonHumanPrivilege('init', {}, false));

    const agentInitDir = makeTmpDir('ag-agent-init-');
    const agentInitRes = await runCli(['host', 'init', '--data-dir', agentInitDir], {
      configDir: agentInitDir,
      env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
      isTTY: true,
    });
    assert.equal(agentInitRes.exitCode, 1);
    assert.match(agentInitRes.stderr, /Security refusal/);
  });

  it('notifies a live running local HostDaemon on revoke-peer (updating in-memory policy & firing onPeerRevoked) while blocking remote host/revokePeer', async () => {
    const dataDir = makeTmpDir('ag-live-revoke-');
    const { identity, paths } = initHostDataDir(dataDir, { displayName: 'live-revoke-host' });
    const peerKp = generateEd25519KeyPair();
    const { policy } = upsertTrustedPeer(paths.policyPath, {
      peerHostId: peerKp.hostId,
      label: 'active-peer',
      publicKeyPem: peerKp.publicKeyPem,
      maxAllowedMode: 'sandbox_auto',
      allowedWorkspaces: ['*'],
      revoked: false,
    });

    const noopDriver = {
      kind: 'agy-acp',
      getDescriptor: () => ({ kind: 'agy-acp', version: 'test', available: true, capabilities: [] }),
      async start() {},
      async stop() {},
      onEvent: () => () => {},
      onPermissionRequest: () => () => {},
      async createSession() {
        throw new Error('unused');
      },
      async sendMessage() {
        throw new Error('unused');
      },
      async cancelTurn() {},
      async disposeSession() {},
      async resolvePermission() {},
    };

    const daemon = new HostDaemon({
      dataDir,
      identity,
      policy,
      driver: noopDriver,
      ipcUserSeed: `live-revoke-${peerKp.hostId}`,
      enableLocalAttachIpc: true,
    });
    const a2a = new A2aServer({ daemon });
    daemon.attachA2aServer(a2a);
    const revokedEvents = [];
    daemon.onPeerRevoked((id, reason) => revokedEvents.push({ id, reason }));
    await daemon.start();

    try {
      // Remote callers MUST NEVER invoke host/revokePeer
      await assert.rejects(
        () =>
          daemon.handleRpc(
            'host/revokePeer',
            { peerHostId: peerKp.hostId, reason: 'remote attempt' },
            { isRemote: true, authenticatedPeerHostId: peerKp.hostId },
          ),
        /FORBIDDEN/,
      );
      assert.equal(daemon.policyEngine.isPeerRevoked(peerKp.hostId), false);

      // Local human CLI revoke-peer notifies running daemon immediately over attach IPC
      let captured = '';
      const code = await runHostDaemonCli(
        ['revoke-peer', peerKp.hostId, '--reason', 'live kill-switch', '--data-dir', dataDir, '--json'],
        { env: {}, isTTY: true, stdout: { write: (s) => { captured += s; } } },
      );
      assert.equal(code, 0);

      const parsed = JSON.parse(captured);
      assert.equal(parsed.daemonNotified, true);
      assert.equal(daemon.policyEngine.isPeerRevoked(peerKp.hostId), true);
      assert.equal(revokedEvents.length, 1);
      assert.equal(revokedEvents[0].id, peerKp.hostId);
      assert.equal(revokedEvents[0].reason, 'live kill-switch');
    } finally {
      daemon.attachA2aServer(null);
      await a2a.close();
      await daemon.stop();
    }
  });

  it('assertHostDaemonHumanPrivilege blocks direct host-daemon execution from agent shells or non-TTY', async () => {
    const privilegedHostSubcmds = [
      'enroll',
      'promote-peer',
      'revoke-peer',
      'allow-identity',
      'allow-identity add',
      'allow-identity remove',
      'trust-peer',
      'reconcile-peers',
      'pair-token',
    ];

    for (const sub of privilegedHostSubcmds) {
      assert.throws(
        () => assertHostDaemonHumanPrivilege(sub, { ANTIGRAVITY_LS_ADDRESS: '127.0.0.1:9999' }, true),
        HostDaemonHumanPrivilegeError,
      );
      assert.throws(
        () => assertHostDaemonHumanPrivilege(sub, {}, false),
        HostDaemonHumanPrivilegeError,
      );
      assert.doesNotThrow(() => assertHostDaemonHumanPrivilege(sub, {}, true));
    }

    assert.doesNotThrow(() =>
      assertHostDaemonHumanPrivilege('allow-identity list', { ANTIGRAVITY_CONVERSATION_ID: 'c' }, false),
    );
    assert.doesNotThrow(() =>
      assertHostDaemonHumanPrivilege('status', { ANTIGRAVITY_CONVERSATION_ID: 'c' }, false),
    );

    const dataDir = makeTmpDir('ag-host-guard-');
    initHostDataDir(dataDir, { displayName: 'guard-test-host' });

    await assert.rejects(
      () => runHostDaemonCli(['enroll', '--data-dir', dataDir, '--overlay'], {
        env: { ANTIGRAVITY_CSRF_TOKEN: 'tok-1' },
        isTTY: true,
      }),
      HostDaemonHumanPrivilegeError,
    );
    await assert.rejects(
      () =>
        runHostDaemonCli(
          ['enroll', '--data-dir', dataDir, '--broker', 'https://broker.example.workers.dev', '--headless'],
          {
            env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-conv-enroll' },
            isTTY: true,
          },
        ),
      HostDaemonHumanPrivilegeError,
    );
    await assert.rejects(
      () =>
        runHostDaemonCli(
          ['enroll', '--data-dir', dataDir, '--broker', 'https://broker.example.workers.dev', '--headless'],
          {
            env: {},
            isTTY: false,
          },
        ),
      HostDaemonHumanPrivilegeError,
    );
    await assert.rejects(
      () => runHostDaemonCli(['promote-peer', '0123456789abcdef', '--mode', 'turbo', '--sas', '123456', '--data-dir', dataDir], {
        env: {},
        isTTY: false,
      }),
      HostDaemonHumanPrivilegeError,
    );
    await assert.rejects(
      () => runHostDaemonCli(['revoke-peer', '0123456789abcdef', '--data-dir', dataDir], {
        env: {},
        isTTY: false,
      }),
      HostDaemonHumanPrivilegeError,
    );
  });

  it('executes local host-daemon enroll, allow-identity, promote-peer (SAS verified), and revoke-peer cleanly in interactive human TTY', async () => {
    const dataDir = makeTmpDir('ag-host-ops-');
    const { identity, paths } = initHostDataDir(dataDir, { displayName: 'ops-host' });
    const peerKp = generateEd25519KeyPair();

    // 1. enroll writes enrollment block + daemon-config.json (relay + overlay) and honors independence banner
    let capturedStdout = '';
    const capOut = { write: (chunk) => { capturedStdout += String(chunk); } };
    const enrollCode = await runHostDaemonCli(
      [
        'enroll',
        '--data-dir',
        dataDir,
        '--broker',
        'https://relay.example.workers.dev',
        '--overlay',
        '--overlay-tls',
        'pinned-pop',
        '--allow-identity',
        'alice@example.com',
        '--allow-identity',
        'hd:example.com',
        '--no-login',
        '--no-register',
      ],
      { env: {}, isTTY: true, stdout: capOut },
    );
    assert.equal(enrollCode, 0);
    assert.ok(capturedStdout.includes(HOST_ENROLLMENT_INDEPENDENCE_BANNER));

    const enrolledPolicy = loadHostPolicy(paths.policyPath);
    assert.equal(enrolledPolicy.enrollment?.enabled, true);
    assert.equal(enrolledPolicy.enrollment?.autoEnrollMaxMode, 'sandbox_auto');
    assert.equal(enrolledPolicy.enrollment?.turboRequiresStepUp, true);
    assert.equal(enrolledPolicy.enrollment?.allowOverlayWhois, true);
    assert.equal(enrolledPolicy.enrollment?.allowedIdentities.length, 2);

    const daemonCfg = loadDaemonConfig(dataDir);
    assert.equal(daemonCfg?.relay?.enabled, true);
    assert.equal(daemonCfg?.relay?.brokerUrl, 'https://relay.example.workers.dev');
    assert.equal(daemonCfg?.overlayEnabled, true);
    assert.equal(daemonCfg?.overlayTlsMode, 'pinned-pop');

    // 2. allow-identity add / list / remove
    assert.equal(
      await runHostDaemonCli(
        ['allow-identity', 'add', 'bob@example.com', '--data-dir', dataDir, '--json'],
        { env: {}, isTTY: true, stdout: capOut },
      ),
      0,
    );
    assert.equal(loadHostPolicy(paths.policyPath).enrollment?.allowedIdentities.length, 3);

    // list works even without TTY / in agent shell
    assert.equal(
      await runHostDaemonCli(['allow-identity', 'list', '--data-dir', dataDir, '--json'], {
        env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-ro' },
        isTTY: false,
        stdout: capOut,
      }),
      0,
    );

    assert.equal(
      await runHostDaemonCli(
        ['allow-identity', 'remove', 'bob@example.com', '--data-dir', dataDir, '--json'],
        { env: {}, isTTY: true, stdout: capOut },
      ),
      0,
    );
    assert.equal(loadHostPolicy(paths.policyPath).enrollment?.allowedIdentities.length, 2);

    // 3. Seed an auto-enrolled peer and verify promote-peer enforces SAS digits
    upsertTrustedPeer(paths.policyPath, {
      peerHostId: peerKp.hostId,
      label: 'secondary-laptop',
      publicKeyPem: peerKp.publicKeyPem,
      maxAllowedMode: 'sandbox_auto',
      allowedWorkspaces: ['*'],
      revoked: false,
      enrolledVia: 'google_oidc_auto',
    });

    const expectedSas = deriveSasVerificationCode(
      identity.hostId,
      identity.publicKeyPem,
      peerKp.hostId,
      peerKp.publicKeyPem,
    );
    const wrongDigits = expectedSas.digits === '000000' ? '111111' : '000000';

    await assert.rejects(
      () =>
        runHostDaemonCli(
          [
            'promote-peer',
            peerKp.hostId,
            '--mode',
            'turbo',
            '--sas',
            wrongDigits,
            '--data-dir',
            dataDir,
          ],
          { env: {}, isTTY: true, stdout: capOut },
        ),
      /SAS verification failed/,
    );

    const promoteCode = await runHostDaemonCli(
      [
        'promote-peer',
        peerKp.hostId,
        '--mode',
        'turbo',
        '--sas',
        expectedSas.formattedDigits,
        '--data-dir',
        dataDir,
        '--json',
      ],
      { env: {}, isTTY: true, stdout: capOut },
    );
    assert.equal(promoteCode, 0);
    const afterPromote = loadHostPolicy(paths.policyPath).trustedPeers.find(
      (p) => p.peerHostId === peerKp.hostId,
    );
    assert.equal(afterPromote?.maxAllowedMode, 'turbo');
    assert.ok(afterPromote?.turboPromotedAt);
    assert.equal(afterPromote?.turboSasFingerprint, expectedSas.fingerprint);

    // 4. revoke-peer marks peer revoked and writes revocations.json
    const revokeCode = await runHostDaemonCli(
      [
        'revoke-peer',
        peerKp.hostId,
        '--reason',
        'laptop lost',
        '--data-dir',
        dataDir,
        '--json',
      ],
      { env: {}, isTTY: true, stdout: capOut },
    );
    assert.equal(revokeCode, 0);
    const afterRevoke = loadHostPolicy(paths.policyPath).trustedPeers.find(
      (p) => p.peerHostId === peerKp.hostId,
    );
    assert.equal(afterRevoke?.revoked, true);
    assert.equal(afterRevoke?.revokedReason, 'laptop lost');
    const revPath = join(dataDir, 'revocations.json');
    assert.equal(existsSync(revPath), true);
    const revDoc = JSON.parse(readFileSync(revPath, 'utf8'));
    assert.ok(revDoc.entries.some((e) => e.peerHostId === peerKp.hostId && e.source === 'local'));
  });
});

describe('Headless Environment Auto-Detection & Duration Parser', () => {
  it('detects headless non-GUI Linux/Unix environments without treating SSH env vars as headless', () => {
    assert.equal(isHeadlessEnvironment({ SSH_CONNECTION: '10.0.0.1 1234 10.0.0.2 22' }, 'win32'), false);
    assert.equal(isHeadlessEnvironment({ SSH_TTY: '/dev/pts/0' }, 'darwin'), false);
    assert.equal(isHeadlessEnvironment({ SSH_CLIENT: '10.0.0.1 5555 22', DISPLAY: ':0' }, 'linux'), false);
    assert.equal(isHeadlessEnvironment({}, 'linux'), true);
    assert.equal(isHeadlessEnvironment({ DISPLAY: ':0' }, 'linux'), false);
    assert.equal(isHeadlessEnvironment({ WAYLAND_DISPLAY: 'wayland-0' }, 'linux'), false);
    assert.equal(isHeadlessEnvironment({}, 'win32'), false);
    assert.equal(isHeadlessEnvironment({}, 'darwin'), false);

    assert.equal(isHeadlessHostEnvironment({ SSH_CONNECTION: '10.0.0.1 1234 10.0.0.2 22' }, 'win32'), false);
    assert.equal(isHeadlessHostEnvironment({ SSH_TTY: '/dev/pts/0' }, 'darwin'), false);
    assert.equal(isHeadlessHostEnvironment({ SSH_CLIENT: '10.0.0.1 5555 22' }, 'win32'), false);
    assert.equal(isHeadlessHostEnvironment({}, 'linux'), true);
    assert.equal(isHeadlessHostEnvironment({}, 'freebsd'), true);
    assert.equal(isHeadlessHostEnvironment({ DISPLAY: ':0' }, 'linux'), false);
    assert.equal(isHeadlessHostEnvironment({ WAYLAND_DISPLAY: 'wayland-0' }, 'linux'), false);
    assert.equal(isHeadlessHostEnvironment({}, 'win32'), false);
    assert.equal(isHeadlessHostEnvironment({}, 'darwin'), false);

    // Verify antigravity-remote host enroll forwards all flags verbatim without swallowing positionals
    const fullEnrollArgv = [
      'host',
      'enroll',
      '--broker',
      'https://broker.example.workers.dev',
      '--headless',
      '--no-browser',
      '--no-login',
      '--no-register',
      '--reauth',
      '--overlay',
      '--overlay-tls',
      'pinned-pop',
      '--allow-identity',
      'alice@example.com',
      '--auto-enroll-mode',
      'sandbox_auto',
    ];
    assert.deepEqual(buildHostDaemonForwardArgs(fullEnrollArgv), fullEnrollArgv.slice(1));
    assert.deepEqual(
      buildHostDaemonForwardArgs(['--config-dir', '/tmp/ag-cfg', ...fullEnrollArgv]),
      ['--config-dir', '/tmp/ag-cfg', ...fullEnrollArgv.slice(1)],
    );
  });

  it('parses valid human durations and rejects negative, malformed, or >1y finite TTLs', () => {
    assert.equal(DEFAULT_AUTO_ENROLL_LEASE_TTL_SEC, 31_536_000);
    assert.equal(MAX_FINITE_LEASE_TTL_SEC, 31_536_000);

    assert.deepEqual(parseLeaseDuration('1y'), { permanent: false, ttlSec: 31_536_000 });
    assert.deepEqual(parseLeaseDuration('365d'), { permanent: false, ttlSec: 31_536_000 });
    assert.deepEqual(parseLeaseDuration('90d'), { permanent: false, ttlSec: 7_776_000 });
    assert.deepEqual(parseLeaseDuration('24h'), { permanent: false, ttlSec: 86_400 });
    assert.deepEqual(parseLeaseDuration('15m'), { permanent: false, ttlSec: 900 });
    assert.deepEqual(parseLeaseDuration('3600'), { permanent: false, ttlSec: 3600 });
    assert.deepEqual(parseLeaseDuration('0'), { permanent: true, ttlSec: 0 });
    assert.deepEqual(parseLeaseDuration('never'), { permanent: true, ttlSec: 0 });
    assert.deepEqual(parseLeaseDuration('permanent'), { permanent: true, ttlSec: 0 });

    assert.throws(() => parseLeaseDuration('-10'), /negative/i);
    assert.throws(() => parseLeaseDuration('-1d'), /negative/i);
    assert.throws(() => parseLeaseDuration('1.5h'), /Invalid duration/i);
    assert.throws(() => parseLeaseDuration(''), /cannot be empty/i);
    assert.throws(() => parseLeaseDuration('5q'), /Unknown duration unit/i);
    assert.throws(() => parseLeaseDuration('2y'), /--permanent/i);
    assert.throws(() => parseLeaseDuration('366d'), /--permanent/i);
    assert.throws(() => parseLeaseDuration('31536001'), /--permanent/i);
  });

  it('formats multi-day/1-year durations, whoami, discovered hosts, and multi-transport hosts cleanly', () => {
    const nowMs = Date.parse('2026-06-01T00:00:00.000Z');
    assert.equal(formatRemainingDuration(null, nowMs), 'permanent');
    assert.equal(formatRemainingDuration('2026-05-31T23:59:00.000Z', nowMs), 'expired');
    const oneYearMinus1h = new Date(nowMs + (365 * 86_400 - 3600) * 1000).toISOString();
    assert.equal(formatRemainingDuration(oneYearMinus1h, nowMs), '364d 23h');

    const whoamiText = formatWhoami({
      signedIn: true,
      hostId: '0123456789abcdef',
      email: 'ops@example.com',
      sub: '1122334455',
      hd: 'example.com',
      brokerUrl: 'https://broker.example.workers.dev',
      expiresAt: oneYearMinus1h,
      identityProvider: 'google-oidc-broker',
      overlayAvailable: true,
      overlayIdentity: 'ops@example.com',
      overlayNodeStableId: 'node-abc123',
    });
    assert.match(whoamiText, /ops@example\.com/);
    assert.match(whoamiText, /example\.com/);
    assert.match(whoamiText, /node-abc123/);

    const discText = formatDiscoveredHostsTable([
      {
        hostId: 'abcdef0123456789',
        displayName: 'LAPTOP-01',
        ownerEmail: 'ops@example.com',
        source: 'both',
        identityProvider: 'google-oidc-broker',
        availableTransports: ['overlay-https', 'relay-wss-e2ee'],
        autoEnrollMaxMode: 'sandbox_auto',
        alreadyPaired: false,
        enrollmentStatus: 'discovered',
        stepUpRequiredForTurbo: true,
      },
    ]);
    assert.match(discText, /LAPTOP-01/);
    assert.match(discText, /Overlay, E2EE Relay/);
    assert.match(discText, /step-up required/);

    const leasesOut = formatLeasesTable(
      [
        {
          schemaVersion: 1,
          leaseId: 'lease-1y-test-0001',
          issuerHostId: '0123456789abcdef',
          issuerPublicKeyPem: 'pem',
          subjectHostId: 'abcdef0123456789',
          humanAuthorized: false,
          allowedWorkspaces: ['*'],
          allowedIsolations: ['worktree'],
          maxMode: 'sandbox_auto',
          maxDepth: 10,
          maxMessagesPerHour: 100,
          maxArtifactBytes: 2 * 1024 * 1024,
          issuedAt: new Date(nowMs).toISOString(),
          expiresAt: oneYearMinus1h,
          signature: 'sig',
        },
      ],
      nowMs,
    );
    assert.match(leasesOut, /364d 23h/);
    assert.equal(formatHostsTable([]), 'No paired hosts.');
  });

  it('redacts bootToken & agentBootToken from hub status/start JSON and enforces human privilege on hub stop', async () => {
    const dir = makeTmpDir('ag-cli-hub-redact-');
    mkdirSync(dir, { recursive: true });
    const store = new LocalHubStore(dir);
    const service = new LocalHubService({ store, enableAutoUpdateTimer: false });
    const endpointPath = deriveIpcEndpointPath('hub', {
      userSeed: `hub-redact-${Date.now()}`,
      configDir: dir,
    });
    const running = await startHubIpcServer({ service, endpointPath });
    try {
      writeFileSync(join(dir, 'hub-endpoint.json'), JSON.stringify(running.descriptor, null, 2), 'utf8');

      // 1. hub status --json must NOT leak raw bootToken or agentBootToken
      const statusRes = await runCli(['hub', 'status', '--json', '--config-dir', dir], {
        env: {},
        isTTY: false,
      });
      assert.equal(statusRes.exitCode, 0, statusRes.stderr);
      assert.equal(statusRes.stdout.includes(running.descriptor.bootToken), false);
      if (running.descriptor.agentBootToken) {
        assert.equal(statusRes.stdout.includes(running.descriptor.agentBootToken), false);
      }
      const statusJson = JSON.parse(statusRes.stdout);
      assert.equal(statusJson.running, true);
      assert.equal(statusJson.descriptor.hasBootToken, true);
      assert.equal(statusJson.descriptor.hasAgentBootToken, Boolean(running.descriptor.agentBootToken));
      assert.equal(statusJson.descriptor.bootToken, undefined);
      assert.equal(statusJson.descriptor.agentBootToken, undefined);

      // 2. hub stop must fail closed in agent shells / non-TTY
      assert.throws(
        () => assertHumanCliPrivilege('hub stop', { ANTIGRAVITY_CONVERSATION_ID: 'conv-1' }, true),
        HumanPrivilegeError,
      );
      const stopBlocked = await runCli(['hub', 'stop', '--config-dir', dir], {
        env: { ANTIGRAVITY_CONVERSATION_ID: 'conv-1' },
        isTTY: true,
      });
      assert.equal(stopBlocked.exitCode, 1);
      assert.match(stopBlocked.stderr, /Security refusal:/);
    } finally {
      await running.close();
      await service.stop();
    }
  });
});

describe('Strict Fail-Closed Human Privilege Enforcement (Production)', () => {
  it('always fails closed across CLI and host-daemon when agent env markers are set or stdin is non-TTY', async () => {
    const tmpDir = makeTmpDir('ag-prod-failclosed-');

    assert.throws(
      () =>
        assertHumanCliPrivilege(
          'host enroll',
          { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
          true,
        ),
      HumanPrivilegeError,
    );
    assert.throws(
      () =>
        assertHumanCliPrivilege(
          'lease mint',
          {},
          false,
        ),
      /Security refusal:/,
    );
    assert.throws(
      () =>
        assertHostDaemonHumanPrivilege(
          'enroll',
          { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
          true,
        ),
      HostDaemonHumanPrivilegeError,
    );
    assert.throws(
      () =>
        assertHostDaemonHumanPrivilege(
          'promote-peer',
          {},
          false,
        ),
      /Security refusal:/,
    );

    const cliInitRes = await runCli(['host', 'init', '--unrestricted-turbo', '--data-dir', tmpDir], {
      configDir: tmpDir,
      env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
      isTTY: false,
    });
    assert.equal(cliInitRes.exitCode, 1);
    assert.match(cliInitRes.stderr, /Security refusal:/);

    const cliApproveRes = await runCli(['approve', 'apr-1234'], {
      configDir: tmpDir,
      env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
      isTTY: true,
    });
    assert.equal(cliApproveRes.exitCode, 1);
    assert.match(cliApproveRes.stderr, /Security refusal:/);

    await assert.rejects(
      () =>
        runHostDaemonCli(['init', '--unrestricted-turbo', '--data-dir', tmpDir], {
          env: { ANTIGRAVITY_CONVERSATION_ID: 'agent-1' },
          isTTY: false,
        }),
      HostDaemonHumanPrivilegeError,
    );

    assert.deepEqual(
      buildHostDaemonForwardArgs(['host', 'enroll', '--overlay']),
      ['enroll', '--overlay'],
    );
  });
});
